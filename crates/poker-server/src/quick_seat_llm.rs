//! Optional async LLM chat responder for Quick Seat tables (Gemini Flash-Lite).
//!
//! Runs completely off the single-writer [`TableActor`](crate::actor::TableActor) loop via
//! `tokio::spawn` and returns results back through a weak actor channel. If `GEMINI_API_KEY`
//! is not configured, Quick Seat smoothly falls back to local role-accurate chat & reactions.

use std::time::Duration;

use poker_core::UserId;
use serde::{Deserialize, Serialize};

/// Default fastest low-cost Gemini Flash-Lite model ID used for Quick Seat organic chat.
pub const DEFAULT_QUICK_SEAT_LLM_MODEL: &str = "gemini-3.1-flash-lite";

/// Default HTTP request timeout (ms) for a single Gemini Flash-Lite call.
/// `gemini-3.5-flash-lite` routinely takes ~4.5-7s per call, which fits naturally
/// inside the human read/typing delay window.
pub const DEFAULT_QUICK_SEAT_LLM_TIMEOUT_MS: u64 = 10_000;

/// Per-opponent consistent texting style used to diversify table voices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatVoiceStyle {
    /// Very short, all-lowercase grinder style (e.g. `"nh"`, `"ty"`, `"lol sick river"`).
    TerseLowercase,
    /// Relaxed casual mobile texter (e.g. `"haha got lucky there"`, `"wild board"`).
    Casual,
    /// Slightly more expressive with an occasional single emoji (e.g. `"no way that hit 😭"`).
    Expressive,
}

impl ChatVoiceStyle {
    /// Human-readable style instruction embedded in the LLM system prompt.
    #[must_use]
    pub const fn prompt_instruction(self) -> &'static str {
        match self {
            Self::TerseLowercase => {
                "very short lowercase poker grinder (1-5 words, no period, rare punctuation, e.g. 'nh', 'ty', 'lol sick river', 'gl')"
            }
            Self::Casual => {
                "relaxed casual mobile player (short natural phrase, lowercase or light caps, no forced slang, e.g. 'haha got lucky there', 'wild board')"
            }
            Self::Expressive => {
                "friendly expressive player (short lively line, at most 1 natural emoji, e.g. 'no way that river hit 😭', 'haha had to try 😉')"
            }
        }
    }
}

/// Event that triggered an optional Quick Seat LLM chat reply.
#[derive(Clone, Debug)]
pub enum QuickSeatLlmTrigger {
    /// A real player typed a chat message at the table.
    HeroChat {
        /// Display name of the real player who chatted.
        sender_name: String,
        /// Moderated message text.
        text: String,
    },
    /// A notable hand just finished (e.g., big pot, river suckout, straddle showdown).
    NotableHand {
        /// Short public description of why the hand stood out.
        reason: String,
    },
    /// Occasional 2-beat response to another opponent's remark or bluff flash.
    TableBanter {
        /// Display name of the other opponent.
        trigger_speaker: String,
        /// What they just said or did publicly.
        trigger_text: String,
    },
}

/// Public-only structured request passed to [`QuickSeatLlmClient::generate_reply`].
///
/// SECURITY: Never place another player's unrevealed hole cards anywhere in this struct.
#[derive(Clone, Debug)]
pub struct QuickSeatLlmRequest {
    /// Seat index of the chosen opponent speaker.
    pub seat: u8,
    /// Synthetic user ID of the chosen opponent speaker.
    pub user_id: UserId,
    /// Display name of the chosen opponent speaker.
    pub speaker_name: String,
    /// Consistent texting voice for this opponent.
    pub voice: ChatVoiceStyle,
    /// Short playstyle label (e.g. `"tight-aggressive"`, `"loose-aggressive"`).
    pub playstyle_label: &'static str,
    /// Speaker's role in the most recent hand (e.g. `"won the last hand"`, `"folded preflop"`).
    pub speaker_role: String,
    /// Optional hole cards belonging **only** to the speaker themselves.
    pub speaker_own_cards: Option<String>,
    /// Compact 1-line summary of seated players and their stacks in BBs.
    pub table_roster_summary: String,
    /// Public summary of the currently active hand (if one is in progress).
    pub live_hand_summary: Option<String>,
    /// Public summary of the most recent completed hand (actions, board, winner, revealed cards).
    pub public_hand_summary: Option<String>,
    /// Last ~10 chat lines / reactions at the table (newest last).
    pub recent_chat: Vec<String>,
    /// Last ~15 normalized opponent phrases for deduplication.
    pub recent_phrases: Vec<String>,
    /// What triggered this potential reply.
    pub trigger: QuickSeatLlmTrigger,
    /// Wall-clock timestamp (ms) when this reply was initiated.
    pub scheduled_at_ms: u64,
    /// Optional exact-intent fallback text used if the LLM fails or times out.
    /// Freeform chats and unprompted hand comments set this to `None` so silence wins.
    pub fallback_text: Option<String>,
}

/// Async Gemini Flash-Lite client for organic Quick Seat opponent chat.
#[derive(Clone)]
pub struct QuickSeatLlmClient {
    http: reqwest::Client,
    api_key: String,
    model: String,
}

impl std::fmt::Debug for QuickSeatLlmClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickSeatLlmClient")
            .field("model", &self.model)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiRequest<'a> {
    system_instruction: GeminiContent<'a>,
    contents: Vec<GeminiRoleContent<'a>>,
    generation_config: GeminiGenerationConfig<'a>,
}

#[derive(Serialize)]
struct GeminiContent<'a> {
    parts: Vec<GeminiPart<'a>>,
}

#[derive(Serialize)]
struct GeminiRoleContent<'a> {
    role: &'a str,
    parts: Vec<GeminiPart<'a>>,
}

#[derive(Serialize)]
struct GeminiPart<'a> {
    text: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerationConfig<'a> {
    max_output_tokens: u32,
    temperature: f32,
    thinking_config: GeminiThinkingConfig<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiThinkingConfig<'a> {
    thinking_level: &'a str,
}

#[derive(Deserialize)]
struct GeminiResponse {
    #[serde(default)]
    candidates: Vec<GeminiCandidate>,
}

#[derive(Deserialize)]
struct GeminiCandidate {
    content: Option<GeminiResponseContent>,
}

#[derive(Deserialize)]
struct GeminiResponseContent {
    #[serde(default)]
    parts: Vec<GeminiResponsePart>,
}

#[derive(Deserialize)]
struct GeminiResponsePart {
    text: Option<String>,
    #[serde(default)]
    thought: bool,
}

impl QuickSeatLlmClient {
    /// Initializes a client from `GEMINI_API_KEY` (and optional `QUICK_SEAT_LLM_MODEL`).
    /// Returns `None` cleanly when `GEMINI_API_KEY` is unset or empty.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let api_key = std::env::var("GEMINI_API_KEY")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())?;
        let model = std::env::var("QUICK_SEAT_LLM_MODEL")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_QUICK_SEAT_LLM_MODEL.to_owned());
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(DEFAULT_QUICK_SEAT_LLM_TIMEOUT_MS))
            .build()
            .ok()?;
        Some(Self {
            http,
            api_key,
            model,
        })
    }

    /// Configured Gemini model identifier.
    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Generates a single short, guardrail-validated poker table chat reply, or `None`
    /// if the model chooses `[NO_REPLY]`, times out, errors, or fails validation.
    pub async fn generate_reply(&self, req: &QuickSeatLlmRequest) -> Option<String> {
        let (system_prompt, user_prompt) = build_prompts(req);
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
            self.model
        );
        let body = GeminiRequest {
            system_instruction: GeminiContent {
                parts: vec![GeminiPart {
                    text: &system_prompt,
                }],
            },
            contents: vec![GeminiRoleContent {
                role: "user",
                parts: vec![GeminiPart { text: &user_prompt }],
            }],
            generation_config: GeminiGenerationConfig {
                max_output_tokens: 56,
                temperature: 0.9,
                thinking_config: GeminiThinkingConfig {
                    thinking_level: "minimal",
                },
            },
        };

        let started_at = std::time::Instant::now();
        let resp = match self
            .http
            .post(&url)
            .header("x-goog-api-key", &self.api_key)
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(
                    model = %self.model,
                    elapsed_ms = started_at.elapsed().as_millis() as u64,
                    %err,
                    "quick seat llm request failed"
                );
                return None;
            }
        };

        if !resp.status().is_success() {
            tracing::warn!(
                model = %self.model,
                status = %resp.status(),
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                "quick seat llm returned non-success status"
            );
            return None;
        }

        let parsed: GeminiResponse = match resp.json().await {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(
                    model = %self.model,
                    elapsed_ms = started_at.elapsed().as_millis() as u64,
                    %err,
                    "quick seat llm json decode failed"
                );
                return None;
            }
        };

        let raw_text = parsed
            .candidates
            .first()
            .and_then(|c| c.content.as_ref())
            .map(|c| {
                c.parts
                    .iter()
                    .filter(|p| !p.thought)
                    .filter_map(|p| p.text.as_deref())
                    .collect::<Vec<_>>()
                    .join(" ")
            })?;

        let validated = validate_llm_chat_reply(&raw_text, &req.recent_phrases, &req.speaker_name);
        if let Some(ref reply) = validated {
            tracing::info!(
                model = %self.model,
                speaker = %req.speaker_name,
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                chars = reply.chars().count(),
                "quick seat llm reply generated"
            );
        } else {
            tracing::info!(
                model = %self.model,
                speaker = %req.speaker_name,
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                raw_len = raw_text.len(),
                "quick seat llm reply skipped or rejected"
            );
        }
        validated
    }
}

/// Builds the system instruction and public-only user context prompt for a chat turn.
#[must_use]
pub fn build_prompts(req: &QuickSeatLlmRequest) -> (String, String) {
    let system = format!(
        "You are {name}, a real human playing a fun casual online mobile poker cash game (playstyle: {style}). \
Your texting voice: {voice}.\n\
Goal: Keep the table lively, playful, and genuinely human — friendly poker trash talk, light roasting, and needle banter are encouraged.\n\
Rules:\n\
- Write at most ONE short natural line (under 85 chars) like a real player tapping on a phone.\n\
- Don't be overly polite, robotic, or formal. Cheeky, roastable, slightly cocky, or goofy poker-table banter is great — needle nitty folds, tease luckbox rivers, talk a little smack after winning or bluffing, and leave room to get roasted back. Keep it fun and PG-13 (no slurs, harassment, or heavy profanity).\n\
- Reference the actual hand, board, action, stacks, or recent chat whenever relevant so it feels grounded in what just happened (it doesn't have to be ultra-serious).\n\
- When a real player talks to you or the table, engage playfully and invite banter back (only output [NO_REPLY] if clearly addressed to someone else by name or pure spam).\n\
- When commenting on a notable hand or banter unprompted, only reply if you have a fun, specific needle or reaction to what happened; otherwise reply: [NO_REPLY].\n\
- Never mention AI, bots, models, prompts, simulations, practice mode, or app features.\n\
- Never guess or claim to know anyone else's mucked/hidden cards.\n\
- Never sound like customer support or an assistant.\n\
- Output only the chat line itself (no quotes, no name prefix, no extra commentary).",
        name = req.speaker_name,
        style = req.playstyle_label,
        voice = req.voice.prompt_instruction(),
    );

    let mut user = String::new();
    if !req.table_roster_summary.is_empty() {
        user.push_str(&format!("Table seats: {}\n", req.table_roster_summary));
    }
    user.push_str(&format!("Your role in last hand: {}\n", req.speaker_role));
    if let Some(cards) = &req.speaker_own_cards {
        user.push_str(&format!("Your own cards (private to you): {cards}\n"));
    }
    if let Some(live) = &req.live_hand_summary {
        user.push_str(&format!("Current hand in progress (public): {live}\n"));
    }
    if let Some(summary) = &req.public_hand_summary {
        user.push_str(&format!("Last completed hand (public): {summary}\n"));
    }
    if !req.recent_chat.is_empty() {
        user.push_str("Recent table chat (oldest to newest):\n");
        for line in &req.recent_chat {
            user.push_str("- ");
            user.push_str(line);
            user.push('\n');
        }
    }
    match &req.trigger {
        QuickSeatLlmTrigger::HeroChat { sender_name, text } => {
            user.push_str(&format!(
                "Respond engagingly and naturally to {sender_name}'s message: \"{text}\""
            ));
        }
        QuickSeatLlmTrigger::NotableHand { reason } => {
            user.push_str(&format!(
                "Optionally drop a brief, specific, engaging reaction to this hand: {reason}"
            ));
        }
        QuickSeatLlmTrigger::TableBanter {
            trigger_speaker,
            trigger_text,
        } => {
            user.push_str(&format!(
                "Optionally react briefly and playfully to {trigger_speaker}: \"{trigger_text}\""
            ));
        }
    }
    (system, user)
}

/// Validates and sanitizes an LLM chat candidate before queueing it for broadcast.
#[must_use]
pub fn validate_llm_chat_reply(
    raw: &str,
    recent_phrases: &[String],
    speaker_name: &str,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Reject multi-line responses that look like assistant paragraphs.
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return None;
    }
    let mut candidate = lines[0].to_owned();

    // Strip accidental "<speaker_name>:" prefix.
    let prefix = format!("{speaker_name}:");
    if candidate.len() > prefix.len()
        && candidate[..prefix.len()].eq_ignore_ascii_case(&prefix)
    {
        candidate = candidate[prefix.len()..].trim().to_owned();
    }

    // Strip accidental wrapping quotes.
    for (open, close) in [('"', '"'), ('\'', '\''), ('“', '”')] {
        if candidate.starts_with(open) && candidate.ends_with(close) && candidate.len() >= 2 {
            let inner = &candidate[open.len_utf8()..candidate.len() - close.len_utf8()];
            candidate = inner.trim().to_owned();
        }
    }

    let upper = candidate.to_ascii_uppercase();
    if upper.contains("NO_REPLY") || upper.contains("[NO_REPLY]") {
        return None;
    }

    let char_len = candidate.chars().count();
    if !(2..=90).contains(&char_len) {
        return None;
    }

    let lower = candidate.to_ascii_lowercase();
    if lower.contains("```")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("www.")
        || candidate.contains('`')
    {
        return None;
    }

    // Reject forbidden meta-terms. Short terms use word boundaries so words like
    // "wait", "pair", "both", "about", "raise", "fair" are never falsely blocked.
    const SUBSTRING_BANNED: &[&str] = &[
        "chatgpt",
        "openai",
        "gemini",
        "claude",
        "anthropic",
        "language model",
        "assistant",
        "simulated",
        "simulation",
        "algorithm",
        "system instruction",
        "system prompt",
        "practice mode",
        "i am an ",
        "as an ",
    ];
    if SUBSTRING_BANNED.iter().any(|b| lower.contains(b)) {
        return None;
    }
    const WORD_BANNED: &[&str] = &["ai", "bot", "bots", "llm", "npc", "prompt", "practice"];
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| WORD_BANNED.contains(&w))
    {
        return None;
    }

    // Reject exact duplicates of recent opponent phrases.
    let norm = normalize_phrase(&candidate);
    if recent_phrases.iter().any(|p| p == &norm) {
        return None;
    }

    Some(candidate)
}

/// Lowercases and trims punctuation/whitespace for phrase deduplication.
#[must_use]
pub fn normalize_phrase(text: &str) -> String {
    text.trim()
        .to_ascii_lowercase()
        .trim_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace())
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_strips_prefix_and_quotes_and_allows_normal_poker_words() {
        let out = validate_llm_chat_reply("Rohan: \"wait, both pairs hit lol\"", &[], "Rohan");
        assert_eq!(out.as_deref(), Some("wait, both pairs hit lol"));
        assert_eq!(
            validate_llm_chat_reply("fair enough, about time", &[], "Maya").as_deref(),
            Some("fair enough, about time")
        );
    }

    #[test]
    fn validator_rejects_no_reply_meta_terms_multiline_urls_and_duplicates() {
        assert!(validate_llm_chat_reply("[NO_REPLY]", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("As an AI I think nice hand", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("I'm just a bot lol", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("great practice game", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("line one\nline two", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("check https://example.com", &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply(&"a".repeat(95), &[], "Rohan").is_none());
        assert!(validate_llm_chat_reply("nh", &["nh".to_owned()], "Rohan").is_none());
    }

    #[test]
    fn prompt_builder_includes_only_provided_public_and_own_context() {
        let req = QuickSeatLlmRequest {
            seat: 2,
            user_id: UserId(900_000_000_000_005),
            speaker_name: "Rohan".to_owned(),
            voice: ChatVoiceStyle::TerseLowercase,
            playstyle_label: "loose-aggressive",
            speaker_role: "won the last hand".to_owned(),
            speaker_own_cards: Some("Ah Kd".to_owned()),
            table_roster_summary: "Shekhar (100BB), Rohan (132BB)".to_owned(),
            live_hand_summary: Some("Flop [Qs 9s 4d], pot 6BB, Shekhar to act".to_owned()),
            public_hand_summary: Some("NLH 32BB pot, board As 9c 2d 7h 3s, Rohan won".to_owned()),
            recent_chat: vec!["Shekhar: nh".to_owned()],
            recent_phrases: vec![],
            trigger: QuickSeatLlmTrigger::HeroChat {
                sender_name: "Shekhar".to_owned(),
                text: "nh".to_owned(),
            },
            scheduled_at_ms: 1_000,
            fallback_text: Some("ty".to_owned()),
        };
        let (sys, usr) = build_prompts(&req);
        assert!(sys.contains("Rohan"));
        assert!(sys.contains("[NO_REPLY]"));
        assert!(usr.contains("Table seats: Shekhar (100BB), Rohan (132BB)"));
        assert!(usr.contains("Current hand in progress (public): Flop [Qs 9s 4d]"));
        assert!(usr.contains("won the last hand"));
        assert!(usr.contains("Ah Kd"));
        assert!(usr.contains("Shekhar: nh"));
    }
}

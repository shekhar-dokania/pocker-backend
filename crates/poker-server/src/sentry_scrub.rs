//! PII and secret scrubbing for outbound Sentry events, breadcrumbs, and client diagnostic reports.
//!
//! Ensures bearer tokens, JWTs, query-string credentials, email addresses, cookies, and
//! sensitive headers never leave the backend to Sentry.

use std::collections::BTreeMap;

/// Replacement token emitted for redacted values.
pub const REDACTED: &str = "[REDACTED]";

/// Sensitive key substrings matched case-insensitively when scrubbing key/value pairs,
/// headers, tags, and JSON extra/breadcrumb data.
const SENSITIVE_KEY_EXACT: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "api_key",
    "apikey",
    "key",
    "authorization",
    "cookie",
    "set-cookie",
    "jwt",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "client_secret",
    "x-admin-secret",
    "x-api-key",
    "x-goog-api-key",
    "proxy-authorization",
    "email",
    "phone",
    "phone_number",
    "e164",
    "otp",
    "otp_code",
    "verification_code",
    "ip_address",
    "hole_cards",
    "server_seed",
    "final_seed",
    "client_seed",
    "seed",
    "deck",
];

const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "_token",
    "-token",
    "_secret",
    "-secret",
    "_password",
    "-password",
    "_key",
    "-key",
    "apikey",
];

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-admin-secret",
    "x-api-key",
    "x-goog-api-key",
    "proxy-authorization",
];

/// Returns `true` when `key` (case-insensitive) denotes a secret or sensitive credential/PII field.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if SENSITIVE_KEY_EXACT.iter().any(|&k| k == lower) {
        return true;
    }
    SENSITIVE_KEY_SUFFIXES
        .iter()
        .any(|&suffix| lower.ends_with(suffix))
}

/// Scrubs JWTs, `Bearer <token>`, sensitive `key=value` / query parameters, email addresses,
/// and E.164 phone numbers from arbitrary text in linear time without regex dependencies.
#[must_use]
pub fn scrub_sentry_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let step1 = redact_jwts(input);
    let step2 = redact_bearer_tokens(&step1);
    let step3 = redact_sensitive_kv(&step2);
    // Ordering invariant: redact emails BEFORE E.164 phones so subaddressed emails like
    // `alice+12345678@example.com` are scrubbed cleanly as emails first.
    let step4 = redact_emails(&step3);
    redact_e164_phones(&step4)
}

/// Sentry `before_send` hook scrubbing PII, credentials, cookies, query strings, and auth headers.
#[must_use]
pub fn scrub_sentry_event(
    mut event: sentry::protocol::Event<'static>,
) -> Option<sentry::protocol::Event<'static>> {
    if let Some(msg) = event.message.as_mut() {
        *msg = scrub_sentry_text(msg);
    }
    if let Some(logentry) = event.logentry.as_mut() {
        logentry.message = scrub_sentry_text(&logentry.message);
        for param in &mut logentry.params {
            scrub_value(param);
        }
    }
    for exc in &mut event.exception.values {
        if let Some(val) = exc.value.as_mut() {
            *val = scrub_sentry_text(val);
        }
    }
    for crumb in &mut event.breadcrumbs.values {
        scrub_breadcrumb_in_place(crumb);
    }
    scrub_value_map(&mut event.extra);

    let scrubbed_tags: BTreeMap<String, String> = event
        .tags
        .into_iter()
        .map(|(k, v)| {
            let new_val = if is_sensitive_key(&k) {
                REDACTED.to_owned()
            } else {
                scrub_sentry_text(&v)
            };
            (k, new_val)
        })
        .collect();
    event.tags = scrubbed_tags;

    if let Some(req) = event.request.as_mut() {
        req.cookies = None;
        req.query_string = None;
        if let Some(url) = req.url.as_mut() {
            url.set_query(None);
            url.set_fragment(None);
            if !url.username().is_empty() {
                let _ = url.set_username(REDACTED);
            }
            if url.password().is_some() {
                let _ = url.set_password(None);
            }
        }
        req.headers.retain(|k, _| {
            let lower = k.to_ascii_lowercase();
            !SENSITIVE_HEADER_NAMES.iter().any(|&h| h == lower)
        });
        for val in req.headers.values_mut() {
            *val = scrub_sentry_text(val);
        }
        if let Some(data) = req.data.as_mut() {
            *data = scrub_sentry_text(data);
        }
    }

    if let Some(user) = event.user.as_mut() {
        user.email = None;
        user.ip_address = None;
        user.username = None;
        scrub_value_map(&mut user.other);
    }

    Some(event)
}

/// Sentry `before_breadcrumb` hook scrubbing sensitive text and structured data fields.
#[must_use]
pub fn scrub_sentry_breadcrumb(mut crumb: sentry::Breadcrumb) -> Option<sentry::Breadcrumb> {
    scrub_breadcrumb_in_place(&mut crumb);
    Some(crumb)
}

fn scrub_breadcrumb_in_place(crumb: &mut sentry::Breadcrumb) {
    if let Some(msg) = crumb.message.as_mut() {
        *msg = scrub_sentry_text(msg);
    }
    scrub_value_map(&mut crumb.data);
}

fn scrub_value_map(map: &mut BTreeMap<String, sentry::protocol::Value>) {
    for (k, v) in map.iter_mut() {
        if is_sensitive_key(k) {
            *v = sentry::protocol::Value::String(REDACTED.to_owned());
        } else {
            scrub_value(v);
        }
    }
}

fn scrub_value(val: &mut sentry::protocol::Value) {
    match val {
        sentry::protocol::Value::String(s) => {
            *s = scrub_sentry_text(s);
        }
        sentry::protocol::Value::Array(items) => {
            for item in items {
                scrub_value(item);
            }
        }
        sentry::protocol::Value::Object(obj) => {
            for (k, v) in obj.iter_mut() {
                if is_sensitive_key(k) {
                    *v = sentry::protocol::Value::String(REDACTED.to_owned());
                } else {
                    scrub_value(v);
                }
            }
        }
        _ => {}
    }
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn redact_jwts(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" {
            let mut p = i + 3;
            while p < bytes.len() && is_b64url_byte(bytes[p]) {
                p += 1;
            }
            if p > i + 3 && p < bytes.len() && bytes[p] == b'.' {
                let seg2_start = p + 1;
                let mut q = seg2_start;
                while q < bytes.len() && is_b64url_byte(bytes[q]) {
                    q += 1;
                }
                if q > seg2_start && q < bytes.len() && bytes[q] == b'.' {
                    let seg3_start = q + 1;
                    let mut r = seg3_start;
                    while r < bytes.len() && is_b64url_byte(bytes[r]) {
                        r += 1;
                    }
                    if r > seg3_start {
                        out.push_str(&input[last_copy..i]);
                        out.push_str(REDACTED);
                        i = r;
                        last_copy = r;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

fn is_token_value_byte(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(b, b'"' | b'\'' | b'&' | b',' | b';' | b')' | b']' | b'}' | b'<' | b'>')
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i + 7 <= bytes.len() {
        let prev_is_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_word && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") && bytes[i + 6] == b' '
        {
            let mut val_start = i + 7;
            while val_start < bytes.len() && bytes[val_start] == b' ' {
                val_start += 1;
            }
            if input[val_start..].starts_with(REDACTED) {
                i = val_start + REDACTED.len();
                continue;
            }
            let mut val_end = val_start;
            while val_end < bytes.len() && is_token_value_byte(bytes[val_end]) {
                val_end += 1;
            }
            if val_end > val_start {
                out.push_str(&input[last_copy..val_start]);
                out.push_str(REDACTED);
                i = val_end;
                last_copy = val_end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

fn is_kv_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn redact_sensitive_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'=' {
            // Walk backward to find key identifier immediately preceding '='.
            let mut key_start = i;
            while key_start > last_copy && is_kv_key_byte(bytes[key_start - 1]) {
                key_start -= 1;
            }
            let key = &input[key_start..i];
            if is_sensitive_key(key) {
                let val_start = i + 1;
                if input[val_start..].starts_with(REDACTED) {
                    i = val_start + REDACTED.len();
                    continue;
                }
                let mut val_end = val_start;
                while val_end < bytes.len() && is_token_value_byte(bytes[val_end]) {
                    val_end += 1;
                }
                if val_end > val_start {
                    out.push_str(&input[last_copy..val_start]);
                    out.push_str(REDACTED);
                    i = val_end;
                    last_copy = val_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn redact_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut local_start = i;
            while local_start > last_copy && is_email_local_byte(bytes[local_start - 1]) {
                local_start -= 1;
            }
            let mut domain_end = i + 1;
            while domain_end < bytes.len() && is_email_domain_byte(bytes[domain_end]) {
                domain_end += 1;
            }
            // Trim trailing dots from sentence punctuation (e.g., "user@example.com.").
            while domain_end > i + 1 && bytes[domain_end - 1] == b'.' {
                domain_end -= 1;
            }
            let local_len = i - local_start;
            let domain = &input[i + 1..domain_end];
            let valid_domain = domain
                .rsplit_once('.')
                .is_some_and(|(host, tld)| {
                    !host.is_empty()
                        && !host.starts_with('.')
                        && !host.ends_with('.')
                        && tld.len() >= 2
                        && tld.bytes().all(|b| b.is_ascii_alphabetic())
                });
            if local_len > 0 && valid_domain {
                out.push_str(&input[last_copy..local_start]);
                out.push_str(REDACTED);
                i = domain_end;
                last_copy = domain_end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

fn is_phone_prefix_disallowed(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-' | b'@')
}

fn redact_e164_phones(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'+' && (i == 0 || !is_phone_prefix_disallowed(bytes[i - 1])) {
            let mut p = i + 1;
            let mut digit_count = 0usize;
            let mut first_digit = 0u8;
            let mut second_digit = 0u8;
            while p < bytes.len() {
                let b = bytes[p];
                if b.is_ascii_digit() {
                    if digit_count == 0 {
                        first_digit = b;
                    } else if digit_count == 1 {
                        second_digit = b;
                    }
                    digit_count += 1;
                    p += 1;
                } else if b == b'-' && p + 1 < bytes.len() && bytes[p + 1].is_ascii_digit() {
                    p += 1;
                } else {
                    break;
                }
            }
            let valid_trailing_boundary = p == bytes.len()
                || !(bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'_' | b'@'));
            let valid_nanpa_or_intl = if first_digit == b'1' {
                digit_count == 11 && matches!(second_digit, b'2'..=b'9')
            } else {
                (8..=15).contains(&digit_count) && matches!(first_digit, b'2'..=b'9')
            };
            if valid_trailing_boundary && valid_nanpa_or_intl {
                out.push_str(&input[last_copy..i]);
                out.push_str(REDACTED);
                i = p;
                last_copy = p;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last_copy..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::protocol::{Event, Exception, Request, User, Value};
    use sentry::Breadcrumb;

    #[test]
    fn scrub_sentry_text_redacts_jwts_bearers_kv_queries_and_emails() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let raw = format!(
            "WS failed url=wss://acekicker.app/ws?tournament_id=9&token=secretTok123 \
             header=Bearer {jwt} api_key=AIzaSySecretKey99 password=myPass123 \
             user=alice.doe+poker@example.com."
        );
        let scrubbed = scrub_sentry_text(&raw);

        assert!(!scrubbed.contains("eyJhbGci"), "JWT leaked: {scrubbed}");
        assert!(!scrubbed.contains("secretTok123"), "token leaked: {scrubbed}");
        assert!(!scrubbed.contains("AIzaSySecretKey99"), "api_key leaked: {scrubbed}");
        assert!(!scrubbed.contains("myPass123"), "password leaked: {scrubbed}");
        assert!(!scrubbed.contains("alice.doe"), "email leaked: {scrubbed}");
        assert!(scrubbed.contains("tournament_id=9"), "non-sensitive query preserved: {scrubbed}");
        assert!(scrubbed.contains("token=[REDACTED]"), "token placeholder: {scrubbed}");
        assert!(scrubbed.contains("api_key=[REDACTED]"), "api_key placeholder: {scrubbed}");
        assert!(scrubbed.contains("password=[REDACTED]"), "password placeholder: {scrubbed}");
        assert!(scrubbed.contains("Bearer [REDACTED]"), "bearer placeholder: {scrubbed}");
        assert!(scrubbed.ends_with("user=[REDACTED]."), "email redacted cleanly: {scrubbed}");
    }

    #[test]
    fn scrub_sentry_event_strips_request_secrets_user_pii_and_scrubs_payloads() {
        let mut req_headers = BTreeMap::new();
        req_headers.insert("Authorization".to_owned(), "Bearer top-secret-token".to_owned());
        req_headers.insert("Cookie".to_owned(), "sid=abc123".to_owned());
        req_headers.insert("X-Admin-Secret".to_owned(), "admin-pw".to_owned());
        req_headers.insert("User-Agent".to_owned(), "AceKicker/1.0".to_owned());

        let mut tags = BTreeMap::new();
        tags.insert("platform".to_owned(), "ios".to_owned());
        tags.insert("user_email".to_owned(), "bob@example.org".to_owned());
        tags.insert("api_key".to_owned(), "raw-secret-value".to_owned());

        let mut extra = BTreeMap::new();
        extra.insert(
            "recent_events".to_owned(),
            Value::Array(vec![
                Value::String("connect https://acekicker.app/ws?token=abc999".to_owned()),
                Value::String("contact bob@example.org".to_owned()),
            ]),
        );
        extra.insert("token".to_owned(), Value::String("direct-secret".to_owned()));
        extra.insert("hole_cards".to_owned(), Value::String("As Kh".to_owned()));
        extra.insert("server_seed".to_owned(), Value::String("deadbeef01234567".to_owned()));
        extra.insert("final_seed".to_owned(), Value::String("cafebabe89abcdef".to_owned()));
        extra.insert("client_seed".to_owned(), Value::String("client-seed-1".to_owned()));
        extra.insert("seed".to_owned(), Value::String("raw-seed-bytes".to_owned()));
        extra.insert("deck".to_owned(), Value::String("As,Kh,Qd,Jc".to_owned()));

        let mut crumb_data = BTreeMap::new();
        crumb_data.insert("url".to_owned(), Value::String("https://api.example.com?key=k123".to_owned()));
        crumb_data.insert("secret".to_owned(), Value::String("crumb-secret".to_owned()));

        let mut event = Event::new();
        event.message = Some("auth failure for bob@example.org with Bearer tok_abc".to_owned());
        event.exception = vec![Exception {
            ty: "AuthError".to_owned(),
            value: Some("invalid token=eyJaaa.eyJbbb.ccc".to_owned()),
            ..Default::default()
        }]
        .into();
        event.breadcrumbs = vec![Breadcrumb {
            message: Some("GET /ws?token=leakme".to_owned()),
            data: crumb_data,
            ..Default::default()
        }]
        .into();
        event.extra = extra;
        event.tags = tags;
        event.request = Some(Request {
            url: Some("https://acekicker.app/ws?tournament_id=1&token=leakme".parse().unwrap()),
            query_string: Some("tournament_id=1&token=leakme".to_owned()),
            cookies: Some("session=deadbeef".to_owned()),
            headers: req_headers,
            data: Some("password=hunter2".to_owned()),
            ..Default::default()
        });
        event.user = Some(User {
            id: Some("42".to_owned()),
            email: Some("bob@example.org".to_owned()),
            ip_address: Some(sentry::protocol::IpAddress::Exact("203.0.113.5".parse().unwrap())),
            username: Some("bob_pii".to_owned()),
            ..Default::default()
        });

        let scrubbed = scrub_sentry_event(event).expect("event returned");
        assert_eq!(
            scrubbed.message.as_deref(),
            Some("auth failure for [REDACTED] with Bearer [REDACTED]")
        );
        assert_eq!(
            scrubbed.exception.values[0].value.as_deref(),
            Some("invalid token=[REDACTED]")
        );
        assert_eq!(
            scrubbed.breadcrumbs.values[0].message.as_deref(),
            Some("GET /ws?token=[REDACTED]")
        );
        assert_eq!(
            scrubbed.breadcrumbs.values[0].data.get("url"),
            Some(&Value::String("https://api.example.com?key=[REDACTED]".to_owned()))
        );
        assert_eq!(
            scrubbed.breadcrumbs.values[0].data.get("secret"),
            Some(&Value::String(REDACTED.to_owned()))
        );
        assert_eq!(
            scrubbed.extra.get("token"),
            Some(&Value::String(REDACTED.to_owned()))
        );
        for key in ["hole_cards", "server_seed", "final_seed", "client_seed", "seed", "deck"] {
            assert_eq!(
                scrubbed.extra.get(key),
                Some(&Value::String(REDACTED.to_owned())),
                "sensitive poker field '{key}' must be redacted"
            );
        }
        assert_eq!(
            scrubbed.extra.get("recent_events"),
            Some(&Value::Array(vec![
                Value::String("connect https://acekicker.app/ws?token=[REDACTED]".to_owned()),
                Value::String("contact [REDACTED]".to_owned()),
            ]))
        );
        assert_eq!(scrubbed.tags.get("platform").map(String::as_str), Some("ios"));
        assert_eq!(scrubbed.tags.get("user_email").map(String::as_str), Some(REDACTED));
        assert_eq!(scrubbed.tags.get("api_key").map(String::as_str), Some(REDACTED));

        let req = scrubbed.request.expect("request kept");
        assert!(req.cookies.is_none());
        assert!(req.query_string.is_none());
        assert_eq!(req.url.as_ref().and_then(|u| u.query()), None);
        assert!(!req.headers.contains_key("Authorization"));
        assert!(!req.headers.contains_key("Cookie"));
        assert!(!req.headers.contains_key("X-Admin-Secret"));
        assert_eq!(req.headers.get("User-Agent").map(String::as_str), Some("AceKicker/1.0"));
        assert_eq!(req.data.as_deref(), Some("password=[REDACTED]"));

        let user = scrubbed.user.expect("user kept");
        assert_eq!(user.id.as_deref(), Some("42"));
        assert!(user.email.is_none());
        assert!(user.ip_address.is_none());
        assert!(user.username.is_none());
    }

    #[test]
    fn scrub_sentry_breadcrumb_redacts_message_and_nested_data() {
        let mut data = BTreeMap::new();
        data.insert("authorization".to_owned(), Value::String("Bearer xyz".to_owned()));
        data.insert("note".to_owned(), Value::String("failed for test@example.com".to_owned()));
        let crumb = Breadcrumb {
            message: Some("Bearer supersecret123".to_owned()),
            data,
            ..Default::default()
        };
        let scrubbed = scrub_sentry_breadcrumb(crumb).expect("breadcrumb returned");
        assert_eq!(scrubbed.message.as_deref(), Some("Bearer [REDACTED]"));
        assert_eq!(
            scrubbed.data.get("authorization"),
            Some(&Value::String(REDACTED.to_owned()))
        );
        assert_eq!(
            scrubbed.data.get("note"),
            Some(&Value::String("failed for [REDACTED]".to_owned()))
        );
    }

    #[test]
    fn scrub_sentry_text_and_keys_redact_phone_and_otp_without_false_positives() {
        for key in ["phone", "phone_number", "e164", "otp", "otp_code", "verification_code"] {
            assert!(is_sensitive_key(key), "expected sensitive key: {key}");
        }

        let raw = "OTP failed for +14155552671 and +919876543210; \
                   phone_number=+442079460958 otp_code=482910 verification_code=999111 \
                   email=alice+12345678@example.com sub=alice+919876543210@example.com \
                   chip_delta=+1000000 large_delta=+10000000";
        let scrubbed = scrub_sentry_text(raw);

        assert!(!scrubbed.contains("4155552671"), "US E.164 leaked: {scrubbed}");
        assert!(!scrubbed.contains("9876543210"), "IN E.164 leaked: {scrubbed}");
        assert!(!scrubbed.contains("442079460958"), "UK E.164 leaked: {scrubbed}");
        assert!(!scrubbed.contains("482910"), "otp_code leaked: {scrubbed}");
        assert!(!scrubbed.contains("999111"), "verification_code leaked: {scrubbed}");
        assert!(!scrubbed.contains("alice+12345678"), "email leaked: {scrubbed}");
        assert!(
            scrubbed.contains("chip_delta=+1000000"),
            "chip delta +1000000 must not be redacted: {scrubbed}"
        );
        assert!(
            scrubbed.contains("large_delta=+10000000"),
            "chip delta +10000000 must not be redacted: {scrubbed}"
        );

        let subaddress = scrub_sentry_text("contact alice+12345678@example.com for support");
        assert_eq!(subaddress, "contact [REDACTED] for support");
    }
}

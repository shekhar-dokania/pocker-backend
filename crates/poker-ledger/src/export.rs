//! CSV and pure-Rust PNG summary card exporters for `poker-ledger`.

use std::fmt::Write as _;
use std::io::Write as _;

use flate2::write::ZlibEncoder;
use flate2::Compression;

use crate::compliance::assert_zero_fiat_copy;
use crate::error::LedgerError;
use crate::types::{Chips, ClubPeriodLedger, PeriodStatus, SessionChipRecord, SignedChips};

/// Maximum number of member rows rendered into a club period PNG export (SEC-11).
pub const MAX_PNG_MEMBER_ROWS: usize = 200;
/// Hard ceiling on PNG image height in pixels (SEC-11).
pub const MAX_PNG_HEIGHT: u32 = 4_600;

/// Exported PNG summary card containing both the valid PNG binary and its canonical text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryCardExport {
    /// Valid PNG image bytes (`IHDR`, `tEXt`, `IDAT`, `IEND`).
    pub png_bytes: Vec<u8>,
    /// Canonical plain-text summary rendered on the card and stored in PNG `tEXt` metadata.
    pub card_text: String,
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
}

/// Formats an unsigned chip count with thousands separators (`5,000`).
#[must_use]
pub fn format_chips_pretty(chips: Chips) -> String {
    format_u64_grouped(chips)
}

/// Formats a signed chip delta with explicit sign and no commas (`+2500`, `-1200`, `0`).
#[must_use]
pub fn format_signed_chips_plain(delta: SignedChips) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        format!("{delta}")
    }
}

/// Formats a signed chip delta with explicit sign and thousands separators (`+2,500`, `-1,200`, `0`).
#[must_use]
pub fn format_signed_chips_pretty(delta: SignedChips) -> String {
    if delta > 0 {
        format!("+{}", format_u64_grouped(delta as u64))
    } else if delta < 0 {
        format!("-{}", format_u64_grouped(delta.unsigned_abs()))
    } else {
        "0".to_owned()
    }
}

fn format_u64_grouped(value: u64) -> String {
    let digits = value.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn escape_csv_field(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_owned()
    }
}

/// Renders a full [`ClubPeriodLedger`] as a Zero-Fiat-compliant CSV document.
pub fn export_club_period_csv(ledger: &ClubPeriodLedger) -> Result<String, LedgerError> {
    let label = match ledger.period.status {
        PeriodStatus::Active => "Club Ledger",
        PeriodStatus::Archived => "Period Archive",
    };
    let status_str = match ledger.period.status {
        PeriodStatus::Active => "Active",
        PeriodStatus::Archived => "Archived",
    };

    let mut csv = String::from(
        "Record Type,Club ID,Period ID,Period Status,User ID,Sessions Attended,Hands Played,Chips In,Chips Out,Manual Adjustments,Net Delta\n",
    );

    for summary in &ledger.member_summaries {
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{},{}",
            escape_csv_field(label),
            summary.club_id,
            summary.period_id,
            status_str,
            summary.user_id,
            summary.sessions_attended,
            summary.hands_played,
            summary.total_chips_in,
            summary.total_chips_out,
            format_signed_chips_plain(summary.manual_adjustment_delta),
            format_signed_chips_plain(summary.net_delta),
        );
    }

    assert_zero_fiat_copy(&csv)?;
    Ok(csv)
}

/// Renders a single [`SessionChipRecord`] as a Zero-Fiat-compliant CSV document.
pub fn export_session_summary_csv(record: &SessionChipRecord) -> Result<String, LedgerError> {
    let mut csv = String::from(
        "Record Type,Club ID,Period ID,Table ID,Session ID,User ID,Hands Played,Chips In,Chips Out,Net Delta,Closed At\n",
    );
    let _ = writeln!(
        csv,
        "Session Summary,{},{},{},{},{},{},{},{},{},{}",
        record.club_id,
        record.period_id,
        record.table_id,
        record.session_id,
        record.user_id,
        record.hands_played,
        record.chips_in,
        record.chips_out,
        format_signed_chips_plain(record.net_delta),
        record.closed_at,
    );

    assert_zero_fiat_copy(&csv)?;
    Ok(csv)
}

/// Renders a full [`ClubPeriodLedger`] as a pure-Rust PNG summary card with embedded `tEXt` metadata.
pub fn export_club_period_png(ledger: &ClubPeriodLedger) -> Result<SummaryCardExport, LedgerError> {
    let title = match ledger.period.status {
        PeriodStatus::Active => "Club Ledger",
        PeriodStatus::Archived => "Period Archive",
    };

    let mut lines = Vec::new();
    lines.push((title.to_owned(), LineTone::Header));
    lines.push((
        format!(
            "Club {} | Period {} ({})",
            ledger.period.club_id,
            ledger.period.period_id,
            match ledger.period.status {
                PeriodStatus::Active => "Active",
                PeriodStatus::Archived => "Archived",
            }
        ),
        LineTone::Muted,
    ));
    lines.push((
        format!(
            "Members: {} | Sessions: {} | Adjustments: {}",
            ledger.member_summaries.len(),
            ledger.sessions.len(),
            ledger.manual_adjustments.len()
        ),
        LineTone::Neutral,
    ));
    lines.push((
        "Member | Chips In | Chips Out | Net Delta".to_owned(),
        LineTone::Header,
    ));

    if ledger.member_summaries.is_empty() {
        lines.push(("No closed sessions in period".to_owned(), LineTone::Muted));
    } else {
        for summary in ledger.member_summaries.iter().take(MAX_PNG_MEMBER_ROWS) {
            let tone = if summary.net_delta > 0 {
                LineTone::Positive
            } else if summary.net_delta < 0 {
                LineTone::Negative
            } else {
                LineTone::Neutral
            };
            lines.push((
                format!(
                    "User {} | In {} | Out {} | Delta {}",
                    summary.user_id,
                    format_chips_pretty(summary.total_chips_in),
                    format_chips_pretty(summary.total_chips_out),
                    format_signed_chips_pretty(summary.net_delta),
                ),
                tone,
            ));
        }
        if ledger.member_summaries.len() > MAX_PNG_MEMBER_ROWS {
            let remaining = ledger.member_summaries.len() - MAX_PNG_MEMBER_ROWS;
            lines.push((
                format!("... and {remaining} more members (use CSV export for full ledger)"),
                LineTone::Muted,
            ));
        }
    }

    render_summary_card_png(title, &lines)
}

/// Renders a single [`SessionChipRecord`] as a pure-Rust PNG summary card with embedded `tEXt` metadata.
pub fn export_session_summary_png(
    record: &SessionChipRecord,
) -> Result<SummaryCardExport, LedgerError> {
    let title = "Session Summary";
    let delta_tone = if record.net_delta > 0 {
        LineTone::Positive
    } else if record.net_delta < 0 {
        LineTone::Negative
    } else {
        LineTone::Neutral
    };

    let lines = vec![
        (title.to_owned(), LineTone::Header),
        (
            format!(
                "Club {} | Table {} | Session {}",
                record.club_id, record.table_id, record.session_id
            ),
            LineTone::Muted,
        ),
        (
            format!(
                "User {} | Hands: {}",
                record.user_id, record.hands_played
            ),
            LineTone::Neutral,
        ),
        (
            format!("Chips In: {}", format_chips_pretty(record.chips_in)),
            LineTone::Neutral,
        ),
        (
            format!("Chips Out: {}", format_chips_pretty(record.chips_out)),
            LineTone::Neutral,
        ),
        (
            format!(
                "Net Delta: {}",
                format_signed_chips_pretty(record.net_delta)
            ),
            delta_tone,
        ),
    ];

    render_summary_card_png(title, &lines)
}

/// Extracts `(keyword, text)` pairs from PNG `tEXt` chunks for verification and inspection.
#[must_use]
pub fn extract_png_text_chunks(png_bytes: &[u8]) -> Vec<(String, String)> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if png_bytes.len() < 8 || &png_bytes[..8] != PNG_SIG {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut pos = 8;
    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type = &png_bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = match data_start.checked_add(len) {
            Some(end) if end + 4 <= png_bytes.len() => end,
            _ => break,
        };
        if chunk_type == b"tEXt" {
            let data = &png_bytes[data_start..data_end];
            if let Some(sep) = data.iter().position(|&b| b == 0) {
                let key = String::from_utf8_lossy(&data[..sep]).into_owned();
                let val = String::from_utf8_lossy(&data[sep + 1..]).into_owned();
                out.push((key, val));
            }
        }
        pos = data_end + 4;
    }
    out
}

#[derive(Debug, Clone, Copy)]
enum LineTone {
    Header,
    Neutral,
    Muted,
    Positive,
    Negative,
}

impl LineTone {
    const fn color(self) -> [u8; 3] {
        match self {
            Self::Header => [242, 208, 120],
            Self::Neutral => [236, 242, 238],
            Self::Muted => [164, 188, 174],
            Self::Positive => [94, 224, 142],
            Self::Negative => [242, 114, 114],
        }
    }
}

fn render_summary_card_png(
    title: &str,
    lines: &[(String, LineTone)],
) -> Result<SummaryCardExport, LedgerError> {
    let card_text = lines
        .iter()
        .map(|(line, _)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert_zero_fiat_copy(&card_text)?;

    let scale: u32 = 2;
    let char_advance = 6 * scale;
    let line_height = 11 * scale;
    let pad_x = 24;
    let pad_y = 20;

    let max_chars = lines
        .iter()
        .map(|(l, _)| l.chars().count() as u32)
        .max()
        .unwrap_or(20)
        .max(28);
    let width = (pad_x * 2 + max_chars * char_advance).max(520);
    let height = (pad_y * 2 + (lines.len() as u32) * line_height)
        .max(160)
        .min(MAX_PNG_HEIGHT);

    let mut pixels = vec![0u8; (width * height * 3) as usize];
    fill_background(&mut pixels, width, height);

    for (idx, (line, tone)) in lines.iter().enumerate() {
        let y = pad_y + (idx as u32) * line_height;
        draw_text(&mut pixels, width, height, pad_x, y, line, scale, tone.color());
    }

    let mut raw_scanlines = Vec::with_capacity(((width * 3 + 1) * height) as usize);
    let row_bytes = (width * 3) as usize;
    for y in 0..height as usize {
        raw_scanlines.push(0); // Filter type 0 (None)
        let start = y * row_bytes;
        raw_scanlines.extend_from_slice(&pixels[start..start + row_bytes]);
    }

    let zlib_payload = zlib_compress(&raw_scanlines)?;

    let mut png = Vec::with_capacity(zlib_payload.len() + 512);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // Bit depth
    ihdr[9] = 2; // Color type: RGB
    ihdr[10] = 0; // Compression method
    ihdr[11] = 0; // Filter method
    ihdr[12] = 0; // Interlace method
    push_png_chunk(&mut png, *b"IHDR", &ihdr);

    push_text_chunk(&mut png, "Title", title);
    push_text_chunk(&mut png, "Description", &card_text);
    push_png_chunk(&mut png, *b"IDAT", &zlib_payload);
    push_png_chunk(&mut png, *b"IEND", &[]);

    Ok(SummaryCardExport {
        png_bytes: png,
        card_text,
        width,
        height,
    })
}

fn fill_background(pixels: &mut [u8], width: u32, height: u32) {
    let bg = [16u8, 36, 26];
    let header_bg = [24u8, 54, 39];
    let border = [201u8, 162, 77];

    for y in 0..height {
        for x in 0..width {
            let color = if x < 3 || x >= width - 3 || y < 3 || y >= height - 3 {
                border
            } else if y < 44 {
                header_bg
            } else {
                bg
            };
            let idx = ((y * width + x) * 3) as usize;
            pixels[idx..idx + 3].copy_from_slice(&color);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    start_x: u32,
    start_y: u32,
    text: &str,
    scale: u32,
    color: [u8; 3],
) {
    let mut cursor_x = start_x;
    for ch in text.chars() {
        let glyph = glyph_5x7(ch);
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..5u32 {
                if (bits >> (4 - col)) & 1 == 1 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = cursor_x + col * scale + sx;
                            let py = start_y + (row as u32) * scale + sy;
                            if px < width && py < height {
                                let idx = ((py * width + px) * 3) as usize;
                                pixels[idx..idx + 3].copy_from_slice(&color);
                            }
                        }
                    }
                }
            }
        }
        cursor_x += 6 * scale;
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'B' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110],
        'C' => [0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110],
        'D' => [0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110],
        'E' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111],
        'F' => [0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000],
        'G' => [0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110],
        'H' => [0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001],
        'I' => [0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        'J' => [0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100],
        'K' => [0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001],
        'L' => [0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111],
        'M' => [0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001],
        'N' => [0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001],
        'O' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'P' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000],
        'Q' => [0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101],
        'R' => [0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001],
        'S' => [0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110],
        'T' => [0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        'U' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
        'V' => [0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100],
        'W' => [0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001],
        'X' => [0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001],
        'Y' => [0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100],
        'Z' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111],
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
        '+' => [0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000],
        '-' => [0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000],
        ':' => [0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000],
        ',' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100, 0b01000],
        '.' => [0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100],
        '|' => [0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100],
        '(' => [0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010],
        ')' => [0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000],
        '/' => [0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000],
        ' ' => [0b00000; 7],
        _ => [0b00000, 0b01110, 0b01010, 0b01110, 0b00000, 0b00000, 0b00000],
    }
}

fn push_text_chunk(out: &mut Vec<u8>, keyword: &str, text: &str) {
    let mut data = Vec::with_capacity(keyword.len() + 1 + text.len());
    data.extend_from_slice(keyword.as_bytes());
    data.push(0);
    data.extend_from_slice(text.as_bytes());
    push_png_chunk(out, *b"tEXt", &data);
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_png(&chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_png(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>, LedgerError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(data)
        .map_err(|e| LedgerError::Storage(format!("png zlib write failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| LedgerError::Storage(format!("png zlib finish failed: {e}")))
}

#[cfg(test)]
mod sec11_tests {
    use super::*;
    use crate::types::{ClubId, LedgerPeriod, MemberPeriodSummary, PeriodId, UserId};

    #[test]
    fn club_period_png_caps_rows_and_compresses_zlib() {
        let summaries = (1..=350u64)
            .map(|uid| MemberPeriodSummary {
                club_id: ClubId(1),
                period_id: PeriodId::new(1),
                user_id: UserId(uid),
                sessions_attended: 1,
                hands_played: 10,
                total_chips_in: 1_000,
                total_chips_out: 1_100,
                manual_adjustment_delta: 0,
                session_net_delta: 100,
                net_delta: 100,
            })
            .collect();
        let ledger = ClubPeriodLedger {
            period: LedgerPeriod {
                club_id: ClubId(1),
                period_id: PeriodId::new(1),
                status: PeriodStatus::Active,
                opened_at: 1,
                closed_at: None,
                retain_until: None,
            },
            member_summaries: summaries,
            sessions: Vec::new(),
            manual_adjustments: Vec::new(),
            stack_adjustments: Vec::new(),
        };

        let card = export_club_period_png(&ledger).expect("png export");
        assert!(card.height <= MAX_PNG_HEIGHT);
        assert!(card.card_text.contains("... and 150 more members"));
        assert!(!card.card_text.contains("User 201 |"));

        let raw_bytes = (card.width as usize) * (card.height as usize) * 3;
        assert!(
            card.png_bytes.len() < raw_bytes / 10,
            "expected compressed PNG ({} B) to be << raw RGB ({} B)",
            card.png_bytes.len(),
            raw_bytes
        );
    }
}

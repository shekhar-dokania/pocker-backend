#!/usr/bin/env python3
"""Cloud-hosted daily AceKicker grievance & Sentry digest.

Designed for GitHub Actions (.github/workflows/daily_grievance_digest.yml).
All external integrations degrade gracefully if a secret is not configured.
"""

from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import smtplib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage


LOOKBACK_HOURS = int(os.environ.get("DIGEST_LOOKBACK_HOURS", "24"))
SENTRY_ORG = os.environ.get("SENTRY_ORG", "ace-kicker").strip()
SENTRY_TOKEN = os.environ.get("SENTRY_AUTH_TOKEN", "").strip()
PROD_DATABASE_URL = os.environ.get("PROD_DATABASE_URL", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

DIGEST_TO_EMAIL = os.environ.get("DIGEST_TO_EMAIL", "").strip()
GMAIL_ADDRESS = os.environ.get("GMAIL_ADDRESS", "").strip()
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
RESEND_FROM = os.environ.get("RESEND_FROM", "AceKicker Digest <onboarding@resend.dev>").strip()


MAX_RCA_ISSUES = int(os.environ.get("DIGEST_MAX_RCA_ISSUES", "10"))
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def _sentry_get_json(url: str, timeout: int = 15) -> object:
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {SENTRY_TOKEN}",
            "Accept": "application/json",
            "User-Agent": "acekicker-daily-digest/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_sentry_issues() -> tuple[list[dict], str | None]:
    if not SENTRY_TOKEN:
        return [], "SENTRY_AUTH_TOKEN not configured (skipped)"
    query = urllib.parse.urlencode(
        {"query": f"is:unresolved lastSeen:-{LOOKBACK_HOURS}h", "limit": "50"}
    )
    url = f"https://sentry.io/api/0/organizations/{SENTRY_ORG}/issues/?{query}"
    try:
        data = _sentry_get_json(url, timeout=20)
        return (data if isinstance(data, list) else []), None
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300]
        return [], f"Sentry HTTP {exc.code}: {body}"
    except Exception as exc:
        return [], f"Sentry fetch failed: {exc}"


def _extract_event_context(event: dict, issue: dict) -> dict:
    culprit = str(issue.get("culprit") or event.get("culprit") or "").strip()
    message = str(event.get("message") or "").strip()
    exception_summary = ""
    frames_out: list[str] = []

    for entry in event.get("entries") or []:
        if entry.get("type") == "exception":
            values = (entry.get("data") or {}).get("values") or []
            if values:
                exc = values[-1]
                etype = str(exc.get("type") or "").strip()
                eval_ = str(exc.get("value") or "").strip()
                if etype or eval_:
                    exception_summary = f"{etype}: {eval_}".strip(": ")
                raw_frames = ((exc.get("stacktrace") or {}).get("frames") or [])
                in_app = [f for f in raw_frames if f.get("inApp")]
                chosen = (in_app or raw_frames)[-6:]
                for f in reversed(chosen):
                    fn = f.get("function") or "?"
                    filename = f.get("filename") or f.get("absPath") or f.get("module") or "?"
                    lineno = f.get("lineNo")
                    loc = f"{filename}:{lineno}" if lineno else str(filename)
                    frames_out.append(f"{fn} ({loc})")
            break
        if entry.get("type") == "message" and not message:
            message = str((entry.get("data") or {}).get("formatted") or "").strip()

    wanted_tags = {"environment", "release", "os", "device", "platform", "level"}
    tags: dict[str, str] = {}
    for tag in event.get("tags") or []:
        k = str(tag.get("key") or "")
        v = str(tag.get("value") or "")
        if k in wanted_tags and v and k not in tags:
            tags[k] = v
    if "release" not in tags and event.get("release"):
        rel = event.get("release")
        if isinstance(rel, dict) and rel.get("version"):
            tags["release"] = str(rel["version"])
        elif isinstance(rel, str):
            tags["release"] = rel

    return {
        "culprit": culprit,
        "exception": exception_summary,
        "message": message[:300],
        "frames": frames_out,
        "tags": tags,
    }


def enrich_sentry_issues_with_context(issues: list[dict]) -> dict[str, dict]:
    if not SENTRY_TOKEN or not issues:
        return {}
    ordered = sorted(issues, key=lambda i: SEVERITY_ORDER.index(classify_sentry_level(i)))
    contexts: dict[str, dict] = {}
    for issue in ordered[:MAX_RCA_ISSUES]:
        issue_id = str(issue.get("id") or "").strip()
        short_id = str(issue.get("shortId") or issue_id)
        if not issue_id:
            continue
        url = f"https://sentry.io/api/0/issues/{urllib.parse.quote(issue_id)}/events/latest/"
        try:
            event = _sentry_get_json(url, timeout=12)
            if isinstance(event, dict):
                contexts[short_id] = _extract_event_context(event, issue)
        except Exception as exc:
            contexts[short_id] = {"culprit": str(issue.get("culprit") or ""), "error": str(exc)[:160]}
    return contexts


def fetch_grievance_tickets() -> tuple[list[dict], str | None]:
    if not PROD_DATABASE_URL:
        return [], "PROD_DATABASE_URL not configured (skipped)"
    try:
        import psycopg  # type: ignore
    except ImportError:
        return [], "psycopg not installed (skipped)"

    cutoff_secs = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=LOOKBACK_HOURS)).timestamp())
    sql = """
        SELECT ticket_id, user_id, category, subject, description, status, created_at_secs
        FROM grievance_tickets
        WHERE created_at_secs >= %s
        ORDER BY created_at_secs DESC
        LIMIT 100
    """
    try:
        with psycopg.connect(PROD_DATABASE_URL, connect_timeout=15) as conn:
            with conn.cursor() as cur:
                cur.execute("SET default_transaction_read_only = on")
                cur.execute(sql, (cutoff_secs,))
                cols = [d.name for d in cur.description]
                rows = [dict(zip(cols, row)) for row in cur.fetchall()]
        return rows, None
    except Exception as exc:
        return [], f"Postgres fetch failed: {exc}"


def classify_sentry_level(issue: dict) -> str:
    level = (issue.get("level") or "").lower()
    if level in ("fatal", "critical"):
        return "CRITICAL"
    if level == "error":
        return "HIGH"
    if level == "warning":
        return "MEDIUM"
    return "LOW"


def build_markdown(
    issues: list[dict],
    sentry_err: str | None,
    tickets: list[dict],
    db_err: str | None,
    contexts: dict[str, dict] | None = None,
    rca_by_issue: dict[str, dict] | None = None,
) -> str:
    contexts = contexts or {}
    rca_by_issue = rca_by_issue or {}
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        f"# AceKicker Daily Grievance & Sentry Digest ({now_str})",
        "",
        f"Lookback window: last **{LOOKBACK_HOURS}h**",
        "",
    ]

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for issue in issues:
        counts[classify_sentry_level(issue)] += 1

    lines += [
        "## Summary",
        f"- **Grievance tickets:** {len(tickets)}" + (f" *(note: {db_err})*" if db_err else ""),
        f"- **Unresolved Sentry issues:** {len(issues)}" + (f" *(note: {sentry_err})*" if sentry_err else ""),
        f"  - CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']}",
        "",
    ]

    lines.append("## Grievance Tickets")
    if db_err:
        lines.append(f"_{db_err}_")
    elif not tickets:
        lines.append("No new grievance tickets in the last 24 hours.")
    else:
        for t in tickets:
            created = dt.datetime.fromtimestamp(int(t["created_at_secs"]), tz=dt.timezone.utc).strftime(
                "%Y-%m-%d %H:%M UTC"
            )
            desc = (t.get("description") or "").replace("\n", " ").strip()
            if len(desc) > 280:
                desc = desc[:277] + "..."
            lines += [
                f"- **#{t['ticket_id']} [{t['category']}] {t['subject']}** (`{t['status']}`, user `{t['user_id']}`, {created})",
                f"  - {desc}",
            ]
    lines.append("")

    lines.append("## Sentry Issues & RCA")
    if sentry_err:
        lines.append(f"_{sentry_err}_")
    elif not issues:
        lines.append("No unresolved Sentry issues active in the last 24 hours.")
    else:
        for issue in sorted(issues, key=lambda i: SEVERITY_ORDER.index(classify_sentry_level(i))):
            sev = classify_sentry_level(issue)
            short_id = str(issue.get("shortId") or issue.get("id"))
            title = issue.get("title") or "(untitled)"
            count = issue.get("count", "?")
            permalink = issue.get("permalink") or ""
            link = f"[{short_id}]({permalink})" if permalink else short_id
            event_label = "1 event" if str(count) == "1" else f"{count} events"
            lines.append(f"- **[{sev}]** {link}: {title} ({event_label})")
            ctx = contexts.get(short_id) or {}
            if ctx.get("culprit"):
                lines.append(f"  - Culprit: `{ctx['culprit']}`")
            if ctx.get("exception"):
                lines.append(f"  - Exception: `{ctx['exception']}`")
            if ctx.get("tags"):
                tag_str = ", ".join(f"{k}={v}" for k, v in ctx["tags"].items())
                lines.append(f"  - Context: {tag_str}")
            if ctx.get("frames"):
                lines.append(f"  - Top frame: `{ctx['frames'][0]}`")
            rca = rca_by_issue.get(short_id) or {}
            if rca.get("rca"):
                lines.append(f"  - **RCA:** {rca['rca']}")
            if rca.get("fix"):
                lines.append(f"  - **Suggested Fix:** {rca['fix']}")
    lines.append("")
    return "\n".join(lines)


SEV_COLORS = {
    "CRITICAL": ("#991b1b", "#fee2e2"),
    "HIGH": ("#9a3412", "#ffedd5"),
    "MEDIUM": ("#92400e", "#fef3c7"),
    "LOW": ("#1e40af", "#dbeafe"),
}


def _sev_badge(sev: str) -> str:
    fg, bg = SEV_COLORS.get(sev, ("#374151", "#f3f4f6"))
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        f'font-size:11px;font-weight:700;letter-spacing:0.03em;color:{fg};'
        f'background:{bg};">{html.escape(sev)}</span>'
    )


def _format_ai_summary_html(summary_md: str) -> str:
    items: list[str] = []
    for raw in summary_md.splitlines():
        line = raw.strip()
        if not line:
            continue
        line = re.sub(r"^[-*•]\s+", "", line)
        escaped = html.escape(line)
        escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
        escaped = re.sub(r"`(.+?)`", r'<code style="background:#eef2ff;padding:1px 4px;border-radius:4px;font-size:12px;">\1</code>', escaped)
        items.append(f'<li style="margin:0 0 6px 0;line-height:1.5;">{escaped}</li>')
    if not items:
        return ""
    return (
        '<div style="background:#f5f3ff;border:1px solid #ddd6fe;border-radius:10px;'
        'padding:14px 16px;margin:0 0 20px 0;">'
        '<div style="font-size:12px;font-weight:700;text-transform:uppercase;'
        'letter-spacing:0.05em;color:#5b21b6;margin:0 0 8px 0;">AI Triage Summary</div>'
        f'<ul style="margin:0;padding-left:18px;color:#1f2937;font-size:14px;">{"".join(items)}</ul>'
        "</div>"
    )


def build_html(
    issues: list[dict],
    sentry_err: str | None,
    tickets: list[dict],
    db_err: str | None,
    ai_summary: str | None = None,
    contexts: dict[str, dict] | None = None,
    rca_by_issue: dict[str, dict] | None = None,
    rca_note: str | None = None,
) -> str:
    contexts = contexts or {}
    rca_by_issue = rca_by_issue or {}
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for issue in issues:
        counts[classify_sentry_level(issue)] += 1

    ai_block = _format_ai_summary_html(ai_summary) if ai_summary else ""
    if not ai_block and rca_note:
        ai_block = (
            '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;'
            'padding:10px 14px;margin:0 0 18px 0;font-size:12px;color:#475569;line-height:1.45;">'
            f'{html.escape(rca_note)}'
            "</div>"
        )

    if db_err:
        tickets_html = f'<p style="margin:0;color:#6b7280;font-style:italic;font-size:14px;">{html.escape(db_err)}</p>'
    elif not tickets:
        tickets_html = '<p style="margin:0;color:#6b7280;font-size:14px;">No new grievance tickets in the last 24 hours.</p>'
    else:
        rows = []
        for t in tickets:
            created = dt.datetime.fromtimestamp(int(t["created_at_secs"]), tz=dt.timezone.utc).strftime(
                "%Y-%m-%d %H:%M UTC"
            )
            desc = (t.get("description") or "").replace("\n", " ").strip()
            if len(desc) > 280:
                desc = desc[:277] + "..."
            rows.append(
                '<div style="border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px;margin:0 0 10px 0;background:#ffffff;">'
                '<div style="margin:0 0 4px 0;font-size:14px;font-weight:600;color:#111827;">'
                f'#{html.escape(str(t["ticket_id"]))} '
                f'<span style="display:inline-block;padding:1px 7px;border-radius:6px;background:#f3f4f6;color:#374151;font-size:11px;font-weight:600;">{html.escape(str(t["category"]))}</span> '
                f'{html.escape(str(t["subject"]))}'
                "</div>"
                '<div style="font-size:12px;color:#6b7280;margin:0 0 6px 0;">'
                f'Status: <strong>{html.escape(str(t["status"]))}</strong> &middot; '
                f'User: <code style="font-size:11px;">{html.escape(str(t["user_id"]))}</code> &middot; {created}'
                "</div>"
                f'<div style="font-size:13px;color:#374151;line-height:1.45;">{html.escape(desc)}</div>'
                "</div>"
            )
        tickets_html = "".join(rows)

    if sentry_err:
        sentry_html = f'<p style="margin:0;color:#6b7280;font-style:italic;font-size:14px;">{html.escape(sentry_err)}</p>'
    elif not issues:
        sentry_html = '<p style="margin:0;color:#6b7280;font-size:14px;">No unresolved Sentry issues active in the last 24 hours.</p>'
    else:
        cards = []
        ordered = sorted(issues, key=lambda i: SEVERITY_ORDER.index(classify_sentry_level(i)))
        for issue in ordered:
            sev = classify_sentry_level(issue)
            short_id = str(issue.get("shortId") or issue.get("id") or "")
            title = str(issue.get("title") or "(untitled)")
            count = str(issue.get("count", "?"))
            event_label = "1 event" if count == "1" else f"{count} events"
            permalink = issue.get("permalink") or ""
            id_html = (
                f'<a href="{html.escape(permalink, quote=True)}" '
                f'style="color:#2563eb;font-weight:700;text-decoration:none;">{html.escape(short_id)}</a>'
                if permalink
                else f"<strong>{html.escape(short_id)}</strong>"
            )
            ctx = contexts.get(short_id) or {}
            rca = rca_by_issue.get(short_id) or {}

            meta_bits = []
            if ctx.get("culprit"):
                meta_bits.append(f'<span><strong>Culprit:</strong> <code>{html.escape(ctx["culprit"])}</code></span>')
            tags = ctx.get("tags") or {}
            if tags:
                tag_chips = " ".join(
                    f'<span style="display:inline-block;padding:1px 6px;border-radius:4px;background:#f1f5f9;color:#475569;font-size:11px;">{html.escape(k)}={html.escape(v)}</span>'
                    for k, v in tags.items()
                )
                meta_bits.append(tag_chips)

            ctx_html = ""
            if meta_bits or ctx.get("exception") or ctx.get("frames"):
                parts = []
                if meta_bits:
                    parts.append(f'<div style="font-size:12px;color:#475569;margin-top:6px;line-height:1.6;">{" &nbsp; ".join(meta_bits)}</div>')
                if ctx.get("exception"):
                    parts.append(
                        f'<div style="margin-top:6px;font-size:12px;color:#7f1d1d;background:#fef2f2;padding:6px 8px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-word;">'
                        f'{html.escape(ctx["exception"][:260])}</div>'
                    )
                if ctx.get("frames"):
                    frame_lines = "<br/>".join(html.escape(f) for f in ctx["frames"][:3])
                    parts.append(
                        f'<div style="margin-top:6px;font-size:11px;color:#334155;background:#f8fafc;border:1px solid #e2e8f0;padding:6px 8px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.5;word-break:break-word;">'
                        f'{frame_lines}</div>'
                    )
                ctx_html = "".join(parts)

            rca_html = ""
            if rca.get("rca") or rca.get("fix"):
                rca_rows = []
                if rca.get("rca"):
                    rca_rows.append(
                        f'<div style="font-size:12.5px;color:#1e293b;line-height:1.45;">'
                        f'<strong style="color:#4338ca;">Likely RCA:</strong> {html.escape(str(rca["rca"]))}</div>'
                    )
                if rca.get("fix"):
                    rca_rows.append(
                        f'<div style="font-size:12.5px;color:#14532d;line-height:1.45;margin-top:4px;">'
                        f'<strong style="color:#15803d;">Suggested Fix:</strong> {html.escape(str(rca["fix"]))}</div>'
                    )
                rca_html = (
                    '<div style="margin-top:8px;padding:8px 10px;background:#eef2ff;border-left:3px solid #6366f1;border-radius:4px;">'
                    + "".join(rca_rows)
                    + "</div>"
                )

            cards.append(
                '<div style="border:1px solid #e5e7eb;border-radius:10px;padding:12px 14px;margin:0 0 10px 0;background:#ffffff;">'
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0">'
                '<tr>'
                f'<td style="vertical-align:top;">{_sev_badge(sev)} &nbsp;{id_html}</td>'
                f'<td style="vertical-align:top;text-align:right;font-size:12px;color:#6b7280;white-space:nowrap;">{html.escape(event_label)}</td>'
                '</tr>'
                '</table>'
                f'<div style="font-size:13.5px;font-weight:600;color:#111827;margin-top:6px;line-height:1.4;">{html.escape(title)}</div>'
                f'{ctx_html}'
                f'{rca_html}'
                '</div>'
            )
        sentry_html = "".join(cards)

    sev_pills = " &nbsp; ".join(
        f'{_sev_badge(level)} <span style="font-size:13px;font-weight:600;color:#111827;">{counts[level]}</span>'
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    return f"""<!doctype html>
<html>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111827;">
  <div style="max-width:640px;margin:0 auto;padding:24px 16px;">
    <div style="background:#ffffff;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden;">
      <div style="background:#0f172a;color:#ffffff;padding:20px 24px;">
        <div style="font-size:18px;font-weight:700;letter-spacing:-0.01em;">AceKicker Daily Digest</div>
        <div style="font-size:12px;color:#94a3b8;margin-top:4px;">{html.escape(now_str)} &middot; Lookback: last {LOOKBACK_HOURS}h</div>
      </div>
      <div style="padding:20px 24px;">
        {ai_block}
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 16px 0;border-collapse:separate;border-spacing:8px 0;">
          <tr>
            <td style="width:50%;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;">
              <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;color:#64748b;">Grievance Tickets</div>
              <div style="font-size:24px;font-weight:700;color:#0f172a;margin-top:2px;">{len(tickets)}</div>
            </td>
            <td style="width:50%;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;">
              <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;color:#64748b;">Unresolved Sentry Issues</div>
              <div style="font-size:24px;font-weight:700;color:#0f172a;margin-top:2px;">{len(issues)}</div>
            </td>
          </tr>
        </table>
        <div style="margin:0 0 22px 0;padding:10px 12px;background:#f8fafc;border-radius:8px;line-height:1.8;">
          {sev_pills}
        </div>

        <h2 style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 10px 0;padding-bottom:6px;border-bottom:1px solid #e5e7eb;">Grievance Tickets</h2>
        <div style="margin:0 0 22px 0;">{tickets_html}</div>

        <h2 style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 10px 0;padding-bottom:6px;border-bottom:1px solid #e5e7eb;">Sentry Issues</h2>
        <div>{sentry_html}</div>
      </div>
      <div style="background:#f8fafc;border-top:1px solid #e5e7eb;padding:12px 24px;font-size:11px;color:#64748b;">
        Automated daily report from AceKicker Cloud Digest (Neon Production + Sentry)
      </div>
    </div>
  </div>
</body>
</html>"""


GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "").strip()


def _discover_gemini_models() -> list[str]:
    if GEMINI_MODEL:
        return [GEMINI_MODEL]
    fallback = ["gemini-flash-latest", "gemini-2.5-flash", "gemini-2.0-flash"]
    url = "https://generativelanguage.googleapis.com/v1beta/models"
    req = urllib.request.Request(
        url,
        headers={
            "x-goog-api-key": GEMINI_API_KEY,
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        models = data.get("models") or []
    except Exception as exc:
        print(f"Gemini model discovery failed, using fallback list: {exc}", file=sys.stderr)
        return fallback

    skip_tokens = ("image", "audio", "tts", "embedding", "live", "native", "computer", "robotics", "veo", "imagen", "gemma")
    candidates: list[tuple[tuple[int, int, int, int], str]] = []
    for m in models:
        methods = m.get("supportedGenerationMethods") or []
        if "generateContent" not in methods:
            continue
        raw_name = str(m.get("name") or "")
        model_id = raw_name.removeprefix("models/")
        low = model_id.lower()
        if "gemini" not in low or "flash" not in low:
            continue
        if any(tok in low for tok in skip_tokens):
            continue
        is_preview = 1 if ("preview" in low or "exp" in low) else 0
        is_lite = 1 if "lite" in low else 0
        match = re.search(r"gemini-(\d+)(?:\.(\d+))?", low)
        if match:
            major = int(match.group(1))
            minor = int(match.group(2) or 0)
            score = (major, minor, 0 if not is_lite else -1, 0 if not is_preview else -1)
        elif low == "gemini-flash-latest":
            score = (999, 0, 0, 0)
        else:
            score = (0, 0, -is_lite, -is_preview)
        candidates.append((score, model_id))

    candidates.sort(key=lambda item: item[0], reverse=True)
    ordered = [mid for _, mid in candidates[:5]]
    return ordered or fallback


def maybe_generate_rca_with_gemini(
    issues: list[dict],
    tickets: list[dict],
    contexts: dict[str, dict],
) -> tuple[str | None, dict[str, dict], str | None]:
    if not GEMINI_API_KEY:
        return (
            None,
            {},
            "Stacktrace and event context are shown below. Add the GEMINI_API_KEY repository secret to enable automated AI root-cause analysis (RCA) and suggested fixes.",
        )
    if not issues and not tickets:
        return None, {}, None

    ordered = sorted(issues, key=lambda i: SEVERITY_ORDER.index(classify_sentry_level(i)))
    issue_payload = []
    for issue in ordered[:MAX_RCA_ISSUES]:
        short_id = str(issue.get("shortId") or issue.get("id") or "")
        ctx = contexts.get(short_id) or {}
        issue_payload.append(
            {
                "id": short_id,
                "severity": classify_sentry_level(issue),
                "title": issue.get("title") or "(untitled)",
                "events": issue.get("count", "?"),
                "culprit": ctx.get("culprit", ""),
                "exception": ctx.get("exception", ""),
                "message": ctx.get("message", ""),
                "top_frames": (ctx.get("frames") or [])[:5],
                "tags": ctx.get("tags") or {},
            }
        )

    ticket_payload = [
        {
            "ticket_id": t.get("ticket_id"),
            "category": t.get("category"),
            "subject": t.get("subject"),
            "description": (t.get("description") or "")[:300],
        }
        for t in tickets[:20]
    ]

    prompt = (
        "You are an SRE/engineering lead triaging daily issues for AceKicker (Rust poker backend, Swift iOS, Kotlin Android).\n"
        "Analyze the Sentry issues and grievance tickets below and return STRICT JSON matching this schema:\n"
        '{"summary_bullets": ["..."], "issues": {"<ISSUE_ID>": {"rca": "1-2 concise sentences explaining the most likely root cause based strictly on the provided title, exception, frames, and tags", "fix": "1-2 concise, concrete engineering next steps or fixes"}}}\n'
        "Rules: Do not invent file paths or facts not supported by the data. Keep each bullet/field crisp and actionable. Max 4 summary_bullets.\n\n"
        f"SENTRY_ISSUES:\n{json.dumps(issue_payload, ensure_ascii=False)}\n\n"
        f"GRIEVANCE_TICKETS:\n{json.dumps(ticket_payload, ensure_ascii=False)}"
    )

    payload = json.dumps(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
        }
    ).encode("utf-8")

    last_err = "No compatible Gemini Flash model found."
    for model_id in _discover_gemini_models():
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{urllib.parse.quote(model_id)}:generateContent"
        )
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": GEMINI_API_KEY,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=35) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            raw_text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            parsed = json.loads(raw_text)
            bullets = [str(b).strip() for b in (parsed.get("summary_bullets") or []) if str(b).strip()]
            summary_md = "\n".join(f"- {b}" for b in bullets) if bullets else None
            rca_map = parsed.get("issues") if isinstance(parsed.get("issues"), dict) else {}
            print(f"Gemini RCA succeeded using model: {model_id}")
            return summary_md, rca_map, None
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:260]
            last_err = f"{model_id} HTTP {exc.code}: {body}"
            print(f"Gemini attempt failed ({last_err})", file=sys.stderr)
            if exc.code in (404, 400):
                continue
            break
        except Exception as exc:
            last_err = f"{model_id}: {exc}"
            print(f"Gemini RCA skipped ({last_err})", file=sys.stderr)
            break

    print(f"Gemini RCA skipped: {last_err}", file=sys.stderr)
    return None, {}, f"AI RCA skipped ({last_err})."


def send_email(subject: str, body_md: str, body_html: str) -> str:
    if not DIGEST_TO_EMAIL:
        print(
            "Warning: DIGEST_TO_EMAIL is not configured; skipping email delivery.",
            file=sys.stderr,
        )
        return "Email delivery skipped (DIGEST_TO_EMAIL not configured)"

    if RESEND_API_KEY:
        payload = json.dumps(
            {
                "from": RESEND_FROM,
                "to": [DIGEST_TO_EMAIL],
                "subject": subject,
                "html": body_html,
                "text": body_md,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=payload,
            headers={
                "Authorization": f"Bearer {RESEND_API_KEY}",
                "Content-Type": "application/json",
                "User-Agent": "acekicker-daily-digest/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"Resend HTTP {resp.status}")
        return f"Sent HTML email via Resend to {DIGEST_TO_EMAIL}"

    if GMAIL_ADDRESS and GMAIL_APP_PASSWORD:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = GMAIL_ADDRESS
        msg["To"] = DIGEST_TO_EMAIL
        msg.set_content(body_md)
        msg.add_alternative(body_html, subtype="html")
        ctx = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx, timeout=20) as smtp:
            smtp.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            smtp.send_message(msg)
        return f"Sent HTML email via Gmail SMTP to {DIGEST_TO_EMAIL}"

    return "Email delivery skipped (neither RESEND_API_KEY nor GMAIL_ADDRESS/GMAIL_APP_PASSWORD configured)"


def main() -> int:
    issues, sentry_err = fetch_sentry_issues()
    contexts = enrich_sentry_issues_with_context(issues)
    tickets, db_err = fetch_grievance_tickets()
    ai_summary, rca_by_issue, rca_note = maybe_generate_rca_with_gemini(issues, tickets, contexts)
    digest_md = build_markdown(
        issues,
        sentry_err,
        tickets,
        db_err,
        contexts=contexts,
        rca_by_issue=rca_by_issue,
    )
    full_md = f"## AI Triage Summary\n{ai_summary}\n\n---\n\n{digest_md}" if ai_summary else digest_md
    digest_html = build_html(
        issues,
        sentry_err,
        tickets,
        db_err,
        ai_summary=ai_summary,
        contexts=contexts,
        rca_by_issue=rca_by_issue,
        rca_note=rca_note,
    )

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(full_md + "\n")

    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    subject = f"[AceKicker] Daily Grievance & Sentry Digest — {today}"
    status = send_email(subject, full_md, digest_html)
    print(status)
    print(full_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

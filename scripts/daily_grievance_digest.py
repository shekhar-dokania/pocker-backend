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

DIGEST_TO_EMAIL = os.environ.get("DIGEST_TO_EMAIL", "shekhar.pesit@gmail.com").strip()
GMAIL_ADDRESS = os.environ.get("GMAIL_ADDRESS", "").strip()
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
RESEND_FROM = os.environ.get("RESEND_FROM", "AceKicker Digest <onboarding@resend.dev>").strip()


def fetch_sentry_issues() -> tuple[list[dict], str | None]:
    if not SENTRY_TOKEN:
        return [], "SENTRY_AUTH_TOKEN not configured (skipped)"
    query = urllib.parse.urlencode(
        {"query": f"is:unresolved lastSeen:-{LOOKBACK_HOURS}h", "limit": "50"}
    )
    url = f"https://sentry.io/api/0/organizations/{SENTRY_ORG}/issues/?{query}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {SENTRY_TOKEN}",
            "Accept": "application/json",
            "User-Agent": "acekicker-daily-digest/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8")), None
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300]
        return [], f"Sentry HTTP {exc.code}: {body}"
    except Exception as exc:
        return [], f"Sentry fetch failed: {exc}"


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
) -> str:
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

    lines.append("## Sentry Issues")
    if sentry_err:
        lines.append(f"_{sentry_err}_")
    elif not issues:
        lines.append("No unresolved Sentry issues active in the last 24 hours.")
    else:
        for issue in sorted(issues, key=lambda i: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(classify_sentry_level(i))):
            sev = classify_sentry_level(issue)
            short_id = issue.get("shortId") or issue.get("id")
            title = issue.get("title") or "(untitled)"
            count = issue.get("count", "?")
            permalink = issue.get("permalink") or ""
            link = f"[{short_id}]({permalink})" if permalink else str(short_id)
            event_label = "1 event" if str(count) == "1" else f"{count} events"
            lines.append(f"- **[{sev}]** {link}: {title} ({event_label})")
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
) -> str:
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for issue in issues:
        counts[classify_sentry_level(issue)] += 1

    ai_block = _format_ai_summary_html(ai_summary) if ai_summary else ""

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
        rows = []
        ordered = sorted(issues, key=lambda i: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(classify_sentry_level(i)))
        for issue in ordered:
            sev = classify_sentry_level(issue)
            short_id = str(issue.get("shortId") or issue.get("id") or "")
            title = str(issue.get("title") or "(untitled)")
            count = str(issue.get("count", "?"))
            event_label = "1 event" if count == "1" else f"{count} events"
            permalink = issue.get("permalink") or ""
            id_html = (
                f'<a href="{html.escape(permalink, quote=True)}" '
                f'style="color:#2563eb;font-weight:600;text-decoration:none;">{html.escape(short_id)}</a>'
                if permalink
                else f"<strong>{html.escape(short_id)}</strong>"
            )
            rows.append(
                '<tr>'
                f'<td style="padding:10px 8px 10px 0;vertical-align:top;white-space:nowrap;border-bottom:1px solid #f3f4f6;">{_sev_badge(sev)}</td>'
                f'<td style="padding:10px 8px;vertical-align:top;border-bottom:1px solid #f3f4f6;font-size:13px;color:#111827;line-height:1.45;">'
                f'{id_html} &mdash; {html.escape(title)}</td>'
                f'<td style="padding:10px 0 10px 8px;vertical-align:top;white-space:nowrap;text-align:right;border-bottom:1px solid #f3f4f6;font-size:12px;color:#6b7280;">{html.escape(event_label)}</td>'
                '</tr>'
            )
        sentry_html = (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            f'style="border-collapse:collapse;">{"".join(rows)}</table>'
        )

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


def maybe_summarize_with_gemini(markdown: str) -> str | None:
    if not GEMINI_API_KEY:
        return None
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
    )
    prompt = (
        "Write a concise 3-5 bullet executive triage summary highlighting the most urgent "
        "issues and recommended next steps from this digest. Do not invent facts.\n\n"
        + markdown
    )
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        summary = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        if summary:
            return summary
    except Exception as exc:
        print(f"Gemini summary skipped: {exc}", file=sys.stderr)
    return None


def send_email(subject: str, body_md: str, body_html: str) -> str:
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
    tickets, db_err = fetch_grievance_tickets()
    digest_md = build_markdown(issues, sentry_err, tickets, db_err)
    ai_summary = maybe_summarize_with_gemini(digest_md)
    full_md = f"## AI Triage Summary\n{ai_summary}\n\n---\n\n{digest_md}" if ai_summary else digest_md
    digest_html = build_html(issues, sentry_err, tickets, db_err, ai_summary=ai_summary)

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

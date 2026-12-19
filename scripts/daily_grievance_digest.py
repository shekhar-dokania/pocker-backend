#!/usr/bin/env python3
"""Cloud-hosted daily AceKicker grievance & Sentry digest.

Designed for GitHub Actions (.github/workflows/daily_grievance_digest.yml).
All external integrations degrade gracefully if a secret is not configured.
"""

from __future__ import annotations

import datetime as dt
import json
import os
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
            lines.append(f"- **[{sev}]** {link}: {title} ({count} events)")
    lines.append("")
    return "\n".join(lines)


def maybe_summarize_with_gemini(markdown: str) -> str:
    if not GEMINI_API_KEY:
        return markdown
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
            return f"## AI Triage Summary\n{summary}\n\n---\n\n{markdown}"
    except Exception as exc:
        print(f"Gemini summary skipped: {exc}", file=sys.stderr)
    return markdown


def send_email(subject: str, body_md: str) -> str:
    if RESEND_API_KEY:
        payload = json.dumps(
            {
                "from": RESEND_FROM,
                "to": [DIGEST_TO_EMAIL],
                "subject": subject,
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
        return f"Sent via Resend to {DIGEST_TO_EMAIL}"

    if GMAIL_ADDRESS and GMAIL_APP_PASSWORD:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = GMAIL_ADDRESS
        msg["To"] = DIGEST_TO_EMAIL
        msg.set_content(body_md)
        ctx = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx, timeout=20) as smtp:
            smtp.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            smtp.send_message(msg)
        return f"Sent via Gmail SMTP to {DIGEST_TO_EMAIL}"

    return "Email delivery skipped (neither RESEND_API_KEY nor GMAIL_ADDRESS/GMAIL_APP_PASSWORD configured)"


def main() -> int:
    issues, sentry_err = fetch_sentry_issues()
    tickets, db_err = fetch_grievance_tickets()
    digest = build_markdown(issues, sentry_err, tickets, db_err)
    digest = maybe_summarize_with_gemini(digest)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(digest + "\n")

    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    subject = f"[AceKicker] Daily Grievance & Sentry Digest — {today}"
    status = send_email(subject, digest)
    print(status)
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

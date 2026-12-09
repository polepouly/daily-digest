"""Push the digest to Slack / Discord / Telegram / email. Each channel is enabled by its env vars."""
from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage

import requests

from .render import SECTION_META, SEVERITY_META

log = logging.getLogger(__name__)


def _short_text(digest: dict, link: str | None, max_items: int = 8) -> str:
    """Compact plain-text/markdown version: headline + the most important items."""
    lines = [f"*{digest['headline']}*", "", digest["intro"], ""]
    count = 0
    for s in digest["sections"]:
        if count >= max_items:
            break
        icon, label = SECTION_META[s["id"]]
        lines.append(f"{icon} *{label}*")
        for it in s["items"][:3]:
            if count >= max_items:
                break
            sev = SEVERITY_META[it["severity"]][0]
            lines.append(f"{sev} {it['title']} — <{it['links'][0]['url']}|{it['links'][0]['source']}>")
            count += 1
        lines.append("")
    if link:
        lines.append(f"👉 Digest complet : {link}")
    return "\n".join(lines).strip()


def to_slack(text: str) -> None:
    url = os.environ.get("SLACK_WEBHOOK_URL")
    if url:
        requests.post(url, json={"text": text, "unfurl_links": False}, timeout=20).raise_for_status()
        log.info("sent to Slack")


def to_discord(text: str) -> None:
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    if url:
        # Discord markdown: **bold**, [label](url); max 2000 chars
        import re
        body = re.sub(r"<([^|>]+)\|([^>]+)>", r"[\2](<\1>)", text).replace("*", "**")
        requests.post(url, json={"content": body[:1990]}, timeout=20).raise_for_status()
        log.info("sent to Discord")


def to_telegram(text: str) -> None:
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if token and chat:
        import re
        body = re.sub(r"<([^|>]+)\|([^>]+)>", r"\2: \1", text).replace("*", "")
        requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      json={"chat_id": chat, "text": body[:4000], "disable_web_page_preview": True},
                      timeout=20).raise_for_status()
        log.info("sent to Telegram")


def to_email(subject: str, html: str, text: str) -> None:
    host, to = os.environ.get("SMTP_HOST"), os.environ.get("MAIL_TO")
    if not (host and to):
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER", "digest@localhost")
    msg["To"] = to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    port = int(os.environ.get("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=30) as smtp:
        smtp.starttls()
        if os.environ.get("SMTP_USER"):
            smtp.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
        smtp.send_message(msg)
    log.info("sent email to %s", to)


def send_all(digest: dict, config: dict, slug: str, html: str, markdown: str) -> None:
    base = config.get("site_url", "").rstrip("/")
    link = f"{base}/d/{slug}.html" if base else None
    text = _short_text(digest, link)
    for fn in (to_slack, to_discord, to_telegram):
        try:
            fn(text)
        except requests.RequestException as exc:
            log.error("%s failed: %s", fn.__name__, exc)
    try:
        to_email(f"{config.get('title', 'Digest')} — {digest['headline']}", html, markdown)
    except (smtplib.SMTPException, OSError) as exc:
        log.error("email failed: %s", exc)

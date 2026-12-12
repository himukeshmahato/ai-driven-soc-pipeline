"""This file sends alerts to me.

Alert can go to Discord, Telegram, or Gmail. All three are optional.
I can use one, two, all three, or none. If I use none, the alert is
only written in the server log file.

Each channel works alone. If Discord fails, Telegram and Gmail can
still work. One broken channel must never break the full system.
"""

import logging
import smtplib
from email.message import EmailMessage

import requests

from .config import env

log = logging.getLogger("soc.alerts")

SEVERITY_EMOJI = {
    "Low": "🟢",
    "Medium": "🟡",
    "High": "🟠",
    "Critical": "🔴",
}

# We send alert only for these three. Low is too small. If we alert
# for every small thing, I will stop reading alerts one day.
ALERT_SEVERITIES = {"Medium", "High", "Critical"}


def configured_channels():
    """Which alert channels are ready? We check the .env values."""
    channels = []
    if env("DISCORD_WEBHOOK_URL"):
        channels.append("discord")
    if env("TELEGRAM_BOT_TOKEN") and env("TELEGRAM_CHAT_ID"):
        channels.append("telegram")
    if env("SMTP_USER") and env("SMTP_APP_PASSWORD") and env("ALERT_EMAIL_TO"):
        channels.append("email")
    return channels


def format_alert(incident):
    """Make one simple report text. All channels send the same text."""
    severity = incident.get("severity") or "Low"
    emoji = SEVERITY_EMOJI.get(severity, "⚪")
    abuse = incident.get("abuse_score")
    abuse_text = f"{abuse}/100" if abuse is not None else "unknown"
    location = ", ".join(
        part for part in [incident.get("country"), incident.get("isp")] if part
    ) or "unknown"

    lines = [
        f"{emoji} SOC alert — {severity} severity",
        "",
        f"Attack: {incident.get('attack_type') or 'Suspicious request'}",
        f"Intent: {incident.get('intent') or 'Unknown'}",
        f"MITRE ATT&CK: {incident.get('mitre_id') or '-'} "
        f"{incident.get('mitre_name') or ''}".rstrip(),
        "",
        f"Source IP: {incident.get('ip') or 'unknown'} ({location})",
        f"AbuseIPDB score: {abuse_text}",
        f"Request: {incident.get('method') or 'GET'} {incident.get('path') or '/'} "
        f"-> {incident.get('status')}",
        f"User agent: {(incident.get('user_agent') or '-')[:200]}",
        f"Matched rules: {', '.join(incident.get('matched_rules') or []) or '-'}",
        "",
        f"Summary: {incident.get('summary') or '-'}",
        f"Recommended action: {incident.get('recommended_action') or '-'}",
        f"(triage: {incident.get('triage_source') or 'rules'}, "
        f"confidence: {incident.get('confidence')})",
    ]
    return "\n".join(lines)


def _send_discord(text):
    """Send the report to my Discord channel by webhook."""
    response = requests.post(
        env("DISCORD_WEBHOOK_URL"),
        json={"content": text[:1900]},  # Discord message limit is 2000 letters
        timeout=10,
    )
    response.raise_for_status()


def _send_telegram(text):
    """Send the report to Telegram by my bot."""
    response = requests.post(
        f"https://api.telegram.org/bot{env('TELEGRAM_BOT_TOKEN')}/sendMessage",
        json={"chat_id": env("TELEGRAM_CHAT_ID"), "text": text[:4000]},
        timeout=10,
    )
    response.raise_for_status()


def _send_email(incident, text):
    """Send the report by Gmail."""
    message = EmailMessage()
    message["Subject"] = (
        f"[SOC {incident.get('severity')}] {incident.get('attack_type')} "
        f"from {incident.get('ip')}"
    )
    message["From"] = env("SMTP_USER")
    message["To"] = env("ALERT_EMAIL_TO")
    message.set_content(text)

    # For Gmail we use an App Password. It is not my normal password.
    # Google gives this special password only for apps like this.
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as smtp:
        smtp.login(env("SMTP_USER"), env("SMTP_APP_PASSWORD"))
        smtp.send_message(message)


def send_alerts(incident):
    """Send alert on every ready channel.

    Return the list of channels that worked. For Low severity, or if
    no channel is ready, return empty list. The alert text still goes
    in the server log, so I can see it later.
    """
    if incident.get("severity") not in ALERT_SEVERITIES:
        return []

    text = format_alert(incident)
    channels = configured_channels()
    if not channels:
        log.warning("SOC alert (no alert channel configured):\n%s", text)
        return []

    senders = {
        "discord": lambda: _send_discord(text),
        "telegram": lambda: _send_telegram(text),
        "email": lambda: _send_email(incident, text),
    }

    sent = []
    for channel in channels:
        try:
            senders[channel]()
            sent.append(channel)
            log.info("SOC alert sent via %s", channel)
        except Exception as exc:
            log.warning("SOC alert via %s failed: %s", channel, exc)
    return sent

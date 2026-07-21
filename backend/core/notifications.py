"""
RedForge — Notification Engine
Send scan completion notifications via Slack, Telegram, Discord, or generic webhooks.
"""

import logging
import json
from typing import Any

import httpx

logger = logging.getLogger("redforge.notifications")


class NotificationEngine:
    """
    Multi-channel notification engine.
    Supports: Slack, Telegram, Discord, Generic Webhook.
    """

    def __init__(self):
        self._channels: list[dict] = []

    def add_slack(self, webhook_url: str):
        """Add a Slack incoming webhook."""
        self._channels.append({"type": "slack", "url": webhook_url})

    def add_telegram(self, bot_token: str, chat_id: str):
        """Add a Telegram bot notification channel."""
        self._channels.append({
            "type": "telegram",
            "bot_token": bot_token,
            "chat_id": chat_id,
        })

    def add_discord(self, webhook_url: str):
        """Add a Discord webhook."""
        self._channels.append({"type": "discord", "url": webhook_url})

    def add_webhook(self, url: str, headers: dict | None = None):
        """Add a generic webhook endpoint."""
        self._channels.append({"type": "webhook", "url": url, "headers": headers or {}})

    def configure_from_env(self):
        """Auto-configure channels from environment variables."""
        import os
        if os.getenv("SLACK_WEBHOOK_URL"):
            self.add_slack(os.getenv("SLACK_WEBHOOK_URL"))
            logger.info("Slack notifications enabled")

        if os.getenv("TELEGRAM_BOT_TOKEN") and os.getenv("TELEGRAM_CHAT_ID"):
            self.add_telegram(os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID"))
            logger.info("Telegram notifications enabled")

        if os.getenv("DISCORD_WEBHOOK_URL"):
            self.add_discord(os.getenv("DISCORD_WEBHOOK_URL"))
            logger.info("Discord notifications enabled")

        if os.getenv("NOTIFICATION_WEBHOOK_URL"):
            self.add_webhook(os.getenv("NOTIFICATION_WEBHOOK_URL"))
            logger.info("Generic webhook notifications enabled")

    async def notify_scan_completed(self, scan_data: dict):
        """Send scan completion notification to all configured channels."""
        if not self._channels:
            return

        target = scan_data.get("target", "Unknown")
        status = scan_data.get("status", "completed").upper()
        total_findings = scan_data.get("total_findings", 0)
        duration = scan_data.get("duration_seconds", 0)
        job_id = scan_data.get("job_id", "?")

        # Count by severity from findings if available
        findings = scan_data.get("findings_detail", [])
        sev_counts = {}
        for f in findings:
            s = f.get("severity", "info")
            sev_counts[s] = sev_counts.get(s, 0) + 1

        for channel in self._channels:
            try:
                await self._send(channel, target, status, total_findings, duration, job_id, sev_counts)
            except Exception as e:
                logger.error("Failed to send %s notification: %s", channel["type"], e)

    async def _send(self, channel: dict, target: str, status: str, findings: int,
                    duration: float, job_id: str, sev_counts: dict):
        """Route notification to the correct channel handler."""
        ch_type = channel["type"]
        if ch_type == "slack":
            await self._send_slack(channel["url"], target, status, findings, duration, sev_counts)
        elif ch_type == "telegram":
            await self._send_telegram(channel["bot_token"], channel["chat_id"],
                                      target, status, findings, duration, sev_counts)
        elif ch_type == "discord":
            await self._send_discord(channel["url"], target, status, findings, duration, sev_counts)
        elif ch_type == "webhook":
            await self._send_webhook(channel["url"], channel.get("headers", {}),
                                     target, status, findings, duration, job_id, sev_counts)

    async def _send_slack(self, url: str, target: str, status: str, findings: int,
                          duration: float, sev_counts: dict):
        """Send Slack notification via incoming webhook."""
        emoji = "✅" if findings == 0 else "🔴"
        sev_line = " | ".join(f"{s.upper()}: {c}" for s, c in sorted(sev_counts.items())) or "None"

        payload = {
            "text": f"{emoji} RedForge Scan {status}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"🔴 RedForge — Scan {status}"}
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Target:*\n{target}"},
                        {"type": "mrkdwn", "text": f"*Findings:*\n{findings}"},
                        {"type": "mrkdwn", "text": f"*Duration:*\n{duration:.0f}s"},
                        {"type": "mrkdwn", "text": f"*Severity:*\n{sev_line}"},
                    ]
                }
            ]
        }

        async with httpx.AsyncClient() as client:
            await client.post(url, json=payload, timeout=10)
        logger.info("Slack notification sent for %s", target)

    async def _send_telegram(self, bot_token: str, chat_id: str, target: str,
                             status: str, findings: int, duration: float, sev_counts: dict):
        """Send Telegram notification via Bot API."""
        sev_line = "\n".join(f"  • {s.upper()}: {c}" for s, c in sorted(sev_counts.items())) or "  None"
        emoji = "✅" if findings == 0 else "🔴"

        text = (
            f"{emoji} *RedForge Scan {status}*\n\n"
            f"🎯 Target: `{target}`\n"
            f"📊 Findings: *{findings}*\n"
            f"⏱ Duration: {duration:.0f}s\n\n"
            f"📋 Severity breakdown:\n{sev_line}"
        )

        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        async with httpx.AsyncClient() as client:
            await client.post(url, json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "Markdown",
            }, timeout=10)
        logger.info("Telegram notification sent for %s", target)

    async def _send_discord(self, url: str, target: str, status: str, findings: int,
                            duration: float, sev_counts: dict):
        """Send Discord notification via webhook."""
        color = 0xFF2D55 if findings > 0 else 0x00E5FF
        sev_line = " | ".join(f"{s.upper()}: {c}" for s, c in sorted(sev_counts.items())) or "None"

        payload = {
            "embeds": [{
                "title": f"🔴 RedForge — Scan {status}",
                "color": color,
                "fields": [
                    {"name": "Target", "value": target, "inline": True},
                    {"name": "Findings", "value": str(findings), "inline": True},
                    {"name": "Duration", "value": f"{duration:.0f}s", "inline": True},
                    {"name": "Severity", "value": sev_line, "inline": False},
                ],
            }]
        }

        async with httpx.AsyncClient() as client:
            await client.post(url, json=payload, timeout=10)
        logger.info("Discord notification sent for %s", target)

    async def _send_webhook(self, url: str, headers: dict, target: str, status: str,
                            findings: int, duration: float, job_id: str, sev_counts: dict):
        """Send generic webhook POST with JSON payload."""
        payload = {
            "event": "scan_completed",
            "source": "RedForge",
            "target": target,
            "status": status,
            "findings_count": findings,
            "duration_seconds": duration,
            "job_id": job_id,
            "severity_breakdown": sev_counts,
        }

        async with httpx.AsyncClient() as client:
            await client.post(url, json=payload, headers=headers, timeout=10)
        logger.info("Webhook notification sent for %s", target)


# Singleton
notification_engine = NotificationEngine()

from __future__ import annotations

from typing import Any

import httpx

from app.config import settings
from app.http_client import request_with_retries
from app.models import Vulnerability


TELEGRAM_API_URL = "https://api.telegram.org"


def clean_text(value: Any, max_len: int = 700) -> str:
    if value is None:
        return "N/A"

    text = str(value).replace("\n", " ").replace("\r", " ").strip()

    if len(text) > max_len:
        text = text[:max_len].rstrip() + "..."

    return text


def format_datetime(value: Any) -> str:
    if value is None:
        return "N/A"

    try:
        return value.isoformat()
    except Exception:
        return str(value)


def get_reference_urls(vuln: Vulnerability, limit: int = 5) -> list[str]:
    refs = vuln.references or []
    urls: list[str] = []

    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict) and ref.get("url"):
                urls.append(str(ref["url"]))
            elif isinstance(ref, str):
                urls.append(ref)

    unique: list[str] = []
    seen: set[str] = set()

    for url in urls:
        if url not in seen:
            unique.append(url)
            seen.add(url)

    return unique[:limit]


def get_exploit_reference_urls(vuln: Vulnerability, limit: int = 3) -> list[str]:
    refs = vuln.exploit_references or []
    urls: list[str] = []

    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict) and ref.get("url"):
                urls.append(str(ref["url"]))
            elif isinstance(ref, str):
                urls.append(ref)

    unique: list[str] = []
    seen: set[str] = set()

    for url in urls:
        if url not in seen:
            unique.append(url)
            seen.add(url)

    return unique[:limit]


def get_priority_icon(severity: str | None) -> str:
    sev = (severity or "UNKNOWN").upper()

    if sev == "CRITICAL":
        return "[CRITICAL]"
    if sev == "HIGH":
        return "[HIGH]"
    if sev == "MEDIUM":
        return "[MEDIUM]"
    if sev == "LOW":
        return "[LOW]"

    return "[UNKNOWN]"


def build_vulnerability_message(vuln: Vulnerability) -> str:
    severity = vuln.severity or "UNKNOWN"
    score = vuln.cvss_score if vuln.cvss_score is not None else "N/A"
    vector = vuln.cvss_vector or "N/A"

    exploit_status = "YES" if getattr(vuln, "exploit_available", False) else "NO"

    icon = get_priority_icon(severity)

    title = clean_text(vuln.title, 350)

    description = clean_text(vuln.description_ai or vuln.description_raw, 1000)
    recommendation = clean_text(vuln.recommendation_ai, 800)

    published = format_datetime(vuln.published_at)
    updated = format_datetime(vuln.updated_at)

    refs = get_reference_urls(vuln)
    exploit_refs = get_exploit_reference_urls(vuln)

    lines = [
        f"{icon} New vulnerability",
        "",
        f"ID: {vuln.vuln_id}",
        f"Source: {vuln.source}",
        f"Severity: {severity}",
        f"CVSS: {score}",
        f"Public exploit: {exploit_status}",
        f"Vector: {vector}",
        "",
        f"Title: {title}",
        "",
        f"Description: {description}",
    ]

    if recommendation and recommendation != "N/A":
        lines.extend(
            [
                "",
                f"Recommendation: {recommendation}",
            ]
        )

    lines.extend(
        [
            "",
            f"Published: {published}",
            f"Updated: {updated}",
        ]
    )

    if exploit_refs:
        lines.append("")
        lines.append("Exploit/PoC references:")

        for url in exploit_refs:
            lines.append(f"- {url}")

    if refs:
        lines.append("")
        lines.append("Links:")

        for url in refs:
            lines.append(f"- {url}")

    message = "\n".join(lines)

    if len(message) > 3900:
        message = message[:3900].rstrip() + "\n\n...[truncated]"

    return message


async def send_telegram_message(text: str) -> bool:
    chat_ids = settings.effective_telegram_chat_ids

    if not settings.telegram_bot_token or not chat_ids:
        return False

    url = f"{TELEGRAM_API_URL}/bot{settings.telegram_bot_token}/sendMessage"

    client_kwargs: dict[str, Any] = {
        "timeout": 30.0,
    }

    if settings.tg_proxy:
        client_kwargs["proxy"] = settings.tg_proxy

    success_count = 0

    async with httpx.AsyncClient(**client_kwargs) as client:
        for chat_id in chat_ids:
            payload = {
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": True,
            }

            try:
                response = await request_with_retries(
                    client,
                    "POST",
                    url,
                    data=payload,
                    retries=3,
                    base_delay=1.0,
                    max_delay=30.0,
                )

                data = response.json()

                if data.get("ok"):
                    success_count += 1

            except Exception:
                continue

    return success_count > 0


async def send_vulnerability_to_telegram(vuln: Vulnerability) -> bool:
    message = build_vulnerability_message(vuln)
    return await send_telegram_message(message)

from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import settings
from app.http_client import request_with_retries
from app.models import Vulnerability


def safe_text(value: Any, max_len: int = 4000) -> str:
    if value is None:
        return ""

    text = str(value).strip()

    if len(text) > max_len:
        text = text[:max_len].rstrip() + "..."

    return text


def get_references(vuln: Vulnerability, limit: int = 8) -> list[str]:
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


def get_affected_summary(vuln: Vulnerability, limit: int = 10) -> list[dict[str, Any]]:
    affected = vuln.affected or []

    if not isinstance(affected, list):
        return []

    result: list[dict[str, Any]] = []

    for item in affected[:limit]:
        if isinstance(item, dict):
            result.append(item)

    return result


def build_llm_payload(vuln: Vulnerability) -> dict[str, Any]:
    return {
        "source": vuln.source,
        "vuln_id": vuln.vuln_id,
        "title": vuln.title,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
        "cvss_vector": vuln.cvss_vector,
        "published_at": vuln.published_at.isoformat() if vuln.published_at else None,
        "updated_at": vuln.updated_at.isoformat() if vuln.updated_at else None,
        "description_raw": safe_text(vuln.description_raw, 5000),
        "affected": get_affected_summary(vuln),
        "references": get_references(vuln),
    }


def normalize_ai_analysis(data: dict[str, Any]) -> dict[str, str]:
    def get_str(key: str, default: str = "Информации недостаточно.") -> str:
        value = data.get(key)

        if value is None:
            return default

        if isinstance(value, (dict, list)):
            return json.dumps(value, ensure_ascii=False)

        value = str(value).strip()

        return value if value else default

    return {
        "summary_ru": get_str("summary_ru"),
        "technical_details_ru": get_str("technical_details_ru"),
        "risk_ru": get_str("risk_ru"),
        "recommendation_ru": get_str("recommendation_ru"),
        "priority_ru": get_str("priority_ru", "неизвестно"),
        "telegram_summary_ru": get_str("telegram_summary_ru"),
    }


def extract_json_object(text: str) -> dict[str, Any]:
    text = text.strip()

    if not text:
        raise ValueError("LLM response is empty")

    text = text.replace("```json", "")
    text = text.replace("```JSON", "")
    text = text.replace("```", "")
    text = text.strip()

    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass

    decoder = json.JSONDecoder()

    for i, char in enumerate(text):
        if char != "{":
            continue

        try:
            data, _end = decoder.raw_decode(text[i:])
            if isinstance(data, dict):
                return data
        except Exception:
            continue

    start = text.find("{")

    if start == -1:
        raise ValueError(
            f"LLM response does not contain JSON object. Raw response: {text[:1000]}"
        )

    depth = 0
    in_string = False
    escape = False

    for pos in range(start, len(text)):
        ch = text[pos]

        if escape:
            escape = False
            continue

        if ch == "\\":
            escape = True
            continue

        if ch == '"':
            in_string = not in_string
            continue

        if in_string:
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1

            if depth == 0:
                candidate = text[start : pos + 1]
                try:
                    data = json.loads(candidate)
                    if isinstance(data, dict):
                        return data
                except Exception:
                    break

    raise ValueError(
        f"LLM response does not contain valid JSON object. Raw response: {text[:1000]}"
    )


def build_system_prompt() -> str:
    return """
/no_think
Ты — AI vulnerability analyst.

Критическое правило:
Верни только один валидный JSON-объект.
Не пиши рассуждения.
Не пиши пояснения до JSON.
Не пиши пояснения после JSON.
Не используй markdown.
Не используй ```json.
JSON должен начинаться с { и заканчиваться }.

Твоя задача:
Проанализировать CVE/advisory и написать краткое, понятное описание на русском языке.

Верни JSON строго такой структуры:
{
  "summary_ru": "краткое описание уязвимости на русском",
  "technical_details_ru": "технические детали простыми словами",
  "risk_ru": "какой риск для системы или бизнеса",
  "recommendation_ru": "что сделать для устранения или снижения риска",
  "priority_ru": "низкий|средний|высокий|критический|неизвестно",
  "telegram_summary_ru": "короткое сообщение для Telegram на русском"
}

Правила:
- Не выдумывай факты, которых нет во входных данных.
- Если данных недостаточно, прямо напиши, что информации недостаточно.
- Все значения JSON должны быть строками.
- Не добавляй ссылки в текст ответа, ссылки будут добавлены отдельно.
- Не делай слишком длинный ответ.
""".strip()


async def call_llm(request_body: dict[str, Any]) -> dict[str, Any]:
    url = settings.local_llm_base_url.rstrip("/") + "/chat/completions"

    headers = {
        "Content-Type": "application/json",
    }

    if settings.local_llm_api_key:
        headers["Authorization"] = f"Bearer {settings.local_llm_api_key}"

    async with httpx.AsyncClient(timeout=180.0) as client:
        response = await request_with_retries(
            client,
            "POST",
            url,
            headers=headers,
            json=request_body,
            retries=2,
            base_delay=2.0,
            max_delay=20.0,
            allowed_status_codes={400, 422},
        )

        if response.status_code in (400, 422) and "response_format" in request_body:
            fallback_body = dict(request_body)
            fallback_body.pop("response_format", None)

            response = await request_with_retries(
                client,
                "POST",
                url,
                headers=headers,
                json=fallback_body,
                retries=2,
                base_delay=2.0,
                max_delay=20.0,
            )

        return response.json()


async def analyze_vulnerability_with_llm(vuln: Vulnerability) -> dict[str, str]:
    payload = build_llm_payload(vuln)

    user_prompt = {
        "task": "Analyze this vulnerability and return one strict JSON object in Russian",
        "vulnerability": payload,
    }

    request_body = {
        "model": settings.local_llm_model,
        "messages": [
            {
                "role": "system",
                "content": build_system_prompt(),
            },
            {
                "role": "user",
                "content": json.dumps(user_prompt, ensure_ascii=False),
            },
        ],
        "temperature": 0.0,
        "max_tokens": 2000,
        "response_format": {"type": "json_object"},
    }

    data = await call_llm(request_body)

    try:
        content = data["choices"][0]["message"]["content"]
    except Exception as exc:
        raise ValueError(f"Unexpected LLM response format: {data}") from exc

    raw_json = extract_json_object(content)

    return normalize_ai_analysis(raw_json)

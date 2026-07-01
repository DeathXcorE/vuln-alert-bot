from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from random import uniform
from typing import Any

import httpx


logger = logging.getLogger("vuln-checker-http")


RETRY_STATUS_CODES = {408, 425, 429, 500, 502, 503, 504}


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None

    try:
        seconds = float(value)
        return max(seconds, 0.0)
    except ValueError:
        pass

    try:
        retry_at = parsedate_to_datetime(value)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        delay = (retry_at - datetime.now(timezone.utc)).total_seconds()
        return max(delay, 0.0)
    except Exception:
        return None


def retry_delay(
    attempt: int,
    response: httpx.Response | None = None,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
) -> float:
    if response is not None:
        retry_after = parse_retry_after(response.headers.get("Retry-After"))
        if retry_after is not None:
            return min(retry_after, max_delay)

    delay = min(base_delay * (2 ** attempt), max_delay)
    return delay + uniform(0.0, 0.25)


async def request_with_retries(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
    allowed_status_codes: set[int] | None = None,
    **kwargs: Any,
) -> httpx.Response:
    last_exc: Exception | None = None

    for attempt in range(retries + 1):
        response: httpx.Response | None = None

        try:
            response = await client.request(method, url, **kwargs)

            if allowed_status_codes and response.status_code in allowed_status_codes:
                return response

            if response.status_code not in RETRY_STATUS_CODES:
                response.raise_for_status()
                return response

            if attempt >= retries:
                response.raise_for_status()

        except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
            last_exc = exc

            if attempt >= retries:
                raise

        delay = retry_delay(attempt, response, base_delay, max_delay)

        logger.warning(
            "HTTP retry scheduled method=%s url=%s attempt=%s delay=%.2fs status=%s error=%s",
            method,
            url,
            attempt + 1,
            delay,
            response.status_code if response is not None else None,
            repr(last_exc) if last_exc else None,
        )

        await asyncio.sleep(delay)

    if last_exc is not None:
        raise last_exc

    raise RuntimeError(f"HTTP request failed without response: {method} {url}")

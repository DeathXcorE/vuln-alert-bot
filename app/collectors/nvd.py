from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.exploit_detector import detect_public_exploit
from app.http_client import request_with_retries


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def iso_nvd(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None

    try:
        if value.endswith("Z"):
            value = value.replace("Z", "+00:00")

        if "+" not in value and value.count(":") >= 2:
            value = value + "+00:00"

        return datetime.fromisoformat(value)
    except Exception:
        return None


def pick_english_description(cve: dict[str, Any]) -> str | None:
    descriptions = cve.get("descriptions") or []

    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value")

    if descriptions:
        return descriptions[0].get("value")

    return None


def extract_cvss(cve: dict[str, Any]) -> tuple[str | None, float | None, str | None]:
    metrics = cve.get("metrics") or {}

    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []

        if not items:
            continue

        metric = items[0]
        cvss_data = metric.get("cvssData") or {}

        severity = (
            cvss_data.get("baseSeverity")
            or metric.get("baseSeverity")
            or metric.get("severity")
        )

        score = cvss_data.get("baseScore")
        vector = cvss_data.get("vectorString")

        try:
            score = float(score) if score is not None else None
        except Exception:
            score = None

        return severity, score, vector

    return None, None, None


def extract_references(cve: dict[str, Any]) -> list[dict[str, Any]]:
    refs_raw = cve.get("references") or []
    result = []

    if isinstance(refs_raw, list):
        refs = refs_raw
    elif isinstance(refs_raw, dict):
        refs = refs_raw.get("referenceData") or []
    else:
        refs = []

    for ref in refs:
        if not isinstance(ref, dict):
            continue

        result.append(
            {
                "url": ref.get("url"),
                "source": ref.get("source"),
                "tags": ref.get("tags") or [],
            }
        )

    return result


def extract_affected(cve: dict[str, Any]) -> list[dict[str, Any]]:
    configurations = cve.get("configurations") or []
    affected = []

    def walk_nodes(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")

                if criteria:
                    affected.append(
                        {
                            "criteria": criteria,
                            "vulnerable": match.get("vulnerable"),
                            "versionStartIncluding": match.get("versionStartIncluding"),
                            "versionStartExcluding": match.get("versionStartExcluding"),
                            "versionEndIncluding": match.get("versionEndIncluding"),
                            "versionEndExcluding": match.get("versionEndExcluding"),
                        }
                    )

            child_nodes = node.get("nodes") or []

            if child_nodes:
                walk_nodes(child_nodes)

    for config in configurations:
        if isinstance(config, dict):
            walk_nodes(config.get("nodes") or [])

    return affected


def normalize_nvd_item(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve") or {}

    cve_id = cve.get("id")
    description = pick_english_description(cve)
    severity, cvss_score, cvss_vector = extract_cvss(cve)

    references = extract_references(cve)
    exploit_available, exploit_references = detect_public_exploit(references)

    return {
        "source": "NVD",
        "vuln_id": cve_id,
        "title": cve_id,
        "description_raw": description,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "published_at": parse_datetime(cve.get("published")),
        "updated_at": parse_datetime(cve.get("lastModified")),
        "references": references,
        "affected": extract_affected(cve),
        "exploit_available": exploit_available,
        "exploit_references": exploit_references,
        "raw_data": item,
    }


async def fetch_nvd_recent(
    api_key: str | None = None,
    hours: float = 2,
    results_per_page: int = 100,
    max_pages: int = 5,
) -> list[dict[str, Any]]:
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)

    headers = {
        "User-Agent": "ai-vulnerability-checker/0.1",
    }

    if api_key:
        headers["apiKey"] = api_key

    all_items: list[dict[str, Any]] = []
    start_index = 0

    async with httpx.AsyncClient(timeout=60.0, headers=headers) as client:
        for _page in range(max_pages):
            params = {
                "lastModStartDate": iso_nvd(start),
                "lastModEndDate": iso_nvd(end),
                "resultsPerPage": results_per_page,
                "startIndex": start_index,
            }

            response = await request_with_retries(
                client,
                "GET",
                NVD_API_URL,
                params=params,
                retries=4,
                base_delay=2.0,
                max_delay=60.0,
            )

            data = response.json()

            vulnerabilities = data.get("vulnerabilities") or []
            total_results = int(data.get("totalResults") or 0)

            for item in vulnerabilities:
                normalized = normalize_nvd_item(item)

                if normalized.get("vuln_id"):
                    all_items.append(normalized)

            start_index += results_per_page

            if start_index >= total_results:
                break

            if not vulnerabilities:
                break

    return all_items

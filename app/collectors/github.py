from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.exploit_detector import detect_public_exploit
from app.http_client import request_with_retries


GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None

    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return None


def normalize_severity(value: str | None) -> str | None:
    if not value:
        return None

    return value.upper()


def extract_cvss(advisory: dict[str, Any]) -> tuple[float | None, str | None]:
    cvss = advisory.get("cvss") or {}

    if not isinstance(cvss, dict):
        return None, None

    score = cvss.get("score")
    vector = cvss.get("vector_string")

    try:
        score = float(score) if score is not None else None
    except Exception:
        score = None

    return score, vector


def extract_references(advisory: dict[str, Any]) -> list[dict[str, Any]]:
    result = []

    html_url = advisory.get("html_url")
    api_url = advisory.get("url")

    if html_url:
        result.append(
            {
                "url": html_url,
                "source": "GitHub Advisory",
                "tags": ["advisory"],
            }
        )

    if api_url:
        result.append(
            {
                "url": api_url,
                "source": "GitHub API",
                "tags": ["api"],
            }
        )

    identifiers = advisory.get("identifiers") or []

    if isinstance(identifiers, list):
        for identifier in identifiers:
            if not isinstance(identifier, dict):
                continue

            value = identifier.get("value")
            id_type = identifier.get("type")

            if id_type == "CVE" and value:
                result.append(
                    {
                        "url": f"https://nvd.nist.gov/vuln/detail/{value}",
                        "source": "NVD",
                        "tags": ["cve"],
                    }
                )

    references = advisory.get("references") or []

    if isinstance(references, list):
        for ref in references:
            if isinstance(ref, str):
                result.append(
                    {
                        "url": ref,
                        "source": "Reference",
                        "tags": [],
                    }
                )

            elif isinstance(ref, dict):
                result.append(
                    {
                        "url": ref.get("url"),
                        "source": ref.get("source") or "Reference",
                        "tags": ref.get("tags") or [],
                    }
                )

    return result


def extract_first_patched_version(value: Any) -> str | None:
    if value is None:
        return None

    if isinstance(value, dict):
        return value.get("identifier") or value.get("name") or value.get("version")

    if isinstance(value, str):
        return value

    return None


def extract_affected(advisory: dict[str, Any]) -> list[dict[str, Any]]:
    affected = []

    vulnerabilities = advisory.get("vulnerabilities") or []

    if not isinstance(vulnerabilities, list):
        return affected

    for vuln in vulnerabilities:
        if not isinstance(vuln, dict):
            continue

        package = vuln.get("package") or {}

        if not isinstance(package, dict):
            package = {}

        first_patched = extract_first_patched_version(
            vuln.get("first_patched_version")
        )

        affected.append(
            {
                "ecosystem": package.get("ecosystem"),
                "package_name": package.get("name"),
                "vulnerable_version_range": vuln.get("vulnerable_version_range"),
                "first_patched_version": first_patched,
                "vulnerable_functions": vuln.get("vulnerable_functions") or [],
            }
        )

    return affected


def pick_cve_id(advisory: dict[str, Any]) -> str | None:
    identifiers = advisory.get("identifiers") or []

    if not isinstance(identifiers, list):
        return None

    for identifier in identifiers:
        if not isinstance(identifier, dict):
            continue

        if identifier.get("type") == "CVE" and identifier.get("value"):
            return identifier["value"]

    return None


def normalize_github_item(advisory: dict[str, Any]) -> dict[str, Any]:
    ghsa_id = advisory.get("ghsa_id")
    cve_id = pick_cve_id(advisory)

    vuln_id = cve_id or ghsa_id

    cvss_score, cvss_vector = extract_cvss(advisory)

    title = advisory.get("summary") or advisory.get("ghsa_id")

    references = extract_references(advisory)
    exploit_available, exploit_references = detect_public_exploit(references)

    return {
        "source": "GITHUB",
        "vuln_id": vuln_id,
        "title": title,
        "description_raw": advisory.get("description"),
        "severity": normalize_severity(advisory.get("severity")),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "published_at": parse_datetime(advisory.get("published_at")),
        "updated_at": parse_datetime(advisory.get("updated_at")),
        "references": references,
        "affected": extract_affected(advisory),
        "exploit_available": exploit_available,
        "exploit_references": exploit_references,
        "raw_data": advisory,
    }


async def fetch_github_recent(
    token: str | None = None,
    hours: float = 2,
    per_page: int = 100,
    max_pages: int = 5,
) -> list[dict[str, Any]]:
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)

    start_str = start.strftime("%Y-%m-%dT%H:%M:%SZ")

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ai-vulnerability-checker/0.1",
    }

    if token:
        headers["Authorization"] = f"Bearer {token}"

    all_items: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=60.0, headers=headers) as client:
        for page in range(1, max_pages + 1):
            params = {
                "per_page": per_page,
                "page": page,
                "sort": "updated",
                "direction": "desc",
                "updated": f">={start_str}",
            }

            response = await request_with_retries(
                client,
                "GET",
                GITHUB_ADVISORIES_URL,
                params=params,
                retries=4,
                base_delay=2.0,
                max_delay=60.0,
            )

            data = response.json()

            if not data:
                break

            if not isinstance(data, list):
                break

            for advisory in data:
                if not isinstance(advisory, dict):
                    continue

                normalized = normalize_github_item(advisory)

                if normalized.get("vuln_id"):
                    all_items.append(normalized)

    return all_items

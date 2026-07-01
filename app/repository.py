from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.db import AsyncSessionLocal
from app.models import Vulnerability


def build_change_signature_from_obj(obj: Vulnerability) -> tuple:
    return (
        obj.title,
        obj.description_raw,
        obj.severity,
        obj.cvss_score,
        obj.cvss_vector,
        obj.published_at,
        obj.updated_at,
        obj.references,
        obj.affected,
        obj.exploit_available,
        obj.exploit_references,
    )


def build_change_signature_from_data(data: dict[str, Any]) -> tuple:
    return (
        data.get("title"),
        data.get("description_raw"),
        data.get("severity"),
        data.get("cvss_score"),
        data.get("cvss_vector"),
        data.get("published_at"),
        data.get("updated_at"),
        data.get("references"),
        data.get("affected"),
        bool(data.get("exploit_available", False)),
        data.get("exploit_references"),
    )


async def upsert_vulnerability(data: dict[str, Any]) -> tuple[Vulnerability, bool]:
    obj, is_new, _is_changed = await upsert_vulnerability_with_status(data)
    return obj, is_new


async def upsert_vulnerability_with_status(
    data: dict[str, Any],
) -> tuple[Vulnerability, bool, bool]:
    """
    Возвращает:
    - объект Vulnerability
    - True, если запись новая
    - True, если существующая запись реально изменилась
    """
    source = data["source"]
    vuln_id = data["vuln_id"]

    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Vulnerability).where(
                Vulnerability.source == source,
                Vulnerability.vuln_id == vuln_id,
            )
        )
        obj = result.scalar_one_or_none()

        is_new = obj is None
        is_changed = False

        if obj is None:
            obj = Vulnerability(source=source, vuln_id=vuln_id)
            session.add(obj)
            is_changed = True
        else:
            old_signature = build_change_signature_from_obj(obj)
            new_signature = build_change_signature_from_data(data)
            is_changed = old_signature != new_signature

        obj.title = data.get("title")
        obj.description_raw = data.get("description_raw")
        obj.severity = data.get("severity")
        obj.cvss_score = data.get("cvss_score")
        obj.cvss_vector = data.get("cvss_vector")
        obj.published_at = data.get("published_at")
        obj.updated_at = data.get("updated_at")
        obj.references = data.get("references")
        obj.affected = data.get("affected")

        obj.exploit_available = bool(data.get("exploit_available", False))
        obj.exploit_references = data.get("exploit_references")

        obj.raw_data = data.get("raw_data")

        if is_changed and not is_new:
            obj.description_ai = None
            obj.recommendation_ai = None

        await session.commit()
        await session.refresh(obj)

        return obj, is_new, is_changed


async def mark_vulnerability_sent(vuln_id: int) -> None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Vulnerability).where(Vulnerability.id == vuln_id)
        )
        obj = result.scalar_one_or_none()

        if obj is None:
            return

        obj.sent_to_telegram = True

        await session.commit()


async def save_ai_analysis(
    vuln_id: int,
    description_ai: str | None,
    recommendation_ai: str | None,
) -> None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Vulnerability).where(Vulnerability.id == vuln_id)
        )
        obj = result.scalar_one_or_none()

        if obj is None:
            return

        obj.description_ai = description_ai
        obj.recommendation_ai = recommendation_ai

        await session.commit()

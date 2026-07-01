import asyncio
import logging

from app.ai.local_llm import analyze_vulnerability_with_llm
from app.bot.telegram import send_vulnerability_to_telegram
from app.collectors.github import fetch_github_recent
from app.collectors.nvd import fetch_nvd_recent
from app.config import settings
from app.db import init_db
from app.repository import (
    mark_vulnerability_sent,
    save_ai_analysis,
    upsert_vulnerability_with_status,
)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

logger = logging.getLogger("vuln-checker-worker")


def passes_telegram_score_filter(obj) -> bool:
    score = obj.cvss_score

    if score is None:
        logger.info(
            "[TELEGRAM][SKIPPED][CVSS] %s %s score=None",
            obj.source,
            obj.vuln_id,
        )
        return False

    if score <= settings.min_telegram_cvss:
        logger.info(
            "[TELEGRAM][SKIPPED][CVSS] %s %s score=%s threshold>%s",
            obj.source,
            obj.vuln_id,
            score,
            settings.min_telegram_cvss,
        )
        return False

    return True


def passes_min_score_filter(item: dict) -> bool:
    score = item.get("cvss_score")
    vuln_id = item.get("vuln_id")
    source = item.get("source")

    if score is None:
        logger.info(
            "[%s][SKIPPED][CVSS] %s score=None",
            source,
            vuln_id,
        )
        return False

    if score <= settings.min_cvss_score:
        logger.info(
            "[%s][SKIPPED][CVSS] %s score=%s threshold>%s",
            source,
            vuln_id,
            score,
            settings.min_cvss_score,
        )
        return False

    return True


async def enrich_with_ai_if_needed(obj, should_enrich: bool) -> None:
    if not should_enrich:
        return

    try:
        logger.info("[AI][START] %s %s", obj.source, obj.vuln_id)

        analysis = await analyze_vulnerability_with_llm(obj)

        description_ai = analysis.get("summary_ru")
        recommendation_ai = analysis.get("recommendation_ru")

        await save_ai_analysis(
            obj.id,
            description_ai=description_ai,
            recommendation_ai=recommendation_ai,
        )

        obj.description_ai = description_ai
        obj.recommendation_ai = recommendation_ai

        logger.info("[AI][SAVED] %s %s", obj.source, obj.vuln_id)

    except Exception as exc:
        logger.exception(
            "[AI][FAILED] %s %s: %s",
            obj.source,
            obj.vuln_id,
            exc,
        )


async def notify_if_needed(obj, is_new: bool, is_changed: bool) -> None:
    """
    Telegram:
    - отправляем только CVSS > MIN_TELEGRAM_CVSS;
    - новые CVE отправляем, если SEND_ALL_TO_TELEGRAM=true;
    - обновлённые CVE отправляем, если SEND_UPDATED_TO_TELEGRAM=true и changed=True.
    """
    if not passes_telegram_score_filter(obj):
        return

    should_send_new = is_new and settings.send_all_to_telegram

    should_send_updated = (
        not is_new
        and is_changed
        and settings.send_updated_to_telegram
    )

    if not should_send_new and not should_send_updated:
        return

    if is_new and obj.sent_to_telegram:
        return

    try:
        ok = await send_vulnerability_to_telegram(obj)

        if ok:
            if is_new:
                await mark_vulnerability_sent(obj.id)
                obj.sent_to_telegram = True
                logger.info("[TELEGRAM][SENT][NEW] %s %s", obj.source, obj.vuln_id)
            else:
                logger.info("[TELEGRAM][SENT][UPDATED] %s %s", obj.source, obj.vuln_id)

        else:
            logger.warning(
                "[TELEGRAM][SKIPPED] token/chat_id not configured for %s %s",
                obj.source,
                obj.vuln_id,
            )

    except Exception as exc:
        logger.exception(
            "[TELEGRAM][FAILED] %s %s: %s",
            obj.source,
            obj.vuln_id,
            exc,
        )


async def process_items(source_name: str, items: list[dict]) -> tuple[int, int, int, int, int]:
    new_count = 0
    updated_count = 0
    changed_count = 0
    skipped_count = 0
    failed_count = 0

    for item in items:
        try:
            if not passes_min_score_filter(item):
                skipped_count += 1
                continue

            obj, is_new, is_changed = await upsert_vulnerability_with_status(item)

            if is_new:
                new_count += 1
                action = "NEW"
            else:
                updated_count += 1
                action = "UPDATED"

            if is_changed:
                changed_count += 1

            logger.info(
                "[%s][%s] %s | changed=%s | severity=%s | score=%s | exploit=%s",
                source_name,
                action,
                obj.vuln_id,
                is_changed,
                obj.severity,
                obj.cvss_score,
                obj.exploit_available,
            )

            score_passed = (
                obj.cvss_score is not None
                and obj.cvss_score > settings.min_telegram_cvss
            )

            should_enrich = (is_new or is_changed) and score_passed

            await enrich_with_ai_if_needed(obj, should_enrich)
            await notify_if_needed(obj, is_new, is_changed)

        except Exception as exc:
            failed_count += 1
            logger.exception("Failed to process %s item: %s", source_name, exc)

    return new_count, updated_count, changed_count, skipped_count, failed_count


async def collect_nvd(hours: float) -> tuple[int, int, int, int, int]:
    logger.info("Fetching NVD vulnerabilities for last %s hours...", hours)

    items = await fetch_nvd_recent(
        api_key=settings.nvd_api_key,
        hours=hours,
        results_per_page=100,
        max_pages=5,
    )

    logger.info("NVD fetched: %s", len(items))

    return await process_items("NVD", items)


async def collect_github(hours: float) -> tuple[int, int, int, int, int]:
    logger.info("Fetching GitHub advisories for last %s hours...", hours)

    items = await fetch_github_recent(
        token=settings.github_token,
        hours=hours,
        per_page=100,
        max_pages=5,
    )

    logger.info("GitHub fetched: %s", len(items))

    return await process_items("GITHUB", items)


async def run_once(hours: float | None = None):
    await init_db()

    check_hours = hours if hours is not None else settings.effective_interval_hours

    logger.info("Starting vulnerability collection cycle")
    logger.info("Collection window: last %s hours", check_hours)
    logger.info("SEND_ALL_TO_TELEGRAM=%s", settings.send_all_to_telegram)
    logger.info("SEND_UPDATED_TO_TELEGRAM=%s", settings.send_updated_to_telegram)
    logger.info("MIN_CVSS_SCORE>%s", settings.min_cvss_score)
    logger.info("MIN_TELEGRAM_CVSS>%s", settings.min_telegram_cvss)

    nvd_new, nvd_updated, nvd_changed, nvd_skipped, nvd_failed = await collect_nvd(check_hours)
    gh_new, gh_updated, gh_changed, gh_skipped, gh_failed = await collect_github(check_hours)

    logger.info("Collection cycle finished")
    logger.info(
        "Summary: "
        "NVD new=%s updated=%s changed=%s skipped=%s failed=%s | "
        "GitHub new=%s updated=%s changed=%s skipped=%s failed=%s",
        nvd_new,
        nvd_updated,
        nvd_changed,
        nvd_skipped,
        nvd_failed,
        gh_new,
        gh_updated,
        gh_changed,
        gh_skipped,
        gh_failed,
    )


async def run_forever():
    await init_db()

    interval_seconds = settings.effective_interval_minutes * 60

    logger.info("Worker started")
    logger.info("Interval: %s minutes", settings.effective_interval_minutes)

    while True:
        try:
            await run_once(settings.effective_interval_hours)
        except Exception as exc:
            logger.exception("Worker cycle failed: %s", exc)

        logger.info("Sleeping for %s seconds", interval_seconds)
        await asyncio.sleep(interval_seconds)


if __name__ == "__main__":
    asyncio.run(run_forever())

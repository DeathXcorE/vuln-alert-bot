import asyncio

from app.collectors.nvd import fetch_nvd_recent
from app.config import settings
from app.db import init_db
from app.repository import upsert_vulnerability


async def main():
    await init_db()

    print("[*] Fetching recent NVD vulnerabilities...")
    items = await fetch_nvd_recent(
        api_key=settings.nvd_api_key,
        hours=24 * 30,
        results_per_page=20,
        max_pages=1,
    )

    print(f"[*] Fetched: {len(items)}")

    new_count = 0
    updated_count = 0

    for item in items:
        obj, is_new = await upsert_vulnerability(item)

        if is_new:
            new_count += 1
            action = "NEW"
        else:
            updated_count += 1
            action = "UPDATED"

        print(
            f"[{action}] {obj.vuln_id} | "
            f"severity={obj.severity} | "
            f"score={obj.cvss_score}"
        )

    print(f"[*] New: {new_count}")
    print(f"[*] Updated: {updated_count}")


if __name__ == "__main__":
    asyncio.run(main())

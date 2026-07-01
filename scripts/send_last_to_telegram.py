import asyncio

from sqlalchemy import select

from app.bot.telegram import send_vulnerability_to_telegram
from app.db import AsyncSessionLocal
from app.models import Vulnerability
from app.repository import mark_vulnerability_sent


async def main():
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Vulnerability)
            .order_by(Vulnerability.id.desc())
            .limit(1)
        )
        vuln = result.scalar_one_or_none()

    if vuln is None:
        print("No vulnerabilities found")
        return

    print(f"Sending: {vuln.source} {vuln.vuln_id}")

    ok = await send_vulnerability_to_telegram(vuln)

    print(f"Telegram result: {ok}")

    if ok:
        await mark_vulnerability_sent(vuln.id)
        print("Marked as sent")


if __name__ == "__main__":
    asyncio.run(main())

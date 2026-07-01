import asyncio
import json

from sqlalchemy import select

from app.ai.local_llm import analyze_vulnerability_with_llm
from app.db import AsyncSessionLocal
from app.models import Vulnerability
from app.repository import save_ai_analysis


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

    print(f"Analyzing: {vuln.source} {vuln.vuln_id}")

    analysis = await analyze_vulnerability_with_llm(vuln)

    print(json.dumps(analysis, ensure_ascii=False, indent=2))

    await save_ai_analysis(
        vuln.id,
        description_ai=analysis.get("summary_ru"),
        recommendation_ai=analysis.get("recommendation_ru"),
    )

    print("Saved AI analysis")


if __name__ == "__main__":
    asyncio.run(main())

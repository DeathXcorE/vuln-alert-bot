from fastapi import FastAPI
from sqlalchemy import select

from app.db import AsyncSessionLocal, init_db
from app.models import Vulnerability


app = FastAPI(title="AI Vulnerability Checker")


@app.on_event("startup")
async def startup():
    await init_db()


@app.get("/")
async def index():
    return {
        "status": "ok",
        "service": "AI Vulnerability Checker",
    }


@app.get("/health")
async def health():
    return {"status": "healthy"}


@app.get("/api/vulnerabilities")
async def list_vulnerabilities(limit: int = 50):
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Vulnerability)
            .order_by(Vulnerability.created_at.desc())
            .limit(limit)
        )
        rows = result.scalars().all()

    return [
        {
            "id": row.id,
            "source": row.source,
            "vuln_id": row.vuln_id,
            "title": row.title,
            "severity": row.severity,
            "cvss_score": row.cvss_score,
            "published_at": row.published_at,
            "updated_at": row.updated_at,
            "sent_to_telegram": row.sent_to_telegram,
        }
        for row in rows
    ]

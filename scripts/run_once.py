import asyncio

from app.worker import run_once


if __name__ == "__main__":
    asyncio.run(run_once(hours=2))

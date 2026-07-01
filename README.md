# AI Vulnerability Checker

AI Vulnerability Checker monitors recent high-severity vulnerabilities, stores them in PostgreSQL, enriches important findings with a local LLM, detects public exploit or PoC references, and sends Telegram alerts.

The project is aimed at small security teams, system administrators, and engineers who want a simple operational feed for critical vulnerability awareness.

## What It Does

- Pulls recently changed CVE records from NVD.
- Pulls recently updated GitHub Security Advisories.
- Keeps only vulnerabilities with `CVSS > 8.5`.
- Normalizes NVD and GitHub records into one PostgreSQL table.
- Detects likely public exploit or PoC references from advisory links, tags, and URL patterns.
- Sends new and changed high-risk items to Telegram.
- Optionally asks a local OpenAI-compatible LLM to produce Russian summaries and recommendations.
- Exposes a small FastAPI API for health checks and recent stored vulnerabilities.

## What It Is Not

This is not a vulnerability scanner. It does not scan your infrastructure, containers, repositories, or packages. It watches public vulnerability feeds and helps route high-risk advisories into a Telegram workflow.

Exploit detection is heuristic. A positive result means a public reference looks like an exploit or PoC, not that exploitation is confirmed in the wild.

LLM analysis is advisory text generation. It should not replace vendor advisories, patch notes, or manual security review.

## Architecture

```text
NVD API -------------------+
                           |
GitHub Advisories API -----+--> worker --> PostgreSQL
                                      |
                                      +--> local LLM
                                      |
                                      +--> Telegram

FastAPI API ---------------------------> PostgreSQL
```

Main runtime parts:

- `app.worker`: scheduled collector and notifier.
- `app.main`: FastAPI application.
- `app.collectors.nvd`: NVD API integration.
- `app.collectors.github`: GitHub Security Advisories integration.
- `app.ai.local_llm`: OpenAI-compatible local LLM integration.
- `app.bot.telegram`: Telegram delivery.
- `app.repository`: database writes and change detection.

## Repository Layout

```text
app/
  ai/
  bot/
  collectors/
  config.py
  db.py
  exploit_detector.py
  main.py
  models.py
  repository.py
  worker.py
scripts/
  analyze_last_with_llm.py
  fetch_github_once.py
  fetch_nvd_once.py
  run_once.py
  send_last_to_telegram.py
sql/
  001_add_exploit_columns.sql
.env.example
.gitignore
requirements.txt
README.md
CONTRIBUTING.md
```

## Requirements

- Python 3.12+
- PostgreSQL 16+
- Network access to NVD and GitHub APIs
- Optional NVD API key for better rate limits
- Optional GitHub token for better rate limits
- Optional Telegram bot token and chat ID
- Optional local OpenAI-compatible LLM endpoint

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`, then create a PostgreSQL database and set `DATABASE_URL`.

Run the API:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Run one worker cycle:

```bash
python -m scripts.run_once
```

Run the worker continuously:

```bash
python -m app.worker
```

## Configuration

All configuration is loaded from `.env` through `pydantic-settings`.

Start from the example file:

```bash
cp .env.example .env
```

Then replace every placeholder value like `<here your token>` with your real local value.

| Variable | Required | Description |
| --- | --- | --- |
| `APP_HOST` | No | API bind host. |
| `APP_PORT` | No | API port. |
| `DATABASE_URL` | Yes | SQLAlchemy async PostgreSQL URL, for example `postgresql+asyncpg://user:password@localhost:5432/vulnchecker`. |
| `NVD_API_KEY` | No | NVD API key. Strongly recommended for production usage. |
| `GITHUB_TOKEN` | No | GitHub token. Recommended to avoid low unauthenticated rate limits. |
| `TELEGRAM_BOT_TOKEN` | No | Telegram bot token. Required only for Telegram alerts. |
| `TELEGRAM_CHAT_ID` | No | Single Telegram recipient. |
| `TELEGRAM_CHAT_IDS` | No | Comma-separated Telegram recipients. Takes priority while `TELEGRAM_CHAT_ID` can still be used as fallback. |
| `TG_PROXY` | No | Optional HTTP proxy for Telegram requests. |
| `LOCAL_LLM_BASE_URL` | No | OpenAI-compatible local LLM base URL, for example `http://localhost:8000/v1`. |
| `LOCAL_LLM_MODEL` | No | Model name sent to the LLM endpoint. |
| `LOCAL_LLM_API_KEY` | No | API key sent as bearer token to the LLM endpoint. |
| `CHECK_INTERVAL_HOURS` | No | Worker interval in hours. |
| `CHECK_INTERVAL_MINUTES` | No | Worker interval in minutes. Overrides hours when greater than zero. |
| `SEND_ALL_TO_TELEGRAM` | No | Send new matching vulnerabilities to Telegram. |
| `SEND_UPDATED_TO_TELEGRAM` | No | Send changed existing vulnerabilities to Telegram. |
| `MIN_CVSS_SCORE` | No | Minimum score to store and process. Default is `8.5`. |
| `MIN_TELEGRAM_CVSS` | No | Minimum score to send to Telegram. Default is `8.5`. |

## Example Environment

Minimal local setup with PostgreSQL on the same machine:

```env
APP_HOST=127.0.0.1
APP_PORT=8000

DATABASE_URL=postgresql+asyncpg://vulnchecker:change_me@localhost:5432/vulnchecker

NVD_API_KEY=<here your nvd api key>
GITHUB_TOKEN=<here your github token>

TELEGRAM_BOT_TOKEN=<here your telegram bot token>
TELEGRAM_CHAT_IDS=<chat_id_1>,<chat_id_2>

LOCAL_LLM_BASE_URL=http://localhost:8000/v1
LOCAL_LLM_MODEL=<your-local-llm-model>
LOCAL_LLM_API_KEY=<here your local llm api key>

CHECK_INTERVAL_MINUTES=30
SEND_ALL_TO_TELEGRAM=true
SEND_UPDATED_TO_TELEGRAM=true
MIN_CVSS_SCORE=8.5
MIN_TELEGRAM_CVSS=8.5
```

If you do not want LLM summaries, leave `LOCAL_LLM_BASE_URL`, `LOCAL_LLM_MODEL`, and `LOCAL_LLM_API_KEY` as placeholders and avoid running the LLM utility script. The worker attempts LLM enrichment only for new or changed vulnerabilities that pass the score threshold; LLM failures are logged and do not stop the collection cycle.

If you do not want Telegram alerts, leave `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, and `TELEGRAM_CHAT_IDS` empty or as placeholders. Collection and database storage will still work.

## How to Configure Secrets

`DATABASE_URL`:

Create a PostgreSQL database and user, then use the async SQLAlchemy URL format:

```env
DATABASE_URL=postgresql+asyncpg://<db_user>:<db_password>@<db_host>:5432/<db_name>
```

For local PostgreSQL, `<db_host>` is usually `localhost`. For Docker Compose, it is usually the service name, for example `postgres`.

`NVD_API_KEY`:

An NVD API key is optional but recommended. Without it, the worker can hit public rate limits faster. Put the key directly in `.env`:

```env
NVD_API_KEY=<here your nvd api key>
```

`GITHUB_TOKEN`:

A GitHub token is optional but recommended. The token only needs read access to public advisories. Put it in `.env`:

```env
GITHUB_TOKEN=<here your github token>
```

`TELEGRAM_BOT_TOKEN`:

Create a Telegram bot through BotFather, copy the bot token, and put it in `.env`:

```env
TELEGRAM_BOT_TOKEN=<here your telegram bot token>
```

`TELEGRAM_CHAT_ID` and `TELEGRAM_CHAT_IDS`:

Use `TELEGRAM_CHAT_ID` for one recipient:

```env
TELEGRAM_CHAT_ID=<here your telegram chat id>
```

Use `TELEGRAM_CHAT_IDS` for several recipients:

```env
TELEGRAM_CHAT_IDS=<chat_id_1>,<chat_id_2>,<chat_id_3>
```

If both are set, `TELEGRAM_CHAT_IDS` is used first and `TELEGRAM_CHAT_ID` is added as a fallback if it is not already present.

To find your chat ID, send a message to your bot and query Telegram `getUpdates`, or use any trusted Telegram chat ID helper bot. Do not commit real chat IDs to Git.

`TG_PROXY`:

Set this only if Telegram is not reachable directly from your server:

```env
TG_PROXY=http://user:password@host:port
```

`LOCAL_LLM_BASE_URL`:

The LLM endpoint must be OpenAI-compatible and expose `/chat/completions`. Examples:

```env
LOCAL_LLM_BASE_URL=http://localhost:8000/v1
LOCAL_LLM_MODEL=<your-local-llm-model>
LOCAL_LLM_API_KEY=<here your local llm api key>
```

If the LLM runs on another server, use that server URL. If the app runs in Docker and the LLM runs on the host machine, `localhost` inside the container will not point to the host; use `host.docker.internal` on Docker Desktop or the host IP on Linux.

## How to Change CVSS Filtering

The project has two score thresholds:

```env
MIN_CVSS_SCORE=8.5
MIN_TELEGRAM_CVSS=8.5
```

`MIN_CVSS_SCORE` controls what gets stored and processed. If a vulnerability has no CVSS score or its score is less than or equal to this value, it is skipped before database storage, LLM analysis, and Telegram delivery.

`MIN_TELEGRAM_CVSS` controls Telegram delivery only. A vulnerability can exist in the database but still not be sent to Telegram if it does not pass this Telegram-specific threshold.

The comparison is strict: the code uses `>`, not `>=`.

Examples:

```env
MIN_CVSS_SCORE=8.5
```

- `8.5` is skipped.
- `8.6` is stored and processed.
- `9.8` is stored and processed.

To collect only critical vulnerabilities:

```env
MIN_CVSS_SCORE=9.0
MIN_TELEGRAM_CVSS=9.0
```

To store high-risk vulnerabilities but notify only on the most severe ones:

```env
MIN_CVSS_SCORE=8.5
MIN_TELEGRAM_CVSS=9.5
```

## Database

Fresh installs create tables automatically when the API or worker starts.

For an existing database that was created before exploit fields existed, run:

```bash
psql "postgresql://<db_user>:<db_password>@<db_host>:5432/<db_name>" -f sql/001_add_exploit_columns.sql
```

The application uses one main table, `vulnerabilities`, with normalized fields for source, CVE/GHSA ID, severity, CVSS, raw references, affected packages, exploit detection, LLM output, and Telegram delivery state.

## API

Health check:

```bash
curl http://127.0.0.1:8000/health
```

Recent vulnerabilities:

```bash
curl http://127.0.0.1:8000/api/vulnerabilities
```

Limit result count:

```bash
curl "http://127.0.0.1:8000/api/vulnerabilities?limit=10"
```

## Worker Flow

Each worker cycle:

1. Creates missing database tables.
2. Requests recently modified NVD records.
3. Requests recently updated GitHub advisories.
4. Normalizes records into a common shape.
5. Skips records without CVSS or with `CVSS <= MIN_CVSS_SCORE`.
6. Inserts new records or updates changed records.
7. Clears stale AI text when an existing vulnerability changes.
8. Runs LLM enrichment for new or changed records above the configured score.
9. Sends Telegram notifications for configured new or changed records.
10. Sleeps until the next interval.

## API Integration Reliability

External HTTP calls are wrapped with retry and exponential backoff.

Handled transient cases:

- request timeout;
- temporary network error;
- remote protocol interruption;
- HTTP `408`;
- HTTP `425`;
- HTTP `429`;
- HTTP `500`;
- HTTP `502`;
- HTTP `503`;
- HTTP `504`.

If an API returns `Retry-After`, the worker respects that delay up to the configured maximum delay. Retries include a small jitter to reduce repeated synchronized requests.

NVD and GitHub requests use up to four retries. Telegram sends use up to three retries per chat. LLM calls use two retries and keep the existing fallback that retries without `response_format` when an endpoint rejects that option with `400` or `422`.

## How to Add Another Feed

Add a new collector module under `app/collectors/`, for example:

```text
app/collectors/cisa_kev.py
```

The collector should fetch data with `request_with_retries` from `app.http_client`, normalize every item, and return a list of dictionaries.

Each normalized item should use this shape:

```text
source
vuln_id
title
description_raw
severity
cvss_score
cvss_vector
published_at
updated_at
references
affected
exploit_available
exploit_references
raw_data
```

Required fields for useful processing:

- `source`: short source name, for example `NVD`, `GITHUB`, or `CISA_KEV`.
- `vuln_id`: stable vulnerability ID, for example CVE or advisory ID.
- `cvss_score`: numeric score used by `MIN_CVSS_SCORE`.
- `references`: list of URLs or dictionaries used by exploit detection and Telegram messages.
- `raw_data`: original upstream object for debugging.

Then connect the new collector in `app.worker`:

1. Import the collector function.
2. Add a `collect_<source>()` function similar to `collect_nvd()` or `collect_github()`.
3. Call it from `run_once()`.
4. Include its counters in the summary log.

Keep source-specific parsing inside the collector. Shared storage, LLM enrichment, Telegram delivery, exploit detection, and CVSS filtering should stay in the existing worker/repository flow.

## Utility Scripts

Run one full cycle:

```bash
python -m scripts.run_once
```

Fetch and store one NVD page:

```bash
python -m scripts.fetch_nvd_once
```

Fetch and store one GitHub Advisories page:

```bash
python -m scripts.fetch_github_once
```

Analyze the latest stored vulnerability with the configured LLM:

```bash
python -m scripts.analyze_last_with_llm
```

Send the latest stored vulnerability to Telegram:

```bash
python -m scripts.send_last_to_telegram
```

## Deployment Notes

For a basic Linux deployment:

1. Create a dedicated system user.
2. Clone the repository.
3. Create a Python virtual environment.
4. Install dependencies.
5. Create `.env`.
6. Create PostgreSQL database and user.
7. Run the API behind nginx or another reverse proxy if external access is needed.
8. Run the worker as a `systemd` service.

Keep API and worker as separate processes. The API serves health and read endpoints; the worker performs collection, enrichment, storage, and notifications.

## Troubleshooting

`DATABASE_URL` errors:

Check that the URL uses the async driver format: `postgresql+asyncpg://...`.

No vulnerabilities are stored:

Check `MIN_CVSS_SCORE`. Records with missing score or score less than or equal to the threshold are skipped.

Telegram sends nothing:

Check `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` or `TELEGRAM_CHAT_IDS`, and whether the bot has access to the chat.

LLM analysis fails:

Check that `LOCAL_LLM_BASE_URL` points to an OpenAI-compatible endpoint with `/chat/completions`, and that `LOCAL_LLM_MODEL` exists on that server.

GitHub or NVD requests fail:

Add `NVD_API_KEY` and `GITHUB_TOKEN`, then check network access and API rate limits.

## Security

Never commit `.env`, database dumps, virtual environments, tokens, chat IDs, passwords, or private infrastructure URLs.

`.env.example` contains placeholders only. Real deployments should keep secrets in local files, environment variables, or a secret manager.

## Limitations

- Only NVD and GitHub Security Advisories are supported.
- CVSS filtering depends on upstream data availability.
- Exploit detection is heuristic and may produce false positives or false negatives.
- LLM output may be incomplete or incorrect.
- There is no built-in UI.
- There are no Alembic migrations yet beyond the standalone SQL compatibility patch.

## Roadmap Ideas

- Docker Compose.
- Alembic migration history.
- GitHub Actions CI.
- Unit tests for collectors and normalization.
- Structured JSON logging.
- Metrics endpoint.
- Additional sources such as CISA KEV.
- Package or CPE watchlists.

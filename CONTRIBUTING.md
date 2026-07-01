# Contributing

Thanks for considering a contribution to AI Vulnerability Checker.

This project is intentionally small: it watches public vulnerability feeds, filters high-risk items, enriches them, stores them, and sends Telegram alerts. Contributions should keep that operational focus.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` for local testing. Do not commit real secrets.

## Local Checks

Run a syntax check:

```bash
python3 -m compileall -q app scripts
```

Run one worker cycle:

```bash
python -m scripts.run_once
```

Run the API:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Code Style

- Keep changes focused.
- Prefer simple functions over broad abstractions.
- Keep collector normalization deterministic.
- Do not add real credentials, private URLs, database dumps, or generated caches.
- Avoid comments in Python code unless a future maintainer truly needs context that the code cannot express.
- Keep external API calls behind the retry helper in `app.http_client`.

## Pull Request Checklist

Before opening a pull request:

- The project compiles with `python3 -m compileall -q app scripts`.
- No `.env`, `.venv`, `__pycache__`, database dump, token, password, chat ID, or private URL is included.
- README changes are included for user-facing behavior changes.
- New source integrations use retry/backoff behavior.
- Database schema changes include a SQL compatibility patch or migration plan.

## Adding a New Vulnerability Source

New sources should return dictionaries with the same normalized fields used by existing collectors:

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

The worker can then process the source through the same repository, LLM, and Telegram paths.

## Security Reports

Do not open public issues with secrets or exploitable deployment details. If you find a security issue in the project itself, report it privately to the maintainer first.

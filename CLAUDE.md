# SecurityScoreCard — Claude Code Instructions

## Project

Security audit tool for the public surface of a web domain. Scans → A-F score with detailed findings. No vulnerability is exploited, but some checks contact the target directly (`nmap`, `testssl.sh`, AXFR attempt, HTTP requests to its subdomains, opt-in SMTP open relay test).

## Architecture

```
backend/          → FastAPI + SQLAlchemy async + aiosqlite (Python 3.12)
  app/
    main.py       → FastAPI entry point
    models.py     → SQLAlchemy models (Scan, Finding)
    schemas.py    → Pydantic schemas
    database.py   → Async DB config (SQLite /data/security.db)
    limiter.py    → Rate limiting (slowapi)
    routers/      → API routes
    scanners/     → Scan modules (one file per category)
      base.py         → Abstract BaseScanner class
      orchestrator.py → Runs all scanners, computes the score
      log_capture.py  → Collects the scanner logs per module (table scan_logs)
      dns.py          → SPF, DMARC, DKIM, DNSSEC, MX, CAA, MTA-STS, DANE
      tls.py          → Certificate, TLS versions, ciphers, key, signature
      headers.py      → HTTP headers, cookies, SRI, mixed content, CORS, exposed files
      reputation.py   → AbuseIPDB / Spamhaus, SURBL / URIBL, PhishTank, URLhaus, Google Safe Browsing, VirusTotal, IP country and operator (Team Cymru)
      subdomains.py   → crt.sh, takeover detection, subdomains served over plain HTTP
      leaks.py        → HaveIBeenPwned
frontend/         → SvelteKit 3 / Svelte 5 (static build via adapter-static) + nginx
docker-compose.yml → 2 services: backend + frontend (port 80)
dev.sh            → Helper script (up/down/build/restart/logs/ps)
```

## Conventions

- **Language**: Everything in English — code, comments, and all documentation (`CLAUDE.md`, `README.md`, `docs/`)
- **Web interface**: all user-visible text (frontend AND API messages returned to the frontend) must be in **English**
- **Commits**: Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`)
- **Main branch**: `master`
- **CI/CD**: GitHub Actions (ci.yml, release.yml, version.yml, dependabot-automerge.yml)
- **Docker images**: GHCR via release.yml

## Development commands

```bash
# Docker (primary method)
./dev.sh up          # Build + start
./dev.sh logs        # Live logs
./dev.sh down        # Stop

# Local backend
cd backend && python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload   # http://localhost:8000

# Local frontend
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Code patterns

### New scanner

Subclass `BaseScanner` in `scanners/base.py`. Each finding is a dict with:
- `check`: check identifier (e.g. `"spf_missing"`)
- `severity`: `"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`
- `title`: short description
- `details`: detailed explanation

The orchestrator (`orchestrator.py`) calls each scanner and aggregates the results.

A check that could not be performed logs a `logger.warning`, which is stored with the module. A normal negative answer (NXDOMAIN, no record, 404) logs nothing above debug. Group repeated probes with `log_failed_probes` (`base.py`).

### Headers scanner

`headers.py` contains several sub-checks: HTTP headers, cookies, SRI, mixed content, CORS, exposed files, leaky headers. It is the largest file — watch out for side effects.

## Environment variables

| Variable | Description | Required |
|----------|-------------|----------|
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | No (Spamhaus fallback) |
| `PHISHTANK_API_KEY` | PhishTank API key (raises the rate limit) | No (keyless requests work) |
| `URLHAUS_AUTH_KEY` | abuse.ch Auth-Key for URLhaus, free for non-commercial use | No (without it, the check is not performed and an info finding says so) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing API key, for non-commercial use only | No (without it, the check is skipped) |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key; free quota of 4 requests per minute and 500 per day, not for commercial products or services | No (without it, the check is skipped) |
| `HIBP_API_KEY` | Have I Been Pwned API key; the scanned domain must be verified in the HIBP account | No (without it, the Leaks module is excluded from the score) |
| `OPEN_RELAY_CHECK` | Enables the SMTP open relay test (`1`, `true` or `yes`), which actively solicits the target's mail servers | No (disabled by default) |
| `ALERT_WEBHOOK_URL` | Slack-compatible incoming webhook that receives the alerts of the scheduled scans. It is a secret: never log it nor return it from the API, exception messages included | No (without it, alerts are not sent) |

## Roadmap

See `docs/FEATURES.md` for the full list of checks and their implementation status.

## Files to never commit

- `.env` (may contain API keys)
- `*.db` (local SQLite database)
- `__pycache__/`, `.venv/`, `node_modules/`, `.svelte-kit/`, `build/`, `dist/`

## Engineering rules

- Tests must validate real behavior end-to-end (validator→orchestrator→scanner), not isolated internals or mock-only happy paths; avoid tautological string/regex assertions, and never depend on a full production build inside a unit test.
- Don't anchor comments to volatile references (commit hashes, exact UI labels); describe the intent instead, and update or remove any comment whose referent you change in the same edit.
- Any DB schema change (new constraint, index, column) must ship with a migration that works on an existing /data volume — Base.metadata.create_all does not alter existing tables; never rely on operators wiping the database.
- One concern per commit: a behavior change (e.g. validator semantics) must never ride inside an unrelated feature commit, and every commit message must use a conventional type.
- Never write bare `except Exception` that silently returns/continues. Fail-open is required for third-party checks (an API outage must not degrade the score), but catch only the expected exception types (httpx.HTTPError, dns.exception.DNSException, ValueError, OSError, ...) and emit a logger.warning/debug for each indeterminate check so outages and refactor bugs stay visible.

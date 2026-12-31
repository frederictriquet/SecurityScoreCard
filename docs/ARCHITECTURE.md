# Architecture - SecurityScoreCard

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        Docker Compose                           │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────┐     ┌──────────────┐     ┌──────────────────┐    │
│  │  Nginx   │────▶│  FastAPI      │────▶│  SQLite (volume) │    │
│  │  :80     │     │  :8000        │     │  /data/ssc.db    │    │
│  └──────────┘     └──────┬───────┘     └──────────────────┘    │
│       │                  │                                      │
│       │           ┌──────▼───────┐                              │
│  SvelteKit        │  Scanners    │──── External sources         │
│  (static build)   │  (async)     │     (DNS, crt.sh, etc.)     │
│                   └──────────────┘                              │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Main flow

```
1. User POST /api/scans {domain: "example.com"}
         │
         ▼
2. FastAPI creates a Scan (status=pending) in DB
         │
         ▼
3. BackgroundTask launches ScanOrchestrator
         │
         ├── DNS Scanner ────────▶ result → DB (ScanModule)
         ├── TLS Scanner ────────▶ result → DB (ScanModule)
         ├── Headers Scanner ────▶ result → DB (ScanModule)
         ├── Reputation Scanner ─▶ result → DB (ScanModule)
         ├── Subdomains Scanner ─▶ result → DB (ScanModule)
         └── Leaks Scanner ──────▶ result → DB (ScanModule)
         │
         ▼
4. Compute global score → Scan (status=completed, score=XX)
         │
         ▼
5. Frontend polls GET /api/scans/{id} every 2s
   displays results progressively
```

## Backend components

### API Layer (`routers/`)

| Endpoint | Method | Description |
|----------|---------|-------------|
| `/api/scans` | POST | Launch a scan (body: `{domain}`) |
| `/api/scans/batch` | POST | Launch the scans of 1 to 20 domains (body: `{domains: [{domain, confirm?}]}`), 1 batch per minute per client IP address |
| `/api/scans` | GET | List recent scans |
| `/api/scans/{id}` | GET | Scan details + modules |
| `/api/scans/{id}` | DELETE | Delete a scan |
| `/api/schedules` | GET | List the scheduled scans |
| `/api/schedules` | POST | Schedule a domain (body: `{domain, frequency}`), one schedule per domain |
| `/api/schedules/{id}` | PATCH | Change the frequency (body: `{frequency}`) |
| `/api/schedules/{id}` | DELETE | Delete a schedule (its scans stay in the history until the 90-day purge) |

### Scan Orchestrator (`scanners/orchestrator.py`)

- Runs all scanners in parallel via `asyncio.gather()`
- Each scanner is independent and writes its results to the DB
- A failing scanner does not prevent the others from running
- Computes the global score at the end
- Stores the warnings and errors logged by each scanner in `scan_logs` (`scanners/log_capture.py`). A context variable tells which module a record belongs to, so blocking code must run through `asyncio.to_thread`: `loop.run_in_executor` does not propagate the context, and its logs would not be stored.
- A scanner logs a warning for each check it could not perform (service unreachable, blocked port, missing tool, HTTP 429 or 5xx), in words the user can understand. A negative answer (NXDOMAIN, no record, 403, 404) is a result and stays below `WARNING`. A check made of repeated probes logs a single message, through `log_failed_probes` (`scanners/base.py`).

### Batch scans (`batch.py`)

`POST /api/scans/batch` creates one `pending` scan per distinct domain and answers at once. A background task then runs them, 2 at a time (`MAX_CONCURRENT_SCANS`), because each scan runs `nmap` and `testssl.sh`.

- A single semaphore is shared by all the batches. Single, re-run and scheduled scans do not use it, so more than 2 scans can run at the same time.
- The queue is in memory and has no maximum size. What limits it is the size of a batch (20 domains, `MAX_BATCH_DOMAINS` in `schemas.py`) and the rate limit of 1 batch per minute per client IP address.
- After a restart, the scans that were waiting or running become `failed` as described in [Interrupted scans](#interrupted-scans-interrupted_scanspy). They are not resumed.
- A scan deleted while it waits is skipped with a warning. A scan that fails unexpectedly becomes `failed`, and the others still run.
- Unconfirmed homographs are refused in a FastAPI dependency, which runs before the rate limit is applied: a batch refused with a `409` does not count, nor does one refused by the validation (`422`).
- The backend must run as a single process: each process would have its own queue and its own rate limit counters.

### Scheduler (`scheduler.py`)

A single asyncio task, started and stopped by the FastAPI lifespan. Every minute it runs the schedules whose `next_run_at` has passed, one domain at a time.

- `next_run_at` moves forward only once the scan is over, to the start of the run plus the interval. A restart loses no deadline, and several missed deadlines yield a single run.
- A scheduled scan still `pending` or `running` when a pass begins was interrupted: it becomes `failed` as described in [Interrupted scans](#interrupted-scans-interrupted_scanspy), and its domain, still due, is scanned again.
- A run that fails is logged and stored in `last_run_error`; the next runs still take place. A failure of the loop itself is logged and exposed as `scheduler_error` on every schedule until a pass succeeds.
- Scheduled scans older than 90 days are deleted, except the last one of each schedule and the one the next run will be compared with. Scans launched or re-run by a user are kept.
- The backend must run as a single process: each process would start its own loop and scan every domain again.

### Interrupted scans (`interrupted_scans.py`)

A scan runs in the backend process and does not survive it. At startup, before the scheduler starts and before any request is served, every scan still `pending` or `running` becomes `failed`, along with its unfinished modules, and a warning gives their number.

- Each module stopped gets an `info` finding, "Scan interrupted", and no score. The modules already completed keep their results. The scan itself has no score.
- A failed scan can be re-run in place, and is never the default reference of `GET /api/scans/{id}/diff`.
- This too requires a single backend process: a second one would fail the scans the first one is running.

### Alert decision (`alerts.py`)

After each scheduled scan, `find_alert` compares it with its reference: the previous scheduled scan of the domain that completed without a failed module. Manual scans are never a reference. Without a reference, there is no alert.

- **Score drop**: the grade is lower, or at least 5 points are lost. Both scores are recomputed over the modules that have a score in both scans, with the weights of the latest one, so they can differ from the displayed scores.
- **Incomplete scan**: a module failed. This notice replaces the score drop, and the scan is not used as a reference.
- An unreachable domain follows the same rules. A server that is down while its DNS still answers does not always lower the score, and then triggers no alert: the headers module scores 80 when it gets no response, more than for a site that lacks several headers.

### Alert delivery (`webhook.py`)

The alert is posted to the Slack-compatible webhook set in `ALERT_WEBHOOK_URL`, as a JSON body with a single `text` field.

- A score drop lists both scores and grades, then the findings absent from the reference, most severe first and 10 at most. Like the scores, they cover only the modules verified in both scans. An incomplete scan lists the failed modules.
- The outcome is stored on the schedule: `last_alert_status`, `last_alert_at` and `last_alert_error`. Any answer other than a 2xx is a failure, redirects included. A failed alert is not sent again.
- Every schedule returned by the API carries `webhook_configured`, so that a missing webhook is visible before the first alert.
- The URL is a secret. Errors are reported by HTTP status or exception type only, because exception messages and the answers of some servers quote the URL. The `httpx` and `httpcore` loggers are held at `WARNING`, because `httpx` logs the URL of every request at `INFO`.

### Scanners (`scanners/`)

Each scanner implements the same interface:

```python
class BaseScanner(ABC):
    name: str           # ex: "dns", "tls"
    weight: float       # weight in the global score (0.0-1.0)

    async def scan(self, domain: str) -> ScanResult:
        """Run the scan and return a structured result."""
        ...
```

| Scanner | Sources | Collected data |
|---------|---------|-------------------|
| `dns.py` | dnspython (public resolver) | SPF, DMARC, DKIM, DNSSEC, MX, NS |
| `tls.py` | ssl stdlib + httpx | TLS version, cert expiration, chain, cipher suites |
| `headers.py` | httpx HEAD | HSTS, CSP, X-Frame-Options, X-Content-Type, Referrer-Policy |
| `reputation.py` | AbuseIPDB free API, Team Cymru (DNS) | IP reputation score, number of reports, network operator and registration country of each IP |
| `subdomains.py` | crt.sh API | List of subdomains via Certificate Transparency |
| `leaks.py` | HIBP API (domain) | Number of breaches associated with the domain |

### Database Layer (`models.py`, `database.py`)

SQLAlchemy async with aiosqlite. At startup, `init_db` creates the missing tables, then adds the missing columns to the existing ones: `create_all` never alters a table, so a new column on an existing table needs its own `ALTER TABLE` there.

## Frontend components

### Pages

| Route | Component | Description |
|-------|-----------|-------------|
| `/` | `+page.svelte` | Domain input + scan history |
| `/scan/[id]` | `+page.svelte` | Result dashboard with score + per-module details |
| `/schedules` | `+page.svelte` | Create, edit and delete the scheduled scans; shows their last and next run, and the alerts that could not be sent. Reloads every 10 s |

### Reusable components

| Component | Role |
|-----------|------|
| `ScoreGauge.svelte` | Circular A-F gauge with color |
| `ModuleCard.svelte` | Module card (name, score, findings), with a collapsible "Diagnostics" panel listing the logs of the module |
| `FindingRow.svelte` | Finding detail row (severity, description) |
| `ScanStatus.svelte` | Status badge (pending/running/completed/failed) |
| `HomographWarning.svelte` | Confirmation asked before scanning or scheduling a homograph domain |

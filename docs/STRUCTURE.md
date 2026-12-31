# Project structure

```
SecurityScoreCard/
│
├── docs/
│   ├── ARCHITECTURE.md     # Overview + flow
│   ├── DATA_MODEL.md       # DB schema + API contracts
│   ├── SCANNERS.md         # Reference for each scanner
│   ├── ROADMAP.md          # Implementation phases
│   └── STRUCTURE.md        # This file
│
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI app + CORS + router mounting
│   │   ├── database.py              # Engine async SQLAlchemy + session
│   │   ├── models.py                # SQLAlchemy models (Scan, ScanModule, Finding, ScanLog, ScanSchedule)
│   │   ├── schemas.py               # Pydantic schemas (request/response)
│   │   ├── batch.py                 # Runs the batch scans, 2 at a time
│   │   ├── scheduler.py             # Background loop that runs the scheduled scans
│   │   ├── alerts.py                # Decides whether a scheduled scan deserves an alert
│   │   ├── webhook.py               # Sends the alerts to a Slack-compatible webhook
│   │   ├── routers/
│   │   │   ├── scans.py             # /api/scans endpoints
│   │   │   └── schedules.py         # /api/schedules endpoints
│   │   └── scanners/
│   │       ├── base.py              # BaseScanner + ScanResult dataclass
│   │       ├── orchestrator.py      # Runs the scanners in parallel
│   │       ├── log_capture.py       # Collects the scanner logs, stored with each module
│   │       ├── dns.py
│   │       ├── tls.py
│   │       ├── headers.py
│   │       ├── reputation.py
│   │       ├── subdomains.py
│   │       └── leaks.py
│   ├── requirements.txt
│   └── Dockerfile
│
├── frontend/
│   ├── src/
│   │   ├── routes/
│   │   │   ├── +page.svelte              # Home
│   │   │   ├── scan/
│   │   │   │   └── [id]/
│   │   │   │       └── +page.svelte      # Result dashboard
│   │   │   └── schedules/
│   │   │       └── +page.svelte          # Scheduled scans
│   │   └── lib/
│   │       ├── api.js                    # Fetch helpers
│   │       └── components/
│   │           ├── ScoreGauge.svelte
│   │           ├── ModuleCard.svelte
│   │           ├── FindingRow.svelte
│   │           ├── HomographWarning.svelte
│   │           └── ScanStatus.svelte
│   ├── package.json
│   ├── vite.config.js            # Vite + SvelteKit config (adapter-static)
│   └── Dockerfile
│
├── nginx/
│   └── nginx.conf
│
├── docker-compose.yml
└── .env.example              # ABUSEIPDB_API_KEY=, etc.
```

# Data model - SecurityScoreCard

## SQLite schema

```
┌─────────────────────────────────┐
│            scans                │
├─────────────────────────────────┤
│ id          TEXT (UUID) PK      │
│ domain      TEXT NOT NULL       │
│ status      TEXT (enum)         │
│ score       INTEGER (0-100)     │
│ grade       TEXT (A-F)          │
│ started_at  DATETIME            │
│ completed_at DATETIME           │
│ created_at  DATETIME            │
│ scheduled   BOOLEAN             │
└────────────────┬────────────────┘
                 │ 1:N
                 ▼
┌─────────────────────────────────┐
│          scan_modules           │
├─────────────────────────────────┤
│ id          TEXT (UUID) PK      │
│ scan_id     TEXT FK → scans.id  │
│ name        TEXT (enum)         │
│ status      TEXT (enum)         │
│ score       INTEGER (0-100)     │
│ weight      REAL                │
│ started_at  DATETIME            │
│ completed_at DATETIME           │
└────────────────┬────────────────┘
                 │ 1:N
                 ▼
┌─────────────────────────────────┐
│           findings              │
├─────────────────────────────────┤
│ id          TEXT (UUID) PK      │
│ module_id   TEXT FK             │
│ severity    TEXT (enum)         │
│ title       TEXT                │
│ description TEXT                │
│ remediation TEXT                │
│ raw_data    TEXT (JSON)         │
└─────────────────────────────────┘

┌─────────────────────────────────┐
│           scan_logs             │
├─────────────────────────────────┤
│ id          TEXT (UUID) PK      │
│ module_id   TEXT FK             │
│             → scan_modules.id   │
│ level       TEXT (enum)         │
│ logger      TEXT                │
│ message     TEXT                │
│ created_at  DATETIME            │
└─────────────────────────────────┘

┌─────────────────────────────────┐
│        scan_schedules           │
├─────────────────────────────────┤
│ id          TEXT (UUID) PK      │
│ domain      TEXT NOT NULL UNIQUE│
│ frequency   TEXT (enum)         │
│ next_run_at DATETIME            │
│ last_run_at DATETIME            │
│ last_scan_id TEXT FK → scans.id │
│ last_run_error TEXT             │
│ last_alert_status TEXT (enum)   │
│ last_alert_at DATETIME          │
│ last_alert_error TEXT           │
│ created_at  DATETIME            │
└─────────────────────────────────┘
```

`scans.scheduled` is true for a scan launched by the scheduler, which is deleted after 90 days unless it is the last one of its schedule or the reference of the next alert decision. Re-running it in place sets it to false.

`scan_logs` (N:1 with `scan_modules`) holds what the `app.scanners` loggers emitted at level WARNING or above while the module was running, crashes included. The logs are written when the module ends, and deleted with it: a deletion, a purge or a re-run in place removes them.

- At most 100 logs are kept per module, the most recent ones. When older ones were dropped, a first entry gives their number.
- A message is limited to 1,000 characters and ends with `… [truncated]` when it was cut.
- Tracebacks are not stored: a crash keeps the type and the message of the exception. The values of the API keys and of `ALERT_WEBHOOK_URL` are replaced with `[redacted]`.

## Enums

```
scan.status     : pending | running | completed | failed
scan_module.name: dns | tls | headers | reputation | subdomains | leaks
finding.severity: critical | high | medium | low | info
scan_log.level  : warning | error | critical
scan_schedule.frequency        : daily | weekly
scan_schedule.last_alert_status: sent | failed | not_configured (null until a scan deserves an alert)
```

A scan is `failed` when it was interrupted, by a restart of the backend for example. A module is `failed` when its scanner crashed or when its scan was interrupted; a scan whose scanner crashed still ends `completed`.

## Score calculation

```
global_score = Σ (module.score × module.weight) / Σ weights

Weight per module:
  dns        : 0.20
  tls        : 0.20
  headers    : 0.15
  reputation : 0.20
  subdomains : 0.10
  leaks      : 0.15

Grade:
  90-100 → A
  80-89  → B
  70-79  → C
  60-69  → D
  0-59   → F
```

## API contracts (JSON)

### POST /api/scans
```json
Request:  { "domain": "example.com" }
Response: { "id": "uuid", "domain": "example.com", "status": "pending", "created_at": "..." }
```

### GET /api/scans/{id}
```json
{
  "id": "uuid",
  "domain": "example.com",
  "status": "completed",
  "score": 74,
  "grade": "C",
  "started_at": "...",
  "completed_at": "...",
  "modules": [
    {
      "name": "dns",
      "status": "completed",
      "score": 80,
      "weight": 0.20,
      "findings": [
        {
          "severity": "medium",
          "title": "DMARC policy too permissive",
          "description": "p=none does not protect against spoofing",
          "remediation": "Switch to p=quarantine or p=reject"
        }
      ],
      "logs": [
        {
          "level": "warning",
          "message": "...",
          "created_at": "..."
        }
      ]
    }
  ]
}
```

`logs` is sorted by date, oldest first. It is empty for a module that logged nothing, is still running, or was scanned before the logs were stored.

### GET /api/scans
```json
[
  { "id": "uuid", "domain": "example.com", "status": "completed", "score": 74, "grade": "C", "created_at": "..." }
]
```

### POST /api/schedules
The domain follows the same rules as `POST /api/scans`, including the `409` response with `needs_confirmation` for an unconfirmed homograph. A domain that already has a schedule is refused with a `409` whose `detail` is a plain message. A success returns `201`. Creation is limited to 5 requests per minute per client IP address (`429` beyond).

A new schedule is due immediately, then every 24 hours (`daily`) or 7 days (`weekly`).
```json
Request:  { "domain": "example.com", "frequency": "daily" }
Response: {
  "id": "uuid",
  "domain": "example.com",
  "frequency": "daily",
  "next_run_at": "...",
  "last_run_at": null,
  "last_scan_id": null,
  "last_run_error": null,
  "last_alert_status": null,
  "last_alert_at": null,
  "last_alert_error": null,
  "created_at": "...",
  "scheduler_error": null,
  "webhook_configured": true
}
```

`last_run_at` is the start of the last run. `last_scan_id` is null when that scan has been deleted. `last_run_error` tells why the last run of this schedule failed.

`scheduler_error` and `webhook_configured` are not stored and are the same for every schedule: they tell why the scheduler itself is failing, and whether `ALERT_WEBHOOK_URL` is set.

The `last_alert_*` fields describe the last alert, and later runs without an alert leave them unchanged. `last_alert_error` tells why it was not sent: `HTTP 404`, `Request failed (ConnectError)` or, with the status `not_configured`, `ALERT_WEBHOOK_URL is not set`. It never contains the webhook URL.

### GET /api/schedules
Array of the objects above, sorted by domain.

### PATCH /api/schedules/{id}
Only the frequency can change: any other field is refused with a `422`. The next run is recomputed from the last one; a run already due stays due. Returns the updated schedule, or `404` if it does not exist.
```json
Request:  { "frequency": "weekly" }
```

### DELETE /api/schedules/{id}
Returns `204` without a body, or `404` if the schedule does not exist. The scans it launched stay in the history until they are 90 days old.

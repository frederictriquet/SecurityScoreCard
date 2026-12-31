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

### POST /api/scans/batch
Launches one scan per domain, 1 to 20 domains per request. `confirm` is optional and defaults to `false`; `true` is required to scan a homograph domain. Each domain follows the same rules as in `POST /api/scans`: a pasted URL is reduced to its host, and an internationalized domain is converted to Punycode.
```json
Request:  { "domains": [{ "domain": "example.com" }, { "domain": "pаypal.com", "confirm": true }] }
Response: [
  { "id": "uuid", "domain": "example.com", "status": "pending", "score": null, "grade": null, "created_at": "..." },
  { "id": "uuid", "domain": "xn--pypal-4ve.com", "status": "pending", "score": null, "grade": null, "created_at": "..." }
]
```

A success returns `201` before the scans are over: follow each one with `GET /api/scans/{id}` until its `status` is `completed` or `failed`. The scans are in the order of the request. A domain given several times is scanned once, two spellings with the same Punycode form being the same domain.

A batch is refused as a whole, and no scan is created:

| Code | Cause | Body |
|------|-------|------|
| `422` | No domain or more than 20, duplicates included | `detail[].loc` is `["body", "domains"]` |
| `422` | Invalid domain | One `detail` entry per invalid domain, whose `loc` is `["body", "domains", <index>]`, starting at 0. A missing `domain` field adds `"domain"` at the end |
| `409` | Homograph domain without `"confirm": true`. Every occurrence of the domain must be confirmed | See below |
| `429` | More than 1 batch per minute from the same client IP address. Batches refused with a `409` or a `422` do not count, and single scans have a separate quota | `{ "error": "Rate limit exceeded: 1 per 1 minute" }` |

The `409` lists every unconfirmed homograph, with the domain as entered and its Punycode form:
```json
{
  "detail": {
    "needs_confirmation": true,
    "domains": [
      { "explanation": "...", "domain": "pаypal.com", "punycode": "xn--pypal-4ve.com" }
    ]
  }
}
```

At most 2 batch scans run at a time, all batches together. The others stay `pending` in a queue held in memory, without a maximum size. After a restart of the backend, the scans that were waiting or running are `failed` and are not resumed.

The README has an [example script for CI](../README.md#batch-scans).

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

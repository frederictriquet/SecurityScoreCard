# SecurityScoreCard

Security audit tool for the public surface of a web domain. Enter `example.com` and get an A–F grade with the list of issues found, each with its severity and, in most cases, a remediation.

No vulnerability is exploited, but some checks contact the target directly: see [Before you scan](#before-you-scan).

## Scan Modules

| Module | Checks | Tools |
|--------|--------|-------|
| **DNS Health** | SPF (including the 10-lookup limit), DMARC, DKIM, DNSSEC, MX, STARTTLS and certificate on the MX, open relay (opt-in), CAA, MTA-STS, DANE, TLS-RPT, BIMI, AXFR, wildcard, NS redundancy, homograph domains | `dnspython` |
| **TLS / SSL** | Certificate validity, chain, TLS versions, ciphers, key size, signature algo, OCSP, CT, vulnerabilities (Heartbleed, POODLE, ROBOT, CRIME…), wildcard cert, SAN coverage | `ssl` stdlib, `cryptography`, `testssl.sh` |
| **HTTP Headers** | HSTS, CSP, X-Frame-Options, X-Content-Type, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, Cache-Control, X-XSS-Protection | `httpx` |
| **Cookies** | Secure, HttpOnly, SameSite, `__Secure-`/`__Host-` prefixes, Max-Age, Domain scope | `httpx` |
| **Web Content** | SRI, mixed content, insecure forms, CORS, dangerous HTTP methods, HTML comments, exposed files (.git, .env, backups…), robots.txt, error pages, leaky headers, technology detection (CMS, frameworks) | `httpx`, HTML parser, regexes |
| **Reputation** | IP: AbuseIPDB, or Spamhaus DNSBL without an API key. Domain: SURBL, URIBL, PhishTank | API / DNS |
| **Subdomains** | Certificate Transparency (crt.sh), takeover detection | HTTPS / DNS |
| **Leaks (HIBP)** | Data breaches containing email addresses of the domain (needs an API key) | HaveIBeenPwned API |
| **Ports & WHOIS** | Top 100 ports, dangerous port detection, service identification, WHOIS age/registrar | `nmap`, `python-whois` |

## How It Works

A scan runs seven modules in parallel: DNS, TLS, headers (which also covers cookies and web content), reputation, subdomains, leaks and ports. Results appear in the UI as the modules complete.

### Scoring

Each module starts at 100 and loses points for every finding:

| Severity | Points lost |
|----------|-------------|
| critical | 30 |
| high | 20 |
| medium | 10 |
| low | 5 |
| info | 0 |

The global score is the weighted average of the modules:

| Module | Weight |
|--------|--------|
| DNS | 20% |
| TLS | 20% |
| Headers, cookies, web content | 15% |
| Reputation | 15% |
| Subdomains | 10% |
| Leaks | 10% |
| Ports & WHOIS | 10% |

Grades: A from 90, B from 80, C from 70, D from 60, F below 60. A module that crashes scores 0.

A module that could not verify anything has no score (shown as `—`) and is excluded from the average: the weights of the other modules are rescaled. This currently applies to the Leaks module only, for example when no HIBP key is configured.

### History and export

Submitting a domain again adds a scan to its history. The scan page shows the score change since the previous scan and the findings that appeared or were resolved. From that page, a scan can be re-run either as a new history entry or in place, which overwrites its results. Reports can be exported as PDF.

### Scheduled scans and alerts

The **Scheduled scans** page (`/schedules`, linked from the home page) scans a domain again every day or every week. The first scan starts within a minute, unless others are waiting: scheduled scans run one at a time. Schedules are stored in the database, so a run missed while the application was stopped takes place at the next startup.

Each scheduled scan is compared with the previous scheduled scan of the domain in which no module failed. Manual scans are not used for the comparison. Until such a scheduled scan exists, no alert is sent, even for an incomplete scan. After that, an alert is sent when:

- the grade is lower, or the score lost at least 5 points. Only the modules verified in both scans are compared, so the scores in the alert can differ from the displayed ones;
- the scan is incomplete because a module failed. The scores are then not compared.

Scheduled scans are deleted after 90 days, except those still needed for the next comparison and the last one of each schedule. Scans launched by hand are kept.

To receive the alerts:

1. Create an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) in Slack, or in any service that accepts a JSON body with a `text` field and answers with a 2xx status.
2. Set its URL in `.env`: `ALERT_WEBHOOK_URL=https://hooks.slack.com/services/...`. All domains share this URL.
3. Run `./dev.sh up`: `restart` does not reload `.env`.

The page shows a warning when no webhook is configured, and the reason when the last alert of a domain could not be sent. A failed alert is not sent again.

The same operations are available through the API: see [`/api/schedules`](docs/DATA_MODEL.md#post-apischedules).

## Before You Scan

- **Authorization**: `nmap`, `testssl.sh`, the zone transfer attempt (AXFR) and, when enabled, the open relay test contact the target directly. Only scan domains you are authorized to test.
- **Open relay test**: disabled by default, enabled for every scan with `OPEN_RELAY_CHECK=true`. It asks up to 3 mail servers (MX) of the domain to accept a recipient at `example.com`, an external domain, and disconnects before the `DATA` command: no message is sent. The mail server can log the attempt as abuse and block the IP address of the scanner.
- **Access control**: the application has no authentication and serves plain HTTP. Keep it local or put it behind a protected access.
- **Rate limit**: 5 scan requests per minute per client IP address. In-place re-runs are counted separately for each scan, and the creation of schedules has its own quota of 5 per minute. Clients that reach nginx from the same address share the quota: this happens behind another reverse proxy, or with the NAT of Docker Desktop or Rancher Desktop.

### Known limitations

- **Leaks (HIBP)**: breaches are checked only if `HIBP_API_KEY` is set and the scanned domain is verified in the [HIBP dashboard](https://haveibeenpwned.com/Dashboard#Domains) of the account that owns the key. Otherwise, or if HIBP cannot be reached, the module reports an info finding and is excluded from the score.
- **Leaks (HIBP), oversized domains**: when a domain exceeds the HIBP subscription, the API may return only part of its breaches without saying so, and the module score can be too high.
- **Leaks (HIBP), sensitive breaches**: HIBP includes breaches it flags as sensitive in domain searches. Their names can appear in the findings, which anyone with access to the application can read.
- **MX checks**: STARTTLS and the MX certificate need outbound port 25. If it is blocked, the result is indeterminate and does not affect the score. The same applies to the open relay test: a blocked port gives no finding, so it looks the same as a server that refuses to relay.
- **Open relay, possible false positives**: the test stops before `DATA`, so a finding means that the server accepted the external recipient, not that it would deliver the message. A server can still reject the message after `DATA`. A server that trusts the network of the scanner can also accept the recipient without being open to everyone.
- **Open relay, possible false negatives**: sender and recipient are both at `example.com`, whose DNS declares that it neither sends mail (SPF `-all`) nor receives it (null MX). A server that checks these records can refuse the test and still relay to other domains.
- **SURBL / URIBL**: both refuse queries from large public DNS resolvers, so listings can be missed when the host uses one.
- **Subdomain takeover**: at most 30 subdomains are probed per scan.
- **Scheduled scans, server down**: a server that no longer responds while its DNS still answers does not always lower the score, so it may not trigger an alert. Do not rely on the alerts to monitor availability.

## Stack

- **Backend**: Python 3.12 — FastAPI + SQLAlchemy async + aiosqlite (SQLite)
- **Frontend**: SvelteKit 3 / Svelte 5 (static build via `adapter-static`) + nginx
- **Infra**: Docker Compose (2 services: backend + frontend)
- **CI/CD**: GitHub Actions → GHCR

## Quick Start

```bash
git clone https://github.com/your-user/SecurityScoreCard.git
cd SecurityScoreCard

# (Optional) Configure environment
cp .env.example .env
# Add ABUSEIPDB_API_KEY if you have one

# Build & start
./dev.sh up
```

The app is available at `http://localhost:8080`.

### dev.sh commands

| Command | Description |
|---------|-------------|
| `./dev.sh up` | Build & start containers |
| `./dev.sh down` | Stop & remove containers |
| `./dev.sh build` | Rebuild images only |
| `./dev.sh restart` | Restart containers |
| `./dev.sh logs` | Tail container logs |
| `./dev.sh ps` | Container status |

## VPS Deployment

### Prerequisites

- Docker + Docker Compose
- Port 8080 open (published by `docker-compose.yml`)

```bash
# Debian/Ubuntu
apt update && apt install -y docker.io docker-compose-plugin
```

### Install from the published images

Each release publishes both images on GHCR, so nothing is compiled on the server. They are built for `linux/amd64` only: on another architecture, [build from source](#build-from-source).

```bash
git clone https://github.com/frederictriquet/SecurityScoreCard.git /opt/securityscorecard
cd /opt/securityscorecard
cp .env.example .env
```

In `.env`, uncomment the two image lines:

```bash
BACKEND_IMAGE=ghcr.io/frederictriquet/securityscorecard-backend:latest
FRONTEND_IMAGE=ghcr.io/frederictriquet/securityscorecard-frontend:latest
```

Then download the images and start the containers:

```bash
docker compose pull && docker compose up -d
```

Do not use `--build` or `./dev.sh up` with this setup: both compile the images on the server.

#### Choose a version

`latest` is the most recent release. To stay on a given version, replace `latest` with its number, without the `v` of the Git tag and with the same number on both lines, for example `:0.1.0`. The [releases page](https://github.com/frederictriquet/SecurityScoreCard/releases) lists the versions.

#### Update

If `.env` pins a version, change the number on both lines first. With `latest`, leave `.env` as it is.

```bash
cd /opt/securityscorecard
git pull
docker compose pull && docker compose up -d
```

`git pull` updates `docker-compose.yml`, not the application, which comes from the images. Scans are kept in the `db_data` volume.

### Build from source

Leave `BACKEND_IMAGE` and `FRONTEND_IMAGE` commented out in `.env`.

```bash
git clone https://github.com/frederictriquet/SecurityScoreCard.git /opt/securityscorecard
cd /opt/securityscorecard
cp .env.example .env
docker compose up -d --build
```

To update:

```bash
cd /opt/securityscorecard
git pull
docker compose up -d --build
```

## Local Development

### Backend

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload   # http://localhost:8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev   # http://localhost:5173
```

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key (free tier) | No — falls back to Spamhaus DNS |
| `PHISHTANK_API_KEY` | PhishTank API key (raises the rate limit) | No — works without a key |
| `HIBP_API_KEY` | [Have I Been Pwned API key](https://haveibeenpwned.com/Dashboard#ApiKey) (paid subscription). Each scanned domain must also be verified in the HIBP account | No — without it, the Leaks module is excluded from the score |
| `OPEN_RELAY_CHECK` | Enables the [open relay test](#before-you-scan) of the mail servers: `1`, `true` or `yes`. Any other value leaves it disabled. Apply a change with `./dev.sh up`: `restart` does not reload `.env` | No — disabled by default |
| `ALERT_WEBHOOK_URL` | Slack-compatible incoming webhook that receives an alert when the score of a scheduled domain drops or when its scan is incomplete: see [Scheduled scans and alerts](#scheduled-scans-and-alerts). Keep it secret: whoever knows the URL can post to the channel. Apply a change with `./dev.sh up` | No — without it, alerts are not sent |

## Architecture

```
backend/
  app/
    main.py            FastAPI entry point
    models.py          SQLAlchemy models (Scan, Finding)
    schemas.py         Pydantic schemas
    database.py        Async SQLite config
    limiter.py         Rate limiting (slowapi)
    scheduler.py       Runs the scheduled scans
    alerts.py          Decides whether a scheduled scan deserves an alert
    webhook.py         Sends the alerts to a Slack-compatible webhook
    routers/           API routes
    scanners/
      base.py          Abstract BaseScanner
      orchestrator.py  Runs all scanners, computes score
      dns.py           13 DNS checks
      tls.py           18 TLS/SSL checks
      headers.py       Headers, cookies, web content, exposed files
      reputation.py    AbuseIPDB / Spamhaus
      subdomains.py    crt.sh, takeover detection
      leaks.py         HaveIBeenPwned
      ports.py         nmap port scan + WHOIS
frontend/
  src/
    routes/            SvelteKit pages
    lib/
      api.js           API client
      components/      Svelte components (ScoreGauge, ModuleCard, FindingRow…)
docker-compose.yml     2 services: backend + frontend
dev.sh                 Helper script
```

## License

MIT

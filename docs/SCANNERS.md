# Scanners Reference

## Common interface

Each scanner inherits from `BaseScanner` and implements `scan(domain)`.
It returns a `ScanResult` with a score (0-100) and a list of findings. A score of `None` means that nothing could be verified: the module is excluded from the global score.

## DNS Scanner (`dns.py`)

**Source**: dnspython via public resolvers (8.8.8.8, 1.1.1.1)
**Weight**: 20%

| Check | Severity if missing/bad |
|--------------|---------------------------|
| SPF record | High |
| DMARC present | High |
| DMARC policy (none/quarantine/reject) | Medium |
| DKIM (heuristic via TXT records) | Medium |
| DKIM key size (RSA < 2048 bits) | Medium |
| DKIM key revoked (empty `p=`) | Info |
| DNSSEC enabled | Low |
| MX records present | Info |
| Consistent TTLs | Info |

**Scoring**: Deductions per finding based on severity (critical:-30, high:-20, medium:-10, low:-5)

---

## TLS Scanner (`tls.py`)

**Source**: `ssl` stdlib for the handshake, `httpx` for the chain
**Weight**: 20%

| Check | Severity if missing/bad |
|--------------|---------------------------|
| Expired cert | Critical |
| Cert expires in < 30 days | High |
| TLS < 1.2 accepted | High |
| TLS 1.3 supported | Info (bonus) |
| Weak cipher suites (RC4, DES) | High |
| Self-signed certificate | Critical |
| Valid Subject Alternative Names | Medium |

---

## Headers Scanner (`headers.py`)

**Source**: `httpx` HEAD request on `https://{domain}`
**Weight**: 15%

| Header | Severity if missing |
|--------|--------------------|
| `Strict-Transport-Security` | High |
| `Content-Security-Policy` | Medium |
| `X-Frame-Options` | Medium |
| `X-Content-Type-Options` | Low |
| `Referrer-Policy` | Low |
| `Permissions-Policy` | Low |
| `Server` exposed (version) | Info |
| `X-Powered-By` exposed | Info |

---

## Reputation Scanner (`reputation.py`)

**Source**: AbuseIPDB API (free tier: 1000 req/day, API key required)
**Weight**: 20%

Steps:
1. Resolve `domain` → IP(s) via DNS
2. Query AbuseIPDB for each IP
3. Score based on the returned `abuseConfidenceScore`

| abuseConfidenceScore | Severity |
|----------------------|----------|
| > 80 | Critical |
| 50-80 | High |
| 20-50 | Medium |
| 5-20 | Low |
| < 5 | Info |

**Fallback**: if no API key, Spamhaus DNS-based check (free, no API).

**URLhaus** (check 7.6): the scanned host and its registrable domain are sent to the [URLhaus API](https://urlhaus-api.abuse.ch/) of abuse.ch (`URLHAUS_AUTH_KEY` required, free for non-commercial use).

| Answer | Result |
|--------|--------|
| At least one malware URL `online` | High finding |
| Recorded URLs, none `online` | Info finding |
| `no_results` for every host | Nothing |
| No key (no request is sent), network error, timeout, status other than 200, unreadable body, unexpected `query_status` | Info finding and a warning, score unchanged |

A failure on one host does not hide the listing of the other.

**VirusTotal** (check 7.7): the registrable domain is looked up with the [domain report](https://docs.virustotal.com/reference/domain-info) of the VirusTotal API (`VIRUSTOTAL_API_KEY` required). The result depends on the number of engines counted as `malicious` in `last_analysis_stats`:

| Answer | Result |
|--------|--------|
| At least 2 engines | Medium finding |
| 0 or 1 engine, or unknown domain (404) | Nothing |
| No key (no request is sent) | Nothing, logged at debug level |
| Quota reached, network error, timeout, any other status, unreadable body | "Undetermined" info finding and a warning, score unchanged |

At most 4 requests are sent in any 60 seconds, all scans of the process together. Beyond that, the check neither waits nor sends a request: its result is undetermined. The count is kept in memory, so it restarts from zero with the backend. The daily quota is not counted: VirusTotal answers 429 once it is exhausted.

**Network operator and country** (check 10.5): each public IP gives one info finding, built from the TXT records of [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) (free, no key):

1. `<reversed IPv4>.origin.asn.cymru.com` or `<reversed IPv6 nibbles>.origin6.asn.cymru.com` gives the numbers of the networks (ASN) that announce the address and the country of its block. If several blocks contain the address, only the smallest one counts.
2. `AS<number>.asn.cymru.com` gives the name of the operator. If this lookup fails, the finding shows the ASN alone.

The country is the one where the address block is registered, not the location of the server, and the operator can be a CDN placed in front of the site. `raw_data` holds `ip`, `country` and `networks` (a list of `asn` and `operator`). An address that no network announces gives no finding. A failed or malformed answer is logged as a warning and never changes the score.

---

## Subdomains Scanner (`subdomains.py`)

**Source**: `https://crt.sh/?q=%.{domain}&output=json` (Certificate Transparency)
**Weight**: 10%

- Lists all subdomains found in the CT logs
- Checks whether some subdomains point to abandoned services (dangling DNS)
- Findings = subdomains with a CNAME to nonexistent services (potential subdomain takeover)
- Requests ports 80 and 443 of the subdomains to find those served over unencrypted HTTP (check 8.3)
- Reports the names that reveal an internal or non-production environment (check 8.4)

The takeover and plain HTTP checks probe the same subdomains: the first 30 in alphabetical order.

**Internal names check**: a single medium finding lists all the names concerned, among all those returned by crt.sh. A name is reported when one of its labels is in `INTERNAL_LABELS`: `staging`, `stage`, `stg`, `preprod`, `pre-prod`, `dev`, `develop`, `development`, `test`, `testing`, `qa`, `uat`, `recette`, `sandbox`, `demo`, `preview`, `internal`, `intranet`, `private`, `corp`.

- Whole labels are compared, ignoring case: `a.dev.example.com` is reported, `latest.example.com` and `api-dev.example.com` are not
- The labels of the scanned domain do not count: a scan of `example.dev` does not report `www.example.dev`
- No request is sent: the finding does not tell whether the hosts still exist or can be reached
- The description gives the count and the first 20 names, `raw_data` the full list
- When crt.sh is unavailable, there is no finding and the failure is reported in a warning

**Plain HTTP check**: a single medium finding lists all the subdomains concerned. The result depends on the answer on port 80, after the redirects that stay in HTTP:

| Answer over HTTP | Result |
|------------------|--------|
| Page (2xx) or password prompt (401) | Listed in the finding |
| Redirect to HTTPS (not followed) | Nothing |
| 403, 404, 5xx, any other status | Nothing |
| Port closed, unknown host, internal address | Nothing, logged at debug level |
| Timeout or other network error | Nothing, reported in a warning |

The finding also tells whether HTTPS is available on each listed subdomain. It is not when port 443 does not answer, when its certificate is invalid, or when it redirects to HTTP. HTTPS alone never yields a finding.

Up to 10 requests run at the same time, each limited to 10 seconds with its redirects. Response bodies are not read.

**Internal addresses**: requests to subdomains go through `_get_public`, which any new check that contacts a subdomain must use.

- The host is resolved (IPv4 and IPv6) and not contacted if at least one address is private, loopback, link-local, reserved, multicast, unspecified, in `100.64.0.0/10`, or an IPv6 address mapping such an IPv4 address
- Redirects are followed manually, at most 10, and each host is checked in the same way
- The connection goes to the checked address, with the host name in the `Host` header and the TLS SNI, so that a second DNS lookup cannot lead elsewhere
- A subdomain skipped for this reason, or without an address, is logged at debug level only; any other failed probe is reported in a warning, except a closed port 80 in the plain HTTP check. None of them yields a finding

---

## Leaks Scanner (`leaks.py`)

**Source**: Have I Been Pwned API v3 (`HIBP_API_KEY` required, paid subscription)
**Weight**: 10%

Endpoint: `GET https://haveibeenpwned.com/api/v3/breachedDomain/{domain}`

HIBP only answers for domains verified in the account that owns the key.
The response maps each email alias of the domain to the names of its breaches. The severity depends on the number of distinct breaches, whatever the number of aliases:

| Distinct breaches | Severity |
|-------------------|----------|
| 0 (404 or empty response) | No finding, score 100 |
| 1-2 | Low |
| 3-5 | Medium |
| 6-10 | High |
| > 10 | Critical |

A single finding gives the count and up to 5 breach names. Aliases are never stored or displayed.

When nothing could be verified, the scanner returns an info finding and a score of `None`:

| Situation | Finding |
|-----------|---------|
| `HIBP_API_KEY` missing or empty (no request is sent) | Check not performed |
| 400 | Unsupported domain |
| 401 | API key rejected |
| 403 | Domain not verified, or not covered by the subscription |
| 429 | Rate limit exceeded |
| Any other status | Unexpected response |
| Network error | Connection error |
| Invalid or unexpected JSON | Unreadable response |

**Limit**: when a domain exceeds the subscription, HIBP may answer 200 with only part of the breaches. The response does not say so, and the score can be too high.

---

## Adding a scanner

1. Create `backend/app/scanners/myscanner.py` inheriting from `BaseScanner`
2. Implement `scan(self, domain: str) -> ScanResult`
3. Register it in `orchestrator.py` (the `SCANNERS` list)
4. Add its `name` to the `ModuleName` enum in `models.py`

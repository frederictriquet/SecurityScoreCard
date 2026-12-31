import asyncio
import base64
import json
import logging
import os
import random
import string
from dataclasses import dataclass
from typing import cast

import dns.exception
import dns.resolver
import dns.asyncresolver
import dns.rdtypes.ANY.MX
import dns.rdtypes.ANY.NS
import dns.rdtypes.ANY.TXT
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from app.scanners.base import (
    BaseScanner,
    FindingData,
    ScanResult,
    describe_error,
    log_failed_probes,
)
# Homograph analysis primitives shared with the validator (`schemas`).
# Centralized in `app.homograph` to avoid any divergence of the confusable
# character list between classification (here) and explanation (rejection).
from app.homograph import (
    CONFUSABLE_CHARS,
    alpha_scripts,
    is_legit_multiscript,
)

logger = logging.getLogger(__name__)

# Envelope of the open relay probe. example.com is reserved (RFC 2606), so
# neither address can belong to a real mailbox.
_RELAY_PROBE_SENDER = "relay-probe-sender@example.com"
_RELAY_PROBE_RECIPIENT = "relay-probe-recipient@example.com"

# Overall limit for one host, in seconds: the timeout of the probe itself
# applies to each SMTP exchange, not to the whole dialogue.
_RELAY_PROBE_DEADLINE = 15.0

_DKIM_SELECTORS = ("default", "google", "mail", "dkim", "k1", "selector1", "selector2")

# RFC 8301: signers should use RSA keys of at least 2048 bits.
_DKIM_MIN_RSA_BITS = 2048

# The name or the record does not exist: an answer, not a failed query.
_NEGATIVE_ANSWERS = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer)


def _log_dns_failure(check: str, name: str, exc: dns.exception.DNSException) -> None:
    """Log a query that gave a check no record, as a warning if it got no answer."""
    if isinstance(exc, _NEGATIVE_ANSWERS):
        logger.debug("dns: %s check: no record at %s", check, name)
        return
    logger.warning(
        "dns: %s check could not be completed, the DNS query for %s failed: %s",
        check, name, describe_error(exc),
    )


def _parse_dkim_tags(record: dns.rdtypes.ANY.TXT.TXT) -> dict[str, str]:
    """Tags of a DKIM key record, empty if the record is of another kind.

    A long record is split into several strings, to be joined without separator.
    """
    text = b"".join(record.strings).decode("ascii", errors="replace")
    tags: dict[str, str] = {}
    for part in text.split(";"):
        name, separator, value = part.partition("=")
        if separator:
            tags[name.strip()] = value.strip()
    # The version is optional, but a wildcard can return the SPF or DMARC record.
    return tags if tags.get("v", "DKIM1") == "DKIM1" else {}


def _dkim_rsa_key_size(tags: dict[str, str], name: str) -> int | None:
    """Size in bits of the RSA key of a DKIM record, None if it holds no readable one."""
    key_type = tags.get("k", "rsa")
    if key_type != "rsa":
        # Ed25519 keys have a fixed size; other types are unknown.
        logger.debug("dns: DKIM key size of %s not checked, key type %r", name, key_type)
        return None
    if "p" not in tags:
        logger.debug("dns: DKIM key size of %s not checked, no public key", name)
        return None
    try:
        der = base64.b64decode("".join(tags["p"].split()), validate=True)
        # Accepts both published formats, SubjectPublicKeyInfo and PKCS#1.
        key = load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm) as exc:
        logger.debug("dns: DKIM key of %s not readable: %s", name, describe_error(exc))
        return None
    if not isinstance(key, rsa.RSAPublicKey):
        logger.debug("dns: DKIM key of %s is not the announced RSA key", name)
        return None
    return key.key_size


@dataclass
class MxProbeResult:
    """Outcome of a single SMTP probe against an MX host (checks 9.1 + 9.2).

    starttls:
        ``True``  -> the server answered EHLO and advertised STARTTLS.
        ``False`` -> the server answered EHLO but STARTTLS is absent.
        ``None``  -> indeterminate (unreachable, port 25 blocked, EHLO refused).
    cert_ok (only meaningful when ``starttls`` is True):
        ``True``  -> TLS handshake completed and the certificate verified
                     (trust chain, expiry, hostname == MX host).
        ``False`` -> certificate verification failed; ``cert_error`` holds why.
        ``None``  -> handshake failed for a non-certificate reason (timeout,
                     reset...) -> indeterminate, never a finding.
    """
    starttls: bool | None
    cert_ok: bool | None = None
    cert_error: str | None = None


class DnsScanner(BaseScanner):
    name = "dns"
    weight = 0.20

    async def scan(self, domain: str) -> ScanResult:
        findings: list[FindingData] = []
        resolver = dns.asyncresolver.Resolver()
        resolver.nameservers = ["8.8.8.8", "1.1.1.1"]

        await asyncio.gather(
            self._check_spf(domain, resolver, findings),
            self._check_dmarc(domain, resolver, findings),
            self._check_dkim(domain, resolver, findings),
            self._check_dnssec(domain, resolver, findings),
            self._check_mx(domain, resolver, findings),
            self._check_starttls_mx(domain, resolver, findings),
            self._check_open_relay(domain, resolver, findings),
            self._check_caa(domain, resolver, findings),
            self._check_mta_sts(domain, resolver, findings),
            self._check_dane(domain, resolver, findings),
            self._check_spf_lookups(domain, resolver, findings),
            self._check_tls_rpt(domain, resolver, findings),
            self._check_bimi(domain, resolver, findings),
            self._check_axfr(domain, resolver, findings),
            self._check_wildcard(domain, resolver, findings),
            self._check_ns_redundancy(domain, resolver, findings),
            self._check_idn_homograph(domain, findings),
        )

        return ScanResult.from_findings(findings)

    async def _check_spf(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(domain, "TXT")
            spf_records = [r.to_text() for r in answers if "v=spf1" in r.to_text()]
            if not spf_records:
                findings.append(FindingData(
                    severity="high",
                    title="SPF missing",
                    description=f"No SPF record found for {domain}.",
                    remediation="Add a TXT record: v=spf1 include:... ~all",
                ))
            elif len(spf_records) > 1:
                findings.append(FindingData(
                    severity="medium",
                    title="SPF duplicated",
                    description="Multiple SPF records detected. Only the first one is used.",
                    remediation="Merge into a single SPF record.",
                ))
            else:
                spf = spf_records[0]
                if "+all" in spf:
                    findings.append(FindingData(
                        severity="critical",
                        title="SPF too permissive (+all)",
                        description="The +all policy allows anyone to send emails on behalf of the domain.",
                        remediation="Replace +all with ~all or -all.",
                    ))
        except dns.exception.DNSException as exc:
            _log_dns_failure("SPF", domain, exc)
            findings.append(FindingData(
                severity="high",
                title="SPF: unable to resolve",
                description=f"The DNS TXT query for {domain} failed.",
            ))

    async def _check_dmarc(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(f"_dmarc.{domain}", "TXT")
            records = [r.to_text() for r in answers if "v=DMARC1" in r.to_text()]
            if not records:
                findings.append(FindingData(
                    severity="high",
                    title="DMARC missing",
                    description=f"No DMARC record found at _dmarc.{domain}.",
                    remediation='Add: v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com',
                ))
            else:
                dmarc = records[0]
                if "p=none" in dmarc:
                    findings.append(FindingData(
                        severity="medium",
                        title="DMARC in monitoring mode (p=none)",
                        description="The none policy does not protect against spoofing, it only reports.",
                        remediation="Move to p=quarantine or p=reject once the reports have been analyzed.",
                    ))
        except dns.resolver.NXDOMAIN:
            findings.append(FindingData(
                severity="high",
                title="DMARC missing",
                description=f"No DMARC record found at _dmarc.{domain}.",
                remediation='Add: v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com',
            ))
        except dns.exception.DNSException as exc:
            _log_dns_failure("DMARC", f"_dmarc.{domain}", exc)

    async def _check_dkim(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        """Look for DKIM on common selectors (1.3) and check the key sizes (9.5).

        Any TXT answer counts as a selector, even if its key is revoked or not
        readable. Weak keys share one finding, so that they are deducted once.
        """
        failures: dict[str, BaseException | str] = {}

        async def _query(selector: str) -> list[dns.rdtypes.ANY.TXT.TXT] | None:
            try:
                answers = await resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            except _NEGATIVE_ANSWERS:
                return None
            except dns.exception.DNSException as exc:
                failures[selector] = exc
                return None
            # dnspython types the answer items as the base ``Rdata``; cast to the
            # concrete TXT record type to expose the ``strings`` attribute.
            return [cast(dns.rdtypes.ANY.TXT.TXT, r) for r in answers]

        answers = await asyncio.gather(*(_query(s) for s in _DKIM_SELECTORS))
        log_failed_probes(logger, f"dns: DKIM check of {domain}", failures, len(_DKIM_SELECTORS))

        weak_keys: list[tuple[str, int]] = []
        revoked: list[str] = []
        for selector, records in zip(_DKIM_SELECTORS, answers):
            for record in records or []:
                tags = _parse_dkim_tags(record)
                if tags.get("p") == "":
                    revoked.append(selector)
                    continue
                key_size = _dkim_rsa_key_size(tags, f"{selector}._domainkey.{domain}")
                if key_size is not None and key_size < _DKIM_MIN_RSA_BITS:
                    weak_keys.append((selector, key_size))

        if weak_keys:
            listed = ", ".join(f"{selector} ({size} bits)" for selector, size in weak_keys)
            findings.append(FindingData(
                severity="medium",
                title="Weak DKIM key",
                description=(
                    f"The following DKIM selector(s) publish an RSA key shorter than "
                    f"{_DKIM_MIN_RSA_BITS} bits: {listed}. An attacker who factors the "
                    "key can sign emails on behalf of the domain."
                ),
                remediation=(
                    f"Publish an RSA key of at least {_DKIM_MIN_RSA_BITS} bits under a new "
                    "selector, sign with it, then revoke the old key."
                ),
                raw_data=json.dumps({"weak_dkim_keys": [
                    {"selector": selector, "key_size": size} for selector, size in weak_keys
                ]}),
            ))
        if revoked:
            findings.append(FindingData(
                severity="info",
                title="DKIM key revoked",
                description=(
                    "The following DKIM selector(s) publish an empty public key, which "
                    f"means that the key is revoked: {', '.join(revoked)}."
                ),
                raw_data=json.dumps({"revoked_dkim_selectors": revoked}),
            ))

        # A selector whose query failed may exist: DKIM is absent only if every
        # selector got a negative answer.
        if not failures and all(records is None for records in answers):
            findings.append(FindingData(
                severity="medium",
                title="DKIM not detected",
                description="No common DKIM selector found. DKIM may be configured with a non-standard selector.",
                remediation="Check that DKIM is enabled with the email provider and publish the public key.",
            ))

    async def _check_dnssec(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        has_dnskey = False
        try:
            answers = await resolver.resolve(domain, "DNSKEY")
            has_dnskey = bool(answers)
        except dns.exception.DNSException as exc:
            _log_dns_failure("DNSSEC", domain, exc)
        if not has_dnskey:
            findings.append(FindingData(
                severity="low",
                title="DNSSEC not enabled",
                description="The domain does not use DNSSEC to sign its DNS records.",
                remediation="Enable DNSSEC with your registrar.",
            ))

    async def _check_mx(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            await resolver.resolve(domain, "MX")
        except dns.exception.DNSException as exc:
            _log_dns_failure("MX", domain, exc)
            findings.append(FindingData(
                severity="info",
                title="No MX record",
                description="The domain does not appear to receive emails (no MX record).",
            ))

    async def _check_starttls_mx(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        """Check STARTTLS support (9.1) and the MX TLS certificate (9.2).

        For every MX host we open a single SMTP connection on port 25, send EHLO
        and look for the STARTTLS capability in the advertised extensions. When
        STARTTLS is advertised, the same connection completes the TLS handshake
        and validates the certificate (trust chain, expiry, hostname against the
        MX host — not against the scanned domain).

        Critical caveat: outbound port 25 is very frequently blocked by cloud /
        CI / ISP networks (connection refused or timeout). When we cannot reach a
        host we treat the result as *indeterminate* — never as "STARTTLS missing"
        nor as an invalid certificate. Findings are only raised from a positive
        signal, so a blocked port can never degrade the score. Likewise, a TLS
        handshake that fails for a non-certificate reason is indeterminate for
        the certificate check.
        """
        try:
            mx_answers = await resolver.resolve(domain, "MX")
            # dnspython types the answer items as the base ``Rdata``; cast to the
            # concrete MX record type to expose the ``exchange`` attribute.
            mx_hosts = [
                str(cast(dns.rdtypes.ANY.MX.MX, r).exchange).rstrip(".")
                for r in mx_answers
            ]
        except dns.exception.DNSException as exc:
            _log_dns_failure("STARTTLS", domain, exc)
            return  # No MX → not applicable, no STARTTLS to check

        mx_hosts = [h for h in mx_hosts if h]
        if not mx_hosts:
            return

        probed_hosts = mx_hosts[:3]

        async def _probe(mx_host: str) -> MxProbeResult | None:
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(_probe_starttls, mx_host),
                    timeout=15,
                )
            except (asyncio.TimeoutError, OSError) as exc:
                logger.warning(
                    "dns: STARTTLS and TLS certificate of mail server %s not checked, "
                    "no result from port 25: %s",
                    mx_host, describe_error(exc),
                )
                return None  # timeout / network error → indeterminate

        # Probe the (up to 3) hosts concurrently. Outbound port 25 is almost
        # always blocked in cloud/CI deployments, so serial probing would add up
        # to the sum of every per-host timeout; running them together caps the
        # worst case at a single timeout.
        results = await asyncio.gather(*(_probe(h) for h in probed_hosts))

        missing: list[str] = []
        reachable = 0
        invalid_certs: list[tuple[str, str]] = []
        valid_certs: list[str] = []
        for mx_host, result in zip(probed_hosts, results):
            if result is None or result.starttls is None:
                continue  # could not connect (port 25 blocked, refused...): skip
            reachable += 1
            if result.starttls is False:
                missing.append(mx_host)
            elif result.cert_ok is True:
                valid_certs.append(mx_host)
            elif result.cert_ok is False:
                invalid_certs.append(
                    (mx_host, result.cert_error or "certificate verification failed")
                )
            # cert_ok None with STARTTLS advertised: handshake failed for a
            # non-certificate reason → indeterminate for 9.2, nothing to report.

        if missing:
            findings.append(FindingData(
                severity="high",
                title="STARTTLS not offered by MX",
                description=(
                    "The following mail server(s) accept SMTP connections but do "
                    f"not advertise STARTTLS: {', '.join(missing)}. Emails to these "
                    "servers are delivered in cleartext and can be intercepted."
                ),
                remediation="Enable STARTTLS on the mail server(s) to encrypt SMTP transport.",
                raw_data=json.dumps({"mx_without_starttls": missing}),
            ))
        elif reachable == 0:
            # Single indeterminate finding covering both 9.1 and 9.2: no MX
            # reachable on port 25 means neither STARTTLS nor the certificate
            # could be verified — do not add a second noisy info finding.
            findings.append(FindingData(
                severity="info",
                title="STARTTLS: MX not testable",
                description=(
                    "Could not reach any MX server on port 25 (often blocked by "
                    "the network), so STARTTLS support and the MX TLS "
                    "certificate could not be verified."
                ),
            ))

        # 9.2 — MX TLS certificate (only from positive signals).
        if invalid_certs:
            reasons = "; ".join(f"{host}: {reason}" for host, reason in invalid_certs)
            findings.append(FindingData(
                severity="medium",
                title="Invalid TLS certificate on MX",
                description=(
                    "The following mail server(s) presented an invalid TLS "
                    f"certificate during the STARTTLS handshake: {reasons}. "
                    "Sending servers that verify certificates (MTA-STS, DANE) "
                    "may refuse to deliver email to them."
                ),
                remediation=(
                    "Deploy a CA-signed certificate matching the MX hostname "
                    "on the mail server(s), e.g. with Let's Encrypt."
                ),
                raw_data=json.dumps({"mx_invalid_cert": dict(invalid_certs)}),
            ))
        elif valid_certs:
            findings.append(FindingData(
                severity="info",
                title="MX TLS certificate valid",
                description=(
                    "The mail server(s) tested over STARTTLS presented a valid "
                    "TLS certificate (trusted chain, hostname, expiry): "
                    f"{', '.join(valid_certs)}."
                ),
                raw_data=json.dumps({"mx_valid_cert": valid_certs}),
            ))

    async def _check_open_relay(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        """Check whether the MX hosts relay mail for external domains (9.3).

        Opt-in: unlike the other mail checks, this one asks the server to accept
        a message it should refuse, which its operator may log or block.

        Only an accepted external recipient raises a finding. A missing MX, a
        blocked port 25 or a temporary reply is indeterminate and stays silent,
        so the network the scan runs from can never degrade the score.
        """
        if not _open_relay_check_enabled():
            logger.debug("dns: open relay check disabled, %s not probed", domain)
            return

        try:
            mx_answers = await resolver.resolve(domain, "MX")
            # dnspython types the answer items as the base ``Rdata``; cast to the
            # concrete MX record type to expose the ``exchange`` attribute.
            mx_hosts = [
                str(cast(dns.rdtypes.ANY.MX.MX, r).exchange).rstrip(".")
                for r in mx_answers
            ]
        except dns.exception.DNSException as exc:
            _log_dns_failure("open relay", domain, exc)
            return

        probed_hosts = [h for h in mx_hosts if h][:3]

        async def _probe(mx_host: str) -> bool | None:
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(_probe_open_relay, mx_host),
                    timeout=_RELAY_PROBE_DEADLINE,
                )
            except (asyncio.TimeoutError, OSError) as exc:
                logger.warning(
                    "dns: open relay probe aborted for %s, no result from port 25: %s",
                    mx_host, describe_error(exc),
                )
                return None

        results = await asyncio.gather(*(_probe(h) for h in probed_hosts))
        open_relays = [h for h, accepted in zip(probed_hosts, results) if accepted]

        if open_relays:
            findings.append(FindingData(
                severity="critical",
                title="Open mail relay",
                description=(
                    "The following mail server(s) accepted, without authentication, "
                    "a recipient in an external domain they do not host: "
                    f"{', '.join(open_relays)}. An open relay lets anyone send spam "
                    "or phishing through the server and gets it blocklisted. The "
                    "probe stopped before the DATA command: no message was sent, "
                    "so actual delivery was not verified."
                ),
                remediation=(
                    "Restrict relaying to authenticated users and trusted networks, "
                    "and reject recipients outside the hosted domains "
                    "(e.g. reject_unauth_destination in Postfix)."
                ),
                raw_data=json.dumps({"mx_open_relay": open_relays}),
            ))

    # --- Phase 1: new checks ---

    async def _check_caa(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            await resolver.resolve(domain, "CAA")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            findings.append(FindingData(
                severity="medium",
                title="CAA missing",
                description="No CAA record. Any certificate authority can issue a certificate.",
                remediation='Add a CAA record: 0 issue "letsencrypt.org" (adapt to your CA).',
            ))
        except dns.exception.DNSException as exc:
            _log_dns_failure("CAA", domain, exc)

    async def _check_mta_sts(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(f"_mta-sts.{domain}", "TXT")
            records = [r.to_text() for r in answers if "v=STSv1" in r.to_text()]
            if not records:
                raise dns.resolver.NoAnswer()
        except dns.exception.DNSException as exc:
            _log_dns_failure("MTA-STS", f"_mta-sts.{domain}", exc)
            findings.append(FindingData(
                severity="low",
                title="MTA-STS not configured",
                description="MTA-STS is not enabled. Emails in transit can be intercepted (STARTTLS downgrade).",
                remediation="Publish a TXT record _mta-sts and host the policy at https://mta-sts.{domain}.",
            ))

    async def _check_dane(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            mx_answers = await resolver.resolve(domain, "MX")
            # dnspython types the answer items as the base ``Rdata``; cast to the
            # concrete MX record type to expose the ``exchange`` attribute.
            mx_hosts = [
                str(cast(dns.rdtypes.ANY.MX.MX, r).exchange).rstrip(".")
                for r in mx_answers
            ]
        except dns.exception.DNSException as exc:
            _log_dns_failure("DANE", domain, exc)
            return  # No MX, no DANE to check

        probed_hosts = mx_hosts[:3]
        failures: dict[str, BaseException | str] = {}
        for mx_host in probed_hosts:
            try:
                await resolver.resolve(f"_25._tcp.{mx_host}", "TLSA")
                return  # TLSA found, OK
            except _NEGATIVE_ANSWERS:
                continue
            except dns.exception.DNSException as exc:
                failures[mx_host] = exc
        log_failed_probes(logger, f"dns: DANE check of {domain}", failures, len(probed_hosts))

        findings.append(FindingData(
            severity="low",
            title="DANE/TLSA not configured",
            description="No TLSA record for the mail servers. DANE strengthens the security of email transport.",
            remediation="Publish TLSA records for _25._tcp.{mx_host} (requires DNSSEC).",
        ))

    async def _check_spf_lookups(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(domain, "TXT")
            spf = next(
                (r.to_text().strip('"') for r in answers if "v=spf1" in r.to_text()),
                None,
            )
            if not spf:
                return

            count = 0
            for token in spf.split():
                t = token.lower().lstrip("+-~?")
                if t.startswith(("include:", "redirect=")):
                    count += 1
                elif t in ("a", "mx") or t.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "ptr/", "exists:")):
                    count += 1

            if count > 10:
                findings.append(FindingData(
                    severity="medium",
                    title=f"SPF: too many DNS lookups ({count}/10 max)",
                    description="RFC 7208 limits to 10 DNS lookups. Beyond that, SPF is ignored by some servers.",
                    remediation="Reduce the includes or use SPF flattening.",
                ))
        except dns.exception.DNSException as exc:
            _log_dns_failure("SPF lookup count", domain, exc)

    # --- Phase 3: additional DNS checks ---

    async def _check_tls_rpt(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(f"_smtp._tls.{domain}", "TXT")
            records = [r.to_text() for r in answers if "v=TLSRPTv1" in r.to_text()]
            if not records:
                raise dns.resolver.NoAnswer()
        except dns.exception.DNSException as exc:
            _log_dns_failure("TLS-RPT", f"_smtp._tls.{domain}", exc)
            findings.append(FindingData(
                severity="low",
                title="TLS-RPT not configured",
                description="No TLS-RPT record (_smtp._tls). Email TLS transport failures are not reported.",
                remediation="Add: _smtp._tls TXT \"v=TLSRPTv1; rua=mailto:tls-reports@your-domain\"",
            ))

    async def _check_bimi(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            answers = await resolver.resolve(f"default._bimi.{domain}", "TXT")
            records = [r.to_text() for r in answers if "v=BIMI1" in r.to_text()]
            if not records:
                raise dns.resolver.NoAnswer()
        except dns.exception.DNSException as exc:
            _log_dns_failure("BIMI", f"default._bimi.{domain}", exc)
            findings.append(FindingData(
                severity="info",
                title="BIMI not configured",
                description="No BIMI record. The brand logo will not be displayed in compatible email clients.",
                remediation="Publish: default._bimi TXT \"v=BIMI1; l=<SVG logo URL>\" (requires DMARC p=quarantine or reject).",
            ))

    async def _check_axfr(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            ns_answers = await resolver.resolve(domain, "NS")
        except dns.exception.DNSException as exc:
            _log_dns_failure("zone transfer (AXFR)", domain, exc)
            return

        failures: dict[str, BaseException | str] = {}
        for ns in ns_answers:
            # Cast to the concrete NS record type to expose ``target``.
            ns_host = str(cast(dns.rdtypes.ANY.NS.NS, ns).target).rstrip(".")
            try:
                result = await asyncio.wait_for(
                    asyncio.to_thread(_try_axfr, ns_host, domain),
                    timeout=10,
                )
                if result:
                    findings.append(FindingData(
                        severity="critical",
                        title=f"DNS zone transfer possible (AXFR) via {ns_host}",
                        description="The DNS server allows a full zone transfer. An attacker can obtain all of the domain's DNS records.",
                        remediation="Restrict zone transfers (AXFR) to authorized secondary DNS servers.",
                    ))
                    return
            except (asyncio.TimeoutError, OSError, dns.exception.DNSException) as exc:
                failures[ns_host] = exc
        log_failed_probes(
            logger, f"dns: zone transfer (AXFR) check of {domain}", failures, len(ns_answers)
        )

    async def _check_wildcard(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        random_sub = "".join(random.choices(string.ascii_lowercase, k=16))
        try:
            await resolver.resolve(f"{random_sub}.{domain}", "A")
            findings.append(FindingData(
                severity="medium",
                title="Wildcard DNS detected",
                description="A wildcard record (*.domain) is configured. All subdomains, even nonexistent ones, resolve to an address.",
                remediation="Remove the wildcard DNS unless necessary. It can mask misconfigured subdomains.",
            ))
        except dns.exception.DNSException as exc:
            # No record for a random subdomain means no wildcard, as expected.
            _log_dns_failure("wildcard DNS", f"{random_sub}.{domain}", exc)

    async def _check_ns_redundancy(self, domain: str, resolver: dns.asyncresolver.Resolver, findings: list) -> None:
        try:
            ns_answers = await resolver.resolve(domain, "NS")
            ns_hosts = [
                str(cast(dns.rdtypes.ANY.NS.NS, r).target).rstrip(".")
                for r in ns_answers
            ]
        except dns.exception.DNSException as exc:
            _log_dns_failure("name server redundancy", domain, exc)
            return

        if len(ns_hosts) < 2:
            findings.append(FindingData(
                severity="medium",
                title=f"Insufficient NS ({len(ns_hosts)} server)",
                description="The domain has only a single DNS server. In case of an outage, the domain becomes unreachable.",
                remediation="Configure at least 2 DNS servers on distinct networks.",
            ))
            return

        # Check whether the NS are on distinct /24 networks
        ns_ips: list[str] = []
        failures: dict[str, BaseException | str] = {}
        for ns in ns_hosts[:4]:
            try:
                a = await resolver.resolve(ns, "A")
                ns_ips.append(str(a[0]))
            except _NEGATIVE_ANSWERS:
                continue
            except dns.exception.DNSException as exc:
                failures[ns] = exc
        log_failed_probes(
            logger, f"dns: name server network check of {domain}", failures, len(ns_hosts[:4])
        )

        if len(ns_ips) >= 2:
            networks = {ip.rsplit(".", 1)[0] for ip in ns_ips}
            if len(networks) < 2:
                findings.append(FindingData(
                    severity="medium",
                    title="NS servers on the same network",
                    description=f"The {len(ns_ips)} DNS servers are on the same /24 subnet. A network outage would affect them all.",
                    remediation="Spread the DNS servers across different physical networks.",
                ))


    async def _check_idn_homograph(self, domain: str, findings: list) -> None:
        """Passive detection of a homograph domain (IDN spoofing).

        Purely local analysis of the domain name: no network request (hence the
        absence of a `resolver` parameter, unlike the other DNS checks). The
        validator (`schemas.validate_domain`) converts the input to Punycode via
        `.encode("idna")`, so internationalized domains — including those a victim
        pastes in their visible Unicode form — arrive here encoded as `xn--`
        labels, ready to be decoded and analyzed.

        Known limitations:

        - The "confusable" detection relies on `CONFUSABLE_CHARS`, a partial
          allowlist (Cyrillic/Greek). Entire families of homoglyphs (Armenian,
          fullwidth, mathematical alphanumerics…) are not listed and fall back to
          "info". The most dangerous case (mix of Latin + another script, e.g.
          "pаypal") remains covered by the "mixed scripts" branch independently of
          this list.
        - Legitimate script combinations (Japanese Han+Kana, Korean Han+Hangul;
          cf. `app.homograph`) are whitelisted to avoid classifying perfectly
          valid IDNs as "high".
        - The Punycode conversion (validator + this check) relies on the stdlib
          `.encode("idna")` codec, which implements IDNA2003 and applies a silent
          mapping NOT conformant to modern browsers (UTS#46/IDNA2008) — e.g.
          "straße.de" → "strasse.de". For a tool comparing the appearance of a
          domain to its real form, the normalization may therefore differ from the
          one seen by the victim in their browser.
        """
        idn_labels: list[tuple[str, str]] = []  # (ASCII label, Unicode label)
        for label in domain.split("."):
            if not label.startswith("xn--"):
                continue
            try:
                unicode_label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError as exc:
                logger.warning(
                    "dns: homograph check skipped for label %s of %s, invalid punycode: %s",
                    label, domain, exc,
                )
                continue
            idn_labels.append((label, unicode_label))

        if not idn_labels:
            return  # Pure ASCII domain: no homograph risk

        for ascii_label, unicode_label in idn_labels:
            scripts = alpha_scripts(unicode_label)
            alpha = [c for c in unicode_label if c.isalpha()]
            raw = json.dumps({
                "label": ascii_label,
                "unicode": unicode_label,
                "scripts": sorted(scripts),
            })

            if len(scripts) > 1 and not is_legit_multiscript(scripts):
                findings.append(FindingData(
                    severity="high",
                    title="Homograph domain: mixed scripts",
                    description=(
                        f"The label \"{unicode_label}\" ({ascii_label}) mixes several "
                        f"writing systems ({', '.join(sorted(scripts))}). This is the "
                        "signature of a homograph attack: characters that look "
                        "identical to Latin letters imitate a legitimate domain."
                    ),
                    remediation="Verify the authenticity of the domain and compare it with the Punycode form (xn--).",
                    raw_data=raw,
                ))
            elif alpha and "LATIN" not in scripts and all(c in CONFUSABLE_CHARS for c in alpha):
                findings.append(FindingData(
                    severity="medium",
                    title="Potential homograph domain (confusable characters)",
                    description=(
                        f"The label \"{unicode_label}\" ({ascii_label}) is entirely composed "
                        "of non-Latin characters that look identical to Latin letters. "
                        "It can visually spoof a legitimate ASCII domain."
                    ),
                    remediation="Verify the authenticity of the domain and compare it with the Punycode form (xn--).",
                    raw_data=raw,
                ))
            else:
                findings.append(FindingData(
                    severity="info",
                    title="Internationalized domain (IDN)",
                    description=(
                        f"The label \"{unicode_label}\" ({ascii_label}) uses non-ASCII "
                        "characters (IDN). No suspicious script mix detected."
                    ),
                    raw_data=raw,
                ))


def _probe_starttls(mx_host: str, timeout: float = 7.0) -> MxProbeResult:
    """Probe a single MX host for STARTTLS support and certificate validity
    (blocking, run in a thread).

    One SMTP connection feeds both checks: EHLO + capability sniffing for 9.1,
    then — only if STARTTLS is advertised — the TLS handshake on the same
    connection for 9.2. The certificate is validated with the system trust
    store (``ssl.create_default_context()``: chain + expiry) and the hostname
    is verified against the MX host (``smtplib`` passes the connection host as
    ``server_hostname``), NOT against the scanned domain.

    A connection failure (port 25 blocked, refused, timeout) yields
    ``starttls=None`` and must NOT be read as a missing-STARTTLS signal; a
    handshake that fails for a non-certificate reason yields ``cert_ok=None``.
    """
    import smtplib
    import ssl

    result = MxProbeResult(starttls=None)
    try:
        with smtplib.SMTP(mx_host, port=25, timeout=timeout) as smtp:
            code, _ = smtp.ehlo()
            if code < 200 or code >= 400:
                # Cannot conclude
                logger.warning(
                    "dns: STARTTLS not checked, mail server %s refused EHLO (%s)", mx_host, code
                )
                return result
            if not smtp.has_extn("starttls"):
                result = MxProbeResult(starttls=False)
                return result
            result = MxProbeResult(starttls=True)
            try:
                smtp.starttls(context=ssl.create_default_context())
                result = MxProbeResult(starttls=True, cert_ok=True)
            except ssl.SSLCertVerificationError as exc:
                result = MxProbeResult(
                    starttls=True,
                    cert_ok=False,
                    cert_error=exc.verify_message or str(exc),
                )
            except (OSError, smtplib.SMTPException) as exc:
                # ssl.SSLError is an OSError subclass, so non-certificate
                # handshake failures (timeout, reset...) land here too.
                logger.warning(
                    "dns: TLS certificate of mail server %s not checked, handshake failed: %s",
                    mx_host, describe_error(exc),
                )
            return result
    except (OSError, smtplib.SMTPException) as exc:
        # Network / SMTP error → indeterminate, never a hit. ``result`` keeps
        # whatever was established before the failure (e.g. a cert verdict if
        # only the connection teardown blew up).
        if result.starttls is None:
            logger.warning(
                "dns: STARTTLS and TLS certificate of mail server %s not checked, "
                "SMTP connection on port 25 failed: %s",
                mx_host, describe_error(exc),
            )
        else:
            logger.debug("dns: SMTP session with %s ended badly: %s", mx_host, exc)
        return result


def _open_relay_check_enabled() -> bool:
    """Whether the operator opted in to the open relay check (off by default)."""
    return os.getenv("OPEN_RELAY_CHECK", "").strip().lower() in ("1", "true", "yes")


def _probe_open_relay(mx_host: str, port: int = 25, timeout: float = 7.0) -> bool | None:
    """Probe a single MX host for open relaying (blocking, run in a thread).

    Asks the server to accept a recipient in a domain it does not host, then
    disconnects: the transaction stops before DATA, so no message is ever sent.

    Returns:
        True  — RCPT TO accepted (250/251): the server agrees to relay.
        False — RCPT TO permanently rejected (5xx): relaying is refused.
        None  — indeterminate: connection failure (port 25 blocked, refused,
                timeout), EHLO or MAIL FROM refused, or temporary (4xx) reply.
                Must NOT be read as a signal either way.

    Known limitation (deduced, not verified against real servers): a server
    that checks the SPF policy or the null MX of example.com may reject the
    transaction before ruling on relaying, which yields a false negative.
    """
    import smtplib

    result: bool | None = None
    try:
        with smtplib.SMTP(mx_host, port=port, timeout=timeout) as smtp:
            code, _ = smtp.ehlo()
            if code != 250:
                logger.warning(
                    "dns: open relay probe inconclusive, EHLO refused by %s (%s)", mx_host, code
                )
                return None
            code, _ = smtp.mail(_RELAY_PROBE_SENDER)
            if code != 250:
                logger.warning(
                    "dns: open relay probe inconclusive, MAIL FROM refused by %s (%s)",
                    mx_host, code,
                )
                return None
            code, _ = smtp.rcpt(_RELAY_PROBE_RECIPIENT)
            if code in (250, 251):
                result = True
            elif 500 <= code < 600:
                result = False
            else:
                logger.warning(
                    "dns: open relay probe inconclusive RCPT TO reply from %s (%s)",
                    mx_host, code,
                )
        return result
    except (OSError, smtplib.SMTPException) as exc:
        # ``result`` keeps the RCPT TO verdict if only the teardown failed.
        if result is None:
            logger.warning(
                "dns: open relay probe of %s failed, SMTP session on port %d: %s",
                mx_host, port, describe_error(exc),
            )
        else:
            logger.debug("dns: SMTP session with %s ended badly: %s", mx_host, exc)
        return result


def _try_axfr(ns_host: str, domain: str) -> bool:
    """Attempt an AXFR zone transfer (blocking, to be run in a thread).

    False means that the server answered without giving the zone. A server that
    gives no answer (timeout, connection refused) raises.
    """
    import dns.exception
    import dns.query
    import dns.xfr
    import dns.zone
    try:
        zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=5))
        return len(zone.nodes) > 0
    except (dns.xfr.TransferError, dns.exception.FormError) as exc:
        logger.debug("dns: AXFR refused by %s for %s: %s", ns_host, domain, exc)
        return False

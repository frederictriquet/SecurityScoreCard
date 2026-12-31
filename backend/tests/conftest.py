"""Shared fixtures for the SecurityScoreCard test suite."""

import json
import os
import socket
import socketserver
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Create a temporary SQLite file for the tests.
# In-memory SQLite + StaticPool does not support concurrent sessions
# (asyncio.gather in the orchestrator), so we use a real file.
_test_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_test_db.close()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_test_db.name}"

# A test run must never post to the webhook of the developer's own environment.
os.environ.pop("ALERT_WEBHOOK_URL", None)

# Nor send requests to Google, URLhaus or VirusTotal with the developer's own keys.
os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
os.environ.pop("URLHAUS_AUTH_KEY", None)
os.environ.pop("VIRUSTOTAL_API_KEY", None)

import pytest
from unittest.mock import AsyncMock

import dns.asyncresolver
import dns.resolver
import dns.name
import dns.rdata
import dns.rdtypes.ANY.TXT

# Re-create the engine AFTER setting DATABASE_URL
import app.database as _db

_db.engine = _db.create_async_engine(_db.DATABASE_URL, echo=False)
_db.AsyncSessionLocal = _db.async_sessionmaker(_db.engine, expire_on_commit=False)

# The orchestrator imports AsyncSessionLocal at the top level: patch the reference
from app.scanners import orchestrator as _orch
from app.scanners import reputation as _reputation

_orch.AsyncSessionLocal = _db.AsyncSessionLocal


# ---------------------------------------------------------------------------
# Per-test database isolation
# ---------------------------------------------------------------------------


@pytest.fixture
async def isolated_db():
    """Give every test a private SQLite file and a fresh async engine.

    ``asyncio_mode = auto`` runs each test inside its own event loop. A single
    async engine shared across those loops corrupts aiosqlite's connection pool:
    connections (and their pending state) get bound to the loop that created
    them, so state bleeds between tests — manifesting as "database is locked",
    wrong row counts ("assert 1 == 7") or a stray module named "s".

    To stay reliable we build the engine — and dispose it — *inside* the test's
    own event loop, backed by a database file unique to that test, then point
    every module-level reference (``app.database`` globals consumed by
    ``get_db`` and the orchestrator's imported ``AsyncSessionLocal``) at it.
    """
    db_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db_file.close()
    url = f"sqlite+aiosqlite:///{db_file.name}"

    engine = _db.create_async_engine(url, echo=False)
    session_factory = _db.async_sessionmaker(engine, expire_on_commit=False)

    _db.engine = engine
    _db.AsyncSessionLocal = session_factory
    _orch.AsyncSessionLocal = session_factory

    async with engine.begin() as conn:
        await conn.run_sync(_db.Base.metadata.create_all)

    try:
        yield session_factory
    finally:
        await engine.dispose()
        os.unlink(db_file.name)


# ---------------------------------------------------------------------------
# VirusTotal quota
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def unused_virustotal_quota():
    """The requests are counted for the whole process: start each test from zero."""
    _reputation._virustotal_requests.clear()


# ---------------------------------------------------------------------------
# DNS resolver mock
# ---------------------------------------------------------------------------


class FakeDnsAnswer:
    """Simulate a dns.resolver answer containing TXT/MX/etc. records."""

    def __init__(self, records: list):
        self._records = records

    def __iter__(self):
        return iter(self._records)

    def __bool__(self):
        return bool(self._records)

    def __len__(self):
        return len(self._records)

    def __getitem__(self, index):
        return self._records[index]


class FakeTxtRecord:
    def __init__(self, text: str):
        self._text = text

    def to_text(self) -> str:
        return self._text

    @property
    def strings(self) -> tuple[bytes, ...]:
        record = dns.rdata.from_text("IN", "TXT", self._text)
        assert isinstance(record, dns.rdtypes.ANY.TXT.TXT)
        return record.strings


class FakeMxRecord:
    def __init__(self, exchange: str, preference: int = 10):
        self.exchange = dns.name.from_text(exchange)
        self.preference = preference


@pytest.fixture
def mock_resolver():
    """Return an AsyncMock configured like a dns.asyncresolver.Resolver."""
    resolver = AsyncMock(spec=dns.asyncresolver.Resolver)
    resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
    return resolver


@pytest.fixture
def fake_dns(monkeypatch):
    """Replace the system name lookup: ``fake_dns({host: [address, ...]})``.

    IP addresses resolve to themselves and any other host is unknown. Returns the list of
    the hosts looked up.
    """
    def install(records: dict[str, list[str]]) -> list[str]:
        lookups: list[str] = []
        system_lookup = socket.getaddrinfo

        def lookup(host, port, family=0, type=0, proto=0, flags=0):
            lookups.append(host)
            if host not in records:
                return system_lookup(host, port, family, type, proto, socket.AI_NUMERICHOST)
            return [
                (
                    socket.AF_INET6 if ":" in address else socket.AF_INET,
                    socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port or 0),
                )
                for address in records[host]
            ]

        monkeypatch.setattr(socket, "getaddrinfo", lookup)
        return lookups

    return install


# ---------------------------------------------------------------------------
# Local SMTP server
# ---------------------------------------------------------------------------


@contextmanager
def fake_smtp_server(**replies: str | None):
    """Run a local SMTP server and yield ``(port, received command lines)``.

    ``replies`` overrides the reply to a verb; None means never answering it.
    """
    answers = {
        "EHLO": "250 fake.test",
        "MAIL": "250 OK",
        "RCPT": "250 OK",
        "DATA": "354 Go ahead",
        "QUIT": "221 Bye",
        **replies,
    }
    received: list[str] = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 fake.test ESMTP\r\n")
            for raw in self.rfile:
                line = raw.decode("ascii").rstrip("\r\n")
                received.append(line)
                verb = line.split(" ")[0].upper()
                answer = answers.get(verb, "502 Command not implemented")
                if answer is None:
                    continue
                self.wfile.write(f"{answer}\r\n".encode("ascii"))
                if verb == "QUIT":
                    return

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server.server_address[1], received
        finally:
            server.shutdown()
            thread.join()


# ---------------------------------------------------------------------------
# Local alert webhook
# ---------------------------------------------------------------------------


@contextmanager
def fake_webhook(status: int | None = 200):
    """Run a local webhook and yield ``(base URL, received JSON bodies)``.

    Its answers quote the requested path, as some servers do. A ``status`` of
    None means closing the connection without answering.
    """
    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.headers["Content-Type"] == "application/json"
            length = int(self.headers["Content-Length"])
            received.append(json.loads(self.rfile.read(length)))
            if status is None:
                return
            body = f"Answer to POST {self.path}".encode()
            self.send_response(status)
            self.send_header("Location", f"{self.path}/moved")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}", received
        finally:
            server.shutdown()
            thread.join()


# ---------------------------------------------------------------------------
# Helpers to build cert_info (TLS)
# ---------------------------------------------------------------------------


def make_cert_info(
    *,
    not_after=None,
    issuer_cn="Let's Encrypt Authority X3",
    subject_cn="example.com",
    key_type="RSA",
    key_size: int | None = 2048,
    sig_algo="sha256",
    protocol="TLSv1.3",
    cipher="TLS_AES_256_GCM_SHA384",
    verified=True,
    is_wildcard=False,
    sans=None,
):
    from datetime import datetime, timezone, timedelta

    if not_after is None:
        not_after = datetime.now(timezone.utc) + timedelta(days=90)
    if sans is None:
        sans = ["example.com", "www.example.com"]
    return {
        "not_after": not_after,
        "issuer_cn": issuer_cn,
        "subject_cn": subject_cn,
        "key_type": key_type,
        "key_size": key_size,
        "sig_algo": sig_algo,
        "protocol": protocol,
        "cipher": cipher,
        "verified": verified,
        "is_wildcard": is_wildcard,
        "sans": sans,
    }

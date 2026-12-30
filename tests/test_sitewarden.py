import asyncio
import gzip
import json
import re
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main, net, scanner
from app.net import Page, ScanError
from tests.demo_target import Handler

ROOT = Path(__file__).parent.parent
TEXT = {p.stem: json.loads(p.read_text("utf-8")) for p in (ROOT / "static/i18n").glob("*.json")}


@pytest.fixture(autouse=True)
def reset():
    main.history.clear()
    Handler.extra = {}


@pytest.fixture
def demo(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(net, "LOCAL", True)
    monkeypatch.setattr(net, "HTTP_PORT", server.server_port)
    monkeypatch.setattr(net, "HTTPS_PORT", 1)
    yield Handler
    server.shutdown()


# ---- keep the scanner away from private networks ----

@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1",
                                "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1",
                                "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::"])
def test_private_addresses_refused(ip):
    assert not net.is_public(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses_allowed(ip):
    assert net.is_public(ip)


@pytest.mark.parametrize("raw", ["", "localhost", "127.0.0.1", "[::1]", "2130706433", "0x7f.1", "file:///etc/passwd",
                                 "http://user:pw@example.com", "example.com:22", "exa mple.com", "a" * 3000, "//"])
def test_bad_targets_refused(raw):
    with pytest.raises(ScanError):
        net.parse_host(raw)


def test_targets_cleaned():
    assert net.parse_host(" HTTPS://Example.com/path?q=1 ") == "example.com"
    assert net.parse_host("münchen.de") == "xn--mnchen-3ya.de"


def test_mixed_dns_answer_refused(monkeypatch):
    async def go():
        async def fake(*_, **__):
            return [(0, 0, 0, "", ("8.8.8.8", 0)), (0, 0, 0, "", ("10.0.0.5", 0))]
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
        await net.resolve("evil.example.com")
    with pytest.raises(ScanError, match="blocked_host"):
        asyncio.run(go())


def test_redirect_to_other_site_not_followed(monkeypatch):
    async def fake(url, verify=True):
        return Page(url, 302, httpx.Headers({"location": "http://169.254.169.254/"}), b"")
    monkeypatch.setattr(net, "fetch_once", fake)
    with pytest.raises(ScanError, match="offsite_redirect"):
        asyncio.run(net.fetch("https://example.com/"))


# ---- checks ----

def judge(headers=(), body=b"<html></html>", cookies=(), url="https://example.com/"):
    res = scanner.Result()
    scanner.check_page(Page(url, 200, httpx.Headers(dict(headers)), body, list(cookies)), res)
    return {f["id"] for f in res.findings}


def test_hardened_page_is_clean():
    assert judge({"content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "server": "nginx"},
                 cookies=["s=1; Secure; HttpOnly; SameSite=Lax"]) == set()


def test_weak_page():
    found = judge({"content-security-policy": "script-src * 'unsafe-inline'", "server": "Apache/2.4.1"},
                  b'<img src="http://example.com/a.png"><form action="http://example.com/x"></form>'
                  b'<script src="https://cdn.other.net/x.js"></script>', ["s=1", "csrftoken=2; Secure; SameSite=Lax"])
    assert found == {"csp_weak", "frame_missing", "nosniff_missing", "referrer_missing", "version_leak", "cookie_secure",
                     "cookie_httponly", "cookie_samesite", "mixed_content", "form_insecure", "sri_missing"}


def test_nonce_policy_accepted():
    assert "csp_weak" not in judge({"content-security-policy": "script-src 'nonce-abc' 'unsafe-inline'"})


def test_custom_404_is_not_a_leak():
    page = b"<!doctype html><title>Home</title>A_B=1\nC_D=2 INSERT INTO"
    assert not any(test(page) for _, _, _, test in scanner.PROBES)


def test_score_limits():
    assert scanner.score([]) == (100, "A")
    assert scanner.score([{"severity": "critical"}])[1] == "F"
    assert scanner.score([{"severity": "high"}])[1] == "C"


def test_scan_demo_site(demo, monkeypatch):
    async def no_records(_):
        return []
    monkeypatch.setattr(scanner, "txt", no_records)
    r = asyncio.run(scanner.scan("localhost", deep=True))
    ids = {f["id"] for f in r["findings"]}
    assert {"https_missing", "env_exposed", "git_exposed", "backup_exposed", "listing_exposed", "cors_open", "form_insecure",
            "csp_missing", "version_leak"} <= ids
    assert r["grade"] == "F" and "debug" in r["passed"]
    assert "fake" not in json.dumps(r)  # Secrets are never copied into a report.


def test_compressed_reply_is_capped():
    bomb = gzip.compress(b"a" * 20_000_000)
    assert len(net.unpack(bomb, "gzip", 1000)) == 1000
    assert net.unpack(gzip.compress(b"hello"), "gzip", 1000) == b"hello"
    assert net.unpack(b"plain", "", 1000) == b"plain"


def test_old_php():
    assert "php_outdated" in judge({"x-powered-by": "PHP/7.4.33"})
    assert "php_outdated" in judge({"x-powered-by": "PHP/7.4"})
    assert "php_outdated" not in judge({"x-powered-by": "PHP/8.5.1"})
    assert "php_outdated" not in judge({"x-powered-by": "PHP/9.0"})


# ---- API ----

def test_platform_subdomains():
    assert net.on_shared_domain("shop.onrender.com") and net.on_shared_domain("me.github.io")
    assert not net.on_shared_domain("www.example.com") and not net.on_shared_domain("shop.example.co.uk")


def test_error_page_is_not_judged(monkeypatch):
    async def resolve(_):
        return "8.8.8.8"

    async def fetch(url, verify=True):
        return Page(url if url.startswith("https") else url.replace("http", "https", 1), 503, httpx.Headers(), b"")
    monkeypatch.setattr(net, "resolve", resolve)
    monkeypatch.setattr(net, "fetch", fetch)
    monkeypatch.setattr(scanner, "certificate", lambda *_: ("ok", 60))
    monkeypatch.setattr(scanner, "old_tls", lambda *_: [])
    r = asyncio.run(scanner.scan("shop.onrender.com"))
    assert (r["score"], r["findings"], r["partial"]) == (None, [], True)


def test_needs_authorization():
    r = TestClient(main.app).post("/api/scan", json={"host": "example.com"})
    assert (r.status_code, r.json()["error"]) == (403, "not_authorized")


def test_full_scan_needs_proof(demo):
    owner, stranger = TestClient(main.app), TestClient(main.app)
    data = {"host": "localhost", "authorized": True, "deep": True}
    assert owner.post("/api/scan", json=data).json()["error"] == "not_verified"
    token = owner.post("/api/ownership", json={"host": "localhost"}).json()["token"]
    demo.extra = {"/.well-known/sitewarden.txt": token.encode()}
    assert owner.post("/api/scan", json=data).json()["deep"] is True
    stranger.post("/api/ownership", json={"host": "localhost"})
    assert stranger.post("/api/scan", json=data).json()["error"] == "not_verified"


def test_rate_limit(monkeypatch):
    monkeypatch.setattr(main, "SCANS_PER_HOUR", 2)

    async def fake(host, deep):
        return {}
    monkeypatch.setattr(scanner, "scan", fake)
    c = TestClient(main.app)
    codes = [c.post("/api/scan", json={"host": "example.com", "authorized": True}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_limit_ignores_invented_address(monkeypatch):
    monkeypatch.setattr(main, "SCANS_PER_HOUR", 2)
    monkeypatch.setenv("RENDER", "true")

    async def fake(host, deep):
        return {}
    monkeypatch.setattr(scanner, "scan", fake)
    c = TestClient(main.app)
    codes = [c.post("/api/scan", json={"host": f"s{i}.example.com", "authorized": True},
                    headers={"X-Forwarded-For": f"9.9.9.{i}", "CF-Connecting-IP": "8.8.8.8"}).status_code for i in range(3)]
    assert codes == [200, 200, 429]


def test_large_request_refused():
    c = TestClient(main.app)
    assert c.post("/api/scan", content=b"a" * 9000).status_code == 413
    assert c.post("/api/scan", content=iter([b"a"])).status_code == 413
    r = c.post("/api/scan", json={"host": "b" * 3000})
    assert r.status_code == 422 and "bbb" not in r.text


def test_own_headers():
    r = TestClient(main.app).get("/")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert judge(r.headers, r.content) == set()


# ---- languages ----

def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value]
    assert value.strip()
    return sorted(re.findall(r"\{\w+\}", value))


def test_languages_match():
    assert set(TEXT) == {"en", "fr", "de", "es", "zh"}
    for code, data in TEXT.items():
        assert shape(data) == shape(TEXT["en"]), code
    assert set(TEXT["en"]["findings"]) == set(scanner.SEVERITY)
    assert set(TEXT["en"]["checks"]) == set(scanner.AREA)

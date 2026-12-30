"""Security checks. Read-only: nothing is submitted, changed or exploited."""
import asyncio
import re
import socket
import ssl
import time
import warnings
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from . import net
from .net import Page, ScanError

AREA = {
    "https": "connection", "cert": "connection", "redirect": "connection",
    "tls": "connection", "hsts": "connection",
    "spf": "domain", "dmarc": "domain",
    "csp": "page", "frame": "page", "nosniff": "page", "referrer": "page",
    "banner": "page", "cookies": "page", "mixed": "page", "forms": "page", "sri": "page",
    "secrets": "files", "backups": "files", "debug": "files", "listing": "files", "cors": "files",
}
DEEP_CHECKS = [c for c, a in AREA.items() if a == "files"]
SEVERITY = {
    "https_missing": "critical", "cert_invalid": "critical", "cert_expiring": "medium",
    "redirect_missing": "high", "tls_old": "medium", "hsts_missing": "medium", "hsts_short": "low",
    "spf_missing": "medium", "spf_open": "high", "dmarc_missing": "medium", "dmarc_none": "low",
    "csp_missing": "medium", "csp_weak": "low", "frame_missing": "medium",
    "nosniff_missing": "low", "referrer_missing": "low", "version_leak": "low", "php_outdated": "high",
    "cookie_secure": "medium", "cookie_httponly": "low", "cookie_samesite": "low",
    "mixed_content": "medium", "form_insecure": "high", "sri_missing": "low",
    "env_exposed": "critical", "git_exposed": "critical", "backup_exposed": "critical",
    "debug_exposed": "medium", "listing_exposed": "medium", "cors_open": "high",
}
# Last day of official security updates, from php.net/supported-versions.php
PHP_END = {(8, 1): date(2025, 12, 31), (8, 2): date(2026, 12, 31), (8, 3): date(2027, 12, 31),
           (8, 4): date(2028, 12, 31), (8, 5): date(2029, 12, 31)}
ORDER = ["critical", "high", "medium", "low"]
WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3}


class Result:
    def __init__(self):
        self.findings, self.done, self.failed = [], set(), set()

    def ok(self, check):
        self.done.add(check)

    def add(self, check, finding, **params):
        self.done.add(check)
        self.failed.add(check)
        self.findings.append({"id": finding, "check": check, "area": AREA[check],
                              "severity": SEVERITY[finding], "params": params})


def score(findings):
    value = max(0, 100 - sum(WEIGHT[f["severity"]] for f in findings))
    levels = {f["severity"] for f in findings}
    if "critical" in levels:
        value = min(value, 39)
    elif "high" in levels:
        value = min(value, 69)
    grade = next(g for limit, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if value >= limit)
    return value, grade


# ---------- page content ----------

class Markup(HTMLParser):
    def __init__(self, base):
        super().__init__()
        self.base = base
        self.insecure = set()
        self.external = set()
        self.meta_csp = None
        self.generator = None
        self.referrer = False
        self.forms = []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        src = None
        if tag in ("script", "img", "iframe", "audio", "video", "source", "embed"):
            src = a.get("src")
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower():
            src = a.get("href")
        if src:
            url = urljoin(self.base, src.strip())
            if url.startswith("http://"):
                self.insecure.add(url)
            if (tag in ("script", "link") and not a.get("integrity")
                    and net.site_of(urlsplit(url).hostname or "")
                    != net.site_of(urlsplit(self.base).hostname or "")):
                self.external.add(url)
        if tag == "form":
            self.forms.append({"action": urljoin(self.base, a.get("action", "")), "password": False})
        if tag == "input" and a.get("type", "").lower() == "password" and self.forms:
            self.forms[-1]["password"] = True
        if tag == "meta":
            name = a.get("name", "").lower()
            if a.get("http-equiv", "").lower() == "content-security-policy":
                self.meta_csp = a.get("content")
            if name == "generator":
                self.generator = a.get("content")
            if name == "referrer":
                self.referrer = True


def directives(policy):
    out = {}
    for part in re.split(r"[;,]", policy or ""):
        words = part.split()
        if words:
            out.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return out


def check_page(page: Page, res: Result):
    h = page.headers
    markup = Markup(page.url)
    if "html" in h.get("content-type", "html"):
        try:
            markup.feed(page.body.decode("utf-8", "replace"))
        except (AssertionError, ValueError):
            pass

    header_csp = directives(h.get("content-security-policy"))
    csp = header_csp or directives(markup.meta_csp)
    scripts = csp.get("script-src", csp.get("default-src"))
    if not csp:
        res.add("csp", "csp_missing")
    else:
        strict = any(w.startswith(("'nonce-", "'sha")) for w in scripts or [])
        if scripts is None or "*" in scripts or ("'unsafe-inline'" in scripts and not strict):
            res.add("csp", "csp_weak")
        else:
            res.ok("csp")

    xfo = h.get("x-frame-options", "").strip().lower()
    if xfo in ("deny", "sameorigin") or ("frame-ancestors" in header_csp and "*" not in header_csp["frame-ancestors"]):
        res.ok("frame")
    else:
        res.add("frame", "frame_missing")

    if "nosniff" in h.get("x-content-type-options", "").lower():
        res.ok("nosniff")
    else:
        res.add("nosniff", "nosniff_missing")

    if h.get("referrer-policy") or markup.referrer:
        res.ok("referrer")
    else:
        res.add("referrer", "referrer_missing")

    leaks = [h[k] for k in ("server", "x-powered-by", "x-aspnet-version") if re.search(r"\d+\.\d+", h.get(k, ""))]
    if re.search(r"\d+\.\d+", markup.generator or ""):
        leaks.append(markup.generator)
    if leaks:
        res.add("banner", "version_leak", value=", ".join(leaks)[:120])
        php = re.search(r"\bPHP/(\d+)\.(\d+)", " ".join(leaks))
        if php:
            branch = int(php[1]), int(php[2])
            if branch < min(PHP_END) or date.today() > PHP_END.get(branch, date.max):
                res.add("banner", "php_outdated", version=f"{branch[0]}.{branch[1]}")
    else:
        res.ok("banner")

    missing = {"secure": [], "httponly": [], "samesite": []}
    for raw in page.cookies:
        first, *attrs = raw.split(";")
        name = first.split("=")[0].strip()[:40]
        have = {a.split("=")[0].strip().lower() for a in attrs}
        for attr in missing:
            if attr not in have and name not in missing[attr]:
                # Scripts must be able to read CSRF cookies, so do not flag them.
                if attr == "httponly" and re.search(r"csrf|xsrf", name, re.I):
                    continue
                missing[attr].append(name)
    res.ok("cookies")
    for attr, names in missing.items():
        if names:
            res.add("cookies", "cookie_" + attr, names=", ".join(names[:6]))

    if page.scheme == "https":
        if markup.insecure:
            res.add("mixed", "mixed_content", count=len(markup.insecure))
        else:
            res.ok("mixed")

    if any((f["password"] and page.scheme == "http") or f["action"].startswith("http://") and page.scheme == "https"
           for f in markup.forms):
        res.add("forms", "form_insecure")
    else:
        res.ok("forms")

    if markup.external:
        res.add("sri", "sri_missing", count=len(markup.external))
    else:
        res.ok("sri")


# ---------- connection ----------

def _handshake(ip, host, ctx):
    with socket.create_connection((ip, net.HTTPS_PORT), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert()


def certificate(ip, host):
    """Return (status, detail): ok/days, invalid/reason, or none."""
    try:
        cert = _handshake(ip, host, net.trusted_context())
        return "ok", int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    except ssl.SSLCertVerificationError as e:
        reasons = {10: "expired", 18: "selfsigned", 19: "selfsigned", 62: "hostname"}
        return "invalid", reasons.get(e.verify_code, "untrusted")
    except (OSError, ValueError):
        return "none", None


def old_tls(ip, host):
    found = []
    for version, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ctx = net.unverified_context()
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                ctx.minimum_version = ctx.maximum_version = version
            _handshake(ip, host, ctx)
            found.append(name)
        except (OSError, ValueError):
            continue
    return found


def check_hsts(page, res):
    m = re.search(r"max-age\s*=\s*\"?(\d+)", page.headers.get("strict-transport-security", ""), re.I)
    if not m or int(m[1]) == 0:
        res.add("hsts", "hsts_missing")
    elif int(m[1]) < 15_552_000:
        res.add("hsts", "hsts_short", days=int(m[1]) // 86400)
    else:
        res.ok("hsts")


# ---------- domain ----------

async def txt(name):
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5
    try:
        answer = await resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


async def check_email(host, res):
    domain = net.site_of(host)
    try:
        records = [t.lower() for t in await txt(domain) if t.lower().startswith("v=spf1")]
        if not records:
            res.add("spf", "spf_missing", domain=domain)
        elif re.search(r"\s\+?all\b", records[0]):
            res.add("spf", "spf_open", domain=domain)
        else:
            res.ok("spf")
    except (dns.exception.DNSException, OSError):
        pass  # Not answered: listed as not checked rather than guessed.
    try:
        records = [t.lower() for t in await txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
        if not records:
            res.add("dmarc", "dmarc_missing", domain=domain)
        elif re.search(r";\s*p\s*=\s*none", records[0]):
            res.add("dmarc", "dmarc_none", domain=domain)
        else:
            res.ok("dmarc")
    except (dns.exception.DNSException, OSError):
        pass


# ---------- exposed files: verified owners only ----------

def looks_html(b):
    return b.lstrip()[:200].lower().startswith((b"<!doctype", b"<html", b"<head"))


def is_env(b):
    return not looks_html(b) and len(re.findall(rb"(?m)^(?:export )?[A-Z][A-Z0-9_]+\s*=", b)) >= 2


def is_git(b):
    return bool(re.match(rb"ref: refs/|[0-9a-f]{40}\s*$", b))


def is_sql(b):
    return not looks_html(b) and bool(re.search(rb"CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", b))


def is_listing(b):
    return bool(re.search(rb"<title>\s*(Index of|Directory listing for) /", b, re.I))


PROBES = [
    ("secrets", "env_exposed", "/.env", is_env),
    ("secrets", "git_exposed", "/.git/HEAD", is_git),
    ("backups", "backup_exposed", "/backup.sql", is_sql),
    ("backups", "backup_exposed", "/dump.sql", is_sql),
    ("backups", "backup_exposed", "/database.sql", is_sql),
    ("backups", "backup_exposed", "/backup.zip", lambda b: b.startswith(b"PK\x03\x04")),
    ("backups", "backup_exposed", "/backup.tar.gz", lambda b: b.startswith(b"\x1f\x8b") or b[257:262] == b"ustar"),
    ("backups", "backup_exposed", "/wp-config.php.bak", lambda b: b"DB_PASSWORD" in b and not looks_html(b)),
    ("debug", "debug_exposed", "/phpinfo.php", lambda b: b"phpinfo()" in b and b"PHP Version" in b),
    ("debug", "debug_exposed", "/server-status", lambda b: b"Apache Server Status" in b),
    ("listing", "listing_exposed", "/uploads/", is_listing),
    ("listing", "listing_exposed", "/backup/", is_listing),
    ("listing", "listing_exposed", "/wp-content/uploads/", is_listing),
]


async def check_files(base, verify, res):
    hits, answered = {}, {}
    gate = asyncio.Semaphore(3)

    async def probe(check, finding, path, test):
        async with gate:
            try:
                page = await net.fetch_once(base + path, verify, 8192, {"Accept-Encoding": "identity"})
            except (httpx.HTTPError, ssl.SSLError, ScanError, OSError):
                answered.setdefault(check, []).append(False)
                return
        answered.setdefault(check, []).append(page.status not in (429, 503))
        if page.status == 200 and test(page.body):
            hits.setdefault((check, finding), []).append(path)

    await asyncio.gather(*(probe(*p) for p in PROBES))
    for (check, finding), paths in hits.items():
        res.add(check, finding, paths=", ".join(sorted(paths)))
    for check, results in answered.items():
        if all(results):
            res.ok(check)

    origin = "https://sitewarden-origin-test.example"
    try:
        page = await net.fetch_once(base + "/", verify, 1024, {"Origin": origin})
        if (page.headers.get("access-control-allow-origin") == origin
                and page.headers.get("access-control-allow-credentials", "").lower() == "true"):
            res.add("cors", "cors_open")
        else:
            res.ok("cors")
    except (httpx.HTTPError, ssl.SSLError, ScanError, OSError):
        pass


# ---------- the scan ----------

async def _try(url, verify=True):
    try:
        return await net.fetch(url, verify), None
    except ScanError as e:
        return None, e.code
    except (httpx.HTTPError, httpx.InvalidURL, ssl.SSLError, OSError, ValueError):
        return None, "unreachable"


async def scan(host: str, deep: bool = False) -> dict:
    started = time.monotonic()
    res = Result()
    ip = await net.resolve(host)
    cert_status, detail = await asyncio.to_thread(certificate, ip, host)

    verify = cert_status != "invalid"
    secure_page = error = None
    if cert_status != "none":
        secure_page, error = await _try(f"https://{host}/", verify)
    plain_page, plain_error = await _try(f"http://{host}/", verify)
    page = secure_page or plain_page
    if not page:
        raise ScanError("offsite_redirect" if "offsite_redirect" in (error, plain_error) else "unreachable")

    if cert_status == "none":
        res.add("https", "https_missing")
    else:
        res.ok("https")
        if cert_status == "invalid":
            res.add("cert", "cert_invalid", reason=detail)
        elif detail < 14:
            res.add("cert", "cert_expiring", days=max(detail, 0))
        else:
            res.ok("cert")
        # A closed port 80 is safe: nothing is served without encryption.
        if plain_page and plain_page.scheme == "http":
            if plain_page.status < 400:
                res.add("redirect", "redirect_missing")
        elif plain_page or plain_error == "unreachable":
            res.ok("redirect")
        old = await asyncio.to_thread(old_tls, ip, host)
        if old:
            res.add("tls", "tls_old", versions=", ".join(old))
        else:
            res.ok("tls")
        if secure_page and secure_page.scheme == "https" and secure_page.status < 400:
            check_hsts(secure_page, res)

    # An error or bot-protection page is not the real site: do not judge it as one.
    readable = page.status < 400
    if readable:
        await asyncio.to_thread(check_page, page, res)
    if host != "localhost" and not net.on_shared_domain(host):
        await check_email(host, res)
    if deep:
        same = page.host in (host, "www." + host)
        await check_files(f"{page.scheme}://{page.host if same else host}", verify, res)

    expected = [c for c in AREA if deep or c not in DEEP_CHECKS]
    res.findings.sort(key=lambda f: ORDER.index(f["severity"]))
    value, grade = score(res.findings)
    return {
        "host": host,
        "url": page.url,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration": round(time.monotonic() - started, 1),
        "deep": deep,
        "page_status": page.status,
        "partial": not readable,
        "score": value if readable else None,
        "grade": grade if readable else None,
        "findings": res.findings,
        "passed": [c for c in expected if c in res.done and c not in res.failed],
        "unchecked": [c for c in expected if c not in res.done],
    }

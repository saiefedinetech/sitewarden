"""Network access for scans.

Every request goes to an address that was resolved and checked first, so a
visitor cannot use the scanner to reach private or internal machines (SSRF).
"""
import asyncio
import ipaddress
import os
import re
import socket
import ssl
import zlib
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import certifi
import httpx
from publicsuffixlist import PublicSuffixList

# Local testing only. Always off on Render, whatever the variable says.
LOCAL = os.getenv("ALLOW_LOCAL_TARGETS") == "1" and not os.getenv("RENDER")
HTTP_PORT = int(os.getenv("LOCAL_HTTP_PORT", "80")) if LOCAL else 80
HTTPS_PORT = int(os.getenv("LOCAL_HTTPS_PORT", "443")) if LOCAL else 443

USER_AGENT = "Sitewarden/1.0 (authorized website security check)"
MAX_BODY = 1_000_000
TIMEOUT = httpx.Timeout(8.0, connect=5.0)
PSL = PublicSuffixList()
ICANN = PublicSuffixList(only_icann=True)
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class ScanError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def parse_host(raw: str) -> str:
    """Accept 'example.com' or a full URL, return a clean ASCII host name."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 2000:
        raise ScanError("invalid_host")
    try:
        parts = urlsplit(raw if "://" in raw else "https://" + raw)
        port = parts.port
        host = (parts.hostname or "").rstrip(".")
        if parts.scheme not in ("http", "https") or parts.username or parts.password:
            raise ValueError
        if port not in (None, 80, 443):
            raise ValueError
        host = host.encode("idna").decode().lower()
    except (ValueError, UnicodeError):
        raise ScanError("invalid_host")
    if LOCAL and host == "localhost":
        return host
    if not HOST_RE.match(host) or host.rsplit(".", 1)[1].isdigit():
        raise ScanError("invalid_host")
    return host


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        if ip in NAT64 or ip.sixtofour or ip.teredo:
            return False
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def resolve(host: str) -> str:
    """Return one checked address. Refuse if any address is not public."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), 6)
    except (OSError, UnicodeError, asyncio.TimeoutError):
        raise ScanError("dns_failed")
    addresses = [i[4][0] for i in infos]
    if not addresses:
        raise ScanError("dns_failed")
    if not LOCAL and not all(is_public(a) for a in addresses):
        raise ScanError("blocked_host")
    return next((a for a in addresses if ":" not in a), addresses[0])


def site_of(host: str) -> str:
    return PSL.privatesuffix(host) or host


def on_shared_domain(host: str) -> bool:
    """True for names such as shop.onrender.com, whose DNS belongs to the platform."""
    return (ICANN.privatesuffix(host) or host) != site_of(host)


def trusted_context() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=os.getenv("SSL_CERT_FILE") or certifi.where())


def unverified_context() -> ssl.SSLContext:
    # Used only to keep reading a site whose certificate was already reported.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def unpack(data: bytes, encoding: str, limit: int) -> bytes:
    """Decompress at most `limit` bytes, so a tiny reply cannot fill the memory."""
    if encoding.strip().lower() not in ("gzip", "x-gzip", "deflate"):
        return data[:limit]
    for window in (47, -15):  # gzip or zlib, then the headerless form some servers send
        try:
            return zlib.decompressobj(window).decompress(data, limit)
        except zlib.error:
            continue
    return b""


@dataclass
class Page:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    cookies: list = field(default_factory=list)

    @property
    def scheme(self):
        return urlsplit(self.url).scheme

    @property
    def host(self):
        return urlsplit(self.url).hostname


async def fetch_once(url: str, verify: bool = True, limit: int = MAX_BODY,
                     headers: dict | None = None) -> Page:
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme not in ("http", "https") or not host:
        raise ScanError("unreachable")
    secure = parts.scheme == "https"
    allowed = {HTTP_PORT, HTTPS_PORT, 80, 443}
    if parts.port and parts.port not in allowed:
        raise ScanError("unreachable")
    port = parts.port or (HTTPS_PORT if secure else HTTP_PORT)
    ip = await resolve(host)
    netloc = f"[{ip}]" if ":" in ip else ip
    target = f"{parts.scheme}://{netloc}:{port}{parts.path or '/'}"
    if parts.query:
        target += "?" + parts.query
    default = port == (443 if secure else 80)
    sent = {
        "Host": host if default else f"{host}:{port}",
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Encoding": "gzip",
        **(headers or {}),
    }
    ctx = trusted_context() if verify else unverified_context()
    async with httpx.AsyncClient(verify=ctx, timeout=TIMEOUT, trust_env=False) as client:
        # Connect to the checked address; the certificate is still matched to the name.
        async with client.stream("GET", target, headers=sent,
                                 extensions={"sni_hostname": host}) as r:
            body = bytearray()
            async for chunk in r.aiter_raw(16384):
                body += chunk
                if len(body) >= limit:
                    break
            body = unpack(bytes(body[:limit]), r.headers.get("content-encoding", ""), limit)
            return Page(url, r.status_code, r.headers, body,
                        r.headers.get_list("set-cookie"))


async def fetch(url: str, verify: bool = True, hops: int = 5) -> Page:
    """Follow redirects by hand, checking each address, inside the same site."""
    site = site_of(urlsplit(url).hostname)
    cookies = []
    for _ in range(hops + 1):
        page = await fetch_once(url, verify)
        cookies += page.cookies
        location = page.headers.get("location")
        if page.status not in (301, 302, 303, 307, 308) or not location:
            page.cookies = cookies
            return page
        url = urljoin(url, location)
        if site_of(urlsplit(url).hostname or "") != site:
            raise ScanError("offsite_redirect")
    raise ScanError("unreachable")

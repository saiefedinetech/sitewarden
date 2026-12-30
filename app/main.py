import asyncio
import hashlib
import hmac
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path

import dns.exception
import httpx
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import net, scanner
from .net import ScanError

log = logging.getLogger("sitewarden")
STATIC = Path(__file__).parent.parent / "static"
SECRET = (os.getenv("SECRET_KEY") or secrets.token_hex(32)).encode()
SCANS_PER_HOUR = int(os.getenv("SCANS_PER_HOUR", "20"))
COOKIE = "sv_client"
MAX_REQUEST = 8192
slots = asyncio.Semaphore(3)
history: dict[str, deque] = defaultdict(deque)

app = FastAPI(title="Sitewarden", docs_url=None, redoc_url=None, openapi_url=None)

STATUS = {"rate_limited": 429, "busy": 503, "not_verified": 403, "not_authorized": 403,
          "failed": 500, "timeout": 504}


@app.exception_handler(ScanError)
async def scan_error(_, exc: ScanError):
    return JSONResponse({"error": exc.code}, STATUS.get(exc.code, 422))


@app.exception_handler(RequestValidationError)
async def invalid_input(*_):
    return JSONResponse({"error": "invalid_host"}, 422)  # Never echo what was sent.


def too_large(request: Request) -> bool:
    if request.method in ("GET", "HEAD"):
        return False
    length = request.headers.get("content-length", "")
    return not length.isdigit() or int(length) > MAX_REQUEST


@app.middleware("http")
async def security_headers(request: Request, call_next):
    r = JSONResponse({"error": "invalid_host"}, 413) if too_large(request) else await call_next(request)
    r.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return r


def limit(key: str, allowed: int):
    now = time.monotonic()
    if len(history) > 5000:
        for k in [k for k, q in history.items() if not q or now - q[-1] > 3600]:
            del history[k]
    q = history[key]
    while q and now - q[0] > 3600:
        q.popleft()
    if len(q) >= allowed:
        raise ScanError("rate_limited")
    q.append(now)


def visitor(request: Request) -> str:
    # Render sits behind Cloudflare, which always overwrites this header.
    # X-Forwarded-For can be invented by the visitor, so it is only a fallback.
    if os.getenv("RENDER"):
        address = (request.headers.get("cf-connecting-ip")
                   or request.headers.get("x-forwarded-for", "").split(",")[0]).strip()
        if address:
            return address[:64]
    return (request.client.host if request.client else "unknown")


def token_for(client: str, host: str) -> str:
    # Tied to this browser: a code someone else published does not verify you.
    return hmac.new(SECRET, f"{client}|{host}".encode(), hashlib.sha256).hexdigest()[:40]


async def owns(client: str, host: str) -> bool:
    token = token_for(client, host)
    try:
        if any(token in t for t in await scanner.txt("_sitewarden." + host)):
            return True
    except (dns.exception.DNSException, OSError):
        pass
    for scheme in ("https", "http"):
        try:
            page = await net.fetch_once(f"{scheme}://{host}/.well-known/sitewarden.txt", limit=4096)
            if page.status == 200 and token in page.body.decode("utf-8", "replace").split():
                return True
        except (httpx.HTTPError, OSError, ScanError):
            continue
    return False


class HostIn(BaseModel):
    host: str = Field(max_length=2000)


class ScanIn(HostIn):
    authorized: bool = False
    deep: bool = False


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.post("/api/ownership")
async def ownership(data: HostIn, request: Request, response: Response):
    host = net.parse_host(data.host)
    client = request.cookies.get(COOKIE)
    if not client or len(client) > 100:
        client = secrets.token_urlsafe(24)
        response.set_cookie(COOKIE, client, max_age=31_536_000, httponly=True, samesite="lax",
                            secure=not net.LOCAL)
    return {"host": host, "token": token_for(client, host),
            "file": f"https://{host}/.well-known/sitewarden.txt", "record": f"_sitewarden.{host}"}


@app.post("/api/scan")
async def start_scan(data: ScanIn, request: Request):
    if not data.authorized:
        raise ScanError("not_authorized")
    host = net.parse_host(data.host)
    limit("v:" + visitor(request), SCANS_PER_HOUR)
    limit("h:" + host, SCANS_PER_HOUR)
    limit("all", SCANS_PER_HOUR * 20)  # Total ceiling, whatever address visitors claim.
    if slots.locked():
        raise ScanError("busy")
    async with slots:
        try:
            async with asyncio.timeout(75):
                if data.deep:
                    await net.resolve(host)
                    client = request.cookies.get(COOKIE)
                    if not client or not await owns(client, host):
                        raise ScanError("not_verified")
                return await scanner.scan(host, data.deep)
        except TimeoutError:
            raise ScanError("timeout")
        except ScanError:
            raise
        except Exception:
            log.exception("Scan failed")
            raise ScanError("failed")


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")

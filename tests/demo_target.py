"""A deliberately badly configured website for local tests. All secrets are fake.

    python tests/demo_target.py 8081
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html><title>Demo shop</title><meta name=generator content="ShopCMS 3.1.4">
<script src="https://cdn.example.net/a.js"></script><form action="/login"><input type=password name=p></form>"""
FILES = {
    "/.env": b"DB_PASSWORD=fake\nAPI_KEY=fake\n",
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/backup.sql": b"-- MySQL dump\nCREATE TABLE users (id int);\n",
    "/uploads/": b"<html><title>Index of /uploads/</title></html>",
}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "nginx/1.14.0", ""
    extra = {}

    def do_GET(self):
        body = FILES.get(self.path, PAGE if self.path == "/" else None)
        body = self.extra.get(self.path, body)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html" if self.path in ("/", "/uploads/") else "text/plain")
        self.send_header("Set-Cookie", "session=1")
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body or b"not found")

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8081), Handler).serve_forever()

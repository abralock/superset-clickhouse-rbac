"""In-process fake DefectDojo 2.40 API (stdlib http.server in a thread)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest


class FakeDD:
    def __init__(self):
        self.token = "abc"
        self.findings = []
        self.products = []       # [{"id", "name", "prod_type"}]
        self.product_types = []  # [{"id", "name"}]
        self.fail_after_pages = None  # None = never fail; N = fail once N finding pages were served
        self.status_on_fail = 503
        self.requests = []       # [{"method", "path", "query", "headers", "body"}]
        self.pages_served = 0
        self._lock = threading.Lock()
        self.server = None
        self.thread = None

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _record(self):
                parts = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with fake._lock:
                    fake.requests.append({
                        "method": self.command,
                        "path": parts.path,
                        "query": {k: v[0] for k, v in parse_qs(parts.query).items()},
                        "headers": {k: v for k, v in self.headers.items()},
                        "body": body,
                    })
                return parts

            def do_POST(self):
                parts = self._record()
                if parts.path == "/api/v2/api-token-auth/":
                    return self._send(200, {"token": fake.token})
                self._send(404, {"detail": "not found"})

            def do_GET(self):
                parts = self._record()
                q = {k: v[0] for k, v in parse_qs(parts.query).items()}
                if self.headers.get("Authorization") != "Token " + fake.token:
                    return self._send(401, {"detail": "Invalid token."})
                if parts.path == "/api/v2/findings/":
                    with fake._lock:
                        if (fake.fail_after_pages is not None
                                and fake.pages_served >= fake.fail_after_pages):
                            return self._send(fake.status_on_fail, {"detail": "boom"})
                        fake.pages_served += 1
                    return self._page(parts.path, q, fake._findings(q))
                if parts.path == "/api/v2/products/":
                    return self._page(parts.path, q, list(fake.products))
                if parts.path == "/api/v2/product_types/":
                    return self._page(parts.path, q, list(fake.product_types))
                self._send(404, {"detail": "not found"})

            def _page(self, path, q, rows):
                limit = int(q.get("limit", 10))
                offset = int(q.get("offset", 0))
                chunk = rows[offset:offset + limit]
                nxt = None
                if offset + limit < len(rows):
                    # Deliberately wrong host: clients must not follow it (proxy scenario).
                    nxt = "https://wrong.invalid%s?limit=%d&offset=%d" % (path, limit, offset + limit)
                prev = None if offset == 0 else "https://wrong.invalid%s?limit=%d&offset=%d" % (
                    path, limit, max(offset - limit, 0))
                self._send(200, {"count": len(rows), "next": nxt, "previous": prev, "results": chunk})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _findings(self, q):
        rows = list(self.findings)
        prod = q.get("test__engagement__product")
        if prod is not None:
            rows = [f for f in rows if str(
                f["related_fields"]["test"]["engagement"]["product"]["id"]) == prod]
        order = q.get("o", "id")
        if order == "-last_status_update":
            # Postgres DESC: NULLs first, then newest first (id as stable tiebreak).
            rows.sort(key=lambda f: f["id"])
            rows.sort(key=lambda f: f.get("last_status_update") or "", reverse=True)
            nulls = [f for f in rows if not f.get("last_status_update")]
            rows = nulls + [f for f in rows if f.get("last_status_update")]
        else:
            rows.sort(key=lambda f: f["id"])
        return rows


@pytest.fixture
def fake_dd():
    fake = FakeDD()
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()

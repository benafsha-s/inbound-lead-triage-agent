"""Thin stdlib HTTP adapter around WebhookService (no third-party web framework needed).

Local/MVP server. For the public internet put it behind a TLS-terminating reverse proxy (Caddy, nginx,
a cloud load balancer): the secret travels in a header, so it must never cross plain HTTP on an open network.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .safety import RedactingFormatter, scrub
from .webhook import Request, Response, WebhookService

logger = logging.getLogger("leadtriage.server")


def setup_logging(mode: str, secrets: tuple[str, ...] = (), level: int = logging.INFO) -> None:
    """All server logs go through a formatter that scrubs secrets, API keys, emails and phone numbers,
    and every line is tagged with the engine mode so MOCK and LIVE can never be confused."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter(f"%(asctime)s %(levelname)-7s [{mode}] %(message)s", secrets))
    root = logging.getLogger("leadtriage")
    root.handlers = [h for h in root.handlers if isinstance(h, logging.NullHandler)] + [handler]
    root.setLevel(level)
    root.propagate = False


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"   # on Windows SO_REUSEADDR would let another process steal the port

    def handle_error(self, request, client_address):  # never print tracebacks (they can contain request data)
        logger.warning("connection error: %s", scrub(type(sys.exc_info()[1]).__name__))


def make_server(service: WebhookService, host: str, port: int) -> ThreadingHTTPServer:
    slots = threading.BoundedSemaphore(service.cfg.max_concurrent)

    class Handler(BaseHTTPRequestHandler):
        server_version = "leadtriage"
        sys_version = ""                  # don't advertise the Python version
        timeout = 10                      # seconds; drops slow/stalled clients (slowloris)

        def log_message(self, fmt, *args):  # we emit our own structured, scrubbed request line
            pass

        def log_error(self, fmt, *args):
            logger.warning("http error: %s", scrub(fmt % args)[:120])

        def _send(self, resp: Response) -> None:
            body = json.dumps(resp.payload, ensure_ascii=False).encode("utf-8")
            self.send_response(resp.status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Connection", "close")
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _dispatch(self) -> None:
            headers = {k.lower(): v for k, v in self.headers.items()}
            if "transfer-encoding" in headers:                      # we only accept a declared Content-Length
                return self._send(Response(411, {"error": "length_required"}))
            try:
                declared = int(headers.get("content-length") or 0)
                if declared < 0:
                    raise ValueError
            except ValueError:
                return self._send(Response(400, {"error": "invalid_content_length"}))
            if not slots.acquire(blocking=False):
                return self._send(Response(503, {"error": "busy"}, {"Retry-After": "2"}))
            try:
                body = b""
                if 0 < declared <= service.cfg.max_body_bytes:       # never read an oversized body
                    body = self.rfile.read(declared)
                resp = service.handle(Request(self.command, self.path, headers, body,
                                              self.client_address[0], declared))
            finally:
                slots.release()
            self._send(resp)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch

    return _Server((host, port), Handler)

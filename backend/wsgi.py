"""
SecureHealth Chain - Production WSGI Adapter

Lets any production WSGI server (Gunicorn on Linux/Docker, Waitress on Windows)
serve the exact existing `SecureHealthHandler` routes, headers, cookies, and
middleware without duplicating a single endpoint:

    Linux / Docker:  gunicorn -w 1 --threads 8 -b 0.0.0.0:5000 backend.wsgi:application
    Windows:         waitress-serve --listen=0.0.0.0:5000 backend.wsgi:application

Also starts the transactional EHR anchor outbox worker once per process unless
`DISABLE_OUTBOX_WORKER=1`.
"""

import atexit
from contextlib import ExitStack
import importlib.util
import io
import os
import sys
from http.client import responses as http_responses
from typing import Callable, Iterable, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# Load backend/server.py explicitly so fl_core/server.py can never shadow it on sys.path.
_SERVER_SPEC = importlib.util.spec_from_file_location("shc_backend_server", os.path.join(_HERE, "server.py"))
_shc_server = importlib.util.module_from_spec(_SERVER_SPEC)
assert _SERVER_SPEC and _SERVER_SPEC.loader
_SERVER_SPEC.loader.exec_module(_shc_server)


class _SyntheticSocket:
    """Minimal socket adapter so BaseHTTPRequestHandler executes inside WSGI."""

    def __init__(self, raw_request: bytes):
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, buffsize: int = -1):
        if "r" in mode:
            return self._rfile
        return self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        pass


class _DummyServer:
    def __init__(self, host: str, port: int):
        self.server_address = (host, port)


def _parse_http_response(raw: bytes) -> Tuple[str, List[Tuple[str, str]], bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1").splitlines()
    if not lines:
        return f"500 {http_responses.get(500, 'Internal Server Error')}", [("Content-Type", "text/plain")], b"Empty response"
    parts = lines[0].split(" ", 2)
    status = f"{parts[1]} {parts[2] if len(parts) > 2 else http_responses.get(int(parts[1]), '')}".strip()
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        lk = k.strip().lower()
        # WSGI servers own hop-by-hop framing headers.
        if lk in ("transfer-encoding", "connection", "keep-alive"):
            continue
        headers.append((k.strip(), v.strip()))
    return status, headers, body


def _build_raw_request(environ: dict) -> bytes:
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"
    query = environ.get("QUERY_STRING", "")
    target = f"{path}?{query}" if query else path

    raw_length = str(environ.get("CONTENT_LENGTH") or "0")
    if not raw_length.isascii() or not raw_length.isdecimal() or len(raw_length) > 10:
        raise ValueError("Invalid body length")
    content_length = int(raw_length)
    if content_length > 8 * 1024 * 1024:
        raise OverflowError
    if any(c in target or c in method for c in ("\r", "\n", "\x00", " ")):
        raise ValueError("Invalid request target")
    if environ.get("HTTP_TRANSFER_ENCODING") or environ.get("HTTP_CONTENT_LENGTH") is not None:
        raise ValueError("Ambiguous request framing")
    body = environ["wsgi.input"].read(content_length) if content_length > 0 else b""

    if len(body) != content_length:
        raise ValueError("Incomplete body")
    header_lines = [f"{method} {target} HTTP/1.1"]
    host = environ.get("HTTP_HOST") or f"{environ.get('SERVER_NAME', '127.0.0.1')}:{environ.get('SERVER_PORT', '5000')}"
    header_lines.append(f"Host: {host}")
    if environ.get("CONTENT_TYPE"):
        header_lines.append(f"Content-Type: {environ['CONTENT_TYPE']}")
    if body:
        header_lines.append(f"Content-Length: {len(body)}")
    for key, val in environ.items():
        if key.startswith("HTTP_") and key != "HTTP_HOST":
            name = key[5:].replace("_", "-").title()
            header_lines.append(f"{name}: {val}")
    if environ.get("HTTP_X_FORWARDED_FOR") is None and environ.get("REMOTE_ADDR"):
        header_lines.append(f"X-Real-IP: {environ['REMOTE_ADDR']}")

    if any("\r" in line or "\n" in line or "\x00" in line for line in header_lines):
        raise ValueError("Invalid header")
    return ("\r\n".join(header_lines) + "\r\n\r\n").encode("iso-8859-1") + body


def application(environ: dict, start_response: Callable) -> Iterable[bytes]:
    try:
        raw_req = _build_raw_request(environ)
    except (ValueError, OverflowError) as exc:
        status = "413 Payload Too Large" if isinstance(exc, OverflowError) else "400 Bad Request"
        start_response(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [b'{"success":false,"message":"Invalid request body or headers."}']
    sock = _SyntheticSocket(raw_req)
    client_addr = (str(environ.get("REMOTE_ADDR") or "127.0.0.1"), int(environ.get("REMOTE_PORT") or 0))
    srv = _DummyServer(str(environ.get("SERVER_NAME") or "127.0.0.1"), int(environ.get("SERVER_PORT") or _shc_server.PORT))
    _shc_server.SecureHealthHandler(sock, client_addr, srv)
    status, headers, body = _parse_http_response(sock._wfile.getvalue())
    start_response(status, headers)
    return [body]


def _start_runtime(server):
    # Keep the same site maintenance lock as the interactive server for the worker lifetime.
    with ExitStack() as stack:
        stack.enter_context(server.SITE.runtime_lock())
        if server.DEPLOYMENT_MODE in {"staging", "production"} and not server.db_service.probe_database():
            raise RuntimeError("Persistent database unavailable. Refusing to start.")
        server.prepare_site_storage()
        if server.delivery_enabled():
            server.anchor_outbox_worker.start()
            stack.callback(server.anchor_outbox_worker.stop)
            stop, thread = server.start_anchor_worker()
            stack.callback(thread.join, 5)
            stack.callback(stop.set)
        return stack.pop_all()


_runtime = _start_runtime(_shc_server)
atexit.register(_runtime.close)

"""
SecureHealth Chain - Lightweight Local HTTPS Reverse Proxy (Windows Staging Helper)

Wraps http://127.0.0.1:5000 behind real TLS 1.2/1.3 on https://127.0.0.1:5443 using
fl_core/certs/server.crt & server.key (signed by fl_core/certs/ca.crt).
Sets X-Forwarded-Proto=https, HSTS, X-Content-Type-Options=nosniff, X-Frame-Options=DENY.
For local staging verification only (use Nginx/Caddy/cloud LB in real production).
"""

import argparse
import http.client
import http.server
import os
import socketserver
import ssl

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_CERT = os.path.join(ROOT, "fl_core", "certs", "server.crt")
DEFAULT_KEY = os.path.join(ROOT, "fl_core", "certs", "server.key")


class TLSProxyHandler(http.server.BaseHTTPRequestHandler):
    upstream_host = "127.0.0.1"
    upstream_port = 5000

    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        fwd_headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "connection", "transfer-encoding")
        }
        fwd_headers["Host"] = self.headers.get("Host", f"{self.upstream_host}:{self.upstream_port}")
        fwd_headers["X-Forwarded-Proto"] = "https"
        fwd_headers["X-Forwarded-For"] = self.client_address[0]
        conn = http.client.HTTPConnection(self.upstream_host, self.upstream_port, timeout=30)
        try:
            conn.request(self.command, self.path, body=body, headers=fwd_headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            msg = f"Upstream error: {exc}".encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        finally:
            conn.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _proxy

    def log_message(self, fmt, *args):
        print(f"[HTTPS Proxy] {self.client_address[0]} - {fmt % args}")


class ThreadedTLSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5443)
    parser.add_argument("--cert", default=DEFAULT_CERT)
    parser.add_argument("--key", default=DEFAULT_KEY)
    args = parser.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)

    srv = ThreadedTLSServer(("127.0.0.1", args.port), TLSProxyHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"[*] Local HTTPS Proxy listening on https://127.0.0.1:{args.port} -> http://127.0.0.1:5000")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] HTTPS Proxy stopped.")


if __name__ == "__main__":
    main()

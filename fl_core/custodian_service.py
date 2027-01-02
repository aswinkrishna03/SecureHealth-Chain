"""
SecureHealth Chain - Authenticated CKKS Aggregate Custodian HTTP Service

Replaces the staging placeholder with a real, isolated custodian daemon that holds
`ckks_secret.ctx` outside the Flower coordinator process:

- `GET  /health`            — unauthenticated liveness check (zero secrets/PHI).
- `POST /decrypt-aggregate` — requires `Authorization: Bearer <CUSTODIAN_API_TOKEN>`,
                              enforces quorum (`>= max(2, min_quorum)`), optional
                              `IdentityTrustRegistry` verification, ciphertext size cap,
                              finite/magnitude bounds, and append-only audit logging.

Run standalone:
    CUSTODIAN_API_TOKEN=<32+ random chars> python fl_core/custodian_service.py

HONEST LIMITATION: On a single host this is process-level key separation over HTTP
(loopback or private Docker network). Production requires separate host/VPC isolation,
mTLS between coordinator and custodian, HSM/KMS custody, and threshold CKKS decryption.
"""

import base64
import binascii
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from ckks_custodian import CKKSAggregateCustodian, DEFAULT_CUSTODIAN_AUDIT_LOG, MAX_CKKS_CT_BYTES

MAX_REQUEST_BODY_BYTES = int(MAX_CKKS_CT_BYTES * 1.4) + 65_536
MIN_TOKEN_LEN = 32
_PROTECTED_ENVS = {"staging", "production", "prod"}


def _deployment_mode() -> str:
    return (
        os.getenv("SHC_ENV")
        or os.getenv("SECUREHEALTH_ENV")
        or os.getenv("APP_ENV")
        or "production"
    ).strip().lower()


def validate_custodian_token(token: Optional[str], mode: Optional[str] = None) -> str:
    """Fails closed when token is missing or too short (strictly enforced in staging/production)."""
    cleaned = (token or "").strip()
    env = (mode or _deployment_mode()).strip().lower()
    if not cleaned:
        raise RuntimeError(
            "CUSTODIAN_API_TOKEN is required to run the CKKS custodian service (fail-closed)."
        )
    if env in _PROTECTED_ENVS and len(cleaned) < MIN_TOKEN_LEN:
        raise RuntimeError(
            f"CUSTODIAN_API_TOKEN must be at least {MIN_TOKEN_LEN} characters in {env} mode."
        )
    return cleaned


def _extract_bearer_token(header_val: Optional[str]) -> str:
    if not header_val:
        return ""
    parts = header_val.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()


def make_custodian_handler(
    custodian: CKKSAggregateCustodian,
    api_token: str,
    max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
):
    """Builds a ThreadingHTTPServer handler bound to a specific custodian and bearer token."""
    expected_token = api_token.encode("utf-8")
    blinding_lock = threading.Lock()
    # Ephemeral in-memory map: round_number -> { HOSPITAL_ID: (sample_count, [r_k]) }
    # Wiped immediately after generating the round's ZKP proof (never written to disk!).
    round_blindings: Dict[int, Dict[str, Tuple[int, List[int]]]] = {}

    class CustodianRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress default noisy stderr logging; custodian writes structured audit logs.
            return

        def _drain_unread_body(self, limit_bytes: int = 16 * 1024 * 1024) -> None:
            try:
                remaining = min(int(self.headers.get("Content-Length") or 0), limit_bytes)
            except (TypeError, ValueError):
                remaining = 0
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def _authorized(self) -> bool:
            presented = _extract_bearer_token(self.headers.get("Authorization"))
            if not presented:
                return False
            return hmac.compare_digest(presented.encode("utf-8"), expected_token)

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "securehealth-ckks-custodian",
                        "registry_attached": custodian.identity_registry is not None,
                    },
                )
                return
            self._send_json(404, {"success": False, "error": "Not found"})

        def do_POST(self) -> None:
            route = self.path.split("?", 1)[0]
            if route == "/submit-blinding":
                if not self._authorized():
                    self._drain_unread_body()
                    self._send_json(401, {"success": False, "error": "Unauthorized"})
                    return
                try:
                    clen = int(self.headers.get("Content-Length") or 0)
                    if clen <= 0 or clen > 262_144:
                        raise ValueError("Invalid body size")
                    b_body = json.loads(self.rfile.read(clen).decode("utf-8"))
                    rnd = int(b_body["round_number"])
                    hid = str(b_body["hospital_id"]).strip().upper()
                    n_i = int(b_body["sample_count"])
                    raw_r = b_body["blindings"]
                    if not hid or n_i <= 0 or not isinstance(raw_r, list) or not raw_r:
                        raise ValueError("Invalid blinding payload")
                    bl_ints = [int(v, 16) if isinstance(v, str) else int(v) for v in raw_r]
                except Exception:
                    self._send_json(400, {"success": False, "error": "Invalid blinding submission"})
                    return
                with blinding_lock:
                    round_blindings.setdefault(rnd, {})[hid] = (n_i, bl_ints)
                self._send_json(200, {"success": True, "round_number": rnd, "hospital_id": hid, "stored_count": len(bl_ints)})
                return

            if route != "/decrypt-aggregate":
                self._drain_unread_body()
                self._send_json(404, {"success": False, "error": "Not found"})
                return
            if not self._authorized():
                self._drain_unread_body()
                self._send_json(401, {"success": False, "error": "Unauthorized"})
                return

            try:
                content_length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                self._send_json(400, {"success": False, "error": "Invalid Content-Length"})
                return
            if content_length <= 0:
                self._send_json(400, {"success": False, "error": "Empty request body"})
                return
            if content_length > max_body_bytes:
                self._send_json(413, {"success": False, "error": "Request payload too large"})
                return

            raw_body = self.rfile.read(content_length)
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"success": False, "error": "Invalid JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"success": False, "error": "JSON body must be an object"})
                return

            ct_b64 = body.get("aggregate_ct_b64")
            hospitals = body.get("accepted_hospitals")
            round_number = body.get("round_number")
            min_quorum = body.get("min_quorum", 2)
            requester_id = str(body.get("requester_id") or "flower-coordinator")[:128]
            commitments = body.get("participant_commitments")

            if not isinstance(ct_b64, str) or not ct_b64.strip():
                self._send_json(400, {"success": False, "error": "aggregate_ct_b64 is required"})
                return
            if not isinstance(hospitals, list) or not all(isinstance(h, str) for h in hospitals):
                self._send_json(400, {"success": False, "error": "accepted_hospitals must be a list of strings"})
                return
            if not isinstance(round_number, int) or isinstance(round_number, bool) or round_number < 0:
                self._send_json(400, {"success": False, "error": "round_number must be a non-negative integer"})
                return
            if not isinstance(min_quorum, int) or isinstance(min_quorum, bool) or min_quorum < 1:
                self._send_json(400, {"success": False, "error": "min_quorum must be a positive integer"})
                return
            if commitments is not None and not isinstance(commitments, dict):
                self._send_json(400, {"success": False, "error": "participant_commitments must be an object"})
                return

            try:
                ct_bytes = base64.b64decode(ct_b64.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError):
                self._send_json(400, {"success": False, "error": "aggregate_ct_b64 is not valid base64"})
                return

            try:
                weights = custodian.decrypt_verified_aggregate(
                    aggregate_ct_bytes=ct_bytes,
                    round_number=round_number,
                    accepted_hospitals=hospitals,
                    min_quorum=min_quorum,
                    requester_id=requester_id,
                    participant_commitments=commitments,
                )
            except PermissionError as exc:
                self._send_json(403, {"success": False, "error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(422, {"success": False, "error": str(exc)})
                return
            except Exception:
                self._send_json(500, {"success": False, "error": "Custodian decryption failed"})
                return

            zkp_proof = None
            hospital_bundles = body.get("hospital_bundles")
            if isinstance(hospital_bundles, list) and hospital_bundles:
                try:
                    from zkp_fedavg import CKKS_ZKP_SCALE, N as SECP_N, generate_zkp_from_aggregate_blinding
                    with blinding_lock:
                        stored = dict(round_blindings.get(round_number) or {})
                    needed = [str(hb["hospital_id"]).strip().upper() for hb in hospital_bundles]
                    if all(h in stored for h in needed):
                        scale = int(hospital_bundles[0].get("scale") or CKKS_ZKP_SCALE)
                        total_s = sum(int(hb["sample_count"]) for hb in hospital_bundles)
                        num_p = int(hospital_bundles[0]["num_params"])
                        agg_bl = [
                            sum(int(hb["sample_count"]) * stored[str(hb["hospital_id"]).strip().upper()][1][k] for hb in hospital_bundles) % SECP_N
                            for k in range(num_p)
                        ]
                        w_sums = [int(round(float(weights[k]) * total_s * scale)) for k in range(num_p)]
                        zkp_proof = generate_zkp_from_aggregate_blinding(
                            round_number=round_number,
                            hospital_bundles=hospital_bundles,
                            weighted_sums=w_sums,
                            aggregated_blindings=agg_bl,
                            scale=scale,
                        )
                        with blinding_lock:
                            round_blindings.pop(round_number, None)
                except Exception as exc:
                    self._send_json(422, {"success": False, "error": f"ZKP proof generation failed: {exc}"})
                    return

            resp_payload: Dict[str, Any] = {
                "success": True,
                "round_number": round_number,
                "weights": [float(v) for v in weights.tolist()],
            }
            if zkp_proof is not None:
                resp_payload["zkp_proof"] = zkp_proof
            self._send_json(200, resp_payload)

    return CustodianRequestHandler


def create_custodian_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    custodian: Optional[CKKSAggregateCustodian] = None,
    api_token: Optional[str] = None,
    audit_log_path: str = DEFAULT_CUSTODIAN_AUDIT_LOG,
    tls_cert_path: Optional[str] = None,
    tls_key_path: Optional[str] = None,
    tls_ca_path: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, int]:
    import ssl
    token = validate_custodian_token(api_token if api_token is not None else os.getenv("CUSTODIAN_API_TOKEN"))
    active_custodian = custodian or CKKSAggregateCustodian(audit_log_path=audit_log_path)
    handler = make_custodian_handler(active_custodian, token)
    server = ThreadingHTTPServer((host, int(port)), handler)

    cert_p = (tls_cert_path if tls_cert_path is not None else os.getenv("CUSTODIAN_TLS_CERT", "")).strip()
    key_p = (tls_key_path if tls_key_path is not None else os.getenv("CUSTODIAN_TLS_KEY", "")).strip()
    ca_p = (tls_ca_path if tls_ca_path is not None else os.getenv("CUSTODIAN_TLS_CA", "")).strip()
    if cert_p or key_p or ca_p:
        if not (cert_p and key_p and ca_p):
            server.server_close()
            raise RuntimeError("Custodian mTLS requires all three: CUSTODIAN_TLS_CERT, CUSTODIAN_TLS_KEY, CUSTODIAN_TLS_CA.")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_p, keyfile=key_p)
        ctx.load_verify_locations(cafile=ca_p)
        ctx.verify_mode = ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    return server, int(server.server_address[1])


class RemoteCKKSCustodianClient:
    """
    Coordinator-side client for calling an isolated `custodian_service.py` process
    over authenticated HTTP/HTTPS (with optional genuine X.509 mTLS via `ssl.SSLContext`)
    so the Flower coordinator NEVER touches `ckks_secret.ctx`.
    Implements the exact same `decrypt_verified_aggregate()` interface as `CKKSAggregateCustodian`.
    """

    def __init__(
        self,
        base_url: str,
        api_token: str,
        timeout_seconds: float = 30.0,
        allow_internal_http: Optional[bool] = None,
        tls_ca_path: Optional[str] = None,
        tls_client_cert_path: Optional[str] = None,
        tls_client_key_path: Optional[str] = None,
    ):
        import ssl
        self.base_url = str(base_url or "").strip().rstrip("/")
        if not self.base_url:
            raise ValueError("CUSTODIAN_URL is required for RemoteCKKSCustodianClient.")
        if allow_internal_http is None:
            allow_http = os.getenv("ALLOW_INTERNAL_HTTP_CUSTODIAN", "0").strip().lower() in ("1", "true", "yes")
        else:
            allow_http = bool(allow_internal_http)
        if self.base_url.lower().startswith("http://") and _deployment_mode() in {"production", "prod"} and not allow_http:
            raise RuntimeError(
                "Refusing plaintext HTTP custodian URL in production mode. Use https:// or set "
                "ALLOW_INTERNAL_HTTP_CUSTODIAN=1 strictly for an encrypted private network."
            )
        if not (self.base_url.lower().startswith("http://") or self.base_url.lower().startswith("https://")):
            raise ValueError("CUSTODIAN_URL must start with http:// or https://.")
        self.api_token = validate_custodian_token(api_token)
        self.timeout_seconds = float(timeout_seconds)
        self.last_zkp_proof: Optional[Dict[str, Any]] = None

        ca_p = (tls_ca_path if tls_ca_path is not None else os.getenv("CUSTODIAN_TLS_CA", "")).strip()
        cert_p = (tls_client_cert_path if tls_client_cert_path is not None else os.getenv("CUSTODIAN_CLIENT_CERT", "")).strip()
        key_p = (tls_client_key_path if tls_client_key_path is not None else os.getenv("CUSTODIAN_CLIENT_KEY", "")).strip()
        self._ssl_ctx = None
        if self.base_url.lower().startswith("https://") and (ca_p or cert_p or key_p):
            ctx = ssl.create_default_context(cafile=ca_p or None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if cert_p or key_p:
                if not (cert_p and key_p):
                    raise ValueError("Custodian client mTLS requires both CUSTODIAN_CLIENT_CERT and CUSTODIAN_CLIENT_KEY.")
                ctx.load_cert_chain(certfile=cert_p, keyfile=key_p)
            self._ssl_ctx = ctx

    def health(self) -> Dict[str, Any]:
        import urllib.request
        with urllib.request.urlopen(
            f"{self.base_url}/health",
            timeout=min(self.timeout_seconds, 5.0),
            context=self._ssl_ctx,
        ) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def submit_blinding(
        self,
        round_number: int,
        hospital_id: str,
        sample_count: int,
        blindings: List[int],
    ) -> Dict[str, Any]:
        import urllib.request
        payload = {
            "round_number": int(round_number),
            "hospital_id": str(hospital_id),
            "sample_count": int(sample_count),
            "blindings": [f"{int(v):x}" for v in blindings],
        }
        req = urllib.request.Request(
            f"{self.base_url}/submit-blinding",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_token}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds, context=self._ssl_ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def decrypt_verified_aggregate(
        self,
        aggregate_ct_bytes: bytes,
        round_number: int,
        accepted_hospitals: List[str],
        min_quorum: int,
        requester_id: str = "flower-coordinator",
        participant_commitments: Optional[Dict[str, str]] = None,
        hospital_bundles: Optional[List[Dict[str, Any]]] = None,
    ):
        import urllib.error
        import urllib.request
        import numpy as np
        from common import NUM_PARAMS

        payload = {
            "aggregate_ct_b64": base64.b64encode(aggregate_ct_bytes).decode("ascii"),
            "round_number": int(round_number),
            "accepted_hospitals": [str(h) for h in accepted_hospitals],
            "min_quorum": int(min_quorum),
            "requester_id": str(requester_id),
        }
        if participant_commitments is not None:
            payload["participant_commitments"] = dict(participant_commitments)
        if hospital_bundles is not None:
            payload["hospital_bundles"] = list(hospital_bundles)

        req = urllib.request.Request(
            f"{self.base_url}/decrypt-aggregate",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_token}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds, context=self._ssl_ctx) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                err_body = json.loads(err.read().decode("utf-8"))
                msg = str(err_body.get("error") or err.reason)
            except Exception:
                msg = str(err.reason)
            if err.code in (401, 403):
                raise PermissionError(f"Remote CKKS custodian denied request ({err.code}): {msg}") from err
            if err.code in (400, 413, 422):
                raise ValueError(f"Remote CKKS custodian rejected aggregate ({err.code}): {msg}") from err
            raise RuntimeError(f"Remote CKKS custodian error ({err.code}): {msg}") from err

        if not body.get("success") or not isinstance(body.get("weights"), list):
            raise RuntimeError("Malformed response from remote CKKS custodian.")
        arr = np.asarray(body["weights"], dtype=np.float64)
        if arr.shape[0] != NUM_PARAMS or not np.all(np.isfinite(arr)):
            raise ValueError("Remote CKKS custodian returned invalid parameter vector.")
        self.last_zkp_proof = body.get("zkp_proof") if isinstance(body.get("zkp_proof"), dict) else None
        return arr


def main() -> None:
    host = os.getenv("CUSTODIAN_HOST", "0.0.0.0").strip() or "0.0.0.0"
    port = int(os.getenv("CUSTODIAN_PORT", "8090"))
    audit_log = os.getenv("CUSTODIAN_AUDIT_LOG", DEFAULT_CUSTODIAN_AUDIT_LOG).strip() or DEFAULT_CUSTODIAN_AUDIT_LOG
    server, bound_port = create_custodian_server(host=host, port=port, audit_log_path=audit_log)
    print(f"[*] CKKS Aggregate Custodian listening on {host}:{bound_port} (auth=bearer, mode={_deployment_mode()})", flush=True)
    stop_event = threading.Event()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

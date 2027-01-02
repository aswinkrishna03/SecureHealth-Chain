"""
SecureHealth Chain - Genuine gRPC Mutual TLS (mTLS) Transport for Flower 1.47

Security guarantees:
- Server uses `grpc.ssl_server_credentials(..., root_certificates=ca_cert, require_client_auth=True)`
  so OpenSSL strictly requires and verifies a CA-signed X.509 client certificate during TLS handshake.
- Client uses `grpc.ssl_channel_credentials(root_certificates=ca_cert, private_key=key, certificate_chain=cert)`
  so it presents its own hospital certificate & validates the server certificate chain/hostname.
- `MutualTLSAuthInterceptor` extracts the REAL OpenSSL-verified peer certificate from
  `context.auth_context()["x509_pem_cert"]` (NEVER trusts a spoofable metric!), checks validity
  dates, checks `IdentityTrustRegistry.is_certificate_authorized(hospital_id, cert_serial)`,
  and aborts with `UNAUTHENTICATED` on missing/expired/revoked/mismatched/untrusted certificates.
- Zero plaintext or one-way TLS fallback!
"""

import datetime
import os
import re
import threading
import uuid
from concurrent import futures
from contextlib import contextmanager
from queue import Queue
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

GRPC_MAX_MESSAGE_LENGTH = 536_870_912
GRPC_KEEPALIVE_MS = 210_000


def _decrypt_pem_private_key_if_needed(key_bytes: bytes, passphrase: Optional[bytes] = None) -> bytes:
    """
    Loads a PEM private key (encrypted with passphrase or unencrypted) and returns unencrypted
    DER/PEM bytes strictly in memory for gRPC TLS credentials (never written to disk or logged).
    """
    pw = passphrase
    if pw is None:
        env_pw = os.environ.get("FL_CLIENT_KEY_PASSPHRASE", "")
        pw = env_pw.encode("utf-8") if env_pw else None
    key_obj = serialization.load_pem_private_key(key_bytes, password=pw)
    return key_obj.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def build_mtls_server_credentials(
    ca_cert_bytes: bytes, server_cert_bytes: bytes, server_key_bytes: bytes,
    key_passphrase: Optional[bytes] = None,
) -> grpc.ServerCredentials:
    if not ca_cert_bytes or not server_cert_bytes or not server_key_bytes:
        raise ValueError("mTLS server requires CA cert, server cert, and server private key (fail-closed).")
    unenc_key = _decrypt_pem_private_key_if_needed(server_key_bytes, key_passphrase)
    return grpc.ssl_server_credentials(
        private_key_certificate_chain_pairs=[(unenc_key, server_cert_bytes)],
        root_certificates=ca_cert_bytes,
        require_client_auth=True,
    )


def build_mtls_client_credentials(
    ca_cert_bytes: bytes, client_cert_bytes: bytes, client_key_bytes: bytes,
    key_passphrase: Optional[bytes] = None,
) -> grpc.ChannelCredentials:
    if not ca_cert_bytes or not client_cert_bytes or not client_key_bytes:
        raise ValueError("mTLS client requires CA cert, hospital client cert, and client private key (fail-closed).")
    unenc_key = _decrypt_pem_private_key_if_needed(client_key_bytes, key_passphrase)
    return grpc.ssl_channel_credentials(
        root_certificates=ca_cert_bytes,
        private_key=unenc_key,
        certificate_chain=client_cert_bytes,
    )


def extract_verified_peer_cert_info(context: grpc.ServicerContext) -> Dict[str, Any]:
    """
    Extracts the OpenSSL-verified peer X.509 certificate from gRPC auth_context.
    Raises PermissionError if missing, unparseable, or expired.
    """
    auth_ctx = context.auth_context() or {}
    pem_list = auth_ctx.get("x509_pem_cert")
    if not pem_list:
        raise PermissionError("Missing TLS client certificate in gRPC auth_context.")
    pem_bytes = pem_list[0] if isinstance(pem_list[0], (bytes, bytearray)) else str(pem_list[0]).encode("utf-8")
    cert = x509.load_pem_x509_certificate(bytes(pem_bytes))

    now = datetime.datetime.now(datetime.timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise PermissionError("TLS client certificate is expired or not yet valid.")

    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cns or not str(cns[0].value).strip():
        raise PermissionError("TLS client certificate lacks subject Common Name (hospital_id).")

    return {
        "hospital_id": str(cns[0].value).strip().upper(),
        "cert_serial": hex(cert.serial_number),
        "cert_fingerprint": "0x" + cert.fingerprint(hashes.SHA256()).hex(),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
    }


class PeerCertStore:
    """Thread-safe map of authenticated gRPC peer ID -> verified X.509 cert metadata."""

    def __init__(self):
        self._lock = threading.Lock()
        self._peers: Dict[str, Dict[str, Any]] = {}

    def record(self, peer: str, info: Dict[str, Any]) -> None:
        with self._lock:
            self._peers[peer] = dict(info)

    def get(self, peer: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            item = self._peers.get(peer)
            return dict(item) if item else None

    def remove(self, peer: str) -> None:
        with self._lock:
            self._peers.pop(peer, None)


class MutualTLSAuthInterceptor(grpc.ServerInterceptor):
    """
    Validates EVERY incoming Flower RPC against the OpenSSL-verified X.509 client certificate,
    optional signed X.509 CRL (`crl_path` / `FL_CRL_PATH`), AND live IdentityTrustRegistry
    authorization (fail-closed on any error, expired/tampered CRL, or outage).
    """

    def __init__(
        self,
        identity_registry,
        peer_store: Optional[PeerCertStore] = None,
        crl_path: Optional[str] = None,
        ca_cert_path: Optional[str] = None,
        require_crl: Optional[bool] = None,
    ):
        self.identity_registry = identity_registry
        self.peer_store = peer_store or PeerCertStore()
        self.crl_path = (crl_path if crl_path is not None else os.getenv("FL_CRL_PATH", "")).strip() or None
        self.ca_cert_path = (ca_cert_path if ca_cert_path is not None else os.getenv("FL_CA_CERT_PATH", "")).strip() or None
        if require_crl is None:
            self.require_crl = os.getenv("REQUIRE_CRL", "0").strip().lower() in ("1", "true", "yes")
        else:
            self.require_crl = bool(require_crl)

    def _check_crl_bytes(self, pem_bytes: bytes) -> None:
        if not self.crl_path:
            if self.require_crl:
                raise PermissionError("REQUIRE_CRL=1 but FL_CRL_PATH is not configured (fail-closed).")
            return
        if not self.ca_cert_path:
            raise PermissionError("CRL enforcement requires FL_CA_CERT_PATH (fail-closed).")
        import tempfile
        from pki_crl import verify_cert_against_crl

        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".crt", delete=False) as tf:
                tf.write(pem_bytes)
                tmp_path = tf.name
            res = verify_cert_against_crl(tmp_path, self.ca_cert_path, self.crl_path)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        if not res.get("valid"):
            raise PermissionError(f"CRL check failed: {res.get('reason')}")

    def _authorize_context(self, context: grpc.ServicerContext) -> Dict[str, Any]:
        if self.identity_registry is None:
            raise PermissionError("IdentityTrustRegistry unavailable (fail-closed).")
        info = extract_verified_peer_cert_info(context)
        if self.crl_path or self.require_crl:
            pem_list = (context.auth_context() or {}).get("x509_pem_cert") or []
            if not pem_list:
                raise PermissionError("Missing TLS client certificate for CRL verification.")
            pem_bytes = pem_list[0] if isinstance(pem_list[0], (bytes, bytearray)) else str(pem_list[0]).encode("utf-8")
            self._check_crl_bytes(bytes(pem_bytes))
        res = self.identity_registry.is_certificate_authorized(info["hospital_id"], info["cert_serial"])
        if not res.get("authorized"):
            raise PermissionError(f"Client certificate rejected: {res.get('reason')}")
        info["node_address"] = res.get("node_address")
        self.peer_store.record(context.peer(), info)
        return info

    def intercept_service(self, continuation, handler_call_details):
        handler = continuation(handler_call_details)
        if handler is None:
            return None

        if handler.stream_stream is not None:
            orig = handler.stream_stream

            def wrapped_ss(request_iterator, context):
                try:
                    self._authorize_context(context)
                except Exception as exc:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, str(exc))
                    return
                try:
                    yield from orig(request_iterator, context)
                finally:
                    self.peer_store.remove(context.peer())

            return grpc.stream_stream_rpc_method_handler(
                wrapped_ss,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )

        if handler.unary_unary is not None:
            orig_uu = handler.unary_unary

            def wrapped_uu(request, context):
                try:
                    self._authorize_context(context)
                except Exception as exc:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, str(exc))
                    return
                return orig_uu(request, context)

            return grpc.unary_unary_rpc_method_handler(
                wrapped_uu,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )

        return handler


def create_mtls_flower_grpc_server(
    client_manager,
    server_address: str,
    ca_cert_bytes: bytes,
    server_cert_bytes: bytes,
    server_key_bytes: bytes,
    identity_registry,
    peer_store: Optional[PeerCertStore] = None,
    max_message_length: int = GRPC_MAX_MESSAGE_LENGTH,
    keepalive_time_ms: int = GRPC_KEEPALIVE_MS,
) -> Tuple[grpc.Server, PeerCertStore]:
    """Creates a Flower gRPC server strictly enforcing genuine mutual TLS + live registry auth."""
    from flwr.compat.server.grpc_bidi.grpc_server import (
        FlowerServiceServicer,
        add_FlowerServiceServicer_to_server,
    )

    store = peer_store or PeerCertStore()

    class _MTLSFlowerServiceServicer(FlowerServiceServicer):
        """Captures Flower's per-stream UUID `cid` and binds it to the OpenSSL-verified mTLS peer cert."""

        def __init__(self, cm, cert_store: PeerCertStore):
            super().__init__(cm)
            self._cert_store = cert_store
            self._orig_factory = self.client_proxy_factory
            self._tls = threading.local()

            def _thread_local_factory(cid: str, bridge):
                info = getattr(self._tls, "peer_info", None)
                if info is not None:
                    self._cert_store.record(cid, info)
                    bound = getattr(self._tls, "bound_cids", None)
                    if bound is not None:
                        bound.append(cid)
                return self._orig_factory(cid, bridge)

            self.client_proxy_factory = _thread_local_factory

        def Join(self, request_iterator, context):
            self._tls.peer_info = extract_verified_peer_cert_info(context)
            bound_cids = []
            self._tls.bound_cids = bound_cids
            try:
                yield from super().Join(request_iterator, context)
            finally:
                self._tls.peer_info = None
                self._tls.bound_cids = None
                for c in bound_cids:
                    self._cert_store.remove(c)

    creds = build_mtls_server_credentials(ca_cert_bytes, server_cert_bytes, server_key_bytes)
    interceptor = MutualTLSAuthInterceptor(identity_registry=identity_registry, peer_store=store)
    options = [
        ("grpc.max_send_message_length", max_message_length),
        ("grpc.max_receive_message_length", max_message_length),
        ("grpc.keepalive_time_ms", keepalive_time_ms),
    ]
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=100),
        options=options,
        interceptors=[interceptor],
    )
    servicer = _MTLSFlowerServiceServicer(client_manager, store)
    add_FlowerServiceServicer_to_server(servicer, server)
    bound = server.add_secure_port(server_address, creds)
    if bound == 0:
        raise RuntimeError(f"Failed to bind mTLS Flower server port at {server_address}.")
    return server, store


def start_mtls_flower_server(
    server_address: str,
    config,
    strategy,
    ca_cert_bytes: bytes,
    server_cert_bytes: bytes,
    server_key_bytes: bytes,
    identity_registry,
    peer_store: Optional[PeerCertStore] = None,
):
    """Runs Flower's standard Server/Strategy loop over genuine gRPC mutual TLS."""
    from flwr.compat.server.app import init_defaults, run_fl

    initialized_server, initialized_config = init_defaults(
        server=None, config=config, strategy=strategy, client_manager=None,
    )
    store = peer_store or getattr(strategy, "verified_tls_peers", None) or PeerCertStore()
    if hasattr(strategy, "verified_tls_peers"):
        strategy.verified_tls_peers = store

    grpc_server, store = create_mtls_flower_grpc_server(
        client_manager=initialized_server.client_manager(),
        server_address=server_address,
        ca_cert_bytes=ca_cert_bytes,
        server_cert_bytes=server_cert_bytes,
        server_key_bytes=server_key_bytes,
        identity_registry=identity_registry,
        peer_store=store,
    )
    grpc_server.start()
    try:
        return run_fl(server=initialized_server, config=initialized_config)
    finally:
        grpc_server.stop(grace=1)


def create_mtls_grpc_channel(
    server_address: str,
    ca_cert_bytes: bytes,
    client_cert_bytes: bytes,
    client_key_bytes: bytes,
    max_message_length: int = GRPC_MAX_MESSAGE_LENGTH,
    ssl_target_name_override: Optional[str] = None,
    key_passphrase: Optional[bytes] = None,
) -> grpc.Channel:
    """Creates a genuine mTLS gRPC channel validating the server cert and presenting the client cert."""
    creds = build_mtls_client_credentials(ca_cert_bytes, client_cert_bytes, client_key_bytes, key_passphrase)
    options = [
        ("grpc.max_send_message_length", max_message_length),
        ("grpc.max_receive_message_length", max_message_length),
        ("grpc.keepalive_time_ms", GRPC_KEEPALIVE_MS),
    ]
    if server_address.startswith(("127.0.0.1:", "localhost:", "[::1]:")):
        options.append(("grpc.enable_http_proxy", 0))
    if ssl_target_name_override:
        options.append(("grpc.ssl_target_name_override", ssl_target_name_override))
    return grpc.secure_channel(server_address, creds, options=options)


def start_mtls_flower_client(
    server_address: str,
    client,
    ca_cert_bytes: bytes,
    client_cert_bytes: bytes,
    client_key_bytes: bytes,
    max_message_length: int = GRPC_MAX_MESSAGE_LENGTH,
    ssl_target_name_override: Optional[str] = None,
    key_passphrase: Optional[bytes] = None,
) -> None:
    """
    Runs a Flower Client over genuine gRPC mutual TLS (client presents its X.509 cert + key,
    strictly validates the server cert against `ca_cert_bytes`). Fails closed on any TLS error.
    """
    from flwr.common import serde
    from flwr.compat.common import recorddict_compat as compat
    from flwr.proto.transport_pb2 import ClientMessage, Reason, ServerMessage
    from flwr.proto.transport_pb2_grpc import FlowerServiceStub
    from flwr.client.message_handler.message_handler import handle_legacy_message_from_msgtype
    from flwr.app import DEFAULT_TTL, Context, Metadata, RecordDict
    from flwr.app.message import make_message
    from flwr.app.message_type import MessageType
    from flwr.common.constant import MessageTypeLegacy
    from flwr.supercore.date import now

    channel = create_mtls_grpc_channel(
        server_address=server_address,
        ca_cert_bytes=ca_cert_bytes,
        client_cert_bytes=client_cert_bytes,
        client_key_bytes=client_key_bytes,
        max_message_length=max_message_length,
        ssl_target_name_override=ssl_target_name_override,
        key_passphrase=key_passphrase,
    )
    queue: Queue[Optional[ClientMessage]] = Queue(maxsize=1)
    stub = FlowerServiceStub(channel)
    server_iter: Iterator[ServerMessage] = stub.Join(iter(queue.get, None))
    ctx = Context(run_id=0, node_id=0, node_config={}, state=RecordDict(), run_config={})

    try:
        for proto in server_iter:
            field = proto.WhichOneof("msg")
            if field == "get_properties_ins":
                rd = compat.getpropertiesins_to_recorddict(serde.get_properties_ins_from_proto(proto.get_properties_ins))
                mtype = MessageTypeLegacy.GET_PROPERTIES
            elif field == "get_parameters_ins":
                rd = compat.getparametersins_to_recorddict(serde.get_parameters_ins_from_proto(proto.get_parameters_ins))
                mtype = MessageTypeLegacy.GET_PARAMETERS
            elif field == "fit_ins":
                rd = compat.fitins_to_recorddict(serde.fit_ins_from_proto(proto.fit_ins), False)
                mtype = MessageType.TRAIN
            elif field == "evaluate_ins":
                rd = compat.evaluateins_to_recorddict(serde.evaluate_ins_from_proto(proto.evaluate_ins), False)
                mtype = MessageType.EVALUATE
            elif field == "reconnect_ins":
                queue.put(ClientMessage(disconnect_res=ClientMessage.DisconnectRes(reason=Reason.ACK)))
                break
            else:
                raise ValueError(f"Unsupported Flower ServerMessage field: {field}")

            msg = make_message(
                metadata=Metadata(
                    run_id=0, message_id=str(uuid.uuid4()), src_node_id=0, dst_node_id=0,
                    reply_to_message_id="", group_id="", created_at=now().timestamp(),
                    ttl=DEFAULT_TTL, message_type=mtype,
                ),
                content=rd,
            )
            reply = handle_legacy_message_from_msgtype(lambda _c: client, msg, ctx)
            rrd = reply.content
            if mtype == MessageTypeLegacy.GET_PROPERTIES:
                out = ClientMessage(get_properties_res=serde.get_properties_res_to_proto(compat.recorddict_to_getpropertiesres(rrd)))
            elif mtype == MessageTypeLegacy.GET_PARAMETERS:
                out = ClientMessage(get_parameters_res=serde.get_parameters_res_to_proto(compat.recorddict_to_getparametersres(rrd, False)))
            elif mtype == MessageType.TRAIN:
                out = ClientMessage(fit_res=serde.fit_res_to_proto(compat.recorddict_to_fitres(rrd, False)))
            else:
                out = ClientMessage(evaluate_res=serde.evaluate_res_to_proto(compat.recorddict_to_evaluateres(rrd)))
            queue.put(out)
    finally:
        queue.put(None)
        channel.close()

"""
SecureHealth Chain - Production Runtime Infrastructure
- Redacted structured JSON telemetry logger (never logs passwords, keys, tokens, or PHI)
- Thread-safe bounded HTTP metrics tracker (count, 4xx, 5xx, latency p95)
- Optional Redis-backed shared rate-limiter backend (`REDIS_URL`), with clean
  fallback to in-memory limiting when Redis is not configured
"""

import collections
import datetime
import json
import os
import re
import threading
import time
from typing import Any, Deque, Dict, Optional, Tuple

_REDACT_KEY_RE = re.compile(
    r"(password|passwd|secret|token|cookie|authorization|private_key|api_key|kek|dek|"
    r"content_base64|raw_bytes|signature|mnemonic|recovery)",
    re.IGNORECASE,
)


def redact_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            str(k): ("[REDACTED]" if _REDACT_KEY_RE.search(str(k)) else redact_value(v))
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact_value(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 512:
        return obj[:512] + "...[truncated]"
    return obj


def emit_json_log(event: str, level: str = "INFO", **fields: Any) -> str:
    """Formats (and optionally emits to stdout when SHC_JSON_LOGS=1) a redacted JSON event."""
    payload = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "level": level.upper(),
        "event": event,
        **redact_value(fields),
    }
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if os.getenv("SHC_JSON_LOGS", "0").strip() in ("1", "true", "yes"):
        print(line, flush=True)
    return line


class RequestMetrics:
    """Bounded in-process HTTP metrics for `/api/metrics` (zero PHI stored)."""

    def __init__(self, max_samples: int = 1000):
        self._lock = threading.Lock()
        self.total_requests = 0
        self.status_2xx = 0
        self.status_4xx = 0
        self.status_5xx = 0
        self._latencies_ms: Deque[float] = collections.deque(maxlen=max_samples)
        self._started_at = time.time()

    def record(self, status_code: int, latency_ms: float) -> None:
        with self._lock:
            self.total_requests += 1
            if 200 <= status_code < 400:
                self.status_2xx += 1
            elif 400 <= status_code < 500:
                self.status_4xx += 1
            elif status_code >= 500:
                self.status_5xx += 1
            self._latencies_ms.append(round(max(0.0, float(latency_ms)), 3))

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            samples = sorted(self._latencies_ms)
            if samples:
                idx = min(len(samples) - 1, int(round(0.95 * (len(samples) - 1))))
                p95 = samples[idx]
                avg = round(sum(samples) / len(samples), 3)
            else:
                p95 = 0.0
                avg = 0.0
            return {
                "uptime_seconds": round(time.time() - self._started_at, 1),
                "total_requests": self.total_requests,
                "status_2xx_3xx": self.status_2xx,
                "status_4xx": self.status_4xx,
                "status_5xx": self.status_5xx,
                "latency_avg_ms": avg,
                "latency_p95_ms": p95,
                "sample_window": len(samples),
            }


class RateLimitUnavailable(RuntimeError):
    """A mandatory shared rate limiter could not process the request."""


def redis_required():
    return os.getenv("REQUIRE_REDIS", "0").strip().lower() in {"1", "true", "yes", "on"}


def require_rate_store():
    if redis_required():
        raise RateLimitUnavailable("Required rate limiter unavailable.") from None


class RedisRateLimitStore:
    """
    Optional shared Redis store for multi-replica rate limiting (requires `redis` package
    + `REDIS_URL`). Falls back cleanly if unavailable unless `REQUIRE_REDIS=1`.
    """

    def __init__(self, redis_url: str = "", key_prefix: str = "shc:rl:"):
        self.redis_url = (redis_url or os.getenv("REDIS_URL", "")).strip()
        self.key_prefix = key_prefix
        self._client = None
        self._init_error: Optional[str] = None
        if self.redis_url:
            self._connect()
        else:
            require_rate_store()

    def _connect(self) -> None:
        try:
            import redis  # type: ignore
            client = redis.Redis.from_url(self.redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
            client.ping()
            self._client = client
            self._init_error = None
        except Exception as exc:
            self._client = None
            self._init_error = type(exc).__name__
            require_rate_store()

    def ready(self):
        return not redis_required() or bool(self._client and self._client.ping())

    @property
    def active(self) -> bool:
        return self._client is not None

    @property
    def backend_name(self) -> str:
        return "redis" if self._client is not None else "memory"

    @property
    def last_error(self) -> Optional[str]:
        return self._init_error

    def is_locked(self, keys: list) -> Tuple[bool, int]:
        if not self._client:
            return False, 0
        max_retry = 0
        for key in keys:
            ttl = self._client.ttl(f"{self.key_prefix}lock:{key}")
            if isinstance(ttl, int) and ttl > 0:
                max_retry = max(max_retry, ttl)
        return (max_retry > 0, max_retry)

    def record_failure(self, keys: list, max_attempts: int, window_seconds: int, lockout_seconds: int) -> Tuple[bool, int, int]:
        if not self._client:
            return False, 0, max_attempts
        locked = False
        retry_after = 0
        min_remaining = max_attempts
        for key in keys:
            limit = max_attempts * 4 if key.startswith("ip:") else max_attempts
            cnt_key = f"{self.key_prefix}fail:{key}"
            pipe = self._client.pipeline()
            pipe.incr(cnt_key)
            pipe.expire(cnt_key, window_seconds)
            count, _ = pipe.execute()
            if int(count) >= limit:
                self._client.setex(f"{self.key_prefix}lock:{key}", lockout_seconds, "1")
                locked = True
                retry_after = max(retry_after, lockout_seconds)
                min_remaining = 0
            elif not key.startswith("ip:"):
                min_remaining = min(min_remaining, limit - int(count))
        return locked, retry_after, max(0, min_remaining)

    def record_success(self, keys: list) -> None:
        if not self._client:
            return
        to_delete = []
        for key in keys:
            to_delete.append(f"{self.key_prefix}fail:{key}")
            to_delete.append(f"{self.key_prefix}lock:{key}")
        if to_delete:
            self._client.delete(*to_delete)


class APIRateLimiter:
    """
    Lightweight per-route fixed-window API rate limiter (Redis-backed when configured,
    bounded in-memory fallback otherwise). Mitigates brute-force, upload DoS, and FL
    job exhaustion bursts inside the app even before an upstream WAF.
    """

    DEFAULT_RULES: Tuple[Tuple[str, int, int], ...] = (
        ("/api/fl/run-flower-network", 5, 60),
        ("/api/patient/reports/upload", 10, 60),
        ("/api/fhir/import", 10, 60),
        ("/api/auth/", 20, 60),
        ("/api/abdm/validate-bundle", 30, 60),
        ("/api/", 120, 60),
    )
    EXEMPT_PATHS = {"/api/health", "/api/readiness", "/api/readiness/site"}

    def __init__(self, redis_store: Optional[RedisRateLimitStore] = None):
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[int, float]] = {}
        self._redis = redis_store

    def _rule_for(self, path: str) -> Optional[Tuple[str, int, int]]:
        if not path.startswith("/api/") or path in self.EXEMPT_PATHS:
            return None
        for prefix, limit, window in self.DEFAULT_RULES:
            if path.startswith(prefix):
                return prefix, limit, window
        return None

    def check(self, path: str, client_ip: str, now: Optional[float] = None) -> Tuple[bool, int]:
        if os.getenv("DISABLE_API_RATE_LIMIT", "0").strip() in ("1", "true", "yes"):
            return True, 0
        rule = self._rule_for(path)
        if rule is None:
            return True, 0
        prefix, limit, window = rule
        ts = float(now if now is not None else time.time())
        bucket_key = f"{prefix}:{client_ip or 'unknown'}"

        if self._redis is not None and self._redis.active and self._redis._client is not None:
            try:
                rkey = f"shc:api:{bucket_key}:{int(ts // window)}"
                pipe = self._redis._client.pipeline()
                pipe.incr(rkey)
                pipe.expire(rkey, window + 2)
                count, _ = pipe.execute()
                if int(count) > limit:
                    retry = max(1, int(window - (ts % window)))
                    return False, retry
                return True, 0
            except Exception:
                require_rate_store()
        require_rate_store()

        with self._lock:
            if len(self._buckets) > 10_000:
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > ts}
            count, reset_at = self._buckets.get(bucket_key, (0, ts + window))
            if ts >= reset_at:
                count, reset_at = 0, ts + window
            count += 1
            self._buckets[bucket_key] = (count, reset_at)
            if count > limit:
                return False, max(1, int(reset_at - ts))
            return True, 0


class SessionIdleTracker:
    """
    Enforces bounded sliding idle timeout on authenticated sessions (default 30 min,
    configurable via `SESSION_IDLE_TIMEOUT_SECONDS`). Zero PII stored — keyed only
    by SHA-256 session token hash.
    """

    def __init__(self, idle_timeout_seconds: Optional[int] = None):
        raw = os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", "1800") if idle_timeout_seconds is None else str(idle_timeout_seconds)
        try:
            self.idle_timeout_seconds = max(60, int(raw))
        except ValueError:
            self.idle_timeout_seconds = 1800
        self._lock = threading.Lock()
        self._last_seen: Dict[str, float] = {}

    def touch_and_check(self, token_hash: str, now: Optional[float] = None) -> bool:
        """Returns True if session is still active; False if idle timeout exceeded."""
        ts = float(now if now is not None else time.time())
        with self._lock:
            if len(self._last_seen) > 10_000:
                cutoff = ts - self.idle_timeout_seconds
                self._last_seen = {k: v for k, v in self._last_seen.items() if v >= cutoff}
            prev = self._last_seen.get(token_hash)
            if prev is not None and (ts - prev) > self.idle_timeout_seconds:
                self._last_seen.pop(token_hash, None)
                return False
            self._last_seen[token_hash] = ts
            return True

    def forget(self, token_hash: str) -> None:
        with self._lock:
            self._last_seen.pop(token_hash, None)


request_metrics = RequestMetrics()
shared_rate_store = RedisRateLimitStore()
api_rate_limiter = APIRateLimiter(redis_store=shared_rate_store)
session_idle_tracker = SessionIdleTracker()

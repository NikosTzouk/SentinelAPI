"""Redis client manager supporting distributed Redis and embedded FakeRedis fallback."""
from __future__ import annotations

import logging
import time
from typing import Any

import fakeredis
import redis
from redis.exceptions import RedisError

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class RedisManager:
    """Manages Redis connectivity for rate limiting, lockout counters, and token revocation."""

    def __init__(self) -> None:
        self._client: Any | None = None
        self._mode: str = "uninitialized"

    def _connect(self) -> Any:
        settings = get_settings()
        try:
            client = redis.Redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
            )
            client.ping()
            self._client = client
            self._mode = "redis"
            return client
        except RedisError as exc:
            if settings.redis_fallback_enabled and not settings.is_production:
                logger.warning(
                    "External Redis unavailable (%s); activating embedded FakeRedis store.",
                    exc.__class__.__name__,
                )
                self._client = fakeredis.FakeStrictRedis(decode_responses=True)
                self._mode = "fakeredis-embedded"
                return self._client
            raise

    @property
    def client(self) -> Any:
        if self._client is None:
            return self._connect()
        return self._client

    @property
    def mode(self) -> str:
        if self._client is None:
            self._connect()
        return self._mode

    def reset_for_testing(self) -> None:
        """Flush active Redis/FakeRedis keys during automated test isolation."""
        if self._client is None:
            self._connect()
        if self._client is not None:
            self._client.flushdb()

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except RedisError:
            return False

    def incr_window(self, key: str, window_seconds: int) -> tuple[int, int]:
        """Atomically increment a fixed/bucketed window counter and return (count, ttl_seconds)."""
        now = int(time.time())
        bucket = now // window_seconds
        bucket_key = f"{key}:{bucket}"
        pipe = self.client.pipeline()
        pipe.incr(bucket_key, 1)
        pipe.ttl(bucket_key)
        count, ttl = pipe.execute()
        if ttl is None or int(ttl) < 0:
            remaining = window_seconds - (now % window_seconds)
            self.client.expire(bucket_key, max(1, remaining))
            ttl = max(1, remaining)
        return int(count), max(1, int(ttl))

    def set_with_ttl(self, key: str, value: str, ttl_seconds: int) -> None:
        self.client.setex(key, max(1, ttl_seconds), value)

    def get(self, key: str) -> str | None:
        val = self.client.get(key)
        return str(val) if val is not None else None

    def delete(self, key: str) -> None:
        self.client.delete(key)

    def increment_counter(self, key: str, ttl_seconds: int) -> tuple[int, int]:
        """Increment a rolling counter (e.g., failed login counter) and ensure expiry."""
        count = int(self.client.incr(key, 1))
        ttl = int(self.client.ttl(key))
        if count == 1 or ttl < 0:
            self.client.expire(key, max(1, ttl_seconds))
            ttl = max(1, ttl_seconds)
        return count, ttl


redis_manager = RedisManager()

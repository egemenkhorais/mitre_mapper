"""
core/event_bus.py
=================
Faz 1/2 Event Bus abstraction.
Faz 1 uses Redis Streams (`RedisStreamBus`); Faz 2 can swap in Kafka behind the
same `EventBus` interface via config.
"""

from __future__ import annotations

import json
import os
import time
from abc import ABC, abstractmethod
from typing import Any, Mapping

import redis

STREAM_ZEEK_CONN = "zeek:conn"
STREAM_ZEEK_HTTP = "zeek:http"
STREAM_ZEEK_DNS = "zeek:dns"
STREAM_ZEEK_SSL = "zeek:ssl"
STREAM_ZEEK_PROTO = "zeek:proto"
STREAM_PENDING_VALIDATION = "alerts:pending_validation"
STREAM_ALERTS_ENRICHED = "alerts:enriched"
CHANNEL_ALERTS_PUBSUB = "soc:alerts:pubsub"

ALL_STREAMS: tuple[str, ...] = (
    STREAM_ZEEK_CONN,
    STREAM_ZEEK_HTTP,
    STREAM_ZEEK_DNS,
    STREAM_ZEEK_SSL,
    STREAM_ZEEK_PROTO,
    STREAM_PENDING_VALIDATION,
    STREAM_ALERTS_ENRICHED,
)


class EventBus(ABC):
    """Transport abstraction for Zeek log ingestion and SOC alert pipelines."""

    @abstractmethod
    def publish(self, stream: str, payload: Mapping[str, Any], maxlen: int = 50000) -> str:
        raise NotImplementedError

    @abstractmethod
    def ensure_group(self, stream: str, group: str, start_id: str = "0") -> None:
        raise NotImplementedError

    @abstractmethod
    def read_group(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 32,
        block_ms: int = 500,
    ) -> list[tuple[str, dict[str, Any]]]:
        raise NotImplementedError

    @abstractmethod
    def ack(self, stream: str, group: str, *msg_ids: str) -> int:
        raise NotImplementedError

    @abstractmethod
    def notify_alert(self, alert_summary: Mapping[str, Any]) -> None:
        raise NotImplementedError


class RedisStreamBus(EventBus):
    """Redis Streams + Pub/Sub implementation of EventBus."""

    def __init__(self, redis_url: str | None = None, client: Any = None) -> None:
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
        if client is not None:
            self.client = client
        else:
            self.client = redis.Redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=3,
                socket_timeout=5,
            )

    def publish(self, stream: str, payload: Mapping[str, Any], maxlen: int = 50000) -> str:
        serialized = json.dumps(dict(payload), ensure_ascii=False, default=str)
        msg_id = self.client.xadd(
            stream,
            {"data": serialized},
            maxlen=maxlen,
            approximate=True,
        )
        return str(msg_id)

    def ensure_group(self, stream: str, group: str, start_id: str = "0") -> None:
        try:
            self.client.xgroup_create(stream, group, id=start_id, mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_group(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 32,
        block_ms: int = 500,
    ) -> list[tuple[str, dict[str, Any]]]:
        try:
            resp = self.client.xreadgroup(
                groupname=group,
                consumername=consumer,
                streams={stream: ">"},
                count=count,
                block=block_ms,
            )
        except redis.ResponseError as exc:
            if "NOGROUP" in str(exc):
                self.ensure_group(stream, group)
                resp = self.client.xreadgroup(
                    groupname=group,
                    consumername=consumer,
                    streams={stream: ">"},
                    count=count,
                    block=block_ms,
                )
            else:
                raise

        out: list[tuple[str, dict[str, Any]]] = []
        if not resp:
            return out

        for _stream_name, entries in resp:
            for msg_id, fields in entries:
                raw = fields.get("data") if isinstance(fields, dict) else None
                if raw is None and isinstance(fields, dict):
                    payload = dict(fields)
                elif isinstance(raw, str):
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        payload = {"raw": raw}
                else:
                    payload = {}
                out.append((str(msg_id), payload))
        return out

    def ack(self, stream: str, group: str, *msg_ids: str) -> int:
        if not msg_ids:
            return 0
        return int(self.client.xack(stream, group, *msg_ids))

    def pending_count(self, stream: str, group: str) -> int:
        """Return remaining unprocessed items (in-flight pending + unread lag) for a consumer group."""
        try:
            groups = self.client.xinfo_groups(stream) or []
            for g in groups:
                if not isinstance(g, dict) or g.get("name") != group:
                    continue
                pending = int(g.get("pending") or 0)
                lag = g.get("lag")
                if lag is not None:
                    return max(0, pending + int(lag))
                last_id = g.get("last-delivered-id")
                if not last_id or str(last_id) in ("0-0", "0"):
                    unread = int(self.client.xlen(stream))
                else:
                    unread = len(self.client.xrange(stream, min=f"({last_id}", max="+"))
                return max(0, pending + unread)
            return int(self.client.xlen(stream))
        except Exception:
            return 0

    def notify_alert(self, alert_summary: Mapping[str, Any]) -> None:
        summary = dict(alert_summary)
        summary.setdefault("notified_at", time.time())
        self.publish(STREAM_ALERTS_ENRICHED, summary, maxlen=10000)
        try:
            self.client.publish(
                CHANNEL_ALERTS_PUBSUB,
                json.dumps(summary, ensure_ascii=False, default=str),
            )
        except Exception:
            pass

    def stream_health(self) -> dict[str, Any]:
        health: dict[str, Any] = {"ping": False, "streams": {}, "groups": {}}
        try:
            health["ping"] = bool(self.client.ping())
        except Exception as exc:
            health["error"] = str(exc)
            return health

        for stream in ALL_STREAMS:
            try:
                health["streams"][stream] = int(self.client.xlen(stream))
            except Exception:
                health["streams"][stream] = 0
            try:
                raw_groups = self.client.xinfo_groups(stream)
                health["groups"][stream] = [
                    {
                        "name": g.get("name"),
                        "consumers": g.get("consumers"),
                        "pending": g.get("pending"),
                        "lag": g.get("lag"),
                    }
                    for g in (raw_groups or [])
                    if isinstance(g, dict)
                ]
            except Exception:
                health["groups"][stream] = []
        return health

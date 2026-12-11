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
import threading
import time
from abc import ABC, abstractmethod
from typing import Any, Mapping, Sequence

import redis

STREAM_ZEEK_CONN = "zeek:conn"
STREAM_ZEEK_HTTP = "zeek:http"
STREAM_ZEEK_DNS = "zeek:dns"
STREAM_ZEEK_SSL = "zeek:ssl"
STREAM_ZEEK_PROTO = "zeek:proto"
STREAM_ZEEK_HONEYPOT = "zeek:honeypot"
STREAM_PENDING_VALIDATION = "alerts:pending_validation"
STREAM_ALERTS_ENRICHED = "alerts:enriched"
CHANNEL_ALERTS_PUBSUB = "soc:alerts:pubsub"

ALL_STREAMS: tuple[str, ...] = (
    STREAM_ZEEK_CONN,
    STREAM_ZEEK_HTTP,
    STREAM_ZEEK_DNS,
    STREAM_ZEEK_SSL,
    STREAM_ZEEK_PROTO,
    STREAM_ZEEK_HONEYPOT,
    STREAM_PENDING_VALIDATION,
    STREAM_ALERTS_ENRICHED,
)

STREAM_TO_KAFKA_TOPIC: dict[str, str] = {
    STREAM_ZEEK_CONN: "zeek.conn",
    STREAM_ZEEK_HTTP: "zeek.http",
    STREAM_ZEEK_DNS: "zeek.dns",
    STREAM_ZEEK_SSL: "zeek.ssl",
    STREAM_ZEEK_PROTO: "zeek.proto",
    STREAM_ZEEK_HONEYPOT: "zeek.honeypot",
    STREAM_PENDING_VALIDATION: "alerts.raw",
    STREAM_ALERTS_ENRICHED: "alerts.enriched",
}


def extract_partition_key(payload: Mapping[str, Any]) -> bytes | None:
    """Return UTF-8 bytes of source IP for deterministic Kafka partition ordering."""
    for field in ("id.orig_h", "src_ip", "spa"):
        val = str(payload.get(field) or "").strip()
        if val:
            return val.encode("utf-8")
    return None


class EventBus(ABC):
    """Transport abstraction for Zeek log ingestion and SOC alert pipelines."""

    @abstractmethod
    def publish(self, stream: str, payload: Mapping[str, Any], maxlen: int = 50000) -> str:
        raise NotImplementedError

    def publish_batch(
        self,
        stream: str,
        payloads: Sequence[Mapping[str, Any]],
        maxlen: int = 50000,
    ) -> list[str]:
        """Publish multiple records to a stream; subclasses may pipeline or batch."""
        return [self.publish(stream, item, maxlen=maxlen) for item in payloads]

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

    def publish_batch(
        self,
        stream: str,
        payloads: Sequence[Mapping[str, Any]],
        maxlen: int = 50000,
    ) -> list[str]:
        items = list(payloads)
        if not items:
            return []
        pipe = self.client.pipeline(transaction=False)
        for item in items:
            serialized = json.dumps(dict(item), ensure_ascii=False, default=str)
            pipe.xadd(stream, {"data": serialized}, maxlen=maxlen, approximate=True)
        return [str(mid) for mid in pipe.execute()]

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


class KafkaEventBus(EventBus):
    """Kafka EventBus backend for Phase 2 horizontal scale with src_ip partitioning."""

    def __init__(
        self,
        bootstrap_servers: str | None = None,
        producer: Any = None,
        consumer_factory: Any = None,
        redis_client: Any = None,
        security_protocol: str | None = None,
        sasl_username: str | None = None,
        sasl_password: str | None = None,
    ) -> None:
        self.bootstrap_servers = bootstrap_servers or os.getenv("KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:9092")
        self.security_protocol = (
            security_protocol or os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT")
        ).strip().upper()
        self.sasl_username = sasl_username if sasl_username is not None else os.getenv("KAFKA_SASL_USERNAME", "")
        self.sasl_password = sasl_password if sasl_password is not None else os.getenv("KAFKA_SASL_PASSWORD", "")
        self._consumer_factory = consumer_factory
        self._consumers: dict[tuple[str, str], Any] = {}
        self._lock = threading.Lock()
        self.redis_client = redis_client

        if producer is not None:
            self._producer = producer
        else:
            self._producer = self._build_producer()

    @staticmethod
    def topic_for(stream: str) -> str:
        return STREAM_TO_KAFKA_TOPIC.get(stream, stream.replace(":", "."))

    def _kafka_common_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "bootstrap_servers": [s.strip() for s in self.bootstrap_servers.split(",") if s.strip()],
            "security_protocol": self.security_protocol,
        }
        if "SASL" in self.security_protocol and self.sasl_username and self.sasl_password:
            kwargs["sasl_mechanism"] = os.getenv("KAFKA_SASL_MECHANISM", "PLAIN")
            kwargs["sasl_plain_username"] = self.sasl_username
            kwargs["sasl_plain_password"] = self.sasl_password
        return kwargs

    def _build_producer(self) -> Any:
        try:
            from kafka import KafkaProducer  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "KafkaEventBus requires 'kafka-python-ng' (or 'kafka-python') when no producer is injected."
            ) from exc
        return KafkaProducer(
            **self._kafka_common_kwargs(),
            value_serializer=lambda v: json.dumps(v, ensure_ascii=False, default=str).encode("utf-8"),
            acks="all",
        )

    def _get_consumer(self, topic: str, group: str) -> Any:
        key = (topic, group)
        with self._lock:
            existing = self._consumers.get(key)
            if existing is not None:
                return existing
            if self._consumer_factory is not None:
                c = self._consumer_factory(topic, group)
            else:
                try:
                    from kafka import KafkaConsumer  # type: ignore
                except ImportError as exc:
                    raise RuntimeError(
                        "KafkaEventBus requires 'kafka-python-ng' (or 'kafka-python') when no consumer_factory is injected."
                    ) from exc
                c = KafkaConsumer(
                    topic,
                    group_id=group,
                    enable_auto_commit=False,
                    auto_offset_reset="earliest",
                    value_deserializer=lambda b: json.loads(b.decode("utf-8")),
                    **self._kafka_common_kwargs(),
                )
            self._consumers[key] = c
            return c

    def publish(self, stream: str, payload: Mapping[str, Any], maxlen: int = 50000) -> str:
        del maxlen
        topic = self.topic_for(stream)
        key = extract_partition_key(payload)
        body = dict(payload)
        fut = self._producer.send(topic, key=key, value=body)
        if hasattr(fut, "get"):
            meta = fut.get(timeout=10)
            part = getattr(meta, "partition", 0)
            off = getattr(meta, "offset", 0)
            return f"{part}:{off}"
        return f"{topic}:sent"

    def publish_batch(
        self,
        stream: str,
        payloads: Sequence[Mapping[str, Any]],
        maxlen: int = 50000,
    ) -> list[str]:
        del maxlen
        items = list(payloads)
        if not items:
            return []
        topic = self.topic_for(stream)
        futs = [
            self._producer.send(topic, key=extract_partition_key(item), value=dict(item))
            for item in items
        ]
        if hasattr(self._producer, "flush"):
            self._producer.flush(timeout=10)
        ids: list[str] = []
        for idx, fut in enumerate(futs):
            if hasattr(fut, "get"):
                meta = fut.get(timeout=10)
                ids.append(f"{getattr(meta, 'partition', 0)}:{getattr(meta, 'offset', idx)}")
            else:
                ids.append(f"{topic}:{idx}")
        return ids

    def ensure_group(self, stream: str, group: str, start_id: str = "0") -> None:
        del start_id
        self._get_consumer(self.topic_for(stream), group)

    def read_group(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 32,
        block_ms: int = 500,
    ) -> list[tuple[str, dict[str, Any]]]:
        del consumer
        topic = self.topic_for(stream)
        kc = self._get_consumer(topic, group)
        polled = kc.poll(timeout_ms=block_ms, max_records=count) or {}
        out: list[tuple[str, dict[str, Any]]] = []
        for records in polled.values():
            for rec in records:
                val = rec.value
                if isinstance(val, (bytes, bytearray)):
                    val = json.loads(val.decode("utf-8"))
                elif isinstance(val, str):
                    val = json.loads(val)
                if not isinstance(val, dict):
                    val = {"raw": val}
                msg_id = f"{getattr(rec, 'partition', 0)}:{getattr(rec, 'offset', 0)}"
                out.append((msg_id, val))
        return out

    def ack(self, stream: str, group: str, *msg_ids: str) -> int:
        if not msg_ids:
            return 0
        kc = self._get_consumer(self.topic_for(stream), group)
        if hasattr(kc, "commit"):
            kc.commit()
        return len(msg_ids)

    def pending_count(self, stream: str, group: str) -> int:
        kc = self._consumers.get((self.topic_for(stream), group))
        if kc is None or not hasattr(kc, "assignment") or not hasattr(kc, "end_offsets"):
            return 0
        try:
            parts = kc.assignment()
            if not parts:
                return 0
            ends = kc.end_offsets(parts) or {}
            lag = 0
            for tp in parts:
                pos = kc.position(tp)
                lag += max(0, int(ends.get(tp, 0)) - int(pos))
            return lag
        except Exception:
            return 0

    def notify_alert(self, alert_summary: Mapping[str, Any]) -> None:
        summary = dict(alert_summary)
        summary.setdefault("notified_at", time.time())
        self.publish(STREAM_ALERTS_ENRICHED, summary, maxlen=10000)
        if self.redis_client is not None:
            try:
                self.redis_client.publish(
                    CHANNEL_ALERTS_PUBSUB,
                    json.dumps(summary, ensure_ascii=False, default=str),
                )
            except Exception:
                pass

    def stream_health(self) -> dict[str, Any]:
        return {
            "backend": "kafka",
            "bootstrap_servers": self.bootstrap_servers,
            "ping": self._producer is not None,
            "topics": {s: self.topic_for(s) for s in ALL_STREAMS},
        }


def create_event_bus(
    backend: str | None = None,
    redis_url: str | None = None,
    client: Any = None,
    **kwargs: Any,
) -> EventBus:
    """Factory returning RedisStreamBus or KafkaEventBus based on EVENT_BUS_BACKEND."""
    selected = (backend or os.getenv("EVENT_BUS_BACKEND", "redis")).strip().lower()
    if selected == "redis":
        return RedisStreamBus(redis_url=redis_url, client=client)
    if selected == "kafka":
        return KafkaEventBus(**kwargs)
    raise ValueError(f"Unsupported EVENT_BUS_BACKEND: {selected!r} (expected 'redis' or 'kafka')")

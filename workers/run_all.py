"""
workers/run_all.py
==================
Supervisor CLI launching all Faz 1 Redis Stream workers:
  - HttpPayloadWorker (`zeek:http`)
  - DnsWorker (`zeek:dns`)
  - ConnMlWorker (`zeek:conn`)
  - LlmValidatorWorker (`alerts:pending_validation` -> `qwen35-uncensored:latest`)
  - Optional `zeek_shipper` (`--zeek-log-dir` or `--interface`)
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path

import redis

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import RedisStreamBus, create_event_bus
from core.redis_correlator import RedisCorrelator
from core.threat_validator import VALIDATOR_MODEL, warm_up_validator
from workers.conn_ml_worker import ConnMlWorker
from workers.dns_worker import DnsWorker
from workers.honeypot_worker import DynamicHoneypotWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.llm_validator_worker import LlmValidatorWorker
from workers.opensearch_sink import OpenSearchSinkWorker
from workers.protocol_worker import ProtocolSecurityWorker
from workers.ssl_worker import SslTlsWorker
from workers.zeek_shipper import spawn_zeek_capture, tail_zeek_logs


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Faz 1 Zeek + Redis Streams SOC Worker Fleet")
    parser.add_argument("--redis-url", default=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"))
    parser.add_argument("--zeek-log-dir", default=None, help="Directory of Zeek JSON logs to tail")
    parser.add_argument("--interface", nargs="+", default=None, help="Live capture interface(s), e.g. en0 lo0 (requires sudo)")
    parser.add_argument("--dashboard-port", type=int, default=8765)
    parser.add_argument("--no-dashboard", action="store_true")
    parser.add_argument("--mitre-mode", default=os.getenv("MITRE_MODE", "on_demand"), choices=["on_demand", "auto"])
    parser.add_argument("--skip-warmup", action="store_true", help="Skip initial Ollama model warmup")
    parser.add_argument("--enable-honeypot", action="store_true", help="Enable opt-in dynamic low-interaction canary ports")
    parser.add_argument("--honeypot-bind", default=os.getenv("HONEYPOT_BIND_HOST", "127.0.0.1"), help="Bind IP for decoy ports (default 127.0.0.1)")
    parser.add_argument("--honeypot-rotate-seconds", type=float, default=float(os.getenv("HONEYPOT_ROTATE_SECONDS", "1200")), help="Port rotation interval in seconds")
    parser.add_argument("--honeypot-count", type=int, default=3, help="Number of simultaneous decoy ports")
    parser.add_argument("--opensearch-url", default=os.getenv("OPENSEARCH_URL", ""), help="Enable OpenSearch/ES bulk sink when URL is provided")
    args = parser.parse_args()

    redis_state_client = redis.Redis.from_url(
        args.redis_url, decode_responses=True, socket_connect_timeout=3, socket_timeout=5
    )
    redis_state_client.ping()
    bus = create_event_bus(redis_url=args.redis_url, client=redis_state_client, redis_client=redis_state_client)
    correlator = RedisCorrelator(redis_state_client)

    backend_name = "redis" if isinstance(bus, RedisStreamBus) else "kafka"
    print(f"[run_all] EventBus={backend_name} | Redis state={args.redis_url}")
    print(f"[run_all] Threat Validator model: {VALIDATOR_MODEL} | MITRE mode: {args.mitre_mode}")

    if not args.skip_warmup:
        try:
            dt = warm_up_validator()
            print(f"[run_all] Warmed up {VALIDATOR_MODEL} in {dt:.2f}s")
        except Exception as exc:
            print(f"[run_all] Warmup skipped/failed ({exc}); workers will continue.")

    http_w = HttpPayloadWorker(bus, correlator)
    dns_w = DnsWorker(bus, correlator)
    ssl_w = SslTlsWorker(bus, correlator)
    proto_w = ProtocolSecurityWorker(bus, correlator)
    conn_w = ConnMlWorker(bus, correlator)
    llm_w = LlmValidatorWorker(bus, mitre_mode=args.mitre_mode)

    stop_event = threading.Event()
    threads = [
        threading.Thread(target=http_w.run_forever, args=(stop_event,), name="http-worker", daemon=True),
        threading.Thread(target=dns_w.run_forever, args=(stop_event,), name="dns-worker", daemon=True),
        threading.Thread(target=ssl_w.run_forever, args=(stop_event,), name="ssl-worker", daemon=True),
        threading.Thread(target=proto_w.run_forever, args=(stop_event,), name="proto-worker", daemon=True),
        threading.Thread(target=conn_w.run_forever, args=(stop_event,), name="conn-worker", daemon=True),
        threading.Thread(target=llm_w.run_forever, args=(stop_event,), name="llm-worker", daemon=True),
    ]
    if args.enable_honeypot:
        honey_w = DynamicHoneypotWorker(
            bus,
            correlator,
            bind_host=args.honeypot_bind,
            active_count=args.honeypot_count,
            rotation_interval_seconds=args.honeypot_rotate_seconds,
        )
        threads.append(
            threading.Thread(target=honey_w.run_forever, args=(stop_event,), name="honeypot-worker", daemon=True)
        )
    if args.opensearch_url:
        os_sink = OpenSearchSinkWorker(bus, opensearch_url=args.opensearch_url)
        threads.append(
            threading.Thread(target=os_sink.run_forever, args=(stop_event,), name="opensearch-sink", daemon=True)
        )
        print(f"[run_all] OpenSearch sink enabled -> {args.opensearch_url}")

    zeek_procs = []
    log_dirs: list[Path] = []
    base_log = Path(args.zeek_log_dir) if args.zeek_log_dir else BASE_DIR / "logs" / "zeek_live"
    if args.interface:
        for iface in args.interface:
            proc, d = spawn_zeek_capture(iface, base_log / iface)
            zeek_procs.append(proc)
            log_dirs.append(d)
            print(f"[run_all] Spawned live Zeek on {iface} -> {d}")
    elif args.zeek_log_dir:
        log_dirs.append(base_log)

    if not args.no_dashboard:
        try:
            from dashboard.soc_api import start_background_server

            start_background_server(host="127.0.0.1", port=args.dashboard_port)
        except Exception as exc:
            print(f"[run_all] Dashboard failed to start: {exc!r}")

    for log_dir in log_dirs:
        threads.append(
            threading.Thread(
                target=tail_zeek_logs,
                args=(log_dir, bus, stop_event),
                kwargs={"from_beginning": True},
                name=f"zeek-shipper-{log_dir.name}",
                daemon=True,
            )
        )
        print(f"[run_all] Zeek shipper tailing {log_dir}")

    for t in threads:
        t.start()
    print("[run_all] All Faz 1 workers active. Press Ctrl+C to stop.")

    def _handle_sig(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=2.0)
        for zp in zeek_procs:
            if zp.poll() is None:
                zp.terminate()
                try:
                    zp.wait(timeout=5)
                except Exception:
                    zp.kill()
        print("[run_all] Shutdown complete.")


if __name__ == "__main__":
    main()

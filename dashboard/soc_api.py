"""
soc_api.py

alerts/ klasörünü izleyip web dashboard'a JSON + SSE sunan hafif sunucu.
Ek bağımlılık yok (yalnızca standart kütüphane + proje modülleri).

Yeni:
    POST /api/alerts/<id>/validate        -> Qwen Threat Validator ("gerçekten saldırı mı?")
    POST /api/alerts/<id>/mitre[?force=1] -> MITRE (yalnızca network-observable teknikler)

Kullanım:
    python soc_api.py                      # http://127.0.0.1:8765
    python soc_api.py --port 9000 --alerts-dir /yol/alerts
"""

import argparse
import hmac
import json
import os
import sys
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

DASHBOARD_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DASHBOARD_DIR.parent

for _sub in (PROJECT_ROOT, PROJECT_ROOT / "core", DASHBOARD_DIR):
    if str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

from soc_store import AlertStore, DEFAULT_ALERTS_DIR, DEFAULT_ATTACK_JSON

from threat_validator import (
    VALIDATOR_MODEL,
    context_from_alert,
    validate_threat,
    is_attack_verdict,
)

DASHBOARD_FILE = DASHBOARD_DIR / "dashboard.html"

# live_soc.py ile aynı eşik
SUSPICIOUS_MITRE_MIN_CONFIDENCE = 0.80

store = None  # main() içinde oluşturulur

# --- Erişim kontrolü sabitleri ---
_LOOPBACK_ADDRS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")
MAX_POST_BODY_BYTES = 1_048_576
_LOCAL_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_local_origin(origin: str) -> bool:
    """Validate Origin header via parsed hostname instead of substring prefix."""
    if not origin:
        return False
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in _LOCAL_ORIGIN_HOSTS
_MANAGEMENT_PREFIXES = (
    "/api/alerts",
    "/api/actions",
    "/api/stats",
    "/api/matrix",
    "/api/mappings",
    "/api/technique",
    "/api/navigator",
    "/api/stream",
)


def _is_management_path(path):
    return path.startswith(_MANAGEMENT_PREFIXES)


def _lan_enabled():
    """LAN dinleme yalnızca açıkça istenirse (SOC_ALLOW_LAN=1 veya --lan)."""
    return os.environ.get("SOC_ALLOW_LAN", "0").lower() in ("1", "true", "yes")

_action_locks = {}
_action_locks_guard = threading.Lock()


def _alert_lock(alert_id):
    with _action_locks_guard:
        return _action_locks.setdefault(alert_id, threading.Lock())


# ==========================================================
# HELPERS
# ==========================================================

def trim_raw(raw):
    raw_trimmed = dict(raw)

    mitre = dict(raw_trimmed.get("mitre_analysis") or {})
    mitre.pop("raw_output", None)  # çok büyük olabilir
    raw_trimmed["mitre_analysis"] = mitre

    validation = dict(raw_trimmed.get("threat_validation") or {})
    validation.pop("raw_response", None)
    raw_trimmed["threat_validation"] = validation

    raw_trimmed.pop("validation_context", None)

    return raw_trimmed


def enrich(record):
    """Store kaydına validator/MITRE/Action alanlarını ham JSON'dan ekler."""
    if record is None:
        return None

    record = dict(record)
    raw = store.raw(record["id"]) or {}

    validation = raw.get("threat_validation") or {}
    mitre = raw.get("mitre_analysis") or {}
    action_resp = raw.get("action_response") or {}

    record["verdict"] = validation.get("verdict")
    record["verdict_confidence"] = validation.get("confidence")
    record["validation_status"] = validation.get("status", "not_run")
    record["validation_reason"] = validation.get("reason")
    record["verdict_reasoning"] = validation.get("reasoning")
    record["is_confirmed_attack"] = bool(
        is_attack_verdict(validation, SUSPICIOUS_MITRE_MIN_CONFIDENCE)
    )

    if mitre.get("status"):
        record["mitre_status"] = mitre.get("status")
        record["mitre_reason"] = mitre.get("reason")

    record["action_status"] = action_resp.get("status", "not_run")
    record["action_mitigation"] = action_resp.get("mitre_mitigation_id")
    record["action_mitigation_name"] = action_resp.get("mitigation_name")
    record["action_summary"] = action_resp.get("action_plan_summary")
    record["executed_actions"] = action_resp.get("executed_actions") or []
    record["action_count"] = len(record["executed_actions"])

    return record


def find_record(alert_id):
    return next(
        (a for a in store.alerts(limit=0) if a["id"] == alert_id),
        None,
    )


def locate_metadata_file(alert_id, raw):
    candidates = []

    if raw.get("metadata_file"):
        candidates.append(Path(raw["metadata_file"]))

    if raw.get("pcap_file"):
        pcap = Path(raw["pcap_file"])
        candidates.append(pcap.with_name(pcap.stem + ".json"))

    candidates.append(Path(store.alerts_dir) / f"{alert_id}.json")

    alerts_root = Path(store.alerts_dir).resolve()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.parent == alerts_root and resolved.is_file():
            return resolved

    return None


def write_json_atomic(path, payload):
    path = Path(path)
    temp_path = path.with_name(path.name + ".tmp")

    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=4, ensure_ascii=False, default=str)

    os.replace(temp_path, path)


def load_alert_for_update(alert_id):
    raw = store.raw(alert_id)

    if raw is None:
        return None, None, "alert not found"

    metadata_file = locate_metadata_file(alert_id, raw)

    if metadata_file is None:
        return None, None, "metadata file not found"

    # Diskteki en güncel hali oku (store eski olabilir).
    with metadata_file.open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)

    return metadata, metadata_file, None


def mitre_skipped(status, reason, message):
    return {
        "status": status,
        "reason": reason,
        "message": message,
        "result": {"techniques": []},
        "candidates": [],
        "timing": {"retrieval_seconds": 0.0, "qwen_seconds": 0.0, "total_seconds": 0.0},
    }


# ==========================================================
# ACTIONS
# ==========================================================

def action_validate(alert_id):
    metadata, metadata_file, error = load_alert_for_update(alert_id)

    if error:
        return 404, {"error": error}

    context = context_from_alert(metadata)
    validation = validate_threat(context)
    validation["triggered_by"] = "dashboard"
    validation["validated_at"] = time.time()

    metadata["threat_validation"] = validation
    metadata["validation_context"] = context
    metadata["final_verdict"] = validation.get("verdict") or "Unvalidated"

    current_mitre = metadata.get("mitre_analysis") or {}

    # Daha önce MITRE tamamlanmadıysa durumunu yeni verdict'e göre güncelle.
    if current_mitre.get("status") not in ("completed", "insufficient_evidence"):
        if is_attack_verdict(validation, SUSPICIOUS_MITRE_MIN_CONFIDENCE):
            metadata["mitre_analysis"] = mitre_skipped(
                "deferred",
                "awaiting_user_request",
                "Attack confirmed. Use 'MITRE Eşle'.",
            )
        else:
            metadata["mitre_analysis"] = mitre_skipped(
                "skipped",
                "verdict_not_attack",
                f"MITRE not needed: verdict={validation.get('verdict')}.",
            )

    write_json_atomic(metadata_file, metadata)
    store.refresh()

    return 200, {"alert": enrich(find_record(alert_id)), "raw": trim_raw(metadata)}


def action_mitre(alert_id, force=False):
    metadata, metadata_file, error = load_alert_for_update(alert_id)

    if error:
        return 404, {"error": error}

    validation = metadata.get("threat_validation") or {}

    if not force and not is_attack_verdict(validation, SUSPICIOUS_MITRE_MIN_CONFIDENCE):
        return 409, {
            "error": "not_confirmed_attack",
            "message": (
                "Threat Validator bu alert'i saldırı olarak doğrulamadı "
                f"(verdict={validation.get('verdict')}). "
                "Yine de çalıştırmak için force=1."
            ),
        }

    # Lazy import: MITRE retriever yalnızca ilk butonda yüklenir.
    from mitre_runner import run_mitre_from_alert

    mitre = run_mitre_from_alert(metadata, validation)
    mitre["triggered_by"] = "dashboard_forced" if force else "dashboard"

    metadata["mitre_analysis"] = mitre

    write_json_atomic(metadata_file, metadata)
    store.refresh()

    return 200, {"alert": enrich(find_record(alert_id)), "raw": trim_raw(metadata)}


def action_respond(alert_id, force=False):
    metadata, metadata_file, error = load_alert_for_update(alert_id)

    if error:
        return 404, {"error": error}

    validation = metadata.get("threat_validation") or {}

    if not force and not is_attack_verdict(validation, SUSPICIOUS_MITRE_MIN_CONFIDENCE):
        return 409, {
            "error": "not_confirmed_attack",
            "message": (
                "Threat Validator bu alert'i saldırı olarak doğrulamadı "
                f"(verdict={validation.get('verdict')}). "
                "Yine de aksiyon aldırmak için force=1."
            ),
        }

    from action_agent import run_action_agent

    action_resp = run_action_agent(metadata, force=force)
    action_resp["triggered_by"] = "dashboard_forced" if force else "dashboard"

    metadata["action_response"] = action_resp

    write_json_atomic(metadata_file, metadata)
    store.refresh()

    return 200, {"alert": enrich(find_record(alert_id)), "raw": trim_raw(metadata)}


def _action_queue():
    from soar_policy import ActionQueueStore

    return ActionQueueStore(alerts_dir=store.alerts_dir)


def action_list_soar(status=None, limit=50):
    q = _action_queue()
    actions = q.list_actions(status=status, limit=limit)
    pending_count = len(q.list_actions(status="pending_approval", limit=500))
    return 200, {"actions": actions, "pending_count": pending_count}


def action_soar_transition(action_id, op):
    if not action_id or not action_id.startswith("ACT-") or len(action_id) > 64:
        return 400, {"error": "invalid_action_id"}
    from action_agent import execute_soar_tool, rollback_soar_action

    q = _action_queue()
    try:
        if op == "approve":
            rec = q.approve_action(action_id, execute_soar_tool, actor="dashboard_analyst")
        elif op == "reject":
            rec = q.reject_action(action_id, actor="dashboard_analyst")
        elif op == "rollback":
            rec = q.rollback_action(action_id, rollback_soar_action, actor="dashboard_analyst")
        else:
            return 404, {"error": "unknown_action_op"}
    except KeyError as exc:
        return 404, {"error": str(exc)}
    except ValueError as exc:
        return 409, {"error": str(exc)}
    return 200, {"ok": True, "action": rec}


def action_clear_alerts():
    alerts_path = Path(store.alerts_dir)
    removed = 0
    if alerts_path.exists():
        for f in alerts_path.iterdir():
            if f.is_file() and f.suffix.lower() in (".json", ".pcap", ".tmp"):
                try:
                    f.unlink()
                    removed += 1
                except OSError:
                    pass
    store.refresh(force=True)
    return 200, {"ok": True, "removed_files": removed}


# ==========================================================
# HTTP
# ==========================================================

class Handler(BaseHTTPRequestHandler):
    server_version = "SocAPI/2.0"

    def log_message(self, fmt, *args):
        pass  # konsolu sessiz tut

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            pass

    # -- Erişim kontrolü ------------------------------------------------
    # Yönetim uçları (alert verisi, validate/mitre/clear...) yalnızca
    # loopback istemcilere açıktır; uzak istemci SOC_API_TOKEN ile gelmelidir.
    # Lab hedef uçları (/login, /api/users, ...) bilerek açık bırakılmıştır.

    def _origin_allowed(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return _is_local_origin(origin)

    def _is_authorized(self):
        if self.client_address[0] in _LOOPBACK_ADDRS:
            return True
        token = os.environ.get("SOC_API_TOKEN", "")
        if not token:
            return False
        supplied = self.headers.get("X-SOC-Token") or ""
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
        return hmac.compare_digest(supplied.encode(), token.encode())

    def _guard_management(self, path, write=False):
        """Yönetim ucu değilse True; değilse yetki/Origin kontrolü yapar."""
        if not _is_management_path(path):
            return True
        if write and not self._origin_allowed():
            self._send_json({"error": "forbidden_origin"}, 403)
            return False
        if not self._is_authorized():
            self._send_json(
                {"error": "unauthorized",
                 "message": "Remote access requires SOC_API_TOKEN (X-SOC-Token header)."},
                401,
            )
            return False
        return True

    def _send_cors_headers(self):
        origin = self.headers.get("Origin") or ""
        if _is_local_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-SOC-Token, Authorization")

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    # ---------------------------------------------------------
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self._send_cors_headers()
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, content_type):
        try:
            body = Path(path).read_bytes()
        except OSError:
            self._send_json({"error": "not found"}, 404)
            return
        self.send_response(200)
        self._send_cors_headers()
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---------------------------------------------------------
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json({"error": "invalid_content_length"}, 400)
            return
        if length < 0:
            self._send_json({"error": "invalid_content_length"}, 400)
            return
        if length > MAX_POST_BODY_BYTES:
            self._send_json({"error": "payload_too_large", "max_bytes": MAX_POST_BODY_BYTES}, 413)
            return
        if length:
            self.rfile.read(length)  # gövde kullanılmıyor

        if not self._guard_management(path, write=True):
            return

        if path == "/api/alerts/clear":
            status, payload = action_clear_alerts()
            self._send_json(payload, status)
            return

        if path.startswith("/api/actions/"):
            rest_act = path[len("/api/actions/"):]
            if "/" not in rest_act:
                self._send_json({"error": "not found"}, 404)
                return
            act_id, act_op = rest_act.rsplit("/", 1)
            status, payload = action_soar_transition(unquote(act_id), act_op)
            self._send_json(payload, status)
            return

        if path in ("/login", "/api/login", "/auth", "/admin/login"):
            self._send_json({"error": "invalid_credentials", "message": "Authentication failed"}, 401)
            return

        if path in ("/api/diagnostics", "/api/ping", "/api/exec", "/api/render"):
            self._send_json({"status": "processed", "output": "ok"}, 200)
            return

        if path in ("/api/upload", "/api/exfil", "/api/export"):
            self._send_json({"status": "received", "bytes": length}, 200)
            return

        if path in ("/api/proxy", "/api/webhook/fetch", "/api/admin/grant"):
            self._send_json({"error": "forbidden", "message": "Access denied by security policy"}, 403)
            return

        if not path.startswith("/api/alerts/"):
            self._send_json({"error": "not found"}, 404)
            return

        rest = path[len("/api/alerts/"):]

        if "/" not in rest:
            self._send_json({"error": "not found"}, 404)
            return

        alert_id, action = rest.rsplit("/", 1)
        alert_id = unquote(alert_id)

        store.refresh()

        lock = _alert_lock(alert_id)

        if not lock.acquire(blocking=False):
            self._send_json({"error": "busy", "message": "Bu alert için işlem zaten sürüyor."}, 429)
            return

        try:
            if action == "validate":
                status, payload = action_validate(alert_id)
            elif action == "mitre":
                force = query.get("force", ["0"])[0] in ("1", "true", "yes")
                status, payload = action_mitre(alert_id, force=force)
            elif action in ("act", "respond"):
                force = query.get("force", ["0"])[0] in ("1", "true", "yes")
                status, payload = action_respond(alert_id, force=force)
            else:
                status, payload = 404, {"error": "unknown action"}
        except Exception:
            status, payload = 500, {"error": "internal_error", "message": "Request processing failed."}
        finally:
            lock.release()

        self._send_json(payload, status)

    # ---------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path in ("/", "/index.html", "/dashboard.html"):
            self._send_file(DASHBOARD_FILE, "text/html; charset=utf-8")
            return

        if not self._guard_management(path):
            return

        store.refresh()

        if path == "/api/health":
            redis_ok = False
            try:
                import redis
                r_client = redis.Redis.from_url(
                    os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
                    decode_responses=True,
                    socket_connect_timeout=0.5,
                    socket_timeout=0.5,
                )
                redis_ok = bool(r_client.ping())
            except Exception:
                redis_ok = False
            self._send_json(
                {
                    "ok": True,
                    "llm_model": VALIDATOR_MODEL,
                    "redis_connected": redis_ok,
                    "alerts_dir": str(store.alerts_dir),
                    "alerts_dir_exists": store.alerts_dir.exists(),
                    "catalog_source": store.catalog.source,
                    "alert_count": len(store.alerts(limit=0)),
                }
            )

        elif path == "/api/actions":
            st = query.get("status", [None])[0]
            try:
                lim = min(int(query.get("limit", ["50"])[0]), 200)
            except ValueError:
                lim = 50
            code, payload = action_list_soar(status=st, limit=lim)
            self._send_json(payload, code)

        elif path == "/api/alerts":
            try:
                limit = min(int(query.get("limit", ["100"])[0]), 1000)
            except ValueError:
                limit = 100
            self._send_json(
                {
                    "alerts": [enrich(a) for a in store.alerts(limit=limit)],
                    "max_seq": store.max_seq(),
                }
            )

        elif path.startswith("/api/alerts/"):
            alert_id = unquote(path[len("/api/alerts/"):])
            record = find_record(alert_id)
            raw = store.raw(alert_id)
            if record is None or raw is None:
                self._send_json({"error": "not found"}, 404)
            else:
                self._send_json({"alert": enrich(record), "raw": trim_raw(raw)})

        elif path == "/api/stats":
            stats = store.stats()
            verdicts = Counter()
            confirmed_attacks = 0
            for a in store.alerts(limit=0):
                raw = store.raw(a["id"]) or {}
                validation = raw.get("threat_validation") or {}
                v = validation.get("verdict")
                verdicts[v or "Unvalidated"] += 1
                if is_attack_verdict(validation, SUSPICIOUS_MITRE_MIN_CONFIDENCE):
                    confirmed_attacks += 1
            stats["by_verdict"] = dict(verdicts)
            stats["confirmed_attacks"] = confirmed_attacks
            self._send_json(stats)

        elif path == "/api/matrix":
            self._send_json(store.matrix())

        elif path == "/api/mappings":
            self._send_json({"mappings": store.mappings()})

        elif path.startswith("/api/technique/"):
            self._send_json(store.technique_info(unquote(path.rsplit("/", 1)[1])))

        elif path == "/api/navigator":
            techniques = {}
            for m in store.mappings():
                tid = m["tech_id"].split(".")[0]
                entry = techniques.setdefault(
                    tid, {"techniqueID": tid, "score": 0, "comment": "", "enabled": True}
                )
                entry["score"] += m["count"]
                entry["comment"] += f"{m['attack']} x{m['count']}; "
            self._send_json(
                {
                    "name": "MITRE Mapper - live alerts",
                    "versions": {"attack": "14", "navigator": "4.8.1", "layer": "4.4"},
                    "domain": "enterprise-attack",
                    "techniques": list(techniques.values()),
                }
            )

        elif path == "/api/stream":
            self._stream()

        elif path in ("/login", "/api/login", "/auth", "/admin/login"):
            self._send_json({"error": "invalid_credentials", "message": "Invalid username or password"}, 401)

        elif path in ("/download", "/api/proxy", "/api/admin/grant"):
            self._send_json({"error": "forbidden", "message": "Access to requested resource is restricted"}, 403)

        elif path in ("/search", "/api/users", "/api/diagnostics", "/api/ping", "/api/version"):
            self._send_json({"ok": True, "results": []}, 200)

        else:
            self._send_json({"error": "not found"}, 404)

    # ---------------------------------------------------------
    def _stream(self):
        """Server-Sent Events: Redis Pub/Sub varsa anında, yoksa 1s fallback ile iletir."""
        self.send_response(200)
        self._send_cors_headers()
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        pubsub = None
        redis_conn = None
        try:
            import redis
            from core.event_bus import CHANNEL_ALERTS_PUBSUB

            redis_conn = redis.Redis.from_url(
                os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=1.0,
            )
            redis_conn.ping()
            pubsub = redis_conn.pubsub()
            pubsub.subscribe(CHANNEL_ALERTS_PUBSUB)
        except Exception:
            pubsub = None

        last_seq = store.max_seq()
        last_beat = time.time()

        try:
            while True:
                triggered_by_redis = False
                if pubsub is not None:
                    try:
                        msg = pubsub.get_message(ignore_subscribe_messages=True, timeout=0.5)
                        triggered_by_redis = bool(msg and msg.get("data"))
                    except Exception:
                        pubsub = None

                store.refresh(force=triggered_by_redis)
                fresh = store.alerts_since(last_seq)

                for alert in fresh:
                    data = json.dumps(enrich(alert), ensure_ascii=False, default=str)
                    self.wfile.write(f"event: alert\ndata: {data}\n\n".encode("utf-8"))
                    last_seq = max(last_seq, alert["seq"])

                if fresh:
                    self.wfile.flush()
                    last_beat = time.time()
                elif time.time() - last_beat > 15:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_beat = time.time()

                if pubsub is None:
                    time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            if pubsub is not None:
                try:
                    pubsub.close()
                except Exception:
                    pass
            if redis_conn is not None:
                try:
                    redis_conn.close()
                except Exception:
                    pass


def _get_local_lan_ips():
    import re
    import socket
    import subprocess

    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            ips.append(ip)
    except Exception:
        pass

    try:
        out = subprocess.check_output(["ifconfig", "en0"], text=True, stderr=subprocess.DEVNULL)
        for m in re.findall(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out):
            if not m.startswith("127.") and m not in ips:
                ips.append(m)
    except Exception:
        pass

    return ips


def start_background_server(
    host="127.0.0.1",
    port=8765,
    alerts_dir=DEFAULT_ALERTS_DIR,
    attack_json=DEFAULT_ATTACK_JSON,
):
    """
    live_soc.py içinden çağrıldığında Dashboard API sunucusunu arka plan
    daemon thread olarak başlatır. Port 127.0.0.1 üzerinde zaten doluysa bile
    yerel ağ (LAN) IP'si (örn. 192.168.0.13:8765) açık değilse onu ayrıca dinlemeye açar.
    """
    import urllib.request

    global store
    if store is None:
        store = AlertStore(
            str(Path(alerts_dir).resolve()),
            str(Path(attack_json).resolve()),
        )
        store.refresh(force=True)

    lan_ips = _get_local_lan_ips() if _lan_enabled() else []

    primary_server = None
    try:
        server = ThreadingHTTPServer((host, int(port)), Handler)
        server.daemon_threads = True
        thread = threading.Thread(
            target=server.serve_forever,
            name="SOC-Dashboard-HTTP-Server",
            daemon=True,
        )
        thread.start()
        lan_hint = f" | LAN: http://{lan_ips[0]}:{port}/" if lan_ips else ""
        print(f"Dashboard  : http://127.0.0.1:{port}/{lan_hint}  (auto-started)")
        primary_server = server
        if not lan_ips:
            return server
    except OSError:
        print(f"Dashboard API already active at -> http://127.0.0.1:{port}/")

    # LAN erişimi yalnızca SOC_ALLOW_LAN=1 ise açılır (lab hedefi dış cihaz testi).
    # Yönetim uçları uzaktan yalnızca SOC_API_TOKEN ile erişilebilir.
    started_lan_server = None
    for lan_ip in lan_ips:
        try:
            lan_server = ThreadingHTTPServer((lan_ip, int(port)), Handler)
            lan_server.daemon_threads = True
            t = threading.Thread(
                target=lan_server.serve_forever,
                name=f"SOC-Dashboard-LAN-{lan_ip}",
                daemon=True,
            )
            t.start()
            print(f"LAN Target : http://{lan_ip}:{port}/  (auto-started for external device testing)")
            started_lan_server = lan_server
        except OSError:
            # LAN IP de zaten dinleniyor; yanıt verip vermediğini kontrol et (Ctrl+Z ile donmuş süreç ihtimali)
            try:
                urllib.request.urlopen(f"http://{lan_ip}:{port}/api/health", timeout=1.0).read()
                print(f"LAN Target : http://{lan_ip}:{port}/  (already listening & healthy)")
            except Exception:
                print(
                    f"WARNING    : Port {port} on {lan_ip} is occupied by an unresponsive/stopped process! "
                    f"Run: sudo kill -9 $(sudo lsof -t -i:{port})"
                )

    return started_lan_server or primary_server


def main():
    global store

    parser = argparse.ArgumentParser(description="MITRE Mapper live SOC API")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default loopback). Use 0.0.0.0 only with SOC_API_TOKEN set.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--alerts-dir", default=str(DEFAULT_ALERTS_DIR))
    parser.add_argument("--attack-json", default=str(DEFAULT_ATTACK_JSON))
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("SOC_API_TOKEN"):
        print("[UYARI] Loopback dışı dinleme: SOC_API_TOKEN ayarlı değil; "
              "uzak istemciler yönetim uçlarına erişemez (lab hedef uçları açık).")

    # MITRE çağrısı geçici olarak CWD değiştirir -> yollar mutlak olmalı.
    store = AlertStore(
        str(Path(args.alerts_dir).resolve()),
        str(Path(args.attack_json).resolve()),
    )
    store.refresh()

    ThreadingHTTPServer.allow_reuse_address = True
    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as exc:
        if exc.errno in (48, 98):  # Address already in use (macOS=48, Linux=98)
            print(f"[BİLGİ] Port {args.port} zaten kullanımda!")
            print(f"  -> Dashboard zaten çalışıyor olabilir: http://127.0.0.1:{args.port}/")
            print(f"  -> Eski süreci kapatıp yeniden başlatmak istersen şu komutu çalıştır:")
            print(f"     kill -9 $(lsof -t -i:{args.port}) && .venv/bin/python3 dashboard/soc_api.py")
            return
        raise
    server.daemon_threads = True

    print(f"Alerts dir : {store.alerts_dir}")
    print(f"ATT&CK data: {store.catalog.source}")
    print(f"Dashboard  : http://{args.host}:{args.port}/")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()

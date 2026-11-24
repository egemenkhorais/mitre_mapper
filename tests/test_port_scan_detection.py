import ast
import time
from collections import Counter, defaultdict, deque
from pathlib import Path


def _load_update_source_activity():
    live_soc_path = Path(__file__).resolve().parents[1] / "core" / "live_soc.py"
    tree = ast.parse(live_soc_path.read_text(encoding="utf-8"))
    fn_node = next(
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "update_source_activity"
    )
    mod = ast.Module(body=[fn_node], type_ignores=[])
    ns = {
        "defaultdict": defaultdict,
        "deque": deque,
        "Counter": Counter,
        "time": time,
        "SOURCE_WINDOW_SECONDS": 60,
        "source_activity": defaultdict(lambda: deque(maxlen=100)),
    }
    exec(compile(mod, str(live_soc_path), "exec"), ns)
    return ns["update_source_activity"]


def test_normal_client_multiple_services_not_flagged_as_port_scan():
    update_source_activity = _load_update_source_activity()
    now = time.time()
    destinations = [
        ("17.57.146.26", 5223),
        ("142.251.1.1", 5228),
        ("142.251.1.2", 5222),
        ("109.206.240.15", 49415),
        ("172.20.10.1", 57621),
    ]
    res = None
    for dst_ip, dst_port in destinations:
        res = update_source_activity(
            {
                "src_ip": "172.20.10.3",
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": 6,
                "timestamp": now,
            }
        )
    assert res["unique_dst_ports"] == 5
    assert res["max_unique_ports_per_target"] == 1


def test_single_target_multi_port_scan_detected():
    update_source_activity = _load_update_source_activity()
    now = time.time()
    res = None
    for dst_port in [21, 22, 23, 80, 443, 3389]:
        res = update_source_activity(
            {
                "src_ip": "89.248.165.184",
                "dst_ip": "172.20.10.3",
                "dst_port": dst_port,
                "protocol": 6,
                "timestamp": now,
            }
        )
    assert res["max_unique_ports_per_target"] == 6
    assert res["top_port_scan_target"] == "172.20.10.3"

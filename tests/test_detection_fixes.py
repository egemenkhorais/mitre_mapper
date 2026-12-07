"""Katman 2 imza sırası, fast-path göstergeleri ve LLM prompt küçültme testleri."""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for sub in (ROOT, ROOT / "core"):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

import layer2_runtime as l2  # noqa: E402
import threat_validator as tv  # noqa: E402


def test_command_injection_beats_path_traversal_when_shadow_in_shell_cmd():
    payload = "METHOD=POST PATH=/api/diagnostics BODY=host=127.0.0.1; cat /etc/shadow && whoami"
    label, conf, _ = l2._heuristic_payload_check(payload)
    assert label == "command_injection"
    assert conf >= 0.9


def test_pure_path_traversal_still_detected():
    payload = "METHOD=GET PATH=/download QUERY=file=../../../../etc/passwd"
    label, _, _ = l2._heuristic_payload_check(payload)
    assert label == "path_traversal"


def test_cookie_id_param_does_not_false_trigger_command_injection():
    payload = "METHOD=GET PATH=/index.html HEADERS=cookie: session=abc; id=42"
    label, _, _ = l2._heuristic_payload_check(payload)
    assert label is None


def test_fast_path_skips_server_response_comment_line():
    ctx = {
        "http_evidence": {
            "raw_request": (
                "# server_responses: 401 Unauthorized\n\n"
                "POST /api/diagnostics HTTP/1.1\n"
                "Host: 127.0.0.1\n\n"
                "host=127.0.0.1; cat /etc/shadow && whoami"
            ),
            "decoded_raw_request": (
                "# server_responses: 401 Unauthorized\n\n"
                "POST /api/diagnostics HTTP/1.1\n"
                "Host: 127.0.0.1\n\n"
                "host=127.0.0.1; cat /etc/shadow && whoami"
            ),
        }
    }
    res = tv._signature_fast_path(ctx, time.perf_counter())
    assert res is not None
    assert res["signature"] == "command_injection"
    indicators = res["malicious_indicators"]
    assert indicators
    assert not any(item.startswith("# server_responses:") for item in indicators)
    assert indicators[0] == "POST /api/diagnostics HTTP/1.1"
    assert any("cat" in item for item in indicators)


def test_slim_context_strips_noise_and_caps_lists():
    ctx = {
        "network_facts": {
            "protocol": "TCP",
            "src_ip": "194.26.29.114",
            "src_port": 45000,
            "dst_ip": "172.20.10.3",
            "dst_port": 8765,
            "dst_port_service": "ultraseek-http",
        },
        "flow": {"packet_count": 14},
        "behavioral_findings": [
            {
                "behavior": "http_parameter_enumeration",
                "score": 35,
                "evidence": {
                    "observed_queries": [f"id={i}" for i in range(15)],
                    "recent_requests": [f"GET /api/users?id={i}" for i in range(15)],
                },
            }
        ],
        "http_evidence": {
            "decoded_raw_request": "# server_responses: 200 OK\n\nPOST /api/exfil HTTP/1.1\n\n" + ("A" * 1000),
            "response_summary": "200 OK",
        },
        "flow_telemetry": {
            "tcp_packets": 14,
            "tcp_flags": {"syn_count": 1, "urg_count": 0, "rst_count": 0},
        },
    }
    slim = tv._slim_context_for_prompt(ctx)
    assert "src_port" not in slim["network"]
    assert "dst_port_service" not in slim["network"]
    assert not slim["http_evidence"]["request"].startswith("# server_responses:")
    assert len(slim["http_evidence"]["request"]) <= tv.HTTP_SLIM_MAX_CHARS
    assert "tcp_packets" not in slim["flow_telemetry"]
    assert slim["flow_telemetry"]["tcp_flags"] == {"syn_count": 1}
    ev = slim["behavioral_findings"][0]["evidence"]
    assert len(ev["observed_queries"]) == 5
    assert len(ev["recent_requests"]) == 5
    assert "src_port_service" not in slim["network"]
    assert "avg_packet_size" not in slim["flow_telemetry"]


def test_compact_llm_json_keys_normalized(monkeypatch):
    monkeypatch.setattr(
        tv,
        "_chat",
        lambda messages, **kwargs: {
            "message": {
                "content": '{"v":"Malicious","c":92,"ind":["POST /x"],"r":"Clear scan pattern."}'
            }
        },
    )
    res = tv.validate_threat(
        {
            "network_facts": {"protocol": "TCP", "src_ip": "1.2.3.4", "dst_ip": "10.0.0.2", "dst_port": 80},
            "flow": {"packet_count": 5},
        }
    )
    assert res["status"] == "completed"
    assert res["verdict"] == "Malicious"
    assert res["confidence"] == 0.92
    assert res["malicious_indicators"] == ["POST /x"]
    assert res["reasoning"] == "Clear scan pattern."
    assert res["recommended_next_step"]


def test_behavioral_fast_path_for_unambiguous_rules_and_llm_for_nuanced():
    scan_res = tv._behavioral_fast_path(
        {
            "behavioral_findings": [
                {
                    "behavior": "multi_port_service_scan",
                    "evidence": {"target_ip": "10.0.0.2", "unique_dst_ports": 6, "scanned_ports": [21, 22, 80, 443, 445, 8080]},
                }
            ]
        },
        time.perf_counter(),
    )
    assert scan_res is not None
    assert scan_res["reason"] == "behavioral_fast_path"
    assert scan_res["verdict"] == "Malicious"

    dga_res = tv._behavioral_fast_path(
        {
            "behavioral_findings": [
                {
                    "behavior": "dga_domain_generation",
                    "evidence": {"query": "x7q9m2k4v8p1.biz", "rcode_name": "NXDOMAIN", "dns_confidence": 0.99},
                }
            ]
        },
        time.perf_counter(),
    )
    assert dga_res is not None
    assert dga_res["reason"] == "behavioral_fast_path"
    assert dga_res["verdict"] == "Malicious"

    assert tv._behavioral_fast_path(
        {"behavioral_findings": [{"behavior": "http_parameter_enumeration", "evidence": {"distinct_query_count": 4}}]},
        time.perf_counter(),
    ) is None
    assert tv._behavioral_fast_path(
        {"behavioral_findings": [{"behavior": "non_http_connection_burst", "evidence": {"flows_to_target": 16}}]},
        time.perf_counter(),
    ) is None

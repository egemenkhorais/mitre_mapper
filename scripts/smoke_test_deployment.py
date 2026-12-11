#!/usr/bin/env python3
"""
scripts/smoke_test_deployment.py
================================
Phase 3 Deployment Smoke Test verifying health, SOC_API_TOKEN enforcement,
security headers, and multi-log Zeek ingest (`conn`, `http`, `dns`, `ssl`, `ssh`, `honeypot`).
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    token: str = "",
) -> tuple[int, dict[str, str], dict[str, Any]]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {url!r}")
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if token:
        headers["X-SOC-Token"] = token
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(getattr(resp, "status", 200)), hdrs, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="ignore")
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"raw": raw}
        return int(exc.code), hdrs, body


def run_smoke_test(base_url: str, token: str = "", expect_auth_enforced: bool = False) -> dict[str, Any]:
    root = base_url.rstrip("/")

    status, headers, health = _http_json(f"{root}/api/v1/health", token=token)
    if status != 200 or health.get("status") != "ok":
        raise RuntimeError(f"Health check failed: status={status} body={health}")

    for sec_hdr in ("x-content-type-options", "x-frame-options", "referrer-policy"):
        if sec_hdr not in headers:
            raise RuntimeError(f"Missing required security header: {sec_hdr}")

    if expect_auth_enforced:
        unauth_status, _, _ = _http_json(
            f"{root}/api/v1/zeek/ingest",
            method="POST",
            payload={"log_type": "conn", "records": []},
            token="",
        )
        if unauth_status != 401:
            raise RuntimeError(f"Expected 401 without X-SOC-Token, got {unauth_status}")

    sample_batches = {
        "conn": [{"uid": "Csmoke_conn_1", "id.orig_h": "198.51.100.10", "id.resp_h": "192.168.0.32", "id.resp_p": 80, "proto": "tcp", "conn_state": "SF", "orig_pkts": 5, "resp_pkts": 4}],
        "http": [{"uid": "Csmoke_http_1", "id.orig_h": "198.51.100.11", "id.resp_h": "192.168.0.32", "id.resp_p": 80, "method": "GET", "uri": "/search?q=' OR 1=1--"}],
        "dns": [{"uid": "Csmoke_dns_1", "id.orig_h": "198.51.100.12", "id.resp_h": "8.8.8.8", "query": "x7q9m2k4v8p1w3z6r5.biz", "qtype_name": "A", "rcode_name": "NXDOMAIN"}],
        "ssl": [{"uid": "Csmoke_ssl_1", "id.orig_h": "198.51.100.13", "id.resp_h": "45.95.147.11", "id.resp_p": 8443, "version": "TLSv12", "validation_status": "self signed certificate"}],
        "ssh": [{"uid": "Csmoke_ssh_1", "id.orig_h": "198.51.100.14", "id.resp_h": "10.0.0.10", "id.resp_p": 22, "auth_success": False, "auth_attempts": 7}],
        "honeypot": [{"uid": "Csmoke_hp_1", "id.orig_h": "198.51.100.15", "id.resp_h": "127.0.0.1", "id.resp_p": 2222, "profile": "ssh"}],
    }

    ingest_results: dict[str, int] = {}
    for log_type, records in sample_batches.items():
        st, _, body = _http_json(
            f"{root}/api/v1/zeek/ingest",
            method="POST",
            payload={"log_type": log_type, "records": records},
            token=token,
        )
        if st != 200 or int(body.get("published") or 0) != len(records):
            raise RuntimeError(f"Ingest failed for {log_type}: status={st} body={body}")
        ingest_results[log_type] = int(body["published"])

    return {
        "health": health.get("status"),
        "zeek_v2_models_ready": health.get("zeek_v2_models_ready"),
        "ingested": ingest_results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Smoke test live MITRE SOC FastAPI deployment")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="FastAPI service URL")
    parser.add_argument("--token", default="", help="SOC_API_TOKEN value when auth is enabled")
    parser.add_argument("--require-auth", action="store_true", help="Assert 401 when X-SOC-Token is omitted")
    args = parser.parse_args()

    try:
        summary = run_smoke_test(args.base_url, token=args.token, expect_auth_enforced=args.require_auth)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        print(f"[smoke_test ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

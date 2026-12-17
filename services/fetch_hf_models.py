#!/usr/bin/env python3
"""
services/fetch_hf_models.py
===========================
Supply-chain-verified model hydrator for MITRE Mapper.
Downloads pinned `.joblib` model artifacts from Hugging Face Hub at Docker build
time (or fresh clone setup) and verifies every file's SHA256 digest before
atomically placing it into `artifacts/` or `models/`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import ssl
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HF_REPO = "khoraiss/mitre-mapper-models"
DEFAULT_HF_REVISION = "a94a078f9f22b49446b0c346401e8bb601acf2bb"

# Production PCAP Web Demo runtime models (artifacts/ + models/)
PROD_MODEL_MANIFEST: dict[str, str] = {
    "artifacts/xgb_nfv2_model.joblib": "ab1ec612f5e10abe541083fa673cb3caf206f10cd32acba3f992ddef243fad05",
    "artifacts/label_encoder.joblib": "b78cee63b27b37f59b53f3b9e4c1161cc28590cfc1f78db583b4bb91bdc9d049",
    "artifacts/feature_names.joblib": "52efae50014b2a06f63aa213311b1618721ed04d2d2ec4c66b5a508c637bffa3",
    "models/http_zeek_tfidf_v2.joblib": "227c501e0db8b128128e683389e523ad4ac9e360030f0e6ef307eef4c4bf16c3",
    "models/dns_zeek_detector_v2.joblib": "10d93da736f64fef0f5e134a56f937349cc2a93c40039b3f9bf66e7af83bd9e5",
}

# Optional live Zeek NDR models (fetched with --all)
EXTRA_ZEEK_MANIFEST: dict[str, str] = {
    "artifacts/xgb_zeek_v2.joblib": "1fa11ce296352405f35ef0c8d700993fb7506c20362afca448c49ae7478fce60",
    "models/ssl_zeek_detector_v2.joblib": "812fb5398e6182eb22dc06f28f7fa83d7ae7ff4f6d1ff8f0641921501fa70520",
}

_CHUNK_SIZE = 1024 * 256


def _ssl_context() -> ssl.SSLContext | None:
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(_CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def build_hf_resolve_url(repo_id: str, revision: str, rel_path: str) -> str:
    clean_repo = repo_id.strip().strip("/")
    clean_rev = revision.strip().strip("/")
    clean_rel = rel_path.strip().lstrip("/")
    if not clean_repo or "/" not in clean_repo or ".." in clean_repo:
        raise ValueError(f"Invalid Hugging Face repo_id: {repo_id!r}")
    if not clean_rev or "/" in clean_rev or ".." in clean_rev:
        raise ValueError(f"Invalid Hugging Face revision: {revision!r}")
    quoted_path = urllib.parse.quote(clean_rel, safe="/")
    return f"https://huggingface.co/{clean_repo}/resolve/{clean_rev}/{quoted_path}"


def fetch_and_verify_models(
    base_dir: Path = BASE_DIR,
    manifest: Mapping[str, str] = PROD_MODEL_MANIFEST,
    repo_id: str = DEFAULT_HF_REPO,
    revision: str = DEFAULT_HF_REVISION,
    timeout: float = 60.0,
) -> dict[str, str]:
    """Ensure every manifest file exists under `base_dir` with an exact SHA256 match."""
    root = base_dir.resolve()
    statuses: dict[str, str] = {}

    for rel_path, expected_sha in manifest.items():
        target = (root / rel_path).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"Manifest path escapes base_dir: {rel_path!r}")

        if target.is_file() and sha256_file(target) == expected_sha:
            statuses[rel_path] = "cached"
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        url = build_hf_resolve_url(repo_id, revision, rel_path)
        req = urllib.request.Request(url, headers={"User-Agent": "mitre-mapper-hydrator/1.0"})

        tmp_fd, tmp_name = tempfile.mkstemp(prefix=".hf_dl_", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            hasher = hashlib.sha256()
            with os.fdopen(tmp_fd, "wb") as out_fp:
                open_kwargs = {"timeout": timeout}
                ctx = _ssl_context()
                if ctx is not None:
                    open_kwargs["context"] = ctx
                with urllib.request.urlopen(req, **open_kwargs) as resp:
                    while True:
                        chunk = resp.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        out_fp.write(chunk)
            actual_sha = hasher.hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(
                    f"SHA256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}"
                )
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, target)
            statuses[rel_path] = "downloaded"
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    return statuses


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch & SHA256-verify MITRE Mapper models from Hugging Face.")
    parser.add_argument("--repo", default=os.getenv("HF_MODEL_REPO", DEFAULT_HF_REPO))
    parser.add_argument("--revision", default=os.getenv("HF_MODEL_REV", DEFAULT_HF_REVISION))
    parser.add_argument("--all", action="store_true", help="Also download live Zeek conn/ssl models.")
    args = parser.parse_args()

    manifest = dict(PROD_MODEL_MANIFEST)
    if args.all:
        manifest.update(EXTRA_ZEEK_MANIFEST)

    results = fetch_and_verify_models(
        base_dir=BASE_DIR,
        manifest=manifest,
        repo_id=args.repo,
        revision=args.revision,
    )
    for rel, st in results.items():
        print(f"[hf-models] {rel}: {st} (sha256 verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

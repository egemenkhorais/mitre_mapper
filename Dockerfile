# ============================================================================
# Stage 1: Builder (Compile wheels & slim venv from requirements-prod.txt)
# ============================================================================
FROM python:3.11-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements-prod.txt .
RUN pip install --upgrade pip && \
    pip install -r requirements-prod.txt

# ============================================================================
# Stage 2: Production Runtime (1.0 vCPU / 2.0 GiB RAM Consumption Plan)
# ============================================================================
FROM python:3.11-slim-bookworm AS runtime

LABEL maintainer="MITRE SOC Mapper" \
      org.opencontainers.image.title="mitre-mapper" \
      description="Low-cost PCAP Threat & MITRE ATT&CK Web Demo"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    OMP_NUM_THREADS=1 \
    APP_ENV=production

RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    tshark \
    libpcap0.8 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

ARG HF_MODEL_REPO="khoraiss/mitre-mapper-models"
ARG HF_MODEL_REV="a94a078f9f22b49446b0c346401e8bb601acf2bb"

COPY app ./app
COPY core ./core
COPY services ./services
COPY dashboard ./dashboard
COPY demo_cache ./demo_cache
COPY mitre ./mitre
COPY mlops ./mlops
COPY models ./models
COPY artifacts ./artifacts
COPY .env.example ./.env.example

RUN python services/fetch_hf_models.py --repo "${HF_MODEL_REPO}" --revision "${HF_MODEL_REV}" && \
    groupadd --system appuser && \
    useradd --system --gid appuser --home /app appuser && \
    mkdir -p /app/alerts /app/cache /app/logs && \
    chown -R appuser:appuser /app/alerts /app/cache /app/logs && \
    python -c "import xgboost, scapy, fastapi, app.main; from services.pcap_analyzer import REGISTRY; REGISTRY.ensure_loaded(); assert REGISTRY.xgb_model is not None and REGISTRY.l2_classifier is not None and REGISTRY.dns_model is not None; print('Production runtime + HF ML models verified:', xgboost.__version__)"

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]

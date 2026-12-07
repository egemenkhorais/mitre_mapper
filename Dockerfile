# ============================================================================
# Stage 1: Builder (Bağımlılıkların derlenmesi ve wheel/venv hazırlanması)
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

COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip install -r requirements.txt

# ============================================================================
# Stage 2: Production Runtime (libgomp1 / OpenMP + tshark + FastAPI / SOC API)
# ============================================================================
FROM python:3.11-slim-bookworm AS runtime

LABEL maintainer="MITRE SOC Mapper MLOps" \
      description="Hybrid Layer1 XGBoost + Layer2 TF-IDF + Async Ollama MITRE SOC Engine"

# macOS Apple Silicon (M1/M2/M3/M4) üzerinde yaşanan `libxgboost.dylib` / `libomp`
# hatasının Linux konteyner karşılığı `libgomp1` (GNU OpenMP) kütüphanesidir.
# `tshark` ve `libpcap0.8` ise canlı paket/PCAP analizi için kurulur.
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    OMP_NUM_THREADS=4 \
    OLLAMA_HOST="http://host.docker.internal:11434"

RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    tshark \
    libpcap0.8 \
    iproute2 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Builder aşamasından hazır sanal ortamı kopyala
COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

# Uygulama kodlarını ve model artefaktlarını kopyala
COPY . /app

# Çalışma zamanı dizinlerini hazırla ve başlangıçta libxgboost + libgomp1 doğrulaması yap
RUN groupadd --system appuser && \
    useradd --system --gid appuser --home /app appuser && \
    mkdir -p /app/alerts /app/mlruns /app/cache /app/logs && \
    chown -R appuser:appuser /app/alerts /app/mlruns /app/cache /app/logs && \
    python -c "import xgboost, joblib; print('XGBoost + OpenMP (libgomp1) verified:', xgboost.__version__)"

USER appuser

EXPOSE 8000 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

# Varsayılan olarak FastAPI Asenkron Hibrit Inference servisini başlatır.
# (docker-compose üzerinden hem FastAPI:8000 hem SOC Dashboard:8765 çalıştırılabilir)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]

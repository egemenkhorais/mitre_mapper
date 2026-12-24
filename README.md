# MITRE Mapper — Multi-Layer NDR, MITRE ATT&CK Mapper & Policy-Gated SOAR/MCP

**MITRE Mapper**, ağ trafiğini (`Zeek` canlı akışları veya yüklenen `.pcap`/`.pcapng` kayıtları) çok katmanlı makine öğrenmesi modelleri, Redis tabanlı davranışsal korelasyon motoru, isteğe bağlı LLM doğrulama katmanı (**Ollama** veya **Azure OpenAI / OpenAI-uyumlu API**) ve **ağdan gözlemlenebilir (Network-Observable) MITRE ATT&CK** eşleştiricisi ile analiz eden; ayrıca **3 katmanlı Blast-Radius PolicyEngine (HITL + Rollback)** ve **stdio MCP Sunucusu** içeren açık kaynaklı bir NDR & SOAR platformudur.

### Canlı Bağlantılar & Hugging Face Portföyü
* **Model Hub (SHA256 doğrulamalı ağırlıklar):** [khoraiss/mitre-mapper-models](https://huggingface.co/khoraiss/mitre-mapper-models)
* **Değerlendirme Veri Seti (HTTP Web Exploit Payloads):** [khoraiss/web-exploit-payloads-eval](https://huggingface.co/datasets/khoraiss/web-exploit-payloads-eval)
* **Canlı Vitrin (Hugging Face Space):** [khoraiss/mitre-mapper-showcase](https://huggingface.co/spaces/khoraiss/mitre-mapper-showcase)

---

## İki Çalışma Modu

| Mod | Giriş Noktası | Kullanım Senaryosu |
| :--- | :--- | :--- |
| **1. Lokal Canlı NDR + SOAR + Honeypot** | `workers/run_all.py` + `dashboard/soc_api.py` (`:8765`) | Canlı ağ arayüzünü (`en0` / `lo0`) Zeek + Redis Streams üzerinden dinleme, Canary Honeypot ile iç ağ/tarama yakalama, yerel **Ollama** (`qwen35-uncensored:latest`) doğrulaması, SOAR HITL/Rollback ve MCP istemci entegrasyonu. |
| **2. Düşük Maliyetli Bulut PCAP Web Demo** | `app/main.py` (`:8000`) + `Dockerfile` | Azure Container Apps (Consumption, `minReplicas: 0`, `maxReplicas: 1`, `1 vCPU / 2 GiB RAM`) üzerinde aylık ~0–1 USD hedefiyle `.pcap`/`.pcapng` yükleme, statik hazır demo önbelleği (`demo_cache/`), Cloudflare Turnstile, IP/global hız sınırlama ve butonla tetiklenen (**on-demand**) mini bulut LLM analizi. |

---

## Mimari ve Tespit Katmanları

```text
[Canlı Mod: Zeek conn/http/dns/ssl/ssh/smb/kerberos/rdp + Canary Honeypot]
  └─> Redis Streams (core/event_bus.py + core/redis_correlator.py)
        ├─> workers/conn_ml_worker.py      (XGBoost Zeek Flow v2)
        ├─> workers/http_payload_worker.py (TF-IDF + LinearSVC Web Payload v2)
        ├─> workers/dns_worker.py          (DGA / DNS Tunneling / Fast-Flux / Amp v2)
        ├─> workers/ssl_worker.py          (TLS/JA3/JA4/Self-Signed/SNI v2)
        ├─> workers/protocol_worker.py     (SSH / SMB / Kerberos / RDP / ARP)
        └─> workers/llm_validator_worker.py (Ollama / OpenAI-uyumlu Validator + Prompt-Injection Guard)
              ├─> core/network_mitre.py & core/mitre_runner.py (Network-Observable ATT&CK)
              ├─> core/action_agent.py + core/soar_policy.py   (Tier-0/1/2 HITL + Rollback)
              ├─> core/soar_rules.py                           (Suricata / Sigma / ModSecurity WAF)
              ├─> dashboard/soc_api.py & dashboard.html        (Canlı SOC Paneli + SSE)
              └─> mcp_server/soc_mcp.py                        (JSON-RPC 2.0 stdio MCP Server)
```

### Model Performans Özeti (Doğrulanmış Değerlendirme Sonuçları)

Ağırlıklar Git reposunda tutulmaz (`.gitignore` içinde `*.joblib`); `services/fetch_hf_models.py` sabitlenmiş commit SHA üzerinden (`khoraiss/mitre-mapper-models`) indirir ve her dosyanın **SHA256** özetini doğrular.

| Model Dosyası | Görev / Katman | Doğruluk / Metrik | Not |
| :--- | :--- | :--- | :--- |
| `xgb_zeek_v2.joblib` | Zeek `conn.log` akış sınıflandırma (L3/L4) | **%99.45** accuracy | Gerçek `en0` benign trafiği ile yeniden eğitildi (**%1.55** lokal benign FPR) |
| `ssl_zeek_detector_v2.joblib` | TLS/SSL anomali (`ssl.log`, JA3/SNI/sertifika) | **%99.33** accuracy | Gerçek `en0` TLS oturumlarında **%0.22** lokal benign FPR (1/456) |
| `dns_zeek_detector_v2.joblib` | DGA Botnet & DNS Tunneling/Exfiltration | **%99.67** accuracy | Tranco Top 1M + CIC-Bell-DNS-EXF2021 + DGA veri setleri |
| `http_zeek_tfidf_v2.joblib` | L7 HTTP payload (SQLi, XSS, Path Traversal, RCE, XXE, SSRF, JNDI) | **%97.97** accuracy | CSIC 2010 + OWASP CRS + ek L7 sınıfları |
| `xgb_nfv2_model.joblib` | PCAP / NetFlow v2 çok sınıflı akış sınıflandırma | **%94.22** accuracy | PCAP Web Demo (`services/pcap_analyzer.py`) ana akış modeli |

---

## Otonom SOAR Ajanı & MCP Sunucusu (`mcp_server/soc_mcp.py`)

`core/action_agent.py` yalnızca körlemesine IP engelleyen bir betik değildir; her aksiyonu deterministik **3 katmanlı Blast-Radius PolicyEngine (`core/soar_policy.py`)** üzerinden geçirir:

* **Tier 0 (Salt Okunur Zenginleştirme — Otomatik):** `core/soar_enrichment.py` (çevrimdışı Tor/tarayıcı listeleri, bilinen CDN/bulut altyapı ipuçları, geçmiş alarm korelasyonu, güvenli `lsof` kontrolü) ve `core/soar_rules.py` (hex-escape korumalı **Suricata `.rules`**, **Sigma YAML**, **ModSecurity WAF** ve `pfctl`/`nftables` önizlemesi).
* **Tier 1 (Geri Alınabilir Sınırlı Müdahale — Politika Onaylı Otomatik):** Harici saldırgan IP'lerde yüksek güvenli doğrulama sonrası geçici `rate_limit_source`, `add_waf_rule`, `create_incident_case` veya `block_ip` (her aksiyon `alerts/actions_ledger.json` kayıt defterine yazılır ve tek tıkla geri alınabilir).
* **Tier 2 (Yüksek Etki / HITL Zorunlu):** `isolate_endpoint`, yerel/RFC1918/özel IP hedefleri veya `core/prompt_safety.py` tarafından **prompt injection** tespit edilen tüm olaylar otomatik yürütülmez; `pending_approval` kuyruğuna düşer ve analist onayına (`approve` / `reject`) kilitlenir.

### Zero-Dependency JSON-RPC 2.0 `stdio` MCP Sunucusu

`mcp_server/soc_mcp.py`, harici bağımlılık gerektirmeden standart MCP (`2024-11-05`) protokolü üzerinden **8 araç** ve **2 kaynak** (`soc://alerts/recent`, `soc://actions/pending`) sunar:

| MCP Aracı | Seviye | Açıklama |
| :--- | :--- | :--- |
| `list_recent_alerts` | Tier 0 | Son SOC alarmlarını karar, etiket, IP ve MITRE özetiyle listeler |
| `inspect_alert` | Tier 0 | Tekil alarmın kanıtlarını ve Tier-0 Threat Intel zenginleştirmesini döndürür |
| `lookup_ip_intel` | Tier 0 | Bir IP için Tor/tarayıcı/CDN sınıflandırması ve tehdit istihbaratı sorgular |
| `generate_detection_rules` | Tier 0 | Alarm için deterministik Suricata, Sigma YAML, ModSecurity WAF ve firewall kural paketi üretir |
| `propose_containment_action` | Tier 1/2 | PolicyEngine değerlendirmesinden geçirerek aksiyon yürütür veya HITL kuyruğuna ekler |
| `list_soar_actions` | Tier 0 | Onay bekleyen, yürütülen, reddedilen ve geri alınan SOAR aksiyonlarını listeler |
| `review_pending_action` | Tier 2 | Bekleyen HITL aksiyonunu (`approve` / `reject`) analist notuyla sonuçlandırır |
| `rollback_action` | Rollback | Daha önce yürütülmüş bir SOAR aksiyonunu güvenli şekilde geri alır |

#### Claude Desktop / Cursor / MCP İstemcisi Yapılandırması

```json
{
  "mcpServers": {
    "mitre-mapper-soc": {
      "command": "/ABSOLUTE/PATH/TO/mitre_mapper/.venv/bin/python3",
      "args": ["-m", "mcp_server.soc_mcp"],
      "cwd": "/ABSOLUTE/PATH/TO/mitre_mapper"
    }
  }
}
```

---

## Kurulum ve Hızlı Başlangıç

### 1. Ortamı Hazırlayın ve Modelleri İndirin (SHA256 Doğrulamalı)

```bash
git clone https://github.com/egemenkhorais/mitre_mapper.git
cd mitre_mapper
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Hugging Face Model Hub'dan tüm doğrulanmış .joblib ağırlıklarını indir
python3 -m services.fetch_hf_models --all
```

### 2. Mod A — Lokal Canlı NDR + SOAR + Dashboard (`:8765`)

Ön koşullar: `zeek`, `redis` (`brew install zeek redis`) ve yerel doğrulama için `ollama`.

```bash
brew services start redis
ollama pull qwen35-uncensored:latest
sudo .venv/bin/python3 -m workers.run_all --interface en0 lo0
```

* Canlı SOC Paneli otomatik açılır: `http://127.0.0.1:8765/`
* Uçtan uca saldırı simülasyonu (HTTP/DNS/Port Scan/Exfil):
  ```bash
  .venv/bin/python3 scripts/attack_test.py
  ```

### 3. Mod B — PCAP Web Demo Sunucusu (`:8000`) & Docker Testi

Lokal FastAPI PCAP demo sunucusu (`tshark` kurulu olmalıdır):

```bash
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Üretim konteynerini Azure Container Apps kaynak sınırlarıyla (`2 GiB RAM / 1 vCPU`) yerelde test etme:

```bash
docker build -t mitre-mapper:test .
docker run --rm -p 8000:8000 --memory="2g" --cpus="1.0" --env-file .env mitre-mapper:test
curl -fsS http://127.0.0.1:8000/healthz
```

### 4. Azure Container Apps Dağıtımı (Scale-to-Zero, ~0–1 USD/ay)

* GitHub Actions iş akışı [`.github/workflows/deploy-azure.yml`](.github/workflows/deploy-azure.yml) üzerinden testleri çalıştırır, Hugging Face'ten SHA256 doğrulamalı modelleri imaja gömerek `ghcr.io` üzerine derler ve `AZURE_DEPLOY_ENABLED=true` tanımlıysa Azure Container Apps revizyonunu günceller.
* Tek seferlik kurulum komutları ve güvenlik kontrol listesi için: [`docs/azure-setup-commands.md`](docs/azure-setup-commands.md)

### 5. Test Paketi

```bash
.venv/bin/python3 -m pytest tests -q
```

---

## Proje Dizin Yapısı

* **`app/`** — PCAP Web Demo FastAPI uygulaması (`main.py`, `schemas.py`)
* **`services/`** — `pcap_analyzer.py`, `security_guards.py` (magic-byte, 20 MB stream limiti, IP/global rate limit, Turnstile), `llm_client.py` (Ollama + Azure OpenAI uyumlu), `fetch_hf_models.py`
* **`workers/`** — Zeek canlı yakalama ve Redis Streams worker filosu (`run_all.py`, `zeek_shipper.py`, `conn_ml_worker.py`, `http_payload_worker.py`, `dns_worker.py`, `ssl_worker.py`, `protocol_worker.py`, `honeypot_worker.py`, `llm_validator_worker.py`, `opensearch_sink.py`)
* **`core/`** — Davranışsal korelasyon (`redis_correlator.py`), LLM Threat Validator (`threat_validator.py`), Prompt Injection koruması (`prompt_safety.py`), Network-Observable MITRE (`network_mitre.py`, `mitre_runner.py`), Otonom SOAR (`action_agent.py`, `soar_policy.py`, `soar_enrichment.py`, `soar_rules.py`)
* **`mcp_server/`** — JSON-RPC 2.0 stdio MCP sunucusu (`soc_mcp.py`)
* **`dashboard/`** — Canlı SOC API (`soc_api.py`, `soc_store.py`), SOC Paneli (`dashboard.html`) ve PCAP Web Demo arayüzü (`pcap_demo.html`)
* **`demo_cache/`** — Sıfır CPU / sıfır LLM token harcayan hazır saldırı senaryosu JSON çıktıları
* **`docs/`** — Azure Container Apps kurulum referansı (`azure-setup-commands.md`)
* **`tests/`** — Güvenlik, tespit kalitesi, SOAR/MCP, honeypot ve PCAP prod regresyon testleri

---

## Geliştirici

**Egemen Koray Keleş**
* GitHub: [@egemenkhorais](https://github.com/egemenkhorais)
* Hugging Face: [khoraiss](https://huggingface.co/khoraiss)
* LinkedIn: [Egemen Koray Keleş](https://www.linkedin.com/in/egemenkeles05)

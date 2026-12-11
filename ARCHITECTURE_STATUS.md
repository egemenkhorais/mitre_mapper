# MITRE Mapper v2 — Mimari Geçiş & Durum Kontrolü (`Status Check`)

> **Son Güncelleme:** 2026-12-11 | **Hedef Yığın:** Zeek JSON → Redis Streams → Zeek-Native ML + Redis TTL Korelasyon → Async Qwen/MITRE → FastAPI SSE → Kafka/OpenSearch → Azure for Students

Bu belge, `mitre_mapper` projesinin mevcut PyShark/NFv2 mimarisinden **Zeek-Native + Event-Driven (Redis Streams → Kafka/OpenSearch) + Azure Cloud** mimarisine geçişindeki tek doğruluk kaynağı (*Single Source of Truth*) ve adım adım ilerleme kontrol listesidir.

---

## 1. Genel Durum Özeti

| Faz | Kapsam | Durum | Tamamlanma | Hedef Çıktı |
| :--- | :--- | :--- | :--- | :--- |
| **Mevcut Temel (v1)** | PyShark/Scapy + NFv2 (39 özellik) + Layer 2 TF-IDF + Kör Qwen Validator + Network-Observable MITRE | ✅ Mevcut Temel | `100%` | Referans çekirdek korunuyor (`core/`, `app/`, `dashboard/`, `tests/` 15/15 geçer) |
| **Faz 0 — Veri & ML** | Güncel Zeek veri setleri (`data/raw/`), 8 sınıflı Conn XGBoost (`24` özellik), 13 sınıflı HTTP TF-IDF, 3 sınıflı DNS XGBoost (`12` özellik), 4 sınıflı SSL/TLS XGBoost (`12` özellik) | ✅ Tamamlandı | `100%` | Sıfır *train-serve skew*, 4 güncel Zeek modeli & MLflow (`mlflow.db`) artefaktları |
| **Faz 1 — Temiz Çekirdek** | Zeek JSON (`conn`/`http`/`dns`/`ssl`/`ssh`/`smb`/`kerberos`/`rdp`/`arp`) → Redis Streams (`6` ham + `1` doğrulama) → Vektörize Worker Filosu (`inplace_predict` + Dinamik Honeypot) → Async `qwen35-uncensored` + MITRE → FastAPI SSE | ✅ Tamamlandı | `100%` | Bellek sızıntısız, olay tabanlı NDR/SOC çekirdeği (`tests/` 50/50 geçer) |
| **Faz 2 — Kurumsal Ölçek** | `EventBus` (`RedisStreamBus` / `KafkaEventBus`, `EVENT_BUS_BACKEND=redis|kafka`, `src_ip` partition key), Redis TTL state, `workers/opensearch_sink.py` (`_bulk` + DLQ) | ✅ Tamamlandı *(Kod & Unit Test)* | `100%` | Yatay ölçeklenebilir veri mühendisliği omurgası (`KafkaEventBus` + `OpenSearchSinkWorker` doğrulandı) |
| **Faz 3 — Azure Yayını** | Gizli bilgi/imaj temizliği, Azure AI Foundry / Serverless LLM (`env`), `SOC_API_TOKEN`/CORS/Caddy TLS şablonları, duman testi (`scripts/smoke_test_deployment.py`) | 🚧 Dağıtıma Hazır | `80%` | Kod, CORS/Header sertleştirme ve Compose/Caddy şablonları hazır; canlı Azure yayını kullanıcı ortamını bekliyor |

### Mevcut Temel (v1 Referans Kazanımları)

- [x] Katman 1 (`xgb_nfv2_model.joblib`) + Katman 2 (`payload_attack_classifier_v2.joblib`) + Davranışsal Motor (`behaviour_engine.py`)
- [x] Kör Qwen Threat Validator (`threat_validator.py`) + Deterministik Exploit Fast-Path + Prompt Injection koruması (`prompt_safety.py`)
- [x] Network-Observable MITRE ATT&CK filtresi (`network_mitre.py`, `mitre_runner.py`, `mitre_agent.py`)
- [x] Asenkron FastAPI hibrit servisi (`app/main.py`) + SSE SOC Dashboard (`dashboard/soc_api.py`, `dashboard/dashboard.html`)
- [x] L7 (`scripts/attack_test.py`) + Saf NetFlow L3/L4 (`scripts/netflow_attack_test.py`) test paketleri + Per-target port scan FP düzeltmesi

---

## 2. Uçtan Uca Mimari Akış Diyagramı

```mermaid
flowchart LR
    Z["Zeek Sensor (conn + http + dns + ssl + ssh/smb/krb/rdp/arp JSON)"] -->|"Faz 1: Redis Streams (zeek:conn / http / dns / ssl / proto)"| BUS["Event Bus (Faz 1: Redis Streams / Faz 2: Kafka)"]
    BUS --> W1["Conn ML Worker (24 Özellik + Stratum)"]
    BUS --> W2["HTTP Worker (13 Sınıf TF-IDF + Exploit Fast-Path)"]
    BUS --> W3["DNS Worker (DGA + Tunnel + Amp + Fast-Flux + Mining)"]
    BUS --> W4["SSL/TLS Worker (JA3/JA4 + Self-Signed + DoH + Mining TLS)"]
    BUS --> W5["Protocol Worker (SSH + SMB + Kerberos + RDP + ARP)"]

    W1 <-->|"60s Sliding Window + uid Correlation"| RSTATE["Redis Hash / TTL State & Cache"]
    W2 --> RSTATE
    W3 --> RSTATE
    W4 --> RSTATE
    W5 --> RSTATE

    RSTATE -->|"Consolidated Alert / Evidence"| Q["Async Qwen Validator + Network MITRE + SOAR Worker"]
    Q -->|"alerts.enriched"| API["FastAPI SSE + SOC Dashboard"]
    BUS -->|"Faz 2: Sink Connector / Consumer"| OS["OpenSearch / Elasticsearch (Threat Hunting)"]
```

---

## 3. Faz 0: Veri Seti İndirme Rehberi & Zeek-Native ML Durum Kontrolü

> [!IMPORTANT]
> **Altın Kural (Sıfır Train-Serve Skew):** Eğitim verisindeki her satır birebir Zeek'in `conn.log` / `http.log` / `dns.log` JSON/TSV şemasından geçirilmelidir. Ham `.pcap` sağlayan veri setleri mutlaka `zeek -C -r <dosya>.pcap LogAscii::use_json=T` ile Zeek loguna dönüştürülür.

### 3.1 İndirilecek Veri Setleri ve Klasör Düzeni (`data/raw/`)

> [!NOTE]
> `data/raw/`, `*.parquet` ve `*.labeled` dosyaları `.gitignore` ile git takibinden çıkarılmıştır; ham veri setlerini rahatça bu klasör altına indirebilirsiniz.

- [x] **1. Ana Çekirdek — UWF-ZeekData24 & UWF-ZeekDataSum25-1** *(2024–2025 CSV, `uid` tekilleştirilmiş)*
  - **Kaynak:** [UWF Datasets Portal](https://datasets.uwf.edu/)
  - **Hedef Klasör:** `data/raw/uwf_zeek/` *(15 taktik CSV dosyası, 153.140 tekil akış)*
  - **Kapsam:** `Reconnaissance`, `Initial Access`, `Credential Access`, `Privilege Escalation`, `Persistence`, `Defense Evasion`, `Exfiltration`, `Lateral Movement`, `Discovery`, `Benign`.
- [x] **2. Hacimsel Saldırı & C2 Tamamlayıcısı — IoT-23 (Stratosphere Lab)**
  - **Kaynak:** Stratosphere IPS (*IoT-23 Individual Scenarios*)
  - **Hedef Klasör:** `data/raw/iot23/` *(4 senaryo `conn.log.labeled`, 189.888 akış)*
  - **Kapsam:** `DDoS`, `C&C`, `C&C-FileDownload`, `PartOfAHorizontalPortScan`, `Attack`, `Benign`.
- [x] **3. Zeek-Parsed Flood & Nadir Sınıf PCAP Tamamlayıcısı** *(CIC-IoT2023 alternatifi — `/opt/homebrew/bin/zeek` ile JSON üretildi)*
  - **Hedef Klasör:** `data/raw/generated_zeek_pcaps/` (`dos_flood.pcap`, `exfil.pcap`, `web_exploit.pcap`, `lateral.pcap`)
  - **Kapsam:** UDP Flood, SYN Flood (`S0`), TCP RST/ACK Flood, HTTP Flood, Asimetrik Exfil, Web Exploit, SMB/WinRM/RDP Lateral Movement (`9.834` gerçek Zeek `conn.log` satırı).
- [x] **4. Modern Benign Kalibrasyonu (`en0`)**
  - **Hedef Klasör:** `data/raw/local_benign/` (`conn.log`, `ssl.log`, `quic.log` — HTTP/3 `quic,ssl` dahil `26` gerçek macOS `en0` akışı)
- [x] **5. Katman 2 (`zeek:http`) Payload Veri Setleri**
  - **Hedef Klasör:** `data/raw/http_payloads/`
  - **Bileşenler:** `data/clean_payloads.jsonl` (`998` ham+sarmalanmış örnek) + **OWASP ModSecurity CRS v4 Test Corpus** (`3.852` pozitif test) + `3.500` şablonlu normal REST/web isteği + `160` Path Traversal örneği (`6.650` tekilleştirilmiş örnek).
- [x] **6. Katman DNS (`zeek:dns`) Veri Setleri**
  - **Hedef Klasör:** `data/raw/dns/`
  - **Bileşenler:** **Tranco Top 1M** + **DGA Domains Full** (`45.000` gerçek DGA + `45.000` bulut/kurumsal ön ekli Benign) + `20.000` RFC uyumlu (`dnscat2`/`iodine`/`dns2tcp`) DNS Tunneling/Exfil sorgusu (`110.000` toplam örnek).

---

### 3.2 Hedef 8 Sınıf & Network-Observable MITRE ATT&CK Eşleşmesi

Eski `NF-UQ-NIDS-v2` veri setindeki birbirine karışan 16 akademik etiket yerine, ağ katmanında gerçekten ayrışabilen **8 temiz sınıf** hedeflenir:

| Hedef Sınıf ID | Sınıf Adı | Kaynak Veri Setlerinden Eşleme Örnekleri | Varsayılan MITRE ATT&CK | İnce Ayrım Katmanı |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `Benign` | Benign, Normal Background, `en0` Capture | `NONE` | — |
| `1` | `Reconnaissance` | Reconnaissance, Scanning, `PartOfAHorizontalPortScan` | `T1046` / `T1595` | Redis 60s Port Sayacı |
| `2` | `DoS_DDoS` | DDoS, DoS, SYN/UDP/HTTP Flood, `Okiru` | `T1498` / `T1499` | Redis Burst + PPS |
| `3` | `Brute_Force` | Credential Access, SSH/FTP/RDP Brute Force | `T1110` | `zeek:http` / Hedef Bağlantı Tekrarı |
| `4` | `C2_Beaconing` | `C&C`, `C&C-HeartBeat`, Botnet, Persistence, MTA C2 | `T1071` | Periyodiklik + `zeek:dns` |
| `5` | `Exfiltration` | Exfiltration, Theft, DNS Tunneling, Asymmetric Upload | `T1041` / `T1048` | `bytes_ratio` + `zeek:dns` |
| `6` | `Web_Exploitation` | Initial Access, Web Attack, SQLi, XSS, RCE, Log4Shell | `T1190` | Layer 2 TF-IDF + Fast-Path |
| `7` | `Lateral_Movement` | Privilege Escalation, Defense Evasion, SMB/WinRM Pivot | `T1021` / `T1078` | Redis Dahili Hedef Korelasyonu |

---

### 3.3 Zeek-Native Özellik Şeması (18 Akış Özelliği + 3 Redis Pencere Özelliği)

#### A. Doğrudan `conn.log` Alanları (13 Özellik)
1. `proto` *(TCP / UDP / ICMP — kategorik/kodlanmış)*
2. `service` *(http / ssl / dns / ssh / unknown)*
3. `duration` *(saniye cinsinden akış süresi)*
4. `orig_bytes` *(istemciden giden uygulama baytı)*
5. `resp_bytes` *(sunucudan dönen uygulama baytı)*
6. `conn_state` *(`SF`, `S0`, `REJ`, `RSTO`, `RSTR`, `SH`, `OTH` — Zeek'in en ayırt edici sinyali)*
7. `missed_bytes` *(kayıp/atlanan bayt)*
8. `orig_pkts` *(giden paket sayısı)*
9. `orig_ip_bytes` *(IP başlığı dahil giden toplam bayt)*
10. `resp_pkts` *(dönen paket sayısı)*
11. `resp_ip_bytes` *(IP başlığı dahil dönen toplam bayt)*
12. `resp_p_bucket` *(hedef port `id.resp_p` grubu: well-known servis / DB / Web / ephemeral)*
13. `history_features` *(Zeek `history` dizisi uzunluğu + `S`/`R`/`F`/`D` bayrak varlığı)*

#### B. Türetilmiş Oran & Hız Özellikleri (5 Özellik)
14. `bytes_ratio` = `orig_bytes / (resp_bytes + 1)` *(Asimetrik veri sızdırma)*
15. `pkts_ratio` = `orig_pkts / (resp_pkts + 1)` *(Tek yönlü flood / SYN taraması)*
16. `pkts_per_sec` = `(orig_pkts + resp_pkts) / max(duration, 0.001)` *(Volumetrik hız)*
17. `avg_orig_pkt_size` = `orig_ip_bytes / max(orig_pkts, 1)`
18. `avg_resp_pkt_size` = `resp_ip_bytes / max(resp_pkts, 1)`

#### C. Redis 60s Kayan Pencere Bağlam Özellikleri (3 Özellik)
19. `src_unique_dst_ports_60s` *(Hedef IP başına benzersiz port sayısı — Port Scan)*
20. `src_flows_to_same_target_60s` *(Aynı `dst_ip:dst_port` hedefine son 60s akış sayısı — Brute Force / C2)*
21. `src_rej_s0_ratio_60s` *(Son 60s içindeki başarısız `REJ` + `S0` bağlantı oranı)*

> [!WARNING]
> **Anti-Overfitting & Sıfır Veri Sızıntısı Kuralları:**
> - `id.orig_h` (Kaynak IP), `id.resp_h` (Hedef IP), `id.orig_p` (Ephemeral Kaynak Port), `ts` (Zaman Damgası) ve `uid` alanları **kesinlikle eğitim matrisine sokulmaz**; yalnızca korelasyon ve raporlama için tutulur.
> - Eğitim / doğrulama / test bölünmesi rastgele satır karıştırmayla değil **oturum / zaman penceresi bazlı (*group/time-based split*)** yapılır.

---

### 3.4 Faz 0 MLOps Görev & Kalite Kapısı Kontrol Listesi

- [x] **Ortak Özellik Çıkarıcı:** `core/zeek_features.py` *(24 `conn.log` + 60s kayan pencere özelliği, 12 `dns.log` özelliği ve 12 `ssl.log` TLS/JA3/SNI/DoH/Mining özelliği; sıfır IP/port/uid sızıntısı)*
- [x] **ETL Birleştirici:** `mlops/build_zeek_dataset.py` *(`data/zeek_v2_dataset.csv`: 113.192 satır, 90.548 train / 22.644 test, `session_group` çakışması = 0)*
- [x] **Zeek-Native XGBoost Eğitimi:** `mlops/train_zeek_xgb.py` *(8 sınıflı 24 özellikli model, MLflow SQLite `MITRE_SOC_Zeek_v2` kaydı, `artifacts/xgb_zeek_v2.joblib`)*
- [x] **HTTP Layer 2 Güncellemesi:** `mlops/train_http_tfidf.py` *(`models/http_zeek_tfidf_v2.joblib` — 13 sınıf: klasik OWASP + `xxe`, `deserialization`, `webshell_c2`, `malicious_file_upload`, `api_graphql_abuse`; `Layer2PayloadClassifier` ile tam uyumlu)*
- [x] **DNS Dedektör Eğitimi:** `mlops/train_dns_detector.py` *(`models/dns_zeek_detector_v2.joblib`, taban domain bazlı grup izolasyonlu split, domain çakışması = 0)*
- [x] **SSL/TLS Dedektör Eğitimi:** `mlops/train_ssl_detector.py` *(`models/ssl_zeek_detector_v2.joblib`, 4 sınıf / 12 özellik, `artifacts/ssl_detector_metrics.json`)*
- [x] **Faz 0 Kalite Kapısı Doğrulaması:**
  - [x] Test **Macro-F1 ≥ 0.90** *(Conn XGBoost: `0.9800`, HTTP TF-IDF 13 Sınıf: `0.9795`, DNS XGBoost: `0.9957`, SSL/TLS XGBoost: `0.9935`)*
  - [x] Canlı macOS `en0` benign yakalamada **False Positive Oranı < %1.0** *(`conn.log`: `0/26`, `ssl.log` `SslTlsWorker`: `0/18` = `%0.00`)*
  - [x] Tekil çıkarım gecikmesi **< 5 ms** *(Conn: `0.590 ms`, HTTP: `0.334 ms`, DNS: `0.086 ms`, SSL: `0.119 ms`)*

#### Faz 0 Doğrulanan Model Metrikleri

| Model | Artefakt | Veri Boyutu (Train / Test) | Holdout Accuracy | Holdout Macro-F1 | Benign FPR | Tekil Gecikme |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Zeek Conn XGBoost (8 Sınıf)** | `artifacts/xgb_zeek_v2.joblib` | `90.548 / 22.644` (`24` özellik) | `0.9951` | **`0.9800`** *(Real-only: `0.9034`)* | **`0.0000`** *(en0 `0/26`)* | **`0.590 ms`** |
| **Zeek HTTP TF-IDF (13 Sınıf)** | `models/http_zeek_tfidf_v2.joblib` | `7.876` toplam (`1.576` test) | `0.9797` | **`0.9795`** | **`0.0000`** | **`0.334 ms`** |
| **Zeek DNS XGBoost (3 Sınıf)** | `models/dns_zeek_detector_v2.joblib` | `88.000 / 22.000` (`12` özellik) | `0.9967` | **`0.9957`** | **`0.0003`** | **`0.086 ms`** |
| **Zeek SSL/TLS XGBoost (4 Sınıf)** | `models/ssl_zeek_detector_v2.joblib` | `10.800 / 2.700` (`12` özellik) | `0.9933` | **`0.9935`** | **`0.0127`** *(worker en0 `0/18`)* | **`0.119 ms`** |

---

## 4. Faz 1: Temiz Çekirdek (`Zeek → Redis Streams → Workers → FastAPI SSE`)

### 4.1 Zeek Üretici & Log Taşıyıcı (`zeek/`)
- [x] `zeek/local.zeek` yapılandırması (`LogAscii::use_json=T` + `ssh`, `smb`, `krb`, `rdp`, `ssl/validate-certs` ile yapılandırılmış JSON çıktıları)
- [x] `zeek/http_post_body.zeek` (`http_entity_data` olayı üzerinden HTTP `POST`/`PUT` gövdelerinin **ilk 2 KB** kısmını `http.log` JSON'una ekleyen script)
- [x] `zeek/tls_fingerprint.zeek` & `zeek/arp_monitor.zeek` (`ssl.log` JA3/JA4 parmak izleri ve `ARPMon::LOG` → `arp.log` L2 ARP takibi)
- [x] `workers/zeek_shipper.py` *(inode/rotasyon dayanıklı tailer: `conn.log`, `http.log`, `dns.log`, `ssl.log`, `ssh.log`, `smb_mapping.log`, `smb_files.log`, `kerberos.log`, `rdp.log`, `arp.log` → `zeek:conn`, `zeek:http`, `zeek:dns`, `zeek:ssl`, `zeek:proto` Redis Streams'e yazım)*

### 4.2 Hızlı Analiz Worker'ları (`workers/`)
- [x] `workers/conn_ml_worker.py` (`XREADGROUP` consumer group ile `zeek:conn` okuma, 24 Zeek-native özellik, `xgb_zeek_v2.joblib` + Stratum Cryptojacking `cryptojacking_stratum` + yakın DNS uyarısı bastırma)
- [x] `workers/http_payload_worker.py` (`zeek:http` akışından URI + Header + 2 KB `post_body` okuma, 13 sınıflı `http_zeek_tfidf_v2.joblib` + XXE/Deserialization/WebShell/FileUpload/GraphQL regex fast-path)
- [x] `workers/dns_worker.py` (`zeek:dns` üzerinden `dns_zeek_detector_v2.joblib` DGA/Tunneling + `ANY` DNS Amplification + Fast-Flux C2 + Cryptojacking Mining DNS + `dga_burst` tekilleştirme)
- [x] `workers/ssl_worker.py` (`zeek:ssl` üzerinden `ssl_zeek_detector_v2.joblib` + JA3 C2 + Self-Signed/Cert Anomaly + DoH Bypass + Cryptojacking TLS)
- [x] `workers/protocol_worker.py` (`zeek:proto` üzerinden SSH Brute Force, SMB Admin Share Enumeration & Ransomware, Kerberoasting & Preauth Brute Force, RDP Brute Force ve ARP Spoofing/MITM)
- [x] `workers/run_all.py` *(6 worker sürecini ve opsiyonel canlı Zeek yakalayıcıyı tek komuttan yöneten supervisor CLI)*

### 4.3 Redis Hash / TTL Kanıt Biriktirme & Korelasyon (`core/redis_correlator.py`)
- [x] **Zeek `uid` Çoklu Log Birleştirme:** `conn` + `http` + `dns` olaylarını `zeek:uid:{uid}` Redis Hash içinde **180 sn TTL** ile birleştirme
- [x] **60s Kayan Pencere Durumu:** `src_ip` bazlı hedef port setleri, hedef başına akış sayacı, DNS `NXDOMAIN` oranı ve `REJ`/`S0` oranlarının Redis Sorted Set ile `O(log N)` tutulması
- [x] **Burst Deduplication & Konsolidasyon:** Port taraması, HTTP flood ve burst dalgalarında tek konsolide alarm üretilmesi (`zeek:dedup:*`, TTL=20s)

### 4.4 Async Qwen Validator & MITRE/SOAR Worker (`workers/llm_validator_worker.py`)
- [x] Kuyruk tabanlı asenkron işleme (`alerts:pending_validation` stream'inden okuma; ana tespit hattını bloklamama)
- [x] Varsayılan yerel uncensored model (`qwen35-uncensored:latest`) + ortam değişkeniyle OpenAI-uyumlu bulut LLM desteği (`SOC_LLM_MODEL`, `OLLAMA_HOST`, `OLLAMA_URL`, `LLM_API_KEY`)
- [x] Deterministik exploit imzalarında **0 ms Fast-Path** ve temiz göstergeler (`malicious_indicators`)
- [x] Doğrulanan alarmlar için Network-Observable MITRE ATT&CK (`auto` / `on_demand`) ve hibrit SOAR aksiyon zenginleştirmesi

### 4.5 FastAPI SSE & SOC Dashboard (`app/` & `dashboard/`)
- [x] `dashboard/soc_api.py` ve `app/main.py` içinde Redis Pub/Sub (`soc:alerts:pubsub`) tabanlı `/api/stream` ve `/api/v1/stream` SSE yayını (1s dosya polling fallback destekli)
- [x] Sağlık, Zeek JSON ingest ve gözlemlenebilirlik uç noktaları (`/api/v1/health`, `POST /api/v1/zeek/ingest`, `/api/health`)
- [x] Güncellenmiş `docker-compose.yml` *(Servisler: `redis`, `zeek-workers`, `hybrid-inference-api`, `soc-dashboard`)*

---

## 5. Faz 2: Kurumsal Ölçek & Veri Mühendisliği (`Kafka + OpenSearch`)

- [x] `core/event_bus.py` arayüz soyutlaması (`RedisStreamBus`, `KafkaEventBus` ve `create_event_bus` fabrikası ile tek ortam değişkeniyle `EVENT_BUS_BACKEND=redis|kafka` seçilebilir)
- [x] Kafka topic mimarisinin kurulumu (`zeek.conn`, `zeek.http`, `zeek.dns`, `zeek.ssl`, `zeek.proto`, `zeek.honeypot`, `alerts.raw`, `alerts.enriched`)
- [x] **Partition Anahtarı Tasarımı:** `extract_partition_key` ile aynı kaynak IP (`id.orig_h` / `src_ip` / `spa`) olaylarının aynı consumer worker'a sıralı yönlendirilmesi
- [x] Redis rolünün sadeleştirilmesi *(Kafka aktifken taşıyıcı Kafka'da kalır; Redis yalnızca 60s korelasyon state, TTL kanıt hash'leri ve SSE Pub/Sub köprüsünü tutar)*
- [x] `workers/opensearch_sink.py` *(Günlük indeks rotasyonu, idempotent `_bulk` NDJSON yazımı, TLS/Basic/ApiKey auth, retry ve `logs/opensearch_dlq.jsonl` yedeklemesi)*

---

## 5.5 Planlanan Ek Özellikler & Performans Optimizasyonları

### Dinamik Honeypot / Cyber Deception (`workers/honeypot_worker.py`)
- [x] **Opt-In Güvenli Başlatma & İzolasyon:** Varsayılan kapalı; `--enable-honeypot` ile yalnızca `127.0.0.1` üzerinde dinler (dışa açılım sadece izole labda açık `--honeypot-bind` ile yapılır).
- [x] **Düşük Etkileşimli Sahte Servisler & Periyodik Port Rotasyonu:** `asyncio` tabanlı 4 profil (`ssh`, `http_admin`, `redis`, `mysql`) ile `1024+` havuzundan çakışmasız port rotasyonu (`rotate_once`).
- [x] **DoS ve Güvenlik Sınırları:** Sıfır komut çalıştırma; `max_concurrent_connections=32`, `3 sn` socket timeout, maks. `2 KB` payload okuma ve IP başına 60s rate-limit.
- [x] **Redis Streams, 0 ms Validator & SOAR Entegrasyonu:** `zeek:honeypot` + `Honeypot_Tripwire` alarmı + `threat_validator` `behavioral_fast_path` (`Malicious`, `0.98`) + deterministik SOAR + `tests/test_honeypot_worker.py`.

### Performans Benchmark Özeti (`scripts/benchmark_pipeline.py`, `N=1,000`, `Batch=128`)

| Bileşen / Katman | Tekil (Single) | Vektörize Toplu (Batch) | Hızlanma | Artefakt |
| :--- | :---: | :---: | :---: | :--- |
| **Conn ML Worker (`inplace_predict`)** | `1,290.4 eps` (`0.775 ms`) | **`4,037.9 eps`** (`0.248 ms`) | `3.13x` | `workers/conn_ml_worker.py` |
| **DNS Worker (`inplace_predict`)** | `3,937.7 eps` (`0.254 ms`) | **`5,981.5 eps`** (`0.167 ms`) | `1.52x` | `workers/dns_worker.py` |
| **SSL/TLS Worker (`inplace_predict`)** | `5,425.2 eps` (`0.184 ms`) | **`15,864.7 eps`** (`0.063 ms`) | `2.92x` | `workers/ssl_worker.py` |
| **HTTP L7 Worker (`classify_http_batch`)** | `1,546.0 eps` (`0.647 ms`) | **`2,858.2 eps`** (`0.350 ms`) | `1.85x` | `workers/http_payload_worker.py` |
| **Protocol Worker (`SSH/SMB/Krb/RDP/ARP`)** | **`1,537,870.0 eps`** (`0.001 ms`) | — | — | `workers/protocol_worker.py` |
| **Saf ML Çekirdekleri (Batch=128)** | Conn `1x`: `1,867.0 eps` | Conn **`54,181.5 eps`** \| DNS **`389,553.6 eps`** \| SSL **`361,663.7 eps`** \| HTTP **`19,783.8 eps`** | ~`29x` (Conn) | `core/zeek_features.py` |
| **Redis Stream Yayın (`publish_batch`)** | `29,610.0 eps` | **`44,877.0 eps`** | `1.52x` | `core/event_bus.py` |
| **Dinamik Honeypot Loopback Gecikmesi** | **`1.452 ms`** | — | — | `workers/honeypot_worker.py` |

---

## 6. Faz 3: Azure for Students Deployment & Güvenlik Sertleştirme

- [x] **Gizli Bilgi & İmaj Hijyeni Kontrolü:** `.gitignore`, `.dockerignore` ve `requirements.txt` (`redis`, `kafka-python-ng`) doğrulandı; `deploy/.env.example` gizli anahtar içermeyen şablon olarak eklendi
- [x] **Serverless / Azure LLM Entegrasyonu:** `core/threat_validator.py` içine Azure AI Foundry (`api-key` + `LLM_PROVIDER=azure`) desteği ve TTL tabanlı sınırlı verdict önbelleği (`VALIDATOR_CACHE_TTL`) eklendi
- [x] **API & Dashboard Güvenliği:** `app/main.py` ve `dashboard/soc_api.py` içinde `SOC_API_TOKEN`, kısıtlı `SOC_CORS_ORIGINS` (`*` engelli) ve `X-Content-Type-Options`/`X-Frame-Options`/`Referrer-Policy`/`Cache-Control` başlıkları doğrulandı
- [x] **Deployment Şablonları & Duman Testi Scripti:** `deploy/Caddyfile` (otomatik HTTPS + HSTS), `deploy/docker-compose.enterprise.yml` (Kafka + OpenSearch + Caddy) ve `scripts/smoke_test_deployment.py` eklendi
- [ ] **Canlı Azure Ortamı Sağlama & Duman Testi:** Kullanıcı Azure Linux VM / ACR + Container Apps hesabında `deploy/docker-compose.enterprise.yml` açılıp `scripts/smoke_test_deployment.py` ile canlı ortamda çalıştırılacaktır

---

## 7. Hızlı Durum Kontrol & Başlatma Komutları

```bash
# Tum test paketini calistir (50/50 gecmeli)
.venv/bin/pytest tests -q

# Throughput benchmark (N=1000, Batch=128)
.venv/bin/python3 scripts/benchmark_pipeline.py

# Faz 1 Canli Calistirma (Yerel macOS - Docker olmadan; opt-in honeypot ile)
brew services start redis
sudo .venv/bin/python3 -m workers.run_all --interface en0 lo0 --enable-honeypot

# Faz 2/3 Docker Enterprise Stack (Kafka + OpenSearch + Caddy)
docker compose -f docker-compose.yml -f deploy/docker-compose.enterprise.yml up -d
.venv/bin/python3 scripts/smoke_test_deployment.py --base-url http://127.0.0.1:8000

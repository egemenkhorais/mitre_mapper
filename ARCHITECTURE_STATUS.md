# MITRE Mapper v2 — Mimari Geçiş & Durum Kontrolü (`Status Check`)

> **Son Güncelleme:** 2026-12-11 | **Hedef Yığın:** Zeek JSON → Redis Streams → Zeek-Native ML + Redis TTL Korelasyon → Async Qwen/MITRE → FastAPI SSE → Kafka/OpenSearch → Azure for Students

Bu belge, `mitre_mapper` projesinin mevcut PyShark/NFv2 mimarisinden **Zeek-Native + Event-Driven (Redis Streams → Kafka/OpenSearch) + Azure Cloud** mimarisine geçişindeki tek doğruluk kaynağı (*Single Source of Truth*) ve adım adım ilerleme kontrol listesidir.

---

## 1. Genel Durum Özeti

| Faz | Kapsam | Durum | Tamamlanma | Hedef Çıktı |
| :--- | :--- | :--- | :--- | :--- |
| **Mevcut Temel (v1)** | PyShark/Scapy + NFv2 (39 özellik) + Layer 2 TF-IDF + Kör Qwen Validator + Network-Observable MITRE | ✅ Mevcut Temel | `100%` | Referans çekirdek korunuyor (`core/`, `app/`, `dashboard/`, `tests/` 15/15 geçer) |
| **Faz 0 — Veri & ML** | Güncel Zeek veri setleri (`data/raw/`), 8 sınıflı Conn XGBoost (`24` özellik), 13 sınıflı HTTP TF-IDF, 3 sınıflı DNS XGBoost (`12` özellik), 4 sınıflı SSL/TLS XGBoost (`12` özellik) | ✅ Tamamlandı | `100%` | Sıfır *train-serve skew*, 4 güncel Zeek modeli & MLflow (`mlflow.db`) artefaktları |
| **Faz 1 — Temiz Çekirdek** | Zeek JSON (`conn`/`http`/`dns`/`ssl`/`ssh`/`smb`/`kerberos`/`rdp`/`arp`) → Redis Streams (`5` ham + `1` doğrulama) → `6` Hızlı Worker → Redis TTL Korelasyon → Async `qwen35-uncensored` + MITRE → FastAPI SSE | ✅ Tamamlandı | `100%` | Bellek sızıntısız, olay tabanlı NDR/SOC çekirdeği (`tests/` 43/43 geçer) |
| **Faz 2 — Kurumsal Ölçek** | Taşıyıcı katmanda Kafka (`zeek.*`, `alerts.*`), Redis (yalnızca state/TTL/cache), uzun dönemli arama için OpenSearch/Elasticsearch | ⏳ Bekliyor | `0%` | Yatay ölçeklenebilir veri mühendisliği omurgası ve tarihsel *Threat Hunting* |
| **Faz 3 — Azure Yayını** | Gizli bilgi/imaj temizliği, Serverless LLM API (`env`), Token/HTTPS güvenliği, Azure for Students dağıtımı | ⏳ Bekliyor | `0%` | Canlı Azure ortamında güvenli SOC API + Dashboard + Duman Testi |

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

- [ ] `core/event_bus.py` arayüz soyutlaması (`RedisStreamBus` ve `KafkaEventBus` sınıflarının tek ortam değişkeniyle `EVENT_BUS_BACKEND=redis|kafka` seçilebilir hale getirilmesi)
- [ ] Kafka topic mimarisinin kurulumu (`zeek.conn`, `zeek.http`, `zeek.dns`, `alerts.raw`, `alerts.enriched`)
- [ ] **Partition Anahtarı Tasarımı:** Aynı kaynak IP'ye ait olayların aynı consumer worker'a sıralı gitmesi için Kafka partition key = `src_ip`
- [ ] Redis rolünün sadeleştirilmesi *(Yalnızca hızlı 60s korelasyon state, TTL kanıt hash'leri ve önbellek olarak kalması)*
- [ ] `workers/opensearch_sink.py` *(Zenginleştirilmiş alarmların ve özet logların OpenSearch/Elasticsearch'e indekslenmesi; uzun dönemli Threat Hunting ve kural arama)*

---

## 5.5 Planlanan Ek Özellikler (Backlog)

### Dinamik Honeypot / Cyber Deception (`workers/honeypot_worker.py`)
- [ ] **Opt-In Güvenli Başlatma & İzolasyon:** Varsayılan olarak kapalı olmalı; yalnızca `--enable-honeypot` bayrağıyla açılıp varsayılan `127.0.0.1` üzerinde dinlemeli (kurumsal/genel ağda yanlışlıkla açılmaması için LAN/dışa açılım sadece izole ev/lab ortamında açıkça `--honeypot-bind 0.0.0.0` verilerek aktif edilir).
- [ ] **Düşük Etkileşimli Sahte Servisler & Periyodik Port Rotasyonu:** Saf `asyncio` ile aynı anda `2–3` düşük etkileşimli sahte servis (sahte SSH, sahte HTTP `/admin`, sahte Redis/MySQL karşılama banner'ı) açıp `1024+` port havuzundan `15–30` dakikalık aralıklarla çakışmasız port rotasyonu yapması.
- [ ] **DoS ve Güvenlik Sınırları:** Sıfır komut çalıştırma; `max_concurrent_connections`, `3 sn` socket timeout, en fazla `2 KB` ilk payload okuma ve kaynak IP başına rate-limit zorunluluğu.
- [ ] **Redis Streams, 0 ms Validator & SOAR Entegrasyonu:** Sahte porta gelen bağlantı ve yakalanan ilk payload'ın `zeek:proto` veya `zeek:honeypot` stream'ine `honeypot_interaction` olayı olarak basılması; `threat_validator` 0 ms deterministik fast-path (`Malicious`), MITRE (`T1046` / `T1110` / `T1190` / `T1021`), SOAR aksiyonu ve Dashboard SSE akışıyla doğrulanıp unit testlerinin yazılması.

---

## 6. Faz 3: Azure for Students Deployment & Güvenlik Sertleştirme

- [ ] **Gizli Bilgi & İmaj Hijyeni Kontrolü:** `.gitignore`, `.dockerignore` doğrulaması, `requirements.txt` içerisine `redis` / `requests` / `kafka-python` eklenmesi, kod içinde sabit IP/URL kalmaması
- [ ] **Serverless LLM Entegrasyonu:** GPU maliyetinden kaçınmak için `qwen` çağrılarının `env` üzerinden **Azure AI Foundry / Groq / OpenRouter** API'sine yönlendirilmesi *(~0.8 sn yanıt, <1–2 USD/ay maliyet)*
- [ ] **API & Dashboard Güvenliği:** `SOC_API_TOKEN` kimlik doğrulaması, kısıtlı CORS politikası ve ters proxy üzerinden zorunlu HTTPS (TLS)
- [ ] **Azure Dağıtımı:**
  - *Seçenek A (Canlı Sensör Dahil):* **Azure Linux VM (Ubuntu)** + `docker-compose.yml` + Caddy otomatik HTTPS *(Zeek canlı dinleme dahil tam çalışır)*
  - *Seçenek B (Serverless Portfolyo):* **Azure Container Registry (ACR) + Azure Container Apps** + Azure Cache for Redis
- [ ] **Canlı Duman Testi (Smoke Test):** Azure üzerinde simüle L3/L4 + L7 saldırılarının `API → Redis/Worker → LLM → Dashboard SSE` hattından geçtiğinin doğrulanması

---

## 7. Hızlı Durum Kontrol & Başlatma Komutları

```bash
# Tum test paketini calistir (43/43 gecmeli)
.venv/bin/pytest tests -q

# Faz 1 Canli Calistirma (Yerel macOS - Docker olmadan)
brew services start redis
sudo .venv/bin/python3 -m workers.run_all --interface en0 lo0

# Faz 1 aktifken Redis Stream gecikme ve mesaj sayilarini kontrol et
redis-cli XINFO GROUPS zeek:conn
redis-cli XINFO GROUPS zeek:ssl
redis-cli XINFO GROUPS zeek:proto

# FastAPI saglik ve kuyruk metriklerini kontrol et
curl -fsS http://127.0.0.1:8000/api/v1/health | python3 -m json.tool
```

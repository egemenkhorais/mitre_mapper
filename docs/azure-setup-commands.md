# `mitre_mapper` — Tek Seferlik Azure Container Apps Kurulum Referansı

> **Not:** Bu dosya yalnızca referans amaçlıdır. Hiçbir Azure Container Registry (ACR), App Service, 7/24 çalışan VM veya PTU kullanılmaz. Tüm imajlar ücretsiz `ghcr.io` üzerinden çekilir; uygulama boşta kalınca `minReplicas = 0` ile $0 maliyetine iner.

---

## 1. Ön Gereksinimler (Azure Portal Kontrol Listesi)

1. **Azure for Students** aboneliğinde **Spending Limit** açık ve kredi kartı tanımlı olmadığını doğrulayın.
2. **Cost Management → Budgets** altından aylık **$10** bütçe ve **%25 / %50 / %80** uyarıları oluşturun.
3. **Azure AI Foundry / Azure OpenAI** üzerinde **Global Standard (Pay-as-you-go)** mini model (`gpt-4o-mini` veya `gpt-4.1-mini`) deploy edin ve hız sınırını **5K–10K TPM** olarak ayarlayın.
4. **Cloudflare Turnstile** (ücretsiz) panelinden URL/alan adınız için `Site Key` ve `Secret Key` alın.
5. GitHub Packages üzerinden `ghcr.io/<github-kullanici>/mitre-mapper` imajını public yapın veya yalnızca `read:packages` yetkili PAT hazırlayın.

---

## 2. Tek Seferlik `az cli` Kurulum Komutları

> Bölge olarak öğrenci kotasına uygun Avrupa bölgesi (`westeurope` veya `germanywestcentral`) seçin.

```bash
export AZURE_RG="rg-mitre-mapper-demo"
export AZURE_LOC="westeurope"
export AZURE_ENV="cae-mitre-mapper"
export AZURE_APP="ca-mitre-mapper"
export GHCR_IMAGE="ghcr.io/<github-user>/mitre-mapper:latest"

# 1) Resource Group olustur
az group create --name "$AZURE_RG" --location "$AZURE_LOC"

# 2) Container Apps CLI eklentisini kur / guncelle
az extension add --name containerapp --upgrade

# 3) Consumption Container Apps Environment olustur
az containerapp env create \
  --name "$AZURE_ENV" \
  --resource-group "$AZURE_RG" \
  --location "$AZURE_LOC"

# 4) Container App olustur (scale-to-zero: min 0, max 1, 1.0 vCPU, 2.0 GiB RAM)
az containerapp create \
  --name "$AZURE_APP" \
  --resource-group "$AZURE_RG" \
  --environment "$AZURE_ENV" \
  --image "$GHCR_IMAGE" \
  --target-port 8000 \
  --ingress external \
  --min-replicas 0 \
  --max-replicas 1 \
  --cpu 1.0 \
  --memory 2.0Gi \
  --secrets \
    llm-api-key="<AZURE_OPENAI_API_KEY>" \
    turnstile-secret-key="<TURNSTILE_SECRET_KEY>" \
    demo-access-code="<OPTIONAL_ACCESS_CODE>" \
  --env-vars \
    APP_ENV=production \
    PORT=8000 \
    LLM_ENABLED=true \
    LLM_PROVIDER=azure_openai \
    LLM_BASE_URL="https://<your-resource>.openai.azure.com/openai/deployments/<deployment>/chat/completions?api-version=2024-10-21" \
    LLM_API_KEY=secretref:llm-api-key \
    LLM_MODEL="<deployment-name>" \
    LLM_MAX_TOKENS=400 \
    LLM_MAX_FLOWS_PER_PCAP=5 \
    LLM_TIMEOUT_SECONDS=25 \
    MAX_PCAP_SIZE_MB=20 \
    PCAP_PROCESS_TIMEOUT_SECONDS=60 \
    RATE_LIMIT_IP_PER_HOUR=3 \
    RATE_LIMIT_GLOBAL_PCAPS_PER_DAY=20 \
    RATE_LIMIT_GLOBAL_LLM_PER_DAY=40 \
    TURNSTILE_ENABLED=true \
    TURNSTILE_SITE_KEY="<TURNSTILE_SITE_KEY>" \
    TURNSTILE_SECRET_KEY=secretref:turnstile-secret-key \
    DEMO_ACCESS_CODE=secretref:demo-access-code
```

---

## 3. GitHub Actions Otomasyonu İçin En Düşük Yetkili Service Principal (Opsiyonel)

```bash
SUBSCRIPTION_ID=$(az account show --query id -o tsv)
az ad sp create-for-rbac \
  --name "sp-mitre-mapper-deploy" \
  --role Contributor \
  --scopes "/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${AZURE_RG}" \
  --sdk-auth
```

Çıktıyı GitHub deposunda `Settings → Secrets and variables → Actions` altında:
- **Secret:** `AZURE_CREDENTIALS`
- **Variables:** `AZURE_DEPLOY_ENABLED=true`, `AZURE_CONTAINER_APP_NAME=ca-mitre-mapper`, `AZURE_RESOURCE_GROUP=rg-mitre-mapper-demo`
olarak kaydedin.

---

## 4. Kurulum Doğrulama Kontrolü

```bash
az containerapp show \
  --name "$AZURE_APP" \
  --resource-group "$AZURE_RG" \
  --query "{minReplicas:properties.template.scale.minReplicas, maxReplicas:properties.template.scale.maxReplicas, cpu:properties.template.containers[0].resources.cpu, memory:properties.template.containers[0].resources.memory, fqdn:properties.configuration.ingress.fqdn}" \
  -o table

# Canli healthcheck
curl -fsS "https://<FQDN>/healthz"
```

---

## 5. ML Modelleri Notu (`ghcr.io` Build & Hugging Face)

`.gitignore` dosyasında büyük dosyaları dışlamak için `*.joblib` yer almaktadır. `Dockerfile`, build aşamasında `services/fetch_hf_models.py` aracılığıyla sabitlenmiş commit SHA'dan (`khoraiss/mitre-mapper-models`) gereken tüm üretim ML modellerini (`xgb_nfv2_model.joblib`, `label_encoder.joblib`, `feature_names.joblib`, `http_zeek_tfidf_v2.joblib`, `dns_zeek_detector_v2.joblib`) otomatik indirir ve her birinin SHA256 özetini doğrulayarak imaja gömer. Dolayısıyla GitHub Actions üzerinden tek tıkla tam ML destekli `ghcr.io` imajı üretilir.

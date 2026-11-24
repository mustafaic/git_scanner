# RUNBOOK.md

İşletim rehberi (master_prompt.md 7 — Aşama 5 deliverable). Tüm komutlar
`deploy/` dizininden çalıştırılır (`cd deploy`).

## 1. Kurulum (ilk kez)

1. `.env` dosyasını oluşturun (`deploy/.env`, git'e girmez):
   ```
   POSTGRES_USER=scanner
   POSTGRES_PASSWORD=<güçlü-bir-parola>
   POSTGRES_DB=scanner
   GITHUB_API_BASE_URL=https://api.github.com
   GITHUB_APP_ID=<app-id>
   GITHUB_APP_INSTALLATION_ID=<installation-id>
   GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/<key-dosya-adı>.pem
   SESSION_COOKIE_SECURE=false   # SADECE yerel/HTTP dev ortamı; TLS'in ardındaysa true
   BACKUP_ENCRYPTION_KEY_PATH=/run/secrets/backup_encryption_key
   ```
2. `docker compose build` (tüm servisler).
3. `docker compose up -d postgres` → sağlıklı olmasını bekleyin.
4. `docker compose run --rm migrate` (şema oluşturulur, `alembic upgrade head`).
5. `docker compose up -d app orchestrator watchdog worker`.
6. `curl http://localhost:8081/healthz` ve `curl http://localhost:8080/healthz` → `{"status":"ok"}`.

## 2. GitHub App kurulumu

1. GitHub'da bir App oluşturun (Settings → Developer settings → GitHub Apps).
2. İzinler: **Contents: Read-only**, **Metadata: Read-only** (Dependabot
   alert okumak istiyorsanız ayrıca **Dependabot alerts: Read-only**).
   Administration GEREKMEZ (VERIFIED_FACTS.md madde 10).
3. Private key'i indirin (`.pem`), `deploy/secrets/<dosya-adı>.pem` olarak
   koyun (bkz. `deploy/secrets/README.md`).
4. App'i organizasyona/hesaba kurun (Install App), Installation ID'yi not
   edin (URL'de görünür: `.../installations/<ID>`).
5. `.env`'de `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`,
   `GITHUB_APP_PRIVATE_KEY_PATH` değerlerini girin, `docker compose up -d
   orchestrator` ile yeniden başlatın.
6. Loglarda `"GitHub App kimligi yuklendi"` mesajını doğrulayın:
   `docker compose logs orchestrator --tail 20`.

**Bilinmeyen nokta (ASSUMPTIONS.md #8):** GHES kullanıyorsanız kurulum
onay akışı farklı olabilir — bu depoda doğrulanmadı.

### 2b. Tek bir repoyu panelden token ile ekleme (hibrit model)

GitHub App'in kurulu olduğu organizasyonun dışında tek bir repoyu hızlıca
eklemek için App kurulumunu tekrarlamanıza gerek yok:

1. `deploy/secrets/repo_token_encryption_key` dosyasının var olduğundan
   emin olun (yoksa üretin, bkz. `deploy/secrets/README.md`
   "repo_token_encryption_key"), `docker compose up -d app orchestrator`
   ile yeniden başlatın.
2. GitHub'da fine-grained bir Personal Access Token oluşturun, sadece
   ilgili repo için **Contents: Read-only** ve **Metadata: Read-only**
   izinleriyle.
3. Admin olarak `/repositories` sayfasına girin, "+ Proje Ekle" formuna
   `owner/repo` ve token'ı girin.
4. Bir dakika içinde orchestrator isteği işler: başarılıysa repo normal
   listede "Manuel (PAT)" etiketiyle görünür ve ilk taraması otomatik
   kuyruğa girer; başarısızsa "Bekleyen proje ekleme istekleri" tablosunda
   anlaşılır bir hata mesajı görünür (token geçersiz/yetkisiz/repo yok).

## 3. İlk admin oluşturma

TOTP kaldırıldığı için (ASSUMPTIONS.md #14) bu artık tek adım:

```
docker compose exec app python tools/create_admin.py --username <kullanıcı-adı> --role admin
```

Parola terminalde `getpass` ile (gizli) istenir. **İlk admin dışındaki**
tüm kullanıcılar (admin veya viewer) panelden (`/users`, admin girişi
gerekir) oluşturulabilir.

## 4. Parola sıfırlama

- **Panelden** (admin başka bir kullanıcının parolasını unuttuğunda):
  `/users` sayfasında ilgili satırda "Parola sıfırla".
- **CLI'dan** (hiçbir admin hesabına giriş yapılamıyorsa — tüm adminler
  kilitli/parolası unutulmuşsa):
  ```
  docker compose exec app python tools/create_admin.py --username <kullanıcı-adı> --reset-password
  ```

## 5. Egress allowlist yönetimi

Allowlist **sunucu/ağ seviyesinde** tutulur (uygulama arayüzünden
değiştirilemez — kasıtlı, master_prompt.md 5). Varsayılan izin verilenler:
- GitHub API (`api.github.com` veya GHES host'u)
- `osv-vulnerabilities.storage.googleapis.com` (OSV-Scanner offline DB)
- `raw.githubusercontent.com` (cisagov/kev-data mirror için — `docs/EGRESS_REPORT.md`'de doğrulanan gerçek host, `cisa.gov` 403 döndürüyor)
- `epss.empiricalsecurity.com` (EPSS)

**Periyodik yenileme gerekli:** `GET https://api.github.com/meta`
içindeki `hooks` alanı GitHub'ın webhook/API IP aralıklarını listeler ve
**değişebilir** (VERIFIED_FACTS.md madde 7: 2026-10-29'da yeni CIDR'ler
eklendi). Statik tek-seferlik bir kural YETERSİZ — bu listeyi periyodik
(ör. aylık) kontrol edip güvenlik duvarı kurallarını güncelleyin.

## 6. Yedekleme ve geri yükleme

**Yedek alma** (manuel veya host cron ile zamanlanmış):
```
docker compose run --rm backup
```
Çıktı: `deploy_backups` Docker volume'üne şifreli bir dosya
(`scanner_backup_<UTC-zaman-damgası>.sql.enc`). Retention varsayılan 14
gün (`BACKUP_RETENTION_DAYS`).

**Host cron örneği** (Linux, günde bir kez 03:00):
```
0 3 * * * cd /path/to/deploy && docker compose run --rm backup >> /var/log/scanner-backup.log 2>&1
```

**Restore testi** (SADECE izole bir hedefe — `postgres-test` veya ayrı bir
konteyner, CANLI DB'ye ASLA):
```
docker compose run --rm restore --backup /backups/<dosya-adı>.sql.enc \
  --target-database-url "postgresql+psycopg://scanner:<parola>@postgres-test:5432/scanner_test"
```
`restore.py` hedef URL, çalışma ortamının CANLI `DATABASE_URL`'iyle
AYNIYSA komutu reddeder (atlanamaz güvenlik kontrolü).

**Anahtar yönetimi:** `deploy/secrets/backup_encryption_key` kaybolursa
hiçbir eski yedek çözülemez. Bu dosyayı AYRICA (ör. bir parola
yöneticisinde) yedekleyin.

## 7. Scanner/DB güncelleme prosedürü

1. OSV-Scanner/Gitleaks yeni sürümü resmi checksum ile doğrulayın
   (VERIFIED_FACTS.md'deki pinleme deseniyle aynı).
2. `deploy/Dockerfile.worker`'da sürüm/digest'i güncelleyin.
3. **Golden-file testlerini** çalıştırın (`tests/unit/test_osv_scanner_adapter.py`,
   `tests/unit/test_gitleaks_adapter.py`) — yeni sürümün çıktı şeması
   değişmediğini doğrular.
4. Gitleaks kural seti güncellenirse (Gitleaks'in gömülü varsayılan kural
   seti) **tam yeniden tarama** tetiklenmeli (master_prompt.md 4.4) —
   `repositories.last_scanned_sha` sütununu ilgili repolar için `NULL`'a
   çekmek bunu zorlar (`orchestrator/secret_scan.py::full_rescan` mantığı).
5. `docker compose build --no-cache worker` + yeniden deploy.

## 8. Sorun giderme

| Belirti | Olası neden | Kontrol |
|---|---|---|
| Orchestrator "skeleton modda" | GitHub App kimliği eksik/okunamıyor | `docker compose logs orchestrator \| grep "GitHub App"` |
| `/healthz` 503 | DB erişilemiyor | `docker compose logs postgres`, `docker compose ps` |
| Bulgular hiç kapanmıyor | Advisory DB bayat | Dashboard'daki "Advisory DB tazeliği" kartına bakın |
| pg_dump/pg_restore sürüm hatası | Client/server sürüm uyuşmazlığı | `deploy/Dockerfile.orchestrator`'da `postgresql-client-16` pinlemesi var mı kontrol edin |
| Panelde giriş döngüsü (sürekli /login) | CSRF cookie engellendi (tarayıcı ayarı) veya `SESSION_COOKIE_SECURE=true` + düz HTTP | `.env`'de `SESSION_COOKIE_SECURE` değerini ortamla eşleştirin |
| Worker işleri hiç tamamlanmıyor | Worker container çökmüş/yeniden başlıyor | `docker compose logs worker`, `docker compose ps worker` |

## 9. Dependabot recall karşılaştırması (bağımsız doğrulama)

Kendi read-only PAT'ınızla (ilgili repolarda `security_events` kapsamı,
GitHub App izinlerine HİÇBİR ŞEY eklenmez) çalıştırın:
```
docker compose run --rm --entrypoint python orchestrator \
  tools/dependabot_compare.py
```
(`DEPENDABOT_COMPARE_TOKEN` ortam değişkeni ile token verin.) Çıktı:
hangi Dependabot alert'lerinin bizim `findings` tablomuzda karşılığı
olmadığını ("KAÇIRILAN", recall gap) ve genel recall yüzdesini raporlar.
Dependabot burada SADECE bağımsız bir doğrulama kaynağıdır, ürün akışına
girmez.

## 10. Heartbeat kurulumu (dead man's switch)

`watchdog` servisi her döngüde son başarılı Hat A/Hat B zamanını kontrol
eder. **Şirket içinde, bu sistemden AYRI bir makinede** çalışan bir
izleyiciye (ör. kendi barındırılan Healthchecks.io/Uptime Kuma) ping
atması için `.env`'de `HEARTBEAT_URL` ayarlayın:
```
HEARTBEAT_URL=https://heartbeat.internal.example/ping/<token>
HEARTBEAT_STALE_THRESHOLD_SECONDS=1800
```
Ping içerik TAŞIMAZ (sadece "yaşıyorum" sinyali). Günlük özetin
GELMEMESİ de bir sinyaldir (madde 6 "Dead man's switch") — ayrıca izleyin.

## 11. V3-1 ayarları ve alarmlar

| Ayar (`deploy/.env`) | Varsayılan | Anlamı |
|---|---|---|
| `MIRROR_SYNC_INTERVAL_HOURS` | 24 | OSV/KEV/EPSS indirme sıklığı. Yeni advisory'nin görünme gecikmesinin ÜST sınırını belirler |
| `HAT_B_INTERVAL_HOURS` | 6 | Tam eşleştirme (lockfile + R4 manifest) sıklığı |
| `DAILY_JOBS_INTERVAL_HOURS` | 24 | Yalnız günlük özet bildirimi |
| `CANARY_INTERVAL_HOURS` | 24 | Uçtan uca canary |
| `EXTRA_REFS_BRANCH_PATTERNS` | boş (kapalı) | Ek branch kalıpları, örn. `release/*,production` |
| `EXTRA_REFS_LAST_TAGS` | 0 (kapalı) | Her repo için en yeni N tag |
| `EXTRA_REFS_MAX_PER_REPO` | 10 | Repo başına ek ref üst sınırı (süre/rate-limit koruması) |
| `EXTRA_REFS_CHECK_INTERVAL_MINUTES` | 60 | Ek ref yoklama sıklığı |

**İlk açılışta ek ref'leri açmadan önce:** önce 2–3 repoyla dene, `ref_check` job süresini
(`/metrics` `job_duration_seconds`) ve GitHub kalan kotasını izle (docs/PERF.md §6).

**Canary alarmı** (Dashboard'da kırmızı "CANARY BAŞARISIZ" + watchdog logunda `ERROR`):
1. `docker compose logs orchestrator | grep -i canary` → başarısız aşamayı oku (`worker`,
   `match`, `build`, `ingest`).
2. `worker`: worker konteyneri çalışıyor mu, `/staging` yazılabilir mi? `match`: osv-scanner
   sentetik advisory'yi görmedi (ikili/DB profili bozuk). `ingest`: DB/migrasyon sorunu.
3. Düzelince bir sonraki canary turunda alarm kendiliğinden kalkar (`canary_failed`
   heartbeat satırı silinir). Beklemek istemezseniz orchestrator'u yeniden başlatın.

**Watchdog "Döngü heartbeat BAYAT" (mirror_sync / hat_b / canary):** orchestrator canlı ama o
döngü sessizce durmuş demektir; yeni advisory/KEV işlenmiyor olabilir. Önce orchestrator
loglarında ilgili döngünün hata satırına bakın.
## 12. İmaj CVE taraması (V3-2)

**Varsayılan KAPALI.** Açmak için (`deploy/.env`):
```
IMAGE_SCAN_ENABLED=true
IMAGE_REGISTRY_ALLOWLIST=docker.io,registry.sirket.local   # YALNIZ bağlanılacak registry'ler
IMAGE_REGISTRY_DOCKER_CONFIG_DIR=/run/secrets/registry     # kurum registry'si için (aşağıya bakın)
```
1. **Yedek al:** `docker compose run --rm backup` (migration 0011 yalnız yeni tablo/sütun ekler; geri alma `alembic downgrade 0010` denendi).
2. `docker compose up -d --build` (orchestrator ve worker imajları Trivy/crane içerir, SHA256 doğrulamalı).
3. **Registry kimliği (kurum registry'si):** `deploy/secrets/registry/config.json` — Docker `config.json` biçimi, **yalnız pull-only** robot hesabı:
   `{"auths": {"registry.sirket.local": {"auth": "<base64 kullanici:token>"}}}` (dosya modu 0400). Kimlik yalnız orchestrator'a mount edilir.
4. **Egress allowlist (ops):** Trivy DB için `mirror.gcr.io` (yedek `ghcr.io`, `pkg-containers.githubusercontent.com`), Docker Hub için
   `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`, kurum registry'si için kendi alan adı (hepsi :443).
5. İlk döngü: Trivy DB inişi (~1.8 GB, birkaç dk) → mirror heartbeat'i `mirror_trivy` → imaj döngüsü (`image_scan`). Mevcut repoların referansları
   `image_ref_sync` işleriyle (push beklemeden) geri doldurulur.
6. **İzleme:** panel *Altyapı (İmajlar)* ve *Coverage → İmaj kapsamı*; watchdog `mirror_trivy`/`image_scan` bayatlarsa (2×periyot+1 sa) hata loglar.

**Lab'da kendi testin için:**
- Bir repoda `Dockerfile` içine `FROM debian:10-slim` koy, push et → `/infra/images`'da digest, `/infra/findings`'ta bulgular (EOL rozeti).
- `ARG BASE` (varsayılansız) + `FROM ${BASE}` → Coverage'da UNRESOLVED_REF.
- Allowlist'te olmayan bir registry'li `FROM` → NOT_ASSESSED (`registry_not_allowed`), ağ çağrısı yok.
- Dockerfile'daki `FROM`'u değiştir → eski digest'in bulguları `IMAGE_NOT_REFERENCED` ile RESOLVED olur.
- Döngüyü hemen tetiklemek için heartbeat'i sil: `docker compose exec postgres psql -U scanner -c "DELETE FROM system_heartbeats WHERE component='image_scan'"` (orchestrator ≤10 dk içinde çalıştırır; yoksa 6 saat bekler).

**Sorun giderme**
| Belirti | Neden / çözüm |
|---|---|
| Hiç imaj yok | `IMAGE_SCAN_ENABLED`; `repo_image_refs` boş mu (Dockerfile adı `Dockerfile*`/`*.Dockerfile`/`Containerfile*`, compose `docker-compose*.yml`/`compose*.yml`); log: `Imaj taramasi` |
| NOT_ASSESSED `registry_not_allowed` | Registry'yi `IMAGE_REGISTRY_ALLOWLIST`'e ekle + egress allowlist |
| NOT_ASSESSED `unauthorized` | Pull-only kimlik yok/yanlış (`config.json` anahtarı registry alan adıyla birebir) |
| `too_large` / `too_many_layers` | `IMAGE_MAX_COMPRESSED_BYTES` / `IMAGE_MAX_LAYERS` bilinçli yükseltilir |
| Bulgular kapanmıyor | Trivy DB yayın yaşı > 72 sa (Overview "Tarama sağlığı") veya sanity gate (`images.last_error`: `trivy_db_stale`, `empty_results_for_nonempty_inventory`, `os_family_changed`) |
| `insufficient_disk` | `image_store`/`trivy_db` volume'larında yer aç (`IMAGE_MIN_FREE_BYTES`) |
| Trivy DB inmiyor | `advisory_mirror_syncs` (source=`trivy-db`) hata alanı; başarısızlıkta en az 1 saat ara ile yeniden denenir |
## 13. Sunucu OS CVE taraması (V3-3)

**Varsayılan KAPALI.** Açmadan ÖNCE (zorunlu): (1) SOC/altyapı ekibine bildirim, (2) scanner (executor) çıkış IP'sinin hedef hostlarda ve ağda allowlist'e
alınması, (3) YAZILI ONAY. Hedef taraf kurulumu: `deploy/host-collector/INSTALL.md`.

1. **Yedek:** `docker compose run --rm backup` (migration 0012 yalnız ek tablo/sütun; `alembic downgrade 0011` denendi).
2. **Anahtar üret (prod ve nonprod AYRI):**
   ```
   ssh-keygen -t ed25519 -N '' -C scanner@platform -f deploy/secrets/ssh-keys/prod-web
   ssh-keygen -t ed25519 -N '' -C scanner@platform -f deploy/secrets/ssh-keys/nonprod-web
   chown 10002 deploy/secrets/ssh-keys/*; chmod 0400 deploy/secrets/ssh-keys/*
   ```
   Genel anahtarı (`*.pub`) hedeflerin `authorized_keys` satırına koyun (INSTALL.md §3). Özel anahtar YALNIZ bu dizinde, yalnız `executor` servisine mount edilir.
3. **Güvenlik duvarı:** executor çıkışını yalnız hedef host IP:SSH port'larına izin verecek şekilde kısıtlayın (Docker bunu yapamaz).
4. `.env`: `HOST_SCAN_ENABLED=true`; `docker compose up -d --build` (executor servisi + orchestrator host döngüsü + Trivy DB mirror başlar).
5. Panel → *Altyapı → Sunucular → + Sunucu ekle*: ad, IP, port, kullanıcı (root olamaz), ortam, anahtar referansı (`prod-…`/`nonprod-…`), host anahtarı + **beklenen parmak izi**.
6. *Şimdi tara* → ~1 dk içinde executor toplar; orchestrator ≤10 dk içinde işler (Sunucular listesinde OS/EOL, bulgular).
7. **Kill-switch:** *Sunucular* sayfası → "Tüm sunucu taramalarını durdur" (anında; yeniden başlatma da oradan). Her SSH eylemi *Audit Log*'da (`host_ssh_collect_*`).

**Lab'da kendi testin için**
- Debian/Ubuntu/RHEL VM'lerine INSTALL.md ile kur → ekle → bulgular; aynı VM'de Docker imajı çekip (imaj hattı) sonuçları karşılaştır.
- Yanlış host anahtarı gir → `HOST ANAHTARI UYUŞMUYOR`; farklı ortam anahtarı gir → kayıt reddedilir; kill-switch → yeni SSH yok.
- Eski kernel paketi olan host: "yok sayılan eski kernel paketi" sayısı taramada görünür. 3. parti repo (docker-ce vb.): Coverage → "3. parti paketler (NOT_ASSESSED)".
- RHEL VM'de **doğruluk ölçümü** (ASSUMPTIONS #30): bulgu sayısını Vuls/OpenSCAP çıktısıyla karşılaştırıp sonucu bana ilet.

| Belirti | Neden / çözüm |
|---|---|
| `credential_missing` | `deploy/secrets/ssh-keys/<credential_ref>` yok / okunamıyor (sahibi 10002, mod 0400) |
| `auth_failed` | `authorized_keys` satırı yok/`from=` scanner IP'sini kapsamıyor/hesap kilitli; günde 1 yeniden dener ("Şimdi tara" bekletmeyi sıfırlar) |
| `host_key_mismatch` | Host anahtarı değişti (yeniden kurulum) VEYA MITM: parmak izini sunucu konsolundan doğrula, sonra sil + yeniden ekle |
| `connect_failed`/`timeout` | Güvenlik duvarı/port/yönlendirme; saatte 1 dener |
| PARTIAL (`package_count_out_of_range`, `os_family_changed`, `trivy_db_stale`) | Bulgular KAPATILMADI; sonraki normal tarama düzeltir; DB yaşı için Overview |
| `os_unsupported` | Yalnız Debian/Ubuntu/RHEL desteklenir |
| Boş envanter | Hardened hostta paket DB okunamıyor olabilir (ASSUMPTIONS #29) |

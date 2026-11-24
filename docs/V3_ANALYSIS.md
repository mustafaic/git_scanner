# V3_ANALYSIS.md — V3-0 analiz, spike sonuçları, uyum ve migration planı

Tarih: 2026-11-24. Kapsam: V3 görev belgesi §6 "V3-0". Bu belge **yalnız analiz
ve ölçüm** içerir; V3-1'e geçilmedi, hiçbir üretim kodu değişmedi (yalnız
`docs/` altı). Spike ham girdileri herkese açık/sentetik; şirket verisi
kullanılmadı. Doğrulanmış bayrak/şema bilgisi: `docs/VERIFIED_FACTS.md`
"V3-0 spike'ları"; doğrulanamayanlar: `docs/ASSUMPTIONS.md` #15–#19.

---

## 1. Sonuç özeti

| Konu | Sonuç | Onay/Karar gerekiyor mu |
|---|---|---|
| ID önek filtresi (CVE-) | **Yok.** Tüm hat (OSV parse → Finding → API → UI) ID'yi opak string olarak taşıyor. Tek önek bilen kod `display_vulnerability_id` (yalnız gösterim). Bkz. §2.1 | Hayır |
| v2 kodunda recall'u etkileyen **yeni bulunan hatalar** | 6 madde, 3'ü yüksek etkili. Bkz. §2.2 | **Evet — V3-1'e dahil edilsin mi?** |
| R1 Trivy ikinci motor (repo SCA) | Fixture ön ölçümü: OSV benzersiz 3 gerçek; Trivy benzersiz 1 olası gerçek + 3 olası FP. Kimlik uzayları farklı (RUSTSEC/GO/PYSEC/MAL yalnız OSV'de). **Gerçek repo ölçümü yok** | **Evet — 5–10 repo seçimi** |
| D3 imaj edinimi | `crane` (daemon'suz) ile digest'le çekim çalışıyor; Trivy `--input` ile ağsız/ro DB'de tarıyor. Registry gerçeği henüz bilinmiyor | **Evet — registry/yerel build sorusu** |
| D4 imaj taraması | `--scanners vuln` + `--cache-backend memory` + ro DB, `--network none` konteynerde çalışıyor | Hayır |
| D5 günlük yeniden eşleştirme (imajsız) | **Yapılabiliyor** (SBOM turu 67/67 birebir) | Hayır (bildirim: sorun yok) |
| S3 host eşleştirme | Debian/Ubuntu/UBI: dpkg/rpm **düz metninden** SBOM → Trivy, imaj ground-truth'una birebir. Kaynak-paket bilgisi **zorunlu** (yoksa %94 kayıp). RHEL gerçek VM'de doğrulanmadı | **Evet — lab VM erişimi (RHEL/Debian/Ubuntu)** |
| S4 | EOL: Trivy `Metadata.OS.EOSL` veriyor. Ubuntu ESM: görünmez (kanıtlandı). Kernel filtresi/vendor kaynağı test edilmedi | Hayır |
| R4 aralık-kesişimi kütüphanesi | `univers` (zaten bağımlılık) `from_native` ile npm/PyPI kısıtlarını çeviriyor; **kesişim operatörü yok**. Öneri §5 | **Evet (onay bekliyor)** |
| Egress | Yeni alan adları ölçüldü (§6) | V3-5'te ops allowlist |

---

## 2. Mevcut kod analizi

### 2.1 ID öneki filtresi/varsayımı kontrolü (istenen rapor)

Tüm `*.py/*.html/*.js` içinde `CVE-`, `GHSA`, `startswith`, `aliases`
taraması + manuel okuma:

- `adapters/osv_scanner.py:parse` — `v["id"]` ve `aliases`'ı olduğu gibi alır;
  önek filtresi **yok**.
- `core/finding_model.py` — `canonical_vulnerability_id` (String(100)) opak.
  `core/models.py:292` kolon uzunluğu 100: bilinen tüm ekosistem kimlikleri
  sığar (DSA-/USN-/RHSA- biçimleri ≤ 30).
- `core/lockfile_parser.py:367-382 display_vulnerability_id` — yalnız **gösterim**:
  `^CVE-\d{4}-\d+$` alias'ı varsa onu gösterir, yoksa canonical ID'ye düşer.
  Depolama/dedup/filtre etkilenmez. GHSA-only/GO-/RUSTSEC-/MAL- kayıtları
  görünür.
- `app/routes_blast_radius.py:41` — arama `canonical_vulnerability_id` + `aliases`
  üzerinde `ilike`; önek varsayımı yok.
- `core/dependabot_compare.py:68` — `{canonical} ∪ aliases` kümesi; önek-bağımsız.
- **Dolaylı CVE-bağımlılığı (filtre değil ama sonuç):** KEV/EPSS yalnız CVE ile
  anahtarlanır (`kev_entries.cve_id`, `epss_scores.cve_id`) — bu doğası gereği
  doğru; ama bkz. B1: bu tablolar `Finding`'e hiç bağlanmıyor.

**Sonuç: ID öneki filtresi/varsayımı YOK.** Tek dikkat: V3'te Trivy bulguları
birleştirilirken kimlik eşlemesi `ID ∪ alias` kesişimiyle (+ OSV `related`/`upstream`)
yapılmalı (MATCHING_SPIKE.md R1 yan bulgu 1).

### 2.2 v2'de bulunan ve recall'u/güveni etkileyen hatalar

Kanıt düzeyi: **K** = kodda doğrudan okundu, **D** = deneyle yeniden üretildi.

| # | Hata | Kanıt | Etki |
|---|---|---|---|
| **B1** | **`Finding.kev`, `kev_added_date`, `epss_score`, `epss_percentile` hiçbir yerde doldurulmuyor.** `mirror.py` `kev_entries`/`epss_scores` tablolarını yazıyor ama hiçbir kod bunları `findings`'e bağlamıyor (tüm repoda `KevEntry`/`EpssScore` yalnız `mirror.py`'de; `kev=True` atamaları yalnız testlerde). | K (`grep`; `matching.py`, `finding_model.py` incelendi) | Varsayılan görünüm "KEV", kritik anlık bildirim (`should_notify_critical_sca`: KEV veya CVSS≥9), SLA (KEV kısa süre), Analytics KEV sayıları **KEV'e göre hiç tetiklenmez**. Canlı DB'de `SELECT count(*) FROM findings WHERE kev` ile teyit edilmeli (kodla çelişen bir arka kapı olabilir; bulamadım). KEV/EPSS, `aliases` içindeki CVE'ye de bağlanmalı (GHSA canonical + CVE alias). |
| **B2** | **PyPI paket adı normalizasyonu eşleşmiyor → bulgu sessizce düşüyor.** OSV-Scanner adları PEP 503 biçimine indirir (`django`, `pyyaml`); `Pipfile.lock` ayrıştırıcısı adı yazıldığı gibi tutar (`Django`). `matches_by_key` birebir string eşitliği → eşleşme yok, hata yok, Coverage'da iz yok. | **D** (`name_drop_demo.py`: Django 2.2.0 ve PyYAML 5.3 "SILENTLY DROPPED", requests eşleşti) | PyPI'de bileşen adı büyük harf/`_`/`.` içeren her Pipfile.lock bulgusu kaybolur. `poetry.lock` genelde normalize yazıldığı için daha az etkilenir. NuGet (büyük/küçük harf) için aynı risk **test edilmedi**. |
| **B3** | **`is_advisory_data_fresh` yalnız KEV ve EPSS'e bakıyor** (`REQUIRED_FRESH_SOURCES = ("kev","epss")`, `matching.py:63`). OSV ekosistem DB senkronları (`osv-npm`…) tazelik/alarm kapısında yok. | K | OSV DB bayatlarsa (indirme günlerce başarısız) **yeni advisory'ler sessizce kaçar**, panelde "taze" görünür. RESOLVED güvenliği için bayat OSV zaten bulgu kapatmaz (bulgu kaybolmaz), ama recall alarmı yok. Ek: `mirror.py:70` `all.zip` doğrudan yerinde üzerine yazılıyor (atomik değil); worker salt-okunur mount'tan eşzamanlı okurken yarım dosya görebilir. |
| **B4** | **Hat A yalnız 11 dosya adı** (`extraction.py:40-52`): `pnpm-lock.yaml`, `requirements.txt`, `uv.lock`, `pdm.lock`, `bun.lock`, `pom.xml`, `packages.config`, `deps.json`, `Package.resolved`… yok. GENEL_BAKIS "okunan dosyalar" listesiyle tutarlı ama OSV-Scanner'ın desteklediği (VERIFIED_FACTS Aşama-2 #8) kümenin **alt kümesi**. | K | pnpm ve requirements.txt kullanan repolar **hiç bulgu üretmez ve "lockfile'sız" gibi görünür**; ayrıca Coverage "lockfile'sız repo" ile "bağımlılığı yok"u ayırt etmiyor (LIMITATIONS #15). R5 bunu raporlayacak; R1/Trivy envanteri kapatma seçeneği. |
| **B5** | **Tek dal, bulgu anahtarında `ref` yok.** `Finding` doğal anahtarı `(repo_id, lockfile_path, purl, version, vuln_id)`; `ComponentSnapshot.is_current` repo+yol bazlı. | K | R2 (ek ref) için şema değişikliği şart (§3.2). |
| **B6** | **Mirror + günlük eşleştirme tek 24 saat döngüsü, heartbeat'e bağlı** (`_daily_jobs_loop`). R3'te Hat B 6 saatlik, mirror ayrı olmalı; ayrıca tüm ekosistem DB'leri **tek DB transaction**'ında (PERF.md §1 zaten not etmiş). | K | R3 uygulanırken ayrıştırılacak. |

Ek gözlemler (hata değil): daily match `build_synthetic_sbom` purl'e dayanıyor;
tüm mevcut ayrıştırıcılar purl üretiyor, bu yüzden SBOM yolu güvenli.
`run_immediate_match` yalnız **değişen** lockfile'ı eşleştiriyor; yeni advisory
çıkınca yakalayan tek yol günlük tam eşleştirme — R3 bu aralığı 24h→6h'e çeker.

---

## 3. Uyum planı (V3 hedef mimarisi)

### 3.1 Bileşen değişiklikleri

| Bileşen | Değişiklik |
|---|---|
| `adapters/` | `trivy.py` (adapter arayüzü: `run()` + `parse()`); `osv_scanner.py` aynı arayüze çekilir. Yeni: `registry_pull.py` (crane sarmalayıcı, **orchestrator'da**). |
| `worker` | İmajına Trivy ikilisi (pinli + SHA256, mevcut desen) + `trivy_db` salt-okunur volume. Yeni `job_kind`: `trivy_repo_scan`, `trivy_image_scan`, `trivy_sbom_match`. Hepsi `network_mode: none`, `--cache-backend memory`, `--scanners vuln`. |
| `orchestrator` | Yeni döngüler: `image_pull`, `mirror` (OSV/KEV/EPSS/Trivy DB), `hostscan_scheduler`. Registry kimlik bilgisi yalnız burada. |
| **Yeni servis `executor`** | SSH anahtarları **yalnız burada**, worker'da asla. Çıktıyı DB'ye düz metin (sınırlı, şemalı) yazar; worker'a iş bırakır. Kendi ağı: yalnız hedef host SSH portları. (S7) |
| `app` | Infrastructure Security: Overview/Servers/Images/Findings; Coverage yeni sınıflar. Hostun/imajın meta verisi her yerde Jinja autoescape + katı uzunluk limiti. |
| `watchdog` | Yeni heartbeat'ler: `mirror_osv`, `mirror_trivy`, `canary`, `image_pull`, `host_scan`. |
| compose | `trivy_db` (≈1.8 GB), `image_store` (OCI layout/tar, kota+temizlik), `executor` servisi, `egress-proxy` (**şu an yok**; allowlist için gerekli, V3-5). |

### 3.2 Migration planı (alembic 0010+, geriye uyumlu, ek sütun öncelikli)

Mevcut en son: `0009_manual_repo_onboarding`.

1. **0010 `ref` boyutu (R2):** `component_snapshots.ref`, `findings.ref`
   (`NOT NULL DEFAULT '<default>'` → mevcut satırlar değişmeden varsayılan dal
   sayılır); `findings` doğal anahtarı `(repo_id, ref, lockfile_path, purl,
   version, vuln_id)` olacak şekilde unique constraint yeniden kurulur.
   Yeni tablo `repo_refs(repo_id, ref, kind{branch|tag}, last_seen_sha, active)`.
2. **0011 `finding_sources.engine` (R1):** `engine` ('osv-scanner'|'trivy'),
   `raw_vulnerability_id` korunur; `Finding.confidence` ('single'|'both') +
   çelişki alanı (`engine_conflict` JSONB). Mevcut `finding_sources` satırları
   `engine='osv-scanner'` ile backfill.
3. **0012 `source_type` + genel varlık (D5/S6):** `findings.source_type`
   ('repo'|'image'|'host', varsayılan 'repo'), `findings.asset_key`. Yeni
   tablolar: `images(digest PK, ref_names, os_family, os_name, eosl, pulled_at,
   status)`, `image_components` (inventory), `image_instances(host_id, digest,
   first_seen, last_seen, running)`, `hosts`, `host_scans`, `host_packages`
   (her taramanın envanteri), `canary_runs`, `unresolved_refs`,
   `blind_spots`. **Tasarım kararı V3-2 başında sunulacak:** imaj bulgusu
   digest başına bir kez mi tutulup host/container'a join ile mi dağıtılacak
   (önerim, depolama/RESOLVED sadeliği), yoksa (host,digest) başına satır mı.
4. **0013 `scan_runs.run_type`** CHECK genişletilir (`trivy_*`, `image_scan`,
   `host_scan`, `canary`); `scan_runs.status` değişmez.
5. Backfill/geri alma: tüm adımlar `server_default` ile; downgrade yalnız yeni
   sütun/tablo siler. Üretim DB'sinde önce `tools/backup.py`, sonra `postgres-test`
   üzerinde `alembic upgrade head` provası (compose'ta zaten `migrate-test`).

### 3.3 Finding yaşam döngüsü kuralları (V3 için değişmeyenler)

`ingest_*` mantığı korunur: yalnız `status=='success'` + taze DB ile RESOLVED.
Eklenenler: imaj için **IMAGE_NOT_RUNNING** yalnız envanter toplama BAŞARILIYSA;
host/imaj sanity gate (§4.4); canary üretmezse sistem sağlığı alarmı.

---

## 4. Spike sonuçları (ayrıntı VERIFIED_FACTS V3-0 tablosunda)

### 4.1 R1 — ikinci motor (fixture)
Bkz. `docs/MATCHING_SPIKE.md` "V3-0 / R1". Kısaca: 147 ortak, OSV-yalnız 3
(RUSTSEC×2, MAL×1; hepsi CVE/GHSA'sız → **gerçek benzersiz**), Trivy-yalnız 4
(NSWG-ECO-516 + nokogiri×3, nokogiri'nin ikisi JRuby'ye özgü olabilir). Trivy
**tek motor olarak** repo SCA'da recall kazandırmıyor görünüyor; değeri
(a) çapraz doğrulama/confidence, (b) Hat A envanter boşluğunu (B4)
`--list-all-pkgs` ile kapatma, (c) imaj/host için zaten gerekli. **Karar,
gerçek repo ölçümünden sonra.** Union ölçüm aracı V3-1'de `tools/` altına
alınacak, insan-seçimli repo listesi için `--repos repos.txt` biçiminde.

### 4.2 D3 — imaj edinimi (daemon'suz)
- Araç: **crane v0.22.1** (`google/go-containerregistry`), tek statik ikili.
- `crane digest <ref>` → digest; `crane pull --format oci --platform
  linux/amd64 repo@sha256:… <dizin>` → **OCI layout dizini** (tar değil).
  Trivy `--input <dizin>` doğrudan okuyor (Linux, ağsız).
- Doğrulanan çekimler: alpine:3.12 (2.7 MB), debian:10-slim (27 MB), ubi8 (83 MB,
  `docker save` ile), ubuntu:20.04 (29 MB). Digest sabitli çekim çalışıyor.
- Ağ gerçeği: Docker Hub için 3 alan adı (VERIFIED_FACTS #6), aralıklı bağlantı
  sıfırlanması (#8) → **retry+backoff ve boyut/katman sayısı limiti zorunlu**
  (zip-bomb koruması: `trivy --max-image-size` var ama deneysel; ayrıca kendi
  limitimiz: çekim öncesi manifest toplam boyutu `crane manifest`/`config`
  ile hesaplanıp aşılırsa NOT_ASSESSED).
- **Açık:** kurumsal registry (Harbor/ACR/ECR/GHCR/GitLab) kimlik doğrulaması ve
  alan adı seti bilinmiyor → soru 1. `crane auth login` yerine pull-only
  token'ı dosyadan (`DOCKER_CONFIG`), orchestrator'a özel mount.
- `docker save` hosttan alma: varsayılan KAPALI, host başına opsiyon olarak
  tasarlanacak (açılmayacak) — tasarım V3-4'te.

### 4.3 D4/D5 — tarama ve envanter saklama
- Komut kalıbı (tüm bayraklar doğrulandı):
  `trivy image --input <layout|tar> --scanners vuln --skip-db-update
  --skip-java-db-update --skip-check-update --skip-vex-repo-update --offline-scan
  --disable-telemetry --skip-version-check --no-progress --cache-dir /db
  --cache-backend memory --format cyclonedx|json`.
- **Envanteri CycloneDX olarak sakla** (imaj başına ≈ 350 KB / 85 bileşen,
  debian 10): daha sonra `trivy sbom <dosya>` ile **imajı yeniden çekmeden**
  eşleştirme birebir aynı sonucu veriyor (67/67). Dikkat: SBOM'daki
  `supplier`/`licenses`/`hashes` alanları **güvenilmeyen metin** — UI'da escape,
  DB'ye almadan önce alan beyaz listesi (yalnız purl/name/version/os/özellikler).
- DB boyutu: Trivy DB ≈ **1.8 GB** (OSV'nin 8 ekosistemi ≈ 300 MB'a ek); `image_store`
  ve DB kotası kapasite planına girmeli.
- Secret/misconfig tarayıcıları kapalı: `--scanners vuln` ile JSON'da `Secrets`
  yok (doğrulandı). `--image-config-scanners` hiç verilmeyecek.

### 4.4 S3/S4 — host OS eşleştirme
**Yöntem seçimi (öneri): dpkg/rpm düz-metin envanteri → worker'da CycloneDX
SBOM üretimi → `trivy sbom`.** Ham rpmdb/dpkg ikilisi hiç ayrıştırılmıyor
(girdi güvenilmeyen düz metin, katı şema).

| Dağıtım (test girdisi) | Host-metin SBOM | Ground-truth (imaj taraması) | Sonuç |
|---|---|---|---|
| Debian 10 (kaynak paket **var**) | 67 | 67 | eşit |
| Debian 10 (kaynak paket **yok**) | 4 | 67 | **%94 kayıp** → `source:Package/Version` zorunlu |
| Ubuntu 20.04 | 2 | 2 | eşit |
| UBI 8.4 (RHEL türevi; content-set'li) | 1335 | 1335 | eşit |
| UBI 8.4 (content-set'siz) | 1335 | 1335 | eşit — ama UBI'ye özgü olabilir |

Önemli kısıtlar:
- **Gerçek host değil, imaj taklidi.** `uname -r`, kernel paketleri, repo
  yapılandırması, ESM/Pro, subscription durumu test edilmedi. Gerçek RHEL VM
  olmadan RHEL doğruluğu **iddia edilmiyor** (ASSUMPTIONS #15).
- Debian OS sürümü yalnız major (`10`) ile eşleşiyor; EOL `Metadata.OS.EOSL`'dan.
- Ubuntu 20.04'te yalnız 2 bulgu (EOSL): **ESM'ye bağlı düzeltmeler görünmez** →
  S4'teki "ESM'de PATCH_AVAILABLE gösterme" kuralı veriyle destekleniyor; Coverage
  EOL rozeti şart.
- RHEL durumları: `fixed`→PATCH_AVAILABLE; `affected`, `will_not_fix`,
  `under_investigation`, `end_of_life`→NO_FIX_YET (UBI'de 544+39+8+13 kayıt).
  Bu eşleme `core/finding_model.py`'e eklenecek (S4).
- **Vuls/OpenSCAP çapraz kontrolü** hâlâ lab VM'de yapılacak; bu spike'ta
  kullanılmadı.

### 4.5 S5 — Docker engine/containerd/runc (yalnız ön değerlendirme)
Bu spike'ta yapılmadı (3. parti repo paketleri distro DB'lerinde yok; Trivy bunları
`NOT_ASSESSED` sayacak). Öneri (onay bekler, V3-3'te spike): toplayıcı
`docker version`/`containerd --version`/`runc --version` çıktısını DEĞİL,
**paket sürümünü** (`dpkg-query`/`rpm -q`, Docker daemon'a bağlanmadan) alsın →
OSV `Go` ekosistemi (`github.com/docker/docker`, `github.com/containerd/containerd`,
`github.com/opencontainers/runc`) advisory'leriyle `trivy sbom`/`osv-scanner`
purl eşlemesi; **sürüm biçimi dönüşümü** (docker-ce `5:26.1.3-1~debian.12~bookworm`
→ Go modül sürümü `v26.1.3`) kendi başına hata kaynağı — spike konusu.

### 4.6 R4 — lockfile'sız manifest
Bkz. §5.

---

## 5. Onay bekleyen öneriler

1. **R4 kütüphanesi:** mevcut bağımlılık **`univers` 32.0.1**. Doğrulandı:
   `from_native` ile npm `^4.17.0` → `vers:npm/>=4.17.0|<5.0.0`, PyPI
   `>=2.0,<2.2.4` çevriliyor, `in` operatörü çalışıyor. **Kesişim operatörü yok.**
   Önerilen yaklaşım: advisory `affected` aralığı (OSV `events` → `vers`) ile
   manifest kısıtının sınır noktalarında (her iki aralığın tüm sınırları) çift
   üyelik denemesi; **kanıtlanamayan** (açık alt sınırlı `>1.0`, bilinmeyen
   ekosistem, ayrıştırılamayan kısıt) → POSSIBLY_AFFECTED değil **Needs Review +
   Coverage notu**. Yeni kütüphane önermiyorum (bağımlılık eklemeden). Onay:
   *univers + sınır-noktası kesişimi + belirsizse Needs Review* mü, yoksa
   *R4 yalnız Coverage* mı?
2. **Hat A envanter boşluğu (B4):** Trivy `--list-all-pkgs` ile pnpm/requirements
   vb. için envanter alınsın mı, yoksa mevcut ayrıştırıcılar mı genişletilsin
   (pnpm-lock YAML için bağımlılık gerekir — ASSUMPTIONS #6) mı?
3. **V3-1 kapsamına B1–B6 düzeltmeleri** (özellikle B1 KEV/EPSS bağlama, B2 PyPI
   ad normalizasyonu, B3 OSV tazelik kapısı): yeni özellik değil, recall/güven
   düzeltmesi. Önerim: **dahil**, çünkü R6 (görünüm politikası "KEV") ve R8
   (recall testleri) bunlar olmadan anlamsız.

---

## 6. Egress (V3 için yeni alan adları, ölçülmüş)

| Amaç | Alan adı (hepsi :443) |
|---|---|
| Trivy DB (birincil) | `mirror.gcr.io` |
| Trivy DB (yedek) | `ghcr.io`, `pkg-containers.githubusercontent.com` |
| Docker Hub imajları | `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` |
| (v2'den, değişmedi) | `api.github.com`, `osv-vulnerabilities.storage.googleapis.com`, `raw.githubusercontent.com`, `epss.empiricalsecurity.com` |
| Kurumsal registry | **bilinmiyor** (soru 1) |

Not: Trivy Java DB (`mirror.gcr.io/aquasec/trivy-java-db:1`) yalnız JAR içi
Maven taramasında gerekir; ilk fazda kapalı tutulacak (`--skip-java-db-update`).

---

## 7. Riskler ve açık noktalar

- Spike'ların hepsi **imaj/konteyner tabanlı**; gerçek host davranışı lab VM'lerle
  doğrulanana kadar S3 "çalışıyor" denemez.
- R1 kararı için gerçek repo verisi yok; fixture'da Trivy'nin net katkısı görülmedi.
- Trivy DB 1.8 GB + imaj depolama: kapasite/kota planı V3-2'de.
- Ağ: Docker Hub CDN bağlantı sıfırlamaları (kurum ağında farklı olabilir).
- Windows geliştirici makinesinde Trivy `--input` OCI sürücü-harfi hatası: testler
  Linux konteynerde çalıştırılmalı (CI/`test-runner` imajı).
- Spike betikleri oturum scratchpad'indeydi (kalıcı değil); V3-1'de `tools/`
  altına alınıp fixture'larla birlikte commitlenecek.

---

## 8. Görev listesi (durum)

- [x] V3-0 kod okuma + ID-öneki denetimi + hata envanteri (§2)
- [x] V3-0 spike: Trivy bayrakları/offline/telemetri bayrağı
- [x] V3-0 spike: R1 fixture union
- [ ] V3-0 R1 gerçek repo ölçümü (**kullanıcı seçimi bekleniyor**)
- [x] V3-0 spike: D3 imaj edinimi (crane), D4, D5
- [x] V3-0 spike: S3 Debian/Ubuntu/UBI taklidi
- [ ] V3-0 S3 gerçek RHEL/Debian/Ubuntu lab VM (**erişim bekleniyor**)
- [x] V3-0 R4 kütüphane değerlendirmesi (onay bekliyor)
- [x] V3-0 egress alan adı ölçümü
- [x] V3-1: R2–R8 + B1–B6 + hibrit Hat A (R1 ikinci motor eşleştirmesi HARİÇ: onay bekliyor). Ayrıntı: §9
- [x] V3-2: D1 + imaj hattı (D3–D6, repo kaynaklı base imajlar) — bkz. §10
- [ ] V3-3: S1–S7 lab VM → bir gerçek host
- [ ] V3-4: D2 sunucu imaj envanteri (erişim modeli seçimi: a/b/c)
- [ ] V3-5: egress raporu, THREAT_MODEL, RUNBOOK, LIMITATIONS, precision/recall

**D2 için erişim modeli (a/b/c) sunumu V3-4 başında yapılacak** (V3-0'da sorulması
gereken tek şey registry/yerel build, aşağıda).

---

## 9. V3-1 sonucu (2026-11-24)

| Madde | Durum | Kanıt |
|---|---|---|
| B1 KEV/EPSS bağlama | **Düzeltildi** | `core/enrichment.py`; CVE kimliği `aliases`'tan da aranır; `KEV_ADDED` olayı; mirror döngüsü sonunda tüm açık bulgular yeniden zenginleştirilir. `test_v3_recall_postgres.py` |
| B2 PyPI ad eşleşmesi | **Düzeltildi** + güvenlik ağı | `component_key()`; eşleşmeyen zafiyetli paket `scan_runs.details.unmatched_vulnerable_packages` + Coverage |
| B3 OSV tazelik kapısı + atomik mirror | **Düzeltildi** | `required_fresh_sources()`; geçersiz zip DB'yi ezmez; Coverage "Advisory kaynak tazeliği" |
| B4 Hat A boşluğu | **Hibrit**: pnpm-lock.yaml, requirements.txt, uv.lock → Trivy envanteri (izole worker'da doğrulandı) | `adapters/trivy.py`; pnpm yalnız-dev sınırı LIMITATIONS #26 |
| B5/R2 ek ref | **Yapıldı** (varsayılan KAPALI) | migration 0010, `orchestrator/refs.py`; `ref_check` job'u; ref-bazlı RESOLVED izolasyon testi |
| B6/R3 ayrı periyotlar | **Yapıldı** | mirror 24s / Hat B 6s / özet 24s / canary 24s; kaynak başına transaction; watchdog bayat-döngü alarmı |
| R4 manifest aralığı | **Yapıldı** (onaylı yöntem) | `univers` aralık-listesi kesişimi, belirsiz → Needs Review, asla VERIFIED; 26 birim + 6 entegrasyon testi |
| R5 kör nokta envanteri | **Yapıldı** | `orchestrator/blind_spots.py`; 8 kategori; Coverage'da |
| R6 görünüm politikası | **Yapıldı** (v2'de uygulanmamıştı → davranış değişikliği, LIMITATIONS #28) | gizlenen sayı + `?show=all` |
| R7 canary | **Yapıldı** | gerçek osv-scanner'la izole worker'da doğrulandı; DB yazımı savepoint'te geri alınır; CVE/GHSA öneksiz kimlik |
| R8 recall testleri | **Yapıldı**, iki-motor-birleşim fixture'ı hariç | GHSA-only/GO-/RUSTSEC-/MAL- (gerçek osv-scanner golden), ek-branch zafiyeti, `tools/engine_union.py` + fixture, Dependabot aracı V3 kapsamıyla güncellendi |
| R1 ikinci motor eşleştirmesi | **YAZILMADI (onay bekliyor)** | gerçek repo ölçümü yok; ölçüm aracı hazır |

**Deploy notu (üretim DB'si):** migration 0010 `findings.uq_findings_natural_key` kısıtını yeniden
kurar ve 3 tabloya sütun ekler (mevcut satırlar `@default`). Mevcut `deploy_postgres_data` hacmi
canlı veri içeriyor olabilir: önce `docker compose run --rm backup`, sonra güncelle. Worker imajı
yeniden build edilmeli (Trivy eklendi). Downgrade 0010→0009 test edildi.

**Test durumu:** `docker compose run --rm test-runner pytest tests -q` → **383 geçti** (v2 başlangıcı: 195 birim).

---

## 10. V3-2 sonucu (2026-11-24)

### 10.1 Tasarım kararları
- **İmaj bulguları `findings`'ten AYRI tablolarda, digest başına TEK KEZ.** (`images`, `image_findings`,
  `image_finding_events`, `repo_image_refs`; migration 0011.) Gerekçe: `findings` 14 dosyada ~107 yerde
  `repo_id`/`lockfile_path` varsayıyor (NOT NULL, doğal anahtar, RESOLVED mantığı); orada `source_type`
  açmak v2'nin repo bulgularında regresyon riski doğurur. Ayrı tablo: aynı digest bir kez taranır, sonuç
  o digest'i kullanan tüm repolara `repo_image_refs` ile dağıtılır (D5); aynı CVE farklı imajlarda ayrı satır.
  V3-4'te host kaynağı `image_instances` ile aynı digest'e bağlanacak.
- **İki aşamalı tarama:** `trivy image --input <layout> --scanners ""` → CycloneDX envanteri → temizle → DB'de sakla;
  eşleştirme HER ZAMAN `trivy sbom` ile (ilk tarama ve günlük yeniden eşleştirme aynı yol). İmaj içeriği
  envanterden hemen sonra silinir. `ImageConfig` (Env) hiçbir yolda okunmaz.
- **Sürümlü, salt-okunur Trivy DB** (`/trivy_db/v-<epoch>` + atomik `CURRENT`); iş kurulurken sürüm adı job'a yazılır.
- **Kullanılmayan digest:** ancak referans toplama başarılıysa `IMAGE_NOT_REFERENCED` ile RESOLVED
  (V3-4'te host kaynağı için `IMAGE_NOT_RUNNING`); referans dönünce REOPENED.
- **Bulgu üretimi `Status` eşlemesi:** fixed→PATCH_AVAILABLE; affected/fix_deferred/under_investigation/end_of_life→NO_FIX_YET;
  will_not_fix→WONT_FIX; bilinmeyen→FIX_UNKNOWN (tahmin yok).
- **A1 aksiyon grupları kaldırılmıştı (2026-11-11 kullanıcı kararı):** sayfa/komut ipucu geri getirilmedi; imaj başına
  "yeniden build ile kapanır / düzeltme yok" sayıları gösterilir. Kullanıcıya soruldu (rapor).

### 10.2 Yeni hata bulgusu: B7 staging çapraz konuşması (v2'den kalma)
Tek slotlu staging dizini birden çok orchestrator thread'inde (claim, Hat B, canary, ref_check, şimdi imaj döngüsü)
kilitsiz kullanılıyordu. Kilitsiz 8 eşzamanlı çağıranda 40/40 çağrı yanlış sonuç/hata aldı. Düzeltme:
`core/worker_protocol.STAGING_LOCK` + `@serialized_staging` (extraction, matching, secret_scan, worker_runner).
Varsayım: orchestrator tek süreç (ASSUMPTIONS #27).

### 10.3 Gerçek ikili / ağ ile doğrulananlar (VERIFIED_FACTS #16-22)
Docker Hub → crane → ağsız worker → Trivy → Postgres uçtan uca: debian:10-slim (67 bulgu: 8 yama var/25 WONT_FIX/34 NO_FIX_YET,
EOL), alpine:3.12, node:18-alpine (OS + `node-pkg` GHSA); izinsiz registry ağ çağrısı olmadan reddedildi; ikinci döngü
idempotent; referans düşünce IMAGE_NOT_REFERENCED, dönünce REOPENED; `/images` döngü sonunda boş. `trivy --download-db-only`
gerçek ikiliyle çalıştı (21 sn). Migration 0011 upgrade→downgrade→upgrade denendi.

### 10.4 Test durumu
`docker compose run --rm test-runner pytest tests -q` → **605 geçti** (V3-1 sonu: 383). Yeni: parser (49), adaptör/model (30),
registry+DB mirror (47), worker iş türleri (24), staging kilidi (2), imaj hattı entegrasyon (45), UI (16), orkestratör yapıştırma (6),
watchdog (+3).

### 10.5 Yapılmayanlar / açık
- Bildirim, dışa aktarma/API, manuel durum değişikliği imaj bulgularında YOK (LIMITATIONS #38).
- Kurumsal registry (kimlik, alan adı) gerçek ortamda DOĞRULANMADI: kullanıcı lab'ında test edecek (RUNBOOK §12).
- Büyük (>500 MB) imaj ve kurum ağı ölçümleri yok (PERF §7).
- Egress'in proxy ile ölçümü ve EGRESS_REPORT güncellemesi V3-5'te.

---

## 11. V3-3 sonucu (2026-11-24)

### 11.1 Mimari
`hosts` / `host_scans` / `host_findings` / `host_finding_events` (migration 0012; imaj bulgularıyla AYNI genel yaşam döngüsü kodu:
`core/image_model.ingest_asset_findings`). **Executor** yeni servis (`deploy/Dockerfile.executor`): SSH anahtarları yalnız burada;
ham toplayıcı çıktısını `host_scans.raw_output`a yazar, YORUMLAMAZ. **Orchestrator** ayrıştırır (`orchestrator/hosts.py`): katı parser →
kernel filtresi → 3. parti dışlama → CycloneDX SBOM → worker `trivy_sbom_match` → bulgular; SBOM host başına son 3 tarama saklanır,
yeni DB gelince SSH'siz yeniden eşleştirilir. Kill-switch `settings` tablosunda; executor her döngüde ve bağlantıdan önce okur.

### 11.2 Gerçek bileşenlerle doğrulananlar
Gerçek toplayıcı çıktısı + üretim kod yolu + gerçek Trivy = imaj ground-truth'u (Debian 67/67, Ubuntu 2/2, UBI 1335/1335).
Gerçek OpenSSH sshd (Ubuntu 20.04) uçtan uca: forced command istenen komutu çalıştırmadı; pinli yanlış host anahtarı, yetkisiz anahtar, eksik anahtar,
kill-switch doğru davrandı; ardından ham çıktı → orchestrator → gerçek worker/Trivy → host bulguları. Detay: VERIFIED_FACTS #23-28.

### 11.3 Testlerin yakaladığı gerçek hatalar (düzeltildi)
(1) `process_collected` host'un OS'unu gate'ten ÖNCE güncelliyordu → "OS ailesi değişti" kontrolü hiç tetiklenemezdi.
(2) Maintainer-alan adı ile 3. parti sınıflaması gerçek Debian'da %12 yanlış pozitif (reddedildi).

### 11.4 S5 (Docker engine/containerd/runc) — ÖNERİ, onay bekliyor
Mekanik eşleme çalışıyor (VERIFIED_FACTS #28); **hassasiyet doğrulanmadı**. Öneri: `docker-ce` → `github.com/docker/docker`,
`containerd.io` → `github.com/containerd/containerd` (paket sürümünden epoch/`-N~distro` atılır; `v` öneki sonucu değiştirmiyor),
OSV Go DB + osv-scanner (V2 yolu) ile; `containerd.io` içine gömülü **runc sürümü paket meta verisinden bilinemez** (çalıştırıp `--version` almak
"hostta üçüncü taraf ikili çalıştırma" olur, kapsam dışı) → gömülü runc NOT_ASSESSED. Hassasiyet için lab'da bilinen sürümlü bir docker-ce hostu
gerekir. Onay verilirse: `core/host_collector.py`'ye modül eşleme tablosu + `orchestrator/hosts.py`'ye ek osv eşleştirme adımı (~1 gün).

### 11.5 Test durumu
`docker compose run --rm test-runner pytest tests -q` → **761 geçti** (V3-2 sonu: 605).

### 11.6 Yapılmayanlar / açık
Gerçek RHEL / Debian / Ubuntu lab VM'lerinde ölçüm (kullanıcı lab'ında yapılacak); Vuls/OpenSCAP çapraz kontrolü; S5 uygulaması (onay);
bir gerçek hostta pilot (kullanıcı onayı + SOC bildirimi); bildirim/dışa aktarma.

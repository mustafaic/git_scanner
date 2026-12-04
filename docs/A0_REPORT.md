# A0 Report — Gap Analysis, Fit Plan, Migration Plan

Tarih: 2026-11-30 / 2026-12-01. Kapsam: yeni v3 şartnamesi, aşama **A0** (analiz + spike). Ürün kodu
**değişmedi**; yalnız `docs/`. Spike girdileri herkese açık imajlar/sentetik veri; şirket verisi kullanılmadı.

Ek belgeler: [MATCHING_SPIKE.md](MATCHING_SPIKE.md) "A0", [IMAGE_SPIKE.md](IMAGE_SPIKE.md),
[VERIFIED_FACTS.md](VERIFIED_FACTS.md) "A0", [ASSUMPTIONS.md](ASSUMPTIONS.md) #32+.
[V3_ANALYSIS.md](V3_ANALYSIS.md) önceki v3 görevinin kaydıdır; çeliştiği yerde bu belge geçerlidir.

## 1. Summary

- Önceki v3 görevi bu repoda büyük ölçüde uygulanmış (V3-0…V3-3, commit'li): imaj hattı (yalnız repo
  kaynaklı), host hattı, executor, collector v1, Coverage/blast radius. Yeni şartname **delta** olarak uygulanmalı.
- Taban test durumu: **761 passed** (`test-runner` + `postgres-test`).
- **6 hata repro ile doğrulandı** (§2). İkisi şartnamenin "yanlış RESOLVED yok" kuralını ihlal ediyor.
- Trivy ve Grype aynı envanterde ciddi farklı sonuç veriyor (Ubuntu 20.04: 2 vs 309). Birleşim önerisi onay bekliyor.
- "Image ID / RepoDigests" varsayımı runtime'a göre değişiyor; `RepoDigests` boşluğu LOCAL_BUILD göstergesi **değil**.

## 2. Confirmed defects

Yöntem: scratchpad'de geçici pytest; her test hatalı davranışı assert etti, **6/6 geçti**. A1'de ters
assert ile kalıcı regresyon testine dönüşecek. Host ve imaj taraması varsayılan KAPALI; canlı etkisi
ancak açıldıysa vardır.

| # | Önem | Yer | Davranış | Düzeltme (A1) |
|---|---|---|---|---|
| D1 | **Kritik** | `orchestrator/hosts.py:67-73` | Paket sayısı çökünce 1. tarama `partial`; **2. tarama aynı çökmüş değeri taban alır** → `success` → bulgular RESOLVED | Taban yalnız son `success` tarama. Meşru büyük değişim: admin "yeni tabanı kabul et" (audit) |
| D2 | **Kritik** | `orchestrator/hosts.py:97-98` | `host.os_id` kapıdan önce yazılıyor; OS ailesi değişen **2. tarama** geçer → eski bulgular RESOLVED | D1 ile aynı: OS son `success` taramadan okunur |
| D3 | Yüksek | `executor/main.py:95` | Çıktıda NUL → Postgres `DataError`; `last_collect_at` yazılmaz → host her 30 sn yeniden "due" (SSH döngüsü, audit sonucu kayıp) | Ham veri `bytea`; NUL/UTF-8 reddi `collect_failed` olarak kaydedilir; host başına hata izolasyonu |
| D4 | Yüksek | `executor/ssh.py:136-153` | `capture_output=True`: limit, çıktının **tamamı belleğe alındıktan sonra** kontrol ediliyor (300 MB sahte çıktı → +601 MB RSS) | Akışlı okuma, limit aşımında süreci sonlandır; stderr de sınırlı |
| D5 | Orta | `core/host_collector.py:192-193` | `gpg-pubkey` satırı "geçersiz" sayılıyor (UBI 8/9'da 2'şer); >25 anahtarlı host'ta tüm envanter reddedilir | `_NOT_INSTALLED` gibi atla |
| D6 | **Yüksek (veri çıkışı)** | `core/image_refs_parser.py:99-100,248-276` | `build:` + `image: internal-billing-api:dev` → `docker.io/library/internal-billing-api:dev`; imaj taraması açıksa **yerel imaj adı Docker Hub'a gider** | `build:` olan servis → `LOCAL_BUILD`, ağ çağrısı yok; allowlist varsayılanı boş (onaya kadar) |

`docs/THREAT_MODEL.md` S7-5 (NUL reddi) ve S7-6 (paket çöküşü) iddiaları D3/D1 nedeniyle şu an tam doğru değil.

## 3. Gap analysis

Durum: ✅ var · 🟡 kısmi · ❌ yok · ⚠️ şartname ile çelişiyor (karar gerekli).

| Şartname | Durum | Not |
|---|---|---|
| §1 `source_type` = host/image, mevcut `Finding` yeniden kullanımı | ⚠️ | Ayrı tablolar: `image_findings`, `host_findings` (+events). §6 K1 |
| §1 ID öneki filtresi yasağı | ✅ | §4 |
| §1 KEV/EPSS, blast radius, RBAC, audit | ✅ | image/host dahil |
| §1 Bildirimler (image/host) | ❌ | `core/notifications.py` yalnız repo |
| §1 A1 aksiyon grupları | ⚠️ | 2026-11-11'de kullanıcı kararıyla kaldırıldı. §6 K2 |
| §1 egress-proxy "yeniden kullanılır" | ⚠️ | **Mevcut değil**; orchestrator doğrudan internete çıkıyor |
| §0.4 Telemetri/güncelleme kapalı | ✅ | Trivy; Grype eklenirse env ile (kanıt: MATCHING_SPIKE) |
| §2 nice/ionice/timeout, SIGTERM | ❌ | collector v1'de yok; uzak tarafta zaman aşımı yok |
| §2 Günde en fazla 1 toplama | ❌ | `scan_frequency_hours` ≥1; geçici hatada saatlik; "şimdi tara" aşar |
| §2 Concurrency 2 | ✅ | |
| §2 Jitter, bakım penceresi | ❌ | |
| §2 Kill-switch "anında" | 🟡 | Yeni bağlantıyı keser; süren oturum ≤90 sn devam eder |
| §3 Executor ağı yalnız SSH | ❌ | Executor container'ından `example.com:443` **bağlandı** |
| §3 Kısıtlı DB rolü, `raw_collections` | ❌ | Ana `POSTGRES_USER` ile bağlanıyor; ham çıktı `host_scans.raw_output` |
| §3 Worker izolasyonu | ✅ | `network_mode: none`, ro, cap_drop |
| §3 Podman | ❌ | `runtime` alanı yok |
| D1 Dockerfile/compose, UNRESOLVED_REF | 🟡 | D6 hatası; "yaklaşık/kesin" ayrımı yok |
| D2 Çalışan imaj envanteri | ❌ | Erişim modeli artık şartnamede sabit: wrapper + sudoers |
| D3 Digest ile çekim, boyut limiti | ✅ | crane, TOO_LARGE, katman limiti |
| D3 LOCAL_BUILD | ❌ | IMAGE_SPIKE §3 |
| D3 Public registry onayı | ⚠️ | Varsayılan allowlist `docker.io`; onay alınmadı |
| D3 `docker save` opsiyonu (kapalı) | ❌ | |
| D4 Yalnız vuln, offline | ✅ | |
| D5 Digest dedup, SBOM, günlük yeniden eşleştirme | ✅ | 7 imajda parite doğrulandı |
| D5 `image_instances`, IMAGE_NOT_RUNNING | ❌ | `IMAGE_NOT_REFERENCED` var; `reconcile` `collection_ok=True` sabit |
| D5 Aksiyon "base X→Y" | ❌ | K2'ye bağlı |
| D6 Kota, temizlik | ✅ | LRU yerine yaş tabanlı saklama |
| S1 Server inventory | 🟡 | `runtime`, `maintenance_window` yok |
| S2 Collector | 🟡 | v1: runtime sürümü, wrapper, kurulum betiği, checksum yok |
| S3 Adapter + Trivy/Grype karşılaştırma | 🟡 | Karşılaştırma bu aşamada yapıldı; Grype adapter yok |
| S4 Backport, çalışan kernel, NO_FIX_YET, ESM | 🟡 | ESM yalnız sentetik; gerçek host yok |
| S4 EOL tablosu, `EOL_UNKNOWN` | ❌ | Yalnız Trivy `EOSL` |
| S4 3. parti NOT_ASSESSED | 🟡 | Sezgisel liste |
| S5 docker-ce/containerd/runc | ❌ | Spike var, onay bekliyor |
| S6 Anahtar `(host, vuln, source_package)` | ❌ | Şu an `(host, binary purl, version, vuln)` → aynı CVE binary başına tekrar |
| S6 Sanity gate | 🟡 | D1, D2 |
| S6 Envanter saklama, SSH'siz sorgu | ✅ | host başına son 3 SBOM |
| S7 Key izolasyonu, pinli host key, parola yok, audit | ✅ | asyncssh yerine OpenSSH istemcisi + thread pool |
| RHEL kapısı `rhel_validated=false` | ❌ | RHEL sonuçları etiketsiz üretiliyor |
| §6 UI: Overview/Servers/Images/Findings | ✅ | Coverage'da collector sürümü eski / EOL_UNKNOWN / LOCAL_BUILD yok |
| A1 Kuru envanter, INVENTORY_REPORT | ❌ | |
| A5 IMPACT_REPORT | ❌ | |

## 4. Advisory ID prefix filter scan

`app, core, adapters, orchestrator, executor, worker, watchdog, tools` (`*.py, *.html, *.js`) tarandı.
**Filtre yok.** Önek bilen kod yalnız:
- `core/lockfile_parser.py` `display_vulnerability_id`: gösterim (CVE alias varsa onu gösterir).
- `core/enrichment.py`: KEV/EPSS doğası gereği CVE ile; alias'lar da aranıyor.
- `core/dependabot_compare.py`: kimlik kümesi kesişimi / önek dağılımı raporu.
- `orchestrator/mirror.py`: KEV/EPSS tabloları.

Düzeltme isteği yok. Birleşim eklenirse dikkat: npm'de Trivy `CVE-`, Grype `GHSA-` kimliği veriyor;
tekilleştirme alias eşlemesiyle yapılmalı.

## 5. Fit plan and migration plan

### 5.1 Fit

- **Findings (öneri):** ayrı tablolar kalsın; `source_type` sütunlu salt-okunur birleşik görünüm
  (bildirim, dışa aktarma, liste). Gerekçe: `findings` doğal anahtarı ve RESOLVED mantığı
  `repo_id`/`lockfile_path` varsayıyor.
- **Executor:** `collection_jobs` (orchestrator yazar, hedef bağlantı bilgisinin kopyası) →
  executor → `raw_collections` (`bytea`). DB rolü: kendi job'unu okur/durum günceller,
  `raw_collections` INSERT, audit/heartbeat yalnız `SECURITY DEFINER` fonksiyonla, kill-switch görünümle.
  Diğer servisler de superuser olmayan rollere taşınır.
- **Network:** executor ↔ postgres `internal` ağ + ayrı SSH ağı; hedef kısıtı host firewall
  (`DOCKER-USER`) + RUNBOOK. Orchestrator yalnız egress-proxy üzerinden (allowlist ops config).
- **Image identity:** platform manifest digest + index digest + config digest (IMAGE_SPIKE §2).
- **Matcher:** adapter arayüzü; birleşim onaylanırsa SBOM lehçe dönüştürücü (purl `upstream`) +
  alias tekilleştirme + kaynak motor alanı.

### 5.2 Migrations (head: `0012`)

| Rev | İçerik | Aşama |
|---|---|---|
| 0013 | `collection_jobs`, `raw_collections`, DB rolleri/GRANT, `host_scans.raw_output` kaldırma | A1 |
| 0014 | `hosts`: `runtime`, `maintenance_window`, `collector_version`, `baseline_scan_id`; kuru-envanter alanları | A1 |
| 0015 | `image_instances(host_id, container_name, image_id, digest, runtime, first/last_seen, running)`; `images`: `index_digest`, `config_digest`, kaynak | A2 |
| 0016 | `host_findings`: `source_package`, yeni anahtar `(host_id, canonical_vulnerability_id, source_package)`; mevcut satırlar birleştirilir, olaylar korunur | A3 |
| 0017 | (onaylanırsa) `engines` / çelişki alanı | A3 |
| 0018 | birleşik findings görünümü + yeni bildirim olay tipleri | A4 |

Her rev: downgrade yazılır, `postgres-test` üzerinde up→down→up; canlı DB'de önce `tools/backup.py`.
`rhel_validated` DB'de değil ops config'te (env), varsayılan `false`.

## 6. Decisions needed

| # | Karar | Öneri | Onaysız davranış |
|---|---|---|---|
| K1 | `Finding` birleştirme vs ayrı tablo + görünüm | Ayrı + görünüm | Öneri uygulanır |
| K2 | A1 aksiyon grupları (kaldırılmıştı) | Yalnız image/host için "X→Y N bulgu kapatır" metni; komut satırı yok | Eklenmez |
| K3 | egress-proxy yeni servis olarak eklensin | Evet, A1 | Öneri uygulanır |
| K4 | Trivy + Grype birleşimi (host + imaj OS paketleri) | Evet; precision lab'da ölçülmeli | **Eklenmez** |
| K5 | S5 docker-ce/containerd → OSV Go | Lab hassasiyet ölçümü sonrası | **Eklenmez** |

## 7. Stage plan and task list

- [x] A0 kod okuma, şema/kuyruk/worker/UI incelemesi
- [x] A0 ID öneki taraması
- [x] A0 spike: Trivy/Grype offline, qualifier matrisi, SBOM yeniden eşleştirme
- [x] A0 spike: runtime format şablonları (Docker 24/26/29, Podman 6), digest eşlemesi
- [x] A0 spike: `dpkg-query`/`rpm -qa` yan etkisi; rate limit
- [x] A0 hata repro (6/6), executor egress denemesi
- [x] A0 çalıştır/doğrula: 761 test geçti
- [ ] A1: D1–D6 düzeltme + regresyon testleri; DB rolleri; `raw_collections`; ağ izolasyonu + egress-proxy;
  collector v2 (nice/ionice/timeout, runtime, wrapper, kurulum betiği, checksum); günlük limit, jitter,
  pencere; kuru envanter → `INVENTORY_REPORT.md`; doğrula
- [ ] A2: `image_instances`, kimlik eşleme, LOCAL_BUILD, IMAGE_NOT_RUNNING, fan-out, `docker save` (kapalı); doğrula
- [ ] A3: `source_package` anahtarı, RHEL kapısı, EOL tablosu/`EOL_UNKNOWN`, (K4/K5 onaylıysa); doğrula
- [ ] A4: UI, bildirim, dışa aktarma; doğrula
- [ ] A5: pilot, IMPACT/EGRESS raporu, THREAT_MODEL, RUNBOOK, LIMITATIONS, precision/recall; doğrula

## 8. Not verified

Gerçek host (hepsi konteyner); abonelikli RHEL / content-set / EUS; Ubuntu Pro/ESM; rootless Podman;
Docker 27/28 alanları; `dnf` işlemi sürerken `rpm -qa` kilit davranışı; EL10; arm64; Docker Hub kota
tüketimi (sayaç ölçümde değişmedi); kurum registry'si; tek motorun bulduğu kayıtların doğruluğu
(precision); host etkisi (load/iowait); skopeo/oras (yeniden değerlendirilmedi, crane korunuyor).

> A0 sonrasi: D1-D6 A1'de duzeltildi; A0'da kacirilan D7 (SSH anahtari paylasimi) icin bkz. [A1_REPORT.md](A1_REPORT.md).

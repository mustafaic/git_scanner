# VERIFIED_FACTS.md

> Kanıt sütunlarında adı geçen spike / ölçüm raporları (MATCHING_SPIKE, IMAGE_SPIKE, ACCURACY, PERF, A0–A5 raporları) 2026-12-09'da depodan kaldırıldı; git geçmişinde duruyor: `git show 6ebdab0:docs/<AD>.md`.

Bu belge master_prompt.md kural 2'nin gereğidir: belgedeki araç bayrakları,
API uç noktaları ve şemalar hafızadan yazılmış ve doğrulanmamıştı. Aşağıdaki
her madde **resmi kaynaktan** (WebSearch/WebFetch ile) doğrulanmıştır;
doğrulanamayan veya kısmi doğrulanan noktalar `docs/ASSUMPTIONS.md`'dedir.

Doğrulama tarihi (hepsi için): **2026-11-08**.

---

## OSV-Scanner

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | `--offline` flag'i önceden indirilmiş yerel DB'ye karşı tarar; proje/bağımlılık bilgisini hiçbir yere göndermez. | **VERIFIED** | https://google.github.io/osv-scanner/usage/offline-mode/ |
| 2 | Offline DB konumu `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` ortam değişkeniyle belirlenir; DB'yi indirmek/güncellemek için **ayrı** `--download-offline-databases` flag'i gerekir (bu adımda ağ çağrısı olur, ayrı tutulmalı). | **VERIFIED** | aynı kaynak |
| 3 | Manuel DB indirme kaynağı: `gs://osv-vulnerabilities` GCS bucket, `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`. | **VERIFIED** | aynı kaynak |
| 4 | SPDX ve CycloneDX SBOM girdisi PURL üzerinden destekleniyor, format dosya adı/içerikten otomatik algılanıyor. | **VERIFIED** | https://google.github.io/osv-scanner/usage/scan-source |
| 5 | `--format json` ile sonuçlar stdout'a JSON yazılır (diğer çıktı stderr'e gider); `sarif`, `spdx-2-3`, `cyclonedx-1-5` formatları da var. | **VERIFIED (üst seviye şema)** | https://google.github.io/osv-scanner/output/ |
| 6 | **KRİTİK — master_prompt.md'nin varsayımını doğruluyor:** OSV-Scanner **varsayılan modda ÇEVRİMİÇİDİR**. Paket adı, sürüm, ekosistem ve dosya hash'lerini osv.dev API'sine ve (bağımlılık çözümleme/lisans/container tarama için) deps.dev API'sine gönderir. "Zero telemetry" iddiası (analitik toplanmıyor) bu API sorgularından **ayrı** bir şeydir — paket/sürüm verisi yine de dışarı çıkar. | **VERIFIED, KRİTİK** | https://github.com/google/osv-scanner/discussions/887 ; https://google.github.io/osv-scanner/usage/offline-mode/ |
| 7 | **Sonuç:** Ürünümüzde OSV-Scanner **her çalıştırmada `--offline` + önceden indirilmiş DB** ile çalıştırılmalı; `--download-offline-databases` çalıştırma anında DEĞİL, orchestrator'ın ayrı mirror-sync adımında (egress-proxy üzerinden, bölüm 3.3) kullanılmalı. | **KARAR (tasarım sonucu, doğrulanmış girdilere dayanır)** | — |
| 8 | **DÜZELTME:** OSV-Scanner'ın resmi desteklenen lockfile tablosunda Go ekosistemi için **`go.mod`** kullanılır, **`go.sum` değil** (Go modüllerinde go.mod zaten tam/pinli sürüm içerir; go.sum salt checksum dosyasıdır). Diğer tam liste: Rust→Cargo.lock, Ruby→Gemfile.lock+gems.locked, PHP→composer.lock, .NET→packages.lock.json/packages.config/deps.json, Java→gradle.lockfile/buildscript-gradle.lockfile/pom.xml/verification-metadata.xml, Python→Pipfile.lock/poetry.lock/requirements.txt/pdm.lock/pylock.toml/uv.lock, JS→package-lock.json/yarn.lock/pnpm-lock.yaml/bun.lock. | **VERIFIED, DÜZELTME UYGULANDI** (`tools/inventory.py` güncellendi) | https://google.github.io/osv-scanner/supported-languages-and-lockfiles/ |
| 9 | SBOM girdisi ile `--offline` modunun birlikte kullanılabildiğine dair resmi dokümanda açık bir doğrulama **bulunamadı** (offline-mode sayfası SBOM'dan bahsetmiyor). | **COULD_NOT_VERIFY** → bkz. ASSUMPTIONS.md | https://google.github.io/osv-scanner/usage/offline-mode/ |

## Gitleaks

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | `--redact[=percent]`: değersiz verilirse **%100** (tam maskeleme); `--redact=20` gibi kısmi oran da mümkün. | **VERIFIED** | https://github.com/gitleaks/gitleaks |
| 2 | Rapor formatları: `json, csv, junit, sarif` (+ `--report-template`). JSON alanları: `Fingerprint, Secret, File, Line, RuleID, Commit, Author, Email, Date, Message, Entropy, Tags, Match`. Redaction kapalıyken ham secret **`Secret`** alanında düz metin durur. | **VERIFIED** | aynı kaynak |
| 3 | Commit aralığı taraması: `--log-opts` ile `git log -p` sözdizimi (örn. `gitleaks git -v --log-opts="--all commitA..commitB" <repo>`). | **VERIFIED** | aynı kaynak |
| 4 | Varsayılan kural seti binary'ye **gömülü**; öncelik sırası: `--config` > `GITLEAKS_CONFIG` env > `GITLEAKS_CONFIG_TOML` > hedef yolda `.gitleaks.toml` > gömülü varsayılan. Hiçbir online fetch yok. | **VERIFIED** | aynı kaynak |
| 5 | **KRİTİK — master_prompt.md 4.4 ile ÇELİŞİYOR:** Fingerprint = `commitSHA:dosyaYolu:ruleID:satırNumarası`. **Satır numarası değişirse fingerprint DEĞİŞİR** (master_prompt.md'nin "fingerprint kararlı olmalı, satır kayınca yeni bulgu doğmasın" beklentisiyle uyumsuz). | **VERIFIED, ÇATIŞMA — kullanıcı kararı gerekir** | aynı kaynak |
| 6 | Ek mekanizmalar: `gitleaks:allow` satır-içi yorum ile ignore; `.gitleaksignore` (fingerprint listesiyle, v8.10.0+ deneysel); `--baseline-path` ile önceki rapora göre sadece yeni bulgular. | **VERIFIED** | aynı kaynak |
| 7 | Gitleaks'in varsayılan olarak herhangi bir ağ çağrısı/telemetri yaptığına dair resmi bir ifade **bulunamadı** (README'de konu geçmiyor); mimari olarak yerel `git log` çıktısını parse ediyor, tasarım gereği ağ bağımlılığı yok gibi görünüyor ama vendor'dan açık "telemetri yoktur" beyanı yok. | **COULD_NOT_VERIFY (dolaylı kanıt var)** → bkz. ASSUMPTIONS.md | — |

## GitHub REST / GraphQL API

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | `GET /repos/{owner}/{repo}/git/trees/{tree_sha}` — `tree_sha` parametresi **doğrudan branch/tag adı kabul eder**; önce commit/tree SHA'sına çözmek gerekmez. | **VERIFIED** | https://docs.github.com/en/rest/git/trees |
| 2 | `recursive=1` sorgusunda `truncated: true`, **100.000 girdi** veya **7 MB** toplam boyut aşıldığında döner. | **VERIFIED** | aynı kaynak |
| 3 | Git Blobs API (`/git/blobs/{file_sha}`) **100 MB**'a kadar blob destekler (encoding `utf-8` veya `base64`). Contents API: dosya ≤1 MB ise tam destek; 1 MB–100 MB arası `Accept: application/vnd.github.raw` header'ı gerekir (limit eskiden 1MB'dı, 2022-05-03'te 100MB'a çıkarıldı). | **VERIFIED** | https://docs.github.com/en/rest/repos/contents ; https://github.blog/changelog/2022-05-03-increased-file-size-limit-when-retrieving-file-contents-via-rest-api/ |
| 3b | **Tasarım sonucu:** `tools/inventory.py` artık Contents API değil, **Blobs API** kullanıyor (tree yanıtındaki `sha` alanı üzerinden) — 1MB/100MB Accept-header ayrımıyla uğraşmadan tek, tutarlı bir yol. Bu, master_prompt.md 3.2.4'teki "Blobs API ile indirilir, tam klon gerekmez" tasarımıyla da uyumlu. | **KARAR** | — |
| 4 | GraphQL rate limit: Kullanıcı/PAT 5.000 point/saat; GitHub App installation (Enterprise Cloud dışı) 5.000 + 20'den fazla repo için repo başına +50 point/saat; Enterprise Cloud org/enterprise altı 10.000 point/saat; üst sınır 12.500 point/saat; ikincil limit dakikada 2.000 point. | **VERIFIED (genel limitler)** | https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api |
| 4b | Basit bir `repository(owner,name){defaultBranchRef{target{oid}}}` sorgusunun tam point maliyeti (query alanına göre değişir) resmi tablo olarak **bulunamadı** — gerçek org ile Aşama 1/2'de ölçülmesi gerekiyor. | **COULD_NOT_VERIFY** → bkz. ASSUMPTIONS.md | — |
| 5 | `X-Hub-Signature-256`: webhook secret ile **ham (raw) request body** üzerinden HMAC-SHA256; `sha256=<hex>` formatında. Secret tanımlı değilse header hiç gönderilmez. Sabit-zamanlı karşılaştırma şart; body'nin JSON-parse EDİLMEMİŞ ham hali kullanılmalı. | **VERIFIED** | https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries |
| 6 | `X-GitHub-Delivery`: her delivery için benzersiz kimlik; **yeniden gönderimde (redelivery) orijinal delivery ID korunur** → tekrar/idempotency kontrolü için kullanılabilir (imza doğrulamasının yerine geçmez). | **VERIFIED** | aynı kaynak |
| 7 | `GET https://api.github.com/meta` içindeki `hooks` alanı webhook teslimat IP aralıklarını listeler; bu aralıklar **değişebilir** (2026-10-29'da yeni CIDR'ler eklendi) → statik tek-seferlik firewall allowlist yerine **periyodik yenileme prosedürü** gerekir. | **VERIFIED — RUNBOOK'a eklenmeli** | https://github.blog/changelog/2026-10-29-webhook-ip-ranges-added-to-the-meta-api/ ; https://docs.github.com/en/webhooks/using-webhooks/delivering-webhooks-to-private-systems |
| 8 | GHES: REST taban yolu `https://<HOST>/api/v3`; GraphQL taban yolu `https://<HOST>/api/graphql`. Webhook imza/header mekanizması (X-Hub-Signature-256, X-GitHub-Delivery) GHES'te de **aynı**. | **VERIFIED (REST/GraphQL path)**, webhook mekanizması eşitliği dolaylı kanıtla **VERIFIED** | resmi GraphQL guide: https://docs.github.com/en/graphql/guides/forming-calls-with-graphql |
| 9 | GHES'in kendi `/meta` endpoint'inin IP aralığı davranışının GitHub.com'dan farklı olup olmadığı net değil (genelde ilgisiz, çünkü GHES kurumun kendi ağında). | **COULD_NOT_VERIFY** → bkz. ASSUMPTIONS.md | — |
| 10 | GitHub App minimum izinler: `GET /orgs/{org}/repos` (private dahil) → **Metadata: Read-only** yeterli (Administration GEREKMEZ). `git/trees` + `git/blobs` → **Contents: Read-only**. Dependabot alert okuma → ayrı, özel **"Dependabot alerts: Read-only"** izni. | **VERIFIED** | https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps |

---

## GitHub App auth / discovery (Aşama 1 için doğrulandı, 2026-11-08)

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | JWT zorunlu alanlar: `iss` (App ID veya Client ID), `iat`, `exp`, header `alg: RS256`. Maksimum `exp` penceresi **şu andan 10 dakika** ileri. Saat kayması için önerilen: `iat`'ı **60 saniye geçmişe** ayarla. | **VERIFIED** | https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app |
| 2 | JWT ile çağrıda `Authorization: Bearer <jwt>` kullanılır. | **VERIFIED** | aynı kaynak |
| 3 | `POST /app/installations/{installation_id}/access_tokens` — JWT ile çağrılır, installation access token döner; token **1 saat sonra expire olur**; `permissions` belirtilmezse App'e tanınan tüm izinler token'a geçer (App'in izin kümesini aşamaz). | **VERIFIED** | https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/ |
| 4 | `GET /installation/repositories` — **installation access token** ile (JWT ile DEĞİL) çağrılır; yanıt `{total_count, repositories[], repository_selection}`; `per_page` (max 100, varsayılan 30), `page` ile sayfalanır. | **VERIFIED** | https://docs.github.com/en/rest/apps/installations |
| 5 | `X-GitHub-Api-Version` header değeri: kararlı/sabit sürüm string'i `2022-11-28` (GitHub REST API versiyonlama şeması nadiren değişir; bir dokümantasyon sayfasında dinamik/o-günkü tarih gösterimi görüldü ama bu muhtemelen sayfanın örnek-render kusuru, resmi versiyonlama dokümanında `2022-11-28` güncel sürüm olarak teyit edilmişti — bkz. yukarıdaki GitHub API tablosu madde 8). | **VERIFIED (ana tabloyla çapraz kontrol)** | https://docs.github.com/en/rest/about-the-rest-api/api-versions |

## Aşama 2: OSV-Scanner exit kodları, ekosistem string'leri, KEV/EPSS/univers/cvss

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | **KRİTİK, AMPİRİK KEŞİF (2026-11-08):** OSV-Scanner **sadece zafiyetli paketleri raporlar**; zafiyeti olmayan bir paket için `results` dizisi **tamamen boş** döner (hatta `--format cyclonedx-1-5` SBOM export modunda bile, "totally-fake-nonexistent-pkg" fixture'ıyla test edildi: `components: []`). Bu nedenle OSV-Scanner Hat A'nın envanter kaynağı olarak **kullanılamaz** — ayrı bir lockfile parser (`core/lockfile_parser.py`) yazıldı (kural 3'e aykırı değil: sürüm-aralığı karşılaştırması yapmıyor, sadece ad/sürüm okuyor). | **AMPİRİK DOĞRULANDI** (gerçek binary ile 2 ayrı fixture testi) | — |
| 2 | OSV-Scanner exit kodları: **0** = başarılı, zafiyet yok; **1** = başarılı, zafiyet bulundu; diğer (örn. **127**) = çalışma/parse hatası (malformed lockfile ile test edildi). | **AMPİRİK DOĞRULANDI** | — |
| 3 | OSV schema ekosistem string'leri (case-sensitive): `npm`, `PyPI`, `Go`, `crates.io`, `Packagist`, `Maven`, `NuGet`, `RubyGems`. `core/lockfile_parser.py` bu string'lere göre güncellendi (Hat A/Hat B korelasyonu birebir eşleşmeye dayanıyor). | **VERIFIED** | https://ossf.github.io/osv-schema/ |
| 4 | CISA KEV toplu JSON feed: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (auth gerekmez). Doğrudan WebFetch 403 döndü (muhtemelen WAF/bot koruması, User-Agent header ile `curl`/`httpx` ile denenmeli); alternatif: `github.com/cisagov/kev-data` mirror. Şema: `catalogVersion, dateReleased, count, vulnerabilities[]`; her girdi: `cveID, vendorProject, product, vulnerabilityName, dateAdded, ...`. | **VERIFIED** | cisa.gov feeds sayfası, github.com/cisagov/kev-data |
| 5 | EPSS günlük toplu CSV: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (sabit URL, her çekildiğinde günün verisi). Şema: ilk satır `#model_version:...,score_date:...` yorumu, ikinci satır gerçek header `cve,epss,percentile`. Auth gerekmez. | **VERIFIED** | first.org/epss/data |
| 6 | `univers` (aboutcode-org/univers) kütüphanesi PyPI'de **v32.0.1**, aktif bakımlı, host'ta kurulup smoke-test edildi: `SemverVersion`, `PypiVersion`, `GolangVersion`, `ComposerVersion`, `MavenVersion`, `NugetVersion`, `RubygemsVersion` sınıfları gerçekten çalışıyor (`VersionRange.from_string("vers:npm/>=3.7.0\|<4.17.19")` + `in` operatörü doğru sonuç verdi). **Cargo'ya özel sınıf YOK** — Rust semver kullandığı için `SemverVersion` fallback olarak kullanılıyor (varsayım, bkz. ASSUMPTIONS.md). | **AMPİRİK DOĞRULANDI** (host'ta gerçek kurulum+test) | pypi.org/project/univers/ |
| 7 | `cvss` (RedHatProductSecurity/cvss) kütüphanesi v3.6, **`CVSS:3.1/...` vektör string'ini doğrudan kabul ediyor** (host'ta test edildi: `CVSS3('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H').scores()` → `(7.4, 7.4, 7.4)`). Fork'un "COULD_NOT_VERIFY" şüphesi bu smoke test ile çözüldü. | **AMPİRİK DOĞRULANDI** | pypi.org/project/cvss/ |
| 8 | Go sürümleri: OSV-Scanner çıktısında Go paket sürümü **"v" ÖNEKİ OLMADAN** raporlanır (`"1.6.3"`), ama `core/lockfile_parser.py` (go.mod'dan okurken) **"v" önekini korur** (`"v1.6.3"`). Hat A/B korelasyonunda normalize edilmesi gerekiyor (bkz. `core/finding_model.py`). | **AMPİRİK DOĞRULANDI** (golden fixture karşılaştırması) | — |
| 9 | Worker izolasyonu (network_mode:none, read-only rootfs, cap-drop ALL, non-root) **gerçek container'da test edildi**: dosya-tabanlı job protokolü (job.json → done) çalıştı, DB'yi read-only mount'tan yükledi, doğru sonucu üretti; container içinden gerçek bir ağ bağlantısı denemesi `OSError: Network is unreachable` ile başarısız oldu (route tablosu da boş). | **AMPİRİK DOĞRULANDI** (gerçek Docker container, gerçek ağ denemesi) | — |

## Aşama 3: Gitleaks CLI (ampirik + resmi doğrulama, 2026-11-08)

| # | İddia | Durum | Kaynak |
|---|---|---|---|
| 1 | `gitleaks git [flags] [repo]` — repo yolu **pozitif argümandır**, `--repo-path` diye bir flag **YOKTUR**. Yanlış flag verilince exit **126** ("unknown flag"). | **AMPİRİK DOĞRULANDI** (gerçek binary v8.30.1 ile, yanlış flag denendi) | — |
| 2 | Exit kodları: **0** = temiz (bulgu yok). **1** = bulgu bulundu **VEYA** çalışma hatası (**aynı kod, ayrılmamış**) — gerçek bir hata (bozuk repo yolu) da exit 1 veriyor, rapor dosyası hiç yazılmıyor. Ayrım için rapor dosyasının var/geçerli-JSON olup olmadığına bakılmalı. | **AMPİRİK DOĞRULANDI** (gerçek secret'lı fixture + bozuk yol testi) | — |
| 3 | JSON alan adı **`StartLine`**'dır, `Line` DEĞİL (master_prompt'un ilk taslağındaki/ilk fork bulgusundaki varsayım yanlıştı, düzeltildi). | **AMPİRİK DOĞRULANDI** | — |
| 4 | `--log-opts="<sha1>..<sha2>"` ile incremental tarama gerçekten çalışıyor: sadece belirtilen commit aralığı taranıyor (2 commit'lik bir repoda ilk commit'i hariç tutan aralık verildiğinde "1 commits scanned" çıktısı doğru commit'i işaret etti). | **AMPİRİK DOĞRULANDI** | — |
| 5 | Gitleaks v8.30.1 (2026-11-08 itibarıyla en güncel), resmi checksums dosyasıyla pinlendi (`gitleaks_8.30.1_windows_x64.zip` SHA256 doğrulandı). Linux x64: `gitleaks_8.30.1_linux_x64.tar.gz`. | **VERIFIED** | github.com/gitleaks/gitleaks/releases |
| 6 | AWS'nin kendi **resmi örnek** anahtarı (`AKIAIOSFODNN7EXAMPLE`) gitleaks'in varsayılan kural setinde **bulgu üretmiyor** (muhtemelen bilinen örnek/test değeri olarak dışlanmış) — golden fixture için gerçekçi rastgele değerler (GitHub PAT formatı, Stripe key formatı) kullanılması gerekti. | **AMPİRİK DOĞRULANDI** | — |
| 7 | `pyotp` (TOTP), `argon2-cffi` (parola hash), `starlette-csrf` (CSRF middleware) kütüphaneleri PyPI'de güncel ve bakımlı; API'leri doğrulandı (`PasswordHasher().hash()/.verify()`, `TOTP(secret).provisioning_uri()/.verify()`). | **VERIFIED** | pypi.org, ilgili GitHub repoları |

## Özet — tasarım üzerindeki etkiler

1. **OSV-Scanner her zaman `--offline` + önceden indirilmiş DB ile çalıştırılmalı.** Varsayılan davranışa güvenilemez; worker'ın `network_mode: none` olması ikinci güvence katmanı olarak zaten planlanmıştı, bu bulgu onu daha da kritik hale getiriyor.
2. **Go ekosistemi için lockfile sinyali `go.mod`'dur, `go.sum` değil.** `tools/inventory.py` buna göre düzeltildi.
3. **Gitleaks fingerprint'i satır numarasına bağlı ve kararsız.** master_prompt.md 4.4'teki "kararlı fingerprint" beklentisiyle çelişiyor — Aşama 3 tasarımında kullanıcı kararı gerekiyor (bkz. Aşama 0 raporu).
4. **`tools/inventory.py` Contents API yerine Blobs API kullanacak şekilde güncellendi** — boyut limiti ayrımıyla uğraşmadan tutarlı çalışır.
5. **Webhook IP allowlist'i statik değil, periyodik yenileme gerektirir** (Aşama 2b, koşullu modül — henüz onaylanmadı).
6. **(V3 eki: aşağıdaki "V3-0 spike'ları" bölümü, 2026-11-24.)** **KULLANICI KARARLARI (Aşama 0 DUR noktası, 2026-11-08):** (a) Build (DefectDojo değerlendirmesi şimdilik atlandı, sıfırdan inşa edilecek); (b) eşleştirme stratejisi S2 (lockfile tabanlı) onaylandı, bkz. MATCHING_SPIKE.md §6; (c) Gitleaks fingerprint için kendi ikincil fingerprint'imiz (rule ID + dosya yolu + secret-content hash) hesaplanacak, bkz. ASSUMPTIONS.md §3; (d) **webhook modülü (Aşama 2b) KAPALI** — MVP hızlı yoklama + elle tetikleme + günlük uzlaştırma ile ilerleyecek, webhook sonraya bırakıldı.

---

## V3-0 spike'ları (Trivy / crane / host eşleştirme) — doğrulama tarihi: 2026-11-24

Ortam: Windows 11 + Docker Desktop 29.9.3; Linux testleri `aquasec/trivy:0.76.2`
(`sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`)
konteynerinde `--network none --read-only --cap-drop ALL --security-opt
no-new-privileges:true --tmpfs /tmp` ile (worker ile aynı kısıtlar). Tüm girdiler
herkese açık/sentetik; şirket verisi KULLANILMADI. İkili dosyalar resmi release
checksum dosyasıyla doğrulandı: trivy 0.76.2 windows-64bit.zip `691f737a…ddb6`,
osv-scanner 2.7.0 `9964ed64…6438`, crane v0.22.1 `0e073ea8…8b21`.

| # | İddia | Durum | Kanıt |
|---|---|---|---|
| 1 | Trivy offline bayrakları: `--skip-db-update --skip-java-db-update --skip-check-update --skip-vex-repo-update --offline-scan --disable-telemetry --skip-version-check --no-progress`. `--skip-check-update` `trivy sbom` komutunda YOKTUR (`unknown flag`) — bayraklar alt komuta göre değişir. | **AMPİRİK DOĞRULANDI** | `--help` + gerçek çalıştırma |
| 2 | **`trivy fs`/`image` varsayılan `--scanners vuln,secret`** → secret tarayıcı AÇIK gelir. D4 gereği HER çağrıda `--scanners vuln` verilmeli. `trivy sbom` varsayılanı `vuln`. `--scanners vuln` ile JSON'da `Secrets` anahtarı yok. | **AMPİRİK DOĞRULANDI** | spike çıktıları |
| 3 | DB salt-okunur mount edilince `trivy image` varsayılan fs cache ile ÇÖKER (`unable to open cache DB: open /db/fanal/fanal.db: read-only file system`). Çözüm: `--cache-backend memory`. `trivy sbom` varsayılanı zaten memory. | **AMPİRİK DOĞRULANDI** | 3 deneme |
| 4 | `trivy image --input <docker-archive.tar>` VE `--input <OCI layout DİZİNİ>` Linux konteynerinde, ağsız, salt-okunur DB ile çalışır. Windows yerel ikilisi OCI yolunu `C\index.json` diye yanlış ayrıştırdı (sürücü harfi); üretim Linux olduğu için etkisiz. | **AMPİRİK DOĞRULANDI** | alpine/debian/ubuntu/ubi8 |
| 5 | Trivy DB varsayılan kaynak sırası `mirror.gcr.io/aquasec/trivy-db:2` → `ghcr.io/aquasecurity/trivy-db:2`. Açılmış `trivy.db` ≈ **1.82 GB** (1 815 789 568 bayt), indirme ~18 sn. Java DB (`trivy-java-db:1`) yalnız JAR taramasında gerekir. | **AMPİRİK DOĞRULANDI** | indirme + `ls` |
| 6 | **Egress allowlist (CONNECT-loglayan proxy ile ölçüldü):** Trivy DB varsayılan → `mirror.gcr.io:443`; ghcr yedek yolu → `ghcr.io:443` + `pkg-containers.githubusercontent.com:443`; crane ile Docker Hub imajı → `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` (:443). Başka alan adı görülmedi. Ölçüm `--disable-telemetry` ile yapıldı; bayraksız telemetri davranışı test EDİLMEDİ. | **AMPİRİK DOĞRULANDI** (kapsam: bu 3 indirme türü) | proxy logu |
| 7 | `crane pull --format oci` bir **OCI layout DİZİNİ** üretir (tar değil); `--format tarball` docker-archive tar üretir. Digest ile çekim (`repo@sha256:…`) çalışır, `crane digest <tag>` etiketi digest'e çözer, `--platform linux/amd64` tek mimari seçer. Docker daemon GEREKMEZ. | **AMPİRİK DOĞRULANDI** | crane v0.22.1 |
| 8 | Bu geliştirme ağında `production.cloudfront.docker.com` bağlantısı aralıklı sıfırlandı; 1–3 tekrar denemede başarılı. İmaj çekicide retry/backoff ZORUNLU. | **GÖZLEM** | 6 pull denemesi |
| 9 | Trivy imaj JSON'u `Metadata.OS = {Family, Name, EOSL}` döner; EOL OS için `EOSL: true` (debian 10.13, ubuntu 20.04 → true). EOL rozeti (S4a) Trivy'den okunabilir. | **AMPİRİK DOĞRULANDI** | JSON çıktıları |
| 10 | Trivy ID'leri ağırlıkla CVE/GHSA (+ nadiren NSWG-ECO); RUSTSEC-/GO-/PYSEC-/MAL- gibi OSV-yerel kimlikleri **taşımaz**; OSV-Scanner taşır. | **AMPİRİK DOĞRULANDI** (fixture) | MATCHING_SPIKE.md R1 |
| 11 | Ubuntu 20.04 (standart destek bitti) imajında Trivy yalnız **2** zafiyet raporladı (`EOSL: true`); ESM'ye özel düzeltmeler görünmez. S4 "ESM'de PATCH_AVAILABLE gösterme" kuralı için veri. | **AMPİRİK DOĞRULANDI** (tek imaj) | ubuntu2004.json |
| 12 | `univers` 32.0.1: `NpmVersionRange.from_native("^4.17.0")` → `vers:npm/>=4.17.0\|<5.0.0`; `PypiVersionRange.from_native(">=2.0,<2.2.4")` çalışır. **Aralık kesişimi operatörü YOK**; sınır-noktası denemesi açık-alt-sınırlı aralıklarda (`>1.0`) kaçırır. | **AMPİRİK DOĞRULANDI** | venv smoke test |
| 13 | **D5:** imaj → CycloneDX SBOM (`trivy image --format cyclonedx`) → `trivy sbom` ile ağsız yeniden eşleştirme, doğrudan imaj taramasıyla **birebir aynı** (debian 10: 67/67 bulgu, `EOSL` dahil). Günlük eşleştirme imajı yeniden çekmeden yapılabilir. | **AMPİRİK DOĞRULANDI** | cmp_img |
| 14 | **S3 Debian:** `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n'` düz-metin çıktısından üretilen SBOM, kaynak paket bilgisiyle imaj ground-truth'una **67/67 eşit**; **kaynak paket bilgisi OLMADAN yalnız 4/67** (59 pakette binary≠source; sessiz %94 recall kaybı). OS sürümü `10` (yalnız major) da yeterli. | **AMPİRİK DOĞRULANDI** (debian 10 imajı) | H_nosrc/H_src |
| 15 | **S3 Ubuntu 20.04** (2/2) ve **S3 RHEL-türevi UBI 8.4** (`rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t…'` + `SrcName/SrcVersion/SrcRelease` özellikleri) düz metin SBOM'u imaj ground-truth'una eşit (1335/1335). Host rpmdb ikilisi AYRIŞTIRILMADI. **Kısıt:** UBI imajında içerik-seti (content set) bilgisi vardı; hostta yok → RHEL doğruluğu content-set'siz de aynı çıktı ama bu UBI'ye özgü olabilir; **gerçek RHEL VM'de DOĞRULANMADI.** | **KISMEN DOĞRULANDI** | HU/HR_cs/HR_nocs |
| 16 | **V3-2 D4:** `trivy image --input <OCI layout dizini> --format cyclonedx --scanners "" --skip-db-update --skip-java-db-update --skip-check-update --skip-vex-repo-update --offline-scan --disable-telemetry --skip-version-check --no-progress --cache-backend memory` zafiyet DB'si OLMADAN envanter üretir (debian:10-slim: 84 paket, 1.1 sn, `network_mode: none` + salt-okunur rootfs worker'da). `--scanners ""` ile secret/misconfig çalışmaz; `--image-config-scanners` HİÇ verilmez. | **AMPİRİK DOĞRULANDI** (E2E) | Trivy 0.76.2 |
| 17 | **V3-2 D5:** `trivy sbom <dosya> --scanners vuln --format json` + salt-okunur DB + `--cache-backend memory`, 0.17 sn. **Temizlenmiş** SBOM (supplier/lisans/hash/açıklama atılmış; 171 KB → 87 KB, gzip 5.5 KB) ile sonuç doğrudan imaj taramasıyla **birebir aynı** (67/67, only_truth=0, only_ours=0). | **AMPİRİK DOĞRULANDI** | docs/V3_ANALYSIS §10 |
| 18 | **V3-2:** `trivy image --download-db-only --cache-dir <dizin> --no-progress --disable-telemetry --skip-version-check` → `<dizin>/db/{trivy.db,metadata.json}`; 1.82 GB, 21 sn (kurum dışı ağ). `metadata.json`: `Version=2`, `UpdatedAt`/`NextUpdate`/`DownloadedAt` **nanosaniyeli** (`...30.893544587Z`; Python ≥3.11 `fromisoformat` fazla basamağı keser). `NextUpdate ≈ UpdatedAt + 24 sa`. | **AMPİRİK DOĞRULANDI** | |
| 19 | **V3-2 D3:** `crane digest -- <registry/repo:tag>` (index/manifest digest'i), `crane manifest -- <repo@digest>` (index ise `manifests[].platform` ile platform manifesti, `layers[].size` toplamı = sıkıştırılmış boyut), `crane pull --format oci --platform linux/amd64 -- <repo@digest> <dizin>`; gerçek Docker Hub'a karşı (debian:10-slim, alpine:3.12, node:18-alpine) çalıştı. `--` ayırıcısı kabul edilir. | **AMPİRİK DOĞRULANDI** | crane v0.22.1 |
| 20 | **V3-2:** `trivy sbom` JSON çıktısında `Metadata.OS.{Family,Name,EOSL}` vardır (SBOM'dan OS/EOL okunur). Debian `Status` değerleri `{affected, will_not_fix, fixed}`; Alpine/ghsa yalnız `fixed`. node:18-alpine: OS (alpine, `data_source=alpine`) + dil paketi (`node-pkg`, `data_source=ghsa`) birlikte bulundu (101 + 39). `fix_version` birden çok dalı virgülle verebilir (`5.0.10, 3.0.7, 2.1.5`). | **AMPİRİK DOĞRULANDI** | |
| 21 | **V3-2 güvenlik:** doğrudan `trivy image --format json` çıktısı `Metadata.ImageConfig.config.Env` içerir (imaj ortam değişkenleri = secret olabilir). Bu yüzden imaj bulguları HİÇBİR zaman o çıktıdan değil, envanter→`trivy sbom` yolundan üretilir ve ayrıştırıcı yalnız beyaz listeli alanları okur (`ImageConfig` testi: `test_parse_ignores_image_config_secrets_and_unknown_fields`). | **AMPİRİK DOĞRULANDI** | D.json |
| 22 | **V3-2 hata (v2'den kalma):** orchestrator thread'leri tek slotlu staging dizinini kilitsiz paylaşıyordu. 8 eşzamanlı çağıranla kilitsiz 40/40 çağrı yanlış sonuç/hata aldı (çapraz konuşma); `STAGING_LOCK` ile 40/40 doğru (`tests/unit/test_v3_staging_lock.py`). | **AMPİRİK DOĞRULANDI** | |
| 23 | **V3-3 S2:** `deploy/host-collector/scanner-collect` gerçek Debian 10 / Ubuntu 20.04 / UBI 8.4'te çalıştı (8.6 / 11 / 15 KB; Ubuntu hedefinde sshd altında **sudo'suz `scanner` kullanıcısıyla** 107 paket). `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\t${Maintainer}\n'` ve `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\n'`. rpm'nin sudo'suz kullanıcıyla çalışması gerçek RHEL'de DOĞRULANMADI (UBI testi root). | **AMPİRİK DOĞRULANDI** (dpkg), kısmen (rpm) | |
| 24 | **V3-3 S3/S4:** üretim yolu (katı ayrıştırıcı → kernel filtresi → 3. parti dışlama → SBOM → gerçek Trivy `sbom`) imaj ground-truth'una **birebir**: Debian 10 67/67, Ubuntu 20.04 2/2, UBI 8.4 1335/1335 (only_truth=0, only_ours=0). Debian OS sürümü major (`10`), Ubuntu `20.04`, RHEL `8.4` verilir. | **AMPİRİK DOĞRULANDI** | `spike_host_parity` |
| 25 | **V3-3 S2/S7 (gerçek OpenSSH sshd, Ubuntu 20.04):** `command="…",from="…",restrict` ile aynı anahtardan istenen `id; cat /etc/shadow` ÇALIŞMADI, yalnız toplayıcı çıktısı döndü; yanlış pinli host anahtarı → `Host key verification failed` (`host_key_mismatch`, kimlik doğrulama denenmeden); yetkisiz anahtar → `Permission denied` (`auth_failed`); eksik anahtar dosyası → `credential_missing`; kill-switch açıkken 0 SSH + 0 audit kaydı. | **AMPİRİK DOĞRULANDI** | |
| 26 | **V3-3 S4b (reddedilen yöntem):** Maintainer alanının alan adına göre "3. parti" sınıflaması gerçek Debian 10'da 84 paketin **10'unu** yanlış işaretledi (tar, gzip, e2fsprogs… resmi paketler kişisel adresli bakımcılarla). Kaldırıldı; yerine ad listesi + sürüm eki (`pgdg`, `nodesource`, `~codename`). Rastgele PPA/özel depo bu yöntemle TESPİT EDİLEMEZ (LIMITATIONS #46). | **AMPİRİK DOĞRULANDI** (ret) | |
| 27 | **V3-3 S4 (ESM):** `+esmN` sürümlü düzeltmeyi NO_FIX_YET + `fix_requires_esm` yapan kural yalnız **sentetik** girdiyle test edildi; gerçek Ubuntu ESM verisiyle DOĞRULANMADI. | **KISMEN (sentetik)** | |
| 28 | **V3-3 S5 spike:** `pkg:golang/github.com/docker/docker`, `containerd/containerd`, `opencontainers/runc` bileşenleri, OSV Go DB'siyle offline osv-scanner'da eşleşiyor; sürüm biçimleri `26.1.3` = `v26.1.3` = `v26.1.3+incompatible` AYNI sonucu veriyor (docker 20.10.0: 35, 26.1.3: 12, 28.0.0: 9; containerd 1.4.0: 35, 1.7.13: 16; runc 1.0.0: 21, 1.1.12: 10 advisory). **Hassasiyet DOĞRULANMADI** (gerçek hostta paket sürümü ↔ modül sürümü ilişkisi, `containerd.io` içine gömülü runc sürümü paket meta verisinden bilinemez). Kod EKLENMEDİ (onay bekliyor). | **MEKANİK DOĞRULANDI**, hassasiyet açık | `spike_s5` |
| 29 | **V3-3 executor sertleştirme:** executor imajı compose'taki koşullarla (`--read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:size=64m -u 10002`) gerçek sshd'ye SSH ile bağlanıp topladı; yanlış host anahtarı/yetkisiz anahtar/eksik anahtar/kill-switch aynı sonuçları verdi. | **AMPİRİK DOĞRULANDI** | |

## A0 spike'ları (yeni v3 şartnamesi) — 2026-11-30 / 2026-12-01

Ortam: Docker Desktop 29.9.3, Linux konteynerler. Gerçek sunucu kullanılmadı.

| # | İddia | Durum | Kaynak / kanıt |
|---|---|---|---|
| A0-1 | Grype 0.122.1 varsayılanda `toolbox-data.anchore.io`'ya bağlanır; `GRYPE_DB_AUTO_UPDATE=false` + `GRYPE_CHECK_FOR_APP_UPDATE=false` ile 0 bağlantı | AMPİRİK | loopback proxy; https://github.com/anchore/grype/releases/tag/v0.122.1 ; `grype config` |
| A0-2 | Trivy deb kaynak paketini `aquasecurity:trivy:Src*` özelliklerinden, Grype purl `upstream`'den okur; distro yoksa ikisi de exit 0 + 0 bulgu | AMPİRİK | MATCHING_SPIKE A0-3 |
| A0-3 | `dpkg-query` (Debian 11/12, Ubuntu 20.04/24.04) root ve `nobody` ile `/var/lib/dpkg` dosyalarında boyut/mtime değiştirmedi (Debian 12'de ctime da) | AMPİRİK | konteyner, `--network none` |
| A0-4 | `rpm -qa` **nobody** ile EL7 (4.11.3, BDB), EL8 (4.14.3, BDB), EL9 (4.16.1.3, sqlite) rpmdb dizininde değişiklik yapmadı. **root** ile: EL7 `__db.001-003` mtime, EL8 `.dbenv.lock`, EL9 `.rpm.lock` damgası değişti. Yalnız rpmdb dizini izlendi (EL7: boyut+mtime; EL8/9: ctime dahil) | AMPİRİK (UBI) | collector hesabı root OLMAMALI |
| A0-5 | Toplayıcı format dizeleri 7 dağıtım imajında 7 alanlı satır üretti (bozuk 0); UBI 8/9'da 2'şer `gpg-pubkey` satırı | AMPİRİK | |
| A0-6 | `nice`, `ionice`, `timeout` Debian 11/12, Ubuntu 20.04/24.04, UBI 7/8/9 imajlarında mevcut | AMPİRİK (imaj; minimal host'ta farklı olabilir) | |
| A0-7 | `docker ps` şablonunda `ImageID` alanı yok; `.Image` referans döndürür (dokümandaki "Image ID" ifadesinin aksine) | AMPİRİK 29.9.3 + doküman | https://docs.docker.com/reference/cli/docker/container/ls/ |
| A0-8 | Container/image digest alanları runtime'a göre değişir; yerel build `RepoDigests`'i containerd store ve Podman'da doludur | AMPİRİK | IMAGE_SPIKE §1-3 |
| A0-9 | classic `.Image` = config digest; descriptor = platform manifest; Podman `.ImageDigest` = index | AMPİRİK (crane 0.22.1) | IMAGE_SPIKE §2 |
| A0-10 | Docker Hub anonim limit dokümanda 100/6 saat; `ratelimitpreview` yanıtında `100;w=3600` gözlendi (çelişki) | DOKÜMAN + GÖZLEM | https://docs.docker.com/docker-hub/usage/pulls/ |
| A0-11 | Saklanan Trivy SBOM'undan yeniden eşleştirme 7 imajda doğrudan taramayla birebir | AMPİRİK | MATCHING_SPIKE A0-5 |
| A0-12 | Compose'taki executor konteynerinden dış TCP 443 bağlantısı kurulabiliyor (ağ izolasyonu yok) | AMPİRİK | `example.com:443` |

## A1 doğrulamaları — 2026-12-01

Ortam: Docker Desktop 29.9.3; izole compose projesi (postgres, migrate, executor, ssh-gate, orchestrator),
SSH hedefleri konteyner (Debian 12 + docker.io 20.10.24; UBI 9), TLS'li yerel `registry:2`.
**Gerçek sunucu kullanılmadı.**

| # | İddia | Durum | Kanıt |
|---|---|---|---|
| A1-1 | Uçtan uca: orchestrator zamanlar → kısıtlı rollü executor → ssh-gate → forced command → sudo wrapper → ham veri → envanter; Debian 129 paket/4 container (411 ms), UBI 194 paket (146 ms) | AMPİRİK | E2E `state`/rapor çıktısı |
| A1-2 | Executor konteynerinden doğrudan bağlantı (internet ve hedef) kurulamıyor; ssh-gate izinsiz IP/porta 403 | AMPİRİK | ssh-gate `TCP_DENIED` logu |
| A1-3 | Yanlış host anahtarı → `host_key_mismatch`; izinsiz hedef → `target_not_allowed`; istenen uzak komut çalışmadı; `-W` yönlendirme ve `from=` dışı kaynak reddedildi | AMPİRİK | |
| A1-4 | Toplama sırasında Docker API: yalnız `GET containers/json`, `GET containers/<id>/json`, `GET images/<id>/json`, `HEAD _ping` (aynı pencerede testin kendi `push` çağrısı hariç) | AMPİRİK | `dockerd --debug` |
| A1-5 | Toplama sonrası hedefte toplayıcı/wrapper kaynaklı yeni dosya yok. Görülenler: SSH girişinin yazdığı `/run/motd.dynamic` (PAM), dockerd'nin `/run/docker/netns`'i, test mount noktası. Bir `[sshd] <defunct>` kaydı PID 1'i `sleep` olan konteynerde kaldı (init yok); UBI hedefinde süreç kalmadı. Gerçek hostta doğrulanmalı | AMPİRİK (konteyner) | `find -newer`, `ps` |
| A1-6 | Çıktıda container env/label/komut/mount gizli işaretleri 0 | AMPİRİK | |
| A1-7 | `sudo` argümanlı çağrı, `-E`, başka komut ve doğrudan `docker` reddedildi; `DOCKER_HOST` enjeksiyonu etkisiz | AMPİRİK | |
| A1-8 | `install.sh`: Ubuntu 18.04 (sudo 1.8.21), UBI 7 (1.8.23), UBI 9 (1.9.17) üzerinde kurulum + `visudo -c` + kaldırma sonrası `/etc`, `/usr/local` farkı yok; Debian 11'de sudo yokken `--with-image-inventory` reddedildi | AMPİRİK | |
| A1-9 | Toplayıcı (yetkisiz kullanıcı, ağsız) + ayrıştırıcı: Debian 8/9/10/11/13, Ubuntu 14.04–24.04, UBI 7/8, CentOS 7, Rocky 9, Alma 8; EL6 imajı çalışmadı (exit 139) | AMPİRİK (imaj) | |
| A1-10 | Wrapper Docker 29.10.1 (containerd store) ve Podman'da `status=ok`; alanlar IMAGE_SPIKE §1 ile aynı | AMPİRİK | |
| A1-11 | `crane` `registry.e2e.local:5000` için HTTPS zorunlu tutuyor (HTTP registry reddedildi); `SSL_CERT_FILE` ile özel CA kabul edildi; iki container `registry_verified`, boyut 3 630 321 bayt | AMPİRİK | |
| A1-12 | Egress katmanı: orchestrator'dan doğrudan bağlantı yok; api.github.com, KEV, EPSS, OSV, `git ls-remote`, `crane` (mirror.gcr.io), Trivy DB indirme proxy üzerinden başarılı; example.com, IP-literal, Docker Hub 403 | AMPİRİK | proxy logu |
| A1-13 | Debian/Ubuntu destek sonu verisi `distro-info-data`; RHEL 8/9/10 Red Hat lifecycle API; RHEL 6/7 emeklilik tarihleri 2020-11-30 / 2024-06-30 | DOKÜMAN | salsa.debian.org/debian/distro-info-data ; access.redhat.com/product-life-cycles/api/v1/products ; RHBA-2020:5274 ; RHBA-2024:4113 |
| A1-14 | Migration 0013 downgrade→upgrade; downgrade rolü kaldırıyor; `alembic check` farkı yalnız 0013 öncesinden kalan indekslerde | AMPİRİK | |
| A1-15 | Proxy imajı `ubuntu/squid@sha256:6a097f68…e029` (Squid 6.13) non-root, read-only, cap_drop ALL ile çalışıyor | AMPİRİK | |

## A2 doğrulamaları — 2026-12-01

Ortam: izole compose projesi; TLS'li `registry:2`; hedef = ayrıcalıklı Debian 12 konteyneri (docker.io, classic
store) + sshd + toplayıcı; gerçek executor/ssh-gate, crane 0.22.1, ağsız worker'da Trivy 0.76.2 (DB UpdatedAt
2026-11-30). **Gerçek sunucu değil.**

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| A2-1 | Çok mimarili repo etiketi (index) ile sunucuda çalışan tek platform imajı aynı platform digest'ine çözüldü: tek `images` satırı, tek çekim | AMPİRİK | |
| A2-2 | `debian:11-slim` çalışan imajı: 96 bileşen, 417 bulgu (A0 spike ile aynı sayı) | AMPİRİK | |
| A2-3 | SSH kapalıyken yeniden deploy → hiçbir kapanış; registry kapalıyken → `pending`, eski digest korundu; registry dönünce 417 `IMAGE_NOT_RUNNING`; geri alma → 417 `REOPENED` | AMPİRİK | |
| A2-4 | Katmanında `../` ve mutlak yollu üyeler, `/etc/passwd` ve `/proc` symlink'leri, XSS'li `package.json` olan imaj (registry'den, repo referansıyla): tarama başarılı, `lodash 4.17.4` için 9 bulgu, worker `/tmp`'de dosya oluşmadı (rootfs salt-okunur, ağ yok) | AMPİRİK | |
| A2-5 | `crane`: olmayan digest/depo → `not_found`; kapalı port → `transient`; arm64 tek platform manifesti `--platform linux/arm64` ile çekildi | AMPİRİK | |
| A2-6 | `docker save`: çalışmayan/olmayan imaj reddedildi; stdin'e geçersiz/enjeksiyonlu/100 KB girdi `invalid_image_id`; istenen uzak komut çalışmadı; toplama anahtarıyla çıktı `not_an_archive`; geçerli yerel imaj alındı, admin onayı + içe aktarma, `/import` boş kaldı, audit tam | AMPİRİK | |
| A2-7 | Docker 29.10.1 (containerd store) `docker save`: `blobs/`, `index.json`, `manifest.json`; imaj ID doğrulaması kabul, yanlış ID ret; ağsız Trivy `--input` 15 bileşen | AMPİRİK | |
| A2-8 | `install.sh --with-image-save` (Debian 12): aynı anahtar ve eksik bayrak reddi; sudo yalnız argümansız wrapper; bayraksız yeniden kurulum wrapper+sudoers'ı kaldırdı; `--uninstall` sonrası `/etc`, `/usr/local`, `/var/lib` farkı yok | AMPİRİK | |
| A2-9 | Migration 0014 downgrade→upgrade; `alembic check` farkı yalnız eski indekslerde | AMPİRİK | |
| A2-10 | Toplama/kaydetme oturumları sonrası hedef konteynerde (init'siz) `secscanner`'a ait ölü (zombi) `sshd` kayıtları kaldı; toplayıcı kaynaklı yeni dosya görülmedi (`/var/lib/docker`, `/var/log`, `/run` hariç tarandı) | AMPİRİK | |

## A3 doğrulamaları — 2026-12-01

Ortam: izole compose projesi; hedefler konteyner (Debian 12 + Docker deposundan docker-ce 26.1.3, Ubuntu
20.04, UBI 9) + sshd + toplayıcı; gerçek executor, orchestrator, ağsız worker. **Gerçek sunucu/RHEL değil.**

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| A3-1 | `grype db update` yalnız `grype.anchore.io:443`'e bağlanır (4 CONNECT); DB 3.67 GB; `grype db status -o json` → `built`, `valid` | AMPİRİK (egress proxy logu) | |
| A3-2 | Grype ağsız, salt-okunur DB, non-root, `--read-only` ile çalışır (`GRYPE_DB_VALIDATE_AGE/BY_HASH_ON_START=false`); tarama ~2 sn | AMPİRİK | `grype config` |
| A3-3 | purl `upstream` + operating-system bileşeni ile toplayıcı girdisi = imaj ground truth (6 envanter, fazla/eksik 0); Alpine truth'u yalnız `cpe-match` | AMPİRİK | MATCHING_SPIKE A3 |
| A3-4 | `GRYPE_FIX_CHANNEL_UBUNTU_ESM_APPLY` `always`/`never`: 94 / 0 `+esm` düzeltmesi | AMPİRİK | |
| A3-5 | Backport örneği (CVE-2023-4911) iki motorda da doğru; fikstür gerçek çıktıdan | AMPİRİK | tests/fixtures/engines |
| A3-6 | OSV Go DB'de Docker için `github.com/docker/docker` ve `github.com/moby/moby` (79 / 34 kayıt), containerd 1.x / `v2` ayrı modül; bazı GO kayıtlarında üst sınır yok, GHSA kayıtlarında `fixed 29.3.1` / `last_affected 28.5.2` | AMPİRİK | https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip |
| A3-7 | E2E: Grype DB yokken docker yükseltildi → 3 sunucu `partial (grype_db_missing)`, 0 kapanış; DB geri gelince 11 runtime bulgusu `RESOLVED`, 5'i `range_unbounded` açık kaldı | AMPİRİK | |
| A3-8 | E2E: prod UBI 9 → `inventory`, `RHEL_NOT_VALIDATED`, 0 bulgu; non-prod aynı hedef eşleşti | AMPİRİK | |
| A3-9 | E2E imaj birleşimi: debian 11-slim 420 bulgu (208 iki motor, 209 Trivy, 3 Grype); eşleştirme 2 imaj 7 sn, 3 sunucu 11–13 sn | AMPİRİK | |
| A3-10 | Migration 0015: eski ikili-paket satırları kaynak pakette birleşti, olay geçmişi taşındı (`KEY_MERGED`), downgrade→upgrade çalıştı; `alembic check` farkı yalnız eski indekslerde | AMPİRİK | |
| A3-11 | Grype sürümü ve arşiv özeti resmi `grype_0.122.1_checksums.txt` ile pinli | DOKÜMAN + checksum | https://github.com/anchore/grype/releases/tag/v0.122.1 |

## A4 doğrulamaları — 2026-12-01

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| A4-1 | **A2 ve A3 commit'lerinde panel imajı açılmıyordu** (`ModuleNotFoundError: adapters`); A1 commit'inde açılıyordu. Düzeltildi, `tests/unit/test_service_images.py` eklendi | AMPİRİK (üç commit'ten imaj derlenip import edildi) | |
| A4-2 | Varsayılan compose yığını (postgres, migrate, orchestrator, worker, executor, ssh-gate, app, watchdog) izole projede açıldı; app ve orchestrator `/healthz` 200; loglarda traceback yok | AMPİRİK | |
| A4-3 | Panel (sentetik veri) headless Chromium'da 14 sayfa × açık/koyu/390 px: tümü 200, konsol hatası ve `alert` yok; ilk turda 390 px'te 5 detay sayfası taşıyordu ve 1366 px'te bulgu tablolarının son sütunları kesiliyordu → düzeltildi, ikinci turda yatay taşma 0 | AMPİRİK | Playwright 1.49.0 |
| A4-4 | Migration 0016 (`all_findings` görünümü) downgrade→upgrade | AMPİRİK | |

## A5 doğrulamaları — 2026-12-01

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| A5-1 | Sentetik veriyle dış trafik denetimi: 51 istek, 9 alan adı, izinsiz alan 0, ad sızıntısı 0; repo adı yalnız GitHub'a, imaj depo adı yalnız registry'ye | AMPİRİK (`deploy/egress-audit/run.sh`, mitmproxy 11.1.3) | [EGRESS_REPORT.md](EGRESS_REPORT.md) |
| A5-2 | Host betikleri argüman ve ortam değişkeni enjeksiyonunu yok sayıyor; sarmalayıcı yalnız `--version`/`ps`/`container`/`image` çağırıyor | AMPİRİK (root test konteyneri, sahte docker) | `tests/unit/test_a5_acceptance.py` |
| A5-3 | Debian Security Tracker JSON: sürümler `bookworm`, `trixie`, `forky`, `sid` (`bullseye` yok); durumlar `resolved` / `open` / `undetermined` | AMPİRİK (indirilen dosya) | https://security-tracker.debian.org/tracker/data/json |
| A5-4 | Canonical OVAL `oscap` 1.3.9 ile `OSCAP_PROBE_ROOT` altında dpkg paketlerini hedef dosya sisteminden değerlendiriyor; `uname` denetimi çevrimdışı desteklenmiyor ve çekirdek tanımları `not applicable` iken `true` görünüyor | AMPİRİK | https://security-metadata.canonical.com/oval/ |
| A5-5 | Kesinlik/yakalama tablosu (8 açık imaj) | AMPİRİK | ACCURACY (git geçmişi) |
| A5-6 | Ubuntu 20.04'te `esm-infra` düzeltmeli 56 kaydın tamamını yalnız Grype raporluyor; Trivy 0.76.2 yalnız standart depo kayıtlarını (27) | AMPİRİK | ACCURACY (git geçmişi) |
| A5-7 | `docker events` yalnız son 256 olayı döndürür | DOKÜMAN (web araması) | https://docs.docker.com/reference/cli/docker/system/events/ |
| A5-8 | `docker ps` / `docker inspect` olay üretmiyor; `docker exec` `exec_create`/`exec_start` üretiyor | AMPİRİK (Docker Desktop) | |
| A5-9 | `pilot-check.sh` Debian konteynerinde: temiz toplamada süreç/dosya satırı yok; kasıtlı bırakılan süreç ve dosyalar yakalanıyor | AMPİRİK | |

## Lab pilotu doğrulamaları — 2026-12-01 (VirtualBox: Ubuntu 26.04.1, Debian 13)

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| LAB-1 | `sudo-rs` 0.2.13: `visudo` `requiretty` içeren satırı reddediyor; `env_reset` ve `""` (argümansız) kabul ediliyor ve argümanlı çağrı reddediliyor | AMPİRİK | |
| LAB-2 | Ubuntu `pam_motd` `~/.cache/motd.legal-displayed`, Debian kullanıcı servisleri `~/.local/state/wireplumber` yazıyor; root'a ait ev diziniyle ikinci toplamada yeni dosya yok | AMPİRİK (`pilot-check.sh footprint`) | |
| LAB-3 | Docker 29.1.3 containerd deposu: yerel build `RepoDigests=[ad@imajID]`; Docker 26.1.5 overlay2: `[]` | AMPİRİK | |
| LAB-4 | Trivy 0.76.2: `.jar/.war/.ear/.par` (büyük-küçük harf fark etmez) varsa `--skip-java-db-update` ile imaj envanteri başarısız; `--skip-files` glob'u ile başarılı (`nginx:1.24`: 142 `deb` bileşeni) | AMPİRİK (ağsız worker konteyneri) | |
| LAB-5 | `nginx:1.24` uçtan uca: 983 bulgu, 241 yaması olan, işletim sistemi Debian 11.9 EOL | AMPİRİK | |
| LAB-6 | Ubuntu 26.04 uutils ortamında toplayıcı ve eşleştirme çalışıyor (722 paket, geçersiz satır 0) | AMPİRİK | |

## E-posta doğrulamaları — 2026-12-01

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| MAIL-1 | Python 3.12 `smtplib.SMTP.starttls()` bağlam verilmezse `ssl._create_stdlib_context()` kullanır: `verify_mode=CERT_NONE`, `check_hostname=False` | AMPİRİK (`python:3.12-slim`) | |
| MAIL-2 | STARTTLS + AUTH zorunlu sahte sunucuya (aiosmtpd 1.4.6) test postası, günlük özet ve host anahtarı uyarısı ulaştı; CA verilmeden `SSLCertVerificationError`, yanlış parolada 535 | AMPİRİK (lab) | |

## Güncelleme doğrulamaları — 2026-12-01

| # | Bulgu | Yöntem | Kaynak |
|---|---|---|---|
| UPD-1 | Güncellemeden önce kendi imajlarımızda PyJWT 2.10.1 (kritik), Starlette 0.41.3, python-multipart 0.0.17 açıkları; güncellemeden sonra Python paketlerinde yamalı açık yok | AMPİRİK (Trivy 0.76.2, ağsız) | |
| UPD-2 | FastAPI 0.165.0 zorunlu form alanındaki boş metni eksik sayıp 422 döndürüyor | AMPİRİK (test) | https://pypi.org/project/fastapi/0.165.0/ |
| UPD-3 | OSV-Scanner 2.7.1: SHA256 resmî dosyadan; canary uçtan uca başarılı | AMPİRİK | https://github.com/google/osv-scanner/releases/tag/v2.7.1 |
| UPD-4 | Compose profilleri: `docker compose config --services` yalnız platform servislerini listeliyor | AMPİRİK | |

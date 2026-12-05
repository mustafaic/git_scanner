# ASSUMPTIONS.md

Doğrulanamayan veya kısmi doğrulanan noktalar (master_prompt.md kural 2).
Her biri Aşama 1+ sırasında gerçek org/gerçek araçla netleştirilmeli.

## 1. ~~OSV-Scanner: SBOM girdisi + `--offline` kombinasyonu~~ — ÇÖZÜLDÜ

**Çözüldü (2026-11-08, bkz. docs/MATCHING_SPIKE.md §3):** Gerçek
`osv-scanner` v2.7.0 binary'si indirilip, kırık/çözümlenemez bir proxy
ile (`HTTP_PROXY=http://127.0.0.1:1`) minimal bir CycloneDX SBOM fixture'ı
üzerinde çalıştırıldı; sonuç başarılı ve DB-cache'li normal çalıştırmayla
bit bit aynıydı → SBOM girdisi de gerçekten offline çalışıyor. Ayrıca
`--sbom` flag'inin v2.7.0'da deprecated olduğu, SBOM dosyalarının artık
dizin taramasında otomatik algılandığı görüldü.

## 2. Gitleaks: varsayılan telemetri/ağ çağrısı yokluğu

**Varsayım:** Gitleaks'in hiçbir varsayılan ağ çağrısı/telemetrisi yok.

**Neden doğrulanamadı:** README'de konu hiç geçmiyor (ne "vardır" ne
"yoktur" deniyor). Mimari olarak yerel `git log` çıktısını parse ettiği
için tasarım gereği ağ bağımlılığı olmaması mantıklı, ama vendor'dan açık
bir beyan yok.

**Nasıl netleştirilir:** Worker zaten `network_mode: none` olacağı için
ürün güvenliği açısından risk düşük (ikinci güvence katmanı), ama
**egress doğrulama testinde** (bölüm 5, "Doğrulama zorunlu") Gitleaks
çalıştırması sırasında da sıfır dış bağlantı gözlemlenerek ampirik olarak
doğrulanacak.

## 3. Gitleaks fingerprint kararsızlığı — KARAR VERİLDİ (2026-11-08)

**Kullanıcı kararı:** Seçenek (b) — kendi ikincil fingerprint'imizi
hesaplayacağız: `rule ID + dosya yolu + secret-content hash` (satır
numarasından bağımsız). Gitleaks'in orijinal (satır-bağımlı) fingerprint'i
kanıt/referans olarak saklanacak ama dedup anahtarı olarak KULLANILMAYACAK.
Bu, Aşama 3 (Secret + panel + auth) tasarımına girdi olarak işlenecek.

**Doğrulanmış çatışma (bkz. VERIFIED_FACTS.md):** Gitleaks'in kendi
fingerprint'i (`commitSHA:path:ruleID:line`) satır numarası değişince
değişir. master_prompt.md 4.4 ise "fingerprint kararlı olmalı, satır
kayınca yeni bulgu doğmasın" diyor.

**Seçenekler (kullanıcı ile Aşama 3 tasarımında netleştirilecek):**
- (a) Gitleaks fingerprint'ini olduğu gibi kullan, satır kayması = yeni
  bulgu kabul et (basit ama gürültü riski: aynı secret'ın üstüne bir satır
  eklenince "yeni" görünür).
  (b) Kendi ikincil fingerprint'imizi hesapla: `rule ID + dosya yolu +
  secret-content hash` (satırdan bağımsız) — Gitleaks'in orijinal
  fingerprint'ini kanıt olarak sakla, dedup anahtarı olarak kendi
  hesabımızı kullan.
- (c) Hibrit: content-hash eşleşirse aynı bulgu kabul et, satır/commit
  bilgisini sadece "son görülen konum" olarak güncelle.

**Öneri:** (b) — master_prompt.md'nin kararlılık gereksinimini gerçekten
karşılayan tek seçenek bu. Ama bu bir **ek parse/hash adımı** demek,
yazılı gerekçeyle Aşama 3'te kullanıcıya sunulacak (kural 11).

## 4. GraphQL batch sorgu point maliyeti (60 sn yoklama bütçesi)

**Varsayım:** `repository(owner,name){defaultBranchRef{target{oid}}}`
şeklinde çok-repo batch sorgusunun saatlik 5.000-12.500 point bütçesi
içinde rahatça sığacağı varsayılıyor (bölüm 3.5.1).

**Neden doğrulanamadı:** Resmi dokümanda alan-bazlı tam point maliyet
tablosu yok (genel ilke var, kesin sayı yok).

**Nasıl netleştirilir:** Aşama 1/2'de gerçek org ile ölçülüp
`docs/PERF.md`'ye yazılacak; bütçe yetersizse bölüm 3.5.1'deki
sıcak/soğuk katmanlama uygulanacak (kural 11: ölç, sonra optimize et).

## 5. pom.xml / Maven: lockfile mi, manifest-only mi?

**Karar (temkinli taraf):** `tools/inventory.py` pom.xml'i şu an
`manifest_only` sayıyor (Verified olamaz, UNVERIFIED_NO_LOCKFILE).

**Neden belirsiz:** OSV-Scanner resmi olarak pom.xml'i doğrudan
okuyabiliyor (VERIFIED_FACTS.md madde 8), ama Maven'da sürüm aralıkları/
property placeholder'ları yaygın ve gerçek transitive resolution normalde
Maven'ın kendi resolver'ını (ve çoğunlukla Maven Central'a ağ erişimini)
gerektirir. OSV-Scanner'ın pom.xml'den ürettiği "resolved version"ın
şirketin **offline** ortamında ne kadar güvenilir olduğu doğrulanmadı.

**Nasıl netleştirilir:** Aşama 0b fixture testinde gerçek bir Maven
projesiyle `--offline` modda denenip çıkan sürümlerin doğruluğu elle
kontrol edilecek; sonuca göre pom.xml lockfile sayılabilir veya
`manifest_only` olarak kalır (kullanıcı onayı ile).

## 6. pnpm-lock.yaml bileşen sayısı tahmini yok

**Karar:** `tools/inventory.py`'de pnpm-lock.yaml ecosystem olarak
**tespit ediliyor** (lockfile sinyali doğru) ama kaba bileşen sayısı
**tahmin edilmiyor** çünkü Python stdlib'de YAML parser yok ve Aşama 0'da
ek bağımlılık eklenmiyor (kural 11). Bu sadece envanter scriptinin
"tahmini" özetini etkiler, ürünün gerçek eşleştirme motorunu (Aşama 2 Hat
B, OSV-Scanner kendisi) etkilemez — OSV-Scanner pnpm-lock.yaml'ı zaten
native destekliyor.

## 7. GHES `/meta` endpoint IP aralığı davranışı

**Varsayım:** Webhook modülü (Aşama 2b, koşullu) GHES üzerinde
kullanılırsa, trafik şirket içi ağda kalacağı için GitHub.com'un dinamik
IP aralığı sorunu daha az kritik olacağı varsayılıyor.

**Neden doğrulanamadı:** GHES'in kendi `/meta` endpoint'inin davranışı
(veya bu senaryoda hiç gerekip gerekmediği) ayrıca doğrulanmadı — bu
yalnızca Aşama 2b onaylanırsa ve GHES kullanılıyorsa gündeme gelir.

## 8. İlk admin GitHub kullanıcısının token/App kurulum detayları

master_prompt.md §5 "GitHub erişimi" bölümündeki GitHub App minimum izin
isimleri (Contents: Read-only, Metadata: Read-only, Dependabot alerts:
Read-only) VERIFIED_FACTS.md'de doğrulandı; ancak **App'in organizasyona
kurulumu (installation) adımının tam ekran akışı** ve **GHES'te App
kaydının farklı bir admin onay akışı gerektirip gerektirmediği**
doğrulanmadı — bu, Aşama 1'de gerçek bir test org'unda elle kurulum
yapılırken netleşecek ve RUNBOOK.md'ye yazılacak.

## 10. Cargo (Rust) için univers Version sınıfı: SemverVersion fallback

**Varsayım:** `univers` kütüphanesinde Cargo'ya özel bir Version sınıfı
bulunamadı (bkz. VERIFIED_FACTS.md madde 6). `core/finding_model.py`
Cargo/crates.io ekosistemi için `SemverVersion`'ı kullanıyor (Rust crates
standart semver kullanır).

**Nasıl netleştirilir:** Gerçek bir Cargo.lock fixture'ıyla (bilinen
zafiyetli bir Rust crate) Aşama 2 fixture testlerinde doğrulanacak; semver
karşılaştırması yanlış sonuç verirse `FIX_UNKNOWN` fallback'i zaten devrede
(kural: güvenilir hesaplanamıyorsa öneri üretilmez).

## 9. ~~CVSS sayısal skor: OSV-Scanner çıktısında doğrudan yok~~ — ÇÖZÜLDÜ

**Çözüldü (2026-11-08):** `severity[].score` bir **CVSS vektör string**'i
(`CVSS:3.1/AV:N/...`), sayısal taban skoru değil. Python `cvss` kütüphanesi
(v3.6) bu vektörü doğrudan kabul ediyor ve taban skoru hesaplıyor (host'ta
smoke-test edildi, bkz. VERIFIED_FACTS.md madde 7). `core/finding_model.py`
bunu kullanıyor; parse edilemezse `database_specific.severity` kaba
etiketine (LOW/MEDIUM/HIGH/CRITICAL) düşer ve bu durumu `severity_source`
alanında işaretler.

## 11. Viewer rolü ve API token self-servisi — KARAR VERİLDİ (2026-11-08)

**Çatışma:** master_prompt.md 7 (Aşama 3 kabul kriteri): "viewer hiçbir
yazma uç noktasına erişemez (doğrudan istek dahil)". Panelde ise her
kullanıcı (viewer dahil) kendi read-only API token'ını oluşturup iptal
edebiliyor (`POST /tokens`, `POST /tokens/{id}/revoke`) -- bu teknik
olarak bir yazma işlemi.

**Kullanıcı kararı:** Viewer'a izin verilsin (mevcut davranış korundu).
Gerekçe: viewer kendi için ürettiği bir read-only-scope token ile API
üzerinden çekebileceği veri, panelde zaten görebildiği veriyle AYNI --
gerçek bir yetki yükselmesi değil, sadece erişim kanalı değişiyor. Bu,
"viewer hiçbir yazma uç noktasına erişemez" kuralının **TEK istisnası**
olarak kabul edildi.

**Uygulama:** `app/routes_tokens.py` (`require_user`, admin değil) +
`tests/integration/test_app_panel_postgres.py::test_viewer_can_only_reach_own_token_write_endpoints_all_other_writes_blocked`
bu istisnayı ve TÜM diğer yazma uç noktalarının (bulgu durumu, secret
rotasyonu, elle tetikleme, audit log görüntüleme) viewer için 403 ile
reddedildiğini doğrular.

## 12. ~~A10 kullanıcı yönetimi paneli: admin oluşturma ve TOTP sıfırlama kapsam dışı~~ — GEÇERSİZ (2026-11-09, bkz. #14)

**GÜNCELLEME (2026-11-09):** Bu kararın tek gerekçesi TOTP'nin "sır
paylaşma seremonisi" idi. TOTP kullanıcı kararıyla tamamen kaldırıldığı
için (#14) bu kısıtlama artık GEÇERSİZ -- panelden (`/users`) hem admin
hem viewer oluşturulabilir. `tools/create_admin.py` SADECE ilk bootstrap
(henüz panelde giriş yapabilecek hiçbir kullanıcı yokken) için kalır.
Orijinal (artık geçersiz) karar aşağıda referans için tutuluyor:

### 12. (orijinal, 2026-11-08) A10 kullanıcı yönetimi paneli: admin oluşturma ve TOTP sıfırlama kapsam dışı

**Karar:** master_prompt.md 6 (A10) "kullanıcı oluştur/devre dışı bırak/rol
ver/parola ve TOTP sıfırla" özelliğini panelden (`/users`) sadece
**viewer** hesapları için uyguladık: oluşturma, aktif/pasif, parola
sıfırlama. Yeni bir **admin** hesabı oluşturmak ve TOTP sıfırlamak
(herhangi bir rol için) panelden YAPILAMAZ, `tools/create_admin.py`
(sunucu CLI) gerektirir.

**Gerekçe:** Her iki işlem de bir "sır paylaşma seremonisi" içerir (TOTP
secret/provisioning URI + tek-seferlik kurtarma kodları) ve bunu web
üzerinden güvenli şekilde iletecek bir dışarıdan-kanal yok -- admin'in
ekranında beliren bir sırrı başka bir kullanıcıya web üzerinden
göstermenin kendisi bir sızıntı riski. CLI zaten sunucuya fiziksel/SSH
erişimi olan birinin çalıştırdığı, doğal olarak güvenli bir kanaldır
(mevcut "ilk admin CLI ile oluşturulur" kuralıyla simetrik).

**Yeniden değerlendirme noktası:** Panelden admin oluşturma gerekirse,
QR kod render'ı (`qrcode` paketi, yeni bağımlılık) + bir "TOTP kurulumu
bekleniyor" ara durumu (yeni kullanıcı ilk girişte zorla TOTP enroll
eder) gerekir -- bu Aşama 4/5'te ayrıca değerlendirilebilir, şu an MVP
kapsamı dışında tutuldu (kural 11).

## 13. A5 sahip yönlendirme: CODEOWNERS otomatik tespiti kapsam dışı (2026-11-09)

> **GÜNCELLEME (2026-12-06, kullanıcı kararı):** Repo sahip eşlemesi ("Sahipler"
> menüsü, CSV içe aktarma, analizdeki sahip filtresi, Kapsam'daki "sahipsiz
> repolar" listesi ve Etki alanı'ndaki sahip sütunu) uygulamadan TAMAMEN
> kaldırıldı; `repo_owners` tablosu migration 0018 ile silindi. Aşağıdaki
> bölüm tarihsel kayıttır. Sunucu kaydındaki serbest metin `hosts.owner`
> alanı bu özellikten bağımsızdır ve korunmuştur.

**Karar:** master_prompt.md 6 (A5) sıralaması "CODEOWNERS → GitHub
team/depo eşlemesi (kullanılabilirse) → içe aktarılabilir (CSV) → 'sahipsiz'
listesi" şeklinde. Bu turda SADECE CSV import uygulandı (`app/routes_owners.py`,
`core/owners.py`); CODEOWNERS'ın otomatik okunup parse edilmesi YAPILMADI.

**Gerekçe:** CODEOWNERS tespiti, orchestrator'ın extraction akışına YENİ bir
GitHub API çağrısı (tree'de `.github/CODEOWNERS`/`CODEOWNERS`/`docs/CODEOWNERS`
arama + blob fetch + parse) eklemeyi gerektiriyor -- bu, zaten test edilmiş
Hat A kodunu (orchestrator/extraction.py) genişletmek anlamına gelir ve
gerçek bir test org'unda CODEOWNERS içeren bir repo olmadan ampirik
doğrulanamaz. CSV import, aynı nihai durumu (repo → sahip eşlemesi) sıfır
orchestrator riskiyle sağlıyor.

**Şema hazır:** `repo_owners.source` sütunu `'codeowners'` değerini zaten
kabul ediyor (CheckConstraint) -- CODEOWNERS desteği eklenince şema
değişikliği GEREKMEYECEK, sadece orchestrator'a bir senkron adımı eklenecek.

## 14. TOTP (2FA) kaldırıldı — KULLANICI KARARI (2026-11-09)

**Karar:** master_prompt.md 5'teki "Admin için TOTP (2FA) zorunlu
(kurtarma kodlarıyla); viewer için opsiyonel" gereksinimi kullanıcı
tarafından **tamamen kaldırıldı**. Giriş artık sadece kullanıcı adı +
parola ile yapılır.

**Kapsam:** `core/auth.py` (generate_totp_secret, totp_provisioning_uri,
verify_totp, generate/hash/verify_and_consume_recovery_code fonksiyonları
silindi), `core/models.py` (`users.totp_secret`, `totp_enabled`,
`recovery_code_hashes` sütunları migration 0008 ile DÜŞÜRÜLDÜ),
`app/auth_service.py` (`authenticate()` artık `totp_code` parametresi
almıyor), `app/routes_auth.py` + `login.html` (TOTP alanı kaldırıldı),
`tools/create_admin.py` (TOTP kurulum akışı kaldırıldı), `pyotp` bağımlılığı
`requirements.txt`'den çıkarıldı.

**Yan etki (#12'yi geçersiz kılar):** Admin oluşturmanın TOTP yüzünden
CLI-only olması kuralının gerekçesi ortadan kalktığı için panelden
(`/users`) artık hem admin hem viewer oluşturulabiliyor -- `tools/
create_admin.py` sadece ilk bootstrap için kalıyor.

**Güvenlik notu (şeffaflık icin kayda geçirildi):** Bu, master_prompt.md 5
"Güvenlik gereksinimleri" bölümündeki açık bir maddeyi geriye alan bir
karardır -- sistem artık tek faktörlü (sadece parola) kimlik doğrulama
kullanıyor. Argon2id parola hash'leme, giriş rate-limit + geçici kilitleme
ve oturum güvenliği (HttpOnly+SameSite, boşta zaman aşımı) DEĞİŞMEDİ.

---

# V3 varsayımları (2026-11-24, V3-0) — DOĞRULANMADI

Bunlar V3-0 spike'larında ölçülemeyen noktalardır; ilgili aşamada gerçek
lab VM/gerçek veriyle netleştirilecek.

## 15. RHEL host eşleştirmesi: content-set duyarlılığı

**Varsayım:** `/etc/yum.repos.d/redhat.repo` içindeki etkin repo kimlikleri
(`rhel-8-for-x86_64-baseos-rpms` vb.) sudo'suz okunabilir ve SBOM'a
`aquasecurity:trivy:ContentSet` özelliği olarak eklenince Trivy RHEL
advisory'lerini doğru süzer.
**Neden doğrulanamadı:** Spike UBI 8.4 imajıyla yapıldı (host değil); content-set
verilse de verilmese de çıktı aynıydı, yani Trivy'nin içerik-seti yokken ne
yaptığı (tüm setleri mi varsayıyor?) bu veriyle ayırt edilemedi. EUS/E4S/3.
parti repo içeren gerçek bir RHEL hostta sonuç farklı olabilir.
**Nasıl netleştirilir:** V3-3'te gerçek RHEL lab VM'de: (a) `redhat.repo`
okunabilirliği, (b) content-set'li/siz SBOM farkı, (c) gerekirse Vuls/OpenSCAP
çapraz kontrolü.

## 16. Çalışan kernel dışı eski kernel paketleri

**Varsayım:** Toplayıcı SBOM'unu oluştururken yalnız `uname -r` ile eşleşen
kernel paketini bırakıp diğer `kernel*`/`linux-image-*` paketlerini
düşürmek yeterli ve güvenli. Konteyner spike'ında kernel paketi olmadığı için
TEST EDİLMEDİ (Debian: `linux-image-$(uname -r)`; RHEL: `kernel-core`/`kernel-modules`
sürüm-sürüm eşlemesi farklı).

## 17. 3. parti repo paketlerini tespit için vendor/kaynak verisi

**Varsayım:** RPM'de `%{VENDOR}`/`%{PACKAGER}` yeterli; dpkg'de `Origin`
doğrudan `dpkg-query`'de yok, `apt-cache policy`/`/var/lib/apt/lists/*Release`
gerekebilir (sudo'suz okunur mu belirsiz). Docker-ce/containerd.io/nginx.org/
nodesource/PGDG/mongodb tespiti için paket→repo eşlemesi lab VM'de doğrulanmalı.

## 18. Ubuntu ESM / Pro durumu

**Gözlem:** Ubuntu 20.04 imajında Trivy yalnız 2 bulgu üretti (EOSL=true).
**Varsayım:** ESM'ye özel düzeltmeler Trivy DB'sinde yok; bu yüzden "PATCH_AVAILABLE"
asla ESM'ye bağımlı bir düzeltme için gösterilmez (S4). Ubuntu Pro bağlı
bir hostta davranış TEST EDİLMEDİ.

## 19. Trivy telemetri: bayraksız davranış

`--disable-telemetry` bayrağı VAR (`--help`). Bayraksız çalıştırmada ne
gönderildiği ölçülmedi; çünkü worker `network_mode: none` ve orchestrator'da
her çağrıya bayrak verilecek. Egress testi (V3-5) bayraksız bir deneme de
içermeli (kanıt amaçlı, izole ortamda).


## 20. GitHub `/tags` sıralaması (V3-1 R2)

**Gözlem:** `GET /repos/{o}/{r}/tags` yanıtı (aquasecurity/trivy) yeni→eski sürüm sırasında
döndü. **Varsayım yok:** bu sıra resmi dokümanda garanti edilmedi (isim sırasına yakın
olabilir: `v0.9` > `v0.10`). **Karar:** "son N tag" için sayısal sürüm anahtarıyla kendi
sıralamamız (`orchestrator/refs.py`); sürüm içermeyen tag'ler API sırasıyla sona eklenir.

## 21. NuGet/Packagist ad normalizasyonu (V3-1 B2)

`core.finding_model.normalize_name_for_ecosystem` yalnız korelasyon anahtarında NuGet ve
Packagist adlarını küçük harfe çeker. Gerçek bir NuGet/Packagist lockfile'ıyla OSV-Scanner
çıktısı karşılaştırılmadı; yanlışsa aşırı eşleşme (iki farklı paketin aynı anahtara düşmesi)
teorik olarak mümkün ama bu ekosistemlerde adlar büyük/küçük harfe duyarsızdır.

## 22. Manifest ayrıştırması orchestrator'da (V3-1 R4)

Repo içeriği ilkesi (parse worker'da) bu istisnada **orchestrator**'da uygulanır:
`package.json` (JSON, ≤1 MB, `RecursionError` yakalanır) ve `requirements.txt` satırları
(katı regex). Gerekçe: sonuç yalnızca kısıt dizgesidir; kısıt dizgesi katı beyaz liste
regex'inden geçmeden `univers`'e verilmez. İstenirse worker'a taşınabilir (iş türü eklemek yeterli).
## 23. İmaj kimliği = index/manifest digest'i (V3-2)
`crane digest <etiket>` çok mimarili imajlarda **index digest'ini** döndürür; bu, `docker pull`'un
yazdığı `RepoDigests` ile aynı kimliktir. V3-4'te host envanteri `ImageID` (config digest'i) değil
`RepoDigests` raporlamalı; aksi halde aynı imaj iki farklı varlık görünür. Lab'da doğrulanacak.

## 24. Tek platform (linux/amd64) (V3-2)
Tüm imajlar `IMAGE_PLATFORM` (varsayılan `linux/amd64`) ile çekilir. arm64'te çalışan bir imajın
paket listesi büyük ölçüde aynıdır ama garanti değildir; platformu olmayan imaj NOT_ASSESSED
(`platform_not_found`). Doğrulanmadı: çok mimarili imajlarda amd64/arm64 paket farkı oranı.

## 25. Dockerfile `ARG` varsayılanı = dağıtılan sürüm (V3-2 D1)
CI `--build-arg` ile farklı değer geçebilir; bunu repodan göremeyiz. Varsayılanla çözülen referanslar
`note=via_default_arg` ile işaretlenir ve arayüzde belirtilir. `.env` dosyaları OKUNMAZ (compose
değişkenleri varsayılansız ise UNRESOLVED_REF).

## 26. compose ayrıştırması satır tabanlı (V3-2 D1)
YAML kütüphanesi yok (güvenilmeyen girdide YAML bombası/anchor riski). Yalnız `services.<ad>.image`
okunur; çok satırlı değer, anchor/merge (`<<`), `extends` ile gelen imajlar UNRESOLVED_REF olur.
`COPY --from=<imaj>` ve `RUN --mount=from=<imaj>` içindeki harici imajlar toplanmaz.

## 27. Orchestrator tek süreç (V3-2 staging kilidi)
`STAGING_LOCK` bir `threading.RLock`'tur: yalnız tek orchestrator sürecinde geçerlidir (compose'ta
tek replika, uvicorn tek worker). Birden çok süreç/replika çalıştırılırsa staging için dosya kilidi
(`flock`) gerekir.

## 28. Trivy DB tazeliği = `metadata.UpdatedAt` (V3-2)
Bulgu kapatma kapısı DB'nin YAYIN zamanına bakar (`TRIVY_DB_MAX_AGE_SECONDS`, 72 sa), indirme zamanına
değil: mirror "başarılı" olsa bile yukarı akış bayatsa hiçbir imaj bulgusu kapanmaz.
## 29. Host toplayıcı sudo'suz çalışır (V3-3)
`dpkg-query` (dpkg durum dosyası herkesçe okunur) Ubuntu 20.04'te sudo'suz kullanıcıyla doğrulandı. `rpm -qa`'nın sudo'suz
kullanıcıyla tüm paketleri döndürmesi RHEL'de beklenen davranıştır (rpmdb okunabilir) ama GERÇEK RHEL'de DOĞRULANMADI.
Hardened (ör. `hidepid`, özel rpmdb izinleri) hostlarda envanter eksik/boş dönebilir: boş/eksik çıktı sanity gate'e takılır.

## 30. RHEL content-set (V3-3, #15'i günceller)
UBI 8.4 ile (content-set olsun/olmasın) 1335/1335 doğrulandı; ama UBI'ye özgü olabilir. Toplayıcı v1 repo yapılandırmasını
(`/etc/yum.repos.d/redhat.repo`) TOPLAMAZ (S2 kapsamı dışı). Gerçek RHEL lab VM'inde ölçülmeden RHEL doğruluğu İDDİA EDİLMEZ.

## 31. Aynı CVE, aynı host'ta bir kez (V3-3)
Bulgu anahtarı (host, paket-purl, sürüm, advisory). Aynı paketin birden çok mimarisi (`amd64`+`i386`) ayrı purl olduğundan ayrı bulgu olabilir.

# A0 varsayımları (2026-12-01) — DOĞRULANMADI

## 32. #23 güncellemesi: imaj kimliği
`RepoDigests`'in her zaman registry kimliği taşıdığı varsayımı **yanlış** (containerd store ve Podman'da
yerel build/retag de kayıt üretir). Yeni kimlik önerisi IMAGE_SPIKE §2; A2'de uygulanacak.
Docker 27/28 alan davranışı ve rootless Podman denenmedi.

## 33. rpmdb kilit davranışı
`dnf`/`yum` işlemi sürerken `rpm -qa`'nın bekleme/başarısızlık davranışı ölçülmedi. Varsayım yerine kural:
`timeout` zorunlu; zaman aşımı = tarama `partial/failed`. Lab'da paralel `dnf` ile denenecek.

## 34. Tek motor bulgularının doğruluğu
Trivy/Grype farkının ne kadarının gerçek zafiyet olduğu vendor tracker'larıyla doğrulanmadı (K4).

## 35. Konteyner imajı ≈ host
Toplayıcı ve matcher ölçümleri imajlarda yapıldı: kernel paketleri, 3. parti depolar, Pro/ESM,
subscription/content-set, hardened izinler görülmedi.

# A1 varsayımları (2026-12-01) — DOĞRULANMADI

## 36. Gerçek sunucu davranışı
systemd'li gerçek hostta SSH oturumu sonrası süreç kalmadığı, `sudo` politikası olan sertleştirilmiş
hostlarda (`requiretty`, `secure_path`, SELinux, `AllowGroups`) kurulumun çalıştığı ve toplama yükü
(load/iowait) ölçülmedi. Pilotta (RUNBOOK 13.2) netleşecek.

## 37. Güvenlik duvarı örneği
RUNBOOK 13.1'deki `DOCKER-USER` kuralları denenmedi.

## 38. Kurum registry'si
Alan adı ve kimlik doğrulaması bilinmiyor (kullanıcı sonra verecek). Pull-only `config.json` yolu önceki
aşamada birim testlidir; gerçek kurum registry'sine karşı denenmedi. 443 dışı port kullanan registry için
egress katmanında ek port satırı gerekir.

## 39. Saat dilimi
Bakım penceresi UTC olarak yorumlanır.

# A2 varsayımları (2026-12-01) — DOĞRULANMADI

## 40. Registry hız sınırı mesajı
`crane`'in 429 çıktısı gerçek bir registry'den gözlenmedi; sınıflandırma `429` / `Too Many Requests` /
`TOOMANYREQUESTS` metinlerine dayanır. Eşleşmezse hata `transient` sayılır (bulgu kapanmaz).

## 41. İndirme boyutu
`crane pull`'un manifestte beyan edilenden büyük katmanı reddettiği varsayılır; kötü niyetli registry ile
denenmedi. Savunma: çekim sonrası dizin boyutu kontrolü + boş yer koşulu.

## 42. Podman
Çalışan imaj taraması ve `secscan-docker-save` Podman'da uçtan uca denenmedi.

## 43. `docker save` etkisi
Büyük imajda ve gerçek sunucuda süre / I/O etkisi ölçülmedi; 3 GiB ve 840 sn sınırları tahmindir.

# A3 varsayımları (2026-12-01) — DOĞRULANMADI

## 44. Birleşim hassasiyeti
Tek motorun bulduğu kayıtların gerçek zafiyet oranı vendor tracker'larıyla karşılaştırılmadı (lab/pilot).

## 45. Runtime sürüm eşlemesi
Docker deposu paketlerinin üst sürümü ile Go modülü sürümünün birebir olduğu varsayılır. Gerçek hostta
`docker version` ile karşılaştırılmadı (toplayıcı daemon'a sormaz).

## 46. Kimlik eşleştirme
Motorlar aynı zafiyeti ortak CVE/GHSA kimliğiyle bildirir varsayılır; ortak kimliği olmayan eş kayıtlar iki
ayrı bulgu olur (kayıp değil, tekrar).

## 47. Büyük filo
20–30 sunucu + imajlarda döngü süresi ve DB boyutu ölçülmedi (tek tarama ~2–4 sn/motor).

# A4 varsayımları (2026-12-01) — DOĞRULANMADI

## 48. Gerçek bildirim kanalları
E-posta ve Teams gönderimi testlerde taklit edildi; gerçek SMTP sunucusu ve Teams webhook'u denenmedi.

## 49. Büyük veri
Binlerce bulguda bildirim sorgusu, dışa aktarma ve liste sayfalarının süresi ölçülmedi.

# A5 varsayımları (2026-12-01) — DOĞRULANMADI

## 50. Pilot betiği gerçek dağıtımlarda
`pilot-check.sh` yalnız Debian konteynerinde ve sahte `docker` ile denendi. RHEL ailesi (`/var/log/secure`,
journal biçimi), `sudo` kısıtları ve gerçek dockerd olay yoğunluğu denenmedi.

## 51. Kaçan bulguların nedeni
`expat` CVE-2026-139881 ve `imagemagick` CVE-2026-130657 için neden "veri zaman farkı" olarak tahmin
edildi; yalnız yerel Grype DB'de ilgili kaydın olmadığı doğrulandı, Trivy DB incelenmedi.

## 52. Ubuntu OVAL kriter metni
"has been fixed" / "might be affected" ayrımı Canonical OVAL yorum metnine dayanır (2026-12-01
dosyalarında görülen biçim); biçim değişirse ölçüm aracı güncellenmeli.

# Lab pilotu varsayımları (2026-12-01) — DOĞRULANMADI

## 53. Ev dizini değişikliği diğer dağıtımlarda
root'a ait ev dizini yalnız Ubuntu 26.04 ve Debian 13 VM'lerinde denendi. RHEL ailesi / SELinux, eski
`useradd` / `userdel` sürümleri denenmedi.

## 54. `Identity` alanı
Docker Engine API 1.53'te eklenen `Identity` alanının yerel build'i güvenle ayırdığı varsayımı yalnız web
aramasına (resmî sürüm geçmişi tek satır + üçüncü taraf anlatımlar) dayanır; lab'daki API 1.52'de alan yok.
Kaynak: https://docs.docker.com/reference/api/engine/version-history/

## 55. Ubuntu 26.04 `containerd-app` / `docker.io-app` bulguları
OVAL'de karşılığı yok; doğru ya da yanlış olduğu belirlenmedi.

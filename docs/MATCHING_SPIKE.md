# MATCHING_SPIKE.md (Aşama 0b)

**Amaç:** master_prompt.md §3.3'teki S1 (SBOM → OSV-Scanner offline) ve S2
(lockfile blob → OSV-Scanner offline) stratejilerini küçük fixture'larla
**gerçekten çalıştırıp** doğruluk/süre/offline-çalışabilme kriterlerine göre
karşılaştırmak ve bir öneri sunmak.

**Test ortamı:** `google/osv-scanner` v2.7.0 (resmi GitHub release, Windows
amd64 binary), 2026-11-08. Gerçek şirket verisi KULLANILMADI — tüm
fixture'lar bu oturumda elle oluşturulan sahte/örnek verilerdir (lodash
4.17.15, gin-gonic/gin v1.6.3 — herkese açık, bilinen zafiyetli sürümler).
Testler bu makinede (şirket ağı dışında, izole) çalıştırıldı.

## 1. Offline çalışma — ampirik doğrulama (iddia değil, test edildi)

Yöntem: `HTTP_PROXY`/`HTTPS_PROXY`'yi çözümlenemez bir adrese
(`http://127.0.0.1:1`) ayarlayıp taramayı tekrar çalıştırdım. Eğer araç
gizlice ağa çıkmaya çalışsaydı bağlantı anında reddedilip hata/timeout
verirdi. Her iki senaryoda (normal ortam / kırık proxy) **aynı sonuç, aynı
sürede** üretildi → gerçek bir ağsız çalışma kanıtı (sadece dokümana
güvenmedim).

```
osv-scanner scan source --offline --format json -L fixture/package-lock.json
```
- Kırık proxy ile: ✅ başarılı, 1 paket (lodash@4.17.15), **5 vulnerability**
  (GHSA-29mw-wpgm-hmr9, GHSA-35jh-r3h4-6jhm, GHSA-p6mc-m468-83gw,
  GHSA-r5fr-rjxr-66jc, GHSA-xxjr-mmjv-4gpg) — sonuç normal ortamla **bit bit
  aynı**.

**Sonuç:** `--offline` (DB önceden `--download-offline-databases` ile
indirilmiş olmak kaydıyla) gerçekten ağsızdır. master_prompt.md §5'in
"varsayılanın çevrimiçi olabileceğini varsay" uyarısı **doğru** çıktı
(bkz. VERIFIED_FACTS.md — varsayılan mod `--data-source=deps.dev` ile
çevrimiçidir); üretimde **her çalıştırmada açıkça `--offline` geçilmeli**,
asla varsayılana güvenilmemeli.

## 2. S2 — Lockfile tabanlı (package-lock.json, go.mod)

- **npm:** `fixture/package-lock.json` (lodash@4.17.15) → 5 doğru bilinen
  CVE/GHSA bulundu, JSON'da `affected[].ranges[].events` içinde
  `introduced`/`fixed` alanları var (patchability hesabı için gerekli ham
  veri bu).
- **Go:** `fixture_go/go.mod` (`github.com/gin-gonic/gin v1.6.3`) → 5
  vulnerability bulundu. **go.mod doğrudan "lockfile" tipi olarak tanındı**
  (go.sum'a gerek yok) — VERIFIED_FACTS.md madde 8'deki düzeltmeyi
  doğruluyor. Not: `call-analysis` (govulncheck) adımı Go toolchain
  olmadığı için "failed" uyarısı verdi ama bu **opsiyonel/deneysel** bir
  özellik (varsayılan açık değil, `--call-analysis=go` ile açılır);
  temel lockfile taraması bundan etkilenmedi.
- Monorepo/çoklu-lockfile senaryosu (master_prompt §3.2.8: "lockfile
  bazında" bağımsız başarı/başarısızlık) bu spike'ta ayrıca test
  edilmedi — tek-lockfile fixture'larla sınırlı kaldı; Aşama 2'de gerçek
  monorepo fixture'ıyla (bkz. §8 test planı madde 14) doğrulanacak.

## 3. S1 — SBOM tabanlı (CycloneDX)

- Minimal CycloneDX 1.5 SBOM (`{"components":[{"name":"lodash",
  "version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}]}`) `--offline`
  modda, kırık proxy ile verildi → **aynı 5 vulnerability**, kırık proxy
  altında da başarılı.
- **Önemli doküman notu:** `--sbom`/`-S` flag'i v2.7.0'da **DEPRECATED**;
  SBOM dosyası artık dizin taraması (`scan source <dir>`) sırasında
  dosya içeriğinden otomatik algılanıyor (plugin sistemi, `--x-plugins`).
  Bu, resmi dokümanın (offline-mode sayfası) SBOM'dan bahsetmemesinin
  nedeni olabilir — SBOM artık ayrı bir "mod" değil, genel dosya
  algılamasının bir parçası. **ASSUMPTIONS.md madde 1 bu testle
  ÇÖZÜLDÜ: S1 de `--offline` ile tam çalışıyor.**

## 4. JSON çıktı şeması (her iki strateji için aynı)

```
{
  "results": [
    {
      "source": {"path": "...", "type": "lockfile" | "sbom"},
      "packages": [
        {
          "package": {"name", "version", "ecosystem", "purl"},
          "groups": [{"ids": [...], "aliases": [...], "max_severity": "..."}],
          "vulnerabilities": [
            {
              "id": "GHSA-...", "aliases": ["CVE-..."], "summary", "details",
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/..."}],
              "affected": [{"package": {...}, "ranges": [{"type": "SEMVER",
                  "events": [{"introduced": "x"}, {"fixed": "y"}]}],
                  "database_specific": {...}}],
              "database_specific": {"severity": "HIGH", "cwe_ids": [...]}
            }
          ]
        }
      ]
    }
  ]
}
```

**S1 ve S2 çıktı şeması BİT BİT AYNI** (`package/groups/vulnerabilities`
yapısı ikisinde de identik). Bu, hangi strateji seçilirse seçilsin ingest/
normalize katmanının (master_prompt.md §3.4 adaptör arayüzü) **tek bir**
parser ile yazılabileceği anlamına geliyor.

**Önemli boşluk — Aşama 2'de ele alınmalı:** `severity[].score` CVSS
**vektör string**'idir (`CVSS:3.1/AV:N/...`), **sayısal skor değil**.
master_prompt.md §1 ve §6 (CVSS≥7.0 görünüm politikası) sayısal skor
gerektiriyor. İki seçenek: (a) `database_specific.severity` (LOW/MEDIUM/
HIGH/CRITICAL gibi kaba etiket) kullan, (b) CVSS vektöründen taban skoru
hesapla (CVSS v3.1 formülü kamuya açık, saf fonksiyon olarak yazılabilir
veya olgun bir kütüphaneyle — kural 3 gereği sıfırdan "skorlama motoru"
değil, tek, iyi test edilmiş bir formül hesaplayıcısı). **Öneri: (b)** —
kaba etiket CVSS eşiğini (≥7.0) doğru temsil etmeyebilir (örn. "HIGH"
etiketi CVSS 7.0-8.9 aralığına denk gelir ama kesin değildir).

## 5. Disk/performans gözlemleri (Aşama 2'de ölçülüp docs/PERF.md'ye taşınacak)

- Offline DB boyutu (bu spike'ta indirilen): **npm ~210 MB**, **Go ~13 MB**
  (ekosisteme göre değişir — tüm ekosistemler indirilirse mirror disk
  ihtiyacı birkaç GB olabilir, kapasite planlamasında not edilmeli).
- Her CLI çalıştırması DB zip'ini **yeniden yüklüyor** (`Loaded npm local
  db from .../all.zip` her seferinde log'da çıktı) — kalıcı bir daemon/
  süreç yok. Tek dosya/tek repo için ilk çalıştırma ~17s (DB indirme
  dahil), DB cache'lenmişken ~10s. Bu, §3.5'teki "commit sonrası anında
  eşleştirme" hedefi (dakikalar içinde) için **yeterli** görünüyor ama
  yüksek-frekanslı tetikleyici fırtınasında (çok sayıda ardışık commit)
  her job için DB'nin yeniden yüklenme maliyeti Aşama 2'de gerçek ölçekte
  ölçülmeli (kural 11: ölç, sonra optimize et).

## 6. Öneri

**KULLANICI KARARI (2026-11-08): S2 ONAYLANDI.** S2 (lockfile blob →
OSV-Scanner offline), master_prompt.md §3.3'teki eşleştirme stratejisi
olarak seçildi.

Gerekçe:
1. Hat A zaten her repo için değişen lockfile blob'larını indiriyor
   (§3.2) — bu blob'u doğrudan osv-scanner'a vermek, ayrıca bir SBOM
   üretim adımı eklemekten daha basittir (kural 11).
2. master_prompt §3.2.8'in "lockfile bazında bağımsız başarı/başarısızlık"
   gereksinimi, doğal olarak lockfile-başına ayrı `osv-scanner` çağrısıyla
   karşılanır; SBOM'da tüm bileşenler tek dosyada birleşirse bu ayrım
   kaybolabilir.
3. S1 ile S2'nin çıktı şeması bit bit aynı olduğu için bu seçim gelecekte
   (ör. CycloneDX export özelliği devreye girince, v1.1) **S1'e geçişi
   ucuz** bırakıyor — tek parser iki girdi tipini de okuyabilir.

**S1, şimdilik kullanılmıyor ama şeması doğrulandığı için v1.1'deki
CycloneDX/VEX export özelliği (§2) geldiğinde aynı altyapı export
tarafında yeniden kullanılabilir.**

## 7. Doğrulanan/doğrulanamayan özet

| Soru | Durum |
|---|---|
| Offline çalışma gerçek mi (sadece dokümana güvenme, test et)? | **AMPİRİK DOĞRULANDI** (kırık proxy testi) |
| SBOM + offline birlikte çalışıyor mu? | **AMPİRİK DOĞRULANDI** (ASSUMPTIONS.md madde 1 çözüldü) |
| go.mod lockfile olarak tanınıyor mu? | **AMPİRİK DOĞRULANDI** |
| S1/S2 JSON şeması aynı mı? | **AMPİRİK DOĞRULANDI** (identik) |
| CVSS sayısal skor doğrudan geliyor mu? | **HAYIR** — vektörden hesaplanmalı (yeni bulgu, Aşama 2 tasarımına girdi) |
| Monorepo/çoklu-lockfile bağımsız hata izolasyonu | **TEST EDİLMEDİ** (Aşama 2 fixture'ında yapılacak) |
| pom.xml gerçek "resolved" sürüm üretiyor mu (offline)? | **TEST EDİLMEDİ** — ASSUMPTIONS.md madde 5'te açık kaldı |

---

# V3-0 / R1 — Trivy ikinci motor ölçümü (2026-11-24)

**Durum: ÖN ÖLÇÜM (fixture). Karar kriteri için insan seçimli 5–10 gerçek repo
ölçümü BEKLENİYOR — kalıcı ekleme onayı bu ölçümden sonra istenecek.**

Yöntem: aynı fixture'lar OSV-Scanner 2.7.0 (`--offline --offline-vulnerabilities`)
ve Trivy 0.76.2 (`fs --scanners vuln --offline-scan --skip-db-update ...`, bayrak
listesi: VERIFIED_FACTS V3-0 #1) ile bozuk proxy (`127.0.0.1:1`) altında
çalıştırıldı; ikisi de ağsız tam sonuç üretti. Eşleştirme: kayıtlar (paket@sürüm,
ID ∪ alias) kümeleriyle kesişimden kümelendi. Ölçüm betikleri oturum
scratchpad'indeydi; kalıcı araç V3-1'de `tools/` altına alınacak.

Fixture'lar (sentetik): npm lodash 4.17.15, go.mod gin v1.6.3, Cargo.lock
(rust-crypto 0.2.36, chan 0.1.23, time 0.1.43, smallvec 0.6.9), requirements.txt
(requests 2.19.1, Django 2.2.0, PyYAML 5.3, embiggen 0.11.97), Gemfile.lock
(nokogiri 1.10.0, rack 2.0.5).

| Ekosistem | Her iki motor | Yalnız OSV | Yalnız Trivy |
|---|---|---|---|
| npm | 5 | 0 | 1 |
| Go | 3 | 0 | 0 |
| crates.io | 6 | 2 | 0 |
| PyPI | 50 | 1 | 0 |
| RubyGems | 83 | 0 | 3 |
| **Toplam** | **147** | **3** | **4** |

Yalnız-tek-motor kayıtlarının değerlendirmesi (elle, OSV kaydı/aralığı okunarak):

- **Yalnız OSV (3) — 3'ü de gerçek benzersiz:** `RUSTSEC-2016-0005` (rust-crypto
  0.2.36), `RUSTSEC-2018-0014` (chan 0.1.23), `MAL-2026-5314` (embiggen 0.11.97,
  kötü amaçlı paket). Üçünde de CVE/GHSA kimliği YOK; Trivy bu kimlik türlerini
  taşımıyor (VERIFIED_FACTS V3-0 #10).
- **Yalnız Trivy (4):** `NSWG-ECO-516` (lodash, CVE'siz Node Security WG kaydı —
  benzersiz gerçek olma ihtimali yüksek, kaynak metin okunmadı) ve nokogiri 1.10.0
  için 3 kayıt (CVE-2022-24839, CVE-2022-23437, GHSA-g9g8-vgvw-g3vf). İlk ikisi
  bilgime göre yalnız **JRuby** etkiliyor ve fixture `PLATFORMS: ruby` → **olası
  yanlış pozitif** (advisory metni bu oturumda DOĞRULANMADI). Üçüncüsü
  adjudicate edilmedi.
- Özet: fixture'da OSV'nin benzersiz katkısı 3 gerçek; Trivy'nin 1 olası gerçek +
  3 olası FP. **Bu, Trivy'nin değerini tek başına göstermez**; asıl soru gerçek
  repolarda (npm/Maven/PyPI transitif ağaçları) ölçülecek.

Yan bulgular:

1. Kimlik uzayları farklı: birleştirme `ID ∪ alias` kesişimiyle yapılmalı. OSV
   şeması `related`/`upstream` alanı da kullanıyor — bazı eşdeğer kayıtlar
   `aliases`'ta görünmüyor (ör. nokogiri GHSA kayıtları `aliases: None`).
   Kümeleme yalnız `aliases`'a dayanırsa iki motor için sahte "benzersiz" çıkar.
2. Trivy `--list-all-pkgs` varsayılan **true** (JSON'da `Packages`): Trivy aynı
   çağrıda tam envanteri de veriyor. Mevcut Hat A (kendi lockfile ayrıştırıcıları)
   yalnız 11 dosya adını tanıyor; pnpm-lock.yaml, requirements.txt, uv.lock,
   pdm.lock, bun.lock, pom.xml, packages.config, deps.json vb. kapsam dışı
   (`orchestrator/extraction.py:40-52`). **Ayrı karar, V3-1'de önerilecek.**
3. İmaj/host eşleştirmesi Trivy ile spike edildi (docs/V3_ANALYSIS.md §4);
   R1'in "ikinci motor" kararı yalnız repo SCA ile ilgilidir.
## V3-5 doğruluk (precision/recall) yenilemesi (2026-11-24)

Bu tablo yalnızca **ölçülenleri** içerir; ölçülmeyenler açıkça belirtilmiştir.

| Hat | Ölçüt | Sonuç | Kanıt |
|---|---|---|---|
| Repo SCA (V3-1) | Non-CVE advisory'lerin (RUSTSEC, MAL-, GO-, GHSA-only) bulgu üretmesi | 5/5 golden fixture bulgu üretti | `test_v3_noncve_postgres.py` |
| Repo SCA (V3-1) | Recall: yeni advisory (canary) uçtan uca | günlük canary; başarısızlıkta alarm | `test_v3_canary_postgres.py` |
| İmaj (V3-2) | SBOM→`trivy sbom` vs doğrudan imaj taraması | **67/67** (debian 10), temizlenmiş SBOM ile de aynı | VERIFIED_FACTS #17 |
| Sunucu (V3-3) | Toplayıcı→üretim kod yolu→Trivy vs imaj ground-truth | **Debian 67/67, Ubuntu 2/2, UBI 8.4 1335/1335** | VERIFIED_FACTS #24 |
| Sunucu (V3-3) | 3. parti sınıflama yanlış pozitif oranı | Maintainer yöntemi %12 (reddedildi); ad+sürüm eki yöntemi 0/84 (Debian 10), 0/92 (Ubuntu), 0/190 (UBI) | `test_official_distro_packages_are_not_flagged_third_party` |
| Repo SCA | **Gerçek repolarda** tek-motor benzersiz bulgu / FP oranı (R1) | **ÖLÇÜLMEDİ** (insan seçimli 5-10 repo bekleniyor) | `tools/engine_union.py` hazır |
| Repo SCA | Dependabot karşılaştırması (gerçek org) | **ÖLÇÜLMEDİ** (canlı veri/token gerekir) | `tools/dependabot_compare.py` hazır |
| Sunucu | Gerçek RHEL doğruluğu (content-set/advisory), Vuls/OpenSCAP çapraz kontrolü | **ÖLÇÜLMEDİ** (lab VM) | ASSUMPTIONS #30 |
| Sunucu | Ubuntu ESM / vendor-ESM düzeltmeleri gerçek veriyle | **ÖLÇÜLMEDİ** | VERIFIED_FACTS #27 |
| Docker engine (S5) | OSV Go eşlemesi hassasiyeti | **ÖLÇÜLMEDİ**, uygulanmadı | VERIFIED_FACTS #28 |

**Precision hakkında dürüst not:** imaj ve sunucu bulguları, Trivy'nin vendor DB'lerine (Debian Security Tracker, Alpine secdb, RHEL OVAL, GHSA…) güvenir;
bizim tarafımızda sürüm karşılaştırması YOKTUR. "Birebir ground-truth" ifadesi, hattımızın Trivy'nin kendi çıktısını DEĞİŞTİRMEDEN taşıdığını gösterir; Trivy'nin
kendi precision/recall'ını (ör. EOL OS'te eksik veri, ESM) ölçmez. EOL tabanlı imaj/host'larda sonuçlar eksik olabilir ve arayüzde böyle işaretlenir.

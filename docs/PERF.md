# PERF.md — Aşama 2 performans ölçümleri

Bu ölçümler **gerçek bir GitHub hesabına karşı** (23 repo, App ID 5661812),
gerçek OSV-Scanner v2.7.0 binary'si ve gerçek offline advisory DB'lerle
(KEV, EPSS, 8 ekosistem) canlı `docker compose` stack'inde yapılmıştır
(2026-11-08). Sentetik benchmark değil.

## 1. Mirror senkronu (günlük, tek seferlik maliyet)

| Kaynak | Boyut/kayıt sayısı | Not |
|---|---|---|
| osv-npm | 220 052 609 bayt (~210 MB) | En büyük ekosistem DB'si |
| osv-PyPI | 37 666 406 bayt (~36 MB) | |
| osv-Go | 12 828 902 bayt (~13 MB) | |
| osv-Packagist | 11 107 565 bayt | |
| osv-Maven | 10 527 068 bayt | |
| osv-crates.io | 3 799 768 bayt | |
| osv-RubyGems | 5 213 495 bayt | |
| osv-NuGet | 2 697 117 bayt | |
| KEV | 1 769 kayıt | GitHub mirror (cisagov/kev-data) üzerinden — doğrudan cisa.gov 403 döndürüyor |
| EPSS | 401 675 kayıt | |

**Toplam süre (8 ekosistem + KEV + EPSS, sıralı indirme + SHA256 doğrulama + CSV parse):
~3 dakika.** Baskın maliyet npm DB'sinin indirilmesi + checksum hesaplanması.

**Bilinen iyileştirme fırsatı (ölçüldü, henüz uygulanmadı — kural 11: ölç,
sonra optimize et):** Şu an tüm mirror senkronu TEK bir DB transaction'ı
içinde yapılıyor (`orchestrator/main.py::_run_daily_jobs`), yani ~3 dakika
boyunca tek bir DB bağlantısı açık kalıyor. Gerçek ölçekte (çok sayıda eş
zamanlı bağlantı varsa) ekosistem başına ayrı transaction'a bölünmesi
düşünülebilir. Şu an tek-orchestrator senaryosunda sorun gözlenmedi.

## 2. Hat A (envanter çıkarma) + anlık Hat B (eşleştirme) — repo başına

| Repo | Lockfile | Bileşen sayısı | Gözlenen süre (tetikleyici → bulgu DB'de) |
|---|---|---|---|
| mustafaic/Nexus | go.mod | 1 | ~10 sn (elle tetikleme → extraction → immediate match tamamlandı) |
| mustafaic/ai_scan | frontend/package-lock.json | 989 | ~12.7 sn (blob indirme + worker parse + worker osv-scan + ingest) |
| lockfile'sız repolar (18 repo) | — | 0 | ~1 sn (tree çekildi, lockfile bulunamadı, iş tamamlandı) |

**Sonuç:** Bileşen sayısı arttıkça süre lineer-altı büyüyor (worker'ın tek
osv-scanner çağrısı tüm bileşenleri aynı anda işliyor; darboğaz GitHub API
round-trip'leri ve tek worker instance'ının seri işleme sırası).

## 3. Uçtan uca commit → bulgu gecikmesi (hedef: master_prompt.md 3.5.4)

Gerçek bir commit ile ölçüm bu oturumda yapılmadı (kullanıcının gerçek
reposuna test commit'i atmak onay gerektirir). Bunun yerine **ölçülen alt
bileşenlerden teorik üst sınır** hesaplanmıştır:

```
hızlı yoklama gecikmesi      : 0-60 sn  (POLL_INTERVAL_SECONDS, varsayılan 60)
debounce penceresi           : 0-20 sn  (DEBOUNCE_WINDOW_SECONDS, varsayılan 20)
claim loop tick               : 0-2 sn   (CLAIM_LOOP_INTERVAL_SECONDS, varsayılan 2)
Hat A + anlık Hat B           : 1-15 sn  (olcum: bolum 2, repo buyuklugune gore)
---------------------------------------------------------------
TOPLAM (tipik)                 : ~30-90 saniye, en kötü durum ~150 sn
```

Bu, master_prompt.md 3.5.4'teki "yoklama modunda birkaç dakika" hedef
taslağının **içinde**. `commit_to_finding_seconds` ve `trigger_detection_seconds`
metrikleri `/metrics`'e henüz eklenmedi (Aşama 4'te A8/SLA ile birlikte
gerçek commit testiyle doğrulanacak; `docs/LIMITATIONS.md` Aşama 5'te
yazılacak, bilinen sınırlama olarak bu belgede işaretli kalacak).

## 4. Gerçek bulgu doğruluğu (yan ürün — doğruluk kanıtı)

Canlı taramada bulunan gerçek örnek: `mustafaic/ai_scan`'daki
`brace-expansion@5.0.5` için 7 farklı GHSA ID, her biri doğru CVSS skoru ve
**o vulnerability'ye özel** doğru fix_version önerisiyle (5.0.6 — 5.0.12
arası, en küçük düzeltme sürümü her biri için ayrı hesaplandı, kural: 4.1).
Toplam: **990 bileşen, 4 repo, 231 gerçek bulgu** (hiçbiri sentetik fixture
değil).

## 5. Worker izolasyonu — ek bulgu (düzeltildi)

Canlı testte **gerçek bir bug** bulundu ve düzeltildi: orchestrator (root)
ve worker (non-root UID 10001) aynı paylaşılan `staging` Docker volume'una
yazıyor; orchestrator önce dizini oluşturduğunda worker'ın içine yazma
izni olmuyordu (`PermissionError: [Errno 13]`). `core/worker_protocol.py`
artık paylaşılan `input/`/`output/` dizinlerini `0o777` ile oluşturuyor
(gerekçe: bu tek-makine içinde paylaşılan bir staging alanı, gerçek
izolasyon sınırı `network_mode:none` + `cap_drop: ALL` + `read_only`
rootfs'tir — bkz. master_prompt.md 5). Düzeltme sonrası canlı testte sıfır
hata ile 81 iş tamamlandı.

## 6. V3-1 ölçümleri (2026-11-24)

Bu bölüm **ölçülenleri** ve **ölçülemeyenleri** ayırır. Gerçek şirket repolarına/GitHub
App'ine bu oturumda erişilmedi; GitHub ölçümleri **herkese açık** bir repoda
(aquasecurity/trivy, kimliksiz, 60 istek/saat limiti) yapıldı.

| Ölçüm | Sonuç | Kapsam/Not |
|---|---|---|
| R2: ek ref listesi (`branches` + `tags`, 100'lük sayfalar) | **3 istek, 1.0 s** (2 sayfa dal + 1 sayfa tag) | Kalıp `release/*,backport-*` + son 3 tag; repo başına üst sınır 10 ref |
| R2: bir ref'in taranması (`tree` + blob'lar) | tree **0.6 s** (5 109 girdi, truncated=false); blob başına **~0.3 s** | Bu repo test fixture'ları yüzünden **80+ lockfile** içeriyor (en kötü durum): ilk taramada ~25 s indirme + worker ayrıştırma. Normal repo 1–5 lockfile |
| R2: ref başına GitHub istek maliyeti | `2 + ceil(dal/100) + ceil(tag/100)` liste isteği/repo/saat + değişen ref başına `1 + (lockfile sayısı)` | Hiçbir kalıp yapılandırılmamışsa **0 istek** (test: `test_no_github_calls_when_extra_refs_disabled`) |
| R4: manifest aralık eşleşmesi, npm DB'si (210 MB zip) tek geçiş | **20.3 s**, 200 aranan paket için 112 kayıt / 158 aralık kontrolü | Hat B döngüsünde (6 saatte bir) PyPI için ~5 s ek (37 MB); orchestrator tek iş parçacığında |
| Hibrit Hat A: Trivy envanter işi (pnpm-lock, izole worker: network none, ro rootfs) | **0.09–0.2 s** (ilk çalıştırma 0.2 s) | Tek paketlik lockfile; büyük lockfile'da ölçülmedi |
| R7: canary (gerçek osv-scanner, izole worker) | tek SBOM taraması **birkaç yüz ms** (kayıt ≈ 2.8 ms osv-scanner raporu) | DB yazımı savepoint'te geri alınır |

**ÖLÇÜLMEDİ (bilinçli):** (a) canlı şirket org'unda ek ref'lerin toplam süresi ve rate-limit etkisi;
(b) 6 saatlik Hat B'nin tam yük altında süresi (PERF §1'deki mirror ≈3 dk + eşleştirme);
(c) Trivy envanterinin 1000+ bileşenli lockfile'lardaki süresi. Bunlar V3-1 sonrası canlı
ortamda `ref_check` / `hat_b` job süreleri (`/metrics`: `job_duration_seconds`) ile izlenmeli.

R3 etkisi: Hat B aralığı 24 saatten **6 saate** indi → yeni advisory'nin bulguya dönüşme gecikmesi
en kötü 24 s'den **~6 s + mirror aralığına** (varsayılan 24 s; mirror daha sık istenirse
`MIRROR_SYNC_INTERVAL_HOURS`) düşer. Not: yeni advisory, **mirror çekilene** kadar görünmez; Hat B'yi
6 saate çekmek tek başına yeterli değildir, `MIRROR_SYNC_INTERVAL_HOURS` ile birlikte düşünülmeli.
## 7. V3-2 imaj hattı ölçümleri (2026-11-24, tek makine, kurum dışı ağ)

| Ölçüm | Değer |
|---|---|
| Trivy DB indirme (`--download-db-only`, 1.82 GB) | 21 sn; ikinci çağrı (NextUpdate gelmedi) 0 sn (atlanır) |
| `debian:10-slim` envanter işi (worker, layout → CycloneDX) | 1.1 sn (84 paket) |
| Eşleştirme işi (`trivy sbom`, 67 bulgu) | 0.17 sn |
| Saklanan envanter (debian slim) | 5.5 KB gzip (ham 171 KB; temizlenmiş 87 KB) |
| node:18-alpine | 221 paket → 139 bulgu (101 OS + 39 `node-pkg`) |
| Uçtan uca (resolve + manifest kontrolü + çekim + envanter + eşleştirme, 2 imaj) | tek döngü, saniyeler (ağ ağırlıklı) |

**Ölçülmedi:** büyük (>500 MB) imajlar; çok sayıda eşzamanlı digest; staging kilidi altında uzun imaj işlerinin
repo taramasını geciktirme süresi (en kötü durum: bir imaj envanter işi 600 sn timeout'a kadar worker'ı tutar).
## 8. V3-3 sunucu hattı ölçümleri (2026-11-24, Docker laboratuvarı)

| Ölçüm | Değer |
|---|---|
| Toplayıcı çıktısı | Debian 10: 8.6 KB, Ubuntu 20.04: 11 KB (sshd hedefi 12.8 KB / 107 paket), UBI 8.4: 15 KB |
| SBOM (gzip, saklanan) | ~4 KB / host taraması |
| Ayrıştırma + SBOM üretimi (84-190 paket) | milisaniyeler (birim testlerde gözlenmedi; ölçüm ayrıca yapılmadı) |
| Eşleştirme işi (`trivy sbom`) | 0.1-0.3 sn (UBI 1335 bulgu dahil birkaç sn altı) |

**Ölçülmedi:** gerçek ağ üzerinde SSH gecikmesi; yüzlerce host; büyük paket envanterli (10k+) hostlar; Trivy DB 12 saatlik güncellemeyle eşleştirme yeniden-koşu süresi (host sayısıyla doğrusal).

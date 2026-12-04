# A3 Report — Host Matching Pipeline

Tarih: 2026-12-01. Önceki aşama: [A2_REPORT.md](A2_REPORT.md). Onaylar: **K4** (Trivy + Grype birleşimi),
**K5** (container runtime eşlemesi).

## Done

| Şartname | Uygulama |
|---|---|
| S3 eşleştirme + K4 | Trivy ana, Grype ikinci (sunucu + imaj OS paketleri); lehçe çevirici; bulguda motor ve çelişki bilgisi |
| S4 doğruluk | Backport (gerçek çıktılarla test), çalışan kernel, `NO_FIX_YET`, ESM/EUS kanalı kapalı, CPE eşleşmesi yok; EOL/`EOL_UNKNOWN`, 3. parti NOT_ASSESSED |
| S5 + K5 | docker-ce, docker-ce-cli, containerd.io, compose/buildx eklentisi, runc → OSV Go, offline |
| S6 anahtar | `(sunucu, zafiyet, kaynak paket)`; migration **0015** eski satırları birleştirir |
| S6 sanity gate | Her etkin motor + taze DB şartı; kapanış yalnız bulguyu bildiren motorlar başarılıysa |
| RHEL kapısı | `RHEL_VALIDATED=false`: prod'da eşleştirme yok; non-prod'da "doğrulanmadı" |
| Panel | Motor rozetleri, kaynak paket + ikili listesi, runtime paketleri, Coverage yeni sınıflar |

Yeni ayarlar: `GRYPE_ENABLED` (**true**), `GRYPE_DB_UPDATE_URL`, `GRYPE_DB_MAX_AGE_SECONDS`,
`RHEL_VALIDATED` (false). Yeni volume `grype_db`, yeni dış alan adı `grype.anchore.io`.

## Defects found and fixed (A3 geliştirmesinde)

1. Motor "çelişkisi" tanımı eyleme dönüşmeyen farkları işaretliyordu (E2E'de 104 kayıt).
2. RHEL kapısı yalnız zamanlayıcıdaydı; eşleştirme fonksiyonuna da eklendi.

## Tests

1036 test geçti (A2: 968). Fikstürler gerçek Trivy/Grype/OSV çıktılarından. E2E ve migration kanıtı:
[VERIFIED_FACTS.md](VERIFIED_FACTS.md) "A3 doğrulamaları", ölçümler [MATCHING_SPIKE.md](MATCHING_SPIKE.md) "A3".
Eşleşme sırası düzeltmesi (aynı zafiyet farklı kimlik) E2E'den sonra yapıldı: yalnız testle doğrulandı.

## Not verified

Gerçek sunucu ve abonelikli RHEL; birleşim ve runtime eşlemesinin precision'ı; büyük filo süresi; panelin
tarayıcıda gözle kontrolü. [ASSUMPTIONS.md](ASSUMPTIONS.md) #44–47, [LIMITATIONS.md](LIMITATIONS.md) #70–78.

## Deviations

- Debian/Ubuntu için `/var/lib/dpkg/status`'tan rootfs kurma yolu kullanılmadı; SBOM yolu iki motorda da tam parite verdi.
- Grype'ın NVD (CPE) eşleşmeleri bilinçli olarak dışlandı.
- Birleşim varsayılan **açık** (tarama özellikleri açıldığında).
- Runtime bulguları ayrı güven alanı yerine motor etiketi ve notla işaretlenir.

## Not in A3

Bildirim, dışa aktarma, aksiyon metinleri, UI bütünlüğü (A4) · pilot, IMPACT/EGRESS raporu (A5). Onaysız: K2.

## Task list

- [x] Grype spike: offline, lehçe paritesi, ESM, egress
- [x] Adaptör, DB mirror, worker işi, birleşim, kapanış kuralları
- [x] Kaynak paket anahtarı + migration 0015
- [x] Runtime eşlemesi, RHEL kapısı, panel
- [x] Çalıştırıp doğrula: test paketi, migration turu, E2E (SSH → üç motor → bulgu)
- [ ] İnsan: iç registry alan adı; ilk gerçek sunucuda kuru envanter; RHEL lab doğrulaması

> A4 notu: bu surumde panel imaji `adapters` paketi olmadan acilamiyordu; bkz. [A4_REPORT.md](A4_REPORT.md).

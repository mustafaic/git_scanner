# A2 Report — Image Pipeline

Tarih: 2026-12-01. Önceki aşama: [A1_REPORT.md](A1_REPORT.md).

## Done

| Şartname | Uygulama |
|---|---|
| D1 repo referansları | Etiket → digest → **platform digest**; arayüzde "kaynak: repo / yaklaşık" |
| D2 çalışan imajlar | `image_instances` imaj hattına bağlandı; "kaynak: sunucuda çalışan / kesin" |
| D3 edinim | Registry'den digest ile; ikinci depo adayı; 429'da tur durur, deneme sayılmaz; LOCAL_BUILD vb. neden koduyla NOT_ASSESSED |
| D3 `docker save` | Yazıldı, **varsayılan kapalı** (ayrı kurulum, anahtar, overlay, elle çalıştırma, admin onayı) |
| D4 | Değişmedi (yalnız vuln, ağsız worker) |
| D5 | Digest dedup + fan-out; SBOM'dan yeniden eşleştirme; `IMAGE_NOT_RUNNING` + yanlış kapanış korumaları; `HOST_REMOVED` |
| D6 | Değişmedi (limitler, silme); kötü niyetli katman E2E'de denendi |
| Fan-out görünümü | İmaj listesi/detayı, bulgular, sunucu sayfası, Coverage, blast radius |

Yeni ayarlar: `HOST_IMAGE_SCAN_ENABLED` (false), `HOST_IMAGE_SAVE_ENABLED` (false). Migration **0014**.

## Defects found and fixed

1. Registry hata sınıflaması digest/port içindeki `404`/`401`/`403` rakamlarını kalıcı hata sayıyordu (A2 öncesi).
2. (A2 geliştirmesinde, testle) Hız sınırı "doğrulanamadı" sayılınca eski imaj erken kapanıyordu.
3. (A2 geliştirmesinde, inceleme) Biten koruma alanı silinmediği için sonraki retag kapanmış bulguları açabiliyordu.
4. (E2E) Yanlış anahtarla alınan toplayıcı çıktısı arşiv diye kaydediliyordu.
5. (Testle) Geçersiz SBOM'lu arşiv içe aktarmada boş imaj satırı bırakıyordu.

## Tests

968 test geçti (A1: 891). E2E ve kurulum kanıtları: [VERIFIED_FACTS.md](VERIFIED_FACTS.md) "A2 doğrulamaları".
Düzeltme 3, E2E'den **sonra** yapıldı: yalnız entegrasyon testiyle doğrulandı.

## Not verified

Gerçek sunucu, kurum registry'si ve kimliği, gerçek 429, egress proxy üzerinden imaj çekimi, Podman,
büyük imajda `docker save` etkisi, panelin tarayıcıda gözle kontrolü. [ASSUMPTIONS.md](ASSUMPTIONS.md) #40–43,
[LIMITATIONS.md](LIMITATIONS.md) #61–69.

## Deviations

- LRU temizlik yok (içerik hemen siliniyor, envanter yaşa göre).
- "Base imaj X→Y" aksiyonu yok (K2 onaysız).
- Advisory geri çekilmesi için ayrı kapanış gerekçesi yok.
- `docker save` onayı panelde değil CLI'de; executor sunucu bazında onayı denetlemez.

## Not in A2

RHEL kapısı, `source_package` anahtarı, host eşleştirme (A3) · bildirim/dışa aktarma/aksiyon (A4) · etki ve
egress otomatik doğrulaması (A5). Onay bekleyenler: K2, K4, K5.

## Task list

- [x] Platform digest anahtarı, repo + sunucu birleştirme, eski kayıt taşıma
- [x] Fan-out görünümleri, NOT_ASSESSED neden kodları
- [x] `IMAGE_NOT_RUNNING`, korumalar, `HOST_REMOVED`
- [x] Hız sınırı, ikinci depo, hata sınıflaması
- [x] `docker save` yolu (kapalı)
- [x] Çalıştırıp doğrula: test paketi, migration turu, E2E, saldırı girdileri, kurulum/kaldırma
- [ ] İnsan: iç registry alan adı; ilk gerçek sunucuda kuru envanter (A1'den bekliyor)

> A4 notu: bu surumde panel imaji `adapters` paketi olmadan acilamiyordu; bkz. [A4_REPORT.md](A4_REPORT.md).

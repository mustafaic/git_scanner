# A4 Report — UI, Actions, Notifications

Tarih: 2026-12-01. Önceki aşama: [A3_REPORT.md](A3_REPORT.md). **K2 (aksiyon grupları) onaylanmadı: eklenmedi.**

## Done

| Şartname | Uygulama |
|---|---|
| §6 UI | Altyapı alt gezinmesi (Genel bakış, Sunucular, Sunucu bulguları, İmajlar, İmaj bulguları), "Bugün" altyapı kartı, sıkılaştırılmış bulgu tabloları, telefon uyumu |
| §6 Coverage | PARTIAL imaj eşleştirmeleri eklendi (diğer sınıflar A1–A3'te) |
| Lifecycle / RBAC | İmaj ve sunucu bulgularında elle durum (repo ile aynı kural; bastırmada gerekçe) |
| Bildirim | Yeni olaylar: kritik altyapı bulgusu (konsolide), host anahtarı uyuşmazlığı; günlük özete altyapı sayıları |
| Dışa aktarma / API | İmaj, sunucu, birleşik CSV/JSON; üç yeni API ucu; migration **0016** `all_findings` görünümü (K1) |

## Defects found and fixed

1. **Panel imajı A2'den beri açılmıyordu** (`adapters` paketi kopyalanmıyordu). A2 ve A3 testleri bunu
   göstermedi; A2/A3 E2E'leri paneli başlatmadı. Düzeltildi + koruyucu test.
2. CSV dışa aktarmaları formül enjeksiyonuna açıktı (repo dışa aktarmaları dahil, A4 öncesi).
3. 390 px'te detay sayfaları taşıyor, 1366 px'te bulgu tablolarının sütunları kesiliyordu.
4. (A4 geliştirmesinde) Sunucuya sonradan kurulan zafiyetli imaj "baseline" sayılıp bildirilmiyordu.

## Tests

1069 test geçti (A3: 1036). Ayrıca: varsayılan yığın duman testi ve tarayıcıda görsel kontrol
([VERIFIED_FACTS.md](VERIFIED_FACTS.md) "A4 doğrulamaları"). Son küçük sütun düzeltmesi görsel kontrolden
sonra yapıldı.

## Not verified

Gerçek SMTP/Teams, büyük veriyle süre, gerçek sunucu verisiyle panel. [ASSUMPTIONS.md](ASSUMPTIONS.md) #48–49,
[LIMITATIONS.md](LIMITATIONS.md) #79–85.

## Deviations

- Aksiyon grupları yok (K2). SLA ve sahip yönlendirmesi imaj/sunucu bulgularına taşınmadı.
- İmaj ve sunucu bulguları için ayrı liste sayfaları korundu; birleşik görünüm dışa aktarma ve API'de.

## Task list

- [x] Elle durum, bildirim olayları, özet
- [x] Dışa aktarma, API, birleşik görünüm
- [x] Gezinme, "Bugün" kartı, Coverage, yerleşim
- [x] Çalıştırıp doğrula: test paketi, migration, tüm servisler, tarayıcı
- [ ] İnsan: bildirim kanalı denemesi; A1'den bekleyen pilot; iç registry alan adı; RHEL lab doğrulaması

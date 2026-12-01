# A5 raporu — pilot ve operasyon (2026-12-01)

## Durum

**Güncelleme (2026-12-01):** VirtualBox lab pilotu yapıldı, 3 hata düzeltildi, 2 konu açık:
[LAB_REPORT.md](LAB_REPORT.md). Aşağıdaki bölümler lab öncesi rapordur.

**A5 tamamlanmadı.** Sunucu gerektirmeyen kısım yapıldı. Lab VM ve prod pilotu, etki ölçümü ve gerçek
sunucu doğruluğu **sizin ortamınız olmadan yapılamaz**.

## Yapılanlar

| Konu | Çıktı |
|---|---|
| Şartname §8 eşlemesi | [ACCEPTANCE.md](ACCEPTANCE.md); eksik testler eklendi (ReDoS, worker ağsızlığı, host betiklerine argüman/ortam enjeksiyonu); matristeki test adları otomatik denetleniyor |
| Otomatik dış trafik denetimi | `deploy/egress-audit/run.sh`, `tools/egress_audit.py`; sonuç [EGRESS_REPORT.md](EGRESS_REPORT.md) |
| Doğruluk ölçümü | `tools/accuracy_report.py`; sonuç [ACCURACY.md](ACCURACY.md) |
| Pilot araçları | `deploy/host-collector/pilot-check.sh`, `tools/impact_report.py`, [IMPACT_REPORT.md](IMPACT_REPORT.md), RUNBOOK §16 |
| Belgeler | THREAT_MODEL, LIMITATIONS 86–91, ASSUMPTIONS 50–52, VERIFIED_FACTS A5 |

Ürün kodu (panel, orchestrator, executor, worker, veritabanı) **değişmedi**; migration yok.

## Test edilenler

- Test paketi: **1108 geçti**, atlanan yok (test konteyneri).
- Dış trafik denetimi: 51 istek, 9 alan adı, izinsiz alan 0, ad sızıntısı 0.
- Doğruluk: Debian 12/13, Ubuntu 22.04/24.04 imajlarında yanlış alarm 0, yakalama 0.998–1.000
  (çekirdek hariç). Ubuntu 20.04: birleşim yakalama 1.000, yalnız Trivy 0.325; referansta olmayan 18
  yamasız kayıt.
- Pilot betiği: Debian konteynerinde temiz ve kasıtlı iz bırakılmış durum; olay kipleri sahte `docker`
  ile; etki raporu izole yığında gerçek veritabanıyla.

## Doğrulayamadıklarım

- Gerçek / lab sunucusunda hiçbir şey: etki, iz, sudo / sshd davranışı, gerçek dockerd.
- RHEL ailesi (kapı kapalı), çekirdek bulguları, Alpine, dil paketleri doğruluğu.
- Dış trafik denetimi dışı: SMTP, panel "Teams testi", watchdog ping'i, gerçek registry / GHES kimlik
  akışları, Trivy DB yedek kaynağı (`ghcr.io`).
- Gerçek SMTP ve Teams gönderimi.

## Bilmeniz gerekenler

1. **İkinci motoru kapatmayın.** Ubuntu 20.04 imajında 83 kaydın 56'sını yalnız Grype buluyor.
2. 20.04'te Ubuntu Pro ile düzeltilebilen kayıtlar "düzeltilmeyecek" görünür.
3. `app` ve `watchdog` konteynerleri egress katmanıyla kısıtlanmıyor (LIMITATIONS 59). Ağ düzeyinde
   garanti isterseniz scanner sunucusunda güvenlik duvarı kuralı gerekir.

## Sizden beklenenler

1. Lab VM'ler (her sürümden bir tane) → RUNBOOK §13 + §16; çıktıları (`samples`, `events`, `footprint`)
   paylaşın.
2. İç registry alan adı.
3. RHEL varsa §13.6 doğrulaması.
4. Gerçek SMTP / Teams denemesi.
5. K2 (aksiyon grupları) isteniyorsa onay; verilmedi, eklenmedi.

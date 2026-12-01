# IMPACT_REPORT.md — toplayıcının sunucuya etkisi

## Durum: pilot YAPILMADI

**Gerçek ya da lab sunucusunda hiçbir ölçüm yoktur.** Aşağıdaki tablo boş kalmalı; konteyner
ortamındaki süreler sunucu etkisi sayılmaz (ortak çekirdek, boş sistem) ve buraya yazılmaz.

| Sunucu | Ortam | Paket | Toplama süresi | load1 önce / sırasında / sonra | iowait % önce / sırasında / sonra | İz |
|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — |

## Araçlar (konteyner hedefinde denendi)

| Araç | Ne yapar |
|---|---|
| `deploy/host-collector/pilot-check.sh sample` | `/proc/loadavg` ve `/proc/stat` iowait örnekleri (CSV, stdout) |
| `… events` | Toplama sırasında Docker olaylarının canlı kaydı |
| `… footprint T0` | T0'dan beri tarama kullanıcısının süreçleri, değişen dosyalar, Docker olayları, sistem günlüğü |
| `tools/impact_report.py` | Örnekleri panelin toplama kayıtlarıyla birleştirip önce / sırasında / sonra tablosu üretir |

Betik sunucuya kopyalanmaz: SSH üzerinden stdin'den çalışır, sunucuya dosya yazmaz. Kurulum
gerektirmez; yönetici hesabı ve `sudo` ister (tarama kullanıcısı bu betiği çalıştıramaz).

## Yöntem (her pilot sunucu için)

Sıra: önce lab VM'ler, sonra **tek** düşük riskli prod sunucu. RUNBOOK §16.

1. Örneklemeyi başlatın (toplamadan en az 5 dakika önce; toplam 15 dakika):
   `ssh yonetici@sunucu 'sudo sh -s sample 900 5' < pilot-check.sh > sunucu-samples.csv`
2. İkinci oturumda olay kaydını başlatın: `… 'sudo sh -s events 900' < pilot-check.sh > sunucu-events.log`
3. T0 alın: `ssh yonetici@sunucu 'date +%s'`
4. Panelden toplamayı tetikleyin; bitince:
   `… 'sudo sh -s footprint <T0>' < pilot-check.sh > sunucu-footprint.txt`
5. Örnekleme bitince raporu üretin (orchestrator konteyneri veritabanını okur):
   `docker compose -f deploy/docker-compose.yml exec -T orchestrator python -m tools.impact_report --samples - --host-id <id> --skew <sunucu saati − panel saati, sn> < sunucu-samples.csv`

## Kabul ölçütleri (insan değerlendirir)

- `[processes]`: tarama kullanıcısına ait süreç **yok**.
- `[files-owned-by-user]`: **boş**. `[changed-files]` içindeki satırlar başka servislerin olmalı.
- Olaylar: toplayıcının sarmalayıcısı yalnız listeleme / inceleme yapar, bunlar olay üretmez.
  `events.log` içinde sağlık denetimi (`exec_create` …) gibi olaylar **normal olarak** görünebilir; her
  satırın kaynağı sunucu sahibince açıklanabilmeli. Tarama kaynaklı `exec`, `create`, `start`, `stop`,
  `pull`, `save` beklenmez.
- `footprint` olay bölümü Docker'ın **son 256 olay** sınırına tabidir; uyarı çıkarsa yalnız `events.log`
  geçerlidir.
- `[audit-log]`: tarama kullanıcısı için yalnız zorunlu komut ve `secscan-docker-list` sudo satırı.
- Etki: eşik belirlenmedi. Sunucu sahibiyle ölçümden **önce** kabul eşiği yazın.

## Sınırlar

- load average tüm sunucuyu gösterir; toplama dışı yük ayrıştırılamaz. Aynı saatte birkaç toplama
  ölçün.
- Toplama örnekleme aralığından kısaysa "sırasında" değeri seyreltilir (rapor bunu yazar).
- Dosya taraması belirli dizinleri ve tarama kullanıcısının sahip olduğu dosyaları kapsar; root'un
  başka yere yaptığı bir yazmayı göstermez. Toplayıcı root yalnız sarmalayıcı üzerinden çalışır.

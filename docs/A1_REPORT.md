# A1 Report — Data Model, Executor, Collector, Dry Inventory

Tarih: 2026-12-01. Önceki aşama: [A0_REPORT.md](A0_REPORT.md).

## Done

| Konu | Uygulama |
|---|---|
| D1/D2 yanlış RESOLVED | Taban = gate'ten geçmiş son envanter; admin "taban olarak kabul et" (audit) |
| D3 NUL çıktı döngüsü | Ham veri `bytea` (`raw_collections`); job başına hata izolasyonu; işlenemeyen satır atılır |
| D4 sınırsız bellek | asyncio ile akışlı okuma, limit aşımında süreç grubu kapatılır |
| D5 `gpg-pubkey` | Atlanıyor |
| D6 yerel imaj adı sızıntısı | compose `build:` → `local_build`; registry allowlist varsayılanı boş; migration compose referanslarını yeniden ayrıştırır |
| D7 SSH anahtarı paylaşımı | `deploy/executor-secrets/` (yalnız executor) |
| Kısıtlı DB rolü | `secscan_executor` + 3 `SECURITY DEFINER` fonksiyon |
| Ağ | executor internetsiz; `ssh-gate`; isteğe bağlı `egress-proxy` katmanı |
| Collector şema 2 | nice/ionice/timeout, paket sorgu çıkış kodu, runtime, wrapper + sudoers, `install.sh`, `SHA256SUMS` |
| Zamanlama | 24 saatte 1, jitter, UTC bakım penceresi, geri çekilme, süren oturumu kesen kill-switch |
| Veri modeli | migration 0013: `collection_jobs`, `raw_collections`, `image_instances`, host kolonları |
| Kuru envanter | `HOST_DRY_INVENTORY=true` (varsayılan); `tools/inventory_report.py` |
| İmaj kaynağı | manifest ile doğrulama (`registry_verified` / `local_build` / `registry_not_allowed` / …) |
| EOL | `core/data/eol.json`; `EOL_UNKNOWN` |

`hosts` = şartnamedeki `servers`, `host_scans` = `host_snapshots` (A0 planı; yeniden adlandırılmadı).

## Tests

Otomatik test sayısı ve E2E kanıtları: [VERIFIED_FACTS.md](VERIFIED_FACTS.md) "A1 doğrulamaları".
Test edilmeyen/doğrulanamayan: [ASSUMPTIONS.md](ASSUMPTIONS.md) #36–39, [LIMITATIONS.md](LIMITATIONS.md) #53–60.

## Deviations

- SSH: asyncssh yerine mevcut, gerçek sshd'ye karşı doğrulanmış OpenSSH istemcisi (asyncio alt süreci).
- `app`/`orchestrator`/`watchdog` hâlâ ana DB kullanıcısıyla bağlanır (A0 planında rollere taşınacağı
  yazıyordu; yapılmadı).
- Egress katmanı varsayılan değil: SMTP bildirimini bozacağı için ops tercihi.
- Public registry: karar kullanıcı tarafından bırakıldı → **kapalı**.

## Not in A1

`image_instances` ↔ imaj taraması bağlantısı, `IMAGE_NOT_RUNNING` (A2) · RHEL kapısı, `source_package`
anahtarı (A3) · bildirim/dışa aktarma (A4) · etki ölçümü (A5). Onay bekleyenler: K2, K4, K5.

## Next step (human)

İlk düşük riskli sunucuda kuru envanter: RUNBOOK §13. Çıkan `INVENTORY_REPORT.md`'ye göre kota ve kapsam
birlikte belirlenecek.

## Task list

- [x] D1–D7 + regresyon testleri
- [x] DB rolü, job/raw tabloları, ağ izolasyonu, egress katmanı
- [x] Collector 2, wrapper, kurulum betiği, checksum
- [x] Zamanlama, kill-switch, kuru envanter, rapor aracı, panel
- [x] Çalıştırıp doğrula: test paketi, migration turu, E2E, saldırı denemeleri, kurulum/kaldırma
- [ ] İnsan: ilk gerçek sunucuda kuru envanter

# Lab pilotu — VirtualBox (2026-12-01)

Kullanıcının kendi bilgisayarında, **şirket verisi olmadan**. Gerçek sunucu pilotu değildir.

## Ortam

| | `lab-ubuntu` | `lab-debian` |
|---|---|---|
| Dağıtım | Ubuntu 26.04.1 | Debian 13 (masaüstü servisleri kurulu) |
| sudo | `sudo-rs` 0.2.13 | klasik sudo |
| coreutils | uutils 0.10.0 | GNU |
| Docker | 29.1.3, containerd imaj deposu | 26.1.5, overlay2 |
| Kaynak | 1 CPU, ~2 GB | 1 CPU, 2 GB |

Veritabanları: Trivy DB 2026-12-01 13:06 UTC, Grype DB 2026-12-01 06:28 UTC.

## Bulunan hatalar

| # | Hata | Durum |
|---|---|---|
| 1 | `sudo-rs` `requiretty` ayarını tanımıyor: kurulum sudoers adımında duruyor ve hostta yarım kurulum bırakıyordu | Düzeltildi: doğrulama değişiklikten önce, gerekirse ayarsız satır |
| 2 | Oturum açılışı (`pam_motd`, masaüstü kullanıcı servisleri) tarama hesabının ev dizinine dosya yazıyordu ("hostta yeni dosya kalmaz" ölçütü sağlanmıyordu) | Düzeltildi: ev dizini root'a ait, hesap yazamaz |
| 3 | İçinde tek bir `.jar` olan imaj (örn. `nginx:1.24`) **hiç taranamıyordu** (`--skip-java-db-update cannot be specified on the first run`) | Düzeltildi: Java arşivleri atlanır, arayüzde yazar (LIMITATIONS 92) |
| 4 | containerd imaj deposunda yerel build imaj registry imajından ayırt edilemiyor; `docker.io` izinliyse **yerel imaj adı Docker Hub'a gidiyor** | Karar: yalnız iç registry; kod değişmedi (LIMITATIONS 93) |
| 5 | `coreutils-from` (Ubuntu 25.10+ geçiş paketi) için 2 yanlış "yaması var" bulgusu (Grype ikili ad eşleşmesi) | Açık — bilinen yanlış alarm (LIMITATIONS 94) |

## Senaryolar

| Senaryo | Beklenen | Sonuç |
|---|---|---|
| Executor'dan internete bağlantı | hata | Geçti (ad çözülemedi) |
| Kill-switch açıkken "Şimdi tara" | bağlantı yok | Geçti (yeni iş yok, ssh-gate'te 0 bağlantı) |
| İzinli listede olmayan hedef | `target_not_allowed` | Geçti (ssh-gate 403) |
| VM duraklatılmış | hata, bulgu kapanmaz | Geçti (`timeout`, 1121 açık bulgu değişmedi) |
| Paket kaldırma (`jq`) | `RESOLVED` | Geçti |
| Paket geri kurma | `REOPENED` | Geçti |
| Container'lar silindi | `IMAGE_NOT_RUNNING` | Geçti (983 bulgu) |
| Container'lar geri açıldı | `REOPENED` | Geçti (983 bulgu) |
| Host anahtarı değişti | `host_key_mismatch`, bulgu kapanmaz | Geçti |
| sudo: argümanlı wrapper / başka komut | ret | Geçti (iki dağıtımda) |

## İz denetimi

- İlk toplama: tarama hesabına ait süreç yok, Docker olayı yok, günlükte yalnız SSH girişi ve
  `secscan-docker-list` sudo satırı; ev dizininde dosyalar (hata 2).
- Düzeltme sonrası: süreç yok, değişen dosya yok, Docker olayı yok.
- Debian'da giriş, `systemd --user` servislerini (pipewire, wireplumber, dbus) başlatıyor; wireplumber
  günlüğe "Permission denied" yazıyor (LIMITATIONS 95).

Yük ölçümü: [IMPACT_REPORT.md](IMPACT_REPORT.md). Doğruluk: [ACCURACY.md](ACCURACY.md) "Lab sunucuları".

## Doğrulanmayanlar

- RHEL ailesi, iç registry, gerçek sunucu yükü, gerçek kurum posta sunucusu, Teams.
- Linux çekirdek bulgularının doğruluğu.
- Ubuntu 26.04'te yakalama oranı (referans veride o anda bekleyen düzeltme yoktu).
- Güncellenen kurulum betiği RHEL ailesinde ve eski sudo sürümlerinde yeniden denenmedi.

## Lab sonrası kararlar (2026-12-01)

- Yalnız iç registry: lab `.env`'inden `docker.io` kaldırıldı (hata 4 için kod değişmedi).
- E-posta bağlandı ve güvenli hale getirildi (sertifika doğrulaması, alıcı alan adı kısıtı, parola dosyası):
  [RUNBOOK.md](RUNBOOK.md) §17. Sahte TLS sunucusuyla uçtan uca denendi.
- K2 (aksiyon grupları) eklenmeyecek.

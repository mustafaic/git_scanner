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

## İkinci tur doğrulama (2026-12-04) — 4 yeni commit sonrası regresyon + yeni özellikler

Amaç: gerçek şirket sunucularından önce, Dec 1'den sonra eklenen (günlük özet, summary/analytics/health
UI, envanter paket arama, unsupported-runtime kapsamı, sunucu düzenleme, bağımlılık/imaj güncellemeleri,
girdi doğrulaması) her şeyin **çıktı doğruluğu** gerçek veriyle doğrulandı, sadece "çalışıyor" değil.
Aynı lab VM'leri (`lab-ubuntu` 192.168.56.101, `lab-debian` 192.168.56.102), kullanıcı tarafından yeniden
açıldı; DB'de Dec 1-2 pilotundan kalan gerçek veriler (2278/1663 host bulgusu, 993 imaj bulgusu) baz alındı.

| Alan | Yöntem | Sonuç |
|---|---|---|
| Otomatik test paketi | `pytest tests -q` (test-runner) | **1140 geçti** (önceki turda 1138 — yeni özellik testleri eklenmiş) |
| Egress denetimi | `deploy/egress-audit/run.sh` | **GEÇTİ**, 0 ihlal, 9 bilinen alan adı |
| Host tarama (gerçek VM) | "Şimdi tara" + bağımsız SSH (`dpkg -l`) çapraz kontrolü | lab-ubuntu artık başarılı (önceki "failed" VM kapalıyken denenmiş); paket sayıları eşleşti |
| Yüksek önem bulgu gerçekliği | 2 örnek (imagemagick CVE-2023-34152, glibc CVE-2019-1010022): kurulu sürüm SSH ile, CVE geçerliliği kamu kaynağıyla doğrulandı | Sürüm tam eşleşti; her iki CVE gerçek ve geçerli (glibc'inki tartışmalı ama gerçek, NVD CVSS 9.8 ile DB'deki birebir aynı) |
| İmaj yaşam döngüsü (IMAGE_NOT_RUNNING/REOPENED) | Container durdur → tara → 993 bulgu RESOLVED/IMAGE_NOT_RUNNING; geri aç → tara → 993 REOPENED | **Geçti.** Not: bu kapanış yalnız 6 saatlik "İmaj taraması" döngüsünde olur, her host taramasında değil — tasarım gereği (reconcile adımı ayrı), hata değil |
| Host bulgu yaşam döngüsü (RESOLVED/REOPENED) | `jq` CLI kaldırıldı → bulgu AÇIK KALDI (aynı kaynak paketin `libjq1` kütüphanesi hâlâ kuruluydu); `libjq1` de kaldırılınca → RESOLVED; ikisi de geri kurulunca → REOPENED | **Geçti ve doğru tasarımı doğruladı**: kapanma KAYNAK PAKET seviyesinde, tek bir ikili paket değil |
| Sunucu düzenleme | Owner değişikliği (geçmiş/bulgu korunuyor mu) + pinli SSH anahtarı değişikliği (parmak izi onayı) | Owner değişti, 2278 bulgu/geçmiş korundu; parmak izsiz anahtar değişikliği 400 ile reddedildi, doğru parmak iziyle kabul edildi, orijinal anahtara geri alındı |
| Envanter paket arama (Blast Radius, yeni) | `jq` araması → gerçek sürümüyle lab-debian'da bulundu; rastgele paket adı → 0 sonuç | Geçti |
| Unsupported runtime uyarısı (yeni) | `host_scans.details.unsupported_runtime` alanına `podman_rootless_invisible` DB seviyesinde enjekte edilip sunucu detayı + Coverage sayfası kontrol edildi (gerçek VM'ye Podman kurulmadı — mevcut docker tabanlı test kurulumunu bozmamak için) | UI her iki sayfada doğru Türkçe uyarıyı gösterdi; temizlendi |
| Girdi doğrulaması | Boş adla kullanıcı/API token oluşturma denemesi | İkisi de 400, DB'de kayıt yok |
| Özet ekranı + kategori analitiği (yeni) | `/`, `/analytics/servers` rakamları (kayıtlı sunucu, açık bulgu, CVSS≥9, KEV, EPSS≥%10) doğrudan SQL ile karşılaştırıldı | **Tüm rakamlar birebir eşleşti** |
| Sistem sağlığı sayfası (yeni) | Pozitif: 10/10 "Çalışıyor". Negatif: executor heartbeat'i DB'de 2 saat öncesine çekilip "gecikmiş" rozeti kontrol edildi | Her iki durum doğru göründü; temizlendi |
| Günlük özet e-postası (yeni) | Önizleme SQL ile karşılaştırıldı (repo 0/0, imaj 0/341, sunucu 34/803 — birebir eşleşti); gerçek gönderim geçici yerel SMTP sink'e (TLS'siz, kurum sunucusu yok) yapıldı | Alınan e-posta içeriği önizlemeyle birebir aynı; test ayarları geri alındı |
| Bağımlılık/araç sürümleri | `PyJWT 2.15.1`, `starlette 1.10.0`, `python-multipart 0.0.34`, `Jinja2 3.1.6` (app); `pip` yok (runtime imajında); `trivy 0.76.2`, `grype 0.122.1`, `osv-scanner 2.7.1` (worker) | REVIEW_2026-12.md'deki kayıtlarla eşleşti |

**Bulunan hata:** yok. Bir an hata gibi görünen durum (jq kaldırılınca bulgu kapanmadı) incelenince KAYNAK PAKET
eşleştirmesinin doğru çalıştığı anlaşıldı (LIMITATIONS/ASSUMPTIONS'a yeni bir not gerekmiyor, tasarım zaten
buydu).

**Doğrulanmayanlar (öncekiyle aynı, değişmedi):** RHEL ailesi, iç registry, gerçek kurum SMTP/Teams webhook,
gerçek Podman/K8s/CRI kurulumu (yalnız DB seviyesinde simüle edildi).

Test sırasında `deploy/.env`'e eklenen geçici SMTP/rate-limit değerleri ve panel bildirim ayarları test
sonunda geri alındı; repoda iz kalmadı (`git status` temiz).

# ACCURACY.md — sunucu bulgularının kesinlik / yakalama ölçümü (A5, 2026-12-01)

## Ne ölçüldü

Ürün hattı (toplayıcı → envanter → Trivy + Grype → birleşim → kaynak paket grubu), açık imajların
paket listesi üzerinde, **dağıtımın kendi güvenlik verisine** karşı. Anahtar: (kaynak paket, CVE).

| | Debian 12, 13 | Ubuntu 20.04, 22.04, 24.04 |
|---|---|---|
| Referans | Debian Security Tracker JSON (indirme 2026-12-01) | Canonical CVE OVAL (indirme 2026-12-01) |
| Referansı değerlendiren | `dpkg --compare-versions` | `oscap` 1.3.9 (çevrimdışı, imaj dosya sistemi) |
| "Etkileniyor" | `open`, ya da `resolved` ve kurulu sürüm düzeltmeden eski | "is affected and has been fixed" kriteri doğru |
| Puan dışı | `unimportant`, `undetermined` | `negligible`, "might be affected" (yamasız / incelenmemiş) |

Veritabanları: Trivy DB 2026-11-30 18:59 UTC, Grype DB 2026-11-30 06:29 UTC. Trivy 0.76.2, Grype 0.122.1.

## Lab sunucuları (2026-12-01, VirtualBox)

Gerçek toplayıcı çıktısı, birleşim (Trivy + Grype).

| Sunucu | Referans | Doğru | Kaçan | Yanlış | Kesinlik | Yakalama |
|---|---|---|---|---|---|---|
| Debian 13 (1598 paket; Security Tracker) | 1163 | 1162 | 1 | 0 | 1.000 | 0.999 |
| Ubuntu 26.04 (722 paket; OVAL 2026-11-30 13:21, çekirdek hariç) | 0 | 0 | 0 | 17 | ölçülemedi | ölçülemedi |

- Debian'da kaçan: `samba` CVE-2026-125635 (yamasız kayıt).
- Ubuntu: OVAL anında kurulu paketler için bekleyen düzeltme yoktu. 489 bulgu OVAL'de "etkilenebilir /
  yamasız" olarak var. OVAL'de karşılığı olmayan 17: `coreutils-from` 2 (**doğrulanmış yanlış alarm**:
  kurulu `gnu-coreutils` düzeltilmiş sürümde), `containerd-app` 10 ve `docker.io-app` 5 (**doğrulanmadı**).
- Veri gecikmesi: `jq` düzeltmesi (USN-9292-1, 2026-12-01 06:22 UTC) ölçüm anındaki veritabanlarında ve
  OVAL'de yoktu; `apt` güncellemeyi sunarken panel "yama yok" gösterdi.
- `oscap` 1.3.9 bu OVAL dosyasında çöktü (çıkış 139); 1.4.3 (`ubuntu:26.04`) çalıştı. VM'in
  `/var/lib/dpkg` dizini tam 26.04 kök dosya sistemine yerleştirildi.

## Bu sayılar neyi KANITLAMAZ

- Trivy ve Grype da bu dağıtım kaynaklarını kullanır. Ölçüm **hattın veriyi kayıpsız ve doğru
  eşleştirdiğini** gösterir; dağıtım verisinin kendisinin doğru ya da eksiksiz olduğunu göstermez.
- Gerçek sunucu yok: örneklem 8 açık konteyner imajı. Şirket sunucularındaki 3. parti depolar, özel
  paketler, karışık sürümler ölçülmedi.
- **Çekirdek ölçülmedi** (konteynerde `linux-image` yok).
- RHEL ailesi ölçülmedi (kapı kapalı, RUNBOOK §13.6). Alpine ve imaj içi dil paketleri ölçülmedi.
- "Sıfır yanlış alarm / sıfır kaçırma" garantisi değildir.

## Sonuçlar (birleşim)

`linux` kaynak paketi hariç. "Kesinlik" = raporlananlardan doğru olan; "yakalama" = referanstakilerden
raporlanan.

| İmaj | Dağıtım | Paket | Referans | Doğru | Kaçan | Yanlış | Kesinlik | Yakalama |
|---|---|---|---|---|---|---|---|---|
| `debian:12.0` | Debian 12 | 88 | 168 | 168 | 0 | 0 | 1.000 | 1.000 |
| `python:3.11.4-bookworm` | Debian 12 | 429 | 1095 | 1093 | 2 | 0 | 1.000 | 0.998 |
| `debian:13.0` | Debian 13 | 78 | 192 | 192 | 0 | 0 | 1.000 | 1.000 |
| `python:3.13.7-trixie` | Debian 13 | 469 | 1049 | 1048 | 1 | 0 | 1.000 | 0.999 |
| `ubuntu:noble-20240423` | Ubuntu 24.04 | 90 | 163 | 163 | 0 | 0 | 1.000 | 1.000 |
| `ubuntu:jammy-20230126` | Ubuntu 22.04 | 101 | 220 | 220 | 0 | 0 | 1.000 | 1.000 |
| `eclipse-temurin:17.0.6_10-jdk-jammy` | Ubuntu 22.04 | 130 | 402 | 401 | 1 | 0 | 1.000 | 0.998 |
| `ubuntu:focal-20230126` | **Ubuntu 20.04** | 92 | 83 | 83 | 0 | 18¹ | 0.822¹ | 1.000 |

¹ 18 fazlalığın tamamı **yaması olmayan** kayıtlardır (11 "etkileniyor", 7 "düzeltilmeyecek", yalnız
Grype) ve CVE'leri focal OVAL dosyasında hiç tanımlı değildir. Bu referansla doğru ya da yanlış oldukları
söylenemez; temkinli sayımla yanlış sayıldılar.

### Ubuntu 20.04: ikinci motor olmadan bulguların üçte ikisi kayboluyor

| Düzeltmenin deposu | Referans | Trivy | Grype | Panelde görünüşü |
|---|---|---|---|---|
| standart (`focal`) | 27 | 27 | 27 | yama var |
| genişletilmiş destek (`esm-infra`) | 56 | **0** | 56 | yama yok: 53 "düzeltilmeyecek", 3 "yok" |

Trivy tek başına yakalama 0.33, birleşim 1.00. `GRYPE_ENABLED=false` yapılırsa 20.04 sunucularında bu 56
kayıt görünmez. ESM düzeltmesi Ubuntu Pro gerektirdiği için "yama var" denmez; metin "düzeltilmeyecek"
olarak görünür (LIMITATIONS 88).

### Motor bazında (diğer sürümler)

- Debian 12/13 ve Ubuntu 22.04/24.04'te Trivy ve Grype aynı sonucu verdi; tek fark `debian:12.0`'da Grype
  167 / 168.
- `linux` kaynak paketi dahil (`linux-libc-dev`, iki Python imajında): Trivy 11692/11694 ve 9541/9542,
  Grype 1093/11694 ve 1048/9542. Grype bu paket için bulgu üretmedi; çekirdek başlıkları için
  birleşimdeki bulgular **yalnız Trivy'den** gelir. Çalışan çekirdek paketinde Grype davranışı ölçülmedi.
- 20.04 dışındaki örneklemde Grype birleşime ek doğru bulgu eklemedi.

### Kaçanlar (4 anahtar; 20.04'te kaçan yok)

| Paket, CVE | Neden |
|---|---|
| `freetype` CVE-2023-2004 (Ubuntu) | Yerel veritabanındaki NVD kaydı "Rejected" (geri çekilmiş CVE); Canonical OVAL hâlâ listeliyor |
| `expat` CVE-2026-139881 (Debian 12 ve 13) | Yerel Grype DB'de CVE hiç yok; büyük olasılıkla DB anlık görüntüsünden yeni |
| `imagemagick` CVE-2026-130657 (Debian 12) | Yerel Grype DB'de Debian kaydı yok; büyük olasılıkla veri zaman farkı |

Trivy DB tarafındaki neden ayrıca incelenmedi.

### Puan dışı sınıflar

- Debian `unimportant`: 234, 36, 212, 27 anahtarın **tamamı** da raporlanıyor. Panelde düşük öncelikli
  gürültü olarak görünürler; yanlış alarm sayılmadılar.
- Ubuntu "might be affected": 83 (20.04) / 71 / 94 (22.04) / 48 (24.04) anahtar raporlandı (yaması
  olmayan ya da incelenmemiş). Doğrulukları bu referansla ölçülemez.
- CVE kimliği olmayan Debian bulguları (örneğin yalnız DSA/DLA ya da geçici kimlik) karşılaştırma
  dışıdır: imaj başına 13–97.

## Yeniden üretme (yalnız açık veri; şirket verisi kullanılmaz)

1. Toplayıcıyı açık imajda çalıştırın:
   `docker run --rm -i --network none --entrypoint /bin/sh <imaj> -s < deploy/host-collector/secscan-collect > ad.txt`
2. Referans: `https://security-tracker.debian.org/tracker/data/json` ya da
   `https://security-metadata.canonical.com/oval/com.ubuntu.<kod>.cve.oval.xml.bz2` (açılmış hali).
3. Ubuntu için: imajı `docker export` ile bir volume'a açın;
   `OSCAP_PROBE_ROOT=/target oscap oval eval --results sonuc.xml <oval.xml>` (paket: `openscap-scanner`).
4. Worker imajında, ağsız: `python -m tools.accuracy_report` (argümanlar dosyanın başında).

Not: Canonical OVAL'de çekirdek tanımları, çalışan çekirdek denetimi çevrimdışı desteklenmediği için
`not applicable` iken tanım `true` görünür; araç yalnız doğru çıkan **kaynak paket** kriterlerini sayar.

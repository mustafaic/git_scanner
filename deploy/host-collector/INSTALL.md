# Sunucuya toplayıcı kurulumu (hedef tarafı)

Amaç: scanner'ın SSH ile **yalnızca** salt-okunur paket envanteri almasını sağlamak. sudo yok, agent yok, hostta paket kurulumu yok.
**Kurmadan önce:** SOC/altyapı ekibine bildirim, scanner (executor) çıkış IP'sinin allowlist'e alınması ve YAZILI ONAY şarttır (docs/RUNBOOK.md §13).

## 1. Toplayıcı betik (root'a ait, scanner hesabının yazamayacağı)

```sh
install -o root -g root -m 0755 scanner-collect /usr/local/sbin/scanner-collect
```
Betik: `/etc/os-release` (yalnız 5 anahtar), `uname -r`, paket envanteri (dpkg-query VEYA rpm -qa, **sorgu modunda**) yazar; argüman ve `SSH_ORIGINAL_COMMAND` yok sayılır; çıktı 8 MiB ile sınırlı. Başka dosya/komut yok.

## 2. Özel hesap (sudo'suz, root değil)

```sh
useradd -m -s /bin/bash scanner      # sudoers'a EKLEMEYİN; parola girişi yok
mkdir -p /home/scanner/.ssh && chmod 700 /home/scanner/.ssh
```
`/etc/ssh/sshd_config` (genel güvenlik): `PasswordAuthentication no`, `PermitRootLogin no`.

## 3. authorized_keys (forced command + restrict + from)

Scanner'ın **ortama özel** (prod/nonprod AYRI) genel anahtarı `scanner@platform` ile:

```
command="/usr/local/sbin/scanner-collect",from="SCANNER_IP",restrict ssh-ed25519 AAAA... scanner@platform
```
- `command=`: oturumda ne istenirse istensin yalnız toplayıcı çalışır (doğrulandı: `id; cat /etc/shadow` istenince yalnız toplayıcı çıktısı döndü).
- `restrict`: pty, agent/port/X11 yönlendirme, ~/.ssh/rc kapatılır.
- `from=`: yalnız scanner IP'si (CIDR olabilir).

## 4. Host anahtarını al ve parmak izini DOĞRULA

```sh
ssh-keyscan -t ed25519 HOST            # panelde "Host genel anahtarı" alanına 'ssh-ed25519 AAAA…' kısmı
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   # SUNUCU KONSOLUNDAN: parmak izi → panelde "Beklenen parmak izi"
```
Panel, yapıştırılan anahtarın parmak izi beklenenle eşleşmezse kaydı reddeder (MITM'e karşı). Anahtar sonradan değişirse (yeniden kurulum) executor bağlanmaz ve `HOST ANAHTARI UYUŞMUYOR` alarmı verir; yeni anahtarı aynı yöntemle doğrulayıp kaydı güncelleyin (sil + yeniden ekle).

## 5. Kaldırma

`authorized_keys` satırını sil, `/usr/local/sbin/scanner-collect` dosyasını sil, `scanner` hesabını sil; panelde sunucuyu sil.

## Desteklenen işletim sistemleri (doğrulananlar)
Debian, Ubuntu, RHEL (UBI 8.4 ile doğrulandı; gerçek RHEL abonelikli host lab'da ölçülecek). Diğerleri NOT_ASSESSED (`os_unsupported`).

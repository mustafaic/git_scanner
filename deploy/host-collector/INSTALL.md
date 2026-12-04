# Sunucuya toplayıcı kurulumu (hedef tarafı)

Amaç: scanner'ın SSH ile **yalnızca** salt-okunur envanter alması. Agent yok, servis yok, paket kurulumu yok.

**Kurmadan önce (zorunlu):** SOC/altyapı ekibine bildirim, executor çıkış IP'sinin fail2ban/EDR ve ağ
allowlist'ine alınması, **yazılı onay** (docs/RUNBOOK.md §13).

## Hostta yapılan değişiklikler (tamamı bu liste)

| # | Yol / nesne | Sahip, mod | Ne zaman |
|---|---|---|---|
| 1 | `secscanner` sistem hesabı + `/var/lib/secscanner` (parola ile giriş yok) | | her zaman |
| 2 | `/usr/local/sbin/secscan-collect` | root:root 0755 | her zaman |
| 3 | `/var/lib/secscanner/.ssh/authorized_keys` (forced command + `restrict` + `from=`) | root:root 0644 | her zaman |
| 4 | `/usr/local/sbin/secscan-docker-list` | root:root 0755 | `--with-image-inventory` |
| 5 | `/etc/sudoers.d/secscanner` (yalnız aşağıdaki wrapper'lar, argümansız, `NOPASSWD`) | root:root 0440 | `--with-image-inventory` / `--with-image-save` |
| 6 | `/usr/local/sbin/secscan-docker-save` | root:root 0755 | `--with-image-save` (**varsayılan kurulmaz**) |
| 7 | `authorized_keys`'e ikinci anahtar satırı (forced command: `sudo -n .../secscan-docker-save`) | root:root 0644 | `--with-image-save` |

`secscanner` **`docker` grubuna eklenmez** (root eşdeğeri); kurulum betiği gruptaysa durur.

Toplama sırasında işletim sisteminin kendi yazdıkları (toplayıcı değil): SSH giriş kayıtları
(`auth.log`/journal, `lastlog`, Debian'da PAM `/run/motd.dynamic`) ve `sudo` kaydı.

## Kurulum

`secscan-collect`, `secscan-docker-list`, `secscan-docker-save`, `install.sh`, `SHA256SUMS` dosyalarını aynı dizine kopyalayın;
executor'ın **ortama özel** (prod ve nonprod AYRI) genel anahtarını `.pub` dosyası olarak koyun.

```sh
sha256sum -c SHA256SUMS                 # betik de kontrol eder
sh install.sh --from <executor_cikis_IP_veya_CIDR> --pubkey nonprod.pub
# calisan imaj envanteri istiyorsaniz (sudo gerekir):
sh install.sh --from <...> --pubkey nonprod.pub --with-image-inventory
```

Tekrar çalıştırmak güvenlidir. `--with-image-inventory` olmadan çalıştırmak wrapper ve sudoers satırını
kaldırır. sudo verilmezse imaj envanteri `no_docker_access` olur; paket envanteri etkilenmez.

Sudoers satırı hostta hiçbir değişiklik yapılmadan önce `visudo` ile doğrulanır. `sudo-rs` (Ubuntu 25.10+)
`requiretty` ayarını tanımadığı için o sistemlerde satır bu ayar olmadan yazılır; argümansız komut kısıtı
aynıdır.

`sshd_config` değiştirilmez. `AllowUsers`/`AllowGroups` kullanıyorsanız `secscanner`'ı ekleyin.

## İsteğe bağlı: imaj arşivi (`--with-image-save`)

Yalnız registry'de olmayan (yerel build) imaj için, yazılı onayla (docs/RUNBOOK.md §12.2). Wrapper argüman
almaz; standart girdiden tek bir imaj ID'si okur, yalnız **çalışan** container'ın imajı için ve 3 GiB sınırında
`docker image save` çıktısını verir. Hostta dosya oluşturmaz. Bayrak olmadan yeniden kurmak kaldırır.

## Toplanan veri (başka hiçbir şey)

`/etc/os-release` (5 anahtar), `uname -r`, paket envanteri (`dpkg-query` ya da `rpm -qa`, sorgu modu),
runtime adı/istemci sürümü; wrapper ile yalnız **çalışan** container'lar için: container adı, imaj referansı,
imaj ID, manifest digest ipucu, `RepoDigests`, imaj oluşturulma zamanı, OS, mimari. Env, mount, komut,
label, port, ağ bilgisi **okunmaz**.

## Host anahtarını doğrulama

```sh
ssh-keyscan -t ed25519 HOST                          # panelde "Host genel anahtarı"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub     # SUNUCU KONSOLUNDAN -> "Beklenen parmak izi"
```
Anahtar sonradan değişirse executor bağlanmaz (`host_key_mismatch`): yeni anahtarı aynı yöntemle
doğrulayıp kaydı silip yeniden ekleyin.

## Güncelleme ve kaldırma

Güncelleme: yeni dosyalarla `install.sh`'ı aynı parametrelerle çalıştırın.
Kaldırma: `sh install.sh --uninstall`, ardından panelde sunucuyu silin.

Eski kurulum (şema 1: `scanner` hesabı, `/usr/local/sbin/scanner-collect`) hâlâ okunur ama Coverage'da
"eski toplayıcı" görünür; yenisini kurup eski hesabı ve betiği elle silin.

## Destek durumu (konteyner imajlarında denendi, gerçek sunucuda değil)

- Envanter alınır ve ayrıştırılır: Debian 8–13, Ubuntu 14.04–24.04, UBI 7/8/9.
- Envanter alınır, paket eşleştirmesi yapılmaz (`os_unsupported`): CentOS, Rocky, AlmaLinux ve diğerleri.
- Denenemedi: EL6.

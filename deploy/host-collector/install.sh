#!/bin/sh
# secscan toplayicisini bir hedef sunucuya ELLE kurar / kaldirir (root olarak, dosyalarin bulundugu
# dizinden). Paket kurmaz, servis baslatmaz, sshd ayari degistirmez.
#
#   sh install.sh --from <executor_cikis_ip|cidr> --pubkey <anahtar.pub> [--with-image-inventory]
#                 [--with-image-save --save-pubkey <ikinci_anahtar.pub>]
#   sh install.sh --uninstall
#
# HOSTTA YAPILAN DEGISIKLIKLER (hepsi --uninstall ile geri alinir):
#   1. `secscanner` sistem hesabi + /var/lib/secscanner (parola ile giris yok; ev dizini root'a ait,
#      hesap yazamaz: oturum acilisindaki PAM/kullanici servisleri dosya birakamaz)
#   2. /usr/local/sbin/secscan-collect                      (root:root 0755)
#   3. /var/lib/secscanner/.ssh/authorized_keys             (root:root 0644, forced command)
#   --with-image-inventory ile ayrica:
#   4. /usr/local/sbin/secscan-docker-list                  (root:root 0755)
#   5. /etc/sudoers.d/secscanner                            (root:root 0440, tek komut, argumansiz)
#   --with-image-save ile ayrica (VARSAYILAN KAPALI; yerel build imaj arsivi, RUNBOOK 12):
#   6. /usr/local/sbin/secscan-docker-save                  (root:root 0755)
#   authorized_keys'e ikinci anahtar satiri, sudoers'a ikinci argumansiz komut.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 022

USER_NAME=secscanner
HOME_DIR=/var/lib/secscanner
COLLECTOR=/usr/local/sbin/secscan-collect
WRAPPER=/usr/local/sbin/secscan-docker-list
SAVER=/usr/local/sbin/secscan-docker-save
SUDOERS=/etc/sudoers.d/secscanner

die() { echo "HATA: $*" >&2; exit 1; }
usage() { sed -n '2,7p' "$0" >&2; exit 64; }

FROM=""
PUBKEY=""
WITH_IMAGES=0
WITH_SAVE=0
SAVE_PUBKEY=""
UNINSTALL=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --from) [ "$#" -ge 2 ] || usage; FROM=$2; shift 2 ;;
    --pubkey) [ "$#" -ge 2 ] || usage; PUBKEY=$2; shift 2 ;;
    --with-image-inventory) WITH_IMAGES=1; shift ;;
    --with-image-save) WITH_SAVE=1; shift ;;
    --save-pubkey) [ "$#" -ge 2 ] || usage; SAVE_PUBKEY=$2; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) usage ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "root olarak calistirin"

if [ "$UNINSTALL" -eq 1 ]; then
  rm -f "$SUDOERS" "$WRAPPER" "$SAVER" "$COLLECTOR" "$HOME_DIR/.ssh/authorized_keys"
  if id "$USER_NAME" >/dev/null 2>&1; then
    userdel "$USER_NAME"
    rm -rf -- "$HOME_DIR"
  fi
  echo "Kaldirildi: $USER_NAME hesabi, $COLLECTOR, $WRAPPER, $SAVER, $SUDOERS"
  exit 0
fi

[ -n "$FROM" ] && [ -n "$PUBKEY" ] || usage
# authorized_keys secenegine giren deger: yalniz IP/CIDR karakterleri (secenek enjeksiyonu yok).
case "$FROM" in *[!0-9a-fA-F.:/,]*) die "--from yalniz IP veya CIDR olabilir" ;; esac
# Tek satirlik genel anahtari dogrular; key_type / key_blob degiskenlerini doldurur.
read_pubkey() {
  [ -r "$1" ] || die "genel anahtar dosyasi okunamiyor"
  [ "$(grep -c . "$1")" -eq 1 ] || die "genel anahtar dosyasi tek satir olmali"
  key_type=$(awk 'NF {print $1; exit}' "$1")
  key_blob=$(awk 'NF {print $2; exit}' "$1")
  case "$key_type" in
    ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) : ;;
    *) die "desteklenmeyen anahtar turu (ozel anahtar dosyasi vermediginizden emin olun)" ;;
  esac
  case "$key_blob" in ''|*[!A-Za-z0-9+/=]*) die "genel anahtar govdesi gecersiz" ;; esac
}
if [ "$WITH_SAVE" -eq 1 ]; then
  [ -n "$SAVE_PUBKEY" ] || usage
  read_pubkey "$SAVE_PUBKEY"
  save_type=$key_type
  save_blob=$key_blob
else
  [ -z "$SAVE_PUBKEY" ] || usage
fi
read_pubkey "$PUBKEY"
if [ "$WITH_SAVE" -eq 1 ]; then
  [ "$save_blob" != "$key_blob" ] || die "--save-pubkey toplama anahtarindan FARKLI olmali"
fi

SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
( cd "$SRC" && sha256sum -c SHA256SUMS >/dev/null ) || die "dosya butunluk kontrolu basarisiz (SHA256SUMS)"

if [ "$WITH_IMAGES" -eq 1 ] || [ "$WITH_SAVE" -eq 1 ]; then
  command -v sudo >/dev/null 2>&1 || die "sudo kurulu degil: --with-image-inventory/--with-image-save kullanilamaz"
  command -v visudo >/dev/null 2>&1 || die "visudo bulunamadi"
  [ -d /etc/sudoers.d ] || die "/etc/sudoers.d yok"
fi

tmp=$(mktemp)
sudoers_tmp=$(mktemp)
trap 'rm -f "$tmp" "$sudoers_tmp"' EXIT
# $1 = komuta ozel Defaults secenekleri
write_sudoers() {
  {
    echo "# secscan: yalniz argumansiz wrapper komutlari"
    if [ "$WITH_IMAGES" -eq 1 ]; then
      echo "Defaults!$WRAPPER $1"
      echo "$USER_NAME ALL=(root) NOPASSWD: $WRAPPER \"\""
    fi
    if [ "$WITH_SAVE" -eq 1 ]; then
      echo "Defaults!$SAVER $1"
      echo "$USER_NAME ALL=(root) NOPASSWD: $SAVER \"\""
    fi
  } >"$sudoers_tmp"
}
# Sudoers satiri hostta HERHANGI bir degisiklikten ONCE dogrulanir (yarim kurulum kalmaz).
if [ "$WITH_IMAGES" -eq 1 ] || [ "$WITH_SAVE" -eq 1 ]; then
  write_sudoers 'env_reset, !requiretty'
  if ! visudo -c -f "$sudoers_tmp" >/dev/null 2>&1; then
    # sudo-rs (Ubuntu 25.10+) `requiretty` ayarini tanimaz; zaten tty zorunlulugu yoktur.
    write_sudoers 'env_reset'
    visudo -c -f "$sudoers_tmp" >/dev/null || die "sudoers satiri visudo kontrolunden gecmedi"
  fi
fi

if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --home-dir "$HOME_DIR" --shell /bin/sh "$USER_NAME"
fi
# '*' = parola ile giris imkansiz, hesap "kilitli" degil (anahtar girisi calisir).
usermod -p '*' "$USER_NAME"
case " $(id -Gn "$USER_NAME") " in *" docker "*) die "$USER_NAME 'docker' grubunda: root esdegeri, once cikarin" ;; esac

install -o root -g root -m 0755 "$SRC/secscan-collect" "$COLLECTOR"
install -d -o root -g root -m 0755 "$HOME_DIR"
# Eski kurulumdan kalan, hesaba ait dosyalar (skel, .cache, .local) ve olasi sembolik baglanti temizlenir.
find "$HOME_DIR" -mindepth 1 -maxdepth 1 ! -name .ssh -exec rm -rf -- {} +
[ ! -L "$HOME_DIR/.ssh" ] || rm -f -- "$HOME_DIR/.ssh"
install -d -o root -g root -m 0755 "$HOME_DIR/.ssh"
printf 'from="%s",restrict,command="%s" %s %s\n' "$FROM" "$COLLECTOR" "$key_type" "$key_blob" >"$tmp"
if [ "$WITH_SAVE" -eq 1 ]; then
  printf 'from="%s",restrict,command="sudo -n %s" %s %s\n' "$FROM" "$SAVER" "$save_type" "$save_blob" >>"$tmp"
fi
install -o root -g root -m 0644 "$tmp" "$HOME_DIR/.ssh/authorized_keys"

if [ "$WITH_IMAGES" -eq 1 ]; then
  install -o root -g root -m 0755 "$SRC/secscan-docker-list" "$WRAPPER"
else
  rm -f "$WRAPPER"
fi
if [ "$WITH_SAVE" -eq 1 ]; then
  install -o root -g root -m 0755 "$SRC/secscan-docker-save" "$SAVER"
else
  rm -f "$SAVER"
fi
if [ "$WITH_IMAGES" -eq 1 ] || [ "$WITH_SAVE" -eq 1 ]; then
  install -o root -g root -m 0440 "$sudoers_tmp" "$SUDOERS"
else
  rm -f "$SUDOERS"
fi

echo "Kurulum tamam. Dosya ozetleri:"
sha256sum "$COLLECTOR"
[ "$WITH_IMAGES" -eq 1 ] && sha256sum "$WRAPPER"
[ "$WITH_SAVE" -eq 1 ] && sha256sum "$SAVER"
echo "Imaj envanteri: $([ "$WITH_IMAGES" -eq 1 ] && echo acik || echo kapali)"
echo "Imaj arsivi (docker save): $([ "$WITH_SAVE" -eq 1 ] && echo ACIK || echo kapali)"

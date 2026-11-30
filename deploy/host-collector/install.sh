#!/bin/sh
# secscan toplayicisini bir hedef sunucuya ELLE kurar / kaldirir (root olarak, dosyalarin bulundugu
# dizinden). Paket kurmaz, servis baslatmaz, sshd ayari degistirmez.
#
#   sh install.sh --from <executor_cikis_ip|cidr> --pubkey <anahtar.pub> [--with-image-inventory]
#   sh install.sh --uninstall
#
# HOSTTA YAPILAN DEGISIKLIKLER (hepsi --uninstall ile geri alinir):
#   1. `secscanner` sistem hesabi + /var/lib/secscanner (parola ile giris yok)
#   2. /usr/local/sbin/secscan-collect                      (root:root 0755)
#   3. /var/lib/secscanner/.ssh/authorized_keys             (root:root 0644, forced command)
#   --with-image-inventory ile ayrica:
#   4. /usr/local/sbin/secscan-docker-list                  (root:root 0755)
#   5. /etc/sudoers.d/secscanner                            (root:root 0440, tek komut, argumansiz)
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
SUDOERS=/etc/sudoers.d/secscanner

die() { echo "HATA: $*" >&2; exit 1; }
usage() { sed -n '2,6p' "$0" >&2; exit 64; }

FROM=""
PUBKEY=""
WITH_IMAGES=0
UNINSTALL=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --from) [ "$#" -ge 2 ] || usage; FROM=$2; shift 2 ;;
    --pubkey) [ "$#" -ge 2 ] || usage; PUBKEY=$2; shift 2 ;;
    --with-image-inventory) WITH_IMAGES=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) usage ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "root olarak calistirin"

if [ "$UNINSTALL" -eq 1 ]; then
  rm -f "$SUDOERS" "$WRAPPER" "$COLLECTOR" "$HOME_DIR/.ssh/authorized_keys"
  if id "$USER_NAME" >/dev/null 2>&1; then
    rmdir "$HOME_DIR/.ssh" 2>/dev/null || true
    userdel -r "$USER_NAME" 2>/dev/null || userdel "$USER_NAME"
  fi
  echo "Kaldirildi: $USER_NAME hesabi, $COLLECTOR, $WRAPPER, $SUDOERS"
  exit 0
fi

[ -n "$FROM" ] && [ -n "$PUBKEY" ] || usage
# authorized_keys secenegine giren deger: yalniz IP/CIDR karakterleri (secenek enjeksiyonu yok).
case "$FROM" in *[!0-9a-fA-F.:/,]*) die "--from yalniz IP veya CIDR olabilir" ;; esac
[ -r "$PUBKEY" ] || die "genel anahtar dosyasi okunamiyor"
[ "$(grep -c . "$PUBKEY")" -eq 1 ] || die "genel anahtar dosyasi tek satir olmali"
key_type=$(awk 'NF {print $1; exit}' "$PUBKEY")
key_blob=$(awk 'NF {print $2; exit}' "$PUBKEY")
case "$key_type" in
  ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) : ;;
  *) die "desteklenmeyen anahtar turu (ozel anahtar dosyasi vermediginizden emin olun)" ;;
esac
case "$key_blob" in ''|*[!A-Za-z0-9+/=]*) die "genel anahtar govdesi gecersiz" ;; esac

SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
( cd "$SRC" && sha256sum -c SHA256SUMS >/dev/null ) || die "dosya butunluk kontrolu basarisiz (SHA256SUMS)"

if [ "$WITH_IMAGES" -eq 1 ]; then
  command -v sudo >/dev/null 2>&1 || die "sudo kurulu degil: --with-image-inventory kullanilamaz"
  command -v visudo >/dev/null 2>&1 || die "visudo bulunamadi"
  [ -d /etc/sudoers.d ] || die "/etc/sudoers.d yok"
fi

if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --user-group --create-home --home-dir "$HOME_DIR" --shell /bin/sh "$USER_NAME"
fi
# '*' = parola ile giris imkansiz, hesap "kilitli" degil (anahtar girisi calisir).
usermod -p '*' "$USER_NAME"
case " $(id -Gn "$USER_NAME") " in *" docker "*) die "$USER_NAME 'docker' grubunda: root esdegeri, once cikarin" ;; esac

install -o root -g root -m 0755 "$SRC/secscan-collect" "$COLLECTOR"
install -d -o root -g root -m 0755 "$HOME_DIR/.ssh"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
printf 'from="%s",restrict,command="%s" %s %s\n' "$FROM" "$COLLECTOR" "$key_type" "$key_blob" >"$tmp"
install -o root -g root -m 0644 "$tmp" "$HOME_DIR/.ssh/authorized_keys"

if [ "$WITH_IMAGES" -eq 1 ]; then
  install -o root -g root -m 0755 "$SRC/secscan-docker-list" "$WRAPPER"
  {
    echo "# secscan: yalniz argumansiz imaj envanteri wrapper'i"
    echo "Defaults!$WRAPPER env_reset, !requiretty"
    echo "$USER_NAME ALL=(root) NOPASSWD: $WRAPPER \"\""
  } >"$tmp"
  visudo -c -f "$tmp" >/dev/null || die "sudoers satiri visudo kontrolunden gecmedi"
  install -o root -g root -m 0440 "$tmp" "$SUDOERS"
else
  rm -f "$SUDOERS" "$WRAPPER"
fi

echo "Kurulum tamam. Dosya ozetleri:"
sha256sum "$COLLECTOR"
[ "$WITH_IMAGES" -eq 1 ] && sha256sum "$WRAPPER"
echo "Imaj envanteri: $([ "$WITH_IMAGES" -eq 1 ] && echo acik || echo kapali)"

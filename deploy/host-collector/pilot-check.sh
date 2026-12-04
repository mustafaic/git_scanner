#!/bin/sh
# A5 pilot olcumu: toplayicinin sunucuya etkisi ve biraktigi iz. SALT-OKUNUR; sunucuya dosya YAZMAZ
# (betik stdin'den calisir, cikti yalniz stdout). Kurulum gerektirmez. Yonetici hesabiyla:
#
#   ssh yonetici@sunucu 'sudo sh -s sample 900 5'   < pilot-check.sh > samples.csv     # yuk / iowait ornekleri
#   ssh yonetici@sunucu 'sudo sh -s events 900'     < pilot-check.sh > events.log       # container olaylari (canli)
#   ssh yonetici@sunucu 'sudo date +%s'                                                 # T0 (toplamadan ONCE)
#   ssh yonetici@sunucu 'sudo sh -s footprint T0'   < pilot-check.sh > footprint.txt    # toplamadan SONRA
set -eu
umask 077
export LC_ALL=C
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
export PATH
EVENT_FORMAT='{{.Time}} {{.Type}} {{.Action}} {{.Actor.ID}}'

usage() {
  printf 'kullanim: sample [sure_sn] [aralik_sn] | events [sure_sn] | footprint <baslangic_epoch> [kullanici]\n' >&2
  exit 64
}
number() { case "$1" in '' | *[!0-9]*) usage ;; esac; }

# /proc/stat ilk satiri: cpu user nice system idle iowait irq softirq steal ...  -> "toplam iowait"
cpu_ticks() { awk '$1 == "cpu" { t = 0; for (i = 2; i <= 9 && i <= NF; i++) t += $i; print t, $6; exit }' /proc/stat; }

sample() {
  duration=${1:-600} interval=${2:-5}
  number "$duration"; number "$interval"
  { [ "$interval" -ge 1 ] && [ "$duration" -ge "$interval" ] && [ "$duration" -le 86400 ]; } || usage
  printf '# secscan-pilot-sample 1 cpus=%s\n' "$(grep -c '^cpu[0-9]' /proc/stat)"
  printf 'epoch,load1,load5,load15,iowait_pct\n'
  set -- $(cpu_ticks)
  prev_total=$1 prev_wait=$2 elapsed=0
  while [ "$elapsed" -lt "$duration" ]; do
    sleep "$interval"
    elapsed=$((elapsed + interval))
    set -- $(cpu_ticks)
    pct=$(awk -v t=$(($1 - prev_total)) -v w=$(($2 - prev_wait)) 'BEGIN { if (t > 0) { p = 100 * w / t; if (p < 0) p = 0; printf "%.2f", p } else print "0.00" }')
    prev_total=$1 prev_wait=$2
    printf '%s,%s,%s\n' "$(date +%s)" "$(awk '{ print $1 "," $2 "," $3 }' /proc/loadavg)" "$pct"
  done
}

# Toplama SIRASINDA canli olay akisi (sinirsiz): ikinci bir oturumda baslatin, toplamayi tetikleyin.
events() {
  duration=${1:-900}
  number "$duration"
  { [ "$duration" -ge 1 ] && [ "$duration" -le 86400 ]; } || usage
  command -v docker >/dev/null 2>&1 || { printf 'docker yok\n'; exit 1; }
  printf '# secscan-pilot-events 1 start=%s duration=%s\n' "$(date +%s)" "$duration"
  status=0
  timeout "$duration" docker events --format "$EVENT_FORMAT" || status=$?
  [ "$status" -eq 124 ] || { printf '[error] docker events erken bitti (cikis %s)\n' "$status"; exit 1; }
  printf '[end]\n'
}

# Toplama SONRASI: secscanner sureci, degisen dosya, container'lara gonderilen komut, sudo kaydi.
footprint() {
  since=${1:-} user=${2:-secscanner}
  number "$since"
  case "$user" in '' | *[!a-z0-9_-]*) usage ;; esac
  printf '# secscan-pilot-footprint 1 since=%s now=%s user=%s\n' "$since" "$(date +%s)" "$user"

  uid=$(awk -F: -v u="$user" '$1 == u { print $3; exit }' /etc/passwd)
  home=$(awk -F: -v u="$user" '$1 == u { print $6; exit }' /etc/passwd)
  # Denetlenemeyen bir sey "temiz" sayilmaz: eksik kosul acikca yazilir.
  [ -n "$uid" ] || { printf '[error]\nkullanici bulunamadi: %s\n[end]\n' "$user"; exit 1; }
  find /dev/null -newerct "@$since" -printf '' 2>/dev/null || { printf '[error]\nGNU find gerekli\n[end]\n'; exit 1; }

  printf '[processes]\n'
  for dir in /proc/[0-9]*; do
    owner=$(awk '$1 == "Uid:" { print $2; exit }' "$dir/status" 2>/dev/null) || continue
    [ "$owner" = "$uid" ] || continue
    printf '%s %s %s\n' "${dir#/proc/}" "$(awk '$1 == "State:" { print $2; exit }' "$dir/status" 2>/dev/null)" \
      "$(tr '\000\n' '  ' <"$dir/cmdline" 2>/dev/null | cut -c1-200)"
  done

  printf '[changed-files]\n'
  # Toplayicinin yazabilecegi / kurulu oldugu yerler; mtime VEYA ctime T0'dan yeni. Baska servislerin /tmp
  # yazmalari da gorunur: sahibine bakin ([files-owned-by-user] yalniz tarama kullanicisinindir).
  for dir in ${home:+"$home"} /tmp /var/tmp /dev/shm /usr/local/bin /usr/local/sbin /etc/sudoers.d /etc/ssh; do
    [ -d "$dir" ] || continue
    find "$dir" -xdev \( -newermt "@$since" -o -newerct "@$since" \) -printf '%C@ %u %y %p\n' 2>/dev/null | head -200 || true
  done
  printf '[files-owned-by-user]\n'
  find / -xdev -user "$user" -newerct "@$since" -printf '%C@ %y %p\n' 2>/dev/null | head -200 || true

  printf '[docker-events]\n'
  if command -v docker >/dev/null 2>&1; then
    # Salt-okunur listeleme olay URETMEZ; asagida satir varsa pencere icinde container/imaj uzerinde islem olmustur.
    # Docker yalniz SON 256 olayi dondurur: saglik denetimi cok olan sunucuda pencere eksik kalabilir.
    log=$(timeout 60 docker events --since "$since" --until "$(date +%s)" --format "$EVENT_FORMAT" 2>&1) || printf 'docker events basarisiz\n'
    [ -z "$log" ] || printf '%s\n' "$log"
    if [ "$(printf '%s\n' "$log" | wc -l)" -ge 256 ]; then
      printf 'UYARI: 256 olay sinirina ulasildi; bu bolum EKSIK. Toplama sirasinda `events` kipini kullanin.\n'
    fi
  else
    printf 'docker yok\n'
  fi

  printf '[audit-log]\n'
  if command -v journalctl >/dev/null 2>&1; then
    journalctl --since "@$since" --no-pager -o short-iso 2>/dev/null | grep -E "$user|secscan-" | head -200 || true
  else
    for log in /var/log/auth.log /var/log/secure; do
      [ -r "$log" ] && grep -E "$user|secscan-" "$log" | tail -100 || true
    done
  fi
  printf '[end]\n'
}

case "${1:-}" in
  sample) shift; sample "$@" ;;
  events) shift; events "$@" ;;
  footprint) shift; footprint "$@" ;;
  *) usage ;;
esac

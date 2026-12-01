#!/usr/bin/env bash
# A5: otomatik dis trafik denetimi. Izole "egress-audit" compose projesinde sentetik veriyle calisir,
# sonunda projeyi ve volume'larini siler. Internet gerekir (acik advisory/DB indirmeleri, ~2-6 GB disk).
#   bash deploy/egress-audit/run.sh [rapor_dizini]
# Cikis kodu 0 = yalniz izinli alan adlari ve isteklerde sirket verisi yok.
set -euo pipefail
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
deploy=$(cd "$here/.." && pwd)
out=${1:-"$here/out"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
# Git Bash (Windows) volume yollari
if command -v cygpath >/dev/null 2>&1; then out=$(cygpath -m "$out"); deploy=$(cygpath -m "$deploy"); fi
rm -f "$out/flows.jsonl" "$out/report.md" "$out/driver.json" "$out/audit-spec.json"
export AUDIT_DIR="$out"
dc() {
  docker compose -p egress-audit -f "$deploy/docker-compose.yml" -f "$deploy/docker-compose.egress.yml" \
    -f "$deploy/egress-audit/docker-compose.egress-audit.yml" "$@"
}
trap 'dc down -v --remove-orphans >/dev/null 2>&1 || true' EXIT

dc build --quiet migrate orchestrator
dc up -d postgres egress-proxy
status=0
dc run --rm -T orchestrator sh -c '
  set -e
  i=0; until [ -s /ca/mitmproxy-ca-cert.pem ]; do i=$((i+1)); [ "$i" -lt 60 ] || exit 3; sleep 1; done
  cat /etc/ssl/certs/ca-certificates.crt /ca/mitmproxy-ca-cert.pem > /tmp/bundle.pem
  export SSL_CERT_FILE=/tmp/bundle.pem GIT_SSL_CAINFO=/tmp/bundle.pem
  python -m tools.egress_audit_driver
  python -m tools.egress_audit --flows /audit/flows.jsonl --spec /audit/audit-spec.json --report /audit/report.md
' || status=$?
echo "rapor: $out/report.md (cikis $status)"
exit "$status"

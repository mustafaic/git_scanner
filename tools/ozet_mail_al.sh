#!/bin/sh
# Gunluk ozet mailini uretir ve ./mailler klasorune koyar (.eml + .html + .xlsx). Mail GONDERMEZ.
# Proje klasorunun kokunden calistirin:   sh tools/ozet_mail_al.sh [cikti-klasoru]
# Konteynerde calistirmak icin imaji yeniden build etmek gerekmez; script konteynere gecici kopyalanir.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE="$ROOT/deploy/docker-compose.yml"
OUT="${1:-./mailler}"
TMP=/tmp/mailler

docker compose -f "$COMPOSE" cp "$ROOT/tools/export_daily_digest.py" orchestrator:/srv/tools/export_daily_digest.py
docker compose -f "$COMPOSE" exec -T orchestrator sh -c "rm -rf $TMP && python tools/export_daily_digest.py --out $TMP"
rm -rf "$OUT"
docker compose -f "$COMPOSE" cp "orchestrator:$TMP" "$OUT"
docker compose -f "$COMPOSE" exec -T orchestrator rm -rf "$TMP"
echo "Hazir: $OUT"
ls "$OUT"

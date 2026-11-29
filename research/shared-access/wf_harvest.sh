#!/usr/bin/env bash
# Harvest the 720-attempt wire-clock WF validation run from cypherpunk-build, unhold firefox-esr,
# compare against the 28 Nov baseline, and optionally trigger the final Day 3 Asia qualification.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GCLOUD="${GCLOUD:-/home/debian/tools/wayqo-cloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${CLOUDSDK_CONFIG:-/home/debian/.config/gcloud-wayqo}"
PROJECT="${PROJECT:-wayqo-testing-20261016}"
ZONE="${ZONE:-europe-west4-a}"
VM="${VM:-cypherpunk-build}"
REMOTE_DIR="${REMOTE_DIR:-~/cpvpn-wf-20261129}"
OUT_JSON="${OUT_JSON:-$ROOT/docs/evidence/WF_REPLICATION_WIRECLOCK_20261129.json}"
BASE_JSON="$ROOT/docs/evidence/WF_REPLICATION_WIRECLOCK_20261128.json"
RUN_DAY3=0
STATUS_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --status) STATUS_ONLY=1 ;;
    --run-day3-asia) RUN_DAY3=1 ;;
    -h|--help)
      echo "Usage: $0 [--status] [--run-day3-asia]"
      exit 0
      ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

echo "=== Checking $VM:$REMOTE_DIR ==="
remote_state="$("$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="
set -euo pipefail
if [ -f $REMOTE_DIR/replication-result.json ]; then
  echo COMPLETE
else
  echo RUNNING
fi
tail -n 12 $REMOTE_DIR/launch.log 2>/dev/null || true
" 2>/dev/null)"

echo "$remote_state"
first_line="$(printf '%s\n' "$remote_state" | head -n 1 | tr -d '\r')"

if [ "$STATUS_ONLY" -eq 1 ] || [ "$first_line" != "COMPLETE" ]; then
  if [ "$first_line" != "COMPLETE" ]; then
    echo "WF run is still in progress; leaving firefox-esr held and exiting cleanly."
  fi
  exit 0
fi

echo "=== Downloading replication-result.json -> $OUT_JSON ==="
"$GCLOUD" compute scp "$VM:$REMOTE_DIR/replication-result.json" "$OUT_JSON" \
  --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap

echo "=== Unholding firefox-esr on $VM ==="
"$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="
set -euo pipefail
sudo apt-mark unhold firefox-esr
apt-mark showhold
"

echo "=== Comparing 29 Nov vs 28 Nov WF Replication ==="
"$ROOT/.venv/bin/python" - "$BASE_JSON" "$OUT_JSON" <<'PY'
import json, sys
base = json.load(open(sys.argv[1]))
new = json.load(open(sys.argv[2]))
for label, doc in [("2026-11-28 (before)", base), ("2026-11-29 (after)", new)]:
    acc = doc.get("local_acceptance") or {}
    print(f"\n--- {label} | acceptance={acc.get('status')} promotes_default={acc.get('promotes_default')} ---")
    for cond in ("undefended", "relay30", "relay5"):
        c = (doc.get("conditions") or {}).get(cond) or {}
        if not c:
            continue
        loads = c.get("loads") or {}
        cl = c.get("classifier") or {}
        print(
            f"  {cond:10s} loads={loads.get('succeeded')}/{loads.get('attempts')} "
            f"both={cl.get('both', {}).get('accuracy')} "
            f"up={cl.get('upstream', {}).get('accuracy')} "
            f"down={cl.get('downstream', {}).get('accuracy')}"
        )
PY

if [ "$RUN_DAY3" -eq 1 ]; then
  TODAY_UTC="$(date -u +%Y-%m-%d)"
  if [[ "$TODAY_UTC" < "2026-11-30" ]]; then
    echo "Day 3 Asia qualification requires UTC date >= 2026-11-30 (currently $TODAY_UTC UTC)." >&2
    exit 1
  fi
  echo "=== Launching final Day 3 Asia qualification (asia-southeast1) ==="
  KP_BIN_LOCAL="${KP_BIN_LOCAL:-/home/debian/vm/advanced-vpn/katzenpost/bin}" \
    bash "$ROOT/research/shared-access/run_gcp_day3_asia.sh"
fi

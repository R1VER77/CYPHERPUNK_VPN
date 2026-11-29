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
HOST_DESCRIPTION="${HOST_DESCRIPTION:-cypherpunk-build (GCP europe-west4-a, n2-standard-8, single host / single network)}"
PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="$(command -v python3)"
fi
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
# wf_replication.py writes replication-result.json incrementally and only sets
# "status": "complete" after the final permutation pass, the Holm correction,
# paired_against_control and local_acceptance. Existence of the file therefore
# proves nothing: gate on the status field, or a partial run gets harvested as
# if it were the verdict. A missing directory is its own state, not "running".
remote_state="$("$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command='
set -euo pipefail
dir="'"$REMOTE_DIR"'"
# The path is quoted on the remote side, so expand a leading ~ ourselves.
dir="${dir/#\~\//$HOME/}"
if [ ! -d "$dir" ]; then
  echo MISSING
elif [ ! -f "$dir/replication-result.json" ]; then
  echo RUNNING
else
  python3 -c "
import json, sys
try:
    print(\"COMPLETE\" if json.load(open(sys.argv[1]))[\"status\"] == \"complete\" else \"RUNNING\")
except Exception:
    print(\"RUNNING\")
" "$dir/replication-result.json"
fi
tail -n 12 "$dir/launch.log" 2>/dev/null || true
')"

echo "$remote_state"
first_line="$(printf '%s\n' "$remote_state" | head -n 1 | tr -d '\r')"

case "$first_line" in
  MISSING)
    echo "No run directory at $VM:$REMOTE_DIR - check VM and REMOTE_DIR." >&2
    exit 1
    ;;
  COMPLETE) ;;
  *)
    echo "WF analysis is still in progress; leaving firefox-esr held and exiting cleanly."
    exit 0
    ;;
esac

if [ "$STATUS_ONLY" -eq 1 ]; then
  echo "Analysis is complete. Re-run without --status to harvest."
  exit 0
fi

echo "=== Downloading replication-result.json ==="
# Download beside the target and validate before overwriting committed evidence.
TMP_JSON="$(mktemp "${TMPDIR:-/tmp}/wf-replication-XXXXXX.json")"
trap 'rm -f "$TMP_JSON"' EXIT
"$GCLOUD" compute scp "$VM:$REMOTE_DIR/replication-result.json" "$TMP_JSON" \
  --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap
"$PYTHON" - "$TMP_JSON" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
if doc.get("status") != "complete":
    raise SystemExit(f"refusing a partial result: status={doc.get('status')!r}")
for key in ("local_acceptance", "paired_against_control", "variants"):
    if key not in doc:
        raise SystemExit(f"refusing an incomplete result: missing {key!r}")
print("downloaded result is complete")
PY

# The raw result carries one window_evidence entry per capture window; that detail is
# kept outside the repository (the VM is disposable) while docs/evidence/ holds the
# aggregate derived from it by tools/wf_aggregate.py.
RAW_DIR="${RAW_DIR:-$HOME/.local/share/cypherpunk-vpn/wf-runs}"
mkdir -p "$RAW_DIR"
RAW_JSON="$RAW_DIR/$(basename "${OUT_JSON%.json}").raw.json"
mv "$TMP_JSON" "$RAW_JSON"
trap - EXIT
echo "Raw result kept at $RAW_JSON"

SOURCE_COMMIT="$("$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap \
  --command="git -C $REMOTE_DIR/repo rev-parse HEAD" | tr -d '\r\n')"
"$PYTHON" "$ROOT/tools/wf_aggregate.py" "$RAW_JSON" --out "$OUT_JSON" \
  --date-utc "$(date -u +%Y-%m-%d)" \
  --host "$HOST_DESCRIPTION" \
  --source-commit "$SOURCE_COMMIT"

# Only now is the measurement safely on disk, so the browser pin can be released.
echo "=== Unholding firefox-esr on $VM ==="
"$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="
set -euo pipefail
sudo apt-mark unhold firefox-esr
apt-mark showhold
"

echo "=== Comparing 29 Nov vs 28 Nov WF Replication ==="
"$PYTHON" - "$BASE_JSON" "$OUT_JSON" <<'PY'
import json, sys

VIEWS = ("both", "upstream_only", "downstream_only")


def pct(x):
    return "    -" if x is None else f"{100 * x:5.2f}%"


def summarise(label, doc):
    acc = doc.get("local_acceptance") or {}
    print(f"\n--- {label} | commit={doc.get('source_commit', '?')[:7]} "
          f"| acceptance={acc.get('status')} promotes_default={acc.get('promotes_default')} ---")
    paired = doc.get("paired_against_control") or {}
    for name, variant in (doc.get("variants") or {}).items():
        cost = variant.get("cost") or {}
        views = variant.get("views") or {}
        # A raw run nests the primary analysis; the committed aggregate is already flat.
        cells = "  ".join(
            f"{v}={pct((views[v].get('primary') or views[v]).get('accuracy'))}"
            for v in VIEWS
            if v in views
        )
        median = cost.get("successful_load_seconds_median")
        tail = f" median={median:.2f}s" if median is not None else ""
        print(f"  {name:11s} loads={cost.get('success')}/{cost.get('attempts')}{tail}  {cells}")
        ci = (paired.get(name) or {}).get("success_difference_two_way_cluster_ci95")
        if ci:
            print(f"              paired success difference CI95 "
                  f"[{100 * ci[0]:+.1f}, {100 * ci[1]:+.1f}] pp (gate: lower >= -5.0)")
    for key, value in (acc.get("checks") or {}).items():
        if isinstance(value, dict):
            failed = sorted(k for k, ok in value.items() if not ok)
            print(f"  {key:11s} checks: {'ALL PASS' if not failed else 'FAILED ' + ', '.join(failed)}")
        elif not value:
            print(f"  {key:11s}: FAILED")


summarise("2026-11-28 (before)", json.load(open(sys.argv[1])))
summarise("2026-11-29 (after)", json.load(open(sys.argv[2])))
PY

if [ "$RUN_DAY3" -eq 1 ]; then
  TODAY_UTC="$(date -u +%Y-%m-%d)"
  if [[ "$TODAY_UTC" < "2026-11-30" ]]; then
    echo "Day 3 Asia qualification requires UTC date >= 2026-11-30 (currently $TODAY_UTC UTC)." >&2
    exit 1
  fi
  echo "=== Launching final Day 3 Asia qualification (asia-southeast1) ==="
  # Empty by default: the Day 3 runner then builds Katzenpost from the pinned
  # third_party source on the VM (run_gcp_day3_asia.sh). Set it to a local bin
  # directory holding kpclientd to upload prebuilt binaries instead.
  KP_BIN_LOCAL="${KP_BIN_LOCAL:-}" \
    bash "$ROOT/research/shared-access/run_gcp_day3_asia.sh"
fi

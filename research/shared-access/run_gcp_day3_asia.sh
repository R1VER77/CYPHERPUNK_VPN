#!/usr/bin/env bash
# GCP Day 3 (asia-southeast1) timing-margin qualification runner + 3-day mix_qualification.py gate.
# Must be run on UTC day 2026-11-30 or later so Day 1 (us-central1, 2026-11-26),
# Day 2 (europe-west3, 2026-11-29), and Day 3 (asia-southeast1, 2026-11-30+)
# span three strictly distinct UTC calendar days.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GCLOUD="${GCLOUD:-/home/debian/tools/wayqo-cloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${CLOUDSDK_CONFIG:-/home/debian/.config/gcloud-wayqo}"
PROJECT="wayqo-testing-20261016"
ZONE="asia-southeast1-a"
VM="cpvpn-qual-261130-asia"
SEED="${SEED:-2026113001}"
TODAY_UTC="$(date -u +%Y-%m-%d)"

if [[ "$TODAY_UTC" < "2026-11-30" ]]; then
  echo "Refusing Day 3 run on $TODAY_UTC UTC: mix_qualification.py requires a 3rd distinct UTC calendar day (>= 2026-11-30)." >&2
  exit 1
fi

REPORT_REMOTE="/tmp/SHARED_ACCESS_GCP_ASIA_20261130.json"
REPORT_LOCAL="$ROOT/docs/evidence/SHARED_ACCESS_GCP_ASIA_20261130.json"

# A failed gate is a result, not an absence of one, and every exit path below runs the
# cleanup trap, which deletes the VM the report is sitting on. Collect it first, on
# success and on failure alike, and say plainly when there is nothing to collect.
collect_report() {
  if "$GCLOUD" compute scp "$VM:$REPORT_REMOTE" "$REPORT_LOCAL" \
      --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap 2>/dev/null; then
    echo "Collected trial report to $REPORT_LOCAL"
    "$ROOT/.venv/bin/python" "$ROOT/tools/mix_trial_summary.py" "$REPORT_LOCAL" || true
  else
    echo "WARNING: no report at $VM:$REPORT_REMOTE to collect." >&2
  fi
}

cleanup() {
  echo "=== Tearing down disposable $VM and restarting cypherpunk-build ==="
  "$GCLOUD" compute instances delete "$VM" --project="$PROJECT" --zone="$ZONE" --quiet 2>/dev/null || true
  "$GCLOUD" compute instances start cypherpunk-build --project="$PROJECT" --zone=europe-west4-a --quiet 2>/dev/null || true
}
trap cleanup EXIT

echo "=== 1. Stop cypherpunk-build to free vCPU quota ==="
"$GCLOUD" compute instances stop cypherpunk-build --project="$PROJECT" --zone=europe-west4-a --quiet || true

echo "=== 2. Create disposable Debian 13 VM $VM ($ZONE, IAP-only, no service account) ==="
"$GCLOUD" compute instances create "$VM" \
  --project="$PROJECT" --zone="$ZONE" \
  --machine-type=n2-standard-4 \
  --image-family=debian-13 --image-project=debian-cloud \
  --boot-disk-size=40GB \
  --tags=wayqo-test-ssh \
  --no-service-account --no-scopes

echo "=== 3. Wait for SSH via IAP ==="
for _ in $(seq 1 30); do
  if "$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="true" 2>/dev/null; then
    break
  fi
  sleep 5
done

echo "=== 4. Upload repo tarball + prebuilt Katzenpost binaries and run mix_lab timing-margin (seed $SEED, baseline 300s) ==="
TARBALL="/tmp/cpvpn-day3-src.tar.gz"
git -C "$ROOT" archive --format=tar.gz -o "$TARBALL" HEAD
"$GCLOUD" compute scp "$TARBALL" "$VM:/tmp/cpvpn-src.tar.gz" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap
rm -f "$TARBALL"
# Empty means "build Katzenpost from the pinned third_party source on the VM", which the
# remote step below does. A non-empty value that does not hold kpclientd used to be
# skipped silently, so the upload never happened and the remote mix_lab ran against an
# empty /kp/bin mount: a "qualification" without the intended binaries. Fail loudly.
KP_BIN_LOCAL="${KP_BIN_LOCAL:-}"
if [ -z "$KP_BIN_LOCAL" ]; then
  # Building Katzenpost on the trial VM does not currently work: the sqisign cgo
  # dependency ships a static library carrying an LLVM LTO section that the Go linker
  # refuses ("disallowed LTO section .llvmbc in #cgo LDFLAGS"), observed on
  # 2026-11-30. Refusing here costs nothing; letting it through cost one VM, one
  # teardown and the whole date-gated slot.
  echo "KP_BIN_LOCAL is unset, and building Katzenpost on the VM is currently broken" >&2
  echo "(sqisign ships a static library with an LLVM LTO section the Go linker refuses)." >&2
  echo "Set KP_BIN_LOCAL to a directory holding the pinned programs; verify it first with:" >&2
  echo "  .venv/bin/python tools/verify_katzenpost_bin.py DIR" >&2
  exit 2
fi
if [ ! -x "$KP_BIN_LOCAL/kpclientd" ]; then
  echo "KP_BIN_LOCAL=$KP_BIN_LOCAL holds no executable kpclientd." >&2
  exit 2
fi
# A trial is only evidence about the pinned release if it ran the pinned programs, and
# nothing checked that: KP_BIN_LOCAL could point anywhere.
echo "=== Verifying $KP_BIN_LOCAL against the pinned hashes in third_party/SOURCES.json ==="
"$ROOT/.venv/bin/python" "$ROOT/tools/verify_katzenpost_bin.py" "$KP_BIN_LOCAL" \
  --json "$ROOT/docs/evidence/KATZENPOST_BIN_VERIFIED_20261130.json"
tar -C "$KP_BIN_LOCAL" -czf /tmp/kp-bin.tar.gz .
"$GCLOUD" compute scp /tmp/kp-bin.tar.gz "$VM:/tmp/kp-bin.tar.gz" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap
rm -f /tmp/kp-bin.tar.gz

cat > /tmp/remote_run_asia.sh <<'RUNEOF'
#!/usr/bin/env bash
set -euo pipefail
SEED_ARG="$1"
trap 'rc=$?; echo "$rc" > /tmp/run_asia.rc; exit "$rc"' EXIT
sudo docker run --rm --privileged \
  -v /tmp/kp-bin:/kp/bin:ro \
  -v /tmp/repo/tools:/lab/tools:ro \
  -v /tmp/trial-asia:/out \
  cpvpn-mixlab:2 \
  python3 /lab/tools/mix_lab.py --bin /kp/bin --out /out --profile timing-margin --seed "$SEED_ARG" --mix-seconds 1800 --baseline-seconds 300
# mix_holdout writes its report before exiting nonzero on a failed gate, so capture the
# code rather than letting `set -e` abort: the report has to survive to be collected.
# Both prior asia attempts missed worst_window_margin by a single hit and their reports
# were lost exactly here.
set +e
python3 /tmp/repo/tools/mix_holdout.py /tmp/trial-asia --out /tmp/SHARED_ACCESS_GCP_ASIA_20261130.json --require-margin
holdout_rc=$?
set -e
echo "$holdout_rc" > /tmp/run_asia.holdout_rc
if [ "$holdout_rc" -ne 0 ]; then
  echo "mix_holdout gate FAILED (rc=$holdout_rc); report kept at /tmp/SHARED_ACCESS_GCP_ASIA_20261130.json" >&2
  # Keep the raw trial directory too: it is the only copy of the measurement.
  sudo rm -rf /tmp/kp-bin /tmp/repo /tmp/cpvpn-src.tar.gz /tmp/kp-bin.tar.gz
  exit "$holdout_rc"
fi
sudo rm -rf /tmp/trial-asia /tmp/kp-bin /tmp/repo /tmp/cpvpn-src.tar.gz /tmp/kp-bin.tar.gz
RUNEOF
chmod +x /tmp/remote_run_asia.sh
"$GCLOUD" compute scp /tmp/remote_run_asia.sh "$VM:/tmp/remote_run_asia.sh" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap
rm -f /tmp/remote_run_asia.sh

"$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y -qq docker.io python3 iproute2 tcpdump ca-certificates >/dev/null
mkdir -p /tmp/repo /tmp/trial-asia /tmp/kp-bin
tar -xzf /tmp/cpvpn-src.tar.gz -C /tmp/repo
if [ -f /tmp/kp-bin.tar.gz ]; then
  tar -xzf /tmp/kp-bin.tar.gz -C /tmp/kp-bin
else
  echo no kp-bin.tar.gz was uploaded, refusing to build on the VM >&2
  exit 2
fi
test -x /tmp/kp-bin/kpclientd || { echo uploaded archive has no kpclientd >&2; exit 2; }
cd /tmp/repo
sudo docker build -t cpvpn-mixlab:2 -f tools/mix_lab.Dockerfile tools
chmod +x /tmp/remote_run_asia.sh
rm -f /tmp/run_asia.rc /tmp/run_asia.log
nohup /tmp/remote_run_asia.sh $SEED > /tmp/run_asia.log 2>&1 < /dev/null &
echo Detached_PID=\$!
"

echo "=== 4b. Polling detached trial on $VM until complete ==="
for i in $(seq 1 80); do
  rc="$("$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="cat /tmp/run_asia.rc 2>/dev/null || echo PENDING" 2>/dev/null | tr -d '\r\n' || echo "SSH_RETRY")"
  if [ "$rc" = "0" ]; then
    echo "Detached Day 3 trial succeeded!"
    break
  elif [ "$rc" != "PENDING" ] && [ "$rc" != "SSH_RETRY" ]; then
    echo "Detached Day 3 trial FAILED with rc=$rc" >&2
    "$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="tail -n 60 /tmp/run_asia.log" || true
    collect_report
    exit 1
  fi
  if (( i % 4 == 0 )); then
    "$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="tail -n 5 /tmp/run_asia.log 2>/dev/null || true" 2>/dev/null || true
  fi
  sleep 45
done
rc_final="$("$GCLOUD" compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="cat /tmp/run_asia.rc 2>/dev/null || echo TIMEOUT" | tr -d '\r\n')"
if [ "$rc_final" != "0" ]; then
  echo "Day 3 trial did not succeed (status: $rc_final)" >&2
  collect_report
  exit 1
fi

collect_report
if [ ! -s "$REPORT_LOCAL" ]; then
  echo "Day 3 trial reported success but produced no report at $REPORT_LOCAL." >&2
  exit 1
fi

echo "=== 5. Run 3-day mix_qualification.py ==="
cat > /tmp/gcp-3day-manifest.json <<EOF
[
  {"region": "us-central1", "report": "$ROOT/docs/evidence/SHARED_ACCESS_GCP_US_20261126.json"},
  {"region": "europe-west3", "report": "$ROOT/docs/evidence/SHARED_ACCESS_GCP_EU_20261129.json"},
  {"region": "asia-southeast1", "report": "$ROOT/docs/evidence/SHARED_ACCESS_GCP_ASIA_20261130.json"}
]
EOF
# --attempts-dir records every trial report in docs/evidence/, split into the ones this
# manifest used and the ones it did not, so the attempt count per region is in the result
# rather than only in the audit dossier's prose.
"$ROOT/.venv/bin/python" "$ROOT/tools/mix_qualification.py" /tmp/gcp-3day-manifest.json \
  --out "$ROOT/docs/evidence/SHARED_ACCESS_GCP_QUALIFICATION_20261130.json" \
  --attempts-dir "$ROOT/docs/evidence"
rm -f /tmp/gcp-3day-manifest.json
echo "=== DAY 3 QUALIFICATION PASSED ==="

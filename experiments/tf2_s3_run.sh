#!/usr/bin/env bash
# tf2_s3_run.sh -- one S3 attempt on inst-4 with a lifetime measurement that
# starts at the trigger.
#
# usage: experiments/tf2_s3_run.sh <boot-id> [LIFE=90] [VAR=val ...]
#   TF_HARNESS is forced to tf2_s3_harness.py (that is the only copy S3 edits).
#   Everything else is forwarded to tf2_drive.sh as env for the harness.
#
# The driver streams the harness log; we wait for the "[T] closing socket X"
# line (= the trigger), then poll ssh every 2 s for LIFE seconds, then collect
# the serial oops into /tmp/s3_<id>.oops.txt (survives the next boot).
set -uo pipefail
cd "$(dirname "$0")/.."
ID=${1:?boot id}; shift
LIFE=90
args=()
for kv in "$@"; do
  case "$kv" in
    LIFE=*) LIFE="${kv#LIFE=}" ;;
    *) args+=("$kv") ;;
  esac
done
log=/tmp/s3_$ID.drive.log
oops=/tmp/s3_$ID.oops.txt
: > "$log"
TF_HARNESS=tf2_s3_harness.py TF_INST=4 TF_RESTORE=1 BOOT_ID="$ID" \
  ./experiments/tf2_drive.sh "$ID" endgame "${args[@]}" >> "$log" 2>&1 &
dpid=$!
for _ in $(seq 1 600); do
  grep -qa "closing socket X" "$log" && break
  kill -0 "$dpid" 2>/dev/null || { echo "[run] driver exited before the trigger"; break; }
  sleep 0.5
done
sleep 0.4                       # the close happens right after the log line
echo "[run] trigger wall $(date -u +%H:%M:%S)"
if grep -qa "closing socket X" "$log"; then
  ./experiments/tf2_s3_life.sh "$ID" "$LIFE" | grep -a -E "DEAD|\[life\]|^alive" | tail -8
else
  echo "[run] no trigger: $(tail -3 "$log")"
fi
wait "$dpid" 2>/dev/null
grep -a -c "" "$log" >/dev/null
tail -c 400000 lab/vm/inst-4/serial.log 2>/dev/null \
  | grep -a -E "BUG|Oops|RIP: 0010|Comm:|Call Trace|list_del|soft lockup|nfsd4_" > "$oops" 2>/dev/null
echo "[run] oops lines: $(grep -a -c "" "$oops" 2>/dev/null) -> $oops"
grep -a -E "\[SH\]|\[ROOT\]|s3_|kind\": \"trigger" "$log" | tail -12

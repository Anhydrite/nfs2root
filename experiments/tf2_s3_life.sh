#!/usr/bin/env bash
# tf2_s3_life.sh -- poll inst-4 over ssh to measure how long the box lives.
# usage: experiments/tf2_s3_life.sh <boot-id> [max-seconds]
# Never reboots, never touches other instances.
set -uo pipefail
cd "$(dirname "$0")/.."
ID=${1:?boot id}
MAX=${2:-90}
KEY=lab/vm/id_lab
SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
t0=$(date +%s)
for i in $(seq 1 $((MAX / 2))); do
  if timeout 3 ssh $SSH -o ConnectTimeout=2 -i $KEY -p 2226 lab@127.0.0.1 \
        'echo alive $(cut -d. -f1 /proc/uptime)' 2>/dev/null; then
    echo "t=$((i * 2))s alive"
  else
    echo "t=$((i * 2))s DEAD"
    break
  fi
  sleep 2
done
echo "[life] wall=$(( $(date +%s) - t0 ))s id=$ID"

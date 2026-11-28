#!/usr/bin/env bash
# TF-B (tf2) driver for inst-1 ONLY.  Never touches inst-2/3/4 and never runs
# `multi.sh down`.  It starts inst-1 if the host reconciler killed it (the only
# unavoidable `up`, with no argument other than 1), forces a single online CPU
# (VM_CPUS=1 semantics), installs the proof script, runs one end-game boot and
# pulls every artefact back to the HOST immediately (the reconciler can kill
# the qemu at any moment).
#
# usage: experiments/tf2_drive.sh <boot-id> [endgame|march] [VAR=val ...]
set -uo pipefail
cd "$(dirname "$0")/.."
BOOT=${1:?boot id}
MODE=${2:-endgame}
shift 2 || true
KEY=lab/vm/id_lab
SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
G=/home/lab/nfs2root/experiments

running() { ssh $SSH -i $KEY -p 2223 lab@127.0.0.1 true 2>/dev/null; }

if ! running; then
  echo "[drive] inst-1 down (reconciler?): starting instance 1 only"
  VM_CPUS=1 ./lab/multi.sh up 1 >/tmp/tf2_up_$BOOT.log 2>&1 || {
      tail -5 /tmp/tf2_up_$BOOT.log; exit 1; }
fi

if [ "${TF_RESET:-0}" = 1 ]; then
  echo "[drive] hard reset (fresh kernel heap: an oopsed nfsd holds locks and
  the next run hangs)"
  ./lab/multi.sh reset 1 >/tmp/tf2_reset_$BOOT.log 2>&1 || tail -3 /tmp/tf2_reset_$BOOT.log
fi

ssh $SSH -i $KEY -p 2223 lab@127.0.0.1 \
  'sudo -n /root/nfs2root-lab/guest-setup.sh container-up >/dev/null 2>&1 ||
   sudo -n lxc-start -n nfsd 2>/dev/null; sleep 2;
   sudo -n lxc-attach -n nfsd -- sh -c "echo 300 > /proc/fs/nfsd/nfsv4leasetime" 2>/dev/null;
   for c in 1 2 3; do sudo -n sh -c "echo 0 > /sys/devices/system/cpu/cpu$c/online" 2>/dev/null; done; nproc'

scp $SSH -i $KEY -P 2223 experiments/tf2_endgame2.py lab@127.0.0.1:$G/ >/dev/null
scp $SSH -i $KEY -P 2223 /tmp/x_script.sh lab@127.0.0.1:/tmp/x_script.sh >/dev/null 2>&1
ssh $SSH -i $KEY -p 2223 lab@127.0.0.1 \
  'sudo -n install -m 755 -o root -g root /tmp/x_script.sh /srv/nfs/shared/x;
   sudo -n rm -f /srv/nfs/shared/p /tmp/p; sudo -n dmesg -c >/dev/null'

ENVS=""
for kv in "$@"; do ENVS="$ENVS $kv"; done
echo "[drive] boot=$BOOT mode=$MODE env:$ENVS"
ssh $SSH -i $KEY -p 2223 lab@127.0.0.1 \
  "cd $G && sudo -n env $ENVS BOOT_ID=$BOOT python3 ./tf2_endgame2.py 10.0.3.50 2049 $MODE > tf2_$BOOT.log 2>&1; echo rc=\$?;
   sudo -n cat /srv/nfs/shared/p 2>/dev/null | head -6;
   sudo -n cat /tmp/p 2>/dev/null | head -6;
   sudo -n dmesg | tail -30 > /tmp/tf2_dmesg_$BOOT.txt"

for f in tf2_$BOOT.log tf2_$BOOT.jsonl; do
  scp $SSH -i $KEY -P 2223 lab@127.0.0.1:$G/$f experiments/ 2>/dev/null
done
scp $SSH -i $KEY -P 2223 lab@127.0.0.1:/tmp/tf2_dmesg_$BOOT.txt experiments/ 2>/dev/null
ls -l experiments/tf2_$BOOT.log experiments/tf2_$BOOT.jsonl 2>/dev/null
tail -4 experiments/tf2_dmesg_$BOOT.txt 2>/dev/null

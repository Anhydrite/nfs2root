#!/usr/bin/env bash
# rate_kestrel_drive.sh -- host-side driver for experiments/rate_kestrel.py on
# inst-2 (port 2224).  Resets the VM (clean kernel heap), provisions nfsd,
# runs one mode, fetches the JSON + log.
#
# usage: experiments/rate_kestrel_drive.sh <tag> <args for rate_kestrel.py...>
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
TAG=${1:?tag}; shift
SSH=(./lab/multi.sh ssh 2 --)
SCP=(scp -q -P 2224 -i lab/vm/id_lab -o StrictHostKeyChecking=no
     -o UserKnownHostsFile=/dev/null)
LOG=experiments/rate_kestrel_${TAG}.log
RJSON=/home/lab/nfs2root/experiments/rate_kestrel_${TAG}.json
JSON=experiments/rate_kestrel_${TAG}.json

echo "[drive] reset inst-2" | tee -a "$LOG"
if [ -f lab/vm/inst-2/qemu.pid ] && kill -0 "$(cat lab/vm/inst-2/qemu.pid)" 2>/dev/null; then
  { sleep 0.2; printf 'quit\n'; sleep 0.5; } | \
    socat - "UNIX-CONNECT:lab/vm/inst-2/monitor.sock" >/dev/null 2>&1 || true
  for i in $(seq 1 20); do
    kill -0 "$(cat lab/vm/inst-2/qemu.pid 2>/dev/null || echo 0)" 2>/dev/null || break
    sleep 0.5
  done
fi
/tmp/start_inst2.sh || exit 1
for i in $(seq 1 120); do
  "${SSH[@]}" 'true' >/dev/null 2>&1 && break
  sleep 1
done
"${SCP[@]}" experiments/rate_kestrel.py experiments/watch_agent.py \
  experiments/kcore.py experiments/perm_inst1.py experiments/legacy/nfs2root_final.py \
  lab@127.0.0.1:/home/lab/nfs2root/experiments/ 2>/dev/null
"${SCP[@]}" experiments/legacy/nfs2root_final.py lab@127.0.0.1:/home/lab/nfs2root/ 2>/dev/null
echo "[drive] nfsd up + grace" | tee -a "$LOG"
"${SSH[@]}" 'sudo -n lxc-start -n nfsd -d 2>/dev/null; sleep 3
  sudo -n lxc-attach -n nfsd -- sh -c "echo 32 > /proc/fs/nfsd/threads" 2>&1
  sudo -n /root/nfs2root-lab/guest-setup.sh wait-grace' 2>&1 | tail -2 | tee -a "$LOG"
echo "[drive] run $* --json $RJSON" | tee -a "$LOG"
"${SSH[@]}" "cd /home/lab/nfs2root/experiments && sudo -n timeout 14400 python3 ./rate_kestrel.py $* --json $RJSON" 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
echo "[drive] rc=$rc" | tee -a "$LOG"
"${SSH[@]}" "sudo -n cat $RJSON" > "$JSON" 2>/dev/null
exit $rc

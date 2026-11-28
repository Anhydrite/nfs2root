#!/usr/bin/env bash
# adjN_drive.sh -- host-side driver for experiments/adjN_leakfrac.py on inst-1.
# Resets the VM (clean kernel heap), provisions, runs one groom, fetches logs.
#
# usage: experiments/adjN_drive.sh <groom> <target> [extra run args...]
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
GROOM=${1:?groom}; TARGET=${2:?target}; shift 2 || true
SSH=(./lab/multi.sh ssh 1 --)
SCP=(scp -q -P 2223 -i lab/vm/id_lab -o StrictHostKeyChecking=no
     -o UserKnownHostsFile=/dev/null)
FILES=(experiments/adjN_leakfrac.py experiments/slide2.py experiments/kcore.py
       experiments/perm_inst1.py experiments/tail_emp.py)

echo "[drive] reset inst-1"
./lab/multi.sh reset 1 || exit 1
for f in "${FILES[@]}"; do "${SCP[@]}" "$f" lab@127.0.0.1:/home/lab/nfs2root/experiments/; done

echo "[drive] nfsd up + grace"
"${SSH[@]}" 'sudo -n lxc-start -n nfsd -d 2>/dev/null; sleep 2
  sudo -n lxc-attach -n nfsd -- sh -c "echo 256 > /proc/fs/nfsd/threads" 2>&1
  sudo -n /root/nfs2root-lab/guest-setup.sh wait-grace' || exit 1

echo "[drive] run groom=$GROOM target=$TARGET $*"
"${SSH[@]}" "cd /home/lab/nfs2root/experiments && sudo -n timeout 3600 python3 ./adjN_leakfrac.py run --groom $GROOM --target $TARGET $*"
rc=$?
echo "[drive] run rc=$rc"

"${SCP[@]}" "lab@127.0.0.1:/home/lab/nfs2root/experiments/adjN_${GROOM}.jsonl*" experiments/ 2>/dev/null
exit $rc

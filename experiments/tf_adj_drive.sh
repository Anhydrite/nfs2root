#!/usr/bin/env bash
# tf_adj_drive.sh -- TF-3 harness: scp the adjacency probe into guest INST and
# run one form, streaming the log back to experiments/tf_adj_<tag>.log and the
# per-victim JSONL to experiments/tf_adj_<tag>.jsonl.
#
# usage: ./experiments/tf_adj_drive.sh <inst> <tag> [reset] -- <probe args...>
set -u
INST=${1:?inst}; TAG=${2:?tag}; shift 2
RESET=0
[ "${1:-}" = reset ] && { RESET=1; shift; }
[ "${1:-}" = "--" ] && shift
cd "$(dirname "$0")/.." || exit 1
KEY=lab/vm/id_lab
PORT=$((2222 + INST))
MON=lab/vm/inst-$INST/monitor.sock
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i $KEY -p $PORT lab@127.0.0.1"
SCP="scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i $KEY -P $PORT"

mon() { python3 - "$MON" "$1" <<'EOF'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1]); s.settimeout(3); time.sleep(0.2)
try: s.recv(200)
except Exception: pass
s.sendall(sys.argv[2].encode() + b"\n"); time.sleep(0.4); s.close()
EOF
}

if [ "$RESET" = 1 ]; then
  echo "[tf3:$TAG] reset inst-$INST"
  mon system_reset
  for _ in $(seq 1 90); do $SSH true >/dev/null 2>&1 && break; sleep 2; done
  $SSH true >/dev/null 2>&1 || { echo "[tf3] no ssh after reset"; exit 1; }
  sleep 2
  $SSH 'sudo -n /root/nfs2root-lab/guest-setup.sh container-up' >/dev/null 2>&1
fi
$SSH true >/dev/null 2>&1 || { echo "[tf3] no ssh"; exit 1; }
$SSH 'sudo -n sysctl -w kernel.kptr_restrict=0' >/dev/null 2>&1
echo "[tf3:$TAG] wait for nfsd grace"
for _ in $(seq 1 70); do
  G=$($SSH 'sudo -n lxc-attach -n nfsd -- cat /proc/fs/nfsd/v4_end_grace 2>/dev/null' 2>/dev/null)
  [ "$G" = "Y" ] && { echo "[tf3:$TAG] grace over"; break; }
  sleep 3
done
$SCP experiments/legacy/nfs2root_final.py lab@127.0.0.1:/home/lab/nfs2root/ || exit 1
for f in experiments/tf_adj_probe.py experiments/probe_carve.py \
         experiments/tail_emp.py experiments/perm_inst1.py \
         experiments/kcore.py; do
  $SCP "$f" lab@127.0.0.1:/home/lab/nfs2root/experiments/ || { echo "[tf3] scp $f failed"; exit 1; }
done
echo "[tf3:$TAG] run $*"
$SSH "cd /home/lab/nfs2root && timeout 3600 sudo -n python3 experiments/tf_adj_probe.py \
  --json /tmp/tf_$TAG.jsonl $* 2>&1 | tee /tmp/tf_$TAG.log; echo RC=\${PIPESTATUS[0]}; \
  sudo -n dmesg | grep -ciE 'Oops|BUG:|general protection|Call Trace'"
$SCP lab@127.0.0.1:/tmp/tf_$TAG.log "experiments/tf_adj_$TAG.log" 2>/dev/null
$SCP lab@127.0.0.1:/tmp/tf_$TAG.jsonl "experiments/tf_adj_$TAG.jsonl" 2>/dev/null
echo "[tf3:$TAG] -> experiments/tf_adj_$TAG.log"

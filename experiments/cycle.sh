#!/usr/bin/env bash
# cycle.sh -- reset lab instance 2, wait for the nfsd grace period, run one
# watch_agent.py attempt, collect the log.  Harness only; the exploit itself is
# experiments/watch_agent.py.
#
# usage: ./experiments/cycle.sh <tag> [extra watch_agent.py args...]
set -u
TAG=${1:-run}; shift || true
cd "$(dirname "$0")/.." || exit 1
KEY=lab/vm/id_lab
MON=lab/vm/inst-2/monitor.sock
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
-o LogLevel=ERROR -o ConnectTimeout=5 -i $KEY -p 2224 lab@127.0.0.1"

mon() { python3 - "$MON" "$1" <<'EOF'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1]); s.settimeout(3); time.sleep(0.2)
try: s.recv(200)
except Exception: pass
s.sendall(sys.argv[2].encode() + b"\n"); time.sleep(0.4); s.close()
EOF
}

echo "[cycle:$TAG] reset"
mon system_reset
for _ in $(seq 1 60); do $SSH true >/dev/null 2>&1 && break; sleep 2; done
$SSH 'echo up' >/dev/null 2>&1 || { echo "[cycle] no ssh"; exit 1; }
$SSH 'sudo -n /root/nfs2root-lab/guest-setup.sh container-up' >/dev/null 2>&1
$SSH 'sudo -n sysctl -w kernel.kptr_restrict=0' >/dev/null 2>&1
echo "[cycle:$TAG] wait for grace"
for _ in $(seq 1 70); do
    G=$($SSH 'sudo -n lxc-attach -n nfsd -- cat /proc/fs/nfsd/v4_end_grace 2>/dev/null' 2>/dev/null)
    [ "$G" = "Y" ] && { echo "[cycle:$TAG] grace over"; break; }
    sleep 3
done
scp -q -P 2224 -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR experiments/watch_agent.py \
    lab@127.0.0.1:/home/lab/nfs2root/experiments/ || exit 1
echo "[cycle:$TAG] run"
$SSH "cd /home/lab/nfs2root && timeout 240 sudo -n python3 \
experiments/watch_agent.py run --xcheck --json /tmp/wa_$TAG.json $* \
> /tmp/wa_$TAG.log 2>&1; echo RC=\$?; \
sudo -n dmesg | grep -ciE 'Oops|BUG:|general protection' ; \
cat /tmp/wa_$TAG.json 2>/dev/null | head -c 400"
scp -q -P 2224 -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR lab@127.0.0.1:/tmp/wa_$TAG.log "experiments/watch_agent_$TAG.log" 2>/dev/null
scp -q -P 2224 -i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR lab@127.0.0.1:/tmp/wa_$TAG.json "experiments/watch_agent_$TAG.json" 2>/dev/null
echo "[cycle:$TAG] log -> experiments/watch_agent_$TAG.log"

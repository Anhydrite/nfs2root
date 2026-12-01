#!/usr/bin/env bash
# Host driver for blocked-target experiments on a 1-vCPU lab instance.
# usage: agents/lead/run_blocked.sh <inst> <script.py> [args...] [-- env..]
#   inst: 1..N (must be a 1-vCPU instance; checked via qemu cmdline)
# Resets the VM before the run (fresh heap) unless RB_NO_RESET=1.
# Syncs the modules the blocked experiments import, runs the script as lab,
# pulls back log/jsonl, prints the tail.
set -uo pipefail
cd "$(dirname "$0")/../.."
INST=${1:?instance}; shift
SCRIPT=${1:?script}; shift || true
ARGS=("$@")
KEY=lab/vm/id_lab
SPORT=$((2222 + INST))
SSH=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o LogLevel=ERROR -o ConnectTimeout=6 -i "$KEY" -p "$SPORT")
G=/home/lab/nfs2root/experiments
TAG=blk_$(date +%s)_i${INST}
HLOG=agents/lead/$TAG.log

# --- instance must be 1 vCPU -----------------------------------------------
PIDF=lab/vm/inst-$INST/qemu.pid
[ -f "$PIDF" ] || { echo "[run] no instance $INST"; exit 2; }
PID=$(cat "$PIDF")
if ! tr '\0' ' ' < /proc/$PID/cmdline 2>/dev/null | grep -q -- '-smp 1'; then
  echo "[run] instance $INST is not 1 vCPU; aborting"; exit 2
fi

running() { ssh "${SSH[@]}" lab@127.0.0.1 true >/dev/null 2>&1; }

if [ "${RB_NO_RESET:-0}" != 1 ]; then
  echo "[run] reset inst-$INST"
  ./lab/multi.sh reset "$INST" >/tmp/$TAG.reset 2>&1 || true
  sleep 3
fi
for _ in $(seq 1 60); do running && break; sleep 3; done
running || { echo "[run] inst-$INST ssh down"; exit 3; }

# --- scaffolding: nfsd container, lease, single CPU -------------------------
ssh "${SSH[@]}" lab@127.0.0.1 \
  'sudo -n lxc-start -n nfsd 2>/dev/null; sleep 2;
   sudo -n lxc-attach -n nfsd -- sh -c "echo 300 > /proc/fs/nfsd/nfsv4leasetime" 2>/dev/null;
   for c in 1 2 3; do sudo -n sh -c "echo 0 > /sys/devices/system/cpu/cpu$c/online" 2>/dev/null; done;
   nproc' >/tmp/$TAG.nproc 2>&1
echo "[run] nproc=$(tail -1 /tmp/$TAG.nproc)"
# Wait until nfsd really has 256 live threads: the sunrpc temp-connection cap
# is (sv_nrthreads+3)*20, and at 8 threads it drops the oldest connection
# (our control socket) after 220 connects.
PT=0
for _i in $(seq 1 40); do
  PT=$(ssh "${SSH[@]}" lab@127.0.0.1         'sudo -n lxc-attach -n nfsd -- cat /proc/fs/nfsd/pool_threads 2>/dev/null'         2>/dev/null | awk '{s+=$1} END{print s+0}')
  [ "${PT:-0}" -ge 250 ] && break
  ssh "${SSH[@]}" lab@127.0.0.1       'sudo -n lxc-attach -n nfsd -- sh -c "echo 256 > /proc/fs/nfsd/threads"'       >/dev/null 2>&1
  sleep 1
done
echo "[run] pool_threads=$PT"
echo "$PT" >/tmp/$TAG.threads
# remove a previous proof so a PASS is this run's
ssh "${SSH[@]}" lab@127.0.0.1 'sudo -n lxc-attach -n nfsd -- rm -f /srv/nfs/shared/r' >/dev/null 2>&1 || true

# --- sync modules -----------------------------------------------------------
FILES=(tf2_endgame2.py tf2_chain.py tf2_slide.py slide2.py tf2_probe.py
       chain2.py zf_exploit3.py zf_exploit5.py tf_callback_model.py e1_tmpbuf.py blocked_e2e_s1.py blocked_e2e_s2.py blocked_chain.py)
SCP=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o LogLevel=ERROR -i "$KEY" -P "$SPORT")
for f in "${FILES[@]}"; do
  src=experiments/$f
  [ -f "$src" ] || src=agents/lead/$f
  [ -f "$src" ] || continue
  scp "${SCP[@]}" "$src" lab@127.0.0.1:$G/$f >/dev/null || { echo "[run] scp $f failed"; exit 4; }
done
RUNSCRIPT=$(basename "$SCRIPT")
# The canonical blocked branch ships in experiments/ (synced above); only
# copy an agent-side script when it is not already part of FILES.
if [[ ! " ${FILES[*]} " =~ [[:space:]]${RUNSCRIPT}[[:space:]] ]]; then
  scp "${SCP[@]}" "$SCRIPT" lab@127.0.0.1:$G/$RUNSCRIPT >/dev/null || exit 4
fi

# --- run --------------------------------------------------------------------
RUN="env TF_QUIET=${TF_QUIET:-1} TF_KC=${TF_KC:-0} BOOT_ID=$TAG"
for kv in ${RB_ENV:-}; do RUN="$RUN $kv"; done
[ "${RB_SUDO:-0}" = 1 ] && RUN="sudo -n $RUN"
echo "[run] $RUNSCRIPT ${ARGS[*]} (inst-$INST)"
ssh -o ConnectTimeout=10 "${SSH[@]}" lab@127.0.0.1 \
  "cd $G && $RUN python3 -u ./$RUNSCRIPT ${ARGS[*]}; echo rc=\$?" 2>&1 | tee "$HLOG"
echo "[run] log: $HLOG"
# pull jsonl if reachable
if timeout 10 ssh "${SSH[@]}" lab@127.0.0.1 true >/dev/null 2>&1; then
  timeout 30 scp "${SCP[@]}" lab@127.0.0.1:$G/$TAG.jsonl agents/lead/ 2>/dev/null || true
  timeout 30 scp "${SCP[@]}" lab@127.0.0.1:$G/*.jsonl agents/lead/ 2>/dev/null || true
fi

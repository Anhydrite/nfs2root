#!/usr/bin/env bash
# tf2_inst_up.sh -- boot ONE lab instance (and only that instance).
#
# The task-force agents must never run `lab/multi.sh up/down` (it boots every
# instance up to N and would collide with the orchestrator's VMs).  This is the
# only allowed way to recover your own instance after the host reconciler
# killed its qemu.  It is idempotent: an already-running instance is left
# untouched.
#
# usage: experiments/tf2_inst_up.sh <instance>     (1..4)
set -uo pipefail
cd "$(dirname "$0")/.."
IDX=${1:?usage: $0 <instance>}
[[ $IDX =~ ^[0-9]+$ ]] || { echo "[inst_up] bad instance '$IDX'" >&2; exit 2; }
INST=lab/vm/inst-$IDX
KEY=lab/vm/id_lab
SPORT=$((2222 + IDX))
SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
[ -f "$INST/disk.qcow2" ] || { echo "[inst_up] inst-$IDX: no $INST/disk.qcow2" >&2; exit 2; }

up() { ssh $SSH -i $KEY -p $SPORT -o ConnectTimeout=4 lab@127.0.0.1 true 2>/dev/null; }

if up; then
  echo "[inst_up] inst-$IDX already up"
else
  if [ -f "$INST/qemu.pid" ] && kill -0 "$(cat "$INST/qemu.pid")" 2>/dev/null; then
    echo "[inst_up] inst-$IDX: qemu alive but guest wedged: use tf2_vmctl.sh restore base $IDX"
  else
    echo "[inst_up] inst-$IDX: booting (1 vcpu)"
    rm -f "$INST/monitor.sock" "$INST/qemu.pid"
    qemu-system-x86_64 -name "nfs2root-lab-$IDX" \
      -enable-kvm -cpu host -smp 1 -m 4096 \
      -drive "file=$PWD/$INST/disk.qcow2,if=virtio,cache=writeback,discard=unmap" \
      -drive "file=$PWD/lab/vm/seed.iso,media=cdrom,readonly=on" \
      -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SPORT}-:22" \
      -device virtio-net-pci,netdev=net0 \
      -display none -serial "file:$PWD/$INST/serial.log" \
      -monitor "unix:$PWD/$INST/monitor.sock,server,nowait" \
      -pidfile "$PWD/$INST/qemu.pid" -daemonize || exit 1
    for _ in $(seq 1 180); do up && break; sleep 2; done
  fi
fi

up || { echo "[inst_up] inst-$IDX: ssh never came up" >&2; exit 1; }
ssh $SSH -i $KEY -p $SPORT lab@127.0.0.1 \
  'sudo -n /root/nfs2root-lab/guest-setup.sh container-up >/dev/null 2>&1 ||
   sudo -n lxc-start -n nfsd 2>/dev/null; sleep 2;
   sudo -n lxc-attach -n nfsd -- sh -c "echo 300 > /proc/fs/nfsd/nfsv4leasetime" 2>/dev/null;
   for c in 1 2 3; do sudo -n sh -c "echo 0 > /sys/devices/system/cpu/cpu$c/online" 2>/dev/null; done;
   nproc; sudo -n pgrep -c nfsd'
echo "[inst_up] inst-$IDX ready (ssh -p $SPORT lab@127.0.0.1)"

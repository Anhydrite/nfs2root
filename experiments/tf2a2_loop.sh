#!/usr/bin/env bash
# tf2a2_loop.sh -- generic "keep inst-2 alive, run one guest command per boot"
# loop.  INST-2 ONLY.  The host reconciler kills every lab qemu every few
# minutes, so every command must be restartable/idempotent.
#
# usage: ./tf2a2_loop.sh <boots> '<command to run in the guest>'
# env:   TF2_SYNC_FROM (guest path glob), TF2_SYNC_TO (host dir)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
BOOTS=${1:-5}; shift || true
CMD=${1:-true}
PORT=2224
D=lab/vm/inst-2
KEY=lab/vm/id_lab
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i $KEY -p $PORT lab@127.0.0.1"
SCP="scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i $KEY -P $PORT"
log() { printf '[loop] %s\n' "$*"; }
pid_of() { [ -f "$D/qemu.pid" ] && cat "$D/qemu.pid" 2>/dev/null; }
alive() { local p; p=$(pid_of); [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; }
ssh_ok() { timeout 8 $SSH true >/dev/null 2>&1; }

start_vm() {
	rm -f "$D/monitor.sock" "$D/qemu.pid"
	nohup /usr/local/bin/qemu-system-x86_64 -name nfs2root-lab-2 \
		-enable-kvm -cpu host -smp 1 -m 4096 \
		-drive "file=$D/disk.qcow2,if=virtio,cache=writeback,discard=unmap" \
		-drive "file=lab/vm/seed.iso,media=cdrom,readonly=on" \
		-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" \
		-device virtio-net-pci,netdev=net0 \
		-display none -serial "file:$D/serial.log" \
		-monitor "unix:$D/monitor.sock,server,nowait" \
		-pidfile "$D/qemu.pid" -daemonize >/tmp/tf2_qemu.log 2>&1
}

ensure() {
	if ! alive; then start_vm
	elif ! ssh_ok; then
		log "inst-2 hung -> kill own qemu + reboot"
		kill -9 "$(pid_of)" 2>/dev/null; sleep 2; start_vm
	fi
	local i
	for i in $(seq 1 60); do ssh_ok && return 0; sleep 3; done
	return 1
}

for b in $(seq 1 "$BOOTS"); do
	ensure || { log "boot $b: no ssh"; sleep 5; continue; }
	log "boot $b: running: ${CMD:0:80}"
	timeout 420 $SSH "cd /home/lab/nfs2root/experiments && $CMD" 2>&1 | tail -5
	if [ -n "${TF2_SYNC_FROM:-}" ]; then
		$SCP "lab@127.0.0.1:${TF2_SYNC_FROM}" "${TF2_SYNC_TO:-experiments/}" 2>/dev/null
	fi
done
log "done ($BOOTS boot(s))"

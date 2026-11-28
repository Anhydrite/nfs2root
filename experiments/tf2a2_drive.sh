#!/usr/bin/env bash
# tf2a2_drive.sh -- keep inst-2 alive long enough to finish a tf2 probe, and
# restart it only when it is dead.  TOUCHES INST-2 ONLY (never up/down, never
# another instance's qemu): the host reconciler kills every lab qemu every few
# minutes, so the probe is written to resume from its JSONL.
#
# usage: ./tf2a2_drive.sh <variant(s)> <N> [max_boots]
# env:   TF2_ANCHORS, TF2_NCONN, TF2_NSOCK, FILL, TF2_JSONL, TF2_MAX_SEC
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
VARIANTS=${1:-base}
N=${2:-40}
MAXBOOT=${3:-40}
IDX=2
PORT=2224
D=lab/vm/inst-$IDX
JSONL=${TF2_JSONL:-/home/lab/nfs2root/experiments/tf2_probe_$(echo "$VARIANTS" | tr ',' '_').jsonl}
LOCALJSONL=experiments/$(basename "$JSONL")
KEY=lab/vm/id_lab
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i $KEY -p $PORT lab@127.0.0.1"
SCP="scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i $KEY -P $PORT"

log() { printf '[tf2a2] %s\n' "$*"; }

qemu_pid() { [ -f "$D/qemu.pid" ] && cat "$D/qemu.pid" 2>/dev/null; }
alive()   { local p; p=$(qemu_pid); [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; }
ssh_ok()  { timeout 8 $SSH true >/dev/null 2>&1; }

start_vm() {
	rm -f "$D/monitor.sock" "$D/qemu.pid"
	log "starting inst-2 (qemu only, no up/down)"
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

wait_ssh() {
	local i
	for i in $(seq 1 ${1:-60}); do ssh_ok && return 0; sleep 3; done
	return 1
}

ensure_up() {
	if ! alive; then
		start_vm
	elif ! ssh_ok; then
		log "inst-2 qemu alive but ssh dead -> killing own qemu and rebooting"
		kill -9 "$(qemu_pid)" 2>/dev/null
		sleep 2
		start_vm
	fi
	wait_ssh 60 || { log "ssh did not come up"; return 1; }
	timeout 60 $SSH 'sudo -n /root/nfs2root-lab/guest-setup.sh container-up' \
		>/dev/null 2>&1
	return 0
}

mkdir -p experiments/tf2_raw
boot=0
n=0
want=$((N * $(echo "$VARIANTS" | tr ',' '\n' | wc -l)))
while :; do
	boot=$((boot+1))
	if (( boot > MAXBOOT )); then log "max boots reached"; break; fi
	ensure_up || { sleep 10; continue; }
	$SCP experiments/tf2_slide.py experiments/tf2_probe.py \
		lab@127.0.0.1:/home/lab/nfs2root/experiments/ || { sleep 5; continue; }
	got=$(timeout 30 $SSH "grep -c '\"kind\": \"victim\"' $JSONL 2>/dev/null || echo 0")
	log "boot $boot: victims recorded so far: ${got:-0}/$want"
	timeout "$((${TF2_MAX_SEC:-120} + 70))" $SSH "cd /home/lab/nfs2root/experiments && sudo -n \
TF2_RESUME=1 TF2_N=$N TF2_MAX_SEC=${TF2_MAX_SEC:-100} TF2_VARIANTS='$VARIANTS' \
TF2_ANCHORS='${TF2_ANCHORS:-0xf60}' TF2_NCONN='${TF2_NCONN:-64}' \
TF2_NSOCK='${TF2_NSOCK:-32}' FILL='${FILL:-512}' GUARD='${GUARD:-1}' SAC='${SAC:-1}' \
TF2_JSONL='$JSONL' BOOT_ID=b$boot timeout $(( ${TF2_MAX_SEC:-100} + 40 )) \
python3 tf2_probe.py 10.0.3.50 2049 '$VARIANTS' $N \
  > /home/lab/nfs2root/experiments/tf2_run_b$boot.log 2>&1" >/dev/null 2>&1
	# copy evidence every pass (the guest may die at any moment)
	$SCP "lab@127.0.0.1:$JSONL" "$LOCALJSONL" 2>/dev/null
	$SCP "lab@127.0.0.1:/home/lab/nfs2root/experiments/tf2_raw/*" experiments/tf2_raw/ 2>/dev/null
	n=$(grep -c '"kind": "victim"' "$LOCALJSONL" 2>/dev/null || echo 0)
	log "boot $boot done: $n/$want victims on the host"
	(( n >= want )) && break
	sleep 2
done
log "final: $n victim(s) in $LOCALJSONL"

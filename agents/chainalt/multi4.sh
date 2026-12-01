#!/usr/bin/env bash
# nfs2root lab: N independent VM clones (same base disk) for parallel runs.
#
# usage: ./lab/multi.sh <command>
#
#   up [N]              clone+start instances 1..N (default 1)
#   down [IDX|all]      stop instance IDX (default: all); disks are kept
#   status              instance/port/pid/kernel state
#   ssh IDX -- cmd...   run a command in instance IDX (no cmd: interactive)
#   run IDX [--final] [args...]
#                       run the unified NFS-only chain (nfs2root.py exploit) in
#                       /home/lab/nfs2root against 10.0.3.50:2049; --final is
#                       accepted for lab.sh parity and ignored
#   reset IDX           hard-reset instance IDX (QEMU monitor system_reset)
#
# Each instance i lives in lab/vm/inst-<i>/ and gets a full, standalone copy of
# lab/vm/disk.qcow2 (a live base disk must never be used as a qcow2 backing
# file). SSH is per-instance on 127.0.0.1:2222+i (instance 1 -> 2223, so the
# single-VM lab.sh VM keeps 2222). Indices are 1-based.
# Prerequisite: ./lab/lab.sh up (provisions lab/vm/disk.qcow2 + seed.iso).
set -euo pipefail

LAB_DIR=/root/nfs2root/lab
VM_DIR=$LAB_DIR/vm

BASE_DISK=$VM_DIR/disk.qcow2
SEED=$VM_DIR/seed.iso
KEY=$VM_DIR/id_lab

SSH_USER=lab
RUN_DIR=/home/lab/nfs2root
CT_IP=10.0.3.50
VM_MEM=${VM_MEM:-4096}
VM_CPUS=${VM_CPUS:-4}
PORT_BASE=${MUL_PORT_BASE:-2222}

# Per-instance values, filled by load_inst().
IDX=
INST_DIR=
DISK=
PIDFILE=
MONITOR=
SERIAL=
SSH_PORT=

log() { printf '[multi] %s\n' "$*"; }
die() { printf '[multi][!] %s\n' "$*" >&2; exit 1; }

load_inst() {
	local i=${1:-}
	[[ $i =~ ^[0-9]+$ ]] || die "bad instance index '${i}'; expected a positive integer"
	(( i >= 1 && i <= 99 )) || die "instance index must be 1..99"
	IDX=$i
	INST_DIR=$VM_DIR/inst-$i
	DISK=$INST_DIR/disk.qcow2
	PIDFILE=$INST_DIR/qemu.pid
	MONITOR=$INST_DIR/monitor.sock
	SERIAL=$INST_DIR/serial.log
	SSH_PORT=$((PORT_BASE + i))
}

ssh_opts() {
	SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
	          -o LogLevel=ERROR -o ConnectTimeout=5 -i "$KEY" -p "$SSH_PORT")
}

ssh_vm() { ssh_opts; ssh "${SSH_OPTS[@]}" "$SSH_USER@127.0.0.1" "$@"; }

vm_running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

port_busy() {
	ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${SSH_PORT}$"
}

list_instances() {
	local d i
	for d in "$VM_DIR"/inst-*; do
		[ -d "$d" ] || continue
		i=${d##*/inst-}
		[[ $i =~ ^[0-9]+$ ]] || continue
		printf '%s\n' "$i"
	done | sort -n
}

ensure_shared() {
	[ -r /dev/kvm ] || die "/dev/kvm is not available; KVM is required for this lab"
	command -v qemu-system-x86_64 >/dev/null 2>&1 || die "missing tool: qemu-system-x86_64"
	command -v qemu-img >/dev/null 2>&1 || die "missing tool: qemu-img"
	[ -f "$BASE_DISK" ] || die "missing $BASE_DISK; run ./lab/lab.sh up first"
	[ -f "$SEED" ] || die "missing $SEED; run ./lab/lab.sh up first"
	[ -f "$KEY" ] || die "missing $KEY; run ./lab/lab.sh up first"
}

# Full standalone clone: a qcow2 overlay on the live base disk would read a
# file that the base VM keeps writing (unsafe). 1.2 GiB per instance is cheap.
ensure_disk() {
	[ -f "$DISK" ] && return 0
	mkdir -p "$INST_DIR"
	local tmp=$DISK.part
	rm -f -- "$tmp"
	log "inst-$IDX: cloning the provisioned base disk (stop ./lab/lab.sh first)"
	qemu-img convert -O qcow2 "$BASE_DISK" "$tmp" \
		|| die "qemu-img convert failed (is the base disk locked? stop ./lab/lab.sh first)"
	mv -- "$tmp" "$DISK"
	log "inst-$IDX: full copy created"
}

wait_ssh() {
	local timeout=${1:-360} start=$SECONDS
	while (( SECONDS - start < timeout )); do
		ssh_vm true >/dev/null 2>&1 && return 0
		sleep 3
	done
	tail -n 30 "$SERIAL" >&2 2>/dev/null || true
	die "inst-$IDX: SSH did not come up on 127.0.0.1:$SSH_PORT within ${timeout}s"
}

start_vm() {
	vm_running && return 0
	port_busy && die "inst-$IDX: TCP port $SSH_PORT is already in use"
	rm -f -- "$MONITOR" "$SERIAL" "$PIDFILE"
	log "inst-$IDX: booting (SSH 127.0.0.1:$SSH_PORT, $VM_CPUS vcpu, ${VM_MEM}M)"
	qemu-system-x86_64 \
		-name "nfs2root-lab-$IDX" \
		-enable-kvm -cpu host -smp "$VM_CPUS" -m "$VM_MEM" \
		-drive "file=$DISK,if=virtio,cache=writeback,discard=unmap" \
		-drive "file=$SEED,media=cdrom,readonly=on" \
		-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
		-device virtio-net-pci,netdev=net0 \
		-display none -serial "file:$SERIAL" \
		-monitor "unix:$MONITOR,server,nowait" \
		-pidfile "$PIDFILE" -daemonize
	local _
	for _ in $(seq 1 20); do vm_running && break; sleep 0.5; done
	vm_running || die "inst-$IDX: qemu failed to start (see $SERIAL)"
}

stop_vm() {
	vm_running || { log "inst-$IDX: already stopped"; return 0; }
	local pid _
	pid=$(cat "$PIDFILE")
	kill "$pid" 2>/dev/null || true
	for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
	kill -9 "$pid" 2>/dev/null || true
	rm -f -- "$PIDFILE"
	log "inst-$IDX: stopped"
}

cmd_up() {
	local n=${1:-1} i
	[[ $n =~ ^[0-9]+$ ]] || die "up: N must be a number"
	(( n >= 1 )) || die "up: N must be >= 1"
	ensure_shared
	for (( i = 1; i <= n; i++ )); do
		load_inst "$i"
		ensure_disk
		start_vm
		wait_ssh 360
		log "inst-$IDX: starting the nfsd container"
		ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh container-up" >/dev/null 2>&1 \
			|| log "inst-$IDX: container-up failed; run ./lab/multi.sh ssh $IDX -- sudo -n /root/nfs2root-lab/guest-setup.sh container-up"
		log "inst-$IDX: ready (ssh -p $SSH_PORT $SSH_USER@127.0.0.1)"
	done
	echo
	cmd_status
}

cmd_down() {
	local arg=${1:-all} i
	if [ "$arg" = all ]; then
		while read -r i; do
			[ -n "$i" ] || continue
			load_inst "$i"
			stop_vm
		done < <(list_instances)
		return 0
	fi
	load_inst "$arg"
	stop_vm
}

cmd_status() {
	local i any=0
	local -a insts=()
	load_inst 1
	while read -r i; do
		[ -n "$i" ] || continue
		insts+=("$i")
	done < <(list_instances)
	if (( ${#insts[@]} == 0 )); then
		log "no instances; ./lab/multi.sh up 3"
		return 0
	fi
	for i in "${insts[@]}"; do
		any=1
		load_inst "$i"
		if vm_running; then
			printf '  inst-%-2s port %s  pid %-7s ' "$i" "$SSH_PORT" "$(cat "$PIDFILE")"
			local k
			if k=$(ssh_vm uname -r 2>/dev/null) && [ -n "$k" ]; then
				printf 'running  kernel %s\n' "$k"
			else
				printf 'running  (ssh not up)\n'
			fi
		else
			printf '  inst-%-2s port %s  stopped\n' "$i" "$SSH_PORT"
		fi
	done
	[ "$any" = 1 ] || log "no instances"
}

cmd_ssh() {
	load_inst "${1:-}"
	shift || true
	[ "${1:-}" = -- ] && shift
	vm_running || die "inst-$IDX: not running; ./lab/multi.sh up $IDX"
	ssh_opts
	if (( $# == 0 )); then
		exec ssh -t "${SSH_OPTS[@]}" "$SSH_USER@127.0.0.1"
	fi
	ssh "${SSH_OPTS[@]}" "$SSH_USER@127.0.0.1" "$@"
}

cmd_run() {
	load_inst "${1:-}"
	shift || true
	[ "${1:-}" = --final ] && shift
	vm_running || die "inst-$IDX: not running; ./lab/multi.sh up $IDX"
	[ -f "$KEY" ] || die "missing $KEY; run ./lab/lab.sh up first"

	# Keep the guest copy of the unified entrypoint in sync with the working
	# tree.  The endgame modules are shipped next to it so that nfs2root.py
	# finds experiments/tf2_endgame2.py in the guest.
	ssh_vm "mkdir -p $RUN_DIR/experiments/legacy" >/dev/null 2>&1 || true
	scp -q -P "$SSH_PORT" -i "$KEY" -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		"$LAB_DIR/../nfs2root.py" "$SSH_USER@127.0.0.1:$RUN_DIR/nfs2root.py" \
		|| log "inst-$IDX: could not copy nfs2root.py"
	scp -q -P "$SSH_PORT" -i "$KEY" -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		"$LAB_DIR"/../experiments/*.py "$SSH_USER@127.0.0.1:$RUN_DIR/experiments/" \
		|| log "inst-$IDX: could not copy the endgame modules"
	scp -q -P "$SSH_PORT" -i "$KEY" -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		"$LAB_DIR"/../experiments/legacy/*.py "$SSH_USER@127.0.0.1:$RUN_DIR/experiments/legacy/" \
		|| log "inst-$IDX: could not copy the legacy modules"
	ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh container-up" >/dev/null 2>&1 || true
	if [ -n "${NFSD_THREADS:-}" ]; then
		ssh_vm "sudo -n lxc-attach -n nfsd -- sh -c 'echo $NFSD_THREADS > /proc/fs/nfsd/threads'" \
			|| log "inst-$IDX: could not set nfsd threads to $NFSD_THREADS"
	fi
	log "inst-$IDX: waiting for nfsd grace"
	ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh wait-grace" >/dev/null 2>&1 || true

	# Forward PoC tuning knobs (development aid) through sudo/ssh.
	local envs="" v
	for v in NFS2ROOT_J0 NFS2ROOT_VICTIM_FIRST NFS2ROOT_CONNS_AFTER \
	         NFS2ROOT_ATTEMPTS NFS2ROOT_DEBUG NFS2ROOT_RECON NFS2ROOT_DUMP \
	         NFS2ROOT_SCAN NFS2ROOT_J0_ROTATE NFS2ROOT_DISTINCT_CREDS \
	         NFS2ROOT_DATALEN NFS2ROOT_J0_ALL NFS2ROOT_SCANSEQ \
	         NFS2ROOT_PRIME_ALL NFS2ROOT_CONN_SPRAY NFS2ROOT_WARM_CONNS \
	         NFS2ROOT_BATCH NFS2ROOT_CALIBRATE NFS2ROOT_DRAIN NFS2ROOT_LEAK192; do
		[ -n "${!v:-}" ] && envs="$envs $v=${!v}"
	done

	local argstr=""
	if (( $# > 0 )); then
		argstr=$(printf '%q ' "$@")
	fi

	log "inst-$IDX: nfs2root.py $CT_IP 2049 exploit${argstr:+ $argstr}"
	if [ -n "$envs" ]; then
		ssh_vm "cd $RUN_DIR && sudo -n env$envs python3 ./nfs2root.py $CT_IP 2049 exploit $argstr"
	else
		ssh_vm "cd $RUN_DIR && sudo -n python3 ./nfs2root.py $CT_IP 2049 exploit $argstr"
	fi
}

cmd_reset() {
	load_inst "${1:-}"
	[ -f "$DISK" ] || die "inst-$IDX: not provisioned; ./lab/multi.sh up $IDX"
	if ! vm_running; then
		start_vm
		wait_ssh 360
		return 0
	fi
	command -v socat >/dev/null 2>&1 || die "socat is required to reset the VM"
	log "inst-$IDX: hard-resetting (clean kernel heap)"
	{ sleep 0.2; printf 'system_reset\n'; sleep 0.5; } \
		| socat - "UNIX-CONNECT:$MONITOR" >/dev/null 2>&1 || {
			stop_vm
			start_vm
		}
	sleep 5
	wait_ssh 360
	log "inst-$IDX: reset done"
}

usage() {
	sed -n '4,20p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-}" in
	up4)    shift; load_inst 4; ensure_shared; ensure_disk; start_vm; wait_ssh 360; ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh container-up" >/dev/null 2>&1 || true; cmd_status ;;
	up)     shift; cmd_up "$@" ;;
	down)   shift; cmd_down "$@" ;;
	status) shift; cmd_status ;;
	ssh)    shift; cmd_ssh "$@" ;;
	run)    shift; cmd_run "$@" ;;
	reset)  shift; cmd_reset "$@" ;;
	*)      usage; exit 1 ;;
esac

#!/usr/bin/env bash
# nfs2root test lab.
#
#   host (Ubuntu, qemu-kvm)
#     └─ Debian 11 VM, kernel 5.10.0-46-cloud-amd64   <- kernel under test
#          └─ privileged LXC container "nfsd" (10.0.3.50:2049)
#               nfs-kernel-server, 8 threads, export /srv/nfs/shared
#
# The PoC is run from inside the VM against 10.0.3.50:2049, so a kernel
# crash stays in the VM.  The oracle (/proc/kallsyms) is read on the VM:
# it shares the container's kernel.
set -euo pipefail

LAB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd -- "$LAB_DIR/.." && pwd)
VM_DIR=$LAB_DIR/vm
CACHE=$VM_DIR/cache

BASE_IMG=$CACHE/debian-11-genericcloud-amd64-20230601-1398.qcow2
BASE_URL=https://cloud.debian.org/images/cloud/bullseye/20230601-1398/debian-11-genericcloud-amd64-20230601-1398.qcow2
KERNEL_DEB=$CACHE/linux-image-5.10.0-46-cloud-amd64_5.10.262-1_amd64.deb
KERNEL_URL=https://archive.debian.org/debian-security/pool/updates/main/l/linux-signed-amd64/linux-image-5.10.0-46-cloud-amd64_5.10.262-1_amd64.deb
TARGET_KERNEL=5.10.0-46-cloud-amd64

DISK=$VM_DIR/disk.qcow2
SEED=$VM_DIR/seed.iso
KEY=$VM_DIR/id_lab
USERDATA=$VM_DIR/user-data
META=$VM_DIR/meta-data
PIDFILE=$VM_DIR/qemu.pid
MONITOR=$VM_DIR/monitor.sock
SERIAL=$VM_DIR/serial.log

SSH_PORT=${SSH_PORT:-2222}
SSH_USER=lab
RUN_DIR=/home/lab/nfs2root
CT=nfsd
CT_IP=10.0.3.50
VM_MEM=${VM_MEM:-4096}
VM_CPUS=${VM_CPUS:-4}
KBASE=0xffffffff81000000

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=5 -i "$KEY" -p "$SSH_PORT")
SCP_OPTS=(-q -P "$SSH_PORT" -i "$KEY" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

log() { printf '[lab] %s\n' "$*"; }
die() { printf '[lab][!] %s\n' "$*" >&2; exit 1; }

ssh_vm() { ssh "${SSH_OPTS[@]}" "$SSH_USER@127.0.0.1" "$@"; }
scp_vm() { scp "${SCP_OPTS[@]}" "$@"; }

vm_running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

wait_ssh() {
	local timeout=${1:-300} start=$SECONDS
	while (( SECONDS - start < timeout )); do
		ssh_vm true >/dev/null 2>&1 && return 0
		sleep 3
	done
	tail -n 30 "$SERIAL" >&2 2>/dev/null || true
	die "SSH did not come up on 127.0.0.1:$SSH_PORT within ${timeout}s"
}

ensure_tools() {
	local b
	for b in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen curl; do
		command -v "$b" >/dev/null 2>&1 || die "missing tool: $b"
	done
	[ -r /dev/kvm ] || die "/dev/kvm is not available; KVM is required for this lab"
}

ensure_base() {
	mkdir -p "$CACHE"
	if [ ! -f "$BASE_IMG" ]; then
		log "downloading Debian 11 cloud image"
		curl -fL --retry 3 --progress-bar -o "$BASE_IMG.part" "$BASE_URL"
		mv "$BASE_IMG.part" "$BASE_IMG"
	fi
	if [ ! -f "$KERNEL_DEB" ]; then
		log "downloading $TARGET_KERNEL"
		curl -fL --retry 3 --progress-bar -o "$KERNEL_DEB.part" "$KERNEL_URL"
		mv "$KERNEL_DEB.part" "$KERNEL_DEB"
	fi
}

ensure_key() {
	[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C nfs2root-lab -f "$KEY"
}

ensure_seed() {
	if [ ! -f "$USERDATA" ] || [ "$VM_DIR/user-data.in" -nt "$USERDATA" ]; then
		sed "s|@SSH_PUBKEY@|$(cat "$KEY.pub")|" "$VM_DIR/user-data.in" >"$USERDATA"
	fi
	if [ ! -f "$SEED" ] || [ "$USERDATA" -nt "$SEED" ] || [ "$META" -nt "$SEED" ]; then
		cloud-localds "$SEED" "$USERDATA" "$META"
	fi
}

ensure_disk() {
	[ -f "$DISK" ] || qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_IMG" "$DISK" 16G
}

port_busy() {
	ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$SSH_PORT$"
}

start_vm() {
	vm_running && return 0
	port_busy && die "TCP port $SSH_PORT is already in use; retry with SSH_PORT=..."
	rm -f "$MONITOR" "$SERIAL" "$PIDFILE"
	log "booting the VM (first boot runs cloud-init, this can take a minute)"
	qemu-system-x86_64 \
		-name nfs2root-lab \
		-enable-kvm -cpu host -smp "$VM_CPUS" -m "$VM_MEM" \
		-drive "file=$DISK,if=virtio,cache=writeback,discard=unmap" \
		-drive "file=$SEED,media=cdrom,readonly=on" \
		-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
		-device virtio-net-pci,netdev=net0 \
		-display none -serial "file:$SERIAL" \
		-monitor "unix:$MONITOR,server,nowait" \
		-pidfile "$PIDFILE" -daemonize
	for _ in $(seq 1 20); do vm_running && break; sleep 0.5; done
	vm_running || die "qemu failed to start"
}

stop_vm() {
	vm_running || return 0
	local pid; pid=$(cat "$PIDFILE")
	kill "$pid" 2>/dev/null || true
	for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || return 0; sleep 1; done
	kill -9 "$pid" 2>/dev/null || true
}

reset_vm() {
	[ -f "$DISK" ] || die "VM is not provisioned; run ./lab/lab.sh up first"
	if ! vm_running; then
		start_vm
		wait_ssh 360
		return 0
	fi
	command -v socat >/dev/null 2>&1 || die "socat is required to reset the VM"
	log "hard-resetting the VM (clean kernel heap)"
	{ sleep 0.2; printf 'system_reset\n'; sleep 0.5; } \
		| socat - "UNIX-CONNECT:$MONITOR" >/dev/null 2>&1 || {
			stop_vm
			start_vm
		}
	sleep 5
	wait_ssh 360
}

copy_guest_files() {
	scp_vm "$KERNEL_DEB" "$LAB_DIR/guest-setup.sh" "$LAB_DIR/nfsd-up.sh" "$LAB_DIR/lxc-nfsd.conf" \
		"$SSH_USER@127.0.0.1:/tmp/"
	ssh_vm "sudo -n install -d -m 0755 /root/nfs2root-lab && \
		sudo -n install -m 0644 /tmp/$(basename "$KERNEL_DEB") /root/nfs2root-lab/ && \
		sudo -n install -m 0755 /tmp/guest-setup.sh /tmp/nfsd-up.sh /root/nfs2root-lab/ && \
		sudo -n install -m 0644 /tmp/lxc-nfsd.conf /root/nfs2root-lab/"
}

copy_pocs() {
	ssh_vm "mkdir -p $RUN_DIR/temp $RUN_DIR/experiments"
	scp_vm "$REPO_DIR/nfs2root.py" "$SSH_USER@127.0.0.1:$RUN_DIR/"
	# the unified entrypoint delegates the endgame to tf2_endgame2.py and its
	# sibling modules; ship the whole python set (small, no data files)
	ssh_vm "mkdir -p $RUN_DIR/experiments/legacy"
	scp_vm $REPO_DIR/experiments/*.py "$SSH_USER@127.0.0.1:$RUN_DIR/experiments/"
	scp_vm $REPO_DIR/experiments/legacy/*.py "$SSH_USER@127.0.0.1:$RUN_DIR/experiments/legacy/"
}

provision() {
	ensure_tools
	ensure_base
	ensure_key
	ensure_seed
	ensure_disk
	vm_running || start_vm
	wait_ssh 360

	copy_guest_files
	local out
	out=$(ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh phase1")
	printf '%s\n' "$out" | sed 's/^/    /'
	case $out in
		*REBOOT_REQUIRED*)
			log "rebooting into $TARGET_KERNEL"
			ssh_vm "sudo -n systemctl reboot" >/dev/null 2>&1 || true
			sleep 8
			wait_ssh 300
			;;
	esac

	local k
	k=$(ssh_vm "uname -r")
	[ "$k" = "$TARGET_KERNEL" ] || die "VM runs $k, expected $TARGET_KERNEL (serial log: $SERIAL)"
	log "VM kernel: $k"

	ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh phase2"
}

ensure_ready() {
	vm_running || die "VM is not running; run ./lab/lab.sh up"
	wait_ssh 20
	ssh_vm "sudo -n test -x /root/nfs2root-lab/guest-setup.sh" \
		|| die "VM is not provisioned; run ./lab/lab.sh up"
	if ! ssh_vm "sudo -n test -x /var/lib/lxc/$CT/rootfs/bin/sh"; then
		log "container is missing, provisioning"
		provision
	fi
	ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh container-up"
}

read_sym() {
	local name=$1 line
	line=$(ssh_vm "sudo -n grep -w '$name' /proc/kallsyms | head -n 1" || true)
	[ -n "$line" ] || die "cannot read $name from /proc/kallsyms (kptr_restrict?)"
	printf '%s\n' "$line" | awk '{print $1}'
}

row() { printf '  %-22s %s\n' "$1" "$2"; }

cmd_up() {
	provision
	echo
	cmd_status
	echo
	log "ready. next: ./lab/lab.sh run            (poc + oracle)"
	log "           ./lab/lab.sh run --final     (NFS-only full chain)"
}

cmd_run() {
	[ "${KEEP:-0}" = "1" ] || reset_vm
	copy_guest_files
	ensure_ready
	copy_pocs

	if [ -n "${NFSD_THREADS:-}" ]; then
		ssh_vm "sudo -n lxc-attach -n $CT -- sh -c 'echo $NFSD_THREADS > /proc/fs/nfsd/threads'" \
			|| log "warning: could not set nfsd threads to $NFSD_THREADS"
	fi

	log "waiting for the nfsd grace period (a container cannot end it early)"
	ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh wait-grace"

	local mode=poc
	if [ "${1:-}" = "--final" ]; then
		mode=final
		shift
	fi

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

	ssh_vm "sudo -n lxc-attach -n $CT -- /usr/local/sbin/nfsd-up.sh >/dev/null 2>&1 || true"
	ssh_vm "sudo -n bash -c 'exec 3<>/dev/tcp/$CT_IP/2049'" \
		|| die "cannot reach $CT_IP:2049 from the VM"
	log "NFS service reachable at $CT_IP:2049"

	if [ "$mode" = final ]; then
		log "running nfs2root.py exploit (NFS-only remote chain)"
		if [ -n "$envs" ]; then
			ssh_vm "cd $RUN_DIR && sudo -n env$envs python3 ./nfs2root.py $CT_IP 2049 exploit $*"
		else
			ssh_vm "cd $RUN_DIR && sudo -n python3 ./nfs2root.py $CT_IP 2049 exploit $*"
		fi
	else
		local ig
		ig=0x$(read_sym init_groups)
		log "oracle (VM /proc/kallsyms): init_groups=$ig"
		ssh_vm "cd $RUN_DIR && sudo -n python3 ./nfs2root.py $CT_IP 2049 leak \
			--spray 8 --slots 32 --init-groups $ig $*"
	fi

	echo
	log "proof file /srv/nfs/shared/r (shared with the container):"
	ssh_vm "sudo -n cat /srv/nfs/shared/r 2>/dev/null" | sed 's/^/    /' || true
}

cmd_oracle() {
	ensure_ready
	local ig tx slide
	ig=0x$(read_sym init_groups)
	tx=$(read_sym _text)
	slide=$(python3 -c 'import sys; print(hex(int(sys.argv[1],16)-int(sys.argv[2],16)))' "$tx" "$KBASE")
	log "kernel: $TARGET_KERNEL"
	row "_text"      "$tx"
	row "init_groups" "$ig"
	row "KASLR slide" "$slide"
}

cmd_status() {
	if ! vm_running; then
		log "VM: stopped"
		return 0
	fi
	log "VM: running (pid $(cat "$PIDFILE"))"
	if ssh_vm true >/dev/null 2>&1; then
		row "vm kernel" "$(ssh_vm uname -r || true)"
		ssh_vm "sudo -n /root/nfs2root-lab/guest-setup.sh status 2>/dev/null" || true
		local proof
		proof=$(ssh_vm "sudo -n cat /srv/nfs/shared/r 2>/dev/null" || true)
		[ -n "$proof" ] && row "proof (r)" "$proof" || row "proof (r)" "(empty)"
	fi
}

cmd_shell() {
	wait_ssh 20
	exec ssh -t "${SSH_OPTS[@]}" "$SSH_USER@127.0.0.1"
}

cmd_stop() {
	if vm_running; then
		ssh_vm "sudo -n lxc-stop -n $CT" >/dev/null 2>&1 || true
	fi
	stop_vm
	log "stopped"
}

cmd_destroy() {
	cmd_stop
	rm -f "$DISK" "$SEED" "$USERDATA" "$PIDFILE" "$MONITOR" "$SERIAL" "$KEY" "$KEY.pub"
	if [ "${1:-}" = "--cache" ]; then
		rm -f "$BASE_IMG" "$KERNEL_DEB"
		log "removed downloads too"
	fi
	log "destroyed"
}

usage() {
	cat <<'EOF'
usage: ./lab/lab.sh <command>

  up                    download, provision and start the VM + nfsd container
  run [--final] [args]  reset the VM, then run the PoC inside it against
                       10.0.3.50:2049. default: nfs2root.py leak --spray 8
                       with the oracle (init_groups from /proc/kallsyms).
                       --final runs the remote-only endgame. KEEP=1 skips
                       the reset.
  reset                 hard-reset the VM (clean kernel after a trigger)
  oracle                print the KASLR slide seen on the VM
  status                VM, container and nfsd state
  shell                 SSH into the VM
  stop                  stop the container and the VM
  destroy [--cache]     stop and delete the VM disk; --cache also removes downloads
EOF
}

case "${1:-}" in
	up)          shift; cmd_up "$@" ;;
	run)         shift; cmd_run "$@" ;;
	reset)       shift; reset_vm && cmd_status ;;
	oracle)      shift; cmd_oracle "$@" ;;
	status)      shift; cmd_status "$@" ;;
	shell)       shift; cmd_shell "$@" ;;
	stop)        shift; cmd_stop "$@" ;;
	destroy)     shift; cmd_destroy "$@" ;;
	*)           usage; exit 1 ;;
esac

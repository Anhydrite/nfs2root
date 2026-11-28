#!/bin/bash
# Runs as root inside the lab VM (Debian 11).
#
#   phase1       : switch apt to archive.debian.org, install the target
#                  kernel 5.10.0-46-cloud-amd64 and reboot into it
#   phase2       : install LXC + debootstrap, create the privileged nfsd
#                  container and start the NFSv4.1 export
#   container-up : idempotently (re)start the container and the export
#   status       : print kernel, container and nfsd state
set -euo pipefail

TARGET_KERNEL=5.10.0-46-cloud-amd64
LAB=/root/nfs2root-lab
CT=nfsd
CT_IP=10.0.3.50
ROOTFS=/var/lib/lxc/$CT/rootfs

log()  { printf '[guest] %s\n' "$*"; }
die()  { printf '[guest][!] %s\n' "$*" >&2; exit 1; }

archive_apt() {
	cat >/etc/apt/sources.list <<'EOF'
deb [trusted=yes check-valid-until=no] https://archive.debian.org/debian bullseye main contrib non-free
deb [trusted=yes check-valid-until=no] https://archive.debian.org/debian-security bullseye-security main contrib non-free
EOF
	mkdir -p /etc/apt/apt.conf.d
	cat >/etc/apt/apt.conf.d/99nfs2root-lab <<'EOF'
Acquire::Check-Valid-Until "false";
Acquire::Retries "3";
Acquire::http::Timeout "30";
EOF
}

phase1() {
	export DEBIAN_FRONTEND=noninteractive
	archive_apt
	apt-get update
	# The overlay is created with a 16G virtual size; grow it before we fill it.
	command -v growpart >/dev/null 2>&1 || apt-get install -y --no-install-recommends cloud-guest-utils
	growpart /dev/vda 1 >/dev/null 2>&1 || true
	resize2fs /dev/vda1 >/dev/null 2>&1 || true

	if [ "$(uname -r)" = "$TARGET_KERNEL" ]; then
		log "kernel is already $TARGET_KERNEL"
		echo KERNEL_OK
		return
	fi

	# dependencies of the kernel image postinst
	apt-get install -y --no-install-recommends kmod linux-base initramfs-tools

	shopt -s nullglob
	local debs=("$LAB"/linux-image-*.deb)
	[ "${#debs[@]}" -gt 0 ] || die "no kernel .deb in $LAB"
	dpkg -i "${debs[@]}"
	command -v update-grub >/dev/null 2>&1 || die "update-grub missing: the cloud image does not use GRUB?"
	update-grub
	[ -e "/boot/vmlinuz-$TARGET_KERNEL" ] || die "vmlinuz-$TARGET_KERNEL was not installed"
	log "installed $TARGET_KERNEL, reboot required"
	echo REBOOT_REQUIRED
}

ensure_bridge() {
	sysctl -q -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
	ip link show lxcbr0 >/dev/null 2>&1 || ip link add lxcbr0 type bridge
	ip addr show dev lxcbr0 | grep -q '10\.0\.3\.1/24' || ip addr add 10.0.3.1/24 dev lxcbr0
	ip link set lxcbr0 up
}

container_up() {
	ensure_bridge
	# A truncated/empty config makes lxc-start fall back to the host rootfs
	# ("container has no networks configured", init exits 255).  Always
	# restore it from the lab copy before starting.
	[ -s "$LAB/lxc-nfsd.conf" ] || die "missing $LAB/lxc-nfsd.conf"
	install -m 0644 "$LAB/lxc-nfsd.conf" "/var/lib/lxc/$CT/config"
	# nfsd is managed by the packaged nfs-server.service at container boot;
	# remove any leftover mask or lab autostart from an older run.
	rm -f "/var/lib/lxc/$CT/rootfs/etc/systemd/system/nfs-server.service"
	rm -f "/var/lib/lxc/$CT/rootfs/etc/systemd/system/multi-user.target.wants/nfs-lab.service"
	if ! lxc-info -n "$CT" -s 2>/dev/null | grep -q RUNNING; then
		log "starting container $CT"
		lxc-start -n "$CT" -d
		lxc-wait -n "$CT" -s RUNNING -t 60 || {
			lxc-info -n "$CT" 2>&1 || true
			tail -n 40 /var/log/lxc-nfsd.log 2>/dev/null || true
			die "container $CT failed to start"
		}
	fi

	local _
	for _ in $(seq 1 30); do
		lxc-attach -n "$CT" -- ip -4 addr show eth0 2>/dev/null | grep -q "$CT_IP" && break
		sleep 1
	done
	lxc-attach -n "$CT" -- ip -4 addr show eth0 2>/dev/null | grep -q "$CT_IP" || die "container has no $CT_IP"

	lxc-attach -n "$CT" -- mkdir -p /usr/local/sbin
	lxc-attach -n "$CT" -- tee /usr/local/sbin/nfsd-up.sh <"$LAB/nfsd-up.sh" >/dev/null
	lxc-attach -n "$CT" -- chmod 0755 /usr/local/sbin/nfsd-up.sh
	lxc-attach -n "$CT" -- /usr/local/sbin/nfsd-up.sh
}


phase2() {
	export DEBIAN_FRONTEND=noninteractive
	[ "$(uname -r)" = "$TARGET_KERNEL" ] || die "running kernel $(uname -r), expected $TARGET_KERNEL"

	archive_apt
	apt-get update
	apt-get install -y --no-install-recommends lxc dnsmasq-base debootstrap

	# Load the modules from the VM so the container does not need CAP_SYS_MODULE.
	modprobe nfsd
	modprobe nfs >/dev/null 2>&1 || true

	# Same directory for the container's export and the VM's mount namespace.
	mkdir -p /srv/nfs/shared
	[ -f /srv/nfs/shared/LISEZMOI.txt ] || printf 'nfs2root lab export\n' >/srv/nfs/shared/LISEZMOI.txt
	[ -f /srv/nfs/shared/r ] || : >/srv/nfs/shared/r
	chmod 0777 /srv/nfs/shared

	mkdir -p "/var/lib/lxc/$CT"
	if [ ! -x "$ROOTFS/bin/sh" ]; then
		log "debootstrap bullseye -> $ROOTFS (several minutes)"
		debootstrap --no-check-gpg --variant=minbase \
			--include=systemd,systemd-sysv,iproute2,iptables,nfs-kernel-server,ca-certificates,procps,psmisc \
			bullseye "$ROOTFS" https://archive.debian.org/debian
	fi
	mkdir -p "$ROOTFS/srv/nfs/shared"

	install -m 0644 "$LAB/lxc-nfsd.conf" "/var/lib/lxc/$CT/config"

	# Let the packaged nfs-server.service manage nfsd (it starts it at boot
	# with the Debian defaults); nfsd-up.sh only keeps the export and thread
	# count in sync.  Our own lab unit must not autostart.
	rm -f "$ROOTFS/etc/systemd/system/nfs-server.service"
	rm -f "$ROOTFS/etc/systemd/system/multi-user.target.wants/nfs-lab.service"

	container_up
	status
}

# nfsd cannot recover client state in a non-initial netns, so it always
# starts with a 90-second grace period and the kernel refuses v4_end_grace
# (EBUSY).  Wait it out before handing over to the PoC.
wait_grace() {
	local i
	for i in $(seq 1 120); do
		if lxc-attach -n "$CT" -- cat /proc/fs/nfsd/v4_end_grace 2>/dev/null | grep -q '^Y'; then
			log "nfsd grace period ended"
			return 0
		fi
		[ $((i % 15)) -eq 0 ] && log "waiting for nfsd grace (${i}s)"
		sleep 1
	done
	die "nfsd grace period did not end after 120s"
}

status() {
	log "vm kernel: $(uname -r)"
	lxc-info -n "$CT" 2>/dev/null || true
	if lxc-info -n "$CT" -s 2>/dev/null | grep -q RUNNING; then
		lxc-attach -n "$CT" -- sh -c '
			echo "container kernel: $(uname -r)"
			echo "nfsd versions: $(cat /proc/fs/nfsd/versions 2>/dev/null)"
			echo "nfsd threads: $(cat /proc/fs/nfsd/threads 2>/dev/null)"
			ss -ltn 2>/dev/null | grep ":2049" || true
		'
	fi
}

case "${1:-}" in
	phase1)       phase1 ;;
	phase2)       phase2 ;;
	container-up) container_up ;;
	wait-grace)   wait_grace ;;
	status)       status ;;
	*)            die "usage: $0 {phase1|phase2|container-up|wait-grace|status}" ;;
esac

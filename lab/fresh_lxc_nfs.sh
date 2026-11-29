#!/bin/bash
# fresh_lxc_nfs.sh -- create a FRESH privileged LXC nfsd container inside a
# lab VM, on the VM's own kernel (the exploit target, 5.10.0-46-cloud-amd64).
#
# Run as root INSIDE a lab VM (not on the hypervisor host):
#   sudo -n /root/nfs2root-lab/fresh_lxc_nfs.sh [name] [ip]
# defaults: name=nfsd2 ip=10.0.3.51
#
# It clones the reference container's rootfs (this only copies the Debian
# userland; the running kernel is the VM's), gives the clone its own netns,
# name and IP, then starts a pristine nfsd exporting /srv/nfs/shared (the
# directory bind-mounted from the VM, so call_usermodehelper() and the export
# see the same files).  Idempotent: re-running rebuilds the clone.
set -euo pipefail

CT=${1:-nfsd2}
IP=${2:-10.0.3.51}
BASE=/var/lib/lxc/nfsd
DST=/var/lib/lxc/$CT
EXPORT=/srv/nfs/shared

log() { printf '[fresh] %s\n' "$*"; }
die() { printf '[fresh][!] %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
[ -x "$BASE/rootfs/bin/sh" ] || die "missing reference container $BASE (run guest-setup.sh phase2)"
case "$CT" in nfsd) die "refusing to replace the reference container" ;; esac
[ -n "$IP" ] || die "empty IP"
command -v lxc-start >/dev/null || die "lxc is not installed in this VM"

mkdir -p "$EXPORT"
[ -f "$EXPORT/LISEZMOI.txt" ] || printf 'nfs2root lab export\n' >"$EXPORT/LISEZMOI.txt"
chmod 0777 "$EXPORT"

if lxc-info -n "$CT" -s 2>/dev/null | grep -q RUNNING; then
	log "stopping the previous $CT"
	lxc-stop -n "$CT" -k >/dev/null 2>&1 || true
fi
log "fresh rootfs clone: $DST"
rm -rf "$DST"
cp -a "$BASE" "$DST"

sed -i "s#^lxc.uts.name = .*#lxc.uts.name = $CT#" "$DST/config"
sed -i "s#^lxc.rootfs.path = .*#lxc.rootfs.path = dir:$DST/rootfs#" "$DST/config"
sed -i "s#^lxc.console.logfile = .*#lxc.console.logfile = /var/log/lxc-$CT.log#" "$DST/config"
sed -i "s#^lxc.net.0.ipv4.address = .*#lxc.net.0.ipv4.address = $IP/24#" "$DST/config"

log "starting $CT at $IP"
lxc-start -n "$CT" -d
lxc-wait -n "$CT" -s RUNNING -t 60 || {
	lxc-info -n "$CT" 2>&1 || true
	tail -n 40 "/var/log/lxc-$CT.log" 2>/dev/null || true
	die "container $CT failed to start"
}

# nfsd itself: the packaged service was disabled in the reference image, so
# nfsd-up.sh installs the export and starts the threads.
lxc-attach -n "$CT" -- /usr/local/sbin/nfsd-up.sh
lxc-attach -n "$CT" -- sh -c 'echo 300 > /proc/fs/nfsd/nfsv4leasetime 2>/dev/null || true'
lxc-attach -n "$CT" -- sh -c 'echo 8 > /proc/fs/nfsd/threads 2>/dev/null || true'

lxc-attach -n "$CT" -- ip -4 -o addr show eth0
lxc-attach -n "$CT" -- sh -c \
	'printf "nfsd versions: %s\nnfsd threads:  %s\n" \
	 "$(cat /proc/fs/nfsd/versions)" "$(cat /proc/fs/nfsd/threads)"'

# TCP reachability from the VM (NFSv4.1 only needs port 2049).
if timeout 3 bash -c "exec 3<>/dev/tcp/$IP/2049" 2>/dev/null; then
	log "$CT ready: $IP:2049 (kernel $(uname -r), export $EXPORT)"
	log "note: an NFSv4 OPEN is refused (GRACE) until /proc/fs/nfsd/v4_end_grace"
	log "      reads Y (nfsd starts a 90 s grace); the harness proof read is an OPEN"
else
	die "$CT is up but $IP:2049 does not answer"
fi

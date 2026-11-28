#!/bin/sh
# Runs inside the LXC container.  nfsd itself is owned by the packaged
# nfs-server.service; this script only installs the export, starts mountd and
# verifies the result.  Idempotent, safe to run while the container is up.
set -e

cat >/etc/exports <<'EOF'
/srv/nfs/shared *(rw,sync,no_subtree_check,no_root_squash,insecure)
EOF

# rpc.nfsd exits non-zero when it cannot register the v2/v3 services with
# rpcbind, even though it did start the IPv4 threads.  Judge success on
# /proc/fs/nfsd/threads, not on the unit's exit status.
started=0
if command -v systemctl >/dev/null 2>&1; then
	systemctl start nfs-server >/dev/null 2>&1 || true
	systemctl start nfs-mountd >/dev/null 2>&1 || true
	[ "$(cat /proc/fs/nfsd/threads 2>/dev/null || echo 0)" != "0" ] && started=1
fi

if [ "$started" = 0 ]; then
	mkdir -p /proc/fs/nfsd
	if ! mountpoint -q /proc/fs/nfsd; then
		mount -t nfsd nfsd /proc/fs/nfsd 2>/dev/null || {
			mountpoint -q /proc/fs/nfsd || exit 1
		}
	fi
	if [ "$(cat /proc/fs/nfsd/threads 2>/dev/null || echo 0)" = "0" ]; then
		echo 8 >/proc/fs/nfsd/threads 2>/dev/null || true
	fi
fi

i=0
while [ "$(cat /proc/fs/nfsd/threads 2>/dev/null || echo 0)" = "0" ] && [ "$i" -lt 30 ]; do
	sleep 1
	i=$((i + 1))
done

if [ "$(cat /proc/fs/nfsd/threads 2>/dev/null || echo 0)" = "0" ]; then
	echo "nfsd: no threads running" >&2
	exit 1
fi

if ! grep -q '+4.1' /proc/fs/nfsd/versions 2>/dev/null; then
	echo '+4.1' >/proc/fs/nfsd/versions
fi
exportfs -ra

echo "nfsd versions: $(cat /proc/fs/nfsd/versions)"
echo "nfsd threads:  $(cat /proc/fs/nfsd/threads)"
echo "nfsd grace:    $(cat /proc/fs/nfsd/v4_end_grace 2>/dev/null)"

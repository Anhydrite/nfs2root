#!/bin/bash
# fresh_target_watch.sh -- keep the hands-on target alive on this host.
#
# The host reconciler kills the lab qemus every few minutes.  This watchdog
# re-boots inst-N, recreates the fresh LXC `nfsd2` (10.0.3.51) and re-opens the
# local tunnel 127.0.0.1:<PORT> -> 10.0.3.51:2049 whenever they disappear.
#
#   ./experiments/fresh_target_watch.sh            # foreground loop
#   setsid nohup ./experiments/fresh_target_watch.sh >/tmp/fresh_watch.log 2>&1 &
#
# Env: TF_INST (default 2), FRESH_PORT (default 12049),
#      FRESH_NAME (nfsd2), FRESH_IP (10.0.3.51).
set -uo pipefail
cd "$(dirname "$0")/.."

INST=${TF_INST:-2}
SPORT=$((2222 + INST))
CT=${FRESH_NAME:-nfsd2}
IP=${FRESH_IP:-10.0.3.51}
PORT=${FRESH_PORT:-12049}
KEY=lab/vm/id_lab
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=5 -i "$KEY" -p "$SPORT")
SCP_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -i "$KEY" -P "$SPORT")
PIDFILE=/tmp/fresh_watch.pid

say() { printf '[watch %s] %s\n' "$(date +%H:%M:%S)" "$*"; }
alive() { ssh "${SSH_OPTS[@]}" lab@127.0.0.1 true >/dev/null 2>&1; }
port_ok() { timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT" 2>/dev/null; }

ensure_tunnel() {
	port_ok && return 0
	# an old ssh whose qemu died can linger; it does not hold the port anymore
	setsid nohup ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
		"${SSH_OPTS[@]}" -L "127.0.0.1:$PORT:$IP:2049" lab@127.0.0.1 \
		>/tmp/fresh_nfsd_tunnel.log 2>&1 </dev/null &
	echo $! > /tmp/fresh_nfsd_tunnel.pid
	sleep 1
	port_ok && say "tunnel up on 127.0.0.1:$PORT"
}

recover() {
	say "target missing: recovering inst-$INST / $CT"
	if [ -f "lab/vm/inst-$INST/qemu.pid" ] && \
	   kill -0 "$(cat "lab/vm/inst-$INST/qemu.pid")" 2>/dev/null; then
		local st
		st=$(ps -o stat= -p "$(cat "lab/vm/inst-$INST/qemu.pid")" 2>/dev/null)
		case "$st" in
		  T*) say "qemu is stopped, resuming it"; kill -CONT "$(cat "lab/vm/inst-$INST/qemu.pid")" 2>/dev/null; sleep 5 ;;
		esac
		if alive; then say "guest answered after resume"; return 0; fi
		# NEVER loadvm here: it reverts the disk and erases the fresh
		# container and the proof file.  A cold boot keeps the disk.
		say "guest wedged: killing qemu (disk is preserved)"
		kill -9 "$(cat "lab/vm/inst-$INST/qemu.pid")" 2>/dev/null
		sleep 2
	fi
	./experiments/tf2_inst_up.sh "$INST" >/tmp/fresh_watch_up.log 2>&1 || {
		say "boot failed (see /tmp/fresh_watch_up.log)"; return 1; }
	alive || { say "guest still unreachable"; return 1; }
	scp "${SCP_OPTS[@]}" lab/fresh_lxc_nfs.sh lab@127.0.0.1:/tmp/ >/dev/null 2>&1
	ssh "${SSH_OPTS[@]}" lab@127.0.0.1 '
		sudo -n install -m 755 -o root -g root /tmp/fresh_lxc_nfs.sh /root/nfs2root-lab/fresh_lxc_nfs.sh
		sudo -n bash /root/nfs2root-lab/fresh_lxc_nfs.sh '"$CT"' '"$IP"'' \
		>>/tmp/fresh_watch_ct.log 2>&1
	scp "${SCP_OPTS[@]}" experiments/tf2_payload.sh lab@127.0.0.1:/tmp/tf2_payload.sh >/dev/null 2>&1
	ssh "${SSH_OPTS[@]}" lab@127.0.0.1 '
		sudo -n install -m 755 -o root -g root /tmp/tf2_payload.sh /srv/nfs/shared/x
		sudo -n rm -f /srv/nfs/shared/p /srv/nfs/shared/out /tmp/tf_cmd /tmp/tf_shell' \
		>/dev/null 2>&1
	ensure_tunnel
	# An NFSv4 OPEN is refused with GRACE until nfsd's 90 s grace ends; the
	# proof is read with an OPEN, so do not advertise the target before that.
	say "waiting for the NFSv4 grace to end (OPEN is refused until then)"
	local i g
	for i in $(seq 1 45); do
		g=$(ssh "${SSH_OPTS[@]}" lab@127.0.0.1 \
			"sudo -n lxc-attach -n $CT -- cat /proc/fs/nfsd/v4_end_grace 2>/dev/null" \
			2>/dev/null)
		[ "$g" = "Y" ] && { say "grace ended"; break; }
		sleep 3
	done
	say "target recreated"
}

[ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null && {
	say "already running (pid $(cat "$PIDFILE"))"; exit 0; }
echo $$ >"$PIDFILE"
trap 'rm -f "$PIDFILE"' EXIT

fails=0
while :; do
	if alive; then
		fails=0
	else
		fails=$((fails + 1))
		# two consecutive misses: a single ssh hiccup must not reboot anything
		if [ "$fails" -ge 2 ]; then
			recover || true
			fails=0
		fi
	fi
	ensure_tunnel
	sleep 10
done

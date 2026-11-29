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
		say "qemu alive but guest wedged: loadvm base"
		./experiments/tf2_vmctl.sh restore base "$INST" >/tmp/fresh_watch_restore.log 2>&1
		sleep 3
	else
		./experiments/tf2_inst_up.sh "$INST" >/tmp/fresh_watch_up.log 2>&1 || {
			say "boot failed (see /tmp/fresh_watch_up.log)"; return 1; }
	fi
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
	say "target recreated"
}

[ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null && {
	say "already running (pid $(cat "$PIDFILE"))"; exit 0; }
echo $$ >"$PIDFILE"
trap 'rm -f "$PIDFILE"' EXIT

while :; do
	if ! alive; then
		recover || true
	fi
	ensure_tunnel
	sleep 15
done

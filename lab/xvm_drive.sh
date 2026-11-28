#!/usr/bin/env bash
# xvm_drive.sh -- host-side orchestration for experiments/xvm_rate.py.
#
#   ./lab/xvm_drive.sh setup          relay on inst-1 + hostfwd 12049/19099
#   ./lab/xvm_drive.sh reset1         hard-reset inst-1 and re-apply the routes
#   ./lab/xvm_drive.sh srv            (re)start the kcore service on inst-1
#   ./lab/xvm_drive.sh client N TAG   run the measurement on inst-2
#   ./lab/xvm_drive.sh ctl N TAG      same-guest control on inst-2 (local nfsd)
#
# Only touches files under experiments/xvm_* and /tmp on the guests.
set -uo pipefail
LAB=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$LAB/.." && pwd)
KEY=$LAB/vm/id_lab
VMD=$LAB/vm
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8)

SPT=${SPT:-2223}                 # server-VM ssh port (inst-1 / inst-4)
CPT=${CPT:-2224}                 # client-VM ssh port (inst-2 / inst-3)
MON=${MON:-inst-1}               # server VM dir under lab/vm
HPORT=${HPORT:-12049}            # host port -> server guest 2049
KPORT=${KPORT:-19099}            # host port -> server guest 19999
s1() { ssh "${O[@]}" -i "$KEY" -p "$SPT" lab@127.0.0.1 "$@"; }
s1t() { timeout 25 ssh "${O[@]}" -i "$KEY" -p "$SPT" lab@127.0.0.1 "$@"; }
s2() { ssh "${O[@]}" -i "$KEY" -p "$CPT" lab@127.0.0.1 "$@"; }
mon1() { (printf '%s\n' "$2"; sleep 0.6) | socat - UNIX-CONNECT:"$VMD/$MON/monitor.sock" >/dev/null 2>&1; }

# kill whatever listens on $1 (pkill -f would match this very command line)
killport() {
    s1 "pid=\$(sudo -n ss -ltnpH 'sport = :$1' | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2); \
        if [ -n \"\$pid\" ]; then sudo -n kill \$pid && echo killed-$1-\$pid; else echo no-listener-$1; fi" </dev/null 2>&1
}

relay() {
    killport 2049 >/dev/null
    s1t 'sudo -n bash -c "setsid socat TCP-LISTEN:2049,fork,reuseaddr TCP:10.0.3.50:2049 >/tmp/relay.log 2>&1 </dev/null &"; sleep 1.2; sudo -n ss -ltn | grep -q ":2049" && echo relay-up || echo relay-DOWN' </dev/null 2>&1
}

cmd_setup() {
    relay
    mon1 a "hostfwd_add tcp:127.0.0.1:$HPORT-:2049"
    mon1 a "hostfwd_add tcp:127.0.0.1:$KPORT-:19999"
    ss -ltnp 2>/dev/null | grep -E ":($HPORT|$KPORT)" | sed 's/  */ /g'
}

cmd_srv() {
    killport 19999 >/dev/null
    s1t 'sudo -n bash -c "cd /home/lab/nfs2root && setsid python3 experiments/xvm_rate.py srv --listen 0.0.0.0:19999 >/tmp/xvm_srv.log 2>&1 </dev/null &"; sleep 2.5; sudo -n ss -ltn | grep -q 19999 && echo srv-up || { echo srv-DOWN; sudo -n cat /tmp/xvm_srv.log 2>&1 | tail -5; }' </dev/null 2>&1
}

cmd_reset1() {
    local old new
    old=$(s1 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null)
    mon1 a "system_reset"
    for _ in $(seq 1 90); do
        sleep 2
        new=$(s1 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null)
        [ -n "$new" ] && [ "$new" != "$old" ] && break
    done
    echo "rebooted: $old -> $new"
    sleep 4
    cmd_setup
    s1 'sudo -n /root/nfs2root-lab/guest-setup.sh container-up >/dev/null 2>&1; echo container-up' </dev/null 2>&1
    cmd_srv
    s1 'sudo -n /root/nfs2root-lab/guest-setup.sh wait-grace; echo grace-done' </dev/null 2>&1
    if [ -n "${PINCPU:-}" ]; then
        s1 "sudo -n sh /tmp/pin_nfsd.sh $PINCPU; for t in \$(ps -eLo tid,comm | awk '\$2==\"nfsd\"{print \$1}'); do printf '%s ' \$t; sudo -n grep Cpus_allowed_list /proc/\$t/status; done" </dev/null 2>&1 | tail -3
    fi
}

cmd_client() {
    local n=${1:-40} tag=${2:-run1}
    s2 "cd /home/lab/nfs2root && python3 experiments/xvm_rate.py client 10.0.2.2 $HPORT \
        --srv 10.0.2.2 $KPORT --n $n --pre 48 --warm 100 --arm 6 \
        --json /home/lab/xvm_${tag}.json" </dev/null 2>&1
}

cmd_ctl() {
    local n=${1:-40} tag=${2:-ctl1}
    s2 'sudo -n /root/nfs2root-lab/guest-setup.sh container-up >/dev/null 2>&1; sudo -n lxc-info -n nfsd -s 2>/dev/null | head -2' </dev/null 2>&1
    s2 "cd /home/lab/nfs2root && python3 experiments/xvm_rate.py client 10.0.3.50 2049 \
        --srv 10.0.2.2 $KPORT --n $n --pre 48 --warm 100 --arm 6 \
        --json /home/lab/xvm_${tag}.json" </dev/null 2>&1
}

cmd_pin() {
    local c=${1:-2}
    s1 "sudo -n sh -c 'for t in \$(ps -eLo tid,comm | awk \"\\\$2==\\\"nfsd\\\"{print \\\$1}\"); do taskset -pc $c \$t >/dev/null; done'; ps -eLo tid,psr,comm | grep -w nfsd | awk '{print \$2}' | sort | uniq -c" </dev/null 2>&1
}

cmd_self() {
    local n=${1:-40} tag=${2:-self1}
    s1 "cd /home/lab/nfs2root && python3 experiments/xvm_rate.py client 10.0.3.50 2049 \
        --srv 127.0.0.1 19999 --n $n --pre 48 --warm 100 --arm 6 \
        --json /home/lab/xvm_${tag}.json" </dev/null 2>&1
}

cmd_selfp() {
    local n=${1:-40} tag=${2:-selfp1} c=${3:-0}
    s1 "cd /home/lab/nfs2root && taskset -c $c python3 experiments/xvm_rate.py client 10.0.3.50 2049 \
        --srv 127.0.0.1 19999 --n $n --pre 48 --warm 100 --arm 6 \
        --json /home/lab/xvm_${tag}.json" </dev/null 2>&1
}

cmd_status() {
    echo "--- host ports"; ss -ltn | grep -E ':(12049|19099|2223|2224)'
    echo "--- inst-1"; s1 'sudo -n pgrep -af "xvm_rate.py srv" | head -2; sudo -n ss -ltn | grep 19999; sudo -n ss -ltn | grep 2049' </dev/null 2>&1
    echo "--- inst-2"; s2 'ip -4 -o addr show ens3 | awk "{print \$4}"; nproc' </dev/null 2>&1
}

case "${1:-}" in
    setup)   shift; cmd_setup "$@" ;;
    reset1)  shift; cmd_reset1 "$@" ;;
    srv)     shift; cmd_srv "$@" ;;
    client)  shift; cmd_client "$@" ;;
    ctl)     shift; cmd_ctl "$@" ;;
    self)    shift; cmd_self "$@" ;;
    selfp)   shift; cmd_selfp "$@" ;;
    pin)     shift; cmd_pin "$@" ;;
    status)  shift; cmd_status "$@" ;;
    *) sed -n '3,10p' "$0"; exit 1 ;;
esac

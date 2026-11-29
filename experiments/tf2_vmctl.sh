#!/usr/bin/env bash
# TF-2 VM state helper for inst-1 ONLY (QEMU monitor over a unix socket).
#
# The host reconciler (anhywhere-api) kills any qemu it does not know when the
# API restarts (measured: 23:09:45, 23:10:14, 23:16:24 -> our instance dies at
# a random moment, and a cold boot costs ~3 min).  So: boot once, savevm a
# named snapshot with the nfsd container up, then loadvm for every attempt
# (~seconds) and pull artefacts immediately.
#
# usage: tf2_vmctl.sh <snap|restore|list|del> [name] [instance]
#        TF_INST=<n> also selects the instance (default 1)
set -uo pipefail
cd "$(dirname "$0")/.."
INST=${3:-${TF_INST:-1}}
MON=lab/vm/inst-$INST/monitor.sock
NAME=${2:-base}
[ -S "$MON" ] || { echo "[vmctl] no monitor socket $MON (inst-$INST down?)" >&2; exit 2; }

cmd() {
  python3 - "$MON" "$1" <<'EOF'
import socket, sys, time
path, line = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(8)
s.connect(path)
time.sleep(0.2)
try:
    s.recv(65536)
except socket.timeout:
    pass
s.sendall((line + "\n").encode())
buf = b""
t0 = time.time()
s.settimeout(1.0)
while time.time() - t0 < 240:
    try:
        d = s.recv(65536)
        if not d:
            break
        buf += d
        if b"(qemu)" in buf.split(line.encode())[-1]:
            break
    except socket.timeout:
        if b"(qemu)" in buf:
            break
print(buf.decode(errors="replace"))
s.close()
EOF
}

case "${1:-}" in
  snap)    echo "[vmctl] savevm $NAME"; cmd "savevm $NAME" ;;
  restore) echo "[vmctl] loadvm $NAME"; cmd "loadvm $NAME" ;;
  list)    cmd "info snapshots" ;;
  del)     cmd "delvm $NAME" ;;
  *) echo "usage: $0 <snap|restore|list|del> [name] [instance]" >&2; exit 2 ;;
esac

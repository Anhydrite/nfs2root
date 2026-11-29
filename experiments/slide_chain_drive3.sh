#!/usr/bin/env bash
# slide_chain_drive3.sh -- N fresh boots of the hardened zero-oracle slide hunt
# (experiments/slide_chain3.py = zf_exploit5.SafeChain) on one instance.
#
# usage: experiments/slide_chain_drive3.sh INST N VICTIMS CONNS FILL [SAC]
#   FILL=0 SAC=0 is the unmodified reference path (zf_exploit3 discovery).
#
# For every boot it records: the slide vs kallsyms truth, the number of
# accepted windows, fill/sacrifice/filler-mark counters, and whether the guest
# survived (SSH + dmesg + QEMU serial log).  A dead guest is a discovery
# corruption, not a wrong slide, and is counted separately.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
INST=${1:?instance}; N=${2:-4}
V=${3:-64}; C=${4:-64}; FILL=${5:-2048}; SAC=${6:-1}; GUARD=${7:-1}; FIXDISC=${8:-1}
KEY=lab/vm/id_lab
LOG=experiments/slide_chain3_inst${INST}.log
OUT=experiments/slide_chain3_inst${INST}.jsonl
SERIAL=lab/vm/inst-${INST}/serial.log
: > "$LOG"; : > "$OUT"

FILES=(experiments/slide_chain3.py experiments/zf_exploit5.py
       experiments/zf_exploit3.py experiments/chain2.py
       experiments/slide3.py experiments/slide2.py experiments/fin_quill.py
       experiments/pd_nova.py experiments/rate_kestrel.py
       experiments/watch_agent.py experiments/perm_inst1.py
       experiments/kcore.py experiments/tail_emp.py experiments/legacy/nfs2root_final.py)

say() { printf '[drive] %s\n' "$*" | tee -a "$LOG"; }

for i in $(seq 1 "$N"); do
	say "=== boot $i/$N (victims=$V conns=$C fill=$FILL sac=$SAC guard=$GUARD fix=$FIXDISC) ==="
	./lab/multi.sh ssh "$INST" -- 'sync' >/dev/null 2>&1 || true
	ok_boot=0
	for attempt in 1 2; do
		./lab/multi.sh reset "$INST" >/dev/null 2>&1 || { say "reset failed"; break; }
		./lab/multi.sh ssh "$INST" -- 'sudo -n lxc-start -n nfsd -d 2>/dev/null; sleep 2;
			sudo -n lxc-attach -n nfsd -- sh -c "echo 256 > /proc/fs/nfsd/threads" 2>/dev/null;
			sleep 1' >/dev/null 2>&1
		bugs=""
		for _try in 1 2 3; do
			out=$(./lab/multi.sh ssh "$INST" -- 'sudo -n dmesg 2>/dev/null | grep -cE "kernel BUG|list_add corruption|EXT4-fs error"' 2>/dev/null) || true
			bugs=$(printf '%s' "$out" | tr -dc 0-9)
			[ -n "$bugs" ] && break
			sleep 3
		done
		if [ -z "$bugs" ]; then ok_boot=1; break; fi
		if [ "$bugs" -eq 0 ]; then ok_boot=1; break; fi
		say "boot $i attempt $attempt: $bugs BUG line(s), resetting again"
	done
	[ "$ok_boot" = 1 ] || { say "boot $i: no clean boot"; continue; }
	for f in "${FILES[@]}"; do
		base=$(basename "$f")
		if [ "$base" = nfs2root_final.py ]; then
			dst="lab@127.0.0.1:/home/lab/nfs2root/$base"
		else
			dst="lab@127.0.0.1:/home/lab/nfs2root/experiments/$base"
		fi
		scp -q -P $((2222+INST)) -i "$KEY" -o StrictHostKeyChecking=no \
		    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$f" "$dst" \
		    || say "scp failed: $base"
	done
	./lab/multi.sh ssh "$INST" -- 'rm -f /home/lab/nfs2root/experiments/slide_chain3_out.json' >/dev/null 2>&1
	./lab/multi.sh ssh "$INST" -- "cd /home/lab/nfs2root/experiments && \
		sudo -n SAC=$SAC GUARD=$GUARD FIXDISC=$FIXDISC timeout 900 python3 ./slide_chain3.py 10.0.3.50 2049 $V $C $FILL" \
		>> "$LOG" 2>&1
	rc=$?
	alive=1
	./lab/multi.sh ssh "$INST" -- 'true' >/dev/null 2>&1 || alive=0
	ser=""
	if [ -f "$SERIAL" ]; then
		ser=$(tail -c 200000 "$SERIAL" 2>/dev/null | grep -cE 'Kernel panic|general protection fault|BUG: unable to handle')
	fi
	dmesg_bad=""
	if [ "$alive" = 1 ]; then
		dmesg_bad=$(./lab/multi.sh ssh "$INST" -- 'sudo -n dmesg 2>/dev/null | grep -cE "general protection fault|kernel BUG|Oops|Kernel panic|BUG: unable"' 2>/dev/null | tr -dc 0-9) || true
	fi
	./lab/multi.sh ssh "$INST" -- 'sudo -n cat /home/lab/nfs2root/experiments/slide_chain3_out.json' \
	    > "experiments/slide_chain3_boot${INST}_$i.json" 2>/dev/null || true
	if [ -s "experiments/slide_chain3_boot${INST}_$i.json" ]; then
		python3 - "$i" "experiments/slide_chain3_boot${INST}_$i.json" "$alive" "$ser" "$dmesg_bad" "$rc" >> "$OUT" <<'PY'
import json, sys
i, path, alive, ser, dbad, rc = sys.argv[1:7]
d = json.load(open(path))
d.update(boot=int(i), alive=int(alive), serial_bad=int(ser or 0),
         dmesg_bad=int(dbad or 0), rc=int(rc))
print(json.dumps(d, sort_keys=True))
PY
		say "boot $i: $(tail -n 1 "$OUT")"
	else
		printf '{"boot": %s, "alive": %s, "serial_bad": %s, "dmesg_bad": %s, "rc": %s, "error": "no JSON (guest died or aborted before writing)"}\n' \
			"$i" "$alive" "${ser:-0}" "${dmesg_bad:-0}" "$rc" >> "$OUT"
		say "boot $i: NO JSON (alive=$alive serial_bad=$ser dmesg_bad=$dmesg_bad rc=$rc)"
	fi
	rm -f "experiments/slide_chain3_boot${INST}_$i.json"
done

say "=== summary ==="
python3 - "$OUT" <<'PY' | tee -a "$LOG"
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ok = [r for r in rows if r.get("correct")]
alive = [r for r in rows if r.get("alive") == 1 and not r.get("serial_bad")
         and not r.get("dmesg_bad")]
print("boots=%d correct=%d alive_clean=%d died=%d" %
      (len(rows), len(ok), len(alive), len(rows) - len(alive)))
for r in rows:
    print("  boot=%s slide=%s truth=%s correct=%s alive=%s ser=%s dmesg=%s "
          "accepts=%s fill=%s sac=%s fmarks=%s marks=%s pairs=%s %ss%s" %
          (r.get("boot"), r.get("slide"), r.get("truth"), r.get("correct"),
           r.get("alive"), r.get("serial_bad"), r.get("dmesg_bad"),
           r.get("accepts"), r.get("fill"), r.get("sacrifices"),
           r.get("filler_marks"), r.get("marks"), r.get("pairs"),
           r.get("seconds"), (" err=" + str(r.get("error"))) if r.get("error") else ""))
PY

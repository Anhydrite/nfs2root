#!/usr/bin/env bash
# slide_chain_drive.sh -- N fresh boots of the dedicated zero-oracle slide hunt
# (experiments/slide_chain2.py) on inst-1, unpinned, truth from /proc/kallsyms
# read inside the guest *before* zf_exploit3 installs its audit hook.
#
# usage: experiments/slide_chain_drive.sh [N] [victims] [conns]
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
INST=${1:?instance}; N=${2:-3}
V=${3:-64}
C=${4:-64}
KEY=lab/vm/id_lab
LOG=experiments/slide_chain_inst${INST}.log
OUT=experiments/slide_chain_inst${INST}.jsonl
: > "$LOG"
: > "$OUT"

FILES=(experiments/slide_chain2.py experiments/zf_exploit3.py experiments/chain2.py
       experiments/slide3.py experiments/slide2.py experiments/fin_quill.py
       experiments/pd_nova.py experiments/rate_kestrel.py experiments/watch_agent.py
       experiments/perm_inst1.py experiments/kcore.py experiments/tail_emp.py
       experiments/legacy/nfs2root_final.py)

say() { printf '[drive] %s\n' "$*" | tee -a "$LOG"; }

for i in $(seq 1 "$N"); do
	say "=== boot $i/$N (victims=$V conns=$C) ==="
	# A hard reset after a dirty guest has already tripped the 5.10
	# blk_flush/jbd2 list BUG (list_add corruption in blk_flush_complete_seq,
	# CPU jbd2/vda1-8) on this lab.  Sync first, then verify the boot is clean
	# and retry once.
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
		if [ -z "$bugs" ]; then
			ok_boot=1
			say "boot $i attempt $attempt: dmesg check unavailable, proceeding"
			break
		fi
		if [ "$bugs" -eq 0 ]; then ok_boot=1; break; fi
		say "boot $i attempt $attempt: $bugs BUG line(s) in dmesg, resetting again"
	done
	[ "$ok_boot" = 1 ] || { say "boot $i: could not get a clean boot"; continue; }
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
	./lab/multi.sh ssh "$INST" -- 'rm -f /home/lab/nfs2root/experiments/slide_chain2_out.json' >/dev/null 2>&1
	./lab/multi.sh ssh "$INST" -- "cd /home/lab/nfs2root/experiments && \
		sudo -n timeout 600 python3 ./slide_chain2.py 10.0.3.50 2049 $V $C" \
		>> "$LOG" 2>&1
	rc=$?
	# the file is written by root; read it through sudo so file mode never matters
	./lab/multi.sh ssh "$INST" -- 'sudo -n cat /home/lab/nfs2root/experiments/slide_chain2_out.json' \
	    > "experiments/slide_chain_boot${INST}_$i.json" 2>/dev/null || true
	if [ -s "experiments/slide_chain_boot${INST}_$i.json" ] && \
	   ! head -c 1 "experiments/slide_chain_boot${INST}_$i.json" | grep -q '{'; then
		rm -f "experiments/slide_chain_boot${INST}_$i.json"
	fi
	if [ -s "experiments/slide_chain_boot${INST}_$i.json" ]; then
		python3 - "$i" "experiments/slide_chain_boot${INST}_$i.json" >> "$OUT" <<'PY'
import json, sys
i, path = sys.argv[1], sys.argv[2]
d = json.load(open(path))
d["boot"] = int(i)
print(json.dumps(d, sort_keys=True))
PY
		say "boot $i: $(tail -n 1 "$OUT")"
	else
		say "boot $i: no JSON (rc=$rc)"
	fi
	rm -f "experiments/slide_chain_boot${INST}_$i.json"
done

say "=== summary ==="
python3 - "$OUT" <<'PY' | tee -a "$LOG"
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
n = len(rows)
ok = [r for r in rows if r.get("correct")]
agree = [r for r in rows if r.get("accepts") and r.get("accepts") >= 2]
print("boots=%d correct=%d agree2plus=%d" % (n, len(ok), len(agree)))
for r in rows:
    print("  boot=%s slide=%s truth=%s correct=%s accepts=%s windows=%s victims=%s %ss%s"
          % (r.get("boot"), r.get("slide"), r.get("truth"), r.get("correct"),
             r.get("accepts"), r.get("windows"), r.get("victims"),
             r.get("seconds"), (" err=" + str(r.get("error"))) if r.get("error") else ""))
PY

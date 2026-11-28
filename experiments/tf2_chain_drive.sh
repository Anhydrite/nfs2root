#!/usr/bin/env bash
# tf2_chain_drive.sh -- TF-C (inst-3 ONLY): 10 same-guest attempts, panic
# accounting, host-side logs.  (Named tf2_chain_* because experiments/tf2_drive.sh
# belongs to TF-B's inst-1 campaign: same prefix, different axis.)
#
# One attempt = one fresh process on inst-3: P0 -> FILL -> P5 -> P1..P4.
# A panic (BUG/Oops in dmesg, or a dead ssh) is counted, the kernel is hard
# reset, the nfsd container is restarted, and the campaign continues.
#
# usage: ./experiments/tf2_chain_drive.sh [N] [extra tf2_chain.py args...]
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
LAB=./lab
export VM_CPUS=1        # mandatory: 1 vCPU (multi.sh's default is 4)
IDX=3
PORT=2225
OUT=experiments/tf2_chain_runs
UNTIL=${UNTIL:-p4}      # p5 | p4 | p8
TRIG=${TRIG:-}          # non-empty -> pass --trigger (P8 closes fd X)
N=${1:-10}
shift || true
mkdir -p "$OUT"
SSH=(ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o LogLevel=ERROR -o ConnectTimeout=8 -i lab/vm/id_lab -p $PORT)
SCP=(scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -i lab/vm/id_lab -P $PORT)
guest() { "${SSH[@]}" lab@127.0.0.1 "$@"; }

start_inst3() {
	echo "[i] (re)starting inst-3 only"
	timeout 400 "$LAB/multi.sh" reset $IDX || true
	timeout 120 "${SSH[@]}" lab@127.0.0.1 \
		'sudo -n /root/nfs2root-lab/guest-setup.sh container-up' >/dev/null 2>&1 \
		|| echo "[!] container-up failed"
	"${SCP[@]}" experiments/tf2_chain.py experiments/tf2_chain_drive.sh \
		lab@127.0.0.1:/home/lab/nfs2root/experiments/ || true
}

if ! guest true 2>/dev/null; then
	echo "[!] inst-3 unreachable at start"
	start_inst3
fi
# always refresh the harness in the guest, then prove it is there
"${SCP[@]}" experiments/tf2_chain.py experiments/tf2_chain_drive.sh \
	lab@127.0.0.1:/home/lab/nfs2root/experiments/ \
	|| echo "[!] scp of tf2_chain.py failed"
guest 'ls -l /home/lab/nfs2root/experiments/tf2_chain.py' \
	|| echo "[!] tf2_chain.py missing in the guest"

for i in $(seq 1 "$N"); do
	echo "=== attempt $i/$N $(date -u +%H:%M:%S) ==="
	guest true 2>/dev/null || start_inst3
	timeout 300 "${SSH[@]}" lab@127.0.0.1 \
		"cd /home/lab/nfs2root/experiments && sudo -n python3 ./tf2_chain.py \
		 10.0.3.50 2049 --attempt $i --until p4 --fill 256 \
		 --slide-victims 20 --slide-agree 2 --victim-attempts 25 \
		 --until ${UNTIL} ${TRIG:+--trigger} \
		 --json /tmp/tf2_a$i.json --jsonl /tmp/tf2_runs.jsonl \
		 --log /tmp/tf2_a$i.log $*" > "$OUT/attempt_$i.stdout" 2>&1
	rc=$?
	echo "[i] attempt $i rc=$rc"
	for f in /tmp/tf2_a$i.json /tmp/tf2_a$i.log /tmp/tf2_runs.jsonl; do
		"${SCP[@]}" "lab@127.0.0.1:$f" "$OUT/" 2>/dev/null \
			&& echo "[i] pulled $f" || echo "[!] could not pull $f"
	done
	guest 'sudo -n dmesg' > "$OUT/dmesg_a$i.txt" 2>/dev/null
	guest 'uptime; sudo -n awk "\$1==\"kmalloc-96\"{print \$1,\$2,\$3}" /proc/slabinfo' \
		> "$OUT/state_a$i.txt" 2>/dev/null
	if grep -qE 'BUG:|Oops|Kernel panic' "$OUT/dmesg_a$i.txt" 2>/dev/null; then
		echo "[PANIC] attempt $i left the kernel with BUG/Oops"
		echo "{\"attempt\": $i, \"panic\": true, \"rc\": $rc}" >> "$OUT/panics.jsonl"
		start_inst3
	elif ! guest true 2>/dev/null; then
		echo "[PANIC] attempt $i: guest unreachable AFTER the run"
		echo "{\"attempt\": $i, \"panic\": true, \"dead\": true, \"rc\": $rc}" \
			>> "$OUT/panics.jsonl"
		start_inst3
	else
		echo "{\"attempt\": $i, \"panic\": false, \"rc\": $rc}" >> "$OUT/runs.jsonl"
	fi
	cp -f "$OUT/tf2_runs.jsonl" "$OUT/campaign.jsonl" 2>/dev/null || true
done
echo "=== campaign done $(date -u +%H:%M:%S) ==="
cat "$OUT/runs.jsonl" 2>/dev/null
cat "$OUT/panics.jsonl" 2>/dev/null

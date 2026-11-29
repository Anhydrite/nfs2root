#!/usr/bin/env bash
# tf2_soak.sh -- N attempts of the endgame, one snapshot restore each, with a
# per-run ledger.  This is the measuring stick for "is the exploit stable?".
#
# usage: tf2_soak.sh <n> <tag> [VAR=val ...]
#   env: TF_INST=<n>      instance to use (default 1)
#        TF_NO_RESTORE=1 do not loadvm between attempts (only for debugging)
#        TF_LEDGER=<path>  ledger file (default experiments/tf2_soak_<tag>.jsonl)
#
# Every attempt runs experiments/tf2_drive.sh, so the attack path is
# unprivileged and the log is streamed host-side.  The driver's snapshot
# restore (TF_RESTORE=1) gives every attempt a fresh kernel heap; without it a
# wedged instance poisons the next run.
set -uo pipefail
cd "$(dirname "$0")/.."
N=${1:?usage: tf2_soak.sh <n> <tag> [VAR=val ...]}
TAG=${2:?missing tag}
shift 2
INST=${TF_INST:-1}
LEDGER=${TF_LEDGER:-experiments/tf2_soak_$TAG.jsonl}
: > "$LEDGER"

echo "[soak] inst=$INST n=$N tag=$TAG ledger=$LEDGER extra=$*"
for i in $(seq 1 "$N"); do
  ID="${TAG}_$i"
  REST="TF_RESTORE=1"
  [ "${TF_NO_RESTORE:-0}" = 1 ] && REST="TF_RESTORE=0"
  echo -n "[soak] $ID: "
  TF_INST=$INST env $REST ./experiments/tf2_drive.sh "$ID" endgame "$@" \
      > "experiments/tf2_soak_$ID.out" 2>&1
  python3 - "$ID" "$LEDGER" <<'PY'
import json, sys
name, ledger = sys.argv[1], sys.argv[2]
rows = []
try:
    for line in open("experiments/tf2_%s.log" % name, errors="replace"):
        if "[J] " not in line:
            continue
        try:
            rows.append(json.loads(line.split("[J] ", 1)[1]))
        except Exception:
            pass
except FileNotFoundError:
    pass
done = next((r for r in reversed(rows) if r.get("kind") == "done"), {})
att = next((r for r in reversed(rows) if r.get("kind") == "attempt"), {})
stages = att.get("stages") or done.get("stages", [])
failed = [s.get("stage") for s in stages if not s.get("ok")]
slide = next((r for r in rows if r.get("kind") in ("slide_remote", "slide_forced")), {})
trig = next((r for r in reversed(rows) if r.get("kind") == "trigger"), {})
shell = next((r for r in reversed(rows) if r.get("kind") == "shell"), {})
rec = dict(
    run=name,
    rc=done.get("rc"),
    stage_failed=(failed[0] if failed else None),
    stages_ok=sum(1 for s in stages if s.get("ok")),
    stages=len(stages),
    slide=slide.get("slide"),
    slide_src=slide.get("src", "remote" if slide else None),
    slide_victims=sum(1 for r in rows if r.get("kind") == "slide_victim"),
    slide_accepts=(next((r.get("info", {}).get("accepts") for r in rows
                         if r.get("kind") == "slide_victim" and r.get("slide")), None)),
    proof=bool(trig.get("proof")),
    latency=trig.get("latency"),
    shell=shell.get("accepted"),
    shell_uid0=shell.get("uid0"),
    t=done.get("t"),
)
with open(ledger, "a") as fh:
    fh.write(json.dumps(rec) + "\n")
print("rc=%s failed=%s proof=%s slide=%s%s t=%ss" % (
    rec["rc"], rec["stage_failed"], rec["proof"], rec["slide"],
    "" if rec["slide_src"] != "remote" else " (remote)", rec["t"]))
PY
done

python3 - "$LEDGER" <<'PY'
import json, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1])]
print("\n[soak] summary: %d attempts" % len(rows))
c = collections.Counter(
    "NOT_RUN" if r["rc"] is None else (r["stage_failed"] or
                                       ("ROOT" if r["proof"] else "no-proof"))
    for r in rows)
for k, v in c.most_common():
    print("  %-24s %d" % (k, v))
ok = [r for r in rows if r["proof"]]
print("  proof/root           %d/%d" % (len(ok), len(rows)))
print("  slide from wire      %d/%d" % (
    sum(1 for r in rows if r["slide_src"] == "remote" and r["slide"]), len(rows)))
lat = [r["latency"] for r in ok if r["latency"]]
if lat:
    print("  trigger latency      %.2f..%.2f s (median %.2f)" % (
        min(lat), max(lat), sorted(lat)[len(lat)//2]))
PY

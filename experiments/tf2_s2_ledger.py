#!/usr/bin/env python3
"""S2 ledger: one row per endgame attempt, read back from the [J] stream only.

The shared tf2_soak.sh parser reads `done.stages`, but the main harness moved
the stage list into the per-attempt `attempt` record (TF_RETRIES), so the soak
ledger reports failed=None for every run.  This tool reads the log directly and
reports, per attempt:
  * the failed stage (first ok=false) and the rc,
  * the march allocation count (and whether it was a strict miss),
  * the kc_conn verdict when TF_KC=1 (P_is_conn / head_is_u / self_link),
  * the dmesg oops signature (RIP + first trace symbol) when present.

usage: tf2_s2_ledger.py <tag> [<tag> ...]     (tag = the soak tag or a boot id)
"""
import collections
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def rows_of(path):
    out = []
    try:
        fh = open(path, errors="replace")
    except OSError:
        return out
    for line in fh:
        if "[J] " not in line:
            continue
        try:
            out.append(json.loads(line.split("[J] ", 1)[1]))
        except ValueError:
            pass
    return out


def oops_sig(boot):
    """(RIP, first trace symbol, n_oops) from the pulled dmesg."""
    p = os.path.join(HERE, "tf2_dmesg_%s.txt" % boot)
    if not os.path.exists(p):
        return None
    rip, trace, n = None, None, 0
    txt = open(p, errors="replace").read().splitlines()
    for i, line in enumerate(txt):
        if re.search(r"(invalid opcode|unable to handle|BUG:)", line):
            n += 1
        m = re.search(r"RIP: 0010:(\S+)", line)
        if m:
            rip = m.group(1)
            for j in range(i + 1, min(i + 40, len(txt))):
                if "Call Trace" in txt[j]:
                    if j + 1 < len(txt):
                        trace = txt[j + 1].strip()
                    break
    return (rip, trace, n)


def analyse(boot):
    log = os.path.join(HERE, "tf2_%s.log" % boot)
    ev = rows_of(log)
    if not ev:
        return dict(run=boot, error="no log")
    attempts = [r for r in ev if r.get("kind") == "attempt"]
    rec = dict(run=boot)
    if attempts:
        a = attempts[-1]
        stages = a.get("stages") or []
        rec["rc"] = a.get("rc")
        rec["triggered"] = a.get("triggered")
    else:
        d = next((r for r in reversed(ev) if r.get("kind") == "done"), {})
        stages = d.get("stages") or []
        rec["rc"] = d.get("rc")
        rec["triggered"] = d.get("triggered")
    failed = [s["stage"] for s in stages if not s.get("ok")]
    rec["failed"] = failed[0] if failed else ("ROOT" if rec.get("rc") == 0 else "?")
    rec["stages_ok"] = "%d/%d" % (sum(1 for s in stages if s.get("ok")),
                                  len(stages))
    rec["n_attempts"] = len(attempts) or 1
    sl = next((r for r in ev if r.get("kind") in
               ("slide_remote", "slide_forced")), {})
    rec["slide"] = sl.get("slide")
    rec["slide_src"] = ("forced" if sl.get("kind") == "slide_forced"
                        else "remote" if sl else None)
    victims = [r for r in ev if r.get("kind") == "slide_victim"]
    rec["slide_victims"] = len(victims)
    m = next((r for r in reversed(ev) if r.get("kind") == "march"), {})
    rec["march"] = m.get("allocations")
    rec["march_miss"] = (m.get("allocations") is None and bool(m))
    kc = [r for r in ev if r.get("kind") == "kc_conn"]
    if kc:
        k = kc[-1]
        rec["kc"] = dict(P_is_conn=k.get("P_is_conn"),
                         head_is_u=k.get("head_is_u"),
                         self_link=k.get("self_link"),
                         sid_match=k.get("sid_match"))
    pg = next((r for r in reversed(ev) if r.get("kind") == "post_gate"), {})
    if pg:
        rec["post_gate"] = bool(pg.get("ok"))
    t = next((r for r in reversed(ev) if r.get("kind") == "trigger"), {})
    rec["proof"] = bool(t.get("proof"))
    rec["trigger_latency"] = t.get("latency")
    rec["oops"] = oops_sig(boot)
    return rec


def main(argv):
    tags = argv[1:] or ["s2rem"]
    runs = []
    for tag in tags:
        boots = sorted(glob.glob(os.path.join(HERE, "tf2_%s.log" % tag)))
        if boots:
            names = [os.path.basename(p)[4:-4] for p in boots]
        else:
            names = sorted(
                os.path.basename(p)[4:-4] for p in
                glob.glob(os.path.join(HERE, "tf2_%s_*.log" % tag)))
        runs += [analyse(n) for n in names]
    for r in runs:
        print(json.dumps(r, sort_keys=True))
    ok = [r for r in runs if r.get("rc") == 0]
    print("\n== %d attempt(s), ROOT %d" % (len(runs), len(ok)))
    c = collections.Counter(r.get("failed") for r in runs)
    for k, v in c.most_common():
        print("  stage_failed=%-20s %d" % (k, v))
    mar = [r["march"] for r in runs if r.get("march")]
    if mar:
        mar_sorted = sorted(mar)
        print("  march allocations: n=%d min=%d median=%d max=%d (budget 256)"
              % (len(mar), mar_sorted[0], mar_sorted[len(mar) // 2], mar_sorted[-1]))
    rem = [r for r in runs if r.get("slide_src") == "remote"]
    print("  remote slide: %d/%d" % (sum(1 for r in rem if r.get("slide")),
                                     len(rem)))


if __name__ == "__main__":
    main(sys.argv)

#!/usr/bin/env python3
"""tf_e2e_drive.py -- host-side driver for the TF-4 cross-VM E2E measurement.

For every attempt: hard-reset the server VM (inst-1), read the server's KASLR
truth from /proc/kallsyms *before* the run (instrument only: it is never given
to the exploit), run tf_e2e_patch.py on the client VM (inst-2), then read the
truth again + the proof file /srv/nfs/shared/r + the server dmesg.

Writes one JSON object per attempt to experiments/tf_e2e_<tag>.jsonl and keeps
each attempt's raw log/json under experiments/tf_e2e_runs/.

usage: python3 experiments/tf_e2e_drive.py TAG N [chain|pagehunt]
"""
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = os.path.join(ROOT, "lab/vm/id_lab")
O = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
     "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8"]
KTEXT = 0xFFFF_FFFF_8100_0000
SPT, CPT = "2223", "2224"


def run(cmd, timeout=120):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout).stdout.strip()
    except subprocess.TimeoutExpired:
        return ""


def s1(cmd, timeout=60):
    return run(["ssh"] + O + ["-i", KEY, "-p", SPT, "lab@127.0.0.1", cmd], timeout)


def s2(cmd, timeout=2400):
    return run(["ssh"] + O + ["-i", KEY, "-p", CPT, "lab@127.0.0.1", cmd], timeout)


def scp_down(port, remote, local):
    run(["scp"] + O + ["-i", KEY, "-P", port,
                       "lab@127.0.0.1:" + remote, local], 120)


def truth():
    out = s1("sudo -n awk '$3==\"_text\"{print $1}' /proc/kallsyms | head -1")
    try:
        va = int(out, 16)
    except ValueError:
        return None
    return (va - KTEXT) if va >= KTEXT else None


def proof():
    txt = s1("sudo -n cat /srv/nfs/shared/r 2>/dev/null | tr -d '\\n'")
    st = s1("sudo -n stat -c '%u:%g:%s:%y' /srv/nfs/shared/r 2>/dev/null")
    return txt, st


def dmesg_tail():
    return s1("sudo -n dmesg | tail -6 | tr '\\n' '|'")


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else "run"
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    mode = sys.argv[3] if len(sys.argv) > 3 else "chain"
    outs = os.path.join(ROOT, "experiments/tf_e2e_runs")
    os.makedirs(outs, exist_ok=True)
    jsonl = os.path.join(ROOT, "experiments/tf_e2e_%s.jsonl" % tag)
    argv = "--page-hunt" if mode == "pagehunt" else ""
    for i in range(1, n + 1):
        t0 = time.time()
        reset = run([os.path.join(ROOT, "lab/xvm_drive.sh"), "reset1"], 600)
        tr0 = truth()
        pb0, _ = proof()
        s2("rm -f /home/lab/tf_%s_%02d.json /home/lab/tf_%s_%02d.log"
           % (tag, i, tag, i))
        cmd = ("cd /home/lab/nfs2root/experiments && "
               "( time python3 tf_e2e_patch.py 10.0.2.2 12049 %s "
               "--json /home/lab/tf_%s_%02d.json ) > /home/lab/tf_%s_%02d.log 2>&1; "
               "echo EXIT=$?" % (argv, tag, i, tag, i))
        s2(cmd)
        dur = round(time.time() - t0, 1)
        lg = os.path.join(outs, "%s_%02d.log" % (tag, i))
        js = os.path.join(outs, "%s_%02d.json" % (tag, i))
        scp_down(CPT, "/home/lab/tf_%s_%02d.log" % (tag, i), lg)
        scp_down(CPT, "/home/lab/tf_%s_%02d.json" % (tag, i), js)
        tr1 = truth()
        pb1, pstat = proof()
        rep = {}
        if os.path.exists(js) and os.path.getsize(js) > 0:
            try:
                with open(js) as fh:
                    rep = json.load(fh)
            except Exception:                             # noqa: BLE001
                rep = {}
        logtxt = ""
        if os.path.exists(lg):
            logtxt = open(lg, errors="replace").read()
        err = rep.get("error") or ""
        m = re.search(r"\[\!\] ABORT[^\n]*", logtxt)
        phases = rep.get("phases", {})
        p5 = phases.get("5", {}) if isinstance(phases, dict) else {}
        summ = rep.get("summary", {}) or {}
        row = dict(
            it=i, mode=mode, secs=round(time.time() - t0, 1), run_secs=dur,
            exit=("EXIT=0" in logtxt),
            truth_slide=("%#x" % tr0) if tr0 is not None else None,
            truth_after=("%#x" % tr1) if tr1 is not None else None,
            slide=p5.get("slide"), slide_accepts=p5.get("accepts"),
            slide_pass=p5.get("pass_used"), slide_hits=p5.get("best_hits"),
            slide_ok=(p5.get("slide") == ("%#x" % tr0)) if (p5.get("slide") and tr0 is not None) else None,
            pagehunt_joint=summ.get("joint"), pagehunt_attempts=summ.get("attempts"),
            pagehunt_rate=summ.get("joint_rate"),
            pass_=rep.get("pass_"), proof=pb1[:120], proof_stat=pstat,
            proof_new=(pb1 != pb0) or ("uid=0" in (pb1 or "")),
            error=err[:200], abort=(m.group(0)[:200] if m else None),
            dmesg=dmesg_tail(),
            rpc=rep.get("rpc"), phases={k: v for k, v in (phases or {}).items()
                                        if k in ("0", "1", "5", "6", "7", "8")},
        )
        with open(jsonl, "a") as fh:
            fh.write(json.dumps(row, default=str) + "\n")
        print(json.dumps(row, default=str), flush=True)


if __name__ == "__main__":
    main()

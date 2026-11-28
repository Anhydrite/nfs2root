#!/usr/bin/env python3
"""rate_kestrel_report.py -- host-side tables from rate_kestrel_*.json."""
import collections
import glob
import json
import math
import sys


def wilson(k, n, z=1.96):
    if not n:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (p, max(0.0, c - h), min(1.0, c + h))


def pct(k, n):
    p, lo, hi = wilson(k, n)
    return "%5.1f%% [%4.1f,%5.1f]" % (100 * p, 100 * lo, 100 * hi)


def q1(paths):
    print("Q1  pre  n  anchors  P(run>=3)  P(run3&vote2&truth)  "
          "leak P(run3)  leak P(joint)  rpc  secs  rpc/v")
    for p in paths:
        d = json.load(open(p))
        for pre, v in sorted(d.items(), key=lambda kv: int(kv[0])):
            a = v["agg"]
            n = a["n"]
            armed = a.get("armed", 0)
            print("Q1 %3s %4d %4d(%s) %s %s  %s  %s %5d %5.0f %5.1f"
                  % (pre, n, a["anchor"], pct(a["anchor"], n),
                     pct(a["run3"], n), pct(a["joint"], n),
                     pct(a.get("arm_run3", 0), armed),
                     pct(a.get("arm_joint", 0), armed),
                     a["rpc"], a["secs"], a["rpc"] / max(n, 1)))
            print("     vote2=%d (%s) vote2_truth=%d joint_leak=%d "
                  "any_gi_page=%d any_run3=%d run>=3_unconstrained=%d"
                  % (a["vote2"], pct(a["vote2"], n), a["vote2_truth"],
                     a["joint_leak"], a.get("any_gi_page", 0),
                     a.get("any_run3", 0), a["run3_all"]))
            print("     kinds=%s" % dict(a["pages_kind"]))
            print("     slots/page hist=%s mean=%.2f one_page=%d"
                  % (dict(sorted(a["spp_hist"].items(), key=lambda kv: -kv[1])),
                     a["mean_slots_per_page"], a["one_page"]))
            # per-page idx detail of the run>=3 cases
            for r in v["rows"]:
                if r["run3_any"]:
                    for pg in r["pages"]:
                        if pg.get("run_live_vis", 0) >= 3:
                            print("       hit: page kind=%s run=%d vis=%d "
                                  "n_gi=%d idx=%s vote=%s"
                                  % (pg["kind"], pg["run"], pg["run_live_vis"],
                                     pg["n_gi"], pg["idx"],
                                     pg.get("vote")))


def q2(paths):
    for p in paths:
        d = json.load(open(p))
        if "verify" in d:
            v = d["verify"]
            print("Q2 verify: conn=%s dead_sig=%s t_first=%s t_dead=%s "
                  "idle2=%s churn_gone=%s"
                  % (v.get("conn_of_closed_socket"), v.get("dead_sig"),
                     v.get("t_first_change"), v.get("t_dead_sig"),
                     v.get("idle_2s_alive"), v.get("churn_t_gone")))
            print("   before=%s" % v.get("before"))
            print("   after =%s" % v.get("after"))
            print("   replaced=%s" % v.get("churn_replaced"))
        for k, cell in (d.get("rate") or {}).items():
            a = cell["agg"]
            n = a["n"]
            ts = sorted(a.get("teardown") or [])
            print("Q2 rate %s: n=%d anchors=%d conn_any=%s dead_any=%s "
                  "leak_dead=%s bound=%d closed=%d"
                  % (k, n, a["anchor"], pct(a["conn_any"], n),
                     pct(a["dead_any"], n), pct(a["dead_vis"], n),
                     a["bound"], a["closed"]))
            print("   kinds=%s slots/page=%s se_flags=%s"
                  % (dict(a["kinds"]), dict(a["slots_per_page"]),
                     dict(a["se_flags"])))
            if ts:
                print("   teardown ms: min=%.0f med=%.0f max=%.0f"
                      % (1000 * ts[0], 1000 * ts[len(ts) // 2], 1000 * ts[-1]))
            for r in cell["rows"]:
                if r["dead_any"]:
                    for pg in r["pages"]:
                        if pg["n_dead"]:
                            print("     hit: kind=%s n_conn=%d n_dead=%d "
                                  "dead=%s arm=%s"
                                  % (pg["kind"], pg["n_conn"], pg["n_dead"],
                                     pg["dead"][:2],
                                     {kk: pg["arm"].get(kk) for kk in
                                      ("seen", "top", "top_eq_true", "agree")}
                                     if pg.get("arm") else None))


def q3(paths):
    for p in paths:
        d = json.load(open(p))
        tr = d.get("trials") or []
        n = len(tr)
        good = [t for t in tr if t.get("attempted")]
        print("Q3 %s: trials=%d" % (p, n))
        for t in tr:
            print("  #%02d bait=%s hunt=%s forge_ok=%s destroy=%s "
                  "free=%s freelist=%s vconn_same=%s spray=%s consec=%s "
                  "norepair=%s delay=%s err=%s"
                  % (t.get("i"), t.get("bait"), t.get("hunt"),
                     all(p2["ok"] for p2 in (t.get("forge") or [])),
                     t.get("destroy"), t.get("freed"), t.get("freelist"),
                     t.get("vconn_same_page"), (t.get("spray") or {}).get("landing"),
                     t.get("consecutive"), t.get("no_repair"), t.get("delay"),
                     t.get("err")))
            if t.get("leak"):
                print("      leak=%s" % {k: t["leak"].get(k) for k in
                                         ("ok", "err", "broken_caught",
                                          "disarm", "arm", "status")})
                for c in (t["leak"].get("checks") or []):
                    print("      check=%s" % c)


if __name__ == "__main__":
    what = sys.argv[1]
    globs = sys.argv[2:]
    files = []
    for g in globs:
        files.extend(sorted(glob.glob(g)))
    {"q1": q1, "q2": q2, "q3": q3}[what](files)

#!/usr/bin/env python3
"""tf_adj_stats.py -- Wilson-CI tables over experiments/tf_adj_*.jsonl.

Each JSONL row = one victim round of tf_adj_probe.py.  Reports, per form:
  N, P(GIs in page+1) with thresholds (>=1, >=3, >=5, ==all),
  P(page+1 carries conn-shaped records), P(blob shows our gids)
  split by anchor, and -- for the adjacent rounds only -- whether the blob
  (the only thing a remote attacker sees) was enough to decide.
"""
import glob
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (p, (c - m) / d, (c + m) / d)


def fmt(k, n):
    p, lo, hi = wilson(k, n)
    return "%3d/%-3d %5.1f%% [%4.1f-%4.1f]" % (k, n, 100 * p, 100 * lo, 100 * hi)


def load(pat):
    rows = {}
    for f in sorted(glob.glob(os.path.join(HERE, pat))):
        name = os.path.basename(f)[len("tf_adj_"):-len(".jsonl")]
        if not name or name.startswith("smoke") or name.startswith("dbg"):
            continue
        try:
            rs = [json.loads(l) for l in open(f) if l.strip()]
        except (ValueError, OSError):
            continue
        if rs:
            rows.setdefault(name, []).extend(rs)
    return rows


def main():
    pat = sys.argv[1] if len(sys.argv) > 1 else "tf_adj_*.jsonl"
    forms = load(pat)
    tot = 0
    print("%-14s %4s %-22s %-22s %-22s %-22s %s"
          % ("form", "N", "gi_next>=1", "gi_next>=3", "gi_next>=5",
             "full(42)", "conns_in_p1"))
    for name, rs in sorted(forms.items()):
        N = len(rs)
        tot += N
        c1 = sum(1 for r in rs if r.get("n_gi_next", 0) >= 1)
        c3 = sum(1 for r in rs if r.get("n_gi_next", 0) >= 3)
        c5 = sum(1 for r in rs if r.get("n_gi_next", 0) >= 5)
        cf = sum(1 for r in rs if r.get("n_gi_next", 0) == r.get("n_slots"))
        cc = sum(1 for r in rs if r.get("pnext_conns", 0) > 0)
        print("%-14s %4d %-22s %-22s %-22s %-22s %s"
              % (name.replace("B_", "").replace("_", "-", 1), N, fmt(c1, N),
                 fmt(c3, N), fmt(c5, N), fmt(cf, N), fmt(cc, N)))
    print("\n[anchors] per-anchor arm/detection (pooled over all rows)")
    anch = {}
    adj = {}
    for name, rs in forms.items():
        for r in rs:
            for k, d in (r.get("arms") or {}).items():
                e = anch.setdefault(k, dict(arms=0, ok=0, det=0, zero=0))
                e["arms"] += 1
                e["ok"] += 1 if d.get("ok") else 0
                e["det"] += 1 if d.get("p1_gids") else 0
                e["zero"] += 1 if d.get("p1_zero") else 0
                if r.get("n_gi_next", 0) >= 1:
                    a = adj.setdefault(k, dict(n=0, det=0, gids=[]))
                    a["n"] += 1
                    a["det"] += 1 if d.get("p1_gids") else 0
                    a["gids"].append(d.get("p1_gids") or 0)
    for k, e in sorted(anch.items()):
        a = adj.get(k, dict(n=0, det=0, gids=[]))
        print("%-8s arms=%-4d ok=%-4d blob_gids>0=%-4d (%s) zero_p1=%-3d | "
              "adjacent rows n=%-3d det=%-3d (%s) gids=%s"
              % (k, e["arms"], e["ok"], e["det"], fmt(e["det"], e["ok"]),
                 e["zero"], a["n"], a["det"], fmt(a["det"], a["n"]),
                 sorted(set(a["gids"]))))
    print("\n[full rows] n_gi_next == n_slots: what page+1 was")
    fl = [(n, r) for n, rs in forms.items() for r in rs
          if r.get("n_gi_next", 0) == r.get("n_slots")]
    for n, r in fl:
        arms = r.get("arms") or {}
        print("  %-14s r=%-3s p1cache=%-10s iu=%s/%s conns=%-3d gids=%-4d "
              "recycled=%s arms=%s"
              % (n.replace("B_", ""), r["r"], r.get("pnext_cache"),
                 r.get("pnext_inuse"), r.get("pnext_objects"),
                 r.get("pnext_conns"), r.get("pnext_gids"),
                 r.get("pmax_recycled"),
                 {k: (d.get("ok"), d.get("p1"), d.get("p1_gids"),
                      d.get("p1_conns")) for k, d in arms.items()}))
    print("\n[partial rows] 1 <= n_gi_next < n_slots")
    for n, rs in forms.items():
        for r in rs:
            k = r.get("n_gi_next", 0)
            if 0 < k < r.get("n_slots", 42):
                arms = r.get("arms") or {}
                print("  %-14s r=%-3s next=%-2d p1cache=%-10s iu=%s/%s "
                      "conns=%-2d arms=%s"
                      % (n.replace("B_", ""), r["r"], k, r.get("pnext_cache"),
                         r.get("pnext_inuse"), r.get("pnext_objects"),
                         r.get("pnext_conns"),
                         {kk: (d.get("p1"), d.get("p1_gids"),
                               d.get("p1_conns")) for kk, d in arms.items()}))
    print("\n[total] rounds=%d forms=%d" % (tot, len(forms)))


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""tf2_analyze.py -- aggregate tf2_probe JSONLs (host side, offline).

Usage: python3 tf2_analyze.py tf2_probe_b1.jsonl [tf2_probe_v1.jsonl ...]
Prints, per (file, variant):
  * victims, page+1 cache-class table (free/zero, kmalloc-*, other slab),
  * P(page+1 has >=1 / >=2 / >=4 distinct core-text words) with Wilson 95%,
  * P(window votes | rule) and P(vote correct | accepted),
  * the offsets of every core word seen (page+1 offset) and whether the
    current window covers it,
and, for negatives (kind=neg), the false-accept count per rule.
"""
import collections
import json
import math
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0, 0.0)
    ph = k / n
    den = 1 + z * z / n
    cen = (ph + z * z / (2 * n)) / den
    half = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / den
    return (ph, max(0.0, cen - half), min(1.0, cen + half))


def pct(k, n):
    p, lo, hi = wilson(k, n)
    return "%d/%d %.1f%% [%.1f-%.1f]" % (k, n, 100 * p, 100 * lo, 100 * hi)


def load(paths):
    rows = []
    for p in paths:
        for line in open(p):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            d["_file"] = p
            rows.append(d)
    return rows


def blobs(paths, rawdir="tf2_raw"):
    """Re-vote every saved window with the current tf2_slide rules, against the
    boot's kallsyms truth (taken from the env record of the same JSONL)."""
    import glob
    import os
    import tf2_slide as T
    truth = {}
    for p in paths:
        for line in open(p):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if d.get("kind") == "env" and d.get("slide"):
                truth[d["boot"]] = int(d["slide"], 16)
    per = collections.defaultdict(list)
    for f in sorted(glob.glob(os.path.join(rawdir, "*_a*.bin"))):
        base = os.path.basename(f)
        boot = base.split("_")[0]
        tr = truth.get(boot)
        if tr is None:
            continue
        blob = open(f, "rb").read()
        row = dict(path=base, truth=tr)
        for rule in ("r2x2", "r3x3", "r4x3", "r4x4"):
            acc, info = T.vote(blob, rule=rule)
            row[rule] = (acc, info.get("slide"), info.get("hits"),
                         info.get("second"), info.get("distinct"))
        # variant = everything between boot_ and _vNN
        var = base[len(boot) + 1:].split("_v")[0]
        per[var].append(row)
    for var, rows in per.items():
        print("\n-- blobs %s (N=%d)" % (var, len(rows)))
        for rule in ("r2x2", "r3x3", "r4x3", "r4x4"):
            acc = [r for r in rows if r[rule][0]]
            ok = sum(1 for r in acc if r[rule][1] == r["truth"])
            print("   %-5s accept %s  correct %s  WRONG %d" % (
                rule, pct(len(acc), len(rows)), pct(ok, max(1, len(acc))),
                len(acc) - ok))
        for r in rows:
            if r["r3x3"][0] or any(r[k][2] for k in ("r3x3",) if r[k][2]):
                pass
    return 0


def main(paths):
    rows = load(paths)
    vic = [d for d in rows if d.get("kind") == "victim" and d.get("ok")]
    win = [d for d in rows if d.get("kind") == "win" and d.get("ok")]
    neg = [d for d in rows if d.get("kind") == "neg"]
    print("== victims %d, windows %d, negatives %d" % (len(vic), len(win), len(neg)))
    if vic:
        byvar = collections.defaultdict(list)
        for d in vic:
            byvar[d["variant"]].append(d)
        for var, vs in byvar.items():
            n = len(vs)
            print("\n-- variant %s  (N=%d)" % (var, n))
            tab = collections.Counter()
            for d in vs:
                p = d["p1"]
                if p["zero_page"]:
                    tab["free/zero"] += 1
                elif p.get("cache"):
                    tab[p["cache"]] += 1
                elif p["pg_slab"]:
                    tab["slab?obj%d" % p["objects"]] += 1
                else:
                    tab["nonslab"] += 1
            print("   page+1: " + ", ".join("%s=%d" % kv for kv in
                                            sorted(tab.items(), key=lambda kv: -kv[1])))
            for name, key in (("words>=1", 1), ("words>=2", 2), ("words>=4", 4)):
                k = sum(1 for d in vs if len(d["p1"]["core_words"]) >= key)
                print("   P(page+1 %s core-text)  %s" % (name, pct(k, n)))
            k = sum(1 for d in vs if d["p1"]["conn_cb"] > 0)
            print("   P(page+1 conn-shaped (module cb))  %s" % pct(k, n))
            k = sum(1 for d in vs if (d["p1"].get("gid_hits") or 0) >= 14)
            print("   P(page+1 group_info-shaped)        %s" % pct(k, n))
            if "nb" in vs[0]:
                pass
    if win:
        byvar = collections.defaultdict(list)
        for d in win:
            byvar[d["variant"]].append(d)
        for var, ws in byvar.items():
            print("\n-- windows %s (N=%d)" % (var, len(ws)))
            print("   P(vis_core>=1) %s ; P(vis_core>=2) %s" % (
                pct(sum(1 for d in ws if d["vis_core"] >= 1), len(ws)),
                pct(sum(1 for d in ws if d["vis_core"] >= 2), len(ws))))
            for rule in ("r2x2", "r3x3", "r4x3", "r4x4", "r6x3", "shape"):
                vs = [d["vote_" + rule] for d in ws if d.get("vote_" + rule)]
                if not vs:
                    continue
                acc = [v for v in vs if v["accept"]]
                print("   %-6s accept %s  correct %s  wrong %s" % (
                    rule, pct(len(acc), len(vs)),
                    pct(sum(1 for a in acc if a["truth"]), max(1, len(acc))),
                    sum(1 for a in acc if not a["truth"])))
            # coverage: core words the page had but the window could not see
            miss = collections.Counter()
            for d in ws:
                if d["vis_core"] == 0 and d.get("p1_core", 0):
                    miss["page1_core=%d" % d["p1_core"]] += 1
            print("   windows with 0 visible core but page had some: %s" %
                  dict(miss))
    if win:
        print("\n== cost (victims needed), from the pooled accept rate")
        byvar = collections.defaultdict(list)
        for d in win:
            byvar[d["variant"]].append(d)
        for var, ws in byvar.items():
            n = len(ws)
            for rule in ("r3x3", "r4x3"):
                k = sum(1 for d in ws if (d.get("vote_" + rule) or {}).get("accept"))
                p = k / n if n else 0.0
                if p <= 0:
                    continue
                def n_for(target, kind):
                    for m in range(1, 500):
                        q = 1 - p
                        pr = (1 - q ** m) if kind == 1 else \
                             (1 - q ** m - m * p * q ** (m - 1))
                        if pr >= target:
                            return m
                    return None
                print("   %-20s %-6s p=%s  n90/1=%s n99/1=%s n90/2=%s n99/2=%s"
                      % (var, rule, pct(k, n), n_for(0.90, 1), n_for(0.99, 1),
                         n_for(0.90, 2), n_for(0.99, 2)))
    if neg:
        by = collections.defaultdict(lambda: collections.Counter())
        for d in neg:
            fam = d["rec"]
            by[fam]["n"] += 1
            for rule in ("r2x2", "r3x3", "r4x3", "r4x4", "r6x3", "shape"):
                v = d.get(rule) or {}
                if not v:
                    continue
                if v["accept"]:
                    by[fam][rule + "_acc"] += 1
                    by[fam][rule + ("_ok" if v["correct"] else "_WRONG")] += 1
        for fam, c in by.items():
            print("\n-- negatives %s (N=%d)" % (fam, c["n"]))
            for rule in ("r2x2", "r3x3", "r4x3", "r4x4", "r6x3", "shape"):
                print("   %-6s accept %s  wrong %s" % (
                    rule, pct(c[rule + "_acc"], c["n"]),
                    pct(c.get(rule + "_WRONG", 0), c["n"])))
    return 0


if __name__ == "__main__":
    if "--blobs" in sys.argv:
        sys.exit(blobs([a for a in sys.argv[1:] if not a.startswith("--")]))
    sys.exit(main(sys.argv[1:]))

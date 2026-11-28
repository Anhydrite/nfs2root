#!/usr/bin/env python3
"""zf_kcheck.py -- kcore cross-check of the leak-verified vehicle creds.

SEPARATE process, run AFTER zf_solo.py vehtest has verified the forges from the
leak alone.  Lab instrument only; never part of the exploit control flow.

usage: sudo python3 experiments/zf_kcheck.py <hold.json>
"""
import json
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import perm_inst1 as P                                            # noqa: E402
from kcore import KCore                                           # noqa: E402


def main():
    path = sys.argv[1]
    data = json.load(open(path))
    kc = KCore()
    bad, rows = 0, []
    for v in data.get("vehicles", []):
        sid = bytes.fromhex(v["sid"])
        sess, _ = P.find_session(kc, sid)
        if not sess:
            print("[kcheck] %s session NOT FOUND" % v["tag"])
            bad += 1
            continue
        slots = P.map_slots(kc, sess, v["n"])
        forged = {f["idx"]: f for f in v["forged"]}
        for idx, f in forged.items():
            s = slots[idx]
            leak = f["leak"]
            checks = {
                "principal": s["prin"] == int(f["target"], 16),
                "group_info": s["gi"] == 0,
                "raw_principal": s["rawp"] == 0,
                "targ_princ": s["targ"] == 0,
                "gss_mech": s["gss"] == 0,
                "flags": s["flags"] == 0x0E,
                "datalen": s["datalen"] == 0,
                "uid": s["uid"] == int(leak["uid"], 16),
                "leak_principal_agrees": int(leak["prin"], 16) == s["prin"],
                "leak_flags_agrees": int(leak["flags"], 16) == s["flags"],
            }
            ok = all(checks.values())
            bad += 0 if ok else 1
            print("[kcheck] %s slot %d @ %#x page %#x off %#x: kcore"
                  " uid=%#x gi=%#x prin=%#x raw=%#x targ=%#x gss=%#x fl=%#x"
                  " dl=%#x -> %s"
                  % (v["tag"], idx, s["addr"], s["page"], s["off"], s["uid"],
                     s["gi"], s["prin"], s["rawp"], s["targ"], s["gss"],
                     s["flags"], s["datalen"],
                     "MATCH" if ok else "MISMATCH " + str(
                         [k for k, x in checks.items() if not x])))
            rows.append(dict(tag=v["tag"], idx=idx, addr="%#x" % s["addr"],
                             page="%#x" % s["page"], off="%#x" % s["off"],
                             ok=ok))
        stray = [(i, s["prin"]) for i, s in enumerate(slots)
                 if s["prin"] and i not in forged]
        hacked = [(i, s["rawp"], s["targ"], s["gss"]) for i, s in enumerate(slots)
                  if (s["rawp"] or s["targ"] or s["gss"]) and i not in forged]
        gbg = [(i, s["gi"]) for i, s in enumerate(slots)
               if s["gi"] not in (0,) and s["gi"] != P.GROUP_INFO
               and not (0xFFFF800000000000 <= s["gi"] < 0xFFFFFFFF00000000)]
        print("[kcheck] %s: %d/%d slots have a non-zero cr_principal outside the"
              " forged set %s ; %d slots with a stray raw/targ/gss %s ;"
              " non-canonical group_info %s"
              % (v["tag"], len(stray), v["n"], stray[:4], len(hacked),
                 hacked[:4], gbg[:4]))
        bad += (1 if stray else 0) + (1 if hacked else 0)
    print("[kcheck] %d mismatches over %d vehicles"
          % (bad, len(data.get("vehicles", []))))
    json.dump(dict(rows=rows, bad=bad), open(path + ".kcore.json", "w"),
              indent=1)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

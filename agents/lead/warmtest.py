#!/usr/bin/env python3
"""warmtest: why do many pre-transport BINDs to the guard fail, and why does
the control socket die afterwards?"""
import os
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "10.0.3.50"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 2049
N = int(os.environ.get("WT_N", "512"))
os.environ.setdefault("TF_QUIET", "1")
os.environ.setdefault("TF_KC", "0")
sys.argv = [sys.argv[0], HOST, str(PORT), "endgame"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, "/home/lab/nfs2root/experiments")
import tf2_endgame2 as T   # noqa: E402
import zf_exploit3 as Z    # noqa: E402

CACHED, SLOTS = 100, 42


def bind_st(cx, sid):
    try:
        st, body, _f = cx.call(Z.compound(b"", [Z.p32(Z.OP_BIND_CONN) + sid
                                               + Z.p32(1) + Z.p32(0)]),
                               label="bind")
    except Exception as exc:                             # noqa: BLE001
        return ("EXC", repr(exc))
    ops = Z.walk(body)[1]
    return (st, None if not ops else ops[0][1])


def main():
    ch = T._new_chain()
    guard, _c, _r = ch.cn.create_session(CACHED, SLOTS, "guard0")
    print("[wt] guard %s" % guard.hex()[:12], flush=True)
    pre = T._s1_pre_conns(ch, N)
    print("[wt] connected %d" % len(pre), flush=True)
    ok = 0
    fails = []
    for i, c in enumerate(pre):
        st = bind_st(c, guard)
        if st == (Z.E_OK, None):
            ok += 1
        else:
            fails.append((i, st))
        if (i + 1) % 50 == 0:
            print("[wt] i=%d ok=%d last_fail=%r" % (i + 1, ok, fails[-1:]),
                  flush=True)
    print("[wt] warmed %d/%d fails=%d first=%r" %
          (ok, len(pre), len(fails), fails[:5]), flush=True)
    try:
        sid, c, r = ch.cn.create_session(CACHED, SLOTS, "after")
        print("[wt] control CREATE ok sid=%s" % sid.hex()[:12], flush=True)
    except Exception as exc:                             # noqa: BLE001
        print("[wt] control CREATE failed: %r" % (exc,), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

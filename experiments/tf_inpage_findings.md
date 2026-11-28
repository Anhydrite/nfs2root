# TF-2 — in-page address source, free/reclaim of a known chunk, and the
`same_creds()` remote gate

2026-11-28. Target `5.10.0-46-cloud-amd64` (5.10.262-1), nfsd in LXC
`10.0.3.50:2049`, export `/srv/nfs/shared`, inst-3 (1 vCPU), `VM_CPUS=1`.
Driver: `experiments/tf_inpage_probe.py` (new, self-contained; no existing file
modified). Logs/JSONL: `experiments/tf_inpage_b{1..10}.log|jsonl`.
Notation: **[M]** measured, **[M-n]** measured with n samples, **[MODEL]**
source/disassembly, **[SUPPOSED]** not measured.

---

## 0. Root cause of one blocker: OPEN is unusable in this container

`MODE=q3/q4` and every owner-name reclaim call `open_gate()`, which polls OPEN
until it stops answering `NFS4ERR_GRACE` (10013). On inst-3 it never does:
after a hard reset the container's nfsd logs

```
NFSD: Unable to initialize client recovery tracking! (-22)
NFSD: starting 90-second grace period (net f000015e)
```

and OPEN still answers **10013 at t = 34 s, 170 s and > 15 min**, with
`/proc/fs/nfsd/v4_end_grace` write returning **EIO** (i.e.
`nfsd4_force_end_grace()` refuses: `nn->grace_ended || !nn->client_tracking_active`,
`nfs4state.c:5932`). Restarting the nfsd thread pool (`echo 0/8 > threads`)
re-arms the 90 s grace and the outcome is identical. **[M-n=6]** (b1, b3, b4..b9;
`tf_inpage_b3.log` last records: `Abort('grace period did not end after 90 polls')`).
Consequence: **no OPEN owner name is available as a reclaim primitive on this
lab container**, so `q3q4` cannot run (it is recorded as `ok=false`).

**The replacement primitive** used everywhere below is `EXCHANGE_ID`'s client
owner name: `alloc_client()` → `xdr_netobj_dup(&clp->cl_name, ...)`
(`nfs4state.c:2114`) = `kmemdup(len)`, i.e. an attacker-chosen **exactly 64-byte
kmalloc-64 chunk**, and EXCHANGE_ID is **not** grace-gated. **[MODEL]** +
**[M-3]** (b9: two names byte-exact at their target addresses). Any end-game
step that says "OPEN owner name" can be read as "EXCHANGE_ID client owner name".

---

## 1. Q1 — the in-page window carries the successors' **absolute** cred pointers

Arm slot `t` through its mark-proven predecessor `w` (the two-store arm:
`corrupt_tag(4096)` then a 42-byte `tag[0]=0xFA`), replay `t`; the reply is a
**4096-byte** window whose origin is `t+0x47`. Inside that window every
successor slot of the *same* kmalloc-96 page sits at
`blob + 0x60*(off_j-off_t) - 0x47`, and `sl_cred.cr_group_info` (slot `+0x10`,
i.e. `blob+0x29` for the first successor) **is an absolute kmalloc-64 address**.

Geometry, measured, three clean boots (`b1`,`b2`,`b3`), two anchors each:

| anchor | successors | fields exact | slot bytes exact | canonical gi | identity-exact | page+1 in window | page+1 exact | 2 replays identical |
|---|---|---|---|---|---|---|---|---|
| `0x60` (slot 1) | 40 | **520/520** | **2880/2880** | **40/40** | **40/40** | 167 | **167/167** | yes (3/3) |
| `0x6C0` | 23 | **299/299** | **1656/1656** | **23/23** | **23/23** | 1799 | 1791..1799/1799 | yes (3/3) |

`identity-exact` = the gi pointer read from the blob points at a live
`group_info` whose `usage==1`, `ngroups==14` and whose 14 gids are exactly the
14 gids that slot's prime used (`ident.gids(idx)`), and whose `cr_uid` is
`4242+idx`. So the blob does not merely contain *plausible* pointers: each one
identifies its slot index uniquely (gid vector), with **no page+1 involved**.
The same result reproduces on every boot regardless of the slot-permutation
(see §2), and 40/40 pointers on the `0x60` anchor is the maximum reachable
(41 successors exist; one of them is the page's top object).

Extra, measured: **the window origin inside the RPC reply is `+80`**
(`24` RPC hdr `+12` compound `+44` SEQUENCE op; reply 4176 B). `calibrate()`
finds it as the argmax of the byte match against kcore: `shift=80`, exact
`2297/2297` (`q1_calib`, b1..b3). zf_exploit3's `full[:BLOB_LEN]` slice is
therefore shifted by 80 bytes — `do_replay()`'s blob is *not* the window
origin; my probe re-calibrates (`tf_inpage_probe.py:replay_raw/calibrate`).

**Verdict Q1: PROVED.** An absolute heap address (and every other cred field of
every successor) is obtained from the wire alone, without the next page.
`gi` is at `blob+0x29+0x60k` (`cr_uid` is at `blob+0x21+0x60k`); the KASLR
slide is *not* needed for these addresses (they are direct-map data pointers).

## 2. The page law: found again, with a correction

`alloc_session()` allocates the 42 slots in a tight `kzalloc(92)` loop
(`nfs4state.c:1861`), and `42*96 = 4032 < 4096`, so one 42-slot session fills
one kmalloc-96 page — but **the slot index is not the address order**:
`SLAB_FREELIST_RANDOM` shuffles a fresh slab, so `se_slots[i]` lands at a random
one of `page+{0,0x60,...,0xF60}`.

Measured (`slots` record, b1/b2/b3): `single_page=True`, offsets are exactly
the 42 multiples of `0x60`, `index_order_is_address_order=False`, and the
discovery graph agrees with the address map **42/42, bad=0** (each slot's
mark-proven successor is the slot at `off+0x60`; the top object yields the one
`vetoed` writer, as §2.3.1 of `STATUS.md` predicts). Consequence: every "slot k"
below is addressed by **page offset**, not slot index.

## 3. Q2 — top-slot geometry: no store ever leaves the page

Writer at `0xF00`, armed slot at `0xF60`. Copy length law (`maxresp_cached=100`):
store 1 (64-byte tag) copies **100 B** → `0xF47..0xFAA`; store 2 (42-byte tag)
copies **88 B** → `0xF47..0xF9E`. Both end *inside* the page: the first store
misses the page end by `0x1000-0xFAB = 0x55` bytes.

Measured (kcore diff before/after each store, [M-3]):
* b3: store 1 changes `0xF00..0xFAA` (page only), `page1_n=0`; store 2 changes
  `0xF00..0xF9E`, `page1_n=0`.
* b1/b2: the same in-page spans plus **9 stray bytes at page+1 offset 0x280 /
  0x880**, i.e. unrelated allocator churn, not the copy.
* after the two stores the armed slot reads `seqid=0x00532700`, `status=0xfa2a0000`,
  `datalen=4096`, `opcnt=1`, `flags=0x0e`, `gi=GROUP_INFO` (`q2_fields`) —
  exactly the replayable shape.

Replay of the top slot: blob 4096 B, of which the page+1 part is
`4096-0x59 = 0xFA7 (4007)` bytes; measured byte-exact **3911/3911** against
kcore page+1 (b3, `q2_window`), plus the 89-byte own-page tail exact
(`q2_calib 89/89`). The exact boundary offset inside the blob was not resolved
in this run (my `pend` used the writer offset; the equality is measured at
`blob+0xB9 = 0x1000-0xF47`), so the honest statement is: **≥3911 page+1 bytes,
byte-identical, from one replay of the top slot** [M-1].

**Verdict Q2: the "store 1 writes 0xAB bytes into page+1" expectation is
REFUTED** (max copy is 100 B and it ends at `0xFAB`), and the top-slot replay
does expose almost the whole next page [M-1]. The top-slot arm is therefore
*safe* — no live foreign object is ever touched by a store.

## 4. Q3/Q4 — free of a known address, and reclaim of that same address

Primitive (measured, [MODEL] `nfs4state.c:3148`): one `cachethis=0` SEQUENCE on
a slot whose `sl_cred.cr_group_info == G` runs
`nfsd4_store_cache_entry()` → `free_svc_cred()` → `put_group_info(G)` →
`kfree(G)`; the slot then holds an AUTH_NULL cred (`gi=0`), so the free cannot
repeat. The seqid of such a slot is OOB-clobbered, so the probe sweeps
candidates: a wrong value is an inert 10063, an *equal* value takes the inert
replay branch, only `sl_seqid+1` stores (`free_store`).

kcore scoring of a free: the chunk keeps its `group_info` image but gains the
hardened SLUB freepointer at **`G+0x20`** (`s->offset = ALIGN_DOWN(64/2,8)`,
`fs/slub.c:3719`), i.e. a non-canonical word, and the slot-page/slab counters
change. Measured on b9: after `free_store` on three slots,
`raw_after` shows `usage=0, ngroups=14, gid[0..5]` intact and
`0xa3e5dc266d987f8` at `+0x20` (`trip_close`).

Reclaim: the *next* kmalloc-64 allocation takes the chunk (LIFO, 1 vCPU ⇒ one
per-CPU freelist). Measured (b9, [M-1]): after freeing `P+0x80, P+0x40, P` in
**descending** address order, exactly three allocations were enough, in one
attempt each:

| # | allocation (wire) | chunk | kcore verdict |
|---|---|---|---|
| 1 | `SEQUENCE(sid, sl_seqid+1, cachethis=0)` on a **pre-connected** fresh socket | `P` | real `nfsd4_conn`: `cb = nfsd4_conn_lost`, `cn_session = sid` |
| 2 | `EXCHANGE_ID(<64-byte name1>)` | `P+0x40` | **64/64 bytes** = name1 |
| 3 | `EXCHANGE_ID(<64-byte name2>)` | `P+0x80` | **64/64 bytes** = name2 |

**Critical pre-condition, measured the hard way [M]:** the sockets must be
**connected before the frees**. A fresh TCP connection's own setup allocates
kmalloc-64 in the server and steals the freelist head (b6: after the frees, a
*fresh* socket per allocation → conn landed nowhere, `P_is_conn=false`,
`p40_eq=26`). With both sockets pre-connected (b9), the conn lands at `P` on
the **first** request (`conn_seqid=0x5`, status 0, 1 try). This is the "1
socket/1 request" answer to the parent's question, and the missing counter that
explains most historical LIFO misses.

The conn at `P`, verified from kcore (`trip_conn_refs`, b9):
`*P+0x10 = xp = 0xffff8e00431fc000`, `*P+0x18 = *P+0x20 = xp+0x1E0`
(**`self_link=true`**, i.e. `nx == pr == xp+0x1e0`), `*P+0x28 =
0xffffffffc0891e10 = nfsd4_conn_lost`, `*P+0x30 = sid`, and
`*(xp+0x1e0) = P+0x18` (the xprt's `xpt_users` really points at our chunk).
`xp` is a per-boot value (module/heap), so this is the reference value for the
boot and confirms the end-game's `u.cb`/`xpt_users` model from the live heap.

Closing the socket afterwards: `P` is freed (hardened freepointer at `+0x20`),
guest alive, `dmesg` 0 oops lines ⇒ the real `nfsd4_conn_lost` ran once and the
unregister/list path is clean (`trip_close`, b9).

**n=2 with the final harness: b9 hit, b10 missed — and the miss is
informative [M].** In b10 the three frees returned 0 on their first seqid
candidate and the three allocations also returned 0, yet kcore 50 ms later
still shows the *freed* `group_info` image at `P` (`usage=0`, gids intact,
freepointer at `+0x20`) and no name at `P+0x40`/`P+0x80`: nothing was ever
re-allocated from that page. That is SLUB's active-slab rule, not the exploit:
`kfree(p)` pushes `p` to `c->freelist` **only if `p`'s page is the CPU's
current slab**; otherwise `p` becomes the page's freelist head and the page must
be *re-activated*, which takes an unbounded number of same-cache allocations.
This is exactly the historical "LIFO after 8..126 OPENs" law of
`STATUS.md` §1.7 — measured here with 3 chunks of one page: **2/2 hit when the
page was active (b9), 0/3 when it was not (b10)**, and the wire gives no
warning either way. The gate (§5) is what makes this measurable: allocate,
probe `*(G+4)==ngroups && gids`, repeat.

Earlier failures were harness bugs, not allocator behaviour: stale seqid
bookkeeping (a replay of the writer's own success reply returns **0**, so the
sweep must never reuse `sl_seqid`; `free_store`/`sweep_store` now store
`sl_seqid+1`), `Client.call()` taking an op list vs `Transport.call()` taking a
compound body, and the fresh-socket head theft above.

## 5. Q5 — the remote gate: `same_creds()` → `groups_equal()` is a content oracle

`nfsd4_sequence()` → `check_slot_seqid()` (equal seqid ⇒ replay branch) →
`replay_matches_cache()` → `same_creds(&rqstp->rq_cred, &slot->sl_cred)`
(`nfs4state.c:2403`) which compares `is_gss_cred`, `cr_uid`, `cr_gid` and
`groups_equal()`; `groups_equal()` (`nfs4state.c:2374`) compares
`g1->ngroups` with `*(int *)(g2+4)` and then `g1->gid[i]` with
`*(int *)(g2+8+4*i)`.

So: forge `sl_cred.cr_group_info = G` (arm tag #2 with `put64(t,9,G)`), send a
replay with `AUTH_UNIX(uid,gid,gids)`; the wire answers
**11002 (nfserr_replay_cache)** iff uid, gid and the `4+4*len(gids)` bytes at
`G` all match, and **10076 (nfserr_seq_false_retry)** otherwise. Neither
outcome stores, so the probe is non-destructive
(`tf_inpage_probe.py:probe_oracle`). The negative control must change the
**request** cred, not the forged slot cred (v1 of the probe changed both and
therefore "proved" nothing; fixed in `probe_oracle(rq=...)`).

Controls against a *real* primed `group_info` (14 gids), n=2 boots × 5:

| control | expected | measured (b2, b3) |
|---|---|---|
| same uid/gid/14 gids | 11002 | **11002 (2/2)** |
| one gid of the vector changed | 10076 | **10076 (2/2)** |
| request uid +1 | 10076 | **10076 (2/2)** |
| request gid +1 | 10076 | **10076 (2/2)** |
| 7 gids instead of 14 (ngroups) | 10076 | **10076 (2/2)** |
| `AUTH_NULL` (ngroups 0) | 10076 | **10076 (2/2)** |

and on the *reclaimed* chunks (b9, gate vs kcore):

| probe | kcore | wire |
|---|---|---|
| name1 at `P+0x40` | 64/64 bytes | **11002** |
| name2 at `P+0x80` | 64/64 bytes | **11002** |
| name1's pattern at `P+0x80` (crossed) | false | **10076** |
| `P` (a real `nfsd4_conn`) | conn | **10076 for ngids 0/1/14** |

Why it is a *gate*: a 64-byte owner name we choose fills the compared window
exactly (`+4 = ngroups ≤ 14`, `+8..+0x40 = gids`), so one query verifies the
chunk byte-for-byte at `G`, with no kcore — this is
`owner_name()` / `probe_oracle()` and it is what validates a reclaim.

**It is blind for a `nfsd4_conn`** [M, b9]: the conn's `+4` is the high half of
`cn_persession.prev` (`0xffff....`), so no admissible `ngroups (0..14)` can
match and *every* query returns 10076. The gate also cannot read `G+0..+3`
(uid/gid come from the forged tag) and must keep `ngroups ≤ 14` (16 gids =
72 B ⇒ kmalloc-96, outside the target page). Nearest observable for a conn:
(i) the *destruction* observable — closing the socket must free `P` and leave
the guest alive (`trip_close`, works, but is negative information), and (ii)
the callback side-channel: `nfsd4_init_conn()` ends with
`nfsd4_probe_callback_sync()` (`nfs4state.c:1913`), so adding a conn makes nfsd
open a CB connection to the client's callback address — the only *positive*
wire event that a conn of ours exists, but it does not carry the address.

## 6. What this changes for the chain

* An absolute heap address is available **from one replay**, in-page, with n
  fields byte-exact — the "no address source" gap in `STATUS.md` §6 route 1 is
  closed for *data* pointers (gi) even though the slot page's own address is
  still not leaked.
* `free(known address)` (slot store) + `reclaim(known address)` (conn /
  EXCHANGE_ID name, sockets pre-connected) is a 3-chunk window on a triplet
  found **in the blob** (`gi_triplets`: 14 triplets in b6, 10+ in others, i.e.
  `P, P+0x40, P+0x80` all owned by this session), exact when the freed page is
  the CPU's active kmalloc-64 slab (b9) and delayed otherwise (b10) — the
  delay is the thing the gate must absorb.
* The reclaim gate no longer needs kcore for owner-name payloads; it is blind
  only for kernel-written chunks.
* A hard lab constraint: **OPEN never leaves the grace** on this container
  (`client_tracking` init fails with -22), so any design step that needs an OPEN
  must be re-expressed with `EXCHANGE_ID` owner names.

## 7. Reproduction

```
# guest, root, after a boot (grace is irrelevant for these modes)
cd /home/lab/nfs2root/experiments
sudo -n BOOT_ID=x1 TF_JSONL=$PWD/tf_inpage_x1.jsonl MODE=all  FILL=512 python3 ./tf_inpage_probe.py 10.0.3.50 2049
sudo -n BOOT_ID=x2 TF_JSONL=$PWD/tf_inpage_x2.jsonl MODE=trip FILL=512 python3 ./tf_inpage_probe.py 10.0.3.50 2049
```
Knobs: `MODE=q1|q2|q3|q4|q5|trip|all`, `ANCHOR` (page offset, default `0x60`),
`ANCHOR_ALT` (`0x6c0`), `TOP` (`0xf00`), `FILL`, `GUARD`, `SAC`, `OPEN_BUDGET`,
`CONNBLIND`, `KEEP`. kcore/kallsyms are opened **before** importing
`zf_exploit3` (its audit hook forbids them afterwards); they are used only to
score, never to decide.

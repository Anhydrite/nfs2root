# NFS2ROOT / CVE-2026-99362 — single authoritative status

2026-11-28. Target: Debian `5.10.0-46-cloud-amd64` (5.10.262-1), nfsd 8 threads, NFSv4.1/TCP/2049, no
RANDSTRUCT, SLUB + `SLAB_FREELIST_RANDOM`. Lab: `lab/lab.sh` (4-vCPU VM `inst-1`, 1-vCPU VM `inst-2`;
privileged LXC runs nfsd). Every claim carries evidence. **[M]** measured; **[ML]** measured with leak-only
decisions; **[MODEL]** disassembly/source/offline model; **[INF]** inference (not measured).

Two end-game drivers, different oracle classes: `chain_fable.py` reads `/proc/kcore` (page/chunk choice,
preflight, post state); `watch_agent.py` takes **only the KASLR slide** from outside, everything else from the
4096-byte OOB read. Only the latter is "one oracle value".

## 0. ROOT — remote-only, 2026-11-28 **[M]**

`experiments/tf2_endgame2.py` obtains **`uid=0 gid=0 CapEff=000001ffffffffff`** through the nfsd NFSv4.1 OOB
slot chain, with `TF_KC=0` (no `/proc/kcore`, no `/proc/kallsyms` decision) and the KASLR slide voted from the
wire (`tf2_slide.vote`, r3x3).  Trigger: `close(X)` → `svc_delete_xprt` → `call_xpt_users` →
`call_usermodehelper_exec_work` → `/bin/sh -c /srv/nfs/shared/x` (writes `/srv/nfs/shared/p` and `/tmp/p`).
Runs: **i34** remote-only ROOT in 11 s (slide `0x3ac00000`, 48 hits / second 16, slide victim 3 of 4);
**i33** ROOT with the same remote slide phase (slide = truth `0x3ac00000`, 12 hits); **i30** ROOT with the
slide forced from truth (chain reference).  Details: `tf2_endgame_findings.md` §9.  Two root causes fixed
there: the T chunk was a `cl_name` whose march-client alias made `EXCHANGE_ID` free it (now `cl_nii_domain`),
and a `group_info` cannot carry a payload because `svcauth_unix_accept()` calls `groups_sort()`.

## 1. WHAT IS PROVEN

### 1.1 Slot OOB geometry [M]
* Copy lands at `slot+0x47`, stride `0x60`; `payload[25+i] -> Succ+i` and **tag bias 7**: `tag[i] -> Succ+7+i`
  (`lifecycle_verity.py:14-16`, `zg_zero_oracle.py:30-33`).
* **Copy-length law**, `C = maxresp_cached - rq_auth_slack = 100`: `0` if `80+align4(T) <= C`; `44+align4(T)` if
  it fits; else `36+align4(T)`. Measured `T=0/20 -> 0`, `T=21 -> 68`, `T=42 -> 88`, `T=64 -> 100`
  (`lifecycle_verity.py:17-21`; `aimed_inst1_facts.log:4-8`). `T=21` changes 29 bytes, ends `Succ+0x2a`;
  `T=64` changes 67, ends `Succ+0x4a`.
* `sl_status` at `Succ+4` = `reply[29..32] = 00 00 (T & 0xff) tag[0]` (`lifecycle_verity.py:22-23`).
  `0x00002AFA` therefore needs **T=42..63 and tag[0]=0xFA**; exhaustive over `T=0..128` x 256 `tag[0]` finds
  exactly that (`lifecycle_verity.py:655-700`, runs clean).
* **Two-store arm** (only working form): `corrupt_tag(4096)` (T=64) then a 42-byte tag with `tag[0]=0xFA`.
  kcore after arm: `seqid=0x00532700 status=0xfa2a0000 datalen=4096 opcnt=1 flags=0x0e uid=gid=0xffffffff
  gi=0xfffffe0000000008`, `t[0:8]=0027530000002afa` (`tail_emp_arm.log:10-12`). Store 2 is 88 B: its tag ends
  at `Succ+0x30`, the padded copy at `Succ+0x3E`, so datalen/opcnt/flags at `+0x40..+0x46` survive store 1
  (`tail_emp_facts.log:41-46`; `lifecycle_verity.py:620-640`).
* **Read window** `[Succ+0x47, +4096)`: `DATALEN=4096` returns a **4096-byte** blob, reply 4176 B,
  `blob == kcore.read(t+0x47,4096)` byte-identical, **30/30** consecutive replays identical
  (`tail_emp_arm.log:15,29`; `lab/README.md:193-203`). Window = rest of slot page + next physical page; a
  `0xF60` anchor leaves the next page at blob offset **89** (`0x1000-(0xf60+0x47)=0x59`), confirmed by byte
  search (`tail_emp_arm.log:6,21`; `tail_emp_facts.log:58-62`). `0xDE0` exposes 3623 B of
  page+1 (473 B of slot page), `0x6C0` 1799 B of page+1 (2297 B of slot page, 23 records above)
  (`remote_final_corrected.py:44-52`).

### 1.2 Free path [M]/[MODEL]
* Forge tag leaves `gi=0`, `prin=G`: measured `gi=0x0 prin=G`, neighbour `+0x28 == G`, `+0x10 == 0`
  (`inst1-perm-free.log:11-12,15-16`).
* One op `DESTROY_SESSION` (no SEQUENCE in front) frees in that request's context (`watch_agent.py:371-376`).
  Measured reply 0, session gone, both targets carry a SLUB freepointer at `+0x20` (`inst1-perm-free.log:20-25`);
  240/240 OPENs accepted and each of the three freed chunks got an owner name
  (`inst2-reclaim.log:311-330`).
* Order: `nfsd4_put_session_locked` calls `nfsd4_del_conns` **first**, then walks `se_slots[]` in **ascending
  index** through `free_svc_cred` (`model_d2_singleton.py:42-50`, disassembly; `perm_inst1.py:673-681`).
  Measured ascending destination index == descending address == kfree order (`inst2-reclaim.log:311,330`;
  `chain_fable.log:45`).
* `cr_group_info` must stay 0: `put_group_info(GROUP_INFO)` writes the read-only IDT page -> `#PF` at
  `nfsd4_sequence_done+0xb4` (`lab/README.md:175-183`; `tail_emp_facts.log:1-20`).

### 1.3 Discovery and disarm [M]
* `mark` = `SEQUENCE(sl_seqid(w)+1, cachethis=1, slot=w, 21-byte tag)`: 10067, 68-byte copy,
  `Succ.sl_seqid := 0x00532700`; probe `SEQ(MARKSEQ)` = **10076** marked, **10063** clean. 42 marks + 1764
  probes in 0.1 s; **27/42** (index order) and **31/42** (descending address), all correct vs kcore
  (`aimed_inst1_marker.log:4-7,20`; `aimed_inst1_facts.log:6`).
* Mark ends at `Succ+0x2a`, before the kmalloc-96 freepointer at `+0x30`, so it is safe on a free successor
  (`zf_exploit4.py:37-39`).
* Arm-only discovery: 32/32 and 88/88 correct with a kcore veto, but **19/42** blind hits and 1 oops
  (`veh2_delve.log:4,17,51`).
* Disarm = 64-B tag `gi=0, uid=gid=0xFFFFFFFE, datalen=0, flags=0x0E`; measured all-zero + reply 0, 10/10
  (`veh2_delve.log:35`; `tail_emp_arm.log:30`). `T=42/tag[0]=0xFA` is the only replay_cache shape and is never
  destroy-safe, so arm and free paths cannot share a tag (`lifecycle_verity.py:655-676`).

### 1.4 Replay purity gate [M]
A replay is a pure read **iff** wire status is exactly `11002` (`0x00002AFA`, bytes `00 00 2a fa`); anything else
takes the store path (`free_svc_cred`). Measured: two-store replay -> 11002, 4096 B == kcore; single-store ->
**16634 (0x40FA)** and `put_group_info` ran (gi pointer changed) (`hard_wgi1.log:5-9`); with read-only
`GROUP_INFO` the same shape is a 25 s timeout + `#PF` (`hard_inst2.log:3-6`; `hard_oops_groupinfo.log:1-8`).

### 1.5 End-to-end root [M]
* `chain_fable.py` (kcore-assisted): **3/3 boots** -> proof `uid=0(root) gid=0(root) groups=0(root)`, `0` new
  dmesg lines, `0` suspicious; slides `0x22400000/0x1ae00000/0x2cc00000`; OPENs 10/5/3; sockets 62/56/1
  (`chain_fable.log:111-115`, `chain_fable_run2.log:113-121`, `chain_fable_run3.log:112-120`, JSON phase 4).
* `watch_agent.py` (leak-only decisions; slide is the only external value): `watch_agent_b2.log` -> 6 victims,
  winning anchor `0x6c0`, conn lands after **1** socket with singleton `xpt_users`, preflight 19/19 from the
  blob, proof root, **1.9 s** (`watch_agent_b2.log:1-2,68-109`). Reliability **n=1**: `b1` died in `refresh()`
  (code TypeError), `b3` failed the `kfree(G)` visibility gate (`watch_agent_b1.log:105-110`,
  `watch_agent_b3.log:50`); the other ten logs fail earlier at the page hunt.

### 1.6 KASLR slide from the leak alone [M]
* `slide3.py` pass-1 vote (4 hits, 3x, `[0xffffffff80000000,0xffffffffc0000000)`): **349 accepts / 349 correct**
  on the **1679** labelled windows (15 boots, 13 grooms, truth from kcore/kallsyms), Wilson lower 98.9%;
  shipped two-pass rule is 296/279 and its 17 false accepts are all module pointers
  (`slide3_report.json:226,494-498`, `slide3.py:30-38,1026-1030`). Cross-check **1191/1191 agree**
  (`slide3_report.json:226`). Per-groom p: G2 46.9%, G9 47.5%, G6 40.8%, G10 35.8%, worst G11 3.3%; best groom
  = 4 victims for 90%.
* Two independent **zero-oracle** hunts demand two agreeing windows: `remote_final.py` P1 accepted
  `0x8ec00000`, `0x95200000`, `0x81c00000` in its three-boot summary, exact kallsyms cross-check
  (`remote_final.py:38-46`; saved logs: `_run6.log:89-91`, `_run7.log:74-75`, `_run8.log:40-41`);
  `zf2_nyx.py` passed the same gate with `0x86800000` (`zf2_final.log:849-850`).

### 1.7 Reclaim law, vehicle, landing, keepalive, end-game model [M]/[MODEL]
* Freelist A->S->T **20/20** (split), 14/20 (one compound, 6 decode errors); A_delay (OPEN index)
  `1,1,1,1,21,24,31,38,39,40,40,41,48` = **1..48**; consecutive+ascending only **6/20** in split mode
  (`veh2_delve.log:39,43`). Earlier kcore runs: consecutive ascending, delays 12..128
  (`recl_slab-base-1.log:67`, `-2.log:68`, `-4.log:68`).
* Vehicle verification **10/10** from the leak alone (`zg_v1k10.log:17`); 3-forge + ONE one-op DESTROY
  **10/10**, exactly three chunks freed (`veh2_delve.log:22`).
* Conn landing: fresh socket -> `conn at G` after **1 socket**, `cb` = `nfsd4_conn_lost`, `nx==pr==xp+0x1e0`,
  singleton (`watch_agent_b2.log:78`); control: fresh socket on an existing session adds exactly 1 conn, 40/40
  (`veh2_delve.log:48`).
* Keepalive adds **no** conn: `n_conns_after==1` 40/40, conn bytes unchanged 40/40 (`veh2_delve.log:48`); the
  page around A is perturbed in 21/40, so a keepalive must never be used as page identity.
* End-game model: **143 checks, 0 failures** (`model_d2_singleton.py`, six teardown layouts incl. skip-bridge
  and real-link copy); `DEBUG_LIST` (every cold path is `printk; ud2`) modelled in `model_xptusers.py:1-33`.

## 2. WHAT IS NOT PROVEN / OPEN

### 2.1 Zero-oracle end-to-end — no
No run reaches root with every decision from the wire. `remote_final.py` passes slide and page hunts but stops at
the three-free: the vehicle's own slots are not visible in the leak, so a slot whose cred was never validly
installed makes `free_session_slots` kfree garbage (`kfree(0x0035000000010000)`) and nfsd wedges
(`remote_final.py:55-62`). `zf2_nyx.py` ends 1/3 gates (`zf2_final.log:851`); `fin_quill` chain aborts at the
slide gate (`fin_quill_chain_c3.log` last lines). `zf_exploit4.py` is the final implementation (356 offline
checks) but **has no live run/log**.

Page hunt = a run of >=3 consecutive live 14-gid `group_info`s *of the session* in the page after its slot page,
plus >=2 index-consistent base votes (`zf_exploit4.py:44-46`). Measured joint rates:

| platform / config | joint | n | evidence |
|---|---|---|---|
| inst-2, 1 vCPU (one pool), pre=48, 0xDE0 | **9.5%** instrument / **8.5%** leak-only | 200 | `basevote_audit.py` POOLED |
| inst-2, single run | 6.2% | 48 | `pd_nova_q1_1cpu.log:11` |
| inst-1, 4 vCPU, nothing pinned | **0%** (0/80; 0/262 historic) | 80 | `pd_nova_q1_inst1.json`; `fin_quill.py:8` |
| inst-1, client pinned only | 0% | 40 | `fin_quill_matrix.log:98` |
| inst-1, client + IRQs | 0% | 40 | `fin_quill_matrix.log:147` |
| inst-1, client + nfsd kthreads | **45.0%** wide (18/40) | 40 | `fin_quill_matrix.log:196` |
| inst-1, client+IRQs+nfsd+kworkers+ksoftirqd+mountd | 25.0% wide (10/40) | 40 | `fin_quill_matrix.log:49` |
| inst-1, nfsd kthreads only, client unpinned | 0% | 40 | `fin_quill_matrix.log:246` |
| inst-1, all pinned + warm-up | **45.0%** wide (36/80); 10.0% at 0xDE0 | 80 | `pd_nova_final.log:18` |
| **inst-1, fresh reset, exact historical instrument (fin_quill cfg c)** | **0%** (0/40) | 40 | `xvm_runs.log` |
| **cross-VM, client inst-3 (1 vCPU, own kernel) -> inst-4, unpinned** | **0%** (0/40) | 40 | `xvm_report.json` run4 |
| **cross-VM, nfsd kthreads pinned to the RX CPU** | **0%** (0/40) | 40 | `xvm_report.json` run5 |
| **cross-VM, whole server irq/thread set pinned to RX cpu0** | **0%** (0/40) | 40 | `xvm_report.json` run6 |
| **cross-VM, server = inst-1 pre-patch** | **0%** (0/40) | 40 | `xvm_runs.log` |
| **same-guest controls, same harness, same day (4 configs)** | **0%** (0/120) | 120 | `xvm_runs.log` |

"43-45%" = 45.0% twice measured + 43.3% fitted; the lever is the **server**: pinning the nfsd kthreads produces
it (cell c 45%, cell e 0%). A remote attacker cannot pin the server. The lever is also **not reproducible**: the
exact historical instrument on a fresh reset of the same clone gave 0/40 (`xvm_runs.log`), so 45% is a property of
that boot's kmalloc-64 state, not of the configuration.

The cross-VM harness (`xvm_rate.py` + `lab/xvm_drive.sh`) was run on 2026-11-28: the client is a **separate
kernel** (inst-3, 1 vCPU) reaching inst-4 (4 vCPU) over the real virtio path (slirp -> hostfwd -> socat ->
container). The page-hunt rate did not recover: **0/160 victims over four configurations (0/120 in the three clean
ones)**, against 0/262 in the historic same-guest unpinned baseline. RX was provably single-CPU (95 003/95 003,
95 701/95 701 and 93 725/93 725 net interrupts on one CPU) and pinning the server changed nothing. The 42
group_infos **are** one full kmalloc-64 slab page in 40/40 victims, but that page is 0.5-280 MB from the slot page
(delta median -50k..-110k pages), so the "page after the slot page" window is empty. The one-flow model of
`xvm_rate.py:10-16` is therefore falsified on this target **[M]**; the wide rate is a server-pinning artefact,
and a remote attacker cannot pin the server.

**Superseded (2026-11-28, TF-4).** That 0/160 was measured with `pre=48` and **no warm-up**, and often with
server pinning. Re-run on the same two 1 vCPU kernels with `warm=100` (`xvm_rate`, N=159): the page hunt
**survives** cross-VM — 84/159 (52.8 %) have the GI page exactly at slot-page+1, 32/159 (20.1 %) expose >=1 live GI
in the page+1 window, 14/159 (8.8 %) expose all 42, 13/159 (8.2 %) have a conn-shaped page+1, and the joint
(run>=3 + agreeing base vote) is 22/159 = 13.8 % [9.3-20.1] vs 19/120 = 15.8 % same-guest. The 0.5-280 MB delta
claim above does not reproduce under the warm groom. See §6 and `tf_findings.md` §2.

### 2.2 Reclaim — zero-oracle, resolved
* Split spray (>=64 OPENs/target, re-leak every 8, per-target verdict): **all-three 0/15**; A alone 7/15,
  A+S 1/15, S alone 1/15, none 6/15 (`zg_v2n15b.log:23`, `zg_v2n15b.json`).
* **Adaptive single-OPEN** (one OPEN per RPC, re-leak + verdict after each, advance only while the position reads
  *free*, budget 64 only on *foreign*): **all-three 15/15**, delay A = 55-65 OPENs, S/T = 1; owner-slot variant
  15/15 but more fragile (`zo2_v1b15.log`, `zo2_v1b15.json`, `zo2_v3n15.log`). This settles the open question:
  the 0/15 split result was the **batch shape** (`spray_batch=8`), not page identity.
* Owner-slot free of S and T (2-op `SEQUENCE+PUTFH`, `cachethis=0`, empty tag; A keeps the one-op DESTROY):
  **9/10** with A->S->T, no duplicate free, healthy guest; the failure is "forge A not leak-verified"
  (`zg_v3n10c.log:13`). It frees S and T in **separate RPCs**, so it does not use (and cannot rely on) the
  one-compound LIFO window.
* Oracle-assisted single-OPEN reclaim is proven (A,S,T each hold their layout after 1 OPEN,
  `watch_agent_b2.log:87-89`); the vehicle is **10/10** leak-verified (`zg_v1k10.log:17`).

### 2.3 The slide inside the chain — solved [M]

`fin_quill_chain_c3` aborted at P5 with "dedicated windows disagree: 0x25c00000, 0x3f200000". The log shows why:
victim 1 was accepted by **pass 2** (`_text=0xffffffffc0200000`, 24 hits, module pointers) and victim 14 by
**pass 1** (`_text=0xffffffffa6c00000`, 6 hits). slide3's audit resolves it: pass-1-only (4 hits, 3x, window
`[0xffffffff80000000,0xffffffffc0000000)`) is **349/349** on the 1679 labelled windows, while the shipped two-pass
rule is 296/279 and **all 17 false accepts are module pointers seen only by pass 2** (`slide3_report.json:282-283,
456`). Pass 1 cannot accept when the true slide is >= ~0x3c800000 (top 28 of 512 slots, 5.5% prior): a fail-closed
miss, never a wrong slide.

Fix, implemented in `slide_chain2.py` and driven by `slide_chain_drive2.sh INST N 64 64` (fresh boot per run):
* vote **pass 1 only** (`vote_slide(..., blind=False)`);
* a **fresh conn spray bound to the victim session** before its prime (64 `BIND_CONN` transports, closed after the
  window), instead of one 96-conn groom bound to the carrier before the hunt -- the adjN G6/G9 shape (40-56%
  pointer-bearing windows) vs 2/15 for the one-shot groom;
* stop at two accepted windows and require agreement (`Ballot.vote(..., agree=2)`).

| run | slide | truth `_text-KTEXT` | victims | accepts |
|---|---|---|---|---|
| inst-1 manual smoke | `0x37200000` | `0x37200000` | 13 | 2 |
| inst-3 (1 vCPU) #1 | `0x1e600000` | `0x1e600000` | 10 | 2 |
| inst-3 #2 | `0x22a00000` | `0x22a00000` | 12 | 2 |
| inst-3 #3 | `0x37a00000` | `0x37a00000` | 7 | 2 |
| inst-2 (1 vCPU) #1 | `0x33200000` | `0x33200000` | 16 | 2 |
| inst-1 #1 | `0x35600000` | `0x35600000` | 19 | 2 |
| inst-1 #2 | `0x16400000` | `0x16400000` | 9 | 2 |

**7/7 completed runs: two agreeing pass-1 windows, slide == kallsyms truth**, 1.4-9.3 s. The truth is read from
`/proc/kallsyms` *before* `zf_exploit3` installs its audit hook and never feeds a decision. The observed slides
span `0x16400000`-`0x37a00000`, all inside the pass-1 band.

**Discovery cost [M].** `arm_any` needs successor pairs and `zf_exploit3`'s discovery *marks* every slot; a 21-byte
mark writes 29-43 bytes at `Succ = slot+0x60` even when `Succ` belongs to another session. It is safe for a free
kmalloc-96 object (the write ends at `Succ+0x2A`, before the freepointer at `+0x30`) but not for a live foreign
object. Measured: a `general protection fault` in `cache_clean [sunrpc]` (`kworker`, inst-3 serial 176.16 s) with
`RBX=R13=0x00150000532700`, i.e. **MARKSEQ inside a live cache pointer**, and two guests panicked "Fatal exception
in interrupt" (`refill_obj_stock`, `fib_table_lookup`). The arm is gated by the mark; the mark is not. Three of the
nine hunt boots died this way (two guests, one SSH failure) -- guest deaths, not wrong slides.
**Resolved in §2.3.1**: on a saturated kmalloc-96 cache every 42-slot session fills one whole slab page, so a mark
can only reach the session's own slots or the page's unused 64-byte tail.

### 2.3.1 Non-destructive discovery (resolved 2026-11-28) [M]

**Page law.** `alloc_session()` (5.10 `nfs4state.c:1700-1708`) allocates the slots in a tight `kzalloc(92)` loop and
`42 * 96 = 4032 < 4096`, so on a kmalloc-96 cache with **no free object** a 42-slot `CREATE_SESSION` fills exactly
one fresh slab page: the slot addresses are `page + {0x00, 0x60, ..., 0xF60}` and the successor of the top slot is the
page's unused 64-byte tail. A 21-byte mark writes 68 B from `w+0x47`, i.e. at most `0xF60+0x47+68 = 0xFEA`: **no mark
can leave the writer's page** (`probe_vpage.py` measured slot offsets `0x0..0xf60`, `cross=0`). The only unsafe
successor is therefore a *live foreign kmalloc-96 object sharing that page*.

**How to obtain such a page remotely.** (1) `fill96(n)`: n filler sessions of 42 slots, never destroyed; 2048 fillers
leave `/proc/slabinfo` kmalloc-96 at `active == total` (0 free), every old partial page -- including pages that also
hold live sunrpc objects -- becomes full, so a later session cannot allocate there. 512 was enough after a fresh boot.
(2) A **guard** 42-slot session, kept alive, immediately before every victim session: it absorbs the transient
kmalloc-96 free object(s) created by the preceding RPCs. (3) A **sacrifice** session: `CREATE_SESSION(42)` + one-op
`DESTROY` right before the victim; its never-primed slots were kzalloc'd, so `free_svc_cred()` is all-NULL (safe), and
it leaves a whole kmalloc-96 page free for the victim to fill.

**Layout oracle** (`probe_vpage.py`, `/proc/kcore`; lab instrument, never used by the exploit; `inuse == nv` means every
other object in the victim's page is free):

| regime | victims | safe pages |
|---|---|---|
| reference (no fill, no guard/sacrifice) | 3 | **0/3** (nsp 2-4; `inuse=42` but only 3-36 slots are the victim's) |
| sacrifice only, 64 conns/victim | 8 | 7/8 (one page shared with 3 live foreign objects) |
| guard + sacrifice, 64 conns/victim | 8 | **8/8** (`nsp=1`, `V=42`, `inuse=42/42`, `free=0`) |
| saturated fill, no conns | 3 | **3/3** (`V=42`, `inuse=42/42`) |

**Second bug found while measuring.** The disarm's OOB copy leaves `Succ.sl_seqid = 0`, and `zf_exploit3`'s `resync`
stored that copied value; the next store on that slot then sent `seqid 0 == sl_seqid`, nfsd took the replay branch,
answered 10076 and **stored nothing**. With a clean page this made ~40% of the writers dead pairs (25 pairs/victim,
115 stale vetoes over 8 victims). `zf_exploit5.discover_pair` stores `0 + 1` instead: 41 pairs/victim, 0 stale vetoes,
and exactly **1.15 tails/victim** (the top-of-page writer, as the page law predicts).

**Boot evidence** (`slide_chain_drive3.sh`; truth from kallsyms read before the import; "alive_clean" = SSH + no dmesg
oops + no serial fault):

| build | boots | correct slide | alive_clean |
|---|---|---|---|
| fill 512 + guard + sacrifice | 4 | 4/4 | 4/4 (11-20 s, 25-31 victims, 0 marked filler/guard slot) |
| fill 2048 + guard + sacrifice | 3 | 3/3 | 3/3 (16-23 s) |
| fill 512 + sacrifice, no guard | 3 | 3/3 | 3/3 |
| reference (no fill/guard/sacrifice + zf_exploit3 discovery) | 3 | **0/3** | **0/3**: dmesg 3 oops lines + nfsd timeout; timeout; serial `RIP __seccomp_filter+0x6f`, `CR2 fffffe0000000008` (GROUP_INFO), "Fixing recursive fault but reboot is needed!" |

In one process after the hunt, P1 gets 41 pairs and a 42-slot vehicle 18 disjoint pairs (16 slots gives a marginal 3-4
pairs because its page has 26 free objects), with no dmesg line. Code: `zf_exploit5.py` (`SafeChain`:
fill/guard/sacrifice/corrected discovery), `slide_chain3.py` (`mode=hunt|full|p1`), `slide_chain_drive3.sh`,
`probe_vpage.py`.

### 2.4 Why co-localisation cannot be forced [M]

The zero-oracle chain needs the page after the slot page to hold the session's own group_infos **and** at least one
pointer-bearing object (a conn), because the OOB window is exactly one page past the slot page. Four measured facts
close the "groom the allocator" route:

1. **The window cannot be widened.** `nfsd4_replay_cache_entry()` reserves `slot->sl_datalen` through
   `xdr_reserve_space()`; `xdr_get_next_encode_buffer()` (`net/sunrpc/xdr.c`, 5.10) rejects any single reserve larger
   than `PAGE_SIZE`: `if (nbytes > PAGE_SIZE) goto out_overflow`. 4096 is a **hard cap**, not a tuning choice.
   Measured (`probe_bigwin.py`): arming with `datalen=16384` succeeds in kcore (datalen 16384, status `0xfa2a0000`,
   replayable), but the replay fails: `xdr_reserve_space` returns NULL, `nfsd4_replay_cache_entry()` returns
   `nfserr_serverfault`, the compound status is no longer `replay_cache`, so `nfsd4_sequence_done()` takes the store
   path -> `free_svc_cred(GROUP_INFO)` -> `#PF`. dmesg RIP `nfsd4_sequence_done+0xb4`, CR2 `fffffe0000000008`; the
   client times out. Same fatal shape as the one-store arm.
2. **free_area[0] is already empty, and that does not help.** After a 256 MB page-cache burn, `/proc/pagetypeinfo`
   shows 3 order-0 Unmovable pages and ~35 order-0 pages in total, yet allocations stay scattered.
3. **Consecutive order-0 allocations in the server context are not adjacent.** `probe_adj2.py` creates 84-slot
   sessions at a kmalloc-96 slab boundary, so one CREATE_SESSION needs two fresh slab pages back to back with no RPC
   in between. Measured page deltas: 12340; 100643; 1342+115258; 8916+100617+**1**; 1730; 100424 -- **0/6 with +1**,
   one incidental +1 pair. The same probe with the whole guest pinned to CPU 0 (fin_quill `pin --cfg d`, client
   `taskset -c 0`) gives 110238; 2482+2176; 105; 112835; 9524 -- still **0/5 with +1**, so CPU migration is not the
   cause. The deltas are bimodal: a few thousand pages (same zone) or ~100k pages (the 4 GiB guest has a PCI hole,
   so the direct map has a ZONE_DMA32 and a ZONE_NORMAL PT_LOAD, and the two slab pages alternately come from each
   zone's per-CPU pcp). The per-CPU page lists hold scattered pages and are continuously refed at the head by
   one-page frees (skb data). The ascending "carve" regime that `adj_groom.py` models is not what this kernel does.
4. `probe_carve.py` (256 MB burn + 300-700 sessions, alignment on both caches) never produced
   `gi_page - slot_page == +1` either (deltas 9, 26, 14737, 91747), although the other half works: with kmalloc-64
   aligned, all 42 GIs do land on one fresh page (`gp=1, best=42`).

So co-localisation is not a grooming budget question on this target: the allocator, not the groom, decides, and the
observed law is "tens to thousands of pages apart".

### 2.5 Lab-instrument gotcha (kcore physmap)

The direct-map base is KASLR-randomised **per boot** (`0xffff94eb00000000` and `0xffff8dab00000000` were both seen),
and `/proc/kcore` may present it as three PT_LOADs plus a ~128 GiB vmemmap reservation. `perm_inst1.scan()` picks
"the largest PT_LOAD <= 8 GiB and scans its first 512 MB"; after some boots that segment is empty and every
`find_session()` silently fails (measured: `probe_fresh.py`/`probe_adj.py` report "no valid session object").
`probe_carve.dm_find_session()` / `probe_bigwin.find_session()` scan every direct-map PT_LOAD with pointer
validation instead. Use those when a script reports "session not found".

### 2.6 Preconditions (fail-closed)
* mountd must **not** run `--manage-gids`: with it `cr_group_info` is the per-uid `unix_gid` entry, 8 bytes
  (kmalloc-8), and the 14-gid recipe fails (`lab/README.md:204-215`). Without it: 24/24 pointers `ngroups=14`,
  64-byte aligned, one kmalloc-64 page (`lab/README.md:216-223`).
* 90 s lease/grace: nfsd starts with a 90 s grace that cannot be ended early (`lab/README.md:77-81`); armed
  slots must be renewed **by replay** every <=50-60 s, never by a store (`zf2_nyx.py:21-25`;
  `tail_emp_arm.log:30,32`). Expiry -> `free_session` -> `free_svc_cred(GROUP_INFO)` -> `#PF` **[INF]** from the
  measured store-path `#PF` (`tail_emp_facts.log:1-20`).

## 3. FINAL ARCHITECTURE (one page)

| phase | shape (wire) | gate before the next phase |
|---|---|---|
| P0 | `EXCHANGE_ID` -> carrier `CREATE_SESSION(maxresp_cached=100, maxreqs=4)` -> `RECLAIM_COMPLETE` -> `LOOKUP/OPEN/GETFH` export | grace over; OPEN accepted |
| P1 | victim `CREATE_SESSION(maxreqs=42)`; 42 x `SEQUENCE(cachethis=0, slot=i, AUTH_UNIX uid=4242+i, 14 gids, unique gid_base)` | 42 primed, no OOB copy |
| P2 | mark 21 B (`cachethis=1`) + probe; disarm + re-prime | every candidate has a proven successor or is skipped |
| P3 | two-store arm via predecessor `w`: `corrupt_tag(4096)` then 42-B `tag[0]=0xFA`; read armed record back | `sl_status==11002`, datalen 4096, flags 0x0E |
| P4 | replay `SEQUENCE(sl_seqid, cachethis=1, AUTH_NULL)` -> 4096 B; vote base (>=2 index-consistent pairings, >=2 records, 0x60 J-grid); page hunt -> A,S,T ascending consecutive own GIs | base voted before **any** free; >=3-run found |
| P5 | free A (one-op DESTROY of a spare vehicle, gi=0); fresh socket X `EXCHANGE_ID + CREATE_SESSION(maxreqs=1)` | conn at A, `nx==pr==xp+0x1e0` singleton |
| P6 | free T,S,A descending in ONE one-op DESTROY (3 forged slots) or owner slots for S,T; reclaim with 64-B OPEN owner names (LIFO A,S,T), re-leak + repair | A,S,T each hold their layout; never kfree twice; `ours_live` only |
| P7 | preflight 19 fields **from the blob**; `close(fd X)` only | singleton; A.callback=CUMH; S/T strings exact |

Abort discipline: disarm everything armed; park fd X (forked keeper) instead of closing once A is freed (a freed
A is a `DEBUG_LIST` `ud2` on close) (`watch_agent.py:371-376`; `model_d2_singleton.py`).

**Constants**: slot stride `0x60`, 42/page; `SL_CRED 0x08`, `SL_DATALEN 0x40`, `SL_OPCNT 0x44`, `SL_FLAGS 0x46`,
`SL_DATA 0x47` (`SPEC2.md:197-199`). conn `0x40`, 64/page: `cn_persession 0x00/0x08`, `cn_xprt 0x10`,
`u.next 0x18`, `u.prev 0x20`, `u.cb 0x28`, `cn_session 0x30`, `cn_flags 0x38` (`chain_fable.py:31-38`).
`xpt_users 0x1e0`, `se_conns 0x98` (`model_d2_singleton.py:42-44`). `GROUP_INFO 0xfffffe0000000008`
(`lab/README.md:175-183`). `MARKSEQ 0x00532700`; `FLAG_ARMED 0x0E`; replay `11002 = 00 00 2a fa`; statuses 10067,
10076, 10063 (`aimed_inst1.py:40-44`), 10013 (`zf2_nyx.py:18-20`). Anchors: `0x6C0` preferred (23 records,
1799 B page+1), `0xDE0` (4 records, 3623 B); `0xF60` (0 records, 89 B) and `0xF00` (1 record) refused
(`remote_final_corrected.py:44-56`). Mark 21 B -> 68 B ends `Succ+0x2A`; arm store 1 (100 B) ends `Succ+0x4A`,
store 2 (88 B) ends `Succ+0x3E`; tag bias 7; `NFSD4_MAX_TAGLEN=128`, forgeable stride `C<=160` (kmalloc-96/128
only) (`lab/README.md:133-140`).
`call_usermodehelper_exec_work` +0x9cdc0, `"/bin/sh"` +0x10753d1 (`SPEC2.md:213`).

**Knobs**: warm 100 sessions; pre-spray 48 x 42 slots (2016 GIs); 42 slots per victim; anchor 0x6C0/0xDE0; OPEN
budget 64 (batch 8); conn attempts 62; 8 threads -> temp-conn cap 220; renew <=50 s; armed budget 60 s
(`zf_exploit4.py --params`).

## 4. REPRODUCTION

Lab: `./lab/lab.sh up` (image + kernel + debootstrap, minutes), then `status`, `oracle`, `reset`, `shell`,
`stop`, `destroy` (`lab/README.md:46-60`). Each `run` hard-resets the VM and waits the ~90 s grace (~2 min/run);
`KEEP=1` keeps a dirty guest (`lab/README.md:72-81`). 14-gid path: `RPCMOUNTDOPTS=""` in the container's
`/etc/default/nfs-kernel-server` + `systemctl restart nfs-mountd`, wait 30-35 s (`lab/README.md:298-310`);
`NFSD_THREADS=256` for wide conn sprays (`lab/README.md:295`).

Current best scripts (one-line roles):
* `chain_fable.py` — kcore-assisted E2E end-game, proven 3/3.
* `watch_agent.py` — leak-only-decision E2E (`survey/leak/run`), 1.9 s root (b2).
* `slide3.py` — hardened pass-1 vote + evaluator (349/349); `slide2.py` is the vote engine; `slide_audit.py`,
  `slide_remote_validate.py` offline audits.
* `basevote_audit.py` — base-vote audit, negative controls, corrected rates; `lifecycle_verity.py` — per-slot
  lifecycle/tag/store-length model; `model_d2_singleton.py` (143 checks) + `model_xptusers.py` — end-game models.
* `hard_inst2.py` — single-store/oops, owner-slot free, conn landing, mid-page vote; `veh2_delve.py` — M1..M5.
* `zg_zero_oracle.py` — zero-oracle gates V1/V2/V3; `pr_sable.py`, `pd_nova.py`, `rate_kestrel.py` — page-hunt
  rates; `fin_quill.py` — pinning ladder + chain.
* `xvm_rate.py` + `lab/xvm_drive.sh` — cross-VM page-hunt harness: first run 2026-11-28 gave 0/160
  (`xvm_report.json`, `xvm_runs.log`, pre=48 no warm), **superseded** by the warm=100 N=159 run at 13.8 % joint
  (`tf_e2e_runs/xvm_cross.json`); `lab/xvm_drive.sh` drives client inst-3 -> server inst-4.
* `probe_bigwin.py` — arm/replay with an arbitrary `sl_datalen` (proves the 4096 hard cap; datalen=16384 -> `#PF`).
* `probe_carve.py` — page-cache burn + session drain + dual-cache alignment, measures
  `gi_page - slot_page` with kcore (0 hits; also the robust `dm_find_session` physmap scan).
* `probe_adj2.py` — 84-slot sessions at a kmalloc-96 boundary: the pure "two consecutive order-0 pops" delta
  (0/6 with +1).
* `zf_exploit5.py` — `zf_exploit3` + non-destructive discovery: `fill96` saturation, guard + sacrifice before every
  victim session, and the corrected successor seqid (41 pairs/victim instead of 25). `slide_chain3.py` +
  `slide_chain_drive3.sh` drive it (`mode=hunt|full|p1`); `probe_vpage.py` is the kcore layout oracle
  (`inuse == nv` per victim page). Evidence: `slide_chain3_inst{1,2,4}.jsonl`, §2.3.1.
* `zf_exploit4.py` — final zero-oracle implementation (356 offline checks, `--plan/--params`), no live run;
  `remote_final.py` — zero-oracle slide + page hunt on inst-1 (slide passes, page/chain fails); `zf2_nyx.py` —
  arm-only, 1/3.

Superseded: `nfs2root_final.py` + `nfs2root_poc.py` (dev build, now `experiments/legacy/`), `chain2.py` (spec),
`chain_leak.py`/`free_chain.py`/`remote_chain.py`/`remote_final_corrected.py` (earlier designs, no zero-oracle
success), `zf_exploit.py` -> `zf_exploit2.py` -> `zf_exploit3.py` (superseded by 4), `zf_solo.py`,
`probe_free_gi.py` (leaked-GI free crashed `__kmalloc`, unresolved). Dead routes: page recycling
(`lab/README.md:246-252`), batch alignment (`:150-156`), kmalloc-192 neighbour (`:141-149`), allocator
carve/drain (§2.4), window widening (§2.4.1); README's 3840-byte window (`README.md:28-32`; it is 4096) and
"missing piece = blind conn leak" (`README.md:99-102`; page adjacency is the gap).

## 5. CONSENSUS / CONFLICT

| fact | versions found | verdict | evidence |
|---|---|---|---|
| replay constant | 10002 (`chain_leak.py:161`) vs 11002 | **11002 / 0x2AFA**; 10002 has no name and is fatal | `hard_one.log:23-24`, `tail_emp_arm.log:15`, `hard_inst2.log:3-6` |
| one-store arm | "one 64-B tag is enough" vs impossible | **impossible**: 0/6 arms get all fields, status always `0xfa400000`; status needs T=42..63, datalen needs T>=58; two-store control 2/2 | `hard_one.log:17-25`; `lifecycle_verity.py:655-676` |
| discovery | mark-then-arm 27/42,31/42 vs arm-only 32/32,88/88 | **mark-then-arm on a page you own**; arm-only works but blind hit 19/42 and one oops; a mark on a foreign kmalloc-96 object can kill the guest. **Resolved (§2.3.1)**: saturated cache + guard + sacrifice => 8/8 victim pages contain only their own slots, 10/10 hardened boots clean vs 0/3 reference boots | `aimed_inst1_marker.log:7,20`, `veh2_delve.log:4,17,51`, `zf2_nyx.py:10-17`; `probe_vpage.py`; `slide_chain3_inst{1,2,4}.jsonl` |
| 22.5% rate | "the rate" vs per-run 15.0/26.7/28.3 | **22.5% = pooled run3 (45/200)**, a page-hunt prerequisite, not the joint; joint 9.5% instrument / 8.5% leak-only | `basevote_audit.py` POOLED; `rate_kestrel_q1p48{f,c,d}.log:26,66,13` |
| base vote | kcore `vote_feasible` vs leak-only vote | **only the leak vote counts**; kcore one is an identity; a whole-page shift passes every geometric check, so >=2 distinct records/index-consistent pairings are mandatory: 489 arms, 39 accepted, **0 false accepts** | `basevote_audit.py:1-20` + negative-control output |
| OOB window | ~3840 (`README.md:28-32`) vs 4096 | **4096**, and it is a **hard cap**: `xdr_get_next_encode_buffer()` rejects any single reserve > `PAGE_SIZE`, so `sl_datalen>4096` -> `xdr_reserve_space` NULL -> `nfserr_serverfault` -> store path -> `#PF` | `lab/README.md:193-203`, `tail_emp_arm.log:15`; `probe_bigwin.py`; dmesg RIP `nfsd4_sequence_done+0xb4` |
| 45% pinning config | "d = 45%" (`fin_quill.py:11`) vs rerun 25% vs fresh reset 0% | **45% needs client + nfsd kthreads, and is a per-boot kmalloc-64 property, not a config**: cell d 25%, exact historical instrument on a fresh reset **0/40**, cross-VM 0/160 | `fin_quill_matrix.log:49,196`; `pd_nova_final.log:18`; `xvm_runs.log`; `xvm_report.json` |
| end-game oracle class | "one oracle (slide)" for chain_fable | chain_fable consumes **kcore**; only `watch_agent` is slide-only | `chain_fable.py:4-24`, `watch_agent.py:3-11` |

## 6. WHAT REMAINS

**Verdict after the 2026-11-28 phase.** Every component of the chain is proven and the zero-oracle reclaim, the
vehicle, the slide vote and the conn landing are all measured at 9-15/15 or 349/349. The one thing that is not
available is an **absolute address from the wire**, and it fails for a structural reason, not for lack of grooming:
the OOB window is hard-capped at one page past the slot page (§2.4.1) and consecutive order-0 allocations in the
server context come out tens to thousands of pages apart even inside a single request (§2.4.3). On this target,
`chain_fable.py` (kcore) and `watch_agent.py` (slide only) remain the two end-to-end proofs; a **remote-only** run
would need a different address source.

Open routes, in decreasing order of promise:

1. **An address source that does not need the next page.** The leak already exposes 0x59 bytes of the slot page
   itself (`t+0x47..page end` = t's `sl_data`). If any of the 42 primed slots can be made to cache a *reply* whose
   bytes contain a kernel pointer (instead of a replay of t), the pointer has to be in the slot page. The measured
   obstacle is that `nfsd4_store_cache_entry()` copies the *reply body*, not pointers; the `sl_cred` pointer is the
   only pointer-bearing field and it is at `+0x08`, before the window. Untested: a two-op compound whose cached
   reply embeds a stateid/handle (test `cachethis=1` with `LOOKUP/GETFH/READ`).
2. ~~**Non-destructive discovery**~~ -- **done** (§2.3.1). A saturated kmalloc-96 cache plus a guard and a
   sacrifice session gives the victim a slab page that holds only its own 42 slots; marks then write only into the
   session (or the page's 64-byte tail). Measured 8/8 safe pages and 10/10 clean boots (vs 0/3 reference boots).
3. **A different physical layout primitive**: `se_slots[]` is 42 separate kmalloc-96 objects; a 128-byte slot
   (`maxresp_cached>100`, kmalloc-128, 32/page) changes the stride and the window arithmetic but not the page
   adjacency law, so it is not expected to help.

**Done in this phase**: dedicated zero-oracle slide hunt (§2.3, 7/7 completed runs, two agreeing pass-1 windows);
**non-destructive discovery** (§2.3.1, page law + fill/guard/sacrifice + seqid fix, 8/8 safe victim pages, 10/10
clean hardened boots vs 0/3 reference); the OOB window is hard-capped at `PAGE_SIZE` (§2.4.1, live `#PF` at
`datalen=16384`); consecutive order-0 allocations are never adjacent (§2.4.3: 0/6 unpinned, 0/5 pinned); the old
cross-VM page hunt 0/160 (pre=48, no warm) is **superseded** by the warm=100 N=159 measurement below; the 45%
pinning rate is a per-boot lottery (§2.1); adaptive single-OPEN reclaim 15/15 (`zo2_v1b15.log`).

**Task-force close-out (2026-11-28, six axes).** The missing address source was found and measured: the OOB
replay leaks 0x59 bytes of the *slot page* itself, and the successor `cr_group_info` records in it are absolute
heap pointers — 40/40 identity-exact against kcore over 3 boots (0x60 anchor; 23/23 at 0x6C0), with the real
window starting at reply offset 80 (`experiments/tf_inpage_findings.md`, `tf_findings.md` §1.1). Freeing a known
`cr_principal` and reclaiming it with three `EXCHANGE_ID` owner names (kmalloc-64, not gated by grace) gives
`conn@P`, `name@P+0x40`, `name@P+0x80`, verified in kcore (§1.2), and the `same_creds → groups_equal` oracle
returns 11002/10076 in live runs (§1.4). The callback end-game that turns `conn@P` into `call_usermodehelper_exec_work`
is designed and model-checked (2368 assertions, `tf_callback_findings.md` §), but has **never been reached live**.

The page+1 co-localisation itself **survives cross-VM** under the same 1 vCPU harness (xvm_rate, pre=48,
warm=100): 32/159 victims (20.1 %) expose >=1 live GI in page+1, 14/159 (8.8 %) expose all 42, 13/159 (8.2 %)
have a conn-shaped page+1, and the joint (run>=3 + agreeing base vote) is 22/159 = 13.8 % [9.3-20.1] cross-VM vs
19/120 = 15.8 % [10.4-23.4] same-guest and 9.5 % single-VM (N=200). The older 0/160 came from a pre=48 harness
without warm-up and is retired; `vote2_w` is a win_base vote, not the KASLR slide. What still blocks remote-only
root is the **KASLR slide**, not the address or the adjacency: across 83 documented dedicated page+1 victims
(23 same-guest TF-2b + 60 cross-VM E2E), exactly **one** window carried kernel-text words (`e2e_01`:
`_text=0xffffffff99a00000`, hits=14, truth `0x18a00000` — exact); the other 82 had `page1_bytes` 89..2297 but
0 text words (heap pointers only), and on d2 kcore confirmed the absence (`blob_page1_eq=1`,
`page1_text_words=0`). That is 1.2 % [0.2-6.5], incompatible with `slide_agree=2` over 10 victims. Cross-VM E2E
therefore ends **0/6 root**, always at P5, and 5/6 attempts panic the server VM (destructive disarm) — the harness
is not reusable as-is. The live TF-6 end-game (instrument slide) now reaches step 8/9 and stops at **G-LOCALITY**:
after `kfree(P)`, 64 then 256 kmalloc-64 allocations never reach P, and an interleaved `SEQUENCE` runs
`alloc_conn()/free_conn()` and steals P (`tf_live_findings.md`). Correction #1: free P with a `DESTROY_SESSION`
vehicle (no `alloc_conn`), then create the conn with `SEQUENCE(AUTH_NULL)`; fatal march (budget >=256), retry
`vehicle_verify`, `len(bad)==0`. Next: widen the dedicated victim budget to 50-100 (or a validated single-window
vote), then apply correction #1, then P1->P4 (page hunt 13.8 %, three-free, landing). See `tf_findings.md` §5 and
`tf_e2e_findings.md` §5.

**TF-2 (2026-11-28 22:00-22:15): the slide is solved by the groom, the chain reaches P4.**
The dedicated-slide window rate is a property of the groom, not of the transport: with `WARM=48 NCONN=48
PRE=1 FILL=256 PRIME=null ARM_OT=0xF00` (4007-byte page+1 window; the page is a `struct socket/sock`
holding `tcp_prot` and a second constant `.text` pointer), TF-D measured **53/86 accepted and exact votes
(61.6 % [51.1-71.2]), 0 false** across four runs on inst-4 (13/20 in the first; truth `_text=0xffffffffb7400000`, slide `0x36400000`), and TF-A's
4-boot synthetic negative control (4800 windows) had **0 accepts**. TF-A's shipped rule is **r3x3** (>=3 hits,
best >= 3x second): **0 false accepts / 6167 non-slide windows** (371 real slab pages), 10/10 exact, p=10/61=16.4 %
per dedicated window (26 victims for 99 % of one vote, 38 for two). On inst-3 TF-C passed P5 on **10/10 attempts**
(2-3 accepted windows, slide `0x25a00000`), verified after the fact against `_text=0xffffffffa6a00000`.
The chain harness (non-destructive SafeChain + big-endian XDR + real `OP_RECLAIM_COMPLETE` + seqid fix +
`len(bad)==0`) passes P0/P5/P1/P2/P3 and reaches P4 in the `--until p4` campaign (8/10 attempts, retry recovers,
**0 panics**). In the `--until p8` preflights P4 is the current gate: the page hunt is a ~13.8 % draw and the
64-conn groom exhausts the harness's 220-conn temp budget after ~3 victims, so the retry needs a conn-budget fix. Next: P6-P8 (`--until p8 --trigger`:
free the conn, 3 `EXCHANGE_ID` names, `close(X)`, callback), then the final cross-VM run. See `tf_findings.md` §6,
`tf2_page1_findings.md`, `tf2_chain_findings.md`.

**Slide variance (TF-2, TF-A final).** The per-window rate is heap-state dominated: TF-A's pooled corpus is
17/116 = 14.7 % [9.4-22.2] with 17/17 exact, but a 48-victim multi-boot run (`null_conn48`, anchor 0xF60) gave
only 3/48 = 6.3 %, while TF-D's inst-4 corpus gave 53/86 = 61.6 %. The shipped rule is r3x3 (0 false accepts /
6167 non-slide windows; p=0.164/window in TF-A's pooled corpus) and the 2-window path may use r2x2 because two
false accepts would have to agree. For the E2E use 40-60 victims + slide_agree=2 + retry; the chain harness
already passes P5 10/10 on inst-3.

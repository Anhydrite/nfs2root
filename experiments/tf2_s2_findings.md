# S2 — post-slide endgame reliability (inst-3, remote-only first)

All numbers below are measured on **inst-3** (`lab@127.0.0.1:2225`), 1 vCPU,
host load 40–75, one `loadvm base` per attempt (TF_RESTORE=1).  Nothing here
uses /proc/kcore or /proc/kallsyms in a decision; `TF_KC=1` runs are
instrumentation only and are labelled “instrumented”.

## 1. The headline: the i55-style “post_gate ok, trigger false” is a WRONG CALLBACK ADDRESS

`experiments/tf2_i55.log` + `tf2_dmesg_i55.txt` (shell payload, forced slide
`0x3ac00000`, every stage up to `post_gate` ok, no proof, no shell):

* the payload record carries `cb = 0xffffffffbbc9cdc0` = `KTEXT+0x3ac00000+CUMH_OFF`;
* i55's own oops gives the true slide twice, without kallsyms:
  `R11 = 0xffffffffbd0c9ce8` in `kmem_cache_free_bulk`, and R11 is always
  `slide + 0x826c9ce8` (cross-checked on `s2base_2`, whose slide is known from
  kallsyms: `0xa76c9ce8 - 0x826c9ce8 = 0x25000000`).  So i55's slide was
  **0x3aa00000**, i.e. the forced constant was 2 MiB out and the cb landed
  inside the image (NX) → oops, no helper.
* the oops printed in the file (`nfsd4_conn_lost` → `__list_del_entry_valid`,
  then `kmem_cache_free_bulk`) is **consequence, not cause**: it is the
  harness's own socket closing ~7 s later, after the se_conns list had already
  been broken.  `dmesg | tail -40` cut oops #1 (the page fault at the cb).

Reproduced deterministically on inst-3: `TF_SLIDE_FORCE=0x3ac00000` while the
base snapshot's `_text=0xffffffffa6000000` (slide **0x25000000**, verified on 3
restores):

| runs | stage up to post_gate | trigger | dmesg |
|---|---|---|---|
| s2base_2,3,4 | ok 3/3 | false 3/3 | `BUG: unable to handle page fault for address: ffffffffb bc9cdc0`, RIP `0xffffffffbbc9cdc0`, `Call Trace: ? svc_delete_xprt+0x118`, RDI = u, RAX = cb |

The trace proves the chain was **complete**: `call_xpt_users` had our chunk
(RDI = P+0x18) in `xpt_users` and called our cb; only the address was wrong.

Historical cross-check: i26–i36 ran with `src=truth` and slide `0x3ac00000`
(i30/i33/i34/i36 ROOT), so inst-3's base snapshot was re-created/re-randomised
afterwards.  **TF_SLIDE_FORCE is only valid for the exact snapshot; read
`_text` (or use the wire vote) before trusting a constant.**

## 2. Instrumented truth about placement (the mode the wire cannot see)

With the correct slide (`TF_KC=1 TF_SLIDE_FORCE=0x25000000`), 8 instrumented
attempts (s2kc1, s2kcB_1..4, s2kcC_1, s2kcD_1, s2v1): **7 ROOT**.  The 8th
(s2kc1) was launched without a restore after the reconciler had rebooted the
guest, so its forced slide was stale — it still yields valid kc evidence
(placement exact, conn at P) and is counted below.

* `kc_conn`: `P_is_conn=True`, `head_is_u=True`, `self_link=True` — **8/8**.
  So the conn really is at P and `xprt->xpt_users` really points at P+0x18.
* `kc_place` (just before the trigger): A, S and T are byte-exact 64/64 at
  P, P+0x40, P+0x80 — **8/8 runs, all three chunks**.
* `post_gate` (wire): `A_at_P=True`, `crossed_at_P40=False` — 8/8.

Consequently, the parent's mode A (S missing at P+0x40 → `path=NULL` in
`execve`) did **not** occur in 8 instrumented attempts on inst-3 (0/8, their
rate ~1/8 on inst-1).  Its window is real, though: with the original order,
P+0x40 sits on the freelist from vB until `take(1)`, i.e. across
`conn_by_sequence` + `sleep(0.02)` + `kc_conn` (~30 ms), and any concurrent
nfsd kmalloc-64 (callback worker, client-expiry, a deferred request) that grabs
the head leaves the subprocess_info tail free.

## 3. Remote-only baseline and the other failure mode

`tf2_soak.sh 6 s2rem` (shared harness as of 10:30, **no** TF_SLIDE_FORCE):

* slide from the wire **6/6** (`0x25000000`), 5/6 ROOT, latency 0.11–0.59 s;
* 1 failure **before** the trigger: `vB_0: forge store -> 10063/SEQ_MISORDERED`
  (rc=1, stages 4/4).  A refused forged store escaped
  `build_vehicle_verified` (only `build_vehicle`/`disarm` were inside its
  retry loop) and killed the attempt although nothing had been triggered.

**After** (harness below, remote-only, `tf2_soak.sh 4 s2after`): s2after_1
ROOT (6.5 s, slide 0x25000000 remote, 19/19 stages), s2after_2 ROOT (6.7 s,
rc=0); the soak itself stalled in its own ledger printer before runs 3–4, so
the measured after-count is **2/2 remote-only ROOT** plus s2v1 (instrumented,
ROOT).  Remote-only totals on inst-3: before 5/6 (83%), after 2/2 (and 1/1
instrumented with the late-S path), no trigger failure in any run whose slide
was right.

## 4. Changes delivered in `experiments/tf2_s2_harness.py`

1. **Forge refusal is retried, not fatal** — `tf2_s2_harness.py:1478-1492`.
   `vehicle_forge` runs inside the vehicle retry loop; a refused (or partial)
   forge is LEAKED exactly like a parked vehicle (never destroyed, never
   stored on again) and a fresh vehicle is built.  Before: 1/6 remote attempts
   died here.
2. **Late free of P+0x40** — `tf2_s2_harness.py:1875-1886` (vB now frees only
   P; a new `vS` vehicle owns P+0x40) and `tf2_s2_harness.py:1967-1986`
   (`vS` DESTROY immediately before `take(1)`, plus `kc_chunk`/`kc_head`
   instrumentation of the head).  The S window shrinks from ~30 ms to one
   DESTROY + one EXCHANGE_ID.  `TF_S2_LATE_S=0` restores the old order.
   Measured: s2v1 placement exact 3/3 chunks, `free_S_by_destroy` ok,
   ROOT; before (original order) 7/7 exact.  No regression, no failure
   reproduced to “fix” — it is a window reduction.
3. `global TRIGGERED` in `main()` — `tf2_s2_harness.py:2169`.  The copy taken
   at 10:30 raised `UnboundLocalError: TRIGGERED` in `main()`'s `finally`
   (s2kcB_2 lost its rc) — the shared file has since been fixed too.

## 5. MARCH budget

`march allocations` over 11 successful marches: 9, 41, 43, 45, 48, 50, 52, 59,
62, 62, 109 → median 50, max 109, budget 256.  Keep 256 and keep it
fatal-on-miss: no observed approach to the budget, and a miss is the only
remote proof that the page was the CPU slab at the free.

## 6. What a wire-only pre-trigger check can and cannot prove

* `post_gate` already proves name_A at P (group_info oracle → 11002) and that
  P+0x40 does not hold A's gids.
* **name_S cannot be oracle-verified.**  Its bytes at +4 are `0xffffffff`
  (not a group_info `ngroups`) and its +8… words are pointer halves, while the
  oracle compares a *sorted* u32 list from +8: no attacker-chosen gid list can
  match.  Same for T.
* The conn position is likewise not directly observable, but two wire-only
  *rehearsals* are possible and were not needed at 8/8 accuracy:
  (a) head probe — free P+0x40 (vS), send a throwaway EXCHANGE_ID name with
      attacker-chosen gids, `oracle(P+0x40, gids)` to prove the head was
      P+0x40, then DESTROY_CLIENTID to kfree it and restore the head; the
      probe must be undone before the real name_S.  Costs 2 RPCs inside the
      critical window.
  (b) conn rehearsal — `DESTROY_SESSION(conn_sid)` frees the session's conns;
      if the conn was at P then P is free and the next name lands at P
      (oracle 11002).  This is destructive (it also removes the xpt_users
      entry), so it can only validate the *mechanism* on a spare
      session/socket pair before the real one.
* Practical guard that costs nothing: `kc_head`/`kc_chunk` (TF_KC=1) and the
  two wire gates already in the chain.  Without KC the honest statement is:
  conn@P and S@P+0x40 are not provable from the wire in this design; they are
  made deterministic by the single-CPU slab walk and by shrinking the window.

## 7. Limits

* Mode A (S miss) was not reproduced on inst-3 (0/8 instrumented), so change 2
  is a risk reduction, not a fix validated against a failure.
* i55's oops #1 is absent from the pulled dmesg (`tail -40`); the slide
  arithmetic (R11 constant, `Code:` immediates) is inference — strong, not
  direct.
* All counts are inst-3 only, one host, one load regime; the slide lottery is
  S1's subject and was 6/6 at load 40–75 here.

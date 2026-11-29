# Task force — making the remote-only exploit stable (2026-11-29)

Goal: raise the **remote-only** success rate (no kcore/kallsyms, no forced
slide) and understand every failure mode.  Four instances of the lab
(`inst-1..4`, one vCPU each), one orchestrator + three parallel agents
(S1 slide, S2 endgame/trigger, S3 post-trigger).  Every number below is
measured on this kernel (`5.10.0-46-cloud-amd64`) and labelled *remote* or
*instrumented*.

## Result in one table

| Configuration | Runs (remote-only) | ROOT | Notes |
| --- | --- | --- | --- |
| As of 2026-11-28 | 6 | 5 | `tf2_i34..i39`, slide accepted at victim k=0..4 |
| Baseline 2026-11-29 (load 44) | 6 | 5 | `tf2_soak_base0`; failure = S-chunk miss (path=NULL oops) |
| + implementer-domain A/S placement | 10 | **10** | `tf2_soak_impl`, `tf2_soak_impl2`; 5.9-9.4 s |
| + S1 slide groom merged (`tf2_soak_merged`, pre-S2) | 2 | 2 | 6.8 / 5.9 s |
| + S2 late-S/forge retry (final merged harness) | **5** | **5** | `final_1` + `merged2_1..4`: slide from the **warmup victim** every time (`k=-1`, 96 conns, 0.29-0.81 s), ROOT in 5.1-6.3 s, trigger latency 0.11-0.19 s |

Per-victim slide acceptance (wire-only, S1's measurement, N=68):
**54.4% -> 83.8%**; endgame runs then accept the slide on the *first*
(warmup) victim and finish in ~6-7 s.

The 2026-11-29 morning 0/4 collapse (host load ~365) was **not code
regression**: the same binary and snapshot.  It is a heap/page-allocation
lottery whose physics S1 identified and fixed (section 1).

## 1. Slide: page+1 was a FREE ZERO page (S1)

Instrumented (kcore) per-victim census:

* the victim's kmalloc-96 slot page **does** rotate between victims;
* but page+1 is typically a **buddy-free, all-zero page** (`inuse=0,
  objects=0`, 4096/4096 zero bytes) — the sibling the buddy left when SLUB
  took the slot page.  The old groom never allocated it, so every window had
  `text_words=0` and r3x3 could not vote.  At host load ~365 this happened for
  every victim (0/4), which is the collapse we started from.

Trace of a single victim: the 33rd-48th **open** transport turns page+1 into
a live `filp` slab page (12 objects, `f_op` at +0x28 = text pointer) -> 4 text
words; with 96 transports -> 12 words, `hits=12`, `second=0`.

Fix (now the defaults of `tf2_endgame2.py`, all env-gated):

* `TF_PRE=48` transports are connected **before** the victim's
  `CREATE_SESSION` and bound afterwards (`_s1_pre_conns`, `_s1_bind_existing`);
* `TF_FILLER=96` unbound transports are kept open after the binds
  (`s1_one_victim`), so the filp cache needs a fresh slab page exactly at the
  buddy head after the victim's slot page;
* `TF_WARMUP=1` one throwaway cycle (victims k=0..1 accept ~2/10 each).

Measured: per-victim accept **54.4% (37/68) -> 83.8% (57/68)** across the
sweep; endgame `4/4` remote ROOT with the slide on the **first** victim
(6.6-7.3 s).  `TF_PRE=0 TF_FILLER=0 TF_WARMUP=0` reproduces the old groom.

Limits: the per-victim rate still swings 46-91% between identical boots (the
filp partial list decides *when* a slab page is requested); at p=0.84 two or
three victims are enough (~0.35 s each).  Two hard bounds: re-arming an
already-armed anchor write-faults nfsd (`CR2=0xfffffe0000000008`, box wedged),
so one full-page sample per victim; and >~144 transports per victim kills the
attacker's main connection (EPIPE at 176, 2/2).  Instrumentation is not
neutral (same config: 0/5 with `[kc]` vs 62% wire-only), so instrumented rates
are never quoted as the exploit's.

## 2. Endgame: the "trigger false" was a stale forced slide; two real fixes (S2)

First, a correction that matters for every lab note:

* inst-3's snapshot has slide **0x25000000** and inst-4's **0x22200000**, not
  the historical 0x3ac00000.  With the stale constant the callback is a wrong
  text address and the trigger instruction-fetches in an NX page
  (`#PF ffffffffb bc9cdc0`) — every stage is `ok` but no helper runs.
  i55's own oops, read properly, gives its true slide **0x3aa00000**.
* Instrumented truth (KC=1, forced 0x25000000, 8 attempts): `kc_conn`
  `P_is_conn/head_is_u/self_link` true 8/8, `kc_place` A/S/T byte-exact 8/8;
  7/8 ROOT.  The "S-chunk missing" mode observed once by the orchestrator
  (path=NULL oops) did **not** reproduce here (0/8).

Two real endgame fixes:

1. `vehicle_forge` refusal is retried: a refused/partial forge (measured
   `vB_0: forge store -> 10063/SEQ_MISORDERED`, which aborted a whole run
   before the trigger) now leaks that vehicle like a parked one and builds a
   fresh one (`build_vehicle_verified`).
2. **Late S free**: vB frees only P; a dedicated `vS` vehicle frees P+0x40
   immediately before the `name_S` allocation, shrinking the window in which
   P+0x40 sits at the freelist head from ~30 ms (conn SEQUENCE + 20 ms sleep +
   kc_conn) to one DESTROY + one EXCHANGE_ID.  `TF_S2_LATE_S=0` restores the
   old order.

After: remote-only 2/2 ROOT (6.5/6.7 s, 19/19 stages) and 1/1 instrumented
ROOT with the late-S path.  MARCH budget stays 256 (allocations measured
9-109, median 50; fatal-on-miss kept).

Why S cannot be verified from the wire: the oracle compares a chunk as a
`group_info`, and name_S has `0xffffffff` at +4 (the high half of the `path`
pointer) and pointer halves at +8.., so no group request can match it.  The
late free is a window reduction, not a wire-side proof.

## 3. Post-trigger: the crashing conn is NOT P (S3)

Reproduction (shell mode, forced slide): proof `uid=0` at +0.12 s, reverse
root shell accepted `uid0=True`, then three oopses within 0.45 s; ssh dead at
t=82 s.

* `+0.26 s` `strlen(NULL)` in `kernel_execve` from
  `call_usermodehelper_exec_async`: re-entry of `call_xpt_users` after the
  shell exits (the self-linked `u.list` means the head still points at `u`,
  so the loop calls the callback again).
* `+0.9 s` `list_del corruption ... prev->next=0x0000000200000000` ->
  `kernel BUG at lib/list_debug.c:59` in `nfsd4_conn_lost+0x40` <-
  `svc_delete_xprt`.
* The corrupted entry is **not P**: it is the sibling conn **C0** created by
  `CREATE_SESSION` on the control transport.  `nfsd4_init_conn` does
  `list_add` at the head of `ses->se_conns`, so after P is inserted C0.prev = P;
  when the harness exits and closes its control transport, `conn_lost(C0)`
  deletes C0, reads `prev->next` at P+0 and finds our payload word.

Mitigations measured (each gated in `tf2_s3_harness.py`):

* drain **after** `conn_at_P`: harmful, P+0x40 gets stolen (`path=NULL` oops
  storm, 512 oopses); moved after `name_S` instead;
* drain 1.5 s after `name_S` + keep sockets + hold the shell + linger: box
  alive >=75 s but a slab BUG in the client reaper at +90 s (postponed, not
  removed);
* `TF_S3_CTRLX=early` (control transport closed before P is recycled) +
  `TF_S3_CTRL_DRAIN=2` + a helper that never returns (detached shell + parent
  sleeping): **box answered ssh for the full 120 s, still up ~3 min later, no
  BUG in dmesg, shell `uid0=True`** (n=1).
* Residual: one benign GPF at +0.2 s (second `call_xpt_users` on X follows the
  self-linked `u`); structural fix needs `u.list.next=prev=xpt+0x1e0`, and the
  xpt address is not derivable from the wire (P+0x10 must carry the name).
  A client-reaper slab BUG also remains latent.

## 4. Tooling built for this (all committed)

* `experiments/tf2_soak.sh <n> <tag> [VAR=...]`: n attempts, `loadvm base`
  before each, per-run JSONL ledger (rc, failed stage, slide, proof,
  latency) + summary.
* `experiments/tf2_drive.sh`: `TF_INST=n`, `TF_RESTORE` (loadvm **before**
  the liveness check), `TF_TIMEOUT`, `TF_HARNESS`, `TF_EXTRA`, streamed log
  (survives the post-trigger wedge), scp pulls skipped when the guest is
  wedged, `TF_CMD_SH` one-shot root command.
* `experiments/tf2_vmctl.sh <cmd> [name] [inst]`, `experiments/tf2_inst_up.sh
  <n>` (single-instance boot for the agents).
* Harness knobs added: `TF_RETRIES` (pre-trigger retry with a fresh chain),
  `TF_IMPL_NAMES` (A/S as implementer domains), `TF_RETRY_TRIGGER` +
  `TF_DEBUG_DROP_S` (diagnostics: post-trigger retry measured **not**
  reliable — after a path-NULL oops the following chains fail at
  forge/march even though the target answers), S1/S2/S3 knobs above.

## 5. Honest limits

* Host-load 365 was not reproducible today (load 27-80): the very-high-load
  behaviour is improved by design (the groom now allocates page+1) but not
  measured at 365.
* The merged configuration's final remote-only number is the table above:
  10/10 before the S1/S2 merge (`impl`, `impl2`), 2/2 with the S1 groom
  (pre-S2), **5/5 with the fully merged harness** (`final_1`, `merged2_1..4`),
  every slide accepted at the warmup victim.  n is still small and the
  per-victim slide lottery exists (46-91%), so treat ~100% as the current best
  estimate at load 30-80, not a guarantee.
* The environment is hostile to long measurements: the host reconciler killed
  all four qemus twice (~10 min period), and several soak attempts are
  recorded as NOT_RUN for that reason (`tf2_soak_final.jsonl`: 1 ROOT, 5
  aborted by the kill).
* The interactive shell survives only with S3's configuration, validated once;
  it is not yet the default and the residual GPF/client-reaper BUG remain.
* The host reconciler killed all qemus twice during the session (~10 min
  period); every measurement above survived because of snapshot restores.

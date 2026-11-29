# S1 — slide-phase variance: page+1 mechanics and a groom that fixes it

2026-11-29, **inst-2 only** (`lab@127.0.0.1:2224`, nfsd LXC `10.0.3.50:2049`,
`5.10.0-46-cloud-amd64`, 1 vCPU).  Harness: `experiments/tf2_s1_harness.py`
(a copy of `tf2_endgame2.py`; no existing repo file modified).  Run with
`TF_HARNESS=tf2_s1_harness.py`.

Labels: every number below is **remote-only** (`TF_KC=0`, `TF_SLIDE_FORCE`
unset) unless it says `[kc]` (instrumented, never counted).  All endgame runs
use `TF_RESTORE=1` (same `base` snapshot => same boot, same slide 0x1c000000).

## 0. Answer

* The slide victim's **slot page does rotate**; what repeats is the *class* of
  page+1: a **free, all-zero page** (`struct page` inuse=0 objects=0,
  mapping=0, 4096/4096 zero bytes `[kc]`).  It is the sibling left by the
  buddy split that gives SLUB the slot page.  The historical groom (48
  BIND_CONN transports after CREATE_SESSION) never allocates it, so page+1
  carries 0 text words and every window votes "no word" — that is the whole
  "slide 0/4 under load" failure.
* **Fix**: drain a text-bearing cache *after* the victim's CREATE_SESSION so
  the first fresh slab page taken from the buddy is that free sibling.
  Measured with a per-allocation kcore trace `[kc]`: the 33rd..48th open
  transport turns page+1 into a live **filp slab page** (12 objects/page,
  `f_op` text pointer at +0x28): 589 non-zero bytes, 4 text words; with 96
  transports open it is 1589 B / **12 text words** — one symbol start per
  object, runner-up 0 => `r3x3` accepts.
* Winning groom (now the harness defaults): **PRE=48** transports connected
  *before* CREATE_SESSION and bound after, **FILLER=96** extra unbound
  transports after the binds, **WARMUP=1** throwaway cycle (the first cycle
  after FILL is systematically colder).
* Endgame, remote-only, host load 41-52: **4/4 ROOT, slide accepted on the
  first (warmup) victim every time** (1 slide victim, 0.7 s), vs the baseline
  old groom at load 74-78: 4/4 slide but 5/2/1/1 victims.

## 1. Baseline (old groom, `tf2_soak.sh 4 s1base`, load 78 -> 74)

| run | slide | victims | ROOT | note |
|---|---|---|---|---|
| s1base_1 | 0x1c000000 | 5 | yes | first 4 victims: words 0,0,0,0 |
| s1base_2 | 0x1c000000 | 2 | **no** | abort *after* the slide: `vB_0: forge store -> 10063` (endgame, not slide) |
| s1base_3 | 0x1c000000 | 1 | yes | words=12, hits=12 |
| s1base_4 | 0x1c000000 | 1 | yes | words=12, hits=12 |

Per-window signatures seen on losers: `words=0` at all four anchors
(0xF60/0xF00/0x6C0/0xDE0).  Winners: `words=12 hits=12 second=0`, or a
borderline `words=4 hits=3`.

## 2. Wire-only per-victim accept rate (mode `slideonly`, N=12-16/victim run)

| groom | victims | accept | rate | host load |
|---|---|---|---|---|
| baseline `NCONN=48` | 32 + 12 + 24 | 15+7+15 = 37/68 | **54.4%** | 27 / 65 / 45 |
| `FILLER=96` only | 32 | 18/32 | 56% | 27 |
| `FILLER=160` only | 32 | 22/32 | 69% | 30 |
| `NCONN=144` | 32 | 21/32 | 66% | 30 |
| `FILLER=112 / 128` only | 24 / 24 | 14/24 / 11/24 | 58% / 46% | 45 |
| **PRE=48 + FILLER=96 + WARMUP=1** | 32+12+24 | 26+10+21 = 57/68 | **83.8%** | 30 / 65 / 43 |
| same + `WARMUP=2` | 24 | 19/24 | 79% | 40 |

0 false accepts in every wire-only run (`slide_exact` checked `[kc]` only where
TF_KC=1; the wire-only runs cannot check truth — the count of "false" is 0 for
the instrumented subset and no conflict was ever recorded).
Victim-index structure of the baseline: k=0 2/10, k=1 2/10, k>=8 9/10 — the
first cycles are cold, hence `WARMUP`.  With PRE+FILLER+WARMUP the first cycle
already votes (hits 12 and 25 in two endgame runs).

## 3. Endgame validation (remote-only)

```
TF_INST=2 TF_HARNESS=tf2_s1_harness.py ./experiments/tf2_soak.sh 5 s1fix
```
| run | slide | slide victims | ROOT | total |
|---|---|---|---|---|
| s1fix_1 | 0x1c000000 (hits 25, second 5) | 1 (warmup) | yes | 6.8 s |
| s1fix_2 | 0x1c000000 (hits 12, second 0) | 1 | yes | 7.3 s |
| s1fix_3 | 0x1c000000 | 1 | yes | 7.0 s |
| s1fix_4 | 0x1c000000 (hits 12, second 0) | 1 | yes | 6.6 s, 17/17 stages, proof uid=0 CapEff full |
| 5th | — | — | — | cut by the host reconciler before it ran |

4/4 (3 ledgered + s1fix_4 read from `experiments/tf2_s1fix_4.log`; the ledger
row was lost when the qemu was killed during the scp pull).

## 4. Two measured hazards (do not re-learn these)

1. **Never re-arm the same anchor twice.** `arm_candidate(sid, 0xF00)` for the
   0xF60 window stores on 0xF00; after the first arm that slot's
   `cr_group_info` is the arm tag (`0xfffffe0000000008`), so the second store's
   `free_svc_cred() -> put_group_info()` write-faults in `cpu_entry_area`
   (measured: nfsd oops `CR2=0xfffffe0000000008`, thread dies holding the
   client mutex, every later RPC hangs to the 120 s timeout).  Consequence:
   **one full-page (0xF60) sample per victim**; more samples = a new victim
   session, not a re-arm.  (`TF_QUICK=1` in the harness is diagnostic only.)
2. **Transport budget per victim <= ~144.** `PRE=48 + FILLER=128` (176 total)
   killed the attacker's main client connection (`EPIPE`) twice out of two,
   immediately after the spray; 144 was stable in all runs.  The container has
   only 8 nfsd threads (`/proc/fs/nfsd/threads`), so the client-side
   `conn_cap(256,20)` guard is meaningless here.

## 5. Limits / what is still load-sensitive

* The per-victim rate is heap-state dependent and still swings between runs of
  the identical boot (46%..91% at N=12): the filp cache's partial list, not
  our RPCs, decides *when* a new slab page is requested.  A bigger spray helps
  on average but the effect is not monotone and is capped by hazard 2.
* The 2026-11-29 load-365 collapse (0/4) was **not reproduced**: host load
  during these measurements was 27-78.  What is proven is the mechanism
  (page+1 free/zero) and that 96 extra opens make it a filp page; whether a
  fixed 96 is enough at load >300 is unmeasured.  The robust answer under any
  load is more *victims* (each is ~0.35 s at this groom) rather than more
  spray: at p=0.84, 3 victims fail with probability 0.4%.
* `[kc]` instrumentation is not neutral: the same config measured 0/5 victims
  `[kc]` in one instrumented run (40 s of kcore reads per victim) vs 62% in
  wire-only runs.  Instrumented rates must never be quoted as the exploit's.

## 6. Files / knobs

`experiments/tf2_s1_harness.py`:
* `_s1_pre_conns` (:630), `_s1_bind_existing` (:648) — PRE transports.
* `s1_one_victim` (:866) — per-victim groom; filler block at :887.
* `_s1_cfg` (:952) — defaults `TF_PRE=48 TF_FILLER=96 TF_WARMUP=1`;
  `TF_PRE=0 TF_FILLER=0 TF_WARMUP=0` reproduces the old groom.
* `remote_slide` (:970) — warmup takes an accept for free (:1004).
* `s1_kc_victim` (:732) / `s1_trace_steps` (:806) — `[kc]` only.
* `run_slideonly` (:2446) — mode `slideonly`, `TF_SLIDE_N=n`, measures the
  per-victim rate without running the endgame.

# NFS2ROOT test lab — CVE-2026-99362

Reproducible lab for the nfsd NFSv4.1 session-slot bug: a **privileged LXC
container runs `nfs-kernel-server` on the exact kernel the PoC was built for**
(`5.10.0-46-cloud-amd64`, Debian `5.10.262-1`).

LXC containers share the kernel of their host, so the kernel cannot come from
the container itself. The lab therefore uses a two-level layout:

```
host (Ubuntu 24.04, qemu-kvm)
└── Debian 11 "bullseye" VM ......... kernel 5.10.0-46-cloud-amd64
    ├── PoC / oracle (/proc/kallsyms)  same kernel
    └── LXC container "nfsd" .......... privileged, shares the VM kernel
        └── nfsd on 10.0.3.50:2049, export /srv/nfs/shared
```

The PoC is launched **inside the VM** against the container over the LXC
bridge: the exploit client only needs TCP/2049 and the target kernel crash is
confined to the VM.

## Components

| Item | Value |
| --- | --- |
| VM image | `debian-11-genericcloud-amd64-20230601-1398.qcow2` |
| VM kernel | `linux-image-5.10.0-46-cloud-amd64_5.10.262-1_amd64.deb` (archive.debian.org) |
| VM userspace | Debian 11.11 (bullseye), apt pointed at `archive.debian.org` |
| Container | LXC 4.0, privileged, `debootstrap` bullseye, `/var/lib/lxc/nfsd` |
| Container kernel | the VM kernel (`lxc-attach -n nfsd -- uname -r`) |
| nfsd | 8 threads, NFSv4.1 enabled (`+4.1` in `/proc/fs/nfsd/versions`) |
| Export | `/srv/nfs/shared *(rw,sync,no_subtree_check,no_root_squash,insecure)` |
| Export files | `LISEZMOI.txt` (file handle source) and `r` (proof) |
| Network | `lxcbr0` 10.0.3.1/24, container 10.0.3.50; VM SSH on 127.0.0.1:2222 |
| Kernel sharing | `/srv/nfs/shared` is bind-mounted into the container, so the export and the VM mount namespace are the same directory |

The bind mount matters: `call_usermodehelper()` executes in the VM's initial
mount namespace, not in the container's. Without the shared directory the
proof file would be written outside the exported tree.

## Requirements

`qemu-system-x86_64` with KVM (`/dev/kvm`), `qemu-img`, `cloud-localds`,
`curl`, `ssh`, `ssh-keygen`, `socat`. No root needed on the host.

## Usage

```sh
./lab/lab.sh up                 # download, boot, install kernel, build container
./lab/lab.sh status             # VM + container kernel, nfsd threads, proof file
./lab/lab.sh oracle             # KASLR slide and init_groups read on the VM
./lab/lab.sh run                # reset the VM, then poc --leak --spray 8 --slots 32
./lab/lab.sh run --final        # reset the VM, then the remote-only endgame
./lab/lab.sh run --triggers 16  # extra args go to the selected script
KEEP=1 ./lab/lab.sh run         # skip the pre-run reset (dirty kernel, for triage)
./lab/lab.sh reset              # hard-reset the VM (clean kernel heap)
./lab/lab.sh shell              # SSH into the VM as "lab" (passwordless sudo)
./lab/lab.sh stop               # stop container + VM
./lab/lab.sh destroy            # delete disk/keys; --cache also deletes downloads
```

First `up` takes several minutes: image download (247 MB), kernel install
and reboot, then `debootstrap` of the container. Later `up` calls are
idempotent and only restart what is missing.

The oracle is legitimate here: the VM and the container share one kernel, so
`init_groups` read from the VM's `/proc/kallsyms` is exactly the address the
container's nfsd will use. `nfs2root.py` takes no `--ssh-*` option: its
endgame performs its own NFS-only recon, so `--final` runs it unchanged.

Every `run` hard-resets the VM first (`system_reset` through the QEMU
monitor). The trigger writes out of bounds and poisons the SLUB freelist:
after a run the guest can oops or segfault. Resetting gives each attempt a
clean heap; `KEEP=1` disables it when you want to inspect a dirty guest.

A run also waits for the nfsd **grace period**. In a container nfsd cannot
recover client state, so it starts with a 90-second grace period and the
kernel refuses to end it early (`/proc/fs/nfsd/v4_end_grace` returns
`EBUSY`); `wait-grace` polls it. Expect about two minutes per `run`, most of
it spent in that wait.

## Observed results on this lab

* `./lab/lab.sh run` (oracle + stage-1 leak): the leak **lands**. With
  `--slots 32` the trigger corrupts a neighbouring slot and the replay
  returns 3896 bytes, of which 3840 are leaked kernel heap (the number of
  kernel-looking pointers varies per run and boot; the raw blob is
  `temp/nfs2root-leak.bin` in the guest). With the script's default
  `--slots 1` every replay is rejected with nfs status 10063
  (`NFS4ERR_SEQ_MISORDERED`), which is why the lab passes `--slots 32`.
* The OOB write is also visible on the guest console after a trigger:
  `BUG: unable to handle page fault` in `kmem_cache_alloc_trace`, with a
  poisoned freelist pointer (`RAX: 649264b8c9bb1942`). That is the expected
  non-KASAN signature.
* `./lab/lab.sh run --final`: KASLR slide vote and credential forge work
  (the slide matches the oracle), then the chain stops at
  `[!] no usable A/S/T triple in 24 attempts` (`conns=0`). This is the
  missing blind `nfsd4_conn` leak documented in the repository README
  ("Status"), not a lab problem: the target kernel, module, export and
  oracle are all the expected ones.

## Blind-chain status (no oracle)

The lab reproduces the oracle-assisted stage-1 leak, but the NFS-only chain is
not finished. Measured facts (2026-11-27), useful for a follow-up:

* **The replay buffer is exactly one page.** `nfsd4_replay_cache_entry()` does
  `xdr_reserve_space(xdr, slot->sl_datalen)`, but `svc_process()` initialises
  `rq_res.buflen = PAGE_SIZE` and the replay path returns before
  `svc_reserve()`. A forged `sl_datalen` above ~4000 bytes therefore returns
  `NFS4ERR_SERVERFAULT` instead of data (`DATALEN=16384`: no blob, no oops).
  The maximum window is ~4000 bytes, not the 3840 constant by accident.
* **`sl_seqid` is auto-calibrated by the overflow.** The working scan does not
  use a primed seqid: the second (short-tag) reply status `st2` encodes the
  seqid of the corrupted slot (`st2=0x2753 -> sc=0x532700`). Forcing
  `NFS2ROOT_SCANSEQ=1` after priming every slot with seqid 1 finds **no** blob.
  The legacy derivation must be kept.
* **Slabs are order-0, not order-1.** `slot_bytes()` with
  `maxresp_cached=100` is `(100-80)+72 = 92` -> kmalloc-96, **42 objects per
  4 KiB page** (`/sys/kernel/slab/kmalloc-96/{order,objects,slabs}`). The 84
  victim slots fill exactly two pages. A forged slot at page offset > ~185
  (all but two objects per page) makes the 3840-byte window cross into the
  *next physical page*; the crossing is real and was observed.
* **What follows is another kmalloc-96 page.** Across 50+ crossing blobs the
  next page was always more slot records (`cr_group_info` at
  `0x29 + n*0x60`), never a conn: zero module-text pointers
  (`nfsd4_conn_lost`, `0xffffffffc0…`) and zero conn-shaped records. Tried:
  400 sessions (`NFS2ROOT_CONNS_AFTER`), 512 conn-only connections
  (`NFS2ROOT_CONN_SPRAY`, one singleton `nfsd4_conn` per fresh TCP transport,
  no new slot), and 512 warm conns before the victim
  (`NFS2ROOT_WARM_CONNS`). All produced 0 conns in the window.
* **Forgeable stride rule (hard limit).** A slot of struct size S lives in a
  kmalloc cache of stride C (C >= S). The OOB copy writes at `slot+0x47`; the
  next chunk is at `slot+C`, so a neighbour field at offset `f` is written by
  payload index `C-0x47+f`. Only payload[32..159] is our compound tag
  (`NFSD4_MAX_TAGLEN = 128`, `fs/nfsd/xdr4.h:43`; larger tags are rejected
  before dispatch with RPC GARBAGE_ARGS). To control `sl_flags` (f=70) the tag
  must cover index `C-71+70`, so **C <= 160**. Only kmalloc-96 (C=96) and
  kmalloc-128 (C=128) are forgeable; kmalloc-192 (C=192) is not.
* **kmalloc-192 session leak is therefore impossible.** `sizeof(nfsd4_session)`
  is 176, so a 1- or 2-slot session is 184/192 bytes -> stride 192, the same
  cache as a 152-byte slot. But `sl_datalen` (f=64) would need tag index
  `192-71+64 = 185 > 128`, and `sl_flags` `192-71+70 = 191 > 128`. The
  experiment (maxresp_cached=160, slot 152, tag 124) confirmed the trigger
  truncates and the tag mapping (`sq` at payload 81), but the overflow stops at
  neighbour+39: metadata is never forged, and partially corrupted session
  objects later crash in `kfree`/`nfsd4_sequence_done`. The route from
  `se_conns.next` is dead on this kernel.
* **Batch alignment attempt.** A batch of 64 sessions of 84 slots was tried so
  that each session's own `nfsd4_conn` is allocated immediately after its slot
  pages; the session whose conn lands on a kmalloc-64 slab boundary would start
  a fresh conn page right after its slots. The first two samples (`NFS2ROOT_BATCH`,
  j0=45/52) still showed only slot pages; the third replay oopsed in
  `memcpy_erms` (forged `sl_datalen` over a corrupted slab) and wedged the nfsd
  threads. No conn page was observed.
* **Temporal alignment is achievable, physical adjacency is not.** Using
  `/sys/kernel/slab/{kmalloc-96,kmalloc-64}/slabs`, a 1024-conn drain, and a
  loop of solo 84-slot victims, we reached `d64 == 1` (the victim's own
  `alloc_conn` allocated a fresh kmalloc-64 slab) at victim #19 while
  `d96 == 2` held. Priming all 84 slots made the leak window show real slot
  records, but the page after the second slot page was still not a conn page:
  temporal ordering does not imply that buddy returns the page physically
  after the slot slab. The loop also showed `d96 == 1` afterwards (expired
  clients returned whole slot pages to the partial lists), and session-object
  corruption from the 192-class experiment later crashed `kfree` /
  `nfsd4_sequence_done`.
* **Why adjacency is hard.** Every extra connection also allocates an
  `svc_xprt`/socket page, and each post-victim session allocates its session
  struct and slot before its conn. Buddy order-0 lists do not preserve
  cross-cache adjacency, so the page after a slot slab goes to whichever cache
  allocates next. The victim's *own* conn only starts a fresh kmalloc-64 slab
  when the per-CPU kmalloc-64 slab is exactly full at `alloc_conn()` time —
  not controllable through NFS alone.
* **`GROUP_INFO = 0xfffffe0000000008` is the read-only IDT page**
  (`CPU_ENTRY_AREA_BASE`). It is safe while only read by `same_creds()`
  (`ngroups` at +0xc is the IDT gate's reserved zero), which is why the leak
  replay works. It is **fatal on any non-replay use**: `put_group_info()`
  executes `lock decl` at +8 and takes a supervisor write fault on the RO
  mapping. Measured oops: `#PF error_code(0x0003)` at
  `nfsd4_sequence_done+0xb4` (`nfsd4_store_cache_entry` -> `free_svc_cred`).
  Consequence: the free/destroy path may forge `cr_principal`, but must keep
  `cr_group_info = 0`.
* **KASLR slide vote is validated.** When a crossing blob happened to contain
  core-text pointers, `vote_slide()` returned `0x3b000000`, exactly the slide
  read from `/proc/kallsyms` (`_text=0xffffffffbc000000`) for that boot. The
  slot-only blobs usually contain none, so the slide is still opportunistic.
* **`groups_alloc(0)` is 8 bytes (kmalloc-8).** A 64-byte `group_info` needs 14
  client groups (`8 + 14*4`), but Debian's `rpc.mountd --manage-gids` default
  replaces them with the local group database (0 groups for arbitrary uids).
  Without `--manage-gids`, `cr_group_info` becomes a kmalloc-64 address, which
  is a known same-cache anchor but still not a conn address or its links.
* **The 3840 cap was a choice, not a limit: `DATALEN=4096` works.** The reply
  buffer is *not* one page. `svc_process()` starts with `buflen = PAGE_SIZE`
  but `nfsd_dispatch()` -> `svcxdr_init_encode()` recomputes it from
  `rq_page_end` (`sv_max_mesg = 1 MiB`, 258 pages). The only hard boundary is
  that a single `xdr_reserve_space()` may not exceed `PAGE_SIZE`
  (`xdr_get_next_encode_buffer()`); the straddle path fills `frag1` in the
  head page and `frag2` in `rq_pages[1]`. Measured on the lab VM:
  `NFS2ROOT_DATALEN=4096` returns a 4152-byte reply and the leak yields
  `blob=4096`. The OOB window is therefore `[slot+0x47, slot+0x1047)` =
  **4096 contiguous bytes (4071 past the slot)** and a slot at index 41 of a
  42-slot page exposes **4046 bytes (98.8 %)** of the next physical page.
* **AUTH_UNIX supplementary gids never reach the slot cred when mountd runs
  `--manage-gids` (Debian default).** kprobe on `groups_alloc` shows
  `svcauth_unix_accept()` allocating `n=14` (64 bytes, kmalloc-64), then
  `svcauth_unix_set_client()` (`svcauth_unix.c:729-739`) replaces
  `rq_cred.cr_group_info` with the per-uid `unix_gid` cache entry; kprobe on
  `copy_cred` sees a *different* pointer. In the lab the cached entry has
  `ngroups = 0`, i.e. an 8-byte kmalloc-8 `group_info` (`usage` grows with one
  ref per request). Consequence: the "kmalloc-64 `group_info` bait" only
  exists on servers **without** `--manage-gids` (or with mountd gone >30 s, so
  `unix_gid_find()` returns `-ENOENT` and the client list is kept,
  `svcauth_unix.c:735`). The earlier claim that the leaked `cr_group_info`
  is a kmalloc-64 anchor was wrong for the lab configuration.
* **With `--manage-gids` off, the 14-gid bait works and the page packs.**
  Verified in the lab (`/etc/default/nfs-kernel-server` with an empty
  `RPCMOUNTDOPTS`, restarted via `systemctl restart nfs-mountd`, 35 s wait):
  `gi_bait.py --kcore` reports `ngroups=14 gids_match=True` for all 24 leaked
  pointers of the sampled run, all 64-byte aligned and all inside one
  kmalloc-64 page (`0xffff97a2c4a88000`).
  This makes `cr_group_info` a same-cache anchor for `nfsd4_conn`, but only on
  servers that do not manage gids themselves.
* **The leak victim session can never be destroyed.** The forged slot's
  `cr_group_info` must be `GROUP_INFO` (`0xfffffe0000000008`) because
  `same_creds()` calls `groups_equal()` unconditionally and `groups_equal()`
  dereferences `g1->ngroups` without a NULL check: planting NULL wedges nfsd
  on the next replay check (measured: `socket.timeout` on the scan request,
  then an unresponsive guest). `free_svc_cred()` then faults on
  `put_group_info(GROUP_INFO)`. Consequence: free the bait chunks through a
  *second* victim's arbitrary `kfree(cr_principal)`, never by destroying the
  session that produced the leak.
* **Freeing a leaked `group_info` chunk with the arbitrary kfree is not yet
  proven.** `experiments/probe_free_gi.py` leaks a verified 14-gid chunk `G`,
  corrupts one slot of a *second* session with a tag setting
  `cr_group_info = 0` and `cr_principal = G`, then destroys it. With a 4-slot
  second session nothing happened (the leaked content of `G` was unchanged
  after DESTROY: the corrupted neighbour was not one of that session's
  slots). With an 84-slot second session the guest rebooted on a SLUB
  freelist corruption (`general protection fault` in `__kmalloc+0xad`, a
  non-canonical freelist pointer, reached from `ext4_readdir`, allocation
  size 0xdc0), so the corruption is not yet understood. Reproduce with the
  `/proc/kcore` checks before retrying: read `G` right after DESTROY
  (unchanged = the tag missed), then after the conn spray (a
  `cn_xprt`/`cn_session` pair = reclamation).
* **Destroying sessions does not return slot pages to the buddy.** With the
  kcore oracle, 24 destroyed 42-slot sessions left
  `/sys/kernel/slab/kmalloc-96/slabs` unchanged (616 -> 616): SLUB parks the
  empty slabs on the per-CPU partial list (its accounting counts objects, not
  pages, so empty slabs are never flushed) and keeps up to `min_partial=5`
  on the node list. The "recycle a freed slot page as a conn page" route is
  therefore dead on 5.10 without `kmem_cache_shrink`/memory pressure.
* **The pcp is not reliably in the ascending regime.** A burst of 400 fresh
  kmalloc-96 pages (400 x 42-slot sessions) drained the per-CPU list and
  forced `rmqueue_bulk()`, but the victim's two slot pages still landed 46
  pages apart in one run: between two allocations the pcp head is fed by
  order-0 frees (network/softirq/slab churn), and SLUB reuses partial slabs
  (a 400-session burst added only +383 slabs). Exact kmalloc-64 boundary
  pinning ("wait for a new slab, then 63 conns") also failed to hold under
  live traffic. Cross-cache page adjacency stays the open problem.
* **`call_xpt_users()`** is a `while (!list_empty(xpt_users))` loop under
  `xprt->xpt_lock`; a self-linked forged `u_list` loops forever (first call
  still runs). Clean termination needs the real neighbour or a singleton list
  (`nx == pr == xprt+0x1e0`), which the window must expose.

The legacy `experiments/legacy/nfs2root_final.py` kept env-gated research knobs (`NFS2ROOT_J0`,
`NFS2ROOT_VICTIM_FIRST`, `NFS2ROOT_CONNS_AFTER`, `NFS2ROOT_DISTINCT_CREDS`,
`NFS2ROOT_SCAN`, `NFS2ROOT_J0_ROTATE`, `NFS2ROOT_J0_ALL`, `NFS2ROOT_DUMP`,
`NFS2ROOT_DEBUG`, `NFS2ROOT_DATALEN`, `NFS2ROOT_SCANSEQ`, `NFS2ROOT_PRIME_ALL`,
`NFS2ROOT_CONN_SPRAY`, `NFS2ROOT_WARM_CONNS`, `NFS2ROOT_BATCH`); defaults leave the reference
allocation path and the legacy scan seqid unchanged. `NFSD_THREADS` (lab.sh)
raises the nfsd thread count for wide connection sprays (`sv_maxconn =
(nthreads+3)*20`).

### kcore-assisted instruments (`experiments/`)

These run as root *on the disposable VM* and read `/proc/kcore`; they are lab
instruments, never used by the exploit:

| script | purpose |
| --- | --- |
| `kcore.py` | minimal `/proc/kcore` reader (`<hexaddr> [len]`) |
| `probe_adj.py` | find a session by its 16-byte sessionid, read `se_slots[]`/`se_conns`, print the slot-page vs conn-page delta and the page after the slot page |
| `probe_one.py -n N` | prime one slot with a sentinel cred and read the live `sl_cred`/`cr_group_info` |
| `scan_gi.py`, `scan_layout.py`, `scan_sentinel.py` | locate planted uids/gids/sessionids in the direct map to validate offsets |
| `probe_cache.py` | measure which slab class a request allocates (kprobe alternative) |
| `probe_fresh.py`, `probe_drain.py`, `probe_hunt.py` | pcp-drain / exact-boundary grooming experiments |
| `probe_recycle.py` | slot-page recycling experiment (destroy W sessions, then conn spray) |
| `gi_bait.py` | 14-gid `group_info` page bait (works only without `--manage-gids`) |

Two practical notes: the direct-map `PT_LOAD` segment must be selected as the
largest segment **below 32 TiB** (the vmemmap segment is 32 TiB and its file
offsets read garbage), and `/sys/kernel/slab/<cache>/slabs` counts *owned
pages*, so `d64 == 1` does not prove the conn came from the page just created.
Use `NFSD_THREADS=256` before large sprays: the temp-connection limit is
`(sv_nrthreads+3)*20`.

To exercise the AUTH_UNIX 14-gid path the lab must stop managing gids:

```sh
sudo lxc-attach -n nfsd -- sh -c \
  'sed -i "s/RPCMOUNTDOPTS=.*/RPCMOUNTDOPTS=\"\"/" /etc/default/nfs-kernel-server;
   systemctl restart nfs-mountd'
# wait 30-35 s: the kernel treats the gid channel as listened-to for 30 s
# after the last close, then unix_gid_find() returns -ENOENT and the
# client-supplied gid list survives into the slot cred.
```

Undo with `RPCMOUNTDOPTS="--manage-gids"` and another `systemctl restart
nfs-mountd`.

## Safety

The PoC corrupts kernel memory. It is run inside the disposable VM, never on
the host, and the VM uses QEMU user-mode networking only (no host mounts, no
bridged access to the physical LAN). Expect panics or a wedged VM on a
successful trigger; `./lab/lab.sh destroy` removes the disk.

## Troubleshooting

* `SSH did not come up` — read `lab/vm/serial.log`; the cloud image needs
  outbound network for nothing (all packages come from the archive), but the
  first cloud-init boot must finish.
* `container nfsd failed to start` — `sudo cat /var/log/lxc-nfsd.log` in the
  VM; the usual causes are a missing `lxcbr0` or a non-privileged container.
* `cannot read init_groups from /proc/kallsyms` — the VM has `kptr_restrict`
  set; `sudo sysctl -w kernel.kptr_restrict=0` inside the VM.
* `update-grub missing` — the cloud image should use GRUB; check
  `lab/vm/serial.log` and the image version.

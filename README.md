# NFS2ROOT — CVE-2026-99362

Research proof-of-concept for **CVE-2026-99362**, a memory-corruption bug in the
Linux kernel NFSv4.1 server (`fs/nfsd`).  It turns a single unauthenticated TCP
connection to `nfsd` (port 2049) into a root shell on the NFS server.

Tested against a Debian `5.10.0-46-cloud-amd64` nfsd in an isolated GNS3
cyberrange.  Use only on systems you own or are explicitly authorised to test.

## Root cause

`nfsd4_slot` keeps its cached-reply payload in a flexible array (`sl_data[]`)
that follows the credential (`svc_cred`), length, ops and flags fields.  A
crafted compound tag combined with a session `SEQUENCE` makes the reply-cache
copy land one byte early and overlap the *neighbouring* slot: the tag bytes are
written over `svc_cred`, `sl_datalen`, `sl_opcnt` and `sl_flags` of that slot.
The attacker therefore gets a slot whose cached-reply metadata is fully
controlled, while the session still believes the slot is valid.

## Primitives obtained

1. **Forged `svc_cred`** — arbitrary uid/gid/group_info and, more importantly,
   arbitrary `cr_principal`.
2. **Out-of-bounds heap read** — the forged `sl_datalen` is used by
   `nfsd4_replay_cache_entry()` (`xdr_encode_opaque_fixed(p, slot->sl_data,
   slot->sl_datalen)`), so replaying the corrupted slot returns **4096 bytes**
   (one XDR reserve, hard-capped at `PAGE_SIZE`) of adjacent kernel heap over
   the NFS connection.  With the 0xF60 target that is 0x59 bytes of the slot
   page plus 4007 bytes of the next physical page; `sl_datalen > 4096` is not
   usable (see Status).
3. **Arbitrary free** — destroying the owning session calls `free_svc_cred()`
   on every slot, i.e. `kfree(cr_principal)` for an attacker-chosen address.
4. **Controlled 64-byte `kmalloc-64` writes** — each `OPEN` in a compound
   allocates a filename buffer that is filled with 64 attacker bytes, which
   reclaims freed `kmalloc-64` chunks.

## Chain

```
EXCHANGE_ID -> CREATE_SESSION -> SEQUENCE -> PUTFH -> DESTROY_SESSION
            -> OPEN(filename = forged 64-byte layout) spray
            -> close the TCP connection
```

`struct nfsd4_conn` objects live in `kmalloc-64` and are registered in
`xprt->xpt_users`.  The exploit frees three adjacent conns (A, A+0x40, A+0x80),
reclaims them with the filename spray, and points A's `u_cb` at
`call_usermodehelper_exec_work()`.  When the transport is torn down,
`call_xpt_users()` calls that callback with the forged work item, and the NFS
server executes `/bin/sh -c 'id > /srv/nfs/shared/r'` as `root`.

## Usage

Oracle-assisted end-to-end chain (development build):

```sh
python3 nfs2root_final.py <host> [port] --ssh-user <user> --ssh-pass <pass>
python3 nfs2root_final.py <host> [port] --ssh-user <user> --ssh-pass <pass> --cleanup
```

The SSH oracle is only used to read the KASLR slide (`/proc/kallsyms`), locate
the session/conn objects (`/proc/kcore`) and verify each spray.  `--no-oracle`
prints the recon it would need and does not attack.

Stage-1 primitive (forge a slot and leak kernel heap through it):

```sh
python3 nfs2root_poc.py <host> [port] --slide <kaslr-slide> --leak --spray 8
```

## Test environment

The chain was developed against an isolated GNS3/QEMU lab node:

| Item | Value |
| --- | --- |
| Hypervisor | GNS3 2.x, QEMU `qemu-system-x86_64`, node `dvwp`, linked clone |
| Node | 12 vCPU (QEMU Virtual CPU 2.5+), 4096 MB RAM, virtio-net |
| Disk image | `debian-11-genericcloud-amd64-20230601-1398.qcow2` (scsi) |
| Guest | Debian GNU/Linux 11.11 (bullseye), hostname `debian` |
| Kernel | `5.10.0-46-cloud-amd64` (Debian `5.10.262-1`), nfsd loaded as a module |
| Userspace | nfs-kernel-server `1:1.3.4-6+deb11u1`, 8 nfsd threads |
| Protocol | NFSv3/v4.0/v4.1/v4.2 enabled, NFSv2 disabled |
| Network | `ens4` 10.100.200.13/24, gateway 10.100.200.1 |
| Exports | `/srv/nfs/shared *(rw,sync,no_subtree_check,no_root_squash,insecure)`, `/var/nfsshare *(ro,...)` |
| Hardening | KASLR on, SLUB, `SLAB_FREELIST_RANDOM=y`, `SLAB_FREELIST_HARDENED=y`, `HARDENED_USERCOPY=y`, `INIT_ON_ALLOC_DEFAULT_ON=y`, `MEMCG=y`/`MEMCG_KMEM=y`, no KASAN, no RANDSTRUCT |
| Caches | `kmalloc-64/96/192` and `kmalloc-rcl-*`; **no `kmalloc-cg-*`** (5.10 has no cgroup kmalloc caches) |

Kernel address discovery in the development build used SSH + `/proc/kallsyms`
(KASLR slide) and `/proc/kcore` (session/conn objects).  With the given kernel
the successful chain needed the KASLR slide, the addresses of three adjacent
`nfsd4_conn` objects and the real `xpt_users` links.

A reproducible version of this environment is in [`lab/`](lab/README.md): a
QEMU/KVM Debian 11 VM booting the same `5.10.0-46-cloud-amd64` kernel, with a
privileged LXC container serving the NFSv4.1 export (`./lab/lab.sh up`).

## Status

* Oracle-assisted chain: validated, returns `uid=0(root)` (proof file written by
  the UMH callback, then removed with `--cleanup`).
* Zero-oracle decisions: the KASLR slide now comes from the leak alone with a
  **pass-1-only ballot, two agreeing dedicated windows** (349/349 correct on
  1679 labelled windows; a >4096-byte window is impossible, see below), and the
  reclaim/vehicle/landing phases are measured at 9-15/15.  The remaining gap is
  an **absolute address from the wire**, and it is structural:
  * the OOB window is exactly one page past the slot page, and 4096 is a hard
    cap: `nfsd4_replay_cache_entry()` reserves `sl_datalen` with
    `xdr_reserve_space()`, whose `xdr_get_next_encode_buffer()` rejects any
    single reserve larger than `PAGE_SIZE`.  Arming with `sl_datalen=16384`
    succeeds in kcore but the replay returns `nfserr_serverfault`, the compound
    is no longer a replay, `nfsd4_sequence_done()` takes the store path and
    `free_svc_cred(GROUP_INFO)` faults (measured);
  * the page after a slot page therefore has to hold the session's own
    `group_info`s plus a pointer-bearing object, and the allocator does not
    deliver that page: consecutive order-0 allocations in the server context
    come out 1e3-1e5 pages apart even inside one request (84-slot
    CREATE_SESSION: 0/6 with +1, also 0/5 with the whole guest pinned), while
    `free_area[0]` is already empty.  Cross-VM clients measure 0/160 victims;
    the historical "45% with the server pinned" is a per-boot heap lottery and
    a remote attacker cannot pin the server;
  * consequently the blind address bootstrap is blocked even though the leak,
    the slide, the credential forge and the reclaim are all measured.  Other
    corrected assumptions, with evidence in
    [`experiments/STATUS.md`](experiments/STATUS.md):
  * with Debian's default `rpc.mountd --manage-gids`, AUTH_UNIX gids are
    replaced by the per-uid `unix_gid` cache entry, so the leaked
    `cr_group_info` is an 8-byte kmalloc-8 object, **not** a kmalloc-64
    anchor (a 64-byte `group_info` appears only without `--manage-gids`);
  * destroying sessions does not return empty slot slabs to the buddy (SLUB
    keeps them on the per-CPU partial list), so page recycling cannot turn a
    freed kmalloc-96 page into a conn page;
  * pcp-drain grooming (400 fresh slot pages) did not produce a reliable
    ascending physical order under live NFS traffic.
  The window crosses into exactly one page of another slab, so the full
  NFS-only chain remains blocked at the address bootstrap; the lab, the
  stage-1 primitives, the zero-oracle slide ballot and a set of
  kcore-assisted instruments (`experiments/`) are validated.  A kmalloc-192
  session leak is ruled out:
  the compound-tag limit (`NFSD4_MAX_TAGLEN=128`) and the slab stride make
  the `sl_datalen`/`sl_flags` fields of a 192-byte neighbour unreachable.

## Files

* `nfs2root_final.py` — full chain driver (recon, forge, A/S/T spray, trigger).
* `nfs2root_poc.py` — protocol helpers and the stage-1 forge/leak primitive.

## References

* CVE-2026-99362 — Linux `nfsd` NFSv4.1 session slot credential/reply-cache
  corruption.

# NFS2ROOT — CVE-2026-99362

Research proof-of-concept for **CVE-2026-99362**, a memory-corruption bug in the
Linux kernel NFSv4.1 server (`fs/nfsd`).  It turns a single unauthenticated TCP
connection to `nfsd` (port 2049) into a root shell on the NFS server.

Tested against a Debian `5.10.0-46-cloud-amd64` nfsd in an isolated lab VM.  Use only on systems you own or are explicitly authorised to test.

> **Work in progress —** the end-to-end chain still relies on a development
> oracle (SSH + `/proc/kallsyms` + `/proc/kcore`) for the KASLR slide and the
> connection objects. The fully remote, zero-oracle variant is not finished yet;
> see [Status](#status).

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
   slot->sl_datalen)`), so replaying the corrupted slot returns up to ~3840
   bytes (one reply page) of adjacent kernel heap over the NFS connection.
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

The chain was developed against this guest:

| Item | Value |
| --- | --- |
| Guest | Debian GNU/Linux 11.11 (bullseye), hostname `debian` |
| Kernel | `5.10.0-46-cloud-amd64` (Debian `5.10.262-1`), nfsd loaded as a module |
| Userspace | nfs-kernel-server `1:1.3.4-6+deb11u1`, 8 nfsd threads |
| Protocol | NFSv3/v4.0/v4.1/v4.2 enabled, NFSv2 disabled |
| Exports | `/srv/nfs/shared *(rw,sync,no_subtree_check,no_root_squash,insecure)`, `/var/nfsshare *(ro,...)` |
| Hardening | KASLR on, SLUB, `SLAB_FREELIST_RANDOM=y`, `SLAB_FREELIST_HARDENED=y`, `HARDENED_USERCOPY=y`, `INIT_ON_ALLOC_DEFAULT_ON=y`, `MEMCG=y`/`MEMCG_KMEM=y`, no KASAN, no RANDSTRUCT |
| Caches | `kmalloc-64/96/192` and `kmalloc-rcl-*`; **no `kmalloc-cg-*`** (5.10 has no cgroup kmalloc caches) |

Kernel address discovery in the development build used SSH + `/proc/kallsyms`
(KASLR slide) and `/proc/kcore` (session/conn objects).  With the given kernel
the successful chain needed the KASLR slide, the addresses of three adjacent
`nfsd4_conn` objects and the real `xpt_users` links.

## Status

* Oracle-assisted chain: validated, returns `uid=0(root)` (proof file written by
  the UMH callback, then removed with `--cleanup`).
* NFS-only variant: reconnaissance, the KASLR slide vote, the credential forge
  and a blind, self-verifying heap-address leak (`cr_group_info` repeats every
  `0x60` bytes across a session's slots) are implemented.  The last missing
  piece is a blind leak of a live `nfsd4_conn` address (plus its real
  `xpt_users` neighbours, so the list can be unlinked cleanly).  On this 5.10
  kernel `GFP_KERNEL_ACCOUNT` (`groups_alloc`) and `GFP_KERNEL` (`alloc_conn`)
  share the same `kmalloc-64` cache, so the leaked `cr_group_info` address is
  a valid target cache-wise; the remaining obstacle is SLUB per-CPU locality
  and the fact that the 3840-byte out-of-bounds window anchored on a slot
  (`slot + 0x47`, one reply page) has not yet produced a conn object.

## Files

* `nfs2root_final.py` — full chain driver (recon, forge, A/S/T spray, trigger).
* `nfs2root_poc.py` — protocol helpers and the stage-1 forge/leak primitive.

## References

* CVE-2026-99362 — Linux `nfsd` NFSv4.1 session slot credential/reply-cache
  corruption.

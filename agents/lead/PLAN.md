# Blocked-target generic exploit: integration plan (lead, live document)

## Problem
On a target where rpc.mountd (--manage-gids) or rpc.idmapd serves
auth.unix.gid, every stored slot cred's cr_group_info is the server cache
object; our 14-gid wire vector is discarded. The existing chain needs three
ADJACENT kmalloc-64 group_info chunks with attacker-chosen gids (triplet) and
a same_creds() oracle against them. On blocked targets those three chunks do
not exist and the oracle cannot verify attacker memory.

## Two primitives that must replace the triplet
### P1. A chosen-content oracle (in progress: ORACLE-8, inst 1)
uid 0 is deterministic on every Debian target: mountd --manage-gids replies
{ngroups=1, gid[0]=0}; groups_alloc(1) is a kmalloc-16 object, leaked address
A0, usage=2 (cache ref + one slot ref).  Same for uid 1 -> {1,1} and
uid 65534 -> {1,65534} (CACHE-LEARN sweep, 267 uids).
Recipe:
1. get a slot cred with uid 0 into a victim whose wire map we can read; leak
   A0 = its cr_group_info (kmalloc-16).
2. TWO forged put_group_info(A0) (a forged successor gi=A0 with
   principal/raw/targ/gss=0, then a cachethis=0 store or DESTROY on it)
   => usage 0 => kfree(A0); the unix_gid cache entry for uid 0 still points
   at A0 (dangling).
3. reclaim A0 with a persistent EXCHANGE_ID owner name of length 16
   (kmemdup -> kmalloc-16), bytes {usage=*, ngroups=2, gid0=M0, gid1=M1}.
4. a request for uid 0 returns gi=A0 (our bytes).  Forging G in a slot cred
   and replaying with uid 0 makes same_creds true iff
   G+4..G+11 == {2, M0, M1}  => a chosen 8-byte content oracle.
Self-test without kcore: build a second fake on uid 1's kmalloc-16 gi with
known bytes and check oracle(A0 vs uid 1) false/true accordingly.
Constraints: forge tags must zero principal/raw/targ/gss (build_arm then
build_short_tag does; verify with kcore in lab); do not free the slot cred
that still points at A0 (extra put would underflow); act before mountd
refreshes uid 0's cache entry (age > expiry/2 triggers an upcall); cache
entry staleness is being measured by CACHE-LEARN.

### P2. Known kmalloc-64 chunk addresses (in progress: GROOM-64, base VM)
The payload needs three 64-byte chunks at known addresses (they need NOT be
adjacent: agents/lead/tg_payload3.py build_payload3(A,S,T,cb,sh,cmd)).
Sources being measured:
- page+1 of the victim slot page (the OOB read's second page) made to be a
  nfsd4_conn page (conn+0x18 in xpt_users, conn+0x00 in se_conns), an
  nfsd4_session page (se_conns -> conn+0x00), or a client page
  (cl_name.data pointers -> our 64-byte names).  The slide groom already
  forces page+1 classes (filp/page-table/kmalloc-96); measured classes in
  sl1: inuse=0/objects=0 PTE-like pages, or inuse=42/objects=42 free slot
  pages.
- If page+1 is a conn page, the blob leaks live conn VAs (list pointers),
  and the oracle (P1) can verify a candidate chunk after reclaim.
With three known chunks: kfree each via a forged principal (build_forge,
gi=0), reclaim each with an EXCHANGE_ID owner name of length 64 carrying the
payload chunk A/S/T (kmalloc-64, LIFO head), verify with P1 by embedding the
oracle pattern in A's bytes 4..15, then close the xprt whose singleton conn
was replaced -> call_xpt_users -> cb -> call_usermodehelper (KTEXT+slide).

## End-to-end sequence (target)
1. KASLR slide via remote_slide (gid-independent; already works on blocked).
2. Build a victim and set up P1 (uid-0 oracle).
3. Groom/leak three 64-byte chunk addresses (P2).
4. kfree + reclaim with build_payload3(A,S,T,cb,sh,cmd), verify A via P1.
5. Close the transport(s) that own the freed conn(s); UMH writes the proof or
   opens the root shell.
Open engineering items: xprt selection (which leaked conn belongs to a
socket we can close), ensuring the conn is a singleton in xpt_users, not
tripping the session teardown before the close, and the DRC double-free
hazard noted in zo2_reclaim.md (reset between trigger trials).

## Fallbacks / if P2 fails
- Use ANY leaked kmalloc-64 pointer (e.g. client cl_name.data from a client
  page at page+1) instead of a conn; S/T just need to be controlled 64-byte
  chunks, only A must be the walked conn.
- Revisit direct OOB 11-byte spill into the next page (NEXTPAGE agent).
- Keep the old chain for preserved targets; select the path by gid_census.

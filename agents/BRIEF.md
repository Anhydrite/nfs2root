# Brief for the nfs2root blocked-target task force

## Mission
CVE-2026-99362 (nfsd NFSv4.1 slot-OOB) currently works only on NFS servers
whose `rpc.mountd` runs WITHOUT `--manage-gids` and without `rpc.idmapd`
("preserved" state: the AUTH_UNIX wire gid vector survives into the slot cred).
The goal is a **generic exploit**: one that also works when a userspace
listener serves `/proc/net/rpc/auth.unix.gid` ("blocked" state), because then
svcauth_unix_set_client() replaces `rq_cred.cr_group_info` with the server's
cached group_info.

Do not stop at a diagnosis. Produce a working primitive/chain, or a rigorous
proof that a specific sub-route is impossible, with measurements.

## The bug in one paragraph
`nfsd4_encode_sequence()` only sets `resp->cstate.data_offset` when it runs.
If the compound tag consumes `maxresp_cached` (C=100), the op header is not
encoded, data_offset stays 0, and `nfsd4_store_cache_entry()` copies
`buf->len` bytes from reply offset 0 into `slot->sl_data`, overflowing the
kmalloc-96 slot (stride 0x60). Tag length T=64 -> 100-byte copy; T=42 -> 88.
The replay path (cached slot, seqid match, cachethis=1) reads back
`sl_datalen` bytes, so a second store can set `sl_datalen` up to 4096 and
read 0x59 bytes of the slot page + 4007 bytes of the NEXT physical page
(hard cap PAGE_SIZE, xdr_get_next_encode_buffer). The overflow writes the
reply header + attacker tag into the next slot: tag[i] lands at Succ+7+i.
Slot layout (absolute): seqid 0x00, status 0x04, uid 0x08, gid 0x0c,
gi 0x10, flavor 0x18, raw 0x20, principal 0x28, targ 0x30, gss 0x38,
datalen 0x40, opcnt 0x44, flags 0x46, sl_data 0x47.
Status 11002 = nfserr_replay_cache (pure OOB read), 10076 = seq_false_retry
(same_creds failed), 10063 = misordered, 10067 = too big to cache.

## Primitives already available (experiments/tf2_endgame2.py)
- `arm_for(ch, sid, w, t, gi, uid, gid)`: two stores on mark-proven writer w;
  store1 (tag len 64, datalen 4096) zeroes the successor cred head, store2
  (42-byte tag `tag_short_gi`) writes uid/gid/gi into successor t.
- `oracle(ch, sid, w, t, G, uid, gid, gids)`: forge cred (uid,gid,G) at t,
  replay with AUTH_UNIX(uid,gid,gids); 11002 iff same_creds matches, i.e.
  uid/gid equal, groups_equal(G, request gi), principal strcmp.
- `kfree_via_forge(ch, sid, w, t, addr)`: forge successor cr_principal=addr,
  cr_group_info=0, then an empty store on the successor runs
  free_svc_cred -> kfree(addr). Arbitrary kfree of a canonical address.
- `free_slot`: cachethis=0 store on a slot -> free_svc_cred of its cred.
- `wire_map`: index<->page-offset map plus the replay blob that leaks the
  next page; `parse_rec` reads uid/gid/gi/flavor/raw/principal/targ/gss.
- `triplets_from_blob`: finds three slot creds whose gi pointers are
  P, P+0x40, P+0x80 (3 adjacent 64-byte objects), then the chain frees them
  by DESTROY and reclaims with EXCHANGE_ID owner names (kmalloc-64,
  attacker-controlled) to hijack call_usermodehelper_exec_work.
- KASLR slide: `remote_slide` is independent of gids (AUTH_NULL priming).

## Why blocked targets currently fail (measured, source-verified)
- svcauth_unix_accept (net/sunrpc/svcauth_unix.c:810-870) skips the machname
  entirely: cr_principal/raw/targ stay NULL for AUTH_UNIX. Only auth_gss sets
  cr_principal (server context), so no attacker pointer there.
- svcauth_unix_set_client (same file ~:690) always calls
  unix_gid_find(cr_uid) for rq_proc != 0 and, on success, replaces
  cr_group_info with get_group_info(ug->gi) from the auth.unix.gid cache.
  Unknown uid -> mountd replies 0 groups -> groups_alloc(0) = kmalloc-8.
- copy_cred (fs/nfsd/nfs4state.c:2330) kstrdup's principal (NULL stays NULL),
  takes a gi ref, then nfsd4_store_cache_entry(:3140) uses that request cred.
- same_creds (:2403) compares is_gss_cred, uid, gid, groups_equal and
  cr_principal strcmp. The oracle's gi comparison is therefore against the
  server's replacement object, not against attacker data: the memory oracle
  is lost.
- Only -ENOENT preserves the wire gi, and that needs
  cache_listeners_exist()==false for >30s (net/sunrpc/cache.c:1185-1200),
  unreachable remotely. A live listener always produces a positive entry;
  upcall failure returns -EAGAIN (SVC_DROP), never -EINVAL.
- The replacement gi is refcounted and shared: measured usage=3 for a
  "unique-uid" cache object (cache + slot copy_cred + one more live cred).
  A forged successor gi (=A, no ref taken) followed by free_svc_cred does
  put_group_info(A): an over-release of the cache's ref. A first attempt
  oopsed in nfsd4_sequence_done -> kfree (the known "reply-copy garbage
  cr_principal" hazard) and requires care.

## Lab
- VMs: `./lab/multi.sh status`, instance i SSH 127.0.0.1:(2222+i),
  user lab, key lab/vm/id_lab, forwarding only. Container "nfsd" at
  10.0.3.50:2049 inside each VM, same kernel as the VM.
- Your instance is assigned in the prompt. Do NOT touch other instances or
  the main lab VM. Never run ./lab/lab.sh. You may
  `./lab/multi.sh reset <your-idx>` after a kernel oops, and
  `ssh -p <port> ...` / `scp -P <port>`.
- On the VM: `sudo -n lxc-attach -n nfsd -- sh -c '...'` to configure nfsd.
  Set threads: `echo 256 > /proc/fs/nfsd/threads`.
- Blocked state: mountd WITH --manage-gids and idmapd listening.
  Verify with `fuser /proc/net/rpc/auth.unix.gid/channel` (must show a PID).
  The base boot already uses the Debian default (manage-gids); check and if
  needed restart mountd yourself:
  `pkill -9 -x rpc.mountd; pkill -9 -x rpc.idmapd; setsid /usr/sbin/rpc.mountd --manage-gids >/dev/null 2>&1 </dev/null & setsid /usr/sbin/rpc.idmapd >/dev/null 2>&1 </dev/null & echo 1 > /proc/net/rpc/auth.unix.gid/flush`
  NEVER `systemctl stop nfs-mountd` (it stops nfs-server and wedges
  /proc/fs/nfsd/threads). Mountd must stay alive for nfsd.export/nfsd.fh.
- /home/lab/nfs2root/experiments is pre-populated; scp your scripts there.
  Run exploit scripts as:
  `sudo -n env TF_QUIET=1 BOOT_ID=<id> TF_LIVE_JSONL=/tmp/<id>.jsonl python3 -u <script> 10.0.3.50 2049 ...`
  JSONL events record measured facts; print to stdout and keep output small.
- Kernel oopses are common: read `dmesg`/serial, expect to reset.

## Rules
- Do NOT modify shared modules used by the main exploit:
  tf2_endgame2.py, tf2_chain.py, zf_exploit3.py, chain2.py,
  probe_gid_preservation.py, nfs2root.py. Create
  /root/nfs2root/agents/<your-name>/ and put scripts/patches there; if you
  need a modified module, copy it into your directory and import from there.
- All work is on your own VM instance; keep the base lab (port 2222) free.
- Record every measurement (JSONL path + the exact fields) in your report.
- Report back: what you proved, the primitive/chain steps, file paths,
  measurements, and the next concrete step. Keep it under ~80 lines.

## Open questions worth attacking
1. Can the leaked cache group_info address A be freed (over-release) and
   reallocated with controlled bytes, turning the server's own group_info
   into attacker-controlled content? Which kmalloc-8 allocation gives
   controlled bytes (NFS names? owner strings?) and can adjacent 8-byte
   objects be filled to fake ngroups+gids?
2. Is there any uid the server knows with 7-14 groups (kmalloc-64 gi)?
   How to discover it remotely (alignment + ngroups via oracle, uid sweep)?
3. Given a working memory oracle, can the chain be rebuilt without three
   adjacent kmalloc-64 group_infos (e.g., kfree-by-principal of known
   addresses leaked from the wire map, or a single controlled object)?
4. Can the next physical page after a slot page be made to contain a
   controllable/known object (write only 11 bytes past the page; read 4007)?
5. Any other attacker-controlled pointer/value stored per slot cred
   (auth flavors, GSS, rq_proc==0, callbacks, SETCLIENTID paths)?

## Lead findings (2026-11-30, keep in sync)
- A byte-wise scan is required: pointers inside the OOB blob are NOT at 8-byte
  offsets (the blob starts at the anchor slot's sl_data, offset 0x47).
- Simple groom (fill96 + build_victim), blocked: the blob's canonical
  pointers are only the slot creds' cache gi pointers (kmalloc-8, target
  pages with 512 objects/page); page+1 held no other pointers.
- Slide groom page+1 classes measured with kcore (3 victims): a page-table/
  free page (KCX.page inuse=0 objects=0, PTE-like qwords e.g.
  0x1000000de370060) or a kmalloc-96 slot page (inuse=42 objects=42, all
  zero => free slots), text_words=0. So page+1 is NOT yet a conn/name page.
- Generalized payload: agents/lead/tg_payload3.py
  build_payload3(A, S, T, cb, sh, cmd) builds the same three 64-byte UMH
  chunks for ARBITRARY known addresses A, S, T (S/T need not be A+0x40 /
  A+0x80; all internal pointers use S/T). Use it once three known
  kmalloc-64 chunk addresses are available.
- Fake cache-gi oracle (ORACLE-8 route) minimal recipe: two consecutive
  kmalloc-8 cache-gi chunks B, B+8, both filled with the same 7-byte
  EXCHANGE_ID owner name X (len<=7 -> kmalloc-8, persistent cl_name.data)
  where X[0:4]=M and X[4:8]=1. Request uid U (cache entry still pointing at
  B) then makes groups_equal(G, fake) test G+4..G+11 == {1,M}: a single-gid
  content oracle, exactly the semantics gate0/march need.
- BREAKTHROUGH (lead + CACHE-LEARN data): uid 0 (and 1, 65534) is ALWAYS
  mapped by mountd --manage-gids to a deterministic group_info:
  uid 0 -> groups_alloc(1) kmalloc-16 {usage, ngroups=1, gid[0]=0},
  uid 1 -> {1, gid=1}, uid 65534 -> {1, gid=65534} (measured, 267-uid sweep,
  exp. agents/cachelearn/sweep1.log; usage=2 = cache ref + slot ref).
  On every Debian target, uid 0 alone is enough for a content oracle:
   1. prime/leak A0 = cache(0).gi (kmalloc-16) from the wire map
   2. free A0 with TWO forged puts (usage is 2; do not later free the slot
      cred that pointed there, or the extra put underflows)
   3. reclaim A0 with an EXCHANGE_ID owner name of length 16 (kmemdup ->
      kmalloc-16, persistent cl_name.data) whose 16 bytes are
      {usage=any, ngroups=2, gid0=M0, gid1=M1}
   4. request uid 0 now gets the dangling-but-reclaimed A0: same_creds with
      forged G tests G+4..G+11 == {2, M0, M1} -- a chosen 8-byte content
      oracle (enough for gate/march markers and for one 8-byte pointer).
  This is far simpler than the two-chunk kmalloc-8 trick and needs no
  adjacency/free-order control.
- CORRECTION: build_payload3's arbitrary S/T is INVALID for the real
  callback. cb = call_usermodehelper_exec_work, invoked as cb(A+0x18); it
  computes subprocess_info = container_of(work)=A+0x18 and reads path at
  si+0x28=A+0x40, argv at A+0x48, envp at A+0x50, wait at A+0x58, init at
  A+0x60, cleanup at A+0x68, data at A+0x70 (tf_callback_model SI_* are
  relative to sub_info; +0x18+0x28 = +0x40). Therefore S MUST be at A+0x40
  and T at A+0x80: the three 64-byte chunks must be physically adjacent in
  the same kmalloc-64 slab page. This is fine: once a live conn at address A
  is known and its page offset is <= 0xF40, A+0x40/A+0x80 are the next slab
  objects; free those two objects (they must not be live conns of other
  transports we close) and reclaim them with S/T. Use build_payload (not
  build_payload3) or an equivalent builder with S=A+0x40, T=A+0x80.
  Requirement refined: page+1 should be a kmalloc-64 page that is a MIX of
  live nfsd4_conns (for the list-cycle base solve and for A) and our 64-byte
  EXCHANGE_ID names (so A's two neighbours can be our names, not other
  conns). With the page base solved, pick a conn A with offset <= 0xF40
  whose A+0x40 and A+0x80 are marker names; kfree A and both neighbours
  (kfree_via_forge), reclaim in LIFO order (free +0x80, +0x40, A; allocate A,
  then S, then T) via 64-byte EXCHANGE_ID names; verify A with the fixed
  uid-0 oracle (A's probe bytes {1,0}); close all our transports - only the
  one whose xpt_users holds A walks the fake, the others are intact.

## Lead breakthrough (2026-11-30 18:0x, KEEP): page+1 CAN be a kmalloc-64 conn page
Measured on a **1-vCPU** VM (4 vCPU splits the 42-slot session unless k96 is
saturated; NEXTPAGE also uses VM_CPUS=1). Remote-only recipe, no kcore:

1. `ch.fill96()` (default) -> /proc/slabinfo kmalloc-96 free == 0
   (checked locally only; the shipped remote exploit must spray blind).
2. Spray **unique** 64-byte EXCHANGE_ID owner names until kmalloc-64 free == 0.
   BUG THAT COST HOURS: `spray_names` reused the same 256 names per batch, so
   EXCHANGE_ID dedup returned the existing client and allocated nothing.
   Use a global sequence/offset; 1536 unique names were enough (458 -> 0).
   For a remote run use a fixed generous count (~2600) and let the blob retry.
3. `T.build_victim(ch, None, index=96)` with SAC=1 GUARD=1.
4. kcore (instrumented): page+1 of the victim slot page X is kmalloc-64,
   `inuse 58/64`, canon=334; q0 = 0xffff8c409880f280 points INTO the page,
   base = q0 - 0x280 = X+0x1000. The 64 BIND_CONN conns of build_victim fill it.
5. Remote proof (agents/lead/e1_tmpbuf.py, TF_KC=0, E1_FIX64=2600):
   page1 canon=158, nz=2131, next=62, and a **64-vote page base**
   (`cbase=0xffff8c409d90c000`) derived from the blob alone. jsonl /tmp/e1r.

Chain implication (CHAIN-ALT design, now feasible):
- The leaked conns share cn_session == the victim session; pick A = a conn with
  A+0x40/A+0x80 also in the page (conns of our session or our names).
- Socket<->conn mapping: prefer a dedicated single-conn session + BIND_CONN on
  a known socket AFTER the victim page exists (no mapping probe); identify its
  conn in the blob by its unique cn_session (singleton cluster).
- Free T=A+0x80, S=A+0x40, A with three mark-proven pairs (kfree_via_forge,
  cr_principal=addr, gi=0), reclaim 64-byte names A,S,T in LIFO order; A's
  bytes 4..7=1 / 8..11=0 make the fixed uid-0 oracle (ORACLE-8, validated
  TF_KC=0) verify A. Then close A's socket (close-all-but-A mapping or the
  dedicated socket) -> call_usermodehelper_exec_work.

Caveats measured:
- The adjacency is a lottery: e1r victim 0 hit, later victims degenerated
  (build_victim `no in-session successor`, EXCHANGE_ID 10008 after too many
  clients, DRC exhaustion). Reset the VM between attempts; retry the whole
  groom when the blob has no conn/self-pointer.
- Creating the dedicated session BEFORE fill96 changes k96/k64 page ordering
  enough that page+1 was NOT the conn page in blocked_e2e_s1.py (conns=0,
  base 1 vote). Create it after the victim page or find the right ordering.
- `nfsd4_commit_conns`/BIND ordering and the guard/sacrifice conns all open
  fresh k64 pages when free64==0; which one lands at X+1 is the lottery.

## BLOCKED TARGET SOLVED (2026-11-30 21:33, KEEP): agents/lead/blocked_chain.py
End-to-end PASS on a mountd --manage-gids target, TF_KC=0, unprivileged lab:
  proof=b'uid=0(root) gid=0(root) groups=0(root)\n' -> PASS
(run blk_1796074417_i3; three more root proofs verified directly).
Recipe: remote_slide -> fill96(96) AFTER warming -> guard0 session -> connect
PRE=512 transports and BIND them to guard0 -> per victim new_slot_session +
prime_null/discover/wire_map/arm(0xF00) -> bind pre transports in batches of 8,
accept page+1 only if a *victim* conn newer than the baseline appears, <=48
conns, base votes >=4 -> bind ONE fresh transport (singleton conn in page+1)
with A+0x40/A+0x80 NOT conns -> real RECLAIM_COMPLETE carrier -> kfree ONLY A
-> cyclic OPEN-owner reclaim of A/S/T verified from the live leak -> close the
fresh socket -> call_usermodehelper.
GOTCHA: zf_exploit3.op_open emits an extra trailing word, so the OPEN stateid
is shifted 4 bytes and READ fails NFS4ERR_OPENMODE (10025); the correct
OPEN4args has share_access=1, op_create=0, claim=4 and no trailing word
(_read_via in blocked_chain.py).
Nearby: nfsd must have 256 threads before the warm (temp-conn cap is
(sv_nrthreads+3)*20 = 220 at 8 threads -> the server drops the oldest temp
connection, i.e. the control socket). run_blocked.sh polls pool_threads.

## BLOCKED BRANCH INTEGRATED + RECLAIM STABILIZED (2026-11-30 22:00)
The blocked exploit now ships as experiments/blocked_chain.py and runs
automatically: tf2_endgame2.run_endgame's gid preflight sees `blocked`, logs
"[gid] blocked target -> blocked branch", calls blocked_chain.run(HOST, PORT,
slide=<already voted>) on a fresh chain and returns its rc (TRIGGERED is set
so main() never tears the preserved chain down).  TF_BLOCKED=0 restores the
old fail-fast diagnostic.  agents/lead/blocked_chain.py is now a symlink to the
canonical module (kept so the old standalone command lines still work).  Standalone: `run_blocked.sh N blocked_chain.py [HOST PORT]`.
Verified: inst-3 1 vCPU, run blk_1796076082_i3, 1m53s,
  [gid] blocked target -> blocked branch
  [bc] proof=b'uid=0(root) gid=0(root) groups=0(root)\n' -> PASS

WHY THE OLD SPARSE-PAGE RUN WEDGED (root cause + fix), measured this run:
freeing conn A leaves it linked from session->se_conns and xprt->xpt_users;
nfsd4's laundromat walks it within ~1 s and spins on freed memory
("BUG: soft lockup ... laundromat_main", inst-3 serial).  A is only safe if
the very next kmalloc-64 returns it, which SLUB does only when the slab was
FULL (free of a full slab -> cpu partial -> next alloc pops A).  A sparse
conn page (3-10 conns, 50+ free objects) loses that race.  Fix in phase R:
before kfree(A), reclaim the free neighbours S and T (they are free objects
of the same page), then spray 64 more 64-byte OPEN owner names: once S/T are
ours the page is the active cpu slab, so the burst drains its freelist and
the page is full.  Then kfree(A) and immediately spray A names with no
intervening RPC.  Measured on a 3-conn page: prefilled S/T in 54 OPENs,
drained, kfree, A/S/T verified after 126 OPENs, 0 repair rounds, PASS.

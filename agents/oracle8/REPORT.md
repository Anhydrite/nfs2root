# ORACLE-8 report: usable memory oracle on a BLOCKED nfsd target

Instance inst-1 (127.0.0.1:2223); container nfsd at 10.0.3.50:2049, kernel
5.10.0-46-cloud-amd64; blocked state verified with
`lxc-attach -n nfsd -- fuser /proc/net/rpc/auth.unix.gid/channel` (mountd
--manage-gids + idmapd, threads 256).

## Result
The fake-group_info oracle is BUILT and USED, kcore-free on a blocked target.
It verifies a chosen 8-byte value at a chosen leaked address. Three PASS runs:
- `o8x1.jsonl` exp1 fixed-content oracle (kcore-verified addresses)
- `o8k1.jsonl` exp2 kmalloc-16 takeover (kcore measurement + safety checks)
- `o8x2.jsonl` exp2 takeover with **TF_KC=0** (remote-only decisions)

Scripts: `agents/oracle8/o8_fake_gi.py` (exp1/exp2), `o8_diag.py`
(slot-cred dump), plus JSONL evidence in the same dir.

## Source facts used
svcauth_unix_set_client replaces rq_cred.gi with the server cache object;
same_creds (nfs4state.c:2403) compares it with the slot cred's gi. mountd
mapping (kcore): uid0 = kmalloc-16 {usage,ngroups=1,gid0=0}; uid1 = {1,1};
65534 = {1,65534}; unknown uids = kmalloc-8 {ngroups=0}; usage=2 (cache +
slot copy_cred) for all three (o8k1 o8_gi_kc).

## Primitive A -- fixed-content oracle, NO free/UAF (remote)
1. Build the 42-slot victim (build_victim) and wire_map -> offmap; prime the
   0xf60 slot with AUTH_UNIX(uid=0) (cachethis=0). A fresh leak (gradient_blob
   on the lowest mark-proven pair, then 64-B build_disarm) is parsed for that
   slot: uid=0, gi=A0 (wire-leaked, no kcore).
2. oracle(G, uid=0, gid=0, gids=()): arm the 42-B tag on a mark-proven pair,
   replay. same_creds is true iff G+4..G+7==1 and G+8..G+11==0.
Evidence o8x1: A0=0xffff8c644fb54650 {kc 2,1,(0)};
oracle(A0,uid0)=11002; oracle(leaked ngroups=0 gi,uid0)=10076;
oracle(A0,uid1)=10076. Used by the lead's `tg_payload3` placement check:
build the A chunk with p[4:8]=1, p[8:12]=0 and oracle(C, uid=0) is 11002 iff A
really landed at C. No takeover and no kcore required.

## Primitive B -- chosen-content oracle (kmalloc-16 takeover)
3. Prime 0xf60/0xf00/0xea0 with uid 0/1/65534; leak A0,A1,A2 from the same
   replay blob. kcore: all usage=2 (o8k1 o8_put/usage0=2).
4. Free A0 (and A1) with EXACTLY usage forged puts: one 64-byte tag
   `tag_gi64(gi=A,uid,gid)` on a mark-proven writer (zeroes slot+7..0x46:
   cr_principal/raw/targ/gss all 0, datalen=4096, flags=0x0e), then a
   cachethis=0 SEQUENCE on that successor. free_svc_cred -> put_group_info(A).
   (Arm with the 42-B tag is used ONLY for the replay; it leaves
   0x0001000000000000 in cr_targ_princ and the next free oopses in
   kfree+0x68 via nfsd4_sequence_done+0xd8 -- measured twice; disarm with a
   64-B tag after every oracle.)
5. Reclaim with EXCHANGE_ID owner names of length 16 (xdr_netobj_dup ->
   kmalloc-16, persistent cl_name.data), bytes {usage>0, ngroups=2, M0, M1};
   every name unique. 8..60 allocations needed; drive the spray with
   oracle(A1,uid0): 10076 until both land, then 11002.
6. Request uid=0 now yields our fake at A0. oracle(G=A1,uid=0)=11002 and
   oracle(<leaked ngroups=0 gi>,uid=0)=10076 prove groups_equal reads the
   attacker bytes: true iff G+4..G+11 == {2,0x41414141,0x42424242} (o8k1,
   o8x2: g_a1_u0=11002, g_w=10076). For a pointer, set gid0/gid1 to its low/
   high 32 bits: one oracle call then reads any chosen 8-byte value at G+8.
   o8k1 o8_content also shows the server cache line "0 2: 1094795585 1111638594".

## Remote-only vs kcore-assisted
- Remote: wire_map addresses, priming, all oracle calls, the 42-B/64-B OOB
  tags, the 16-byte name spray, and the takeover PASS in o8x2 (TF_KC=0,
  O8_PUTS=2). No /proc or kcore influences the decision; the oracle itself is
  the reclaim check.
- kcore-assisted (lab verification only): usage counts before freeing (2),
  content of A0/A1 after reclamation, the free-safe forged-cred dump, and the
  nfsd4_sequence_done/kfree oops diagnosis. The put's effect on a direct-map
  kcore read lags seconds, so the count is taken before the loop and never
  polled (polling led to one extra put and freelist corruption earlier).

## Caveats / next step
- Timing: unix_gid entries must not refresh during the test (mountd TTL);
  both runs finished in <10 s after the free. A refresh replaces ug->gi with a
  fresh real groups_alloc(1) and the fake is lost (no crash).
- The freed chunk must be reclaimed before any uid-0 request; the
  oracle-driven loop does that (a stolen kmalloc-16 chunk = 10076, fresh boot).
- Next: wire Primitive A into `tg_payload3`/conn-chunk placement (kfree(C),
  64-B name carrying A, oracle(C,uid=0)) and use Primitive B to verify the
  forged call_usermodehelper sub_info bytes at a wire-leaked address.

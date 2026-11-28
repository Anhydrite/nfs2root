# TF-1 — revue source : sources d'adresses et primitives (CVE-2026-99362)

2026-11-28. Cible : `5.10.0-46-cloud-amd64`, sources `/tmp/k510`, DWARF
`/tmp/dbg/.../vmlinux-*` + `.../kernel/fs/nfsd/nfsd.ko` + `.../net/sunrpc/{sunrpc,auth_gss/auth_rpcgss}.ko`.
Aucun fichier existant modifié ; aucun boot. Statut :
**[M]** déjà mesuré (cité), **[D-OFF]** mesuré ici sur des données de lab sauvegardées
(`perm_inst1_blob.bin` + `perm_inst1_layout.json`, offline), **[D]** déduit du code/désassemblage.

Résumé du verdict : **aucun encodeur n'émet de pointeur noyau** (§1.1) ; les seuls octets non écrits
dans `[0,buf->len)` font ≤3 o + 2 chemins pNFS (§1.2) ; **la source d'adresse absolue existe déjà dans
la page du slot** — les `cr_group_info` des successeurs, lisibles à `blob+0x29+0x60k`, 38/38 vérifiées
contre kcore (§1.3) — et elle rend la page-hunt et la base-vote inutiles (§5, piste 1).

---

## 1. Octets à pointeurs vers (a) le payload DRC, (b) un reply lisible

### 1.1 Encodeurs NFSv4 : aucun ne dérive une adresse [D]

Revue exhaustive de `nfsd4_enc_ops[]` (`nfs4xdr.c:5261-5360`) et de chaque encodeur
(`nfs4xdr.c:2500-5360`). Origine des octets émis :

| encodeur | contenu | source | pointeur ? |
|---|---|---|---|
| `nfsd4_encode_stateid` (2890-2910) | seqid + `so_id` + 16 o opaques | `nfs4_stid` scalaires | non |
| `nfsd4_encode_fh`/`getfh` | len + `fh_handle` | octets fs (`exportfs_encode_fh`) | non |
| verifier `encode_verifier` | 8 o | `cl_verifier` (md5/time) | non |
| `nfsd4_encode_fattr` (2924-3460) | bitmap + attrs | `struct kstat`/`kstatfs`/strings/ACL/xattr ; seuls 64-bit = `ino`, `blocks`, `s_maxbytes`, `ex_fsid`, `f_bfree`… (3114, 3225-3340) | non |
| SECINFO (4325-4400) | nflavors + flavors | `exp->ex_flavors` (entiers) | non |
| fs_locations (2660-2730) | pathname4 | `dentry->d_name` (octets) | **non** (seul usage de `dentry` = `.name`) |
| EXCHANGE_ID (3770-3835) | clientid, seq, flags, scope, `so_major_id` | md5(nom client), `nn->nfsd4_scope` | non |
| CREATE_SESSION (4550-4620) | sessionid, sequence, attrs | `gen_sessionid` (1739-1748), `cl_boot` | non |
| erreurs | status 4 o seulement | — | non |

Aucun `xdr_encode_hyper((u64)<ptr>)`, aucun `%p`, aucun champ pointeur sérialisé : les données
« libres » d'un reply viennent (i) de la requête, (ii) de la page-cache pour `READ`/`READDIR`,
(iii) de l'export pour SECINFO/fs_locations. **Un reply n'est pas un canal d'adresse noyau.**

### 1.2 Données périmées/non initialisées dans `[0, buf->len)` [D]

Mécanique : `xdr_reserve_space()` incrémente `buf->len` **au moment de la réservation**
(`xdr.c:801-820`), `__xdr_commit_encode` ne recopie le tampon scratch qu'à la réservation suivante
(`xdr.c:728-738`). Donc tout octet réservé-puis-non-écrit est **dans** `buf->len` et donc
(a) envoyé sur le fil et (b) copié dans `slot->sl_data`.

| chemin | octets | état |
|---|---|---|
| en-tête de compound : `status/taglen/tag/opcnt` réservés à `nfs4proc.c:2585-2590`, le **padding après un tag non multiple de 4 n'est jamais écrit** (`nfs4xdr.c:5544-5549` : `memcpy(p, tag, taglen); p += XDR_QUADLEN(taglen)`) | ≤3 o | **ouvert**, et c'est exactement la zone déterministe mesurée de l'arm (`Succ+0x3E..+0x57`, `STATUS.md:14-21`) |
| `nfsd4_encode_read` : réserve 8 o puis `return nfserr_serverfault` si `page_len && splice_ok` (`nfs4xdr.c:4119-4127`) | 8 o | ouvert mais gated (`page_len>0` + `RQ_SPLICE_OK`) |
| `nfsd4_encode_getdeviceinfo` : `ops->encode_getdeviceinfo()` échoue puis `return nfserr` **sans troncature** (`nfs4xdr.c:4681-4690`) ; le chemin `toosmall` tronque (4706-4712) | ≤`gd_maxcount` | **fermé sur cette cible** : il faut un export pNFS (`nfsd4_layout_verify`, `nfs4proc.c:2102-2117`) et l'encodeur n'est pas appelé sur erreur simple (`nfs4xdr.c:5399-5401`, `op_flags` sans `OP_NONTRIVIAL_ERROR_ENCODE` en `nfs4proc.c:3408-3414`) |

Tous les autres encodeurs se tronquent eux-mêmes : `fattr` (`nfs4xdr.c:3455-3457`, tout statut),
`readdir` (`4284`), `read`/`readv` (`4140`, `4100`), `readlink` (`4213`), et le jeu global
`{resource, rep_too_big, rep_too_big_to_cache}` (`nfs4xdr.c:5425-5437`).

Conclusion (b) : un reply ne peut divulguer que (i) des octets d'un **reply précédent du même
`svc_rqst`** (les pages `rq_respages[0]` ne sont jamais remises à zéro : `svc.c:1499-1511`) — donc
du contenu applicatif d'un autre client, jamais des pointeurs — et (ii) 1-3 o de padding.
`svc_alloc_arg`/`svc_process` ne zéroent que `rq_argp`/`rq_resp` (les structs privées,
`svc.c:1243-1244`), pas le buffer XDR.

### 1.3 La vraie source d'adresse est déjà dans la page du slot [D-OFF]

`nfsd4_store_cache_entry()` copie `buf->len - data_offset` octets depuis `data_offset`
(`nfs4state.c:3157-3162`) ; dans le bug `data_offset == 0`, donc `Succ+0` ← reply[0] et
`Succ[0..0x63]` est écrasé à chaque store. Les successeurs **au-delà** de `Succ+0x63` sont intacts :
leurs `sl_cred.cr_group_info` sont des pointeurs **heap absolus vers les group_infos de la session**.

Mapping exact (DWARF §4, `blob[o] == *(Succ+0x47+o)`), pour `m ≥ 1` (m-ième slot après `Succ`,
à `Succ+0x60·m`) :

| champ | offset dans le slot | offset blob |
|---|---|---|
| `sl_seqid` | +0x00 | `0x19 + 0x60(m-1)` |
| `cr_uid` / `cr_gid` | +0x08 / +0x0C | `0x21` / `0x25` `+ 0x60(m-1)` |
| **`cr_group_info`** | **+0x10** | **`0x29 + 0x60(m-1)`** |
| `cr_flavor` | +0x18 | `0x31 + 0x60(m-1)` |
| `cr_raw_principal` | +0x20 | `0x39 + 0x60(m-1)` |
| `cr_principal` | +0x28 | `0x41 + 0x60(m-1)` |
| `cr_targ_princ` | +0x30 | `0x49 + 0x60(m-1)` |
| `cr_gss_mech` | +0x38 | `0x51 + 0x60(m-1)` |
| `sl_datalen` / `sl_opcnt` / `sl_flags` | +0x40/44/46 | `0x59/0x5D/0x5F + 0x60(m-1)` |

(La formule « blob+0x21+0x60·j ⇒ Succ+0x08 » est donc juste à un décalage près : `blob+0x21+0x60·j`
est le `cr_uid` du slot `Succ+0x60(j+1)`, et le `cr_group_info` de ce même slot est à
`blob+0x29+0x60·j`.)

Vérification **[D-OFF]** sur données réelles (`perm_inst1_blob.bin` 4096 o + `perm_inst1_layout.json`,
boot inst-1) :

* 38 pointeurs `0xffff907f9558xxxx` trouvés à `0x29+0x60k` (premier hit offset **41 = 0x29**), tous
  membres de `gis[]` (les 42 group_infos de la session), mod 4 = 1 comme la loi `+0x47` l'impose ;
* `uid` du blob == index du slot : **38/38** ;
* la grille mémoire (`J-grid`) reconstruite **blob seul** == kcore **38/38**
  (`inst1-perm-layout.log` : `EXACT MATCH: True (38/38)`).

Conséquence chiffrée (**[D-OFF]**, même session) : les 42 GIs tiennent dans **une** page kmalloc-64
(span 0xFC0) et contiennent **16 triplets contigus** (`+0x40`, `+0x80`). Nombre de triplets
**entièrement visibles dans le blob** selon la position de l'ancre (page à 40 slots) :

| ancre | succes. visibles | triplets complets |
|---|---|---|
| 0x000-0x4E0 | 39-27 | 2..11 |
| 0x540-0x720 | 26-21 | 1 |
| 0x780 | 20 | **0** |
| 0xDE0 (défaut actuel) | 3 | **0** |
| 0xF60 (datasets `adjN_G*`) | 0 | **0** |

→ Le triplet A/S/T (chunks contigus) est disponible **sans page+1 et sans base-vote**, à condition
d'armer une ancre mi-page. Les datasets existants (`adjN_G*`, `tail_emp*`) utilisent l'ancre haute
(0xF60) ou 0xDE0, ce qui explique pourquoi la piste n'a jamais été vue.

---

## 2. Consommateurs depuis la mémoire du slot

`free_svc_cred()` est **inliné** dans ce build ; preuve : désassemblage de
`nfsd4_put_session_locked` (`.text+0x322c0`, nfsd.ko) + relocations à 0x32359/0x32362/0x3236b/0x32374.

| champ (offset slot / blob) | fonction exacte | site | gate |
|---|---|---|---|
| `cr_group_info` (+0x10 / 0x29) | `put_group_info` → **`lock decl (G)`** (0x323c7), si 0 → `groups_free(G)` → `kvfree` (0x323d0) | store `nfs4state.c:3148` ; `free_session_slots` `1772` | aucune : tout SEQUENCE non-replay qui atteint le store, ou toute destruction/expiration de session |
| `cr_raw_principal` (+0x20 / 0x39) | **`kfree(P)`** (0x32350/0x32359) | idem | idem |
| `cr_principal` (+0x28 / 0x41) | **`kfree(P)`** (0x32362) | idem | idem |
| `cr_targ_princ` (+0x30 / 0x49) | **`kfree(P)`** (0x3236b) | idem | idem |
| `cr_gss_mech` (+0x38 / 0x51) | **`gss_mech_put(G)`** = `if (G) module_put(*(G+0x10))` (auth_rpcgss.ko+0x4070, `module_put` reloc 0x407f) → `atomic_dec_if_positive(M+0x388)` | idem | idem (appelé inconditionnellement, NULL toléré) |
| `sl_seqid/sl_status/sl_datalen/sl_opcnt/sl_flags` | lus par `check_slot_seqid` (3457-3476), `replay_matches_cache` (3929-3953), `nfsd4_replay_cache_entry` (3219-3227) | — | replay pur seulement |
| `sl_data` | `xdr_encode_opaque_fixed(p, sl_data, sl_datalen)` (3224) | replay | `sl_datalen ≤ PAGE_SIZE` (xdr.c:752 `if (nbytes > PAGE_SIZE) goto out_overflow`) |

Ordre exact (désassemblage, boucle `se_slots[0..maxreqs[`) : `gi` (dec/kvfree) → `kfree(raw)` →
`kfree(prin)` → `kfree(targ)` → `gss_mech_put`, puis remise à zéro des 5 champs (0x32378-0x32398),
puis `kfree(slot)` (0x323a9). `free_session_slots` le fait pour **42 slots en une requête**
(42 dec + ≤126 kfree).

**Primitives effectives, sans gate de contenu** (aucune comparaison de cred, aucun status requis) :

1. décrément 32 bits **inconditionnel et répétable** à `G` (adresse choisie) ;
2. `kfree(P1), kfree(P2), kfree(P3)` arbitraires (3 par store, 126 par DESTROY) ;
3. `kvfree(G)` si le mot à `G` vaut 1 avant le déc ;
4. décrément **à deux niveaux** à `M+0x388` où `M = *(G+0x10)` (lecture d'un pointeur à une adresse choisie).

**Ce qui n'existe pas** : aucun appel de fonction direct depuis un champ du slot. Les seuls appels
indirects de la chaîne sont hors du slot : `free_conn` → `svc_xprt_put` → `svc_xprt_free` →
`xprt->xpt_ops->xpo_free` (`svc_xprt.c:1877-1881`, `161-164`, `157`) et `call_xpt_users` →
`u->callback(u)` (`svc_xprt.c:1012-1024`), tous deux exigeant un objet forgé **à une adresse connue**
(phase 3/4 du doc, `SPEC2.md:143-158`).

**Inversion du blocage [D]** : ces 4 primitives ne demandent *aucune* adresse heap — seulement une
adresse **statique** (`slide` seul, 349/349, `STATUS.md:80-90`). Contrainte mesurée : une cible en
`.rodata`/IDT faute (`CR2 fffffe0000000008`, `STATUS.md:37-40`) → il faut du `.data` inscriptible.
Candidat naturel : décrément répété (N requêtes) du mot bas d'un pointeur de fonction d'une table
**`.data`** de vmlinux, à décaler vers un gadget de la même fenêtre 4 GiB.

---

## 3. Validations slot/session (ce qui manque)

Présent et correct :
* `seq->slotid >= session->se_fchannel.maxreqs` → `nfserr_badslot` (`nfs4state.c:4003-4004`) ;
* `maxreqs` borné à la création (`3529-3530`, `3548` `nfsd4_get_drc_mem`), `maxresp_cached` plafonné
  à `NFSD_SLOT_CACHE_SIZE + NFSD_MIN_HDR_SEQ_SZ` (`3528`), `slot_bytes` cohérent (`1777-1786`) ;
* replay : `CACHETHIS` identique, `sl_opcnt` encadré, `INITIALIZED` (`3930-3953`, `4009-4012`) ;
* `cstate->slot` provient toujours de `session->se_slots[]` de la session trouvée : **aucun chemin ne
  fait pointer un slot vers le cache d'une autre session** [D].

Manquant (exploitable en remote-only) :
* **sessionid prédictible** : `gen_sessionid` = `cl_clientid` + compteur global + 0 (`1739-1748`) et
  `gen_clid` = `nn->boot_time` (secondes réelles à l'init nfsd, `8187`) + `clientid_counter++`
  (`2461-2466`). L'attaquant obtient `cl_boot` par son propre `EXCHANGE_ID` ; `cl_id` et `sequence`
  sont de petits compteurs → balayage (cl_id ± N, sequence 0..M) ;
* **lookup sans cred** : `__find_in_sessionid_hashtbl` compare les 16 octets et rien d'autre
  (`2038-2041`) ; le seul contrôle d'identité est `same_creds` **sur le chemin replay** (`3951`) ;
* donc, avec un `seqid` deviné (`check_slot_seqid` n'accepte que `sl_seqid+1`, `3471`), un pair peut :
  (a) se lier à la session d'un autre client (`nfsd4_sequence_check_conn`, `3887` → `__nfsd4_hash_conn`)
  et consommer un de ses slots ; (b) rejouer son reply caché si ses uid/gids matchent ;
  (c) **détruire** la session d'autrui : `nfsd4_mach_creds_match` retourne `true` quand
  `!cl_mach_cred` (AUTH_UNIX, `2434-2435`) → `nfsd4_destroy_session` (`3866-3872`) n'a aucun gate
  de propriétaire. Aucun de ces chemins ne donne d'adresse.

---

## 4. Offsets DWARF (pahole, nfsd.ko / vmlinux / auth_rpcgss.ko)

```
struct nfsd4_slot {            struct svc_cred {              struct nfsd4_session {
 u32 sl_seqid;      0x00        kuid_t cr_uid;        0x00     atomic_t se_ref;      0x00
 __be32 sl_status;  0x04        kgid_t cr_gid;        0x04     list se_hash;         0x08
 struct svc_cred    0x08        struct group_info *;  0x08     list se_perclnt;      0x18
   sl_cred;  (56 o)             u32 cr_flavor;        0x10     u32 se_flags;         0x28
 u32 sl_datalen;    0x40        char *cr_raw_principal 0x18     nfs4_client *se_client 0x30
 u16 sl_opcnt;      0x44        char *cr_principal;   0x20     nfsd4_sessionid       0x38
 u8  sl_flags;      0x46        char *cr_targ_princ;  0x28     se_fchannel           0x48
 char sl_data[];    0x47        gss_api_mech *;       0x30     se_bchannel           0x68
 size 72 }                      size 56 }                        se_cb_sec / se_conns  0x88 / 0x98
                                                                se_slots[]            0xB0 }
struct nfsd4_conn {  cn_persession 0x00  cn_xprt 0x10  cn_xpt_user 0x18
                    cn_session 0x30  cn_flags 0x38  size 64 }
struct gss_api_mech { gm_list 0x00  gm_owner 0x10  gm_oid 0x18  gm_name 0x40  gm_ops 0x48 }
struct module { state 0x00  name 0x18  ...  atomic_t refcnt 0x388 }
```

Fenêtre `[Succ+0x47, +4096)` ⇒ tout slot à `Succ+0x60m` (`m = 1..41`) expose son `svc_cred`
(offsets §1.3) tant que `0x29+0x60(m-1) < 0x1000`, c'est-à-dire **tous les slots restants de la
page** ; ce qui reste après la fin de page appartient à la page physique suivante (offset
`0x1000 - (Succ&0xfff) - 0x47`).

---

## 5. L'oracle `groups_equal` (piste parent) — vérifié

* `groups_equal` (`nfs4state.c:2374-2382`) : gate `g1->ngroups != g2->ngroups` (lit `*(G+4)`) puis
  compare `g1->gid[i]` (**trié**, `groups_sort` en `svcauth_unix.c:850`) à `g2->gid[i]` (brut).
* **Un seul** site où `g2` est mémoire arbitraire : `same_creds(&rqstp->rq_cred, &slot->sl_cred)`
  (`3951`), atteint par `replay_matches_cache` (`3929`) depuis `nfsd4_sequence` (`4022`). Les 5 autres
  sites (`3365, 3646, 4209, 4273, 4304`) comparent un `cl_cred` **réel** à notre propre `rq_cred` :
  pas d'oracle.
* Gates amont, tous franchissables par le tag : `cr_uid`/`cr_gid` du slot (on les écrit),
  `is_gss_cred` = `cr_flavor > RPC_AUTH_MAXFLAVOR` (`2398-2401`), puis `cr_principal` :
  `rq_cred.cr_principal` est **NULL en AUTH_UNIX** (jamais renseigné par `svcauth_unix_accept`,
  `810-866`) ⇒ l'égalité de pointeurs NULL suffit et le `strcmp` arbitraire (`2412-2415`) est
  **inatteignable sans RPCSEC_GSS** — route fermée pour un attaquant AUTH_UNIX.
* `UNX_NGROUPS = 16` (immédiat `cmp $0x10` dans `svcauth_unix_accept`, sunrpc.ko+0x22d53) ⇒ lecture
  comparée de ≤16 mots à `G+8`.
* **Ne peut pas lire un pointeur** : pour un `conn` à `G`, `*(G+4)` est la moitié haute de
  `cn_persession.next` (`0xffff…`) > 16 ⇒ gate KO, réponse 10063. Idem pour tout champ précédé d'un
  pointeur. Seul cas exploitable : un mot « petit entier » à `G+4` (test 17 valeurs) et 16 mots
  *déjà triés* à `G+8`.
* Ce que l'oracle apporte réellement : un **vérificateur de contenu par chunk**, non destructif
  (mismatch ⇒ `goto out_put_session`, aucun store : `4015-4023`, `4087-4098`) :
  « le group_info 14-gids de l'index i est-il encore à `G` ? » → 11002 / 10063. C'est exactement le
  gate `kfree(G) visible` qui a tué `watch_agent_b3` (`STATUS.md:70-79`), sans kcore.
* Forme wire : `SEQUENCE(sessionid, seqid = sl_seqid(Succ), cachethis=1, slot=Succ)` avec le cred
  forgé (`gi=G`, uid/gid/flavor du slot) et un tag dont `sl_datalen` est petit ⇒ 11002 = match
  (et replay sans OOB), 10063 = mismatch.

---

## 6. Classement

| # | piste | source file:line | offset DWARF | forme wire | observable attendu | expérience minimale |
|---|---|---|---|---|---|---|
| 1 | **Triplet contigu depuis les creds voisins** (remplace page-hunt + base-vote) | `nfs4state.c:3157-3162` (store), `3205-3227` (replay) ; mapping `blob 0x29+0x60k` | `sl_cred.cr_group_info` slot+0x10 | arm 2-store sur une ancre **mi-page** (0x6C0-0x720) + replay (status 11002) | ≥1 triplet `P,P+0x40,P+0x80` dont les 3 slots sont visibles + index (`cr_uid`) ; 38/38 vérifié sur `perm_inst1_blob.bin` | rejouer `perm_inst1_blob.bin` offline (fait : 1 triplet à 0x6C0, 10 à 0x60) puis, en lab inst-3, kcore-check que `P,P+0x40,P+0x80` sont les 3 GIs, free descendant, reclaim 1 conn + 2 owners |
| 2 | **Primitives d'écriture sur adresse statique** (inverse le blocage : pas besoin de heap) | `nfs4state.c:3148/1772` + désasm 0x323be-0x32374 | gi +0x10, raw +0x20, prin +0x28, targ +0x30, mech +0x38 ; `module.refcnt` +0x388 ; `gss_api_mech.gm_owner` +0x10 | SEQUENCE forgé (store) ou DESTROY (42 slots) | décrément répétable d'un mot `.data` choisi (slide seul) ; `module_put(*(G+0x10))` ; 3 kfree/req | énumérer les tables de pointeurs **`.data`** de vmlinux atteignables depuis nfsd ; vérifier en lab qu'un `lock decl` sur `.data` ne faute pas (contrôle : `.rodata` faute, mesuré) |
| 3 | **Oracle `groups_equal` comme vérificateur de reclaim/landing** | `nfs4state.c:2374-2382`, `3951`, `3929-3953` | `group_info{usage,ngroups,gid[]}` = +0/+4/+8 | `SEQUENCE(slot forgé gi=G, seqid=sl_seqid, cachethis=1)` | 11002 = « mon GI 14-gids est encore à G » ; 10063 = « le chunk a été réutilisé » | sur inst-3 : forger gi=G d'un GI connu, lire kcore (vrai), puis après `CREATE_SESSION` re-sonder : l'oracle doit passer 11002→10063 au moment où kcore voit le conn |
| 4 | Octets périmés du reply (padding de tag ≤3 o ; `page_len && splice_ok` 8 o) | `nfs4xdr.c:5544-5549`, `4113-4125` | — | compound avec tag non aligné | 1-3 o d'un reply antérieur du même `svc_rqst` dans le blob | armer, puis comparer `blob[Succ+0x3E..]` à deux requêtes de tags différents (attendu : identique) |
| 5 | Cross-session : sessionid prédictible, DESTROY sans gate de propriétaire | `nfs4state.c:1739-1748`, `2461-2466`, `2038-2041`, `2434-2435`, `3866-3872` | — | `DESTROY_SESSION`/`SEQUENCE` sur un sessionid deviné | `nfserr_badsession` vs `0` (DoS d'un autre client) ; aucune adresse | 2 clients en lab : le client B balaie `(cl_id±50, sequence 0..200)` et détruit la session de A |
| — | **Impasses confirmées** | | | | | |
| I1 | Pointeur noyau dans un reply (encodeur) | `nfs4xdr.c:2500-5360` | — | — | aucun | — |
| I2 | `strcmp(cr_principal)` comme lecture de chaîne arbitraire | `nfs4state.c:2412-2415` | `cr_principal` +0x20 | besoin d'un `cr_principal` côté requête | impossible en AUTH_UNIX (NULL) | RPCSEC_GSS requis |
| I3 | `GETDEVICEINFO` partiel non tronqué | `nfs4xdr.c:4681-4690` | — | — | export pNFS requis | fermé (lab sans `ex_layout_types`) |
| I4 | Oracle d'égalité → lecture d'un pointeur | `nfs4state.c:2378` | `ngroups` = G+4 | gate `*(G+4) ≤ 16` | impossible (moitié haute = 0xffff…) | — |
| I5 | `sl_datalen > 4096` (fenêtre élargie) | `xdr.c:752` | — | `datalen=16384` | `xdr_reserve_space` NULL → `nfserr_serverfault` → store → `#PF` | déjà mesuré (`STATUS.md:256-266`) |
| I6 | OOB `se_slots[slotid]` | `nfs4state.c:4003-4004` | — | — | borne présente | — |

---

## 7. Synthèse

**Les 3 meilleures pistes**

1. **Le triplet contigu se lit dans la page du slot, pas dans la page suivante.** Le store copie à
   `Succ+0`, donc les 41 successeurs de la page gardent leur `svc_cred` : `cr_group_info` (pointeur
   heap absolu) à `blob+0x29+0x60k`, `cr_uid` (index du slot) à `blob+0x21+0x60k`.
   Sur données réelles : 38 pointeurs retrouvés, uid 38/38, J-grid == kcore 38/38
   (`inst1-perm-layout.log`), et **16 triplets `+0x40/+0x80` par session**. Avec l'ancre actuelle
   (0xDE0) le blob ne voit que 3 successeurs → 0 triplet ; avec 0x6C0 → 1 ; avec 0x0-0x4E0 → 4-11.
   La page-hunt (9,5 % instrumenté, 0 % cross-VM) et la base-vote deviennent inutiles : la
   co-localisation « GI page = slot page + 1 » n'est plus une condition, seule la contiguïté compte.
2. **Les 4 pointeurs du cred forgé donnent une écriture sur adresse *statique*** (aucun heap requis) :
   `lock decl (G)` inconditionnel et répétable (mesuré : #PF sur IDT, `STATUS.md:37-40`),
   `module_put(*(G+0x10))` (deux niveaux), 3 `kfree` arbitraires, `kvfree(G)` si le mot vaut 1.
   Le blocage « il manque une adresse absolue » ne s'applique qu'aux cibles heap : pour une cible
   `.data` de vmlinux, le slide (349/349) suffit. Reste à trouver la cible `.data` inscriptible dont
   une soustraction de 1..N mène à un détournement (les tables `const` `.rodata` fautent).
3. **L'oracle `groups_equal` est réel mais n'est pas un lecteur** : un seul site (`3951`), gate
   `*(G+4) ∈ [0,16]` + vecteur trié ⇒ il *vérifie* un contenu, il ne l'énumère pas. Sa valeur
   immédiate : remplacer le gate kcore « `kfree(G)` visible » et confirmer un reclaim/landing
   (11002 vs 10063), non destructif.

**Impasses confirmées** : aucun encodeur n'émet de pointeur (I1) ; `svc_alloc_arg`/`rq_res` ne
laissent entrer que ≤3 o périmés (padding de tag) et 8 o via une branche `splice_ok` non
déclenchable en pratique ; `GETDEVICEINFO` non tronqué exige pNFS (I3) ; le `strcmp` de
`same_creds` exige un principal, donc RPCSEC_GSS (I2) ; `sl_datalen` reste plafonné à `PAGE_SIZE`
(I5) ; `slotid` est borné (I6).

**Expérience n°1** : sur inst-3 (si libre ; sinon lecture seule), une session 42 slots, découverte
mark/probe, puis **un seul arm à l'ancre 0x6C0** ; extraire du blob *seul* la grille `0x60` et les
`cr_group_info`, choisir un triplet contigu `P,P+0x40,P+0x80`, libérer en ordre d'adresse
décroissante, reclaim `CREATE_SESSION(slots=1)` + 2 `OPEN`, et vérifier **par kcore** que
`P/P+0x40/P+0x80` portent conn/owner/owner. Critère de succès : 8/8 boots, sans jamais lire la page
suivante. Coût : ~1 session, ~50 RPC, un kcore-read.

---

## 8. TF-1b — chemin callback, trigger réseau, primitive à un seul appel

(§7 était déjà pris par la synthèse TF-1 ; cette section est l'append TF-1b. Read-only : aucune
modification des §1-7, aucun lab, aucun boot.)

Étiquettes : **[S]** prouvé source, **[D]** prouvé désassemblage, **[I]** déduit.
Binaire : `nfsd.ko` / `sunrpc.ko` / `vmlinux-5.10.0-46-cloud-amd64` de `/tmp/dbg`, `_text = 0xffffffff81000000`
(`System.map:330-331`). Les offsets `sunrpc.ko+N` sont des offsets de section `.text` du `.ko`
(chargé n'importe où) ; les offsets `+0x9cdc0` sont relatifs à `_text` (slide seul, 349/349).

### 8.1 A — `u->callback(u)` : oui, avec le callback lu dans la mémoire du conn

`struct svc_xprt` (pahole, sunrpc.ko) : `xpt_ref 0x10`, `xpt_list 0x18`, `xpt_flags 0x38`,
`xpt_server 0x40`, **`xpt_lock 0x70`**, **`xpt_users 0x1e0`**, `xpt_bc_xprt 0x200`.
`struct svc_xpt_user { list 0x00; callback 0x10 }` (pahole) ⇒ pour `u = A+0x18` (cn_xpt_user) :
`list.next = A+0x18`, `list.prev = A+0x20`, `callback = A+0x28`. Confirme le layout de la mission.

`call_xpt_users()` est **inliné** dans `svc_delete_xprt` (sunrpc.ko `.text+0x2ed80`, boucle à
`+0x2ee43-0x2eea7`). Séquence exacte **[D]** :

```
2ee43: lea 0x70(%rbx),%r13        ; &xprt->xpt_lock
2ee47: lea 0x1e0(%rbx),%r12       ; &xprt->xpt_users
2ee51: call _raw_spin_lock        ; ← verrou pris
2ee56: mov 0x1e0(%rbx),%rax       ; head->next                      [S svc_xprt.c:1017]
2ee62: mov 0x1e0(%rbx),%rbp       ; u = list_first_entry(head)       [S :1018]
2ee6c: call __list_del_entry_valid;  test %al,%al                 [S :1019]
2ee75-2ee81: (__list_del) next->prev=prev ; prev->next=next
2ee84: mov 0x10(%rbp),%rax        ; rax = u->callback  = *(A+0x28)  [S :1020]
2ee88/2ee8f: mov %rbp,0x0/0x8(%rbp) ; INIT_LIST_HEAD(u)
2ee8c: mov %rbp,%rdi              ; rdi = u            = A+0x18
2ee93: call __x86_indirect_thunk_rax   ; ** call *rax **  (reloc R_X86_64_PLT32)
2ee98: cmp %r12,%rax ; boucle
2eea7: call *pv_ops+0x288         ; _raw_spin_unlock → verrou rendu
```

⇒ **A1 confirmé [D]** : le callback est chargé depuis `[A+0x28]` (mémoire du conn, donc réallouable)
et `rdi = A+0x18`. État des registres au moment de l'appel **[D]** : `rdi = rsi = rdx = rbp = u`,
`rax = callback`, `rbx = xprt`, `r12 = xprt+0x1e0`, `r13 = xprt+0x70`. (`rsi = rdx = u` vient du
validateur qui fait `mov (%prev),%rsi` / `mov 0x8(%next),%rdx` juste avant de retourner 1.)

**A2 — `list_del_init` sous CONFIG_DEBUG_LIST=y = fatal, pas décoratif.**
Le validateur de *ce* build n'est pas celui de mainline-5.10 : `__list_del_entry_valid`
(`vmlinux ffffffff814fc410`, désassemblé) teste dans l'ordre
`next != NULL`, `prev != NULL`, `next != LIST_POISON1 (0xdead000000000100)`,
`prev != LIST_POISON2 (0xdead000000000122)`, `*(prev) == entry`, `*(next+8) == entry` → `eax=1`.
Chaque échec saute dans `__list_del_entry_valid.cold` (`ffffffff818986c2-0x81898729`) qui fait
**`printk` puis `ud2`** ⇒ `CONFIG_BUG_ON_DATA_CORRUPTION=y` ⇒ **toute incohérence = BUG = panic**.
(même mécanisme sur les 2 autres `list_del_init` de `svc_delete_xprt` : `xpt_list` à `+0x2ede4`,
`xpt_deferred` à `+0x2ee6c`.)
Conséquences pour un conn forgé :
* `list.next = list.prev = u` (auto-référence) **passe** le validateur (les 2 déréférencements
  tombent sur `u` lui-même) ;
* mais `list_del_init(u)` n'écrit **jamais** `head->next` (le head est `xprt->xpt_users`, qui pointe
  toujours sur `&u->list`) ⇒ `while (!list_empty(head))` **reboucle indéfiniment** sur le même `u` :
  callback rappelé en boucle, `xpt_lock` tenu. **[D]**
* pour sortir de la boucle il faut `list.next = list.prev = &xprt->xpt_users` (état « liste à un
  élément ») ⇒ **il faut l'adresse du `svc_xprt`** (= head − 0x1e0). C'est un prérequis *nouveau*,
  absent de §1-7 (la fuite §1.3 ne donne que des adresses de `group_info`, pas du xprt).
* `test %al,%al; je 2ee84` existe (le callback serait appelé même si la validation échouait) mais est
  **inatteignable** : avec BUG_ON_DATA_CORRUPTION le validateur ne retourne jamais 0.

**A3 — le spinlock est tenu pendant l'appel, et ce n'est pas « silencieux ».**
`_raw_spin_lock(&xprt->xpt_lock)` à `2ee51`, unlock à `2eea7` ⇒ le callback tourne **preempt
désactivé, spinlock brut tenu** (donc : pas de `mutex_lock`, pas de `GFP_KERNEL`, pas de
`wait_for_completion`).
Et `__schedule` **vérifie** `preempt_count` dans ce build **[D]** :
`ffffffff818bac6f: mov %gs:__preempt_count,%eax ; test $0x7fffffff,%eax ; jne ffffffff818bb36a
→ __schedule_bug` (le `string "BUG: scheduling while atomic: %s/%d/0x%08x"` est présent dans
l'image ; `__schedule_bug` est bien appelé par `__schedule`). Pire, après le splat :
`818bb372-818bb38b` fait `cmpxchg` avec `0x80000000` ⇒ **preempt_count remis à 0** ; le
`spin_unlock` suivant décrémente alors 0 → `0xffffffff`, déséquilibre permanent.
⇒ **tout sleep dans le callback = splat garanti + corruption de preempt_count.**

### 8.2 B — trigger exact côté client

Séquence **[S]** (fichiers de `/tmp/k510`) :

1. **Action réseau** : `close(fd)` de la socket TCP qui porte la session NFSv4.1, ou
   `shutdown(SHUT_RDWR)`, ou un RST. FIN ⇒ `sk_state = TCP_CLOSE_WAIT`, RST ⇒ `TCP_CLOSE`.
2. `svc_tcp_state_change` (`svcsock.c:721-734`) : `if (sk->sk_state != TCP_ESTABLISHED) {
   set_bit(XPT_CLOSE, ...); svc_xprt_enqueue(xprt); }` (`:731-732`). Variante : RST pendant une
   lecture ⇒ `svc_tcp_recvfrom` `err_delete:` `set_bit(XPT_CLOSE,…)` (`svcsock.c:1057-1059`).
3. `svc_xprt_enqueue` (`svc_xprt.c:434`) sort immédiatement si `XPT_BUSY` :
   `svc_xprt_ready()` (`svc_xprt.c:400-421`) = `false` si `BIT(XPT_BUSY)`, sinon `true` si
   `BIT(XPT_CONN)|BIT(XPT_CLOSE)`. Pendant une requête en vol `XPT_BUSY` est positionné.
4. Réalisation différée : `svc_xprt_release` (`svc_xprt.c:527-553`) → `svc_reserve(rqstp,0)` →
   `svc_xprt_enqueue` (encore BUSY → no-op) ; puis `svc_xprt_received` (`svc_xprt.c:246-262`)
   `clear_bit(XPT_BUSY)` + `svc_xprt_enqueue` → l'xprt part dans `pool->sp_sockets`.
5. Thread nfsd : `svc_recv` → `svc_get_next_xprt` → `svc_handle_xprt` (`svc_xprt.c:791-800`) :
   `if (test_bit(XPT_CLOSE,…)) svc_delete_xprt(xprt);` **c'est le seul point d'entrée normal**.
6. `svc_delete_xprt` (`svc_xprt.c:1028-1053`, désasm `2ed80`) :
   `test_and_set_bit(XPT_DEAD=6)` (`btsq $0x6`, `2ed8f` → 2ᵉ appel = no-op) →
   **`xpo_detach`** (`xpt_ops+0x38`, `2edb6`) = `svc_tcp_sock_detach` (`svcsock.c:1503-1511` :
   restaure `sk_state_change`/`sk_user_data`, `kernel_sock_shutdown(SHUT_RDWR)`) →
   `xpt_bc_xprt->close` éventuel → `list_del_init(xpt_list)` sous `sv_lock` →
   `kfree(dr)` en boucle → **`call_xpt_users`** (`2ee43`) → `svc_xprt_put`.
   ⇒ **le callback est appelé APRÈS `xpo_detach`** (`2edb6` < `2ee93`) : le socket est déjà
   *shutdown*, mais l'`svc_xprt` et sa `xpt_users` sont intactes (la ref du conn, `svc_xprt_get`
   dans `alloc_conn`, `nfs4state.c:1906`, n'est rendue que par `free_conn`, `nfs4state.c:1877-1881`).
7. **Si la mémoire du conn a été kfree + réallouée** : `xpt_users` garde l'adresse *brute*
   `&conn->cn_xpt_user` ; `call_xpt_users` lit `list.next/prev` et le callback **dans le nouvel
   objet**. Aucun lien de durée de vie dans l'autre sens (le conn tient l'xprt, pas l'inverse) :
   c'est un appel indirect sur objet libéré, la seule condition étant que le contenu réalloué
   satisfasse A2 (sinon panic) — d'où l'auto-référence.
8. **Ordre à respecter** : détruire l'xprt **avant** `DESTROY_SESSION`. `nfsd4_del_conns`
   (`nfs4state.c:1960-1975`) fait `unregister_xpt_user` → `list_del_init(&u->list)`
   (`svc_xprt.h:96-101`) : sur un `u` forgé non cohérent ⇒ BUG.
9. **Porte d'enregistrement** : `register_xpt_user` (`svc_xprt.h:103-118`) refuse
   (`-ENOTCONN`) si `XPT_CLOSE` est déjà positionné ⇒ le `CREATE_SESSION` (donc `alloc_conn` +
   `nfsd4_register_conn`, `nfs4state.c:1928-1932`) doit précéder la fermeture de la socket.
   `list_add` insère en tête : si plusieurs conns, le dernier créé est le premier rappelé.

### 8.3 C — primitive à un seul appel : `call_usermodehelper_exec_work`

`struct subprocess_info` (pahole vmlinux) : `work 0x00`, `complete 0x20`, `path 0x28`,
`argv 0x30`, `envp 0x38`, **`wait 0x40`**, `retval 0x44`, `init 0x48`, `cleanup 0x50`, `data 0x58`,
**taille 96 (0x60)**. `struct work_struct { data 0x0; entry.next 0x8; entry.prev 0x10; func 0x18 }`.

Avec `sub_info = u = A+0x18` (`container_of(work)` ⇒ `work` doit être à l'offset 0) :

| champ | adresse | collision avec le conn |
|---|---|---|
| `work.data` | A+0x18 | `u->list.next` (doit valoir `u`) |
| `work.entry.next` | A+0x20 | `u->list.prev` |
| `work.entry.prev` | A+0x28 | **`u->callback` = adresse de la cible** |
| `work.func` | A+0x30 | `cn_session` |
| `complete` | A+0x38 | `cn_flags` |
| `path` / `argv` / `envp` | A+0x40 / 0x48 / 0x50 | **chunk suivant A+0x40** |
| `wait` / `retval` | A+0x58 / 0x5C | chunk A+0x40 |
| `init` / `cleanup` / `data` | A+0x68 / 0x70 / 0x78 | chunk A+0x40 |

⇒ **la struct déborde sur 2 chunks** (A et A+0x40), elle s'arrête à `A+0x78` : **elle ne touche pas
A+0x80**. Une écriture contiguë de ≥ 0x78 octets à `A` (le store §1.3, `sl_datalen` jusqu'à
`PAGE_SIZE`) couvre exactement les deux chunks. Corollaire : le champ callback (A+0x28) étant
*après* les pointeurs de liste (A+0x18/0x20), **aucune écriture ne peut poser le callback sans
écraser `list.next/prev`** ⇒ la forme auto-référencée de A2 est imposée si l'adresse du xprt est
inconnue.

Désassemblage de `call_usermodehelper_exec_work` (`+0x9cdc0`, `ffffffff8109cdc0`) **[D]** :

```
8109cdc9: testb $0x2,0x40(%rdi)        ; sub_info->wait & UMH_WAIT_PROC   [S umh.c:163]
   bit1 posé : kernel_sigaction(SIGCHLD,DFL) → kernel_thread(exec_async, sub_info, 0x11)
               → kernel_wait(&sub_info->retval)        ← SLEEP GARANTI   [S umh.c:133-137]
   bit1 clair: kernel_thread(exec_async, sub_info, 0x8011)  ; CLONE_PARENT|SIGCHLD
               ; pid >= 0 → return                        [S umh.c:172-178]
8109ce07: xchg %rdi,0x20(%rbp)         ; complete = xchg(&sub_info->complete, NULL) [S umh.c:50]
8109ce10: je → 8109ce4f                ; complete == NULL
8109ce12: jmp complete                 ; ** complete non-NULL = appel indirect **
8109ce4f: mov 0x50(%rbp),%rax ; je → kfree
8109ce5b: call cleanup(sub_info)       ; [S umh.c:43-44]
8109ce64: jmp kfree                    ; kfree(sub_info) = kfree(A+0x18)  ← free NON aligné
```

* `complete = NULL` **obligatoire** (sinon `jmp complete` sur un `completion` bidon : `complete()`
  fait `list_empty(&x->wait)` sur des zéros → `next == NULL != head` ⇒ parcours de liste → #PF).
* `init = NULL` est toléré (`umh.c:100` : `if (sub_info->init)`), `cleanup = NULL` aussi
  (`umh.c:43`). `path` doit être un pointeur noyau valide ; `argv`/`envp` **peuvent être NULL**
  (`kernel_execve(path,NULL,NULL)` ⇒ `argc = 0`, légal). Le fils fait
  `prepare_kernel_cred(current)` + `commit_creds` (`umh.c:90-108`) ⇒ **root + caps plein**
  (`usermodehelper_bset = CAP_FULL_SET`, `umh.c:36`), indépendamment de `STATIC_USERMODEHELPER`
  (on court-circuite `call_usermodehelper_setup`).

**Pourquoi PAS `call_usermodehelper_exec_async` (`+0x9d020`) appelé directement** — alors qu'il est
aussi à 1 argument et plus court : `kernel_execve` ne « retourne » vers l'utilisateur que si la
tâche revient par `ret_from_fork`, qui est le **seul** chemin de retour user d'un kthread **[D]** :
`ffffffff81001c1d: call *%rbx` (la fonction) puis `81001c2b: jmp 81001c0d →
mov %rsp,%rdi ; call syscall_exit_to_user_mode ; jmp __irqentry_text_end`. Un thread nfsd qui
appelle `exec_async` repart dans sa boucle kthread et fait `do_exit` : l'image exécutée ne tourne
jamais. `exec_work` est correct parce qu'il crée une **task neuve** (`kernel_thread`) qui, elle,
part de `ret_from_fork`. Offset : `call_usermodehelper_exec_async` = `_text+0x9d020`.
`__request_module` (`+0xb0510`) est variadic (`bool wait, const char *fmt, ...`) ⇒ pas 1-arg.

**Rejeté** : `schedule_work(u)` (1 arg, atomic-safe, séduisant) — `__queue_work` lit
`work->data = A+0x18` comme `pool_workqueue *` et le déréférence ; or `work.data` **est**
`u->list.next`, qui doit valoir `u` pour A2 ⇒ incompatibles. **Rejeté** : `irq_work_queue`
(ne donne qu'un 2ᵉ appel en hardirq, mêmes contraintes).

**Pivot de pile : non disponible dans ce build [D]**. Scan d'octets de `.text`
(`0x200000`/`0xc025f2` octets) : aucun `mov %rsp,%rdi`/`xchg %rsp,%rdi` suivi de `ret` ; les 2
seuls `mov %rdi,%rsp` sont `0xffffffff81a010e7` (`asm_call_on_stack`, suivi de `mov %rdx,%rdi;
call *%rsi`) et `0xffffffff81a01100` (`exc_xen_hypervisor_callback: mov %rdi,%rsp; call
xen_pv_evtchn_do_upcall`). `leave; ret` (5 sites, ex. `0xffffffff8118cd8b`) pivote bien sur
`rbp = u`, mais la 1ʳᵉ paire dépilée est `(list.next, list.prev)` = la paire validée par A2, donc
le `ret` saute sur `*(A+0x20)` = un pointeur de liste (adresse inscriptible contenant `u`, jamais du
texte) ⇒ NX. Conclusion : **pas de ROP par pivot** ⇒ la seule voie est l'appel direct 1-arg.

### 8.4 Verdict C et chemins de crash

Meilleure cible : **`call_usermodehelper_exec_work` = `_text+0x9cdc0`**, `wait ∈ {0,1,3}`
(bit 1 clair) pour éviter le sleep garanti, `complete = 0`, `cleanup = 0`, `init = 0`,
`path` = adresse noyau d'une chaîne (chunk kmalloc-64 connu de la fuite), `argv = envp = 0`.

Chemins de crash, par ordre de probabilité :
1. `wait & 2` ⇒ `kernel_wait` ⇒ `__schedule` avec `preempt_count != 0` ⇒ *BUG: scheduling while
   atomic* + `preempt_count` remis à 0 (`818bb372`) + déséquilibre au `spin_unlock` (§8.1 A3).
2. `pid < 0` (EAGAIN : RLIMIT_NPROC, mémoire) ou échec d'`execve` dans le fils ⇒
   `complete(NULL)` → `cleanup(NULL)` → **`kfree(A+0x18)`** (pointeur non aligné dans une page
   slab) ⇒ freelist kmalloc-64 polluée (SLUB n'a pas de contrôle d'alignement, seulement
   `BUG_ON(object == fp)` sous FREELIST_HARDENED) ; l'itération suivante de la boucle lit
   `u->list.next` = le freepointer encodé ⇒ échec de validation ⇒ `ud2` ⇒ panic.
3. Boucle infinie de A2 (head inconnu) ⇒ spawns root en rafale + OOM ; le `xpt_lock` reste tenu
   ⇒ tout `register_xpt_user` ultérieur sur cet xprt serait perdu, mais l'xprt est mort.
4. `sl_datalen < 0x78` ⇒ la struct est tronquée ⇒ `path`/`wait` non écrits ⇒ `wait` = reste de
   `cn_flags`/`cn_session` ⇒ branche imprévisible, souvent (1) ou (2).


# TF-5 — un reply **mis en cache** (cachethis=1) peut-il porter un pointeur noyau dans la page du slot ?

2026-11-28. Cible : Debian `5.10.0-46-cloud-amd64` (nfsd.ko, NFSv4.1/4.2).
Sources : `/tmp/k510/{nfs4state.c,nfs4xdr.c,nfs4proc.c,svc.c,svc.h,xdr.c,svcauth_unix.c}`.
Binaire : `/tmp/dbg/.../kernel/fs/nfsd/nfsd.ko` (DWARF, `nfsd4_enc_ops` = 608 o = 76 entrées).
Livrable exécutable : `experiments/tf_cached_reply.py` (`--selftest` : 394 assertions, offline).
Complémentaire de `tf_source_findings.md` (TF-1 §1.1/§1.2) et `tf_inpage_probe.py` (TF-2) :
TF-1 couvre « aucun encodeur ne dérive une adresse » ; ce document ajoute la **borne
structurelle** qui ferme la route n°1 de `STATUS.md` §6, et deux **trous d'écriture**
que TF-1 §1.2 n'avait pas listés (`LISTXATTRS` 12 o, `GETXATTR` ≤3 o).

---

## 0. Verdict

| question | réponse |
|---|---|
| Le blob caché par le **bug** (`data_offset == 0`) peut-il contenir un pointeur ? | **NON, démontré** : le blob s'arrête *dans* l'en-tête d'op SEQUENCE. Il est composé uniquement de l'en-tête RPC + status + taglen + tag + (pad ≤3 o) + opcnt + opnum/status. Aucun corps d'op n'y est encodé, donc aucun stateid / fh / verifier / attribut / clientid / sessionid. |
| Taille max d'un blob caché par le bug ? | **172 o** (`44+align4(T)`, `T ≤ NFSD4_MAX_TAGLEN = 128`, et il faut `maxresp_cached ∈ [164,207]` pour qu'un store ait lieu à T=128). |
| Un blob caché peut-il porter des octets **non écrits par la requête** ? | **OUI, 3 canaux mesurables** : pad de tag ≤3 o (toujours), `LISTXATTRS` **12 o** (chemin `toosmall`, hors liste de troncature), `GETXATTR` ≤3 o (pad XDR du chemin rapide). |
| Ces octets peuvent-ils être un pointeur noyau ? | **OUI, mais uniquement en rejouant un reply antérieur** du même thread `svc_rqst`. La seule source de pointeurs ainsi disponible est le **replay du blob DRC lui-même** (donc des champs de slot déjà lisibles) : aucun pointeur *nouveau*. |
| Route n°1 de `STATUS.md` §6 (« pointer in the slot page ») | **FERMÉE** pour sa forme « reply caché légitime ». Elle ne survit que sous la forme « trou d'écriture + résidu de page », qui ne fournit aucune adresse inconnue. |

---

## 1. La copie, exactement

```
nfs4state.c:3157   base = resp->cstate.data_offset;
nfs4state.c:3158   slot->sl_datalen = buf->len - base;
nfs4state.c:3159   read_bytes_from_xdr_buf(buf, base, slot->sl_data, len);
```
`sl_data` est à `slot+0x47` (`sl_seqid`+0, `sl_status`+4, `svc_cred`+8..0x3F,
`sl_datalen`+0x40, `sl_opcnt`+0x44, `sl_flags`+0x46) ; le slot fait 72 o ⇒ kmalloc-96,
stride 0x60. Une copie de `dl` octets écrit donc `dl-25` octets chez le(s) successeur(s).

`data_offset` n'est écrit qu'à **un** endroit : la fin de `nfsd4_encode_sequence`
(`nfs4xdr.c:4633`). Conséquences, sans exception :

* `data_offset == 0` ⟺ l'encodeur SEQUENCE n'a pas tourné, ou sa réservation a échoué ;
* SEQUENCE est **obligatoirement** l'op 0 (`nfs4state.c:3978-3979` : `opcnt != 1` →
  `nfserr_sequence_pos`) ;
* donc **aucun corps d'op ne peut être encodé avant `data_offset`**.

Le buffer reply est `rqstp->rq_res` : `resv->iov_base = page_address(rq_respages[0])`
**sans remise à zéro** (`svc.c:1503`), pages allouées une seule fois par thread
(`svc.c:602-609`), seuls `rq_argp`/`rq_resp` sont zérotés (`svc.c:1243-1244`).
Un reply peut donc hériter d'octets d'un reply *précédent du même thread* — mais seulement
là où la requête courante n'écrit pas (§5).

---

## 2. La loi de copie, dérivée puis vérifiée (5/5 points mesurés)

`A = align4(T)`, `C = maxresp_cached - rq_auth_slack` (`rq_auth_slack = 0` en AUTH_UNIX
sur cette cible : les 5 points ci-dessous ne tombent juste qu'avec 0).
En-tête après le tag : `hdr = 24 (RPC) + 4 (status) + 4 (taglen) + A + 4 (opcnt) = 36 + A`.

| condition | ce qui se passe | `dl` |
|---|---|---|
| `C < 36+A` | `xdr_restrict_buflen()` (`nfs4state.c:4046`) échoue, `nfsd4_sequence` renvoie une erreur, **slot non armé** | **aucun store** |
| `36+A ≤ C < 44+A` | la réservation 8 o de l'en-tête d'op (`nfs4xdr.c:5391`) échoue → `goto release`, pas d'opnum/status | `36+A` |
| `44+A ≤ C < 80+A` | l'en-tête d'op est écrit, `encode_sequence` échoue (16+20 o), `data_offset` reste 0, troncature à `post_err_offset` | `44+A` |
| `C ≥ 80+A` | SEQUENCE encodée, `data_offset = 80+A`, cache normal des corps d'op | `buf->len-(80+A)` |

Vérification contre les mesures de `STATUS.md` §1.1 (`C = 100`) :

| T | A | état prédit | `dl` prédit | `dl` mesuré |
|---|---|---|---|---|
| 0 | 0 | `C ≥ 80+A` | 0 | 0 ✔ |
| 20 | 20 | `C ≥ 80+A` (=100) | 0 | 0 ✔ |
| 21 | 24 | `44+A ≤ C < 80+A` | 68 | 68 ✔ |
| 42 | 44 | idem | 88 | 88 ✔ |
| 64 | 64 | `36+A ≤ C < 44+A` (100<108) | 100 | 100 ✔ |

**Aucun paramètre ajusté** : la géométrie 24/4/4/36/8/36 est lue dans la source et les cinq
points tombent. Les 8 points de mesure `T=57 → 96` et `T=128, C=100 → aucun store` sont des
prédictions du modèle que `--selftest` et la forme `bound` testent.

> `NFSD4_MAX_TAGLEN = 128` — vérifié dans le binaire : `nfsd.ko` `nfs4svc_decode_compoundargs`
> à `0x2d76e` : `cmp $0x80,%eax / jbe ...` juste après la lecture de `taglen`.

---

## 3. Conséquence dure : le blob du bug s'arrête dans l'en-tête d'op

Octets du blob, dans l'ordre, pour la forme la plus grande (`T = 128`, `maxresp_cached = 207`) :

```
[0..23]   en-tête RPC      xid, REPLY, ACCEPT, verf flavor, verf len, accept_stat
[24..27]  NFS status       cstate.status (10073 / rep_too_big_to_cache)
[28..31]  taglen
[32..159] tag              128 o de la requête
[160..163] opcnt
[164..167] opnum           = 53 (SEQUENCE)
[168..171] op status       = 10073
                            ^ fin du blob : le corps SEQUENCE (36 o) n'a jamais été écrit
```
Tous ces octets sont écrits par la requête **sauf** `[32+T .. 32+A)` (pad du tag).
Il n'y a donc, dans le blob du bug, **aucun octet dérivé d'une structure noyau** : la seule
donnée « libre » est le pad (§5), et le reste est soit l'en-tête, soit notre propre tag.

Corollaire de géométrie (utile pour l'arm) : avec `T=64` (`dl=100`) la copie s'arrête à
`Succ+0x4B` ; avec `T=128` (`dl=172`) elle atteint `Succ2+0x33` — **jamais au-delà**.
La primitive d'écriture par cache ne peut pas dépasser 2 slots + 0x33 o vers le haut.

---

## 4. Tableau op par op (mission §2)

« Cacheable avec échec SEQUENCE ? » = l'op peut-il apparaître dans le blob **du bug** ?
Réponse uniforme : **non**, car SEQUENCE est l'op 0 et le blob s'arrête dans son en-tête.
La colonne « octets porteurs de pointeur » documente donc ce que l'op déposerait dans le blob
*s'il* était atteint (chemin normal, `data_offset = 80+A`), c.-à-d. la charge utile d'une
réponse cachée légitime.

| op (encodeur, `nfs4xdr.c`) | cacheable avec échec SEQUENCE ? | octets porteurs de pointeur dans son corps | offset dans le reply (chemin normal) | `dl(T)` pour l'atteindre | verdict |
|---|---|---|---|---|---|
| `SEQUENCE` (4614-4635) | oui, c'est le seul | aucun (sessionid 16 o opaque, seqid, slotid, maxslots, status_flags) | 44+A (+36) | 0 (c'est le prédicat) | **non** (et c'est notre cas) |
| `GETFH` (3789-3805) | corpo jamais | aucun : `len + fh_handle` (`exportfs_encode_fh` : fsid/dev + ino + gen) | 88+A | `dl ≥ 4+len` | non |
| `PUTROOTFH/PUTFH/LOOKUP` | corpo jamais | corps vide (8 o de reply) | 88+A | 0 | non |
| `GETATTR`/`fattr4` (2923-3460) | corpo jamais | aucun : bitmap + `struct kstat`/`kstatfs` scalaires, FILEHANDLE (opaque), FSID (`dev_t`), FILEID/MOUNTED_ON_FILEID (`ino`), ACL/xattr/strings | 88+A | `dl ≈ 4·bmval+attrs` | non (mesuré : forme `getattr`) |
| `OPEN` (3888-3998) | corpo jamais | aucun : stateid (§ci-dessous) + `change_info4` (`inode` times) + bitmap | 88+A | 4+16+16+… | non |
| stateid (`nfsd4_encode_stateid` 3683-3694) | corpo jamais | aucun : `si_generation` + `si_opaque{clientid{boot,ident}} + so_id` = **index idr** (`nfs4state.c:961`, `state.h:51`) | (dans l'op) | — | non |
| `READDIR` (4260-4300) | corpo jamais | aucun : cookies = offsets, `dircount`, fattr4 d'entrée (fileid = `ino`) | 88+A | `dl = entrées` | non (mesuré : forme `readdir`) |
| `READ`/`READ_PLUS` (4084-4180) | corpo jamais | aucun : données de la page-cache (`xdr_write_pages`) | 88+A | `dl = count` | non |
| `WRITE`/`COMMIT` (4470-4481) | corpo jamais | aucun : `wr_verifier`/`co_verf` = 8 o calculés (`ktime`/boot), commit count | 88+A | 8 | non |
| `EXCHANGE_ID` (4495-4550) | corpo jamais | aucun : clientid opaque, `eir_flags`, `spa_how`, scope = `nn->nfsd_name` (chaîne), `so_major_id` = chaîne | 88+A | ~60 | non |
| `CREATE_SESSION` (4567-4605) | corpo jamais | aucun : sessionid 16 o générés (`gen_sessionid`), `channel_attrs4` entiers | 88+A | ~100 | non |
| `SECINFO`/`SECINFO_NO_NAME` (4817-4862) | corpo jamais | aucun : liste de flavors (entiers) | 88+A | `4+4·n` | non |
| fs_locations (2660-2730) | corpo jamais | aucun : `pathname4` (octets du dentry) + netaddr (chaînes) | 88+A | variable | non |
| `LOCK`/`LOCKT` denied (3814-3850) | corpo jamais (op non `OP_CACHEME`) | aucun : clientid opaque + owner `netobj` (donnée client) | 88+A | 32+owner | non |
| **erreurs** (statut + data) | oui (statut seul) | le statut 4 o ; les seules « data » sont `lock_denied`/`fattr` ci-dessus | 40+A / 88+A | 8 / variable | non |
| `GETXATTR`/`LISTXATTRS` (5020-5200) | corpo jamais | **aucun pointeur**, mais **octets non écrits** (§5) | 88+A | 12 / ≤3 | **non (pointeur)** ; **oui (résidu)** |
| `GETDEVICEINFO`/`LAYOUTGET` (PNFS) | — | — | — | — | **hors cible** : `CONFIG_NFSD_PNFS` absent (`System.map` : 0 symbole `pnfs`/`nfsd4_layout`) |

Conclusion §2 : **aucun encodeur ne sérialise une adresse** (confirme TF-1 §1.1, avec un
point de plus : `so_id` d'un stateid est un index `idr_find(&clp->cl_stateids, ...)`,
`nfs4state.c:2473`, pas un pointeur).

---

## 5. Octets réservés-puis-non-écrits (mission §3)

`xdr_reserve_space()` incrémente `buf->len` **à la réservation** (`xdr.c:801-820`) : tout
octet réservé et non écrit est *dans* le reply, donc **envoyé sur le fil** et **copié dans
`sl_data`**.

| # | chemin | octets | atteignable ? | file:line |
|---|---|---|---|---|
| H1 | **pad du tag** : `memcpy(p, tag, taglen); p += XDR_QUADLEN(taglen)` | `1..3` | **oui, toujours** (`T % 4 != 0`) | `nfs4xdr.c:5543-5546`, réservation `nfs4proc.c:2588` |
| H2 | **`LISTXATTRS`** : 12 o réservés pour (cookie, count), écrits seulement en fin de fonction ; le chemin `xdrlen > xdrleft && count == 0` fait `status = nfserr_toosmall; goto out` **sans écrire** et `toosmall` n'est pas dans la liste de troncature | **12** | **oui** (NFSv4.2 ; fichier avec un xattr `user.xxxxx` ≥5 car., `maxcount` = 8..11) | `nfs4xdr.c:5153`, `5182-5183`, `5215-5216`, `nfs4xdr.c:5425-5437` |
| H3 | **`GETXATTR`** : `nfsd4_vbuf_to_stream()` chemin rapide (`cplen = min(buflen, end-p)`, une seule réservation, `while (buflen)` sauté) → le pad XDR du dernier fragment n'est pas zéroté | `1..3` | **oui** (valeur dont la longueur n'est pas multiple de 4) | `nfs4xdr.c:5020-5050`, `5058-5084` |
| H4 | `fattr4` : `attrlen_p` réservé puis écrit seulement au succès ; + les 4 o de TYPE réservés avant le test `NF4BAD` | `4..8` | **théorique** : il faut un statut non tronquant (`nfserr_serverfault` sur `mode` inconnu, ou échec de `fs_locations`/`aclname`) | `nfs4xdr.c:3024-3026`, `3055-3062`, `3444` |
| H5 | `READ` : 8 o réservés puis `return nfserr_serverfault` si `page_len && RQ_SPLICE_OK` | 8 | non en pratique : `RQ_SPLICE_OK` est effacé sur les compounds NFSv4 (`nfs4xdr.c:2509`) | `nfs4xdr.c:4119-4130` |
| H6 | `GETDEVICEINFO` sans troncature | ≤`gd_maxcount` | **non** : PNFS absent du noyau | `nfs4xdr.c:4681-4690` |

Les autres encodeurs se tronquent eux-mêmes (`READDIR` `xdr_truncate_encode(start_offset)`
`nfs4xdr.c:3624`/`3677`, `READ/READLINK`, `fattr` sur `resource`) — d'où le classement.

**H2 et H3 sont nouveaux** par rapport à TF-1 §1.2 (qui concluait « 1-3 o de padding ») :
`H2` donne **12 octets contigus**, soit un pointeur complet, et c'est un statut d'erreur
*légitime* (`10005 toosmall`), pas un cas tordu.

---

## 6. Le seul canal pointeur réellement ouvert (et pourquoi il ne rapporte rien)

Chaîne : (1) `H2`/`H3` laissent `n` octets non écrits **dans le corps d'un op**, donc à un
offset **connu** du blob ; (2) `store_cache_entry` copie ce corps dans `sl_data` (page du
slot) ; (3) `replay_cache_entry` le ressort.

Pour que ces `n` octets soient un pointeur il faut qu'un reply **antérieur du même thread**
les ait écrits. Deux primitives de remplissage existent :

* **R1 — rejouer un blob DRC.** Un replay pur (`status wire == 11002`) renvoie
  `80+A + sl_datalen` octets dont le corps contient la fenêtre de page du slot, donc
  `sl_cred.cr_group_info` (`Succ+0x10`) et `sl_cred` des successeurs = des adresses
  absolues du tas. En plaçant la fenêtre de `H2` sur l'un de ces offsets, le blob caché
  contient un pointeur **valide et vérifiable** (c'est exactement ce que TF-2 §Q1 exploite
  déjà dans l'autre sens).
* **R2 — première génération de la page.** `rq_respages[0]` vient de `alloc_pages_node`
  (`svc.c:603`) : avant le premier reply du thread, la page contient ce que le buddy a
  rendu (résidu de slab / table de pages). C'est un vrai dump, mais **one-shot** par page
  et non répétable.

Aucune des deux ne donne une adresse **inconnue** : R1 ne rend que des adresses de la page
du slot (déjà lisibles par la fenêtre OOB) et R2 est un loterie à usage unique. **Ce canal
n'ajoute donc pas de source d'adresse** ; il ne fait que déplacer des octets connus.

---

## 7. Les 3 formes à tester en priorité (wave 2)

Chacune est un COMPOUND minimal, RPC AUTH_NULL/AUTH_UNIX, record marqué `0x80000000`,
session fraîche `CREATE_SESSION(maxreqs=4, ca_maxresp_cached = mrc)`.

### F1 — `pad` (ferme la route n°1, mesure le canal H1) — `mrc=100`, mv=1
```
COMPOUND(tag = 61 octets, minorversion=1, ops = [SEQUENCE(sid, seqid=1, slot=1, cachethis=1)])
```
* modèle : `A=64`, `dl=100`, `data_offset=0`.
* le reply **lui-même** montre le trou : `reply[93..96)` (pad du tag) n'a jamais été écrit.
* protocole : `--prime 40` envoie 40 replies dont `reply[93..96) = a5a5a5`
  (`SEQUENCE(slot 0, cachethis=0, tag=100 o)`), puis la forme : si `reply[93..96) == a5a5a5`
  **le résidu inter-requête est prouvé** (page de reply persistante + même thread).
* ce que ça doit donner : `hit > 0` ⇒ H1 réel ; `blob[93..96)` recopié dans le slot.
* lecture : rejouer la même requête (même `seqid`) → `reply2 = 80+A+100` octets,
  blob à `reply2[104:204]`, identique à `reply1[0:100]`.
* contrôle négatif `bound` : `T=128, mrc=100` ⇒ `36+128 = 164 > 100` ⇒ **aucun store**
  (le slot ne doit pas bouger) — vérifie la borne de `xdr_restrict_buflen`.

### F2 — `listxattr` (canal H2, 12 octets contigus) — `mrc=512`, mv=2
```
COMPOUND(tag=0, minorversion=2, ops=[SEQUENCE(sid,1,1,cachethis=1), PUTFH(fh), LISTXATTRS(cookie=0, maxcount=8)])
```
* pré-requis : un `user.xxxxx` (≥5 caractères après le préfixe) sur le fichier ; le script
  le crée par `SETXATTR` (`--xattr-name`, `--xattr-value`).
* modèle : `data_offset=80`, blob = `[PUTFH(8)][LISTXATTRS opnum+status(8)][12 o non écrits]`
  ⇒ **trou à `blob[16..28)`, soit `slot+0x57..0x63`**.
* attendu : `status op = 10005` (`toosmall`), `reply1` finit *exactement* après les 12 o,
  `hole.stale = true` si un reply antérieur y a laissé autre chose que des zéros.
* c'est la forme à combiner avec R1 : primer avec un replay armé (fenêtre `0x6C0`), puis F2 ;
  si `hole.pointers_in_hole` est non vide, on a un pointeur **dans le blob caché**.

### F3 — `getattr` (balayage complet des attributs) — `mrc=4096`, mv=1
```
COMPOUND(tag=0, mv=1, ops=[SEQUENCE(sid,1,1,cachethis=1), PUTFH(fh), GETATTR(bmval = supported_attrs)])
```
* le script demande d'abord `GETATTR(SUPPORTED_ATTRS)` pour récupérer le bitmap réel du
  serveur (`--bmval` permet de forcer), donc FILEHANDLE/FSID/FILEID/MOUNTED_ON_FILEID/ACL
  sont couverts s'ils sont supportés.
* modèle : `data_offset=80`, blob = `[PUTFH 8][GETATTR bitmap + attrs]` ; `--selftest`
  démontre que le scanner attrape un pointeur planté dans ce corps et le mappe
  (`off=0x44 → succ+1+0x2b`).
* attendu : **0 hit** — c'est le contrôle qui tue la formulation « un reply légitime porte
  une adresse » (variante minimale `getfh` = la forme non testée de `STATUS.md` §6 ;
  variante `readdir` = cookies + fattr4).

Ordre conseillé : `bound` → `pad` (avec `--prime 40`) → `getfh`/`getattr`/`readdir` →
`listxattr`/`getxattr`. Aucune de ces formes ne forge de champ de slot : `sl_cred` reste
légitime (`copy_cred`), donc le chemin `free_svc_cred()` d'un replay qui repasserait par le
store ne peut pas partir en `#PF`.

---

## 8. Impasses confirmées

1. **« Un op porte un pointeur »** : aucun encodeur ne sérialise d'adresse (TF-1 §1.1 +
   §4 ci-dessus ; `so_id` = index idr, `si_opaque` = `{boot, ident}`, fh = `exportfs`,
   fsid = `dev_t`, fileid = `ino`).
2. **« Assez de place avant l'échec SEQUENCE pour un corps d'op »** : non. `data_offset`
   n'est posé qu'après le corps SEQUENCE, et SEQUENCE est l'op 0 ⇒ le blob du bug finit
   dans l'en-tête d'op (preuve §3, bornée à 172 o).
3. **« Un tag plus long décale la copie sur un corps d'op »** : non, `T ≤ 128`
   (`NFSD4_MAX_TAGLEN`) et `dl = 44+align4(T)` ; un tag long ne fait que recopier *notre*
   tag dans le slot.
4. **« Un reply plus long laisse une queue périmée dans la copie »** : non, `sl_datalen =
   buf->len - base`, la copie s'arrête exactement à `buf->len` ; la queue périmée
   `[len_courant, len_précédent)` n'est **jamais** copiée.
5. **« PNFS (GETDEVICEINFO/LAYOUTGET) comme porteur »** : `CONFIG_NFSD_PNFS` absent de ce
   noyau (0 symbole `pnfs`/`nfsd4_layout` dans le `System.map` et dans `nfsd.ko`).
6. **« Le pad du tag comme source d'adresse »** : ≤3 octets, et le contenu vient d'un reply
   antérieur (donc de nous, sauf première génération de page).

---

## 9. Utilisation

```bash
# offline
experiments/tf_cached_reply.py --selftest        # 394 assertions, aucune socket
experiments/tf_cached_reply.py --dry-run --forms all   # hexdump des 9 formes
# lab wave 2
experiments/tf_cached_reply.py --host 10.0.0.7 --port 2049 --exec \
    --forms pad,getfh,getattr,readdir,listxattr --prime 40 --json tf_cached_reply.json
```
Sortie par forme : `reply1_len/status`, `len_ok` (comparaison au modèle), `pad`, `hole`,
`reply2_len`, `blob`, `blob_matches_reply1`, `verdict`
(`no-pointer` | `STALE-HOLE` | `POINTER`) et pour chaque hit
`off`, valeur, classe, `slot_field` (`succ+j+0x..`).

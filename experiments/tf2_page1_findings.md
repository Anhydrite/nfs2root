# TF-D — route indépendante « page+1 conn » (inst-4)

2026-11-28, `5.10.0-46-cloud-amd64` (Debian 5.10.262-1), nfsd 4.1/TCP en LXC
`10.0.3.50:2049`, inst-4 (`VM_CPUS=1`, `nproc=1`), driver
`experiments/tf2_page1.py` (fichier neuf ; aucun fichier existant modifié ;
`tf_live_endgame.py` / `tf_callback_model.py` copiés tels quels, ils manquaient
sur le snapshot disque d'inst-4). Logs : `experiments/tf2_page1_*.jsonl|.log`.

Tags : **[M]** mesuré ce run, **[M-kc]** mesuré avec l'instrument kcore
(vérification après coup, jamais une décision), **[MOD]** source/modèle.

---

## 0. État en une ligne

**Root : non.** La route « page+1 conn » n'est **pas encore validée** :
`conn_any = 0/20` victimes (page+1 jamais conn-shaped avec ce groom). Deux
résultats solides en revanche : (a) `cn_xpt_user.callback` **n'est pas** un
pointeur `.text` sur cette cible (nfsd est un module) — la prémisse du brief est
fausse ; (b) l'ancre du **haut de page (`0xF00`, pas `0xDE0`)** rend 4007 B de
page+1 et fait voter le slide **exact 13/20 (65 %)** au lieu de 1,3 % : c'est le
goulot P5 de TF-3/TF-4 qui tombe.

---

## 1. Ce qui est mesuré [M]

### 1.1 La fenêtre du haut de page est byte-exacte et lit toute la page+1
Ancre = **writer** à `0xF00` (copie de 100 B : `0xF47+100 = 0xFAB`, déborde de
11 B dans page+1), successeur à `0xF60`. `Z.next_page_off(0xF60) = 0x59`, donc
`blob[0x59:]` = `page1[0:4007]` (les 89 derniers octets de page+1 ne sont pas
lisibles). Vérification instrumentée (boot k3) :
`kc_page.blob_exact = 4007/4007`, `kc_census = {zero: 62}` → la fenêtre est une
lecture fidèle de la page, pas un décalage. **La raison pour laquelle
`zf_exploit4`/`tf_live_endgame` voyaient `n_words=0` est l'ancre** : avec
`0xDE0` (ou `0x6C0`) la fenêtre ne montre que 473 (resp. 1799) octets de
page+1 ; `0xF00` en montre 4007. *(Rappel : `arm_ok()` refuse 0xF00/0xF60 parce
que le vote « géométrie » a besoin de 2 enregistrements au-dessus ; ce refus ne
concerne pas la lecture de page+1, qui n'a besoin d'aucun enregistrement —
d'où l'armement direct via `ch.store(...)` dans `tf2_page1.py`.)*

### 1.2 Le slide tombe à 65 % avec cette ancre (13/20, 0 faux positif)
Run `r2`, même boot, vérité lue après coup : `_text = 0xffffffffb7400000`
→ `slide_truth = 0x36400000`. Sur 20 victimes du groom `WARM=48 NCONN=48
PRE=1 FILL=256` :

| mesure | k/n | % [IC Wilson 95 %] |
|---|---|---|
| mots `.text` dans page+1 (`text_words>0`) | 13/20 | 65,0 [43,3–81,9] |
| **vote pass-1 accepté et EXACT** (`Z.vote_slide`, profil `default`) | **13/20** | 65,0 [43,3–81,9] |
| vote accepté et **faux** | **0/13** | — |
| `conn_any` (≥1 chunk conn-shaped) | **0/20** | 0,0 [0,0–16,1] |

Quand `text_words=64`, la page+1 est une page d'objets à deux pointeurs `.text`
constants (`0xffffffffb8c334e0` = `KTEXT+slide+0x18334e0` (`tcp_prot`),
`0xffffffffb8c1a4c0`) et un pointeur tas — une page `struct socket`/`sock`
(les 48 transports pré-connectés du groom, cf. §2). Quand `text_words=0` la
page est nulle (62 chunks à zéro).

Coût : **8,2 s pour 20 victimes** (≈ 0,41 s/victime), 34 440 probes.

### 1.3 `callback` = pointeur **module**, pas `.text` : la prémisse du brief est fausse
Sur cette cible, **nfsd est un module** (`/proc/modules`: `nfsd 692224 … Live
0xffffffffc0ab6000`), donc `nfsd4_conn_lost` est dans la zone module :

```
$ grep nfsd4_conn_lost /proc/kallsyms
ffffffffc0ae5e10 t nfsd4_conn_lost   [nfsd]
```

et la base module est **randomisée par boot**, indépendamment du slide `.text` :

| boot | `_text` | slide `.text` | base module nfsd | `nfsd4_conn_lost` |
|---|---|---|---|---|
| k1/k3 | `0xffffffffac000000` | `0x2b000000` | `0xffffffffc0ab6000` | `0xffffffffc0ae5e10` |
| r2 | `0xffffffffb7400000` | `0x36400000` | `0xffffffffc0864000` | `0xffffffffc0893e10` |

Conséquences :
* `cn_xpt_user.callback` **ne donne pas le slide** (il donne la base module,
  `cb − 0x2fe10`, sans corrélation avec le slide `.text`) ; le champ `n_words`
  du vote pass-1 ne compte d'ailleurs jamais un pointeur module (fenêtre
  `0xffffffff8000_0000..0xffffffffc000_0000`).
* il reste un **excellent détecteur conn-shaped** (déjà dans `chain2.is_conn`
  via `in_mod(cb)`), et `cb − base_module = 0x2fe10` est stable.
* la voie « pointeur texte de page+1 = slide » reste possible, mais elle vient
  des *autres* objets de la page (§1.2), pas du conn.

### 1.4 Le buddy rend les pages order-0 **vers le bas**
Vérifié par l'instrument (peek k6) : page+1 d'une page de slots fraîche =
page allouée **juste avant** elle (page `kmalloc-512` à 8 objets, `inuse=8/8`,
= la `struct nfsd4_session` allouée juste avant le tableau de slots dans
`nfsd4_create_session`) ; en k3 (aucune allocation juste avant) page+1 est
restée **libre** (`inuse=0, objects=0`, 62 chunks nuls).
→ **pour que page+1 soit une page kmalloc-64 de conns, il faut allouer la page
de conns juste *avant* `CREATE_SESSION(victime)`**, pas après. C'est
`CONNS_WHEN=before` (en cours de mesure, §4).

---

## 2. Paramètres exacts du groom (à réutiliser tel quel)

```
# eq. r2 (mesure du slide) — inst-4, même invité que nfsd
sudo -n TF_KC=1 BOOT_ID=rN WARM=48 NCONN=48 PRE=1 FILL=256 TF_VICTIMS=20 \
  python3 ./tf2_page1.py 10.0.3.50 2049 rate
```

| knob | valeur r2 | rôle mesuré |
|---|---|---|
| `FILL` | 256 | sessions 42 slots jetables : saturent kmalloc-96 (page du victim pleine) |
| `WARM` | 48 | 48 sessions × 42 `group_info` (AUTH_UNIX 14 gids) = 2016 objets kmalloc-64 : vide la *partial list* de kmalloc-64, seule condition pour que SLUB redemande une page au buddy |
| `PRE` | 1 | les 48 transports TCP sont **connectés avant** `CREATE_SESSION` (sinon leurs allocations `socket`/`sock` volent page+1 — c'est exactement ce qu'on observe) |
| `NCONN` | 48 | `BIND_CONN_TO_SESSION` par transport (1 `nfsd4_conn` kmalloc-64 chacun) |
| `PRIME` | null | `prime_null` : **aucun** `group_info` alloué → page+1 n'est pas polluée par 42 GI |
| `ARM_OT` | `0xF00` | ancre du haut : 4007 B de page+1 lisibles (cf. §1.1) |
| `TF_KC` | 1 | instrument seulement (`_text`, `nfsd4_conn_lost`, kcore) |

Ordre par victime (`groom_victim`) : `FILL`/`WARM` une fois →
guard+sacrifice+`CREATE_SESSION(42)` → `prime_null` → découverte (mark-then-
disarm, 42 writers) → wire map → **armement direct du writer `0xF00`** (2
stores) → lecture fenêtre → spray de conns → relecture.

Contraintes dures apprises ici (**ne pas refaire**) :
* `DESTROY_SESSION` d'une session dont un slot a été armé/marqué →
  `free_svc_cred → put_group_info(GROUP_INFO)` décremente la page RO
  `cpu_entry_area` → `#PF` dans `nfsd4_put_session_locked+0x107`
  (`CR2=0xfffffe0000000008`) puis *soft lockups* en cascade (box perdue).
  **Toujours** désarmer (store `build_disarm()`, gi=0) avant de détruire une
  session : `disarm_sid()` dans `tf2_page1.py`.
* Une page+1 lisible ne garantit pas son immobilité : `blob_exact` chute
  (4007 → 3062) quand la page change entre la lecture et la lecture kcore
  (20 s plus tard) ; conclure sur `blob_exact` mesuré *immédiatement*.

---

## 3. Ce qui échoue (le vrai point à corriger)

**`conn_any = 0/20`** : avec ce groom, page+1 n'est jamais une page de
`nfsd4_conn`. Diagnostic mesuré :

1. les 48 conns, bien qu'alloués *après* la page des slots, ne déclenchent
   **aucune** nouvelle page kmalloc-64 quand la partial list n'est pas vidée
   (k3 : 200 conns quand même, page+1 nulle) ;
2. quand on la vide (`WARM=48`) et qu'on connecte les sockets avant, page+1 est
   une page `struct socket`/`sock` **allouée avant** la page de slots (§1.4) —
   occupant physiquement page+1, donc la place est prise ;
3. la course est donc gagnée par « qui a alloué une page order-0 juste avant
   `CREATE_SESSION(victime)` ». Il faut y placer la page kmalloc-64 des conns.

---

## 4. Prochaines actions (ordre)

1. `CONNS_WHEN=before` (implémenté) : les `NCONN` conns sont liés à la session
   *home* (`ch.carrier`) **avant** `CREATE_SESSION` du victim, avec
   `SAC=0 GUARD=0` pour que la page de slots soit réellement fraîche → page+1
   doit être la page des conns. Mesure ≥40 victimes + `kc_neigh` (dump des
   pages −3..+3 autour de la page de slots : cache et nb de conns) pour
   trancher.
2. Une fois `conn_any>0` : reconstruction de A par les liens `cn_persession`
   (`derive_base`), contrôle kcore de `A`, du `callback` et du back-pointer
   `*(xp+0x1e0)==A+0x18`.
3. Free/reclaim : vehicle (1 `DESTROY_SESSION` forgé, correction n°1 → aucune
   SEQUENCE entre le free et l'allocation consommatrice), 3 noms
   `EXCHANGE_ID` LIFO `A, A+0x40, A+0x80`, vérification par **relecture de la
   fenêtre** (égalité byte-exacte chunk ≡ payload) puis `close(fd A)`.
4. Le slide n'est plus le facteur limitant (§1.2) : viser un run où la page+1
   est à la fois conn-shaped **et** vote (mesuré : disjoint aujourd'hui, d'où
   `joint = 0/20`), ou consommer `tf2_page1.py`-style une victime dédiée pour
   le slide (65 %) et une autre pour le conn.

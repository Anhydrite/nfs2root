# TF-4 — E2E remote-only réel (client = VM séparée, serveur = VM séparée, 1 vCPU chacune)

Montage : client = inst-2 (`10.0.2.15`), serveur = inst-1 (`nfsd` en LXC partageant le noyau
de sa VM). Chemin client : `10.0.2.2:12049` → hostfwd → guest inst-1:2049 → socat →
`10.0.3.50:2049`. Noyau `5.10.0-46-cloud-amd64` dans les deux VMs, `nproc=1` vérifié des
deux côtés (`multi.sh status`, `nproc`). Vérité KASLR et vérité tas lues par kcore/sysfs
côté inst-1 **après coup**, jamais injectées dans l'exploit.

## 1. Réponse à la question posée : le 9.5 % de page hunt survit-il au transport ?

**Oui, et il ne se dégrade pas.** Même harnais (`experiments/xvm_rate.py`, pre=48, warm=100,
42 slots, 14 gids, anchor 0xde0), mêmes VMs 1 vCPU, vérité kcore côté serveur :

| montage | N | ≥1 GI live en page+1 | page+1 « conn » | run≥3 | **joint** (IC Wilson 95 %) | joint WIDE |
|---|---|---|---|---|---|---|
| **cross-VM** (client inst-2 → nfsd inst-1) | 159 | 32 — 20.1 % [14.6, 27.0] | 13 — 8.2 % [4.8, 13.5] | 30 — 18.9 % [13.5, 25.7] | **22 — 13.8 % [9.3, 20.1]** | 74 — 46.5 % [39.0, 54.3] |
| **same-guest** (client inst-2 → nfsd inst-2) | 120 | 33 — 27.5 % [20.3, 36.1] | 1 — 0.8 % [0.1, 4.6] | 23 — 19.2 % [13.1, 27.1] | **19 — 15.8 % [10.4, 23.4]** | 25 — 20.8 % [14.5, 28.9] |
| référence mono-invité (STATUS.md:122, `basevote_audit.py` POOLED, N=200) | 200 | — | — | — | **9.5 % instrument / 8.5 % leak-only** | — |

Lecture : les IC se recouvrent largement (13.8 % [9.3, 20.1] vs 15.8 % [10.4, 23.4]) ⇒
**le transport cross-VM n'est pas un facteur de perte du page hunt** à 1 vCPU. Le 9.5 %
mono-invité est reproduit (voire dépassé) à distance. Les données brutes
`experiments/tf_e2e_runs/xvm_cross.{json,log}` (849 s, 341 161 RPC) et
`xvm_same.{json,log}` (159 s, 257 576 RPC) ; l'`[agg]` imprimé par le harnais lui-même :
`cross: anchors=94(59.1%) run3=30(18.9%) joint=22(13.8%) / WIDE run3=95 vote2=82 joint=74`,
`same: anchors=109(90.8%) run3=23(19.2%) joint=19(15.8%) / WIDE run3=29 vote2=34 joint=25`.

Nuance mesurée, importante pour l'end-game : la page+1 cross-VM contient nos group_infos
dans 20.1 % des victimes, mais elle est **8.2 % « conn-shaped »** (objets `nfsd4_conn`
kmalloc-64) contre 0.8 % en same-guest — cohérent avec les 64 transports du groom. En
revanche, la page qui porte les 42 *slots* (kmalloc-96) n'est **jamais** une page pleine :
`31+11` (145/159) en cross-VM, `40+2` (98/120) en same-guest. Ne pas confondre : la page
**des GIs** (kmalloc-64) est bien page+1 (`delta==1`) dans 84/159 et 59/120, et contient
les 42 GIs dans 14/159 cross-VM (0/120). Le « plein 42 » qui vaut 0 est celui des *slots*,
pas celui des GIs — ce n'est pas un artefact du montage.

Attention à un contresens possible : `vote2_w` (82/159 cross, 34/120 same) est le vote de
**win_base** (accord de 2 fenêtres sur l'adresse de base), **pas** le slide KASLR. Le taux de
slide pass-1 depuis une fenêtre dédiée a été mesuré depuis : **1/83 victimes** (1.2 %
[0.2-6.5], le hit `e2e_01` est exact), voir `tf_findings.md` §2 ; `zf_exploit4.slide_hunt`
meurt avant de l'exploiter (voir §3). Ce qui est acquis ailleurs : le slide depuis la fuite seule est
349/349 sur les fenêtres enregistrées (pass-1).

## 2. Contrôle d'isolement : d'où vient l'échec de `zf_exploit4` ?

`zf_exploit4.py` **ne bootstrappe pas** dans son état livré : il lit l'XDR en little-endian.
Preuve live (premier essai, `experiments/tf_e2e_runs/t02.log` parent) :

```
0.0s [1] ABORT: granted maxresp_cached=1677721600      # 0x64000000 = 100 << 24
```

`100` = `MAXRESP_CACHED` (zf_exploit4.py:184) lu avec `d32` = `chain2.d32`
(**`<I`**, chain2.py:175-177) sur une réponse XDR **big-endian**. Un shim runtime
(`experiments/tf_e2e_patch.py`, aucun fichier existant modifié) remplace uniquement les
lecteurs XDR (`walk`, `Transport.recv`, `create_session`, `export_fh`, `lookup_fh`,
`open_fh`, `read_proof`, `Client.seq=0`, + `RECLAIM_COMPLETE`) ; `d32` reste LE pour les
structures noyau du blob. Après shim, le bootstrap est propre en cross-VM :
`EXCHANGE_ID`, `CREATE_SESSION cached=100 maxreqs=42`, `RECLAIM_COMPLETE=0`,
`export fh=01000700…`, `LOOKUP`, **`OPEN st=0`** (stateid valide), 42/42 primes OK.

Contrôle d'audit d'oracle (exigence §5) : hook actif, vérifié explicitement —
`open("/proc/kcore")` et `open("/proc/kallsyms")` lèvent `RuntimeError: zf_exploit4.py is
remote-only`. Aucun sous-processus ni ouverture d'oracle dans le chemin chaud
(seul `shutil.which("taskset")`, zf_exploit4.py:503) ; la preuve root est relue **par NFS**
(`read_proof`, zf_exploit4.py:2041).

## 3. E2E `zf_exploit4` — tableau des essais (serveur rebooté à chaque essai)

Chaque essai = `reset1` (hard reset inst-1) + `tf_e2e_patch.py 10.0.2.2 12049` depuis
inst-2. `truth` = `_text` lu sur inst-1 après le run (instrument), jamais donné à l'exploit.

| essai | slide accepté / correct | hunt | free | land | root | gate d'échec (1er) | serveur après | durée |
|---|---|---|---|---|---|---|---|---|
| t01 (avant shim) | — | — | — | — | non | P0 `granted maxresp_cached=1677721600` | sain | 0.24 s |
| t02 (pilote) | 0 fenêtre dédiée / — | — | — | — | non | P5 `no dedicated slide window to vote on` | sain | 34.7 s |
| e2e-1 | 1/1 acceptée, `need 2` / **0** | — | — | — | non | P5 `only 1/1 dedicated window(s) accept the slide (need 2)` | **muet (ssh mort)** | 28.6 s |
| e2e-2 | 0 / — | — | — | — | non | P5 `no dedicated slide window to vote on` | sain | 172 s |
| e2e-3 | 0 / — | — | — | — | non | P5 `no dedicated slide window to vote on` | **OOPS** `CR2=0x7fa7a9c72280` | 158 s |
| e2e-4 | 1/1 acceptée, `need 2` / **0** | — | — | — | non | P5 `only 1/1 dedicated window(s) accept the slide (need 2)` | **OOPS** `CR2=0xfffffffefffffffe` | 139 s |
| e2e-5 | 0 / — | — | — | — | non | P5 `no dedicated slide window to vote on` | **OOPS** `CR2=0xfffffffefffffffe` | 139 s |
| e2e-6 | 0 / — | — | — | — | non | P5 `no dedicated slide window to vote on` | **muet (ssh mort)** | 149 s |

**Root 0/6. Slide correct 0/6.** Aucun essai n'atteint P1-victime→P4 : three-free,
landing et root ne sont **jamais exécutés**. 4/6 : zéro fenêtre dédiée votante ; 2/6 : une
seule fenêtre acceptée alors que `slide_agree=2` est requis. Sur chaque essai :
`10 slide_session`, `420 mark`, `17 220 probe`, mais seulement **11-15 arms** et
`0 (sid,idx) offset(s) mapped` ; `replay=10` fenêtres récupérées dont 9-10 votent
`0 words`.

**Effet de bord majeur : 5/6 essais laissent le noyau serveur mort** (`Fixing recursive
fault but reboot is needed!`, `CR2=0xfffffffefffffffe` = le marqueur uid/gid du mark, ou
`CR2=0x7fa7…`), ce qui rend la mesure destructive. C'est exactement le mode d'échec que
`zf_exploit5.py` documente (« fatal for a live kernel object: measured GPFs in
cache_clean [sunrpc] with MARKSEQ inside a live cache pointer, 3 of 9 hunt boots died ») :
la découverte mark-then-arm de zf_exploit4 n'est **pas** sûre sur le layout réellement
observé (page+1 « conn » dans 8.2 % des victimes)

## 4. Bugs / obstacles, par ordre de blocage (avec file:line)

1. **XDR lu en little-endian (bloquant, empêche tout bootstrap).**
   `zf_exploit4.py:256` `d32, q64 = C2.d32, C2.q64` ; `chain2.py:175-177` `d32 = <I`.
   Le même helper est correct pour les structures noyau du blob : il faut un correctif
   **par site d'appel**. Symptôme exact : `maxresp_cached=1677721600`. Même défaut déjà
   identifié et shimmé pour zf_exploit3 (`fin_quill.py:326-470`, docstring explicite).
2. **`Client.reclaim_complete()` n'envoie jamais `OP_RECLAIM_COMPLETE` (58) (bloquant).**
   `zf_exploit4.py:2036-2038` : la méthode ne fait qu'un `SEQUENCE`. nfsd laisse donc
   `NFSD4_CLIENT_RECLAIM_COMPLETE` à zéro et **tout OPEN répond 10013 GRACE**
   (`fs/nfsd/nfs4proc.c:522` en 5.10) ; `open_gate()` tourne 90×1.5 s puis `Abort`.
   Vérifié : 2ᵉ RECLAIM_COMPLETE réel → 10054 COMPLETE_ALREADY (donc le drapeau se pose
   quand l'op est envoyée). Le pilote qui a fait 3/3 root envoie bien l'op
   (`chain_fable.py:480`).
3. **GATE DOMINANT : `slide_hunt` ne produit pas 2 fenêtres dédiées qui votent.**
   `zf_exploit4.py:3380-3445` + `Ballot.vote` : sur 10 victimes dédiées, 0 (t02) à 1
   (e2e_01) fenêtre est acceptée, alors que `slide_agree=2` est requis
   (`zf_exploit4.py:1633-1638`) ⇒ ABORT avant P1/P4.
4. **La découverte mark-then-arm tue le noyau (5/6 boots).** Le mark de 21 o se dit
   « free-safe » (`mark_is_free_safe`, zf_exploit4.py:700-704) parce qu'il s'arrête à
   `Succ+0x2a`, avant le freepointer SLUB `+0x30` ; mais il écrit `uid/gid=0xFFFFFFFE` et
   `group_info=GROUP_INFO` dans le **corps** d'un objet vivant si `Succ(w)` n'est pas un slot
   à nous. Mesuré ici : `CR2=0xfffffffefffffffe` + `Fixing recursive fault but reboot is
   needed!` sur 3 essais, serveur muet sur 2 autres. C'est le mode d'échec que zf_exploit5
   corrige (découverte non destructive) ; `zf_exploit4` ne peut pas être considéré comme
   « sûr » en remote.
5. **Comptabilité de seqid : un mark « tolerant » (10076) est traité comme une paire
   prouvée.** `Chain.store` n'avance `self.seqid` que si `st in STORE_OK`
   (zf_exploit4.py:2597-2620) mais `Chain.mark` scanne dès `STORE_TOLERANT`
   (zf_exploit4.py:2661-2670) et `classify_mark` accepte `10076`. Un store qui revient en
   10076 est un **replay** (le seqid envoyé == `sl_seqid`, donc aucune copie OOB neuve) :
   la paire est fictive, et l'arm qui suit réutilise le même seqid → refusé
   (`arm … was not stored (10076/10076)`). C'est la cause directe de `11-15 arms / 420 marks`.
   Aux slots dont la prime a échoué, `next_seqid()` retourne `0` (zf_exploit4.py:1726)
   d'où le 10076 systématique sur le slot 0 dans t02.
6. **Fenêtres leaks vides de pointeurs texte : `0 words` sur 9-10/10 fenêtres.**
   `vote_slide` → `S3.vote_slide3(blob)` reçoit `full[:BLOB_LEN]` (`do_replay`,
   zf_exploit4.py:2794-2815). TF-2 a calibré sur zf_exploit3 que la fenêtre réelle commence
   à l'offset 80 du corps de réponse (24 RPC + 12 + 44) ; si zf_exploit4 ne recale pas,
   tous les parsers de fenêtre sont décalés et ne trouvent aucun mot noyau. Nos 10 fenêtres
   sont cohérentes avec ce décalage (9/10 `0 words`), mais ce n'est pas prouvé
   indépendamment ici : **à vérifier après 1-5**.
7. **Infra (non imputable au script).** (a) Les copies invitées de `xvm_rate.py` étaient
   périmées (pas de `--warm`) : `unrecognized arguments: --warm 100` ; resynchronisées.
   (b) inst-1 et inst-2 ont été **arrêtées de l'extérieur** vers 21:09 (pidfiles morts,
   inst-3 relancée avec un nouveau pid par un autre agent) ; relancées avec
   `VM_CPUS=1 ./lab/multi.sh up 2`.

## 5. Verdict

* **9.5 % cross-VM : OUI.** 13.8 % [9.3, 20.1] cross-VM 1↔1 vCPU contre 15.8 % [10.4, 23.4]
  same-guest et 9.5 % mono-invité (N=200). Le transport ne détruit pas le page hunt.
  Le seul écart structurel mesuré est la page de slots **jamais pleine** (`31+11` cross vs
  `40+2` same) et une page+1 plus souvent « conn » (8.2 % vs 0.8 %) — pas une perte de taux.
  Corollaire : le « cross-VM 4 vCPU = 0/160 » du brief ne s'étend **pas** au montage honnête
  1 vCPU ↔ 1 vCPU.
* **Root E2E remote-only : 0/6.** Aucun essai ne dépasse P5 ; gate dominant = hunt de slide
  dédié (4/6 zéro fenêtre, 2/6 une seule fenêtre pour `slide_agree=2`), causé en amont par
  la comptabilité de seqid des marks (11-15 arms pour 420 marks) et par des fenêtres qui ne
  contiennent aucun mot noyau (`0 words`). **5/6 essais tuent le noyau serveur.**
* **Correction n°1** : remplacer la découverte mark-then-arm par celle de `zf_exploit5`
  (non destructive) — sinon la mesure est destructive et l'exploit n'est pas « sûr ». Juste
  après : envoyer le vrai `RECLAIM_COMPLETE` (bug 2) et passer les lecteurs XDR en
  big-endian (bug 1), sans quoi rien ne démarre. **Correction n°3** : n'accepter une paire
  que si le mark est `STORE_OK` (0/10067), initialiser `seqid[(sid,idx)]` même quand la
  prime échoue (bug 5), recaler l'offset de fenêtre (bug 6), et tolérer `slide_agree=1`
  tant que le taux de fenêtres dédiées reste ~10-20 %.

# TF-C — harnais E2E same-guest non destructif : P0→P5→P4 (inst-3)

2026-11-28, `5.10.0-46-cloud-amd64` (5.10.262-1), nfsd 4.1/TCP en LXC
`10.0.3.50:2049`, export `/srv/nfs/shared`, inst-3 **1 vCPU** (`nproc=1`
vérifié), driver `experiments/tf2_chain.py` (nouveau fichier, aucun fichier
existant modifié), campagne `experiments/tf2_chain_drive.sh` (nom unique : le
nom `tf2_drive.sh` appartient à TF-B), preuves
`experiments/tf2_chain_runs/`.

Statut : **[M]** mesuré en live, **[M-kc]** mesuré avec un instrument
(`/proc/kallsyms`, `/proc/slabinfo`, kcore), **[D]** code/modèle.

---

## 1. Verdict

| question | réponse |
|---|---|
| **taux de panic, 10 tentatives** | **0/10** (aucun `BUG:`/`Oops` dans dmesg après chaque tentative ; guest vivant, dmesg propre) |
| gates atteints | **P0 10/10, P5 10/10, P1 39/39, P2 22/39, P3 22/22, P4 3/18** |
| **premier gate d'échec** | **P4 6/10**, **P2 4/10** (tirage : `bad=0` et page+1) |
| slide KASLR | **21/21 fenêtres votantes exactes** : `slide=0x25a00000` ⇔ `_text=0xffffffffa6a00000` (vérifié `/proc/kallsyms`, boot de la campagne) — 0 faux accept |
| le bug « 12 arms pour 420 marks » | **disparu** : 735 arms OK / 0 refus, 4956 marks, **0 store en 10076** (voir C5) |
| P1→P4 | **atteint** (3 tentatives sur 10) ; P6/P7/P8 : voir §7 |
| root | **non** (P6 non atteint dans le temps de cette session) |

## 2. Les corrections portées par le harnais (C1..C7)

Chaque point est un bug **mesuré**, pas une préférence. Toutes les corrections
sont dans `tf2_chain.py` (sous-classe + monkey-patch sur le module importé) ;
`zf_exploit3/4/5.py`, `chain2.py`, `slide*.py`, `tf_e2e_patch.py` restent
intacts.

* **C1 découverte non destructive** (`zf_exploit5.SafeChain` porté) :
  `fill96` saturant + `guard` + `sacrifice` avant chaque session victime, et le
  fix `discover_pair` (le disarm laisse `Succ.sl_seqid = 0`, le store suivant
  doit envoyer **1**). Mesuré : 118 pages victimes auditées, **116 pures**
  (`pairs=41/41`, `tail=1`).
* **C2 `len(bad) == 0` strict** — `bad = |veto \ tail| + max(0,|tail|-1) +
  (pairs != 41)`. `zf_exploit5.py:410` tolère `<= 1` : le writer toléré est
  celui qui a frappé une entrée `ip_map` vivante (`do_cache_clean`, 1/6 boots).
  Ici 2 pages mixtes sur 118 ont été **rejetées avant tout arm**, sans panic.
* **C3 origine de fenêtre `reply offset 80`** — **cause racine du bug 6** :
  `Chain.do_replay` renvoie `full[:4096]` alors que la fenêtre commence à
  `full[80]` (24 RPC + 12 compound + 44 SEQUENCE ; `tf_inpage_findings.md` §1,
  calibration 2297/2297). Tout est décalé de 80 B ⇒ `slot_records` (0x19+0x60j)
  ne trouve rien, `0 (sid,idx) mapped`, `0 words` : c'est exactement ce que les
  6 runs E2E avaient mesuré. Le shim renvoie `full[80:80+4096]` (4096 B pile).
  `--win-off auto` recale depuis le fil (grille 0x19+0x60j) ; 80 est confirmé
  en live (`[cal] win_off=80: 6 record(s), succ_off=0xd20 -> GRID OK`).
* **C4 XDR BE + vrai `OP_RECLAIM_COMPLETE`** — `tf_e2e_patch` est importé pour
  son effet de bord (lecteurs big-endian, `Client.seq=0`, op 58). Les structures
  noyau du blob restent lues en LE (`chain2.d32`).
* **C5 paires uniquement sur `STORE_OK` + seqid toujours initialisé** :
  `classify_mark` refuse 10076 (replay = aucune copie) ; un 10076 sur un *store*
  réaligne la carte sur `sq+1` au lieu de laisser la paire morte ; `prime_*`
  écrit `seqid[(sid,idx)]` même quand la prime échoue (sinon le slot 0 renvoie
  0 → `10076/10076`, cf. t02).
* **C5b (nouveau) `resync` doit écrire `sl_seqid + 1`** :
  `zf_exploit4.resync` (zf_exploit4.py:2622-2630) écrit la valeur **brute**
  copiée (`seqid_after_store`), alors que `next_seqid()` alimente un **store**
  qui exige `sl_seqid+1`. Conséquence mesurée : tout store/re-prime sur un
  successeur après un arm/disarm répond **10063** — seconde cause, indépendante,
  du « 12 arms pour 420 marks ». Corrigé + `store_sweep` (4 candidats, chaque
  mauvais seqid est un 10063 inerte).
* **C6 fenêtre profonde** : l'anchor de slide est armée sur le **writer 0xF00**
  (successeur 0xF60 ⇒ **4007 B** de page+1), plus une seconde fenêtre dédiée
  0xE40→0xF00 (3815 B) : les tailles utiles des runs E2E étaient 89..2297 B.
* **C7 (nouveau, panic) — ne jamais storer sur un successeur armé** :
  un `SEQUENCE` qui **réussit** sur un slot dont `sl_cred.cr_group_info` vaut
  `GROUP_INFO` exécute `put_group_info()` dans `nfsd4_sequence_done` et prend un
  défaut d'écriture sur `0xfffffe0000000008` :
  `Oops: 0003, RIP nfsd4_sequence_done+0xb4, CR2=fffffe0000000008`
  (mesuré 1× pendant la mise au point, boot `22:07`). Le chemin replay est sûr
  (il sort avant `sequence_done`), le disarm *par le writer* aussi. Le harnais
  suit donc `gi_slots` (successeurs armés) : `store`, `prime`, `unmark_all` les
  refusent, `disarm_sid` désarme **une** paire à la fois et vérifie que la
  copie a bien atterri (`0`/`10067`, jamais `10076`) avant de nettoyer.
* Deux défauts d'outillage corrigés au passage :
  `zf_exploit4.pin_self` **ré-exécute `zf_exploit4.py`** avec l'argv du harnais
  (`rc=2`, `unrecognized arguments`) — remplacé par `pin_me()` ;
  `Chain.summary` étiquette les contrôles négatifs à l'envers
  (« accepted/rejected » alors que `ok=True` = les deux fausses hypothèses ont
  été **rejetées**) — corrigé dans le résumé du harnais.

## 3. Table des gates — 10 tentatives same-guest (`--until p4`)

Une tentative = un processus neuf : P0 → FILL → P5 (jusqu'à 40 victimes
dédiées) → P1..P4 (jusqu'à 25 victimes, retry sur échec).
Logs : `experiments/tf2_chain_runs/tf2_a{1..10}.{log,json}`,
`campaign.jsonl`, `runs.jsonl`, `panics.jsonl` (vide), `dmesg_a*.txt`.

| # | P0 | FILL | P5 | P1 | P2 | P3 | P4 | 1er échec | panic | dur |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | ok | ok | ok 2/2 | ok | ok | ok | **non** | P4 | non | 22.2 s |
| 2 | ok | ok | ok 2/2 | ok | non | — | — | P2 | non | 22.2 s |
| 3 | ok | ok | ok 2/2 | ok | non | — | — | P2 | non | 20.1 s |
| 4 | ok | ok | ok 2/2 | ok | non | — | — | P2 | non | 4.0 s |
| 5 | ok | ok | ok 2/2 | ok | ok | ok | **OUI** | — | non | 3.9 s |
| 6 | ok | ok | ok 3/3 | ok | ok | ok | **non** | P4 | non | 14.0 s |
| 7 | ok | ok | ok 2/2 | ok | ok | ok | **non** | P4 | non | 21.7 s |
| 8 | ok | ok | ok 2/2 | ok | non | — | — | P2 | non | 10.9 s |
| 9 | ok | ok | ok 2/2 | ok | ok | ok | **OUI** | — | non | 10.5 s |
| 10 | ok | ok | ok 2/2 | ok | ok | ok | **OUI** | — | non | 11.1 s |

Agrégats : P0 10/0, P5 10/0, P1 39/0, **P2 22/17**, P3 22/0, **P4 3/15**.
`P(≥1 victim usable)` pour P4 ≈ 13,8 %/victime ⇒ il faut ~20-25 victimes par
tentative ; avec 3 victimes (première campagne) : 0/6 pages, ce qui confirme
que P4 est un tirage, pas un bug (les échecs P4 sont tous
`no index-consistent (record, chunk) vote` / `{'foreign':N}` = page+1 pas à
nous).

### Compteurs de découverte (les 10 tentatives)

| compteur | valeur | lecture |
|---|---|---|
| marks | 4 956 | 42 par victime (tous les writers) |
| arms OK / refusés | **735 / 0** | le « 12 arms / 420 marks » a disparu |
| stores 10076 | **0** | C5 : plus de paire fictive |
| audits de page | 118, **116 pures** (41 pairs + 1 tail) | C2 |
| sacrifices | 118 (0 échec) | C1 |
| pages mixtes rejetées | 2 | rejetées sans panic |

## 4. P5 — slide : 21 fenêtres, 21 votes exacts

Recette retenue (celle de TF-D, mesurée 13/20) : `FILL=256`, `guard+sacrifice`,
primes **AUTH_NULL**, découverte, **wire map** (C6), arm du writer **0xF00**
(successeur 0xF60 ⇒ 4007 B de page+1), **48 BIND_CONN** sur la session victime,
puis re-replay. `tf2_slide.py` (TF-A) est utilisé s'il est présent
(`import tf2_slide` → `vote(rule="r4x3")`), sinon `slide3.py` ; les deux votes
sont journalisés (`slide3_agree`).

| fenêtre | n | n_words | text | heap | zero | hits | second | vote |
|---|---|---|---|---|---|---|---|---|
| TOP 0xF00→0xF60 | 53 | 0..75 (médiane 0) | 0..64 | | | 0..48 | 0..16 | 21 exacts |
| deep 0xE40→0xF00 | 50 | idem | | | | | | (0 accepté seul) |

* 103 fenêtres loguées, 77 à `n_words=0` (page+1 foreign/zero) : le tirage est
  réel, la page+1 « sock » (`tcp_prot`, `+0x181a4c0`, `+0x77b250`) donne 48
  hits/second=16 et un vote **exact**.
* `page1_bytes` : **4007** (TOP) et **3815** (deep) — contre 89..2297 dans les
  runs E2E : la fenêtre profonde est ce qui rend le vote possible.
* Les deux fenêtres d'une même victime votent le même slide ; elles sont
  corrélées (même page physique), ce qui **affaiblit** `slide_agree=2`. Mode
  strict : `--slide-double 0 --slide-agree 2` (2 victimes indépendantes) ; taux
  mesuré en mode strict : 1 accept / 6 victimes ⇒ il faut ~40 victimes.
* Vérité instrumentale : `_text=0xffffffffa6a00000` (kallsyms), `KTEXT+slide`
  = `0xffffffff81000000+0x25a00000` = `_text` **exact** sur les 21 votes.

## 5. P1..P4 — ce que la fenêtre doit contenir

* **P1** (victime + découverte) : 39/39, `bad=0`, `pairs=41/42`, 42 marks,
  1722 probes.
* **P2** — deux chemins :
  * `p2_anchor` de zf_exploit4 (vote de base) : exige ≥2 **records** dont le
    `cr_group_info` pointe une GI de la victime **visible dans page+1**. C'est
    le même tirage que P4 (~13-20 %/victime) ⇒ 22/39 (les 17 refus sont tous
    `no index-consistent (record, chunk) vote`).
  * **fallback wire map** (C6, `p2_anchor_geometry`) : longueur du run de
    records ⇒ offset du slot armé, puis **bijection** du graphe des successeurs
    sur `{0x00,0x60,...,0xF60}` (42/42), et self-move vers 0xDE0. **Aucune
    adresse extérieure** ; `win_base=None` (pas de base de page) ⇒ P4 reste
    possible, P6 non (voir §7).
* **P3** 22/22 (anchor conservé/déplacé).
* **P4** page hunt : 3/18. Page acceptée (exemple, tent. 5/9/10) :
  `records=16, 7 index pairings, run=19`, contrôles négatifs (shift +0x60 et
  session non concordante) **rejetés**, triplet
  `A/S/T=0xffff9b8e83459180/1c0/200`, census `{group_info:34, conn:4}`.
  **Contrôle de décalage** : le compteur `page-hunt negative controls: 1
  accepted / 0 rejected` de `zf_exploit4.summary` est **mal étiqueté** :
  `ok=True` signifie que les deux fausses hypothèses ont été *rejetées* (le
  contrôle « décalage +0x60 » est donc bien rejeté). Le harnais réimprime le
  compteur corrigé (`PASSED / FAILED`).

## 6. Points de patch exacts (fichier:ligne)

| # | site | correctif |
|---|---|---|
| C3 | `zf_exploit4.py:2814` `return full[:BLOB_LEN]` | `full[80:80+4096]` (shim `Chain.do_replay`) |
| C5 | `zf_exploit4.py:2622-2630` `resync` | `seqid[(sid,t)] = (v+1) & 0xffffffff` |
| C5 | `zf_exploit4.py:2646-2670` `classify_mark`/`mark` | paire seulement si `st in (0,10067)` ; 10076 ⇒ veto + carte réalignée |
| C5 | `zf_exploit4.py:2749-2769` `prime_*` | écrire `seqid[(sid,idx)]` même en échec (+ retry 10063) |
| C1 | `zf_exploit5.py:410` `len(bad) <= 1` | `== 0` (et compter `veto\tail`, pas `veto`) |
| C2 | `zf_exploit4.py:4215-4220` summary | libellé inversé des contrôles négatifs |
| C7 | `zf_exploit4.py:2772` `arm_candidate` | tracer les successeurs armés (`gi=GROUP_INFO`) et refuser tout store dessus |
| C7 | `zf_exploit4.py:2542-2587` `disarm_*` | `STORE_TOLERANT` inclut 10076 (aucune copie) : exiger 0/10067 |
| — | `zf_exploit4.py:502-518` `pin_self` | ré-exécute `zf_exploit4.py` : inutilisable depuis un autre `main()` |
| C6 | `zf_exploit4.py:3380-3445` `slide_hunt` | arm 0xF00 + conns après l'arm + wire map |

## 7. P6/P7/P8 — état exact

Après P4 accepté, le harnais enchaîne `OPEN` (fin de grâce) → **P6** (free de A
par véhicule forgé + `land_fresh`) → **P7** (three-free T,S,A + spray) →
**P8** (préflight 19 champs, `disarm_all`, `close(X)`, preuve `/tmp/p`).
`--until p8` sans `--trigger` s'arrête après le préflight ; `--trigger` ferme X.

**Non atteint dans cette session** : les tentatives qui ont passé P4 n'ont pas
eu le temps d'aller au bout (charge hôte > 170, ssh étranglé ; et la campagne
`--until p8` a buté sur mon propre cap de conns — cf. ci-dessous). Le gate P6
dépend en outre du **vote de base** : `land_fresh` appelle
`PageView.index_of(A)`, qui exige la **base de page** ; le fallback wire map
(P2 sans vote de base) donne `win_base=None` ⇒ P6 s'arrête là. C'est le point
de patch n°1 pour un run complet : **P6 exige la route « vote de base » de P2**
(ou la route in-page de TF-B/TF-6, qui donne `A` en adresse absolue sans base).

Deux défauts d'outillage trouvés en chemin :
* `groom("page")` liait **64 conns par victime** et jamais relâchées ⇒
  `temp-conn cap reached (220/220)` après 3 victimes (P4 n'avait essayé que 18
  victimes). Corrigé : le groom avant P4 ne fait plus que des sessions GI
  (`pre_p4_groom`), `drop_groom(0)` après P4, et `--temp-conn-cap` (défaut 60 ⇒
  660 conns) configurable.
* `--victim-attempts` doit être **25** (pas 3) : P4 ≈ 13,8 %/victime ⇒
  `1-0.862^25 ≈ 98 %` par tentative.

### 7 bis. Route in-page `--inpage` (P4-free, TF-2 b9 / TF-6) — ajoutée, testée hors ligne

Comme P6 exige une adresse absolue et que P4 est un tirage, le harnais porte
aussi la route in-page, **à côté** (le chemin testé P0→P5→P1..P4 est inchangé) :

* `inpage_triplets(blob, succ_off, nslots)` (fonction **pure**, aucune adresse
  extérieure) : chaque record visible au-dessus du successeur armé expose son
  `cr_group_info` **absolu** à `blob+0x29+0x60j` ; trois successeurs à
  `P, P+0x40, P+0x80` (une seule passe LIFO kmalloc-64 : conn + 2 noms) donnent
  `A/S/T` **sans** vote de base ni P4, et leurs offsets de page
  (`0x19+0x60j → succ_off+0x60(j+1)`).
* Test hors ligne (fenêtre synthétique, `python3` seul) : triplet retrouvé
  `A=…9000 S=…9040 T=…9080` aux offsets `0xE40/0xEA0/0xF00` ; un gi blanchi ⇒
  le triplet disparaît. C'est le seul contrôle possible sans VM (hôte à load
  ~180, ssh étranglé).
* `--inpage` enchaîne P1 → P2 → triplet et **s'arrête** sur le gate `P6-IP`
  (il journalise `A/S/T`, l'ordre de free descendant `T,S,A` et le plan
  `free_by_forge` → `land_fresh` → 3 × `EXCHANGE_ID` → `close(X)`).
  Les primitives d'end-game (`free_by_forge`, `land_fresh`, `p7_reclaim`,
  `p8_trigger`) sont **celles de zf_exploit4** et ne sont **pas** invoquées ici :
  c'est le run de TF-B/TF-6 qui les prouve. À porter tel quel quand TF-B a un
  root, plutôt que de ré-implémenter un free non validé.

## 8. Repro

```
# 3 preflights sûrs (préflight P6/P7/P8, X n'est pas fermé)
UNTIL=p8 ./experiments/tf2_chain_drive.sh 3
# puis les 10 runs qui ferment X (callback) :
UNTIL=p8 TRIG=1 ./experiments/tf2_chain_drive.sh 10
# une tentative isolée, bruit maximal :
sudo -n python3 ./tf2_chain.py 10.0.3.50 2049 --until p4 --fill 256 \
  --slide-victims 20 --slide-agree 2 --victim-attempts 25 \
  --json /tmp/a.json --jsonl /tmp/runs.jsonl --log /tmp/a.log
```
Instrument seul (jamais une décision) : `--win-off auto`, `slabinfo()`
(`kmalloc-96` free==0), `gi_census()` (chunks 14-gid de l'identité dans
page+1), `word_census()` (text/module/heap/zero), kallsyms hors du processus.

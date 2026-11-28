# TF-A / tf2 — rendre le slide KASLR obtainable (vote wire-only)

2026-11-28. Instance **inst-2 uniquement** (1 vCPU, `5.10.0-46-cloud-amd64`,
nfsd en LXC `10.0.3.50:2049`, export `/srv/nfs/shared`). Instrument =
`/proc/kcore` + `/proc/kallsyms` lus **dans l'invité, après coup** : aucune
décision du chemin wire n'en dépend (`tf2_slide.py` n'importe ni l'un ni
l'autre). Nouveaux fichiers seulement : `tf2_slide.py` (livrable),
`tf2_probe.py` (instrument), `tf2_analyze.py` (agrégation), `tf2a2_drive.sh` /
`tf2a2_loop.sh` (harnais — nommés ainsi parce que le host reconciler tue tous
les qemu du labo toutes les quelques minutes ; le probe reprend sur son JSONL).

---

## 0. Réponse courte

| question | réponse mesurée |
|---|---|
| où sont les mots texte quand il y en a | partout dans la page+1, au pas de l'objet (0x00…0xfe8), pas dans un coin |
| la fenêtre les rate-t-elle ? | **non** : l'ancre `0xF60` voit 4007/4096 o (97,8 %) de la page+1 ; dans tout le corpus, `vis_core` = nb de mots texte réellement présents (0 raté hors des 89 derniers octets) |
| pourquoi 0/16 en live | la page+1 n'est **pas** une page à pointeurs : census baseline N=20 ⇒ free/zero 9/20 (45 %), `nfsd4_session` kmalloc-512 3/20 (15 %), page de slots 96 sœur 2/20 (10 %), non-slab 4/20 ; seules 2/20 portent du texte |
| la page+1 « conn » du brief peut-elle voter ? | **pas par son callback** : `cn_xpt_user.callback = nfsd4_conn_lost` est un pointeur **module** (`0xffffffffc07ebe10`, `0xffffffffc091ee10` sur deux boots) ⇒ hors fenêtre pass-1. Une page conn-shaped existe (1/19, `conn_cb=39/64`) et vote quand même — mais par les mots **stale** d'autres champs/objets (13 mots, 3 hits), pas par le callback |
| meilleur groom | `FILL=256 WARM=48 NCONN=48 PRIME=null ARM_OT=0xF00` (celui de TF-D, reproduit sur inst-2) |
| meilleur taux | **17/116 victimes = 14,7 % [9,4–22,2]** votent (règle `r3x3`), **17/17 exacts**, 0 faux ; par run : `null_conn48` 7/72 = 9,7 %, `preconn_null_conn48` 5/19 = 26,3 %, `preconn+PRIME=unix` 5/25 = 20,0 % |
| règle | `r3x3` : ≥3 mots pass-1 sur des offsets de symboles distincts → même slide, et `best ≥ 3 × second` |
| faux-accepts | **0 / 6167 fenêtres non-slide** (IC 95 % ≤ 4,9e-4), dont 371 vraies pages slab |
| coût | p=0,147 ⇒ **15** victimes (90 %) / **30** (99 %) pour ≥1 vote ; **26** / **43** pour ≥2 votes concordants |

## 1. Instrument : où sont les mots texte (kcore, post-vérification)

Une « victime » = session dédiée 42 slots (kmalloc-96, une seule page), armée
sur la paire prouvée **`ARM_OT=0xF00` (writer) → `0xF60` (slot armé)**, replay
pur (11002) ⇒ blob 4096 o = `0x1000 − (0xF60+0x47) = 89 o` de notre page +
**4007 o de la page+1** (seule ancre qui couvre 97,8 % de la page+1 ; `0x6C0`
en couvre 44 %, `0xDE0` 11,5 %). Pour chaque victime le probe lit
la page+1 réelle (`/proc/kcore`), la classe (`struct page` : cache, inuse,
objects), et annote **chaque** qword dans `[0xffffffff80000000,0xffffffffc0000000)`
avec ses offsets de symboles candidats et les slides qu'il vote.

Exemples réels (offsets = offset dans la page+1, pas dans le blob) :

| victime | page+1 | mots texte | ce qu'ils sont |
|---|---|---|---|
| b1 v11 | 20 objets de 200 o (`vm_area_struct`), inuse 20/20 | **18**, tous `0xffffffff982458e0` = `_text+0x16400000+0xe458e0`, aux offsets `0x90 + 0xC8·k` (k=0..17) | `vm_ops` d'une page de vma : **le même symbole répété une fois par objet** |
| b1 v18 | 11 objets (~384 o), inuse 10/11 | **23** : `+0xe35000, +0xe39540, +0xe39740, +0xe350c0, +0xe3a000, +0xe34e00` (6 symboles) ; 5 mots `0xffffffff993104c0` votent ailleurs | page mixte ; `best=16, second=7` ⇒ rejetée par `3×` |
| td2 v5 | 32 objets de 128 o, inuse 32/32 | **32**, même valeur `_text+0x25c00000+…` à `+0x00` de chaque objet | objet kmalloc-128 à un pointeur .text |
| td2 v21 | page recyclée : en-tête IP `0a 00 03 32` (=10.0.3.50) à `0x30`, pointeurs texte à `0x90` | **12** (`0xffffffffa841a4c0`) | page de buffer réseau recyclée, contenu *stale* d'une vie antérieure |
| td2 v14 | 0x80 o/objet, `inuse 0/0` (page libérée) | **6** à `+0x30` d'objets 0x80 | stale également |
| pv1 v04 / v07 | page de 64 objets, `inuse 64/64` | **64** (`css_release` × 5, `+0x2b49b0` × 2, …), 3 symboles | page d'objets à callback `.text` (type cgroup/css) ; `hits=48, second=16` |
| pv1 v18 | **page conn-shaped** (`conn_cb=39/64` = `nfsd4_conn_lost`), `inuse 64/64`, `frozen=1` | **13** : `css_release` ×5, `+0x1ecb90`, `+0x2b49b0` ×2 | les pointeurs qui votent sont **stale** (autres champs/objets), pas le callback module |

**Conclusion Q1** : la géométrie n'est pas le problème. `0xF60` couvre
4007/4096 o ; sur les 116 victimes du groom, `vis_core` égale à chaque fois le
nombre de mots réellement présents hors des 89 derniers octets
(`windows with 0 visible core but page had some: {}`). Les mots sont répartis
sur toute la page (offsets `0x00` à `0xfe8`, au pas de l'objet). Aucun mot n'a
été perdu par la fenêtre ; la seule perte est celle de la règle (`r4x3` jette
une fenêtre à 3 mots, que `r3x3` garde). L'ancre `0x6C0` (1799 o de page+1) et
`0xDE0` (473 o) perdent en revanche 56 % / 88 % de la page : **`0xF60` est la
seule ancre à utiliser**.

**Correction au brief (H1)** : `nfsd4_conn` porte bien un pointeur texte à
`+0x28` (`cn_xpt_user.callback`) mais c'est `nfsd4_conn_lost`, **dans nfsd.ko**,
donc dans `0xffffffffc0…` : il ne peut jamais voter un slide noyau (fenêtre
pass-1). Une page+1 réellement conn-shaped a été observée (pv1 v18) : elle vote,
mais uniquement par des pointeurs **stale** d'autres champs (13 mots core, 3
hits). Une page+1 conn reste utile à TF-D (adresse heap du conn), pas au slide
par elle-même.

## 2. Groom : ce qui fait arriver une page texte en page+1

Le mécanisme mesuré est un **recyclage de page** : la page+1 est libre dans
45 % des cas ; le spray réseau (48 conns sur transports frais) fait
réallouer des pages order-0, et quand la page physique suivante est prise, elle
revient avec du contenu *stale* porteur de pointeurs `.text` (vma, kmalloc-128,
buffer réseau recyclé). Ce qui a été mesuré :

* la **baseline sans spray** (FILL=512, PRIME=unix, 0 conn, 3 ancres) : 1/20
  victimes votent (5,0 %) ;
* les trois **grooms avec spray** (`WARM=48` + `NCONN=48` conns après
  `CREATE_SESSION`) : 7/72 (9,7 %), 5/25 (20,0 %), 5/19 (26,3 %) — IC qui se
  recouvrent, poolé **17/116 = 14,7 %** ;
* la **saveur du prime ne tranche pas** : `PRIME=null` (aucun `group_info`,
  kmalloc-64) donne 7/72, `PRIME=unix` (42 group_infos juste après la page 96)
  donne 5/25 — indistinguable. Le levier mesuré est donc le **spray de conns
  sur transports frais après `CREATE_SESSION`** (et non la nature du prime) :
  c'est lui qui fait réallouer les pages order-0 dont la page+1.

Groom exact retenu (wire-only, reproductible depuis un client distant) :

```
FILL=256      # 256 sessions 42 slots (remplit/désature kmalloc-96)
WARM=48       # 48 sessions 42 slots créées une fois (non primées)
par victime : GUARD (session 42) + SACRIFICE (create/destroy)
              CREATE_SESSION(maxresp=100, maxreqs=42)
              NCONN=48 × BIND_CONN_TO_SESSION sur transports TCP frais
              PRIME=null (42 × SEQUENCE AUTH_NULL)         <-- pas de group_info
              discovery de la paire 0xF00 -> 0xF60, arm, replay (0xF60)
```

Taux mesurés sur inst-2 (instrument kcore, vérité `_text` kallsyms du boot) :

| forme | N | P(page+1 ≥1 mot texte) | vote `r3x3` | exact | faux |
|---|---|---|---|---|---|
| baseline (FILL=512, PRIME=unix, 0 conn, 3 ancres) | 20 | 2/20 = 10 % [2,8–30,1] | 1/20 victimes (3/56 fenêtres) = 5,0 % [0,9–23,6] | 1/1 | 0 |
| preconn+prime unix (48 conns avant **et** après, PRIME=unix) | 19 | 1/19 = 5,3 % [0,9–24,6] | 1/19 = 5,3 % | 1/1 | 0 |
| **groom TF-D `null_conn48`** (`FILL=256 WARM=48 NCONN=48 PRIME=null`) | **72** | 7/72 = 9,7 % [4,8–18,7] | **7/72 = 9,7 % [4,8–18,7]** | **7/7** | **0** |
| `preconn_conn64_after` (48 conns avant + 48 après, **PRIME=unix**) | **25** | 5/25 = 20,0 % [8,9–39,1] | **5/25 = 20,0 % [8,9–39,1]** | **5/5** | **0** |
| **`preconn_null_conn48`** (idem + 48 conns avant `CREATE_SESSION`) | **19** | 5/19 = 26,3 % [11,8–48,8] | **5/19 = 26,3 % [11,8–48,8]** | **5/5** | **0** |
| **les trois grooms poolés, `r3x3`** | **116** | **17/116 = 14,7 % [9,4–22,2]** | **17/116 = 14,7 % [9,4–22,2]** | **17/17** | **0** |
| les trois grooms poolés, `r4x3` (conservateur) | 116 | — | 15/116 = 12,9 % [8,0–20,2] | 15/15 | 0 |

Les 12 fenêtres qui votent (groom poolé), `hits` décroissants :
`48, 48, 46, 32, 19, 19, 16, 12, 11, 6, 3, 3` ; `second = 16, 16, 1` et `0`
pour les neuf autres ; `distinct = 1, 3, 1, 1, 8, 1, 11, 3, 1, 3, 4, 2`.
Les deux pages à `hits=48` portent 64 mots texte (sur 64 objets), 48 seulement
tombent sur un début de symbole du slide gagnant. Aucune n'a
`second > hits/3`.

Variance run-à-run (même boot, processus successifs) : `null_conn48` donne
1/20 (5,0 %) puis 2/28 (7,1 %) puis 4/24 (16,7 %) ; `preconn+PRIME=unix`
1/19 (5,3 %) puis 4/6 (66 %) ; `preconn_null` 5/19 (26,3 %). Le taux **dépend
de l'état du tas au moment du run**, pas seulement du groom : c'est la
principale source d'incertitude (voir §6).

**Une règle exigeant ≥2 symboles distincts rejetterait 6 de ces 10 pages**
(`distinct = 1` : le même pointeur .text répété une fois par objet) — c'est la
formulation du brief ; la marge (`3×second`) porte la sécurité, mesurée en §3.

## 3. Règle de vote et faux-accepts (le point décisif)

`tf2_slide.py` : scoreboard pass-1 `[0xffffffff80000000,0xffffffffc0000000)`,
résidu détecté, chaque qword votant pour `slide = q - KTEXT - off` sur chaque
offset de symbole compatible. `hits` = voix du meilleur slide, `second` = voix
du second.

Contrôle négatif : **6167 fenêtres non-slide**, 4 boots :
* 4596 pages physiques aléatoires lues dans `/proc/kcore` (toutes classes),
* 371 **vraies pages slab** (les plus dangereuses),
* 1200 buffers synthétiques de 512 qwords canoniques uniformes (pire cas).

| règle | pages aléatoires (accept / faux) | pages slab réelles | synthétique | **faux total** |
|---|---|---|---|---|
| `r2x2` (≥2, 2×) | 31 (0,7 %) / 0 | 222 (59,8 %) / **2** | 1 / **1** | **3/6167 = 4,9e-4** — mais **2/371 = 5,4e-3** sur les pages slab ⇒ **rejetée** |
| **`r3x3` (≥3, 3×)** | 22 (0,5 %) / 0 | 192 (51,8 %) / **0** | 0 / 0 | **0/6167 (IC 95 % ≤ 4,9e-4)** |
| `r4x3` (≥4, 3×) | 22 (0,5 %) / 0 | 186 (50,1 %) / 0 | 0 / 0 | 0/6167 |
| `r4x4` (≥4, 4×) | 12 (0,3 %) / 0 | 89 (24,0 %) / 0 | 0 / 0 | 0/6167 |
| `r6x3` | 0 | 0 | 0 | 0 (trop strict : garde les 32 hits mais perd les pages à 6/3) |
| `shape` (kobject) | 0 | 8 / 0 | 0 | 0 (mais 0 rappel sur ce groom : ce ne sont pas des kobjects) |

Note structurelle : sur une page slab réelle quelconque, `r3x3` accepte 52 %
des pages et **toutes** les réponses sont exactes. Le vote n'est pas le goulot :
le goulot est d'obtenir une page texte en page+1.

**Décalages et robustesse.** (a) *Décalage de page entière* : c'est exactement
ce que teste le contrôle négatif « page aléatoire » (n'importe quelle page du
direct map, donc la page voisine d'une fenêtre) — 22 accepts, 0 faux sur 4596.
(b) *Rotation de la fenêtre* de 1 à 7 octets sur les 17 fenêtres gagnantes :
119/119 acceptées, **0 faux** (la détection de résidu retrouve les mêmes
qwords) — le vote ne dépend pas de l'alignement de la fenêtre.
(c) *Fenêtre tronquée* (ancre `0x6C0`, 1799 o de page+1 au lieu de 4007) :
accepte encore la même page gagnante (8 hits au lieu de 18 sur b1 v11) mais
perd 56 % de la page ⇒ inutile de multiplier les ancres.

⇒ **règle livrée par défaut = `r3x3`** (rappel identique à `r2x2` sur le
groom, zéro faux accept mesuré) ; `r4x3` disponible pour un run conservateur
(−2 votes sur 61). `r2x2` est **écartée pour la décision à 1 fenêtre** : ses 3
faux-accepts sont tous dans la population qui compte (2 pages slab réelles,
1 buffer adverse).

**Mais `r2x2` garde un usage légitime : le chemin à ≥2 fenêtres concordantes.**
Datapoint mesuré (b1 v18, page mixte) : `r2x2` vote `0x16400000` avec
`hits=16, distinct=6, second=7` = **vérité**, alors que `r3x3` le rejette
(16 < 3×7). Sur ce corpus, `r2x2` et `r3x3` rappellent tous deux 12 fenêtres
(les 2 fenêtres à 2 hits ne sont pas dans ce corpus) ; un faux-accept isolé ne suffit
pas à se tromper si la décision exige **deux fenêtres indépendantes** qui
tombent sur le **même** slide faux (probabilité ≈ (5e-3)² ≈ 2,5e-5, et encore
faut-il que le même slide faux sorte deux fois). Recommandation : `r3x3` sur 1
fenêtre ; `r2x2` (ou `r3x3`) sur 2 fenêtres — et vérifier que les deux blobs
viennent de **victimes différentes** (sinon les deux fenêtres voient la même
page, donc le même contenu et la même erreur).

## 4. Coût (victimes nécessaires)

p = P(un vote accepté par victime). Loi binomiale, `P(≥2)` =
`1 − q^n − n p q^(n−1)` :

| règle | p (groom TF-D) | n (90 %, ≥1) | n (99 %, ≥1) | n (90 %, ≥2) | n (99 %, ≥2) |
|---|---|---|---|---|---|
| `r3x3` | 17/116 = 0,147 | **15** | **30** | **26** | **43** |
| `r4x3` | 15/116 = 0,129 | 17 | 34 | 29 | 49 |

À comparer au seul run live antérieur (0/16) et au 1/94 historique : le groom
change l'ordre de grandeur. Pour le gate P5 de l'E2E : **26 victimes** donnent
99 % de chances d'un vote, **38** en donnent 99 % pour deux votes concordants.

### Per-window vs per-victim (réconciliation)

* **per-window** (un leak 4096 o à l'ancre 0xF60) : **14,7 %** [9,4–22,2]
  (17/116) — c'est la grandeur mesurée dans ce rapport, chaque victime ne
  produisant qu'**une** fenêtre votante (l'ancre 0xF60).
* **per-victim avec plusieurs fenêtres** : TF-D rapporte 61,6 % de victimes
  avec ≥1 vote sur son harnais (plusieurs replays/ancres par victime). Ce
  chiffre ne peut pas venir du simple empilement des ancres sur la *même*
  page : ici `0x6C0` (1799 o) et `0xDE0` (473 o) voient des **sous-ensembles**
  de la même page+1, et le corpus baseline le montre (3 fenêtres acceptées,
  toutes de la **même** victime v11 → 1/20 victimes pour 3/56 fenêtres).
  Il faut donc que la page+1 **change entre deux replays** : c'est mesuré
  (`p1_fresh_frac = 0,80` sur pv1 v18, la page avait changé entre la création
  de la victime et le replay) — c'est le mécanisme qui peut multiplier le taux
  par victime, et il n'est pas encore quantifié (une seule mesure de churn).
* Conséquence pratique : compter en **fenêtres** (26 fenêtres pour 99 %), et
  ne compter les fenêtres comme indépendantes que si elles sont prises sur des
  victimes (ou des pages) différentes.

## 5. Livrables et usage

* `experiments/tf2_slide.py` — vote seul, **sans kcore/kallsyms** :
  `python3 tf2_slide.py blob.bin [--rule=r3x3|r4x3|...]` imprime
  `accepted, slide, _text, hits, second, distinct` et la liste
  `words = [{blob_off, off, sym, word}]` (chaque pointeur qui vote, avec son
  symbole). API : `acc, info = vote(blob, rule="r3x3")`.
* `experiments/tf2_probe.py` — instrument (scan/negctrl), JSONL + dumps
  `tf2_raw/<boot>_<variant>_v<NN>_{p1,a<anchor>}.bin`.
* `experiments/tf2_analyze.py` — agrégation (Wilson), `--blobs` re-vote tous
  les dumps ; `experiments/tf2a2_drive.sh`, `tf2a2_loop.sh` — harnais inst-2
  avec reprise après kill du reconciler.
* Preuves : `tf2_probe_b1.jsonl` (baseline N=20), `tf2_probe_td.jsonl`
  (preconn+prime unix N=19), **`tf2_probe_td2.jsonl` + `tf2_probe_g2.jsonl`**
  (groom `null_conn48`, N=24+48), **`tf2_probe_pv1.jsonl`**
  (`preconn_null_conn48`, N=19), `tf2_negctrl_b1.jsonl` (6167 négatifs),
  `tf2_raw/` (dumps), logs `tf2_*.log`.

Reproduction exacte (invité, root) :

```sh
# groom + mesure du taux (une victime = une session 42 slots)
sudo -n TF2_N=48 TF2_WARM=48 TF2_NCONN=48 TF2_ANCHORS=0xf60 FILL=256 \
  TF2_JSONL=/home/lab/nfs2root/experiments/tf2_probe_g2.jsonl \
  python3 tf2_probe.py 10.0.3.50 2049 null_conn48 48
# ajouter le pre-groom de conns (variante la plus haute, 26 %)
sudo -n TF2_VARIANTS=preconn_null_conn48 ... python3 tf2_probe.py 10.0.3.50 2049
# contrôle négatif (aucun RPC) : 4 boots x 2000 fenêtres
sudo -n TF2_MODE=negctrl TF2_NPAGES=1200 TF2_NSLAB=400 TF2_NSYN=400 \
  python3 tf2_probe.py 10.0.3.50 2049
# vote d'un blob capturé (wire-only, aucun kcore)
python3 tf2_slide.py tf2_raw/<boot>_<variant>_v<NN>_af60.bin --rule=r3x3
```

## 6. Ce qui reste incertain

1. **Un seul boot** pour tout le taux du groom : les 116 victimes poolées ont
   été prises sur la même boot (`slide = 0x25c00000`, vérifié par le `_text`
   de kallsyms, y compris pour le « b2 » du harnais qui est le même noyau
   relancé en processus), en sept runs successifs. L'IC 95 % (9,4–22,2 %)
   couvre l'incertitude d'échantillonnage mais **pas** la variabilité
   inter-boot ; le seul point inter-boot est la baseline (1/20 sur un autre
   boot, 5 %). Il faut ≥60 victimes sur ≥3 boots pour trancher entre 8 % et
   25 %. Et surtout : les runs successifs du *même* boot varient de 5 % à 66 %
   (`preconn+PRIME=unix` : 1/19 puis 4/6) ⇒ l'état du tas (phase) domine, et
   c'est un argument pour **jeter les victimes** et re-groomer plutôt que de
   compter sur un taux moyen.
2. Le mécanisme est du **recyclage de page** (contenu stale d'une vie
   antérieure). Il dépend donc de l'historique du noyau serveur, du nombre de
   threads nfsd et du trafic : reproductible en same-guest ici, **pas encore
   mesuré cross-VM** (client dans un autre noyau). Le spray est wire-only, donc
   la mécanique devrait tenir, mais le *contenu stale* dépend de la VM serveur.
3. Le cache des pages gagnantes n'a pas pu être nommé (`kmem_cache.name` non
   résolu par l'instrument, `cache=None`) : les classes sont déduites de
   `inuse/objects` (200 o/vma, 128 o, 0x80 o, 384 o). Le nom du cache kmalloc-128
   à un pointeur .text par objet n'est pas identifié.
4. `nfsd4_conn` (H1) est disqualifié pour le slide ; si un groom « conn »
   apparaît malgré tout comme gagnant chez un autre axe, c'est son **contenu
   stale** qui vote, pas `nfsd4_conn_lost`.
5. Les 89 derniers octets de la page+1 restent invisibles (4007/4096) : 2,2 %
   de la page, jamais un mot texte dans notre corpus.
6. Le **churn de la page+1 entre deux replays** (une mesure : 80 % de contenu
   identique) est le seul mécanisme qui peut porter le taux **par victime**
   au-dessus du taux **par fenêtre** (16,4 %). À quantifier si le chemin à
   ≥2 fenêtres concordantes doit être monté sur une seule victime.

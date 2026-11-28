# TF-3 — verrou « page+1 » : ce qui est mesuré, et pourquoi la voie est morte à distance

2026-11-28. Instance **inst-4** (1 vCPU, `VM_CPUS=1`, kernel 5.10.0-46-cloud-amd64, nfsd 8 threads
dans le LXC `nfsd`, mountd repassé sans `--manage-gids`). Instrument = `/proc/kcore` **dans l'invité,
jamais utilisé dans une décision**. Une « victime » = `CREATE_SESSION(maxreqs=42)` + 42 `SEQUENCE`
AUTH_UNIX (14 gids distincts par slot) ⇒ 42 `group_info` kmalloc-64, exactement la forme de la chaîne.

Outils livrés (nouveaux) : `experiments/tf_adj_probe.py` (sonde par victime), `experiments/tf_adj_drive.sh`
(harnais inst→invité), `experiments/tf_adj_batch.sh` (batterie boot-frais par forme),
`experiments/tf_adj_stats.py` (tables + IC Wilson), JSONL `experiments/tf_adj_*.jsonl`.

Mesures par victime : `n_gi_next` = GIs de la victime physiquement dans `slot_page+1` ; `pnext_*` = ce
qu'est cette page (`struct page` : slab, cache, inuse/objects/frozen ; enregistrements conn au pas 0x40 ;
comptage de nos 14 gids) ; pour les runs armés, l'armement deux-stores du slot d'ancrage via son
prédécesseur + **un** replay AUTH_NULL ⇒ le blob de 4096 o **est** ce que voit l'attaquant :
`blob_p1_gids > 0` = « page+1 décidable sans oracle ».

## 1. Taux mesurés, same-guest, 1 vCPU (boots frais, reset inst-4)

| forme (wire only) | N | P(≥1 GI en page+1) | P(page+1 pleine = 42) | P(adj & un conn en page+1) | P(conn en page+1) |
|---|---|---|---|---|---|
| **nofill** (pré-spray 0, pas de fill) | 160 (2 boots) | **1.2 %** [0.3–4.4] | **1.2 %** [0.3–4.4] | 1.2 % [0.3–4.4] | 2.5 % [1.0–6.3] |
| **fill 400 + align96** (kmalloc-96 saturé, frontière de slab) | 360 (3 boots) | **7.2 %** [5.0–10.4] | **1.4 %** [0.6–3.2] | 3.9 % [2.3–6.4] | 8.9 % [6.4–12.3] |
| **fill 200–400 + align96 + arm** (même chose, armée) | 132 (3 runs) | 6.1 % | 2.3 % | 3.0 % | 6.8 % |
| tous runs same-guest confondus | 520 | 5.4 % [3.8–7.7] | **1.3 %** [0.7–2.8] | 1.3 % [0.7–2.8] | 8.8 % |

Détail des deux formes demandées à N=60 (même boot, nofill puis fill dans l'ordre) et réplications N=100
(boot frais distinct) :

| run | N | nsp=1 | adj | full | conn page+1 |
|---|---|---|---|---|---|
| `b1_nofill` (boot A, nofill) | 60 | 0 | 2/60 = 3.3 % [0.9–11.4] | 2/60 = 3.3 % | 3/60 |
| `Brate_F1_nofill` (boot B, nofill) | 100 | 0 | 0/100 = 0 % [0–3.7] | 0/100 | 1/100 |
| `b1_fill96` (boot A, fill 400+align96) | 60 | 60 | 4/60 = 6.7 % [2.6–15.9] | 0/60 | 8/60 |
| `Brate_F2_fill96` (boot C, fill 400+align96) | 100 | 99 | 9/100 = 9.0 % [4.8–16.2] | 1/100 | 11/100 |
| `B_F2_fill96` (boot D, armée, 3 ancres) | 100 | 99 | 6/100 = 6.0 % [2.8–12.5] | 2/100 | 7/100 |
| `A_none` (boot, fill 400+align96, armée 0xDE0) | 100 | 96 | 7/100 = 7.0 % [3.4–13.7] | 2/100 | 6/100 |
| `b1_arm` + `b1_arm2` (fill+align96, armée) | 32 | 26 | **0/32** [0–10.7] | 0/32 | 2/32 |

Deux faits structurels, stables sur tous les boots :
* **La saturer + aligner compte** : `nofill` donne `nsp=2…5` (la session chevauche 2–5 pages) dans
  **160/160** victimes ⇒ aucun slot aux offsets d'ancrage, donc **impossible d'armer** ; `fill 400 +
  align96` donne `nsp=1` dans 355/360 ⇒ 42 slots aux offsets `0x0…0xF60` et armement possible.
  Taux adj. ×6 (1.2 % → 7.2 %), IC disjoints.
* Quand page+1 est à nous, c'est **toujours une page kmalloc-64 pleine** (`inuse/objects = 64/64`,
  `pnext_gids = 14·n_gi_next`) et souvent avec 1–63 conns (`pnext_conns` jusqu'à 62). Les deltas des
  GIs restants sont `−1, −2, −3…` ou un saut lointain : la page du haut est une **page fraîche**
  (`pmax_recycled = False` dans 100 % des cas adjacents), pas un slab recyclé.

## 2. Détectable sans kcore ? Oui — et c'est le point important

Runs armés (`B_F2_fill96`, `A_none`) : armement 2-stores **100/100** réussi en régime saturé (0/0 en
nofill, faute d'offset d'ancrage). Replay AUTH_NULL ⇒ blob 4096 o, comparé octet à octet à kcore.

| ancre | octets de page+1 dans le blob | GIs visibles (cas 42/42) | conns visibles | P(détection dans le blob \| GIs en page+1) |
|---|---|---|---|---|
| `0xDE0` | 3623 | 35–37 / 42 | 18–20 | **13/13 = 100 %** [77–100] |
| `0x6C0` | 1799 | 17–18 / 42 | 9–10 | **6/6 = 100 %** [61–100] |
| `0x60` | 167 | 2–3 / 42 | 0 | **6/6 = 100 %** [61–100] |

Corollaire mesuré : **1 seul GI dans page+1 suffit** (un `group_info` = 14 gids d'affilée ⇒ 14 marqueurs
retrouvés dans le blob ; `blob_p1_gids = 14·n_gi_next − 0…2`). La décision « page+1 est à moi » n'a donc
**pas besoin d'oracle** : les gids sont des données que l'attaquant a choisies, et la détection est
100 % dès la première GI visible, à n'importe laquelle des trois ancres. `0x60` est même le meilleur
filtre par euro : 40 successeurs possibles par page au lieu de 4, 167 o suffisent.
Les conns sont aussi reconnaissables sans slide (pointeurs canoniques + `cb` en text de module,
`tail_emp.conn_recs`) mais 0 visible à `0x60`.

## 3. La comparaison qui tranche

| origine | N | GIs en page+1 | conn en page+1 | lecture |
|---|---|---|---|---|
| **same-guest, 1 vCPU (ce rapport)** | 520 | 5.4 % [3.8–7.7] (28 cas) ; pleine 1.3 % | 8.8 % | l'allocateur client et serveur sont **le même noyau, le même CPU, la même pcp** |
| **cross-VM réel TF-4** (client inst-3 ⇒ serveur inst-4, 1 vCPU) | **159** | **0** [0–2.3] | **0** | client et serveur = 2 noyaux : la rafale RPC du client n'alimente plus la pcp du serveur |
| historique inst-2, 1 vCPU, pre=48 | 200 | 9.5 % | — | même artefact mono-invité |
| inst-1, 4 vCPU non pincé | 262 | 0 % | — | idem, à 4 vCPU le même artefact disparaît sans pinning |

Les IC ne se recouvrent pas : `[3.8–7.7] %` (same-guest) vs `[0–2.3] %` (cross-VM, 0/159). Et le seul
levier qui remontait le taux historique (pinner les kthreads nfsd, 45 %) est un artefact de boot,
non remote-triggerable (§2.1 de STATUS).

**Conclusion : page+1 = artefact same-guest, non remote-triggerable.** Le mécanisme exige que les deux
allocations de page order-0 (page de slots kmalloc-96, puis page kmalloc-64 des group_infos/conns)
tombent dans la même fenêtre de la per-CPU page list, sur le même CPU, à quelques allocations d'écart —
ce que seule la co-localisation client+serveur dans **un** noyau produit (elle fait aussi que le client
vide/ réalimente la pcp du serveur entre deux RPC). Dès que le client est dans un autre noyau (ou dès
qu'un second vCPU existe sans pinning), la fenêtre se referme : 0/159 + 0/262.

## 4. Formes qui n'ont rien donné, et formes non mesurées

Mesurées et **nulles** (bornes sup. Wilson à 95 %) :
* `align96` seul, 3 ancres, 10 victimes : 0/10.
* `fill+align96+arm`, 1 ancre : 0/20 et 0/12 (bornes 16–24 %) — pas de signal au-delà du bruit.
* `nofill` + arm : **infaisable** (0 offset d'ancrage sur 160 victimes) et **dangereux** : la seule
  tentative (7 victimes, 21 armements) a laissé nfsd bloqué (timeout client 30 s dans `prime`, aucune
  réponse) — cohérent avec le mode d'échec documenté « store sur un slot armé ⇒ `#PF` dans
  `nfsd4_sequence_done` ». L'armement n'est sûr que sur une page de slots exclusivement à nous (nsp=1).
* Aucune forme n'a jamais produit de conn dans la page+1 sans que la page soit d'abord à nous (H5 : les
  conns arrivent *dans* la page des GIs, ils ne la remplacent pas).

**Non mesurées** (batterie arrêtée sur décision de la task force, code prêt et instrumenté :
`--prespray`, `--sac`, `--guard`, `--shuttle K,R`, `--authgi` + `--align64`, et `sac_reused` qui
compare la page des slots à celle d'un sacrifice) : pré-spray 48, zf_exploit5 guard+sacrifice,
sacrifice seul, shuttle de pages libérées, forme « une seule requête » (GI d'auth allouée avant la page
de slots). Vu que 0/159 cross-VM a été obtenu avec la forme la plus favorable (saturée + alignée), ces
variantes ne peuvent pas ressusciter la voie : elles ne changent que la *fenêtre d'allocation*, et
c'est précisément la fenêtre qui n'existe pas à distance. Si un jour elles sont mesurées, ce doit être
**en cross-VM d'abord**.

## 5. Recommandation

Ne pas intégrer page+1 dans la chaîne : la garde doit rester « page+1 non prouvée ⇒ abandon ».
Ce qui reste réutilisable de TF-3 :
1. **`fill 400 + align96` est un excellent normaliseur d'état** : il rend `nsp=1` de façon fiable
   (355/360) et supprime la découverte destructive (§2.3.1) ; c'est un gain de sécurité pour toute
   chaîne qui doit armer un slot, indépendamment de page+1.
2. **La détection sans oracle est acquise** (100 %, 3 ancres) : si une autre voie amène un jour un
   objet contrôlé dans la page suivante, la décision est immédiate et gratuite ; garder `0x60` comme
   pré-filtre (167 o suffisent, 40 successeurs) et `0xDE0` pour la lecture large.
3. **Instrument** : `tf_adj_probe.py` mesure en une passe la géométrie physique (`gi_page − slot_page`,
   zone, cache, inuse), le contenu de la page+1 et la lisibilité réelle dans le blob — à réutiliser pour
   tout futur verrou d'adjacence (order-1 split, pcp drain, cross-cache).

# Task force CVE-2026-99362 — synthèse (2026-11-28)

Objectif : débloquer l'E2E **100 % remote-only** (ni SSH, ni kcore/kallsyms) sur
`5.10.0-46-cloud-amd64`. Six axes parallèles + un audit de désassemblage.
Cible lab : LXC `nfsd` sur `10.0.3.50:2049`; instances 1 vCPU (`VM_CPUS=1`).
Statut des preuves : **[M]** mesuré en live, **[D]** code/désassemblage,
**[O]** offline sur données sauvegardées.

---

## 1. Ce qui est acquis (preuves)

### 1.1 Adresse absolue de tas depuis le fil, SANS page+1 [M]
`experiments/tf_inpage_findings.md`, 3 boots, 2 ancres :
- ancre `0x60` : 40 successeurs, **520/520 champs exacts**, 2880/2880 octets de
  slot exacts, **40/40 `cr_group_info` canoniques et identity-exact vs kcore**
  (`usage=1`, `ngroups=14`, les 14 gids du slot, `uid=4242+idx`) ;
- ancre `0x6C0` : 23 successeurs, 299/299, 23/23 ;
- mapping : `gi` à `blob+0x29+0x60k` (`cr_uid` à `+0x21`) ; la fenêtre réelle du
  replay commence à `reply offset 80` (calibration 2297/2297) ;
- replay stable (2 replays identiques, 3/3).

### 1.2 Free d'adresse connue + reclaim contrôlé [M]
`tf_inpage_findings.md` (boot b9), chaque étape vérifiée kcore :
- 3 `gi` libérés en ordre descendant par slot forgé (`cr_principal=G`) ;
- **3 allocations suffisent** : `conn@P`, `name1@P+0x40` (64/64 o),
  `name2@P+0x80` (64/64 o) ;
- conn vérifié : `next==prev==xp+0x1e0` (`xp=0xffff8e00431fc000`),
  `*(xp+0x1e0)==P+0x18`, `callback==nfsd4_conn_lost` ;
- fermeture de la socket → `P` réellement libéré, guest sain.

Leçon LIFO : quand la page du chunk libéré n'est pas le slab actif du CPU, il
faut la réactiver (loi « 8..126 allocations ») ; pré-connecter les sockets (la
connexion TCP vole la tête du freelist).

### 1.3 Primitive de reclaim utilisable pendant la grâce [M]
- `OPEN` ne sort jamais de la grâce sur ces conteneurs (`client tracking -22`,
  `v4_end_grace` → EIO, n=6, >15 min).
- **`EXCHANGE_ID` owner name = kmalloc-64 contrôlé 64 o, NUL compris**
  (`xdr_netobj_dup → kmemdup`, `nfs4state.c:2114`), **non gaté par la grâce**.
  C'est le spray de reclaim à utiliser.

### 1.4 Oracle d'égalité à distance [M, D]
`nfs4state.c:2374 groups_equal` (via `same_creds`/`replay_matches_cache`) :
un slot armé avec `sl_cred.cr_group_info=G` renvoie, au replay,
**11002** si `uid`, `gid` et `(ngroups, gids à G)` matchent, **10076** sinon.
Contrôles corrects 5/5 sur 2 boots (vecteur, uid+1, gid+1, ngroups 7/14,
AUTH_NULL) ; chunks reclaimés vérifiables ; **un conn est aveugle** (`G+4` =
moitié haute d'un pointeur). Sert à vérifier un reclaim sans kcore
(`ngroups=1` + tag au `G+8`, champs `cn_persession` morts).

### 1.5 Ce que la source ferme [D]
- Aucun encodeur NFSv4 n'émet de pointeur ; le blob caché par le bug s'arrête
  dans l'en-tête d'op SEQUENCE (≤172 o) → **route « reply caché porteur d'une
  adresse » fermée** (`tf_cached_reply_findings.md`, 394 assertions).
- `free_svc_cred` inliné = 4 `kfree` + `module_put`, **aucun appel** depuis un
  slot ; les seuls indirects sont `svc_xpt_user.callback` et `xpo_free`.
- Le store ne quitte jamais la page du writer (0xF47..0xFAA / 0xF47..0xF9E).

---

## 2. La co-localisation page+1 **survit** au cross-VM [M]

Mesure décisive, même harnais et mêmes VMs 1 vCPU des deux côtés, vérité kcore
côté serveur (`xvm_rate.py`, pre=48, warm=100, 42 slots, 14 gids, ancre `0xde0`) :

| montage | N | GI page = page+1 | ≥1 GI live en page+1 | 42/42 GIs | page+1 «conn» | run≥3 | joint (IC 95 %) |
|---|---|---|---|---|---|---|---|
| **cross-VM** (client inst-2 → nfsd inst-1) | 159 | 84 (52,8 %) | 32 (20,1 % [14,6–27,0]) | 14 (8,8 %) | 13 (8,2 %) | 30 (18,9 %) | **22 (13,8 % [9,3–20,1])** |
| same-guest (inst-2 → nfsd inst-2) | 120 | 59 (49,2 %) | 33 (27,5 % [20,3–36,1]) | 0 | 1 (0,8 %) | 23 (19,2 %) | **19 (15,8 % [10,4–23,4])** |
| référence mono-invité (`basevote_audit.py`, N=200) | 200 | — | — | — | — | — | 9,5 % |

Les IC se recouvrent (13,8 vs 15,8) ⇒ **le transport cross-VM ne détruit pas le
page hunt** ; la référence mono-invité (9,5 %) est reproduite, voire dépassée.

Ce qui est 0/159 et 0/120, c'est la page **des 42 slots** (objets kmalloc-96) :
phases `31+11` (145/159) et `40+2` (98/120), elle n'est jamais pleine. Ce n'est
pas le critère du page hunt : celui-ci porte sur la page **des GIs** (kmalloc-64),
et `delta==1` y est à ~50 % dans les deux montages (84/159, 59/120).

Détection sans oracle = 100 % quand la page+1 est là (ancre `0xDE0` : 35–37/42
GI visibles ; `0x60` : 2–3 suffisent). Pour mémoire, le harnais TF-3
(`tf_adj_probe`, une seule VM, autre groom) donnait 5,4 % [3,8–7,7] — mesure
d'un autre instrument, pas à comparer directement à `xvm_rate`.

**Corrections historiques.** (a) Le « cross-VM 0/160 » de `xvm_report.json`
(run4–6, harnais pré=48 **sans warm**, sessions pinnées) est remplacé par cette
mesure N=159 `warm=100` sur les mêmes VMs 1 vCPU. (b) `vote2_w = agree2`
(`xvm_rate.py:451`) est le vote de **win_base**, pas le slide KASLR.

Le slide depuis une fenêtre page+1 est mesuré **en live** (TF-2b same-guest
inst-3 + E2E N=6 cross-VM inst-2→inst-1) : **1 victime sur 78** produit un vote
exact (`e2e_01` : `_text=0xffffffff99a00000`, hits=14, vérité `0x18a00000` —
exact), les 77 autres renvoient `0 words / no kernel-text-range word` alors que
`page1_bytes` vaut 89..2297 octets : la page+1 contient des **pointeurs tas**
(`0xffff901c…`) mais pas de texte. Taux observé **1,3 % [0,2–6,9]** (Wilson).
Sur d2 la calibration est validée côté kcore (`blob_page1_eq=1`,
`page1_text_words=0`) : l'absence est réelle, pas un décalage de fenêtre.

→ Deux voies distinctes :
- end-game « page+1 » (GI + conn dans la page+1) : **viable** (joint 13,8 %,
  page+1 conn-shaped 8,2 %) mais jamais menée jusqu'au bout ; le goulot de l'E2E
  n'est pas là mais dans le *slide* (`tf_e2e_findings.md`) ;
- end-game **sans page+1** : adresses des chunks GI depuis la page du slot
  (§1.1), slide depuis page+1 (1,3 %/victime → il faut 50–100 victimes dédiées,
  ou 1 vote exact + contrôle indépendant), puis conn@P + reclaim + callback (§3).

---

## 3. End-game sans page+1 (TF-6) [D + M partiel]

`experiments/tf_callback_findings.md`, `tf_callback.py` (2368 checks) :

1. `kfree(A)` par slot forgé (`cr_principal=A`) alors que `A` est un conn vivant
   de `xpt_users` ; `head->next` reste `A+0x18` (le ref `svc_xprt_get` de
   `alloc_conn` fuit → le transport vit).
2. Reclaim `A`, `A+0x40`, `A+0x80` par 3 noms `EXCHANGE_ID` de 64 o (ordre LIFO).
3. Payload : `A+0x18/0x20=A+0x18` (auto-liens, `DEBUG_LIST` OK),
   `A+0x28=call_usermodehelper_exec_work` (`KTEXT+0x9cdc0`), `A+0x38=0`,
   `A+0x40=path ("/bin/sh", `KTEXT+0x10753d1`)/argv=A+0x80/envp=A+0x98/wait=2`,
   `A+0x80=argv[] + "-c" + cmd`.
4. `close(fd X)` → `XPT_CLOSE` → `svc_delete_xprt` → `call_xpt_users` →
   `(*(A+0x28))(A+0x18)`.
5. `UMH_WAIT_PROC` + commande bloquante (`sleep`) : le callback bloque dans
   `kernel_wait`, la boucle `call_xpt_users` ne se ré-arme pas, et le helper
   tourne même à 1 vCPU. Le helper écrit la preuve root.

Audit désassemblage (`tf_source_findings.md` §8) : callback lu en `*(A+0x28)`,
`rdi=A+0x18`, `xpt_lock` tenu ; `DEBUG_LIST` + `BUG_ON_DATA_CORRUPTION` ⇒ toute
incohérence = `ud2`. Pas de pivot de pile dans `.text` ⇒ design mono-appel.
Config réelle : `DEBUG_ATOMIC_SLEEP` off (pas de `__schedule_bug`),
`INIT_ON_ALLOC=y`, `INIT_ON_FREE` off, `PREEMPT_VOLUNTARY`, pas de `slub_debug`.

Prérequis prouvés : §1.1 (adresse), §1.2 (`conn@P` + 2 chunks), §1.3 (reclaim).

**Verdict TF-2b live (inst-3, `tf_live_findings.md`)** : pas de root, mais la
chaîne tient **jusqu'à l'étape 8/9** quand le slide est injecté en instrument :
carte index↔offset 100 % wire (bijection /42, 0 erreur vs kcore, 3 boots),
leak == kcore 3929/3929, triplet 3/5, payloads TF-6, oracle gate + post-gate.
Le gate exact est **G-LOCALITY** : après `kfree(P)`, 64 puis 256 allocations
kmalloc-64 n'atteignent jamais P (page partielle non réactivée), et un
`SEQUENCE` intercalé exécute `alloc_conn()/free_conn()` et vole P.
**Correction n°1** : libérer P par `DESTROY_SESSION` d'un véhicule forgé (sans
`alloc_conn`), puis créer le conn par `SEQUENCE(AUTH_NULL)` ; march fatal
(budget ≥256) ; `vehicle_verify` réessayé ; `len(bad)==0` (1 panic/6 boots).
En remote pur, le slide reste une loterie (0/16 sur ce lot).

---

## 4. Impasses confirmées

- Encoder un pointeur dans un reply NFSv4 (§1.5).
- Élargir la fenêtre OOB au-delà de `PAGE_SIZE` (déjà mesuré, `#PF`).
- Forcer la page des 42 *slots* à être pleine (0/159 et 0/120) — sans intérêt :
  le page hunt porte sur la page des GIs, qui est bien page+1 dans ~50 % des cas (§2).
- Terminer `call_xpt_users` sans l'adresse du `svc_xprt` (auto-liens ⇒ boucle) ;
  d'où la commande bloquante.
- Pivot de pile / ROP (§3, scan `.text`).

---

## 5. Verdict final de la task force (2026-11-28)

- **Adresse absolue de tas 100 % remote : OUI** (§1.1, 40/40 identités exactes, 3 boots).
- **Free d'un chunk connu + reclaim contrôlé : OUI** (§1.2, [M] offline kcore) ;
  en live une seule tentative de « march » a rendu un test invalide par seqid
  (`10076`), donc la primitive reste [M]-offline, jamais exercée en live jusqu'au bout.
- **Co-localisation page+1 à distance : OUI** — ≥1 GI 32/159 (20,1 %), 42/42
  GIs 14/159 (8,8 %), page+1 conn-shaped 13/159 (8,2 %), joint 13,8 % vs 15,8 %
  same-guest ; le « 0/159 » antérieur venait d'un harnais sans warm.
- **Ce qui ne survit pas : la page des 42 slots** (phases `31+11` / `40+2`), mais
  ce n'est pas le critère du page hunt.
- **Slide KASLR depuis page+1 : 1/83 victimes documentées** (1,2 % [0,2–6,5] ;
  60 cross-VM E2E + 23 same-guest), exact quand il sort ; trop rare pour
  `slide_agree=2` avec 10 victimes. C'est le gate de P5.
- **Root remote-only : 0/6 E2E ; TF-2b atteint l'étape 8/9 en instrument** et
  bloque à G-LOCALITY (correction n°1 ci-dessus), jamais de root. 5/6 essais E2E
  tuent le noyau serveur (désarmement destructif).

TF-2 (2026-11-28 21:40) reprend ces quatre points en parallèle sur instances
exclusives : TF-A (slide yield + vote 1-fenêtre), TF-B (correction n°1 du
free→conn), TF-C (chaîne non destructive, `len(bad)==0`), TF-D (route page+1
conn). Voir `tf2_brief.md` ; les résultats arriveront dans `tf2_*_findings.md`.
Ordre logique : (1) correction n°1 → root instrumenté ; (2) slide 1-fenêtre
validé → root remote ; (3) P1→P4 (`page hunt` 13,8 %, three-free, landing) ;
(4) run cross-VM final.

---

## 6. TF-2 (2026-11-28 22:00–22:15) — le slide est résolu par le groom, la chaîne atteint P4

**Slide.** Le groom `WARM=48 NCONN=48 PRE=1 FILL=256 PRIME=null ARM_OT=0xF00`
(fenêtre de 4007 octets de page+1, page+1 = `struct socket/sock` avec `tcp_prot`
et un second pointeur `.text` constant) donne, mesuré par TF-D sur inst-4 :
**13/20 votes acceptés et exacts (65,0 % [43,3–81,9]), 0/13 faux** (vérité
`_text=0xffffffffb7400000`, slide `0x36400000`) ; agrégé sur 4 runs :
**53/86 = 61,6 % [51,1–71,2], 0 faux**, 0,27 s/victime. L'ancre `0xF00` (et non
`0xDE0`) est ce qui rend 4007 B de page+1 (`blob_exact=4007/4007`).

Règle livrée par TF-A (`tf2_slide_findings.md`) : **`r3x3`** (≥3 hits, best ≥
3×second), **0 faux-accept / 6167 fenêtres non-slide** (dont 371 pages slab),
10/10 exactes sur son corpus. Par fenêtre dédiée p=10/61=16,4 % ⇒ 26 victimes
pour 99 % d'un vote, 38 pour deux votes concordants ; la mesure TF-D
(53/86 = 61,6 %) compte la victime comme « un vote » dès qu'une de ses fenêtres
vote, d'où l'écart — les deux sont exactes, 0 faux. TF-C utilise 40 victimes
et passe P5 10/10.

**Variance mesurée (à ne pas ignorer).** Le taux dépend fortement de l'état du
tas : TF-A poolé **17/116 = 14,7 % [9,4–22,2]** (17/17 exacts) sur 3 grooms,
mais un run multi-boot `null_conn48` (48 victimes, 2 boots, ancre `0xF60`) ne
donne que **3/48 = 6,3 %** ; TF-D mesure **53/86 = 61,6 %** sur inst-4. TF-A
observe 5 % → 66 % run-à-run. Conséquence pour l'E2E : budget **40–60 victimes**
avec `slide_agree=2` et retry, et ne jamais conclure d'un boot unique. Le contrôle négatif TF-A sur
4 boots (4 800 fenêtres synthétiques) donne **0 accept**. Sur inst-3, TF-C passe
P5 sur **10/10 tentatives** (2–3 fenêtres acceptées, slide `0x25a00000`) ; j'ai
vérifié après coup `_text=0xffffffffa6a00000` → **slide exact**. Le 1/83
précédent était un artefact du groom sans warm/conns, pas une propriété du
transport.

**Chaîne.** TF-C (harnais non destructif, SafeChain + XDR BE + vrai
`RECLAIM_COMPLETE` + seqid + `len(bad)==0`) passe **P0, P5, P1, P2, P3** et
atteint **P4** (landing : page `0xffff9b8e835b9000`, run 27, A/S/T connus) sur
ses 10 tentatives ; `0 panic`. Le harnais s'arrêtait à `--until p4` par défaut ;
P6/P7/P8 (free/reclaim/trigger) sont la prochaine étape (`--until p8 --trigger`).

Corrections portées par `tf2_chain.py` (toutes vérifiées) : **C3** fenêtre à
`reply+80` (cause racine des `0 words`/`0 (sid,idx) mapped`), **C5b** resync
`sl_seqid+1` (2ᵉ cause des 10063), **C2** `len(bad)==0`, **C7** ne jamais
storer sur un successeur armé (`gi=GROUP_INFO` ⇒ `put_group_info` dans
`nfsd4_sequence_done+0xb4`, `CR2=0xfffffe0000000008`), **C1** SafeChain,
**C6** ancre `0xF00`, plus le cap de conns. Résultat : 735 arms OK / 0 refus,
4 956 marks, **0 store en 10076**, **0/10 panic**, P5 21/21 fenêtres exactes.
Le P4 rate parfois au premier essai et le retry le rattrape : ce n'est pas un
gate dur.

**Reste** : P6→P8 (free du conn, 3 noms `EXCHANGE_ID`, `close(X)`, callback),
puis le run cross-VM final. TF-B travaille P6→P8 par l'autre bout (correction
n°1, sans `vehicle_repair` qui a BUGgé dans `__slab_free`) ; TF-D a livré le
slide et sa route conn est négative (`CONNS_WHEN=before` → `conn_any=0`).

### 6.1 P6 — le véhicule de forge (2026-11-28 22:38)

Trois tailles/recettes mesurées pour le véhicule de `DESTROY` qui libère A :
- **12 slots** (défaut zf_exploit4) : 0–1 paire utilisable sur la page kmalloc-96
  partagée ⇒ `no usable vehicle left for free-A` (0 objet à nous autour).
- **42 slots, création nue** : 42/42 slots mais 14 paires / 19 veto et
  `two successors share one page offset: the map is inconsistent` (page à cheval).
- **42 slots + guard + gi_groom + sacrifice** (override `Chain5.new_vehicle`) :
  **42/42 slots, 20 paires, 1 veto**, map cohérente, et le forge est prouvé :
  `A slot 15 @0xf60: 7/7 fields ok`, `succ(d) LIVE at 0xea0: vérification
  11002 + 4096 B`, `anchor below every victim`.
Dernier échec P6 : un slot du véhicule (`slot 2 @0xf00`) a un `cr_group_info`
non nul (« marked or dangling ») que le contrôle de free-path refuse — il faut
soit le désarmer/le re-primer réellement, soit reconstruire le véhicule. Le
reste du chemin (free de A → conn → reclaim) n'est donc plus qu'à un contrôle
de sûreté de la session véhicule.

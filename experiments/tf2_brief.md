# TF-2 — « finir l'exploit remote-only » : brief commun (2026-11-28)

But : obtenir un root **100 % remote** sur `5.10.0-46-cloud-amd64` (nfsd NFSv4.1,
CVE-2026-99362), c.-à-d. sans SSH et sans `/proc/kcore`/`/proc/kallsyms` dans le
chemin de décision. kcore/kallsyms = **instrument de vérification après coup**
uniquement (labelliser ces runs `instrument` ; un run `remote` n'a ni l'un ni
l'autre dans le processus d'exploit).

## État des lieux (mesuré, première task force)

- **Adresse absolue de tas, in-page, prouvée** : ancre `0x60` → 40 successeurs,
  40/40 `cr_group_info` identity-exact vs kcore ; `gi` à `blob+0x29+0x60k` ;
  fenêtre réelle au `reply offset 80`. `tf_inpage_findings.md`, `tf_findings.md` §1.1.
- **Free + reclaim offline prouvé** : `conn@P`, `name@P+0x40`, `name@P+0x80` via
  3 noms `EXCHANGE_ID` (kmalloc-64, non gaté par la grâce). §1.2. En live : 1
  « march » invalide par seqid (10076), jamais refait proprement.
- **Oracle** `same_creds→groups_equal` : 11002 match / 10076 mismatch, live. §1.4.
- **Page+1 survit au cross-VM** (1 vCPU ↔ 1 vCPU, `xvm_rate` pre=48 warm=100,
  N=159) : `delta==1` 84/159 ; ≥1 GI live 32/159 (20,1 %) ; 42/42 GIs 14/159
  (8,8 %) ; page+1 « conn » 13/159 (8,2 %) ; joint 13,8 % vs 15,8 % same-guest.
- **Slide KASLR = le verrou remote** : 1/83 victimes documentées (1,2 % [0,2–6,5]),
  exact quand il sort (`e2e_01` : `_text=0xffffffff99a00000`, hits=14). E2E **0/6
  root**, tous à P5 (`slide_agree=2` sur 10 victimes) ; **5/6 tuent le noyau
  serveur** (découverte mark-then-arm destructive de `zf_exploit4`).
  Le run live le plus récent (`tf_live_findings.md`) : slide wire-only **0/16**
  victimes, `n_words=0` partout (page+1 = pointeurs tas ou zéros).
- **End-game callback (TF-6)** : la chaîne tient **jusqu'à l'étape 8/9** en live
  (carte index↔offset 100 % wire, leak == kcore 3929/3929, triplet 3/5, oracle
  gate + post-gate OK) ; elle échoue à **G-LOCALITY** : après `kfree(P)`, 64 puis
  256 allocations kmalloc-64 n'atteignent jamais P (page partielle non réactivée),
  et un `SEQUENCE` intercalé exécute `alloc_conn()/free_conn()` qui vole P.
  **Correction n°1** : libérer P par `DESTROY_SESSION` d'un véhicule forgé
  (1 RPC, sans `alloc_conn`), puis créer le conn par `SEQUENCE(AUTH_NULL)` ;
  march fatal (`TF_MARCH_STRICT=1`, budget ≥256) ; `vehicle_verify` réessayé ;
  `len(bad)==0` (1 panic/6 boots : un mark dans un `ip_map` vivant).

## Contraintes (impératives)

- **Instance exclusive** : TF-A = inst-2, TF-B = inst-1, TF-C = inst-3,
  TF-D = inst-4. Ne jamais `./lab/multi.sh up/down`, ne jamais tuer un qemu,
  ne jamais toucher l'instance d'un autre axe.
- **Créer uniquement des nouveaux fichiers** (préfixe `tf2_`) ; ne modifier aucun
  fichier existant (`zf_exploit3/4/5.py`, `chain2.py`, `tf_e2e_*`, etc.).
  Le monkey-patch runtime dans un nouveau fichier est autorisé.
- **Aucun git push.**
- Persister chaque étape dans un `.jsonl`/`.log` host-visible
  (`experiments/`), pas seulement dans l'état live : le reconciler host peut
  tuer un qemu. Copier les preuves depuis `/home/lab/nfs2root/experiments/`.
- nfsd de l'instance : conteneur `10.0.3.50:2049`, export `/srv/nfs/shared`.
  `VM_CPUS=1` obligatoire. OPEN ne sort pas de la grâce sur ces conteneurs
  (`client tracking -22`) → utiliser `EXCHANGE_ID`, pas OPEN, pour le reclaim.
- Preuve root : `/tmp/p` (ou `/srv/nfs/shared/PWNED*`) contient `uid=0(root)`,
  relu par NFS ; guest vivant ; dmesg sans BUG ; sortie = jsonl.

## Axes

### TF-A (inst-2) — rendre le slide exploitable
Question : monter P(fenêtre dédiée porteuse de mots texte) bien au-dessus de 1,3 %,
et valider un vote de slide sur **une seule** fenêtre.
- H1 : une page+1 classée `conn` (8,2 %) contient
  `nfsd4_conn.xpt_user.callback = nfsd4_conn_lost` (pointeur texte). Groomer pour
  que la page+1 de la victime soit conn-dominée : ordre conns/sessions/noms,
  `BIND_CONN_TO_SESSION`, xprts frais, timing de fermeture.
- H2 : les pointeurs texte existent mais hors de la fenêtre utile
  (`page1_bytes` 89..2297) ; mesurer (kcore instrumentation) la distribution
  offset-des-mots-texte vs `page1_bytes`, choisir les ancres qui vont loin.
- H3 : valider le slide depuis 1 fenêtre via ≥2 pointeurs texte distincts à
  offsets connus et cohérents ; test de faux-accept sur ≥2000 fenêtres.
- Livrable : taux par victime du meilleur groom (cible ≥10 %), la règle
  1-fenêtre + nb de faux-accepts, et `experiments/tf2_slide.py` réutilisable
  (entrée = blob, sortie = slide + preuves), sans kcore dans la fonction.

### TF-B (inst-1) — end-game callback live (voie TF-6, **correction n°1**)
But : root live par free(conn A) → 3 noms `EXCHANGE_ID` → `close(fd X)` →
`call_usermodehelper_exec_work`.
Point de départ : `tf_live_endgame.py` **a déjà** la carte wire, le triplet, les
payloads et les deux oracles ; il échoue uniquement à G-LOCALITY. Repartir de
ce script (copie `tf2_endgame2.py`) et appliquer **exactement** :
1. **Libérer P sans `alloc_conn`** : `DESTROY_SESSION` d'une session véhicule
   forgée (1 RPC, ordre `A+0x80, A+0x40, A` = adresses descendantes) → tête du
   freelist = P.
2. **Créer le conn avec `SEQUENCE(AUTH_NULL)`** : sans group_info de requête,
   le **premier** kmalloc-64 de la requête est `alloc_conn()` et prend P. Ne
   jamais intercaler de SEQUENCE entre le free et cette allocation.
3. March **fatal** (`TF_MARCH_STRICT=1`, `TF_MARCH_BUDGET>=256`) ; preuve wire que
   la page était active. `vehicle_verify` réessayé (jamais contourné) ;
   `len(bad)==0` (jamais `<=1`).
4. D'abord un étage **instrumenté** (`TF_SLIDE_FORCE=truth`, label `instrument`)
   pour prouver free→conn→reclaim→callback→root ; ensuite le même chemin avec le
   slide du fil (`tf2_slide.py` de TF-A, ou 30–40 victimes jetables en premier).
5. Preuve root `/tmp/p` = `uid=0` relue par NFS ; guest vivant ; dmesg propre ;
   3 runs si possible.
- Livrable : `experiments/tf2_endgame_findings.md` + logs ; l'étage exact qui
  marche/échoue, adresses, reproductibilité, et si root : le run remote complet.

### TF-C (inst-3) — chaîne non destructive + E2E same-guest
But : un harnais qui atteint P5 puis P1→P4 **sans tuer le noyau**.
1. Porter `zf_exploit5.SafeChain` (fill96 + guard + sacrifice + fix seqid) dans
   un nouveau `tf2_chain.py` (shim runtime, fichiers existants intacts).
2. Corriger dans le shim : lecteurs XDR big-endian, vrai `OP_RECLAIM_COMPLETE(58)`,
   paires de marks seulement sur `STORE_OK` (jamais 10076), init `seqid[(sid,idx)]`
   même si la prime échoue, offset de fenêtre +80.
3. `len(bad)==0` obligatoire (remplacer le `<=1` de `zf_exploit5.py:410` : c'est
   la cause du panic `sunrpc_begin_cache_remove_entry+0x11` observé 1/6 boots).
4. 10 tentatives same-guest : table des gates P0..P8, **taux de panic (cible 0/10)**,
   premier gate d'échec. Consommer `tf2_slide.py` si disponible, sinon 60+
   victimes dédiées et `slide_agree=2`.
- Livrable : table des gates + panics + points de patch exacts.

### TF-D (inst-4) — end-game « page+1 conn » (route indépendante)
But : root live via un `nfsd4_conn` **déjà présent dans la page+1** (8,2 %), qui
fournit dans la même fenêtre le pointeur texte `nfsd4_conn_lost` (slide) **et**
l'adresse heap du conn (pas besoin du leak in-page ni du triplet).
1. Groomer pour obtenir une page+1 conn-shaped (ordre conns/sessions/noms,
   `BIND_CONN_TO_SESSION`, xprts frais) ; lire la fenêtre (ancre qui va loin,
   `page1_bytes>0x800`) ; identifier le conn (callback texte, `cn_persession`).
2. Free de ce conn : slot forgé `cr_principal = adresse_conn` ; reclaim par 3
   noms `EXCHANGE_ID` (A, A+0x40, A+0x80) ; `close(fd X)` → callback.
   Appliquer la même règle que TF-B : le free ne doit pas être suivi d'un
   `SEQUENCE` avant l'allocation consommatrice.
3. Slide : le pointeur `callback` de la page+1 le donne directement ; valider la
   cohérence avec ≥2 pointeurs texte de la fenêtre.
4. Contrôle négatif : si la page+1 n'est pas conn-shaped, ne pas déclencher, ne
   pas tuer le noyau ; instrument d'abord, remote ensuite.
- Livrable : taux de page+1 conn utilisable, étage atteint, preuve éventuelle
  (`experiments/tf2_page1_findings.md` + logs).

## Intégration finale (moi)
Quand un axe obtient un root remote reproductible, je reconstruis le run
cross-VM (client inst-4 → nfsd inst-1 via `lab/xvm_drive.sh`) sur 3 essais et
je pousse les preuves.

## Fichiers de référence
`tf_findings.md`, `tf_inpage_findings.md`, `tf_callback_findings.md`,
`tf_e2e_findings.md`, `tf_source_findings.md`, `STATUS.md` ;
`zf_exploit5.py` (découverte sûre), `zf_exploit4.py` (chaîne + P5),
`tf_live_endgame.py`, `tf_inpage_probe.py`, `tf_callback_model.py`,
`lab/xvm_drive.sh`, `lab/multi.sh`.

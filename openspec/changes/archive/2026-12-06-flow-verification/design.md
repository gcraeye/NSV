# Design

## Context

Voir `proposal.md` — Why. Le dépôt contient déjà un moteur pur, un adaptateur Check Point et deux endpoints REST. Le changement doit consolider ce socle sans lab réel : les tests de contrat s'appuient uniquement sur des exemples officiels assainis et des fixtures minimales. Le service est mono-tenant, exposé sur localhost, sans authentification NSV à ce jalon. Le périmètre est la policy managée en L4 : ni implied rules, ni policy installée, ni inspection applicative.

## Goals / Non-Goals

**Goals:**
- Ne jamais produire un verdict `accept`/`drop`/`reject` lorsqu'une règle antérieure n'a pas pu être évaluée.
- Rendre chaque verdict explicable : règle décisive, matchs définitifs, avertissements, scope et empreinte.
- Isoler le cœur des détails Check Point et garder un contrat REST/MCP unique.
- Détecter les rulebases tronquées ou incohérentes au lieu de les interpréter partiellement.

**Non-Goals:**
- Évaluer les implied rules, la policy installée, les layers inline ou le contenu applicatif.
- Gérer plusieurs tenants, l'authentification NSV, le multi-constructeur ou le serveur MCP.
- Introduire git, CI ou un lockfile dans ce jalon.
- Modifier la version du package : la rupture est portée par `contract_version: 2`.

## Decisions

### 1. Flux hôte uniquement

Le moteur résout la source et la destination avec une entrée dédiée `resolve_host` : IP exacte (`/32`, `/128`) ou host object produisant une seule IP. `Any`, un CIDR plus large, un réseau, une plage ou un groupe sont refusés en `INVALID_REQUEST`. Cette restriction supprime l'ambiguïté de l'ancien `intersects` pour les CIDR et les groupes. Alternative écartée : accepter un CIDR et répondre « partiellement couvert », trop ambigu pour un agent.

### 2. Indétermination conservatrice

Une règle est indéterminée si son action est inconnue ou si elle porte une construction non évaluée (`time`, `vpn`, `install-on` non résolu, `content`, `inline-layer`, `user-check`, objet non supporté, entrée malformée). Si une telle règle précède la première règle décisive, le verdict est `unknown` avec `allowed=null` et `decisive_rule=null`. Les avertissements ne sont émis que pour les indéterminations situées avant la règle décisive, car celles qui suivent ne peuvent pas changer le verdict. Alternative écartée : ignorer les constructions inconnues, ce qui reproduit le défaut de la v0.1.

### 3. Matchs définitifs et avertissements séparés

`matched_rules` ne contient que les règles entièrement évaluables qui couvrent le flux. Les règles indéterminées ne sont jamais présentées comme des matchs : elles passent par `warnings`, avec un code stable. Cela évite qu'un agent confonde « règle possible » et « règle couvrante ».

### 4. Première règle décisive, collecte des matchs

Les règles sont triées par `(order, id)`. Les règles désactivées (`enabled=false`) ou non applicables (`applicable=false`) sont ignorées. La première règle définitive couvrante est la règle décisive ; les autres matchs définitifs restent listés pour l'analyse. Les négations de source, destination et service inversent le résultat de la dimension concernée.

### 5. Cleanup explicite ou synthétique

Un cleanup explicite est une règle dont le nom ou le marqueur indique un cleanup. S'il existe, il est évalué comme les autres règles et aucun cleanup synthétique n'est ajouté. Sinon, l'adaptateur lit `implicit-cleanup-action` via `show-access-layer` et synthétise une règle `id="implicit-cleanup"`, évaluée en dernier. Une action de cleanup inconnue produit `UNSUPPORTED_CLEANUP` et une indétermination, jamais un `drop` supposé.

### 6. Applicabilité `install-on`

`Any` et `Policy Targets` rendent la règle applicable. Si `NSV_CPMGMT_GATEWAY` est configurée, une règle dont l'`install-on` ne contient pas cette gateway est non applicable et ignorée. Si aucune gateway n'est configurée et que la cible est spécifique, la règle est indéterminée (`UNSUPPORTED_INSTALL_ON`). Alternative écartée : supposer que toutes les règles s'appliquent, ce qui produit des faux positifs.

### 7. Configuration et cache

`NSV_CPMGMT_LAYER` est obligatoire. `NSV_CPMGMT_PACKAGE` et `NSV_CPMGMT_GATEWAY` sont optionnels. `NSV_CPMGMT_CACHE_TTL` (défaut 60 s) contrôle un cache de snapshot unique, protégé par un `RLock` grossier. `?refresh=true` force le rechargement sur les deux endpoints. Le cache d'objets est vidé à chaque nouveau snapshot pour éviter de mélanger deux versions de policy.

### 8. Commandes autorisées

L'adaptateur n'exécute que `login`, `logout`, `show-access-rulebase`, `show-access-layer` et `show-object`. Toute autre commande est refusée avant l'appel HTTP. Cela matérialise la garantie lecture seule au niveau du client.

### 9. Dictionnaire d'objets

`show-access-rulebase` est appelé avec `name=<layer>`, `package=<package>` si fourni, et `use-object-dictionary=true`. Les références peuvent être des noms, des UID ou des objets ; l'adaptateur résout les UID via `objects-dictionary` (indexé par clés numériques, UID dans les objets) et précharge les objets connus. Les membres de groupes et les services peuvent eux-mêmes être des UID. Un objet non supporté dégrade la règle, il ne fait pas échouer la requête.

### 10. Dégradation et erreurs dures

Une règle dont l'action, un objet ou une construction n'est pas supporté devient indéterminée avec un avertissement. Les erreurs dures sont réservées à l'infrastructure (réseau, auth, 5xx), aux rulebases vides sans cleanup, aux paginations incohérentes et aux objets référencés réellement absents. Alternative écartée : renvoyer `502` pour chaque objet non supporté, ce qui empêche toute vérification utile.

### 11. Empreinte et déterminisme

Le `scope` contient `{vendor, package, layer, gateway, source: "management", policy_fingerprint}` sans horodatage. L'empreinte est un SHA-256 d'une sérialisation JSON canonique (clés triées, listes de références triées, constructions triées). Les réponses sont stables pour une policy et une requête identiques.

### 12. Tests de contrat sans lab

Les fixtures reproduisent des réponses officielles assainies : forme inline et forme `use-object-dictionary`. Des fixtures minimales couvrent les cas limites. Les payloads complets sont assertés pour figer le contrat, et aucun test n'effectue d'appel réseau réel.

## Risks / Trade-offs

- **Sur-conservatisme** : une règle avec `time` rend le flux `unknown` même si elle ne s'applique pas aujourd'hui → assumé, car un faux `accept` est pire qu'un `unknown`.
- **`install-on` sans gateway** : beaucoup de règles peuvent devenir indéterminées → mitigation : documenter `NSV_CPMGMT_GATEWAY` et recommander sa configuration.
- **Pagination Check Point** : la sémantique de `total` peut varier → mitigation : utiliser `from`/`to` quand présents et échouer explicitement sur une page vide avant `total`.
- **Fingerprint sensible aux détails normalisés** : une différence de casse ou d'ordre peut changer l'empreinte → mitigation : normalisation canonique et tri systématique.
- **Pas de lab réel** : certains champs officiels peuvent varier → mitigation : fixtures officielles assainies, tolérance aux formes nom/UID/dict et dégradation contrôlée.

## Migration Plan

1. Déployer le contrat `contract_version: 2` ; les clients v1 doivent adapter les champs (`decisive_rule`, `resolved_*`, `scope`, `warnings`).
2. Configurer `NSV_CPMGMT_LAYER` ; `NSV_CPMGMT_PACKAGE` devient optionnel.
3. Configurer `NSV_CPMGMT_GATEWAY` pour éviter les indéterminations `install-on`.
4. Vérifier les rulebases non supportées via `warnings` avant de généraliser l'usage.

## Open Questions

Aucune question bloquante : les choix de contrat sont fixés pour ce jalon. Le comportement des implied rules et de la policy installée fera l'objet d'un changement distinct.

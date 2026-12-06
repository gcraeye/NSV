# Project: Network State Verifier (NSV)

## Vision
Construire une **suite d'outils de vérification de l'état des équipements réseau**, multi-constructeurs, pilotables par des agents IA via MCP et documentée par un contrat OpenAPI.

Chaque outil répond à une question d'état précise, de façon déterministe et traçable :
- openers : *« ce flux est-il ouvert, et par quelle(s) règle(s) ? »*
- futurs : santé des équipements, cohérence de configuration, drift, conformité des règles, etc.

## Périmètre v1
La **première vérification** implémentée est la vérification d'ouverture de flux sur les pare-feux **Check Point Gaia** :
- évaluation d'un flux (source, destination, protocole, port de destination) contre la rulebase,
- identification des règles couvrantes (accept / drop / reject / cleanup implicite).

## Architecture multi-constructeurs
Le cœur du projet est indépendant du constructeur. Chaque équipement est adressé par un **adaptateur constructeur** :

| Constructeur | APIs utilisées | État |
|---|---|---|
| Check Point Gaia | Management API (`cpapi`), Gaia REST API (`requests`), clish/SSH (Netmiko, fallback) | v1 |
| Cisco Nexus | NX-API / NX-API REST, SSH (Netmiko) | prévu |
| Autres (Palo Alto, Fortinet…) | SDK/API spécifiques | backlog |

Règles d'architecture :
- `core/` : moteur de vérification **pur**, indépendant du constructeur, testé avec des fixtures.
- `vendors/<constructeur>/` : adaptateurs implémentant un contrat commun (récupération d'état → structure normalisée).
- Chaque nouvelle vérification (capacité) est décrite par une spec OpenSpec ; chaque nouveau constructeur est un changement séparé.

## Intégration IA (MCP) et documentation (OpenAPI)
- Les capacités sont exposées via un **serveur MCP** (`nsv`) : un tool par cas d'usage, entrées validées par schémas pydantic, mode strictement **lecture seule**.
- Les mêmes opérations sont exposées en **REST** avec un contrat **OpenAPI 3.1** généré automatiquement (FastAPI) depuis les modèles partagés : une seule source de vérité, zéro divergence REST/MCP.
- Les sorties sont déterministes (JSON stable, tri canonique) pour être consommables et comparables par un agent IA.

## Méthodologie SDD avec OpenSpec
Le projet est développé en **Spec-Driven Development** avec l'outil [OpenSpec](https://github.com/Fission-AI/OpenSpec) :

1. **Changement = un dossier** sous `openspec/changes/<change-id>/` contenant :
   - `proposal.md` : pourquoi, quoi, impact, risques,
   - `tasks.md` : plan de réalisation vérifiable,
   - `design.md` (si décision d'architecture non triviale),
   - `specs/<capacite>/spec.md` : deltas de requirements (`## ADDED / MODIFIED / REMOVED Requirements` avec scénarios WHEN/THEN).
2. **Validation** : `openspec validate --strict` avant toute implémentation ; le code ne s'écrit pas contre une spec non validée.
3. **Archivage** : une fois le change livré, `openspec archive <change-id>` déplace les deltas dans les specs de référence (`openspec/specs/`), qui deviennent la vérité courante du système.
4. **Traçabilité** : chaque tâche de `tasks.md` référence la requirement/le scénario qu'elle satisfait ; les tests unitaires portent le nom du scénario qu'ils couvrent.
5. **Granularité** : un change = une capacité ou un constructeur, jamais les deux mêlés.

## Contraintes techniques
- Python 3.11+, typage strict (mypy), lint (ruff).
- Modules cibles : `cpapi`, `requests`, `netmiko`, `fastapi`, `mcp` (FastMCP), `pydantic`.
- Authentification par secrets (variables d'environnement ou coffre), jamais en clair dans les specs, la config versionnée ou le code.
- Toutes les vérifications sont en **lecture seule** : aucun outil ne modifie la configuration des équipements (garantie testée automatiquement, REST comme MCP).
- Tests : pytest, équipements simulés par fixtures ; aucun appel réseau réel en CI.

## Conventions
- Langue des specs : français ; identifiants de code en anglais.
- Codes d'erreur stables, définis par capacité et listés dans les specs.
- Identifiants de change : `add-<capacite>` ou `add-vendor-<constructeur>`.
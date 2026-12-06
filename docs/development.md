# Développement

## Environnement virtuel

Le projet utilise un virtualenv local `.venv/`, jamais versionné. Toutes les
commandes passent par le `Makefile` afin d'utiliser le bon interpréteur.

```bash
make install          # crée .venv et installe nsv + dépendances de dev
source .venv/bin/activate
```

Équivalent manuel :

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

Python 3.11 ou plus récent est requis (le projet est validé avec Python 3.12).

## Commandes

```bash
make test             # pytest : suite complète
make test-unit        # pytest hors tests marqués integration
make coverage         # couverture avec seuil à 85 %
make lint             # ruff check + ruff format --check
make typecheck        # mypy strict sur nsv/
make format           # corrections ruff et formatage
make run              # uvicorn avec rechargement
make clean            # supprime .venv et les caches
```

Les outils de lint et de typage sont installés dans `.venv` via l'extra
`dev` de `pyproject.toml` : `ruff`, `mypy`, `pytest`, `pytest-cov`, `httpx2`.

## Configuration

Le serveur lit la configuration Check Point dans l'environnement :

| Variable | Requis | Défaut | Rôle |
|---|---|---|---|
| `NSV_CPMGMT_URL` | oui | — | URL de la Management API |
| `NSV_CPMGMT_USERNAME` | oui | — | Compte en lecture seule |
| `NSV_CPMGMT_PASSWORD` | oui | — | Mot de passe ou secret injecté |
| `NSV_CPMGMT_LAYER` | oui | — | Nom de la couche d'accès à évaluer |
| `NSV_CPMGMT_PACKAGE` | non | — | Nom du package de policy (omis de la requête s'il est absent) |
| `NSV_CPMGMT_GATEWAY` | non | — | Gateway cible pour l'applicabilité `install-on` |
| `NSV_CPMGMT_CACHE_TTL` | non | `60` | Durée de vie du snapshot en secondes (`0` désactive le cache) |
| `NSV_CPMGMT_VERIFY_TLS` | non | `true` | Vérification du certificat TLS |
| `NSV_CPMGMT_TIMEOUT` | non | `15` | Timeout HTTP en secondes |
| `NSV_CPMGMT_PAGE_SIZE` | non | `500` | Taille des pages de rulebase |

`NSV_CPMGMT_LAYER` est obligatoire. `NSV_CPMGMT_PACKAGE` et
`NSV_CPMGMT_GATEWAY` sont optionnels : sans gateway configurée, une règle dont
l'`install-on` cible une gateway spécifique devient indéterminée
(`UNSUPPORTED_INSTALL_ON`), ce qui produit un verdict `unknown` si elle précède
la décision. Configurez `NSV_CPMGMT_GATEWAY` pour lever cette indétermination.

Le cache de snapshot est partagé par les deux endpoints. Le paramètre de requête
`refresh=true` force un rechargement immédiat ; sinon, le snapshot est réutilisé
pendant `NSV_CPMGMT_CACHE_TTL` secondes.

Aucun identifiant ne doit être versionné. Utilisez l'environnement du shell, un
gestionnaire de secrets ou un fichier `.env` local ignoré par Git.

## Tests

L'ensemble de la suite utilise des fixtures et des transports simulés :
aucun appel réseau réel n'est effectué, y compris en CI. Les fixtures de
`tests/fixtures/` reproduisent des réponses officielles assainies de la
Management API (forme inline et forme `use-object-dictionary`).

```bash
make test
```

Les tests bout en bout sont marqués `integration` et peuvent être exclus pour
une boucle unitaire rapide :

```bash
make test-unit        # équivaut à pytest -m "not integration"
```

Couverture utile, avec seuil minimal de 85 % :

```bash
make coverage         # pytest --cov=nsv --cov-fail-under=85
```

## OpenSpec

Les spécifications de référence vivent dans `openspec/specs/`. Un changement est
préparé sous `openspec/changes/<nom>/`, validé puis archivé :

```bash
openspec validate <nom> --strict
openspec archive <nom>
```

La CLI `openspec` est installée globalement (version 1.14.1) et n'est pas une
dépendance du virtualenv.

## Conventions

- Code et identifiants en anglais ; documentation en français.
- `nsv/core/` reste indépendant de tout constructeur.
- Toute nouvelle capacité est décrite par une spec OpenSpec validée avant
  implémentation.
- Toutes les opérations sont en lecture seule : aucun endpoint de mutation.

# NSV — Network State Verifier

Suite d'outils **lecture seule** de vérification de l'état des équipements réseau,
pilotables par des agents IA. La première capacité vérifie l'ouverture d'un flux
sur un pare-feu Check Point Gaia via la Management API.

## Capacités v0.1

- `POST /api/v1/flow-verify` : vérifie un flux L4 (source, destination,
  protocole, port) contre une couche de policy et retourne un verdict
  conservateur, la règle décisive, les règles couvrantes et des avertissements.
- `GET /api/v1/rules/retrieve` : retourne la rulebase normalisée, déterministe,
  avec le cleanup implicite séparé.
- Flux limités à une IP hôte exacte (`/32` ou `/128`) ou à un host object ; tout
  CIDR plus large, `Any`, réseau, plage ou groupe est refusé.
- Verdict `unknown` lorsqu'une règle non évaluable précède la décision : jamais
  de faux `accept`/`drop`.
- Résolution des groupes, des plages d'adresses et des services.
- `scope` avec empreinte SHA-256 de la policy, sans horodatage.
- Codes d'erreur stables : `INVALID_REQUEST`, `GATEWAY_UNREACHABLE`,
  `AUTH_FAILED`, `OBJECT_NOT_FOUND`, `MANAGEMENT_API_ERROR`,
  `CONFIGURATION_ERROR`.

Contrat courant : `contract_version: 2` (version package `0.1.0`).

## Démarrage rapide

Prérequis : Python 3.11+.

```bash
make install          # crée .venv et installe le projet + outils de dev
source .venv/bin/activate

export NSV_CPMGMT_URL="https://mgmt.example.invalid"
export NSV_CPMGMT_USERNAME="readonly-user"
export NSV_CPMGMT_PASSWORD="***"
export NSV_CPMGMT_LAYER="Network"
export NSV_CPMGMT_PACKAGE="Standard"   # optionnel
export NSV_CPMGMT_GATEWAY="gw-1"       # optionnel, améliore install-on

make run              # http://127.0.0.1:8000/docs
```

Les identifiants ne doivent jamais être versionnés : utilisez l'environnement ou
un coffre de secrets.

## Qualité

```bash
make test             # pytest : 168 tests
make test-unit        # pytest hors tests marqués integration
make coverage         # couverture avec seuil à 85 %
make lint             # ruff check + format --check
make typecheck        # mypy strict sur nsv/
```

## Architecture

```
nsv/
  core/               moteur pur, indépendant du constructeur
  vendors/checkpoint/ adaptateur Management API (lecture seule)
  api/                exposition REST FastAPI
  models.py           modèles pydantic partagés (source de vérité REST/MCP)
  errors.py           codes d'erreur stables
```

## Documentation

- [Développement](docs/development.md)
- [API de vérification de flux](docs/api/flow-verification.md)
- [Codes d'erreur](docs/error-codes.md)
- [Traçabilité et validation](docs/verification.md)

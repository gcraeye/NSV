# Traçabilité et validation

## Contrat v2

La rupture de contrat est portée par `contract_version: 2` ; la version du
package reste `0.1.0`. Les clients doivent utiliser les champs v2
(`decisive_rule`, `resolved_source`/`resolved_destination`, `warnings`, `scope`).

## Exigences → implémentation → tests

| Exigence | Implémentation | Tests |
|---|---|---|
| Flux limité à une adresse hôte | `nsv/core/resolution.py::ResolutionService.resolve_host`, `nsv/vendors/checkpoint/management_api.py::resolve_host` | `tests/test_resolution.py`, `tests/test_api.py`, `tests/test_checkpoint_objects.py` |
| Première règle décisive | `nsv/core/verification.py::FlowVerifier` | `tests/test_flow_verification.py`, `tests/test_integration.py` |
| Négations de dimensions | `FlowVerifier._matches_addresses`, `_matches_services` | `tests/test_flow_verification.py` |
| Verdict indéterminé `unknown` | `FlowVerifier.verify`, `WarningCode` | `tests/test_flow_verification.py`, `tests/test_api.py` |
| Avertissements ciblés | `nsv/core/warnings.py`, `FlowVerifier._evaluate_rule` | `tests/test_flow_verification.py` |
| Matchs définitifs uniquement | `FlowVerifier.verify`, `RuleSummary` | `tests/test_flow_verification.py` |
| Cleanup explicite ou synthétique | `FlowVerifier.verify`, `CheckpointManagementApi._load_implicit_cleanup` | `tests/test_explicit_vs_cleanup.py`, `tests/test_management_api.py`, `tests/test_integration.py` |
| Applicabilité `install-on` | `CheckpointManagementApi._install_on` | `tests/test_management_api.py` |
| Contrat de réponse v2 | `nsv/models.py`, `nsv/api/app.py` | `tests/test_api.py`, `tests/test_integration.py` |
| Rafraîchissement du cache | `CheckpointManagementApi.snapshot`, endpoints `refresh` | `tests/test_management_api.py`, `tests/test_api.py`, `tests/test_integration.py` |
| Déterminisme et empreinte | `compute_policy_fingerprint`, tris canoniques | `tests/test_determinism.py` |
| Récupération normalisée | `CheckpointManagementApi.snapshot`, `GET /api/v1/rules/retrieve` | `tests/test_management_api.py`, `tests/test_integration.py` |
| Commandes lecture seule | `CheckpointManagementApi._command`, allowlist | `tests/test_management_api.py::test_allowlist_rejects_mutating_commands` |
| Configuration de la couche | `ManagementApiConfig.from_env` | `tests/test_config.py` |
| Dictionnaire d'objets | `_ObjectDictionary`, `_lookup_object` | `tests/test_checkpoint_objects.py`, `tests/test_integration.py` |
| Dégradation contrôlée | `UnsupportedConstructError`, `WarningCode` | `tests/test_management_api.py`, `tests/test_checkpoint_objects.py` |
| Erreurs dures | `nsv/errors.py`, `_fetch_rulebase` | `tests/test_api.py`, `tests/test_management_api.py` |

## Commandes de validation

```bash
make test
make test-unit
make coverage
make lint
make typecheck
openspec validate --all --strict
```

Résultats attendus sur la version v0.1.0 :

- `pytest` : 168 tests, 0 échec, aucun appel réseau réel, couverture ≈ 90 % ;
- `pytest -m "not integration"` : suite unitaire rapide, sans dépendance à la pile HTTP ;
- `pytest --cov=nsv --cov-fail-under=85` : seuil de couverture respecté ;
- `ruff check` et `ruff format --check` : aucun écart ;
- `mypy nsv` en mode strict : aucun écart sur les 15 fichiers sources ;
- `openspec validate --all --strict` : specs principales valides.

## Environnement virtuel

`make install` crée `.venv` et installe le projet en mode éditable avec les
outils de développement. `make test`, `make lint`, `make typecheck` et
`make run` utilisent explicitement `.venv/bin/...`, ce qui garantit un
environnement reproductible sans dépendre du Python global.

## Tests de contrat sans lab

Aucun lab Check Point réel n'est utilisé. Les tests de contrat s'appuient sur des
fixtures assainies qui reproduisent les formes officielles :

- `tests/fixtures/checkpoint_rulebase_inline.json` : objets inline, sections,
  règle de cleanup explicite ;
- `tests/fixtures/checkpoint_rulebase_dictionary.json` : références par UID et
  `objects-dictionary` ;
- `tests/fixtures/checkpoint_layer.json` : `implicit-cleanup-action`.

Les payloads complets d'une vérification et d'une récupération de rulebase sont
assertés pour figer le contrat.

## Compatibilité

Le contrat passe de v1 à v2. Les routes restent identiques mais les réponses
changent :

- `POST /api/v1/flow-verify` ;
- `GET /api/v1/rules/retrieve`.

Le test `test_api_exposes_no_mutating_routes` vérifie l'absence de `PUT`,
`PATCH` et `DELETE`, conformément à la garantie de lecture seule du projet.

## Limites connues v0.1

- Un seul constructeur : Check Point.
- Périmètre *rulebase advisory* : policy managée en L4, sans implied rules ni
  policy installée.
- Les constructions non évaluées (`time`, `vpn`, `content`, `inline-layer`,
  `user-check`, `install-on` non résolu, objets non supportés) produisent
  `unknown` + avertissement, jamais un faux verdict.
- Les actions autres que `accept`, `drop`, `reject` sont indéterminées
  (`UNSUPPORTED_ACTION`) et non rejetées en erreur HTTP.
- Le service est mono-tenant, exposé sur localhost, sans authentification NSV.
- Le serveur MCP sera ajouté dans un changement dédié ; cette itération expose
  le contrat REST et les modèles partagés qui serviront de source de vérité.

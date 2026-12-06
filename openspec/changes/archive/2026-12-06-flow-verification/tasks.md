# Tasks

## 1. Modèles et types partagés

- [x] 1.1 Étendre `nsv/models.py` avec `WarningCode`, `Warning`, `Scope`, `FlowResult` v2, `RuleSummary` enrichi et `RuleRetrievalResponse` v2 ; vérifier avec `mypy nsv`.
- [x] 1.2 Ajouter `HostResolution`, `RulebaseSnapshot` et `compute_policy_fingerprint` dans `nsv/core/types.py` ; vérifier par un test de fingerprint.
- [x] 1.3 Mettre à jour les protocoles backend (`snapshot`, `resolve_host`) et les exceptions de construction non supportée ; vérifier avec `mypy nsv`.

## 2. Résolution host-only

- [x] 2.1 Implémenter `ResolutionService.resolve_host` pour accepter IP exacte, `/32`, `/128` et host object, et refuser `Any`, CIDR large, réseau, plage et groupe ; vérifier avec `tests/test_resolution.py`.
- [x] 2.2 Implémenter `CheckpointManagementApi.resolve_host` et la résolution d'objets par nom, UID et dictionnaire ; vérifier avec `tests/test_checkpoint_objects.py`.

## 3. Moteur de vérification

- [x] 3.1 Réécrire `FlowVerifier` avec première règle décisive, règles activées/applicables, négations et collecte des matchs définitifs ; vérifier avec `tests/test_flow_verification.py`.
- [x] 3.2 Implémenter la sémantique `unknown`, les avertissements ciblés avant la décision et la séparation `matched_rules`/`warnings` ; vérifier avec les scénarios dédiés.
- [x] 3.3 Implémenter l'évaluation du cleanup explicite ou synthétique et l'applicabilité `install-on` ; vérifier avec `tests/test_explicit_vs_cleanup.py`.

## 4. Adaptateur Check Point

- [x] 4.1 Mettre à jour `ManagementApiConfig` : layer requis, package/gateway optionnels, TTL ; vérifier avec `tests/test_config.py`.
- [x] 4.2 Ajouter l'allowlist de commandes et le verrou `RLock` autour du snapshot et de la session ; vérifier avec `tests/test_management_api.py`.
- [x] 4.3 Implémenter la pagination stricte et la fusion de `objects-dictionary` ; vérifier avec les fixtures de pagination.
- [x] 4.4 Normaliser `enabled`, les négations, les sections, l'action, `install-on` et les constructions non supportées ; vérifier avec les fixtures officielles assainies.
- [x] 4.5 Implémenter `show-access-layer`, le cleanup implicite et l'empreinte de policy ; vérifier avec `tests/test_management_api.py` et `tests/test_determinism.py`.
- [x] 4.6 Implémenter le cache TTL (`NSV_CPMGMT_CACHE_TTL`) et `refresh=true` ; vérifier avec les tests de cache.

## 5. API REST

- [x] 5.1 Mettre à jour `nsv/api/app.py` pour les réponses v2 et le paramètre `refresh` sur les deux endpoints ; vérifier avec `tests/test_api.py`.
- [x] 5.2 Vérifier les codes d'erreur stables (`INVALID_REQUEST`, `OBJECT_NOT_FOUND`, `MANAGEMENT_API_ERROR`) et l'absence d'endpoint mutant ; vérifier avec `tests/test_api.py`.

## 6. Fixtures et tests de contrat

- [x] 6.1 Créer des fixtures JSON assainies pour les formes inline et `objects-dictionary`, plus une fixture de couche avec `implicit-cleanup-action` ; vérifier leur chargement.
- [x] 6.2 Ajouter des tests qui assertent le payload complet de la rulebase et d'une vérification ; vérifier avec `tests/test_management_api.py` et `tests/test_integration.py`.
- [x] 6.3 Rejouer la suite complète (`make test`) et corriger les régressions.

## 7. Documentation

- [x] 7.1 Réécrire `docs/api/flow-verification.md` pour le contrat v2 (flux hôte, `unknown`, `warnings`, `scope`, `refresh`).
- [x] 7.2 Mettre à jour `docs/error-codes.md`, `docs/development.md`, `docs/verification.md` et `README.md`.

## 8. Validation finale

- [x] 8.1 Exécuter `make test`, `make lint` et `make typecheck` ; vérifier zéro échec.
- [x] 8.2 Exécuter `openspec validate flow-verification --strict` ; vérifier zéro erreur.
- [x] 8.3 Relire la traçabilité exigences → implémentation → tests et la consigner dans `docs/verification.md`.

## Workflow follow-up

- Archiver le change `flow-verification` après validation complète.
- Vérifier le résultat archivé dans `openspec/changes/archive/` et les specs de référence.

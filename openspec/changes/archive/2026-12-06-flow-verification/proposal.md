# Proposal

## Why

La v0.1 produit des verdicts non fiables : elle ignore `enabled`, les négations, l'installation sur gateway, les constructions temporelles/VPN/contenu et les actions inconnues, et elle traite une règle indéterminée comme non couvrante. Un agent IA peut donc conclure à tort qu'un flux est autorisé ou refusé. Avant d'exposer NSV via MCP ou d'ajouter un second constructeur, le contrat doit devenir conservateur et explicite.

## What Changes

- **BREAKING** : le contrat passe à `contract_version: 2` ; la version du package reste `0.1.0`.
- Restreindre les extrémités de flux à une IP hôte exacte (`/32` ou `/128`) ou à un host object résolvant à une seule IP ; `Any`, CIDR large, réseau, plage et groupe sont refusés en `INVALID_REQUEST`.
- Prendre en charge `enabled`, `source-negate`, `destination-negate`, `service-negate`, l'applicabilité `install-on` et le cleanup explicite ou implicite.
- Introduire le verdict `unknown` : toute règle indéterminée avant la première règle décisive rend le verdict `unknown` (`allowed=null`, `decisive_rule=null`).
- Retourner des avertissements à code stable pour les constructions non évaluées, uniquement lorsqu'elles peuvent changer le verdict.
- Distinguer les matchs définitifs (`matched_rules`) des règles indéterminées (`warnings`).
- Ajouter un `scope` déterministe avec empreinte SHA-256 de la policy, sans horodatage.
- Configurer la couche (`NSV_CPMGMT_LAYER`) explicitement, le package (`NSV_CPMGMT_PACKAGE`) et la gateway (`NSV_CPMGMT_GATEWAY`) en option, et un cache TTL (`NSV_CPMGMT_CACHE_TTL`) avec `?refresh=true`.
- Dégrader les règles non supportées en avertissements ; réserver les erreurs dures à l'infrastructure et aux rulebases tronquées ou incohérentes.
- Ajouter des tests de contrat fondés sur des exemples officiels assainis (inline et `objects-dictionary`).

## Capabilities

### New Capabilities
- `flow-verification`: évaluation conservatrice d'un flux hôte contre la rulebase managée, avec verdict, règle décisive, avertissements, scope et déterminisme.
- `rulebase-management`: récupération, normalisation et mise en cache de la rulebase Check Point, y compris dictionnaire d'objets, cleanup implicite et dégradation contrôlée.

### Modified Capabilities
- None

## Impact

- Contrat REST : `POST /api/v1/flow-verify`, `GET /api/v1/rules/retrieve`, modèles pydantic partagés.
- Adaptateur Check Point : configuration, commandes autorisées, pagination, `objects-dictionary`, `show-access-layer`, cache TTL.
- Moteur pur : résolution host-only, sémantique première règle décisive, négations et indétermination.
- Documentation, fixtures et tests. Aucun endpoint mutant, aucune authentification NSV, aucun changement de version du package.

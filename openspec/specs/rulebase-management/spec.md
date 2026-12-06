# rulebase-management Specification

## Purpose
Récupérer, normaliser et mettre en cache la rulebase d'une couche Check Point, en exposant un contrat déterministe et en dégradant explicitement les constructions non supportées.

## Requirements

### Requirement: Récupération normalisée de la rulebase
Le système SHALL exposer un endpoint qui retourne `contract_version`, `scope`, `rules`, `count`, `implicit_cleanup`, `warnings` et `skipped_count`. Les règles SHALL être triées par `(order, id)`.

#### Scenario: Réponse complète
- **WHEN** un client appelle `GET /api/v1/rules/retrieve`
- **THEN** la réponse contient tous les champs du contrat et `contract_version=2`

#### Scenario: Cleanup séparé
- **WHEN** un cleanup implicite est synthétisé
- **THEN** il apparaît dans `implicit_cleanup` et non dans `rules`

#### Scenario: Comptage cohérent
- **WHEN** la rulebase contient des règles et des entrées ignorées
- **THEN** `count` correspond au nombre d'éléments de `rules` et `skipped_count` au nombre d'entrées non converties en règle exploitable

### Requirement: Commandes lecture seule
L'adaptateur SHALL n'exécuter que les commandes `login`, `logout`, `show-access-rulebase`, `show-access-layer` et `show-object`. Toute autre commande SHALL être refusée avant l'appel HTTP.

#### Scenario: Commande autorisée
- **WHEN** l'adaptateur récupère la rulebase
- **THEN** il n'émet que des commandes de l'allowlist

#### Scenario: Commande refusée
- **WHEN** une commande hors allowlist est demandée
- **THEN** elle est rejetée sans requête réseau

### Requirement: Configuration de la couche
Le système SHALL exiger `NSV_CPMGMT_LAYER`. `NSV_CPMGMT_PACKAGE` et `NSV_CPMGMT_GATEWAY` SHALL être optionnels. `NSV_CPMGMT_CACHE_TTL` SHALL contrôler le TTL du snapshot avec une valeur par défaut de 60 secondes.

#### Scenario: Couche requise
- **WHEN** `NSV_CPMGMT_LAYER` est absente
- **THEN** la configuration échoue avec `CONFIGURATION_ERROR`

#### Scenario: Package et gateway optionnels
- **WHEN** seules les variables de connexion et la couche sont fournies
- **THEN** la configuration est valide avec `package=null` et `gateway=null`

#### Scenario: TTL invalide
- **WHEN** `NSV_CPMGMT_CACHE_TTL` n'est pas un nombre positif ou nul
- **THEN** la configuration échoue avec `CONFIGURATION_ERROR`

### Requirement: Snapshot et cache
L'adaptateur SHALL produire un snapshot cohérent de la rulebase et le mettre en cache pendant le TTL configuré. Un rechargement SHALL vider les caches d'objets pour éviter de mélanger deux versions de policy.

#### Scenario: Snapshot réutilisé
- **WHEN** deux appels sont effectués dans la fenêtre TTL
- **THEN** la Management API n'est interrogée qu'une fois pour la rulebase

#### Scenario: Refresh explicite
- **WHEN** `refresh=true` est demandé
- **THEN** un nouveau snapshot est construit et les caches d'objets sont réinitialisés

#### Scenario: TTL nul
- **WHEN** le TTL vaut `0`
- **THEN** chaque appel recharge le snapshot

### Requirement: Normalisation des règles
Chaque règle SHALL exposer `id`, `name`, `order`, `action`, `sources`, `destinations`, `services`, `rule_type`, `enabled`, `applicable`, `section`, les trois négations et les constructions non supportées.

#### Scenario: Champs de normalisation
- **WHEN** une règle officielle contient `enabled`, `source-negate` et une section
- **THEN** le résumé expose ces valeurs de façon déterministe

#### Scenario: Action inconnue
- **WHEN** une règle utilise une action non supportée
- **THEN** `action=null` et `unsupported_constructs` contient `UNSUPPORTED_ACTION`, sans erreur HTTP

#### Scenario: Règle désactivée listée
- **WHEN** une règle est désactivée
- **THEN** elle reste listée avec `enabled=false` mais n'est pas évaluée

### Requirement: Dictionnaire d'objets
L'adaptateur SHALL envoyer `use-object-dictionary=true` et résoudre les références par nom, UID ou objet à l'aide de `objects-dictionary`, y compris pour les membres de groupes et les services.

#### Scenario: Référence par UID
- **WHEN** une règle référence un UID présent dans `objects-dictionary`
- **THEN** l'adaptateur utilise le nom et les détails de l'objet correspondant

#### Scenario: Référence inline
- **WHEN** la réponse contient des noms d'objets inline
- **THEN** l'adaptateur les normalise sans dépendre du dictionnaire

#### Scenario: Membre de groupe par UID
- **WHEN** un groupe du dictionnaire contient des membres référencés par UID
- **THEN** la résolution du groupe produit les adresses attendues

### Requirement: Cleanup implicite
L'adaptateur SHALL lire `implicit-cleanup-action` via `show-access-layer` lorsqu'aucun cleanup explicite n'existe, et SHALL synthétiser une règle `id="implicit-cleanup"`. Une action de cleanup inconnue SHALL produire `UNSUPPORTED_CLEANUP`.

#### Scenario: Cleanup implicite Drop
- **WHEN** la couche déclare `implicit-cleanup-action=Drop` et qu'aucun cleanup explicite n'existe
- **THEN** `implicit_cleanup` contient une règle `drop` avec `id="implicit-cleanup"`

#### Scenario: Cleanup implicite inconnu
- **WHEN** `implicit-cleanup-action` est absent ou inconnu
- **THEN** le cleanup synthétique est indéterminé avec `UNSUPPORTED_CLEANUP`

#### Scenario: Cleanup explicite prioritaire
- **WHEN** un cleanup explicite existe
- **THEN** `show-access-layer` n'est pas nécessaire pour synthétiser un cleanup

### Requirement: Dégradation contrôlée
Une règle dont une construction n'est pas supportée SHALL être conservée et marquée indéterminée avec un avertissement à code stable. Elle NE DOIT PAS provoquer une erreur HTTP.

#### Scenario: Objet non supporté
- **WHEN** une règle référence un type d'objet non supporté
- **THEN** la règle est indéterminée avec `UNSUPPORTED_OBJECT` et la requête reste en `200`

#### Scenario: Entrée malformée
- **WHEN** une entrée de rulebase n'est ni une règle ni une section exploitable
- **THEN** une règle de remplacement indéterminée est créée, `skipped_count` est incrémenté et la requête reste en `200`

#### Scenario: Construction temporelle
- **WHEN** une règle porte un objet `time`
- **THEN** elle est indéterminée avec `UNSUPPORTED_TIME`

### Requirement: Erreurs dures
Le système SHALL réserver les erreurs dures à l'infrastructure, aux rulebases tronquées ou incohérentes et aux objets réellement absents.

#### Scenario: Pagination tronquée
- **WHEN** la Management API annonce un total supérieur aux entrées réellement reçues
- **THEN** le système retourne `MANAGEMENT_API_ERROR`

#### Scenario: Rulebase incohérente
- **WHEN** la réponse ne contient pas de liste `rulebase`
- **THEN** le système retourne `MANAGEMENT_API_ERROR`

#### Scenario: Objet absent
- **WHEN** une règle référence un objet introuvable
- **THEN** le système retourne `OBJECT_NOT_FOUND`

### Requirement: Empreinte de policy
Le `scope` SHALL contenir une empreinte SHA-256 calculée sur une sérialisation canonique de la policy normalisée, sans horodatage.

#### Scenario: Empreinte reproductible
- **WHEN** deux snapshots identiques sont construits avec des ordres de références différents
- **THEN** leurs empreintes sont identiques

#### Scenario: Empreinte sensible au contenu
- **WHEN** une règle ou un cleanup change
- **THEN** l'empreinte change

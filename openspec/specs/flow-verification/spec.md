# flow-verification Specification

## Purpose
Évaluer un flux L4 hôte contre la policy managée Check Point et produire un verdict conservateur, explicable et déterministe, utilisable par un agent IA sans risque de faux verdict.

## Requirements

### Requirement: Flux limité à une adresse hôte
Le système SHALL accepter comme source et destination une adresse IP exacte (`/32` ou `/128`) ou le nom d'un host object résolvant vers une seule IP. Toute autre forme (`Any`, CIDR plus large, réseau, plage, groupe) SHALL être refusée avec `INVALID_REQUEST`.

#### Scenario: Adresse IPv4 exacte acceptée
- **WHEN** une requête fournit `source=10.1.2.3` et `destination=192.0.2.10`
- **THEN** la réponse contient `resolved_source=10.1.2.3` et `source_object=null`

#### Scenario: Adresse IPv6 exacte acceptée
- **WHEN** une requête fournit une source et une destination IPv6 exactes
- **THEN** la vérification est évaluée normalement et les adresses résolues sont les adresses IPv6 fournies

#### Scenario: Host object accepté
- **WHEN** une requête fournit le nom d'un host object qui résout vers une seule IP
- **THEN** `resolved_source` contient l'IP résolue et `source_object` contient le nom de l'objet

#### Scenario: CIDR large refusé
- **WHEN** une requête fournit `source=10.0.0.0/8`
- **THEN** le système retourne `INVALID_REQUEST` avec le statut HTTP 422

#### Scenario: Any refusé
- **WHEN** une requête fournit `source=Any` ou `destination=Any`
- **THEN** le système retourne `INVALID_REQUEST` avec le statut HTTP 422

#### Scenario: Réseau, plage ou groupe refusé
- **WHEN** une requête fournit un objet qui résout vers un réseau, une plage ou plusieurs IP
- **THEN** le système retourne `INVALID_REQUEST` avec le statut HTTP 422

### Requirement: Première règle décisive
Le système SHALL évaluer les règles activées et applicables dans l'ordre de la policy et SHALL retenir comme décisive la première règle dont l'action et les constructions sont entièrement évaluables et qui couvre le flux. Les règles désactivées ou non applicables SHALL être ignorées.

#### Scenario: Premier accept gagne
- **WHEN** une règle `accept` couvre le flux avant une règle `drop` qui le couvre aussi
- **THEN** le verdict est `accept`, `allowed=true` et `decisive_rule` référence la règle `accept`

#### Scenario: Premier drop gagne
- **WHEN** une règle `drop` couvre le flux avant une règle `accept` qui le couvre aussi
- **THEN** le verdict est `drop`, `allowed=false` et `decisive_rule` référence la règle `drop`

#### Scenario: Règle désactivée ignorée
- **WHEN** une règle `accept` est marquée `enabled=false`
- **THEN** elle ne peut ni couvrir le flux ni devenir la règle décisive

#### Scenario: Règle non applicable ignorée
- **WHEN** une règle est marquée `applicable=false` par l'évaluation `install-on`
- **THEN** elle ne peut ni couvrir le flux ni devenir la règle décisive

### Requirement: Négations de dimensions
Le système SHALL inverser le résultat de la dimension source, destination ou service lorsque respectivement `source-negate`, `destination-negate` ou `service-negate` est vrai.

#### Scenario: Source négatée
- **WHEN** une règle accepte tout sauf `source-negate` sur un groupe qui contient la source du flux
- **THEN** la règle ne couvre pas le flux

#### Scenario: Destination négatée
- **WHEN** une règle accepte tout sauf `destination-negate` sur un réseau qui contient la destination du flux
- **THEN** la règle ne couvre pas le flux

#### Scenario: Service négaté
- **WHEN** une règle accepte tout sauf `service-negate` sur un service qui couvre le port du flux
- **THEN** la règle ne couvre pas le flux

### Requirement: Verdict indéterminé
Si une règle indéterminée précède la première règle décisive, le système SHALL retourner `verdict=unknown`, `allowed=null` et `decisive_rule=null`, car l'indétermination peut changer le verdict.

#### Scenario: Indétermination avant un accept
- **WHEN** une règle avec une construction `time` non évaluée précède une règle `accept` qui couvre le flux
- **THEN** le verdict est `unknown`, `allowed` vaut `null` et `decisive_rule` vaut `null`

#### Scenario: Indétermination après une règle décisive
- **WHEN** une règle `accept` couvre le flux puis une règle indéterminée apparaît plus bas
- **THEN** le verdict reste `accept` et aucune indétermination située après la règle décisive n'est signalée

#### Scenario: Aucune règle décisive et aucune indétermination
- **WHEN** aucune règle ne couvre le flux et aucune règle indéterminée n'a été rencontrée
- **THEN** le verdict est `deny` avec `allowed=false` et `matched_rules=[]`

### Requirement: Avertissements ciblés
Le système SHALL émettre des avertissements à code stable pour les règles indéterminées qui précèdent la règle décisive. Chaque avertissement SHALL identifier la règle concernée et utiliser un code de l'énumération publique.

#### Scenario: Avertissement de construction non supportée
- **WHEN** une règle indéterminée précède la règle décisive à cause d'un objet VPN
- **THEN** `warnings` contient un avertissement `UNSUPPORTED_VPN` avec l'identifiant de la règle

#### Scenario: Aucun avertissement après la décision
- **WHEN** une règle indéterminée apparaît après la règle décisive
- **THEN** `warnings` ne contient aucun avertissement pour cette règle

### Requirement: Matchs définitifs uniquement
Le champ `matched_rules` SHALL contenir uniquement les règles entièrement évaluables qui couvrent le flux. Les règles indéterminées SHALL apparaître uniquement dans `warnings`.

#### Scenario: Indéterminée exclue des matchs
- **WHEN** une règle indéterminée couvre potentiellement le flux
- **THEN** elle n'apparaît pas dans `matched_rules`

#### Scenario: Définitive incluse dans les matchs
- **WHEN** une règle entièrement évaluable couvre le flux
- **THEN** son résumé apparaît dans `matched_rules`

### Requirement: Cleanup explicite ou synthétique
Le système SHALL évaluer le cleanup explicite s'il existe. Sinon, il SHALL synthétiser un cleanup implicite avec `id="implicit-cleanup"` à partir de `implicit-cleanup-action` et l'évaluer après toutes les règles.

#### Scenario: Cleanup explicite décisif
- **WHEN** aucune règle ne couvre le flux et qu'une règle de cleanup explicite existe
- **THEN** cette règle est la règle décisive et son action détermine le verdict

#### Scenario: Cleanup implicite synthétisé
- **WHEN** aucune règle de cleanup explicite n'existe et que la couche déclare `implicit-cleanup-action=Drop`
- **THEN** un cleanup `id="implicit-cleanup"` est évalué en dernier et produit `verdict=drop`

#### Scenario: Pas de cleanup synthétique si cleanup explicite
- **WHEN** une règle de cleanup explicite existe
- **THEN** aucun cleanup `implicit-cleanup` n'est ajouté

### Requirement: Applicabilité install-on
Une règle dont l'`install-on` contient `Any` ou `Policy Targets` SHALL être applicable. Avec une gateway configurée, une règle qui ne cible pas cette gateway SHALL être non applicable. Sans gateway configurée, une cible spécifique SHALL rendre la règle indéterminée.

#### Scenario: Policy Targets applicable
- **WHEN** une règle cible `Policy Targets`
- **THEN** elle est applicable

#### Scenario: Gateway absente de la cible
- **WHEN** une gateway est configurée et que l'`install-on` d'une règle cible une autre gateway
- **THEN** la règle est non applicable et ignorée

#### Scenario: Cible spécifique sans gateway configurée
- **WHEN** aucune gateway n'est configurée et que l'`install-on` d'une règle cible une gateway spécifique
- **THEN** la règle est indéterminée et produit `UNSUPPORTED_INSTALL_ON` si elle précède la décision

### Requirement: Contrat de réponse de vérification
La réponse de vérification SHALL inclure `contract_version`, `allowed`, `verdict`, `decisive_rule`, `resolved_source`, `resolved_destination`, `source_object`, `destination_object`, `warnings` et `scope`. `contract_version` SHALL valoir `2`.

#### Scenario: Forme complète de la réponse
- **WHEN** une vérification aboutit à un verdict décisif
- **THEN** la réponse contient tous les champs du contrat et `contract_version=2`

#### Scenario: Scope déterministe
- **WHEN** une vérification est retournée
- **THEN** `scope` contient `vendor`, `package`, `layer`, `gateway`, `source="management"` et `policy_fingerprint`, sans horodatage

### Requirement: Rafraîchissement du cache
Les deux endpoints SHALL accepter le paramètre `refresh=true` pour ignorer le cache et recharger la policy. Sans ce paramètre, le cache TTL configuré SHALL s'appliquer.

#### Scenario: Refresh force le rechargement
- **WHEN** un client appelle un endpoint avec `refresh=true`
- **THEN** le snapshot en cache est ignoré et la policy est relue depuis la Management API

#### Scenario: Cache réutilisé sans refresh
- **WHEN** deux appels successifs sont effectués sans `refresh` dans la fenêtre TTL
- **THEN** le même snapshot est réutilisé

### Requirement: Déterminisme
Pour une policy et une requête identiques, le système SHALL produire un JSON identique, avec des listes triées de façon canonique et une empreinte de policy stable.

#### Scenario: Réponses identiques
- **WHEN** la même requête est répétée sur le même snapshot
- **THEN** les corps JSON sont identiques octet pour octet

#### Scenario: Empreinte stable
- **WHEN** deux snapshots de la même policy sont construits
- **THEN** leurs `policy_fingerprint` sont identiques

#### Scenario: Empreinte modifiée par la policy
- **WHEN** une règle de la policy change
- **THEN** le `policy_fingerprint` change

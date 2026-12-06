# API de vérification de flux

Base URL locale : `http://127.0.0.1:8000`. Contrat OpenAPI généré :
`GET /openapi.json`, documentation interactive : `GET /docs`.

Toutes les opérations sont **lecture seule**. Le contrat courant est
`contract_version: 2` ; la version du package reste `0.1.0`.

## POST /api/v1/flow-verify

Vérifie un flux L4 contre la couche de policy configurée.

Paramètre de requête optionnel : `refresh=true` ignore le cache de policy et
recharge la rulebase.

### Corps de requête

| Champ | Type | Requis | Contraintes |
|---|---|---|---|
| `source` | string | oui | IP exacte (`/32` ou `/128`) ou host object résolvant à une seule IP |
| `destination` | string | oui | IP exacte (`/32` ou `/128`) ou host object résolvant à une seule IP |
| `protocol` | string | oui | `tcp`, `udp`, `icmp` ou `any` |
| `port` | integer | tcp/udp | 1–65535 ; interdit pour `icmp` et `any` |

Champs supplémentaires interdits.

`Any`, un CIDR plus large, un réseau, une plage ou un groupe sont refusés avec
`INVALID_REQUEST` (HTTP 422) : la vérification porte toujours sur un hôte
unique, jamais sur un ensemble d'adresses.

```json
{
  "source": "10.1.2.3",
  "destination": "192.0.2.10",
  "protocol": "tcp",
  "port": 443
}
```

### Réponse 200

| Champ | Type | Description |
|---|---|---|
| `contract_version` | integer | `2` |
| `allowed` | boolean \| null | `true` si le verdict est `accept`, `false` si `drop`/`reject`/`deny`, `null` si `unknown` |
| `verdict` | string | `accept`, `drop`, `reject`, `deny` ou `unknown` |
| `source`, `destination`, `protocol`, `port` | — | Flux demandé |
| `resolved_source`, `resolved_destination` | string | IP résolue pour chaque extrémité |
| `source_object`, `destination_object` | string \| null | Nom du host object si l'entrée était un nom, sinon `null` |
| `decisive_rule` | object \| null | Première règle définitive couvrante ; `null` si `unknown` ou `deny` |
| `matched_rules` | array | Règles définitives couvrantes, dans l'ordre de la policy |
| `warnings` | array | Avertissements des règles indéterminées avant la décision |
| `scope` | object | Policy exacte utilisée, avec `policy_fingerprint` |

Chaque règle contient : `id`, `name`, `order`, `action`, `sources`,
`destinations`, `services`, `rule_type` (`explicit` ou `cleanup`), `enabled`,
`applicable`, `section`, `source_negate`, `destination_negate`,
`service_negate`, `unsupported_constructs`. Les listes sont triées.

Chaque avertissement contient : `code`, `message`, `rule_id`, `rule_name`.

```json
{
  "contract_version": 2,
  "allowed": true,
  "verdict": "accept",
  "source": "10.1.2.3",
  "destination": "192.0.2.10",
  "protocol": "tcp",
  "port": 443,
  "resolved_source": "10.1.2.3",
  "resolved_destination": "192.0.2.10",
  "source_object": null,
  "destination_object": null,
  "decisive_rule": {
    "id": "rule-allow-web",
    "name": "Allow web",
    "order": 0,
    "action": "accept",
    "sources": ["src-host"],
    "destinations": ["web-servers"],
    "services": ["https"],
    "rule_type": "explicit",
    "enabled": true,
    "applicable": true,
    "section": "Web",
    "source_negate": false,
    "destination_negate": false,
    "service_negate": false,
    "unsupported_constructs": []
  },
  "matched_rules": ["..."],
  "warnings": [],
  "scope": {
    "vendor": "checkpoint",
    "package": "Standard",
    "layer": "Network",
    "gateway": "gw-1",
    "source": "management",
    "policy_fingerprint": "64 caractères hexadécimaux"
  }
}
```

### Sémantique

- Évaluation de haut en bas, **première règle décisive gagnante**.
- Les règles `enabled=false` ou `applicable=false` sont ignorées.
- `source-negate`, `destination-negate` et `service-negate` inversent la
  dimension concernée.
- Une règle est **indéterminée** si son action est inconnue ou si elle porte une
  construction non évaluée (`time`, `vpn`, `install-on` non résolu, `content`,
  `inline-layer`, `user-check`, objet non supporté, entrée malformée).
- Si une règle indéterminée précède la première règle décisive, le verdict est
  `unknown`, `allowed=null` et `decisive_rule=null`. Les avertissements de ces
  règles sont retournés ; ceux situés après la décision sont ignorés.
- `matched_rules` ne contient que les règles définitivement évaluables qui
  couvrent le flux. Les règles indéterminées passent uniquement par `warnings`.
- Le cleanup explicite est évalué comme une règle. S'il n'existe pas, un cleanup
  synthétique `id="implicit-cleanup"` est ajouté à partir de
  `implicit-cleanup-action` et évalué en dernier.
- Sans aucune règle ni cleanup, la vérification échoue en `OBJECT_NOT_FOUND`.

### Codes d'avertissement

| Code | Signification |
|---|---|
| `UNSUPPORTED_TIME` | Objet temporel non évalué |
| `UNSUPPORTED_VPN` | Communauté VPN non évaluée |
| `UNSUPPORTED_INSTALL_ON` | Cible d'installation spécifique sans gateway configurée |
| `UNSUPPORTED_CONTENT` | Inspection de contenu non évaluée |
| `UNSUPPORTED_INLINE_LAYER` | Couche inline non évaluée |
| `UNSUPPORTED_USER_CHECK` | Identité utilisateur non évaluée |
| `UNSUPPORTED_PROTOCOL` | Protocole de service non interprétable |
| `UNSUPPORTED_ACTION` | Action de règle non supportée |
| `UNSUPPORTED_OBJECT` | Type d'objet non normalisable |
| `UNSUPPORTED_RULE_ENTRY` | Entrée de rulebase non supportée |
| `MALFORMED_RULE` | Entrée de rulebase malformée |
| `UNSUPPORTED_CLEANUP` | Action de cleanup implicite absente ou inconnue |

Tous les codes ci-dessus sont des avertissements : ils ne produisent pas
d'erreur HTTP. Une règle indéterminée qui ne peut pas changer le verdict est
silencieuse.

## GET /api/v1/rules/retrieve

Retourne la rulebase normalisée, triée par `order`, ainsi que le scope et le
cleanup implicite éventuel.

Paramètre de requête optionnel : `refresh=true`.

```json
{
  "contract_version": 2,
  "scope": {
    "vendor": "checkpoint",
    "package": "Standard",
    "layer": "Network",
    "gateway": null,
    "source": "management",
    "policy_fingerprint": "64 caractères hexadécimaux"
  },
  "rules": ["..."],
  "count": 1,
  "implicit_cleanup": {
    "id": "implicit-cleanup",
    "name": "Implicit cleanup",
    "order": 1,
    "action": "drop",
    "sources": [],
    "destinations": [],
    "services": [],
    "rule_type": "cleanup",
    "enabled": true,
    "applicable": true,
    "section": null,
    "source_negate": false,
    "destination_negate": false,
    "service_negate": false,
    "unsupported_constructs": []
  },
  "warnings": [],
  "skipped_count": 0
}
```

`implicit_cleanup` est séparé de `rules`. Il vaut `null` lorsqu'un cleanup
explicite existe. `skipped_count` compte les entrées qui n'ont pas pu être
converties en règle exploitable ; elles restent visibles sous forme de règles
indéterminées dans `rules` et `warnings`.

## Déterminisme

Pour une policy et une requête identiques, la structure JSON, l'ordre des champs
et l'ordre des listes sont stables. `policy_fingerprint` est un SHA-256 calculé
sur une sérialisation canonique de la policy normalisée, sans horodatage. Il
change dès qu'une règle ou le cleanup change.

## Erreurs

Les erreurs utilisent les codes stables documentés dans
[codes d'erreur](../error-codes.md). En particulier :

- `INVALID_REQUEST` : flux non hôte, CIDR, `Any`, réseau, plage ou groupe ;
- `OBJECT_NOT_FOUND` : host object ou objet de règle introuvable, rulebase vide
  sans cleanup ;
- `MANAGEMENT_API_ERROR` : rulebase tronquée ou incohérente ;
- `AUTH_FAILED`, `GATEWAY_UNREACHABLE`, `CONFIGURATION_ERROR` : infrastructure.

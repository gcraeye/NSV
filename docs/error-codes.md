# Codes d'erreur

Les erreurs sont retournées avec un code stable, un message lisible et,
lorsqu'utile, des détails. Ces codes font partie du contrat d'API : ils ne
doivent pas changer sans nouvelle version (`contract_version`).

## Format

```json
{
  "error": {
    "code": "OBJECT_NOT_FOUND",
    "message": "Object 'web-servers' was not found"
  }
}
```

Le champ `details` est optionnel et peut contenir `errors` (validation) ou
`command`, `status`, `code` (Management API).

## Codes

| Code | HTTP | Cause | Action côté client |
|---|---|---|---|
| `INVALID_REQUEST` | 422 | Corps JSON invalide, champ manquant ou interdit, port incohérent, flux non hôte (`Any`, CIDR large, réseau, plage, groupe) | Corriger la requête |
| `AUTH_FAILED` | 502 | Identifiants refusés ou session expirée après nouvelle tentative | Vérifier les identifiants |
| `GATEWAY_UNREACHABLE` | 503 | Management API injoignable, TLS en échec ou erreur 5xx | Réessayer plus tard |
| `OBJECT_NOT_FOUND` | 404 | Host object, objet de règle, service ou rulebase introuvable | Vérifier les noms, la couche et le package |
| `MANAGEMENT_API_ERROR` | 502 | Rulebase tronquée ou incohérente, pagination invalide, objet réellement absent | Consulter le message et les détails |
| `CONFIGURATION_ERROR` | 500 | Variables d'environnement manquantes ou invalides | Corriger la configuration du serveur |

## Indétermination et avertissements

Une construction non évaluée **n'est pas** une erreur HTTP. Une règle qui porte
un `time`, un `vpn`, un `install-on` non résolu, un `content`, un `inline-layer`,
un `user-check`, un objet non supporté, une action inconnue ou une entrée
malformée est conservée et marquée indéterminée. La réponse reste en `200` avec
`verdict=unknown`, `allowed=null` et des `warnings` à code stable (`UNSUPPORTED_*`,
`MALFORMED_RULE`). Voir
[API de vérification de flux](api/flow-verification.md#codes-davertissement).

Les avertissements ne sont émis que pour les règles indéterminées situées **avant**
la première règle décisive, car seules celles-là peuvent changer le verdict.

## Codes requis par la spécification

| Scénario | Code |
|---|---|
| Passerelle de destination injoignable | `GATEWAY_UNREACHABLE` |
| Échec d'authentification pendant l'évaluation | `AUTH_FAILED` |
| Flux ou règle introuvable | `OBJECT_NOT_FOUND` |

Les codes `INVALID_REQUEST`, `MANAGEMENT_API_ERROR` et `CONFIGURATION_ERROR`
complètent les scénarios opérationnels sans remplacer les trois codes requis.

## Garanties

- Un flux non hôte (`Any`, CIDR plus large que `/32` ou `/128`, réseau, plage,
  groupe) lève `INVALID_REQUEST`, jamais un verdict partiel.
- Un host object ou un objet de règle introuvable lève `OBJECT_NOT_FOUND`,
  y compris lorsqu'un groupe référence un membre absent.
- Une erreur réseau (`requests.RequestException`) lève
  `GATEWAY_UNREACHABLE`.
- Un HTTP 401/403 de la Management API lève `AUTH_FAILED`, après une seule
  tentative de renouvellement de session.
- Une rulebase tronquée, une pagination qui n'avance pas ou une réponse sans
  liste `rulebase` lève `MANAGEMENT_API_ERROR`.
- Une rulebase vide sans cleanup lève `OBJECT_NOT_FOUND`.
- Un flux sans règle décisive et sans indétermination renvoie un verdict `deny`
  (`allowed=false`, `matched_rules=[]`) : ce n'est **pas** une erreur.
- Une règle indéterminée **avant** la décision renvoie `unknown` en `200` : ce
  n'est **pas** une erreur non plus.
- Aucun mot de passe n'apparaît dans un message ou un log.

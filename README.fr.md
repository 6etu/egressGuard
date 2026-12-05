# EgressGuard

> **v0.2 — non audité, pas pour la production.** EgressGuard réalise de
> l'interception TLS (une AC MITM maison). Il n'a pas été relu par un tiers.
> Ne le déployez pas pour protéger de vrais secrets sans un audit de sécurité
> indépendant. Voir `THREAT_MODEL.md` pour les promesses exactes et
> `SECURITY.md` pour signaler une vulnérabilité.

Proxy de sortie auto-hébergé, deny-by-default, pour agents IA et serveurs MCP.
CONNECT + MITM, allowlist par agent, rechargement à chaud (SIGHUP + file watch),
credential brokering, heuristiques d'exfiltration, dashboard embarqué, et
valeurs par défaut fail-closed.

![CI](https://github.com/6etu/egressGuard/actions/workflows/ci.yml/badge.svg)

![Démo](docs/demo.gif)

## Prérequis

- **Go 1.27** — build depuis les sources (`go.mod`).
- **Docker Engine ≥ 28** (API 1.48) et **Docker Compose ≥ 2.33** — pile de démo Compose. `gw_priority` (sélection de la passerelle par défaut sur un conteneur multi-réseaux) n'est honoré qu'à partir d'Engine 28 et n'est compris que par Compose 2.33+. En dessous, la pile échoue à la validation ou perd sa route par défaut : toute connexion sortante est bloquée (fail-closed). Les versions testées en CI figurent dans les logs du job compose. (Non exécuté localement pour la mesure.)

## Pourquoi

### Problème
Les agents IA (LLM, MCP, code non fiable) exécutent du code qu'ils ne contrôlent pas pleinement. Un agent compromis ou mal conçu peut : exfiltrer des données vers des pastebins/webhooks, appeler des services internes (SSRF), ou envoyer des secrets à des destinations non autorisées. Un proxy egress deny-by-default placé entre le sandbox et l'extérieur impose une politique explicite avant tout trafic.

### Ce que le proxy garantit
- Deny-by-default : toute destination sans règle est bloquée au CONNECT avec 403. (PROUVÉ PAR LA CI — `pastebin.com` → `deny_no_rule`)
- Refus de substitution hors liaison : un placeholder envoyé à un hôte autorisé mais non lié est rejeté sans substitution. (PROUVÉ PAR LA CI — `EGRESS_PHC_gh` → `example.com` → 403 `deny_placeholder`)
- Isolation de l'admin : le sandbox ne peut pas atteindre l'écouteur admin. (PROUVÉ PAR LA CI)
- Anti-SSRF : refus des IP littérales, résolution + filtrage des plages privées/loopback/link-local/CGNAT/IPv6 mapped, redirections non suivies, chaque hop repasse par la policy. (COUVERT PAR `go test` ; le job compose vérifie aussi qu'une littérale via le proxy → 403)
- Credential brokering : secret substitué à la sortie pour une liaison exacte (agent + hôte + chemin + méthode), jamais en clair dans argv, env du sandbox ou les logs. (COUVERT PAR `go test`)
- HTTP clair refusé, upstream forcé en HTTP/1.1, `close_notify` toujours envoyé. (COUVERT PAR `go test`)
- mTLS par sandbox (désactivé par défaut, activé dans la démo compose) : un certificat client par agent est vérifié au CONNECT, donc un token volé seul est inutile. (PROUVÉ PAR LA CI — compose + tests d'intégration)

### Ce que le proxy ne garantit pas (à ce stade)
- Pas de DLP du corps de réponse.
- Pas de redaction de réponse.
- Pas de persistance d'audit (mémoire : 500 requêtes / 200 alertes).
- Pas de rotation OIDC/STS (clé maître dans un fichier seulement).
- Single-node, pas de Helm chart.
- Le champ `path` de l'audit/CSV ne contient que le chemin ; la query string n'est jamais journalisée (seul son SHA-256 dans `query_sha256`), donc un secret passé en paramètre d'URL n'apparaît pas dans les logs ni le CSV.

Niveau de preuve section 2 : chaque puce est étiquetée ci-dessus ; le reste est de la revue de code — non exécuté.

## Outils clients (mTLS)

Avec `mtls.required` activé, tout outil qui appelle le proxy doit présenter le certificat client de l'agent. Le proxy publie, par agent sous `<client_dir>/<agent>/` : `cert.pem` (0644), `key.pem` (0640) et `client.pem` (certificat + clé dans un seul fichier, 0640). Dans la démo Compose, chaque sandbox ne monte que son propre volume par agent sur `/etc/egressguard` ; les variables d'environnement sont donc `EGRESS_CLIENT_CERT` et `EGRESS_CLIENT_KEY` (toutes deux sous `/etc/egressguard/`).

- **curl** — `egress-curl` passe déjà `--cert "$EGRESS_CLIENT_CERT" --key "$EGRESS_CLIENT_KEY"`.
- **git** — `git -c http.sslCert="$EGRESS_CLIENT_CERT" -c http.sslKey="$EGRESS_CLIENT_KEY" …`, ou exporter `GIT_SSL_CERT` / `GIT_SSL_KEY`.
- **pip** — `pip --client-cert "$(dirname "$EGRESS_CLIENT_CERT")/client.pem" …`, ou `PIP_CLIENT_CERT` vers ce fichier unique. `PIP_CERT` / `REQUESTS_CA_BUNDLE` règlent la confiance CA, **pas** le certificat client.
- **npm** — limité au registre : dans `.npmrc`, `//registry.example.com/:certfile=…` et `//registry.example.com/:keyfile=…` (les `cert`/`key` globaux sont dépréciés).
- **Python requests** — `requests.get(url, cert=("/path/cert.pem", "/path/key.pem"))` (3 lignes : lire les deux fichiers, passer `cert=`).
- **Node** — `new https.Agent({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) })`.

Ces recettes sont de la documentation ; seul le chemin `curl` (`egress-curl`) est exercé par le job Compose de la CI.

## Notes de durcissement (v0.6)
- **Token admin de la démo public** : `deploy/compose/config.json` fixe `admin_token` à une valeur de démo. En production, définir un vrai token à haute entropie hors du versionnement.
- **Faux positifs du scan d'écho** : sur un hôte lié, une réponse contenant légitimement la chaîne placeholder est bloquée fail-closed. Intentionnel (fail-closed), pas une fuite.
- **Normalisation d'hôte** : `example.com.`, `EXAMPLE.COM` et `user@example.com` désignent le même hôte autorisé ; la policy s'applique à l'hôte normalisé.
- **Plafond de taille de réponse** : un hôte lié renvoyant un corps plus grand que `max_body_bytes` est bloqué fail-closed.
- **Récupération rekey** : `vault rekey` sauvegarde `master.key` et `vault.json` en `.bak` ; si le proxy ne démarre plus, restaurer les deux depuis `.bak` et redémarrer.

## Architecture

### Réseau (une ligne par flux)
```
sandbox ── egress ── proxy ── outbound ── Internet
proxy ── admin ── admin-gw ── 127.0.0.1:9090
```

### Réseaux Compose
- `egress` (`internal: true`, 172.30.98.0/24) : sandbox + proxy uniquement. Le sandbox ne peut pas atteindre internet ni un résolveur DNS externe directement ; le proxy est sa seule sortie.
- `outbound` (bridge, internet) : proxy uniquement. Route par défaut (`gw_priority: 100`).
- `admin` (172.30.99.0/24) : proxy + admin-gw uniquement. Le sandbox n'y est pas attaché.

### Sens des flux
- Sandbox → proxy (`egress`, 8080) : requêtes avec `X-EgressGuard-Agent`.
- Proxy → upstream (`outbound`, 443) : trafic autorisé après verdict de policy, HTTP/1.1 forcé.
- Admin-gw → proxy admin (`admin`, 9090) : publication sur `127.0.0.1:9090` du host.
- Sandbox → admin : bloqué (pas d'attachement au réseau, pas de route).

### Où vivent les secrets
- Stack Compose : volumes nommés.
  - `egress-data` (`/data`) : `master.key` (mode `0600`) et `vault.json` (secrets chiffrés).
  - `egress-ca` (`/ca`) : `ca.pem` (mode `0644`, monté en lecture seule pour le sandbox) et `ca.pem.key` (mode `0600`, illisible depuis le sandbox — EACCES).
- Build local : mêmes fichiers sous `data/` sur l'hôte.
- `data/` n'est jamais commité ; exclu du contexte de build par `.dockerignore`.

Niveau de preuve : blocage sandbox→admin, impossibilité de sortie directe sans proxy, illisibilité de `ca.pem.key` depuis le sandbox = PROUVÉ PAR LA CI (job `compose`). Durcissement (`read_only`, `cap_drop: [ALL]`, `no-new-privileges`, nonroot) = revue de code — non exécuté localement.

## Quickstart < 5 min (stack Compose)

La stack Compose est le chemin principal ; c'est le seul path couvert par une preuve d'exécution CI (job `compose`). L'ordre build → seed → up est obligatoire : le broker charge le vault une seule fois au démarrage (`internal/broker` au boot dans `cmd/egressguard/main.go`), et `docker compose run` échoue sur IP statique si le proxy tourne déjà.

### 1. Build les images
```bash
docker compose build
```

### 2. Semer le coffre AVANT le `up`
```bash
printf '%s' 'ghp_ci_fake_token_not_a_real_secret' \
  | docker compose run --rm --no-deps -T proxy \
      vault set -config /etc/egressguard/config.json -id gh_token
```

### 3. Démarrer la pile
```bash
docker compose up -d
```

### 4. Trois scénarios depuis le sandbox
```bash
# A) destination autorisée -> 200
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' https://example.com/

# B) destination sans règle -> curl: (56) CONNECT tunnel failed, response 403
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' https://pastebin.com/

# C) placeholder vers hôte autorisé mais non lié -> 403 deny_placeholder
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://example.com/

# D) même placeholder vers le hôte lié (api.github.com) -> secret substitué, 401
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://api.github.com/
```

### 5. Dashboard, export et reset
Ouvrez http://127.0.0.1:9090 dans votre navigateur (dashboard, derrière la garde Host/Origin). Export des verdicts :
```bash
curl -s http://127.0.0.1:9090/export.csv
```
Reset complet (supprime les volumes `egress-data` et `egress-ca`) :
```bash
docker compose down -v
```

### Résultats attendus
- `example.com` : `200`, audit `verdict=allow, placeholder=false`.
- `pastebin.com` : sortie non-zéro ; stderr porte `curl: (56) CONNECT tunnel failed, response 403` (`deny_no_rule`).
- `EGRESS_PHC_gh` → `example.com` : `403` (`deny_placeholder`, pas de substitution).
- `EGRESS_PHC_gh` → `api.github.com` : `401`. Le 401 seul ne prouve pas la substitution (GitHub renvoie 401 pour le faux token comme pour l'identité non substituée) : la preuve est la ligne d'audit — `host=api.github.com`, `verdict=allow`, `binding=gh`, `placeholder=true` — vérifiée par la CI dans `/export.csv`.
- L'export CSV (`/export.csv`) porte les mêmes verdicts.

### Build local (secondaire)
```powershell
go build -o bin/egressguard ./cmd/egressguard
./bin/egressguard -config configs/config.json
```
L'AC interne est générée au premier démarrage et persistée dans `data/ca.pem` (+ `data/ca.pem.key`, mode `0600`). Dans la démo Compose, le sandbox monte le volume `egress-ca` en lecture seule et utilise `CURL_CA_BUNDLE=/etc/egressguard/ca.pem`, ce qui restreint sa confiance à cette seule AC. Ajouter `data/ca.pem` à un magasin système (ex. `ca-certificates`) l'ajoute aux racines existantes ; cela ne restreint pas, à lui seul, le sandbox à l'AC MITM.

## Configuration

Un seul document JSON. `Load()` part de `Default()`, surcharge avec le document, puis `Validate()` (fail-closed). Source : `internal/config/config.go`.

| Champ | Défaut (code `Default()`) | Effet |
|---|---|---|
| `listen_addr` | `:8080` | Écoute du proxy. `:8080` = toutes les interfaces : correct en conteneur, à resserrer en hôte nu (note prod, §9). |
| `admin_addr` | `127.0.0.1:9090` | Écoute admin (loopback par défaut). |
| `admin_token` | `""` (vide) | Si non vide, exige `Authorization: Bearer <token>` sur l'admin. Vide en démo ; posture prod au §9. |
| `ca_file` | `""` (aucun défaut codé) | Chemin de l'AC persistée. Définir explicitement : `data/ca.pem` (local), `/ca/ca.pem` (Compose). |
| `allowed_connect_ports` | `[443]` | Ports CONNECT autorisés. Liste vide = refus de démarrer. Hors 1-65535 = refus. |
| `max_body_bytes` | `8388608` (`8 << 20`) | Taille maximale du corps. Au-delà, requête rejetée (fail-closed). |
| `upstream_timeout_seconds` | `30` | Budget par requête upstream. `<= 0` retombe à 30 s (`Timeout()`). |
| `allow_private_networks` | `false` | `true` = garde SSRF désactivée (tests uniquement, avertissement au boot). |
| `upstream_insecure_skip_verify` | `false` | `true` = pas de vérification TLS upstream. Refusé au boot si `listen_addr` n'est pas loopback. |
| `detect` | défaut (`DefaultDetectConfig`) | Heuristiques. |
| `broker` | désactivé | Brokering. |
| `policy` | — | Agents et règles (voir §6). |

`detect` — source : `internal/audit/detect.go`, `DefaultDetectConfig()` ; les zéros retombent sur ces défauts (`withDefaults()`).
- `burst_window` : `10s` — fenêtre du burst.
- `burst_limit` : `20` — alerte `burst` au-delà de 20 requêtes/agent dans la fenêtre.
- `large_body_bytes` : `1048576` (1 MiB, `1 << 20`) — alerte `large_upload` si corps > seuil.
- `upload_ratio_threshold` : `10` — alerte `upload_ratio` si `req_bytes / resp_bytes` > 10.
- `suspicious_tlds` (JSON) : liste de domaines complets — `pastebin.com`, `paste.ee`, `transfer.sh`, `file.io`, `0x0.st`, `webhook.site`, `requestbin.net`, `pipedream.net`, `ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `burpcollaborator.net`, `oastify.com`, `dnslog.cn`, `interact.sh`, `glot.io`, `termbin.com` — alerte `suspicious_destination` si l'hôte ou un sous-domaine correspond.

`broker` — `enabled` (bool), `master_key_file`, `vault_file`, `bindings[]` (voir §7). Si `enabled=true` : `master_key_file` et `vault_file` obligatoires, ≥ 1 liaison.

## Policy

Source : `internal/policy/policy.go` (`Set`, `Agent`, `Rule`, `Match`, `Validate`) et ordre dans `internal/proxy/proxy.go`.

### Format
```json
{
  "policy": {
    "agents": [
      {
        "name": "demo-agent",
        "token": "egtok_demo_7f3c9a",
        "rules": [
          { "domains": ["api.github.com", "*.githubusercontent.com"], "ports": [443], "methods": ["GET", "POST"] }
        ]
      }
    ]
  }
}
```
- `domains` : exact ou `*.suffix`. Hôte normalisé (minuscules, point final retiré). Vide, ou contenant `://` ou `/`, = invalide.
- `ports` : vide = `[443]` (jamais d'élargissement silencieux). Hors 1-65535 = invalide.
- `methods` : vide = toute. Insensible à la casse. `CONNECT` n'est pas une méthode d'application (contrôle sur la requête déchiffrée).
- Agent sans règle, token vide/dupliqué, nom vide = invalide.

### Ordre d'évaluation
1. Méthode != `CONNECT` → `deny_cleartext` (400).
2. Token agent inconnu/absent → `deny_unknown_agent` (403).
3. Port CONNECT hors `allowed_connect_ports` → `deny_port` (403).
4. Aucune règle au CONNECT → `deny_no_rule` (403).
5. Après handshake : hôte de la requête != hôte CONNECT → `deny_host_mismatch` (403).
6. Ré-évaluation par requête : aucune règle → `deny_no_rule` (403).
7. Placeholder hors liaison (broker actif) → `deny_placeholder` (403).
8. Sinon → `allow`. Tout échec technique (certificat leaf, handshake TLS, corps, provider) → `fail_closed` (500 au niveau CONNECT, 502 en échange tunné ; certificat/handshake → fermeture sans réponse HTTP). Rien ne sort avant un verdict `allow`.

### Verdicts
`allow`, `deny_no_rule`, `deny_port`, `deny_unknown_agent`, `deny_host_mismatch`, `deny_placeholder`, `deny_cleartext`, `fail_closed`. Chaque verdict est journalisé (agent, méthode, hôte, port, chemin, `req_sha256`, statut, liaison) — jamais de secret ni de valeur de placeholder.

### Reload
Déclencheurs : fsnotify (écriture du document, debounce 250 ms), `SIGHUP`, `POST /admin/reload`, `POST /admin/policy`. Chaque rechargement est validé puis appliqué (`Set` immuable, permutée atomiquement). Document invalide → policy inchangée, `egressguard_policy_stale++`, journal d'erreur.

### Anti-SSRF (rappel)
IP littérales refusées ; résolution + filtrage des plages privées/loopback/link-local/CGNAT/IPv6 mapped, puis dial sur l'IP validée ; redirections non suivies ; chaque hop repasse par la policy.

Niveau de preuve : défauts/verdicts lus dans `policy.go`/`proxy.go` ; reload, SSRF, normalisation du placeholder, h2 non fuité, close_notify, Host/Origin guard, chiffrement du coffre = COUVERT PAR `go test`.

## Credential brokering

Source : `internal/broker/broker.go`, `crypto.go`, `vault.go`.

Flux : le sandbox n'a que des placeholders `EGRESS_PHC_<id>` (préfixe obligatoire). Le proxy scanne en-têtes, query et corps ; le placeholder est détecté en forme claire, percent-encodée (toute casse hex), ou décodable. Liaison exacte requise (agent + hôte + chemin `^(?:path)$` + méthode) : hors liaison → `deny_placeholder`, aucune substitution. Liaison valide → secrets résolus d'abord (aucune substitution partielle), puis substitués (en-têtes en place ; query/body réécrits ; `Content-Length` recalculé).

Limite : le corps n'est bufferisé (readBody) que si le broker est actif (proxy.go : `if p.broker != nil { readBody; broker.Apply }`).

Ne jamais journalisé : ni la valeur du secret, ni la valeur du placeholder. Les entrées portent `"binding":"gh","placeholder":true` et `req_sha256`. Le champ `path` de l'audit/CSV ne contient que le chemin ; la query string n'est jamais journalisée (seul son SHA-256 dans `query_sha256`), donc un secret passé en paramètre d'URL ne remonte pas dans les logs/CSV.

```json
{ "id": "gh", "agent": "demo-agent", "host": "api.github.com", "path": "/",
  "methods": ["GET"], "header": "Authorization",
  "placeholder": "EGRESS_PHC_gh", "secret_id": "gh_token" }
```

Vault : AES-256-GCM, master key en fichier mode `0600`. `vault set` lit sur stdin (ou `-value-file`) ; terminal refusé.

Niveau de preuve : flux et non-journalisation lus dans `broker.go` ; normalisation du placeholder et chiffrement = COUVERT PAR `go test`.

## Admin API / dashboard

Source : `internal/admin/api.go`, `dashboard.go`, gardes (`main.go` : `adminHosts`, `adminOrigins`).

Garde (ordre) : `Host` hors liste → `400` ; token si `admin_token` défini → `401` (`WWW-Authenticate: Bearer realm="egressguard"`) ; `Origin` étranger ou `Sec-Fetch-Site: cross-site` → `403`. Liste Host : `localhost`, `127.0.0.1`, `::1` + hôte configuré.

Endpoints :
- `GET /healthz` → `ok`
- `GET /metrics` → `egressguard_requests_total`, `egressguard_allowed_total`, `egressguard_denied_total`, `egressguard_fail_closed_total`, `egressguard_policy_reloads_total`, `egressguard_policy_stale`, `egressguard_alerts_total`
- `GET /policy` — policy courante (tokens jamais rendus)
- `GET /agents` — `{name, rules}` (tokens jamais rendus)
- `POST /admin/reload` — re-lit disque ; invalide → `500`, policy inchangée
- `POST /admin/policy` — applique un document JSON (max 1 MiB) ; invalide → `400` + `egressguard_policy_stale++`
- `GET /` — dashboard embarqué
- `GET /requests.json` — 500 requêtes + 200 alertes max, filtres `?agent=&verdict=`
- `GET /export.csv`, `GET /export.json` — filtres ; colonnes CSV : `ts, agent, method, host, port, path, query_sha256, req_bytes, resp_bytes, status, verdict, rule, binding, placeholder, req_sha256, duration_ms, err` (`path` = chemin seul ; la query string n'est jamais journalisée, seulement son SHA-256 dans `query_sha256`)

Niveau de preuve : Host étranger → 400 et Origin étranger → 403 PROUVÉS PAR LA CI (job `compose`) ; export CSV cohérent avec les verdicts PROUVÉ PAR LA CI ; le reste COUVERT PAR `go test`.

## Sécurité du déploiement

- Conteneurs : `read_only`, `cap_drop: [ALL]`, `no-new-privileges:true`, nonroot (proxy 65532, sandbox et admin-gw 65534), `pids_limit`, `mem_limit`, tmpfs `/tmp`.
- Séparation CA/clé : `ca.pem` 0644 (sandbox, lecture seule via volume), `ca.pem.key` 0600 (proxy uniquement, EACCES depuis le sandbox).
- Réseaux : `egress` internal, `outbound` (bridge), `admin` dédié. Le sandbox n'y est pas attaché à `admin`.
- Production : `admin_token` obligatoire ; `listen_addr` resserré (loopback ou IP dédiée) ; rotation de la master key ; sauvegarde du volume `egress-data`. `data/`/`egress-data` jamais commités. `upstream_insecure_skip_verify` refusé au boot sur bind non-loopback.
- Dashboard et `admin_token` : le dashboard est une page statique sans écran de connexion ; avec un `admin_token` défini, le navigateur ne peut plus l'ouvrir directement. En production, placer le dashboard derrière un reverse proxy qui injecte l'en-tête `Authorization`, ou utiliser l'API et l'export sans le dashboard.

## Tests et CI

| Job | Ce que chacun prouve |
|---|---|
| `test` | `go vet`, `go test ./... -v` (SIGHUP : `//go:build !windows`). Couverture : reload à chaud, SSRF/IP filtering, normalisation URL du placeholder, upstream h2 non fuité, close_notify, Host/Origin guard, chiffrement du vault, brokering, heuristics. |
| `docker` | Build des images ; run image (healthz, CA override, `-ca-file`) ; hardened smoke (read-only, cap-drop ALL, tmpfs /data). |
| `compose` | Exécution réelle de la stack : 403 pastebin (deny_no_rule), 200 example.com (le 200 vise example.com car api.github.com est rate-limité sur les IP partagées des runners), 403 placeholder vers hôte non lié, 401 placeholder vers hôte lié (secret factice), clé CA illisible depuis le sandbox (EACCES), admin injoignable depuis le sandbox, sortie directe sans proxy bloquée, Host evil → 400, Origin evil → 403, export CSV cohérent avec les verdicts. |

Reproduction : suivre le Quickstart (build → seed → up, puis les scénarios) ; `go test ./... -v` pour la suite Go. Niveaux : PROUVÉ PAR LA CI (job compose) pour les assertions de verdicts/gardes et le mTLS par sandbox (compose + tests d'intégration) ; COUVERT PAR go test pour reload, SSRF, normalisation, h2, close_notify, vault ; NON EXÉCUTÉ pour Helm chart, rotation OIDC/STS, redaction de sortie, resolver DNS allowlisté, persistance audit.

## Limites assumées

- Pas de QUIC / HTTP/2 upstream (upstream forcé en HTTP/1.1, `close_notify` toujours envoyé). UDP/443 (QUIC) est bloqué au niveau réseau : le sandbox est sur un réseau `internal: true` sans route par défaut, donc un client qui tente HTTP/3 ne sort jamais.
- Pas de DLP du corps de réponse.
- mTLS par sandbox disponible (désactivé par défaut, activé dans la démo compose) ; mTLS désactivé, le token sandbox est spoofable par code à l'intérieur.
- Pas de redaction de réponse (seul le corps de requête est bufferisé si le broker est actif).
- Audit en mémoire (500 requêtes / 200 alertes).
- HTTP/1.1 only ; single-node ; Compose >= 2.33.
- Le champ `path` de l'audit/CSV ne contient que le chemin ; la query string n'est jamais journalisée (seul son SHA-256 dans `query_sha256`), donc un secret passé en paramètre d'URL n'apparaît pas dans les logs ni le CSV.
- Le 401 de la démo se vérifie dans l'audit (lien `binding=gh`, `placeholder=true`).
- Le test 200 de la CI vise example.com car api.github.com est rate-limité sur les IP partagées des runners (GitHub reste utilisé pour le 401 de la substitution).

## Dépannage

- `curl: (56) ... unexpected eof` après une réponse HTTP complète (par exemple sur la réponse 401) : fermeture du tunnel TCP sans `close_notify` TLS. Verrouillé par tests de régression Go (commit 14ad411).
- Réponse h2 non framée qui bloque le client jusqu'au timeout : une réponse HTTP/2 non framée ; le proxy force HTTP/1.1 à l'échange, l'upstream h2 ne doit pas fuiter. Verrouillé par tests de régression Go (commit 64de8b5).
- `deny_placeholder` inattendu : le placeholder est présent mais la liaison (agent + hôte + chemin + méthode) ne matche pas la destination ; ou vault non chargé (ordre build → seed → up).
- Admin injoignable : Host/Origin check, ou l'écouteur admin non publié (admin-gw socat sur 127.0.0.1:9090), ou `admin_token` requis.
- `gw_priority` ignoré si Docker Engine < 28 : la route par défaut est perdue ; la pile échoue ou les connexions sortantes sont bloquées (fail-closed).

## Backlog / roadmap, Sécurité, Licence

Backlog (NON EXÉCUTÉ) : Helm chart, rotation OIDC/STS, redaction de sortie, resolver DNS allowlisté, persistance audit, pagination dashboard, HTTP/2 upstream, WebSocket, allow-cleartext.

Licence : MIT (voir `LICENSE`).
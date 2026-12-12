# EgressGuard — Plan d'amélioration (Improvement Plan)

> Document de **Phase 0** (découverte + plan), produit le 2026-12-11/12.
> Aucun code produit n'a été modifié pour produire ce document.
> Base auditée : branche `feat/audit-fixes`, HEAD `4b88022 docs: release notes v0.6.0`,
> dépôt local `C:\Users\teo\Desktop\project`, remote `https://github.com/6etu/egressGuard.git`.
> État annoncé du produit : **v0.6.0, non audité par un tiers, non prêt pour la production**
> (`README.md:3-7`, `THREAT_MODEL.md:71`). Ce statut reste valable après ce plan tant que la
> Phase 1 n'est pas livrée et vérifiée.

## 0. Méthode et limites de cette Phase 0

- Revue de code intégrale par 4 audits parallèles spécialisés (proxy/SSRF, broker/crypto/CA,
  admin/policy/config/audit, CI/conteneurs/docs), puis **re-vérification directe** par le
  rapporteur des constats critiques (lecture de `internal/proxy/proxy.go:270-529`,
  `internal/admin/dashboard.go`, `internal/config/config.go`, greps repo-wide).
- **Non exécuté localement** : `go build`, `go vet`, `go test`, stack Compose.
  Raison vérifiée : aucun binaire Go sur la machine (`go: command not found`, aucun
  `go.exe` trouvé), daemon Docker Desktop arrêté (contexte `desktop-linux` injoignable,
  `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`).
  Les preuves d'exécution revendiquées par le repo reposent donc, à ce stade, sur la CI
  GitHub (`ci.yml` : `go vet` :17, `go test ./... -race -v` :19, job compose complet
  :64-414) — **non consultée en direct dans cette session** (`gh run list` a échoué :
  git embarqué en accès refusé). Toute affirmation « PROVEN BY CI » ci-dessous est donc
  une lecture du workflow, pas une exécution observée.
- Compteurs vérifiés : 62 fichiers suivis/non ignorés hors `.git` ; ~7 353 lignes
  (code Go + assets + workflows + compose) ; 69 fonctions de test déclarées
  (unitaires + intégration), **0 benchmark, 0 fuzz target**.

## 1. Cartographie du dépôt

```
cmd/egressguard/main.go            (317 l.)  boot, refus de démarrage, reload, CA
internal/proxy/proxy.go            (702 l.)  CONNECT+MITM, boucle tunnel, brokering hook
internal/proxy/dial.go             (122 l.)  résolution épinglée anti-SSRF
internal/proxy/metrics.go          (45 l.)   compteurs Prometheus-ish (sans labels)
internal/policy/policy.go          (220 l.)  allowlist par agent, Set immuable
internal/broker/{broker,crypto,vault}.go     placeholders EGRESS_PHC_*, AES-256-GCM
internal/certcache/certcache.go    (556 l.)  CA interne, feuilles MITM, certs clients mTLS
internal/admin/{api,dashboard}.go  (290 l.)  API admin + dashboard embarqué (HTML+JS inline)
internal/audit/{audit,detect}.go   (419 l.)  ring 500/200, persistance JSONL, heuristiques
internal/config/{config,reload}.go (332 l.)  config JSON, hot reload fsnotify/SIGHUP
test/integration/*.go              (5 fichiers) proxy, broker, mTLS, reload, SIGHUP
configs/*.json (3) · deploy/compose/* · docker-compose.yml · Dockerfile (distroless)
.github/workflows/{ci,release}.yml (413+72 l.)
```

Fonctionnement réel (vérifié dans le code, pas seulement la doc) : deny-by-default au
CONNECT avant hijack (`proxy.go:278-295`, hijack `:303`), token comparé en temps constant
(`policy.go:47-62`), cleartext refusé (`:250-270`), certificat feuille émis pour le seul
host CONNECT validé (`certcache.go:538-542`, SNI ignoré → pas de domain fronting
exploitable), requête reconstruite après buffering complet (`:441-512`, neutralise
CL/TE smuggling et absolute-URI interne), pinning DNS sur l'IP résolue filtrée
(`dial.go:76-123`), substitution broker fail-closed et atomique (`broker.go:163-189`),
mTLS CN+SAN+clé courante (`proxy.go:344-365`).

## 2. Constats consolidés (vérifiés)

### P0 — bloquant en production

| # | Constat | Preuve |
|---|---|---|
| P0-1 | **Admin en HTTP clair quand `admin_addr` est non-loopback** : bearer voyagerait en clair + brute-force illimité (aucun rate-limit, aucun log d'échec). Autorisé par `config.go:143-151` dès qu'un token est présent ; serveur sans TLS (`main.go:146-164`). | `api.go:112-134` |
| P0-2 | **Dashboard cassé** : CSP `script-src 'self'` (`dashboard.go:33`) sans nonce/hash/`unsafe-inline` alors que tout le JS est inline (`dashboard.html:54-113`). Un navigateur conforme bloque le script : tableau vide, polling mort. | vérifié en direct |

Aucun P0 en configuration par défaut (binds loopback). Aucun secret réel commité :
`data/master.key`/`ca.pem.key` existent sur disque mais sont ignorés et non suivis
(`.gitignore:5`, `git ls-files data/` vide, aucun historique).

### P1 — sécurité/correction (à traiter en Phase 1, avant toute nouvelle fonctionnalité)

**Proxy / SSRF**
- **P1-1 Révocation inefficace sur tunnel établi** : `agent` résolu une fois au CONNECT
  (`proxy.go:278`), puis `set.Match(agent,…)` avec l'ancien pointeur après reload
  (`:419-420`). Un agent révoqué garde ses anciennes règles jusqu'à fermeture du tunnel.
- **P1-2 Port dialé ≠ port vérifié** : `Match` vérifie `reqPort` (`:403,420`) mais le
  dial utilise `req.Host` brut (`:485`) ; port omis → 443 dialé alors que la règle
  autorisait 8443 ; port interne divergent contourne `allowed_connect_ports`
  (vérifiée une seule fois, `:285`).
- **P1-3 Headers internes non bornés** : `http.ReadRequest` sans `LimitReader` sur le
  tunnel (`:384-390`) — slowloris mémoire pendant la fenêtre de 120 s (à confirmer par
  exécution : fait stdlib non vérifiable sans Go).

**Broker / crypto / CA**
- **P1-4 Secret substitué dans la query → fuite dans le log d'erreur** : `target`
  contient la query substituée (`:485-487`) et `Err: err.Error()` est journalisé sur
  échec amont (`:501,521`) ; `*url.Error` inclut l'URL complète. Secret en clair dans
  l'audit stdout/JSONL/dashboard si l'upstream échoue.
- **P1-5 Écho de secret dans les en-têtes de réponse non scanné** : seul le corps est
  scanné (`:538-551,579-613`) ; `Location:`/headers upstream recopiés tels quels.
- **P1-6 `rekey` non crash-safe et `.bak` jamais purgés** : ancienne clé maître laissée
  sur disque après rotation réussie ; crash entre écriture clé et vault = illisible
  (`vault.go:105-131`, `main.go:283-298`).
- **P1-7 Révocation de secret impossible à chaud** : pas de `Delete`, vault chargé une
  fois au boot ; un secret compromis exige un redémarrage (`vault.go`, `main.go:95-124`).
- **P1-8 Écritures de secrets non atomiques, `.tmp` fixe prévisible, permissions d'un
  fichier préexistant jamais resserrées** (`crypto.go:26-65`, `vault.go:50-54`,
  `certcache.go:171-188`) — alors que `writeFileAtomic` (`CreateTemp`+chmod+rename)
  existe déjà pour les certs clients (`certcache.go:416-435`).
- **P1-9 Chargement CA sans validation, régénération silencieuse d'une nouvelle racine**
  si seule la clé manque, PEM brut complet republié en 0644 (`certcache.go:130-165,404-409`).
- **P1-10 Pas d'AAD sur AES-GCM** : les ciphertexts du vault sont permutables entre
  `secret_id` par quiconque écrit `vault.json` — confused deputy, GCM intact
  (`crypto.go:82,104`).

**Admin / policy / audit**
- **P1-11 Modèle de secret admin faible** : token unique lecture+écriture, en clair dans
  la config, aucune longueur minimale, dashboard inutilisable avec token (aucun
  `Authorization` côté JS) → pousse à laisser l'admin ouvert (`api.go:27-134`,
  `dashboard.html:103`, `config.go:25,94-136`).
- **P1-12 Loopback sans token = admin ouvert à tout processus local** pour les routes
  mutantes (`api.go:123`, `config.go:144`).
- **P1-13 Audit sans intégrité ni durabilité par défaut** : persistance opt-in
  (`config.go:54-61`, défaut mémoire 500/200), aucun hash-chain/HMAC, écriture sans
  `fsync`, échec runtime non bloquant et sans retry, rotation à pertes silencieuses,
  alertes non persistées au fichier (`audit.go:23-213`).

**CI / supply chain**
- **P1-14 Aucun lint/SAST/scan/SBOM/signature** : pas de golangci-lint, staticcheck,
  gosec, govulncheck, Trivy/Grype, SBOM, cosign, Dependabot ; `ci.yml` sans bloc
  `permissions:` ; actions et images épinglées par tag, pas par digest/SHA ;
  **seccomp absent partout** (compose + smoke CI).

### P2 — durcissement, robustesse, qualité (Phase 1.5 / 2→)

Proxy : méthode `CONNECT` interne exemptée du filtrage méthodes (`policy.go:81`) ;
headers nommés par `Connection:` non retirés, `X-Forwarded-Host`/`Forwarded` recopiés ;
réponse amont non bornée hors chemin broker ; préfixes IPv6 de traduction
`64:ff9b:1::/48`, `::ffff:0:0/96`, `2001:2::/48`, `2001:20::/28` non bloqués
(`dial.go:13-40`) ; wildcard multi-niveaux + label vide (`.example.com`) acceptés
(`policy.go:106-110`) ; `allow_private_networks` sans garde de bind ; pas de limite de
connexions ni de durée de tunnel ; pas de rate-limit CONNECT/token ; `broker.Apply`
appelé avec `context.Background()` (`proxy.go:451`) ; verdict « allow » journalisé
avant le test d'écriture client (`:556-567`).

Broker/CA : encodages alternatifs du placeholder non couverts (double
percent-encoding, `\u005f` JSON, entités HTML, base64), placeholder dans le path ignoré
(`broker.go:142-262`) ; champ `Binding.Header` mort, secret `QueryEscape` partout
(corrompt `+`/`/`/`=` en header/body, `broker.go:270-278`) ; aucun effacement mémoire
des secrets ; CA 10 ans sans name constraints ni rotation/révocation ; suites TLS non
épinglées ; clés clients lisibles par tout sandbox du même groupe (0640) — isolation
dépendante du montage Compose ; caches feuilles jamais purgés hors saturation.

Admin/policy/config : comparaison constante qui fuit la longueur + retour anticipé sur
premier match agent ; erreurs internes renvoyées au client (`api.go:75,91,96`) ;
Origin absente acceptée sur POST mutantes ; `hostAllowed` accepte tout port et des
hôtes hors bind ; headers de sécurité incomplets (pas de `frame-ancestors`, `nosniff`,
`Cache-Control: no-store`) ; `csvSafe` partiel et appliqué à 2 colonnes sur 17 ;
actions admin non journalisées ; pas de normalisation IDN/punycode ; strip de port
heuristique qui collisionne les IPv6 (`policy.go:91-96`) ; validation de domaines
faible (`*`, `*.`, `:9999` passent) ; `DisallowUnknownFields` absent (une typo
désactive mTLS en silence) ; reload partiel silencieux (token/mTLS/broker modifiés
ignorés), reloads concurrents non sérialisés ; serveur admin sans timeouts d'écriture ;
`Path` en clair dans les logs (secret possible en segment de chemin).

Audit : heuristiques à faux positifs (`upload_ratio` sans minimum de taille),
`burst` une seule alerte par fenêtre, seuils à 0 impossibles à désactiver
(`withDefaults` remplace tout zéro), `SetDetection` efface l'historique burst à chaque
reload.

CI/conteneurs : pas de `concurrency:` ni timeouts sur jobs test/docker/release ; pas
de couverture mesurée (`-coverprofile` absent — README:282 parle de sujets, pas d'un
taux) ; agents démo codés en dur dans l'image (`Dockerfile:13-15`) ; `apk add` sans
versions épinglées ; image finale sans `USER` explicite.

### Incohérences doc/code confirmées (à corriger avec le code)

1. `README.md:89,155,273` : « sandbox monte `egress-ca` read-only / `ca.pem.key`
   EACCES » — faux aujourd'hui : `docker-compose.yml:36` dit « proxy-only », les
   sandboxes montent des volumes par-agent ; le `ca.pem` du sandbox est publié par le
   proxy dans le volume par-agent (`certcache.go:405`). Même commentaire périmé dans
   `sandbox.Dockerfile:3`.
2. `README.md:165` « `admin_token` … Empty in the demo » contredit `:61` et
   `deploy/compose/config.json:4` (`egtok_admin_demo`) ; le Quickstart `:136`
   (`curl …/export.csv` sans header) recevrait un 401 en stack compose.
3. `README.md:282,286` : commande de test documentée sans `-race` alors que CI l'exécute.
4. `README.md:272` : « tmpfs `/tmp` » généralisé — admin-gw n'en a pas.
5. `README.md:40` « append-only JSONL audit log (see udit.persist_file) » : coquille,
   et la persistance est **opt-in** (défaut mémoire) — contredit `:294` « In-memory
   audit (500/200) ». Les deux phrases ne peuvent pas être vraies ensemble sans préciser
   le mode.
6. `THREAT_MODEL.md:1` titre « v0.4 » alors que le produit est v0.6 (`:95` a bien les
   notes v0.6) ; `RELEASE_NOTES.md` ne couvre que v0.6.0 en 24 lignes.
7. README:178 `burst_limit: 20` est le défaut code, mais la démo compose impose `2`
   (`deploy/compose/config.json:23`) — non distingué dans la doc.

## 3. Risques (STRIDE résumé, par frontière)

| Frontière | Menace | Constat |
|---|---|---|
| Sandbox → proxy | contournement allowlist (port, méthode, révocation) | P1-1, P1-2, P2 méthode CONNECT |
| Sandbox → proxy | DoS mémoire/CPU (headers géants, tunnels illimités, brute-force token) | P1-3, P2 |
| Sandbox → proxy | exfiltration (placeholder hors liaison, encodages alternatifs) | P2 broker (borné : placeholder sans valeur) |
| Upstream → sandbox | fuite de secret via écho headers/réponse | P1-5 (+ corps borné existant) |
| Proxy → logs | fuite de secret via erreurs/logs (query substituée, path) | P1-4, P2 path |
| Disque (/data, /ca, /audit) | vol/altération de clé maître, vault, CA, audit | P1-6, P1-8, P1-9, P1-10, P1-13 |
| Admin → navigateur/local | token clair, brute-force, CSRF/rebinding, clickjacking | P0-1, P1-11/12, P2 headers |
| Supply chain | dérive d'images/actions, vulns non scannées | P1-14 |

## 4. Priorités et plan d'exécution

Ordre imposé : **sécurité > correction > performance > fonctionnalités > confort**.
Branche de travail par thème, commits atomiques Conventional Commits, PR séparées par
thème, jamais de push direct sur `main`. Chaque correctif de sécurité livre son test de
non-régression dans le même commit. Aucune nouvelle dépendance sans justification
(préférence stdlib — le module n'a aujourd'hui qu'`fsnotify`).

### Phase 1 — Sécurité (PR « security »)
1. **P0-2** dashboard : extraire JS/CSS en assets externes avec hash CSP (ou nonce),
   retirer `'unsafe-inline'` du style ; headers `frame-ancestors 'none'`, `nosniff`,
   `Cache-Control: no-store` sur toutes les routes admin ; `csvSafe` complet après trim.
   Test : CSP présente + aucun `inline` bloqué (servir et vérifier les assets), payload
   XSS/CSV dans le dashboard.
2. **P1-1** re-résoudre l'agent par token dans le `Set` frais à chaque requête interne ;
   fermer le tunnel si l'agent a disparu. Test d'intégration : reload révoquant →
   même tunnel → 403.
3. **P1-2** construire le target depuis les valeurs validées
   (`JoinHostPort(reqHost, reqPort)`), forcer port dialé = port vérifié aux deux niveaux,
   rejeter port interne divergent et `req.Host == ""` explicitement. Tests : port omis,
   port divergent, Host absent.
4. **P1-4/P1-5** ne jamais journaliser `err.Error()` sur les chemins transport (message
   fixe + code opaque ; tronquer à `scheme://host/path` si détail nécessaire) ; scanner
   headers+trailers de réponse contre les tokens avant écriture. Tests : binding en
   query + upstream en échec → secret absent des logs ; écho en header → bloqué.
5. **P1-3** `io.LimitReader` (1 Mio) devant `bufio.NewReader` du tunnel ; refus explicite
   `@`/`://`/forme absolue (défense en profondeur, indépendante du parser).
   Test : header géant sans CRLF → reject borné.
6. **P0-1/P1-11/P1-12** : exiger TLS ou bind loopback si non-loopback ; token mutantes
   obligatoire même en loopback (hatch env journalisée comme pattern existant) ;
   longueur minimale 32 ; rôles read/write ; login dashboard → cookie `HttpOnly; Secure;
   SameSite` courte durée ; rate-limit IP + backoff sur le `guard` ; journaliser les 401 ;
   comparer des digests SHA-256. Tests : brute-force borné, dashboard authentifié.
7. **P1-6/P1-8/P1-9/P1-10** : écritures atomiques `CreateTemp+O_EXCL`+fsync
   fichier+répertoire généralisées (réutiliser `writeFileAtomic`), resserrage/refus des
   modes < 0600 au chargement ; suppression des `.bak` après rekey vérifié + ordre
   crash-safe (vault sur clé neuve en temporaire, puis commit clé+vault) ; validation CA
   au boot (CA, expiration, appariement clé↔cert), régénération seulement si les deux
   fichiers absents, ne publier que le bloc CERTIFICATE ; AAD = contexte ‖ secret_id sur
   `seal/open/Rekey`. Tests : rekey+crash simulé, clé en 0644 refusée/resserrée,
   ciphertext permuté rejeté.
8. **P1-7** `vault delete`/tombstone + rechargement du vault sur reload validé (ou, au
   minimum, F5/documenté « redémarrage requis » — choix à valider, voir ADR).
9. **P1-13 + P2 audit** : hash-chain `H(prev‖ligne)` + séquence, persistance des alertes,
   `fsync` sur deny (configurable), mode strict « audit-or-die » optionnel, erreur de
   rotation visible (pas `_ =` silencieux), `chmod 0600` forcé sur fichier existant ;
   `Path` masqué/haché au-delà du 1er segment. Tests : chaîne vérifiable, altération
   détectée, flood → pas de perte silencieuse.
10. **Durcissements P2 groupés** : `DisallowUnknownFields`, bornes `Validate()`
    (`max_body_bytes`, timeout), comparaison domaine via `net.SplitHostPort`/canonicalisation
    IP, wildcard documenté+testé (multi-niveaux assumé ou mono-label), préfixes IPv6
    ajoutés (`dial.go`), headers `Connection:` résolus + `X-Forwarded-*` retirés,
    `context.WithTimeout` pour `broker.Apply`, limite de connexions + durée max de tunnel,
    réponse bornée en streaming, `allow_private_networks` contraint au loopback,
    seuils detect désactivables (pointeurs), ratio avec minimum de taille, historique
    burst conservé au reload, reload sérialisé + champs non-rechargeables rejetés
    explicitement, timeouts serveur admin.
11. **P1-14 CI/supply chain** : `golangci-lint` + `staticcheck` + `gosec` + `govulncheck`
    en CI, couverture `-coverprofile` publiée, Trivy sur images, SBOM (syft), SHA des
    actions épinglées, `permissions:` minimales par job, `concurrency:` + timeouts,
    seccomp dans compose + smoke, digest des images de base, Dependabot. Fuzz targets Go
    natifs sur parseurs policy/host/placeholder/config.
12. Mise à jour `THREAT_MODEL.md` (titre v0.6+, P0/P1 fermés, résiduels assumés) et
    `SECURITY.md` ; correction des 7 incohérences doc/code de §2 dans le même PR.

### Phase 2 — Performance (PR « perf », après Phase 1 verte)
Benchmarks d'abord (aucun n'existe) : `certcache.leafFor`, `broker.Apply`,
`policy.Match`, `resolvePinned`, chemin tunnel complet ; profils pprof CPU/mémo/allocs.
Optimisations candidates mesurées avant/après : cache feuilles (déjà LRU borné 512 —
mesurer le taux de hit), `sync.Pool` de buffers de corps, keep-alive upstream (déjà
transport stdlib — mesurer), streaming quand le broker est absent (déjà le cas hors
scan réponse ; borner sans bufferiser, cf. P2), swap atomique de policy (déjà en
place). Documenter dans `docs/PERFORMANCE.md` : latences p50/p95/p99, débit, mémoire,
avant/après chiffrés. **Aucune optimisation sans mesure.**

### Phase 3 — Fonctionnalités (PR séparées, par valeur)
1. Persistance audit exportable SIEM/syslog/OTel (sur la base hash-chain Phase 1) ;
   métriques Prometheus par agent/verdict avec labels bornés + histograms, tracing OTel.
2. DLP réponses : redaction des secrets connus/patterns (regex+entropie) en réponse —
   ADR requis (faux positifs fail-closed déjà assumés sur l'écho placeholder).
3. CLI `validate` / `explain` / `policy test` + complétions shell ; schéma JSON de config.
4. Dashboard : pagination/recherche/filtres serveur, mode sombre, accessibilité (a11y).
5. HTTP/2 upstream et WebSocket — ADR requis (surface d'attaque nouvelle ; le refus
   actuel est un choix de sécurité documenté, pas un oubli).
6. Rotation CA planifiée (double racine transitoire, `PathLen=0`), backends secrets
   externes (Vault/KMS/OIDC-STS) — ADR requis ; Helm chart + manifestes k8s
   (NetworkPolicy) ; exemple systemd.
7. `allow-cleartext` (désactivé par défaut) et résolveur DNS allowlisté — défauts
   fail-closed inchangés.

### Phase 4 — Qualité / CI-CD (continu, démarre en Phase 1)
Couverture élevée sur chemins critiques (les lacunes de tests sont listées en §2-P2 :
wildcard, trailing dot, IDN, port interne, révocation sur tunnel, headers géants,
écho header, `Connection:` strip) ; fuzzing en CI ; `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, templates d'issues/PR ; doc d'architecture Mermaid ;
`-race` partout.

### Phase 5 — Documentation (PR « docs », après le code)
README.md + README.fr.md resynchronisés (les deux font 311 lignes aujourd'hui — à
vérifier ligne à ligne, pas en bloc), guides quickstart/prod/hardening/dépannage/FAQ,
référence config complète générée depuis le code, `CHANGELOG.md` conventionnel,
`RELEASE_NOTES` par version, niveaux de preuve honnêtes (rien en « PROVEN BY CI »
sans exécution observée).

## 5. Contraintes vérifiées sur cette machine (à lever avant Phase 1)

- **Pas de Go** : impossible de compiler/tester localement. À installer (Go ≥ 1.27
  pour respecter `go.mod`) ou déléguer la vérification à la CI GitHub à chaque PR.
- **Docker Desktop arrêté** : stack Compose locale non lançable en l'état.
- `gh run list` a échoué (git embarqué, accès refusé) : le statut CI réel n'a pas été
  observé dans cette session.

## 6. Ce qui n'est PAS fait / reste non audité

- Aucun correctif implémenté en Phase 0 (revue seule) : les 2 P0 et 14 P1 ci-dessus
  restent ouverts dans le code actuel.
- Comportements stdlib signalés non vérifiés par exécution : plafond de
  `http.ReadRequest` (P1-3), parsing d'autorité avec userinfo, effet des préfixes de
  traduction IPv6 sur cet OS.
- Pas d'audit externe, pas de test d'intrusion, pas de fuzzing exécuté : le statut
  « non audité, non prêt pour la production » demeure jusqu'à livraison vérifiée de
  la Phase 1 — et même alors, une revue indépendante reste recommandée avant tout
  usage protégeant de vrais secrets.

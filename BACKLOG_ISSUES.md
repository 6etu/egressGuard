# Backlog issues — à créer sur GitHub (6etu/egressGuard)

> `gh` et un token GitHub ne sont pas disponibles dans cet environnement.
> Crée chaque issue via https://github.com/6etu/egressGuard/issues/new
> ou avec `gh issue create` une fois `gh` installé et authentifié.

---

## 1. mTLS par sandbox
**Titre :** mTLS par sandbox (remplacer le token spoofable)
**Corps :**
Le token `X-EgressGuard-Agent` est spoofable par du code à l'intérieur du sandbox. La frontière réelle reste le réseau (`internal: true`), mais un mTLS par sandbox (certificat client par agent, émis par l'AC EgressGuard) rendrait l'identité non copiable.
- [ ] Émettre un certificat client par agent au boot
- [ ] Vérifier le certificat client au CONNECT
- [ ] Documenter la rotation
**Label :** security, backlog

## 2. Rotation OIDC/STS
**Titre :** Rotation OIDC/STS (provider de secrets court-lived)
**Corps :**
Seul `FileProvider` existe. Ajouter un provider OIDC/STS qui échange un jeton court-lived contre le secret, pour éviter une clé maître persistante.
- [ ] Interface `Provider` déjà en place
- [ ] Implémenter `OIDCProvider`
- [ ] Tests
**Label :** security, backlog

## 3. Redaction de sortie
**Titre :** Redaction de sortie (empêcher l'echo du secret)
**Corps :**
Un upstream qui renvoie le secret injecté casse le modèle write-only. Ajouter une redaction du corps de réponse (et des en-têtes) pour masquer toute occurrence du secret.
- [ ] Détecter le secret dans la réponse
- [ ] Masquer / remplacer
- [ ] Tests
**Label :** security, backlog

## 4. Pagination du dashboard
**Titre :** Pagination du dashboard
**Corps :**
`/requests.json` renvoie jusqu'à 500 entrées d'un coup. Ajouter pagination + filtres serveur (agent, verdict, plage de temps).
**Label :** dashboard, backlog

## 5. Persistance de l'audit
**Titre :** Persistance de l'audit (sortir de la mémoire)
**Corps :**
L'audit est un anneau mémoire (500 requêtes / 200 alertes). Persister sur disque (JSONL rotatif) ou un sink externe, avec rétention configurable.
**Label :** audit, backlog

## 6. HTTP/2 upstream
**Titre :** HTTP/2 upstream (sans fuiter vers le sandbox)
**Corps :**
L'upstream est forcé en HTTP/1.1. Supporter HTTP/2 côté upstream tout en gardant le sandbox en HTTP/1.1 framé (pas de fuite de framing).
**Label :** proxy, backlog

## 7. WebSocket
**Titre :** Support WebSocket
**Corps :**
Le proxy ne gère pas l'upgrade WebSocket. Ajouter le tunneling WebSocket à travers la policy.
**Label :** proxy, backlog

## 8. Resolver DNS allowlisté
**Titre :** Resolver DNS allowlisté (défense en profondeur)
**Corps :**
Le sandbox ne peut pas résoudre en direct (réseau internal), mais un résolveur embarqué qui ne résout que les noms allowlistés renforcerait la défense en profondeur.
**Label :** security, backlog
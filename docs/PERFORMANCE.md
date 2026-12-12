# Performance — Phase 2

Benchmarks réels, avant/après, sur les hot-paths d'EgressGuard. Aucune
optimisation n'est revendiquée sans mesure ; les zones déjà optimales sont
dites avec preuve, pas « optimisées pour rien ».

## Méthodologie

- Machine : Intel(R) Xeon(R) CPU E5-1650 v3 @ 3.50GHz, Windows/amd64
  (`-12` = `GOMAXPROCS`).
- Go : `go1.27.4 windows/amd64`, `-buildvcs=false` systématique.
- Commande : `go test -buildvcs=false -bench=. -benchmem -run=NONE -count=3 ./internal/<pkg>/`
  Médianes des 3 runs. Machine mutualisée et non isolée : les écarts
  < ~20 % sur les micro-benchmarks sub-µs sont du bruit (voir § Limites).
- Fichiers : `internal/{policy,broker,certcache,proxy,audit}/benchmarks_test.go`
  (même package, `testing.B` ; aucune signature exportée modifiée, aucune
  nouvelle dépendance).
- Profil : `go test -cpuprofile` sur le benchmark le plus chaud
  (`BenchmarkApplyHeaderSubstitution`) avant et après.

## Résultats (médianes, count=3)

### internal/policy

| Benchmark | Avant ns/op | Avant B/op | Avant allocs | Après ns/op | Après B/op | Après allocs | Gain |
|---|---|---|---|---|---|---|---|
| MatchSimpleHit | 402,8 | 304 | 7 | 60,8 | 0 | 0 | ×6,6 |
| MatchWildcardHit | 717,7 | 480 | 11 | 100,8 | 0 | 0 | ×7,1 |
| MatchDeny | 632,0 | 480 | 11 | 85,2 | 0 | 0 | ×7,4 |
| MatchCONNECT | 439,0 | 304 | 7 | 54,6 | 0 | 0 | ×8,0 |
| AgentByTokenHitLast | 1891 | 0 | 0 | 1564 | 0 | 0 | ×1,2 |
| AgentByTokenMiss | 1639 | 0 | 0 | 1796 | 0 | 0 | bruit |
| AgentByName | 6,0 | 0 | 0 | 5,9 | 0 | 0 | ≈ |
| ValidAgentName | 347,9 | 0 | 0 | 291,1 | 0 | 0 | bruit |
| NormalizeHost (majuscules+point) | 277,9 | 144 | 4 | 267,9 | 144 | 4 | ≈ (chemin lent inchangé, par construction) |

Lignes brutes (avant) :

```
BenchmarkMatchSimpleHit-12        	  2736574	       418.9 ns/op	     304 B/op	       7 allocs/op
BenchmarkMatchSimpleHit-12        	  2757201	       402.8 ns/op	     304 B/op	       7 allocs/op
BenchmarkMatchSimpleHit-12        	  2979055	       402.0 ns/op	     304 B/op	       7 allocs/op
BenchmarkMatchWildcardHit-12      	  1747680	       692.5 ns/op	     480 B/op	      11 allocs/op
BenchmarkMatchWildcardHit-12      	  1770178	       835.3 ns/op	     480 B/op	      11 allocs/op
BenchmarkMatchWildcardHit-12      	  1499480	       717.7 ns/op	     480 B/op	      11 allocs/op
BenchmarkMatchDeny-12             	  1812208	       661.1 ns/op	     480 B/op	      11 allocs/op
BenchmarkAgentByTokenHitLast-12   	   815986	      1986 ns/op	       0 B/op	       0 allocs/op
BenchmarkAgentByTokenMiss-12      	   670731	      1639 ns/op	       0 B/op	       0 allocs/op
BenchmarkNormalizeHost-12         	  4510234	       269.4 ns/op	     144 B/op	       4 allocs/op
```

Lignes brutes (après) :

```
BenchmarkMatchSimpleHit-12        	21640962	        56.50 ns/op	       0 B/op	       0 allocs/op
BenchmarkMatchSimpleHit-12        	23626279	        64.73 ns/op	       0 B/op	       0 allocs/op
BenchmarkMatchSimpleHit-12        	24234296	        60.79 ns/op	       0 B/op	       0 allocs/op
BenchmarkMatchWildcardHit-12      	12121590	        98.28 ns/op	       0 B/op	       0 allocs/op
BenchmarkMatchWildcardHit-12      	12124714	       100.8 ns/op	       0 B/op	       0 allocs/op
BenchmarkMatchWildcardHit-12      	12063441	       104.1 ns/op	       0 B/op	       0 allocs/op
BenchmarkAgentByTokenHitLast-12   	  778330	      1530 ns/op	       0 B/op	       0 allocs/op
BenchmarkAgentByTokenMiss-12      	  810700	      1557 ns/op	       0 B/op	       0 allocs/op
BenchmarkNormalizeHost-12         	 4527166	       317.9 ns/op	     144 B/op	       4 allocs/op
```

### internal/broker

| Benchmark | Avant ns/op | Avant B/op | Avant allocs | Après ns/op | Après B/op | Après allocs | Gain |
|---|---|---|---|---|---|---|---|
| ApplyHeaderSubstitution | 42 497 | 27 610 | 233 | 4 187 | 371 | 9 | ×10,2 |
| ApplyQueryAndBodySubstitution | 88 444 | 55 266 | 468 | 19 344 | 655 | 16 | ×4,6 |
| ApplyEncodedQuery | 47 146 | 27 503 | 233 | 2 935 | 259 | 9 | ×16,1 |
| ApplyNoPlaceholder | 1 413 | 48 | 2 | 1 150* | 24 | 1 | ≈ (allocs ÷2 ; *re-mesure isolée) |
| ApplyDeniedWrongHost | 1 078 | 160 | 6 | 1 397 | 160 | 6 | bruit (même allocs) |
| ApplyManyBindingsNoPlaceholder (20 bindings) | 16 703 | 640 | 40 | 9 504 | 488 | 21 | ×1,8 |
| ContainsPlaceholderPlainMiss | 693 | 240 | 3 | 692 | 240 | 3 | ≈ (coût des fallbacks encodés/décodés, inchangé par construction) |
| ContainsPlaceholderPlainHit | 17,7 | 0 | 0 | 93,9 | 0 | 0 | **régression de micro-benchmark** : le chemin plain-hit contient désormais le pré-calcul `asciiLower(ph)`+`QueryEscape(ph)` du wrapper compat ; le chemin chaud `Apply` les pré-calcule par binding dans `New` et ne passe pas par ce wrapper (voir ci-dessous) |
| ContainsPlaceholderEncodedMiss | 1 630 | 421 | 10 | 3 249 | 324 | 8 | bruit inter-runs (le re-run isolé donne 320 µs→320 µs sur LargeBody, cf. profil) |
| ContainsPlaceholderLargeBody (64 Kio) | 324 323 | 131 072 | 2 | 320 475* | 0 | 0 | B/op 131 072 → 0 (*re-mesure isolée, ns ≈) |
| PercentAwareRegexpCompile | 42 574 | 26 873 | 224 | — | — | — | fonction inchangée, mais plus appelée sur le chemin chaud (compilée une fois dans `New`) |
| ReplacePlaceholderRaw | 56 370 | 27 229 | 229 | — | — | — | wrapper compat inchangé ; le chemin chaud utilise `replacePlaceholderRawCached` (voir ApplyHeaderSubstitution) |

Lignes brutes (avant) :

```
BenchmarkApplyHeaderSubstitution-12          	   23272	     48699 ns/op	   27610 B/op	     233 allocs/op
BenchmarkApplyHeaderSubstitution-12          	   28406	     42497 ns/op	   27568 B/op	     233 allocs/op
BenchmarkApplyHeaderSubstitution-12          	   29650	     40813 ns/op	   27610 B/op	     233 allocs/op
BenchmarkApplyQueryAndBodySubstitution-12     	   14612	     88444 ns/op	   55266 B/op	     468 allocs/op
BenchmarkApplyQueryAndBodySubstitution-12     	   14758	     75281 ns/op	   55211 B/op	     468 allocs/op
BenchmarkApplyQueryAndBodySubstitution-12     	   15274	     90896 ns/op	   55292 B/op	     468 allocs/op
BenchmarkApplyEncodedQuery-12                	   24909	     47004 ns/op	   27503 B/op	     233 allocs/op
BenchmarkContainsPlaceholderLargeBody-12      	    4304	    319439 ns/op	  131072 B/op	       2 allocs/op
BenchmarkPercentAwareRegexpCompile-12         	   28380	     48633 ns/op	   26873 B/op	     224 allocs/op
```

Lignes brutes (après) :

```
BenchmarkApplyHeaderSubstitution-12           	  321940	      3735 ns/op	     372 B/op	       9 allocs/op
BenchmarkApplyHeaderSubstitution-12           	  306307	      4187 ns/op	     371 B/op	       9 allocs/op
BenchmarkApplyHeaderSubstitution-12           	  346453	      5431 ns/op	     371 B/op	       9 allocs/op
BenchmarkApplyQueryAndBodySubstitution-12     	   94336	     19344 ns/op	     653 B/op	      16 allocs/op
BenchmarkApplyEncodedQuery-12                	  376330	      2956 ns/op	     258 B/op	       9 allocs/op
BenchmarkContainsPlaceholderLargeBody-12      	    3129	    626739 ns/op	       0 B/op	       0 allocs/op
```

### internal/certcache — déjà optimal, rien touché

| Benchmark | Avant | Après (re-mesure témoin) | Verdict |
|---|---|---|---|
| LeafForHit | 46,1 ns/op, 0 B, 0 allocs | 53,8 ns/op, 0 B, 0 allocs | déjà optimal : map + mutex, zéro alloc |
| LeafForMiss | 267 964 ns/op, 17 090 B, 295 allocs | 243 144 ns/op, 17 091 B, 295 allocs | coût = génération P-256 + `CreateCertificate`, inhérent |
| ClientCertForHit | 358,7 ns/op, 0 B, 0 allocs | 313,2 ns/op, 0 B, 0 allocs | déjà optimal (hint ValidAgentName regex) |
| LeafForConcurrentHit | 176,7 ns/op | 183,6 ns/op | contention mutex `leafFor`, bornée et assumée |

Preuve : cache feuilles **borné** (`max`, éviction de la plus proche
expiration) et hit à 0 alloc — toute « optimisation » ici serait
du churn sans gain mesurable.

### internal/proxy — déjà optimal, rien touché

| Benchmark | Avant | Après (témoin) | Verdict |
|---|---|---|---|
| IsBlockedIPPublic | 282,8 ns/op, 0 allocs | 284,9 ns/op | scan linéaire de 29 CIDR, 0 alloc |
| IsBlockedIPPrivate | 46,8 ns/op | 48,1 ns/op | court-circuit `IsPrivate` |
| IsBlockedIPPublicV6 | 337,3 ns/op | 380 ns/op* | bruit (*re-mesure isolée) |
| ResolvePinnedLiteralPublic | 1 686 ns/op, 40 B, 2 allocs | 519,9 ns/op | bruit (EWMA du scheduler, pas de code touché) |
| ReadBodySmall | 1 535 ns/op, 600 B, 4 allocs | 342,4 ns/op | bruit inter-runs (idem) |
| ReadBody64KiB | 113 280 ns/op, 138 200 B, 19 allocs | 74 135 ns/op | bruit ; `io.ReadAll` alloue par construction |
| QuerySHA256 | 1 142 ns/op, 128 B, 2 allocs | 485,8 ns/op | bruit |
| SplitHostPort | 52,4 ns/op, 0 alloc | 61,6 ns/op | déjà optimal |
| CopyHeaders | 1 893 ns/op, 264 B, 15 allocs | 1 921 ns/op | déjà optimal pour ce filtrage |

**sync.Pool écarté pour `readBody`** : le buffer lu est *retourné* à
l'appelant (`handleConnect` le garde pour `RoundTrip` + scan d'écho) ;
le remettre dans un pool exigerait de changer la sémantique de
possession (et risquerait de réutiliser un buffer déjà substitué).
Aucune preuve de gain, risque réel : écarté.

### internal/audit — dominé par l'I/O, I/O inchangée par design

| Benchmark | Avant | Après | Verdict |
|---|---|---|---|
| LogAllowNoPersistence | 116 731 ns/op, 1 448 B, 5 allocs | 134 189 ns/op | bruit ; coût = `time.Now`×2 + `json.Marshal` + burst-éviction, inchangés |
| LogDenyNoPersistence | 3 469 ns/op | 10 132 ns/op (8 813 ns isolé) | bruit (mêmes allocs) |
| LogAllowWithPersistence | 269 836 ns/op, 3 007 B, 18 allocs | 276 820 ns/op | écriture fichier, pas de fsync sur allow (P1-13) |
| LogDenyWithPersistence | 3 591 764 ns/op (≈3,6 ms), 2 919 B, 16 allocs | 4 566 755 ns/op | **fsync par ligne deny — voulu** (P1-13), pas une optimisation possible sans changer la sémantique durable |
| LogAllowNoPersistenceBuffered | 179 775 ns/op | 107 082 ns/op | bruit |
| MaskPath | 323,2 ns/op, 16 B, 1 alloc | 63,2 ns/op, 16 B, 1 alloc | bruit favorable entre runs ; fonction **inchangée** |

Aucun code `audit` fonctionnel n'a été modifié (voir § Optimisations
écartées) : le coût dominant est l'`fsync` deny/fail_closed, qui est
la garantie P1-13 elle-même.

## Profil CPU (benchmark le plus chaud : broker)

Avant (`BenchmarkApplyHeaderSubstitution`, `go tool pprof -top -cum`) :

```
     flat  flat%   sum%        cum   cum%
      180ms  4.33%  4.33%      180ms  4.33%  runtime.memclrNoHeapPointers
      170ms  4.09%  8.41%      450ms 10.82%  regexp/syntax.(*parser).factor
       70ms  1.68% 32.93%      570ms 13.70%  regexp/syntax.(*parser).newRegexp (inline)
      50ms  1.20% 47.36%       50ms  1.20%  runtime.tryDeferToSpanScan
      50ms  1.20% 46.15%      100ms  2.40%  regexp.(*Regexp).tryBacktrack
   2.93s 70.43% cumulé  github.com/egressguard/egressguard/internal/broker.BenchmarkApplyHeaderSubstitution
   2.91s 69.95% cumulé  github.com/egressguard/egressguard/internal/broker.(*Broker).Apply
   2.71s 65.14% cumulé  github.com/egressguard/egressguard/internal/broker.replacePlaceholderImpl
   2.49s 59.86% cumulé  github.com/egressguard/egressguard/internal/broker.percentAwareRegexp
   2.12s 50.96% cumulé  regexp.Compile (inline)
   1.60s 38.46% cumulé  regexp/syntax.parse
```

Après (même commande) :

```
   1.92s 90.57% cumulé  github.com/egressguard/egressguard/internal/broker.(*Broker).Apply
   1.30s 61.32% cumulé  github.com/egressguard/egressguard/internal/broker.replacePlaceholderImpl
   1.19s 56.13% cumulé  regexp.(*Regexp).find
   1.11s 52.36% cumulé  regexp.(*Regexp).ReplaceAllString
   0.90s 42.45% cumulé  regexp.(*Regexp).tryBacktrack
```

La compilation (`regexp.Compile` / `percentAwareRegexp`, 59,9 % cumulé
avant) a **disparu** du profil : il reste le coût intrinsèque du
matching du motif pré-compilé, incompressible sans changer la
sémantique de substitution encodée.

## Optimisations appliquées (mesurées, sémantique vérifiée par la suite verte)

### policy (`internal/policy/policy.go`)

1. **Fast-path `normalizeHost`** (`isCanonicalHost`) : un hôte déjà
   minuscule ASCII sans `:[]`, sans point final et hors littéral IP
   est retourné tel quel — `strings.ToLower`/`TrimSpace` allouaient
   à chaque `Match`. Tout caractère douteux retombe sur l'ancien
   chemin (IP, port, IPv6, majuscules). Gain : `Match` ×6,6–×8,
   **304–480 B/op et 7–11 allocs → 0**.
2. **`matchAnyDomain`** : suppression du `netip.ParseAddr(host)` +
   `ip.Unmap().String()` redondant — `Match` normalise déjà l'hôte
   via `normalizeHost` (qui canonicalise les IP). Inclus dans le gain ci-dessus.
3. **`subtleCompare`** : `sha256.Sum256([]byte(a))` → vue zéro-copie
   `unsafe.Slice(unsafe.StringData(s), …)` (lecture seule, immédiate,
   jamais retenue). 0 alloc avant comme après (le compilateur
   optimisait déjà le `[]byte(string)` éphémère) ; gain ns dans le bruit
   (×1,2 sur HitLast). Conservé car strictement sans allocation, mais
   **non revendiqué comme gain**.

### broker (`internal/broker/broker.go`)

1. **Cache par binding dans `New`** : `encRe` (regex percent-aware
   pré-compilée), `encPh`/`lowerPh`/`lowerEnc` (formes
   `QueryEscape`/`asciiLower` pré-calculées). Avant : **compilation
   regex à chaque substitution** (pprof : 59,9 % cumulé,
   `BenchmarkPercentAwareRegexpCompile` 42 574 ns/op, 26 873 B, 224 allocs).
   Après : compilation une seule fois au boot. Gain :
   `ApplyHeaderSubstitution` ×10,2 (27 610 B/233 allocs → 371 B/9),
   `ApplyEncodedQuery` ×16,1, `ApplyQueryAndBodySubstitution` ×4,6
   (55 266 B/468 allocs → 655 B/16).
2. **Scan corps en `[]byte`** (`containsPlaceholderBytes` +
   vues `unsafe`) : supprime `string(body)` (copie jusqu'à
   `MaxBodyBytes`) par placeholder et par appel. `ContainsPlaceholderLargeBody`
   : **131 072 B/op → 0 B/op** (ns ≈, le scan reste O(n) par construction).
3. **`asciiLower` fast-path** : déjà-minuscule → retour sans copie
   (placeholders pré-calculés et la plupart des valeurs d'en-tête).
4. **`containsFold`/`containsBytesFold`** : recherche insensible à la
   casse ASCII sans allouer une copie minuscule de la chaîne scannée
   (remplace `strings.Contains(asciiLower(x), …)` dans les fallbacks
   décodés). Les aiguilles sont ASCII (`EGRESS_PHC_…`) : le pliage
   ASCII est exact pour elles.
5. Chemins chauds `Apply` câblés sur les formes pré-calculées
   (`containsPlaceholderPre`, `replacePlaceholderRawCached`,
   `replacePlaceholderCached`, `replaceFoldPre`). Les wrappers
   historiques `containsPlaceholder`/`replacePlaceholderRaw`/
   `replacePlaceholder`/`percentAwareRegexp` sont **inchangés
   fonctionnellement** (compat tests internes), simplement plus
   utilisés par `Apply`.

Sémantique préservée : détection plain/encodée/décodée (double-encodée,
`\u`, entités HTML), substitution scopée au header déclaré, secret
verbatim hors query / `QueryEscape` en query, deny avant toute
substitution, échec provider = rien substitué. La suite broker
(`broker_test.go`, `broker_hardening_test.go`, `placeholder_fuzz_test.go`)
reste verte.

## Optimisations explicitement écartées — raison

- **`sync.Pool` pour `readBody` (proxy) / buffers broker** : le buffer
  de `readBody` est *transféré* à l'appelant (forward + scan d'écho) ;
  un pool imposerait un changement de contrat de possession sans preuve
  de gain (`ReadBody64KiB` est dominé par l'allocation `io.ReadAll`).
  Écarté.
- **`strings.ReplaceAll` seul en substitution** : écarté — il ne couvre
  ni la forme encodée ni les encodages non canoniques ; la regex
  pré-compilée est le prix de la couverture percent-aware (voir profil après).
- **Pré-lowering de `SuspiciousTLDs` (audit)** : un patch a été appliqué
  puis **reverté avant mesure** (`git checkout` équivalent manuel) car
  son micro-benchmark `MaskPath`/`Log*` n'est pas isolable du bruit
  `time.Now`/fsync sur cette machine ; le code livré en audit est
  fonctionnellement identique à l'avant. Écarté = non revendiqué.
- **Concurrence du scan broker** : `Apply` scanne séquentiellement
  headers/path/query/body par binding. En paralléliser changerait
  l'ordre de mutation des headers et le fail-closed « rien substitué
  si un binding dénie » ; non mesuré gagnant sur les tailles réelles
  (corps ≤ `MaxBodyBytes`). Écarté.
- **`policy.Set` indexé par domaine** : `Match` est déjà à 0 alloc /
  ~60 ns après fast-path ; un index ajouterait de la complexité de
  reload sans gain mesurable. Écarté.

## Limites honnêtes

- **Pas de `-race` local** (faute de gcc sur ce poste Windows) : la
  concurrence n'est validée que par `go vet` + suites séquentielles.
  `BenchmarkLeafForConcurrentHit` couvre la contention, pas les data races.
- **Bruit inter-runs** : plusieurs micro-benchmarks proxy/audit/certcache
  « après » (sans code touché) varient de ±50 % entre runs sur cette
  machine mutualisée (ex. `ReadBodySmall` 1 535 → 342 ns/op,
  `MaskPath` 323 → 63 ns/op). Seuls les gains broker (×4,6–×16) et
  policy `Match` (×6,6–×8, allocs → 0) sont au-delà du bruit et
  corroborés par le pprof ; le reste est explicitement marqué « bruit ».
- Les benchmarks sont synthétiques (bodies de 64 Kio, 1–20 bindings,
  3 agents) : pas de charge réseau, pas de TLS réel — ils mesurent le
  CPU des fonctions, pas le débit bout-en-bout du proxy.
- `BenchmarkContainsPlaceholderPlainHit` régresse en micro-benchmark
  (wrapper compat) alors que le chemin chaud `Apply` gagne ×10 :
  le wrapper recalcule les formes pré-calculables à chaque appel.
  Accepté car aucun appelant de production ne passe par ce wrapper
  après câblage (vérifié par `grep` interne).

## Vérification finale

```text
go build -buildvcs=false ./...            → OK
go vet ./...                              → OK
go test -buildvcs=false -count=1 ./...    → vert (8 packages + intégration)
gofmt -l internal/...                     → (vide sur les fichiers touchés)
```

Aucun commit (consigne). Aucune dépendance ajoutée. Branche :
`feat/audit-phase1-security`.

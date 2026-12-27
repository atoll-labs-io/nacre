# Stories — Nacre

Each story is a slice a user can actually use, described precisely enough that an agent builds it without asking. Its id, `s<number>-<short-slug>`, names every file the pipeline writes for it and its branch `story/<id>`.

**Complexity scale** — 1: simple create/read/update/delete · 2: a form, storage and a list · 3: business logic or several states · 4: third-party integration, payments or roles · 5: real time, migrations or external systems. A 4 names its main risk. A 5 is split before anyone plans it.

Source : `docs/brief.md` (approuvé le 21/10/2026) et l'ADR-0001. Premier jalon (« Wedge ») : s01 à s20, échéance du 25/10/2026 ; repli du brief si la date passe : s01 à s13 puis s20 sortent sans la validation, et s14 à s19 suivent sans date. Familles suivantes : s21 à s37.

Disposition supposée, à confirmer par `/po-architect` : un workspace cargo dont le `Cargo.toml` racine déclare `members = ["crates/*"]` et n'est plus modifié après s01 ; une crate par famille sous `crates/nacre-<famille>/`, chacune avec ses tests, son corpus et sa cible de fuzzing (`crates/nacre-<famille>/fuzz/`) ; la façade publiée `nacre-sig` (`crates/nacre-sig/`, importée sous `nacre`) réexporte chaque famille derrière sa feature. `Cargo.lock` n'est pas versionné (bibliothèque), pour que deux stories qui ajoutent chacune une crate ne se bloquent pas. Chaque format suit sa liste d'attaques connues dans `docs/security/attacks/<format>.md` : un cas invalide par attaque dans le corpus, et la feature ne sort que si toutes sont rejetées (brief, constat 4).

## s01-workspace-contract — Le workspace et le contrat commun signataire, horodatage, révocation, rapport
**As** développeur Rust **I want** un contrat commun à toutes les familles (signataire, autorité d'horodatage, source de révocation, rapport de validation) **so that** chaque famille se branche sur les mêmes types et que Patelle n'apprenne qu'une API.

- **Complexity**: 2
- **Depends on**: none
- **Surface**: `endpoint`
- **Owns**: `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `crates/nacre-core/`, `.github/workflows/ci.yml`

### Acceptance criteria
- [ ] `cargo test --workspace`, `cargo clippy --workspace --all-targets --all-features -- -D warnings` et `cargo fmt --check` passent, en local et dans `.github/workflows/ci.yml`.
- [ ] `nacre-core` expose les traits `Signer` (algorithme, chaîne de certificats, signature d'une empreinte), `TimestampAuthority` (empreinte → jeton DER) et `RevocationSource` (certificat → CRL ou réponse OCSP DER), synchrones et sans I/O.
- [ ] `nacre-core` expose `ValidationReport` : indication (`TOTAL_PASSED`, `TOTAL_FAILED`, `INDETERMINATE`), sous-indication et niveau atteint, avec les noms d'EN 319 102-1.
- [ ] Un signataire logiciel de test (P-256, derrière la feature `test-signer`, jamais par défaut) signe une empreinte, et un test de contrat vérifie la signature avec `p256`.
- [ ] La CI lance, pour chaque dossier `crates/*/fuzz/` présent, chaque cible de fuzzing pendant 60 secondes, sans qu'une story ultérieure ait à modifier le workflow.
- [ ] `nacre-core` porte `#![forbid(unsafe_code)]` ; `Cargo.lock` est listé dans `.gitignore`.

### Notes for the agent
Story contrat : s03, s06, s07, s09, s13 et toutes les familles en dépendent. Reprendre les traits `Signer` et `TimestampAuthority` déjà écrits dans Patelle, branche `story/s01-sign-decision` (`../patelle/lib/src/signer/`, `../patelle/lib/src/tsa/`), en les généralisant ; ne rien modifier dans Patelle. MSRV : stable moins deux versions (brief, Interface contract), fixée dans `rust-toolchain.toml` et `rust-version`. Le `Cargo.toml` racine n'est plus touché après cette story : chaque crate déclare ses propres dépendances. Primitives, DER et X.509 viennent de RustCrypto (`p256`, `rsa`, `sha2`, `der`, `x509-cert`, `spki`), jamais réécrits (ADR-0001).

## s02-conformance-harness — Le banc de conformité : DSS, PKI de test et TSA locale
**As** développeur de Nacre **I want** un banc rejouable qui soumet un fichier signé à DSS local et lit le niveau rendu, avec une PKI et une TSA de test **so that** chaque feature prouve son niveau exact, jamais la seule indication.

- **Complexity**: 4
- **Depends on**: s01-workspace-contract
- **Surface**: —
- **Owns**: `conformance/`, `crates/nacre-conformance/`, `.github/workflows/conformance.yml`

### Acceptance criteria
- [ ] `conformance/compose.yaml` lance DSS à une version figée, une TSA RFC 3161 locale et un répondeur OCSP ; un serveur HTTP sert la CRL de la PKI de test.
- [ ] `conformance/pki/` génère, par un script rejouable, une racine, une intermédiaire, un certificat signataire, un certificat de TSA, un certificat révoqué et la CRL correspondante, avec des clés de test publiées pour ce seul usage.
- [ ] `nacre-conformance` (crate `publish = false`) soumet un fichier à l'API REST de validation de DSS, avec des ancres données, et rend l'indication, la sous-indication et le niveau lus dans le rapport simple ; le rapport XML est conservé sous `target/conformance/`.
- [ ] Un test soumet à DSS un PDF signé de référence fourni avec le banc et vérifie le niveau exact rendu.
- [ ] `.github/workflows/conformance.yml` lance le banc et les tests marqués conformance ; les rapports XML sont publiés comme artefacts de la CI.

### Notes for the agent
Story contrat : s06, s08, s11, s12, s13 et la validation en dépendent. Risque principal : l'API REST et le format du rapport de DSS changent selon la version ; figer l'image et la version, et tester la lecture du rapport sur un rapport réel enregistré. Reprendre le conteneur DSS de Patelle (`../patelle/conformance/dss/`, ADR-0008 de Patelle). Documents de test fictifs uniquement ; jamais la démo en ligne de DSS (brief, Security & abuse). Le PDF de référence peut venir de DSS lui-même (sa propre fonction de signature avec la clé de test).

## s03-cms-signed-data — Signer et vérifier une enveloppe CMS SignedData
**As** développeur Rust **I want** produire une enveloppe CMS SignedData détachée avec un `Signer`, et la relire et la vérifier **so that** PAdES, CAdES et l'horodatage reposent sur une seule implémentation CMS.

- **Complexity**: 3
- **Depends on**: s01-workspace-contract
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-cms/`, `docs/security/attacks/cms.md`

### Acceptance criteria
- [ ] Une empreinte et un `Signer` donnent un `SignedData` détaché DER (RFC 5652) avec les attributs signés `content-type`, `message-digest` et `signing-certificate-v2` ; `openssl cms -verify -binary -content <fichier>` l'accepte.
- [ ] Un profil peut interdire un attribut : avec le profil PAdES, `signing-time` n'est jamais écrit.
- [ ] Relire un `SignedData` DER produit par OpenSSL, puis vérifier sa signature, réussit ; changer un octet du contenu ou des attributs signés fait échouer la vérification.
- [ ] Une entrée DER hostile (tronquée, longueurs fausses, imbrication profonde) rend une erreur, jamais un panic ; une cible de fuzzing `crates/nacre-cms/fuzz/` existe.
- [ ] `docs/security/attacks/cms.md` liste les attaques connues (confusion d'algorithme, attributs signés absents ou dupliqués, `message-digest` incohérent, `SignerIdentifier` qui ne désigne pas le certificat), chacune avec son cas rejeté dans le corpus.

### Notes for the agent
Nacre écrit le modèle SignedData (ADR-0001) : ne pas utiliser la crate `cms` de RustCrypto, mais `der`, `x509-cert` et `spki` pour l'encodage et les certificats. Les attributs signés sont encodés en DER `SET OF` trié : c'est cet encodage qui est signé, pas celui du `[0] IMPLICIT`. Prévoir l'ajout ultérieur d'attributs non signés (s08 y range le jeton d'horodatage) sans re-signer.

## s04-pdf-read — Lire la structure d'un PDF réel ou le refuser clairement
**As** développeur Rust **I want** ouvrir un PDF et en lister les révisions et les champs de signature **so that** PAdES s'appuie sur un lecteur qui comprend les PDF réels ou les refuse avec une erreur claire.

- **Complexity**: 3
- **Depends on**: s01-workspace-contract
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pdf/`

### Acceptance criteria
- [ ] Un PDF ouvert donne la liste de ses révisions (décalage de fin de chaque `%%EOF`), son trailer, son catalogue et ses champs de signature AcroForm.
- [ ] Les tables xref classiques, les flux xref, les flux d'objets et les xref hybrides sont lus ; le corpus `crates/nacre-pdf/tests/corpus/` contient des PDF produits par Word, LibreOffice, l'impression de Chrome et de Firefox, un PDF/A, un formulaire et un PDF déjà signé par un tiers, tous lus.
- [ ] Un PDF à xref cassée, à révision corrompue ou à objet introuvable rend une erreur qui nomme le défaut ; Nacre ne répare jamais un PDF.
- [ ] Une entrée hostile (boucles de références, flux de longueur fausse, imbrication profonde, PDF de plus de 50 Mo) rend une erreur bornée en temps et en mémoire, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Spike du brief, fait dans la recherche de cette story : rassembler le corpus réel avant d'écrire le lecteur et consigner ce qu'il contient. Nacre écrit le lecteur au minimum que PAdES exige (ADR-0001) : pas de rendu, pas d'extraction de texte, pas d'édition de contenu. Décompression des flux : `FlateDecode` seulement, par une crate existante (`miniz_oxide`) ; tout autre filtre sur un flux xref ou un flux d'objets est refusé. Refuser plutôt que réparer est un non-goal du brief : signer un PDF réparé, c'est signer autre chose que ce que l'auteur a vu.

## s05-pdf-revision — Ajouter une révision incrémentale avec un emplacement de signature
**As** développeur Rust **I want** ajouter à un PDF une révision incrémentale qui porte un champ de signature, un `/Contents` réservé et son `/ByteRange` **so that** la signature couvre tout le fichier sans toucher un octet existant.

- **Complexity**: 3
- **Depends on**: s04-pdf-read
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pdf/`

### Acceptance criteria
- [ ] Ajouter une révision à chaque PDF du corpus de s04 laisse les octets d'origine identiques, en préfixe du nouveau fichier.
- [ ] La révision ajoute un champ de signature invisible, son dictionnaire `/Sig` (`/Filter /Adobe.PPKLite`, `/SubFilter` au choix de l'appelant), un `/Contents` réservé à la taille demandée et un `/ByteRange` qui couvre tout le fichier sauf `/Contents`.
- [ ] L'API rend les plages à hacher, puis accepte la signature DER et l'écrit dans `/Contents` ; une signature plus grande que l'emplacement rend une erreur, sans fichier tronqué.
- [ ] La révision ajoutée suit le format xref du fichier d'origine (table ou flux) ; s04 relit le résultat sans erreur, et le PDF s'ouvre dans `qpdf --check` sans avertissement.
- [ ] Une révision sans signature (pour le `/DSS` de s11) s'ajoute par la même API.

### Notes for the agent
Le `/ByteRange` est écrit avant que la longueur finale ne soit connue : réserver des chiffres de largeur fixe et les remplir ensuite. Un PDF certifié (DocMDP) dont les permissions interdisent une nouvelle signature est refusé avec une erreur claire. Le `/Contents` est en hexadécimal, complété par des zéros.

## s06-pades-bb — Signer un PDF au niveau PAdES-BASELINE-B
**As** développeur Rust (Patelle d'abord) **I want** signer un PDF en PAdES baseline B-B avec un `Signer` **so that** DSS le déclare `PAdES-BASELINE-B`, sans les écarts d'`ades-rs`.

- **Complexity**: 3
- **Depends on**: s02-conformance-harness, s03-cms-signed-data, s05-pdf-revision
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pades/`

### Acceptance criteria
- [ ] `sign` d'un PDF avec le signataire de test et la PKI de s02 rend un PDF que DSS déclare `TOTAL_PASSED` au niveau `PAdES-BASELINE-B`.
- [ ] Le `/SubFilter` est `ETSI.CAdES.detached` ; le CMS porte `signing-certificate-v2` et jamais `signing-time` ; l'heure de signature va dans `/M` du dictionnaire `/Sig`.
- [ ] Un PDF déjà signé reçoit une seconde signature dans une nouvelle révision, et DSS déclare les deux signatures `PAdES-BASELINE-B`.
- [ ] Les octets du PDF d'origine sont intacts en préfixe du résultat.
- [ ] La taille réservée pour `/Contents` suffit au niveau B-B ; elle est calculée, et non une constante arbitraire.

### Notes for the agent
Les écarts d'`ades-rs` à ne pas reproduire sont dans le brief (« Problem & evidence ») et dans l'ADR-0011 de Patelle : `signing-time` interdit par ETSI EN 319 142-1 (tableau 1), données de révocation rangées dans le CMS au lieu du `/DSS`. Prévoir dès maintenant la réserve de place que demandera l'horodatage de s08.

## s07-tsp-client — Obtenir et vérifier un jeton d'horodatage RFC 3161
**As** développeur Rust **I want** demander un jeton à une TSA et le vérifier **so that** les niveaux T, LT et LTA s'appuient sur un horodatage contrôlé.

- **Complexity**: 4
- **Depends on**: s02-conformance-harness, s03-cms-signed-data
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-tsp/`, `docs/security/attacks/tsp.md`

### Acceptance criteria
- [ ] Une empreinte donne une `TimeStampReq` DER (RFC 3161) avec un nonce et `certReq` ; la `TimeStampResp` est lue et son `TSTInfo` vérifié : empreinte identique, nonce identique, statut accordé, signature valide.
- [ ] Une réponse dont l'empreinte, le nonce ou la signature diffèrent est rejetée, chacune avec sa propre erreur.
- [ ] Sous la feature `http`, une implémentation de `TimestampAuthority` appelle une TSA par HTTP (`application/timestamp-query`) ; contre la TSA locale de s02, elle rend un jeton vérifié.
- [ ] Sans la feature `http`, la crate compile sans aucune dépendance réseau (`cargo tree` le montre).
- [ ] Une réponse hostile rend une erreur, jamais un panic ; une cible de fuzzing existe ; `docs/security/attacks/tsp.md` liste les attaques connues (rejeu sans nonce, jeton d'une autre empreinte, certificat de TSA sans `id-kp-timeStamping`), chacune avec son cas rejeté.

### Notes for the agent
Risque principal : les TSA réelles divergent (statuts, `certReq` ignoré, chaînes incomplètes). Garder un enregistrement de réponse de la TSA locale et d'au moins une TSA publique (FreeTSA, DigiCert) comme fixture, et ne jamais appeler une TSA publique depuis la CI. Le jeton est un `SignedData` : le lire avec `nacre-cms` (s03). Client HTTP bloquant de la feature `http` : `ureq` par défaut, à confirmer à `/po-architect`. Seule l'empreinte part vers la TSA, jamais le document.

## s08-pades-bt — Monter une signature PAdES au niveau B-T
**As** développeur Rust (Patelle d'abord) **I want** que la signature porte un horodatage de signature **so that** DSS la déclare `PAdES-BASELINE-T` et que sa date soit prouvée.

- **Complexity**: 2
- **Depends on**: s06-pades-bb, s07-tsp-client
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pades/`

### Acceptance criteria
- [ ] `sign_at_level(…, Level::T { tsa })` avec la TSA locale de s02 rend un PDF que DSS déclare `TOTAL_PASSED` au niveau `PAdES-BASELINE-T`.
- [ ] Le jeton est rangé dans l'attribut non signé `signature-time-stamp` du `SignerInfo`, et porte sur la valeur de signature.
- [ ] Une TSA injoignable ou une réponse refusée fait échouer la signature avec une erreur qui désigne la TSA comme cause (le trait `TimestampAuthority` ne porte ni nom ni adresse) ; aucun PDF partiel n'est rendu.
- [ ] La taille réservée pour `/Contents` couvre tout jeton jusqu'à une borne déclarée (16 384 octets DER) ; un jeton plus grand rend une erreur claire qui donne les deux tailles.

### Notes for the agent
L'appel à la TSA passe par le trait `TimestampAuthority` (s01) : les tests unitaires injectent une fausse TSA, les tests de conformité la TSA locale.

## s09-revocation-crl — Récupérer et lire une CRL
**As** développeur Rust **I want** obtenir la CRL d'un certificat et savoir s'il y figure **so that** B-LT embarque les données de révocation et que la validation puisse les juger.

- **Complexity**: 3
- **Depends on**: s02-conformance-harness
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-revocation/`, `docs/security/attacks/revocation.md`

### Acceptance criteria
- [ ] Une CRL DER est lue : émetteur, `thisUpdate`, `nextUpdate`, numéros révoqués avec date et motif ; sa signature est vérifiée avec le certificat de l'émetteur.
- [ ] Sous la feature `http`, `RevocationSource` télécharge la CRL depuis le point de distribution du certificat ; contre la PKI de s02, le certificat révoqué y figure, le certificat signataire non.
- [ ] Une CRL d'un autre émetteur, à signature invalide ou périmée (`nextUpdate` passé à la date de contrôle) est signalée comme telle, sans être prise pour une réponse « non révoqué ».
- [ ] Une CRL hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
X.509 et l'encodage DER restent à RustCrypto (`x509-cert` lit déjà la structure `CertificateList`) ; Nacre écrit la logique de récupération et de jugement. La date de contrôle est un paramètre, jamais l'horloge système en dur : la validation de s17 juge à la date prouvée par un horodatage.

## s10-revocation-ocsp — Interroger un répondeur OCSP
**As** développeur Rust **I want** obtenir une réponse OCSP signée pour un certificat **so that** B-LT et la validation acceptent aussi les PKI qui ne publient que de l'OCSP.

- **Complexity**: 3
- **Depends on**: s09-revocation-crl
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-revocation/`, `docs/security/attacks/revocation.md`

### Acceptance criteria
- [ ] Une `OCSPRequest` DER (RFC 6960) est construite pour un certificat et son émetteur, avec un nonce ; la `BasicOCSPResponse` est lue et sa signature vérifiée, que le répondeur soit l'autorité elle-même ou un répondeur délégué (`id-kp-OCSPSigning`).
- [ ] Contre le répondeur de s02, le certificat révoqué rend `revoked` avec sa date, le certificat signataire `good`.
- [ ] Une réponse d'un répondeur non autorisé, à nonce différent ou dont `thisUpdate` sort de la tolérance est rejetée, chacune avec sa propre erreur.
- [ ] Une réponse hostile rend une erreur, jamais un panic ; une cible de fuzzing existe ; les attaques OCSP connues sont ajoutées à `docs/security/attacks/revocation.md`.

### Notes for the agent
Même trait `RevocationSource` que s09 : l'appelant choisit OCSP, CRL, ou OCSP puis CRL en repli. Les structures OCSP sont absentes de RustCrypto sous une forme stable : les écrire sur `der` dans cette crate.

## s11-pades-blt — Monter une signature PAdES au niveau B-LT avec le dictionnaire /DSS
**As** développeur Rust (Patelle d'abord) **I want** que le PDF embarque les certificats et les données de révocation de la signature et de sa TSA dans `/DSS` **so that** DSS le déclare `PAdES-BASELINE-LT` et qu'il se vérifie sans réseau.

- **Complexity**: 3
- **Depends on**: s08-pades-bt, s10-revocation-ocsp
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pades/`

### Acceptance criteria
- [ ] `sign_at_level(…, Level::LT { tsa, revocation, issuers })`, où `issuers` fournit les émetteurs absents des chaînes (en général l'ancre de confiance), ajoute après la signature une révision qui porte `/DSS` avec `/Certs`, `/CRLs` et `/OCSPs` ; DSS la déclare `TOTAL_PASSED` au niveau `PAdES-BASELINE-LT`.
- [ ] `/DSS` couvre la chaîne du signataire et celle de la TSA, chacune avec sa donnée de révocation ; une entrée `/VRI` par signature est écrite.
- [ ] Rien n'est ajouté dans le CMS : les données de révocation ne vivent que dans `/DSS`.
- [ ] Un certificat dont la révocation ne peut être obtenue fait échouer le passage au niveau LT avec une erreur qui le nomme ; la signature B-T reste rendue à l'appelant.

### Notes for the agent
C'est l'écart principal d'`ades-rs` : son « B-LT » rangeait la révocation dans le CMS (brief, « Problem & evidence »). Les sources passent par `RevocationSource`, jamais par un appel réseau direct.

## s12-pades-blta — Monter une signature PAdES au niveau B-LTA et l'étendre plus tard
**As** développeur Rust (Patelle d'abord) **I want** ajouter un horodatage de document après `/DSS`, puis pouvoir en ajouter un nouveau plus tard **so that** DSS déclare le PDF `PAdES-BASELINE-LTA` et que sa preuve survive à l'expiration des certificats.

- **Complexity**: 3
- **Depends on**: s11-pades-blt
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pades/`, `conformance/pki/`, `conformance/check.sh`, `conformance/README.md`

### Acceptance criteria
- [ ] `sign_at_level(…, Level::LTA { … })` ajoute une révision `/DocTimeStamp` (`/SubFilter /ETSI.RFC3161`) après `/DSS` ; DSS déclare le PDF `TOTAL_PASSED` au niveau `PAdES-BASELINE-LTA`.
- [ ] `extend` sur un PDF déjà LTA ajoute un `/DSS` mis à jour (révocation de la TSA précédente), puis un nouvel horodatage de document ; DSS déclare toujours `PAdES-BASELINE-LTA`.
- [ ] `extend` ne décide jamais quand il doit être appelé : c'est à l'appelant (brief, Domain model).
- [ ] Les octets de chaque révision précédente sont intacts en préfixe du résultat.
- [ ] Un PDF signé au niveau LTA avec deux TSA distinctes (une pour la signature, une pour le document) est accepté par DSS.

### Notes for the agent
Patelle exige deux TSA distinctes (son s02) : l'API laisse l'appelant choisir la TSA de chaque horodatage. La révision `/DocTimeStamp` reprend l'emplacement de signature de s05 avec un jeton RFC 3161 comme contenu.

## s13-pkcs11-signer — Signer avec une clé matérielle par PKCS#11
**As** développeur Rust (Patelle d'abord) **I want** un `Signer` qui signe avec une clé restée sur un jeton PKCS#11 (YubiKey, carte, HSM) **so that** la clé privée ne quitte jamais le matériel.

- **Complexity**: 4
- **Depends on**: s06-pades-bb
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pkcs11/`

### Acceptance criteria
- [ ] Un `Signer` PKCS#11 ouvre une session sur un module donné, se connecte avec un PIN, trouve la clé et son certificat par libellé ou identifiant, et signe une empreinte en ECDSA P-256 (signature brute `r||s` convertie en DER) et en RSA PKCS#1 v1.5.
- [ ] Dans la CI, un PDF signé par une clé SoftHSM est déclaré `PAdES-BASELINE-B` par DSS.
- [ ] Un PIN faux rend une erreur qui donne l'état exposé par le jeton (peu d'essais restants, dernier essai, verrouillé) ; aucun panic, aucune signature.
- [ ] Le PIN est effacé de la mémoire après usage (`zeroize`) et n'apparaît dans aucun message d'erreur ni journal.
- [ ] Un essai manuel sur une YubiKey réelle (emplacement PIV 9c, `libykcs11`) est consigné dans `crates/nacre-pkcs11/MANUAL.md`, avec le rapport de DSS.

### Notes for the agent
Risque principal : les modules PKCS#11 réels divergent (`ykcs11` et OpenSC n'exposent pas les mêmes mécanismes ni les mêmes compteurs de PIN). Spike du brief « YubiKey PIV par PKCS#11 en ECDSA P-256 » : le faire dans la recherche, sur la vraie clé. Liaison PKCS#11 par `cryptoki`, la seule exception à `forbid(unsafe_code)` (brief, Security & abuse). Reprendre les tests SoftHSM de Patelle (`story/s01-sign-decision`). Les tests automatiques n'utilisent jamais la vraie YubiKey, pour ne pas user son compteur de PIN.

## s14-validate-integrity — Valider l'intégrité cryptographique d'une signature PAdES
**As** développeur Rust (Patelle d'abord) **I want** vérifier qu'une signature PAdES couvre bien le document et qu'elle est cryptographiquement valide **so that** aucune signature falsifiée ne passe pour valide.

- **Complexity**: 3
- **Depends on**: s06-pades-bb
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `docs/security/attacks/pades.md`

### Acceptance criteria
- [ ] `validate` d'un PDF signé en s06 rend un `ValidationReport` par signature, avec l'empreinte et la signature vérifiées.
- [ ] Un `/ByteRange` qui ne couvre pas tout le fichier sauf `/Contents`, qui se chevauche ou qui pointe hors du fichier rend `TOTAL_FAILED`, avec la sous-indication d'EN 319 102-1.
- [ ] Les attaques USF (signature vide, `/Contents` nul, `/ByteRange` absent ou incohérent), SWA (déplacement du `/ByteRange` pour envelopper un autre contenu) et ISA (révision ajoutée qui réécrit le contenu signé) du corpus `crates/nacre-validate/tests/corpus/attacks/` sont toutes rejetées.
- [ ] `docs/security/attacks/pades.md` liste toutes les attaques publiées contre les PDF signés (Mladenov et al. 2019–2021), chacune avec son cas du corpus et la story qui la rejette.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Les attaques et leurs fichiers d'exemple sont publiés (pdf-insecurity.org) ; n'utiliser que des PDF fictifs reconstruits avec la PKI de s02. Cette story ne juge ni la chaîne ni la révocation ni le niveau (s16 à s18) : sans chaîne jugée, l'indication finale reste `INDETERMINATE`, jamais `TOTAL_PASSED`.

## s15-validate-revisions — Juger chaque révision ajoutée après une signature
**As** développeur Rust (Patelle d'abord) **I want** que la validation signale et qualifie chaque révision postérieure à une signature **so that** les shadow attacks et les attaques sur les PDF certifiés soient détectées.

- **Complexity**: 4
- **Depends on**: s14-validate-integrity
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `docs/security/attacks/pades.md`

### Acceptance criteria
- [ ] Chaque révision postérieure à une signature est listée dans le rapport et qualifiée : autorisée (`/DSS`, horodatage de document, nouvelle signature, remplissage de champ permis par DocMDP) ou non autorisée, avec les objets qu'elle change.
- [ ] Les shadow attacks hide, replace et hide-and-replace du corpus sont toutes détectées : la signature est rendue `TOTAL_FAILED` ou `INDETERMINATE`, jamais `TOTAL_PASSED`.
- [ ] Les attaques EAA (*evil annotation attack*) et SSA (*sneaky signature attack*) sur les PDF certifiés du corpus sont toutes détectées.
- [ ] Une signature B-LTA de s12, qui ajoute `/DSS` et `/DocTimeStamp` après la signature, n'est pas signalée comme altérée.

### Notes for the agent
Risque principal : distinguer une révision légitime d'une révision malveillante. Les règles DocMDP (P=1, 2, 3) et FieldMDP décident de ce qui est permis ; toute révision qui touche un objet de contenu (page, flux, annotation non permise) est non autorisée. Comparer les objets de chaque révision avec ceux de la précédente, jamais le rendu : Nacre ne rend pas les PDF.

## s16-validate-chain — Construire et juger la chaîne de certificats vers une ancre déclarée
**As** développeur Rust (Patelle d'abord) **I want** que la validation construise la chaîne du signataire jusqu'à une ancre de confiance que je fournis **so that** une signature n'est « valide » que rattachée à une racine explicitement acceptée.

- **Complexity**: 3
- **Depends on**: s15-validate-revisions, s40-validate-ssa-by-effect
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `docs/security/attacks/cms.md`, `docs/security/attacks/pades.md`

### Acceptance criteria
- [ ] Avec la racine de la PKI de s02 comme ancre, la chaîne du signataire de s06 est construite, depuis les certificats du CMS et de `/DSS`, et jugée valide.
- [ ] Sans ancre fournie, `validate` rend `INDETERMINATE` avec `NO_CERTIFICATE_CHAIN_FOUND`, jamais `TOTAL_PASSED` (brief, constat 5).
- [ ] Un certificat expiré à la date de contrôle, un usage de clé incompatible avec la signature (`digitalSignature` ou `nonRepudiation` absent) ou une contrainte de base violée rend la sous-indication d'EN 319 102-1 correspondante.
- [ ] La construction et le jugement de chaîne sont exposés par une API publique de `nacre-validate`, réutilisable par CAdES, XAdES et JAdES sans dépendre de PDF.

### Notes for the agent
Validation de chemin RFC 5280 écrite par Nacre sur les certificats de `x509-cert` (ADR-0001 : X.509 reste à RustCrypto pour le modèle et l'encodage, pas pour le jugement). La date de contrôle est un paramètre ; s17 la remplace par la date prouvée.

## s17-validate-revocation — Juger la révocation à la date prouvée par l'horodatage
**As** développeur Rust (Patelle d'abord) **I want** que la validation juge la révocation du signataire à la date prouvée par l'horodatage, avec les données de `/DSS` ou de `RevocationSource` **so that** une signature faite avant une révocation reste valide et une signature faite après soit refusée.

- **Complexity**: 4
- **Depends on**: s16-validate-chain, s12-pades-blta
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`

### Acceptance criteria
- [ ] Une signature B-T faite avant la révocation du certificat, avec une CRL postérieure à la révocation, reste valide ; une signature dont l'horodatage est postérieur à la révocation rend `INDETERMINATE` avec `REVOKED_NO_POE`.
- [ ] Sans horodatage (B-B), la révocation est jugée à la date de contrôle, et un certificat révoqué depuis rend `INDETERMINATE` (`REVOKED_NO_POE`).
- [ ] Les données de `/DSS` suffisent, sans réseau, pour juger un PDF B-LT ou B-LTA de s11 et s12 ; sans données et sans `RevocationSource`, l'indication est `INDETERMINATE` (`CERTIFICATE_CHAIN_GENERAL_FAILURE`).
- [ ] La chaîne de la TSA est jugée comme celle du signataire.
- [ ] Ces cas sont confrontés à DSS par le banc de s02, et DSS rend la même indication et la même sous-indication.

### Notes for the agent
Risque principal : la logique de preuve d'existence (POE) d'EN 319 102-1, où DSS a ses interprétations. Spike du brief (constat 6), fait dans la recherche : confronter le rapport détaillé de DSS aux blocs de la norme sur une dizaine de cas limites et consigner, pour chaque divergence, si Nacre suit la norme ou DSS.

## s18-validate-level — Rendre le niveau AdES exact atteint, identique à DSS
**As** développeur Rust (Patelle d'abord) **I want** que la validation rende le niveau PAdES baseline atteint, et sous `ValidationPolicy::dss()` le verdict exact de DSS **so that** Patelle juge ses décisions sans DSS, et que la campagne du brief prouve l'identité avec DSS.

- **Complexity**: 5
- **Depends on**: s46-dss-parity-3
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `crates/nacre-revocation/`, `conformance/campaign/`, `docs/security/attacks/`, `docs/decisions/0030-issuer-of-revoked-data-switch-and-archive-cutoff.md`

### Acceptance criteria
- [ ] Les PDF de s06, s08, s11 et s12 sont rendus `PAdES-BASELINE-B`, `-T`, `-LT` et `-LTA`, chacun avec `TOTAL_PASSED`, sous les deux politiques.
- [ ] Le niveau est structurel, comme DSS 6.5.1 le calcule (ADR-0025) : forme lue sur `/SubFilter` ; `PAdES-BES` pour un attribut `signing-time` ou un `/M` absent ; aucun niveau sans attribut ESS `signingCertificate` ni `signingCertificateV2` ; T pour tout horodatage de signature ou de document postérieur ; LT quand le `/DSS` couvre d'une donnée de révocation valide chaque certificat non auto-signé des chaînes du signataire, des TSA des horodatages de signature et, selon leur place, des TSA des horodatages de document ; LTA pour un horodatage de document qui suit ce `/DSS`. Des données de révocation dans le CMS laissent `PAdES-BASELINE-B`, comme DSS.
- [ ] Un horodatage de document valide compte comme preuve d'existence pour `best_signature_time`, comme l'horodatage de signature ; un horodatage invalide ne prouve rien, mais ne change pas le niveau structurel.
- [ ] `conformance/campaign/` lance la campagne du brief sous `ValidationPolicy::dss()` : sur tout le corpus, valide et invalide, attaques comprises, sans exclusion (corpus de `nacre-validate`, corpus hostile et fichiers réels de `nacre-pdf`, `conformance/corpus/` une fois s19 livrée, cas forgés sur le banc), le verdict de `validate` (indication, sous-indication, niveau, et nombre de signatures listées) est identique à celui de DSS dans 100 % des cas ; un seul écart fait échouer la campagne.
- [ ] La même campagne sous `ValidationPolicy::strict()` liste chaque cas où le verdict diffère de DSS avec la règle stricte qui l'explique ; un écart qu'aucune règle stricte n'explique fait échouer la campagne.
- [ ] Les rapports XML de DSS de chaque campagne sont conservés comme preuve.

### Notes for the agent
La recherche et le plan d'un premier passage (avant s41) ont montré que DSS calcule le niveau sur la seule structure du fichier : la personne a choisi de le suivre (ADR-0025, option A, 2026-10-23). Les divergences relevées alors (révisions refusées par s15 et s40, règles s16, fraîcheur s17, USF, `isa-no-xref`, `chain-malformed-extension`, `/M` hors validité, certificat hors période) sont prises en charge par s41, s43, s45 et s46 ; un `startxref` décalé de plus qu'un blanc relève de s47 et la campagne n'en forge pas avant ; s18 les vérifie et règle celles que son cinquième spike a encore trouvées : `certificateHold` rendu `TRY_LATER` comme DSS sous les deux préréglages, et deux interrupteurs choisis par la personne le 2026-10-24, `judge_anchor_delegated_responder` (13e) et `refuse_critical_ocsp_extensions` (14e), actifs sous `strict()`. Risque principal : une branche de la règle de niveau de DSS que le spike n'a pas vue (`signingCertificate` v1, EPES, répondeur OCSP, ancre non auto-signée).

## s19-foreign-corpus — Confronter la validation à des signatures produites par d'autres outils
**As** développeur de Nacre **I want** que le corpus de la campagne contienne des signatures produites par d'autres outils que Nacre **so that** l'accord avec DSS ne se limite pas aux angles morts de Nacre.

- **Complexity**: 2
- **Depends on**: s18-validate-level, s49-dss-parity-4
- **Surface**: `endpoint`
- **Owns**: `conformance/corpus/foreign/`

### Acceptance criteria
- [ ] Le corpus contient des PDF signés par DSS, par pyHanko et par Adobe Acrobat, à chaque niveau baseline qu'ils savent produire, et des PDF signés publics dont la licence permet la redistribution et qui ne portent aucune donnée personnelle, chacun avec sa source notée.
- [ ] La campagne de s18 passe sur ce corpus enrichi : verdict identique à DSS dans 100 % des cas.
- [ ] Chaque fichier ajouté est fictif ou public ; aucune donnée personnelle (brief, Security & abuse).

### Notes for the agent
Données personnelles (décision de la personne, 2026-10-26) : 20 des 30 fichiers publics de DSS retenus portent le nom d'une personne réelle dans leur partie signée. Ils ne servent qu'en local, jamais committés, pour comprendre un écart ; un cas fictif de même forme, forgé sur le banc, entre dans le corpus et la campagne à leur place. Seuls les fichiers sans nom réel sont committés tels quels. Le spike du 2026-10-25 a trouvé 17 écarts sur 30 fichiers publics de DSS : s48 et s49 les corrigent avant que s19 ne livre ses fichiers. Les fichiers signés sur le banc ne passent entièrement que sur le démarrage qui les a signés (clés régénérées à chaque démarrage). Brief, constat 5 du pré-mortem. Les signatures pyHanko et DSS se produisent avec la PKI de s02 ; Acrobat demande un essai manuel, consigné comme la source du fichier. Un écart trouvé ici est un défaut de `validate`, à signaler par le `Issue tracker`, pas à masquer en retirant le fichier.

## s20-nacre-sig-milestone — Publier la façade nacre-sig du premier jalon
**As** développeur Rust (Patelle d'abord) **I want** ajouter la seule dépendance `nacre-sig` et n'activer que les features dont j'ai besoin **so that** Patelle signe et valide jusqu'à B-LTA par une API unique, sans compiler le reste.

- **Complexity**: 2
- **Depends on**: s13-pkcs11-signer, s19-foreign-corpus, s44-feature-matrix
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-sig/`, `README.md`, `CHANGELOG.md`

### Acceptance criteria
- [ ] `nacre-sig` (importée sous `nacre`) expose les features `cms`, `pades`, `tsp`, `validate`, `pkcs11` et `http`, aucune par défaut ; avec seulement `pades`, `cargo tree` ne montre ni `nacre-validate`, ni `nacre-pkcs11`, ni une dépendance réseau.
- [ ] La matrice de s44 couvre `nacre-sig` : chaque combinaison de ses features compile, passe ses tests et n'expose que les modules de ses features ; un test par feature vérifie qu'un module d'une feature inactive est absent.
- [ ] Un exemple documenté (`examples/sign_blta.rs`) signe un PDF jusqu'à B-LTA avec un `Signer` PKCS#11 et la feature `http`, puis le valide ; il tourne dans la CI contre SoftHSM et le banc de s02.
- [ ] `cargo publish --dry-run -p nacre-sig` passe ; la publication reste faite par un humain (brief, Operations).
- [ ] Le `README.md` décrit les features, les licences MIT OR Apache-2.0, et avertit que `validate` n'a pas été relu par un tiers et ne doit pas servir de seule preuve hors d'atoll avant un audit externe (brief, constat 7).
- [ ] `CHANGELOG.md` ouvre la version 0.1.0.

### Notes for the agent
La bascule de Patelle sur Nacre (critère 3 du « Success metric ») se fait dans le dépôt de Patelle, pas ici : cette story livre ce que Patelle consomme. Les familles des stories s21 à s36 rejoignent la façade en s37.

## s21-cades-bb-bt — Signer et valider en CAdES baseline B-B et B-T
**As** développeur Rust **I want** signer un fichier quelconque en CAdES détaché, horodaté **so that** les documents qui ne sont pas des PDF aient aussi une signature avancée, déclarée `CAdES-BASELINE-T` par DSS.

- **Complexity**: 3
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-cades/`, `docs/security/attacks/cades.md`

### Acceptance criteria
- [ ] Un fichier et un `Signer` donnent une signature CAdES détachée (`.p7s`) que DSS déclare `TOTAL_PASSED` au niveau `CAdES-BASELINE-B`, puis `-T` avec un horodatage de signature.
- [ ] La signature CAdES porte `signing-time` et `signing-certificate-v2`, comme EN 319 122-1 l'exige, à l'inverse de PAdES.
- [ ] La validation de Nacre rend le même niveau et la même indication que DSS, intégrité, chaîne (s16) et révocation (s17) comprises.
- [ ] `docs/security/attacks/cades.md` liste les attaques connues, chacune avec son cas rejeté.

### Notes for the agent
Réutiliser `nacre-cms`, `nacre-tsp` et l'API publique de chaîne et de révocation de `nacre-validate` ; ne rien copier. Le jugement du niveau CAdES vit dans cette crate.

## s22-cades-blt-blta — Monter une signature CAdES aux niveaux B-LT et B-LTA
**As** développeur Rust **I want** qu'une signature CAdES embarque ses données de validation et un horodatage d'archive **so that** DSS la déclare `CAdES-BASELINE-LTA`.

- **Complexity**: 4
- **Depends on**: s21-cades-bb-bt
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-cades/`

### Acceptance criteria
- [ ] Une signature B-T reçoit les certificats et les révocations de sa chaîne et de celle de sa TSA ; DSS la déclare `CAdES-BASELINE-LT`.
- [ ] Un `archive-time-stamp-v3` avec son `ats-hash-index-v3` monte la signature à `CAdES-BASELINE-LTA` dans DSS ; un second horodatage d'archive s'ajoute plus tard sans casser le premier.
- [ ] La validation de Nacre rend le même niveau que DSS.

### Notes for the agent
Risque principal : le calcul de l'`ats-hash-index-v3` (EN 319 122-1, §5.5.3), où le moindre écart d'ordre ou d'encodage casse l'horodatage d'archive ; confronter chaque étape à DSS.

## s23-asic-cades — Empaqueter des fichiers signés en conteneur ASiC (CAdES)
**As** développeur Rust **I want** signer un ou plusieurs fichiers dans un conteneur ASiC-S ou ASiC-E avec une signature CAdES **so that** des lots de documents voyagent avec leur signature, déclarés valides par DSS.

- **Complexity**: 3
- **Depends on**: s22-cades-blt-blta
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-asic/`, `docs/security/attacks/asic.md`

### Acceptance criteria
- [ ] Un fichier donne un ASiC-S (`mimetype` en premier et non compressé, `META-INF/signature.p7s`) que DSS déclare `TOTAL_PASSED` au niveau CAdES demandé.
- [ ] Plusieurs fichiers donnent un ASiC-E avec `META-INF/ASiCManifest.xml` signé ; DSS le déclare valide.
- [ ] Un fichier ajouté, retiré ou modifié dans le conteneur fait échouer la validation de Nacre comme celle de DSS.
- [ ] Une archive hostile (traversée de chemin `../`, bombe de décompression, entrées en double) rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Le ZIP est un format de conteneur, pas un format de signature : sa lecture passe par une crate existante (`zip`), à confirmer à `/po-architect`. Le manifeste ASiC-E est un XML simple, écrit ici sans dépendre de XML-DSig (s24).

## s24-xmldsig — Signer et vérifier en XML-DSig avec canonicalisation
**As** développeur Rust **I want** signer et vérifier un document XML en XML-DSig, avec canonicalisation **so that** XAdES, les factures électroniques et les listes de confiance reposent sur une implémentation XML-DSig de Nacre.

- **Complexity**: 4
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-xml/`, `docs/security/attacks/xml.md`

### Acceptance criteria
- [ ] Les canonicalisations C14N 1.0, C14N 1.1 et Exclusive C14N donnent, sur les vecteurs de test du W3C, la sortie attendue à l'octet près.
- [ ] Une signature enveloppée, enveloppante ou détachée, produite par Nacre, est vérifiée par `xmlsec1` ; une signature de `xmlsec1` est vérifiée par Nacre.
- [ ] Les attaques XML connues (signature wrapping, références par ID ambiguës, entités externes XXE, expansion d'entités, transformations XSLT ou XPath arbitraires) du corpus sont toutes rejetées et listées dans `docs/security/attacks/xml.md`.
- [ ] Seules les transformations d'une liste fermée sont acceptées ; toute autre rend une erreur.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Risque principal : la canonicalisation et le signature wrapping, deux sources classiques de faux « valide ». La lecture XML elle-même (l'équivalent de DER pour CMS) passe par une crate existante sans résolution d'entités externes ; Nacre écrit C14N et XML-DSig (ADR-0001). Choix de la crate à confirmer à `/po-architect`.

## s25-xades-bb-bt — Signer et valider en XAdES baseline B-B et B-T
**As** développeur Rust **I want** signer un document XML en XAdES, horodaté **so that** DSS le déclare `XAdES-BASELINE-T`.

- **Complexity**: 3
- **Depends on**: s24-xmldsig
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-xades/`

### Acceptance criteria
- [ ] Un document XML signé en XAdES (`SignedProperties` avec `SigningTime` et `SigningCertificateV2`) est déclaré `TOTAL_PASSED` au niveau `XAdES-BASELINE-B` par DSS, puis `-T` avec un `SignatureTimeStamp`.
- [ ] La validation de Nacre rend le même niveau et la même indication que DSS, chaîne (s16) et révocation (s17) comprises.
- [ ] Une `SignedProperties` non référencée par la signature, ou modifiée, fait échouer la validation.

### Notes for the agent
Réutiliser `nacre-xml`, `nacre-tsp` et l'API publique de `nacre-validate`.

## s26-xades-blt-blta — Monter une signature XAdES aux niveaux B-LT et B-LTA
**As** développeur Rust **I want** qu'une signature XAdES embarque ses données de validation et un horodatage d'archive **so that** DSS la déclare `XAdES-BASELINE-LTA`.

- **Complexity**: 4
- **Depends on**: s25-xades-bb-bt
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-xades/`

### Acceptance criteria
- [ ] `CertificateValues` et `RevocationValues` (signataire et TSA) montent la signature à `XAdES-BASELINE-LT` dans DSS.
- [ ] Un `ArchiveTimeStamp` monte la signature à `XAdES-BASELINE-LTA` dans DSS ; un second s'ajoute plus tard sans casser le premier.
- [ ] La validation de Nacre rend le même niveau que DSS.

### Notes for the agent
Risque principal : la canonicalisation de l'entrée de l'`ArchiveTimeStamp` (EN 319 132-1), qui couvre des éléments ajoutés après la signature ; confronter à DSS à chaque étape.

## s27-asic-xades — Conteneurs ASiC avec signature XAdES
**As** développeur Rust **I want** les conteneurs ASiC-S et ASiC-E signés en XAdES **so that** les deux variantes d'ASiC reconnues par DSS soient couvertes.

- **Complexity**: 2
- **Depends on**: s23-asic-cades, s26-xades-blt-blta
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-asic/`

### Acceptance criteria
- [ ] Un ASiC-S et un ASiC-E signés en XAdES (`META-INF/signatures.xml`) sont déclarés `TOTAL_PASSED` par DSS au niveau XAdES demandé.
- [ ] La validation de Nacre rend le même niveau que DSS ; un fichier modifié dans le conteneur la fait échouer.

### Notes for the agent
Même lecture de conteneur et mêmes protections que s23.

## s28-jws — Signer et vérifier en JWS
**As** développeur Rust **I want** signer et vérifier des données en JWS, sérialisations compacte et JSON **so that** JAdES et les API web reposent sur une implémentation JWS de Nacre.

- **Complexity**: 2
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-jose/`, `docs/security/attacks/jose.md`

### Acceptance criteria
- [ ] Les vecteurs de la RFC 7515 (annexe A) et de la RFC 7520 donnent, en ES256, RS256 et EdDSA, la sortie attendue ; un JWS de `josekit` est vérifié par Nacre et l'inverse.
- [ ] `alg: none`, un `alg` différent de celui attendu par l'appelant, une clé symétrique présentée comme publique (confusion HS/RS) et un en-tête `crit` inconnu sont tous rejetés, et listés dans `docs/security/attacks/jose.md`.
- [ ] La charge utile détachée (RFC 7797, `b64: false`) est prise en charge.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Famille écrite pour l'exercice : elle reste marquée expérimentale dans sa documentation jusqu'à être fuzzée et confrontée à `josekit` (brief, Security & abuse). Le JSON lui-même passe par `serde_json`.

## s29-jades-bb-bt — Signer et valider en JAdES baseline B-B et B-T
**As** développeur Rust **I want** signer des données en JAdES, horodatées **so that** DSS les déclare `JAdES-BASELINE-T`.

- **Complexity**: 3
- **Depends on**: s28-jws
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-jades/`

### Acceptance criteria
- [ ] Une signature JAdES (en-têtes `sigT`, `x5t#S256` ou `sigX5ts`, `x5c`) est déclarée `TOTAL_PASSED` au niveau `JAdES-BASELINE-B` par DSS, puis `-T` avec un `sigTst` dans l'en-tête non protégé `etsiU`.
- [ ] La validation de Nacre rend le même niveau et la même indication que DSS.
- [ ] Un en-tête protégé modifié fait échouer la validation.

### Notes for the agent
ETSI TS 119 182-1. Réutiliser `nacre-jose`, `nacre-tsp` et l'API publique de `nacre-validate`.

## s30-jades-blt-blta — Monter une signature JAdES aux niveaux B-LT et B-LTA
**As** développeur Rust **I want** qu'une signature JAdES embarque ses données de validation et un horodatage d'archive **so that** DSS la déclare `JAdES-BASELINE-LTA`.

- **Complexity**: 4
- **Depends on**: s29-jades-bb-bt
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-jades/`

### Acceptance criteria
- [ ] `xVals` et `rVals` montent la signature à `JAdES-BASELINE-LT` dans DSS.
- [ ] Un `arcTst` monte la signature à `JAdES-BASELINE-LTA` dans DSS ; un second s'ajoute plus tard sans casser le premier.
- [ ] La validation de Nacre rend le même niveau que DSS.

### Notes for the agent
Risque principal : la canonicalisation de l'entrée de `arcTst` (JSON de `etsiU`, TS 119 182-1 §5.3.6), peu documentée ; confronter à DSS.

## s31-cose — Signer et vérifier en COSE
**As** développeur Rust **I want** signer et vérifier des messages `COSE_Sign1` et `COSE_Sign` **so that** les usages CBOR (mdoc, WebAuthn, appareils) aient une signature Nacre.

- **Complexity**: 3
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-cose/`, `docs/security/attacks/cose.md`

### Acceptance criteria
- [ ] Les exemples de signature de la RFC 9052 (et du dépôt `cose-wg/Examples`) sont produits et vérifiés à l'octet près, en ES256 et EdDSA.
- [ ] Un message produit par `coset` est vérifié par Nacre et l'inverse (confrontation différentielle).
- [ ] Un algorithme non attendu, un en-tête protégé modifié ou un encodage CBOR non déterministe là où il est exigé est rejeté ; les attaques connues sont listées dans `docs/security/attacks/cose.md`.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Famille écrite pour l'exercice, marquée expérimentale jusqu'à être fuzzée et confrontée à `coset`. CBOR est l'encodage (comme DER pour CMS) : il passe par `ciborium`. Pas de profil AdES pour COSE : aucun niveau, aucun DSS.

## s32-openpgp — Signer et vérifier des signatures OpenPGP détachées
**As** développeur Rust **I want** produire et vérifier des signatures OpenPGP détachées **so that** commits, paquets et fichiers signés en OpenPGP passent par la même bibliothèque.

- **Complexity**: 4
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-openpgp/`, `docs/security/attacks/openpgp.md`

### Acceptance criteria
- [ ] Une clé publique OpenPGP (RFC 9580, v4 et v6) est lue ; une signature détachée binaire ou armurée d'un fichier est vérifiée.
- [ ] Nacre produit une signature détachée v4 et v6 (Ed25519, ECDSA P-256, RSA) que `gpg --verify` et `rpgp` acceptent.
- [ ] Des signatures produites par `gpg` et `rpgp` sont vérifiées par Nacre (confrontation différentielle).
- [ ] Une sous-clé sans liaison valide, une signature d'une clé révoquée ou expirée, un algorithme faible (SHA-1, DSA) ou un paquet de type inconnu critique est rejeté ; les attaques connues sont listées dans `docs/security/attacks/openpgp.md`.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Risque principal : le parseur de paquets OpenPGP, surface d'attaque connue (longueurs partielles, paquets imbriqués, compression). Famille écrite pour l'exercice, marquée expérimentale jusqu'à être fuzzée et confrontée à `rpgp`. Hors périmètre : chiffrement, toile de confiance, serveurs de clés. OpenPGP n'utilise pas X.509 : rien ne passe par `nacre-validate`.

## s33-sshsig — Signer et vérifier au format SSH (sshsig)
**As** développeur Rust **I want** signer et vérifier des données au format `sshsig` **so that** les signatures de commits git et de fichiers par clé SSH passent par Nacre.

- **Complexity**: 2
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-ssh/`, `docs/security/attacks/ssh.md`

### Acceptance criteria
- [ ] Une signature `sshsig` d'Ed25519 ou d'ECDSA P-256, produite par Nacre, est vérifiée par `ssh-keygen -Y verify` ; une signature d'`ssh-keygen -Y sign` est vérifiée par Nacre.
- [ ] Des signatures produites par `ssh-key` sont vérifiées par Nacre et l'inverse.
- [ ] Un espace de noms (`namespace`) différent de celui attendu par l'appelant est rejeté ; les attaques connues sont listées.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Famille écrite pour l'exercice, marquée expérimentale jusqu'à être fuzzée et confrontée à `ssh-key`. Le signataire peut être un `Signer` PKCS#11 (s13) pour une clé ECDSA P-256.

## s34-minisign — Signer et vérifier au format minisign
**As** développeur Rust **I want** signer et vérifier des fichiers au format minisign **so that** la vérification d'un outil téléchargé passe par Nacre.

- **Complexity**: 2
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-minisign/`, `docs/security/attacks/minisign.md`

### Acceptance criteria
- [ ] Une signature minisign (Ed25519, préhachée BLAKE2b ou non) produite par Nacre est vérifiée par l'outil `minisign` et par la crate `minisign-verify` ; une signature de l'outil est vérifiée par Nacre.
- [ ] Le commentaire de confiance est couvert par la signature globale : le modifier fait échouer la vérification.
- [ ] Un identifiant de clé différent, ou une signature non préhachée quand l'appelant exige le préhachage, est rejeté ; les attaques connues sont listées.
- [ ] Une entrée hostile rend une erreur, jamais un panic ; une cible de fuzzing existe.

### Notes for the agent
Famille écrite pour l'exercice, marquée expérimentale jusqu'à être fuzzée et confrontée à `minisign`. Le format de clé secrète chiffrée de minisign est hors périmètre : la clé vient d'un `Signer`.

## s35-csc-signer — Signer à distance par l'API Cloud Signature Consortium
**As** développeur Rust **I want** un `Signer` qui signe par un service de signature à distance compatible CSC **so that** une clé gardée par un prestataire serve toutes les familles de Nacre.

- **Complexity**: 4
- **Depends on**: s20-nacre-sig-milestone
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-csc/`

### Acceptance criteria
- [ ] Le `Signer` CSC (API v2) liste les identifiants de certificat, autorise une signature (`credentials/authorize`) et signe une empreinte (`signatures/signHash`) ; contre un serveur CSC simulé, la signature est vérifiée.
- [ ] Un PDF signé par ce `Signer` contre un serveur simulé adossé à la PKI de s02 est déclaré `PAdES-BASELINE-B` par DSS.
- [ ] Un jeton d'accès expiré, une autorisation refusée ou une réponse mal formée rend une erreur distincte, sans panic ; aucun secret n'apparaît dans les messages ni les journaux.
- [ ] Le transport passe par la feature `http` ; sans elle, l'appelant fournit le sien.

### Notes for the agent
Risque principal : les prestataires CSC réels divergent (flux OAuth, SCAL1 ou SCAL2, OTP). Cette story s'arrête au serveur simulé ; un essai contre un prestataire réel n'est fait que si un compte de test existe, et il est consigné.

## s36-trust-lists — Charger les listes de confiance de l'UE comme ancres
**As** développeur Rust **I want** charger la liste des listes de confiance de l'UE (LOTL) et les listes nationales comme ancres de validation **so that** une signature émise par un prestataire qualifié se valide sans déclarer sa racine à la main.

- **Complexity**: 4
- **Depends on**: s26-xades-blt-blta
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-trust/`

### Acceptance criteria
- [ ] La LOTL et une liste nationale (ETSI TS 119 612) sont lues, et leur signature XAdES vérifiée avec les certificats publiés au Journal officiel de l'UE pour la LOTL.
- [ ] Les services d'un statut donné (qualifié, accordé, retiré) et d'un type donné (autorité de certification, TSA) deviennent des ancres utilisables par `nacre-validate`, chacune avec sa période de validité.
- [ ] Une liste à signature invalide, expirée (`NextUpdate` passé) ou signée par un certificat absent de la LOTL est refusée, avec une erreur qui le dit.
- [ ] Les tests tournent sur des copies enregistrées des listes ; la CI n'appelle jamais le réseau.

### Notes for the agent
Risque principal : la chaîne de confiance des listes elles-mêmes (certificats de signature de la LOTL publiés au JOUE, rotation) et le volume des listes. Les ancres restent un choix de l'appelant : sans demande explicite, la validation n'utilise pas les listes (brief, constat 5).

## s37-nacre-sig-all-families — Exposer toutes les familles dans la façade nacre-sig
**As** développeur Rust **I want** activer n'importe quelle famille depuis `nacre-sig` par sa feature **so that** une seule dépendance regroupe toutes les signatures, sans compiler ce que je n'active pas.

- **Complexity**: 2
- **Depends on**: s27-asic-xades, s30-jades-blt-blta, s31-cose, s32-openpgp, s33-sshsig, s34-minisign, s35-csc-signer, s36-trust-lists
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-sig/`, `README.md`, `CHANGELOG.md`

### Acceptance criteria
- [ ] `nacre-sig` expose les features `cades`, `asic`, `xades`, `jades`, `cose`, `openpgp`, `ssh`, `minisign`, `csc` et `trust-lists`, aucune par défaut.
- [ ] Pour chaque feature activée seule, `cargo tree` ne montre aucune crate d'une autre famille ; un test de la CI le vérifie pour chacune.
- [ ] Le `README.md` liste chaque famille et son état : stable, ou expérimentale tant qu'elle n'est pas fuzzée et confrontée à sa crate de référence.
- [ ] `cargo publish --dry-run -p nacre-sig` passe ; `CHANGELOG.md` décrit la version.

### Notes for the agent
L'outil en ligne de commande et les liaisons pour d'autres langages restent en V2 (brief, non-goals) : pas de binaire ici.

## s38-error-kind — Une catégorie d'erreur grossière à montrer aux tiers
**As** développeur d'une application qui sert des tiers **I want** une catégorie d'erreur grossière pour chaque erreur de Nacre **so that** je ne montre à l'extérieur rien qui décrive la cause, tout en gardant le détail pour moi.

- **Complexity**: 2
- **Depends on**: s01-workspace-contract, s03-cms-signed-data, s04-pdf-read
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-core/`, `crates/nacre-cms/src/error.rs`, `crates/nacre-pdf/src/error.rs`, `crates/nacre-pdf/Cargo.toml`

### Acceptance criteria
- [ ] `nacre-core` expose `ErrorKind` (`InvalidInput`, `InvalidSignature`, `Indeterminate`, `Signer`, `Unavailable`, `#[non_exhaustive]`) et `nacre_core::Error::kind()`.
- [ ] `nacre-cms` et `nacre-pdf` exposent `kind()` sur leur `Error` ; chaque variante a sa catégorie, ce qu'un test vérifie sur toutes les variantes.
- [ ] Le `Display` de `ErrorKind` est un texte fixe qui ne dépend jamais de l'entrée.
- [ ] Aucun message d'erreur ne contient de secret : un test vérifie que le secret du signataire de test de `nacre-core` (octets bruts, hexadécimal ou liste décimale) n'apparaît dans aucun `Display`, `Debug` ou `source` de ses erreurs. Le PIN est vérifié par s13.

### Notes for the agent
Story contrat (ADR-0012) : `nacre-core` est gelé après s01 et ne change que par une story contrat ; s06 à s37 suivent la convention « chaque `Error` expose `kind()` ». Les sous-indications EN 319 102-1 de `validate` sont des résultats, pas des erreurs : elles ne passent pas par `ErrorKind`. Ajouter une variante à `ErrorKind` est un changement de contrat, d'où `#[non_exhaustive]`.

## s39-error-kind-from-sources — Le kind() d'une erreur d'horodatage ou de révocation dit sa vraie catégorie
**As** développeur d'une application qui sert des tiers **I want** que le `kind()` d'une erreur de TSA ou de révocation dise la vraie catégorie **so that** je ne relance pas une attaque comme une panne.

- **Complexity**: 2
- **Depends on**: s07-tsp-client, s09-revocation-crl, s38-error-kind
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-core/`, `crates/nacre-tsp/src/`, `crates/nacre-tsp/tests/http.rs`, `crates/nacre-revocation/src/`, `crates/nacre-revocation/tests/http.rs`, `crates/nacre-cms/src/error.rs`, `crates/nacre-pades/src/error.rs`, `crates/nacre-pades/tests/`

### Acceptance criteria
- [ ] `nacre_core::Error::Timestamp` et `nacre_core::Error::Revocation` portent un `ErrorKind` fixé par la source, `Unavailable` par défaut, et `kind()` le rend.
- [ ] `HttpTsa` : un jeton forgé ou rejoué rend `InvalidSignature` ; une empreinte de mauvaise longueur rend `InvalidInput` ; une TSA injoignable rend `Unavailable`.
- [ ] `HttpCrlSource` : une CRL mal formée rend `InvalidInput` ; une adresse refusée (SSRF) rend `InvalidInput` ; un serveur injoignable rend `Unavailable`. La source ne juge pas la signature de la CRL, la validation (s17) le fait.
- [ ] `HttpOcspSource` : une réponse rejouée (nonce différent) rend `InvalidSignature` ; une adresse refusée rend `InvalidInput`.
- [ ] Un test par cas, sur un serveur local.

### Notes for the agent
Story contrat (ADR-0016, qui précise l'ADR-0012) : `nacre-core` est gelé et ne change que par une story contrat. Ne pas deviner le kind par downcast dans `nacre-core`. Jamais de TSA publique en test.

## s40-validate-ssa-by-effect — Refuser toute signature qui rend visible sur un PDF certifié une apparence absente à la certification
**As** développeur d'une application qui montre chaque signature d'un PDF **I want** qu'une signature ajoutée après certification et visible sur la page soit marquée comme ajoutée par une révision interdite, quelle que soit la forme du champ **so that** la signature d'un attaquant (*sneaky signature attack*) ne se lise jamais comme saine.

- **Complexity**: 3
- **Depends on**: s15-validate-revisions
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `docs/security/attacks/pades.md`

### Acceptance criteria
- [ ] Sur un PDF certifié (DocMDP P=1, 2 ou 3), une signature dont une apparence est visible sur la page alors qu'aucune apparence de ce champ ne l'était dans l'état certifié porte le défaut `AddedByRevisionNotAllowed`, et la signature de certification `RevisionNotAllowed`.
- [ ] La règle vaut pour chaque forme : champ et widget fusionnés ou séparés (`/Kids`), champ ajouté puis signé plus tard, champ déjà présent mais invisible à la certification (`/Rect` nul, widget caché) rendu visible en signant, `/Rect` indirect ou widget enfant modifié ; un cas de corpus et un test de rejet par forme.
- [ ] Un champ de signature déjà visible dans l'état certifié et signé ensuite sans autre changement reste sain (`Allowed([Signature])`, aucun défaut) ; un second signataire invisible sur un PDF non certifié aussi.
- [ ] `docs/security/attacks/pades.md` décrit la règle par son effet, avec la liste des formes couvertes.

### Notes for the agent
Né de la revue de s15 (fix loops 0 à 3) : trois correctifs successifs ont fermé chacun une forme syntaxique et laissé la suivante. Poser la règle par l'effet visible (apparence du champ et de ses widgets, avant et après), pas par la structure. Nacre ne rend pas les PDF : « visible » se juge sur `/Rect`, les drapeaux `/F` (Hidden, NoView) et la présence d'un `/AP` non vide, jamais sur un rendu. Avant s16 : une fois les chaînes jugées, la signature d'un attaquant sans défaut pourrait se lire valide.

## s41-validation-policy — Choisir à l'exécution entre les règles de DSS et les règles strictes de Nacre
**As** développeur Rust qui valide des signatures **I want** passer à la validation une politique, stricte par défaut ou identique à DSS sur demande, chaque règle stricte pouvant être activée ou non **so that** j'obtienne exactement le verdict de DSS quand j'en ai besoin, sans perdre les protections de Nacre par défaut.

- **Complexity**: 4
- **Depends on**: s17-validate-revocation
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `docs/security/attacks/`

### Acceptance criteria
- [ ] `ValidationPolicy` porte un interrupteur par règle propre à Nacre : révisions refusées après signature (s15, dont `/ByteRange` qui ne couvre pas tout le fichier), données ajoutées après le dernier `%%EOF` sans section xref (s14, `isa-no-xref`, que `nacre-pdf` signale déjà par `Error::TrailingData`), apparence SSA ajoutée sur un PDF certifié (s40), `keyUsage` et EKU de la feuille (s16), fenêtre de fraîcheur de 24 h sans preuve d'existence (s17), et les trois comportements de Nacre que DSS n'a pas : signature USF listée comme échouée, extension répétée jugée comme un défaut de chaîne plutôt qu'une erreur, validité jugée avant la révocation ; deux préréglages, `ValidationPolicy::strict()` (toutes actives) et `ValidationPolicy::dss()` (aucune) ; `validate` et `validate_with_anchors` sans politique appliquent `strict()`.
- [ ] Sous `dss()`, chaque cas que le spike de s18 a relevé rend le verdict de DSS 6.5.1 : révision ajoutée acceptée, feuille `keyCertSign` seule ou EKU `serverAuth` acceptée, certificat expiré ou pas encore valide jugé après la révocation, comme DSS : `OUT_OF_BOUNDS_NOT_REVOKED` quand une donnée dit « non révoqué », `CERTIFICATE_CHAIN_GENERAL_FAILURE` sans donnée (#124), fichiers USF où DSS ne liste aucune signature rendus sans signature, `isa-no-xref` lu et jugé comme DSS le juge, `chain-malformed-extension` rendu comme une erreur et non un verdict, `/M` antérieur au `notBefore` du signataire rendu `SIG_CONSTRAINTS_FAILURE`.
- [ ] `strict()` est au moins aussi strict que DSS : une règle que DSS applique et que Nacre n'avait pas (le `/M` hors validité) s'applique aussi sous `strict()`.
- [ ] Sous `strict()`, la fenêtre de 24 h n'écarte que les données qui disent « non révoqué » : une donnée ancienne qui prouve une révocation reste une preuve, et la signature est rendue `REVOKED_NO_POE` (`certificateHold` excepté).
- [ ] Un test de conformité par interrupteur montre, sur un même fichier, le verdict de DSS sous `dss()` et le verdict strict sous `strict()`.
- [ ] `docs/security/attacks/` décrit, pour chaque attaque, la règle qui la ferme et la politique sous laquelle elle reste ouverte ; les mentions périmées « until s17 » disparaissent et les attaques de révocation de s17 (CRL d'une clé forgée, CRL émise avant `notBefore`, `/DSS` invalide, CRL périmée) y entrent.

### Notes for the agent
Décidé par la personne le 2026-10-23 : politique à l'exécution, sur le modèle des politiques XML de DSS, et non des features cargo (l'unification des features imposerait un mode à tout le graphe et empêcherait de tester les deux) ; `strict()` par défaut. Un appelant qui choisit `dss()` accepte des attaques que `strict()` ferme : la documentation de `dss()` le dit en tête. La recherche de s18 (cas c40 à c45, liste des 29 fichiers de révisions refusées) sert de point de départ. Ce choix demande un ADR.

## s42-tsa-freshness — Appliquer la fenêtre de fraîcheur au chemin de l'autorité d'horodatage
**As** développeur d'une application qui fait confiance aux horodatages **I want** que la révocation du certificat de la TSA soit jugée avec la même fenêtre de 24 h que celle du signataire sans preuve d'existence **so that** une vieille CRL « non révoqué » ajoutée au `/DSS` ne fasse pas passer une clé de TSA révoquée depuis.

- **Complexity**: 2
- **Depends on**: s41-validation-policy
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `docs/security/attacks/revocation.md`

### Acceptance criteria
- [ ] Sous `ValidationPolicy::strict()`, la révocation de la chaîne de chaque TSA (horodatage de signature et de document) n'accepte que des données émises au plus 24 h avant la date de contrôle ; une CRL plus ancienne qui dit « non révoqué » ne compte pas.
- [ ] Sous `ValidationPolicy::dss()`, le verdict reste celui de DSS.
- [ ] Un test avec pour seule donnée de révocation une CRL de TSA périmée qui dit « non révoqué » montre que l'horodatage ne prouve plus aucune date sous `strict()`, pour un horodatage de signature comme de document.

### Notes for the agent
Constat de sécurité majeur de la revue de s17 (fix loop 1), porté à la personne, qui a choisi une story à part. Il faut deux clés compromises (TSA et signataire) pour l'exploiter.

## s43-dss-parity — Rendre sous `dss()` le verdict de DSS sur les six formes que s41 a laissées
**As** développeur Rust qui confronte Nacre à DSS **I want** que `ValidationPolicy::dss()` rende le verdict de DSS 6.5.1 sur chaque forme relevée par le spike de s18, et que `strict()` reste au moins aussi strict **so that** la campagne de s18 n'ait plus qu'à calculer le niveau.

- **Complexity**: 4
- **Depends on**: s41-validation-policy
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `docs/security/attacks/`

### Acceptance criteria
- [ ] Une signature sans `/M` lisible, ou dont le `/M` est postérieur au `notAfter` du signataire, est rendue `INDETERMINATE` / `SIG_CONSTRAINTS_FAILURE` sous les deux préréglages, comme DSS.
- [ ] Sous les deux préréglages, une donnée de révocation émise après le `notAfter` du certificat qu'elle couvre ne compte pas, comme chez DSS : un signataire expiré depuis, même valide à la date prouvée par l'horodatage, sans autre donnée, est rendu `CERTIFICATE_CHAIN_GENERAL_FAILURE` sous `dss()` (et `OUT_OF_BOUNDS_NO_POE` sous `strict()` quand il est hors validité à la date jugée) ; des données émises avant `notAfter` gardent le verdict actuel.
- [ ] Sous `dss()`, un certificat de jeton d'horodatage de signature qui répète une extension rend une erreur, comme pour le signataire (s41) ; sous `strict()`, l'horodatage ne prouve aucune date et la signature est jugée sans lui.
- [ ] Un neuvième interrupteur, `refuse_unsupported_sub_filters`, actif sous `strict()` et inactif sous `dss()` : inactif, une signature au `/SubFilter` non pris en charge dont le CMS est sain est vérifiée et rendue `TOTAL_PASSED` sans niveau ETSI (`PDF-NOT-ETSI` chez DSS) ; un ADR complète la table de l'ADR-0026.
- [ ] `nacre-pdf` signale un champ de signature dont le `/V` n'est pas une référence à un dictionnaire au lieu de refuser le fichier ; sous `strict()` la signature est listée en échec, sous `dss()` elle n'est pas listée, comme DSS (interrupteur des signatures inutilisables de s41).
- [ ] Les atténuations ne laissent rien passer : un test parcourt tout le corpus d'attaques sous `strict()`, puis sous `strict()` privée d'un seul interrupteur, pour chacun des neuf ; seuls changent les verdicts que la règle de cet interrupteur explique, et le catalogue `docs/security/attacks/` nomme chacun d'eux.
- [ ] Sous `strict()`, chaque attaque du catalogue reste rejetée ; sous `dss()`, seules s'ouvrent les attaques que le catalogue marque « ouverte sous `dss()` ».
- [ ] Un test de conformité par forme montre le verdict de DSS sous `dss()` et le verdict strict sous `strict()`.

### Notes for the agent
Découpée de s18 le 2026-10-24 sur décision de la personne. Les formes et les verdicts de DSS viennent du spike de s18 (cas n01 à n12) ; le changement de `SignatureField` dans `nacre-pdf` casse l'API publique, choisi par la personne. `strict()` ne devient jamais plus laxiste que DSS ni qu'aujourd'hui.

## s44-feature-matrix — Prouver que chaque combinaison de features compile, passe ses tests et n'embarque que ce qu'elle annonce
**As** développeur Rust qui n'active que les features dont il a besoin **I want** que la CI construise et teste chaque crate sous chaque combinaison de ses features **so that** une activation partielle ne casse jamais la compilation, ne perde aucun test et n'ajoute aucune dépendance cachée.

- **Complexity**: 2
- **Depends on**: s18-validate-level, s52-judged-timestamps, s53-separate-anchor-sets, s54-unusable-revocation-data
- **Surface**: `endpoint`
- **Owns**: `.github/workflows/ci.yml`, `crates/*/Cargo.toml`

### Acceptance criteria
- [ ] La CI construit, passe clippy et lance les tests de chaque crate du workspace sous chaque combinaison de ses features, sans feature, toutes, et chacune seule comprises ; une combinaison qui échoue fait échouer la CI.
- [ ] Les tests d'une crate tournent aussi sans sa feature `http` : aucune dev-dépendance ne réactive en douce la feature qu'on teste absente.
- [ ] Sans feature `http`, `cargo tree` ne montre aucune dépendance réseau (`ureq` ou autre) pour aucune crate ; un test de la CI le vérifie.
- [ ] La matrice tient dans le temps de CI : elle dit sa durée, et les combinaisons sont partagées entre jobs si besoin.

### Notes for the agent
Demandé par la personne le 2026-10-24 : « bien tester que les activations de crate fonctionnent proprement ». Aujourd'hui `ci.yml` ne lance que `--all-features` (clippy) et le jeu par défaut (tests), et plusieurs crates réactivent `http` sur elles-mêmes en dev-dépendance. L'outil qui parcourt les combinaisons est un choix d'outillage à proposer à la personne s'il ajoute une dépendance.

## s45-dss-parity-2 — Rendre sous `dss()` le verdict de DSS sur les cinq formes que s43 a laissées
**As** développeur Rust qui confronte Nacre à DSS **I want** que `ValidationPolicy::dss()` rende le verdict de DSS 6.5.1 sur les cinq formes trouvées par le troisième spike de s18, et que `strict()` reste au moins aussi strict qu'aujourd'hui **so that** la campagne de s18 n'ait plus qu'à calculer le niveau.

- **Complexity**: 4
- **Depends on**: s43-dss-parity
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `docs/security/attacks/`, `docs/decisions/0027-unsupported-sub-filter-switch.md`

### Acceptance criteria
- [ ] Un dixième interrupteur, `refuse_misplaced_xref`, actif sous `strict()` et inactif sous `dss()` : inactif, un `startxref` qui pointe sur un blanc juste avant `xref` (`startxref-off-by-one.pdf` du corpus hostile de `nacre-pdf`) est lu par une option de lecture de `nacre-pdf`, et la validation rend le verdict de DSS (aucune signature) ; actif, le fichier reste refusé.
- [ ] Sous `dss()`, une signature sans `/SubFilter` ou dont le `/SubFilter` n'est pas un nom est vérifiée et rendue comme DSS (`TOTAL_PASSED`, sans niveau ETSI), par le neuvième interrupteur ; sous `strict()` elle reste refusée.
- [ ] Un onzième interrupteur, `ignore_expired_certs_on_crl`, actif sous `strict()` et inactif sous `dss()` : inactif, une CRL émise après le `notAfter` du certificat qu'elle couvre compte quand elle porte l'extension `expiredCertsOnCRL`, comme chez DSS ; actif, elle est écartée comme aujourd'hui.
- [ ] Une donnée de révocation signée par un certificat d'AC hors de sa validité à la date de contrôle ne prouve rien : avec un horodatage de signature, les deux préréglages rendent `INDETERMINATE` / `REVOCATION_OUT_OF_BOUNDS_NO_POE`, comme chez DSS ; sans horodatage, `strict()` garde `OUT_OF_BOUNDS_NO_POE`, son interrupteur de validité refusant l'AC expirée avant toute donnée de révocation.
- [ ] Sous les deux préréglages, un certificat d'AC sans `subjectKeyIdentifier` rend la chaîne `INDETERMINATE` / `CERTIFICATE_CHAIN_GENERAL_FAILURE`, comme chez DSS ; le corpus `chain/` est régénéré avec cette extension sur ses AC.
- [ ] Un ADR ajoute les deux interrupteurs à la table de l'ADR-0027 ; les tests d'isolation de s43 couvrent les onze interrupteurs et le catalogue les nomme.
- [ ] Un test de conformité par forme montre le verdict de DSS sous `dss()` et le verdict strict sous `strict()`.

### Notes for the agent
Découpée de s18 le 2026-10-24 sur décision de la personne, à partir du troisième spike de s18 (`startxref-off-by-one`, cas s1, r*, p06e). La personne a choisi un interrupteur pour le `startxref` décalé et un autre pour `expiredCertsOnCRL`, plutôt que d'assouplir `strict()`. Le `/SubFilter` absent avait été laissé refusé sous les deux préréglages par l'ADR-0027 faute d'observation ; DSS est maintenant observé.

## s46-dss-parity-3 — Rendre sous `dss()` le verdict de DSS sur les quatre familles que s45 a laissées
**As** développeur Rust qui confronte Nacre à DSS **I want** que `ValidationPolicy::dss()` rende le verdict de DSS 6.5.1 sur les familles trouvées par le quatrième spike de s18, et que `strict()` ne devienne jamais plus laxiste **so that** la campagne de s18 n'ait plus qu'à calculer le niveau.

- **Complexity**: 4
- **Depends on**: s45-dss-parity-2
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-revocation/`, `docs/security/attacks/`, `docs/decisions/0029-misplaced-xref-and-expired-certs-on-crl-switches.md`

### Acceptance criteria
- [ ] Sous les deux préréglages, un certificat d'AC sans `subjectKeyIdentifier` sur le chemin d'une autorité d'horodatage retire à son jeton toute preuve d'existence, comme chez DSS (cas k1).
- [ ] Un douzième interrupteur, `judge_issuer_of_revoked_data`, actif sous `strict()` et inactif sous `dss()` : inactif, une donnée qui dit « révoqué » échappe à la règle de validité de son émetteur, comme chez DSS (cas v3 ; le cas v5, témoin, garde `REVOCATION_OUT_OF_BOUNDS_NO_POE`) ; actif, la règle s'applique comme aujourd'hui.
- [ ] Une réponse OCSP signée par un répondeur délégué valide à `producedAt` mais hors validité à la date de contrôle est rendue `REVOCATION_OUT_OF_BOUNDS_NO_POE`, comme chez DSS : cas e2 sous `dss()`, et sous `strict()` pour une signature avec preuve d'existence (sans elle, la fenêtre de 24 h écarte d'abord la réponse) ; `nacre-revocation` expose le certificat du répondeur délégué.
- [ ] Le onzième interrupteur `ignore_expired_certs_on_crl` couvre aussi l'extension OCSP `archiveCutoff` : inactif, une réponse OCSP qui la porte compte pour un certificat expiré comme chez DSS (cas e4, e5) ; actif, elle est écartée.
- [ ] Un ADR ajoute le douzième interrupteur et l'élargissement du onzième à la table de l'ADR-0029 ; les tests d'isolation couvrent les douze interrupteurs et le catalogue les nomme.
- [ ] Un test de conformité par famille montre le verdict de DSS sous `dss()` et le verdict strict sous `strict()`.

### Notes for the agent
Découpée de s18 le 2026-10-24 sur décision de la personne, à partir du quatrième spike de s18 (cas k1, v3, v5, e2, e4, e5). Le `startxref` décalé de plus qu'un blanc (famille E) va à s47, pas ici.

## s47-pdf-xref-recovery — Retrouver comme DSS une section xref mal désignée, quand `refuse_misplaced_xref` est coupé
**As** développeur Rust qui confronte Nacre à DSS **I want** que `nacre-pdf`, sur demande, retrouve une section de références croisées que `startxref` ou `/Prev` désigne mal, comme le fait DSS (PDFBox) **so that** la campagne reste à 100 % sur ces fichiers sans que `strict()` répare quoi que ce soit.

- **Complexity**: 4
- **Depends on**: s18-validate-level, s52-judged-timestamps, s53-separate-anchor-sets, s54-unusable-revocation-data
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pdf/`, `crates/nacre-validate/`, `conformance/campaign/`

### Acceptance criteria
- [ ] Un spike établit la règle de récupération de PDFBox 3 sur les cas x1 à x8c du quatrième spike de s18 (décalage de +1 à +3, −5, −40, 0, au-delà de la fin du fichier, `/Prev` dans les deux sens) ; la règle retenue est écrite dans un ADR.
- [ ] Avec l'option de lecture de `refuse_misplaced_xref` coupée, `nacre-pdf` retrouve la section selon cette règle, bornée en taille et en nombre d'essais, sans panique ; sous `strict()` rien n'est réparé.
- [ ] La cible de fuzz de `nacre-pdf` couvre la récupération, et chaque crash trouvé devient un cas de corpus avant son correctif.
- [ ] Les cas x1 à x8c entrent dans la campagne de s18 sous `dss()`, identiques à DSS.

### Notes for the agent
Choisie par la personne le 2026-10-24 : une lecture qui répare est une surface d'attaque, d'où une story à part, après s18. En attendant, la campagne de s18 ne forge aucun de ces cas.

## s48-detect-later-modifications — Refuser, sous les deux préréglages, les modifications après signature que DSS détecte
**As** développeur d'une application qui fait confiance à la validation **I want** qu'une modification apportée à un PDF après sa signature et que DSS refuse (page ajoutée, raison de signature remplacée) soit refusée par Nacre sous `strict()` comme sous `dss()` **so that** Nacre ne laisse jamais passer une modification que l'outil de référence détecte.

- **Complexity**: 3
- **Depends on**: s18-validate-level, s50-fictitious-certified-corpus
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `docs/security/attacks/pades.md`, `conformance/corpus/foreign/`

### Acceptance criteria
- [ ] La recherche établit la cause : pourquoi Nacre rend `INDETERMINATE` là où DSS 6.5.1 rend `TOTAL_FAILED` / `FORMAT_FAILURE` sur `pades-spoofing-replaced-reason` et `pdf-signed-added-page` (données de test de DSS, LGPL-2.1), et quelle règle de DSS les refuse.
- [ ] Cette règle s'applique sous les deux préréglages ; les deux fichiers, et un cas forgé par forme sur le banc, donnent le verdict de DSS.
- [ ] `pdf-signed-added-page` entre dans `conformance/corpus/foreign/` avec sa source et sa licence ; `pades-spoofing-replaced-reason`, qui porte le nom d'une personne réelle, n'est pas committé et un cas forgé sur le banc le remplace ; la campagne reste à 0 écart sous `dss()` et 0 inexpliqué sous `strict()`.
- [ ] `docs/security/attacks/pades.md` décrit chaque forme, avec un cas de corpus et un test de rejet.

### Notes for the agent
Point de sécurité trouvé par le spike de s19 le 2026-10-25 et porté à la personne, qui a choisi une story dédiée et prioritaire. Aucun interrupteur de `strict()` n'explique l'écart : La recherche du 2026-10-25 a montré que `strict()` refuse déjà les deux fichiers (`refuse_later_revisions`) : c'est `dss()` qui n'a pas les deux contrôles de DSS, `PdfPageDifference` et `PdfSignatureDictionary`, à appliquer sous les deux préréglages.

## s49-dss-parity-4 — Comprendre et corriger les écarts avec DSS révélés par les signatures publiques
**As** développeur Rust qui confronte Nacre à DSS **I want** que chaque écart trouvé par le spike de s19 sur les signatures publiques de DSS soit compris jusqu'à sa cause puis corrigé **so that** la validation s'améliore réellement et que s19 livre ses fichiers à 100 % sans en retirer aucun.

- **Complexity**: 5
- **Depends on**: s48-detect-later-modifications, s52-judged-timestamps, s53-separate-anchor-sets, s54-unusable-revocation-data
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-pdf/`, `crates/nacre-revocation/`, `docs/security/attacks/`, `conformance/corpus/foreign/`

### Acceptance criteria
- [ ] Pour chaque famille d'écarts (ordre des sous-indications sans chaîne, niveaux étendus EPES et LTV, niveau lu sur les horodatages, algorithme de signature non pris en charge, CMS enveloppant, signature référencée par plusieurs champs), la recherche écrit la cause dans Nacre et la règle de DSS 6.5.1 qui y répond.
- [ ] Chaque correction suit les règles de l'ADR-0026 : règle de DSS sous les deux préréglages, interrupteur seulement si `strict()` deviendrait plus laxiste, choix soumis à la personne.
- [ ] Pour chacun des quinze fichiers concernés (données de test de DSS 6.5.1, LGPL-2.1), le fichier lui-même s'il ne porte aucun nom réel, sinon un cas fictif de même forme forgé sur le banc, entre dans `conformance/corpus/foreign/` avec sa source et sa licence ; la campagne reste à 0 écart sous `dss()` et 0 inexpliqué sous `strict()`.

### Notes for the agent
Données personnelles (décision de la personne, 2026-10-26) : 20 des 30 fichiers publics de DSS retenus portent le nom d'une personne réelle dans leur partie signée. Ils ne servent qu'en local, jamais committés, pour comprendre un écart ; un cas fictif de même forme, forgé sur le banc, entre dans le corpus et la campagne à leur place. Seuls les fichiers sans nom réel sont committés tels quels. Demandé par la personne le 2026-10-25 : « tout corriger en comprenant le problème pour améliorer ». La liste des fichiers et des verdicts est dans la recherche de s19. Si la complexité dépasse le budget, découper par famille plutôt que d'exclure un fichier.

## s50-fictitious-certified-corpus — Remplacer le PDF certifié du corpus par un fichier entièrement fictif
**As** mainteneur d'un dépôt public **I want** que le PDF certifié tiers du corpus ne porte aucune donnée personnelle **so that** le dépôt respecte la règle du brief (documents fictifs ou publics, aucune donnée personnelle) et que l'historique puisse être réécrit sans casser les tests.

- **Complexity**: 2
- **Depends on**: —
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-pdf/tests/`, `crates/nacre-validate/tests/`, `conformance/campaign/reports/`

### Acceptance criteria
- [ ] `certified-dss.pdf` disparaît de `crates/nacre-pdf/tests/corpus/real/` et de `crates/nacre-validate/tests/corpus/` ; un PDF certifié (DocMDP P=3) produit par un outil tiers, signé par une clé fictive, avec un champ signé et un champ vide, le remplace sous un autre nom, sans aucun nom de personne réelle dans ses métadonnées ni ses certificats.
- [ ] Chaque test qui lisait `certified-dss.pdf` lit le nouveau fichier et prouve la même chose (lecture des révisions, champs, DocMDP, signature tierce vérifiée, signature ajoutée sur un document certifié) ; les `README.md` du corpus donnent sa source, sa licence et son sha256.
- [ ] Les rapports de la campagne ne citent plus `certified-dss` ; la campagne reste à 0 écart sous `dss()` et 0 inexpliqué sous `strict()`.
- [ ] Aucun fichier du dépôt ne contient de nom de personne réelle (recherche dans les métadonnées des PDF et les sujets des certificats du corpus).

### Notes for the agent
Décidé par la personne le 2026-10-25 : `certified-dss.pdf` (données de test de DSS) porte dans `/Author` le nom d'une personne réelle, dans la partie signée, donc on ne peut pas l'anonymiser sans casser la signature. Après cette story, le lead réécrit l'historique (`git filter-repo`) pour retirer les deux anciens chemins ; le nouveau fichier prend donc un autre nom. pyHanko (installable en espace utilisateur) peut produire un document certifié RSA.

## s51-pades-lta-level — Lire au niveau B-LTA, comme DSS, un PDF B-LTA signé par `nacre-pades` avec des horodatages publics
**As** développeur d'une application qui vérifie ses propres signatures (Patelle) **I want** que `nacre-validate` rende le niveau `PAdES-BASELINE-LTA` sur un PDF B-LTA que DSS 6.5.1 lit à ce niveau **so that** le niveau affiché à l'utilisateur soit celui de l'outil de référence, et non un niveau T qui laisse croire que la preuve à long terme manque.

- **Complexity**: 4
- **Depends on**: s48-detect-later-modifications
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `crates/nacre-revocation/`, `conformance/corpus/foreign/`, `conformance/campaign/`, `docs/security/attacks/`, `docs/decisions/0032-sha1-for-self-signature-only.md`
- **Corrige**: nacre#165 (`Issue tracker`) — `nacre-validate` rend `PAdES-BASELINE-T` là où DSS 6.5.1 rend `PAdES-BASELINE-LTA` sur les mêmes octets, les deux en `TOTAL_PASSED`.

### Acceptance criteria
- [ ] `nacre-validate` rend `TOTAL_PASSED` au niveau `PAdES-BASELINE-LTA` sur `decision-fictive.signed.pdf` (Patelle, branche `story/s03-verify-decision`, commit 8f3c54a, contenu fictif), là où il rend `PAdES-BASELINE-T` au rev 3793451, sous `strict()` comme sous `dss()` ; la correction suit l'ADR-0026 (règle de DSS sous les deux préréglages, interrupteur seulement si `strict()` deviendrait plus laxiste, choix alors soumis à la personne).
- [ ] Le fichier entre dans `conformance/corpus/foreign/` avec sa source et son sha256 ; un test de conformité affirme le niveau exact que DSS rapporte, et un test hors banc affirme le même niveau sans DSS.
- [ ] Un cas forgé sur le banc, de même forme mais dont la chaîne de l'horodatage de signature n'a pas sa donnée de révocation dans `/DSS`, reste lu au niveau que DSS 6.5.1 lui donne : la correction n'élargit pas la règle au-delà de celle de DSS.
- [ ] `sha384WithRSAEncryption` est vérifié sur les certificats et sur les réponses OCSP ; SHA-1 n'est vérifié que pour décider qu'un certificat est auto-signé (ADR-0032) : un certificat ou une réponse OCSP signé en SHA-1 par un tiers reste refusé, et un test le prouve.
- [ ] La campagne reste à 0 écart sous `dss()` et 0 inexpliqué sous `strict()`.

### Notes for the agent
Trouvé par la story s03-verify-decision de Patelle le 2026-12-13 ; transformé en story par la personne le même jour. La recherche reproduit d'abord l'écart sur le fichier (Nacre `PAdES-BASELINE-T`, DSS 6.5.1 `PAdES-BASELINE-LTA`), prouve la cause dans Nacre et nomme la règle de DSS qui y répond. Patelle ne peut pas contourner (son ADR-0011) et attend un rev de Nacre qui corrige ceci et s52. Le fichier : certificat du `TestSigner` de Nacre comme signataire, horodatage de signature DigiCert (`http://timestamp.digicert.com`) dont le jeton remonte à « DigiCert Trusted Root G4 » cross-signé par « DigiCert Assured ID Root CA », `/DSS` avec trois réponses OCSP et aucune CRL, horodatage de document SSL.com (`http://ts.ssl.com`) ; ancres : le certificat du signataire, Assured ID Root CA et la racine SSL.com. Il est lisible en local dans `../patelle` (`git show story/s03-verify-decision:tests/fixtures/decision-fictive.signed.pdf`), sans rien modifier dans Patelle. Déjà écarté par l'issue : la politique (même niveau sous `strict()` et `dss()`), la source de révocation (hors ligne ou en ligne) et la date de contrôle (aujourd'hui ou 2027-01-01). Cause prouvée par la recherche du 2026-12-13 (`docs/research/s51-pades-lta-level.md`) : Nacre ne vérifie que SHA-256, et trois maillons de la chaîne DigiCert échouent dans le parcours `covered` de `crates/nacre-validate/src/level.rs` — la réponse OCSP de `/DSS` signée `sha384WithRSAEncryption` (`check_algorithms`, `crates/nacre-revocation/src/verify.rs`), le certificat G4 cross-signé en `sha384WithRSAEncryption` (`key_kind`, `crates/nacre-validate/src/chain.rs`) et la racine Assured ID auto-signée en `sha1WithRSAEncryption` (`is_self_signed`, `chain.rs`). Ce que `nacre-pades` écrit dans `/DSS` n'est pas en cause. Décisions de la personne le 2026-12-13 : s51 s'élargit à `crates/nacre-revocation/` et `docs/security/attacks/` plutôt que d'être découpée ; SHA-1 ne sert qu'à reconnaître une auto-signature, qui ne donne aucune confiance (ADR-0032, que le plan rédige ; le banc confirme que DSS rend le même niveau) ; SHA-384 seulement, SHA-512 reste à s49. Risque principal (complexité 4) : la correction touche la construction des chemins et le jugement de révocation de tous les fichiers, donc la campagne et les fichiers d'attaques peuvent bouger.

## s52-judged-timestamps — Exposer dans `SignatureValidation` les horodatages que le validateur a jugés
**As** développeur d'une application qui affiche une vérification (Patelle) **I want** lire, pour chaque horodatage que `nacre-validate` a jugé, son genre, sa date, le chemin de certificats de son autorité et le verdict porté sur lui **so that** j'affiche les dates des jetons et l'échéance de renouvellement de l'horodatage d'archive à partir de ce que le validateur a jugé, sans relire les jetons moi-même.

- **Complexity**: 3
- **Depends on**: s51-pades-lta-level
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`

### Acceptance criteria
- [ ] `SignatureValidation` expose la liste des horodatages jugés pour cette signature : son horodatage de signature et chaque horodatage de document qui la couvre, du plus ancien au plus récent. Chacun porte son genre (signature ou document), son `genTime`, le chemin de certificats de la TSA que le validateur a construit (au moins le certificat de la TSA, pour son `notAfter`) et le verdict du validateur sur ce jeton.
- [ ] Sur un PDF B-LTA portant un horodatage de signature et un horodatage de document (le fichier de s51), la liste contient deux entrées dont le `genTime` et le certificat de TSA sont ceux du rapport de DSS 6.5.1 sur le même fichier (test de conformité).
- [ ] Un jeton que le validateur refuse (empreinte fausse, chemin de TSA non construit) figure dans la liste avec son défaut et sans chemin, au lieu d'être omis ; une signature sans horodatage rend une liste vide.
- [ ] Les données exposées sont celles du jugement, pas une seconde lecture : `best_signature_time` égale le `genTime` de l'entrée qui le fonde, et un test le vérifie.
- [ ] Aucun champ ni type public existant n'est renommé ou retiré ; `SignatureValidation` gagne un champ et devient `#[non_exhaustive]`, comme chaque type public ajouté ; la documentation de la crate ne dit plus que les horodatages de document sont absents du résultat.

### Notes for the agent
Demandé par la recherche de la story s03 de Patelle (2026-12-08) ; son propriétaire a décidé le 2026-12-13 que la donnée vient de Nacre plutôt que d'une relecture des jetons par Patelle (nacre#164). Au rev 3793451, `SignatureValidation` (`crates/nacre-validate/src/report.rs`) n'expose que `report`, `chain` et `best_signature_time` ; les horodatages de document sont exclus du résultat (`crates/nacre-validate/src/lib.rs`), et le `genTime` et le chemin de TSA de chaque jeton ne vivent que dans la crate (`validate.rs`, `level.rs` en `pub(crate)`). Usage dans Patelle : `patelle verify` imprime les dates des deux jetons et l'échéance de renouvellement de l'horodatage d'archive (un an avant l'expiration du premier certificat de TSA à expirer dans le PDF). Réutiliser `CertificatePath` pour le chemin de la TSA plutôt qu'un nouveau type. Le test de conformité lit lui-même, dans `crates/nacre-validate/tests/`, les horodatages du rapport détaillé de DSS ; il ne modifie pas `crates/nacre-conformance/`. Aucune erreur ni `Debug` ne porte autre chose que des données publiques du jeton (ADR-0012). Le jugement ne lit toujours pas l'horloge système. Fermer nacre#164 à la livraison.

## s53-separate-anchor-sets — Juger le signataire et les autorités d'horodatage contre deux jeux d'ancres
**As** développeur d'une application qui vérifie des signatures **I want** donner à `nacre-validate` un jeu d'ancres pour les signataires et un autre pour les autorités d'horodatage, et savoir si une autorité est déclarée révoquée **so that** chaque ancre ne vaille que pour le rôle pour lequel je l'ai approuvée.

- **Complexity**: 4
- **Depends on**: s42-tsa-freshness, s52-judged-timestamps
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`, `docs/security/attacks/pades.md`

### Acceptance criteria
- [ ] Une fonction publique valide un PDF avec deux jeux d'ancres et une `ValidationPolicy` : le chemin du signataire se termine dans le premier, celui de chaque autorité d'horodatage dans le second ; aucun jeu ne sert pour l'autre rôle, sous `strict()` comme sous `dss()`.
- [ ] Un signataire dont la racine n'est que dans le second jeu, ou un premier jeu vide, rend `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND`.
- [ ] Un horodatage dont l'autorité ne remonte qu'à une ancre du premier jeu, ou un second jeu vide : l'horodatage figure dans la liste avec pour défaut l'absence de chemin, il ne prouve aucune date, et le signataire est jugé comme sans horodatage.
- [ ] Un signataire émis par une racine du premier jeu, horodaté par une autorité du second puis expiré, est jugé à la date que l'horodatage prouve : même verdict qu'avec un jeu unique qui contient les deux racines.
- [ ] Les données de révocation du chemin du signataire ne sont pas acceptées au titre d'une ancre du second jeu, ni l'inverse.
- [ ] Le niveau PAdES est celui qu'un jeu unique contenant l'union des deux donne sur le même fichier, et celui de DSS 6.5.1 configuré avec cette union (test de conformité sur le fichier de s51).
- [ ] Chaque horodatage jugé porte l'état de révocation de son autorité, sans changer aucun verdict : « révoqué » dès qu'une donnée authentique, émise par qui en a le droit, déclare révoqué ou suspendu un certificat du chemin autre que l'ancre, sans condition de date, de fraîcheur ni d'expiration ; « non révoqué » si chacun de ces certificats a une donnée authentique et qu'aucune ne le déclare révoqué ; « pas de donnée » sinon, et pour un horodatage sans chemin.
- [ ] Les fonctions existantes gardent leur signature et leurs résultats, et équivalent à donner le même jeu deux fois : les tests actuels de la crate passent sans être modifiés, et la campagne `corpus_differential` garde 0 écart nouveau.

### Notes for the agent
Risque principal : la date prouvée par les horodatages sert à juger le chemin du signataire dans le même appel ; chaque endroit qui lit les ancres (`validate.rs`, `level.rs`, `revocation.rs`, `chain.rs`) doit recevoir le bon jeu, sauf le niveau, structurel, qui reçoit l'union (ADR-0025, ADR-0032). Relever ces lectures une à une dans la recherche. Un essai jetable a montré que les deux jeux tiennent dans `validate.rs` et que les tests existants passent ; il ne couvrait pas l'état de révocation : si celui-ci demande de changer `crates/nacre-revocation/`, le signaler comme trou dans `Owns`. Les deux jeux sont une donnée de l'appelant, pas un interrupteur de `ValidationPolicy` : l'ADR-0026 ne s'applique donc pas. La forme de l'API (seconde fonction ou type qui porte les deux jeux) se tranche au plan ; les types publics ajoutés sont `#[non_exhaustive]`. Réutiliser la lecture de révocation existante, sans seconde lecture du jeton. Aucun code ne lit l'horloge système. Tests sur une PKI fictive. `docs/security/attacks/pades.md` et la documentation de la crate disent quand un jeu unique ne suffit pas ; ce texte part avec le code, pas avant.

## s54-unusable-revocation-data — Ne dire « non révoqué » d'une autorité que si une donnée le prouve pour tout son chemin
**As** développeur d'une application qui vérifie des signatures **I want** que l'état de révocation d'une autorité d'horodatage tienne compte des données inexploitables et du certificat que j'ai moi-même listé comme ancre **so that** « non révoqué » veuille toujours dire que rien, dans ce qui a été lu, ne dit le contraire.

- **Complexity**: 3
- **Depends on**: s53-separate-anchor-sets
- **Surface**: `endpoint`
- **Owns**: `crates/nacre-validate/`

### Acceptance criteria
- [ ] Une CRL signée par l'émetteur d'un certificat du chemin de l'autorité, mais sans `nextUpdate` ou portant une extension critique que Nacre ne traite pas, à côté d'une donnée saine et exploitable : `authority_revocation` vaut `NoData`, et non `NotRevoked`, sous `strict()` comme sous `dss()`.
- [ ] Même résultat pour une réponse OCSP du bon émetteur que la politique appliquée refuse à cause d'une extension critique.
- [ ] Une donnée exploitable qui déclare révoqué un certificat du chemin l'emporte : `Revoked`.
- [ ] Quand l'ancre qui termine le chemin n'est pas autosignée (le certificat de l'autorité lui-même, ou un intermédiaire), son état compte aussi : `Revoked` si une donnée signée par son émetteur la déclare révoquée, y compris si la racine est également listée, avant comme après l'expiration ; `NoData` si son émetteur ou la donnée manque ; `NotRevoked` seulement si une donnée le dit pour chaque certificat du chemin, ancre comprise.
- [ ] L'émetteur de cette ancre est cherché parmi les certificats du jeton, du CMS, du `/DSS` et des jeux d'ancres, et n'est retenu que si sa clé vérifie la signature de l'ancre ; il n'approuve rien d'autre.
- [ ] Une ancre autosignée n'est pas jugée, comme aujourd'hui.
- [ ] Une donnée qui n'est pas signée par un émetteur habilité ne change rien : personne ne peut changer l'état d'une autorité en ajoutant une donnée non authentique.
- [ ] Aucun verdict, niveau, défaut, chemin ni `best_signature_time` ne change ; les tests existants passent sans être modifiés, sauf ceux qui fixent les deux limites de s53, et la campagne garde 0 écart nouveau.
- [ ] La documentation d'`AuthorityRevocation` ne présente plus ces deux cas comme des limites.

### Notes for the agent
Suite de la revue de s53, décidée par le propriétaire le 2026-12-27, puis élargie le même jour au certificat listé comme ancre : les deux cas portent sur le même état, dans `declared` (`revocation.rs`) et `build_path` (`chain.rs`). RFC 5280 ne juge pas une ancre ; seul l'état informatif change ici, jamais un verdict. `NoData` est la réponse prudente : l'appelant ne conclut rien. Vérifier la signature et l'habilitation de l'émetteur avant de tenir compte d'une donnée inexploitable, et ne pas chercher à y lire un statut. Les entrées restent bornées comme en s53 : une recherche d'émetteur ne multiplie pas les vérifications avec la taille du fichier. Les données apportées par un horodatage de document n'alimentent toujours que cet état.

# Roadmap OSINT Console

Boussole pour faire évoluer l'app. Principe directeur : **en OSINT, on rebondit** — chaque
trouvaille (email, pseudo, domaine, IP…) relance une autre recherche. L'app matérialise ça
avec le **graphe d'enquête** (clic sur un nœud = relance le bon module).

Trois règles qui tranchent les choix d'ajout :

1. **Gratuit et sans clé d'abord.** Une source qui marche pour tous, sans inscription, prime.
   Les sources à clé arrivent en **option** (modèle HIBP : clé saisie dans Réglages, stockée
   en local, jamais versionnée, jamais renvoyée par l'API).
2. **Ça doit nourrir le graphe.** Une source qui ne produit pas de nœud pivotable est de
   moindre priorité qu'une qui relance l'enquête.
3. **Fiable, sinon rien.** Une source qui bloque les requêtes auto (Reddit) ou dont l'API est
   morte (Keybase post-Zoom) est écartée, même si elle « existe ».

---

## Couverture par catégorie OSINT

Taxonomie issue de la recherche initiale (osintguide, SpiderFoot, cartes OSINT). ✅ intégré ·
🟡 partiel · ❌ à faire.

| Catégorie | État | Dans l'app |
|---|---|---|
| **Pseudos / comptes** | ✅ | ~50 plateformes en direct + GitHub, Hacker News, Dev.to |
| **Email** | ✅ | Fuites (XposedOrNot, LeakCheck, HIBP si clé) + Gravatar |
| **Domaine / DNS** | ✅ | crt.sh, HackerTarget, DNS complet (MX/NS/SPF/DMARC), RDAP, Wayback, urlscan.io |
| **IP** | ✅ | Géoloc (ip-api), reverse IP, Shodan InternetDB (CVE), RDAP |
| **Personnes / noms** | 🟡 | Dorks Google/Bing ciblés (pas d'agrégateur dédié) |
| **Téléphone** | ✅ | Pays, opérateur, type de ligne, fuseaux (hors-ligne, phonenumbers) |
| **Images / médias** | ✅ | EXIF/GPS photo + métadonnées vidéo (ffprobe) + pistes détective |
| **Cartes / géoloc** | ✅ | Géoloc IP + GPS photo → liens carte + nœuds |
| **Archives** | ✅ | Wayback (1re/dernière capture) |
| **Code / dépôts** | ✅ | GitHub (profil, blog, email éventuel) |
| **Cryptomonnaie** | 🟡 | Bitcoin (blockchain.info) ; pas encore Ethereum / autres chaînes |
| **Documents / métadonnées** | 🟡 | Images/vidéo oui ; PDF / Office pas encore |
| **Fuites / dark web** | 🟡 | Fuites oui ; recherche dark web (.onion) non |
| **Threat intelligence** | 🟡 | CVE via Shodan ; réputation IP/domaine/fichier (VT, AbuseIPDB) non |
| **Entreprises / registres** | ❌ | RDAP whois seulement ; pas de registre société |
| **Transport (vols, navires)** | ❌ | Non (niche) |
| **Surveillance** | ✅ | Veille email/domaine/IP avec détection de nouveauté |

---

## À faire — priorisé

### P1 — Gratuit, sans clé, à forte valeur

- **Métadonnées PDF / Office** — mêmes pistes que la photo (auteur, logiciel, dates, GPS parfois).
  Réutilise le patron `photo_meta` + une lib de lecture. Nœud : fichier → auteur/outil.
- **Email → délivrabilité & fournisseur** — réutiliser `_dns_records` sur le domaine de l'email
  (MX présents = adresse plausible, + fournisseur mail). Quasi gratuit, déjà codé côté domaine.
- **Ethereum / chaînes EVM** — solde + nb de transactions via une API publique sans clé
  (ex. blockchair/ethplorer en lecture). Symétrique du module Bitcoin.
- **Recherche dark web** — requête sur un moteur .onion indexé en clearweb (Ahmia) :
  liens vers des mentions, sans jamais scraper ni contourner de protection.
- **Reverse image** — enrichir la carte Photo avec des liens de recherche inversée
  (Google Lens, Yandex, TinEye) construits à partir du fichier (déjà amorcé en « pistes détective »).

### P2 — Sources à clé, en option (modèle HIBP)

Puissantes mais nécessitent une inscription. À brancher derrière une clé saisie dans Réglages.

- **Shodan (complet)** — services, bannières, historique, bien au-delà d'InternetDB.
- **VirusTotal** — réputation domaine / IP / fichier, résolutions passives.
- **AbuseIPDB** — score d'abus d'une IP, catégories de signalements.
- **Censys** — vue hôtes/certificats complémentaire de Shodan.
- **Hunter.io / EmailRep** — emails d'un domaine, réputation d'un email.

### P3 — Niche / plus tard

- **Registres d'entreprises** (OpenCorporates — clé) : dirigeants, immatriculations.
- **Transport** : suivi de vols / navires (APIs dédiées, souvent à clé).
- **Agrégateur « personne »** : fusionner pseudo + email + nom en une fiche unique.

---

## Dette connue

- **ip-api.com** : offre gratuite en **HTTP** (pas HTTPS) et plafonnée à 45 req/min.
- **LeakCheck public** et **HackerTarget reverse IP** : rate-limités (résultats parfois vides).
- **Reddit / Keybase** : écartés (bot-bloqué / API morte). À ne réintégrer que via clé/OAuth.

---

## Hors périmètre (volontairement)

- **Pas de contournement de CAPTCHA ni de détection de bot**, même « ralenti ». Si un service
  n'a pas d'API ouverte, on ne scrape pas sa page — on l'écarte.
- **Pas de clés versionnées.** Tout secret reste local (`osint.db`, hors Git).
- Usage strictement **autorisé** (consentement / mandat / périmètre).

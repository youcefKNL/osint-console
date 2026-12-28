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

## 🎯 Direction en cours : Vérification de présence sur les réseaux

Quand un réseau bloque la sonde HTTP générique (mur de login/anti-bot → « non vérifiable »), brancher
une **vérif fiable via API publique sans clé** sur le hook `_RELIABLE` (jamais de contournement). Les
réseaux réellement murés restent en « à vérifier » (liens cliquables dans la fiche).

- ~~**TikTok**~~ — ✅ v0.57.0 : oembed public (`tiktok.com/oembed`) → présent/absent.
- ~~**HackerNews**~~ — ✅ v0.58.0 : API Firebase publique (`/v0/user/<u>.json`, data null = absent).
- ~~**Dailymotion**~~ — ✅ v0.59.0 : ajouté au catalogue + API publique sans clé
  (`api.dailymotion.com/user/<u>` : 200+id = présent, 404 = absent). Vérifié exact (pas de fuzzy :
  un pseudo bidon → 404). A confirmé un vrai compte lors d'un test réel.
- Testées sans solution keyless (restent « à vérifier ») : **Last.fm / Imgur / Giphy** (page répond 200
  à tout pseudo, API officielle exige une clé) ; **Steam** (`?xml=1` rate-limité 429 depuis datacenter,
  non fiable ici) ; **Spotify** (bloqué). **SoundCloud** marche déjà via la sonde générique.
- ~~**Mixcloud**~~ — ✅ v0.60.0 : API publique sans clé (`api.mixcloud.com/<u>/` : 200+username = présent,
  404 = absent). Retest app : spartacus → présent, bidon → absent.
- Behance écarté : page HTML (pas de JSON public exploitable sans clé).
- ~~**Kick**~~ — ✅ v0.61.0 : ajouté au catalogue + API publique sans clé
  (`kick.com/api/v2/channels/<u>` : 200+slug = présent, 404 = absent, exact). Retest app : xqc → présent.
- Écartés ce tour : **Vimeo** (`/api/v2` renvoie 404 même pour un vrai user) ; **Bandcamp** (fan page 200
  pour tout) ; **Flickr** marche déjà via la sonde générique (200/404).
- ~~**Chess.com**~~ — ✅ v0.62.0 : API publique sans clé (`api.chess.com/pub/player/<u>` : 200+username =
  présent, 404 = absent, exact). Retest app : hikaru → présent, bidon → absent.
- ~~**Lichess**~~ — ✅ v0.63.0 : API publique sans clé (`lichess.org/api/user/<u>` : 200+username = présent,
  404 = absent, exact). Retest app : thibault → présent, bidon → absent.
- ~~**AniList**~~ — ✅ v0.64.0 : ajouté au catalogue + API GraphQL publique sans clé (POST graphql.anilist.co,
  `User(name)` : non nul = présent, 404 = absent, exact). Retest app : Mel → présent, bidon → absent.
- **MyAnimeList (Jikan)** écarté : api.jikan.moe part en timeout depuis ce réseau (rate-limit datacenter, comme Steam).
## 🧰 Intégration d'outils OSINT existants (boucle)

- ~~**Holehe**~~ — ✅ v0.67.0 : bloc email, bouton « 🔎 Comptes liés ». `POST /api/osint/holehe` lance holehe
  (`--only-used`, parse stdout, pas de fichier → email non écrit sur disque). Testé app : test@gmail.com → 10 sites,
  bidon → 1 (comportement propre de holehe, pas un faux positif de parsing). Parseur pur testé. Dép ajoutée.
- ~~**PhoneInfoga**~~ — ✅ v0.68.0 : binaire Windows officiel dans `tools/` (gitignoré), bloc téléphone, bouton
  « 🔭 PhoneInfoga ». `POST /api/osint/phoneinfoga` → liens OSINT catégorisés. Testé app : numéro valide → 45 liens
  (5 catégories), invalide → 0. Parseur pur testé. Que des URLs de recherche (keyless, aucun contournement).
- ~~**Subfinder**~~ — ✅ v0.69.0 : binaire Windows officiel v2.17.0 dans `tools/` (gitignoré), bloc domaine,
  bouton « 🌐 Subfinder ». `POST /api/osint/subfinder` → sous-domaines passifs. Testé app : hackerone.com → 37, bidon → 0.
- ~~**ExifTool**~~ — ✅ v0.70.0 : installé via winget (OliverBetz.ExifTool v13.71), copié self-contained dans `tools/`
  (gitignoré). Bloc image, bouton « 🧰 ExifTool (tout fichier) ». `POST /api/osint/exiftool` (upload) → métadonnées
  complètes (`-json -G -n`), raccourci carte si GPS (clé Composite:GPSLatitude). Testé app : image GPS → 37 champs
  + GPS 48.8584/2.2945, texte → 15 champs. Parseur pur testé.
- ⚠️ **Amass** écarté : v5 = moteur + base SQLite (pas un stdout simple), redondant avec Subfinder → à faire côté Kali.
- ~~**theHarvester**~~ — ✅ v0.71.0 : appelé **dans Kali WSL (Hermes)** via `_run_wsl` (distro kali-linux, user sefyu).
  Bloc domaine, bouton « 🌾 theHarvester » → `POST /api/osint/theharvester` → emails + hôtes. Parseur pur testé.
  Plomberie WSL validée via l'app (`whoami`→sefyu) ; erreur propre si l'outil n'est pas installé.
  **Prérequis** : `wsl -d kali-linux -u sefyu -- sudo apt install -y theharvester` (sudo = mot de passe utilisateur).
- ~~**SpiderFoot**~~ — ✅ v0.72.0 : appelé **dans Kali WSL (Hermes)** via `_run_wsl`. Bloc domaine, bouton
  « 🕷️ SpiderFoot » → `POST /api/osint/spiderfoot` → `spiderfoot -s <cible> -u passive -q -o json`, résultats
  groupés par type d'événement. Parseur pur testé. Scan passif = **lent** (plusieurs min, timeout 240s).
  **Prérequis** : `apt install spiderfoot` dans Kali. Schéma JSON exact à valider en live une fois installé.
  cette machine Windows (binaires Go / apt Kali / exe à télécharger). Ce sont des outils **Kali → côté Hermes**.
  Voir OUTILS_OSINT.md § « Réalité d'installation » : voie A (WSL), B (binaires, accord requis) ou C (standalone Kali).
  Décision utilisateur requise avant de continuer la boucle d'intégration.

## 🔬 Recherche approfondie — on réutilise les outils OSINT existants (v0.66.0)

Plutôt que maintenir une liste de sites à la main, le bloc « Personne » a un bouton **🔬 Recherche approfondie**
qui lance **Maigret + Sherlock en parallèle** et **fusionne** les comptes trouvés (dédup par site, sources cumulées) :
chaque outil couvre des sites que l'autre rate. Endpoint `POST /api/osint/usernames_deep`, ~1-2 min, milliers de sites.
Testé via l'app : « github » → 303 comptes, les 2 outils contribuent. Déps ajoutées à requirements.txt.
Limite inchangée : ces outils ne contournent pas non plus l'anti-bot d'Instagram/X/Facebook (aucun outil légal ne le fait).

- ~~**Scratch**~~ — ✅ v0.65.0 : ajouté au catalogue + API publique sans clé (`api.scratch.mit.edu/users/<u>` :
  200+username = présent, 404 = absent, exact). Retest app : griffpatch → présent, bidon → absent.
- [ ] Reste de niche : 500px, Telegram t.me, Pinterest, Patreon, VSCO, Roblox (API 200 pour tout, moins net).
- Vraiment murés (aucune solution honnête) : Instagram, X/Twitter, Facebook, Twitch, Snapchat →
  restent en « à vérifier » (liens).

---

## Direction précédente : Historique & surveillance

Re-scanner des cibles surveillées et **signaler les changements dans le temps** (nouvelle fuite,
nouveau compte, nouveau sous-domaine). Le diff par cible existait déjà (`watch_check`) mais était
**éphémère** ; on ajoute un vrai journal daté.

- ~~**Journal persistant des changements**~~ — ✅ fait (v0.51.0) : table `watch_history`
  (`db.history_add` / `db.history_list`), alimentée par `watch_check` (sauf 1er passage = référence),
  exposée en `GET /api/watch/history`. Test offline (11 tests). `osint.db` jamais versionnée.
- ~~**Rendu front de l'historique**~~ — ✅ fait (v0.52.0) : panneau « 🕑 Historique des changements »
  sous la liste de surveillance ; chaque événement daté (`+ ajout` en rouge / `− disparu`) avec cible et
  type, rafraîchi à chaque contrôle (`loadWatch` → `loadHistory`). Validé bout-en-bout.
- ~~**Pastille d'alerte**~~ — ✅ fait (v0.53.0) : badge rouge « 🔴 N nouveauté(s) sous 24 h » sur l'en-tête
  de l'historique, calculé côté front depuis les timestamps (aucun nouvel endpoint ni état « vu »).
  Logique du filtre 24 h vérifiée. **Auto-re-scan périodique volontairement différé** : relancer
  check-all automatiquement taperait les APIs gratuites à chaque ouverture ; le déclencheur reste le
  bouton « Tout contrôler ». À rouvrir seulement si un vrai planificateur côté serveur est ajouté.
- ~~**Export de l'historique** (`.md`)~~ — ✅ fait (v0.54.0) : bouton « 📋 Exporter (.md) » sur l'en-tête du
  panneau Historique, via `dataToMarkdown({evenements})` + `downloadText` (une ligne par événement daté).
  Aperçu du rendu vérifié.

- ~~**Auto-re-scan serveur**~~ — ✅ fait (v0.55.0) : tâche de fond `asyncio` (`_watch_loop`/`_watch_cycle`)
  lancée au démarrage, qui relit le réglage `watch_interval_hours` et appelle `watch_check_all()` à
  l'intervalle choisi (borné 0..168 h, **0 = désactivé par défaut** pour ménager les APIs). Endpoints
  `GET/POST /api/watch/interval` + contrôle « ⏱️ Auto toutes les N h » dans l'en-tête Surveillance.
  `_watch_cycle` couvert par un test hors-ligne (12 tests). Un échec réseau ne tue pas la boucle ; un
  changement d'intervalle est pris au réveil suivant (pas d'interruption du sleep en cours).

**Direction bouclée (complète).** Surveillance = watchlist + diff + journal persistant + rendu daté +
alerte 24 h + export + **auto-re-scan serveur**. Plus rien en attente sur cette direction.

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
| **Personnes / noms** | ✅ | Dorks ciblés + **Fiche personne** : agrégateur live (fuites + GitHub + Gravatar + comptes) |
| **Téléphone** | ✅ | Pays, opérateur, type de ligne, fuseaux (hors-ligne, phonenumbers) |
| **Images / médias** | ✅ | EXIF/GPS photo + métadonnées vidéo (ffprobe) + pistes détective |
| **Cartes / géoloc** | ✅ | Géoloc IP + GPS photo → liens carte + nœuds |
| **Archives** | ✅ | Wayback (1re/dernière capture) |
| **Code / dépôts** | ✅ | GitHub (profil, blog, email éventuel) |
| **Cryptomonnaie** | ✅ | Bitcoin (blockchain.info) + Ethereum/ENS (Blockscout) ; autres chaînes plus tard |
| **Documents / métadonnées** | ✅ | Images, vidéo, **PDF + Office** (auteur, logiciel, société, dates) |
| **Fuites / dark web** | ✅ | Fuites (3 sources) + liens de recherche dark web/pastes (Ahmia, Intelligence X…) |
| **Threat intelligence** | ✅ | CVE (Shodan) ; réputation IP (AbuseIPDB) & domaine (VirusTotal) ; Shodan complet & Censys (clé) |
| **Entreprises / registres** | 🟡 | France : annuaire data.gouv (SIREN, dirigeants, siège) ; mondial (OpenCorporates) non |
| **Transport (vols, navires)** | ❌ | Non (niche) |
| **Surveillance** | ✅ | Veille email/domaine/IP avec détection de nouveauté |

---

## À faire — priorisé

### P1 — Gratuit, sans clé, à forte valeur

- ~~**Métadonnées PDF / Office**~~ — ✅ fait (v0.9.0) : carte Document, Office en stdlib, PDF via pypdf.
- ~~**Email → délivrabilité & fournisseur**~~ — ✅ fait (v0.10.0) : MX présents = adresse plausible
  + fournisseur mail, dans la carte Fuites ; le domaine devient un nœud pivotable.
- ~~**Ethereum / chaînes EVM**~~ — ✅ fait (v0.11.0) : solde, transactions, **nom ENS** et valeur USD
  via Blockscout (sans clé). Le nom ENS devient un nœud pivotable.
- ~~**Recherche dark web**~~ — ✅ fait (v0.12.0) : carte Personne → section « Dark web & pastes »
  (Ahmia, pastes, Intelligence X, grep.app), uniquement des liens de recherche.
- ~~**Reverse image**~~ — ✅ déjà présent : « pistes détective » de la carte Photo (liens Google Lens,
  Yandex, TinEye). À améliorer plus tard par un upload direct vers les moteurs.

### P2 — Sources à clé, en option (modèle HIBP)

Puissantes mais nécessitent une inscription. À brancher derrière une clé saisie dans Réglages.

- ~~**Shodan (complet)**~~ — ✅ fait (v0.20.0) : org, OS, services/bannières, tags, hostnames,
  domaines et CVE via l'API Shodan (clé) dans la carte IP, au-delà d'InternetDB. Clé optionnelle.
- ~~**VirusTotal**~~ — ✅ fait (v0.17.0, **domaine**) : détections malveillant/suspect/inoffensif,
  réputation et catégories dans la carte Domaine ; clé optionnelle (Réglages, locale). IP/fichier
  et résolutions passives : itérations suivantes.
- ~~**AbuseIPDB**~~ — ✅ fait (v0.16.0) : score d'abus (0-100), signalements, ISP/usage/domaine
  dans la carte IP ; clé optionnelle (Réglages, locale, modèle HIBP). Le domaine devient un nœud.
- ~~**Censys**~~ — ✅ fait (v0.21.0) : AS, géo, OS, services et noms DNS via Censys Search v2
  (API ID + secret) dans la carte IP ; identifiants optionnels, locaux.

**P2 terminé.** Prochaines priorités : la **fiabilisation** (durcir les faux positifs de présence
pseudo, voir Dette) et le **P3** ci-dessous.
- ~~**Hunter.io**~~ — ✅ fait (v0.18.0) : emails publics d'un domaine + format d'adresse, dans la
  carte Domaine ; chaque email devient un nœud pivotable (→ fuites, Gravatar). Clé optionnelle.
- ~~**EmailRep**~~ — ✅ fait (v0.19.0) : réputation d'un email (suspect, blacklisté, identifiants
  fuités, vu dans une fuite, profils liés) dans la carte Fuites ; clé optionnelle.

### P3 — Niche / plus tard

- ~~**Registres d'entreprises**~~ — ✅ fait (v0.23.0, **France**) : carte Entreprise via l'annuaire
  officiel data.gouv (gratuit, sans clé) — SIREN, dirigeants, siège, activité, état. OpenCorporates
  (mondial) exige désormais une clé → éventuelle option future. Pistes : dirigeant → nœud personne.
- ~~**Transport**~~ — ✅ fait (v0.25.0, **vols**) : carte Vol/avion via OpenSky Network (gratuit, sans
  clé) — position live, altitude, vitesse, pays par ICAO24 ou callsign ; lien carte + nœud graphe.
  Navires (AIS) non couverts (pas de source gratuite fiable sans clé) → éventuel plus tard.
- ~~**Agrégateur « personne »**~~ — ✅ fait (v0.24.0) : carte **Fiche personne** + endpoint
  `/api/osint/report` qui enchaîne nos sources (fuites, GitHub, Gravatar, domaine, comptes confirmés)
  en une fiche unique et alimente le graphe. Réutilise `osint_run.py`. Cible email **ou** pseudo.

**P3 terminé.** Prochaines pistes : fiabilisation continue (validation de présence par contenu),
option OpenCorporates mondial (clé), navires AIS, et polish de l'UI.
- ~~**Export de la fiche**~~ — ✅ fait (v0.26.0) : bouton « Exporter (.md) » sur la Fiche personne,
  génère un rapport Markdown côté client (fuites, GitHub, Gravatar, domaine, comptes). Sans réseau.
- ~~**Keybase (comptes vérifiés)**~~ — ✅ fait (v0.27.0) : pseudo → comptes liés **prouvés**
  cryptographiquement (Twitter, GitHub, Reddit, HN, sites) via l'API Keybase (gratuit, sans clé),
  dans la carte Personne (direct) + nœuds graphe. ✅ branché aussi dans la **Fiche personne**
  (v0.28.0) : comptes vérifiés affichés, dans le graphe et dans l'export Markdown.
- ~~**Clés SSH GitHub**~~ — ✅ fait (v0.29.0) : la section GitHub affiche les clés SSH **publiques**
  et leur empreinte SHA256 (via `/users/{login}/keys`, sans clé) — signal de corrélation d'identité
  (même empreinte = même personne sur plusieurs comptes). Piste : clés GPG, idem.
- ~~**GitLab**~~ — ✅ fait (v0.30.0) : profil GitLab public (nom, bio, localisation) via l'API v4
  (gratuit, sans clé), dans la carte Personne + nœud graphe. Deuxième plateforme de code après GitHub.
- ~~**Export du graphe en PNG**~~ — ✅ fait (v0.31.0) : bouton « 📷 PNG » qui exporte le graphe
  d'enquête (canvas vis-network, fond sombre) en image, côté client. Pour archiver un tableau.
- ~~**GitLab dans la Fiche personne**~~ — ✅ fait (v0.32.0) : l'agrégateur intègre aussi GitLab
  (affichage, graphe, export Markdown), au même titre que GitHub et Keybase.
- ~~**CLI à jour**~~ — ✅ fait (v0.33.0) : `osint_run.py` affiche désormais les clés SSH GitHub,
  GitLab et Keybase (comptes vérifiés), à parité avec l'interface web.
- ~~**Suite de tests**~~ — ✅ fait (v0.34.0) : `tests/test_osint.py` (hors-ligne) couvre l'empreinte
  SSH (vecteur fixe), les gardes sur entrée vide et la construction des liens. Lançable avec pytest
  ou en direct (`python tests/test_osint.py`). Filet anti-régression.
- ~~**Intégration continue**~~ — ✅ fait (v0.35.0) : workflow GitHub Actions (`.github/workflows/ci.yml`)
  qui installe les dépendances, compile et lance les tests hors-ligne à chaque push/PR. Badge au README.
  CI vérifiée verte (run #1 succès). Tests étendus à 8 (dorks, person_sources, empreinte stable) en v0.36.0.
- ~~**Présence : rate-limit ≠ absent**~~ — ✅ fait (v0.37.0) : un site qui répond 429 ou 5xx est
  désormais « non vérifiable » (avant : compté « absent », faux négatif). Logique `_status_to_exists`
  extraite et testée (9 tests).
- ~~**Front : pas de carte bloquée**~~ — ✅ fait (v0.38.0) : `postJSON` ne jette plus — en cas
  d'erreur réseau/HTTP il renvoie `{}`, donc la carte affiche « injoignable » au lieu de rester
  figée sur « Interrogation… ». Comportement vérifié (réseau KO, 500, OK).
- ~~**Doc des clés optionnelles**~~ — ✅ fait (v0.39.0) : README liste les 7 sources à clé, la carte
  enrichie et où obtenir chaque clé ; rappel que tout marche sans clé et que rien n'est versionné.
- ~~**.gitignore durci**~~ — ✅ fait (v0.40.0) : ajout de `.env.*`, `*.pem`, `*.key` (défense en
  profondeur contre un commit accidentel de secrets). Variantes vérifiées via `git check-ignore`.
- ~~**Source Reddit (pseudo)**~~ — ✅ fait (v0.41.0) : `reddit_intel` via `user/<pseudo>/about.json`
  (gratuit, sans clé) — ancienneté, karma, email vérifié, bio ; nœud pivotable dans le graphe.
  ⚠️ Gardé à la demande explicite de l'utilisateur **malgré la règle 3** : Reddit répond 403 aux
  requêtes auto depuis une IP datacenter (CI, Codespace). Marche depuis une IP résidentielle (usage
  local) ; se dégrade proprement en « rien » si bloqué, aucun plantage. **Aucun contournement.**

- ~~**Source npm (auteur)**~~ — ✅ fait (v0.42.0) : `npm_packages` via le registre public
  (`/-/v1/search?text=maintainer:`), sans clé, vérifié en live. Liste des paquets + **email
  mainteneur** (pivot email dans le graphe). Filtrage précis par le champ `maintainers`.

- ~~**Source Mastodon / fédiverse**~~ — ✅ fait (v0.43.0) : `mastodon_intel` via l'API `accounts/lookup`
  (gratuit, sans clé, vérifié en live). Accepte `pseudo` (cherché sur mastodon.social) ou
  `pseudo@instance`. Remonte abonnés, date, bio et surtout les **champs vérifiés** (GitHub, site
  perso…) comme nœuds pivotables. Limite assumée : un pseudo nu n'est cherché que sur mastodon.social.

- ~~**GitHub Gists**~~ — ✅ fait (v0.44.0) : `_github_gists` ajoute les gists publics d'un login à
  `github_intel` (sans clé, vérifié en live). Description, fichiers, URL — rendus dans la carte
  GitHub, le CLI et le graphe (fuites de code/notes). 

- ~~**Export .md des fiches IP et Domaine**~~ — ✅ fait (v0.45.0) : bouton « 📋 Exporter (.md) » sur
  les cartes IP et Domaine, via un sérialiseur générique `dataToMarkdown` (réutilisé, pas de code
  par champ). Rapport lisible à archiver/partager, comme la fiche personne.

- ~~**Fiche personne : couverture complète**~~ — ✅ fait (v0.46.0) : `person_report` agrège désormais
  aussi Reddit, npm, Mastodon, Hacker News, Dev.to (via `username_extras`, qui remplace deux appels
  réseau redondants). Liens rendus dans la fiche, le graphe et l'export `.md`. La fiche couvre enfin
  autant que la carte Pseudo.

- ~~**Export .md partout + libellé corrigé**~~ — ✅ fait (v0.47.0) : boutons « Exporter (.md) » aussi
  sur les cartes Entreprise et Vol (les 5 cartes sont désormais exportables via `dataToMarkdown`).
  Au passage, correction d'un libellé périmé (« OpenCorporates » → « annuaire des entreprises »,
  le back utilise l'API gouv française).

- ~~**Fiche : emails découverts pivotables**~~ — ✅ fait (v0.48.0) : `person_report` remonte les emails
  trouvés par pseudo (email mainteneur npm + email profil GitHub) comme nœuds email pivotables
  (pseudo → vrai email → fuites). Rendus fiche + graphe + export `.md`. Vérifié live.

- ~~**Mastodon : validation d'instance (anti-SSRF)**~~ — ✅ fait (v0.49.0) : `mastodon_intel` rejette
  une instance biscornue (`pseudo@instance`) via une regex `[a-z0-9.-]+` **avant** toute requête, au
  lieu de construire une URL vers un hôte arbitraire. Couvert par un test hors-ligne (10 tests).

- ~~**README à jour (v0.50.0)**~~ — ✅ fait : la liste des fonctions reflète enfin les sources ajoutées
  (Reddit, npm + email mainteneur, Mastodon, gists GitHub) et la **fiche personne agrégée** + les
  **exports `.md`** (Personne, IP, Domaine, Entreprise, Vol). Exemple CLI mis à jour.

### Backlog sources gratuites (prochains crans de la boucle)
- **PyPI (auteur)** — pseudo → paquets. ⚠️ pas d'API user→paquets sans clé (libraries.io exige une
  clé) ; piste : page profil HTML `pypi.org/user/<u>/` (parsing léger) ou laisser de côté.
- **Registres d'entreprises hors France** — selon besoin (UK Companies House a une API à clé gratuite).
- **Mastodon / fédiverse** — WebFinger `acct:user@instance` → profil, serveur (standard ouvert).
- **GitHub Gists** — gists publics d'un login (API déjà utilisée pour GitHub).
- **Autres registres d'entreprises** — au-delà de la France, selon besoin.

---

## Dette connue

- **ip-api.com** : offre gratuite en **HTTP** (pas HTTPS) et plafonnée à 45 req/min.
- **LeakCheck public** et **HackerTarget reverse IP** : rate-limités (résultats parfois vides).
- **Reddit / Keybase** : écartés (bot-bloqué / API morte). À ne réintégrer que via clé/OAuth.
- ~~**Présence pseudo = faux positifs**~~ — ✅ atténué (v0.22.0) : contrôle générique avec un pseudo
  bidon ; si le site le dit aussi « présent », il répond 200 à tout → « non vérifiable ». Un pseudo
  inexistant ne ressort plus « présent » nulle part. Reste imparfait pour les soft-404 dépendant du
  format du pseudo (validation par contenu/redirection = amélioration future).

---

## Hors périmètre (volontairement)

- **Pas de contournement de CAPTCHA ni de détection de bot**, même « ralenti ». Si un service
  n'a pas d'API ouverte, on ne scrape pas sa page — on l'écarte.
- **Pas de clés versionnées.** Tout secret reste local (`osint.db`, hors Git).
- Usage strictement **autorisé** (consentement / mandat / périmètre).

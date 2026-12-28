# OSINT Console

[![CI](https://github.com/youcefKNL/osint-console/actions/workflows/ci.yml/badge.svg)](https://github.com/youcefKNL/osint-console/actions/workflows/ci.yml)

Boîte à outils d'investigation en **sources ouvertes (OSINT)**, auto-hébergée, légère.
Extraite du module OSINT de RedOps pour être améliorée de façon autonome.

> **Cadre.** Usage d'investigation **autorisée** uniquement : consentement / mandat / périmètre.
> Sources **publiques et gratuites** seulement. Le mot de passe testé n'est **jamais** transmis
> (modèle k-anonymat HIBP : seuls 5 caractères d'un hash SHA-1 sont envoyés). La clé API HIBP et
> les cibles surveillées restent **en local** (`osint.db`, jamais versionné).

## Fonctionnalités

- **Graphe d'enquête** — chaque trouvaille devient un nœud ; **clique un nœud pour rebondir** (relance le
  bon module) : email → fuites & comptes, domaine → sous-domaines → IP, pseudo → comptes, etc.
- **Personne** — pseudo / email / nom / téléphone / domaine → liens & dorks prêts, + vérification de
  présence **en direct** du pseudo sur ~50 plateformes, + enrichissement **GitHub** (clés SSH + **gists**),
  **GitLab**, **Hacker News**, **Dev.to**, **Keybase** (comptes vérifiés), **Reddit**, **npm** (paquets +
  **email mainteneur**) et **Mastodon** (champs vérifiés) — bio, karma, liens → rebonds.
- **Fiche personne** — une cible (pseudo ou email) → **une fiche agrégée** réunissant fuites, GitHub,
  Gravatar, domaine, présence pseudo et tous les comptes/emails trouvés, avec **export `.md`**. Les
  cartes IP, Domaine, Entreprise et Vol s'exportent aussi en `.md`.
- **Fuites d'un email** — XposedOrNot + LeakCheck (gratuits, sans clé) + HaveIBeenPwned (si clé), fusionnés ; signale les
  identifiants à changer d'urgence.
- **Gravatar** — un email → son profil public et les **comptes liés** (réseaux sociaux) : d'excellents points de rebond.
- **Délivrabilité email** — le domaine a-t-il des MX (adresse plausible) et chez quel fournisseur (Google, Microsoft…).
- **Rebond email → pseudo** — retrouve le compte **GitHub** lié à l'email (via les commits), propose le pseudo probable,
  et teste ce pseudo en un clic sur ~50 plateformes. **Réputation email** (EmailRep) si une clé optionnelle est posée.
- **Mot de passe compromis ?** — HIBP Pwned Passwords en k-anonymat.
- **Domaine** — sous-domaines (crt.sh + HackerTarget), **DNS complet** (MX/NS/SPF/DMARC + fournisseur mail), whois (RDAP), **archive web** (Wayback) et **scans publics** (urlscan.io). **Réputation** (VirusTotal) et **emails du domaine** (Hunter.io) si une clé optionnelle est posée dans Réglages.
- **IP** — géolocalisation (ip-api.com), **domaines hébergés** (reverse IP), ports ouverts & CVE connues (Shodan InternetDB), RDAP ; tout gratuit, sans clé. **Réputation d'abus** (AbuseIPDB) et **détails complets d'hôte** (Shodan avec clé) si une clé optionnelle est posée dans Réglages.
- **Téléphone** — pays, opérateur, type de ligne, fuseaux & formats, **100% hors-ligne** (lib phonenumbers).
- **Bitcoin** — solde, nombre de transactions, total reçu/envoyé (blockchain.info).
- **Ethereum** — solde, transactions, **nom ENS**, valeur estimée (Blockscout).
- **Entreprise** — annuaire officiel des sociétés françaises (data.gouv, gratuit) : SIREN, **dirigeants**, siège, activité, état.
- **Fiche personne** — agrégateur : une cible (email **ou** pseudo) → fiche unique (fuites + GitHub + Gravatar + domaine + comptes confirmés), alimente le graphe, **export Markdown**.
- **Vol / avion** — position live d'un aéronef (OpenSky, gratuit) : altitude, vitesse, pays par ICAO24 ou callsign, lien carte.
- **Photo** — EXIF, GPS, appareil, miniature cachée, données après fin d'image (stégano), pistes détective.
- **Vidéo** — durée, appareil, date, GPS (nécessite `ffprobe`/ffmpeg).
- **Document (PDF / Office)** — auteur, logiciel, société, dates : les métadonnées trahissent souvent une identité.
- **Surveillance d'exposition** — garde l'empreinte du dernier contrôle d'un email/domaine/IP et
  signale ce qui est **nouveau** (nouvelle fuite, nouveau port/CVE, nouveau sous-domaine).

## Installation (une seule commande à coller dans le terminal)

Installe les outils manquants (git, Python), clone, prépare l'environnement et démarre. Rien d'autre à faire.

**Windows (PowerShell)** — installe via winget si besoin :

```powershell
if (-not (Get-Command git -EA SilentlyContinue)) { winget install -e --id Git.Git --accept-source-agreements --accept-package-agreements }
$py = $null; foreach ($c in 'py','python') { & $c --version *>$null 2>$null; if ($LASTEXITCODE -eq 0) { $py = $c; break } }
if (-not $py) { winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements }
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
if (-not $py) { foreach ($c in 'py','python') { & $c --version *>$null 2>$null; if ($LASTEXITCODE -eq 0) { $py = $c; break } }; if (-not $py) { $py = 'python' } }
if (-not (Test-Path osint-console)) { git clone https://github.com/youcefKNL/osint-console }
cd osint-console
if (-not (Test-Path .venv)) { & $py -m venv .venv; .\.venv\Scripts\python -m pip install -q -r requirements.txt }
Start-Process http://127.0.0.1:8800
.\.venv\Scripts\python run.py
```

**macOS / Linux (bash)** — installe via Homebrew / apt / dnf / pacman si besoin :

```bash
has() { command -v "$1" >/dev/null 2>&1; }
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
pkg() {
  if has brew; then brew install "$@"
  elif has apt-get; then $SUDO apt-get update -qq && $SUDO apt-get install -y "$@"
  elif has dnf; then $SUDO dnf install -y "$@"
  elif has pacman; then $SUDO pacman -Sy --noconfirm "$@"
  else echo "Installe git + python3 manuellement"; return 1; fi
}
has git || pkg git
has python3 || pkg python3
[ -d osint-console ] || git clone https://github.com/youcefKNL/osint-console
cd osint-console
if [ ! -d .venv ]; then
  python3 -m venv .venv 2>/dev/null || { pkg python3-venv; python3 -m venv .venv; }
  ./.venv/bin/python -m pip install -q -r requirements.txt
fi
echo "OSINT Console -> http://127.0.0.1:8800 (Ctrl+C pour arreter)"
./.venv/bin/python run.py
```

Puis ouvrir **http://127.0.0.1:8800**. Déjà cloné ? `start.bat` (Windows) ou `./start.sh` (macOS/Linux)
suffisent. Variables : `OSINT_HOST`, `OSINT_PORT`, `OSINT_DB`.

**`python run.py`** est le point d'entrée : il installe les dépendances pip (Maigret, Sherlock, Holehe…)
puis, sur Windows, télécharge les binaires officiels (Subfinder, PhoneInfoga, ExifTool) dans `tools/`
s'ils manquent — rien à installer à la main. C'est idempotent (un outil déjà présent n'est pas
re-téléchargé). Options : `--no-deps` (saute le pip install), `--provision` (installe sans démarrer).
Les outils Kali (theHarvester, SpiderFoot) restent optionnels et passent par WSL.

> macOS sans Homebrew : installe-le d'abord (https://brew.sh), ou installe Python depuis python.org.

### Sur GitHub (Codespaces)

Ouvrir dans un conteneur cloud GitHub, sans rien installer :
**[Ouvrir dans un Codespace](https://codespaces.new/youcefKNL/osint-console)** (ou bouton vert
*Code → Codespaces → Create codespace*).

Le `.devcontainer` installe les dépendances et démarre l'app automatiquement ; le port **8800**
s'ouvre en aperçu. Le port reste **privé** (visible seulement par toi, authentifié) — à garder ainsi
pour un outil OSINT. La base `osint.db` (clé HIBP, cibles) est éphémère : recréée dans le Codespace,
jamais versionnée. Un Codespace ne tourne que quand il est allumé (heures gratuites limitées/mois).

**Lien direct du front :** le serveur sert le front **et** l'API sur le même port, donc le « lien
du front » = l'URL du port 8800. Une fois le Codespace lancé : onglet **Ports** → ligne **8800** →
copie l'**adresse transférée**, de la forme `https://<nom-du-codespace>-8800.app.github.dev/`.
C'est un lien **privé** (ton login GitHub) et **temporaire** (uniquement tant que le Codespace
tourne) — il n'existe donc **pas** de lien fixe à écrire ici à l'avance. Pour une URL **publique et
permanente**, il faut un hébergeur externe (Render, Hugging Face Spaces…), pas GitHub.

## En ligne de commande

Un rapport complet pour une cible sans ouvrir l'interface, via les mêmes sources gratuites
publiques (pause polie entre chaque requête, aucun contournement de protection anti-bot) :

```bash
python osint_run.py youcef@exemple.fr     # cible = email (fuites, GitHub, Gravatar, domaine, pseudos)
python osint_run.py youcefKNL             # cible = pseudo (~50 plateformes, GitHub+gists, GitLab, HN, Dev.to, Reddit, npm, Mastodon)
python osint_run.py youcef@exemple.fr --delay 3   # pauses de 3 s entre les sources
```

## Roadmap

Ce qui est fait, ce qui reste (priorisé, gratuit vs à clé) et les principes d'ajout : voir
**[ROADMAP.md](ROADMAP.md)**.

## Pile

FastAPI + SQLite + JS vanilla. Cœur OSINT en stdlib `urllib` (zéro dépendance réseau externe) ;
dépendances : FastAPI/uvicorn (serveur), `python-multipart` (upload), Pillow + pillow-heif
(EXIF photo, HEIC iPhone), `phonenumbers` (analyse de numéros, hors-ligne). Le graphe utilise
vis-network (CDN).

## Clés API optionnelles

Tout fonctionne **sans aucune clé** (sources gratuites publiques). Chaque clé ci-dessous **enrichit**
une carte ; colle-la dans ⚙ **Réglages**. Elles sont stockées dans `osint.db` (local), **jamais**
renvoyées par l'API ni versionnées, et enregistrer une clé n'efface pas les autres.

| Source | Carte enrichie | Où obtenir une clé (gratuit/essai) |
|--------|----------------|-------------------------------------|
| **HaveIBeenPwned** | Fuites email | haveibeenpwned.com/API/Key |
| **AbuseIPDB** | IP (réputation d'abus) | abuseipdb.com/account/api |
| **VirusTotal** | Domaine (réputation) | virustotal.com → compte → API key |
| **Hunter.io** | Domaine (emails) | hunter.io → API |
| **EmailRep** | Réputation email | emailrep.io/key |
| **Shodan** | IP (détails d'hôte) | account.shodan.io |
| **Censys** | IP (ID + secret) | search.censys.io/account/api |

Sans clé, la recherche de fuites utilise XposedOrNot + LeakCheck (gratuits, couverture partielle),
et les cartes IP/Domaine conservent leurs sources gratuites (ip-api, Shodan InternetDB, crt.sh, etc.).

## Licence

**PolyForm Noncommercial 1.0.0** — voir [LICENSE](LICENSE). Auteur : [youcefKNL](https://github.com/youcefKNL).

Tu peux l'**utiliser, l'étudier et le modifier** librement **à des fins non commerciales** (usage
perso, recherche, éducation). **Interdit sans accord écrit de l'auteur** : tout **usage commercial**,
la **revente**, l'intégration dans un produit ou service payant, et la réutilisation du code ou de
son contenu pour **entraîner des modèles d'IA** à des fins commerciales.

> ⚠️ Une licence est un **cadre légal, pas un verrou technique** : elle n'empêche pas physiquement
> un robot ou une IA de lire un dépôt **public**, elle rend l'usage commercial **non autorisé** (et
> attaquable). Le seul vrai verrou technique serait de passer le dépôt en **privé**.

Outil destiné à l'auto-évaluation d'exposition et aux missions d'investigation autorisées.
L'utilisateur est responsable du respect du cadre légal et du périmètre.

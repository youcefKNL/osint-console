# OSINT Console

Boîte à outils d'investigation en **sources ouvertes (OSINT)**, auto-hébergée, légère.
Extraite du module OSINT de RedOps pour être améliorée de façon autonome.

> **Cadre.** Usage d'investigation **autorisée** uniquement : consentement / mandat / périmètre.
> Sources **publiques et gratuites** seulement. Le mot de passe testé n'est **jamais** transmis
> (modèle k-anonymat HIBP : seuls 5 caractères d'un hash SHA-1 sont envoyés). La clé API HIBP et
> les cibles surveillées restent **en local** (`osint.db`, jamais versionné).

## Fonctionnalités

- **Personne** — pseudo / email / nom / téléphone / domaine → liens & dorks prêts, + vérification de
  présence **en direct** du pseudo sur ~24 plateformes.
- **Fuites d'un email** — XposedOrNot + LeakCheck (gratuits, sans clé) + HaveIBeenPwned (si clé), fusionnés ; signale les
  identifiants à changer d'urgence.
- **Mot de passe compromis ?** — HIBP Pwned Passwords en k-anonymat.
- **Domaine** — sous-domaines (crt.sh + HackerTarget), résolution DNS, whois (RDAP).
- **IP** — ports ouverts & CVE connues (Shodan InternetDB, gratuit), RDAP.
- **Photo** — EXIF, GPS, appareil, miniature cachée, données après fin d'image (stégano), pistes détective.
- **Vidéo** — durée, appareil, date, GPS (nécessite `ffprobe`/ffmpeg).
- **Surveillance d'exposition** — garde l'empreinte du dernier contrôle d'un email/domaine/IP et
  signale ce qui est **nouveau** (nouvelle fuite, nouveau port/CVE, nouveau sous-domaine).

## Lancer

```bash
# Linux / macOS
./start.sh
# Windows
start.bat
```

Puis ouvrir **http://127.0.0.1:8800**. Au premier lancement, un environnement Python est créé et les
dépendances installées. Variables : `OSINT_HOST`, `OSINT_PORT`, `OSINT_DB`.

### Sur GitHub (Codespaces)

Ouvrir dans un conteneur cloud GitHub, sans rien installer :
**[Ouvrir dans un Codespace](https://codespaces.new/youcefKNL/osint-console)** (ou bouton vert
*Code → Codespaces → Create codespace*).

Le `.devcontainer` installe les dépendances et démarre l'app automatiquement ; le port **8800**
s'ouvre en aperçu. Le port reste **privé** (visible seulement par toi, authentifié) — à garder ainsi
pour un outil OSINT. La base `osint.db` (clé HIBP, cibles) est éphémère : recréée dans le Codespace,
jamais versionnée. Un Codespace ne tourne que quand il est allumé (heures gratuites limitées/mois).

## Pile

FastAPI + SQLite + JS vanilla. Cœur OSINT en stdlib `urllib` (zéro dépendance réseau externe) ;
seules dépendances : FastAPI/uvicorn (serveur), `python-multipart` (upload), Pillow (EXIF photo).

## Clé HaveIBeenPwned (optionnelle)

⚙ Réglages → colle ta clé. Elle est stockée dans `osint.db` (local) et **jamais** renvoyée par l'API.
Sans clé, la recherche de fuites utilise XposedOrNot seul (couverture partielle).

## Licence / usage

Outil destiné à l'auto-évaluation d'exposition et aux missions d'investigation autorisées.
L'utilisateur est responsable du respect du cadre légal et du périmètre.

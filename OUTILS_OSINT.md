# Outils OSINT à intégrer — inventaire GitHub / Kali

Objectif : brancher dans OSINT Console des **outils existants et maintenus** plutôt que recoder à la main.
Même logique que la « Recherche approfondie » (Maigret + Sherlock en parallèle, sous-processus → JSON → fusion).

## Règles d'intégration (non négociables)

- ✅ **On intègre** : outils en ligne de commande, sortie exploitable (JSON/CSV/texte), sources **publiques sans clé**
  (ou clé **à toi**, stockée dans `osint.db` comme HIBP).
- ⚠️ **Clé requise** : utilisable seulement si tu fournis **ta** clé (compte dev à toi). Pas de clé partagée, jamais versionnée.
- ⛔ **On n'intègre pas** : tout ce qui **contourne un anti-bot / un login / un CAPTCHA** ou viole les CGU d'une plateforme
  (scrapers Instagram/X/Facebook, résolveurs de CAPTCHA…). Aucun outil ne débloque légalement ces murs.

Légende priorité : **T1** = branchement facile, keyless, légitime · **T2** = utile mais clé/plus lourd · **T3** = à éviter.

---

## 1. Agrégateurs / frameworks (couvrent plusieurs catégories)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **SpiderFoot** | Moteur modulaire (comptes, email, domaine, IP, fuites…), serveur + API + export JSON | GitHub / Kali / pip | **T1** (modules keyless) / T2 (modules à clé) |
| **theHarvester** | Emails, sous-domaines, hôtes, noms depuis sources publiques | GitHub / Kali / pip | **T1** (sortie JSON/XML) |
| **Recon-ng** | Framework à modules + base de données | GitHub / Kali | T2 (beaucoup de modules à clé) |
| **OSINT Framework** | Annuaire web de liens (pas un outil CLI) | web | Référence seulement |

## 2. Pseudo / comptes (notre bloc « Pseudo »)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **Maigret** | ~3000 sites, extrait aussi des infos | GitHub / pip | ✅ **intégré** |
| **Sherlock** | ~400 sites, rapide | GitHub / Kali / pip | ✅ **intégré** |
| **Blackbird** | Recherche de comptes par pseudo | GitHub | T1 (doublon partiel de Maigret) |
| **WhatsMyName** | Liste communautaire de sites (données JSON) | GitHub | T1 (réutiliser la data) |
| **Social-Analyzer** | Analyse de présence + scoring | GitHub / pip | T2 (plus lourd) |

## 3. Email (notre bloc « Fuites email » / fiche)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| ~~**Holehe**~~ ✅ | Un email → sites où il est **inscrit** | GitHub / pip | ✅ **intégré v0.67.0** (bloc email) |
| **Mosint** | OSINT email agrégé (fuites, réseaux, DNS) | GitHub | T2 (certaines sources à clé) |
| **h8mail** | Chasse aux fuites d'email | GitHub / pip | T2 (sources premium à clé) |
| **EmailRep** | Réputation d'un email | API | T2 (clé) |

## 4. Fuites / breaches (déjà : HIBP + XposedOrNot + LeakCheck)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **HaveIBeenPwned** | Fuites par email (déjà branché) | API | ✅ (ta clé) |
| **Dehashed** | Fuites détaillées | API | T2 (clé payante) |
| **h8mail** | Agrège plusieurs sources | pip | T2 |

## 5. Téléphone (notre bloc « Téléphone »)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **PhoneInfoga** | Recon numéro : opérateur, type, empreintes, scanners | GitHub / Kali | **T1** (mode `serve`/JSON, complète `phonenumbers`) |

## 6. Domaine / DNS / sous-domaines (notre bloc « Domaine »)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **Amass** (OWASP) | Énumération de sous-domaines, cartographie | GitHub / Kali | **T1** (JSON ; keyless + clés optionnelles) |
| **Subfinder** (ProjectDiscovery) | Sous-domaines, très rapide | GitHub / Kali | **T1** (JSON) |
| **theHarvester** | Sous-domaines + emails | Kali | T1 |
| **dnsrecon / dnsenum** | Recon DNS classique | Kali | T1 |
| **Sublist3r / assetfinder** | Sous-domaines via moteurs | GitHub | T1 |

## 7. IP / infrastructure (notre bloc « IP »)

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **Shodan** (CLI) | Exposition de services par IP | pip / Kali | T2 (ta clé) |
| **Censys** | Idem, autre base | API | T2 (clé) |
| **Netlas / ZoomEye** | Moteurs d'infra | API | T2 (clé) |

## 8. Métadonnées / fichiers / documents

| Outil | Rôle | Source | Fit |
|---|---|---|---|
| **ExifTool** | Métadonnées images/vidéos/docs | Kali / GitHub | **T1** (complète notre analyse image/PDF) |
| **Metagoofil** | Métadonnées de docs publics d'un domaine | Kali | T1 |
| **FOCA** | Métadonnées (GUI Windows) | GitHub | T3 (GUI, pas scriptable) |

## 9. À ÉVITER (contournement / CGU) — T3

| Outil | Pourquoi on ne l'intègre pas |
|---|---|
| **Twint** | Scraping Twitter/X → anti-bot + CGU, cassé la plupart du temps |
| **Instaloader** | Instagram derrière login/anti-bot → contournement |
| **snscrape** | Scraping réseaux (X, IG…) → zone grise CGU/anti-bot |
| Résolveurs de CAPTCHA, proxys anti-détection | Contournement explicite |

> Ces outils ne « débloquent » pas les gros réseaux : ils franchiraient des protections. Hors périmètre, quel que soit l'usage.

---

## Ordre d'intégration proposé (du plus rentable au moins)

1. **Holehe** → bloc email : « sur quels sites cet email est inscrit » (keyless, gros gain, parallèle comme Maigret/Sherlock).
2. **PhoneInfoga** → bloc téléphone (JSON).
3. **theHarvester** / **Subfinder** / **Amass** → bloc domaine (sous-domaines + emails).
4. **ExifTool** → analyse de fichiers/images.
5. **SpiderFoot** → mode « enquête complète » (optionnel, plus lourd, à lancer en tâche de fond).
6. **Shodan** (T2) → bloc IP, seulement si tu fournis ta clé.

Chaque intégration suit le même patron testé : sous-processus en parallèle → parseur **pur testé** → fusion → endpoint + bouton.

---

## ⚙️ Réalité d'installation sur CETTE machine (Windows, sans Go/apt/Docker)

Vérifié le 2026-12-28. Seuls les outils **pip purs** s'intègrent automatiquement ici :

| Outil | Installable ici ? | Où il vit vraiment |
|---|---|---|
| Maigret, Sherlock, Holehe | ✅ pip | **intégrés** (v0.66–0.67) |
| ~~**PhoneInfoga**~~ ✅ | ⬇️ binaire Windows téléchargé dans `tools/` | **intégré v0.68.0** (bloc téléphone) |
| ~~**theHarvester**~~ ✅ | 🐧 appelé dans Kali WSL (Hermes) | **intégré v0.71.0** (bloc domaine) — nécessite `apt install theharvester` |
| ~~**Subfinder**~~ ✅ | ⬇️ binaire Windows dans `tools/` | **intégré v0.69.0** (bloc domaine) |
| **Amass** | ❌ binaire Go | Kali / release GitHub |
| ~~**ExifTool**~~ ✅ | ⬇️ via winget (OliverBetz.ExifTool) dans `tools/` | **intégré v0.70.0** (bloc image, tout fichier) |
| ~~**SpiderFoot**~~ ✅ | 🐧 appelé dans Kali WSL (Hermes) | **intégré v0.72.0** (bloc domaine, scan passif) — nécessite `apt install spiderfoot` |

**Conclusion** : le reste de la liste, c'est l'outillage **Kali** → il vit côté **Hermes (Kali WSL2)**, pas dans ce venv Windows.
Trois voies possibles, à trancher avec l'utilisateur :
- **A.** L'app appelle ces outils **dans Kali via WSL** (`wsl -d … theharvester …`) — nécessite qu'ils soient installés dans Hermes.
- **B.** Télécharger les **binaires officiels** (PhoneInfoga/Subfinder/Amass/ExifTool ont des builds Windows) — nécessite l'accord explicite (téléchargement d'exécutables). **← voie choisie.**
- **C.** Garder l'app aux outils pip (fait) et utiliser les outils Kali en **standalone** dans Hermes.

### Binaires externes (`tools/`, gitignorés — à retélécharger par machine)

Le code cherche chaque binaire dans `tools/<nom>/<nom>.exe` (sinon le PATH / Kali). Les binaires ne sont **pas versionnés**.

| Outil | Source officielle |
|---|---|
| PhoneInfoga | `github.com/sundowndev/phoneinfoga` → releases → `phoneinfoga_Windows_x86_64.tar.gz` → `tools/phoneinfoga/phoneinfoga.exe` |
| Subfinder | `github.com/projectdiscovery/subfinder` → releases (zip Windows) → `tools/subfinder/subfinder.exe` |
| Amass | `github.com/owasp-amass/amass` → releases (zip Windows) → `tools/amass/amass.exe` |
| ExifTool | `exiftool.org` → Windows exe → `tools/exiftool/exiftool.exe` |

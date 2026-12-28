"""Module OSINT — investigation en sources ouvertes.

Trois volets :
  1. PERSONNE  : pseudo / email / nom / téléphone / domaine → vérification de présence
     sur des dizaines de plateformes + requêtes (dorks) prêtes à l'emploi.
  2. PHOTO     : extraction des métadonnées (EXIF), géolocalisation GPS, appareil,
     date, logiciel, miniature cachée, données ajoutées après l'image (stégano).
  3. FUITES    : exposition sur le dark web via sources *gratuites* de breach-intel
     (XposedOrNot, HIBP Pwned Passwords en k-anonymat) — quels sites compromis,
     quels identifiants changer en urgence.

Cadre : usage d'investigation AUTORISÉE (consentement, mandat, périmètre). Sources
publiques uniquement. Aucun scraping de marketplace illégale. Le mot de passe testé
n'est JAMAIS transmis (seul un préfixe de hash SHA-1 l'est — modèle k-anonymat HIBP).
"""
from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "Mozilla/5.0 (RedOps OSINT; authorized investigation)"}

# ───────────────────────── 1. PERSONNE : plateformes & dorks ─────────────────────────
# name -> (url template {u}, catégorie). Vérification de présence par pseudo.
PLATFORMS = {
    "GitHub": ("https://github.com/{u}", "dev"),
    "GitLab": ("https://gitlab.com/{u}", "dev"),
    "Reddit": ("https://www.reddit.com/user/{u}", "forum"),
    "X (Twitter)": ("https://x.com/{u}", "social"),
    "Instagram": ("https://www.instagram.com/{u}/", "social"),
    "TikTok": ("https://www.tiktok.com/@{u}", "social"),
    "YouTube": ("https://www.youtube.com/@{u}", "social"),
    "Twitch": ("https://www.twitch.tv/{u}", "stream"),
    "Kick": ("https://kick.com/{u}", "stream"),
    "Facebook": ("https://www.facebook.com/{u}", "social"),
    "Pinterest": ("https://www.pinterest.com/{u}/", "social"),
    "Medium": ("https://medium.com/@{u}", "blog"),
    "Steam": ("https://steamcommunity.com/id/{u}", "gaming"),
    "Telegram": ("https://t.me/{u}", "messaging"),
    "Keybase": ("https://keybase.io/{u}", "dev"),
    "Spotify": ("https://open.spotify.com/user/{u}", "music"),
    "SoundCloud": ("https://soundcloud.com/{u}", "music"),
    "Patreon": ("https://www.patreon.com/{u}", "social"),
    "DeviantArt": ("https://www.deviantart.com/{u}", "art"),
    "Vimeo": ("https://vimeo.com/{u}", "video"),
    "Dailymotion": ("https://www.dailymotion.com/{u}", "video"),
    "Flickr": ("https://www.flickr.com/people/{u}", "photo"),
    "Dribbble": ("https://dribbble.com/{u}", "design"),
    "Behance": ("https://www.behance.net/{u}", "design"),
    "HackerNews": ("https://news.ycombinator.com/user?id={u}", "forum"),
    "ProductHunt": ("https://www.producthunt.com/@{u}", "startup"),
    "Gravatar": ("https://gravatar.com/{u}", "identity"),
    "Mastodon": ("https://mastodon.social/@{u}", "social"),
    "Threads": ("https://www.threads.net/@{u}", "social"),
    "Snapchat": ("https://www.snapchat.com/add/{u}", "social"),
    "VK": ("https://vk.com/{u}", "social"),
    "Linktree": ("https://linktr.ee/{u}", "identity"),
    "npm": ("https://www.npmjs.com/~{u}", "dev"),
    "PyPI": ("https://pypi.org/user/{u}/", "dev"),
    "Docker Hub": ("https://hub.docker.com/u/{u}", "dev"),
    "CodePen": ("https://codepen.io/{u}", "dev"),
    "Replit": ("https://replit.com/@{u}", "dev"),
    "Kaggle": ("https://www.kaggle.com/{u}", "dev"),
    "HackerOne": ("https://hackerone.com/{u}", "security"),
    "Bugcrowd": ("https://bugcrowd.com/{u}", "security"),
    "Last.fm": ("https://www.last.fm/user/{u}", "music"),
    "Mixcloud": ("https://www.mixcloud.com/{u}/", "music"),
    "Chess.com": ("https://www.chess.com/member/{u}", "gaming"),
    "Lichess": ("https://lichess.org/@/{u}", "gaming"),
    "AniList": ("https://anilist.co/user/{u}", "anime"),
    "Scratch": ("https://scratch.mit.edu/users/{u}", "coding"),
    "Letterboxd": ("https://letterboxd.com/{u}/", "social"),
    "Goodreads": ("https://www.goodreads.com/{u}", "social"),
    "About.me": ("https://about.me/{u}", "identity"),
    "Ko-fi": ("https://ko-fi.com/{u}", "social"),
    "Buy Me a Coffee": ("https://www.buymeacoffee.com/{u}", "social"),
    "Quora": ("https://www.quora.com/profile/{u}", "forum"),
    "Imgur": ("https://imgur.com/user/{u}", "photo"),
    "Wattpad": ("https://www.wattpad.com/user/{u}", "social"),
    "Fiverr": ("https://www.fiverr.com/{u}", "freelance"),
    "500px": ("https://500px.com/p/{u}", "photo"),
    "Giphy": ("https://giphy.com/{u}", "media"),
}

# Statuts HTTP considérés comme "profil existant" par défaut (200), sinon absent.
_EXISTS_OK = {200}


def _dork(engine: str, q: str) -> str:
    base = {"google": "https://www.google.com/search?q=",
            "bing": "https://www.bing.com/search?q=",
            "duck": "https://duckduckgo.com/?q="}[engine]
    return base + urllib.parse.quote(q)


def person_sources(username: str = "", email: str = "", name: str = "",
                   phone: str = "", domain: str = "") -> dict:
    """Construit les liens/dorks OSINT (sans requête réseau)."""
    out: dict = {"platforms": [], "dorks": [], "breach_links": [], "darkweb": []}

    if username:
        for site, (tpl, cat) in PLATFORMS.items():
            out["platforms"].append({"site": site, "category": cat, "url": tpl.format(u=urllib.parse.quote(username))})
        out["dorks"].append({"label": f"Pseudo « {username} » (Google)", "url": _dork("google", f'"{username}"')})

    if name:
        q = f'"{name}"'
        out["dorks"] += [
            {"label": "Nom exact (Google)", "url": _dork("google", q)},
            {"label": "Nom + LinkedIn", "url": _dork("google", f'{q} site:linkedin.com')},
            {"label": "Nom + réseaux (FB/IG/X)", "url": _dork("google", f'{q} (site:facebook.com OR site:instagram.com OR site:x.com)')},
            {"label": "Nom + CV / PDF", "url": _dork("google", f'{q} (CV OR resume) filetype:pdf')},
            {"label": "Nom + documents divulgués", "url": _dork("google", f'{q} (filetype:pdf OR filetype:xlsx OR filetype:docx)')},
            {"label": "Nom (Bing)", "url": _dork("bing", q)},
        ]
    if email:
        out["dorks"] += [
            {"label": "Email exact (Google)", "url": _dork("google", f'"{email}"')},
            {"label": "Email + pastebin/fuites", "url": _dork("google", f'"{email}" (site:pastebin.com OR site:ghostbin.com OR "leak")')},
            {"label": "Gravatar (profil lié à l'email)", "url": "https://gravatar.com/" + hashlib.md5(email.strip().lower().encode()).hexdigest()},
        ]
        out["breach_links"] += [
            {"label": "HaveIBeenPwned", "url": "https://haveibeenpwned.com/account/" + urllib.parse.quote(email)},
            {"label": "XposedOrNot", "url": "https://xposedornot.com/analytics?email=" + urllib.parse.quote(email)},
            {"label": "Intelligence X", "url": "https://intelx.io/?s=" + urllib.parse.quote(email)},
        ]
    if phone:
        p = phone.strip()
        out["dorks"] += [
            {"label": "Téléphone exact (Google)", "url": _dork("google", f'"{p}"')},
            {"label": "Téléphone (variantes)", "url": _dork("google", f'"{p}" OR "{p.replace(" ", "")}"')},
            {"label": "Truecaller", "url": "https://www.truecaller.com/search/fr/" + urllib.parse.quote(p)},
        ]
    if domain:
        d = domain.strip()
        out["dorks"] += [
            {"label": "Emails du domaine (Google)", "url": _dork("google", f'"@{d}"')},
            {"label": "Fichiers exposés du domaine", "url": _dork("google", f'site:{d} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:env)')},
            {"label": "Sous-domaines (crt.sh)", "url": "https://crt.sh/?q=%25." + urllib.parse.quote(d)},
            {"label": "Wayback Machine", "url": "https://web.archive.org/web/*/" + urllib.parse.quote(d) + "/*"},
        ]
        out["breach_links"].append({"label": "HIBP — domaine", "url": "https://haveibeenpwned.com/DomainSearch"})

    # Dark web & pastes : uniquement des liens de recherche (aucun scrape, aucun .onion ouvert ici).
    term = (email or username or domain or name or "").strip()
    if term:
        q = urllib.parse.quote(term)
        out["darkweb"] = [
            {"label": "Ahmia (moteur .onion)", "url": "https://ahmia.fi/search/?q=" + q},
            {"label": "Pastes & fuites (Google)", "url": _dork("google",
                f'"{term}" (site:pastebin.com OR site:ghostbin.com OR site:throwbin.io OR site:rentry.co OR "paste" OR "leak" OR "dump")')},
            {"label": "Intelligence X", "url": "https://intelx.io/?s=" + q},
            {"label": "Code public (grep.app)", "url": "https://grep.app/search?q=" + q},
        ]
    return out


# Pseudo improbable : s'il est « présent » sur un site, c'est que le site répond 200 à n'importe quoi.
_CONTROL_USER = "zzqx9q7wkz0null404zz"
# Codes « on ne peut pas conclure » : rate-limit / erreur serveur → ni présent ni absent.
_UNSURE_CODES = {429, 500, 502, 503, 504}


def _status_to_exists(code: int):
    """Mappe un code HTTP → True (présent) / False (absent) / None (indécidable)."""
    if code in _UNSURE_CODES:
        return None
    return code in _EXISTS_OK


def _http_exists(url: str):
    """True si la page existe (200), False si absente, None si injoignable/indécidable."""
    try:
        req = urllib.request.Request(url, headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=7) as r:
            return _status_to_exists(r.status)
    except urllib.error.HTTPError as e:
        return _status_to_exists(e.code)
    except Exception:
        return None


def _probe(site: str, cat: str, tpl: str, username: str) -> dict:
    url = tpl.format(u=urllib.parse.quote(username))
    exists = _http_exists(url)
    if exists is None:
        status = "non vérifiable"
    elif exists:
        # Anti-faux-positif : si un pseudo bidon est aussi « présent », le site n'est pas fiable.
        if _http_exists(tpl.format(u=urllib.parse.quote(_CONTROL_USER))) is True:
            exists, status = None, "non vérifiable"
        else:
            status = "présent"
    else:
        status = "absent"
    return {"site": site, "category": cat, "url": url, "status": status, "exists": exists}


def _tiktok_exists(username: str):
    """TikTok via l'oembed PUBLIC (sans login ni contournement) : 200 = présent, 400/404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://www.tiktok.com/oembed?url="
                           + urllib.parse.quote("https://www.tiktok.com/@" + username), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("author_name"):
        return True
    return False if st in (400, 404) else None


def _hn_exists(username: str):
    """Hacker News via l'API Firebase PUBLIQUE (sans clé) : data non nulle = présent, null = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://hacker-news.firebaseio.com/v0/user/"
                           + urllib.parse.quote(username) + ".json", timeout=8)
    except Exception:  # noqa: BLE001
        return None
    return bool(d) if st == 200 else None


def _dailymotion_exists(username: str):
    """Dailymotion via l'API PUBLIQUE sans clé (api.dailymotion.com/user/<u>) : 200+id = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://api.dailymotion.com/user/" + urllib.parse.quote(username), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("id"):
        return True
    return False if st == 404 else None


def _mixcloud_exists(username: str):
    """Mixcloud via l'API PUBLIQUE sans clé (api.mixcloud.com/<u>/) : 200+username = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://api.mixcloud.com/" + urllib.parse.quote(username) + "/", timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("username"):
        return True
    return False if st == 404 else None


def _kick_exists(username: str):
    """Kick via l'API PUBLIQUE sans clé (kick.com/api/v2/channels/<u>) : 200+slug = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://kick.com/api/v2/channels/" + urllib.parse.quote(username), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("slug"):
        return True
    return False if st == 404 else None


def _chesscom_exists(username: str):
    """Chess.com via l'API PUBLIQUE sans clé (api.chess.com/pub/player/<u>) : 200+username = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://api.chess.com/pub/player/" + urllib.parse.quote(username.lower()), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("username"):
        return True
    return False if st == 404 else None


def _lichess_exists(username: str):
    """Lichess via l'API PUBLIQUE sans clé (lichess.org/api/user/<u>) : 200+username = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://lichess.org/api/user/" + urllib.parse.quote(username), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("username"):
        return True
    return False if st == 404 else None


def _scratch_exists(username: str):
    """Scratch via l'API PUBLIQUE sans clé (api.scratch.mit.edu/users/<u>) : 200+username = présent, 404 = absent."""
    if not username:
        return None
    try:
        d, st = _http_json("https://api.scratch.mit.edu/users/" + urllib.parse.quote(username), timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if st == 200 and isinstance(d, dict) and d.get("username"):
        return True
    return False if st == 404 else None


def _anilist_exists(username: str):
    """AniList via l'API GraphQL PUBLIQUE sans clé (POST graphql.anilist.co) : User non nul = présent, 404 = absent."""
    if not username:
        return None
    body = json.dumps({"query": "query($n:String){User(name:$n){id}}", "variables": {"n": username}}).encode()
    req = urllib.request.Request("https://graphql.anilist.co", data=body,
                                 headers={**UA, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            d = json.load(r)
        return bool((d.get("data") or {}).get("User"))
    except urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception:  # noqa: BLE001
        return None


# Plateformes murées en HTTP générique mais confirmables via une API publique propre.
_RELIABLE = {"TikTok": _tiktok_exists, "HackerNews": _hn_exists, "Dailymotion": _dailymotion_exists,
             "Mixcloud": _mixcloud_exists, "Kick": _kick_exists, "Chess.com": _chesscom_exists,
             "Lichess": _lichess_exists, "AniList": _anilist_exists, "Scratch": _scratch_exists}


# --- Recherche approfondie : on réutilise les outils OSINT existants (Maigret + Sherlock) ---------
# Plutôt que de maintenir une liste de sites à la main, on lance les 2 outils en parallèle et on
# fusionne les comptes TROUVÉS (union, dédup par site). Chacun couvre des sites que l'autre rate.

def _tool_path(name: str) -> str:
    """Chemin de l'exécutable installé dans le venv (Scripts/ sous Windows, bin/ sinon)."""
    d = os.path.dirname(sys.executable)
    exe = os.path.join(d, name + (".exe" if os.name == "nt" else ""))
    return exe if os.path.exists(exe) else name


def _parse_maigret_report(report: dict) -> list[tuple[str, str]]:
    """report_<u>_simple.json de Maigret → [(site, url)] des comptes revendiqués.
    Le nom du site est la clé du dict (info["site"] est un OBJET, pas une chaîne)."""
    out = []
    for name, info in (report or {}).items():
        st = info.get("status") or {}
        if st.get("status") == "Claimed":
            out.append((st.get("site_name") or name, info.get("url_user") or st.get("url") or ""))
    return out


def _parse_sherlock_stdout(text: str) -> list[tuple[str, str]]:
    """Sortie `--print-found` de Sherlock → [(site, url)]. Lignes « [+] Site: URL »."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("[+]") and ":" in line:
            site, url = line[3:].strip().split(":", 1)
            out.append((site.strip(), url.strip()))
    return out


def _merge_found(*lists_with_source: tuple[str, list]) -> list[dict]:
    """Fusionne les listes [(site,url)] de plusieurs outils en dédupant par site (clé insensible à la casse)."""
    found: dict[str, dict] = {}
    for source, items in lists_with_source:
        for site, url in items:
            e = found.setdefault(site.lower(), {"site": site, "url": url, "sources": []})
            if not e["url"]:
                e["url"] = url
            if source not in e["sources"]:
                e["sources"].append(source)
    return sorted(found.values(), key=lambda x: x["site"].lower())


async def _run_maigret(username: str, timeout: int) -> list[tuple[str, str]]:
    out = tempfile.mkdtemp(prefix="maigret_")
    try:
        proc = await asyncio.create_subprocess_exec(
            _tool_path("maigret"), username, "--no-recursion", "--no-extracting",
            "--json", "simple", "--folderoutput", out, "--no-progressbar",
            "--top-sites", "500", "--timeout", "15",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.communicate(), timeout)
        f = os.path.join(out, "report_%s_simple.json" % username)
        if not os.path.exists(f):
            return []
        with open(f, encoding="utf-8") as fh:
            return _parse_maigret_report(json.load(fh))
    finally:
        shutil.rmtree(out, ignore_errors=True)


async def _run_sherlock(username: str, timeout: int) -> list[tuple[str, str]]:
    out = tempfile.mkdtemp(prefix="sherlock_")
    try:
        proc = await asyncio.create_subprocess_exec(
            _tool_path("sherlock"), username, "--print-found", "--no-color",
            "--timeout", "15", "--folderoutput", out,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return _parse_sherlock_stdout(so.decode("utf-8", "replace"))
    finally:
        shutil.rmtree(out, ignore_errors=True)


def _bin_path(name: str):
    """Binaire externe : cherche tools/<name>/<name>[.exe] (téléchargé), sinon le PATH (Kali). None si absent."""
    exe = name + (".exe" if os.name == "nt" else "")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    local = os.path.join(root, "tools", name, exe)
    if os.path.exists(local):
        return local
    return shutil.which(name)


def _parse_phoneinfoga(text: str) -> list[dict]:
    """Sortie `phoneinfoga scan` → [{category, url}] : catégorie = en-tête de section, URL = ligne « URL: … »."""
    out, cat = [], ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("URL:"):
            out.append({"category": cat, "url": line[4:].strip()})
        elif line.startswith("Results for"):
            cat = line[len("Results for"):].strip()
        elif line.endswith(":"):
            cat = line[:-1].strip()
    return out


async def phoneinfoga_scan(number: str, timeout: int = 60) -> dict:
    """PhoneInfoga (binaire) : liens OSINT catégorisés pour un numéro. Keyless, ne fait que des URLs de recherche."""
    number = (number or "").strip()
    if not number:
        return {"number": number, "links": [], "error": ""}
    exe = _bin_path("phoneinfoga")
    if not exe:
        return {"number": number, "links": [], "error": "binaire phoneinfoga absent (tools/phoneinfoga/)"}
    try:
        proc = await asyncio.create_subprocess_exec(
            exe, "scan", "-n", number, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return {"number": number, "links": _parse_phoneinfoga(so.decode("utf-8", "replace")), "error": ""}
    except Exception as e:  # noqa: BLE001
        return {"number": number, "links": [], "error": str(e)}


# --- Outils Kali appelés dans WSL (Hermes) : theHarvester, SpiderFoot ------------------------------
_WSL_DISTRO = "kali-linux"   # Hermes = Kali WSL2
_WSL_USER = "sefyu"


async def _run_wsl(argv: list, timeout: int):
    """Lance une commande DANS la Kali WSL (Hermes). Retourne (returncode, stdout, stderr)."""
    if not shutil.which("wsl") and not shutil.which("wsl.exe"):
        return 127, "", "wsl absent"
    proc = await asyncio.create_subprocess_exec(
        "wsl.exe", "-d", _WSL_DISTRO, "-u", _WSL_USER, "--", *argv,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    so, se = await asyncio.wait_for(proc.communicate(), timeout)
    dec = lambda b: b.decode("utf-8", "replace").replace("\x00", "")
    return proc.returncode, dec(so), dec(se)


def _parse_theharvester(text: str) -> dict:
    """Sortie stdout de theHarvester → {emails, hosts} (sections « [*] Emails found », « [*] Hosts found »)."""
    emails, hosts, section = [], [], None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("[*] emails found") or low.startswith("[*] emails"):
            section = "emails"; continue
        if low.startswith("[*] hosts found") or low.startswith("[*] hosts"):
            section = "hosts"; continue
        if line.startswith("["):          # autre section → on sort
            section = None; continue
        if set(line) <= set("-"):          # ligne de tirets
            continue
        if section == "emails" and "@" in line:
            emails.append(line)
        elif section == "hosts" and "." in line:
            hosts.append(line.split(":")[0])
    return {"emails": sorted(set(emails)), "hosts": sorted(set(hosts))}


async def theharvester_scan(domain: str, timeout: int = 180) -> dict:
    """theHarvester (dans Kali WSL) : emails + hôtes d'un domaine via sources publiques."""
    domain = (domain or "").strip().lower()
    if not domain or "." not in domain:
        return {"domain": domain, "emails": [], "hosts": [], "error": ""}
    try:
        rc, so, se = await _run_wsl(["theHarvester", "-d", domain, "-b", "crtsh,bing,duckduckgo,otx,hackertarget"], timeout)
    except Exception as e:  # noqa: BLE001
        return {"domain": domain, "emails": [], "hosts": [], "error": str(e)}
    if rc == 127 or "command not found" in se.lower():
        return {"domain": domain, "emails": [], "hosts": [], "error": "theHarvester non installé dans Kali (apt install theharvester)"}
    out = _parse_theharvester(so)
    return {"domain": domain, "emails": out["emails"], "hosts": out["hosts"], "error": ""}


def _parse_spiderfoot(text: str) -> dict:
    """Sortie `spiderfoot -o json` (liste de résultats) → {type d'événement: [données uniques]}."""
    try:
        rows = json.loads(text)
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(rows, list):
        return {}
    groups: dict[str, list[str]] = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        typ = str(r.get("type") or r.get("Type") or r.get("event_type") or "?")
        data = str(r.get("data") or r.get("Data") or r.get("value") or "").strip()
        if not data:
            continue
        bucket = groups.setdefault(typ, [])
        if data not in bucket:
            bucket.append(data)
    return groups


async def spiderfoot_scan(target: str, timeout: int = 240) -> dict:
    """SpiderFoot (dans Kali WSL) : scan PASSIF d'une cible (domaine/IP/email…), groupé par type. Lent."""
    target = (target or "").strip()
    if not target:
        return {"target": target, "groups": {}, "error": ""}
    try:
        rc, so, se = await _run_wsl(["spiderfoot", "-s", target, "-u", "passive", "-q", "-o", "json"], timeout)
    except Exception as e:  # noqa: BLE001
        return {"target": target, "groups": {}, "error": str(e)}
    if rc == 127 or "command not found" in se.lower():
        return {"target": target, "groups": {}, "error": "SpiderFoot non installé dans Kali (apt install spiderfoot)"}
    return {"target": target, "groups": _parse_spiderfoot(so), "error": ""}


def _parse_exiftool_json(text: str) -> dict:
    """Sortie `exiftool -json` (tableau d'un objet) → dict des métadonnées (sans SourceFile)."""
    try:
        arr = json.loads(text)
    except Exception:  # noqa: BLE001
        return {}
    if isinstance(arr, list) and arr and isinstance(arr[0], dict):
        d = {k: v for k, v in arr[0].items() if k != "SourceFile"}
        return d
    return {}


async def exiftool_meta(data: bytes, filename: str, timeout: int = 60) -> dict:
    """ExifTool (binaire) : métadonnées complètes d'un fichier uploadé (images, docs, vidéos…)."""
    exe = _bin_path("exiftool")
    if not exe:
        return {"filename": filename, "meta": {}, "error": "binaire exiftool absent (tools/exiftool/)"}
    tmp = tempfile.mkdtemp(prefix="exif_")
    try:
        safe = os.path.basename(filename or "").strip() or "upload.bin"  # jamais de chemin fourni par l'utilisateur
        path = os.path.join(tmp, safe)
        with open(path, "wb") as f:
            f.write(data)
        proc = await asyncio.create_subprocess_exec(
            exe, "-json", "-G", "-n", path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return {"filename": safe, "meta": _parse_exiftool_json(so.decode("utf-8", "replace")), "error": ""}
    except Exception as e:  # noqa: BLE001
        return {"filename": filename, "meta": {}, "error": str(e)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _parse_subfinder(text: str) -> list[str]:
    """Sortie `subfinder -silent` → un sous-domaine par ligne, dédupliqué et trié."""
    out = set()
    for line in (text or "").splitlines():
        s = line.strip().lower()
        if s and "." in s and " " not in s:
            out.add(s)
    return sorted(out)


async def subfinder_scan(domain: str, timeout: int = 90) -> dict:
    """Subfinder (binaire) : énumération passive de sous-domaines. Sources publiques (keyless par défaut)."""
    domain = (domain or "").strip().lower()
    if not domain or "." not in domain:
        return {"domain": domain, "subdomains": [], "error": ""}
    exe = _bin_path("subfinder")
    if not exe:
        return {"domain": domain, "subdomains": [], "error": "binaire subfinder absent (tools/subfinder/)"}
    try:
        proc = await asyncio.create_subprocess_exec(
            exe, "-d", domain, "-silent", "-timeout", "20",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return {"domain": domain, "subdomains": _parse_subfinder(so.decode("utf-8", "replace")), "error": ""}
    except Exception as e:  # noqa: BLE001
        return {"domain": domain, "subdomains": [], "error": str(e)}


def _parse_holehe_stdout(text: str) -> list[str]:
    """Sortie `holehe --only-used` → liste des sites (lignes « [+] domaine ») où l'email est inscrit."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("[+]"):
            site = line[3:].strip()
            # garder un domaine (ex. twitter.com) ; exclure la légende « [+] Email used, [-]… »
            if site and " " not in site and "." in site and site not in out:
                out.append(site)
    return out


async def holehe_email(email: str, timeout: int = 120) -> dict:
    """Holehe : un email → sites où il est inscrit (flux reset/signup publics, sans clé).
    On lit stdout (pas de CSV) pour ne pas écrire l'email dans un fichier."""
    email = (email or "").strip()
    if not email or "@" not in email:
        return {"email": email, "sites": [], "error": ""}
    try:
        proc = await asyncio.create_subprocess_exec(
            _tool_path("holehe"), email, "--only-used", "--no-color", "--no-clear",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        so, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return {"email": email, "sites": _parse_holehe_stdout(so.decode("utf-8", "replace")), "error": ""}
    except Exception as e:  # noqa: BLE001
        return {"email": email, "sites": [], "error": str(e)}


async def deep_usernames(username: str, timeout: int = 150) -> dict:
    """Maigret + Sherlock en parallèle, comptes trouvés fusionnés.
    shortcut: maigret plafonné à --top-sites 500 pour rester sous ~2 min ; retirer le cap si on veut l'exhaustif."""
    username = (username or "").strip()
    if not username:
        return {"username": "", "found": [], "errors": {}}
    m, s = await asyncio.gather(_run_maigret(username, timeout), _run_sherlock(username, timeout),
                                return_exceptions=True)
    errors = {}
    if isinstance(m, Exception):
        errors["maigret"] = str(m); m = []
    if isinstance(s, Exception):
        errors["sherlock"] = str(s); s = []
    return {"username": username, "found": _merge_found(("maigret", m), ("sherlock", s)), "errors": errors}


async def check_usernames(username: str, limit: int = 60) -> list[dict]:
    """Vérifie la présence du pseudo sur les plateformes (best-effort, live).
    Les sites qui répondent 200 à tout pseudo sont marqués « non vérifiable » (anti-faux-positif).
    Les plateformes de _RELIABLE sont reconfirmées via leur API publique (remplace l'indécidable)."""
    items = list(PLATFORMS.items())[:limit]
    tasks = [asyncio.to_thread(_probe, s, cat, tpl, username) for s, (tpl, cat) in items]
    results = await asyncio.gather(*tasks)
    for r in results:
        fn = _RELIABLE.get(r["site"])
        if fn:
            ex = await asyncio.to_thread(fn, username)
            if ex is not None:  # une réponse d'API fiable l'emporte sur la sonde générique
                r["exists"], r["status"] = ex, ("présent" if ex else "absent")
    return results


# ───────────────────────── 2. PHOTO : métadonnées / EXIF / GPS ─────────────────────────
def _dms_to_deg(dms, ref) -> float | None:
    try:
        d = float(dms[0]); m = float(dms[1]); s = float(dms[2])
        val = d + m / 60.0 + s / 3600.0
        if ref in ("S", "W"):
            val = -val
        return round(val, 6)
    except Exception:
        return None


_heif_registered = False


def _ensure_heif() -> None:
    """Enregistre le décodeur HEIF/HEIC (photos iPhone) si pillow-heif est présent."""
    global _heif_registered
    if _heif_registered:
        return
    _heif_registered = True
    try:
        from pillow_heif import register_heif_opener
        register_heif_opener()
    except Exception:
        pass


def _office_meta(data: bytes, out: dict) -> None:
    """Métadonnées Office (docx/xlsx/pptx) via docProps — stdlib, sans dépendance."""
    import zipfile
    import xml.etree.ElementTree as ET
    ns = {"cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
          "dc": "http://purl.org/dc/elements/1.1/", "dcterms": "http://purl.org/dc/terms/",
          "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"}
    ident = {"Auteur", "Dernière modif. par", "Société", "Responsable"}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        plan = [("docProps/core.xml", [("dc:creator", "Auteur"), ("cp:lastModifiedBy", "Dernière modif. par"),
                 ("dcterms:created", "Créé le"), ("dcterms:modified", "Modifié le"),
                 ("cp:revision", "Révision"), ("dc:title", "Titre"), ("cp:keywords", "Mots-clés")]),
                ("docProps/app.xml", [("ep:Application", "Logiciel"), ("ep:AppVersion", "Version"),
                 ("ep:Company", "Société"), ("ep:Manager", "Responsable"), ("ep:TotalTime", "Temps d'édition (min)")])]
        for path, fields in plan:
            if path not in names:
                continue
            root = ET.fromstring(z.read(path))
            for tag, label in fields:
                el = root.find(tag, ns)
                if el is not None and (el.text or "").strip():
                    out["findings"].append({"severity": "warn" if label in ident else "info",
                                            "label": label, "detail": el.text.strip()})


def _pdf_meta(data: bytes, out: dict) -> None:
    """Métadonnées PDF (dictionnaire /Info) via pypdf."""
    from pypdf import PdfReader
    r = PdfReader(io.BytesIO(data))
    out["findings"].append({"severity": "info", "label": "Pages", "detail": str(len(r.pages))})
    if r.is_encrypted:
        out["warnings"].append("PDF chiffré — métadonnées éventuellement limitées.")
    info = r.metadata or {}
    ident = {"/Author"}
    for key, label in [("/Author", "Auteur"), ("/Creator", "Créé avec"), ("/Producer", "Produit par"),
                       ("/Title", "Titre"), ("/Subject", "Sujet"), ("/Keywords", "Mots-clés"),
                       ("/CreationDate", "Créé le"), ("/ModDate", "Modifié le")]:
        v = info.get(key)
        if v:
            out["findings"].append({"severity": "warn" if key in ident else "info",
                                    "label": label, "detail": str(v)})


def doc_meta(data: bytes, filename: str = "") -> dict:
    """Métadonnées d'un document PDF ou Office : auteur, logiciel, société, dates — pistes OSINT."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    out: dict = {"filename": filename or "document", "format": ext.upper() or "?",
                 "findings": [], "warnings": []}
    try:
        if ext == "pdf" or data[:5] == b"%PDF-":
            out["format"] = "PDF"
            _pdf_meta(data, out)
        elif ext in ("docx", "xlsx", "pptx", "docm", "xlsm", "pptm") or data[:2] == b"PK":
            _office_meta(data, out)
        else:
            out["warnings"].append("Format non reconnu — PDF ou Office (docx/xlsx/pptx) attendu.")
    except Exception:
        out["warnings"].append("Fichier illisible ou protégé.")
    if not out["findings"] and not out["warnings"]:
        out["findings"].append({"severity": "info", "label": "Aucune métadonnée",
                                "detail": "Document sans métadonnées exploitables (peut-être nettoyé)."})
    return out


def photo_meta(data: bytes, filename: str = "") -> dict:
    from PIL import Image, ExifTags
    _ensure_heif()  # photos iPhone (.heic)

    out: dict = {"filename": filename, "size_bytes": len(data), "findings": [],
                 "exif": {}, "gps": None, "warnings": []}
    try:
        img = Image.open(io.BytesIO(data))
    except Exception as e:
        out["warnings"].append(f"Image illisible : {e}")
        out["findings"].append({"severity": "info", "label": "Fichier non lisible",
                                "detail": "Pillow n'a pas pu ouvrir ce fichier. Convertis-le en JPEG/PNG, "
                                          "ou installe pillow-heif pour les photos iPhone (.heic)."})
        return out
    out["format"] = img.format
    out["dimensions"] = f"{img.width}×{img.height}"

    exif = None
    try:
        exif = img._getexif()
    except Exception:
        exif = None
    gps_raw = {}
    if exif:
        tagmap = {ExifTags.TAGS.get(k, k): v for k, v in exif.items()}
        for key in ("Make", "Model", "DateTimeOriginal", "DateTime", "Software",
                    "LensModel", "Artist", "Copyright", "ImageDescription",
                    "HostComputer", "SerialNumber", "BodySerialNumber"):
            if tagmap.get(key):
                out["exif"][key] = str(tagmap[key]).strip("\x00 ")
        gi = tagmap.get("GPSInfo")
        if gi:
            gps_raw = {ExifTags.GPSTAGS.get(k, k): v for k, v in gi.items()}

    # GPS -> décimal + lien carte
    if gps_raw:
        lat = _dms_to_deg(gps_raw.get("GPSLatitude"), gps_raw.get("GPSLatitudeRef"))
        lon = _dms_to_deg(gps_raw.get("GPSLongitude"), gps_raw.get("GPSLongitudeRef"))
        if lat is not None and lon is not None:
            out["gps"] = {
                "lat": lat, "lon": lon,
                "maps": f"https://www.google.com/maps?q={lat},{lon}",
                "osm": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}",
                "altitude": str(gps_raw.get("GPSAltitude")) if gps_raw.get("GPSAltitude") else None,
            }
            out["findings"].append({"severity": "high", "label": "Géolocalisation GPS présente",
                                    "detail": f"{lat}, {lon} — localisation exacte de la prise de vue."})

    if out["exif"].get("Make") or out["exif"].get("Model"):
        out["findings"].append({"severity": "medium", "label": "Appareil identifié",
                                "detail": f"{out['exif'].get('Make','')} {out['exif'].get('Model','')}".strip()})
    for k in ("SerialNumber", "BodySerialNumber"):
        if out["exif"].get(k):
            out["findings"].append({"severity": "medium", "label": "Numéro de série de l'appareil",
                                    "detail": out["exif"][k]})
    if out["exif"].get("DateTimeOriginal") or out["exif"].get("DateTime"):
        out["findings"].append({"severity": "low", "label": "Horodatage de la prise de vue",
                                "detail": out["exif"].get("DateTimeOriginal") or out["exif"].get("DateTime")})
    if out["exif"].get("Software"):
        out["findings"].append({"severity": "low", "label": "Logiciel d'édition",
                                "detail": out["exif"]["Software"]})
    for k in ("Artist", "Copyright", "ImageDescription"):
        if out["exif"].get(k):
            out["findings"].append({"severity": "low", "label": f"Métadonnée {k}", "detail": out["exif"][k]})

    # miniature EXIF intégrée (parfois = image AVANT recadrage/retouche)
    try:
        ex = img.getexif()
        ifd1 = ex.get_ifd(0x0201) if hasattr(ex, "get_ifd") else {}
        if ifd1:
            out["findings"].append({"severity": "medium", "label": "Miniature EXIF intégrée",
                                    "detail": "Une vignette est stockée dans l'EXIF — elle peut révéler "
                                              "l'image AVANT recadrage/retouche."})
    except Exception:
        pass

    # données ajoutées après la fin du fichier image (indice de stéganographie)
    trailing = _trailing_data(data, img.format)
    if trailing > 64:
        out["findings"].append({"severity": "medium", "label": "Données après la fin de l'image",
                                "detail": f"{trailing} octets supplémentaires après le marqueur de fin "
                                          f"(archive cachée / stéganographie possible)."})

    # métadonnées XMP / IPTC / commentaires + extraction d'emails/URLs
    blob = data.decode("latin-1", "ignore")
    xmp = "<x:xmpmeta" in blob or "<?xpacket" in blob
    if xmp:
        out["findings"].append({"severity": "low", "label": "Métadonnées XMP présentes", "detail": "Bloc XMP détecté (auteur, outils, GPS parfois dupliqué)."})
    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", blob)))[:10]
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]{6,}", blob)))[:10]
    if emails:
        out["findings"].append({"severity": "medium", "label": "Email(s) dans les métadonnées", "detail": ", ".join(emails)})
    if urls:
        out["findings"].append({"severity": "low", "label": "URL(s) dans les métadonnées", "detail": ", ".join(urls[:5])})

    if not out["findings"]:
        out["findings"].append({"severity": "info", "label": "Aucune métadonnée sensible",
                                "detail": "Image probablement nettoyée (réseaux sociaux strippent souvent l'EXIF)."})

    # boîte à outils "détective" : géoloc par le contenu + chronolocalisation
    out["detective"] = _detective(out.get("gps"), out["exif"])
    return out


def _detective(gps: dict | None, exif: dict) -> dict:
    """Pistes d'investigation visuelle : recherche d'image inversée, soleil, cartes."""
    d: dict = {"reverse_search": [], "sun": [], "maps": [], "note": ""}
    # recherche d'image inversée — y déposer la photo (géoloc par repères/visages)
    d["reverse_search"] = [
        {"label": "Yandex Images (meilleur pour lieux/visages)", "url": "https://yandex.com/images/"},
        {"label": "Google Lens", "url": "https://lens.google.com/"},
        {"label": "Bing Visual Search", "url": "https://www.bing.com/visualsearch"},
        {"label": "TinEye", "url": "https://tineye.com/"},
    ]
    # date de prise de vue -> chronolocalisation via position du soleil
    date = exif.get("DateTimeOriginal") or exif.get("DateTime") or ""
    day = ""
    m = re.match(r"(\d{4})[:-](\d{2})[:-](\d{2})", date)
    if m:
        day = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    if gps:
        lat, lon = gps["lat"], gps["lon"]
        suncalc = f"https://www.suncalc.org/#/{lat},{lon},15"
        if day:
            suncalc += f"/{day}/"
        d["sun"].append({"label": "SunCalc — position du soleil / ombres" + (f" ({day})" if day else ""), "url": suncalc})
        d["maps"] = [
            {"label": "Google Street View", "url": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}"},
            {"label": "Mapillary (photos de rue)", "url": f"https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=17"},
            {"label": "OSM — éléments alentour", "url": f"https://www.openstreetmap.org/#map=18/{lat}/{lon}"},
            {"label": "Overpass Turbo (requête OSM)", "url": "https://overpass-turbo.eu/"},
        ]
        d["note"] = ("GPS présent : localisation exacte connue. Utilise la recherche inversée pour "
                     "confirmer visuellement, Street View/Mapillary pour l'environnement, SunCalc pour "
                     "recouper l'heure via les ombres.")
    else:
        if day:
            d["sun"].append({"label": f"SunCalc — chronolocalisation ({day})", "url": "https://www.suncalc.org/"})
        d["note"] = ("Pas de GPS : géolocalise par le CONTENU — recherche d'image inversée (Yandex d'abord), "
                     "repères (enseignes, plaques, langue, végétation, architecture), puis ombres + SunCalc "
                     "pour recouper date/heure/latitude. Démarche détective, manuelle.")
    return d


def _trailing_data(data: bytes, fmt: str | None) -> int:
    """Octets présents après le marqueur de fin du format (JPEG/PNG)."""
    try:
        if fmt == "JPEG":
            end = data.rfind(b"\xff\xd9")
            return len(data) - (end + 2) if end != -1 else 0
        if fmt == "PNG":
            end = data.rfind(b"IEND")
            return len(data) - (end + 8) if end != -1 else 0
    except Exception:
        pass
    return 0


# ───────────────────────── 3. FUITES / DARK WEB (sources gratuites) ─────────────────────────
def password_pwned(password: str) -> dict:
    """HIBP Pwned Passwords en k-anonymat : le mot de passe n'est JAMAIS envoyé.
    On n'envoie que les 5 premiers caractères du hash SHA-1."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        req = urllib.request.Request(url, headers={**UA, "Add-Padding": "true"})
        with urllib.request.urlopen(req, timeout=8) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception as e:
        return {"checked": False, "error": f"Service injoignable ({e}). Hôte : api.pwnedpasswords.com"}
    count = 0
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            count = int(parts[1])
            break
    return {"checked": True, "pwned": count > 0, "count": count,
            "verdict": ("Mot de passe compromis — à ne plus jamais utiliser." if count > 0
                        else "Non trouvé dans les fuites connues (ne garantit pas qu'il soit sûr).")}


def _http_json(url: str, timeout: int = 10):
    """GET JSON. Renvoie (data, status). Un 404 n'est PAS une panne : il signifie
    'aucune fuite' côté XposedOrNot — on le remonte comme un résultat vide."""
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace")), r.status
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}, 404  # email absent des fuites connues
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        try:
            return json.loads(body), e.code
        except Exception:
            raise


def phone_intel(number: str) -> dict:
    """Analyse d'un numéro, hors-ligne (lib phonenumbers) : pays, opérateur, type de ligne, fuseaux, formats."""
    import phonenumbers
    from phonenumbers import geocoder, carrier, timezone as pn_tz
    out: dict = {"input": number, "valid": False}
    n = None
    for region in (None, "FR"):  # d'abord tel quel (+indicatif), sinon on suppose la France
        try:
            n = phonenumbers.parse(number, region)
            break
        except Exception:
            continue
    if n is None:
        return out
    out["valid"] = phonenumbers.is_valid_number(n)
    out["possible"] = phonenumbers.is_possible_number(n)
    out["country_code"] = n.country_code
    out["country"] = geocoder.description_for_number(n, "fr")
    out["carrier"] = carrier.name_for_number(n, "fr")
    out["timezones"] = list(pn_tz.time_zones_for_number(n))
    out["e164"] = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
    out["international"] = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    out["national"] = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL)
    T = phonenumbers.PhoneNumberType
    out["line_type"] = {T.MOBILE: "Mobile", T.FIXED_LINE: "Fixe", T.FIXED_LINE_OR_MOBILE: "Fixe/Mobile",
                        T.VOIP: "VoIP", T.TOLL_FREE: "Numéro vert", T.PREMIUM_RATE: "Surtaxé",
                        T.SHARED_COST: "Coût partagé", T.PERSONAL_NUMBER: "Personnel"}.get(
                        phonenumbers.number_type(n), "Inconnu")
    return out


def bitcoin_intel(addr: str) -> dict:
    """Adresse Bitcoin via blockchain.info (gratuit, sans clé) : solde, nb de transactions, reçu/envoyé."""
    try:
        data, st = _http_json("https://blockchain.info/rawaddr/" + urllib.parse.quote(addr) + "?limit=0", timeout=12)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or "address" not in data:
        return {}
    sat = 1e8
    a = data.get("address", "")
    return {"address": a, "tx_count": data.get("n_tx", 0),
            "balance_btc": round(data.get("final_balance", 0) / sat, 8),
            "received_btc": round(data.get("total_received", 0) / sat, 8),
            "sent_btc": round(data.get("total_sent", 0) / sat, 8),
            "url": "https://www.blockchain.com/explorer/addresses/btc/" + urllib.parse.quote(a)}


def _devto_user(u: str) -> dict:
    """Profil Dev.to (API publique, gratuit sans clé) : bio + liens GitHub/Twitter/site (pivots)."""
    try:
        data, st = _http_json("https://dev.to/api/users/by_username?url=" + urllib.parse.quote(u), timeout=8)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("username"):
        return {}
    return {"name": data.get("name") or data.get("username"), "summary": (data.get("summary") or "")[:200],
            "location": data.get("location") or "", "website": data.get("website_url") or "",
            "github": data.get("github_username") or "", "twitter": data.get("twitter_username") or "",
            "joined": data.get("joined_at") or "", "url": "https://dev.to/" + data.get("username")}


def _hn_user(u: str) -> dict:
    """Profil Hacker News (API Firebase, gratuit sans clé) : karma, ancienneté, bio."""
    try:
        data, st = _http_json("https://hacker-news.firebaseio.com/v0/user/" + urllib.parse.quote(u) + ".json", timeout=8)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("id"):
        return {}
    c = data.get("created")
    about = re.sub("<[^>]+>", " ", data.get("about") or "").strip()
    return {"id": data.get("id"), "karma": data.get("karma", 0),
            "created": datetime.datetime.utcfromtimestamp(c).strftime("%Y-%m-%d") if c else "",
            "submitted": len(data.get("submitted") or []), "about": about[:200],
            "url": "https://news.ycombinator.com/user?id=" + urllib.parse.quote(u)}


def mastodon_intel(handle: str) -> dict:
    """Compte Mastodon via l'API lookup (gratuit, sans clé). Accepte 'pseudo' (cherché sur
    mastodon.social) ou 'pseudo@instance' (cette instance). Remonte les champs vérifiés (liens
    perso = pivots). Standard ouvert, pas de mur anti-bot."""
    h = handle.strip().lstrip("@")
    if not h:
        return {}
    user, _, inst = h.partition("@")
    instance = inst or "mastodon.social"
    if not re.fullmatch(r"[a-z0-9.-]+", instance.lower()):  # hygiène : pas d'instance biscornue (anti-SSRF)
        return {}
    try:
        data, st = _http_json("https://" + instance + "/api/v1/accounts/lookup?acct="
                              + urllib.parse.quote(user), timeout=8)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("username"):
        return {}
    note = re.sub("<[^>]+>", " ", data.get("note") or "").strip()
    fields = [{"name": f.get("name"), "value": re.sub("<[^>]+>", " ", f.get("value") or "").strip(),
               "verified": bool(f.get("verified_at"))} for f in (data.get("fields") or [])]
    c = data.get("created_at") or ""
    return {"username": data.get("username"), "acct": data.get("acct"),
            "display_name": data.get("display_name") or "", "url": data.get("url") or "",
            "instance": instance, "bot": bool(data.get("bot")),
            "followers": data.get("followers_count", 0), "statuses": data.get("statuses_count", 0),
            "created": c[:10], "bio": note[:200], "fields": fields[:4]}


def npm_packages(username: str, limit: int = 10) -> dict:
    """Paquets npm publiés par un mainteneur (registre public, sans clé). Filtre précis via le
    champ maintainers (le search npm est flou). Remonte aussi l'email mainteneur si présent (pivot)."""
    u = username.strip()
    if not u:
        return {}
    try:
        data, st = _http_json("https://registry.npmjs.org/-/v1/search?size=" + str(limit)
                              + "&text=" + urllib.parse.quote("maintainer:" + u), timeout=10)
    except Exception:
        return {}
    objs = (data or {}).get("objects") if isinstance(data, dict) else None
    if st != 200 or not objs:
        return {}
    pkgs, email = [], ""
    for o in objs:
        p = o.get("package") or {}
        maints = p.get("maintainers") or []
        if u not in [m.get("username") for m in maints]:
            continue
        email = email or next((m.get("email") for m in maints if m.get("username") == u and m.get("email")), "")
        pkgs.append({"name": p.get("name"), "version": p.get("version"),
                     "description": (p.get("description") or "")[:120],
                     "url": (p.get("links") or {}).get("npm") or ("https://www.npmjs.com/package/" + (p.get("name") or ""))})
    if not pkgs:
        return {}
    return {"username": u, "count": (data or {}).get("total", len(pkgs)), "email": email,
            "url": "https://www.npmjs.com/~" + urllib.parse.quote(u), "packages": pkgs}


def reddit_intel(username: str) -> dict:
    """Profil Reddit public via user/about.json (gratuit, sans clé) : ancienneté, karma, vérifié, bio."""
    u = username.strip()
    if not u:
        return {}
    try:
        data, st = _http_json("https://www.reddit.com/user/" + urllib.parse.quote(u) + "/about.json", timeout=8)
    except Exception:
        return {}
    d = (data or {}).get("data") if isinstance(data, dict) else None
    if st != 200 or not isinstance(d, dict) or not d.get("name"):
        return {}
    c = d.get("created_utc")
    sub = d.get("subreddit") or {}
    return {"username": d.get("name"),
            "url": "https://www.reddit.com/user/" + d.get("name"),
            "created": datetime.datetime.utcfromtimestamp(c).strftime("%Y-%m-%d") if c else "",
            "link_karma": d.get("link_karma", 0), "comment_karma": d.get("comment_karma", 0),
            "verified": bool(d.get("verified")),
            "bio": (sub.get("public_description") or "").strip()[:200],
            "suspended": bool(d.get("is_suspended"))}


def keybase_intel(username: str) -> dict:
    """Comptes vérifiés liés à un pseudo via Keybase (gratuit, sans clé) : preuves cryptographiques
    (Twitter, GitHub, Reddit, Hacker News, sites web…)."""
    u = username.strip()
    if not u:
        return {}
    url = ("https://keybase.io/_/api/1.0/user/lookup.json?fields=proofs_summary,basics&usernames="
           + urllib.parse.quote(u))
    try:
        data, st = _http_json(url, timeout=12)
    except Exception:
        return {}
    them = (data or {}).get("them") if isinstance(data, dict) else None
    person = (them[0] if isinstance(them, list) else them) if them else None
    if st != 200 or not person:
        return {}
    proofs = [{"type": p.get("proof_type"), "name": p.get("nametag"), "url": p.get("service_url")}
              for p in ((person.get("proofs_summary") or {}).get("all") or []) if p.get("service_url")]
    if not proofs:
        return {}
    kb_user = (person.get("basics") or {}).get("username") or u
    return {"username": kb_user, "profile_url": "https://keybase.io/" + kb_user, "proofs": proofs}


def gitlab_intel(username: str) -> dict:
    """Profil GitLab public (gratuit, sans clé) : nom, bio, localisation, URL."""
    u = username.strip()
    if not u:
        return {}
    try:
        data, st = _http_json("https://gitlab.com/api/v4/users?username=" + urllib.parse.quote(u), timeout=8)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, list) or not data:
        return {}
    g = data[0]
    return {"username": g.get("username") or u, "name": g.get("name") or "",
            "url": g.get("web_url") or ("https://gitlab.com/" + u),
            "bio": g.get("bio") or "", "location": g.get("location") or "",
            "avatar": g.get("avatar_url") or ""}


def username_extras(username: str) -> dict:
    """Profils riches liés à un pseudo : Hacker News, Dev.to, Keybase, GitLab — gratuit, sans clé."""
    return {"hackernews": _hn_user(username), "devto": _devto_user(username),
            "keybase": keybase_intel(username), "gitlab": gitlab_intel(username),
            "reddit": reddit_intel(username), "npm": npm_packages(username),
            "mastodon": mastodon_intel(username)}


def eth_intel(addr: str) -> dict:
    """Adresse Ethereum via Blockscout (gratuit, sans clé) : solde, transactions, nom ENS, valeur USD."""
    base = "https://eth.blockscout.com/api/v2/addresses/" + urllib.parse.quote(addr)
    try:
        data, st = _http_json(base, timeout=12)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("hash"):
        return {}
    bal = int(data.get("coin_balance") or 0) / 1e18
    rate = data.get("exchange_rate")
    h = data.get("hash", addr)
    out = {"address": h, "balance_eth": round(bal, 6), "ens": data.get("ens_domain_name") or "",
           "usd": round(bal * float(rate), 2) if rate else None, "tx_count": None,
           "url": "https://eth.blockscout.com/address/" + urllib.parse.quote(h)}
    try:
        c, cst = _http_json(base + "/counters", timeout=8)
        if cst == 200 and isinstance(c, dict):
            out["tx_count"] = int(c.get("transactions_count") or 0)
    except Exception:
        pass
    return out


def github_intel(username: str) -> dict:
    """Profil GitHub public (gratuit, sans clé ; ~60 req/h) : nom, bio, société, blog, email parfois."""
    try:
        data, st = _http_json("https://api.github.com/users/" + urllib.parse.quote(username), timeout=8)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("login"):
        return {}
    login = data.get("login", "")
    return {"login": login, "name": data.get("name") or "",
            "bio": data.get("bio") or "", "company": data.get("company") or "",
            "blog": data.get("blog") or "", "location": data.get("location") or "",
            "email": data.get("email") or "", "twitter": data.get("twitter_username") or "",
            "repos": data.get("public_repos", 0), "followers": data.get("followers", 0),
            "created": (data.get("created_at") or "")[:10],
            "url": data.get("html_url") or ("https://github.com/" + username),
            "avatar": data.get("avatar_url") or "", "ssh_keys": _github_ssh_keys(login or username),
            "gists": _github_gists(login or username)}


def _ssh_fingerprint(key_line: str) -> str:
    """Empreinte SHA256 d'une clé SSH (format « SHA256:… », comme ssh-keygen -lf)."""
    parts = (key_line or "").split()
    if len(parts) < 2:
        return ""
    try:
        return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(parts[1])).digest()).decode().rstrip("=")
    except Exception:
        return ""


def _github_ssh_keys(login: str) -> list:
    """Clés SSH publiques d'un compte GitHub + empreinte SHA256 (corrélation d'identité, sans clé)."""
    try:
        data, st = _http_json("https://api.github.com/users/" + urllib.parse.quote(login) + "/keys", timeout=8)
    except Exception:
        return []
    if st != 200 or not isinstance(data, list):
        return []
    out = []
    for k in data[:10]:
        line = k.get("key") or ""
        if len(line.split()) < 2:
            continue
        out.append({"type": line.split()[0], "fingerprint": _ssh_fingerprint(line)})
    return out


def _github_gists(login: str, limit: int = 8) -> list:
    """Gists publics d'un compte GitHub (sans clé) : description, fichiers, URL — fuites de code/notes."""
    try:
        data, st = _http_json("https://api.github.com/users/" + urllib.parse.quote(login)
                              + "/gists?per_page=" + str(limit), timeout=8)
    except Exception:
        return []
    if st != 200 or not isinstance(data, list):
        return []
    out = []
    for g in data[:limit]:
        out.append({"url": g.get("html_url"), "description": (g.get("description") or "")[:120],
                    "files": list((g.get("files") or {}).keys())[:5], "created": (g.get("created_at") or "")[:10]})
    return out


def email_domain_intel(email: str) -> dict:
    """Délivrabilité d'un email : le domaine a-t-il des MX, et chez quel fournisseur ? (gratuit, DNS)."""
    domain = email.split("@", 1)[1].strip().lower() if "@" in email else ""
    if not domain:
        return {}
    dns = _dns_records(domain)
    mx = dns.get("mx") or []
    return {"domain": domain, "deliverable": bool(mx), "provider": dns.get("provider", ""),
            "mx": mx, "spf": bool(dns.get("spf")), "dmarc": bool(dns.get("dmarc"))}


def emailrep_intel(email: str) -> dict:
    """Réputation d'un email via EmailRep.io (clé gratuite). {} si pas de clé ou rien.
    Modèle HIBP : clé saisie dans Réglages, stockée en local, jamais versionnée ni renvoyée."""
    from . import db
    key = db.get_setting("emailrep_api_key", "").strip()
    if not key:
        return {}
    url = "https://emailrep.io/" + urllib.parse.quote(email)
    try:
        req = urllib.request.Request(url, headers={**UA, "Key": key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r) or {}
    except Exception:
        return {}
    if not isinstance(data, dict) or "reputation" not in data:
        return {}
    det = data.get("details") or {}
    return {"reputation": data.get("reputation", ""), "suspicious": bool(data.get("suspicious")),
            "references": data.get("references", 0), "blacklisted": bool(det.get("blacklisted")),
            "malicious": bool(det.get("malicious_activity")),
            "credentials_leaked": bool(det.get("credentials_leaked")),
            "data_breach": bool(det.get("data_breach")),
            "profiles": det.get("profiles") or [], "last_seen": det.get("last_seen") or ""}


def github_by_email(email: str) -> dict:
    """Retrouve un compte GitHub depuis un email : email public du profil, sinon via les commits publics."""
    q = urllib.parse.quote(email.strip())
    # 1) commits : author-email est exact et prouve que l'email appartient au compte attribué.
    try:
        d, st = _http_json("https://api.github.com/search/commits?q=author-email:" + q + "&sort=author-date&per_page=1", timeout=8)
        items = d.get("items") if isinstance(d, dict) else None
        if st == 200 and items:
            a = items[0].get("author") or {}
            if a.get("login"):
                return {"login": a["login"], "url": a.get("html_url") or ("https://github.com/" + a["login"]), "via": "commits publics"}
    except Exception:
        pass
    # 2) repli : email rendu public sur un profil (moins fiable, usurpable).
    try:
        d, st = _http_json("https://api.github.com/search/users?q=" + q + "+in:email", timeout=8)
        items = d.get("items") if isinstance(d, dict) else None
        if st == 200 and items and items[0].get("login"):
            u = items[0]
            return {"login": u["login"], "url": u.get("html_url") or ("https://github.com/" + u["login"]), "via": "profil public"}
    except Exception:
        pass
    return {}


def gravatar_intel(email: str) -> dict:
    """Profil Gravatar public d'un email (gratuit, sans clé). Les comptes que la personne
    a liés à son Gravatar sont d'excellents points de rebond OSINT."""
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    out = {"email": email, "exists": False, "avatar": f"https://gravatar.com/avatar/{h}?s=160",
           "profile_url": f"https://gravatar.com/{h}", "name": "", "accounts": [], "urls": []}
    try:
        data, status = _http_json(f"https://gravatar.com/{h}.json", timeout=8)
    except Exception:
        return out
    if status != 200 or not data:
        return out
    entry = (data.get("entry") or [{}])[0]
    out["exists"] = True
    out["name"] = str(entry.get("displayName") or (entry.get("name") or {}).get("formatted", "") or "")
    out["accounts"] = [{"site": a.get("shortname") or a.get("domain", ""), "url": a.get("url", ""),
                        "username": a.get("username", "")}
                       for a in (entry.get("accounts") or []) if a.get("url")]
    out["urls"] = [{"label": u.get("title") or u.get("value", ""), "url": u.get("value", "")}
                   for u in (entry.get("urls") or []) if u.get("value")]
    return out


def _xon_catalog() -> dict[str, dict]:
    """Catalogue XposedOrNot (nom -> détails) pour enrichir les noms simples."""
    try:
        data, _ = _http_json("https://api.xposedornot.com/v1/breaches", timeout=12)
        out = {}
        for b in (data.get("exposedBreaches") or data.get("breaches") or []):
            name = b.get("breachID") or b.get("breach") or b.get("name") or ""
            if name:
                out[name.lower()] = b
        return out
    except Exception:
        return {}


def _pw_exposed(classes: str) -> bool:
    return "password" in str(classes).lower()


def _collect_xon(email: str) -> list[dict]:
    """Source 1 : XposedOrNot (gratuit, sans clé). Analytique puis repli check-email."""
    eq = urllib.parse.quote(email)
    data, _ = _http_json("https://api.xposedornot.com/v1/breach-analytics?email=" + eq, timeout=12)
    details = (((data or {}).get("ExposedBreaches") or {}).get("breaches_details")) or []
    out = []
    for b in details:
        classes = b.get("xposed_data", "") or ""
        out.append({
            "name": b.get("breach", ""), "date": b.get("xposed_date", ""),
            "records": b.get("xposed_records", ""), "data": classes.replace(";", ", "),
            "domain": b.get("domain", ""), "password_exposed": _pw_exposed(classes),
            "source": "XposedOrNot",
        })
    if not out:
        simple, _ = _http_json("https://api.xposedornot.com/v1/check-email/" + eq, timeout=10)
        raw = (simple or {}).get("breaches") or []
        names = raw[0] if (raw and isinstance(raw[0], list)) else \
            [x if isinstance(x, str) else x.get("breach", "") for x in raw]
        if names:
            cat = _xon_catalog()
            for n in names:
                c = cat.get(str(n).lower(), {})
                classes = c.get("xposedData") or c.get("xposed_data") or ""
                out.append({
                    "name": n, "date": str(c.get("xposedDate") or c.get("breachedDate") or "")[:10],
                    "records": c.get("xposedRecords") or c.get("xposed_records") or "",
                    "data": str(classes).replace(";", ", "), "domain": c.get("domain", ""),
                    "password_exposed": _pw_exposed(classes), "source": "XposedOrNot",
                })
    return out


def _collect_hibp(email: str, key: str) -> list[dict]:
    """Source 2 : HaveIBeenPwned API v3 (référence, nécessite une clé). 404 = aucune fuite."""
    url = ("https://haveibeenpwned.com/api/v3/breachedaccount/"
           + urllib.parse.quote(email) + "?truncateResponse=false")
    req = urllib.request.Request(url, headers={**UA, "hibp-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            arr = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []
        if e.code == 401:
            raise RuntimeError("clé HIBP invalide (401)")
        if e.code == 429:
            raise RuntimeError("limite de requêtes HIBP atteinte (429), réessaie dans ~10 s")
        raise
    out = []
    for b in arr or []:
        classes = ", ".join(b.get("DataClasses", []) or [])
        out.append({
            "name": b.get("Title") or b.get("Name", ""), "date": b.get("BreachDate", ""),
            "records": b.get("PwnCount", ""), "data": classes, "domain": b.get("Domain", ""),
            "password_exposed": _pw_exposed(classes), "source": "HaveIBeenPwned",
        })
    return out


def _collect_leakcheck(email: str) -> list[dict]:
    """Source 3 : LeakCheck API publique (gratuite, sans clé). Renvoie les sources de
    fuite (nom + date). Les types de données exposés ('fields') sont GLOBAUX à l'email,
    pas par source : on ne peut donc pas attribuer un mot de passe à une fuite précise."""
    eq = urllib.parse.quote(email)
    data, _ = _http_json("https://leakcheck.io/api/public?check=" + eq, timeout=12)
    if not data or not data.get("success"):
        return []
    fields = [str(f) for f in (data.get("fields") or [])]
    data_classes = ", ".join(fields[:14])
    out = []
    for s in data.get("sources") or []:
        out.append({
            "name": s.get("name", ""), "date": s.get("date", ""),
            "records": "", "data": data_classes, "domain": "",
            # LeakCheck public ne donne pas les champs par source : on ne marque pas
            # "mot de passe exposé" ici pour ne pas sur-alerter (HIBP/XON le font par fuite).
            "password_exposed": False, "source": "LeakCheck",
        })
    return out


def _merge_breaches(email: str, sources_data: list[list[dict]], sources: list[str],
                    errors: list[str]) -> dict:
    merged: dict[str, dict] = {}
    for lst in sources_data:
        for b in lst:
            k = (b.get("name") or "").strip().lower()
            if not k:
                continue
            if k in merged:
                # complète les champs manquants + concatène les sources
                for f in ("date", "records", "data", "domain"):
                    if not merged[k].get(f) and b.get(f):
                        merged[k][f] = b[f]
                merged[k]["password_exposed"] = merged[k]["password_exposed"] or b["password_exposed"]
                if b["source"] not in merged[k]["source"]:
                    merged[k]["source"] += " + " + b["source"]
            else:
                merged[k] = dict(b)
    breaches = sorted(merged.values(), key=lambda x: str(x.get("date", "")), reverse=True)
    urgent = sorted({b["name"] for b in breaches if b["password_exposed"]})
    return {"checked": True, "email": email, "count": len(breaches), "breaches": breaches,
            "urgent_change": urgent, "sources": sources, "source_errors": errors}


async def email_breaches(email: str) -> dict:
    """Fuites associées à un email, fusionnées depuis plusieurs sources.
    XposedOrNot (gratuit) + HaveIBeenPwned si une clé API est configurée.
    Tout s'affiche dans l'app ; un 404 = aucune fuite (pas une erreur)."""
    from . import db
    hibp_key = db.get_setting("hibp_api_key", "").strip()

    sources_data: list[list[dict]] = []
    sources: list[str] = []
    errors: list[str] = []

    # Source gratuite
    try:
        sources_data.append(await asyncio.to_thread(_collect_xon, email))
        sources.append("XposedOrNot")
    except Exception as e:
        errors.append(f"XposedOrNot injoignable ({e})")

    # Source gratuite supplémentaire (sans clé)
    try:
        lc = await asyncio.to_thread(_collect_leakcheck, email)
        if lc:
            sources_data.append(lc)
        sources.append("LeakCheck")
    except Exception as e:
        errors.append(f"LeakCheck injoignable ({e})")

    # Source de référence (si clé configurée)
    if hibp_key:
        try:
            sources_data.append(await asyncio.to_thread(_collect_hibp, email, hibp_key))
            sources.append("HaveIBeenPwned")
        except Exception as e:
            errors.append(f"HaveIBeenPwned : {e}")

    if not sources:  # aucune source n'a répondu
        return {"checked": False,
                "error": "Aucune source de fuites joignable. " + " · ".join(errors),
                "hibp_configured": bool(hibp_key)}

    res = _merge_breaches(email, sources_data, sources, errors)
    res["hibp_configured"] = bool(hibp_key)
    if not hibp_key:
        res["hibp_hint"] = ("Couverture partielle : ajoute une clé API HaveIBeenPwned "
                            "dans ⚙ Réglages pour la source de référence.")
    return res


# ───────────────────── 3b. INTEL DOMAINE / IP via APIs gratuites (sans clé) ─────────────────────
def _http_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _resolve(host: str) -> list[str]:
    import socket
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except Exception:
        return []


def _shodan_internetdb(ip: str) -> dict:
    """Shodan InternetDB : GRATUIT, sans clé. Ports ouverts, CPE, CVE connues, hostnames."""
    try:
        data, status = _http_json("https://internetdb.shodan.io/" + urllib.parse.quote(ip), timeout=10)
        if status == 404:
            return {"ip": ip, "ports": [], "vulns": [], "hostnames": [], "cpes": [], "tags": []}
        return {
            "ip": ip,
            "ports": data.get("ports", []) or [],
            "vulns": data.get("vulns", []) or [],
            "hostnames": data.get("hostnames", []) or [],
            "cpes": data.get("cpes", []) or [],
            "tags": data.get("tags", []) or [],
        }
    except Exception as e:
        return {"ip": ip, "error": str(e)}


def _rdap(kind: str, value: str) -> dict:
    """RDAP (officiel, gratuit, sans clé) : enregistrement domaine ou IP."""
    try:
        data, _ = _http_json(f"https://rdap.org/{kind}/" + urllib.parse.quote(value), timeout=12)
        out = {"handle": data.get("handle", ""), "name": data.get("name", ""), "entities": []}
        # dates
        for ev in data.get("events", []) or []:
            if ev.get("eventAction") in ("registration", "last changed", "expiration"):
                out[ev["eventAction"].replace(" ", "_")] = ev.get("eventDate", "")
        # organisations / registrar
        for ent in data.get("entities", []) or []:
            roles = ",".join(ent.get("roles", []) or [])
            name = ent.get("handle", "")
            try:
                for item in ent.get("vcardArray", [None, []])[1]:
                    if item and item[0] == "fn":
                        name = item[3]
            except Exception:
                pass
            out["entities"].append({"roles": roles, "name": name})
        out["status"] = data.get("status", [])
        return out
    except Exception as e:
        return {"error": str(e)}


def _ip_geo(ip: str) -> dict:
    """Géolocalisation IP via ip-api.com (gratuit, sans clé ; HTTP sur l'offre libre)."""
    try:
        data, status = _http_json(
            "http://ip-api.com/json/" + urllib.parse.quote(ip)
            + "?fields=status,country,regionName,city,zip,lat,lon,isp,org,as,timezone", timeout=8)
    except Exception:
        return {}
    if status != 200 or not data or data.get("status") != "success":
        return {}
    lat, lon = data.get("lat"), data.get("lon")
    g = {"country": data.get("country", ""), "region": data.get("regionName", ""),
         "city": data.get("city", ""), "zip": data.get("zip", ""), "isp": data.get("isp", ""),
         "org": data.get("org", ""), "as": data.get("as", ""), "timezone": data.get("timezone", ""),
         "lat": lat, "lon": lon}
    if lat is not None and lon is not None:
        g["maps"] = f"https://www.google.com/maps?q={lat},{lon}"
    return g


def _reverse_ip(ip: str) -> list[str]:
    """Autres domaines hébergés sur une IP (HackerTarget reverse IP, gratuit, rate-limité)."""
    try:
        txt = _http_text("https://api.hackertarget.com/reverseiplookup/?q=" + urllib.parse.quote(ip), 10)
    except Exception:
        return []
    if not txt or "error" in txt.lower() or "API count exceeded" in txt or "No records" in txt:
        return []
    return sorted({l.strip().lower() for l in txt.splitlines() if l.strip() and "." in l})[:60]


def abuseipdb_intel(ip: str) -> dict:
    """Réputation d'une IP via AbuseIPDB (clé gratuite, 1000 checks/j). {} si pas de clé ou rien.
    Modèle HIBP : clé saisie dans Réglages, stockée en local, jamais versionnée ni renvoyée."""
    from . import db
    key = db.get_setting("abuseipdb_api_key", "").strip()
    if not key:
        return {}
    url = "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" + urllib.parse.quote(ip)
    try:
        req = urllib.request.Request(url, headers={**UA, "Key": key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = (json.load(r) or {}).get("data") or {}
    except Exception:
        return {}
    if not data:
        return {}
    return {"score": data.get("abuseConfidenceScore", 0), "reports": data.get("totalReports", 0),
            "isp": data.get("isp", ""), "domain": data.get("domain", ""),
            "usage": data.get("usageType", ""), "country": data.get("countryCode", ""),
            "tor": bool(data.get("isTor")), "last_reported": (data.get("lastReportedAt") or "")[:10]}


def shodan_host(ip: str) -> dict:
    """Détails complets d'une IP via l'API Shodan (clé). {} si pas de clé ou rien.
    Complète InternetDB (sans clé) : org, OS, services/bannières, tags, domaines, dernière MAJ.
    Modèle HIBP : clé saisie dans Réglages, stockée en local, jamais versionnée ni renvoyée."""
    from . import db
    key = db.get_setting("shodan_api_key", "").strip()
    if not key:
        return {}
    url = "https://api.shodan.io/shodan/host/" + urllib.parse.quote(ip) + "?key=" + urllib.parse.quote(key)
    try:
        data, st = _http_json(url, timeout=12)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict) or not data.get("ip_str"):
        return {}
    services = [{"port": d.get("port"), "transport": d.get("transport", ""),
                 "product": d.get("product") or "", "version": d.get("version", "")}
                for d in (data.get("data") or [])[:20]]
    return {"org": data.get("org", ""), "isp": data.get("isp", ""), "os": data.get("os") or "",
            "country": data.get("country_name", ""), "city": data.get("city") or "",
            "last_update": (data.get("last_update") or "")[:10],
            "ports": data.get("ports") or [], "hostnames": data.get("hostnames") or [],
            "domains": data.get("domains") or [], "vulns": data.get("vulns") or [],
            "tags": data.get("tags") or [], "services": services}


def censys_host(ip: str) -> dict:
    """Détails d'une IP via Censys Search v2 (API ID + secret). {} si pas d'identifiants ou rien.
    Complément de Shodan. Modèle HIBP : identifiants dans Réglages, locaux, jamais versionnés ni renvoyés."""
    from . import db
    cid = db.get_setting("censys_api_id", "").strip()
    secret = db.get_setting("censys_api_secret", "").strip()
    if not cid or not secret:
        return {}
    token = base64.b64encode(f"{cid}:{secret}".encode()).decode()
    url = "https://search.censys.io/api/v2/hosts/" + urllib.parse.quote(ip)
    try:
        req = urllib.request.Request(url, headers={**UA, "Authorization": "Basic " + token, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=12) as r:
            res = ((json.load(r) or {}).get("result")) or {}
    except Exception:
        return {}
    if not res:
        return {}
    asn = res.get("autonomous_system") or {}
    loc = res.get("location") or {}
    services = [{"port": s.get("port"), "name": s.get("service_name", ""), "transport": s.get("transport_protocol", "")}
                for s in (res.get("services") or [])[:20]]
    names = (res.get("dns") or {}).get("names") or []
    return {"asn": asn.get("asn"), "as_name": asn.get("name", ""),
            "country": loc.get("country", ""), "city": loc.get("city", ""),
            "os": (res.get("operating_system") or {}).get("product", ""),
            "names": names[:20], "services": services,
            "last_updated": (res.get("last_updated_at") or "")[:10]}


def ip_intel(ip: str) -> dict:
    """Tout sur une IP, en vrai, dans l'app : géoloc + domaines hébergés + CVE connues (Shodan) + RDAP."""
    sdb = _shodan_internetdb(ip)
    rdap = _rdap("ip", ip)
    geo = _ip_geo(ip)
    reverse = _reverse_ip(ip)
    abuse = abuseipdb_intel(ip)
    shodan_full = shodan_host(ip)
    censys = censys_host(ip)
    exploitable = []
    if sdb.get("ports"):
        exploitable.append({"action": "nuclei-web", "arg": ip,
                            "label": f"Scanner les CVE sur {ip} (nuclei)"})
    sources = ["ip-api.com", "Shodan InternetDB", "RDAP"]
    if reverse:
        sources.append("HackerTarget (reverse IP)")
    if abuse:
        sources.append("AbuseIPDB")
    if shodan_full:
        sources.append("Shodan (clé)")
    if censys:
        sources.append("Censys")
    return {"checked": True, "ip": ip, "shodan": sdb, "rdap": rdap, "geo": geo,
            "reverse": reverse, "abuse": abuse, "shodan_full": shodan_full, "censys": censys,
            "sources": sources, "exploitable": exploitable}


def _crtsh_subs(domain: str) -> list[str]:
    try:
        txt = _http_text("https://crt.sh/?q=%25." + urllib.parse.quote(domain) + "&output=json", 15)
        rows = json.loads(txt)
        subs = set()
        for row in rows:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lstrip("*.").lower()
                if n.endswith(domain) and "@" not in n:
                    subs.add(n)
        return sorted(subs)
    except Exception:
        return []


def _hackertarget_subs(domain: str) -> list[str]:
    try:
        txt = _http_text("https://api.hackertarget.com/hostsearch/?q=" + urllib.parse.quote(domain), 12)
        if "API count exceeded" in txt or "error" in txt.lower():
            return []
        subs = set()
        for line in txt.splitlines():
            host = line.split(",")[0].strip().lower()
            if host.endswith(domain):
                subs.add(host)
        return sorted(subs)
    except Exception:
        return []


def _dns_records(domain: str) -> dict:
    """Enregistrements DNS via dns.google (DoH, gratuit sans clé) : MX, NS, SPF, DMARC + fournisseur mail."""
    def q(name: str, typ: str) -> list[str]:
        try:
            data, st = _http_json("https://dns.google/resolve?name=" + urllib.parse.quote(name) + "&type=" + typ, timeout=8)
        except Exception:
            return []
        if st != 200 or not isinstance(data, dict):
            return []
        return [str(a.get("data", "")).strip('"') for a in (data.get("Answer") or []) if a.get("data")]
    mx = sorted({m.split()[-1].rstrip(".") for m in q(domain, "MX") if m})
    ns = sorted({n.rstrip(".") for n in q(domain, "NS")})
    spf = next((t for t in q(domain, "TXT") if t.lower().startswith("v=spf1")), "")
    dmarc = next((t for t in q("_dmarc." + domain, "TXT") if "v=dmarc1" in t.lower()), "")
    if not (mx or ns or spf or dmarc):
        return {}
    mxl = " ".join(mx).lower()
    provider = ""
    for key, name in [("google", "Google Workspace"), ("protection.outlook", "Microsoft 365"),
                      ("outlook", "Microsoft 365"), ("pphosted", "Proofpoint"), ("mimecast", "Mimecast"),
                      ("proton", "Proton"), ("zoho", "Zoho"), ("ovh", "OVH"), ("gandi", "Gandi"),
                      ("icloud", "iCloud"), ("yandex", "Yandex"), ("amazonaws", "Amazon SES")]:
        if key in mxl:
            provider = name
            break
    return {"mx": mx, "ns": ns, "spf": spf, "dmarc": dmarc, "provider": provider}


def _wayback(domain: str) -> dict:
    """Présence dans l'archive web (archive.org/CDX), gratuit sans clé : 1re et dernière capture."""
    base = "http://web.archive.org/cdx/search/cdx?url=" + urllib.parse.quote(domain) + "&output=json&fl=timestamp&limit="
    def _ts(which: str) -> str:
        try:
            data, st = _http_json(base + which, timeout=10)
        except Exception:
            return ""
        if st != 200 or not isinstance(data, list) or len(data) < 2:
            return ""
        return str(data[-1][0])
    first, last = _ts("1"), _ts("-1")
    if not first and not last:
        return {}
    fmt = lambda t: f"{t[0:4]}-{t[4:6]}-{t[6:8]}" if len(t) >= 8 else t
    return {"first": fmt(first), "last": fmt(last), "url": "https://web.archive.org/web/*/" + domain}


def _urlscan(domain: str) -> dict:
    """Scans publics récents d'un domaine via urlscan.io (gratuit, sans clé) : IP & serveurs vus."""
    try:
        data, st = _http_json("https://urlscan.io/api/v1/search/?q=domain%3A"
                              + urllib.parse.quote(domain) + "&size=20", timeout=10)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict):
        return {}
    results = data.get("results") or []
    ips: set[str] = set()
    scans = []
    for r in results[:20]:
        page = r.get("page") or {}
        if page.get("ip"):
            ips.add(page["ip"])
        scans.append({"url": page.get("url") or (r.get("task") or {}).get("url", ""),
                      "ip": page.get("ip", ""), "server": page.get("server", ""),
                      "time": ((r.get("task") or {}).get("time") or "")[:10]})
    return {"total": data.get("total", len(results)), "ips": sorted(ips), "scans": scans[:12]}


def virustotal_domain(domain: str) -> dict:
    """Réputation d'un domaine via VirusTotal (clé gratuite, 4 req/min). {} si pas de clé ou rien.
    Modèle HIBP : clé saisie dans Réglages, stockée en local, jamais versionnée ni renvoyée."""
    from . import db
    key = db.get_setting("vt_api_key", "").strip()
    if not key:
        return {}
    url = "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain)
    try:
        req = urllib.request.Request(url, headers={**UA, "x-apikey": key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            attr = ((json.load(r) or {}).get("data") or {}).get("attributes") or {}
    except Exception:
        return {}
    if not attr:
        return {}
    stats = attr.get("last_analysis_stats") or {}
    cats = sorted(set((attr.get("categories") or {}).values()))
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0), "reputation": attr.get("reputation", 0),
            "categories": cats[:6],
            "url": "https://www.virustotal.com/gui/domain/" + urllib.parse.quote(domain)}


def hunter_domain(domain: str) -> dict:
    """Emails publics d'un domaine via Hunter.io (clé gratuite, 25 recherches/mois). {} sinon.
    Modèle HIBP : clé saisie dans Réglages, stockée en local, jamais versionnée ni renvoyée."""
    from . import db
    key = db.get_setting("hunter_api_key", "").strip()
    if not key:
        return {}
    url = ("https://api.hunter.io/v2/domain-search?limit=20&domain="
           + urllib.parse.quote(domain) + "&api_key=" + urllib.parse.quote(key))
    try:
        data, st = _http_json(url, timeout=10)
    except Exception:
        return {}
    d = (data or {}).get("data") if isinstance(data, dict) else None
    if st != 200 or not isinstance(d, dict):
        return {}
    emails = [{"value": e.get("value"),
               "name": " ".join(x for x in [e.get("first_name"), e.get("last_name")] if x),
               "position": e.get("position") or "", "confidence": e.get("confidence", 0)}
              for e in (d.get("emails") or []) if e.get("value")]
    if not emails and not d.get("pattern"):
        return {}
    return {"emails": emails, "pattern": d.get("pattern") or "", "organization": d.get("organization") or ""}


async def domain_intel(domain: str) -> dict:
    """Reconnaissance de domaine, en vrai, dans l'app : sous-domaines (crt.sh +
    HackerTarget), résolution DNS, whois (RDAP), archive web & scans publics.
    Chaque hôte résolu devient une cible."""
    domain = domain.strip().lower().lstrip(".")
    crt, ht = await asyncio.gather(
        asyncio.to_thread(_crtsh_subs, domain),
        asyncio.to_thread(_hackertarget_subs, domain),
    )
    subs = sorted(set(crt) | set(ht) | {domain})

    # résolution DNS (concurrente, bornée)
    sem = asyncio.Semaphore(40)

    async def _res(h):
        async with sem:
            return h, await asyncio.to_thread(_resolve, h)

    resolved = await asyncio.gather(*[_res(h) for h in subs[:120]])
    hosts = [{"host": h, "ips": ips} for h, ips in resolved if ips]
    all_ips = sorted({ip for _, ips in resolved for ip in ips})

    rdap, wb, us, dns, vt, hunter = await asyncio.gather(
        asyncio.to_thread(_rdap, "domain", domain),
        asyncio.to_thread(_wayback, domain),
        asyncio.to_thread(_urlscan, domain),
        asyncio.to_thread(_dns_records, domain),
        asyncio.to_thread(virustotal_domain, domain),
        asyncio.to_thread(hunter_domain, domain),
    )

    exploitable = [{"action": "subfinder", "arg": domain, "label": f"Énumération passive subfinder sur {domain}"}]
    for h in hosts[:50]:
        exploitable.append({"action": "launch-offensive", "arg": h["ips"][0],
                            "label": f"Lancer l'offensive sur {h['host']} ({h['ips'][0]})"})

    sources = []
    if crt: sources.append("crt.sh")
    if ht: sources.append("HackerTarget")
    sources += ["DNS", "RDAP"]
    if wb: sources.append("Wayback")
    if us: sources.append("urlscan.io")
    if dns: sources.append("DNS (DoH)")
    if vt: sources.append("VirusTotal")
    if hunter: sources.append("Hunter.io")

    return {"checked": True, "domain": domain, "sub_count": len(subs),
            "resolved_count": len(hosts), "hosts": hosts, "ips": all_ips,
            "rdap": rdap, "wayback": wb, "urlscan": us, "dns": dns, "vt": vt, "hunter": hunter,
            "exploitable": exploitable, "sources": sources}


def company_intel(query: str) -> dict:
    """Recherche d'entreprises françaises via l'annuaire officiel (recherche-entreprises.api.gouv.fr,
    gratuit, sans clé) : SIREN, dirigeants, siège, activité, état administratif."""
    q = query.strip()
    if not q:
        return {}
    url = "https://recherche-entreprises.api.gouv.fr/search?per_page=15&q=" + urllib.parse.quote(q)
    try:
        data, st = _http_json(url, timeout=12)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict):
        return {}
    companies = []
    for c in (data.get("results") or []):
        siege = c.get("siege") or {}
        dirs = []
        for d in (c.get("dirigeants") or []):
            nom = " ".join(x for x in [d.get("prenoms"), d.get("nom")] if x) or d.get("denomination", "")
            if nom:
                dirs.append(nom)
        companies.append({
            "name": c.get("nom_complet") or c.get("nom_raison_sociale") or "",
            "siren": c.get("siren") or "",
            "city": " ".join(x for x in [siege.get("code_postal"), siege.get("libelle_commune")] if x),
            "status": "active" if c.get("etat_administratif") == "A" else (c.get("etat_administratif") or ""),
            "date": c.get("date_creation") or "", "activity": c.get("activite_principale") or "",
            "directors": dirs[:6],
            "url": "https://annuaire-entreprises.data.gouv.fr/entreprise/" + (c.get("siren") or ""),
        })
    if not companies:
        return {}
    return {"query": q, "count": data.get("total_results", len(companies)), "companies": companies}


def flight_intel(query: str) -> dict:
    """État live d'un aéronef via OpenSky Network (gratuit, sans clé) : position, altitude, vitesse.
    Cible : code ICAO24 (6 hex, ex. 39de4b) ou indicatif d'appel / callsign (ex. AFR123)."""
    q = query.strip()
    if not q:
        return {}
    hexq = q.lower().replace(" ", "")
    is_icao = len(hexq) == 6 and all(c in "0123456789abcdef" for c in hexq)
    url = "https://opensky-network.org/api/states/all" + ("?icao24=" + hexq if is_icao else "")
    try:
        data, st = _http_json(url, timeout=25)
    except Exception:
        return {}
    if st != 200 or not isinstance(data, dict):
        return {}
    want = q.upper().strip()
    out = []
    for s in (data.get("states") or []):
        cs = (s[1] or "").strip()
        if not is_icao and cs.upper() != want:
            continue
        lat, lon = s[6], s[5]
        out.append({"icao24": s[0], "callsign": cs, "country": s[2], "lat": lat, "lon": lon,
                    "baro_alt_m": s[7], "on_ground": s[8], "velocity_ms": s[9], "heading": s[10],
                    "vertical_rate": s[11], "geo_alt_m": s[13], "squawk": s[14],
                    "map_url": (f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=9/{lat}/{lon}"
                                if lat is not None and lon is not None else "")})
        if len(out) >= 10:
            break
    return {"query": q, "time": data.get("time"), "aircraft": out}


async def person_report(target: str) -> dict:
    """Agrège nos sources publiques gratuites en une fiche unique pour une cible (email ou pseudo).
    Réutilise les mêmes fonctions que les cartes (fuites, GitHub, Gravatar, domaine, présence pseudo)."""
    t = target.strip()
    if not t:
        return {}
    out = {"target": t, "is_email": "@" in t, "breaches": None, "github": None,
           "gravatar": None, "email_domain": None, "pseudos": []}
    if "@" in t:
        br = await email_breaches(t)
        out["breaches"] = {"count": br.get("count", 0), "checked": br.get("checked", False),
                           "sources": br.get("sources", []), "urgent_change": br.get("urgent_change", []),
                           "items": [{"name": b.get("name"), "date": b.get("date"),
                                      "password_exposed": bool(b.get("password_exposed"))}
                                     for b in br.get("breaches", [])[:20]]}
        gh = github_by_email(t)
        out["github"] = {"login": gh.get("login"), "url": gh.get("url"), "via": gh.get("via")} if gh.get("login") else None
        gv = gravatar_intel(t)
        out["gravatar"] = {"profile_url": gv.get("profile_url"), "accounts": gv.get("accounts", [])} if gv.get("exists") else None
        ed = email_domain_intel(t)
        if ed.get("domain"):
            out["email_domain"] = {"domain": ed["domain"], "deliverable": ed.get("deliverable"),
                                   "provider": ed.get("provider"), "spf": ed.get("spf"), "dmarc": ed.get("dmarc")}
        local = t.split("@")[0].split("+")[0]
        login = gh.get("login") if out["github"] else None
        cands = []
        for c in ([login] if login else []) + [local, local.replace(".", "").replace("_", "").replace("-", "")]:
            c = (c or "").strip()
            if len(c) >= 3 and c not in cands:
                cands.append(c)
        pseudos = cands[:2]  # shortcut: 2 variantes max, évite de scanner trop de pseudos ; élargir si besoin
    else:
        pseudos = [t]
    for p in pseudos:
        res = await check_usernames(p)
        present = [{"site": r["site"], "url": r["url"]} for r in res if r.get("status") == "présent"]
        g = github_intel(p)
        ex = username_extras(p)  # keybase + gitlab + reddit + npm + mastodon + HN + Dev.to (un seul lot)
        kb, gl = ex.get("keybase") or {}, ex.get("gitlab") or {}
        liens = []
        for key, label in (("reddit", "👽 Reddit"), ("npm", "📦 npm"), ("mastodon", "🐘 Mastodon"),
                           ("hackernews", "🟧 HN"), ("devto", "✍️ Dev.to")):
            v = ex.get(key) or {}
            if v.get("url"):
                liens.append({"label": label, "url": v["url"]})
        emails = sorted({e for e in [(ex.get("npm") or {}).get("email"), g.get("email")] if e})  # emails trouvés (pivots)
        out["pseudos"].append({"pseudo": p, "present": present, "liens": liens, "emails": emails,
                               "github": {"login": g.get("login"), "url": g.get("url"), "name": g.get("name")} if g.get("login") else None,
                               "gitlab": {"username": gl["username"], "url": gl["url"], "name": gl.get("name")} if gl.get("username") else None,
                               "keybase": {"username": kb["username"], "profile_url": kb["profile_url"], "proofs": kb["proofs"]} if kb.get("proofs") else None})
    return out


# ───────────────────────── 4. VIDÉO : métadonnées / GPS (ffprobe) ─────────────────────────
def video_available() -> bool:
    return shutil.which("ffprobe") is not None


def _iso6709(s: str | None):
    """Parse une position ISO6709 (ex. '+48.8583+002.2945/') -> (lat, lon)."""
    if not s:
        return None
    nums = re.findall(r"[+-]\d+(?:\.\d+)?", s)
    if len(nums) >= 2:
        try:
            return float(nums[0]), float(nums[1])
        except ValueError:
            return None
    return None


def video_meta(data: bytes, filename: str) -> dict:
    """Métadonnées d'une vidéo uploadée : durée, appareil, date, GPS + pistes détective."""
    out: dict = {"filename": filename or "video", "size_bytes": len(data), "findings": [], "meta": {}}
    if not video_available():
        out["findings"].append({"severity": "info", "label": "ffprobe absent",
                                "detail": "Installe ffmpeg pour l'analyse vidéo (le lanceur peut le faire)."})
        return out
    tf = tempfile.NamedTemporaryFile(suffix="_" + os.path.basename(filename or "vid"), delete=False)
    try:
        tf.write(data); tf.flush(); tf.close()
        r = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", tf.name],
            capture_output=True, timeout=30,
        )
        info = json.loads(r.stdout or b"{}")
    except Exception as exc:
        out["findings"].append({"severity": "info", "label": "Lecture impossible", "detail": str(exc)})
        info = {}
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass

    fmt = info.get("format", {}) or {}
    tags = {k.lower(): v for k, v in (fmt.get("tags") or {}).items()}
    streams = info.get("streams", []) or []
    v = next((s for s in streams if s.get("codec_type") == "video"), {})
    a = next((s for s in streams if s.get("codec_type") == "audio"), None)
    vtags = {k.lower(): val for k, val in (v.get("tags") or {}).items()}

    try:
        dur = float(fmt.get("duration", 0))
        dur_s = f"{int(dur // 60)}m{int(dur % 60):02d}s"
    except (TypeError, ValueError):
        dur_s = "—"
    out["meta"] = {
        "duration": dur_s, "format": fmt.get("format_long_name", ""),
        "resolution": f"{v.get('width')}×{v.get('height')}" if v.get("width") else "",
        "codec": v.get("codec_name", ""), "has_audio": bool(a),
    }

    ct = tags.get("creation_time") or vtags.get("creation_time")
    if ct:
        out["findings"].append({"severity": "medium", "label": "Date de création", "detail": ct})
    make = tags.get("com.apple.quicktime.make") or tags.get("make")
    model = tags.get("com.apple.quicktime.model") or tags.get("model")
    if make or model:
        out["findings"].append({"severity": "medium", "label": "Appareil",
                                "detail": " ".join(x for x in (make, model) if x)})
    sw = tags.get("com.apple.quicktime.software") or tags.get("encoder") or tags.get("handler_name")
    if sw and sw.lower() not in ("videohandler", "soundhandler"):
        out["findings"].append({"severity": "low", "label": "Logiciel / encodeur", "detail": sw})

    loc = (tags.get("location") or tags.get("com.apple.quicktime.location.iso6709")
           or tags.get("location-eng"))
    gps = _iso6709(loc)
    if gps:
        lat, lon = round(gps[0], 6), round(gps[1], 6)
        out["gps"] = {"lat": lat, "lon": lon,
                      "maps": f"https://www.google.com/maps?q={lat},{lon}",
                      "osm": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"}
        out["findings"].append({"severity": "high", "label": "Géolocalisation GPS",
                                "detail": f"{lat}, {lon} — lieu de tournage exact."})

    out["audio"] = bool(a)
    if a:
        out["findings"].append({"severity": "info", "label": "Piste audio présente",
                                "detail": "Transcription possible (Whisper) pour « entendre » ce qui est dit — "
                                          "équivalent exploitable de la lecture labiale."})
    out["detective"] = _detective(out.get("gps"), {})
    if not out["findings"]:
        out["findings"].append({"severity": "info", "label": "Aucune métadonnée sensible",
                                "detail": "Vidéo probablement ré-encodée / nettoyée."})
    return out


# ───────────────────── 5. SURVEILLANCE D'EXPOSITION (fuites / dark web) ─────────────────────
# Objectif : prévenir une divulgation. On garde l'empreinte du dernier contrôle et on
# signale ce qui est NOUVEAU (nouvelle fuite, nouveau port/CVE exposé, nouveau sous-domaine).

def _fp_label(item: str) -> str:
    """Rend un item d'empreinte lisible pour l'utilisateur."""
    if ":" not in item:
        return item
    k, v = item.split(":", 1)
    return {"breach": f"Fuite : {v}", "pwd": "Mot de passe exposé en clair/hashé",
            "port": f"Port exposé : {v}", "cve": f"CVE exposée : {v}",
            "sub": f"Sous-domaine : {v}"}.get(k, item)


async def _collect_fingerprint(kind: str, value: str) -> tuple[list[str], dict]:
    """Retourne (empreinte triée, résumé affichable) pour une cible surveillée."""
    kind = kind.lower()
    if kind == "email":
        r = await email_breaches(value)
        fp = []
        for b in r.get("breaches", []):
            fp.append("breach:" + (b.get("name") or "").lower())
            if b.get("password_exposed"):
                fp.append("pwd:" + (b.get("name") or "").lower())
        summary = {"checked": r.get("checked"), "count": r.get("count", 0),
                   "sources": r.get("sources", []), "hibp_configured": r.get("hibp_configured")}
        return sorted(set(fp)), summary
    if kind == "domain":
        r = await domain_intel(value)
        fp = ["sub:" + h["host"] for h in r.get("hosts", [])]
        summary = {"checked": r.get("checked"), "sub_count": r.get("sub_count", 0),
                   "resolved_count": r.get("resolved_count", 0), "sources": r.get("sources", [])}
        return sorted(set(fp)), summary
    if kind == "ip":
        r = await asyncio.to_thread(ip_intel, value)
        sdb = r.get("shodan", {})
        fp = ["port:" + str(p) for p in sdb.get("ports", [])] + \
             ["cve:" + str(v) for v in sdb.get("vulns", [])]
        summary = {"checked": r.get("checked"), "ports": sdb.get("ports", []),
                   "vulns": sdb.get("vulns", []), "hostnames": sdb.get("hostnames", [])}
        return sorted(set(fp)), summary
    raise ValueError(f"Type de cible inconnu : {kind}")


async def watch_check(wid: int) -> dict:
    """Recontrôle une cible surveillée et calcule les NOUVEAUTÉS depuis le dernier passage."""
    from . import db
    import json as _json
    entry = db.watch_get(wid)
    if not entry:
        return {"ok": False, "error": "Cible de surveillance introuvable."}
    try:
        fp, summary = await _collect_fingerprint(entry["kind"], entry["value"])
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "id": wid, "error": f"Contrôle impossible : {e}"}
    try:
        prev = set(_json.loads(entry.get("last_fingerprint") or "[]"))
    except Exception:
        prev = set()
    cur = set(fp)
    first = not entry.get("last_check")
    new_items = sorted(cur - prev)
    gone_items = sorted(prev - cur)
    db.watch_update(wid, _json.dumps(fp), _json.dumps(summary))
    if not first:  # 1er passage = référence, pas un changement
        db.history_add(wid, [{"change": "new", "key": i, "label": _fp_label(i)} for i in new_items]
                       + [{"change": "resolved", "key": i, "label": _fp_label(i)} for i in gone_items])
    return {"ok": True, "id": wid, "kind": entry["kind"], "value": entry["value"],
            "label": entry.get("label", ""), "first_check": first,
            "total": len(cur), "summary": summary,
            "new": [{"key": i, "label": _fp_label(i)} for i in new_items],
            "resolved": [{"key": i, "label": _fp_label(i)} for i in gone_items]}


async def watch_check_all() -> dict:
    """Recontrôle toutes les cibles surveillées (séquentiel pour ménager les APIs)."""
    from . import db
    results = []
    for e in db.watch_list():
        results.append(await watch_check(e["id"]))
    new_total = sum(len(r.get("new", [])) for r in results if r.get("ok") and not r.get("first_check"))
    return {"ok": True, "count": len(results), "new_total": new_total, "results": results}

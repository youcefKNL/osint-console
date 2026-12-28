"""OSINT Console — serveur FastAPI autonome.

Expose le moteur OSINT (osint.py) en une petite API + sert le front statique.
Investigation en sources ouvertes AUTORISÉE uniquement : sources publiques,
consentement / mandat / périmètre. Le mot de passe testé n'est jamais transmis
(k-anonymat HIBP). La clé API HIBP est stockée en local et jamais renvoyée en clair.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db, osint

try:
    from .kb_osint import THEMES as KB_THEMES
except Exception:  # noqa: BLE001
    KB_THEMES = []

WEB = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(title="OSINT Console", version="0.1.0")


_watch_task: "asyncio.Task | None" = None


async def _watch_cycle() -> int:
    """Un passage de surveillance : relit l'intervalle, re-scanne si activé & cibles présentes.
    Retourne le délai (s) avant le prochain passage. Intervalle 0 = désactivé (défaut)."""
    try:
        hours = int(db.get_setting("watch_interval_hours", "0") or "0")
    except ValueError:
        hours = 0
    if hours <= 0:
        return 60  # désactivé : on resonde le réglage dans 1 min
    if db.watch_list():
        try:
            await osint.watch_check_all()
        except Exception:  # noqa: BLE001 — un échec réseau ne doit pas tuer la boucle
            pass
    return hours * 3600


async def _watch_loop() -> None:
    # shortcut: un changement d'intervalle est pris en compte au réveil suivant (pas d'interruption
    # du sleep en cours) ; upgrade: remplacer le sleep par un wait sur event si on veut l'immédiat.
    while True:
        await asyncio.sleep(await _watch_cycle())


@app.on_event("startup")
async def _startup() -> None:
    db.init()
    global _watch_task
    _watch_task = asyncio.create_task(_watch_loop())


@app.on_event("shutdown")
async def _shutdown() -> None:
    if _watch_task:
        _watch_task.cancel()


# ───────────────────────── modèles ─────────────────────────
class PersonReq(BaseModel):
    username: str = ""
    email: str = ""
    name: str = ""
    phone: str = ""
    domain: str = ""


class UserReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)


class EmailReq(BaseModel):
    email: str = Field(min_length=3, max_length=120)


class PwdReq(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class PhoneReq(BaseModel):
    number: str = Field(min_length=3, max_length=32)


class BtcReq(BaseModel):
    address: str = Field(min_length=24, max_length=90)


class EthReq(BaseModel):
    address: str = Field(min_length=40, max_length=64)


class DomainReq(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class IpReq(BaseModel):
    ip: str = Field(min_length=3, max_length=45)


class WatchAddReq(BaseModel):
    kind: str = Field(pattern="^(email|domain|ip)$")
    value: str = Field(min_length=3, max_length=253)
    label: str = Field(default="", max_length=120)


class WatchIdReq(BaseModel):
    id: int = Field(ge=1)


class WatchIntervalReq(BaseModel):
    hours: int = Field(default=0, ge=0, le=168)  # 0 = auto-contrôle désactivé


class SettingsReq(BaseModel):
    hibp_api_key: str = Field(default="", max_length=256)
    abuseipdb_api_key: str = Field(default="", max_length=256)
    vt_api_key: str = Field(default="", max_length=256)
    hunter_api_key: str = Field(default="", max_length=256)
    emailrep_api_key: str = Field(default="", max_length=256)
    shodan_api_key: str = Field(default="", max_length=256)
    censys_api_id: str = Field(default="", max_length=256)
    censys_api_secret: str = Field(default="", max_length=256)


# ───────────────────────── OSINT ─────────────────────────
@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "app": "OSINT Console", "ffprobe": osint.video_available()}


@app.post("/api/osint/person")
def api_person(req: PersonReq) -> dict:
    """Liens / dorks OSINT (sans requête réseau)."""
    return osint.person_sources(req.username, req.email, req.name, req.phone, req.domain)


@app.post("/api/osint/usernames")
async def api_usernames(req: UserReq) -> dict:
    """Présence en direct du pseudo sur les plateformes."""
    return {"username": req.username, "results": await osint.check_usernames(req.username)}


@app.post("/api/osint/usernames_deep")
async def api_usernames_deep(req: UserReq) -> dict:
    """Recherche approfondie : Maigret + Sherlock en parallèle, comptes trouvés fusionnés (lent, jusqu'à ~2 min)."""
    return await osint.deep_usernames(req.username)


@app.post("/api/osint/phone")
def api_phone(req: PhoneReq) -> dict:
    """Analyse d'un numéro de téléphone (hors-ligne)."""
    return osint.phone_intel(req.number.strip())


@app.post("/api/osint/bitcoin")
def api_bitcoin(req: BtcReq) -> dict:
    """Analyse d'une adresse Bitcoin (gratuit, sans clé)."""
    return osint.bitcoin_intel(req.address.strip())


@app.post("/api/osint/eth")
def api_eth(req: EthReq) -> dict:
    """Analyse d'une adresse Ethereum (gratuit, sans clé)."""
    return osint.eth_intel(req.address.strip())


@app.post("/api/osint/username-extra")
def api_username_extra(req: UserReq) -> dict:
    """Profils riches liés à un pseudo (Reddit, Hacker News, Keybase)."""
    return osint.username_extras(req.username.strip())


@app.post("/api/osint/github")
def api_github(req: UserReq) -> dict:
    """Profil GitHub public lié à un pseudo (gratuit, sans clé)."""
    return osint.github_intel(req.username.strip())


@app.post("/api/osint/breaches")
async def api_breaches(req: EmailReq) -> dict:
    """Fuites associées à un email (XposedOrNot + HIBP si clé)."""
    return await osint.email_breaches(req.email.strip())


@app.post("/api/osint/theharvester")
async def api_theharvester(req: DomainReq) -> dict:
    """theHarvester (Kali WSL) : emails + hôtes d'un domaine (lent, ~1-3 min)."""
    return await osint.theharvester_scan(req.domain.strip())


@app.post("/api/osint/spiderfoot")
async def api_spiderfoot(req: DomainReq) -> dict:
    """SpiderFoot (Kali WSL) : scan passif d'une cible, groupé par type (TRÈS lent, plusieurs min)."""
    return await osint.spiderfoot_scan(req.domain.strip())


@app.post("/api/osint/subfinder")
async def api_subfinder(req: DomainReq) -> dict:
    """Subfinder (binaire) : sous-domaines passifs (lent, ~1 min)."""
    return await osint.subfinder_scan(req.domain.strip())


@app.post("/api/osint/phoneinfoga")
async def api_phoneinfoga(req: PhoneReq) -> dict:
    """PhoneInfoga (binaire) : liens OSINT catégorisés pour un numéro."""
    return await osint.phoneinfoga_scan(req.number.strip())


@app.post("/api/osint/holehe")
async def api_holehe(req: EmailReq) -> dict:
    """Holehe : sites où l'email est inscrit (lent, ~1-2 min)."""
    return await osint.holehe_email(req.email.strip())


@app.post("/api/osint/github-by-email")
def api_github_by_email(req: EmailReq) -> dict:
    """Retrouve un compte GitHub à partir d'un email (profil public ou commits)."""
    return osint.github_by_email(req.email.strip())


@app.post("/api/osint/emailrep")
def api_emailrep(req: EmailReq) -> dict:
    """Réputation d'un email via EmailRep.io (si une clé est configurée)."""
    return osint.emailrep_intel(req.email.strip())


class CompanyReq(BaseModel):
    query: str = Field(min_length=1, max_length=120)


@app.post("/api/osint/company")
def api_company(req: CompanyReq) -> dict:
    """Recherche d'entreprises (OpenCorporates, gratuit)."""
    return osint.company_intel(req.query.strip())


class ReportReq(BaseModel):
    target: str = Field(min_length=1, max_length=200)


@app.post("/api/osint/report")
async def api_report(req: ReportReq) -> dict:
    """Fiche personne agrégée (email ou pseudo) : fuites + GitHub + Gravatar + comptes confirmés."""
    return await osint.person_report(req.target.strip())


class FlightReq(BaseModel):
    query: str = Field(min_length=1, max_length=40)


@app.post("/api/osint/flight")
def api_flight(req: FlightReq) -> dict:
    """État live d'un aéronef (OpenSky, gratuit) par ICAO24 ou callsign."""
    return osint.flight_intel(req.query.strip())


@app.post("/api/osint/email-domain")
def api_email_domain(req: EmailReq) -> dict:
    """Délivrabilité & fournisseur mail du domaine d'un email (gratuit, DNS)."""
    return osint.email_domain_intel(req.email.strip())


@app.post("/api/osint/gravatar")
def api_gravatar(req: EmailReq) -> dict:
    """Profil Gravatar public lié à un email (gratuit, sans clé)."""
    return osint.gravatar_intel(req.email.strip())


@app.post("/api/osint/password")
def api_password(req: PwdReq) -> dict:
    """Mot de passe compromis ? (HIBP k-anonymat — le mot de passe n'est jamais envoyé)."""
    return osint.password_pwned(req.password)


@app.post("/api/osint/domain")
async def api_domain(req: DomainReq) -> dict:
    """Recon domaine : sous-domaines (crt.sh + HackerTarget), DNS, RDAP."""
    return await osint.domain_intel(req.domain)


@app.post("/api/osint/ip")
def api_ip(req: IpReq) -> dict:
    """Intel IP : CVE connues (Shodan InternetDB, gratuit) + RDAP."""
    return osint.ip_intel(req.ip.strip())


@app.post("/api/osint/photo")
async def api_photo(file: UploadFile = File(...)) -> dict:
    """Métadonnées / EXIF / GPS d'une photo uploadée."""
    data = await file.read()
    return osint.photo_meta(data, file.filename or "")


@app.post("/api/osint/exiftool")
async def api_exiftool(file: UploadFile = File(...)) -> dict:
    """ExifTool : métadonnées complètes d'un fichier uploadé (tout type)."""
    data = await file.read()
    return await osint.exiftool_meta(data, file.filename or "")


@app.post("/api/osint/doc")
async def api_doc(file: UploadFile = File(...)) -> dict:
    """Métadonnées d'un document PDF / Office uploadé."""
    data = await file.read()
    return osint.doc_meta(data, file.filename or "")


@app.post("/api/osint/video")
def api_video(file: UploadFile = File(...)) -> dict:
    """Métadonnées / GPS d'une vidéo uploadée (ffprobe)."""
    data = file.file.read()
    return osint.video_meta(data, file.filename or "")


# ───────────────────────── surveillance ─────────────────────────
@app.post("/api/watch/add")
def api_watch_add(req: WatchAddReq) -> dict:
    return {"ok": True, "entry": db.watch_add(req.kind, req.value.strip().lower(), req.label.strip())}


@app.get("/api/watch/list")
def api_watch_list() -> dict:
    return {"ok": True, "entries": db.watch_list()}


@app.post("/api/watch/remove")
def api_watch_remove(req: WatchIdReq) -> dict:
    return {"ok": db.watch_remove(req.id)}


@app.post("/api/watch/check")
async def api_watch_check(req: WatchIdReq) -> dict:
    return await osint.watch_check(req.id)


@app.post("/api/watch/check-all")
async def api_watch_check_all() -> dict:
    return await osint.watch_check_all()


@app.get("/api/watch/history")
def api_watch_history() -> dict:
    return {"ok": True, "events": db.history_list()}


@app.get("/api/watch/interval")
def api_get_interval() -> dict:
    try:
        h = int(db.get_setting("watch_interval_hours", "0") or "0")
    except ValueError:
        h = 0
    return {"ok": True, "hours": h}


@app.post("/api/watch/interval")
def api_set_interval(req: WatchIntervalReq) -> dict:
    h = max(0, min(req.hours, 168))  # borne 0..168 h (1 semaine) ; 0 = auto-contrôle désactivé
    db.set_setting("watch_interval_hours", str(h))
    return {"ok": True, "hours": h}


# ───────────────────────── réglages / KB ─────────────────────────
@app.get("/api/settings")
def api_get_settings() -> dict:
    """État des réglages — ne renvoie JAMAIS les clés en clair."""
    return {"hibp_configured": bool(db.get_setting("hibp_api_key", "")),
            "abuseipdb_configured": bool(db.get_setting("abuseipdb_api_key", "")),
            "vt_configured": bool(db.get_setting("vt_api_key", "")),
            "hunter_configured": bool(db.get_setting("hunter_api_key", "")),
            "emailrep_configured": bool(db.get_setting("emailrep_api_key", "")),
            "shodan_configured": bool(db.get_setting("shodan_api_key", "")),
            "censys_configured": bool(db.get_setting("censys_api_id", "") and db.get_setting("censys_api_secret", ""))}


@app.post("/api/settings")
def api_set_settings(req: SettingsReq) -> dict:
    # On n'écrit une clé que si elle est fournie : un champ vide laisse la clé en place
    # (évite d'effacer une autre clé en enregistrant un seul champ).
    if req.hibp_api_key.strip():
        db.set_setting("hibp_api_key", req.hibp_api_key.strip())
    if req.abuseipdb_api_key.strip():
        db.set_setting("abuseipdb_api_key", req.abuseipdb_api_key.strip())
    if req.vt_api_key.strip():
        db.set_setting("vt_api_key", req.vt_api_key.strip())
    if req.hunter_api_key.strip():
        db.set_setting("hunter_api_key", req.hunter_api_key.strip())
    if req.emailrep_api_key.strip():
        db.set_setting("emailrep_api_key", req.emailrep_api_key.strip())
    if req.shodan_api_key.strip():
        db.set_setting("shodan_api_key", req.shodan_api_key.strip())
    if req.censys_api_id.strip():
        db.set_setting("censys_api_id", req.censys_api_id.strip())
    if req.censys_api_secret.strip():
        db.set_setting("censys_api_secret", req.censys_api_secret.strip())
    return {"ok": True,
            "hibp_configured": bool(db.get_setting("hibp_api_key", "")),
            "abuseipdb_configured": bool(db.get_setting("abuseipdb_api_key", "")),
            "vt_configured": bool(db.get_setting("vt_api_key", "")),
            "hunter_configured": bool(db.get_setting("hunter_api_key", "")),
            "emailrep_configured": bool(db.get_setting("emailrep_api_key", "")),
            "shodan_configured": bool(db.get_setting("shodan_api_key", "")),
            "censys_configured": bool(db.get_setting("censys_api_id", "") and db.get_setting("censys_api_secret", ""))}


@app.get("/api/kb")
def api_kb() -> dict:
    """Base de connaissances OSINT (fiches de reconnaissance passive)."""
    return {"count": len(KB_THEMES), "themes": KB_THEMES}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(WEB / "index.html"))


app.mount("/", StaticFiles(directory=str(WEB), html=True), name="web")


if __name__ == "__main__":
    import os
    import uvicorn

    uvicorn.run("app.main:app", host=os.getenv("OSINT_HOST", "127.0.0.1"),
                port=int(os.getenv("OSINT_PORT", "8800")), reload=False)

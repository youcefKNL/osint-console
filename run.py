#!/usr/bin/env python
"""Lancement tout-en-un d'OSINT Console.

    python run.py                démarre le serveur (installe d'abord ce qui manque)
    python run.py --provision    installe seulement les outils, ne démarre pas
    python run.py --no-deps      saute le pip install (démarrage plus rapide)

Installe les dépendances pip (Maigret, Sherlock, Holehe…) et télécharge les
binaires officiels (Subfinder, PhoneInfoga, ExifTool) dans tools/ s'ils manquent.
Idempotent : un outil déjà présent n'est pas re-téléchargé. Les outils Kali
(theHarvester, SpiderFoot) passent par ta WSL et ne sont pas installés ici.
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"

# Binaires depuis des releases GitHub OFFICIELLES (version épinglée) → nom de l'exe dans l'archive.
BINARIES = {
    "subfinder": {
        "url": "https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip",
        "member": "subfinder.exe",
    },
    "phoneinfoga": {
        "url": "https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Windows_x86_64.tar.gz",
        "member": "phoneinfoga.exe",
    },
}


def _exe(name: str) -> Path:
    return TOOLS / name / f"{name}.exe"


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "osint-console-setup"})
    with urllib.request.urlopen(req, timeout=180) as r:  # noqa: S310 (URLs épinglées ci-dessus)
        return r.read()


def _member(names, suffix: str) -> str:
    """Nom de l'entrée d'archive qui finit par `suffix` (l'exe cherché)."""
    for n in names:
        if n.replace("\\", "/").endswith(suffix):
            return n
    raise FileNotFoundError(f"{suffix} introuvable dans l'archive")


def _install_binary(name: str, spec: dict) -> str:
    dest = TOOLS / name
    dest.mkdir(parents=True, exist_ok=True)
    data = _fetch(spec["url"])
    if spec["url"].endswith(".zip"):
        zf = zipfile.ZipFile(io.BytesIO(data))
        _exe(name).write_bytes(zf.read(_member(zf.namelist(), spec["member"])))
    else:  # .tar.gz
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        _exe(name).write_bytes(tf.extractfile(_member(tf.getnames(), spec["member"])).read())
    return f"{name} : téléchargé"


def _install_exiftool() -> str:
    # ExifTool n'a pas de binaire téléchargeable proprement (interstitiel SourceForge) :
    # on passe par winget, dispo sur Windows 11, puis on copie l'install self-contained.
    if _exe("exiftool").exists():
        return "exiftool : déjà présent"
    wg = shutil.which("winget")
    if not wg:
        return "exiftool : winget absent → installe-le depuis exiftool.org (optionnel)"
    subprocess.run(
        [wg, "install", "-e", "--id", "OliverBetz.ExifTool", "--scope", "user",
         "--accept-source-agreements", "--accept-package-agreements"],
        check=False,
    )
    src = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "ExifTool"
    if not (src / "exiftool.exe").exists():
        return "exiftool : winget n'a pas produit l'exe attendu (optionnel)"
    dest = TOOLS / "exiftool"
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy(src / "exiftool.exe", _exe("exiftool"))
    if (src / "exiftool_files").exists():  # dossier Perl requis à côté de l'exe
        shutil.copytree(src / "exiftool_files", dest / "exiftool_files", dirs_exist_ok=True)
    return "exiftool : installé"


def provision() -> None:
    if sys.platform != "win32":
        # Les binaires ci-dessous sont des exe Windows. Ailleurs, l'app utilise le PATH
        # (shutil.which) : installe subfinder/phoneinfoga/exiftool via ton gestionnaire de paquets.
        print("Provisioning binaires : ignoré hors Windows (utilise le PATH / ton gestionnaire).")
        return
    for name, spec in BINARIES.items():
        if _exe(name).exists():
            print(f"{name} : déjà présent")
            continue
        try:
            print(_install_binary(name, spec))
        except Exception as e:  # noqa: BLE001 — un outil optionnel qui échoue ne bloque pas le reste
            print(f"{name} : échec ({e}) — l'app marche sans, le bouton affichera « binaire absent »")
    print(_install_exiftool())


def main() -> None:
    args = sys.argv[1:]
    if "--no-deps" not in args:
        print("Installation des dépendances pip…")
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(ROOT / "requirements.txt")], check=False)
    provision()
    if "--provision" in args:
        return
    import uvicorn

    host = os.environ.get("OSINT_HOST", "127.0.0.1")
    port = int(os.environ.get("OSINT_PORT", "8800"))
    print(f"OSINT Console -> http://{host}:{port}  (Ctrl+C pour arreter)")
    uvicorn.run("app.main:app", host=host, port=port)


if __name__ == "__main__":
    main()

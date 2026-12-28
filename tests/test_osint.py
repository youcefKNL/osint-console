"""Tests hors-ligne des fonctions pures d'OSINT Console.

Aucun accès réseau : on ne teste que la logique locale (parsing, construction de liens,
empreinte SSH, gardes sur entrée vide). Lançable avec pytest *ou* directement :

    python -m pytest tests/              # si pytest est installé
    python tests/test_osint.py          # sans dépendance
"""
import os
import sys

try:  # console Windows (cp1252) : évite le mojibake sur les accents
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import osint  # noqa: E402


def test_ssh_fingerprint_vecteur_connu():
    # Vecteur fixe (clé ed25519 d'exemple) → empreinte SHA256 déterministe.
    key = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabg"
           "H5C9okWi0dh2l9GKJl")
    assert osint._ssh_fingerprint(key) == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"


def test_ssh_fingerprint_invalide():
    assert osint._ssh_fingerprint("") == ""
    assert osint._ssh_fingerprint("pas-une-cle") == ""


def test_sources_sans_reseau_rendent_vide():
    # Entrée vide → dict vide, sans toucher au réseau.
    for fn in (osint.company_intel, osint.flight_intel, osint.keybase_intel,
               osint.gitlab_intel, osint.reddit_intel, osint.npm_packages,
               osint.mastodon_intel, osint.github_by_email, osint.email_domain_intel):
        assert fn("") == {}, fn.__name__


def test_watch_history_persiste():
    # Le journal de surveillance enregistre les changements et ignore une liste vide.
    import tempfile, os as _os
    from app import db
    fd, path = tempfile.mkstemp(suffix=".db"); _os.close(fd)
    old = db.DB_PATH
    db.DB_PATH = path
    try:
        db.init()
        e = db.watch_add("email", "a@b.c")
        db.history_add(e["id"], [{"change": "new", "key": "breach:X", "label": "Fuite X"}])
        db.history_add(e["id"], [])  # vide → aucune ligne
        rows = db.history_list()
        assert len(rows) == 1, rows
        assert rows[0]["change"] == "new" and rows[0]["kind"] == "email"
    finally:
        db.DB_PATH = old
        try:
            _os.remove(path)  # Windows garde le fichier sqlite verrouillé : nettoyage best-effort
        except OSError:
            pass


def test_reliable_checks_guard():
    # Garde hors-ligne : pseudo vide → None (aucune requête), pas d'exception.
    assert osint._tiktok_exists("") is None
    assert osint._hn_exists("") is None
    assert osint._dailymotion_exists("") is None
    assert osint._mixcloud_exists("") is None
    assert osint._kick_exists("") is None
    assert osint._chesscom_exists("") is None
    assert osint._lichess_exists("") is None
    assert osint._anilist_exists("") is None
    assert osint._scratch_exists("") is None


def test_deep_usernames_parsers_et_fusion():
    # Parsing Maigret/Sherlock + fusion : union dédupliquée par site, sources cumulées.
    # info["site"] est un OBJET (comme dans le vrai rapport Maigret) : le nom vient de la clé / status.site_name.
    maigret_report = {
        "GitHub": {"site": {"name": "GitHub"}, "url_user": "https://github.com/bob",
                   "status": {"status": "Claimed", "site_name": "GitHub"}},
        "Absent": {"site": {"name": "Absent"}, "url_user": "", "status": {"status": "Available"}},
    }
    assert osint._parse_maigret_report(maigret_report) == [("GitHub", "https://github.com/bob")]
    sher = "[+] GitHub: https://www.github.com/bob\n[+] Reddit: https://www.reddit.com/user/bob\n[-] X: nope"
    assert osint._parse_sherlock_stdout(sher) == [("GitHub", "https://www.github.com/bob"),
                                                  ("Reddit", "https://www.reddit.com/user/bob")]
    merged = osint._merge_found(("maigret", [("GitHub", "https://github.com/bob")]),
                                ("sherlock", [("GitHub", "https://www.github.com/bob"), ("Reddit", "r")]))
    assert [m["site"] for m in merged] == ["GitHub", "Reddit"]  # dédup GitHub, trié
    gh = next(m for m in merged if m["site"] == "GitHub")
    assert gh["sources"] == ["maigret", "sherlock"]  # les 2 outils l'ont trouvé


def test_parse_theharvester():
    # Sections emails/hosts ; ignore tirets et autres sections ; hôte sans le :IP ; dédup+tri.
    txt = ("[*] Target: exemple.fr\n"
           "[*] Emails found: 2\n------------------\n"
           "a@exemple.fr\nb@exemple.fr\n"
           "[*] Hosts found: 3\n------------------\n"
           "www.exemple.fr:1.2.3.4\nmail.exemple.fr\nwww.exemple.fr:1.2.3.4\n"
           "[*] Autre section\nbruit\n")
    got = osint._parse_theharvester(txt)
    assert got["emails"] == ["a@exemple.fr", "b@exemple.fr"]
    assert got["hosts"] == ["mail.exemple.fr", "www.exemple.fr"]
    assert osint._parse_theharvester("") == {"emails": [], "hosts": []}


def test_parse_spiderfoot():
    # Liste de résultats → groupés par type, données dédupliquées ; clés tolérantes ; non-JSON → {}.
    txt = ('[{"type":"IP_ADDRESS","data":"1.2.3.4"},'
           '{"type":"IP_ADDRESS","data":"1.2.3.4"},'
           '{"Type":"EMAILADDR","Data":"a@exemple.fr"},'
           '{"type":"IP_ADDRESS","data":"5.6.7.8"}]')
    got = osint._parse_spiderfoot(txt)
    assert got == {"IP_ADDRESS": ["1.2.3.4", "5.6.7.8"], "EMAILADDR": ["a@exemple.fr"]}
    assert osint._parse_spiderfoot("pas du json") == {}
    assert osint._parse_spiderfoot("{}") == {}


def test_parse_exiftool_json():
    # Tableau d'un objet → dict, SourceFile retiré ; entrée non-JSON → {}.
    txt = '[{"SourceFile":"x.jpg","EXIF:Make":"Canon","GPS:GPSLatitude":48.8}]'
    assert osint._parse_exiftool_json(txt) == {"EXIF:Make": "Canon", "GPS:GPSLatitude": 48.8}
    assert osint._parse_exiftool_json("pas du json") == {}
    assert osint._parse_exiftool_json("[]") == {}


def test_parse_subfinder():
    # Dédup + tri ; ignore le bruit (lignes avec espace, ou sans point).
    txt = "www.exemple.fr\napi.exemple.fr\nWWW.exemple.fr\n[INF] bruit ligne\nmail.exemple.fr\n"
    assert osint._parse_subfinder(txt) == ["api.exemple.fr", "mail.exemple.fr", "www.exemple.fr"]
    assert osint._parse_subfinder("") == []


def test_parse_phoneinfoga():
    # Catégorie = en-tête de section ; on ne garde que les lignes URL.
    txt = ("Results for googlesearch\n"
           "Social media:\n\tURL: https://g/a\n\tURL: https://g/b\n"
           "Disposable providers:\n\tURL: https://g/c\n")
    got = osint._parse_phoneinfoga(txt)
    assert got == [{"category": "Social media", "url": "https://g/a"},
                   {"category": "Social media", "url": "https://g/b"},
                   {"category": "Disposable providers", "url": "https://g/c"}]
    assert osint._parse_phoneinfoga("") == []


def test_parse_holehe_stdout():
    # Garde les domaines « [+] », ignore [-]/[x], la légende « [+] Email used, … » et les doublons.
    txt = ("banner\n[+] flickr.com\n[-] adobe.com\n[x] rate.limited\n[+] lastpass.com\n"
           "[+] Email used, [-] Email not used, [x] Rate limit\n[+] flickr.com\n")
    assert osint._parse_holehe_stdout(txt) == ["flickr.com", "lastpass.com"]
    assert osint._parse_holehe_stdout("") == []


def test_watch_cycle_auto_rescan():
    # _watch_cycle : désactivé (0) → pas de scan, délai 60 s ; activé + cible → scan, délai = heures×3600.
    import asyncio, tempfile, os as _os
    from app import db, osint, main
    fd, path = tempfile.mkstemp(suffix=".db"); _os.close(fd)
    old = db.DB_PATH; db.DB_PATH = path
    called = {"n": 0}
    async def fake_all(): called["n"] += 1; return {}
    orig = osint.watch_check_all; osint.watch_check_all = fake_all
    try:
        db.init()
        db.set_setting("watch_interval_hours", "0")
        assert asyncio.run(main._watch_cycle()) == 60 and called["n"] == 0  # désactivé
        db.set_setting("watch_interval_hours", "2"); db.watch_add("email", "x@y.z")
        assert asyncio.run(main._watch_cycle()) == 7200 and called["n"] == 1  # activé → scan
    finally:
        osint.watch_check_all = orig
        db.DB_PATH = old
        try:
            _os.remove(path)
        except OSError:
            pass


def test_mastodon_instance_invalide_rejetee():
    # Instance biscornue → rejet AVANT toute requête réseau (anti-SSRF).
    for bad in ("x@evil.com/path", "x@a b", "x@bad_underscore", "x@http://evil"):
        assert osint.mastodon_intel(bad) == {}, bad


def test_person_sources_structure():
    out = osint.person_sources(username="bob", email="a@b.com", name="Bob Martin")
    assert out["platforms"], "doit lister des plateformes pour un pseudo"
    assert any("haveibeenpwned" in b["url"].lower() for b in out["breach_links"])
    assert all("url" in d for d in out["dorks"]), "chaque dork a une URL"


def test_dork_encode_la_requete():
    u = osint._dork("google", '"Bob Martin"')
    assert u.startswith("https://www.google.com/search?q=")
    assert "%22Bob%20Martin%22" in u
    assert osint._dork("bing", "x").startswith("https://www.bing.com/search?q=")


def test_person_sources_telephone_et_domaine():
    out = osint.person_sources(phone="+33612345678", domain="exemple.fr")
    assert any("truecaller" in d["url"].lower() for d in out["dorks"])
    assert out["dorks"], "un téléphone/domaine doit produire des dorks"


def test_ssh_fingerprint_stable_et_distinct():
    k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    k2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert osint._ssh_fingerprint(k1) == osint._ssh_fingerprint(k1)  # déterministe
    assert osint._ssh_fingerprint(k1) != osint._ssh_fingerprint(k2)  # distinctif


def test_status_to_exists():
    assert osint._status_to_exists(200) is True      # présent
    assert osint._status_to_exists(404) is False     # absent
    assert osint._status_to_exists(429) is None      # rate-limit → indécidable
    for code in (500, 502, 503, 504):
        assert osint._status_to_exists(code) is None, code


def test_phone_hors_ligne():
    r = osint.phone_intel("+33612345678")
    assert r.get("valid") is True
    assert r.get("country") == "France"
    assert r.get("e164") == "+33612345678"


def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
        print(f"  ok  {fn.__name__}")
    print(f"{len(fns)} test(s) passés.")


if __name__ == "__main__":
    _run()

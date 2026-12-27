#!/usr/bin/env python3
"""Lanceur OSINT en ligne de commande.

Enchaîne nos sources gratuites PUBLIQUES (les mêmes que l'app) pour une cible
— email ou pseudo — avec une pause polie entre les requêtes, puis imprime un
rapport. On n'interroge que des API prévues pour l'être (XposedOrNot, LeakCheck,
GitHub, Gravatar, DNS, Hacker News, Dev.to, ~50 plateformes publiques) : ce mode
« lent » respecte leurs quotas, il ne contourne aucune protection anti-bot.

    python osint_run.py youcef@exemple.fr        # cible = email
    python osint_run.py youcefKNL                # cible = pseudo
    python osint_run.py youcef@exemple.fr --delay 3   # pauses de 3 s
"""
import argparse
import asyncio
import sys
import time

from app import osint

try:  # la console Windows (cp1252) plante sinon sur les accents/emojis
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _h(title: str) -> None:
    print(f"\n=== {title} ===")


def _pause(delay: float) -> None:
    if delay > 0:
        time.sleep(delay)


async def run_pseudo(pseudo: str, delay: float) -> None:
    _h(f"Présence du pseudo — {pseudo}")
    res = await osint.check_usernames(pseudo)
    present = [r["site"] for r in res if r.get("status") == "présent"]
    maybe = [r["site"] for r in res if r.get("status") == "non vérifiable"]
    print(f"  présent sur {len(present)} plateforme(s) : {', '.join(present) or '—'}")
    if maybe:
        print(f"  non vérifiable : {', '.join(maybe)}")
    _pause(delay)

    gh = osint.github_intel(pseudo)
    if gh.get("login"):
        facts = " · ".join(filter(None, [gh.get("name"), gh.get("company"),
                                         gh.get("location"), gh.get("email")]))
        print(f"  GitHub : {gh['url']} — {facts or 'profil public'}"
              f" ({gh.get('repos', 0)} dépôts, {gh.get('followers', 0)} abonnés)")
        for k in gh.get("ssh_keys", []):
            print(f"    clé SSH {k.get('type', '')} : {k.get('fingerprint', '')}")
        for g in gh.get("gists", []):
            print(f"    gist : {g['url']} — {g.get('description') or ', '.join(g.get('files', [])) or 'sans titre'}")
    _pause(delay)

    ex = osint.username_extras(pseudo)
    hn, dv = ex.get("hackernews") or {}, ex.get("devto") or {}
    gl, kb = ex.get("gitlab") or {}, ex.get("keybase") or {}
    rd = ex.get("reddit") or {}
    np = ex.get("npm") or {}
    if rd.get("username"):
        print(f"  Reddit : {rd['url']} — karma {rd.get('link_karma', 0) + rd.get('comment_karma', 0)}, inscrit {rd.get('created') or '?'}")
    if np.get("packages"):
        noms = ", ".join(p["name"] for p in np["packages"][:8])
        print(f"  npm : {np['url']} — {np.get('count', 0)} paquet(s){' · ✉ ' + np['email'] if np.get('email') else ''} — {noms}")
    ma = ex.get("mastodon") or {}
    if ma.get("username"):
        print(f"  Mastodon : {ma['url']} — {ma.get('followers', 0)} abonné(s), inscrit {ma.get('created') or '?'}")
        for f in ma.get("fields", []):
            if f.get("verified"):
                print(f"    ✅ {f['name']} : {f['value']}")
    if hn.get("id"):
        print(f"  Hacker News : {hn['url']} — karma {hn.get('karma', 0)}")
    if dv.get("name"):
        print(f"  Dev.to : {dv['url']} — {dv['name']}")
    if gl.get("username"):
        print(f"  GitLab : {gl['url']} — {gl.get('name') or 'profil public'}")
    if kb.get("proofs"):
        proofs = ", ".join(f"{p.get('type')}:{p.get('name')}" for p in kb["proofs"])
        print(f"  Keybase (comptes vérifiés) : {kb['profile_url']} — {proofs}")
    _pause(delay)


async def run_email(email: str, delay: float) -> None:
    _h(f"Fuites — {email}")
    br = await osint.email_breaches(email)
    if not br.get("checked"):
        print("  (sources injoignables)")
    else:
        print(f"  {br.get('count', 0)} fuite(s) — sources : {', '.join(br.get('sources', []))}")
        for b in br.get("breaches", [])[:50]:
            pw = " [mot de passe exposé]" if b.get("password_exposed") else ""
            print(f"   - {b.get('name', '?')} {b.get('date', '')}{pw}")
        if br.get("urgent_change"):
            print(f"  ⚠ Mot de passe exposé — change-le sur : {', '.join(br['urgent_change'])}")
    _pause(delay)

    _h("GitHub lié à l'email")
    gh = osint.github_by_email(email)
    login = gh.get("login")
    if login:
        print(f"  Compte : {login} ({gh.get('via')}) — {gh.get('url')}")
    else:
        print("  Aucun compte GitHub public lié (ni profil, ni commits).")
    _pause(delay)

    _h("Gravatar")
    gv = osint.gravatar_intel(email)
    if gv.get("exists"):
        print(f"  Profil : {gv.get('profile_url')}")
        for a in gv.get("accounts", []):
            print(f"   - {a.get('site') or a.get('username')} : {a.get('url')}")
    else:
        print("  Pas de profil Gravatar.")
    _pause(delay)

    _h("Délivrabilité du domaine")
    ed = osint.email_domain_intel(email)
    if ed.get("domain"):
        state = "délivrable" if ed.get("deliverable") else "non délivrable (aucun MX)"
        prov = f" · {ed['provider']}" if ed.get("provider") else ""
        print(f"  {ed['domain']} — {state}{prov}")
        print(f"  SPF {'oui' if ed.get('spf') else 'non'} · DMARC {'oui' if ed.get('dmarc') else 'non'}")
    _pause(delay)

    # Rebond : pseudo réel GitHub d'abord, puis dérivé du local-part.
    local = email.split("@")[0].split("+")[0]
    cands: list[str] = []
    for c in ([login] if login else []) + [local, local.replace(".", "").replace("_", "").replace("-", "")]:
        c = (c or "").strip()
        if len(c) >= 3 and c not in cands:
            cands.append(c)
    for p in cands:
        await run_pseudo(p, delay)


async def main() -> None:
    ap = argparse.ArgumentParser(description="Lanceur OSINT (sources gratuites publiques).")
    ap.add_argument("cible", help="un email (contient @) ou un pseudo")
    ap.add_argument("--delay", type=float, default=1.5,
                    help="pause en secondes entre les requêtes (défaut 1.5)")
    args = ap.parse_args()

    target = args.cible.strip()
    print(f"# Rapport OSINT — {target}  (pause {args.delay}s entre sources)")
    if "@" in target:
        await run_email(target, args.delay)
    else:
        await run_pseudo(target, args.delay)
    print("\n# Fin.")


if __name__ == "__main__":
    asyncio.run(main())

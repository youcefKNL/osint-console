"""RedOps — Base de connaissances OSINT (reconnaissance passive AUTORISÉE).

Spécialité : renseignement en sources ouvertes (Open Source Intelligence) pour la
phase de reconnaissance d'une mission de pentest / red team.

CADRE LÉGAL & ÉTHIQUE
---------------------
Toutes les techniques listées ici s'appuient EXCLUSIVEMENT sur des sources
PUBLIQUES et une investigation AUTORISÉE :
  * Respect strict du périmètre de mission (scope) et du mandat écrit.
  * Consentement / autorisation du client avant toute collecte ciblée.
  * Aucune intrusion dans la vie privée hors mandat, aucun contournement
    d'authentification, aucune collecte de données personnelles non nécessaire.
  * Les données de fuite (breach data) ne servent qu'à MESURER l'exposition de
    l'organisation cible ; jamais à se connecter à un compte sans autorisation.
  * Minimisation et conservation limitée des données collectées.

Chaque thème expose aussi une clé "sources" : APIs / commandes GRATUITES et
réellement utilisables côté serveur (crt.sh, hackertarget, Shodan InternetDB,
RDAP, XposedOrNot, etc.). Pas d'outil propriétaire ici.

Référentiel ATT&CK : tactique Reconnaissance (TA0043).
"""
from __future__ import annotations

THEMES = [
    # ------------------------------------------------------------------ 1
    {
        "id": "breach_credentials",
        "name": "Fuites d'identifiants (breach data)",
        "family": "osint",
        "severity_typical": "high",
        "refs": {
            "wstg": "WSTG-ATHN-01",
            "owasp": "",
            "cwe": "CWE-521",
            "attack": "T1589.001",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Révèle des couples e-mail/mot de passe exposés dans des brèches publiques "
                     "pour les domaines du périmètre. CADRE : uniquement pour mesurer l'exposition "
                     "de l'organisation mandante ; interdiction de se connecter aux comptes.",
        "exploitation": "Méthode: énumérer les adresses du domaine, interroger les agrégateurs de "
                        "brèches, corréler avec la réutilisation de mots de passe pour estimer le "
                        "risque de credential stuffing (sans tentative de connexion non autorisée).",
        "tooling": "XposedOrNot API, HaveIBeenPwned (clé API), Dehashed (payant), h8mail",
        "sources": [
            "https://api.xposedornot.com/v1/check-email/EMAIL",
            "https://api.xposedornot.com/v1/breach-analytics?email=EMAIL",
            "https://haveibeenpwned.com/api/v3/breachedaccount/EMAIL  (header hibp-api-key)",
            "https://haveibeenpwned.com/api/v3/breaches  (catalogue public, sans clé)",
        ],
        "payloads": [],
        "remediation": "Imposer MFA, rotation des mots de passe compromis, détection de credential "
                       "stuffing, surveillance continue des fuites. Collecte limitée au mandat.",
        "lab": "Tester sur une adresse jetable ou un domaine du périmètre autorisé.",
    },
    # ------------------------------------------------------------------ 2
    {
        "id": "subdomains",
        "name": "Énumération de sous-domaines",
        "family": "osint",
        "severity_typical": "info",
        "refs": {
            "wstg": "WSTG-INFO-04",
            "owasp": "",
            "cwe": "",
            "attack": "T1590.005",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology/subdomains",
        },
        "detection": "Révèle la surface d'attaque réelle : environnements oubliés (dev, staging, "
                     "preprod), panels d'administration, API internes exposées. Rester dans le scope.",
        "exploitation": "Méthode: subfinder (passif) + crt.sh (Certificate Transparency) + "
                        "bruteforce DNS sur wordlist ; dédoublonner puis pivoter vers httpx/nuclei "
                        "pour identifier les hôtes vivants et vulnérables.",
        "tooling": "subfinder, amass (passif), crt.sh (API JSON), hackertarget, dnsx, httpx",
        "sources": [
            "https://crt.sh/?q=%25.DOMAIN&output=json",
            "https://api.hackertarget.com/hostsearch/?q=DOMAIN",
            "subfinder -d DOMAIN -silent",
            "amass enum -passive -d DOMAIN",
        ],
        "payloads": [],
        "remediation": "Inventaire d'actifs à jour, retrait des environnements obsolètes, "
                       "segmentation, limitation de l'exposition des interfaces d'administration.",
        "lab": "Tester sur un domaine autorisé du périmètre de mission.",
    },
    # ------------------------------------------------------------------ 3
    {
        "id": "cert_transparency",
        "name": "Certificate Transparency (crt.sh)",
        "family": "osint",
        "severity_typical": "info",
        "refs": {
            "wstg": "WSTG-INFO-04",
            "owasp": "",
            "cwe": "",
            "attack": "T1596.003",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology/subdomains",
        },
        "detection": "Les logs CT (publics) listent tous les certificats émis pour un domaine, "
                     "révélant des sous-domaines et hôtes internes émis par erreur en public.",
        "exploitation": "Méthode: interroger crt.sh / Censys CT en JSON, extraire les 'common name' "
                        "et SAN, filtrer les entrées uniques, puis résoudre et sonder les hôtes vivants.",
        "tooling": "crt.sh (API JSON), ctfr, Censys Search API, certspotter",
        "sources": [
            "https://crt.sh/?q=%25.DOMAIN&output=json",
            "https://crt.sh/?q=DOMAIN&output=json",
            "https://api.certspotter.com/v1/issuances?domain=DOMAIN&include_subdomains=true&expand=dns_names",
        ],
        "payloads": [],
        "remediation": "Éviter l'émission de certificats pour des hôtes internes sensibles, "
                       "utiliser des wildcards maîtrisés, surveiller les logs CT de son propre domaine.",
        "lab": "Comparer les résultats crt.sh à l'inventaire autorisé du client.",
    },
    # ------------------------------------------------------------------ 4
    {
        "id": "dns_zone",
        "name": "Reconnaissance DNS & zone",
        "family": "osint",
        "severity_typical": "low",
        "refs": {
            "wstg": "WSTG-INFO-04",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1590.002",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-dns",
        },
        "detection": "Les enregistrements DNS (A, AAAA, MX, TXT, NS, SPF, DMARC, CNAME) révèlent "
                     "l'infrastructure, les prestataires mail/cloud et d'éventuels transferts de zone (AXFR).",
        "exploitation": "Méthode: énumérer les enregistrements via résolveurs publics (DoH/dig), "
                        "tester l'AXFR sur les NS, analyser SPF/DMARC pour cartographier les expéditeurs.",
        "tooling": "dig, dnsx, dnsrecon, hackertarget DNS lookup, Google DoH",
        "sources": [
            "https://dns.google/resolve?name=DOMAIN&type=ANY",
            "https://api.hackertarget.com/dnslookup/?q=DOMAIN",
            "https://api.hackertarget.com/zonetransfer/?q=DOMAIN",
            "dig any DOMAIN +noall +answer",
        ],
        "payloads": [],
        "remediation": "Désactiver les transferts de zone publics (AXFR), durcir SPF/DMARC/DKIM, "
                       "limiter les enregistrements TXT exposant des informations internes.",
        "lab": "Résoudre les enregistrements d'un domaine du périmètre autorisé.",
    },
    # ------------------------------------------------------------------ 5
    {
        "id": "exposed_hosts",
        "name": "Hôtes & ports exposés (Shodan/InternetDB)",
        "family": "osint",
        "severity_typical": "medium",
        "refs": {
            "wstg": "WSTG-INFO-02",
            "owasp": "",
            "cwe": "CWE-668",
            "attack": "T1596.005",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Les moteurs de recherche d'objets connectés révèlent, de façon PASSIVE "
                     "(sans scan actif), les ports ouverts, bannières, CVE connues et services "
                     "exposés d'une IP du périmètre.",
        "exploitation": "Méthode: interroger l'API gratuite Shodan InternetDB par IP pour obtenir "
                        "ports/CPE/CVE/hostnames sans envoyer de paquet à la cible, puis corréler "
                        "avec les services identifiés.",
        "tooling": "Shodan InternetDB (gratuit, sans clé), Shodan API (clé), Censys, ZoomEye",
        "sources": [
            "https://internetdb.shodan.io/IP",
            "https://api.shodan.io/shodan/host/IP?key=APIKEY",
            "https://search.censys.io/api/v2/hosts/IP  (clé)",
        ],
        "payloads": [],
        "remediation": "Réduire la surface exposée, fermer les ports inutiles, pare-feu/ACL, "
                       "corriger les CVE signalées, revue périodique de l'empreinte Internet.",
        "lab": "Interroger InternetDB sur une IP appartenant au périmètre autorisé.",
    },
    # ------------------------------------------------------------------ 6
    {
        "id": "whois_rdap",
        "name": "WHOIS / RDAP",
        "family": "osint",
        "severity_typical": "info",
        "refs": {
            "wstg": "WSTG-INFO-01",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1596.002",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "RDAP/WHOIS révèlent le propriétaire d'un domaine/IP, dates d'enregistrement, "
                     "registrar, contacts et plages d'adresses — utile pour délimiter les actifs.",
        "exploitation": "Méthode: interroger RDAP (format JSON standardisé) pour un domaine puis "
                        "pour une IP, extraire les contacts, serveurs de noms et l'organisation "
                        "propriétaire afin de valider le périmètre.",
        "tooling": "RDAP (rdap.org), whois, whoisit, python-whois",
        "sources": [
            "https://rdap.org/domain/DOMAIN",
            "https://rdap.org/ip/IP",
            "https://rdap.arin.net/registry/ip/IP",
            "whois DOMAIN",
        ],
        "payloads": [],
        "remediation": "Activer la protection WHOIS/confidentialité du registrar, utiliser des "
                       "contacts génériques, éviter d'exposer des informations personnelles nominatives.",
        "lab": "Valider la propriété d'un domaine/IP listé dans le mandat.",
    },
    # ------------------------------------------------------------------ 7
    {
        "id": "asn_ranges",
        "name": "ASN & plages d'adresses IP",
        "family": "osint",
        "severity_typical": "info",
        "refs": {
            "wstg": "WSTG-INFO-01",
            "owasp": "",
            "cwe": "",
            "attack": "T1590.005",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "L'ASN d'une organisation révèle l'ensemble des blocs CIDR qu'elle annonce, "
                     "donc l'étendue de son infrastructure réseau publique (dans le périmètre).",
        "exploitation": "Méthode: résoudre l'IP cible vers son ASN, lister les préfixes annoncés "
                        "par cet ASN, croiser avec le scope pour cadrer les plages à sonder.",
        "tooling": "bgp.he.net, Team Cymru whois, hackertarget, asnmap, bgpview",
        "sources": [
            "https://api.bgpview.io/ip/IP",
            "https://api.bgpview.io/asn/ASN/prefixes",
            "https://api.hackertarget.com/aslookup/?q=IP",
            "whois -h whois.cymru.com ' -v IP'",
        ],
        "payloads": [],
        "remediation": "Documenter et segmenter les plages annoncées, retirer les préfixes "
                       "inutilisés, surveiller les annonces BGP pour détecter le hijacking.",
        "lab": "Lister les préfixes d'un ASN appartenant au client mandant.",
    },
    # ------------------------------------------------------------------ 8
    {
        "id": "dorking",
        "name": "Google & GitHub dorking",
        "family": "osint",
        "severity_typical": "medium",
        "refs": {
            "wstg": "WSTG-INFO-01",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1593.002",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets",
        },
        "detection": "Les opérateurs de recherche avancée révèlent fichiers indexés par erreur "
                     "(sauvegardes, configs), répertoires ouverts, et secrets commités sur dépôts publics.",
        "exploitation": "Méthode: requêtes ciblées type site:/filetype:/inurl: sur moteurs de "
                        "recherche ; recherche de secrets dans le code public (clés, .env) via "
                        "l'API GitHub Search puis validation manuelle du périmètre.",
        "tooling": "Google/Bing dorks, GitHub code search API, gitleaks, trufflehog, GHunt",
        "sources": [
            "https://api.github.com/search/code?q=DOMAIN+in:file  (token)",
            "https://www.googleapis.com/customsearch/v1?key=KEY&cx=CX&q=site:DOMAIN+ext:env",
            "site:DOMAIN ext:sql | ext:log | ext:env | ext:bak  (moteur web)",
        ],
        "payloads": [
            'site:DOMAIN ext:env',
            'site:DOMAIN inurl:admin',
            'intitle:"index of" site:DOMAIN',
            '"DOMAIN" filename:.env DB_PASSWORD',
        ],
        "remediation": "Retirer les fichiers sensibles de l'indexation (robots, auth), scanner les "
                       "dépôts pour secrets (pre-commit hooks), révoquer toute clé exposée.",
        "lab": "Rechercher uniquement des fuites liées au domaine/organisation mandaté.",
    },
    # ------------------------------------------------------------------ 9
    {
        "id": "document_metadata",
        "name": "Métadonnées de documents",
        "family": "osint",
        "severity_typical": "low",
        "refs": {
            "wstg": "WSTG-INFO-01",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1596.005",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Les documents publics (PDF, DOCX, XLSX, images) contiennent des métadonnées "
                     "révélant noms d'utilisateurs, logiciels/versions, chemins internes, géolocalisation.",
        "exploitation": "Méthode: moissonner les documents indexés du domaine (dorks filetype:), "
                        "extraire les métadonnées (auteur, logiciel, chemins), construire une liste "
                        "de comptes et de technologies internes.",
        "tooling": "metagoofil, exiftool, FOCA, pdfinfo",
        "sources": [
            "site:DOMAIN filetype:pdf | filetype:docx | filetype:xlsx  (moteur web)",
            "exiftool fichier.pdf",
            "metagoofil -d DOMAIN -t pdf,docx,xlsx",
        ],
        "payloads": [],
        "remediation": "Nettoyer les métadonnées avant publication (sanitization), politique de "
                       "diffusion, éviter d'exposer noms d'utilisateurs et chemins internes.",
        "lab": "Analyser des documents publics du domaine autorisé.",
    },
    # ------------------------------------------------------------------ 10
    {
        "id": "email_formats",
        "name": "Emails & formats d'adresses",
        "family": "osint",
        "severity_typical": "low",
        "refs": {
            "wstg": "WSTG-IDNT-01",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1589.002",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Déduire le format d'adresse de l'organisation (prenom.nom@, initiale+nom@) "
                     "permet de dresser une liste d'e-mails valides pour tester l'exposition (phishing authorisé).",
        "exploitation": "Méthode: collecter des e-mails publics (site, moteurs, Hunter), inférer le "
                        "format, générer la liste à partir des noms d'employés, puis vérifier via "
                        "des API gratuites. Usage strictement cadré par le mandat.",
        "tooling": "theHarvester, hunter.io (gratuit limité), emailrep, VRFY/catch-all tests",
        "sources": [
            "https://api.hunter.io/v2/domain-search?domain=DOMAIN&api_key=KEY",
            "theHarvester -d DOMAIN -b bing,crtsh,duckduckgo",
            "https://api.hackertarget.com/pagelinks/?q=https://DOMAIN",
        ],
        "payloads": [
            "prenom.nom@DOMAIN",
            "p.nom@DOMAIN",
            "prenomnom@DOMAIN",
            "nom@DOMAIN",
        ],
        "remediation": "Sensibilisation au phishing, MFA, filtrage anti-usurpation (DMARC), "
                       "limiter l'exposition publique des adresses nominatives.",
        "lab": "Déduire le format sur des adresses publiques du périmètre autorisé.",
    },
    # ------------------------------------------------------------------ 11
    {
        "id": "social_employees",
        "name": "Profils réseaux sociaux & employés",
        "family": "osint",
        "severity_typical": "low",
        "refs": {
            "wstg": "WSTG-INFO-01",
            "owasp": "",
            "cwe": "",
            "attack": "T1589.003",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Les profils professionnels publics révèlent l'organigramme, les technologies "
                     "utilisées (offres d'emploi) et des cibles de social engineering (dans le mandat).",
        "exploitation": "Méthode: énumérer les employés via sources publiques (LinkedIn public, "
                        "offres d'emploi), recouper avec le format d'e-mail, identifier les rôles "
                        "sensibles (IT, finance). Respect de la vie privée et du périmètre.",
        "tooling": "theHarvester, linkedin2username, offres d'emploi publiques, username OSINT",
        "sources": [
            "theHarvester -d DOMAIN -b linkedin",
            "https://api.github.com/orgs/ORG/members  (token)",
            "Recherche d'offres d'emploi publiques mentionnant les technologies internes",
        ],
        "payloads": [],
        "remediation": "Sensibilisation OSINT/ingénierie sociale, politique de communication "
                       "externe, limitation des détails techniques dans les offres d'emploi publiques.",
        "lab": "Cartographier uniquement des employés liés à l'organisation mandante.",
    },
    # ------------------------------------------------------------------ 12
    {
        "id": "cloud_buckets",
        "name": "Buckets cloud exposés",
        "family": "osint",
        "severity_typical": "high",
        "refs": {
            "wstg": "WSTG-CONF-11",
            "owasp": "",
            "cwe": "CWE-284",
            "attack": "T1596.005",
            "url": "https://book.hacktricks.xyz/network-services-pentesting/pentesting-web/buckets",
        },
        "detection": "Les buckets de stockage cloud (S3, GCS, Azure Blob) mal configurés et "
                     "listables publiquement exposent des données sensibles. CADRE: ne lire que "
                     "pour attester l'exposition, dans le périmètre autorisé.",
        "exploitation": "Méthode: générer des noms de buckets probables à partir du nom de "
                        "l'organisation/domaine, tester l'accès anonyme (listing/lecture) via les "
                        "endpoints publics, documenter l'exposition sans exfiltration.",
        "tooling": "cloud_enum, s3scanner, GrayhatWarfare (gratuit limité), awscli (--no-sign-request)",
        "sources": [
            "https://buckets.grayhatwarfare.com/  (recherche de buckets publics)",
            "https://NAME.s3.amazonaws.com/  (listing anonyme si public)",
            "https://storage.googleapis.com/NAME/  (GCS)",
            "aws s3 ls s3://NAME --no-sign-request",
        ],
        "payloads": [
            "ORG-backup",
            "ORG-assets",
            "ORG-dev",
            "ORG-prod-data",
        ],
        "remediation": "Bloquer l'accès public par défaut, politiques IAM least-privilege, "
                       "chiffrement, audit régulier des permissions de buckets.",
        "lab": "Tester des noms de buckets liés à l'organisation autorisée, sans télécharger de données.",
    },
    # ------------------------------------------------------------------ 13
    {
        "id": "web_technologies",
        "name": "Technologies web (fingerprinting)",
        "family": "osint",
        "severity_typical": "info",
        "refs": {
            "wstg": "WSTG-INFO-08",
            "owasp": "",
            "cwe": "CWE-200",
            "attack": "T1592.002",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology",
        },
        "detection": "Identifier CMS, frameworks, serveurs web, WAF et leurs versions révèle des "
                     "vecteurs d'attaque (CVE connues) et oriente la suite de la mission.",
        "exploitation": "Méthode: analyser en-têtes HTTP, cookies, chemins et empreintes JS pour "
                        "déduire la pile technologique (wappalyzer-like), puis croiser versions et "
                        "CVE publiques.",
        "tooling": "whatweb, wappalyzer (CLI), httpx -tech-detect, nuclei -t technologies",
        "sources": [
            "whatweb https://DOMAIN",
            "httpx -u https://DOMAIN -tech-detect -title -status-code",
            "https://api.builtwith.com/free1/api.json?KEY=KEY&LOOKUP=DOMAIN  (free tier)",
        ],
        "payloads": [],
        "remediation": "Masquer les bannières de version, maintenir les composants à jour, "
                       "WAF, en-têtes de sécurité, réduction de l'empreinte technologique exposée.",
        "lab": "Empreinter un site du périmètre autorisé (requêtes HTTP standard).",
    },
    # ------------------------------------------------------------------ 14
    {
        "id": "password_reuse",
        "name": "Réutilisation de mots de passe",
        "family": "osint",
        "severity_typical": "high",
        "refs": {
            "wstg": "WSTG-ATHN-07",
            "owasp": "",
            "cwe": "CWE-521",
            "attack": "T1589.001",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/brute-force",
        },
        "detection": "Les mots de passe apparaissant dans plusieurs brèches (ou comme hash k-anonyme) "
                     "indiquent un risque de réutilisation sur les comptes de l'organisation. CADRE: "
                     "mesure d'exposition uniquement, aucune tentative de connexion non autorisée.",
        "exploitation": "Méthode: vérifier via l'API k-anonymat de HIBP Pwned Passwords si un hash "
                        "SHA-1 a déjà fuité (sans jamais envoyer le mot de passe complet), estimer "
                        "le risque de credential stuffing, recommander la rotation.",
        "tooling": "HIBP Pwned Passwords (range API, gratuit sans clé), pwndb, policy audit",
        "sources": [
            "https://api.pwnedpasswords.com/range/PREFIX5  (k-anonymat, gratuit sans clé)",
            "https://api.xposedornot.com/v1/pass_anon/HASHPREFIX",
        ],
        "payloads": [],
        "remediation": "Interdire les mots de passe compromis (filtrage via HIBP), MFA, "
                       "gestionnaire de mots de passe, politique de complexité et de rotation.",
        "lab": "Tester le hash d'un mot de passe de laboratoire via l'API range (jamais un vrai).",
    },
    # ------------------------------------------------------------------ 15
    {
        "id": "api_key_exposure",
        "name": "Exposition d'API & clés secrètes",
        "family": "osint",
        "severity_typical": "critical",
        "refs": {
            "wstg": "WSTG-CONF-05",
            "owasp": "",
            "cwe": "CWE-312",
            "attack": "T1552.001",
            "url": "https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets",
        },
        "detection": "Les clés API, tokens et secrets commités dans du code public, des fichiers JS "
                     "front-end ou des configs exposées permettent un accès direct aux services. "
                     "CADRE: documenter l'exposition, ne jamais utiliser une clé hors mandat.",
        "exploitation": "Méthode: scanner les dépôts/pages publics (regex de patterns de clés), "
                        "analyser les bundles JS exposés, recouper via GitHub search et moteurs de "
                        "secrets, puis signaler pour révocation (sans utilisation de la clé).",
        "tooling": "trufflehog, gitleaks, gitrob, GitHub secret scanning, nuclei exposures",
        "sources": [
            "https://api.github.com/search/code?q=DOMAIN+AKIA  (token)",
            "trufflehog github --repo=https://github.com/ORG/REPO",
            "nuclei -u https://DOMAIN -t http/exposures/",
            "Analyse des bundles JS: grep -Eo '(AKIA|sk_live_|ghp_)[A-Za-z0-9]+'",
        ],
        "payloads": [
            "AKIA[0-9A-Z]{16}",
            "ghp_[A-Za-z0-9]{36}",
            "sk_live_[0-9a-zA-Z]{24}",
            "AIza[0-9A-Za-z_-]{35}",
        ],
        "remediation": "Secret scanning en CI/CD, gestion centralisée des secrets (vault), "
                       "rotation/révocation immédiate des clés exposées, jamais de secret côté client.",
        "lab": "Rechercher des secrets liés aux dépôts/domaines autorisés, signaler sans exploiter.",
    },
]

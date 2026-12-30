# ◉ PANOPTES — OSINT Entity-Graph Workbench

> **See everything. Prove everything. Connect everything.**
> A zero-dependency OSINT toolkit that turns scattered lookups into one **evidence-hashed entity graph** — with passive vulnerability assessment, an interactive dossier you can open offline, a local web workbench and a **live browser demo**.
>
> ### ▶ [Try the live demo → sbdhkfl.github.io/panoptes/demo.html](https://sbdhkfl.github.io/panoptes/demo.html)
> Real lookups from your browser, zero install: website teardown + passive vulns, domain, IP, username, email → accounts & breaches, geolocation & solar/shadow, photo EXIF — plus ten pre-rendered real dossiers. Project page: [sbdhkfl.github.io/panoptes](https://sbdhkfl.github.io/panoptes/)

<p align="center">
  <img src="docs/screenshots/workbench-case.png" alt="PANOPTES workbench with an open case" width="100%">
</p>

<p align="center">
  <img alt="node" src="https://img.shields.io/badge/node-%E2%89%A518.17-3ee8ff?style=flat-square">
  <img alt="dependencies" src="https://img.shields.io/badge/dependencies-0-57f2a4?style=flat-square">
  <img alt="tests" src="https://img.shields.io/badge/tests-234%20hermetic%20%2B%2048%20live-57f2a4?style=flat-square">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-ffb547?style=flat-square">
</p>

---

## Why PANOPTES is different

Most OSINT tools are single-purpose scripts that print a wall of text and forget it. PANOPTES is an **investigation engine**:

| | |
|---|---|
| 🕸 **Entity graph, not output dumps** | Every module returns typed nodes (`handle`, `account`, `person`, `email`, `domain`, `subdomain`, `ip`, `asn`, `org`, `cert`, `location`, `poi`, `file`, `image`, `crypto`, `tracker`, `tech`, `service`, `port`, `vuln`, `breach`, `note`) and typed links. The same email found by two modules is **one node** with merged properties and multiple sources. |
| 🔗 **Automatic pivot chaining** | Each run suggests the next moves from the graph (`panoptes domain …`, `panoptes user …`, `panoptes geo …`). Add `--keep --case <id>` and the next module fuses into the same case. |
| 🧾 **Chain-of-custody by default** | Every HTTP response and local file is hashed with **SHA-256 at collection time** and stored in an evidence ledger with its source URL, byte count and timestamp. Re-running a module dedupes evidence instead of duplicating it. |
| 🗂 **Self-contained interactive dossier** | Each case writes `cases/<id>.html` — a single offline file with a **canvas force-directed graph**, entity filter/search, node inspector, findings, evidence ledger, pivots and timeline. No CDN, no telemetry, no network. |
| 🖥 **Local workbench UI** | `panoptes ui` starts a localhost web app with a run form, live case list and embedded dossier viewer. |
| 📤 **Standards-ready exports** | Markdown dossier, CSV (`entities` / `links` / `evidence` / `findings`), raw JSON and a **STIX 2.1 bundle** (report + SCOs + relationships + notes + artifact hashes) for MISP/OpenCTI-style pipelines. |
| 📦 **Zero dependencies** | Pure Node.js ESM (`>=18.17`). No `npm install`, no build step, no native modules. |
| 🧪 **Tested for real** | 234 hermetic tests (local mock HTTP servers + generated EXIF JPEG / PNG / PDF / DOCX / ODT / HTML fixtures) and 48 live end-to-end checks against real public data sources. |

<p align="center">
  <img src="docs/screenshots/dossier.png" alt="PANOPTES interactive dossier" width="100%">
</p>

---

## Quick start

```bash
git clone https://github.com/sbdhkfl/panoptes.git
cd panoptes

# no install needed — Node 18.17+ only
node bin/panoptes.mjs help

# optional: put `panoptes` on your PATH
npm link
panoptes help
```

Run a first investigation:

```bash
panoptes user torvalds                 # 27-platform username scan + GitHub API enrichment
panoptes domain github.com             # DNS, RDAP, certificate transparency, headers, TLS, entities
panoptes ip 8.8.8.8                    # RDAP network, ASN, reverse DNS, geolocation, optional ports
panoptes web https://example.com       # tech stack, security grade, favicon hash, robots, entities
panoptes geo 48.8584,2.2945            # reverse geocode, OSM POIs, UTM, sun angle + shadow
panoptes meta ./photo.jpg              # EXIF/GPS, PNG/PDF/OOXML/ODF/HTML metadata, privacy score
panoptes email you@example.com         # MX server IPs, SPF/DMARC/DKIM, Gravatar, 105-site account catalog, breaches, infostealer logs
panoptes asn AS15169                   # RDAP autnum + RIPEstat announced prefixes
panoptes auto github.com               # auto-detect selector type and run the right module
panoptes web https://example.com       # passive vulnerability assessment included (or: panoptes vulns <url>)
```

Open the workbench:

```bash
panoptes ui --open          # http://127.0.0.1:7777
```

Everything is saved to `./cases/` (or `$PANOPTES_HOME/cases`):
`<id>.json` (the full graph) and `<id>.html` (the interactive dossier).

---

## The modules

| Module | Input | What it collects | Primary sources |
|---|---|---|---|
| **`user`** | handle | 27 platforms (GitHub, GitLab, Bitbucket, Keybase, Docker Hub, Hugging Face, npm, PyPI, crates.io, Dev.to, Substack, WordPress.com, Replit, Dribbble, SoundCloud, YouTube, Telegram, Mastodon, Bluesky, Hacker News, Lichess, Codeforces, Duolingo, Roblox, VK, Patreon, Steam). GitHub API enrichment: profile, social accounts, organisations, top repos, languages, account age. | site probes + `api.github.com` |
| **`email`** | address | Syntax + provider/disposable classification, MX records **and the MX hosts' real IPs** (never the domain's website A record), SPF/DMARC/DKIM/DNSSEC posture score, Gravatar profile & linked accounts, **account-existence checks across 109 services** (105-site catalog: Social media · Adult · Dating · Software & cloud · Developer & tech · Gaming · Learning · Music · Media · News · Sport · Shopping · Travel · Productivity · Finance · Other, plus Spotify, Firefox Accounts, GitHub commit authorship and Gravatar), **breach exposure** (XposedOrNot, LeakCheck, Have I Been Pwned with `HIBP_API_KEY`), **infostealer exposure** (Hudson Rock — sites the email logged into on infected machines), domain pivot. | DoH, Gravatar, 100+ public signup/registration validators (see catalog below), GitHub search, XposedOrNot, LeakCheck, HIBP (optional key), Hudson Rock |
| **`domain`** | domain | A/AAAA, MX, NS, TXT, CAA, SOA, DNSSEC; RDAP registration (registrar, dates, statuses, registrant); certificate transparency subdomains; website headers, tech, TLS, favicon hash, robots/sitemap, Wayback; emails, socials, trackers, crypto addresses; **passive vulnerability assessment incl. mail spoofing posture**. | DoH, IANA RDAP bootstrap, crt.sh, site |
| **`ip`** | IPv4 / IPv6 | RDAP network ownership (longest-prefix match), ASN, org, reverse DNS, city-level geolocation with proxy/hosting flags, **optional opt-in TCP connect scan** of explicit ports, plus vulnerability findings for risky open ports. | DoH PTR, RDAP, ip-api / ipwho.is |
| **`asn`** | `AS15169` | RDAP autnum holder + range + country, announced prefixes and AS overview, sample-IP pivot. | RDAP, RIPEstat |
| **`web`** | URL | Full page teardown: HTTP status/headers, 70+ technology signatures, security-header grade (A–E, 100-pt score), TLS certificate (issuer, SAN, expiry, cipher), Shodan-compatible favicon mmh3 hash, robots.txt sensitive-path analysis, sitemap, Wayback snapshot, entity extraction (emails, social profiles, crypto addresses, analytics IDs, outbound domains, phones), and a **passive vulnerability assessment** with CWE/OWASP/CVE mapping, evidence and remediation. | target site, archive.org |
| **`geo`** | `lat,lon` / `--at place` / `--exif photo.jpg` | DD + DMS parsing, UTM, reverse geocode (Nominatim → BigDataCloud fallback), nearby OpenStreetMap features (Overpass with fallback), sun position + sunrise/sunset, **shadow length & compass direction** from a timestamp, EXIF GPS + heading intake. | Nominatim, Overpass, solar maths |
| **`meta`** | one or more files | Magic-byte sniffing; JPEG EXIF (camera, lens, exposure, timestamps, GPS lat/lon/alt/heading/date+time); PNG chunks; PDF Info + XMP; DOCX/XLSX/PPTX core/app/custom; ODF; HTML meta; SHA-256 + MD5; **privacy risk score 0–100** with concrete flags and strip advice. | offline (no network) |

All selectors are validated; output is human-readable in a terminal, structured in JSON with `--json`, and always persisted to the case graph.

---

## Vulnerability assessment (passive)

Every `web`, `domain` and port-scanned `ip` run now includes a **vulnerability assessment**. It sends **no exploit traffic** — it interprets what the other modules already collected (headers, HTML, cookies, TLS session, DNS/mail records, component versions, robots.txt, port results) against public OWASP/CWE/CVE knowledge. Use `panoptes vulns <url>` as a shortcut for `panoptes web <url>`.

Each vulnerability is a structured record — `{ id, severity, cvss, cwe, owasp, cve, confidence, evidence, impact, remediation, verify, category }` — stored as a graph node (`vuln`), a findings tab card in the dossier, and a `VULNERABILITIES` section in the terminal, sorted by severity. Cases also expose a **vulnerability grade (A–F)** and risk score (0–100).

| Category | Checks |
|---|---|
| **Security headers** | missing CSP, `'unsafe-inline'` / `'unsafe-eval'` / missing `object-src`, HSTS missing/short/no-subdomains, X-Frame-Options / `frame-ancestors`, `nosniff`, Referrer-Policy, Permissions-Policy, COOP, CORP, permissive CORS (`*` or reflection with credentials) |
| **Cookies** | Secure / HttpOnly / SameSite per cookie, broad Domain scope on session-like cookies |
| **TLS** | expired, expiring soon (<14 days), self-signed, obsolete protocol (TLS 1.0/1.1/SSLv3), weak cipher (`RC4/DES/3DES/MD5/NULL/EXPORT`), SAN hostname mismatch, not-yet-valid, non-AEAD TLS 1.2 |
| **Client-side** | plain HTTP, mixed content, `target="_blank"` without `noopener`, `javascript:` URIs, inline handlers without blocking CSP, third-party scripts without SRI, exposed source maps, suspicious HTML comments, hidden emails in comments, directory listing |
| **Forms** | password form over HTTP, credentials posted to another origin, GET login forms, `autocomplete=on` on passwords, missing CSRF token |
| **Components & CVEs** | version extraction from `Server` / `X-Powered-By` / generator meta / script URLs → curated CVE rules (Apache 2.4.49/50/52, nginx 1.20.0 / 1.23.1-2, Log4j, OpenSSL, WordPress, Drupal, Elementor, jQuery, Next.js, Laravel/Spring/Jenkins/Confluence/MOVEit/Citrix/Fortinet/PaperCut/Panel appliances, npm packages loaded from unpkg/jsdelivr/cdnjs, …) plus an outdated front-end library table (jQuery, Bootstrap, Lodash, AngularJS, Vue, React, Moment, DOMPurify, Three.js, Axios) |
| **Exposure** | sensitive/backup paths leaked by `robots.txt` or sitemap |
| **Mail / DNS** | SPF absent or soft, DMARC absent or `p=none`, DKIM missing, DNSSEC not detected (only when the host has MX) |
| **Ports** *(explicit `--ports` only)* | database/remote-access ports reachable from the internet, multiple web ports |

Findings are deduplicated by vulnerability id across `domain` + `web` runs in the same case. Confidence is shown for heuristic matches (for example a product-level CVE detected from a login page gets 40–45 %, a version-matched CVE 85 %). Severity → finding level: `critical`/`high` → `high`, `medium` → `medium`, `low` → `low`, `info` → `info`.

**Limits:** this is not an exploit scanner. It does not send payloads, brute-force, fuzz endpoints or verify exploitability; a `CVE` match is a version-or-product heuristic to confirm before acting. Always test on assets you own or are authorised to assess.

---

## Email exposure: accounts, breaches & infostealer logs

`panoptes email <address>` answers two questions beyond DNS/mail posture: **where is this email registered?** and **where has it leaked or been logged into?**

- **Mail-server IPs (fixed):** the module resolves the **MX hosts** of the address's domain and attaches their A/AAAA addresses, labelled `MX host` in the graph and `Mail server IPs` in the terminal. Previously it displayed the domain's apex A record — the *website* IP — which was misleading and identical for every address on large providers.
- **Account-existence checks** — **109 services** (a 105-site catalog plus four core checks), all using public registration / signup / recovery validators: **no passwords are guessed, no reset mail is sent and no login is attempted.** Results are grouped by category with an explicit status (`registered`, `not-registered`, `unknown`, `error`), confidence and the raw verdict detail, so rate limits or changed endpoints degrade honestly.
  - **Mandatory socials** — **Facebook** (browser-assisted: drives Facebook's own logged-out “Find your account” recovery form in a throw-away headless Chrome/Edge profile — the only path past Facebook's proof-of-work challenge), **Instagram** (`web_create_ajax/attempt` signup validator), **Snapchat** (Bitmoji account lookup — Snapchat's legacy email check is retired), **TikTok** (`check_email_registered` signup API; TikTok now requires its signed browser SDK and often answers `error_code 7`, reported as inconclusive), **Twitter/X**, Pinterest, Tumblr, Patreon, Flickr, Disqus, Myspace, MeWe, Plurk, Locket, LoveNudge, Strava, Imgur, SoundCloud, Discord, Last.fm.
  - **Adult** — Pornhub, XVideos, XNXX, RedTube, FapFolder, FapRoulette, SuperPorn, TheGay.
  - **Core** — **Spotify** signup validator, **Mozilla Firefox Accounts** status API, **GitHub** `author-email:` commit search (verified authors become `GitHub:<user>` account nodes + a ready-made `panoptes user <handle>` pivot), **Gravatar / WordPress.com** avatar hash and linked accounts.
  - **Everything else** — Microsoft, Adobe, Dropbox, Canva, Figma, LastPass, Neocities, Gumroad, Atlassian, WordPress.com, Zoho, Wix, Wondershare, Moz, Insightly, Docker Hub · Hugging Face, Replit, HackerRank, HackerOne, Hack The Box, HackerEarth, Codecademy, DevRant, Qiita, RubyGems, Team Treehouse, XDA, How-To Geek · Chess.com, CrazyGames, Medal.tv · Duolingo, Coursera, ClassDojo, Cake, ASL Bloom, Diigo, Annaabi · Deezer, JioSaavn, Mixcloud, Smule · MyAnimeList, JustWatch, Komoot, Sun NXT, GirlsLife · NYTimes, Fox News, Times of India, Al Jazeera, Flipboard · ESPN, NBA, MyFitnessPal, FitnessBlender, BeSoccer · Eventbrite, Freelancer, Rappi, Tata CLiQ, Tindie, Troc-Vélo · Vrbo, Skyscanner, Polarsteps · start.me, Any.do, Notion · Screener.in · OkCupid, e-kontakti.fi · AutoBizLine, BIOS-Mods, ClashFarmer, Online Sequencer forums.
  - **Browser-assisted Facebook check:** enabled automatically when Chrome / Edge / Chromium is available (override the path with `PANOPTES_CHROME`, or disable with `PANOPTES_NO_BROWSER=1`). Without a browser the Facebook entry is reported as `unknown` with an explicit reason. Each check launches its own temporary profile and cleans it up.
  - Terminals/CLI show registered accounts first, then a per-category “not found on” list and an “inconclusive” table explaining each blocked/rate-limited site. Use `--only-sites facebook,instagram,snapchat,tiktok` to run a subset or `--no-sites` to skip the catalog.

**Full 105-site catalog**

**Social media** (20) — Twitter / X, Instagram, Facebook, TikTok, Snapchat (Bitmoji lookup), Pinterest, Tumblr, Patreon, Flickr, Disqus, Myspace, MeWe, Plurk, Locket, LoveNudge, Strava, Imgur, SoundCloud, Discord, Last.fm
**Dating** (2) — OkCupid, e-kontakti.fi
**Adult** (8) — Pornhub, XVideos, XNXX, RedTube, FapFolder, FapRoulette, SuperPorn, TheGay
**Software & cloud** (16) — Microsoft account, Adobe, Dropbox, Canva, Figma, LastPass, Neocities, Gumroad, Atlassian, WordPress.com, Zoho, Wix, Wondershare, Moz, Insightly, Docker Hub
**Developer & tech** (13) — Hugging Face, Replit, HackerRank, HackerOne, Hack The Box, HackerEarth, Codecademy, DevRant, Qiita, RubyGems, Team Treehouse, XDA Developers, How-To Geek
**Gaming** (3) — Chess.com, CrazyGames, Medal.tv
**Learning** (7) — Duolingo, Coursera, ClassDojo, Cake, ASL Bloom, Diigo, Annaabi
**Music** (4) — Deezer, JioSaavn, Mixcloud, Smule
**Media & streaming** (5) — MyAnimeList, JustWatch, Komoot, Sun NXT, GirlsLife
**News** (5) — The New York Times, Fox News, Times of India, Al Jazeera, Flipboard
**Sport & fitness** (5) — ESPN, NBA, MyFitnessPal, FitnessBlender, BeSoccer
**Shopping & marketplaces** (6) — Eventbrite, Freelancer, Rappi, Tata CLiQ, Tindie, Troc-Vélo
**Travel** (3) — Vrbo, Skyscanner, Polarsteps
**Productivity** (3) — start.me, Any.do, Notion
**Finance** (1) — Screener.in
**Other** (4) — AutoBizLine, BIOS-Mods forum, ClashFarmer forum, Online Sequencer forum
- **Breach exposure:** merged, de-duplicated breach sources from **XposedOrNot**, **LeakCheck** (public API) and **Have I Been Pwned** (official API when `HIBP_API_KEY` / `PANOPTES_HIBP_KEY` is set). Names are normalised (`LinkedInScrape-2021` / `LinkedIn.com` / `LinkedIn` → one entry) and mapped to domains where known. Every breach source becomes a `breach` node plus a `domain` node (the breached service) and a pivot link.
- **Infostealer exposure:** **Hudson Rock** free infostealer search by email. A hit is reported as a `high` finding, an `Infostealer logs (Hudson Rock)` node, and `INFOSTEALER EXPOSURE` table — this is the closest public signal to **"sites this email actually logged into"** (sites whose saved credentials were found on malware-infected computers, plus the number of user/corporate services at risk and the latest compromise date).

Use `--no-accounts` to skip all of the above. **Honesty note:** no external tool can see login *sessions*; these are existence checks, breach indexes and stealer-log intelligence, and they can be incomplete or stale. Several large platforms (Instagram, TikTok, Imgur, Last.fm, SoundCloud, Patreon, Strava, Canva, Docker Hub, Notion, OkCupid, …) actively rate-limit or bot-wall datacenter/VPN connections, in which case the check is reported as `unknown` with the reason and a suggestion to retry from a residential IP — it is never faked as a positive or negative. Only run email checks on addresses you are authorised to investigate.

---

## Investigation workflow: chaining pivots

```bash
# 1. start from a handle
panoptes user torvalds --case linus

# 2. follow the suggested pivots — merge everything into the same case
panoptes domain linux-foundation.org --keep --case linus
panoptes web https://github.com/torvalds --keep --case linus

# 3. inspect the fused case
panoptes show linus
panoptes report linus            # re-render cases/linus.html
```

Every run prints **NEXT PIVOTS** derived from the graph — an email's local-part becomes a username scan, a reverse-DNS hostname becomes a domain recon, an IP's city becomes a geo lookup, a certificate-transparency subdomain becomes a website probe, and so on. When you add `--keep --case <id>`, those commands feed straight back into the same graph.

```
  NEXT PIVOTS
  ↪ panoptes geo 39.03,-77.50  — City-level IP location — see nearby landmarks
  ↪ panoptes asn AS15169  — ASN registration and other declared networks
  ↪ panoptes domain dns.google  — Reverse DNS hostname
```

---

## The case graph & evidence ledger

A case (`cases/<id>.json`) is a portable graph:

```json
{
  "format": "panoptes-case",
  "id": "torvalds",
  "title": "USER · torvalds",
  "queryId": "handle:torvalds",
  "nodes": [
    { "id": "person:linus torvalds", "type": "person", "value": "linus torvalds", "label": "Linus Torvalds",
      "props": { "github": "torvalds", "company": "Linux Foundation", "location": "Portland, OR" },
      "sources": ["user"], "confidence": 0.85 }
  ],
  "links": [
    { "from": "handle:torvalds", "to": "account:github:torvalds", "label": "has account", "confidence": 1 }
  ],
  "evidence": [
    { "id": "ev:5f1c0a9d2b31-1", "tool": "user", "url": "https://api.github.com/users/torvalds",
      "sha256": "…64 hex…", "bytes": 1248, "fetchedAt": "2026-12-30T03:08:00.000Z" }
  ],
  "findings": [ { "level": "medium", "title": "Same handle found on 21 platforms", "detail": "…" } ],
  "runs": [ { "module": "user", "selector": "torvalds", "ms": 6110, "nodesAdded": 42 } ]
}
```

- **Node merge** — adding the same `(type, value)` again merges props, unions `sources`, and takes the higher confidence.
- **Link dedupe** — links dedupe by `(from, to, label)` regardless of direction.
- **Evidence** — HTTP evidence uses the SHA-256 of the **raw response bytes** computed before any parsing; local-file evidence uses the SHA-256 of the file bytes directly (never a hash of a hash). This is what makes the ledger verifiable.
- **Findings** carry `info / low / medium / high` levels and dedupe on title + detail.

---

## The interactive dossier

Each case gets a single-file HTML report (`cases/<id>.html`, ~50–75 KB) that works offline:

- force-directed **canvas graph** (drag to pan, wheel to zoom, double-click to fit, hover tooltips, neighbour highlighting)
- searchable, type-filtered entity tree with per-type colour coding
- node inspector: properties (primitives + expandable JSON), confidence bar, sources, clickable connections
- **findings** grouped by severity
- **Vulns tab** with severity chips, CWE / OWASP / CVE tags, CVSS estimate, confidence, evidence, impact, fix and verification command
- **evidence ledger** with SHA-256 prefixes, byte counts and live source links
- **pivot cards** with copy-to-clipboard commands
- **collection timeline**
- one-click **JSON download** and print/PDF styling
- all untrusted data is rendered via DOM text APIs; the embedded JSON is escaped (`\u003c`) so a malicious page title or metadata field cannot break out of the data block

---

## Live browser demo (GitHub Pages)

The repo ships a static site in [`docs/`](docs/) deployed automatically by [`.github/workflows/pages.yml`](.github/workflows/pages.yml):

- **Live console** (`docs/demo.html` + `docs/assets/live-engine.js`) — runs PANOPTES core lookups entirely client-side against CORS-enabled public APIs:
  - **Website** — HTML fetched through the CORS-enabled `r.jina.ai` reader (fallback AllOrigins) → title/meta, technology fingerprints, emails, socials, trackers, outbound domains, forms, mixed content, SRI, comments, source maps, version CVEs, **passive vulnerability cards**, plus host mail posture
  - **Domain** — DNS-over-HTTPS, IANA-bootstrapped RDAP, SPF/DMARC/DKIM/DNSSEC, **MX host IPs**, mail/DNS vulnerabilities
  - **IP** — RDAP network owner, ASN/ISP, ipwho.is geolocation, reverse DNS
  - **Username** — GitHub API (profile, orgs, repos), npm maintainer packages, Hacker News, DEV Community
  - **Email** — MX host IPs, mail posture, Gravatar, account-existence checks across 12 services reachable from a browser (Gravatar, Spotify, GitHub commit authorship, WordPress.com, Twitter/X, Duolingo, Chess.com, XDA, How-To Geek, ClassDojo, MyFitnessPal — direct CORS or the CORS reader), breach exposure (XposedOrNot + LeakCheck), **Hudson Rock infostealer logs**. The CLI/workbench runs the full 105-site catalog including Facebook, Instagram, Snapchat, TikTok and the adult sites.
  - **Geo** — Photon forward geocode, BigDataCloud reverse geocode, UTM/DMS, sun position, sunrise/sunset, shadow length & compass at any UTC time
  - **Photo** — JPEG EXIF/GPS parsed locally in the browser (file never uploaded), privacy risk score
- **Curated real dossiers** — ten cases collected with the CLI and rendered by the real `renderReport` generator, opened in an in-page viewer or downloaded as case JSON.
- **Honest capability matrix** on the page shows exactly what the browser can and cannot do compared with the Node CLI (TLS, response headers, ports, 27-platform scans, ASN, crt.sh, POIs and SHA-256 evidence stay in the CLI).

The browser demo depends on third-party public APIs and a public CORS reader whose availability and rate limits are outside the project's control; error paths degrade gracefully and point to the local CLI.

---

## Local workbench UI

```bash
panoptes ui --port 7777 --open
```

<p align="center">
  <img src="docs/screenshots/workbench-home.png" alt="PANOPTES workbench home" width="100%">
</p>

- pick a module (or auto-detect), enter a selector, run — results stream into a new/updated case and the dossier opens in the viewer; vulnerability results also show a one-line grade in the status line
- case list carries entity/link/evidence/finding counts plus vulnerability counts per severity
- optional fields: geo radius, IP port list, UTC time, EXIF file path
- case list with entity/link/evidence/finding counts and delete
- HTTP API (used by the UI, handy for scripts):
  - `GET /api/health`
  - `GET /api/cases`
  - `POST /api/run` `{ "module": "domain", "selector": "example.com", "options": {} }`
  - `GET /api/case/:id`
  - `GET /case/:id/report`
  - `DELETE /api/case/:id`

The server binds to `127.0.0.1` only, validates modules and requires absolute file paths for `meta`/`--exif`.

---

## Exports

```bash
panoptes export torvalds --format md                 # cases/torvalds.md
panoptes export torvalds --format csv --what entities
panoptes export torvalds --format csv --what evidence
panoptes export torvalds --format stix               # cases/torvalds.stix (STIX 2.1 bundle)
panoptes export torvalds --format json --out out.json
```

The **STIX 2.1 bundle** contains a `report` object referencing:

- `identity` (person/org), `user-account` (accounts/handles), `email-addr`, `domain-name`, `ipv4-addr` / `ipv6-addr`, `autonomous-system`, `location` (lat/lon for geo & POIs), `x509-certificate`, `file` (with SHA-256), `software` (services/tech/trackers), `note` (findings + miscellaneous entities)
- `relationship` objects for every graph link (`related-to`, confidence 0–100)
- `artifact` objects carrying the SHA-256 and source URL of every evidence item

IDs are deterministic (`<type>--<uuid5-style uuid>`), so re-exporting the same case yields an identical bundle.

---

## CLI reference

```
panoptes <module> <selector> [options]
panoptes vulns <url>                  # shortcut for passive vulnerability assessment (same as web)
panoptes auto <selector>
panoptes ui [--port 7777] [--open]
panoptes report <case> [--out file.html]
panoptes export <case> --format md|json|csv|stix|html [--what entities|links|evidence|findings] [--out file]
panoptes cases
panoptes show <case> [--json]
panoptes sites
panoptes geo --at "Eiffel Tower" | --exif photo.jpg | 48.8584,2.2945
panoptes meta <file...>
panoptes asn AS15169
```

| Option | Meaning |
|---|---|
| `--case <name>` | case id (default: slug of the selector) |
| `--keep` | merge into an existing case instead of starting fresh |
| `--json` | print machine-readable JSON to stdout |
| `--no-save` | run without writing `cases/` |
| `--fresh` | bypass the in-memory response cache |
| `--offline` | no network requests (useful for `meta`) |
| `--timeout <ms>` | per-request timeout (default 15000) |
| `--sites a,b` | `user`: restrict to specific platforms |
| `--limit <n>` | `user`: first N sites / `geo`: POI limit |
| `--no-github` | `user`: skip GitHub API enrichment |
| `--no-gravatar` | `email`: skip Gravatar |
| `--no-accounts` | `email`: skip account-existence, breach-index and infostealer checks (`HIBP_API_KEY` env enables HIBP) |
| `--no-sites` | `email`: skip the 105-site catalog, keep the core accounts + breaches |
| `--only-sites a,b` | `email`: run only these site keys (e.g. `facebook,instagram,snapchat,tiktok,pornhub`) |
| `--site-timeout <ms>` | `email`: per-site timeout for the catalog (default 12000) |
| `--no-ct` | `domain`: skip crt.sh |
| `--no-pois`, `--no-reverse` | `geo`: skip Overpass POIs / reverse geocoding |
| `--near <m>` | `geo`: POI search radius (default 150 m) |
| `--time <iso>` | `geo`: UTC timestamp for sun/shadow analysis |
| `--height <m>` | `geo`: object height for shadow length (default 1.75 m) |
| `--at <place>` | `geo`: forward-geocode a place name |
| `--exif <file>` | `geo`: take coordinates + timestamp from a photo |
| `--ports 22,80,443` | `ip`: explicit opt-in TCP connect scan (no scan without this flag) |

---

## Polite, resilient collection

- **Per-host spacing**: at least 120 ms between requests to the same host.
- **Retries** on `429/502/503/504` (honouring short `Retry-After`) and one retry on network errors; timeouts are reported as results, never crashes.
- **In-memory cache** (10 min default, keyed by URL + request headers) so chained modules don't re-fetch the same page.
- **Bounded bodies** (3 MB default) and graceful truncation.
- **Soft failures**: a dead host, rate-limited API or 502 from crt.sh becomes a finding or `unknown` status instead of aborting the run. Username checks classify platform responses with per-site rules (status code, JSON paths, body markers, login-wall redirects, npm maintainer matching) so login pages and soft-404s are not counted as hits.
- **Third-party fallbacks**: DNS-over-HTTPS Google → Cloudflare; reverse geocoding Nominatim → BigDataCloud; Overpass → kumi.systems; geolocation ip-api → ipwho.is; RDAP via IANA bootstrap (longest-prefix match for IPs); ASN prefixes via RIPEstat.

---

## Testing

```bash
npm test           # 234 hermetic checks — no internet required
npm run test:live  # 48 live checks against real public data sources
```

The hermetic suite spins up **local mock HTTP servers** and generates binary fixtures at runtime (an EXIF/GPS JPEG built from scratch with a TIFF IFD writer, a PNG with tEXt/tIME chunks, a PDF with Info dict, a DOCX with core/app/custom XML, an ODT, and an HTML page full of entities/trackers). It covers:

- argument parsing, selector detection and validators
- HTTP caching, retries, redirects, timeouts, truncation, offline mode, binary fetch
- EXIF/PNG/PDF/OOXML/ODF/HTML parsing + privacy scoring + southern-hemisphere GPS
- haversine, UTM, DMS parsing, solar position and shadow geometry
- RDAP summaries, favicon mmh3 hash, tech detection, header grading, entity extraction, robots/sitemap parsing
- web probe & web module end-to-end against a mock site (favicon, robots, sitemap, entities, evidence hash, vulnerability nodes/findings/summary)
- passive vulnerability engine: header/CSP/CORS/cookie/TLS/form/mixed-content/SRI/robots/mail/port checks, version comparison, CVE rules (version-bound vs product-level), outdated libraries, CDN package refs, severity→finding mapping, dedupe + grade/risk score
- email account / breach / infostealer checks: Spotify, Firefox Accounts, GitHub commit-authorship and XposedOrNot/LeakCheck/HIBP/Hudson Rock parsers, cross-index breach de-duplication, `checkAccounts` end-to-end against a mock server (including HIBP key wiring and multi-index merge), 105-site catalog integrity (unique keys, categories, mandatory socials + adult coverage) and the multi-site engine (`only`/`skip` filters, category metadata, network-error → `unknown` mapping, merged stats/summary)
- dossier inline script (with Vulns tab) parses cleanly; workbench API exposes vuln summary/counts
- username classification rules including npm maintainer matching and login-wall handling
- case graph merge, persistence, pivot generation
- HTML dossier escaping + inline-script syntax validation
- Markdown/CSV/STIX 2.1 exports (ID format, relationship integrity, hash preservation)
- the workbench HTTP API (run → list → report → delete, input validation)
- CLI subprocess smoke tests (`--version`, `help`, `meta --json`, `cases`, `export`, `report`, `show`, error exits, offline degradation)

CI runs the hermetic suite on Node 18.20, 20 and 22, plus an optional live smoke job.

---

## Project layout

```
panoptes/
├── bin/panoptes.mjs          # executable entry point
├── sites.json                # 27 username-enumeration site rules
├── src/
│   ├── cli.mjs               # command parser, human renderer, JSON mode
│   ├── core/
│   │   ├── http.mjs          # polite HTTP layer (cache, retries, hashing)
│   │   ├── dns.mjs           # DoH + email security (SPF/DMARC/DKIM/DNSSEC)
│   │   ├── rdap.mjs          # IANA bootstrap + domain/IP/ASN RDAP summaries
│   │   ├── exif.mjs          # file metadata forensics + privacy score
│   │   ├── geo.mjs           # coordinates, UTM, solar/shadow, geocoding, Overpass
│   │   ├── fingerprint.mjs   # tech detection, headers grade, favicon hash, entities
│   │   ├── vulns.mjs         # passive vulnerability engine (headers, TLS, forms, CVEs, CWE/OWASP)
│   │   ├── accounts.mjs      # email account-existence, breach indexes, Hudson Rock infostealer checks
│   │   ├── sites.mjs         # username check engine + GitHub enrichment
│   │   ├── graph.mjs         # Case graph, node merge, evidence ledger, pivots
│   │   └── util.mjs          # args, hashing, colours, tables, validators
│   ├── modules/              # user, email, domain, ip/asn, web, geo, meta + orchestrator
│   ├── report/
│   │   ├── html.mjs          # self-contained interactive dossier
│   │   └── export.mjs        # Markdown, CSV, STIX 2.1
│   └── ui/
│       ├── server.mjs        # localhost workbench HTTP server + API
│       └── workbench.mjs     # single-page workbench UI
├── tests/
│   ├── test.mjs              # 234 hermetic checks
│   ├── live.mjs              # 48 live checks
│   └── fixtures.mjs          # binary fixture builders + mock server
├── docs/                     # GitHub Pages site
│   ├── index.html            # project landing page
│   ├── demo.html             # live browser demo (runs the engine client-side)
│   ├── assets/live-engine.js # zero-dependency browser engine (DoH, RDAP, vulns, accounts, EXIF…)
│   ├── demo/                 # curated real cases + pre-rendered dossiers + sample photo
│   └── screenshots/
├── LICENSE                   # MIT
└── .github/workflows/
    ├── ci.yml                # tests on Node 18.20 / 20 / 22 + live smoke
    └── pages.yml             # deploy docs/ to GitHub Pages
```

---

## Legal & ethical use

PANOPTES automates collection from **public, keyless data sources** and runs no active attacks. The vulnerability assessment is passive — it interprets collected headers, HTML, TLS, DNS and version banners, and never sends exploit payloads. Port scanning only happens when you explicitly pass `--ports`. Still, OSINT touches personal data and third-party infrastructure:

- Use it only on assets **you own or are explicitly authorised to assess**, or for lawful research on publicly available information.
- Respect applicable privacy law (GDPR/CCPA/etc.), terms of service and rate limits.
- Do not use it for harassment, doxxing, stalking or unauthorised access.
- Findings are hypotheses unless corroborated: geolocation is city-level for IPs unless you add POIs/EXIF/shadow evidence, and public profiles with the same handle can belong to different people.

The authors accept no liability for misuse.

---

## Roadmap

- MCP (Model Context Protocol) server so LLM agents can call modules as tools
- PDF/DOCX report exports with embedded graph images
- Optional API-key adapters (Shodan, HIBP, VirusTotal, ipinfo) behind the same evidence layer
- Browser-extension capture → case import
- More username sites and additional site-classification rules

## License

MIT © sbdhkfl

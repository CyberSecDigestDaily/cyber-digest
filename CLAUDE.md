# Cyber Digest — project notes for Claude

## Deployment
- Live site: https://cybersecdigestdaily.com/ (Cloudflare-registered; also served at https://cyber-digest.pages.dev/). Branding stays "Cyber Digest".
- Host: Cloudflare Pages, deployed from the `site/` subdirectory (NOT the repo root)
- Cloudflare auto-deploys on every push to `main`; other branches get preview URLs
- Free plan: 500 Pages builds a month. Every data commit is a build, so the data workflow runs every 2 hours (≈372/month).

## Architecture
- Static site, no build step, no frameworks, no npm at runtime.
- `intel.py` (GitHub Actions, `.github/workflows/daily.yml`, every 2 hours at :37) builds the dataset:
  - `site/data/intel.json`: one row per vulnerability (KEV catalogue + NVD last 7 days + GitHub advisories) as compact arrays; field order in `FIELDS`
  - `site/data/desc.json`: descriptions in the same row order, loaded after first paint
  - `site/data/pt/index.json` + `site/data/pt/YYYY-MM.json`: Patch Tuesday from the MSRC CVRF API (only changed months are refetched)
  - `site/feed.xml` (RSS), `site/sitemap.xml`, robots.txt sitemap line
  - Every source is optional: a failure reuses the previous snapshot's values and is flagged in `sources`
- `ci.yml` checks Python, JS and JSON on every push/PR.

## Front end (site/)
| File | Purpose |
|------|---------|
| `index.html` | App shell: header (brand, search, freshness, theme), sticky section nav, phone bottom bar + More sheet (hash routes: #today, #vulns, #cve/ID, #vendors, #vendor/NAME, #patch-tuesday/YYYY-MM, #trends, #news, #iocs/TAB, #watchlist, #saved, #brief, #settings) |
| `assets/app.js` | All behaviour: data load, scoring, views, drawer, command palette, exports |
| `assets/app.css` | All styles, light + dark tokens at the top (live-site palette; band fills validated with the data-viz checker) |
| `assets/theme.js` | Applies the saved theme before paint and adds `.mac` so shortcut hints show ⌘ K (no inline scripts: CSP is `script-src 'self'`) |
| `sw.js`, `manifest.webmanifest` | Installable app, network-first offline cache |
| `_headers` | CSP and security headers |
| `404.html` | Not-found page pointing into the dashboard |
| `assets/fonts/` | Self-hosted Instrument Sans, Instrument Serif (italic) and JetBrains Mono, SIL OFL |

- Priority score weights live in `WEIGHTS` in `assets/app.js` and are mirrored in `W` in `intel.py` (RSS only). Keep them in step.
- Live lookups (detail panel only): NVD, FIRST EPSS time series, raw.githubusercontent.com (PoC-in-GitHub). Adding another host means updating `connect-src` in `site/_headers`.

## Secrets / variables (GitHub → Settings → Secrets and variables → Actions)
- `NVD_API_KEY` (secret, recommended), `ABUSECH_AUTH_KEY` (secret, free at https://auth.abuse.ch/, enables ThreatFox/URLhaus/MalwareBazaar)
- `SITE_URL` (optional variable; defaults to https://cybersecdigestdaily.com) — used in the RSS feed, sitemap and robots.txt

## DO NOT
- Edit generated files by hand (`site/data/*`, `site/feed.xml`, `site/sitemap.xml`)
- Add inline `<script>` or third-party scripts/fonts (CSP blocks them; privacy promise in Settings). The one allowed exception is Cloudflare Web Analytics, which Pages injects.
- Re-add chat or webhook notifications (removed on purpose, Dec 2026)

## Git workflow
- Branch: main. Remote: https://github.com/CyberSecDigestDaily/cyber-digest.git

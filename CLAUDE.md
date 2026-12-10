# Cyber Digest — project notes for Claude

## Deployment
- Live site: https://cybersecdigestdaily.com/ (Cloudflare-registered; also served at https://cyber-digest.pages.dev/). Branding stays "Cyber Digest".
- Host: Cloudflare Pages, deployed from the `site/` subdirectory (NOT the repo root)
- Cloudflare auto-deploys on every push to `main`; other branches get preview URLs
- Free plan: 500 Pages builds a month. Every data commit is a build, so the data workflow runs every 2 hours (≈372/month; its gate caps it at 13 a day).

## Architecture
- Static site, no build step, no frameworks, no npm at runtime.
- `intel.py` (GitHub Actions, `.github/workflows/daily.yml`) builds the dataset every 2 hours.
  - Trigger: the Cloudflare Worker `cyber-digest-scheduler` (`scheduler/worker.mjs`, cron `37 */2 * * *` UTC) starts the workflow with `workflow_dispatch`. GitHub stopped firing this repo's schedule on 4 Dec 2026 (zero scheduled runs while manual runs work).
  - Fallback: the workflow's own schedule fires every 20 minutes (:09, :29, :49) and its `gate` job only lets `update` run once the last data commit is 110 minutes old, so it never doubles up on the Worker. Manual and `repository_dispatch` runs skip the gate.
  - Outputs:
    - `site/data/intel.json`: one row per vulnerability (KEV catalogue + NVD last 7 days + GitHub advisories) as compact arrays; field order in `FIELDS`
    - `site/data/desc.json`: descriptions in the same row order, loaded after first paint
    - `site/data/pt/index.json` + `site/data/pt/YYYY-MM.json`: Patch Tuesday from the MSRC CVRF API (only changed months are refetched)
    - `site/feed.xml` (RSS), `site/sitemap.xml` (HTML pages only, with lastmod: the RSS feed is not a page), robots.txt sitemap line
    - Every source is optional: a failure reuses the previous snapshot's values and is flagged in `sources`
- `ci.yml` checks Python, JS (site and scheduler) and JSON on every push/PR.
- `scheduler/` is not part of the site: Pages serves `site/` only. The Worker deploys itself through Cloudflare Workers Builds (connected 5 Dec 2026: root `/scheduler`, watch path `scheduler/*`, `npx wrangler deploy`), so merging a change under `scheduler/` to main redeploys its code and cron. Data commits don't touch `scheduler/` and never trigger a Worker build.

## Front end (site/)
| File | Purpose |
|------|---------|
| `index.html` | App shell: header (brand, search, freshness, theme), sticky section nav, phone bottom bar + More sheet (hash routes: #today, #vulns, #cve/ID, #vendors, #vendor/NAME, #patch-tuesday/YYYY-MM, #trends, #news, #iocs/TAB, #watchlist, #saved, #brief, #settings). Also ships the Today shell (hero, ops console, empty ticker bar) so the page paints before JS/data: see Performance rules |
| `assets/app.js` | All behaviour: data load, scoring, views, drawer, command palette, exports |
| `assets/app.css` | All styles, light + dark tokens at the top (live-site palette; band fills validated with the data-viz checker) |
| `assets/theme.js` | Before paint: applies the saved theme, adds `.mac` (⌘ K hints), adds `.nt` when the link opens a view other than Today (hides the Today shell until app.js renders) and sets `--cd-date` for the shell's date line (no inline scripts: CSP is `script-src 'self'`) |
| `sw.js`, `manifest.webmanifest` | Installable app, network-first offline cache |
| `_headers` | CSP and security headers |
| `404.html` | Not-found page pointing into the dashboard |
| `assets/fonts/` | Self-hosted Instrument Sans, Instrument Serif (italic) and JetBrains Mono, SIL OFL |

- Priority score weights live in `WEIGHTS` in `assets/app.js` and are mirrored in `W` in `intel.py` (RSS only). Keep them in step.
- Live lookups (detail panel only): NVD, FIRST EPSS time series, raw.githubusercontent.com (PoC-in-GitHub). Adding another host means updating `connect-src` in `site/_headers`.

## Freshness and SEO rules
- Data age is shown relative ("Updated 40 min ago") in the hero eyebrow, the console badge and the header pill, with the exact UTC time as the tooltip: a bare "18:45 UTC" was read as a wrong clock. Over 3 hours old is Delayed (amber), over 8 hours red plus the banner (`LATE` and `STALE` in `app.js`). `updateChrome()` refreshes every `time.ago` each minute. The eyebrow's `.eb-up` reserves the widest label's width so the line never rewraps.
- Exactly one `<h1>` per view: the Today hero, or the page head on other views.
- The About section between `</main>` and the footer is static HTML so crawlers that do not run JavaScript see 400+ words (SEO tools flag pages under 300). Keep it accurate when features change, and keep it outside `#view`, below the fold, so it never shifts.
- Only `/` is an indexable page. `_headers` sends `X-Robots-Tag: noindex` on data files, the feed, manifest, sitemap, 404 and every `*.pages.dev` host, so Search Console doesn't list them as "Crawled - currently not indexed". Keep that when adding non-page files. Wrap any email address in static HTML in `<!--email_off-->…<!--/email_off-->`: otherwise Cloudflare Email Obfuscation rewrites it to `/cdn-cgi/l/email-protection` (a 404 in Search Console, and its decoder script is blocked by our CSP). "Page with redirect" entries for http://, www. and /index.html are expected (they redirect to the canonical `/`).
- The `application/ld+json` block in `index.html` (WebSite and Organization) is data, not a script: browsers never run it and the CSP does not apply.

## Performance rules (homepage was CLS 0.94 / mobile LCP 3.8 s before Dec 2026; now CLS ~0, LCP = first paint)
- Today's hero is static HTML in `index.html`; `renderToday()` in `app.js` patches `.eyebrow`, `.lede`, `.urg`, `.console` and `#todayRest` in place with `patch()`. Never rebuild the hero with innerHTML on `#view`: new nodes restart LCP and moved nodes count as layout shift.
- Keep the static shell in step with `viewToday()` / `opsConsole(null)` (same elements, same line counts). `.hero .lede` reserves 3 lines (4 on phones) for the situation summary; the ticker frame stays while loading; `.view` has `min-height:100vh` so the footer never jumps; `.bnav` and `.fresh` have fixed minimum sizes.
- `index.html`, `404.html` and `sw.js` load `app.js`, `app.css` and `theme.js` with `?v=YYYYMMDD`: bump all of them (and `CACHE` in `sw.js`) whenever those files change, or browsers can mix a new page with cached old code for up to a day.
- Check before shipping: Lighthouse mobile and desktop on `/`, CLS under 0.05 and LCP element = hero heading or lede.

## Secrets / variables (GitHub → Settings → Secrets and variables → Actions)
- `NVD_API_KEY` (secret, recommended), `ABUSECH_AUTH_KEY` (secret, free at https://auth.abuse.ch/, enables ThreatFox/URLhaus/MalwareBazaar)
- `SITE_URL` (optional variable; defaults to https://cybersecdigestdaily.com) — used in the RSS feed, sitemap and robots.txt
- Cloudflare Worker secret `GH_TOKEN` on `cyber-digest-scheduler` (Settings → Variables and Secrets): fine-grained GitHub token, this repo only, Actions read and write. It expires; when it does, data stops updating and the freshness label turns amber after 3 hours. Replace the secret with a new token.

## DO NOT
- Edit generated files by hand (`site/data/*`, `site/feed.xml`, `site/sitemap.xml`)
- Add inline `<script>` or third-party scripts/fonts (CSP blocks them; privacy promise in Settings). The one allowed exception is Cloudflare Web Analytics, which Pages injects. (The JSON-LD data block is not a script.)
- Re-add chat or webhook notifications (removed on purpose, Dec 2026)

## Git workflow
- Branch: main. Remote: https://github.com/CyberSecDigestDaily/cyber-digest.git

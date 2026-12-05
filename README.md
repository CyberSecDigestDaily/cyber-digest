# Cyber Digest

Daily vulnerability triage for security teams: what to patch and hunt today, and why.

**Live:** https://cybersecdigestdaily.com

Cyber Digest ranks every known-exploited vulnerability (CISA KEV), every CVE published in the last week (NVD) and recent GitHub advisories on a 0 to 100 priority score built from public evidence: KEV listing and ransomware use, EPSS exploitation probability, CVSS, Metasploit modules, public exploit code, perimeter exposure, CISA SSVC and KEV deadlines. Every score shows its reasons.

**Features:** a ranked daily work queue, official Microsoft Patch Tuesday data with zero-day flags, vendor and trend views, 38 news, research and advisory feeds, abuse.ch indicators, shareable watchlists, CSV/JSON/calendar exports and a printable daily brief. It installs as an app and works offline.

## How it works
- `intel.py` collects and scores the data every two hours in GitHub Actions and writes `site/data/`. A Cloudflare Worker (`scheduler/`) starts each run, because GitHub's own cron proved unreliable.
- `site/` is a static app (plain HTML, CSS and JavaScript, no build step) served by Cloudflare Pages.
- Filtering, scoring weights, watchlists and saved items run in the browser; nothing about visitors is stored.

## Data sources
CISA KEV, NIST NVD, FIRST EPSS, GitHub Advisory Database, Microsoft Security Response Center, Metasploit Framework, ProjectDiscovery Nuclei templates, Exploit-DB, PoC-in-GitHub, abuse.ch, and public news and advisory feeds. This product uses data from the NVD API but is not endorsed or certified by the NVD. Priority scores are calculated by Cyber Digest and are guidance only.

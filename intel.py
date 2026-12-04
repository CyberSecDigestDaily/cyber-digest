#!/usr/bin/env python3
"""
intel.py: builds the dataset behind the Cyber Digest dashboard.

Runs in GitHub Actions after digest.py. Every source is optional: if one fails,
the previous snapshot's data for that source is reused and flagged as stale,
so a flaky upstream never blanks the site.

Outputs (served by Cloudflare Pages from site/):
  site/data/intel.json       vulnerabilities, news, IOCs, source health (compact rows)
  site/data/pt/index.json    Patch Tuesday release summaries (official MSRC data)
  site/data/pt/YYYY-MM.json  one file per release, loaded on demand
  site/feed.xml              RSS of the highest-priority items

Environment (all optional):
  NVD_API_KEY       raises the NVD rate limit (50 requests / 30 s instead of 5)
  GITHUB_TOKEN      GitHub Advisory API (Actions provides this automatically)
  ABUSECH_AUTH_KEY  free key from https://auth.abuse.ch/ (ThreatFox, URLhaus, MalwareBazaar)
  SITE_URL          public URL used in feed links (default https://cyber-digest.pages.dev)
"""

import csv, gzip, io, json, math, os, re, socket, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

import feedparser

NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
ABUSECH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
SITE_URL = os.environ.get("SITE_URL", "https://cyber-digest.pages.dev").rstrip("/")

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "site" / "data"
PT_DIR = OUT / "pt"
UA = "CyberDigest/3.0 (+https://github.com/CyberSecDigestDaily/cyber-digest)"
NOW = datetime.now(timezone.utc)
TODAY = NOW.date()
RECENT_DAYS = 7          # NVD window shown as "new CVEs"
NEWS_DAYS = 10           # how long a headline stays in the snapshot
PT_MONTHS = 12           # Patch Tuesday releases kept
CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

socket.setdefaulttimeout(60)
SOURCES = {}


def log(*a):
    print(*a, flush=True)


def iso(dt=None):
    return (dt or datetime.now(timezone.utc)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def status(key, ok, n=None, msg="", **extra):
    SOURCES[key] = {"ok": bool(ok), "n": n, "at": iso(), "msg": msg[:200], **extra}
    log(f"[{key}] {'ok' if ok else 'FAILED'} n={n} {msg}")


def keep_previous(key, prev_sources, reason):
    """Mark a source as stale but carry its last good timestamp forward."""
    p = (prev_sources or {}).get(key) or {}
    SOURCES[key] = {"ok": False, "n": p.get("n"), "at": iso(), "lastGood": p.get("lastGood") or (p.get("at") if p.get("ok") else None),
                    "msg": reason[:200], "stale": True}
    log(f"[{key}] FAILED, reusing previous data: {reason}")


# ── HTTP ──────────────────────────────────────────────────────────────────────
def http(url, *, data=None, headers=None, timeout=60, tries=3, method=None):
    h = {"User-Agent": UA}
    h.update(headers or {})
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, data=data, headers=h, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return body
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (429, 500, 502, 503, 504) and attempt < tries - 1:
                time.sleep(int(e.headers.get("Retry-After") or 0) or (8 * (attempt + 1)))
                continue
            raise
        except Exception as e:  # timeouts, resets
            last = e
            if attempt < tries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            raise
    raise last


def http_json(url, **kw):
    return json.loads(http(url, **kw))


def clean(s, limit=None):
    s = re.sub(r"<[^>]+>", " ", str(s or ""))
    s = re.sub(r"&nbsp;|&#160;", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if limit and len(s) > limit:
        cut = s[:limit].rsplit(" ", 1)[0]
        s = cut.rstrip(",.;:-") + "…"
    return s


def r3(x):
    return None if x is None else float(f"{x:.3g}") if x < 0.01 else round(x, 4)


# ── PREVIOUS SNAPSHOT (fallback for any failed source) ───────────────────────
def load_previous():
    p = OUT / "intel.json"
    try:
        prev = json.loads(p.read_text())
        f = prev.get("fields") or []
        prev["_rows"] = [dict(zip(f, row)) for row in prev.get("vulns", [])]
        try:
            d = json.loads((OUT / "desc.json").read_text())
            if d.get("generated") == prev.get("generated"):
                for r, text in zip(prev["_rows"], d.get("d") or []):
                    r["d"] = text
        except Exception:
            pass
        return prev
    except Exception:
        return {}


# ── CISA KEV ──────────────────────────────────────────────────────────────────
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]


def fetch_kev():
    err = None
    for u in KEV_URLS:
        try:
            j = http_json(u, timeout=60)
            v = j.get("vulnerabilities") or []
            if len(v) > 500:
                status("kev", True, len(v), "", version=j.get("catalogVersion"))
                return j
        except Exception as e:
            err = e
    raise RuntimeError(f"KEV unavailable: {err}")


# ── NVD ───────────────────────────────────────────────────────────────────────
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def nvd_pages(params, cap=20000):
    out, start = [], 0
    while True:
        q = dict(params, resultsPerPage=2000, startIndex=start)
        url = NVD_BASE + "?" + urllib.parse.urlencode(q).replace("hasKev=", "hasKev").replace("noRejected=", "noRejected")
        hdr = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
        j = http_json(url, headers=hdr, timeout=120, tries=4)
        page = j.get("vulnerabilities") or []
        out.extend(v["cve"] for v in page if v.get("cve"))
        start += len(page)
        if not page or start >= j.get("totalResults", 0) or len(out) >= cap:
            return out, j.get("totalResults", len(out))
        time.sleep(0.8 if NVD_API_KEY else 6.5)


def _metric(m, key):
    arr = m.get(key) or []
    if not arr:
        return None
    return next((x for x in arr if x.get("type") == "Primary"), None) or arr[0]


SEV_CODE = {"CRITICAL": "C", "HIGH": "H", "MEDIUM": "M", "LOW": "L"}
STATUS_CODE = {"Analyzed": "A", "Modified": "M", "Awaiting Analysis": "W", "Undergoing Analysis": "U",
               "Received": "R", "Deferred": "D", "Rejected": "X"}


def sev_from_score(s):
    if s is None:
        return None
    return "C" if s >= 9 else "H" if s >= 7 else "M" if s >= 4 else "L" if s > 0 else None


def title_case(s):
    s = (s or "").replace("_", " ").strip()
    return " ".join(w[:1].upper() + w[1:] for w in s.split()) if s.islower() else s


def norm_nvd(c):
    m = c.get("metrics") or {}
    mt, ver = None, None
    for key, v in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        mt = _metric(m, key)
        if mt:
            ver = v
            break
    d = (mt or {}).get("cvssData") or {}
    score = d.get("baseScore")
    sev = SEV_CODE.get(str(d.get("baseSeverity") or (mt or {}).get("baseSeverity") or "").upper()) or sev_from_score(score)
    vec = re.sub(r"^CVSS:\d\.\d/", "", d.get("vectorString") or "")
    if ver == "2.0" and vec:
        vec = "v2:" + vec
    elif ver == "4.0" and vec:
        vec = "v4:" + vec

    # weakness: NVD's own first, then the CNA's
    cwes = []
    for w in sorted(c.get("weaknesses") or [], key=lambda w: w.get("type") != "Primary"):
        for x in w.get("description") or []:
            val = x.get("value", "")
            if re.fullmatch(r"CWE-\d+", val) and val not in cwes:
                cwes.append(val)

    # vendor / product: CNA "affected" data first (present before NVD analysis), then CPE
    vendor = product = ""
    for a in c.get("affected") or []:
        for ad in a.get("affectedData") or []:
            vendor = vendor or clean(ad.get("vendor"))
            product = product or clean(ad.get("product"))
    if not vendor:
        for cf in c.get("configurations") or []:
            for n in cf.get("nodes") or []:
                for x in n.get("cpeMatch") or []:
                    p = (x.get("criteria") or "").split(":")
                    if len(p) > 4 and p[3] not in ("*", "-"):
                        vendor = vendor or title_case(p[3])
                        product = product or title_case(p[4]) if p[4] not in ("*", "-") else product
    if vendor.lower() in ("n/a", "unknown", "-"):
        vendor = ""
    if product.lower() in ("n/a", "unknown", "-"):
        product = ""

    refs = c.get("references") or []
    xrefs = [r.get("url") for r in refs if "Exploit" in (r.get("tags") or []) and r.get("url")]
    desc = next((x.get("value") for x in c.get("descriptions") or [] if x.get("lang") == "en"), "")

    ssvc = ""
    for s in m.get("ssvcV203") or []:
        opts = {}
        for o in (s.get("ssvcData") or {}).get("options") or []:
            opts.update({k.lower(): str(v).lower() for k, v in o.items()})
        e, a, t = opts.get("exploitation", ""), opts.get("automatable", ""), opts.get("technicalimpact", "")
        if e or a or t:
            ssvc = (e[:1] or "-") + (a[:1] or "-") + (t[:1] or "-")
            break

    return {
        "id": c.get("id"), "desc": desc, "vendor": vendor, "product": product,
        "s": score, "sv": sev, "vec": vec, "pub": (c.get("published") or "")[:10],
        "cwe": cwes[:3], "xr": len(xrefs), "xru": xrefs[:3], "nv": STATUS_CODE.get(c.get("vulnStatus"), ""),
        "ssvc": ssvc,
    }


# ── EPSS (bulk CSV, all CVEs, plus history for movement) ─────────────────────
EPSS_HOSTS = ["https://epss.empiricalsecurity.com", "https://epss.cyentia.com"]


def epss_csv(day=None):
    name = f"epss_scores-{day.isoformat()}.csv.gz" if day else "epss_scores-current.csv.gz"
    err = None
    for h in EPSS_HOSTS:
        try:
            raw = http(f"{h}/{name}", timeout=120)
            text = gzip.decompress(raw).decode("utf-8", "replace")
            first, rest = text.split("\n", 1)
            m = re.search(r"score_date:(\d{4}-\d\d-\d\d)", first)
            scores = {}
            for row in csv.reader(io.StringIO(rest)):
                if len(row) >= 3 and row[0].startswith("CVE-"):
                    try:
                        scores[row[0]] = (float(row[1]), float(row[2]))
                    except ValueError:
                        pass
            return scores, (m.group(1) if m else (day.isoformat() if day else ""))
        except Exception as e:
            err = e
    raise RuntimeError(f"EPSS {name}: {err}")


def epss_history(day):
    """EPSS files for a given day, tolerating a missing file by stepping back a day."""
    for back in range(3):
        try:
            return epss_csv(day - timedelta(days=back))[0]
        except Exception:
            continue
    return {}


# ── EXPLOIT INTELLIGENCE ──────────────────────────────────────────────────────
def fetch_metasploit():
    url = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
    j = http_json(url, timeout=180)
    out = {}
    for mod in j.values():
        refs = mod.get("references") or []
        if isinstance(refs, str):
            refs = re.findall(r"CVE-\d{4}-\d{4,7}", refs)
        kind = mod.get("type") or ""
        name = mod.get("fullname") or ""
        for r in refs:
            r = str(r).upper()
            if not r.startswith("CVE-"):
                continue
            e = out.setdefault(r, {"x": 0, "a": 0, "m": []})
            if kind == "exploit":
                e["x"] += 1
                if len(e["m"]) < 2:
                    e["m"].append(name)
            elif kind == "auxiliary":
                e["a"] += 1
                if not e["m"]:
                    e["m"].append(name)
    status("msf", True, len(out))
    return out


def fetch_nuclei():
    url = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    out = {}
    for line in http(url, timeout=120).decode("utf-8", "replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        cid = str(j.get("ID", "")).upper()
        if cid.startswith("CVE-"):
            out[cid] = j.get("file_path") or ""
    status("nuclei", True, len(out))
    return out


def fetch_exploitdb():
    url = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    text = http(url, timeout=180).decode("utf-8", "replace")
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        for cid in CVE_RX.findall(row.get("codes") or ""):
            out.setdefault(cid.upper(), []).append(row.get("id"))
    status("edb", True, len(out))
    return out


def fetch_poc_index():
    """CVE ids with public PoC repositories (nomi-sec/PoC-in-GitHub), from the repo's file list only."""
    tmp = tempfile.mkdtemp(prefix="pocgh-")
    try:
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout",
                        "https://github.com/nomi-sec/PoC-in-GitHub.git", tmp], check=True, timeout=240)
        names = subprocess.run(["git", "-C", tmp, "ls-tree", "-r", "--name-only", "HEAD"], check=True,
                               capture_output=True, text=True, timeout=120).stdout.split()
    except Exception as e:
        if not GITHUB_TOKEN:
            raise
        log(f"[poc] git listing failed ({e}); trying the GitHub API")
        j = http_json("https://api.github.com/repos/nomi-sec/PoC-in-GitHub/git/trees/master?recursive=1",
                      headers={"Authorization": f"Bearer {GITHUB_TOKEN}"}, timeout=120)
        names = [t.get("path", "") for t in j.get("tree") or []]
    ids = {m.group(0).upper() for n in names for m in [CVE_RX.search(n)] if m and n.endswith(".json")}
    status("poc", True, len(ids))
    return ids


# ── GITHUB ADVISORIES ─────────────────────────────────────────────────────────
def fetch_ghsa():
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        hdr["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    out = []
    for page in (1, 2):
        j = http_json(f"https://api.github.com/advisories?type=reviewed&per_page=100&page={page}&sort=published&direction=desc",
                      headers=hdr, timeout=60)
        for a in j:
            pk = []
            for v in a.get("vulnerabilities") or []:
                p = v.get("package") or {}
                if p.get("name") and p["name"] not in pk:
                    pk.append(p["name"])
            eco = next(((v.get("package") or {}).get("ecosystem") for v in a.get("vulnerabilities") or [] if v.get("package")), "")
            cv = a.get("cvss_severities") or {}
            score = ((cv.get("cvss_v3") or {}).get("score") or (cv.get("cvss_v4") or {}).get("score") or (a.get("cvss") or {}).get("score"))
            out.append({"id": a.get("ghsa_id"), "cve": a.get("cve_id") or "", "summary": clean(a.get("summary"), 200),
                        "desc": clean(a.get("description"), 300), "sev": str(a.get("severity") or "").upper(),
                        "score": score or None, "pub": (a.get("published_at") or "")[:10], "eco": eco or "", "pkgs": pk[:4],
                        "cwe": [c.get("cwe_id") for c in a.get("cwes") or [] if c.get("cwe_id")][:2]})
        if len(j) < 100:
            break
    status("ghsa", True, len(out))
    return out


# ── PERIMETER / INTERNET-FACING PRODUCTS ──────────────────────────────────────
# Edge devices and commonly exposed services are where initial access happens.
EDGE_RX = re.compile("|".join([
    r"fortios", r"fortigate", r"fortiproxy", r"fortimanager", r"fortiweb", r"fortiswitch", r"fortiadc", r"fortivoice",
    r"connect secure", r"pulse connect", r"policy secure", r"\bepmm\b", r"endpoint manager mobile", r"mobileiron",
    r"ivanti sentry", r"cloud services appliance", r"virtual traffic manager", r"netscaler", r"citrix (adc|gateway)",
    r"application delivery controller", r"pan-os", r"globalprotect", r"adaptive security appliance", r"\basa\b",
    r"firepower", r"ios xe", r"small business rv", r"\brv\d{3}", r"identity services engine", r"sonicwall", r"sonicos",
    r"\bsma ?\d{3,4}", r"quantum security gateway", r"check point.*gateway", r"junos", r"big-ip", r"zyxel", r"sophos firewall",
    r"watchguard", r"fireware", r"email security gateway", r"array networks", r"draytek", r"vigor", r"routeros", r"mikrotik",
    r"d-link", r"tp-link", r"netgear", r"ubiquiti", r"hikvision", r"dahua", r"exchange server", r"confluence", r"moveit",
    r"goanywhere", r"crushftp", r"cleo (harmony|vltrader|lexicom)", r"zimbra", r"roundcube", r"sharepoint", r"sharefile",
    r"horizon", r"workspace one", r"secure mobile access", r"remote desktop gateway", r"rd gateway", r"openssh",
    r"ssl[- ]?vpn", r"vpn (server|gateway|concentrator|appliance)", r"next-generation firewall", r"firewall appliance",
]), re.I)


def is_edge(vendor, product, title=""):
    hay = f"{vendor} {product} {title}"
    return 1 if EDGE_RX.search(hay) else 0


# ── NEWS ──────────────────────────────────────────────────────────────────────
# (name, url, category) category: news | research | advisory
FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news"),
    ("The Record", "https://therecord.media/feed", "news"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek", "news"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "news"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "news"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "news"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "news"),
    ("The Register", "https://www.theregister.com/security/headlines.atom", "news"),
    ("Infosecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/", "news"),
    ("Ars Technica", "https://arstechnica.com/security/feed/", "news"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml", "news"),
    ("Risky Business", "https://risky.biz/feeds/risky-business/", "news"),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/", "research"),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/", "research"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/", "research"),
    ("Google Threat Intelligence", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "research"),
    ("Google Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/default", "research"),
    ("Check Point Research", "https://research.checkpoint.com/feed/", "research"),
    ("SentinelLabs", "https://www.sentinelone.com/labs/feed/", "research"),
    ("CrowdStrike", "https://www.crowdstrike.com/en-us/blog/feed", "research"),
    ("Elastic Security Labs", "https://www.elastic.co/security-labs/rss/feed.xml", "research"),
    ("ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", "research"),
    ("Securelist", "https://securelist.com/feed/", "research"),
    ("The DFIR Report", "https://thedfirreport.com/feed/", "research"),
    ("Huntress", "https://www.huntress.com/blog/rss.xml", "research"),
    ("Red Canary", "https://redcanary.com/blog/feed/", "research"),
    ("Rapid7", "https://www.rapid7.com/blog/rss/", "research"),
    ("Tenable", "https://www.tenable.com/blog/feed", "research"),
    ("Qualys", "https://blog.qualys.com/feed", "research"),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "advisory"),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "advisory"),
    ("CERT-EU", "https://cert.europa.eu/publications/security-advisories-rss", "advisory"),
    ("CERT-EU Threat Intel", "https://cert.europa.eu/publications/threat-intelligence-rss", "research"),
    ("Microsoft MSRC", "https://api.msrc.microsoft.com/update-guide/rss", "advisory"),
    ("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "advisory"),
    ("Fortinet PSIRT", "https://www.fortiguard.com/rss/ir.xml", "advisory"),
    ("Palo Alto PSIRT", "https://security.paloaltonetworks.com/rss.xml", "advisory"),
]
FEED_MAX = 25


def _one_feed(f):
    name, url, cat = f
    try:
        raw = http(url, timeout=25, tries=2, headers={"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"})
        parsed = feedparser.parse(raw)
        items = []
        for e in parsed.entries[:FEED_MAX]:
            t = None
            for k in ("published_parsed", "updated_parsed", "created_parsed"):
                if getattr(e, k, None):
                    t = datetime(*getattr(e, k)[:6], tzinfo=timezone.utc)
                    break
            if not t or t > NOW + timedelta(hours=2):
                t = t and NOW
            if not t:
                continue
            title = clean(getattr(e, "title", ""), 220)
            link = getattr(e, "link", "") or ""
            if not title or not link.startswith("http"):
                continue
            summary_full = clean(getattr(e, "summary", "") or getattr(e, "description", ""))
            cves = sorted({c.upper() for c in CVE_RX.findall(title + " " + summary_full)})[:12]
            items.append({"t": title, "u": link, "s": name, "c": cat, "d": iso(t), "x": clean(summary_full, 260), "cv": cves})
        return name, items, ""
    except Exception as e:
        return name, [], str(e)[:140]


SOURCE_ALIASES = {"Bleeping Computer": "BleepingComputer", "Talos Intelligence": "Cisco Talos", "SANS ISC Diary": "SANS ISC",
                  "Ars Technica Security": "Ars Technica", "CISA Advisories": "CISA", "Microsoft Security": "Microsoft Security",
                  "Fortinet PSIRT": "Fortinet PSIRT", "Cisco PSIRT": "Cisco PSIRT"}
ADVISORY_SOURCES = {"CISA", "CISA ICS", "NCSC UK", "CERT-EU", "Microsoft MSRC", "Cisco PSIRT", "Fortinet PSIRT", "Red Hat Security", "Palo Alto PSIRT"}


def digest_items():
    """Headlines digest.py collected in this same run: a second net for feeds that failed here."""
    try:
        d = json.loads((ROOT / "site" / "digest.json").read_text())
    except Exception:
        return []
    out = []
    for it in (d.get("news") or []) + (d.get("threats") or []):
        if not it.get("url", "").startswith("http") or not it.get("published"):
            continue
        name = SOURCE_ALIASES.get(it.get("source"), it.get("source") or "")
        cat = "news" if it.get("category") == "news" else ("advisory" if name in ADVISORY_SOURCES else "research")
        try:
            when = iso(datetime.fromisoformat(it["published"].replace("Z", "+00:00")))
        except ValueError:
            continue
        text = clean(it.get("title")) + " " + clean(it.get("summary"))
        out.append({"t": clean(it.get("title"), 220), "u": it["url"], "s": name, "c": cat, "d": when,
                    "x": clean(it.get("summary"), 260), "cv": sorted({c.upper() for c in CVE_RX.findall(text)})[:12]})
    return out


def digest_ghsa():
    try:
        d = json.loads((ROOT / "site" / "digest.json").read_text())
    except Exception:
        return []
    return [{"id": a.get("id"), "cve": a.get("cve") or "", "summary": clean(a.get("summary"), 200), "desc": "",
             "sev": str(a.get("severity") or "").upper(), "score": a.get("cvss_score"), "pub": (a.get("published") or "")[:10],
             "eco": a.get("ecosystem") or "", "pkgs": [a["pkg"]] if a.get("pkg") else [], "cwe": []}
            for a in d.get("gh_advisories") or [] if a.get("id")]


def fetch_news(prev_news):
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(_one_feed, FEEDS))
    cutoff = iso(NOW - timedelta(days=NEWS_DAYS))
    feed_status, fresh = {}, []
    for name, items, err in results:
        feed_status[name] = {"ok": not err and bool(items), "n": len(items), "msg": err}
        fresh.extend(items)
    # merge with the previous snapshot so a feed that is briefly down keeps its recent items
    by_url = {}
    for it in digest_items() + (prev_news or []) + fresh:
        if it.get("d", "") >= cutoff:
            key = re.sub(r"[?#].*$", "", it["u"]).rstrip("/").lower()
            by_url[key] = it
    seen_titles, out = set(), []
    for it in sorted(by_url.values(), key=lambda x: x["d"], reverse=True):
        tk = re.sub(r"\W+", " ", it["t"].lower()).strip()
        if tk in seen_titles:
            continue
        seen_titles.add(tk)
        out.append(it)
    ok = sum(1 for v in feed_status.values() if v["ok"])
    status("news", ok > 0, len(out), f"{ok}/{len(FEEDS)} feeds responded", feeds=feed_status)
    return out[:700]


# ── IOCs (abuse.ch) ───────────────────────────────────────────────────────────
def fetch_iocs(prev_iocs):
    iocs = {}
    ak = {"Auth-Key": ABUSECH_KEY} if ABUSECH_KEY else {}
    try:
        data = http_json("https://feodotracker.abuse.ch/downloads/ipblocklist.json", headers=ak, timeout=60)
        rows = sorted(data, key=lambda x: x.get("last_online") or "", reverse=True)
        iocs["feodo"] = [[e.get("ip_address", ""), e.get("port") or "", e.get("malware", ""), e.get("status", ""),
                          (e.get("first_seen") or "")[:10], (e.get("last_online") or "")[:10], e.get("country") or "",
                          e.get("as_name") or ""] for e in rows[:400]]
        status("feodo", True, len(iocs["feodo"]))
    except Exception as e:
        iocs["feodo"] = (prev_iocs or {}).get("feodo", [])
        status("feodo", False, len(iocs["feodo"]), str(e))
    if not ABUSECH_KEY:
        for k in ("threatfox", "urlhaus", "bazaar"):
            iocs[k] = []
            SOURCES[k] = {"ok": False, "n": 0, "at": iso(), "msg": "Add the free ABUSECH_AUTH_KEY secret to enable", "needsKey": True}
        return iocs
    try:
        j = http_json("https://threatfox-api.abuse.ch/api/v1/", headers={**ak, "Content-Type": "application/json"},
                      data=json.dumps({"query": "get_iocs", "days": 1}).encode(), timeout=60)
        rows = j.get("data") if isinstance(j.get("data"), list) else []
        iocs["threatfox"] = [[x.get("ioc", ""), x.get("ioc_type", ""), x.get("threat_type", ""), x.get("malware_printable") or x.get("malware", ""),
                              x.get("confidence_level", 0), (x.get("first_seen") or "")[:16], ",".join(x.get("tags") or [])[:80]]
                             for x in rows[:500]]
        status("threatfox", True, len(iocs["threatfox"]))
    except Exception as e:
        iocs["threatfox"] = (prev_iocs or {}).get("threatfox", [])
        status("threatfox", False, len(iocs["threatfox"]), str(e))
    try:
        j = http_json("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/300/", headers=ak, timeout=60)
        rows = j.get("urls") or []
        iocs["urlhaus"] = [[x.get("url", ""), x.get("url_status", ""), x.get("threat", ""), ",".join(x.get("tags") or [])[:80],
                            (x.get("date_added") or "")[:16], x.get("host", "")] for x in rows[:300]]
        status("urlhaus", True, len(iocs["urlhaus"]))
    except Exception as e:
        iocs["urlhaus"] = (prev_iocs or {}).get("urlhaus", [])
        status("urlhaus", False, len(iocs["urlhaus"]), str(e))
    try:
        j = http_json("https://mb-api.abuse.ch/api/v1/", headers={**ak, "Content-Type": "application/x-www-form-urlencoded"},
                      data=urllib.parse.urlencode({"query": "get_recent", "selector": "time"}).encode(), timeout=60)
        rows = j.get("data") if isinstance(j.get("data"), list) else []
        iocs["bazaar"] = [[x.get("sha256_hash", ""), x.get("file_name", ""), x.get("file_type", ""), x.get("signature") or "",
                           (x.get("first_seen") or "")[:16], ",".join(x.get("tags") or [])[:80]] for x in rows[:200]]
        status("bazaar", True, len(iocs["bazaar"]))
    except Exception as e:
        iocs["bazaar"] = (prev_iocs or {}).get("bazaar", [])
        status("bazaar", False, len(iocs["bazaar"]), str(e))
    return iocs


# ── PATCH TUESDAY (official MSRC CVRF) ────────────────────────────────────────
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
MS_SEV = {"Critical": "C", "Important": "I", "Moderate": "M", "Low": "L"}
MS_ASSESS = {"Exploitation Detected": "D", "Exploitation More Likely": "M", "Exploitation Less Likely": "L",
             "Exploitation Unlikely": "U"}


def patch_tuesday(y, m):
    first = datetime(y, m, 1)
    return (first + timedelta(days=((1 - first.weekday()) % 7) + 7)).date()


def parse_cvrf(doc, y, m):
    pt = patch_tuesday(y, m)
    rows = []
    for v in doc.get("Vulnerability") or []:
        notes = v.get("Notes") or []
        cna = next((n.get("Value") for n in notes if n.get("Type") == 8), "") or ""
        if cna.strip().lower() != "microsoft":
            continue
        cid = v.get("CVE") or ""
        if not cid.startswith("CVE-"):
            continue
        threats = v.get("Threats") or []
        impact = next(((t.get("Description") or {}).get("Value") for t in threats if t.get("Type") == 0 and (t.get("Description") or {}).get("Value")), "")
        sevs = [(t.get("Description") or {}).get("Value") for t in threats if t.get("Type") == 3]
        sev = next((MS_SEV[s] for s in ("Critical", "Important", "Moderate", "Low") if s in sevs), "")
        exp = next(((t.get("Description") or {}).get("Value") for t in threats if t.get("Type") == 1 and (t.get("Description") or {}).get("Value")), "") or ""
        kv = {p.split(":", 1)[0].strip(): p.split(":", 1)[1].strip() for p in exp.split(";") if ":" in p}
        scores = v.get("CVSSScoreSets") or []
        best = max(scores, key=lambda s: s.get("BaseScore") or 0) if scores else {}
        tag = next((n.get("Value") for n in notes if n.get("Type") == 7), "") or ""
        revs = [r.get("Date", "") for r in v.get("RevisionHistory") or [] if r.get("Date")]
        released = min(revs)[:10] if revs else pt.isoformat()
        cwe = [c.get("ID") for c in v.get("CWE") or [] if c.get("ID")][:2]
        rows.append([cid, clean((v.get("Title") or {}).get("Value"), 160), impact, sev, best.get("BaseScore"),
                     re.sub(r"^CVSS:\d\.\d/", "", best.get("Vector") or ""), 1 if kv.get("Exploited") == "Yes" else 0,
                     1 if kv.get("Publicly Disclosed") == "Yes" else 0, MS_ASSESS.get(kv.get("Latest Software Release", ""), ""),
                     tag, released, cwe])
    return pt, rows


def fetch_patch_tuesday(epss_now):
    PT_DIR.mkdir(parents=True, exist_ok=True)
    idx_path = PT_DIR / "index.json"
    try:
        old = {r["month"]: r for r in json.loads(idx_path.read_text()).get("releases", [])}
    except Exception:
        old = {}
    ups = http_json("https://api.msrc.microsoft.com/cvrf/v3.0/updates", headers={"Accept": "application/json"}, timeout=60)
    wanted = []
    for u in ups.get("value") or []:
        mm = re.fullmatch(r"(\d{4})-([A-Z][a-z]{2})", u.get("ID") or "")
        if mm and mm.group(2) in MONTHS:
            y, m = int(mm.group(1)), MONTHS.index(mm.group(2)) + 1
            if patch_tuesday(y, m) <= TODAY:
                wanted.append((y, m, u))
    wanted.sort(key=lambda x: (x[0], x[1]), reverse=True)
    wanted = wanted[:PT_MONTHS]
    fields = ["id", "title", "impact", "sev", "cvss", "vec", "exploited", "disclosed", "assess", "tag", "released", "cwe", "epss"]
    releases, fetched = [], 0
    for y, m, u in wanted:
        key = f"{y}-{m:02d}"
        prev = old.get(key)
        path = PT_DIR / f"{key}.json"
        if prev and prev.get("rev") == u.get("CurrentReleaseDate") and path.exists():
            data = json.loads(path.read_text())
            rows = data["rows"]
        else:
            doc = http_json(u["CvrfUrl"], headers={"Accept": "application/json"}, timeout=240)
            pt, rows = parse_cvrf(doc, y, m)
            fetched += 1
        for r in rows:  # refresh EPSS every run, it moves daily
            if len(r) < len(fields):
                r.append(None)
            e = epss_now.get(r[0])
            r[12] = r3(e[0]) if e else None
        pt = patch_tuesday(y, m)
        on_day = [r for r in rows if r[10] <= (pt + timedelta(days=1)).isoformat()]
        imp = {}
        for r in on_day:
            imp[r[2] or "Other"] = imp.get(r[2] or "Other", 0) + 1
        summary = {
            "month": key, "date": pt.isoformat(), "title": (u.get("DocumentTitle") or "").strip(), "rev": u.get("CurrentReleaseDate"),
            "total": len(on_day), "oob": len(rows) - len(on_day), "critical": sum(1 for r in on_day if r[3] == "C"),
            "exploited": sum(1 for r in rows if r[6]), "disclosed": sum(1 for r in rows if r[7]),
            "likely": sum(1 for r in on_day if r[8] in ("M", "D")), "rce": sum(1 for r in on_day if r[2] == "Remote Code Execution"),
            "impacts": dict(sorted(imp.items(), key=lambda kv: -kv[1])),
        }
        path.write_text(json.dumps({"month": key, "date": pt.isoformat(), "fields": fields, "rows": rows}, separators=(",", ":")))
        releases.append(summary)
    idx_path.write_text(json.dumps({"generated": iso(), "releases": releases}, separators=(",", ":")))
    keep = {f"{r['month']}.json" for r in releases} | {"index.json"}
    for p in PT_DIR.glob("*.json"):
        if p.name not in keep:
            p.unlink()
    status("msrc", True, sum(r["total"] for r in releases), f"{len(releases)} releases, {fetched} refreshed")
    ms = {}
    for r in releases:
        for row in json.loads((PT_DIR / f"{r['month']}.json").read_text())["rows"]:
            ms[row[0]] = [row[6], row[7], row[8], r["month"]]
    return ms


# ── PRIORITY SCORE (server copy of the client's default weights, used for the RSS feed) ─────
W = {"kev": 25, "exploited": 15, "ransomware": 8, "epss": 20, "cvss": 15, "weaponised": 12, "poc": 7,
     "perimeter": 8, "remote": 5, "automatable": 3, "due": 4, "rising": 4}  # keep in step with WEIGHTS in site/assets/app.js


def score(v):
    s, kev = 0.0, bool(v.get("ka"))
    if kev:
        s += W["kev"]
    elif (v.get("ms") or [0])[0] or (v.get("ssvc") or "").startswith("a"):
        s += W["exploited"]
    if v.get("kr"):
        s += W["ransomware"]
    if v.get("e") is not None:
        s += W["epss"] * math.sqrt(min(1, v["e"]))
    cv = v.get("s") if v.get("s") is not None else {"C": 9.5, "H": 7.5, "M": 5, "L": 2}.get(v.get("sv"))
    if cv is not None:
        s += W["cvss"] * cv / 10
    if v.get("xm"):
        s += W["weaponised"]
    elif v.get("xp") or v.get("xe") or v.get("xr") or (v.get("ssvc") or "").startswith("p"):
        s += W["poc"]
    if v.get("edge"):
        s += W["perimeter"]
    vec = v.get("vec") or ""
    if "AV:N" in vec and "PR:N" in vec:
        s += W["remote"]
    if (v.get("ssvc") or "")[1:2] == "y":
        s += W["automatable"]
    if kev and v.get("kd"):
        try:
            if -30 <= (datetime.fromisoformat(v["kd"]).date() - TODAY).days <= 14:
                s += W["due"]
        except ValueError:
            pass
    if v.get("e") is not None and v.get("e7") is not None and v["e"] - v["e7"] >= 0.1:
        s += W["rising"]
    return min(100, round(s))


# ── RSS ───────────────────────────────────────────────────────────────────────
def write_rss(rows, titles):
    cutoff = (TODAY - timedelta(days=14)).isoformat()
    picks = [v for v in rows if (v.get("ka") or "") >= cutoff or (v.get("pub", "") >= cutoff and v["_score"] >= 60)]
    picks.sort(key=lambda v: (v.get("ka") or v.get("pub") or "", v["_score"]), reverse=True)
    items = []
    for v in picks[:40]:
        when = datetime.fromisoformat((v.get("ka") or v.get("pub") or TODAY.isoformat()) + "T09:00:00+00:00")
        tag = "Known exploited" if v.get("ka") else "Priority " + str(v["_score"])
        title = f"{v['id']}: {titles.get(v['id']) or (v.get('p') or v.get('v') or 'New vulnerability')} [{tag}]"
        body = f"Priority {v['_score']}/100. " + (v.get("d") or "")[:300]
        link = f"{SITE_URL}/#cve/{v['id']}"
        items.append(f"<item><title>{xml_escape(title)}</title><link>{xml_escape(link)}</link><guid isPermaLink=\"false\">{v['id']}-{v.get('ka') or v.get('pub')}</guid>"
                     f"<pubDate>{format_datetime(when)}</pubDate><description>{xml_escape(body)}</description></item>")
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>'
           f"<title>Cyber Digest: exploited and high-priority vulnerabilities</title><link>{SITE_URL}/</link>"
           f"<atom:link href=\"{SITE_URL}/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"
           "<description>New CISA KEV entries and high-priority CVEs, scored from KEV, EPSS, CVSS and exploit intelligence.</description>"
           f"<language>en-gb</language><lastBuildDate>{format_datetime(NOW)}</lastBuildDate>{''.join(items)}</channel></rss>\n")
    (ROOT / "site" / "feed.xml").write_text(xml)


def write_site_files():
    """Keep sitemap.xml and the robots.txt sitemap line pointing at SITE_URL (set it when the custom domain goes live)."""
    site = ROOT / "site"
    (site / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                      f"<url><loc>{SITE_URL}/</loc><changefreq>hourly</changefreq><priority>1.0</priority></url>"
                                      f"<url><loc>{SITE_URL}/feed.xml</loc><changefreq>hourly</changefreq><priority>0.5</priority></url></urlset>\n")
    rb = site / "robots.txt"
    if rb.exists():
        rb.write_text(re.sub(r"(?m)^Sitemap: .*$", f"Sitemap: {SITE_URL}/sitemap.xml", rb.read_text()))


# ── BUILD ─────────────────────────────────────────────────────────────────────
# Row layout of intel.json "vulns". Descriptions ship separately in desc.json (same order) so the
# dashboard can paint from the small file first and stream the text in afterwards.
FIELDS = ["id", "t", "v", "p", "s", "sv", "vec", "pub", "cwe", "ka", "kd", "kr", "kact", "kn",
          "e", "ep", "e7", "e30", "xm", "xmn", "xn", "xe", "xp", "xr", "g", "nv", "edge", "ssvc", "ms"]


def run(name, fn, *a, default=None):
    try:
        return fn(*a)
    except Exception as e:
        status(name, False, None, str(e))
        return default


def main():
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    prev = load_previous()
    prev_rows = {r["id"]: r for r in prev.get("_rows", [])}
    prev_sources = prev.get("sources") or {}

    # 1) KEV catalogue
    kev = run("kev", fetch_kev)
    if not kev:
        raise SystemExit("KEV catalogue unavailable and no fallback: aborting without touching the snapshot")
    kev_list = kev.get("vulnerabilities") or []

    # 2) NVD: every KEV entry (one paged query) + everything published in the last week
    nvd = {}
    try:
        items, _ = nvd_pages({"hasKev": ""})
        for c in items:
            nvd[c["id"]] = norm_nvd(c)
        status("nvdkev", True, len(items))
    except Exception as e:
        keep_previous("nvdkev", prev_sources, str(e))
    recent_ids, nvd_total = [], 0
    try:
        start = NOW - timedelta(days=RECENT_DAYS)
        f = "%Y-%m-%dT%H:%M:%S.000"
        items, nvd_total = nvd_pages({"pubStartDate": start.strftime(f), "pubEndDate": NOW.strftime(f), "noRejected": ""})
        for c in items:
            nvd[c["id"]] = norm_nvd(c)
            recent_ids.append(c["id"])
        status("nvd", True, len(recent_ids), "", total=nvd_total)
    except Exception as e:
        keep_previous("nvd", prev_sources, str(e))
        cutoff = (TODAY - timedelta(days=RECENT_DAYS)).isoformat()
        recent_ids = [r["id"] for r in prev.get("_rows", []) if not r.get("ka") and r.get("pub", "") >= cutoff and not str(r["id"]).startswith("GHSA")]

    # 3) GitHub advisories
    ghsa = run("ghsa", fetch_ghsa, default=None)
    if ghsa is None:
        ghsa = prev.get("ghsa") or digest_ghsa()
        keep_previous("ghsa", prev_sources, SOURCES.get("ghsa", {}).get("msg", "unavailable"))

    # 4) Assemble the vulnerability set
    rows = {}
    for k in kev_list:
        cid = (k.get("cveID") or "").upper()
        if not cid:
            continue
        n = nvd.get(cid) or {}
        p = prev_rows.get(cid) or {}
        notes = " ".join(re.findall(r"https?://\S+", k.get("notes") or ""))
        rows[cid] = {
            "id": cid, "t": clean(k.get("vulnerabilityName"), 160), "d": clean(k.get("shortDescription") or n.get("desc"), 420),
            "v": clean(k.get("vendorProject")), "p": clean(k.get("product")),
            "s": n.get("s", p.get("s")), "sv": n.get("sv", p.get("sv")), "vec": n.get("vec", p.get("vec")), "pub": n.get("pub") or p.get("pub") or "",
            "cwe": [c for c in (k.get("cwes") or []) if re.fullmatch(r"CWE-\d+", str(c))] or n.get("cwe") or p.get("cwe") or [],
            "ka": k.get("dateAdded"), "kd": k.get("dueDate"), "kr": 1 if k.get("knownRansomwareCampaignUse") == "Known" else 0,
            "kact": clean(k.get("requiredAction"), 520), "kn": " ".join(notes.split()[:2])[:260],
            "xr": n.get("xr", p.get("xr", 0)), "nv": n.get("nv", p.get("nv", "")), "ssvc": n.get("ssvc", p.get("ssvc", "")),
        }
    for cid in recent_ids:
        if cid in rows:
            continue
        n = nvd.get(cid) or prev_rows.get(cid)
        if not n:
            continue
        if "desc" in n:
            rows[cid] = {"id": cid, "t": None, "d": clean(n["desc"], 340), "v": n["vendor"], "p": n["product"], "s": n["s"], "sv": n["sv"],
                         "vec": n["vec"], "pub": n["pub"], "cwe": n["cwe"], "xr": n["xr"], "nv": n["nv"], "ssvc": n["ssvc"]}
        else:
            rows[cid] = {k: n.get(k) for k in FIELDS + ["d"] if k in n}
    for g in ghsa:
        cid = g["cve"] or g["id"]
        r = rows.get(cid)
        if not r:
            n = nvd.get(cid) or {}
            r = rows[cid] = {"id": cid, "t": g["summary"], "d": n.get("desc") and clean(n["desc"], 340) or g["desc"] or g["summary"],
                             "v": n.get("vendor") or g["eco"], "p": n.get("product") or ", ".join(g["pkgs"][:2]),
                             "s": n.get("s") or g["score"], "sv": n.get("sv") or SEV_CODE.get(g["sev"]) or ("M" if g["sev"] == "MODERATE" else None),
                             "vec": n.get("vec", ""), "pub": n.get("pub") or g["pub"], "cwe": n.get("cwe") or g["cwe"],
                             "xr": n.get("xr", 0), "nv": n.get("nv", ""), "ssvc": n.get("ssvc", "")}
        r["g"] = [g["id"], g["eco"], ", ".join(g["pkgs"]), g["pub"]]
        if not r.get("t"):
            r["t"] = g["summary"]

    ids = list(rows)

    # 5) EPSS: today, a week ago, a month ago
    epss_now, epss_date = {}, ""
    try:
        epss_now, epss_date = epss_csv()
        e7, e30 = epss_history(TODAY - timedelta(days=7)), epss_history(TODAY - timedelta(days=30))
        for cid in ids:
            r = rows[cid]
            if cid in epss_now:
                r["e"], r["ep"] = r3(epss_now[cid][0]), round(epss_now[cid][1], 3)
            if cid in e7:
                r["e7"] = r3(e7[cid][0])
            if cid in e30:
                r["e30"] = r3(e30[cid][0])
        status("epss", True, sum(1 for c in ids if "e" in rows[c]), "", date=epss_date)
    except Exception as e:
        keep_previous("epss", prev_sources, str(e))
        for cid in ids:
            p = prev_rows.get(cid) or {}
            for k in ("e", "ep", "e7", "e30"):
                if p.get(k) is not None:
                    rows[cid][k] = p[k]

    # 6) Exploit intelligence
    msf = run("msf", fetch_metasploit)
    nuc = run("nuclei", fetch_nuclei)
    edb = run("edb", fetch_exploitdb)
    poc = run("poc", fetch_poc_index)
    for cid in ids:
        r, p = rows[cid], prev_rows.get(cid) or {}
        if msf is not None:
            m = msf.get(cid)
            if m and (m["x"] or m["a"]):
                r["xm"], r["xmn"] = (m["x"] or 0), m["m"]
                if not m["x"]:
                    r["xm"] = 0
                    r["xmn"] = m["m"]
        else:
            r["xm"], r["xmn"] = p.get("xm"), p.get("xmn")
        if nuc is not None:
            if cid in nuc:
                r["xn"] = nuc[cid]
        elif p.get("xn"):
            r["xn"] = p["xn"]
        if edb is not None:
            if cid in edb:
                r["xe"] = edb[cid][:3]
        elif p.get("xe"):
            r["xe"] = p["xe"]
        if poc is not None:
            if cid in poc:
                r["xp"] = 1
        elif p.get("xp"):
            r["xp"] = 1
        r["edge"] = is_edge(r.get("v", ""), r.get("p", ""), r.get("t") or "")
    for key in ("msf", "nuclei", "edb", "poc"):
        if not SOURCES.get(key, {}).get("ok"):
            keep_previous(key, prev_sources, SOURCES.get(key, {}).get("msg", "unavailable"))

    # 7) Patch Tuesday (also marks Microsoft-confirmed exploitation on matching CVEs)
    ms = run("msrc", fetch_patch_tuesday, epss_now, default=None)
    if ms is None:
        keep_previous("msrc", prev_sources, SOURCES.get("msrc", {}).get("msg", "unavailable"))
        ms = {cid: p["ms"] for cid, p in prev_rows.items() if p.get("ms")}
    for cid in ids:
        if cid in ms:
            rows[cid]["ms"] = ms[cid]

    # 8) News + IOCs
    news = run("news", fetch_news, prev.get("news") or [], default=None)
    if news is None:
        news = prev.get("news") or []
        keep_previous("news", prev_sources, SOURCES.get("news", {}).get("msg", "unavailable"))
    iocs = fetch_iocs(prev.get("iocs") or {})

    # 9) Carry lastGood forward on healthy sources
    for k, v in SOURCES.items():
        if v.get("ok"):
            v["lastGood"] = v["at"]

    # 10) Write
    ordered = sorted(rows.values(), key=lambda r: (r.get("ka") or r.get("pub") or ""), reverse=True)
    for r in ordered:
        r["_score"] = score(r)
    payload = {
        "v": 3, "generated": iso(), "site": SITE_URL,
        "kev": {"version": kev.get("catalogVersion"), "released": kev.get("dateReleased"), "count": len(kev_list)},
        "nvd": {"days": RECENT_DAYS, "total": nvd_total or len(recent_ids), "loaded": len(recent_ids)},
        "epss": {"date": epss_date},
        "sources": SOURCES,
        "fields": FIELDS,
        "vulns": [[r.get(f) for f in FIELDS] for r in ordered],
        "ghsa": ghsa,
        "news": news,
        "iocs": iocs,
    }
    # trim trailing empty values per row to save bytes
    for row in payload["vulns"]:
        while row and (row[-1] is None or row[-1] == "" or row[-1] == [] or row[-1] == 0):
            row.pop()
    desc = {"generated": payload["generated"], "d": [r.get("d") or "" for r in ordered]}
    for name, obj in (("desc.json", desc), ("intel.json", payload)):  # desc first: the app checks the stamps match
        tmp = OUT / (name + ".tmp")
        tmp.write_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
        tmp.replace(OUT / name)
    titles = {r["id"]: r.get("t") for r in ordered}
    try:
        write_rss(ordered, titles)
        write_site_files()
    except Exception as e:
        log(f"[rss/sitemap] {e}")
    size = (OUT / "intel.json").stat().st_size
    log(f"[OK] intel.json: {len(ordered)} vulns, {len(news)} news, {size/1e6:.2f} MB in {time.time()-t0:.0f}s")


if __name__ == "__main__":
    main()

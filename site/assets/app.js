/* Cyber Digest dashboard. Plain JavaScript, no build step.
   Data: /data/intel.json (rows), /data/desc.json (descriptions, same order), /data/pt/*.json (Patch Tuesday).
   Live, on demand only: NVD (full record), FIRST EPSS (30-day history), PoC-in-GitHub (repo list). */
(function () {
'use strict';

/* ───────────── helpers ───────────── */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeUrl = u => /^https?:\/\//i.test(u || '') ? u : '#';
const DAY = 864e5, HOUR = 36e5;
const CVE_RX = /^CVE-\d{4}-\d{4,7}$/;
const GHSA_RX = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
const num = n => Number(n).toLocaleString('en-GB');
const pct = (p, d) => p == null ? '' : (p * 100 >= 10 || d === 0 ? Math.round(p * 100) : (p * 100).toFixed(p * 100 < 1 ? 2 : 1)) + '%';
const todayStart = () => Date.parse(new Date().toISOString().slice(0, 10));
function parseDate(s) {
  if (!s) return 0;
  s = String(s).trim();
  if (/^\d{4}-\d\d-\d\d$/.test(s)) return Date.parse(s + 'T00:00:00Z');
  if (/^\d{4}-\d\d-\d\d[ T][\d:.]+$/.test(s)) return Date.parse(s.replace(' ', 'T') + 'Z');
  const t = Date.parse(s);
  return isNaN(t) ? 0 : t;
}
const iso = ts => ts ? new Date(ts).toISOString().slice(0, 10) : '';
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
function fmtDate(ts, long) {
  if (!ts) return '';
  const d = new Date(ts);
  const s = d.getUTCDate() + ' ' + (long ? MONTHS : MON)[d.getUTCMonth()];
  return d.getUTCFullYear() === new Date().getUTCFullYear() && !long ? s : s + ' ' + d.getUTCFullYear();
}
function ago(ts) {
  if (!ts) return '';
  const s = (Date.now() - ts) / 1000;
  if (s < 90) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  if (s < 86400 * 14) return Math.round(s / 86400) + ' d ago';
  return fmtDate(ts);
}
function relDay(ts) {
  const d = Math.round((ts - todayStart()) / DAY);
  return d === 0 ? 'today' : d === 1 ? 'tomorrow' : d === -1 ? 'yesterday' : d > 0 ? 'in ' + d + ' days' : -d + ' days ago';
}
const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : (many || one + 's'));
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
async function getJSON(url, { timeout = 25000, cache = 'default' } = {}) {
  const c = new AbortController(), t = setTimeout(() => c.abort(), timeout);
  try {
    const r = await fetch(url, { signal: c.signal, cache });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}
const errText = e => !e ? 'unknown error' : e.name === 'AbortError' ? 'the request timed out' : /HTTP 4\d\d/.test(e.message) ? 'the source refused the request (' + e.message + ')' : /HTTP 5\d\d/.test(e.message) ? 'the source is having problems (' + e.message + ')' : /fetch|network|load failed/i.test(e.message) ? 'you appear to be offline' : e.message;
function download(name, text, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 800);
}
async function copyText(text, done) {
  try { await navigator.clipboard.writeText(text); toast(done || 'Copied'); }
  catch (e) {
    const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast(done || 'Copied'); } catch (_) { toast('Copy failed: select the text and copy it manually'); }
    ta.remove();
  }
}
function toast(m) {
  const t = $('#toast'); t.textContent = m; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2200);
}
const csvCell = v => { v = v == null ? '' : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };

/* ───────────── local storage (memory fallback when blocked) ───────────── */
const MEM = {};
const LS = (() => { try { localStorage.setItem('cd.t', '1'); localStorage.removeItem('cd.t'); return localStorage; } catch (e) { return null; } })();
const load = (k, d) => { try { const v = LS ? LS.getItem('cd.' + k) : MEM[k]; return v == null ? d : JSON.parse(v); } catch (e) { return d; } };
const save = (k, v) => { try { const s = JSON.stringify(v); if (LS) LS.setItem('cd.' + k, s); else MEM[k] = s; } catch (e) { /* quota */ } };

/* ───────────── preferences ───────────── */
// Calibrated on the live data: about 1 in 20 KEV entries reach 90+, and new CVEs need exploitation
// evidence or a high EPSS to leave Plan. Every weight is adjustable in Settings.
const WEIGHTS = {
  kev: 25, exploited: 15, ransomware: 8, epss: 20, cvss: 15, weaponised: 12, poc: 7,
  perimeter: 8, remote: 5, automatable: 3, due: 4, rising: 4, news: 4, watch: 10
};
const WEIGHT_INFO = [
  ['kev', 'Listed in CISA KEV', 'Exploited in the wild, confirmed by CISA.'],
  ['exploited', 'Exploitation reported elsewhere', 'Microsoft marks it exploited, or CISA SSVC says active exploitation, but it is not in KEV yet.'],
  ['ransomware', 'Ransomware use', 'CISA links the CVE to ransomware campaigns.'],
  ['epss', 'EPSS probability', 'Scaled by the square root of the 30-day exploitation probability, so 25% scores half the maximum.'],
  ['cvss', 'CVSS base score', 'Score out of 10, scaled to this weight.'],
  ['weaponised', 'Metasploit module', 'A ready-to-run exploit module exists.'],
  ['poc', 'Public exploit code', 'Proof-of-concept on GitHub, Exploit-DB or an NVD exploit reference. Not added on top of a Metasploit module.'],
  ['perimeter', 'Perimeter product', 'VPNs, firewalls, gateways, file transfer and mail servers: where most initial access happens.'],
  ['remote', 'Network, no credentials', 'CVSS says it can be reached over the network without privileges.'],
  ['automatable', 'Automatable', 'CISA SSVC says exploitation can be automated at scale.'],
  ['due', 'KEV deadline near', 'The CISA remediation date is within 14 days or passed in the last 30.'],
  ['rising', 'EPSS rising', 'Up 10 points or more in 7 days.'],
  ['news', 'In the news', 'Mentioned by name in a tracked headline.'],
  ['watch', 'Your stack', 'Matches a vendor, product or keyword on your watchlist.']
];
const P = {
  theme: load('theme', 'system'),
  watch: load('watch', []),
  saved: load('saved', {}),
  read: load('read', {}),
  weights: Object.assign({}, WEIGHTS, load('weights', {})),
  hiddenSources: load('hiddenSources', []),
  visit: load('visit', null)
};
const persist = k => save(k, P[k]);

/* ───────────── state ───────────── */
const S = {
  meta: null, vulns: [], map: new Map(), news: [], ghsa: [], iocs: {}, sources: {},
  generated: 0, descLoaded: false, loading: true, error: '', newsByCve: new Map(),
  pt: { index: null, months: {}, loading: {} }, live: { nvd: new Map(), epss: new Map(), poc: new Map(), busy: new Set() },
  stack: null, prevVisit: 0, seenKev: new Set(), firstVisit: false, fetchedAt: 0
};
// vulnerability list filters (mirrored in the URL so every view can be shared)
const F0 = { q: '', prio: '', sev: '', range: '', src: '', vendor: '', cwe: '', epss: 0, kev: false, weap: false, poc: false, edge: false, watch: false, ransom: false, unread: false, saved: false, due: false, rising: false, set: '', sort: 'score', dir: 'desc', limit: 60 };
const F = Object.assign({}, F0);
const N0 = { q: '', src: '', cat: '', unread: false, saved: false, watch: false, cve: false, limit: 50 };
const N = Object.assign({}, N0);

/* ───────────── weakness names (CWE) ───────────── */
const CWE = {
  'CWE-20': 'Improper input validation', 'CWE-22': 'Path traversal', 'CWE-23': 'Relative path traversal', 'CWE-35': 'Path traversal', 'CWE-59': 'Link following',
  'CWE-74': 'Injection', 'CWE-77': 'Command injection', 'CWE-78': 'OS command injection', 'CWE-79': 'Cross-site scripting', 'CWE-80': 'Cross-site scripting',
  'CWE-88': 'Argument injection', 'CWE-89': 'SQL injection', 'CWE-91': 'XML injection', 'CWE-94': 'Code injection', 'CWE-95': 'Eval injection', 'CWE-98': 'Remote file inclusion',
  'CWE-113': 'HTTP response splitting', 'CWE-116': 'Improper output encoding', 'CWE-119': 'Memory corruption', 'CWE-120': 'Buffer overflow', 'CWE-121': 'Stack buffer overflow',
  'CWE-122': 'Heap buffer overflow', 'CWE-125': 'Out-of-bounds read', 'CWE-129': 'Improper array index validation', 'CWE-134': 'Format string', 'CWE-190': 'Integer overflow',
  'CWE-191': 'Integer underflow', 'CWE-200': 'Information exposure', 'CWE-201': 'Information exposure', 'CWE-203': 'Observable discrepancy', 'CWE-209': 'Error message information leak',
  'CWE-250': 'Excessive privileges', 'CWE-254': 'Security feature bypass', 'CWE-255': 'Credential management', 'CWE-264': 'Access control error', 'CWE-266': 'Incorrect privilege assignment',
  'CWE-269': 'Privilege escalation', 'CWE-276': 'Incorrect default permissions', 'CWE-284': 'Improper access control', 'CWE-285': 'Improper authorisation',
  'CWE-287': 'Authentication bypass', 'CWE-288': 'Authentication bypass', 'CWE-290': 'Authentication bypass by spoofing', 'CWE-294': 'Capture-replay',
  'CWE-295': 'Improper certificate validation', 'CWE-306': 'Missing authentication', 'CWE-307': 'Brute force', 'CWE-311': 'Missing encryption',
  'CWE-312': 'Cleartext storage', 'CWE-319': 'Cleartext transmission', 'CWE-321': 'Hard-coded key', 'CWE-326': 'Weak encryption', 'CWE-327': 'Broken cryptography',
  'CWE-330': 'Weak randomness', 'CWE-338': 'Weak PRNG', 'CWE-345': 'Insufficient authenticity check', 'CWE-347': 'Signature not verified', 'CWE-352': 'Cross-site request forgery',
  'CWE-362': 'Race condition', 'CWE-367': 'Time-of-check time-of-use', 'CWE-369': 'Divide by zero', 'CWE-379': 'Insecure temporary file', 'CWE-384': 'Session fixation',
  'CWE-400': 'Resource exhaustion', 'CWE-401': 'Memory leak', 'CWE-415': 'Double free', 'CWE-416': 'Use after free', 'CWE-427': 'Uncontrolled search path',
  'CWE-428': 'Unquoted search path', 'CWE-434': 'Unrestricted file upload', 'CWE-436': 'Interpretation conflict', 'CWE-444': 'HTTP request smuggling',
  'CWE-470': 'Unsafe reflection', 'CWE-476': 'Null pointer dereference', 'CWE-494': 'Download without integrity check', 'CWE-502': 'Unsafe deserialisation',
  'CWE-521': 'Weak password requirements', 'CWE-522': 'Insufficiently protected credentials', 'CWE-532': 'Sensitive data in logs', 'CWE-552': 'Files exposed to external parties',
  'CWE-601': 'Open redirect', 'CWE-611': 'XML external entity', 'CWE-639': 'Insecure direct object reference', 'CWE-640': 'Weak password recovery',
  'CWE-662': 'Improper synchronisation', 'CWE-667': 'Improper locking', 'CWE-668': 'Exposure to wrong sphere', 'CWE-669': 'Incorrect resource transfer',
  'CWE-672': 'Use after expiry', 'CWE-674': 'Uncontrolled recursion', 'CWE-680': 'Integer overflow to buffer overflow', 'CWE-693': 'Protection mechanism failure',
  'CWE-697': 'Incorrect comparison', 'CWE-704': 'Type confusion', 'CWE-732': 'Incorrect permissions', 'CWE-754': 'Unchecked exceptional condition',
  'CWE-770': 'Unlimited resource allocation', 'CWE-772': 'Resource leak', 'CWE-776': 'XML entity expansion', 'CWE-787': 'Out-of-bounds write', 'CWE-798': 'Hard-coded credentials',
  'CWE-822': 'Untrusted pointer dereference', 'CWE-829': 'Untrusted functionality inclusion', 'CWE-833': 'Deadlock', 'CWE-835': 'Infinite loop',
  'CWE-843': 'Type confusion', 'CWE-862': 'Missing authorisation', 'CWE-863': 'Incorrect authorisation', 'CWE-908': 'Uninitialised resource', 'CWE-909': 'Missing initialisation',
  'CWE-912': 'Hidden functionality', 'CWE-913': 'Dynamic code control', 'CWE-915': 'Mass assignment', 'CWE-916': 'Weak password hashing', 'CWE-917': 'Expression language injection',
  'CWE-918': 'Server-side request forgery', 'CWE-922': 'Insecure storage', 'CWE-940': 'Unverified communication channel', 'CWE-1021': 'Clickjacking',
  'CWE-1188': 'Insecure default', 'CWE-1236': 'CSV injection', 'CWE-1321': 'Prototype pollution', 'CWE-1333': 'Regular expression denial of service', 'CWE-1390': 'Weak authentication'
};
const cweName = c => CWE[c] || '';
const SEV = { C: 'Critical', H: 'High', M: 'Medium', L: 'Low' };
const SEV_RANK = { C: 4, H: 3, M: 2, L: 1 };
const NV_STATUS = { A: 'Analysed', M: 'Modified', W: 'Awaiting analysis', U: 'Undergoing analysis', R: 'Received', D: 'Deferred', X: 'Rejected' };
const SSVC_E = { n: 'none', p: 'proof of concept', a: 'active' };
const MS_SEV = { C: 'Critical', I: 'Important', M: 'Moderate', L: 'Low' };
const MS_ASSESS = { D: 'Exploitation detected', M: 'Exploitation more likely', L: 'Exploitation less likely', U: 'Exploitation unlikely' };

/* ───────────── bands and signals ───────────── */
const BANDS = [
  ['act', 'Act now', 80, 'Fix or mitigate now: exploited or very likely to be, on something reachable.'],
  ['pri', 'Prioritise', 60, 'Schedule in the next patch window.'],
  ['plan', 'Plan', 35, 'Handle in normal patching.'],
  ['mon', 'Monitor', 0, 'Low risk today. Revisit if the evidence changes.']
];
const band = s => BANDS.find(b => s >= b[2]) || BANDS[3];

// The evidence strip: fixed positions, so the same column means the same thing everywhere.
const SIGNALS = [
  { k: 'K', g: 0, name: 'Known exploited', test: v => v.kev ? 2 : (v.msx || v.ssvcE === 'a') ? 1 : 0, why: v => v.kev ? 'In CISA KEV' : v.msx ? 'Microsoft reports exploitation' : 'CISA SSVC: active exploitation' },
  { k: 'R', g: 0, name: 'Ransomware use', test: v => v.kr ? 2 : 0 },
  { k: 'M', g: 0, name: 'Metasploit module', test: v => v.weap ? 2 : (v.xmn && v.xmn.length ? 1 : 0), why: v => v.weap ? 'Exploit module' : 'Auxiliary or scanner module only' },
  { k: 'P', g: 0, name: 'Public exploit code', test: v => v.poc ? 2 : 0 },
  { k: 'E', g: 1, name: 'EPSS probability', level: v => v.e, why: v => v.e == null ? 'No EPSS score' : pct(v.e) + ' chance of exploitation in 30 days' },
  { k: 'C', g: 1, name: 'CVSS', level: v => v.cv == null ? null : v.cv / 10, why: v => v.s != null ? 'CVSS ' + v.s.toFixed(1) : v.sv ? SEV[v.sv] + ' severity' : 'Not scored yet' },
  { k: 'N', g: 1, name: 'Network, no credentials', test: v => v.netNoAuth ? 2 : 0 },
  { k: 'A', g: 1, name: 'Automatable', test: v => v.auto ? 2 : 0 },
  { k: 'X', g: 1, name: 'Perimeter product', test: v => v.edge ? 2 : 0 },
  { k: 'D', g: 2, name: 'KEV deadline near', test: v => v.dueNear ? 2 : 0, why: v => dueText(v) },
  { k: '▲', g: 2, name: 'EPSS rising', test: v => v.rising ? 2 : 0, why: v => v.edelta != null ? 'EPSS ' + (v.edelta >= 0 ? 'up ' : 'down ') + Math.abs(Math.round(v.edelta * 100)) + ' points in 7 days' : '' },
  { k: 'H', g: 2, name: 'In the headlines', test: v => v.news ? 2 : 0, why: v => v.news ? plural(v.news, 'article') : '' },
  { k: 'W', g: 2, name: 'Your stack', test: v => v.watch.length ? 2 : 0, why: v => v.watch.join(', ') }
];
function dueText(v) {
  if (!v.kev || !v.dueTs) return '';
  const d = Math.round((v.dueTs - todayStart()) / DAY);
  return d < 0 ? 'KEV deadline passed ' + -d + (d === -1 ? ' day' : ' days') + ' ago' : d === 0 ? 'KEV deadline today' : 'KEV deadline in ' + d + (d === 1 ? ' day' : ' days');
}

/* ───────────── model ───────────── */
function decodeRows(j) {
  const f = j.fields || [];
  return (j.vulns || []).map(r => {
    const o = {};
    for (let i = 0; i < f.length && i < r.length; i++) if (r[i] != null) o[f[i]] = r[i];
    return o;
  });
}
function deriveTitle(v) {
  if (v.t) return v.t;
  const thing = v.p && v.p.length < 60 ? v.p : (v.v || '');
  const w = (v.cwe || []).map(cweName).find(Boolean);
  if (thing && w) return thing + ': ' + w.charAt(0).toLowerCase() + w.slice(1);
  if (v.d) { const s = v.d.split(/(?<=[.!?])\s/)[0]; return s.length > 120 ? s.slice(0, 117).replace(/\s\S*$/, '') + '…' : s; }
  return thing ? thing + ' vulnerability' : 'Vulnerability details pending';
}
function enrich(v) {
  v.cwe = v.cwe || [];
  v.kev = !!v.ka;
  v.ts = parseDate(v.ka || v.pub);
  v.pubTs = parseDate(v.pub);
  v.kaTs = parseDate(v.ka);
  v.dueTs = parseDate(v.kd);
  v.sevR = SEV_RANK[v.sv] || 0;
  v.cv = v.s != null ? v.s : ({ C: 9.5, H: 7.5, M: 5, L: 2 }[v.sv] ?? null);
  v.edelta = v.e != null && v.e7 != null ? v.e - v.e7 : null;
  v.msx = !!(v.ms && v.ms[0]);
  v.ssvcE = v.ssvc ? v.ssvc[0] : '';
  v.auto = !!(v.ssvc && v.ssvc[1] === 'y');
  v.netNoAuth = /(^|\/)AV:N/.test(v.vec || '') && /(^|\/)PR:N/.test(v.vec || '');
  v.weap = (v.xm || 0) > 0;
  v.poc = !!(v.xp || v.xe || v.xr || v.ssvcE === 'p');
  v.watch = v.watch || [];
  v.news = v.news || 0;
  v.title = deriveTitle(v);
  v.hay = '';
  return v;
}
function hay(v) {
  return [v.id, v.title, v.v, v.p, v.d, (v.cwe || []).join(' '), (v.cwe || []).map(cweName).join(' '), v.g ? v.g[0] + ' ' + v.g[1] + ' ' + v.g[2] : ''].join(' ').toLowerCase();
}
function dynamicFlags() {
  const t0 = todayStart();
  const terms = activeWatch().map(t => [t, t.toLowerCase()]);
  for (const v of S.vulns) {
    v.dueNear = v.kev && v.dueTs && v.dueTs >= t0 - 30 * DAY && v.dueTs <= t0 + 14 * DAY;
    v.rising = v.edelta != null && v.edelta >= 0.1;
    v.news = (S.newsByCve.get(v.id) || []).length;
    v.watch = terms.length ? terms.filter(t => matchTerm(v.hay, t[1])).map(t => t[0]) : [];
  }
  for (const n of S.news) n.watch = terms.length ? terms.filter(t => matchTerm(n.hay, t[1])).map(t => t[0]) : [];
}
// whole-word match, so "Ivanti" matches but "IT" does not hit every "item"
const termRx = new Map();
function matchTerm(h, t) {
  let rx = termRx.get(t);
  if (!rx) { rx = new RegExp('(^|[^a-z0-9])' + t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^a-z0-9])'); termRx.set(t, rx); }
  return rx.test(h);
}
const activeWatch = () => S.stack || P.watch;

function scoreOne(v, W) {
  W = W || P.weights;
  let s = 0; const parts = [];
  const add = (key, pts, label) => { if (pts >= 0.5) { s += pts; parts.push([key, Math.round(pts), label]); } };
  if (v.kev) add('kev', W.kev, 'Listed in CISA KEV: exploited in the wild');
  else if (v.msx) add('exploited', W.exploited, 'Microsoft reports exploitation in the wild');
  else if (v.ssvcE === 'a') add('exploited', W.exploited, 'CISA SSVC: active exploitation');
  if (v.kr) add('ransomware', W.ransomware, 'Used in ransomware campaigns');
  if (v.e != null) add('epss', W.epss * Math.sqrt(clamp(v.e, 0, 1)), 'EPSS ' + pct(v.e) + ' chance of exploitation in 30 days');
  if (v.cv != null) add('cvss', W.cvss * v.cv / 10, v.s != null ? 'CVSS ' + v.s.toFixed(1) + ' (' + SEV[v.sv || 'L'] + ')' : SEV[v.sv] + ' severity');
  if (v.weap) add('weaponised', W.weaponised, 'Metasploit exploit module available');
  else if (v.poc) add('poc', W.poc, 'Public exploit or proof-of-concept code');
  if (v.edge) add('perimeter', W.perimeter, 'Perimeter or internet-facing product');
  if (v.netNoAuth) add('remote', W.remote, 'Reachable over the network without credentials');
  if (v.auto) add('automatable', W.automatable, 'Automatable at scale (CISA SSVC)');
  if (v.dueNear) add('due', W.due, dueText(v));
  if (v.rising) add('rising', W.rising, 'EPSS up ' + Math.round(v.edelta * 100) + ' points in 7 days');
  if (v.news) add('news', W.news, 'Covered in ' + plural(v.news, 'tracked article'));
  if (v.watch.length) add('watch', W.watch, 'Matches your stack: ' + v.watch.join(', '));
  v.score = Math.min(100, Math.round(s));
  v.parts = parts;
  v.band = band(v.score)[0];
  return v;
}
function rescore() { for (const v of S.vulns) scoreOne(v); }

function linkNews() {
  const m = new Map();
  for (const n of S.news) for (const c of n.cv || []) { if (!m.has(c)) m.set(c, []); m.get(c).push(n); }
  S.newsByCve = m;
}
function rebuild() { dynamicFlags(); rescore(); }

/* ───────────── data loading ───────────── */
async function loadIntel(force) {
  S.loading = true; sr();
  try {
    const j = await getJSON('/data/intel.json', { cache: force ? 'no-cache' : 'default', timeout: 30000 });
    const gen = parseDate(j.generated);
    if (gen && gen === S.generated && !force) { S.loading = false; return; }
    S.meta = { generated: gen, kev: j.kev || {}, nvd: j.nvd || {}, epss: j.epss || {}, site: j.site || '' };
    S.generated = gen;
    S.sources = j.sources || {};
    const rows = decodeRows(j).map(enrich);
    S.vulns = rows; S.map = new Map(rows.map(v => [v.id, v]));
    S.ghsa = j.ghsa || [];
    S.iocs = j.iocs || {};
    S.news = (j.news || []).map(n => Object.assign(n, { ts: parseDate(n.d), hay: (n.t + ' ' + (n.x || '') + ' ' + n.s).toLowerCase(), watch: [] }));
    for (const v of rows) v.hay = hay(v);
    linkNews(); rebuild();
    S.error = ''; S.fetchedAt = Date.now(); S.loading = false;
    loadDesc(j.generated);
  } catch (e) {
    S.loading = false;
    S.error = errText(e);
  }
  sr();
}
async function loadDesc(gen) {
  try {
    const d = await getJSON('/data/desc.json', { timeout: 45000 });
    if (d.generated !== gen) return; // published between the two requests: the next refresh lines them up
    const list = d.d || [];
    S.vulns.forEach((v, i) => {
      if (list[i]) { v.d = list[i]; if (!v.t) v.title = deriveTitle(v); v.hay = hay(v); }
    });
    S.descLoaded = true;
    rebuild(); sr();
  } catch (e) { /* titles still work from vendor + weakness */ }
}
async function loadPTIndex() {
  if (S.pt.index || S.pt.loading.index) return;
  S.pt.loading.index = true;
  try { S.pt.index = await getJSON('/data/pt/index.json'); } catch (e) { S.pt.index = { error: errText(e), releases: [] }; }
  S.pt.loading.index = false; sr();
}
async function loadPTMonth(m) {
  if (!/^\d{4}-\d\d$/.test(m) || S.pt.months[m] || S.pt.loading[m]) return;
  S.pt.loading[m] = true; sr();
  try {
    const j = await getJSON('/data/pt/' + m + '.json');
    const f = j.fields;
    S.pt.months[m] = j.rows.map(r => {
      const o = {}; f.forEach((k, i) => { o[k] = r[i]; });
      return o;
    });
  } catch (e) { S.pt.months[m] = { error: errText(e) }; }
  S.pt.loading[m] = false; sr();
}
// A Patch Tuesday CVE that is not in the main snapshot becomes a light record the drawer can show.
function ptRecord(o, month) {
  let v = S.map.get(o.id);
  if (v) return v;
  v = enrich({ id: o.id, t: o.title, v: 'Microsoft', p: o.tag || '', s: o.cvss, sv: o.cvss >= 9 ? 'C' : o.cvss >= 7 ? 'H' : o.cvss >= 4 ? 'M' : o.cvss > 0 ? 'L' : undefined, vec: o.vec, pub: o.released, cwe: o.cwe || [], e: o.epss, ms: [o.exploited, o.disclosed, o.assess, month], stub: true });
  v.hay = hay(v);
  const terms = activeWatch().map(t => [t, t.toLowerCase()]);
  v.watch = terms.filter(t => matchTerm(v.hay, t[1])).map(t => t[0]);
  v.news = (S.newsByCve.get(v.id) || []).length;
  scoreOne(v);
  S.map.set(v.id, v);
  return v;
}
// Any CVE id can be opened: unknown ones become stubs and are filled from NVD live.
function stub(id) {
  let v = S.map.get(id);
  if (v) return v;
  v = enrich({ id, stub: true });
  v.hay = hay(v); scoreOne(v); S.map.set(id, v);
  return v;
}

/* ───────────── live lookups (drawer only, cached) ───────────── */
const nvdTimes = [];
async function nvdGate() { // the public NVD API allows 5 requests per 30 seconds per visitor
  for (;;) {
    const now = Date.now();
    while (nvdTimes.length && now - nvdTimes[0] > 30500) nvdTimes.shift();
    if (nvdTimes.length < 4) { nvdTimes.push(now); return; }
    await sleep(nvdTimes[0] + 30600 - now);
  }
}
async function liveNVD(id) {
  if (S.live.nvd.has(id) || !CVE_RX.test(id)) return;
  S.live.nvd.set(id, { busy: true });
  try {
    await nvdGate();
    const j = await getJSON('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + encodeURIComponent(id), { timeout: 30000 });
    const c = j.vulnerabilities && j.vulnerabilities[0] && j.vulnerabilities[0].cve;
    if (!c) { S.live.nvd.set(id, { missing: true }); return; }
    const m = c.metrics || {};
    const pick = a => a && a.length ? (a.find(x => x.type === 'Primary') || a[0]) : null;
    const mt = pick(m.cvssMetricV31) || pick(m.cvssMetricV40) || pick(m.cvssMetricV30) || pick(m.cvssMetricV2);
    const d = (mt && mt.cvssData) || {};
    const refs = (c.references || []).map(r => ({ url: r.url, tags: r.tags || [] }));
    const cpes = new Set();
    (c.configurations || []).forEach(cf => (cf.nodes || []).forEach(n => (n.cpeMatch || []).forEach(x => {
      if (!x.vulnerable) return;
      const p = (x.criteria || '').split(':');
      if (p[3]) cpes.add((p[3] + ' ' + (p[4] || '') + (p[5] && p[5] !== '*' && p[5] !== '-' ? ' ' + p[5] : '')).replace(/_/g, ' '));
    })));
    const aff = [];
    (c.affected || []).forEach(a => (a.affectedData || []).forEach(x => { if (x.vendor || x.product) aff.push([x.vendor, x.product].filter(Boolean).join(' ')); }));
    const ssvc = (m.ssvcV203 || [])[0];
    S.live.nvd.set(id, {
      desc: ((c.descriptions || []).find(x => x.lang === 'en') || {}).value || '',
      published: c.published, modified: c.lastModified, status: c.vulnStatus,
      score: d.baseScore, sev: d.baseSeverity || (mt && mt.baseSeverity), vector: d.vectorString || '', version: d.version || '',
      cwe: [...new Set((c.weaknesses || []).flatMap(w => (w.description || []).map(x => x.value)).filter(x => /^CWE-\d+$/.test(x)))],
      refs, cpes: [...cpes].slice(0, 30), affected: [...new Set(aff)].slice(0, 12),
      ssvc: ssvc ? Object.assign({}, ...((ssvc.ssvcData || {}).options || [])) : null,
      kev: c.cisaExploitAdd ? { added: c.cisaExploitAdd, due: c.cisaActionDue, action: c.cisaRequiredAction, name: c.cisaVulnerabilityName } : null
    });
  } catch (e) { S.live.nvd.set(id, { error: errText(e) }); }
}
async function liveEPSS(id) {
  if (S.live.epss.has(id) || !CVE_RX.test(id)) return;
  S.live.epss.set(id, { busy: true });
  try {
    const j = await getJSON('https://api.first.org/data/v1/epss?scope=time-series&cve=' + id, { timeout: 20000 });
    const d = (j.data || [])[0];
    if (!d) { S.live.epss.set(id, { series: [] }); return; }
    const pts = [{ d: d.date, v: +d.epss, p: +d.percentile }, ...(d['time-series'] || []).map(x => ({ d: x.date, v: +x.epss, p: +x.percentile }))]
      .filter(x => x.d && !isNaN(x.v)).sort((a, b) => a.d.localeCompare(b.d));
    S.live.epss.set(id, { series: pts.filter((x, i, a) => !i || x.d !== a[i - 1].d) });
  } catch (e) { S.live.epss.set(id, { error: errText(e) }); }
}
async function livePoC(id) {
  if (S.live.poc.has(id) || !CVE_RX.test(id)) return;
  S.live.poc.set(id, { busy: true });
  try {
    const y = id.split('-')[1];
    const r = await fetch('https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/' + y + '/' + id + '.json');
    if (r.status === 404) { S.live.poc.set(id, { repos: [] }); return; }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    const repos = (Array.isArray(j) ? j : []).map(x => ({ name: x.full_name || x.name || '', url: x.html_url, stars: x.stargazers_count || 0, desc: x.description || '', pushed: x.pushed_at || '' }))
      .filter(x => /^https:\/\/github\.com\//.test(x.url)).sort((a, b) => b.stars - a.stars);
    S.live.poc.set(id, { repos, total: repos.length });
  } catch (e) { S.live.poc.set(id, { error: errText(e) }); }
}

/* ───────────── icons ───────────── */
const IC = {
  today: '<path d="M4 5.5h16v14H4z"/><path d="M4 9.5h16M8.5 3v4M15.5 3v4"/><path d="m8.7 14.3 2.2 2.2 4.4-4.4"/>',
  vulns: '<path d="M12 3 19.5 6v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M12 8v4.5M12 15.6h.01"/>',
  pt: '<rect x="4" y="5" width="16" height="15" rx="1.5"/><path d="M4 9.5h16M8.5 3v4M15.5 3v4M9 13.5h2M13 13.5h2M9 16.5h2"/>',
  vendors: '<path d="M4 20V7l5-3v16M9 9l6-2v13M15 11l5 2v7M3 20h18"/>',
  trends: '<path d="M4 19.5h16"/><path d="m5 15 4-4 3.5 2.5L19 7"/><path d="M15 7h4v4"/>',
  news: '<path d="M5 5h11v14H7a2 2 0 0 1-2-2z"/><path d="M16 9h3v8a2 2 0 0 1-2 2"/><path d="M8 9h5M8 12.5h5M8 16h3"/>',
  iocs: '<circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  watch: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  saved: '<path d="M6.5 3.5h11v17l-5.5-4-5.5 4z"/>',
  brief: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 12.5h6M9 16h6"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  ext: '<path d="M14 4h6v6M20 4l-9 9"/><path d="M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  link: '<path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/>',
  bookmark: '<path d="M6.5 3.5h11v17l-5.5-4-5.5 4z"/>',
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  up: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z"/>',
  auto: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5v17" /><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor" stroke="none"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.8h.01"/>',
  download: '<path d="M12 4v11M7 10.5l5 5 5-5M5 20h14"/>',
  print: '<path d="M7 9V3.5h10V9"/><rect x="4" y="9" width="16" height="7.5" rx="1.5"/><path d="M7 14h10v6.5H7z"/>',
  cal: '<rect x="4" y="5" width="16" height="15" rx="1.5"/><path d="M4 9.5h16M8.5 3v4M15.5 3v4"/>',
  share: '<circle cx="18" cy="5.5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="18.5" r="2.5"/><path d="m8.2 10.8 7.6-4M8.2 13.2l7.6 4"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14.5-4.5M4 13a8 8 0 0 0 14.5 4.5"/><path d="M20 4v7h-7M4 20v-7h7"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  arrowR: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  more: '<rect x="4" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.6"/>',
  rss: '<path d="M5 5a14 14 0 0 1 14 14M5 11a8 8 0 0 1 8 8"/><circle cx="6" cy="18" r="1.4" fill="currentColor" stroke="none"/>'
};
const MARK = '<svg class="brand-mark" viewBox="0 0 28 28" aria-hidden="true"><path d="M3 9 14 3l11 6"/><path d="M3 14l11-6 11 6" opacity=".7"/><path d="M3 19l11-6 11 6" opacity=".45"/><circle cx="14" cy="23" r="1.8"/></svg>';
// Apple keyboards say ⌘, everyone else Ctrl (theme.js sets the class before first paint)
const IS_MAC = document.documentElement.classList.contains('mac');
const MOD = IS_MAC ? '⌘' : 'Ctrl';
const hhmm = ts => new Date(ts).toISOString().slice(11, 16);
// "17:24 UTC" today, "3 Dec, 17:24 UTC" for anything older
const stamp = ts => (ts < todayStart() ? fmtDate(ts) + ', ' : '') + hhmm(ts) + ' UTC';
// Data freshness. New data is due every 2 hours, so over 3 hours old means a scheduled run was missed.
const LATE = 3 * HOUR, STALE = 8 * HOUR;
const dataAge = () => S.generated ? Date.now() - S.generated : 0;
const ageDot = () => { const a = dataAge(); return a > STALE ? ' bad' : a > LATE ? ' warn' : ''; };
// Data age reads "40 min ago", not "18:45 UTC": a bare time looks like a clock that is wrong.
// The exact time is the tooltip; updateChrome() keeps the wording current while the page stays open.
const agoTime = ts => `<time class="ago" datetime="${new Date(ts).toISOString()}" title="${esc('Data snapshot ' + stamp(ts) + '. New data every 2 hours.')}">${ago(ts)}</time>`;
// The console's badge: Live while the data is under 3 hours old, then Delayed (amber, red after 8 hours)
const liveBadge = () => {
  const a = dataAge();
  return `<span class="live${a > STALE ? ' stale' : a > LATE ? ' late' : ''}"><i class="dot${ageDot()}"></i>${a > LATE ? 'Delayed' : 'Live'}${S.generated ? ' · ' + agoTime(S.generated) : ''}</span>`;
};
const icon = (n, cls) => `<svg class="i${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" aria-hidden="true">${IC[n] || ''}</svg>`;

/* ───────────── small components ───────────── */
function scoreBadge(v, big) {
  const b = band(v.score);
  return `<span class="score b-${b[0]}${big ? ' big' : ''}" title="Priority ${v.score} of 100: ${b[1]}"><b>${v.score}</b>${big ? `<span>${b[1]}</span>` : ''}</span>`;
}
function bandChip(key) {
  const b = BANDS.find(x => x[0] === key);
  return `<span class="bchip b-${key}"><i></i>${b[1]}</span>`;
}
function strip(v, opts) {
  let h = '', g = 0, on = [];
  for (const s of SIGNALS) {
    if (s.g !== g) { h += '<span class="ev-gap"></span>'; g = s.g; }
    if (s.level) {
      const l = s.level(v);
      const lv = l == null ? -1 : clamp(l, 0, 1);
      if (lv >= 0.1 || (s.k === 'E' && lv >= 0.05)) on.push(s.name + ' ' + (s.k === 'E' ? pct(v.e) : v.s != null ? v.s.toFixed(1) : SEV[v.sv]));
      h += `<span class="ev-c lvl${lv < 0 ? ' na' : ''}" data-k="${s.k}" title="${esc(s.name + ': ' + s.why(v))}"><i style="height:${lv < 0 ? 0 : Math.max(8, Math.round(lv * 100))}%"></i></span>`;
    } else {
      const t = s.test(v);
      if (t) on.push(s.name);
      h += `<span class="ev-c${t === 2 ? ' on' : t === 1 ? ' half' : ''}" data-k="${s.k}" title="${esc(s.name + (t ? ': ' + (s.why ? s.why(v) : 'yes') : ': not seen'))}"></span>`;
    }
  }
  return `<span class="ev${opts && opts.big ? ' big' : ''}" role="img" aria-label="${esc('Evidence: ' + (on.length ? on.join(', ') : 'none yet'))}">${h}</span>`;
}
function stripHead() {
  let h = '', g = 0;
  for (const s of SIGNALS) {
    if (s.g !== g) { h += '<span class="ev-gap"></span>'; g = s.g; }
    h += `<span class="ev-c lbl" data-k="${s.k}" title="${esc(s.name)}"></span>`;
  }
  return `<span class="ev head" aria-hidden="true">${h}</span>`;
}
function epssCell(v) {
  if (v.e == null) return '<span class="faint">–</span>';
  const r = v.rising ? `<span class="up" title="Up ${Math.round(v.edelta * 100)} points in 7 days">▲${Math.round(v.edelta * 100)}</span>` : '';
  return `<span class="epss" title="EPSS ${(v.e * 100).toFixed(2)}%, percentile ${Math.round((v.ep || 0) * 100)}"><span class="track"><i style="width:${Math.max(3, v.e * 100)}%"></i></span><span class="n">${pct(v.e)}</span>${r}</span>`;
}
function cvssCell(v) {
  if (v.s == null && !v.sv) return '<span class="faint" title="Not scored by NVD or the CNA yet">–</span>';
  return `<span class="cvss sev-${v.sv || 'N'}" title="${esc((SEV[v.sv] || 'Unrated') + (v.s != null ? ' ' + v.s.toFixed(1) : ''))}">${v.s != null ? v.s.toFixed(1) : SEV[v.sv]}<small>${v.s != null ? SEV[v.sv] || '' : ''}</small></span>`;
}
function vendorLine(v) {
  const vend = v.v ? `<a class="vlink" href="#vendor/${encodeURIComponent(v.v)}" data-act="vendorLink">${esc(v.v)}</a>` : '';
  const prod = v.p && v.p !== v.v ? esc(v.p) : '';
  return vend && prod ? vend + '<span class="sl">/</span>' + prod : vend || prod || '<span class="faint">Vendor not identified yet</span>';
}
function dateCell(v) {
  if (v.kev) return `<span title="Added to CISA KEV ${esc(v.ka)}">${fmtDate(v.kaTs)}</span>`;
  return `<span title="Published ${esc(v.pub || '')}">${fmtDate(v.pubTs)}</span>`;
}
function rowHTML(v, opt) {
  opt = opt || {};
  const k = 'cve:' + v.id, sv = !!P.saved[k], unread = !P.read[k];
  const due = v.kev && v.dueTs && opt.due ? `<span class="due ${v.dueTs < todayStart() ? 'over' : v.dueTs - todayStart() <= 3 * DAY ? 'soon' : ''}">${esc(dueText(v).replace('KEV deadline ', 'Due '))}</span>` : '';
  return `<div class="row b-${v.band}${unread ? ' unread' : ''}" data-act="open" data-id="${esc(v.id)}" tabindex="-1">
<span class="c-score">${scoreBadge(v)}</span>
<span class="c-main"><span class="l1"><button type="button" class="cid" data-act="open" data-id="${esc(v.id)}">${esc(v.id)}</button>${v.kev ? '<span class="tag kev" title="In CISA KEV">KEV</span>' : ''}${due}</span><span class="l2">${esc(v.title)}</span><span class="l3">${vendorLine(v)}</span></span>
<span class="c-ev">${strip(v)}</span>
<span class="c-cvss">${cvssCell(v)}</span>
<span class="c-epss">${epssCell(v)}</span>
<span class="c-date">${dateCell(v)}</span>
<button type="button" class="ib save${sv ? ' on' : ''}" data-act="save" data-key="${esc(k)}" aria-pressed="${sv}" aria-label="${sv ? 'Remove from saved' : 'Save'} ${esc(v.id)}" title="${sv ? 'Saved' : 'Save'}">${icon('bookmark')}</button>
</div>`;
}
function tableHead(sortable) {
  const th = (k, l, cls) => sortable ? `<button type="button" class="th-s${F.sort === k ? ' on' : ''}${cls ? ' ' + cls : ''}" data-act="sort" data-k="${k}" aria-label="Sort by ${l}">${l}${F.sort === k ? icon(F.dir === 'desc' ? 'down' : 'up') : ''}</button>` : `<span class="${cls || ''}">${l}</span>`;
  return `<div class="row head" role="presentation"><span class="c-score">${th('score', 'Priority')}</span><span class="c-main">${th('vendor', 'Vulnerability')}</span><span class="c-ev"><span class="ev-h">Evidence <button type="button" class="ib xs" data-act="howScore" aria-label="What the evidence columns mean">${icon('info')}</button></span>${stripHead()}</span><span class="c-cvss">${th('cvss', 'CVSS')}</span><span class="c-epss">${th('epss', 'EPSS')}</span><span class="c-date">${th('date', 'Date')}</span><span class="c-sv"></span></div>`;
}
function miniRow(v, right) {
  return `<div class="mrow b-${v.band}" data-act="open" data-id="${esc(v.id)}">
${scoreBadge(v)}<span class="m-main"><span class="l1"><button type="button" class="cid" data-act="open" data-id="${esc(v.id)}">${esc(v.id)}</button>${v.kev ? '<span class="tag kev">KEV</span>' : ''}</span><span class="l2">${esc(v.title)}</span></span>
<span class="m-r">${right != null ? right : strip(v)}</span></div>`;
}
// Today's work queue: one roomy row per item, evidence on the right
function queueRow(v) {
  const k = 'cve:' + v.id, sv = !!P.saved[k], unread = !P.read[k], t0 = todayStart();
  let due = '';
  if (v.kev && v.dueTs && v.dueTs >= t0 - 30 * DAY && v.dueTs <= t0 + 14 * DAY) {
    const d = Math.round((v.dueTs - t0) / DAY);
    due = `<span class="due ${d < 0 ? 'over' : d <= 3 ? 'soon' : ''}" title="${esc(dueText(v))}">${d < 0 ? -d + 'd overdue' : d === 0 ? 'due today' : 'due ' + relDay(v.dueTs)}</span>`;
  }
  const w = v.watch.length ? `<span class="tag w" title="${esc('Matches your stack: ' + v.watch.join(', '))}">Your stack</span>` : '';
  return `<div class="qrow b-${v.band}${unread ? ' unread' : ''}" data-act="open" data-id="${esc(v.id)}" tabindex="-1">
<span class="q-s">${scoreBadge(v)}</span>
<span class="q-m"><span class="l1"><button type="button" class="cid" data-act="open" data-id="${esc(v.id)}">${esc(v.id)}</button>${v.kev ? '<span class="tag kev" title="In CISA KEV">KEV</span>' : ''}${due}${w}</span><span class="l2">${esc(v.title)}</span><span class="l3">${vendorLine(v)}</span></span>
<span class="q-e">${strip(v)}</span>
<button type="button" class="ib save${sv ? ' on' : ''}" data-act="save" data-key="${esc(k)}" aria-pressed="${sv}" aria-label="${sv ? 'Remove from saved' : 'Save'} ${esc(v.id)}" title="${sv ? 'Saved' : 'Save'}">${icon('bookmark')}</button>
</div>`;
}
function newsRow(n, compact) {
  const k = 'news:' + n.u, sv = !!P.saved[k], read = !!P.read[k];
  const cves = (n.cv || []).slice(0, compact ? 2 : 6).map(c => `<button type="button" class="chip cve" data-act="open" data-id="${esc(c)}">${esc(c)}</button>`).join('');
  const w = (n.watch || []).map(t => `<span class="chip w">${esc(t)}</span>`).join('');
  return `<div class="nrow${read ? ' read' : ''}">
<div class="n-main"><a class="n-t" href="${esc(safeUrl(n.u))}" target="_blank" rel="noopener noreferrer" data-act="newsOpen" data-key="${esc(k)}">${esc(n.t)}</a>
${!compact && n.x ? `<p class="n-x">${esc(n.x)}</p>` : ''}
<div class="n-m"><span class="src src-${esc(n.c)}">${esc(n.s)}</span><span>${ago(n.ts)}</span>${cves}${w}</div></div>
${compact ? '' : `<button type="button" class="ib save${sv ? ' on' : ''}" data-act="save" data-key="${esc(k)}" aria-pressed="${sv}" aria-label="${sv ? 'Remove from saved' : 'Save article'}">${icon('bookmark')}</button>`}
</div>`;
}
const panel = (title, right, body, cls) => `<section class="panel${cls ? ' ' + cls : ''}"><header class="ph"><h2>${title}</h2>${right || ''}</header>${body}</section>`;
const more = (href, label) => `<a class="more" href="${href}">${label || 'See all'}</a>`;
function empty(msg, action) { return `<div class="empty"><p>${msg}</p>${action || ''}</div>`; }
function loadingBlock(lines) { return `<div class="loading" aria-busy="true">${Array.from({ length: lines || 4 }, (_, i) => `<span style="width:${88 - i * 13}%"></span>`).join('')}</div>`; }

/* ───────────── charts (SVG, no libraries) ───────────── */
// Columns grow from one baseline, 4px rounded data-end, capped at 24px thick, hover/focus tooltips.
function columns(items, opt) {
  opt = opt || {};
  const n = items.length;
  if (!n) return '';
  const mx = Math.max(1, ...items.map(x => x.n));
  const cols = items.map(it => {
    const tip = esc(it.tip || (it.label + ': ' + it.n));
    const h = it.n ? Math.max(3, it.n / mx * 100) : 0;
    const live = it.n && opt.act;
    return `<${live ? 'button type="button"' : 'span role="img"'} class="col${live ? ' link' : ''}" ${live ? `data-act="${opt.act}" data-k="${esc(it.key)}"` : ''} data-tip="${tip}" aria-label="${tip}"><i${h ? ` style="height:${h.toFixed(1)}%"` : ' class="z"'}></i></${live ? 'button' : 'span'}>`;
  }).join('');
  return `<figure class="chart"><div class="cols" style="height:${opt.h || 120}px" role="group" aria-label="${esc(opt.label || '')}">${cols}</div>
<figcaption class="axis"><span>${esc(items[0].short || items[0].label)}</span><span>Peak ${num(mx)}${opt.unit ? ' ' + opt.unit : ''} a ${opt.per || (n > 26 && n < 32 ? 'day' : 'month')}</span><span>${esc(items[n - 1].short || items[n - 1].label)}</span></figcaption></figure>`;
}
// Horizontal bars: label, track, value at the tip. One series, one colour.
function hbars(items, opt) {
  opt = opt || {};
  if (!items.length) return empty('Nothing to chart yet.');
  const mx = Math.max(1, ...items.map(x => x.n));
  return `<div class="hbars">${items.map(it => {
    const tag = opt.act ? 'button' : 'div';
    return `<${tag} ${opt.act ? `type="button" data-act="${opt.act}" data-k="${esc(it.key)}"` : ''} class="hb" title="${esc(it.label + ': ' + num(it.n) + (it.sub ? ' (' + it.sub + ')' : ''))}"><span class="hb-l">${esc(it.label)}${it.sub ? ` <small>${esc(it.sub)}</small>` : ''}</span><span class="hb-t"><i style="width:${Math.max(1.5, it.n / mx * 100)}%"></i></span><span class="hb-n">${num(it.n)}</span></${tag}>`;
  }).join('')}</div>`;
}
// Tall segmented bar: one whole split into ordered parts, share printed inside when it fits.
function segbar(parts, opt) {
  opt = opt || {};
  const tot = parts.reduce((a, p) => a + p.n, 0) || 1;
  const segs = parts.filter(p => p.n).map(p => {
    const share = p.n / tot * 100;
    const lbl = share >= 9 ? `<span>${Math.round(share)}%</span>` : '';
    const tag = opt.act ? 'button' : 'span';
    return `<${tag} ${opt.act ? `type="button" data-act="${opt.act}" data-k="${esc(p.key)}"` : ''} class="seg ${p.cls}" style="flex:${p.n} 1 0" title="${esc(p.label + ': ' + num(p.n) + ' (' + Math.round(share) + '%)')}" aria-label="${esc(p.label + ': ' + num(p.n) + ', ' + Math.round(share) + ' percent')}">${lbl}</${tag}>`;
  }).join('');
  const legend = parts.map(p => `<span class="lg"><i class="${p.cls}"></i>${esc(p.label)} <b>${num(p.n)}</b></span>`).join('');
  return `<div class="segbar${opt.thin ? ' thin' : ''}">${segs}</div>${opt.legend === false ? '' : `<div class="legend">${legend}</div>`}`;
}
// EPSS history: 2px line, 10% wash, end dot with surface ring, crosshair tooltip.
function sparkline(pts) {
  if (!pts || pts.length < 2) return '';
  const W = 520, H = 120, pt = 14, pb = 22, pl = 0, pr = 8;
  const vs = pts.map(p => p.v), lo = 0, hi = Math.max(0.0001, ...vs) * 1.15;
  const X = i => pl + i / (pts.length - 1) * (W - pl - pr), Y = v => pt + (1 - (v - lo) / (hi - lo)) * (H - pt - pb);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)},${Y(p.v).toFixed(1)}`).join('');
  const area = line + `L${X(pts.length - 1).toFixed(1)},${H - pb}L${X(0)},${H - pb}Z`;
  const last = pts[pts.length - 1], first = pts[0];
  const data = esc(JSON.stringify(pts.map(p => [p.d, p.v])));
  return `<figure class="chart spark" data-pts="${data}"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc('EPSS from ' + pct(first.v) + ' on ' + first.d + ' to ' + pct(last.v) + ' on ' + last.d)}">
<line class="base" x1="0" x2="${W}" y1="${H - pb + .5}" y2="${H - pb + .5}"/>
<path class="area" d="${area}"/><path class="line" d="${line}"/>
<line class="xhair" x1="0" x2="0" y1="${pt}" y2="${H - pb}" visibility="hidden"/>
<circle class="dot" cx="${X(pts.length - 1)}" cy="${Y(last.v)}" r="4"/>
<rect class="hit" x="0" y="0" width="${W}" height="${H}"/></svg>
<div class="axis"><span>${esc(first.d)}</span><span>Now ${pct(last.v)}</span><span>${esc(last.d)}</span></div></figure>`;
}

/* ───────────── tooltip (hover, focus and tap) ───────────── */
const tipEl = () => $('#tip');
function tipShow(target, html, x, y) {
  const t = tipEl(); t.innerHTML = html; t.hidden = false;
  const r = target.getBoundingClientRect();
  const w = t.offsetWidth, h = t.offsetHeight;
  let px = x != null ? x - w / 2 : r.left + r.width / 2 - w / 2;
  let py = (y != null ? y : r.top) - h - 10;
  if (py < 6) py = (y != null ? y : r.bottom) + 14;
  t.style.left = clamp(px, 6, innerWidth - w - 6) + 'px';
  t.style.top = clamp(py, 6, innerHeight - h - 6) + 'px';
}
function tipHide() { const t = tipEl(); if (t) t.hidden = true; }
document.addEventListener('pointerover', e => {
  const g = e.target.closest && e.target.closest('[data-tip]');
  if (g) tipShow(g, esc(g.getAttribute('data-tip')));
});
document.addEventListener('pointerout', e => { const g = e.target.closest && e.target.closest('[data-tip]'); if (g && !g.contains(e.relatedTarget)) tipHide(); });
document.addEventListener('focusin', e => { const g = e.target.closest && e.target.closest('[data-tip]'); if (g) tipShow(g, esc(g.getAttribute('data-tip'))); });
document.addEventListener('focusout', e => { if (e.target.closest && e.target.closest('[data-tip]')) tipHide(); });
document.addEventListener('pointermove', e => {
  const f = e.target.closest && e.target.closest('.spark');
  if (!f) return;
  const svg = f.querySelector('svg'), pts = JSON.parse(f.getAttribute('data-pts') || '[]');
  if (!svg || pts.length < 2) return;
  const r = svg.getBoundingClientRect();
  const i = clamp(Math.round((e.clientX - r.left) / r.width * (pts.length - 1)), 0, pts.length - 1);
  const x = i / (pts.length - 1) * (520 - 8);
  const xl = svg.querySelector('.xhair'); xl.setAttribute('x1', x); xl.setAttribute('x2', x); xl.setAttribute('visibility', 'visible');
  tipShow(svg, `<b>${pct(pts[i][1])}</b> <span>${esc(pts[i][0])}</span>`, r.left + x / 520 * r.width, r.top + 10);
});
document.addEventListener('pointerleave', e => {
  if (e.target && e.target.classList && e.target.classList.contains('spark')) { const xl = e.target.querySelector('.xhair'); if (xl) xl.setAttribute('visibility', 'hidden'); tipHide(); }
}, true);
window.addEventListener('scroll', tipHide, true);

/* ───────────── filtering ───────────── */
const byScore = (a, b) => b.score - a.score || b.ts - a.ts || (a.id < b.id ? -1 : 1);
const byDate = (a, b) => b.ts - a.ts || b.score - a.score;
function filtered(list) {
  const q = F.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const now = Date.now(), t0 = todayStart();
  const rng = F.range ? +F.range : 0;
  const vend = F.vendor.trim().toLowerCase();
  let cwe = F.cwe.trim().toUpperCase(); if (/^\d+$/.test(cwe)) cwe = 'CWE-' + cwe;
  const sevOk = v => !F.sev || (F.sev === 'none' ? !v.sv : F.sev.endsWith('+') ? v.sevR >= SEV_RANK[F.sev[0]] : v.sv === F.sev);
  const prioOk = v => !F.prio || (F.prio === 'mon' ? v.score < 35 : v.score >= +F.prio);
  const out = (list || S.vulns).filter(v => {
    if (!prioOk(v) || !sevOk(v)) return false;
    if (rng && v.ts < now - rng * DAY) return false;
    if (F.src === 'kev' && !v.kev) return false;
    if (F.src === 'new' && !(v.pubTs >= now - 7 * DAY)) return false;
    if (F.src === 'ghsa' && !v.g) return false;
    if (F.src === 'ms' && !v.ms) return false;
    if (F.kev && !v.kev) return false;
    if (F.weap && !v.weap) return false;
    if (F.poc && !(v.poc || v.weap)) return false;
    if (F.edge && !v.edge) return false;
    if (F.watch && !v.watch.length) return false;
    if (F.ransom && !v.kr) return false;
    if (F.due && !(v.kev && v.dueTs && v.dueTs >= t0 - 30 * DAY && v.dueTs <= t0 + 14 * DAY)) return false;
    if (F.rising && !v.rising) return false;
    if (F.unread && P.read['cve:' + v.id]) return false;
    if (F.saved && !P.saved['cve:' + v.id]) return false;
    if (F.epss && !(v.e != null && v.e * 100 >= F.epss)) return false;
    if (F.set && F.set.startsWith('kday:') && !(v.ka || '').startsWith(F.set.slice(5))) return false;
    if (vend && !((v.v || '').toLowerCase().includes(vend) || (v.p || '').toLowerCase().includes(vend))) return false;
    if (cwe && !v.cwe.includes(cwe)) return false;
    for (const t of q) if (!v.hay.includes(t)) return false;
    return true;
  });
  const dir = F.dir === 'asc' ? 1 : -1;
  const key = {
    score: v => v.score, date: v => v.ts, epss: v => v.e == null ? -1 : v.e, cvss: v => v.cv == null ? -1 : v.cv,
    due: v => v.dueTs || 9e15, rise: v => v.edelta == null ? -9 : v.edelta, vendor: v => (v.v || '~').toLowerCase()
  }[F.sort] || (v => v.score);
  out.sort((a, b) => { const x = key(a), y = key(b); return x < y ? -dir : x > y ? dir : byScore(a, b); });
  return out;
}
const FILTER_KEYS = ['q', 'prio', 'sev', 'range', 'src', 'vendor', 'cwe', 'epss', 'kev', 'weap', 'poc', 'edge', 'watch', 'ransom', 'unread', 'saved', 'due', 'rising', 'set', 'sort', 'dir'];
function filterQuery() {
  const p = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    const v = F[k], d = F0[k];
    if (v === d) continue;
    p.set(k, typeof v === 'boolean' ? '1' : String(v));
  }
  if (S.stack) p.set('stack', S.stack.join(','));
  const s = p.toString();
  return s ? '?' + s : '';
}
// Values from the URL are untrusted: each is checked against a whitelist or pattern before use.
function applyFilterQuery(params) {
  Object.assign(F, F0);
  const ok = {
    prio: /^(80|60|35|mon)$/, sev: /^(C|H|M|L|H\+|M\+|none)$/, range: /^(1|7|30|90|365)$/, src: /^(kev|new|ghsa|ms)$/,
    epss: /^(5|10|20|30|50|70|90)$/, sort: /^(score|date|epss|cvss|due|rise|vendor)$/, dir: /^(asc|desc)$/, set: /^kday:\d{4}(-\d\d){0,2}$/
  };
  for (const [k, v] of params) {
    if (!(k in F0) || k === 'limit') continue;
    if (typeof F0[k] === 'boolean') F[k] = v === '1';
    else if (k === 'q' || k === 'vendor' || k === 'cwe') F[k] = v.slice(0, 80);
    else if (ok[k] && ok[k].test(v)) F[k] = k === 'epss' ? +v : v;
  }
}
function goVulns(patch) {
  Object.assign(F, F0, patch || {});
  const h = '#vulns' + filterQuery();
  if (location.hash === h) route(); else location.hash = h;
}
function vulnsLink(patch) {
  const save = Object.assign({}, F);
  Object.assign(F, F0, patch);
  const h = '#vulns' + filterQuery();
  Object.assign(F, save);
  return h;
}

/* ───────────── views ───────────── */
const NAV = [
  ['Triage', [['today', 'today', 'Today'], ['vulns', 'vulns', 'Vulnerabilities'], ['patch-tuesday', 'pt', 'Patch Tuesday']]],
  ['Context', [['vendors', 'vendors', 'Vendors'], ['trends', 'trends', 'Trends'], ['news', 'news', 'News'], ['iocs', 'iocs', 'Indicators']]],
  ['Yours', [['watchlist', 'watch', 'Watchlist'], ['saved', 'saved', 'Saved'], ['brief', 'brief', 'Daily brief']]]
];
const VIEWS = {
  today: ['Today', viewToday], vulns: ['Vulnerabilities', viewVulns], cve: ['Vulnerability', viewCve], vendors: ['Vendors', viewVendors],
  vendor: ['Vendor', viewVendor], 'patch-tuesday': ['Patch Tuesday', viewPT], trends: ['Trends', viewTrends], news: ['News', viewNews],
  iocs: ['Indicators', viewIOCs], watchlist: ['Watchlist', viewWatch], saved: ['Saved', viewSaved], brief: ['Daily brief', viewBrief],
  settings: ['Settings and sources', viewSettings]
};
let cur = 'today', param = '';
// Page headings: what the view is for, in one line
const PAGES = {
  vulns: ['Triage', 'Vulnerabilities', () => `Every CVE in the snapshot${S.vulns.length ? ', ' + num(S.vulns.length) + ' of them' : ''}, ranked 0 to 100 from exploitation, exploit code, EPSS and exposure. Filter, sort, export or share exactly this view.`],
  'patch-tuesday': ['Triage', 'Patch Tuesday', 'Microsoft\'s monthly releases from the MSRC API, ranked with the same evidence as everything else, so the zero-days surface first.'],
  vendors: ['Context', 'Vendors', 'Who ships the most exploited bugs, how recently, and what is new from each of them.'],
  trends: ['Context', 'Trends', 'How exploitation has moved over time: vendors, weaknesses, severity and how fast CVEs reach the KEV list.'],
  news: ['Context', 'News', () => { const n = S.sources.news && S.sources.news.feeds ? Object.keys(S.sources.news.feeds).length : 0; return `Headlines from ${n ? num(n) : 'dozens of'} security news, research and advisory feeds, linked to the CVEs they mention.`; }],
  iocs: ['Context', 'Indicators', 'Botnet command servers, malware URLs and samples from abuse.ch, ready to copy as a blocklist.'],
  watchlist: ['Yours', 'Watchlist', 'The vendors and products you run. Anything that matches ranks higher everywhere and shows first on Today.'],
  saved: ['Yours', 'Saved', 'Vulnerabilities and headlines you bookmarked on this device.'],
  brief: ['Yours', 'Daily brief', 'A two-page summary for the morning stand-up: print it, save it as a PDF, or paste it into Teams or Slack.'],
  settings: ['Settings', 'Settings and sources', 'Appearance, scoring weights, your data on this device and the health of every source.']
};
function pageHeadHTML() {
  const p = PAGES[cur];
  if (!p) return '';
  return `<header class="page-h"><p class="eyebrow"><i></i>${p[0]}</p><h1>${p[1]}</h1><p class="page-d">${typeof p[2] === 'function' ? p[2]() : p[2]}</p></header>`;
}

function stateBlock() {
  if (S.error && !S.vulns.length) return `<div class="err"><p><b>The data could not be loaded:</b> ${esc(S.error)}.</p><button type="button" class="btn" data-act="refresh">${icon('refresh')}Try again</button></div>`;
  return loadingBlock(6);
}

/* Today */
function nextPatchTuesday(from) {
  const d = new Date(from || Date.now());
  for (let i = 0; i < 3; i++) {
    const y = d.getUTCFullYear(), m = d.getUTCMonth() + i;
    const first = new Date(Date.UTC(y, m, 1));
    const pt = Date.UTC(first.getUTCFullYear(), first.getUTCMonth(), 1 + ((2 - first.getUTCDay() + 7) % 7) + 7);
    if (pt >= todayStart()) return pt;
  }
}
// Returns the parts renderToday() writes into the hero that index.html ships. With no data yet it returns
// nothing for the hero, so the shell stays exactly as first painted.
function viewToday() {
  if (!S.vulns.length) return S.error ? { urg: '<b class="lvl l-elev">No data</b><span>The latest snapshot did not load, so there is no threat level yet.</span>', con: opsConsole(null, 'Unavailable'), rest: stateBlock() } : {};
  const now = Date.now(), t0 = todayStart(), d7 = now - 7 * DAY, d30 = now - 30 * DAY;
  const kev7 = S.vulns.filter(v => v.kev && v.kaTs >= t0 - 6 * DAY);
  const kevPrev = S.vulns.filter(v => v.kev && v.kaTs >= t0 - 13 * DAY && v.kaTs < t0 - 6 * DAY).length;
  const act30 = S.vulns.filter(v => v.score >= 80 && v.ts >= d30);
  const act7 = act30.filter(v => v.ts >= d7);
  const dueSoon = S.vulns.filter(v => v.kev && v.dueTs >= t0 && v.dueTs <= t0 + 14 * DAY).sort((a, b) => a.dueTs - b.dueTs || byScore(a, b));
  const due7 = dueSoon.filter(v => v.dueTs <= t0 + 7 * DAY);
  const overdue = S.vulns.filter(v => v.kev && v.dueTs < t0 && v.dueTs >= t0 - 30 * DAY);
  const new7 = S.vulns.filter(v => v.pubTs >= d7);
  const expl7 = new7.filter(v => v.poc || v.weap);
  const rising = S.vulns.filter(v => v.rising).sort((a, b) => b.edelta - a.edelta || byScore(a, b));
  const nvdTotal = (S.meta.nvd && S.meta.nvd.total) || new7.length;
  const d = new Date();

  // the situation, in one or two plain sentences
  const lines = [];
  if (S.prevVisit && !S.firstVisit) {
    const newKev = S.vulns.filter(v => v.kev && v.kaTs >= t0 - 30 * DAY && !S.seenKev.has(v.id));
    const newAct = S.vulns.filter(v => v.score >= 80 && v.pubTs >= S.prevVisit && !v.kev);
    lines.push(`Since your last visit ${ago(S.prevVisit)}: ` + (newKev.length || newAct.length
      ? [newKev.length ? `<a href="${vulnsLink({ kev: true, range: '7', sort: 'date' })}">${plural(newKev.length, 'new known-exploited vulnerability', 'new known-exploited vulnerabilities')}</a>` : '',
         newAct.length ? `<a href="${vulnsLink({ prio: '80', src: 'new', sort: 'score' })}">${plural(newAct.length, 'new CVE', 'new CVEs')} scoring Act now</a>` : ''].filter(Boolean).join(' and ') + '.'
      : 'nothing new has reached Act now.'));
  } else {
    lines.push(`This week CISA added <a href="${vulnsLink({ kev: true, range: '7', sort: 'date' })}">${plural(kev7.length, 'vulnerability', 'vulnerabilities')}</a> to its known-exploited list and NVD published <a href="${vulnsLink({ src: 'new' })}">${num(nvdTotal)} new CVEs</a>.`);
  }
  const ptNext = nextPatchTuesday(), ptIdx = S.pt.index && S.pt.index.releases && S.pt.index.releases[0];
  const ptDays = Math.round((ptNext - t0) / DAY);
  const zeroDay = ptIdx && now - parseDate(ptIdx.date) < 8 * DAY && ptIdx.exploited;
  if (zeroDay) lines.push(`Microsoft's ${MONTHS[+ptIdx.month.slice(5) - 1]} release fixed <a href="#patch-tuesday/${ptIdx.month}">${plural(ptIdx.exploited, 'exploited zero-day')}</a>.`);
  else if (ptDays <= 7) lines.push(`Patch Tuesday is ${ptDays === 0 ? 'today' : ptDays === 1 ? 'tomorrow' : 'in ' + ptDays + ' days'}.`);
  if (overdue.length) lines.push(`<a href="${vulnsLink({ due: true, sort: 'due', dir: 'asc' })}">${plural(overdue.length, 'KEV deadline')}</a> passed in the last 30 days.`);

  // threat level: set by this week's evidence, explained beside it
  const kev48 = S.vulns.filter(v => v.kev && v.kaTs >= t0 - DAY).length;
  const lvl = act7.length >= 3 || zeroDay || kev48 >= 3 ? ['high', 'High'] : act30.length || kev7.length >= 3 || overdue.length ? ['elev', 'Elevated'] : kev7.length || rising.length ? ['guard', 'Guarded'] : ['calm', 'Steady'];
  const why = [act30.length ? `${plural(act30.length, 'item')} at Act now in the last 30 days${act7.length ? ', ' + num(act7.length) + ' this week' : ''}.` : 'Nothing at Act now in the last 30 days.'];
  if (due7.length) why.push(`${plural(due7.length, 'KEV deadline')} in the next 7 days.`);

  // the queue: new or newly urgent, ranked (recent, deadline near, or a real EPSS jump)
  const queue = S.vulns.filter(v => v.score >= 60 && (v.ts >= now - 60 * DAY || v.dueNear || (v.rising && (v.e7 == null || v.e7 < 0.5)))).sort(byScore);
  const qKey = `<div class="qkey"><span>Evidence:</span>${SIGNALS.map(s => `<span><b>${esc(s.k)}</b> ${esc(s.name)}</span>`).join('')}<button type="button" data-act="howScore">How scoring works</button></div>`;
  const qBody = queue.length ? queue.slice(0, 10).map(queueRow).join('') + qKey : empty('Nothing scores 60 or more right now. Lower the bar in Vulnerabilities, or add your stack to the watchlist.');
  const qSec = `<section class="sec" id="queue" aria-labelledby="qTitle">
<div class="sh"><div><p class="eyebrow">Work queue<span aria-hidden="true">·</span>ranked 0 to 100</p><h2 class="display2" id="qTitle">What to fix <em>first.</em></h2></div>${more(vulnsLink({ prio: '60', range: '90' }), `All ${num(queue.length)} at Prioritise or above`)}</div>
<div class="card queue">${qBody}</div></section>`;

  // latest exploited, with the last 30 days of additions above the list
  const days = [];
  for (let i = 29; i >= 0; i--) { const ts = t0 - i * DAY; days.push({ key: iso(ts), label: fmtDate(ts), short: fmtDate(ts), n: 0 }); }
  const di = Object.fromEntries(days.map((x, i) => [x.key, i]));
  for (const v of S.vulns) if (v.kev && di[v.ka] != null) days[di[v.ka]].n++;
  days.forEach(x => { x.tip = x.label + ': ' + plural(x.n, 'addition'); });
  const latest = S.vulns.filter(v => v.kev).sort((a, b) => b.kaTs - a.kaTs || byScore(a, b)).slice(0, 5);
  const lPanel = panel('Latest exploited · CISA KEV', more(vulnsLink({ kev: true, sort: 'date' }), 'All'),
    `<div class="mini-chart">${columns(days, { act: 'kevDay', label: 'Known-exploited additions per day, last 30 days', h: 52 })}</div>` + latest.map(v => miniRow(v, fmtDate(v.kaTs))).join(''));

  // deadlines with a 14-day timeline
  const tl = [];
  for (let i = 0; i < 15; i++) tl.push({ ts: t0 + i * DAY, n: 0 });
  dueSoon.forEach(v => { const i = Math.round((v.dueTs - t0) / DAY); if (tl[i]) tl[i].n++; });
  const tlMax = Math.max(1, ...tl.map(x => x.n));
  const timeline = `<div class="tl" role="img" aria-label="${esc('KEV deadlines over the next 14 days: ' + (tl.filter(x => x.n).map(x => fmtDate(x.ts) + ' ' + x.n).join(', ') || 'none'))}">
<div class="tl-over${overdue.length ? ' on' : ''}" title="${overdue.length} passed in the last 30 days"><b>${overdue.length}</b><span>overdue</span></div>
<div class="tl-days">${tl.map((x, i) => `<span class="tl-d${x.n ? ' on' : ''}${new Date(x.ts).getUTCDay() % 6 === 0 ? ' we' : ''}" data-tip="${esc(fmtDate(x.ts) + ': ' + plural(x.n, 'deadline'))}"><i style="height:${x.n ? 18 + x.n / tlMax * 82 : 6}%"></i>${i % 7 === 0 ? `<em${i === 14 ? ' class="end"' : ''}>${i === 0 ? 'Today' : fmtDate(x.ts)}</em>` : ''}</span>`).join('')}</div></div>`;
  const dueList = dueSoon.slice(0, 5).map(v => miniRow(v, `<span class="due ${v.dueTs - t0 <= 3 * DAY ? 'soon' : ''}">${relDay(v.dueTs)}</span>`)).join('');
  const dPanel = panel('KEV deadlines · 14 days', more(vulnsLink({ due: true, sort: 'due', dir: 'asc' }), 'All'), timeline + (dueList || empty('No CISA deadlines in the next 14 days.')));

  const rPanel = panel('EPSS movers · 7 days', more(vulnsLink({ rising: true, sort: 'rise' }), 'All'),
    rising.length ? rising.slice(0, 5).map(v => miniRow(v, `<span class="rise">▲ ${Math.round(v.edelta * 100)} pts<small>now ${pct(v.e)}</small></span>`)).join('') : empty('No EPSS score rose 10 points this week.'));

  let ptBody;
  if (ptIdx) {
    ptBody = `<div class="ptcard"><p class="pt-next">Next release <b>${fmtDate(ptNext, true)}</b>, ${ptDays === 0 ? 'today' : relDay(ptNext)}.</p>
<a class="pt-last" href="#patch-tuesday/${ptIdx.month}"><span class="pt-name">${esc(MONTHS[+ptIdx.month.slice(5) - 1])} release</span>
<span class="pt-figs"><span><b>${num(ptIdx.total)}</b> CVEs</span><span><b>${num(ptIdx.critical)}</b> critical</span><span class="${ptIdx.exploited ? 'hot' : ''}"><b>${num(ptIdx.exploited)}</b> exploited zero-day${ptIdx.exploited === 1 ? '' : 's'}</span><span><b>${num(ptIdx.disclosed)}</b> disclosed</span></span></a></div>`;
  } else ptBody = S.pt.index && S.pt.index.error ? empty('Patch Tuesday data is unavailable: ' + esc(S.pt.index.error) + '.') : loadingBlock(2);
  const ptPanel = panel('Patch Tuesday · MSRC', more('#patch-tuesday', 'Releases'), ptBody);

  const news = S.news.filter(n => !P.hiddenSources.includes(n.s)).slice(0, 6);
  const nSrc = new Set(S.news.map(n => n.s)).size;
  const nPanel = panel(`Headlines · ${num(nSrc)} sources`, more('#news', 'All news'), news.length ? `<div class="nlist">${news.map(n => newsRow(n, true)).join('')}</div>` : empty('No headlines in the last few days.'));

  const intel = `<section class="sec" aria-labelledby="iTitle">
<div class="sh"><div><p class="eyebrow">Live intel<span aria-hidden="true">·</span>multi-source</p><h2 class="display2" id="iTitle">Signal from every <em>layer.</em></h2></div></div>
<div class="grid3">${lPanel}${dPanel}${rPanel}</div>
<div class="grid2b">${ptPanel}${nPanel}</div></section>`;
  return {
    eb: `<i></i>Daily threat intelligence<span aria-hidden="true">·</span>${DAYS[d.getDay()]} ${d.getDate()} ${MONTHS[d.getMonth()]}<span aria-hidden="true">·</span><span class="eb-up">Updated ${S.generated ? agoTime(S.generated) : '<time class="ago">--</time>'}</span>`,
    lede: lines.join(' '),
    urg: `<b class="lvl l-${lvl[0]}" title="Threat level: set by Act-now items this week, new CISA KEV additions, exploited zero-days and missed deadlines">${lvl[1]}</b><span>${why.join(' ')}</span>`,
    con: opsConsole({ act30, kev7, kevPrev, dueSoon, overdue, nvdTotal, new7, expl7, rising }),
    rest: qSec + intel
  };
}
// The ops console beside the headline: six numbers that each open their list, and your stack.
// Without data (o null) it keeps the same frame with dashes, so nothing moves when the figures arrive;
// index.html ships that frame with a "Loading" label. Returns the inside of <aside class="console">.
function opsConsole(o, label) {
  const delta = o ? o.kev7.length - o.kevPrev : 0, dash = '–';
  const m = (href, k, v, sub, hot) => `<a class="m" href="${href}"><span class="mk">${k}</span><span class="mv${hot ? ' hot' : ''}">${v}</span><span class="md">${sub}</span></a>`;
  const w = activeWatch();
  const count = t => o ? num(S.vulns.filter(v => v.watch.includes(t)).length) : dash;
  const sugg = ['Microsoft', 'Fortinet', 'Cisco', 'Ivanti', 'Citrix', 'Palo Alto Networks', 'VMware'].filter(p => !w.some(t => t.toLowerCase() === p.toLowerCase())).slice(0, w.length ? 3 : 5);
  const chips = w.map(t => `<a class="chip on mono" href="${vulnsLink({ q: t })}" title="${esc('Everything matching ' + t)}">${esc(t)} <span class="faint">${count(t)}</span></a>`).join('')
    + (S.stack ? '' : sugg.map(t => `<button type="button" class="chip add mono" data-act="watchAdd" data-term="${esc(t)}" aria-label="${esc('Add ' + t + ' to your watchlist')}">${icon('plus')}${esc(t)}</button>`).join(''));
  const live = o ? liveBadge()
    : `<span class="live"><i class="dot"></i>${label || 'Loading'}</span>`;
  return `<div class="ch"><span>Threat ops</span>${live}</div>
<div class="mgrid">
${m(vulnsLink({ prio: '80', range: '30' }), 'Act now · 30d', o ? num(o.act30.length) : dash, 'score 80 or more', o && o.act30.length > 0)}
${m(vulnsLink({ kev: true, range: '7', sort: 'date' }), 'KEV added · 7d', o ? num(o.kev7.length) : dash, !o ? 'against last week' : delta === 0 ? 'same as last week' : (delta > 0 ? '+' + delta : delta) + ' on last week')}
${m(vulnsLink({ due: true, sort: 'due', dir: 'asc' }), 'KEV due · 14d', o ? num(o.dueSoon.length) : dash, !o ? 'and overdue' : o.overdue.length ? num(o.overdue.length) + ' overdue' : 'none overdue')}
${m(vulnsLink({ src: 'new' }), 'New CVEs · 7d', o ? num(o.nvdTotal) : dash, o ? o.new7.filter(v => v.sv === 'C').length + ' rated critical' : 'rated critical')}
${m(vulnsLink({ src: 'new', poc: true }), 'Exploit code', o ? num(o.expl7.length) : dash, 'new CVEs, public PoC')}
${m(vulnsLink({ rising: true, sort: 'rise' }), 'EPSS rising', o ? num(o.rising.length) : dash, '+10 pts in 7 days')}
</div>
<div class="sub"><div class="subh"><span>${S.stack ? 'Shared stack' : 'Your stack'}</span><a href="#watchlist">${w.length ? 'Edit' : 'Set up'}</a></div>${w.length ? '' : '<p>Add what you run and it ranks first everywhere.</p>'}<div class="chips">${chips}</div></div>`;
}

/* Vulnerabilities */
const SIGNAL_FILTERS = [['kev', 'Known exploited'], ['weap', 'Metasploit'], ['poc', 'Exploit code'], ['edge', 'Perimeter'], ['ransom', 'Ransomware'], ['rising', 'EPSS rising'], ['due', 'Deadline near'], ['watch', 'Your stack'], ['unread', 'Unread'], ['saved', 'Saved']];
const opt = (v, l, c) => `<option value="${esc(v)}"${String(c) === String(v) ? ' selected' : ''}>${esc(l)}</option>`;
function viewVulns() {
  const v = $('#view');
  if (v.dataset.built !== 'vulns') {
    v.dataset.built = 'vulns';
    v.innerHTML = `<div class="toolbar" role="search">
<label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg><input id="fq" type="search" data-f="q" placeholder="Filter by CVE, vendor, product or words" value="${esc(F.q)}" autocomplete="off" aria-label="Filter vulnerabilities"></label>
<select data-f="prio" aria-label="Priority">${opt('', 'Any priority', F.prio)}${opt('80', 'Act now (80+)', F.prio)}${opt('60', 'Prioritise or above (60+)', F.prio)}${opt('35', 'Plan or above (35+)', F.prio)}${opt('mon', 'Monitor (under 35)', F.prio)}</select>
<select data-f="range" aria-label="Date">${opt('', 'Any date', F.range)}${opt('1', 'Last 24 hours', F.range)}${opt('7', 'Last 7 days', F.range)}${opt('30', 'Last 30 days', F.range)}${opt('90', 'Last 90 days', F.range)}${opt('365', 'Last year', F.range)}</select>
<select data-f="src" aria-label="Source">${opt('', 'All sources', F.src)}${opt('kev', 'CISA KEV', F.src)}${opt('new', 'New CVEs (7 days)', F.src)}${opt('ghsa', 'GitHub advisories', F.src)}${opt('ms', 'Microsoft releases', F.src)}</select>
<select data-f="sev" aria-label="Severity">${opt('', 'Any severity', F.sev)}${opt('C', 'Critical', F.sev)}${opt('H+', 'High or critical', F.sev)}${opt('M+', 'Medium or above', F.sev)}${opt('L', 'Low', F.sev)}${opt('none', 'Not scored yet', F.sev)}</select>
<button type="button" class="btn ghost" data-act="moreFilters" aria-expanded="false" aria-controls="moref">More filters<span class="count" id="fcount" hidden></span></button>
</div>
<div class="moref" id="moref" hidden>
<label>Vendor or product <input id="fvendor" data-f="vendor" list="dlVendors" value="${esc(F.vendor)}" autocomplete="off"></label><datalist id="dlVendors"></datalist>
<label>Weakness (CWE) <input id="fcwe" data-f="cwe" list="dlCwe" value="${esc(F.cwe)}" placeholder="e.g. 79 or CWE-79" autocomplete="off"></label><datalist id="dlCwe"></datalist>
<label>EPSS at least <select data-f="epss">${opt(0, 'any', F.epss)}${[5, 10, 20, 30, 50, 70, 90].map(x => opt(x, x + '%', F.epss)).join('')}</select></label>
<label>Sort by <select data-f="sort">${opt('score', 'Priority', F.sort)}${opt('date', 'Newest', F.sort)}${opt('epss', 'EPSS', F.sort)}${opt('cvss', 'CVSS', F.sort)}${opt('due', 'KEV deadline', F.sort)}${opt('rise', 'EPSS rise', F.sort)}${opt('vendor', 'Vendor', F.sort)}</select></label>
</div>
<div class="chips sigs" id="sigs" role="group" aria-label="Signals"></div>
<div class="resbar"><span id="rcount" class="rcount" aria-live="polite"></span><span class="sp"></span>
<button type="button" class="btn sm ghost" data-act="shareView">${icon('link')}Copy link</button>
<div class="menu"><button type="button" class="btn sm ghost" data-act="menu" aria-expanded="false">${icon('download')}Export</button><div class="menu-pop" hidden>
<button type="button" data-act="exportCsv">Spreadsheet (CSV)</button><button type="button" data-act="exportJson">JSON</button><button type="button" data-act="exportIcs">KEV deadlines to calendar (.ics)</button><button type="button" data-act="markRead">Mark these as read</button></div></div>
<button type="button" class="btn sm ghost" data-act="resetFilters">Clear filters</button></div>
<div class="table" id="vres"></div>`;
    const dv = {}, dc = {};
    S.vulns.forEach(x => { if (x.v) dv[x.v] = (dv[x.v] || 0) + 1; x.cwe.forEach(c => { dc[c] = (dc[c] || 0) + 1; }); });
    $('#dlVendors').innerHTML = Object.entries(dv).sort((a, b) => b[1] - a[1]).slice(0, 200).map(x => `<option value="${esc(x[0])}">`).join('');
    $('#dlCwe').innerHTML = Object.entries(dc).sort((a, b) => b[1] - a[1]).slice(0, 80).map(([c, n]) => `<option value="${c}" label="${esc(cweName(c))} (${n})">`).join('');
  }
  $('#sigs').innerHTML = SIGNAL_FILTERS.map(([k, l]) => `<button type="button" class="chip tog${F[k] ? ' on' : ''}" data-act="sig" data-k="${k}" aria-pressed="${!!F[k]}">${l}</button>`).join('') + (F.set ? `<span class="chip on">${esc(F.set.startsWith('kday:') ? 'Added to KEV ' + F.set.slice(5) : F.set)}<button type="button" class="x" data-act="clearSet" aria-label="Clear">${icon('x')}</button></span>` : '');
  const fc = ['vendor', 'cwe', 'epss'].filter(k => F[k]).length + (F.sort !== 'score' ? 1 : 0);
  const fe = $('#fcount'); if (fe) { fe.textContent = fc; fe.hidden = !fc; }
  if (!S.vulns.length) { $('#vres').innerHTML = stateBlock(); return; }
  const list = filtered();
  const shown = list.slice(0, F.limit);
  $('#rcount').innerHTML = `<b>${num(list.length)}</b> of ${num(S.vulns.length)}` + (list.length ? ` <span class="faint">${['act', 'pri', 'plan', 'mon'].map(k => { const n = list.filter(x => x.band === k).length; return n ? `<span class="bdot b-${k}"></span>${num(n)} ${BANDS.find(b => b[0] === k)[1].toLowerCase()}` : ''; }).filter(Boolean).join(' ')}</span>` : '');
  $('#vres').innerHTML = tableHead(true) + (list.length ? shown.map(x => rowHTML(x, { due: F.due || F.sort === 'due' })).join('') : empty('No vulnerabilities match these filters.', '<button type="button" class="btn" data-act="resetFilters">Clear filters</button>'))
    + (list.length > shown.length ? `<div class="more-row"><button type="button" class="btn" data-act="moreRows">Show ${Math.min(60, list.length - shown.length)} more</button><span class="faint">${num(list.length - shown.length)} not shown</span></div>` : '');
  const h = '#vulns' + filterQuery();
  if (location.hash !== h) history.replaceState(null, '', h);
}

/* CVE detail (full page and drawer) */
function liveLoad(id) {
  const jobs = [liveNVD(id), liveEPSS(id), livePoC(id)];
  Promise.all(jobs).then(() => {
    const v = S.map.get(id), n = S.live.nvd.get(id);
    if (v && v.stub && n && !n.error && !n.missing) fillStub(v, n);
    sr();
  });
  sr();
}
function fillStub(v, n) {
  if (!v.d && n.desc) v.d = n.desc;
  if (v.s == null && n.score != null) { v.s = n.score; v.sv = { CRITICAL: 'C', HIGH: 'H', MEDIUM: 'M', LOW: 'L' }[String(n.sev).toUpperCase()]; }
  if (!v.vec && n.vector) v.vec = n.vector.replace(/^CVSS:\d\.\d\//, '');
  if (!v.cwe.length) v.cwe = n.cwe.slice(0, 3);
  if (!v.pub && n.published) v.pub = n.published.slice(0, 10);
  if (!v.v && n.affected.length) v.v = n.affected[0].split(' ')[0];
  enrich(v); v.hay = hay(v);
  const terms = activeWatch().map(t => [t, t.toLowerCase()]);
  v.watch = terms.filter(t => matchTerm(v.hay, t[1])).map(t => t[0]);
  v.news = (S.newsByCve.get(v.id) || []).length;
  scoreOne(v);
}
function vectorWords(vec) {
  if (!vec) return '';
  const m = Object.fromEntries(vec.replace(/^v\d:/, '').split('/').map(x => x.split(':')));
  const out = [];
  if (m.AV) out.push({ N: 'Over the network', A: 'From the adjacent network', L: 'Local access needed', P: 'Physical access needed' }[m.AV]);
  if (m.AC) out.push(m.AC === 'L' ? 'low complexity' : 'high complexity');
  if (m.PR) out.push({ N: 'no privileges', L: 'low privileges', H: 'high privileges' }[m.PR]);
  if (m.UI) out.push({ N: 'no user interaction', R: 'user must interact', P: 'passive user interaction', A: 'active user interaction' }[m.UI]);
  return out.filter(Boolean).join(', ');
}
const msfLink = n => 'https://github.com/rapid7/metasploit-framework/blob/master/modules/' + n.replace(/^exploit\//, 'exploits/').replace(/^auxiliary\//, 'auxiliary/') + '.rb';
function detailHTML(v, page) {
  const id = v.id, isCve = CVE_RX.test(id);
  const live = S.live.nvd.get(id) || {}, ep = S.live.epss.get(id) || {}, poc = S.live.poc.get(id);
  const k = 'cve:' + id, sv = !!P.saved[k];
  const b = band(v.score);
  const desc = v.d || live.desc || '';
  const links = [];
  if (isCve) links.push(['NVD', 'https://nvd.nist.gov/vuln/detail/' + id], ['CVE.org', 'https://www.cve.org/CVERecord?id=' + id]);
  if (v.kev) links.push(['CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + encodeURIComponent(id)]);
  if (v.g) links.push(['GitHub advisory', 'https://github.com/advisories/' + v.g[0]]);
  if (v.ms) links.push(['Microsoft guide', 'https://msrc.microsoft.com/update-guide/vulnerability/' + id]);
  const t0 = todayStart();

  // evidence: what scored and what was looked for but not seen
  const parts = v.parts.map(p => `<li><span>${esc(p[2])}</span><b>+${p[1]}</b></li>`).join('');
  const missing = [];
  if (!v.kev && !v.msx && v.ssvcE !== 'a') missing.push('exploitation in the wild');
  if (!v.weap && !v.poc) missing.push('public exploit code');
  if (v.e == null) missing.push('an EPSS score');
  if (v.cv == null) missing.push('a CVSS score');

  const action = [];
  if (v.kev) {
    const dd = v.dueTs ? Math.round((v.dueTs - t0) / DAY) : null;
    action.push(`<p>${esc(v.kact || 'Apply mitigations per vendor instructions, or stop using the product if none are available.')}</p>`);
    action.push(`<dl class="kv"><dt>Added to KEV</dt><dd>${fmtDate(v.kaTs, true)}</dd><dt>CISA deadline</dt><dd>${fmtDate(v.dueTs, true)}${dd != null ? ` <span class="due ${dd < 0 ? 'over' : dd <= 3 ? 'soon' : ''}">${dd < 0 ? -dd + ' days overdue' : dd === 0 ? 'due today' : 'in ' + dd + ' days'}</span>` : ''}</dd>${v.kr ? '<dt>Ransomware</dt><dd>Known use in ransomware campaigns</dd>' : ''}</dl>`);
    if (v.kn) action.push(`<p class="refs">${v.kn.split(/\s+/).filter(u => /^https?:/.test(u)).slice(0, 3).map(u => `<a href="${esc(safeUrl(u))}" target="_blank" rel="noopener noreferrer">${esc(u.replace(/^https?:\/\/(www\.)?/, '').slice(0, 70))}${icon('ext')}</a>`).join('')}</p>`);
  }
  if (v.ms) action.push(`<p>Fixed in Microsoft's <a href="#patch-tuesday/${esc(v.ms[3])}">${MONTHS[+String(v.ms[3]).slice(5) - 1] || ''} ${String(v.ms[3]).slice(0, 4)} release</a>.${v.ms[0] ? ' Microsoft reports exploitation.' : ''}${v.ms[1] ? ' Publicly disclosed before the fix.' : ''}${v.ms[2] ? ' ' + MS_ASSESS[v.ms[2]] + '.' : ''}</p>`);
  if (v.g) action.push(`<p>Package ${esc(v.g[2] || '')} (${esc(v.g[1] || 'unknown ecosystem')}): upgrade to a patched version listed in the <a href="https://github.com/advisories/${esc(v.g[0])}" target="_blank" rel="noopener noreferrer">GitHub advisory</a>.</p>`);
  if (!action.length) action.push('<p class="faint">No official remediation recorded here yet. Check the vendor advisory in the references.</p>');

  const ex = [];
  if (v.xmn && v.xmn.length) ex.push(`<li><b>Metasploit</b> ${v.xmn.map(n => `<a class="mono" href="${esc(msfLink(n))}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join(' ')}${v.weap ? '' : ' <span class="faint">(scanner or auxiliary only)</span>'}</li>`);
  if (v.xn) ex.push(`<li><b>Nuclei template</b> <a class="mono" href="https://github.com/projectdiscovery/nuclei-templates/blob/main/${esc(String(v.xn) === '1' ? 'http/cves/' + id.split('-')[1] + '/' + id + '.yaml' : v.xn)}" target="_blank" rel="noopener noreferrer">${esc(String(v.xn).split('/').pop() || id)}</a> <span class="faint">to check your own exposure</span></li>`);
  if (v.xe && v.xe.length) ex.push(`<li><b>Exploit-DB</b> ${v.xe.map(e => `<a href="https://www.exploit-db.com/exploits/${esc(e)}" target="_blank" rel="noopener noreferrer">EDB-${esc(e)}</a>`).join(' ')}</li>`);
  if (poc && poc.repos && poc.repos.length) ex.push(`<li><b>GitHub</b> ${plural(poc.total, 'public repository', 'public repositories')}<ul class="repos">${poc.repos.slice(0, 5).map(r => `<li><a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.name)}</a> <span class="faint">${num(r.stars)} stars${r.pushed ? ', updated ' + fmtDate(parseDate(r.pushed)) : ''}</span></li>`).join('')}</ul></li>`);
  else if (poc && poc.busy) ex.push('<li class="faint">Checking public GitHub repositories…</li>');
  if (live.refs && live.refs.some(r => r.tags.includes('Exploit'))) ex.push(`<li><b>NVD exploit references</b> ${live.refs.filter(r => r.tags.includes('Exploit')).slice(0, 4).map(r => `<a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.url.replace(/^https?:\/\/(www\.)?/, '').slice(0, 48))}</a>`).join(' ')}</li>`);
  else if (v.xr) ex.push(`<li><b>NVD</b> lists ${plural(v.xr, 'exploit reference')}</li>`);

  const series = ep.series || [];
  const scores = `<dl class="kv">
<dt>CVSS</dt><dd>${v.s != null ? `<b>${v.s.toFixed(1)}</b> ${SEV[v.sv] || ''}` : v.sv ? SEV[v.sv] : '<span class="faint">Not scored yet</span>'}${v.vec ? `<br><span class="faint">${esc(vectorWords(v.vec))}</span><br><code class="mono vec">${esc(v.vec)}</code>` : ''}</dd>
<dt>EPSS</dt><dd>${v.e != null ? `<b>${(v.e * 100).toFixed(2)}%</b> chance of exploitation in the next 30 days, higher than ${Math.round((v.ep || 0) * 100)}% of all CVEs${v.e7 != null ? `<br><span class="faint">${(v.e7 * 100).toFixed(2)}% a week ago${v.e30 != null ? ', ' + (v.e30 * 100).toFixed(2) + '% a month ago' : ''}</span>` : ''}` : '<span class="faint">No score yet</span>'}</dd>
${v.ssvc || (live.ssvc) ? `<dt>CISA SSVC</dt><dd>${(() => { const s = v.ssvc ? { e: SSVC_E[v.ssvc[0]], a: v.ssvc[1] === 'y' ? 'yes' : v.ssvc[1] === 'n' ? 'no' : '', t: v.ssvc[2] === 't' ? 'total' : v.ssvc[2] === 'p' ? 'partial' : '' } : { e: live.ssvc.exploitation, a: live.ssvc.automatable, t: live.ssvc.technicalImpact }; return `Exploitation <b>${esc(s.e || 'n/a')}</b>, automatable <b>${esc(s.a || 'n/a')}</b>, technical impact <b>${esc(s.t || 'n/a')}</b>`; })()}</dd>` : ''}
${v.nv ? `<dt>NVD status</dt><dd>${esc(NV_STATUS[v.nv] || v.nv)}</dd>` : live.status ? `<dt>NVD status</dt><dd>${esc(live.status)}</dd>` : ''}
</dl>${series.length > 1 ? `<div class="sub-h">EPSS, last 30 days</div>${sparkline(series)}` : ep.busy ? '<p class="faint">Loading EPSS history…</p>' : ''}`;

  const cwes = (v.cwe.length ? v.cwe : (live.cwe || [])).map(c => `<button type="button" class="chip" data-act="cweFilter" data-k="${esc(c)}">${esc(c)}${cweName(c) ? ' ' + esc(cweName(c)) : ''}</button>`).join('');
  const news = S.newsByCve.get(id) || [];
  const refs = (live.refs || []).filter(r => !r.tags.includes('Exploit')).slice(0, 12);
  const affected = [v.v ? `<dt>Vendor</dt><dd><a class="vlink" href="#vendor/${encodeURIComponent(v.v)}">${esc(v.v)}</a></dd>` : '', v.p ? `<dt>Product</dt><dd>${esc(v.p)}</dd>` : '',
    v.g ? `<dt>Package</dt><dd>${esc(v.g[2])} <span class="faint">${esc(v.g[1])}</span></dd>` : '',
    live.cpes && live.cpes.length ? `<dt>Configurations</dt><dd class="small">${esc(live.cpes.slice(0, 10).join(', '))}${live.cpes.length > 10 ? ' and ' + (live.cpes.length - 10) + ' more' : ''}</dd>` : '',
    v.edge ? '<dt>Exposure</dt><dd>Perimeter or commonly internet-facing product</dd>' : ''].join('');
  const watching = v.v && activeWatch().some(t => t.toLowerCase() === v.v.toLowerCase());

  return `<div class="dt${page ? ' page' : ''}">
<header class="dt-h">
<div class="dt-top"><span class="mono dt-id">${esc(id)}</span><button type="button" class="ib xs" data-act="copy" data-text="${esc(id)}" aria-label="Copy ${esc(id)}" title="Copy ID">${icon('copy')}</button>
<span class="sp"></span>
<button type="button" class="ib${sv ? ' on' : ''}" data-act="save" data-key="${esc(k)}" aria-pressed="${sv}" aria-label="${sv ? 'Remove from saved' : 'Save'}" title="${sv ? 'Saved' : 'Save'}">${icon('bookmark')}</button>
<button type="button" class="ib" data-act="copyLink" data-id="${esc(id)}" aria-label="Copy a link to this vulnerability" title="Copy link">${icon('link')}</button>
${page ? '' : `<a class="ib" href="#cve/${esc(id)}" aria-label="Open as a page" title="Open as a page">${icon('ext')}</a><button type="button" class="ib" data-act="closeDrawer" aria-label="Close" title="Close (Esc)">${icon('x')}</button>`}</div>
<${page ? 'h1' : 'h2'} id="${page ? 'pageTitle' : 'dwTitle'}">${esc(v.title)}</${page ? 'h1' : 'h2'}>
<p class="dt-sub">${vendorLine(v)}</p>
<p class="dt-dates">${v.pub ? `Published ${fmtDate(v.pubTs, true)}` : ''}${v.kev ? `${v.pub ? '. ' : ''}Added to CISA KEV ${fmtDate(v.kaTs, true)}` : ''}</p>
${v.v ? `<button type="button" class="btn sm ghost" data-act="watchToggle" data-term="${esc(v.v)}" aria-pressed="${watching}">${watching ? icon('check') + 'On your watchlist' : icon('plus') + 'Watch ' + esc(v.v)}</button>` : ''}
</header>
${v.stub && live.busy ? '<p class="note">Fetching this CVE from NVD…</p>' : ''}${live.error ? `<p class="note bad">NVD lookup failed: ${esc(live.error)}. Scores shown come from the daily snapshot.</p>` : ''}${live.missing && v.stub ? '<p class="note bad">NVD has no record of this ID. Check it was typed correctly.</p>' : ''}
<section class="dt-s prio b-${b[0]}">
<div class="prio-h"><span class="prio-n">${v.score}</span><span class="prio-b"><b>${b[1]}</b><span>${b[3]}</span></span></div>
${strip(v, { big: true })}
<ul class="parts">${parts || '<li class="faint"><span>No risk signals recorded yet</span></li>'}</ul>
${missing.length ? `<p class="faint small">Not seen yet: ${missing.join(', ')}.</p>` : ''}
<p class="faint small">Priority is calculated by Cyber Digest from public data. <button type="button" class="linkish" data-act="howScore">How it works</button></p>
</section>
<section class="dt-s"><h3>What to do</h3>${action.join('')}</section>
${desc ? `<section class="dt-s"><h3>Description</h3><p>${esc(live.desc && live.desc.length > desc.length ? live.desc : desc)}</p></section>` : ''}
<section class="dt-s"><h3>Exploit intelligence</h3>${ex.length ? `<ul class="xl">${ex.join('')}</ul><p class="faint small">Exploit code is third party and unverified. Read it before you run it, and only against systems you are allowed to test.</p>` : '<p class="faint">No public exploit code, module or template found.</p>'}</section>
<section class="dt-s"><h3>Scores</h3>${scores}</section>
${cwes ? `<section class="dt-s"><h3>Weakness</h3><div class="chips">${cwes}</div></section>` : ''}
${affected ? `<section class="dt-s"><h3>Affected</h3><dl class="kv">${affected}</dl></section>` : ''}
${news.length ? `<section class="dt-s"><h3>In the news</h3><div class="nlist">${news.slice(0, 6).map(n => newsRow(n, true)).join('')}</div></section>` : ''}
<section class="dt-s"><h3>References</h3><p class="refs">${links.map(l => `<a class="btn sm ghost" href="${esc(safeUrl(l[1]))}" target="_blank" rel="noopener noreferrer">${l[0]}${icon('ext')}</a>`).join('')}</p>
${refs.length ? `<ul class="reflist">${refs.map(r => `<li><a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.url.replace(/^https?:\/\//, ''))}</a>${r.tags.length ? ` <span class="faint">${esc(r.tags.slice(0, 2).join(', '))}</span>` : ''}</li>`).join('')}</ul>` : live.busy ? '<p class="faint">Loading references from NVD…</p>' : ''}</section>
</div>`;
}
function viewCve() {
  const id = (param || '').toUpperCase();
  if (!CVE_RX.test(id) && !GHSA_RX.test(id)) return empty('That is not a valid CVE ID.', '<a class="btn" href="#vulns">Browse vulnerabilities</a>');
  if (!S.vulns.length && S.loading) return stateBlock();
  const v = S.map.get(id) || stub(id);
  if (!S.live.nvd.has(id)) liveLoad(id);
  P.read['cve:' + id] = 1; persist('read');
  return `<p class="crumbs"><a href="#vulns">Vulnerabilities</a></p>` + detailHTML(v, true);
}

/* Vendors */
const V = { q: '', sort: 'kev', dir: 'desc', all: false, limit: 80 };
function vendorGroups() {
  const m = new Map();
  for (const v of S.vulns) {
    if (!v.v) continue;
    const key = v.v.trim().toLowerCase();
    let g = m.get(key);
    if (!g) { g = { key, names: {}, items: [] }; m.set(key, g); }
    g.names[v.v] = (g.names[v.v] || 0) + 1; g.items.push(v);
  }
  m.forEach(g => { g.name = Object.entries(g.names).sort((a, b) => b[1] - a[1])[0][0]; });
  return m;
}
function vendorStats(g) {
  const now = Date.now(), kev = g.items.filter(v => v.kev), sc = kev.filter(v => v.s != null);
  return { all: g.items.length, kev: kev.length, y1: kev.filter(v => v.kaTs > now - 365 * DAY).length, rw: kev.filter(v => v.kr).length,
    edge: g.items.filter(v => v.edge).length, act: g.items.filter(v => v.score >= 80).length,
    cvss: sc.length ? sc.reduce((a, v) => a + v.s, 0) / sc.length : null, last: kev.reduce((m, v) => Math.max(m, v.kaTs), 0),
    new7: g.items.filter(v => v.pubTs > now - 7 * DAY).length };
}
function viewVendors() {
  if (!S.vulns.length) return stateBlock();
  const q = V.q.trim().toLowerCase();
  let rows = [...vendorGroups().values()].map(g => ({ g, s: vendorStats(g) })).filter(x => (V.all || x.s.kev > 0) && (!q || x.g.name.toLowerCase().includes(q)));
  const key = { name: x => x.g.name.toLowerCase(), kev: x => x.s.kev, y1: x => x.s.y1, rw: x => x.s.rw, act: x => x.s.act, cvss: x => x.s.cvss == null ? -1 : x.s.cvss, last: x => x.s.last, new7: x => x.s.new7 }[V.sort] || (x => x.s.kev);
  const dir = V.dir === 'asc' ? 1 : -1;
  rows.sort((a, b) => { const x = key(a), y = key(b); return x < y ? -dir : x > y ? dir : b.s.kev - a.s.kev || b.s.all - a.s.all; });
  const th = (k, l) => `<button type="button" class="th-s${V.sort === k ? ' on' : ''}" data-act="vsort" data-k="${k}">${l}${V.sort === k ? icon(V.dir === 'desc' ? 'down' : 'up') : ''}</button>`;
  const body = rows.slice(0, V.limit).map(x => `<a class="vrow" href="#vendor/${encodeURIComponent(x.g.name)}"><span class="vn">${esc(x.g.name)}</span><span>${num(x.s.kev)}</span><span>${num(x.s.y1)}</span><span>${x.s.rw ? num(x.s.rw) : '<span class="faint">0</span>'}</span><span>${x.s.act ? num(x.s.act) : '<span class="faint">0</span>'}</span><span>${num(x.s.new7)}</span><span>${x.s.cvss == null ? '–' : x.s.cvss.toFixed(1)}</span><span>${x.s.last ? fmtDate(x.s.last) : '–'}</span></a>`).join('');
  return `<div class="toolbar"><label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg><input id="vq" type="search" data-v="q" value="${esc(V.q)}" placeholder="Find a vendor" autocomplete="off" aria-label="Find a vendor"></label>
<label class="tog"><input type="checkbox" data-v="all"${V.all ? ' checked' : ''}> Include vendors with no known-exploited entries</label></div>
<div class="table vtable"><div class="vrow head">${th('name', 'Vendor')}${th('kev', 'Known exploited')}${th('y1', 'Last 12 months')}${th('rw', 'Ransomware')}${th('act', 'Act now')}${th('new7', 'New, 7 days')}${th('cvss', 'Average CVSS')}${th('last', 'Latest KEV')}</div>${body || empty('No vendors match.')}
${rows.length > V.limit ? `<div class="more-row"><button type="button" class="btn" data-act="vmore">Show more</button><span class="faint">${num(rows.length - V.limit)} not shown</span></div>` : ''}</div>`;
}
function lastMonths(n) { const out = [], d = new Date(); for (let i = n - 1; i >= 0; i--) out.push(new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)).toISOString().slice(0, 7)); return out; }
function monthCols(items, act, extra) {
  const months = lastMonths(24), c = {};
  items.forEach(v => { const m = (v.ka || '').slice(0, 7); c[m] = (c[m] || 0) + 1; });
  return columns(months.map(m => ({ key: m + (extra || ''), label: MON[+m.slice(5) - 1] + ' ' + m.slice(0, 4), short: MON[+m.slice(5) - 1] + ' ' + m.slice(2, 4), n: c[m] || 0, tip: MON[+m.slice(5) - 1] + ' ' + m.slice(0, 4) + ': ' + plural(c[m] || 0, 'addition') })), { act, label: 'Known-exploited additions per month', h: 120 });
}
function topCounts(items, fn, n) {
  const m = new Map();
  items.forEach(v => (fn(v) || []).forEach(k => { if (k) m.set(k, (m.get(k) || 0) + 1); }));
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
}
function viewVendor() {
  if (!S.vulns.length) return stateBlock();
  const g = vendorGroups().get((param || '').trim().toLowerCase());
  const back = '<p class="crumbs"><a href="#vendors">Vendors</a></p>';
  if (!g) return back + empty('No vulnerabilities from “' + esc(param) + '” in the current data.', '<a class="btn" href="#vendors">All vendors</a>');
  const s = vendorStats(g), kev = g.items.filter(v => v.kev);
  const watching = activeWatch().some(t => t.toLowerCase() === g.name.toLowerCase());
  const m = (href, l, val, sub) => `<a class="metric" href="${href}"><span class="m-l">${l}</span><span class="m-v">${val}</span><span class="m-s">${sub || ''}</span></a>`;
  const list = [...g.items].sort(byScore);
  const prods = topCounts(kev.length ? kev : g.items, v => [v.p], 10).map(([p, n]) => ({ key: p, label: p, n }));
  const cw = topCounts(g.items, v => v.cwe, 8).map(([c, n]) => ({ key: c, label: cweName(c) || c, sub: c, n }));
  const ment = S.news.filter(n => matchTerm(n.hay, g.name.toLowerCase())).slice(0, 6);
  return back + `<div class="vhead"><h1 class="vtitle">${esc(g.name)}</h1><button type="button" class="btn${watching ? '' : ' primary'}" data-act="watchToggle" data-term="${esc(g.name)}" aria-pressed="${watching}">${watching ? icon('check') + 'Watching' : icon('plus') + 'Add to watchlist'}</button></div>
<div class="metrics">${m(vulnsLink({ vendor: g.name, kev: true, sort: 'date' }), 'Known exploited', num(s.kev), num(s.y1) + ' in the last 12 months')}${m(vulnsLink({ vendor: g.name, prio: '80' }), 'Act now', num(s.act), 'score 80 or more')}${m(vulnsLink({ vendor: g.name, ransom: true }), 'Ransomware-linked', num(s.rw), 'per CISA')}${m(vulnsLink({ vendor: g.name, src: 'new' }), 'New CVEs, 7 days', num(s.new7), 'published to NVD')}${m(vulnsLink({ vendor: g.name, edge: true }), 'Perimeter', num(s.edge), 'internet-facing products')}</div>
<div class="grid2">${kev.length ? panel('Added to KEV per month', '', monthCols(kev, 'vMonth', '|' + g.name), 'wide') : ''}
${prods.length ? panel(kev.length ? 'Most exploited products' : 'Products', '', hbars(prods, { act: 'vProd' })) : ''}${cw.length ? panel('Weaknesses', '', hbars(cw, { act: 'vCwe' })) : ''}</div>
${panel('Vulnerabilities by priority', more(vulnsLink({ vendor: g.name })), `<div class="table">${tableHead(false)}${list.slice(0, 25).map(v => rowHTML(v)).join('')}</div>`, 'wide')}
${ment.length ? panel('In the news', '', `<div class="nlist">${ment.map(n => newsRow(n, true)).join('')}</div>`) : ''}`;
}

/* Patch Tuesday */
const PT = { impact: '', sev: '', flag: '', q: '', fam: '', limit: 100 };
function viewPT() {
  loadPTIndex();
  const idx = S.pt.index;
  if (!idx) return loadingBlock(5);
  if (idx.error || !idx.releases.length) return empty('Patch Tuesday data is not available yet' + (idx.error ? ': ' + esc(idx.error) : '') + '.');
  const sel = /^\d{4}-\d\d$/.test(param) && idx.releases.some(r => r.month === param) ? param : idx.releases[0].month;
  const r = idx.releases.find(x => x.month === sel);
  const rows = S.pt.months[sel];
  if (!rows) loadPTMonth(sel);
  const ptNext = nextPatchTuesday();
  const label = m => MONTHS[+m.slice(5) - 1] + ' ' + m.slice(0, 4);
  const head = `<div class="toolbar"><label class="muted" for="ptSel">Release</label><select id="ptSel" data-act="ptSel">${idx.releases.map(x => opt(x.month, label(x.month) + ' (' + fmtDate(parseDate(x.date)) + ')', sel)).join('')}</select>
<span class="faint">Next release ${fmtDate(ptNext, true)}, ${relDay(ptNext)}. Official data from the Microsoft Security Response Center.</span></div>`;
  const m = (k, l, val, sub) => `<button type="button" class="metric" data-act="ptFlag" data-k="${k}"><span class="m-l">${l}</span><span class="m-v">${val}</span><span class="m-s">${sub || ''}</span></button>`;
  const metrics = `<div class="metrics">${m('', 'CVEs on release day', num(r.total), r.oob ? num(r.oob) + ' more during the month' : 'none out of band')}${m('crit', 'Critical', num(r.critical), 'Microsoft severity')}${m('expl', 'Exploited zero-days', num(r.exploited), 'exploited before the fix')}${m('disc', 'Publicly disclosed', num(r.disclosed), 'known before the fix')}${m('likely', 'Exploitation more likely', num(r.likely), "Microsoft's assessment")}${m('rce', 'Remote code execution', num(r.rce), 'impact type')}</div>`;
  if (!rows) return head + metrics + loadingBlock(6);
  if (rows.error) return head + metrics + `<div class="err"><p>This release could not be loaded: ${esc(rows.error)}.</p></div>`;
  const recs = rows.map(o => ({ o, v: ptRecord(o, sel) }));
  const zero = recs.filter(x => x.o.exploited || x.o.disclosed).sort((a, b) => b.o.exploited - a.o.exploited || byScore(a.v, b.v));
  const fams = topCounts(rows, o => [o.tag], 12).map(([t, n]) => ({ key: t, label: t, n }));
  const imps = Object.entries(r.impacts || {}).map(([k, n]) => ({ key: k, label: k, n }));
  const q = PT.q.trim().toLowerCase();
  let list = recs.filter(({ o, v }) => (!PT.impact || o.impact === PT.impact) && (!PT.fam || o.tag === PT.fam)
    && (!PT.flag || (PT.flag === 'crit' ? o.sev === 'C' : PT.flag === 'expl' ? o.exploited : PT.flag === 'disc' ? o.disclosed : PT.flag === 'likely' ? (o.assess === 'M' || o.assess === 'D') : PT.flag === 'rce' ? o.impact === 'Remote Code Execution' : true))
    && (!q || (o.id + ' ' + o.title + ' ' + o.tag).toLowerCase().includes(q)));
  list.sort((a, b) => byScore(a.v, b.v));
  const chips = [PT.impact && ['impact', PT.impact], PT.fam && ['fam', PT.fam], PT.flag && ['flag', { crit: 'Critical', expl: 'Exploited', disc: 'Publicly disclosed', likely: 'More likely', rce: 'Remote code execution' }[PT.flag]]].filter(Boolean)
    .map(([k, l]) => `<span class="chip on">${esc(l)}<button type="button" class="x" data-act="ptClear" data-k="${k}" aria-label="Remove filter">${icon('x')}</button></span>`).join('');
  const ptRow = ({ o, v }) => `<div class="row pt b-${v.band}" data-act="open" data-id="${esc(o.id)}"><span class="c-score">${scoreBadge(v)}</span>
<span class="c-main"><span class="l1"><button type="button" class="cid" data-act="open" data-id="${esc(o.id)}">${esc(o.id)}</button>${o.exploited ? '<span class="tag kev">Exploited</span>' : ''}${o.disclosed ? '<span class="tag">Disclosed</span>' : ''}${v.kev ? '<span class="tag kev">KEV</span>' : ''}</span><span class="l2">${esc(o.title)}</span><span class="l3">${esc(o.tag || '')}</span></span>
<span class="c-imp">${esc(o.impact || '–')}</span><span class="c-sev">${esc(MS_SEV[o.sev] || '–')}${o.cvss ? ` <span class="faint">${(+o.cvss).toFixed(1)}</span>` : ''}</span><span class="c-as">${o.assess ? esc(MS_ASSESS[o.assess].replace('Exploitation ', '')) : '–'}</span><span class="c-epss">${epssCell(v)}</span></div>`;
  return head + metrics
    + (zero.length ? panel('Zero-days in this release', '', `<div class="zd">${zero.map(({ o, v }) => miniRow(v, `<span class="zd-f">${o.exploited ? '<b>Exploited</b>' : ''}${o.disclosed ? '<span>Publicly disclosed</span>' : ''}</span>`)).join('')}</div>`, 'wide') : '')
    + `<div class="grid2">${panel('Impact', '<span class="faint">Select to filter</span>', hbars(imps, { act: 'ptImpact' }))}${panel('Most-patched products', '<span class="faint">Select to filter</span>', hbars(fams, { act: 'ptFam' }))}</div>`
    + `<div class="toolbar"><label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg><input id="ptq" type="search" data-pt="q" value="${esc(PT.q)}" placeholder="Filter this release" autocomplete="off" aria-label="Filter this release"></label>${chips}<span class="sp"></span><span class="faint">${num(list.length)} of ${num(rows.length)}</span></div>`
    + `<div class="table ptable"><div class="row head pt"><span class="c-score">Priority</span><span class="c-main">Vulnerability</span><span class="c-imp">Impact</span><span class="c-sev">Severity</span><span class="c-as">Microsoft assessment</span><span class="c-epss">EPSS</span></div>${list.slice(0, PT.limit).map(ptRow).join('') || empty('No CVEs match.')}
${list.length > PT.limit ? `<div class="more-row"><button type="button" class="btn" data-act="ptMore">Show ${Math.min(100, list.length - PT.limit)} more</button></div>` : ''}</div>`;
}

/* Trends */
const T = { range: '12' };
function viewTrends() {
  if (!S.vulns.length) return stateBlock();
  const kev = S.vulns.filter(v => v.kev);
  const cut = T.range === 'all' ? 0 : Date.now() - (+T.range) * 30.44 * DAY;
  const win = kev.filter(v => v.kaTs >= cut);
  const vend = topCounts(win, v => [v.v], 12).map(([n, c]) => ({ key: n, label: n, n: c }));
  const cw = topCounts(win, v => v.cwe, 12).map(([c, n]) => ({ key: c, label: cweName(c) || c, sub: c, n }));
  const sevs = [['C', 'Critical', 's4'], ['H', 'High', 's3'], ['M', 'Medium', 's2'], ['L', 'Low', 's1']].map(([k, l, cls]) => ({ key: k, label: l, cls, n: win.filter(v => v.sv === k).length }));
  const unr = win.filter(v => !v.sv).length;
  if (unr) sevs.push({ key: 'none', label: 'Not scored', cls: 's0', n: unr });
  const years = {};
  for (const v of kev) {
    const y = (v.ka || '').slice(0, 4); if (!y) continue;
    const o = years[y] || (years[y] = { n: 0, rw: 0, edge: 0, weap: 0, d: [] });
    o.n++; if (v.kr) o.rw++; if (v.edge) o.edge++; if (v.weap) o.weap++;
    if (v.pubTs && v.kaTs >= v.pubTs) o.d.push((v.kaTs - v.pubTs) / DAY);
  }
  const median = a => { if (!a.length) return null; const b = [...a].sort((x, y) => x - y), m = b.length >> 1; return b.length % 2 ? b[m] : (b[m - 1] + b[m]) / 2; };
  const share = (a, b) => b ? Math.round(a / b * 100) + '%' : '–';
  const yRows = Object.keys(years).sort().reverse().map(y => { const o = years[y], md = median(o.d); return `<tr><th scope="row"><button type="button" class="linkish" data-act="kevYear" data-k="${y}">${y}</button></th><td>${num(o.n)}</td><td>${share(o.rw, o.n)}</td><td>${share(o.edge, o.n)}</td><td>${share(o.weap, o.n)}</td><td>${md == null ? '–' : Math.round(md) + ' days'}</td></tr>`; }).join('');
  const bands = BANDS.map(b => ({ key: b[0], label: b[1], cls: 'b-' + b[0], n: S.vulns.filter(v => v.band === b[0] && v.ts >= Date.now() - 30 * DAY).length }));
  const avail = [['weap', 'Metasploit module', win.filter(v => v.weap).length], ['poc', 'Other public exploit code', win.filter(v => !v.weap && v.poc).length], ['tmpl', 'Nuclei detection template', win.filter(v => v.xn).length]].map(([k, l, n]) => ({ key: k, label: l, n }));
  return `<div class="toolbar"><label class="muted" for="trRange">Vendors, weaknesses and severity for</label><select id="trRange" data-t="range">${opt('12', 'the last 12 months', T.range)}${opt('24', 'the last 24 months', T.range)}${opt('all', 'all time', T.range)}</select><span class="faint">${plural(win.length, 'known-exploited vulnerability', 'known-exploited vulnerabilities')} in range</span></div>
${panel('Added to CISA KEV per month, last 24 months', '<span class="faint">Select a month to see its entries</span>', monthCols(kev, 'kevMonth'), 'wide')}
<div class="grid2">${panel('Most-exploited vendors', '', hbars(vend, { act: 'vendorGo' }))}${panel('Weaknesses behind exploited bugs', '', hbars(cw, { act: 'cweKev' }))}</div>
<div class="grid2">${panel('Severity of exploited bugs', '', segbar(sevs, { act: 'kevSev' }))}${panel('Exploit code for exploited bugs', '', hbars(avail))}</div>
${panel('Priority mix, last 30 days', '<span class="faint">All sources, by Cyber Digest priority</span>', segbar(bands, { act: 'bandGo' }), 'wide')}
${panel('By year', '', `<table class="yt"><thead><tr><th scope="col">Year added</th><th scope="col">Entries</th><th scope="col">Ransomware</th><th scope="col">Perimeter</th><th scope="col">Metasploit</th><th scope="col" title="Median days from CVE publication to KEV listing">Publication to KEV</th></tr></thead><tbody>${yRows}</tbody></table>`, 'wide')}`;
}

/* News */
function viewNews() {
  const v = $('#view');
  if (v.dataset.built !== 'news') {
    v.dataset.built = 'news';
    v.innerHTML = `<div class="toolbar"><label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg><input id="nq" type="search" data-n="q" value="${esc(N.q)}" placeholder="Filter headlines" autocomplete="off" aria-label="Filter headlines"></label>
<div class="seg-tabs" role="group" aria-label="Type" id="ncat"></div></div><div class="chips sigs" id="ntog"></div><div class="chips srcs" id="nsrc"></div><div class="panel" id="nres"></div>`;
  }
  if (!S.news.length && S.loading) { $('#nres').innerHTML = loadingBlock(6); return; }
  const cats = [['', 'All'], ['news', 'News'], ['research', 'Research'], ['advisory', 'Advisories']];
  $('#ncat').innerHTML = cats.map(([k, l]) => `<button type="button" class="${N.cat === k ? 'on' : ''}" data-act="ncat" data-k="${k}" aria-pressed="${N.cat === k}">${l}</button>`).join('');
  $('#ntog').innerHTML = [['unread', 'Unread'], ['saved', 'Saved'], ['watch', 'Your stack'], ['cve', 'Mentions a CVE']].map(([k, l]) => `<button type="button" class="chip tog${N[k] ? ' on' : ''}" data-act="ntog" data-k="${k}" aria-pressed="${N[k]}">${l}</button>`).join('');
  const srcCount = {};
  S.news.forEach(n => { if (!N.cat || n.c === N.cat) srcCount[n.s] = (srcCount[n.s] || 0) + 1; });
  $('#nsrc').innerHTML = `<button type="button" class="chip${!N.src ? ' on' : ''}" data-act="nsrc" data-k="">All sources</button>` + Object.entries(srcCount).sort((a, b) => b[1] - a[1]).map(([s, c]) => `<button type="button" class="chip${N.src === s ? ' on' : ''}${P.hiddenSources.includes(s) ? ' muted' : ''}" data-act="nsrc" data-k="${esc(s)}">${esc(s)} <span class="faint">${c}</span></button>`).join('');
  const q = N.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const list = S.news.filter(n => (!N.cat || n.c === N.cat) && (N.src ? n.s === N.src : !P.hiddenSources.includes(n.s)) && (!N.unread || !P.read['news:' + n.u]) && (!N.saved || P.saved['news:' + n.u]) && (!N.watch || n.watch.length) && (!N.cve || (n.cv && n.cv.length)) && q.every(t => n.hay.includes(t)));
  $('#nres').innerHTML = list.length ? `<div class="nlist">${list.slice(0, N.limit).map(n => newsRow(n)).join('')}</div>` + (list.length > N.limit ? `<div class="more-row"><button type="button" class="btn" data-act="nmore">Show more</button><span class="faint">${num(list.length - N.limit)} not shown</span></div>` : '') : empty('No headlines match.');
}

/* Indicators */
const IOC_TABS = {
  feodo: { name: 'Botnet C2 servers', src: 'Feodo Tracker', cols: ['IP address', 'Port', 'Malware', 'Status', 'First seen', 'Last online', 'Country', 'Network'], ioc: 0, url: r => 'https://feodotracker.abuse.ch/browse/host/' + r[0] + '/' },
  threatfox: { name: 'ThreatFox', src: 'ThreatFox', cols: ['Indicator', 'Type', 'Threat', 'Malware', 'Confidence', 'First seen', 'Tags'], ioc: 0 },
  urlhaus: { name: 'Malware URLs', src: 'URLhaus', cols: ['URL', 'Status', 'Threat', 'Tags', 'Added', 'Host'], ioc: 0 },
  bazaar: { name: 'Malware samples', src: 'MalwareBazaar', cols: ['SHA-256', 'File name', 'Type', 'Family', 'First seen', 'Tags'], ioc: 0, url: r => 'https://bazaar.abuse.ch/sample/' + r[0] + '/' }
};
const I = { tab: 'feodo', q: '' };
function viewIOCs() {
  if (!S.vulns.length && S.loading) return stateBlock();
  const tab = IOC_TABS[param] ? param : I.tab;
  I.tab = tab;
  const t = IOC_TABS[tab], rows = (S.iocs[tab] || []);
  const st = S.sources[tab] || {};
  const q = I.q.trim().toLowerCase();
  const list = rows.filter(r => !q || r.join(' ').toLowerCase().includes(q));
  const tabs = Object.entries(IOC_TABS).map(([k, x]) => `<a href="#iocs/${k}" class="${k === tab ? 'on' : ''}" aria-current="${k === tab ? 'page' : 'false'}">${x.name} <span class="faint">${num((S.iocs[k] || []).length)}</span></a>`).join('');
  const needKey = st.needsKey;
  const body = needKey ? `<div class="empty"><p>${esc(t.src)} needs a free abuse.ch Auth-Key since October 2026. Create one at <a href="https://auth.abuse.ch/" target="_blank" rel="noopener noreferrer">auth.abuse.ch</a>, then add it to the GitHub repository as a secret named <code>ABUSECH_AUTH_KEY</code>. The next scheduled run fills this tab.</p></div>`
    : !rows.length ? empty(st.ok === false && st.msg ? 'The last update failed: ' + esc(st.msg) + '.' : 'No indicators in the latest update.')
    : `<div class="ioc-wrap"><table class="ioc"><thead><tr>${t.cols.map(c => `<th scope="col">${c}</th>`).join('')}</tr></thead><tbody>${list.slice(0, 300).map(r => `<tr>${r.map((c, i) => i === t.ioc ? `<td class="mono">${t.url ? `<a href="${esc(t.url(r))}" target="_blank" rel="noopener noreferrer">${esc(c)}</a>` : esc(c)}</td>` : `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  return `<nav class="tabs" aria-label="Indicator feeds">${tabs}</nav>
<div class="toolbar"><label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg><input id="iq" type="search" data-i="q" value="${esc(I.q)}" placeholder="Filter indicators" autocomplete="off" aria-label="Filter indicators"></label>
<span class="sp"></span>${rows.length ? `<button type="button" class="btn sm ghost" data-act="iocCopy">${icon('copy')}Copy ${list.length === rows.length ? 'all' : num(list.length)} as a blocklist</button><button type="button" class="btn sm ghost" data-act="iocCsv">${icon('download')}CSV</button>` : ''}</div>
<p class="faint small">${esc(t.src)} by abuse.ch, shared under CC0. ${st.at ? 'Updated ' + ago(parseDate(st.at)) + '.' : ''} Check indicators against your own telemetry before blocking: addresses get reused.</p>
<div class="panel flush">${body}</div>`;
}

/* Watchlist */
const PRESETS = ['Microsoft', 'Windows', 'Exchange', 'Fortinet', 'Cisco', 'Ivanti', 'Citrix', 'Palo Alto Networks', 'VMware', 'Veeam', 'SonicWall', 'Check Point', 'Juniper', 'F5', 'Atlassian', 'Oracle', 'SAP', 'Apache', 'Linux', 'Google Chrome', 'Apple', 'WordPress'];
function viewWatch() {
  const w = activeWatch();
  const hits = S.vulns.filter(v => v.watch.length).sort(byScore);
  const nHits = S.news.filter(n => n.watch.length);
  const count = t => S.vulns.filter(v => v.watch.includes(t)).length;
  const share = location.origin + '/#today?stack=' + encodeURIComponent(w.join(','));
  const sug = PRESETS.filter(p => !w.some(t => t.toLowerCase() === p.toLowerCase()));
  const shared = S.stack ? `<div class="note">You are viewing a shared stack. <button type="button" class="btn sm" data-act="stackKeep">Save it as my watchlist</button> <button type="button" class="btn sm ghost" data-act="stackDrop">Go back to mine</button></div>` : '';
  return shared + `<section class="panel"><header class="ph"><h2>Your stack</h2></header><div class="pad">
<p class="muted">Add the vendors, products and keywords you run. Matching CVEs and headlines get a +${P.weights.watch} priority boost and show up first on Today. Matching is whole-word, so “IT” will not match “item”.</p>
<div class="toolbar tight"><input id="wq" class="in" placeholder="e.g. Fortinet, Exchange, OpenSSL" autocomplete="off" aria-label="Add watchlist terms, separated by commas"><button type="button" class="btn primary" data-act="watchAddInput">${icon('plus')}Add</button></div>
<div class="chips">${w.length ? w.map(t => `<span class="chip on">${esc(t)} <span class="faint">${num(count(t))}</span><button type="button" class="x" data-act="watchDel" data-term="${esc(t)}" aria-label="Remove ${esc(t)}">${icon('x')}</button></span>`).join('') : '<span class="faint">Nothing on your watchlist yet.</span>'}</div>
${sug.length ? `<div class="chips"><span class="faint">Common:</span>${sug.slice(0, 16).map(t => `<button type="button" class="chip add" data-act="watchAdd" data-term="${esc(t)}">${icon('plus')}${esc(t)}</button>`).join('')}</div>` : ''}
${w.length ? `<div class="share"><p class="muted">Share this stack with a colleague or customer: the link opens Cyber Digest ranked for these products, without changing their own watchlist.</p><div class="toolbar tight"><input class="in mono" readonly value="${esc(share)}" aria-label="Share link"><button type="button" class="btn" data-act="copy" data-text="${esc(share)}">${icon('copy')}Copy link</button><button type="button" class="btn ghost" data-act="watchIcs">${icon('cal')}KEV deadlines to calendar</button></div></div>` : ''}
</div></section>
${w.length ? `<div class="grid2">${panel('Matching vulnerabilities', hits.length ? more(vulnsLink({ watch: true })) : '', hits.length ? hits.slice(0, 10).map(v => miniRow(v)).join('') : empty('No matches in the current data.'))}${panel('Matching headlines', nHits.length ? more('#news') : '', nHits.length ? `<div class="nlist">${nHits.slice(0, 8).map(n => newsRow(n, true)).join('')}</div>` : empty('No matching headlines.'))}</div>` : ''}`;
}

/* Saved */
function viewSaved() {
  const keys = Object.keys(P.saved).sort((a, b) => (P.saved[b].at || 0) - (P.saved[a].at || 0));
  const cves = keys.filter(k => k.startsWith('cve:')).map(k => S.map.get(k.slice(4)) || stub(k.slice(4)));
  const news = keys.filter(k => k.startsWith('news:')).map(k => Object.assign({ u: k.slice(5) }, P.saved[k]));
  if (!keys.length) return empty('Nothing saved yet. Use the bookmark on any vulnerability or headline to keep it here.');
  return (cves.length ? panel('Vulnerabilities', `<span class="ph-r"><button type="button" class="btn sm ghost" data-act="savedCsv">${icon('download')}CSV</button></span>`, `<div class="table">${tableHead(false)}${cves.map(v => rowHTML(v)).join('')}</div>`, 'wide') : '')
    + (news.length ? panel('Headlines', '', `<div class="nlist">${news.map(n => newsRow({ t: n.t || n.u, u: n.u, s: n.s || '', c: n.c || 'news', ts: n.ts || 0, x: '', cv: [], watch: [] })).join('')}</div>`, 'wide') : '');
}

/* Daily brief */
function briefData() {
  const now = Date.now(), t0 = todayStart();
  const kevNew = S.vulns.filter(v => v.kev && v.kaTs >= t0 - 2 * DAY).sort(byScore);
  const top = S.vulns.filter(v => v.ts >= now - 7 * DAY && v.score >= 60).sort(byScore).slice(0, 10);
  // upcoming deadlines first, then the ones that just passed, so a long overdue list never hides what is next
  const dueUp = S.vulns.filter(v => v.kev && v.dueTs >= t0 && v.dueTs <= t0 + 7 * DAY).sort((a, b) => a.dueTs - b.dueTs || byScore(a, b));
  const duePast = S.vulns.filter(v => v.kev && v.dueTs >= t0 - 7 * DAY && v.dueTs < t0).sort((a, b) => b.dueTs - a.dueTs || byScore(a, b));
  const due = [...dueUp, ...duePast].slice(0, 8);
  const rising = S.vulns.filter(v => v.rising).sort((a, b) => b.edelta - a.edelta).slice(0, 5);
  const stack = activeWatch().length ? S.vulns.filter(v => v.watch.length && v.ts >= now - 7 * DAY).sort(byScore).slice(0, 8) : [];
  const news = S.news.filter(n => n.ts >= now - 1.5 * DAY && !P.hiddenSources.includes(n.s)).slice(0, 6);
  const pt = S.pt.index && S.pt.index.releases && S.pt.index.releases[0];
  const figs = {
    act7: S.vulns.filter(v => v.score >= 80 && v.ts >= now - 7 * DAY).length,
    kev7: S.vulns.filter(v => v.kev && v.kaTs >= t0 - 6 * DAY).length,
    due7: S.vulns.filter(v => v.kev && v.dueTs >= t0 && v.dueTs <= t0 + 7 * DAY).length,
    new7: (S.meta && S.meta.nvd && S.meta.nvd.total) || S.vulns.filter(v => v.pubTs >= now - 7 * DAY).length
  };
  return { now, kevNew, top, due, dueUp, duePast, rising, stack, news, pt, ptNext: nextPatchTuesday(), figs };
}
function briefSummary(B) {
  const s = [];
  s.push(B.kevNew.length ? `CISA added ${plural(B.kevNew.length, 'vulnerability', 'vulnerabilities')} to the known-exploited list in the last 48 hours${B.kevNew.length > 1 ? ', led by ' : ': '}${B.kevNew[0].id} (${B.kevNew[0].v || 'unknown vendor'}).` : 'No new additions to the CISA known-exploited list in the last 48 hours.');
  const act = B.top.filter(v => v.score >= 80).length;
  s.push(act ? `${plural(act, 'item')} from the last 7 days ${act === 1 ? 'scores' : 'score'} Act now.` : 'Nothing from the last 7 days scores Act now.');
  const up = B.dueUp.length, past = B.duePast.length;
  if (up) s.push(`${plural(up, 'KEV deadline')} ${up === 1 ? 'falls' : 'fall'} in the next 7 days${past ? ', and ' + num(past) + ' passed in the last 7' : ''}.`);
  else if (past) s.push(`${plural(past, 'KEV deadline')} passed in the last 7 days.`);
  const d = Math.round((B.ptNext - todayStart()) / DAY);
  if (d <= 7) s.push(`Patch Tuesday is ${d === 0 ? 'today' : d === 1 ? 'tomorrow' : 'in ' + d + ' days'}.`);
  return s.join(' ');
}
function viewBrief() {
  if (!S.vulns.length) return stateBlock();
  const B = briefData(), d = new Date();
  const href = v => location.origin + '/#cve/' + encodeURIComponent(v.id);
  const meta = v => [v.v, v.kev ? 'in CISA KEV' : '', v.weap ? 'Metasploit module' : v.poc ? 'public exploit' : '', v.e != null ? 'EPSS ' + pct(v.e) : ''].filter(Boolean).join(', ');
  const item = (v, extra) => `<li><span class="bl-s b-${v.band}" title="Priority ${v.score}: ${band(v.score)[1]}">${v.score}</span><span class="bl-m"><a class="bl-id" href="${esc(href(v))}">${esc(v.id)}</a><span class="bl-t">${esc(v.title)}</span><span class="bl-x">${esc(extra || meta(v))}</span></span></li>`;
  const sec = (t, items, fn, emptyMsg) => `<section><h2>${t}${items.length ? `<span>${num(items.length)}</span>` : ''}</h2>${items.length ? `<ol class="bl">${items.map(fn || (v => item(v))).join('')}</ol>` : `<p class="b-p faint">${emptyMsg}</p>`}</section>`;
  const fig = (l, n, hot) => `<div class="b-fig"><span>${l}</span><b class="${hot && n ? 'hot' : ''}">${num(n)}</b></div>`;
  return `<div class="brief-bar"><button type="button" class="btn primary" data-act="print">${icon('print')}Print or save as PDF</button><button type="button" class="btn" data-act="briefMd">${icon('copy')}Copy for Teams or Slack</button><button type="button" class="btn ghost" data-act="briefMdFile">${icon('download')}Download Markdown</button></div>
<article class="brief" id="briefDoc">
<div class="b-top"><span class="b-brand">${MARK}Cyber Digest</span><span class="b-site">${esc(location.host)}</span></div>
<p class="eyebrow"><i></i>Daily brief<span aria-hidden="true">·</span>Data as of ${S.generated ? stamp(S.generated) : 'unknown'}</p>
<h1>${DAYS[d.getDay()]} ${d.getDate()} ${MONTHS[d.getMonth()]},<br><em>what needs doing.</em></h1>
<p class="b-sum">${esc(briefSummary(B))}</p>
<div class="b-figs">${fig('Act now, 7 days', B.figs.act7, true)}${fig('Added to KEV, 7 days', B.figs.kev7)}${fig('KEV due, next 7 days', B.figs.due7)}${fig('New CVEs, 7 days', B.figs.new7)}</div>
${sec('New to CISA KEV, last 48 hours', B.kevNew, null, 'Nothing new on the known-exploited list.')}
${sec('Top priority, last 7 days', B.top, null, 'Nothing scores 60 or more this week.')}
${sec('KEV deadlines, a week either side', B.due, v => item(v, `Due ${fmtDate(v.dueTs)} (${relDay(v.dueTs)})${v.v ? ', ' + v.v : ''}`), 'No deadlines this fortnight.')}
${activeWatch().length ? sec('Your stack, last 7 days', B.stack, null, 'Nothing new for your watchlist.') : ''}
${sec('EPSS movers', B.rising, v => item(v, `EPSS up ${Math.round(v.edelta * 100)} points to ${pct(v.e)}${v.v ? ', ' + v.v : ''}`), 'No big moves this week.')}
${B.pt ? `<section><h2>Patch Tuesday</h2><p class="b-p">${esc(MONTHS[+B.pt.month.slice(5) - 1])} release: ${num(B.pt.total)} CVEs, ${num(B.pt.critical)} critical, ${plural(B.pt.exploited, 'exploited zero-day')}, ${num(B.pt.disclosed)} publicly disclosed. Next release ${fmtDate(B.ptNext, true)}, ${relDay(B.ptNext)}.</p></section>` : ''}
<section><h2>Headlines${B.news.length ? `<span>${num(B.news.length)}</span>` : ''}</h2>${B.news.length ? `<ul class="bn">${B.news.map(n => `<li><a href="${esc(safeUrl(n.u))}" target="_blank" rel="noopener noreferrer">${esc(n.t)}</a><span>${esc(n.s)}, ${ago(n.ts)}</span></li>`).join('')}</ul>` : '<p class="b-p faint">No headlines in the last day and a half.</p>'}</section>
<footer>Priority 0 to 100 calculated by Cyber Digest from CISA KEV, EPSS, CVSS and exploit intelligence. Generated from public sources at ${esc(location.host)}. Guidance only, not security advice: check vendor advisories and your own environment before acting.</footer>
</article>`;
}
function briefMarkdown() {
  const B = briefData(), d = new Date();
  const L = [];
  const site = (S.meta && S.meta.site) || location.origin;
  const item = v => `- **${v.id}** (${v.score}, ${band(v.score)[1]}) ${v.title}${v.v ? ', ' + v.v : ''} ${site}/#cve/${v.id}`;
  L.push(`**Cyber Digest daily brief, ${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}**`, '', briefSummary(B), '');
  if (B.kevNew.length) L.push('**New to CISA KEV (48 h)**', ...B.kevNew.slice(0, 8).map(item), '');
  if (B.top.length) L.push('**Top priority (7 days)**', ...B.top.slice(0, 8).map(item), '');
  if (B.due.length) L.push('**KEV deadlines**', ...B.due.map(v => `- **${v.id}** ${v.title}: due ${fmtDate(v.dueTs)} (${relDay(v.dueTs)})`), '');
  if (B.stack.length) L.push('**Your stack**', ...B.stack.map(item), '');
  if (B.news.length) L.push('**Headlines**', ...B.news.slice(0, 6).map(n => `- ${n.t} (${n.s}) ${n.u}`), '');
  return L.join('\n');
}

/* Settings and sources */
const SOURCE_INFO = [
  ['kev', 'CISA Known Exploited Vulnerabilities', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
  ['nvdkev', 'NVD records for every KEV entry', 'https://nvd.nist.gov/'],
  ['nvd', 'NVD: CVEs published in the last 7 days', 'https://nvd.nist.gov/'],
  ['epss', 'FIRST EPSS scores and 7 and 30-day history', 'https://www.first.org/epss/'],
  ['ghsa', 'GitHub reviewed security advisories', 'https://github.com/advisories'],
  ['msrc', 'Microsoft Security Response Center releases', 'https://msrc.microsoft.com/update-guide'],
  ['msf', 'Metasploit Framework module index', 'https://github.com/rapid7/metasploit-framework'],
  ['nuclei', 'ProjectDiscovery Nuclei CVE templates', 'https://github.com/projectdiscovery/nuclei-templates'],
  ['edb', 'Exploit-DB index', 'https://gitlab.com/exploit-database/exploitdb'],
  ['poc', 'PoC-in-GitHub index', 'https://github.com/nomi-sec/PoC-in-GitHub'],
  ['news', 'News, research and advisory feeds', ''],
  ['feodo', 'abuse.ch Feodo Tracker', 'https://feodotracker.abuse.ch/'],
  ['threatfox', 'abuse.ch ThreatFox', 'https://threatfox.abuse.ch/'],
  ['urlhaus', 'abuse.ch URLhaus', 'https://urlhaus.abuse.ch/'],
  ['bazaar', 'abuse.ch MalwareBazaar', 'https://bazaar.abuse.ch/']
];
function viewSettings() {
  const theme = P.theme;
  const wRows = WEIGHT_INFO.map(([k, l, d]) => `<div class="wrow"><label for="w-${k}"><b>${l}</b><span class="faint">${d}</span></label><input type="range" id="w-${k}" min="0" max="${k === 'epss' || k === 'kev' ? 40 : 30}" step="1" value="${P.weights[k]}" data-w="${k}"><output for="w-${k}">${P.weights[k]}</output></div>`).join('');
  const src = SOURCE_INFO.map(([k, name, url]) => {
    const s = S.sources[k];
    const state = !s ? ['', 'Not reported'] : s.needsKey ? ['off', 'Needs a free key'] : s.ok ? ['ok', 'Up to date'] : s.stale ? ['bad', 'Failed, showing last good copy'] : ['bad', 'Failed'];
    return `<tr><th scope="row">${url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(name)}</a>` : esc(name)}</th><td><span class="st ${state[0]}">${state[1]}</span>${s && s.msg && !s.ok ? `<br><span class="faint small">${esc(s.msg)}</span>` : ''}</td><td>${s && s.n != null ? num(s.n) : '–'}</td><td>${s && (s.ok ? s.at : s.lastGood) ? ago(parseDate(s.ok ? s.at : s.lastGood)) : '–'}</td></tr>`;
  }).join('');
  const feeds = (S.sources.news && S.sources.news.feeds) || {};
  const feedRows = Object.entries(feeds).sort((a, b) => a[0].localeCompare(b[0])).map(([n, f]) => `<label class="feed"><input type="checkbox" data-act="feedToggle" data-k="${esc(n)}"${P.hiddenSources.includes(n) ? '' : ' checked'}> ${esc(n)} <span class="faint">${f.ok ? plural(f.n, 'item') : 'not responding'}</span></label>`).join('');
  return `<div class="settings">
${panel('Appearance', '', `<div class="pad"><div class="seg-tabs" role="radiogroup" aria-label="Theme">${[['system', 'Match my device'], ['light', 'Light'], ['dark', 'Dark']].map(([k, l]) => `<button type="button" role="radio" aria-checked="${theme === k}" class="${theme === k ? 'on' : ''}" data-act="setTheme" data-k="${k}">${l}</button>`).join('')}</div></div>`)}
${panel('How priority is scored', '<button type="button" class="btn sm ghost" data-act="weightsReset">Reset to defaults</button>', `<div class="pad"><p class="muted">Each vulnerability starts at 0 and gains points for every piece of evidence below, capped at 100. 80 or more is Act now, 60 Prioritise, 35 Plan, below that Monitor. Change a weight and every list re-ranks on this device only.</p><div class="weights">${wRows}</div></div>`, 'wide')}
${panel('Your data', '', `<div class="pad"><p class="muted">Your watchlist, saved items, read marks and weights stay in this browser${LS ? '' : ' for this visit only (storage is blocked here)'}. None of it leaves your device: there are no accounts, no cookies and no trackers. Page views are counted anonymously by Cloudflare Web Analytics, which stores nothing on your device.</p><div class="toolbar tight"><button type="button" class="btn" data-act="exportSettings">${icon('download')}Export settings</button><button type="button" class="btn" data-act="importSettings">Import settings</button><button type="button" class="btn ghost" data-act="clearRead">Mark everything unread</button><button type="button" class="btn ghost danger" data-act="resetAll">Reset everything</button></div></div>`)}
${panel('Sources', `<span class="faint">Snapshot from ${S.generated ? ago(S.generated) : 'unknown'}, refreshed every 2 hours</span>`, `<div class="pad"><table class="srcs-t"><thead><tr><th scope="col">Source</th><th scope="col">Status</th><th scope="col">Items</th><th scope="col">Last good update</th></tr></thead><tbody>${src}</tbody></table></div>`, 'wide')}
${feedRows ? panel('Headline sources', '<span class="faint">Untick to hide a source everywhere</span>', `<div class="pad feeds">${feedRows}</div>`, 'wide') : ''}
${panel('About and notices', '', `<div class="pad prose">
<p>Cyber Digest is an independent, non-commercial project that ranks public vulnerability and threat data into one daily queue. It runs as a static site: a scheduled job collects the sources every 2 hours and this page does all filtering in your browser. Open a vulnerability to see every reason behind its score.</p>
<p><b>Guidance only.</b> Data can be delayed, incomplete or wrong, and the priority score is an opinion calculated by Cyber Digest. It is not produced or endorsed by CISA, NIST, FIRST, MITRE, GitHub, Microsoft or abuse.ch, and it does not replace vendor advisories or your own risk assessment.</p>
<p><b>NVD.</b> This product uses data from the NVD API but is not endorsed or certified by the NVD. <b>CVE and CWE</b> are trademarks of The MITRE Corporation, used under the <a href="https://www.cve.org/Legal/TermsOfUse" target="_blank" rel="noopener noreferrer">CVE</a> and <a href="https://cwe.mitre.org/about/termsofuse.html" target="_blank" rel="noopener noreferrer">CWE</a> terms of use. <b>KEV</b> is published by CISA. <b>EPSS</b> is by FIRST (<a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer">first.org/epss</a>). <b>GitHub Advisory Database</b> content is CC BY 4.0. <b>Microsoft</b> release data comes from the MSRC CVRF API. <b>Exploit intelligence</b> indexes come from Metasploit Framework (BSD), Nuclei templates (MIT), Exploit-DB and PoC-in-GitHub; Cyber Digest links to them and hosts no exploit code. <b>Indicators</b> are by abuse.ch (CC0). <b>Headlines</b> belong to their publishers and link to the original.</p>
<p><b>Contact.</b> Questions, corrections or ideas: <a href="mailto:support@cybersecdigestdaily.com">support@cybersecdigestdaily.com</a>. Security issues with this site: see <a href="/.well-known/security.txt">security.txt</a>.</p>
<p>Product and company names are trademarks of their owners, used to identify products only. Typefaces: Instrument Sans and Instrument Serif by Instrument, JetBrains Mono by JetBrains, all under the SIL Open Font License.</p>
<p>Shortcuts: <kbd>/</kbd> or <kbd>${MOD}</kbd> <kbd>K</kbd> search, <kbd>J</kbd> <kbd>K</kbd> move through a list, <kbd>Enter</kbd> open, <kbd>S</kbd> save, <kbd>Esc</kbd> close.</p></div>`, 'wide')}
</div>`;
}

/* ───────────── chrome, routing and rendering ───────────── */
const BNAV = [['today', 'today', 'Today'], ['vulns', 'vulns', 'Vulns'], ['patch-tuesday', 'pt', 'Patch Tue'], ['news', 'news', 'News']];
const MORE = [['vendors', 'vendors', 'Vendors'], ['trends', 'trends', 'Trends'], ['iocs', 'iocs', 'Indicators'], ['watchlist', 'watch', 'Watchlist'], ['saved', 'saved', 'Saved'], ['brief', 'brief', 'Daily brief'], ['settings', 'settings', 'Settings']];
function navState() {
  const d30 = Date.now() - 30 * DAY;
  return {
    cur: cur === 'vendor' ? 'vendors' : cur === 'cve' ? 'vulns' : cur,
    act: S.vulns.filter(v => v.score >= 80 && v.ts >= d30).length,
    watch: S.vulns.filter(v => v.watch.length && v.ts >= d30).length,
    saved: Object.keys(P.saved).length
  };
}
function navHTML() {
  const s = navState();
  const badge = id => id === 'today' && s.act ? `<span class="n hot" title="${esc(plural(s.act, 'item') + ' at Act now in the last 30 days')}">${num(s.act)}</span>`
    : id === 'watchlist' && s.watch ? `<span class="n" title="Matches in the last 30 days">${num(s.watch)}</span>` : id === 'saved' && s.saved ? `<span class="n">${num(s.saved)}</span>` : '';
  const a = ([id, ic, l]) => `<a href="#${id}" class="${s.cur === id ? 'on' : ''}"${s.cur === id ? ' aria-current="page"' : ''}>${icon(ic)}<span>${l}</span>${badge(id)}</a>`;
  return `<div class="ng">${NAV[0][1].map(a).join('')}</div><span class="nav-sep" aria-hidden="true"></span><div class="ng">${NAV[1][1].map(a).join('')}</div>`
    + `<div class="ng ng-r">${NAV[2][1].map(a).join('')}<a href="#settings" class="nav-set${s.cur === 'settings' ? ' on' : ''}"${s.cur === 'settings' ? ' aria-current="page"' : ''} title="Settings and sources">${icon('settings')}<span>Settings and sources</span></a></div>`;
}
// Phones: the four most-used sections in thumb reach, everything else one tap away under More
function bnavHTML() {
  const s = navState(), inMore = !BNAV.some(b => b[0] === s.cur);
  return BNAV.map(([id, ic, l]) => `<a href="#${id}" class="${s.cur === id ? 'on' : ''}"${s.cur === id ? ' aria-current="page"' : ''}>${icon(ic)}<span>${l}</span>${id === 'today' && s.act ? `<span class="n" aria-label="${esc(plural(s.act, 'item') + ' at Act now')}">${num(s.act)}</span>` : ''}</a>`).join('')
    + `<button type="button" class="${inMore ? 'on' : ''}" data-act="sheetOpen" aria-haspopup="dialog" aria-controls="sheet" aria-expanded="${!$('#sheet').hidden}">${icon('more')}<span>More</span></button>`;
}
function sheetHTML() {
  const s = navState();
  return MORE.map(([id, ic, l]) => `<a href="#${id}" class="${s.cur === id ? 'on' : ''}"${s.cur === id ? ' aria-current="page"' : ''}>${icon(ic)}<span>${l}</span>${id === 'watchlist' && s.watch ? `<span class="n">${num(s.watch)}</span>` : id === 'saved' && s.saved ? `<span class="n">${num(s.saved)}</span>` : ''}</a>`).join('')
    + `<a href="/feed.xml">${icon('rss')}<span>RSS feed</span></a>`;
}
function openSheet() {
  const sh = $('#sheet'), g = $('#sheetGrid');
  g.innerHTML = sheetHTML();
  sh.hidden = false;
  document.body.classList.add('lock');
  $('#app').inert = true;
  setTimeout(() => { const f = g.querySelector('a'); if (f) f.focus({ preventScroll: true }); }, 30);
}
function closeSheet(silent) {
  const sh = $('#sheet');
  if (sh.hidden) return;
  sh.hidden = true;
  $('#app').inert = false;
  if (!D.id && $('#pal').hidden) document.body.classList.remove('lock');
  updateChrome();
  if (!silent) { const b = $('#bnav [data-act="sheetOpen"]'); if (b) b.focus({ preventScroll: true }); }
}
function tickerHTML() {
  const frame = inner => `<div class="wrap tk-in"><span class="tk-l"><i class="dot"></i><span>Live signal</span></span><div class="tk-s" role="group" aria-label="Latest additions to CISA KEV">${inner}</div></div>`;
  // While the first snapshot loads, keep the empty bar (index.html ships it) so the page under it never jumps
  if (!S.vulns.length) return S.error ? '' : frame('');
  const items = S.vulns.filter(v => v.kev).sort((a, b) => b.kaTs - a.kaTs || byScore(a, b)).slice(0, 10);
  if (!items.length) return '';
  const row = items.map(v => `<button type="button" class="tk" data-act="open" data-id="${esc(v.id)}" title="${esc(v.id + ': ' + v.title + '. Added to CISA KEV ' + fmtDate(v.kaTs, true))}"><span class="blab b-${v.band}">${band(v.score)[1]}</span><span class="tk-id">${esc(v.id)}</span><span class="tk-t">${esc(v.title)}</span></button>`).join('');
  // Seamless marquee: the row twice, animated by -50%. The copy is hidden from screen readers and the tab order.
  // Duration from an estimate of the row's width (12px mono ≈ 7.3px a character, 44px padding and ~70px badge per item) at ~38px a second.
  const px = items.reduce((n, v) => n + 114 + 7.3 * (v.id.length + Math.min(v.title.length, 46)), 0);
  const copy = row.replace(/<button type="button"/g, '<button type="button" tabindex="-1"');
  return frame(`<div class="tk-r" style="--tk-d:${Math.round(px / 38)}s"><div class="tk-g">${row}</div><div class="tk-g" aria-hidden="true">${copy}</div></div>`);
}
function setHTML(el, h) { if (el.dataset.h !== h) { el.dataset.h = h; el.innerHTML = h; } }
// Same, for big blocks: keeps the last HTML on the element object rather than in a DOM attribute
function patch(el, h) { if (el && el._h !== h) { el._h = h; el.innerHTML = h; } }
function updateChrome() {
  setHTML($('#nav'), navHTML());
  setHTML($('#bnav'), bnavHTML());
  if (!$('#sheet').hidden) setHTML($('#sheetGrid'), sheetHTML());
  setHTML($('#pageHead'), pageHeadHTML());
  const tk = $('#ticker'), th = cur === 'today' ? tickerHTML() : '';
  setHTML(tk, th); tk.hidden = !th;
  const name = cur === 'vendor' ? (param || 'Vendor') : cur === 'cve' ? (param || '').toUpperCase() : VIEWS[cur][0];
  document.title = cur === 'today' ? 'Cyber Digest: what to patch and hunt today' : name + ' | Cyber Digest';
  const stale = S.generated && dataAge() > STALE;
  const fr = $('#fresh');
  setHTML(fr, S.generated ? `<i class="dot${ageDot()}"></i>Updated ${ago(S.generated)}` : S.loading ? 'Loading…' : '');
  fr.className = 'fresh' + (stale ? ' stale' : '');
  fr.title = S.generated ? 'Data snapshot ' + stamp(S.generated) + '. New data every 2 hours.' : '';
  // relative data times and the console badge age with the page (this runs every minute)
  const lv = $('#view .console .live');
  if (lv && S.generated) { const t = document.createElement('template'); t.innerHTML = liveBadge(); const nb = t.content.firstElementChild; if (lv.className !== nb.className) lv.replaceWith(nb); }
  $$('#view time.ago').forEach(t => { const w = ago(Date.parse(t.dateTime)); if (w && t.textContent !== w) t.textContent = w; });
  const tb = $('#themeBtn');
  const nextT = { system: 'light', light: 'dark', dark: 'system' }[P.theme];
  setHTML(tb, icon(P.theme === 'dark' ? 'moon' : P.theme === 'light' ? 'sun' : 'auto'));
  tb.setAttribute('aria-label', 'Theme: ' + ({ system: 'matches your device', light: 'light', dark: 'dark' }[P.theme]) + '. Switch to ' + ({ system: 'device setting', light: 'light', dark: 'dark' }[nextT]));
  tb.title = tb.getAttribute('aria-label');
  $('#searchBtn').title = 'Search (' + MOD + ' K or /)';
  // banner: shared stack, stale or failed sources
  const bn = $('#banner');
  let msg = '';
  if (S.stack) msg = `Viewing a shared stack: <b>${esc(S.stack.join(', '))}</b>. <button type="button" class="btn sm" data-act="stackKeep">Save as my watchlist</button> <button type="button" class="btn sm ghost" data-act="stackDrop">Use my own</button>`;
  else if (S.error && S.vulns.length) msg = `Could not refresh: ${esc(S.error)}. Showing the copy from ${ago(S.generated)}.`;
  else if (stale) msg = `This data is ${ago(S.generated).replace(' ago', '')} old. The scheduled update may be delayed; figures can be out of date.`;
  setHTML(bn, msg); bn.hidden = !msg;
}
// Today: index.html ships the hero and every render fills those same elements in place. Rebuilding them
// would move the page under the reader (layout shift) and restart the largest-paint timer (LCP).
const TODAY_SHELL = (() => {
  const v = $('#view');
  return v && v.dataset.built === 'today' && v.querySelector('.hero') ? v.innerHTML
    : `<section class="hero"><div><p class="eyebrow"></p><h1 class="display">Threat intelligence,<br><em>without the noise.</em></h1><p class="lede"></p><p class="urg"></p><div class="cta"><button type="button" class="btn primary lg" data-act="scrollQueue">Open today's work queue${icon('arrowR')}</button><a class="btn lg" href="#brief">Daily brief</a></div></div><aside class="console" aria-label="Threat operations summary"></aside></section><div id="todayRest"></div>`;
})();
function renderToday(v) {
  if (v.dataset.built !== 'today' || !v.querySelector('.hero')) { v.innerHTML = TODAY_SHELL; v.dataset.built = 'today'; }
  const t = viewToday(), hero = $('.hero', v);
  const ae = document.activeElement, fid = ae && v.contains(ae) && ae.id;
  if (t.eb != null) patch($('.eyebrow', hero), t.eb);
  if (t.lede != null) patch($('.lede', hero), t.lede);
  if (t.urg != null) patch($('.urg', hero), t.urg);
  if (t.con != null) patch($('.console', hero), t.con);
  patch($('#todayRest', v), t.rest || '');
  if (fid && document.activeElement !== ae) { const el = document.getElementById(fid); if (el) el.focus({ preventScroll: true }); }
}
let rt = 0;
function sr() { if (rt) return; rt = requestAnimationFrame(() => { rt = 0; render(); }); }
function render() {
  updateChrome();
  const v = $('#view'), cls = 'view wrap v-' + cur;
  if (v.className !== cls) v.className = cls;
  if (cur === 'today') renderToday(v);
  else if (cur === 'vulns' || cur === 'news') { VIEWS[cur][1](); }
  else {
    const ae = document.activeElement, fid = ae && v.contains(ae) && ae.id, sel = fid && ae.selectionStart != null ? [ae.selectionStart, ae.selectionEnd] : null;
    v.dataset.built = '';
    v.innerHTML = VIEWS[cur][1]();
    if (fid) { const el = document.getElementById(fid); if (el) { el.focus({ preventScroll: true }); if (sel) try { el.setSelectionRange(sel[0], sel[1]); } catch (e) { /* not a text input */ } } }
  }
  if (D.id) renderDrawer();
}
function route() {
  const raw = location.hash.slice(1) || 'today';
  const [path, query] = raw.split('?');
  const parts = path.split('/');
  const name = VIEWS[parts[0]] ? parts[0] : 'today';
  let p = '';
  try { p = decodeURIComponent(parts.slice(1).join('/')); } catch (e) { p = ''; }
  const params = new URLSearchParams(query || '');
  const st = params.get('stack');
  if (st != null) {
    const terms = st.split(',').map(s => s.trim()).filter(s => s.length >= 2 && s.length <= 60).slice(0, 25);
    S.stack = terms.length ? terms : null;
    rebuild();
  }
  const changed = name !== cur || p !== param;
  cur = name; param = p;
  if (name === 'vulns') { applyFilterQuery(params); $('#view').dataset.built = ''; } // URL came from outside: rebuild the toolbar so inputs match
  closeSheet(true);
  if (changed) { $('#view').dataset.built = ''; window.scrollTo(0, 0); closeDrawer(true); }
  if (name === 'patch-tuesday' || name === 'today' || name === 'brief') loadPTIndex();
  render();
}
window.addEventListener('hashchange', route);

/* ───────────── drawer ───────────── */
const D = { id: null, opener: null };
function openDrawer(id) {
  id = String(id || '').toUpperCase();
  if (!CVE_RX.test(id) && !GHSA_RX.test(id)) return;
  if (!S.map.has(id)) stub(id);
  if (!D.id) D.opener = document.activeElement;
  D.id = id;
  P.read['cve:' + id] = 1; persist('read');
  const dw = $('#dw'); dw.hidden = false;
  requestAnimationFrame(() => dw.classList.add('open'));
  document.body.classList.add('lock');
  $('#app').inert = true;
  renderDrawer();
  if (CVE_RX.test(id)) liveLoad(id);
  setTimeout(() => { const d = $('#dw .drawer'); if (d) d.focus({ preventScroll: true }); }, 30);
  // mark the row read without a full re-render
  $$(`.row[data-id="${CSS.escape(id)}"], .qrow[data-id="${CSS.escape(id)}"]`).forEach(r => r.classList.remove('unread'));
}
function renderDrawer() {
  if (!D.id) return;
  const v = S.map.get(D.id); if (!v) return;
  const body = $('#dwBody'), st = body.parentElement.scrollTop;
  body.innerHTML = detailHTML(v, false);
  body.parentElement.scrollTop = st;
}
function closeDrawer(silent) {
  const dw = $('#dw');
  if (!D.id) return;
  D.id = null;
  dw.classList.remove('open');
  setTimeout(() => { if (!D.id) { dw.hidden = true; $('#dwBody').innerHTML = ''; } }, 180);
  document.body.classList.remove('lock');
  $('#app').inert = false;
  const o = D.opener; D.opener = null;
  if (!silent && o && o.isConnected && o.focus) o.focus({ preventScroll: true });
}

/* ───────────── command palette ───────────── */
const PAL = { items: [], sel: 0 };
function openPalette() {
  const p = $('#pal'); p.hidden = false; document.body.classList.add('lock');
  const q = $('#palQ'); q.value = ''; palSearch(''); setTimeout(() => q.focus(), 10);
}
function closePalette() { $('#pal').hidden = true; if (!D.id) document.body.classList.remove('lock'); }
function palSearch(q) {
  q = q.trim();
  const ql = q.toLowerCase(), items = [];
  const views = [...NAV.flatMap(g => g[1]), ['settings', 'settings', 'Settings and sources']];
  const idq = q.toUpperCase().replace(/\s+/g, '');
  if (CVE_RX.test(idq) || GHSA_RX.test(idq)) items.push({ type: 'Open', label: idq, sub: S.map.has(idq) ? S.map.get(idq).title : 'Look it up on NVD', act: () => openDrawer(idq) });
  if (ql) {
    const ids = S.vulns.filter(v => v.id.toLowerCase().includes(ql)).sort(byScore).slice(0, 6);
    const words = ql.split(/\s+/);
    const txt = ids.length < 6 ? S.vulns.filter(v => !ids.includes(v) && words.every(w => v.hay.includes(w))).sort(byScore).slice(0, 8 - ids.length) : [];
    [...ids, ...txt].forEach(v => items.push({ type: 'Vulnerability', label: v.id, sub: v.title + (v.v ? ', ' + v.v : ''), score: v, act: () => openDrawer(v.id) }));
    const vg = [...vendorGroups().values()].filter(g => g.name.toLowerCase().includes(ql)).sort((a, b) => b.items.length - a.items.length).slice(0, 4);
    vg.forEach(g => items.push({ type: 'Vendor', label: g.name, sub: plural(g.items.length, 'vulnerability', 'vulnerabilities'), act: () => { location.hash = '#vendor/' + encodeURIComponent(g.name); } }));
  }
  views.filter(([id, , l]) => !ql || l.toLowerCase().includes(ql)).forEach(([id, ic, l]) => items.push({ type: 'Go to', label: l, icon: ic, act: () => { location.hash = '#' + id; } }));
  const actions = [
    ['Switch theme', () => H.theme()], ['Open the daily brief', () => { location.hash = '#brief'; }], ['Copy a link to this view', () => copyText(location.href, 'Link copied')],
    ['Refresh the data', () => loadIntel(true)], ['Show keyboard shortcuts', () => showShortcuts()]
  ];
  actions.filter(([l]) => !ql || l.toLowerCase().includes(ql)).forEach(([l, fn]) => items.push({ type: 'Action', label: l, act: fn }));
  if (ql && !items.some(i => i.type === 'Vulnerability')) items.push({ type: 'Search', label: 'Filter vulnerabilities for “' + q + '”', act: () => goVulns({ q }) });
  PAL.items = items.slice(0, 16); PAL.sel = 0;
  palDraw();
}
function palDraw() {
  const list = $('#palList');
  list.innerHTML = PAL.items.length ? PAL.items.map((it, i) => `<div class="pal-it${i === PAL.sel ? ' on' : ''}" role="option" id="pal-${i}" aria-selected="${i === PAL.sel}" data-act="palPick" data-i="${i}">
<span class="pal-t">${esc(it.type)}</span>${it.score ? scoreBadge(it.score) : it.icon ? icon(it.icon) : ''}<span class="pal-l${it.type === 'Vulnerability' || it.type === 'Open' ? ' mono' : ''}">${esc(it.label)}</span>${it.sub ? `<span class="pal-s">${esc(it.sub)}</span>` : ''}</div>`).join('') : '<div class="pal-empty">No matches. Try a CVE ID like CVE-2024-3400.</div>';
  $('#palQ').setAttribute('aria-activedescendant', PAL.items.length ? 'pal-' + PAL.sel : '');
  const on = list.querySelector('.on'); if (on) on.scrollIntoView({ block: 'nearest' });
}
function palPick(i) { const it = PAL.items[i]; if (!it) return; closePalette(); it.act(); }
function showShortcuts() {
  toast('Shortcuts: / or ' + MOD + ' K to search, J and K to move, Enter to open, S to save, Esc to close');
}

/* ───────────── exports ───────────── */
function icsFor(list, name) {
  const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Cyber Digest//KEV deadlines//EN', 'CALSCALE:GREGORIAN', 'X-WR-CALNAME:' + name];
  const fold = s => s.replace(/[\\;,]/g, m => '\\' + m).replace(/\n/g, '\\n');
  list.filter(v => v.kev && v.dueTs).forEach(v => {
    const d = iso(v.dueTs).replace(/-/g, ''), e = iso(v.dueTs + DAY).replace(/-/g, '');
    lines.push('BEGIN:VEVENT', 'UID:' + v.id + '-kev-due@cyberdigest', 'DTSTAMP:' + stamp, 'DTSTART;VALUE=DATE:' + d, 'DTEND;VALUE=DATE:' + e,
      'SUMMARY:' + fold('KEV due: ' + v.id + ' ' + (v.v || '') + ' ' + (v.p || '')),
      'DESCRIPTION:' + fold((v.kact || '') + '\n' + v.title + '\nPriority ' + v.score + '/100\n' + location.origin + '/#cve/' + v.id),
      'URL:' + location.origin + '/#cve/' + v.id, 'END:VEVENT');
  });
  lines.push('END:VCALENDAR');
  return lines.map(l => l.length > 74 ? l.match(/.{1,73}/g).join('\r\n ') : l).join('\r\n');
}
function csvFor(list) {
  const head = ['cve', 'priority', 'band', 'title', 'vendor', 'product', 'cvss', 'severity', 'epss', 'epss_percentile', 'epss_7d_change', 'kev_added', 'kev_due', 'ransomware', 'metasploit', 'public_exploit', 'perimeter', 'published', 'your_stack', 'link'];
  const rows = list.map(v => [v.id, v.score, band(v.score)[1], v.title, v.v, v.p, v.s, SEV[v.sv] || '', v.e, v.ep, v.edelta == null ? '' : v.edelta.toFixed(4), v.ka, v.kd, v.kr ? 'yes' : '', v.weap ? 'yes' : '', v.poc ? 'yes' : '', v.edge ? 'yes' : '', v.pub, v.watch.join('; '), location.origin + '/#cve/' + v.id]);
  return [head, ...rows].map(r => r.map(csvCell).join(',')).join('\n');
}

/* ───────────── actions ───────────── */
function toggleSave(key) {
  if (P.saved[key]) delete P.saved[key];
  else if (key.startsWith('news:')) { const n = S.news.find(x => 'news:' + x.u === key) || {}; P.saved[key] = { at: Date.now(), t: n.t, s: n.s, c: n.c, ts: n.ts }; }
  else P.saved[key] = { at: Date.now() };
  persist('saved'); sr();
}
function addTerms(str) {
  const added = [];
  String(str).split(',').map(s => s.trim()).filter(s => s.length >= 2 && s.length <= 60).forEach(t => { if (!P.watch.some(w => w.toLowerCase() === t.toLowerCase())) { P.watch.push(t); added.push(t); } });
  persist('watch'); rebuild(); sr();
  if (added.length) toast('Watching ' + added.join(', '));
}
function setTheme(t) {
  P.theme = t; persist('theme');
  if (t === 'system') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', t);
  sr();
}
const H = {
  open: (el, e) => { if (e.target.closest('a[href]:not([data-act="open"]), .save')) return; openDrawer(el.dataset.id); },
  closeDrawer: () => closeDrawer(),
  vendorLink: (el, e) => { e.stopPropagation(); },
  save: (el, e) => { e.stopPropagation(); toggleSave(el.dataset.key); },
  copy: el => copyText(el.dataset.text),
  copyLink: el => copyText(location.origin + '/#cve/' + el.dataset.id, 'Link copied'),
  palette: () => openPalette(),
  paletteClose: () => closePalette(),
  palPick: el => palPick(+el.dataset.i),
  theme: () => setTheme({ system: 'light', light: 'dark', dark: 'system' }[P.theme]),
  setTheme: el => setTheme(el.dataset.k),
  refresh: () => loadIntel(true),
  sheetOpen: () => openSheet(),
  sheetClose: () => closeSheet(),
  scrollQueue: () => {
    const q = $('#queue'); if (!q) return;
    q.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    const rows = $$(ROWS), r = q.querySelector('.qrow');
    if (r) { rowSel = rows.indexOf(r); rows.forEach((x, i) => x.classList.toggle('kb', i === rowSel)); r.focus({ preventScroll: true }); }
  },
  sort: el => { const k = el.dataset.k; if (F.sort === k) F.dir = F.dir === 'desc' ? 'asc' : 'desc'; else { F.sort = k; F.dir = k === 'vendor' || k === 'due' ? 'asc' : 'desc'; } F.limit = 60; sr(); },
  sig: el => { const k = el.dataset.k; F[k] = !F[k]; F.limit = 60; sr(); },
  clearSet: () => { F.set = ''; sr(); },
  moreFilters: el => { const m = $('#moref'); m.hidden = !m.hidden; el.setAttribute('aria-expanded', !m.hidden); },
  resetFilters: () => { Object.assign(F, F0); $('#view').dataset.built = ''; history.replaceState(null, '', '#vulns' + (S.stack ? '?stack=' + encodeURIComponent(S.stack.join(',')) : '')); sr(); },
  moreRows: () => { F.limit += 60; sr(); },
  shareView: () => copyText(location.href, 'Link to this view copied'),
  menu: (el, e) => { e.stopPropagation(); const p = el.nextElementSibling; const open = p.hidden; $$('.menu-pop').forEach(x => { x.hidden = true; }); p.hidden = !open; el.setAttribute('aria-expanded', open); },
  exportCsv: () => download('cyber-digest-vulnerabilities-' + iso(Date.now()) + '.csv', csvFor(filtered()), 'text/csv'),
  exportJson: () => download('cyber-digest-vulnerabilities-' + iso(Date.now()) + '.json', JSON.stringify(filtered().map(v => ({ id: v.id, priority: v.score, band: band(v.score)[1], evidence: v.parts.map(p => ({ signal: p[0], points: p[1], detail: p[2] })), title: v.title, vendor: v.v, product: v.p, cvss: v.s, severity: SEV[v.sv] || null, epss: v.e, kev: v.kev ? { added: v.ka, due: v.kd, ransomware: !!v.kr, action: v.kact } : null, published: v.pub })), null, 2), 'application/json'),
  exportIcs: () => { const l = filtered().filter(v => v.kev && v.dueTs >= todayStart() - 30 * DAY); if (!l.length) return toast('No KEV deadlines in this list'); download('kev-deadlines.ics', icsFor(l, 'KEV deadlines'), 'text/calendar'); },
  markRead: () => { filtered().slice(0, F.limit).forEach(v => { P.read['cve:' + v.id] = 1; }); persist('read'); sr(); toast('Marked as read'); },
  kevDay: el => goVulns({ kev: true, set: 'kday:' + el.dataset.k, sort: 'score' }),
  kevMonth: el => goVulns({ kev: true, set: 'kday:' + el.dataset.k, sort: 'score' }),
  kevYear: el => goVulns({ kev: true, set: 'kday:' + el.dataset.k, sort: 'score' }),
  kevSev: el => goVulns({ kev: true, sev: el.dataset.k === 'none' ? 'none' : el.dataset.k, range: T.range === 'all' ? '' : T.range === '12' ? '365' : '' }),
  bandGo: el => goVulns({ prio: { act: '80', pri: '60', plan: '35', mon: 'mon' }[el.dataset.k], range: '30' }),
  vendorGo: el => { location.hash = '#vendor/' + encodeURIComponent(el.dataset.k); },
  cweKev: el => goVulns({ kev: true, cwe: el.dataset.k }),
  cweFilter: el => { closeDrawer(true); goVulns({ cwe: el.dataset.k }); },
  vMonth: el => { const [m, name] = el.dataset.k.split('|'); goVulns({ vendor: name, kev: true, set: 'kday:' + m }); },
  vProd: el => goVulns({ vendor: el.dataset.k }),
  vCwe: el => goVulns({ vendor: param, cwe: el.dataset.k }),
  vsort: el => { const k = el.dataset.k; if (V.sort === k) V.dir = V.dir === 'desc' ? 'asc' : 'desc'; else { V.sort = k; V.dir = k === 'name' ? 'asc' : 'desc'; } sr(); },
  vmore: () => { V.limit += 80; sr(); },
  watchAdd: el => addTerms(el.dataset.term),
  watchAddInput: () => { const i = $('#wq'); if (i && i.value.trim()) { addTerms(i.value); } },
  watchDel: el => { P.watch = P.watch.filter(t => t !== el.dataset.term); persist('watch'); rebuild(); sr(); },
  watchToggle: el => { const t = el.dataset.term; if (P.watch.some(w => w.toLowerCase() === t.toLowerCase())) { P.watch = P.watch.filter(w => w.toLowerCase() !== t.toLowerCase()); persist('watch'); rebuild(); sr(); toast('Stopped watching ' + t); } else addTerms(t); },
  watchIcs: () => { const l = S.vulns.filter(v => v.watch.length && v.kev && v.dueTs >= todayStart()); if (!l.length) return toast('No upcoming KEV deadlines for your stack'); download('kev-deadlines-my-stack.ics', icsFor(l, 'KEV deadlines: my stack'), 'text/calendar'); },
  stackKeep: () => { const t = S.stack || []; S.stack = null; addTerms(t.join(',')); history.replaceState(null, '', location.hash.replace(/([?&])stack=[^&]*&?/, '$1').replace(/[?&]$/, '')); },
  stackDrop: () => { S.stack = null; rebuild(); history.replaceState(null, '', location.hash.replace(/([?&])stack=[^&]*&?/, '$1').replace(/[?&]$/, '')); sr(); },
  ptSel: () => {},
  ptFlag: el => { PT.flag = PT.flag === el.dataset.k ? '' : el.dataset.k; PT.limit = 100; sr(); },
  ptImpact: el => { PT.impact = PT.impact === el.dataset.k ? '' : el.dataset.k; PT.limit = 100; sr(); },
  ptFam: el => { PT.fam = PT.fam === el.dataset.k ? '' : el.dataset.k; PT.limit = 100; sr(); },
  ptClear: el => { PT[el.dataset.k] = ''; sr(); },
  ptMore: () => { PT.limit += 100; sr(); },
  ncat: el => { N.cat = el.dataset.k; N.src = ''; N.limit = 50; sr(); },
  ntog: el => { N[el.dataset.k] = !N[el.dataset.k]; N.limit = 50; sr(); },
  nsrc: el => { N.src = el.dataset.k; N.limit = 50; sr(); },
  nmore: () => { N.limit += 50; sr(); },
  newsOpen: el => { P.read[el.dataset.key] = 1; persist('read'); const r = el.closest('.nrow'); if (r) r.classList.add('read'); },
  iocCopy: () => { const t = IOC_TABS[I.tab], q = I.q.trim().toLowerCase(); copyText((S.iocs[I.tab] || []).filter(r => !q || r.join(' ').toLowerCase().includes(q)).map(r => r[t.ioc] + (I.tab === 'feodo' && r[1] ? ':' + r[1] : '')).join('\n'), 'Indicators copied'); },
  iocCsv: () => { const t = IOC_TABS[I.tab]; download(I.tab + '-' + iso(Date.now()) + '.csv', [t.cols, ...(S.iocs[I.tab] || [])].map(r => r.map(csvCell).join(',')).join('\n'), 'text/csv'); },
  savedCsv: () => download('cyber-digest-saved.csv', csvFor(Object.keys(P.saved).filter(k => k.startsWith('cve:')).map(k => S.map.get(k.slice(4))).filter(Boolean)), 'text/csv'),
  print: () => window.print(),
  briefMd: () => copyText(briefMarkdown(), 'Brief copied: paste it into Teams or Slack'),
  briefMdFile: () => download('cyber-digest-brief-' + iso(Date.now()) + '.md', briefMarkdown(), 'text/markdown'),
  howScore: () => { closeDrawer(true); location.hash = '#settings'; setTimeout(() => { const w = $('.weights'); if (w) w.scrollIntoView({ block: 'start' }); }, 60); },
  weightsReset: () => { P.weights = Object.assign({}, WEIGHTS); save('weights', {}); rescore(); sr(); toast('Weights reset'); },
  feedToggle: el => { const k = el.dataset.k; P.hiddenSources = el.checked ? P.hiddenSources.filter(s => s !== k) : [...new Set([...P.hiddenSources, k])]; persist('hiddenSources'); },
  exportSettings: () => download('cyber-digest-settings.json', JSON.stringify({ v: 1, watch: P.watch, saved: P.saved, read: P.read, weights: P.weights, hiddenSources: P.hiddenSources, theme: P.theme }, null, 2), 'application/json'),
  importSettings: () => $('#importFile').click(),
  clearRead: () => { P.read = {}; persist('read'); sr(); toast('Everything marked unread'); },
  resetAll: () => {
    if (!confirm('Reset your watchlist, saved items, read marks, weights and theme on this device? This cannot be undone.')) return;
    ['watch', 'saved', 'read', 'weights', 'hiddenSources', 'theme'].forEach(k => { try { LS && LS.removeItem('cd.' + k); } catch (e) { /* ignore */ } });
    P.watch = []; P.saved = {}; P.read = {}; P.weights = Object.assign({}, WEIGHTS); P.hiddenSources = []; setTheme('system');
    rebuild(); sr(); toast('Reset');
  }
};
document.addEventListener('click', e => {
  if (!e.target.closest('.menu')) $$('.menu-pop').forEach(p => { p.hidden = true; });
  if (e.target.closest('#sheetGrid a')) closeSheet(true);
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const fn = H[el.dataset.act];
  if (!fn) return;
  if (el.tagName === 'A' && el.dataset.act !== 'newsOpen' && el.dataset.act !== 'vendorLink') e.preventDefault();
  fn(el, e);
});
document.addEventListener('change', e => {
  const el = e.target;
  if (el.id === 'ptSel') { location.hash = '#patch-tuesday/' + el.value; return; }
  if (el.dataset.act === 'feedToggle') { H.feedToggle(el); return; }
  onInput(e);
});
document.addEventListener('input', e => { if (e.target.type === 'search' || e.target.type === 'text' || e.target.type === 'range' || e.target.tagName === 'INPUT' && !e.target.type) onInput(e); });
const reRender = debounce(sr, 120);
function onInput(e) {
  const el = e.target, d = el.dataset;
  if (d.f) {
    F[d.f] = el.type === 'checkbox' ? el.checked : d.f === 'epss' ? +el.value : el.value;
    F.limit = 60;
    if (el.type === 'search' || el.tagName === 'INPUT') reRender(); else sr();
  } else if (d.n) { N[d.n] = el.value; N.limit = 50; reRender(); }
  else if (d.v) { V[d.v] = el.type === 'checkbox' ? el.checked : el.value; V.limit = 80; el.type === 'checkbox' ? sr() : reRender(); }
  else if (d.t) { T[d.t] = el.value; sr(); }
  else if (d.pt) { PT[d.pt] = el.value; PT.limit = 100; reRender(); }
  else if (d.i) { I[d.i] = el.value; reRender(); }
  else if (d.w) {
    P.weights[d.w] = +el.value; el.nextElementSibling.textContent = el.value;
    const diff = {}; for (const k in WEIGHTS) if (P.weights[k] !== WEIGHTS[k]) diff[k] = P.weights[k];
    save('weights', diff); rescore(); updateChrome();
  }
}
$('#importFile').addEventListener('change', e => {
  const f = e.target.files[0]; if (!f) return;
  f.text().then(t => {
    const j = JSON.parse(t);
    if (Array.isArray(j.watch)) P.watch = [...new Set([...P.watch, ...j.watch.map(String).filter(s => s.length >= 2 && s.length <= 60)])];
    if (j.saved && typeof j.saved === 'object') Object.keys(j.saved).forEach(k => { if (/^(cve:(CVE|GHSA)-|news:https?:\/\/)/.test(k)) P.saved[k] = j.saved[k]; });
    if (j.read && typeof j.read === 'object') Object.keys(j.read).forEach(k => { if (/^(cve|news):/.test(k)) P.read[k] = 1; });
    if (j.weights && typeof j.weights === 'object') for (const k in WEIGHTS) if (typeof j.weights[k] === 'number' && j.weights[k] >= 0 && j.weights[k] <= 40) P.weights[k] = j.weights[k];
    if (Array.isArray(j.hiddenSources)) P.hiddenSources = j.hiddenSources.map(String).slice(0, 100);
    ['watch', 'saved', 'read', 'hiddenSources'].forEach(persist);
    const diff = {}; for (const k in WEIGHTS) if (P.weights[k] !== WEIGHTS[k]) diff[k] = P.weights[k]; save('weights', diff);
    rebuild(); sr(); toast('Settings imported');
  }).catch(() => toast('That file is not a Cyber Digest settings export'));
  e.target.value = '';
});

/* ───────────── keyboard ───────────── */
let rowSel = -1;
const ROWS = '#view .row[data-id], #view .mrow[data-id], #view .qrow[data-id]';
function moveRow(d) {
  const rows = $$(ROWS);
  if (!rows.length) return;
  rowSel = clamp(rowSel + d, 0, rows.length - 1);
  rows.forEach((r, i) => r.classList.toggle('kb', i === rowSel));
  rows[rowSel].scrollIntoView({ block: 'nearest' });
}
document.addEventListener('keydown', e => {
  const tag = (document.activeElement && document.activeElement.tagName) || '';
  const typing = /INPUT|SELECT|TEXTAREA/.test(tag);
  if ((e.key === 'k' || e.key === 'K') && (e.ctrlKey || e.metaKey)) { e.preventDefault(); $('#pal').hidden ? openPalette() : closePalette(); return; }
  if (!$('#pal').hidden) {
    if (e.key === 'Escape') { closePalette(); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); PAL.sel = Math.min(PAL.items.length - 1, PAL.sel + 1); palDraw(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); PAL.sel = Math.max(0, PAL.sel - 1); palDraw(); }
    if (e.key === 'Enter') { e.preventDefault(); palPick(PAL.sel); }
    return;
  }
  const ae = document.activeElement;
  if ((e.key === 'Enter' || e.key === ' ') && ae && ae.getAttribute && ae.getAttribute('role') === 'button' && ae.tagName !== 'BUTTON' && ae.dataset.act && H[ae.dataset.act]) { e.preventDefault(); H[ae.dataset.act](ae, e); return; }
  if (e.key === 'Escape') { if (!$('#sheet').hidden) closeSheet(); else if (D.id) closeDrawer(); else $$('.menu-pop').forEach(p => { p.hidden = true; }); return; }
  if (typing) { if (e.key === 'Enter' && document.activeElement.id === 'wq') H.watchAddInput(); return; }
  if (e.altKey || e.ctrlKey || e.metaKey) return;
  if (e.key === '/') { e.preventDefault(); openPalette(); return; }
  if (D.id) {
    if (e.key === 's') toggleSave('cve:' + D.id);
    return;
  }
  if (e.key === 'j') moveRow(1);
  else if (e.key === 'k') moveRow(-1);
  else if ((e.key === 'Enter' || e.key === 'o') && rowSel >= 0) { const r = $$(ROWS)[rowSel]; if (r) openDrawer(r.dataset.id); }
  else if (e.key === 's' && rowSel >= 0) { const r = $$(ROWS)[rowSel]; if (r) toggleSave('cve:' + r.dataset.id); }
  else if (e.key === '?') showShortcuts();
});
$('#palQ').addEventListener('input', e => palSearch(e.target.value));
$('#dw').addEventListener('keydown', e => { // keep focus inside the open dialog
  if (e.key !== 'Tab') return;
  const f = $$('#dw a[href], #dw button, #dw input, #dw [tabindex="0"]').filter(x => x.offsetParent);
  if (!f.length) return;
  if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
  else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
});

/* ───────────── visits, refresh, boot ───────────── */
function trackVisit() {
  const v = P.visit || {};
  const now = Date.now();
  // a gap of 30 minutes starts a new visit; the previous visit is what "since your last visit" compares against
  if (!v.last) { S.firstVisit = true; v.prev = 0; v.seen = []; }
  else if (now - v.last > 30 * 60 * 1000) { v.prev = v.last; v.prevSeen = v.seen || []; }
  S.prevVisit = v.prev || 0;
  S.seenKev = new Set(v.prevSeen || v.seen || []);
  v.last = now;
  P.visit = v; persist('visit');
}
function rememberSeen() {
  if (!S.vulns.length) return;
  const t0 = todayStart();
  P.visit = Object.assign(P.visit || {}, { seen: S.vulns.filter(v => v.kev && v.kaTs >= t0 - 30 * DAY).map(v => v.id), last: Date.now() });
  persist('visit');
}
async function boot() {
  trackVisit();
  route();
  document.documentElement.classList.remove('nt'); // the first render has replaced or kept the Today shell
  await loadIntel();
  setTimeout(rememberSeen, 4000);
  setInterval(() => { if (document.visibilityState === 'visible') loadIntel(true); }, 20 * 60 * 1000);
  setInterval(updateChrome, 60 * 1000);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && Date.now() - S.fetchedAt > 15 * 60 * 1000) loadIntel(true); });
  window.addEventListener('pagehide', rememberSeen);
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('/sw.js').catch(() => { /* offline support is optional */ });
}
window.addEventListener('online', () => loadIntel(true));
boot();
})();

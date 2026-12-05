// Cyber Digest scheduler: a Cloudflare Worker that starts the "Update data" workflow every 2 hours.
//
// GitHub's own cron stopped firing for this repository on 4 Dec 2026 (no scheduled runs at all, while
// manual runs work), so the site sat on stale data. Cloudflare cron triggers are reliable and free.
// The workflow's GitHub schedule stays as a fallback; its gate skips any run within 110 minutes of fresh data.
//
// Cron trigger: "37 */2 * * *" (UTC), set in wrangler.jsonc or the dashboard (Settings > Trigger events).
// Secret GH_TOKEN: fine-grained GitHub token for CyberSecDigestDaily/cyber-digest only, with
// Actions: read and write. It can start and cancel workflows, nothing else. It expires: create a new
// one in GitHub and replace the secret before then, or the site's freshness label turns amber, then red.

const DISPATCH = 'https://api.github.com/repos/CyberSecDigestDaily/cyber-digest/actions/workflows/daily.yml/dispatches';

export default {
  async scheduled(controller, env) {
    await startDataRun(env);
  },

  // Nothing public can start a run: a visit only says what this is.
  async fetch() {
    return new Response('Cyber Digest scheduler. Runs on a cron trigger; no public actions.\n', {
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  },
};

async function startDataRun(env) {
  if (!env.GH_TOKEN) throw new Error('GH_TOKEN secret is not set');
  const res = await fetch(DISPATCH, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${env.GH_TOKEN}`,
      accept: 'application/vnd.github+json',
      'content-type': 'application/json',
      'x-github-api-version': '2022-11-28',
      'user-agent': 'cyber-digest-scheduler',
    },
    body: JSON.stringify({ ref: 'main' }),
  });
  // 204 No Content is success (200 if GitHub returns run details)
  if (res.status !== 204 && res.status !== 200) {
    throw new Error(`GitHub refused the run: HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
  }
  console.log('Update data workflow started');
}

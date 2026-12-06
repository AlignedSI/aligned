#!/usr/bin/env node
// Aligned live scan client. The ONLY network call this skill makes of its own:
//   POST https://alignedsafely.com/api/check   body: {"url": "<your site>", "fresh": <bool>}
// It sends the web address you give it and nothing else: no files, no code, no env values, no paths from your machine.
// The scan itself is passive (it reads what any browser gets) and runs on alignedsafely.com.
//
// Usage: node scan.mjs <https://your-site.com> [--fresh]
//   --fresh  skip the 10-minute server cache (use after you have deployed a fix)
// Output: one JSON object on stdout. Exit code 0 on a result, 1 on any error.
// ALIGNED_API_BASE may point to http://127.0.0.1:<port> for local development of the service. Any other host is ignored.

const VERSION = '0.1.0'
const API = 'https://alignedsafely.com'
const BLOCKED_HOSTS = ['bunkerstructure.com']
const SITE_ORIGIN = 'https://alignedsafely.com'

export function apiBase(env = process.env) {
  const o = env.ALIGNED_API_BASE
  if (o) {
    try {
      const u = new URL(o)
      if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return u.origin
    } catch { /* ignore */ }
  }
  return API
}

/** Returns { ok:true, url, host } or { ok:false, code, message }. Mirrors what the server will accept, so errors are friendly. */
export function checkTarget(input) {
  const raw = String(input || '').trim()
  if (!raw) return { ok: false, code: 'bad-target', message: 'Give me the public address of your site, for example https://yourapp.com.' }
  if (raw.length > 300) return { ok: false, code: 'bad-target', message: 'That address is too long.' }
  let u
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : 'https://' + raw) } catch {
    return { ok: false, code: 'bad-target', message: 'That does not look like a web address.' }
  }
  if (u.protocol === 'http:') u.protocol = 'https:' // the scan is https-only, like the site
  if (u.protocol !== 'https:') return { ok: false, code: 'bad-target', message: 'Only https:// addresses can be scanned.' }
  const h = u.hostname.toLowerCase().replace(/\.$/, '')
  if (BLOCKED_HOSTS.some((b) => h === b || h.endsWith('.' + b))) {
    return { ok: false, code: 'blocked', message: 'This address is blocked in the skill and will not be scanned.' }
  }
  if (!h.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':') || /^\[/.test(u.host) || /(^|\.)(localhost|local|internal|lan|home|corp|test|invalid)$/.test(h)) {
    return { ok: false, code: 'bad-target', message: 'Only public https site addresses can be scanned (no localhost, IP addresses or internal hosts). Deploy first, then scan the live URL.' }
  }
  return { ok: true, host: h, url: 'https://' + h + (u.port && u.port !== '443' ? ':' + u.port : '') + (u.pathname === '/' ? '' : u.pathname) }
}

const RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export function shape(payload, base = SITE_ORIGIN) {
  const r = payload.result
  const findings = (r.findings || [])
    .slice()
    .sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9))
    .map((f) => ({
      id: f.id, severity: f.severity, category: f.category, title: f.title,
      summary: f.summary, impact: f.impact, fix: f.fix,
      evidence: (f.evidence || []).slice(0, 5),
    }))
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1
  const origin = base === API || base === SITE_ORIGIN ? SITE_ORIGIN : base
  return {
    ok: true, source: 'live-scan', host: r.host, scannedUrl: r.url, scannedAt: r.scannedAt,
    grade: r.grade, score: r.score, cached: Boolean(payload.cached), counts, findings,
    checked: r.checked || [],
    stack: r.stats?.stack || [],
    resultUrl: r.id ? `${origin}/check/${r.id}` : null,
    rescanUrl: `${origin}/check`,
    note: 'Passive scan: a point-in-time read of what any visitor sees. Not an audit or a certification.',
  }
}

export async function run(argv, env = process.env, fetchImpl = globalThis.fetch) {
  const fresh = argv.includes('--fresh')
  const target = checkTarget(argv.find((a) => !a.startsWith('--')))
  if (!target.ok) return { status: 1, body: { ok: false, code: target.code, error: target.message } }
  const base = apiBase(env)
  let res
  try {
    res = await fetchImpl(base + '/api/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': `aligned-claude-skill/${VERSION} (+https://github.com/AlignedSI/aligned)` },
      body: JSON.stringify({ url: target.url, fresh }),
      signal: AbortSignal.timeout(75_000),
    })
  } catch (e) {
    return { status: 1, body: { ok: false, code: 'network', error: 'Could not reach alignedsafely.com (' + (e?.name === 'TimeoutError' ? 'timed out' : e?.cause?.code || e?.message || 'network error') + '). Check your connection and try again.' } }
  }
  const text = await res.text()
  let json = null
  try { json = JSON.parse(text) } catch { /* not json */ }
  if (!json) {
    const challenged = /just a moment|cf-chl|challenge/i.test(text) || res.headers?.get?.('cf-mitigated') === 'challenge'
    return {
      status: 1,
      body: {
        ok: false, code: challenged ? 'challenge' : 'bad-response', httpStatus: res.status,
        error: challenged
          ? `alignedsafely.com asked for a browser check (HTTP ${res.status}), which a terminal cannot pass. Open ${SITE_ORIGIN}/check in a browser and scan your site there instead.`
          : `Unexpected response from alignedsafely.com (HTTP ${res.status}). Try again in a minute, or use ${SITE_ORIGIN}/check in a browser.`,
      },
    }
  }
  if (!res.ok || !json.result) {
    const retry = res.headers?.get?.('retry-after')
    return {
      status: 1,
      body: {
        ok: false, code: json.code || 'error', httpStatus: res.status, error: json.error || 'The scan failed.',
        rateLimited: res.status === 429 || json.code === 'rate-limited',
        ...(retry ? { retryAfterSeconds: Number(retry) || undefined } : {}),
        hint: res.status === 429 ? 'Free scans are limited per IP address and per site. Wait a while, or use the same scan in a browser at ' + SITE_ORIGIN + '/check.' : undefined,
      },
    }
  }
  return { status: 0, body: shape(json, base) }
}

if (process.argv[1] && import.meta.url === new URL(process.argv[1], 'file://').href) {
  const out = await run(process.argv.slice(2))
  console.log(JSON.stringify(out.body, null, 2))
  process.exit(out.status)
}

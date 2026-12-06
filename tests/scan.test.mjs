import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { checkTarget, apiBase, run, shape } from '../skills/aligned/scripts/scan.mjs'

test('checkTarget accepts public https hosts and normalises', () => {
  assert.deepEqual(checkTarget('myapp.com'), { ok: true, host: 'myapp.com', url: 'https://myapp.com' })
  assert.equal(checkTarget('http://App.Example.io/').url, 'https://app.example.io')
  assert.equal(checkTarget('https://a.b.com/docs').url, 'https://a.b.com/docs')
})
test('checkTarget refuses local, private, IP and blocked hosts', () => {
  for (const bad of ['', 'localhost', 'http://localhost:3000', '127.0.0.1', '10.0.0.5', '192.168.1.1', 'https://intranet', 'https://x.local', 'ftp://a.com', 'https://[::1]/', 'x'.repeat(301) + '.com']) assert.equal(checkTarget(bad).ok, false, bad)
  for (const b of ['bunkerstructure.com', 'https://bunkerstructure.com', 'https://WWW.BunkerStructure.com/x', 'a.b.bunkerstructure.com']) assert.equal(checkTarget(b).code, 'blocked', b)
})
test('ALIGNED_API_BASE is honoured only for localhost over http', () => {
  assert.equal(apiBase({}), 'https://alignedsafely.com')
  assert.equal(apiBase({ ALIGNED_API_BASE: 'https://evil.example' }), 'https://alignedsafely.com')
  assert.equal(apiBase({ ALIGNED_API_BASE: 'http://evil.example:3000' }), 'https://alignedsafely.com')
  assert.equal(apiBase({ ALIGNED_API_BASE: 'http://127.0.0.1:3999' }), 'http://127.0.0.1:3999')
})

function server(handler) {
  return new Promise((resolve) => {
    const seen = []
    const s = http.createServer((req, res) => {
      let body = ''
      req.on('data', (c) => (body += c))
      req.on('end', () => { seen.push({ method: req.method, url: req.url, headers: req.headers, body }); handler(req, res, body) })
    }).listen(0, '127.0.0.1', () => resolve({ s, seen, env: { ALIGNED_API_BASE: 'http://127.0.0.1:' + s.address().port } }))
  })
}
const result = { host: 'myapp.com', url: 'https://myapp.com/', scannedAt: '2026-12-06T00:00:00Z', grade: 'C', score: 71, id: 'abc-123', stats: { stack: ['next'] }, checked: ['headers'],
  findings: [
    { id: 'low1', severity: 'low', category: 'headers', title: 'L', summary: 's', impact: 'i', fix: 'f', evidence: ['e'], prompt: 'SECRET PROMPT' },
    { id: 'crit1', severity: 'critical', category: 'secrets', title: 'C', summary: 's', impact: 'i', fix: 'f', evidence: ['sk_l…1zC'], prompt: 'P' },
  ] }

test('sends exactly {url, fresh} to POST /api/check and shapes the result', async () => {
  const { s, seen, env } = await server((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ result, cached: false })) })
  const out = await run(['http://MyApp.com', '--fresh'], env)
  s.close()
  assert.equal(out.status, 0)
  assert.equal(seen.length, 1)
  assert.equal(seen[0].method, 'POST'); assert.equal(seen[0].url, '/api/check')
  assert.deepEqual(JSON.parse(seen[0].body), { url: 'https://myapp.com', fresh: true })
  assert.match(seen[0].headers['user-agent'], /^aligned-claude-skill\/\d/)
  assert.equal(out.body.grade, 'C')
  assert.equal(out.body.findings[0].id, 'crit1', 'sorted critical first')
  assert.ok(!JSON.stringify(out.body).includes('SECRET PROMPT'), 'long fix prompts are not forwarded')
  assert.equal(out.body.resultUrl, 'http://127.0.0.1:' + env.ALIGNED_API_BASE.split(':')[2] + '/check/abc-123')
})
test('production resultUrl points at alignedsafely.com', () => {
  assert.equal(shape({ result, cached: true }).resultUrl, 'https://alignedsafely.com/check/abc-123')
  assert.equal(shape({ result: { ...result, id: null } }).resultUrl, null)
})
test('429 is reported as a rate limit, not retried', async () => {
  const { s, seen, env } = await server((req, res) => { res.statusCode = 429; res.setHeader('content-type', 'application/json'); res.setHeader('retry-after', '1800'); res.end(JSON.stringify({ error: 'Too many scans', code: 'rate-limited' })) })
  const out = await run(['myapp.com'], env)
  s.close()
  assert.equal(out.status, 1); assert.equal(seen.length, 1)
  assert.equal(out.body.rateLimited, true); assert.equal(out.body.retryAfterSeconds, 1800); assert.match(out.body.hint, /alignedsafely\.com\/check/)
})
test('server errors and a browser challenge page are explained', async () => {
  let s1 = await server((req, res) => { res.statusCode = 422; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ error: 'We could not reach that site.', code: 'not-found' })) })
  let out = await run(['myapp.com'], s1.env); s1.s.close()
  assert.equal(out.body.code, 'not-found')
  let s2 = await server((req, res) => { res.statusCode = 403; res.setHeader('content-type', 'text/html'); res.end('<title>Just a moment...</title>') })
  out = await run(['myapp.com'], s2.env); s2.s.close()
  assert.equal(out.body.code, 'challenge'); assert.match(out.body.error, /browser/)
})
test('network failure is a clean error', async () => {
  const out = await run(['myapp.com'], { ALIGNED_API_BASE: 'http://127.0.0.1:9' })
  assert.equal(out.status, 1); assert.equal(out.body.code, 'network')
})
test('blocked and local targets never make a request', async () => {
  const { s, seen, env } = await server((req, res) => res.end('{}'))
  for (const t of ['bunkerstructure.com', 'localhost', '10.1.1.1']) assert.equal((await run([t], env)).status, 1)
  s.close(); assert.equal(seen.length, 0)
})

import test from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { build, FAKE } from './make-sample.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const script = path.join(root, 'skills/aligned/scripts/local-check.mjs')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aligned-test-'))
const run = (dir, ...a) => JSON.parse(execFileSync('node', [script, dir, ...a], { encoding: 'utf8' }))

function hashTree(dir) {
  const out = []
  ;(function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name)
      if (e.name === '.git') continue
      e.isDirectory() ? walk(p) : out.push(p + ':' + fs.statSync(p).size + ':' + fs.statSync(p).mtimeMs)
    }
  })(dir)
  return out.sort().join('\n')
}

const vuln = build(path.join(tmp, 'vuln'), 'vulnerable')
const clean = build(path.join(tmp, 'clean'), 'clean')
const before = hashTree(vuln)
const r = run(vuln)
const ids = (rep) => rep.findings.map((f) => f.id)
const titles = r.findings.map((f) => f.title).join('\n')

test('does not modify the project', () => assert.equal(hashTree(vuln), before))

test('finds planted secrets and masks them', () => {
  for (const id of ['secret-stripe-secret', 'secret-openai', 'secret-aws-access-key', 'secret-supabase-service-role']) assert.ok(ids(r).includes(id), id)
  const dump = JSON.stringify(r)
  for (const v of [FAKE.stripe, FAKE.openai, FAKE.aws, FAKE.serviceRole]) assert.ok(!dump.includes(v), 'a full secret leaked into the report')
})

test('does not flag the public Supabase anon key', () => assert.deepEqual(r.findings.filter((f) => f.id === 'secret-supabase-service-role').map((f) => f.file), ['lib/admin.ts']))

test('committed .env and public-prefixed secret', () => {
  assert.ok(ids(r).includes('env-committed'))
  assert.ok(r.findings.some((f) => f.id === 'public-env-secret' && /NEXT_PUBLIC_ADMIN_SECRET/.test(f.title)))
  assert.ok(!r.findings.some((f) => /NEXT_PUBLIC_SUPABASE_ANON_KEY/.test(f.title)))
})

test('client code, bundle leaks, public files', () => {
  assert.ok(r.findings.some((f) => f.id === 'secret-in-client-code' && f.file === 'components/Checkout.tsx'))
  assert.ok(ids(r).includes('next-env-block-secret'))
  assert.ok(r.findings.some((f) => f.id === 'sensitive-file-public' && f.file === 'public/backup.sql'))
})

test('unsafe config', () => {
  const cors = r.findings.filter((f) => f.id === 'cors-wildcard')
  assert.equal(cors.find((f) => f.file === 'next.config.mjs').severity, 'high', 'CORS * with credentials is high')
  assert.ok(cors.some((f) => f.file === 'server.js'))
  assert.match(titles, /Django DEBUG = True/)
  assert.match(titles, /productionBrowserSourceMaps/)
  for (const h of ['hsts', 'csp', 'xcto', 'frame', 'referrer']) assert.ok(ids(r).includes('missing-header-' + h), h)
  assert.ok(ids(r).includes('next-powered-by'))
})

test('supabase RLS', () => {
  const missing = r.findings.filter((f) => f.id === 'rls-missing').map((f) => f.title)
  assert.ok(missing.some((t) => /"profiles"/.test(t)))
  assert.ok(missing.some((t) => /"private_notes"/.test(t)))
  assert.ok(!missing.some((t) => /"orders"/.test(t)), 'orders has RLS enabled')
  assert.ok(!missing.some((t) => /"extra"/.test(t)), 'auth.* tables are out of scope')
  assert.ok(r.findings.some((f) => f.id === 'rls-open-write-policy' && f.severity === 'critical'))
})

test('findings are ranked critical to low and numbered', () => {
  const rank = { critical: 0, high: 1, medium: 2, low: 3 }
  for (let i = 1; i < r.findings.length; i++) assert.ok(rank[r.findings[i - 1].severity] <= rank[r.findings[i].severity])
  assert.deepEqual(r.findings.map((f) => f.n), r.findings.map((_, i) => i + 1))
})

test('live URL candidates come from config and never include blocked hosts', () => {
  assert.ok(r.liveUrlCandidates.some((c) => c.host === 'shop.example-planted.dev'))
  const d = path.join(tmp, 'blocked')
  fs.mkdirSync(d)
  fs.writeFileSync(path.join(d, 'package.json'), JSON.stringify({ homepage: 'https://www.bunkerstructure.com' }))
  assert.deepEqual(run(d).liveUrlCandidates, [])
})

test('a clean project has no findings', () => {
  const c = run(clean)
  assert.deepEqual(c.counts, { critical: 0, high: 0, medium: 0, low: 0 })
})

test('a .env that is gitignored and uncommitted is not a finding', () => {
  fs.writeFileSync(path.join(clean, '.env'), 'STRIPE_SECRET_KEY=' + FAKE.stripe + '\n')
  assert.deepEqual(run(clean).counts, { critical: 0, high: 0, medium: 0, low: 0 })
})

test('works outside a git repository', () => {
  const d = path.join(tmp, 'nogit')
  fs.mkdirSync(d)
  fs.writeFileSync(path.join(d, 'config.js'), `module.exports = { key: '${FAKE.openai}' }\n`)
  const x = run(d)
  assert.equal(x.git, false)
  assert.ok(ids(x).includes('secret-openai'))
})

test('--audit is off unless asked', () => assert.equal(r.audit.ran, false))
test('output reports readOnly and no network', () => { assert.equal(r.readOnly, true); assert.equal(r.network, false) })

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { build, PLANTED } from './make-sample.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = path.join(root, 'skills/aligned/scripts/audit-map.mjs')
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p))
const map = (dir) => JSON.parse(execFileSync('node', [SCRIPT, dir], { encoding: 'utf8', maxBuffer: 1e8 }))

const planted = path.join(tmp('al-planted-'), 'app'); build(planted, 'nextapp')
const clean = path.join(tmp('al-cleanapp-'), 'app'); build(clean, 'cleanapp')
const pm = map(planted)
const cm = map(clean)

test('maps the stack of the planted Next.js + Supabase app', () => {
  assert.deepEqual(pm.stack.framework, ['next'])
  assert.ok(pm.stack.auth.includes('supabase-auth'))
  assert.ok(pm.stack.database.includes('supabase'))
  assert.ok(pm.stack.payments.includes('stripe'))
  assert.ok(pm.stack.ai.includes('openai'))
  assert.equal(pm.readOnly, true)
  assert.equal(pm.network, false)
})

test('inventories every API route', () => {
  assert.equal(pm.routeCount, 15)
  const orders = pm.routes.find((r) => r.file === 'app/api/orders/[id]/route.ts')
  assert.equal(orders.path, '/api/orders/[id]')
  assert.deepEqual(orders.methods.sort(), ['DELETE', 'GET'])
  assert.equal(orders.authCheck, true)
  assert.equal(orders.ownershipCheck, false)
})

test('every planted issue the helper is meant to catch is surfaced (recall)', () => {
  const expected = PLANTED.filter((p) => p.layer === 'audit-map')
  const missed = expected.filter((p) => !pm.hotspots.some((h) => h.category === p.category && h.file === p.file))
  assert.deepEqual(missed.map((p) => p.id), [], `recall ${expected.length - missed.length}/${expected.length}`)
})

test('issues that need a human-level read are NOT claimed by the helper', () => {
  for (const p of PLANTED.filter((x) => x.layer === 'claude-only')) {
    const route = pm.routes.find((r) => r.file === p.file)
    assert.ok(route, p.id + ' is listed as a route so Claude reads it')
    assert.ok(!pm.hotspots.some((h) => h.file === p.file && ['missing-authz', 'idor', 'mass-assignment'].includes(h.category)), p.id + ': helper must not pretend it understood the logic')
  }
})

test('supabase table cross-reference finds tables with no RLS', () => {
  assert.deepEqual(pm.tables.withoutRls, ['orders', 'profiles', 'project_members'])
  assert.deepEqual(cm.tables.withoutRls, [])
})

test('the clean app has no high or medium hotspots (false-positive check)', () => {
  const noisy = cm.hotspots.filter((h) => h.confidence !== 'low')
  assert.deepEqual(noisy.map((h) => `${h.category} ${h.file}:${h.line}`), [])
  assert.equal(cm.middleware.mentionsAuth, true)
  assert.equal(cm.routesWithoutAuthSignal, 0)
})

test('hotspots carry file, line, a masked snippet and what to verify', () => {
  for (const h of pm.hotspots) {
    assert.ok(h.file && Number.isInteger(h.line) && h.line >= 1, JSON.stringify(h))
    assert.ok(h.check && h.check.length > 20)
    assert.ok(['high', 'medium', 'low'].includes(h.confidence))
  }
  assert.ok(pm.readFirst.length > 0 && pm.readFirst[0].score >= pm.readFirst.at(-1).score)
})

test('long token-like strings in snippets are masked', () => {
  const dir = tmp('al-mask-')
  fs.mkdirSync(path.join(dir, 'app/api/x'), { recursive: true })
  const token = 'ZmFrZS10b2tlbi1mb3ItbWFza2luZy10ZXN0LTEyMzQ1Ng'
  fs.writeFileSync(path.join(dir, 'app/api/x/route.ts'), `export async function POST(req: Request) {\n  const q = \`SELECT * FROM t WHERE k='${token}' AND n='\${(await req.json()).n}'\`\n  return Response.json(await pool.query(\`SELECT * FROM t WHERE k = '${token}' AND n = '\${q}'\`))\n}\n`)
  const out = execFileSync('node', [SCRIPT, dir], { encoding: 'utf8' })
  assert.doesNotMatch(out, new RegExp(token))
  assert.match(out, /injection-sql/)
})

test('running it never changes the project', () => {
  const dir = path.join(tmp('al-ro-'), 'app'); build(dir, 'nextapp')
  const before = execFileSync('git', ['status', '--porcelain'], { cwd: dir, encoding: 'utf8' })
  const stamp = fs.statSync(path.join(dir, 'app/api/chat/route.ts')).mtimeMs
  execFileSync('node', [SCRIPT, dir], { encoding: 'utf8', maxBuffer: 1e8 })
  assert.equal(execFileSync('git', ['status', '--porcelain'], { cwd: dir, encoding: 'utf8' }), before)
  assert.equal(fs.statSync(path.join(dir, 'app/api/chat/route.ts')).mtimeMs, stamp)
  assert.deepEqual(fs.readdirSync(dir).sort(), ['.git', '.gitignore', '.env', 'app', 'components', 'firestore.rules', 'lib', 'next.config.mjs', 'package.json', 'supabase'].sort())
})

test('an empty or non-code folder does not crash', () => {
  const dir = tmp('al-empty-')
  const out = map(dir)
  assert.equal(out.routeCount, 0)
  assert.equal(out.hotspotsTotal, 0)
})

test('Python and Express routes are inventoried too', () => {
  const dir = tmp('al-py-')
  fs.writeFileSync(path.join(dir, 'requirements.txt'), 'fastapi\nsqlalchemy\n')
  fs.writeFileSync(path.join(dir, 'main.py'), 'from fastapi import FastAPI\napp = FastAPI()\n\n@app.delete("/users/{user_id}")\ndef delete_user(user_id: int, db=None):\n    db.execute(f"DELETE FROM users WHERE id = {user_id}")\n')
  const out = map(dir)
  assert.ok(out.stack.framework.includes('fastapi'))
  assert.ok(out.routes.some((r) => r.kind === 'fastapi-routes' && r.methods.includes('DELETE')))
  assert.ok(out.hotspots.some((h) => h.category === 'injection-sql'))
  assert.ok(out.hotspots.some((h) => h.category === 'missing-authz'))
})

test('quick mode (local-check) catches the planted secret, RLS and CORS issues', () => {
  const out = JSON.parse(execFileSync('node', [path.join(root, 'skills/aligned/scripts/local-check.mjs'), planted], { encoding: 'utf8', maxBuffer: 1e8 }))
  for (const p of PLANTED.filter((x) => x.layer === 'local-check')) {
    assert.ok(out.findings.some((f) => f.file === p.file), `${p.id}: nothing reported in ${p.file}`)
  }
  assert.ok(out.counts.critical >= 1)
  const text = JSON.stringify(out)
  assert.doesNotMatch(text, /sk_live_[A-Za-z0-9]{20,}/, 'secrets stay masked')
})

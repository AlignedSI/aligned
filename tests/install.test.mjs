import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { install, uninstall, targetDir, SOURCE } from '../installer/install.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p))

test('default target is ~/.claude/skills/aligned, --project is ./.claude/skills/aligned', () => {
  assert.equal(targetDir({ home: '/h', cwd: '/c' }), '/h/.claude/skills/aligned')
  assert.equal(targetDir({ project: true, home: '/h', cwd: '/c' }), '/c/.claude/skills/aligned')
})

test('install copies the whole skill, so the bare /aligned command has everything it needs', () => {
  const target = path.join(tmp('al-inst-'), '.claude/skills/aligned')
  const r = install({ target })
  assert.equal(r.updating, false)
  for (const f of ['SKILL.md', 'scripts/audit-map.mjs', 'scripts/local-check.mjs', 'scripts/scan.mjs', 'references/audit-playbook.md', 'references/checklist.md']) assert.ok(fs.existsSync(path.join(target, f)), f)
  assert.equal(fs.readFileSync(path.join(target, 'SKILL.md'), 'utf8'), fs.readFileSync(path.join(SOURCE, 'SKILL.md'), 'utf8'))
})

test('installing again updates in place; a foreign folder is never overwritten', () => {
  const base = tmp('al-inst-')
  const target = path.join(base, 'aligned')
  install({ target })
  fs.writeFileSync(path.join(target, 'stale.txt'), 'old')
  assert.equal(install({ target }).updating, true)
  assert.ok(!fs.existsSync(path.join(target, 'stale.txt')), 'update replaces the old copy')
  const foreign = path.join(base, 'mine')
  fs.mkdirSync(foreign); fs.writeFileSync(path.join(foreign, 'SKILL.md'), '---\nname: something-else\n---\n')
  assert.throws(() => install({ target: foreign }), /not the Aligned skill|already exists/)
  assert.equal(fs.readFileSync(path.join(foreign, 'SKILL.md'), 'utf8').includes('something-else'), true)
  assert.throws(() => uninstall({ target: foreign }), /not the Aligned skill/)
})

test('uninstall removes only the Aligned skill', () => {
  const target = path.join(tmp('al-inst-'), 'aligned')
  install({ target })
  assert.equal(uninstall({ target }).removed, true)
  assert.equal(fs.existsSync(target), false)
  assert.equal(uninstall({ target }).removed, false)
})

test('the CLI entry prints the command to type', () => {
  const home = tmp('al-home-')
  const out = execFileSync('node', [path.join(root, 'installer/install.mjs')], { env: { PATH: process.env.PATH, HOME: home }, encoding: 'utf8' })
  assert.match(out, /\/aligned\s+full security audit/)
  assert.match(out, /\/aligned quick/)
  assert.ok(fs.existsSync(path.join(home, '.claude/skills/aligned/SKILL.md')))
  const project = tmp('al-proj-')
  execFileSync('node', [path.join(root, 'installer/install.mjs'), '--project'], { cwd: project, env: { PATH: process.env.PATH, HOME: home }, encoding: 'utf8' })
  assert.ok(fs.existsSync(path.join(project, '.claude/skills/aligned/SKILL.md')))
  const un = execFileSync('node', [path.join(root, 'installer/install.mjs'), '--uninstall'], { env: { PATH: process.env.PATH, HOME: home }, encoding: 'utf8' })
  assert.match(un, /Removed/)
})

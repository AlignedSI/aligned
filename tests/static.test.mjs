import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8')

function frontmatter(text) {
  assert.ok(text.startsWith('---\n'), 'frontmatter must be the first line')
  const end = text.indexOf('\n---\n', 4)
  assert.ok(end > 0, 'frontmatter must close')
  const out = {}
  for (const line of text.slice(4, end).split('\n')) {
    const m = line.match(/^([a-z_-]+):\s*(.*)$/)
    if (m) out[m[1]] = m[2].replace(/^"|"$/g, '')
  }
  return out
}

test('plugin and marketplace manifests agree', () => {
  const plugin = JSON.parse(read('.claude-plugin/plugin.json'))
  const market = JSON.parse(read('.claude-plugin/marketplace.json'))
  assert.equal(plugin.name, 'aligned')
  assert.match(plugin.version, /^\d+\.\d+\.\d+$/)
  assert.equal(market.name, 'alignedsi')
  assert.equal(market.plugins.length, 1)
  assert.equal(market.plugins[0].name, plugin.name)
  assert.equal(market.plugins[0].version, plugin.version)
  assert.equal(market.plugins[0].source, './')
})

test('SKILL.md follows the Agent Skills format', () => {
  const fm = frontmatter(read('skills/aligned/SKILL.md'))
  assert.equal(fm.name, 'aligned')
  assert.match(fm.name, /^[a-z0-9]+(-[a-z0-9]+)*$/)
  assert.ok(fm.name.length <= 64)
  assert.ok(fm.description.length > 40 && fm.description.length <= 1024, 'description 1-1024 chars')
  assert.equal(path.basename(path.dirname(path.join(root, 'skills/aligned/SKILL.md'))), fm.name, 'folder matches name')
  assert.ok((fm.description + ' ' + fm['when_to_use']).length <= 1536, 'Claude Code truncates at 1,536 chars')
  assert.equal(fm['disable-model-invocation'], 'true', 'the skill must only run when the user asks')
})

test('the skill states the privacy rules and the hard blocks', () => {
  const s = read('skills/aligned/SKILL.md')
  assert.match(s, /Never send code anywhere/)
  assert.match(s, /Never scan `bunkerstructure\.com`/)
  assert.match(s, /Read-only until the user approves/)
  assert.match(s, /Always confirm|\*\*Always confirm\*\*/)
})

test('local-check.mjs is read-only and offline', () => {
  const src = read('skills/aligned/scripts/local-check.mjs')
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dgram|node:dns|XMLHttpRequest|WebSocket/)
  assert.doesNotMatch(src, /writeFile|appendFile|createWriteStream|unlink|rmSync|rmdir|renameSync|copyFile|mkdirSync|chmod|symlink/)
  const gitCalls = [...src.matchAll(/execFileSync\('git', \[([^\]]*)\]/g), ...src.matchAll(/\bgit\(\[([^\]]*)\]\)/g)].map((m) => m[1])
  assert.ok(gitCalls.length >= 4, 'found ' + gitCalls.length + ' git calls')
  for (const c of gitCalls) assert.match(c, /rev-parse|ls-files|check-ignore|log/, 'only read-only git subcommands: ' + c)
  assert.doesNotMatch(src, /'git', \['(add|commit|push|checkout|reset|rm|clean|stash|config)'/)
})

test('scan.mjs talks only to alignedsafely.com', () => {
  const src = read('skills/aligned/scripts/scan.mjs')
  const code = src.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')
  const hosts = new Set([...code.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1].toLowerCase().replace(/\.$/, '')))
  for (const h of hosts) assert.ok(['alignedsafely.com', 'yourapp.com', 'github.com', '127.0.0.1', 'localhost'].includes(h) || h.endsWith('alignedsafely.com'), 'unexpected host in scan.mjs: ' + h)
  assert.equal([...src.matchAll(/\bfetchImpl\(|\bfetch\(/g)].length, 1, 'exactly one request site')
  assert.doesNotMatch(src, /readFile|readdir|process\.cwd|homedir|process\.env\.(?!ALIGNED_API_BASE)/, 'scan.mjs must not read local files or other env')
})

test('no secret-shaped strings are committed', () => {
  const bad = /\b(sk_live_[0-9a-zA-Z]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.eyJ)/
  const walk = (d) => fs.readdirSync(path.join(root, d), { withFileTypes: true }).flatMap((e) => e.name === '.git' || e.name === 'node_modules' ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)])
  for (const f of walk('.')) assert.doesNotMatch(read(f), bad, f)
})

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
  assert.match(s, /Code stays on this machine/)
  assert.match(s, /Never scan `bunkerstructure\.com`/)
  assert.match(s, /Read-only until the user approves/)
  assert.match(s, /\*\*Always confirm\*\*/)
  assert.match(s, /not a full penetration test/, 'closes with the honest pen-test pointer')
  assert.match(s, /not a certification of this code audit/, 'badge is not presented as certifying the code audit')
})

test('SKILL.md modes: no argument is the full audit, quick and url are explicit', () => {
  const s = read('skills/aligned/SKILL.md')
  const fm = frontmatter(s)
  assert.match(fm['argument-hint'], /quick/)
  assert.match(fm['argument-hint'], /https:\/\//)
  assert.match(s, /\*\*nothing\*\*: the \*\*full audit\*\*/)
  assert.match(s, /\*\*`quick`\*\*/)
  assert.match(s, /\$ARGUMENTS/)
})

test('allowed-tools pre-approves exactly the three helper scripts plus read-only tools', () => {
  const fm = frontmatter(read('skills/aligned/SKILL.md'))
  const tools = fm['allowed-tools']
  for (const script of ['audit-map', 'local-check', 'scan']) assert.ok(tools.includes(`scripts/${script}.mjs`), script)
  assert.doesNotMatch(tools.replace(/Bash\([^)]*\)/g, ''), /\b(Edit|Write|WebFetch|WebSearch|NotebookEdit)\b/, 'edits and web access are never pre-approved')
  assert.ok(!/Bash\(\*\)|Bash\((?!node )/.test(tools), 'no other Bash commands pre-approved')
})

test('every ${CLAUDE_SKILL_DIR}/ path the skill mentions exists', () => {
  const s = read('skills/aligned/SKILL.md')
  const refs = new Set([...s.matchAll(/\$\{CLAUDE_SKILL_DIR\}\/([A-Za-z0-9_./-]+)/g)].map((m) => m[1]))
  assert.ok(refs.size >= 3)
  for (const r of refs) assert.ok(fs.existsSync(path.join(root, 'skills/aligned', r)), r)
  assert.ok(fs.existsSync(path.join(root, 'skills/aligned/references/audit-playbook.md')))
})

test('one version everywhere', () => {
  const v = JSON.parse(read('package.json')).version
  assert.equal(JSON.parse(read('.claude-plugin/plugin.json')).version, v)
  assert.equal(JSON.parse(read('.claude-plugin/marketplace.json')).plugins[0].version, v)
  assert.match(read('skills/aligned/SKILL.md'), new RegExp(`version: "${v.replace(/\./g, '\\.')}"`))
  assert.match(read('skills/aligned/scripts/local-check.mjs'), new RegExp(`version: '${v.replace(/\./g, '\\.')}'`))
  assert.match(read('skills/aligned/scripts/audit-map.mjs'), new RegExp(`version: '${v.replace(/\./g, '\\.')}'`))
  assert.match(read('skills/aligned/scripts/scan.mjs'), new RegExp(`VERSION = '${v.replace(/\./g, '\\.')}'`))
})

test('audit-map.mjs is read-only and offline', () => {
  const src = read('skills/aligned/scripts/audit-map.mjs')
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dgram|node:dns|XMLHttpRequest|WebSocket/)
  // actual fs write calls (the detector regexes in the file mention these words, so look for call forms)
  assert.doesNotMatch(src, /\bfs(?:\.promises)?\.(write|append|unlink|rm|rmdir|rename|copyFile|mkdir|chmod|chown|symlink|truncate|createWriteStream|utimes)\w*\s*\(/)
  assert.doesNotMatch(src, /import\s*\{[^}]*\b(writeFile|appendFile|unlink|rm|rmdir|rename|copyFile|mkdir|chmod|symlink|createWriteStream)\w*[^}]*\}\s*from\s*'node:fs/)
  assert.match(src, /import fs from 'node:fs'/)
  const gitCalls = [...src.matchAll(/git\(\[([^\]]*)\]\)/g)].map((m) => m[1])
  assert.ok(gitCalls.length >= 2)
  for (const c of gitCalls) assert.match(c, /rev-parse|ls-files/, 'only read-only git subcommands: ' + c)
  assert.doesNotMatch(src, /'git', \['(add|commit|push|checkout|reset|rm|clean|stash|config)'/)
  assert.doesNotMatch(src, /process\.env/, 'audit-map must not read environment variables')
})

test('the installer only copies the skill folder and never uses the network', () => {
  const src = read('installer/install.mjs')
  assert.doesNotMatch(src, /\bfetch\s*\(|node:https?|node:net|node:dgram|node:dns|XMLHttpRequest|WebSocket/)
  assert.match(src, /\.claude/)
  assert.equal(JSON.parse(read('package.json')).bin['aligned-skill'], 'installer/install.mjs')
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

test('README documents the install command, modes, privacy and the pen-test caveat', () => {
  const r = read('README.md')
  assert.match(r, /npx -y github:AlignedSI\/aligned/)
  assert.match(r, /\/aligned quick/)
  assert.match(r, /Aligned never receives your code/)
  assert.match(r, /not a penetration test/)
  assert.match(r, /\/aligned:aligned/)
  assert.doesNotMatch(r, /bunkerstructure/)
})

test('no bin/ folder at the plugin root (Claude Code would put it on PATH; claude.ai refuses it)', () => {
  assert.ok(!fs.existsSync(path.join(root, 'bin')))
})

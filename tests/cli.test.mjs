// Runs the REAL Claude Code CLI against a local mock API with a dummy key (no Anthropic account, no network).
// Proves, for the installed skill: (1) typing /aligned resolves to it, (2) the arguments and ${CLAUDE_SKILL_DIR}
// are substituted, (3) the helper scripts the skill tells Claude to run are pre-approved and work, and
// (4) other commands are NOT pre-approved. Skipped when the CLI is not installed (set CLAUDE_BIN to point at it).
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { startMock, userTexts } from './helpers/mock-anthropic.mjs'
import { build } from './make-sample.mjs'
import { install } from '../installer/install.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
function findClaude() {
  if (process.env.CLAUDE_BIN && fs.existsSync(process.env.CLAUDE_BIN)) return process.env.CLAUDE_BIN
  try { return execFileSync('which', ['claude'], { encoding: 'utf8' }).trim() || null } catch { return null }
}
const CLAUDE = findClaude()
const opts = { skip: CLAUDE ? false : 'claude CLI not installed (set CLAUDE_BIN to run this test)', timeout: 180_000 }

// Async on purpose: the mock API lives in this process, so a blocking spawnSync would starve it.
function exec(args, { home, cwd, env: extraEnv = {}, timeout = 120_000 }) {
  return new Promise((resolve) => {
    const child = spawn(CLAUDE, args, { cwd, env: { PATH: process.env.PATH, HOME: home, DISABLE_AUTOUPDATER: '1', ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''; let stderr = ''
    child.stdout.on('data', (c) => (stdout += c)); child.stderr.on('data', (c) => (stderr += c))
    const t = setTimeout(() => child.kill('SIGKILL'), timeout)
    child.on('close', (status) => { clearTimeout(t); resolve({ status, stdout, stderr }) })
  })
}
const run = (home, cwd, port, prompt) => exec(['-p', prompt, '--output-format', 'text'], { home, cwd, env: { ANTHROPIC_API_KEY: 'sk-dummy-local-test-key', ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1' } })
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p))

test('bare /aligned resolves after the one-line install, with args and path substituted', opts, async () => {
  const home = tmp('al-home-'); const proj = tmp('al-proj-')
  install({ target: path.join(home, '.claude', 'skills', 'aligned') })
  const mock = await startMock([{ text: 'MOCK-DONE' }])
  try {
    const r = await run(home, proj, mock.port, '/aligned quick')
    assert.equal(r.status, 0, r.stderr)
    const texts = userTexts(mock.requests).join('\n')
    assert.match(texts, /<command-name>\/aligned<\/command-name>/, 'the command ran under the bare name /aligned')
    assert.match(texts, /<command-args>quick<\/command-args>/)
    assert.match(texts, /Base directory for this skill: .*\.claude\/skills\/aligned/)
    assert.doesNotMatch(texts, /\$\{CLAUDE_SKILL_DIR\}/, 'path variable substituted')
    assert.match(texts, /Aligned's security auditor/)
  } finally { await mock.close() }
})

test('typing /aligned also works when installed as a plugin (shown as /aligned:aligned)', opts, async () => {
  const home = tmp('al-home-'); const proj = tmp('al-proj-')
  for (const args of [['plugin', 'marketplace', 'add', root], ['plugin', 'install', 'aligned@alignedsi']]) {
    const r = await exec(args, { home, cwd: proj, timeout: 90_000 })
    assert.equal(r.status, 0, args.join(' ') + ': ' + r.stdout + r.stderr)
  }
  const mock = await startMock([{ text: 'MOCK-DONE' }])
  try {
    const r = await run(home, proj, mock.port, '/aligned quick')
    assert.equal(r.status, 0, r.stderr)
    const texts = userTexts(mock.requests).join('\n')
    assert.match(texts, /<command-name>\/aligned(:aligned)?<\/command-name>/)
    assert.match(texts, /<command-args>quick<\/command-args>/)
    assert.match(texts, /Aligned's security auditor/)
  } finally { await mock.close() }
})

test('the tools the skill needs are pre-approved, and nothing else is', opts, async () => {
  const home = tmp('al-home-'); const proj = path.join(tmp('al-sample-'), 'app')
  build(proj, 'nextapp')
  const skill = path.join(home, '.claude', 'skills', 'aligned')
  install({ target: skill })
  const mock = await startMock([
    { tool: { name: 'Bash', input: { command: `node "${skill}/scripts/audit-map.mjs" .`, description: 'map' } } },
    { tool: { name: 'Bash', input: { command: `node "${skill}/scripts/local-check.mjs" .`, description: 'quick checks' } } },
    { tool: { name: 'Read', input: { file_path: path.join(proj, 'app/api/orders/[id]/route.ts') } } },
    { tool: { name: 'Bash', input: { command: 'curl -s https://example.com -o /dev/null', description: 'should be refused' } } },
    { text: 'MOCK-DONE' },
  ])
  try {
    const r = await run(home, proj, mock.port, '/aligned')
    assert.equal(r.status, 0, r.stderr)
    const results = userTexts(mock.requests).filter((t) => t.includes('tool_result'))
    const all = results.join('\n')
    assert.match(all, /aligned audit-map/, 'audit-map.mjs ran')
    assert.match(all, /aligned local-check/, 'local-check.mjs ran')
    assert.match(all, /supabase\.auth\.getUser/, 'Read worked on a project file')
    assert.match(all, /(permission|not allowed|denied|requires approval|haven't granted|was blocked)/i, 'curl was NOT pre-approved')
    assert.doesNotMatch(all, /Example Domain/)
  } finally { await mock.close() }
})

#!/usr/bin/env node
// Aligned local check. READ-ONLY and OFFLINE.
//   - never writes, edits or deletes a file
//   - makes no network call (no fetch/http/net imports; verified by tests/static.test.mjs)
//   - runs only read-only `git` queries (ls-files, check-ignore, log)
//   - the optional --audit flag runs YOUR OWN package auditor (npm/pnpm/yarn/pip-audit/cargo-audit),
//     which talks to its own registry; it is off unless you pass --audit
// Secret values are never printed in full: only a masked preview.
//
// Usage: node local-check.mjs [project-dir] [--audit] [--pretty]
// Output: one JSON object on stdout (or a short text report with --pretty).

import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'

const BLOCKED_HOSTS = ['bunkerstructure.com']
const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', '.turbo', '.vercel', '.netlify', '.output',
  'dist', 'build', 'out', 'coverage', 'vendor', 'venv', '.venv', '__pycache__', '.cache', '.parcel-cache',
  'target', '.gradle', 'Pods', '.dart_tool', '.idea', '.vscode',
])
const SKIP_FILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'poetry.lock', 'Pipfile.lock',
  'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'go.sum',
])
const TEXT_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '.jsonc', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf',
  '.env', '.py', '.rb', '.go', '.rs', '.php', '.java', '.kt', '.cs', '.sh', '.bash', '.zsh', '.sql', '.html', '.htm',
  '.vue', '.svelte', '.astro', '.md', '.mdx', '.txt', '.properties', '.gradle', '.tf', '.xml', '.plist', '',
])
const MAX_FILE_BYTES = 1_000_000
const MAX_FILES = 20_000
const PLACEHOLDER = /(your[-_ ]|example|changeme|change_me|placeholder|xxxx|\*\*\*|<[^>]+>|\.\.\.|dummy|sample|todo|replace|insert|test_?key|fake)/i

const args = process.argv.slice(2)
const flags = new Set(args.filter((a) => a.startsWith('--')))
const rootArg = args.find((a) => !a.startsWith('--')) || '.'
const root = path.resolve(rootArg)

const findings = []
let seq = 0
function add(f) {
  findings.push({ n: ++seq, source: 'local', ...f })
}
const rel = (p) => path.relative(root, p).split(path.sep).join('/')

function mask(value) {
  const v = String(value).trim()
  if (v.length <= 10) return v.slice(0, 2) + '…(' + v.length + ' chars)'
  return v.slice(0, 4) + '…' + v.slice(-3) + ' (' + v.length + ' chars)'
}

function git(argsList) {
  try {
    return execFileSync('git', argsList, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 })
  } catch {
    return null
  }
}

// ---------- file discovery ----------
const isGit = git(['rev-parse', '--is-inside-work-tree'])?.trim() === 'true'
let tracked = new Set() // committed
let candidates = [] // tracked + untracked-but-not-ignored
if (isGit) {
  const t = git(['ls-files', '-z'])
  const u = git(['ls-files', '-z', '--others', '--exclude-standard'])
  tracked = new Set((t || '').split('\0').filter(Boolean))
  const all = new Set([...tracked, ...(u || '').split('\0').filter(Boolean)])
  candidates = [...all]
}
if (!isGit || candidates.length === 0) {
  candidates = []
  ;(function walk(dir, depth) {
    if (depth > 12 || candidates.length > MAX_FILES) return
    let entries = []
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), depth + 1) }
      else candidates.push(rel(path.join(dir, e.name)))
    }
  })(root, 0)
}
// Without git we cannot ask `git check-ignore`, so apply the simple patterns from .gitignore ourselves.
function gitignoreMatcher() {
  const t = exists('.gitignore') ? read('.gitignore') : null
  if (!t) return () => false
  const rules = t.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => {
    const neg = l.startsWith('!')
    let g = neg ? l.slice(1) : l
    const anchored = g.startsWith('/') || g.slice(0, -1).includes('/')
    g = g.replace(/^\//, '').replace(/\/$/, '')
    const re = g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\u0000/g, '.*')
    return { neg, re: new RegExp(anchored ? '^' + re + '(/|$)' : '(^|/)' + re + '(/|$)') }
  })
  return (f) => { let ig = false; for (const r of rules) if (r.re.test(f)) ig = !r.neg; return ig }
}
const inSkippedDir = (f) => f.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d))
let files = candidates
  .filter((f) => !inSkippedDir(f) && !SKIP_FILES.has(path.basename(f)) && !/\.min\.(js|css)$|\.map$/.test(f))
  .slice(0, MAX_FILES)

const cache = new Map()
function read(f) {
  if (cache.has(f)) return cache.get(f)
  let text = null
  try {
    const abs = path.join(root, f)
    const st = fs.statSync(abs)
    const ext = path.extname(f).toLowerCase()
    const base = path.basename(f)
    if (st.isFile() && st.size <= MAX_FILE_BYTES && (TEXT_EXT.has(ext) || base.startsWith('.env') || base === 'Dockerfile')) {
      const buf = fs.readFileSync(abs)
      if (!buf.includes(0)) text = buf.toString('utf8')
    }
  } catch { /* unreadable */ }
  cache.set(f, text)
  return text
}
const exists = (f) => { try { return fs.existsSync(path.join(root, f)) } catch { return false } }
if (!isGit) { const ignored = gitignoreMatcher(); files = files.filter((f) => !ignored(f)) }
const lineOf = (text, index) => text.slice(0, index).split('\n').length

// ---------- stack detection ----------
const pkgText = exists('package.json') ? read('package.json') : null
let pkg = {}
try { pkg = pkgText ? JSON.parse(pkgText) : {} } catch { /* ignore */ }
const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) }
const has = (d) => Object.prototype.hasOwnProperty.call(deps, d)
const configNames = (re) => files.filter((f) => re.test(path.basename(f)) && f.split('/').length <= 3)
const nextConfigs = configNames(/^next\.config\.(js|mjs|cjs|ts)$/)
const viteConfigs = configNames(/^vite\.config\.(js|mjs|cjs|ts)$/)
const stack = []
if (nextConfigs.length || has('next')) stack.push('next')
if (viteConfigs.length || has('vite')) stack.push('vite')
if (has('express')) stack.push('express')
if (files.some((f) => /^supabase\//.test(f)) || has('@supabase/supabase-js')) stack.push('supabase')
if (exists('vercel.json')) stack.push('vercel')
if (exists('netlify.toml') || exists('public/_headers') || exists('_headers')) stack.push('netlify')
if (files.some((f) => /(^|\/)manage\.py$/.test(f))) stack.push('django')
if (files.some((f) => /requirements\.txt$|pyproject\.toml$/.test(f))) stack.push('python')

// ---------- 1. secrets ----------
const SECRET_PATTERNS = [
  { id: 'openai', label: 'OpenAI API key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { id: 'anthropic', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g },
  { id: 'stripe-secret', label: 'Stripe live secret key', re: /\b[sr]k_live_[0-9a-zA-Z]{16,}\b/g },
  { id: 'stripe-webhook', label: 'Stripe webhook signing secret', re: /\bwhsec_[A-Za-z0-9]{24,}\b/g },
  { id: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g },
  { id: 'google-api-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'sendgrid', label: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { id: 'private-key', label: 'Private key block', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'db-url', label: 'Database URL with a password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/'"]+:[^\s@/'"]{6,}@[^\s'"]+/g },
]
function shannon(s) {
  const m = new Map()
  for (const c of s) m.set(c, (m.get(c) || 0) + 1)
  let h = 0
  for (const n of m.values()) { const p = n / s.length; h -= p * Math.log2(p) }
  return h
}
function decodeJwtRole(tok) {
  try {
    const part = tok.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
    return JSON.parse(Buffer.from(part, 'base64').toString('utf8')).role
  } catch { return null }
}
const isExampleName = (f) => /(^|\/)\.env\.(example|sample|template|dist|defaults)$|\.example$|\.sample$/.test(f)
const isDocOrTest = (f) => /(^|\/)(docs?|tests?|__tests__|fixtures?|spec|examples?)\//.test(f) || /\.(md|mdx|test\.[jt]sx?|spec\.[jt]sx?)$/.test(f)

function secretSeverity(f) {
  // a secret in a committed file is the worst case; in an untracked, un-ignored file it will be committed next
  return tracked.has(f) || !isGit ? 'critical' : 'high'
}

for (const f of files) {
  const text = read(f)
  if (!text) continue
  const lowSignal = isExampleName(f) || isDocOrTest(f)
  const seen = new Set()
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0
    for (const m of text.matchAll(p.re)) {
      const val = m[0]
      if (PLACEHOLDER.test(val) || seen.has(val)) continue
      if (p.id === 'db-url') {
        const host = (val.match(/@([^/:?'"\s]+)/) || [])[1] || ''
        if (!host.includes('.') || /^(localhost|127\.|0\.0\.0\.0|host\.docker\.internal)/.test(host)) continue // local dev database
      }
      if (p.id !== 'private-key' && shannon(val.replace(/^[a-z_-]+/i, '')) < 3.0) continue
      seen.add(val)
      add({
        id: 'secret-' + p.id,
        severity: lowSignal ? 'medium' : secretSeverity(f),
        title: `${p.label} in ${f}`,
        file: f, line: lineOf(text, m.index),
        evidence: p.id === 'private-key' ? 'BEGIN PRIVATE KEY block' : mask(val),
        why: 'Anyone who can read this repo, a build log or the shipped bundle can use this credential.',
        fix: 'Rotate the key at its provider first (assume it is burned), then load the new one from an environment variable and keep it out of git.',
      })
    }
  }
  // JWTs: only service_role is a secret (anon keys are public by design)
  for (const m of text.matchAll(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g)) {
    if (seen.has(m[0])) continue
    const role = decodeJwtRole(m[0])
    if (role === 'service_role') {
      seen.add(m[0])
      add({
        id: 'secret-supabase-service-role',
        severity: lowSignal ? 'high' : secretSeverity(f),
        title: `Supabase service_role key in ${f}`,
        file: f, line: lineOf(text, m.index), evidence: mask(m[0]),
        why: 'The service_role key bypasses every Row Level Security rule. It gives full read/write on your whole database.',
        fix: 'Rotate it in Supabase (Project Settings → API), keep the new one in a server-only env var, and never import it from client code.',
      })
    }
  }
  // generic assignment: password/secret/token/api_key = "long random string"
  if (!lowSignal) {
    const gen = /\b([A-Za-z0-9_.-]*(?:secret|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*(['"`])([^'"`\n]{16,})\2/gi
    for (const m of text.matchAll(gen)) {
      const val = m[3]
      if (PLACEHOLDER.test(val) || /^(process\.env|import\.meta|os\.environ|\$\{|\{\{)/.test(val) || /\s/.test(val) || seen.has(val)) continue
      if (shannon(val) < 3.3) continue
      if (/^NEXT_PUBLIC_|^VITE_|publishable|anon/i.test(m[1])) continue
      seen.add(val)
      add({
        id: 'secret-generic',
        severity: secretSeverity(f) === 'critical' ? 'high' : 'medium',
        title: `Hardcoded value for "${m[1]}" in ${f}`,
        file: f, line: lineOf(text, m.index), evidence: mask(val),
        why: 'A long random-looking string is assigned directly in code. If this is a real credential it ships with your source.',
        fix: 'Read it from an environment variable instead, and rotate it if it was ever real.',
      })
    }
  }
}

// ---------- 2 + 3. .env files ----------
const envFiles = [] // every .env* file at root or one level down, git-ignored or not
for (const dir of ['', ...['apps', 'packages', 'services', 'web', 'app', 'frontend', 'backend', 'client', 'server'].flatMap((d) => {
  try { return fs.readdirSync(path.join(root, d), { withFileTypes: true }).filter((e) => e.isDirectory() && !SKIP_DIRS.has(e.name)).map((e) => d + '/' + e.name).concat([d]) } catch { return [] }
})]) {
  try {
    for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
      if (e.isFile() && /^\.env(\..+)?$/.test(e.name)) envFiles.push(dir ? dir + '/' + e.name : e.name)
    }
  } catch { /* none */ }
}
function parseEnv(text) {
  const out = []
  text.split('\n').forEach((line, i) => {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/)
    if (!m) return
    let v = m[2].trim()
    if (/^(['"]).*\1$/.test(v)) v = v.slice(1, -1)
    else v = v.replace(/\s+#.*$/, '')
    out.push({ key: m[1], value: v, line: i + 1 })
  })
  return out
}
const realValue = (v) => v.length >= 8 && !PLACEHOLDER.test(v)

const gitignoreText = exists('.gitignore') ? read('.gitignore') : null
function isIgnored(f) {
  if (isGit) {
    try {
      execFileSync('git', ['check-ignore', '-q', f], { cwd: root, stdio: 'ignore' })
      return true
    } catch { return false }
  }
  if (!gitignoreText) return false
  return gitignoreText.split('\n').some((l) => {
    const t = l.trim().replace(/^\//, '')
    return t && !t.startsWith('#') && (t === f || t === path.basename(f) || t === '.env*' || t === '.env.*' || t === '.env.local')
  })
}
const realEnvFiles = envFiles.filter((f) => !isExampleName(f))
for (const f of realEnvFiles) {
  const vars = parseEnv(read(f) || '')
  const filled = vars.filter((v) => realValue(v.value))
  if (tracked.has(f)) {
    add({
      id: 'env-committed',
      severity: filled.length ? 'critical' : 'medium',
      title: `${f} is committed to git`,
      file: f,
      evidence: `${filled.length} of ${vars.length} variables have real-looking values`,
      why: 'Everything in a committed .env is readable by anyone with repo access, and stays in git history even if you delete the file later.',
      fix: `git rm --cached ${f}, add it to .gitignore, rotate every key it held, and commit a .env.example with empty values instead.`,
    })
  } else if (!isIgnored(f) && filled.length) {
    add({
      id: 'env-not-ignored',
      severity: 'high',
      title: `${f} has real values and is not in .gitignore`,
      file: f,
      evidence: `${filled.length} variables with real-looking values`,
      why: 'The next `git add .` will commit it.',
      fix: 'Add .env* (except .env.example) to .gitignore before committing anything.',
    })
  }
}
if (isGit) {
  const hist = git(['log', '--all', '--diff-filter=A', '--name-only', '--format=', '--', '.env', '.env.local', '.env.production', '.env.development', '*/.env', '*/.env.local', '*/.env.production'])
  const names = [...new Set((hist || '').split('\n').filter((n) => n && !isExampleName(n)))]
  const alreadyFlagged = new Set(findings.filter((x) => x.id === 'env-committed').map((x) => x.file))
  const old = names.filter((n) => !alreadyFlagged.has(n))
  if (old.length) {
    add({
      id: 'env-in-history',
      severity: 'high',
      title: `${old.slice(0, 3).join(', ')} was committed in the past`,
      evidence: `found in git history (${old.length} file${old.length > 1 ? 's' : ''})`,
      why: 'Deleting a file does not remove it from history. Anyone who clones the repo can read the old values.',
      fix: 'Rotate every key that file ever held. Rewriting history is optional and risky: only do it if you understand the impact on your collaborators.',
    })
  }
}
if (realEnvFiles.length && !realEnvFiles.some((f) => tracked.has(f)) && isGit === false && !gitignoreText) {
  add({
    id: 'gitignore-missing', severity: 'high', title: 'No .gitignore, but .env files exist', file: '.gitignore',
    why: 'Without a .gitignore your .env files are one `git add .` away from being public.',
    fix: 'Create .gitignore with `.env*` and `!.env.example`.',
  })
}

// ---------- 2b. public-prefixed env vars holding secrets ----------
const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|STORYBOOK_)/
const SECRETY_NAME = /(SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|PASSWD|DATABASE_URL|DB_URL|WEBHOOK|ADMIN_KEY|JWT_SECRET|_SK$|_SK_)/
const allEnvForPublic = [...new Set([...envFiles, ...files.filter((f) => isExampleName(f) && /\.env/.test(f))])]
for (const f of allEnvForPublic) {
  for (const v of parseEnv(read(f) || '')) {
    if (!PUBLIC_PREFIX.test(v.key)) continue
    const valueIsSecret = SECRET_PATTERNS.some((p) => { p.re.lastIndex = 0; return p.id !== 'google-api-key' && p.re.test(v.value) })
      || (v.value.startsWith('eyJ') && decodeJwtRole(v.value) === 'service_role')
    const nameIsSecret = SECRETY_NAME.test(v.key) && !/PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|CLIENT_ID/.test(v.key)
    if (valueIsSecret || (nameIsSecret && (realValue(v.value) || isExampleName(f)))) {
      add({
        id: 'public-env-secret',
        severity: valueIsSecret ? 'critical' : 'high',
        title: `${v.key} is exposed to the browser but looks like a secret`,
        file: f, line: v.line, evidence: v.value ? mask(v.value) : '(empty in this file)',
        why: `Variables starting with ${v.key.match(PUBLIC_PREFIX)[0]} are compiled into the JavaScript every visitor downloads.`,
        fix: `Rename it without the public prefix, read it only in server code (route handlers, server actions, API functions), and rotate the value.`,
      })
    }
  }
}
// same, in source/config text
for (const f of files) {
  const text = read(f)
  if (!text || isDocOrTest(f)) continue
  for (const m of text.matchAll(/(?:process\.env|import\.meta\.env)\.((?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_)[A-Z0-9_]*)/g)) {
    if (SECRETY_NAME.test(m[1]) && !/PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|CLIENT_ID/.test(m[1])) {
      add({
        id: 'public-env-secret', severity: 'high',
        title: `${m[1]} is read in code but its name says it is a secret`,
        file: f, line: lineOf(text, m.index),
        why: 'Public-prefixed variables are bundled into browser JavaScript.',
        fix: 'Rename it without the public prefix and read it only on the server.',
      })
    }
  }
}

// ---------- 6. service keys / secret env in client code ----------
const SERVER_SECRET_ENV = /\b(?:SUPABASE_SERVICE_ROLE_KEY|SUPABASE_SERVICE_KEY|STRIPE_SECRET_KEY|STRIPE_SK|OPENAI_API_KEY|ANTHROPIC_API_KEY|[A-Z0-9_]*(?:_SECRET|_PRIVATE_KEY|SECRET_KEY)[A-Z0-9_]*)\b/g
function isClientFile(f, text) {
  if (!/\.(jsx?|tsx?|vue|svelte|astro|html?)$/.test(f)) return false
  if (/^\s*(['"])use client\1/m.test(text.slice(0, 400))) return true
  if (/^\s*(['"])use server\1/m.test(text.slice(0, 400))) return false
  if (/(^|\/)(public|static|assets)\//.test(f)) return true
  if (/(^|\/)(components?|hooks?|client|islands)\//.test(f) && !/(^|\/)(api|server)\//.test(f)) return true
  if (/\.(vue|svelte)$/.test(f)) return true
  return false
}
for (const f of files) {
  const text = read(f)
  if (!text || isDocOrTest(f) || !isClientFile(f, text)) continue
  for (const m of text.matchAll(SERVER_SECRET_ENV)) {
    if (PUBLIC_PREFIX.test(m[0])) continue
    add({
      id: 'secret-in-client-code', severity: /SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|STRIPE_S/.test(m[0]) ? 'critical' : 'high',
      title: `${m[0]} is referenced in client-side code (${f})`,
      file: f, line: lineOf(text, m.index),
      why: 'Code that runs in the browser cannot keep a secret. Either the value is undefined (the feature is broken) or someone worked around that by exposing it.',
      fix: 'Move this call into a server route / server action / API function and have the browser call that instead.',
    })
    break // one per file is enough
  }
  if (/service_role/.test(text) && !findings.some((x) => x.file === f && x.id === 'secret-in-client-code')) {
    add({
      id: 'secret-in-client-code', severity: 'critical',
      title: `"service_role" appears in client-side code (${f})`,
      file: f, line: lineOf(text, text.indexOf('service_role')),
      why: 'The Supabase service_role key bypasses all Row Level Security. It must never reach a browser.',
      fix: 'Use the anon key in the browser, and keep service_role in server-only code.',
    })
  }
}
// bundlers that dump the whole environment into the browser bundle
for (const f of viteConfigs) {
  const text = read(f) || ''
  const m = text.match(/define\s*:\s*\{[^}]*process\.env['"]?\s*:\s*(?:JSON\.stringify\()?process\.env\)?/s)
  if (m) add({
    id: 'bundler-leaks-env', severity: 'critical', title: `${f} copies all of process.env into the browser bundle`, file: f,
    line: lineOf(text, m.index),
    why: 'Every secret in the build environment becomes readable JavaScript.',
    fix: 'Remove it. Expose only the specific VITE_-prefixed variables the browser needs.',
  })
}
for (const f of nextConfigs) {
  const text = read(f) || ''
  const block = text.match(/\benv\s*:\s*\{([^}]*)\}/s)
  if (block) {
    const bad = [...block[1].matchAll(/\b([A-Z][A-Z0-9_]*)\s*:/g)].map((x) => x[1]).filter((k) => SECRETY_NAME.test(k) || /(API_KEY|TOKEN)$/.test(k))
    if (bad.length) add({
      id: 'next-env-block-secret', severity: 'high', title: `${f} inlines ${bad.join(', ')} into the browser bundle`, file: f,
      line: lineOf(text, block.index),
      why: 'Values in next.config `env: {}` are replaced at build time everywhere, including client code.',
      fix: 'Delete those keys from `env` and read them from process.env in server code only.',
    })
  }
}

// ---------- 4. unsafe configs ----------
const configLike = files.filter((f) => /(^|\/)(next\.config\.[a-z]+|vercel\.json|netlify\.toml|_headers|middleware\.[jt]s|proxy\.[jt]s|server\.[jt]s|app\.[jt]s|index\.[jt]s|main\.py|app\.py|settings\.py|.*\.config\.[jt]s)$/.test(f) || /(^|\/)(api|routes?|server|backend|functions)\//.test(f))
const CORS_RULES = [
  { re: /Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*['"]/gi, cred: false, name: 'Access-Control-Allow-Origin: *' },
  { re: /["']?key["']?\s*:\s*["']Access-Control-Allow-Origin["']\s*,\s*["']?value["']?\s*:\s*["']\*["']/gi, cred: false, name: 'Access-Control-Allow-Origin: *' },
  { re: /\bcors\(\s*\)/g, cred: false, name: 'cors() with no restrictions' },
  { re: /\borigin\s*:\s*['"]\*['"]/g, cred: false, name: 'origin: "*"' },
  { re: /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/g, cred: false, name: 'allow_origins=["*"]' },
  { re: /\bCORS\(\s*app\s*\)/g, cred: false, name: 'CORS(app) with defaults (allows every origin)' },
  { re: /CORS_ALLOW_ALL_ORIGINS\s*=\s*True/g, cred: false, name: 'CORS_ALLOW_ALL_ORIGINS = True' },
  { re: /\borigin\s*:\s*true\b/g, cred: false, name: 'origin: true (reflects any origin)' },
]
for (const f of configLike) {
  const text = read(f)
  if (!text || isDocOrTest(f)) continue
  for (const r of CORS_RULES) {
    r.re.lastIndex = 0
    const m = r.re.exec(text)
    if (!m) continue
    const creds = /allow_credentials\s*=\s*True|credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[,:=]\s*(?:['"]?value['"]?\s*:\s*)?['"]true|CORS_ALLOW_CREDENTIALS\s*=\s*True/i.test(text)
    add({
      id: 'cors-wildcard', severity: creds ? 'high' : 'medium',
      title: `CORS allows any website: ${r.name} (${f})`, file: f, line: lineOf(text, m.index),
      why: creds ? 'Combined with credentials, any site a logged-in user visits can read their data from your API.' : 'Any website can call this API from a visitor\'s browser. Fine for a truly public API, risky for anything with user data.',
      fix: 'List the exact origins that need access (your own domains) instead of *.',
    })
    break
  }
}
const debugRules = [
  { re: /^\s*DEBUG\s*=\s*True\b/m, f: /settings[^/]*\.py$/, name: 'Django DEBUG = True', fix: 'Read it from the environment: DEBUG = os.environ.get("DEBUG") == "1" (default off).' },
  { re: /ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]/, f: /settings[^/]*\.py$/, name: 'Django ALLOWED_HOSTS = ["*"]', fix: 'List your real hostnames.', sev: 'medium' },
  { re: /\.run\([^)]*debug\s*=\s*True/, f: /\.py$/, name: 'Flask app.run(debug=True)', fix: 'Remove debug=True from anything that can run in production (the Werkzeug debugger allows remote code execution).' },
  { re: /^\s*(?:export\s+)?(?:FLASK_DEBUG|APP_DEBUG)\s*=\s*(?:1|true|True)\s*$/m, f: /(^|\/)\.env(\.production)?$|Dockerfile$|\.ya?ml$/, name: 'debug flag on', fix: 'Turn it off for production.' },
  { re: /productionBrowserSourceMaps\s*:\s*true/, f: /next\.config\./, name: 'Next.js productionBrowserSourceMaps: true (readable source code in the browser)', fix: 'Remove it or set it to false.', sev: 'medium' },
  { re: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|rejectUnauthorized\s*:\s*false/, f: /\.([cm]?[jt]sx?|ya?ml|env[^/]*|Dockerfile|sh)$|(^|\/)Dockerfile$|\.env/, name: 'TLS certificate checking is turned off', fix: 'Remove it. Fix the certificate problem instead of disabling verification.', sev: 'high' },
  { re: /requests\.(?:get|post|put|delete|request)\([^)]*verify\s*=\s*False/, f: /\.py$/, name: 'requests verify=False (TLS checking off)', fix: 'Remove verify=False.', sev: 'medium' },
  { re: /^\s*ENV\s+NODE_ENV\s*=?\s*development/m, f: /Dockerfile/, name: 'Dockerfile sets NODE_ENV=development', fix: 'Use production in the image you deploy.', sev: 'medium' },
]
for (const f of files) {
  const text = read(f)
  if (!text || isDocOrTest(f)) continue
  for (const r of debugRules) {
    if (!r.f.test(f)) continue
    const m = text.match(r.re)
    if (m) add({
      id: 'debug-or-unsafe-config', severity: r.sev || 'high', title: `${r.name} (${f})`, file: f, line: lineOf(text, m.index),
      why: 'Debug and verbose-error modes leak internals, and some give attackers a way to run code.',
      fix: r.fix,
    })
  }
}
// files that should never be served from the public folder
for (const f of files) {
  if (/(^|\/)(public|static|www|wwwroot)\//.test(f) && /(^|\/)(\.env[^/]*|id_rsa|id_ed25519|[^/]+\.pem|[^/]+\.sql|[^/]+\.sqlite3?|[^/]+\.bak|[^/]+\.dump|\.npmrc|\.git-credentials)$/.test(f) && !isExampleName(f)) {
    add({
      id: 'sensitive-file-public', severity: 'high', title: `${f} sits in a folder your host serves publicly`, file: f,
      why: 'Everything in public/ is downloadable by URL. Backups, keys and env files there are readable by anyone.',
      fix: 'Move it out of the public folder (and rotate anything secret it held).',
    })
  }
}
// security headers
const headerSources = files.filter((f) => /(^|\/)(next\.config\.[a-z]+|vercel\.json|netlify\.toml|_headers|middleware\.[jt]s|proxy\.[jt]s|src\/middleware\.[jt]s|server\.[jt]s|app\.[jt]s|index\.[jt]s|main\.py|app\.py)$/.test(f) || /(^|\/)(lib|utils|config|security)\/[^/]*(header|security|csp)[^/]*\.[jt]s$/i.test(f))
const headerText = headerSources.map((f) => read(f) || '').join('\n')
const usesHelmet = has('helmet') || has('@fastify/helmet') || /secure_headers|SecurityMiddleware|talisman/i.test(headerText)
const hostingConfig = stack.includes('next') || stack.includes('vercel') || stack.includes('netlify') || stack.includes('express')
if (hostingConfig && !usesHelmet) {
  const present = (re) => re.test(headerText)
  const rules = [
    { id: 'hsts', re: /strict-transport-security/i, sev: 'medium', name: 'Strict-Transport-Security (HSTS)', why: 'Without it a visitor on a hostile network can be downgraded to plain http.', fix: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains' },
    { id: 'csp', re: /content-security-policy/i, sev: 'medium', name: 'Content-Security-Policy', why: 'A CSP limits what a cross-site-scripting bug can do. Without one, one injected script has full run of the page.', fix: 'Start with a policy that allows only your own origin plus the specific third parties you use.' },
    { id: 'xcto', re: /x-content-type-options/i, sev: 'low', name: 'X-Content-Type-Options', why: 'Stops browsers guessing file types, which can turn an upload into a script.', fix: 'Add X-Content-Type-Options: nosniff' },
    { id: 'frame', re: /x-frame-options|frame-ancestors/i, sev: 'low', name: 'Clickjacking protection (X-Frame-Options or frame-ancestors)', why: 'Without it another site can embed yours in a hidden frame and trick people into clicking.', fix: 'Add X-Frame-Options: DENY (or CSP frame-ancestors \'none\').' },
    { id: 'referrer', re: /referrer-policy/i, sev: 'low', name: 'Referrer-Policy', why: 'Controls how much of your URLs leaks to other sites.', fix: 'Add Referrer-Policy: strict-origin-when-cross-origin' },
  ]
  const missing = rules.filter((r) => !present(r.re))
  for (const r of missing) {
    add({
      id: 'missing-header-' + r.id, severity: r.sev, title: `No ${r.name} found in your config`,
      file: nextConfigs[0] || (exists('vercel.json') ? 'vercel.json' : exists('netlify.toml') ? 'netlify.toml' : undefined),
      why: r.why, fix: r.fix,
      note: 'Looked at next/vercel/netlify config, middleware/proxy and server entry files. A CDN or proxy may add this header outside the repo; the live scan shows what visitors really get.',
    })
  }
}
if (stack.includes('next')) {
  const ncText = nextConfigs.map((f) => read(f) || '').join('\n')
  if (nextConfigs.length && !/poweredByHeader\s*:\s*false/.test(ncText)) {
    add({
      id: 'next-powered-by', severity: 'low', title: 'Next.js advertises itself in an X-Powered-By header', file: nextConfigs[0],
      why: 'It tells scanners exactly which framework to aim at.', fix: 'Set poweredByHeader: false in next.config.',
    })
  }
}
if (stack.includes('express') && !usesHelmet) {
  add({
    id: 'express-no-helmet', severity: 'low', title: 'Express app without helmet', file: 'package.json',
    why: 'helmet sets sensible security headers in one line, and hides X-Powered-By.', fix: 'npm i helmet and app.use(helmet()).',
  })
}

// ---------- 5. Supabase / Postgres RLS ----------
const sqlFiles = files.filter((f) => /\.sql$/i.test(f))
const created = new Map() // table -> {file,line}
const rlsOn = new Set()
const SCHEMA_RE = '(?:"?public"?\\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?'
const dropped = new Set()
for (const f of sqlFiles) {
  const text = (read(f) || '').replace(/--[^\n]*/g, (s) => ' '.repeat(s.length)).replace(/\/\*[\s\S]*?\*\//g, (s) => s.replace(/[^\n]/g, ' '))
  for (const m of text.matchAll(/create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:("?[A-Za-z_][A-Za-z0-9_]*"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\(/gi)) {
    if (m[1] && !/^"?public"?$/i.test(m[1])) continue // auth., storage., private. etc. are not exposed the same way
    if (!created.has(m[2].toLowerCase())) created.set(m[2].toLowerCase(), { file: f, line: lineOf(text, m.index) })
  }
  for (const m of text.matchAll(new RegExp('alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?' + SCHEMA_RE + '\\s+enable\\s+row\\s+level\\s+security', 'gi'))) rlsOn.add(m[1].toLowerCase())
  for (const m of text.matchAll(new RegExp('drop\\s+table\\s+(?:if\\s+exists\\s+)?' + SCHEMA_RE, 'gi'))) dropped.add(m[1].toLowerCase())
  // permissive write policies
  for (const m of text.matchAll(/create\s+policy\s+("[^"]+"|\S+)\s+on\s+(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?([\s\S]*?);/gi)) {
    const body = m[3]
    const forWrite = /for\s+(all|insert|update|delete)\b/i.test(body) || !/for\s+select\b/i.test(body)
    const toAnon = /\bto\s+(?:[a-z_, ]*\b)?(anon|public)\b/i.test(body) || !/\bto\s+/i.test(body)
    const open = /(using|with\s+check)\s*\(\s*true\s*\)/i.test(body)
    if (open && forWrite && toAnon) {
      const insertOnly = /for\s+insert\b/i.test(body)
      add({
        id: 'rls-open-write-policy', severity: insertOnly ? 'medium' : 'critical',
        title: insertOnly ? `Policy ${m[1]} on ${m[2]} lets anyone insert rows (check true)` : `Policy ${m[1]} on ${m[2]} lets anyone change or delete rows (using true)`,
        file: f, line: lineOf(text, m.index),
        why: insertOnly
          ? 'Fine for a public form, but anyone with the anon key can fill the table with junk. Rate-limit it or put a server route / captcha in front.'
          : 'With the public anon key (which is in your website), anyone can read-write, change or delete rows in this table.',
        fix: insertOnly ? 'If this is a public form, keep it but add rate limiting, size limits and a captcha. Otherwise restrict to authenticated users.' : 'Restrict by owner: using (auth.uid() = user_id), and grant write only to the authenticated role.',
      })
    }
  }
  for (const m of text.matchAll(/grant\s+(?:all|insert|update|delete)[\s\S]{0,80}?\bto\s+(?:[a-z_, ]*\b)?anon\b/gi)) {
    add({
      id: 'grant-anon-write', severity: 'high', title: `Write privileges granted to the anon role (${f})`, file: f, line: lineOf(text, m.index),
      why: 'The anon role is whatever an unauthenticated visitor gets. Write access there is almost never intended.',
      fix: 'Revoke it, and rely on RLS policies for authenticated users.',
    })
  }
  for (const m of text.matchAll(/create\s+(?:or\s+replace\s+)?function\s+(?:"?public"?\.)?([A-Za-z_][A-Za-z0-9_]*)[\s\S]*?security\s+definer([\s\S]*?)(?:\$\$|\bas\b)/gi)) {
    if (!/search_path/i.test(m[0])) {
      add({
        id: 'security-definer-no-search-path', severity: 'medium', title: `Function ${m[1]} is SECURITY DEFINER without a fixed search_path (${f})`, file: f, line: lineOf(text, m.index),
        why: 'It runs with its owner\'s powers and can be tricked into calling a look-alike function.',
        fix: "Add `set search_path = ''` (or `= public, pg_temp`) to the function.",
      })
    }
  }
}
for (const [table, where] of created) {
  if (dropped.has(table) || rlsOn.has(table)) continue
  add({
    id: 'rls-missing', severity: 'high', title: `Table "${table}" has no Row Level Security in your migrations`, file: where.file, line: where.line,
    why: 'Supabase exposes public tables through its API. With RLS off, anyone holding your public anon key (it is in your website code) can read and often change every row.',
    fix: `alter table public.${table} enable row level security; then add policies for who may read/write (for example using (auth.uid() = user_id)).`,
    note: 'Only migrations in this repo are checked. If you enabled RLS by hand in the dashboard, add that to a migration so it is tracked.',
  })
}

// ---------- 8. live URL candidates ----------
const urlCandidates = []
const addUrl = (u, source) => {
  try {
    let url = u.trim().replace(/[)>.,'"]+$/, '')
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url
    const h = new URL(url).hostname.toLowerCase()
    if (BLOCKED_HOSTS.some((b) => h === b || h.endsWith('.' + b))) return
    if (/^(localhost|127\.|0\.|10\.|192\.168\.|169\.254\.)/.test(h) || /^\d+\.\d+\.\d+\.\d+$/.test(h) || !h.includes('.')) return
    if (/\.(local|internal|test|example|invalid|localhost)$/.test(h) || /(^|\.)example\.(com|org|net)$/.test(h)) return
    if (/(^|\.)(w3\.org|schema\.org|github\.com|npmjs\.com|supabase\.co|supabase\.com|googleapis\.com|stripe\.com|nextjs\.org|reactjs\.org|mozilla\.org|vercel\.com|netlify\.com)$/.test(h)) return
    if (!urlCandidates.some((c) => c.host === h)) urlCandidates.push({ url: 'https://' + h, host: h, source })
  } catch { /* not a url */ }
}
if (typeof pkg.homepage === 'string') addUrl(pkg.homepage, 'package.json homepage')
for (const f of [...envFiles, ...files.filter((x) => /\.env/.test(x))]) {
  for (const v of parseEnv(read(f) || '')) {
    if (/^(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|NUXT_PUBLIC_)?(SITE_URL|APP_URL|BASE_URL|PUBLIC_URL|WEBSITE_URL|DOMAIN|URL|ORIGIN|SITE|SITE_DOMAIN|APP_DOMAIN)$/.test(v.key) && v.value) addUrl(v.value, `${f} ${v.key}`)
  }
}
for (const f of files) {
  const base = path.basename(f)
  if (base === 'CNAME' && f.split('/').length <= 2) addUrl((read(f) || '').split('\n')[0], f)
  if (/^(astro|next-sitemap|docusaurus|gatsby-config|nuxt|svelte|vitepress)\.?.*config\.[a-z]+$|^next-sitemap\.config\./.test(base) || /(^|\/)(sitemap|robots)\.[jt]s$/.test(f)) {
    const text = read(f) || ''
    const m = text.match(/\b(?:site|siteUrl|baseUrl|url|SITE_URL)\s*[:=]\s*['"`](https?:\/\/[^'"`$]+)['"`]/)
    if (m) addUrl(m[1], f)
  }
}
for (const m of (read('README.md') || '').matchAll(/\b(?:live|demo|production|website|site|visit)\b[^\n]{0,40}?(https?:\/\/[^\s)>\]]+)/gi)) addUrl(m[1], 'README.md')

// ---------- 7. dependency audits (only with --audit) ----------
const lock = {
  npm: exists('package-lock.json'), pnpm: exists('pnpm-lock.yaml'), yarn: exists('yarn.lock'),
  pip: files.some((f) => /(^|\/)requirements[^/]*\.txt$/.test(f) && f.split('/').length <= 2), cargo: exists('Cargo.lock'),
}
const audit = { ran: false, available: [], results: [] }
function bin(name) { try { execFileSync(process.platform === 'win32' ? 'where' : 'which', [name], { stdio: 'ignore' }); return true } catch { return false } }
if (lock.npm && bin('npm')) audit.available.push('npm audit')
if (lock.pnpm && bin('pnpm')) audit.available.push('pnpm audit')
if (lock.yarn && !lock.npm && bin('yarn')) audit.available.push('yarn audit')
if (lock.pip && bin('pip-audit')) audit.available.push('pip-audit')
if (lock.cargo && bin('cargo-audit')) audit.available.push('cargo audit')
function runAudit(cmd, cmdArgs) {
  try {
    const out = execFileSync(cmd, cmdArgs, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 120_000, maxBuffer: 64 * 1024 * 1024 })
    return { out }
  } catch (e) {
    return { out: e.stdout ? String(e.stdout) : '', failed: !e.stdout }
  }
}
if (flags.has('--audit')) {
  audit.ran = true
  const sevMap = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low', info: 'low' }
  const push = (tool, counts, top) => {
    audit.results.push({ tool, counts, top })
    const sev = counts.critical ? 'critical' : counts.high ? 'high' : counts.medium ? 'medium' : counts.low ? 'low' : null
    if (sev) add({
      id: 'dependency-vulns', source: 'audit', severity: sev === 'critical' ? 'high' : sev, title: `${tool} reports known vulnerabilities in your dependencies`,
      evidence: Object.entries(counts).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(', '),
      why: 'These are published CVEs in packages you install.', fix: `Run \`${tool.replace(' audit', '')} audit fix\` (review the diff and run your tests), or update the named packages.`,
      top,
    })
  }
  if (audit.available.includes('npm audit')) {
    const r = runAudit('npm', ['audit', '--json'])
    try {
      const j = JSON.parse(r.out)
      const v = j.metadata?.vulnerabilities || {}
      const top = Object.values(j.vulnerabilities || {}).filter((x) => ['critical', 'high'].includes(x.severity)).slice(0, 8).map((x) => ({ name: x.name, severity: x.severity, fixAvailable: !!x.fixAvailable }))
      push('npm audit', { critical: v.critical || 0, high: v.high || 0, medium: v.moderate || 0, low: v.low || 0 }, top)
    } catch { audit.results.push({ tool: 'npm audit', error: 'could not read result (offline or registry error)' }) }
  }
  if (audit.available.includes('pnpm audit')) {
    const r = runAudit('pnpm', ['audit', '--json'])
    try {
      const v = JSON.parse(r.out).metadata?.vulnerabilities || {}
      push('pnpm audit', { critical: v.critical || 0, high: v.high || 0, medium: v.moderate || 0, low: v.low || 0 }, [])
    } catch { audit.results.push({ tool: 'pnpm audit', error: 'could not read result' }) }
  }
  if (audit.available.includes('pip-audit')) {
    const req = files.find((f) => /(^|\/)requirements[^/]*\.txt$/.test(f) && f.split('/').length <= 2)
    const r = runAudit('pip-audit', ['-r', req, '-f', 'json'])
    try {
      const j = JSON.parse(r.out)
      const vulnDeps = (j.dependencies || j).filter?.((d) => d.vulns?.length) || []
      push('pip-audit', { high: vulnDeps.length, critical: 0, medium: 0, low: 0 }, vulnDeps.slice(0, 8).map((d) => ({ name: d.name, version: d.version, ids: d.vulns.map((x) => x.id).slice(0, 3) })))
    } catch { audit.results.push({ tool: 'pip-audit', error: 'could not read result' }) }
  }
  if (audit.available.includes('cargo audit')) {
    const r = runAudit('cargo', ['audit', '--json'])
    try {
      const n = JSON.parse(r.out).vulnerabilities?.count || 0
      push('cargo audit', { high: n, critical: 0, medium: 0, low: 0 }, [])
    } catch { audit.results.push({ tool: 'cargo audit', error: 'could not read result' }) }
  }
}

// ---------- output ----------
const ORDER = { critical: 0, high: 1, medium: 2, low: 3 }
findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.n - b.n)
findings.forEach((f, i) => { f.n = i + 1 })
const counts = { critical: 0, high: 0, medium: 0, low: 0 }
for (const f of findings) counts[f.severity]++
const report = {
  tool: 'aligned local-check', version: '0.1.0', root, readOnly: true, network: false,
  git: isGit, scannedFiles: files.length, stack, counts, findings,
  liveUrlCandidates: urlCandidates.slice(0, 5),
  audit: { ...audit, hint: audit.ran ? undefined : audit.available.length ? 'Re-run with --audit to run: ' + audit.available.join(', ') + ' (these contact the package registry; no source code is sent).' : 'No supported lockfile + auditor found.' },
}
if (flags.has('--pretty')) {
  const lines = [`Aligned local check: ${root}`, `${files.length} files, stack: ${stack.join(', ') || 'unknown'}`, `critical ${counts.critical} · high ${counts.high} · medium ${counts.medium} · low ${counts.low}`, '']
  for (const f of findings) lines.push(`${f.n}. [${f.severity.toUpperCase()}] ${f.title}${f.file ? `\n   ${f.file}${f.line ? ':' + f.line : ''}` : ''}${f.evidence ? `\n   ${f.evidence}` : ''}\n   Fix: ${f.fix}`)
  if (urlCandidates.length) lines.push('', 'Live URL candidates: ' + urlCandidates.map((c) => c.url).join(', '))
  console.log(lines.join('\n'))
} else {
  console.log(JSON.stringify(report, null, 2))
}

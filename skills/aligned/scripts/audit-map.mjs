#!/usr/bin/env node
// Aligned audit map. READ-ONLY and OFFLINE, like local-check.mjs.
//   - maps the stack (framework, auth, database, hosting, payments, AI SDKs)
//   - lists every API route / server action / webhook and what it appears to check
//   - lists "hotspots": lines worth a human-level read (missing authz, IDOR, injection, SSRF, XSS, open redirect,
//     upload, rate limits, webhooks, cookies/sessions, mass assignment, path traversal, Firebase rules, LLM risks)
//   - ranks the files Claude should read first
// Hotspots are CANDIDATES, found by pattern. They are not findings until the code is read and the problem confirmed.
// Never writes a file, never touches the network (verified by tests/static.test.mjs). Snippets are masked.
//
// Usage: node audit-map.mjs [project-dir] [--max-hotspots N] [--pretty]
// Output: one JSON object on stdout (or a short human-readable summary with --pretty).

import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'

const SKIP_DIRS = new Set(['node_modules', '.git', '.next', '.nuxt', '.svelte-kit', '.turbo', '.vercel', '.netlify', '.output', 'dist', 'build', 'out', 'coverage', 'vendor', 'venv', '.venv', '__pycache__', '.cache', 'target', '.gradle', 'Pods', '.dart_tool', '.idea', '.vscode'])
const SKIP_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'poetry.lock', 'Pipfile.lock', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'go.sum'])
const CODE_EXT = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|rb|php|go|java|kt|cs|rs|sql|rules)$/i
const MAX_FILE_BYTES = 600_000
const MAX_FILES = 20_000

const args = process.argv.slice(2)
const root = path.resolve(args.find((a) => !a.startsWith('--') && !/^\d+$/.test(a)) || '.')
const maxIdx = args.indexOf('--max-hotspots')
const MAX_HOTSPOTS = maxIdx >= 0 ? Math.max(10, Number(args[maxIdx + 1]) || 150) : 150
const PER_CATEGORY = 25

const rel = (p) => path.relative(root, p).split(path.sep).join('/')
function git(a) {
  try { return execFileSync('git', a, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 }) } catch { return null }
}

// ---------- files ----------
let list = []
if (git(['rev-parse', '--is-inside-work-tree'])?.trim() === 'true') {
  list = (git(['ls-files', '-z', '--cached', '--others', '--exclude-standard']) || '').split('\0').filter(Boolean)
}
if (!list.length) {
  ;(function walk(dir, depth) {
    if (depth > 12 || list.length > MAX_FILES) return
    let es = []
    try { es = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
    for (const e of es) {
      if (e.isSymbolicLink()) continue
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), depth + 1) } else list.push(rel(path.join(dir, e.name)))
    }
  })(root, 0)
}
const files = [...new Set(list)].filter((f) => !f.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d)) && !SKIP_FILES.has(path.basename(f)) && !/\.min\.(js|css)$|\.map$/.test(f)).slice(0, MAX_FILES)
const cache = new Map()
function read(f) {
  if (cache.has(f)) return cache.get(f)
  let t = null
  try {
    const abs = path.join(root, f); const st = fs.statSync(abs)
    if (st.isFile() && st.size <= MAX_FILE_BYTES) { const b = fs.readFileSync(abs); if (!b.includes(0)) t = b.toString('utf8') }
  } catch { /* unreadable */ }
  cache.set(f, t); return t
}
const exists = (f) => files.includes(f) || fs.existsSync(path.join(root, f))
const codeFiles = files.filter((f) => CODE_EXT.test(f) || /(^|\/)(firestore|storage)\.rules$|(^|\/)database\.rules\.json$/.test(f))
const isTest = (f) => /(^|\/)(tests?|__tests__|spec|e2e|cypress|playwright|fixtures?|mocks?|stories|\.storybook|examples?|docs?)\//.test(f) || /\.(test|spec|stories)\.[jt]sx?$/.test(f) || /(^|\/)test_[^/]+\.py$/.test(f)

// ---------- masking ----------
const mask = (s) => s.replace(/[A-Za-z0-9_\-+/=]{24,}/g, (t) => t.slice(0, 4) + '…' + t.slice(-2)).replace(/(["'])(?:sk|rk|pk)_(?:live|test)_[^"']+\1/g, '"[key]"').trim().slice(0, 140)

// ---------- stack ----------
let pkg = {}
try { pkg = JSON.parse(read('package.json') || '{}') } catch { /* ignore */ }
const depNames = new Set([...Object.keys(pkg.dependencies || {}), ...Object.keys(pkg.devDependencies || {})])
const pyText = files.filter((f) => /(^|\/)(requirements[^/]*\.txt|pyproject\.toml|Pipfile)$/.test(f)).map((f) => read(f) || '').join('\n').toLowerCase()
const hasDep = (...names) => names.some((n) => depNames.has(n) || [...depNames].some((d) => n.endsWith('/') && d.startsWith(n)) || (pyText && new RegExp('(^|[\\s"\'])' + n.replace(/[/.]/g, '\\$&') + '([\\s=<>~"\'\\[]|$)', 'm').test(pyText)))
const pick = (pairs) => pairs.filter(([, test]) => test()).map(([n]) => n)
const stack = {
  framework: pick([
    ['next', () => hasDep('next')], ['vite', () => hasDep('vite')], ['react-native/expo', () => hasDep('expo', 'react-native')], ['sveltekit', () => hasDep('@sveltejs/kit')],
    ['nuxt', () => hasDep('nuxt')], ['remix', () => hasDep('@remix-run/node', '@remix-run/react')], ['astro', () => hasDep('astro')], ['express', () => hasDep('express')],
    ['fastify', () => hasDep('fastify')], ['hono', () => hasDep('hono')], ['fastapi', () => hasDep('fastapi')], ['flask', () => hasDep('flask')], ['django', () => hasDep('django') || files.some((f) => /(^|\/)manage\.py$/.test(f))],
  ]),
  auth: pick([
    ['supabase-auth', () => hasDep('@supabase/ssr', '@supabase/auth-helpers-nextjs', '@supabase/supabase-js', 'supabase')], ['clerk', () => hasDep('@clerk/nextjs', '@clerk/clerk-react', '@clerk/')],
    ['next-auth/auth.js', () => hasDep('next-auth', '@auth/core')], ['firebase-auth', () => hasDep('firebase', 'firebase-admin')], ['auth0', () => hasDep('@auth0/nextjs-auth0', 'auth0')],
    ['lucia', () => hasDep('lucia')], ['better-auth', () => hasDep('better-auth')], ['passport', () => hasDep('passport')], ['custom-jwt', () => hasDep('jsonwebtoken', 'jose', 'pyjwt')],
  ]),
  database: pick([
    ['supabase', () => hasDep('@supabase/supabase-js') || files.some((f) => f.startsWith('supabase/'))], ['prisma', () => hasDep('@prisma/client', 'prisma')], ['drizzle', () => hasDep('drizzle-orm')],
    ['mongodb/mongoose', () => hasDep('mongoose', 'mongodb', 'pymongo')], ['firestore', () => hasDep('firebase', 'firebase-admin') || files.some((f) => /firestore\.rules$/.test(f))], ['postgres', () => hasDep('pg', 'postgres', 'psycopg2', 'psycopg', 'asyncpg')],
    ['sqlalchemy', () => hasDep('sqlalchemy')], ['mysql', () => hasDep('mysql', 'mysql2', 'pymysql')], ['redis', () => hasDep('redis', 'ioredis', '@upstash/redis')], ['sqlite', () => hasDep('better-sqlite3', 'sqlite3')],
  ]),
  hosting: pick([
    ['vercel', () => exists('vercel.json') || exists('.vercel')], ['netlify', () => exists('netlify.toml')], ['render', () => exists('render.yaml')], ['fly.io', () => exists('fly.toml')],
    ['docker', () => exists('Dockerfile')], ['railway', () => exists('railway.json') || exists('railway.toml')], ['firebase-hosting', () => exists('firebase.json')], ['cloudflare', () => exists('wrangler.toml') || exists('wrangler.json')],
  ]),
  payments: pick([['stripe', () => hasDep('stripe', '@stripe/stripe-js')], ['paypal', () => hasDep('@paypal/checkout-server-sdk', '@paypal/paypal-js')], ['lemonsqueezy', () => hasDep('@lemonsqueezy/lemonsqueezy.js')]]),
  ai: pick([['openai', () => hasDep('openai')], ['anthropic', () => hasDep('@anthropic-ai/sdk', 'anthropic')], ['vercel-ai-sdk', () => hasDep('ai', '@ai-sdk/')], ['google-genai', () => hasDep('@google/generative-ai', '@google/genai', 'google-generativeai')], ['langchain', () => hasDep('langchain', '@langchain/')], ['groq', () => hasDep('groq-sdk', 'groq')]]),
  uploads: pick([['multer', () => hasDep('multer')], ['busboy/formidable', () => hasDep('busboy', 'formidable')], ['uploadthing', () => hasDep('uploadthing')]]),
  rateLimitLibs: pick([['@upstash/ratelimit', () => hasDep('@upstash/ratelimit')], ['express-rate-limit', () => hasDep('express-rate-limit')], ['rate-limiter-flexible', () => hasDep('rate-limiter-flexible')], ['slowapi', () => hasDep('slowapi')], ['arcjet', () => hasDep('@arcjet/next', '@arcjet/node')]]),
}

// ---------- signals ----------
const AUTH = /\b(getServerSession|getSession|getUser\(|auth\(\)|currentUser|requireAuth|requireUser|withAuth|authenticate|verifyToken|verifyIdToken|jwt\.verify|jwtVerify|supabase\.auth\.getUser|createRouteHandlerClient|createServerClient|createServerComponentClient|getToken\(|clerkClient|isAuthenticated|get_current_user|login_required|jwt_required|passport\.authenticate|checkAuth|session\??\.user|req\.user|ctx\.auth|auth\.getUser|getAuth\(|protect\(|ensureAuth|requireSession|assertUser|currentSession|useSession|CRON_SECRET|x-api-key)\b|\bget(?:Session|CurrentUser|AuthUser|Viewer|Principal|Actor|Account|User)\w*\s*\(|\bheaders\.get\(\s*['"]authorization['"]|\b(?:require|assert|ensure|verify|check|authori[sz]e|authenticate|with|resolve|load)[A-Za-z_]*(?:Auth|User|Session|Admin|Member|Owner|Token|Bearer|ApiKey|Permission|Access|Principal|Actor|Viewer)[A-Za-z_]*\s*[(<]/
const OWNERSHIP = /\b(user_id|userId|owner_id|ownerId|created_by|createdBy|auth\.uid|session\??\.user\??\.id|user\??\.id|\.eq\(\s*['"]user_id['"]|account_id|tenant|org_id|orgId|team_id|teamId)\b/
const RATELIMIT = /\b(ratelimit|Ratelimit|rateLimit|rate_limit|rateLimiter|limiter|throttle|slowapi|arcjet|checkRateLimit|rl\.limit|RateLimiterMemory|RateLimiterRedis)\b/
const USER_INPUT = /\b(req\.json\(\)|request\.json\(\)|req\.body|request\.body|searchParams|req\.query|request\.nextUrl|req\.params|\(\s*\{\s*params\s*\}|params\.\w+|formData\(\)|request\.args|request\.form|request\.get_json|Body\(|Query\(|Path\()/
const DB = /(\.from\(\s*['"`]|\bprisma\.|\bdb\.|\.query\(|\.execute\(|mongoose|\.find(One|ById)?\(|\.insert\(|\.update\(|\.delete\(|\.upsert\(|\.collection\(|\.doc\(|\bsql`|\bsession\.(add|query|execute)\()/
const SENSITIVE_PATH = /(admin|debug|seed|internal|backdoor|migrate|export|billing|payment|invoice|account|profile|settings|delete|users?|orders?|team|org|member|invite|api-?keys?|secrets?|tokens?)/i
const PUBLIC_PATH = /(webhook|health|status|ping|og\b|opengraph|sitemap|robots|public|callback|login|signin|sign-in|signup|sign-up|register|logout|csrf|well-known|nextauth|otp|magic|forgot|reset|verify|send-code|subscribe|newsletter)/i
const NOT_A_TARGET = /(webhook|health|status|ping|og\b|opengraph|sitemap|robots|callback|logout|csrf|well-known)/i

// ---------- file classification ----------
function classify(f, text) {
  const out = { route: null, kind: null, routePath: null }
  let m
  if ((m = f.match(/(?:^|\/)app\/(.*)\/route\.[cm]?[jt]sx?$/)) || (m = f.match(/(?:^|\/)app\/route\.[cm]?[jt]sx?$/))) { out.kind = 'next-route'; out.routePath = '/' + (m[1] || '').replace(/\([^)]*\)\/?/g, '') }
  else if ((m = f.match(/(?:^|\/)(?:src\/)?pages\/api\/(.*)\.[cm]?[jt]sx?$/))) { out.kind = 'pages-api'; out.routePath = '/api/' + m[1] }
  else if ((m = f.match(/(?:^|\/)(?:api|netlify\/functions|functions)\/(.*)\.[cm]?[jt]sx?$/)) && !/^(src|lib|components)\//.test(f)) { out.kind = 'serverless-function'; out.routePath = '/' + m[0].replace(/\.[cm]?[jt]sx?$/, '') }
  else if ((m = f.match(/(?:^|\/)supabase\/functions\/([^/]+)\//))) { out.kind = 'supabase-edge-function'; out.routePath = '/functions/' + m[1] }
  else if (/^\s*(['"])use server\1/m.test(text.slice(0, 600))) { out.kind = 'server-action'; out.routePath = f }
  else if (/@(app|router|api)\.(get|post|put|patch|delete)\(/.test(text)) { out.kind = 'fastapi-routes'; out.routePath = f }
  else if (/\b\w*(?:app|router|routes|server)\w*\.(get|post|put|patch|delete|all)\(\s*['"`]\//i.test(text)) { out.kind = 'express-routes'; out.routePath = f }
  else if (/@\w+\.route\(/.test(text) && /flask/i.test(text)) { out.kind = 'flask-routes'; out.routePath = f }
  out.route = Boolean(out.kind)
  return out
}
const methodsOf = (text) => [...new Set([...text.matchAll(/export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS)\b/g)].map((m) => m[1]).concat([...text.matchAll(/\b\w*(?:app|router|routes)\w*\.(get|post|put|patch|delete)\(/gi)].map((m) => m[1].toUpperCase())).concat([...text.matchAll(/@(?:app|router|api)\.(get|post|put|patch|delete)\(/g)].map((m) => m[1].toUpperCase())))]
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length
const isClientFile = (f, t) => /^\s*(['"])use client\1/m.test(t.slice(0, 400)) || (/(^|\/)(public|static)\//.test(f)) || (/(^|\/)(components?|hooks?|client|islands)\//.test(f) && !/(^|\/)(api|server)\//.test(f)) || /\.(vue|svelte)$/.test(f)

// ---------- middleware ----------
const middlewareFile = files.find((f) => /^(src\/|apps\/[^/]+\/(src\/)?)?(middleware|proxy)\.[cm]?[jt]s$/.test(f))
let mwText = middlewareFile ? read(middlewareFile) || '' : ''
if (middlewareFile) {
  // follow local imports one level (middleware often just calls a helper such as updateSession)
  for (const m of mwText.matchAll(/from\s+['"](?:@\/|~\/|\.{1,2}\/)([^'"]+)['"]/g)) {
    const tail = m[1].replace(/^\.?\//, '')
    const hit = files.find((f) => new RegExp('(^|/)' + tail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\.[cm]?[jt]sx?$').test(f))
    if (hit) mwText += '\n' + (read(hit) || '')
  }
}
const middleware = middlewareFile ? {
  file: middlewareFile, mentionsAuth: AUTH.test(mwText) || /clerkMiddleware|authMiddleware|updateSession|withAuth|getToken/.test(mwText),
  mentionsRateLimit: RATELIMIT.test(mwText), matcher: (mwText.match(/matcher\s*:\s*(\[[^\]]*\]|['"`][^'"`]*['"`])/) || [])[1]?.replace(/\s+/g, ' ').slice(0, 160) || null,
} : null

// ---------- category catalogue ----------
const CAT = {
  'missing-authz': 'Read the handler. Does anything verify who is calling and that they may do this? Check middleware coverage for this path.',
  'idor': 'A user-supplied id reaches a data query. Is the row checked against the logged-in user (owner, tenant, RLS)? Try a different user\'s id mentally.',
  'injection-sql': 'Is user input concatenated into SQL? Parameterize it.',
  'injection-nosql': 'Is request data passed straight into a query object ($where, operators)?',
  'injection-command': 'Does user input reach a shell, eval or a dynamic function?',
  'ssrf': 'Does the server fetch a URL that a user controls? Is there an allow-list, a scheme check and a block on private/metadata addresses?',
  'xss': 'Is untrusted content rendered as HTML? Is it sanitized (DOMPurify, a safe markdown pipeline)?',
  'open-redirect': 'Is the redirect target taken from the request without an allow-list or "must start with /" check?',
  'file-upload': 'Are type, size and name checked, is the file stored outside the web root or in a private bucket, and is the owner enforced?',
  'missing-rate-limit': 'Can this endpoint be called without limit (password guessing, OTP brute force, email/SMS spam, AI cost)?',
  'webhook-unverified': 'Is the sender\'s signature verified against the RAW body before the event is trusted?',
  'cookie-session': 'Are session cookies HttpOnly, Secure and SameSite? Are tokens verified (algorithm pinned), expiring, and kept out of localStorage?',
  'mass-assignment': 'Is the whole request body written to the database? A user could set role, price, owner or is_admin.',
  'path-traversal': 'Can user input choose a file path (../)? Is it resolved and checked against a base directory?',
  'firebase-rules': 'Who can read/write under this rule? Is it scoped to the signed-in owner?',
  'supabase-service-role': 'Is this key used only in server code? Never in code shipped to the browser.',
  'llm-key-in-browser': 'A model API key or SDK runs in the browser. Move the call behind your server.',
  'llm-no-limits': 'No output-token cap and/or no auth or rate limit before a paid model call. One user can run up the bill.',
  'llm-tool-injection': 'User or fetched content reaches a model that can call tools. Could injected text make it run a dangerous tool, or leak data? Are tool arguments validated and scoped?',
  'prompt-injection-concat': 'User input is concatenated into a system prompt. Keep instructions and data separate.',
  'weak-auth-crypto': 'Weak hashing, guessable tokens, or direct password comparison.',
  'unsafe-deserialization': 'Untrusted data is deserialized with an unsafe loader.',
}
const hot = []
const counts = {}
function add(category, file, line, snippet, extra = {}) {
  counts[category] = (counts[category] || 0) + 1
  if ((counts[category] > PER_CATEGORY)) return
  hot.push({ category, file, line, snippet: mask(snippet || ''), check: CAT[category], ...extra })
}
const lines = (t) => t.split('\n')

// ---------- scan ----------
const routes = []
const sqlTablesUsed = new Set()
const serviceRoleFiles = []
const fileWeight = new Map()
const bump = (f, n, why) => { const e = fileWeight.get(f) || { score: 0, why: [] }; e.score += n; if (why && !e.why.includes(why)) e.why.push(why); fileWeight.set(f, e) }

function localImports(f, text) {
  const out = []
  for (const m of text.matchAll(/(?:from|import|require\()\s*['"]((?:@\/|~\/|\.{1,2}\/|src\/)[^'"]+)['"]/g)) {
    let spec = m[1]
    let cands = []
    if (spec.startsWith('.')) { const base = path.posix.normalize(path.posix.join(path.posix.dirname(f), spec)); cands = [base] }
    else { const tail = spec.replace(/^(@\/|~\/|src\/)/, ''); cands = [tail, 'src/' + tail] }
    for (const c of cands) {
      const hit = files.find((x) => x === c || new RegExp('^(?:.*/)?' + c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?:/index)?\\.[cm]?[jt]sx?$').test(x))
      if (hit && hit !== f && !out.includes(hit)) { out.push(hit); break }
    }
  }
  return out.slice(0, 8)
}
function withImports(f, text) {
  let t = text
  for (const g of localImports(f, text)) { const x = read(g); if (x && !x.split('\n').some((l) => l.length > 3000)) t += '\n' + x.slice(0, 120_000) }
  return t
}

for (const f of codeFiles) {
  if (isTest(f)) continue
  const text = read(f)
  if (!text) continue
  const ls = lines(text)
  if (ls.some((l) => l.length > 3000)) continue // minified / bundled output, not source
  const cls = classify(f, text)
  const client = isClientFile(f, text)
  const routeLike = cls.route
  const ctx = routeLike || cls.kind === 'server-action' ? withImports(f, text) : text // follow local imports one level: routes often delegate to a lib handler
  const hasAuth = AUTH.test(ctx)
  const hasOwner = OWNERSHIP.test(ctx)
  const hasRL = RATELIMIT.test(ctx)
  const hasInput = USER_INPUT.test(ctx)
  const hasDb = DB.test(ctx)
  const pathLike = (cls.routePath || f).toLowerCase()

  const handlerIdx = text.search(/export\s+(async\s+)?(function|const)\s+(GET|POST|PUT|PATCH|DELETE)|\b\w*(?:app|router|routes)\w*\.(get|post|put|patch|delete)\(|@(app|router|api)\.(get|post|put|patch|delete)\(|export\s+default\s+(async\s+)?function|use server/i)
  const handlerLine = lineOf(text, Math.max(0, handlerIdx))
  // route inventory + missing authz
  if (routeLike) {
    const methods = methodsOf(text)
    const mutating = methods.some((m) => m !== 'GET' && m !== 'OPTIONS') || /\.(insert|update|delete|upsert|create|destroy|remove)\(/.test(ctx)
    const publicIntent = PUBLIC_PATH.test(pathLike)
    const sensitive = SENSITIVE_PATH.test(pathLike)
    const entry = { file: f, kind: cls.kind, path: cls.routePath, methods, authCheck: hasAuth, userInput: hasInput, touchesData: hasDb, ownershipCheck: hasOwner, rateLimitInFile: hasRL, publicByName: publicIntent }
    routes.push(entry)
    const mwCovers = Boolean(middleware?.mentionsAuth) && !(middleware?.matcher && /\(\?!\s*api\b|\(\?!\s*[^)]*\bapi\//.test(middleware.matcher) && /^\/api|\/api\//.test(entry.path || ''))
    if (!hasAuth && !publicIntent && (mutating || hasDb || sensitive)) {
      add('missing-authz', f, handlerLine, ls[handlerLine - 1], {
        confidence: mwCovers ? 'medium' : 'high',
        note: [sensitive ? 'sensitive path name' : null, mutating ? 'changes data' : null, middleware ? (mwCovers ? 'middleware mentions auth: confirm it covers this path' : middleware.mentionsAuth ? 'middleware auth does not cover /api paths (matcher excludes them)' : 'middleware does not mention auth') : 'no middleware found', 'checked this file and the local files it imports'].filter(Boolean).join('; '),
      })
      bump(f, 6, 'no auth check found')
    }
    if (routeLike && /\b(admin|debug|seed|internal|backdoor)\b/.test(pathLike) && !hasAuth) bump(f, 3, 'privileged-looking path')
  }

  // IDOR
  if ((routeLike || cls.kind === 'server-action') && hasDb && !hasOwner) {
    const idUse = /(params\.\w*[iI]d\b|params\.id\b|searchParams\.get\(\s*['"][\w-]*id['"]\s*\)|body\.\w*[iI]d\b|req\.query\.\w*[iI]d\b|\{\s*id\s*\}\s*=\s*(await\s+)?(params|body|req\.query)|(await\s+\w+\.json\(\))\.\w*[iI]d\b|request\.args\.get\(\s*['"][\w-]*id['"]|path_params|\bid:\s*int\b|item_id|user_id:\s*(int|str))/
    ls.forEach((l, i) => {
      if (idUse.test(l)) {
        const next = ls.slice(i, i + 12).join('\n')
        if (/(\.eq\(|where\s*:|findUnique|findById|findOne|WHERE|\.doc\(|\.delete\(|\.update\(|\.get\(|filter\(|select\()/i.test(next)) {
          add('idor', f, i + 1, l, { confidence: 'medium', note: 'no ownership/tenant check found anywhere in this file' })
          bump(f, 4, 'id from request reaches a query')
        }
      }
    })
  }

  // injection
  const execAliases = ['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync']
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:util\.)?promisify\(\s*(?:child_process\.)?(exec|execFile)\s*\)/g)) execAliases.push(m[1])
  const execCall = new RegExp('(?<![.\\w$])(' + execAliases.join('|') + ')\\(\\s*(`[^`]*\\$\\{|[\'"][^\'"]*[\'"]\\s*\\+|[A-Za-z_]\\w*\\s*[,)])')
  ls.forEach((l, i) => {
    if (/\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw\(|\.raw\(\s*[`'"][^`'"]*(\$\{|['"]\s*\+)|(query|execute)\(\s*`[^`]*\$\{|(query|execute)\(\s*['"][^'"]*['"]\s*\+|execute\(\s*f['"]|f['"](SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{|\.(where|orderBy|having)\(\s*`[^`]*\$\{|["']\s*(SELECT|DELETE|UPDATE)\b[^"']*["']\s*%\s*|\.query\(\s*"[^"]*"\s*\+/i.test(l)) {
      add('injection-sql', f, i + 1, l, { confidence: 'high' }); bump(f, 5, 'SQL built from strings')
    }
    if (/\$where\s*:|\.(find|findOne|updateOne|deleteOne|deleteMany|updateMany)\(\s*(req|request)\.(body|query)\b|\.(find|findOne)\(\s*\{\s*\.\.\.\s*(req\.body|body|req\.query)/.test(l)) {
      add('injection-nosql', f, i + 1, l, { confidence: 'medium' }); bump(f, 4, 'request data in a query object')
    }
    const em = l.match(execCall)
    if (em && /child_process/.test(text)) {
      const noShell = /^(spawn|spawnSync|execFile|execFileSync)$/.test(em[1]) && !/shell\s*:\s*true/.test(ls.slice(i, i + 6).join(' '))
      add('injection-command', f, i + 1, l, { confidence: noShell ? 'low' : 'medium', note: noShell ? 'no shell, arguments are separate: check whether the user can choose which program runs or inject options' : 'command string is built from variables' }); bump(f, noShell ? 2 : 5, 'shell command from variables')
    } else if (/\bos\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\beval\(\s*[^'")\s]|\bnew Function\(\s*[^'")\s]|(?<![.\w$])exec\(\s*[^'")\s][^)]*\)\s*$/.test(l) && !/^\s*(\/\/|#|\*)/.test(l)) {
      add('injection-command', f, i + 1, l, { confidence: 'medium' }); bump(f, 5, 'eval/shell from variables')
    }
    if (/\bpickle\.loads?\(|\byaml\.load\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe))|\bunserialize\(|\bmarshal\.loads\(/.test(l)) { add('unsafe-deserialization', f, i + 1, l, { confidence: 'medium' }); bump(f, 3, 'unsafe deserialization') }
  })

  // SSRF
  if (hasInput || routeLike || cls.kind === 'server-action') {
    ls.forEach((l, i) => {
      const m = l.match(/\b(fetch|axios(?:\.\w+)?|got(?:\.\w+)?|request|http\.get|https\.get|requests\.(?:get|post|put|request)|httpx\.\w+|urllib\.request\.urlopen|aiohttp\.\w+|ky(?:\.\w+)?)\(\s*([^,)\n]*)/)
      if (!m) return
      const arg = m[2].trim()
      const constant = /^(['"`])https?:\/\/[^$'"`]*\1$/.test(arg) || /^(process\.env\.\w+|env\.\w+|os\.environ(\.get)?\(?\[?['"]?\w+['"]?\]?\)?|config\.\w+|BASE_URL|API_URL)\b/.test(arg)
      if (constant || arg === '' || /^\{/.test(arg)) return
      if (/^(['"`])\//.test(arg)) return // same-origin relative path
      if (/^`(https?:\/\/[^`$]*)?\$\{(process\.env|env\.|BASE|API|SUPABASE|baseUrl|apiUrl|[A-Z][A-Z0-9_]{2,}\b)/.test(arg)) return
      const userish = /(url|uri|href|link|target|endpoint|src|image|webhook|callback|host|domain|site|query|body|req|params|input)/i.test(arg) || /\$\{/.test(arg)
      const guarded = /(isPublicHttpUrl|isPublicUrl|isSafeUrl|isPrivate|isInternal|allowlist|allowList|allowedHosts|allowed_hosts|ALLOWED_|blocklist|validateUrl|assertPublic|safeFetch|dns\.lookup|net\.isIP|ipaddr|ssrf)/i.test(text)
      if (userish) { add('ssrf', f, i + 1, l, { confidence: guarded ? 'low' : hasInput ? 'medium' : 'low', note: guarded ? 'a URL check is referenced in this file: confirm it covers private addresses, redirects and DNS rebinding' : hasInput ? 'file also reads request input' : 'check where the value comes from' }); bump(f, guarded ? 1 : 4, 'server fetches a variable URL') }
    })
  }

  // XSS
  ls.forEach((l, i) => {
    if (/dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|\bv-html\b|\{@html\b|document\.write\(|insertAdjacentHTML\(|allowDangerousHtml|rehype-raw|bypassSecurityTrust|mark_safe\(|\|\s*safe\b|autoescape\s+off|render_template_string\(|html\s*:\s*true/.test(l) && !/^\s*(\/\/|#|\*)/.test(l)) {
      const sanitized = /DOMPurify|sanitize|sanitizeHtml|xss\(|rehype-sanitize|bleach|isomorphic-dompurify/i.test(text)
      const jsonld = /JSON\.stringify\(/.test(ls.slice(i, i + 3).join(' ')) && /ld\+json|structuredData|jsonLd/i.test(ls.slice(Math.max(0, i - 3), i + 3).join(' '))
      add('xss', f, i + 1, l, { confidence: sanitized || jsonld ? 'low' : 'medium', note: jsonld ? 'JSON-LD built with JSON.stringify: only a risk if it includes user-controlled text ("</script>" must be escaped)' : sanitized ? 'a sanitizer is referenced in this file: confirm it wraps this value' : 'no sanitizer referenced in this file' })
      bump(f, sanitized || jsonld ? 1 : 3, 'renders HTML')
    }
    if (/\b(marked(\.parse)?|markdown-it|showdown|snarkdown|markdown2?)\s*\(/.test(l) && !/DOMPurify|sanitize|rehype-sanitize|bleach/i.test(text)) { add('xss', f, i + 1, l, { confidence: 'medium', note: 'markdown rendered with no sanitizer in this file' }); bump(f, 3, 'markdown without sanitizer') }
  })

  // open redirect
  ls.forEach((l, i) => {
    if (/searchParams\.get\(\s*['"](next|redirect|redirect_to|redirectTo|redirect_uri|returnTo|return_to|returnUrl|callbackUrl|continue|url|dest|destination|to|goto)['"]\s*\)|req\.query\.(next|redirect|returnTo|url|to)\b|request\.args\.get\(\s*['"](next|redirect|url|to)['"]/.test(l)) {
      const win = ls.slice(i, i + 14).join('\n')
      if (/(redirect|NextResponse\.redirect|res\.redirect|Response\.redirect|window\.location|location\.(href|replace)|router\.push|HttpResponseRedirect)\s*[(=]/.test(win) || /redirect\(\s*\w/.test(win)) {
        const guarded = /startsWith\(\s*['"]\/(?!\/)|new URL\([^)]*\)\.origin|allowed(Origins|Hosts|Redirects)|ALLOWED|includes\(\s*new URL|isSafe|safeRedirect|safe[A-Z]\w*\(|sanitizeRedirect|sanitizeNext|url_has_allowed_host/i.test(win)
        add('open-redirect', f, i + 1, l, { confidence: guarded ? 'low' : 'medium', note: guarded ? 'a guard seems present: confirm it blocks // and absolute URLs' : 'no allow-list or relative-path check nearby' })
        bump(f, guarded ? 1 : 3, 'redirect target from request')
      }
    }
  })

  // uploads
  if (/formData\(\)|\bmulter\b|\bbusboy\b|\bformidable\b|req\.files|UploadFile|request\.files|storage\.from\([^)]*\)\.upload\(|uploadthing/i.test(text) && (routeLike || cls.kind === 'server-action' || /storage\.from/.test(text))) {
    if (/formData\(\)\s*[\s\S]{0,400}\.get\(\s*['"](file|upload|image|avatar|document|files?|photo|attachment)['"]|\bmulter\(|\bbusboy\b|\bformidable\b|req\.files|UploadFile|request\.files|storage\.from\([^)]*\)\.upload\(/i.test(text)) {
      const checks = /(\.type\b|mimetype|mime_type|content_type|contentType|\.size\b|maxFileSize|fileSize|limits\s*:|allowed|extension|\.ext\b|file_size|fileFilter|magic)/i.test(text)
      const idx = text.search(/formData\(\)|\bmulter\(|\bbusboy\b|\bformidable\b|req\.files|UploadFile|request\.files|storage\.from\([^)]*\)\.upload\(/i)
      add('file-upload', f, lineOf(text, idx), ls[lineOf(text, idx) - 1], { confidence: checks ? 'low' : 'medium', note: checks ? 'some type/size handling exists: confirm it is enforced server-side' : 'no type or size check found in this file' })
      bump(f, checks ? 1 : 3, 'file upload')
    }
  }

  // rate limits on sensitive endpoints
  if (routeLike) {
    const seg = (words) => new RegExp('(^|[/_-])(' + words + ')([/_.-]|$|\\[)').test(pathLike)
    const authish = seg('login|signin|sign-in|signup|sign-up|register|otp|verify|verification|reset|forgot|password|magic|magic-link|2fa|mfa|token|invite|send-code|resend|confirm')
    const aiish = seg('chat|completions?|generate|ai|openai|llm|gpt|claude|gemini|assistant|summarize|summarise|translate|embed|image-gen') || /(openai|anthropic|generateText|streamText|chat\.completions|messages\.create|generateContent)/i.test(text)
    const spamish = seg('send|email|sms|contact|notify|message|invite') || /(resend|sendgrid|nodemailer|twilio|postmark|mailgun)/i.test(text)
    if ((authish || aiish || spamish) && !hasRL && !middleware?.mentionsRateLimit && !NOT_A_TARGET.test(pathLike)) {
      add('missing-rate-limit', f, handlerLine, ls[handlerLine - 1], { confidence: stack.rateLimitLibs.length ? 'medium' : 'high', note: `${authish ? 'sign-in / code / reset endpoint' : aiish ? 'AI endpoint (costs money)' : 'sends email or SMS'}${stack.rateLimitLibs.length ? '; a limiter library is installed but not used here' : '; no limiter library installed'}` })
      bump(f, 3, 'no rate limit')
    }
  }

  // webhooks
  if (/webhook/.test(pathLike) || /stripe\.webhooks|Stripe-Signature|stripe-signature|x-hub-signature|event\.type\s*===|svix|X-Slack-Signature/i.test(text)) {
    if (routeLike || /stripe\.webhooks|Stripe-Signature/i.test(text)) {
      const verifies = /(constructEvent|constructEventAsync|webhooks\.verify|new Webhook\(|svix|timingSafeEqual|createHmac|verifySignature|verify_signature|x-hub-signature-256|compare_digest|hmac\.new|verifyRequestSignature|Webhook\.construct|verify-webhook-signature|verifyWebhook\w*|verify_webhook\w*|webhook_id|WEBHOOK_ID|transmission[_-]?sig)/i.test(text)
      if (!verifies) { add('webhook-unverified', f, handlerLine, ls[handlerLine - 1], { confidence: 'high', note: 'no signature check found' }); bump(f, 6, 'webhook without signature check') }
      else if (/constructEvent/.test(text) && /\.json\(\)/.test(text) && !/\.text\(\)|arrayBuffer|rawBody|raw\(|buffer/i.test(text)) { add('webhook-unverified', f, lineOf(text, text.indexOf('constructEvent')), ls[lineOf(text, text.indexOf('constructEvent')) - 1], { confidence: 'medium', note: 'signature is checked against a parsed body; it must be the raw text' }); bump(f, 3, 'webhook raw body') }
    }
  }

  // cookies / sessions / tokens
  ls.forEach((l, i) => {
    if (!/^\s*(\/\/|#|\*|\/\*)/.test(l) && !/(get|has)\(\s*['"`]set-cookie|\[\s*['"`]set-cookie/i.test(l) && /(cookies\(\)\s*\.set\(|cookieStore\.set\(|\b(jar|store|cookieJar|cookiesStore)\.set\(\s*['"`][^'"`]*(session|token|auth|jwt|sid)|\bres\.cookie\(|\bsetCookie\(|set_cookie\(|response\.set_cookie|Set-Cookie)/i.test(l)) {
      const win = ls.slice(Math.max(0, i - 2), i + 8).join('\n')
      const miss = [!/httpOnly|http_only|HttpOnly/i.test(win) && 'HttpOnly', !/secure\s*[:=]|Secure\b/i.test(win) && 'Secure', !/sameSite|samesite|SameSite/i.test(win) && 'SameSite'].filter(Boolean)
      if (miss.length && /(session|token|auth|jwt|sid|access|refresh|login)/i.test(win)) { add('cookie-session', f, i + 1, l, { confidence: 'medium', note: 'missing flags: ' + miss.join(', ') }); bump(f, 3, 'cookie flags') }
    }
    if (/document\.cookie\s*=\s*[^;]*(token|session|auth|jwt)/i.test(l)) { add('cookie-session', f, i + 1, l, { confidence: 'high', note: 'auth cookie set from JavaScript cannot be HttpOnly' }); bump(f, 3, 'cookie from JS') }
    if (/localStorage\.setItem\(\s*['"`][^'"`]*(token|jwt|session|auth|secret|api[_-]?key)/i.test(l)) { add('cookie-session', f, i + 1, l, { confidence: 'medium', note: 'tokens in localStorage can be stolen by any XSS' }); bump(f, 2, 'token in localStorage') }
    if (/jwt\.decode\(|jwtDecode\(|jwt_decode\(/.test(l) && /(server|api|route|middleware|auth)/i.test(f + text.slice(0, 200))) { add('cookie-session', f, i + 1, l, { confidence: 'medium', note: 'decoding a JWT does not verify it' }); bump(f, 3, 'jwt decoded not verified') }
    if (/jwt\.verify\([^)]*\)/.test(l) && !/algorithms/.test(ls.slice(i, i + 4).join('\n'))) { add('cookie-session', f, i + 1, l, { confidence: 'low', note: 'pin the allowed algorithms' }) }
    if (/algorithm\s*[:=]\s*['"]none['"]|algorithms\s*:\s*\[[^\]]*none/i.test(l)) { add('cookie-session', f, i + 1, l, { confidence: 'high', note: 'JWT algorithm none' }); bump(f, 4, 'jwt none') }
    if (/Math\.random\(\)|\brandom\.(randint|random|choice)\(/.test(l) && /(token|otp|code|secret|password|session|reset|nonce|api[_-]?key|invite|verif)/i.test(ls.slice(Math.max(0, i - 3), i + 1).join(' ') + ' ' + path.basename(f))) { add('weak-auth-crypto', f, i + 1, l, { confidence: 'medium', note: 'Math.random / random is not cryptographically secure' }); bump(f, 3, 'weak randomness') }
    if (/createHash\(\s*['"](md5|sha1)['"]\)[^;\n]*pass|hashlib\.(md5|sha1)\([^)]*pass|(password|passwd)\s*(===|==|!==|!=)\s*[\w.]*(password|passwd)/i.test(l) && !/bcrypt|argon|scrypt/i.test(l)) { add('weak-auth-crypto', f, i + 1, l, { confidence: 'medium' }); bump(f, 3, 'weak password handling') }
  })

  // mass assignment
  if (routeLike || cls.kind === 'server-action') {
    ls.forEach((l, i) => {
      if (/\.(insert|update|upsert|create|createMany|updateOne|updateMany|findOneAndUpdate|set|merge)\(\s*(await\s+\w+\.json\(\)|req\.body|request\.body|body|data|payload|input)\s*[,)]|\bdata\s*:\s*(req\.body|body|await\s+\w+\.json\(\))\b|\.\.\.\s*(req\.body|body|await\s+\w+\.json\(\))\b|\.update\(\s*\{\s*\.\.\.\s*body/.test(l)) {
        add('mass-assignment', f, i + 1, l, { confidence: 'medium' }); bump(f, 3, 'whole body written to DB')
      }
    })
  }

  // path traversal
  if (hasInput) {
    ls.forEach((l, i) => {
      if (/\b(readFile|readFileSync|createReadStream|sendFile|unlink|unlinkSync|writeFile|writeFileSync|rm|rmSync|open)\(\s*[^\n]*\b(req|params|query|body|filename|fileName|file_name|filepath|fileId)\b/.test(l) && !/path\.basename\(|secure_filename|resolve\([^)]*\)\.startsWith|realpath/.test(ls.slice(Math.max(0, i - 3), i + 3).join('\n'))) {
        add('path-traversal', f, i + 1, l, { confidence: 'medium' }); bump(f, 4, 'file path from input')
      }
    })
  }

  // Supabase specifics
  for (const m of text.matchAll(/\.from\(\s*['"`]([A-Za-z_][\w]*)['"`]\s*\)/g)) sqlTablesUsed.add(m[1].toLowerCase())
  if (!/\.sql$/i.test(f) && /SUPABASE_SERVICE_ROLE|SERVICE_ROLE_KEY|\.auth\.admin\.|serviceRoleKey|createServiceClient|createAdminClient/.test(text)) {
    serviceRoleFiles.push({ file: f, client })
    if (client || (routeLike && !hasAuth && !PUBLIC_PATH.test(pathLike) || routeLike && /webhook/.test(pathLike) && !/(constructEvent|verify|signature|hmac)/i.test(text))) {
      const li = lineOf(text, text.search(/SUPABASE_SERVICE_ROLE|SERVICE_ROLE_KEY|\.auth\.admin\.|serviceRoleKey|createServiceClient|createAdminClient/))
      add('supabase-service-role', f, li, ls[li - 1], { confidence: 'high', note: client ? 'this looks like browser-side code: the key bypasses RLS and would be public' : 'a route uses the RLS-bypassing key with no check of who is calling' })
    }
    bump(f, client ? 6 : 1, 'uses service_role')
  }

  // LLM
  const llmSdk = /(from\s+['"](openai|@anthropic-ai\/sdk|ai|@ai-sdk\/[\w-]+|@google\/generative-ai|@google\/genai|groq-sdk|langchain|@langchain\/[\w-]+)['"]|require\(['"](openai|@anthropic-ai\/sdk)['"]\)|import\s+(openai|anthropic)\b|chat\.completions\.create|messages\.create\(|generateText\(|streamText\(|generateObject\(|generateContent\()/.test(text)
  if (llmSdk || /(OPENAI|ANTHROPIC|GEMINI|GROQ|AI)_?(API_?)?KEY/.test(text) && client) {
    if (client && (/dangerouslyAllowBrowser|NEXT_PUBLIC_[A-Z_]*(OPENAI|ANTHROPIC|GEMINI|GROQ|AI)[A-Z_]*KEY|VITE_[A-Z_]*(OPENAI|ANTHROPIC|GEMINI|GROQ)[A-Z_]*KEY|EXPO_PUBLIC_[A-Z_]*(OPENAI|ANTHROPIC|GEMINI|GROQ)[A-Z_]*KEY|api\.openai\.com|api\.anthropic\.com/.test(text) || llmSdk)) {
      const idx = text.search(/dangerouslyAllowBrowser|NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|api\.openai\.com|api\.anthropic\.com|from\s+['"](openai|@anthropic-ai)/)
      add('llm-key-in-browser', f, lineOf(text, Math.max(0, idx)), ls[lineOf(text, Math.max(0, idx)) - 1], { confidence: 'high' }); bump(f, 6, 'model key/SDK in browser code')
    }
    if (llmSdk && !client) {
      const capped = /(max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxCompletionTokens|maxSteps|maxDuration)/.test(text)
      const idx = text.search(/chat\.completions\.create|messages\.create\(|generateText\(|streamText\(|generateObject\(|generateContent\(/)
      if ((!capped || (!hasAuth && routeLike) || (!hasRL && routeLike && !middleware?.mentionsRateLimit)) && idx >= 0) {
        const why = [!capped && 'no output-token cap', routeLike && !hasAuth && 'no auth check in this file', routeLike && !hasRL && !middleware?.mentionsRateLimit && 'no rate limit'].filter(Boolean)
        if (why.length) { add('llm-no-limits', f, lineOf(text, idx), ls[lineOf(text, idx) - 1], { confidence: why.length >= 2 ? 'high' : 'medium', note: why.join('; ') }); bump(f, why.length + 1, 'paid model call without limits') }
      }
      const toolsUsed = /(tools\s*:\s*[\[{]|functions\s*:\s*\[|tool_choice|tool_use|bindTools|createTool\(|\btool\(\{|maxSteps)/.test(text)
      if (toolsUsed && (hasInput || routeLike)) {
        const sinks = /(\bexec\(|execSync|\beval\(|\.rpc\(|\.query\(|\.insert\(|\.update\(|\.delete\(|\bfetch\(|writeFile|\bsql`|prisma\.|\.from\()/.test(text)
        const idx2 = text.search(/tools\s*:\s*[\[{]|functions\s*:\s*\[|tool_choice|bindTools|createTool\(|\btool\(\{/)
        add('llm-tool-injection', f, lineOf(text, Math.max(0, idx2)), ls[lineOf(text, Math.max(0, idx2)) - 1], { confidence: sinks ? 'medium' : 'low', note: sinks ? 'tools in this file can reach data, network or shell' : 'tools defined here; check what the tool implementations can do' }); bump(f, 4, 'LLM with tools and user input')
      }
      ls.forEach((l, i) => {
        const sys = /(role\s*:\s*['"]system['"]|\bsystem\s*:|system_prompt|systemPrompt\s*=)/.test(l) || /role\s*:\s*['"]system['"]/.test(ls.slice(Math.max(0, i - 1), i + 1).join(' '))
        if (!sys) return
        const interp = [...l.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1].trim()).filter((v) => !/^[A-Z][A-Z0-9_]+$/.test(v) && !/^new Date|toISOString|process\.env|APP_NAME|BRAND/.test(v))
        if (interp.length || /['"`]\s*\+\s*[\w.]*(req|body|input|message|query|user|prompt|persona|name)\w*/i.test(l) || /f['"][^'"]*\{[^}]*\}[^'"]*['"]/.test(l)) {
          add('prompt-injection-concat', f, i + 1, l, { confidence: 'medium', note: 'a variable is interpolated into a system prompt: confirm it can never be user-controlled' }); bump(f, 3, 'variable in system prompt')
        }
      })
    }
  }

  // Firebase / Supabase rules files
  if (/(^|\/)(firestore|storage)\.rules$|\.rules$/.test(f) || /(^|\/)database\.rules\.json$/.test(f)) {
    ls.forEach((l, i) => {
      if (/allow\s+[^:;]*:\s*if\s+true\b|"\.(read|write)"\s*:\s*(true|"true")/.test(l)) { add('firebase-rules', f, i + 1, l, { confidence: 'high', note: 'open to everyone, signed in or not' }); bump(f, 6, 'open Firebase rule') }
      else if (/allow\s+[^:;]*:\s*if\s+request\.auth\s*!=\s*null\s*;/.test(l)) { add('firebase-rules', f, i + 1, l, { confidence: 'medium', note: 'any signed-in user, not just the owner' }); bump(f, 3, 'Firebase rule: any signed-in user') }
    })
  }
}

// ---------- supabase tables cross-reference ----------
const created = new Map(); const rlsOn = new Set()
for (const f of files.filter((x) => /\.sql$/i.test(x))) {
  const t = (read(f) || '').replace(/--[^\n]*/g, '')
  for (const m of t.matchAll(/create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:("?[A-Za-z_]\w*"?)\s*\.\s*)?"?([A-Za-z_]\w*)"?\s*\(/gi)) {
    if (m[1] && !/^"?public"?$/i.test(m[1])) continue
    created.set(m[2].toLowerCase(), f)
  }
  for (const m of t.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?public"?\.)?"?([A-Za-z_]\w*)"?\s+enable\s+row\s+level\s+security/gi)) rlsOn.add(m[1].toLowerCase())
}
const tables = {
  usedInCode: [...sqlTablesUsed].sort(),
  inMigrations: [...created.keys()].sort(),
  withoutRls: [...created.keys()].filter((t) => !rlsOn.has(t)).sort(),
  usedInCodeButNotInMigrations: [...sqlTablesUsed].filter((t) => !created.has(t)).sort(),
}

// ---------- rank files to read ----------
for (const f of files) {
  if (/(^|\/)(lib|utils|src)\/(supabase|auth|session|db|firebase|stripe|permissions|rbac)[^/]*\.[jt]sx?$/.test(f) || /(^|\/)(auth|session|permissions|rbac)\.[jt]s$/.test(f)) bump(f, 2, 'auth / data access helper')
  if (middlewareFile === f) bump(f, 3, 'request middleware')
  if (/(^|\/)supabase\/migrations\//.test(f) && tables.withoutRls.some((t) => (read(f) || '').toLowerCase().includes(t))) bump(f, 2, 'migration with tables lacking RLS')
}
const readFirst = [...fileWeight.entries()].sort((a, b) => b[1].score - a[1].score).slice(0, 40).map(([file, v]) => ({ file, score: v.score, why: v.why }))

// ---------- output ----------
const ORDER = { high: 0, medium: 1, low: 2 }
hot.sort((a, b) => (ORDER[a.confidence || 'medium'] - ORDER[b.confidence || 'medium']) || a.category.localeCompare(b.category) || a.file.localeCompare(b.file) || a.line - b.line)
const shown = hot.slice(0, MAX_HOTSPOTS)
const byCategory = {}
for (const [k, v] of Object.entries(counts)) byCategory[k] = v
const out = {
  tool: 'aligned audit-map', version: '0.2.0', root, readOnly: true, network: false,
  note: 'Hotspots are candidates found by pattern. Read the code and confirm before reporting any of them as a finding.',
  scannedFiles: codeFiles.length, stack, middleware,
  routes: routes.slice(0, 200), routeCount: routes.length,
  routesWithoutAuthSignal: routes.filter((r) => !r.authCheck && !r.publicByName).length,
  hotspotCounts: byCategory, hotspotsShown: shown.length, hotspotsTotal: Object.values(counts).reduce((a, b) => a + b, 0),
  hotspots: shown, readFirst, tables, serviceRoleFiles,
}
if (args.includes('--pretty')) {
  const L = [`Aligned audit map: ${root}`, `${out.scannedFiles} code files · stack: ${Object.entries(stack).filter(([, v]) => v.length).map(([k, v]) => `${k}=${v.join('+')}`).join(' · ') || 'unknown'}`,
    `${out.routeCount} routes/actions, ${out.routesWithoutAuthSignal} with no auth signal · middleware: ${middleware ? middleware.file + (middleware.mentionsAuth ? ' (mentions auth)' : ' (no auth)') : 'none'}`,
    `${out.hotspotsTotal} hotspots (candidates to read, not findings): ${Object.entries(byCategory).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}`, '']
  for (const h of shown) L.push(`${h.confidence.padEnd(6)} ${h.category.padEnd(22)} ${h.file}:${h.line}${h.note ? '  (' + h.note + ')' : ''}`)
  if (out.tables.withoutRls.length) L.push('', `tables with no RLS in migrations: ${out.tables.withoutRls.join(', ')}`)
  L.push('', 'read first: ' + readFirst.slice(0, 8).map((r) => r.file).join(', '))
  console.log(L.join('\n'))
} else console.log(JSON.stringify(out, null, 2))

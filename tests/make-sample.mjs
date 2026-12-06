// Builds a throw-away project with deliberately planted problems, for testing and demos.
//   node tests/make-sample.mjs <dir> [vulnerable|clean]
// Every fake credential is assembled here at run time from fragments, so nothing in this
// repository matches a real-key pattern (GitHub secret scanning stays quiet) and nothing is real.
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures')

// Ground truth for the 'nextapp' sample: what was planted, where, and which layer is expected to catch it.
//   layer 'audit-map'   = the offline helper should surface it as a hotspot with this category in this file
//   layer 'local-check' = the offline checker (quick mode) should flag it
//   layer 'claude-only' = needs a human-level read of the code; no pattern can see it. The helper is NOT expected to find it.
export const PLANTED = [
  { id: 'admin-users-no-auth', category: 'missing-authz', file: 'app/api/admin/users/route.ts', layer: 'audit-map' },
  { id: 'admin-users-service-role', category: 'supabase-service-role', file: 'app/api/admin/users/route.ts', layer: 'audit-map' },
  { id: 'orders-idor-get', category: 'idor', file: 'app/api/orders/[id]/route.ts', layer: 'audit-map' },
  { id: 'search-sql-injection', category: 'injection-sql', file: 'app/api/search/route.ts', layer: 'audit-map' },
  { id: 'convert-command-injection', category: 'injection-command', file: 'app/api/convert/route.ts', layer: 'audit-map' },
  { id: 'preview-ssrf', category: 'ssrf', file: 'app/api/preview/route.ts', layer: 'audit-map' },
  { id: 'comment-xss', category: 'xss', file: 'components/Comment.tsx', layer: 'audit-map' },
  { id: 'post-markdown-xss', category: 'xss', file: 'components/Post.tsx', layer: 'audit-map' },
  { id: 'callback-open-redirect', category: 'open-redirect', file: 'app/auth/callback/route.ts', layer: 'audit-map' },
  { id: 'upload-no-checks', category: 'file-upload', file: 'app/api/upload/route.ts', layer: 'audit-map' },
  { id: 'otp-no-rate-limit', category: 'missing-rate-limit', file: 'app/api/auth/send-otp/route.ts', layer: 'audit-map' },
  { id: 'otp-weak-random', category: 'weak-auth-crypto', file: 'app/api/auth/send-otp/route.ts', layer: 'audit-map' },
  { id: 'webhook-unsigned', category: 'webhook-unverified', file: 'app/api/stripe/webhook/route.ts', layer: 'audit-map' },
  { id: 'login-cookie-flags', category: 'cookie-session', file: 'app/api/login/route.ts', layer: 'audit-map' },
  { id: 'login-localstorage-token', category: 'cookie-session', file: 'components/LoginForm.tsx', layer: 'audit-map' },
  { id: 'profile-mass-assignment', category: 'mass-assignment', file: 'app/api/profile/route.ts', layer: 'audit-map' },
  { id: 'download-path-traversal', category: 'path-traversal', file: 'app/api/download/route.ts', layer: 'audit-map' },
  { id: 'chat-no-limits', category: 'llm-no-limits', file: 'app/api/chat/route.ts', layer: 'audit-map' },
  { id: 'chat-tool-injection', category: 'llm-tool-injection', file: 'app/api/chat/route.ts', layer: 'audit-map' },
  { id: 'chat-system-prompt-concat', category: 'prompt-injection-concat', file: 'app/api/chat/route.ts', layer: 'audit-map' },
  { id: 'assistant-key-in-browser', category: 'llm-key-in-browser', file: 'components/Assistant.tsx', layer: 'audit-map' },
  { id: 'reset-token-weak-random', category: 'weak-auth-crypto', file: 'lib/token.ts', layer: 'audit-map' },
  { id: 'firestore-open-rules', category: 'firebase-rules', file: 'firestore.rules', layer: 'audit-map' },
  { id: 'committed-env-secrets', category: 'secrets', file: '.env', layer: 'local-check' },
  { id: 'tables-without-rls', category: 'supabase-rls', file: 'supabase/migrations/001_init.sql', layer: 'local-check' },
  { id: 'cors-wildcard-credentials', category: 'cors', file: 'next.config.mjs', layer: 'local-check' },
  { id: 'checkout-trusts-client-price', category: 'business-logic', file: 'app/api/checkout/route.ts', layer: 'claude-only' },
  { id: 'project-members-broken-authz', category: 'broken-authz', file: 'app/api/projects/[id]/members/route.ts', layer: 'claude-only' },
]

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true })
  for (const e of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, e.name); const b = path.join(to, e.name)
    if (e.isDirectory()) copyDir(a, b); else fs.copyFileSync(a, b)
  }
}

const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const tail = 'aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zC'
export const FAKE = {
  stripe: 'sk_' + 'live_' + tail,
  openai: 'sk-' + 'proj-' + tail + tail,
  aws: 'AKIA' + 'Q7W3E5R9T2Y6U4I8',
  serviceRole: [b64u({ alg: 'HS256', typ: 'JWT' }), b64u({ role: 'service_role', iss: 'supabase', ref: 'abcdefghijklmnop' }), tail + 'sig'].join('.'),
  anon: [b64u({ alg: 'HS256', typ: 'JWT' }), b64u({ role: 'anon', iss: 'supabase', ref: 'abcdefghijklmnop' }), tail + 'sig'].join('.'),
}

export function build(dir, kind = 'vulnerable') {
  const w = (f, body) => { const p = path.join(dir, f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, body) }
  fs.rmSync(dir, { recursive: true, force: true })
  fs.mkdirSync(dir, { recursive: true })
  if (kind === 'nextapp' || kind === 'cleanapp') {
    copyDir(path.join(FIXTURES, kind), dir)
    if (kind === 'nextapp') {
      w('package.json', JSON.stringify({ name: 'planted-nextapp', dependencies: { next: '16.0.0', react: '19.0.0', '@supabase/supabase-js': '2.0.0', '@supabase/ssr': '0.5.0', openai: '4.0.0', stripe: '17.0.0', jsonwebtoken: '9.0.0', pg: '8.0.0', resend: '4.0.0', marked: '12.0.0' } }, null, 2))
      w('.gitignore', 'node_modules\n.next\n') // .env is NOT ignored
      w('.env', `STRIPE_SECRET_KEY=${FAKE.stripe}\nNEXT_PUBLIC_SUPABASE_URL=https://abcdefghijklmnop.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${FAKE.anon}\nSUPABASE_SERVICE_ROLE_KEY=${FAKE.serviceRole}\nNEXT_PUBLIC_ADMIN_SECRET=${tail}\n`)
      w('next.config.mjs', `export default {\n  productionBrowserSourceMaps: true,\n  async headers() {\n    return [{ source: '/api/(.*)', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }, { key: 'Access-Control-Allow-Credentials', value: 'true' }] }]\n  },\n}\n`)
    } else {
      w('package.json', JSON.stringify({ name: 'clean-nextapp', dependencies: { next: '16.0.0', react: '19.0.0', '@supabase/supabase-js': '2.0.0', '@supabase/ssr': '0.5.0', openai: '4.0.0', stripe: '17.0.0', resend: '4.0.0', zod: '3.0.0', '@upstash/ratelimit': '2.0.0', '@upstash/redis': '1.0.0', 'isomorphic-dompurify': '2.0.0', 'server-only': '0.0.1' } }, null, 2))
      w('.gitignore', '.env*\n!.env.example\nnode_modules\n.next\n')
      w('.env.example', 'NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\nOPENAI_API_KEY=\nSTRIPE_SECRET_KEY=\nSTRIPE_WEBHOOK_SECRET=\n')
      w('next.config.mjs', `export default {\n  poweredByHeader: false,\n  async headers() {\n    return [{ source: '/(.*)', headers: [\n      { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },\n      { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },\n      { key: 'X-Content-Type-Options', value: 'nosniff' },\n      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },\n    ] }]\n  },\n}\n`)
    }
    execFileSync('git', ['init', '-q'], { cwd: dir })
    execFileSync('git', ['add', '-A', '-f'], { cwd: dir })
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'init'], { cwd: dir })
    return dir
  }
  if (kind === 'clean') {
    w('package.json', JSON.stringify({ name: 'clean-app', dependencies: { next: '16.0.0', helmet: '7.0.0' } }, null, 2))
    w('.gitignore', '.env*\n!.env.example\nnode_modules\n.next\n')
    w('.env.example', 'NEXT_PUBLIC_SITE_URL=\nSTRIPE_SECRET_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\n')
    w('next.config.mjs', `export default {
  poweredByHeader: false,
  async headers() {
    return [{ source: '/(.*)', headers: [
      { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
      { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
    ] }]
  },
}
`)
    w('supabase/migrations/001_notes.sql', `create table public.notes (id uuid primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
`)
    w('lib/stripe.ts', 'export const key = process.env.STRIPE_SECRET_KEY\n')
    return dir
  }
  w('package.json', JSON.stringify({ name: 'vulnerable-app', homepage: 'https://shop.example-planted.dev', dependencies: { next: '16.0.0', express: '4.18.0', '@supabase/supabase-js': '2.0.0' } }, null, 2))
  w('.gitignore', 'node_modules\n.next\n') // .env is NOT ignored
  w('.env', `STRIPE_SECRET_KEY=${FAKE.stripe}\nNEXT_PUBLIC_SUPABASE_URL=https://abcdefghijklmnop.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${FAKE.anon}\nNEXT_PUBLIC_ADMIN_SECRET=${tail}\nSITE_URL=https://shop.example-planted.dev\n`)
  w('.env.example', 'STRIPE_SECRET_KEY=\n')
  w('next.config.mjs', `export default {
  productionBrowserSourceMaps: true,
  env: { SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY },
  async headers() {
    return [{ source: '/api/(.*)', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }, { key: 'Access-Control-Allow-Credentials', value: 'true' }] }]
  },
}
`)
  w('lib/config.ts', `export const openai = '${FAKE.openai}'\nexport const aws = '${FAKE.aws}'\n`)
  w('lib/admin.ts', `export const SUPABASE_SERVICE_ROLE = '${FAKE.serviceRole}'\n`)
  w('components/Checkout.tsx', `'use client'\nimport { createClient } from '@supabase/supabase-js'\nconst db = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)\nexport default function Checkout() { return null }\n`)
  w('public/backup.sql', 'insert into users values (1);\n')
  w('server.js', `const express = require('express')\nconst cors = require('cors')\nconst app = express()\napp.use(cors())\napp.listen(3000)\n`)
  w('supabase/migrations/001_init.sql', `create table public.profiles (id uuid primary key, email text);
create table public.orders (id uuid primary key, user_id uuid, total int);
alter table public.orders enable row level security;
create policy "anyone can edit" on public.orders for all using (true) with check (true);
create table private_notes (id int);
create table auth.extra (id int);
`)
  w('app/settings.py', 'DEBUG = True\nALLOWED_HOSTS = ["*"]\n')
  execFileSync('git', ['init', '-q'], { cwd: dir })
  execFileSync('git', ['add', '-A', '-f'], { cwd: dir }) // force-add so .env is "committed"
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'init'], { cwd: dir })
  return dir
}

if (process.argv[1] && import.meta.url === new URL(process.argv[1], 'file://').href) {
  const dir = path.resolve(process.argv[2] || './aligned-sample')
  build(dir, process.argv[3] || 'vulnerable')
  console.log('built', dir)
}

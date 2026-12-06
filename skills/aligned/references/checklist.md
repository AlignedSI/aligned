# Manual checklist (when Node is not available)

Follow the same rules as SKILL.md: read-only, never print secret values, never send code anywhere.

1. **Secrets in code.** Grep source (not `node_modules`, lockfiles) for: `sk_live_`, `sk-ant-`, `sk-proj-`, `AKIA`, `ghp_`, `github_pat_`, `xox[bap]-`, `AIza`, `-----BEGIN .*PRIVATE KEY`, `service_role`, `postgres://user:password@` (non-local host), and assignments like `password = "…long string…"`.
2. **Public-prefixed env vars.** In `.env*`, config and source, look for `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` variables whose names or values are secrets (`SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`, a Stripe/OpenAI key). Also `vite.config` `define: { 'process.env': process.env }` and a `next.config` `env: {}` block with secrets.
3. **.env hygiene.** `git ls-files | grep -E '(^|/)\.env'` should list only `.env.example`-style files. `git check-ignore .env` should succeed. `git log --all --diff-filter=A --name-only -- .env '*/.env'` should be empty.
4. **Unsafe config.** CORS `*` (`Access-Control-Allow-Origin`, `cors()` with no options, `allow_origins=["*"]`), `DEBUG = True`, `debug=True`, `productionBrowserSourceMaps: true`, TLS verification off (`rejectUnauthorized: false`, `verify=False`), sensitive files under `public/`.
5. **Security headers** in Next/Vercel/Netlify/Express config: HSTS, Content-Security-Policy, X-Content-Type-Options, frame-ancestors/X-Frame-Options, Referrer-Policy, and `poweredByHeader: false`.
6. **Supabase.** For every `create table public.x` in migrations there must be an `alter table public.x enable row level security`. Flag `using (true)` / `with check (true)` on write policies and `grant … to anon`. Flag `security definer` functions with no `set search_path`.
7. **Client code.** Files with `'use client'`, under `components/` or `public/`, must not reference `SERVICE_ROLE`, `*_SECRET*`, `STRIPE_SECRET_KEY`, `OPENAI_API_KEY`.
8. **Dependencies (ask first):** `npm audit`, `pnpm audit`, `pip-audit`, `cargo audit` contact their registries and send package names and versions, not code.

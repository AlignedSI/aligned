# Aligned: `/aligned` security check for Claude Code

Type `/aligned` in your project. Claude checks your code for the mistakes that get apps breached, scans your live site with the free [alignedsafely.com](https://alignedsafely.com) passive scan, shows what it found ranked by severity in plain words, and fixes only what you approve.

```text
/plugin marketplace add alignedsi/aligned
/plugin install aligned@alignedsi
```

Then run `/aligned` (or `/aligned https://yourapp.com`). If another plugin also defines `/aligned`, use `/aligned:aligned`.

## What it checks

**On your own code (read-only, offline):**

| Area | Examples |
| --- | --- |
| Secrets in code | OpenAI, Anthropic, Stripe, AWS, GitHub, Slack, Google, SendGrid keys, private keys, database URLs with passwords, Supabase `service_role` keys |
| Public-prefixed secrets | a secret behind `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`; bundlers that copy all of `process.env` into the browser |
| `.env` hygiene | `.env` committed, `.env` in git history, `.env` with real values and not in `.gitignore` |
| Unsafe config | CORS `*` (worse with credentials), debug on, TLS checks off, source maps in production, backups or keys inside `public/`, missing security headers (HSTS, CSP, nosniff, clickjacking, referrer) in Next / Vercel / Netlify / Express config |
| Supabase | tables with no Row Level Security in your migrations, policies that let anyone write (`using (true)`), `anon` write grants, `SECURITY DEFINER` functions without a fixed `search_path` |
| Client code | `service_role`, `STRIPE_SECRET_KEY`, `*_SECRET*` referenced from browser-side files |
| Dependencies | `npm audit` / `pnpm audit` / `pip-audit` / `cargo audit`, **only if you say yes** (see privacy) |

**On your live site:** the free passive scan from alignedsafely.com (headers, exposed files, keys in public JavaScript, cookies, CORS, open Supabase tables) and its A–F grade.

Then Claude lists everything critical → low, asks which to fix (`all`, `1, 3, 5`, `none`), applies only those as small diffs, and re-checks.

## Privacy: what leaves your machine

- **Your code never leaves your machine because of this skill.** The helper scripts read files locally and print a report to your terminal. Secret values are masked in the report (first 4 and last 3 characters).
- **The skill's one network call** is `scripts/scan.mjs` → `POST https://alignedsafely.com/api/check` with a body of exactly `{"url": "https://your-site.com", "fresh": false}`. It sends the web address you confirmed, and nothing else: no files, no env values, no paths, no findings. Claude asks you to confirm the address before it runs.
- The scan is **passive**: it reads what any visitor's browser gets from your public site. It does not log in, guess passwords, or attack anything. The scan runs on alignedsafely.com's servers, not yours.
- alignedsafely.com saves the scan result (grade, findings with redacted evidence) and a **hashed** IP address (for rate limiting) so you can open the result at a link like `https://alignedsafely.com/check/<id>`. Anyone you give that link to can see it.
- Free scans are limited (20 per IP address per hour, 10 per site per hour). The skill never retries in a loop.
- **Dependency audits are optional and ask first.** `npm audit` and friends are your own package manager's tools. They contact their registry and send your package names and versions, not your code. They run only if you answer yes, or pass `--audit` to the script yourself.
- **Local helper is read-only.** `local-check.mjs` never writes, edits or deletes a file; the only commands it runs are read-only `git` queries (`ls-files`, `check-ignore`, `log`). Claude edits files only after you approve a specific fix.

Don't take our word for it. Two small test files assert these claims on every change (`npm test`), and you can read the whole thing in a few minutes:

```sh
grep -n "fetch(" skills/aligned/scripts/*.mjs      # one match: scan.mjs
grep -nE "writeFile|unlink|rmSync" skills/aligned/scripts/*.mjs   # no matches
```

## Install

### Claude Code plugin (recommended)

```text
/plugin marketplace add alignedsi/aligned
/plugin install aligned@alignedsi
```

Same thing from a normal terminal: `claude plugin marketplace add alignedsi/aligned && claude plugin install aligned@alignedsi`.

### Manual copy (gives you plain `/aligned`)

```sh
git clone https://github.com/AlignedSI/aligned.git
mkdir -p ~/.claude/skills && cp -r aligned/skills/aligned ~/.claude/skills/aligned
```

For one project only, copy it to `<project>/.claude/skills/aligned` instead. Restart Claude Code if `/aligned` doesn't show up.

### Other agents (not tested by us)

`skills/aligned/` is a standard [Agent Skills](https://agentskills.io) folder (`SKILL.md` + `scripts/` + `references/`). Codex documents loading skills from `~/.agents/skills` and `$CWD/.agents/skills`, and Cursor documents `.agents/skills` and `.cursor/skills`, so copying the folder there should make it available. We have only tested Claude Code. The Claude-specific front-matter fields (`disable-model-invocation`, `argument-hint`, `allowed-tools`) may be ignored elsewhere, and `/aligned` slash behavior is Claude Code's; in Codex you would mention the skill with `$aligned`.

Requirements: Node 18+ for the helper scripts. Without Node, Claude follows `references/checklist.md` by hand.

## Example output

**Local check.** Real output from `node tests/make-sample.mjs /tmp/sample && node skills/aligned/scripts/local-check.mjs /tmp/sample --pretty`. The sample project has deliberately planted fake keys and mistakes; nothing in it is real, and values are masked by the tool:

```text
Aligned local check: /tmp/sample
12 files, stack: next, express, supabase
critical 7 · high 7 · medium 5 · low 5

1. [CRITICAL] Stripe live secret key in .env
   .env:1
   sk_l…1zC (40 chars)
   Fix: Rotate the key at its provider first (assume it is burned), then load the new one from an environment variable and keep it out of git.
2. [CRITICAL] Supabase service_role key in lib/admin.ts
   lib/admin.ts:1
5. [CRITICAL] .env is committed to git
   .env
   4 of 5 variables have real-looking values
6. [CRITICAL] SUPABASE_SERVICE_ROLE_KEY is referenced in client-side code (components/Checkout.tsx)
7. [CRITICAL] Policy "anyone can edit" on orders lets anyone change or delete rows (using true)
   supabase/migrations/001_init.sql:4
8. [HIGH] NEXT_PUBLIC_ADMIN_SECRET is exposed to the browser but looks like a secret
10. [HIGH] CORS allows any website: Access-Control-Allow-Origin: * (next.config.mjs)
12. [HIGH] public/backup.sql sits in a folder your host serves publicly
13. [HIGH] Table "profiles" has no Row Level Security in your migrations
...
```

In Claude Code, `/aligned` turns that into a short ranked list in plain words, asks which items to fix, and only then edits files.

**Live scan.** Real output of `node skills/aligned/scripts/scan.mjs https://alignedsafely.com` (our own site, December 6, 2026):

```text
grade A, score 100, 0 findings
checked: HTTPS and TLS certificate · security headers · cookie flags · HTTP to HTTPS redirect ·
         CORS on the main origin · 9 JavaScript files read for exposed keys ·
         13 common sensitive files (status and first bytes only) ·
         Supabase and Firebase config in client code (config only, no data read)
```

## Want proof it's fixed?

Open your result page and use the **verified re-scan ($19)**. After your fixes are live we re-scan the site, and if it grades A or B you get a public **Passed** certificate and badge at alignedsafely.com. A fee alone never buys a pass. If checkout isn't open yet, the page says so and gives an email address. The certificate covers the live site only; this skill's local checks are not certified.

## Limits (read these)

- This is a checklist-driven helper and a passive scan, **not a penetration test, an audit or a security guarantee.** A clean report means these specific checks found nothing, not that the app is secure.
- The local check is pattern-based. It can miss a secret in an unusual format and can flag a harmless one. Findings say where to look.
- Row Level Security is read from the migrations in your repo. If you changed policies by hand in the dashboard, they are not visible here.
- Headers set by a CDN or reverse proxy outside your repo won't show in the local check; the live scan sees what visitors get.
- The live scan only works on public https sites (no localhost, IP addresses or internal hosts). Deploy first.
- If alignedsafely.com ever puts a browser challenge in front of `/api/check`, the script says so and points you to <https://alignedsafely.com/check>.

## Develop

```sh
node --test tests/*.test.mjs     # no dependencies
claude plugin validate .         # manifest check (Claude Code)
node tests/make-sample.mjs /tmp/sample && node skills/aligned/scripts/local-check.mjs /tmp/sample --pretty
```

Layout:

```text
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   one-plugin marketplace (name: alignedsi)
skills/aligned/SKILL.md           the skill
skills/aligned/scripts/           local-check.mjs (offline, read-only), scan.mjs (the one network call)
skills/aligned/references/        manual checklist
tests/                            node:test suite and the sample-project generator
```

Test fixtures build their fake credentials at run time, so this repository contains no key-shaped strings.

## License

MIT. See [LICENSE](LICENSE).

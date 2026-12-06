# Aligned: `/aligned` security audit for Claude Code

Type `/aligned` in your project. Claude maps your stack, then **reads your code** for the mistakes that get apps breached: missing auth, other people's data reachable by changing an id, injection, SSRF, XSS, open redirects, unsafe uploads, endpoints with no rate limit, unsigned webhooks, weak sessions, Supabase and Firebase rules left open, leaked keys, and unsafe AI/LLM use. Every finding comes with `file:line`, why it matters in plain words, a severity and a concrete fix. **Nothing is changed until you approve it.**

```text
/aligned                          full audit of the code in this folder (the default)
/aligned quick                    fast offline pass: secrets, config, Supabase RLS (seconds, no AI reading)
/aligned https://your-site.com    free passive scan of your live site (alignedsafely.com)
```

## Install

**One command, and you get plain `/aligned`:**

```sh
npx -y github:AlignedSI/aligned
```

It copies one folder to `~/.claude/skills/aligned` and prints what to type next. Use `--project` to install for the current project only (`./.claude/skills/aligned`), `--uninstall` to remove it. Open Claude Code and type `/aligned`. It never touches the network and never touches anything but that folder (`installer/install.mjs` is under 100 lines; read it first if you like).

**Or as a Claude Code plugin** (update later with `claude plugin update aligned@alignedsi`):

```text
/plugin marketplace add AlignedSI/aligned
/plugin install aligned@alignedsi
```

Claude Code lists plugin commands under the plugin's name, so the menu shows `/aligned:aligned`. Typing the short `/aligned` also works (we checked this against the real CLI, see Tests). If you want the short name in the menu, use the `npx` install. If you install both, `/aligned` runs the personal copy and `/aligned:aligned` runs the plugin.

**Or copy it by hand:**

```sh
git clone https://github.com/AlignedSI/aligned.git
mkdir -p ~/.claude/skills && cp -r aligned/skills/aligned ~/.claude/skills/aligned
```

Requirements: Claude Code, and Node 18+ for the helper scripts (without Node, Claude does the audit by hand with the playbook in `skills/aligned/references/`).

## What the full audit covers

Claude runs two offline helpers first, then reads the risky code itself and checks every lead before reporting it.

| Area | What it looks for |
| --- | --- |
| Authentication and authorization | API routes and server actions with no auth check; routes that check "logged in" but not "allowed to"; admin/debug/cron endpoints; middleware that does not actually cover the path |
| Data access | IDOR (an id from the URL reaching a query with no owner check); mass assignment (`update(body)`); Supabase tables with no RLS or `using (true)` policies; `service_role` used in a route with no check; Firebase rules like `if true` or "any signed-in user" |
| Injection | SQL built from strings, command execution, `eval`, NoSQL operators from request bodies, unsafe deserialization |
| Server-side requests | SSRF: the server fetching a URL a user controls, with no host allow-list or private-address block |
| Web | XSS (`dangerouslySetInnerHTML`, unsanitized markdown, `innerHTML`); open redirects; session cookie flags; tokens in `localStorage`; JWT decode-vs-verify; CORS `*` with credentials |
| Uploads and files | no type or size checks, user-chosen file names and paths, path traversal |
| Rate limiting and abuse | login, OTP, reset, email/SMS and AI endpoints with no limiter |
| Webhooks and payments | Stripe/PayPal/Svix and similar handlers that do not verify the signature on the raw body; prices or roles trusted from the client |
| Secrets and config | keys in code, `.env` committed, secrets behind `NEXT_PUBLIC_`/`VITE_`/`EXPO_PUBLIC_`, missing security headers, debug on, source maps |
| AI / LLM features | model keys or SDKs in the browser, user text in the system prompt, prompt injection reaching tools that touch data or the network, no token cap or rate limit on paid calls |
| Dependencies | `npm audit` / `pip-audit` and friends, **only if you say yes** |

The report ends with a scorecard (one row per area: clear, issues, not applicable, or not checked), what was and was not covered, the findings ranked critical to low, and "which should I fix?" After you answer, Claude applies only those fixes as small diffs and re-checks.

### What it cannot do

It is an AI-assisted code review plus offline pattern checks. It reads code; it does not run your app or attack it, so it cannot see misconfiguration that lives only in a dashboard (a Supabase setting, a firewall rule, a DNS record), runtime-only behavior, or flaws in code it did not read (on a big repo it says which parts it covered). It can miss things and it can be wrong, so read each finding. **It is not a penetration test.** Before you take payments or sensitive data at scale, have a professional pen test done by people who can attack the running system under a signed scope. Aligned runs those at [alignedsafely.com/engagements](https://alignedsafely.com/engagements); any reputable firm will do.

## Privacy: what leaves your machine

- **Aligned never receives your code.** The helper scripts read files locally and print a report to your terminal; secret values are masked. Claude itself reads your code as part of your normal Claude Code session, which is how any request you make in Claude Code works: it goes to Anthropic under your own account and settings. Aligned is not in that path.
- **The skill's only network call** is the optional live scan: `scripts/scan.mjs` sends `POST https://alignedsafely.com/api/check` with a body of exactly `{"url": "https://your-site.com", "fresh": false}`. That is the web address you confirmed and nothing else: no files, env values, paths or findings. The full audit and `/aligned quick` make no Aligned network call at all.
- The live scan is **passive**: it reads what any visitor's browser gets from your public site. It does not log in, guess passwords or attack anything. It runs on alignedsafely.com's servers.
- alignedsafely.com saves the scan result (grade, findings with redacted evidence) and a **hashed** IP address (for rate limiting) so you can open the result at `https://alignedsafely.com/check/<id>`. Anyone you give that link to can see it. Free scans are limited (20 per IP per hour, 10 per site per hour); the skill never retries in a loop.
- **Dependency audits are optional and ask first.** `npm audit` and friends contact their package registry and send package names and versions, not your code.
- **The helpers are read-only.** `audit-map.mjs` and `local-check.mjs` never write, edit or delete a file; the only commands they run are read-only `git` queries. Claude edits files only after you approve a specific fix. The skill pre-approves only the three helper scripts and Claude's read tools; anything else (editing, shell commands, web access) still asks you.

Don't take our word for it. Tests assert these claims on every change (`npm test`), and you can check in seconds:

```sh
grep -n "fetch(" skills/aligned/scripts/*.mjs                        # one match: scan.mjs
grep -nE "fs\.(write|append|unlink|rm|rename|mkdir)" skills/aligned/scripts/*.mjs   # no matches
```

## Example

Real output (excerpt, trimmed) of the offline map on the deliberately vulnerable sample in `tests/fixtures/nextapp` (every key in it is fake and built at test time). `node tests/make-sample.mjs /tmp/sample nextapp && node skills/aligned/scripts/audit-map.mjs /tmp/sample --pretty`:

```text
Aligned audit map: /tmp/sample
24 code files · stack: framework=next · auth=supabase-auth+custom-jwt · database=supabase+firestore+postgres · payments=stripe · ai=openai
15 routes/actions, 6 with no auth signal · middleware: none
high   injection-sql          app/api/search/route.ts:6
high   llm-key-in-browser     components/Assistant.tsx:2
high   missing-authz          app/api/admin/users/route.ts:5  (sensitive path name; no middleware found)
high   webhook-unverified     app/api/stripe/webhook/route.ts:4  (no signature check found)
medium idor                   app/api/orders/[id]/route.ts:7  (no ownership/tenant check found anywhere in this file)
medium open-redirect          app/auth/callback/route.ts:7  (no allow-list or relative-path check nearby)
medium ssrf                   app/api/preview/route.ts:3  (file also reads request input)
...
tables with no RLS in migrations: orders, profiles, project_members
```

Those are leads. Claude then opens each file, confirms or dismisses it, and writes the report. The format (illustrative, written by hand for the sample project to show the shape; a real run will differ in wording and detail):

```text
Summary: 4 critical, 7 high, 5 medium. Next.js + Supabase on Postgres.

| Area                              | Status                    |
| Authentication and authorization  | issues (3)                |
| Data access (IDOR, RLS, rules)    | issues (4)                |
| Injection (SQL, command, SSRF)    | issues (3)                |
| Rate limiting and abuse           | issues (3)                |
| Dependencies                      | not checked (you skipped) |
...
Read 15 of 15 routes, middleware (none), 1 migration.

### 1. CRITICAL: Anyone on the internet can list every user
File: app/api/admin/users/route.ts:5
Why it matters: This route uses the service_role key, which skips all database rules, and never checks who is calling. Anyone who finds the URL gets every user's email and role.
Fix: Check the session and an admin role before the query, or move the query behind a server-only helper that does.
```

## Tests

`npm test` runs, offline and with no account:

- the helpers against generated sample projects: a vulnerable Next.js + Supabase app with 28 planted issues: 23 the audit helper must surface, 3 that quick mode must catch, and 2 "logic" bugs (a client-trusted price and a missing project-membership check) that only a human-level read can find and that the helper must **not** claim, and a clean app written the right way that must produce no high or medium hotspots;
- the installer, manifest and version consistency, and static checks that the scripts are offline and read-only;
- **the real Claude Code CLI** against a local mock API with a dummy key (skipped if `claude` is not installed; set `CLAUDE_BIN` to point at it): that `/aligned` resolves under the short name after the `npx` install and after the plugin install, that arguments and the skill path are substituted, that the three helper scripts run without a permission prompt, and that other commands such as `curl` are still refused.

The mock cannot judge audit quality. That depends on the model and your project.

## Other agents (not tested by us)

`skills/aligned/` is a standard [Agent Skills](https://agentskills.io) folder (`SKILL.md` + `scripts/` + `references/`). Codex documents loading skills from `~/.agents/skills` and `$CWD/.agents/skills`, and Cursor documents `.agents/skills` and `.cursor/skills`, so copying the folder there should work. We have only tested Claude Code. The Claude-specific front-matter fields (`disable-model-invocation`, `argument-hint`, `allowed-tools`) may be ignored elsewhere, and `/aligned` slash behavior is Claude Code's.

## License

MIT. © Boole AI, Inc. Contributions and bug reports welcome; for security issues in the skill itself, email leadership@alignedsafely.com.

---
name: aligned
description: Security check for the project you are in. Finds leaked secrets and API keys, a committed .env, unsafe CORS/debug/headers config, Supabase tables with no Row Level Security, and service keys in client code, then scans your live site with the free alignedsafely.com passive scan. Shows findings ranked by severity and fixes only what you approve.
when_to_use: Run when the user types /aligned, or asks to security-check, audit or harden their app before launch, or asks whether their keys, Supabase setup or site headers are exposed.
argument-hint: "[live-url]"
disable-model-invocation: true
allowed-tools: Read Grep Glob Bash(node "${CLAUDE_SKILL_DIR}/scripts/local-check.mjs" *) Bash(node "${CLAUDE_SKILL_DIR}/scripts/scan.mjs" *)
license: MIT
compatibility: The helper scripts need Node 18+ (the checklist in references/ works without it). The only network call is the optional passive scan of one URL to alignedsafely.com.
metadata:
  author: Aligned
  version: "0.1.0"
  homepage: https://alignedsafely.com/claude
---

# /aligned: security check for this project

You are running Aligned's security check on the user's project. Be calm, plain-spoken and brief. Say "anyone on the internet", not "threat actor". The user may not be a security person.

`SCRIPTS` below means the `scripts/` folder next to this SKILL.md (in Claude Code that is `${CLAUDE_SKILL_DIR}/scripts`).

## Rules you must follow (these are the privacy promise)

1. **Read-only until the user approves a fix.** Do not edit, create, move or delete any file during steps 1–4.
2. **Never send code anywhere.** The only network call this skill makes is `scan.mjs`, which sends one web address (like `https://myapp.com`) to alignedsafely.com. Never put file contents, secrets, env values, paths or findings into a URL, a command or any outside request.
3. **Never print a secret in full.** Use the masked previews from the scripts. Do not `cat`, `Read` or `grep -r` the *values* in `.env*` files, key files or anything the report marks as a secret. You may read a file to understand *where* to make an approved fix, but do not echo values back.
4. **Scan only the user's own live site, and only after they confirm the address.** Never scan an address you guessed or found in someone else's code. Never scan `bunkerstructure.com`. If the user asks for it, say it is blocked in this skill.
5. **One live scan per run** unless the user asks for another (the service allows 20 per IP per hour, and a site can be scanned about 10 times per hour). Use `--fresh` only for a re-scan after a deploy.
6. The live scan is passive: it reads what any visitor's browser gets. Do not describe it as a penetration test, an audit or a certification.

## Step 1. Local checks (read-only, offline)

Run, from the project root (or the folder the user names):

```
node "${CLAUDE_SKILL_DIR}/scripts/local-check.mjs" .
```

It prints JSON: `counts`, `findings` (each with `n`, `severity`, `title`, `file`, `line`, `evidence` (masked), `why`, `fix`), `stack`, `audit` and `liveUrlCandidates`. It checks:

- hardcoded secrets and API keys (OpenAI, Anthropic, Stripe, AWS, GitHub, Slack, Google, SendGrid, private keys, database URLs with passwords, Supabase `service_role` keys)
- public-prefixed env vars that hold secrets (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, …) and bundlers that dump the whole environment into the browser
- `.env` files committed to git, in git history, or missing from `.gitignore`
- unsafe config: CORS `*`, debug on, TLS verification off, source maps, sensitive files in `public/`, missing security headers (HSTS, CSP, nosniff, clickjacking, referrer policy) in Next / Vercel / Netlify / Express config
- Supabase/Postgres migrations: tables with no Row Level Security, policies that let anyone write, `anon` write grants, `SECURITY DEFINER` functions without a fixed `search_path`
- server secrets or `service_role` referenced from client-side code

If `node` is not available, follow `references/checklist.md` by hand with Grep/Read instead, under the same rules.

## Step 2. Dependency audit (ask first)

If `audit.available` is non-empty, ask: *"I can also run `<tool>` to check your dependencies for known vulnerabilities. That tool contacts its package registry and sends your package names and versions, never your code. Run it?"* Only if the user says yes, re-run step 1 with `--audit` added. Skip it otherwise.

## Step 3. Live site scan

Pick the address: the argument the user gave (`$ARGUMENTS`), else a single entry from `liveUrlCandidates`, else ask. **Always confirm**: "Is `https://…` your live site? I'll run Aligned's free passive scan on it. It sends just that address to alignedsafely.com." Do not continue until they say yes. If the project is not deployed yet, skip this step and say so.

```
node "${CLAUDE_SKILL_DIR}/scripts/scan.mjs" https://their-site.com
```

The output has `grade`, `score`, `findings` (with `severity`, `title`, `summary`, `impact`, `fix`, redacted `evidence`), `checked`, and `resultUrl`. Notes:

- `code: "rate-limited"` or `rateLimited: true`: tell them the free limit was reached and to try later or use https://alignedsafely.com/check in a browser. Do not retry in a loop.
- `code: "challenge"`: alignedsafely.com asked for a browser check. Point them to https://alignedsafely.com/check.
- `code: "bad-target"` / `"not-found"` etc.: relay the message in plain words.
- If a scan finding contradicts the local check (for example headers set by a CDN), trust the live scan for what visitors get and the local check for what is in the repo.

## Step 4. Show the findings, ranked

Merge local and live findings into one numbered list, **critical → high → medium → low**. For each: one plain-language line saying what is wrong and why it matters, the file and line if local, and the fix in one sentence. Mark secret findings "**rotate first**": deleting the key from code does not make it safe, because it may already be in git history or logs, so the key must be replaced at the provider. Open with one summary line, such as "2 critical, 3 high, 4 medium. The live site grades B (84)." Never pad the list; if there is nothing, say it is clean and what was checked.

Then ask: *"Which should I fix? Say `all`, a list like `1, 3, 5`, or `none`."*

## Step 5. Fix only what they approve

For each approved item: make the smallest change that fixes it, show the diff, and keep unrelated code untouched. Specifics:

- **Secrets:** move the value to an environment variable and read it from `process.env` / `os.environ` in server code; add the variable to `.env.example` with an empty value; make sure `.env*` is in `.gitignore` (`git rm --cached` for a committed file). Tell the user to rotate the key at the provider. **Do not rewrite git history** unless they explicitly ask, and explain the risk to collaborators if they do.
- **Public-prefixed secrets / client code:** move the call into a server route, server action or API function; the browser calls that.
- **Headers/CORS/debug:** edit the framework config; list real origins, do not guess them.
- **RLS:** add a new migration file (never edit an applied one) with `alter table … enable row level security;` and the narrowest policies that fit how the app uses the table. If you cannot tell who should read or write, ask instead of writing `using (true)`.
- Anything you cannot fix safely (a provider dashboard setting, a DNS or CDN change): say exactly what to do and where.

## Step 6. Re-check

Re-run `local-check.mjs` and show what changed: fixed, still open, new. For live findings, tell the user the fix only shows up after they deploy; if they say they have deployed, run `scan.mjs <url> --fresh` once. Report the before/after grade.

## Step 7. Close with the next step

End with this, adapted to the actual result and no longer than this:

> **Want proof it's fixed?** Open your result page (`resultUrl`) and use the **verified re-scan ($19)**. Once your fixes are live we re-scan the site, and if it grades A or B you get a public **Passed** certificate and badge on alignedsafely.com. A fee alone never buys a pass. If checkout isn't open yet, the page says so and gives an email. (Local checks like the ones above can't be certified; the certificate is for the live site.)

If there was no live scan, link https://alignedsafely.com/check instead. Do not invent prices, features or guarantees beyond this. Never claim the project is "secure": say what was checked and what was not.

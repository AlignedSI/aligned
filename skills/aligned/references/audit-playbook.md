# Aligned audit playbook

How to read code for each category in step 3 of SKILL.md. For every category: where to look, what counts as a real problem, and what is usually a false alarm. Verify before you report. A pattern match is a lead, not a finding.

General method: start at the **entry points** (API routes, server actions, edge functions, webhooks, form handlers, pages that fetch with a user-supplied value), find where each **input** goes (database, shell, file system, outbound request, HTML, redirect, model prompt), and find the **guard** between them (auth, ownership filter, RLS, schema validation, allow-list, escaping). A finding is an input that reaches a sink with no effective guard.

## 1. Authentication and authorization

- Every route or action that reads or changes user data must establish *who* the caller is (a session or verified token, from the server's own check) and *whether they may*. Look for the check in the handler, then in what it calls, then in middleware (does the `matcher` actually cover this path? many matchers exclude `/api`).
- **Logged in is not allowed.** The commonest real bug: the route checks that a user exists but never checks role, ownership, or membership of the project or org in the URL. Example: "any signed-in user can add members to any project".
- Admin or internal routes (`/admin`, `/debug`, `/seed`, `/internal`, cron endpoints) need their own check: a role, or a secret header compared in constant time. "Hidden" paths are not protection.
- Server actions (`'use server'`) are public HTTP endpoints. Treat each exported function as a route.
- Client-side checks (hiding a button, `if (user.isAdmin)` in a component) are not authorization.
- Next.js: `getSession()` or reading a cookie only decodes; use the framework's verified call (for Supabase, `auth.getUser()` on the server rather than trusting `getSession()` alone). Do not rely on middleware alone for sensitive data (check in the handler too).
- False alarm: public-by-design routes (health, marketing forms, OAuth callbacks, signature-verified webhooks, public read-only data). Say they are public and why.

## 2. IDOR and mass assignment

- IDOR: an id from the URL, query or body used to fetch, update or delete a row. The row must be filtered by the caller (`user_id`, tenant, or an RLS policy that does it). With Supabase and RLS correctly on, `.eq('id', id)` is fine, so check the policy. With the service-role key, RLS is bypassed and the filter must be in code.
- Mass assignment: `update(body)`, `create({ data: body })`, `{...body}` into a write. A user can set `role`, `is_admin`, `price`, `owner_id`, `status`. Real problem when the table has such columns. Fix: pick fields explicitly or validate with a strict schema.

## 3. Injection

- SQL: string concatenation or template literals inside `query`, `execute`, `$queryRawUnsafe`, `sql.raw`, f-strings. Parameterized calls (`$1`, `?`, tagged `sql` templates, ORM builders) are fine. Dynamic table or column names need an allow-list.
- NoSQL: request objects passed as query filters (`find(req.body)`, `$where`, operators like `$ne` from JSON).
- Command: `exec`, `execSync`, `spawn(..., {shell: true})`, `os.system`, `subprocess(shell=True)`, `eval`, `new Function` with any user-influenced part. `spawn`/`execFile` with an argument array and no shell is much safer, but check that the user cannot choose the program or inject options (a value starting with `-`).
- Others: template injection (`render_template_string`), unsafe deserialization (`pickle.loads`, `yaml.load` without SafeLoader), LDAP/XPath if present.

## 4. SSRF

A server-side `fetch`, `axios`, `requests.get` or similar whose URL (or host) comes from the user: link previews, webhooks the user configures, image proxies, "import from URL", PDF/screenshot services. Real problem unless there is an allow-list of hosts, or the address is resolved and private, loopback, link-local (169.254.169.254 cloud metadata) and internal ranges are refused, redirects are not followed blindly, and only http(s) is allowed. A fixed base URL from an environment variable is fine.

## 5. XSS and unsafe HTML

`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `document.write`, markdown rendered to HTML, `rehype-raw`/`allowDangerousHtml`. Real problem when the value can contain user, third-party or model-generated text and is not sanitized (DOMPurify or equivalent). JSON-LD built with `JSON.stringify` from your own static data is normal and fine; from user data you must also escape `<`. Frameworks escape by default: plain `{value}` in JSX is safe. Also check `href={userValue}` (`javascript:` URLs) and `target=_blank` without `rel`.

## 6. Open redirects

A redirect target from the query or body (`next`, `redirect`, `returnTo`, `callbackUrl`, `url`) used in `redirect()`, `NextResponse.redirect`, `res.redirect`, `window.location`. Real problem unless it is forced to a relative path that starts with a single `/` (and not `//` or `/\`) or checked against an allow-list. `origin + next` is *not* safe (`@evil.com`). Highest risk on login and OAuth callbacks (phishing, token leakage).

## 7. Uploads and path traversal

Uploads: check server-side type (not just the extension or the client's content-type), size, the stored name (generate it; never use the user's name as a path), where it is stored (a private bucket or outside the web root; not served with an executable type), and that the file is tied to its owner. SVG and HTML uploads served from your origin are XSS. Path traversal: a user value in `readFile`, `sendFile`, `createReadStream`, `unlink`, or a path join; fix with `path.basename`, resolving then checking the base directory, or by mapping ids to files.

## 8. Rate limits and abuse

Needed on: login, signup, password reset, OTP and magic-link send and verify (brute force and SMS/email pumping), anything that sends email or SMS, anything that calls a paid model, and expensive queries. Real problem when there is no limiter on the route, in middleware, or at the platform (Cloudflare, Vercel firewall); say which you could not see. A limiter library installed but unused on the route is a finding. OTPs need attempt limits and expiry, not just request limits.

## 9. Webhooks

Stripe, GitHub, Clerk/Svix, PayPal, Slack, Twilio and others sign their requests. The handler must verify the signature against the **raw** body (`await req.text()`, not parsed JSON) with the shared secret before acting, ideally with a timestamp check. Unsigned webhook handlers that change orders, credits or plans are critical. Also check idempotency (the same event twice must not double-credit).

## 10. Cookies, sessions, tokens, CORS, CSRF

- Session cookies: `HttpOnly`, `Secure`, `SameSite=Lax` or `Strict`, sensible expiry. Tokens in `localStorage` are readable by any XSS: medium unless there is also an XSS.
- JWT: verify, do not just decode; pin the algorithm; check expiry; a strong secret that is not in the repo; never accept `none`.
- Password and token handling: bcrypt/argon2/scrypt, not MD5/SHA1; `crypto.randomBytes` or `randomUUID`, not `Math.random`, for tokens and OTPs.
- CORS: `*` with credentials, or reflecting any `Origin`, on routes that use cookies. `*` alone on a public read-only API is fine.
- CSRF: cookie-authenticated state-changing routes need SameSite plus a token or origin check (framework defaults may cover server actions; say so if so).

## 11. Supabase

- Every table in `public` that the client can reach needs RLS enabled **and** policies that scope rows to the owner (`auth.uid() = user_id`) or tenant. Policies with `using (true)` or `with check (true)` for `anon`/`authenticated` on private data are critical. Use the `tables` cross-reference from the map: tables used in code with no RLS.
- `service_role` key: server-only, never in a `NEXT_PUBLIC_` variable or browser code. Every route using it must check the caller itself, because RLS no longer protects anything.
- Storage buckets: public buckets expose every object; check storage policies. `SECURITY DEFINER` functions need `set search_path` and must check the caller. Views bypass RLS unless `security_invoker`. Do not trust `user_metadata` for roles (users can edit it); use `app_metadata` or a table.

## 12. Firebase

`firestore.rules`, `storage.rules`, `database.rules.json`: `allow read, write: if true` is critical; `request.auth != null` alone means any signed-in user can read everything. Rules must tie documents to `request.auth.uid`. Admin SDK or service-account JSON must never be in client code.

## 13. Secrets in the client bundle

`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, `PUBLIC_*` variables are shipped to every visitor. They must hold only public values (a Supabase anon key, a Stripe publishable key, a site URL). Anything named secret/private/service/admin, or a model key, there is a leak. `local-check.mjs` reports these; confirm in code what each is used for. Leaked keys must be rotated at the provider.

## 14. Business-logic trust

Values the client sends but the server must decide: price, discount, quantity limits, `userId`, `role`, `plan`, `isAdmin`, `status`, step order (skipping payment). Example: a checkout that takes `price` from the request body and gives it to Stripe. No pattern finds these; read the money and permission flows end to end.

## 15. LLM and AI features

- API keys or SDKs with `dangerouslyAllowBrowser` in browser code: critical (the key is public). Calls must go through your server.
- Unbounded spend: no `max_tokens`, no auth, no per-user rate limit or budget on a route that calls a paid model: anyone can run up the bill.
- Prompt injection: user, web or document text reaching a model that can call tools. Tools must be least-privilege, take validated arguments, act only as the signed-in user, and never run SQL, shell or arbitrary URLs from model output. Text from fetched pages, emails or files is untrusted.
- User text concatenated into the system prompt: keep instructions and data separate.
- Model output is untrusted: do not render it as HTML, run it, or use it as a path, URL or query without validation.
- Do not log full prompts containing personal data without a reason.

## 16. Dependencies and supply chain (only with consent)

`npm audit`, `pip-audit` etc. run only if the user said yes. Report what is exploitable in how the app uses the package, not just the advisory count. Also look at install scripts and unpinned `latest` versions.

## Severity guide

- **Critical**: anyone on the internet can read or change other people's data, take over accounts, spend money, or run code, with no special access.
- **High**: the same, but needs a normal account or one extra step.
- **Medium**: a real weakness that needs another bug, luck or an unusual position to hurt.
- **Low**: hardening, defense in depth.

## Reporting rules

One root cause is one finding (list every file). Always include `file:line`, why it matters in plain words, severity, and a concrete fix. Say what you could not verify (a setting in a provider dashboard, a firewall rule, code you did not read). Never claim the app is secure; say what was checked.

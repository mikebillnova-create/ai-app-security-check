# App Security Check — static bundle report

- Bundle: `acme-bookings-export` · hash `001a0fe00dfab0359f4bd2014bc5625b` · 8/8 files scanned
- Scanner 0.1.0 · ruleset `5747312488d4cb97` · 2026-11-27T04:31:43+00:00 · network: none

## Scorecard

| Priority | Findings |
|---|---:|
| P1 | 12 |
| P2 | 6 |
| P3 | 3 |

Status: 0 confirmed · 21 need validation · 0 rejected.

## Findings

| ID | Priority | Status | Finding | Location |
|---|---|---|---|---|
| F001 | P1 | needs_validation | Environment file shipped in the bundle | `.env:1` |
| F002 | P1 | needs_validation | Agent tool with dangerous capability | `agent/agent.py:2` |
| F003 | P1 | needs_validation | Agent tool with dangerous capability | `agent/agent.py:2` |
| F005 | P1 | needs_validation | Secret in client-side code | `dist/assets/index-3f2a.js:1` |
| F006 | P1 | needs_validation | Supabase service-role JWT in bundle | `dist/assets/index-3f2a.js:2` |
| F010 | P1 | needs_validation | Secret in a prompt template or log | `prompts/support.txt:1` |
| F013 | P1 | needs_validation | SQL built from interpolated strings | `server/api.js:3` |
| F015 | P1 | needs_validation | Service-role key referenced in client code | `src/lib/supabase.ts:1` |
| F016 | P1 | needs_validation | Token verification switched off | `supabase/config.toml:2` |
| F017 | P1 | needs_validation | Write privileges granted to anon | `supabase/migrations/001_init.sql:5` |
| F020 | P1 | needs_validation | Write policy that always passes | `supabase/migrations/001_init.sql:6` |
| F021 | P1 | needs_validation | Table created without row-level security | `supabase/migrations/001_init.sql:2` |
| F004 | P2 | needs_validation | Untrusted input placed in the system prompt | `agent/agent.py:1` |
| F008 | P2 | needs_validation | Raw HTML injection sink | `dist/assets/index-3f2a.js:3` |
| F011 | P2 | needs_validation | Permissive CORS | `server/api.js:1` |
| F012 | P2 | needs_validation | Debug route or debug mode | `server/api.js:2` |
| F014 | P2 | needs_validation | Sensitive value written to logs | `server/api.js:4` |
| F018 | P2 | needs_validation | SECURITY DEFINER function without fixed search_path | `supabase/migrations/001_init.sql:7` |
| F007 | P3 | needs_validation | Admin or internal route | `dist/assets/index-3f2a.js:5` |
| F009 | P3 | needs_validation | Role check in client code | `dist/assets/index-3f2a.js:4` |
| F019 | P3 | needs_validation | Public read policy | `supabase/migrations/001_init.sql:4` |

### F001 · Environment file shipped in the bundle

- Where: `.env` line 1 (server/config)
- Evidence (secrets redacted): `STRIPE_SECRET_KEY=[REDACTED:stripe_secret:6df2249b338a]`
- Credential type `stripe_secret`, fingerprint `6df2249b338a` (value not stored)
- Why it matters: An exported .env usually holds live credentials.
- How to validate: Confirm with the owner which values are live.
- Fix: Remove .env files from exports and builds; rotate what was exposed.
- Status: **needs_validation** · fingerprint `6dc5ffecb5e7d618`

### F002 · Agent tool with dangerous capability

- Where: `agent/agent.py` line 2 (server/config)
- Evidence (secrets redacted): `tools = [PythonREPLTool(), {"name": "send_email", "description": "send mail to anyone"}]`
- Why it matters: If untrusted text reaches the model, prompt injection can drive this tool (send, delete, pay, run code).
- How to validate: List every tool, its scope and whether a human confirms; replay an injected instruction in a test document.
- Fix: Least privilege per tool, allow-lists for recipients and paths, human confirmation for irreversible actions, and never let untrusted content trigger privileged tools.
- Status: **needs_validation** · fingerprint `e1ce25cb4633e3a1`

### F003 · Agent tool with dangerous capability

- Where: `agent/agent.py` line 2 (server/config)
- Evidence (secrets redacted): `tools = [PythonREPLTool(), {"name": "send_email", "description": "send mail to anyone"}]`
- Why it matters: If untrusted text reaches the model, prompt injection can drive this tool (send, delete, pay, run code).
- How to validate: List every tool, its scope and whether a human confirms; replay an injected instruction in a test document.
- Fix: Least privilege per tool, allow-lists for recipients and paths, human confirmation for irreversible actions, and never let untrusted content trigger privileged tools.
- Status: **needs_validation** · fingerprint `490703f4257c8d6e`

### F005 · Secret in client-side code

- Where: `dist/assets/index-3f2a.js` line 1 (client-side)
- Evidence (secrets redacted): `const OPENAI_KEY = "[REDACTED:openai_key:57aba91804a0]";`
- Credential type `openai_key`, fingerprint `57aba91804a0` (value not stored)
- Why it matters: Anyone who opens the site can copy this credential.
- How to validate: Confirm with the owner whether the credential is live; never test it yourself.
- Fix: Rotate the credential now, move the call to a server function and keep the key in server env.
- Status: **needs_validation** · fingerprint `ee092b906e28cda7`

### F006 · Supabase service-role JWT in bundle

- Where: `dist/assets/index-3f2a.js` line 2 (client-side)
- Evidence (secrets redacted): `const admin = createClient(SUPABASE_URL, "[REDACTED:jwt:726cde8eca2e]");`
- Credential type `jwt:service_role`, fingerprint `726cde8eca2e` (value not stored)
- Why it matters: This key bypasses every row-level security policy.
- How to validate: Decoded payload says role=service_role; confirm with the owner whether the project is live.
- Fix: Rotate the JWT secret / service key and keep it server-side only.
- Status: **needs_validation** · fingerprint `e12aca97a5e97709`

### F010 · Secret in a prompt template or log

- Where: `prompts/support.txt` line 1 (server/config)
- Evidence (secrets redacted): `Use this key when calling the model: [REDACTED:anthropic_key:5037f9413bfd]`
- Credential type `anthropic_key`, fingerprint `5037f9413bfd` (value not stored)
- Why it matters: Prompts and logs travel to model providers and log stores.
- How to validate: Confirm with the owner whether the credential is live.
- Fix: Rotate; strip secrets from prompts and logs.
- Status: **needs_validation** · fingerprint `e90043475975d48f`

### F013 · SQL built from interpolated strings

- Where: `server/api.js` line 3 (server/config)
- Evidence (secrets redacted): `const r = await db.query('SELECT * FROM users WHERE email = '${req.body.email}'');`
- Why it matters: Interpolated SQL is the classic injection path.
- How to validate: Trace whether user input reaches the interpolation; test with a quote in the test environment.
- Fix: Use parameterised queries or the query builder.
- Status: **needs_validation** · fingerprint `4d0a9a5f365aeaef`

### F015 · Service-role key referenced in client code

- Where: `src/lib/supabase.ts` line 1 (client-side)
- Evidence (secrets redacted): `export const sb = createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);`
- Why it matters: The service-role key bypasses all row-level security. In a browser bundle anyone can read it.
- How to validate: Check whether the variable resolves to a real value in the built bundle.
- Fix: Use the service-role key only in server code or edge functions; the client uses the anon key.
- Status: **needs_validation** · fingerprint `f47528aab00b6bc5`

### F016 · Token verification switched off

- Where: `supabase/config.toml` line 2 (server/config)
- Evidence (secrets redacted): `verify_jwt = false`
- Why it matters: Endpoints without signature checks accept forged identities.
- How to validate: Call the function without or with a forged token in the test environment.
- Fix: Turn verification on; if a webhook must be public, verify its own signature.
- Status: **needs_validation** · fingerprint `658c05fe0b99f173`

### F017 · Write privileges granted to anon

- Where: `supabase/migrations/001_init.sql` line 5 (server/config)
- Evidence (secrets redacted): `grant insert, update on bookings to anon;`
- Why it matters: Unauthenticated visitors can write or delete data.
- How to validate: Attempt an insert with the anon key in the test environment.
- Fix: Revoke and grant only what the RLS policies need.
- Status: **needs_validation** · fingerprint `f9928c3ed5b0644e`

### F020 · Write policy that always passes

- Where: `supabase/migrations/001_init.sql` line 6 (server/config)
- Evidence (secrets redacted): `create policy "anyone books" on bookings for insert with check (true);`
- Why it matters: A policy of `true` on insert, update, delete or all is RLS in name only: everyone passes.
- How to validate: Write as another user or with the anon key in the test environment.
- Fix: Scope the policy, e.g. `with check (auth.uid() = user_id)`.
- Status: **needs_validation** · fingerprint `d4fc9a040abfbcd2`

### F021 · Table created without row-level security

- Where: `supabase/migrations/001_init.sql` line 2 (server/config)
- Evidence (secrets redacted): `create table bookings (id uuid primary key, user_id uuid, total numeric);`
- Why it matters: With the public anon key anyone can read every row of a table without RLS (class of CVE-2025-48757).
- How to validate: Query the table with the anon key in the test environment.
- Fix: `alter table ... enable row level security;` plus policies scoped to auth.uid().
- Status: **needs_validation** · fingerprint `0198f066e92a8a89`

### F004 · Untrusted input placed in the system prompt

- Where: `agent/agent.py` line 1 (server/config)
- Evidence (secrets redacted): `system_prompt = f"You are the booking assistant. Page context: {page_content}"`
- Why it matters: Text from users, web pages or e-mails in the system role carries the authority of the developer.
- How to validate: Feed a test document with an embedded instruction and watch the model's behaviour.
- Fix: Keep instructions static; pass untrusted text as clearly delimited user content and treat model output as untrusted.
- Status: **needs_validation** · fingerprint `ee210c3214b803c7`

### F008 · Raw HTML injection sink

- Where: `dist/assets/index-3f2a.js` line 3 (client-side)
- Evidence (secrets redacted): `<div dangerouslySetInnerHTML={{ __html: post.body }} />`
- Why it matters: If any user or model output reaches this sink, an attacker can run script in other users' sessions.
- How to validate: Trace the value into the sink; try a harmless <img src=x onerror=alert(1)> in the test environment.
- Fix: Render text with textContent or the framework's escaping; sanitise with DOMPurify when HTML is required.
- Status: **needs_validation** · fingerprint `1d09d3db70de793e`

### F011 · Permissive CORS

- Where: `server/api.js` line 1 (server/config)
- Evidence (secrets redacted): `app.use(cors());`
- Why it matters: Any website can call this API from a visitor's browser; with credentials that is account takeover territory.
- How to validate: Send a request with an unknown Origin header in the test environment and inspect the response headers.
- Fix: Allow-list the exact front-end origins; never combine a wildcard with credentials.
- Status: **needs_validation** · fingerprint `8154263a8c8d10e0`

### F012 · Debug route or debug mode

- Where: `server/api.js` line 2 (server/config)
- Evidence (secrets redacted): `app.get('/api/debug', (req, res) => res.json(process.env));`
- Why it matters: Debug and admin surfaces often skip authentication or leak stack traces and configuration.
- How to validate: Request the route without a session in the test environment.
- Fix: Remove debug routes from production builds; put admin routes behind server-side role checks.
- Status: **needs_validation** · fingerprint `ad0aa7390d76e6ac`

### F014 · Sensitive value written to logs

- Where: `server/api.js` line 4 (server/config)
- Evidence (secrets redacted): `console.log("login attempt", email, password);`
- Why it matters: Logs are copied to more places and kept longer than the data they mention.
- How to validate: Check what the variable holds at runtime and where logs are shipped.
- Fix: Log identifiers, never the secret or personal value.
- Status: **needs_validation** · fingerprint `cc7cd17d4f333f53`

### F018 · SECURITY DEFINER function without fixed search_path

- Where: `supabase/migrations/001_init.sql` line 7 (server/config)
- Evidence (secrets redacted): `create function public.admin_stats() returns json language sql security definer as $$ select json_agg(p) from profiles p $$;`
- Why it matters: A definer function runs with its owner's rights; an unset search_path can be hijacked.
- How to validate: Inspect the function body and who may execute it.
- Fix: Add `set search_path = ''` and schema-qualify every object.
- Status: **needs_validation** · fingerprint `23a25eaa69f0b60b`

### F007 · Admin or internal route

- Where: `dist/assets/index-3f2a.js` line 5 (client-side)
- Evidence (secrets redacted): `router.push("/admin/users");`
- Why it matters: Admin surfaces are only as safe as the server-side check behind them.
- How to validate: Request the route and its API calls as a normal user in the test environment.
- Fix: Enforce the admin role on the server or in RLS, not only in the router.
- Status: **needs_validation** · fingerprint `2e57f2a419146c4d`

### F009 · Role check in client code

- Where: `dist/assets/index-3f2a.js` line 4 (client-side)
- Evidence (secrets redacted): `if (user.role === "admin") showAdminPanel();`
- Why it matters: A client-side role check is a UI hint, not access control; the API must enforce the same rule.
- How to validate: Call the underlying API or table directly as a normal user in the test environment.
- Fix: Enforce roles in RLS policies or server code; keep the client check only for display.
- Status: **needs_validation** · fingerprint `8c0689ab9a8b1f58`

### F019 · Public read policy

- Where: `supabase/migrations/001_init.sql` line 4 (server/config)
- Evidence (secrets redacted): `create policy "read all" on profiles for select using (true);`
- Why it matters: Everyone, including visitors with only the anon key, can read every row of this table.
- How to validate: Confirm with the owner that every column of this table is meant to be public.
- Fix: Keep it only for truly public data; otherwise scope it to auth.uid() or move private columns out.
- Status: **needs_validation** · fingerprint `dcfe43ea182f39ff`

## Limits of this check

This is a static review of the files you exported, run offline. Every finding stays *needs validation* until it is reproduced in a test environment you control, with your written consent. A clean static scan is not proof that the app is secure: business logic, live configuration and third-party services are outside this scan. Credential values were never copied; only their type, location and a one-way fingerprint are recorded.

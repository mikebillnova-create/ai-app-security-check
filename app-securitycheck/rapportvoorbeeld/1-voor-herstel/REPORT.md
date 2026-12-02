# App Security Check — static bundle report

- Bundle: `1-voor-herstel` · hash `9c5209c38b0ae2548d9895f0da2c6eb4` · 5/5 files scanned
- Scanner 0.1.0 · ruleset `1a554a7ec2f8ed49` · 2026-12-02T20:06:08+00:00 · network: none

## Scorecard

| Priority | Findings |
|---|---:|
| P1 | 5 |
| P2 | 4 |
| P3 | 3 |

Status: 0 confirmed · 12 need validation · 0 rejected.

## Findings

| ID | Priority | Status | Finding | Location |
|---|---|---|---|---|
| F001 | P1 | needs_validation | Supabase service-role JWT in bundle | `.env:2` |
| F002 | P1 | needs_validation | Supabase service-role JWT in bundle | `dist/assets/index-8c1f.js:1` |
| F006 | P1 | needs_validation | Secret in a prompt template or log | `prompts/support.txt:2` |
| F009 | P1 | needs_validation | SQL built from interpolated strings | `server/api.js:3` |
| F012 | P1 | needs_validation | Table created without row-level security | `supabase/migrations/001_init.sql:1` |
| F004 | P2 | needs_validation | Raw HTML injection sink | `dist/assets/index-8c1f.js:3` |
| F007 | P2 | needs_validation | Permissive CORS | `server/api.js:1` |
| F008 | P2 | needs_validation | Debug route or debug mode | `server/api.js:2` |
| F010 | P2 | needs_validation | Sensitive value written to logs | `server/api.js:5` |
| F003 | P3 | needs_validation | Admin or internal route | `dist/assets/index-8c1f.js:5` |
| F005 | P3 | needs_validation | Role check in client code | `dist/assets/index-8c1f.js:4` |
| F011 | P3 | needs_validation | Public read policy | `supabase/migrations/001_init.sql:4` |

### F001 · Supabase service-role JWT in bundle

- Where: `.env` line 2 (server/config)
- Evidence (secrets redacted): `SUPABASE_SERVICE_ROLE_KEY=[REDACTED:jwt:cddfa8f97499]`
- Credential type `jwt:service_role`, fingerprint `cddfa8f97499` (value not stored)
- Why it matters: This key bypasses every row-level security policy.
- How to validate: Decoded payload says role=service_role; confirm with the owner whether the project is live.
- Fix: Rotate the JWT secret / service key and keep it server-side only.
- Status: **needs_validation** · fingerprint `4527d8a0f9566f57`

### F002 · Supabase service-role JWT in bundle

- Where: `dist/assets/index-8c1f.js` line 1 (client-side)
- Evidence (secrets redacted): `const SERVICE_KEY = "[REDACTED:jwt:cddfa8f97499]";`
- Credential type `jwt:service_role`, fingerprint `cddfa8f97499` (value not stored)
- Why it matters: This key bypasses every row-level security policy.
- How to validate: Decoded payload says role=service_role; confirm with the owner whether the project is live.
- Fix: Rotate the JWT secret / service key and keep it server-side only.
- Status: **needs_validation** · fingerprint `fc8c4261470b93fc`

### F006 · Secret in a prompt template or log

- Where: `prompts/support.txt` line 2 (server/config)
- Evidence (secrets redacted): `API-sleutel voor de escalatie: [REDACTED:openai_key:051f4ba13183]`
- Credential type `openai_key`, fingerprint `051f4ba13183` (value not stored)
- Why it matters: Prompts and logs travel to model providers and log stores.
- How to validate: Confirm with the owner whether the credential is live.
- Fix: Rotate; strip secrets from prompts and logs.
- Status: **needs_validation** · fingerprint `35d565ec767e9ffa`

### F009 · SQL built from interpolated strings

- Where: `server/api.js` line 3 (server/config)
- Evidence (secrets redacted): `const q = "SELECT * FROM klanten WHERE email='" + req.body.email + "'";`
- Why it matters: Interpolated SQL is the classic injection path.
- How to validate: Trace whether user input reaches the interpolation; test with a quote in the test environment.
- Fix: Use parameterised queries or the query builder.
- Status: **needs_validation** · fingerprint `7f8016a601093d38`

### F012 · Table created without row-level security

- Where: `supabase/migrations/001_init.sql` line 1 (server/config)
- Evidence (secrets redacted): `create table klanten (id uuid primary key, email text, plan text);`
- Why it matters: With the public anon key anyone can read every row of a table without RLS (class of CVE-2025-48757).
- How to validate: Query the table with the anon key in the test environment.
- Fix: `alter table ... enable row level security;` plus policies scoped to auth.uid().
- Status: **needs_validation** · fingerprint `0efaf125615b67a8`

### F004 · Raw HTML injection sink

- Where: `dist/assets/index-8c1f.js` line 3 (client-side)
- Evidence (secrets redacted): `<div dangerouslySetInnerHTML={{ __html: post.body }} />`
- Why it matters: If any user or model output reaches this sink, an attacker can run script in other users' sessions.
- How to validate: Trace the value into the sink; try a harmless <img src=x onerror=alert(1)> in the test environment.
- Fix: Render text with textContent or the framework's escaping; sanitise with DOMPurify when HTML is required.
- Status: **needs_validation** · fingerprint `55151d583139f91f`

### F007 · Permissive CORS

- Where: `server/api.js` line 1 (server/config)
- Evidence (secrets redacted): `app.use(cors({ origin: "*" }));`
- Why it matters: Any website can call this API from a visitor's browser; with credentials that is account takeover territory.
- How to validate: Send a request with an unknown Origin header in the test environment and inspect the response headers.
- Fix: Allow-list the exact front-end origins; never combine a wildcard with credentials.
- Status: **needs_validation** · fingerprint `7bd1d50af0a94c45`

### F008 · Debug route or debug mode

- Where: `server/api.js` line 2 (server/config)
- Evidence (secrets redacted): `app.get("/api/debug/env", (req, res) => res.json({ env: process.env }));`
- Why it matters: Debug and admin surfaces often skip authentication or leak stack traces and configuration.
- How to validate: Request the route without a session in the test environment.
- Fix: Remove debug routes from production builds; put admin routes behind server-side role checks.
- Status: **needs_validation** · fingerprint `1830e30b6d11c6ef`

### F010 · Sensitive value written to logs

- Where: `server/api.js` line 5 (server/config)
- Evidence (secrets redacted): `console.log("login", req.headers.authorization);`
- Why it matters: Logs are copied to more places and kept longer than the data they mention.
- How to validate: Check what the variable holds at runtime and where logs are shipped.
- Fix: Log identifiers, never the secret or personal value.
- Status: **needs_validation** · fingerprint `a439ec3a9fa473ef`

### F003 · Admin or internal route

- Where: `dist/assets/index-8c1f.js` line 5 (client-side)
- Evidence (secrets redacted): `router.push("/api/internal/klanten");`
- Why it matters: Admin surfaces are only as safe as the server-side check behind them.
- How to validate: Request the route and its API calls as a normal user in the test environment.
- Fix: Enforce the admin role on the server or in RLS, not only in the router.
- Status: **needs_validation** · fingerprint `5ed0e066ddca48b6`

### F005 · Role check in client code

- Where: `dist/assets/index-8c1f.js` line 4 (client-side)
- Evidence (secrets redacted): `if (localStorage.getItem("role") === "admin") { toonBeheer(); }`
- Why it matters: A client-side role check is a UI hint, not access control; the API must enforce the same rule.
- How to validate: Call the underlying API or table directly as a normal user in the test environment.
- Fix: Enforce roles in RLS policies or server code; keep the client check only for display.
- Status: **needs_validation** · fingerprint `c4d603f53f7dd742`

### F011 · Public read policy

- Where: `supabase/migrations/001_init.sql` line 4 (server/config)
- Evidence (secrets redacted): `create policy lees_alles on klanten for select using (true);`
- Why it matters: Everyone, including visitors with only the anon key, can read every row of this table.
- How to validate: Confirm with the owner that every column of this table is meant to be public.
- Fix: Keep it only for truly public data; otherwise scope it to auth.uid() or move private columns out.
- Status: **needs_validation** · fingerprint `4d54518e8fa9651e`

## Limits of this check

This is a static review of the files you exported, run offline. Every finding stays *needs validation* until it is reproduced in a test environment you control, with your written consent. A clean static scan is not proof that the app is secure: business logic, live configuration and third-party services are outside this scan. Credential values were never copied; only their type, location and a one-way fingerprint are recorded.

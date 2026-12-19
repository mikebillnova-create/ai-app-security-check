# AI App Security Check

Offline security checks for apps built with **Lovable, Bolt, Supabase, Bubble or n8n**, and for **AI agents** with tools.
Plus three small vulnerable labs that show the attack and the fix, each with a self-test.

> Only scan and test systems you own or have written permission to test.

## Why

AI builders give you a working app with a database in an afternoon. The front end talks to that database with a public key, and
what keeps users' data private is row-level security (RLS). When RLS is missing, or a policy says `using (true)`, that public key
reads everything. It has a CVE number: [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) (CVSS 9.3; disputed by
the vendor, who says each builder is responsible for their own settings). Agents add a second class of problems: tools that send,
pay or delete, driven by text the model read somewhere (OWASP Top 10 for LLM Applications, LLM01 prompt injection).

## The scanner

```bash
python3 scan_bundle.py path/to/exported-app --out report/
python3 scan_bundle.py path/to/fixed-app --out report2/ --compare report/findings.json   # re-test
```

- **No network.** It reads the files you exported, nothing else.
- **Secrets are never stored**: only the type, the location and a one-way fingerprint.
- **Every finding starts as `needs_validation`.** A pattern in code is a lead, not a vulnerability. Mark findings `confirmed` or
  `rejected` after reproducing them, with `--validated validations.json`.
- Output: `findings.json`, `REPORT.md` (scorecard, evidence, how to validate, fix) and `scope-manifest.json` (file hashes).

Checks include: secrets in client-side code, Supabase service-role keys and references in the front end, tables without RLS,
always-true write policies, public read policies, write grants to `anon`, `SECURITY DEFINER` without `search_path`, interpolated
SQL, permissive CORS, debug and admin routes, raw-HTML sinks, client-only role checks, disabled JWT verification, dangerous agent
tools, untrusted text in system prompts, and sensitive values in logs.

See [`examples/sample-report/`](examples/sample-report/) for a fully synthetic app (fake keys, fake users): **12 findings before
the fix, 0 open after the re-test** (`Fixed: 12 · still open: 0 · new: 0`). Rebuild it yourself:

```bash
python3 app-securitycheck/rapportvoorbeeld/maken/maak_voorbeeld.py   # writes the synthetic app (git-ignored) and its reports
python3 scan_bundle.py app-securitycheck/rapportvoorbeeld/voorbeeldapp/before-fix --out before/
python3 scan_bundle.py app-securitycheck/rapportvoorbeeld/voorbeeldapp/after-fix --out after/ --compare before/findings.json
```

For agents: [sample report of an AI e-mail assistant test (PDF)](https://ai-app-security.pages.dev/SAMPLE-REPORT-AI-AGENT-TEST.pdf),
built on lab 03: one critical and one high finding, both closed in the re-test.

```bash
python3 -m unittest discover -s tests   # 14 tests: every rule fires on a leaky fixture, nothing on a clean one, no secret values in output, both scanner copies report the same
```

## The labs

| Lab | Attack | Fix | Run |
|---|---|---|---|
| `labs/01-missing-rls` | With only the public key a visitor reads every profile (real Postgres via PGlite) | RLS + one policy: visitor sees 0 rows, a user sees only their own | `npm i && npm run lab1` |
| `labs/02-key-in-bundle` | The model API key is readable in the shipped JavaScript | Server-side proxy with a rate limit | `python3 labs/02-key-in-bundle/lab.py --selftest` |
| `labs/03-prompt-injection-agent` | A newsletter makes an e-mail agent mail the inbox to an outside address | A default-deny tool gate: allow-listed tools and recipients, owner confirmation after untrusted input | `python3 labs/03-prompt-injection-agent/lab.py --selftest` |

Lab 03 uses a simulator that follows instructions found in what it reads; `--live` runs the same scenario against any
OpenAI-compatible model. The defence lives in code, so it holds whichever model you use.

## Write-ups

Each one walks through a lab in this repo: the attack, the fix and the test that keeps the fix in place.

- [One public key, every user's data: the Supabase mistake AI app builders keep making](writeups/supabase-public-key-rls.md) (lab 01)
- [Your OpenAI key is sitting in the JavaScript every visitor downloads](writeups/openai-key-in-javascript-bundle.md) (lab 02)
- [A newsletter told my AI assistant to mail my inbox to a stranger. It did.](writeups/prompt-injection-newsletter-agent.md) (lab 03)

## Want someone to check your app?

I'm Mike Dufour; I test AI-built apps and agents. **Free exposure check** (only what's already public: e-mail settings, headers,
keys in your site's JavaScript) and fixed-price checks: **https://ai-app-security.pages.dev**
Free list: [25 security checks for your AI-built app (PDF)](https://ai-app-security.pages.dev/CHECKLIST-25.pdf).

MIT licence.

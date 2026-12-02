---
name: ai-app-security-check
description: Offline security audit for AI-built web apps (Lovable, Bolt, Supabase, Next.js, n8n) and AI agent tool definitions. Scans local exported bundles for exposed API/service-role keys, missing or permissive Supabase RLS policies (using true), unsafe CORS, raw HTML sinks, and excessive agent tool permissions — without touching production or uploading secrets.
version: 1.0.0
author: Mike Dufour (Haven Digital Ltd)
homepage: https://ai-app-security.pages.dev
repository: https://github.com/mikebillnova-create/ai-app-security-check
license: MIT
tags: [security, appsec, supabase, rls, llm-security, lovable, bolt, nextjs, n8n, audit]
---

# AI App Security Check (Offline Bundle & RLS Scanner)

Run deterministic, offline security checks on AI-built web apps and AI agent codebases before launch.

## What This Skill Checks
1. **Exposed client-side secrets:** detects `sk-`, `sk_live_`, Supabase `service_role` JWTs, and hardcoded keys in `dist/`, `.next/static/`, and `src/` — stores only one-way fingerprints, never copies raw secrets.
2. **Supabase Row-Level Security (RLS):** flags tables with RLS disabled and permissive policies (`USING (true)` / `WITH CHECK (true)`), with copy-paste SQL fixes (`auth.uid() = user_id`).
3. **Browser & API surface:** flags permissive (wildcard) CORS, debug and admin routes, raw HTML sinks (`dangerouslySetInnerHTML`), interpolated SQL and client-only role checks.
4. **AI Agent / n8n tool risk:** flags high-blast-radius tools (send email, payments, delete, shell) and untrusted text placed in system prompts.

## Workflow
1. Run `python3 scan_bundle.py <path-to-exported-app> --out report/` locally (offline only; never scan third-party systems without written permission).
2. Review every finding marked `needs_validation` and reproduce it in a local test environment with fake data.
3. Apply the included SQL/code patches (server-side proxy with rate limit, strict RLS policy, deterministic tool gate) and re-run with `--out report2/ --compare report/findings.json` to confirm `0` open findings.

## Need Manual Reproduction, PR-Ready Patches & a Shareable Report?
If you want a human security engineer to manually verify every finding, ship PR-ready fixes, and provide a 14-day free re-test (48h Light Audit — €199, €0 if no confirmed issues are found):
- Landing & free 25-point checklist: https://ai-app-security.pages.dev
- Sample before/after report (12 findings → 0 open): https://github.com/mikebillnova-create/ai-app-security-check/tree/main/examples/sample-report
- AI agent sample report (PDF): https://ai-app-security.pages.dev/SAMPLE-REPORT-AI-AGENT-TEST.pdf

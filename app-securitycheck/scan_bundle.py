#!/usr/bin/env python3
"""scan_bundle.py — offline statische check van een door de klant geëxporteerde app-bundle.

Gebruik:
  scan_bundle.py BUNDLE_DIR --out OUT_DIR [--validated validations.json] [--compare OUD/findings.json]

Uitvoer in OUT_DIR: findings.json, REPORT.md, scope-manifest.json (en RETEST.md bij --compare).
Grenzen (spec 24-11): geen netwerk; geheimen nooit als waarde, alleen type + fingerprint + vindplaats;
elke bevinding is `needs_validation` tot een mens of lokale reproductie haar via --validated
`confirmed` of `rejected` maakt; severity bestaat alleen voor `confirmed`.
"""
import argparse, base64, datetime, hashlib, json, pathlib, re, sys

VERSION = "0.1.0"
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
MAX_BYTES = 5 * 1024 * 1024
CLIENT_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte", ".map"}
SERVER_HINT = ("api/", "server/", "backend/", "functions/", "supabase/functions/", "edge/", "lambda/")
DOC_EXT = {".md", ".markdown", ".rst", ".txt"}  # documenten: alleen geheimen zoeken, geen codepatronen
CLIENT_HINT = ("dist/", "build/", "public/", ".next/static/", "src/", "app/", "components/", "pages/")

SECRET_PATTERNS = [  # (type, regex); volgorde telt: specifiek vóór generiek
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("openai_key", r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),
    ("stripe_secret", r"(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    # Replaces the service_role JWT; sb_publishable_ is public. The lookaheads drop identifiers and placeholders:
    # a tail that is all lower case or all upper case (sb_secret_key_for_..., sb_secret_xxxx, sb_secret_YOUR_KEY_HERE).
    ("supabase_secret_key", r"sb_secret_(?=[a-z_\-]*[A-Z0-9])(?=[A-Z_\-]*[a-z0-9])[A-Za-z0-9_\-]{20,}"),
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("google_api_key", r"AIza[0-9A-Za-z_\-]{35}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("github_pat", r"github_pat_[A-Za-z0-9_]{50,}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    # Credentials inside a URL or as id:token. The lookahead drops placeholders: a secret part of one repeated character
    # (XXXXXXXX..., 000000...) or an all-zero id; truncated values fall short of the length.
    ("slack_webhook", r"https://hooks\.slack\.com/services/T(?!0{8})[A-Z0-9]{8,}/B[A-Z0-9]{8,}/(?!(.)\1{7})[A-Za-z0-9]{20,}"),
    ("discord_webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{17,20}/(?!(.)\1{7})[A-Za-z0-9_\-]{60,}"),
    ("telegram_bot_token", r"(?<!\d)\d{8,10}:(?!(.)\1{7})[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?:api[_\-]?key|secret[_\-]?key|client[_\-]?secret|auth[_\-]?token|access[_\-]?token|password)"
    r"[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/]{24,})[\"']")

# rule_id: (prioriteit, titel, alleen-client, [regex...], waarom, hoe valideren, herstel)
RULES = {
    "supabase.service_role_ref_client": ("P1", "Service-role key referenced in client code", True,
        [r"SUPABASE_SERVICE_ROLE(?:_KEY)?", r"\bserviceRoleKey\b", r"service_role_key"],
        "The service-role key bypasses all row-level security. In a browser bundle anyone can read it.",
        "Check whether the variable resolves to a real value in the built bundle.",
        "Use the service-role key only in server code or edge functions; the client uses the anon key."),
    "cors.permissive": ("P2", "Permissive CORS", False,
        # 2026-11-28: de \b stond achter de hele groep en doodde daardoor de
        # quote-tak: na `"*"` volgt een spatie en dan is er geen woordgrens.
        # `origin: "*"` — de meest voorkomende vorm — werd dus nooit gemeld.
        [r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*", r"\bcors\(\s*\)",
         r"origin\s*:\s*[\"']\*[\"']", r"origin\s*:\s*\btrue\b"],
        "Any website can call this API from a visitor's browser; with credentials that is account takeover territory.",
        "Send a request with an unknown Origin header in the test environment and inspect the response headers.",
        "Allow-list the exact front-end origins; never combine a wildcard with credentials."),
    "route.admin": ("P3", "Admin or internal route", False,
        [r"[\"'](/(?:admin|internal|api/admin|api/internal)\b[^\"']*)[\"']"],
        "Admin surfaces are only as safe as the server-side check behind them.",
        "Request the route and its API calls as a normal user in the test environment.",
        "Enforce the admin role on the server or in RLS, not only in the router."),
    "route.debug_admin": ("P2", "Debug route or debug mode", False,
        [r"[\"'](/(?:debug|_debug|__debug__|api/debug|graphiql|playground)\b[^\"']*)[\"']",
         r"\bDEBUG\s*=\s*(?:True|1|true)\b", r"\.run\([^)\n]*debug\s*=\s*True"],
        "Debug and admin surfaces often skip authentication or leak stack traces and configuration.",
        "Request the route without a session in the test environment.",
        "Remove debug routes from production builds; put admin routes behind server-side role checks."),
    "xss.html_injection": ("P2", "Raw HTML injection sink", True,
        [r"dangerouslySetInnerHTML", r"\.innerHTML\s*=(?!=)", r"\bv-html\s*=", r"\{@html\s", r"document\.write\("],
        "If any user or model output reaches this sink, an attacker can run script in other users' sessions.",
        "Trace the value into the sink; try a harmless <img src=x onerror=alert(1)> in the test environment.",
        "Render text with textContent or the framework's escaping; sanitise with DOMPurify when HTML is required."),
    "sql.rls_disabled": ("P1", "Row-level security disabled", False,
        [r"(?i)disable\s+row\s+level\s+security"],
        "Without RLS every holder of the public anon key can read or change all rows (class of CVE-2025-48757).",
        "Query the table with the anon key in the test environment.",
        "Enable RLS and add policies scoped to auth.uid()."),
    "sql.grant_anon": ("P1", "Write privileges granted to anon", False,
        [r"(?i)grant\s+(?:all|insert|update|delete)[^;]{0,200}\bto\s+anon\b"],
        "Unauthenticated visitors can write or delete data.",
        "Attempt an insert with the anon key in the test environment.",
        "Revoke and grant only what the RLS policies need."),
    "sql.security_definer_search_path": ("P2", "SECURITY DEFINER function without fixed search_path", False,
        [r"(?is)security\s+definer(?![^;]{0,300}set\s+search_path)"],
        "A definer function runs with its owner's rights; an unset search_path can be hijacked.",
        "Inspect the function body and who may execute it.",
        "Add `set search_path = ''` and schema-qualify every object."),
    "sql.string_built_query": ("P1", "SQL built from interpolated strings", False,
        # 2026-11-28: alleen template-strings en f-strings werden herkend. De
        # meest voorkomende JS-vorm — "SELECT ... " + variabele, los of in een
        # query()-aanroep — kwam er ongemoeid door. Let op: een class als [^"']
        # breekt zodra de query zelf een apostrof bevat (email='...'), dus elk
        # quote-type heeft hier zijn eigen tak die het ándere quote-type toelaat.
        [r"(?i)(?:query|execute|raw|exec)\s*\(\s*`\s*(?:select|insert|update|delete)[^`]*\$\{",
         r"(?i)(?:execute|query)\s*\(\s*f[\"'](?:select|insert|update|delete)[^\"']*\{",
         r"(?i)(?:query|execute|raw)\s*\(\s*\"[^\"\n]*(?:select|insert|update|delete)[^\"\n]*\"\s*\+\s*\w",
         r"(?i)(?:query|execute|raw)\s*\(\s*'[^'\n]*(?:select|insert|update|delete)[^'\n]*'\s*\+\s*\w",
         r"(?i)(?:const|let|var)\s+\w*(?:sql|query|stmt|q)\w*\s*=\s*\"[^\"\n]*(?:select|insert|update|delete)[^\"\n]*\"\s*\+\s*\w",
         r"(?i)(?:const|let|var)\s+\w*(?:sql|query|stmt|q)\w*\s*=\s*'[^'\n]*(?:select|insert|update|delete)[^'\n]*'\s*\+\s*\w"],
        "Interpolated SQL is the classic injection path.",
        "Trace whether user input reaches the interpolation; test with a quote in the test environment.",
        "Use parameterised queries or the query builder."),
    "agent.excessive_permissions": ("P1", "Agent tool with dangerous capability", False,
        [r"\b(?:ShellTool|PythonREPLTool|PythonAstREPLTool)\b", r"allow_dangerous_(?:code|requests)\s*=\s*True",
         r"(?i)[\"']?name[\"']?\s*[:=]\s*[\"'](?:run_shell|shell|exec(?:ute)?_(?:command|sql|code)|run_sql|write_file|delete_\w+|send_email|transfer_funds|make_payment)[\"']",
         r"n8n-nodes-base\.executeCommand"],
        "If untrusted text reaches the model, prompt injection can drive this tool (send, delete, pay, run code).",
        "List every tool, its scope and whether a human confirms; replay an injected instruction in a test document.",
        "Least privilege per tool, allow-lists for recipients and paths, human confirmation for irreversible actions, "
        "and never let untrusted content trigger privileged tools."),
    "prompt_injection.untrusted_in_system_prompt": ("P2", "Untrusted input placed in the system prompt", False,
        [r"(?i)role[\"']?\s*:\s*[\"']system[\"'][^}\n]{0,200}\$\{",
         r"(?i)(?:system_prompt|system|instructions)\s*=\s*f[\"'][^\n]{0,200}\{(?:user|request|req|query|message|page|doc|email|content)"],
        "Text from users, web pages or e-mails in the system role carries the authority of the developer.",
        "Feed a test document with an embedded instruction and watch the model's behaviour.",
        "Keep instructions static; pass untrusted text as clearly delimited user content and treat model output as untrusted."),
    "data.sensitive_in_logs": ("P2", "Sensitive value written to logs", False,
        [r"(?i)(?:console\.(?:log|info|debug|warn|error)|logger\.\w+|logging\.\w+|print)\s*\(([^)\n]{0,160})"],
        "Logs are copied to more places and kept longer than the data they mention.",
        "Check what the variable holds at runtime and where logs are shipped.",
        "Log identifiers, never the secret or personal value."),
    "auth.client_side_role_check": ("P3", "Role check in client code", True,
        # 2026-11-28: alleen `user.role === "admin"` werd herkend. De vorm die
        # in de praktijk net zo vaak voorkomt — de rol uit localStorage halen en
        # in de browser vergelijken — kwam er ongemoeid door.
        [r"(?i)(?:user|profile|session|currentUser)\??\.(?:role|is_?admin|isAdmin)\s*={2,3}\s*[\"']?(?:admin|true)",
         r"(?i)(?:localStorage|sessionStorage)\.getItem\(\s*[\"'](?:role|is_?admin|isAdmin|user_?role)[\"']\s*\)\s*={2,3}\s*[\"']?(?:admin|true)"],
        "A client-side role check is a UI hint, not access control; the API must enforce the same rule.",
        "Call the underlying API or table directly as a normal user in the test environment.",
        "Enforce roles in RLS policies or server code; keep the client check only for display."),
    "auth.jwt_verification_off": ("P1", "Token verification switched off", False,
        [r"(?i)verify_jwt\s*=\s*false", r"(?i)[\"']verify_jwt[\"']\s*:\s*false", r"(?i)verify_signature[\"']?\s*:\s*False",
         r"(?i)algorithms\s*=\s*\[\s*[\"']none[\"']"],
        "Endpoints without signature checks accept forged identities.",
        "Call the function without or with a forged token in the test environment.",
        "Turn verification on; if a webhook must be public, verify its own signature."),
}
SECRET_RULES = {
    "secret.client_side": ("P1", "Secret in client-side code", "Anyone who opens the site can copy this credential.",
        "Confirm with the owner whether the credential is live; never test it yourself.",
        "Rotate the credential now, move the call to a server function and keep the key in server env."),
    "secret.env_file_in_bundle": ("P1", "Environment file shipped in the bundle", "An exported .env usually holds live credentials.",
        "Confirm with the owner which values are live.", "Remove .env files from exports and builds; rotate what was exposed."),
    "secret.in_prompt_or_log": ("P1", "Secret in a prompt template or log", "Prompts and logs travel to model providers and log stores.",
        "Confirm with the owner whether the credential is live.", "Rotate; strip secrets from prompts and logs."),
    "secret.hardcoded": ("P2", "Hard-coded secret in server code", "Hard-coded credentials leak through repos, exports and backups.",
        "Confirm with the owner whether the credential is live.", "Move it to a secret manager or server env; rotate."),
    "supabase.service_role_key": ("P1", "Supabase service-role JWT in bundle", "This key bypasses every row-level security policy.",
        "Decoded payload says role=service_role; confirm with the owner whether the project is live.",
        "Rotate the JWT secret / service key and keep it server-side only."),
    "supabase.secret_key": ("P1", "Supabase secret key in bundle", "This key bypasses every row-level security policy, "
        "wherever it sits in the export.", "Confirm with the owner whether the project is live; never test it yourself.",
        "Revoke the key in the dashboard, create a new one and keep it in server env only."),
    "secret.jwt": ("P3", "Signed token in bundle", "Embedded tokens can grant access until they expire.",
        "Check expiry and audience with the owner.", "Do not ship long-lived tokens in code."),
}


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def is_client(rel):
    low = rel.lower()
    if any(h in low for h in SERVER_HINT):
        return False
    return pathlib.Path(low).suffix in CLIENT_EXT or any(low.startswith(h) or f"/{h}" in low for h in CLIENT_HINT)


def jwt_claims(tok):
    try:
        part = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


SENSITIVE_WORD = re.compile(r"(?i)\b(?:password|passwd|secret|api_?key|access_?token|refresh_?token|token|ssn|iban|"
                            r"passport|card_?number|credit_?card|authorization|cookie|session_?id|otp|jwt)\b(?!\s*[.\[(])")


def sensitive_args(args):
    """Alleen variabelen tellen: tekst tussen quotes eruit, ${...} uit template-strings blijft."""
    args = re.sub(r"`([^`]*)`", lambda m: " ".join(re.findall(r"\$\{([^}]*)\}", m.group(1))), args)
    args = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", " ", args)
    return bool(SENSITIVE_WORD.search(args))


def sql_findings(sql_files):
    """RLS en policies over de hele bundle: create table en enable RLS staan vaak in verschillende migraties."""
    created, enabled, out = {}, set(), []
    for rel, text in sql_files:
        if not ("supabase" in rel.lower() or "migration" in rel.lower() or re.search(r"(?i)auth\.uid\(\)|create\s+policy", text)):
            continue  # geen Postgres-met-RLS-project (bv. een sqlite-schema)
        for m in re.finditer(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?(\w+)\"?", text):
            created.setdefault(m.group(1).lower(), (rel, text, m.start()))
        enabled |= {m.group(1).lower() for m in re.finditer(
            r"(?i)alter\s+table\s+(?:only\s+)?(?:public\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", text)}
        for m in re.finditer(r"(?is)create\s+policy\b[^;]*;", text):
            stmt = m.group(0)
            if not re.search(r"(?i)(?:using|with\s+check)\s*\(\s*true\s*\)", stmt) or re.search(r"(?i)\bto\s+service_role\b", stmt):
                continue
            cmd = re.search(r"(?i)\bfor\s+(select|insert|update|delete|all)\b", stmt)
            rule = "sql.policy_public_read" if cmd and cmd.group(1).lower() == "select" else "sql.policy_always_true"
            out.append((rule, rel, text, m.start(), re.sub(r"\s+", " ", stmt)[:80]))
    out += [("sql.rls_missing", rel, text, pos, t) for t, (rel, text, pos) in created.items() if t not in enabled]
    return out


def redact(text):
    for typ, rx in SECRET_PATTERNS:
        text = re.sub(rx, lambda m, t=typ: f"[REDACTED:{t}:{sha(m.group(0))[:12]}]", text)
    text = JWT_RE.sub(lambda m: f"[REDACTED:jwt:{sha(m.group(0))[:12]}]", text)
    return GENERIC_SECRET_RE.sub(lambda m: m.group(0).replace(m.group(1), f"[REDACTED:generic:{sha(m.group(1))[:12]}]"), text)


def secret_rule(rel, client):
    low = rel.lower()
    name = pathlib.Path(low).name
    if name.startswith(".env"):
        return "secret.env_file_in_bundle"
    if low.endswith(".log") or "prompt" in low:
        return "secret.in_prompt_or_log"
    return "secret.client_side" if client else "secret.hardcoded"


def scan(bundle):
    bundle = pathlib.Path(bundle).resolve()
    files, findings, sql_files, file_ctx = [], [], [], {}
    compiled = {rid: [re.compile(r) for r in spec[3]] for rid, spec in RULES.items()}
    for p in sorted(bundle.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.relative_to(bundle).parts):
            continue
        rel = p.relative_to(bundle).as_posix()
        data = p.read_bytes()
        entry = {"path": rel, "bytes": len(data), "sha256": sha(data), "scanned": True}
        if len(data) > MAX_BYTES or b"\0" in data[:4096]:
            entry.update(scanned=False, reason="binary" if b"\0" in data[:4096] else "too_large")
            files.append(entry)
            continue
        files.append(entry)
        text = data.decode("utf-8", errors="replace")
        client = is_client(rel)
        lines = text.splitlines()

        def add(rule, start, anchor, extra=None, text=text, lines=lines, rel=rel, client=client):
            line = text.count("\n", 0, start) + 1
            snippet = redact(lines[line - 1].strip() if line <= len(lines) else "")[:200]
            f = {"rule": rule, "file": rel, "line": line, "client_side": client, "snippet": snippet,
                 "fingerprint": sha(f"{rule}|{rel}|{anchor}")[:16], "status": "needs_validation", "severity": None}
            f.update(extra or {})
            findings.append(f)

        file_ctx[rel] = add
        for typ, rx in SECRET_PATTERNS:
            for m in re.finditer(rx, text):
                fp = sha(m.group(0))[:12]
                rule = "supabase.secret_key" if typ == "supabase_secret_key" else secret_rule(rel, client)
                add(rule, m.start(), fp, {"secret_type": typ, "secret_fp": fp})
        for m in JWT_RE.finditer(text):
            claims, fp = jwt_claims(m.group(0)), sha(m.group(0))[:12]
            role = claims.get("role")
            if role == "anon" or claims.get("iss") == "supabase-demo":
                continue  # anon-key is publiek bedoeld; supabase-demo is de openbare lokale ontwikkelsleutel
            rule = "supabase.service_role_key" if role == "service_role" else "secret.jwt"
            add(rule, m.start(), fp, {"secret_type": f"jwt:{role or 'unknown'}", "secret_fp": fp})
        for m in GENERIC_SECRET_RE.finditer(text):
            val = m.group(1)
            if any(re.fullmatch(rx, val) for _, rx in SECRET_PATTERNS) or re.fullmatch(r"[a-z_]+|[A-Z_]+", val):
                continue
            fp = sha(val)[:12]
            add(secret_rule(rel, client), m.start(1), fp, {"secret_type": "generic", "secret_fp": fp})
        minified = p.suffix.lower() == ".map" or any(len(l) > 1000 for l in lines)
        if minified:
            entry["minified"] = True  # gebundelde bibliotheekcode geeft valse sink-treffers; geheimen tellen wel
        if p.suffix.lower() == ".sql":
            sql_files.append((rel, text))
        if minified or p.suffix.lower() in DOC_EXT:
            continue
        for rid, regs in compiled.items():
            if RULES[rid][2] and not client:
                continue
            for rx in regs:
                for m in rx.finditer(text):
                    if rid == "data.sensitive_in_logs" and not sensitive_args(m.group(1)):
                        continue
                    add(rid, m.start(), re.sub(r"\s+", " ", m.group(0))[:80])
    for rule, rel, text, pos, anchor in sql_findings(sql_files):
        file_ctx[rel](rule, pos, anchor)
    # dubbele treffers (zelfde fingerprint) één keer
    seen, unique = set(), []
    for f in findings:
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            unique.append(f)
    for i, f in enumerate(unique, 1):
        f["id"] = f"F{i:03d}"
        f["priority"] = rule_meta(f["rule"])[0]
    return bundle, files, unique


def rule_meta(rule):
    """(prioriteit, titel, waarom, valideren, herstel) voor elke regel-id."""
    if rule in SECRET_RULES:
        return SECRET_RULES[rule]
    if rule == "sql.policy_always_true":
        return ("P1", "Write policy that always passes",
                "A policy of `true` on insert, update, delete or all is RLS in name only: everyone passes.",
                "Write as another user or with the anon key in the test environment.",
                "Scope the policy, e.g. `with check (auth.uid() = user_id)`.")
    if rule == "sql.policy_public_read":
        return ("P3", "Public read policy",
                "Everyone, including visitors with only the anon key, can read every row of this table.",
                "Confirm with the owner that every column of this table is meant to be public.",
                "Keep it only for truly public data; otherwise scope it to auth.uid() or move private columns out.")
    if rule == "sql.rls_missing":
        return ("P1", "Table created without row-level security",
                "With the public anon key anyone can read every row of a table without RLS (class of CVE-2025-48757).",
                "Query the table with the anon key in the test environment.",
                "`alter table ... enable row level security;` plus policies scoped to auth.uid().")
    p, title, _, _, why, val, fix = RULES[rule]
    return (p, title, why, val, fix)


def apply_validations(findings, path):
    if not path:
        return
    v = json.loads(pathlib.Path(path).read_text())
    for f in findings:
        if f["fingerprint"] in v:
            item = v[f["fingerprint"]]
            assert item["status"] in ("confirmed", "rejected", "needs_validation"), item
            f["status"] = item["status"]
            f["severity"] = item.get("severity") if item["status"] == "confirmed" else None
            f["validation_note"] = item.get("note", "")


def ruleset_hash():
    return sha(json.dumps([SECRET_PATTERNS, {k: v[:4] for k, v in RULES.items()}, sorted(SECRET_RULES)], default=str))[:16]


def write_outputs(bundle, files, findings, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    manifest = {"scanner": "scan_bundle.py", "version": VERSION, "ruleset_sha256": ruleset_hash(), "scanned_at": now,
                "network": "none", "bundle_name": bundle.name,
                "bundle_sha256": sha("".join(f["path"] + f["sha256"] for f in files))[:32],
                "files_total": len(files), "files_scanned": sum(f["scanned"] for f in files), "files": files}
    (out / "scope-manifest.json").write_text(json.dumps(manifest, indent=2))
    (out / "findings.json").write_text(json.dumps({"version": VERSION, "ruleset_sha256": manifest["ruleset_sha256"],
                                                   "bundle_sha256": manifest["bundle_sha256"], "findings": findings}, indent=2))
    (out / "REPORT.md").write_text(report_md(manifest, findings))
    return manifest


def report_md(manifest, findings):
    by_p = {p: sum(f["priority"] == p for f in findings) for p in ("P1", "P2", "P3")}
    by_s = {s: sum(f["status"] == s for f in findings) for s in ("confirmed", "needs_validation", "rejected")}
    out = [f"# App Security Check — static bundle report", "",
           f"- Bundle: `{manifest['bundle_name']}` · hash `{manifest['bundle_sha256']}` · "
           f"{manifest['files_scanned']}/{manifest['files_total']} files scanned",
           f"- Scanner {manifest['version']} · ruleset `{manifest['ruleset_sha256']}` · {manifest['scanned_at']} · network: none", "",
           "## Scorecard", "", "| Priority | Findings |", "|---|---:|"]
    out += [f"| {p} | {n} |" for p, n in by_p.items()]
    out += ["", f"Status: {by_s['confirmed']} confirmed · {by_s['needs_validation']} need validation · {by_s['rejected']} rejected.",
            "", "## Findings", "", "| ID | Priority | Status | Finding | Location |", "|---|---|---|---|---|"]
    order = sorted(findings, key=lambda f: (f["priority"], f["id"]))
    out += [f"| {f['id']} | {f['priority']} | {f['status']} | {rule_meta(f['rule'])[1]} | `{f['file']}:{f['line']}` |" for f in order]
    for f in order:
        _, title, why, val, fix = rule_meta(f["rule"])
        out += ["", f"### {f['id']} · {title}", "",
                f"- Where: `{f['file']}` line {f['line']} ({'client-side' if f['client_side'] else 'server/config'})",
                f"- Evidence (secrets redacted): `{f['snippet'].replace('`', chr(39))}`"]
        if f.get("secret_type"):
            out.append(f"- Credential type `{f['secret_type']}`, fingerprint `{f['secret_fp']}` (value not stored)")
        out += [f"- Why it matters: {why}", f"- How to validate: {val}", f"- Fix: {fix}",
                f"- Status: **{f['status']}**" + (f" · severity {f['severity']}" if f["severity"] else "") +
                f" · fingerprint `{f['fingerprint']}`"]
    out += ["", "## Limits of this check", "",
            "This is a static review of the files you exported, run offline. Every finding stays *needs validation* until it "
            "is reproduced in a test environment you control, with your written consent. A clean static scan is not proof "
            "that the app is secure: business logic, live configuration and third-party services are outside this scan. "
            "Credential values were never copied; only their type, location and a one-way fingerprint are recorded.", ""]
    return "\n".join(out)


def compare(old_path, findings, out):
    old = {f["fingerprint"]: f for f in json.loads(pathlib.Path(old_path).read_text())["findings"]}
    new = {f["fingerprint"]: f for f in findings}
    fixed = [old[k] for k in old if k not in new]
    still = [new[k] for k in new if k in old]
    added = [new[k] for k in new if k not in old]
    lines = ["# Re-test", "", f"Fixed: {len(fixed)} · still open: {len(still)} · new: {len(added)}", ""]
    for label, group in (("Fixed", fixed), ("Still open", still), ("New", added)):
        lines += [f"## {label}", ""] + [f"- {rule_meta(f['rule'])[1]} · `{f['file']}` · `{f['fingerprint']}`" for f in group] + [""]
    pathlib.Path(out, "RETEST.md").write_text("\n".join(lines))
    return {"fixed": len(fixed), "still_open": len(still), "new": len(added)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bundle")
    ap.add_argument("--out", required=True)
    ap.add_argument("--validated")
    ap.add_argument("--compare")
    a = ap.parse_args(argv)
    bundle, files, findings = scan(a.bundle)
    apply_validations(findings, a.validated)
    write_outputs(bundle, files, findings, a.out)
    summary = {"findings": len(findings), "P1": sum(f["priority"] == "P1" for f in findings), "out": a.out}
    if a.compare:
        summary["retest"] = compare(a.compare, findings, a.out)
    print(json.dumps(summary))
    return summary


if __name__ == "__main__":
    main()

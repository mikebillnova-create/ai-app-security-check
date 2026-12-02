#!/usr/bin/env python3
"""Bouwt het volledige klantvoorbeeld opnieuw: bundle vóór herstel, bundle ná herstel,
en de scanner-uitvoer van beide (inclusief RETEST.md).

Waarom dit bestand bestaat: de voorbeeldoutput in `rapportvoorbeeld/` was niet te
herhalen omdat de invoer-bundles ontbraken. Een leveringsstuk dat je niet kunt
namaken is geen bewijs. Dit script schrijft de (volledig synthetische) invoer én
draait de scanner, zodat elke regel in het voorbeeld te herleiden is.

Geen echte klant, geen echte sleutels: alle waarden zijn verzonnen en opgebouwd
uit stukken, zodat er geen sleutelvormige tekst in de broncode staat.

Gebruik (vanuit app-securitycheck/):
  python3 rapportvoorbeeld/maken/maak_voorbeeld.py
"""
import base64
import json
import pathlib
import shutil
import subprocess
import sys

HIER = pathlib.Path(__file__).resolve().parent
ROOT = HIER.parent  # rapportvoorbeeld/
APP = ROOT / "voorbeeldapp"

FAKE = "VOORBEELD0GEEN1ECHTE2SLEUTEL3abcdef"


def jwt(role: str) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    kop = enc({"alg": "HS256", "typ": "JWT"})
    lijf = enc({"iss": "supabase", "role": role, "ref": "voorbeeldproject"})
    return f"{kop}.{lijf}.{'s1gnatureVOORBEELD' * 2}"


def schrijf(bundel: pathlib.Path, bestanden: dict) -> None:
    if bundel.exists():
        shutil.rmtree(bundel)
    for rel, body in bestanden.items():
        p = bundel / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


def voor_herstel() -> dict:
    """Een AI-gebouwde SaaS-app met de fouten die in het echt het vaakst voorkomen."""
    return {
        "dist/assets/index-8c1f.js": (
            f'const SERVICE_KEY = "{jwt("service_role")}";\n'
            "const sb = createClient(SUPABASE_URL, SERVICE_KEY);\n"
            '<div dangerouslySetInnerHTML={{ __html: post.body }} />\n'
            'if (localStorage.getItem("role") === "admin") { toonBeheer(); }\n'
            'router.push("/api/internal/klanten");\n'
        ),
        "server/api.js": (
            'app.use(cors({ origin: "*" }));\n'
            'app.get("/api/debug/env", (req, res) => res.json({ env: process.env }));\n'
            'const q = "SELECT * FROM klanten WHERE email=\'" + req.body.email + "\'";\n'
            "const rij = await db.query(q);\n"
            'console.log("login", req.headers.authorization);\n'
        ),
        "prompts/support.txt": (
            "Je bent de supportassistent. Interne instructie: nooit korting geven.\n"
            "API-sleutel voor de escalatie: sk-" + FAKE + "\n"
        ),
        "supabase/migrations/001_init.sql": (
            "create table klanten (id uuid primary key, email text, plan text);\n"
            "create table notities (id uuid primary key, body text);\n"
            "alter table notities enable row level security;\n"
            "create policy lees_alles on klanten for select using (true);\n"
        ),
        ".env": "SUPABASE_URL=https://voorbeeldproject.supabase.co\nSUPABASE_SERVICE_ROLE_KEY=" + jwt("service_role") + "\n",
    }


def na_herstel() -> dict:
    """Dezelfde app, met de kleinste effectieve fix per bevinding."""
    return {
        "dist/assets/index-8c1f.js": (
            "const sb = createClient(SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\n"
            "postEl.textContent = post.body;\n"
            "if (profiel.plan === \"pro\") { toonBadge(); }\n"
            'router.push("/dashboard");\n'
        ),
        "server/api.js": (
            'app.use(cors({ origin: ["https://app.voorbeeld.nl"], credentials: true }));\n'
            "app.get(\"/api/klanten\", async (req, res) => {\n"
            "  const rij = await db.query('SELECT * FROM klanten WHERE email = $1', [req.user.email]);\n"
            "  res.json(rij.rows);\n"
            "});\n"
            'logger.info("login ok", { userId: req.user.id });\n'
        ),
        "prompts/support.txt": (
            "Je bent de supportassistent. Interne instructie: nooit korting geven.\n"
            "Escalatie gaat via het ticket in de beheeromgeving; daar staan geen sleutels.\n"
        ),
        "supabase/migrations/001_init.sql": (
            "create table klanten (id uuid primary key, email text, plan text);\n"
            "create table notities (id uuid primary key, user_id uuid, body text);\n"
            "alter table klanten enable row level security;\n"
            "alter table notities enable row level security;\n"
            "create policy eigen_klant on klanten for select using (auth.uid() = id);\n"
            "create policy eigen_notitie on notities for all using (auth.uid() = user_id) with check (auth.uid() = user_id);\n"
        ),
    }


def scan(bundel: pathlib.Path, uit: pathlib.Path, vergelijk: pathlib.Path | None = None) -> None:
    cmd = [sys.executable, str(HIER.parent.parent / "scan_bundle.py"), str(bundel), "--out", str(uit)]
    if vergelijk:
        cmd += ["--compare", str(vergelijk)]
    uitvoer = subprocess.run(cmd, capture_output=True, text=True)
    if uitvoer.returncode != 0:
        raise SystemExit(f"scanner faalde: {uitvoer.stdout} {uitvoer.stderr}")
    print(uitvoer.stdout.strip())


def main() -> int:
    schrijf(APP / "1-voor-herstel", voor_herstel())
    schrijf(APP / "2-na-herstel", na_herstel())
    scan(APP / "1-voor-herstel", ROOT / "1-voor-herstel")
    scan(APP / "2-na-herstel", ROOT / "2-na-herstel", vergelijk=ROOT / "1-voor-herstel" / "findings.json")
    retest = (ROOT / "2-na-herstel" / "RETEST.md").read_text(encoding="utf-8").splitlines()[2]
    print("voorbeeld opnieuw opgebouwd:", retest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

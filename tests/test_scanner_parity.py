"""Parity: scan_bundle.py and app-securitycheck/scan_bundle.py must report the same for the same bundle."""
import base64, importlib.util, json, pathlib, sys, tempfile, unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import make_fixtures as mf  # noqa: E402

COPIES = {"root": HERE.parent / "scan_bundle.py", "app-securitycheck": HERE.parent / "app-securitycheck" / "scan_bundle.py"}

# Supabase's public local-development key: same shape as a service-role JWT, skipped on its issuer.
DEMO_JWT = ".".join(base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=") for part in
                    ({"alg": "HS256", "typ": "JWT"}, {"iss": "supabase-demo", "role": "service_role"})) + ".s1gnatureFAKE"

# Paths the shared fixtures do not reach: skipped files, minified code, documents, server-side and generic secrets.
EXTRA = {
    "logo.bin": "\0PNG",
    "big.txt": "a" * (5 * 1024 * 1024 + 1),
    "node_modules/pkg/index.js": "el.innerHTML = x;\n",
    "dist/vendor.min.js": "el.innerHTML = x;" * 100 + "\n",
    "docs/setup.md": f"el.innerHTML = x;\nSTRIPE={mf.fake_secrets()['stripe']}\n",
    "server/config.js": f'const admin = createClient(URL, "{"sb_" + "secret_" + mf.FAKE}");\n'
                        f'const cfg = {{ api_key: "{mf.FAKE}", token: "{mf.fake_jwt("authenticated")}" }};\n'
                        f'const local = createClient("http://127.0.0.1:54321", "{DEMO_JWT}");\n'
                        f'const opts = {{ password: "change_me_before_going_live", bearer: "{".".join(["eyJ" + "notjson00"] * 3)}" }};\n'
                        'logger.info("retry", `attempt ${n} for ${session_id}`);\n'
                        'logger.info("password reset mail sent", userId);\n',
    "db/schema.sql": "create table local_cache (k text primary key, v text);\n",
    "supabase/migrations/002_jobs.sql": "create table jobs (id uuid primary key);\n"
                                        "create policy worker on jobs for all to service_role using (true);\n",
}


def load(path):
    spec = importlib.util.spec_from_file_location("scan_bundle_" + path.parent.name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def reports(scanner, before, after, clean, out):
    """Everything one copy reports: the summary and every output file of a first scan, a re-test and a clean scan."""
    got = {}

    def run(name, *args):
        summary = scanner.main([*args, "--out", str(out / name)])
        stamp = json.loads((out / name / "scope-manifest.json").read_text())["scanned_at"]  # the only run-dependent value
        got[name] = {p.name: p.read_text().replace(stamp, "<scanned_at>") for p in sorted((out / name).iterdir())}
        got[name]["summary"] = {k: v for k, v in summary.items() if k != "out"}

    run("before", str(before))
    old = out / "before" / "findings.json"
    validated = out / "validations.json"
    validated.write_text(json.dumps({f["fingerprint"]: {"status": "confirmed", "severity": "high", "note": "parity"}
                                     for f in json.loads(old.read_text())["findings"]}))
    run("after", str(after), "--compare", str(old), "--validated", str(validated))
    run("clean", str(clean))
    return got


class ParityTest(unittest.TestCase):
    maxDiff = None

    def test_both_copies_report_the_same(self):
        root, app = (load(p) for p in COPIES.values())
        # Patterns, rules and limits decide what is reported for bundles this test does not scan, so they must be equal.
        tables = lambda m: {k: v for k, v in vars(m).items() if k.isupper()}
        self.assertEqual(tables(root), tables(app), "the two scan_bundle.py copies no longer share one ruleset")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            before = mf.build(tmp / "before", "positive")
            after = mf.build(tmp / "after", "positive", fixed_client_key=True)  # one finding fixed, EXTRA is new
            mf._write(after, EXTRA)
            clean = mf.build(tmp / "clean", "negative")
            self.assertEqual(reports(root, before, after, clean, tmp / "out-root"),
                             reports(app, before, after, clean, tmp / "out-app"),
                             "the two scan_bundle.py copies report differently for the same bundle")


if __name__ == "__main__":
    unittest.main()

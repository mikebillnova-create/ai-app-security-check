"""Zelftest scan_bundle.py: python3 -m unittest discover -s tests (vanuit app-securitycheck/)."""
import json, pathlib, socket, sys, tempfile, unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import scan_bundle as sb  # noqa: E402
import make_fixtures as mf  # noqa: E402

EXPECTED_POSITIVE = {
    "secret.client_side", "secret.env_file_in_bundle", "secret.in_prompt_or_log", "supabase.service_role_key",
    "supabase.service_role_ref_client", "xss.html_injection", "auth.client_side_role_check", "sql.rls_missing",
    "sql.policy_always_true", "sql.grant_anon", "sql.security_definer_search_path", "auth.jwt_verification_off",
    "cors.permissive", "route.debug_admin", "sql.string_built_query", "data.sensitive_in_logs",
    "agent.excessive_permissions", "prompt_injection.untrusted_in_system_prompt", "sql.policy_public_read", "route.admin",
}


class NoNetwork:
    def __enter__(self):
        self.orig = socket.socket.connect
        def blocked(*a, **k):
            raise AssertionError("scanner tried to use the network")
        socket.socket.connect = blocked
    def __exit__(self, *a):
        socket.socket.connect = self.orig


class ScanTests(unittest.TestCase):
    def run_scan(self, kind, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bundle = mf.build(pathlib.Path(tmp.name, "bundle"), kind, **kw)
        out = pathlib.Path(tmp.name, "out")
        with NoNetwork():
            sb.main([str(bundle), "--out", str(out)])
        return out, json.loads((out / "findings.json").read_text())["findings"]

    def test_positive_hits_every_rule(self):
        _, findings = self.run_scan("positive")
        self.assertEqual(EXPECTED_POSITIVE - {f["rule"] for f in findings}, set())

    def test_negative_is_clean(self):
        _, findings = self.run_scan("negative")
        self.assertEqual([(f["rule"], f["file"], f["snippet"]) for f in findings], [])

    def test_secret_values_never_written(self):
        out, findings = self.run_scan("positive")
        blob = "".join(p.read_text() for p in out.iterdir())
        for value in list(mf.fake_secrets().values()) + [mf.fake_jwt("service_role")]:
            self.assertNotIn(value, blob)
        self.assertIn("REDACTED", blob)

    def scan_files(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bundle = pathlib.Path(tmp.name, "b")
        mf._write(bundle, files)
        with NoNetwork():
            sb.main([str(bundle), "--out", str(bundle.with_name("out"))])
        return bundle.with_name("out"), json.loads((bundle.with_name("out") / "findings.json").read_text())["findings"]

    def test_supabase_secret_key_is_p1_in_client_and_server(self):
        key = "sb_" + "secret_" + mf.FAKE  # new-style Supabase key: no JWT, so the service_role check never sees it
        call = f'const admin = createClient(URL, "{key}");\n'
        out, findings = self.scan_files({"dist/assets/index.js": call + f'const pub = "sb_publishable_{mf.FAKE}";\n',
                                         "server/api.js": call})
        self.assertEqual([(f["rule"], f["priority"], f["file"]) for f in findings],
                         [("supabase.secret_key", "P1", "dist/assets/index.js"), ("supabase.secret_key", "P1", "server/api.js")])
        self.assertNotIn(key, "".join(p.read_text() for p in out.iterdir()))

    def test_stripe_and_github_tokens_are_found(self):
        keys = ["sk_" + "live_" + mf.FAKE, "rk_" + "live_" + mf.FAKE, "ghp_" + "A1" * 18, "github_pat_" + "A1b2C3d4" * 8]
        out, findings = self.scan_files({"server/keys.js": "".join(f'const k{i} = "{k}";\n' for i, k in enumerate(keys))})
        self.assertEqual(len(findings), 4)
        self.assertNotIn("A1b2C3d4", "".join(p.read_text() for p in out.iterdir()))

    def test_test_mode_and_truncated_tokens_are_not_secrets(self):
        _, findings = self.scan_files({"server/keys.js": 'const a = "sk_' + 'test_' + mf.FAKE + '", b = "sk_' + 'live_abc", c = "ghp_' + 'short", d = "github_pat_' + 'short";\n'})
        self.assertEqual(findings, [])

    def test_supabase_secret_variable_name_is_not_a_key(self):
        _, findings = self.scan_files({"dist/assets/index.js": "const sb_" + "secret_key_for_admin_client = load();\n"})
        self.assertEqual(findings, [])

    def test_supabase_secret_placeholder_is_not_a_key(self):
        _, findings = self.scan_files({"docs/setup.md": "".join(
            "SUPABASE_SECRET_KEY=sb_" + "secret_" + tail + "\n" for tail in ("x" * 24, "YOUR_SECRET_KEY_HERE"))})
        self.assertEqual(findings, [])

    def test_url_and_id_token_secrets_are_found_and_redacted(self):
        slack = "https://hooks.slack" + ".com/services/T01ABCDE2F3/B04GHIJK5L6/" + "a1B2c3D4e5F6g7H8i9J0k1L2"
        discord = "https://discord" + ".com/api/webhooks/123456789012345678/" + "aB3_-" * 13
        telegram = "7312345678:" + "AAF" + "k3Jd8_x-Qw92LmNp0Zr4TyUv6HbCe1Gs"
        out, findings = self.scan_files({"flows/n8n.json": f'{{"u1": "{slack}", "u2": "{discord}", "t": "bot{telegram}/sendMessage"}}\n'})
        self.assertEqual(sorted(f["secret_type"] for f in findings), ["discord_webhook", "slack_webhook", "telegram_bot_token"])
        text = "".join(p.read_text() for p in out.iterdir())
        for secret in ("a1B2c3D4e5F6g7H8i9J0k1L2", "aB3_-aB3_-", "k3Jd8_x-Qw92LmNp0Zr4TyUv6HbCe1Gs", "123456789012345678"):
            self.assertNotIn(secret, text)
        self.assertIn("[REDACTED:slack_webhook:", text)

    def test_webhook_and_bot_token_placeholders_are_silent(self):
        placeholders = ["https://hooks.slack" + ".com/services/T00000000/B00000000/" + "X" * 24,  # Slack's documentation example
                        "https://hooks.slack" + ".com/services/T01ABCDE2F3/B04GHIJK5L6/" + "a1B2c3",  # truncated
                        "https://discord" + ".com/api/webhooks/123456789012345678/" + "x" * 68,
                        "https://discord" + ".com/api/webhooks/123456789012345678/" + "aB3_-",  # truncated
                        "123456:" + "ABC-DEF1234ghIkl-zyx57W2v1u123ew11",  # Telegram's documentation example
                        "7312345678:" + "A" * 35,
                        "7312345678:" + "AAFk3Jd8_x-Qw92LmNp0Zr4TyUv6HbCe1Gs5xyz"]  # too long: not a bot token
        _, findings = self.scan_files({"flows/n8n.json": "".join(f'"{p}"\n' for p in placeholders)})
        self.assertEqual(findings, [])

    def test_status_and_severity_defaults(self):
        _, findings = self.run_scan("positive")
        self.assertTrue(all(f["status"] == "needs_validation" and f["severity"] is None for f in findings))
        self.assertEqual(len({f["fingerprint"] for f in findings}), len(findings))

    def test_validation_and_retest(self):
        out, findings = self.run_scan("positive")
        target = next(f for f in findings if f["rule"] == "secret.client_side")
        vfile = out / "validations.json"
        vfile.write_text(json.dumps({target["fingerprint"]: {"status": "confirmed", "severity": "high", "note": "lab"}}))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bundle = mf.build(pathlib.Path(tmp.name, "b"), "positive", fixed_client_key=True)
        out2 = pathlib.Path(tmp.name, "o")
        summary = sb.main([str(bundle), "--out", str(out2), "--compare", str(out / "findings.json")])
        self.assertGreaterEqual(summary["retest"]["fixed"], 1)
        self.assertEqual(summary["retest"]["new"], 0)
        out3 = pathlib.Path(tmp.name, "o3")
        sb.main([str(mf.build(pathlib.Path(tmp.name, "b3"), "positive")), "--out", str(out3), "--validated", str(vfile)])
        got = {f["fingerprint"]: f for f in json.loads((out3 / "findings.json").read_text())["findings"]}
        self.assertEqual((got[target["fingerprint"]]["status"], got[target["fingerprint"]]["severity"]), ("confirmed", "high"))

    def test_manifest_hashes_files(self):
        out, _ = self.run_scan("negative")
        m = json.loads((out / "scope-manifest.json").read_text())
        self.assertEqual(m["network"], "none")
        self.assertTrue(all(len(f["sha256"]) == 64 for f in m["files"]))


if __name__ == "__main__":
    unittest.main()

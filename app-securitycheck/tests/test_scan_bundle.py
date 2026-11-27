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

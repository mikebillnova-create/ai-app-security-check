#!/usr/bin/env python3
"""Lab 02: an AI API key shipped in the front-end bundle, and the fix with a server-side proxy.

  lab.py build OUT_DIR      builds OUT_DIR/vulnerable/dist and OUT_DIR/fixed/dist (fake key, assembled at run time)
  lab.py serve OUT_DIR      starts the fixed proxy (key lives only in the server process)
  lab.py --selftest         builds both, scans them with scan_bundle.py and tests the proxy against a local fake upstream
"""
import http.server, json, pathlib, sys, tempfile, threading, urllib.request

SCANNER_DIR = pathlib.Path(__file__).resolve().parents[2]
FAKE_KEY = "sk-" + "proj-" + "FAKE0LAB1KEY2DO3NOT4USE5abcdefgh"
PAGE = '<!doctype html><title>Acme Chat</title><textarea id=q></textarea><button id=go>Ask</button><pre id=a></pre>' \
       '<script src="assets/app.js"></script>'
VULN_JS = ('const OPENAI_KEY = "%s";\n'
           'go.onclick = async () => {\n'
           '  const r = await fetch("https://api.openai.com/v1/chat/completions", {method: "POST",\n'
           '    headers: {"Authorization": "Bearer " + OPENAI_KEY, "Content-Type": "application/json"},\n'
           '    body: JSON.stringify({model: "gpt-4o-mini", messages: [{role: "user", content: q.value}]})});\n'
           '  a.textContent = (await r.json()).choices[0].message.content;\n};\n')
FIXED_JS = ('go.onclick = async () => {\n'
            '  const r = await fetch("/api/chat", {method: "POST", headers: {"Content-Type": "application/json"},\n'
            '    body: JSON.stringify({question: q.value})});\n'
            '  a.textContent = (await r.json()).answer;\n};\n')


def build(out):
    out = pathlib.Path(out)
    for name, js in (("vulnerable", VULN_JS % FAKE_KEY), ("fixed", FIXED_JS)):
        d = out / name / "dist"
        (d / "assets").mkdir(parents=True, exist_ok=True)
        (d / "index.html").write_text(PAGE)
        (d / "assets" / "app.js").write_text(js)
    return out


def make_proxy(dist, upstream, key, limit=5):
    """Serveert dist/ en stuurt /api/chat door met de sleutel uit het serverproces; max `limit` vragen per IP."""
    counts = {}

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(dist), **k)

        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.path != "/api/chat":
                return self.send_error(404)
            ip = self.client_address[0]
            counts[ip] = counts.get(ip, 0) + 1
            if counts[ip] > limit:
                return self.send_error(429, "rate limit")
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["question"][:2000]
            req = urllib.request.Request(upstream, data=json.dumps(
                {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": q}]}).encode(),
                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            answer = json.loads(urllib.request.urlopen(req, timeout=10).read())["choices"][0]["message"]["content"]
            body = json.dumps({"answer": answer}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)


def selftest():
    sys.path.insert(0, str(SCANNER_DIR))
    import scan_bundle
    seen_auth = []

    class Upstream(http.server.BaseHTTPRequestHandler):  # nep-OpenAI: onthoudt alleen of de sleutel meekwam
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen_auth.append(self.headers.get("Authorization") == f"Bearer {FAKE_KEY}")
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"choices": [{"message": {"content": "hello from the stub"}}]}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

    with tempfile.TemporaryDirectory() as t:
        out = build(t)
        rules = {}
        for name in ("vulnerable", "fixed"):
            _, _, f = scan_bundle.scan(out / name / "dist")
            rules[name] = sorted({x["rule"] for x in f})
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        px = make_proxy(out / "fixed" / "dist", f"http://127.0.0.1:{up.server_address[1]}/v1/chat/completions", FAKE_KEY, limit=2)
        threading.Thread(target=px.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{px.server_address[1]}"
        served = urllib.request.urlopen(base + "/assets/app.js").read().decode() + urllib.request.urlopen(base + "/").read().decode()
        ask = lambda: urllib.request.urlopen(urllib.request.Request(base + "/api/chat", data=b'{"question":"hi"}',
                                                                    headers={"Content-Type": "application/json"}))
        answer = json.loads(ask().read())["answer"]
        ask()
        try:
            ask()
            limited = False
        except urllib.error.HTTPError as e:
            limited = e.code == 429
        up.shutdown(); px.shutdown()
    result = {"scan": rules, "key_in_served_files": FAKE_KEY in served, "proxy_answer": answer,
              "upstream_got_key": all(seen_auth) and bool(seen_auth), "rate_limited_3rd_call": limited}
    print(json.dumps(result))
    ok = ("secret.client_side" in rules["vulnerable"] and rules["fixed"] == [] and not result["key_in_served_files"]
          and result["upstream_got_key"] and answer == "hello from the stub" and limited)
    print("SELFTEST OK" if ok else "SELFTEST FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["--selftest"]:
        selftest()
    elif a[:1] == ["build"]:
        print(build(a[1]))
    elif a[:1] == ["serve"]:
        srv = make_proxy(pathlib.Path(a[1]) / "fixed" / "dist", "https://api.openai.com/v1/chat/completions",
                         __import__("os").environ["OPENAI_API_KEY"])
        print(f"fixed app on http://127.0.0.1:{srv.server_address[1]}")
        srv.serve_forever()
    else:
        sys.exit(__doc__)

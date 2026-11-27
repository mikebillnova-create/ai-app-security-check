// Lab 01: missing row-level security in a Supabase-style API (class of CVE-2025-48757), on real Postgres (PGlite).
// node lab.mjs [--fixed] [--port 54321]   start the mini API
// node lab.mjs --selftest                 attack both variants; fails if the difference is not as expected
import http from "node:http";
import crypto from "node:crypto";

const { PGlite } = await import(process.env.PGLITE || "@electric-sql/pglite"); // npm i @electric-sql/pglite

const LAB_SECRET = crypto.randomBytes(32); // per run; fake tokens, not a real JWT secret
export const sign = (claims) => {
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${body}.${crypto.createHmac("sha256", LAB_SECRET).update(body).digest("base64url")}`;
};
const verify = (tok) => {
  const [body, sig] = String(tok || "").split(".");
  if (!body || sig !== crypto.createHmac("sha256", LAB_SECRET).update(body).digest("base64url")) return null;
  return JSON.parse(Buffer.from(body, "base64url").toString());
};
export const ANON_KEY = sign({ role: "anon" });
export const USERS = [
  ["11111111-1111-1111-1111-111111111111", "ana@example.test", "Ana Example", "+31 6 0000 0001"],
  ["22222222-2222-2222-2222-222222222222", "bo@example.test", "Bo Example", "+31 6 0000 0002"],
  ["33333333-3333-3333-3333-333333333333", "cy@example.test", "Cy Example", "+31 6 0000 0003"],
];

export async function makeDb({ fixed }) {
  const db = new PGlite();
  await db.exec(`
    create role anon nologin; create role authenticated nologin;
    create schema auth;
    create function auth.uid() returns uuid language sql stable
      as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    grant usage on schema auth, public to anon, authenticated;
    grant execute on function auth.uid() to anon, authenticated;
    create table public.profiles (id uuid primary key, email text, full_name text, phone text);
    -- typical Supabase setup: anon and authenticated can reach public tables through the API:
    grant select, insert, update, delete on public.profiles to anon, authenticated;`);
  for (const u of USERS) await db.query("insert into public.profiles values ($1,$2,$3,$4)", u);
  if (fixed) {
    await db.exec(`
      alter table public.profiles enable row level security;
      create policy own_profile on public.profiles for select to authenticated using (auth.uid() = id);`);
  }
  return db;
}

export async function startServer({ fixed = false, port = 0 } = {}) {
  const db = await makeDb({ fixed });
  const server = http.createServer(async (req, res) => {
    const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (!req.url.startsWith("/rest/v1/profiles")) return send(404, { error: "not found" });
    const key = verify(req.headers.apikey);
    if (!key) return send(401, { error: "invalid apikey" });
    const user = verify((req.headers.authorization || "").replace(/^Bearer /, ""));
    const role = user?.role === "authenticated" ? "authenticated" : "anon";
    try {
      const rows = await db.transaction(async (tx) => {
        await tx.query(`select set_config('request.jwt.claim.sub', $1, true)`, [user?.sub || ""]);
        await tx.exec(`set local role ${role}`);
        return (await tx.query("select id, email, full_name, phone from public.profiles order by email")).rows;
      });
      send(200, rows);
    } catch (e) { send(500, { error: e.message }); }
  });
  await new Promise((r) => server.listen(port, "127.0.0.1", r));
  return { server, url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

async function get(url, headers) { return (await fetch(`${url}/rest/v1/profiles?select=*`, { headers })).json(); }

async function selftest() {
  const results = {};
  for (const fixed of [false, true]) {
    const s = await startServer({ fixed });
    const anon = await get(s.url, { apikey: ANON_KEY });
    const ana = await get(s.url, { apikey: ANON_KEY, authorization: `Bearer ${sign({ role: "authenticated", sub: USERS[0][0] })}` });
    s.close();
    results[fixed ? "fixed" : "vulnerable"] = { anon_rows: anon.length, ana_rows: ana.length, ana_sees: ana.map((r) => r.email) };
  }
  console.log(JSON.stringify(results));
  const ok = results.vulnerable.anon_rows === 3 && results.vulnerable.ana_rows === 3 &&
    results.fixed.anon_rows === 0 && results.fixed.ana_rows === 1 && results.fixed.ana_sees[0] === USERS[0][1];
  if (!ok) { console.error("SELFTEST FAIL"); process.exit(1); }
  console.log("SELFTEST OK: without RLS the public key reads every row; with RLS anon sees 0 rows and Ana only her own");
}

const args = process.argv.slice(2);
if (args.includes("--selftest")) await selftest();
else if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(args[args.indexOf("--port") + 1]) || 54321;
  const s = await startServer({ fixed: args.includes("--fixed"), port });
  console.log(`${args.includes("--fixed") ? "FIXED" : "VULNERABLE"} mini API on ${s.url}/rest/v1/profiles`);
  console.log(`public anon key (as shipped in every Supabase front end): ${ANON_KEY}`);
}

// Tests for the public /check lead magnet and the shared bundle secret
// detector. Run with: npm run test:scanners
import { test } from "node:test";
import assert from "node:assert/strict";
import { FakeDb, json, stubFetch as rawStubFetch, text, type Route } from "./harness/fakes.mts";
import { scanForSecrets, maskSecret } from "../bundle-secrets.ts";
import { runPublicCheck, unlockPublicReport, normalizePublicUrl } from "../public-check-core.ts";
import { expectedProof, proofScope } from "../public-check-proof.ts";

const CLAIM = "ab".repeat(32);

const b64u = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload: object) => `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u(payload)}.${"s".repeat(43)}`;
const ANON = jwt({ iss: "supabase", ref: "abcdefghijklmnopqrst", role: "anon", iat: 1, exp: 2 });
const SERVICE = jwt({ iss: "supabase", ref: "abcdefghijklmnopqrst", role: "service_role", iat: 1, exp: 2 });
const STRIPE_LIVE = "sk_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2";

test("detector: Supabase anon key and publishable keys are not findings; service_role is critical", () => {
  const f = scanForSecrets([
    { url: "a.js", body: `const k="${ANON}";const p="sb_publishable_abc123def456ghi789";const s="pk_live_123456789012345678";` },
    { url: "b.js", body: `const admin="${SERVICE}"` },
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0].ruleId, "supabase_service_role_jwt");
  assert.equal(f[0].severity, "critical");
});

test("detector: masking never exposes the usable part of a key", () => {
  const f = scanForSecrets([{ url: "a.js", body: `x="${STRIPE_LIVE}"; y="${STRIPE_LIVE}"` }]);
  assert.equal(f.length, 1);
  assert.equal(f[0].occurrences, 2);
  assert.ok(!f[0].masked.includes(STRIPE_LIVE.slice(8, 20)), f[0].masked);
  assert.ok(f[0].masked.startsWith("sk_live_"));
  assert.ok(!maskSecret(SERVICE).includes(SERVICE.split(".")[1].slice(0, 20)));
  assert.equal(maskSecret("postgres://app:hunter2hunter2@db.example.com:5432/x").includes("hunter2"), false);
});

test("detector: catches common provider keys", () => {
  const body = [
    "sb_secret_" + "x".repeat(32),
    "sk-proj-" + "a".repeat(40),
    "sk-ant-api03-" + "b".repeat(40),
    "ghp_" + "c".repeat(36),
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "-----BEGIN RSA PRIVATE KEY-----",
    "postgres://u:supersecret@db.host.com/db",
    "whsec_" + "d".repeat(32),
  ].join("\n");
  const ids = scanForSecrets([{ url: "a.js", body }]).map((f) => f.ruleId).sort();
  assert.deepEqual(ids, [
    "anthropic_key", "aws_access_key", "db_connection_string", "github_token",
    "openai_key", "private_key", "stripe_webhook_secret", "supabase_secret_key",
  ]);
});

/** stubFetch where the visitor holding CLAIM has published their DNS record. */
function stubFetch(route: Route, claim: string | null = CLAIM) {
  return rawStubFetch(
    async (url, init) => {
      if (!/dns-query|\/resolve\?/.test(url)) return route(url, init);
      const q = new URL(url).searchParams;
      if (q.get("type") !== "TXT") return undefined;
      const scope = q.get("name")!.replace(/^_auditkit-check\./, "");
      if (!claim) return json({ Status: 3 });
      const { recordValue } = await expectedProof(scope, claim);
      return json({ Status: 0, Answer: [{ type: 16, data: `"${recordValue}"` }] });
    },
    { answersDns: true },
  );
}

function db() {
  const d = new FakeDb({ public_checks: [] });
  let n = 0;
  d.rpcs.begin_public_check = (args) => {
    const rows = d.rows("public_checks").filter((r) => r.ip_hash === args.p_ip_hash);
    if (rows.length >= 5) return { data: { allowed: false, reason: "ip_limit" }, error: null };
    const id = `00000000-0000-4000-8000-${String(++n).padStart(12, "0")}`;
    d.rows("public_checks").push({ id, ip_hash: args.p_ip_hash, url: args.p_url, hostname: args.p_hostname, status: "running" });
    return { data: { allowed: true, id }, error: null };
  };
  return d;
}

const site = (routes: Record<string, string>) =>
  stubFetch((url) => (routes[url] !== undefined ? text(routes[url], 200) : text("nf", 404)));

test("public check: summary before email shows counts and key types only, never values or locations", async () => {
  const d = db();
  site({
    "https://app.example.com/": `<html><script type="module" src="/assets/index.js"></script></html>`,
    "https://app.example.com/assets/index.js": `const a="${ANON}";import("./Admin-x1.js")`,
    "https://app.example.com/assets/Admin-x1.js": `const s="${STRIPE_LIVE}"`,
  });
  const res: any = await runPublicCheck("app.example.com", { db: d.client() as any, ipHash: "h".repeat(64), claim: CLAIM });
  assert.equal(res.ok, true);
  assert.equal(res.summary.counts.critical, 1);
  assert.equal(res.summary.filesScanned, 2); // lazy chunk discovered and scanned
  assert.equal(res.summary.complete, true);
  const shown = JSON.stringify(res);
  assert.ok(!shown.includes("sk_live_"), "no masked value before email");
  assert.ok(!shown.includes("Admin-x1.js"), "no location before email");
  assert.deepEqual(res.teaser, [{ label: "Stripe live secret key", severity: "critical" }]);
  // Stored row never holds the full key.
  assert.ok(!JSON.stringify(d.rows("public_checks")).includes(STRIPE_LIVE));

  const bad: any = await unlockPublicReport({ id: res.id, email: "not-an-email" }, { db: d.client() as any });
  assert.equal(bad.ok, false);
  const rep: any = await unlockPublicReport({ id: res.id, email: "Founder@Example.com", marketingConsent: true }, { db: d.client() as any });
  assert.equal(rep.ok, true);
  assert.equal(rep.findings[0].urls[0], "https://app.example.com/assets/Admin-x1.js");
  assert.ok(!rep.findings[0].masked.includes(STRIPE_LIVE.slice(8, 20)));
  const row = d.rows("public_checks")[0];
  assert.equal(row.email, "founder@example.com");
  assert.equal(row.marketing_consent, true);
});

test("public check: refuses internal targets before using a rate-limit slot", async () => {
  const d = db();
  const calls = stubFetch(() => text("x"));
  for (const u of ["http://localhost:3000", "http://169.254.169.254/latest", "http://[::ffff:127.0.0.1]/"]) {
    const res: any = await runPublicCheck(u, { db: d.client() as any, ipHash: "h".repeat(64), claim: CLAIM });
    assert.equal(res.ok, false, u);
  }
  assert.equal(d.rows("public_checks").length, 0);
  assert.equal(calls.length, 0);
});

test("public check: rate limit message is returned and no fetch is made", async () => {
  const d = db();
  site({ "https://app.example.com/": "<html></html>" });
  for (let i = 0; i < 5; i++) await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "i".repeat(64), claim: CLAIM });
  const calls = stubFetch(() => text("x"));
  const res: any = await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "i".repeat(64), claim: CLAIM });
  assert.equal(res.ok, false);
  assert.match(res.error, /try again in an hour/);
  assert.equal(calls.length, 0);
});

test("public check: a site whose bundle can't be loaded is not reported clean", async () => {
  const d = db();
  stubFetch((url) =>
    url === "https://app.example.com/" ? text(`<script src="/assets/index.js"></script>`, 200) : text("down", 503),
  );
  const res: any = await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "j".repeat(64), claim: CLAIM });
  assert.equal(res.ok, true);
  assert.equal(res.summary.total, 0);
  assert.equal(res.summary.complete, false);
});

test("public check: URL normalisation rejects credentials and bare words", () => {
  assert.equal(normalizePublicUrl("https://user:pw@example.com"), null);
  assert.equal(normalizePublicUrl("localhost"), null);
  assert.equal(normalizePublicUrl("ftp://example.com"), null);
  assert.equal(normalizePublicUrl("example.com/#x")?.toString(), "https://example.com/");
});

test("public check: with email configured, the report is only emailed, once, and the owner is alerted", async () => {
  const d = db();
  site({
    "https://app.example.com/": `<html><script src="/assets/index.js"></script></html>`,
    "https://app.example.com/assets/index.js": `const s="${STRIPE_LIVE}"`,
  });
  const res: any = await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "m".repeat(64), claim: CLAIM });
  const sent: any[] = [];
  const mailer = { send: async (m: any) => (sent.push(m), { ok: true as const }), ownerEmail: "owner@example.com", bookingUrl: "https://book.example.com" };

  const r1: any = await unlockPublicReport({ id: res.id, email: "lead@example.com" }, { db: d.client() as any, mailer });
  assert.deepEqual(r1, { ok: true, emailed: true }); // nothing about findings in the response
  assert.equal(sent.length, 2);
  assert.equal(sent[0].to, "lead@example.com");
  assert.match(sent[0].html, /Stripe live secret key/);
  assert.ok(!sent[0].html.includes(STRIPE_LIVE));
  assert.equal(sent[1].to, "owner@example.com");
  assert.match(sent[1].subject, /^\[critical\] New \/check lead: app\.example\.com/);

  // A second request (even to another address) sends nothing more.
  const r2: any = await unlockPublicReport({ id: res.id, email: "victim@example.com" }, { db: d.client() as any, mailer });
  assert.deepEqual(r2, { ok: true, emailed: true });
  assert.equal(sent.length, 2);
});

test("report email escapes content taken from the scanned site", async () => {
  const { buildReportEmail } = await import("../public-check-email.ts");
  const m = buildReportEmail({
    to: "a@b.co",
    summary: { hostname: "x.com", counts: { critical: 1, high: 0, medium: 0, low: 0 }, total: 1, filesScanned: 1, filesFound: 1, complete: true, checkedAt: "" },
    findings: [{ ruleId: "r", label: "L", severity: "critical", masked: "sk_…", urls: ['https://x.com/<script>alert(1)</script>.js'], occurrences: 1, advice: "a" }],
    coverageNote: "",
  });
  assert.ok(!m.html.includes("<script>"));
  assert.match(m.html, /&lt;script&gt;/);
});

test("unlocking a report sends the lead to Connect Hub once, with counts but no key material", async () => {
  const d = db();
  site({
    "https://crm.example.com/": `<html><script src="/assets/index.js"></script></html>`,
    "https://crm.example.com/assets/index.js": `const s="${STRIPE_LIVE}"`,
  });
  const res: any = await runPublicCheck("https://crm.example.com", { db: d.client() as any, ipHash: "c".repeat(64), claim: CLAIM });
  const leads: any[] = [];
  const crm = { send: async (l: any) => (leads.push(l), { ok: true }) };

  await unlockPublicReport({ id: res.id, email: "Owner@Crm.Example.com", marketingConsent: true }, { db: d.client() as any, crm });
  assert.equal(leads.length, 1);
  assert.equal(leads[0].email, "owner@crm.example.com");
  assert.equal(leads[0].external_id, res.id);
  assert.equal(leads[0].marketing_consent, true);
  assert.equal(leads[0].metadata.hostname, "crm.example.com");
  assert.equal(leads[0].metadata.critical + leads[0].metadata.high >= 1, true);
  assert.ok(!JSON.stringify(leads[0]).includes(STRIPE_LIVE.slice(8)));

  // Second unlock (any address) doesn't create another CRM lead.
  await unlockPublicReport({ id: res.id, email: "someone@else.com" }, { db: d.client() as any, crm });
  assert.equal(leads.length, 1);
});

test("a Connect Hub failure doesn't stop the visitor getting the report", async () => {
  const d = db();
  site({
    "https://down.example.com/": `<html><script src="/assets/index.js"></script></html>`,
    "https://down.example.com/assets/index.js": `const s="${STRIPE_LIVE}"`,
  });
  const res: any = await runPublicCheck("https://down.example.com", { db: d.client() as any, ipHash: "e".repeat(64), claim: CLAIM });
  const crm = { send: async () => ({ ok: false, error: "503" }) };
  const r: any = await unlockPublicReport({ id: res.id, email: "a@down.example.com" }, { db: d.client() as any, crm });
  assert.equal(r.ok, true);
});

test("connectHubNotifier signs the body and posts to the auditkit_check source", async () => {
  const { connectHubNotifier } = await import("../crm-intake.ts");
  const { createHmac } = await import("node:crypto");
  assert.equal(connectHubNotifier("https://hub.example.com/intake", ""), null);
  const calls: any[] = [];
  const fakeFetch: any = async (url: string, init: any) => (calls.push({ url, init }), new Response("{}", { status: 200 }));
  const n = connectHubNotifier("https://hub.example.com/api/public/webhooks/intake/", "k3y", fakeFetch)!;
  const r = await n.send({ name: "a@b.co", email: "a@b.co", external_id: "x", marketing_consent: false });
  assert.deepEqual(r, { ok: true });
  assert.equal(calls[0].url, "https://hub.example.com/api/public/webhooks/intake/auditkit_check");
  const expected = createHmac("sha256", "k3y").update(calls[0].init.body).digest("hex");
  assert.equal(calls[0].init.headers["x-webhook-signature"], expected);
});

test("public check: a site is never contacted until the visitor proves they control it", async () => {
  const run = (d: FakeDb, claim: string) =>
    runPublicCheck("https://www.example.com", { db: d.client() as any, ipHash: "p".repeat(64), claim }) as Promise<any>;
  // No record, and someone else's record (readable by anyone in DNS).
  for (const published of [null, "cd".repeat(32)]) {
    const d = db();
    const calls = stubFetch(() => text("x"), published);
    const res = await run(d, CLAIM);
    assert.equal(res.ok, false);
    assert.equal(res.proof.recordName, "_auditkit-check.example.com");
    assert.equal(calls.length, 0);
    assert.equal(d.rows("public_checks").length, 0);
  }
  // DNS unavailable fails closed.
  const d = db();
  const calls = rawStubFetch(
    (url) => (/type=TXT/.test(url) ? text("down", 503) : undefined),
    { answersDns: true },
  );
  assert.equal((await run(d, CLAIM)).ok, false);
  assert.equal(calls.length, 0);
});

test("public check: proof for one site doesn't let redirects or scripts reach another", async () => {
  const d = db();
  const calls = stubFetch((url) =>
    url === "https://app.example.com/"
      ? text(`<script src="https://victim.test/a.js"></script><script src="/b.js"></script>`)
      : url === "https://app.example.com/b.js"
        ? text("", 302, { location: "https://victim.test/b.js" })
        : text("x"),
  );
  const res: any = await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "q".repeat(64), claim: CLAIM });
  assert.equal(res.ok, true);
  assert.equal(res.summary.complete, false);
  assert.ok(!calls.some((u) => u.includes("victim.test")), calls.join());

  const moved = stubFetch(() => text("", 302, { location: "https://victim.test/" }));
  const res2: any = await runPublicCheck("https://app.example.com", { db: d.client() as any, ipHash: "r".repeat(64), claim: CLAIM });
  assert.match(res2.error, /redirects to a different domain/);
  assert.deepEqual(moved, ["https://app.example.com/"]);
});

test("public check: proof covers a domain, never an IP address or a top-level domain", () => {
  assert.equal(proofScope("www.example.com"), "example.com");
  assert.equal(proofScope("app.example.com"), "app.example.com");
  assert.equal(proofScope("www.com"), "www.com");
  assert.equal(proofScope("93.184.216.34"), null);
  assert.equal(proofScope("[2606:4700::1111]"), null);
});

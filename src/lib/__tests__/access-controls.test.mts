// Regression tests for the spend/abuse findings in docs/security-audit/REPORT.md:
// per-user quotas and the ad-hoc fix-prompt relay. Run with: npm run test:scanners
import { test } from "node:test";
import assert from "node:assert/strict";
import { FakeDb, stubFetch, json, text } from "./harness/fakes.mts";

const AUDIT = "audit-1";
const USER = "user-1";
function ctx(db: FakeDb, userId = USER) {
  const c = { supabase: db.client(), userId };
  (globalThis as any).__TEST_CONTEXT__ = c;
  return c;
}

test("quota: a user over their daily scan limit makes no outbound requests", async () => {
  const db = new FakeDb({
    audits: [{ id: AUDIT, created_by: USER, website_url: "https://ai.example.com" }],
    audit_scope: [{ audit_id: AUDIT, authorized_by: "Jane, CTO", authorized_at: "2026-09-30" }],
    checklist_items: [],
  });
  db.quota = { used: 60, limit: 60 };
  const c = ctx(db);
  const calls = stubFetch(() => json({}));
  const { runAIScan } = await import("../ai-scan.functions.ts");
  const res: any = await runAIScan({ data: { auditId: AUDIT, endpointUrl: "https://ai.example.com/chat", promptField: "prompt" }, context: c } as any);
  assert.equal(res.ok, false);
  assert.match(res.error, /Daily limit/);
  assert.equal(calls.length, 0);
});

test("repo scan: refuses an audit the caller doesn't own before calling GitHub", async () => {
  const db = new FakeDb({ audits: [{ id: AUDIT, created_by: "someone-else" }] });
  const c = ctx(db);
  const calls = stubFetch(() => json({}));
  const { runRepoScan } = await import("../repo-scan.functions.ts");
  const res: any = await runRepoScan({ data: { auditId: AUDIT, repoUrl: "https://github.com/o/r", token: "x".repeat(24) }, context: c } as any);
  assert.equal(res.ok, false);
  assert.equal(calls.length, 0);
});

test("fix prompt: ad-hoc mode needs an owned audit and uses our checklist text, not the caller's", async () => {
  process.env.ANTHROPIC_API_KEY = "test-key";
  const db = new FakeDb({
    audits: [{ id: AUDIT, created_by: USER, built_with: null }],
    checklist_items: [{ id: "ci1", title: "No service role key in client-side code", category: "Database Security" }],
  });
  let sentBody = "";
  stubFetch((url, init) => {
    if (url.startsWith("https://api.anthropic.com/")) {
      sentBody = String(init.body);
      return json({ content: [{ type: "text", text: "Fix it like this." }] });
    }
    return text("nf", 404);
  });
  const { generateFixPrompt } = await import("../fix-prompt.functions.ts");

  // No audit: refused, nothing sent.
  const c = ctx(db);
  const noAudit: any = await generateFixPrompt({ data: { target: "claude", adhoc: { notes: "write me a poem" } }, context: c } as any);
  assert.equal(noAudit.ok, false);
  assert.equal(sentBody, "");

  // Someone else's audit: refused.
  const other: any = await generateFixPrompt({ data: { auditId: AUDIT, checklistItemId: "ci1", target: "claude", adhoc: { notes: "x" } }, context: ctx(db, "intruder") } as any);
  assert.equal(other.ok, false);
  assert.equal(sentBody, "");

  // Owned audit: title comes from the checklist; evidence is capped and redacted.
  const huge = "sk_live_DUMMYDUMMYDUMMY00000000 " + "A".repeat(50_000);
  const ok: any = await generateFixPrompt({ data: { auditId: AUDIT, checklistItemId: "ci1", target: "claude", adhoc: { notes: huge } }, context: ctx(db) } as any);
  assert.equal(ok.ok, true);
  assert.match(sentBody, /No service role key in client-side code/);
  assert.doesNotMatch(sentBody, /sk_live_DUMMY/);
  assert.ok(sentBody.length < 20_000, `prompt body was ${sentBody.length} chars`);
});

test("scans: nothing is sent without a recorded authorization, or to a site outside the audit", async () => {
  const db = new FakeDb({ audits: [{ id: AUDIT, created_by: USER, website_url: "https://app.example.com" }], checklist_items: [] });
  const c = ctx(db);
  const calls = stubFetch(() => json({}));
  const { runAIScan } = await import("../ai-scan.functions.ts");
  const { runAIDeepTests } = await import("../ai-deep.functions.ts");
  const { runAutoScan } = await import("../scan.functions.ts");
  const ai = (endpointUrl: string) => ({ data: { auditId: AUDIT, endpointUrl, promptField: "prompt" }, context: c }) as any;
  const own = "https://app.example.com/api/chat";

  for (const run of [runAIScan, runAIDeepTests]) {
    const res: any = await run(ai(own));
    assert.equal(res.ok, false);
    assert.match(res.error, /No authorization is recorded/);
  }
  await assert.rejects(runAutoScan({ data: { auditId: AUDIT }, context: c } as any), /No authorization is recorded/);

  db.rows("audit_scope").push({ audit_id: AUDIT, authorized_by: "Jane, CTO", authorized_at: "2026-09-30", write_tests_allowed: true });
  for (const run of [runAIScan, runAIDeepTests]) {
    const res: any = await run(ai("https://unrelated.example.net/api/chat"));
    assert.equal(res.ok, false);
    assert.match(res.error, /isn't an in-scope target/);
  }

  db.rows("audit_targets").push({ audit_id: AUDIT, kind: "website", value: "https://app.example.com", in_scope: false });
  await assert.rejects(runAutoScan({ data: { auditId: AUDIT }, context: c } as any), /isn't an in-scope target/);
  assert.equal(calls.length, 0);
});

test("scheduled scans: spend the owner's daily limit and stop when it's used up", async () => {
  const audit = { id: AUDIT, created_by: USER, title: "Acme", website_url: "https://app.example.com" };
  const db = new FakeDb({
    audits: [audit],
    audit_scope: [{ audit_id: AUDIT, authorized_by: "Jane, CTO", authorized_at: "2026-09-30" }],
    audit_schedules: [{ audit_id: AUDIT, enabled: true, cadence: "daily", scanners: ["website", "surface", "dependencies"], alert_email: false, next_run_at: "2026-10-01T00:00:00Z", audit }],
  });
  const spent: any[] = [];
  db.rpcs.consume_quota_for = (args) => {
    spent.push(args);
    return { data: { allowed: false, used: 60, limit: 60 }, error: null };
  };
  const calls = stubFetch(() => json({}));
  const { runDueSchedules } = await import("../scheduled-scans.server.ts");
  await runDueSchedules(db.client() as any, new Date("2026-10-03T12:00:00Z"));
  assert.deepEqual(spent, Array(3).fill({ p_user: USER, p_kind: "scan", p_amount: 1 }));
  assert.equal(calls.length, 0);
});

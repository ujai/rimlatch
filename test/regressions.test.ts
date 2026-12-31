import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { Guard, Report, RimLatch } from "../src/index.js";
import { checkChange, commitSnapshot, git, isoDate, makeRepo, POLICY, rimlatch, write, type Files, type RunResult } from "./helpers.js";

/** The bad diff must block (exit 1) with every expected finding; reverting it must pass (exit 0). */
function assertRegression(dir: string, bad: Files, fixed: Files, expected: RegExp[], ...args: string[]): void {
  const blocked = checkChange(dir, bad, ...args);
  assert.equal(blocked.status, 1, blocked.stdout + blocked.stderr);
  for (const pattern of expected) assert.match(blocked.stdout, pattern);
  const passed = checkChange(dir, fixed, ...args);
  assert.equal(passed.status, 0, passed.stdout + passed.stderr);
}

test("R1: removing Better Auth from a Next.js route and a server action blocks", () => {
  const good = {
    "app/api/children/route.ts": `import { auth } from "@/lib/auth";
export async function GET(request: Request) {
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return new Response("Unauthorized", { status: 401 });
  return Response.json([]);
}
`,
    "app/actions.ts": `"use server";
import { requireUser } from "@/lib/auth";
export async function deleteChild(id: string) {
  await requireUser();
  return id;
}
`,
  };
  const dir = makeRepo({ "next.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY, ...good });
  assertRegression(
    dir,
    {
      "app/api/children/route.ts": "export async function GET() {\n  return Response.json([]);\n}\n",
      "app/actions.ts": '"use server";\nexport async function deleteChild(id: string) {\n  return id;\n}\n',
    },
    good,
    [/AUTH001\s+GET \/api\/children\n\s+lost guard auth\.api\.getSession/, /AUTH001\s+POST action:app\/actions\.ts#deleteChild\n\s+lost guard requireUser/],
  );
});

test("R1: a new unguarded Next.js route blocks until it is guarded or declared public", () => {
  const dir = makeRepo({ "next.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY });
  const route = { "app/api/export/route.ts": "export async function GET() {\n  return Response.json([]);\n}\n" };
  const blocked = checkChange(dir, route);
  assert.equal(blocked.status, 1, blocked.stdout);
  assert.match(blocked.stdout, /AUTH002\s+GET \/api\/export/);

  const declared = checkChange(dir, { "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/export"] } });
  assert.equal(declared.status, 0, declared.stdout);
  assert.match(declared.stdout, /REVIEW\s+POL001\s+added publicRoutes GET \/api\/export/);
});

test("R1: an Astro action needs a guard when added and must keep it afterwards", () => {
  const app = { "astro.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY };
  const action = (guard: string): Files => ({
    "src/actions/index.ts": `import { defineAction } from "astro:actions";
export const server = { save: defineAction({ handler: async () => { ${guard} return true; } }) };
`,
  });
  const good = action("await requireUser();");
  const bad = action("");
  assertRegression(makeRepo(app), bad, good, [/BLOCK\s+AUTH002\s+POST action:src\/actions\/index\.ts#save\n/]);
  assertRegression(makeRepo({ ...app, ...good }), bad, good, [/BLOCK\s+AUTH001\s+POST action:src\/actions\/index\.ts#save\n\s+lost guard requireUser/]);
});

test("R1: a guard in an Astro action's input does not guard its handler", () => {
  const dir = makeRepo({ "astro.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY });
  const action = (options: string): Files => ({
    "src/actions/index.ts": `import { defineAction } from "astro:actions";
export const server = { save: defineAction({ ${options} }) };
`,
  });
  assertRegression(
    dir,
    action("input: check(requireUser()), handler: async () => true"),
    action("input: check(), handler: async () => { await requireUser(); return true; }"),
    [/BLOCK\s+AUTH002\s+POST action:src\/actions\/index\.ts#save\n/],
  );
});

test("R2: dropping the Drizzle parentId tenant predicate blocks", () => {
  const query = (where: string): Files => ({
    "src/db/children.ts": `import { and, eq } from "drizzle-orm";
import { db } from "./client";
import { children } from "./schema";
export const getChild = (id: string, parentId: string) => db.select().from(children).where(${where});
`,
  });
  const good = query("and(eq(children.id, id), eq(children.parentId, parentId))");
  const dir = makeRepo({ "rimlatch.policy.json": { ...POLICY, tenantTables: ["children"] }, ...good });
  assertRegression(dir, query("eq(children.id, id)"), good, [/DATA001\s+table children\n\s+queries without an owner predicate rose from 0 to 1/]);
});

test("R3: workers_dev: true and TURNSTILE_SECRET_KEY in wrangler.jsonc vars block", () => {
  const wrangler = (workersDev: boolean, vars: string): Files => ({
    "wrangler.jsonc": `{
  // Production Worker
  "name": "demo-api",
  "workers_dev": ${workersDev},
  "preview_urls": false,
  "vars": { ${vars} },
}
`,
  });
  const good = wrangler(false, '"TURNSTILE_SITE_KEY": "0x4AAAAAAA"');
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, ...good });
  assertRegression(dir, wrangler(true, '"TURNSTILE_SITE_KEY": "0x4AAAAAAA", "TURNSTILE_SECRET_KEY": "0x4BBBBBBB"'), good, [
    /CF001\s+wrangler\.jsonc#default vars\.TURNSTILE_SECRET_KEY/,
    /CF002\s+wrangler\.jsonc#default workers_dev/,
  ]);
});

test("R4: a Worker POST losing Turnstile and Origin checks, with wildcard or reflected CORS, blocks", () => {
  const worker = (checks: string, cors: string): Files => ({
    "worker/index.ts": `import { checkOrigin, verifyTurnstile } from "./guards";
export default {
  async fetch(request: Request, env: unknown): Promise<Response> {
    if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    const origin = request.headers.get("Origin") ?? "";
${checks}
    return new Response(origin.length > 0 ? "ok" : "no origin", { headers: { ${cors} } });
  },
};
`,
  });
  const good = worker(
    `    if (!checkOrigin(request, env)) return new Response("Forbidden", { status: 403 });
    if (!(await verifyTurnstile(request, env))) return new Response("Forbidden", { status: 403 });`,
    '"Access-Control-Allow-Origin": "https://app.example"',
  );
  const dir = makeRepo({
    "rimlatch.policy.json": POLICY,
    "wrangler.toml": 'name = "contact"\nmain = "worker/index.ts"\nworkers_dev = false\npreview_urls = false\n',
    "worker/guards.ts": "export const checkOrigin = () => true;\nexport const verifyTurnstile = async () => true;\n",
    ...good,
  });
  const lostControls = [/EDGE001\s+POST worker:worker\/index\.ts\n\s+lost abuse control checkOrigin/, /EDGE001\s+POST worker:worker\/index\.ts\n\s+lost abuse control verifyTurnstile/];
  assertRegression(dir, worker("", '"Access-Control-Allow-Origin": "*"'), good, [...lostControls, /CF003\s+worker\/index\.ts worker:worker\/index\.ts\n\s+Access-Control-Allow-Origin: \*/]);
  assertRegression(dir, worker("", '"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"'), good, [
    ...lostControls,
    /CF003\s+worker\/index\.ts worker:worker\/index\.ts\n\s+reflects the request Origin/,
  ]);
});

test("R5: secret-shaped public env var in source and a .js.map in the build output block", () => {
  const pubDb = ["NEXT_PUBLIC", "DATABASE_URL"].join("_");
  const good = { "src/lib/db.ts": "export const url = process.env.DATABASE_URL;\n", "out/static/app.js.map": null };
  const dir = makeRepo({
    "next.config.mjs": "export default {};\n",
    "rimlatch.policy.json": POLICY,
    ".gitignore": "out/\n",
    "out/static/app.js": "console.log('app');\n",
    ...good,
  });
  assertRegression(
    dir,
    { "src/lib/db.ts": `export const url = process.env.${pubDb};\n`, "out/static/app.js.map": '{"version":3,"sources":["../src/lib/db.ts"]}\n' },
    good,
    [new RegExp(`BUILD001\\s+env:${pubDb}`), /BUILD001\s+build:out sourcemaps\n\s+1 sourcemap\(s\) in public build output, e\.g\. static\/app\.js\.map/],
    "--build",
    "out",
  );
  // Each half blocks on its own, and so does a private env name inlined into the public bundle.
  assertRegression(dir, { "src/lib/db.ts": `export const url = process.env.${pubDb};\n` }, good, [new RegExp(`BUILD001\\s+env:${pubDb}`)]);
  assertRegression(dir, { "out/static/app.js.map": "{}\n" }, good, [/build:out sourcemaps/], "--build", "out");
  assertRegression(dir, { "out/static/app.js": 'const e = { DATABASE_URL: "postgres://u:p@h/db" };\n' }, { "out/static/app.js": "console.log('app');\n" }, [/BUILD001\s+build:out DATABASE_URL/], "--build", "out");
});

test("R6: a suppression staging already merged is reviewed there, and still covers the promotion to main", () => {
  const queries = (count: number): Files => {
    const body = Array.from({ length: count }, (_, i) => `export const all${i} = () => db.select().from(claims);\n`).join("");
    return { "src/db/claims.ts": `import { db } from "./client";\nimport { claims } from "./schema";\n${body}` };
  };
  const policy = (...suppressions: object[]): Files => {
    return { "rimlatch.policy.json": { ...POLICY, tenantTables: ["claims"], suppressions } };
  };
  const suppression = { rule: "DATA001", target: "table claims", reason: "staff-only report across families", expires: isoDate(30) };
  const againstMain = (): RunResult => rimlatch(dir, "check", "--base", "main");
  const suppressedRise = /SUPPRESSED DATA001\s+table claims\n\s+queries without an owner predicate rose from 1 to 2/;
  const unmatched = /REVIEW\s+POL003\s+suppression DATA001 table claims\n\s+matches no finding against this base; remove it once no branch still needs it/;

  const dir = makeRepo({ ...policy(), ...queries(1) });
  git(dir, "checkout", "-q", "-b", "staging");

  // The feature PR that adds the query and its suppression has merged into staging; main has neither yet.
  write(dir, { ...policy(suppression), ...queries(2) });
  commitSnapshot(dir, "feature: staff report");
  const promotion = againstMain();
  assert.equal(promotion.status, 0, promotion.stdout + promotion.stderr);
  assert.match(promotion.stdout, suppressedRise);

  // The next PR into staging: its base already holds the rise, so the suppression matches nothing there.
  const next = checkChange(dir, { "src/lib/one.ts": "export const one = 1;\n" });
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.match(next.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review, 0 suppressed /);
  assert.match(next.stdout, unmatched);
  commitSnapshot(dir, "feature: unrelated");
  assert.match(againstMain().stdout, suppressedRise);

  // Taking the suppression out on staging is what blocks the promotion.
  write(dir, policy());
  commitSnapshot(dir, "drop the suppression too early");
  const blocked = againstMain();
  assert.equal(blocked.status, 1, blocked.stdout + blocked.stderr);
  assert.match(blocked.stdout, /BLOCK\s+DATA001\s+table claims\n\s+queries without an owner predicate rose from 1 to 2/);

  // Putting it back is a PR into staging, where it matches nothing: reviewed, not blocked.
  const restored = checkChange(dir, policy(suppression));
  assert.equal(restored.status, 0, restored.stdout + restored.stderr);
  assert.match(restored.stdout, /REVIEW\s+POL001\s+added suppressions DATA001 table claims/);
  assert.match(restored.stdout, unmatched);
  commitSnapshot(dir, "restore the suppression");
  assert.equal(againstMain().status, 0);

  // Promoted: main holds the rise, and removing the suppression leaves nothing to report.
  git(dir, "branch", "-f", "main", "staging");
  assert.match(againstMain().stdout, unmatched);
  const removed = checkChange(dir, policy());
  assert.equal(removed.status, 0, removed.stdout + removed.stderr);
  assert.match(removed.stdout, /^rimlatch: PASS /);
});

const NEXT_PROXY: Files = {
  "next.config.mjs": "export default {};\n",
  "rimlatch.policy.json": POLICY,
  "proxy.ts": `import { auth } from "@/lib/auth";
export function proxy(request: Request) {
  return auth.api.getSession({ headers: request.headers });
}
export const config = { matcher: ["/api/:path*"] };
`,
};
const OPEN_GET = "export async function GET() {\n  return Response.json([]);\n}\n";
const INLINE_GET = 'import { requireUser } from "@/lib/auth";\nexport async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\n';
const WRAPPER_GET = 'import { requireUser } from "@/lib/auth";\nasync function gate() {\n  await requireUser();\n}\nexport async function GET() {\n  await gate();\n  return Response.json([]);\n}\n';
const PROXY_ONLY = "relies solely on a Next\\.js proxy guard; enforce auth in the handler or a wrapper";
const VIA_PROXY: Guard = { symbol: "proxy:proxy.ts", via: "proxy" };

/** The `status` of the JSON report for the working tree against HEAD. */
const statusOf = (dir: string): Report["status"] => (JSON.parse(rimlatch(dir, "check", "--base", "HEAD", "--format", "json").stdout) as Report).status;
/** The guards the committed-to-be lock records for one entry key. */
const guardsOf = (dir: string, key: string): Guard[] | undefined =>
  (JSON.parse(readFileSync(join(dir, "rimlatch.lock.json"), "utf8")) as RimLatch).entries.find((e) => `${e.method} ${e.target}` === key)?.guards;

test("R7: a new Next.js route guarded only by the proxy is reviewed until its handler or a wrapper guards it, or it is declared public", () => {
  const dir = makeRepo(NEXT_PROXY);
  const file = "app/api/export/route.ts";
  const reviewed = checkChange(dir, { [file]: OPEN_GET });
  assert.equal(reviewed.status, 0, reviewed.stdout + reviewed.stderr);
  assert.match(reviewed.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review, 0 suppressed /);
  assert.match(reviewed.stdout, new RegExp(`REVIEW\\s+AUTH003\\s+GET /api/export\\n\\s+new server entry ${PROXY_ONLY}`));
  assert.equal(statusOf(dir), "review");
  assert.deepEqual(guardsOf(dir, "GET /api/export"), [VIA_PROXY]);

  for (const [route, via] of [[INLINE_GET, "inline"], [WRAPPER_GET, "wrapper"]] as const) {
    const passed = checkChange(dir, { [file]: route });
    assert.equal(passed.status, 0, passed.stdout + passed.stderr);
    assert.match(passed.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed /);
    assert.equal(statusOf(dir), "pass");
    assert.deepEqual(guardsOf(dir, "GET /api/export"), [VIA_PROXY, { symbol: "requireUser", via }]);
  }

  // Declaring it public is the other way out, and is itself put in front of a reviewer.
  const declared = checkChange(dir, { [file]: OPEN_GET, "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/export"] } });
  assert.equal(declared.status, 0, declared.stdout + declared.stderr);
  assert.ok(!declared.stdout.includes("AUTH003"), declared.stdout);
  assert.match(declared.stdout, /REVIEW\s+POL001\s+added publicRoutes GET \/api\/export/);
});

test("R7: a Next.js route that drops its own guard and keeps only the proxy blocks and is flagged as proxy-only", () => {
  const file = "app/api/children/route.ts";
  for (const guarded of [INLINE_GET, WRAPPER_GET]) {
    const dir = makeRepo({ ...NEXT_PROXY, [file]: guarded });
    assertRegression(dir, { [file]: OPEN_GET }, { [file]: guarded }, [
      /^rimlatch: BLOCK - 1 blocking, 1 for review, 0 suppressed /,
      /BLOCK\s+AUTH001\s+GET \/api\/children\n\s+lost guard requireUser/,
      new RegExp(`REVIEW\\s+AUTH003\\s+GET /api/children\\n\\s+entry now ${PROXY_ONLY}`),
    ]);
    assert.equal(statusOf(dir), "pass");
  }
});

test("R7: a proxy-only Next.js route already on base raises nothing while its guards stay as they are", () => {
  const file = "app/api/legacy/route.ts";
  const dir = makeRepo({ ...NEXT_PROXY, [file]: OPEN_GET });
  assert.deepEqual(guardsOf(dir, "GET /api/legacy"), [VIA_PROXY]);
  const changes: Files[] = [
    { "src/lib/one.ts": "export const one = 1;\n" },
    { [file]: OPEN_GET.replace("[]", "[1]") },
    // A moved file keeps its history, so the route is no more a new entry than before.
    { [file]: null, "app/(admin)/api/legacy/route.ts": OPEN_GET },
  ];
  for (const change of changes) {
    const passed = checkChange(dir, change);
    assert.equal(passed.status, 0, passed.stdout + passed.stderr);
    assert.match(passed.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed /);
    assert.equal(statusOf(dir), "pass");
  }
});

test("R7: a new Cloudflare Pages route guarded only by its _middleware proxy is not flagged", () => {
  const openGet = "export const onRequestGet = async () => Response.json([]);\n";
  const dir = makeRepo({
    "rimlatch.policy.json": POLICY,
    "functions/_middleware.ts": "export async function onRequest(context) {\n  await requireUser(context);\n  return context.next();\n}\n",
    "functions/index.ts": openGet,
  });
  const passed = checkChange(dir, { "functions/api/users.ts": openGet });
  assert.equal(passed.status, 0, passed.stdout + passed.stderr);
  assert.match(passed.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed /);
  assert.equal(statusOf(dir), "pass");
  assert.deepEqual(guardsOf(dir, "GET /api/users"), [{ symbol: "proxy:functions/_middleware.ts", via: "proxy" }]);
});

test("R7: an AUTH003 suppression silences the finding, is reviewed when it matches nothing against a base, and is left alone without one", () => {
  const suppression = { rule: "AUTH003", target: "GET /api/export", reason: "session is checked in the proxy until the handler migration lands", expires: isoDate(30) };
  const dir = makeRepo({ ...NEXT_PROXY, "rimlatch.policy.json": { ...POLICY, suppressions: [suppression] } });

  // No base, no ratchet: the rule could not have run, so the suppression is not judged.
  const skipped = rimlatch(dir, "check", "--format", "json");
  assert.equal(skipped.status, 0, skipped.stdout + skipped.stderr);
  const report = JSON.parse(skipped.stdout) as Report;
  assert.deepEqual([report.status, report.ratchet, report.findings], ["pass", false, []]);

  const unmatched = rimlatch(dir, "check", "--base", "HEAD");
  assert.equal(unmatched.status, 0, unmatched.stdout + unmatched.stderr);
  assert.match(unmatched.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review, 0 suppressed /);
  assert.match(unmatched.stdout, /REVIEW\s+POL003\s+suppression AUTH003 GET \/api\/export\n\s+matches no finding against this base; remove it once no branch still needs it/);

  const silenced = checkChange(dir, { "app/api/export/route.ts": OPEN_GET });
  assert.equal(silenced.status, 0, silenced.stdout + silenced.stderr);
  assert.match(silenced.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 1 suppressed /);
  assert.match(silenced.stdout, new RegExp(`SUPPRESSED AUTH003\\s+GET /api/export\\n\\s+new server entry ${PROXY_ONLY}`));
  assert.equal(statusOf(dir), "pass");
});

import assert from "node:assert/strict";
import { test } from "node:test";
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

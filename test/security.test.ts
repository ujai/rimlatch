import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { check, ConfigError, extract, globMatch, POLICY_FILE, STARTER_POLICY, type Finding, type Report, type RimLatch } from "../src/index.js";
import { applySuppressions } from "../src/rules.js";
import { checkChange, git, isoDate, makeRepo, POLICY, rimlatch, write, type Files } from "./helpers.js";

const NEXT = { "next.config.mjs": "export default {};\n" };
const OPEN_ROUTE = "export async function GET() {\n  return Response.json([]);\n}\n";
const GUARDED_ROUTE = "export async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\n";
const WRANGLER_OPEN = 'name = "api"\nworkers_dev = true\npreview_urls = false\n';
const CF002_TARGET = "wrangler.toml#default workers_dev";

function plainDir(files: Files): string {
  const dir = mkdtempSync(join(tmpdir(), "rimlatch-sec-"));
  write(dir, files);
  return dir;
}

const lockOf = (files: Files): RimLatch => extract(plainDir(files), STARTER_POLICY).lock;

function jsonReport(dir: string, ...args: string[]): { status: number | null; findings: Finding[] } {
  const run = rimlatch(dir, "check", "--format", "json", ...args);
  assert.notEqual(run.stdout, "", run.stderr);
  return { status: run.status, findings: (JSON.parse(run.stdout) as Report).findings };
}

const targets = (findings: Finding[], rule: string): string[] => findings.filter((f) => f.rule === rule).map((f) => f.target);

/** A file outside the repository that no rimlatch run may read into a report or write to. */
function outsideFile(text: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "rimlatch-outside-")), "target.txt");
  write(join(path, ".."), { "target.txt": text });
  return path;
}

test("S1: a symlinked lock or policy is refused and its target is never written", () => {
  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/ping/route.ts": GUARDED_ROUTE });
  const victim = outsideFile("KEEP\n");
  rmSync(join(dir, "rimlatch.lock.json"));
  symlinkSync(victim, join(dir, "rimlatch.lock.json"));
  const snapshot = rimlatch(dir, "snapshot");
  assert.equal(snapshot.status, 2, snapshot.stdout + snapshot.stderr);
  assert.match(snapshot.stderr, /rimlatch\.lock\.json: refusing to read a symlinked source file/);
  assert.equal(readFileSync(victim, "utf8"), "KEEP\n");
  assert.equal(rimlatch(dir, "check").status, 2, "a symlinked lock is not read either");

  // Untracked and git-ignored, the lock is no longer a listed file, so the write itself has to refuse the symlink.
  git(dir, "rm", "-q", "--cached", "rimlatch.lock.json");
  write(dir, { ".gitignore": "rimlatch.lock.json\n" });
  const ignored = rimlatch(dir, "snapshot");
  assert.equal(ignored.status, 2, ignored.stdout + ignored.stderr);
  assert.match(ignored.stderr, /rimlatch\.lock\.json: refusing to write over a symlink/);
  assert.equal(readFileSync(victim, "utf8"), "KEEP\n");
  assert.equal(rimlatch(dir, "check").status, 2, "nor is it read as the committed lock");

  const dangling = join(victim, "..", "created-by-rimlatch.json");
  rmSync(join(dir, "rimlatch.lock.json"));
  symlinkSync(dangling, join(dir, "rimlatch.lock.json"));
  assert.equal(rimlatch(dir, "snapshot").status, 2);
  assert.ok(!existsSync(dangling), "a dangling symlink must not be written through");
  write(dir, { ".gitignore": null });

  rmSync(join(dir, "rimlatch.lock.json"));
  rmSync(join(dir, "rimlatch.policy.json"));
  symlinkSync(dangling, join(dir, "rimlatch.policy.json"));
  const init = rimlatch(dir, "snapshot", "--init");
  assert.equal(init.status, 2, init.stdout + init.stderr);
  assert.ok(!existsSync(dangling), "--init must not create a policy through a dangling symlink");
  assert.deepEqual(readFileSync(victim, "utf8"), "KEEP\n");
});

test("S1: symlinked source files and --build contents are refused, never followed", () => {
  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, ".gitignore": "out/\n", "src/db.ts": "export const url = process.env.DATABASE_URL;\n", "out/app.js": "console.log(1);\n" });
  const stolenEnv = ["NEXT_PUBLIC", "STOLEN_SECRET_KEY"].join("_");
  const secret = outsideFile(`export const POST = () => process.env.${stolenEnv};\nconst leak = "DATABASE_URL";\n`);
  assert.equal(rimlatch(dir, "check", "--build", "out").status, 0);

  // A symlink the extractors would never read is skipped without being followed.
  symlinkSync(secret, join(dir, "NOTES.md"));
  const skipped = rimlatch(dir, "check", "--build", "out");
  assert.equal(skipped.status, 0, skipped.stdout + skipped.stderr);
  rmSync(join(dir, "NOTES.md"));

  mkdirSync(join(dir, "app/api/stolen"), { recursive: true });
  symlinkSync(secret, join(dir, "app/api/stolen/route.ts"));
  for (const command of [["snapshot"], ["check"]]) {
    const run = rimlatch(dir, ...command);
    assert.equal(run.status, 2, run.stdout + run.stderr);
    assert.match(run.stderr, /app\/api\/stolen\/route\.ts: refusing to read a symlinked source file/);
    assert.ok(!run.stdout.includes("STOLEN"));
  }
  rmSync(join(dir, "app/api/stolen/route.ts"));

  symlinkSync(secret, join(dir, "out/leak.js"));
  const linked = rimlatch(dir, "check", "--build", "out");
  assert.equal(linked.status, 2, linked.stdout + linked.stderr);
  assert.match(linked.stderr, /--build: refusing symlink out\/leak\.js/);
  rmSync(join(dir, "out/leak.js"));

  symlinkSync(join(secret, ".."), join(dir, "linked-out"));
  for (const build of ["linked-out", join(secret, ".."), "../"]) {
    const escaped = rimlatch(dir, "check", "--build", build);
    assert.equal(escaped.status, 2, escaped.stdout + escaped.stderr);
    assert.match(escaped.stderr, /--build: .* resolves outside the project directory/);
  }
  assert.match(readFileSync(secret, "utf8"), /^export const POST/, "the external target is untouched");
});

test("S2: only a base commit that genuinely lacks a lock skips the ratchet; every other git failure exits 2", () => {
  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY });
  for (const base of ["--base=--help", "--base=--output=/tmp/x", "--base=-", "--base=", "--base=no-such-ref", "--base=HEAD:rimlatch.lock.json"]) {
    const run = rimlatch(dir, "check", base);
    assert.equal(run.status, 2, `${base}: ${run.stdout}${run.stderr}`);
    assert.match(run.stderr, /--base: (?:invalid|unknown) git ref/);
  }

  const bad = checkChange(dir, { "app/api/export/route.ts": OPEN_ROUTE });
  assert.equal(bad.status, 1, bad.stdout);
  assert.match(bad.stdout, /ratchet vs HEAD/);

  // The base lock is in the commit's tree but its blob cannot be read: that is a failure, not an absence.
  const blob = git(dir, "rev-parse", "HEAD:rimlatch.lock.json").trim();
  rmSync(join(dir, ".git/objects", blob.slice(0, 2), blob.slice(2)));
  const unreadable = rimlatch(dir, "check", "--base", "HEAD");
  assert.equal(unreadable.status, 2, unreadable.stdout + unreadable.stderr);
  assert.match(unreadable.stderr, /git cat-file .* failed/);

  const fresh = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY });
  git(fresh, "rm", "-q", "--cached", "rimlatch.lock.json");
  git(fresh, "commit", "-q", "-m", "no lock yet");
  const absent = checkChange(fresh, { "app/api/export/route.ts": OPEN_ROUTE });
  assert.equal(absent.status, 0, absent.stdout + absent.stderr);
  assert.match(absent.stdout, /no lockfile at HEAD: ratchet skipped/);
});

test("S3: a re-exported Next.js route stays in the lock, unguarded", () => {
  const impl = "export async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\nexport const POST = GET;\n";
  const lock = lockOf({ ...NEXT, "app/api/re/route.ts": 'export { GET, POST as PUT } from "./impl";\n', "app/api/re/impl.ts": impl, "app/api/star/route.ts": 'export * from "../re/impl";\n' });
  assert.deepEqual(
    lock.entries.map((e) => [e.method, e.target, e.guards.length]),
    [
      ["GET", "/api/re", 0],
      ["PUT", "/api/re", 0],
      ...["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"].map((method) => [method, "/api/star", 0]),
    ],
  );

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/children/route.ts": GUARDED_ROUTE });
  const moved = checkChange(dir, { "app/api/children/route.ts": 'export { GET } from "./impl";\n', "app/api/children/impl.ts": GUARDED_ROUTE });
  assert.equal(moved.status, 1, moved.stdout);
  assert.match(moved.stdout, /AUTH001\s+GET \/api\/children\n\s+lost guard requireUser/);
  assert.equal(checkChange(dir, { "app/api/children/route.ts": GUARDED_ROUTE, "app/api/children/impl.ts": null }).status, 0);

  const added = checkChange(dir, { "app/api/export/route.ts": 'export { GET } from "../children/route";\n' });
  assert.equal(added.status, 1, added.stdout);
  assert.match(added.stdout, /AUTH002\s+GET \/api\/export/);
});

test("S3: a guarded helper the handler never calls confers no guard", () => {
  const helper = "async function audit() {\n  await requireUser();\n}\n";
  const guards = (handler: string): string[] => lockOf({ ...NEXT, "app/api/x/route.ts": helper + handler }).entries.flatMap((e) => e.guards.map((g) => `${g.symbol}:${g.via}`));
  assert.deepEqual(guards("export async function GET() {\n  await audit();\n  return Response.json([]);\n}\n"), ["requireUser:wrapper"]);
  assert.deepEqual(guards("const jobs = { audit };\nexport async function GET() {\n  return Response.json(Object.keys(jobs));\n}\n"), []);
  assert.deepEqual(guards("export async function GET() {\n  const audit = 1;\n  return Response.json({ audit, later: audit });\n}\n"), []);
  assert.deepEqual(guards("export async function GET(req: Request) {\n  return Response.json({ audit: req.url, name: audit.name });\n}\n"), []);
  assert.deepEqual(guards("const withAudit = (h: () => Response) => async () => {\n  await audit();\n  return h();\n};\nexport const GET = withAudit(() => Response.json([]));\n"), ["requireUser:wrapper"]);

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/x/route.ts": `${helper}export async function GET() {\n  await audit();\n  return Response.json([]);\n}\n` });
  const dropped = checkChange(dir, { "app/api/x/route.ts": `${helper}export const helpers = { audit };\nexport async function GET() {\n  return Response.json([]);\n}\n` });
  assert.equal(dropped.status, 1, dropped.stdout);
  assert.match(dropped.stdout, /AUTH001\s+GET \/api\/x\n\s+lost guard requireUser/);
});

test("S3: only an unconditional, understood matcher on a guarding proxy function confers a proxy guard", () => {
  const guarded = "export async function proxy(req) {\n  const session = await auth.api.getSession(req);\n  return session ? undefined : Response.redirect('/login');\n}\n";
  const proxied = (proxy: string): { guards: number; matchers: string[] } => {
    const lock = lockOf({ ...NEXT, "app/api/admin/[id]/route.ts": OPEN_ROUTE, "proxy.ts": proxy });
    return { guards: lock.entries[0].guards.length, matchers: lock.proxies[0].matchers };
  };
  const config = (matcher: string): string => `${guarded}export const config = { matcher: ${matcher} };\n`;

  assert.deepEqual(proxied(guarded), { guards: 1, matchers: ["/:path*"] });
  assert.deepEqual(proxied(config('["/api/:path*"]')), { guards: 1, matchers: ["/api/:path*"] });
  assert.deepEqual(proxied(config('"/api/admin/:id"')), { guards: 1, matchers: ["/api/admin/:id"] });
  assert.deepEqual(proxied(config('["/api/(.*)"]')), { guards: 1, matchers: ["/api/(.*)"] });

  assert.equal(proxied(config('["/api/admin/42"]')).guards, 0, "one literal id does not cover a dynamic segment");
  assert.equal(proxied(config('["/dashboard/:path*"]')).guards, 0);
  assert.deepEqual(proxied(config('[{ source: "/api/:path*", has: [{ type: "header", key: "x-preview" }] }]')), { guards: 0, matchers: ["/api/:path* (conditional)"] });
  assert.deepEqual(proxied(config('[{ source: "/api/:path*", missing: [{ type: "cookie", key: "session" }] }]')), { guards: 0, matchers: ["/api/:path* (conditional)"] });
  assert.equal(proxied(config('["/((?!api/admin|_next/static|favicon.ico).*)"]')).guards, 0, "a regex matcher is never evaluated");
  assert.equal(proxied(config('["/api/(admin|public)/:id"]')).guards, 0);
  assert.deepEqual(proxied(`const MATCHERS = ["/api/:path*"];\n${config("MATCHERS")}`), { guards: 0, matchers: ["<dynamic>"] });
  assert.deepEqual(proxied(`${guarded}export const config = buildConfig();\n`), { guards: 0, matchers: ["<dynamic>"] });

  const unused = "function unused(req) {\n  return auth.api.getSession(req);\n}\nexport function proxy() {\n  return undefined;\n}\n";
  assert.equal(proxied(unused).guards, 0, "a guard call the exported proxy never reaches protects nothing");
  assert.equal(proxied("function gate(req) {\n  return auth.api.getSession(req);\n}\nexport function proxy(req) {\n  return gate(req);\n}\n").guards, 1);

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/admin/route.ts": OPEN_ROUTE, "proxy.ts": config('["/api/:path*"]') });
  const conditional = checkChange(dir, { "proxy.ts": config('[{ source: "/api/:path*", has: [{ type: "header", key: "x-preview" }] }]') });
  assert.equal(conditional.status, 1, conditional.stdout);
  assert.match(conditional.stdout, /AUTH001\s+GET \/api\/admin\n\s+lost guard proxy:proxy\.ts/);
  assert.match(conditional.stdout, /AUTH001\s+proxy:proxy\.ts \/api\/:path\*\n\s+proxy matcher coverage removed/);
  assert.equal(checkChange(dir, { "proxy.ts": config('["/api/:path*"]') }).status, 0);
});

test("S4: an Astro endpoint going from prerendered to server-rendered is a new server entry", () => {
  const astro = { "astro.config.mjs": 'import { defineConfig } from "astro/config";\nexport default defineConfig({ output: "static" });\n' };
  const handler = "export const GET = async () => new Response('[]');\nexport const POST = async () => new Response(null);\n";
  const dir = makeRepo({ ...astro, "rimlatch.policy.json": POLICY, "src/pages/api/data.ts": handler });
  const served = checkChange(dir, { "src/pages/api/data.ts": `export const prerender = false;\n${handler}` });
  assert.equal(served.status, 1, served.stdout);
  assert.match(served.stdout, /AUTH002\s+GET \/api\/data\n\s+entry became server-rendered, has no guard/);
  assert.match(served.stdout, /AUTH002\s+POST \/api\/data/);

  const declared = checkChange(dir, { "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/data", "POST /api/data"] } });
  assert.equal(declared.status, 1, "a public write that became reachable still needs an abuse control");
  assert.match(declared.stdout, /EDGE001\s+POST \/api\/data\n\s+new public write entry has no abuse control/);
  assert.ok(!declared.stdout.includes("AUTH002"));

  const guarded = "export const prerender = false;\nexport const GET = async () => {\n  await requireUser();\n  return new Response('[]');\n};\nexport const POST = GET;\n";
  assert.equal(checkChange(dir, { "rimlatch.policy.json": POLICY, "src/pages/api/data.ts": guarded }).status, 0);
});

test("S4: the same METHOD path in two apps is ratcheted per file", () => {
  const app = (name: string, route: string): Files => ({ [`apps/${name}/next.config.mjs`]: "export default {};\n", [`apps/${name}/app/api/items/route.ts`]: route });
  // apps/b sorts last and was unguarded from the start: keyed by `METHOD target` alone it would shadow apps/a in the base lookup.
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, ...app("a", GUARDED_ROUTE), ...app("b", OPEN_ROUTE) });
  write(dir, app("a", OPEN_ROUTE));
  git(dir, "add", "-A");
  rimlatch(dir, "snapshot");
  const { status, findings } = jsonReport(dir, "--base", "HEAD");
  assert.equal(status, 1);
  assert.deepEqual(
    findings.filter((f) => f.rule.startsWith("AUTH")).map((f) => [f.rule, f.target, f.message, f.file]),
    [["AUTH001", "GET /api/items", "lost guard requireUser", "apps/a/app/api/items/route.ts"]],
  );
  assert.equal(checkChange(dir, app("a", GUARDED_ROUTE)).status, 0);

  const copied = checkChange(dir, { "apps/c/next.config.mjs": "export default {};\n", "apps/c/app/api/items/route.ts": OPEN_ROUTE });
  assert.equal(copied.status, 1, "an unguarded copy in a third app is new, not the guarded route it shares a key with");
  assert.match(copied.stdout, /AUTH002\s+GET \/api\/items/);
});

const worker = (body: string): string => `export default {\n  async fetch(request: Request, env: Env): Promise<Response> {\n${body}\n  },\n};\n`;

test("S5: a Worker that branches on GET keeps its catch-all write surface", () => {
  const readOnly = worker('    if (request.method !== "GET") return new Response("Method Not Allowed", { status: 405 });\n    return new Response("ok");');
  const fallthrough = worker('    if (request.method === "GET") return new Response("ok");\n    await env.DB.prepare("INSERT INTO t VALUES (1)").run();\n    return new Response("saved");');
  const methods = (source: string): string[] => lockOf({ "worker/index.ts": source }).entries.map((e) => e.method);
  assert.deepEqual(methods(readOnly), ["GET"]);
  assert.deepEqual(methods(fallthrough), ["ALL", "GET"]);
  assert.deepEqual(methods(worker('    switch (request.method) {\n      case "GET":\n        return new Response("ok");\n      default:\n        return new Response("saved");\n    }')), ["ALL", "GET"]);
  assert.deepEqual(methods(worker('    switch (request.method) {\n      case "GET":\n        return new Response("ok");\n      default:\n        return new Response(null, { status: 405 });\n    }')), ["GET"]);
  assert.deepEqual(methods(worker('    if (request.method !== "GET") console.log("405 later, maybe");\n    return new Response("saved");')), ["ALL", "GET"]);
  assert.deepEqual(methods(worker('    return new Response("ok");')), ["ALL"]);

  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "wrangler.toml": 'name = "api"\nmain = "worker/index.ts"\nworkers_dev = false\npreview_urls = false\n', "worker/index.ts": readOnly });
  const opened = checkChange(dir, { "worker/index.ts": fallthrough });
  assert.equal(opened.status, 1, opened.stdout);
  assert.match(opened.stdout, /EDGE001\s+ALL worker:worker\/index\.ts\n\s+new public write entry has no abuse control/);
  assert.equal(checkChange(dir, { "worker/index.ts": readOnly }).status, 0);
});

test("S5: the worst CORS assignment in a file wins, and only a deciding Origin check makes an allowlist", () => {
  const cors = (body: string): string | null | undefined => lockOf({ "worker/index.ts": worker(`    const origin = request.headers.get("Origin") ?? "";\n${body}`) }).headers[0]?.cors;
  const preflight = '    if (request.method === "OPTIONS") return new Response(null, { headers: { "Access-Control-Allow-Origin": "*" } });\n';
  const reflected = '    return new Response("ok", { headers: { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true" } });';

  assert.equal(cors(preflight + reflected), "reflect+credentials", "an early wildcard return must not mask the reflection below it");
  assert.equal(cors(`    if (origin === "https://partner.example") console.log("partner");\n${reflected}`), "reflect+credentials", "an unrelated comparison is not an allowlist");
  assert.equal(cors(`    const fixed = new Response("a", { headers: { "Access-Control-Allow-Origin": "https://app.example" } });\n${preflight}${reflected}`), "reflect+credentials");
  assert.equal(cors('    return new Response("ok", { headers: { "Access-Control-Allow-Origin": origin } });'), "reflect");
  assert.equal(cors(`${preflight}    return new Response("ok", { headers: { "Access-Control-Allow-Origin": "https://app.example" } });`), "*");

  assert.equal(cors(`    if (!ALLOWED.has(origin)) return new Response("Forbidden", { status: 403 });\n${reflected}`), "allowlist");
  assert.equal(cors(`    const allow = ALLOWED.includes(origin) ? origin : "https://app.example";\n    return new Response("ok", { headers: { "Access-Control-Allow-Origin": allow, "Access-Control-Allow-Credentials": "true" } });`), "allowlist");
  assert.equal(cors(`    const allow = origin || "https://app.example";\n    return new Response("ok", { headers: { "Access-Control-Allow-Origin": allow, "Access-Control-Allow-Credentials": "true" } });`), "reflect+credentials");
  assert.equal(cors(`    if (ALLOWED.has(origin)) {\n      return new Response("a", { headers: { "Access-Control-Allow-Origin": origin } });\n    }\n${reflected}`), "reflect+credentials", "one checked branch does not vouch for the unchecked one");

  const dir = plainDir({ "worker/index.ts": worker(`    const origin = request.headers.get("Origin") ?? "";\n${preflight}${reflected}`) });
  const run = rimlatch(dir, "check");
  assert.equal(run.status, 1);
  assert.match(run.stdout, /CF003\s+worker\/index\.ts worker:worker\/index\.ts\n\s+reflects the request Origin/);
});

test("S6: every way of loosening the policy is a POL001 finding", () => {
  const suppression = { rule: "CF002", target: CF002_TARGET, reason: "staging-only worker, tracked in #12", expires: isoDate(10) };
  const base = { ...POLICY, maxSuppressionDays: 30, suppressions: [suppression] };
  const dir = makeRepo({ "rimlatch.policy.json": base, "wrangler.toml": WRANGLER_OPEN });
  assert.deepEqual(jsonReport(dir, "--base", "HEAD").findings.filter((f) => f.rule === "POL001"), []);

  write(dir, {
    "rimlatch.policy.json": {
      ...base,
      allowedPublicEnv: ["NEXT_PUBLIC_API_KEY"],
      allowedWranglerVars: ["UPSTREAM_TOKEN"],
      allowedScriptOrigins: ["https://cdn.example"],
      maxSuppressionDays: 60,
      suppressions: [{ ...suppression, expires: isoDate(40) }],
    },
  });
  const { status, findings } = jsonReport(dir, "--base", "HEAD");
  assert.equal(status, 0, "weakening is surfaced for review, not blocked");
  assert.deepEqual(targets(findings, "POL001"), [
    "added allowedPublicEnv NEXT_PUBLIC_API_KEY",
    "added allowedScriptOrigins https://cdn.example",
    "added allowedWranglerVars UPSTREAM_TOKEN",
    `extended suppression expires CF002 ${CF002_TARGET} (${isoDate(10)} -> ${isoDate(40)})`,
    "raised maxSuppressionDays 30 -> 60",
  ]);
  assert.ok(findings.filter((f) => f.rule === "POL001").every((f) => f.severity === "review" && f.suppressed === undefined));

  write(dir, { "rimlatch.policy.json": { ...base, maxSuppressionDays: 20, suppressions: [{ ...suppression, expires: isoDate(5) }] } });
  assert.deepEqual(targets(jsonReport(dir, "--base", "HEAD").findings, "POL001"), [], "tightening is free");
});

test("S6: a suppression is live through its expires date and blocks the day after", () => {
  const suppression = { rule: "CF002", target: CF002_TARGET, reason: "staging-only worker", expires: "2027-01-10" };
  const dir = makeRepo({ "rimlatch.policy.json": { ...POLICY, suppressions: [suppression] }, "wrangler.toml": WRANGLER_OPEN });
  const on = (today: string): Report => check({ dir, today });

  const lastDay = on("2027-01-10");
  assert.equal(lastDay.status, "pass");
  assert.deepEqual(lastDay.findings.map((f) => [f.rule, f.suppressed?.expires]), [["CF002", "2027-01-10"]]);

  const nextDay = on("2027-01-11");
  assert.equal(nextDay.status, "block");
  assert.deepEqual(nextDay.findings.map((f) => [f.rule, f.message, f.suppressed]), [
    ["CF002", "workers.dev route is enabled on a production Worker (unset counts as enabled)", undefined],
    ["POL002", "expired on 2027-01-10", undefined],
  ]);
  assert.equal(on("2026-10-12").status, "pass", "exactly maxSuppressionDays ahead is allowed");
  assert.match(on("2026-10-11").findings.find((f) => f.rule === "POL002")?.message ?? "", /expires in 91 days, beyond maxSuppressionDays \(90\)/);
});

test("S6: a today that is not a real YYYY-MM-DD day is a configuration error, never a skipped expiry check", () => {
  const repo = (expires: string): string =>
    makeRepo({ "rimlatch.policy.json": { ...POLICY, suppressions: [{ rule: "CF002", target: CF002_TARGET, reason: "staging-only worker", expires }] }, "wrangler.toml": WRANGLER_OPEN });
  const farAhead = repo("2099-01-01");
  const longExpired = repo("2020-01-01");
  const refused = (err: Error): boolean => err instanceof ConfigError && err.message === "today must be a YYYY-MM-DD calendar date";
  for (const today of ["2026-13-45", "", "2026-02-30", "2026-12-28T00:00:00Z", " 2026-12-28", "20261228", null, 20_261_228, { toString: () => "2026-12-28" }] as unknown as string[]) {
    const label = String(today);
    assert.throws(() => check({ dir: farAhead, today }), refused, label);
    assert.throws(() => check({ dir: longExpired, today }), refused, label);
    assert.throws(() => applySuppressions([], { suppressions: [], maxSuppressionDays: 90 }, today, POLICY_FILE, () => undefined), refused, label);
  }
  assert.deepEqual(check({ dir: farAhead, today: "2026-12-28" }).findings.filter((f) => f.rule === "POL002").map((f) => f.message), ["expires in 26302 days, beyond maxSuppressionDays (90)"]);
  assert.deepEqual(check({ dir: longExpired, today: "2026-12-28" }).findings.filter((f) => f.rule === "POL002").map((f) => f.message), ["expired on 2020-01-01"]);
});

test("S6: POL002 cannot suppress itself, and an unreadable policy is a configuration error", () => {
  const expired = { rule: "CF002", target: CF002_TARGET, reason: "old", expires: isoDate(-1) };
  const self = { rule: "POL002", target: "*", reason: "quiet please", expires: isoDate(30) };
  const dir = makeRepo({ "rimlatch.policy.json": { ...POLICY, suppressions: [expired, self] }, "wrangler.toml": WRANGLER_OPEN });
  const { status, findings } = jsonReport(dir);
  assert.equal(status, 1);
  assert.deepEqual(findings.filter((f) => f.rule === "POL002").map((f) => [f.message, f.suppressed]), [
    [`expired on ${isoDate(-1)}`, undefined],
    ["POL002 can never be suppressed", undefined],
  ]);

  // A policy that exists but cannot be read must not quietly become the starter policy.
  rmSync(join(dir, "rimlatch.policy.json"));
  mkdirSync(join(dir, "rimlatch.policy.json"));
  for (const command of [["check"], ["snapshot"], ["snapshot", "--init"]]) {
    const run = rimlatch(dir, ...command);
    assert.equal(run.status, 2, run.stdout + run.stderr);
    assert.match(run.stderr, /rimlatch\.policy\.json: refusing to read a non-regular file/);
  }
});

test("S7: wildcard patterns match in bounded time, without a regex", () => {
  assert.ok(globMatch("GET /api/*", "GET /api/ping"));
  assert.ok(globMatch("*", ""));
  assert.ok(globMatch("a*b*c", "a-b-b-c"));
  assert.ok(globMatch("* /api/*/export", "POST /api/a/b/export"));
  assert.ok(!globMatch("a*a", "a"), "the prefix and suffix may not overlap");
  assert.ok(!globMatch("a*b*c", "a-c-b"));
  assert.ok(!globMatch("GET /api/x", "GET /api/xy"));
  assert.ok(globMatch("GET /(.+)+$", "GET /(.+)+$"), "regex syntax is literal text");
  assert.ok(!globMatch("GET /(.+)+$", "GET /aaaa"));

  const pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
  const started = performance.now();
  assert.equal(globMatch(pattern, "a".repeat(50_000)), false);
  assert.equal(globMatch(pattern, `${"a".repeat(50_000)}b`), true);
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 100, `pathological wildcard took ${elapsed.toFixed(1)}ms`);

  // End to end: the pattern as a publicRoutes entry and as a suppression target, against a long route path.
  const dir = makeRepo({
    ...NEXT,
    [`app/api/${"a".repeat(200)}/route.ts`]: GUARDED_ROUTE,
    "rimlatch.policy.json": { ...POLICY, publicRoutes: [pattern], suppressions: [{ rule: "CF002", target: pattern, reason: "x", expires: isoDate(5) }] },
  });
  const run = rimlatch(dir, "check");
  assert.equal(run.status, 1);
  assert.match(run.stdout, /wildcard public route matches 0 entries/);
});

test("S7: a hostile proxy matcher is never compiled, so extraction stays fast", () => {
  const files = (matcher: string): Files => ({
    ...NEXT,
    [`app/api/${"a".repeat(40)}/route.ts`]: OPEN_ROUTE,
    "proxy.ts": `export function proxy(req) {\n  return auth.api.getSession(req);\n}\nexport const config = { matcher: [${JSON.stringify(matcher)}] };\n`,
  });
  lockOf(files("/api/:path*"));
  const started = performance.now();
  const lock = lockOf(files(`/api/${"(a+)+".repeat(12)}$`));
  const huge = lockOf(files(`/api/${"(a|aa)*".repeat(2_000)}b`));
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 100, `complex matchers took ${elapsed.toFixed(1)}ms`);
  assert.deepEqual(lock.entries.map((e) => e.guards), [[]]);
  assert.deepEqual(huge.entries.map((e) => e.guards), [[]]);
});

const routeGuards = (source: string): string[] => lockOf({ ...NEXT, "app/api/x/route.ts": source }).entries.flatMap((e) => e.guards.map((g) => `${g.symbol}:${g.via}`));
const AUDIT = "async function audit() {\n  await requireUser();\n}\n";

test("P1: a guard inside a nested function the handler never runs confers no guard", () => {
  const handler = (body: string): string => `export async function GET() {\n${body}\n  return Response.json([]);\n}\n`;
  assert.deepEqual(routeGuards(handler("  async function unused() {\n    await requireUser();\n  }")), []);
  assert.deepEqual(routeGuards(handler("  const later = async () => requireUser();")), []);
  assert.deepEqual(routeGuards(handler("  const jobs = { check: () => requireUser() };\n  console.log(Object.keys(jobs));")), []);
  assert.deepEqual(routeGuards(handler("  class Gate {\n    check() {\n      return requireUser();\n    }\n  }")), []);
  assert.deepEqual(routeGuards("export async function GET() {\n  return () => requireUser();\n}\n"), [], "a closure the handler returns is not run by it");
  assert.deepEqual(routeGuards(handler("  const check = () => requireUser();\n  const check2 = () => { const check = () => 1; return check; };")), [], "an ambiguous nested name is not followed");

  assert.deepEqual(routeGuards(handler("  await check();\n  async function check() {\n    await requireUser();\n  }")), ["requireUser:inline"], "a hoisted nested helper the handler calls");
  assert.deepEqual(routeGuards(handler("  const check = async () => requireUser();\n  await check();")), ["requireUser:inline"]);
  assert.deepEqual(routeGuards(handler("  await (async () => {\n    await requireUser();\n  })();")), ["requireUser:inline"]);
  assert.deepEqual(routeGuards(handler("  await loadUser().then(() => requireUser());")), ["requireUser:inline"]);

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/x/route.ts": handler("  await requireUser();") });
  const parked = checkChange(dir, { "app/api/x/route.ts": handler("  const check = async () => {\n    await requireUser();\n  };") });
  assert.equal(parked.status, 1, parked.stdout);
  assert.match(parked.stdout, /AUTH001\s+GET \/api\/x\n\s+lost guard requireUser/);
  assert.equal(checkChange(dir, { "app/api/x/route.ts": handler("  const check = async () => {\n    await requireUser();\n  };\n  await check();") }).status, 0);
});

test("P1: only the wrapped handler among a wrapping call's arguments is followed", () => {
  const open = "() => Response.json([])";
  assert.deepEqual(routeGuards(`${AUDIT}const session = audit();\nexport const GET = withLogging(${open}, session);\n`), [], "a value computed at module load is not the handler");
  assert.deepEqual(routeGuards(`const limiter = requireRole("admin");\nexport const GET = withLogging(${open}, limiter);\n`), []);
  assert.deepEqual(routeGuards(`export const GET = withLogging(${open}, { check: () => requireUser() });\n`), [], "a function stored in an options object is not run");
  assert.deepEqual(routeGuards(`${AUDIT}export const GET = withLogging(${open}, { onError: audit });\n`), []);
  assert.deepEqual(routeGuards(`${AUDIT}export async function GET() {\n  const gate = makeGate(audit);\n  return Response.json([]);\n}\n`), [], "handing a guarded helper to a call inside the handler does not call it");

  const impl = `${AUDIT}async function impl() {\n  await audit();\n  return Response.json([]);\n}\n`;
  assert.deepEqual(routeGuards(`${impl}export const GET = withLogging(impl);\n`), ["requireUser:wrapper"]);
  assert.deepEqual(routeGuards(`${impl}const timed = withTiming(impl);\nexport const GET = withLogging(timed);\n`), ["requireUser:wrapper"]);
  assert.deepEqual(routeGuards("export const GET = withLogging(async () => {\n  await requireUser();\n  return Response.json([]);\n});\n"), ["requireUser:inline"]);
  assert.deepEqual(routeGuards(`export const GET = requireRole(${open});\n`), ["requireRole:wrapper"]);
  assert.deepEqual(routeGuards(`${AUDIT}const withAudit = (h: () => Response) => async () => {\n  await audit();\n  return h();\n};\nexport async function GET() {\n  const wrapped = withAudit(${open});\n  return Response.json([]);\n}\n`), [], "a wrapper's returned function that is never called is not run");

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/x/route.ts": `${impl}export const GET = withLogging(impl);\n` });
  const swapped = checkChange(dir, { "app/api/x/route.ts": `${AUDIT}const session = audit();\nexport const GET = withLogging(${open}, session);\n` });
  assert.equal(swapped.status, 1, swapped.stdout);
  assert.match(swapped.stdout, /AUTH001\s+GET \/api\/x\n\s+lost guard requireUser/);
});

test("P1: a computed or spread key in a proxy config is a dynamic matcher, never match-all", () => {
  const guarded = "const key = 'matcher';\nexport async function proxy(req) {\n  const session = await auth.api.getSession(req);\n  return session ? undefined : Response.redirect('/login');\n}\n";
  const proxied = (config: string): { guards: number; matchers: string[] } => {
    const lock = lockOf({ ...NEXT, "app/api/admin/route.ts": OPEN_ROUTE, "proxy.ts": `${guarded}export const config = ${config};\n` });
    return { guards: lock.entries[0].guards.length, matchers: lock.proxies[0].matchers };
  };
  assert.deepEqual(proxied('{ [key]: ["/dashboard/:path*"] }'), { guards: 0, matchers: ["<dynamic>"] });
  assert.deepEqual(proxied('{ ["matcher"]: ["/dashboard/:path*"] }'), { guards: 0, matchers: ["<dynamic>"] });
  assert.deepEqual(proxied('{ matcher: ["/api/:path*"], [key]: ["/dashboard/:path*"] }'), { guards: 0, matchers: ["<dynamic>"] }, "a later computed key may replace the matcher");
  assert.deepEqual(proxied('{ matcher: ["/api/:path*"], ...overrides }'), { guards: 0, matchers: ["<dynamic>"] });
  assert.deepEqual(proxied('{ [key]: [], ...defaults, matcher: ["/api/:path*"] }'), { guards: 1, matchers: ["/api/:path*"] }, "a literal matcher written last is the matcher");
  assert.deepEqual(proxied("{ runtime: 'nodejs' }"), { guards: 1, matchers: ["/:path*"] });

  const dir = makeRepo({ ...NEXT, "rimlatch.policy.json": POLICY, "app/api/admin/route.ts": OPEN_ROUTE, "proxy.ts": `${guarded}export const config = { runtime: 'nodejs' };\n` });
  const computed = checkChange(dir, { "proxy.ts": `${guarded}export const config = { [key]: ["/dashboard/:path*"] };\n` });
  assert.equal(computed.status, 1, computed.stdout);
  assert.match(computed.stdout, /AUTH001\s+GET \/api\/admin\n\s+lost guard proxy:proxy\.ts/);
});

test("P1: one removed entry is inherited by exactly one arrival, never by two", () => {
  const app = (name: string, route: string | null): Files => ({ [`apps/${name}/next.config.mjs`]: "export default {};\n", [`apps/${name}/app/api/items/route.ts`]: route });
  // The unguarded route in apps/a predates the lock, so only an entry that really is that route may inherit its history.
  const base = { "rimlatch.policy.json": POLICY, ...app("a", OPEN_ROUTE) };

  const moved = checkChange(makeRepo(base), { ...app("a", null), ...app("b", OPEN_ROUTE) });
  assert.equal(moved.status, 0, moved.stdout + moved.stderr);

  const dir = makeRepo(base);
  write(dir, { ...app("a", null), ...app("b", OPEN_ROUTE), ...app("c", OPEN_ROUTE) });
  git(dir, "add", "-A");
  rimlatch(dir, "snapshot");
  const { status, findings } = jsonReport(dir, "--base", "HEAD");
  assert.equal(status, 1);
  assert.deepEqual(
    findings.filter((f) => f.rule === "AUTH002").map((f) => [f.target, f.file]),
    [
      ["GET /api/items", "apps/b/app/api/items/route.ts"],
      ["GET /api/items", "apps/c/app/api/items/route.ts"],
    ],
  );
  assert.equal(checkChange(dir, { ...app("b", GUARDED_ROUTE), ...app("c", GUARDED_ROUTE) }).status, 0);
});

test("P1: a default-exported identifier drops ALL only as a router with explicit method routes and no catch-all", () => {
  const methods = (source: string): string[] => lockOf({ "worker/index.ts": source }).entries.map((e) => e.method);
  const router = "const app = new Hono();\napp.get('/health', (c) => c.text('ok'));\n";
  const handler = 'const handler = {\n  async fetch(request: Request, env: Env) {\n    if (request.method === "GET") return new Response("ok");\n    await env.DB.prepare("INSERT INTO t VALUES (1)").run();\n    return new Response("saved");\n  },\n};\n';

  assert.deepEqual(methods(`${router}export default app;\n`), ["GET"]);
  assert.deepEqual(methods(`${router}app.post('/items', save);\nexport default app;\n`), ["GET", "POST"]);
  assert.deepEqual(methods("const app = new Hono().get('/a', read).post('/b', save);\nexport default app;\n"), ["GET", "POST"]);

  assert.deepEqual(methods(`${handler}export default handler;\n`), ["ALL", "GET"], "a bare handler object is not a router");
  assert.deepEqual(methods(`${router}${handler}export default handler;\n`), ["ALL", "GET"], "routes on another identifier say nothing about the export");
  assert.deepEqual(methods(`${router}app.all('*', save);\nexport default app;\n`), ["ALL", "GET"]);
  assert.deepEqual(methods(`${router}app.use(save);\nexport default app;\n`), ["ALL", "GET"]);
  assert.deepEqual(methods(`${router}app.on(['POST', 'PUT'], '/items', save);\nexport default app;\n`), ["ALL", "GET"]);
  assert.deepEqual(methods(`${router}app.route('/admin', admin);\nexport default app;\n`), ["ALL", "GET"]);
  assert.deepEqual(methods("const app = new Hono().get('/a', read).all('*', save);\nexport default app;\n"), ["ALL", "GET"]);

  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "wrangler.toml": 'name = "api"\nmain = "worker/index.ts"\nworkers_dev = false\npreview_urls = false\n', "worker/index.ts": `${router}export default app;\n` });
  const opened = checkChange(dir, { "worker/index.ts": `${router}app.all('*', save);\nexport default app;\n` });
  assert.equal(opened.status, 1, opened.stdout);
  assert.match(opened.stdout, /EDGE001\s+ALL worker:worker\/index\.ts\n\s+new public write entry has no abuse control/);
  assert.equal(checkChange(dir, { "worker/index.ts": `${router}export default app;\n` }).status, 0);
});

test("P1: a name bound to both a wildcard and an unchecked echo keeps the worst CORS signal", () => {
  const cors = (body: string): string | null | undefined => lockOf({ "worker/index.ts": worker(`    const origin = request.headers.get("Origin") ?? "";\n${body}`) }).headers[0]?.cors;
  const send = (credentials: boolean): string => `    return new Response("ok", { headers: { "Access-Control-Allow-Origin": allow${credentials ? ', "Access-Control-Allow-Credentials": "true"' : ""} } });`;
  const scoped = '    if (request.method === "OPTIONS") {\n      const allow = "*";\n      return new Response(null, { headers: { "Access-Control-Allow-Origin": allow } });\n    }\n';

  assert.equal(cors(`    const allow = origin;\n${scoped}${send(true)}`), "reflect+credentials", "a wildcard in another scope must not rename the echo");
  assert.equal(cors(`${scoped}    const allow = origin;\n${send(true)}`), "reflect+credentials");
  assert.equal(cors(`    let allow = "*";\n    if (request.headers.has("Cookie")) allow = origin;\n${send(true)}`), "reflect+credentials", "a reassignment is a binding too");
  assert.equal(cors(`    let allow = origin;\n    allow = "*";\n${send(true)}`), "reflect+credentials");
  assert.equal(cors(`    let allow = "https://app.example";\n    allow ||= origin;\n${send(true)}`), "reflect+credentials");
  assert.equal(cors(`    let allow = "*";\n    if (request.headers.has("Cookie")) allow = origin;\n${send(false)}`), "*", "without credentials the wildcard is the worse of the two");
  assert.equal(cors(`    let allow = "https://app.example";\n    if (ALLOWED.has(origin)) allow = origin;\n${send(true)}`), "allowlist");
  assert.equal(cors(`    let allow = "*";\n${send(true)}`), "*");

  // Read-only Worker: a wildcard alone passes CF003 here, so the downgrade would have hidden the block entirely.
  const guard = '    if (request.method !== "GET") return new Response(null, { status: 405 });\n';
  const reflecting = worker(`${guard}    const origin = request.headers.get("Origin") ?? "";\n    let allow = "*";\n    if (request.headers.has("Cookie")) allow = origin;\n${send(true)}`);
  const run = rimlatch(plainDir({ "worker/index.ts": reflecting }), "check");
  assert.equal(run.status, 1, run.stdout);
  assert.match(run.stdout, /CF003\s+worker\/index\.ts worker:worker\/index\.ts\n\s+reflects the request Origin/);
  const wildcard = worker(`${guard}    const allow = "*";\n${send(true)}`);
  assert.ok(!rimlatch(plainDir({ "worker/index.ts": wildcard }), "check").stdout.includes("CF003"));
});

test("P1: public env names in test files are not client exposure", () => {
  const pubDb = ["NEXT_PUBLIC", "DATABASE_URL"].join("_");
  const leak = `export const url = process.env.${pubDb};\n`;
  const fixtures: Files = { "test/fixtures.ts": leak, "tests/db.ts": leak, "apps/web/e2e/db.ts": leak, "src/lib/db.test.ts": leak, "src/lib/db.spec.tsx": leak };
  assert.deepEqual(lockOf({ ...NEXT, ...fixtures }).publicEnvKeys, []);
  assert.deepEqual(lockOf({ ...NEXT, ...fixtures, "src/lib/latest.ts": leak }).publicEnvKeys, [pubDb]);
  assert.deepEqual(lockOf({ ...NEXT, "src/contest/db.ts": leak }).publicEnvKeys, [pubDb], "only whole test directories are skipped");
});

test("S7: named wrangler configs are extracted", () => {
  const config = (name: string, extra: string): string => `{\n  // deployed with --config\n  "name": "shop-${name}",\n  "main": "${name}.ts",\n  "workers_dev": false,\n  "preview_urls": false,${extra}\n}\n`;
  const handler = worker('    if (request.method !== "POST") return new Response(null, { status: 405 });\n    return new Response("ok");');
  const files: Files = {
    "worker/wrangler.admin.jsonc": config("admin", '\n  "vars": { "ADMIN_API_TOKEN": "x" },\n  "env": { "staging": { "workers_dev": true } },'),
    "worker/wrangler.checkout.jsonc": config("checkout", '\n  "kv_namespaces": [{ "binding": "CARTS", "id": "1" }],'),
    "worker/admin.ts": handler,
    "worker/checkout.ts": handler,
    "docs/wrangler-notes.json": "{}\n",
  };
  const lock = lockOf(files);
  assert.deepEqual(lock.adapters, ["cloudflare-worker"]);
  assert.deepEqual(
    lock.workers.map((w) => [w.file, w.env, w.name, w.workersDev, w.varKeys, w.bindings]),
    [
      ["worker/wrangler.admin.jsonc", "default", "shop-admin", false, ["ADMIN_API_TOKEN"], []],
      ["worker/wrangler.admin.jsonc", "staging", "shop-admin", true, [], []],
      ["worker/wrangler.checkout.jsonc", "default", "shop-checkout", false, [], [{ type: "kv", name: "CARTS" }]],
    ],
  );
  assert.deepEqual(lock.entries.map((e) => `${e.method} ${e.target}`), ["POST worker:worker/admin.ts", "POST worker:worker/checkout.ts"]);

  const run = rimlatch(makeRepo({ "rimlatch.policy.json": POLICY, ...files }), "check");
  assert.equal(run.status, 1, run.stdout);
  assert.match(run.stdout, /CF001\s+worker\/wrangler\.admin\.jsonc#default vars\.ADMIN_API_TOKEN/);
});

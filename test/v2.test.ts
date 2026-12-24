import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { extract, STARTER_POLICY, type Report } from "../src/index.js";
import type { RimLatch as Lock } from "../src/types.js";
import { checkChange, git, makeRepo, POLICY, rimlatch, tempDir, write, type Files } from "./helpers.js";

const NEXT: Files = { "next.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY };
const ROUTE = "export async function GET() {\n  return Response.json([]);\n}\n";
const LOCK = "rimlatch.lock.json";

/** The lock of `files` in a plain temporary directory, under the starter policy. */
function lockOf(t: TestContext, files: Files): Lock {
  const dir = tempDir(t);
  write(dir, files);
  return extract(dir, STARTER_POLICY).lock;
}

/** `METHOD target` of every entry mapped to its guards as `symbol/via` and its abuse controls. */
const surface = (lock: Lock): Record<string, string[]> =>
  Object.fromEntries(lock.entries.map((e) => [`${e.method} ${e.target}`, [...e.guards.map((g) => `${g.symbol}/${g.via}`), ...e.abuseControls]]));

function report(run: { status: number | null; stdout: string; stderr: string }): Report {
  assert.notEqual(run.status, 2, run.stdout + run.stderr);
  return JSON.parse(run.stdout) as Report;
}

const found = (r: Report, rule: string): string[] => r.findings.filter((f) => f.rule === rule).map((f) => `${f.target}: ${f.message}`);

/** The bad diff must exit 1 with every expected finding; the fix must exit 0. */
function assertRegression(dir: string, bad: Files, fixed: Files, expected: RegExp[]): void {
  const blocked = checkChange(dir, bad);
  assert.equal(blocked.status, 1, blocked.stdout + blocked.stderr);
  for (const pattern of expected) assert.match(blocked.stdout, pattern);
  const passed = checkChange(dir, fixed);
  assert.equal(passed.status, 0, passed.stdout + passed.stderr);
}

// --- schemaVersion 2 and the v1 -> v2 migration ---------------------------------------------------

test("V2 migration: a schemaVersion 1 base lock skips the ratchet, and the ratchet resumes on a v2 base", () => {
  const dir = makeRepo({ ...NEXT, "app/api/a/route.ts": ROUTE, "index.html": '<script src="https://cdn.test/a.js"></script>\n' });
  const v2 = JSON.parse(readFileSync(join(dir, LOCK), "utf8")) as Lock;
  assert.equal(v2.schemaVersion, 2);
  // What 0.1 committed: no script paths.
  const v1 = { ...v2, schemaVersion: 1, scriptOrigins: v2.scriptOrigins.map(({ path: _path, ...rest }) => rest) };
  write(dir, { [LOCK]: v1 });
  git(dir, "commit", "-qam", "the lock 0.1 wrote");

  // A stale schemaVersion 1 lock in head is still out of sync.
  const stale = rimlatch(dir, "check", "--base", "HEAD");
  assert.equal(stale.status, 1, stale.stdout);
  assert.match(stale.stdout, /SURF001\s+rimlatch\.lock\.json\n\s+lockfile is out of sync/);

  // The upgrade PR: a new unguarded route and a new script path would both fire against a v2 base.
  const upgrade = checkChange(dir, { "app/api/b/route.ts": ROUTE, "index.html": '<script src="https://cdn.test/b.js"></script>\n' }, "--format", "json");
  assert.equal(upgrade.status, 0, upgrade.stdout + upgrade.stderr);
  const upgraded = report(upgrade);
  assert.equal(upgraded.ratchet, false);
  assert.deepEqual(upgraded.findings, []);
  assert.match(rimlatch(dir, "check", "--base", "HEAD").stdout, /ratchet skipped/);

  git(dir, "commit", "-qam", "the v2 lock");
  const next = checkChange(dir, { "app/api/c/route.ts": ROUTE }, "--format", "json");
  assert.equal(next.status, 1, next.stdout);
  assert.equal(report(next).ratchet, true);
  assert.deepEqual(found(report(next), "AUTH002"), ["GET /api/c: new server entry has no guard and is not listed in publicRoutes"]);
});

test("V2 migration: an unsupported schemaVersion, invalid JSON or a malformed v1 base lock exits 2", () => {
  const dir = makeRepo({ ...NEXT, "app/api/a/route.ts": ROUTE });
  const v2 = JSON.parse(readFileSync(join(dir, LOCK), "utf8")) as Lock;
  const bad: [string, RegExp][] = [
    [JSON.stringify({ ...v2, schemaVersion: 0 }), /schemaVersion must be 1 or 2/],
    [JSON.stringify({ ...v2, schemaVersion: 3 }), /schemaVersion must be 1 or 2/],
    [JSON.stringify({ ...v2, schemaVersion: "2" }), /schemaVersion must be 1 or 2/],
    [JSON.stringify({ ...v2, schemaVersion: undefined }), /schemaVersion must be 1 or 2/],
    ["{", /invalid JSON/],
    [JSON.stringify({ ...v2, schemaVersion: 1, entries: {} }), /entries must be an array/],
    [JSON.stringify({ ...v2, schemaVersion: 1, entries: [null] }), /invalid lock data/],
    // A v2 lock must carry every script's path; a v1 lock never did.
    [JSON.stringify({ ...v2, scriptOrigins: [{ origin: "https://cdn.test", file: "index.html", pinnedCdn: false, hasSri: false }] }), /invalid lock data/],
  ];
  for (const [text, message] of bad) {
    write(dir, { [LOCK]: text });
    git(dir, "commit", "-qam", "bad base lock");
    const out = rimlatch(dir, "check", "--base", "HEAD");
    assert.equal(out.status, 2, text);
    assert.match(out.stderr, message, text);
  }
});

// --- STATIC001: script paths ------------------------------------------------------------------------

const SRI = `integrity="sha384-${"A".repeat(64)}"`;
const page = (...srcs: string[]): string => `${srcs.map((src) => `<script src="${src}" ${SRI}></script>`).join("\n")}\n`;
const JSDELIVR = "https://cdn.jsdelivr.net";

test("V2 STATIC001: swapping the package on a shared CDN is caught; the same path, query or not, is not", () => {
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "index.html": page(`${JSDELIVR}/npm/a@1/x.js`) });
  const change = (html: string, policy: object = POLICY): Report => report(checkChange(dir, { "index.html": html, "rimlatch.policy.json": policy }, "--format", "json"));

  const swapped = change(page(`${JSDELIVR}/npm/evil@1/y.js`));
  assert.equal(swapped.status, "review");
  assert.deepEqual(found(swapped, "STATIC001"), [`${JSDELIVR}/npm/evil@1/y.js index.html: new script path on a third-party origin already in the base lock`]);

  for (const same of ["/npm/a@1/x.js", "/npm/a@1/x.js?v=2", "/npm/a@1/x.js#main", "/npm/b/../a@1/./x.js"]) {
    const kept = change(page(JSDELIVR + same));
    assert.equal(kept.status, "pass", same);
    assert.deepEqual(kept.findings, [], same);
  }

  const elsewhere = change(page("https://unpkg.com/a@1/x.js"));
  assert.deepEqual(found(elsewhere, "STATIC001"), ["https://unpkg.com index.html: new third-party script origin"]);
});

test("V2 STATIC001: allowedScriptOrigins takes a whole origin, a path prefix ending in / or one exact URL", () => {
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "index.html": page(`${JSDELIVR}/npm/a@1/x.js`) });
  const statics = (allowed: string[], ...paths: string[]): string[] =>
    found(report(checkChange(dir, { "index.html": page(...paths.map((p) => JSDELIVR + p)), "rimlatch.policy.json": { ...POLICY, allowedScriptOrigins: allowed } }, "--format", "json")), "STATIC001");
  const flagged = (path: string): string => `${JSDELIVR}${path} index.html: new script path on a third-party origin already in the base lock`;

  assert.deepEqual(statics([JSDELIVR], "/npm/evil@1/y.js"), [], "the whole origin, as in 0.1");
  assert.deepEqual(statics([`${JSDELIVR}/npm/a@1/`], "/npm/a@1/x.js", "/npm/a@1/dist/extra.js"), [], "anything under the prefix");
  assert.deepEqual(statics([`${JSDELIVR}/npm/a@1/`], "/npm/a@1/extra.js", "/npm/evil@1/y.js"), [flagged("/npm/evil@1/y.js")]);
  assert.deepEqual(statics([`${JSDELIVR}/npm/a@1/`], "/npm/a@1/../evil@1/y.js"), [flagged("/npm/evil@1/y.js")], "the prefix is matched after .. is resolved");
  assert.deepEqual(statics([`${JSDELIVR}/npm/a@1`], "/npm/a@10/x.js"), [flagged("/npm/a@10/x.js")], "without a trailing / an entry is one exact URL");
  assert.deepEqual(statics([`${JSDELIVR}/npm/b@2/y.js`], "/npm/b@2/y.js"), []);
  assert.deepEqual(statics(["https://unpkg.com/npm/a@1/"], "/npm/a@1/new.js"), [flagged("/npm/a@1/new.js")], "a prefix on another origin allows nothing here");
});

test("V2 lock: scriptOrigins carry the path and sort by origin, path, then file", (t) => {
  const lock = lockOf(t, {
    "b.html": page("https://cdn.test/z.js?x=1#y", "https://cdn.test/a.js"),
    "a.html": page("//cdn.test/z.js", "https://a.test"),
  });
  assert.equal(lock.schemaVersion, 2);
  assert.deepEqual(
    lock.scriptOrigins.map((s) => [s.origin, s.path, s.file]),
    [
      ["https://a.test", "/", "a.html"],
      ["https://cdn.test", "/a.js", "b.html"],
      ["https://cdn.test", "/z.js", "a.html"],
      ["https://cdn.test", "/z.js", "b.html"],
    ],
  );
});

// --- Next.js ----------------------------------------------------------------------------------------

test("V2 Next.js: HEAD and OPTIONS route exports are entries, and a new unguarded one blocks", (t) => {
  const lock = lockOf(t, {
    ...NEXT,
    "app/api/a/route.ts": "export async function HEAD() {\n  await requireUser();\n  return new Response(null);\n}\nexport const OPTIONS = () => new Response(null);\nexport const head = () => new Response(null);\n",
  });
  assert.deepEqual(surface(lock), { "HEAD /api/a": ["requireUser/inline"], "OPTIONS /api/a": [] });

  const dir = makeRepo({ ...NEXT, "app/api/a/route.ts": "export async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\n" });
  const guarded = "export async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\nexport async function OPTIONS() {\n  await requireUser();\n  return new Response(null);\n}\nexport async function HEAD() {\n  await requireUser();\n  return new Response(null);\n}\n";
  assertRegression(dir, { "app/api/a/route.ts": guarded.replaceAll("  await requireUser();\n  return new Response(null);", "  return new Response(null);") }, { "app/api/a/route.ts": guarded }, [/AUTH002\s+HEAD \/api\/a\n/, /AUTH002\s+OPTIONS \/api\/a\n/]);
});

test("V2 Next.js: Pages Router API files are ALL routes with inline, wrapper and proxy guards", (t) => {
  const handler = (body: string): string => `export default async function handler(req, res) {\n${body}  res.status(200).json([]);\n}\n`;
  const lock = lockOf(t, {
    ...NEXT,
    "middleware.ts": 'export function middleware(req) { return auth.api.getSession(req); }\nexport const config = { matcher: ["/api/admin/:path*"] };\n',
    "pages/index.tsx": "export default function Home() { return null; }\n",
    "pages/api/index.ts": handler(""),
    "pages/api/users/index.ts": handler("  await requireUser(req);\n  await rateLimit(req);\n"),
    "pages/api/users/[id].ts": "const handler = async (req, res) => res.status(200).end();\nexport default requireRole(handler);\n",
    "pages/api/admin/[...rest].js": handler(""),
    "pages/api/admin/stats.tsx": 'export { default } from "../../../lib/stats";\n',
    "pages/api/types.d.ts": "export default function typesOnly(): void;\n",
    "pages/api/helpers.ts": "export const helper = () => 1;\n",
    // Next.js serves `pages/` from the root when it is there: `src/pages` never runs.
    "src/pages/api/ghost.ts": handler(""),
  });
  assert.deepEqual(lock.entries.map((e) => [e.kind, e.framework, e.routing, e.rendered].join(" ")).filter((v, i, all) => all.indexOf(v) === i), ["route nextjs file server"]);
  assert.deepEqual(surface(lock), {
    "ALL /api": [],
    "ALL /api/admin/[...rest]": ["proxy:middleware.ts/proxy"],
    "ALL /api/admin/stats": ["proxy:middleware.ts/proxy"],
    "ALL /api/users": ["requireUser/inline", "rateLimit"],
    "ALL /api/users/[id]": ["requireRole/wrapper"],
  });

  const inSrc = lockOf(t, { ...NEXT, "src/pages/api/hello.ts": handler("  await requireUser(req);\n") });
  assert.deepEqual(surface(inSrc), { "ALL /api/hello": ["requireUser/inline"] });
});

test("V2 Next.js: a Pages Router API route that loses its guard, or arrives without one, blocks", () => {
  const good = "export default async function handler(req, res) {\n  await requireUser(req);\n  res.status(200).json([]);\n}\n";
  const bad = "export default async function handler(req, res) {\n  res.status(200).json([]);\n}\n";
  const dir = makeRepo({ ...NEXT, "pages/api/users.ts": good });
  assertRegression(dir, { "pages/api/users.ts": bad }, { "pages/api/users.ts": good }, [/AUTH001\s+ALL \/api\/users\n\s+lost guard requireUser/]);
  assertRegression(dir, { "pages/api/export/[id].ts": bad }, { "pages/api/export/[id].ts": good }, [/AUTH002\s+ALL \/api\/export\/\[id\]\n/]);

  // Declared public, a route that answers every method is a write entry and needs an abuse control.
  const open = { ...POLICY, publicRoutes: ["ALL /api/contact"] };
  const blocked = checkChange(dir, { "pages/api/contact.ts": bad, "rimlatch.policy.json": open });
  assert.equal(blocked.status, 1, blocked.stdout);
  assert.match(blocked.stdout, /EDGE001\s+ALL \/api\/contact\n\s+new public write entry has no abuse control/);
  const limited = checkChange(dir, { "pages/api/contact.ts": bad.replace("  res", "  await rateLimit(req);\n  res") });
  assert.equal(limited.status, 0, limited.stdout);
});

const INLINE_PAGE = `import { requireRole, requireUser } from "@/lib/auth";
export default function Page() {
  async function save(formData: FormData) {
    "use server";
    await requireUser();
  }
  const remove = async () => {
    'use server';
    await rateLimit();
  };
  const publish = requireRole(async function () {
    "use server";
  });
  const actions = { archive: async () => { "use strict"; "use server"; await requireUser(); } };
  function notAnAction() {
    const later = 1;
    "use server";
    return later;
  }
  const alsoNot = () => "use server";
  return (
    <form action={async () => { "use server"; }}>
      <button formAction={async function () { "use server"; await requireUser(); }} />
      <Menu save={save} remove={remove} publish={publish} actions={actions} other={[notAnAction, alsoNot]} />
    </form>
  );
}
`;

test("V2 Next.js: inline 'use server' functions are server actions named without line numbers", (t) => {
  const expected = {
    "POST action:app/page.tsx#save": ["requireUser/inline"],
    "POST action:app/page.tsx#remove": ["rateLimit"],
    "POST action:app/page.tsx#publish": ["requireRole/wrapper"],
    "POST action:app/page.tsx#archive": ["requireUser/inline"],
    "POST action:app/page.tsx#anonymous-1": [],
    "POST action:app/page.tsx#anonymous-2": ["requireUser/inline"],
  };
  const lock = lockOf(t, { ...NEXT, "app/page.tsx": INLINE_PAGE });
  assert.deepEqual(surface(lock), expected);
  assert.ok(lock.entries.every((e) => e.kind === "server-action" && e.framework === "nextjs" && e.method === "POST"));
  // Lines move, names do not.
  assert.deepEqual(surface(lockOf(t, { ...NEXT, "app/page.tsx": `// a comment\n\n\n${INLINE_PAGE}` })), expected);

  // A name used twice in one file is numbered in source order, so neither action hides the other.
  const twice = lockOf(t, {
    ...NEXT,
    "app/twice.tsx": 'export function A() {\n  async function save() { "use server"; await requireUser(); }\n  return save;\n}\nexport function B() {\n  async function save() { "use server"; }\n  return save;\n}\n',
  });
  assert.deepEqual(surface(twice), { "POST action:app/twice.tsx#save": ["requireUser/inline"], "POST action:app/twice.tsx#save-2": [] });

  // A file-level directive still makes the exports the actions, as before.
  const fileLevel = lockOf(t, { ...NEXT, "app/actions.ts": '"use server";\nexport async function run() {\n  "use server";\n  await requireUser();\n}\n' });
  assert.deepEqual(surface(fileLevel), { "POST action:app/actions.ts#run": ["requireUser/inline"] });
});

test("V2 Next.js: an inline server action that loses its guard, or arrives without one, blocks", () => {
  const form = '<form action={async () => { "use server"; }}>';
  const named = INLINE_PAGE.replace(' formAction={async function () { "use server"; await requireUser(); }}', "");
  const dir = makeRepo({ ...NEXT, "app/page.tsx": named.replace(form, "<form>") });
  const good = INLINE_PAGE.replace(form, '<form action={async () => { "use server"; await requireUser(); }}>');
  assertRegression(dir, { "app/page.tsx": named }, { "app/page.tsx": good }, [/AUTH002\s+POST action:app\/page\.tsx#anonymous-1\n/]);
  // An unnamed action written above another takes its number: still a block, reported on the name that moved.
  assertRegression(makeRepo({ ...NEXT, "app/page.tsx": INLINE_PAGE.replace(form, "<form>") }), { "app/page.tsx": INLINE_PAGE }, { "app/page.tsx": good }, [
    /AUTH001\s+POST action:app\/page\.tsx#anonymous-1\n\s+lost guard requireUser/,
  ]);
  assertRegression(dir, { "app/page.tsx": good.replace('    "use server";\n    await requireUser();\n', '    "use server";\n') }, { "app/page.tsx": good }, [
    /AUTH001\s+POST action:app\/page\.tsx#save\n\s+lost guard requireUser/,
  ]);
});

// --- Cloudflare Pages -------------------------------------------------------------------------------

const PAGES_POLICY: Files = { "rimlatch.policy.json": POLICY };
const guardedGet = "export const onRequestGet = async (context) => {\n  await requireUser(context);\n  return Response.json([]);\n};\n";
const openGet = "export const onRequestGet = async () => Response.json([]);\n";
const MIDDLEWARE = "export async function onRequest(context) {\n  await requireUser(context);\n  return context.next();\n}\n";

test("V2 Cloudflare Pages: functions/** handlers are file-routed entries, one per exported method", (t) => {
  const lock = lockOf(t, {
    "functions/index.ts": "export function onRequest() {\n  return new Response('ok');\n}\n",
    "functions/api/users.ts": `${guardedGet}export async function onRequestPost(context) {\n  await rateLimit(context);\n  return new Response(null);\n}\n`,
    "functions/api/users/[id].js": "const remove = async (context) => new Response(null);\nexport const onRequestDelete = requireRole(remove);\nexport const onRequestPut = [checkOrigin, remove];\nexport const onRequestPatch = remove;\n",
    "functions/files/[[path]].ts": "export const onRequestHead = () => new Response(null);\nexport const onRequestOptions = () => new Response(null);\n",
    "functions/api/index.tsx": openGet,
    // Export names are case-sensitive, and a helper or a test is no route.
    "functions/api/wrong.ts": "export const onrequestget = () => new Response(null);\nexport const onRequestGET = () => new Response(null);\nexport const OnRequest = () => new Response(null);\n",
    "functions/lib/util.ts": "export const helper = () => 1;\n",
    "functions/api/users.test.ts": openGet,
    "functions/__tests__/api.ts": openGet,
    "src/functions/api/hidden.ts": openGet,
  });
  assert.deepEqual(lock.adapters, ["cloudflare-pages"]);
  assert.deepEqual(lock.entries.map((e) => [e.kind, e.framework, e.routing, e.rendered].join(" ")).filter((v, i, all) => all.indexOf(v) === i), ["route cloudflare-pages file server"]);
  assert.deepEqual(surface(lock), {
    "ALL /": [],
    "GET /api": [],
    "GET /api/users": ["requireUser/inline"],
    "POST /api/users": ["rateLimit"],
    "DELETE /api/users/[id]": ["requireRole/wrapper"],
    "PATCH /api/users/[id]": [],
    "PUT /api/users/[id]": [],
    "HEAD /files/[[path]]": [],
    "OPTIONS /files/[[path]]": [],
  });
  assert.deepEqual(lock.proxies, []);

  // A `functions/` directory with no Pages handler in it (a Firebase project has one too) is not a Pages project.
  const firebase = lockOf(t, { "functions/index.js": "exports.api = functions.https.onRequest(app);\nexport const api = onRequest(app);\n" });
  assert.deepEqual([firebase.adapters, firebase.entries], [[], []]);

  // In a monorepo the project root is the directory beside `functions/` holding a package.json or wrangler config.
  const nested = lockOf(t, { "apps/site/package.json": "{}\n", "apps/site/functions/api/ping.ts": openGet });
  assert.deepEqual(surface(nested), { "GET /api/ping": [] });
});

test("V2 Cloudflare Pages: _middleware is a proxy over its subtree and guards it only when every request is guarded", (t) => {
  const routes: Files = { "functions/index.ts": openGet, "functions/api/users.ts": openGet, "functions/api/admin/[id].ts": "export const onRequest = () => new Response(null);\n" };
  const viaProxy = (files: Files): Record<string, string[]> => surface(lockOf(t, { ...routes, ...files }));
  const root = ["proxy:functions/_middleware.ts/proxy"];

  const lock = lockOf(t, { ...routes, "functions/_middleware.ts": MIDDLEWARE, "functions/api/_middleware.js": "export const onRequest = (context) => context.next();\n" });
  assert.deepEqual(lock.proxies, [
    { file: "functions/_middleware.ts", matchers: ["/*"] },
    { file: "functions/api/_middleware.js", matchers: ["/api/*"] },
  ]);
  assert.deepEqual(surface(lock), { "GET /": root, "GET /api/users": root, "ALL /api/admin/[id]": root });

  // Only the subtree below the middleware's directory.
  assert.deepEqual(viaProxy({ "functions/api/_middleware.ts": MIDDLEWARE }), {
    "GET /": [],
    "GET /api/users": ["proxy:functions/api/_middleware.ts/proxy"],
    "ALL /api/admin/[id]": ["proxy:functions/api/_middleware.ts/proxy"],
  });

  const unguarded = { "GET /": [], "GET /api/users": [], "ALL /api/admin/[id]": [] };
  const bodies: [string, string][] = [
    ["a guard in a branch", "export async function onRequest(context) {\n  if (new URL(context.request.url).pathname.startsWith('/api')) await requireUser(context);\n  return context.next();\n}\n"],
    ["a return before the guard", "export async function onRequest(context) {\n  if (context.request.method === 'GET') return context.next();\n  await requireUser(context);\n  return context.next();\n}\n"],
    ["a short-circuited guard", "export const onRequest = async (context) => {\n  context.env.OPEN || (await requireUser(context));\n  return context.next();\n};\n"],
    ["a guard that is never called", "const check = () => requireUser();\nexport const onRequest = (context) => context.next();\n"],
    ["no guard at all", "export const onRequest = (context) => context.next();\n"],
    ["a re-export", 'export * from "../lib/middleware";\n'],
  ];
  for (const [label, body] of bodies) assert.deepEqual(viaProxy({ "functions/_middleware.ts": body }), unguarded, label);

  // Guarding shapes: a condition is always evaluated, a same-file helper is followed, an array runs in order.
  const guarding = [
    "export async function onRequest(context) {\n  if (!(await requireUser(context))) return new Response(null, { status: 401 });\n  return context.next();\n}\n",
    "async function authenticate(context) {\n  await requireUser(context);\n}\nexport const onRequest = async (context) => {\n  await authenticate(context);\n  return context.next();\n};\n",
    "const log = (context) => context.next();\nconst authenticate = async (context) => {\n  await requireUser(context);\n  return context.next();\n};\nexport const onRequest = [log, authenticate];\n",
  ];
  for (const body of guarding) assert.deepEqual(viaProxy({ "functions/_middleware.ts": body }), { "GET /": root, "GET /api/users": root, "ALL /api/admin/[id]": root }, body);

  // A method's own export runs instead of onRequest: GET is guarded here, a route answering every method is not.
  const perMethod = `export const onRequestGet = async (context) => {\n  await requireUser(context);\n  return context.next();\n};\nexport const onRequest = (context) => context.next();\n`;
  assert.deepEqual(viaProxy({ "functions/_middleware.ts": perMethod }), { "GET /": root, "GET /api/users": root, "ALL /api/admin/[id]": [] });

  // Two middleware files in one directory compete: both are recorded and neither is credited.
  const competing = lockOf(t, { ...routes, "functions/_middleware.ts": MIDDLEWARE, "functions/_middleware.js": MIDDLEWARE });
  assert.deepEqual(competing.proxies.map((p) => p.file), ["functions/_middleware.js", "functions/_middleware.ts"]);
  assert.deepEqual(surface(competing), unguarded);
});

test("V2 Cloudflare Pages: a new unguarded function, a lost guard and a removed _middleware block", () => {
  const dir = makeRepo({ ...PAGES_POLICY, "functions/_middleware.ts": "export const onRequest = (context) => context.next();\n", "functions/api/users.ts": guardedGet });
  assertRegression(dir, { "functions/api/export.ts": openGet }, { "functions/api/export.ts": guardedGet }, [/AUTH002\s+GET \/api\/export\n/]);
  assertRegression(dir, { "functions/api/users.ts": openGet }, { "functions/api/users.ts": guardedGet }, [/AUTH001\s+GET \/api\/users\n\s+lost guard requireUser/]);

  const guarded = makeRepo({ ...PAGES_POLICY, "functions/_middleware.ts": MIDDLEWARE, "functions/api/users.ts": openGet });
  assertRegression(guarded, { "functions/_middleware.ts": "export const onRequest = (context) => context.next();\n" }, { "functions/_middleware.ts": MIDDLEWARE }, [
    /AUTH001\s+GET \/api\/users\n\s+lost guard proxy:functions\/_middleware\.ts/,
  ]);
  assertRegression(guarded, { "functions/_middleware.ts": null }, { "functions/_middleware.ts": MIDDLEWARE }, [/AUTH001\s+proxy:functions\/_middleware\.ts \/\*\n\s+proxy matcher coverage removed/]);
  // A new route under the guarding middleware needs nothing of its own.
  const covered = checkChange(guarded, { "functions/api/reports/[[path]].ts": openGet });
  assert.equal(covered.status, 0, covered.stdout);
  // Taking every handler away takes the adapter with it.
  const gone = checkChange(guarded, { "functions/_middleware.ts": null, "functions/api/users.ts": null, "functions/api/reports/[[path]].ts": null });
  assert.equal(gone.status, 1, gone.stdout);
  assert.match(gone.stdout, /SURF002\s+adapter cloudflare-pages/);
});

test("V2 Cloudflare Pages: abuse controls and CORS on a function are read like any handler's", () => {
  const post = (headers: string, control = ""): string => `export async function onRequestPost(context) {\n${control}  return new Response(null, { headers: { ${headers} } });\n}\n`;
  const dir = makeRepo({ "rimlatch.policy.json": { ...POLICY, publicRoutes: ["POST /api/contact"] } });
  assertRegression(dir, { "functions/api/contact.ts": post("") }, { "functions/api/contact.ts": post("", "  await verifyTurnstile(context);\n") }, [/EDGE001\s+POST \/api\/contact\n\s+new public write entry has no abuse control/]);
  assertRegression(
    dir,
    { "functions/api/contact.ts": post('"Access-Control-Allow-Origin": "*"', "  await verifyTurnstile(context);\n") },
    { "functions/api/contact.ts": post('"Access-Control-Allow-Origin": "https://app.example"', "  await verifyTurnstile(context);\n") },
    [/CF003\s+functions\/api\/contact\.ts \/api\/contact\n\s+Access-Control-Allow-Origin: \* on a write\/API handler/],
  );
});

// --- Blind-review regressions -----------------------------------------------------------------------

test("V2 migration: a v1 or v2 base lock with a malformed nested record exits 2, and a complete one does not", () => {
  const guarded = "export async function GET() {\n  await requireUser();\n  return Response.json([]);\n}\n";
  const dir = makeRepo({ ...NEXT, "app/api/a/route.ts": guarded, "index.html": '<script src="https://cdn.test/a.js"></script>\n' });
  const v2 = JSON.parse(readFileSync(join(dir, LOCK), "utf8")) as Lock;
  const v1 = { ...v2, schemaVersion: 1, scriptOrigins: v2.scriptOrigins.map(({ path: _path, ...rest }) => rest) };
  const [entry] = v2.entries;
  assert.deepEqual(entry.guards, [{ symbol: "requireUser", via: "inline" }]);
  const worker = { file: "wrangler.toml", env: "production", workersDev: false, previewUrls: false, varKeys: [], bindings: [] };
  const exitOf = (lock: object): { status: number | null; stderr: string } => {
    write(dir, { [LOCK]: JSON.stringify(lock) });
    git(dir, "commit", "-qam", "a base lock");
    return rimlatch(dir, "check", "--base", "HEAD");
  };

  for (const base of [v1, v2] as { schemaVersion: number; scriptOrigins: object[] }[]) {
    const label = `schemaVersion ${base.schemaVersion}`;
    assert.notEqual(exitOf({ ...base, workers: [worker], headers: [{ file: "_headers", pathPattern: "/*", csp: { "default-src": ["'self'"] }, hstsMaxAge: null, xfo: "DENY", cors: null }] }).status, 2, label);
    const malformed: [string, object][] = [
      ["workers: [{}]", { workers: [{}] }],
      ["a worker without bindings", { workers: [{ ...worker, bindings: undefined }] }],
      ["a worker binding without a name", { workers: [{ ...worker, bindings: [{ type: "kv" }] }] }],
      ["headers: [{}]", { headers: [{}] }],
      ["a header rule with a csp that is no record of lists", { headers: [{ file: "_headers", pathPattern: "/*", csp: { "default-src": "'self'" } }] }],
      ["a script origin without hasSri", { scriptOrigins: base.scriptOrigins.map((s) => ({ ...s, hasSri: undefined })) }],
      ["a script origin without file", { scriptOrigins: base.scriptOrigins.map((s) => ({ ...s, file: undefined })) }],
      ["a guard without via", { entries: [{ ...entry, guards: [{ symbol: "requireUser" }] }] }],
      ["a guard via something else", { entries: [{ ...entry, guards: [{ symbol: "requireUser", via: "magic" }] }] }],
      ["an entry without rendered", { entries: [{ ...entry, rendered: undefined }] }],
      ["an entry of an unknown kind", { entries: [{ ...entry, kind: "page" }] }],
      ["an entry of an unknown framework", { entries: [{ ...entry, framework: "remix" }] }],
      ["an unknown adapter", { adapters: ["remix"] }],
      ["a proxy without matchers", { proxies: [{ file: "proxy.ts" }] }],
      ["publicEnvKeys that are not strings", { publicEnvKeys: [1] }],
      ["tenantQueries with a negative count", { tenantQueries: { children: { scoped: -1, unscoped: 0 } } }],
    ];
    for (const [what, patch] of malformed) {
      const out = exitOf({ ...base, ...patch });
      assert.equal(out.status, 2, `${label}: ${what}`);
      assert.match(out.stderr, /invalid lock data/, `${label}: ${what}`);
    }
  }
  // What version 2 added is no part of a version 1 lock.
  assert.equal(exitOf({ ...v1, scriptOrigins: v2.scriptOrigins }).status, 2, "a v1 script origin with a path");
  assert.equal(exitOf({ ...v1, adapters: ["cloudflare-pages"] }).status, 2, "a v1 lock naming cloudflare-pages");
  assert.notEqual(exitOf({ ...v2, adapters: ["cloudflare-pages", "nextjs"] }).status, 2, "a v2 lock naming cloudflare-pages");
});

test("V2 Next.js: an inline server action is read with its own wrapper chain, never the argument beside it", (t) => {
  const page = `export default function Page() {
  register(async () => { "use server"; await requireUser(); }, async () => { "use server"; });
  const pair = register(async function guardedAction() { "use server"; await requireUser(); }, async function unguardedAction() { "use server"; });
  const both = withLog(requireRole(async () => { "use server"; }), async () => { "use server"; await rateLimit(); });
  return null;
}
`;
  assert.deepEqual(surface(lockOf(t, { ...NEXT, "app/page.tsx": page })), {
    "POST action:app/page.tsx#anonymous-1": ["requireUser/inline"],
    "POST action:app/page.tsx#anonymous-2": [],
    "POST action:app/page.tsx#guardedAction": ["requireUser/inline"],
    "POST action:app/page.tsx#unguardedAction": [],
    "POST action:app/page.tsx#both": ["requireRole/wrapper"],
    "POST action:app/page.tsx#both-2": ["rateLimit"],
  });
  const dir = makeRepo({ ...NEXT, "app/page.tsx": "export default function Page() {\n  return null;\n}\n" });
  const one = (second: string): string => `export default function Page() {\n  register(async function guardedAction() { "use server"; await requireUser(); }, async function unguardedAction() { "use server";${second} });\n  return null;\n}\n`;
  assertRegression(dir, { "app/page.tsx": one("") }, { "app/page.tsx": one(" await requireUser();") }, [/AUTH002\s+POST action:app\/page\.tsx#unguardedAction\n/]);
});

test("V2 Next.js: a helper declared in one inline server action is no helper of the action beside it", (t) => {
  const page = (second: string, before = ""): string => `${before}export default function Page() {
  register(
    async function guardedAction() { "use server"; async function check() { await requireUser(); await rateLimit(); } await check(); },
    async function unguardedAction() { "use server";${second} await check(); },
  );
  const both = withLog(requireRole(async () => { "use server"; const verify = () => checkOrigin(); verify(); }), async () => { "use server";${second} verify(); });
  return null;
}
`;
  // `check` and `verify` are declared in the first action of each pair: the second calls a name that is not in its scope.
  const own = { "POST action:app/page.tsx#guardedAction": ["requireUser/inline", "rateLimit"], "POST action:app/page.tsx#both": ["requireRole/wrapper", "checkOrigin"], "POST action:app/page.tsx#both-2": [] };
  assert.deepEqual(surface(lockOf(t, { ...NEXT, "app/page.tsx": page("") })), { ...own, "POST action:app/page.tsx#unguardedAction": [] });
  // With a function of that name in the file, the second action's call is that one, and the first keeps its own.
  assert.deepEqual(surface(lockOf(t, { ...NEXT, "app/page.tsx": page("", "async function check() {\n  await verifyTurnstile();\n}\n") })), { ...own, "POST action:app/page.tsx#unguardedAction": ["verifyTurnstile"] });

  const dir = makeRepo({ ...NEXT, "app/page.tsx": "export default function Page() {\n  return null;\n}\n" });
  assertRegression(dir, { "app/page.tsx": page("") }, { "app/page.tsx": page(" await requireUser();") }, [/AUTH002\s+POST action:app\/page\.tsx#unguardedAction\n/, /AUTH002\s+POST action:app\/page\.tsx#both-2\n/]);
});

test("V2 Next.js: a generated action name never takes a name written in the file", (t) => {
  const literal = '  const actions = { "anonymous-1": async () => { "use server"; await requireUser(); }, "save-2": async () => { "use server"; await requireUser(); } };\n';
  const generated = `  async function save() { "use server"; }
  const other = () => { async function save() { "use server"; await rateLimit(); } return save; };
  const form = <form action={async () => { "use server"; }}><button formAction={async () => { "use server"; await requireRole(); }} /></form>;
`;
  const expected = {
    "POST action:app/page.tsx#anonymous-1": ["requireUser/inline"],
    "POST action:app/page.tsx#save-2": ["requireUser/inline"],
    "POST action:app/page.tsx#save": [],
    "POST action:app/page.tsx#save-3": ["rateLimit"],
    "POST action:app/page.tsx#anonymous-2": [],
    "POST action:app/page.tsx#anonymous-3": ["requireRole/inline"],
  };
  // Wherever the literal names are written, before the generated ones or after them, all six actions are there.
  for (const body of [literal + generated, generated + literal]) {
    const lock = lockOf(t, { ...NEXT, "app/page.tsx": `export default function Page() {\n${body}  return form;\n}\n` });
    assert.equal(lock.entries.length, 6, body);
    assert.deepEqual(surface(lock), expected, body);
  }
});

test("V2 Next.js: 'use server' is a string literal in the directive prologue, of a file and of a function alike", (t) => {
  const run = "export async function run() {\n  await requireUser();\n}\n";
  const lock = lockOf(t, {
    ...NEXT,
    "app/strict.ts": `"use strict";\n"use server";\n${run}`,
    "app/template.ts": `\`use server\`;\n${run}`,
    "app/parenthesised.ts": `("use server");\n${run}`,
    "app/late.ts": `const first = 1;\n"use server";\n${run}`,
    "app/inline.ts": `export function make() {
  async function strict() { "use strict"; "use server"; await requireUser(); }
  async function template() { \`use server\`; }
  async function parenthesised() { ("use server"); }
  async function late() { const first = 1; "use server"; }
  return [strict, template, parenthesised, late];
}
`,
  });
  assert.deepEqual(surface(lock), { "POST action:app/strict.ts#run": ["requireUser/inline"], "POST action:app/inline.ts#strict": ["requireUser/inline"] });
});

test("V2 Cloudflare Pages: only the extensions Pages compiles are read, and _middleware_ is a proxy too", (t) => {
  const lock = lockOf(t, {
    "functions/api/a.mjs": openGet,
    "functions/api/b.jsx": openGet,
    "functions/api/c.cts": openGet,
    "functions/api/d.mts": openGet,
    "functions/api/e.cjs": openGet,
    "functions/_middleware_.ts": MIDDLEWARE,
    "functions/api/_middleware.cts": MIDDLEWARE,
  });
  const root = ["proxy:functions/_middleware_.ts/proxy"];
  assert.deepEqual(lock.proxies, [{ file: "functions/_middleware_.ts", matchers: ["/*"] }]);
  assert.deepEqual(surface(lock), { "GET /api/a": root, "GET /api/b": root });

  // `_middleware` beside `_middleware_` competes like two extensions of one name: both recorded, neither credited.
  const competing = lockOf(t, { "functions/api/a.ts": openGet, "functions/_middleware.ts": MIDDLEWARE, "functions/_middleware_.ts": MIDDLEWARE });
  assert.deepEqual(competing.proxies.map((p) => p.file), ["functions/_middleware.ts", "functions/_middleware_.ts"]);
  assert.deepEqual(surface(competing), { "GET /api/a": [] });
});

test("V2 Cloudflare Pages: every matching export of a proxy runs, so one guarding export is enough for its method", (t) => {
  const routes: Files = {
    "functions/api/users.ts": `${openGet}export const onRequestPost = async () => new Response(null);\n`,
    "functions/api/any.ts": "export const onRequest = () => new Response(null);\n",
  };
  const open = "(context) => context.next()";
  const guarding = "async (context) => {\n  await requireUser(context);\n  return context.next();\n}";
  const viaProxy = (middleware: string): Record<string, string[]> => surface(lockOf(t, { ...routes, "functions/_middleware.ts": middleware }));
  const root = ["proxy:functions/_middleware.ts/proxy"];

  // A guarding onRequest runs for every method, whatever onRequestGet beside it does.
  assert.deepEqual(viaProxy(`export const onRequest = ${guarding};\nexport const onRequestGet = ${open};\n`), { "GET /api/users": root, "POST /api/users": root, "ALL /api/any": root });
  // A guarding onRequestPost guards POST alone: GET and a route answering every method only run the open onRequest.
  assert.deepEqual(viaProxy(`export const onRequest = ${open};\nexport const onRequestPost = ${guarding};\n`), { "GET /api/users": [], "POST /api/users": root, "ALL /api/any": [] });
});

test("V2 Cloudflare Pages: a guard an optional chain, a logical assignment or next() may skip earns the proxy nothing", (t) => {
  const routes: Files = { "functions/api/users.ts": openGet };
  const viaProxy = (middleware: string): Record<string, string[]> => surface(lockOf(t, { ...routes, "functions/_middleware.ts": middleware }));
  const body = (statements: string, before = ""): string => `${before}export async function onRequest(context) {\n${statements}\n}\n`;
  const skipped: [string, string][] = [
    ["an optional receiver", body("  await context.auth?.requireUser(context);\n  return context.next();")],
    ["an optional call", body("  await requireUser?.(context);\n  return context.next();")],
    ["a call after an optional link", body("  await context.auth?.session.requireUser(context);\n  return context.next();")],
    ["??=", body("  context.data.user ??= await requireUser(context);\n  return context.next();")],
    ["||=", body("  context.data.user ||= await requireUser(context);\n  return context.next();")],
    ["&&=", body("  context.data.user &&= await requireUser(context);\n  return context.next();")],
    ["next() before the guard", body("  const response = await context.next();\n  await requireUser(context);\n  return response;")],
    ["a destructured next() before the guard", "export async function onRequest({ next, request }) {\n  const response = await next();\n  await requireUser(request);\n  return response;\n}\n"],
    ["next() in a branch before the guard", body("  if (context.request.method === 'OPTIONS') await context.next();\n  await requireUser(context);\n  return context.next();")],
    ["next() in a ternary before the guard", body("  const early = context.env.OPEN ? await context.next() : null;\n  await requireUser(context);\n  return early ?? context.next();")],
    ["a helper that calls next() before the guard", body("  const response = await pass(context);\n  await requireUser(context);\n  return response;", "const pass = (context) => context.next();\n")],
    ["next() as the guard's argument", body("  await requireUser(await context.next());\n  return new Response(null);")],
  ];
  for (const [label, middleware] of skipped) assert.deepEqual(viaProxy(middleware), { "GET /api/users": [] }, label);

  // What is left of the `?.` always runs, and a guard before next() is the shape that counts.
  const root = ["proxy:functions/_middleware.ts/proxy"];
  for (const middleware of [
    body("  const id = (await requireUser(context))?.id;\n  return context.next();"),
    body("  await log(context);\n  await requireUser(context);\n  return context.next();", "const log = async (context) => console.log(context.request.url);\n"),
  ]) {
    assert.deepEqual(viaProxy(middleware), { "GET /api/users": root }, middleware);
  }
});

test("V2 Cloudflare Pages: next() in an IIFE, a callback or a helper called in a branch leaves a later guard unreached", (t) => {
  const routes: Files = { "functions/api/users.ts": openGet };
  const viaProxy = (middleware: string): Record<string, string[]> => surface(lockOf(t, { ...routes, "functions/_middleware.ts": middleware }));
  const body = (statements: string, before = ""): string => `${before}export async function onRequest(context) {\n${statements}\n}\n`;
  const guardThenNext = "\n  await requireUser(context);\n  return context.next();";
  const pass = "const pass = (context) => context.next();\n";
  const skipped: [string, string][] = [
    ["an IIFE", body("  const response = await (async () => context.next())();\n  await requireUser(context);\n  return response;")],
    ["an IIFE in a branch", body(`  if (context.env.OPEN) await (function () { return context.next(); })();${guardThenNext}`)],
    ["a helper called in a branch", body(`  if (context.env.OPEN) await pass(context);${guardThenNext}`, pass)],
    ["a helper called on the right of &&", body(`  context.env.OPEN && (await pass(context));${guardThenNext}`, pass)],
    ["a helper called in a ternary", body(`  const early = context.env.OPEN ? await pass(context) : null;${guardThenNext}`, pass)],
    ["a helper called in a loop", body(`  for (const hook of context.env.HOOKS) await pass(context, hook);${guardThenNext}`, pass)],
    ["a helper called in a try block", body(`  try {\n    await pass(context);\n  } catch {}${guardThenNext}`, pass)],
    ["a helper that calls the one holding next()", body(`  if (context.env.OPEN) await forward(context);${guardThenNext}`, `${pass}function forward(context) {\n  return pass(context);\n}\n`)],
    ["a helper declared in the middleware", body(`  const go = () => context.next();\n  if (context.env.OPEN) await go();${guardThenNext}`)],
    ["a callback written in place", body("  const response = await trace(() => context.next());\n  await requireUser(context);\n  return response;")],
    ["a callback in a branch", body(`  if (context.env.OPEN) await trace(async () => { await context.next(); });${guardThenNext}`)],
    ["a helper handed over by name", body("  const response = await trace(pass);\n  await requireUser(context);\n  return response;", pass)],
  ];
  for (const [label, middleware] of skipped) assert.deepEqual(viaProxy(middleware), { "GET /api/users": [] }, label);

  // A function holding next() that is only declared, called after the guard, or run by a guarding helper costs nothing.
  const root = ["proxy:functions/_middleware.ts/proxy"];
  for (const middleware of [
    body("  const go = () => context.next();\n  await requireUser(context);\n  return go();"),
    body(`  if (context.env.DEBUG) await log(context);${guardThenNext}`, "const log = async (context) => console.log(context.request.url);\n"),
    body(`  await requireUser(context);\n  return trace(() => context.next());`),
    "const withAuth = async (context, run) => {\n  await requireUser(context);\n  return run();\n};\nexport const onRequest = (context) => withAuth(context, () => context.next());\n",
  ]) {
    assert.deepEqual(viaProxy(middleware), { "GET /api/users": root }, middleware);
  }

  const dir = makeRepo({ ...PAGES_POLICY, ...routes, "functions/_middleware.ts": MIDDLEWARE });
  for (const [, middleware] of [skipped[0], skipped[2]]) {
    assertRegression(dir, { "functions/_middleware.ts": middleware }, { "functions/_middleware.ts": MIDDLEWARE }, [/AUTH001\s+GET \/api\/users\n\s+lost guard proxy:functions\/_middleware\.ts/]);
  }
});

test("V2 Cloudflare Pages: CORS set in a _middleware is read over its subtree, and CF003 fires for the write entries below it", () => {
  const cors = (origin: string, credentials = ""): string =>
    `export async function onRequest(context) {\n  const response = await context.next();\n  response.headers.set("Access-Control-Allow-Origin", ${origin});\n${credentials}  return response;\n}\n`;
  const post = "export async function onRequestPost(context) {\n  await verifyTurnstile(context);\n  return new Response(null);\n}\n";
  const base: Files = { "rimlatch.policy.json": { ...POLICY, publicRoutes: ["POST /contact", "GET /docs/*"] }, "functions/contact.ts": post, "functions/docs/page.ts": openGet };
  const dir = makeRepo({ ...base, "functions/_middleware.ts": "export const onRequest = (context) => context.next();\n" });
  assertRegression(dir, { "functions/_middleware.ts": cors('"*"') }, { "functions/_middleware.ts": cors('"https://app.example"') }, [
    /CF003\s+functions\/_middleware\.ts \/\*\n\s+Access-Control-Allow-Origin: \* set by a proxy over a write\/API entry/,
  ]);

  // A wildcard over a subtree of reads is no finding; a reflected Origin with credentials is one wherever it is set.
  const reads = checkChange(dir, { "functions/_middleware.ts": null, "functions/docs/_middleware.ts": cors('"*"') }, "--format", "json");
  assert.deepEqual(found(report(reads), "CF003"), []);
  const reflected = checkChange(dir, { "functions/_middleware.ts": null, "functions/docs/_middleware.ts": cors('context.request.headers.get("Origin")', '  response.headers.set("Access-Control-Allow-Credentials", "true");\n') }, "--format", "json");
  assert.equal(reflected.status, 1, reflected.stdout);
  assert.deepEqual(found(report(reflected), "CF003"), ["functions/docs/_middleware.ts /docs/*: reflects the request Origin with Access-Control-Allow-Credentials: true"]);
});

test("V2 STATIC001: HTML character references in a script src are decoded before the URL is normalised", (t) => {
  const lock = lockOf(t, {
    "index.html": [
      '<script src="https://cdn.test/npm/pkg@1/&period;&period;&sol;evil@1/x.js"></script>',
      '<script src="https://cdn.test/npm/pkg@1/&#46;&#x2E;/evil@2/y&#46js"></script>',
      '<script src="https&colon;&sol;&sol;other&period;test&sol;a.js&quest;v=1&num;top"></script>',
      "<script src=https://bare.test&sol;b.js></script>",
      '<script src="https://cdn.test/single&amp;sol;pass.js"></script>',
      '<script src="https://cdn.test/npm/pkg@1/&unknown;/z.js"></script>',
    ].join("\n"),
    // A JSX string attribute is decoded like HTML; a string in an expression is JavaScript and is not.
    "page.tsx": 'export const Page = () => (\n  <>\n    <script src="https://jsx.test/a&sol;b.js" />\n    <script src={"https://jsx.test/c&sol;d.js"} />\n  </>\n);\n',
  });
  assert.deepEqual(lock.scriptOrigins.map((s) => `${s.origin}${s.path} ${s.file}`), [
    "https://bare.test/b.js index.html",
    "https://cdn.test/npm/evil@1/x.js index.html",
    "https://cdn.test/npm/evil@2/y.js index.html",
    "https://cdn.test/npm/pkg@1/&unknown;/z.js index.html",
    "https://cdn.test/single&sol;pass.js index.html",
    "https://jsx.test/a/b.js page.tsx",
    "https://jsx.test/c&sol;d.js page.tsx",
    "https://other.test/a.js index.html",
  ]);

  // An allowed path prefix does not cover a script that leaves it through an encoded `..`, or one whose path is not known.
  const policy = { ...POLICY, allowedScriptOrigins: [`${JSDELIVR}/npm/a@1/`] };
  const dir = makeRepo({ "rimlatch.policy.json": policy, "index.html": page(`${JSDELIVR}/npm/a@1/x.js`) });
  const paths = (html: string): string[] => found(report(checkChange(dir, { "index.html": html }, "--format", "json")), "STATIC001");
  const newPath = (path: string): string[] => [`${JSDELIVR}${path} index.html: new script path on a third-party origin already in the base lock`];
  assert.deepEqual(paths(page(`${JSDELIVR}/npm/a@1/y.js`)), []);
  assert.deepEqual(paths(page(`${JSDELIVR}/npm/a@1/&period;&period;/evil@1/y.js`)), newPath("/npm/evil@1/y.js"));
  assert.deepEqual(paths(page(`${JSDELIVR}/npm/a@1/&#x2e;&#46;&sol;evil@1/y.js`)), newPath("/npm/evil@1/y.js"));
  assert.deepEqual(paths(page(`${JSDELIVR}/npm/a@1/&unknown;/y.js`)), newPath("/npm/a@1/&unknown;/y.js"));
});

test("V2 STATIC001: ASCII tabs and newlines are dropped from a script src, as a URL parser drops them", (t) => {
  const lock = lockOf(t, {
    "index.html": [
      '<script src="https&Tab;://cdn.test/a.js"></script>',
      '<script src="ht&#9;tps:/&NewLine;/cdn.test/b.js"></script>',
      '<script src="/&#13;/cdn.test/c.js"></script>',
      '<script src="https:\n//cdn.test/d.js"></script>',
      "<script src=/&#x9;/cdn.test/e.js></script>",
    ].join("\n"),
    "page.tsx": 'export const Page = () => <script src="https&Tab;://jsx.test/f.js" />;\n',
  });
  assert.deepEqual(lock.scriptOrigins.map((s) => `${s.origin}${s.path} ${s.file}`), [
    "https://cdn.test/a.js index.html",
    "https://cdn.test/b.js index.html",
    "https://cdn.test/c.js index.html",
    "https://cdn.test/d.js index.html",
    "https://cdn.test/e.js index.html",
    "https://jsx.test/f.js page.tsx",
  ]);

  // A script hidden behind a tab was no script at all to the ratchet; the one already in the lock is still itself.
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "index.html": page(`${JSDELIVR}/npm/a@1/x.js`) });
  const statics = (...srcs: string[]): string[] => found(report(checkChange(dir, { "index.html": page(...srcs) }, "--format", "json")), "STATIC001");
  assert.deepEqual(statics(`${JSDELIVR}/npm/a@1/x.js`, "https&Tab;://evil.test/x.js"), ["https://evil.test index.html: new third-party script origin"]);
  assert.deepEqual(statics(`${JSDELIVR}/npm/a@1/x.js`, "/&NewLine;/evil.test/x.js"), ["https://evil.test index.html: new third-party script origin"]);
  assert.deepEqual(statics("https&Tab;://cdn.jsdelivr.net/npm/a@1/x.js"), []);
});

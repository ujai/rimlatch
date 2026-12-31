import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { canonicalJson, evaluate, extract, STARTER_POLICY, type Finding, type Guard, type Report, type RimLatch, type SurfaceEntry } from "../src/index.js";
import { checkChange, git, isoDate, makeRepo, POLICY, rimlatch, tempDir, write, type Files } from "./helpers.js";

const ROUTE = "export async function GET() {\n  return Response.json([]);\n}\n";
const WRANGLER_LOCKED = 'name = "api"\nworkers_dev = false\npreview_urls = false\n';
const WRANGLER_OPEN = 'name = "api"\nworkers_dev = true\npreview_urls = false\n';
const CF002_TARGET = "wrangler.toml#default workers_dev";

const lockOf = (dir: string): string => readFileSync(join(dir, "rimlatch.lock.json"), "utf8");

function jsonReport(dir: string, ...args: string[]): { status: number | null; findings: Finding[] } {
  const run = rimlatch(dir, "check", "--format", "json", ...args);
  return { status: run.status, findings: (JSON.parse(run.stdout) as Report).findings };
}

test("canonical JSON sorts keys recursively, indents by two and ends with a newline", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [{ z: 1, y: 2 }], c: undefined } }), '{\n  "a": {\n    "d": [\n      {\n        "y": 2,\n        "z": 1\n      }\n    ]\n  },\n  "b": 1\n}\n');
});

test("the lockfile is a deterministic function of the tracked files", () => {
  const files: Files = {
    "next.config.mjs": "export default { env: { BUILD_ID: '1' } };\n",
    "rimlatch.policy.json": { ...POLICY, tenantTables: ["children"] },
    "app/api/b/route.ts": ROUTE,
    "app/(admin)/api/a/[id]/route.ts": "export const POST = async () => { await requireUser(); return new Response(null); };\n",
    "proxy.ts": 'export function proxy(req) { return auth.api.getSession(req); }\nexport const config = { matcher: ["/api/a/:path*"] };\n',
    "wrangler.toml": `${WRANGLER_LOCKED}[vars]\nZONE = "z"\nAPP_ENV = "prod"\n[[kv_namespaces]]\nbinding = "CACHE"\nid = "1"\n[env.staging]\nworkers_dev = true\n`,
    "public/_headers": "/*\n  X-Frame-Options: DENY\n  Strict-Transport-Security: max-age=63072000; includeSubDomains\n  Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.example\n",
    "public/index.html": `<script src="https://cdn.jsdelivr.net/npm/htmx.org@2.0.4/dist/htmx.min.js" integrity="sha384-${"A".repeat(64)}" crossorigin="anonymous"></script>\n`,
    "src/db/q.ts": "export const all = () => db.select().from(children);\nexport const mine = (u) => db.delete(children).where(eq(children.parentId, u));\n",
  };
  const dir = makeRepo(files);
  const lock = lockOf(dir);

  rimlatch(dir, "snapshot");
  assert.equal(lockOf(dir), lock, "re-running snapshot must not change a byte");
  assert.equal(makeRepoReversed(files), lock, "file creation order must not matter");
  const plain = mkdtempSync(join(tmpdir(), "rimlatch-plain-"));
  write(plain, files);
  assert.equal(canonicalJson(extract(plain, { ...STARTER_POLICY, tenantTables: ["children"] }).lock), lock, "the non-git walk must agree with git ls-files");

  assert.ok(!lock.includes(dir) && !lock.includes(tmpdir()), "no absolute paths");
  assert.ok(lock.endsWith("}\n"));
  assert.deepEqual(JSON.parse(lock), {
    schemaVersion: 2,
    adapters: ["cloudflare-worker", "nextjs"],
    entries: [
      { kind: "route", framework: "nextjs", method: "POST", target: "/api/a/[id]", file: "app/(admin)/api/a/[id]/route.ts", rendered: "server", routing: "file", guards: [{ symbol: "proxy:proxy.ts", via: "proxy" }, { symbol: "requireUser", via: "inline" }], abuseControls: [] },
      { kind: "route", framework: "nextjs", method: "GET", target: "/api/b", file: "app/api/b/route.ts", rendered: "server", routing: "file", guards: [], abuseControls: [] },
    ],
    proxies: [{ file: "proxy.ts", matchers: ["/api/a/:path*"] }],
    workers: [
      { file: "wrangler.toml", env: "default", name: "api", workersDev: false, previewUrls: false, varKeys: ["APP_ENV", "ZONE"], bindings: [{ type: "kv", name: "CACHE" }] },
      { file: "wrangler.toml", env: "staging", name: "api", workersDev: true, previewUrls: false, varKeys: [], bindings: [] },
    ],
    headers: [{ file: "public/_headers", pathPattern: "/*", csp: { "default-src": ["'self'"], "script-src": ["'self'", "https://cdn.example"] }, hstsMaxAge: 63072000, xfo: "DENY" }],
    publicEnvKeys: ["BUILD_ID"],
    scriptOrigins: [{ origin: "https://cdn.jsdelivr.net", path: "/npm/htmx.org@2.0.4/dist/htmx.min.js", file: "public/index.html", pinnedCdn: true, hasSri: true }],
    tenantQueries: { children: { scoped: 1, unscoped: 1 } },
  });
});

function makeRepoReversed(files: Files): string {
  return lockOf(makeRepo(Object.fromEntries(Object.entries(files).reverse())));
}

test("SURF001: a stale or missing lockfile blocks", () => {
  const dir = makeRepo({ "next.config.mjs": "export default {};\n", "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/ping"] }, "app/api/ping/route.ts": ROUTE });
  assert.equal(rimlatch(dir, "check").status, 0);

  write(dir, { "app/api/ping/route.ts": `${ROUTE}export const DELETE = GET;\n` });
  const stale = rimlatch(dir, "check");
  assert.equal(stale.status, 1);
  assert.match(stale.stdout, /SURF001\s+rimlatch\.lock\.json\n\s+lockfile is out of sync/);

  write(dir, { "rimlatch.lock.json": null });
  assert.match(rimlatch(dir, "check").stdout, /SURF001\s+rimlatch\.lock\.json\n\s+lockfile is missing/);
});

test("SURF002: an adapter that was in the base lock and vanished blocks", () => {
  const dir = makeRepo({ "next.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY, "wrangler.toml": WRANGLER_LOCKED });
  const dropped = checkChange(dir, { "wrangler.toml": null });
  assert.equal(dropped.status, 1, dropped.stdout);
  assert.match(dropped.stdout, /SURF002\s+adapter cloudflare-worker/);
  assert.equal(checkChange(dir, { "wrangler.toml": WRANGLER_LOCKED }).status, 0);
});

test("the ratchet is skipped, not failed, when the base ref has no lockfile", () => {
  const dir = makeRepo({ "next.config.mjs": "export default {};\n", "rimlatch.policy.json": POLICY });
  git(dir, "rm", "-q", "--cached", "rimlatch.lock.json");
  git(dir, "commit", "-q", "-m", "no lock yet");
  const first = checkChange(dir, { "app/api/ping/route.ts": ROUTE });
  assert.equal(first.status, 0, first.stdout);
  assert.match(first.stdout, /no lockfile at HEAD: ratchet skipped/);
});

test("POL001 cannot be suppressed, and trying to is itself blocking", () => {
  const suppression = { rule: "POL001", target: "*", reason: "we like wildcards", expires: isoDate(30) };
  const dir = makeRepo({
    "next.config.mjs": "export default {};\n",
    "app/api/ping/route.ts": ROUTE,
    "app/api/pong/route.ts": ROUTE,
    "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/*"], suppressions: [suppression] },
  });
  const { status, findings } = jsonReport(dir);
  assert.equal(status, 1);
  const wildcard = findings.find((f) => f.rule === "POL001");
  assert.deepEqual(wildcard, { rule: "POL001", severity: "review", target: "publicRoutes GET /api/*", message: "wildcard public route matches 2 entries", file: "rimlatch.policy.json" });
  assert.deepEqual(findings.filter((f) => f.rule === "POL002").map((f) => f.message), ["POL001 can never be suppressed"]);

  write(dir, { "rimlatch.policy.json": { ...POLICY, publicRoutes: ["GET /api/*"] } });
  assert.equal(jsonReport(dir).status, 0, "a wildcard alone is review-only");
});

test("POL002: only a live, reasoned, matching suppression silences a finding", () => {
  const dir = makeRepo({ "rimlatch.policy.json": POLICY, "wrangler.toml": WRANGLER_OPEN });
  const withSuppression = (suppression: (typeof POLICY)["suppressions"][number]): { status: number | null; findings: Finding[] } => {
    write(dir, { "rimlatch.policy.json": { ...POLICY, suppressions: [suppression] } });
    return jsonReport(dir);
  };
  const pol002 = (findings: Finding[]): string[] => findings.filter((f) => f.rule === "POL002").map((f) => f.message);
  const cf002Suppressed = (findings: Finding[]): boolean => findings.find((f) => f.rule === "CF002")?.suppressed !== undefined;
  assert.equal(jsonReport(dir).status, 1, "CF002 blocks unsuppressed");

  const valid = withSuppression({ rule: "CF002", target: CF002_TARGET, reason: "staging-only worker, tracked in #12", expires: isoDate(30) });
  assert.equal(valid.status, 0);
  assert.ok(cf002Suppressed(valid.findings));
  assert.deepEqual(pol002(valid.findings), []);

  const expired = withSuppression({ rule: "CF002", target: CF002_TARGET, reason: "old", expires: isoDate(-1) });
  assert.equal(expired.status, 1);
  assert.ok(!cf002Suppressed(expired.findings), "an expired suppression silences nothing");
  assert.deepEqual(pol002(expired.findings), [`expired on ${isoDate(-1)}`]);

  const unmatched = withSuppression({ rule: "CF001", target: "wrangler.toml#default vars.GONE_TOKEN", reason: "stale", expires: isoDate(30) });
  assert.equal(unmatched.status, 1);
  assert.deepEqual(pol002(unmatched.findings), ["matches zero findings; remove it"]);

  assert.match(pol002(withSuppression({ rule: "CF002", target: CF002_TARGET, reason: "forever", expires: isoDate(120) }).findings)[0], /beyond maxSuppressionDays \(90\)/);
  assert.deepEqual(pol002(withSuppression({ rule: "CF002", target: CF002_TARGET, expires: isoDate(30) }).findings), ["missing reason"]);
  assert.match(pol002(withSuppression({ rule: "CF002", target: CF002_TARGET, reason: "x", expires: "2026-02-30" }).findings)[0], /invalid expires date/);
});

test("POL003: an unmatched ratchet suppression is reviewed, never suppressible, and still errors when invalid", () => {
  const suppression = (s: object = {}): object => ({
    rule: "DATA001",
    target: "table children",
    reason: "staging promotion",
    expires: isoDate(30),
    ...s,
  });
  const dir = makeRepo({
    "rimlatch.policy.json": { ...POLICY, tenantTables: ["children"], suppressions: [suppression()] },
    "src/db/q.ts": "export const all = () => db.select().from(children);\n",
  });
  const ratcheted = jsonReport(dir, "--base", "HEAD");
  assert.equal(ratcheted.status, 0, "POL003 is review-only");
  assert.deepEqual(ratcheted.findings, [
    {
      rule: "POL003",
      severity: "review",
      target: "suppression DATA001 table children",
      message: "matches no finding against this base; remove it once no branch still needs it",
      file: "rimlatch.policy.json",
    },
  ]);

  // POL003 cannot itself be suppressed.
  write(dir, { "rimlatch.policy.json": { ...POLICY, tenantTables: ["children"], suppressions: [suppression(), suppression({ rule: "POL003", target: "*" })] } });
  const self = jsonReport(dir, "--base", "HEAD");
  assert.equal(self.status, 1);
  assert.deepEqual(self.findings.filter((f) => f.rule === "POL002").map((f) => f.message), ["POL003 can never be suppressed"]);

  // An invalid ratchet suppression is still POL002, with no POL003 beside it.
  write(dir, { "rimlatch.policy.json": { ...POLICY, tenantTables: ["children"], suppressions: [suppression({ expires: isoDate(-1) })] } });
  const expired = jsonReport(dir, "--base", "HEAD");
  assert.equal(expired.status, 1);
  assert.deepEqual(expired.findings.map((f) => [f.rule, f.message]), [["POL002", `expired on ${isoDate(-1)}`]]);

  // A head-only rule's unmatched suppression stays a POL002 block even with a base.
  write(dir, {
    "rimlatch.policy.json": { ...POLICY, suppressions: [{ rule: "CF001", target: "wrangler.toml#default vars.GONE_TOKEN", reason: "stale", expires: isoDate(30) }] },
    "wrangler.toml": WRANGLER_LOCKED,
  });
  const headOnly = jsonReport(dir, "--base", "HEAD");
  assert.equal(headOnly.status, 1);
  assert.deepEqual(headOnly.findings.filter((f) => f.rule === "POL002").map((f) => f.message), ["matches zero findings; remove it"]);
  assert.deepEqual(headOnly.findings.filter((f) => f.rule === "POL003"), []);
});

test("Astro endpoints honour prerender and the configured output", () => {
  const files = (output: string): Files => ({
    "astro.config.mjs": `import { defineConfig } from "astro/config";\nexport default defineConfig({ output: "${output}" });\n`,
    "src/pages/api/contact.ts": "export const prerender = false;\nexport const POST = async () => new Response(null);\n",
    "src/pages/feed.xml.ts": "export const prerender = true;\nexport async function GET() { return new Response(''); }\n",
    "src/pages/api/default.ts": "export const GET = () => new Response('');\n",
    "src/actions/index.ts": 'import { defineAction } from "astro:actions";\nexport const server = { newsletter: { join: defineAction({ handler: async () => { await rateLimit(); } }) } };\n',
  });
  const rendered = (output: string): Record<string, string> => {
    const dir = mkdtempSync(join(tmpdir(), "rimlatch-astro-"));
    write(dir, files(output));
    const { lock } = extract(dir, STARTER_POLICY);
    assert.deepEqual(lock.adapters, ["astro"]);
    assert.deepEqual(lock.entries.find((e) => e.kind === "server-action")?.abuseControls, ["rateLimit"]);
    return Object.fromEntries(lock.entries.map((e) => [`${e.method} ${e.target}`, e.rendered]));
  };
  const action = "POST action:src/actions/index.ts#newsletter.join";
  assert.deepEqual(rendered("static"), { "POST /api/contact": "server", "GET /api/default": "static", "GET /feed.xml": "static", [action]: "server" });
  assert.deepEqual(rendered("server"), { "POST /api/contact": "server", "GET /api/default": "server", "GET /feed.xml": "static", [action]: "server" });
});

test("Astro actions distinguish inline calls from helpers and wrappers", (t) => {
  const dir = tempDir(t);
  write(dir, {
    "astro.config.mjs": "export default {};",
    "src/actions/index.ts": `
      function authorise() { requireRole(); }
      async function save() { requireUser(); }
      const handler = async () => { authorise(); rateLimit(); };
      const wrapped = withAuth(async () => { requireUser(); });
      const options = { handler: save } as const;
      export const server = {
        arrow: defineAction({ handler: async () => { requireUser(); rateLimit(); } }),
        expression: defineAction({ handler: async function () { requireUser(); } }),
        method: defineAction({ async handler() { requireUser(); } }),
        local: defineAction(options),
        short: defineAction({ handler }),
        wrapper: defineAction({ handler: withAuth(async () => { rateLimit(); }) }),
        namedWrapper: defineAction({ handler: wrapped }),
      };`,
  });
  const { entries } = extract(dir, { ...STARTER_POLICY, guardSymbols: [...STARTER_POLICY.guardSymbols, "withAuth"] }).lock;
  const inline = { symbol: "requireUser", via: "inline" };
  const wrapper = { symbol: "withAuth", via: "wrapper" };
  assert.deepEqual(Object.fromEntries(entries.map((e) => [e.target.split("#")[1], [e.guards, e.abuseControls]])), {
    arrow: [[inline], ["rateLimit"]],
    expression: [[inline], []],
    method: [[inline], []],
    local: [[inline], []],
    short: [[{ symbol: "requireRole", via: "wrapper" }], ["rateLimit"]],
    wrapper: [[wrapper], ["rateLimit"]],
    namedWrapper: [[inline, wrapper], []],
  });
});

test("Astro actions never borrow guards or abuse controls from other options or actions", (t) => {
  const dir = tempDir(t);
  write(dir, {
    "astro.config.mjs": "export default {};",
    "src/actions/index.ts": `
      import { external } from "./other";
      const handler = () => { requireUser(); rateLimit(); };
      export const server = {
        guarded: defineAction({ handler }),
        spreadFirst: defineAction({ ...base, handler }),
        lastGuarded: defineAction({ handler: () => true, handler }),
        lastOpen: defineAction({ handler, handler: () => true }),
        open: defineAction({ input: refine(requireUser(), () => rateLimit()), handler: () => true }),
        absent: defineAction({ input: requireUser() }),
        spread: defineAction({ handler, ...extra }),
        computed: defineAction({ handler, [key]: external }),
        imported: defineAction({ input: rateLimit(), handler: external }),
        unknown: defineAction(optionsFor(requireUser())),
      };`,
  });
  const { entries } = extract(dir, STARTER_POLICY).lock;
  const actions = Object.fromEntries(entries.map((e) => [e.target.split("#")[1], e]));
  for (const name of ["guarded", "spreadFirst", "lastGuarded"]) {
    assert.deepEqual(actions[name].guards, [{ symbol: "requireUser", via: "inline" }], name);
    assert.deepEqual(actions[name].abuseControls, ["rateLimit"], name);
  }
  for (const name of ["open", "lastOpen", "absent", "spread", "computed", "imported", "unknown"]) {
    assert.deepEqual(actions[name].guards, [], name);
    assert.deepEqual(actions[name].abuseControls, [], name);
  }
});

test("Astro actions do not borrow guards or abuse controls from shadowed top-level names", (t) => {
  const dir = tempDir(t);
  write(dir, {
    "astro.config.mjs": "export default {};",
    "src/actions/index.ts": `
      const handler = () => { requireUser(); rateLimit(); };
      const options = { handler: () => { requireUser(); rateLimit(); } };
      function save() { requireUser(); }
      function send() { rateLimit(); }
      function local() {
        const handler = () => true;
        return { local: defineAction({ handler }) };
      }
      function parameter(options) { return { parameter: defineAction(options) }; }
      function nested() {
        const action = defineAction({ handler: save });
        function save() { return true; }
        return action;
      }
      function binding({ submit: send }) { return { binding: defineAction({ handler: send }) }; }
      export const server = { ...local(), ...parameter({ handler: () => true }), nested: nested(), ...binding({ submit: () => true }) };`,
  });
  const { entries } = extract(dir, STARTER_POLICY).lock;
  assert.deepEqual(Object.fromEntries(entries.map((e) => [e.target.split("#")[1], [e.guards, e.abuseControls]])), {
    local: [[], []],
    parameter: [[], []],
    action: [[], []],
    binding: [[], []],
  });
});

test("Markdown and SARIF 2.1.0 reports are well-formed", () => {
  const dir = makeRepo({
    "rimlatch.policy.json": POLICY,
    "wrangler.toml": WRANGLER_OPEN,
    "index.html": '<script src="https://unpkg.com/alpinejs@3.14.1/dist/cdn.min.js"></script>\n',
  });
  const markdown = rimlatch(dir, "check", "--format", "markdown");
  assert.equal(markdown.status, 1);
  assert.match(markdown.stdout, /^## ❌ rimlatch: block\n\n1 blocking, 1 for review, 0 suppressed/);
  assert.ok(markdown.stdout.includes("| Severity | Rule | Target | Finding |\n| --- | --- | --- | --- |\n| block | `CF002` | `wrangler.toml#default workers_dev` |"));
  assert.ok(markdown.stdout.includes("| review | `STATIC001` | `https://unpkg.com index.html` |"));

  const run = rimlatch(dir, "check", "--format", "sarif");
  assert.equal(run.status, 1);
  const sarif = JSON.parse(run.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.runs.length, 1);
  const { driver } = sarif.runs[0].tool;
  assert.equal(driver.name, "rimlatch");
  assert.ok(driver.rules.every((r: { id: string; shortDescription: { text: string } }) => /^[A-Z]+\d{3}$/.test(r.id) && r.shortDescription.text.length > 0));
  const results = sarif.runs[0].results as { ruleId: string; ruleIndex: number; level: string; message: { text: string }; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[];
  assert.deepEqual(results.map((r) => [r.ruleId, r.level, r.locations[0].physicalLocation.artifactLocation.uri]), [
    ["CF002", "error", "wrangler.toml"],
    ["STATIC001", "warning", "index.html"],
  ]);
  for (const r of results) {
    assert.equal(driver.rules[r.ruleIndex].id, r.ruleId);
    assert.ok(r.message.text.length > 0);
  }
});

test("usage and configuration errors exit 2", () => {
  const dir = makeRepo({ "rimlatch.policy.json": POLICY });
  assert.equal(rimlatch(dir, "check", "--nope").status, 2);
  assert.equal(rimlatch(dir, "check", "--format", "xml").status, 2);
  assert.equal(rimlatch(dir, "check", "--base", "no-such-ref").status, 2);
  assert.equal(rimlatch(dir, "frobnicate").status, 2);
  write(dir, { "rimlatch.policy.json": "{ not json" });
  const invalid = rimlatch(dir, "check");
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /rimlatch\.policy\.json: invalid JSON/);
});

test("snapshot --init writes a starter policy once and never overwrites it", () => {
  const dir = makeRepo({ "next.config.mjs": "export default {};\n" });
  assert.equal(rimlatch(dir, "snapshot", "--init").status, 0);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "rimlatch.policy.json"), "utf8")), STARTER_POLICY);
  write(dir, { "rimlatch.policy.json": POLICY });
  rimlatch(dir, "snapshot", "--init");
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "rimlatch.policy.json"), "utf8")), POLICY);
});

test("AUTH003: only a Next.js entry that arrives with, or is reduced to, a proxy guard alone is reviewed", () => {
  const proxy: Guard = { symbol: "proxy:proxy.ts", via: "proxy" };
  const entry = (over: Partial<SurfaceEntry> = {}): SurfaceEntry => ({
    kind: "route",
    framework: "nextjs",
    method: "GET",
    target: "/api/a",
    file: "app/api/a/route.ts",
    rendered: "server",
    routing: "file",
    guards: [proxy],
    abuseControls: [],
    ...over,
  });
  const lock = (...entries: SurfaceEntry[]): RimLatch => ({ schemaVersion: 2, adapters: ["nextjs"], entries, proxies: [], workers: [], headers: [], publicEnvKeys: [], scriptOrigins: [] });
  const auth003 = (before: SurfaceEntry | null, now: SurfaceEntry, publicRoutes: string[] = []): string[] => {
    const head = lock(now);
    const policy = { ...STARTER_POLICY, publicRoutes };
    const findings = evaluate({ head, base: before ? lock(before) : lock(), policy, basePolicy: policy, lockOnDisk: canonicalJson(head), today: isoDate(0) });
    return findings.filter((f) => f.rule === "AUTH003").map((f) => `${f.severity} ${f.target}: ${f.message}`);
  };
  const tail = "relies solely on a Next.js proxy guard; enforce auth in the handler or a wrapper";
  const direct = (via: "inline" | "wrapper"): Guard => ({ symbol: "requireUser", via });

  assert.deepEqual(auth003(null, entry()), [`review GET /api/a: new server entry ${tail}`]);
  assert.deepEqual(auth003(entry({ rendered: "static" }), entry()), [`review GET /api/a: entry became server-rendered and ${tail}`]);
  for (const via of ["inline", "wrapper"] as const) {
    assert.deepEqual(auth003(entry({ guards: [proxy, direct(via)] }), entry()), [`review GET /api/a: entry now ${tail}`]);
    // A guard of its own, new or kept, beside the proxy.
    assert.deepEqual(auth003(null, entry({ guards: [proxy, direct(via)] })), []);
    assert.deepEqual(auth003(entry({ guards: [proxy, direct(via)] }), entry({ guards: [proxy, direct(via)] })), []);
  }
  // Tightening, or standing still, is not a finding: an entry gains the proxy, or already had it alone.
  assert.deepEqual(auth003(entry({ guards: [] }), entry()), []);
  assert.deepEqual(auth003(entry(), entry()), []);
  // No guard at all is AUTH002's, a worker is excluded, and a prerendered entry is not reachable code.
  assert.deepEqual(auth003(null, entry({ guards: [] })), []);
  assert.deepEqual(auth003(null, entry({ kind: "worker" })), []);
  assert.deepEqual(auth003(null, entry({ rendered: "static" })), []);
  // A public route owes no guard, whichever way it came to have the proxy alone.
  assert.deepEqual(auth003(null, entry(), ["GET /api/a"]), []);
  assert.deepEqual(auth003(entry({ guards: [proxy, direct("inline")] }), entry(), ["GET /api/a"]), []);
  // Cloudflare Pages: its proxy is not what Next.js's policy is about.
  const pages = (guards: Guard[]): SurfaceEntry => entry({ framework: "cloudflare-pages", file: "functions/api/a.ts", guards });
  assert.deepEqual(auth003(null, pages([proxy])), []);
  assert.deepEqual(auth003(pages([proxy, direct("inline")]), pages([proxy])), []);
});

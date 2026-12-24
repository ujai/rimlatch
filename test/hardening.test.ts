import assert from "node:assert/strict";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { check, ConfigError, extract, formatReport, isSecretShaped, parsePolicy, STARTER_POLICY, type Report } from "../src/index.js";
import { canonicalJson, openRepo, writeRegularFile } from "../src/repo.js";
import { git, makeRepo, POLICY, rimlatch, tempDir, write } from "./helpers.js";

const lock = "rimlatch.lock.json";
const policy = "rimlatch.policy.json";
const next = { "next.config.mjs": "export default {}" };
const route = "export function GET() { return new Response('ok') }";

function refresh(dir: string): void {
  const surface = extract(dir, parsePolicy(readFileSync(join(dir, policy), "utf8"))).lock;
  write(dir, { [lock]: canonicalJson(surface) });
}

test("POL001 reviews new trusted symbols and owner columns; typos fail closed", (t) => {
  const dir = makeRepo({ [policy]: STARTER_POLICY });
  t.after(() => rmSync(dir, { recursive: true }));
  assert.equal(check({ dir, base: "HEAD" }).status, "pass");
  const additions = { guardSymbols: "log", abuseControlSymbols: "noop", tenantOwnerColumns: "id" } as const;
  const changed = { ...STARTER_POLICY };
  for (const key of Object.keys(additions) as (keyof typeof additions)[]) changed[key] = [...changed[key], additions[key]];
  write(dir, { [policy]: changed });
  const report = check({ dir, base: "HEAD" });
  assert.equal(report.status, "review");
  assert.deepEqual(report.findings.map((f) => [f.rule, f.target]), [
    ["POL001", "added abuseControlSymbols noop"], ["POL001", "added guardSymbols log"], ["POL001", "added tenantOwnerColumns id"],
  ]);
  write(dir, { [policy]: { ...POLICY, tenentTables: ["notes"] } });
  assert.equal(rimlatch(dir, "check").status, 2);
  assert.throws(() => parsePolicy('{"schemaVersion":1,"__proto__":{}}'), ConfigError);
  write(dir, { [policy]: { ...STARTER_POLICY, probe: { requireCsp: false } } });
  assert.equal(check({ dir, base: "HEAD" }).status, "pass");
});

test("check lets head remove an unknown policy key from base", (t) => {
  const dir = makeRepo({ [policy]: POLICY });
  t.after(() => rmSync(dir, { recursive: true }));
  write(dir, { [policy]: { ...POLICY, tenentTables: ["notes"] } });
  git(dir, "commit", "-qam", "stray policy key");
  assert.throws(() => check({ dir, base: "HEAD" }), /unknown policy key "tenentTables"/);
  write(dir, { [policy]: POLICY });
  assert.equal(check({ dir, base: "HEAD" }).status, "pass");
});

test("CF001: only the public token itself is exempt", (t) => {
  const dir = tempDir(t, POLICY);
  const bad = ["NEXT_PUBLIC_TOKEN", "NEXT_PUBLIC_KEY", "PUBLIC_TOKEN", "PUBLIC_KEY", "NEXT_PUBLIC_PUBLIC_KEY", "PUBLIC_PUBLIC_TOKEN",
    "DB_PASSWORD_PUBLIC", "api_key", "db_Password", "api_key_PUBLIC_URL", "secret_sitekey", "SITEKEY_PRIVATE", "aPublicToken", "db_password_public_key"];
  const good = ["NEXT_PUBLIC_TURNSTILE_SITE_KEY", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", "MAP_PUBLIC_TOKEN", "INDEXNOW_KEY",
    "map_public_token", "PUBLIC_ID", "indexnow_key", "Stripe_Publishable_Key", "TURNSTILE_SITE_KEY", "captcha_sitekey"];
  for (const key of bad) assert.ok(isSecretShaped(key), key);
  for (const key of good) assert.ok(!isSecretShaped(key), key);
  for (const keys of [bad, good]) {
    write(dir, { "wrangler.json": { name: "api", workers_dev: false, preview_urls: false, vars: Object.fromEntries(keys.map((k) => [k, "x"])) } });
    refresh(dir);
    assert.equal(check({ dir }).status, keys === bad ? "block" : "pass");
  }
});

test("Report fields cannot inject rows, headings, HTML, workflow commands or terminal escapes", () => {
  const hostile = "a\\|``</code>\r<!--\n## forged\n::error::[x](url)&\x00\t\x1b[31mred\x1b[0m";
  const report: Report = { status: "pass", ratchet: true, base: hostile, findings: [{
    severity: "block", rule: "CF001", target: hostile, message: hostile, file: "app/[id]/a #?%é.ts",
    suppressed: { reason: hostile, expires: "2030-01-01" },
  }] };
  for (const probe of [undefined, { url: "https://example.test", finalUrl: hostile }]) {
    const md = formatReport({ ...report, probe }, "markdown");
    assert.equal(md.split("\n").length, 8);
    assert.equal(md.split("\n")[6].split("|").length, 6);
    assert.doesNotMatch(md, /<!--|\[x\]|[\x00-\x09\x0b-\x1f]|``|\\/);
    assert.match(md, /<code>a&#92;&#124;&#96;&#96;&#60;\/code&#62;/);
    assert.equal(md.match(/&#91;x&#93;\(url\)&#38;/g)?.length, 4);
    const text = formatReport({ ...report, probe }, "text");
    assert.equal(text.split("\n").length, 4);
    assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f]|\[31m|\[0m/);
    assert.equal(text.match(/red/g)?.length, 4);
  }
  const sarif = JSON.parse(formatReport(report, "sarif"));
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "app/%5Bid%5D/a%20%23%3F%25%C3%A9.ts");
  assert.deepEqual(JSON.parse(formatReport(report, "json")), report);
  report.findings[0].target = "plain.ts";
  assert.match(formatReport(report, "markdown"), /`CF001` \| `plain.ts`/);
});

test("DATA001 and BUILD001 cover root app, pages and lib but not test fixtures or inherited names", (t) => {
  const declarations = { ...POLICY, tenantTables: ["notes"] };
  const dir = makeRepo({ [policy]: declarations });
  t.after(() => rmSync(dir, { recursive: true }));
  const risky = "db.from(notes); process.env.NEXT_PUBLIC_db_password;";
  write(dir, {
    "test/fixture.ts": risky, "tests/sample.ts": risky, "e2e/play.ts": risky, "lib/a.spec.ts": risky,
    "app/components/Button.test.tsx": risky, "pages/foo.spec.ts": risky,
    "app/test/page.tsx": risky, "pages/tests/index.tsx": "db.update(notes); process.env.PUBLIC_API_KEY;",
    "lib/db.ts": "db.delete(notes); db.from(__proto__); db.from(toString); db.from(constructor);",
  });
  refresh(dir);
  for (const value of [Object.prototype, Object.prototype.toString, Object]) assert.ok(!Object.hasOwn(value, "unscoped"));
  const report = check({ dir, base: "HEAD" });
  assert.equal(report.status, "block");
  assert.deepEqual(report.findings.map((f) => f.target), ["env:NEXT_PUBLIC_db_password", "env:PUBLIC_API_KEY", "table notes"]);
  assert.match(report.findings[2].message, /from 0 to 3/);
  write(dir, { "app/test/page.tsx": "db.from(notes).where(eq(notes.userId, user));", "pages/tests/index.tsx": "", "lib/db.ts": "" });
  refresh(dir);
  assert.equal(check({ dir, base: "HEAD" }).status, "pass");
});

test("STATIC001 recognises protocol-relative scripts and requires a non-empty integrity token", (t) => {
  const dir = tempDir(t, POLICY);
  for (const attr of ['data-integrity="sha256-x"', 'integrity=""', 'integrity="sha384-"', 'integrity="md5-x"', 'title=\' integrity="sha512-x"\'']) {
    write(dir, { "index.html": `<script src="//cdn.test/lib@1" ${attr}></script>` });
    refresh(dir);
    assert.deepEqual(check({ dir }).findings.map((f) => [f.rule, f.target]), [["STATIC001", "https://cdn.test index.html"]]);
  }
  for (const attrs of [
    '/src="https://evil.test/x.js"',
    ' async=""src="https://evil.test/x.js"',
    ' defer src="  https://evil.test/x.js  "',
    ' = src="https://evil.test/x.js"',
    ' "" src="https://evil.test/x.js"',
    ' a="b"" src="https://evil.test/x.js"',
    ' data-cfg={JSON.stringify({a: "b"})} src="https://evil.test/x.js"',
  ]) {
    write(dir, { "index.html": `<script${attrs}></script>` });
    assert.deepEqual(extract(dir, STARTER_POLICY).lock.scriptOrigins.map((s) => s.origin), ["https://evil.test"], attrs);
  }
  for (const hash of ["sha256-x", "sha384-abcd=", "sha512-YQ=="]) {
    write(dir, { "index.html": `<script integrity = "${hash}" src="//cdn.test/lib@1"></script>` });
    refresh(dir);
    assert.equal(check({ dir }).status, "pass");
  }
});

test("Git and plain directories retain nested dist routes and refuse symlinked directories", (t) => {
  const files = { ...next, "app/api/dist/route.ts": route, "dist/app/api/build/route.ts": route, "packages/a/package.json": {}, "packages/a/dist/code.ts": ["NEXT_PUBLIC", "PASSWORD"].join("_") };
  const plain = tempDir(t);
  write(plain, files);
  const repo = makeRepo(files);
  t.after(() => rmSync(repo, { recursive: true }));
  for (const dir of [plain, repo]) {
    const surface = extract(dir, STARTER_POLICY).lock;
    assert.deepEqual(surface.entries.map((e) => e.target), ["/api/dist"]);
    assert.deepEqual(surface.publicEnvKeys, []);
    symlinkSync(join(dir, "app/api/dist"), join(dir, "app/api/hidden"));
    assert.throws(() => openRepo(dir), /symlinked directory/);
    rmSync(join(dir, "app/api/hidden"));
    assert.ok(openRepo(dir).has("app/api/dist/route.ts"));
  }
  rmSync(join(repo, "app/api/dist"), { recursive: true });
  symlinkSync(tempDir(t), join(repo, "app/api/dist"));
  assert.throws(() => openRepo(repo), ConfigError);
});

test("Git failures never switch to a walk, and repo fsmonitor is not invoked", (t) => {
  const dir = tempDir(t);
  write(dir, { "sub/file.ts": "", monitor: "#!/bin/sh\ntouch invoked\n" });
  const sub = join(dir, "sub");
  assert.ok(openRepo(sub).has("file.ts"));
  git(dir, "init", "-q");
  git(dir, "add", ".");
  chmodSync(join(dir, "monitor"), 0o755);
  git(dir, "config", "core.fsmonitor", "./monitor");
  assert.ok(openRepo(dir).has("sub/file.ts"));
  assert.ok(!existsSync(join(dir, "invoked")));
  write(dir, { ".git/index": "invalid" });
  for (const root of [dir, sub]) assert.throws(() => openRepo(root), /git ls-files failed/);
});

test("A predictable stale temporary file cannot prevent an atomic lock write", (t) => {
  const dir = tempDir(t);
  const stale = `.${lock}.${process.pid}.tmp`;
  write(dir, { [stale]: "untouched", [lock]: "old" });
  writeRegularFile(dir, lock, "new");
  assert.equal(readFileSync(join(dir, stale), "utf8"), "untouched");
  assert.equal(readFileSync(join(dir, lock), "utf8"), "new");
});

test("Plain directory walks fail rather than silently omit files beyond either limit", (t) => {
  const dir = tempDir(t);
  const deep = "a/".repeat(12);
  write(dir, { [`${deep}route.ts`]: route });
  assert.ok(openRepo(dir).has(`${deep}route.ts`));
  mkdirSync(join(dir, deep, "extra"));
  assert.throws(() => openRepo(dir), /deeper than 12/);
  const wide = tempDir(t);
  write(wide, { first: "" });
  for (let i = 1; i < 20000; i++) linkSync(join(wide, "first"), join(wide, String(i)));
  assert.equal(openRepo(wide).files.length, 20000);
  write(wide, { "route.ts": route });
  assert.throws(() => openRepo(wide), /more than 20000/);
});

test("Malformed base locks are configuration errors, not findings or exceptions in the ratchet", (t) => {
  const dir = makeRepo(next);
  t.after(() => rmSync(dir, { recursive: true }));
  const valid = extract(dir, STARTER_POLICY).lock;
  assert.equal(check({ dir, base: "HEAD" }).status, "pass");
  const malformed = [null, [], ...Object.keys(valid).filter((key) => key !== "schemaVersion").map((key) => ({ ...valid, [key]: {} })), { ...valid, entries: [null] }];
  for (const counts of [{ scoped: -1, unscoped: 0 }, { scoped: 0, unscoped: -1 }]) {
    malformed.push({ ...valid, tenantQueries: { notes: counts } });
  }
  for (const value of malformed) {
    write(dir, { [lock]: JSON.stringify(value) });
    git(dir, "commit", "-qam", "malformed lock");
    assert.throws(() => check({ dir, base: "HEAD" }), ConfigError);
  }
  assert.equal(rimlatch(dir, "check", "--base", "HEAD").status, 2);
});

test("Astro only reads top-level output and treats a computed output as server-rendered", (t) => {
  const dir = makeRepo({ "astro.config.ts": 'export default { output: "static" }', "src/pages/data.ts": route, [policy]: POLICY });
  t.after(() => rmSync(dir, { recursive: true }));
  for (const config of [
    'export default defineConfig({output:"server", integrations:[plugin({output:"static"})]})',
    "export default {output: mode}", "export default defineConfig({output})",
    'const config = defineConfig({output:"server"}); export default config',
    'export default {output:"static", ...shared}', "export default wrap({})", "export default importedConfig",
  ]) {
    write(dir, { "astro.config.ts": config });
    refresh(dir);
    assert.deepEqual(check({ dir, base: "HEAD" }).findings.map((f) => f.rule), ["AUTH002"]);
  }
  for (const config of [
    'export default { integrations:[plugin({output:"server"})] }', 'export default {output:"static"}',
    'const config = defineConfig({output:"static"}); export default config',
  ]) {
    write(dir, { "astro.config.ts": config });
    refresh(dir);
    assert.equal(check({ dir, base: "HEAD" }).status, "pass", config);
  }
});

test("CF003: tuple headers and dynamic credentials cannot hide reflection behind string comparisons", (t) => {
  const dir = tempDir(t, POLICY);
  const cors = (condition: string, credentials: string, declarations = "") => {
    write(dir, { ...next, "app/api/test/route.ts": `export function GET(req) {
      const origin = req.headers.get('Origin'); const allowed = 'https://app.test';
      ${declarations}
      if (${condition}) return new Response('', { headers: new Headers([['Access-Control-Allow-Origin', origin], ['Access-Control-Allow-Credentials', ${credentials}]]) });
    }` });
    refresh(dir);
    return check({ dir });
  };
  for (const condition of ["true", "allowed.includes(origin)", "allowed.startsWith(origin)", "allowed.endsWith(origin)", "origin.includes(allowed)", "'https://app.test'.includes(origin)"]) {
    assert.deepEqual(cors(condition, "enabled").findings.map((f) => f.rule), ["CF003"], condition);
  }
  for (const literal of ["false", "'false'"]) assert.equal(cors("true", literal).status, "pass");
  for (const condition of ["origin === allowed", "['https://app.test'].includes(origin)"]) assert.equal(cors(condition, "enabled").status, "pass");
  for (const method of ["includes(origin)", "includes(origin as AllowedOrigin)", "indexOf(origin!) !== -1"]) {
    for (const source of [
      '["https://a"] as const',
      'Object.freeze(["https://a"])',
      'env.ALLOWED_ORIGINS.split(",")',
      'env.ALLOWED_ORIGINS.split(",").map((s) => s.trim())',
      'env.ALLOWED_ORIGINS.split(",").filter(Boolean)',
      "env.X ?? []",
      "getAllowedOrigins()",
      "config.origins",
    ]) {
      assert.equal(cors(`ALLOWED.${method}`, "enabled", `const ALLOWED = ${source};`).status, "pass", source);
      assert.equal(cors(`(${source}).${method}`, "enabled").status, "pass", source);
    }
    assert.equal(cors(`allowed.${method}`, "enabled").status, "block");
  }
  assert.equal(cors("ALLOWED.has(origin!)", "enabled", "const ALLOWED = new Set(['https://a']);").status, "pass");
});

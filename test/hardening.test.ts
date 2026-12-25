import assert from "node:assert/strict";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { check, ConfigError, extract, formatReport, isSecretShaped, parsePolicy, STARTER_POLICY, type Report } from "../src/index.js";
import { canonicalJson, openRepo, writeRegularFile } from "../src/repo.js";
import { checkChange, git, isoDate, makeRepo, POLICY, rimlatch, tempDir, write, type Files } from "./helpers.js";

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
  // What a SARIF viewer shows a person is sanitised like the text report; JSON stays raw, as asserted below.
  for (const shown of [sarif.runs[0].results[0].message.text, sarif.runs[0].results[0].suppressions[0].justification]) {
    assert.doesNotMatch(shown, /[\x00-\x1f\x7f-\x9f]|\[31m|\[0m/);
    assert.match(shown, /## forged ::error::\[x\]\(url\)&  red$/);
  }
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

/** Canonical base64 of `bytes` bytes: the digest part of an integrity token of that length. */
const digest = (bytes: number): string => Buffer.alloc(bytes, 0xfb).toString("base64");

test("STATIC001 recognises protocol-relative scripts and requires an integrity digest of the exact length", (t) => {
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
  const urlSafe = digest(64).replaceAll("+", "-").replaceAll("/", "_");
  assert.notEqual(urlSafe, digest(64));
  const sri = (hash: string): string => {
    write(dir, { "index.html": `<script integrity = "${hash}" src="//cdn.test/lib@1"></script>` });
    refresh(dir);
    return check({ dir }).status;
  };
  for (const hash of [`sha256-${digest(32)}`, `sha384-${digest(48)}`, `sha512-${digest(64)}`, `sha512-${urlSafe}`, `sha384-${digest(48)}?ct=application/javascript`, `md5-x sha256-${digest(32)}`]) {
    assert.equal(sri(hash), "pass", hash);
  }
  // None of these has the shape of a digest: a browser ignores some and can match none of the rest, so none pins the script.
  for (const hash of [
    "sha256-x",
    "sha384-abcd=",
    "sha512-YQ==",
    `sha256-${digest(48)}`,
    `sha384-${digest(32)}`,
    `sha512-${digest(64).slice(0, -2)}`,
    `sha256-${digest(32).slice(0, -2)}/=`,
    `sha384-${digest(47)}!`,
    `sha1-${digest(20)}`,
  ]) {
    assert.equal(sri(hash), "review", hash);
  }
});

test("STATIC001 reads quoted `>`, JSX expressions and literal JSX integrity, and stays linear on huge malformed markup", { timeout: 20_000 }, (t) => {
  const dir = tempDir(t, POLICY);
  const scripts = (file: string, markup: string): string[] => {
    write(dir, { [file]: markup });
    const found = extract(dir, STARTER_POLICY).lock.scriptOrigins.map((s) => `${s.origin} ${s.hasSri ? "sri" : "unchecked"}`);
    write(dir, { [file]: null });
    return found;
  };
  const sri = `sha384-${digest(48)}`;
  // Each of these ended the tag early at the first `>`, and the script after it went unseen.
  assert.deepEqual(scripts("index.html", `<script title=">" src="https://evil.test/lib@1/x.js"></script>`), ["https://evil.test unchecked"]);
  assert.deepEqual(scripts("app/page.tsx", `export default () => <Script onLoad={() => init({ a: "}" })} src="https://evil.test/lib@1/x.js" />;`), ["https://evil.test unchecked"]);
  assert.deepEqual(scripts("app/page.tsx", `export default () => <script {...rest} src={"https://evil.test/lib@1/x.js"} />;`), ["https://evil.test unchecked"]);

  for (const value of [`"${sri}"`, `{"${sri}"}`, `{'${sri}'}`, `{ \`${sri}\` }`]) {
    assert.deepEqual(scripts("app/page.tsx", `export default () => <script src="https://cdn.test/lib@1/x.js" integrity=${value} />;`), ["https://cdn.test sri"], value);
  }
  // An expression is not a digest: nothing here says what the browser will be given.
  for (const value of ["{SRI.lib}", `{ok ? "${sri}" : undefined}`, `{\`\${prefix}${sri}\`}`, `{"sha384-x"}`]) {
    assert.deepEqual(scripts("app/page.tsx", `export default () => <script src="https://cdn.test/lib@1/x.js" integrity=${value} />;`), ["https://cdn.test unchecked"], value);
  }
  // An expression over the length cap ends the reading of its own tag, not of the script after it.
  const long = `<script data-big={${JSON.stringify("x".repeat(3000))}} />`;
  assert.deepEqual(scripts("app/page.tsx", `export default () => <>${long}<script {...rest} src={"https://evil.test/lib@1/x.js"} /></>;`), ["https://evil.test unchecked"]);
  // Its inside is not read as attributes: the `href="` here would pair with the opening quote of the next script's
  // `src` and hide it. What the tag gave before the expression still counts.
  const swallowing = `<script src="https://cdn.test/lib@1/x.js" data-big={{ html: \`${"x".repeat(3000)}<a href="\` }} />`;
  assert.deepEqual(scripts("app/page.tsx", `export default () => <>${swallowing}<script src="https://evil.test/lib@1/x.js" /></>;`), ["https://cdn.test unchecked", "https://evil.test unchecked"]);
  // A quote escaped inside a string does not end the string, so the `}` after it does not end the expression.
  assert.deepEqual(scripts("app/page.tsx", String.raw`export default () => <script title={"say \"}\" {"} src={"https://evil.test/lib@1/x.js"} />;`), ["https://evil.test unchecked"]);
  // In HTML a brace is an ordinary character: it cannot swallow the attributes up to some later `}`.
  for (const file of ["index.html", "legacy.htm"]) {
    assert.deepEqual(scripts(file, `<script data-x={ src="https://evil.test/lib@1/x.js">}</script>`), ["https://evil.test unchecked"], file);
    // Nor does it end an attribute name: `data-{src` is one attribute, and it is not `src`.
    assert.deepEqual(scripts(file, `<script data-{src="https://example.test/x.js"></script>`), [], file);
    assert.deepEqual(scripts(file, `<script data-{src="https://example.test/x.js" src="https://evil.test/lib@1/x.js"></script>`), ["https://evil.test unchecked"], file);
  }
  // A later literal does not stand in for the first, unreadable, attribute.
  assert.deepEqual(scripts("app/page.tsx", `export default () => <script src={CDN} src="https://evil.test/x.js" integrity={hash} integrity="${sri}" />;`), []);

  // Two megabytes that never close a tag or a brace, or that open a quote an odd number of times, then one real
  // script (after the quote that pairs the last one off): found, and promptly.
  const tail = ` src="https://evil.test/lib@1/x.js"></script>`;
  for (const junk of ["<script ", "<script a={", "<script a='", '<script a="x'].map((unit) => unit.repeat(Math.ceil(2_000_000 / unit.length) | 1))) {
    assert.deepEqual(scripts("index.html", `${junk}${/['"]/.exec(junk)?.[0] ?? ""}${tail}`), ["https://evil.test unchecked"], junk.slice(0, 12));
  }
  // In TSX every tag may cost one failed look-ahead, and no more: two megabytes of tags that each open a brace stay prompt.
  assert.deepEqual(scripts("app/page.tsx", `${"<script a={ >".repeat(150_000)}<script${tail}`), ["https://evil.test unchecked"]);
  // A quote that never closes is read as a stray character rather than as the rest of the file, so nothing hides behind it.
  assert.deepEqual(scripts("index.html", `<script a="x${tail.replaceAll('"', "'")}`), ["https://evil.test unchecked"]);
});

test("STATIC001 suppressions: without a base, only one a script on the page could still need is left for the ratchet", (t) => {
  const pinned = `<script src="https://cdn.test/lib@1.2.3/x.js" integrity="sha384-${digest(48)}"></script>`;
  const unchecked = '<script src="https://cdn.test/lib@1.2.3/x.js"></script>';
  const suppressed = (target: string, extra: object = {}): object => ({ ...POLICY, ...extra, suppressions: [{ rule: "STATIC001", target, reason: "vendored widget", expires: isoDate(30) }] });
  const dir = tempDir(t);
  const findings = (html: string, policyFile: object): string[] => {
    write(dir, { [policy]: policyFile, "index.html": html });
    refresh(dir);
    return check({ dir }).findings.map((f) => `${f.rule} ${f.suppressed ? "suppressed" : f.message}`);
  };
  // The SRI half is head-only: it fires and is silenced with or without a base.
  assert.deepEqual(findings(unchecked, suppressed("https://cdn.test *")), ["STATIC001 suppressed"]);
  // The new-origin half needs a base. The script is there and its origin is not allowed, so the ratchet may yet need this.
  assert.deepEqual(findings(pinned, suppressed("https://cdn.test index.html")), []);
  // No ratchet could match these: no such script in head, or an origin the policy already allows.
  const stale = ["POL002 matches zero findings; remove it"];
  assert.deepEqual(findings(pinned, suppressed("https://gone.test *")), stale);
  assert.deepEqual(findings(pinned, suppressed("https://cdn.test *", { allowedScriptOrigins: ["https://cdn.test"] })), stale);

  // With the ratchet run, the origin is known to base and the suppression has nothing left to wait for, but another
  // base might still need it: reviewed as POL003, not blocked.
  const repo = makeRepo({ [policy]: suppressed("https://cdn.test index.html"), "index.html": pinned });
  t.after(() => rmSync(repo, { recursive: true }));
  assert.deepEqual(check({ dir: repo }).findings, []);
  assert.deepEqual(check({ dir: repo, base: "HEAD" }).findings.map((f) => `${f.rule} ${f.message}`), [
    "POL003 matches no finding against this base; remove it once no branch still needs it",
  ]);
});

test("Reports drop bidi controls and line separators, and a Markdown cell cannot mention or emphasise", () => {
  const hostile = "safe\u202e\u2066gnp.exe\u2069\u200e\u200f\u061c\u2028next\u2029 @octocat *bold* _it_ ~~gone~~";
  const report: Report = { status: "review", ratchet: false, base: hostile, findings: [
    { severity: "review", rule: "STATIC001", target: hostile, message: hostile, suppressed: { reason: hostile, expires: "2030-01-01" } },
    { severity: "block", rule: "BUILD001", target: "env:NEXT_PUBLIC_db_password", message: "plain" },
  ] };
  const visible = "safegnp.exe next  @octocat *bold* _it_ ~~gone~~";
  const text = formatReport(report, "text");
  assert.doesNotMatch(text, /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/);
  assert.equal(text.split(visible).length, 5, "base, target, message and reason, each on its own line");
  assert.equal(text.split("\n").length, 6);

  const md = formatReport(report, "markdown");
  assert.doesNotMatch(md, /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]|@octocat|\*bold\*|_it_|~~/);
  assert.equal(md.split("safegnp.exe next  &#64;&#8203;octocat &#42;bold&#42; &#95;it&#95; &#126;&#126;gone&#126;&#126;").length, 5);
  assert.equal(md.split("\n").length, 9);
  // What rimlatch itself writes still renders: the suppression note is emphasised and an inert target is a code span.
  assert.match(md, / _\(suppressed until 2030-01-01: safe[^|]*\)_ \|\n/);
  assert.match(md, /\| block \| `BUILD001` \| `env:NEXT_PUBLIC_db_password` \| plain \|\n/);
});

test("Git and plain directories skip build directories at the repo root and framework roots only, and refuse symlinked directories", (t) => {
  const built = ["NEXT_PUBLIC", "BUILT", "PASSWORD"].join("_");
  const source = ["NEXT_PUBLIC", "SOURCE", "PASSWORD"].join("_");
  const files = {
    ...next,
    // Was enough to make `app/api/dist/` vanish, route and all.
    "app/api/package.json": {},
    "app/api/dist/route.ts": route,
    "packages/lib/package.json": {},
    "packages/lib/dist/code.ts": source,
    // The repo root and a framework root keep skipping their own build output.
    "dist/app/api/build/route.ts": route,
    "packages/worker/wrangler.toml": 'name = "worker"\nworkers_dev = false\npreview_urls = false\n',
    "packages/worker/dist/code.ts": built,
    "packages/worker/node_modules/dep/index.ts": built,
  };
  const plain = tempDir(t);
  // A plain directory has no ignore rules, so dependencies are skipped at any depth, not only beside a framework config.
  write(plain, { ...files, "packages/lib/node_modules/dep/index.ts": built });
  const repo = makeRepo(files);
  t.after(() => rmSync(repo, { recursive: true }));
  for (const dir of [plain, repo]) {
    const surface = extract(dir, STARTER_POLICY).lock;
    assert.deepEqual(surface.entries.map((e) => e.target), ["/api/dist"]);
    assert.deepEqual(surface.publicEnvKeys, [source]);
    symlinkSync(join(dir, "app/api/dist"), join(dir, "app/api/hidden"));
    assert.throws(() => openRepo(dir), /symlinked directory/);
    rmSync(join(dir, "app/api/hidden"));
    assert.ok(openRepo(dir).has("app/api/dist/route.ts"));
  }
  // A tracked config deleted from the working tree is still in the git listing, and roots nothing: its `dist/` is read again.
  for (const dir of [plain, repo]) {
    rmSync(join(dir, "packages/worker/wrangler.toml"));
    assert.deepEqual(extract(dir, STARTER_POLICY).lock.publicEnvKeys, [built, source]);
  }
  rmSync(join(repo, "app/api/dist"), { recursive: true });
  symlinkSync(tempDir(t), join(repo, "app/api/dist"));
  assert.throws(() => openRepo(repo), ConfigError);
});

for (const tracked of [false, true]) {
  const mode = tracked ? "git" : "plain directory";
  const skill = ".agents/skills/verify";
  const alias = ".claude/skills/verify";

  test(`${mode}: snapshot and check skip a local skill alias without changing the lock`, (t) => {
    const dir = tempDir(t);
    if (tracked) git(dir, "init", "-q");
    write(dir, {
      [policy]: POLICY,
      [`${skill}/SKILL.md`]: "Verify",
      [`${skill}/scripts/verify_driver.mjs`]: "export const verify = () => true",
      [`${skill}/scripts/browser.ts`]: "export const port: number = 9222",
      [`${skill}/evals.json`]: "[]",
      ".gitignore": "node_modules/\n",
      [`${skill}/node_modules/example/index.js`]: "export default {}",
      "wrangler.toml": 'workers_dev = false\npreview_urls = false\n[assets]\ndirectory = "."',
      "pages/wrangler.toml": 'pages_build_output_dir = "../.claude/skills"',
    });
    const before = extract(dir, STARTER_POLICY).lock;
    mkdirSync(join(dir, ".claude/skills"), { recursive: true });
    symlinkSync(`../../${skill}`, join(dir, alias));
    if (tracked) {
      git(dir, "add", "-A");
      assert.match(git(dir, "ls-files", "-s", alias), /^120000 /);
    }
    assert.deepEqual(extract(dir, STARTER_POLICY).lock, before);
    const repo = openRepo(dir);
    for (const file of ["SKILL.md", "scripts/verify_driver.mjs", "scripts/browser.ts", "evals.json"]) {
      assert.ok(repo.has(`${skill}/${file}`));
      assert.ok(!repo.has(`${alias}/${file}`));
    }
    for (const command of ["snapshot", "check"]) {
      const run = rimlatch(dir, command);
      assert.equal(run.status, 0, run.stderr || run.stdout);
    }
    for (const file of [".claude/package.json", ".claude/next.config.ts", ".claude/skills/astro.config.mjs", ".claude/skills/package.json"]) {
      write(dir, { [file]: "{}" });
      assert.throws(() => openRepo(dir), {
        constructor: ConfigError,
        message: /\.claude\/skills\/verify: refusing a symlinked directory under a project rooted by \.claude\//,
      }, file);
      rmSync(join(dir, file));
    }
    for (const config of [`main = "../${alias}/scripts/verify_driver.mjs"`, `[env.prod]\nmain = "../${alias}"`]) {
      write(dir, { "service/wrangler.toml": config });
      assert.throws(() => extract(dir, STARTER_POLICY), {
        constructor: ConfigError,
        message: /service\/wrangler\.toml: refusing main through symlinked directory \.claude\/skills\/verify/,
      }, config);
    }
    assert.equal(rimlatch(dir, "check").status, 2);
  });

  test(`${mode}: refuse surface and escaping links but skip dangling non-surface links`, (t) => {
    const dir = tempDir(t);
    if (tracked) git(dir, "init", "-q");
    write(dir, { [`${skill}/SKILL.md`]: "Verify" });
    mkdirSync(join(dir, "docs"));
    symlinkSync("../build/docs", join(dir, "docs/latest"));
    assert.ok(!openRepo(dir).has("docs/latest"));
    symlinkSync("../build/index.ts", join(dir, "docs/index.ts"));
    assert.throws(() => openRepo(dir), /refusing to read a symlinked source file/);
    rmSync(join(dir, "docs/index.ts"));
    for (const path of ["app/api/link", "src", "functions/api", "public/.well-known", "public/.claude/skills/verify", ".other/link"]) {
      mkdirSync(join(dir, path, ".."), { recursive: true });
      symlinkSync(join(dir, skill), join(dir, path));
      assert.throws(() => openRepo(dir), ConfigError, path);
      rmSync(join(dir, path));
    }
    mkdirSync(join(dir, ".claude/skills"), { recursive: true });
    for (const target of [tempDir(t), join(dir, skill), "verify"]) {
      symlinkSync(target, join(dir, alias));
      assert.throws(() => openRepo(dir), ConfigError, target);
      rmSync(join(dir, alias));
    }
    symlinkSync(`../../${skill}`, join(dir, alias));
    if (tracked) git(dir, "add", "-A");
    symlinkSync(tempDir(t), join(dir, skill, "hidden"));
    assert.throws(() => openRepo(dir), ConfigError);
    rmSync(join(dir, skill), { recursive: true });
    symlinkSync(tempDir(t), join(dir, skill));
    assert.equal(rimlatch(dir, "snapshot").status, 2);
  });
}

test("A Next.js proxy guards only under the export its file name runs, only beside app/, and only when it is the one proxy there", (t) => {
  const guard = (declaration: string): string => `export ${declaration}(req) {\n  await requireUser(req);\n}\nexport const config = { matcher: ["/api/:path*"] };\n`;
  const surface = (files: Files): { guards: string[]; proxies: string[] } => {
    const dir = tempDir(t);
    write(dir, { ...next, ...files });
    const head = extract(dir, parsePolicy(JSON.stringify(POLICY))).lock;
    return { guards: head.entries.flatMap((e) => e.guards.map((g) => g.symbol)), proxies: head.proxies.map((p) => p.file).sort() };
  };
  const rootApp = { "app/api/admin/route.ts": route };
  const srcApp = { "src/app/api/admin/route.ts": route };

  for (const [file, declaration] of [["proxy.ts", "async function proxy"], ["middleware.ts", "async function middleware"], ["proxy.ts", "default async function handler"], ["middleware.js", "default async function handler"], ["proxy.tsx", "async function proxy"], ["middleware.jsx", "async function middleware"]]) {
    assert.deepEqual(surface({ ...rootApp, [file]: guard(declaration) }), { guards: [`proxy:${file}`], proxies: [file] }, file + declaration);
  }
  assert.deepEqual(surface({ ...srcApp, "src/proxy.ts": guard("async function proxy") }), { guards: ["proxy:src/proxy.ts"], proxies: ["src/proxy.ts"] });
  // With no `app/`, `pages/` decides the level: the proxy belongs beside it, at the root or in `src/`.
  const both = { "proxy.ts": guard("async function proxy"), "src/proxy.ts": guard("async function proxy") };
  assert.deepEqual(surface({ "pages/index.tsx": "", ...both }).proxies, ["proxy.ts"]);
  assert.deepEqual(surface({ "src/pages/index.tsx": "", ...both }).proxies, ["src/proxy.ts"]);

  // Next.js never runs these: the wrong export for the file is recorded and guards nothing, the wrong level is no proxy.
  assert.deepEqual(surface({ ...rootApp, "proxy.ts": guard("async function middleware") }), { guards: [], proxies: ["proxy.ts"] });
  assert.deepEqual(surface({ ...rootApp, "middleware.ts": guard("async function proxy") }), { guards: [], proxies: ["middleware.ts"] });
  assert.deepEqual(surface({ ...rootApp, "src/proxy.ts": guard("async function proxy") }), { guards: [], proxies: [] });
  assert.deepEqual(surface({ ...srcApp, "proxy.ts": guard("async function proxy") }), { guards: [], proxies: [] });
  // `.mjs` is not one of the default `pageExtensions`, so Next.js never looks for it.
  assert.deepEqual(surface({ ...rootApp, "proxy.mjs": guard("async function proxy") }), { guards: [], proxies: [] });
  // Next.js runs one proxy. Two files competing at its level are both recorded, and neither is credited.
  assert.deepEqual(surface({ ...rootApp, "proxy.ts": guard("async function proxy"), "middleware.ts": guard("async function middleware") }), { guards: [], proxies: ["middleware.ts", "proxy.ts"] });
  assert.deepEqual(surface({ ...rootApp, "proxy.ts": guard("async function proxy"), "proxy.js": guard("async function proxy") }), { guards: [], proxies: ["proxy.js", "proxy.ts"] });

  const dir = makeRepo({ ...next, [policy]: POLICY, ...rootApp, "proxy.ts": guard("async function proxy") });
  t.after(() => rmSync(dir, { recursive: true }));
  const losing: Files[] = [
    { "proxy.ts": null, "src/proxy.ts": guard("async function proxy") },
    { "src/proxy.ts": null, "proxy.ts": guard("async function middleware") },
    { "proxy.ts": guard("async function proxy"), "middleware.ts": guard("async function middleware") },
  ];
  for (const change of losing) {
    const lost = checkChange(dir, change);
    assert.equal(lost.status, 1, lost.stdout);
    assert.match(lost.stdout, /AUTH001\s+GET \/api\/admin\n\s+lost guard proxy:proxy\.ts/);
  }
  const kept = checkChange(dir, { "middleware.ts": null, "proxy.ts": guard("default async function handler") });
  assert.equal(kept.status, 0, kept.stdout);
});

test("A wrangler main without its extension is the tracked source it names; one that names no tracked code is no entry", (t) => {
  const worker = (body: string): string => `export default {\n  async fetch(request, env) {\n${body}    return new Response("saved");\n  },\n};\n`;
  const toml = (main: string): string => `name = "api"\nmain = ${JSON.stringify(main)}\nworkers_dev = false\npreview_urls = false\n`;
  const targets = (main: string, files: Files = {}): string[] => {
    const dir = tempDir(t);
    write(dir, { "wrangler.toml": toml(main), "src/index.ts": worker(""), "README.md": "# api\n", ...files });
    const head = extract(dir, STARTER_POLICY).lock;
    assert.equal(head.workers.length, 1, "the config is in the lock either way");
    return head.entries.map((e) => `${e.method} ${e.target}`);
  };
  for (const main of ["src/index.ts", "src/index", "./src/index", "src", "src/"]) assert.deepEqual(targets(main), ["ALL worker:src/index.ts"], main);
  assert.deepEqual(targets("src/index", { "src/index.js": worker("") }), ["ALL worker:src/index.ts"], "one fixed order when two files answer");
  assert.deepEqual(targets("src/index", { "src/index.tsx": worker("") }), ["ALL worker:src/index.tsx"], "esbuild tries .tsx before .ts");
  assert.deepEqual(targets("src/api", { "src/api/index.js": worker("") }), ["ALL worker:src/api/index.js"]);
  // esbuild tries no `.mjs` for a path without its extension; spelt out, the file is read.
  assert.deepEqual(targets("src/api", { "src/api/index.mjs": worker("") }), []);
  assert.deepEqual(targets("src/api/index.mjs", { "src/api/index.mjs": worker("") }), ["ALL worker:src/api/index.mjs"]);
  // An absolute `main` is not the repo file of the same path.
  for (const main of ["dist/worker.js", "src/missing", "../outside.ts", "/etc/hosts", "/src/index.ts", "/src/index", "/src", "README.md", "README", ""]) assert.deepEqual(targets(main), [], main);

  // The Worker this hid is ratcheted like any other.
  const dir = makeRepo({ [policy]: POLICY, "wrangler.toml": toml("src/index") });
  t.after(() => rmSync(dir, { recursive: true }));
  const open = checkChange(dir, { "src/index.ts": worker("") });
  assert.equal(open.status, 1, open.stdout);
  assert.match(open.stdout, /EDGE001\s+ALL worker:src\/index\.ts\n\s+new public write entry has no abuse control/);
  const limited = checkChange(dir, { "src/index.ts": worker("    await rateLimit(request);\n") });
  assert.equal(limited.status, 0, limited.stdout);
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

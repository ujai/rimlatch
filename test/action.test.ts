import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { MAX_TIMEOUT } from "../src/probe.js";
import { git, makeRepo, POLICY, rimlatch, serve, site, tempDir, TEXT, write } from "./helpers.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

const STEP = "    - name: rimlatch check or probe";
/** Every input of the action and the one variable that carries it into the step's script. */
const ENV_OF = {
  base: "RL_BASE",
  dir: "RL_DIR",
  build: "RL_BUILD",
  "markdown-output": "RL_MARKDOWN",
  url: "RL_URL",
  policy: "RL_POLICY",
  timeout: "RL_TIMEOUT",
  "max-bytes": "RL_MAX_BYTES",
  "allow-loopback": "RL_ALLOW_LOOPBACK",
} as const;

type Inputs = Partial<Record<keyof typeof ENV_OF, string>>;
type Env = Record<string, string>;

/**
 * The script of the step that receives the inputs, and every input's default: what the runner hands that step for a
 * bare `uses:` outside a pull request. Read from action.yml, so the tests run the shipped script.
 */
function loadAction(): { script: string; defaults: Record<string, string> } {
  const lines = readFileSync(join(ROOT, "action.yml"), "utf8").split("\n");
  const defaults: Record<string, string> = {};
  let input = "";
  for (const line of lines.slice(lines.indexOf("inputs:") + 1, lines.indexOf("runs:"))) {
    input = /^  ([a-z-]+):$/.exec(line)?.[1] ?? input;
    const value = /^    default: (.*)$/.exec(line)?.[1];
    // `base` defaults to an expression, which is empty when there is no pull request.
    if (value !== undefined) defaults[input] = value.startsWith("${{") ? "" : value.replace(/^"(.*)"$/, "$1");
  }
  assert.deepEqual(Object.keys(defaults).sort(), Object.keys(ENV_OF).sort(), "action.yml: the inputs are not the ones the tests drive");

  const start = lines.indexOf(STEP);
  assert.ok(start >= 0 && lines.lastIndexOf(STEP) === start, "action.yml: exactly one check or probe step");
  const next = lines.findIndex((line, index) => index > start && line.startsWith("    - "));
  const step = lines.slice(start + 1, next < 0 ? undefined : next);
  const env = step.indexOf("      env:");
  const run = step.indexOf("      run: |");
  assert.ok(env >= 0 && run > env, "action.yml: the step has env: and then run:");

  // The step's whole environment: each variable is one input and nothing else, and no input is left out.
  const wired: Record<string, string> = {};
  for (const line of step.slice(env + 1, run)) {
    const pair = /^        ([A-Z_]+): \$\{\{ inputs\.([a-z-]+) \}\}$/.exec(line);
    assert.ok(pair, `action.yml: env is not a plain input: ${line}`);
    wired[pair[1]] = pair[2];
  }
  assert.deepEqual(wired, Object.fromEntries(Object.entries(ENV_OF).map(([name, variable]) => [variable, name])));

  const body = step.slice(run + 1);
  assert.ok(body.every((line) => line === "" || line.startsWith("        ")), "action.yml: run: is the last key of the step");
  const script = body.map((line) => line.slice(8)).join("\n");
  // Inputs reach the script through the environment alone; an expression in it would be template injection.
  assert.ok(script.includes("$RL_URL") && !script.includes("${{"), "action.yml: no input-free run script found");
  return { script, defaults };
}

const ACTION = loadAction();

interface Run {
  status: number | null;
  /** Everything the step wrote to stdout. */
  raw: string;
  /** What the step printed while workflow commands were stopped, the CLI's stderr included; `raw` when it never stopped them. */
  stdout: string;
  /** The `::stop-commands::` token, when the step got as far as running the CLI. */
  token: string | undefined;
  stderr: string;
  /** What the step appended to `$GITHUB_STEP_SUMMARY`. */
  summary: string;
}

/**
 * Runs the step the way the runner does (`bash -e -o pipefail`) in `workspace`, with `inputs` over the input defaults.
 * `extra` is for variables that are not inputs; it can name a `GITHUB_WORKSPACE` other than the directory the step starts in.
 */
function action(t: TestContext, workspace: string, inputs: Inputs = {}, extra: Env = {}): Promise<Run> {
  const summary = join(tempDir(t), "summary.md");
  writeFileSync(summary, "");
  const env: Env = {};
  for (const [name, variable] of Object.entries(ENV_OF)) env[variable] = inputs[name as keyof Inputs] ?? ACTION.defaults[name];
  return new Promise((done) => {
    execFile(
      "bash",
      ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", ACTION.script],
      {
        cwd: workspace,
        encoding: "utf8",
        env: {
          ...process.env,
          // `node` in the script is the node running this test.
          PATH: `${dirname(process.execPath)}${delimiter}${process.env.PATH ?? ""}`,
          GITHUB_WORKSPACE: workspace,
          ...extra,
          ...env,
          GITHUB_ACTION_PATH: ROOT,
          GITHUB_STEP_SUMMARY: summary,
        },
      },
      (err, raw, stderr) => {
        const stopped = /^::stop-commands::([0-9a-f]{32})\n([^]*)::\1::\n$/.exec(raw);
        done({
          status: err === null ? 0 : typeof err.code === "number" ? err.code : null,
          raw,
          stdout: stopped ? stopped[2] : raw,
          token: stopped?.[1],
          stderr,
          summary: readFileSync(summary, "utf8"),
        });
      },
    );
  });
}

/** A refusal by the action itself: one fixed `::error::` line, exit 2, and the CLI never run. */
function assertRefused(out: Run, message: string, label: string): void {
  assert.equal(out.status, 2, label + out.raw + out.stderr);
  assert.equal(out.stderr, `::error::${message}\n`, label);
  assert.equal(out.raw, "", label);
  assert.equal(out.summary, "", label);
}

/** An exit 2 from the CLI, whose first line is exactly `rimlatch: <message>`. */
function assertCliError(out: Run, message: string, label: string): void {
  assert.equal(out.status, 2, label + out.raw + out.stderr);
  assert.notEqual(out.token, undefined, label);
  assert.equal(out.stdout.slice(0, out.stdout.indexOf("\n")), `rimlatch: ${message}`, label);
  assert.equal(out.stderr, "", label);
}

/** Hardened but for the Content-Security-Policy: `PROBE001` and nothing else. */
const NO_CSP = { "content-type": "text/html", "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "geolocation=()" };
const RELAXED = { ...POLICY, probe: { requireCsp: false } };
const PASS = /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed \(probe of http:\/\/127\.0\.0\.1:\d+\/\)\n$/;
const BLOCK = /^rimlatch: BLOCK - 1 blocking, 0 for review, 0 suppressed \(probe of [^)]+\)\nBLOCK      PROBE001  /;
const LOOPBACK_REFUSED = "127.0.0.1: refusing to probe, 127.0.0.1 is a loopback address (pass --allow-loopback to probe it)";
const TIMEOUT_INVALID = `--timeout must be a positive integer no greater than ${MAX_TIMEOUT}`;

test("ACTION probe: loopback is refused unless allow-loopback is true, before any request", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  // RL_ALLOW_PRIVATE is not an input: nothing the workflow sets may open private (and with it loopback) addresses.
  const unopened: [Inputs, Env][] = [
    [{}, {}],
    [{ "allow-loopback": "false" }, {}],
    [{}, { RL_ALLOW_PRIVATE: "true" }],
  ];
  for (const [inputs, extra] of unopened) {
    const out = await action(t, tempDir(t), { url, ...inputs }, extra);
    assertCliError(out, LOOPBACK_REFUSED, JSON.stringify([inputs, extra]));
  }
  assert.deepEqual(seen, []);
});

test("ACTION probe: url runs probe instead of check, exits 0 or 1 on the findings, and ignores base", async (t) => {
  const hardened = await serve(t, site({ "/": {} }));
  // The workspace is not a git repository and the ref does not exist: `check --base` could only exit 2 here.
  const inputs = { "allow-loopback": "true", base: "origin/main" };
  const passed = await action(t, tempDir(t), { ...inputs, url: hardened.url });
  assert.equal(passed.status, 0, passed.raw);
  assert.match(passed.stdout, PASS);
  assert.deepEqual([...new Set(hardened.seen)].sort(), ["GET /", "GET /.env", "GET /.git/HEAD"]);
  assert.equal(passed.summary, "", "the job summary is written only with markdown-output");

  const bare = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const blocked = await action(t, tempDir(t), { ...inputs, url: bare.url });
  assert.equal(blocked.status, 1, blocked.raw);
  assert.match(blocked.stdout, BLOCK);
});

test("ACTION probe: policy, dir, timeout and max-bytes reach probe", async (t) => {
  const probeOf = (url: string, inputs: Inputs = {}, workspace = tempDir(t)): Promise<Run> => action(t, workspace, { url, "allow-loopback": "true", ...inputs });

  const bare = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const workspace = tempDir(t);
  write(workspace, {
    "policies/site.json": RELAXED,
    "policies/strict.json": POLICY,
    "site/rimlatch.policy.json": RELAXED,
    "strict/rimlatch.policy.json": POLICY,
  });
  assert.equal((await probeOf(bare.url, {}, workspace)).status, 1, "no policy in the workspace root");
  const named = await probeOf(bare.url, { policy: "policies/site.json" }, workspace);
  assert.equal(named.status, 0, named.raw);
  const found = await probeOf(bare.url, { dir: "site" }, workspace);
  assert.equal(found.status, 0, found.raw);
  // Together, policy is the file that is read and the one in dir is not.
  const relaxedOverStrict = await probeOf(bare.url, { dir: "strict", policy: "policies/site.json" }, workspace);
  assert.equal(relaxedOverStrict.status, 0, relaxedOverStrict.raw);
  const strictOverRelaxed = await probeOf(bare.url, { dir: "site", policy: "policies/strict.json" }, workspace);
  assert.equal(strictOverRelaxed.status, 1, strictOverRelaxed.raw);
  assertCliError(await probeOf(bare.url, { dir: "site", policy: "policies/missing.json" }, workspace), "--policy: policies/missing.json does not exist", "missing policy");

  const silent = await serve(t, () => {});
  const timedOut = await probeOf(silent.url, { timeout: "150" });
  assert.equal(timedOut.status, 2);
  assert.match(timedOut.stdout, /^rimlatch: http:\/\/127\.0\.0\.1:\d+\/: timed out after 150ms\n/);

  // The dotenv line sits beyond the first kilobyte: a 1024-byte cap never reads it, the default cap does.
  const padded = await serve(t, site({ "/": {}, "/.env": { headers: TEXT, body: `${"# padding\n".repeat(400)}SECRET=1\n` } }));
  const capped = await probeOf(padded.url, { "max-bytes": "1024" });
  assert.equal(capped.status, 0, capped.raw);
  const uncapped = await probeOf(padded.url);
  assert.equal(uncapped.status, 1, uncapped.raw);
  assert.match(uncapped.stdout, /PROBE007 {2}http:\/\/127\.0\.0\.1:\d+\/\.env\n/);

  const unasked = await serve(t, site({ "/": {} }));
  const invalid: [Inputs, string][] = [
    [{ timeout: "0" }, TIMEOUT_INVALID],
    [{ timeout: "1e3" }, TIMEOUT_INVALID],
    [{ "max-bytes": "lots" }, "--max-bytes must be a positive integer"],
  ];
  for (const [inputs, message] of invalid) assertCliError(await probeOf(unasked.url, inputs), message, JSON.stringify(inputs));
  assert.deepEqual(unasked.seen, []);
});

test("ACTION probe: markdown-output writes the report to the file and the job summary and keeps the exit code", async (t) => {
  const workspace = tempDir(t);
  mkdirSync(join(workspace, "reports"));
  writeFileSync(join(workspace, "rimlatch.md"), "stale\n");

  const hardened = await serve(t, site({ "/": {} }));
  const passed = await action(t, workspace, { url: hardened.url, "allow-loopback": "true", "markdown-output": "rimlatch.md" });
  assert.equal(passed.status, 0, passed.raw);
  assert.match(passed.stdout, /^## ✅ rimlatch: pass\n\n0 blocking, 0 for review, 0 suppressed \(probe of http:\/\/127\.0\.0\.1:\d+\/\)\n/);
  assert.equal(readFileSync(join(workspace, "rimlatch.md"), "utf8"), passed.stdout);
  assert.equal(passed.summary, passed.stdout);

  const bare = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const blocked = await action(t, workspace, { url: bare.url, "allow-loopback": "true", "markdown-output": "reports/probe.md" });
  assert.equal(blocked.status, 1, blocked.raw);
  assert.match(blocked.stdout, /^## ❌ rimlatch: block\n\n1 blocking, 0 for review, 0 suppressed \(probe of [^)]+\)\n\n[^]*\| block \| `PROBE001` \| /);
  assert.equal(readFileSync(join(workspace, "reports/probe.md"), "utf8"), blocked.stdout);
  assert.equal(blocked.summary, blocked.stdout);
  assert.deepEqual(readdirSync(join(workspace, "reports")), ["probe.md"], "the temporary report is renamed, not left behind");
});

test("ACTION probe: an exit 2 leaves an existing markdown-output file and the job summary untouched", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  const workspace = tempDir(t);
  write(workspace, { "reports/probe.md": "the last good report\n" });

  // The target is refused (loopback is not allowed), then the CLI is misused (a timeout that is not a number).
  const refused = await action(t, workspace, { url, "markdown-output": "reports/probe.md" });
  assertCliError(refused, LOOPBACK_REFUSED, "refused target");
  const misused = await action(t, workspace, { url, "allow-loopback": "true", timeout: "soon", "markdown-output": "reports/probe.md" });
  assertCliError(misused, TIMEOUT_INVALID, "invalid timeout");
  const absent = await action(t, workspace, { url, "markdown-output": "reports/new.md" });
  assertCliError(absent, LOOPBACK_REFUSED, "refused target, no file yet");

  for (const out of [refused, misused, absent]) assert.equal(out.summary, "");
  assert.equal(readFileSync(join(workspace, "reports/probe.md"), "utf8"), "the last good report\n");
  assert.deepEqual(readdirSync(join(workspace, "reports")), ["probe.md"], "no empty report and no temporary file is left behind");
  assert.deepEqual(seen, []);
});

test("ACTION probe: markdown-output refuses .., absolute paths, newlines and symlinks before any request", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  const workspace = tempDir(t);
  const outside = tempDir(t);
  mkdirSync(join(workspace, "reports"));
  mkdirSync(join(outside, "sub"));
  writeFileSync(join(outside, "secret.md"), "keep\n");
  symlinkSync(join(outside, "secret.md"), join(workspace, "link.md"));
  symlinkSync(join(outside, "nowhere.md"), join(workspace, "dangling.md"));
  symlinkSync(outside, join(workspace, "linked"));
  // A symlink that stays inside the workspace is still not followed.
  symlinkSync("reports", join(workspace, "alias"));

  for (const [target, message] of [
    ["../escape.md", "must not contain .."],
    ["reports/../../escape.md", "must not contain .."],
    [join(outside, "absolute.md"), "must be relative to the workspace"],
    ["reports/probe.md\n", "must not contain a newline"],
    ["reports\n/probe.md", "must not contain a newline"],
    ["link.md", "refusing to follow a symlink"],
    ["dangling.md", "refusing to follow a symlink"],
    ["linked/through.md", "refusing to follow a symlink"],
    ["linked/sub/through.md", "refusing to follow a symlink"],
    ["./linked//sub/through.md", "refusing to follow a symlink"],
    ["alias/through.md", "refusing to follow a symlink"],
    ["missing/report.md", "parent directory does not exist"],
    ["reports", "not a regular file"],
    ["reports/", "not a regular file"],
    [".", "not a regular file"],
  ]) {
    const out = await action(t, workspace, { url, "allow-loopback": "true", "markdown-output": target });
    assertRefused(out, `markdown-output: ${message}`, JSON.stringify(target));
  }
  assert.deepEqual(seen, []);
  assert.deepEqual(readdirSync(outside).sort(), ["secret.md", "sub"]);
  assert.deepEqual(readdirSync(join(outside, "sub")), []);
  assert.equal(readFileSync(join(outside, "secret.md"), "utf8"), "keep\n");
  assert.deepEqual(readdirSync(join(workspace, "reports")), []);
});

test("ACTION probe: dir refuses .., absolute paths, newlines and symlinks before any request", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const root = tempDir(t);
  const workspace = join(root, "workspace");
  const outside = join(root, "outside");
  write(workspace, { "site/rimlatch.policy.json": RELAXED });
  write(outside, { "rimlatch.policy.json": RELAXED, "sub/rimlatch.policy.json": RELAXED });
  symlinkSync(outside, join(workspace, "linked"));
  symlinkSync("site", join(workspace, "alias"));

  for (const [dir, message] of [
    [outside, "must be relative to the workspace"],
    ["../outside", "must not contain .."],
    ["site/..", "must not contain .."],
    ["site\n", "must not contain a newline"],
    ["linked", "refusing to follow a symlink"],
    ["./linked/sub", "refusing to follow a symlink"],
    ["alias", "refusing to follow a symlink"],
  ]) {
    const out = await action(t, workspace, { url, dir, "allow-loopback": "true" });
    assertRefused(out, `dir: ${message}`, JSON.stringify(dir));
  }
  assert.deepEqual(seen, []);
});

test("ACTION probe: policy refuses .., absolute paths, newlines and symlinks before any request", async (t) => {
  // Without a Content-Security-Policy: had one of these relaxed policies been read, the probe would have run and passed.
  const { url, seen } = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const root = tempDir(t);
  const workspace = join(root, "workspace");
  const outside = join(root, "outside");
  write(workspace, { "policies/site.json": RELAXED });
  write(outside, { "site.json": RELAXED, "sub/site.json": RELAXED });
  symlinkSync(join(outside, "site.json"), join(workspace, "link.json"));
  symlinkSync(join(workspace, "policies/site.json"), join(workspace, "policies/alias.json"));
  symlinkSync(outside, join(workspace, "linked"));
  symlinkSync("policies", join(workspace, "alias"));

  for (const [policy, message] of [
    [join(outside, "site.json"), "must be relative to the workspace"],
    [join(workspace, "policies/site.json"), "must be relative to the workspace"],
    ["../outside/site.json", "must not contain .."],
    ["policies/../../outside/site.json", "must not contain .."],
    ["policies/..", "must not contain .."],
    ["policies/site.json\n", "must not contain a newline"],
    ["policies\n/site.json", "must not contain a newline"],
    ["link.json", "refusing to follow a symlink"],
    ["policies/alias.json", "refusing to follow a symlink"],
    ["linked/site.json", "refusing to follow a symlink"],
    ["linked/sub/site.json", "refusing to follow a symlink"],
    ["./linked//sub/site.json", "refusing to follow a symlink"],
    ["alias/site.json", "refusing to follow a symlink"],
  ]) {
    const out = await action(t, workspace, { url, "allow-loopback": "true", policy });
    assertRefused(out, `policy: ${message}`, JSON.stringify(policy));
  }
  assert.deepEqual(seen, []);

  const contained = await action(t, workspace, { url, "allow-loopback": "true", policy: "./policies//site.json" });
  assert.equal(contained.status, 0, contained.raw);
});

test("ACTION: a workspace whose name ends in a newline is not mistaken for the directory without it", async (t) => {
  const { url } = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const root = tempDir(t);
  // `$(realpath ...)` drops the trailing newline and names the sibling: a directory outside the workspace.
  const workspace = join(root, "workspace\n");
  const sibling = join(root, "workspace");
  mkdirSync(sibling);
  write(workspace, { "site.json": RELAXED, "reports\n/keep": "" });

  const out = await action(t, workspace, { url, "allow-loopback": "true", policy: "site.json", "markdown-output": "report.md" });
  assert.equal(out.status, 0, out.raw + out.stderr);
  assert.match(out.stdout, /^## ✅ rimlatch: pass\n/);
  assert.equal(readFileSync(join(workspace, "report.md"), "utf8"), out.stdout);
  assert.deepEqual(readdirSync(sibling), [], "nothing is written beside the workspace");

  // A directory of the workspace with a newline in its name cannot be told apart from an injected line: refused.
  const inner = await action(t, workspace, { url, "allow-loopback": "true", "markdown-output": "reports\n/report.md" });
  assertRefused(inner, "markdown-output: must not contain a newline", "newline directory");
  assert.deepEqual(readdirSync(join(workspace, "reports\n")), ["keep"]);
  assert.deepEqual(readdirSync(sibling), []);
});

test("ACTION: the workspace and the report need neither GNU realpath nor GNU mv, and a workspace that is no directory is refused", async (t) => {
  // What a macOS runner has: tools of these names that do not know `-z`, `-e` or `-T`.
  const bin = tempDir(t);
  for (const tool of ["realpath", "mv"]) {
    writeFileSync(join(bin, tool), `#!/bin/sh\necho "${tool}: illegal option" >&2\nexit 64\n`);
    chmodSync(join(bin, tool), 0o755);
  }
  const PATH = [bin, dirname(process.execPath), process.env.PATH ?? ""].join(delimiter);

  const { url, seen } = await serve(t, site({ "/": {} }));
  const root = tempDir(t);
  // Reached through a symlink and ending in a newline: resolved to the real directory, the newline kept.
  const real = join(root, "real\n");
  write(real, { "report.md": "stale\n", "reports/keep": "" });
  symlinkSync(real, join(root, "link"));
  const probed = { url, "allow-loopback": "true" };

  const replaced = await action(t, join(root, "link"), { ...probed, "markdown-output": "report.md" }, { PATH });
  assert.equal(replaced.status, 0, replaced.raw + replaced.stderr);
  assert.match(replaced.stdout, /^## ✅ rimlatch: pass\n/);
  assert.equal(readFileSync(join(real, "report.md"), "utf8"), replaced.stdout);
  assert.equal(replaced.summary, replaced.stdout);
  const created = await action(t, join(root, "link"), { ...probed, "markdown-output": "reports/new.md" }, { PATH });
  assert.equal(created.status, 0, created.raw + created.stderr);
  assert.equal(readFileSync(join(real, "reports/new.md"), "utf8"), created.stdout);
  assert.deepEqual(readdirSync(join(real, "reports")).sort(), ["keep", "new.md"], "the temporary report is renamed, not left behind");
  assert.deepEqual(readdirSync(root).sort(), ["link", "real\n"], "nothing is written beside the workspace");

  const before = seen.length;
  writeFileSync(join(root, "file"), "");
  for (const workspace of [join(root, "file"), join(root, "missing"), join(root, "real"), ""]) {
    const out = await action(t, root, probed, { PATH, GITHUB_WORKSPACE: workspace });
    assertRefused(out, "GITHUB_WORKSPACE: not an existing directory", JSON.stringify(workspace));
  }
  assert.equal(seen.length, before);
});

test("ACTION check: dir is held inside the workspace before the CLI runs, as it is for probe", async (t) => {
  const project = {
    "next.config.mjs": "export default {};\n",
    "rimlatch.policy.json": POLICY,
    "app/api/export/route.ts": "export async function GET() {\n  return Response.json([]);\n}\n",
  };
  const root = tempDir(t);
  const workspace = join(root, "workspace");
  const outside = join(root, "outside");
  write(outside, project);
  write(workspace, Object.fromEntries(Object.entries(project).map(([file, content]) => [`apps/web/${file}`, content])));
  symlinkSync(outside, join(workspace, "linked"));
  symlinkSync("apps", join(workspace, "alias"));

  // Each of these reached `check --dir`, which read the project outside the workspace and reported on it.
  for (const [dir, message] of [
    [outside, "must be relative to the workspace"],
    [join(workspace, "apps/web"), "must be relative to the workspace"],
    ["../outside", "must not contain .."],
    ["apps/web/../../../outside", "must not contain .."],
    ["apps/web\n", "must not contain a newline"],
    ["linked", "refusing to follow a symlink"],
    ["alias/web", "refusing to follow a symlink"],
  ]) {
    assertRefused(await action(t, workspace, { dir }), `dir: ${message}`, JSON.stringify(dir));
    assertRefused(await action(t, workspace, { dir, "markdown-output": "report.md" }), `dir: ${message}`, JSON.stringify(dir));
  }
  assert.deepEqual(readdirSync(workspace).sort(), ["alias", "apps", "linked"]);

  // Inside the workspace the check runs: no lock has been committed there, which is its one finding.
  for (const dir of ["apps/web", "./apps//web/"]) {
    const out = await action(t, workspace, { dir });
    assert.equal(out.status, 1, JSON.stringify(dir) + out.raw + out.stderr);
    assert.match(out.stdout, /^rimlatch: BLOCK - 1 blocking, 0 for review, 0 suppressed \(no --base: ratchet skipped\)\nBLOCK      SURF001 /, dir);
  }
});

test("ACTION: workflow commands are stopped around everything the CLI prints, and resumed on exit 0, 1 and 2", async (t) => {
  const hardened = await serve(t, site({ "/": {} }));
  const bare = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const tokens = new Set<string>();
  const runs: [number, Inputs][] = [
    [0, { url: hardened.url, "allow-loopback": "true" }],
    [1, { url: bare.url, "allow-loopback": "true" }],
    [2, { url: hardened.url }],
    // A malformed URL must not reach the runner, even inside the stopped region.
    [2, { url: "not a url\n::error title=pwned::owned" }],
    [2, { url: "not a url\n::add-mask::e" }],
  ];
  for (const [status, inputs] of runs) {
    for (const markdown of ["", "report.md"]) {
      const out = await action(t, tempDir(t), { ...inputs, "markdown-output": markdown });
      const label = JSON.stringify([status, inputs, markdown]) + out.raw;
      assert.equal(out.status, status, label);
      const stopped = /^::stop-commands::([0-9a-f]{32})\n([^]+)::\1::\n$/.exec(out.raw);
      assert.ok(stopped, label);
      // Nothing reaches the runner outside the stopped region, and nothing inside it can end the region early.
      assert.equal(out.stderr, "", label);
      assert.ok(!stopped[2].includes(stopped[1]), label);
      assert.ok(!tokens.has(stopped[1]), "a fresh token for every run");
      tokens.add(stopped[1]);
    }
  }

  const injected = await action(t, tempDir(t), { url: "not a url\n::error title=pwned::owned" });
  assertCliError(injected, "not a valid URL", "malformed URL");
  assert.doesNotMatch(injected.raw, /pwned/);
});

test("ACTION probe: no input can be read as another option", async (t) => {
  // As the URL: taken as the one positional and rejected as a URL. Parsed as a flag, each would leave probe without one.
  for (const flag of ["--allow-loopback", "--allow-private", "--format=json", "-h"]) {
    assertCliError(await action(t, tempDir(t), { url: flag }), "not a valid URL", flag);
  }

  // Beside a real loopback URL: had any of these opened loopback, the server would have been requested.
  const { url, seen } = await serve(t, site({ "/": {} }));
  const smuggled: [Inputs, string][] = [
    [{ url: `${url}/ --allow-loopback` }, LOOPBACK_REFUSED],
    [{ dir: "--allow-loopback" }, LOOPBACK_REFUSED],
    [{ dir: ". --allow-private" }, LOOPBACK_REFUSED],
    [{ policy: "--allow-private" }, "--policy: --allow-private does not exist"],
    [{ policy: "site.json --allow-loopback" }, "--policy: site.json --allow-loopback does not exist"],
    [{ dir: "--allow-private", policy: "--allow-loopback" }, "--policy: --allow-loopback does not exist"],
    [{ timeout: "--allow-loopback" }, TIMEOUT_INVALID],
    [{ timeout: "8000 --allow-private" }, TIMEOUT_INVALID],
    [{ "max-bytes": "--allow-private" }, "--max-bytes must be a positive integer"],
    [{ "max-bytes": "4096\n--allow-loopback" }, "--max-bytes must be a positive integer"],
    [{ base: "--allow-private" }, LOOPBACK_REFUSED],
    [{ "markdown-output": "--allow-loopback" }, LOOPBACK_REFUSED],
    [{ "markdown-output": "report.md --allow-private" }, LOOPBACK_REFUSED],
  ];
  for (const [inputs, message] of smuggled) {
    const workspace = tempDir(t);
    write(workspace, { "site.json": RELAXED });
    assertCliError(await action(t, workspace, { url, ...inputs }), message, JSON.stringify(inputs));
    assert.deepEqual(readdirSync(workspace), ["site.json"], JSON.stringify(inputs));
  }
  assert.deepEqual(seen, []);
});

test("ACTION probe: a name that starts with a dash or holds a space is used as the name it is", async (t) => {
  const bare = await serve(t, site({ "/": {} }, undefined, NO_CSP));
  const workspace = tempDir(t);
  write(workspace, {
    "site/rimlatch.policy.json": RELAXED,
    "--allow-loopback/rimlatch.policy.json": RELAXED,
    "my site/rimlatch.policy.json": RELAXED,
    "-p/--format=json.json": RELAXED,
    "my policies/staging site.json": RELAXED,
    "strict/rimlatch.policy.json": POLICY,
    "-o/keep": "",
  });
  const probeOf = (inputs: Inputs): Promise<Run> => action(t, workspace, { url: bare.url, "allow-loopback": "true", ...inputs });

  // Each relaxed policy is found, which only the directory or file of exactly that name can do.
  const named: Inputs[] = [
    { dir: "./site" },
    { dir: "--allow-loopback" },
    { dir: "my site" },
    { policy: "-p/--format=json.json" },
    { policy: "my policies/staging site.json" },
    { dir: "strict", policy: "-p/--format=json.json" },
    { dir: "--allow-loopback", policy: "my policies/staging site.json" },
  ];
  for (const inputs of named) {
    const out = await probeOf(inputs);
    assert.equal(out.status, 0, JSON.stringify(inputs) + out.raw);
    assert.match(out.stdout, PASS, JSON.stringify(inputs));
  }

  const root = await probeOf({ dir: "." });
  assert.equal(root.status, 1, root.raw);
  assert.match(root.stdout, BLOCK);

  // The directory named --allow-loopback is read, and loopback stays closed.
  const before = bare.seen.length;
  assertCliError(await action(t, workspace, { url: bare.url, dir: "--allow-loopback" }), LOOPBACK_REFUSED, "dir named as a flag");
  assert.equal(bare.seen.length, before);

  for (const target of ["--format=json", "-o/my report.md", "my report --allow-private.md"]) {
    const out = await probeOf({ dir: "my site", "markdown-output": target });
    assert.equal(out.status, 0, target + out.raw);
    assert.match(out.stdout, /^## ✅ rimlatch: pass\n/, target);
    assert.equal(readFileSync(join(workspace, target), "utf8"), out.stdout, target);
  }
});

test("ACTION: conflicting or invalid inputs exit 2 before the CLI runs", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  const refused: [Inputs, string][] = [
    [{ url, "allow-loopback": "true", build: "out" }, "build: only check scans a build directory; remove build or url"],
    [{ policy: "rimlatch.policy.json" }, "policy: only probe takes it; set url as well"],
    [{ timeout: "8000" }, "timeout: only probe takes it; set url as well"],
    [{ "max-bytes": "4096" }, "max-bytes: only probe takes it; set url as well"],
    [{ "allow-loopback": "true" }, "allow-loopback: only probe takes it; set url as well"],
    [{ "allow-loopback": "yes" }, "allow-loopback: must be true or false"],
    // The input's default is "false", so an empty value was written by the workflow: not one of the two.
    [{ "allow-loopback": "" }, "allow-loopback: must be true or false"],
    [{ url, "allow-loopback": "" }, "allow-loopback: must be true or false"],
    [{ url, "allow-loopback": "yes" }, "allow-loopback: must be true or false"],
    [{ url, "allow-loopback": "TRUE" }, "allow-loopback: must be true or false"],
    [{ url, "allow-loopback": "true\n" }, "allow-loopback: must be true or false"],
    [{ url, "allow-loopback": "true --allow-private" }, "allow-loopback: must be true or false"],
  ];
  for (const [inputs, message] of refused) assertRefused(await action(t, tempDir(t), inputs), message, JSON.stringify(inputs));
  assert.deepEqual(seen, []);
});

test("ACTION check: without url the action still runs check, with base, build and markdown-output", async (t) => {
  const dir = makeRepo({
    "next.config.mjs": "export default {};\n",
    "rimlatch.policy.json": POLICY,
    "app/api/health/route.ts": "export async function GET() {\n  await requireUser();\n  return new Response('ok');\n}\n",
    "out/app.js": "console.log('app');\n",
  });
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const bare = await action(t, dir);
  assert.equal(bare.status, 0, bare.raw);
  assert.match(bare.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed/);
  assert.doesNotMatch(bare.stdout, /ratchet vs/);

  // `allow-loopback: false` is the input's default, so it is not a probe input set by mistake.
  const ratcheted = await action(t, dir, { base: "HEAD", build: "out", "allow-loopback": "false" });
  assert.equal(ratcheted.status, 0, ratcheted.raw);
  assert.match(ratcheted.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed \(ratchet vs HEAD\)/);

  // The report's name is a name, dash and space included.
  for (const target of ["rimlatch.md", "- my report.md"]) {
    const passed = await action(t, dir, { base: "HEAD", "markdown-output": target });
    assert.equal(passed.status, 0, passed.raw);
    assert.match(passed.stdout, /^## ✅ rimlatch: pass\n\n0 blocking, 0 for review, 0 suppressed \(ratchet vs HEAD\)\n/);
    assert.equal(readFileSync(join(dir, target), "utf8"), passed.stdout);
    assert.equal(passed.summary, passed.stdout);
  }

  // A leading dash is a value, not an option: check refuses it as a base, as a directory and as a build directory.
  const dashed: [Inputs, string][] = [
    [{ base: "--format=json" }, '--base: invalid git ref "--format=json"'],
    [{ dir: "--help" }, `${join(realpathSync(dir), "--help")}: cannot resolve directory (ENOENT)`],
    [{ build: "--format=json" }, "--build: cannot read directory --format=json"],
  ];
  for (const [inputs, message] of dashed) assertCliError(await action(t, dir, inputs), message, JSON.stringify(inputs));

  write(dir, { "app/api/export/route.ts": "export async function GET() {\n  return Response.json([]);\n}\n" });
  git(dir, "add", "app");
  rimlatch(dir, "snapshot");
  const blocked = await action(t, dir, { base: "HEAD", "markdown-output": "blocked.md" });
  assert.equal(blocked.status, 1, blocked.raw);
  assert.match(blocked.stdout, /^## ❌ rimlatch: block\n/);
  assert.match(blocked.stdout, /`AUTH002` \| `GET \/api\/export`/);
  assert.equal(readFileSync(join(dir, "blocked.md"), "utf8"), blocked.stdout);
  assert.equal(blocked.summary, blocked.stdout);
  assert.ok(!existsSync(join(dir, "reports")));
});

#!/usr/bin/env node
import { lstatSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { check } from "./check.js";
import { extract } from "./extract.js";
import { formatReport, FORMATS, VERSION, type Format } from "./format.js";
import { loadPolicy, LOCK_FILE, POLICY_FILE, STARTER_POLICY } from "./policy.js";
import { assertLimit, MAX_TIMEOUT, probe } from "./probe.js";
import { canonicalJson, ConfigError, writeRegularFile } from "./repo.js";

/** True for anything at `path`, a dangling symlink included: `--init` must never write through one. */
function exists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw new ConfigError(`${path}: cannot stat (${(err as NodeJS.ErrnoException).code})`);
  }
}

const USAGE = `rimlatch ${VERSION} - attack-surface lockfile and security regression gate

Usage:
  rimlatch snapshot [--init] [--dir <path>]
      Write ${LOCK_FILE} from the tracked files (--init also writes a starter ${POLICY_FILE}).
  rimlatch check [--base <git-ref>] [--build <dir>] [--dir <path>] [--format text|markdown|sarif|json]
      Re-extract the surface, compare it with the committed lock and with <git-ref>, and run every rule.
  rimlatch probe <url> [--policy <path>] [--dir <path>] [--format text|markdown|sarif|json]
                 [--timeout <ms>] [--max-bytes <n>] [--allow-loopback] [--allow-private]
      Passively GET a deployed URL and check its headers, exposed files, CORS and cookies.
      The only command that uses the network; loopback and private addresses are refused unless allowed.

Exit codes: 0 pass or review-only, 1 blocking finding, 2 usage, invalid configuration or a URL that cannot be probed.
`;

function parseFormat(value: string | undefined): Format {
  const format = (value ?? "text") as Format;
  if (!FORMATS.includes(format)) throw new ConfigError(`--format must be one of ${FORMATS.join(", ")}`);
  return format;
}

/** A numeric flag, held to the limit `probe()` itself enforces. Digits only: `Number` would also take `1e3` and `0x10`. */
function limitFlag(value: string | undefined, flag: string, max?: number): number | undefined {
  if (value === undefined) return undefined;
  return assertLimit(/^\d+$/.test(value) ? Number(value) : Number.NaN, flag, max);
}

function snapshot(args: string[]): number {
  const { values } = parseArgs({ args, options: { init: { type: "boolean" }, dir: { type: "string" } } });
  const dir = resolve(values.dir ?? ".");
  if (values.init && !exists(join(dir, POLICY_FILE))) {
    writeRegularFile(dir, POLICY_FILE, `${JSON.stringify(STARTER_POLICY, null, 2)}\n`);
    process.stdout.write(`wrote ${POLICY_FILE}\n`);
  }
  const { lock } = extract(dir, loadPolicy(dir));
  writeRegularFile(dir, LOCK_FILE, canonicalJson(lock));
  process.stdout.write(`wrote ${LOCK_FILE} (${lock.entries.length} entries, adapters: ${lock.adapters.join(", ") || "none"})\n`);
  return 0;
}

function runCheck(args: string[]): number {
  const { values } = parseArgs({
    args,
    options: { base: { type: "string" }, build: { type: "string" }, dir: { type: "string" }, format: { type: "string" } },
  });
  const format = parseFormat(values.format);
  const report = check({ dir: resolve(values.dir ?? "."), base: values.base, build: values.build });
  process.stdout.write(formatReport(report, format));
  return report.status === "block" ? 1 : 0;
}

async function runProbe(args: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      policy: { type: "string" },
      dir: { type: "string" },
      format: { type: "string" },
      timeout: { type: "string" },
      "max-bytes": { type: "string" },
      "allow-loopback": { type: "boolean" },
      "allow-private": { type: "boolean" },
    },
  });
  if (positionals.length !== 1) throw new ConfigError("probe takes exactly one <url>");
  const format = parseFormat(values.format);
  const report = await probe({
    url: positionals[0],
    dir: resolve(values.dir ?? "."),
    policy: values.policy,
    timeout: limitFlag(values.timeout, "--timeout", MAX_TIMEOUT),
    maxBytes: limitFlag(values["max-bytes"], "--max-bytes"),
    allowLoopback: values["allow-loopback"],
    allowPrivate: values["allow-private"],
  });
  process.stdout.write(formatReport(report, format));
  return report.status === "block" ? 1 : 0;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  try {
    if (command === "snapshot") return snapshot(args);
    if (command === "check") return runCheck(args);
    if (command === "probe") return await runProbe(args);
    if (command === "--version") {
      process.stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (command === "--help" || command === "-h") {
      process.stdout.write(USAGE);
      return 0;
    }
    throw new ConfigError(command ? `unknown command: ${command}` : "missing command");
  } catch (err) {
    const usage = err instanceof ConfigError || (err as NodeJS.ErrnoException).code?.startsWith("ERR_PARSE_ARGS");
    if (!usage) throw err;
    process.stderr.write(`rimlatch: ${(err as Error).message}\n\n${USAGE}`);
    return 2;
  }
}

process.exitCode = await main(process.argv.slice(2));

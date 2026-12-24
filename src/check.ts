import { readdirSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { extract } from "./extract.js";
import { loadPolicy, LOCK_FILE, parsePolicy, POLICY_FILE, STARTER_POLICY } from "./policy.js";
import { cmp, ConfigError, isInside, readAtCommit, readRegularFile, resolveCommit } from "./repo.js";
import { evaluate, type BuildScan } from "./rules.js";
import type { Report, ResolvedPolicy, RimLatch } from "./types.js";

export interface CheckOptions {
  dir: string;
  /** Git ref whose committed lock and policy are the ratchet baseline. */
  base?: string;
  /** Public build output to scan, relative to `dir`. */
  build?: string;
  /** YYYY-MM-DD override for suppression expiry; defaults to the current UTC date. */
  today?: string;
}

const BUILD_TEXT = /\.(?:[cm]?js|html?|css|json|txt)$/;
const BUILD_TEXT_LIMIT = 8 * 1024 * 1024;
const BUILD_FILE_LIMIT = 50_000;

/** Regular files under `root` as POSIX paths. Symlinks are refused, never followed: build output has no reason to hold one. */
function buildFiles(root: string, build: string): string[] {
  const files: string[] = [];
  const visit = (rel: string): void => {
    for (const item of readdirSync(join(root, rel), { withFileTypes: true })) {
      const path = rel ? `${rel}/${item.name}` : item.name;
      if (item.isSymbolicLink()) throw new ConfigError(`--build: refusing symlink ${build}/${path}`);
      if (item.isDirectory()) visit(path);
      else if (item.isFile()) files.push(path);
      if (files.length > BUILD_FILE_LIMIT) throw new ConfigError(`--build: more than ${BUILD_FILE_LIMIT} files in ${build}`);
    }
  };
  visit("");
  return files.sort(cmp);
}

function scanBuild(dir: string, build: string, privateEnvKeys: readonly string[]): BuildScan {
  let root: string;
  let files: string[];
  try {
    root = realpathSync(resolve(dir, build));
    if (!isInside(realpathSync(dir), root)) throw new ConfigError(`--build: ${build} resolves outside the project directory`);
    files = buildFiles(root, build);
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    throw new ConfigError(`--build: cannot read directory ${build}`);
  }
  const leaked = new Set<string>();
  for (const file of files) {
    if (!BUILD_TEXT.test(file) || leaked.size === privateEnvKeys.length) continue;
    const text = readRegularFile(join(root, file), `--build: ${build}/${file}`, BUILD_TEXT_LIMIT);
    if (text === null) continue;
    for (const key of privateEnvKeys) if (text.includes(key)) leaked.add(key);
  }
  return { dir: build, sourcemaps: files.filter((f) => f.endsWith(".map")), leakedKeys: [...leaked].sort(cmp) };
}

/** Re-extracts the head surface, compares it with the committed lock and the base ref, and runs every rule. */
export function check(options: CheckOptions): Report {
  const { dir, base } = options;
  const policy = loadPolicy(dir);
  const { lock, privateEnvKeys } = extract(dir, policy);

  let baseLock: RimLatch | null = null;
  let basePolicy: ResolvedPolicy | null = null;
  if (base !== undefined) {
    const sha = resolveCommit(dir, base);
    const lockText = readAtCommit(dir, sha, LOCK_FILE);
    if (lockText !== null) {
      try {
        baseLock = JSON.parse(lockText) as RimLatch;
      } catch {
        throw new ConfigError(`${base}:${LOCK_FILE}: invalid JSON`);
      }
      if (baseLock.schemaVersion !== 1) throw new ConfigError(`${base}:${LOCK_FILE}: schemaVersion must be 1`);
    }
    // A base commit with a lock but no policy file ran on the starter policy, so that is what head is compared with.
    const policyText = readAtCommit(dir, sha, POLICY_FILE);
    if (policyText !== null) basePolicy = parsePolicy(policyText, `${base}:${POLICY_FILE}`);
    else if (baseLock !== null) basePolicy = STARTER_POLICY;
  }

  const findings = evaluate({
    head: lock,
    base: baseLock,
    policy,
    basePolicy,
    lockOnDisk: readRegularFile(join(dir, LOCK_FILE), LOCK_FILE),
    build: options.build === undefined ? undefined : scanBuild(dir, options.build, privateEnvKeys),
    today: options.today ?? new Date().toISOString().slice(0, 10),
  });
  const open = findings.filter((f) => !f.suppressed);
  const status = open.some((f) => f.severity === "block") ? "block" : open.length > 0 ? "review" : "pass";
  return { status, base: base ?? null, ratchet: baseLock !== null, findings };
}

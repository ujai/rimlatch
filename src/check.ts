import { readdirSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { extract } from "./extract.js";
import { loadPolicy, LOCK_FILE, parsePolicy, POLICY_FILE, STARTER_POLICY } from "./policy.js";
import { cmp, ConfigError, isInside, isRecord, readAtCommit, readRegularFile, resolveCommit } from "./repo.js";
import { evaluate, reportStatus, type BuildScan } from "./rules.js";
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

function buildRoot(dir: string, build: string): string {
  try {
    const root = realpathSync(resolve(dir, build));
    if (isInside(realpathSync(dir), root)) return root;
  } catch {
    throw new ConfigError(`--build: cannot read directory ${build}`);
  }
  throw new ConfigError(`--build: ${build} resolves outside the project directory`);
}

function scanBuild(root: string, build: string, privateEnvKeys: readonly string[]): BuildScan {
  let files: string[];
  try {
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
  const root = options.build === undefined ? undefined : buildRoot(dir, options.build);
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
      if (!isRecord(baseLock) || baseLock.schemaVersion !== 1) throw new ConfigError(`${base}:${LOCK_FILE}: schemaVersion must be 1`);
      for (const field of ["adapters", "entries", "proxies", "workers", "headers", "publicEnvKeys", "scriptOrigins"]) {
        if (!Array.isArray(baseLock[field])) throw new ConfigError(`${base}:${LOCK_FILE}: ${field} must be an array`);
      }
      const strings = (v: unknown): boolean => Array.isArray(v) && v.every((s) => typeof s === "string");
      if (!strings(baseLock.adapters) || !strings(baseLock.publicEnvKeys) ||
          !baseLock.entries.every((e) => isRecord(e) && strings([e.method, e.target, e.framework, e.file]) &&
            Array.isArray(e.guards) && e.guards.every((g) => isRecord(g) && typeof g.symbol === "string") && strings(e.abuseControls)) ||
          !baseLock.proxies.every((p) => isRecord(p) && typeof p.file === "string" && strings(p.matchers)) ||
          !baseLock.scriptOrigins.every((s) => isRecord(s) && typeof s.origin === "string") ||
          !baseLock.workers.every(isRecord) || !baseLock.headers.every(isRecord) ||
          (baseLock.tenantQueries !== undefined && (!isRecord(baseLock.tenantQueries) ||
            !Object.values(baseLock.tenantQueries).every((v) => isRecord(v) &&
              Number.isSafeInteger(v.scoped) && v.scoped >= 0 && Number.isSafeInteger(v.unscoped) && v.unscoped >= 0)))) {
        throw new ConfigError(`${base}:${LOCK_FILE}: invalid lock data`);
      }
    }
    // A base commit with a lock but no policy file ran on the starter policy, so that is what head is compared with.
    const policyText = readAtCommit(dir, sha, POLICY_FILE);
    if (policyText !== null) basePolicy = parsePolicy(policyText, `${base}:${POLICY_FILE}`, { strict: false });
    else if (baseLock !== null) basePolicy = STARTER_POLICY;
  }

  const findings = evaluate({
    head: lock,
    base: baseLock,
    policy,
    basePolicy,
    lockOnDisk: readRegularFile(join(dir, LOCK_FILE), LOCK_FILE),
    build: root === undefined ? undefined : scanBuild(root, options.build!, privateEnvKeys),
    today: options.today ?? new Date().toISOString().slice(0, 10),
  });
  return { status: reportStatus(findings), base: base ?? null, ratchet: baseLock !== null, findings };
}

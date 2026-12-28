import { readdirSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { extract } from "./extract.js";
import { loadPolicy, LOCK_FILE, parsePolicy, POLICY_FILE, STARTER_POLICY } from "./policy.js";
import { cmp, ConfigError, isInside, isRecord, readAtCommit, readRegularFile, resolveCommit } from "./repo.js";
import { evaluate, reportStatus, type BuildScan } from "./rules.js";
import type { Adapter, Report, ResolvedPolicy, RimLatch } from "./types.js";

export interface CheckOptions {
  dir: string;
  /** Git ref whose committed lock and policy are the ratchet baseline. */
  base?: string;
  /** Public build output to scan, relative to `dir`. */
  build?: string;
  /** YYYY-MM-DD override for suppression expiry; defaults to the current UTC date. Anything else is a `ConfigError`. */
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

/** The adapters a lock of each schema version can name: `cloudflare-pages` arrived with `schemaVersion: 2`. */
const V1_ADAPTERS: readonly Adapter[] = ["nextjs", "astro", "cloudflare-worker"];
const V2_ADAPTERS: readonly Adapter[] = [...V1_ADAPTERS, "cloudflare-pages"];

const text = (v: unknown): v is string => typeof v === "string";
const flag = (v: unknown): boolean => typeof v === "boolean";
const count = (v: unknown): boolean => Number.isSafeInteger(v) && (v as number) >= 0;
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every(text);
const oneOf = (v: unknown, values: readonly string[]): boolean => text(v) && values.includes(v);
const optional = (v: unknown, valid: (v: unknown) => boolean): boolean => v === undefined || valid(v);
const nullableText = (v: unknown): boolean => v === null || text(v);
const records = (v: unknown, valid: (item: Record<string, unknown>) => boolean): boolean =>
  Array.isArray(v) && v.every((item) => isRecord(item) && valid(item));

/**
 * Whether `lock` is a complete lock of its schema version (`src/types.ts`): every record with its required fields
 * and no value outside its type. A `schemaVersion: 1` lock is held to the same shapes, less what version 2 added:
 * the `cloudflare-pages` adapter and a script's `path`. It is checked before the ratchet is skipped for it or run
 * against it, so a truncated or hand-edited base lock is a configuration error and never a quiet pass.
 */
function isLockData(lock: Record<string, unknown>, version: 1 | 2): boolean {
  const adapters = version === 1 ? V1_ADAPTERS : V2_ADAPTERS;
  return (
    strings(lock.adapters) &&
    lock.adapters.every((a) => oneOf(a, adapters)) &&
    strings(lock.publicEnvKeys) &&
    records(
      lock.entries,
      (e) =>
        oneOf(e.kind, ["route", "server-action", "worker"]) &&
        oneOf(e.framework, adapters) &&
        text(e.method) &&
        text(e.target) &&
        text(e.file) &&
        oneOf(e.rendered, ["server", "static"]) &&
        oneOf(e.routing, ["file", "opaque"]) &&
        records(e.guards, (g) => text(g.symbol) && oneOf(g.via, ["inline", "proxy", "wrapper"])) &&
        strings(e.abuseControls),
    ) &&
    records(lock.proxies, (p) => text(p.file) && strings(p.matchers)) &&
    records(
      lock.workers,
      (w) =>
        text(w.file) &&
        text(w.env) &&
        optional(w.name, text) &&
        flag(w.workersDev) &&
        flag(w.previewUrls) &&
        strings(w.varKeys) &&
        records(w.bindings, (b) => text(b.type) && text(b.name)),
    ) &&
    records(
      lock.headers,
      (h) =>
        text(h.file) &&
        text(h.pathPattern) &&
        optional(h.csp, (csp) => isRecord(csp) && Object.values(csp).every(strings)) &&
        optional(h.hstsMaxAge, (age) => age === null || typeof age === "number") &&
        optional(h.xfo, nullableText) &&
        optional(h.cors, nullableText),
    ) &&
    records(lock.scriptOrigins, (s) => text(s.origin) && text(s.file) && flag(s.pinnedCdn) && flag(s.hasSri) && (version === 1 ? s.path === undefined : text(s.path))) &&
    optional(lock.tenantQueries, (queries) => isRecord(queries) && Object.values(queries).every((c) => isRecord(c) && count(c.scoped) && count(c.unscoped)))
  );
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
      const version: unknown = (baseLock as { schemaVersion?: unknown } | null)?.schemaVersion;
      if (!isRecord(baseLock) || (version !== 1 && version !== 2)) throw new ConfigError(`${base}:${LOCK_FILE}: schemaVersion must be 1 or 2`);
      for (const field of ["adapters", "entries", "proxies", "workers", "headers", "publicEnvKeys", "scriptOrigins"]) {
        if (!Array.isArray(baseLock[field])) throw new ConfigError(`${base}:${LOCK_FILE}: ${field} must be an array`);
      }
      if (!isLockData(baseLock, version)) throw new ConfigError(`${base}:${LOCK_FILE}: invalid lock data`);
    }
    // A base commit with a lock but no policy file ran on the starter policy, so that is what head is compared with.
    const policyText = readAtCommit(dir, sha, POLICY_FILE);
    if (policyText !== null) basePolicy = parsePolicy(policyText, `${base}:${POLICY_FILE}`, { strict: false });
    else if (baseLock !== null) basePolicy = STARTER_POLICY;
    // A valid schemaVersion 1 base lock was written by an extractor that saw less (no script paths, fewer entries):
    // comparing head with it would report the upgrade itself. The ratchet is skipped, as it is with no base lock,
    // and resumes once a schemaVersion 2 lock is on the base branch. The policy comparison does not read the lock.
    if ((baseLock as { schemaVersion?: unknown } | null)?.schemaVersion === 1) baseLock = null;
  }

  const findings = evaluate({
    head: lock,
    base: baseLock,
    policy,
    basePolicy,
    lockOnDisk: readRegularFile(join(dir, LOCK_FILE), LOCK_FILE),
    build: root === undefined ? undefined : scanBuild(root, options.build!, privateEnvKeys),
    today: options.today === undefined ? new Date().toISOString().slice(0, 10) : options.today,
  });
  return { status: reportStatus(findings), base: base ?? null, ratchet: baseLock !== null, findings };
}

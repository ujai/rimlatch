import { join } from "node:path";
import { ConfigError, isRecord, readRegularFile } from "./repo.js";
import type { ResolvedPolicy, Suppression } from "./types.js";

export const LOCK_FILE = "rimlatch.lock.json";
export const POLICY_FILE = "rimlatch.policy.json";

export const STARTER_POLICY: ResolvedPolicy = {
  schemaVersion: 1,
  guardSymbols: ["auth.api.getSession", "requireRole", "requireUser"],
  abuseControlSymbols: ["verifyTurnstile", "checkOrigin", "rateLimit"],
  tenantTables: [],
  tenantOwnerColumns: ["userId", "parentId", "ownerId", "tenantId", "orgId"],
  publicRoutes: [],
  allowedPublicEnv: [],
  allowedWranglerVars: [],
  allowedScriptOrigins: [],
  maxSuppressionDays: 90,
  suppressions: [],
};

export function parsePolicy(text: string, source = POLICY_FILE): ResolvedPolicy {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (err) {
    throw new ConfigError(`${source}: invalid JSON (${(err as Error).message})`);
  }
  if (!isRecord(raw) || raw.schemaVersion !== 1) throw new ConfigError(`${source}: schemaVersion must be 1`);
  const policy = raw;
  const strings = (key: keyof ResolvedPolicy, fallback: string[] = []): string[] => {
    const value = policy[key];
    if (value === undefined) return fallback;
    if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
      throw new ConfigError(`${source}: ${key} must be an array of strings`);
    }
    return value as string[];
  };
  const days = policy.maxSuppressionDays ?? STARTER_POLICY.maxSuppressionDays;
  if (typeof days !== "number" || !Number.isInteger(days) || days < 1) {
    throw new ConfigError(`${source}: maxSuppressionDays must be a positive integer`);
  }
  const suppressions = policy.suppressions ?? [];
  if (!Array.isArray(suppressions)) throw new ConfigError(`${source}: suppressions must be an array`);
  return {
    schemaVersion: 1,
    guardSymbols: strings("guardSymbols"),
    abuseControlSymbols: strings("abuseControlSymbols"),
    tenantTables: strings("tenantTables"),
    tenantOwnerColumns: strings("tenantOwnerColumns", STARTER_POLICY.tenantOwnerColumns),
    publicRoutes: strings("publicRoutes"),
    allowedPublicEnv: strings("allowedPublicEnv"),
    allowedWranglerVars: strings("allowedWranglerVars"),
    allowedScriptOrigins: strings("allowedScriptOrigins"),
    maxSuppressionDays: days,
    suppressions: suppressions.map((item, i): Suppression => {
      if (!isRecord(item) || typeof item.rule !== "string" || typeof item.target !== "string") {
        throw new ConfigError(`${source}: suppressions[${i}] needs string "rule" and "target"`);
      }
      // A missing reason or malformed date is reported as POL002, not as a usage error.
      const text = (v: unknown): string => (typeof v === "string" ? v : "");
      return { rule: item.rule, target: item.target, reason: text(item.reason), expires: text(item.expires) };
    }),
  };
}

/** The working-tree policy; the starter policy only when the repo has none. An unreadable or symlinked policy is a `ConfigError`. */
export function loadPolicy(dir: string): ResolvedPolicy {
  const text = readRegularFile(join(dir, POLICY_FILE), POLICY_FILE);
  return text === null ? STARTER_POLICY : parsePolicy(text);
}

/**
 * `*` is the only wildcard; everything else matches literally. No regex and no backtracking: the literal pieces
 * between wildcards are located left to right, each at its earliest position, which is exact for `*`-only patterns.
 */
export function globMatch(pattern: string, text: string): boolean {
  const parts = pattern.split("*");
  if (parts.length === 1) return pattern === text;
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (text.length < first.length + last.length || !text.startsWith(first) || !text.endsWith(last)) return false;
  const end = text.length - last.length;
  let at = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    const found = text.indexOf(parts[i], at);
    if (found === -1 || found + parts[i].length > end) return false;
    at = found + parts[i].length;
  }
  return true;
}

export const matchesAny = (patterns: readonly string[], key: string): boolean => patterns.some((p) => globMatch(p, key));

const SECRET_SHAPE = /SECRET|TOKEN|PASSWORD|PRIVATE|API_KEY|KEY|DATABASE_URL/;
const PUBLIC_SHAPE = /SITE_?KEY|PUBLIC|PUBLISHABLE|INDEXNOW_KEY/;

/** Name looks like a credential. The framework's own public prefix is ignored: it is what makes the leak. */
export function isSecretShaped(key: string): boolean {
  const name = key.replace(/^(?:NEXT_)?PUBLIC_/, "");
  return !PUBLIC_SHAPE.test(name) && SECRET_SHAPE.test(name);
}

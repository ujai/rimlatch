export type Adapter = "nextjs" | "astro" | "cloudflare-worker";
export type Severity = "block" | "review";

export interface Guard {
  symbol: string;
  via: "inline" | "proxy" | "wrapper";
}

export interface SurfaceEntry {
  kind: "route" | "server-action" | "worker";
  framework: Adapter;
  method: string;
  target: string;
  file: string;
  rendered: "server" | "static";
  routing: "file" | "opaque";
  guards: Guard[];
  abuseControls: string[];
}

export interface ProxyMatcher {
  file: string;
  matchers: string[];
}

export interface WorkerConfig {
  file: string;
  env: string;
  name?: string;
  workersDev: boolean;
  previewUrls: boolean;
  varKeys: string[];
  bindings: { type: string; name: string }[];
}

export interface HeaderRule {
  file: string;
  pathPattern: string;
  csp?: Record<string, string[]>;
  hstsMaxAge?: number | null;
  xfo?: string | null;
  /** `_headers` value, or for handler source: `*`, `reflect`, `reflect+credentials`, `allowlist`, `dynamic`, or a literal origin. */
  cors?: string | null;
}

export interface ScriptOrigin {
  origin: string;
  file: string;
  pinnedCdn: boolean;
  hasSri: boolean;
}

export interface TenantCount {
  scoped: number;
  unscoped: number;
}

export interface RimLatch {
  schemaVersion: 1;
  adapters: Adapter[];
  entries: SurfaceEntry[];
  proxies: ProxyMatcher[];
  workers: WorkerConfig[];
  headers: HeaderRule[];
  publicEnvKeys: string[];
  scriptOrigins: ScriptOrigin[];
  tenantQueries?: Record<string, TenantCount>;
}

export interface Suppression {
  rule: string;
  target: string;
  reason: string;
  expires: string;
}

export interface SurfacePolicy {
  schemaVersion: 1;
  guardSymbols: string[];
  abuseControlSymbols: string[];
  tenantTables?: string[];
  tenantOwnerColumns?: string[];
  publicRoutes: string[];
  allowedPublicEnv?: string[];
  allowedWranglerVars?: string[];
  allowedScriptOrigins?: string[];
  maxSuppressionDays?: number;
  suppressions: Suppression[];
}

/** A policy with every optional field defaulted. */
export type ResolvedPolicy = Required<SurfacePolicy>;

export interface Finding {
  rule: string;
  severity: Severity;
  target: string;
  message: string;
  file?: string;
  suppressed?: { reason: string; expires: string };
}

export interface Report {
  status: "pass" | "review" | "block";
  base: string | null;
  /** False when no base lockfile was available, so base-vs-head rules were skipped. */
  ratchet: boolean;
  findings: Finding[];
}

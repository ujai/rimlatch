export type Adapter = "nextjs" | "astro" | "cloudflare-worker" | "cloudflare-pages";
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
  /** The script URL's normalised pathname, without query string or fragment. */
  path: string;
  file: string;
  pinnedCdn: boolean;
  hasSri: boolean;
}

export interface TenantCount {
  scoped: number;
  unscoped: number;
}

export interface RimLatch {
  schemaVersion: 2;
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
  /** Read by `rimlatch probe` only; `snapshot` and `check` ignore it. */
  probe?: ProbePolicy;
}

/** The policy's `probe` section: deterministic assertions about a deployed URL. */
export interface ProbePolicy {
  /** Smallest acceptable `Strict-Transport-Security` max-age in seconds. */
  minHstsMaxAge?: number;
  requireCsp?: boolean;
  requireHsts?: boolean;
  requirePermissionsPolicy?: boolean;
  /** Request `/.env`, `/.git/HEAD` and the landing page's sourcemaps. */
  checkSensitivePaths?: boolean;
  checkCors?: boolean;
  checkCookies?: boolean;
  /** URL path globs (`*` only) the sensitive-path check never requests. */
  ignorePaths?: string[];
}

export type ResolvedProbePolicy = Required<ProbePolicy>;

/** The offline policy (`snapshot`, `check`) with every optional field defaulted. */
export type ResolvedPolicy = Required<Omit<SurfacePolicy, "probe">>;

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
  /** Present on a `rimlatch probe` report only: the URL asked for and where its redirects landed, without query strings. */
  probe?: { url: string; finalUrl: string };
  findings: Finding[];
}

import { globMatch, isSecretShaped, LOCK_FILE, matchesAny, POLICY_FILE } from "./policy.js";
import { canonicalJson, cmp, ConfigError } from "./repo.js";
import type { Finding, HeaderRule, Report, ResolvedPolicy, ScriptOrigin, Severity, Suppression, SurfaceEntry, RimLatch } from "./types.js";

export const RULES: Record<string, { severity: Severity; title: string }> = {
  SURF001: { severity: "block", title: "Lockfile missing or out of sync with the code" },
  SURF002: { severity: "block", title: "Framework adapter disappeared" },
  AUTH001: { severity: "block", title: "Existing entry lost a guard" },
  AUTH002: { severity: "block", title: "New server entry has no guard" },
  AUTH003: { severity: "review", title: "Next.js entry relies solely on proxy guard" },
  DATA001: { severity: "block", title: "More tenant queries without an owner predicate" },
  EDGE001: { severity: "block", title: "Write entry without abuse control" },
  CF001: { severity: "block", title: "Secret-shaped key in wrangler vars" },
  CF002: { severity: "block", title: "workers.dev or preview URL enabled in production" },
  CF003: { severity: "block", title: "Unsafe CORS on a write handler" },
  BUILD001: { severity: "block", title: "Secret exposed to the client build" },
  STATIC001: { severity: "review", title: "Third-party script changed or unpinned" },
  POL001: { severity: "review", title: "Policy weakened" },
  POL002: { severity: "block", title: "Invalid suppression" },
  POL003: { severity: "review", title: "Suppression matches no finding against this base" },
  PROBE001: { severity: "block", title: "Content-Security-Policy missing or unsafe" },
  PROBE002: { severity: "block", title: "HTTPS downgrade or missing or weak Strict-Transport-Security" },
  PROBE003: { severity: "block", title: "No clickjacking protection" },
  PROBE004: { severity: "review", title: "X-Content-Type-Options is not nosniff" },
  PROBE005: { severity: "review", title: "Referrer-Policy missing or unsafe" },
  PROBE006: { severity: "review", title: "Permissions-Policy missing" },
  PROBE007: { severity: "block", title: "Sensitive file publicly readable" },
  PROBE008: { severity: "block", title: "Sourcemap publicly readable" },
  PROBE009: { severity: "block", title: "CORS trusts any origin with credentials" },
  PROBE010: { severity: "review", title: "CORS reflects an untrusted origin" },
  PROBE011: { severity: "block", title: "Cookie can travel without Secure" },
  PROBE012: { severity: "review", title: "Cookie missing HttpOnly or SameSite" },
  PROBE013: { severity: "review", title: "Cookie breaks its __Host- or __Secure- prefix" },
  PROBE014: { severity: "block", title: "HttpOnly cookie exposed in a response header" },
};

/** Rules only `rimlatch probe` can fire; `check` never sees their findings. */
export const isProbeRule = (rule: string): boolean => rule.startsWith("PROBE");

/** Policy findings cannot be waved through by the policy they report on. */
const NEVER_SUPPRESSIBLE = new Set(["POL001", "POL002", "POL003"]);
/** Rules that can only fire against a base lock: without one, an unmatched suppression proves nothing. */
const RATCHET_RULES = new Set(["SURF002", "AUTH001", "AUTH002", "AUTH003", "DATA001", "EDGE001", "STATIC001"]);
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE", "ALL"]);
const NON_PRODUCTION_ENV = /^(?:dev|development|local|preview|staging|test)$/i;

export interface BuildScan {
  /** The directory as the user named it. */
  dir: string;
  sourcemaps: string[];
  leakedKeys: string[];
}

export interface RuleInput {
  head: RimLatch;
  base: RimLatch | null;
  policy: ResolvedPolicy;
  basePolicy: ResolvedPolicy | null;
  /** Text of the committed `rimlatch.lock.json`, null when absent. */
  lockOnDisk: string | null;
  build?: BuildScan;
  /** YYYY-MM-DD (UTC); anything else is a `ConfigError`. */
  today: string;
}

export const entryKey = (e: SurfaceEntry): string => `${e.method} ${e.target}`;

/** A named character reference the extractor could not decode: the browser may read it as any character. */
const UNDECODED_REFERENCE = /&[A-Za-z][A-Za-z0-9]*;/;

/**
 * Whether `allowedScriptOrigins` covers a script. An entry is a whole origin (`https://cdn.example.com`), a path
 * prefix ending in `/` (`https://cdn.jsdelivr.net/npm/pkg@1/`), or one exact script URL without its query string.
 * A path still holding an undecoded character reference is not the path the browser requests, so only a whole
 * origin covers it.
 */
const isAllowedScript = (allowed: readonly string[], s: ScriptOrigin): boolean => {
  const url = s.origin + s.path;
  const pathKnown = !UNDECODED_REFERENCE.test(s.path);
  return allowed.some((entry) => entry === s.origin || (pathKnown && (entry === url || (entry.endsWith("/") && entry.startsWith(`${s.origin}/`) && url.startsWith(entry)))));
};

/** Base lookup identity: two apps in one repo can serve the same `METHOD target`, and must not shadow each other. */
const ratchetKey = (e: SurfaceEntry): string => `${e.framework}\0${e.file}\0${entryKey(e)}`;

/** What a moved entry keeps: its framework and its `METHOD target`, whatever file now serves it. */
const moveKey = (e: SurfaceEntry): string => `${e.framework}\0${entryKey(e)}`;

const added = (head: readonly string[], base: readonly string[]): string[] => head.filter((v) => !base.includes(v));

/** Epoch milliseconds of a real UTC calendar day written `YYYY-MM-DD`; undefined for anything else, non-strings included. */
function utcDay(day: unknown): number | undefined {
  if (typeof day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return undefined;
  const ms = Date.parse(`${day}T00:00:00Z`);
  return !Number.isNaN(ms) && new Date(ms).toISOString().slice(0, 10) === day ? ms : undefined;
}

/**
 * The day suppressions are judged against, as epoch milliseconds. Anything but a real `YYYY-MM-DD` day is a
 * `ConfigError`: a day that cannot be compared would wave every expired or over-long suppression through.
 */
export function assertToday(today: unknown): number {
  const ms = utcDay(today);
  if (ms === undefined) throw new ConfigError("today must be a YYYY-MM-DD calendar date");
  return ms;
}

function suppressionProblem(s: Suppression, maxDays: number, today: number): string | undefined {
  if (NEVER_SUPPRESSIBLE.has(s.rule)) return `${s.rule} can never be suppressed`;
  if (s.reason.trim() === "") return "missing reason";
  const expires = utcDay(s.expires);
  if (expires === undefined) return `invalid expires date "${s.expires}" (want YYYY-MM-DD)`;
  if (expires < today) return `expired on ${s.expires}`;
  const days = (expires - today) / 86_400_000;
  return days > maxDays ? `expires in ${days} days, beyond maxSuppressionDays (${maxDays})` : undefined;
}

/**
 * Marks the findings each valid suppression covers and adds a `POL002` for every invalid one. A suppression that
 * matches nothing is reported under `unmatchedRule`'s rule: `POL002` when nothing in this run could have matched it,
 * `POL003` (review) when a ratchet rule matches nothing against this base alone and another base may still need it.
 * A `today` that is not a real `YYYY-MM-DD` day is a `ConfigError`, whether or not the policy has suppressions.
 */
export function applySuppressions(
  findings: Finding[],
  policy: Pick<ResolvedPolicy, "suppressions" | "maxSuppressionDays">,
  today: string,
  file: string,
  unmatchedRule: (suppression: Suppression) => "POL002" | "POL003" | undefined,
): void {
  const invalid = (target: string, message: string, rule: "POL002" | "POL003" = "POL002"): void => {
    findings.push({ rule, severity: RULES[rule].severity, target, message, file });
  };
  const now = assertToday(today);
  for (const s of policy.suppressions) {
    const label = `suppression ${s.rule} ${s.target}`;
    const problem = suppressionProblem(s, policy.maxSuppressionDays, now);
    if (problem) {
      invalid(label, problem);
      continue;
    }
    const hits = findings.filter((f) => f.rule === s.rule && globMatch(s.target, f.target));
    for (const f of hits) f.suppressed = { reason: s.reason, expires: s.expires };
    if (hits.length === 0) {
      const rule = unmatchedRule(s);
      if (rule === "POL002") invalid(label, "matches zero findings; remove it", rule);
      else if (rule === "POL003") invalid(label, "matches no finding against this base; remove it once no branch still needs it", rule);
    }
  }
}

export const findingOrder = (a: Finding, b: Finding): number => cmp(a.rule, b.rule) || cmp(a.target, b.target) || cmp(a.message, b.message);

export function reportStatus(findings: readonly Finding[]): Report["status"] {
  let status: Report["status"] = "pass";
  for (const f of findings) {
    if (f.suppressed) continue;
    if (f.severity === "block") return "block";
    status = "review";
  }
  return status;
}

export function evaluate(input: RuleInput): Finding[] {
  const { head, base, policy, basePolicy } = input;
  const findings: Finding[] = [];
  const add = (rule: string, target: string, message: string, file?: string): void => {
    findings.push({ rule, severity: RULES[rule].severity, target, message, ...(file ? { file } : {}) });
  };
  const isPublic = (e: SurfaceEntry): boolean => matchesAny(policy.publicRoutes, entryKey(e));
  const isProxyOnly = (e: SurfaceEntry): boolean => e.guards.length > 0 && e.guards.every((g) => g.via === "proxy");
  const writeFiles = new Set(head.entries.filter((e) => WRITE_METHODS.has(e.method)).map((e) => e.file));

  // --- Head-only rules -------------------------------------------------------------------------
  if (input.lockOnDisk === null) add("SURF001", LOCK_FILE, "lockfile is missing; run `rimlatch snapshot` and commit it", LOCK_FILE);
  else if (input.lockOnDisk !== canonicalJson(head)) add("SURF001", LOCK_FILE, "lockfile is out of sync with the code; run `rimlatch snapshot` and commit it", LOCK_FILE);

  for (const w of head.workers) {
    const where = `${w.file}#${w.env}`;
    for (const key of w.varKeys) {
      if (isSecretShaped(key) && !policy.allowedWranglerVars.includes(key)) {
        add("CF001", `${where} vars.${key}`, `secret-shaped key ${key} in plain-text vars; use \`wrangler secret put\``, w.file);
      }
    }
    if (NON_PRODUCTION_ENV.test(w.env)) continue;
    if (w.workersDev) add("CF002", `${where} workers_dev`, "workers.dev route is enabled on a production Worker (unset counts as enabled)", w.file);
    if (w.previewUrls) add("CF002", `${where} preview_urls`, "preview URLs are enabled on a production Worker (unset counts as enabled)", w.file);
  }

  const API_PATH = /\/api(?:\/|$)/;
  const proxyFiles = new Set(head.proxies.map((p) => p.file));
  /**
   * Whether a header rule read from a Cloudflare Pages proxy reaches a write or API entry. The proxy runs on its
   * directory's subtree, which is the entries whose files lie under that directory: no path pattern is compiled.
   */
  const proxyOverWrite = (h: HeaderRule): boolean => {
    if (!proxyFiles.has(h.file)) return false;
    const subtree = h.file.slice(0, h.file.lastIndexOf("/") + 1);
    return head.entries.some((e) => e.framework === "cloudflare-pages" && e.file.startsWith(subtree) && (WRITE_METHODS.has(e.method) || API_PATH.test(e.target)));
  };
  for (const h of head.headers) {
    const where = `${h.file} ${h.pathPattern}`;
    if (h.cors === "reflect+credentials") add("CF003", where, "reflects the request Origin with Access-Control-Allow-Credentials: true", h.file);
    else if (h.cors !== "*") continue;
    else if (writeFiles.has(h.file) || API_PATH.test(h.pathPattern)) add("CF003", where, "Access-Control-Allow-Origin: * on a write/API handler", h.file);
    else if (proxyOverWrite(h)) add("CF003", where, "Access-Control-Allow-Origin: * set by a proxy over a write/API entry", h.file);
  }

  for (const key of head.publicEnvKeys) {
    if (isSecretShaped(key) && !policy.allowedPublicEnv.includes(key)) add("BUILD001", `env:${key}`, `secret-shaped key ${key} is exposed to the client bundle`);
  }
  if (input.build) {
    const { dir, sourcemaps, leakedKeys } = input.build;
    if (sourcemaps.length > 0) add("BUILD001", `build:${dir} sourcemaps`, `${sourcemaps.length} sourcemap(s) in public build output, e.g. ${sourcemaps[0]}`);
    for (const key of leakedKeys) add("BUILD001", `build:${dir} ${key}`, `private env key ${key} appears in public build output`);
  }

  for (const s of head.scriptOrigins) {
    if (s.pinnedCdn && !s.hasSri) add("STATIC001", `${s.origin} ${s.file}`, "version-pinned CDN script has no integrity= (SRI) attribute", s.file);
  }

  for (const pattern of policy.publicRoutes) {
    if (!pattern.includes("*")) continue;
    const count = head.entries.filter((e) => globMatch(pattern, entryKey(e))).length;
    add("POL001", `publicRoutes ${pattern}`, `wildcard public route matches ${count} entr${count === 1 ? "y" : "ies"}`, POLICY_FILE);
  }

  // --- Ratchet rules: head compared against the base branch --------------------------------------
  if (base) {
    for (const adapter of added(base.adapters, head.adapters)) add("SURF002", `adapter ${adapter}`, `adapter ${adapter} was in the base lock and is gone; its surface is no longer checked`);

    const baseEntries = new Map(base.entries.map((e) => [ratchetKey(e), e]));
    // A moved file keeps its history only one to one: exactly one base entry gone and exactly one head entry arrived
    // under the same `METHOD target`. Two arrivals cannot both inherit one departure, so neither does.
    const headKeys = new Set(head.entries.map(ratchetKey));
    const removed = new Map<string, SurfaceEntry[]>();
    for (const b of base.entries) if (!headKeys.has(ratchetKey(b))) removed.set(moveKey(b), [...(removed.get(moveKey(b)) ?? []), b]);
    const arrivals = new Map<string, number>();
    for (const e of head.entries) if (!baseEntries.has(ratchetKey(e))) arrivals.set(moveKey(e), (arrivals.get(moveKey(e)) ?? 0) + 1);
    for (const e of head.entries) {
      const key = entryKey(e);
      const gone = removed.get(moveKey(e)) ?? [];
      const before = baseEntries.get(ratchetKey(e)) ?? (gone.length === 1 && arrivals.get(moveKey(e)) === 1 ? gone[0] : undefined);
      const write = WRITE_METHODS.has(e.method) && e.kind !== "server-action";
      // A prerendered entry that starts running on the server is as new to an attacker as one that did not exist.
      const nowServer = before !== undefined && before.rendered === "static" && e.rendered === "server";
      // Next.js does not treat its proxy as an authorisation boundary. A Cloudflare Pages proxy is left alone: it
      // runs in the same invocation as the route, which is reached only through its `context.next()`.
      const proxyOnly = e.framework === "nextjs" && e.kind !== "worker" && e.rendered === "server" && isProxyOnly(e) && !isPublic(e);
      if (!before || nowServer) {
        if (e.kind !== "worker" && e.rendered === "server" && e.guards.length === 0 && !isPublic(e)) {
          add("AUTH002", key, `${nowServer ? "entry became server-rendered," : "new server entry"} has no guard and is not listed in publicRoutes`, e.file);
        }
        if (proxyOnly) {
          add("AUTH003", key, `${nowServer ? "entry became server-rendered and" : "new server entry"} relies solely on a Next.js proxy guard; enforce auth in the handler or a wrapper`, e.file);
        }
        if (write && e.guards.length === 0 && e.abuseControls.length === 0 && (e.kind === "worker" || isPublic(e))) {
          add("EDGE001", key, "new public write entry has no abuse control", e.file);
        }
        continue;
      }
      if (!isPublic(e)) {
        for (const lost of added(before.guards.map((g) => g.symbol), e.guards.map((g) => g.symbol))) add("AUTH001", key, `lost guard ${lost}`, e.file);
      }
      if (proxyOnly && before.guards.some((g) => g.via !== "proxy")) add("AUTH003", key, "entry now relies solely on a Next.js proxy guard; enforce auth in the handler or a wrapper", e.file);
      if (write) for (const lost of added(before.abuseControls, e.abuseControls)) add("EDGE001", key, `lost abuse control ${lost}`, e.file);
    }

    // Pages are not lock entries, so a narrowed matcher is flagged even when no route entry changes.
    for (const proxy of base.proxies) {
      const now = head.proxies.find((p) => p.file === proxy.file)?.matchers ?? [];
      for (const matcher of added(proxy.matchers, now)) add("AUTH001", `proxy:${proxy.file} ${matcher}`, "proxy matcher coverage removed", proxy.file);
    }

    for (const [table, count] of Object.entries(head.tenantQueries ?? {})) {
      const before = base.tenantQueries?.[table];
      if (before && count.unscoped > before.unscoped) {
        add("DATA001", `table ${table}`, `queries without an owner predicate rose from ${before.unscoped} to ${count.unscoped}`);
      }
    }

    // Scripts are ratcheted as (origin, path) pairs: on a shared CDN the origin stays put while the package changes.
    const knownOrigins = new Set(base.scriptOrigins.map((s) => s.origin));
    const knownScripts = new Set(base.scriptOrigins.map((s) => `${s.origin}\0${s.path}`));
    for (const s of head.scriptOrigins) {
      if (isAllowedScript(policy.allowedScriptOrigins, s)) continue;
      if (!knownOrigins.has(s.origin)) add("STATIC001", `${s.origin} ${s.file}`, "new third-party script origin", s.file);
      else if (!knownScripts.has(`${s.origin}\0${s.path}`)) add("STATIC001", `${s.origin}${s.path} ${s.file}`, "new script path on a third-party origin already in the base lock", s.file);
    }
  }

  if (basePolicy) {
    const weakened = (what: string, values: string[]): void => {
      for (const v of values) add("POL001", `${what} ${v}`, `policy weakened: ${what}`, POLICY_FILE);
    };
    const label = (s: Suppression): string => `${s.rule} ${s.target}`;
    weakened("added publicRoutes", added(policy.publicRoutes, basePolicy.publicRoutes));
    weakened("added suppressions", added(policy.suppressions.map(label), basePolicy.suppressions.map(label)));
    weakened("added guardSymbols", added(policy.guardSymbols, basePolicy.guardSymbols));
    weakened("added abuseControlSymbols", added(policy.abuseControlSymbols, basePolicy.abuseControlSymbols));
    weakened("added tenantOwnerColumns", added(policy.tenantOwnerColumns, basePolicy.tenantOwnerColumns));
    weakened("removed guardSymbols", added(basePolicy.guardSymbols, policy.guardSymbols));
    weakened("removed abuseControlSymbols", added(basePolicy.abuseControlSymbols, policy.abuseControlSymbols));
    weakened("removed tenantTables", added(basePolicy.tenantTables, policy.tenantTables));
    weakened("added allowedPublicEnv", added(policy.allowedPublicEnv, basePolicy.allowedPublicEnv));
    weakened("added allowedWranglerVars", added(policy.allowedWranglerVars, basePolicy.allowedWranglerVars));
    weakened("added allowedScriptOrigins", added(policy.allowedScriptOrigins, basePolicy.allowedScriptOrigins));
    if (policy.maxSuppressionDays > basePolicy.maxSuppressionDays) {
      weakened("raised maxSuppressionDays", [`${basePolicy.maxSuppressionDays} -> ${policy.maxSuppressionDays}`]);
    }
    // Compared as text: a malformed date is POL002's business, and YYYY-MM-DD orders lexically.
    const baseExpiry = new Map<string, string>();
    for (const s of basePolicy.suppressions) if (s.expires > (baseExpiry.get(label(s)) ?? "")) baseExpiry.set(label(s), s.expires);
    weakened(
      "extended suppression expires",
      policy.suppressions.filter((s) => s.expires > (baseExpiry.get(label(s)) ?? s.expires)).map((s) => `${label(s)} (${baseExpiry.get(label(s))} -> ${s.expires})`),
    );
  }

  // STATIC001 has a head-only half and a ratchet half. The SRI half has already run. The new-origin (`origin file`)
  // and new-path (`url file`) halves need a base: skipped, they could still fire for a script head loads that the
  // policy does not allow, so only a suppression matching such a script is left for the ratchet to judge.
  const awaitsRatchet = (s: Suppression): boolean =>
    RATCHET_RULES.has(s.rule) &&
    (s.rule !== "STATIC001" ||
      head.scriptOrigins.some((o) => !isAllowedScript(policy.allowedScriptOrigins, o) && (globMatch(s.target, `${o.origin} ${o.file}`) || globMatch(s.target, `${o.origin}${o.path} ${o.file}`))));
  // A probe suppression is judged by `rimlatch probe`, the only command that can produce its finding.
  applySuppressions(findings, policy, input.today, POLICY_FILE, (s) => {
    if (isProbeRule(s.rule)) return undefined;
    if (!awaitsRatchet(s)) return "POL002";
    // A ratchet rule matching nothing against one base may still match against another (staging vs main).
    return base === null ? undefined : "POL003";
  });

  return findings.sort(findingOrder);
}

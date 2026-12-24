import type { LookupAddress } from "node:dns";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { LookupFunction } from "node:net";
import { join, resolve } from "node:path";
import { VERSION } from "./format.js";
import { DEFAULT_PROBE_POLICY, matchesAny, parseProbePolicy, POLICY_FILE, type ProbePolicyFile } from "./policy.js";
import { ConfigError, readRegularFile } from "./repo.js";
import { applySuppressions, findingOrder, isProbeRule, reportStatus, RULES } from "./rules.js";
import { assertProbeTarget, classifyAddress, systemLookup, type TargetOptions } from "./ssrf.js";
import type { Finding, Report, ResolvedProbePolicy } from "./types.js";

export interface ProbeOptions extends TargetOptions {
  url: string;
  /** Directory whose `rimlatch.policy.json` is read; defaults to the working directory. */
  dir?: string;
  /** Explicit policy file, instead of the one in `dir`. */
  policy?: string;
  /** Per-request deadline in milliseconds: resolution, connection, headers and body together. */
  timeout?: number;
  /** Bytes of any one response body read before the connection is dropped. */
  maxBytes?: number;
  /** YYYY-MM-DD override for suppression expiry; defaults to the current UTC date. */
  today?: string;
  /**
   * Replaces the built-in transport, for tests. The built-in one connects only to the addresses the SSRF guard
   * cleared; a replacement is handed the URL alone, so pinning the connection becomes its own business.
   */
  fetch?: typeof fetch;
}

/** The longest delay a timer honours; anything above it fires at once. */
export const MAX_TIMEOUT = 2_147_483_647;
const MAX_REDIRECTS = 5;
const MAX_SCRIPTS = 5;
const REDIRECT = new Set([301, 302, 303, 307, 308]);
/** `.invalid` never resolves (RFC 2606), so no allowlist can legitimately contain it. */
const UNTRUSTED_ORIGIN = "https://rimlatch-probe-untrusted.invalid";
const REFERRER_POLICIES = new Set(["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"]);
const SAME_SITE = new Set(["strict", "lax", "none"]);

interface Answer {
  status: number;
  headers: Headers;
  body: string;
}

interface Fetched extends Answer {
  url: URL;
}

/** One cleared request: `addresses` are the only ones the connection may use, `signal` its deadline. */
interface Outgoing {
  url: URL;
  addresses: LookupAddress[];
  headers: Record<string, string>;
  signal: AbortSignal;
  maxBytes: number;
  wantBody: boolean;
}

const finding = (rule: string, target: string, message: string): Finding => ({ rule, severity: RULES[rule].severity, target, message });

/** A finding target: the URL without its query string or fragment, which may carry secrets. */
const display = (url: URL): string => `${url.origin}${url.pathname}`;

/** A `timeout` or `maxBytes` value: a positive safe integer, at most `max`. Anything else is a `ConfigError`. */
export function assertLimit(value: number, name: string, max = 16 * 1024 * 1024): number {
  if (Number.isSafeInteger(value) && value >= 1 && value <= max) return value;
  const showLimit = max === MAX_TIMEOUT || (Number.isSafeInteger(value) && value > max);
  throw new ConfigError(`${name} must be a positive integer${showLimit ? ` no greater than ${max}` : ""}`);
}

type Csp = Map<string, string[]>;

/** One directive map per comma-separated policy; the first occurrence of a directive wins, as in a browser. */
function parseCsp(value: string | null): Csp[] {
  const policies: Csp[] = [];
  for (const text of (value ?? "").split(",")) {
    const policy: Csp = new Map();
    for (const directive of text.split(";")) {
      const [name, ...sources] = directive.trim().toLowerCase().split(/\s+/);
      if (name !== "" && !policy.has(name)) policy.set(name, sources);
    }
    if (policy.size > 0) policies.push(policy);
  }
  return policies;
}

/**
 * The `max-age` of a Strict-Transport-Security value, or `null` unless exactly one directive is a complete
 * `max-age=<digits>`: a browser ignores a header that repeats the directive or garbles its value.
 */
function hstsMaxAge(value: string): number | null {
  let maxAge: number | null = null;
  for (const directive of value.split(";")) {
    const [name, ...rest] = directive.split("=");
    if (name.trim().toLowerCase() !== "max-age") continue;
    const digits = /^(?:\d+|"\d+")$/.exec(rest.join("=").trim());
    if (digits === null || maxAge !== null) return null;
    maxAge = Number(digits[0].replaceAll('"', ""));
  }
  return maxAge;
}

/** The security-header findings for a landing response. HSTS is judged on `https:` only. */
export function inspectHeaders(url: URL, headers: Headers, policy: ResolvedProbePolicy = DEFAULT_PROBE_POLICY): Finding[] {
  const findings: Finding[] = [];
  const add = (rule: string, message: string): void => void findings.push(finding(rule, display(url), message));

  const csp = parseCsp(headers.get("content-security-policy"));
  if (csp.length === 0) {
    if (policy.requireCsp) add("PROBE001", "no Content-Security-Policy header");
  } else {
    if (policy.requireCsp && !csp.some((p) => p.has("script-src") || p.has("script-src-elem") || p.has("default-src"))) {
      add("PROBE001", "Content-Security-Policy does not restrict scripts");
    }
    // Every policy is enforced, so a source is allowed only when no policy that restricts scripts leaves it out.
    const allows = (source: string, ...fallbacks: string[]): boolean => {
      const lists = csp.map((p) => fallbacks.map((name) => p.get(name)).find((sources) => sources !== undefined));
      return lists.some((sources) => sources?.includes(source)) && lists.every((sources) => sources === undefined || sources.includes(source));
    };
    // `eval` is governed by script-src; which origins a <script> may load from, by script-src-elem first.
    if (allows("'unsafe-eval'", "script-src", "default-src")) add("PROBE001", "Content-Security-Policy allows 'unsafe-eval' scripts");
    if (allows("*", "script-src-elem", "script-src", "default-src")) add("PROBE001", "Content-Security-Policy allows scripts from any origin (*)");
  }

  if (url.protocol === "https:") {
    const hsts = headers.get("strict-transport-security");
    if (hsts === null) {
      if (policy.requireHsts) add("PROBE002", "no Strict-Transport-Security header");
    } else {
      const maxAge = hstsMaxAge(hsts);
      if (maxAge === null) add("PROBE002", "Strict-Transport-Security has no valid max-age directive");
      else if (maxAge < policy.minHstsMaxAge) add("PROBE002", `Strict-Transport-Security max-age ${maxAge} is below ${policy.minHstsMaxAge}`);
    }
  }

  // A browser that sees an enforced frame-ancestors ignores X-Frame-Options, so the header cannot rescue a wildcard.
  const frameAncestors = csp.map((p) => p.get("frame-ancestors")).filter((sources) => sources !== undefined);
  if (frameAncestors.length > 0) {
    if (frameAncestors.every((sources) => sources.includes("*"))) add("PROBE003", "CSP frame-ancestors allows any origin (*)");
  } else {
    const xfo = headers.get("x-frame-options")?.trim().toLowerCase();
    if (xfo !== "deny" && xfo !== "sameorigin") add("PROBE003", "no X-Frame-Options (DENY or SAMEORIGIN) and no CSP frame-ancestors");
  }

  if (headers.get("x-content-type-options")?.trim().toLowerCase() !== "nosniff") add("PROBE004", "X-Content-Type-Options is not nosniff");

  // A comma-separated Referrer-Policy is a fallback list: a browser applies the last value it recognises.
  const referrer = headers.get("referrer-policy");
  let effective: string | undefined;
  for (const token of (referrer ?? "").split(",")) {
    const name = token.trim().toLowerCase();
    if (REFERRER_POLICIES.has(name)) effective = name;
  }
  if (effective === undefined) add("PROBE005", referrer === null ? "no Referrer-Policy header" : "Referrer-Policy names no recognised policy");
  else if (effective === "unsafe-url") add("PROBE005", "Referrer-Policy is unsafe-url");

  if (policy.requirePermissionsPolicy && !headers.has("permissions-policy")) add("PROBE006", "no Permissions-Policy header");
  return findings;
}

/** The cookie-flag findings for the `Set-Cookie` headers of one response. */
export function inspectCookies(url: URL, setCookies: readonly string[]): Finding[] {
  const findings: Finding[] = [];
  for (const cookie of setCookies) {
    const [pair, ...attributes] = cookie.split(";");
    const flags = new Map<string, string>();
    for (const attribute of attributes) {
      const [key, value = ""] = attribute.split("=");
      flags.set(key.trim().toLowerCase(), value.trim().toLowerCase());
    }
    const target = `${display(url)} cookie ${pair.split("=")[0].trim()}`;
    const sameSite = flags.get("samesite");
    if (!flags.has("secure")) {
      if (sameSite === "none") findings.push(finding("PROBE011", target, "SameSite=None without Secure"));
      else if (url.protocol === "https:") findings.push(finding("PROBE011", target, "missing Secure on an https response"));
    }
    if (!flags.has("httponly")) findings.push(finding("PROBE012", target, "missing HttpOnly"));
    if (sameSite === undefined) findings.push(finding("PROBE012", target, "missing SameSite"));
    else if (!SAME_SITE.has(sameSite)) findings.push(finding("PROBE012", target, "SameSite is not Strict, Lax or None"));
  }
  return findings;
}

// Response bodies are attacker-controlled: every pattern below is anchored or bounded so it cannot backtrack badly.
// Each file signature starts at the first byte that is not blank, and none can start with `<`. So the body alone
// decides: an HTML page (an SPA catch-all, a soft 404) never matches, whatever its Content-Type says, and a real
// file is not excused by being labelled `text/html`.
const SENSITIVE_PATHS = [
  { path: "/.env", what: "dotenv file", exposed: /^(?:[ \t\r]*(?:#[^\n]*)?\n)*[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=/ },
  { path: "/.git/HEAD", what: "git repository", exposed: /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/ },
];
const isSourcemap = (res: Fetched): boolean => res.status === 200 && /^\s*\{/.test(res.body) && /"version"\s*:\s*3\b/.test(res.body) && /"sources"\s*:/.test(res.body);

const SCRIPT_OPEN = /<script(?=[\s/])/gi;
const ATTRIBUTE = /[\s/]*([^\s"'<>=/]+)(?:\s*=\s*(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s>]{0,2000})))?/y;

/**
 * The `src` of every `<script>` start tag that has one, in document order. Attributes are read one at a time,
 * so `data-src` is a different attribute and a `src=` inside another attribute's value is only text.
 */
function* scriptSources(html: string): Generator<string> {
  for (const open of html.matchAll(SCRIPT_OPEN)) {
    ATTRIBUTE.lastIndex = open.index + open[0].length;
    for (let attribute = ATTRIBUTE.exec(html); attribute !== null; attribute = ATTRIBUTE.exec(html)) {
      if (attribute[1].toLowerCase() !== "src") continue;
      yield attribute[2] ?? attribute[3] ?? attribute[4] ?? "";
      break;
    }
  }
}

/**
 * One `GET` over `node:http(s)`. The socket's resolver answers with `addresses` and nothing else, so the
 * connection cannot land on an address the guard never saw; the URL still supplies `Host`, SNI and the name the
 * certificate is verified against. Up to `maxBytes` of the body is read, then the connection is dropped.
 */
function pinnedGet({ url, addresses, headers, signal, maxBytes, wantBody }: Outgoing): Promise<Answer> {
  const lookup: LookupFunction = (_hostname, options, callback) => {
    if (options.all) callback(null, addresses);
    else callback(null, addresses[0].address, addresses[0].family);
  };
  // `Promise.withResolvers` needs Node 22; `engines` still admits Node 20.
  return new Promise((done, fail) => {
    const request = url.protocol === "https:" ? httpsRequest : httpRequest;
    const req = request(url, { method: "GET", agent: false, headers, signal, lookup }, (res) => {
      const answer: Answer = { status: res.statusCode ?? 0, headers: new Headers(), body: "" };
      try {
        for (let i = 0; i < res.rawHeaders.length; i += 2) answer.headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
      } catch (err) {
        // `Headers` is stricter than the HTTP parser about what a field may hold; such a response is unusable.
        res.destroy();
        return fail(err);
      }
      const chunks: Buffer[] = [];
      const finish = (): void => {
        res.destroy();
        answer.body = Buffer.concat(chunks).toString("utf8");
        done(answer);
      };
      if (!wantBody || REDIRECT.has(answer.status)) return finish();
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        chunks.push(chunk.subarray(0, maxBytes - size));
        size += chunk.byteLength;
        if (size >= maxBytes) finish();
      });
      res.on("end", finish);
      res.on("error", fail);
    });
    req.on("error", fail);
    req.end();
  });
}

/** Up to `maxBytes` of the body as text; the rest is never read and the connection is dropped. */
async function readCapped(res: Response, maxBytes: number): Promise<string> {
  if (res.body === null) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  for (let size = 0; size < maxBytes; ) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value.subarray(0, maxBytes - size));
    size += value.byteLength;
  }
  await reader.cancel();
  return Buffer.concat(chunks).toString("utf8");
}

/** The same request through an injected `fetch`. */
async function fetchGet(request: typeof fetch, { url, headers, signal, maxBytes, wantBody }: Outgoing): Promise<Answer> {
  const res = await request(url, { method: "GET", redirect: "manual", signal, headers });
  let body = "";
  if (wantBody && !REDIRECT.has(res.status)) body = await readCapped(res, maxBytes);
  else await res.body?.cancel();
  return { status: res.status, headers: res.headers, body };
}

function loadProbePolicy(options: ProbeOptions): { policy: ProbePolicyFile; file: string } {
  if (options.policy !== undefined) {
    const text = readRegularFile(resolve(options.policy), options.policy);
    if (text === null) throw new ConfigError(`--policy: ${options.policy} does not exist`);
    return { policy: parseProbePolicy(text, options.policy), file: options.policy };
  }
  const text = readRegularFile(join(options.dir ?? ".", POLICY_FILE), POLICY_FILE);
  const policy = text === null ? { probe: DEFAULT_PROBE_POLICY, suppressions: [], maxSuppressionDays: 0 } : parseProbePolicy(text);
  return { policy, file: POLICY_FILE };
}

/**
 * Passively inspects a deployed URL: `GET` requests only, every URL checked by the SSRF guard first and its
 * connection pinned to the addresses the guard cleared, every request bounded by the timeout and the byte cap.
 * A URL that cannot be probed is a `ConfigError`.
 */
export async function probe(options: ProbeOptions): Promise<Report> {
  const timeout = options.timeout === undefined ? 8000 : assertLimit(options.timeout, "timeout", MAX_TIMEOUT);
  const maxBytes = options.maxBytes === undefined ? 262_144 : assertLimit(options.maxBytes, "maxBytes");
  const { policy, file } = loadProbePolicy(options);
  const rules = policy.probe;
  const transport = options.fetch === undefined ? pinnedGet : fetchGet.bind(null, options.fetch);
  if (!URL.canParse(options.url)) throw new ConfigError("not a valid URL");
  const start = new URL(options.url);

  // A host is resolved once and every request to it reuses that answer. Only addresses are remembered: the
  // guard still judges each URL's scheme and credentials, which an origin does not show.
  const resolved = new Map<string, Promise<LookupAddress[]>>();
  const lookup = options.lookup ?? systemLookup;
  const target: TargetOptions = {
    ...options,
    lookup: (hostname) => {
      let addresses = resolved.get(hostname);
      if (addresses === undefined) resolved.set(hostname, (addresses = lookup(hostname)));
      return addresses;
    },
  };

  // Aborted by the first secondary request to fail, so the others stop instead of running out their deadlines.
  const siblings = new AbortController();
  const get = async (url: URL, extraHeaders: Record<string, string> = {}, wantBody = true): Promise<Fetched> => {
    // The deadline starts before resolution and is the one clock for everything that follows.
    // A ref'd timer (cleared on settle) keeps Node 20's event loop alive if a lookup stalls.
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), timeout);
    const signal = AbortSignal.any([deadline.signal, siblings.signal]);
    try {
      const addresses = await assertProbeTarget(url, target, signal);
      if ((target.allowLoopback || target.allowPrivate) && addresses.some(({ address }) => classifyAddress(address) === "public")) {
        target.allowLoopback = false;
        target.allowPrivate = false;
      }
      const headers = { accept: "*/*", "accept-encoding": "identity", "user-agent": `rimlatch/${VERSION}`, ...extraHeaders };
      return { url, ...(await transport({ url, addresses, headers, signal, maxBytes, wantBody })) };
    } catch (err) {
      if (err instanceof ConfigError) throw err;
      if (deadline.signal.aborted) throw new ConfigError(`${display(url)}: timed out after ${timeout}ms`);
      const error = err as NodeJS.ErrnoException & { cause?: { code?: string } };
      throw new ConfigError(`${display(url)}: cannot reach (${error.cause?.code ?? error.code ?? error.message})`);
    } finally {
      clearTimeout(timer);
    }
  };

  const findings: Finding[] = [];
  let landing: Fetched;
  for (let hop = 0, url = start; ; hop++) {
    const res = await get(url);
    if (rules.checkCookies) findings.push(...inspectCookies(url, res.headers.getSetCookie()));
    const location = REDIRECT.has(res.status) ? res.headers.get("location") : null;
    if (location === null) {
      landing = res;
      break;
    }
    if (hop === MAX_REDIRECTS) throw new ConfigError(`${display(start)}: more than ${MAX_REDIRECTS} redirects`);
    if (!URL.canParse(location, url.href)) throw new ConfigError(`${display(url)}: redirects to an invalid URL`);
    const next = new URL(location, url);
    if (start.protocol === "https:" && url.protocol === "https:" && next.protocol === "http:") {
      findings.push(finding("PROBE002", display(url), "HTTPS downgraded to HTTP"));
    }
    url = next;
  }
  const origin = landing.url.origin;
  findings.push(...inspectHeaders(landing.url, landing.headers, rules));

  const checks: Promise<void>[] = [];
  if (rules.checkSensitivePaths) {
    for (const { path, what, exposed } of SENSITIVE_PATHS) {
      if (matchesAny(rules.ignorePaths, path)) continue;
      checks.push(
        get(new URL(path, origin)).then((res) => {
          if (res.status === 200 && exposed.test(res.body)) findings.push(finding("PROBE007", display(res.url), `${what} is publicly readable`));
        }),
      );
    }

    /** `ref` plus `suffix` as a URL on the landing origin, or `null` when it is elsewhere or ignored. */
    const sameOrigin = (ref: string, suffix: string): URL | null => {
      if (!URL.canParse(ref, landing.url.href)) return null;
      const url = new URL(ref, landing.url);
      url.pathname += suffix;
      url.hash = "";
      return url.origin !== origin || matchesAny(rules.ignorePaths, url.pathname) ? null : url;
    };
    const maps = new Map<string, URL>();
    for (const header of ["sourcemap", "x-sourcemap"]) {
      const ref = landing.headers.get(header);
      const url = ref === null ? null : sameOrigin(ref, "");
      if (url !== null) maps.set(url.href, url);
    }
    // The cap counts distinct scripts: a page that repeats one tag does not use it up.
    const scripts = new Set<string>();
    for (const src of scriptSources(landing.body)) {
      const url = sameOrigin(src, ".map");
      if (url === null) continue;
      maps.set(url.href, url);
      if (scripts.add(url.href).size === MAX_SCRIPTS) break;
    }
    for (const url of maps.values()) {
      checks.push(
        get(url).then((res) => {
          if (isSourcemap(res)) findings.push(finding("PROBE008", display(res.url), "sourcemap is publicly readable"));
        }),
      );
    }
  }
  if (rules.checkCors) {
    checks.push(
      get(landing.url, { origin: UNTRUSTED_ORIGIN }, false).then((res) => {
        const allowOrigin = res.headers.get("access-control-allow-origin")?.trim();
        // The value is case-sensitive: a browser honours `true` and nothing else.
        const credentials = res.headers.get("access-control-allow-credentials")?.trim() === "true";
        const target = display(res.url);
        if (allowOrigin === UNTRUSTED_ORIGIN) {
          if (credentials) findings.push(finding("PROBE009", target, "reflects an untrusted Origin with Access-Control-Allow-Credentials: true"));
          else findings.push(finding("PROBE010", target, "reflects an untrusted Origin in Access-Control-Allow-Origin"));
        } else if (allowOrigin === "*" && credentials) {
          findings.push(finding("PROBE009", target, "invalid CORS combination: Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true (browsers refuse it for credentialed requests)"));
        }
      }),
    );
  }
  // The first failure cancels the rest; it is rethrown only once every request has settled, so none outlives the probe.
  let failure: unknown;
  await Promise.all(
    checks.map((check) =>
      check.catch((err: unknown) => {
        if (siblings.signal.aborted) return;
        failure = err;
        siblings.abort();
      }),
    ),
  );
  if (siblings.signal.aborted) throw failure;

  applySuppressions(findings, policy, options.today ?? new Date().toISOString().slice(0, 10), file, isProbeRule);
  findings.sort(findingOrder);
  return { status: reportStatus(findings), base: null, ratchet: false, probe: { url: display(start), finalUrl: display(landing.url) }, findings };
}

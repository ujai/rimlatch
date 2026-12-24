import ts from "typescript";
import { dottedName, walk } from "../ast.js";
import { isSecretShaped } from "../policy.js";
import { cmp } from "../repo.js";
import type { HeaderRule, TenantCount } from "../types.js";
import { CODE, type Ctx } from "./shared.js";

const SOURCE = /\.(?:[cm]?[jt]sx?|astro)$/;
const MARKUP = /\.(?:html?|astro|[jt]sx)$/;
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
/** Test code never reaches the client bundle: a fixture naming a secret-shaped public key exposes nothing. */
const TEST_PATH = /(?:^|\/)(?:tests?|e2e)\/|\.(?:test|spec)\.[^/]+$/;
/** `NEXT_PUBLIC_*` anywhere; bare `PUBLIC_*` only as an env read, so constants like `PUBLIC_ROUTES` do not count. */
const PUBLIC_ENV = /(?<![A-Za-z0-9_])NEXT_PUBLIC_[A-Z0-9_]+|(?<=\benv(?:\.|\?\.|\[["']))PUBLIC_[A-Z0-9_]+/g;
const ENV_READ = /(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)/g;
const SCRIPT_TAG = /<script\b([^>]*)>/gi;
const SCRIPT_SRC = /\bsrc=\{?["'`](https?:\/\/[^"'`\s]+)/i;
const VERSION_PIN = /@v?\d|\/v?\d+\.\d+\.\d+(?:\/|$)/;
const QUERY_STARTS = new Set(["from", "update", "delete"]);

function parseCsp(value: string): Record<string, string[]> {
  const csp: Record<string, string[]> = {};
  for (const directive of value.split(";")) {
    const [name, ...sources] = directive.trim().split(/\s+/);
    if (name) csp[name.toLowerCase()] = sources.sort(cmp);
  }
  return csp;
}

function applyHeader(rule: HeaderRule, name: string, value: string | null): void {
  if (name === "content-security-policy") {
    if (value !== null) rule.csp = parseCsp(value);
  } else if (name === "strict-transport-security") {
    const maxAge = value === null ? null : /max-age=(\d+)/i.exec(value);
    rule.hstsMaxAge = maxAge ? Number(maxAge[1]) : null;
  } else if (name === "x-frame-options") rule.xfo = value;
  else if (name === "access-control-allow-origin") rule.cors = value;
}

/** Cloudflare Pages `_headers`: a path line, then indented `Name: value` lines (`! Name` removes a header). */
function parseHeadersFile(file: string, text: string): HeaderRule[] {
  const rules: HeaderRule[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const rule = rules[rules.length - 1];
    if (!/^\s/.test(raw)) rules.push({ file, pathPattern: line });
    else if (!rule) continue;
    else if (line.startsWith("!")) applyHeader(rule, line.slice(1).trim().toLowerCase(), null);
    else if (line.includes(":")) {
      const colon = line.indexOf(":");
      applyHeader(rule, line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
    }
  }
  return rules;
}

function scanScripts(ctx: Ctx, file: string, text: string): void {
  for (const tag of text.matchAll(SCRIPT_TAG)) {
    const src = SCRIPT_SRC.exec(tag[1])?.[1];
    if (!src || !URL.canParse(src)) continue;
    const url = new URL(src);
    ctx.scriptOrigins.push({ origin: url.origin, file, pinnedCdn: VERSION_PIN.test(url.pathname), hasSri: /\bintegrity=/i.test(tag[1]) });
  }
}

/**
 * Counts Drizzle query chains on tenant tables under `src/`, split by whether a `.where(...)` in the chain
 * mentions an owner column. Purely syntactic: it proves a predicate is present, not that it is correct.
 */
function tenantQueries(ctx: Ctx): Record<string, TenantCount> | undefined {
  const tables = ctx.policy.tenantTables;
  if (tables.length === 0) return undefined;
  const owners = new Set(ctx.policy.tenantOwnerColumns);
  const counts: Record<string, TenantCount> = Object.fromEntries(tables.map((t) => [t, { scoped: 0, unscoped: 0 }]));
  for (const file of ctx.repo.files) {
    if (!/(?:^|\/)src\//.test(file) || !CODE.test(file) || TEST_FILE.test(file)) continue;
    const text = ctx.repo.read(file);
    if (!tables.some((t) => text.includes(t))) continue;
    walk(ctx.sf(file), (node) => {
      if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return;
      if (!QUERY_STARTS.has(node.expression.name.text) || node.arguments.length === 0) return;
      const table = dottedName(node.arguments[0])?.split(".").pop();
      if (table === undefined || !(table in counts)) return;
      let scoped = false;
      for (let link: ts.Node = node; ts.isPropertyAccessExpression(link.parent) && ts.isCallExpression(link.parent.parent); link = link.parent.parent) {
        if (link.parent.name.text !== "where") continue;
        for (const arg of link.parent.parent.arguments) {
          walk(arg, (n) => {
            if (ts.isIdentifier(n) && owners.has(n.text)) scoped = true;
          });
        }
      }
      counts[table][scoped ? "scoped" : "unscoped"]++;
    });
  }
  return counts;
}

/** Framework-independent signals. Returns the tenant counts and the secret-shaped private env names read by source. */
export function extractSignals(ctx: Ctx): { tenantQueries?: Record<string, TenantCount>; privateEnvKeys: string[] } {
  const privateEnvKeys = new Set<string>();
  for (const file of ctx.repo.files) {
    if (/(?:^|\/)_headers$/.test(file)) ctx.headers.push(...parseHeadersFile(file, ctx.repo.read(file)));
    if (SOURCE.test(file)) {
      const text = ctx.repo.read(file);
      if (!TEST_PATH.test(file)) for (const match of text.matchAll(PUBLIC_ENV)) ctx.publicEnvKeys.add(match[0]);
      for (const match of text.matchAll(ENV_READ)) {
        if (!/^(?:NEXT_)?PUBLIC_/.test(match[1]) && isSecretShaped(match[1])) privateEnvKeys.add(match[1]);
      }
    }
    if (MARKUP.test(file)) scanScripts(ctx, file, ctx.repo.read(file));
  }
  return { tenantQueries: tenantQueries(ctx), privateEnvKeys: [...privateEnvKeys].sort(cmp) };
}

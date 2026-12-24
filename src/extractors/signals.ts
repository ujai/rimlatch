import ts from "typescript";
import { dottedName, walk } from "../ast.js";
import { isSecretShaped } from "../policy.js";
import { cmp } from "../repo.js";
import type { HeaderRule, TenantCount } from "../types.js";
import { CODE, type Ctx } from "./shared.js";

const SOURCE = /\.(?:[cm]?[jt]sx?|astro)$/;
const MARKUP = /\.(?:html?|astro|[jt]sx)$/;
/** Markup in which `{...}` is an expression. In `.html` a brace is an ordinary character. */
const BRACED = /\.(?:astro|[jt]sx)$/;
const TEST_PATH = /(?:^|\/)(tests?|e2e|app|pages)\//;
function isTest(file: string): boolean {
  if (/\.(?:test|spec)\.[^/]+$/.test(file)) return true;
  const first = TEST_PATH.exec(file)?.[1];
  return first !== undefined && first !== "app" && first !== "pages";
}
/** `NEXT_PUBLIC_*` anywhere; bare `PUBLIC_*` only as an env read, so constants like `PUBLIC_ROUTES` do not count. */
const PUBLIC_ENV = /(?<!\w)NEXT_PUBLIC_\w+|(?<=\benv(?:\.|\?\.|\[["']))PUBLIC_\w+/g;
const ENV_READ = /(?:process\.env|import\.meta\.env)\.([A-Za-z]\w*)/g;
const SCRIPT_OPEN = /<script(?=[\s/>])/gi;
const ATTRIBUTE_GAP = /[\s/]+/y;
const ATTRIBUTE_NAME = /[^\s"'<>=/]+/y;
/** In braced markup a `{` or `}` is never part of a name: it opens or closes an expression. */
const BRACED_ATTRIBUTE_NAME = /[^\s"'<>=/{}]+/y;
const ATTRIBUTE_EQUALS = /\s*=\s*/y;
const BARE_VALUE = /[^\s>]+/y;
/** A JSX `{expression}` that does not close within this many characters is not read, and neither is the rest of its tag. */
const JSX_LIMIT = 2048;
const JSX_STRING = /^\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`)\s*$/;
/** One integrity token: the algorithm, its base64 or base64url digest, and the `?options` a browser ignores. */
const SRI_TOKEN = /^(sha(?:256|384|512))-([A-Za-z0-9+/_-]+={0,2})(?:\?[\x21-\x7e]*)?$/;
const SRI_BYTES: Record<string, number> = { sha256: 32, sha384: 48, sha512: 64 };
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

/**
 * A digest-shape check on `integrity`: at least one token names SHA-256, SHA-384 or SHA-512 and carries canonical
 * base64 that decodes to exactly that digest's length. Any other token pins nothing: a browser ignores one it
 * cannot parse and loads the script unchecked, and a truncated or padded-out digest can match no file at all.
 * The digest is never compared with the script, so a well-formed digest of the wrong file has the shape too.
 */
function hasDigestShape(integrity: string): boolean {
  return integrity.split(/\s+/).some((token) => {
    const match = SRI_TOKEN.exec(token);
    if (match === null) return false;
    const digest = match[2].replaceAll("-", "+").replaceAll("_", "/");
    const bytes = Buffer.from(digest, "base64");
    return bytes.length === SRI_BYTES[match[1]] && bytes.toString("base64") === digest;
  });
}

/**
 * Index of the `}` closing the JSX expression opened at `open`; -1 when it is unbalanced or too long. A string
 * inside it is skipped to its closing quote, a backslash escaping the character after it.
 */
function jsxClose(text: string, open: number): number {
  const limit = Math.min(text.length, open + JSX_LIMIT);
  let depth = 0;
  for (let i = open; i < limit; i++) {
    const ch = text[i];
    if (ch === "{") depth++;
    else if (ch === "}") {
      if (--depth === 0) return i;
    } else if (ch === '"' || ch === "'" || ch === "`") {
      for (i++; i < limit && text[i] !== ch; i++) if (text[i] === "\\") i++;
    }
  }
  return -1;
}

/**
 * Reads every `<script` start tag one attribute at a time, in a single pass over `text`: the scan for the next tag
 * resumes where the last one ended, and a quote that never closes can only be looked for once, so malformed markup
 * of any size costs time linear in its length. A quoted value may hold `>`, as in HTML. In JSX, TSX and Astro files
 * a `{expression}` is skipped as a whole; it yields a value only when it is one string literal with no `${}`, and is
 * otherwise present but unreadable (`null`), which is neither a third-party `src` nor an integrity token. An
 * expression that does not close within `JSX_LIMIT` ends the reading of its own tag: what follows may be the inside
 * of the expression, where an attribute-like `a="` would pair with a quote in a later tag and hide it. The
 * attributes read before it are kept and the scan for the next tag resumes just past its `{`, so each tag costs at
 * most one failed look-ahead. In HTML a brace is an ordinary character, in an attribute name as in a value.
 */
function scanScripts(ctx: Ctx, file: string, text: string): void {
  const braced = BRACED.test(file);
  const attributeName = braced ? BRACED_ATTRIBUTE_NAME : ATTRIBUTE_NAME;
  SCRIPT_OPEN.lastIndex = 0;
  for (let open = SCRIPT_OPEN.exec(text); open !== null; open = SCRIPT_OPEN.exec(text)) {
    let at = open.index + open[0].length;
    // The first occurrence of an attribute wins, as in a browser, whether or not its value could be read.
    let src: string | null | undefined;
    let integrity: string | null | undefined;
    /** The value of the expression opening at `at`, moving `at` past it; `undefined`, with `at` past its `{`, when it cannot be read. */
    const expression = (): string | null | undefined => {
      const close = jsxClose(text, at);
      if (close === -1) {
        at++;
        return undefined;
      }
      const literal = JSX_STRING.exec(text.slice(at + 1, close));
      at = close + 1;
      const value = literal === null ? null : (literal[1] ?? literal[2] ?? literal[3]);
      return literal?.[3]?.includes("${") ? null : value;
    };
    while (at < text.length && text[at] !== ">") {
      ATTRIBUTE_GAP.lastIndex = at;
      if (ATTRIBUTE_GAP.test(text)) {
        at = ATTRIBUTE_GAP.lastIndex;
        continue;
      }
      if (braced && text[at] === "{") {
        if (expression() === undefined) break;
        continue;
      }
      attributeName.lastIndex = at;
      const name = attributeName.exec(text)?.[0].toLowerCase();
      // Read before the next sticky match moves it: lower-casing can change a name's length.
      const afterName = attributeName.lastIndex;
      if (name === undefined) {
        // A stray quote, `=` or `<`: not an attribute, and not the end of the tag.
        at++;
        continue;
      }
      at = afterName;
      let value: string | null | undefined = "";
      ATTRIBUTE_EQUALS.lastIndex = at;
      if (ATTRIBUTE_EQUALS.test(text)) {
        at = ATTRIBUTE_EQUALS.lastIndex;
        const first = text[at];
        if (braced && first === "{") {
          value = expression();
          if (value === undefined) break;
        } else if (first === '"' || first === "'") {
          const close = text.indexOf(first, at + 1);
          value = close === -1 ? undefined : text.slice(at + 1, close);
          at = close === -1 ? at + 1 : close + 1;
        } else {
          BARE_VALUE.lastIndex = at;
          value = BARE_VALUE.exec(text)?.[0] ?? "";
          at += value.length;
        }
      }
      if (value === undefined) continue;
      if (name === "src" && src === undefined) src = value === null ? null : value.trim();
      if (name === "integrity" && integrity === undefined) integrity = value;
    }
    SCRIPT_OPEN.lastIndex = at;
    if (!src || !/^(?:https?:)?\/\//i.test(src)) continue;
    const href = src.startsWith("//") ? `https:${src}` : src;
    if (!URL.canParse(href)) continue;
    const url = new URL(href);
    ctx.scriptOrigins.push({ origin: url.origin, file, pinnedCdn: VERSION_PIN.test(url.pathname), hasSri: hasDigestShape(integrity ?? "") });
  }
}

/**
 * Counts Drizzle query chains on tenant tables, split by whether a `.where(...)` in the chain
 * mentions an owner column. Purely syntactic: it proves a predicate is present, not that it is correct.
 */
function tenantQueries(ctx: Ctx): Record<string, TenantCount> | undefined {
  const tables = ctx.policy.tenantTables;
  if (tables.length === 0) return undefined;
  const owners = new Set(ctx.policy.tenantOwnerColumns);
  const counts: Record<string, TenantCount> = Object.fromEntries(tables.map((t) => [t, { scoped: 0, unscoped: 0 }]));
  for (const file of ctx.repo.files) {
    if (!CODE.test(file) || isTest(file)) continue;
    const text = ctx.repo.read(file);
    if (!tables.some((t) => text.includes(t))) continue;
    walk(ctx.sf(file), (node) => {
      if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return;
      if (!QUERY_STARTS.has(node.expression.name.text) || node.arguments.length === 0) return;
      const table = dottedName(node.arguments[0])?.split(".").pop();
      if (table === undefined || !Object.hasOwn(counts, table)) return;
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
      if (!isTest(file)) for (const match of text.matchAll(PUBLIC_ENV)) ctx.publicEnvKeys.add(match[0]);
      for (const match of text.matchAll(ENV_READ)) {
        if (!/^(?:NEXT_)?PUBLIC_/.test(match[1]) && isSecretShaped(match[1])) privateEnvKeys.add(match[1]);
      }
    }
    if (MARKUP.test(file)) scanScripts(ctx, file, ctx.repo.read(file));
  }
  return { tenantQueries: tenantQueries(ctx), privateEnvKeys: [...privateEnvKeys].sort(cmp) };
}

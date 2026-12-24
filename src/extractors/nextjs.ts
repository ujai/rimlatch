import ts from "typescript";
import { exportsOf, localDecls, propName, STAR_EXPORT, str, symbolCalls, unwrap, walk } from "../ast.js";
import { sortedUnique } from "../repo.js";
import type { Guard } from "../types.js";
import { addCorsRule, addEntry, CODE, HTTP_METHODS, projectRoots, type Ctx } from "./shared.js";

const CONFIG = /^next\.config\.[cm]?[jt]s$/;
const ROUTE = /^(?:src\/)?app\/(?:(.*)\/)?route\.[cm]?[jt]sx?$/;
/** The file's base name is also the export Next.js runs: `proxy` from `proxy.*`, `middleware` from `middleware.*`. */
const PROXY_NAMES = ["proxy", "middleware"];
/** The default `pageExtensions`: Next.js looks for the proxy under no other. A custom `pageExtensions` is not read. */
const PROXY_EXTENSIONS = ["tsx", "ts", "jsx", "js"];
const MATCH_ALL = "/:path*";
/** Recorded for a matcher that is not a string literal: it is in the lock so a change shows, and it covers nothing. */
const DYNAMIC_MATCHER = "<dynamic>";
/** Suffix recorded on an object matcher with `has`, `missing` or any other condition: it runs only for some requests. */
const CONDITIONAL = " (conditional)";
const MATCHER_LIMIT = 512;

/** `(group)` and `@slot` segments never appear in the URL. */
const routePath = (dirs: string | undefined): string =>
  `/${(dirs ?? "").split("/").filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith("@")).join("/")}`;

function matcherText(item: ts.Node): string {
  if (!ts.isObjectLiteralExpression(item)) return str(item) ?? DYNAMIC_MATCHER;
  let source: string | undefined;
  let conditional = false;
  for (const prop of item.properties) {
    if (ts.isPropertyAssignment(prop) && propName(prop.name) === "source") source = str(prop.initializer);
    else conditional = true;
  }
  return source === undefined ? DYNAMIC_MATCHER : conditional ? source + CONDITIONAL : source;
}

/**
 * `config.matcher` of a proxy/middleware file. Next.js runs the proxy on every path only when no matcher is declared;
 * a matcher this cannot read is recorded as such, never widened to match-all. Keys are read in order, as JavaScript
 * evaluates them: a spread or a computed key (`[key]: ...`) may set `matcher`, so it replaces whatever came before it.
 */
function proxyMatchers(sf: ts.SourceFile): string[] {
  const exported = exportsOf(sf);
  const config = exported.get("config");
  if (!config) return [exported.has(STAR_EXPORT) ? DYNAMIC_MATCHER : MATCH_ALL];
  const object = unwrap(config);
  if (!ts.isObjectLiteralExpression(object)) return [DYNAMIC_MATCHER];
  let matchers: string[] | undefined;
  for (const prop of object.properties) {
    const unreadable = ts.isSpreadAssignment(prop) || (prop.name !== undefined && ts.isComputedPropertyName(prop.name));
    if (!unreadable && !(prop.name && propName(prop.name) === "matcher")) continue;
    if (unreadable || !ts.isPropertyAssignment(prop)) {
      matchers = [DYNAMIC_MATCHER];
      continue;
    }
    const value = unwrap(prop.initializer);
    matchers = (ts.isArrayLiteralExpression(value) ? [...value.elements] : [value]).map((item) => matcherText(unwrap(item)));
  }
  return matchers ? sortedUnique(matchers) : [MATCH_ALL];
}

const LITERAL_SEGMENT = /^[A-Za-z0-9._~-]+$/;
const PARAM_SEGMENT = /^:[A-Za-z_]\w*$/;
/** Tails that match any remainder, the empty one included: `:path*`, `*`, `(.*)`, `:path(.*)`. */
const REST_SEGMENT = /^(?::[A-Za-z_]\w*\*|\*|(?::[A-Za-z_]\w*)?\(\.\*\))$/;
const ONE_OR_MORE_SEGMENT = /^:[A-Za-z_]\w*\+$/;
const OPTIONAL_SEGMENT = /^:[A-Za-z_]\w*\?$/;

/**
 * Whether `matcher` runs on every URL the route at `target` can serve. Matchers are compared segment by segment
 * and never compiled to a `RegExp`: only literals, `:param`, and one trailing `:param*`, `:param+`, `:param?`,
 * `*` or `(.*)` are understood. Anything else (lookaheads, alternations, conditions) covers nothing.
 */
function matcherCovers(matcher: string, target: string): boolean {
  if (matcher.length > MATCHER_LIMIT || !matcher.startsWith("/")) return false;
  const want = matcher.split("/").slice(1).filter((s, i, all) => s !== "" || i < all.length - 1);
  const have = target.split("/").filter((s) => s !== "");
  const catchAll = (s: string): boolean => s.startsWith("[...") || s.startsWith("[[...");
  for (let i = 0; i < want.length; i++) {
    const segment = want[i];
    const rest = have.slice(i);
    if (i === want.length - 1) {
      if (REST_SEGMENT.test(segment)) return true;
      if (ONE_OR_MORE_SEGMENT.test(segment)) return rest.length > 0 && !rest[0].startsWith("[[...");
      if (OPTIONAL_SEGMENT.test(segment)) return rest.length === 0 || (rest.length === 1 && !catchAll(rest[0]));
    }
    if (rest.length === 0 || catchAll(rest[0])) return false;
    if (PARAM_SEGMENT.test(segment)) continue;
    if (!LITERAL_SEGMENT.test(segment) || segment !== rest[0]) return false;
  }
  return have.length === want.length;
}

const isUseServer = (sf: ts.SourceFile): boolean => {
  const first = sf.statements[0];
  return first !== undefined && ts.isExpressionStatement(first) && str(first.expression) === "use server";
};

/** Every key of `env:` in next.config is inlined into the client bundle, whatever it is called. */
function configEnvKeys(sf: ts.SourceFile): string[] {
  const keys: string[] = [];
  walk(sf, (node) => {
    if (ts.isPropertyAssignment(node) && propName(node.name) === "env" && ts.isObjectLiteralExpression(node.initializer)) {
      for (const prop of node.initializer.properties) {
        const key = prop.name && propName(prop.name);
        if (key) keys.push(key);
      }
    }
  });
  return keys;
}

export function extractNextjs(ctx: Ctx): void {
  const roots = projectRoots(ctx.repo, CONFIG, "next");
  if (roots.length === 0) return;
  ctx.adapters.add("nextjs");

  for (const root of roots) {
    // A proxy only counts as a guard when it calls a declared guard symbol: a header-setting proxy protects nothing.
    const guarding: { file: string; matchers: string[] }[] = [];
    // Next.js reads the proxy from beside `app/` or `pages/`: in `src/` only when the project root holds neither.
    // A proxy file at the other level never runs, so it is no proxy and is left out of the lock.
    const holds = (dir: string): boolean => ctx.repo.files.some((f) => f.startsWith(`${root}${dir}/`));
    const beside = !holds("app") && !holds("pages") && (holds("src/app") || holds("src/pages")) ? "src/" : "";
    const found = PROXY_NAMES.flatMap((name) => PROXY_EXTENSIONS.map((ext) => ({ name, file: `${root}${beside}${name}.${ext}` }))).filter((p) => ctx.repo.has(p.file));
    for (const { name, file } of found) {
      const sf = ctx.sf(file);
      const matchers = proxyMatchers(sf);
      ctx.proxies.push({ file, matchers });
      // Next.js runs one proxy. It refuses `proxy.*` beside `middleware.*`, and which of two extensions it would
      // pick is not for this to guess: competing files are all recorded and none is credited as a guard.
      if (found.length > 1) continue;
      // The guard has to be reachable from the function Next.js runs, not merely written somewhere in the file:
      // the export named after the file, or the default export. `export function middleware` in `proxy.ts` never runs.
      const exported = exportsOf(sf);
      const handler = exported.get(name) ?? exported.get("default");
      if (handler && symbolCalls(handler, ctx.policy.guardSymbols, localDecls(sf)).size > 0) guarding.push({ file, matchers });
    }

    for (const file of ctx.repo.files) {
      if (!file.startsWith(root)) continue;
      const rel = file.slice(root.length);
      if (CONFIG.test(rel)) for (const key of configEnvKeys(ctx.sf(file))) ctx.publicEnvKeys.add(key);
      const route = ROUTE.exec(rel);
      if (!route) continue;
      const target = routePath(route[1]);
      const proxyGuards = guarding
        .filter((p) => p.matchers.some((m) => matcherCovers(m, target)))
        .map((p): Guard => ({ symbol: `proxy:${p.file}`, via: "proxy" }));
      const exported = exportsOf(ctx.sf(file));
      for (const method of HTTP_METHODS) {
        const handler = exported.get(method) ?? exported.get(STAR_EXPORT);
        if (handler) addEntry(ctx, { kind: "route", framework: "nextjs", method, target, file, rendered: "server", routing: "file" }, handler, proxyGuards);
      }
      addCorsRule(ctx, file, target);
    }
  }

  for (const file of ctx.repo.files) {
    if (!CODE.test(file) || !ctx.repo.read(file).includes("use server")) continue;
    const sf = ctx.sf(file);
    if (!isUseServer(sf)) continue;
    for (const [name, node] of exportsOf(sf)) {
      addEntry(ctx, { kind: "server-action", framework: "nextjs", method: "POST", target: `action:${file}#${name}`, file, rendered: "server", routing: "file" }, node);
    }
  }
}

import ts from "typescript";
import { exportsOf, localDecls, propName, STAR_EXPORT, str, symbolCalls, unwrap, walk } from "../ast.js";
import { sortedUnique } from "../repo.js";
import type { Guard } from "../types.js";
import { addCorsRule, addEntry, CODE, HTTP_METHODS, projectRoots, type Ctx } from "./shared.js";

const CONFIG = /^next\.config\.[cm]?[jt]s$/;
const ROUTE = /^(?:src\/)?app\/(?:(.*)\/)?route\.[cm]?[jt]sx?$/;
/** Route exports Next.js runs. It answers `HEAD` and `OPTIONS` itself only when the file exports neither. */
const ROUTE_METHODS = [...HTTP_METHODS, "HEAD", "OPTIONS"];
/** A Pages Router API file, relative to `pages/api/`, under the default `pageExtensions`. */
const PAGES_API_FILE = /^(.+)\.(?:tsx|ts|jsx|js)$/;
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

/**
 * Whether `statements`, a file's or a function body's, hold a `"use server"` directive: a statement that is one
 * plain string literal, in the directive prologue. Other directives may come first (`"use strict"; "use server";`).
 * A template literal or a parenthesised string is no directive, and nothing after the first other statement is.
 */
function hasUseServer(statements: readonly ts.Statement[]): boolean {
  for (const st of statements) {
    if (!ts.isExpressionStatement(st) || !ts.isStringLiteral(st.expression)) return false;
    if (st.expression.text === "use server") return true;
  }
  return false;
}

type InlineAction = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction;

/** Whether `node` is a function whose body opens with a `"use server"` directive. */
const isInlineAction = (node: ts.Node): node is InlineAction =>
  (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) && node.body !== undefined && ts.isBlock(node.body) && hasUseServer(node.body.statements);

/**
 * Server actions declared inside a file that is not itself `"use server"`. Each is named after its function, or
 * the variable or property it is assigned to; the first action to declare a name keeps it as written. A name
 * declared again gets `-2`, `-3` in source order, and an unnamed action `anonymous-1`, `anonymous-2`, each skipping
 * any name already taken in the file: a property literally called `anonymous-1` or `save-2` keeps its name and the
 * generated one moves on, so no two actions ever share a target. Never a line number: the lock must not move with
 * a comment. Each action is read on its own: its body, and the calls that wrap it and nothing beside it in them.
 */
function addInlineActions(ctx: Ctx, file: string, sf: ts.SourceFile): void {
  const actions: { node: InlineAction; top: ts.Node; declared: string | undefined }[] = [];
  walk(sf, (node) => {
    if (!isInlineAction(node)) return;
    // `const save = withAuth(async () => { "use server"; ... })`: the wrapping calls are read with the function.
    let top: ts.Node = node;
    while (ts.isCallExpression(top.parent) && top.parent.arguments.some((arg) => arg === top)) top = top.parent;
    const holder = top.parent;
    const declared =
      !ts.isArrowFunction(node) && node.name
        ? node.name.text
        : ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)
          ? holder.name.text
          : ts.isPropertyAssignment(holder)
            ? propName(holder.name)
            : undefined;
    actions.push({ node, top, declared });
  });
  const names = new Set<string>();
  const keepsName = new Set<InlineAction>();
  for (const { node, declared } of actions) {
    if (declared === undefined || names.has(declared)) continue;
    names.add(declared);
    keepsName.add(node);
  }
  const next = new Map<string | undefined, number>();
  for (const { node, top, declared } of actions) {
    let name = declared;
    if (name === undefined || !keepsName.has(node)) {
      const stem = declared ?? "anonymous";
      let n = next.get(declared) ?? (declared === undefined ? 1 : 2);
      while (names.has(`${stem}-${n}`)) n++;
      next.set(declared, n + 1);
      name = `${stem}-${n}`;
      names.add(name);
    }
    addEntry(ctx, { kind: "server-action", framework: "nextjs", method: "POST", target: `action:${file}#${name}`, file, rendered: "server", routing: "file" }, top, [], node);
  }
}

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

    // Next.js serves `pages/` from the project root when it is there, and from `src/` only otherwise.
    const pagesApi = `${holds("pages") ? "" : "src/"}pages/api/`;
    for (const file of ctx.repo.files) {
      if (!file.startsWith(root)) continue;
      const rel = file.slice(root.length);
      if (CONFIG.test(rel)) for (const key of configEnvKeys(ctx.sf(file))) ctx.publicEnvKeys.add(key);
      const route = ROUTE.exec(rel);
      const api = route || !rel.startsWith(pagesApi) || rel.endsWith(".d.ts") ? null : PAGES_API_FILE.exec(rel.slice(pagesApi.length));
      if (!route && !api) continue;
      const exported = exportsOf(ctx.sf(file));
      // An API file is `/api/<its path>`, an `index` file its directory; the default export answers every method.
      const target = route ? routePath(route[1]) : `/api/${api![1]}`.replace(/\/index$/, "");
      const handlers = route
        ? ROUTE_METHODS.map((method) => [method, exported.get(method) ?? exported.get(STAR_EXPORT)] as const)
        : [["ALL", exported.get("default")] as const];
      const proxyGuards = guarding
        .filter((p) => p.matchers.some((m) => matcherCovers(m, target)))
        .map((p): Guard => ({ symbol: `proxy:${p.file}`, via: "proxy" }));
      for (const [method, handler] of handlers) {
        if (handler) addEntry(ctx, { kind: "route", framework: "nextjs", method, target, file, rendered: "server", routing: "file" }, handler, proxyGuards);
      }
      if (route || exported.has("default")) addCorsRule(ctx, file, target);
    }
  }

  for (const file of ctx.repo.files) {
    if (!CODE.test(file) || !ctx.repo.read(file).includes("use server")) continue;
    const sf = ctx.sf(file);
    if (!hasUseServer(sf.statements)) {
      addInlineActions(ctx, file, sf);
      continue;
    }
    for (const [name, node] of exportsOf(sf)) {
      addEntry(ctx, { kind: "server-action", framework: "nextjs", method: "POST", target: `action:${file}#${name}`, file, rendered: "server", routing: "file" }, node);
    }
  }
}

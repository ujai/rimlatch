import ts from "typescript";
import { dottedName, exportsOf, localDecls, STAR_EXPORT, symbolCalls, unwrap, walk } from "../ast.js";
import type { Guard } from "../types.js";
import { addCorsRule, type Ctx } from "./shared.js";

/**
 * A code file under the first `functions/` directory of its path; the prefix before it is the project root. The
 * extensions are the ones Pages compiles into a route: `.cjs`, `.cts` and `.mts` files are never served.
 */
const FUNCTION_FILE = /^((?:[^/]+\/)*?)functions\/(.+)\.(?:mjs|js|ts|tsx|jsx)$/;
/** A `functions/` directory below the repo root is a Pages project only beside one of these. */
const ROOT_MARKERS = ["package.json", "wrangler.toml", "wrangler.jsonc", "wrangler.json"];
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|e2e)\/|\.(?:test|spec|d)\.[^/]+$/;
/** Pages reads a proxy from either base name. */
const MIDDLEWARE = new Set(["_middleware", "_middleware_"]);
const ANY_METHOD = "onRequest";
/** Export names are case-sensitive: Pages runs `onRequestGet`, never `onRequestGET` or `onrequestget`. */
const HANDLERS: [name: string, method: string][] = [
  [ANY_METHOD, "ALL"],
  ["onRequestGet", "GET"],
  ["onRequestPost", "POST"],
  ["onRequestPut", "PUT"],
  ["onRequestPatch", "PATCH"],
  ["onRequestDelete", "DELETE"],
  ["onRequestHead", "HEAD"],
  ["onRequestOptions", "OPTIONS"],
];
/** Operators whose right-hand side runs only for some values of the left: `a && b`, `a ??= b`. */
const SHORT_CIRCUIT = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

/** Whether `node` is a call that hands the request on: `next()`, `context.next()`. */
function delegates(node: ts.Node): boolean {
  if (!ts.isCallExpression(node)) return false;
  const name = dottedName(node.expression);
  return name === "next" || (name?.endsWith(".next") ?? false);
}

type Helpers = ReadonlyMap<string, ts.Node>;

/**
 * Whether the call `call` can hand the request on without being `next()` itself: its callee or one of its arguments
 * is a function holding a `next()` call. That is a helper called or handed over by name, an IIFE, or a callback
 * written in place.
 */
function runsNext(call: ts.CallExpression, helpers: Helpers, seen = new Set<ts.Node>()): boolean {
  const reaches = (part: ts.Node): boolean => {
    const node = unwrap(part);
    const fn = ts.isIdentifier(node) ? helpers.get(node.text) : ts.isFunctionLike(node) ? node : undefined;
    return fn !== undefined && holdsNext(fn, helpers, seen);
  };
  return reaches(call.expression) || call.arguments.some(reaches);
}

/** Whether `node` holds a `next()` call, or a call that `runsNext`. Read in full, the functions nested in it included: where they run is not followed. */
function holdsNext(node: ts.Node, helpers: Helpers, seen: Set<ts.Node>): boolean {
  if (seen.has(node)) return false;
  seen.add(node);
  let found = false;
  walk(node, (n) => {
    found ||= ts.isCallExpression(n) && (delegates(n) || runsNext(n, helpers, seen));
  });
  return found;
}

/** `locals` and the functions declared under `body`, by name: a call in a handler may name either. A nested name comes first. */
function withDeclared(body: ts.Node, locals: Helpers): Helpers {
  let helpers: Map<string, ts.Node> | undefined;
  walk(body, (n) => {
    if (!(ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n)) || !n.name || !ts.isIdentifier(n.name)) return;
    const fn = ts.isFunctionDeclaration(n) ? n : n.initializer && unwrap(n.initializer);
    if (fn && ts.isFunctionLike(fn)) (helpers ??= new Map(locals)).set(n.name.text, fn);
  });
  return helpers ?? locals;
}

/**
 * Whether `node` holds a `return`, a `next()` call or a call that `runsNext`, of its own and not of a function that
 * is only declared in it: any of them lets a request through.
 */
function leaves(node: ts.Node, helpers: Helpers): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return;
    if (ts.isReturnStatement(n) || delegates(n) || (ts.isCallExpression(n) && runsNext(n, helpers))) found = true;
    else ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

/**
 * Whether a middleware function calls a guard symbol on every request before it lets it through. The code is
 * read in the order it runs. A guard call counts where every request reaches it: not in a branch of an `if`, a
 * `switch`, a ternary or a loop, not on the right of `&&`, `||`, `??` or their assignments (`&&=`, `||=`, `??=`),
 * not in or after the `?.` of an optional chain (`ctx.auth?.requireUser()` calls nothing when `auth` is missing),
 * not in a nested function, and not after a statement that can `return` or a `next()` call: by then the route has
 * run. A condition is always evaluated, so `if (!(await requireUser(ctx))) return ...` counts. A same-file helper
 * is followed where it is called. A call that does not guard ends the reading like `next()` when it runs, or is
 * handed, a function holding a `next()` call: a same-file helper or one declared in the handler, by name, an IIFE,
 * a callback written in place, and the helpers those call in turn. In a branch it ends the reading as a `next()`
 * there does: `if (cond) runNext(ctx);` before the guard leaves the guard unreached for some requests.
 */
function guardsEveryRequest(handler: ts.Node, symbols: readonly string[], locals: ReadonlyMap<string, ts.Node>, seen = new Set<ts.Node>()): boolean {
  const fn = unwrap(handler);
  const body = ts.isFunctionLike(fn) ? (fn as ts.FunctionLikeDeclaration).body : undefined;
  if (!body || seen.has(fn)) return false;
  seen.add(fn);
  const helpers = withDeclared(body, locals);
  let guarded = false;
  // Set once a request may already have left the function, by a `return` or through `next()`.
  let left = false;
  const scan = (node: ts.Node): void => {
    if (guarded || left || ts.isFunctionLike(node)) return;
    if (ts.isOptionalChain(node)) {
      let start: ts.Expression = node;
      while (ts.isOptionalChain(start)) start = start.expression;
      scan(start);
    } else if (ts.isCallExpression(node)) {
      // The callee and the arguments are evaluated before the call is made.
      ts.forEachChild(node, scan);
      if (guarded || left) return;
      const name = dottedName(node.expression);
      const callee = unwrap(node.expression);
      const helper = ts.isIdentifier(callee) ? locals.get(callee.text) : undefined;
      if (delegates(node)) left = true;
      else if ((name !== undefined && symbols.some((s) => name === s || name.endsWith(`.${s}`))) || (helper !== undefined && guardsEveryRequest(helper, symbols, locals, seen))) guarded = true;
      else left = runsNext(node, helpers);
      return;
    } else if (ts.isIfStatement(node) || ts.isSwitchStatement(node)) scan(node.expression);
    else if (ts.isTryStatement(node)) scan(node.tryBlock);
    else if (ts.isConditionalExpression(node)) scan(node.condition);
    else if (ts.isBinaryExpression(node) && SHORT_CIRCUIT.has(node.operatorToken.kind)) scan(node.left);
    else if (!ts.isIterationStatement(node, false)) {
      ts.forEachChild(node, scan);
      if (ts.isReturnStatement(node)) left = true;
      return;
    }
    left ||= leaves(node, helpers);
  };
  scan(body);
  return guarded;
}

interface PagesFile {
  file: string;
  /** `functions/` directory path of the file, each segment followed by `/`: `""`, `"api/"`, `"api/[id]/"`. */
  dir: string;
  name: string;
  exported: Map<string, ts.Node>;
}

/**
 * Cloudflare Pages Functions: `functions/**` files exporting `onRequest` or `onRequest<Method>`. A `_middleware.*`
 * or `_middleware_.*` file is a proxy over its directory's subtree, and a guard on the routes below it when it calls
 * a guard symbol on every request. Its CORS posture is recorded over that subtree, as a route's is over its target.
 * A `functions/` directory with no such export (a Firebase project has one too) is not a Pages project.
 */
export function extractCloudflarePages(ctx: Ctx): void {
  const projects = new Map<string, PagesFile[]>();
  for (const file of ctx.repo.files) {
    const match = FUNCTION_FILE.exec(file);
    if (!match || TEST_FILE.test(file.slice(match[1].length))) continue;
    const root = match[1];
    if (root !== "" && !ROOT_MARKERS.some((marker) => ctx.repo.has(root + marker))) continue;
    const exported = exportsOf(ctx.sf(file));
    if (!exported.has(STAR_EXPORT) && !HANDLERS.some(([name]) => exported.has(name))) continue;
    const slash = match[2].lastIndexOf("/") + 1;
    projects.set(root, [...(projects.get(root) ?? []), { file, dir: match[2].slice(0, slash), name: match[2].slice(slash), exported }]);
  }
  if (projects.size === 0) return;
  ctx.adapters.add("cloudflare-pages");
  const guardSymbols = ctx.policy.guardSymbols;

  for (const files of projects.values()) {
    const middleware = new Map<string, PagesFile[]>();
    for (const f of files) if (MIDDLEWARE.has(f.name)) middleware.set(f.dir, [...(middleware.get(f.dir) ?? []), f]);
    for (const [dir, competing] of middleware) {
      for (const m of competing) {
        ctx.proxies.push({ file: m.file, matchers: [`/${dir}*`] });
        addCorsRule(ctx, m.file, `/${dir}*`);
      }
    }

    /** A handler export is one function or an array of them, run in order; an identifier names a same-file one. */
    const chain = (node: ts.Node, locals: ReadonlyMap<string, ts.Node>): ts.Node[] => {
      const value = unwrap(node);
      if (!ts.isArrayLiteralExpression(value)) return [node];
      return value.elements.map((element) => {
        const item = unwrap(element);
        return (ts.isIdentifier(item) ? locals.get(item.text) : undefined) ?? item;
      });
    };
    /**
     * Whether the middleware guards every request of `method`. A proxy is not selected the way a route module is:
     * Pages runs every export of it that matches the request, `onRequest` and the method's own `onRequest<Method>`
     * alike, before the route. One guarding export among the two is enough, so a guarding `onRequest` holds beside
     * an unguarded `onRequestGet`. An `ALL` route answers methods no `onRequest<Method>` names, so only `onRequest`
     * guards it. A route is reached only through the whole chain, so one guarding function in an array is enough.
     */
    const guards = (m: PagesFile, method: string): boolean => {
      if (m.exported.has(STAR_EXPORT)) return false;
      const locals = localDecls(ctx.sf(m.file));
      return HANDLERS.some(([name, served]) => {
        const node = name === ANY_METHOD || served === method ? m.exported.get(name) : undefined;
        return node !== undefined && chain(node, locals).some((fn) => guardsEveryRequest(fn, guardSymbols, locals));
      });
    };

    for (const f of files) {
      if (MIDDLEWARE.has(f.name)) continue;
      const target = `/${f.dir}${f.name === "index" ? "" : f.name}`.replace(/(?<=.)\/$/, "");
      const locals = localDecls(ctx.sf(f.file));
      // Two proxy files in one directory (`_middleware.ts` beside `_middleware.js` or `_middleware_.ts`) compete: which of them Pages runs is not for this to guess, so
      // both are recorded and neither is credited. A middleware above or below them is judged on its own.
      const above = [...middleware].filter(([dir, competing]) => f.dir.startsWith(dir) && competing.length === 1).map(([, competing]) => competing[0]);
      for (const [name, method] of HANDLERS) {
        const handler = f.exported.get(name) ?? f.exported.get(STAR_EXPORT);
        if (!handler) continue;
        const called = (symbols: readonly string[]): Map<string, "inline" | "wrapper"> => {
          const found = new Map<string, "inline" | "wrapper">();
          for (const fn of chain(handler, locals)) {
            for (const [symbol, via] of symbolCalls(fn, symbols, locals)) if (found.get(symbol) !== "inline") found.set(symbol, via);
          }
          return found;
        };
        ctx.entries.push({
          kind: "route",
          framework: "cloudflare-pages",
          method,
          target,
          file: f.file,
          rendered: "server",
          routing: "file",
          guards: [
            ...[...called(guardSymbols)].map(([symbol, via]): Guard => ({ symbol, via })),
            ...above.filter((m) => guards(m, method)).map((m): Guard => ({ symbol: `proxy:${m.file}`, via: "proxy" })),
          ],
          abuseControls: [...called(ctx.policy.abuseControlSymbols).keys()],
        });
      }
      addCorsRule(ctx, f.file, target);
    }
  }
}

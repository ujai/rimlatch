import ts from "typescript";
import { dottedName, localDecls, propName, str, symbolCalls, unwrap, walk } from "../ast.js";
import type { Repo } from "../repo.js";
import type { Adapter, Guard, HeaderRule, ProxyMatcher, ResolvedPolicy, ScriptOrigin, SurfaceEntry, WorkerConfig } from "../types.js";

export const CODE = /\.[cm]?[jt]sx?$/;
export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

export interface Ctx {
  repo: Repo;
  policy: ResolvedPolicy;
  sf(file: string): ts.SourceFile;
  adapters: Set<Adapter>;
  entries: SurfaceEntry[];
  proxies: ProxyMatcher[];
  workers: WorkerConfig[];
  headers: HeaderRule[];
  publicEnvKeys: Set<string>;
  scriptOrigins: ScriptOrigin[];
}

/** Directories (as `""` or `"apps/web/"` prefixes) holding a framework config or depending on the framework. */
export function projectRoots(repo: Repo, config: RegExp, dependency: string): string[] {
  const roots = new Set<string>();
  for (const file of repo.files) {
    const slash = file.lastIndexOf("/") + 1;
    const base = file.slice(slash);
    if (config.test(base)) roots.add(file.slice(0, slash));
    else if (base === "package.json") {
      try {
        const pkg = JSON.parse(repo.read(file)) as Record<string, Record<string, string> | undefined>;
        if (pkg.dependencies?.[dependency] ?? pkg.devDependencies?.[dependency]) roots.add(file.slice(0, slash));
      } catch {
        // An unparsable package.json declares no framework.
      }
    }
  }
  return [...roots].sort();
}

/**
 * Records an entry, reading guards and abuse controls from `node` (a handler, or a whole file when `opaque`). With
 * `handler`, `node` is the outermost call wrapping that function and only its own wrapper chain is read.
 */
export function addEntry(
  ctx: Ctx,
  entry: Omit<SurfaceEntry, "guards" | "abuseControls">,
  node: ts.Node,
  proxyGuards: Guard[] = [],
  handler?: ts.Node,
): void {
  const locals = ts.isSourceFile(node) ? new Map<string, ts.Node>() : localDecls(node.getSourceFile());
  const guards = [...symbolCalls(node, ctx.policy.guardSymbols, locals, handler)].map(([symbol, via]): Guard => ({ symbol, via }));
  const abuseControls = [...symbolCalls(node, ctx.policy.abuseControlSymbols, locals, handler).keys()];
  ctx.entries.push({ ...entry, guards: [...guards, ...proxyGuards], abuseControls });
}

const ALLOW_ORIGIN = "access-control-allow-origin";
const ALLOW_CREDENTIALS = "access-control-allow-credentials";
const ORIGIN_CHECKS = new Set(["includes", "has", "test", "indexOf"]);
const EQUALITY = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
]);

export const isEquality = (node: ts.Node): node is ts.BinaryExpression =>
  ts.isBinaryExpression(node) && EQUALITY.has(node.operatorToken.kind);

/** Values assigned to a response header, via `{ "Name": v }` or `headers.set("Name", v)`. */
function headerValues(sf: ts.SourceFile, header: string): ts.Expression[] {
  const values: ts.Expression[] = [];
  walk(sf, (node) => {
    if (ts.isPropertyAssignment(node) && propName(node.name)?.toLowerCase() === header) values.push(node.initializer);
    else if (ts.isNewExpression(node) && dottedName(node.expression) === "Headers") {
      const init = node.arguments?.[0];
      if (!init || !ts.isArrayLiteralExpression(init)) return;
      for (const pair of init.elements) {
        if (ts.isArrayLiteralExpression(pair) && pair.elements.length === 2 && str(pair.elements[0])?.toLowerCase() === header) values.push(pair.elements[1]);
      }
    } else if (ts.isCallExpression(node) && node.arguments.length >= 2 && str(node.arguments[0])?.toLowerCase() === header) {
      values.push(node.arguments[1]);
    }
  });
  return values;
}

const readsOriginHeader = (node: ts.Node): boolean => {
  let reads = false;
  walk(node, (n) => {
    if (ts.isCallExpression(n) && str(n.arguments[0])?.toLowerCase() === "origin" && dottedName(n.expression)?.endsWith(".get")) reads = true;
  });
  return reads;
};

const mentions = (node: ts.Node, names: ReadonlySet<string>): boolean => {
  let hit = false;
  walk(node, (n) => {
    if (ts.isIdentifier(n) && names.has(n.text)) hit = true;
  });
  return hit;
};

const stops = (st: ts.Statement): boolean =>
  ts.isReturnStatement(st) || ts.isThrowStatement(st) || (ts.isBlock(st) && st.statements.length > 0 && stops(st.statements[st.statements.length - 1]));

/** Worst first: a file is as unsafe as its least safe `Access-Control-Allow-Origin`. Literal origins rank below all of these. */
const CORS_RANK = ["reflect+credentials", "*", "reflect", "dynamic", "allowlist"];
const worse = (a: string | undefined, b: string): string => (a === undefined || CORS_RANK.indexOf(b) < CORS_RANK.indexOf(a) ? b : a);
const ASSIGNMENT = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

/**
 * How a handler file sets `Access-Control-Allow-Origin`: `*`, a literal origin, `dynamic`, or - when the request's
 * `Origin` is echoed back - `allowlist`, `reflect`, or `reflect+credentials`. Every assignment is classified on its
 * own and the worst wins, so a safe branch never hides an unsafe one. An echo is an `allowlist` only when an Origin
 * comparison decides that very value, on the side where the comparison passed: the ternary producing it, the `if`
 * enclosing it, or a guard clause that returns before it. A comparison elsewhere in the file proves nothing about it.
 */
export function corsSignal(sf: ts.SourceFile, abuseControlSymbols: readonly string[]): string | undefined {
  const values = headerValues(sf, ALLOW_ORIGIN);
  if (values.length === 0) return undefined;

  // Every value a name is ever given, in any scope and by declaration or assignment. Names are not resolved to
  // scopes, so a header set from `allow` is judged against all of them and takes the worst.
  const originVars = new Set<string>();
  const bindings = new Map<string, ts.Expression[]>();
  walk(sf, (n) => {
    const declared = ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer ? ([n.name, n.initializer] as const) : undefined;
    const assigned = ts.isBinaryExpression(n) && ts.isIdentifier(n.left) && ASSIGNMENT.has(n.operatorToken.kind) ? ([n.left, n.right] as const) : undefined;
    const [name, value] = declared ?? assigned ?? [];
    if (!name || !value) return;
    if (readsOriginHeader(value)) originVars.add(name.text);
    else bindings.set(name.text, [...(bindings.get(name.text) ?? []), value]);
  });
  const echoes = (node: ts.Node): boolean => readsOriginHeader(node) || mentions(node, originVars);
  const isKnownString = (value: ts.Node): boolean => {
    const node = unwrap(value);
    return str(node) !== undefined || ts.isTemplateExpression(node);
  };
  /** The Origin-checking call `n` makes (`includes`, `has`, ..., or an Origin abuse control), by method name. */
  const originCheckCall = (n: ts.Node): string | undefined => {
    if (!ts.isCallExpression(n)) return undefined;
    const name = dottedName(n.expression) ?? "";
    const method = name.slice(name.lastIndexOf(".") + 1);
    const originControl = /origin/i.test(method) && abuseControlSymbols.some((s) => name === s || name.endsWith(`.${s}`));
    if (originControl) return method;
    if (!ORIGIN_CHECKS.has(method) || !ts.isPropertyAccessExpression(n.expression)) return undefined;
    const arg = n.arguments[0] && unwrap(n.arguments[0]);
    if (!arg || !ts.isIdentifier(arg) || !originVars.has(arg.text)) return undefined;
    if (method === "includes" || method === "indexOf") {
      const receiver = unwrap(n.expression.expression);
      if (isKnownString(receiver)) return undefined;
      if (ts.isIdentifier(receiver) && (originVars.has(receiver.text) || bindings.get(receiver.text)?.some(isKnownString))) return undefined;
    }
    return method;
  };
  const comparesOrigin = (n: ts.BinaryExpression): boolean => {
    const other = ts.isIdentifier(n.left) && originVars.has(n.left.text) ? n.right : ts.isIdentifier(n.right) && originVars.has(n.right.text) ? n.left : undefined;
    return other !== undefined && other.kind !== ts.SyntaxKind.NullKeyword && !(ts.isIdentifier(other) && other.text === "undefined") && str(other) !== "";
  };
  /** 1 when `condition` holding means the Origin passed a check, -1 when it failing does, 0 when it says nothing either way. */
  const verdict = (condition: ts.Expression): number => {
    if (ts.isParenthesizedExpression(condition) || ts.isAwaitExpression(condition)) return verdict(condition.expression);
    if (ts.isPrefixUnaryExpression(condition)) return condition.operator === ts.SyntaxKind.ExclamationToken ? -verdict(condition.operand) : 0;
    if (ts.isCallExpression(condition)) return (originCheckCall(condition) ?? "indexOf") === "indexOf" ? 0 : 1;
    if (!ts.isBinaryExpression(condition)) return 0;
    const op = condition.operatorToken.kind;
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) return verdict(condition.left) === 1 || verdict(condition.right) === 1 ? 1 : 0;
    if (op === ts.SyntaxKind.BarBarToken) return verdict(condition.left) === -1 || verdict(condition.right) === -1 ? -1 : 0;
    const negative = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
    if (isEquality(condition) && comparesOrigin(condition)) return negative ? -1 : 1;
    if (originCheckCall(condition.left) !== "indexOf" && originCheckCall(condition.right) !== "indexOf") return 0;
    // `list.indexOf(origin) !== -1` and its spellings.
    if (negative || op === ts.SyntaxKind.GreaterThanToken || op === ts.SyntaxKind.GreaterThanEqualsToken) return 1;
    return isEquality(condition) || op === ts.SyntaxKind.LessThanToken ? -1 : 0;
  };
  const decidedByCheck = (value: ts.Expression): boolean => {
    let inTernary = false;
    walk(value, (n) => {
      if (!ts.isConditionalExpression(n)) return;
      const passed = verdict(n.condition);
      if ((passed === 1 && !echoes(n.whenFalse)) || (passed === -1 && !echoes(n.whenTrue))) inTernary = true;
    });
    if (inTernary) return true;
    for (let node: ts.Node = value; !ts.isSourceFile(node); node = node.parent) {
      const parent = node.parent;
      if (ts.isIfStatement(parent) && node !== parent.expression && verdict(parent.expression) === (node === parent.thenStatement ? 1 : -1)) return true;
      if (ts.isConditionalExpression(parent) && node !== parent.condition && verdict(parent.condition) === (node === parent.whenTrue ? 1 : -1)) return true;
      if (!ts.isBlock(parent) && !ts.isSourceFile(parent)) continue;
      for (const st of parent.statements) {
        if (st === node) break;
        if (ts.isIfStatement(st) && stops(st.thenStatement) && verdict(st.expression) === -1) return true;
      }
    }
    return false;
  };

  const credentialed = headerValues(sf, ALLOW_CREDENTIALS).some((v) => str(v) !== "false" && v.kind !== ts.SyntaxKind.FalseKeyword);
  let worst: string | undefined;
  let literal: string | undefined;
  for (const value of values) {
    const text = str(value);
    if (text !== undefined && text !== "*") {
      literal ??= text;
      continue;
    }
    // One hop through `const allowOrigin = ...`, so a value built on the line above is judged by how it was built.
    // Each binding is classified on its own and the worst wins: a `"*"` given to the name in one place never
    // stands in for an unchecked echo given to it in another.
    const checked = decidedByCheck(value);
    let signal: string | undefined;
    for (const source of [value, ...(ts.isIdentifier(value) ? (bindings.get(value.text) ?? []) : [])]) {
      if (str(source) === "*") signal = worse(signal, "*");
      else if (echoes(source)) signal = worse(signal, checked || decidedByCheck(source) ? "allowlist" : credentialed ? "reflect+credentials" : "reflect");
    }
    worst = worse(worst, signal ?? "dynamic");
  }
  return worst ?? literal;
}

/** Records the CORS posture of a handler file as a header rule scoped to its entry target. */
export function addCorsRule(ctx: Ctx, file: string, pathPattern: string): void {
  const cors = corsSignal(ctx.sf(file), ctx.policy.abuseControlSymbols);
  if (cors !== undefined) ctx.headers.push({ file, pathPattern, cors });
}

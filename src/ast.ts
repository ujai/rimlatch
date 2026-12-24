import ts from "typescript";

const SCRIPT_KINDS: Record<string, ts.ScriptKind> = {
  tsx: ts.ScriptKind.TSX,
  jsx: ts.ScriptKind.JSX,
  js: ts.ScriptKind.JS,
  mjs: ts.ScriptKind.JS,
  cjs: ts.ScriptKind.JS,
};

/** Syntax-only parse: no program, no type checker, no module resolution. */
export function parse(file: string, text: string): ts.SourceFile {
  const kind = SCRIPT_KINDS[file.slice(file.lastIndexOf(".") + 1)] ?? ts.ScriptKind.TS;
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
}

export function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

/** Text of a string literal or substitution-free template, else undefined. */
export const str = (node: ts.Node | undefined): string | undefined =>
  node && ts.isStringLiteralLike(node) ? node.text : undefined;

export const propName = (name: ts.PropertyName): string | undefined =>
  ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : undefined;

/** `auth.api.getSession` for a callee expression; undefined when it is not a plain dotted path. */
export function dottedName(expr: ts.Node): string | undefined {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = dottedName(expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  if (ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr)) return dottedName(expr.expression);
  return undefined;
}

const localCache = new WeakMap<ts.SourceFile, Map<string, ts.Node>>();

/** Top-level functions and initialised variables of a file, by name. */
export function localDecls(sf: ts.SourceFile): Map<string, ts.Node> {
  let locals = localCache.get(sf);
  if (locals) return locals;
  locals = new Map();
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) locals.set(st.name.text, st);
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.initializer) locals.set(d.name.text, d.initializer);
      }
    }
  }
  localCache.set(sf, locals);
  return locals;
}

const isExported = (st: ts.Statement): boolean =>
  ts.canHaveModifiers(st) && (ts.getModifiers(st)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false);

/** Key `exportsOf` gives an `export * from "..."`: every name may be exported, and nothing about it is visible here. */
export const STAR_EXPORT = "*";

/**
 * Exported value bindings mapped to the node that implements them (function, initializer, or wrapper call).
 * A re-export (`export { GET } from "./handler"`) maps to its own specifier: the binding exists, its body is elsewhere.
 */
export function exportsOf(sf: ts.SourceFile): Map<string, ts.Node> {
  const locals = localDecls(sf);
  const out = new Map<string, ts.Node>();
  const resolve = (node: ts.Node): ts.Node => (ts.isIdentifier(node) ? (locals.get(node.text) ?? node) : node);
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && isExported(st)) {
      const isDefault = ts.getModifiers(st)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword) ?? false;
      if (isDefault) out.set("default", st);
      else if (st.name) out.set(st.name.text, st);
    } else if (ts.isExportAssignment(st) && !st.isExportEquals) out.set("default", resolve(st.expression));
    else if (ts.isVariableStatement(st) && isExported(st)) {
      for (const d of st.declarationList.declarations) {
        const node = d.initializer ? resolve(d.initializer) : d;
        if (ts.isIdentifier(d.name)) out.set(d.name.text, node);
        else if (ts.isObjectBindingPattern(d.name)) {
          for (const el of d.name.elements) if (ts.isIdentifier(el.name)) out.set(el.name.text, node);
        }
      }
    } else if (ts.isExportDeclaration(st) && !st.isTypeOnly) {
      if (!st.exportClause) out.set(STAR_EXPORT, st);
      else if (ts.isNamedExports(st.exportClause)) {
        for (const spec of st.exportClause.elements) {
          if (spec.isTypeOnly) continue;
          out.set(spec.name.text, (st.moduleSpecifier ? undefined : locals.get((spec.propertyName ?? spec.name).text)) ?? spec);
        }
      }
    }
  }
  return out;
}

const matchSymbol = (name: string, symbols: readonly string[]): string | undefined =>
  symbols.find((s) => name === s || name.endsWith(`.${s}`));

const isTransparent = (node: ts.Node): node is ts.ParenthesizedExpression | ts.AsExpression | ts.SatisfiesExpression | ts.NonNullExpression =>
  ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node);

/** `node` without the parentheses and type assertions around it. */
export const unwrap = (node: ts.Node): ts.Node => (isTransparent(node) ? unwrap(node.expression) : node);

/** `fn` with the parentheses and type assertions around it, and the node that uses the result. */
function usage(fn: ts.Node): { node: ts.Node; parent: ts.Node } {
  let node = fn;
  while (isTransparent(node.parent)) node = node.parent;
  return { node, parent: node.parent };
}

/** A function expression that runs where it is written: an IIFE, or a callback handed straight to a call. */
function runsInPlace(fn: ts.Node): boolean {
  const { node, parent } = usage(fn);
  if (!ts.isCallExpression(parent) && !ts.isNewExpression(parent)) return false;
  return parent.expression === node || (parent.arguments?.some((arg) => arg === node) ?? false);
}

/** A function expression its enclosing function returns: what a higher-order wrapper hands back to be run. */
function isReturned(fn: ts.Node): boolean {
  const { node, parent } = usage(fn);
  return ts.isReturnStatement(parent) || (ts.isArrowFunction(parent) && parent.body === node);
}

/**
 * Policy symbols called under `root`. A call written in the handler is `inline`; one reached through a
 * same-file helper, or a symbol wrapping the handler itself (`export const POST = withAuth(...)`), is `wrapper`.
 * Only code that runs with the handler counts. A function nested in it is read when it runs where it is written
 * (an IIFE, a callback handed to a call) or when a call names it; one that is only declared, stored or returned
 * attributes nothing. A same-file helper is followed where it is called, and what it returns only when that result
 * is the handler or is called in turn. Of the arguments to the wrapping call at `root`, only the wrapped handler is
 * followed: a function, or another wrapping call around one. Any other argument is a value, not code the request runs.
 * A whole file (opaque routing) is read in full. With `handler`, a function written inside the calls at `root`
 * (`wrap(other, withAuth(handler))`), every call between the two is a wrapping call and only the argument holding
 * `handler` is read: an argument beside it is another handler's code, or a value, and attributes nothing to this one.
 * Nor is a function declared in such an argument a helper of this handler: a call in it by that name is the file's own
 * function of the name, or none.
 */
export function symbolCalls(
  root: ts.Node,
  symbols: readonly string[],
  locals: ReadonlyMap<string, ts.Node>,
  handler?: ts.Node,
): Map<string, "inline" | "wrapper"> {
  const found = new Map<string, "inline" | "wrapper">();
  if (symbols.length === 0) return found;
  const seen = new Set<ts.Node>([root]);
  /** Calls that wrap the handler: `root`, and a same-file wrapping call handed to one (`withLog(inner)`). */
  const wrapping = new Set<ts.Node>([unwrap(root)]);
  /** The nodes from `handler` up to `root`. */
  const path = new Set<ts.Node>();
  for (let node = handler; node !== undefined && node !== root; node = node.parent) {
    path.add(node);
    if (ts.isCallExpression(node.parent)) wrapping.add(node.parent);
  }
  /** The same-file node behind an argument that is a wrapped handler: a function, or a call wrapping one. */
  const wrappedHandler = (arg: ts.Node, depth = 0): ts.Node | undefined => {
    const expr = unwrap(arg);
    const local = ts.isIdentifier(expr) ? locals.get(expr.text) : undefined;
    const target = local && unwrap(local);
    if (!target) return undefined;
    if (ts.isFunctionLike(target)) return local;
    const wraps = depth < 8 && ts.isCallExpression(target) && target.arguments.some((a) => ts.isFunctionLike(unwrap(a)) || wrappedHandler(a, depth + 1));
    return wraps ? local : undefined;
  };
  /** Visits the children of `node` that are this handler's: of a call wrapping `handler`, the callee and the argument holding it. */
  const eachOwnChild = (node: ts.Node, visitChild: (child: ts.Node) => void): void => {
    const call = handler !== undefined && ts.isCallExpression(node) && wrapping.has(node) ? node : undefined;
    ts.forEachChild(node, (child) => {
      if (call === undefined || child === call.expression || path.has(child)) visitChild(child);
    });
  };
  const visit = (scope: ts.Node, via: "inline" | "wrapper", returnsRun: boolean): void => {
    const body = unwrap(scope);
    const whole = ts.isSourceFile(body);
    // Functions declared in the scope, followed only from a call that names them. A name declared twice is ambiguous.
    const nested = new Map<string, ts.Node | undefined>();
    const declare = (n: ts.Node): void => {
      if (n !== body && (ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n)) && n.name && ts.isIdentifier(n.name)) {
        const fn = ts.isFunctionDeclaration(n) ? n : n.initializer && unwrap(n.initializer);
        if (fn && ts.isFunctionLike(fn)) nested.set(n.name.text, nested.has(n.name.text) ? undefined : fn);
      }
      eachOwnChild(n, declare);
    };
    if (!whole) declare(body);
    const follow = (target: ts.Node | undefined, as: "inline" | "wrapper", resultRuns: boolean): void => {
      if (!target || seen.has(target)) return;
      seen.add(target);
      visit(target, as, resultRuns);
    };
    const scan = (node: ts.Node): void => {
      const call = ts.isCallExpression(node) ? node : undefined;
      const wraps = call !== undefined && wrapping.has(call);
      if (ts.isCallExpression(node)) {
        const name = dottedName(node.expression);
        const hit = name && matchSymbol(name, symbols);
        if (hit && found.get(hit) !== "inline") found.set(hit, wraps ? "wrapper" : via);
        const callee = unwrap(node.expression);
        if (ts.isIdentifier(callee)) {
          const { node: used, parent } = usage(node);
          const resultRuns = wraps || (ts.isCallExpression(parent) && parent.expression === used);
          if (nested.has(callee.text)) follow(nested.get(callee.text), via, resultRuns);
          else follow(locals.get(callee.text), "wrapper", resultRuns);
        }
        if (wraps) {
          for (const arg of node.arguments) {
            const wrapped = handler === undefined || path.has(arg) ? wrappedHandler(arg) : undefined;
            if (!wrapped) continue;
            wrapping.add(unwrap(wrapped));
            follow(wrapped, "wrapper", false);
          }
        }
      }
      eachOwnChild(node, (child) => {
        if (whole || !ts.isFunctionLike(child) || runsInPlace(child) || (returnsRun && isReturned(child))) scan(child);
      });
    };
    scan(body);
  };
  visit(root, "inline", false);
  return found;
}

import { posix, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import ts from "typescript";
import { dottedName, str, walk } from "../ast.js";
import { cmp, ConfigError, isInside, isRecord as isTable, sortedUnique } from "../repo.js";
import type { WorkerConfig } from "../types.js";
import { addCorsRule, addEntry, CODE, HTTP_METHODS, isEquality, type Ctx } from "./shared.js";

type Table = Record<string, unknown>;

/** `wrangler.toml`, and named configs deployed with `--config`: `wrangler.admin.jsonc`, `wrangler.checkout.jsonc`. */
const WRANGLER = /(?:^|\/)wrangler(?:\.[^/]+)?\.(?:toml|jsonc|json)$/;
const WORKER_ENTRY = /(?:^|\/)(?:src\/worker\.[cm]?[jt]s|worker\/[^/]+\.[cm]?[jt]s)$/;
const NOT_AN_ENTRY = /\.(?:d|test|spec)\.[cm]?[jt]s$/;
/**
 * Tried in this order for a `main` written without its extension, then again as `index` files of a directory:
 * the order esbuild, wrangler's bundler, resolves an implicit extension in. It tries no other, so `.mts`, `.cts`,
 * `.mjs` and `.cjs` answer only when `main` spells them out.
 */
const MAIN_EXTENSIONS = [".tsx", ".ts", ".jsx", ".js"];
const BINDING_TABLES: [path: string, type: string][] = [
  ["ai", "ai"],
  ["analytics_engine_datasets", "analytics-engine"],
  ["assets", "assets"],
  ["browser", "browser"],
  ["d1_databases", "d1"],
  ["durable_objects.bindings", "durable-object"],
  ["hyperdrive", "hyperdrive"],
  ["kv_namespaces", "kv"],
  ["queues.producers", "queue"],
  ["r2_buckets", "r2"],
  ["services", "service"],
  ["vectorize", "vectorize"],
];

function parseWrangler(file: string, text: string): Table {
  let config: unknown;
  if (file.endsWith(".toml")) {
    try {
      config = parseToml(text);
    } catch (err) {
      throw new ConfigError(`${file}: invalid TOML (${(err as Error).message.split("\n")[0]})`);
    }
  } else {
    const parsed = ts.parseConfigFileTextToJson(file, text);
    if (parsed.error) throw new ConfigError(`${file}: ${ts.flattenDiagnosticMessageText(parsed.error.messageText, " ")}`);
    config = parsed.config;
  }
  if (!isTable(config)) throw new ConfigError(`${file}: expected a configuration object`);
  return config;
}

function bindings(block: Table): WorkerConfig["bindings"] {
  const out: WorkerConfig["bindings"] = [];
  for (const [path, type] of BINDING_TABLES) {
    const value = path.split(".").reduce<unknown>((v, key) => (isTable(v) ? v[key] : undefined), block);
    for (const item of Array.isArray(value) ? value : [value]) {
      const name = isTable(item) ? (item.binding ?? item.name) : undefined;
      if (typeof name === "string") out.push({ type, name });
    }
  }
  return out.sort((a, b) => cmp(a.type, b.type) || cmp(a.name, b.name));
}

/** `workers_dev` and `preview_urls` inherit from the top level; `vars` and bindings never do. */
function workerConfig(file: string, env: string, block: Table, top: Table): WorkerConfig {
  // Unset means enabled for a Worker. Pages projects have no workers.dev route to enable.
  const unset = typeof top.pages_build_output_dir !== "string";
  const flag = (key: string): boolean => {
    const value = block[key] ?? top[key];
    return typeof value === "boolean" ? value : unset;
  };
  const name = block.name ?? top.name;
  return {
    file,
    env,
    ...(typeof name === "string" ? { name } : {}),
    workersDev: flag("workers_dev"),
    previewUrls: flag("preview_urls"),
    varKeys: isTable(block.vars) ? Object.keys(block.vars).sort(cmp) : [],
    bindings: bindings(block),
  };
}

/**
 * The tracked source file a wrangler `main` names, relative to its config. Wrangler's bundler also takes a path
 * without its extension, or a directory with an `index` file. `undefined` when no tracked code file answers: a path
 * outside the repo, a build artefact that is not committed, or a file that is not code. Such a Worker keeps its
 * config in the lock and has no entry. An absolute `main` is refused before it is joined, which would otherwise
 * turn `/src/index.ts` into the repo's own `src/index.ts`.
 */
function resolveMain(ctx: Ctx, config: string, main: string): string | undefined {
  if (posix.isAbsolute(main)) return undefined;
  const path = posix.join(posix.dirname(config), main);
  if (path === ".." || path.startsWith("../")) return undefined;
  const candidates = [path, ...MAIN_EXTENSIONS.map((ext) => path + ext), ...MAIN_EXTENSIONS.map((ext) => posix.join(path, `index${ext}`))];
  return candidates.find((file) => CODE.test(file) && ctx.repo.has(file));
}

const isModuleWorker = (sf: ts.SourceFile): boolean =>
  sf.statements.some((st) => ts.isExportAssignment(st)) || /\baddEventListener\(\s*["']fetch["']/.test(sf.text);

const isMethodRef = (node: ts.Node): boolean => /(?:^|\.)method$/.test(dottedName(node) ?? "");

/** Whether `node` answers 405 and stops: the only shape accepted as "every other method is refused". */
function rejects405(node: ts.Node): boolean {
  let status = false;
  let stops = false;
  walk(node, (n) => {
    if (ts.isNumericLiteral(n) && n.text === "405") status = true;
    else if (ts.isReturnStatement(n) || ts.isThrowStatement(n)) stops = true;
  });
  return status && stops;
}

/** Methods named by a condition built only from `method !== "X"` joined with `&&`; undefined for any other shape. */
function onlyMethodInequalities(node: ts.Expression): string[] | undefined {
  if (ts.isParenthesizedExpression(node)) return onlyMethodInequalities(node.expression);
  if (!ts.isBinaryExpression(node)) return undefined;
  const op = node.operatorToken.kind;
  if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
    const left = onlyMethodInequalities(node.left);
    const right = onlyMethodInequalities(node.right);
    return left && right ? [...left, ...right] : undefined;
  }
  if (op !== ts.SyntaxKind.ExclamationEqualsEqualsToken && op !== ts.SyntaxKind.ExclamationEqualsToken) return undefined;
  const literal = isMethodRef(node.left) ? str(node.right) : isMethodRef(node.right) ? str(node.left) : undefined;
  return literal === undefined ? undefined : [literal.toUpperCase()];
}

/** Router calls that serve any method, or mount handlers this cannot see: `app.all("*")`, `app.use(...)`, `app.route("/api", sub)`. */
const CATCH_ALL_CALLS = new Set(["ALL", "USE", "ON", "ROUTE", "MOUNT"]);

/** The variable a route call registers on: `app` in `app.get(...)`, and in `const app = new Hono().get(...).post(...)`. */
function routeOwner(call: ts.CallExpression & { expression: ts.PropertyAccessExpression }): string | undefined {
  let receiver = call.expression.expression;
  while (ts.isCallExpression(receiver) && ts.isPropertyAccessExpression(receiver.expression)) receiver = receiver.expression.expression;
  if (ts.isIdentifier(receiver)) return receiver.text;
  let top: ts.Node = call;
  while (ts.isPropertyAccessExpression(top.parent) && ts.isCallExpression(top.parent.parent)) top = top.parent.parent;
  const declaration = top.parent;
  return ts.isVariableDeclaration(declaration) && declaration.initializer === top && ts.isIdentifier(declaration.name) ? declaration.name.text : undefined;
}

/**
 * HTTP methods a Worker serves. Branching on a method (`request.method === "GET"`, `case "GET":`, a route call such
 * as `app.get("/x")`) names it but says nothing about the others, so the catch-all `ALL` entry stays. It is dropped
 * only when the file visibly refuses the rest: a guard clause `if (request.method !== "POST") return ...405...`
 * placed directly in a function body, a `switch (request.method)` whose `default:` answers 405, or a default-exported
 * router: an identifier the file registers explicit method routes on (`app.get(...)`, `router.post(...)`) and no
 * catch-all (`.all`, `.use`, `.on`, a mounted sub-router). A default-exported identifier with no such registrations
 * is an ordinary handler object and keeps `ALL`.
 */
function workerMethods(sf: ts.SourceFile): string[] {
  const branched: string[] = [];
  const allowed: string[] = [];
  const routed: string[] = [];
  const registered: string[] = [];
  let closed = false;
  let catchAll = false;
  const exported = sf.statements.find(ts.isExportAssignment)?.expression;
  const router = exported && ts.isIdentifier(exported) ? exported.text : undefined;
  walk(sf, (node) => {
    if (isEquality(node)) {
      const literal = str(node.left) ?? str(node.right);
      if (literal && (isMethodRef(node.left) || isMethodRef(node.right))) branched.push(literal.toUpperCase());
    } else if (ts.isIfStatement(node) && ts.isBlock(node.parent) && ts.isFunctionLike(node.parent.parent)) {
      const methods = onlyMethodInequalities(node.expression);
      if (methods && rejects405(node.thenStatement)) {
        allowed.push(...methods);
        closed = true;
      }
    } else if (ts.isSwitchStatement(node) && isMethodRef(node.expression)) {
      for (const clause of node.caseBlock.clauses) {
        if (ts.isDefaultClause(clause)) closed ||= rejects405(clause);
        else branched.push((str(clause.expression) ?? "").toUpperCase());
      }
    } else if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const call = node as ts.CallExpression & { expression: ts.PropertyAccessExpression };
      const method = call.expression.name.text.toUpperCase();
      if (str(node.arguments[0])?.startsWith("/")) routed.push(method);
      if (router !== undefined && routeOwner(call) === router) {
        if (HTTP_METHODS.includes(method)) registered.push(method);
        else if (CATCH_ALL_CALLS.has(method)) catchAll = true;
      }
    }
  });
  const known = (methods: string[]): string[] => sortedUnique(methods).filter((m) => HTTP_METHODS.includes(m) || m === "ALL");
  const isRouter = registered.length > 0 && !catchAll;
  const listed = closed
    ? known([...allowed, ...branched, ...routed, ...registered].filter((m) => m !== "ALL"))
    : isRouter
      ? known([...registered, ...routed, ...branched])
      : [];
  // Nothing recognisable left (a HEAD-only guard, a handler object, a router with a catch-all): keep `ALL` rather than no entry.
  return listed.length > 0 ? listed : known([...branched, ...routed, ...registered, "ALL"]);
}

/** A missing main normally means untracked code. A path into a skipped directory must not look missing. */
function checkPaths(ctx: Ctx, file: string, block: Table): void {
  if (!ctx.repo.skillLinks.length) return;
  const assets = isTable(block.assets) ? block.assets.directory : block.assets;
  for (const [key, value] of [["main", block.main], ["assets.directory", assets], ["pages_build_output_dir", block.pages_build_output_dir]] as const) {
    if (typeof value !== "string" || !value) continue;
    const path = resolve(ctx.repo.dir, posix.dirname(file), value.replaceAll("\\", "/"));
    for (const link of ctx.repo.skillLinks) {
      const alias = resolve(ctx.repo.dir, link);
      if (isInside(alias, path)) {
        throw new ConfigError(`${file}: refusing ${key} through symlinked directory ${link}`);
      }
    }
  }
}

export function extractCloudflare(ctx: Ctx): void {
  const entryFiles = new Set<string>();
  for (const file of ctx.repo.files) {
    if (WRANGLER.test(file)) {
      const top = parseWrangler(file, ctx.repo.read(file));
      const envs = isTable(top.env) ? Object.entries(top.env).filter((e): e is [string, Table] => isTable(e[1])) : [];
      for (const [env, block] of [["default", top] as [string, Table], ...envs]) {
        checkPaths(ctx, file, block);
        ctx.workers.push(workerConfig(file, env, block, top));
        const main = typeof block.main === "string" && block.main !== "" ? resolveMain(ctx, file, block.main) : undefined;
        if (main !== undefined) entryFiles.add(main);
      }
    } else if (WORKER_ENTRY.test(file) && !NOT_AN_ENTRY.test(file) && isModuleWorker(ctx.sf(file))) {
      entryFiles.add(file);
    }
  }
  if (ctx.workers.length > 0 || entryFiles.size > 0) ctx.adapters.add("cloudflare-worker");

  for (const file of entryFiles) {
    const sf = ctx.sf(file);
    const target = `worker:${file}`;
    // Routing inside a Worker is opaque, so guards and abuse controls are attributed file-wide.
    for (const method of workerMethods(sf)) {
      addEntry(ctx, { kind: "worker", framework: "cloudflare-worker", method, target, file, rendered: "server", routing: "opaque" }, sf);
    }
    addCorsRule(ctx, file, target);
  }
}

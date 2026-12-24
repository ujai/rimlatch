import ts from "typescript";
import { dottedName, exportsOf, propName, STAR_EXPORT, str, unwrap, walk } from "../ast.js";
import { addCorsRule, addEntry, HTTP_METHODS, projectRoots, type Ctx } from "./shared.js";

const CONFIG = /^astro\.config\.[cm]?[jt]s$/;
const ENDPOINT = /^src\/pages\/(.+)\.[cm]?[jt]s$/;
const ACTIONS = /^src\/actions\/.+\.[cm]?[jt]s$/;
const VERBS = [...HTTP_METHODS, "ALL"];

/** Assume server rendering when the config could override Astro's static default. */
function configOutput(ctx: Ctx, root: string): "static" | "server" {
  for (const file of ctx.repo.files) {
    if (!file.startsWith(root) || !CONFIG.test(file.slice(root.length))) continue;
    const exported = exportsOf(ctx.sf(file)).get("default");
    if (!exported) return "server";
    let config = unwrap(exported);
    if (ts.isCallExpression(config) && dottedName(config.expression) === "defineConfig" && config.arguments.length) config = unwrap(config.arguments[0]);
    if (!ts.isObjectLiteralExpression(config)) return "server";
    for (const property of config.properties) {
      if (ts.isSpreadAssignment(property) || ts.isComputedPropertyName(property.name)) return "server";
      if (propName(property.name) === "output" && (!ts.isPropertyAssignment(property) || str(unwrap(property.initializer)) !== "static")) return "server";
    }
  }
  return "static";
}

/** `server.checkout.create` -> `checkout.create`: the property path leading to a `defineAction()` call. */
function actionName(call: ts.Node): string {
  const names: string[] = [];
  for (let node = call.parent; node && !ts.isSourceFile(node); node = node.parent) {
    if ((ts.isPropertyAssignment(node) || ts.isVariableDeclaration(node)) && (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name))) {
      names.unshift(node.name.text);
    }
  }
  if (names[0] === "server") names.shift();
  return names.join(".") || "default";
}

export function extractAstro(ctx: Ctx): void {
  const roots = projectRoots(ctx.repo, CONFIG, "astro");
  if (roots.length === 0) return;
  ctx.adapters.add("astro");

  for (const root of roots) {
    const serverByDefault = configOutput(ctx, root) === "server";
    for (const file of ctx.repo.files) {
      if (!file.startsWith(root) || file.endsWith(".d.ts")) continue;
      const rel = file.slice(root.length);
      const endpoint = ENDPOINT.exec(rel);
      if (endpoint) {
        const exported = exportsOf(ctx.sf(file));
        const prerender = exported.get("prerender")?.kind;
        const server = prerender === ts.SyntaxKind.FalseKeyword || (prerender !== ts.SyntaxKind.TrueKeyword && serverByDefault);
        const target = `/${endpoint[1]}`.replace(/\/index$/, "") || "/";
        for (const method of VERBS) {
          const handler = exported.get(method) ?? exported.get(STAR_EXPORT);
          if (handler) addEntry(ctx, { kind: "route", framework: "astro", method, target, file, rendered: server ? "server" : "static", routing: "file" }, handler);
        }
        addCorsRule(ctx, file, target);
      } else if (ACTIONS.test(rel)) {
        walk(ctx.sf(file), (node) => {
          if (!ts.isCallExpression(node) || dottedName(node.expression) !== "defineAction") return;
          addEntry(ctx, { kind: "server-action", framework: "astro", method: "POST", target: `action:${file}#${actionName(node)}`, file, rendered: "server", routing: "file" }, node);
        });
      }
    }
  }
}

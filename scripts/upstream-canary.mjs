#!/usr/bin/env node
/**
 * Upstream canary: does rimlatch still see a known surface, and have TypeScript, Next.js, Astro or wrangler moved
 * away from what its extractors read? Run weekly by `.github/workflows/upstream-canary.yml`.
 *
 *   node scripts/upstream-canary.mjs                   fixture recall, then the upstream drift checks
 *   node scripts/upstream-canary.mjs --fixtures-only   fixture recall alone: offline, nothing is installed
 *
 * Needs `npm run build` first: fixture recall runs the CLI in `dist/`.
 *
 * 1. Fixture recall. A temporary git repository holds one small app per adapter. `rimlatch snapshot` runs in it
 *    and every entry, proxy and Worker config listed under `expect` below must be in the lock, field for field.
 * 2. Upstream drift. The newest releases of `UPSTREAM` are installed above the fixture repository, without
 *    install scripts, and then:
 *    - the Next.js and Astro fixture apps must typecheck against them, so a renamed export, signature or config
 *      key in a file shape the extractors read shows up here first;
 *    - `wrangler deploy --dry-run`, which needs no account and deploys nothing, must accept the Worker fixture's
 *      `wrangler.jsonc`;
 *    - a copy of rimlatch must typecheck and pass its suite on TypeScript 6, the last major with the classic
 *      JavaScript compiler API. CI runs the 6 in `package-lock.json`; this runs the newest 6, which the range in
 *      `package.json` lets an install resolve. TypeScript 7 dropped `createSourceFile` from the main export and
 *      is declined for now (MAINTENANCE.md).
 *
 * Full runs execute the downloaded upstream compilers locally.
 *
 * Nothing is written inside the repository: every install and copy lands under `os.tmpdir()`, which is removed on
 * the way out, and no upstream install script is run.
 *
 * Exit codes: 0 pass; 1 a fixture surface was missed or an upstream drift check failed; 2 usage, a missing build,
 * or an install that could not be completed.
 */
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";

const USAGE = "usage: node scripts/upstream-canary.mjs [--fixtures-only]";
const ROOT = realpathSync(fileURLToPath(new URL("..", import.meta.url)));
const LOCK_FILE = "rimlatch.lock.json";
/** What the drift checks follow, always at `@latest`. */
const UPSTREAM = ["typescript", "next", "astro", "wrangler"];
/** TypeScript 6 is the last major with the classic JavaScript compiler API rimlatch uses. */
const RIMLATCH_COMPILER = "typescript@6";
/** Types the Next.js fixture is checked against. `next` ships neither; a Next.js app installs both beside it. */
const TYPE_SUPPORT = ["@types/node", "@types/react"];
/** What rimlatch's own typecheck and suite read. `action.yml` is there because `test/action.test.ts` runs its script. */
const RIMLATCH_FILES = ["src", "test", "tsconfig.json", "package.json", "package-lock.json", "action.yml"];
const NPM_INSTALL = ["install", "--no-audit", "--no-fund", "--ignore-scripts"];
/** Lines of a failed check's output that are printed; the rest is counted. */
const OUTPUT_LINES = 20;
/** Inherited variables that would point fixture git or upstream tools at another checkout or runner files. */
const STRIPPED_ENV = [
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_COMMON_DIR",
  "GIT_PREFIX",
  "GITHUB_ENV",
  "GITHUB_PATH",
  "GITHUB_OUTPUT",
  "GITHUB_STEP_SUMMARY",
];

const POLICY = {
  schemaVersion: 1,
  guardSymbols: ["auth.api.getSession", "requireUser"],
  abuseControlSymbols: ["verifyTurnstile", "rateLimit"],
  publicRoutes: [],
  suppressions: [],
};

const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
const inline = (symbol) => ({ symbol, via: "inline" });
const proxied = (file) => ({ symbol: `proxy:${file}`, via: "proxy" });
/** One lock entry, as `src/types.ts` shapes it. Only a Worker routes in code. */
const entry = (framework, kind, method, target, file, guards = [], abuseControls = []) => ({
  kind,
  framework,
  method,
  target,
  file,
  rendered: "server",
  routing: kind === "worker" ? "opaque" : "file",
  guards,
  abuseControls,
});

const NEXT_APP = "apps/web";
const NEXT_PROXY = `${NEXT_APP}/proxy.ts`;
const NEXT_ROUTE = `${NEXT_APP}/app/api/orders/route.ts`;
const NEXT_ACTIONS = `${NEXT_APP}/app/actions.ts`;
const NEXT_PAGE = `${NEXT_APP}/app/orders/page.tsx`;
const NEXT_LEGACY = `${NEXT_APP}/pages/api/legacy.ts`;
const ASTRO_APP = "apps/site";
const ASTRO_HEALTH = `${ASTRO_APP}/src/pages/api/health.ts`;
const ASTRO_ACTIONS = `${ASTRO_APP}/src/actions/index.ts`;
const PAGES_PROXY = "apps/shop/functions/_middleware.ts";
const PAGES_ROUTE = "apps/shop/functions/api/items.ts";
const WORKER_APP = "apps/api";
const WORKER_CONFIG = `${WORKER_APP}/wrangler.jsonc`;
const WORKER_MAIN = `${WORKER_APP}/src/index.ts`;

/**
 * One app per adapter: the files it is made of, and what the lock must hold for them. Guards are in lock order.
 * The bodies of the guard and abuse control helpers are stand-ins: rimlatch reads where they are called.
 */
const SURFACES = [
  {
    adapter: "nextjs",
    files: {
      [`${NEXT_APP}/package.json`]: json({
        name: "web",
        private: true,
        dependencies: { next: "^16.0.0", react: "^19.0.0", "react-dom": "^19.0.0" },
        devDependencies: { "@types/node": "^24.0.0", "@types/react": "^19.0.0", typescript: "^5.9.0" },
      }),
      [`${NEXT_APP}/tsconfig.json`]: json({
        compilerOptions: {
          target: "ES2017",
          lib: ["dom", "dom.iterable", "esnext"],
          allowJs: true,
          skipLibCheck: true,
          strict: true,
          noEmit: true,
          esModuleInterop: true,
          module: "esnext",
          moduleResolution: "bundler",
          resolveJsonModule: true,
          isolatedModules: true,
          jsx: "react-jsx",
          plugins: [{ name: "next" }],
          paths: { "@/*": ["./*"] },
        },
        include: ["**/*.ts", "**/*.tsx"],
        exclude: ["node_modules"],
      }),
      [`${NEXT_APP}/next.config.ts`]: `import type { NextConfig } from "next";

const config: NextConfig = { reactStrictMode: true };

export default config;
`,
      [`${NEXT_APP}/lib/security.ts`]: `export interface User {
  id: string;
}

type RequestHeaders = Pick<Headers, "get">;

export const auth = {
  api: {
    async getSession({ headers }: { headers: RequestHeaders }): Promise<{ user: User } | null> {
      const id = /(?:^|; )session=([^;]+)/.exec(headers.get("cookie") ?? "")?.[1];
      return id ? { user: { id } } : null;
    },
  },
};

export async function requireUser(headers: RequestHeaders): Promise<User> {
  const session = await auth.api.getSession({ headers });
  if (!session) throw new Error("Unauthorised");
  return session.user;
}

export async function rateLimit(request: Request): Promise<void> {
  if (request.headers.has("x-rate-limited")) throw new Error("Too many requests");
}
`,
      [`${NEXT_APP}/lib/orders.ts`]: `export interface Order {
  id: string;
  userId: string;
  status: "open" | "cancelled" | "archived";
}

const orders: Order[] = [];

export const listOrders = (userId: string): Order[] => orders.filter((order) => order.userId === userId);

export function createOrder(userId: string): Order {
  const order: Order = { id: crypto.randomUUID(), userId, status: "open" };
  orders.push(order);
  return order;
}

export function setStatus(userId: string, id: string, status: Order["status"]): void {
  const order = orders.find((candidate) => candidate.userId === userId && candidate.id === id);
  if (order) order.status = status;
}
`,
      [NEXT_PROXY]: `import { NextResponse, type NextRequest, type ProxyConfig } from "next/server";
import { auth } from "./lib/security";

export async function proxy(request: NextRequest) {
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  return NextResponse.next();
}

export const config: ProxyConfig = { matcher: ["/api/:path*"] };
`,
      [NEXT_ROUTE]: `import { createOrder, listOrders } from "@/lib/orders";
import { rateLimit, requireUser } from "@/lib/security";

export async function GET(request: Request) {
  const user = await requireUser(request.headers);
  return Response.json(listOrders(user.id));
}

export async function POST(request: Request) {
  const user = await requireUser(request.headers);
  await rateLimit(request);
  return Response.json(createOrder(user.id), { status: 201 });
}
`,
      [NEXT_ACTIONS]: `"use server";

import { headers } from "next/headers";
import { setStatus } from "@/lib/orders";
import { requireUser } from "@/lib/security";

export async function archiveOrder(id: string): Promise<void> {
  const user = await requireUser(await headers());
  setStatus(user.id, id, "archived");
}
`,
      [NEXT_PAGE]: `import { headers } from "next/headers";
import { listOrders, setStatus } from "@/lib/orders";
import { requireUser } from "@/lib/security";

export default async function OrdersPage() {
  const user = await requireUser(await headers());

  async function cancelOrder(formData: FormData) {
    "use server";
    const owner = await requireUser(await headers());
    setStatus(owner.id, String(formData.get("id")), "cancelled");
  }

  return (
    <ul>
      {listOrders(user.id).map((order) => (
        <li key={order.id}>
          <form action={cancelOrder}>
            <input type="hidden" name="id" value={order.id} />
            <button type="submit">Cancel order {order.id}</button>
          </form>
        </li>
      ))}
    </ul>
  );
}
`,
      [NEXT_LEGACY]: `import type { NextApiRequest, NextApiResponse } from "next";
import { listOrders, type Order } from "@/lib/orders";
import { requireUser } from "@/lib/security";

export default async function handler(req: NextApiRequest, res: NextApiResponse<Order[]>) {
  const user = await requireUser(new Headers({ cookie: req.headers.cookie ?? "" }));
  res.status(200).json(listOrders(user.id));
}
`,
    },
    expect: {
      entries: [
        entry("nextjs", "route", "GET", "/api/orders", NEXT_ROUTE, [proxied(NEXT_PROXY), inline("requireUser")]),
        entry("nextjs", "route", "POST", "/api/orders", NEXT_ROUTE, [proxied(NEXT_PROXY), inline("requireUser")], ["rateLimit"]),
        entry("nextjs", "route", "ALL", "/api/legacy", NEXT_LEGACY, [proxied(NEXT_PROXY), inline("requireUser")]),
        entry("nextjs", "server-action", "POST", `action:${NEXT_ACTIONS}#archiveOrder`, NEXT_ACTIONS, [inline("requireUser")]),
        entry("nextjs", "server-action", "POST", `action:${NEXT_PAGE}#cancelOrder`, NEXT_PAGE, [inline("requireUser")]),
      ],
      proxies: [{ file: NEXT_PROXY, matchers: ["/api/:path*"] }],
    },
  },
  {
    adapter: "astro",
    files: {
      [`${ASTRO_APP}/package.json`]: json({ name: "site", private: true, type: "module", dependencies: { astro: "^5.0.0" } }),
      [`${ASTRO_APP}/tsconfig.json`]: json({ extends: "astro/tsconfigs/strict", include: [".astro/types.d.ts", "**/*"], exclude: ["dist"] }),
      [`${ASTRO_APP}/astro.config.mjs`]: `// @ts-check
import { defineConfig } from "astro/config";

export default defineConfig({ output: "server" });
`,
      [`${ASTRO_APP}/src/env.d.ts`]: `/// <reference types="astro/client" />
`,
      [ASTRO_HEALTH]: `import type { APIRoute } from "astro";

export const prerender = false;

export const GET: APIRoute = () => Response.json({ status: "ok" });
`,
      [ASTRO_ACTIONS]: `import { defineAction } from "astro:actions";
import { z } from "astro/zod";

function requireUser(request: Request): void {
  if (!request.headers.get("cf-access-authenticated-user-email")) throw new Error("Unauthorised");
}

function rateLimit(request: Request): void {
  if (request.headers.has("x-rate-limited")) throw new Error("Too many requests");
}

export const server = {
  newsletter: {
    subscribe: defineAction({
      accept: "form",
      input: z.object({ email: z.string().email() }),
      handler: async ({ email }, { request }) => {
        requireUser(request);
        rateLimit(request);
        return { subscribed: email };
      },
    }),
  },
};
`,
    },
    expect: {
      entries: [
        entry("astro", "route", "GET", "/api/health", ASTRO_HEALTH),
        entry("astro", "server-action", "POST", `action:${ASTRO_ACTIONS}#newsletter.subscribe`, ASTRO_ACTIONS, [inline("requireUser")], ["rateLimit"]),
      ],
    },
  },
  {
    adapter: "cloudflare-pages",
    files: {
      "apps/shop/package.json": json({ name: "shop", private: true, devDependencies: { "@cloudflare/workers-types": "^4.0.0", wrangler: "^4.0.0" } }),
      "apps/shop/lib/guards.ts": `export async function requireUser(request: Request): Promise<{ id: string }> {
  const id = request.headers.get("cf-access-authenticated-user-email");
  if (!id) throw new Error("Unauthorised");
  return { id };
}

export async function rateLimit(request: Request): Promise<void> {
  if (request.headers.has("x-rate-limited")) throw new Error("Too many requests");
}
`,
      [PAGES_PROXY]: `import { requireUser } from "../lib/guards";

export const onRequest: PagesFunction<unknown, string, { userId: string }> = async (context) => {
  const user = await requireUser(context.request);
  context.data.userId = user.id;
  return context.next();
};
`,
      [PAGES_ROUTE]: `import { rateLimit } from "../../lib/guards";

interface Env {
  ITEMS: KVNamespace;
}

type Data = { userId: string };

export const onRequestGet: PagesFunction<Env, string, Data> = async ({ env, data }) => {
  return Response.json((await env.ITEMS.get(data.userId, "json")) ?? []);
};

export const onRequestPost: PagesFunction<Env, string, Data> = async ({ request, env, data }) => {
  await rateLimit(request);
  await env.ITEMS.put(data.userId, await request.text());
  return new Response(null, { status: 204 });
};
`,
    },
    expect: {
      entries: [
        entry("cloudflare-pages", "route", "GET", "/api/items", PAGES_ROUTE, [proxied(PAGES_PROXY)]),
        entry("cloudflare-pages", "route", "POST", "/api/items", PAGES_ROUTE, [proxied(PAGES_PROXY)], ["rateLimit"]),
      ],
      proxies: [{ file: PAGES_PROXY, matchers: ["/*"] }],
    },
  },
  {
    adapter: "cloudflare-worker",
    files: {
      [`${WORKER_APP}/package.json`]: json({ name: "api", private: true, devDependencies: { "@cloudflare/workers-types": "^4.0.0", wrangler: "^4.0.0" } }),
      [WORKER_CONFIG]: `{
  // Staging keeps its workers.dev route; production is reached through its own domain only.
  "name": "orders-api",
  "main": "src/index.ts",
  "compatibility_date": "2026-01-01",
  "workers_dev": false,
  "preview_urls": false,
  "vars": { "PUBLIC_SITE_URL": "https://shop.example.com" },
  "kv_namespaces": [{ "binding": "SESSIONS", "id": "0123456789abcdef0123456789abcdef" }],
  "env": {
    "staging": {
      "name": "orders-api-staging",
      "workers_dev": true,
      "vars": { "PUBLIC_SITE_URL": "https://staging.shop.example.com" },
      "kv_namespaces": [{ "binding": "SESSIONS", "id": "fedcba9876543210fedcba9876543210" }]
    }
  }
}
`,
      [`${WORKER_APP}/src/security.ts`]: `import type { Env } from "./index";

export async function requireUser(request: Request, env: Env): Promise<{ id: string }> {
  const id = await env.SESSIONS.get(request.headers.get("authorization") ?? "");
  if (!id) throw new Error("Unauthorised");
  return { id };
}

export async function rateLimit(request: Request, env: Env): Promise<void> {
  const key = "rate:" + (request.headers.get("cf-connecting-ip") ?? "unknown");
  if (await env.SESSIONS.get(key)) throw new Error("Too many requests");
  await env.SESSIONS.put(key, "1", { expirationTtl: 60 });
}
`,
      [WORKER_MAIN]: `import { rateLimit, requireUser } from "./security";

export interface Env {
  SESSIONS: KVNamespace;
  PUBLIC_SITE_URL: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method !== "GET" && request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    await rateLimit(request, env);
    const user = await requireUser(request, env);
    return Response.json({ id: user.id });
  },
} satisfies ExportedHandler<Env>;
`,
    },
    expect: {
      entries: [
        entry("cloudflare-worker", "worker", "GET", `worker:${WORKER_MAIN}`, WORKER_MAIN, [inline("requireUser")], ["rateLimit"]),
        entry("cloudflare-worker", "worker", "POST", `worker:${WORKER_MAIN}`, WORKER_MAIN, [inline("requireUser")], ["rateLimit"]),
      ],
      workers: [
        { file: WORKER_CONFIG, env: "default", name: "orders-api", workersDev: false, previewUrls: false, varKeys: ["PUBLIC_SITE_URL"], bindings: [{ type: "kv", name: "SESSIONS" }] },
        { file: WORKER_CONFIG, env: "staging", name: "orders-api-staging", workersDev: true, previewUrls: false, varKeys: ["PUBLIC_SITE_URL"], bindings: [{ type: "kv", name: "SESSIONS" }] },
      ],
    },
  },
];

/** What makes a lock record the one an expected record describes, so a miss can be shown against it. */
const IDENTITY = {
  entries: (e) => `${e.framework} ${e.method} ${e.target}`,
  proxies: (p) => p.file,
  workers: (w) => `${w.file}#${w.env}`,
};

/** Ends the run with an exit code; anything else that throws is a bug in this script. */
class Stop extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/** Runs to completion with stdin closed. `output` is stdout then stderr. */
function run(command, args, cwd, env = {}) {
  const inherited = Object.fromEntries(Object.entries(process.env).filter(([key]) => !STRIPPED_ENV.includes(key)));
  const result = spawnSync(command, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...inherited, ...env }, maxBuffer: 64 * 1024 * 1024 });
  if (result.error) throw new Stop(2, `${command} could not be run (${result.error.message})`);
  return { status: result.status, output: `${result.stdout}${result.stderr}`.trim() };
}

const packageJson = (dir) => JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
const installed = (dir, name) => join(dir, "node_modules", name);
/** `name version` of each package installed in `dir`. */
const versions = (dir, names) => names.map((name) => `${name} ${packageJson(installed(dir, name)).version}`).join(", ");

function npmInstall(dir, packages) {
  const specs = packages.map((name) => `${name}@latest`);
  const install = run("npm", [...NPM_INSTALL, ...specs], dir);
  if (install.status !== 0) throw new Stop(2, `npm install ${specs.join(" ")} failed:\n${install.output}`);
}

/** A git repository at `dir` holding the policy and every surface's files, staged. */
function fixtureRepo(dir) {
  const files = Object.assign({ "rimlatch.policy.json": json(POLICY) }, ...SURFACES.map((surface) => surface.files));
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), text);
  }
  for (const args of [["init", "-q"], ["add", "-A"]]) {
    const git = run("git", args, dir);
    if (git.status !== 0) throw new Stop(2, `git ${args[0]} failed in the fixture repository: ${git.output}`);
  }
}

/**
 * Snapshots the fixture repository and prints one line per adapter. An expected record the lock lacks is printed
 * beside the lock record of the same identity, or as absent. Returns whether nothing is missing.
 */
function fixtureRecall(repo) {
  const snapshot = run(process.execPath, [join(ROOT, "dist", "src", "cli.js"), "snapshot"], repo);
  if (snapshot.status !== 0) throw new Stop(1, `rimlatch snapshot exited ${snapshot.status} in the fixture repository:\n${snapshot.output}`);
  const lock = JSON.parse(readFileSync(join(repo, LOCK_FILE), "utf8"));
  let complete = true;
  for (const { adapter, expect } of SURFACES) {
    const wanted = Object.entries(expect).flatMap(([field, records]) => records.map((record) => ({ field, record })));
    const missing = wanted.filter(({ field, record }) => !lock[field].some((found) => isDeepStrictEqual(found, record)));
    const detected = lock.adapters.includes(adapter);
    const ok = detected && missing.length === 0;
    console.log(`  ${ok ? "ok  " : "FAIL"} ${adapter.padEnd(18)} ${wanted.length - missing.length}/${wanted.length} records`);
    if (!detected) console.log(`       adapter ${adapter} is not in the lock's adapters: ${JSON.stringify(lock.adapters)}`);
    for (const { field, record } of missing) {
      const identity = IDENTITY[field];
      const found = lock[field].find((candidate) => identity(candidate) === identity(record));
      console.log(`       ${field}: ${identity(record)}`);
      console.log(`         - expected ${JSON.stringify(record)}`);
      // The lock's own record, its keys in the order of the expected one so the two lines read against each other.
      console.log(`         + in lock  ${found ? JSON.stringify({ ...Object.fromEntries(Object.keys(record).map((key) => [key, found[key]])), ...found }) : "nothing under that identity"}`);
    }
    complete &&= ok;
  }
  return complete;
}

/** Runs one drift check and prints its verdict, with the head of its output when it fails. Returns whether it passed. */
function driftCheck(label, command, args, cwd, env) {
  const { status, output } = run(command, args, cwd, env);
  console.log(`  ${status === 0 ? "ok  " : "FAIL"} ${label}`);
  if (status !== 0) {
    const lines = output.split("\n");
    for (const line of lines.slice(0, OUTPUT_LINES)) console.log(`       ${line}`);
    if (lines.length > OUTPUT_LINES) console.log(`       ... ${lines.length - OUTPUT_LINES} more lines`);
  }
  return status === 0;
}

/** A package's executable, run with this Node rather than through a shell or `PATH`. */
function bin(dir, name, command) {
  const pkg = packageJson(installed(dir, name));
  const entry = typeof pkg.bin === "string" ? (command === name ? pkg.bin : undefined) : pkg.bin?.[command];
  if (typeof entry !== "string") throw new Stop(2, `${name} does not provide an executable named ${command}`);
  return join(installed(dir, name), entry);
}

/**
 * The drift checks, every one of them run whatever the others say. `upstream` is the directory above the fixture
 * repository: the fixture apps resolve the packages installed there the way an app resolves its own.
 */
function upstreamDrift(upstream, repo, work) {
  writeFileSync(join(upstream, "package.json"), json({ private: true }));
  npmInstall(upstream, [...UPSTREAM, ...TYPE_SUPPORT]);
  console.log(`upstream drift (${versions(upstream, UPSTREAM)}; ${versions(upstream, TYPE_SUPPORT)})`);
  const tsc = bin(upstream, "typescript", "tsc");
  const results = [
    driftCheck("the Next.js fixture typechecks", process.execPath, [tsc, "--noEmit", "-p", join(repo, NEXT_APP)], upstream),
    driftCheck("the Astro fixture typechecks", process.execPath, [tsc, "--noEmit", "-p", join(repo, ASTRO_APP)], upstream),
    driftCheck(
      `wrangler accepts ${WORKER_CONFIG} (deploy --dry-run)`,
      process.execPath,
      [bin(upstream, "wrangler", "wrangler"), "deploy", "--dry-run", "--outdir", join(work, "wrangler-out")],
      join(repo, WORKER_APP),
      { CI: "true", WRANGLER_SEND_METRICS: "false", WRANGLER_HIDE_BANNER: "true" },
    ),
  ];

  // Replace the compiler from package-lock.json in the rimlatch copy only. The fixtures use typescript@latest.
  const copy = join(work, "rimlatch");
  for (const name of RIMLATCH_FILES) cpSync(join(ROOT, name), join(copy, name), { recursive: true });
  const ci = run("npm", ["ci", "--ignore-scripts"], copy);
  if (ci.status !== 0) throw new Stop(2, `npm ci failed in the rimlatch copy:\n${ci.output}`);
  const install = run("npm", [...NPM_INSTALL, "--no-save", RIMLATCH_COMPILER], copy);
  if (install.status !== 0) throw new Stop(2, `npm install ${RIMLATCH_COMPILER} failed in the rimlatch copy:\n${install.output}`);
  const typechecks = driftCheck(`rimlatch typechecks on ${versions(copy, ["typescript"])}`, "npm", ["run", "typecheck"], copy);
  results.push(typechecks);
  // `npm test` builds first, so on a failed typecheck it would only print the same diagnostics again.
  if (typechecks) results.push(driftCheck("rimlatch's test suite passes on it", "npm", ["test"], copy));
  else console.log("  --   rimlatch's test suite: not run, the build needs a clean typecheck");
  return results.every(Boolean);
}

function main() {
  const { values } = parseArgs({ options: { "fixtures-only": { type: "boolean" } } });
  if (!existsSync(join(ROOT, "dist", "src", "cli.js"))) throw new Stop(2, "dist/src/cli.js is missing: run `npm run build` first");
  const base = realpathSync(tmpdir());
  if (base === ROOT || base.startsWith(ROOT + sep)) throw new Stop(2, `the temporary directory ${base} is inside the repository: point TMPDIR elsewhere`);
  const work = mkdtempSync(join(base, "rimlatch-canary-"));
  try {
    const upstream = join(work, "upstream");
    const repo = join(upstream, "fixture");
    fixtureRepo(repo);

    console.log(`fixture recall (node ${process.version})`);
    let pass = fixtureRecall(repo);
    if (values["fixtures-only"]) console.log("upstream drift: skipped (--fixtures-only)");
    else pass = upstreamDrift(upstream, repo, work) && pass;
    console.log(pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

try {
  process.exitCode = main();
} catch (err) {
  const usage = err?.code?.startsWith?.("ERR_PARSE_ARGS");
  if (!usage && !(err instanceof Stop)) throw err;
  console.error(`upstream-canary: ${err.message}${usage ? `\n${USAGE}` : ""}`);
  process.exitCode = usage ? 2 : err.code;
}

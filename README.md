# rimlatch

**Attack-surface lockfile and security regression gate for TypeScript & Cloudflare web apps.**

`rimlatch` writes your app's reachable surface (routes, server actions, Workers, guards, CORS, wrangler config, public env keys, third-party scripts) to a committed `rimlatch.lock.json`. A pull request that loosens it fails CI:

```diff
 // app/api/children/route.ts
 export async function GET(request: Request) {
-  const session = await auth.api.getSession({ headers: request.headers });
-  if (!session) return new Response("Unauthorized", { status: 401 });
   return Response.json(await listChildren());
 }
```

```text
$ rimlatch check --base origin/main
rimlatch: BLOCK - 1 blocking, 0 for review, 0 suppressed (ratchet vs origin/main)
BLOCK      AUTH001   GET /api/children
           lost guard auth.api.getSession
$ echo $?
1
```

Put the guard back and the same command prints `rimlatch: PASS` and exits `0`. The lock diff in the PR shows the reviewer exactly what moved:

```diff
       "file": "app/api/children/route.ts",
       "framework": "nextjs",
-      "guards": [{ "symbol": "auth.api.getSession", "via": "inline" }],
+      "guards": [],
       "kind": "route",
```

It is a static, offline tool: syntax-only parsing (`ts.createSourceFile`), no type checker, no network, no build step. Two runtime dependencies (`typescript`, `smol-toml`).

## Quick start

```sh
npm install --save-dev rimlatch
npx rimlatch snapshot --init     # writes rimlatch.policy.json and rimlatch.lock.json
git add rimlatch.policy.json rimlatch.lock.json && git commit -m "Add surface lock"
npx rimlatch check --base origin/main
```

Edit `rimlatch.policy.json` so `guardSymbols` and `abuseControlSymbols` name the functions *your* code uses, then re-run `snapshot`. Whenever the surface changes on purpose, run `snapshot` again and commit the lock with the change.

| Command | What it does |
| --- | --- |
| `rimlatch snapshot [--init] [--dir <path>]` | Writes the canonical `rimlatch.lock.json`. `--init` also writes a starter policy if none exists. |
| `rimlatch check [--base <git-ref>] [--build <dir>] [--dir <path>] [--format text\|markdown\|sarif\|json]` | Re-extracts head, compares it with the committed lock and with the lock and policy at `<git-ref>`, runs every rule. |

Exit codes: `0` pass or review-only, `1` an unsuppressed `block` finding, `2` usage or invalid configuration. Without `--base`, or when the base commit has no lockfile yet, the ratchet rules are skipped and the report says so. Only genuine absence skips the ratchet: a `--base` that is not a commit, starts with `-`, or cannot be read from git exits `2`.

rimlatch never follows symlinks. A symlinked `rimlatch.lock.json` or `rimlatch.policy.json`, a symlinked source or config file, and any symlink under `--build` exit `2`; `--build` must resolve inside the project directory. The lock is written to a temporary file and renamed into place.

### GitHub Actions

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0            # the base ref must be available for the ratchet
    persist-credentials: false
- uses: ujai/rimlatch@v0
  with:
    markdown-output: rimlatch.md   # optional; also written to the job summary
```

The action runs its own CLI at the ref you pin, never an executable named by the workflow or the checked-out project. On first use it installs its two dependencies from its own `package-lock.json` with scripts disabled; the check itself is offline. `markdown-output` must be a relative path inside the workspace. `--format sarif` output can be uploaded to code scanning.

## What goes in the lock

`rimlatch.lock.json` (`schemaVersion: 1`) is a pure function of the tracked files: no timestamps, line numbers, absolute paths or build hashes, keys sorted recursively.

| Field | Source |
| --- | --- |
| `adapters` | `nextjs`, `astro`, `cloudflare-worker`, whichever are detected. |
| `entries` | Next.js App Router `route.ts` methods and `'use server'` exports; Astro endpoints (honouring `prerender` and `output`) and `defineAction` actions; Worker entry files (`routing: "opaque"`). Each carries its `guards` and `abuseControls`. |
| `proxies` | Next.js `proxy.ts` / `middleware.ts` and their `config.matcher`. |
| `workers` | One per `wrangler.toml` / `.jsonc` / `.json` (named configs such as `wrangler.admin.jsonc` included) and env block: effective `workersDev` / `previewUrls` (unset counts as enabled), `vars` key names, bindings. |
| `headers` | `_headers` rules (CSP, HSTS, X-Frame-Options, CORS), plus the CORS posture of handler source files. |
| `publicEnvKeys` | `NEXT_PUBLIC_*` / `PUBLIC_*` references and every `next.config.*` `env:` key. |
| `scriptOrigins` | Third-party `<script src="https://...">` with whether it is version-pinned and carries SRI. |
| `tenantQueries` | Per table in `policy.tenantTables`: Drizzle queries with and without an owner-column predicate. |

## Rules

| Rule | Severity | Fires when |
| --- | --- | --- |
| `SURF001` | block | The lock is missing or differs from a fresh extraction. |
| `SURF002` | block | An adapter in the base lock is gone. |
| `AUTH001` | block | An existing entry lost a guard, or a proxy matcher was removed. |
| `AUTH002` | block | A new server route or server action, or one that went from prerendered to server-rendered, has no guard and is not in `publicRoutes`. |
| `DATA001` | block | Unscoped queries on a tenant table increased. |
| `EDGE001` | block | A write entry lost an abuse control, or a new public write entry has none. |
| `CF001` | block | A secret-shaped key sits in wrangler `vars`. |
| `CF002` | block | `workers_dev` or `preview_urls` is enabled on a production Worker config. |
| `CF003` | block | A handler reflects `Origin` with credentials, or a write/API handler sends `Access-Control-Allow-Origin: *`. |
| `BUILD001` | block | A secret-shaped public env key; with `--build`, sourcemaps or private env keys in the public output. |
| `STATIC001` | review | A new third-party script origin, or a version-pinned CDN script without `integrity=`. |
| `POL001` | review | The policy was weakened, or `publicRoutes` contains a wildcard. Never suppressible. |
| `POL002` | block | A suppression is expired, too far out, undated, unreasoned, or matches nothing. Never suppressible. |

A `suppressions` entry (`rule`, `target`, `reason`, `expires`) silences matching findings until it expires, at most `maxSuppressionDays` (default 90) ahead.

Behaviour worth knowing:

- A Next.js proxy counts as a guard only if its exported `proxy` / `middleware` function calls one of your `guardSymbols` and a matcher covers every URL of the route. A proxy that just sets headers protects nothing. Matchers are compared segment by segment (literals, `:param`, a trailing `:param*` / `:param+` / `:param?` / `(.*)`); a regex matcher, a `has` / `missing` condition, a computed matcher, or a spread or computed key (`[key]: ...`) that could set `matcher` is recorded in the lock and confers no guard.
- A guard counts only in code the handler runs: its own statements, an IIFE or a callback handed to a call, and a nested or same-file helper where the handler calls it. A function that is only declared, stored in an object or returned counts for nothing. Around a wrapped handler (`export const GET = withAuth(handler)`), only the wrapper and the wrapped function are read, not its other arguments. A re-exported handler (`export { GET } from "./handler"`, `export * from`) is recorded with no guards.
- A Worker keeps its catch-all `ALL` entry unless the file refuses other methods with a 405 (`if (request.method !== "POST") return ...405`, or a `switch` whose `default:` does), or default-exports a router: an identifier with explicit method routes registered on it (`app.get(...)`, `router.post(...)`) and no `.all`, `.use`, `.on` or mounted sub-router. `export default handler` on its own keeps `ALL`.
- Entries are ratcheted per file, so two apps serving the same `METHOD target` are compared separately. A moved file keeps its history only one to one: one entry removed and one added under the same `METHOD target`. If two are added, both are new.
- Public env keys are not collected from test code (`test/`, `tests/`, `e2e/`, `*.test.*`, `*.spec.*`).
- An entry listed in `publicRoutes` is exempt from `AUTH001`/`AUTH002`. Adding it there is itself a `POL001` review finding, so the decision is visible in the PR.
- Echoing `Origin` is recorded as `allowlist` only when an Origin comparison (`ALLOWED.has(origin)`, an Origin-checking abuse control) decides that very header value: a ternary producing it, an `if` around it, or a guard clause returning before it. A file's CORS posture is its worst assignment: `reflect+credentials`, then `*`, `reflect`, `dynamic`, `allowlist`, a literal origin. A variable used as the header value is judged by every value the file gives that name, in any scope, and takes the worst.
- `POL001` also reports additions to `allowedPublicEnv`, `allowedWranglerVars` and `allowedScriptOrigins`, a raised `maxSuppressionDays`, and an existing suppression whose `expires` moved later. A suppression is live up to and including its `expires` date.
- A wrangler config with `pages_build_output_dir` is a Pages project and has no `workers.dev` route to flag.

## What rimlatch does NOT prove

rimlatch is a regression gate over *declared, syntactic* signals. It tells you a guard call disappeared; it cannot tell you the guard was right. Specifically:

- **It does not prove authorisation is correct (IDOR).** A handler that calls `requireUser()` and then loads `children` by an ID from the URL without checking ownership passes every rule. `DATA001` counts owner-column predicates; it does not know whether the value compared is the caller's. Only **integration tests that sign in as user A and request user B's records** prove that. Write them for every tenant-scoped route.
- **It does not see account hygiene.** Cloudflare and GitHub 2FA, API token scopes, who holds dashboard access, secret rotation, leaked credentials in git history, and whether `wrangler secret` values are strong are all outside the repository and outside this tool.
- **It does not follow imports or types.** Guards are matched by name within the handler and its same-file helpers. A guard buried in another module, or a function that merely shares a guard's name, is invisible or misread. Name your guards in the policy.
- **It does not understand opaque routing.** For a Worker, guards and abuse controls are attributed to the whole file, not to individual paths. A 405 guard clause inside one helper is taken as the Worker's method list, even if another path skips it.
- **It does not resolve re-exports or symlinks.** A re-exported handler is listed without guards, and a symlinked source file stops the run instead of being read.
- **It does not run your app.** No runtime behaviour, no deployed configuration, no WAF or rate-limit rules set in a dashboard, no dependency vulnerabilities.

Treat a pass as "nothing we lock got weaker", never as "this app is secure".

## Related

- [`ujai/mcpobserve`](https://github.com/ujai/mcpobserve) — sibling SRE tool: observability for MCP servers. rimlatch gates what changes before merge; mcpobserve watches what runs after.

## Development

```sh
npm ci
npm run typecheck
npm test        # builds, then runs the node:test suites, including the R1-R5 regression repos
```

MIT © 2026 Abu Dzar Ismail

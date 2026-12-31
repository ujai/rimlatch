# rimlatch

**Attack-surface lockfile and security regression gate for TypeScript & Cloudflare web apps.**

`rimlatch` writes your app's declared surface (routes, server actions, Workers, guards, CORS, wrangler config, public env keys, third-party scripts) to a committed `rimlatch.lock.json`. An unsuppressed `block` finding fails CI. `review` findings pass and flag changes for a human:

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

`snapshot` and `check` are static and offline: syntax-only parsing (`ts.createSourceFile`), no type checker, no network, no build step. A third command, [`probe`](#probing-a-deployed-url), is the only one that uses the network: it sends passive `GET` requests to a URL you name. Two runtime dependencies (`typescript`, `smol-toml`).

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
| `rimlatch probe <url> [--policy <path>] [--dir <path>] [--format text\|markdown\|sarif\|json] [--timeout <ms>] [--max-bytes <n>] [--allow-loopback] [--allow-private]` | Requests a deployed URL and checks its security headers, exposed files, CORS and cookies. See [Probing a deployed URL](#probing-a-deployed-url). |

Exit codes: `0` pass or review-only, `1` an unsuppressed `block` finding, `2` usage or invalid configuration, or a probe URL that is refused, unreachable or timed out. Without `--base`, or when the base commit has no lockfile yet, the ratchet rules are skipped and the report says so. Only genuine absence skips the ratchet: a `--base` that is not a commit, starts with `-`, or cannot be read from git exits `2`.

Symlinked directories, source files, the lock or policy and any symlink under `--build` exit `2`. A dangling link such as `docs/latest` is skipped. The one directory exception is a direct `.claude/skills/<name> -> ../../.agents/skills/<name>` link to a local skill. rimlatch skips the alias and reads tracked files, including scripts and JSON, at their `.agents/skills/` paths. Neither `.claude/` nor `.claude/skills/` may contain a framework config or `package.json` when using this exception. A wrangler `main`, assets directory or Pages output directory cannot point at or into the alias, but an output or assets directory can contain it.

The build must resolve inside the project directory. A failed git listing or an incomplete directory walk stops the run rather than writing a partial lock.

`node_modules`, `.git`, `dist`, `.next`, `.astro` and `.wrangler` are not read when they sit directly in the repo root or in a framework root: a directory holding a `next.config.*`, an `astro.config.*` or a wrangler config as a regular file in the working tree (a tracked config that has been deleted roots nothing). Anywhere else a directory of one of those names is read like any other, so a `package.json` dropped beside a `dist/` does not hide the routes in it. The one exception is a plain directory that is not a git repo: with no ignore rules to rely on, `node_modules` and `.git` are skipped there at any depth, while the build directories are still skipped only at the root and in framework roots.

### GitHub Actions

Both examples use tags for readability. Pin each `uses:` reference to a reviewed full commit SHA in CI; [MAINTENANCE.md](MAINTENANCE.md#releases-and-rollout) says how that pin rolls forward.

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0            # the base ref must be available for the ratchet
    persist-credentials: false
- uses: ujai/rimlatch@v0           # in CI: a reviewed full commit SHA
  with:
    markdown-output: rimlatch.md   # optional; also written to the job summary
    sarif-output: rimlatch.sarif   # optional; SARIF 2.1.0 for code scanning
    fail-on-review: false          # optional; true fails the step on a review-only report
```

`base` defaults to `origin/<base branch>` on a pull request and is empty otherwise, which skips the ratchet. That ref is wherever the branch points when the job starts, while the merge ref a `pull_request` run checks out was built when the event fired: a job that was queued for hours, or that started after the pull request merged, would be ratcheted against commits its pull request never saw. So on a `pull_request` run whose `HEAD` is that merge ref (`github.sha`, what `actions/checkout` checks out by default), the default is read as the first parent of `HEAD`, the commit the merge ref was built on, and the report names that commit (`ratchet vs <sha>`). The verdict is then the same whenever the job starts. Any other `base`, any other event (`pull_request_target` included) and a checkout of any other commit reach `--base` as written.

The action runs its own CLI at the ref you pin, never an executable named by the workflow or the checked-out project. On first use it installs its two dependencies from its own `package-lock.json` with scripts disabled; the check itself is offline. The `sarif-output` file (or `--format sarif` from the CLI) can be uploaded to code scanning.

`dir`, `markdown-output` and `sarif-output` must be relative paths inside the workspace: an absolute path, `..`, a newline, or a symlink at the path or at any directory above it exits `2` before the CLI runs, as does a report path whose directory does not exist, one that names something other than a regular file, a `sarif-output` that names the `markdown-output` file, under the same spelling or another one the filesystem takes for it (`reports/result.md` and `reports/RESULT.md` on a case-insensitive filesystem, a hard link), or a report directory the action cannot create its temporary files in. Each file is written beside its target and renamed over it, and only when rimlatch exits `0` or `1`; on exit `2` existing files and the job summary are left untouched. With both outputs set they are a pair: if the second file cannot be replaced, the first is put back as it was (or removed, if it was not there) before the step exits `2`. Should it not go back either, the step still exits `2`, and the copy the action took of it is left beside it as `.rimlatch.<random>` and named in the log. The action assumes nothing else in the job rewrites the workspace while its step runs.

`sarif-output` works alone or with `markdown-output`, and rimlatch still runs once: the action takes the CLI's JSON report and renders the log, the Markdown and the SARIF from it with the pinned CLI's own formatter, so `probe` never requests its target twice. Without `markdown-output` the log keeps the text report.

`fail-on-review: true` makes the step exit `1` when the report's status is `review` (no blocking finding, at least one for a human), after the reports and the job summary are written. It is the action's verdict only: the CLI's exit codes are unchanged, and `rimlatch check` still exits `0` on a review-only report. Any value other than `true` or `false` exits `2` before the CLI runs.

The step needs `bash` and `node` and nothing GNU-specific, so it runs on Linux and macOS runners alike.

What the CLI prints (URLs, policy paths, findings, suppression reasons) is not trusted to stay out of the runner's way: the action stops [workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#stopping-and-starting-workflow-commands) under a fresh random token before running it and resumes them when the step ends, so a line such as `::error::` in that output is logged as text. The CLI's stderr is logged on the step's stdout for the same reason.

Setting `url` makes the action run `probe` instead of `check`, in a step of its own or in a workflow that runs after a deploy:

```yaml
- uses: actions/checkout@v7          # only needed for a policy file
  with:
    persist-credentials: false
- uses: ujai/rimlatch@v0             # in CI: a reviewed full commit SHA
  with:
    url: https://staging.example.com
    policy: probe/staging.policy.json      # optional; default is rimlatch.policy.json in `dir`
    timeout: 5000                          # optional; ms per request
    max-bytes: 131072                      # optional; bytes read per body
    markdown-output: rimlatch-probe.md     # optional; also written to the job summary
```

| Input | In `probe` mode |
| --- | --- |
| `url` | The deployed URL. Non-empty selects `probe`; empty (the default) selects `check`. |
| `policy` | `--policy`: the policy file to read. A relative path inside the workspace, held to the same rules as `markdown-output`. |
| `timeout` | `--timeout`, in milliseconds. |
| `max-bytes` | `--max-bytes`. |
| `allow-loopback` | `true` passes `--allow-loopback`, for a server the job started on the runner. Default `false`; any other value, the empty string included, exits `2`. |
| `dir` | `--dir`: where probe looks for `rimlatch.policy.json` when `policy` is empty. A relative path inside the workspace, held to the same rules as in `check` mode and as `policy` and `markdown-output`. |
| `markdown-output` | As for `check`: the Markdown report goes to the file, the job log and the job summary, and the exit code is kept. A target that is refused, unreachable or timed out exits `2` and writes none of them. |
| `sarif-output` | As for `check`: the SARIF report of the same single probe, with or without `markdown-output`. Exit `2` writes nothing. |
| `fail-on-review` | As for `check`: `true` exits `1` on a review-only probe report, after the reports are written. |

`base` is ignored in `probe` mode and `build` is refused. Without `url`, setting `policy`, `timeout`, `max-bytes` or `allow-loopback: true` exits `2`, as does an `allow-loopback` that is not exactly `true` or `false`. Every input reaches the CLI as a single `--flag=value` and the URL after `--`, so a value that starts with `-` is never read as an option.

`allow-private` is intentionally not an input: a workflow cannot point the action at a private address. To probe one from a self-hosted runner, call `rimlatch probe --allow-private` yourself.

## What goes in the lock

`rimlatch.lock.json` (`schemaVersion: 2`) is a pure function of the tracked files: no timestamps, line numbers, absolute paths or build hashes, keys sorted recursively. `rimlatch.policy.json` stays at `schemaVersion: 1` and needs no change.

Upgrading from a `schemaVersion: 1` lock: run `rimlatch snapshot` and commit the new lock. While the base ref still holds a valid `schemaVersion: 1` lock the ratchet is skipped, exactly as when base has no lock (`ratchet: false`; the report's summary reads `no lockfile at <base>: ratchet skipped`, the same words as for a base without one), so the upgrade PR is not judged against a lock that saw less. Policy weakening (`POL001`) is still compared. The ratchet resumes once the `schemaVersion: 2` lock is on the base branch. A `schemaVersion: 1` lock left in head is out of sync (`SURF001`); a base lock of any other version, one that is not valid JSON, or one whose records are not complete for its version (a `workers` or `headers` item without its fields, a guard without `via`, an unknown adapter, a version 1 script with a `path` or a version 2 script without one) exits `2`.

| Field | Source |
| --- | --- |
| `adapters` | `nextjs`, `astro`, `cloudflare-worker`, `cloudflare-pages`, whichever are detected. |
| `entries` | Next.js App Router `route.ts` methods (`HEAD` and `OPTIONS` included), Pages Router `pages/api/**` default exports (`ALL`), `'use server'` exports and inline `'use server'` functions; Astro endpoints (honouring `prerender` and `output`) and `defineAction` actions; Cloudflare Pages `functions/**` `onRequest*` exports; Worker entry files (`routing: "opaque"`). Each carries its `guards` and `abuseControls`. |
| `proxies` | Next.js `proxy.ts` / `middleware.ts` and their `config.matcher`; Cloudflare Pages `functions/**/_middleware.*` (or `_middleware_.*`) and the subtree each runs on (`/*`, `/api/*`). |
| `workers` | One per `wrangler.toml` / `.jsonc` / `.json` (named configs such as `wrangler.admin.jsonc` included) and env block: effective `workersDev` / `previewUrls` (unset counts as enabled), `vars` key names, bindings. |
| `headers` | `_headers` rules (CSP, HSTS, X-Frame-Options, CORS), plus the CORS posture of handler source files. |
| `publicEnvKeys` | `NEXT_PUBLIC_*` / `PUBLIC_*` references and every `next.config.*` `env:` key. |
| `scriptOrigins` | Third-party `<script src="https://...">`: its origin and its path (normalised, without query string or fragment), with whether it is version-pinned and carries SRI. Sorted by origin, path, then file. |
| `tenantQueries` | Per table in `policy.tenantTables`: Drizzle queries with and without an owner-column predicate. |

## Rules

| Rule | Severity | Fires when |
| --- | --- | --- |
| `SURF001` | block | The lock is missing or differs from a fresh extraction. |
| `SURF002` | block | An adapter in the base lock is gone. |
| `AUTH001` | block | An existing entry lost a guard, or a proxy matcher was removed. |
| `AUTH002` | block | A new server route or server action, or one that went from prerendered to server-rendered, has no guard and is not in `publicRoutes`. |
| `AUTH003` | review | A new Next.js route has the proxy as its only guard, or an existing one lost its last inline or wrapper guard and keeps the proxy alone. It is not in `publicRoutes`. |
| `DATA001` | block | Unscoped queries on a tenant table increased. |
| `EDGE001` | block | A write entry lost an abuse control, or a new public write entry has none. Excludes server actions. |
| `CF001` | block | A secret-shaped key sits in wrangler `vars`. |
| `CF002` | block | `workers_dev` or `preview_urls` is enabled on a production Worker config. |
| `CF003` | block | A handler reflects `Origin` with credentials, or a write/API handler sends `Access-Control-Allow-Origin: *`. |
| `BUILD001` | block | A secret-shaped public env key; with `--build`, sourcemaps or private env keys in the public output. |
| `STATIC001` | review | A new third-party script origin (including `//host`), a new script path on an origin the base lock already has (`/npm/a@1/x.js` becoming `/npm/evil@1/y.js` on a shared CDN), or a version-pinned CDN script without an integrity token of the right shape: `sha256-`, `sha384-` or `sha512-` followed by canonical base64 of exactly that digest's length. This is a digest-shape check: a token of any other shape pins nothing, whether the browser ignores it and loads the script unchecked (an unknown algorithm, not base64) or can never match it (a truncated digest). |
| `POL001` | review | The policy was weakened, or `publicRoutes` contains a wildcard. Never suppressible. |
| `POL002` | block | A suppression is expired, too far out, undated, unreasoned, or matches nothing it could have matched (a head-only rule, or a `STATIC001` suppression no script in head could still need). Never suppressible. |
| `POL003` | review | A suppression of a ratchet rule matches nothing against this base; another base may still need it. Never suppressible. |

A `suppressions` entry (`rule`, `target`, `reason`, `expires`) silences matching findings until it expires, at most `maxSuppressionDays` (default 90) ahead. `check` validates every suppression but leaves the `PROBE*` ones to `probe` to match, and the other way round. A suppression of a ratchet-rule finding is reviewed as `POL003`, not blocked, when it matches nothing against the base being checked: in a `feature -> staging -> main` flow the PR's suppression matches nothing against `staging` once merged, yet the pending promotion to `main` still needs it. It stays in the policy and keeps silencing matching findings on every base until it expires or is removed, so remove it once no branch still needs it. When the ratchet is skipped (no base lock, or a valid `schemaVersion: 1` lock in base) an unmatched ratchet-rule suppression is left alone instead.

Behaviour worth knowing:

- A Next.js proxy counts as a guard only if the function Next.js runs calls one of your `guardSymbols` and a matcher covers every URL of the route: the `proxy` export of `proxy.*`, the `middleware` export of `middleware.*`, or either file's default export. The file must sit beside `app/` or `pages/` (in `src/` only when the project root has neither); one at the other level never runs and is left out of the lock. Only the default `pageExtensions` are looked for (`.tsx`, `.ts`, `.jsx`, `.js`); a custom `pageExtensions` in `next.config.*` is not read. When more than one proxy file sits at that level (`proxy.ts` beside `middleware.ts`, or `proxy.ts` beside `proxy.js`), all are recorded in the lock and none confers a guard. A proxy that just sets headers protects nothing. Matchers are compared segment by segment (literals, `:param`, a trailing `:param*` / `:param+` / `:param?` / `(.*)`); a regex matcher, a `has` / `missing` condition, a computed matcher, or a spread or computed key (`[key]: ...`) that could set `matcher` is recorded in the lock and confers no guard. A proxy guard satisfies `AUTH002`, but Next.js does not treat the proxy as an authorisation boundary, so a route that arrives with no other guard, or is left with none, is an `AUTH003` review finding on that change; call a guard in the handler or a wrapper.
- A guard counts only in code the handler runs: its own statements, an IIFE or a callback handed to a call, and a nested or same-file helper where the handler calls it. A function that is only declared, stored in an object or returned counts for nothing. Around a wrapped handler (`export const GET = withAuth(handler)`), only the wrapper and the wrapped function are read, not its other arguments. A re-exported handler (`export { GET } from "./handler"`, `export * from`) is recorded with no guards.
- A Pages Router API file is one `ALL` entry at `/api/<its path>` (an `index` file is its directory), read from `pages/api/` in the project root, or from `src/pages/api/` only when the root has no `pages/`. The handler is the default export; a file without one is no entry. Only the default `pageExtensions` are looked for.
- A function whose body opens with a `'use server'` directive, in a file that is not itself `'use server'`, is a server action `action:<file>#<name>`: the function's name, else the variable or property it is assigned to, else `anonymous-1`, `anonymous-2` in source order; a name used twice in one file gets `-2`, `-3`. A generated name never takes one that is written in the file: beside a property literally named `anonymous-1` the first unnamed action is `anonymous-2`, and beside one named `save-2` a second `save` is `save-3`. The directive is a plain string literal in the directive prologue, of the file or of the function: other directives may come first (`'use strict'; 'use server';`), while a template literal, a parenthesised string or a string after any other statement is not one. Wrapping calls around an action are read as its wrapper (`const save = withAuth(async () => { 'use server'; ... })`), and each action only with its own: in `register(guardedAction, openAction)` a guard inside one argument is never credited to the other. Names never hold a line number, but an unnamed action written above another takes its number, and the ratchet then reports the change on the name that moved: name the actions you want ratcheted one by one.
- An exported `HEAD` or `OPTIONS` in a `route.*` file is an entry like any other method. An unguarded CORS preflight handler is a new entry without a guard: list it in `publicRoutes`.
- Cloudflare Pages is recognised by a `functions/` directory, at the repo root or beside a `package.json` or wrangler config, in which a code file exports `onRequest` or `onRequest<Method>` (`onRequestGet`, `onRequestPost`, `onRequestPut`, `onRequestPatch`, `onRequestDelete`, `onRequestHead`, `onRequestOptions`; the names are case-sensitive). A `functions/` directory with no such export is not a Pages project. Only the extensions Pages compiles are read (`.js`, `.mjs`, `.ts`, `.tsx`, `.jsx`); a `.cjs`, `.cts` or `.mts` file is never a route or a proxy. `functions/index.ts` is `/`, `functions/api/users.ts` is `/api/users`, and `[param]` and `[[catchall]]` segments are kept as written. Test files (`*.test.*`, `*.spec.*`, `test/`, `tests/`, `__tests__/`, `e2e/`) and `*.d.ts` are left out. An export that is an array of handlers is read as the functions it lists.
- A Pages `_middleware.*` or `_middleware_.*` is a proxy over its directory's subtree. A proxy is not selected the way a route module is: Pages runs every export of it that matches the request, `onRequest` and the method's own `onRequest<Method>` alike. It is a guard on a route below it when one of those calls one of your `guardSymbols` on every request, so a guarding `onRequest` guards every route, with or without an unguarded `onRequestGet` beside it, and a guarding `onRequestPost` beside an unguarded `onRequest` guards `POST` routes only (an `ALL` route needs the guard in `onRequest`). The call must be reached by every request before the route runs: directly in the function body or in a same-file helper it calls there, not inside a branch of an `if`, `switch`, ternary or loop, not on the right of `&&`, `||`, `??`, `&&=`, `||=` or `??=`, not in or after the `?.` of an optional chain (`ctx.auth?.requireUser()`), and not after a statement that can `return` or a `next()` call. A call that runs or is handed a function holding a `next()` call ends it the same way, in a branch as well: a same-file helper or one declared in the middleware, an IIFE, a callback (`if (open) runNext(context);`, `await trace(() => context.next());`). A guard in an `if` condition counts, since the condition always runs. Two proxy files in one directory (`_middleware.ts` beside `_middleware.js` or `_middleware_.ts`) are all recorded and none confers a guard.
- A Pages proxy that sets `Access-Control-Allow-Origin` gets a `headers` rule over its subtree (`functions/api/_middleware.ts /api/*`). `CF003` fires on a wildcard there when a write or `/api` entry lies in that subtree, and on a reflected Origin with credentials wherever it is.
- A `<script src>` written as attribute text is read as the browser reads it, HTML character references decoded first: `&sol;`, `&#47;` and `&#x2f;` are `/`, and `&period;&period;&sol;` is a `..` segment that is resolved before the path is recorded. ASCII tabs and newlines, written out or as `&Tab;` and `&NewLine;`, are dropped as a URL parser drops them: `https&Tab;://cdn.test/x.js` is `https://cdn.test/x.js`. A named reference rimlatch does not know stays in the path as written, and such a path is covered by `allowedScriptOrigins` only through its whole origin, never a path prefix or an exact URL.
- `allowedScriptOrigins` takes a whole origin (`https://cdn.example.com`, every path on it), a path prefix ending in `/` (`https://cdn.jsdelivr.net/npm/pkg@1/`), or one exact script URL without its query string. A script the list covers raises no new-origin and no new-path finding. The new-path finding's target is the script URL (`https://cdn.jsdelivr.net/npm/evil@1/y.js index.html`), the other two halves keep `origin file`.
- A Worker keeps its catch-all `ALL` entry unless the file refuses other methods with a 405 (`if (request.method !== "POST") return ...405`, or a `switch` whose `default:` does), or default-exports a router: an identifier with explicit method routes registered on it (`app.get(...)`, `router.post(...)`) and no `.all`, `.use`, `.on` or mounted sub-router. `export default handler` on its own keeps `ALL`.
- Entries are ratcheted per file, so two apps serving the same `METHOD target` are compared separately. A moved file keeps its history only one to one: one entry removed and one added under the same `METHOD target`. If two are added, both are new.
- Public env keys and tenant queries exclude test code (`test/`, `tests/`, `e2e/`, `*.test.*`, `*.spec.*`). Routes under `app/` and `pages/` still count, even at paths such as `/test`.
- An entry listed in `publicRoutes` is exempt from `AUTH001`/`AUTH002`/`AUTH003`. Adding it there is itself a `POL001` review finding, so the decision is visible in the PR.
- Echoing `Origin` is recorded as `allowlist` only when an Origin comparison (`ALLOWED.has(origin)`, an Origin-checking abuse control) decides that very header value: a ternary producing it, an `if` around it, or a guard clause returning before it. A file's CORS posture is its worst assignment: `reflect+credentials`, then `*`, `reflect`, `dynamic`, `allowlist`, a literal origin. A variable used as the header value is judged by every value the file gives that name, in any scope, and takes the worst.
- Unknown top-level policy keys in head exit `2`. `check` ignores unknown keys in base so a PR can remove them. `POL001` reports added guard or abuse control symbols, tenant owner columns, allowlist additions, a raised `maxSuppressionDays` or a later suppression expiry. A suppression is live through its `expires` date.
- A wrangler config with `pages_build_output_dir` is a Pages project and has no `workers.dev` route to flag.
- A wrangler `main` is read when it names a tracked source file, with or without its extension (`src/index` is `src/index.tsx`, then `.ts`, `.jsx`, `.js`: the order esbuild resolves an implicit extension in) or as a directory with an `index` file of one of those four. `.mts`, `.cts`, `.mjs` and `.cjs` are read only when `main` spells the extension out. A `main` that names a build artefact, an absolute path, a path outside the repo or a file that is not code gives the Worker its `workers` config and no entry.
- A `<script>` is read one attribute at a time: a quoted value may hold `>`. In `.jsx`, `.tsx` and `.astro` files a `{expression}` is skipped whole, strings and their escaped quotes included; in `.html` and `.htm` a brace is an ordinary character. `src={"..."}` and `integrity={"..."}` count when the expression is one string literal with no `${}` (escapes in it are not decoded); any other expression is not a third-party `src` and not an integrity token. An expression longer than 2048 characters is not skipped whole: the rest of that tag is read without brace handling, and the next `<script>` is read normally.
- A `STATIC001` suppression that matches nothing is `POL002` stale unless it matches a script head loads that `allowedScriptOrigins` does not cover, since only that script could still raise the new-origin or new-path finding: without a base it is left alone for the ratchet, and with a base it is `POL003` like any other ratchet-rule suppression.
- Text meant for a person is sanitised: the text report, the Markdown report, and the `message.text` and suppression `justification` of a SARIF report drop terminal escapes and Unicode bidi controls and turn control characters and line separators into spaces. In Markdown, findings are also escaped so that they cannot add rows, HTML, Markdown links, emphasis or `@` mentions; a bare URL in a finding's message may still be autolinked by GitHub. `--format json` is for programs and prints every field raw, exactly as found: sanitise it yourself before showing it to anyone.

## Probing a deployed URL

```text
$ rimlatch probe https://staging.example.com
rimlatch: BLOCK - 1 blocking, 1 for review, 0 suppressed (probe of https://staging.example.com/)
BLOCK      PROBE007  https://staging.example.com/.env
           dotenv file is publicly readable
REVIEW     PROBE006  https://staging.example.com/
           no Permissions-Policy header
```

`probe` follows up to five redirects from `<url>` to a landing response and judges that. It never reads or writes the lock, and `snapshot` and `check` never call it.

| Rule | Severity | Fires when |
| --- | --- | --- |
| `PROBE001` | block | With `requireCsp`, no enforced CSP restricting scripts (`script-src`, `script-src-elem` or `default-src`). Allowing `'unsafe-eval'` or scripts from `*` blocks even when CSP is optional. Report-Only does not count. |
| `PROBE002` | block | A redirect downgrades an HTTPS start to HTTP, or the HTTPS landing response lacks `Strict-Transport-Security` with a single valid `max-age` of at least `minHstsMaxAge` (default 15552000, 180 days). |
| `PROBE003` | block | A CSP `frame-ancestors` that lets any site frame the page (a bare `http:` or `https:`, or a `*` host with or without a scheme, a port or a trailing `/`: `*`, `https://*`, `https://*:443`, `https://*/`), whatever `X-Frame-Options` says. When several enforced policies carry `frame-ancestors`, it fires only if they all grant any host on one common scheme and port: `https://*:443` beside `https://*:8443` admits no ancestor and passes. Or, with no `frame-ancestors` at all, an `X-Frame-Options` on which a browser would not refuse framing. Its comma-separated values are read as a set of distinct values: `DENY` or `SAMEORIGIN` in the set protects (so does a repeated `DENY, DENY`), and so does `ALLOWALL` beside any other value, which a browser treats as a conflict. `ALLOWALL` alone, or only unrecognised values such as `ALLOW-FROM`, does not. |
| `PROBE004` | review | `X-Content-Type-Options` is not `nosniff`. |
| `PROBE005` | review | `Referrer-Policy` is missing, names no policy a browser recognises, or the last one it recognises is `unsafe-url`. |
| `PROBE006` | review | `Permissions-Policy` is missing. |
| `PROBE007` | block | `/.env` answers 200 with `KEY=VALUE` lines, or `/.git/HEAD` with `ref: refs/...` or a 40-hex commit. |
| `PROBE008` | block | A sourcemap answers 200 with `"version": 3` and `"sources"`: the landing response's `SourceMap` / `X-SourceMap` header, and `<src>.map` for its first five distinct same-origin `<script src>`. |
| `PROBE009` | block | A `GET` with `Origin: https://rimlatch-probe-untrusted.invalid` gets that origin back in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true` (exactly `true`; the value is case-sensitive). Also `*` with `true`: an invalid combination browsers refuse for credentialed requests, and a sign the CORS setup is wrong. Also `null` with `true`: any site can send `Origin: null` from a sandboxed iframe. |
| `PROBE010` | review | The same origin is reflected without credentials. |
| `PROBE011` | block | A `Set-Cookie` without `Secure` on an `https:` response, or with `SameSite=None` and no `Secure`. |
| `PROBE012` | review | A `Set-Cookie` without `HttpOnly`, or without a `SameSite` of `Strict`, `Lax` or `None`. Cookies set by redirects on the way are included. |
| `PROBE013` | review | A `__Secure-` or `__Host-` cookie without `Secure`, or a `__Host-` cookie without `Path=/` or with a `Domain`: a browser discards it. |
| `PROBE014` | block | A response, the redirects on the way included, carries an `x-middleware-set-cookie` header that names a cookie with `HttpOnly`. Next.js uses that header internally to hand on the cookies a proxy or an Edge runtime route sets. A release that leaves it on the public response ([GHSA-f3mh-rxg3-f5g2](https://github.com/advisories/GHSA-f3mh-rxg3-f5g2): `next` 15.0.0 to 15.5.28 and 16.0.0 to 16.4.4) repeats the cookie's value where any script on the origin can read it with `fetch`. The header is read as a comma-joined list of cookies; one without `HttpOnly` raises nothing. |

A finding's target is the URL without its query string (`https://host/path`, or `https://host/path cookie <name>`), which is what a suppression's `target` glob matches. An exposed file is recognised by its body alone: an HTML page is never one, so an SPA catch-all or a soft 404 that answers 200 for every path raises nothing, and a real dotenv, Git HEAD or sourcemap is reported even when it is served as `text/html`.

Safety, since the URL may come from a pull request or a config file:

- Only `http:` and `https:`, no credentials in the URL, `GET` only. Every URL is held to this, a redirect or a sourcemap on an origin already probed included.
- The host is resolved with `dns.lookup(host, { all: true })` and refused if **any** address is loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) or reserved (link-local and cloud metadata `169.254.0.0/16` and `fe80::/10`, CGNAT `100.64.0.0/10`, unspecified `0.0.0.0/8` and `::`, multicast). An IPv4-mapped, IPv4-compatible or NAT64 IPv6 address is judged as the IPv4 address inside it.
- `--allow-loopback` opens loopback only; `--allow-private` opens private and loopback. No flag opens the reserved ranges.
- The connection is pinned: requests go through `node:http` / `node:https` with a resolver that answers only with the addresses the guard just cleared, so a DNS answer that changes afterwards (DNS rebinding) cannot move a request. The hostname still supplies the `Host` header, TLS SNI and the name the certificate is verified against.
- Every redirect (at most five) passes the guard. After the first public hop, neither flag permits a redirect to private or loopback addresses.
- Each request has one deadline (`--timeout`, default 8000 ms, at most 2147483647) from DNS resolution through the body. Each body is read up to `--max-bytes` (default 262144, maximum 16777216) and then dropped. A failed or timed-out request cancels the others and exits `2`.

The optional `probe` section of `rimlatch.policy.json` (found in `--dir`, or named with `--policy`) adjusts the checks; an unknown key exits `2`:

```json
{
  "schemaVersion": 1,
  "probe": {
    "minHstsMaxAge": 31536000,
    "requireCsp": true,
    "requireHsts": true,
    "requirePermissionsPolicy": false,
    "checkSensitivePaths": true,
    "checkCors": true,
    "checkCookies": true,
    "ignorePaths": ["/.git/HEAD", "/assets/*.map"]
  },
  "suppressions": [
    { "rule": "PROBE003", "target": "https://staging.example.com/", "reason": "framed by the partner portal", "expires": "2027-02-01" }
  ]
}
```

`ignorePaths` are path globs the sensitive-path check never requests. Suppressions follow the same rules as for `check`, `POL002` included: a `PROBE*` suppression that is expired, undated, unreasoned or matches nothing in this probe blocks, so keep one policy file per probed site.

## What rimlatch does NOT prove

rimlatch is a regression gate over *declared, syntactic* signals. It tells you a guard call disappeared; it cannot tell you the guard was right. Specifically:

- **It does not prove authorisation is correct (IDOR).** A handler that calls `requireUser()` and then loads `children` by an ID from the URL without checking ownership passes every rule. `DATA001` counts owner-column predicates; it does not know whether the value compared is the caller's. Only **integration tests that sign in as user A and request user B's records** prove that. Write them for every tenant-scoped route.
- **Not every route is an entry.** Next.js pages themselves (`getServerSideProps`, Server Components) are not entries, nor are Pages Router API files under a custom `pageExtensions`, a `'use server'` directive in a class or object method, or Cloudflare Pages advanced mode (`_worker.js`) and `_routes.json`. Astro pages are not entries either: under `src/pages/` only an endpoint (a `.js` or `.ts` file, `.mjs`, `.cjs`, `.mts` and `.cts` included) is one, so an on-demand `.astro` page (`prerender = false`, or any page under `output: "server"`) is left out of the lock, even one whose frontmatter handles a form `POST`. A Pages function inside a test-named directory or file (`functions/test/x.ts`, `*.test.ts`) is skipped even though Pages would serve it. Next.js proxy coverage uses matchers, not conditional path checks inside the proxy.
- **Astro `src/middleware.*` confers no guard.** It is not read and never appears in the lock's `proxies`. An endpoint or action guarded only there is recorded with no guard, so a new server-rendered one raises `AUTH002` until a guard is called in the handler or a same-file helper, or the entry is listed in `publicRoutes`. A guard removed from the middleware raises no finding.
- **A Pages `_middleware` guard is a shape, not a proof.** The guard call must sit where every request reaches it; rimlatch does not check that its result is used, that the middleware goes on to call `next()`, that `next` was not first handed on under another name (`const go = context.next`), or that a guard imported from another module and listed in an `onRequest` array (rather than called) does anything: such an array element earns no guard. A middleware that only sometimes guards earns none, even for the paths it does guard.
- **Script paths are compared as text.** `STATIC001` sees that a `<script>` now loads another path on a known origin; it does not know what either path serves. A CDN alias that serves new code under the same path (`@latest`, a moved tag) changes nothing in the lock, which is what the SRI half is for. A version bump is a new path and a review finding by design.
- **A `schemaVersion: 1` base lock is not ratcheted.** On the upgrade PR, base-versus-head rules are skipped, so a guard removed in that same PR is not reported. Keep the upgrade PR to the lock.
- **A suppression is not tied to a branch or a base.** A ratchet-rule suppression that matches nothing against one base is reviewed (`POL003`) rather than removed, because another base may still need it; while it stays, it silences every matching finding on every base until `expires`. One base cannot show whether a suppression is still needed elsewhere.
- **`probe` judges only the responses it requests.** `PROBE011` to `PROBE014` read the cookies on the anonymous `GET` of the URL it was given and on its redirects. A cookie first set by a sign-in, or by another route, is never seen: a pass does not show that a session cookie carries its flags or stays out of `x-middleware-set-cookie`. Probe the URL that sets the cookie.
- **It does not see account hygiene.** Cloudflare and GitHub 2FA, API token scopes, who holds dashboard access, secret rotation, leaked credentials in git history, and whether `wrangler secret` values are strong are all outside the repository and outside this tool.
- **It does not follow imports or types.** Guards are matched by name within the handler and its same-file helpers. A guard buried in another module, or a function that merely shares a guard's name, is invisible or misread. Name your guards in the policy.
- **It does not understand opaque routing.** For a Worker, guards and abuse controls are attributed to the whole file, not to individual paths. A 405 guard clause inside one helper is taken as the Worker's method list, even if another path skips it.
- **It does not resolve re-exports or symlinks.** A re-exported handler is listed without guards, and a symlinked source file stops the run instead of being read.
- **It does not read what is not tracked source.** A Worker whose wrangler `main` is a build artefact or an untracked file has no entry, so its guards and abuse controls are not ratcheted. A framework config added to a directory makes it a framework root, whose `dist/` and `node_modules/` are then not read. A wrangler config shows in the lock's `workers`, but an empty `next.config.*` or `astro.config.*` in a project whose adapter is already listed adds nothing to the lock: the only trace is the entries that leave the lock diff, and no rule fires on a removed entry, so review a new framework config like any other change to the surface. In a plain directory that is not a git repo, nothing under a directory named `node_modules` is read at any depth. A `<script>` whose `src` or `integrity` is a JSX expression other than a plain string literal is not resolved: the origin goes unrecorded, and the integrity counts as missing. The `<script>` reader is a tag scanner, not a JSX or HTML parser: it does not know comments, strings or script bodies outside a tag, a `{` in a `.html` file is not an expression, and after a `{expression}` longer than 2048 characters the rest of that tag may be misread.
- **`STATIC001` checks the shape of an integrity token, not the hash.** A well-formed digest of the wrong file passes here and fails in the browser. A digest of the wrong length is reported even though a browser would refuse the script rather than load it unchecked.
- **A Next.js proxy guard is not an authorisation boundary.** Next.js says so of `proxy.ts` / `middleware.ts`, and since its [December 2026 security release](https://nextjs.org/blog/december-2026-security-release) a way round the proxy is fixed upstream as an ordinary bug, not published as a vulnerability. rimlatch still records the proxy as a guard, so a route it covers passes `AUTH002`. `AUTH003` flags for review a new route whose only guard is the proxy and one downgraded to it; a proxy-only route already in the base lock raises nothing and is left to the ratchet, so read the lock for `"via": "proxy"` to find those. Call a guard in the handler or a wrapper. A Cloudflare Pages `_middleware` proxy is never an `AUTH003` finding.
- **Next.js proxy discovery assumes the default `pageExtensions`.** A proxy under a custom extension is not seen and confers no guard; two proxy files at one level are recorded and neither is credited.
- **`snapshot` and `check` do not run your app.** No runtime behaviour, no deployed configuration, no WAF or rate-limit rules set in a dashboard, no dependency vulnerabilities.
- **`probe` sees one anonymous `GET` of one URL.** It does not log in, crawl, submit forms, send `OPTIONS` preflights or try other methods, so headers, cookies and CORS on other paths, behind authentication or on write handlers go unseen. It looks for two well-known files and a handful of sourcemaps, not for every backup, dump or admin path. A header being present says nothing about whether its value is right for your app: a CSP that passes can still allow an injectable origin, and a `frame-ancestors` naming one partner's wildcard subdomain is not judged. `Access-Control-Allow-Origin: null` is seen only if the server sends it to the probe's own `Origin`; a server that echoes `null` only when asked with `Origin: null` goes unseen.
- **`probe`'s SSRF guard judges addresses, not what answers on them.** Each connection is pinned to the addresses the guard cleared, so DNS rebinding cannot move a request. But a public address that forwards to an internal service, or a network that routes a public-looking range internally, looks public to the guard. Prefer running `probe` from CI over a machine inside a private network.

A passing gate means no unsuppressed `block` findings. It does not mean the app is secure.

## Who fixes findings and leaves the CI gate?

`rimlatch` is free and MIT-licensed, and most teams can install the gate themselves using the quick start above. If you want the author to read the handlers that touch customer data, work through blocking findings as pull requests, add cross-tenant IDOR tests in the time the week has left, and wire `rimlatch` into your CI with a written handover, Sorvard runs a fixed-price one-week [hardening sprint](https://sorvard.com) for Next.js, Astro and Cloudflare apps.

## Related

- [`ujai/mcpobserve`](https://github.com/ujai/mcpobserve) — sibling SRE tool: observability for MCP servers. rimlatch gates what changes before merge; mcpobserve watches what runs after.

## Development

```sh
npm ci
npm run typecheck
npm test        # builds, then runs the node:test suites, including the R1-R5 regression repos and the loopback-only probe suite
```

A weekly workflow, the upstream canary, snapshots one fixture app per adapter (failing if an expected entry, proxy or Worker config goes missing from the lock), typechecks the Next.js and Astro fixtures against the newest `typescript`, `next` and `astro`, runs `wrangler deploy --dry-run` on the Worker config, and typechecks and tests a copy of rimlatch on `typescript@6`. To run the offline half after a build:

```sh
node scripts/upstream-canary.mjs --fixtures-only
```

[MAINTENANCE.md](MAINTENANCE.md) has the rest: the scope gate for a new rule, the automated maintenance, the quarterly review and the release contract.

MIT © 2026 Abu Dzar Ismail

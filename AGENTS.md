# rimlatch — Agent Rules

Attack-surface lockfile and security regression gate for TypeScript & Cloudflare web apps, plus a passive probe of a deployed URL. Read `CONTEXT.md` first and use its terms verbatim.

## Commands

- `npm run typecheck` — `tsc --noEmit` over `src/` and `test/`.
- `npm test` — builds to `dist/`, then runs `node --test dist/test/*.test.js`.
- `node scripts/upstream-canary.mjs --fixtures-only` — after a build: fixture recall of all four adapters, offline. Without the flag it also runs the upstream drift checks, which install into a temporary directory and need the network.

## Invariants

1. **Dependencies are frozen**: `typescript`, `smol-toml`, `@types/node`. Nothing else, including dev dependencies.
2. **Extractors are syntax-only**: `ts.createSourceFile`, never `ts.createProgram`, a type checker or module resolution.
3. **The lock is deterministic**: a pure function of the tracked files and the policy's symbol lists. No timestamps, line numbers, absolute paths, hashed build chunks or locale-dependent ordering (sort with `cmp` from `src/repo.ts`).
4. **`snapshot` and `check` are offline**: no network access, ever. The only subprocess is `git`. `probe` is the one command that uses the network, and only as follows: `GET` requests to the URL it was given, its redirects and same-origin paths; every target, redirects included, cleared by `assertProbeTarget` (`src/ssrf.ts`) first and its connection pinned to the addresses that call returned; every request bounded by one deadline from DNS resolution to the last body byte, and every body by the byte cap. Nothing `probe` does may be imported by `src/check.ts` or `src/extract.ts`.
5. **Two severities**: `block` and `review`. `POL001`, `POL002` and `POL003` are never suppressible.
6. **Exit codes are a contract**. The CLI: `0` pass or review-only, `1` unsuppressed `block` finding, `2` usage or invalid configuration, or a probe URL that is refused, unreachable or timed out (`ConfigError`). The action (`action.yml`) passes the CLI's code through and adds only two of its own: `1` for a review-only report under `fail-on-review: true`, and `2` for an input it refuses or a report file it cannot write, in which case no report file is left changed.
7. **`schemaVersion: 2` lock shapes are frozen** (`src/types.ts`); the policy stays at `schemaVersion: 1`. A new signal needs a new rule or a schema bump, not a silently added field. A base lock is validated against the complete shape of its own version before anything else is decided. A valid `schemaVersion: 1` base lock (the version 2 shapes without `cloudflare-pages` and without a script `path`) skips the ratchet (`ratchet: false`) so an upgrade PR is not judged against a lock that saw less; a malformed lock of either version, or any other version, exits `2`. Probe findings never enter the lock; the policy's `probe` section is read by `probe` alone.

## Layout

- `src/extractors/` — one file per adapter plus `signals.ts` (headers, env keys, scripts, tenant queries) and `shared.ts`.
- `src/extract.ts` — runs the extractors and canonicalises the lock.
- `src/rules.ts` — every rule, the ratchet and suppression handling.
- `src/check.ts`, `src/cli.ts`, `src/format.ts` — orchestration, argument parsing, report formats.
- `src/probe.ts`, `src/ssrf.ts` — the `probe` command: requests and `PROBE*` checks, and the address guard every request passes first.
- `test/regressions.test.ts` — the R1–R5 acceptance suite. Each case must exit `1` on the bad diff and `0` on the fix, in a real temporary git repository.
- `test/probe.test.ts` — the `probe` suite. Loopback `node:http` servers only (`--allow-loopback`); a test must never reach an external host.
- `test/action.test.ts` — runs the `run:` script of `action.yml` itself under `bash`, in `check` and `probe` mode. Loopback only, as above. Inputs reach that script through `env: RL_*`, never `${{ }}` inside `run:`.
- `scripts/upstream-canary.mjs` — the weekly upstream canary (`.github/workflows/upstream-canary.yml`): one fixture app per adapter and the lock records each must yield, then drift checks against the newest `typescript`, `next`, `astro` and `wrangler`. Plain Node, outside `tsconfig.json` and the package. Every install and copy goes to a temporary directory outside the repo; `package.json` and `package-lock.json` are never written.
- `MAINTENANCE.md` — the scope gate for a new rule, the automated maintenance, the quarterly review and the release contract.

## Changing behaviour

- A new rule or extractor signal passes the scope gate in `MAINTENANCE.md`, and ships with a regression case proving both the block and the pass.
- A rule that compares head with base belongs in `RATCHET_RULES` so its suppressions are not reported as unmatched when the ratchet is skipped. When the ratchet runs, an unmatched suppression of such a rule is a `POL003` review, never `POL002`, because another base may still need it.
- A rule only `probe` can fire is named `PROBE*`: `check` leaves its suppressions to `probe`, and `probe` leaves every other rule's to `check`.
- A new address range or request path in `probe` ships with a test that the guard refuses it before any request is made.
- Keep `README.md`'s "What rimlatch does NOT prove" section honest when a rule's reach changes.

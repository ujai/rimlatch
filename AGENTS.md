# rimlatch — Agent Rules

Attack-surface lockfile and security regression gate for TypeScript & Cloudflare web apps. Read `CONTEXT.md` first and use its terms verbatim.

## Commands

- `npm run typecheck` — `tsc --noEmit` over `src/` and `test/`.
- `npm test` — builds to `dist/`, then runs `node --test dist/test/*.test.js`.

## Invariants

1. **Dependencies are frozen**: `typescript`, `smol-toml`, `@types/node`. Nothing else, including dev dependencies.
2. **Extractors are syntax-only**: `ts.createSourceFile`, never `ts.createProgram`, a type checker or module resolution.
3. **The lock is deterministic**: a pure function of the tracked files and the policy's symbol lists. No timestamps, line numbers, absolute paths, hashed build chunks or locale-dependent ordering (sort with `cmp` from `src/repo.ts`).
4. **The CLI is offline**: no network access, ever. The only subprocess is `git`.
5. **Two severities**: `block` and `review`. `POL001` and `POL002` are never suppressible.
6. **Exit codes are a contract**: `0` pass or review-only, `1` unsuppressed `block` finding, `2` usage or invalid configuration (`ConfigError`).
7. **`schemaVersion: 1` shapes are frozen** (`src/types.ts`). A new signal needs a new rule or a schema bump, not a silently added field.

## Layout

- `src/extractors/` — one file per adapter plus `signals.ts` (headers, env keys, scripts, tenant queries) and `shared.ts`.
- `src/extract.ts` — runs the extractors and canonicalises the lock.
- `src/rules.ts` — every rule, the ratchet and suppression handling.
- `src/check.ts`, `src/cli.ts`, `src/format.ts` — orchestration, argument parsing, report formats.
- `test/regressions.test.ts` — the R1–R5 acceptance suite. Each case must exit `1` on the bad diff and `0` on the fix, in a real temporary git repository.

## Changing behaviour

- A new rule or extractor signal ships with a regression case proving both the block and the pass.
- A rule that compares head with base belongs in `RATCHET_RULES` so its suppressions are not reported as unmatched when the ratchet is skipped.
- Keep `README.md`'s "What rimlatch does NOT prove" section honest when a rule's reach changes.

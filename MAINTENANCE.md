# Maintaining rimlatch

How a rule gets in, what runs without anyone asking, what a maintainer reviews by hand each quarter, and what a release owes the repos that use it. Terms are those of [CONTEXT.md](CONTEXT.md); the invariants are those of [AGENTS.md](AGENTS.md).

## Scope gate for a new rule

A new rule or extractor signal is admitted only when all of this is true:

1. **The seven invariants in `AGENTS.md` still hold.** That rules out CVE feeds, taint analysis, any request beyond `probe`'s passive `GET`, any network access in `snapshot` or `check`, and any new dependency.
2. **The signal is deterministic.** It is read by a syntax-only extractor (`ts.createSourceFile`, no program, no type checker), or it is in the response to an anonymous `GET` from `probe`: to the URL it was given, a redirect of it or a same-origin path.
3. **It ships with a regression case for both sides**: the expected finding and severity on the bad change (exit `1` for a `block` finding, exit `0` for a `review` finding) and its absence on the fix (exit `0`). For `check` the case runs the CLI in a real temporary git repository, as `test/regressions.test.ts` does. For `probe` it is a loopback case in `test/probe.test.ts`.

Intake comes from two sources and no others:

- **Dogfood misses.** A change to the surface of `hairoot`, `abudzar.work`, `sorvard` or `kisas` that should have raised a finding and did not.
- **Public bypasses.** A published way round a guard, a proxy or a response header in the documented behaviour of `nextjs`, `astro`, Cloudflare (`cloudflare-worker`, `cloudflare-pages`) or the browser header specifications.

A request that fits neither source, or fails one of the three conditions, is declined. [What rimlatch does NOT prove](README.md#what-rimlatch-does-not-prove) is where a declined limit gets written down.

## Automated maintenance

| What | When | It does |
| --- | --- | --- |
| CI, `.github/workflows/ci.yml` | Every pull request and every push to `main` | `npm run typecheck` and `npm test` on Node 20, 22, 24 and 26. |
| Dependabot, `.github/dependabot.yml` | Monthly | Opens update PRs for `npm` and for `github-actions`, at most five open version-update PRs per ecosystem (security updates have their own limit). Minor and patch `npm` releases come as one PR, action updates as one PR, a major `npm` release on its own. A `uses:` pinned to a full commit SHA is moved to the new SHA with its version comment. |
| Upstream canary, `.github/workflows/upstream-canary.yml` | 04:00 UTC every Monday, and on manual dispatch | Runs `scripts/upstream-canary.mjs` on Node 24 with read-only permissions. A failed run is the notification. |

Dependabot never raises a new major of `@types/node`: `.github/dependabot.yml` ignores `version-update:semver-major` for it. `engines` in `package.json` puts the floor at Node 20.12 and CI runs Node 20, 22, 24 and 26, so types from a later major would let code typecheck against APIs those versions do not have. Minor and patch releases still arrive in the grouped PR. Raise the major by hand in the PR that moves the floor.

The canary has two halves:

- **Fixture recall.** One fixture app per adapter in a temporary git repository. `rimlatch snapshot` must put every expected entry, proxy and Worker config in the lock.
- **Upstream drift.** In a temporary directory, `typescript@latest` typechecks the Next.js and Astro fixtures against `next@latest` and `astro@latest`. The latest wrangler must accept the Worker fixture's `wrangler.jsonc` with `wrangler deploy --dry-run`. A separate copy of rimlatch must typecheck and pass its tests on `typescript@6`, the last major with the classic JavaScript compiler API. `package.json` takes TypeScript 5 and 6 (`^5.8.3 || ^6`). CI and the action run the 6 that `package-lock.json` resolves, and the canary the newest 6. No job runs 5: it stays in the range so a project that already has it gets no second copy.

TypeScript 7 is declined for now. It removed `createSourceFile` from the main JavaScript export, and the parser it ships instead runs a native child process, which invariant 4 does not allow `snapshot` and `check`. It also reparses JSDoc into real nodes in JavaScript files, which moved the lock of a test repository. Dependabot has been told to ignore that major (`@dependabot ignore this major version` on #16), so no PR will raise it again: take it up when `typescript` ships an in-process parser.

To run it locally after `npm run build`:

```sh
node scripts/upstream-canary.mjs --fixtures-only   # offline: fixture recall alone
node scripts/upstream-canary.mjs                   # also the upstream drift checks; needs the network
```

When a run fails, the line that says `FAIL` names the half:

| Failing line | It means | Do |
| --- | --- | --- |
| An adapter under `fixture recall` | An extractor stopped yielding a record for a shape the README documents. | Fix the extractor and add the regression case. |
| `the Next.js fixture typechecks`, `the Astro fixture typechecks` | Upstream renamed or removed an export, a signature or a config key the fixture uses. | Read the release notes. If a file name, export name or config key an extractor reads has moved, change the extractor, its regression case and the fixture together. If only types moved, change the fixture. |
| `wrangler accepts apps/api/wrangler.jsonc` | wrangler no longer takes a key the fixture sets. | Read how `src/extractors/cloudflare.ts` takes that key, and change both if it has moved. |
| `rimlatch typechecks on typescript 6`, `rimlatch's test suite passes on it` | The copy failed on the latest TypeScript 6 release. | Compare the diagnostics or failing tests with the compiler in `package-lock.json`, an earlier 6. The `^5.8.3 || ^6` range in `package.json` lets an install of the package resolve the failing release, so users can hit it. Fix compatibility, or cap the range below that release until it is fixed. |

## Quarterly review

About an hour, once a quarter.

1. **Read the five standards tables against their sources.** Each is hardcoded, so it only changes when someone looks.

   | File | Symbol | Holds | Compare with |
   | --- | --- | --- | --- |
   | `src/policy.ts` | `SECRET_SHAPE` | The name fragments that make a key secret-shaped for `CF001` and `BUILD001` (`PUBLIC_SHAPE` beside it lists the public suffixes that are excused). | Key names in the dogfood repos' wrangler `vars` and public env keys, and credential names in the Cloudflare and Next.js docs. |
   | `src/probe.ts` | `REFERRER_POLICIES` | The eight `Referrer-Policy` values `PROBE005` takes as recognised. | The policy list in the W3C Referrer Policy specification. |
   | `src/probe.ts` | `SENSITIVE_PATHS` | The paths `PROBE007` requests (`/.env`, `/.git/HEAD`) and the body signature that marks each as exposed. | Files found publicly readable on the dogfood sites or in public write-ups, and whether each signature still excludes an HTML page. |
   | `src/extractors/signals.ts` | `QUERY_STARTS` | The Drizzle calls that start a tenant query for `DATA001`: `from`, `update`, `delete`. | The query builders in the Drizzle release the dogfood repos run. |
   | `src/rules.ts` | `RULES` | Every rule with its severity and title. | The two rule tables in `README.md`: same rules, same severities. |

2. **Run an adversarial bypass pass over the five classes [SECURITY.md](SECURITY.md#in-scope) puts in scope.** For each, try to get a wrong exit `0` or a missing finding, then read the tests for the case you tried.

   | Class | Code | Tests |
   | --- | --- | --- |
   | The SSRF guard of `probe` | `src/ssrf.ts`, `src/probe.ts` | `test/probe.test.ts` |
   | Policy and ratchet bypasses | `src/rules.ts`, `src/policy.ts`, `src/check.ts` | `test/regressions.test.ts`, `test/security.test.ts`, `test/unit.test.ts` |
   | The GitHub Action: inputs, paths, workflow commands | `action.yml` | `test/action.test.ts` |
   | Extractor and probe gaps on documented shapes | `src/extractors/`, `src/probe.ts` | `test/v2.test.ts`, `test/security.test.ts`, `test/hardening.test.ts`, `test/probe.test.ts`, the canary fixtures |
   | Symlinks and paths outside the project directory in `snapshot` and `check` | `src/repo.ts`, `src/check.ts` | `test/security.test.ts`, `test/hardening.test.ts` |

   A bypass that works is a vulnerability: handle it as `SECURITY.md` says, and ship the fix with its regression case.

3. **Review the quarter's upstream canary runs and every open Dependabot PR.** Merge each PR, or close it with the reason.

## Releases and rollout

- **Behaviour-change note.** A release that adds a `block` or `review` rule, or tightens one, says so in its release notes, with the rule and what now raises a finding. `review` counts as much as `block`: under `fail-on-review: true` the action exits `1` on a review-only report, so a new `review` rule can fail a step that passed the day before.
- **Dogfood replay before the tag.** Run the candidate's `check` in `hairoot`, `abudzar.work`, `sorvard` and `kisas`, and `probe` where the repo uses it. Read every finding the released version does not raise. Each one is either intended, and goes in the behaviour-change note, or a bug, and blocks the tag.
- **Consumers roll forward by reviewed SHA.** A repo that uses the action pins it to a full commit SHA and moves that pin through its own Dependabot `github-actions` PR, read and merged by a person. No bot pushes a new pin across repos.

Publishing is `.github/workflows/release.yml`: it refuses a prerelease, a tag that is not `vX.Y.Z`, a commit that is not on `main`, and a tag that differs from the version in `package.json` or the one the built CLI reports.

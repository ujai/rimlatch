# rimlatch — Ubiquitous Language

Use these terms verbatim in code, docs, findings and reviews. Aliases in the right-hand column are refused.

| Term | Meaning | Not |
| --- | --- | --- |
| **surface** | Everything an outside caller can reach or read: entries, proxies, Worker configs, headers, public env keys, script origins. | "API", "endpoints" |
| **lock** / **lockfile** | `rimlatch.lock.json`: the committed, canonical snapshot of the surface. A pure function of the tracked files. | "manifest", "baseline file" |
| **policy** | `rimlatch.policy.json`: the human-owned declarations the extractors and rules read (symbols, public routes, allowlists, suppressions, and the `probe` section that only **probe** reads). | "config", "settings" |
| **snapshot** | Writing the lock from a fresh extraction (`rimlatch snapshot`). | "generate", "scan" |
| **check** | Re-extracting head, comparing with the committed lock and the base ref, running every rule (`rimlatch check`). | "audit", "lint" |
| **probe** | Passively requesting a deployed URL (`rimlatch probe <url>`): `GET` only, behind the SSRF guard, reporting `PROBE*` findings. The one command that uses the network; it never reads or writes the lock. | "scan", "pentest", "crawl" |
| **head** | The working tree being checked. | "current", "new" |
| **base** | The git ref (`--base`) whose committed lock and policy head is compared against. | "old", "main" |
| **ratchet** | The base-versus-head comparison: the surface may tighten freely, but loosening is a finding. Skipped when base has no lock, or a valid `schemaVersion: 1` lock; a malformed base lock of either version is not skipped, it exits `2`. | "diff", "drift detection" |
| **extractor** | Syntax-only reader (`ts.createSourceFile`, never a program or type checker) that turns files into lock fields. | "scanner", "analyser" |
| **adapter** | A framework an extractor recognises: `nextjs`, `astro`, `cloudflare-worker`, `cloudflare-pages`. | "plugin", "integration" |
| **entry** | One reachable handler in the lock: a `route`, a `server-action`, or a `worker`. Identified by its **entry key**, `METHOD target`. | "endpoint", "handler" |
| **opaque routing** | A Worker routes requests in code, so its guards and abuse controls are attributed to the whole file. | "dynamic routes" |
| **guard** | A call to a policy `guardSymbols` member that authenticates or authorises: `inline` (in the handler), `wrapper` (via a same-file helper or a wrapping call), or `proxy` (a guarding proxy whose matcher covers the route). | "auth check", "middleware" |
| **abuse control** | A call to a policy `abuseControlSymbols` member that limits anonymous abuse (Turnstile, Origin check, rate limit). | "protection", "bot check" |
| **proxy** | Next.js `proxy.ts` / `middleware.ts` and its `config.matcher`, or a Cloudflare Pages `functions/**/_middleware.*` (or `_middleware_.*`) and the subtree it runs on. | "middleware" (in prose) |
| **tenant query** | A Drizzle `.from/.update/.delete(<tenant table>)` chain, counted `scoped` when a `.where(...)` names an owner column, else `unscoped`. | "RLS", "tenant check" |
| **finding** | One rule result with a severity, a target and a message. | "issue", "violation", "alert" |
| **block** / **review** | The only two severities. `block` fails the gate (CLI exit 1); `review` is surfaced for a human and passes (CLI exit 0; the action exits 1 on it only under `fail-on-review: true`). | "error", "warning", "critical" |
| **suppression** | A dated, reasoned policy entry that silences matching findings until it expires. `POL001`, `POL002` and `POL003` are never suppressible. | "ignore", "waiver", "allowlist" |
| **weakening** | A policy change that loosens the gate (new public route, new suppression, removed symbol or tenant table). Always a `POL001` review finding. | "policy drift" |

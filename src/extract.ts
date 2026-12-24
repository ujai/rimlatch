import type ts from "typescript";
import { parse } from "./ast.js";
import { extractAstro } from "./extractors/astro.js";
import { extractCloudflarePages } from "./extractors/cloudflare-pages.js";
import { extractCloudflare } from "./extractors/cloudflare.js";
import { extractNextjs } from "./extractors/nextjs.js";
import type { Ctx } from "./extractors/shared.js";
import { extractSignals } from "./extractors/signals.js";
import { cmp, openRepo } from "./repo.js";
import type { ResolvedPolicy, RimLatch } from "./types.js";

export interface Extraction {
  lock: RimLatch;
  /** Secret-shaped, non-public env names read by source. Used by `--build` scanning; never written to the lock. */
  privateEnvKeys: string[];
}

/** Drops duplicates and orders by `key`, so output never depends on traversal order. */
function canonicalList<T>(items: readonly T[], key: (item: T) => string): T[] {
  const byKey = new Map(items.map((item) => [key(item), item]));
  return [...byKey.keys()].sort(cmp).map((k) => byKey.get(k) as T);
}

const fields = (...parts: (string | boolean)[]): string => parts.join("\0");

/** Derives the attack-surface lock for `dir`: a pure function of its tracked files and the policy's symbol lists. */
export function extract(dir: string, policy: ResolvedPolicy): Extraction {
  const repo = openRepo(dir);
  const parsed = new Map<string, ts.SourceFile>();
  const ctx: Ctx = {
    repo,
    policy,
    sf(file) {
      let sf = parsed.get(file);
      if (!sf) parsed.set(file, (sf = parse(file, repo.read(file))));
      return sf;
    },
    adapters: new Set(),
    entries: [],
    proxies: [],
    workers: [],
    headers: [],
    publicEnvKeys: new Set(),
    scriptOrigins: [],
  };
  extractNextjs(ctx);
  extractAstro(ctx);
  extractCloudflare(ctx);
  extractCloudflarePages(ctx);
  const signals = extractSignals(ctx);

  const entries = ctx.entries.map((e) => ({
    ...e,
    guards: canonicalList(e.guards, (g) => fields(g.symbol, g.via)),
    abuseControls: [...e.abuseControls].sort(cmp),
  }));
  const lock: RimLatch = {
    schemaVersion: 2,
    adapters: [...ctx.adapters].sort(cmp),
    entries: canonicalList(entries, (e) => fields(e.kind, e.framework, e.target, e.method, e.file)),
    proxies: canonicalList(ctx.proxies, (p) => p.file),
    workers: canonicalList(ctx.workers, (w) => fields(w.file, w.env)),
    headers: canonicalList(ctx.headers, (h) => fields(h.file, h.pathPattern)),
    publicEnvKeys: [...ctx.publicEnvKeys].sort(cmp),
    scriptOrigins: canonicalList(ctx.scriptOrigins, (s) => fields(s.origin, s.path, s.file, s.pinnedCdn, s.hasSri)),
    ...(signals.tenantQueries ? { tenantQueries: signals.tenantQueries } : {}),
  };
  return { lock, privateEnvKeys: signals.privateEnvKeys };
}

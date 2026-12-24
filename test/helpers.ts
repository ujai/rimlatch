import { execFile, execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { TestContext } from "node:test";
import { fileURLToPath } from "node:url";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

export const POLICY = {
  schemaVersion: 1,
  guardSymbols: ["auth.api.getSession", "requireRole", "requireUser"],
  abuseControlSymbols: ["verifyTurnstile", "checkOrigin", "rateLimit"],
  publicRoutes: [] as string[],
  suppressions: [] as { rule: string; target: string; reason?: string; expires?: string }[],
};

export type Files = Record<string, string | object | null>;

/** Writes files into `dir`; an object is written as JSON, `null` deletes. */
export function write(dir: string, files: Files): void {
  for (const [file, content] of Object.entries(files)) {
    const path = join(dir, file);
    if (content === null) rmSync(path, { force: true });
    else {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, typeof content === "string" ? content : `${JSON.stringify(content, null, 2)}\n`);
    }
  }
}

export function git(dir: string, ...args: string[]): string {
  return execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], {
    cwd: dir,
    encoding: "utf8",
  });
}

export function rimlatch(dir: string, ...args: string[]): { status: number | null; stdout: string; stderr: string } {
  const run = spawnSync(process.execPath, [CLI, ...args], { cwd: dir, encoding: "utf8" });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr };
}

/** The CLI without blocking the event loop, so a server in the test process can answer it. */
export function rimlatchAsync(dir: string, ...args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, [CLI, ...args], { cwd: dir, encoding: "utf8" }, (err, stdout, stderr) => {
      done({ status: err === null ? 0 : typeof err.code === "number" ? err.code : null, stdout, stderr });
    });
  });
}

/** Stages everything, refreshes the lockfile and commits: the state a merged PR leaves on the base branch. */
export function commitSnapshot(dir: string, message: string): void {
  git(dir, "add", "-A");
  rimlatch(dir, "snapshot");
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", message);
}

/** A real temporary git repository with `files` and an up-to-date lockfile committed. */
export function makeRepo(files: Files): string {
  const dir = mkdtempSync(join(tmpdir(), "rimlatch-"));
  git(dir, "init", "-q", "-b", "main");
  write(dir, files);
  commitSnapshot(dir, "base");
  return dir;
}

/** Applies a working-tree change the way a PR author would: edit, re-snapshot, then run the gate against HEAD. */
export function checkChange(dir: string, files: Files, ...args: string[]): { status: number | null; stdout: string; stderr: string } {
  write(dir, files);
  git(dir, "add", "-A");
  rimlatch(dir, "snapshot");
  return rimlatch(dir, "check", "--base", "HEAD", ...args);
}

export const isoDate = (offsetDays: number): string => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);

export type Handler = (req: IncomingMessage, res: ServerResponse) => void;
export interface Reply {
  status?: number;
  headers?: Record<string, string | string[]>;
  body?: string;
}

export const HARDENED = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "geolocation=()",
};
export const TEXT = { "content-type": "text/plain" };
export const PAGE = "<!doctype html><title>ok</title>";

/** A loopback server for one test; `seen` records every request as `METHOD path`. */
export async function serve(t: TestContext, handler: Handler): Promise<{ url: string; seen: string[] }> {
  const seen: string[] = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    handler(req, res);
  });
  await new Promise<void>((listening) => server.listen(0, "127.0.0.1", listening));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  // Listening on a TCP port, so `address()` is the AddressInfo form, never a pipe name or null.
  const address = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${address.port}`, seen };
}

/** Routes by path, with hardened headers unless a reply overrides them; anything else is `fallback`. */
export const site =
  (routes: Record<string, Reply>, fallback: Reply = { status: 404, headers: TEXT, body: "not found" }, base: Record<string, string> = HARDENED): Handler =>
  (req, res) => {
    const reply = routes[new URL(req.url ?? "/", "http://x").pathname] ?? fallback;
    res.writeHead(reply.status ?? 200, { ...base, ...reply.headers });
    res.end(reply.body ?? PAGE);
  };

/** A temporary directory removed after the test, holding `policy` as its `rimlatch.policy.json` when given. */
export function tempDir(t: TestContext, policy?: object): string {
  const dir = mkdtempSync(join(tmpdir(), "rimlatch-probe-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  if (policy) write(dir, { "rimlatch.policy.json": policy });
  return dir;
}

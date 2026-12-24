import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, statSync, writeSync, type Stats } from "node:fs";
import { basename, dirname, join, sep } from "node:path";

/** Usage or configuration problem: the CLI maps it to exit code 2. */
export class ConfigError extends Error {}

/** Never source. A plain directory has no ignore rules to keep these out of the walk, so it skips them at any depth. */
const DEPENDENCY_DIRS = new Set(["node_modules", ".git"]);
/** Build output only where a build writes it: directly beneath the repo root or a framework root. */
const BUILD_DIRS = new Set(["dist", ".next", ".astro", ".wrangler"]);
/**
 * A directory holding one of these, as a regular file, is a framework root. In a git listing, dependency and build
 * directories alike are skipped only directly beneath the repo root or a framework root: a bare `package.json` does
 * not make the `dist/` beside it invisible, and a tracked file is not hidden by the name of a directory above it.
 */
const FRAMEWORK_CONFIG = /^(?:(?:next|astro)\.config\.[cm]?[jt]s|wrangler(?:\.[^/]+)?\.(?:toml|jsonc|json))$/;
const WALK_FILE_LIMIT = 20_000;
const WALK_DEPTH_LIMIT = 12;
/** Files an extractor may read. A symlink with one of these names is refused rather than skipped, so a route cannot hide behind one. */
const SURFACE_FILE = /\.(?:[cm]?[jt]sx?|json|jsonc|toml|html?|astro)$|(?:^|\/)_headers$/;
/** Absent on Windows, where the lstat check before every open is the only barrier. */
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/** Locale-independent ordering, so the lockfile is byte-identical on every machine. */
export const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export const sortedUnique = (values: Iterable<string>): string[] => [...new Set(values)].sort(cmp);

/** The one object guard of the package; fields stay `unknown` and are checked where they are read. */
export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const errno = (err: unknown): string => (err as NodeJS.ErrnoException).code ?? "unknown error";

/** `path` equals `root` or lies beneath it. Both must already be canonical. */
export const isInside = (root: string, path: string): boolean => path === root || path.startsWith(root.endsWith(sep) ? root : root + sep);

function lstatOrNull(path: string, label: string): Stats | null {
  try {
    return lstatSync(path);
  } catch (err) {
    if (errno(err) === "ENOENT") return null;
    throw new ConfigError(`${label}: cannot stat (${errno(err)})`);
  }
}

/**
 * Text of the regular file at `path`; null when nothing is there or it is larger than `limit` bytes.
 * A symlink, a directory or an unreadable file is a `ConfigError`.
 */
export function readRegularFile(path: string, label: string, limit = Infinity): string | null {
  const stat = lstatOrNull(path, label);
  if (stat === null) return null;
  if (!stat.isFile()) throw new ConfigError(`${label}: refusing to read ${stat.isSymbolicLink() ? "a symlink" : "a non-regular file"}`);
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | NOFOLLOW);
  } catch (err) {
    throw new ConfigError(`${label}: cannot read (${errno(err)})`);
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile()) throw new ConfigError(`${label}: refusing to read a non-regular file`);
    return opened.size > limit ? null : readFileSync(fd, "utf8");
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    throw new ConfigError(`${label}: cannot read (${errno(err)})`);
  } finally {
    closeSync(fd);
  }
}

/**
 * Atomically replaces `dir/name` without ever writing through a symlink: the text goes to an exclusively created
 * temporary file in the same directory, which is then renamed over the target.
 */
export function writeRegularFile(dir: string, name: string, text: string): void {
  if (name !== basename(name)) throw new ConfigError(`${name}: must be a plain file name`);
  let root: string;
  try {
    root = realpathSync(dir);
  } catch (err) {
    throw new ConfigError(`${dir}: cannot resolve directory (${errno(err)})`);
  }
  const target = join(root, name);
  const refuseUnlessRegular = (): void => {
    const stat = lstatOrNull(target, name);
    if (stat && !stat.isFile()) throw new ConfigError(`${name}: refusing to write over ${stat.isSymbolicLink() ? "a symlink" : "a non-regular file"}`);
  };
  refuseUnlessRegular();
  const temp = join(root, `.${name}.${randomBytes(6).toString("hex")}.tmp`);
  let fd: number;
  try {
    fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o644);
  } catch (err) {
    throw new ConfigError(`${name}: cannot create temporary file (${errno(err)})`);
  }
  try {
    try {
      writeSync(fd, text);
    } finally {
      closeSync(fd);
    }
    refuseUnlessRegular();
    if (!isInside(root, realpathSync(dirname(target)))) throw new ConfigError(`${name}: resolves outside ${dir}`);
    renameSync(temp, target);
  } catch (err) {
    rmSync(temp, { force: true });
    throw err instanceof ConfigError ? err : new ConfigError(`${name}: cannot write (${errno(err)})`);
  }
}

interface GitRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runGit(dir: string, args: string[]): GitRun {
  const run = spawnSync("git", ["-c", "core.fsmonitor=false", ...args], { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 256 * 1024 * 1024 });
  return { status: run.error ? null : run.status, stdout: run.stdout ?? "", stderr: (run.stderr ?? "").trim().split("\n")[0] };
}

/** Resolves `--base` to a commit SHA once, so later reads cannot be redirected by a ref that moves or parses as an option. */
export function resolveCommit(dir: string, ref: string): string {
  if (ref === "" || ref.startsWith("-")) throw new ConfigError(`--base: invalid git ref ${JSON.stringify(ref)}`);
  const run = runGit(dir, ["rev-parse", "--verify", "--quiet", "--end-of-options", `${ref}^{commit}`]);
  const sha = run.stdout.trim();
  if (run.status !== 0 || !/^[0-9a-f]{40,64}$/.test(sha)) throw new ConfigError(`--base: unknown git ref ${ref}`);
  return sha;
}

/**
 * Text of `file` (relative to `dir`) in commit `sha`; null only when the commit genuinely has no such file.
 * Every other git failure is a `ConfigError`: a baseline that cannot be read must never look like a missing one.
 */
export function readAtCommit(dir: string, sha: string, file: string): string | null {
  const tree = runGit(dir, ["ls-tree", "-z", sha, "--", file]);
  if (tree.status !== 0) throw new ConfigError(`git ls-tree ${sha} ${file} failed: ${tree.stderr || "git could not be run"}`);
  if (tree.stdout === "") return null;
  const [mode, type, object] = tree.stdout.split("\t")[0].split(" ");
  if (type !== "blob" || mode === "120000") throw new ConfigError(`${sha}:${file}: not a regular file in the base commit`);
  const blob = runGit(dir, ["cat-file", "blob", object]);
  if (blob.status !== 0) throw new ConfigError(`git cat-file ${object} (${sha}:${file}) failed: ${blob.stderr || "git could not be run"}`);
  return blob.stdout;
}

function walk(dir: string): string[] {
  const files: string[] = [];
  const visit = (rel: string, depth: number): void => {
    const items = readdirSync(join(dir, rel), { withFileTypes: true });
    const project = !rel || items.some((item) => item.isFile() && FRAMEWORK_CONFIG.test(item.name));
    for (const item of items) {
      const path = rel ? `${rel}/${item.name}` : item.name;
      if (item.isFile() || item.isSymbolicLink()) {
        if (files.length >= WALK_FILE_LIMIT) throw new ConfigError(`more than ${WALK_FILE_LIMIT} files in ${dir}`);
        files.push(path);
      } else if (item.isDirectory() && !DEPENDENCY_DIRS.has(item.name) && !(project && BUILD_DIRS.has(item.name))) {
        if (depth >= WALK_DEPTH_LIMIT) throw new ConfigError(`${path}: deeper than ${WALK_DEPTH_LIMIT} directories`);
        visit(path, depth + 1);
      }
    }
  };
  try {
    visit("", 0);
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    throw new ConfigError(`${dir}: cannot enumerate files (${errno(err)})`);
  }
  return files;
}

/** The normal listing covers the skill at its canonical path. Only the alias is skipped. */
function isSkillLink(root: string, file: string): boolean {
  const name = /^\.claude\/skills\/([a-zA-Z0-9_-]+)$/.exec(file)?.[1];
  if (!name) return false;
  const link = join(root, file);
  const target = join(root, ".agents", "skills", name);
  return readlinkSync(link) === `../../.agents/skills/${name}` && realpathSync.native(link) === target;
}

export interface Repo {
  readonly dir: string;
  /** Sorted repo-relative POSIX paths of regular files. */
  readonly files: readonly string[];
  readonly skillLinks: readonly string[];
  has(file: string): boolean;
  read(file: string): string;
}

/**
 * Tracked and not-ignored regular files of a git repo; a bounded directory walk when `dir` is not one.
 * Refuse symlinked directories except verified skill links. Never read symlinked source files.
 */
export function openRepo(dir: string): Repo {
  let root: string;
  try {
    root = realpathSync(dir);
  } catch (err) {
    throw new ConfigError(`${dir}: cannot resolve directory (${errno(err)})`);
  }
  const listed = runGit(dir, ["ls-files", "-co", "--exclude-standard", "-z"]);
  if (listed.status !== 0) {
    for (let parent = root; ; parent = dirname(parent)) {
      if (lstatOrNull(join(parent, ".git"), ".git")) throw new ConfigError(`git ls-files failed: ${listed.stderr || "git could not be run"}`);
      if (parent === dirname(parent)) break;
    }
  }
  const raw = listed.status === 0 ? listed.stdout.split("\0") : walk(root);
  // The listing still names tracked files deleted from the working tree: a config that is gone roots nothing.
  const projects = new Set([""]);
  for (const file of raw) {
    const slash = file.lastIndexOf("/") + 1;
    if (slash > 0 && FRAMEWORK_CONFIG.test(file.slice(slash)) && lstatOrNull(join(root, file), file)?.isFile()) projects.add(file.slice(0, slash));
  }
  const checked = new Set<string>();
  const skillLinks: string[] = [];
  const files = sortedUnique(raw).filter((file) => {
    if (!file) return false;
    for (let at = 0, slash = file.indexOf("/"); slash !== -1; at = slash + 1, slash = file.indexOf("/", at)) {
      const parent = file.slice(0, slash);
      if (checked.has(parent)) continue;
      const name = file.slice(at, slash);
      if ((DEPENDENCY_DIRS.has(name) || BUILD_DIRS.has(name)) && projects.has(file.slice(0, at))) return false;
      if (lstatOrNull(join(root, parent), parent)?.isSymbolicLink()) throw new ConfigError(`${parent}: refusing a symlinked directory`);
      checked.add(parent);
    }
    const path = join(root, file);
    const stat = lstatOrNull(path, file);
    if (stat?.isSymbolicLink()) {
      if (SURFACE_FILE.test(file)) throw new ConfigError(`${file}: refusing to read a symlinked source file`);
      try {
        if (statSync(path, { throwIfNoEntry: false })?.isDirectory()) {
          if (!isSkillLink(root, file)) throw new ConfigError(`${file}: refusing a symlinked directory`);
          if (!skillLinks.length) {
            for (const parent of [".claude", ".claude/skills"]) {
              const config = readdirSync(join(root, parent)).sort(cmp).find((name) => name === "package.json" || FRAMEWORK_CONFIG.test(name));
              if (config) throw new ConfigError(`${file}: refusing a symlinked directory under a project rooted by ${parent}/${config}`);
            }
          }
          skillLinks.push(file);
        }
      } catch (err) {
        if (err instanceof ConfigError) throw err;
        throw new ConfigError(`${file}: cannot classify symlink (${errno(err)})`);
      }
    }
    // Deleted in the working tree but still in the index, or not a regular file: not part of head.
    return stat?.isFile() ?? false;
  });
  const known = new Set(files);
  const cache = new Map<string, string>();
  return {
    dir,
    files,
    skillLinks,
    has: (file) => known.has(file),
    read(file) {
      let text = cache.get(file);
      if (text === undefined) {
        const path = join(root, file);
        let real: string;
        try {
          real = realpathSync(path);
        } catch (err) {
          throw new ConfigError(`${file}: cannot read (${errno(err)})`);
        }
        if (real !== path) throw new ConfigError(`${file}: refusing to read through a symlink`);
        const read = readRegularFile(path, file);
        if (read === null) throw new ConfigError(`${file}: cannot read (ENOENT)`);
        cache.set(file, (text = read));
      }
      return text;
    },
  };
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => cmp(a, b))
      .map(([k, v]) => [k, sortKeys(v)]),
  );
}

/** Recursively key-sorted JSON, 2-space indent, trailing newline. */
export function canonicalJson(value: unknown): string {
  return `${JSON.stringify(sortKeys(value), null, 2)}\n`;
}

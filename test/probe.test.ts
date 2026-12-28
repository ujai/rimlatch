import assert from "node:assert/strict";
import type { IncomingMessage } from "node:http";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { classifyAddress, ConfigError, DEFAULT_PROBE_POLICY, inspectCookies, inspectHeaders, probe as pinnedProbe, type ProbeOptions, type Report } from "../src/index.js";
import { probeWithFetch } from "../src/probe.js";
import { HARDENED, isoDate, makeRepo, PAGE, POLICY, rimlatch, rimlatchAsync, serve, site, tempDir, TEXT, type Handler } from "./helpers.js";

/** The package's `probe`, or the same run over a stand-in transport when `fetch` is given: a seam `ProbeOptions` does not have. */
const probe = ({ fetch: transport, ...options }: ProbeOptions & { fetch?: typeof fetch }): Promise<Report> =>
  transport === undefined ? pinnedProbe(options) : probeWithFetch(options, transport);

/** In-process probe of a loopback server, reading no policy unless `options.dir` holds one. */
const run = (t: TestContext, url: string, options: Partial<ProbeOptions> = {}): Promise<Report> =>
  probe({ url, dir: options.dir ?? tempDir(t), allowLoopback: true, ...options });

const hits = (report: Report, rule?: string): string[] =>
  report.findings.filter((f) => !f.suppressed && (rule === undefined || f.rule === rule)).map((f) => `${f.rule} ${new URL(f.target.split(" ")[0]).pathname}${f.target.includes(" ") ? ` ${f.target.split(" ").slice(1).join(" ")}` : ""}: ${f.message}`);

/** A transport that answers anything and counts its calls: a refusal is proven by the count, not by an error it threw. */
function countingFetch(): { fetch: typeof fetch; calls: () => number } {
  let calls = 0;
  return {
    fetch: async () => {
      calls++;
      return new Response(PAGE, { headers: HARDENED });
    },
    calls: () => calls,
  };
}

test("PROBE: a hardened site passes with exit 0 and is only ever sent GET requests", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  const out = await rimlatchAsync(tempDir(t), "probe", `${url}/`, "--allow-loopback");
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed \(probe of http:\/\/127\.0\.0\.1:\d+\/\)\n$/);
  assert.deepEqual([...new Set(seen)].sort(), ["GET /", "GET /.env", "GET /.git/HEAD"]);
});

test("PROBE001-006: missing security headers block, weak ones are named", async (t) => {
  const bare = await serve(t, site({}, { headers: { "content-type": "text/html" } }, {}));
  const out = await rimlatchAsync(tempDir(t), "probe", bare.url, "--allow-loopback", "--format", "json");
  assert.equal(out.status, 1, out.stderr);
  const report = JSON.parse(out.stdout) as Report;
  assert.equal(report.status, "block");
  assert.deepEqual(
    report.findings.map((f) => [f.rule, f.severity]),
    [
      ["PROBE001", "block"],
      ["PROBE003", "block"],
      ["PROBE004", "review"],
      ["PROBE005", "review"],
      ["PROBE006", "review"],
    ],
  );

  const weak = await serve(
    t,
    site({ "/": { headers: { "content-security-policy": "script-src * 'unsafe-eval'", "x-frame-options": "ALLOWALL", "referrer-policy": "no-referrer, unsafe-url", "x-content-type-options": "sniff" } } }),
  );
  assert.deepEqual(hits(await run(t, weak.url)), [
    "PROBE001 /: Content-Security-Policy allows 'unsafe-eval' scripts",
    "PROBE001 /: Content-Security-Policy allows scripts from any origin (*)",
    "PROBE003 /: no X-Frame-Options (DENY or SAMEORIGIN) and no CSP frame-ancestors",
    "PROBE004 /: X-Content-Type-Options is not nosniff",
    "PROBE005 /: Referrer-Policy is unsafe-url",
  ]);
});

test("PROBE001/003: a second enforced policy narrows the first, and X-Frame-Options alone protects", () => {
  const rules = (headers: Record<string, string>): string[] => inspectHeaders(new URL("http://app.test/"), new Headers({ ...HARDENED, ...headers })).map((f) => f.rule);
  assert.deepEqual(rules({ "content-security-policy": "script-src 'self' 'unsafe-eval', script-src 'self'" }), ["PROBE003"]);
  assert.deepEqual(rules({ "content-security-policy": "default-src 'self' 'unsafe-eval'", "x-frame-options": "DENY" }), ["PROBE001"]);
  assert.deepEqual(rules({ "content-security-policy": "default-src 'self'", "x-frame-options": "sameorigin" }), []);
  assert.deepEqual(rules({ "content-security-policy": "default-src 'self'; frame-ancestors *" }), ["PROBE003"]);
});

test("PROBE003: an enforced frame-ancestors is judged alone, and X-Frame-Options counts only without one", () => {
  const framing = (headers: Record<string, string>): string[] =>
    inspectHeaders(new URL("http://app.test/"), new Headers({ ...HARDENED, ...headers }))
      .filter((f) => f.rule === "PROBE003")
      .map((f) => f.message);
  const wildcard = ["CSP frame-ancestors lets any site frame the page (*)"];
  assert.deepEqual(framing({ "content-security-policy": "default-src 'self'; frame-ancestors *", "x-frame-options": "DENY" }), wildcard);
  assert.deepEqual(framing({ "content-security-policy": "frame-ancestors *, frame-ancestors https://partner.test *", "x-frame-options": "SAMEORIGIN" }), wildcard);
  // Every policy is enforced, so one that restricts framing is enough, whatever X-Frame-Options says.
  assert.deepEqual(framing({ "content-security-policy": "frame-ancestors *, frame-ancestors 'self'" }), []);
  assert.deepEqual(framing({ "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-frame-options": "ALLOWALL" }), []);
  assert.deepEqual(framing({ "content-security-policy": "default-src 'self'", "x-frame-options": "DENY" }), []);
  assert.deepEqual(framing({ "content-security-policy": "default-src 'self'", "x-frame-options": "ALLOWALL" }), ["no X-Frame-Options (DENY or SAMEORIGIN) and no CSP frame-ancestors"]);
});

test("PROBE001: script origins follow script-src-elem, 'unsafe-eval' follows script-src", () => {
  const scripts = (csp: string): string[] =>
    inspectHeaders(new URL("http://app.test/"), new Headers({ ...HARDENED, "content-security-policy": `${csp}; frame-ancestors 'none'` })).map((f) => f.message);
  const anyOrigin = "Content-Security-Policy allows scripts from any origin (*)";
  const unsafeEval = "Content-Security-Policy allows 'unsafe-eval' scripts";
  assert.deepEqual(scripts("script-src 'self'; script-src-elem *"), [anyOrigin]);
  assert.deepEqual(scripts("default-src 'self'; script-src-elem *"), [anyOrigin]);
  assert.deepEqual(scripts("script-src *; script-src-elem 'self'"), []);
  assert.deepEqual(scripts("default-src *; script-src 'self'"), []);
  // script-src-elem does not govern eval: its 'unsafe-eval' is inert, and it cannot hide script-src's.
  assert.deepEqual(scripts("script-src 'self'; script-src-elem 'self' 'unsafe-eval'"), []);
  assert.deepEqual(scripts("script-src 'self' 'unsafe-eval'; script-src-elem 'self'"), [unsafeEval]);
  assert.deepEqual(scripts("default-src 'unsafe-eval' *; script-src-elem 'self'"), [unsafeEval]);
});

test("PROBE005: the last recognised Referrer-Policy token is the effective one", () => {
  const referrer = (value: string): string[] =>
    inspectHeaders(new URL("http://app.test/"), new Headers({ ...HARDENED, "referrer-policy": value })).map((f) => `${f.rule}: ${f.message}`);
  assert.deepEqual(referrer("strict-origin, some-future-policy"), []);
  assert.deepEqual(referrer("Same-Origin"), []);
  assert.deepEqual(referrer("unsafe-url, some-future-policy"), ["PROBE005: Referrer-Policy is unsafe-url"]);
  assert.deepEqual(referrer("unsafe-url, no-referrer"), []);
  for (const unrecognised of ["some-future-policy", "none", "no-referrer strict-origin", ""]) {
    assert.deepEqual(referrer(unrecognised), ["PROBE005: Referrer-Policy names no recognised policy"], JSON.stringify(unrecognised));
  }
});

test("PROBE002: HSTS is required on https only, and max-age must reach the policy minimum", () => {
  const hsts = (url: string, value?: string, policy = DEFAULT_PROBE_POLICY): string[] =>
    inspectHeaders(new URL(url), new Headers({ ...HARDENED, ...(value === undefined ? {} : { "strict-transport-security": value }) }), policy).map((f) => `${f.rule}: ${f.message}`);
  assert.deepEqual(hsts("http://app.test/"), []);
  assert.deepEqual(hsts("https://app.test/"), ["PROBE002: no Strict-Transport-Security header"]);
  assert.deepEqual(hsts("https://app.test/", "max-age=300; includeSubDomains"), ["PROBE002: Strict-Transport-Security max-age 300 is below 15552000"]);
  assert.deepEqual(hsts("https://app.test/", "max-age=15552000"), []);
  assert.deepEqual(hsts("https://app.test/", "max-age=300", { ...DEFAULT_PROBE_POLICY, minHstsMaxAge: 300 }), []);
  assert.deepEqual(hsts("https://app.test/", undefined, { ...DEFAULT_PROBE_POLICY, requireHsts: false }), []);

  for (const valid of ['max-age="31536000"; includeSubDomains; preload', "includeSubDomains; MAX-AGE = 15552000 ;", "max-age=015552000"]) assert.deepEqual(hsts("https://app.test/", valid), [], valid);
  // A browser ignores each of these, so none may count as a max-age.
  for (const invalid of [
    "xmax-age=31536000",
    "not-max-age=31536000; includeSubDomains",
    "max-age=31536000abc",
    "max-age=31536000 seconds",
    "max-age=3153.6e4",
    'max-age="31536000',
    "max-age=",
    "max-age",
    "includeSubDomains",
    "max-age=31536000; max-age=31536000",
    "max-age=31536000, max-age=0",
  ]) {
    assert.deepEqual(hsts("https://app.test/", invalid), ["PROBE002: Strict-Transport-Security has no valid max-age directive"], invalid);
  }
});

test("PROBE007/008: an exposed .env, .git/HEAD and sourcemap block; cross-origin scripts are never requested", async (t) => {
  const map = { headers: { "content-type": "application/json" }, body: '{"version":3,"sources":["src/app.ts"],"mappings":""}' };
  const { url, seen } = await serve(
    t,
    site({
      "/": { headers: { sourcemap: "/static/main.js.map" }, body: `<script src="/assets/app.js?v=2"></script><script src='https://cdn.test/lib.js'></script><script defer src=/assets/vendor.js></script>` },
      "/.env": { headers: TEXT, body: "# production\nDATABASE_URL=postgres://u:p@db/app\n" },
      "/.git/HEAD": { headers: TEXT, body: "ref: refs/heads/main\n" },
      "/assets/app.js.map": map,
      "/static/main.js.map": map,
    }),
  );
  const out = await rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback");
  assert.equal(out.status, 1, out.stderr);
  const report = await run(t, url);
  assert.deepEqual(hits(report), [
    "PROBE007 /.env: dotenv file is publicly readable",
    "PROBE007 /.git/HEAD: git repository is publicly readable",
    "PROBE008 /assets/app.js.map: sourcemap is publicly readable",
    "PROBE008 /static/main.js.map: sourcemap is publicly readable",
  ]);
  assert.ok(seen.includes("GET /assets/vendor.js.map"), "an unquoted src is followed too");
  assert.ok(seen.every((line) => !line.includes("lib.js")));

  const detached = await serve(t, site({ "/.git/HEAD": { headers: TEXT, body: `${"0123456789abcdef".repeat(2)}01234567\n` } }));
  assert.deepEqual(hits(await run(t, detached.url), "PROBE007"), ["PROBE007 /.git/HEAD: git repository is publicly readable"]);
});

test("PROBE007/008: a text/html Content-Type does not hide a dotenv, a Git HEAD or a sourcemap", async (t) => {
  // HARDENED labels every reply text/html; the bodies are the real files.
  const mislabelled = await serve(
    t,
    site({
      "/": { headers: { sourcemap: "/main.js.map" }, body: `<!doctype html><script src="/app.js"></script>` },
      "/.env": { body: "\n# production\nexport DATABASE_URL=postgres://u:p@db/app\n" },
      "/.git/HEAD": { body: "ref: refs/heads/main\n" },
      "/app.js.map": { body: ' {"version": 3, "sources": ["src/app.ts"], "mappings": ""}' },
      "/main.js.map": { body: '{"version":3,"file":"main.js","sources":[],"mappings":""}' },
    }),
  );
  assert.deepEqual(hits(await run(t, mislabelled.url)), [
    "PROBE007 /.env: dotenv file is publicly readable",
    "PROBE007 /.git/HEAD: git repository is publicly readable",
    "PROBE008 /app.js.map: sourcemap is publicly readable",
    "PROBE008 /main.js.map: sourcemap is publicly readable",
  ]);

  // A page stays a page: the same paths answering HTML that merely mentions the signatures raise nothing.
  const pages = await serve(
    t,
    site({
      "/": { body: `<!doctype html><script src="/app.js"></script>` },
      "/.env": { body: "<html><body><pre>DATABASE_URL=postgres://u:p@db/app</pre></body></html>" },
      "/.git/HEAD": { body: "<p>ref: refs/heads/main</p>" },
      "/app.js.map": { body: `<div>{"version":3,"sources":[]}</div>` },
    }),
  );
  assert.deepEqual(hits(await run(t, pages.url)), []);
});

test("PROBE008: only a real src attribute names a script, and the five-script cap counts distinct scripts", async (t) => {
  const tags = [
    `<script data-src="/lazy.js"></script>`,
    `<script data-note="see src=/quoted.js" async></script>`,
    `<script x-src='/prefixed.js' nosrc="/suffixed.js"></script>`,
    `<scripty src="/other-element.js"></scripty>`,
    `<script\n\ttype="module"\n\tSRC="/a.js"></script>`,
    `<script src="/a.js"></script>`,
    `<script src='/a.js'></script>`,
    `<script defer src=/a.js></script>`,
    `<script src="/a.js#fragment"></script>`,
    ...["b", "c", "d", "e", "f"].map((name) => `<script src="/${name}.js"></script>`),
  ];
  const { url, seen } = await serve(t, site({ "/": { body: `<!doctype html>${tags.join("\n")}` } }));
  assert.deepEqual(hits(await run(t, url)), []);
  assert.deepEqual(seen.filter((line) => line.endsWith(".map")).sort(), ["a", "b", "c", "d", "e"].map((name) => `GET /${name}.js.map`));
});

test("PROBE007/008: a 200 HTML catch-all is not an exposed file", async (t) => {
  const page = `<!doctype html><html><body><script src="/app.js"></script>API_KEY=not-a-dotenv</body></html>`;
  const spa = await serve(t, site({}, { body: page }));
  const out = await rimlatchAsync(tempDir(t), "probe", spa.url, "--allow-loopback");
  assert.equal(out.status, 0, out.stdout + out.stderr);
  assert.ok(spa.seen.includes("GET /.env") && spa.seen.includes("GET /.git/HEAD") && spa.seen.includes("GET /app.js.map"));

  // The same page behind a wrong content type, and a plain-text 404 body served with status 200.
  const mislabelled = await serve(t, site({ "/": {} }, { headers: { "content-type": "application/octet-stream" }, body: `\n  ${page}` }));
  assert.deepEqual(hits(await run(t, mislabelled.url)), []);
  const soft404 = await serve(t, site({ "/": { body: `<script src="/app.js"></script>` } }, { headers: TEXT, body: "Not found: path=/.env" }));
  assert.deepEqual(hits(await run(t, soft404.url)), []);
});

test("PROBE009/010: reflecting an untrusted Origin blocks with credentials and is for review without", async (t) => {
  const cors = (allowOrigin: (origin: string) => string, credentials: boolean | string): Handler => (req, res) => {
    const origin = req.headers.origin;
    res.writeHead(200, { ...HARDENED, ...(origin ? { "access-control-allow-origin": allowOrigin(origin) } : {}), ...(credentials ? { "access-control-allow-credentials": credentials === true ? "true" : credentials } : {}) });
    res.end(PAGE);
  };
  const reflect = (origin: string): string => origin;

  const withCredentials = await serve(t, cors(reflect, true));
  const blocked = await rimlatchAsync(tempDir(t), "probe", withCredentials.url, "--allow-loopback");
  assert.equal(blocked.status, 1, blocked.stderr);
  assert.match(blocked.stdout, /BLOCK      PROBE009  http:\/\/127\.0\.0\.1:\d+\/\n +reflects an untrusted Origin with Access-Control-Allow-Credentials: true/);

  const reflected = await serve(t, cors(reflect, false));
  const review = await rimlatchAsync(tempDir(t), "probe", reflected.url, "--allow-loopback");
  assert.equal(review.status, 0, review.stderr);
  assert.match(review.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review/);
  assert.match(review.stdout, /REVIEW     PROBE010/);

  const star = (): string => "*";
  assert.deepEqual(hits(await run(t, (await serve(t, cors(star, true))).url)), [
    "PROBE009 /: invalid CORS combination: Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true (browsers refuse it for credentialed requests)",
  ]);

  // The credentials value is case-sensitive: anything but `true` grants nothing, so only the reflection is left.
  for (const notTrue of ["TRUE", "True", "yes"]) {
    assert.deepEqual(hits(await run(t, (await serve(t, cors(reflect, notTrue))).url)), ["PROBE010 /: reflects an untrusted Origin in Access-Control-Allow-Origin"], notTrue);
    assert.deepEqual(hits(await run(t, (await serve(t, cors(star, notTrue))).url)), [], notTrue);
  }
  assert.deepEqual(hits(await run(t, (await serve(t, cors(reflect, " true "))).url), "PROBE009"), ["PROBE009 /: reflects an untrusted Origin with Access-Control-Allow-Credentials: true"]);
  assert.deepEqual(hits(await run(t, (await serve(t, cors(star, false))).url)), []);
  assert.deepEqual(hits(await run(t, (await serve(t, cors(() => "https://app.test", true))).url)), []);
});

test("PROBE: the package's probe has no transport option, so a fetch handed to it is never called", async (t) => {
  const { url, seen } = await serve(t, site({ "/": {} }));
  const transport = countingFetch();
  const report = await pinnedProbe({ url, dir: tempDir(t), allowLoopback: true, fetch: transport.fetch } as ProbeOptions);
  assert.equal(report.status, "pass");
  assert.equal(transport.calls(), 0);
  assert.ok(seen.includes("GET /"), "the request went over the pinned transport");
});

test("PROBE009: Access-Control-Allow-Origin: null blocks with credentials and is nothing without", async (t) => {
  const cors = (credentials: string | undefined): Handler => (_req, res) => {
    res.writeHead(200, { ...HARDENED, "access-control-allow-origin": "null", ...(credentials === undefined ? {} : { "access-control-allow-credentials": credentials }) });
    res.end(PAGE);
  };
  assert.deepEqual(hits(await run(t, (await serve(t, cors("true"))).url)), [
    "PROBE009 /: Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true (any site can send Origin: null from a sandboxed iframe)",
  ]);
  for (const harmless of [undefined, "false", "TRUE"]) assert.deepEqual(hits(await run(t, (await serve(t, cors(harmless))).url)), [], String(harmless));
});

test("PROBE003: a scheme-wide frame-ancestors is any origin, and repeated X-Frame-Options are read as a browser reads them", () => {
  const framing = (csp: string | undefined, ...xfo: string[]): string[] => {
    const headers = new Headers({ ...HARDENED, "content-security-policy": `default-src 'self'${csp === undefined ? "" : `; ${csp}`}` });
    for (const value of xfo) headers.append("x-frame-options", value);
    return inspectHeaders(new URL("https://app.test/"), headers, { ...DEFAULT_PROBE_POLICY, requireHsts: false }).map((f) => `${f.rule} ${f.message}`);
  };
  const any = (source: string): string[] => [`PROBE003 CSP frame-ancestors lets any site frame the page (${source})`];
  // A port or a trailing slash narrows nothing: an attacker serves on whichever port the source names.
  for (const source of ["https://*:443", "https://*/", "https://*:443/", "*:443", "*:*", "http://*:8080"]) assert.deepEqual(framing(`frame-ancestors ${source}`), any(source), source);
  for (const source of ["https://*.partner.test:443", "https://partner.test/", "https://*:port"]) assert.deepEqual(framing(`frame-ancestors ${source}`), [], source);
  assert.deepEqual(framing("frame-ancestors https:", "DENY"), any("https:"));
  assert.deepEqual(framing("frame-ancestors 'self' HTTP: https://partner.test"), any("http:"));
  assert.deepEqual(framing("frame-ancestors https://*"), any("https://*"));
  assert.deepEqual(framing("frame-ancestors http://*:*"), any("http://*:*"));
  // Both policies are enforced and each is open to all; the narrower of the two is what is left.
  assert.deepEqual(framing("frame-ancestors *, frame-ancestors https:"), any("https:"));
  assert.deepEqual(framing("frame-ancestors https://partner.test https://*.partner.test"), []);
  assert.deepEqual(framing("frame-ancestors https:, frame-ancestors 'self'"), []);
  assert.deepEqual(framing("frame-ancestors https://https:"), [], "a host is not a scheme");
  // Policies that are each open to any host, but on no scheme and port in common, admit no ancestor between them.
  for (const csp of [
    "frame-ancestors https://*:443, frame-ancestors https://*:8443",
    "frame-ancestors https://*, frame-ancestors *:8443",
    "frame-ancestors https://*:8443/, frame-ancestors https:, frame-ancestors https://*:9443",
    "frame-ancestors *:80, frame-ancestors https://*",
  ]) {
    assert.deepEqual(framing(csp), [], csp);
  }
  // One scheme and port granted by every policy is enough: the default port is 443 or 80 whether written or not,
  // a bare scheme or `:*` is every port, and `http` also matches `https`.
  assert.deepEqual(framing("frame-ancestors https://*:443 https://*:8443, frame-ancestors https://*:8443/"), any("https://*:8443"));
  assert.deepEqual(framing("frame-ancestors https://*, frame-ancestors https://*:443/, frame-ancestors *"), any("https://*"));
  assert.deepEqual(framing("frame-ancestors https:, frame-ancestors *:8443, frame-ancestors https://*:*"), any("https:"));
  assert.deepEqual(framing("frame-ancestors http://*:8443, frame-ancestors https://*:8443"), any("http://*:8443"));
  assert.deepEqual(framing("frame-ancestors http://*, frame-ancestors https://*:0443"), any("http://*"));
  assert.deepEqual(framing("frame-ancestors http:, frame-ancestors https:"), any("http:"));
  // A source without a scheme takes the page's: on an `http:` page `*:80` reaches `https:` ancestors on 443 too.
  const onHttp = inspectHeaders(new URL("http://app.test/"), new Headers({ ...HARDENED, "content-security-policy": "default-src 'self'; frame-ancestors *:80, frame-ancestors https://*" }));
  assert.deepEqual(onHttp.map((f) => `${f.rule} ${f.message}`), any("*:80"));

  const unprotected = ["PROBE003 no X-Frame-Options (DENY or SAMEORIGIN) and no CSP frame-ancestors"];
  // Distinct values that include ALLOWALL conflict, and a browser refuses to frame on a conflict.
  const conflicting = [["ALLOW-FROM https://partner.test, ALLOWALL"], ["ALLOWALL", "DENY"], ["allowall", "bogus"], ["ALLOWALL,"]];
  for (const values of [["DENY", "DENY"], ["DENY, DENY"], ["SAMEORIGIN", "sameorigin"], ["DENY", "SAMEORIGIN"], ["sameorigin , ALLOW-FROM https://partner.test"], ["DENY,"], ...conflicting]) {
    assert.deepEqual(framing(undefined, ...values), [], JSON.stringify(values));
  }
  // One distinct value that is not DENY or SAMEORIGIN, however often repeated, or several that are all unrecognised.
  for (const values of [[], ["ALLOWALL"], ["ALLOWALL", "allowall"], ["ALLOW-FROM https://a.test", "ALLOW-FROM https://b.test"], ["DENY SAMEORIGIN"], ["deny;"], [","]]) {
    assert.deepEqual(framing(undefined, ...values), unprotected, JSON.stringify(values));
  }
});

test("PROBE013: a __Host- or __Secure- cookie that breaks its prefix is for review; one that keeps it is not", async (t) => {
  const prefixed = (url: string, ...cookies: string[]): string[] =>
    inspectCookies(new URL(url), cookies.map((cookie) => `${cookie}; HttpOnly; SameSite=Lax`)).map((f) => `${f.rule} ${f.target.split(" ").at(-1)}: ${f.message}`);

  assert.deepEqual(prefixed("https://app.test/", "__Host-sid=1; Secure; Path=/", "__Secure-sid=1; Secure", "__Secure-wide=1; Secure; Domain=app.test; Path=/admin", "__host-lower=1; secure; path=/", "__Hostess=1; Secure"), []);
  assert.deepEqual(prefixed("http://app.test/", "__Host-sid=1; Path=/", "__Secure-sid=1", "__HOST-sid=1; Secure; Path=/app", "__Host-sid=1; Secure", "__Host-sid=1; Secure; Path=/; Domain=app.test"), [
    "PROBE013 __Host-sid: __Host- prefix without Secure",
    "PROBE013 __Secure-sid: __Secure- prefix without Secure",
    "PROBE013 __HOST-sid: __Host- prefix without Path=/",
    "PROBE013 __Host-sid: __Host- prefix without Path=/",
    "PROBE013 __Host-sid: __Host- prefix with a Domain attribute",
  ]);
  // An attribute's value is everything after its first `=`: `Path=/=x` is not `Path=/`.
  assert.deepEqual(prefixed("https://app.test/", "__Host-sid=1; Secure; Path=/=x", "__Host-ok=1; Secure; Path = /"), ["PROBE013 __Host-sid: __Host- prefix without Path=/"]);
  // On https the missing Secure is the blocking finding it always was, with the broken prefix beside it.
  assert.deepEqual(prefixed("https://app.test/", "__Secure-sid=1"), ["PROBE013 __Secure-sid: __Secure- prefix without Secure", "PROBE011 __Secure-sid: missing Secure on an https response"]);

  const { url } = await serve(t, site({ "/": { headers: { "set-cookie": ["__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=127.0.0.1"] } } }));
  const out = await rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback");
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review, 0 suppressed[^\n]*\nREVIEW     PROBE013  http:\/\/127\.0\.0\.1:\d+\/ cookie __Host-sid\n +__Host- prefix with a Domain attribute\n$/);
});

test("PROBE011/012: insecure Set-Cookie flags are reported per cookie", async (t) => {
  const { url } = await serve(t, site({ "/": { headers: { "set-cookie": ["sid=abc; Path=/", "track=1; SameSite=None; HttpOnly", "ok=1; HttpOnly; Secure; SameSite=Lax"] } } }));
  const out = await rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback", "--format", "json");
  assert.equal(out.status, 1, out.stderr);
  assert.deepEqual(hits(JSON.parse(out.stdout) as Report), [
    "PROBE011 / cookie track: SameSite=None without Secure",
    "PROBE012 / cookie sid: missing HttpOnly",
    "PROBE012 / cookie sid: missing SameSite",
  ]);
  assert.deepEqual(
    inspectCookies(new URL("https://app.test/"), ["sid=abc; HttpOnly; SameSite=Strict", "ok=1; httponly; secure; samesite=lax"]).map((f) => `${f.rule} ${f.target}: ${f.message}`),
    ["PROBE011 https://app.test/ cookie sid: missing Secure on an https response"],
  );

  // SameSite counts only as Strict, Lax or None; a browser treats anything else as if the attribute were absent.
  assert.deepEqual(
    inspectCookies(new URL("https://app.test/"), [
      "bare=1; Secure; HttpOnly; SameSite",
      "empty=1; Secure; HttpOnly; SameSite=",
      "bogus=1; Secure; HttpOnly; SameSite=Relaxed",
      "upper=1; Secure; HttpOnly; SameSite=STRICT",
      "none=1; Secure; HttpOnly; SameSite= None ",
      "absent=1; Secure; HttpOnly",
    ]).map((f) => `${f.rule} ${f.target.split(" ").at(-1)}: ${f.message}`),
    ["PROBE012 bare: SameSite is not Strict, Lax or None", "PROBE012 empty: SameSite is not Strict, Lax or None", "PROBE012 bogus: SameSite is not Strict, Lax or None", "PROBE012 absent: missing SameSite"],
  );
});

test("PROBE014: an HttpOnly cookie repeated in x-middleware-set-cookie blocks, on the landing response or a redirect", async (t) => {
  const session = "sid=1; HttpOnly; Secure; SameSite=Lax";
  const message = "HttpOnly cookie repeated in the x-middleware-set-cookie response header, which scripts can read";
  const cli = async (headers: Record<string, string | string[]>): Promise<{ status: number | null; stdout: string }> => {
    const { url } = await serve(t, site({ "/": { headers } }));
    return rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback");
  };

  const leaked = await cli({ "set-cookie": [session], "x-middleware-set-cookie": session });
  assert.equal(leaked.status, 1, leaked.stdout);
  assert.match(leaked.stdout, new RegExp(`^rimlatch: BLOCK - 1 blocking, 0 for review, 0 suppressed[^\\n]*\\nBLOCK      PROBE014  http://127\\.0\\.0\\.1:\\d+/ cookie sid\\n +${message}\\n$`));

  const fixed = await cli({ "set-cookie": [session] });
  assert.equal(fixed.status, 0, fixed.stdout);
  assert.match(fixed.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed[^\n]*\n$/);

  // A cookie without HttpOnly is readable by scripts already: the header gives nothing away.
  const readable = await cli({ "set-cookie": ["theme=dark; Secure; SameSite=Lax"], "x-middleware-set-cookie": "theme=dark; Secure; SameSite=Lax" });
  assert.equal(readable.status, 0, readable.stdout);
  assert.match(readable.stdout, /^rimlatch: REVIEW - 0 blocking, 1 for review, 0 suppressed[^\n]*\nREVIEW     PROBE012  [^\n]+ cookie theme\n +missing HttpOnly\n$/);

  // A redirect on the way is judged like the landing response, and `checkCookies: false` turns the rule off with the others.
  const redirecting = await serve(t, site({ "/": { status: 302, headers: { location: "/home", "x-middleware-set-cookie": session } }, "/home": {} }));
  assert.deepEqual(hits(await run(t, redirecting.url)), [`PROBE014 / cookie sid: ${message}`]);
  assert.deepEqual(hits(await run(t, redirecting.url, { dir: tempDir(t, { ...POLICY, probe: { checkCookies: false } }) })), []);

  // The header is a comma-joined list: the comma in an Expires date starts no cookie, and a name is reported once.
  const joined = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly,theme=dark; Path=/, sid=2; Path=/; httponly,a=3; HttpOnly";
  assert.deepEqual(
    inspectCookies(new URL("https://app.test/login?next=/"), [], joined).map((f) => `${f.severity} ${f.rule} ${f.target}`),
    ["block PROBE014 https://app.test/login cookie a", "block PROBE014 https://app.test/login cookie sid"],
  );
});

test("SSRF: address classes cover loopback, private and reserved ranges in both families", () => {
  const classes: Record<string, string[]> = {
    loopback: ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::127.0.0.1", "64:ff9b::7f00:1"],
    private: ["10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fc00::1", "fdab:cdef::1", "::ffff:10.0.0.1", "::ffff:192.168.0.1"],
    reserved: ["0.0.0.0", "0.1.2.3", "169.254.169.254", "100.64.0.1", "100.127.255.255", "224.0.0.1", "255.255.255.255", "::", "fe80::1", "fe80::1%eth0", "febf::1", "ff02::1", "::ffff:169.254.169.254", "not-an-ip"],
    public: ["93.184.216.34", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "169.253.0.1", "2606:4700::1111", "::ffff:93.184.216.34"],
  };
  for (const [kind, addresses] of Object.entries(classes)) for (const address of addresses) assert.equal(classifyAddress(address), kind, address);
});

test("SSRF: special-purpose networks and embedded addresses are refused before transport", async (t) => {
  const dir = tempDir(t);
  const transport = countingFetch();
  const reserved = ["192.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
    "64:ff9b:1::1", "100::1", "2001::1", "2001:db8::1", "2001:2::1", "2001:20::1", "2001:2f::1",
    "3fff::1", "3fff:fff::1", "5f00::1", "2001:10::1", "2001:1f::1",
    "4000::1", "2002:c000:0201::", "::ffff:0:198.51.100.1", "64:ff9b::203.0.113.1"];
  const url = (ip: string): string => `http://${ip.includes(":") ? `[${ip}]` : ip}/`;
  for (const ip of reserved) {
    assert.equal(classifyAddress(ip), "reserved", ip);
    await assert.rejects(probe({ dir, url: url(ip), allowPrivate: true, fetch: transport.fetch }), /reserved address/);
  }
  for (const [ip, kind] of [["2002:7f00:1::", "loopback"], ["2002:a00:1::", "private"], ["::ffff:0:127.0.0.1", "loopback"], ["fec0::1", "private"]]) {
    assert.equal(classifyAddress(ip), kind);
    await assert.rejects(probe({ dir, url: url(ip), fetch: transport.fetch }), ConfigError);
  }
  assert.equal(transport.calls(), 0);
  for (const ip of ["192.0.64.1", "192.0.127.255", "2002:0808:0808::", "2001:30::1", "2001:2:1::1", "2606:4700::1", "3fff:1000::1"]) {
    assert.equal(classifyAddress(ip), "public");
    assert.equal((await probe({ dir, url: url(ip), fetch: transport.fetch })).status, "pass");
  }
});

test("PROBE001: at least one enforced policy must restrict scripts", () => {
  for (const value of ["frame-ancestors 'none'", "object-src 'none'", "object-src 'none', frame-ancestors 'none'"]) {
    const check = (csp: string) => inspectHeaders(new URL("http://app.test"), new Headers({ "content-security-policy": csp })).filter((f) => f.rule === "PROBE001");
    assert.equal(check(value)[0]?.severity, "block");
    for (const directive of ["script-src", "script-src-elem", "default-src"]) assert.deepEqual(check(`${value}, ${directive} 'self'`), []);
  }
});

test("PROBE001: optional CSP permits framing alone but still rejects unsafe script sources", () => {
  const policy = { ...DEFAULT_PROBE_POLICY, requireCsp: false };
  const findings = (csp: string) => inspectHeaders(new URL("http://app.test"), new Headers({ "content-security-policy": csp }), policy)
    .filter((f) => f.rule === "PROBE001");
  assert.deepEqual(findings("frame-ancestors 'none'"), []);
  assert.equal(findings("script-src *")[0]?.severity, "block");
});

test("Redirects cannot use local opt-ins from public hosts or hide an HTTPS downgrade", async (t) => {
  const dir = tempDir(t, { schemaVersion: 1, probe: { checkSensitivePaths: false, checkCors: false } });
  const url = "https://192.0.64.1/";
  const redirect = (...locations: string[]): typeof fetch => async () => {
    const location = locations.shift();
    return location ? Response.redirect(location, 302) : new Response(null, { headers: { ...HARDENED, "strict-transport-security": "max-age=31536000" } });
  };
  for (const location of ["http://127.0.0.1/", "http://10.0.0.1/"]) {
    let calls = 0;
    await assert.rejects(probe({ dir, url, allowPrivate: true, allowLoopback: true, fetch: async () => {
      calls++;
      return Response.redirect(location, 302);
    } }), /refusing to probe/);
    assert.equal(calls, 1);
    calls = 0;
    await assert.rejects(probe({ dir, url: "http://127.0.0.1/start", allowPrivate: true, allowLoopback: true, fetch: async () => {
      calls++;
      return Response.redirect(calls === 1 ? url : location, 302);
    } }), /refusing to probe/);
    assert.equal(calls, 2);
  }
  for (const chain of [["http://192.0.64.1/"], ["/a", "http://192.0.64.1/", "/b"]]) {
    const report = await probe({ dir, url, fetch: redirect(...chain.map((path) => new URL(path, url).href)) });
    assert.equal(report.status, "block");
    assert.deepEqual(report.findings.map((f) => [f.rule, f.message]), [["PROBE002", "HTTPS downgraded to HTTP"]]);
  }
  assert.equal((await probe({ dir, url, fetch: redirect(`${url}secure`) })).status, "pass");
});

test("SSRF: loopback, private and reserved targets are refused before any request", async (t) => {
  const dir = tempDir(t);
  // Each refusal is proven twice over: the guard's own message, and a transport that was never called.
  const refused = async (url: string, message: RegExp, options: Partial<ProbeOptions> = {}): Promise<void> => {
    const transport = countingFetch();
    const label = `${url} ${JSON.stringify(options)}`;
    await assert.rejects(
      probe({ url, dir, fetch: transport.fetch, ...options }),
      (err: Error) => {
        assert.ok(err instanceof ConfigError, label);
        assert.match(err.message, message, label);
        return true;
      },
      label,
    );
    assert.equal(transport.calls(), 0, label);
  };
  const loopback = /^[^ ]+: refusing to probe, [^ ]+ is a loopback address \(pass --allow-loopback to probe it\)$/;
  const privateAddress = /^[^ ]+: refusing to probe, [^ ]+ is a private address \(pass --allow-private to probe it\)$/;
  const reserved = /^[^ ]+: refusing to probe, [^ ]+ is a reserved address$/;
  const refusals: [string, RegExp][] = [
    ["http://127.0.0.1/", loopback],
    ["http://localhost:9/", loopback],
    ["http://2130706433/", loopback],
    ["http://0x7f.1/", loopback],
    ["http://[::1]/", loopback],
    ["http://[::ffff:127.0.0.1]/", loopback],
    ["http://10.0.0.1/", privateAddress],
    ["http://172.16.0.1/", privateAddress],
    ["http://192.168.1.1/", privateAddress],
    ["http://[fc00::1]/", privateAddress],
    ["http://169.254.169.254/latest/meta-data/", reserved],
    ["http://[fe80::1]/", reserved],
    ["http://100.64.0.1/", reserved],
    ["http://0.0.0.0/", reserved],
    ["http://[::]/", reserved],
    ["ftp://93.184.216.34/", /^ftp:\/\/: only http: and https: URLs can be probed$/],
    ["file:///etc/passwd", /^file:\/\/: only http: and https: URLs can be probed$/],
    ["http://user:secret@93.184.216.34/", /^93\.184\.216\.34: refusing a URL with embedded credentials$/],
    ["http://user@93.184.216.34/", /^93\.184\.216\.34: refusing a URL with embedded credentials$/],
    ["not a url", /^not a valid URL$/],
    ["https://user:secret@[bad?token=private", /^not a valid URL$/],
  ];
  for (const [url, message] of refusals) await refused(url, message);
  // --allow-loopback opens loopback only; no flag opens metadata, CGNAT or the unspecified address.
  for (const url of ["http://10.0.0.1/", "http://192.168.1.1/", "http://[fc00::1]/"]) await refused(url, privateAddress, { allowLoopback: true });
  for (const url of ["http://169.254.169.254/", "http://[fe80::1]/", "http://100.64.0.1/", "http://0.0.0.0/"]) await refused(url, reserved, { allowPrivate: true });

  // What the name resolves to is what is judged, and one bad record among good ones is enough.
  const resolvesTo = (...addresses: string[]): ProbeOptions["lookup"] => async () => addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  await refused("http://metadata.test/", reserved, { lookup: resolvesTo("169.254.169.254"), allowPrivate: true });
  await refused("http://mixed.test/", privateAddress, { lookup: resolvesTo("93.184.216.34", "10.0.0.1") });
  await refused("http://mixed.test/", loopback, { lookup: resolvesTo("93.184.216.34", "::1") });
  await refused("http://nowhere.test/", /^nowhere\.test: resolves to no address$/, { lookup: resolvesTo() });

  // The transport is called once the guard is satisfied, so the zero above is a refusal and not a dead counter.
  const transport = countingFetch();
  assert.equal((await probe({ url: "http://93.184.216.34/", dir, fetch: transport.fetch })).status, "pass");
  assert.ok(transport.calls() > 0);

  const { url, seen } = await serve(t, site({ "/": {} }));
  const out = await rimlatchAsync(dir, "probe", url);
  assert.equal(out.status, 2);
  assert.match(out.stderr, /^rimlatch: 127\.0\.0\.1: refusing to probe, 127\.0\.0\.1 is a loopback address \(pass --allow-loopback to probe it\)/);
  assert.equal((await rimlatchAsync(dir, "probe", "http://192.168.1.1/")).status, 2);
  assert.deepEqual(seen, []);
  assert.equal((await run(t, url, { allowLoopback: false, allowPrivate: true })).status, "pass", "--allow-private includes loopback");
});

test("SSRF: every redirect target is re-validated, and redirects stop after five hops", async (t) => {
  const dir = tempDir(t);
  // A public address that redirects to loopback: the second hop must be refused without being requested.
  const requested: string[] = [];
  const toLoopback: typeof fetch = async (input) => {
    requested.push(String(input));
    return new Response(null, { status: 302, headers: { location: "http://127.0.0.1:8080/admin" } });
  };
  await assert.rejects(probe({ url: "http://93.184.216.34/", dir, fetch: toLoopback }), /127\.0\.0\.1 is a loopback address/);
  assert.deepEqual(requested, ["http://93.184.216.34/"]);

  const toPrivate = await serve(t, site({ "/": { status: 302, headers: { location: "http://10.0.0.1/internal" } } }));
  const out = await rimlatchAsync(dir, "probe", toPrivate.url, "--allow-loopback");
  assert.equal(out.status, 2);
  assert.match(out.stderr, /10\.0\.0\.1 is a private address/);
  const toFile = await serve(t, site({ "/": { status: 301, headers: { location: "file:///etc/passwd" } } }));
  await assert.rejects(run(t, toFile.url), /only http: and https: URLs can be probed/);
  assert.deepEqual(toFile.seen, ["GET /"]);

  // An origin does not show credentials: a redirect within the origin already cleared is judged as a URL again.
  const withCredentials = await serve(t, (req, res) => res.writeHead(302, { location: `http://user:secret@${req.headers.host}/home` }).end());
  await assert.rejects(run(t, withCredentials.url), (err: Error) => err instanceof ConfigError && /^127\.0\.0\.1:\d+: refusing a URL with embedded credentials$/.test(err.message));
  assert.deepEqual(withCredentials.seen, ["GET /"]);
  // The same holds for a sourcemap URL built from a same-origin script.
  const scripted = await serve(t, (req, res) => site({ "/": { body: `<!doctype html><script src="//user:secret@${req.headers.host}/app.js"></script>` } })(req, res));
  await assert.rejects(run(t, scripted.url), (err: Error) => err instanceof ConfigError && /refusing a URL with embedded credentials$/.test(err.message));
  assert.ok(scripted.seen.every((line) => !line.includes("app.js")), scripted.seen.join(", "));

  const loop = await serve(t, (req, res) => res.writeHead(307, { location: `/hop${req.url?.length}` }).end());
  const looped = await rimlatchAsync(dir, "probe", loop.url, "--allow-loopback");
  assert.equal(looped.status, 2);
  assert.match(looped.stderr, /more than 5 redirects/);
  assert.equal(loop.seen.length, 6);

  // A same-site redirect is followed: the landing page is judged, and a cookie set on the way is too.
  const moved = await serve(t, site({ "/": { status: 302, headers: { location: "/home", "set-cookie": "lang=en; Secure; HttpOnly" } }, "/home": {} }));
  const report = await run(t, `${moved.url}/?token=secret`);
  assert.deepEqual(report.probe, { url: `${moved.url}/`, finalUrl: `${moved.url}/home` });
  assert.deepEqual(hits(report), ["PROBE012 / cookie lang: missing SameSite"]);
});

test("SSRF: the connection is pinned to the addresses the guard validated", async (t) => {
  const hosts: (string | undefined)[] = [];
  const { url, seen } = await serve(t, (req, res) => {
    hosts.push(req.headers.host);
    site({ "/": {} })(req, res);
  });
  const port = new URL(url).port;
  const asked: string[] = [];
  // `.test` never resolves (RFC 6761): a connection that asked DNS again, instead of using the validated
  // answer, could not be made at all. The name still travels in the Host header.
  const report = await run(t, `http://app.test:${port}/`, {
    lookup: async (hostname) => {
      asked.push(hostname);
      return [{ address: "127.0.0.1", family: 4 }];
    },
  });
  assert.equal(report.status, "pass");
  assert.deepEqual(report.probe, { url: `http://app.test:${port}/`, finalUrl: `http://app.test:${port}/` });
  assert.deepEqual(asked, ["app.test"], "one resolution serves every request to the host");
  assert.deepEqual([...new Set(seen)].sort(), ["GET /", "GET /.env", "GET /.git/HEAD"]);
  assert.deepEqual([...new Set(hosts)], [`app.test:${port}`]);

  // A rebinding resolver: loopback is all the guard ever sees, so loopback is all the socket may use,
  // however the name would resolve a moment later.
  let answers = 0;
  const rebinding = await run(t, `http://rebind.test:${port}/`, { lookup: async () => [{ address: answers++ === 0 ? "127.0.0.1" : "10.0.0.1", family: 4 }] });
  assert.equal(rebinding.status, "pass");
  assert.equal(answers, 1);

  // A redirect to another name is resolved and judged on its own, before anything is sent to it.
  const elsewhere = await serve(t, site({ "/": { status: 302, headers: { location: "http://internal.test/admin" } } }));
  const byName: Record<string, string> = { "front.test": "127.0.0.1", "internal.test": "10.0.0.1" };
  await assert.rejects(
    run(t, `http://front.test:${new URL(elsewhere.url).port}/`, { lookup: async (hostname) => [{ address: byName[hostname], family: 4 }] }),
    (err: Error) => err instanceof ConfigError && err.message === "internal.test: refusing to probe, 10.0.0.1 is a private address (pass --allow-private to probe it)",
  );
  assert.deepEqual(elsewhere.seen, ["GET /"]);
});

// Real timers on purpose: the subject is `AbortSignal.timeout` racing a resolver and a socket, which a fake clock
// cannot drive. Every delay is a lower bound, so a slow machine can only make these time out more surely.
test("PROBE: one deadline covers resolution, connection, headers and body", async (t) => {
  const loopback = async (): Promise<{ address: string; family: number }[]> => [{ address: "127.0.0.1", family: 4 }];
  const slowly = (ms: number) => async (): Promise<{ address: string; family: number }[]> => {
    await new Promise((elapsed) => setTimeout(elapsed, ms));
    return loopback();
  };
  const timedOut = (err: Error): boolean => err instanceof ConfigError && /^http:\/\/[a-z]+\.test(?::\d+)?\/: timed out after 200ms$/.test(err.message);

  // A resolver that never answers is cut off by the deadline, with no request made.
  const transport = countingFetch();
  await assert.rejects(probe({ url: "http://silent.test/", dir: tempDir(t), timeout: 200, fetch: transport.fetch, lookup: () => new Promise(() => {}) }), timedOut);
  assert.equal(transport.calls(), 0);

  // Resolution and the response each take 150ms: either fits in 200ms alone, the two together do not.
  const slow = await serve(t, (req, res) => void setTimeout(() => site({ "/": {} })(req, res), 150));
  const port = new URL(slow.url).port;
  await assert.rejects(run(t, `http://slow.test:${port}/`, { timeout: 200, lookup: slowly(150) }), timedOut);
  assert.equal((await run(t, `http://prompt.test:${port}/`, { timeout: 2000, lookup: slowly(150) })).status, "pass");

  // The body shares the same clock: headers at once, then a body that takes longer than what is left.
  const trickle = await serve(t, (_req, res) => {
    res.writeHead(200, HARDENED).write("<!doctype html>");
    setTimeout(() => res.end(), 150);
  });
  await assert.rejects(run(t, `http://trickle.test:${new URL(trickle.url).port}/`, { timeout: 200, lookup: slowly(150) }), timedOut);
});

test("PROBE: the first failed secondary request cancels its siblings", async (t) => {
  // /.env is reset only once /.git/HEAD has arrived, and /.git/HEAD is never answered: only cancellation ends it.
  let onCancelled!: (at: number) => void;
  const cancelled = new Promise<number>((done) => (onCancelled = done));
  let env: IncomingMessage | undefined;
  let hung = false;
  const { url } = await serve(t, (req, res) => {
    if (req.url === "/.env") env = req;
    else if (req.url === "/.git/HEAD") {
      hung = true;
      req.socket.on("close", () => onCancelled(Date.now()));
    } else return site({ "/": {} })(req, res);
    if (env !== undefined && hung) env.socket.destroy();
  });
  const started = Date.now();
  await assert.rejects(run(t, url, { timeout: 20_000 }), (err: Error) => err instanceof ConfigError && /^http:\/\/127\.0\.0\.1:\d+\/\.env: cannot reach \(ECONNRESET\)$/.test(err.message));
  assert.ok(Date.now() - started < 10_000, "the failure is reported without waiting out the hung request's deadline");
  assert.ok((await cancelled) - started < 10_000, "the hung request is dropped at once, not when its deadline passes");
});

test("PROBE: a today that is not a real YYYY-MM-DD day is refused before any request", async (t) => {
  const dir = tempDir(t);
  for (const today of ["2026-13-45", "", "2026-02-30", null, 20_261_228, { toString: () => "2026-12-28" }] as unknown as string[]) {
    const transport = countingFetch();
    await assert.rejects(
      probe({ url: "http://93.184.216.34/", dir, fetch: transport.fetch, today }),
      (err: Error) => err instanceof ConfigError && err.message === "today must be a YYYY-MM-DD calendar date",
      String(today),
    );
    assert.equal(transport.calls(), 0, String(today));
  }
});

test("PROBE: timeout and maxBytes are validated by probe() itself, and by the CLI", async (t) => {
  const dir = tempDir(t);
  const invalid = async (options: Partial<ProbeOptions>, message: string): Promise<void> => {
    const transport = countingFetch();
    await assert.rejects(probe({ url: "http://93.184.216.34/", dir, fetch: transport.fetch, ...options }), (err: Error) => err instanceof ConfigError && err.message === message, JSON.stringify(options));
    assert.equal(transport.calls(), 0, JSON.stringify(options));
  };
  for (const timeout of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648, "8000" as unknown as number]) await invalid({ timeout }, "timeout must be a positive integer no greater than 2147483647");
  for (const maxBytes of [0, -4096, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) await invalid({ maxBytes }, "maxBytes must be a positive integer");
  const largest = countingFetch();
  await invalid({ maxBytes: 16_777_217 }, "maxBytes must be a positive integer no greater than 16777216");
  assert.equal((await probe({ url: "http://93.184.216.34/", dir, fetch: largest.fetch, timeout: 2_147_483_647, maxBytes: 16_777_216 })).status, "pass");

  const cli = async (...args: string[]): Promise<string> => {
    const out = await rimlatchAsync(dir, "probe", "http://127.0.0.1/", ...args);
    assert.equal(out.status, 2, args.join(" "));
    return out.stderr.split("\n")[0];
  };
  for (const value of ["0", "-5", "1.5", "1e3", "0x10", "abc", "", "2147483648", "99999999999999999999"]) {
    assert.equal(await cli(`--timeout=${value}`), "rimlatch: --timeout must be a positive integer no greater than 2147483647", value);
  }
  for (const value of ["0", "-1", "lots", "1.5", "9007199254740992"]) assert.equal(await cli(`--max-bytes=${value}`), "rimlatch: --max-bytes must be a positive integer", value);
  // The largest values pass validation, so the run gets as far as the address guard.
  assert.match(await cli("--max-bytes", "9007199254740991"), /no greater than 16777216/);
  assert.match(await cli("--timeout", "2147483647", "--max-bytes", "16777216"), /^rimlatch: 127\.0\.0\.1: refusing to probe/);
});

test("PROBE: the byte cap bounds every body and the timeout bounds every request", async (t) => {
  const dir = tempDir(t);
  // A body that never ends: without the cap this could only finish by timing out.
  const chunk = "x".repeat(16_384);
  const endless = await serve(t, (_req, res) => {
    const pump = (): void => {
      while (!res.destroyed && res.write(chunk));
    };
    res.writeHead(200, HARDENED).on("drain", pump);
    pump();
  });
  const capped = await rimlatchAsync(dir, "probe", endless.url, "--allow-loopback", "--max-bytes", "4096", "--timeout", "5000");
  assert.equal(capped.status, 0, capped.stderr);

  // A secret beyond the cap is never read.
  const padded = await serve(t, site({ "/": {}, "/.env": { headers: TEXT, body: `${"# padding\n".repeat(400)}SECRET=1\n` } }));
  assert.deepEqual(hits(await run(t, padded.url, { maxBytes: 1024 })), []);
  assert.deepEqual(hits(await run(t, padded.url)), ["PROBE007 /.env: dotenv file is publicly readable"]);

  const silent = await serve(t, () => {});
  const timedOut = await rimlatchAsync(dir, "probe", silent.url, "--allow-loopback", "--timeout", "150");
  assert.equal(timedOut.status, 2);
  assert.match(timedOut.stderr, /^rimlatch: http:\/\/127\.0\.0\.1:\d+\/: timed out after 150ms/);
  const stalled = await serve(t, (_req, res) => void res.writeHead(200, HARDENED).write("<!doctype html>"));
  await assert.rejects(run(t, stalled.url, { timeout: 150 }), /timed out after 150ms/);

  const closed = await serve(t, (req) => void req.socket.destroy());
  await assert.rejects(run(t, closed.url), (err: Error) => err instanceof ConfigError && /cannot reach/.test(err.message));
});

test("PROBE: usage errors exit 2", async (t) => {
  const dir = tempDir(t);
  for (const args of [[], ["http://93.184.216.34/", "http://93.184.216.34/"], ["http://127.0.0.1/", "--timeout", "0"], ["http://127.0.0.1/", "--max-bytes", "lots"], ["http://127.0.0.1/", "--format", "xml"], ["http://127.0.0.1/", "--policy", "missing.json"], ["http://127.0.0.1/", "--method", "POST"]]) {
    const out = await rimlatchAsync(dir, "probe", ...args);
    assert.equal(out.status, 2, args.join(" "));
    assert.match(out.stderr, /^rimlatch: /);
  }
});

test("PROBE: the policy's probe section switches checks off and ignores paths", async (t) => {
  const handler = site({ "/.env": { headers: TEXT, body: "SECRET=1\n" } }, { headers: { "content-type": "text/html", "x-frame-options": "DENY", "set-cookie": "sid=1" } }, {});
  const strict = await serve(t, handler);
  assert.deepEqual(
    hits(await run(t, strict.url)).map((line) => line.split(" ")[0]),
    ["PROBE001", "PROBE004", "PROBE005", "PROBE006", "PROBE007", "PROBE012", "PROBE012"],
  );

  const relaxed = await serve(t, handler);
  const dir = tempDir(t, { ...POLICY, probe: { requireCsp: false, requirePermissionsPolicy: false, checkCookies: false, checkCors: false, ignorePaths: ["/.env"] } });
  assert.deepEqual(
    hits(await run(t, relaxed.url, { dir })).map((line) => line.split(" ")[0]),
    ["PROBE004", "PROBE005"],
  );
  assert.deepEqual(relaxed.seen, ["GET /", "GET /.git/HEAD"]);

  const off = await serve(t, handler);
  const elsewhere = join(tempDir(t, { ...POLICY, probe: { checkSensitivePaths: false } }), "rimlatch.policy.json");
  const out = await rimlatchAsync(tempDir(t), "probe", off.url, "--allow-loopback", "--policy", elsewhere, "--format", "json");
  assert.equal(out.status, 1, out.stderr);
  assert.ok(!hits(JSON.parse(out.stdout) as Report).some((line) => line.startsWith("PROBE007")));
  assert.deepEqual(off.seen, ["GET /", "GET /"]);

  for (const probeSection of [{ requireCSP: false }, { minHstsMaxAge: "1y" }, { ignorePaths: "/.env" }, { checkCors: "no" }, []]) {
    const bad = await rimlatchAsync(tempDir(t, { ...POLICY, probe: probeSection }), "probe", off.url, "--allow-loopback");
    assert.equal(bad.status, 2, JSON.stringify(probeSection));
    assert.match(bad.stderr, /^rimlatch: rimlatch\.policy\.json: (?:unknown probe key|probe)/);
  }
});

test("PROBE: dated suppressions silence probe findings, and POL002 polices them", async (t) => {
  const { url } = await serve(t, site({ "/": { headers: { "content-security-policy": "default-src 'self'" } } }));
  const policy = (...suppressions: object[]): string => tempDir(t, { ...POLICY, suppressions });
  const clickjacking = { rule: "PROBE003", target: "http://127.0.0.1:*/", reason: "framed by the partner portal", expires: isoDate(30) };

  assert.equal((await rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback")).status, 1);
  const suppressed = await rimlatchAsync(policy(clickjacking), "probe", url, "--allow-loopback");
  assert.equal(suppressed.status, 0, suppressed.stdout + suppressed.stderr);
  assert.match(suppressed.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 1 suppressed/);
  assert.match(suppressed.stdout, /SUPPRESSED PROBE003 .*\n.*\[suppressed until \d{4}-\d\d-\d\d: framed by the partner portal\]/);

  const expired = await rimlatchAsync(policy({ ...clickjacking, expires: isoDate(-1) }), "probe", url, "--allow-loopback");
  assert.equal(expired.status, 1);
  assert.match(expired.stdout, /BLOCK      POL002 .*\n +expired on /);
  assert.match(expired.stdout, /BLOCK      PROBE003/);

  const stale = await run(t, url, { dir: policy(clickjacking, { ...clickjacking, rule: "PROBE009" }, { ...clickjacking, rule: "AUTH001", target: "GET /api/x" }) });
  assert.deepEqual(
    stale.findings.filter((f) => !f.suppressed).map((f) => `${f.rule} ${f.target}: ${f.message}`),
    ["POL002 suppression PROBE009 http://127.0.0.1:*/: matches zero findings; remove it"],
  );
});

test("PROBE: check stays offline and leaves probe suppressions and the probe section to probe", () => {
  const dir = makeRepo({
    "rimlatch.policy.json": { ...POLICY, probe: { requireCsp: false }, suppressions: [{ rule: "PROBE003", target: "https://app.test/", reason: "framed by the partner portal", expires: isoDate(30) }] },
    "app/api/health/route.ts": "export async function GET() {\n  await requireUser();\n  return new Response('ok');\n}\n",
  });
  const out = rimlatch(dir, "check", "--base", "HEAD");
  assert.equal(out.status, 0, out.stdout + out.stderr);
  assert.match(out.stdout, /^rimlatch: PASS - 0 blocking, 0 for review, 0 suppressed \(ratchet vs HEAD\)/);
});

test("PROBE: text, markdown, sarif and json all render a probe report", async (t) => {
  const { url } = await serve(t, site({ "/": { headers: { "x-frame-options": "DENY", "permissions-policy": "" } } }, undefined, { "content-type": "text/html", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" }));
  const format = async (name: string): Promise<string> => {
    const out = await rimlatchAsync(tempDir(t), "probe", url, "--allow-loopback", "--format", name);
    assert.equal(out.status, 1, out.stderr);
    return out.stdout;
  };

  assert.match(await format("text"), /^rimlatch: BLOCK - 1 blocking, 0 for review, 0 suppressed \(probe of http:\/\/127\.0\.0\.1:\d+\/\)\nBLOCK      PROBE001  http:\/\/127\.0\.0\.1:\d+\/\n           no Content-Security-Policy header\n$/);
  assert.match(await format("markdown"), /^## ❌ rimlatch: block\n\n1 blocking, 0 for review, 0 suppressed \(probe of [^)]+\)\n\n\| Severity \| Rule \| Target \| Finding \|\n\| --- \| --- \| --- \| --- \|\n\| block \| `PROBE001` \| `http:\/\/127\.0\.0\.1:\d+\/` \| no Content-Security-Policy header \|\n$/);

  const sarif: { runs: { tool: { driver: { rules: { id: string }[] } }; results: { ruleId: string; ruleIndex: number; level: string; message: { text: string } }[] }[] } = JSON.parse(await format("sarif"));
  const run0 = sarif.runs[0];
  assert.deepEqual(
    run0.results.map((r) => [r.ruleId, run0.tool.driver.rules[r.ruleIndex].id, r.level, r.message.text.replace(/:\d+/, "")]),
    [["PROBE001", "PROBE001", "error", "http://127.0.0.1/: no Content-Security-Policy header"]],
  );

  const report = JSON.parse(await format("json")) as Report;
  assert.deepEqual(report, {
    status: "block",
    base: null,
    ratchet: false,
    probe: { url: `${url}/`, finalUrl: `${url}/` },
    findings: [{ rule: "PROBE001", severity: "block", target: `${url}/`, message: "no Content-Security-Policy header" }],
  });
});

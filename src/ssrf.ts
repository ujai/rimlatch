import type { LookupAddress } from "node:dns";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { ConfigError } from "./repo.js";

/**
 * `reserved` covers what no flag opens: link-local and cloud metadata, CGNAT, unspecified, multicast and
 * the other special-purpose blocks.
 */
export type AddressClass = "public" | "loopback" | "private" | "reserved";

export interface TargetOptions {
  /** Permit loopback targets (`127.0.0.0/8`, `::1`). */
  allowLoopback?: boolean;
  /** Permit RFC 1918 and unique-local targets, and loopback. */
  allowPrivate?: boolean;
  /** Resolver; defaults to `systemLookup`. */
  lookup?: (hostname: string) => Promise<LookupAddress[]>;
}

/** Every address the system resolver has for a host. */
export const systemLookup = (hostname: string): Promise<LookupAddress[]> => lookup(hostname, { all: true });

/** `promise`, unless `signal` aborts first: then its reason. A resolver cannot be cancelled, only abandoned. */
function abortable<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return promise;
  return new Promise((done, fail) => {
    const abort = (): void => fail(signal.reason);
    promise.then(done, fail).then(() => signal.removeEventListener("abort", abort));
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
}

function classifyV4(a: number, b: number): AddressClass {
  if (a === 127) return "loopback";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "private";
  const reserved =
    a === 0 || // unspecified, "this network"
    (a === 169 && b === 254) || // link-local, cloud metadata
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    (a === 192 && b === 0) || // IETF protocol assignments, documentation
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    a >= 224; // multicast, reserved, broadcast
  return reserved ? "reserved" : "public";
}

/** The eight 16-bit groups of a valid IPv6 literal, with `::` and a dotted IPv4 tail expanded. */
function groups(ip: string): number[] {
  let text = ip.split("%", 1)[0];
  if (text.includes(".")) {
    const cut = text.lastIndexOf(":") + 1;
    const [a, b, c, d] = text.slice(cut).split(".").map(Number);
    text = `${text.slice(0, cut)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const zeros = tail === undefined ? 0 : 8 - left.length - right.length;
  return [...left, ...Array<string>(zeros).fill("0"), ...right].map((g) => parseInt(g, 16));
}

function classifyV6(g: number[]): AddressClass {
  const embedded = (): AddressClass => classifyV4(g[6] >> 8, g[6] & 0xff);
  const leadingZeros = g.findIndex((v) => v !== 0);
  if (leadingZeros === -1) return "reserved"; // ::
  if (leadingZeros === 7 && g[7] === 1) return "loopback"; // ::1
  // An IPv4 address in IPv6 clothing is judged as the IPv4 address it reaches:
  // mapped (::ffff:a.b.c.d), compatible (::a.b.c.d) and NAT64 (64:ff9b::a.b.c.d).
  if ((leadingZeros === 5 && g[5] === 0xffff) || leadingZeros >= 6) return embedded();
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((v) => v === 0)) return embedded();
  if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfec0) return "private"; // unique-local, site-local
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00) return "reserved"; // link-local, multicast
  return "public";
}

/** Classifies an IPv4 or IPv6 literal. Anything that is not an IP literal is `reserved`: never connect to it. */
export function classifyAddress(ip: string): AddressClass {
  const family = isIP(ip);
  if (family === 4) {
    const [a, b] = ip.split(".").map(Number);
    return classifyV4(a, b);
  }
  return family === 6 ? classifyV6(groups(ip)) : "reserved";
}

/**
 * Refuses a URL `rimlatch probe` must not request: a scheme other than http(s), embedded credentials, or a host
 * with any address outside the public internet that the options did not opt into. Throws `ConfigError`.
 * Returns the addresses it cleared, which are the only ones the connection may then use. `signal` bounds
 * the resolution and rejects with its own reason.
 */
export async function assertProbeTarget(url: URL, options: TargetOptions = {}, signal?: AbortSignal): Promise<LookupAddress[]> {
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new ConfigError(`${url.protocol}//: only http: and https: URLs can be probed`);
  if (url.username !== "" || url.password !== "") throw new ConfigError(`${url.host}: refusing a URL with embedded credentials`);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  let addresses: LookupAddress[];
  const family = isIP(host);
  if (family !== 0) addresses = [{ address: host, family }];
  else {
    try {
      addresses = await abortable((options.lookup ?? systemLookup)(host), signal);
    } catch (err) {
      if (signal?.aborted) throw err;
      throw new ConfigError(`${host}: cannot resolve (${(err as NodeJS.ErrnoException).code})`);
    }
    if (addresses.length === 0) throw new ConfigError(`${host}: resolves to no address`);
  }
  // Every address must pass: one private record among public ones is enough for the connection to land on it.
  for (const { address } of addresses) {
    const kind = classifyAddress(address);
    const allowed = kind === "public" || (kind === "loopback" && (options.allowLoopback || options.allowPrivate)) || (kind === "private" && options.allowPrivate);
    if (allowed) continue;
    const hint = kind === "loopback" ? " (pass --allow-loopback to probe it)" : kind === "private" ? " (pass --allow-private to probe it)" : "";
    throw new ConfigError(`${host}: refusing to probe, ${address} is a ${kind} address${hint}`);
  }
  return addresses;
}

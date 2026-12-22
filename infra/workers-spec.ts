// microvm61b (plans/go-live-plan.md W2 "Infra"): the workers on servers of your own as data, from the stack's settings
// file config/<stack>.env, whose loader moved here from index.ts so check-plan.ts reads that file as the program does:
//
//   WORKERS=<worker-id>:<cidr>[,<cidr>] ...   the workers, separated by blanks, each with its server's egress networks
//   RELAY_CA_PEM=config/<name>.pem            the relay CA's certificate (`ai-env relay ca` prints it), relative to infra/
//
// Each worker gets a role, ai-env-worker-<id>, which reads its own SecureString /ai-env/workers/<id>/env through IAM Roles
// Anywhere and from those networks alone (policies.ts workerTrustPolicy, workerRolePolicy; workers.ts makes them). A
// server proves who it is with its worker's relay client certificate (CN = the worker id), so the relay CA is the trust
// anchor: no other CA and no other key. Without WORKERS (absent or empty) the stack has no worker resource at all, and
// RELAY_CA_PEM is not read: the stack is the one it was.
//
// Why Pulumi-free: index.ts (workers.ts and the guard's inventory), check-plan.ts and print-policies.ts share it, and the
// offline tests (tests/infra/relay.rs) compile it with tsc in seconds. Both settings are judged before any resource is
// registered: a refusal names the file, the entry and the rule it breaks. Nothing here is a secret (D17): a worker id, the
// networks it reads from and a CA's certificate.
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { cidr } from "./egress-spec";
import { RELAY_CA_CN, WORKERS_RESOURCE, WORKER_ID_MAX, WORKER_PARAMETER_PREFIX, WORKER_ROLE_PREFIX, workerParameterName, workerRoleName } from "./policies";

/** The workers' names (defined in policies.ts, whose documents need them; re-exported for the rest). */
export { WORKERS_RESOURCE, WORKER_ID_MAX, WORKER_PARAMETER_PREFIX, WORKER_ROLE_PREFIX, workerParameterName, workerRoleName };

/** A worker id (bridge::workers::valid_worker_id): the relay's id rule (ai-env-source names) and at most WORKER_ID_MAX characters. */
export const WORKER_ID = new RegExp(`^[a-z0-9][a-z0-9._-]{0,${WORKER_ID_MAX - 1}}$`);
/** The id rule as refusals state it (bridge::workers::ID_RULE). */
export const WORKER_ID_RULE = `1 to ${WORKER_ID_MAX} of a-z, 0-9, ., _ and -, starting with a letter or a digit`;
/**
 * The CN of the relay's own server certificate (crates/ai-env-worker/src/certs.rs RELAY_DNS), which the relay CA issues as
 * it issues every worker's: never a worker id here, since that worker's role trusts its id as the subject CN under that
 * CA, so it would trust the relay's own certificate too (the plan's "the relay's own leaf never matches").
 */
export const RELAY_LEAF_CN = "ai-env-relay";
/** The widest egress network a worker's role may read from: an IPv4 /24, an IPv6 /64 (a server's, not a provider's). */
export const IPV4_WIDEST = 24;
export const IPV6_WIDEST = 64;
/** RELAY_CA_PEM: a .pem file in infra/config, which .gitignore keeps out of the repository (config/*.pem). */
const RELAY_CA_PEM_PATH = /^config\/[A-Za-z0-9._-]+\.pem$/;
/** Exactly one PEM certificate: its armour, base64 lines, its armour, an optional final newline, and nothing else. */
const PEM_CERTIFICATE = /^-----BEGIN CERTIFICATE-----\n((?:[A-Za-z0-9+/=]{1,64}\n)+)-----END CERTIFICATE-----\n?$/;

export interface WorkerSpec {
    id: string;
    /** Its server's egress networks, each in its canonical text (an IPv6 one as RFC 5952 writes it), in WORKERS' order. */
    cidrs: string[];
}

export interface WorkersSpec {
    /** In WORKERS' order; empty: the stack has no worker resource. */
    workers: WorkerSpec[];
    /** The relay CA's certificate: the RELAY_CA_PEM file's text, byte for byte ("" without workers). */
    relayCaPem: string;
    /** RELAY_CA_PEM as the file names it, relative to infra/ ("" without workers). */
    relayCaPemFile: string;
}

/** A stack without workers (WORKERS absent or empty). */
export const NO_WORKERS: WorkersSpec = { workers: [], relayCaPem: "", relayCaPemFile: "" };

/**
 * config/<stack>.env: KEY=VALUE lines and # comments (index.ts's loader, moved here so check-plan.ts reads the file as
 * the program does). Settings only, never secrets. A value in matching single or double quotes loses them.
 */
export function loadEnvConfig(file: string): Record<string, string> {
    if (!fs.existsSync(file)) throw new Error(`${file} not found: copy config/dev.env.example to it and set BUDGET_EMAIL`);
    const env: Record<string, string> = {};
    for (const raw of fs.readFileSync(file, "utf-8").split("\n")) {
        const line = raw.trim();
        if (!line || line.startsWith("#")) continue;
        const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
        if (!m) throw new Error(`${file}: not a KEY=VALUE line: ${line}`);
        env[m[1]] = m[2].replace(/^(["'])(.*)\1$/, "$2");
    }
    return env;
}

// ---- IPv6 ----

/** An IPv6 address's text (hex groups of 1 to 4 digits, at most one `::`; no zone, no dotted IPv4 tail) as a 128-bit number, else undefined. */
export function ipv6(s: string): bigint | undefined {
    if (!/^[0-9A-Fa-f:]+$/.test(s)) return undefined;
    const halves = s.split("::");
    if (halves.length > 2) return undefined;
    const groups = (h: string) => (h === "" ? [] : h.split(":"));
    const head = groups(halves[0]);
    const tail = halves.length === 2 ? groups(halves[1]) : [];
    if ([...head, ...tail].some((g) => !/^[0-9A-Fa-f]{1,4}$/.test(g))) return undefined;
    const zeros = 8 - head.length - tail.length;
    if (halves.length === 2 ? zeros < 1 : zeros !== 0) return undefined;
    return [...head, ...Array<string>(halves.length === 2 ? zeros : 0).fill("0"), ...tail].reduce((n, g) => (n << 16n) | BigInt(parseInt(g, 16)), 0n);
}

/** An IPv6 address as RFC 5952 writes it: lowercase, no leading zero, the longest run of two or more zero groups (the first of equals) as `::`. */
export function ipv6Text(n: bigint): string {
    const g = Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(112 - 16 * i)) & 0xffffn));
    let at = -1;
    let run = 1;
    for (let i = 0; i < 8;) {
        let j = i;
        while (j < 8 && g[j] === 0) j++;
        if (j - i > run) [at, run] = [i, j - i];
        i = j === i ? i + 1 : j;
    }
    const hex = g.map((x) => x.toString(16));
    return at < 0 ? hex.join(":") : `${hex.slice(0, at).join(":")}::${hex.slice(at + run).join(":")}`;
}

/** One egress network of WORKERS in its canonical text, else the rule it breaks (after its quoted text). */
export function workerCidr(s: string): { cidr: string } | { problem: string } {
    const m = /^([^/]+)\/(0|[1-9][0-9]{0,2})$/.exec(s);
    if (!m) return { problem: "is not <address>/<prefix length>" };
    const bits = Number(m[2]);
    if (!m[1].includes(":")) {
        if (cidr(s) === undefined) return { problem: "is not an IPv4 network (a.b.c.d/n, no leading zero, its host bits zero)" };
        if (bits < IPV4_WIDEST) return { problem: `is wider than an IPv4 /${IPV4_WIDEST}` };
        return { cidr: s };
    }
    const a = ipv6(m[1]);
    if (a === undefined || bits > 128) return { problem: "is not an IPv6 network (hex groups and one ::, no zone, no dotted IPv4 tail)" };
    if (bits < IPV6_WIDEST) return { problem: `is wider than an IPv6 /${IPV6_WIDEST}` };
    if ((a & ((1n << BigInt(128 - bits)) - 1n)) !== 0n) return { problem: "has host bits set (write the network's own address)" };
    return { cidr: `${ipv6Text(a)}/${bits}` };
}

// ---- WORKERS and RELAY_CA_PEM ----

/** WORKERS' value: `<id>:<cidr>[,<cidr>]` entries separated by blanks, in their order. Throws the first rule an entry breaks. */
export function parseWorkers(value: string): WorkerSpec[] {
    const workers: WorkerSpec[] = [];
    for (const entry of value.split(/\s+/).filter((e) => e.length > 0)) {
        const shown = JSON.stringify(entry);
        const colon = entry.indexOf(":");
        if (colon < 0) throw new Error(`WORKERS entry ${shown} is not <worker-id>:<cidr>[,<cidr>]`);
        const id = entry.slice(0, colon);
        if (!WORKER_ID.test(id)) throw new Error(`WORKERS entry ${shown}: worker id ${JSON.stringify(id)}: ${WORKER_ID_RULE} (its role ${WORKER_ROLE_PREFIX}<id> must fit IAM's 64 characters)`);
        if (id === RELAY_LEAF_CN) throw new Error(`WORKERS entry ${shown}: worker id ${JSON.stringify(id)} is the CN of the relay's own certificate (its role would trust the relay's certificate, issued by the same CA): give the worker another id`);
        if (workers.some((w) => w.id === id)) throw new Error(`WORKERS names the worker ${id} twice: one entry per worker, its networks separated by commas`);
        const list = entry.slice(colon + 1);
        if (list === "") throw new Error(`WORKERS entry ${shown}: no egress network (its role would read its config from anywhere): <worker-id>:<cidr>[,<cidr>]`);
        const cidrs: string[] = [];
        for (const c of list.split(",")) {
            const r = workerCidr(c);
            if ("problem" in r) throw new Error(`WORKERS entry ${shown}: ${JSON.stringify(c)} ${r.problem}`);
            if (cidrs.includes(r.cidr)) throw new Error(`WORKERS entry ${shown}: ${r.cidr} twice`);
            cidrs.push(r.cidr);
        }
        workers.push({ id, cidrs });
    }
    return workers;
}

/**
 * Why `text` is not the relay CA's certificate as `ai-env relay ca` prints it (undefined: it is): exactly one PEM
 * CERTIFICATE, nothing else in the file (no key, no second certificate, no other text), an X.509 CA certificate
 * (basicConstraints CA:TRUE) whose subject is CN=ai-env relay CA, the issuer CN each worker role's trust names.
 */
export function relayCaProblem(text: string): string | undefined {
    const m = PEM_CERTIFICATE.exec(text);
    if (!m) return "is not exactly one PEM CERTIFICATE (what ai-env relay ca prints: no key, no second certificate, no other text, LF line ends)";
    let cert: crypto.X509Certificate;
    try {
        cert = new crypto.X509Certificate(Buffer.from(m[1].replace(/\n/g, ""), "base64"));
    } catch (e) {
        return `holds no X.509 certificate (${(e as Error).message})`;
    }
    if (!cert.ca) return "is not a CA's certificate (basicConstraints CA:TRUE): the anchor is the relay CA, the issuer of the workers' certificates";
    if (cert.subject !== `CN=${RELAY_CA_CN}`) return `is ${cert.subject.split("\n").join(", ")}'s, not CN=${RELAY_CA_CN}'s (each worker role trusts that issuer's CN alone): ai-env relay ca > infra/config/<stack>.relay-ca.pem`;
    return undefined;
}

/**
 * The workers of a stack's settings (`env`, read from `file` by loadEnvConfig): none without WORKERS; with it, its
 * entries and RELAY_CA_PEM's certificate, read from infra/ (the directory above `file`'s). Throws `<file>: <why>`.
 */
export function workersSpec(env: Record<string, string>, file: string): WorkersSpec {
    let workers: WorkerSpec[];
    try {
        workers = parseWorkers(env.WORKERS ?? "");
    } catch (e) {
        throw new Error(`${file}: ${(e as Error).message}`);
    }
    if (workers.length === 0) return NO_WORKERS;
    const rel = env.RELAY_CA_PEM ?? "";
    if (rel === "") throw new Error(`${file}: WORKERS is set but RELAY_CA_PEM is not: ai-env relay ca > infra/config/<stack>.relay-ca.pem, then RELAY_CA_PEM=config/<stack>.relay-ca.pem`);
    if (!RELAY_CA_PEM_PATH.test(rel)) throw new Error(`${file}: RELAY_CA_PEM=${rel} is not config/<name>.pem (a file in infra/config, which .gitignore keeps out of the repository)`);
    const pemFile = path.join(path.dirname(file), "..", rel);
    let stat: fs.Stats;
    try {
        stat = fs.lstatSync(pemFile);
    } catch {
        throw new Error(`${file}: RELAY_CA_PEM: ${pemFile} not found: ai-env relay ca > ${pemFile}`);
    }
    if (!stat.isFile()) throw new Error(`${file}: RELAY_CA_PEM: ${pemFile} is not a regular file (a symlink is not followed)`);
    const relayCaPem = fs.readFileSync(pemFile, "utf-8");
    const problem = relayCaProblem(relayCaPem);
    if (problem !== undefined) throw new Error(`${file}: RELAY_CA_PEM: ${pemFile} ${problem}`);
    return { workers, relayCaPem, relayCaPemFile: rel };
}

/** The workers of the stack's settings file `file` (config/<stack>.env): loadEnvConfig, then workersSpec. */
export function loadWorkersSpec(file: string): WorkersSpec {
    return workersSpec(loadEnvConfig(file), file);
}

/** How many resources the workers add to the stack: the anchor, the profile, and each worker's role and inline policy; none without workers. */
export function workerResourceCount(spec: Pick<WorkersSpec, "workers">): number {
    return spec.workers.length === 0 ? 0 : 2 + 2 * spec.workers.length;
}

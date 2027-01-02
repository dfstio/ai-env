// microvm61b (plans/go-live-plan.md W2 "Infra"): the workers on servers of your own as data. settings.ts reads them from
// the stack's settings, workers and relayCaPem, and judges each part with the rules here.
//
// Each worker gets a role, ai-env-worker-<id>, which reads its own SecureString /ai-env/workers/<id>/env through IAM Roles
// Anywhere and from those networks alone (policies.ts workerTrustPolicy, workerRolePolicy; workers.ts makes them). A
// server proves who it is with its worker's relay client certificate (CN = the worker id), so the relay CA is the trust
// anchor: no other CA and no other key. Without workers the stack has no worker resource at all, and the certificate is not
// read: the stack is the one it was.
//
// Why Pulumi-free: settings.ts, workers.ts, the guard's inventory and check-plan.ts share it, and the offline tests
// (tests/infra/relay.rs) compile it with tsc in seconds. Nothing here is a secret (D17): a worker id, the networks it reads
// from and a CA's certificate.
import * as crypto from "crypto";
import { cidr, ipv6, ipv6Text } from "./egress-spec";
import { RELAY_CA_CN, WORKERS_RESOURCE, WORKER_ID_MAX, WORKER_PARAMETER_PREFIX, WORKER_ROLE_PREFIX, workerParameterName, workerRoleName } from "./policies";

/** IPv6 addresses as numbers and as text (defined in egress-spec.ts, whose networks need them; re-exported for the rest). */
export { ipv6, ipv6Text };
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
/** Exactly one PEM certificate: its armour, base64 lines, its armour, an optional final newline, and nothing else. */
const PEM_CERTIFICATE = /^-----BEGIN CERTIFICATE-----\n((?:[A-Za-z0-9+/=]{1,64}\n)+)-----END CERTIFICATE-----\n?$/;

export interface WorkerSpec {
    id: string;
    /** Its server's egress networks, each in its canonical text (an IPv6 one as RFC 5952 writes it), in the settings' order. */
    cidrs: string[];
}

export interface WorkersSpec {
    /** In the settings' order; empty: the stack has no worker resource. */
    workers: WorkerSpec[];
    /** The relay CA's certificate: the relayCaPem file's text, byte for byte ("" without workers). */
    relayCaPem: string;
    /** relayCaPem as the settings name it, relative to infra/ ("" without workers). */
    relayCaPemFile: string;
}

/** A stack without workers. */
export const NO_WORKERS: WorkersSpec = { workers: [], relayCaPem: "", relayCaPemFile: "" };

/** One egress network of a worker in its canonical text, else the rule it breaks (after its quoted text). */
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

/** How many resources the workers add to the stack: the anchor, the profile, and each worker's role and inline policy; none without workers. */
export function workerResourceCount(spec: Pick<WorkersSpec, "workers">): number {
    return spec.workers.length === 0 ? 0 : 2 + 2 * spec.workers.length;
}

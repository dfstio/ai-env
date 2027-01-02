// What a stack is given: one value, ai-env:settings, in the stack's Pulumi config (Pulumi.<stack>.yaml, which git ignores;
// Pulumi.dev.yaml.example shows all of it). `pulumi config set --path 'ai-env:settings.<path>' <value>` changes one part.
//
//   budget.email, budget.limitUsd     who hears of the monthly cost, and from what amount in USD (40 without it)
//   messenger                         true: the relay has the messenger (messenger-spec.ts). Without it, or false: no part of it
//   workers                           the workers on servers of your own (workers-spec.ts), each {id, networks}: its id and the
//                                     networks that its server reads from. Without it, or empty: no resource for any
//   relayCaPem                        config/<name>.pem in infra/: the relay CA's certificate (`ai-env relay ca` prints it);
//                                     needed with workers, and read only then
//   relay.entrances                   public, both, moved or private: where the stack stands between the old relay and the
//                                     private one (entrances.ts). Without it the change is finished
//   relay.bastion                     {outputs, peer, user, port}: all four, or no bastion, and then only MicroVMs reach the
//                                     relay. `outputs` is the file that the bastion's own deploy writes, and `peer` this
//                                     network's name in it: the connection's id and the two addresses are read from there and
//                                     are nobody's setting. `user` and `port` are the login and the port of the tunnels
//
// Everything is judged before any resource is registered. A key that is none of these is refused, and so is a value of another
// kind, an empty one too: for some settings, leaving one out takes something away. Each refusal begins with the setting's path.
// Nothing here is a secret (D17), and the repository is public: so all of it is in files that git ignores.
//
// Pulumi-free: index.ts reads the value with pulumi.Config, scripts/check-plan.ts from the plan itself, which carries the
// config that it was made with. So both judge the same settings by the same rules.
import * as fs from "fs";
import * as path from "path";
import { ipv4, ipv6, ipv6Text, isGlobalIpv6, isPublicIpv4 } from "./egress-spec";
import { Bastion, ENTRANCES, Entrances, RelayWay } from "./entrances";
import { NO_WORKERS, RELAY_LEAF_CN, WORKER_ID, WORKER_ID_RULE, WORKER_ROLE_PREFIX, WorkerSpec, WorkersSpec, relayCaProblem, workerCidr } from "./workers-spec";

/** The config key, as a plan and the stack's file spell it. */
export const SETTINGS = "ai-env:settings";

export interface BudgetSettings {
    email: string;
    /** USD, as the budgets API spells it ("40", "40.5"). */
    limitUsd: string;
}

export interface Settings {
    budget: BudgetSettings;
    messenger: boolean;
    workers: WorkersSpec;
    way: RelayWay;
}

const DEFAULT_LIMIT_USD = "40";
/** relayCaPem: a .pem file in infra/config, which .gitignore keeps out of the repository (config/*.pem). */
const RELAY_CA_PEM_PATH = /^config\/[A-Za-z0-9._-]+\.pem$/;
/** The two ports that the bastion's door may have for listed networks. */
const BASTION_PORTS: readonly unknown[] = [443, 8022];

function fail(at: string, what: string): never {
    throw new Error(`${at}: ${what}`);
}
const show = (v: unknown) => JSON.stringify(v);
const own = (o: Record<string, unknown>, key: string): unknown => (Object.prototype.hasOwnProperty.call(o, key) ? o[key] : undefined);

/** `value` as a structure that has none but `keys`. */
function structure(at: string, value: unknown, keys: readonly string[]): Record<string, unknown> {
    if (value === null || typeof value !== "object" || Array.isArray(value)) fail(at, `is not a structure of ${keys.join(", ")}`);
    const unknown = Object.keys(value).filter((k) => !keys.includes(k));
    if (unknown.length > 0) fail(`${at}.${unknown[0]}`, `no such setting: here are ${keys.join(", ")}`);
    return value as Record<string, unknown>;
}

function list(at: string, value: unknown): unknown[] {
    if (!Array.isArray(value)) fail(at, "is not a list");
    return value;
}

function text(at: string, value: unknown): string {
    if (typeof value !== "string" || value === "") fail(at, value === undefined ? "is missing" : `${show(value)} is not a text`);
    return value;
}

function budgetOf(at: string, value: unknown): BudgetSettings {
    const b = structure(at, value, ["email", "limitUsd"]);
    // Not shown when it is refused: it is somebody's.
    if (typeof b.email !== "string" || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(b.email)) fail(`${at}.email`, "is missing or not an email address");
    // `pulumi config set` stores 40 as a number and 40.5 as a text.
    const limitUsd = typeof b.limitUsd === "number" ? String(b.limitUsd) : b.limitUsd === undefined ? DEFAULT_LIMIT_USD : b.limitUsd;
    if (typeof limitUsd !== "string" || !/^[0-9]+(\.[0-9]{1,2})?$/.test(limitUsd) || Number(limitUsd) <= 0) fail(`${at}.limitUsd`, `${show(b.limitUsd)} is not a positive amount in USD`);
    return { email: b.email, limitUsd };
}

function workerList(at: string, value: unknown): WorkerSpec[] {
    const workers: WorkerSpec[] = [];
    list(at, value).forEach((entry, i) => {
        const here = `${at}[${i}]`;
        const w = structure(here, entry, ["id", "networks"]);
        const id = text(`${here}.id`, w.id);
        if (!WORKER_ID.test(id)) fail(`${here}.id`, `${show(id)}: ${WORKER_ID_RULE} (its role ${WORKER_ROLE_PREFIX}<id> must fit IAM's 64 characters)`);
        if (id === RELAY_LEAF_CN) fail(`${here}.id`, `${show(id)} is the CN of the relay's own certificate (its role would trust the relay's certificate, issued by the same CA): give the worker another id`);
        if (workers.some((x) => x.id === id)) fail(`${here}.id`, `${show(id)} twice: one entry for each worker, with all its networks`);
        const networks = w.networks === undefined ? [] : list(`${here}.networks`, w.networks);
        if (networks.length === 0) fail(`${here}.networks`, "no network (its role would read its config from anywhere)");
        const cidrs: string[] = [];
        networks.forEach((n, j) => {
            const where = `${here}.networks[${j}]`;
            const r = workerCidr(text(where, n));
            if ("problem" in r) fail(where, `${show(n)} ${r.problem}`);
            if (cidrs.includes(r.cidr)) fail(where, `${r.cidr} twice`);
            cidrs.push(r.cidr);
        });
        workers.push({ id, cidrs });
    });
    return workers;
}

/** The workers, and with any the relay CA's certificate, read from `infra`. */
function workersOf(at: string, workers: unknown, pem: unknown, infra: string): WorkersSpec {
    const list = workers === undefined ? [] : workerList(`${at}.workers`, workers);
    const here = `${at}.relayCaPem`;
    const rel = pem === undefined ? "" : text(here, pem);
    if (list.length === 0) return NO_WORKERS;
    if (rel === "") fail(here, "is missing, and there are workers: ai-env relay ca > infra/config/<stack>.relay-ca.pem, then config/<stack>.relay-ca.pem here");
    if (!RELAY_CA_PEM_PATH.test(rel)) fail(here, `${show(rel)} is not config/<name>.pem (a file in infra/config, which .gitignore keeps out of the repository)`);
    const file = path.join(infra, rel);
    let stat: fs.Stats;
    try {
        stat = fs.lstatSync(file);
    } catch {
        return fail(here, `${file} not found: ai-env relay ca > ${file}`);
    }
    if (!stat.isFile()) fail(here, `${file} is not a regular file (a symlink is not followed)`);
    const relayCaPem = fs.readFileSync(file, "utf-8");
    const problem = relayCaProblem(relayCaPem);
    if (problem !== undefined) fail(here, `${file} ${problem}`);
    return { workers: list, relayCaPem, relayCaPemFile: rel };
}

/** The bastion, its connection's id and its addresses read from what its own deploy wrote. */
function bastionOf(at: string, value: unknown, infra: string): Bastion {
    const keys = ["outputs", "peer", "user", "port"];
    const b = structure(at, value, keys);
    const missing = keys.filter((k) => b[k] === undefined);
    if (missing.length > 0) fail(at, `${missing.join(", ")} missing: ${keys.join(", ")} come together`);
    const user = text(`${at}.user`, b.user);
    if (!/^[a-z][a-z0-9_-]{0,31}$/.test(user)) fail(`${at}.user`, `${show(user)} is not a login name`);
    if (!BASTION_PORTS.includes(b.port)) fail(`${at}.port`, `${show(b.port)} is neither ${BASTION_PORTS.join(" nor ")}`);
    const peer = text(`${at}.peer`, b.peer);

    const here = `${at}.outputs`;
    const file = path.resolve(infra, text(here, b.outputs));
    let found: unknown;
    try {
        found = JSON.parse(fs.readFileSync(file, "utf-8"));
    } catch (e) {
        return fail(here, `${file} cannot be read as JSON, which the bastion's deploy writes (${(e as Error).message})`);
    }
    const record = (v: unknown) => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
    const output = (name: string, v: unknown): string => (typeof v === "string" && v !== "" ? v : fail(here, `${file} has no ${name}: deploy the bastion first`));
    const outputs = record(found);
    const peering = output(`peeringConnectionIds.${peer}`, own(record(own(outputs, "peeringConnectionIds")), peer));
    const address6 = output("bastionIpv6", own(outputs, "bastionIpv6"));
    const address4 = output("bastionIpv4", own(outputs, "bastionIpv4"));
    if (!/^pcx-([0-9a-f]{8}|[0-9a-f]{17})$/.test(peering)) fail(here, `${file}: peeringConnectionIds.${peer} ${show(peering)} is not the id of a peering connection (pcx-…)`);
    const n = ipv6(address6);
    // One spelling: the relay compares the address with this text.
    if (n === undefined || ipv6Text(n) !== address6 || !isGlobalIpv6(address6)) fail(here, `${file}: bastionIpv6 ${show(address6)} is not a global IPv6 address in its short lowercase form`);
    if (ipv4(address4) === undefined || !isPublicIpv4(address4)) fail(here, `${file}: bastionIpv4 ${show(address4)} is not a public IPv4 address`);
    return { peering, ipv6: address6, ipv4: address4, user, port: b.port as number };
}

function wayOf(at: string, value: unknown, infra: string): RelayWay {
    const r = value === undefined ? {} : structure(at, value, ["entrances", "bastion"]);
    // An empty value is no "finished": that takes the old relay away.
    if (r.entrances !== undefined && !(ENTRANCES as readonly unknown[]).includes(r.entrances)) {
        fail(`${at}.entrances`, `${show(r.entrances)} is none of ${ENTRANCES.join(", ")} (without this setting, the change is finished)`);
    }
    const entrances = (r.entrances ?? "done") as Entrances;
    if (r.bastion !== undefined) return { entrances, bastion: bastionOf(`${at}.bastion`, r.bastion, infra) };
    if (entrances !== "public" && entrances !== "done") fail(`${at}.bastion`, `is missing, and ${at}.entrances ${show(entrances)} needs it`);
    return { entrances };
}

/**
 * The whole value of ai-env:settings, judged. `infra` is the program's own directory: relayCaPem and a relative
 * relay.bastion.outputs are paths from there. Throws the first thing that is wrong, `ai-env:settings.<path>: <why>`.
 */
export function readSettings(value: unknown, infra: string): Settings {
    if (value === undefined) fail(SETTINGS, "the stack's config does not have it: infra/Pulumi.dev.yaml.example shows what it holds");
    const s = structure(SETTINGS, value, ["budget", "messenger", "workers", "relayCaPem", "relay"]);
    const budget = budgetOf(`${SETTINGS}.budget`, s.budget === undefined ? {} : s.budget);
    if (s.messenger !== undefined && typeof s.messenger !== "boolean") fail(`${SETTINGS}.messenger`, `${show(s.messenger)} is neither true nor false`);
    return {
        budget,
        messenger: s.messenger === true,
        workers: workersOf(SETTINGS, s.workers, s.relayCaPem, infra),
        way: wayOf(`${SETTINGS}.relay`, s.relay, infra),
    };
}

/** The settings that a plan was made with: `config` of `pulumi preview --json`, where a structure is its JSON text. */
export function planSettings(config: unknown, infra: string): Settings {
    const held = config !== null && typeof config === "object" ? own(config as Record<string, unknown>, SETTINGS) : undefined;
    if (held === undefined) fail(SETTINGS, "the plan's config does not have it");
    let value: unknown;
    try {
        value = JSON.parse(String(held));
    } catch {
        return fail(SETTINGS, "the plan's config has it, but not as a structure (is it stored as a secret?)");
    }
    return readSettings(value, infra);
}

// How the relay is reached, from the stack's settings file config/<stack>.env:
//
//   RELAY_ENTRANCES=public|both|moved|private   where the stack stands between the old relay, which has a public address, and
//                                               the private relay, which has none; without the line the change is finished
//   BASTION_PEERING=pcx-…                       the bastion's request for a connection of its network and ours
//   BASTION_IPV6=, BASTION_IPV4=                the bastion's IPv6 address in that connection, and its public IPv4 address
//   BASTION_USER=, BASTION_PORT=                the login of the tunnels, and the port that listed networks use
//
//   public    the old relay serves everybody
//   both      both relays run; the MicroVMs use the old one, and have a way to the private one
//   moved     the same, and the MicroVMs use the private one
//   private   the old relay's port 443 is shut
//   (absent)  finished: there is no old relay. A new stack starts here
//
// The five BASTION_ lines come together or not at all. A finished stack may lack them: then only MicroVMs reach the relay.
// What each setting puts into the stack is egress-spec.ts relayParts. Why settings and not a file of the repository: it is
// public, and the bastion's network and addresses are nobody's business.
//
// Pulumi-free, as workers-spec.ts is and for the same reason. Nothing here is a secret.
import { ipv4, ipv6, ipv6Text, isGlobalIpv6, isPublicIpv4 } from "./egress-spec";

/** The settings on the way, in their order: one step at a time, forward and back (scripts/check-plan.ts). */
export const ENTRANCES = ["public", "both", "moved", "private"] as const;
export type Entrances = (typeof ENTRANCES)[number] | "done";

export interface Bastion {
    peering: string;
    ipv6: string;
    ipv4: string;
    user: string;
    port: number;
}

/** Where the stack stands, and the bastion if it has one. */
export interface RelayWay {
    entrances: Entrances;
    bastion?: Bastion;
}

const BASTION_KEYS = ["BASTION_PEERING", "BASTION_IPV6", "BASTION_IPV4", "BASTION_USER", "BASTION_PORT"] as const;
/** The two ports that the bastion's door may have for listed networks. */
const BASTION_PORTS = ["443", "8022"];

/** RELAY_ENTRANCES and the BASTION_ lines of the stack's settings (`env`, read from `file` by loadEnvConfig). A misspelled value is refused. */
export function relayWay(env: Record<string, string>, file: string): RelayWay {
    const fail = (what: string): never => { throw new Error(`${file}: ${what}`); };
    const v = env.RELAY_ENTRANCES;
    // An empty value is no "finished": that takes the old relay away.
    if (v !== undefined && !(ENTRANCES as readonly string[]).includes(v)) fail(`RELAY_ENTRANCES=${v} is none of ${ENTRANCES.join(", ")} (without the line, the change is finished)`);
    const entrances = (v ?? "done") as Entrances;
    const set = BASTION_KEYS.filter((k) => env[k] !== undefined);
    if (set.length === 0) {
        if (entrances !== "public" && entrances !== "done") fail(`RELAY_ENTRANCES=${v} needs the bastion: ${BASTION_KEYS.join(", ")}`);
        return { entrances };
    }
    if (set.length !== BASTION_KEYS.length) fail(`${BASTION_KEYS.filter((k) => !set.includes(k)).join(", ")} missing: the five BASTION_ lines come together or not at all`);
    const [peering, address6, address4, user, port] = BASTION_KEYS.map((k) => env[k]);
    if (!/^pcx-([0-9a-f]{8}|[0-9a-f]{17})$/.test(peering)) fail(`BASTION_PEERING=${peering} is not the id of a peering connection (pcx-…)`);
    const n = ipv6(address6);
    // One spelling: the relay compares the address with this text.
    if (n === undefined || ipv6Text(n) !== address6 || !isGlobalIpv6(address6)) fail(`BASTION_IPV6=${address6} is not a global IPv6 address in its short lowercase form`);
    if (ipv4(address4) === undefined || !isPublicIpv4(address4)) fail(`BASTION_IPV4=${address4} is not a public IPv4 address`);
    if (!/^[a-z][a-z0-9_-]{0,31}$/.test(user)) fail(`BASTION_USER=${user} is not a login name`);
    if (!BASTION_PORTS.includes(port)) fail(`BASTION_PORT=${port} is neither ${BASTION_PORTS.join(" nor ")}`);
    return { entrances, bastion: { peering, ipv6: address6, ipv4: address4, user, port: Number(port) } };
}

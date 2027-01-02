// How the relay is reached. settings.ts reads both from the stack's settings: relay.entrances says where the stack stands
// between the old relay, which has a public address, and the private relay, which has none; relay.bastion names the bastion.
//
//   public    the old relay serves everybody
//   both      both relays run; the MicroVMs use the old one, and have a way to the private one
//   moved     the same, and the MicroVMs use the private one
//   private   the old relay's port 443 is shut
//   (absent)  finished: there is no old relay. A new stack starts here
//
// From public a stack may go to moved at once, in one deploy, and from moved to finished; else it goes one place at a time. Back
// from moved are two ways: to both nothing is deleted, and to public the private relay goes, with its messenger.
//
// A finished stack may lack the bastion: then only MicroVMs reach the relay. What each setting puts into the stack is
// egress-spec.ts relayParts. Why settings and not a file of the repository: it is public, and the bastion's network and
// addresses are nobody's business.
//
// Pulumi-free, as workers-spec.ts is and for the same reason. Nothing here is a secret.

/** The settings on the way, in their order. */
export const ENTRANCES = ["public", "both", "moved", "private"] as const;
export type Entrances = (typeof ENTRANCES)[number] | "done";
/** All places a stack can stand at, the last one without the setting. */
export const WAY: readonly Entrances[] = [...ENTRANCES, "done"];

/** Whether one deploy may take a stack from `from` to `to` (scripts/check-plan.ts): a neighbour, or one of the three direct steps. */
export function isStep(from: Entrances, to: Entrances): boolean {
    const direct = [["public", "moved"], ["moved", "public"], ["moved", "done"]].some(([a, b]) => a === from && b === to);
    return direct || Math.abs(WAY.indexOf(from) - WAY.indexOf(to)) <= 1;
}

export interface Bastion {
    /** The id of the connection that the bastion's network asked ours for. */
    peering: string;
    /** The bastion's address in that connection. */
    ipv6: string;
    /** And its public one, for the tunnels. */
    ipv4: string;
    /** The login of the tunnels, and the port that listed networks use. */
    user: string;
    port: number;
}

/** Where the stack stands, and the bastion if it has one. */
export interface RelayWay {
    entrances: Entrances;
    bastion?: Bastion;
}

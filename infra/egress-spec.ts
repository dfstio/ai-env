// The S5 egress network as data (plans/s5-plan.md "Design → Infra", "W1 review, design changes"): the typed loader
// of egress-config.json, the spec every network resource of egress.ts is built from, the inventory of every
// resource the stack may hold, and the predicates that refuse anything else.
//
// Why Pulumi-free: print-policies.ts and check-plan.ts are compiled alone, and the spec must be judged before any
// resource is registered. The predicates are shared by three layers: assertEgressSpec refuses a spec before the
// program registers anything; egress.ts's resource transform (the guard) refuses any resource outside the
// inventory and applies the same predicates (checkRule, checkRoutes, checkNacl, ...) to every network resource the
// program registers; and scripts/check-plan.ts, the final word, applies them again to the planned inputs of
// `pulumi preview --json` (after every transform) with the references checked by URN. The config holds no account
// data; a Rust test (bridge/egress/mod.rs EGRESS_CONSTS) pins every key.
//
// S8 operators: the proxy's three SSM Command documents are files too (infra/proxy/documents/{reload,status,patch}.json,
// read here in their canonical form, readProxyDocuments) and pass the same three layers: assertProxyDocuments before
// any resource, the guard (each document's content must be its file and pass checkProxyDocument), and check-plan (the
// planned content against the files next to its --egress-config, then the same predicates). A Rust test
// (bridge/egress/mod.rs the_proxy_documents_are_what_the_cli_sends) holds the same files to what the CLI sends.
//
// S9: the S3 gateway endpoint (NET.s3Endpoint) and the transcripts bucket with its six settings join the inventory,
// and the `allow` parameter is allow.txt plus the bucket's virtual-hosted name (allowValue), the one AWS host squid
// serves; allow.txt itself may name no amazonaws.com host (assertEgressSpec with the file's text).
//
// S13 (plans/s13-contracts.md §I-infra.4.1): the relay (below), its two ways in for the workers and for the VMs, the VM
// group's second egress rule and the VM subnet's second NACL entry in each direction, compared as a set; and the template
// renderer moves here from egress.ts (renderTemplate, embedded: LD-I14), so relay-spec.ts, which renders the relay's
// boot, stays Pulumi-free.
//
// microvm61b: the inventory takes the stack's workers (workers-spec.ts): their trust anchor, their
// profile, and each worker's role and inline policy; and neither parameter prefix may reach the workers' configs.
//
// The private relay (entrances.ts): the relay has no public address. It sits in a subnet of its own, whose one way to the
// internet is an egress-only gateway for IPv6 that lets no connection in; workers and agents come through a bastion, a
// server of its own network, over a peering connection and from exactly one address; the VMs come from their own subnet.
// The relay that had a public address ("the old relay") stays in the stack as it runs until everybody has moved, so there
// are two security groups: SG_KEYS relay (the old one's) and private. relayParts says which parts each setting has, and
// every layer follows it.
//
// The messenger (messenger-spec.ts): with it the private relay's group takes TCP 8443 from the bastion and from
// the VMs, the VMs' group and NACL have a way to it, and the inventory the messenger's table, bucket, log group, role and
// endpoint. The old relay never has it.
//
// IPv6: the VPC has one block of Amazon's, and ipv6Plan says what is made of it: the relay's subnet, the relay's address in
// it, and the VMs' subnet, of which they have addresses if their connector gives them IPv6 (vmNetwork). The block is known once the VPC has it, so the
// spec writes the relay's address as RELAY6, and the guard and check-plan put the real one in its place. No IPv6 for the
// proxy, and no route for the VMs.
import * as fs from "fs";
import * as path from "path";
import {
    BUCKET_PREFIX, BUDGET_NAME, BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, EgressNames, MESSENGER_RESOURCE, MESSENGER_ROLE_NAME, PROXY_PARAMETERS, REGION, RELAY_INSTANCE_PROFILE_NAME,
    RELAY_ROLE_NAME, RUNTIME_POLICY_NAME, STACK_POLICIES, STACK_USERS, TRANSCRIPTS_RESOURCE, USER_POLICY_ATTACHMENTS, WORKERS_RESOURCE, WORKER_PARAMETER_PREFIX, attachmentName,
    dnsQueryLogGroupName, transcriptsBucketHost, workerRoleName,
} from "./policies";
// Types alone: workers-spec.ts and entrances.ts import this module's functions at run time.
import type { WorkersSpec } from "./workers-spec";
import type { Entrances, RelayWay } from "./entrances";

export const DNS_MODES = ["none", "firewall"] as const;
export type DnsMode = (typeof DNS_MODES)[number];
/** What the VMs' connector gives them, and so how they reach the private relay: at its IPv6 address, or at its private IPv4 one. */
export const VM_NETWORKS = ["DualStack", "IPv4"] as const;
export type VmNetwork = (typeof VM_NETWORKS)[number];

export interface EgressConfig {
    vpcCidr: string;
    proxySubnetCidr: string;
    vmSubnetCidr: string;
    /** An AZ id (`euc1-az1`), not a name: names are shuffled per account. */
    azId: string;
    proxyIp: string;
    proxyPort: number;
    instanceType: string;
    /** The only DNS servers in the VPC (DHCP options), reachable from the proxy SG only. */
    resolvers: string[];
    dnsMode: DnsMode;
    /** Route 53 Resolver query logging, `firewall` mode only. */
    enableDnsQueryLog: boolean;
    logGroup: string;
    logRetentionDays: number;
    parameterPrefix: string;
    connectorName: string;
    proxyRoleName: string;
    operatorRoleName: string;
    proxyInstanceProfileName: string;
    vmSecurityGroupName: string;
    proxySecurityGroupName: string;
    /** S8 operators: the proxy's three SSM Command documents (infra/proxy/documents/{reload,status,patch}.json). */
    reloadDocumentName: string;
    statusDocumentName: string;
    patchDocumentName: string;
    /** S13: the old relay's fixed private address, in the proxy subnet. */
    relayIp: string;
    /** S13: the relay's port for the VMs, their second and last way out. */
    relayPort: number;
    /** The old relay's. */
    relayInstanceType: string;
    relaySecurityGroupName: string;
    /** The private relay: its subnet, its IPv4 address in it (for the gateway endpoints, which have no IPv6 names), its type and its group. */
    relaySubnetCidr: string;
    relayPrivateIp: string;
    privateRelayInstanceType: string;
    privateRelaySecurityGroupName: string;
    /** `resolvers`' IPv6 addresses, one of each service, for the private relay, which has no way to an IPv4 address. */
    relayResolvers6: string[];
    vmNetwork: VmNetwork;
    /** S13: the relay's SSM parameters `<prefix>/<name>` for each of policies.ts RELAY_PARAMETERS. */
    relayParameterPrefix: string;
    relayLogGroup: string;
    relayLogRetentionDays: number;
}

const STRING_KEYS = ["vpcCidr", "proxySubnetCidr", "vmSubnetCidr", "azId", "proxyIp", "instanceType", "dnsMode", "logGroup", "parameterPrefix",
    "connectorName", "proxyRoleName", "operatorRoleName", "proxyInstanceProfileName", "vmSecurityGroupName", "proxySecurityGroupName",
    "reloadDocumentName", "statusDocumentName", "patchDocumentName", "relayIp", "relayInstanceType", "relaySecurityGroupName", "relayParameterPrefix",
    "relayLogGroup", "relaySubnetCidr", "relayPrivateIp", "privateRelayInstanceType", "privateRelaySecurityGroupName", "vmNetwork"] as const;
const NUMBER_KEYS = ["proxyPort", "logRetentionDays", "relayPort", "relayLogRetentionDays"] as const;
const LIST_KEYS = ["resolvers", "relayResolvers6"] as const;
const KEYS: readonly string[] = [...STRING_KEYS, ...NUMBER_KEYS, ...LIST_KEYS, "enableDnsQueryLog"];

/** infra/egress-config.json, typed field by field (values are judged by assertEgressSpec). An unknown key is a typo. */
export function loadEgressConfig(file = path.join(__dirname, "egress-config.json")): EgressConfig {
    const raw = JSON.parse(fs.readFileSync(file, "utf-8"));
    const fail = (what: string): never => { throw new Error(`${file}: ${what}`); };
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail("not a JSON object");
    for (const k of Object.keys(raw)) if (!KEYS.includes(k)) fail(`unknown key ${k}`);
    for (const k of STRING_KEYS) if (typeof raw[k] !== "string" || raw[k].length === 0) fail(`${k} must be a non-empty string`);
    for (const k of NUMBER_KEYS) if (!Number.isInteger(raw[k])) fail(`${k} must be an integer`);
    for (const k of LIST_KEYS) if (!Array.isArray(raw[k]) || raw[k].some((r: unknown) => typeof r !== "string")) fail(`${k} must be a list of strings`);
    if (typeof raw.enableDnsQueryLog !== "boolean") fail("enableDnsQueryLog must be true or false");
    return raw as EgressConfig;
}

/**
 * What policies.ts needs (the IAM documents of the proxy and operator roles, the deploy policies and the ops policy);
 * the VM subnet and security group ids, which the deploy policy and the operator role's Deny name, the connector's
 * ARN (the runtime policy) and the proxy instance's id (the ops policy) come from the stack.
 */
export function egressNames(cfg: EgressConfig): EgressNames {
    return {
        parameterPrefix: cfg.parameterPrefix, logGroup: cfg.logGroup, proxyRoleName: cfg.proxyRoleName, operatorRoleName: cfg.operatorRoleName,
        proxyInstanceProfileName: cfg.proxyInstanceProfileName, connectorName: cfg.connectorName,
        reloadDocumentName: cfg.reloadDocumentName, statusDocumentName: cfg.statusDocumentName, patchDocumentName: cfg.patchDocumentName,
        relayParameterPrefix: cfg.relayParameterPrefix, relayLogGroup: cfg.relayLogGroup,
    };
}

/** The names of a stack: which of the relay's parameters its role and ai-env-ops may read depends on where the change stands. */
export function stackEgressNames(cfg: EgressConfig, way: RelayWay): EgressNames {
    return { ...egressNames(cfg), entrances: way.entrances };
}

/** The four proxy parameters (defined in policies.ts, which the ops policy needs them in; re-exported for the rest). */
export { PROXY_PARAMETERS };
export type { ProxyParameter } from "./policies";
/** The standard tier's limit, also the rendered squid.conf's bound. */
export const PARAMETER_MAX_BYTES = 4096;

/** The AL2023 standard (not minimal) arm64 AMI, an SSM public parameter (t4g is Graviton). */
export const AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64";

/** Route 53 Resolver query logs (`firewall` mode with enableDnsQueryLog only): next to the squid group. */
export function dnsQueryLogGroup(cfg: EgressConfig): string {
    return dnsQueryLogGroupName(cfg.logGroup);
}

// ---- IPv4 ----

/** A dotted quad as an unsigned 32-bit number (no leading zeros, no shorthand), else undefined. */
export function ipv4(s: string): number | undefined {
    const parts = s.split(".");
    if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) return undefined;
    return parts.reduce((acc, p) => ((acc << 8) | Number(p)) >>> 0, 0);
}

export interface Cidr {
    base: number;
    bits: number;
}

/** `a.b.c.d/n` whose host bits are zero, else undefined. */
export function cidr(s: string): Cidr | undefined {
    const m = /^([0-9.]+)\/([0-9]{1,2})$/.exec(s);
    if (!m) return undefined;
    const base = ipv4(m[1]);
    const bits = Number(m[2]);
    if (base === undefined || bits > 32) return undefined;
    return (base & mask(bits)) >>> 0 === base ? { base, bits } : undefined;
}

function mask(bits: number): number {
    return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

function size(c: Cidr): number {
    return 2 ** (32 - c.bits);
}

export function cidrContains(outer: Cidr, inner: Cidr): boolean {
    return inner.bits >= outer.bits && (inner.base & mask(outer.bits)) >>> 0 === outer.base;
}

export function cidrOverlaps(a: Cidr, b: Cidr): boolean {
    return cidrContains(a, b) || cidrContains(b, a);
}

function isPrivate(ip: number): boolean {
    return ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/3"]
        .some((c) => cidrContains(cidr(c)!, { base: ip, bits: 32 }));
}

/** Is `s` an IPv4 address of the internet? */
export function isPublicIpv4(s: string): boolean {
    const a = ipv4(s);
    return a !== undefined && !isPrivate(a);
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

/** Is `s` a global unicast IPv6 address (2000::/3)? */
export function isGlobalIpv6(s: string): boolean {
    const a = ipv6(s);
    return a !== undefined && a >> 125n === 1n;
}

/** The VPC's IPv6 block as its number, else undefined: Amazon's blocks are a /56. */
function ipv6Block(block: string): bigint | undefined {
    const [text, bits, ...rest] = block.split("/");
    const base = ipv6(text);
    return base === undefined || bits !== "56" || rest.length > 0 || (base & ((1n << 72n) - 1n)) !== 0n ? undefined : base;
}

/** Is the IPv6 address `s` inside the VPC's `block`? */
export function inIpv6Block(block: string, s: string): boolean {
    const [base, a] = [ipv6Block(block), ipv6(s)];
    return base !== undefined && a !== undefined && a >> 72n === base >> 72n;
}

export interface Ipv6Plan {
    /** The VM subnet's network and the relay's subnet's, each a /64. */
    vms: string;
    relay: string;
    /** The private relay's address. */
    address: string;
}

/** Which /64 of the block each subnet has: the number its IPv4 network has in the VPC. */
const VMS_IPV6_NET = 1n;
const RELAY_IPV6_NET = 2n;
/** The relay's host part: fixed, so a replaced relay has the address again (bridge/egress/mod.rs RELAY_IPV6_HOST). AWS keeps a subnet's first four addresses and its last. */
const RELAY_IPV6_HOST = 0x20n;

/** What the stack makes of the VPC's IPv6 block (Amazon's, a /56). Throws on anything but a /56. */
export function ipv6Plan(block: string): Ipv6Plan {
    const base = ipv6Block(block);
    if (base === undefined) throw new Error(`the VPC's IPv6 block ${JSON.stringify(block)} is not an IPv6 /56`);
    const net = (n: bigint) => base | (n << 64n);
    return { vms: `${ipv6Text(net(VMS_IPV6_NET))}/64`, relay: `${ipv6Text(net(RELAY_IPV6_NET))}/64`, address: ipv6Text(net(RELAY_IPV6_NET) | RELAY_IPV6_HOST) };
}

// ---- the spec ----

/** `relay` is the old relay's group, `private` the private relay's. */
export type SgKey = "vm" | "proxy" | "relay" | "private";
/** The security groups in the order every loop takes them (sgKeys: those a spec has). */
export const SG_KEYS = ["vm", "proxy", "relay", "private"] as const;
/** `cidr`: an IPv4 network, ANYWHERE6, one IPv6 address with /128, or RELAY6. */
export type Peer = { sg: SgKey } | { cidr: string };

export interface RuleSpec {
    direction: "ingress" | "egress";
    protocol: "tcp" | "udp" | "icmpv6";
    /** For icmpv6 the type. */
    port: number;
    peer: Peer;
    description: string;
}

/** A rule's end of its range: its one port again; for ICMP every code of its one type. */
export function toPort(rule: Pick<RuleSpec, "protocol" | "port">): number {
    return rule.protocol === "icmpv6" ? -1 : rule.port;
}

/** The private relay's IPv6 address as a network, in a spec: its real one is known once the VPC has its block. */
export const RELAY6 = "relay-ipv6/128";

/** The networks a rule, a route or a NACL entry takes in its IPv6 input: ANYWHERE6, and one address (/128) as AWS writes it. */
function ipv6Network(v: unknown): string | undefined {
    if (v === ANYWHERE6) return ANYWHERE6;
    const m = typeof v === "string" ? /^([0-9a-f:]+)\/128$/.exec(v) : null;
    const a = m === null ? undefined : ipv6(m[1]);
    return m !== null && a !== undefined && ipv6Text(a) === m[1] ? (v as string) : undefined;
}

/**
 * The CIDR of a route (cidrBlock, ipv6CidrBlock) or of a rule (cidrIpv4, cidrIpv6) from its two inputs, one per family:
 * exactly one is set, and the IPv6 one is ANYWHERE6 or one address (/128). Undefined when it is not so.
 */
export function cidrOf(v4: unknown, v6: unknown): string | undefined {
    const isSet = (v: unknown) => v !== undefined && v !== null && v !== "";
    if (isSet(v4) === isSet(v6)) return undefined;
    if (isSet(v6)) return ipv6Network(v6);
    return String(v4).includes(":") ? undefined : String(v4);
}

export interface SgSpec {
    /** The AWS name, also the Pulumi name (fixed: a new name or description replaces the SG under the connector's ENIs). */
    name: string;
    description: string;
    rules: RuleSpec[];
}

/** The route tables, and the subnets they belong to. */
export type RtKey = "proxy" | "vms" | "relay";
/** The internet gateway, the egress-only gateway, or the peering connection with the bastion's network. */
export type RouteTarget = "igw" | "eigw" | "peering";

export interface RouteSpec {
    cidr: string;
    target: RouteTarget;
}

export interface RouteTableSpec {
    name: string;
    routes: RouteSpec[];
}

/** One rule of the VM subnet's network ACL (stateless: the return traffic needs its own ingress rule). */
export interface NaclRuleSpec {
    ruleNo: number;
    protocol: "tcp";
    action: "allow";
    /** An IPv4 network, or RELAY6. */
    cidr: string;
    fromPort: number;
    toPort: number;
}

export interface EgressSpec {
    cfg: EgressConfig;
    vpc: { name: string; cidr: string; enableDnsSupport: boolean; enableDnsHostnames: boolean };
    dhcp: { name: string; domainNameServers: string[] };
    igw: { name: string };
    /** The private relay's way out, over IPv6 alone. */
    eigw: { name: string };
    subnets: Record<RtKey, { name: string; cidr: string }>;
    routeTables: Record<RtKey, RouteTableSpec>;
    /** The VM subnet's own network ACL: a second layer under the VM security group (defence in depth). */
    nacl: { name: string; ingress: NaclRuleSpec[]; egress: NaclRuleSpec[] };
    defaultSecurityGroup: { name: string };
    /** `relay`, the old relay's, only while the stack has it. */
    securityGroups: { vm: SgSpec; proxy: SgSpec; relay?: SgSpec; private: SgSpec };
    /** The stack has the messenger (messenger-spec.ts). */
    messenger: boolean;
    /** Where the stack stands between the old relay and the private one, and the bastion (entrances.ts). */
    way: RelayWay;
    parts: RelayParts;
}

// ---- the two relays ----

/** A finished stack without a bastion: what a caller means that names no setting. */
const FINISHED: RelayWay = { entrances: "done" };

/** Which parts of the two relays a stack has. Every layer follows this table; egressSpec, checkRule and stackInventory are made from it. */
export interface RelayParts {
    /** The old relay as it runs: its instance, address, association, two objects, parameter and group with its rules, and the VMs' way to it. */
    old: boolean;
    /** Its group's rule for TCP 443 from anywhere, the public way in. */
    oldDoor: boolean;
    /** The private relay's instance, two objects and parameter, and the VMs' way to it. Its network and group are always there. */
    server: boolean;
    /** The VMs reach it over IPv6: their connector has both families. Their subnet's /64 is always there (egress.ts). */
    vmIpv6: boolean;
}

export function relayParts(cfg: EgressConfig, way: RelayWay): RelayParts {
    const e: Entrances = way.entrances;
    const server = e !== "public";
    return { old: e !== "done", oldDoor: e === "public" || e === "both" || e === "moved", server, vmIpv6: server && cfg.vmNetwork === "DualStack" };
}

/** What the program writes for a frozen input; the value in Pulumi's state stays. */
export const FROZEN = "frozen: the value in Pulumi's state is the one in use (infra/relay.ts)";
/**
 * The inputs of the old relay's parts that new code would change, and with them the running server: `ignoreChanges` keeps
 * what Pulumi's state has. The guard holds the program to this list; check-plan refuses every step on these parts but
 * `same`, so a freeze that did not hold is seen before anything runs.
 */
export const OLD_RELAY_FROZEN = {
    instance: ["ami", "userData", "instanceType"], boot: ["key", "content"], artifact: ["key", "source"], parameter: ["insecureValue"],
} as const;

/** The security groups a spec has, in SG_KEYS' order. */
export function sgKeys(spec: EgressSpec): SgKey[] {
    return SG_KEYS.filter((k) => spec.securityGroups[k] !== undefined);
}

/** A security group of the spec; throws for one it does not have. */
export function sgSpec(spec: EgressSpec, k: SgKey): SgSpec {
    const s = spec.securityGroups[k];
    if (s === undefined) throw new Error(`the stack has no ${k} security group (relay.entrances)`);
    return s;
}

/** The private relay's address as the VMs' group and NACL name it. */
export function vmRelayCidr(cfg: EgressConfig, way: RelayWay): string {
    return relayParts(cfg, way).vmIpv6 ? RELAY6 : `${cfg.relayPrivateIp}/32`;
}

/** The bastion's address in the peering connection, the one place that reaches the relay's ports for workers and agents. */
export function bastionCidr(way: RelayWay): string | undefined {
    return way.bastion === undefined ? undefined : `${way.bastion.ipv6}/128`;
}

/** The endpoint that MicroVMs use for the relay (the stack output relayVmAddress), by what the setting says and not by what is there. `address`: ipv6Plan's. */
export function relayVmAddress(cfg: EgressConfig, way: RelayWay, address: string): string {
    if (way.entrances === "public" || way.entrances === "both") return `${cfg.relayIp}:${cfg.relayPort}`;
    return `${cfg.vmNetwork === "DualStack" ? `[${address}]` : cfg.relayPrivateIp}:${cfg.relayPort}`;
}

/** Pulumi names of the network resources (the transform identifies resources by them). */
export const NET = {
    vpc: "ai-env-egress",
    dhcp: "ai-env-egress",
    igw: "ai-env-egress",
    proxy: "ai-env-egress-proxy",
    vms: "ai-env-egress-vms",
    /** The private relay's network: its way out, its subnet with route table and association (one name), and the connection with the bastion's network. */
    eigw: "ai-env-egress",
    relay: "ai-env-egress-relay",
    bastion: "ai-env-bastion",
    defaultSecurityGroup: "ai-env-egress-default",
    instance: "ai-env-egress-proxy",
    firewall: "ai-env-egress-block-all",
    queryLog: "ai-env-egress-dns",
    /** S9: the S3 gateway endpoint, on the route tables of the proxy and of the relay, never the VMs'. */
    s3Endpoint: "ai-env-s3",
    /** Pulumi names outside the network (the inventory pins them too). */
    logGroup: "egress-log-group",
    dnsLogGroup: "egress-dns-log-group",
    /** The log group is both relays'; the rest is the old relay's (relay.ts): its instance, its Elastic IP and the association (one name), boot object (LD-R56), artifact object and parameter. */
    relayInstance: "ai-env-relay",
    relayEip: "ai-env-relay",
    relayLogGroup: "relay-log-group",
    relayBoot: "relay-boot",
    relayArtifact: "relay-artifact",
    relayArtifactParameter: "ai-env-relay-artifact",
    /** The private relay (private-relay.ts): its instance, boot object, binary and the parameter that names it. Its group has the instance's name. */
    privateRelay: "ai-env-private-relay",
    privateRelayBoot: "private-relay-boot",
    privateRelayBinary: "private-relay-binary",
    relayBinaryParameter: "ai-env-relay-binary",
    /** The messenger's log group (messenger.ts; its table, bucket and endpoint are MESSENGER_RESOURCE's, its role MESSENGER_ROLE_NAME's). */
    messengerLogGroup: "messenger-log-group",
} as const;

/**
 * S9: the `allow` parameter's value: allow.txt (the base allowlist) with the transcripts bucket's virtual-hosted name
 * as its last line. That host is the one AWS host squid serves (its virtual-hosted name only: path style goes to
 * s3.<region>.amazonaws.com, which squid refuses); the gateway endpoint's policy confines what it reaches.
 */
export function allowValue(allowText: string, bucket: string): string {
    return `${allowText.endsWith("\n") ? allowText : `${allowText}\n`}${transcriptsBucketHost(bucket)}\n`;
}

/** S9: allow.txt's text (the base allowlist) in `dir` (default infra/proxy). */
export function readAllowText(dir = path.join(__dirname, "proxy")): string {
    return fs.readFileSync(path.join(dir, "allow.txt"), "utf-8");
}

/** The hosts of an allowlist text: its lines, trimmed, without blank and `#` lines, lowercase. */
function allowHosts(text: string): string[] {
    return text.split("\n").map((l) => l.trim().toLowerCase()).filter((l) => l.length > 0 && !l.startsWith("#"));
}

/** Fixed: a changed description replaces the security group, which the connector's ENIs hold. */
export const VM_SG_DESCRIPTION = "ai-env MicroVM egress connector ENIs: TCP 3128 to the proxy only";
export const PROXY_SG_DESCRIPTION = "ai-env egress proxy: TCP 3128 from the MicroVM ENIs; HTTPS and DNS out";
/** Fixed: a changed description replaces the group. */
export const RELAY_SG_DESCRIPTION = "ai-env relay: TCP 443 from workers anywhere, TCP 7443 from the MicroVM ENIs; HTTPS and DNS out";
export const PRIVATE_RELAY_SG_DESCRIPTION = "ai-env private relay: TCP 443 and 8443 from the bastion, TCP 7443 and 8443 from the MicroVM ENIs; HTTPS and DNS out";
/** Each group's fixed description. */
export const SG_DESCRIPTIONS: Readonly<Record<SgKey, string>> = {
    vm: VM_SG_DESCRIPTION, proxy: PROXY_SG_DESCRIPTION, relay: RELAY_SG_DESCRIPTION, private: PRIVATE_RELAY_SG_DESCRIPTION,
};
/**
 * EC2's character set for a security group's description and a rule's (CreateSecurityGroup, AuthorizeSecurityGroup*):
 * at most 255 of a-z A-Z 0-9, space and ._-:/()#,@[]+=&;{}!$*. Nothing but the API held it before S13 part B, whose
 * deploy it stopped mid-way (an apostrophe in "the relay's").
 */
export const EC2_DESCRIPTION = /^[A-Za-z0-9 ._:\/()#,@\[\]+=&;{}!$*-]{0,255}$/;
export const ANYWHERE = "0.0.0.0/0";
/** Anywhere over IPv6: the private relay's route and rule out, and the one ICMP type it takes in. */
export const ANYWHERE6 = "::/0";
export const HTTPS = 443;
export const DNS = 53;
/** The messenger's port on the private relay, for agents behind the bastion and in the VMs (they show a token, not a certificate). */
export const MESSENGER_PORT = 8443;
/** ICMPv6 "packet too big": without it a connection over IPv6 with a smaller path hangs, since no router on the way may cut a packet. */
export const PACKET_TOO_BIG = 2;
/** Never open, anywhere: the proxy and the relay are reached through SSM only. */
export const SSH = 22;
/** The VM subnet's NACL: the one rule number of each direction, and the client ports the proxy answers to. */
export const NACL_RULE_NO = 100;
/** The VM subnet's NACL: the old relay's rule number in each direction (the proxy's stays NACL_RULE_NO, 100). */
export const RELAY_NACL_RULE_NO = 110;
/** The VM subnet's NACL: the private relay's rule number in each direction, and the messenger's port on it (out alone). */
export const PRIVATE_RELAY_NACL_RULE_NO = 120;
export const MESSENGER_NACL_RULE_NO = 121;
export const EPHEMERAL_FROM = 1024;
export const EPHEMERAL_TO = 65535;
/** DNS Firewall (dnsMode "firewall"): the block-all rule and its association. */
export const FIREWALL_RULE_PRIORITY = 100;
export const FIREWALL_ASSOCIATION_PRIORITY = 101;
// Under the egress check's DNS rule 1 (crates/ai-env-cli/src/bridge/egress/mod.rs DNS_RULE) a firewall-mode VPC cannot
// pass `ai-env egress check`: this NXDOMAIN is `platform-dns-answered`, never accepted. Before using the fallback,
// measure DNS Firewall's NODATA block response and switch only if it is NOERROR with ANSWER 0 and AUTHORITY 0.
export const FIREWALL_BLOCK_RESPONSE = "NXDOMAIN";
/** Every name of a CNAME/DNAME chain is checked against the block-all list (the alternative trusts the redirects). */
export const FIREWALL_REDIRECTION = "INSPECT_REDIRECTION_DOMAIN";

/** The proxy's address as the one CIDR the VM subnet may reach. */
export function proxyCidr(cfg: EgressConfig): string {
    return `${cfg.proxyIp}/32`;
}

/** S13: the old relay's address as the one CIDR of it the VM subnet may reach (its private port only). */
export function relayCidr(cfg: EgressConfig): string {
    return `${cfg.relayIp}/32`;
}

/**
 * The spec of the egress network, from the config, the messenger's switch and the way of the relay. The scratch:* markers are
 * edited by `make preview-scratch NEGATIVE=vm-sg-open|private-route|dns-support-on-in-none-mode|nacl-open|vm-sg-ipv6|vm-route-ipv6|
 * relay-sg-open|relay-sg-open-ipv6|relay-route-ipv4|relay-route-igw|vm-relay-wide|vm-relay-https|relay-nacl-wide` in a scratch copy.
 */
export function egressSpec(cfg: EgressConfig, messenger = false, way: RelayWay = FINISHED): EgressSpec {
    const parts = relayParts(cfg, way);
    const bastion = bastionCidr(way);
    const toRelay = vmRelayCidr(cfg, way);
    const dns = (servers: string[], bits: number): RuleSpec[] => servers.flatMap((r) => (["udp", "tcp"] as const).map((protocol) => (
        { direction: "egress" as const, protocol, port: DNS, peer: { cidr: `${r}/${bits}` }, description: `DNS to resolver ${r}` })));
    const dnsRules = dns(cfg.resolvers, 32);
    const tcp = (direction: RuleSpec["direction"], port: number, peer: Peer, description: string): RuleSpec => ({ direction, protocol: "tcp", port, peer, description });
    const entry = (ruleNo: number, c: string, fromPort: number, toPort: number): NaclRuleSpec => ({ ruleNo, protocol: "tcp", action: "allow", cidr: c, fromPort, toPort });
    const answers = (ruleNo: number, c: string) => entry(ruleNo, c, EPHEMERAL_FROM, EPHEMERAL_TO);
    return {
        cfg,
        vpc: { name: NET.vpc, cidr: cfg.vpcCidr, enableDnsSupport: cfg.dnsMode === "firewall", enableDnsHostnames: false }, // scratch:vpc
        dhcp: { name: NET.dhcp, domainNameServers: [...cfg.resolvers] },
        igw: { name: NET.igw },
        eigw: { name: NET.eigw },
        subnets: { proxy: { name: NET.proxy, cidr: cfg.proxySubnetCidr }, vms: { name: NET.vms, cidr: cfg.vmSubnetCidr }, relay: { name: NET.relay, cidr: cfg.relaySubnetCidr } },
        routeTables: {
            proxy: { name: NET.proxy, routes: [{ cidr: ANYWHERE, target: "igw" }] },
            vms: { name: NET.vms, routes: [] }, // scratch:vms-routes
            // No IPv4 route: the relay's IPv4 address is for the two gateway endpoints alone.
            relay: { name: NET.relay, routes: [{ cidr: ANYWHERE6, target: "eigw" }, ...(bastion === undefined ? [] : [{ cidr: bastion, target: "peering" as const }])] }, // scratch:relay-routes
        },
        nacl: {
            name: NET.vms,
            ingress: [
                answers(NACL_RULE_NO, proxyCidr(cfg)),
                ...(parts.old ? [answers(RELAY_NACL_RULE_NO, relayCidr(cfg))] : []),
                ...(parts.server ? [answers(PRIVATE_RELAY_NACL_RULE_NO, toRelay)] : []),
            ],
            egress: [
                entry(NACL_RULE_NO, proxyCidr(cfg), cfg.proxyPort, cfg.proxyPort),
                ...(parts.old ? [entry(RELAY_NACL_RULE_NO, relayCidr(cfg), cfg.relayPort, cfg.relayPort)] : []),
                ...(parts.server ? [entry(PRIVATE_RELAY_NACL_RULE_NO, toRelay, cfg.relayPort, cfg.relayPort)] : []), // scratch:nacl-relay
                ...(parts.server && messenger ? [entry(MESSENGER_NACL_RULE_NO, toRelay, MESSENGER_PORT, MESSENGER_PORT)] : []),
            ], // scratch:nacl-egress
        },
        defaultSecurityGroup: { name: NET.defaultSecurityGroup },
        messenger, way, parts,
        securityGroups: {
            vm: {
                name: cfg.vmSecurityGroupName, description: VM_SG_DESCRIPTION, rules: [
                    // The proxy's address, not its security group: any interface holding the proxy SG would otherwise be a second proxy.
                    tcp("egress", cfg.proxyPort, { cidr: proxyCidr(cfg) }, "to the egress proxy only"),
                    // The relay's address and its port for the VMs, never the port of the workers.
                    ...(parts.old ? [tcp("egress", cfg.relayPort, { cidr: relayCidr(cfg) }, "to the relay private port")] : []),
                    ...(parts.server ? [tcp("egress", cfg.relayPort, { cidr: toRelay }, "to the private relay")] : []), // scratch:vm-relay-rule
                    ...(parts.server && messenger ? [tcp("egress", MESSENGER_PORT, { cidr: toRelay }, "to the private relay messenger")] : []),
                ], // scratch:vm-rules
            },
            proxy: {
                name: cfg.proxySecurityGroupName, description: PROXY_SG_DESCRIPTION, rules: [
                    tcp("ingress", cfg.proxyPort, { sg: "vm" }, "from the MicroVM egress ENIs"),
                    tcp("egress", HTTPS, { cidr: ANYWHERE }, "CONNECT targets, SSM, CloudWatch, dnf"),
                    ...dnsRules,
                ],
            },
            // The old relay, as it was made: its rules never change, one goes when its public way in is shut.
            ...(!parts.old ? {} : {
                relay: {
                    name: cfg.relaySecurityGroupName, description: RELAY_SG_DESCRIPTION, rules: [
                        ...(parts.oldDoor ? [tcp("ingress", HTTPS, { cidr: ANYWHERE }, "worker tunnels (the relay internet face)")] : []),
                        tcp("ingress", cfg.relayPort, { sg: "vm" }, "from the MicroVM egress ENIs (the relay private face)"),
                        tcp("egress", HTTPS, { cidr: ANYWHERE }, "SSM, CloudWatch Logs, S3 through the gateway endpoint"),
                        ...dnsRules,
                    ],
                },
            }),
            private: {
                name: cfg.privateRelaySecurityGroupName, description: PRIVATE_RELAY_SG_DESCRIPTION, rules: [
                    ...(bastion === undefined ? [] : [
                        tcp("ingress", HTTPS, { cidr: bastion }, "worker tunnels through the bastion"),
                        ...(messenger ? [tcp("ingress", MESSENGER_PORT, { cidr: bastion }, "agents through the bastion (the relay messenger)")] : []),
                    ]),
                    tcp("ingress", cfg.relayPort, { sg: "vm" }, "from the MicroVM egress ENIs"),
                    ...(messenger ? [tcp("ingress", MESSENGER_PORT, { sg: "vm" }, "agents in the MicroVMs (the relay messenger)")] : []),
                    { direction: "ingress", protocol: "icmpv6", port: PACKET_TOO_BIG, peer: { cidr: ANYWHERE6 }, description: "ICMPv6 packet too big" },
                    tcp("egress", HTTPS, { cidr: ANYWHERE6 }, "SSM, CloudWatch Logs, EC2 and STS, dnf"),
                    tcp("egress", HTTPS, { cidr: ANYWHERE }, "S3 and DynamoDB through the gateway endpoints, the only IPv4 routes"),
                    ...dns(cfg.relayResolvers6, 128),
                ], // scratch:relay-rules
            },
        },
    };
}

/**
 * The Pulumi name of a rule: `<sg name>-<to|from>-<peer>-<protocol>-<port>`. A CIDR's `/` becomes `-`, and so does an IPv6
 * one's `:`, since `::` separates the parts of a URN; ANYWHERE6 is `ipv6-any`. The bastion and the private relay's IPv6
 * address have names in place of addresses: a stack that moves to another bastion changes these rules and makes none new.
 */
export function ruleName(spec: EgressSpec, sg: SgKey, rule: RuleSpec): string {
    const cidrName = (c: string) => (c === ANYWHERE6 ? "ipv6-any" : c === RELAY6 ? "relay-ipv6" : c === bastionCidr(spec.way) ? "bastion" : c.replace(/[/:]/g, "-"));
    const peer = "sg" in rule.peer ? sgSpec(spec, rule.peer.sg).name : cidrName(rule.peer.cidr);
    return `${sgSpec(spec, sg).name}-${rule.direction === "ingress" ? "from" : "to"}-${peer}-${rule.protocol}-${rule.port}`;
}

/** Which security group a rule's Pulumi name belongs to (undefined: not named like a rule of the spec). */
export function ruleOwner(spec: EgressSpec, name: string): SgKey | undefined {
    // assertEgressSpec refuses two names where one prefixes the other, so at most one matches.
    return sgKeys(spec).find((k) => name.startsWith(`${sgSpec(spec, k).name}-`));
}

function sameRule(a: RuleSpec, b: RuleSpec): boolean {
    const peer = (p: Peer) => ("sg" in p ? `sg:${p.sg}` : `cidr:${p.cidr}`);
    return a.direction === b.direction && a.protocol === b.protocol && a.port === b.port && peer(a.peer) === peer(b.peer);
}

/** A security group's name in the config, by its key. */
export function sgName(cfg: EgressConfig, sg: SgKey): string {
    return { vm: cfg.vmSecurityGroupName, proxy: cfg.proxySecurityGroupName, relay: cfg.relaySecurityGroupName, private: cfg.privateRelaySecurityGroupName }[sg];
}

/** A network of one address (/32, /128 or RELAY6), the only kind of peer a VM's rule may have. */
function oneAddress(c: string): boolean {
    return c === RELAY6 || c.endsWith("/128") || cidr(c)?.bits === 32;
}

/**
 * One rule against the design, wherever it comes from (the spec, a rule resource seen by the transform, a planned rule);
 * relayParts says when the old relay's and the private relay's are allowed:
 *   vm SG:      egress TCP <proxyPort> → <proxyIp>/32 and TCP <relayPort> → each relay's address, with the messenger also
 *               TCP 8443 → the private relay's; nothing else, and never more than one address;
 *   proxy SG:   ingress TCP <proxyPort> ← the vm SG; egress TCP 443 → 0.0.0.0/0; egress UDP/TCP 53 → <resolver>/32;
 *   relay SG:   the old relay's: ingress TCP 443 ← 0.0.0.0/0 (until its public way in is shut) and TCP <relayPort> ← the vm
 *               SG; egress TCP 443 → 0.0.0.0/0; egress UDP/TCP 53 → <resolver>/32;
 *   private SG: ingress TCP 443 ← the bastion and TCP <relayPort> ← the vm SG, with the messenger TCP 8443 ← both; ICMPv6
 *               "packet too big" ← ::/0; egress TCP 443 → anywhere; egress UDP/TCP 53 → <IPv6 resolver>/128.
 * Never port 22, never protocol -1. Undefined when the rule is allowed, else why not.
 */
export function checkRule(cfg: EgressConfig, sg: SgKey, rule: RuleSpec, messenger = false, way: RelayWay = FINISHED): string | undefined {
    const what = `${sgName(cfg, sg)} ${rule.direction} ${rule.protocol} ${rule.port} ${"sg" in rule.peer ? `sg:${rule.peer.sg}` : rule.peer.cidr}`;
    const icmp = rule.protocol === "icmpv6";
    if (rule.protocol !== "tcp" && rule.protocol !== "udp" && !icmp) return `${what}: only tcp, udp or icmpv6 (never all protocols)`;
    if (!icmp && (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535)) return `${what}: not a port`;
    if (!icmp && rule.port === SSH) return `${what}: no port 22 (the proxy and the relay are reached through SSM only)`;
    const from = "cidr" in rule.peer ? rule.peer.cidr : undefined;
    if (from !== undefined && from !== RELAY6 && ipv6Network(from) === undefined && cidr(from) === undefined) return `${what}: neither an IPv4 CIDR nor ${ANYWHERE6} or one IPv6 address`;
    // Two rules of their own, whatever the lists below say.
    if (sg === "private" && rule.direction === "ingress" && (from === ANYWHERE || from === ANYWHERE6) && !(icmp && rule.port === PACKET_TOO_BIG && from === ANYWHERE6)) {
        return `${what}: the private relay takes nothing from anywhere but ICMPv6 type ${PACKET_TOO_BIG} over IPv6`;
    }
    if (sg === "vm" && (from === undefined || !oneAddress(from))) return `${what}: a rule of the VM security group names one address (/32 or /128)`;
    const parts = relayParts(cfg, way);
    const bastion = bastionCidr(way);
    const one = (direction: RuleSpec["direction"], protocol: RuleSpec["protocol"], port: number, peer: Peer): RuleSpec => ({ direction, protocol, port, peer, description: "" });
    const dns = (servers: string[], bits: number) => servers.flatMap((r) => (["udp", "tcp"] as const).map((protocol) => one("egress", protocol, DNS, { cidr: `${r}/${bits}` })));
    const agents = messenger ? [MESSENGER_PORT] : [];
    const allowed: Record<SgKey, RuleSpec[]> = {
        vm: [
            one("egress", "tcp", cfg.proxyPort, { cidr: proxyCidr(cfg) }),
            ...(parts.old ? [one("egress", "tcp", cfg.relayPort, { cidr: relayCidr(cfg) })] : []),
            ...(parts.server ? [cfg.relayPort, ...agents].map((port) => one("egress", "tcp", port, { cidr: vmRelayCidr(cfg, way) })) : []),
        ],
        proxy: [one("ingress", "tcp", cfg.proxyPort, { sg: "vm" }), one("egress", "tcp", HTTPS, { cidr: ANYWHERE }), ...dns(cfg.resolvers, 32)],
        relay: !parts.old ? [] : [
            ...(parts.oldDoor ? [one("ingress", "tcp", HTTPS, { cidr: ANYWHERE })] : []),
            one("ingress", "tcp", cfg.relayPort, { sg: "vm" }), one("egress", "tcp", HTTPS, { cidr: ANYWHERE }), ...dns(cfg.resolvers, 32),
        ],
        private: [
            ...(bastion === undefined ? [] : [HTTPS, ...agents].map((port) => one("ingress", "tcp", port, { cidr: bastion }))),
            ...[cfg.relayPort, ...agents].map((port) => one("ingress", "tcp", port, { sg: "vm" })),
            one("ingress", "icmpv6", PACKET_TOO_BIG, { cidr: ANYWHERE6 }),
            ...[ANYWHERE, ANYWHERE6].map((to) => one("egress", "tcp", HTTPS, { cidr: to })), ...dns(cfg.relayResolvers6, 128),
        ],
    };
    if (allowed[sg].some((a) => sameRule(a, rule))) return undefined;
    const list = allowed[sg].map((a) => `${a.direction} ${a.protocol} ${a.port} ${"sg" in a.peer ? sgName(cfg, a.peer.sg) : a.peer.cidr}`);
    return `${what}: the ${{ vm: "VM", proxy: "proxy", relay: "old relay", private: "private relay" }[sg]} security group allows exactly ${list.length} rules (${list.join("; ")})`;
}

/**
 * A route table's routes: the VMs' has none; the proxy's exactly 0.0.0.0/0 → the internet gateway; the private relay's
 * exactly ::/0 → the egress-only gateway and, with a bastion, its one address → the peering connection.
 */
export function checkRoutes(table: RtKey, routes: RouteSpec[], way: RelayWay = FINISHED): string | undefined {
    const text = (r: RouteSpec) => `${r.cidr} -> ${r.target}`;
    const got = routes.map(text);
    if (table === "vms") return routes.length === 0 ? undefined : `the VM route table must have no route (only the implicit local one), got ${got.join(", ")}`;
    const bastion = bastionCidr(way);
    const want = table === "proxy" ? [`${ANYWHERE} -> igw`] : [`${ANYWHERE6} -> eigw`, ...(bastion === undefined ? [] : [`${bastion} -> peering`])];
    return JSON.stringify(got.sort()) === JSON.stringify(want.sort()) ? undefined : `the ${table} route table must have exactly ${want.join(" and ")}, got ${got.join(", ") || "none"}`;
}

/**
 * The VM subnet's NACL against the design, all TCP and allow; everything else hits the implicit deny. Out: <proxyPort> to
 * the proxy's address (rule 100), <relayPort> to the old relay's (110) and to the private relay's (120), with the messenger
 * 8443 to the latter (121). In: 1024-65535 from each of these addresses, their answers. Each direction is compared sorted by
 * rule number, then by every other field (S13: the provider holds the entries as a set, so the planned order is not the
 * program's).
 */
export function checkNacl(cfg: EgressConfig, ingress: NaclRuleSpec[], egress: NaclRuleSpec[], messenger = false, way: RelayWay = FINISHED): string | undefined {
    const tuple = (r: NaclRuleSpec) => [r.ruleNo, r.protocol, r.action, r.cidr, r.fromPort, r.toPort];
    const order = (a: unknown[], b: unknown[]) => {
        const [na, nb] = [Number(a[0]), Number(b[0])];
        if (na !== nb) return na < nb ? -1 : 1;
        const [ra, rb] = [JSON.stringify(a.slice(1)), JSON.stringify(b.slice(1))];
        return ra < rb ? -1 : ra > rb ? 1 : 0;
    };
    const canon = (rs: NaclRuleSpec[]) => JSON.stringify(rs.map(tuple).sort(order));
    const entry = (ruleNo: number, c: string, fromPort: number, toPort: number): NaclRuleSpec => ({ ruleNo, protocol: "tcp", action: "allow", cidr: c, fromPort, toPort });
    const parts = relayParts(cfg, way);
    const peers: [number, string, number][] = [[NACL_RULE_NO, proxyCidr(cfg), cfg.proxyPort]];
    if (parts.old) peers.push([RELAY_NACL_RULE_NO, relayCidr(cfg), cfg.relayPort]);
    if (parts.server) peers.push([PRIVATE_RELAY_NACL_RULE_NO, vmRelayCidr(cfg, way), cfg.relayPort]);
    const wantIn = peers.map(([no, c]) => entry(no, c, EPHEMERAL_FROM, EPHEMERAL_TO));
    const wantOut = peers.map(([no, c, port]) => entry(no, c, port, port));
    if (parts.server && messenger) wantOut.push(entry(MESSENGER_NACL_RULE_NO, vmRelayCidr(cfg, way), MESSENGER_PORT, MESSENGER_PORT));
    const list = (rs: NaclRuleSpec[]) => rs.map((r) => `TCP ${r.fromPort === r.toPort ? r.fromPort : `${r.fromPort}-${r.toPort}`} ${r.cidr} (${r.ruleNo})`).join(", ");
    if (canon(egress) !== canon(wantOut)) return `the VM subnet's network ACL must allow exactly ${wantOut.length} egress rules, ${list(wantOut)}, got ${canon(egress)}`;
    if (canon(ingress) !== canon(wantIn)) return `the VM subnet's network ACL must allow exactly ${wantIn.length} ingress rules, ${list(wantIn)}, got ${canon(ingress)}`;
    return undefined;
}

/** The VPC's DNS attributes for a mode: DNS support only in `firewall` mode, hostnames never. */
export function checkVpcDns(cfg: EgressConfig, enableDnsSupport: unknown, enableDnsHostnames: unknown): string | undefined {
    const want = cfg.dnsMode === "firewall";
    if (enableDnsSupport !== want) return `enableDnsSupport must be ${want} in dnsMode ${cfg.dnsMode}, got ${String(enableDnsSupport)}`;
    if (enableDnsHostnames !== false) return `enableDnsHostnames must be false, got ${String(enableDnsHostnames)}`;
    return undefined;
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
/** SSM's document name rule. */
const DOCUMENT_NAME = /^[A-Za-z0-9_.-]{3,128}$/;
/** SSM reserves these prefixes for AWS's own documents (AWS-RunShellScript, Amazon…, amzn…), in any case. */
const RESERVED_DOCUMENT_PREFIX = /^(aws|amazon|amzn)/i;
const LOG_RETENTION_DAYS = [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653];

/** How many rules a security group has: counted by hand, not taken from the spec. */
export function ruleCount(cfg: EgressConfig, sg: SgKey, messenger = false, way: RelayWay = FINISHED): number {
    const parts = relayParts(cfg, way);
    const [bastion, agents] = [way.bastion === undefined ? 0 : 1, messenger ? 1 : 0];
    switch (sg) {
        // The proxy; the old relay; the private relay and its messenger.
        case "vm": return 1 + (parts.old ? 1 : 0) + (parts.server ? 1 + agents : 0);
        // In from the VMs, 443 out, UDP and TCP 53 to each resolver.
        case "proxy": return 2 + 2 * cfg.resolvers.length;
        // The same, and 443 in while its public way in is open.
        case "relay": return parts.old ? 2 + 2 * cfg.resolvers.length + (parts.oldDoor ? 1 : 0) : 0;
        // In from the VMs, ICMPv6, 443 out over both families, the resolvers; from the bastion 443; the messenger's port from each.
        case "private": return 4 + 2 * cfg.relayResolvers6.length + bastion + agents * (1 + bastion);
    }
}

/**
 * Throws, naming every violation, before any resource is registered: CIDRs not disjoint or outside the VPC; the
 * proxy IP outside its subnet, reserved (.0–.3) or the broadcast address; a resolver that is not a public address of its
 * family; a security group with anything but exactly its rules (checkRule); a route outside the design; DNS attributes
 * that do not match the mode; a mode outside its enum. S13: a relay's address outside its subnet, reserved, the broadcast
 * address or the proxy's; its port privileged or the proxy's; its prefix inside the proxy's or holding it (the proxy's role
 * reads <parameterPrefix>/*); its log group the squid one; two group names that prefix another. The messenger on a stack
 * that has no private relay; a bastion without a global address, and a step that needs one without it.
 * S9: with `allowText` (allow.txt), any host in or under amazonaws.com (or .aws, amazonaws.com.cn): every AWS service
 * endpoint is shared by all customers, and a VM's own IMDS role credentials work at any of them (S7 D2); the stack adds
 * the transcripts bucket's host itself (allowValue), and nothing else of AWS's may be served.
 */
export function assertEgressSpec(spec: EgressSpec, allowText?: string): void {
    const cfg = spec.cfg;
    const errors: string[] = [];
    const err = (msg: string) => errors.push(msg);
    if (allowText !== undefined) {
        const aws = allowHosts(allowText).filter((h) => ["amazonaws.com", "amazonaws.com.cn", "aws"].some((d) => h === d || h.endsWith(`.${d}`)));
        if (aws.length > 0) err(`allow.txt names AWS service host(s) ${aws.join(", ")}: the stack adds only the transcripts bucket's host itself (S7 D2, S9)`);
    }

    if (!(DNS_MODES as readonly string[]).includes(cfg.dnsMode)) err(`dnsMode must be one of ${DNS_MODES.join(", ")}, got ${cfg.dnsMode}`);
    if (typeof cfg.enableDnsQueryLog !== "boolean") err("enableDnsQueryLog must be true or false");
    if (cfg.enableDnsQueryLog && cfg.dnsMode !== "firewall") err("enableDnsQueryLog needs dnsMode firewall (in mode none the VPC has no Amazon DNS to log)");

    const vpc = cidr(cfg.vpcCidr);
    const proxyNet = cidr(cfg.proxySubnetCidr);
    const vmNet = cidr(cfg.vmSubnetCidr);
    const relayNet = cidr(cfg.relaySubnetCidr);
    for (const [k, c] of [["vpcCidr", vpc], ["proxySubnetCidr", proxyNet], ["vmSubnetCidr", vmNet], ["relaySubnetCidr", relayNet]] as const) {
        if (c === undefined) err(`${k} is not an IPv4 network address in CIDR form`);
    }
    const rfc1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map((c) => cidr(c)!);
    if (vpc && (vpc.bits < 16 || vpc.bits > 28 || !rfc1918.some((c) => cidrContains(c, vpc)))) err(`vpcCidr ${cfg.vpcCidr} must be an RFC 1918 /16 to /28`);
    const nets = [["proxySubnetCidr", proxyNet], ["vmSubnetCidr", vmNet], ["relaySubnetCidr", relayNet]] as const;
    nets.forEach(([k, c], i) => {
        if (vpc && c && !cidrContains(vpc, c)) err(`${k} ${cfg[k]} is not inside vpcCidr ${cfg.vpcCidr}`);
        for (const [o, d] of nets.slice(i + 1)) if (c && d && cidrOverlaps(c, d)) err(`${k} ${cfg[k]} and ${o} ${cfg[o]} overlap`);
        if (c && (c.bits < 16 || c.bits > 28)) err(`${k} must be a /16 to /28 (the VPC subnet limits)`);
    });

    /** An address of ours, fixed in a subnet; its number. */
    const host = (k: "proxyIp" | "relayIp" | "relayPrivateIp", net: Cidr | undefined, subnetKey: "proxySubnetCidr" | "relaySubnetCidr"): number | undefined => {
        const ip = ipv4(cfg[k]);
        if (ip === undefined) err(`${k} ${cfg[k]} is not an IPv4 address`);
        else if (net) {
            if (!cidrContains(net, { base: ip, bits: 32 })) err(`${k} ${cfg[k]} is not inside ${subnetKey} ${cfg[subnetKey]}`);
            else if (ip - net.base < 4) err(`${k} ${cfg[k]} is reserved by AWS (the first four addresses of the subnet)`);
            else if (ip === net.base + size(net) - 1) err(`${k} ${cfg[k]} is the subnet's broadcast address (reserved by AWS)`);
        }
        return ip;
    };
    const ip = host("proxyIp", proxyNet, "proxySubnetCidr");
    if (!Number.isInteger(cfg.proxyPort) || cfg.proxyPort < 1024 || cfg.proxyPort > 65535) err(`proxyPort ${cfg.proxyPort} must be an unprivileged port (1024–65535)`);
    // S13: the old relay shares the proxy's subnet (its route out and the S3 gateway endpoint); the private relay has its own.
    // The VMs' port is never 22 or 443, the workers'.
    const relayIp = host("relayIp", proxyNet, "proxySubnetCidr");
    if (relayIp !== undefined && relayIp === ip) err(`relayIp and proxyIp must differ (${cfg.relayIp})`);
    host("relayPrivateIp", relayNet, "relaySubnetCidr");
    if (!Number.isInteger(cfg.relayPort) || cfg.relayPort < 1024 || cfg.relayPort > 65535 || cfg.relayPort === cfg.proxyPort) {
        err(`relayPort ${cfg.relayPort} must be an unprivileged port (1024–65535) other than proxyPort ${cfg.proxyPort}`);
    }
    if (cfg.relayPort === MESSENGER_PORT) err(`relayPort ${cfg.relayPort} is the messenger's port: the relay's port for the VMs must be another`);
    if (!(VM_NETWORKS as readonly string[]).includes(cfg.vmNetwork)) err(`vmNetwork must be one of ${VM_NETWORKS.join(", ")}, got ${cfg.vmNetwork}`);
    const { way } = spec;
    if (JSON.stringify(spec.parts) !== JSON.stringify(relayParts(cfg, way))) err("the parts of the two relays are not those of relay.entrances");
    if (spec.messenger && way.entrances === "public") err("messenger true with relay.entrances public: the messenger runs on the private relay alone, which this step does not have");
    if (way.bastion === undefined && ["both", "moved", "private"].includes(way.entrances)) err(`relay.entrances ${way.entrances} needs the bastion (relay.bastion)`);
    if (way.bastion !== undefined && !isGlobalIpv6(way.bastion.ipv6)) err(`the bastion's address ${way.bastion.ipv6} is not a global IPv6 address`);

    if (cfg.resolvers.length === 0) err("resolvers must name at least one DNS server");
    if (new Set(cfg.resolvers).size !== cfg.resolvers.length) err("resolvers lists a server twice");
    for (const r of cfg.resolvers) {
        const a = ipv4(r);
        if (a === undefined) err(`resolver ${r} is not an IPv4 address`);
        else if (isPrivate(a)) err(`resolver ${r} is not a public address (the Amazon DNS server and anything inside the VPC are out)`);
    }
    const six = cfg.relayResolvers6;
    if (six.length !== 2 || new Set(six).size !== 2) err(`relayResolvers6 must be exactly two DNS servers, got ${six.length}`);
    for (const r of six) if (!isGlobalIpv6(r) || ipv6Text(ipv6(r)!) !== r) err(`relayResolvers6 ${r} is not a global IPv6 address in its short lowercase form`);

    if (!/^[a-z]{2,4}[0-9]-az[0-9]+$/.test(cfg.azId)) err(`azId ${cfg.azId} is not an AZ id (euc1-az1)`);
    if (!/^t4g\.[a-z0-9]+$/.test(cfg.instanceType)) err(`instanceType ${cfg.instanceType} must be a t4g type (the AMI is arm64)`);
    for (const k of ["relayInstanceType", "privateRelayInstanceType"] as const) if (!/^t4g\.[a-z0-9]+$/.test(cfg[k])) err(`${k} ${cfg[k]} must be a t4g type (the AMI is arm64)`);
    if (!LOG_RETENTION_DAYS.includes(cfg.logRetentionDays)) err(`logRetentionDays ${cfg.logRetentionDays} is not a CloudWatch Logs retention`);
    if (!LOG_RETENTION_DAYS.includes(cfg.relayLogRetentionDays)) err(`relayLogRetentionDays ${cfg.relayLogRetentionDays} is not a CloudWatch Logs retention`);
    const absolute = /^(\/[A-Za-z0-9_.-]+)+$/;
    if (!absolute.test(cfg.logGroup)) err(`logGroup ${cfg.logGroup} must be an absolute /a/b path`);
    if (!absolute.test(cfg.relayLogGroup) || cfg.relayLogGroup === cfg.logGroup) err(`relayLogGroup ${cfg.relayLogGroup} must be an absolute /a/b path other than logGroup`);
    if (!absolute.test(cfg.parameterPrefix) || cfg.parameterPrefix.startsWith("/aws") || cfg.parameterPrefix.startsWith("/ssm")) {
        err(`parameterPrefix ${cfg.parameterPrefix} must be an absolute /a/b path outside /aws and /ssm, without a trailing /`);
    }
    // "Inside": equal to the other, or under it. The proxy's role reads <parameterPrefix>/* (proxyRolePolicy).
    const inside = (a: string, b: string) => a === b || a.startsWith(`${b}/`);
    const relayPrefix = cfg.relayParameterPrefix;
    if (!absolute.test(relayPrefix) || relayPrefix.startsWith("/aws") || relayPrefix.startsWith("/ssm") || inside(relayPrefix, cfg.parameterPrefix) || inside(cfg.parameterPrefix, relayPrefix)) {
        err(`relayParameterPrefix ${relayPrefix} must be an absolute /a/b path outside /aws and /ssm, without a trailing /, neither inside parameterPrefix ${cfg.parameterPrefix} nor containing it (the proxy's role reads ${cfg.parameterPrefix}/*)`);
    }
    // microvm61b: neither reaches the workers' configs (policies.ts WORKER_PARAMETER_PREFIX), which each worker's own role
    // alone reads: the proxy's role reads <parameterPrefix>/*, the deployer both prefixes' parameters.
    for (const [k, p] of [["parameterPrefix", cfg.parameterPrefix], ["relayParameterPrefix", relayPrefix]] as const) {
        if (inside(p, WORKER_PARAMETER_PREFIX) || inside(WORKER_PARAMETER_PREFIX, p)) {
            err(`${k} ${p} must be neither inside ${WORKER_PARAMETER_PREFIX} nor contain it (the workers' configs, which each worker's own role alone reads)`);
        }
    }
    for (const k of ["connectorName", "proxyRoleName", "operatorRoleName", "proxyInstanceProfileName", "vmSecurityGroupName", "proxySecurityGroupName", "relaySecurityGroupName",
        "privateRelaySecurityGroupName"] as const) {
        if (!NAME.test(cfg[k])) err(`${k} ${cfg[k]} is not a plain name`);
    }
    const sgNames = SG_KEYS.map((k) => sgName(cfg, k));
    if (new Set(sgNames).size !== sgNames.length) err("the four security group names must differ");
    if (sgNames.some((a) => sgNames.some((b) => a !== b && a.startsWith(`${b}-`)))) err("no security group name may prefix another (rule names are <sg name>-…)");
    // S8 operators: the proxy's documents, account-owned (the account is in their ARN, which the ops policy names).
    const docNames = documentNames(cfg);
    for (const role of DOCUMENT_ROLES) {
        const k = `${role}DocumentName`, v = docNames[role];
        if (!DOCUMENT_NAME.test(v)) err(`${k} ${v} is not an SSM document name (3 to 128 of A-Z a-z 0-9 _ . -)`);
        else if (RESERVED_DOCUMENT_PREFIX.test(v)) err(`${k} ${v} starts with a prefix SSM reserves for AWS's own documents (aws, amazon or amzn, in any case)`);
    }
    if (new Set(DOCUMENT_ROLES.map((r) => docNames[r])).size !== DOCUMENT_ROLES.length) err("reloadDocumentName, statusDocumentName and patchDocumentName must be three distinct names");

    // The network resources themselves.
    if (spec.vpc.cidr !== cfg.vpcCidr) err(`the VPC's CIDR ${spec.vpc.cidr} is not vpcCidr ${cfg.vpcCidr}`);
    const dns = checkVpcDns(cfg, spec.vpc.enableDnsSupport, spec.vpc.enableDnsHostnames);
    if (dns) err(`VPC: ${dns}`);
    if (spec.dhcp.domainNameServers.join(",") !== cfg.resolvers.join(",")) err(`the DHCP options must name exactly the resolvers ${cfg.resolvers.join(", ")}`);
    if (spec.subnets.proxy.cidr !== cfg.proxySubnetCidr || spec.subnets.vms.cidr !== cfg.vmSubnetCidr || spec.subnets.relay.cidr !== cfg.relaySubnetCidr) err("the subnets' CIDRs are not the configured ones");
    for (const t of ["proxy", "vms", "relay"] as const) {
        const r = checkRoutes(t, spec.routeTables[t].routes, way);
        if (r) err(r);
    }
    const nacl = checkNacl(cfg, spec.nacl.ingress, spec.nacl.egress, spec.messenger, way);
    if (nacl) err(nacl);
    if ((spec.securityGroups.relay !== undefined) !== relayParts(cfg, way).old) err("the old relay's security group is there exactly while the old relay is");
    for (const sg of sgKeys(spec)) {
        const s = sgSpec(spec, sg);
        const want = [sgName(cfg, sg), SG_DESCRIPTIONS[sg]];
        if (s.name !== want[0] || s.description !== want[1]) err(`security group ${s.name}: the name and description are fixed (${want[0]}: ${want[1]})`);
        for (const [what, d] of [[`security group ${s.name}`, s.description], ...s.rules.map((rule) => [`rule ${ruleName(spec, sg, rule)}`, rule.description])]) {
            if (!EC2_DESCRIPTION.test(d)) err(`${what}: description ${JSON.stringify(d)} is not EC2's (at most 255 of a-z A-Z 0-9, space and ._-:/()#,@[]+=&;{}!$*)`);
        }
        for (const rule of s.rules) {
            const r = checkRule(cfg, sg, rule, spec.messenger, way);
            if (r) err(r);
        }
        const names = s.rules.map((rule) => ruleName(spec, sg, rule));
        if (new Set(names).size !== names.length) err(`security group ${s.name} lists a rule twice`);
    }
    // Every rule is one of the design's by now, so the number of different ones says that none is missing.
    for (const sg of sgKeys(spec)) {
        const s = sgSpec(spec, sg);
        const want = ruleCount(cfg, sg, spec.messenger, way);
        const distinct = s.rules.filter((r, i) => s.rules.findIndex((o) => sameRule(o, r)) === i).length;
        if (distinct !== want || s.rules.length !== want) err(`security group ${s.name} must have exactly ${want} distinct rules, got ${s.rules.length}`);
    }

    if (errors.length > 0) throw new Error(`egress spec (infra/egress-spec.ts, infra/egress-config.json) refused:\n  - ${errors.join("\n  - ")}`);
}

// ---- the proxy's SSM documents (S8 operators) ----

/** The three Command documents, by role: reload (apply the parameters), status (read-only), patch (security updates). */
export const DOCUMENT_ROLES = ["reload", "status", "patch"] as const;
export type DocumentRole = (typeof DOCUMENT_ROLES)[number];
/** Role → the document's canonical content, JSON.stringify(JSON.parse(file)): whitespace never matters. */
export type ProxyDocuments = Record<DocumentRole, string>;

/** Each document's name (egress-config.json): the Pulumi and the AWS name alike. */
export function documentNames(cfg: EgressConfig): Record<DocumentRole, string> {
    return { reload: cfg.reloadDocumentName, status: cfg.statusDocumentName, patch: cfg.patchDocumentName };
}

/**
 * Each step's execution timeout, the one the CLI waits out (bridge/egress/ops.rs RELOAD_EXEC_S, STATUS_EXEC_S,
 * PATCH_EXEC_S; the Rust test holds the files to those).
 */
export const DOCUMENT_TIMEOUTS: Readonly<Record<DocumentRole, string>> = { reload: "1500", status: "400", patch: "1800" };

/** A document's file as every refusal names it (relative to the repository). */
export function documentFile(role: DocumentRole): string {
    return `infra/proxy/documents/${role}.json`;
}

/** The documents of <dir> (default: this infra/'s proxy/documents), each in its canonical form; throws on a file that is not JSON. */
export function readProxyDocuments(dir = path.join(__dirname, "proxy", "documents")): ProxyDocuments {
    const out = {} as ProxyDocuments;
    for (const role of DOCUMENT_ROLES) {
        const file = path.join(dir, `${role}.json`);
        const text = fs.readFileSync(file, "utf-8");
        try {
            out[role] = JSON.stringify(JSON.parse(text));
        } catch (e) {
            throw new Error(`${file}: not JSON (${(e as Error).message})`);
        }
    }
    return out;
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const sameKeys = (o: Record<string, unknown>, want: readonly string[]) => JSON.stringify(Object.keys(o).sort()) === JSON.stringify([...want].sort());
/** A parameter value: a plain word, so nothing a shell would read reaches the script through {{ … }}. */
const PARAMETER_VALUE = /^[a-z][a-z-]{0,31}$/;
const PARAMETER_KEYS = ["type", "description", "allowedValues", "default"];
/** What SSM resolves in a Command document itself, on the instance: never in ours. */
const RESOLVED_REFERENCE = /^(ssm|ssm-secure|resolve)\s*:/i;

/** Every string in a JSON value. */
function strings(v: unknown): string[] {
    if (typeof v === "string") return [v];
    if (Array.isArray(v)) return v.flatMap(strings);
    if (isObject(v)) return Object.values(v).flatMap(strings);
    return [];
}

/**
 * What a proxy document may be, whatever its file says (the guard and check-plan hold each document's content to its
 * file; these predicates hold the file): schemaVersion "2.2"; exactly the keys schemaVersion, description and
 * mainSteps, and parameters on the reload document only; exactly one step, aws:runShellScript, named after the role,
 * whose inputs are exactly runCommand (a list of strings) and its fixed timeoutSeconds; every parameter a String with
 * a non-empty allowedValues of plain words, its default one of them, and no other key (no allowedPattern, StringList,
 * MapList or displayType); every {{ … }} a declared parameter, never an {{ssm:…}}, {{ssm-secure:…}} or {{resolve:…}}
 * reference. Empty when the document is allowed, else why not.
 */
export function checkProxyDocument(role: DocumentRole, text: string): string[] {
    const problems: string[] = [];
    const bad = (msg: string) => problems.push(msg);
    let doc: unknown;
    try {
        doc = JSON.parse(text);
    } catch (e) {
        return [`not JSON (${(e as Error).message})`];
    }
    if (!isObject(doc)) return ["not a JSON object"];
    const allowed = ["schemaVersion", "description", "mainSteps", ...(role === "reload" ? ["parameters"] : [])];
    const extra = Object.keys(doc).filter((k) => !allowed.includes(k));
    const missing = ["schemaVersion", "description", "mainSteps"].filter((k) => !(k in doc));
    if (extra.length > 0) bad(`key ${extra.join(", ")} outside ${allowed.join(", ")}${role === "reload" ? "" : " (only the reload document takes parameters)"}`);
    if (missing.length > 0) bad(`key ${missing.join(", ")} missing`);
    if (doc.schemaVersion !== "2.2") bad(`schemaVersion must be "2.2", got ${JSON.stringify(doc.schemaVersion)}`);
    if (typeof doc.description !== "string" || doc.description === "") bad("description must be a non-empty string");

    const steps = doc.mainSteps;
    if (!Array.isArray(steps) || steps.length !== 1) bad(`mainSteps must be exactly one step, got ${Array.isArray(steps) ? steps.length : JSON.stringify(steps)}`);
    else {
        const step = steps[0];
        if (!isObject(step) || !sameKeys(step, ["action", "name", "inputs"])) bad(`the step's keys must be exactly action, name, inputs, got ${isObject(step) ? Object.keys(step).join(", ") : JSON.stringify(step)}`);
        else {
            if (step.action !== "aws:runShellScript" || step.name !== role) bad(`the step must be aws:runShellScript named ${role}, got ${JSON.stringify(step.action)} named ${JSON.stringify(step.name)}`);
            const inputs = step.inputs;
            if (!isObject(inputs) || !sameKeys(inputs, ["runCommand", "timeoutSeconds"])) bad(`the step's inputs must be exactly runCommand and timeoutSeconds, got ${isObject(inputs) ? Object.keys(inputs).join(", ") : JSON.stringify(inputs)}`);
            else {
                if (inputs.timeoutSeconds !== DOCUMENT_TIMEOUTS[role]) bad(`timeoutSeconds must be "${DOCUMENT_TIMEOUTS[role]}" (what the CLI waits out), got ${JSON.stringify(inputs.timeoutSeconds)}`);
                const run = inputs.runCommand;
                if (!Array.isArray(run) || run.length === 0 || run.some((l) => typeof l !== "string")) bad("runCommand must be a non-empty list of strings");
            }
        }
    }

    const declared = new Set<string>();
    if (doc.parameters !== undefined) {
        if (!isObject(doc.parameters)) bad("parameters must be an object");
        else {
            for (const [p, def] of Object.entries(doc.parameters)) {
                declared.add(p);
                if (!isObject(def)) { bad(`parameter ${p} is not an object`); continue; }
                const other = Object.keys(def).filter((k) => !PARAMETER_KEYS.includes(k));
                if (other.length > 0) bad(`parameter ${p}: ${other.join(", ")} outside ${PARAMETER_KEYS.join(", ")}`);
                if (def.type !== "String") bad(`parameter ${p} must be of type String, got ${JSON.stringify(def.type)}`);
                const values = def.allowedValues;
                if (!Array.isArray(values) || values.length === 0) {
                    bad(`parameter ${p} has no allowedValues (a free-form parameter would run anything on the proxy)`);
                    continue;
                }
                const words = values.filter((v) => typeof v !== "string" || !PARAMETER_VALUE.test(v));
                if (words.length > 0) bad(`parameter ${p}: allowedValues ${JSON.stringify(words)} are not plain words (${PARAMETER_VALUE.source})`);
                if (def.default !== undefined && !values.includes(def.default)) bad(`parameter ${p}: default ${JSON.stringify(def.default)} is not one of its allowedValues`);
            }
        }
    }
    for (const s of strings(doc)) {
        for (const m of s.matchAll(/\{\{([^{}]*)\}\}/g)) {
            const inner = m[1].trim();
            if (RESOLVED_REFERENCE.test(inner)) bad(`${m[0]} is a reference SSM resolves on the instance (ssm:, ssm-secure: and resolve: are refused)`);
            else if (!declared.has(inner)) bad(`${m[0]} names no declared parameter`);
        }
        const rest = s.replace(/\{\{([^{}]*)\}\}/g, "");
        if (rest.includes("{{") || rest.includes("}}")) bad(`an unbalanced {{ or }} in ${JSON.stringify(s).slice(0, 80)}`);
    }
    return problems;
}

/**
 * Throws, naming every violation of every document, before any resource is registered (index.ts, through its
 * scratch:assert-documents marker, which `make preview-scratch NEGATIVE=document-widen` disables in a scratch copy).
 */
export function assertProxyDocuments(documents: ProxyDocuments): void {
    const errors = DOCUMENT_ROLES.flatMap((role) => checkProxyDocument(role, documents[role]).map((p) => `${documentFile(role)}: ${p}`));
    if (errors.length > 0) throw new Error(`egress spec (infra/egress-spec.ts, infra/proxy/documents) refused:\n  - ${errors.join("\n  - ")}`);
}

// ---- the inventory: every resource the stack may hold ----

/** Pulumi type → the Pulumi names of its resources (empty: the type is absent). */
export type Inventory = Map<string, string[]>;

/** The image side's names the inventory needs (infra/image-config.json). */
export interface ImageNames {
    imageName: string;
    logGroup: string;
}

/** The names of the two explicit providers (index.ts; default providers are disabled by the stack config). */
export const PROVIDERS = { aws: `aws-${REGION}`, awsNative: `aws-native-${REGION}` } as const;
/** The inputs those providers may carry (their SDK defaults and the env-derived profile): no endpoints, no assumed role, no proxy. */
export const PROVIDER_INPUTS = ["region", "version", "skipCredentialsValidation", "skipRegionValidation", "skipMetadataApiCheck", "skipGetEc2Platforms", "profile",
    "sharedCredentialsFile", "sharedCredentialsFiles", "sharedConfigFiles"];

/**
 * What Pulumi itself refuses to replace or delete (its option `protect`), as `<type>::<name>`: the network and the subnet of the
 * MicroVMs, their connector, and every store. The guard and check-plan want the option on exactly these: anywhere else it would
 * keep a part that has to go with its setting, such as the old relay's. `make destroy` lifts it first.
 */
export function protectedResources(cfg: EgressConfig): ReadonlySet<string> {
    return new Set([
        `aws:ec2/vpc:Vpc::${NET.vpc}`, `aws:ec2/subnet:Subnet::${NET.vms}`, `aws-native:lambda:NetworkConnector::${cfg.connectorName}`, `aws:dynamodb/table:Table::${MESSENGER_RESOURCE}`,
        ...[BUCKET_PREFIX, TRANSCRIPTS_RESOURCE, MESSENGER_RESOURCE].map((name) => `aws:s3/bucket:Bucket::${name}`),
    ]);
}

/**
 * Every resource of the stack, by type and Pulumi name: S3's (index.ts, image.ts, iam.ts, budget.ts), the egress
 * side's for the configured mode, and S8 operators' (iam.ts: the users ai-env-deployer and ai-env-ops, the policies
 * ai-env-deployer and ai-env-ops, the six user policy attachments; egress.ts: the proxy's three SSM documents). The
 * guard refuses any resource outside it (CloudFormation stacks, Cloud Control and other generic resources, SSM
 * associations, extra providers, components, and every IAM kind the operator identities must never have: an access
 * key, a login profile, a group or group membership, a PolicyAttachment or UserPolicyAttachmentsExclusive, an
 * attachment not in USER_POLICY_ATTACHMENTS); check-plan.ts counts the planned resources against it exactly, by its own
 * numbers (stackTotal). A resource added to the program must be added here, or the preview
 * fails. microvm61b: with `workers` (the stack's, workers-spec.ts; none by default), their IAM Roles Anywhere
 * trust anchor and profile ai-env-workers and each worker's role and inline policy ai-env-worker-<id> (workers.ts): 2
 * more, and 2 per worker (workerResourceCount); without workers, none, and the counts above. With `messenger`
 * (messenger-spec.ts), MESSENGER_RESOURCES more: the rules for its port, its table, its bucket with the
 * six settings the transcripts bucket has, its log group, its role and inline policy, and the DynamoDB gateway endpoint
 * (messenger.ts, egress.ts). `way` (entrances.ts): which of the two relays there are, and the bastion.
 */
export function stackInventory(cfg: EgressConfig, image: ImageNames, workers: Pick<WorkersSpec, "workers"> = { workers: [] }, messenger = false, way: RelayWay = FINISHED): Inventory {
    const firewall = cfg.dnsMode === "firewall";
    const queryLog = firewall && cfg.enableDnsQueryLog;
    const spec = egressSpec(cfg, messenger, way);
    const { old, server } = spec.parts;
    const oldRelay = (...names: string[]) => (old ? names : []);
    const privateRelay = (...names: string[]) => (server ? names : []);
    const messengers = messenger ? [MESSENGER_RESOURCE] : [];
    const messengerRoles = messenger ? [MESSENGER_ROLE_NAME] : [];
    // S9 (plans/s9-contracts.md §7.1): the transcripts bucket and its settings, each a resource of its own (non-V2 types); the messenger's has the same.
    const versionedBuckets = [TRANSCRIPTS_RESOURCE, ...messengers];
    const rules = (dir: "ingress" | "egress") => sgKeys(spec).flatMap((sg) => sgSpec(spec, sg).rules.filter((r) => r.direction === dir).map((r) => ruleName(spec, sg, r)));
    const workerRoles = workers.workers.map((w) => workerRoleName(w.id));
    const anyWorker = workerRoles.length > 0 ? [WORKERS_RESOURCE] : [];
    const entries: [string, string[]][] = [
        ["pulumi:providers:aws", [PROVIDERS.aws]],
        ["pulumi:providers:aws-native", [PROVIDERS.awsNative]],
        // S3 (plans/s3-plan.md §8, §9).
        ["aws:s3/bucket:Bucket", [BUCKET_PREFIX, ...versionedBuckets]],
        ["aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", [BUCKET_PREFIX, ...versionedBuckets]],
        ["aws:s3/bucketVersioning:BucketVersioning", versionedBuckets],
        ["aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration", versionedBuckets],
        ["aws:s3/bucketOwnershipControls:BucketOwnershipControls", versionedBuckets],
        ["aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration", versionedBuckets],
        ["aws:s3/bucketPolicy:BucketPolicy", versionedBuckets],
        ["aws:dynamodb/table:Table", messengers],
        // S13: each relay's binary and (LD-R56) boot script beside the image zip; the log group, role and inline policy that both have (relay.ts).
        ["aws:s3/bucketObjectv2:BucketObjectv2", ["image-zip", ...oldRelay(NET.relayArtifact, NET.relayBoot), ...privateRelay(NET.privateRelayBinary, NET.privateRelayBoot)]],
        ["aws:cloudwatch/logGroup:LogGroup", ["image-log-group", NET.logGroup, ...(queryLog ? [NET.dnsLogGroup] : []), NET.relayLogGroup, ...(messenger ? [NET.messengerLogGroup] : [])]],
        ["aws:iam/role:Role", [BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, cfg.proxyRoleName, cfg.operatorRoleName, RELAY_ROLE_NAME, ...messengerRoles, ...workerRoles]],
        // The operator role's is its Deny (policies.ts operatorRolePolicy): an inline policy on the role itself is
        // refused by the guard and the plan check.
        ["aws:iam/rolePolicy:RolePolicy", [BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, cfg.proxyRoleName, cfg.operatorRoleName, RELAY_ROLE_NAME, ...messengerRoles, ...workerRoles]],
        // microvm61b: the workers' IAM Roles Anywhere trust anchor (the relay CA) and profile, with workers only.
        ["aws:rolesanywhere/trustAnchor:TrustAnchor", anyWorker],
        ["aws:rolesanywhere/profile:Profile", anyWorker],
        // S8 operators: ai-env-runtime (S3), ai-env-ops and ai-env-deployer; MacRuntimePolicy stays the only inline
        // user policy (on ai-env-runtime); the five managed policies are attached as USER_POLICY_ATTACHMENTS says.
        ["aws:iam/user:User", [...STACK_USERS]],
        ["aws:iam/userPolicy:UserPolicy", [RUNTIME_POLICY_NAME]],
        ["aws:iam/policy:Policy", [...STACK_POLICIES]],
        ["aws:iam/userPolicyAttachment:UserPolicyAttachment", USER_POLICY_ATTACHMENTS.map(([u, p]) => attachmentName(u, p))],
        ["aws-native:lambda:MicrovmImage", [image.imageName]],
        ["aws:budgets/budget:Budget", [BUDGET_NAME]],
        // S5 egress.
        ["aws:ec2/vpc:Vpc", [NET.vpc]],
        ["aws:ec2/vpcDhcpOptions:VpcDhcpOptions", [NET.dhcp]],
        ["aws:ec2/vpcDhcpOptionsAssociation:VpcDhcpOptionsAssociation", [NET.dhcp]],
        ["aws:ec2/internetGateway:InternetGateway", [NET.igw]],
        ["aws:ec2/subnet:Subnet", [NET.proxy, NET.vms, NET.relay]],
        ["aws:ec2/routeTable:RouteTable", [NET.proxy, NET.vms, NET.relay]],
        ["aws:ec2/routeTableAssociation:RouteTableAssociation", [NET.proxy, NET.vms, NET.relay]],
        // The private relay's way out, and our side of the connection with the bastion's network.
        ["aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway", [NET.eigw]],
        ["aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter", way.bastion === undefined ? [] : [NET.bastion]],
        // S9: the S3 gateway endpoint on the route tables of the proxy and the relay; the messenger's, for DynamoDB, on the relay's.
        ["aws:ec2/vpcEndpoint:VpcEndpoint", [NET.s3Endpoint, ...messengers]],
        ["aws:ec2/networkAcl:NetworkAcl", [NET.vms]],
        ["aws:ec2/networkAclAssociation:NetworkAclAssociation", [NET.vms]],
        ["aws:ec2/defaultSecurityGroup:DefaultSecurityGroup", [NET.defaultSecurityGroup]],
        ["aws:ec2/securityGroup:SecurityGroup", sgKeys(spec).map((k) => sgSpec(spec, k).name)],
        ["aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", rules("ingress")],
        ["aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", rules("egress")],
        ["aws:iam/rolePolicyAttachment:RolePolicyAttachment", [`${cfg.proxyRoleName}-ssm`, cfg.operatorRoleName, `${RELAY_ROLE_NAME}-ssm`]],
        ["aws:iam/instanceProfile:InstanceProfile", [cfg.proxyInstanceProfileName, RELAY_INSTANCE_PROFILE_NAME]],
        ["aws:ec2/instance:Instance", [NET.instance, ...oldRelay(NET.relayInstance), ...privateRelay(NET.privateRelay)]],
        // S13: the old relay's Elastic IP and its association (one name). The private relay has no public address.
        ["aws:ec2/eip:Eip", oldRelay(NET.relayEip)],
        ["aws:ec2/eipAssociation:EipAssociation", oldRelay(NET.relayEip)],
        // S13: the parameters that name each relay's binary (the others are ai-env relay's, never Pulumi's: LD-I5).
        ["aws:ssm/parameter:Parameter", [...PROXY_PARAMETERS.map((p) => `ai-env-proxy-${p}`), ...oldRelay(NET.relayArtifactParameter), ...privateRelay(NET.relayBinaryParameter)]],
        // S8 operators: the proxy's documents, the only ones ai-env-ops may send.
        ["aws:ssm/document:Document", DOCUMENT_ROLES.map((r) => documentNames(cfg)[r])],
        ["aws-native:lambda:NetworkConnector", [cfg.connectorName]],
        ["aws:route53/resolverFirewallDomainList:ResolverFirewallDomainList", firewall ? [NET.firewall] : []],
        ["aws:route53/resolverFirewallRuleGroup:ResolverFirewallRuleGroup", firewall ? [NET.firewall] : []],
        ["aws:route53/resolverFirewallRule:ResolverFirewallRule", firewall ? [NET.firewall] : []],
        ["aws:route53/resolverFirewallRuleGroupAssociation:ResolverFirewallRuleGroupAssociation", firewall ? [NET.firewall] : []],
        ["aws:route53/resolverFirewallConfig:ResolverFirewallConfig", firewall ? [NET.vpc] : []],
        ["aws:route53/resolverQueryLogConfig:ResolverQueryLogConfig", queryLog ? [NET.queryLog] : []],
        ["aws:route53/resolverQueryLogConfigAssociation:ResolverQueryLogConfigAssociation", queryLog ? [NET.queryLog] : []],
    ];
    return new Map(entries.filter(([, names]) => names.length > 0));
}

/**
 * How many resources the stack has, the stack itself included, but for its workers (workerResourceCount): written down here,
 * so that check-plan notices a resource that joined the inventory by mistake. A finished stack without a bastion in dnsMode
 * none has 98: 75 without any relay and 23 for the private relay (its network 4, its group with 8 rules 9; its instance, two
 * objects, parameter and the VMs' rule to it 5; role, inline policy, SSM attachment, profile and log group 5). The old relay
 * adds 15 (instance, address, association, two objects, parameter, group with 7 rules, the VMs' rule to it), but until
 * relay.entrances both the private relay's server is missing (5), and from private on the old one's rule for port 443.
 */
export function stackTotal(cfg: EgressConfig, messenger: boolean, way: RelayWay): number {
    const parts = relayParts(cfg, way);
    const base = cfg.dnsMode === "firewall" ? (cfg.enableDnsQueryLog ? 83 : 80) : 75;
    const old = parts.old ? 14 + (parts.oldDoor ? 1 : 0) : 0;
    // The accepter and the rule for 443 from the bastion; the messenger's port from the bastion.
    const bastion = way.bastion === undefined ? 0 : 2 + (messenger ? 1 : 0);
    return base + 23 - (parts.server ? 0 : 5) + old + bastion + (messenger ? 14 : 0);
}

/** Is `name` one of `type`'s resources in the inventory (never a prototype key: the inventory is a Map of arrays)? */
export function inInventory(inventory: Inventory, type: string, name: string): boolean {
    return (inventory.get(type) ?? []).includes(name);
}

// ---- templates (S13: moved here from egress.ts, LD-I14) ----

/**
 * `<dir>/<file>` with its `@TOKEN@` placeholders replaced in one pass: a value is never scanned again (the proxy's
 * embedded reload script carries @DIR@). `values` must name exactly `tokens`, the file must carry every one of them (a
 * missing one means a config value never reaches the instance), and no `@[A-Z_]+@` may be left after rendering but a
 * `keep` one (written `@NAME@`), filled at run time.
 */
export function renderTemplate(dir: string, file: string, tokens: readonly string[], values: Record<string, string>, keep: readonly string[] = []): string {
    const text = fs.readFileSync(path.join(dir, file), "utf-8");
    if (Object.keys(values).sort().join() !== tokens.slice().sort().join()) throw new Error(`egress: render ${file}: values for ${Object.keys(values).join(", ")}, expected ${tokens.join(", ")}`);
    const missing = tokens.filter((t) => !text.includes(`@${t}@`));
    if (missing.length > 0) throw new Error(`${path.join(dir, file)}: the placeholder(s) ${missing.map((t) => `@${t}@`).join(" ")} are missing (contract 3)`);
    const out = text.replace(/@([A-Z_]+)@/g, (m, k: string) => (Object.prototype.hasOwnProperty.call(values, k) ? values[k] : m));
    const left = [...new Set(out.match(/@[A-Z_]+@/g) ?? [])].filter((t) => !keep.includes(t));
    if (left.length > 0) {
        // The S5 text for the proxy's @DIR@ (its reload script fills it); nothing else is ever filled later.
        const filled = keep.length > 0 ? `only ${keep.join(" ")} is filled on the proxy` : "none is filled later";
        throw new Error(`${path.join(dir, file)}: unknown placeholder(s) ${left.join(" ")} left after rendering (${filled})`);
    }
    return out;
}

/** A file embedded in a heredoc: its own final newline is the heredoc's, so the installed copy is byte for byte the file. */
export function embedded(text: string): string {
    return text.endsWith("\n") ? text.slice(0, -1) : text;
}

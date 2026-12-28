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
// S13 (plans/s13-contracts.md §I-infra.4.1): the relay, a third security group (SG_KEYS: TCP 443 in from anywhere for the
// workers, TCP relayPort in from the VM group, HTTPS and DNS out), the VM group's second egress rule (TCP relayPort to
// relayIp/32) and the VM subnet's second NACL entry in each direction (RELAY_NACL_RULE_NO), compared as a set; the
// inventory gains the relay's nineteen resources (relay.ts; LD-R56 adds the twentieth, its boot object); and the template
// renderer moves here from egress.ts (renderTemplate, embedded: LD-I14), so relay-spec.ts, which renders the relay's
// boot, stays Pulumi-free.
//
// microvm61b: the inventory takes the workers of the stack's WORKERS (workers-spec.ts): their trust anchor, their
// profile, and each worker's role and inline policy; and neither parameter prefix may reach the workers' configs.
//
// The messenger (messenger-spec.ts): with MESSENGER=on the relay's group has one rule more, TCP 8443 in from anywhere, and
// the inventory the messenger's table, bucket, log group, role and endpoint. Nothing changes for the VMs: their group
// still allows two rules out, their subnet's NACL two, and their route table has no route.
//
// IPv6: only the relay has it, and only inward. ANYWHERE6 is a route of the proxy subnet's table and the peer of the
// relay's public ports; checkRule, checkRoutes and checkNacl refuse any IPv6 anywhere else, the VMs' three layers first.
import * as fs from "fs";
import * as path from "path";
import {
    BUCKET_PREFIX, BUDGET_NAME, BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, EgressNames, MESSENGER_RESOURCE, MESSENGER_ROLE_NAME, PROXY_PARAMETERS, REGION, RELAY_INSTANCE_PROFILE_NAME,
    RELAY_ROLE_NAME, RUNTIME_POLICY_NAME, STACK_POLICIES, STACK_USERS, TRANSCRIPTS_RESOURCE, USER_POLICY_ATTACHMENTS, WORKERS_RESOURCE, WORKER_PARAMETER_PREFIX, attachmentName,
    dnsQueryLogGroupName, transcriptsBucketHost, workerRoleName,
} from "./policies";
// A type alone: workers-spec.ts imports this module's cidr() at run time.
import type { WorkersSpec } from "./workers-spec";

export const DNS_MODES = ["none", "firewall"] as const;
export type DnsMode = (typeof DNS_MODES)[number];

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
    /** S13: the relay's fixed private address, in the proxy subnet (it shares the proxy's route and the S3 endpoint). */
    relayIp: string;
    /** S13: the relay's private port, the VMs' second and last way out. */
    relayPort: number;
    relayInstanceType: string;
    relaySecurityGroupName: string;
    /** S13: the relay's SSM parameters `<prefix>/<name>` for each of policies.ts RELAY_PARAMETERS. */
    relayParameterPrefix: string;
    relayLogGroup: string;
    relayLogRetentionDays: number;
}

const STRING_KEYS = ["vpcCidr", "proxySubnetCidr", "vmSubnetCidr", "azId", "proxyIp", "instanceType", "dnsMode", "logGroup", "parameterPrefix",
    "connectorName", "proxyRoleName", "operatorRoleName", "proxyInstanceProfileName", "vmSecurityGroupName", "proxySecurityGroupName",
    "reloadDocumentName", "statusDocumentName", "patchDocumentName", "relayIp", "relayInstanceType", "relaySecurityGroupName", "relayParameterPrefix",
    "relayLogGroup"] as const;
const NUMBER_KEYS = ["proxyPort", "logRetentionDays", "relayPort", "relayLogRetentionDays"] as const;
const KEYS: readonly string[] = [...STRING_KEYS, ...NUMBER_KEYS, "resolvers", "enableDnsQueryLog"];

/** infra/egress-config.json, typed field by field (values are judged by assertEgressSpec). An unknown key is a typo. */
export function loadEgressConfig(file = path.join(__dirname, "egress-config.json")): EgressConfig {
    const raw = JSON.parse(fs.readFileSync(file, "utf-8"));
    const fail = (what: string): never => { throw new Error(`${file}: ${what}`); };
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail("not a JSON object");
    for (const k of Object.keys(raw)) if (!KEYS.includes(k)) fail(`unknown key ${k}`);
    for (const k of STRING_KEYS) if (typeof raw[k] !== "string" || raw[k].length === 0) fail(`${k} must be a non-empty string`);
    for (const k of NUMBER_KEYS) if (!Number.isInteger(raw[k])) fail(`${k} must be an integer`);
    if (!Array.isArray(raw.resolvers) || raw.resolvers.some((r: unknown) => typeof r !== "string")) fail("resolvers must be a list of strings");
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

// ---- the spec ----

export type SgKey = "vm" | "proxy" | "relay";
/** The security groups in the order every loop takes them. */
export const SG_KEYS = ["vm", "proxy", "relay"] as const;
export type Peer = { sg: SgKey } | { cidr: string };

export interface RuleSpec {
    direction: "ingress" | "egress";
    protocol: "tcp" | "udp";
    port: number;
    peer: Peer;
    description: string;
}

/**
 * The CIDR of a route (cidrBlock, ipv6CidrBlock) or of a rule (cidrIpv4, cidrIpv6) from its two inputs, one per family:
 * exactly one is set, and the IPv6 one is ANYWHERE6, the only IPv6 network of the stack. Undefined when it is not so.
 */
export function cidrOf(v4: unknown, v6: unknown): string | undefined {
    const isSet = (v: unknown) => v !== undefined && v !== null && v !== "";
    if (isSet(v4) === isSet(v6)) return undefined;
    if (isSet(v6)) return v6 === ANYWHERE6 ? ANYWHERE6 : undefined;
    return v4 === ANYWHERE6 ? undefined : String(v4);
}

export interface SgSpec {
    /** The AWS name, also the Pulumi name (fixed: a new name or description replaces the SG under the connector's ENIs). */
    name: string;
    description: string;
    rules: RuleSpec[];
}

export interface RouteSpec {
    cidr: string;
    target: "igw";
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
    cidr: string;
    fromPort: number;
    toPort: number;
}

export interface EgressSpec {
    cfg: EgressConfig;
    vpc: { name: string; cidr: string; enableDnsSupport: boolean; enableDnsHostnames: boolean };
    dhcp: { name: string; domainNameServers: string[] };
    igw: { name: string };
    subnets: { proxy: { name: string; cidr: string }; vms: { name: string; cidr: string } };
    routeTables: { proxy: RouteTableSpec; vms: RouteTableSpec };
    /** The VM subnet's own network ACL: a second layer under the VM security group (defence in depth). */
    nacl: { name: string; ingress: NaclRuleSpec[]; egress: NaclRuleSpec[] };
    defaultSecurityGroup: { name: string };
    securityGroups: { vm: SgSpec; proxy: SgSpec; relay: SgSpec };
    /** The stack has the messenger (messenger-spec.ts). */
    messenger: boolean;
}

/** Pulumi names of the network resources (the transform identifies resources by them). */
export const NET = {
    vpc: "ai-env-egress",
    dhcp: "ai-env-egress",
    igw: "ai-env-egress",
    proxy: "ai-env-egress-proxy",
    vms: "ai-env-egress-vms",
    defaultSecurityGroup: "ai-env-egress-default",
    instance: "ai-env-egress-proxy",
    firewall: "ai-env-egress-block-all",
    queryLog: "ai-env-egress-dns",
    /** S9: the S3 gateway endpoint, on the proxy's route table only. */
    s3Endpoint: "ai-env-s3",
    /** Pulumi names outside the network (the inventory pins them too). */
    logGroup: "egress-log-group",
    dnsLogGroup: "egress-dns-log-group",
    /** S13: the relay (relay.ts): its instance, its Elastic IP and the association (one name), log group, boot object (LD-R56), artifact object and parameter. */
    relayInstance: "ai-env-relay",
    relayEip: "ai-env-relay",
    relayLogGroup: "relay-log-group",
    relayBoot: "relay-boot",
    relayArtifact: "relay-artifact",
    relayArtifactParameter: "ai-env-relay-artifact",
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
/**
 * EC2's character set for a security group's description and a rule's (CreateSecurityGroup, AuthorizeSecurityGroup*):
 * at most 255 of a-z A-Z 0-9, space and ._-:/()#,@[]+=&;{}!$*. Nothing but the API held it before S13 part B, whose
 * deploy it stopped mid-way (an apostrophe in "the relay's").
 */
export const EC2_DESCRIPTION = /^[A-Za-z0-9 ._:\/()#,@\[\]+=&;{}!$*-]{0,255}$/;
export const ANYWHERE = "0.0.0.0/0";
/** Anywhere over IPv6: who may reach the relay's public ports, and the proxy subnet's second route. No rule out has it. */
export const ANYWHERE6 = "::/0";
export const HTTPS = 443;
export const DNS = 53;
/** The messenger's port on the relay, open to agents anywhere (they show a token, not a certificate). */
export const MESSENGER_PORT = 8443;
/** Never open, anywhere: the proxy and the relay are reached through SSM only. */
export const SSH = 22;
/** The VM subnet's NACL: the one rule number of each direction, and the client ports the proxy answers to. */
export const NACL_RULE_NO = 100;
/** The VM subnet's NACL: the relay's rule number in each direction (the proxy's stays NACL_RULE_NO, 100). */
export const RELAY_NACL_RULE_NO = 110;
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

/** S13: the relay's address as the one CIDR of it the VM subnet may reach (its private port only). */
export function relayCidr(cfg: EgressConfig): string {
    return `${cfg.relayIp}/32`;
}

/**
 * The spec of the egress network, from the config alone. The scratch:* markers are edited by
 * `make preview-scratch NEGATIVE=vm-sg-open|private-route|dns-support-on-in-none-mode|nacl-open|vm-sg-ipv6|vm-route-ipv6|
 * relay-sg-open|vm-relay-wide|relay-nacl-wide` in a scratch copy.
 */
export function egressSpec(cfg: EgressConfig, messenger = false): EgressSpec {
    const dnsRules: RuleSpec[] = cfg.resolvers.flatMap((r) => (["udp", "tcp"] as const).map((protocol) => (
        { direction: "egress" as const, protocol, port: DNS, peer: { cidr: `${r}/32` }, description: `DNS to resolver ${r}` })));
    return {
        cfg,
        vpc: { name: NET.vpc, cidr: cfg.vpcCidr, enableDnsSupport: cfg.dnsMode === "firewall", enableDnsHostnames: false }, // scratch:vpc
        dhcp: { name: NET.dhcp, domainNameServers: [...cfg.resolvers] },
        igw: { name: NET.igw },
        subnets: { proxy: { name: NET.proxy, cidr: cfg.proxySubnetCidr }, vms: { name: NET.vms, cidr: cfg.vmSubnetCidr } },
        routeTables: {
            proxy: { name: NET.proxy, routes: [{ cidr: ANYWHERE, target: "igw" }, { cidr: ANYWHERE6, target: "igw" }] },
            vms: { name: NET.vms, routes: [] }, // scratch:vms-routes
        },
        nacl: {
            name: NET.vms,
            ingress: [
                { ruleNo: NACL_RULE_NO, protocol: "tcp", action: "allow", cidr: proxyCidr(cfg), fromPort: EPHEMERAL_FROM, toPort: EPHEMERAL_TO },
                // S13: the relay's answers.
                { ruleNo: RELAY_NACL_RULE_NO, protocol: "tcp", action: "allow", cidr: relayCidr(cfg), fromPort: EPHEMERAL_FROM, toPort: EPHEMERAL_TO },
            ],
            egress: [
                { ruleNo: NACL_RULE_NO, protocol: "tcp", action: "allow", cidr: proxyCidr(cfg), fromPort: cfg.proxyPort, toPort: cfg.proxyPort },
                { ruleNo: RELAY_NACL_RULE_NO, protocol: "tcp", action: "allow", cidr: relayCidr(cfg), fromPort: cfg.relayPort, toPort: cfg.relayPort },
            ], // scratch:nacl-egress
        },
        defaultSecurityGroup: { name: NET.defaultSecurityGroup },
        messenger,
        securityGroups: {
            vm: {
                name: cfg.vmSecurityGroupName, description: VM_SG_DESCRIPTION, rules: [
                    // The proxy's address, not its security group: any interface holding the proxy SG would otherwise be a second proxy.
                    { direction: "egress", protocol: "tcp", port: cfg.proxyPort, peer: { cidr: proxyCidr(cfg) }, description: "to the egress proxy only" },
                    // S13: the relay's address and private port, never its internet face.
                    { direction: "egress", protocol: "tcp", port: cfg.relayPort, peer: { cidr: relayCidr(cfg) }, description: "to the relay private port" }, // scratch:vm-relay-rule
                ], // scratch:vm-rules
            },
            proxy: {
                name: cfg.proxySecurityGroupName, description: PROXY_SG_DESCRIPTION, rules: [
                    { direction: "ingress", protocol: "tcp", port: cfg.proxyPort, peer: { sg: "vm" }, description: "from the MicroVM egress ENIs" },
                    { direction: "egress", protocol: "tcp", port: HTTPS, peer: { cidr: ANYWHERE }, description: "CONNECT targets, SSM, CloudWatch, dnf" },
                    ...dnsRules,
                ],
            },
            // S13: the relay. Its internet face is 443 (the workers dial in); its private face the relay port, from the VMs.
            relay: {
                name: cfg.relaySecurityGroupName, description: RELAY_SG_DESCRIPTION, rules: [
                    { direction: "ingress", protocol: "tcp", port: HTTPS, peer: { cidr: ANYWHERE }, description: "worker tunnels (the relay internet face)" },
                    { direction: "ingress", protocol: "tcp", port: cfg.relayPort, peer: { sg: "vm" }, description: "from the MicroVM egress ENIs (the relay private face)" },
                    { direction: "egress", protocol: "tcp", port: HTTPS, peer: { cidr: ANYWHERE }, description: "SSM, CloudWatch Logs, S3 through the gateway endpoint" },
                    ...dnsRules,
                    { direction: "ingress", protocol: "tcp", port: HTTPS, peer: { cidr: ANYWHERE6 }, description: "worker tunnels over IPv6 (the relay internet face)" },
                    ...(messenger ? [
                        { direction: "ingress" as const, protocol: "tcp" as const, port: MESSENGER_PORT, peer: { cidr: ANYWHERE }, description: "agents (the relay messenger)" },
                        { direction: "ingress" as const, protocol: "tcp" as const, port: MESSENGER_PORT, peer: { cidr: ANYWHERE6 }, description: "agents over IPv6 (the relay messenger)" },
                    ] : []),
                ], // scratch:relay-rules
            },
        },
    };
}

/** The Pulumi name of a rule: `<sg name>-<to|from>-<peer>-<protocol>-<port>` (a CIDR's `/` becomes `-`; `::` separates the parts of a URN, so ANYWHERE6 is `ipv6-any`). */
export function ruleName(spec: EgressSpec, sg: SgKey, rule: RuleSpec): string {
    const peer = "sg" in rule.peer ? spec.securityGroups[rule.peer.sg].name : rule.peer.cidr === ANYWHERE6 ? "ipv6-any" : rule.peer.cidr.replace("/", "-");
    return `${spec.securityGroups[sg].name}-${rule.direction === "ingress" ? "from" : "to"}-${peer}-${rule.protocol}-${rule.port}`;
}

/** Which security group a rule's Pulumi name belongs to (undefined: not named like a rule of the spec). */
export function ruleOwner(spec: EgressSpec, name: string): SgKey | undefined {
    // assertEgressSpec refuses two names where one prefixes the other, so at most one matches.
    return SG_KEYS.find((k) => name.startsWith(`${spec.securityGroups[k].name}-`));
}

function sameRule(a: RuleSpec, b: RuleSpec): boolean {
    const peer = (p: Peer) => ("sg" in p ? `sg:${p.sg}` : `cidr:${p.cidr}`);
    return a.direction === b.direction && a.protocol === b.protocol && a.port === b.port && peer(a.peer) === peer(b.peer);
}

/** A security group's name in the config, by its key. */
function sgName(cfg: EgressConfig, sg: SgKey): string {
    return sg === "vm" ? cfg.vmSecurityGroupName : sg === "proxy" ? cfg.proxySecurityGroupName : cfg.relaySecurityGroupName;
}

/**
 * One rule against the design, wherever it comes from (the spec, a rule resource seen by the transform, a planned rule):
 *   vm SG:    egress TCP <proxyPort> → <proxyIp>/32 and (S13) TCP <relayPort> → <relayIp>/32, nothing else;
 *   proxy SG: ingress TCP <proxyPort> ← the vm SG; egress TCP 443 → 0.0.0.0/0; egress UDP/TCP 53 → <resolver>/32;
 *   relay SG (S13): ingress TCP 443 ← 0.0.0.0/0 and ::/0 (the workers) and TCP <relayPort> ← the vm SG; egress TCP 443 →
 *             0.0.0.0/0; egress UDP/TCP 53 → <resolver>/32; with the messenger also ingress TCP 8443 ← 0.0.0.0/0 and ::/0.
 * Never port 22, never protocol -1, no IPv6 but ::/0 into the relay's public ports. Undefined when the rule is allowed,
 * else why not.
 */
export function checkRule(cfg: EgressConfig, sg: SgKey, rule: RuleSpec, messenger = false): string | undefined {
    const what = `${sgName(cfg, sg)} ${rule.direction} ${rule.protocol} ${rule.port} ${"sg" in rule.peer ? `sg:${rule.peer.sg}` : rule.peer.cidr}`;
    if (rule.protocol !== "tcp" && rule.protocol !== "udp") return `${what}: only tcp or udp (never all protocols)`;
    if (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535) return `${what}: not a port`;
    if (rule.port === SSH) return `${what}: no port 22 (the proxy and the relay are reached through SSM only)`;
    if ("cidr" in rule.peer && rule.peer.cidr !== ANYWHERE6 && cidr(rule.peer.cidr) === undefined) return `${what}: not an IPv4 CIDR`;
    const one = (direction: RuleSpec["direction"], protocol: RuleSpec["protocol"], port: number, peer: Peer): RuleSpec => ({ direction, protocol, port, peer, description: "" });
    const dns = cfg.resolvers.flatMap((r) => (["udp", "tcp"] as const).map((protocol) => one("egress", protocol, DNS, { cidr: `${r}/32` })));
    const allowed: RuleSpec[] = sg === "vm"
        ? [one("egress", "tcp", cfg.proxyPort, { cidr: proxyCidr(cfg) }), one("egress", "tcp", cfg.relayPort, { cidr: relayCidr(cfg) })]
        : sg === "proxy"
            ? [one("ingress", "tcp", cfg.proxyPort, { sg: "vm" }), one("egress", "tcp", HTTPS, { cidr: ANYWHERE }), ...dns]
            : [one("ingress", "tcp", cfg.relayPort, { sg: "vm" }), one("egress", "tcp", HTTPS, { cidr: ANYWHERE }), ...dns,
                ...[HTTPS, ...(messenger ? [MESSENGER_PORT] : [])].flatMap((port) => [ANYWHERE, ANYWHERE6].map((from) => one("ingress", "tcp", port, { cidr: from })))];
    if (allowed.some((a) => sameRule(a, rule))) return undefined;
    if (sg === "vm") return `${what}: the VM security group allows exactly two rules, egress TCP ${cfg.proxyPort} to ${proxyCidr(cfg)} and TCP ${cfg.relayPort} to ${relayCidr(cfg)}`;
    if (sg === "proxy") return `${what}: the proxy security group allows only TCP ${cfg.proxyPort} from the VM security group, TCP 443 to ${ANYWHERE} and UDP/TCP 53 to the resolvers /32`;
    return `${what}: the relay security group allows only TCP 443 from ${ANYWHERE} and ${ANYWHERE6}, ${messenger ? `TCP ${MESSENGER_PORT} from ${ANYWHERE} and ${ANYWHERE6}, ` : ""}TCP ${cfg.relayPort} from the VM security group, TCP 443 to ${ANYWHERE} and UDP/TCP 53 to the resolvers /32`;
}

/** A route table's routes: the VM table has none; the proxy table has exactly 0.0.0.0/0 and ::/0 → the IGW. */
export function checkRoutes(table: "proxy" | "vms", routes: RouteSpec[]): string | undefined {
    if (table === "vms") return routes.length === 0 ? undefined : `the VM route table must have no route (only the implicit local one), got ${routes.map((r) => `${r.cidr} -> ${r.target}`).join(", ")}`;
    return routes.length === 2 && [ANYWHERE, ANYWHERE6].every((c) => routes.some((r) => r.cidr === c && r.target === "igw"))
        ? undefined : `the proxy route table must have exactly two routes, ${ANYWHERE} and ${ANYWHERE6} -> the internet gateway`;
}

/**
 * The VM subnet's NACL against the design: egress exactly TCP <proxyPort> to <proxyIp>/32 (rule 100) and (S13) TCP
 * <relayPort> to <relayIp>/32 (rule 110), ingress exactly TCP 1024–65535 from each of them (their answers), all allow;
 * everything else hits the implicit deny. Each direction is compared sorted by rule number, then by every other field
 * (S13: the provider holds the entries as a set, so the planned order is not the program's).
 */
export function checkNacl(cfg: EgressConfig, ingress: NaclRuleSpec[], egress: NaclRuleSpec[]): string | undefined {
    const tuple = (r: NaclRuleSpec) => [r.ruleNo, r.protocol, r.action, r.cidr, r.fromPort, r.toPort];
    const order = (a: unknown[], b: unknown[]) => {
        const [na, nb] = [Number(a[0]), Number(b[0])];
        if (na !== nb) return na < nb ? -1 : 1;
        const [ra, rb] = [JSON.stringify(a.slice(1)), JSON.stringify(b.slice(1))];
        return ra < rb ? -1 : ra > rb ? 1 : 0;
    };
    const canon = (rs: NaclRuleSpec[]) => JSON.stringify(rs.map(tuple).sort(order));
    const entry = (ruleNo: number, c: string, fromPort: number, toPort: number): NaclRuleSpec => ({ ruleNo, protocol: "tcp", action: "allow", cidr: c, fromPort, toPort });
    const wantIn = [entry(NACL_RULE_NO, proxyCidr(cfg), EPHEMERAL_FROM, EPHEMERAL_TO), entry(RELAY_NACL_RULE_NO, relayCidr(cfg), EPHEMERAL_FROM, EPHEMERAL_TO)];
    const wantOut = [entry(NACL_RULE_NO, proxyCidr(cfg), cfg.proxyPort, cfg.proxyPort), entry(RELAY_NACL_RULE_NO, relayCidr(cfg), cfg.relayPort, cfg.relayPort)];
    if (canon(egress) !== canon(wantOut)) {
        return `the VM subnet's network ACL must allow exactly two egress rules, TCP ${cfg.proxyPort} to ${proxyCidr(cfg)} (${NACL_RULE_NO}) and TCP ${cfg.relayPort} to ${relayCidr(cfg)} (${RELAY_NACL_RULE_NO}), got ${canon(egress)}`;
    }
    if (canon(ingress) !== canon(wantIn)) {
        return `the VM subnet's network ACL must allow exactly two ingress rules, TCP ${EPHEMERAL_FROM}-${EPHEMERAL_TO} from ${proxyCidr(cfg)} (${NACL_RULE_NO}) and from ${relayCidr(cfg)} (${RELAY_NACL_RULE_NO}), got ${canon(ingress)}`;
    }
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

/**
 * Throws, naming every violation, before any resource is registered: CIDRs not disjoint or outside the VPC; the
 * proxy IP outside its subnet, reserved (.0–.3) or the broadcast address; a resolver that is not a public IPv4
 * address; the VM SG with anything but exactly its two egress rules (TCP <proxyPort> → the proxy's address, S13: TCP
 * <relayPort> → the relay's); a proxy or relay SG rule outside the design; any route on the VM table; DNS attributes
 * that do not match the mode; a mode outside its enum. S13: the relay's address outside the proxy subnet, reserved,
 * the broadcast address or the proxy's; its port privileged or the proxy's; its prefix inside the proxy's or holding
 * it (the proxy's role reads <parameterPrefix>/*); its log group the squid one; two group names that prefix another.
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
    for (const [k, c] of [["vpcCidr", vpc], ["proxySubnetCidr", proxyNet], ["vmSubnetCidr", vmNet]] as const) {
        if (c === undefined) err(`${k} is not an IPv4 network address in CIDR form`);
    }
    const rfc1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map((c) => cidr(c)!);
    if (vpc && (vpc.bits < 16 || vpc.bits > 28 || !rfc1918.some((c) => cidrContains(c, vpc)))) err(`vpcCidr ${cfg.vpcCidr} must be an RFC 1918 /16 to /28`);
    if (vpc && proxyNet && !cidrContains(vpc, proxyNet)) err(`proxySubnetCidr ${cfg.proxySubnetCidr} is not inside vpcCidr ${cfg.vpcCidr}`);
    if (vpc && vmNet && !cidrContains(vpc, vmNet)) err(`vmSubnetCidr ${cfg.vmSubnetCidr} is not inside vpcCidr ${cfg.vpcCidr}`);
    if (proxyNet && vmNet && cidrOverlaps(proxyNet, vmNet)) err(`proxySubnetCidr ${cfg.proxySubnetCidr} and vmSubnetCidr ${cfg.vmSubnetCidr} overlap`);
    for (const [k, c] of [["proxySubnetCidr", proxyNet], ["vmSubnetCidr", vmNet]] as const) {
        if (c && (c.bits < 16 || c.bits > 28)) err(`${k} must be a /16 to /28 (the VPC subnet limits)`);
    }

    const ip = ipv4(cfg.proxyIp);
    if (ip === undefined) err(`proxyIp ${cfg.proxyIp} is not an IPv4 address`);
    else if (proxyNet) {
        if (!cidrContains(proxyNet, { base: ip, bits: 32 })) err(`proxyIp ${cfg.proxyIp} is not inside proxySubnetCidr ${cfg.proxySubnetCidr}`);
        else if (ip - proxyNet.base < 4) err(`proxyIp ${cfg.proxyIp} is reserved by AWS (the first four addresses of the subnet)`);
        else if (ip === proxyNet.base + size(proxyNet) - 1) err(`proxyIp ${cfg.proxyIp} is the subnet's broadcast address (reserved by AWS)`);
    }
    if (!Number.isInteger(cfg.proxyPort) || cfg.proxyPort < 1024 || cfg.proxyPort > 65535) err(`proxyPort ${cfg.proxyPort} must be an unprivileged port (1024–65535)`);
    // S13: the relay shares the proxy's subnet (its route out and the S3 gateway endpoint); its private port is never
    // 22 or 443, which the VMs could otherwise reach on its internet face.
    const relayIp = ipv4(cfg.relayIp);
    if (relayIp === undefined) err(`relayIp ${cfg.relayIp} is not an IPv4 address`);
    else {
        if (proxyNet) {
            if (!cidrContains(proxyNet, { base: relayIp, bits: 32 })) err(`relayIp ${cfg.relayIp} is not inside proxySubnetCidr ${cfg.proxySubnetCidr} (the relay shares the proxy's subnet and route)`);
            else if (relayIp - proxyNet.base < 4) err(`relayIp ${cfg.relayIp} is reserved by AWS (the first four addresses of the subnet)`);
            else if (relayIp === proxyNet.base + size(proxyNet) - 1) err(`relayIp ${cfg.relayIp} is the subnet's broadcast address (reserved by AWS)`);
        }
        if (relayIp === ip) err(`relayIp and proxyIp must differ (${cfg.relayIp})`);
    }
    if (!Number.isInteger(cfg.relayPort) || cfg.relayPort < 1024 || cfg.relayPort > 65535 || cfg.relayPort === cfg.proxyPort) {
        err(`relayPort ${cfg.relayPort} must be an unprivileged port (1024–65535) other than proxyPort ${cfg.proxyPort}`);
    }
    if (spec.messenger && cfg.relayPort === MESSENGER_PORT) err(`relayPort ${cfg.relayPort} is the messenger's port, which is open to anyone: the relay's private port must be another`);

    if (cfg.resolvers.length === 0) err("resolvers must name at least one DNS server");
    if (new Set(cfg.resolvers).size !== cfg.resolvers.length) err("resolvers lists a server twice");
    for (const r of cfg.resolvers) {
        const a = ipv4(r);
        if (a === undefined) err(`resolver ${r} is not an IPv4 address`);
        else if (isPrivate(a)) err(`resolver ${r} is not a public address (the Amazon DNS server and anything inside the VPC are out)`);
    }

    if (!/^[a-z]{2,4}[0-9]-az[0-9]+$/.test(cfg.azId)) err(`azId ${cfg.azId} is not an AZ id (euc1-az1)`);
    if (!/^t4g\.[a-z0-9]+$/.test(cfg.instanceType)) err(`instanceType ${cfg.instanceType} must be a t4g type (the AMI is arm64)`);
    if (!/^t4g\.[a-z0-9]+$/.test(cfg.relayInstanceType)) err(`relayInstanceType ${cfg.relayInstanceType} must be a t4g type (the AMI is arm64)`);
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
    for (const k of ["connectorName", "proxyRoleName", "operatorRoleName", "proxyInstanceProfileName", "vmSecurityGroupName", "proxySecurityGroupName", "relaySecurityGroupName"] as const) {
        if (!NAME.test(cfg[k])) err(`${k} ${cfg[k]} is not a plain name`);
    }
    const sgNames = SG_KEYS.map((k) => sgName(cfg, k));
    if (new Set(sgNames).size !== sgNames.length) err("vmSecurityGroupName, proxySecurityGroupName and relaySecurityGroupName must differ");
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
    if (spec.subnets.proxy.cidr !== cfg.proxySubnetCidr || spec.subnets.vms.cidr !== cfg.vmSubnetCidr) err("the subnets' CIDRs are not the configured ones");
    for (const t of ["proxy", "vms"] as const) {
        const r = checkRoutes(t, spec.routeTables[t].routes);
        if (r) err(r);
    }
    const nacl = checkNacl(cfg, spec.nacl.ingress, spec.nacl.egress);
    if (nacl) err(nacl);
    const descriptions: Record<SgKey, string> = { vm: VM_SG_DESCRIPTION, proxy: PROXY_SG_DESCRIPTION, relay: RELAY_SG_DESCRIPTION };
    for (const sg of SG_KEYS) {
        const s = spec.securityGroups[sg];
        const want = [sgName(cfg, sg), descriptions[sg]];
        if (s.name !== want[0] || s.description !== want[1]) err(`security group ${s.name}: the name and description are fixed (${want[0]}: ${want[1]})`);
        for (const [what, d] of [[`security group ${s.name}`, s.description], ...s.rules.map((rule) => [`rule ${ruleName(spec, sg, rule)}`, rule.description])]) {
            if (!EC2_DESCRIPTION.test(d)) err(`${what}: description ${JSON.stringify(d)} is not EC2's (at most 255 of a-z A-Z 0-9, space and ._-:/()#,@[]+=&;{}!$*)`);
        }
        for (const rule of s.rules) {
            const r = checkRule(cfg, sg, rule, spec.messenger);
            if (r) err(r);
        }
        const names = s.rules.map((rule) => ruleName(spec, sg, rule));
        if (new Set(names).size !== names.length) err(`security group ${s.name} lists a rule twice`);
    }
    const vmRules = spec.securityGroups.vm.rules;
    if (vmRules.length !== 2) err(`the VM security group must have exactly two rules (egress TCP ${cfg.proxyPort} to ${proxyCidr(cfg)}, TCP ${cfg.relayPort} to ${relayCidr(cfg)}), got ${vmRules.length}`);
    const distinct = (rules: RuleSpec[]) => rules.filter((r, i) => rules.findIndex((o) => sameRule(o, r)) === i).length;
    const proxyRules = spec.securityGroups.proxy.rules;
    const expectedProxy = 2 + 2 * cfg.resolvers.length;
    if (distinct(proxyRules) !== expectedProxy || proxyRules.length !== expectedProxy) {
        err(`the proxy security group must have exactly ${expectedProxy} distinct rules (3128 in, 443 out, UDP/TCP 53 to each resolver), got ${proxyRules.length}`);
    }
    const relayRules = spec.securityGroups.relay.rules;
    const expectedRelay = 4 + 2 * cfg.resolvers.length + (spec.messenger ? 2 : 0);
    if (distinct(relayRules) !== expectedRelay || relayRules.length !== expectedRelay) {
        err(`the relay security group must have exactly ${expectedRelay} distinct rules (443 in from anywhere over IPv4 and IPv6, ${spec.messenger ? `${MESSENGER_PORT} in from anywhere over both, ` : ""}${cfg.relayPort} in from the VM security group, 443 out, UDP/TCP 53 to each resolver), got ${relayRules.length}`);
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
 * Every resource of the stack, by type and Pulumi name: S3's (index.ts, image.ts, iam.ts, budget.ts), the egress
 * side's for the configured mode, and S8 operators' (iam.ts: the users ai-env-deployer and ai-env-ops, the policies
 * ai-env-deployer and ai-env-ops, the six user policy attachments; egress.ts: the proxy's three SSM documents). The
 * guard refuses any resource outside it (CloudFormation stacks, Cloud Control and other generic resources, SSM
 * associations, extra providers, components, and every IAM kind the operator identities must never have: an access
 * key, a login profile, a group or group membership, a PolicyAttachment or UserPolicyAttachmentsExclusive, an
 * attachment not in USER_POLICY_ATTACHMENTS); check-plan.ts counts the planned resources against it exactly: 96 in
 * dnsMode none, 101 in firewall, 104 with the query log, the stack included (IPv6 added the relay group's second rule for
 * 443; LD-R56 its boot object, to 95, 100 and 103; S13
 * added nineteen, to 94, 99 and 102: the relay instance, its Elastic IP and association, role, inline policy, SSM
 * attachment, instance profile, security group with seven rules, the VM group's rule to it, its log group, artifact
 * object and artifact parameter; before S13, 75, 80 and 83; S9 added eight: transcripts.ts's bucket ai-env-transcripts
 * with its versioning, encryption, ownership controls, public access block, lifecycle and policy, and egress.ts's S3
 * gateway endpoint ai-env-s3; before S9, 67 and 72). A resource added to the program must be added here, or the preview
 * fails. microvm61b: with `workers` (the stack's WORKERS, workers-spec.ts; none by default), their IAM Roles Anywhere
 * trust anchor and profile ai-env-workers and each worker's role and inline policy ai-env-worker-<id> (workers.ts): 2
 * more, and 2 per worker (workerResourceCount); without WORKERS, none, and the counts above. With `messenger` (the
 * stack's MESSENGER, messenger-spec.ts), 14 more (MESSENGER_RESOURCES): the relay group's two rules for its port, its table,
 * its bucket with the six settings the transcripts bucket has, its log group, its role and inline policy, and the
 * DynamoDB gateway endpoint (messenger.ts, egress.ts).
 */
export function stackInventory(cfg: EgressConfig, image: ImageNames, workers: Pick<WorkersSpec, "workers"> = { workers: [] }, messenger = false): Inventory {
    const firewall = cfg.dnsMode === "firewall";
    const queryLog = firewall && cfg.enableDnsQueryLog;
    const spec = egressSpec(cfg, messenger);
    const messengers = messenger ? [MESSENGER_RESOURCE] : [];
    const messengerRoles = messenger ? [MESSENGER_ROLE_NAME] : [];
    // S9 (plans/s9-contracts.md §7.1): the transcripts bucket and its settings, each a resource of its own (non-V2 types); the messenger's has the same.
    const versionedBuckets = [TRANSCRIPTS_RESOURCE, ...messengers];
    const rules = (dir: "ingress" | "egress") => SG_KEYS.flatMap((sg) => spec.securityGroups[sg].rules.filter((r) => r.direction === dir).map((r) => ruleName(spec, sg, r)));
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
        // S13: the relay's binary and (LD-R56) boot script beside the image zip, its log group, its role and inline policy (relay.ts).
        ["aws:s3/bucketObjectv2:BucketObjectv2", ["image-zip", NET.relayArtifact, NET.relayBoot]],
        ["aws:cloudwatch/logGroup:LogGroup", ["image-log-group", NET.logGroup, ...(queryLog ? [NET.dnsLogGroup] : []), NET.relayLogGroup, ...(messenger ? [NET.messengerLogGroup] : [])]],
        ["aws:iam/role:Role", [BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, cfg.proxyRoleName, cfg.operatorRoleName, RELAY_ROLE_NAME, ...messengerRoles, ...workerRoles]],
        // The operator role's is its Deny (policies.ts operatorRolePolicy): an inline policy on the role itself is
        // refused by the guard and the plan check.
        ["aws:iam/rolePolicy:RolePolicy", [BUILD_ROLE_NAME, EXECUTION_ROLE_NAME, cfg.proxyRoleName, cfg.operatorRoleName, RELAY_ROLE_NAME, ...messengerRoles, ...workerRoles]],
        // microvm61b: the workers' IAM Roles Anywhere trust anchor (the relay CA) and profile, with WORKERS only.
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
        ["aws:ec2/subnet:Subnet", [NET.proxy, NET.vms]],
        ["aws:ec2/routeTable:RouteTable", [NET.proxy, NET.vms]],
        ["aws:ec2/routeTableAssociation:RouteTableAssociation", [NET.proxy, NET.vms]],
        // S9: the S3 gateway endpoint on the proxy's route table; the messenger's, for DynamoDB, on the same one.
        ["aws:ec2/vpcEndpoint:VpcEndpoint", [NET.s3Endpoint, ...messengers]],
        ["aws:ec2/networkAcl:NetworkAcl", [NET.vms]],
        ["aws:ec2/networkAclAssociation:NetworkAclAssociation", [NET.vms]],
        ["aws:ec2/defaultSecurityGroup:DefaultSecurityGroup", [NET.defaultSecurityGroup]],
        ["aws:ec2/securityGroup:SecurityGroup", [cfg.vmSecurityGroupName, cfg.proxySecurityGroupName, cfg.relaySecurityGroupName]],
        ["aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", rules("ingress")],
        ["aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", rules("egress")],
        ["aws:iam/rolePolicyAttachment:RolePolicyAttachment", [`${cfg.proxyRoleName}-ssm`, cfg.operatorRoleName, `${RELAY_ROLE_NAME}-ssm`]],
        ["aws:iam/instanceProfile:InstanceProfile", [cfg.proxyInstanceProfileName, RELAY_INSTANCE_PROFILE_NAME]],
        ["aws:ec2/instance:Instance", [NET.instance, NET.relayInstance]],
        // S13: the relay's Elastic IP and its association (one name: the address is the relay's).
        ["aws:ec2/eip:Eip", [NET.relayEip]],
        ["aws:ec2/eipAssociation:EipAssociation", [NET.relayEip]],
        // S13: the relay's artifact parameter (its other eight are ai-env relay's, never Pulumi's: LD-I5).
        ["aws:ssm/parameter:Parameter", [...PROXY_PARAMETERS.map((p) => `ai-env-proxy-${p}`), NET.relayArtifactParameter]],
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

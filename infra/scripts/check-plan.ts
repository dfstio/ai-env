// The final word on the stack's plan (plans/s5-plan.md "W1 review, design changes"): the planned resources and
// their planned inputs, after every transform and the providers' Check, as `pulumi preview --json` reports them.
//
//   pulumi preview --json --show-sames --show-reads --stack <stack> | infra/scripts/check-plan.sh --mode none|firewall --account-id <12 digits>
//       (--show-sames: a plan of an existing stack lists its unchanged resources only with it, and the inventory is
//       counted over all of them; a plan without them fails closed, "missing from the plan")
//       (check-plan.sh compiles this file alone, like print-policies.ts, and passes --egress-config and
//       --image-config of its infra/ unless given again)
//
// Why: the resource transform (egress.ts guardEgress) runs inside the program, the engine does not order stack
// transforms, and a preview of new resources cannot compare ids. This check sees what the engine will create: every
// resource of the plan must be one of the stack inventory (egress-spec.ts stackInventory), by type and name, with
// exact counts; each egress resource's inputs must satisfy the spec's predicates; every reference is checked by
// URN (property dependencies) and, where the ids are known (a resource the plan keeps: its oldState id), by value;
// every IAM document (trust, inline, user and managed policy) must be the policies.ts function's output for that
// resource, for the account given (the caller reads it from `aws sts get-caller-identity`; it is only ever an
// argument); the parameters `ai-env egress` owns may only be created, never updated or replaced (that would reset
// them). It runs in `make infra-plans`, in `make preview-scratch`, and in `make plan-gate` over the real stack's preview. The
// plan carries the account id: it is read from stdin only and never written anywhere; the report names resources and
// inputs, never documents. A --json plan has no stack outputs: `make preview-scratch` checks those over the text
// preview.
//
// S8 operators (plans/s8-operators-plan.md §1, contracts §1.1, D12): the three users (forceDestroy, no key, no path or
// boundary), the five managed policies (their frozen descriptions, their documents, ai-env-ops' built from the proxy
// instance), the six attachments (ai-env-deployer holds exactly its five, ai-env-ops exactly ai-env-ops, by URN and by
// value, against the holdings written out here, which policies.ts must match), MacRuntimePolicy on ai-env-runtime (by
// URN and by value: the runtime grants never follow another user) and the proxy's three SSM documents
// (exactly the files of proxy/documents next to --egress-config, and checkProxyDocument); no resource retained on
// delete or deleted with another, and Pulumi's protect on exactly the network, the connector and the stores
// (egress-spec.ts protectedResources); never a provider replaced; ai-env-deployer created only after its five
// policies; and once the plan's old state holds the user ai-env-deployer, no replace or delete of that user, its five
// attachments or the five stack policies (before it, the bootstrap, as the account root, may replace the three deploy
// policies once, for their frozen descriptions).
//
// S9 (plans/s9-contracts.md §7.1 to §7.4, §7.8): the S3 gateway endpoint (Gateway, the region's S3 service, the route tables
// of the proxy and of the private relay only, by URN and by value, its policy policies.ts s3EndpointPolicy), the transcripts bucket (its name the
// account's, forceDestroy) and its settings (versioning, SSE-S3, BucketOwnerEnforced, the four public access blocks,
// the lifecycle written out again below), the bucket policy (transcriptsBucketPolicy for the endpoint's id, built from
// that endpoint by URN), and the exact `allow` value: allow.txt next to --egress-config, then the bucket's host
// (egress-spec.ts allowValue); allow.txt itself names no AWS host (assertEgressSpec).
//
// S13 (plans/s13-contracts.md §I-infra.4.4): the relay's role, inline policy (relayRolePolicy), SSM attachment, profile and
// log group, which both relays share.
//
// The stack's settings (settings.ts) are the plan's own: a --json plan carries the config that it was made with, and a plan
// without ai-env:settings is refused. So the plan is held to the very settings that its program read.
//
// The private relay (private-relay.ts), from relay.entrances both on: its instance exactly as the proxy's, but in the relay's
// own subnet, without a public address, with the two fixed addresses, its own group and the relay's profile; its binary (the
// artifacts bucket, a hash-keyed key) and the parameter that pins it (that object's key, the bucket, and the uploaded file's
// hash when the plan carries it); LD-R56 its boot script (a key of its content's hash, its content and no other property), and
// the user data that pins it (that key and hash, the instance depending on it). Always: its subnet, its route table (::/0 to
// the egress-only gateway and the bastion's address to the peering connection, each target by URN and by value), its group;
// with a bastion our side of that connection, by its id.
//
// The old relay (relay.ts) is frozen: each of its parts takes no step but `same`, or `delete` once relay.entrances is gone from
// the settings. So what its state holds is what runs, and only its network and identity are compared here. One exception: its
// rule for port 443 from anywhere goes with private, and is made again on the way back to moved.
//
// relay.entrances moves as entrances.ts isStep says, forward or back (the setting of the last deploy is the stack's output
// relayEntrances; a stack without that output is a `public` one). The deletes of a plan are the ones of its step and no others,
// except the resources of a worker that left the settings.
//
// microvm61b (plans/go-live-plan.md W2): the workers of the settings (without any, a worker resource is outside the
// inventory): their trust anchor (the relayCaPem certificate byte for byte, enabled, nothing else), each worker's role (its trust policies.ts
// workerTrustPolicy for the anchor's ARN, built from the anchor by URN: unknown only while the anchor is created or
// replaced, and then never known) and inline policy (workerRolePolicy), the profile (900 s, exactly the workers' roles by
// URN and by value where known, nothing else), each created after ai-env-deploy-dns and ai-env-ops.
//
// The messenger (messenger-spec.ts), if the settings have it: its table (two string keys, `ttl`, paid per
// request, nothing else), its bucket held as the transcripts bucket is (its own lifecycle and policy, which names our S3
// endpoint), its log group, its role (messengerTrustPolicy, messengerRolePolicy), its DynamoDB gateway endpoint held as the
// S3 one is, on the private relay's route table alone, the rules for its port and the budget's three more services; its parts
// after ai-env-deploy-dns, and the private relay's instance after all of them. Without that setting any of these is outside
// the inventory.
//
// IPv6: the VPC has a block of Amazon's and is made or changed after ai-env-deploy-dns, which gives the right to it. Of that
// block (egress-spec.ts ipv6Plan) the relay's subnet has a /64 and its instance one address, the VMs' subnet another /64, and
// with vmNetwork DualStack their group and NACL that one address; each is built from the VPC (by URN, and by value once the
// plan knows the block; unknown only while the VPC is created, replaced or updated). Nothing else has IPv6, the proxy neither.
//
// Exit: 0 the plan matches; 1 it does not (each violation on stderr); 2 bad arguments or not a JSON plan.
import * as fs from "fs";
import * as path from "path";
import {
    ANYWHERE6, DNS_MODES, DOCUMENT_ROLES, FIREWALL_ASSOCIATION_PRIORITY, FIREWALL_BLOCK_RESPONSE, FIREWALL_REDIRECTION, FIREWALL_RULE_PRIORITY, Inventory, Ipv6Plan, NET, NaclRuleSpec,
    PARAMETER_MAX_BYTES, PROVIDERS, PROVIDER_INPUTS, PROXY_PARAMETERS, ProxyDocuments, RELAY6, RouteSpec, RouteTarget, RtKey, RuleSpec, SG_DESCRIPTIONS, SG_KEYS, SgKey, allowValue,
    assertEgressSpec, checkNacl, checkProxyDocument, checkRoutes, checkRule, checkVpcDns, cidrOf, dnsQueryLogGroup, documentFile, documentNames, egressSpec, ipv6Plan, loadEgressConfig,
    protectedResources, readAllowText, readProxyDocuments, ruleOwner, sgKeys, sgName, stackEgressNames, stackInventory, stackTotal, toPort,
} from "../egress-spec";
import { Entrances, RelayWay, WAY, isStep } from "../entrances";
import {
    BUCKET_PREFIX, BUILD_ROLE_NAME, CONNECTOR_OPERATOR_POLICY_ARN, DEPLOYER_POLICY_NAME, DEPLOYER_USER_NAME, DEPLOY_DNS_POLICY_NAME, DEPLOY_EGRESS_POLICY_NAME,
    DEPLOY_POLICY_NAME, DYNAMODB_ENDPOINT_SERVICE, EGRESS_CHECK_PREFIX, EXECUTION_ROLE_NAME, MESSENGER_LOG_GROUP, MESSENGER_RECORD_PREFIX, MESSENGER_RESOURCE,
    MESSENGER_ROLE_NAME, MESSENGER_UPLOAD_PREFIX, Names, OPS_POLICY_NAME, POLICY_DESCRIPTIONS, PolicyDocument, REGION, RUNTIME_POLICY_NAME, RUNTIME_USER_NAME,
    S3_ENDPOINT_SERVICE, SSM_INSTANCE_POLICY_ARN, STACK_POLICIES, STACK_USERS, TRANSCRIPTS_RESOURCE, USER_POLICY_ATTACHMENTS, attachmentName, buildRolePolicy, deployDnsPolicy,
    deployEgressPolicy, deployPolicy, deployerPolicy, executionRolePolicy, lambdaTrustPolicy, operatorRolePolicy, operatorTrustPolicy, opsPolicy, policyArn, proxyRolePolicy,
    proxyTrustPolicy, RELAY_INSTANCE_PROFILE_NAME, RELAY_ROLE_NAME, relayRolePolicy, relayTrustPolicy, roleArn, runtimePolicy, s3EndpointPolicy, transcriptsBucketName,
    transcriptsBucketPolicy, WORKERS_RESOURCE, WORKER_SESSION_SECONDS, messengerBucketName, messengerBucketPolicy, messengerEndpointPolicy, messengerRolePolicy,
    messengerTrustPolicy, rolesAnywhereArn, workerRoleName, workerRolePolicy, workerTrustPolicy,
} from "../policies";
import { RELAY_BOOT_KEY_RE, RELAY_KEY_RE, parseRelayArtifactValue, relayBootPin, renderRelayUserData } from "../relay-spec";
import { planSettings } from "../settings";
import { NO_WORKERS, WorkersSpec, workerResourceCount } from "../workers-spec";

/**
 * S9: the transcripts bucket's lifecycle (contracts §7.2), written out again (not imported from transcripts.ts, a Pulumi
 * module): per rule its id, status, prefix filter (none: every object) and the actions' days.
 */
const TRANSCRIPTS_LIFECYCLE = [
    { id: "abort-multipart", status: "Enabled", prefix: null, abortDays: 1, noncurrentDays: null, expirationDays: null, expiredObjectDeleteMarker: null },
    { id: "noncurrent-30-days", status: "Enabled", prefix: null, abortDays: null, noncurrentDays: 30, expirationDays: null, expiredObjectDeleteMarker: true },
    { id: "egress-check-1-day", status: "Enabled", prefix: EGRESS_CHECK_PREFIX, abortDays: null, noncurrentDays: null, expirationDays: 1, expiredObjectDeleteMarker: null },
];
/** The messenger's bucket's (messenger-spec.ts), written out again likewise: a file before its message a day, a record 30 days, an old version a day more. */
const MESSENGER_LIFECYCLE = [
    { id: "abort-multipart", status: "Enabled", prefix: null, abortDays: 1, noncurrentDays: null, expirationDays: null, expiredObjectDeleteMarker: null },
    { id: "noncurrent-1-day", status: "Enabled", prefix: null, abortDays: null, noncurrentDays: 1, expirationDays: null, expiredObjectDeleteMarker: true },
    { id: "uploads-1-day", status: "Enabled", prefix: MESSENGER_UPLOAD_PREFIX, abortDays: null, noncurrentDays: null, expirationDays: 1, expiredObjectDeleteMarker: null },
    { id: "records-30-days", status: "Enabled", prefix: MESSENGER_RECORD_PREFIX, abortDays: null, noncurrentDays: null, expirationDays: 30, expiredObjectDeleteMarker: null },
];
/** The budget's services, written out again (not imported from budget.ts): an edit there must show up here. */
const BUDGET_SERVICES = ["AWS Lambda", "Amazon Elastic Compute Cloud - Compute", "EC2 - Other", "Amazon Virtual Private Cloud", "AmazonCloudWatch", "Amazon Route 53"];
/** And the messenger's. */
const MESSENGER_BUDGET_SERVICES = ["Amazon DynamoDB", "Amazon Simple Storage Service", "AWS Data Transfer"];
/**
 * Who holds which managed policy, the stack's users and its managed policies (contracts §1.1), written out again (not
 * imported from policies.ts, whose USER_POLICY_ATTACHMENTS, STACK_USERS and STACK_POLICIES iam.ts, the inventory and the
 * guard all follow): a change to who holds what must be made here too, where review sees it, or every plan is refused.
 */
const HOLDINGS: readonly (readonly [string, string])[] = [
    ["ai-env-deployer", "ai-env-deploy"], ["ai-env-deployer", "ai-env-deploy-egress"], ["ai-env-deployer", "ai-env-deploy-dns"], ["ai-env-deployer", "ai-env-deployer"],
    ["ai-env-deployer", "ai-env-ops"], ["ai-env-ops", "ai-env-ops"],
];
const USERS = ["ai-env-runtime", "ai-env-ops", "ai-env-deployer"];
const MANAGED_POLICIES = ["ai-env-deploy", "ai-env-deploy-egress", "ai-env-deploy-dns", "ai-env-deployer", "ai-env-ops"];
/** How a preview spells a value it does not know yet. */
const UNKNOWN = "04da6b54-80e4-46f7-96ec-b56ff0331ba9";
/** Steps whose resource is gone after the update; every other step's new state is part of the stack. */
const GONE = new Set(["delete", "delete-replaced", "discard", "discard-replaced", "read-discard", "remove-pending-replace"]);
const STACK_TYPE = "pulumi:pulumi:Stack";

function usage(msg: string): never {
    process.stderr.write(`check-plan: ${msg}\nusage: pulumi preview --json --show-sames --show-reads | check-plan --mode none|firewall --account-id <12 digits> --egress-config <file> --image-config <file>\n`);
    process.exit(2);
}

const args = new Map<string, string>();
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 2) {
    const [k, v] = [argv[i], argv[i + 1]];
    if (!k.startsWith("--") || v === undefined) usage(`bad argument ${k}`);
    args.set(k.slice(2), v);
}
const mode = args.get("mode") ?? usage("--mode is required (none or firewall)");
if (!(DNS_MODES as readonly string[]).includes(mode)) usage(`--mode must be one of ${DNS_MODES.join(", ")}`);
const accountId = args.get("account-id") ?? usage("--account-id is required (aws sts get-caller-identity --query Account)");
if (!/^[0-9]{12}$/.test(accountId)) usage("--account-id must be 12 digits");
const egressConfigFile = args.get("egress-config") ?? usage("--egress-config is required");
const cfg = loadEgressConfig(egressConfigFile);
const imageFile = args.get("image-config") ?? usage("--image-config is required");
const imageRaw = JSON.parse(fs.readFileSync(imageFile, "utf-8"));
const image = { imageName: String(imageRaw.imageName), logGroup: String(imageRaw.logGroup) };

let plan: { config?: unknown; steps?: Step[]; diagnostics?: { severity?: string; message?: string }[] };
try {
    plan = JSON.parse(fs.readFileSync(0, "utf-8"));
} catch (e) {
    usage(`stdin is not a pulumi preview --json plan (${(e as Error).message})`);
}

interface State {
    urn: string;
    type: string;
    custom?: boolean;
    id?: string;
    parent?: string;
    provider?: string;
    protect?: boolean;
    retainOnDelete?: boolean;
    /** The URN of the resource whose deletion stands for this one's: Pulumi then never calls this one's Delete. */
    deletedWith?: string;
    /** Every resource this one depends on (dependsOn and its inputs' dependencies), by URN. */
    dependencies?: string[];
    inputs?: Record<string, unknown>;
    outputs?: Record<string, unknown>;
    propertyDependencies?: Record<string, string[]>;
}
interface Step {
    op: string;
    urn: string;
    newState?: State;
    oldState?: State;
}
interface Res {
    op: string;
    urn: string;
    type: string;
    name: string;
    custom: boolean;
    id: string;
    parent: string;
    provider: string;
    protect: boolean;
    retain: boolean;
    deletedWith: string;
    dependencies: string[];
    i: Record<string, unknown>;
    deps: Record<string, string[]>;
}

const problems: string[] = [];
const bad = (m: string) => problems.push(m);
const json = (v: unknown) => JSON.stringify(v);
const known = (v: unknown): v is string => typeof v === "string" && v !== "" && v !== UNKNOWN;
const set = (v: unknown) => v !== undefined && v !== null && v !== "" && v !== false && v !== 0;
/** The inputs a program or a transform set: the bridge's `__defaults` list and an empty engine `__internal` are Pulumi's own. */
const userKeys = (o: Record<string, unknown>) => Object.keys(o).filter((k) => k !== "__defaults" && !(k.startsWith("__") && json(o[k]) === "{}") && set(o[k]));

if (cfg.dnsMode !== mode) bad(`--mode ${mode}, but ${args.get("egress-config")} says dnsMode ${cfg.dnsMode}`);
// S9: allow.txt next to the egress config (the `allow` value is it plus the transcripts bucket's host).
let allowText: string | undefined;
try {
    allowText = readAllowText(path.join(path.dirname(egressConfigFile), "proxy"));
} catch (e) {
    bad(`allow.txt next to ${egressConfigFile}: ${(e as Error).message}`);
}
// The stack's settings, from the plan itself: its workers (microvm61b), whether it has the messenger, and where it stands
// between the two relays. Settings that are missing or wrong are refused, and the plan is then held to those of a stack with no
// worker, no messenger and no bastion, and only the private relay.
let workers: WorkersSpec = NO_WORKERS;
let messenger = false;
let way: RelayWay = { entrances: "done" };
try {
    ({ workers, messenger, way } = planSettings(plan.config, path.dirname(path.resolve(egressConfigFile))));
} catch (e) {
    bad((e as Error).message);
}
const spec = egressSpec(cfg, messenger, way);
const parts = spec.parts;
try {
    assertEgressSpec(spec, allowText);
} catch (e) {
    bad((e as Error).message);
}
for (const d of plan.diagnostics ?? []) if (d.severity === "error") bad(`the preview reported an error: ${String(d.message).trim().split("\n")[0]}`);

// ---- the planned resources (the new state of every step that keeps or makes a resource) ----
const byUrn = new Map<string, Res>();
/** The parameters `ai-env egress` owns: any step but create (the first deploy) and same would put the initial header back. */
const OWNED = new Map([
    ["ai-env-proxy-extras", "every extra `ai-env egress allow` added"],
    ["ai-env-proxy-suspended", "every host `ai-env egress suspend` holds (the T7.5 kill switch)"],
]);
for (const s of plan.steps ?? []) {
    const owned = OWNED.get(s.urn.split("::").pop() ?? "");
    if (owned !== undefined && s.urn.includes("::aws:ssm/parameter:Parameter::") && s.op !== "create" && s.op !== "same") {
        bad(`aws:ssm/parameter:Parameter ${s.urn.split("::").pop()}: a ${s.op} step would reset the parameter to its initial header, wiping ${owned}; only create (first deploy) and same are allowed`);
    }
    if (GONE.has(s.op)) continue;
    const st = s.newState ?? s.oldState;
    if (st === undefined) { bad(`step ${s.op} ${s.urn} has no state`); continue; }
    // A preview's newState carries no id on any step (measured with pulumi 3.266, 1 Oct 2026): a resource the step
    // keeps (same, update) has its id in oldState only; a replaced or created one has none yet.
    const id = st.id || (s.op === "same" || s.op === "update" ? s.oldState?.id : undefined) || "";
    byUrn.set(st.urn, {
        op: s.op, urn: st.urn, type: st.type, name: st.urn.split("::").pop() ?? "", custom: st.custom !== false, id, parent: st.parent ?? "",
        provider: st.provider ?? "", protect: st.protect === true, retain: st.retainOnDelete === true,
        deletedWith: st.deletedWith === undefined || st.deletedWith === null || st.deletedWith === "" ? "" : String(st.deletedWith),
        dependencies: Array.isArray(st.dependencies) ? st.dependencies : [], i: st.inputs ?? {}, deps: st.propertyDependencies ?? {},
    });
}

// ---- lifecycle (D12): the deployer's identity is never replaced or deleted once it exists; a provider never ----
// The plan's old state holds the user ai-env-deployer from the bootstrap on (its step carries an oldState; iam.ts
// creates it only after its five policies). Before it, the bootstrap (as the account root) may replace the three
// deploy policies, once, for their frozen descriptions: no user holds them yet. From then on a replace or delete of the
// deployer's user, of one of its five attachments or of one of the five stack policies is refused: an attached policy
// cannot be deleted (DeleteConflict), a replaced one would leave the deployer without it mid-deploy, and only the
// account root removes the identity (make destroy BREAKGLASS=1). A replaced provider would replace every resource it
// manages.
const LIFECYCLE = new Set(["replace", "create-replacement", "delete-replaced", "delete"]);
const REPLACING = new Set(["replace", "create-replacement", "delete-replaced"]);
const stepName = (s: Step) => s.urn.split("::").pop() ?? "";
const stepType = (s: Step) => (s.newState ?? s.oldState)?.type ?? s.urn.split("::").slice(-2, -1)[0] ?? "";
const deployerIdentity = new Set([
    `aws:iam/user:User::${DEPLOYER_USER_NAME}`,
    ...MANAGED_POLICIES.map((p) => `aws:iam/policy:Policy::${p}`),
    ...HOLDINGS.filter(([u]) => u === DEPLOYER_USER_NAME).map(([u, p]) => `aws:iam/userPolicyAttachment:UserPolicyAttachment::${attachmentName(u, p)}`),
]);
const deployerExists = (plan.steps ?? []).some((s) => s.oldState?.type === "aws:iam/user:User" && stepName(s) === DEPLOYER_USER_NAME);
for (const s of plan.steps ?? []) {
    const type = stepType(s), name = stepName(s);
    if (type.startsWith("pulumi:providers:") && REPLACING.has(s.op)) bad(`${type} ${name}: a ${s.op} step of a provider (it would replace every resource it manages): refused`);
    if (deployerExists && LIFECYCLE.has(s.op) && deployerIdentity.has(`${type}::${name}`)) {
        bad(`${type} ${name}: a ${s.op} step of ai-env-deployer's identity, which the stack already has (an attached policy cannot be deleted, and the deployer would lose a right mid-deploy): only the bootstrap replaces the deploy policies, once; the account root alone removes the identity`);
    }
}

// ---- the way from the old relay to the private one ----
const FINISHED: RelayWay = { entrances: "done" };
const key = (s: Step) => `${stepType(s)}::${stepName(s)}`;
/** What `more` has beside `less`, as `<type>::<name>`. */
const beside = (more: Inventory, less: Inventory) => new Set([...more].flatMap(([t, ns]) => ns.filter((n) => !(less.get(t) ?? []).includes(n)).map((n) => `${t}::${n}`)));
const inventoryOf = (withMessenger: boolean, w: RelayWay) => stackInventory(cfg, image, NO_WORKERS, withMessenger, w);
/** The old relay's parts, written as what a stack has with it alone; its public way in is one of them. */
const oldParts = beside(inventoryOf(false, { entrances: "public" }), inventoryOf(false, FINISHED));
const oldDoor = [...beside(inventoryOf(false, { entrances: "public" }), inventoryOf(false, { entrances: "private" }))];
const instanceKey = (name: string) => `aws:ec2/instance:Instance::${name}`;
const oldState = new Set((plan.steps ?? []).filter((s) => s.oldState !== undefined).map(key));
const oldOutputs = (plan.steps ?? []).find((s) => stepType(s) === STACK_TYPE)?.oldState?.outputs;
const target = way.entrances;
/**
 * The setting of the last deploy; undefined for a stack that has never had a relay. A stack from before the setting has the
 * old one and no such output. `make deploy-policies` writes the output too, and neither makes nor deletes anything: while the
 * private relay is not there, the stack stands at `public`, and while every part of the old relay that goes with the last step
 * is there, that step was not made, and the way back is open.
 */
const said = oldOutputs?.relayEntrances ?? (oldState.has(instanceKey(NET.relayInstance)) ? "public" : undefined);
const before = said === "done" && [...oldParts].every((k) => oldDoor.includes(k) || oldState.has(k)) ? (oldDoor.every((k) => oldState.has(k)) ? "moved" : "private")
    : (said === "both" || said === "moved") && !oldState.has(instanceKey(NET.privateRelay)) ? "public" : said;
if (before === undefined) {
    if (target !== "done") bad(`relay.entrances ${target}: this stack never had the old relay, which is not made any more: leave the setting out`);
} else if (!(WAY as readonly unknown[]).includes(before)) {
    bad(`the stack's output relayEntrances is ${json(before)}, none of ${WAY.join(", ")}`);
} else if (before === "done" && target !== "done") {
    bad(`relay.entrances ${target}: the old relay is gone, there is no way back to it`);
} else if (!isStep(before as Entrances, target)) {
    bad(`relay.entrances goes from ${String(before)} to ${target}, which is no step: one place at a time in the order ${WAY.join(", ")} (done: without the setting), or between public and moved, or from moved to done`);
}
// What the step needs must be there already: the output alone says what was set, not what was made.
if ((target === "both" || target === "moved" || target === "private") && before !== undefined && !oldState.has(instanceKey(NET.relayInstance))) {
    bad(`relay.entrances ${target}: the stack does not have the old relay's instance ${NET.relayInstance}`);
}
if (target === "private" && !oldState.has(instanceKey(NET.privateRelay))) bad(`relay.entrances private: the stack does not have the private relay's instance ${NET.privateRelay} yet`);
/** Never replaced: an address, a policy or a store that somebody relies on would be another one, or the way out of the VMs would be open or shut meanwhile. */
const NEVER_REPLACED = new Set([
    "aws:ec2/vpc:Vpc", "aws:ec2/subnet:Subnet", "aws:ec2/routeTable:RouteTable", "aws:ec2/routeTableAssociation:RouteTableAssociation", "aws:ec2/networkAcl:NetworkAcl",
    "aws:ec2/networkAclAssociation:NetworkAclAssociation", "aws:ec2/internetGateway:InternetGateway", "aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway",
    "aws:ec2/securityGroup:SecurityGroup", "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule",
    "aws-native:lambda:NetworkConnector", "aws:ec2/eip:Eip", "aws:ec2/eipAssociation:EipAssociation", "aws:iam/user:User", "aws:dynamodb/table:Table", "aws:s3/bucket:Bucket",
]);
/** Nor these while the old relay stands, which runs with them: its role and log group, its way to S3, its resolvers. */
const HELD_BY_THE_OLD = new Set([
    `aws:iam/role:Role::${RELAY_ROLE_NAME}`, `aws:iam/instanceProfile:InstanceProfile::${RELAY_INSTANCE_PROFILE_NAME}`, `aws:iam/rolePolicy:RolePolicy::${RELAY_ROLE_NAME}`,
    `aws:iam/rolePolicyAttachment:RolePolicyAttachment::${RELAY_ROLE_NAME}-ssm`, `aws:cloudwatch/logGroup:LogGroup::${NET.relayLogGroup}`, `aws:ec2/vpcEndpoint:VpcEndpoint::${NET.s3Endpoint}`,
    `aws:ec2/vpcDhcpOptions:VpcDhcpOptions::${NET.dhcp}`, `aws:ec2/vpcDhcpOptionsAssociation:VpcDhcpOptionsAssociation::${NET.dhcp}`,
]);
/** What a plan may delete, by its step. */
const mayGo = target === "public" ? beside(inventoryOf(true, { ...way, entrances: "both" }), inventoryOf(false, way))
    : target === "private" ? new Set(oldDoor)
        : target === "done" ? oldParts
            : new Set<string>();
/** A worker that left the settings takes its role along, and the last one what all of them share. */
const workerParts = (s: Step) => /^aws:(iam\/role:Role|iam\/rolePolicy:RolePolicy|rolesanywhere\/trustAnchor:TrustAnchor|rolesanywhere\/profile:Profile)$/.test(stepType(s))
    && (stepName(s) === WORKERS_RESOURCE || stepName(s).startsWith(workerRoleName("")));
for (const s of plan.steps ?? []) {
    const k = key(s), what = `${stepType(s)} ${stepName(s)}`;
    if (s.op === "delete" && !mayGo.has(k) && !workerParts(s)) bad(`${what}: a delete step, which is none of ${way.entrances === "done" ? "a stack without relay.entrances" : `relay.entrances ${target}`}`);
    if (oldParts.has(k) && s.op !== "same" && s.op !== "delete" && !(s.op === "create" && target === "moved" && oldDoor.includes(k))) {
        bad(`${what}: a ${s.op} step on a part of the old relay, which takes none but same until it goes (infra/relay.ts freezes it)`);
    }
    if (REPLACING.has(s.op) && NEVER_REPLACED.has(stepType(s))) bad(`${what}: a ${s.op} step: refused, this is never replaced`);
    if (REPLACING.has(s.op) && HELD_BY_THE_OLD.has(k) && oldState.has(instanceKey(NET.relayInstance))) bad(`${what}: a ${s.op} step: refused while the old relay stands, which runs with it`);
}
const all = [...byUrn.values()];
const stacks = all.filter((r) => r.type === STACK_TYPE);
if (stacks.length !== 1) bad(`${stacks.length} ${STACK_TYPE} resources, expected 1`);
const stackUrn = stacks[0]?.urn ?? "";

// ---- inventory: every type and name exactly ----
const inventory = stackInventory(cfg, image, workers, messenger, way);
const found = new Map<string, Res[]>();
for (const r of all) if (r.type !== STACK_TYPE) found.set(r.type, [...(found.get(r.type) ?? []), r]);
const types = [...new Set([...inventory.keys(), ...found.keys()])].sort();
let expectedTotal = 1;
console.log("planned resources per type:");
for (const t of types) {
    const want = (inventory.get(t) ?? []).slice().sort();
    const got = (found.get(t) ?? []).map((r) => r.name).sort();
    expectedTotal += want.length;
    console.log(`  ${String(got.length).padStart(3)}  ${t}${got.length !== want.length ? `   <- expected ${want.length}` : ""}`);
    const extra = got.filter((n) => !want.includes(n));
    const missing = want.filter((n) => !got.includes(n));
    if (extra.length > 0) bad(`${t}: not in the stack inventory: ${extra.join(", ")}`);
    if (missing.length > 0) bad(`${t}: missing from the plan: ${missing.join(", ")} (an existing stack's unchanged resources need pulumi preview --json --show-sames)`);
}
console.log(`  ${String(all.length).padStart(3)}  resources in total, the stack included (expected ${expectedTotal})`);
if (all.length !== expectedTotal) bad(`${all.length} resources, expected ${expectedTotal}`);
// The inventory's own size is pinned, counted by hand in egress-spec.ts stackTotal; the workers add 2 and 2 per worker: a
// resource added to the stack changes this pin too, where review sees it.
const pinnedTotal = stackTotal(cfg, messenger, way) + workerResourceCount(workers);
if (expectedTotal !== pinnedTotal) bad(`the stack inventory holds ${expectedTotal} resources (the stack included) in dnsMode ${cfg.dnsMode} with relay.entrances ${target}, the pin says ${pinnedTotal}`);

// ---- every resource: a child of the stack, the pinned provider of its package, unprotected, in the region ----
const providerUrn = (name: string) => all.find((r) => r.type.startsWith("pulumi:providers:") && r.name === name)?.urn;
// A Map, never an object literal: a package named like an Object.prototype key must not find anything.
const pinned = new Map([["aws", providerUrn(PROVIDERS.aws)], ["aws-native", providerUrn(PROVIDERS.awsNative)]]);
for (const r of all) {
    if (r.type === STACK_TYPE) continue;
    if (!r.custom) bad(`${r.type} ${r.name}: a component resource (the stack has none)`);
    if (r.parent !== stackUrn) bad(`${r.type} ${r.name}: its parent is ${r.parent || "none"}, not the stack`);
    const kept = protectedResources(cfg).has(`${r.type}::${r.name}`);
    if (r.protect !== kept) bad(`${r.type} ${r.name}: ${kept ? "not protected (Pulumi must refuse to replace or delete it)" : "protected (it must go when its setting goes)"}: egress-spec.ts protectedResources`);
    if (r.retain) bad(`${r.type} ${r.name}: retainOnDelete (nothing outlives make destroy: the account root removes the operator identities too)`);
    if (r.deletedWith !== "") bad(`${r.type} ${r.name}: deletedWith ${r.deletedWith.split("::").slice(-2).join("::")} (its provider's Delete would never run when that resource goes too: nothing outlives make destroy)`);
    if (r.i.region !== undefined && r.i.region !== REGION) bad(`${r.type} ${r.name}: region ${json(r.i.region)}, not ${REGION}`);
    if (r.type.startsWith("pulumi:providers:")) {
        for (const k of userKeys(r.i)) if (!PROVIDER_INPUTS.includes(k)) bad(`provider ${r.name}: input ${k} is outside the allowlist (${json(r.i[k]).slice(0, 200)})`);
        if (r.i.region !== REGION) bad(`provider ${r.name}: region ${json(r.i.region)}, not ${REGION}`);
        continue;
    }
    const pkg = r.type.split(":")[0];
    const want = pinned.get(pkg);
    if (want === undefined || !r.provider.startsWith(`${want}::`)) bad(`${r.type} ${r.name}: provider ${r.provider.split("::").slice(0, -1).join("::") || "none"}, not ${want ?? `the pinned ${pkg} provider`}`);
}

// ---- helpers over the egress resources ----
const EMPTY: Res = { op: "", urn: "(missing)", type: "", name: "", custom: true, id: "", parent: "", provider: "", protect: false, retain: false, deletedWith: "", dependencies: [], i: {}, deps: {} };
const one = (type: string, name: string): Res => (found.get(type) ?? []).find((r) => r.name === name) ?? EMPTY;
const eq = (what: string, got: unknown, want: unknown) => { if (json(got) !== json(want)) bad(`${what}: ${json(got)}, expected ${json(want)}`); };
const present = (r: Res, k: string) => { if (r.i[k] === undefined || r.i[k] === null || r.i[k] === "") bad(`${r.type} ${r.name}: input ${k} missing`); };
/**
 * `r` has no input but `allowed`, an empty list counting as none, and what the provider's Check adds to every resource by itself:
 * `region`, which is held to ours above, and `tagsAll`, which is the tags (the provider has no default tags).
 */
const nothingBut = (r: Res, allowed: readonly string[], why: string) => {
    const tags = (v: unknown) => json(canon(Object.fromEntries(Object.entries((v ?? {}) as object).filter(([k]) => k !== "__defaults"))));
    for (const k of userKeys(r.i)) {
        const v = r.i[k];
        if (allowed.includes(k) || k === "region" || (Array.isArray(v) && v.length === 0)) continue;
        if (k !== "tagsAll") bad(`${r.type} ${r.name}: input ${k} must be unset (${why})`);
        else if (tags(v) !== tags(r.i.tags)) bad(`${r.type} ${r.name}: tagsAll ${json(v)} is not its tags ${json(r.i.tags)}`);
    }
};
const absent = (r: Res, keys: string[]) => { for (const k of keys) if (set(r.i[k])) bad(`${r.type} ${r.name}: input ${k} must be unset, got ${json(r.i[k])}`); };
/** `prop` depends on exactly these resources (by URN), and, where both are known, its value is their id (not for an ARN). */
const ref = (r: Res, prop: string, targets: Res[], byValue = true) => {
    const deps = (r.deps[prop] ?? []).slice().sort();
    const want = targets.map((t) => t.urn).sort();
    if (json(deps) !== json(want)) bad(`${r.type} ${r.name}: ${prop} depends on ${deps.length > 0 ? deps.map((u) => u.split("::").slice(-2).join("::")).join(", ") : "nothing"}, expected ${want.map((u) => u.split("::").slice(-2).join("::")).join(", ")}`);
    const v = r.i[prop];
    const values = Array.isArray(v) ? v : [v];
    if (byValue && targets.length === 1 && known(targets[0].id)) {
        for (const x of values) if (known(x) && x !== targets[0].id) bad(`${r.type} ${r.name}: ${prop} ${x} is not ${targets[0].type} ${targets[0].name} (${targets[0].id})`);
    }
};

const T = {
    vpc: "aws:ec2/vpc:Vpc", dhcp: "aws:ec2/vpcDhcpOptions:VpcDhcpOptions", dhcpAssoc: "aws:ec2/vpcDhcpOptionsAssociation:VpcDhcpOptionsAssociation",
    igw: "aws:ec2/internetGateway:InternetGateway", eigw: "aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway",
    peering: "aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter", subnet: "aws:ec2/subnet:Subnet", rt: "aws:ec2/routeTable:RouteTable",
    rta: "aws:ec2/routeTableAssociation:RouteTableAssociation", nacl: "aws:ec2/networkAcl:NetworkAcl", naclAssoc: "aws:ec2/networkAclAssociation:NetworkAclAssociation",
    defaultSg: "aws:ec2/defaultSecurityGroup:DefaultSecurityGroup", sg: "aws:ec2/securityGroup:SecurityGroup",
    ingress: "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", egress: "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule",
    instance: "aws:ec2/instance:Instance", profile: "aws:iam/instanceProfile:InstanceProfile", role: "aws:iam/role:Role", rolePolicy: "aws:iam/rolePolicy:RolePolicy",
    attachment: "aws:iam/rolePolicyAttachment:RolePolicyAttachment", parameter: "aws:ssm/parameter:Parameter", logGroup: "aws:cloudwatch/logGroup:LogGroup",
    connector: "aws-native:lambda:NetworkConnector", budget: "aws:budgets/budget:Budget",
    user: "aws:iam/user:User", policy: "aws:iam/policy:Policy", userAttachment: "aws:iam/userPolicyAttachment:UserPolicyAttachment", document: "aws:ssm/document:Document",
    fwList: "aws:route53/resolverFirewallDomainList:ResolverFirewallDomainList", fwGroup: "aws:route53/resolverFirewallRuleGroup:ResolverFirewallRuleGroup",
    fwRule: "aws:route53/resolverFirewallRule:ResolverFirewallRule", fwAssoc: "aws:route53/resolverFirewallRuleGroupAssociation:ResolverFirewallRuleGroupAssociation",
    fwConfig: "aws:route53/resolverFirewallConfig:ResolverFirewallConfig", queryLog: "aws:route53/resolverQueryLogConfig:ResolverQueryLogConfig",
    queryLogAssoc: "aws:route53/resolverQueryLogConfigAssociation:ResolverQueryLogConfigAssociation",
    // S9.
    endpoint: "aws:ec2/vpcEndpoint:VpcEndpoint", bucket: "aws:s3/bucket:Bucket", versioning: "aws:s3/bucketVersioning:BucketVersioning",
    encryption: "aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration", ownership: "aws:s3/bucketOwnershipControls:BucketOwnershipControls",
    publicAccess: "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", lifecycle: "aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration",
    bucketPolicy: "aws:s3/bucketPolicy:BucketPolicy",
    // S13.
    eip: "aws:ec2/eip:Eip", eipAssoc: "aws:ec2/eipAssociation:EipAssociation", object: "aws:s3/bucketObjectv2:BucketObjectv2",
    // microvm61b.
    trustAnchor: "aws:rolesanywhere/trustAnchor:TrustAnchor", workersProfile: "aws:rolesanywhere/profile:Profile",
    // The messenger.
    table: "aws:dynamodb/table:Table",
};

// ---- IAM: role-level policy inputs refused, every document exactly the policies.ts function's output ----
const CREATING = new Set(["create", "replace", "create-replacement"]);
const known_ = (v: unknown) => v !== undefined && v !== null && v !== UNKNOWN;
const canon = (v: unknown): unknown => Array.isArray(v) ? v.map(canon)
    : v !== null && typeof v === "object" ? Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])])) : v;
// The artifacts bucket by its name (S9: the transcripts bucket is the inventory's other bucket).
const bucketRes = (found.get("aws:s3/bucket:Bucket") ?? []).find((r) => r.name === BUCKET_PREFIX) ?? EMPTY;
const bucketName = [bucketRes.i.bucket, bucketRes.id].find((v) => known(v));
const idOf = (r: Res) => (known(r.id) ? r.id : undefined);
/**
 * The egress connector's ARN as the plan knows it: a Cloud Control resource's id is its primary identifier, which for
 * AWS::Lambda::NetworkConnector is the ARN. An id of another shape is reported rather than pasted into the expected
 * document, where it would surface as an unexplained statement mismatch.
 */
const connectorArnOf = (): string | undefined => {
    const id = idOf(one(T.connector, cfg.connectorName));
    if (id === undefined) return undefined;
    if (typeof id !== "string" || !id.startsWith(`arn:aws:lambda:${REGION}:`) || !id.includes(":network-connector:")) {
        bad(`aws-native:lambda:NetworkConnector ${cfg.connectorName}: its id ${json(id).slice(0, 120)} is not a connector ARN, so runtimePolicy's ReadTheEgressConnector cannot be compared`);
        return undefined;
    }
    return id;
};
const names: Names = {
    accountId, region: REGION, bucket: typeof bucketName === "string" ? bucketName : `${UNKNOWN}`, imageName: image.imageName, logGroup: image.logGroup,
    egress: {
        ...stackEgressNames(cfg, way),
        vmSubnetId: idOf((found.get("aws:ec2/subnet:Subnet") ?? []).find((r) => r.name === NET.vms) ?? EMPTY) ?? UNKNOWN,
        vmSecurityGroupId: idOf((found.get("aws:ec2/securityGroup:SecurityGroup") ?? []).find((r) => r.name === cfg.vmSecurityGroupName) ?? EMPTY) ?? UNKNOWN,
        // The connector's ARN, which the runtime policy names (S7 D5). On an existing stack it is the connector's
        // own id in oldState; while the connector is being created it is unknown, the one case iamDoc accepts.
        connectorArn: connectorArnOf() ?? UNKNOWN,
        // The proxy instance's id, which the ops policy names (S8 operators): likewise its oldState id, unknown only
        // while the instance is created or replaced (then so is the ops policy's document, which iamDoc accepts).
        proxyInstanceId: idOf(one(T.instance, NET.instance)) ?? UNKNOWN,
        // S13: the relay instance's id, which the ops policy names too (Instances), the same way: of two relays, the private one's.
        relayInstanceId: idOf(one(T.instance, parts.server ? NET.privateRelay : NET.relayInstance)) ?? UNKNOWN,
    },
    // S9: the transcripts bucket (the account's), and the S3 gateway endpoint's id, which the bucket policy names: its
    // oldState id on an existing stack, unknown only while the endpoint is created (then so is the bucket policy).
    transcriptsBucket: transcriptsBucketName(accountId),
    s3EndpointId: idOf(one(T.endpoint, NET.s3Endpoint)) ?? UNKNOWN,
    messenger,
};
/**
 * `prop` of `r` is the document `fn` builds. An unknown value is accepted only while a resource the value depends on
 * is being created or replaced (the first deploy's bucket, VM subnet and VM security group); anywhere else it is
 * refused. Never because `r` itself is created: a document never depends on its own resource, so it is known on the
 * deploy that adds a policy to an existing stack, and accepting an unknown one there would pass it uncompared.
 */
const iamDoc = (r: Res, prop: string, fn: string, want: () => PolicyDocument) => {
    const v = r.i[prop];
    if (r === EMPTY) return;
    if (!known_(v)) {
        const creating = (r.deps[prop] ?? []).some((u) => CREATING.has(byUrn.get(u)?.op ?? ""));
        if (!creating) bad(`${r.type} ${r.name}: ${prop} is unknown on a ${r.op} step whose inputs all exist: cannot prove it is ${fn}()`);
        return;
    }
    let got: { Statement?: { Sid?: string }[] };
    try {
        got = typeof v === "string" ? JSON.parse(v) : (v as typeof got);
    } catch {
        bad(`${r.type} ${r.name}: ${prop} is not JSON`);
        return;
    }
    const expected = want();
    if (json(canon(got)) === json(canon(expected))) return;
    const sids = (d: { Statement?: { Sid?: string }[] }) => (d.Statement ?? []).map((st) => st.Sid ?? "(no Sid)");
    const extra = sids(got).filter((x) => !sids(expected).includes(x));
    const gone = sids(expected).filter((x) => !sids(got).includes(x));
    bad(`${r.type} ${r.name}: ${prop} is not policies.ts ${fn}()${extra.length > 0 ? `; extra statements ${extra.join(", ")}` : ""}${gone.length > 0 ? `; missing ${gone.join(", ")}` : ""}${extra.length + gone.length === 0 ? "; a statement differs" : ""}`);
};
const roles = new Map<string, (n: Names) => PolicyDocument>([
    [BUILD_ROLE_NAME, lambdaTrustPolicy], [EXECUTION_ROLE_NAME, lambdaTrustPolicy], [cfg.proxyRoleName, proxyTrustPolicy], [cfg.operatorRoleName, operatorTrustPolicy],
    [RELAY_ROLE_NAME, relayTrustPolicy], [MESSENGER_ROLE_NAME, messengerTrustPolicy],
]);
for (const r of found.get("aws:iam/role:Role") ?? []) {
    for (const k of ["managedPolicyArns", "inlinePolicies", "permissionsBoundary"]) {
        if (r.i[k] !== undefined && r.i[k] !== null) bad(`aws:iam/role:Role ${r.name}: ${k} must be unset (grants come only from the policies.ts documents), got ${json(r.i[k]).slice(0, 200)}`);
    }
    const trustFn = roles.get(r.name);
    if (trustFn !== undefined) iamDoc(r, "assumeRolePolicy", trustFn.name, () => trustFn(names));
}
const roleRes = (n: string) => (found.get("aws:iam/role:Role") ?? []).find((r) => r.name === n) ?? EMPTY;
// The operator role's Deny names the VM subnet and security group: on an existing stack their ids come from oldState
// (idOf) and the document is compared, on the deploy that creates the Deny too; it is unknown only while a resource
// its document depends on (the bucket, the VM subnet or the VM security group) is being created or replaced, the one
// case iamDoc accepts.
const inline = new Map<string, [string, (n: Names) => PolicyDocument]>([
    [BUILD_ROLE_NAME, [BUILD_ROLE_NAME, buildRolePolicy]], [EXECUTION_ROLE_NAME, [EXECUTION_ROLE_NAME, executionRolePolicy]], [cfg.proxyRoleName, [cfg.proxyRoleName, proxyRolePolicy]],
    [cfg.operatorRoleName, [cfg.operatorRoleName, operatorRolePolicy]], [RELAY_ROLE_NAME, [RELAY_ROLE_NAME, relayRolePolicy]],
    [MESSENGER_ROLE_NAME, [MESSENGER_ROLE_NAME, messengerRolePolicy]],
]);
for (const r of found.get("aws:iam/rolePolicy:RolePolicy") ?? []) {
    const entry = inline.get(r.name);
    if (entry === undefined) continue;
    ref(r, "role", [roleRes(entry[0])]);
    iamDoc(r, "policy", entry[1].name, () => entry[1](names));
    if (r.name !== cfg.operatorRoleName) continue;
    // Which ids the Deny is built from, by URN: in a fresh stack's preview its document is unknown (accepted above
    // while the subnet and the group are created), and preview-scratch's existing-stack copies render it from
    // policies.ts, so a program passing the proxy subnet's or group's id would pass both. A subset, not ref(): names
    // brings the bucket too.
    const deps = r.deps.policy ?? [];
    const short = (x: Res) => x.urn.split("::").slice(-2).join("::");
    const missing = [one(T.subnet, NET.vms), one(T.sg, cfg.vmSecurityGroupName)].filter((x) => x !== EMPTY && !deps.includes(x.urn));
    const wrong = [one(T.subnet, NET.proxy), one(T.sg, cfg.proxySecurityGroupName)].filter((x) => x !== EMPTY && deps.includes(x.urn));
    if (missing.length > 0) bad(`${r.type} ${r.name}: policy does not depend on ${missing.map(short).join(" or ")} (operatorRolePolicy's NotResource names the VM subnet and the VM security group)`);
    if (wrong.length > 0) bad(`${r.type} ${r.name}: policy depends on ${wrong.map(short).join(" and ")} (operatorRolePolicy's NotResource names the VM subnet and the VM security group only)`);
}
for (const r of found.get("aws:iam/userPolicy:UserPolicy") ?? []) {
    if (r.name !== RUNTIME_POLICY_NAME) continue;
    ref(r, "user", [(found.get("aws:iam/user:User") ?? []).find((u) => u.name === RUNTIME_USER_NAME) ?? EMPTY]);
    // By value too wherever it is known (a stack's plan, or a literal in a fresh one), as the attachments' users below: on
    // another user (ai-env-ops, say) the runtime grants would follow it (RunMicrovm, the shell token, PassRole).
    if (known(r.i.user) && r.i.user !== RUNTIME_USER_NAME) bad(`${r.type} ${r.name}: user ${r.i.user} is not ${RUNTIME_USER_NAME}`);
    iamDoc(r, "policy", "runtimePolicy", () => runtimePolicy(names));
    // ReadTheEgressConnector names the connector (S7 D5), so the document must be built from that resource: a program
    // naming any other connector, or a wildcard, would not depend on it. As with the operator role's Deny, the
    // dependency is what a fresh stack's preview can be held to, where the document itself is still unknown.
    const conn = one(T.connector, cfg.connectorName);
    if (conn !== EMPTY && !(r.deps.policy ?? []).includes(conn.urn)) {
        bad(`${r.type} ${r.name}: policy does not depend on ${conn.urn.split("::").slice(-2).join("::")} (runtimePolicy's ReadTheEgressConnector names the egress connector)`);
    }
}
const managed = new Map<string, (n: Names) => PolicyDocument>([
    [DEPLOY_POLICY_NAME, deployPolicy], [DEPLOY_EGRESS_POLICY_NAME, deployEgressPolicy], [DEPLOY_DNS_POLICY_NAME, deployDnsPolicy],
    [DEPLOYER_POLICY_NAME, deployerPolicy], [OPS_POLICY_NAME, opsPolicy],
]);
for (const r of found.get("aws:iam/policy:Policy") ?? []) {
    const fn = managed.get(r.name);
    if (fn !== undefined) iamDoc(r, "policy", fn.name, () => fn(names));
}

// ---- microvm61b: the workers' trust anchor, roles and profile (workers.ts) ----
if (workers.workers.length > 0) {
    const short = (x: Res) => x.urn.split("::").slice(-2).join("::");
    const record = (v: unknown) => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
    // An input left out, or set to an empty list (what grants nothing), is unset.
    const others = (o: Record<string, unknown>, allowed: readonly string[]) => userKeys(o).filter((k) => !allowed.includes(k) && !(Array.isArray(o[k]) && (o[k] as unknown[]).length === 0));
    // The anchor: the relay CA's certificate bundle, exactly the relayCaPem file, enabled, nothing else (no notification
    // settings but AWS's own). Its ARN, which each worker role's trust names, is its oldState id's on a stack that has it.
    const anchor = one(T.trustAnchor, WORKERS_RESOURCE);
    let anchorArn: string | undefined;
    if (anchor !== EMPTY) {
        nothingBut(anchor, ["name", "enabled", "source", "tags"], "the relay CA's certificate, enabled, and nothing else");
        eq("workers trust anchor name", anchor.i.name, WORKERS_RESOURCE);
        eq("workers trust anchor enabled", anchor.i.enabled, true);
        const source = record(anchor.i.source), data = record(source.sourceData);
        eq("workers trust anchor sourceType", source.sourceType, "CERTIFICATE_BUNDLE");
        for (const k of others(source, ["sourceType", "sourceData"])) bad(`${anchor.type} ${anchor.name}: source.${k} must be unset`);
        for (const k of others(data, ["x509CertificateData"])) bad(`${anchor.type} ${anchor.name}: source.sourceData.${k} must be unset (the relay CA's certificate alone)`);
        if (data.x509CertificateData !== workers.relayCaPem) bad(`${anchor.type} ${anchor.name}: source.sourceData.x509CertificateData is not ${workers.relayCaPemFile} (relayCaPem), the relay CA's certificate`);
        if (known(anchor.id)) {
            // AWS's trust anchor ids (bridge/infra.rs is_rolesanywhere_arn): reported rather than pasted into the documents.
            if (/^[a-f0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}$/.test(anchor.id)) anchorArn = rolesAnywhereArn(names, "trust-anchor", anchor.id);
            else bad(`${anchor.type} ${anchor.name}: its id ${json(anchor.id).slice(0, 80)} is not a trust anchor id, so the workers' trust cannot be compared`);
        }
    }
    // Each worker's role: its trust built from the anchor (by URN), workerTrustPolicy for the anchor's ARN once the anchor
    // exists; while the anchor is created or replaced its ARN is unknown, and so must the trust be (known, it was built
    // from something else). Its inline policy: workerRolePolicy, built from the account alone, so always compared.
    const roles = workers.workers.map((w) => one(T.role, workerRoleName(w.id)));
    workers.workers.forEach((w, i) => {
        const role = roles[i];
        if (role !== EMPTY && anchor !== EMPTY) {
            if (!(role.deps.assumeRolePolicy ?? []).includes(anchor.urn)) bad(`${role.type} ${role.name}: assumeRolePolicy does not depend on ${short(anchor)} (workerTrustPolicy's aws:SourceArn names the trust anchor)`);
            if (anchorArn !== undefined) {
                const arn = anchorArn;
                iamDoc(role, "assumeRolePolicy", "workerTrustPolicy", () => workerTrustPolicy(arn, w.id));
            } else if (known_(role.i.assumeRolePolicy)) {
                bad(`${role.type} ${role.name}: assumeRolePolicy is known while the trust anchor's ARN is not (a ${anchor.op} step): it is not built from the anchor (workerTrustPolicy's aws:SourceArn)`);
            } else if (!CREATING.has(anchor.op)) {
                bad(`${role.type} ${role.name}: assumeRolePolicy is unknown, and so is the ARN of the trust anchor, on its ${anchor.op} step: cannot prove it is workerTrustPolicy()`);
            }
        }
        const policy = one(T.rolePolicy, workerRoleName(w.id));
        if (policy === EMPTY) return;
        ref(policy, "role", [role]);
        iamDoc(policy, "policy", "workerRolePolicy", () => workerRolePolicy(names, w.id, w.cidrs));
    });
    // The profile: 900 s sessions of exactly the workers' roles, in the settings' order, by URN and, where known, by value (an
    // ARN unknown only while its role is created or replaced); no session policy, managed policy or instance property.
    const profile = one(T.workersProfile, WORKERS_RESOURCE);
    if (profile !== EMPTY) {
        nothingBut(profile, ["name", "enabled", "durationSeconds", "roleArns", "tags"], "the workers' roles' own policies are what a session may do");
        eq("workers profile name", profile.i.name, WORKERS_RESOURCE);
        eq("workers profile enabled", profile.i.enabled, true);
        eq("workers profile durationSeconds", profile.i.durationSeconds, WORKER_SESSION_SECONDS);
        ref(profile, "roleArns", roles, false);
        const want = workers.workers.map((w) => roleArn(names, workerRoleName(w.id)));
        const arns = profile.i.roleArns;
        if (arns === UNKNOWN) {
            if (!roles.some((r) => CREATING.has(r.op))) bad(`${profile.type} ${profile.name}: roleArns is unknown while no worker role is created or replaced: cannot prove it is exactly the workers' roles`);
        } else if (!Array.isArray(arns) || arns.length !== want.length) {
            bad(`${profile.type} ${profile.name}: roleArns ${json(arns)} is not exactly the workers' roles (${want.join(", ")})`);
        } else {
            arns.forEach((a, i) => {
                if (known(a)) {
                    if (a !== want[i]) bad(`${profile.type} ${profile.name}: roleArns[${i}] ${a} is not ${want[i]}`);
                } else if (!CREATING.has(roles[i].op)) {
                    bad(`${profile.type} ${profile.name}: roleArns[${i}] is unknown while ${workerRoleName(workers.workers[i].id)} is neither created nor replaced: cannot prove it is that role`);
                }
            });
        }
    }
    // Their rights first (the critic's finding 4): each created or replaced after ai-env-deploy-dns (the deployer's Roles
    // Anywhere rights and PassWorkerRoles) and ai-env-ops (WriteParameters), as workers.ts's dependsOn says.
    const rights = [one(T.policy, DEPLOY_DNS_POLICY_NAME), one(T.policy, OPS_POLICY_NAME)].filter((p) => p !== EMPTY);
    for (const r of [anchor, profile, ...roles]) {
        if (r === EMPTY || !CREATING.has(r.op)) continue;
        const before = rights.filter((p) => !r.dependencies.includes(p.urn));
        if (before.length > 0) bad(`${r.type} ${r.name}: a ${r.op} step that does not depend on ${before.map(short).join(", ")} (workers.ts makes it after the policies that let the deployer make it and ops push its config)`);
    }
}

// ---- the budget ----
const budget = (found.get(T.budget) ?? [])[0] ?? EMPTY;
const filters = (budget.i.costFilters ?? []) as { name?: string; values?: string[] }[];
eq("budget cost filters", filters.map((f) => f.name), ["Service", "Region"]);
eq("budget Service values", (filters.find((f) => f.name === "Service") ?? {}).values, messenger ? [...BUDGET_SERVICES, ...MESSENGER_BUDGET_SERVICES] : BUDGET_SERVICES);
eq("budget Region values", (filters.find((f) => f.name === "Region") ?? {}).values, [REGION]);

// ---- the network ----
const vpc = one(T.vpc, NET.vpc);
eq("VPC cidrBlock", vpc.i.cidrBlock, cfg.vpcCidr);
const dnsAttrs = checkVpcDns(cfg, vpc.i.enableDnsSupport, vpc.i.enableDnsHostnames);
if (dnsAttrs) bad(`VPC: ${dnsAttrs}`);
// Its IPv6 block is Amazon's; the deployer's right to it comes in the same deploy (egress.ts waits for the policy).
eq("VPC assignGeneratedIpv6CidrBlock", vpc.i.assignGeneratedIpv6CidrBlock, true);
absent(vpc, ["ipv6CidrBlock", "ipv6IpamPoolId", "ipv4IpamPoolId", "ipv6NetmaskLength"]);
const blockRights = one(T.policy, DEPLOY_DNS_POLICY_NAME);
if (vpc !== EMPTY && vpc.op !== "same" && !vpc.dependencies.includes(blockRights.urn)) {
    bad(`${vpc.type} ${vpc.name}: a ${vpc.op} step that does not depend on ${DEPLOY_DNS_POLICY_NAME} (its new version gives the deployer the right to the VPC's IPv6 block)`);
}
// The block of a VPC that stays, as the last deploy read it; empty before the deploy that gives it one.
const vpcStep = (plan.steps ?? []).find((s) => s.urn === vpc.urn && (s.op === "same" || s.op === "update"));
const block = vpcStep?.oldState?.outputs?.ipv6CidrBlock;
let v6: Ipv6Plan | undefined;
try {
    v6 = known(block) ? ipv6Plan(block) : undefined;
} catch (e) {
    bad(`VPC: ${(e as Error).message}`);
}
/** `v`, read in `prop` of `r`, is what ipv6Plan makes of the VPC's block. `alone`: that value is all that the input is built from. */
const fromBlock = (r: Res, prop: string, v: unknown, want: string | undefined, alone = true) => {
    if (alone) ref(r, prop, [vpc], false);
    else if (!(r.deps[prop] ?? []).includes(vpc.urn)) bad(`${r.type} ${r.name}: ${prop} does not depend on the VPC, whose IPv6 block it is of`);
    if (v === UNKNOWN) {
        if (!CREATING.has(vpc.op) && vpc.op !== "update") bad(`${r.type} ${r.name}: ${prop} is unknown while the VPC is neither created, replaced nor updated: cannot prove it is of its IPv6 block`);
    } else if (!known(v) || v !== want) bad(`${r.type} ${r.name}: ${prop} ${json(v)} is not ${want ?? "of the VPC's IPv6 block, which the plan does not know"}`);
};
/** The network of a rule of the VMs' group or NACL: the private relay's IPv6 address as RELAY6, the spec's word for it. */
const vmPeer = (r: Res, prop: string, v4: unknown, network6: unknown, alone: boolean): string | undefined => {
    if (set(v4) || !parts.vmIpv6 || !(network6 === UNKNOWN || (typeof network6 === "string" && network6.endsWith("/128")))) return cidrOf(v4, network6);
    fromBlock(r, prop, network6, v6 && `${v6.address}/128`, alone);
    return RELAY6;
};
/** A step that makes or changes `r` comes after the policy that gives the deployer the right to it. */
const afterRights = (r: Res) => {
    if (r !== EMPTY && r.op !== "same" && !r.dependencies.includes(blockRights.urn)) bad(`${r.type} ${r.name}: a ${r.op} step that does not depend on ${DEPLOY_DNS_POLICY_NAME} (its new version gives the deployer the right to it)`);
};
const dhcp = one(T.dhcp, NET.dhcp);
eq("DHCP domainNameServers", dhcp.i.domainNameServers, cfg.resolvers);
absent(dhcp, ["domainName", "ntpServers", "netbiosNameServers", "netbiosNodeType"]);
const dhcpAssoc = one(T.dhcpAssoc, NET.dhcp);
ref(dhcpAssoc, "vpcId", [vpc]);
ref(dhcpAssoc, "dhcpOptionsId", [dhcp]);
const igw = one(T.igw, NET.igw);
ref(igw, "vpcId", [vpc]);

// The private relay's way out, over IPv6 and for connections from inside alone; and our side of the connection that the
// bastion's network asked for, exactly the one of the settings.
const eigw = one(T.eigw, NET.eigw);
ref(eigw, "vpcId", [vpc]);
afterRights(eigw);
const accepter = one(T.peering, NET.bastion);
if (way.bastion !== undefined) {
    eq("the bastion's connection vpcPeeringConnectionId", accepter.i.vpcPeeringConnectionId, way.bastion.peering);
    eq("the bastion's connection autoAccept", accepter.i.autoAccept, true);
    nothingBut(accepter, ["vpcPeeringConnectionId", "autoAccept", "tags"], "the bastion's connection, accepted, and nothing else");
    afterRights(accepter);
}

const RT_KEYS: readonly RtKey[] = ["proxy", "vms", "relay"];
const byTable = <X>(f: (t: RtKey) => X): Record<RtKey, X> => ({ proxy: f("proxy"), vms: f("vms"), relay: f("relay") });
const subnets = byTable((t) => one(T.subnet, NET[t])), tables = byTable((t) => one(T.rt, NET[t])), associations = byTable((t) => one(T.rta, NET[t]));
const subnetCidrs: Record<RtKey, string> = { proxy: cfg.proxySubnetCidr, vms: cfg.vmSubnetCidr, relay: cfg.relaySubnetCidr };
/** What a route may lead to: its input, and the resource that it must be. */
const targets: readonly [RouteTarget, string, Res][] = [["igw", "gatewayId", igw], ["eigw", "egressOnlyGatewayId", eigw], ["peering", "vpcPeeringConnectionId", accepter]];
const leads: Record<RtKey, Res[]> = { proxy: [igw], vms: [], relay: [eigw, ...(way.bastion === undefined ? [] : [accepter])] };
for (const t of RT_KEYS) {
    const s = subnets[t];
    const own6 = t === "proxy" ? undefined : t;
    eq(`subnet ${s.name} cidrBlock`, s.i.cidrBlock, subnetCidrs[t]);
    eq(`subnet ${s.name} availabilityZoneId`, s.i.availabilityZoneId, cfg.azId);
    eq(`subnet ${s.name} mapPublicIpOnLaunch`, s.i.mapPublicIpOnLaunch, false);
    absent(s, ["assignIpv6AddressOnCreation", "ipv6Native", "enableDns64", "mapCustomerOwnedIpOnLaunch", "customerOwnedIpv4Pool", "outpostArn", ...(own6 === undefined ? ["ipv6CidrBlock"] : [])]);
    if (own6 !== undefined) fromBlock(s, "ipv6CidrBlock", s.i.ipv6CidrBlock, v6?.[own6]);
    if (t !== "proxy") afterRights(s);
    ref(s, "vpcId", [vpc]);
    const rt = tables[t];
    ref(rt, "vpcId", [vpc]);
    absent(rt, ["propagatingVgws"]);
    const routes = Array.isArray(rt.i.routes) ? (rt.i.routes as Record<string, unknown>[]) : undefined;
    if (routes === undefined) bad(`route table ${rt.name}: routes must be an explicit list`);
    const specRoutes: RouteSpec[] = (routes ?? []).map((r) => {
        const to = cidrOf(r.cidrBlock, r.ipv6CidrBlock);
        const via = targets.filter(([, k]) => set(r[k]));
        if (to === undefined || via.length !== 1 || userKeys(r).length !== 2) {
            bad(`route table ${rt.name}: route ${json(r.cidrBlock ?? r.ipv6CidrBlock)} has ${userKeys(r).join(", ")} (exactly one network and one target, a gateway or the bastion's connection)`);
            return { cidr: String(to), target: "igw" };
        }
        const [lead, k, res] = via[0];
        if (known(r[k]) && known(res.id) && r[k] !== res.id) bad(`route table ${rt.name}: route ${to} ${k} ${String(r[k])} is not ${res.type} ${res.name} (${res.id})`);
        return { cidr: to, target: lead };
    });
    const rr = checkRoutes(t, specRoutes, way);
    if (rr) bad(`route table ${rt.name}: ${rr}`);
    ref(rt, "routes", leads[t]);
    const a = associations[t];
    ref(a, "subnetId", [s]);
    ref(a, "routeTableId", [rt]);
    absent(a, ["gatewayId"]);
}

const nacl = one(T.nacl, NET.vms);
ref(nacl, "vpcId", [vpc]);
absent(nacl, ["subnetIds"]);
const naclRules = (dir: "ingress" | "egress"): NaclRuleSpec[] => {
    const list = nacl.i[dir];
    if (!Array.isArray(list)) { bad(`network ACL ${nacl.name}: ${dir} must be an explicit list`); return []; }
    return (list as Record<string, unknown>[]).map((r) => {
        const other = userKeys(r).filter((k) => !["ruleNo", "protocol", "action", "cidrBlock", "ipv6CidrBlock", "fromPort", "toPort"].includes(k));
        if (other.length > 0) bad(`network ACL ${nacl.name}: ${dir} rule ${json(r.ruleNo)} has ${other.join(", ")}`);
        return { ruleNo: r.ruleNo, protocol: r.protocol, action: r.action, cidr: vmPeer(nacl, dir, r.cidrBlock, r.ipv6CidrBlock, true), fromPort: r.fromPort, toPort: r.toPort } as NaclRuleSpec;
    });
};
const naclProblem = checkNacl(cfg, naclRules("ingress"), naclRules("egress"), messenger, way);
if (naclProblem) bad(`network ACL ${nacl.name}: ${naclProblem}`);
const naclAssoc = one(T.naclAssoc, NET.vms);
ref(naclAssoc, "networkAclId", [nacl]);
ref(naclAssoc, "subnetId", [subnets.vms]);

// ---- security groups and their rules ----
const defaultSg = one(T.defaultSg, NET.defaultSecurityGroup);
ref(defaultSg, "vpcId", [vpc]);
eq("default SG ingress", defaultSg.i.ingress, []);
eq("default SG egress", defaultSg.i.egress, []);
const sgs = Object.fromEntries(SG_KEYS.map((k) => [k, one(T.sg, sgName(cfg, k))])) as Record<SgKey, Res>;
for (const k of sgKeys(spec)) {
    const g = sgs[k];
    eq(`SG ${g.name} name`, g.i.name, sgName(cfg, k));
    eq(`SG ${g.name} description`, g.i.description, SG_DESCRIPTIONS[k]);
    absent(g, ["ingress", "egress", "namePrefix"]);
    ref(g, "vpcId", [vpc]);
}
for (const r of [...(found.get(T.ingress) ?? []), ...(found.get(T.egress) ?? [])]) {
    const owner = ruleOwner(spec, r.name);
    if (owner === undefined) { bad(`${r.type} ${r.name}: belongs to no security group of the spec`); continue; }
    ref(r, "securityGroupId", [sgs[owner]]);
    absent(r, ["prefixListId"]);
    const peers = [r.i.cidrIpv4, r.i.cidrIpv6, r.i.referencedSecurityGroupId].filter(set).length;
    if (peers !== 1) { bad(`${r.type} ${r.name}: exactly one peer (cidrIpv4, cidrIpv6 or referencedSecurityGroupId)`); continue; }
    const from = owner === "vm" ? vmPeer(r, "cidrIpv6", r.i.cidrIpv4, r.i.cidrIpv6, true) : cidrOf(r.i.cidrIpv4, r.i.cidrIpv6);
    if (from === undefined && !set(r.i.referencedSecurityGroupId)) { bad(`${r.type} ${r.name}: cidrIpv6 takes ${ANYWHERE6} or one address (/128), and cidrIpv4 no IPv6, got ${json(r.i.cidrIpv6 ?? r.i.cidrIpv4)}`); continue; }
    if (r.i.toPort !== toPort({ protocol: r.i.ipProtocol as RuleSpec["protocol"], port: r.i.fromPort as number })) { bad(`${r.type} ${r.name}: one port only, got ${json(r.i.fromPort)}-${json(r.i.toPort)}`); continue; }
    if (set(r.i.referencedSecurityGroupId)) ref(r, "referencedSecurityGroupId", [sgs.vm]);
    else ref(r, "referencedSecurityGroupId", []);
    const rule: RuleSpec = {
        direction: r.type === T.ingress ? "ingress" : "egress", protocol: r.i.ipProtocol as RuleSpec["protocol"], port: r.i.fromPort as number,
        peer: from !== undefined ? { cidr: from } : { sg: "vm" }, description: "",
    };
    const p = checkRule(cfg, owner, rule, messenger, way);
    if (p) bad(`${r.type} ${r.name}: ${p}`);
}

// ---- the proxy ----
const profile = one(T.profile, cfg.proxyInstanceProfileName);
const proxyRole = one(T.role, cfg.proxyRoleName);
const operatorRole = one(T.role, cfg.operatorRoleName);
ref(profile, "role", [proxyRole]);
const inst = one(T.instance, NET.instance);
eq("instance privateIp", inst.i.privateIp, cfg.proxyIp);
eq("instance associatePublicIpAddress", inst.i.associatePublicIpAddress, true);
eq("instance instanceType", inst.i.instanceType, cfg.instanceType);
const md = (inst.i.metadataOptions ?? {}) as Record<string, unknown>;
eq("instance IMDS", [md.httpTokens, md.httpPutResponseHopLimit], ["required", 1]);
const root = (inst.i.rootBlockDevice ?? {}) as Record<string, unknown>;
eq("instance root volume", [root.volumeType, root.volumeSize, root.encrypted], ["gp3", 8, true]);
eq("instance credits", ((inst.i.creditSpecification ?? {}) as Record<string, unknown>).cpuCredits, "standard");
eq("instance userDataReplaceOnChange", inst.i.userDataReplaceOnChange, true);
if (inst.i.sourceDestCheck === false) bad("instance: sourceDestCheck must stay on");
for (const k of ["ami", "userData"]) present(inst, k);
absent(inst, ["keyName", "networkInterfaces", "ipv6AddressCount", "ipv6Addresses", "secondaryPrivateIps", "securityGroups", "launchTemplate"]);
ref(inst, "subnetId", [subnets.proxy]);
ref(inst, "vpcSecurityGroupIds", [sgs.proxy]);
eq("instance security groups", (Array.isArray(inst.i.vpcSecurityGroupIds) ? inst.i.vpcSecurityGroupIds : []).length, 1);
ref(inst, "iamInstanceProfile", [profile]);
const ssmAttachment = one(T.attachment, `${cfg.proxyRoleName}-ssm`);
eq("proxy managed policy", ssmAttachment.i.policyArn, SSM_INSTANCE_POLICY_ARN);
ref(ssmAttachment, "role", [proxyRole]);
const operatorAttachment = one(T.attachment, cfg.operatorRoleName);
eq("operator managed policy", operatorAttachment.i.policyArn, CONNECTOR_OPERATOR_POLICY_ARN);
ref(operatorAttachment, "role", [operatorRole]);
for (const p of PROXY_PARAMETERS) {
    const v = one(T.parameter, `ai-env-proxy-${p}`);
    eq(`parameter ${p} name`, v.i.name, `${cfg.parameterPrefix}/${p}`);
    eq(`parameter ${p} type/tier`, [v.i.type, v.i.tier], ["String", "Standard"]);
    present(v, "insecureValue");
    absent(v, ["value", "valueWo", "keyId"]);
    if (typeof v.i.insecureValue === "string" && Buffer.byteLength(v.i.insecureValue) > PARAMETER_MAX_BYTES) bad(`parameter ${p}: over ${PARAMETER_MAX_BYTES} bytes`);
}
const squid = String(one(T.parameter, "ai-env-proxy-squid.conf").i.insecureValue ?? "");
if (!squid.includes(`${cfg.proxyIp}:${cfg.proxyPort}`) || !squid.includes(cfg.vmSubnetCidr)) bad("parameter squid.conf: the proxy address or the VM subnet is not rendered in");
const squidGroup = one(T.logGroup, NET.logGroup);
eq("squid log group", [squidGroup.i.name, squidGroup.i.retentionInDays], [cfg.logGroup, cfg.logRetentionDays]);

// ---- S13: what both relays share ----
const relayRole = one(T.role, RELAY_ROLE_NAME);
const relayProfile = one(T.profile, RELAY_INSTANCE_PROFILE_NAME);
ref(relayProfile, "role", [relayRole]);
const relaySsm = one(T.attachment, `${RELAY_ROLE_NAME}-ssm`);
eq("relay managed policy", relaySsm.i.policyArn, SSM_INSTANCE_POLICY_ARN);
ref(relaySsm, "role", [relayRole]);
const relayGroup = one(T.logGroup, NET.relayLogGroup);
eq("relay log group", [relayGroup.i.name, relayGroup.i.retentionInDays], [cfg.relayLogGroup, cfg.relayLogRetentionDays]);

// ---- the old relay: every step on its parts is judged above; here its address, its group and its profile, as its state has them ----
const oldInst = one(T.instance, NET.relayInstance);
if (parts.old) {
    eq("old relay instance privateIp", oldInst.i.privateIp, cfg.relayIp);
    ref(oldInst, "subnetId", [subnets.proxy]);
    ref(oldInst, "vpcSecurityGroupIds", [sgs.relay]);
    ref(oldInst, "iamInstanceProfile", [relayProfile]);
    absent(oldInst, ["keyName", "networkInterfaces", "ipv6AddressCount", "ipv6Addresses", "secondaryPrivateIps", "securityGroups", "launchTemplate"]);
    // Its Elastic IP: a VPC address; the association binds exactly it to the old relay (by URN, and by value where known: a
    // VPC address's id is its allocation id).
    const eip = one(T.eip, NET.relayEip), eipAssoc = one(T.eipAssoc, NET.relayEip);
    eq("relay EIP domain", eip.i.domain, "vpc");
    ref(eipAssoc, "allocationId", [eip]);
    ref(eipAssoc, "instanceId", [oldInst]);
}

// ---- the private relay, as the proxy is checked, but never with a public address ----
const relayInst = one(T.instance, NET.privateRelay);
/** An input that is not known yet: accepted only while what it is built from is created or replaced, or the VPC gets its IPv6 block. */
const notYet = (r: Res, prop: string) => r.i[prop] === UNKNOWN && (r.deps[prop] ?? []).some((u) => CREATING.has(byUrn.get(u)?.op ?? "") || (u === vpc.urn && vpc.op === "update"));
if (parts.server) {
    eq("private relay instance privateIp", relayInst.i.privateIp, cfg.relayPrivateIp);
    eq("private relay instance associatePublicIpAddress", relayInst.i.associatePublicIpAddress, false);
    eq("private relay instance instanceType", relayInst.i.instanceType, cfg.privateRelayInstanceType);
    const relayMd = (relayInst.i.metadataOptions ?? {}) as Record<string, unknown>;
    eq("private relay instance IMDS", [relayMd.httpTokens, relayMd.httpPutResponseHopLimit], ["required", 1]);
    const relayRoot = (relayInst.i.rootBlockDevice ?? {}) as Record<string, unknown>;
    eq("private relay instance root volume", [relayRoot.volumeType, relayRoot.volumeSize, relayRoot.encrypted], ["gp3", 8, true]);
    eq("private relay instance credits", ((relayInst.i.creditSpecification ?? {}) as Record<string, unknown>).cpuCredits, "standard");
    eq("private relay instance userDataReplaceOnChange", relayInst.i.userDataReplaceOnChange, true);
    if (relayInst.i.sourceDestCheck === false) bad("private relay instance: sourceDestCheck must stay on");
    for (const k of ["ami", "userData"]) present(relayInst, k);
    absent(relayInst, ["keyName", "networkInterfaces", "ipv6AddressCount", "secondaryPrivateIps", "securityGroups", "launchTemplate"]);
    // One address; the whole list is unknown while the VPC's block is.
    const relayV6 = relayInst.i.ipv6Addresses;
    fromBlock(relayInst, "ipv6Addresses", Array.isArray(relayV6) && relayV6.length === 1 ? relayV6[0] : relayV6, v6?.address);
    ref(relayInst, "subnetId", [subnets.relay]);
    ref(relayInst, "vpcSecurityGroupIds", [sgs.private]);
    eq("private relay instance security groups", (Array.isArray(relayInst.i.vpcSecurityGroupIds) ? relayInst.i.vpcSecurityGroupIds : []).length, 1);
    ref(relayInst, "iamInstanceProfile", [relayProfile]);
    // Its first boot needs its way to S3 and its rights.
    const early = [associations.relay, one(T.endpoint, NET.s3Endpoint), one(T.rolePolicy, RELAY_ROLE_NAME)].filter((r) => r !== EMPTY && !relayInst.dependencies.includes(r.urn));
    if (relayInst !== EMPTY && early.length > 0) bad(`${relayInst.type} ${relayInst.name}: does not depend on ${early.map((r) => r.urn.split("::").slice(-2).join("::")).join(", ")} (its first boot fetches its files through them)`);
}
// Its boot script (LD-R56): one object of the artifacts bucket, keyed by its content's hash, holding its content and no
// other property of its type; and the instance that fetches it: depending on it, its user data the rendering of
// user-data.sh next to --egress-config for that key and hash (a replaced object runs nothing). Unknown only while what
// it is built from (the artifacts bucket, the VPC's IPv6 block) is created or changed.
const relayBoot = one(T.object, NET.privateRelayBoot);
if (relayBoot !== EMPTY) {
    ref(relayBoot, "bucket", [bucketRes]);
    const { key: bootKey, content } = relayBoot.i;
    const later = notYet(relayBoot, "key") && notYet(relayBoot, "content");
    if (!later && !(typeof bootKey === "string" && RELAY_BOOT_KEY_RE.test(bootKey))) bad(`private relay boot key: ${json(bootKey)} is not relay/ai-env-relay-boot-<sha256[:16]>`);
    eq("private relay boot contentType", relayBoot.i.contentType, "text/x-shellscript");
    absent(relayBoot, ["source", "contentBase64", "sourceHash", "etag", "acl", "bucketKeyEnabled", "cacheControl", "checksumAlgorithm", "contentDisposition", "contentEncoding", "contentLanguage",
        "forceDestroy", "kmsKeyId", "metadata", "objectLockLegalHoldStatus", "objectLockMode", "objectLockRetainUntilDate", "overrideProvider", "serverSideEncryption", "storageClass", "websiteRedirect"]);
    if (relayInst !== EMPTY && !relayInst.dependencies.includes(relayBoot.urn)) bad(`${relayInst.type} ${relayInst.name}: does not depend on ${relayBoot.urn.split("::").slice(-2).join("::")}, which its user data fetches`);
    const userData = relayInst.i.userData;
    if (relayInst !== EMPTY && !known(userData) && !notYet(relayInst, "userData")) {
        bad(`${relayInst.type} ${relayInst.name}: userData is ${userData === UNKNOWN ? `unknown on a ${relayInst.op} step whose inputs all exist` : json(userData)}: cannot prove it pins the boot object`);
    }
    if (known(content)) {
        const pin = relayBootPin(content);
        if (bootKey !== pin.bootKey) bad(`private relay boot key: ${json(bootKey)} is not its content's, ${pin.bootKey}`);
        if (known(userData)) {
            if (!userData.includes(`'${pin.bootKey}'`) || !userData.includes(`'${pin.bootSha256}'`)) bad(`private relay instance userData does not pin the boot object's key and SHA-256 (${pin.bootKey})`);
            else if (typeof bucketName === "string") {
                let want: string | undefined;
                try {
                    want = renderRelayUserData(bucketName, pin, REGION, cfg.relayResolvers6, path.join(path.dirname(egressConfigFile), "relay"));
                } catch (e) {
                    bad(`private relay instance userData: ${(e as Error).message}`);
                }
                if (want !== undefined && userData !== want) bad("private relay instance userData is not relay/user-data.sh rendered for the boot object");
            }
        }
    } else if (!later) bad(`${relayBoot.type} ${relayBoot.name}: content is ${content === UNKNOWN ? "unknown" : "missing"}, not the rendered boot script`);
}
// Its binary: a hash-keyed object of the artifacts bucket, and the parameter that pins it (the reload unit installs
// exactly that object, by its SHA-256).
const relayObject = one(T.object, NET.privateRelayBinary);
if (relayObject !== EMPTY) {
    ref(relayObject, "bucket", [bucketRes]);
    if (!(typeof relayObject.i.key === "string" && RELAY_KEY_RE.test(relayObject.i.key))) bad(`private relay binary key: ${json(relayObject.i.key)} is not relay/ai-env-relay-<sha256[:16]>`);
    eq("private relay binary contentType", relayObject.i.contentType, "application/octet-stream");
    present(relayObject, "source");
}
const relayParam = one(T.parameter, NET.relayBinaryParameter);
if (relayParam !== EMPTY) {
    eq("private relay binary parameter name", relayParam.i.name, `${cfg.relayParameterPrefix}/binary`);
    eq("private relay binary parameter type/tier", [relayParam.i.type, relayParam.i.tier], ["String", "Standard"]);
    absent(relayParam, ["value", "valueWo", "keyId"]);
    const v = relayParam.i.insecureValue;
    if (!known(v)) {
        if (!notYet(relayParam, "insecureValue")) bad(`${relayParam.type} ${relayParam.name}: insecureValue is unknown on a ${relayParam.op} step whose inputs all exist: cannot prove it pins the uploaded binary`);
    } else if (Buffer.byteLength(v) > PARAMETER_MAX_BYTES) {
        bad(`private relay binary parameter: over ${PARAMETER_MAX_BYTES} bytes`);
    } else {
        const a = parseRelayArtifactValue(v);
        if (typeof a === "string") bad(`private relay binary parameter: ${a}`);
        else {
            if (a.key !== relayObject.i.key) bad(`private relay binary parameter: key ${a.key} is not the binary object's key ${json(relayObject.i.key)}`);
            if (typeof bucketName === "string" && a.bucket !== bucketName) bad(`private relay binary parameter: bucket ${a.bucket} is not the artifacts bucket ${bucketName}`);
            const source = relayObject.i.source as { hash?: unknown } | undefined;
            if (source !== null && typeof source === "object" && typeof source.hash === "string" && source.hash !== a.sha256) bad("private relay binary parameter: sha256 is not the uploaded file's");
        }
    }
}

// ---- the connector ----
const conn = one(T.connector, cfg.connectorName);
const vec = (((conn.i.configuration ?? {}) as Record<string, unknown>).vpcEgressConfiguration ?? {}) as Record<string, unknown>;
eq("connector name", conn.i.name, cfg.connectorName);
eq("connector networkProtocol", vec.networkProtocol, parts.vmIpv6 ? "DualStack" : "IPv4");
eq("connector associatedComputeResourceTypes", vec.associatedComputeResourceTypes, ["MicroVm"]);
eq("connector subnetIds count", (Array.isArray(vec.subnetIds) ? vec.subnetIds : []).length, 1);
eq("connector securityGroupIds count", (Array.isArray(vec.securityGroupIds) ? vec.securityGroupIds : []).length, 1);
for (const k of userKeys(vec)) if (!["subnetIds", "securityGroupIds", "networkProtocol", "associatedComputeResourceTypes"].includes(k)) bad(`connector: configuration.vpcEgressConfiguration.${k} is outside the spec`);
ref(conn, "configuration", [subnets.vms, sgs.vm]);
if (known(subnets.vms.id) && (vec.subnetIds as unknown[] | undefined)?.some((x) => known(x) && x !== subnets.vms.id)) bad("connector: subnetIds is not the VM subnet");
if (known(sgs.vm.id) && (vec.securityGroupIds as unknown[] | undefined)?.some((x) => known(x) && x !== sgs.vm.id)) bad("connector: securityGroupIds is not the VM security group");
present(conn, "operatorRole");
ref(conn, "operatorRole", [operatorRole, operatorAttachment]);
// The role the connector's service assumes to create its ENIs: exactly the stack's operator role (ref() cannot compare
// an ARN by value). Unknown only while the role or its attachment is being created.
const operatorArn = roleArn(names, cfg.operatorRoleName);
if (known(conn.i.operatorRole) && conn.i.operatorRole !== operatorArn) bad(`connector: operatorRole ${conn.i.operatorRole} is not ${operatorArn}`);
if (conn !== EMPTY && !known(conn.i.operatorRole) && !CREATING.has(conn.op) && ![operatorRole, operatorAttachment].some((r) => CREATING.has(r.op))) {
    bad("connector: operatorRole is unknown on a plan in which neither it nor the operator role is created");
}

// ---- dnsMode firewall: the block-all DNS Firewall ----
if (cfg.dnsMode === "firewall") {
    const list = one(T.fwList, NET.firewall);
    eq("DNS Firewall domains", list.i.domains, ["*"]);
    const group = one(T.fwGroup, NET.firewall);
    const rule = one(T.fwRule, NET.firewall);
    eq("DNS Firewall rule", [rule.i.action, rule.i.blockResponse, rule.i.priority, rule.i.firewallDomainRedirectionAction], ["BLOCK", FIREWALL_BLOCK_RESPONSE, FIREWALL_RULE_PRIORITY, FIREWALL_REDIRECTION]);
    absent(rule, ["qType", "blockOverrideDnsType", "blockOverrideDomain", "blockOverrideTtl"]);
    ref(rule, "firewallDomainListId", [list]);
    ref(rule, "firewallRuleGroupId", [group]);
    const assoc = one(T.fwAssoc, NET.firewall);
    eq("DNS Firewall association", [assoc.i.priority, assoc.i.mutationProtection], [FIREWALL_ASSOCIATION_PRIORITY, "DISABLED"]);
    ref(assoc, "firewallRuleGroupId", [group]);
    ref(assoc, "vpcId", [vpc]);
    const fwConfig = one(T.fwConfig, NET.vpc);
    eq("DNS Firewall fail open", fwConfig.i.firewallFailOpen, "DISABLED");
    ref(fwConfig, "resourceId", [vpc]);
    if (cfg.enableDnsQueryLog) {
        const ql = one(T.queryLog, NET.queryLog);
        ref(ql, "destinationArn", [one(T.logGroup, NET.dnsLogGroup)], false);
        eq("DNS query log group", one(T.logGroup, NET.dnsLogGroup).i.name, dnsQueryLogGroup(cfg));
        const qa = one(T.queryLogAssoc, NET.queryLog);
        ref(qa, "resolverQueryLogConfigId", [ql]);
        ref(qa, "resourceId", [vpc]);
    }
}

// ---- S9: the S3 gateway endpoint, the transcripts bucket and its settings, the bucket policy, the allow value ----
const endpoint = one(T.endpoint, NET.s3Endpoint);
/** A gateway endpoint of the stack: `what` in the report, the subnets whose route table it is on, its service, its policy. */
const checkEndpoint = (what: string, r: Res, on: readonly RtKey[], service: string, fn: string, want: () => PolicyDocument) => {
    if (r === EMPTY) return;
    eq(`${what} endpoint vpcEndpointType`, r.i.vpcEndpointType, "Gateway");
    eq(`${what} endpoint serviceName`, r.i.serviceName, service);
    ref(r, "vpcId", [vpc]);
    // Exactly these route tables, by URN and by value: on the VM table the VMs would reach the service past squid.
    ref(r, "routeTableIds", on.map((t) => tables[t]));
    const ids = Array.isArray(r.i.routeTableIds) ? r.i.routeTableIds : [];
    eq(`${what} endpoint routeTableIds count (the tables of ${on.join(" and ")} only)`, ids.length, on.length);
    for (const x of ids) if (known(x) && on.every((t) => known(tables[t].id)) && !on.some((t) => tables[t].id === x)) bad(`${r.type} ${r.name}: routeTableIds ${x} is no route table of ${on.join(" or ")}`);
    absent(r, ["subnetIds", "securityGroupIds", "subnetConfigurations", "privateDnsEnabled", "serviceNetworkArn", "resourceConfigurationArn", "serviceRegion"]);
    iamDoc(r, "policy", fn, want);
};
checkEndpoint("S3", endpoint, ["proxy", "relay"], S3_ENDPOINT_SERVICE, "s3EndpointPolicy", () => s3EndpointPolicy(names));
const obj = (v: unknown) => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
/** One of the stack's two versioned buckets with its settings: `what` in the report, its Pulumi name, its name in S3, its lifecycle. */
const checkBucket = (what: string, resource: string, bucket: string | undefined, wantLifecycle: unknown) => {
    const b = one(T.bucket, resource);
    if (b === EMPTY) return;
    eq(`${what} bucket name`, b.i.bucket, bucket);
    eq(`${what} bucket forceDestroy`, b.i.forceDestroy, true);
    const setting = (t: string) => one(t, resource);
    for (const t of [T.versioning, T.encryption, T.ownership, T.publicAccess, T.lifecycle, T.bucketPolicy]) if (setting(t) !== EMPTY) ref(setting(t), "bucket", [b]);
    const versioning = setting(T.versioning);
    eq(`${what} versioning status`, obj(versioning.i.versioningConfiguration).status, "Enabled");
    absent(versioning, ["mfa"]);
    const sse = Array.isArray(setting(T.encryption).i.rules) ? (setting(T.encryption).i.rules as unknown[]) : [];
    const sseDefault = obj(obj(sse[0]).applyServerSideEncryptionByDefault);
    eq(`${what} encryption (one SSE-S3 rule)`, [sse.length, sseDefault.sseAlgorithm, set(sseDefault.kmsMasterKeyId)], [1, "AES256", false]);
    eq(`${what} object ownership`, obj(setting(T.ownership).i.rule).objectOwnership, "BucketOwnerEnforced");
    const pab = setting(T.publicAccess);
    eq(`${what} public access block`, [pab.i.blockPublicAcls, pab.i.blockPublicPolicy, pab.i.ignorePublicAcls, pab.i.restrictPublicBuckets], [true, true, true, true]);
    const days = (v: unknown, k: string) => (obj(v)[k] === undefined || obj(v)[k] === null ? null : obj(v)[k]);
    const lifecycle = (Array.isArray(setting(T.lifecycle).i.rules) ? (setting(T.lifecycle).i.rules as unknown[]) : []).map((r) => {
        const rule = obj(r);
        const prefix = obj(rule.filter).prefix;
        return {
            id: rule.id, status: rule.status, prefix: typeof prefix === "string" && prefix !== "" ? prefix : null, abortDays: days(rule.abortIncompleteMultipartUpload, "daysAfterInitiation"),
            noncurrentDays: days(rule.noncurrentVersionExpiration, "noncurrentDays"), expirationDays: days(rule.expiration, "days"),
            expiredObjectDeleteMarker: obj(rule.expiration).expiredObjectDeleteMarker === true ? true : null,
        };
    });
    eq(`${what} lifecycle rules`, lifecycle, wantLifecycle);
};
checkBucket("transcripts", TRANSCRIPTS_RESOURCE, names.transcriptsBucket, TRANSCRIPTS_LIFECYCLE);
// A bucket policy names the endpoint (aws:SourceVpce), so it must be built from that resource: a program naming any
// other endpoint, or none, would not depend on it (a fresh stack's preview leaves the document unknown).
const checkBucketPolicy = (r: Res, fn: string, want: () => PolicyDocument) => {
    iamDoc(r, "policy", fn, want);
    if (r !== EMPTY && endpoint !== EMPTY && !(r.deps.policy ?? []).includes(endpoint.urn)) {
        bad(`${r.type} ${r.name}: policy does not depend on ${endpoint.urn.split("::").slice(-2).join("::")} (${fn}'s aws:SourceVpce names the S3 gateway endpoint)`);
    }
};
checkBucketPolicy(one(T.bucketPolicy, TRANSCRIPTS_RESOURCE), "transcriptsBucketPolicy", () => transcriptsBucketPolicy(names));
// The exact allow value: allow.txt, then the transcripts bucket's host (squid serves its virtual-hosted name only).
const allowParam = one(T.parameter, "ai-env-proxy-allow");
if (allowParam !== EMPTY && allowText !== undefined) eq("parameter allow (allow.txt, then the transcripts bucket's host)", allowParam.i.insecureValue, allowValue(allowText, names.transcriptsBucket));

// ---- the messenger: its table, bucket, log group and endpoint (its role and the rules for its port are above) ----
if (messenger) {
    const short = (x: Res) => x.urn.split("::").slice(-2).join("::");
    const table = one(T.table, MESSENGER_RESOURCE);
    if (table !== EMPTY) {
        // No stream, index, replica, policy of its own or deletion protection (it would stop `make destroy`). tableClass is
        // the provider's: a real preview holds its default, STANDARD, which the program does not set.
        nothingBut(table, ["name", "billingMode", "hashKey", "rangeKey", "attributes", "ttl", "tags", "tableClass"], "two keys, a ttl, paid per request, nothing else");
        eq("messenger table", [table.i.name, table.i.billingMode, table.i.hashKey, table.i.rangeKey], [MESSENGER_RESOURCE, "PAY_PER_REQUEST", "pk", "sk"]);
        eq("messenger table attributes", (Array.isArray(table.i.attributes) ? table.i.attributes : []).map((a) => [obj(a).name, obj(a).type]), [["pk", "S"], ["sk", "S"]]);
        eq("messenger table ttl", [obj(table.i.ttl).enabled, obj(table.i.ttl).attributeName], [true, "ttl"]);
        if (set(table.i.tableClass)) eq("messenger table class", table.i.tableClass, "STANDARD");
    }
    checkBucket("messenger", MESSENGER_RESOURCE, messengerBucketName(accountId), MESSENGER_LIFECYCLE);
    checkBucketPolicy(one(T.bucketPolicy, MESSENGER_RESOURCE), "messengerBucketPolicy", () => messengerBucketPolicy(names));
    checkEndpoint("DynamoDB", one(T.endpoint, MESSENGER_RESOURCE), ["relay"], DYNAMODB_ENDPOINT_SERVICE, "messengerEndpointPolicy", () => messengerEndpointPolicy(names));
    const group = one(T.logGroup, NET.messengerLogGroup);
    eq("messenger log group", [group.i.name, group.i.retentionInDays], [MESSENGER_LOG_GROUP, 30]);
    // The deployer's rights to them first, and the relay last: if a part cannot be made, the relay that runs is not replaced.
    const rights = one(T.policy, DEPLOY_DNS_POLICY_NAME);
    for (const r of [table, one(T.bucket, MESSENGER_RESOURCE), group]) {
        if (r !== EMPTY && rights !== EMPTY && CREATING.has(r.op) && !r.dependencies.includes(rights.urn)) bad(`${r.type} ${r.name}: a ${r.op} step that does not depend on ${short(rights)} (the deployer's rights to it)`);
    }
    const settings = [T.versioning, T.encryption, T.ownership, T.publicAccess, T.lifecycle, T.bucketPolicy, T.bucket, T.endpoint, T.table].map((t) => one(t, MESSENGER_RESOURCE));
    const late = [...settings, group, one(T.role, MESSENGER_ROLE_NAME), one(T.rolePolicy, MESSENGER_ROLE_NAME)].filter((r) => r !== EMPTY && !relayInst.dependencies.includes(r.urn));
    if (relayInst !== EMPTY && late.length > 0) bad(`${relayInst.type} ${relayInst.name}: does not depend on ${late.map(short).join(", ")} (without a part of the messenger the relay must stay as it is)`);
}

// ---- S8 operators: the users, the stack's managed policies, who holds which, the proxy's documents ----
// policies.ts's lists, which the program, the inventory and the guard follow, against the ones written out above.
const sorted = (xs: readonly string[]) => [...xs].sort();
const holdings = sorted(HOLDINGS.map(([u, p]) => attachmentName(u, p)));
eq("policies.ts USER_POLICY_ATTACHMENTS (who holds which policy: contracts §1.1)", sorted(USER_POLICY_ATTACHMENTS.map(([u, p]) => attachmentName(u, p))), holdings);
eq("the plan's user policy attachments (who holds which policy: contracts §1.1)", sorted((found.get(T.userAttachment) ?? []).map((r) => r.name)), holdings);
eq("policies.ts STACK_USERS (contracts §1.1)", sorted(STACK_USERS), sorted(USERS));
eq("policies.ts STACK_POLICIES (contracts §1.1)", sorted(STACK_POLICIES), sorted(MANAGED_POLICIES));
// The users: forceDestroy (make destroy, the account root's, also removes the keys issued out of band), no IAM path
// (the ARNs the policies, outputs and G7 name) and no permissions boundary. No key, login profile or group membership
// of theirs is in the inventory, so none can be in a plan that passes.
for (const u of USERS) {
    const r = one(T.user, u);
    if (r === EMPTY) continue;
    eq(`user ${u} name`, r.i.name, u);
    eq(`user ${u} forceDestroy`, r.i.forceDestroy, true);
    if (r.i.path !== undefined && r.i.path !== "/") bad(`${r.type} ${u}: path ${json(r.i.path)}, not / (the user ARNs the policies and outputs name)`);
    absent(r, ["permissionsBoundary"]);
}
// ai-env-deployer comes into being only after its five policies (iam.ts's dependsOn): D12 reads the end of the bootstrap
// from that user in the old state, so a bootstrap that fails half way must not leave the user behind, or every rerun's
// replace of the three deploy policies would be refused as a change to the deployer's identity.
const deployerUser = one(T.user, DEPLOYER_USER_NAME);
if (deployerUser !== EMPTY && CREATING.has(deployerUser.op)) {
    const before = MANAGED_POLICIES.map((p) => one(T.policy, p)).filter((p) => p !== EMPTY && !deployerUser.dependencies.includes(p.urn));
    if (before.length > 0) {
        bad(`${deployerUser.type} ${DEPLOYER_USER_NAME}: a ${deployerUser.op} step that does not depend on ${before.map((p) => p.urn.split("::").slice(-2).join("::")).join(", ")} (iam.ts creates the deployer only after its five policies: D12 reads the end of the bootstrap from that user in the old state)`);
    }
}
// The managed policies: their names and frozen descriptions (a new description replaces the policy); their documents
// are compared above (iamDoc). ai-env-ops' names the proxy instance, so it must be built from that resource: a program
// naming another instance, or a wildcard, would not depend on it (a fresh stack's preview leaves the document unknown).
for (const p of MANAGED_POLICIES) {
    const r = one(T.policy, p);
    if (r === EMPTY) continue;
    eq(`policy ${p} name`, r.i.name, p);
    eq(`policy ${p} description`, r.i.description, POLICY_DESCRIPTIONS.get(p));
    if (r.i.path !== undefined && r.i.path !== "/") bad(`${r.type} ${p}: path ${json(r.i.path)}, not / (the policy ARNs the attachments and outputs name)`);
    absent(r, ["namePrefix"]);
}
const opsPolicyRes = one(T.policy, OPS_POLICY_NAME);
for (const [named, why] of [[inst, "Instances and ProxyCommands name the proxy instance"], [parts.server ? relayInst : oldInst, "Instances names the relay instance"]] as const) {
    if (opsPolicyRes !== EMPTY && named !== EMPTY && !(opsPolicyRes.deps.policy ?? []).includes(named.urn)) {
        bad(`${opsPolicyRes.type} ${OPS_POLICY_NAME}: policy does not depend on ${named.urn.split("::").slice(-2).join("::")} (opsPolicy's ${why})`);
    }
}
// Who holds which: exactly HOLDINGS (the inventory counts them, and policies.ts must agree, above), each binding the
// user and the stack's policy its name says, by URN and, where known, by value. So ai-env-deployer holds exactly its
// five policies and ai-env-ops exactly ai-env-ops; MacRuntimePolicy stays on ai-env-runtime (above). An unknown
// policyArn is accepted only while that policy is created or replaced (the first deploy, the bootstrap's three
// replaced deploy policies).
for (const [u, p] of HOLDINGS) {
    const a = one(T.userAttachment, attachmentName(u, p));
    if (a === EMPTY) continue;
    const user = one(T.user, u), policy = one(T.policy, p);
    nothingBut(a, ["user", "policyArn"], "an attachment binds one user and one policy");
    ref(a, "user", [user]);
    if (known(a.i.user) && a.i.user !== u) bad(`${a.type} ${a.name}: user ${a.i.user} is not ${u}`);
    ref(a, "policyArn", [policy], false);
    if (known(a.i.policyArn)) {
        if (a.i.policyArn !== policyArn(names, p)) bad(`${a.type} ${a.name}: policyArn ${a.i.policyArn} is not arn:aws:iam::…:policy/${p} (the stack's policy ${p})`);
    } else if (!CREATING.has(policy.op)) {
        bad(`${a.type} ${a.name}: policyArn is unknown on a ${a.op} step while ${p} is neither created nor replaced: cannot prove it is that policy`);
    }
}
// The proxy's documents: exactly the files of proxy/documents next to --egress-config, character for character in
// their canonical JSON (what the program passes, and what SSM receives: a string that only parses to the same JSON, a
// duplicate key say, is refused as the guard refuses it), and the predicates, which hold those files themselves (a
// free-form parameter, an {{ssm:…}} reference, another step...); never shared (permissions), versioned by name or
// given attachments.
const documentDir = path.join(path.dirname(egressConfigFile), "proxy", "documents");
let documentFiles: ProxyDocuments | undefined;
try {
    documentFiles = readProxyDocuments(documentDir);
} catch (e) {
    bad(`the proxy documents (${documentDir}): ${(e as Error).message}`);
}
for (const role of DOCUMENT_ROLES) {
    const d = one(T.document, documentNames(cfg)[role]);
    if (d === EMPTY) continue;
    eq(`document ${d.name} name`, d.i.name, d.name);
    eq(`document ${d.name} type, format and target`, [d.i.documentType, d.i.documentFormat, d.i.targetType], ["Command", "JSON", "/AWS::EC2::Instance"]);
    absent(d, ["permissions", "attachmentsSources", "versionName"]);
    const content = d.i.content;
    if (typeof content !== "string" || !known(content)) {
        bad(`${d.type} ${d.name}: content is ${content === UNKNOWN ? "unknown" : "missing"}, not the literal ${documentFile(role)}`);
        continue;
    }
    if (documentFiles !== undefined && content !== documentFiles[role]) bad(`${d.type} ${d.name}: content is not ${documentFile(role)}`);
    for (const p of checkProxyDocument(role, content)) bad(`${d.type} ${d.name}: ${p}`);
}

if (problems.length > 0) {
    process.stderr.write(`check-plan: the plan does not match the stack inventory and the egress spec (dnsMode ${cfg.dnsMode}):\n`);
    for (const p of problems) process.stderr.write(`  - ${p}\n`);
    process.exit(1);
}
console.log(`check-plan: ok (${all.length} resources, dnsMode ${cfg.dnsMode}, relay.entrances ${target}: inventory, providers, egress inputs and references by URN, the operator identities and the proxy documents)`);

// The way from the old relay to the private one, tried without AWS: infra/scripts/plans-test.sh compiles this file, today's
// program and the program that the live stack was deployed from, and starts it.
//
// Both programs run under the Pulumi SDK's mocks, each time in a process of its own (`program` below). The mock monitor does
// what the engine does as far as these plans need it: it keeps a state, holds each registered resource against it (after
// `ignoreChanges`), gives it a step (same, update, replace, create), deletes what the program no longer registers, and answers
// with outputs that are unknown in a preview where the provider's would be. So a run gives a plan as `pulumi preview --json
// --show-sames` prints it, or, as `up`, the next state. The program's own guard (egress.ts guardEgress) judges every resource
// on the way, and check-plan.ts every plan. What the mocks cannot show is what AWS and the providers do: FORCES_NEW below and
// what a provider's Check adds to the inputs are written by hand, and only a run with the real providers proves them.
//
// The test (`test` below) starts from the live stack, walks through the five settings of relay.entrances forward and back, one
// at a time and by the direct steps, and then breaks one thing at a time: in a resource for the guard, in a plan for the plan check, in the spec for
// assertEgressSpec. Every address here is made up (the documentation's ranges, and the private ones of egress-config.json).
import { spawnSync } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { EgressConfig, EgressSpec, RELAY6, assertEgressSpec, egressSpec, ipv6Plan, loadEgressConfig, stackEgressNames } from "../egress-spec";
import { ENTRANCES, Entrances, RelayWay, WAY, isStep } from "../entrances";
import {
    Names, PolicyDocument, REGION, RELAY_KEY_PREFIX, ZIP_KEY_PREFIX, deployDnsPolicy, deployEgressPolicy, deployPolicy, deployerPolicy, opsPolicy, relayRolePolicy, transcriptsBucketName,
} from "../policies";
import { SETTINGS, readSettings } from "../settings";

/** How a preview spells a value it does not know yet. */
const UNKNOWN = "04da6b54-80e4-46f7-96ec-b56ff0331ba9";
const [ASSET_KEY, ASSET] = ["4dabf18193072939515e22adb298388d", "c44067f5952c0a294b673a41bacd8c17"];
const ACCOUNT = "123456789012";
const BLOCK = "2001:db8:1234:5600::/56";
const STACK = "pulumi:pulumi:Stack";

type Props = Record<string, unknown>;
interface State {
    urn: string;
    type: string;
    custom: boolean;
    id?: string;
    parent: string;
    provider: string;
    protect: boolean;
    dependencies: string[];
    propertyDependencies: Record<string, string[]>;
    inputs: Props;
    outputs?: Props;
}
interface Step {
    op: string;
    urn: string;
    oldState?: State;
    newState?: State;
}
interface Plan {
    steps: Step[];
    diagnostics: unknown[];
}
/**
 * What the guard shall judge beside the program's own resources: the one of them called `key` with some inputs (null: left out),
 * its frozen inputs or its `protect` changed, or, if the program has none, a resource with these inputs alone; and what it has to say.
 */
interface GuardCase {
    what: string;
    key: string;
    change: Props;
    ignoreChanges?: string[];
    protect?: boolean;
    says: string;
}
interface Run {
    plan: Plan;
    state: State[];
    /** What the guard refused, of the program's own resources and of the cases, and what the engine refuses. */
    refused: string[];
    cases: Record<string, string>;
}

const canon = (v: unknown): unknown => Array.isArray(v) ? v.map(canon)
    : v !== null && typeof v === "object" ? Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, canon((v as Props)[k])])) : v;
const same = (a: unknown, b: unknown) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
const keyOf = (s: { urn: string }) => s.urn.split("::").slice(2).join("::");
const sha256 = (b: Buffer | string) => crypto.createHash("sha256").update(b).digest("hex");

// ---- one run of a program ----

/** The inputs whose change makes the provider replace the resource, by type. Every other change is an update. */
const FORCES_NEW: Readonly<Record<string, readonly string[]>> = {
    "aws:ec2/vpc:Vpc": ["cidrBlock"],
    "aws:ec2/subnet:Subnet": ["vpcId", "cidrBlock", "availabilityZoneId"],
    "aws:ec2/routeTable:RouteTable": ["vpcId"],
    "aws:ec2/routeTableAssociation:RouteTableAssociation": ["subnetId"],
    "aws:ec2/internetGateway:InternetGateway": [],
    "aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway": ["vpcId"],
    "aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter": ["vpcPeeringConnectionId"],
    "aws:ec2/networkAcl:NetworkAcl": ["vpcId"],
    "aws:ec2/securityGroup:SecurityGroup": ["name", "description", "vpcId"],
    "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule": ["securityGroupId"],
    "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule": ["securityGroupId"],
    "aws:ec2/instance:Instance": ["ami", "subnetId", "privateIp", "ipv6Addresses", "associatePublicIpAddress", "userData"],
    "aws:ec2/eip:Eip": ["domain"],
    "aws:ec2/eipAssociation:EipAssociation": ["allocationId", "instanceId"],
    "aws:ec2/vpcEndpoint:VpcEndpoint": ["vpcId", "serviceName", "vpcEndpointType"],
    "aws:s3/bucketObjectv2:BucketObjectv2": ["bucket", "key"],
    "aws:ssm/parameter:Parameter": ["name", "type"],
    "aws:iam/policy:Policy": ["name", "description"],
    "aws:iam/role:Role": ["name"],
    "aws:iam/rolePolicy:RolePolicy": ["name", "role"],
    "aws:cloudwatch/logGroup:LogGroup": ["name"],
    "aws-native:lambda:NetworkConnector": ["name"],
};

/** What AWS would answer for a resource that was made: its id, and the outputs that a program reads and does not write. */
function made(type: string, name: string, inputs: Props, times: number): { id: string; outputs: Props } {
    const arn = (service: string, rest: string) => `arn:aws:${service}:${service === "iam" || service === "s3" ? "" : "eu-central-1"}:${service === "s3" ? "" : ACCOUNT}:${rest}`;
    const own = String(inputs.name ?? name);
    switch (type) {
        case "aws:ec2/vpc:Vpc": return { id: "vpc-1", outputs: { ipv6CidrBlock: inputs.assignGeneratedIpv6CidrBlock === true ? BLOCK : "" } };
        case "aws:ec2/eip:Eip": return { id: "eipalloc-1", outputs: { allocationId: "eipalloc-1", publicIp: "198.51.100.20" } };
        case "aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter": return { id: String(inputs.vpcPeeringConnectionId), outputs: {} };
        case "aws:iam/policy:Policy": return { id: arn("iam", `policy/${own}`), outputs: { arn: arn("iam", `policy/${own}`) } };
        case "aws:iam/role:Role": return { id: own, outputs: { arn: arn("iam", `role/${own}`), uniqueId: `role-${own}` } };
        case "aws:iam/user:User": return { id: own, outputs: { arn: arn("iam", `user/${own}`) } };
        case "aws:iam/instanceProfile:InstanceProfile": return { id: own, outputs: { arn: arn("iam", `instance-profile/${own}`) } };
        case "aws:cloudwatch/logGroup:LogGroup": return { id: own, outputs: { arn: arn("logs", `log-group:${own}`) } };
        case "aws:ssm/parameter:Parameter": return { id: own, outputs: { arn: arn("ssm", `parameter${own}`), version: 1 } };
        case "aws:s3/bucket:Bucket": {
            const bucket = String(inputs.bucket ?? `${name}-0000000`);
            return { id: bucket, outputs: { bucket, arn: arn("s3", bucket), bucketRegionalDomainName: `${bucket}.s3.eu-central-1.amazonaws.com` } };
        }
        case "aws-native:lambda:NetworkConnector": return { id: arn("lambda", `network-connector:${own}`), outputs: { arn: arn("lambda", `network-connector:${own}`) } };
        case "aws-native:lambda:MicrovmImage": return { id: arn("lambda", `microvm-image:${own}`), outputs: { imageArn: arn("lambda", `microvm-image:${own}`) } };
        default: return { id: `${type.split(":").pop()}-${name}-${times}`, outputs: { arn: arn("ec2", `${name}-${times}`) } };
    }
}

/**
 * Runs the program of `args.program` against the state of `args.state` and writes a Run. `up`: the deploy, whose state is the
 * next one, with `args.targets` a targeted one (`pulumi up --target`). Otherwise a preview, whose plan is what counts.
 */
async function program(args: { program: string; config: Record<string, string>; state: string; out: string; up: boolean; targets?: string[]; cases: GuardCase[]; ami: string }): Promise<void> {
    /* eslint-disable @typescript-eslint/no-explicit-any */
    const pulumi = require("@pulumi/pulumi"), rpc = require("@pulumi/pulumi/runtime/rpc");
    const struct = require("google-protobuf/google/protobuf/struct_pb"), resproto = require("@pulumi/pulumi/proto/resource_pb");
    const old = new Map<string, State>((JSON.parse(fs.readFileSync(args.state, "utf-8")) as State[]).map((s) => [s.urn, s]));
    const steps: Step[] = [], next = new Map<string, State>(), refused: string[] = [], cases: Record<string, string> = {};
    const requests = new Map<string, any>(), skipped = new Set<string>();
    let transform: ((a: any) => Promise<unknown>) | undefined;
    pulumi.runtime.registerResourceTransform = (t: typeof transform) => { transform = t; };
    pulumi.runtime.setMocks({
        newResource: () => { throw new Error("the monitor below answers"); },
        call: (a: any) => (a.token.includes("getParameter") ? { insecureValue: args.ami, name: a.inputs.name } : a.token.includes("getCallerIdentity") ? { accountId: ACCOUNT } : a.inputs),
    }, "ai-env", "dev", !args.up);
    pulumi.runtime.setAllConfig(args.config);
    const monitor = pulumi.runtime.getMonitor();
    const judge = async (type: string, name: string, props: Props, ignoreChanges: string[], protect: boolean): Promise<string> => {
        if (transform === undefined || type.startsWith("pulumi:pulumi:")) return "";
        try {
            await transform({ type, name, custom: true, props, opts: { ignoreChanges, protect } });
            return "";
        } catch (e) {
            return (e as Error).message;
        }
    };
    const withHash = (v: any): any => {
        if (v === null || typeof v !== "object" || v[ASSET_KEY] !== ASSET) return v;
        return { ...v, hash: sha256(typeof v.text === "string" ? v.text : fs.readFileSync(v.path)) };
    };
    // The engine: a file is what is in it, wherever it lies.
    const content = (v: any): any => (v !== null && typeof v === "object" && v[ASSET_KEY] === ASSET ? v.hash : v);
    const register = async (req: any): Promise<any> => {
        const [type, name] = [req.getType() as string, req.getName() as string];
        const urn = `urn:pulumi:dev::ai-env::${type}::${name}`;
        const before = old.get(urn);
        const custom = req.getCustom() as boolean;
        const inputs: Props = Object.fromEntries(Object.entries(req.getObject()?.toJavaScript() ?? {}).map(([k, v]) => [k, withHash(v)]));
        // The provider's Check.
        if (type.startsWith("aws:") && inputs.tags !== undefined) inputs.tagsAll = inputs.tags;
        if (type === "aws:dynamodb/table:Table") inputs.tableClass = "STANDARD";
        const ignore = req.getIgnorechangesList() as string[], protect = req.getProtect() === true;
        const no = await judge(type, name, rpc.deserializeProperties(req.getObject() ?? struct.Struct.fromJavaScript({})), ignore, protect);
        if (no !== "") refused.push(no);
        requests.set(`${type}::${name}`, req);
        // The engine: an ignored input keeps the state's value, or is left out if that has none.
        if (before !== undefined) for (const k of ignore) { if (before.inputs[k] === undefined) delete inputs[k]; else inputs[k] = before.inputs[k]; }
        const propertyDependencies: Record<string, string[]> = {};
        req.getPropertydependenciesMap().forEach((v: any, k: string) => { if (v.getUrnsList().length > 0) propertyDependencies[k] = v.getUrnsList(); });
        const state: State = { urn, type, custom, parent: req.getParent(), provider: req.getProvider(), protect, dependencies: req.getDependenciesList(), propertyDependencies, inputs };
        const response = new resproto.RegisterResourceResponse();
        response.setUrn(urn);
        const answer = (id: string | undefined, outputs: Props) => {
            response.setId(id ?? "");
            response.setObject(struct.Struct.fromJavaScript(outputs));
            return response;
        };
        if (type === STACK) {
            next.set(urn, { ...state, outputs: before?.outputs });
            steps.push({ op: before === undefined ? "create" : "same", urn, oldState: before, newState: { ...state } });
            return answer(undefined, {});
        }
        if (args.targets !== undefined && !args.targets.includes(name) && !type.startsWith("pulumi:providers:")) {
            // A targeted run leaves everything else as it is, and does not make what is missing.
            if (before === undefined) {
                skipped.add(urn);
                response.setResult(resproto.Result.SKIP);
                return answer(undefined, {});
            }
            next.set(urn, before);
            return answer(before.id, before.outputs ?? {});
        }
        // The engine: a target cannot be made or changed while something it is built from is not made.
        for (const d of state.dependencies) if (skipped.has(d)) refused.push(`the targeted run changes ${keyOf(state)}, which depends on ${keyOf({ urn: d })}: that is not made yet`);
        const changed = before === undefined ? [] : [...new Set([...Object.keys(inputs), ...Object.keys(before.inputs)])].filter((k) => !same(content(inputs[k]), content(before.inputs[k])));
        const forced = changed.filter((k) => (FORCES_NEW[type] ?? []).includes(k) && (k !== "userData" || inputs.userDataReplaceOnChange === true));
        const times = Number(/-(\d+)$/.exec(before?.id ?? "")?.[1] ?? 0);
        const op = before === undefined ? "create" : changed.length === 0 ? "same" : forced.length === 0 ? "update" : "replace";
        const birth = made(type, name, inputs, times + 1);
        if (op === "replace") {
            if (before!.protect) refused.push(`the engine: ${keyOf(state)} is protected and would be replaced`);
            // delete-before-replace: the old one goes first.
            const [gone, fresh, replaced] = [{ op: "delete-replaced", urn, oldState: before }, { op: "create-replacement", urn, oldState: before, newState: state }, { op: "replace", urn, oldState: before, newState: state }];
            steps.push(...(req.getDeletebeforereplace() ? [gone, replaced, fresh] : [fresh, replaced, gone]));
        } else steps.push({ op, urn, oldState: before, newState: state });
        const keeps = op === "same" || op === "update";
        // A changed input can change what AWS gives: the VPC its block.
        const computed: Props = type === "aws:ec2/vpc:Vpc" && changed.includes("assignGeneratedIpv6CidrBlock") ? (args.up ? birth.outputs : { ipv6CidrBlock: UNKNOWN }) : {};
        const outputs = keeps ? { ...before!.outputs, ...inputs, ...computed } : args.up ? { ...inputs, ...birth.outputs } : inputs;
        const id = keeps ? before!.id : args.up ? birth.id : undefined;
        next.set(urn, { ...state, id, outputs });
        return answer(id, outputs);
    };
    monitor.registerResource = (req: any, cb: any) => { register(req).then((r) => cb(null, r), (e) => cb(e, undefined)); };
    monitor.registerResourceOutputs = (req: any, cb: any) => {
        const s = next.get(req.getUrn());
        if (s !== undefined) s.outputs = req.getOutputs()?.toJavaScript() ?? {};
        cb(null, {});
    };
    await pulumi.runtime.runInPulumiStack(async () => require(path.join(args.program, "index.js")));
    await pulumi.runtime.disconnect();
    for (const c of args.cases) {
        const at = c.key.lastIndexOf("::"), req = requests.get(c.key);
        const props = { ...(req === undefined ? {} : rpc.deserializeProperties(req.getObject())), ...c.change };
        for (const k of Object.keys(c.change)) if (c.change[k] === null) delete props[k];
        cases[c.what] = await judge(c.key.slice(0, at), c.key.slice(at + 2), props, c.ignoreChanges ?? req?.getIgnorechangesList() ?? [], c.protect ?? req?.getProtect() === true);
    }
    if (args.targets === undefined) for (const [urn, s] of old) if (!next.has(urn)) {
        if (s.protect) refused.push(`the engine: ${keyOf(s)} is protected and would be deleted`);
        steps.push({ op: "delete", urn, oldState: s });
    }
    if (args.targets !== undefined) for (const [urn, s] of old) if (!next.has(urn)) next.set(urn, s);
    const run: Run = { plan: { steps, diagnostics: [] }, state: [...next.values()], refused, cases };
    fs.writeFileSync(args.out, JSON.stringify(run));
}

// ---- the test ----

const PEERING = "pcx-0123456789abcdef0";
/** What the bastion's deploy writes down: its connections by the peer's name, its two addresses, and more that ai-env does not read. */
const BASTION = { bastionIpv6: "2001:db8:1:2::10", bastionIpv4: "203.0.113.10", peeringConnectionIds: { "ai-env": PEERING, other: "pcx-0a1b2c3d" }, subnetIpv6Cidr: "2001:db8:1:2::/64" };
const POLICIES = ["ai-env-deploy", "ai-env-deploy-egress", "ai-env-deploy-dns", "ai-env-deployer", "ai-env-ops"];

interface Settings {
    entrances: Entrances;
    bastion?: Readonly<Props>;
    messenger?: boolean;
}
/** A copy of the program with its artifacts: `build` changes the relay's binary and unit, as new code does. */
interface Checkout {
    dir: string;
    root: string;
}

const [T_SUBNET, T_RT, T_NACL, T_SG, T_INGRESS, T_EGRESS] = ["aws:ec2/subnet:Subnet", "aws:ec2/routeTable:RouteTable", "aws:ec2/networkAcl:NetworkAcl", "aws:ec2/securityGroup:SecurityGroup",
    "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule"];
const [T_INSTANCE, T_OBJECT, T_PARAMETER, T_ENDPOINT, T_POLICY] = ["aws:ec2/instance:Instance", "aws:s3/bucketObjectv2:BucketObjectv2", "aws:ssm/parameter:Parameter", "aws:ec2/vpcEndpoint:VpcEndpoint",
    "aws:iam/policy:Policy"];
const [T_CONNECTOR, T_PEERING, T_EIGW, T_EIP, T_EIP_ASSOC] = ["aws-native:lambda:NetworkConnector", "aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter",
    "aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway", "aws:ec2/eip:Eip", "aws:ec2/eipAssociation:EipAssociation"];

/** The old relay's fifteen parts, written out by hand: its rule for port 443 from anywhere, then what stays until the end. */
const OLD_DOOR = `${T_INGRESS}::ai-env-relay-from-0.0.0.0-0-tcp-443`;
const OLD_PARTS = [
    `${T_INSTANCE}::ai-env-relay`, `${T_EIP}::ai-env-relay`, `${T_EIP_ASSOC}::ai-env-relay`, `${T_OBJECT}::relay-boot`, `${T_OBJECT}::relay-artifact`, `${T_PARAMETER}::ai-env-relay-artifact`,
    `${T_SG}::ai-env-relay`, `${T_INGRESS}::ai-env-relay-from-ai-env-vm-egress-tcp-7443`, `${T_EGRESS}::ai-env-relay-to-0.0.0.0-0-tcp-443`,
    ...["1.1.1.1", "9.9.9.9"].flatMap((r) => ["udp", "tcp"].map((p) => `${T_EGRESS}::ai-env-relay-to-${r}-32-${p}-53`)), `${T_EGRESS}::ai-env-vm-egress-to-10.42.0.20-32-tcp-7443`,
];
const PRIVATE_INSTANCE = `${T_INSTANCE}::ai-env-private-relay`;

let failures = 0, passed = 0;
function check(what: string, ok: boolean, detail: () => string): void {
    if (ok) { passed++; return; }
    failures++;
    console.log(`FAILED  ${what}\n        ${detail().split("\n").join("\n        ")}`);
}
const list = (xs: Iterable<string>) => [...xs].sort();
const equal = (what: string, got: unknown, want: unknown) => check(what, same(got, want), () => `got      ${JSON.stringify(got)}\nexpected ${JSON.stringify(want)}`);

/**
 * A program of node in a process of its own, with a cap on its memory where the system has one. Its input and what it says go
 * through files in `dir`: with pipes both sides waited for each other now and then (macOS 27). `timeout`: far above what a
 * run takes, only against a hang.
 */
function node(dir: string, args: string[], env: NodeJS.ProcessEnv, input = "/dev/null"): { status: number | null; text: string } {
    const [bin, first] = process.platform === "darwin" ? ["/usr/sbin/taskpolicy", ["-m", "4096", process.execPath]] : [process.execPath, []];
    const said = path.join(dir, "said.txt");
    const [stdin, stdout] = [fs.openSync(input, "r"), fs.openSync(said, "w")];
    const r = spawnSync(bin, [...first, ...args], { env: { PATH: process.env.PATH, NODE_PATH: process.env.NODE_PATH, ...env }, stdio: [stdin, stdout, stdout], timeout: 300_000, killSignal: "SIGKILL" });
    fs.closeSync(stdin);
    fs.closeSync(stdout);
    return { status: r.status, text: fs.readFileSync(said, "utf-8") + (r.signal === null ? "" : `killed by ${r.signal}`) };
}

class Test {
    /** A stage's name by its plan's table row. */
    readonly rows: string[] = [];

    constructor(private readonly out: string) {}

    /** What the program reads of its repository: an image zip and a relay binary made here, and the relay's deploy files. */
    root(name: string, deploy: string, build: string, unitLine = ""): string {
        const root = path.join(this.out, name);
        fs.cpSync(deploy, path.join(root, "crates/ai-env-relay/deploy"), { recursive: true });
        if (unitLine !== "") fs.appendFileSync(path.join(root, "crates/ai-env-relay/deploy/ai-env-relay.service"), `${unitLine}\n`);
        for (const [dir, file, bytes, more] of [["image", "image.zip", `image ${build}`, { claudeVersion: "1.0.0", shimVersion: "1.0.0" }], ["relay", "ai-env-relay", `relay ${build}`, { version: "0.4.0" }]] as const) {
            const at = path.join(root, "target", dir);
            fs.mkdirSync(at, { recursive: true });
            fs.writeFileSync(path.join(at, file), bytes);
            const hash = sha256(bytes);
            const own = dir === "image" ? { zip: `target/image/${file}`, key: `${ZIP_KEY_PREFIX}${hash.slice(0, 16)}.zip` } : { binary: `target/relay/${file}`, key: `${RELAY_KEY_PREFIX}${hash.slice(0, 16)}` };
            fs.writeFileSync(path.join(at, `${dir}.json`), JSON.stringify({ sha256: hash, ...own, ...more }));
        }
        return root;
    }

    /** A copy of today's program with other settings in egress-config.json. */
    copy(name: string, config: Partial<EgressConfig>): string {
        const dir = path.join(this.out, name);
        fs.cpSync(path.join(this.out, "today"), dir, { recursive: true });
        const file = path.join(dir, "egress-config.json");
        fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf-8")), ...config }));
        return dir;
    }

    private write(name: string, text: string): string {
        const file = path.join(this.out, name);
        fs.writeFileSync(file, text);
        return file;
    }

    /** The stack's config with these settings, as the engine hands it to a program and writes it into a plan. */
    config(s: Settings): Record<string, string> {
        const bastion = s.bastion === undefined ? {} : { bastion: { outputs: this.write("bastion.json", JSON.stringify(s.bastion)), peer: "ai-env", user: "tunnel", port: 8022 } };
        const relay = { ...(s.entrances === "done" ? {} : { entrances: s.entrances }), ...bastion };
        return { [SETTINGS]: JSON.stringify({ budget: { email: "you@example.com" }, ...(s.messenger ? { messenger: true } : {}), relay }) };
    }

    run(what: string, at: Checkout, state: State[], s: Settings, more: { up?: boolean; targets?: string[]; cases?: GuardCase[]; ami?: string } = {}): Run {
        const out = path.join(this.out, "run.json");
        fs.rmSync(out, { force: true });
        const args = this.write("args.json", JSON.stringify({ program: at.dir, config: this.config(s), state: this.write("state.json", JSON.stringify(state)), out, up: false, cases: [], ami: "ami-1", ...more }));
        const r = node(this.out, [path.join(this.out, "today/scripts/plans-test.js"), "program", args], { AI_ENV_REPO_ROOT: at.root, HOME: this.out });
        if (r.status !== 0 || !fs.existsSync(out)) throw new Error(`${what}: the program ended with ${String(r.status)}: ${r.text.slice(0, 3000)}`);
        return JSON.parse(fs.readFileSync(out, "utf-8")) as Run;
    }

    /** What check-plan.ts says of a plan: "" when it takes it. */
    judge(plan: Plan, s: Settings, dir = path.join(this.out, "today")): string {
        const r = node(this.out, [path.join(this.out, "today/scripts/check-plan.js"), "--mode", "none", "--account-id", ACCOUNT, "--egress-config", path.join(dir, "egress-config.json"),
            "--image-config", path.join(dir, "image-config.json")], {}, this.write("judged.json", JSON.stringify({ ...plan, config: this.config(s) })));
        if (r.status !== 0 && r.status !== 1) return `check-plan ended with ${String(r.status)}: ${r.text}`;
        return r.status === 0 ? "" : r.text.slice(r.text.indexOf("check-plan: the plan does not match"));
    }
}

const ops = (plan: Plan, ...want: string[]) => list(plan.steps.filter((s) => want.includes(s.op)).map(keyOf));
const outputs = (state: State[]) => state.find((s) => s.type === STACK)?.outputs ?? {};
const total = (plan: Plan) => new Set(plan.steps.filter((s) => s.op !== "delete" && s.op !== "delete-replaced").map((s) => s.urn)).size;
/** A plan of its own to break. */
const copyOf = (plan: Plan): Plan => JSON.parse(JSON.stringify(plan)) as Plan;
const stepOf = (plan: Plan, key: string): Step => {
    const s = plan.steps.find((x) => keyOf(x) === key && x.op !== "delete-replaced");
    if (s === undefined) throw new Error(`the plan has no step of ${key}`);
    return s;
};

/** What a plan does, beside keeping things. */
interface Does {
    create?: string[];
    update?: string[];
    replace?: string[];
    delete?: string[];
    total: number;
}
const IMAGE = "aws-native:lambda:MicrovmImage::ai-env-agent", ZIP = `${T_OBJECT}::image-zip`;
const RELAY_ROLE_POLICY = "aws:iam/rolePolicy:RolePolicy::ai-env-relay", OPS = `${T_POLICY}::ai-env-ops`, S3 = `${T_ENDPOINT}::ai-env-s3`, BUDGET = "aws:budgets/budget:Budget::ai-env-monthly";
const VM_SUBNET = `${T_SUBNET}::ai-env-egress-vms`, VM_NACL = `${T_NACL}::ai-env-egress-vms`, CONNECTOR = `${T_CONNECTOR}::ai-env-egress`, RELAY_ROUTES = `${T_RT}::ai-env-egress-relay`;
const BOOT = `${T_OBJECT}::private-relay-boot`, BINARY = `${T_OBJECT}::private-relay-binary`, BINARY_PARAMETER = `${T_PARAMETER}::ai-env-relay-binary`, OWN = "ai-env-private-relay";
const ACCEPTER = `${T_PEERING}::ai-env-bastion`, HTTPS_IN = `${T_INGRESS}::${OWN}-from-bastion-tcp-443`, MESSENGER_IN = `${T_INGRESS}::${OWN}-from-bastion-tcp-8443`;
const NETWORK_PARTS = [
    `${T_EIGW}::ai-env-egress`, `${T_SUBNET}::ai-env-egress-relay`, RELAY_ROUTES, "aws:ec2/routeTableAssociation:RouteTableAssociation::ai-env-egress-relay", `${T_SG}::${OWN}`,
    `${T_INGRESS}::${OWN}-from-ai-env-vm-egress-tcp-7443`, `${T_INGRESS}::${OWN}-from-ipv6-any-icmpv6-2`, `${T_EGRESS}::${OWN}-to-ipv6-any-tcp-443`, `${T_EGRESS}::${OWN}-to-0.0.0.0-0-tcp-443`,
    ...["2606-4700-4700--1111-128", "2620-fe--fe-128"].flatMap((r) => ["udp", "tcp"].map((p) => `${T_EGRESS}::${OWN}-to-${r}-${p}-53`)),
];
const SERVER_PARTS = [PRIVATE_INSTANCE, BOOT, BINARY, BINARY_PARAMETER];
/** The VMs' rules to the private relay, by the name that its address has in them. */
const vmRules = (peer: string) => [7443, 8443].map((port) => `${T_EGRESS}::ai-env-vm-egress-to-${peer}-tcp-${port}`);
const nameOf = (key: string) => key.slice(key.lastIndexOf("::") + 2);
/** What follows from `vmNetwork`: how the VMs' rules name the relay, whether their connector changes with its server, and the address that they get. */
const vmsBy = (network: EgressConfig["vmNetwork"]) => network === "DualStack"
    ? { network, rules: vmRules("relay-ipv6"), connector: [CONNECTOR], endpoint: "[2001:db8:1234:5602::20]:7443", other: "IPv4" as const }
    : { network, rules: vmRules("10.42.2.20-32"), connector: [], endpoint: "10.42.2.20:7443", other: "DualStack" as const };
/** As this checkout's egress-config.json has it: the walk, its way back and the wrong things go by it. The other one is walked up to the VMs' move. */
const VMS = vmsBy(loadEgressConfig(path.join(__dirname, "..", "egress-config.json")).vmNetwork), SIX = VMS.network === "DualStack";
const M = "ai-env-messenger";
/** The messenger's parts beside the VMs' rule: the ones of the role are called as the role. */
const MESSENGER_PARTS = [
    "aws:dynamodb/table:Table", "aws:s3/bucket:Bucket", "aws:s3/bucketVersioning:BucketVersioning", "aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration",
    "aws:s3/bucketOwnershipControls:BucketOwnershipControls", "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", "aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration",
    "aws:s3/bucketPolicy:BucketPolicy", T_ENDPOINT,
].map((type) => `${type}::${M}`).concat("aws:cloudwatch/logGroup:LogGroup::messenger-log-group", "aws:iam/role:Role::ai-env-relay-messenger", "aws:iam/rolePolicy:RolePolicy::ai-env-relay-messenger",
    MESSENGER_IN, `${T_INGRESS}::${OWN}-from-ai-env-vm-egress-tcp-8443`);

/** What Pulumi must refuse to replace or delete, written out by hand. */
const PROTECTED = [
    "aws:ec2/vpc:Vpc::ai-env-egress", VM_SUBNET, CONNECTOR, `aws:dynamodb/table:Table::${M}`, ...["ai-env-artifacts", "ai-env-transcripts", M].map((name) => `aws:s3/bucket:Bucket::${name}`),
];

/** A new setting, planned, judged and deployed. */
interface Word {
    plan: Plan;
    state: State[];
    settings: Settings;
}

/** The changes of a plan, one line. */
function row(name: string, plan: Plan): string {
    const n = (op: string) => String(ops(plan, op).length).padStart(3);
    return `  ${name.padEnd(44)}${n("create")} created ${n("update")} updated ${n("replace")} replaced ${n("delete")} deleted ${String(total(plan)).padStart(4)} in all`;
}

/** One word: `policies` first, as make deploy-policies does, then the plan and the deploy. `old`: the parts of the old relay that may take no step but `same`. */
function word(t: Test, name: string, at: Checkout, from: State[], settings: Settings, does: Does, old: string[], policies?: { names: string[]; update: string[] }, ami = "ami-1"): Word {
    let state = from;
    if (policies !== undefined) {
        const first = t.run(`${name}: deploy-policies`, at, state, settings, { up: true, targets: policies.names, ami });
        equal(`${name}: deploy-policies: refused`, first.refused, []);
        equal(`${name}: deploy-policies: updated`, ops(first.plan, "update"), list(policies.update.map((p) => `${T_POLICY}::${p}`)));
        state = first.state;
    }
    const preview = t.run(`${name}: preview`, at, state, settings, { ami });
    const { plan } = preview;
    console.log(row(name, plan));
    equal(`${name}: refused by the guard`, preview.refused, []);
    equal(`${name}: refused by the plan check`, t.judge(plan, settings, at.dir), "");
    for (const op of ["create", "update", "replace", "delete"] as const) equal(`${name}: ${op}`, ops(plan, op), list(does[op] ?? []));
    equal(`${name}: resources in all`, total(plan), does.total);
    equal(`${name}: the old relay's parts that stay as they are`, ops(plan, "same").filter((k) => old.includes(k)), list(old));
    const up = t.run(`${name}: up`, at, state, settings, { up: true, ami });
    equal(`${name}: refused by the guard in the deploy`, up.refused, []);
    return { plan, state: up.state, settings };
}

/** A state after `pulumi state unprotect --all`. */
const unprotected = (state: State[]): State[] => state.map((s) => ({ ...s, protect: false }));

/** The outputs that differ between two states, by name. */
const changedOutputs = (a: State[], b: State[]) => list([...new Set([...Object.keys(outputs(a)), ...Object.keys(outputs(b))])].filter((k) => !same(outputs(a)[k], outputs(b)[k])));
const pick = (state: State[], ...keys: string[]) => keys.map((k) => outputs(state)[k] ?? null);

/** Things to break in a plan, and what the plan check has to say. */
interface PlanCase {
    what: string;
    plan: Plan;
    settings: Settings;
    change: (p: Plan) => void;
    says: string;
}

/** One thing that is wrong with a resource of a stack that has both relays: what the guard and what the plan check have to say (undefined: it cannot see it, or its turn is another one). */
interface Wrong {
    what: string;
    key: string;
    change: (now: Props) => Props;
    guard?: string;
    plan?: string;
}
const [IGW_ID, EIGW_ID, VM_TABLE_ID, PROXY_TABLE_ID] = ["InternetGateway-ai-env-egress-1", "EgressOnlyInternetGateway-ai-env-egress-1", "RouteTable-ai-env-egress-vms-1", "RouteTable-ai-env-egress-proxy-1"];
const [ANYWHERE_GUARD, ANYWHERE_PLAN] = ["the private relay takes nothing from anywhere", "the private relay takes nothing from anywhere"];
const ONE_ADDRESS = "a rule of the VM security group names one address";
const VMS_64 = "2001:db8:1234:5601::/64", RELAY_64 = "2001:db8:1234:5602::/64";
const VM_RULE = VMS.rules[0];
const rows = (v: unknown) => v as Props[];
const WRONG: Wrong[] = [
    { what: "a rule from 0.0.0.0/0 into the private relay's group", key: HTTPS_IN, change: () => ({ cidrIpv6: null, cidrIpv4: "0.0.0.0/0" }), guard: ANYWHERE_GUARD, plan: ANYWHERE_PLAN },
    { what: "a rule from ::/0 into the private relay's group", key: HTTPS_IN, change: () => ({ cidrIpv6: "::/0" }), guard: ANYWHERE_GUARD, plan: ANYWHERE_PLAN },
    { what: "the messenger's port from anywhere", key: MESSENGER_IN, change: () => ({ cidrIpv6: "::/0" }), guard: ANYWHERE_GUARD, plan: ANYWHERE_PLAN },
    { what: "a rule from another host of the bastion's network", key: HTTPS_IN, change: () => ({ cidrIpv6: "2001:db8:1:2::11/128" }), guard: "security group allows exactly", plan: "security group allows exactly" },
    { what: "a rule from the bastion's whole network", key: HTTPS_IN, change: () => ({ cidrIpv6: "2001:db8:1:2::/64" }), guard: "one address (/128)", plan: "one address (/128)" },
    { what: "port 22 from the bastion", key: HTTPS_IN, change: () => ({ fromPort: 22, toPort: 22 }), guard: "no port 22", plan: "no port 22" },
    { what: "every protocol from the bastion", key: HTTPS_IN, change: () => ({ ipProtocol: "-1" }), guard: "never all protocols", plan: "never all protocols" },
    { what: "another ICMPv6 type from anywhere", key: `${T_INGRESS}::${OWN}-from-ipv6-any-icmpv6-2`, change: () => ({ fromPort: 128 }), guard: ANYWHERE_GUARD, plan: ANYWHERE_PLAN },
    { what: "the old relay's door over IPv6", key: OLD_DOOR, change: () => ({ cidrIpv4: null, cidrIpv6: "::/0" }), guard: "old relay security group allows exactly", plan: "old relay security group allows exactly" },
    { what: "a public address for the private relay", key: PRIVATE_INSTANCE, change: () => ({ associatePublicIpAddress: true }), guard: "associatePublicIpAddress must be false", plan: "private relay instance associatePublicIpAddress" },
    { what: "another IPv6 address for the private relay", key: PRIVATE_INSTANCE, change: () => ({ ipv6Addresses: ["2001:db8:1234:5602::21"] }), guard: "is not the egress ipv6:address", plan: "is not 2001:db8:1234:5602::20" },
    { what: "a second IPv6 address for the private relay", key: PRIVATE_INSTANCE, change: (i) => ({ ipv6Addresses: [...(i.ipv6Addresses as string[]), "2001:db8:1234:5602::21"] }), guard: "ipv6Addresses must reference", plan: "is not 2001:db8:1234:5602::20" },
    { what: "another private address for the private relay", key: PRIVATE_INSTANCE, change: () => ({ privateIp: "10.42.2.21" }), guard: "privateIp must be", plan: "private relay instance privateIp" },
    { what: "the private relay in the proxy's subnet", key: PRIVATE_INSTANCE, change: () => ({ subnetId: "Subnet-ai-env-egress-proxy-1" }), guard: "is not the egress subnet:relay", plan: "subnetId Subnet-ai-env-egress-proxy-1 is not" },
    { what: "the private relay in the old one's group", key: PRIVATE_INSTANCE, change: () => ({ vpcSecurityGroupIds: ["SecurityGroup-ai-env-relay-1"] }), guard: "is not the egress sg:private", plan: "vpcSecurityGroupIds SecurityGroup-ai-env-relay-1 is not" },
    { what: "the private relay without IMDSv2", key: PRIVATE_INSTANCE, change: (i) => ({ metadataOptions: { ...(i.metadataOptions as Props), httpTokens: "optional" } }), guard: "must require IMDSv2", plan: "private relay instance IMDS" },
    { what: "a key pair for the private relay", key: PRIVATE_INSTANCE, change: () => ({ keyName: "a" }), guard: "input keyName is outside", plan: "input keyName must be unset" },
    { what: "an IPv4 route to the internet for the private relay", key: RELAY_ROUTES, change: (i) => ({ routes: [...rows(i.routes), { cidrBlock: "0.0.0.0/0", gatewayId: IGW_ID }] }), guard: "the relay route table must have exactly", plan: "the relay route table must have exactly" },
    { what: "::/0 to the internet gateway for the private relay", key: RELAY_ROUTES, change: (i) => ({ routes: [{ ipv6CidrBlock: "::/0", gatewayId: IGW_ID }, ...rows(i.routes).slice(1)] }), guard: "the relay route table must have exactly", plan: "the relay route table must have exactly" },
    { what: "the private relay's way out through another gateway", key: RELAY_ROUTES, change: (i) => ({ routes: [{ ipv6CidrBlock: "::/0", egressOnlyGatewayId: "eigw-other" }, ...rows(i.routes).slice(1)] }), guard: "is not the egress eigw", plan: "egressOnlyGatewayId eigw-other is not" },
    { what: "a route with two targets", key: RELAY_ROUTES, change: (i) => ({ routes: rows(i.routes).map((r) => ({ ...r, gatewayId: IGW_ID })) }), guard: "exactly one network and one target", plan: "exactly one network and one target" },
    { what: "a wider way to the bastion's network", key: RELAY_ROUTES, change: (i) => ({ routes: rows(i.routes).map((r) => (r.vpcPeeringConnectionId === undefined ? r : { ...r, ipv6CidrBlock: "2001:db8:1:2::/64" })) }), guard: "exactly one network and one target", plan: "exactly one network and one target" },
    { what: "an IPv4 route in the VMs' table", key: `${T_RT}::ai-env-egress-vms`, change: () => ({ routes: [{ cidrBlock: "0.0.0.0/0", gatewayId: IGW_ID }] }), guard: "the VM route table must have no route", plan: "the VM route table must have no route" },
    { what: "an IPv6 route in the VMs' table", key: `${T_RT}::ai-env-egress-vms`, change: () => ({ routes: [{ ipv6CidrBlock: "::/0", egressOnlyGatewayId: EIGW_ID }] }), guard: "the VM route table must have no route", plan: "the VM route table must have no route" },
    { what: "IPv6 for the proxy's table", key: `${T_RT}::ai-env-egress-proxy`, change: (i) => ({ routes: [...rows(i.routes), { ipv6CidrBlock: "::/0", gatewayId: IGW_ID }] }), guard: "the proxy route table must have exactly", plan: "the proxy route table must have exactly" },
    { what: "the VMs' rule to port 443 of the private relay", key: VM_RULE, change: () => ({ fromPort: 443, toPort: 443 }), guard: "VM security group allows exactly", plan: "VM security group allows exactly" },
    { what: "the VMs' rule to the private relay's network", key: VM_RULE, change: () => ({ cidrIpv4: null, cidrIpv6: RELAY_64 }), guard: "one address (/128)", plan: "one address (/128)" },
    { what: "the VMs' rule to its IPv4 network", key: VM_RULE, change: () => ({ cidrIpv6: null, cidrIpv4: "10.42.2.0/24" }), guard: ONE_ADDRESS, plan: ONE_ADDRESS },
    SIX
        ? { what: "the VMs' rule to another address of the relay's network", key: VM_RULE, change: () => ({ cidrIpv6: "2001:db8:1234:5602::21/128" }), guard: "is not the egress ipv6:address/128", plan: "is not 2001:db8:1234:5602::20/128" }
        : { what: "the VMs' rule to another address of the relay's network", key: VM_RULE, change: () => ({ cidrIpv4: "10.42.2.21/32" }), guard: "VM security group allows exactly", plan: "VM security group allows exactly" },
    { what: "the peering connection of another id", key: ACCEPTER, change: () => ({ vpcPeeringConnectionId: "pcx-0fedcba9876543210" }), guard: "vpcPeeringConnectionId must be", plan: "the bastion's connection vpcPeeringConnectionId" },
    { what: "another setting of the peering connection", key: ACCEPTER, change: () => ({ accepter: { allowRemoteVpcDnsResolution: true } }), guard: "input accepter is outside", plan: "input accepter must be unset" },
    { what: "another tag of the provider's on the peering connection", key: ACCEPTER, change: (i) => ({ tagsAll: { ...(i.tagsAll as Props), Owner: "other" } }), plan: "is not its tags" },
    { what: "another tag of the provider's on the messenger's table", key: `aws:dynamodb/table:Table::${M}`, change: (i) => ({ tagsAll: { ...(i.tagsAll as Props), Owner: "other" } }), plan: "is not its tags" },
    { what: "the messenger's table with a stream", key: `aws:dynamodb/table:Table::${M}`, change: () => ({ streamEnabled: true }), guard: "input streamEnabled is outside", plan: "input streamEnabled must be unset" },
    { what: "IPv6 for the proxy's subnet", key: `${T_SUBNET}::ai-env-egress-proxy`, change: () => ({ ipv6CidrBlock: "2001:db8:1234:5600::/64" }), guard: "input ipv6CidrBlock is outside", plan: "input ipv6CidrBlock must be unset" },
    { what: "the relay's network for the VMs' subnet", key: VM_SUBNET, change: () => ({ ipv6CidrBlock: RELAY_64 }), guard: "is not the egress ipv6:vms", plan: `is not ${VMS_64}` },
    { what: "public addresses in the relay's subnet", key: `${T_SUBNET}::ai-env-egress-relay`, change: () => ({ mapPublicIpOnLaunch: true }), guard: "mapPublicIpOnLaunch must be false", plan: "subnet ai-env-egress-relay mapPublicIpOnLaunch" },
    { what: "IPv6 for whatever is made in the VMs' subnet", key: VM_SUBNET, change: () => ({ assignIpv6AddressOnCreation: true }), guard: "input assignIpv6AddressOnCreation is outside", plan: "input assignIpv6AddressOnCreation must be unset" },
    { what: "the VMs' network ACL open for the relay's network", key: VM_NACL, change: (i) => ({ egress: rows(i.egress).map((r) => (r.ruleNo !== 120 ? r : SIX ? { ...r, ipv6CidrBlock: RELAY_64 } : { ...r, cidrBlock: "10.42.2.0/24" })) }), guard: "network ACL must allow exactly", plan: "network ACL must allow exactly" },
    { what: "the VMs' network ACL open for the relay's port 443", key: VM_NACL, change: (i) => ({ egress: rows(i.egress).map((r) => (r.ruleNo === 120 ? { ...r, fromPort: 443, toPort: 443 } : r)) }), guard: "network ACL must allow exactly", plan: "network ACL must allow exactly" },
    { what: `the connector with ${VMS.other}`, key: CONNECTOR, change: (i) => ({ configuration: { vpcEgressConfiguration: { ...((i.configuration as Props).vpcEgressConfiguration as Props), networkProtocol: VMS.other } } }), guard: `networkProtocol must be ${VMS.network}`, plan: "connector networkProtocol" },
    { what: "the S3 endpoint on the VMs' table too", key: S3, change: (i) => ({ routeTableIds: [...(i.routeTableIds as string[]), VM_TABLE_ID] }), guard: "routeTableIds must be exactly", plan: "S3 endpoint routeTableIds count" },
    { what: "the S3 endpoint on the VMs' table in place of the relay's", key: S3, change: (i) => ({ routeTableIds: [(i.routeTableIds as string[])[0], VM_TABLE_ID] }), guard: "is not the egress rt:relay", plan: `routeTableIds ${VM_TABLE_ID} is no route table of` },
    { what: "the messenger's endpoint on the proxy's table", key: `${T_ENDPOINT}::${M}`, change: () => ({ routeTableIds: [PROXY_TABLE_ID] }), guard: "is not the egress rt:relay", plan: `routeTableIds ${PROXY_TABLE_ID} is not` },
    {
        what: "the messenger's bucket open past our endpoint", key: `aws:s3/bucketPolicy:BucketPolicy::${M}`,
        change: (i) => { const p = JSON.parse(String(i.policy)) as { Statement: { Sid: string }[] }; return { policy: JSON.stringify({ ...p, Statement: p.Statement.filter((s) => s.Sid !== "DenyTheMessengerElsewhere") }) }; },
        guard: "policy", plan: "missing DenyTheMessengerElsewhere",
    },
    { what: "another boot script than its key says", key: BOOT, change: (i) => ({ content: `${String(i.content)}#` }), guard: "key", plan: "is not its content's" },
    { what: "a binary's key of another shape", key: BINARY, change: () => ({ key: "relay/ai-env-relay" }), guard: "key must be", plan: "private relay binary key" },
    { what: "the parameter names another object", key: BINARY_PARAMETER, change: (i) => ({ insecureValue: String(i.insecureValue).replace(/ai-env-relay-[0-9a-f]{16}/, `ai-env-relay-${"0".repeat(16)}`).replace(/"sha256":"[0-9a-f]{16}/, `"sha256":"${"0".repeat(16)}`) }), plan: "is not the binary object's key" },
    { what: "the parameter names another hash", key: BINARY_PARAMETER, change: (i) => ({ insecureValue: String(i.insecureValue).replace(/[0-9a-f]{8}","version"/, `${"0".repeat(8)}","version"`) }), plan: "sha256 is not the uploaded file's" },
    { what: "the parameter names another bucket", key: BINARY_PARAMETER, change: (i) => ({ insecureValue: String(i.insecureValue).replace(/"bucket":"[^"]*"/, '"bucket":"ai-env-artifacts-1111111"') }), plan: "is not the artifacts bucket" },
    { what: "the old relay's user data from this checkout", key: `${T_INSTANCE}::ai-env-relay`, change: () => ({ userData: "#!/bin/bash" }), guard: "userData must be" },
    { what: "the old relay's boot script from this checkout", key: `${T_OBJECT}::relay-boot`, change: () => ({ content: "#!/bin/bash" }), guard: "content must be" },
    { what: "the old relay's binary from this checkout", key: `${T_OBJECT}::relay-artifact`, change: () => ({ key: "relay/ai-env-relay-0123456789abcdef" }), guard: "key must be" },
    { what: "the old relay's parameter from this checkout", key: `${T_PARAMETER}::ai-env-relay-artifact`, change: () => ({ insecureValue: "v1" }), guard: "insecureValue must be" },
];

/** Each wrong thing before the guard, which sees a resource before it is planned. */
function guardCases(t: Test, at: Checkout, both: Word, network: Word, wanted: (what: string) => boolean): void {
    const now = (state: State[], key: string) => state.find((s) => keyOf(s) === key)?.inputs ?? {};
    const cases: GuardCase[] = WRONG.filter((w) => w.guard !== undefined).map((w) => ({ what: w.what, key: w.key, change: w.change(now(both.state, w.key)), says: w.guard! }));
    // `ignoreChanges` is no input: a plan shows only what it led to.
    for (const [part, key] of [["instance", `${T_INSTANCE}::ai-env-relay`], ["boot script", `${T_OBJECT}::relay-boot`], ["binary", `${T_OBJECT}::relay-artifact`], ["parameter", `${T_PARAMETER}::ai-env-relay-artifact`]]) {
        cases.push({ what: `the old relay's ${part} not frozen`, key, change: {}, ignoreChanges: [], says: "ignoreChanges must be exactly" });
    }
    for (const key of PROTECTED) cases.push({ what: `unprotected: ${key}`, key, change: {}, protect: false, says: "protect is missing" });
    for (const key of [`${T_INSTANCE}::ai-env-relay`, `${T_EIP}::ai-env-relay`, PRIVATE_INSTANCE, `${T_SUBNET}::ai-env-egress-relay`]) cases.push({ what: `protected: ${key}`, key, change: {}, protect: true, says: "protect is refused" });
    cases.push({ what: "the private relay frozen", key: PRIVATE_INSTANCE, change: {}, ignoreChanges: ["ami", "userData"], says: "ignoreChanges must be exactly [ami]" });
    cases.push({ what: "the private relay's binary frozen", key: BINARY_PARAMETER, change: {}, ignoreChanges: ["insecureValue"], says: "ignoreChanges must be exactly []" });
    // What a stack does not have at a step: there the inventory refuses it.
    const early: GuardCase[] = [...SERVER_PARTS, ...VMS.rules, ACCEPTER, HTTPS_IN, ...MESSENGER_PARTS].map((key) => ({ what: `before its step: ${key}`, key, change: now(both.state, key), ignoreChanges: [], says: "not in the stack inventory" }));
    for (const [where, word, all] of [["both relays", both, cases], ["the network alone", network, early]] as const) {
        const chosen = all.filter((c) => wanted(c.what));
        if (chosen.length === 0) continue;
        const said = t.run(`the guard's cases with ${where}`, at, word.state, word.settings, { cases: chosen }).cases;
        for (const c of chosen) check(`the guard: ${c.what}`, said[c.what].includes(c.says), () => `expected ${JSON.stringify(c.says)}\ngot      ${JSON.stringify(said[c.what].slice(0, 700))}`);
        console.log(`the guard, with ${where}: ${chosen.length} wrong things`);
    }
}

/** Each wrong thing in a plan, and the plans that no program makes by itself: a step skipped, an old part touched, a delete too many. */
function planCases(t: Test, w: { start: State[] } & Record<"network" | "peering" | "relay" | "vms" | "close" | "clean" | "move" | "finish" | "fresh", Word>, wanted: (what: string) => boolean): void {
    const cases: PlanCase[] = WRONG.filter((x) => x.plan !== undefined).map((x) => ({
        what: x.what, plan: w.vms.plan, settings: w.vms.settings, says: x.plan!,
        change: (p) => {
            const s = stepOf(p, x.key).newState!;
            Object.assign(s.inputs, x.change(s.inputs));
            for (const k of Object.keys(s.inputs)) if (s.inputs[k] === null) delete s.inputs[k];
        },
    }));
    const add = (what: string, at: Word, says: string, change: (p: Plan) => void, settings = at.settings) => cases.push({ what, plan: at.plan, settings, change, says });
    const setting = (p: Plan, v: string | undefined) => { const s = p.steps.find((x) => x.newState?.type === STACK)!.oldState!; s.outputs = { ...s.outputs, relayEntrances: v }; if (v === undefined) delete s.outputs.relayEntrances; };
    const gone = (key: string, from: Word): Step => ({ op: "delete", urn: `urn:pulumi:dev::ai-env::${key}`, oldState: from.state.find((s) => keyOf(s) === key) ?? ({ type: key.slice(0, key.lastIndexOf("::")) } as State) });
    // The order of the settings, from the output of the last deploy.
    add("private straight from both", w.close, "goes from both to private, which is no step", (p) => setting(p, "both"));
    add("private straight from public", w.close, "goes from public to private, which is no step", (p) => setting(p, "public"));
    add("finished straight from public", w.clean, "goes from public to done, which is no step", (p) => setting(p, "public"));
    add("finished straight from both", w.clean, "goes from both to done, which is no step", (p) => setting(p, "both"));
    add("back from private to both", w.vms, "goes from private to both, which is no step", (p) => setting(p, "private"), { ...w.vms.settings, entrances: "both" });
    add("back from done to private", w.close, "there is no way back", (p) => { setting(p, "done"); p.steps = p.steps.filter((s) => s !== stepOf(p, `${T_EIP}::ai-env-relay`)); });
    add("a setting that is none", w.vms, "none of public, both", (p) => setting(p, "open"));
    add("a new stack with the old relay", { ...w.network, plan: { steps: w.network.plan.steps.map((s) => ({ op: "create", urn: s.urn, newState: s.newState })), diagnostics: [] } }, "this stack never had the old relay", () => undefined);
    // What a step needs, whatever the output says.
    add("private without the private relay's instance", w.close, "does not have the private relay's instance", (p) => { const s = stepOf(p, PRIVATE_INSTANCE); s.op = "create"; delete s.oldState; });
    add("both without the old relay's instance", w.relay, "does not have the old relay's instance", (p) => { const s = stepOf(p, `${T_INSTANCE}::ai-env-relay`); s.op = "create"; delete s.oldState; });
    // The old relay's parts.
    for (const key of [...OLD_PARTS, OLD_DOOR]) {
        add(`an old part updated: ${key}`, w.vms, `${key.replace("::", " ")}: a update step on a part of the old relay`, (p) => { stepOf(p, key).op = "update"; });
    }
    add("an old part made again", w.vms, "a create step on a part of the old relay", (p) => { stepOf(p, `${T_EIP}::ai-env-relay`).op = "create"; });
    add("the old relay's door made again without the way back", { ...w.vms, settings: { ...w.vms.settings, entrances: "both" } }, "a create step on a part of the old relay", (p) => { setting(p, "both"); stepOf(p, OLD_DOOR).op = "create"; });
    add("the old relay's parameter renamed", w.network, "a delete step", (p) => {
        const s = stepOf(p, `${T_PARAMETER}::ai-env-relay-artifact`), urn = s.urn.replace("ai-env-relay-artifact", "ai-env-relay-other");
        p.steps.push({ op: "delete", urn: s.urn, oldState: s.oldState }, { op: "create", urn, newState: { ...s.newState!, urn } });
        p.steps.splice(p.steps.indexOf(s), 1);
    });
    add("the old relay's parameter with another name in SSM", w.network, "a replace step on a part of the old relay", (p) => { const s = stepOf(p, `${T_PARAMETER}::ai-env-relay-artifact`); s.op = "replace"; s.newState!.inputs.name = "/ai-env/relay/other"; });
    // Deletes and replacements outside the step.
    add("the old instance deleted before the last step", w.close, "a delete step, which is none of relay.entrances private", (p) => { stepOf(p, `${T_INSTANCE}::ai-env-relay`).op = "delete"; });
    add("the proxy deleted", w.clean, "a delete step, which is none of a stack without", (p) => { stepOf(p, `${T_INSTANCE}::ai-env-egress-proxy`).op = "delete"; });
    add("the messenger turned off on a finished stack", w.clean, "a delete step, which is none of a stack without", (p) => p.steps.push(gone(`aws:dynamodb/table:Table::${M}`, w.clean)));
    for (const key of PROTECTED) add(`not protected: ${key}`, w.fresh, `${key.replace("::", " ")}: not protected`, (p) => { stepOf(p, key).newState!.protect = false; });
    add("the old relay protected", w.vms, "aws:ec2/eip:Eip ai-env-relay: protected (it must go", (p) => { stepOf(p, `${T_EIP}::ai-env-relay`).newState!.protect = true; });
    add("a resource that the stack must not have", w.vms, "not in the stack inventory: ai-env-other", (p) => {
        const s = stepOf(p, VM_RULE), urn = s.urn.replace(nameOf(VM_RULE), "ai-env-other");
        p.steps.push({ op: "create", urn, newState: { ...s.newState!, urn } });
    });
    add("a rule missing from the plan", w.vms, `missing from the plan: ${nameOf(VM_RULE)}`, (p) => { p.steps.splice(p.steps.indexOf(stepOf(p, VM_RULE)), 1); });
    add("another role than a worker's deleted", w.vms, "aws:iam/role:Role ai-env-other: a delete step", (p) => p.steps.push(gone("aws:iam/role:Role::ai-env-other", w.vms)));
    for (const key of [
        "aws:ec2/vpc:Vpc::ai-env-egress", VM_SUBNET, `${T_SUBNET}::ai-env-egress-relay`, RELAY_ROUTES, `${T_RT}::ai-env-egress-vms`, `${T_SG}::${OWN}`, HTTPS_IN, VM_RULE, VM_NACL, CONNECTOR, `${T_EIGW}::ai-env-egress`,
        "aws:iam/user:User::ai-env-runtime", OPS, `aws:dynamodb/table:Table::${M}`, `aws:s3/bucket:Bucket::${M}`, "aws:s3/bucket:Bucket::ai-env-transcripts",
    ]) add(`replaced: ${key}`, w.fresh, key.replace("::", " "), (p) => { stepOf(p, key).op = "replace"; });
    for (const key of [
        "aws:iam/role:Role::ai-env-relay", "aws:iam/instanceProfile:InstanceProfile::ai-env-relay", RELAY_ROLE_POLICY, "aws:iam/rolePolicyAttachment:RolePolicyAttachment::ai-env-relay-ssm",
        "aws:cloudwatch/logGroup:LogGroup::relay-log-group", S3, "aws:ec2/vpcDhcpOptions:VpcDhcpOptions::ai-env-egress", "aws:ec2/vpcDhcpOptionsAssociation:VpcDhcpOptionsAssociation::ai-env-egress",
    ]) add(`replaced under the old relay: ${key}`, w.vms, `${key.replace("::", " ")}: a replace step: refused while the old relay stands`, (p) => { stepOf(p, key).op = "replace"; });
    // What a plan leaves unknown, and what a boot needs.
    add("user data that nothing makes unknown", w.vms, "userData is unknown on a same step", (p) => { stepOf(p, PRIVATE_INSTANCE).newState!.inputs.userData = UNKNOWN; });
    add("a boot script that nothing makes unknown", w.vms, "content is unknown", (p) => { stepOf(p, BOOT).newState!.inputs.content = UNKNOWN; });
    add("an address that nothing makes unknown", w.vms, "cannot prove it is of its IPv6 block", (p) => { stepOf(p, PRIVATE_INSTANCE).newState!.inputs.ipv6Addresses = [UNKNOWN]; });
    add("user data for another boot script", w.vms, "does not pin the boot object", (p) => { const i = stepOf(p, PRIVATE_INSTANCE).newState!.inputs; i.userData = String(i.userData).replace(/boot-[0-9a-f]{16}/, `boot-${"0".repeat(16)}`); });
    const without = (p: Plan, key: string, ...drop: string[]) => { const s = stepOf(p, key).newState!; s.dependencies = s.dependencies.filter((u) => !drop.some((d) => u.endsWith(d))); };
    add("the private relay before its route to S3", w.relay, "its first boot fetches its files through them", (p) => without(p, PRIVATE_INSTANCE, S3));
    add("the private relay before the messenger's table", w.relay, "without a part of the messenger", (p) => without(p, PRIVATE_INSTANCE, `Table::${M}`));
    for (const [key, word] of [[`${T_EIGW}::ai-env-egress`, w.network], [`${T_SUBNET}::ai-env-egress-relay`, w.network], [ACCEPTER, w.peering], [VM_SUBNET, w.network]] as const) {
        add(`before the deployer's rights: ${key}`, word, `${key.replace("::", " ")}: a ${stepOf(word.plan, key).op} step that does not depend on ai-env-deploy-dns`, (p) => without(p, key, "ai-env-deploy-dns"));
    }
    add("ai-env-ops for the old relay", w.vms, "Instances names the relay instance", (p) => { const s = stepOf(p, OPS).newState!; s.propertyDependencies.policy = s.propertyDependencies.policy.filter((u) => !u.endsWith(PRIVATE_INSTANCE)); });
    const chosen = cases.filter((c) => wanted(c.what));
    for (const c of chosen) {
        const p = copyOf(c.plan);
        c.change(p);
        const said = t.judge(p, c.settings);
        const line = said.split("\n").find((l) => l.includes(c.says));
        check(`the plan check: ${c.what}`, line !== undefined, () => `expected ${JSON.stringify(c.says)}\ngot      ${JSON.stringify(said.slice(0, 900))}`);
    }
    // A worker that left the settings takes its role along: a documented step that is no part of the way.
    const p = copyOf(w.vms.plan);
    for (const type of ["aws:iam/role:Role", "aws:iam/rolePolicy:RolePolicy"]) p.steps.push(gone(`${type}::ai-env-worker-a`, w.vms));
    if (wanted("a worker that left")) equal("the plan check: a worker that left the settings", t.judge(p, w.vms.settings), "");
    // An interrupted step is done again, or undone.
    const again = copyOf(w.close.plan);
    again.steps = again.steps.filter((s) => s.op !== "delete");
    if (wanted("a step done again")) equal("the plan check: a step done again", t.judge(again, w.close.settings), "");
    // `make deploy-policies` of the last step writes its output and deletes nothing: back is still a step, and so is the last one.
    const [stay, last] = [copyOf(again), copyOf(w.clean.plan)];
    for (const q of [stay, last]) setting(q, "done");
    if (wanted("the last step not made yet")) equal("the plan check: back after deploy-policies of the last step", [t.judge(stay, w.close.settings), t.judge(last, w.clean.settings)], ["", ""]);
    // The same of the two direct steps: the output says where the stack shall stand, and nothing is made or gone yet.
    const [move, finish] = [copyOf(w.move.plan), copyOf(w.finish.plan)];
    setting(move, "moved");
    setting(finish, "done");
    if (wanted("a direct step not made yet")) equal("the plan check: a direct step after its deploy-policies", [t.judge(move, w.move.settings), t.judge(finish, w.finish.settings)], ["", ""]);
    console.log(`the plan check: ${chosen.length} wrong plans`);
}

/** The spec and the settings, before any resource exists: each wrong thing that assertEgressSpec, readSettings and ipv6Plan have to refuse. */
function specCases(out: string, wanted: (what: string) => boolean): void {
    const cfg = loadEgressConfig(path.join(out, "today", "egress-config.json"));
    const refusal = (f: () => unknown): string => { try { f(); return ""; } catch (e) { return (e as Error).message; } };
    const outputs = path.join(out, "bastion.json");
    const TUNNEL = { outputs, peer: "ai-env", user: "tunnel", port: 8022 };
    /** The way of a stack with this `relay`, after a deploy of the bastion that wrote `wrote`. */
    const settings = (relay: unknown, wrote: unknown = BASTION) => {
        fs.writeFileSync(outputs, JSON.stringify(wrote));
        return readSettings({ budget: { email: "you@example.com" }, relay }, out).way;
    };
    const both = settings({ entrances: "both", bastion: TUNNEL });
    const refused = (what: string, says: string, f: () => unknown) => {
        if (!wanted(what)) return;
        const said = refusal(f);
        check(`the spec: ${what}`, said.includes(says), () => `expected ${JSON.stringify(says)}\ngot      ${JSON.stringify(said.slice(0, 700))}`);
    };
    const spec = (what: string, says: string, change: (s: EgressSpec) => void, way: RelayWay = both) => refused(what, says, () => {
        const s = egressSpec(cfg, true, way);
        change(s);
        assertEgressSpec(s);
    });
    const config = (what: string, says: string, change: Partial<EgressConfig>) => refused(what, says, () => assertEgressSpec(egressSpec({ ...cfg, ...change }, true, both)));
    for (const entrances of [...ENTRANCES, "done"] as Entrances[]) {
        for (const messenger of entrances === "public" ? [false] : [false, true]) {
            for (const vmNetwork of ["DualStack", "IPv4"] as const) equal(`the spec: ${entrances}, ${vmNetwork}, messenger ${String(messenger)}`, refusal(() => assertEgressSpec(egressSpec({ ...cfg, vmNetwork }, messenger, { ...both, entrances }))), "");
        }
    }
    equal("the steps that one deploy may take", WAY.flatMap((a) => WAY.filter((b) => a !== b && isStep(a, b)).map((b) => `${a}>${b}`)),
        ["public>both", "public>moved", "both>public", "both>moved", "moved>public", "moved>both", "moved>private", "moved>done", "private>moved", "private>done", "done>private"]);
    const tcp = (direction: "ingress" | "egress", port: number, cidr: string) => ({ direction, protocol: "tcp" as const, port, peer: { cidr }, description: "x" });
    spec("a third way into the private relay", "takes nothing from anywhere", (s) => s.securityGroups.private.rules.push(tcp("ingress", 7443, "::/0")));
    spec("the VMs to the private relay's network", "one address", (s) => s.securityGroups.vm.rules.push(tcp("egress", 7443, "10.42.2.0/24")));
    spec("the VMs to the private relay's port 443", "allows exactly", (s) => s.securityGroups.vm.rules.push(tcp("egress", 443, RELAY6)));
    spec("an IPv4 route for the relay", "the relay route table must have exactly", (s) => s.routeTables.relay.routes.push({ cidr: "0.0.0.0/0", target: "igw" }));
    spec("the relay's ::/0 to the internet gateway", "the relay route table must have exactly", (s) => { s.routeTables.relay.routes[0].target = "igw"; });
    spec("a route for the VMs", "the VM route table must have no route", (s) => s.routeTables.vms.routes.push({ cidr: "::/0", target: "eigw" }));
    spec("a rule of the private relay left out", "must have exactly", (s) => { s.securityGroups.private.rules.pop(); });
    spec("a rule of the VMs' group twice", "lists a rule twice", (s) => { s.securityGroups.vm.rules.push(s.securityGroups.vm.rules[0]); });
    spec("the parts of another step", "are not those of relay.entrances", (s) => { s.parts = { ...s.parts, oldDoor: false }; });
    spec("no old relay's group while it runs", "exactly while the old relay is", (s) => { delete s.securityGroups.relay; });
    spec("a bastion inside a private network", "is not a global IPv6 address", () => undefined, { entrances: "both", bastion: { ...both.bastion!, ipv6: "fd00::1" } });
    spec("both relays without a bastion", "needs the bastion", () => undefined, { entrances: "both" });
    spec("a wider network ACL", "network ACL must allow exactly", (s) => s.nacl.egress.push({ ruleNo: 130, protocol: "tcp", action: "allow", cidr: "::/0", fromPort: 443, toPort: 443 }));
    refused("the messenger on the old relay", "messenger true with relay.entrances public", () => assertEgressSpec(egressSpec(cfg, true, { ...both, entrances: "public" })));
    config("the relay's address in another subnet", "relayPrivateIp 10.42.1.20 is not inside relaySubnetCidr", { relayPrivateIp: "10.42.1.20" });
    config("an address of the relay's that AWS keeps", "is reserved by AWS", { relayPrivateIp: "10.42.2.3" });
    config("the messenger's port for the relay", "is the messenger's port", { relayPort: 8443 });
    config("the relay's subnet over the VMs'", "overlap", { relaySubnetCidr: "10.42.1.0/24" });
    config("one resolver for the private relay", "relayResolvers6 must be exactly two", { relayResolvers6: ["2606:4700:4700::1111"] });
    config("a resolver that is no IPv6 address", "relayResolvers6 1.1.1.1 is not a global IPv6 address", { relayResolvers6: ["2606:4700:4700::1111", "1.1.1.1"] });
    config("a third kind of VM network", "vmNetwork", { vmNetwork: "IPv6" as never });

    const bastion = (change: Props, wrote: Props = {}) => () => settings({ entrances: "both", bastion: { ...TUNNEL, ...change } }, { ...BASTION, ...wrote });
    equal("the settings: the bastion, as its deploy wrote it down", both, { entrances: "both", bastion: { peering: PEERING, ipv6: "2001:db8:1:2::10", ipv4: "203.0.113.10", user: "tunnel", port: 8022 } });
    equal("the settings: finished without relay.entrances", [settings({}), settings(undefined)], [{ entrances: "done" }, { entrances: "done" }]);
    const ENTRANCES_AT = `${SETTINGS}.relay.entrances: `, BASTION_AT = `${SETTINGS}.relay.bastion`, OUTPUTS_AT = `${BASTION_AT}.outputs: ${outputs}`;
    refused("a misspelled setting", `${ENTRANCES_AT}"Both" is none of`, () => settings({ entrances: "Both", bastion: TUNNEL }));
    refused("an empty setting", `${ENTRANCES_AT}"" is none of`, () => settings({ entrances: "", bastion: TUNNEL }));
    refused("a setting without its value", `${ENTRANCES_AT}null is none of`, () => settings({ entrances: null, bastion: TUNNEL }));
    refused("the word for finished", `${ENTRANCES_AT}"done" is none of`, () => settings({ entrances: "done", bastion: TUNNEL }));
    refused("both without a bastion", `${BASTION_AT}: is missing, and ${SETTINGS}.relay.entrances "both" needs it`, () => settings({ entrances: "both" }));
    refused("three of the bastion's four settings", `${BASTION_AT}: port missing`, bastion({ port: undefined }));
    refused("an address of the bastion as a setting", `${BASTION_AT}.ipv6: no such setting`, bastion({ ipv6: "2001:db8:1:2::10" }));
    refused("a login with a blank", `${BASTION_AT}.user: "a b" is not a login name`, bastion({ user: "a b" }));
    refused("another port of the bastion", `${BASTION_AT}.port: 22 is neither 443 nor 8022`, bastion({ port: 22 }));
    refused("a port as a text", `${BASTION_AT}.port: "8022" is neither`, bastion({ port: "8022" }));
    refused("outputs that are not there", `${BASTION_AT}.outputs: ${path.join(out, "gone.json")} cannot be read`, bastion({ outputs: "gone.json" }));
    refused("a peer that the bastion does not know", `${OUTPUTS_AT} has no peeringConnectionIds.aienv: deploy the bastion first`, bastion({ peer: "aienv" }));
    refused("a peer that only looks like one", `${OUTPUTS_AT} has no peeringConnectionIds.constructor`, bastion({ peer: "constructor" }));
    refused("a bastion without an address yet", `${OUTPUTS_AT} has no bastionIpv6: deploy the bastion first`, bastion({}, { bastionIpv6: null }));
    refused("a bastion's network", `${OUTPUTS_AT}: bastionIpv6`, bastion({}, { bastionIpv6: "2001:db8:1:2::/64" }));
    refused("a private address for the bastion", `${OUTPUTS_AT}: bastionIpv6`, bastion({}, { bastionIpv6: "fd00::1" }));
    refused("a long form of the bastion's address", `${OUTPUTS_AT}: bastionIpv6`, bastion({}, { bastionIpv6: "2001:db8:1:2:0::10" }));
    refused("a private IPv4 address for the bastion", `${OUTPUTS_AT}: bastionIpv4`, bastion({}, { bastionIpv4: "10.0.0.1" }));
    refused("no peering connection", `${OUTPUTS_AT}: peeringConnectionIds.ai-env "vpc-0123456789abcdef0" is not`, bastion({}, { peeringConnectionIds: { "ai-env": "vpc-0123456789abcdef0" } }));
    equal("the plan of the VPC's block", ipv6Plan(BLOCK), { vms: VMS_64, relay: RELAY_64, address: "2001:db8:1234:5602::20" });
    for (const block of ["2001:db8:1234:5600::/64", "2001:db8:1234:5601::/56", "2001:db8:1234:5600::", "10.42.0.0/16"]) refused(`the block ${block}`, "is not an IPv6 /56", () => ipv6Plan(block));

    // The policies' sizes without white space, which AWS counts (6,144 for a managed policy), with ids of the length that AWS gives.
    const { imageName, logGroup } = JSON.parse(fs.readFileSync(path.join(out, "today", "image-config.json"), "utf-8")) as { imageName: string; logGroup: string };
    const names = (messenger: boolean, entrances: Entrances): Names => ({
        accountId: ACCOUNT, region: REGION, bucket: "ai-env-artifacts-0000000", imageName, logGroup, transcriptsBucket: transcriptsBucketName(ACCOUNT), s3EndpointId: "vpce-0123456789abcdef0", messenger,
        egress: {
            ...stackEgressNames(cfg, { entrances }), vmSubnetId: "subnet-00000000000000000", vmSecurityGroupId: "sg-00000000000000000", proxyInstanceId: "i-0123456789abcdef0", relayInstanceId: "i-0123456789abcdef1",
            connectorArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:network-connector:nc-00000000000000000`,
        },
    });
    const size = (d: PolicyDocument) => JSON.stringify(d).length;
    for (const entrances of [...ENTRANCES, "done"] as Entrances[]) {
        for (const messenger of entrances === "public" ? [false] : [false, true]) {
            const n = names(messenger, entrances);
            const sizes = Object.fromEntries(([["ai-env-deploy", deployPolicy], ["ai-env-deploy-egress", deployEgressPolicy], ["ai-env-deploy-dns", deployDnsPolicy], ["ai-env-deployer", deployerPolicy], ["ai-env-ops", opsPolicy]] as const).map(([k, f]) => [k, size(f(n))]));
            console.log(`  policy sizes, ${entrances.padEnd(8)} messenger ${messenger ? "on " : "off"}: ${Object.entries(sizes).map(([k, v]) => `${k} ${v}`).join(", ")}; the relay's role ${size(relayRolePolicy(n))}`);
            check(`the policies' sizes, ${entrances}`, Object.values(sizes).every((x) => x <= 6144), () => JSON.stringify(sizes));
            equal(`the policies' sizes, ${entrances}, messenger ${String(messenger)}`, [sizes["ai-env-deploy"], sizes["ai-env-deploy-egress"], sizes["ai-env-deploy-dns"], sizes["ai-env-deployer"]], [5929, 5983, 5700, 2069]);
            // The fullest one: with the messenger, and the old relay's `peers` still there.
            if (entrances === "both" && messenger) equal("the size of ai-env-ops, the fullest policy", sizes["ai-env-ops"], 6086);
        }
    }
}

function test(out: string, repo: string, only: string[]): void {
    const t = new Test(out);
    const wanted = (what: string) => only.length === 0 || only.some((w) => what.includes(w));
    const deploy = path.join(repo, "crates/ai-env-relay/deploy");
    const live: Checkout = { dir: path.join(out, "live"), root: t.root("root-live", path.join(out, "live-source/crates/ai-env-relay/deploy"), "live") };
    const today: Checkout = { dir: path.join(out, "today"), root: t.root("root-today", deploy, "today") };
    const old = [...OLD_PARTS, OLD_DOOR];
    const bastion = BASTION, on = { bastion, messenger: true };
    const [address, publicIp] = ["2001:db8:1234:5602::20", "198.51.100.20"];

    // That program reads its settings from a file.
    fs.writeFileSync(path.join(live.dir, "config", "dev.env"), "BUDGET_EMAIL=you@example.com\n");

    console.log("the words, forward:");
    const start = t.run("live", live, [], { entrances: "done" }, { up: true });
    equal("live: resources", start.state.length, 95);
    equal("live: refused by its own guard", start.refused, []);
    equal("live: the old relay's parts", list(start.state.map(keyOf).filter((k) => old.includes(k))), list(old));
    // The deployer's rights that the network needs come first; the other policies' texts are other ones since that commit too.
    const network = word(t, "network", today, start.state, { entrances: "public" }, {
        create: NETWORK_PARTS, update: [IMAGE, "aws:ec2/vpc:Vpc::ai-env-egress", VM_SUBNET, S3, RELAY_ROLE_POLICY], replace: [ZIP], total: 108,
    }, old, { names: POLICIES, update: ["ai-env-deploy-dns", "ai-env-ops"] });
    // In one deploy it is the same: what needs a new right waits until ai-env-deploy-dns has it (inForce).
    const rights = [`${T_POLICY}::ai-env-deploy-dns`, OPS];
    word(t, "network, its rights with it", today, start.state, { entrances: "public" }, {
        create: NETWORK_PARTS, update: [IMAGE, "aws:ec2/vpc:Vpc::ai-env-egress", VM_SUBNET, S3, RELAY_ROLE_POLICY, ...rights], replace: [ZIP], total: 108,
    }, old);
    const peering = word(t, "peering", today, network.state, { entrances: "public", bastion }, { create: [ACCEPTER, HTTPS_IN], update: [RELAY_ROUTES], total: 110 }, old);
    // The VMs' subnet is not among them, forward or back: it keeps its /64, which AWS takes from no subnet in use.
    const bothUpdates = [VM_NACL, ...VMS.connector, S3, BUDGET, RELAY_ROLE_POLICY, OPS];
    // ai-env-ops names the private relay's instance, so its new text is not known before that one is there.
    const relay = word(t, "relay", today, peering.state, { entrances: "both", ...on }, {
        create: [...SERVER_PARTS, ...VMS.rules, ...MESSENGER_PARTS], update: bothUpdates, total: 130,
    }, old, { names: POLICIES.filter((p) => p !== "ai-env-ops"), update: [] });
    const vms = word(t, "vms", today, relay.state, { entrances: "moved", ...on }, { total: 130 }, old);
    const close = word(t, "close", today, vms.state, { entrances: "private", ...on }, { delete: [OLD_DOOR], total: 129 }, OLD_PARTS);
    const clean = word(t, "clean", today, close.state, { entrances: "done", ...on }, { update: [VM_NACL, RELAY_ROLE_POLICY, OPS], delete: OLD_PARTS, total: 115 }, []);

    equal("vms: only two outputs change", changedOutputs(relay.state, vms.state), ["relayEntrances", "relayVmAddress"]);
    equal("close: only one output changes", changedOutputs(vms.state, close.state), ["relayEntrances"]);
    const spoken = ["relayEntrances", "relayAddress", "relayVmAddress", "relayInstanceId", "relayPrivateIp", "relayOldInstanceId", "relayPublicIp", "bastionIpv6", "bastionPort"];
    const [oldId, newId] = ["Instance-ai-env-relay-1", "Instance-ai-env-private-relay-1"];
    const door6 = [BASTION.bastionIpv6, 8022];
    equal("network: outputs", pick(network.state, ...spoken), ["public", address, null, oldId, "10.42.0.20", null, publicIp, null, null]);
    equal("peering: outputs", pick(peering.state, ...spoken), ["public", address, null, oldId, "10.42.0.20", null, publicIp, ...door6]);
    equal("relay: outputs", pick(relay.state, ...spoken), ["both", address, "10.42.0.20:7443", newId, "10.42.2.20", oldId, publicIp, ...door6]);
    equal("vms: outputs", pick(vms.state, ...spoken), ["moved", address, VMS.endpoint, newId, "10.42.2.20", oldId, publicIp, ...door6]);
    equal("clean: outputs", pick(clean.state, ...spoken), ["done", address, VMS.endpoint, newId, "10.42.2.20", null, null, ...door6]);
    equal("network: the VPC's outputs", pick(network.state, "vpcId", "vpcIpv6Block"), ["vpc-1", BLOCK]);
    // The old relay's hash and version are the ones of the binary it runs, whatever this checkout has.
    equal("network: the hash of the old relay's binary", pick(network.state, "relayArtifactSha256"), [sha256("relay live")]);
    equal("relay: the hash of the private relay's binary", pick(relay.state, "relayArtifactSha256"), [sha256("relay today")]);
    const frozen = (state: State[]) => [...old].sort().map((k) => state.find((s) => keyOf(s) === k)).map((s) => [s?.urn, s?.id, s?.inputs]);
    equal("from live to vms: the old relay's parts are what they were", frozen(vms.state), frozen(start.state));

    console.log("the way back:");
    const back = word(t, "back, from private to moved", today, close.state, { entrances: "moved", ...on }, { create: [OLD_DOOR], total: 130 }, OLD_PARTS);
    const back2 = word(t, "back, from moved to both", today, back.state, { entrances: "both", ...on }, { total: 130 }, old);
    equal("back, from moved to both: only two outputs change", changedOutputs(back.state, back2.state), ["relayEntrances", "relayVmAddress"]);
    const withdrawn = { delete: [...SERVER_PARTS, ...VMS.rules, ...MESSENGER_PARTS], update: bothUpdates, total: 110 };
    word(t, "back, from both to public", today, unprotected(back2.state), { entrances: "public", bastion }, withdrawn, old);

    console.log("in two deploys:");
    const move = word(t, "public to moved", today, network.state, { entrances: "moved", ...on }, {
        create: [ACCEPTER, HTTPS_IN, ...SERVER_PARTS, ...VMS.rules, ...MESSENGER_PARTS], update: [RELAY_ROUTES, ...bothUpdates], total: 130,
    }, old);
    word(t, "the same again", today, move.state, move.settings, { total: 130 }, old);
    equal("public to moved: the same stack as by single steps", move.state, vms.state);
    const finish = word(t, "moved to finished", today, move.state, { entrances: "done", ...on }, { update: [VM_NACL, RELAY_ROLE_POLICY, OPS], delete: old, total: 115 }, []);
    word(t, "the same again", today, finish.state, finish.settings, { total: 115 }, []);
    equal("moved to finished: the same stack as by single steps", finish.state, clean.state);
    // What the messenger holds does not go by a setting: Pulumi refuses, until somebody lifts the protection of these two.
    const stores = [`aws:dynamodb/table:Table::${M}`, `aws:s3/bucket:Bucket::${M}`];
    equal("moved to public: refused by Pulumi", t.run("moved to public", today, move.state, { entrances: "public", bastion }).refused.sort(), stores.map((k) => `the engine: ${k} is protected and would be deleted`).sort());
    word(t, "moved to public", today, unprotected(move.state), { entrances: "public", bastion }, withdrawn, old);

    console.log("a finished stack:");
    // New code: another binary, another unit in the boot script. The image that AWS now offers is another one too, and changes nothing.
    const newer: Checkout = { dir: today.dir, root: t.root("root-newer", deploy, "newer", "# newer") };
    fs.cpSync(path.join(today.root, "target/image"), path.join(newer.root, "target/image"), { recursive: true });
    const fresh = word(t, "new code", newer, clean.state, clean.settings, { replace: [PRIVATE_INSTANCE, BOOT, BINARY], update: [BINARY_PARAMETER, OPS], total: 115 }, [], undefined, "ami-2");
    const order = fresh.plan.steps.filter((s) => keyOf(s) === PRIVATE_INSTANCE).map((s) => s.op);
    equal("new code: the old instance goes first", order, ["delete-replaced", "replace", "create-replacement"]);
    const addresses = (state: State[]) => state.filter((s) => keyOf(s) === PRIVATE_INSTANCE).map((s) => [s.inputs.privateIp, s.inputs.ipv6Addresses, s.inputs.ami]);
    equal("new code: both addresses and the image are the same", [addresses(fresh.state), addresses(clean.state)], Array(2).fill([["10.42.2.20", [address], "ami-1"]]));
    equal("new code: another instance", pick(fresh.state, "relayInstanceId"), ["Instance-ai-env-private-relay-2"]);
    const elsewhere = { bastionIpv6: "2001:db8:9:2::10", bastionIpv4: "203.0.113.20", peeringConnectionIds: { "ai-env": "pcx-0fedcba9876543210" } };
    word(t, "another bastion", today, clean.state, { entrances: "done", bastion: elsewhere, messenger: true }, {
        replace: [ACCEPTER, PRIVATE_INSTANCE, BOOT], update: [RELAY_ROUTES, HTTPS_IN, MESSENGER_IN, OPS], total: 115,
    }, []);
    const everything = t.run("a new stack: preview", today, [], { entrances: "done" }).plan;
    const news = word(t, "a new stack, without bastion and messenger", today, [], { entrances: "done" }, { create: ops(everything, "create"), total: 98 }, []);
    equal("a new stack: outputs", pick(news.state, ...spoken), ["done", address, VMS.endpoint, newId, "10.42.2.20", null, null, null, null]);

    const two = vmsBy(VMS.other);
    console.log(`the VMs with the other network (vmNetwork ${two.network}):`);
    const other: Checkout = { dir: t.copy("other", { vmNetwork: two.network }), root: today.root };
    const both2 = word(t, "relay", other, peering.state, { entrances: "both", ...on }, {
        create: [...SERVER_PARTS, ...two.rules, ...MESSENGER_PARTS], update: [...bothUpdates.filter((k) => k !== CONNECTOR), ...two.connector], total: 130,
    }, old);
    const vms2 = word(t, "vms", other, both2.state, { entrances: "moved", ...on }, { total: 130 }, old);
    equal("vms with the other network: outputs", pick(vms2.state, "relayVmAddress", "relayAddress"), [two.endpoint, address]);

    guardCases(t, today, relay, network, wanted);
    planCases(t, { start: start.state, network, peering, relay, vms, close, clean, move, finish, fresh }, wanted);
    specCases(out, wanted);

    console.log(`infra-plans: ${passed} checks passed, ${failures} failed`);
    process.exit(failures === 0 ? 0 : 1);
}

if (process.argv[2] === "program") {
    program(JSON.parse(fs.readFileSync(process.argv[3], "utf-8"))).then(() => process.exit(0), (e) => {
        console.error(e);
        process.exit(1);
    });
} else if (process.argv[2] === "test") test(process.argv[3], process.argv[4], process.argv.slice(5));

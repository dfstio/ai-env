// The relay (S13, plans/s13-contracts.md §I-infra.4.3): what both relays share, and the old relay.
//
// Shared: the role ai-env-relay (relayRolePolicy beside the AWS managed SSM agent policy) with its instance profile, and the
// log group, whose streams begin with the instance's id. The relay's lists and its TLS pair are `ai-env relay`'s, written as
// the deployer at their first use (`access` and `agent-revoked` by ops as well, R-147): Pulumi never holds them (LD-I5: the
// grants name private sources; a SecureString in Pulumi's state would hold the key).
//
// The private relay, the one that new code goes to, is private-relay.ts.
//
// The old relay: a t4g.nano in the proxy subnet with an Elastic IP, as it was made before there was a private one. It is
// here so that everybody can move from one to the other while both run (entrances.ts), and goes with the last step. Its
// parts are frozen: whatever is made from code (user data, boot script, binary, the parameter that names it) keeps the value
// that Pulumi's state has (`ignoreChanges`, egress-spec.ts OLD_RELAY_FROZEN), because the running relay installs within a
// minute what its parameter names, and a changed user data replaces its server. So the program writes FROZEN there, and
// check-plan refuses any step on these parts but `same`.
//
// Administration through SSM only (no key pair, no port 22), IMDSv2 with hop limit 1. The scratch:relay-policy marker is
// edited by `make preview-scratch NEGATIVE=relay-role-widen`.
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import { Egress, EgressGuard, EgressProviders, RelayGroup } from "./egress";
import { AMI_PARAMETER, EgressSpec, FROZEN, NET, OLD_RELAY_FROZEN } from "./egress-spec";
import { Artifacts, uploadCopy } from "./image";
import { Messenger, createMessenger } from "./messenger";
import { Names, RELAY_INSTANCE_PROFILE_NAME, RELAY_KEY_PREFIX, RELAY_ROLE_NAME, SSM_INSTANCE_POLICY_ARN, relayRolePolicy, relayTrustPolicy } from "./policies";
import { PrivateRelay, createPrivateRelay } from "./private-relay";
import { parseRelayArtifactValue } from "./relay-spec";

/** What `make relay-artifact` wrote; `binaryPath` resolved, `uploadPath` the verified copy the upload reads. */
export interface RelayJson {
    binary: string;
    binaryPath: string;
    uploadPath: string;
    sha256: string;
    key: string;
    version: string;
}

/**
 * relay.json from $RELAY_JSON (default target/relay/relay.json), relative to $AI_ENV_REPO_ROOT (default the parent of
 * infra/), as loadImageJson reads image.json: the key must be the sha256's, and the binary is read once and hashed again
 * (a stale relay.json must not upload another binary under its key); the upload then reads a content-addressed,
 * read-only copy (image.ts uploadCopy).
 */
export function loadRelayJson(): RelayJson {
    const root = path.resolve(process.env.AI_ENV_REPO_ROOT || path.join(__dirname, ".."));
    const file = path.resolve(root, process.env.RELAY_JSON || path.join("target", "relay", "relay.json"));
    if (!fs.existsSync(file)) throw new Error(`${file} not found: run make relay-artifact (it cross-builds the relay and writes relay.json)`);
    const fail = (what: string): never => { throw new Error(`${file}: ${what}`); };
    const raw = JSON.parse(fs.readFileSync(file, "utf-8"));
    const str = (v: unknown, field: string): string => (typeof v === "string" && v.length > 0 ? v : fail(`${field} must be a non-empty string`));
    const sha256 = str(raw.sha256, "sha256");
    if (!/^[0-9a-f]{64}$/.test(sha256)) fail("sha256 must be 64 lowercase hex digits");
    const key = str(raw.key, "key");
    const want = `${RELAY_KEY_PREFIX}${sha256.slice(0, 16)}`;
    if (key !== want) fail(`key ${key} does not match the sha256 (expected ${want}): run make relay-artifact`);
    const version = str(raw.version, "version");
    if (!/^[0-9A-Za-z.+-]{1,32}$/.test(version)) fail("version must be 1 to 32 of 0-9 A-Z a-z . + -");
    const binary = str(raw.binary, "binary");
    const binaryPath = path.resolve(root, binary);
    if (!fs.existsSync(binaryPath)) fail(`${binaryPath} not found: run make relay-artifact`);
    // Read once: the bytes hashed here are the bytes copied for the upload.
    const bytes = fs.readFileSync(binaryPath);
    const actual = crypto.createHash("sha256").update(bytes).digest("hex");
    if (actual !== sha256) fail(`${binaryPath} has sha256 ${actual}, not the recorded one: relay.json is stale, run make relay-artifact`);
    const uploadPath = uploadCopy(file, bytes, sha256, path.join(path.dirname(file), "upload"), "");
    return { binary, binaryPath, uploadPath, sha256, key, version };
}

/** What both relays share. */
export interface RelayIdentity {
    role: aws.iam.Role;
    rolePolicy: aws.iam.RolePolicy;
    ssmAttachment: aws.iam.RolePolicyAttachment;
    profile: aws.iam.InstanceProfile;
    logGroup: aws.cloudwatch.LogGroup;
}

export interface OldRelay {
    instance: aws.ec2.Instance;
    eip: aws.ec2.Eip;
    eipAssociation: aws.ec2.EipAssociation;
    boot: aws.s3.BucketObjectv2;
    artifact: aws.s3.BucketObjectv2;
    artifactParameter: aws.ssm.Parameter;
}

export interface Relay extends RelayIdentity {
    /** The relay that the stack's outputs speak of: the private one as soon as it is there, before that the old one. */
    instance: aws.ec2.Instance;
    securityGroup: aws.ec2.SecurityGroup;
    /** What that relay's parameter names: its binary's SHA-256 and version. */
    artifactSha256: pulumi.Output<string>;
    version: pulumi.Output<string>;
    /** The old relay, until the last step. */
    old?: OldRelay;
    /** The private relay, from relay.entrances both on. */
    own?: PrivateRelay;
    messenger?: Messenger;
}

/** What the messenger's parts need beside the relay's: the stack's account, which their names and documents hold, and the deployer's policy. */
export interface MessengerDeps {
    accountId: pulumi.Output<string>;
    deployDnsPolicy: aws.iam.Policy;
}

/**
 * The relays' resources, every one with the Pulumi name the inventory lists, and nothing else; the messenger's with
 * `messengerDeps`. `relayJson` is the binary that the private relay gets: none is needed while there is only the old one.
 */
export function createRelay(
    spec: EgressSpec, guard: EgressGuard, names: pulumi.Output<Names>, net: Egress, artifacts: Artifacts, relayJson: RelayJson | undefined, tags: Record<string, string>,
    providers: EgressProviders, messengerDeps?: MessengerDeps,
): Relay {
    const cfg = spec.cfg;
    const opts = { provider: providers.aws };
    const logGroup = new aws.cloudwatch.LogGroup(NET.relayLogGroup, { name: cfg.relayLogGroup, retentionInDays: cfg.relayLogRetentionDays, tags }, opts);
    const role = new aws.iam.Role(RELAY_ROLE_NAME, {
        name: RELAY_ROLE_NAME, description: "ai-env relay: SSM agent, its own parameters and binary, its log group (root units only)", assumeRolePolicy: JSON.stringify(relayTrustPolicy()), tags,
    }, opts);
    const ssmAttachment = new aws.iam.RolePolicyAttachment(`${RELAY_ROLE_NAME}-ssm`, { role: role.name, policyArn: SSM_INSTANCE_POLICY_ARN }, opts);
    const rolePolicy = new aws.iam.RolePolicy(RELAY_ROLE_NAME, { name: RELAY_ROLE_NAME, role: role.id, policy: names.apply((n) => JSON.stringify(relayRolePolicy(n))) }, opts); // scratch:relay-policy
    const profile = new aws.iam.InstanceProfile(RELAY_INSTANCE_PROFILE_NAME, { name: RELAY_INSTANCE_PROFILE_NAME, role: role.name, tags }, opts);
    const identity: RelayIdentity = { role, rolePolicy, ssmAttachment, profile, logGroup };

    const old = net.oldRelay && createOldRelay(spec, guard, net, net.oldRelay, artifacts, identity, tags, providers);
    const messenger = messengerDeps && createMessenger(guard, net, messengerDeps.accountId, role, messengerDeps.deployDnsPolicy, tags, providers.aws);
    if (spec.parts.server) {
        if (relayJson === undefined) throw new Error("the private relay needs its binary: make relay-artifact");
        const own = createPrivateRelay(spec, net, artifacts, identity, relayJson, tags, providers, messenger && messengerDeps && { ...messenger, accountId: messengerDeps.accountId });
        return {
            ...identity, old, own, messenger, instance: own.instance, securityGroup: net.privateRelay.securityGroup,
            artifactSha256: pulumi.output(relayJson.sha256), version: pulumi.output(relayJson.version),
        };
    }
    if (old === undefined || net.oldRelay === undefined) throw new Error("a stack without the private relay has the old one (relayParts)");
    // The value in the state, not one of this checkout: the relay that runs has the binary that this parameter names.
    const value = old.artifactParameter.insecureValue.apply((text) => {
        const a = parseRelayArtifactValue(text);
        if (typeof a === "string") throw new Error(`the old relay's parameter ${cfg.relayParameterPrefix}/artifact: ${a}`);
        return a;
    });
    return { ...identity, old, messenger, instance: old.instance, securityGroup: net.oldRelay.securityGroup, artifactSha256: value.sha256, version: value.version };
}

/** The old relay as it runs (the head of this file). */
function createOldRelay(
    spec: EgressSpec, guard: EgressGuard, net: Egress, group: RelayGroup, artifacts: Artifacts, identity: RelayIdentity, tags: Record<string, string>, providers: EgressProviders,
): OldRelay {
    const cfg = spec.cfg;
    const opts = { provider: providers.aws };
    const named = (name: string) => ({ ...tags, Name: name });
    const frozen = (part: keyof typeof OLD_RELAY_FROZEN) => ({ ...opts, ignoreChanges: [...OLD_RELAY_FROZEN[part]] });
    const boot = new aws.s3.BucketObjectv2(NET.relayBoot, {
        bucket: artifacts.bucket.id, key: FROZEN, content: FROZEN, contentType: "text/x-shellscript", tags,
    }, { ...frozen("boot"), dependsOn: [artifacts.publicAccess] });
    const artifact = new aws.s3.BucketObjectv2(NET.relayArtifact, {
        bucket: artifacts.bucket.id, key: FROZEN, source: new pulumi.asset.StringAsset(FROZEN), contentType: "application/octet-stream", tags,
    }, { ...frozen("artifact"), dependsOn: [artifacts.publicAccess] });
    const artifactParameter = new aws.ssm.Parameter(NET.relayArtifactParameter, {
        name: `${cfg.relayParameterPrefix}/artifact`, type: "String", tier: "Standard", dataType: "text", insecureValue: FROZEN,
        description: "ai-env relay: the hash-pinned binary its reload unit installs (make relay-artifact)", tags,
    }, frozen("parameter"));
    const instance = new aws.ec2.Instance(NET.relayInstance, {
        ami: aws.ssm.getParameterOutput({ name: AMI_PARAMETER }, opts).insecureValue,
        instanceType: cfg.relayInstanceType,
        subnetId: net.proxySubnet.id,
        privateIp: cfg.relayIp,
        // LD-I7: read back as "the primary interface has a public address", which the Elastic IP gives.
        associatePublicIpAddress: true,
        vpcSecurityGroupIds: [group.securityGroup.id],
        iamInstanceProfile: identity.profile.name,
        metadataOptions: { httpEndpoint: "enabled", httpTokens: "required", httpPutResponseHopLimit: 1, instanceMetadataTags: "disabled" },
        rootBlockDevice: { volumeType: "gp3", volumeSize: 8, encrypted: true, deleteOnTermination: true },
        creditSpecification: { cpuCredits: "standard" },
        userData: FROZEN,
        userDataReplaceOnChange: true,
        tags: named(NET.relayInstance),
        volumeTags: named(NET.relayInstance),
    }, {
        ...frozen("instance"),
        // The fixed private IP cannot be held by two instances.
        deleteBeforeReplace: true,
        dependsOn: [
            net.proxyRouteAssociation, net.dhcpAssociation, net.s3Endpoint, ...group.rules, identity.logGroup, boot, artifact, artifactParameter, identity.rolePolicy,
            identity.ssmAttachment,
        ],
    });
    guard.track("relay-instance", instance.id);
    const eip = new aws.ec2.Eip(NET.relayEip, { domain: "vpc", tags: named(NET.relayEip) }, opts);
    guard.track("relay-eip", eip.id);
    const eipAssociation = new aws.ec2.EipAssociation(NET.relayEip, { allocationId: eip.allocationId, instanceId: instance.id }, opts);
    return { instance, eip, eipAssociation, boot, artifact, artifactParameter };
}

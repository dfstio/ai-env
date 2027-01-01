// ai-env S3 infrastructure (plans/s3-plan.md §8, §9): the artifacts bucket with the hash-keyed image zip, the log
// group, the build and execution roles, the runtime user ai-env-runtime, the ai-env-deploy policy, the monthly budget
// and the aws-native MicrovmImage ai-env-agent. S5 (plans/s5-plan.md) adds the egress side (egress.ts): a VPC without
// Amazon DNS, the squid proxy and the network connector `ai-env-egress`. S8 operators (plans/s8-operators-plan.md)
// adds the operator identities (iam.ts): the users ai-env-deployer and ai-env-ops, without any key, holding the stack's
// policies (the deployer the three deploy policies, its supplement and ai-env-ops; ops ai-env-ops), and the proxy's
// three SSM documents (egress.ts, from infra/proxy/documents). The account root runs the bootstrap deploy once. S9
// (plans/s9-plan.md §5) adds the transcript store: the bucket ai-env-transcripts-<acct> with its settings
// (transcripts.ts) and the S3 gateway endpoint (egress.ts), with five outputs. S13 (plans/s13-contracts.md §I-infra) adds
// the relay: an always-on instance without a public address in a subnet of its own (private-relay.ts), reached through a
// bastion, with its role, log group, hash-pinned binary and the parameter that names it; and, until everybody has moved to
// it, the one before it, which has a public address (relay.ts). RELAY_ENTRANCES and the BASTION_ lines of
// config/<stack>.env say where the stack stands (entrances.ts).
// microvm61b (plans/go-live-plan.md W2) adds the workers on servers of your own (workers.ts): with WORKERS in
// config/<stack>.env (workers-spec.ts), an IAM Roles Anywhere trust anchor holding the relay CA's certificate, a profile
// and one role per worker, and four outputs; without it, nothing. The messenger of the relay (messenger.ts), with
// MESSENGER=on in the same file (messenger-spec.ts): its table, bucket, log group, role, endpoint and port, and seven
// outputs; without it, nothing.
//
// Why it looks like this: the MicroVM API exists in one region only, so both providers are explicit objects with
// the region from a constant and the program refuses a stack whose aws:region or aws-native:region says otherwise
// (a default provider would follow the CLI's default region). No secret exists in config, outputs or state (D17,
// D23); per-stack settings come from config/<stack>.env. Outputs feed `ai-env infra status`
// (bridge.toml [aws] and state/infra.toml).
import * as path from "path";
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import * as awsnative from "@pulumi/aws-native";
import { budgetSettings, createBudget } from "./budget";
import { createEgress, guardEgress } from "./egress";
import { assertEgressSpec, assertProxyDocuments, egressSpec, loadEgressConfig, readAllowText, readProxyDocuments, relayVmAddress as vmAddress, stackEgressNames } from "./egress-spec";
import { relayWay } from "./entrances";
import { createDeployDnsPolicy, createIam } from "./iam";
import { createArtifacts, createImage, loadImageConfig, loadImageJson } from "./image";
import { messengerOn } from "./messenger-spec";
import { Names, PROJECT, REGION, WORKER_PARAMETER_PREFIX, canonicalPolicySha256, transcriptsBucketName } from "./policies";
import { createRelay, loadRelayJson } from "./relay";
import { createTranscripts } from "./transcripts";
import { createWorkers } from "./workers";
import { loadEnvConfig, workersSpec } from "./workers-spec";

const stack = pulumi.getStack();

// The region pin: throw before any resource is registered.
for (const pkg of ["aws", "aws-native"]) {
    const configured = new pulumi.Config(pkg).get("region");
    if (configured !== undefined && configured !== REGION) {
        throw new Error(`${pkg}:region is ${configured} in stack ${stack}, but ai-env is pinned to ${REGION} (the MicroVM API answers 403 elsewhere): pulumi config rm ${pkg}:region --stack ${stack}`);
    }
}

// The stack's settings (config/<stack>.env, workers-spec.ts loadEnvConfig), first of all the messenger and the way of the
// relay, which the egress spec, the policies and the relay's boot script follow.
const envFile = path.join(__dirname, "config", `${stack}.env`);
const stackEnv = loadEnvConfig(envFile);
const messenger = messengerOn(stackEnv, envFile);
const way = relayWay(stackEnv, envFile);

// The egress spec (S5): refused before any resource is registered, then guarded: the transform checks every resource
// registered after this line against the stack inventory, wherever in the program it comes from, and later
// transform registrations throw. `make preview-scratch NEGATIVE=...` disables the asserts through their scratch:assert
// and scratch:assert-documents markers (and the guard through egress.ts's scratch:guard), so the next layer alone must
// refuse. S8 operators: the proxy's SSM documents (infra/proxy/documents) are read once, asserted like the spec, and
// the guard holds each Document resource to exactly what was read.
const egressConfig = loadEgressConfig();
const egress = egressSpec(egressConfig, messenger, way);
// S9: allow.txt names no AWS host (the stack adds the transcripts bucket's itself).
const allowText = readAllowText();
assertEgressSpec(egress, allowText); // scratch:assert
const documents = readProxyDocuments();
assertProxyDocuments(documents); // scratch:assert-documents
const imageConfig = loadImageConfig();
// microvm61b: the stack's workers (WORKERS and RELAY_CA_PEM) are judged before the guard, whose inventory holds their
// resources; none without WORKERS.
const workerSpec = workersSpec(stackEnv, envFile);
const guard = guardEgress(egress, imageConfig, documents, workerSpec);

const budget = budgetSettings(stackEnv, envFile);
const imageJson = loadImageJson();
// S13: the private relay's binary (make relay-artifact), hashed again like the image zip. The old relay keeps its own.
const relayJson = egress.parts.server ? loadRelayJson() : undefined;

const tags: Record<string, string> = { Project: PROJECT, Stack: stack };
const awsProvider = new aws.Provider(`aws-${REGION}`, { region: REGION });
const nativeProvider = new awsnative.Provider(`aws-native-${REGION}`, { region: REGION });

const accountId = aws.getCallerIdentityOutput({}, { provider: awsProvider }).accountId;
// S9: the guard compares the transcript store's policies and the bucket's name for this account.
guard.track("account", accountId);
const artifacts = createArtifacts(imageConfig, imageJson, tags, awsProvider);
const names: pulumi.Output<Names> = pulumi.all([accountId, artifacts.bucket.bucket]).apply(([acct, bucket]) => ({
    accountId: acct, region: REGION, bucket, imageName: imageConfig.imageName, logGroup: imageConfig.logGroup, egress: stackEgressNames(egressConfig, way),
    transcriptsBucket: transcriptsBucketName(acct), messenger,
}));
// First of the policies: the VPC, the relay's network and the messenger's parts wait for the rights it gives the deployer.
const deployDnsPolicy = createDeployDnsPolicy(names, tags, awsProvider);
const net = createEgress(egress, guard, names, accountId, documents, deployDnsPolicy, tags, { aws: awsProvider, native: nativeProvider });
// S9: the bucket's policy names the S3 gateway endpoint (its aws:SourceVpce conditions): built from that resource.
const transcripts = createTranscripts(guard, accountId, net.s3Endpoint.id, tags, awsProvider);
// S13: the relay, or on the way from one to the other both; with the messenger, its parts too.
const relay = createRelay(egress, guard, names, net, artifacts, relayJson, tags, { aws: awsProvider, native: nativeProvider }, messenger ? { accountId, deployDnsPolicy } : undefined);
// The deploy policy (ai-env-deployer's) waits for the VM subnet and security group (its CreateNetworkConnector
// condition), as does the operator role's Deny in egress.ts (its NotResource).
const deployNames: pulumi.Output<Names> = pulumi.all([names, net.vmSubnet.id, net.vmSecurityGroup.id]).apply(([n, vmSubnetId, vmSecurityGroupId]) => ({
    ...n, egress: { ...n.egress, vmSubnetId, vmSecurityGroupId },
}));
// The runtime policy waits for the connector itself: S7 D5 grants GetNetworkConnector on exactly that ARN
// (ReadTheEgressConnector), and on nothing else.
const runtimeNames: pulumi.Output<Names> = pulumi.all([names, net.connector.arn]).apply(([n, connectorArn]) => ({
    ...n, egress: { ...n.egress, connectorArn },
}));
// S8 operators: the ops policy waits for the proxy instance, whose ARN scopes start, stop and SendCommand (never a
// tag); a replaced proxy gives the policy a new version. `make preview-scratch NEGATIVE=miswired` builds it from another
// resource's id through the scratch:ops-names marker (check-plan holds the document to that dependency). S13: and for
// the relay instance (its start and stop, Instances): of two, the private one.
const opsNames: pulumi.Output<Names> = pulumi.all([names, net.instance.id, relay.instance.id]).apply(([n, proxyInstanceId, relayInstanceId]) => ({ // scratch:ops-names
    ...n, egress: { ...n.egress, proxyInstanceId, relayInstanceId },
}));
const iam = createIam(names, deployNames, runtimeNames, opsNames, deployDnsPolicy, tags, awsProvider);
const image = createImage(imageConfig, REGION, tags, { buildRole: iam.buildRole, buildPolicy: iam.buildPolicy, artifacts }, nativeProvider);
const monthly = createBudget(budget, REGION, tags, awsProvider, messenger);
// microvm61b: the workers' trust anchor, roles and profile (none without WORKERS), after the policies that allow them.
const workers = createWorkers(workerSpec, accountId, iam, guard, tags, awsProvider);

// Consumed by `ai-env infra status` (camelCase; none of them is secret).
export const region = REGION;
export { accountId };
export const imageName = image.name;
export const imageArn = image.imageArn;
export const imageState = image.state;
export const latestActiveImageVersion = image.latestActiveImageVersion;
export const latestFailedImageVersion = image.latestFailedImageVersion;
export const executionRoleArn = iam.executionRole.arn;
export const buildRoleArn = iam.buildRole.arn;
export const runtimeUserName = iam.runtimeUser.name;
export const runtimeUserArn = iam.runtimeUser.arn;
export const deployPolicyArn = iam.deployPolicy.arn;
export const budgetName = monthly.name;
export const bucket = artifacts.bucket.bucket;
export const zipKey = artifacts.zip.key;
export const zipSha256 = imageJson.sha256;
export const logGroup = artifacts.logGroup.name;
export const claudeVersion = imageJson.claudeVersion;
export const shimVersion = imageJson.shimVersion;
// S5 egress (contract 5; `ai-env infra status` maps connectorArn and proxyPrivateIp into bridge.toml [aws]).
export const connectorArn = net.connector.arn;
export const connectorName = net.connector.name;
export const proxyPrivateIp = net.instance.privateIp;
export const proxyInstanceId = net.instance.id;
export const egressVpcId = net.vpc.id;
export const vmSubnetId = net.vmSubnet.id;
export const vmEgressSecurityGroupId = net.vmSecurityGroup.id;
export const proxySecurityGroupId = net.proxySecurityGroup.id;
export const operatorRoleArn = net.operatorRole.arn;
export const egressLogGroup = net.logGroup.name;
export const dnsMode = egressConfig.dnsMode;
export const parameterPrefix = egressConfig.parameterPrefix;
// SHA-256 (lowercase hex) of the exact squid.conf and allow parameter values written above: `ai-env egress status`
// compares the live parameters with them (state/infra.toml).
export const squidConfSha256 = net.squidConfSha256;
export const allowSha256 = net.allowSha256;
// S8 operators (contracts §1.2; `ai-env infra status` records them in state/infra.toml): names and ARNs only, never a
// key. The absence of deployerUserName means the stack has no deployer yet (the bootstrap, as the account root).
export const deployerUserName = iam.deployerUser.name;
export const deployerUserArn = iam.deployerUser.arn;
export const opsUserName = iam.opsUser.name;
export const opsUserArn = iam.opsUser.arn;
export const deployerPolicyArn = iam.deployerPolicy.arn;
export const opsPolicyArn = iam.opsPolicy.arn;
export const deployEgressPolicyArn = iam.deployEgressPolicy.arn;
export const deployDnsPolicyArn = iam.deployDnsPolicy.arn;
export const proxyReloadDocument = net.documents.reload.name;
export const proxyStatusDocument = net.documents.status.name;
export const proxyPatchDocument = net.documents.patch.name;
// S9 (contracts §7.6; `ai-env infra status` records them in state/infra.toml): the transcripts bucket, the S3 gateway
// endpoint with the proxy's route table it sits on, and the canonical hashes of the two policies, which `ai-env egress
// status` compares with the live documents (names, ids and hashes only: D17).
export const transcriptsBucket = transcripts.bucket.bucket;
export const s3EndpointId = net.s3Endpoint.id;
export const s3EndpointPolicySha256 = net.s3EndpointPolicy.apply(canonicalPolicySha256);
export const transcriptsBucketPolicySha256 = transcripts.policyDocument.apply(canonicalPolicySha256);
export const proxyRouteTableId = net.proxyRouteTable.id;
// S13 (plans/s13-contracts.md §I; `ai-env infra status` records them in state/infra.toml): the relay, names, ids,
// addresses and its binary's hash only. From RELAY_ENTRANCES=both on they are the private relay's, before that the old one's.
export const relayInstanceId = relay.instance.id;
export const relayPrivateIp = relay.instance.privateIp;
export const relaySecurityGroupId = relay.securityGroup.id;
export const relayRoleArn = relay.role.arn;
export const relayLogGroup = relay.logGroup.name;
export const relayParameterPrefix = egressConfig.relayParameterPrefix;
export const relayPort = egressConfig.relayPort;
export const relayArtifactSha256 = relay.artifactSha256;
export const relayVersion = relay.version;
// The way to the relay (entrances.ts): the setting, `done` when there is none; what the bastion's own configuration needs of
// this network, and what the tunnels need of the bastion; the relay that MicroVMs use, named by the setting; and the old
// relay, while there is one.
export const relayEntrances = way.entrances;
export const vpcId = net.vpc.id;
export const vpcIpv6Block = net.vpc.ipv6CidrBlock;
export const relayAddress = net.ipv6.apply((x) => x?.address);
export const bastionIpv6 = way.bastion?.ipv6;
export const bastionIpv4 = way.bastion?.ipv4;
export const bastionUser = way.bastion?.user;
export const bastionPort = way.bastion?.port;
export const relayVmAddress = egress.parts.server ? net.ipv6.apply((x) => (x === undefined ? undefined : vmAddress(egressConfig, way, x.address))) : undefined;
export const relayOldInstanceId = egress.parts.server ? relay.old?.instance.id : undefined;
export const relayPublicIp = relay.old?.eip.publicIp;
// The messenger: names, ids and the canonical hashes of its two resource policies. `ai-env infra status` records the table,
// the endpoint and its policy's hash in state/infra.toml: with them `ai-env egress status` expects the messenger's port on
// the relay and its endpoint. Absent without MESSENGER=on.
export const messengerTable = relay.messenger?.table.name;
export const messengerBucket = relay.messenger?.bucket.bucket;
export const messengerBucketPolicySha256 = relay.messenger?.bucketPolicy.apply(canonicalPolicySha256);
export const messengerLogGroup = relay.messenger?.logGroup.name;
export const messengerRoleArn = relay.messenger?.role.arn;
export const dynamodbEndpointId = relay.messenger?.endpoint.id;
export const dynamodbEndpointPolicySha256 = relay.messenger?.endpointPolicy.apply(canonicalPolicySha256);
// microvm61b (bridge/infra.rs check_workers; `ai-env infra status` records them in state/infra.toml, and `ai-env worker
// server-config` prints them for a server): the workers' trust anchor and profile, each worker's role by its id, and
// their parameters' prefix; ARNs and names only. Absent without WORKERS.
export const workerTrustAnchorArn = workers?.anchor.arn;
export const workerProfileArn = workers?.profile.arn;
export const workerRoleArns = workers === undefined ? undefined : pulumi.all(Object.fromEntries([...workers.roles].map(([id, role]) => [id, role.arn])));
export const workerParameterPrefix = workers === undefined ? undefined : WORKER_PARAMETER_PREFIX;

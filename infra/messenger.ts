// The messenger's parts in AWS (messenger-spec.ts says when the stack has them, plans/messenger/architecture.md why): the
// table ai-env-messenger with every message, account and pause; the bucket ai-env-messenger-<accountId> with the files and
// the record, and its six settings as the transcripts bucket has them; the log group /ai-env/messenger, which the relay's
// CloudWatch agent writes; the role ai-env-relay-messenger, which the relay's own role takes; and the DynamoDB gateway
// endpoint on the proxy's route table, where the relay sits. The messenger itself runs in the relay (relay.ts).
//
// Why a role of its own: the relay's process is the one that anyone on the internet can talk to. It gets the keys of this
// role, an hour at a time, and never those of the instance, whose role reads the relay's TLS key.
//
// Why the endpoint: DynamoDB is then reached without the internet, and its policy admits this role and this table alone.
// The VMs' route table has no route, as before, and their security group allows no rule to it: no VM reaches the table.
//
// forceDestroy and no deletion protection: `make destroy` deletes the table and the bucket, after ops.sh named the oldest
// record and asked.
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import { Egress, EgressGuard } from "./egress";
import { NET } from "./egress-spec";
import { MESSENGER_DAYS, MESSENGER_LIFECYCLE, MESSENGER_TABLE } from "./messenger-spec";
import {
    DYNAMODB_ENDPOINT_SERVICE, MESSENGER_LOG_GROUP, MESSENGER_RESOURCE, MESSENGER_ROLE_NAME, REGION, messengerBucketName, messengerBucketPolicy, messengerEndpointPolicy,
    messengerRolePolicy, messengerTrustPolicy,
} from "./policies";

/** IAM is eventually consistent: the deployer's new rights to these parts can still be refused a moment after they are written. */
const IAM_PROPAGATION_MS = 20_000;

export interface Messenger {
    table: aws.dynamodb.Table;
    bucket: aws.s3.Bucket;
    logGroup: aws.cloudwatch.LogGroup;
    role: aws.iam.Role;
    endpoint: aws.ec2.VpcEndpoint;
    /** The two resource policies as the program writes them (index.ts hashes them, the endpoint's for `ai-env egress status`). */
    bucketPolicy: pulumi.Output<string>;
    endpointPolicy: pulumi.Output<string>;
    /** Everything the messenger needs, for the relay instance to wait for: if one fails, the old relay goes on. */
    resources: pulumi.Resource[];
}

/**
 * The messenger's resources, every one with the Pulumi name the inventory lists. `relayRole` is the relay's role, which
 * the new role trusts (IAM refuses a trust in a role that does not exist); `deployDnsPolicy` holds the deployer's rights to
 * these parts, so its new version is written first, and the parts are deleted before it is.
 */
export function createMessenger(
    guard: EgressGuard, net: Pick<Egress, "vpc" | "proxyRouteTable">, accountId: pulumi.Output<string>, relayRole: aws.iam.Role, deployDnsPolicy: aws.iam.Policy,
    tags: Record<string, string>, provider: aws.Provider,
): Messenger {
    const allowed = deployDnsPolicy.id.apply(async () => {
        if (!pulumi.runtime.isDryRun()) await new Promise((resolve) => setTimeout(resolve, IAM_PROPAGATION_MS));
        return [deployDnsPolicy];
    });
    const opts: pulumi.CustomResourceOptions = { provider, dependsOn: allowed };
    const after = (...resources: pulumi.Resource[]): pulumi.CustomResourceOptions => ({ provider, dependsOn: resources });

    const table = new aws.dynamodb.Table(MESSENGER_RESOURCE, {
        name: MESSENGER_RESOURCE,
        billingMode: "PAY_PER_REQUEST",
        hashKey: MESSENGER_TABLE.hashKey,
        rangeKey: MESSENGER_TABLE.rangeKey,
        attributes: [{ name: MESSENGER_TABLE.hashKey, type: "S" }, { name: MESSENGER_TABLE.rangeKey, type: "S" }],
        ttl: { enabled: true, attributeName: MESSENGER_TABLE.ttl },
        tags,
    }, opts);

    const bucket = new aws.s3.Bucket(MESSENGER_RESOURCE, { bucket: accountId.apply(messengerBucketName), forceDestroy: true, tags }, opts);
    guard.track("messenger", bucket.id);
    const versioning = new aws.s3.BucketVersioning(MESSENGER_RESOURCE, { bucket: bucket.id, versioningConfiguration: { status: "Enabled" } }, { provider });
    const encryption = new aws.s3.BucketServerSideEncryptionConfiguration(MESSENGER_RESOURCE, {
        bucket: bucket.id, rules: [{ applyServerSideEncryptionByDefault: { sseAlgorithm: "AES256" } }],
    }, { provider });
    const ownership = new aws.s3.BucketOwnershipControls(MESSENGER_RESOURCE, { bucket: bucket.id, rule: { objectOwnership: "BucketOwnerEnforced" } }, { provider });
    const publicAccess = new aws.s3.BucketPublicAccessBlock(MESSENGER_RESOURCE, {
        bucket: bucket.id, blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true,
    }, { provider });
    // Rules about old versions apply to a versioned bucket: versioning first.
    const lifecycle = new aws.s3.BucketLifecycleConfiguration(MESSENGER_RESOURCE, { bucket: bucket.id, rules: MESSENGER_LIFECYCLE }, after(versioning));
    const bucketPolicy = accountId.apply((acct) => JSON.stringify(messengerBucketPolicy({ accountId: acct })));
    const policy = new aws.s3.BucketPolicy(MESSENGER_RESOURCE, { bucket: bucket.id, policy: bucketPolicy }, after(publicAccess, ownership));

    const logGroup = new aws.cloudwatch.LogGroup(NET.messengerLogGroup, { name: MESSENGER_LOG_GROUP, retentionInDays: MESSENGER_DAYS, tags }, opts);

    const role = new aws.iam.Role(MESSENGER_ROLE_NAME, {
        name: MESSENGER_ROLE_NAME, description: "ai-env relay messenger: its table and its bucket (no delete, no list), taken by the relay's role for an hour at a time",
        assumeRolePolicy: accountId.apply((acct) => JSON.stringify(messengerTrustPolicy({ accountId: acct }))), tags,
    }, after(relayRole));
    const rolePolicy = new aws.iam.RolePolicy(MESSENGER_ROLE_NAME, {
        name: MESSENGER_ROLE_NAME, role: role.id, policy: accountId.apply((acct) => JSON.stringify(messengerRolePolicy({ accountId: acct, region: REGION }))),
    }, { provider });

    const endpointPolicy = accountId.apply((acct) => JSON.stringify(messengerEndpointPolicy({ accountId: acct, region: REGION })));
    const endpoint = new aws.ec2.VpcEndpoint(MESSENGER_RESOURCE, {
        vpcId: net.vpc.id,
        serviceName: DYNAMODB_ENDPOINT_SERVICE,
        vpcEndpointType: "Gateway",
        routeTableIds: [net.proxyRouteTable.id],
        policy: endpointPolicy,
        tags: { ...tags, Name: MESSENGER_RESOURCE },
    }, { provider });

    return {
        table, bucket, logGroup, role, endpoint, bucketPolicy, endpointPolicy,
        resources: [table, bucket, versioning, encryption, ownership, publicAccess, lifecycle, policy, logGroup, role, rolePolicy, endpoint],
    };
}

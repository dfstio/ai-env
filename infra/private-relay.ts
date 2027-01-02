// The private relay: a t4g.micro `ai-env-private-relay` without a public address, in a subnet of its own at two fixed
// addresses, an IPv6 one for everybody and an IPv4 one for the way to S3 and DynamoDB. Its boot script and its binary in the
// artifacts bucket, and the parameter `binary` that pins the latter. Its network and its group are egress.ts', its role,
// profile and log group the ones the relay before it has (relay.ts).
//
// Why this shape: nothing on the internet can send it a packet. Its subnet's one route out is an egress-only gateway, over
// IPv6; workers and agents come through the bastion's network from one address, the VMs from their subnet. It never has a
// public address, not even at its first boot: a relay that boots has proven its way.
//
// Administration through SSM only (no key pair, no port 22), IMDSv2 with hop limit 1, the AMI pinned by ignoreChanges as the
// proxy's; two boot scripts (relay-spec.ts, plans/relay-security-contracts.md LD-R56): the user data makes the swap, then
// fetches the boot object and runs it only if its SHA-256 is the one the user data pins, so the boot's size has no limit.
// Neither carries a secret, and a change to either, or to what the boot object embeds (the bastion's address too), changes
// the user data, which replaces the instance. The old instance goes first, since two cannot hold one address: nobody has a
// relay for about ten minutes, and its addresses are the same afterwards.
//
// The messenger runs in the relay's process. With it the boot script also writes its settings and a root unit for its keys
// (relay-spec.ts), and the instance waits for every one of its parts (messenger.ts): if one cannot be made, the relay that
// runs is not replaced. The scratch:relay-imds and scratch:relay-public markers are edited by `make preview-scratch
// NEGATIVE=relay-imds|relay-public-ip`.
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import { Egress, EgressProviders } from "./egress";
import { AMI_PARAMETER, EgressSpec, Ipv6Plan, NET } from "./egress-spec";
import { Artifacts } from "./image";
import { REGION } from "./policies";
import type { RelayIdentity, RelayJson } from "./relay";
import { RelayNet, relayArtifactValue, renderRelayFiles, renderRelayUserData } from "./relay-spec";

export interface PrivateRelay {
    instance: aws.ec2.Instance;
    boot: aws.s3.BucketObjectv2;
    binary: aws.s3.BucketObjectv2;
    binaryParameter: aws.ssm.Parameter;
}

/** What the boot script needs of the network. */
function relayNet(spec: EgressSpec, v6: Ipv6Plan): RelayNet {
    const { cfg, way, parts } = spec;
    return { address6: v6.address, bastion6: way.bastion?.ipv6, vmNetwork: cfg.vmNetwork, vmCidr: parts.vmIpv6 ? v6.vms : cfg.vmSubnetCidr };
}

/** The private relay's own resources, every one with the Pulumi name the inventory lists. `messenger`: its parts, and the account that its names hold. */
export function createPrivateRelay(
    spec: EgressSpec, net: Egress, artifacts: Artifacts, identity: RelayIdentity, relayJson: RelayJson, tags: Record<string, string>, providers: EgressProviders,
    messenger?: { resources: pulumi.Resource[]; accountId: pulumi.Output<string> },
): PrivateRelay {
    const cfg = spec.cfg;
    const opts = { provider: providers.aws };
    const v6 = net.ipv6.apply((x) => {
        if (x === undefined) throw new Error("the VPC has no IPv6 block yet: deploy with relay.entrances public first");
        return x;
    });
    // Known in a preview as soon as the VPC has its block.
    const files = pulumi.all([v6, messenger?.accountId]).apply(([x, acct]) => renderRelayFiles(cfg, REGION, relayNet(spec, x), undefined, undefined, acct));

    // The boot script, the user data's second step (LD-R56). A changed text is a new key, hence a replacement: the new
    // object exists before the instance that pins it boots, the old one is deleted after it.
    const boot = new aws.s3.BucketObjectv2(NET.privateRelayBoot, {
        bucket: artifacts.bucket.id, key: files.bootKey, content: files.boot, contentType: "text/x-shellscript", tags,
    }, { ...opts, dependsOn: [artifacts.publicAccess] });
    // A new binary is a new key, hence a replacement: the new object exists before the parameter names it.
    const binary = new aws.s3.BucketObjectv2(NET.privateRelayBinary, {
        bucket: artifacts.bucket.id, key: relayJson.key, source: new pulumi.asset.FileAsset(relayJson.uploadPath), contentType: "application/octet-stream", tags,
    }, { ...opts, dependsOn: [artifacts.publicAccess] });
    // Never ignoreChanges: every deploy pins the binary it uploaded (the reload unit installs it within a minute).
    const binaryParameter = new aws.ssm.Parameter(NET.relayBinaryParameter, {
        name: `${cfg.relayParameterPrefix}/binary`, type: "String", tier: "Standard", dataType: "text",
        insecureValue: pulumi.all([artifacts.bucket.bucket, binary.key]).apply(([bucket, key]) => relayArtifactValue({ bucket, key, sha256: relayJson.sha256, version: relayJson.version })),
        description: "ai-env private relay: the hash-pinned binary its reload unit installs (make relay-artifact)", tags,
    }, opts);

    const instance = new aws.ec2.Instance(NET.privateRelay, {
        ami: aws.ssm.getParameterOutput({ name: AMI_PARAMETER }, opts).insecureValue,
        instanceType: cfg.privateRelayInstanceType,
        subnetId: net.privateRelay.subnet.id,
        // Its two addresses, the same after a replacement.
        privateIp: cfg.relayPrivateIp,
        ipv6Addresses: [v6.address],
        associatePublicIpAddress: false, // scratch:relay-public
        vpcSecurityGroupIds: [net.privateRelay.securityGroup.id],
        iamInstanceProfile: identity.profile.name,
        metadataOptions: { httpEndpoint: "enabled", httpTokens: "required", httpPutResponseHopLimit: 1, instanceMetadataTags: "disabled" }, // scratch:relay-imds
        rootBlockDevice: { volumeType: "gp3", volumeSize: 8, encrypted: true, deleteOnTermination: true },
        creditSpecification: { cpuCredits: "standard" },
        userData: pulumi.all([artifacts.bucket.bucket, files]).apply(([bucket, f]) => renderRelayUserData(bucket, f, REGION, cfg.relayResolvers6)),
        userDataReplaceOnChange: true,
        tags: { ...tags, Name: NET.privateRelay },
        volumeTags: { ...tags, Name: NET.privateRelay },
    }, {
        ...opts,
        // A newer AMI comes with a deliberate replacement (its weekly patch keeps this one current), never a routine deploy.
        ignoreChanges: ["ami"],
        // The fixed addresses cannot be held by two instances.
        deleteBeforeReplace: true,
        // Its boot fetches its boot script, its packages, its parameters and its binary, and ships logs: the routes, the S3
        // endpoint and the rules first.
        dependsOn: [
            net.privateRelay.routeAssociation, net.dhcpAssociation, net.s3Endpoint, ...net.privateRelay.rules, identity.logGroup, boot, binary, binaryParameter,
            identity.rolePolicy, identity.ssmAttachment, ...(messenger?.resources ?? []),
        ],
    });
    return { instance, boot, binary, binaryParameter };
}

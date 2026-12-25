// microvm61b (plans/go-live-plan.md W2 "Infra"): the workers on servers of your own, through IAM Roles Anywhere. With
// WORKERS in config/<stack>.env (workers-spec.ts): the trust anchor ai-env-workers, holding the relay CA's certificate
// (RELAY_CA_PEM); one role ai-env-worker-<id> per worker with its inline policy; and the profile ai-env-workers, 900 s
// sessions of exactly those roles. Without WORKERS, nothing: the stack is the one it was.
//
// Why this shape: a server proves who it is with its worker's relay client certificate (CN = the worker id, issued under
// the relay CA by `ai-env relay allow … --tls-key`), so no new CA or key exists anywhere. Each role trusts that CN, the
// relay CA's CN as issuer and this anchor (policies.ts workerTrustPolicy), and reads its own SecureString
// /ai-env/workers/<id>/env alone, decrypted through SSM alone, from its server's egress networks alone (workerRolePolicy).
// The parameters are never Pulumi's (as the relay's `tls`, LD-I5): `ai-env worker push`, as ai-env-ops, creates and
// overwrites them, so no config reaches Pulumi's state. Each role's policy is built from the account alone (no resource
// of the stack), so even a fresh stack's preview shows it and check-plan.ts compares it; its trust names the anchor's
// ARN, which check-plan.ts compares once the anchor exists. The anchor, the roles and the profile depend on
// ai-env-deploy-dns (the deployer's rights to them) and ai-env-ops (its right to push), so a deploy that adds both applies
// the new policy versions first. The scratch:worker-* markers are edited by `make preview-scratch
// NEGATIVE=worker-trust-open|worker-role-widen|worker-profile-extra-role|worker-anchor-other-pem` in a scratch copy.
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import { EgressGuard } from "./egress";
import { Iam } from "./iam";
import { REGION, WORKERS_RESOURCE, WORKER_SESSION_SECONDS, workerRoleName, workerRolePolicy, workerTrustPolicy } from "./policies";
import { WorkersSpec } from "./workers-spec";

export interface Workers {
    anchor: aws.rolesanywhere.TrustAnchor;
    profile: aws.rolesanywhere.Profile;
    /** Each worker's role by its id, in WORKERS' order. */
    roles: Map<string, aws.iam.Role>;
    policies: aws.iam.RolePolicy[];
}

/** The workers' resources for `spec` (undefined without workers), in `accountId`'s account. */
export function createWorkers(
    spec: WorkersSpec, accountId: pulumi.Output<string>, iam: Iam, guard: EgressGuard, tags: Record<string, string>, provider: aws.Provider,
): Workers | undefined {
    if (spec.workers.length === 0) return undefined;
    // The deployer's new rights (ai-env-deploy-dns) and ops' (ai-env-ops) before anything that needs them.
    const opts: pulumi.CustomResourceOptions = { provider, dependsOn: [iam.deployDnsPolicy, iam.opsPolicy] };
    const anchor = new aws.rolesanywhere.TrustAnchor(WORKERS_RESOURCE, {
        name: WORKERS_RESOURCE, enabled: true,
        source: { sourceType: "CERTIFICATE_BUNDLE", sourceData: { x509CertificateData: spec.relayCaPem } }, // scratch:worker-anchor
        tags,
    }, opts);
    const roles = new Map<string, aws.iam.Role>();
    const policies: aws.iam.RolePolicy[] = [];
    for (const w of spec.workers) {
        const name = workerRoleName(w.id);
        const role = new aws.iam.Role(name, {
            name, description: `ai-env worker ${w.id}: reads its own config through IAM Roles Anywhere, from its server's egress networks`,
            assumeRolePolicy: anchor.arn.apply((arn) => JSON.stringify(workerTrustPolicy(arn, w.id))), // scratch:worker-trust
            tags,
        }, opts);
        guard.track(`worker-role:${w.id}`, role.arn);
        roles.set(w.id, role);
        policies.push(new aws.iam.RolePolicy(name, {
            name, role: role.id,
            policy: accountId.apply((acct) => JSON.stringify(workerRolePolicy({ accountId: acct, region: REGION }, w.id, w.cidrs))), // scratch:worker-policy
        }, { provider }));
    }
    const profile = new aws.rolesanywhere.Profile(WORKERS_RESOURCE, {
        name: WORKERS_RESOURCE, enabled: true, durationSeconds: WORKER_SESSION_SECONDS,
        roleArns: [...roles.values()].map((r) => r.arn), // scratch:worker-profile
        tags,
    }, opts);
    return { anchor, profile, roles, policies };
}

// The messenger of the relay as data: whether the stack has it, and what its parts look like (messenger.ts makes them,
// egress.ts guardEgress and scripts/check-plan.ts hold them to this). One line of the stack's settings file turns it on:
//
//   MESSENGER=on                              config/<stack>.env; without it (or with off) the stack has no part of it
//
// With it: a table for the messages, a bucket for the record and the files, a log group, a role that the relay's own role
// takes, a gateway endpoint for DynamoDB, one more port of the private relay for the bastion and for the VMs, and the relay's
// settings for all this. The old relay never has it, so it needs RELAY_ENTRANCES=both or a later step (entrances.ts). The names
// that IAM documents need are in policies.ts, the port in egress-spec.ts.
//
// Pulumi-free, as workers-spec.ts is and for the same reason.
import { MESSENGER_PORT } from "./egress-spec";
import { MESSENGER_RECORD_PREFIX, MESSENGER_RESOURCE, MESSENGER_UPLOAD_PREFIX, REGION } from "./policies";

/**
 * The resources the messenger adds: the port's rules (in from the bastion and from the VMs, and out of the VMs' group), the
 * table, the bucket and its six settings, the log group, the role and its policy, the endpoint. Without a bastion one less.
 */
export const MESSENGER_RESOURCES = 15;

/** Whether the stack's settings (`env`, read from `file` by loadEnvConfig) turn the messenger on. A misspelled value is refused. */
export function messengerOn(env: Record<string, string>, file: string): boolean {
    const v = env.MESSENGER ?? "";
    if (v === "on") return true;
    if (v === "" || v === "off") return false;
    throw new Error(`${file}: MESSENGER=${v} is neither on nor off`);
}

/** The log and the records are kept as long as the table keeps a message (the relay sets each item's `ttl`). */
export const MESSENGER_DAYS = 30;
/** The table's keys and the attribute DynamoDB deletes an item by. */
export const MESSENGER_TABLE = { hashKey: "pk", rangeKey: "sk", ttl: "ttl" } as const;

/**
 * What becomes of the bucket's objects: a file sent before its message goes after a day (the message holds a copy), a
 * record after 30 days. The bucket keeps versions, so an object that ends leaves an old one, which goes a day later, and
 * a delete marker, which goes after it. S3 counts in whole days, from midnight UTC.
 */
export const MESSENGER_LIFECYCLE = [
    { id: "abort-multipart", status: "Enabled", filter: {}, abortIncompleteMultipartUpload: { daysAfterInitiation: 1 } },
    { id: "noncurrent-1-day", status: "Enabled", filter: {}, noncurrentVersionExpiration: { noncurrentDays: 1 }, expiration: { expiredObjectDeleteMarker: true } },
    { id: "uploads-1-day", status: "Enabled", filter: { prefix: MESSENGER_UPLOAD_PREFIX }, expiration: { days: 1 } },
    { id: "records-30-days", status: "Enabled", filter: { prefix: MESSENGER_RECORD_PREFIX }, expiration: { days: MESSENGER_DAYS } },
];

/** Where the relay's root unit writes the messenger's keys and addresses (infra/relay/messenger-aws.py). */
export const MESSENGER_AWS_FILE = "/run/ai-env-relay-aws/aws.json";
/** The relay unit's runtime directory (crates/ai-env-relay/deploy/ai-env-relay.service). */
export const MESSENGER_STATE_DIR = "/run/ai-env-relay";
export const MESSENGER_LOG = `${MESSENGER_STATE_DIR}/messenger.log`;

/** The relay's settings for the messenger (/etc/ai-env-relay/relay.env): all of them, or none and there is no messenger. Its one socket takes IPv6 and IPv4. */
export function messengerSettings(bucket: string): Record<string, string> {
    return {
        AI_ENV_RELAY_MESSENGER_ADDR: `[::]:${MESSENGER_PORT}`,
        AI_ENV_RELAY_MESSENGER_REGION: REGION,
        AI_ENV_RELAY_MESSENGER_TABLE: MESSENGER_RESOURCE,
        AI_ENV_RELAY_MESSENGER_BUCKET: bucket,
        AI_ENV_RELAY_MESSENGER_AWS_FILE: MESSENGER_AWS_FILE,
        AI_ENV_RELAY_MESSENGER_STATE_DIR: MESSENGER_STATE_DIR,
        AI_ENV_RELAY_MESSENGER_LOG: MESSENGER_LOG,
    };
}

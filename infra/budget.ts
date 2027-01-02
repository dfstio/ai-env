// The monthly cost alarm ai-env-monthly (D25): an email at 80 % and 100 % of actual spend on AWS Lambda and, since
// S5, the egress proxy's services (EC2 compute, its EBS volume under "EC2 - Other", its public IPv4 address under
// VPC, CloudWatch for its logs) and Route 53 (DNS Firewall queries in dnsMode firewall, driven by the VMs) in the
// pinned region. Why both filters: Lambda functions of other projects exist in
// two other regions and must not eat this budget. The budget is an alarm with a lag, not a stop. With the messenger it
// also counts what the messenger adds: its table, its bucket and the traffic of its files.
//
// The email and the limit are settings of the stack (settings.ts), which git ignores, so the public repo never carries an
// address.
import * as aws from "@pulumi/aws";
import { BUDGET_NAME } from "./policies";
import { BudgetSettings } from "./settings";

/**
 * Cost Explorer's service names: Lambda (MicroVM usage bills under it) and the egress proxy's (S5). The Budgets API
 * accepts any string, so part B checks these against Cost Explorer; `make preview-scratch` asserts them exactly.
 */
export const BUDGET_SERVICES = ["AWS Lambda", "Amazon Elastic Compute Cloud - Compute", "EC2 - Other", "Amazon Virtual Private Cloud", "AmazonCloudWatch", "Amazon Route 53"];
/** And the messenger's, with it alone (S3 also counts the stack's other buckets then). */
export const MESSENGER_BUDGET_SERVICES = ["Amazon DynamoDB", "Amazon Simple Storage Service", "AWS Data Transfer"];

export function createBudget(settings: BudgetSettings, region: string, tags: Record<string, string>, provider: aws.Provider, messenger = false): aws.budgets.Budget {
    const notify = (threshold: number) => ({
        comparisonOperator: "GREATER_THAN", threshold, thresholdType: "PERCENTAGE", notificationType: "ACTUAL", subscriberEmailAddresses: [settings.email],
    });
    return new aws.budgets.Budget(BUDGET_NAME, {
        name: BUDGET_NAME,
        budgetType: "COST",
        timeUnit: "MONTHLY",
        limitAmount: settings.limitUsd,
        limitUnit: "USD",
        // Fallback if the API refuses the Region key: Service only, and record it (D25).
        costFilters: [{ name: "Service", values: messenger ? [...BUDGET_SERVICES, ...MESSENGER_BUDGET_SERVICES] : BUDGET_SERVICES }, { name: "Region", values: [region] }],
        notifications: [notify(80), notify(100)],
        tags,
    }, { provider });
}

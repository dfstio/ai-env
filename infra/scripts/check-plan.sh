#!/usr/bin/env bash
# The plan check (scripts/check-plan.ts), the final word on the stack's plan: run by `make preview-scratch` over the
# scratch preview and by `make deploy` over the real stack's preview before `pulumi up`.
#
#   pulumi preview --json --show-sames --show-reads --stack <stack> \
#       | infra/scripts/check-plan.sh --mode none|firewall --account-id <12 digits> [--egress-config F] [--image-config F] [--stack-env F]
#
# --account-id is the caller's (`aws sts get-caller-identity --query Account`): the IAM documents are compared with
# the policies.ts functions' output for it. Pass it as an argument only; never write it to a file.
#
# --stack-env is the stack's settings file, config/<stack>.env (ops.sh plan-gate passes it; microvm61b): its WORKERS and
# RELAY_CA_PEM, read as the program reads them (workers-spec.ts), name the workers whose IAM Roles Anywhere resources the
# plan must hold. Never a default: without it the stack has no worker, so a plan with one is refused (the offline tests
# run this with no settings file, whatever this checkout's own config/dev.env says).
#
# --show-sames is required on an existing stack: its unchanged resources are in the plan only with it, and the plan
# check counts the whole inventory (without it, it fails closed: "missing from the plan").
#
# Compiles check-plan.ts alone (it and the modules it imports are Pulumi-free, like print-policies.ts) into
# $PLAN_CHECK_OUT (default <repo>/target/infra-plan), then node reads the plan from stdin. The config files default
# to this infra/'s; a later --egress-config or --image-config wins (the scratch preview passes its copy's), and the
# proxy's SSM documents are read from proxy/documents next to the egress config, as allow.txt from proxy/ (S9: the
# `allow` value is it, then the transcripts bucket's host). The plan carries the account id: it
# is never written to a file here. The compile never sees an operator key or the stack's passphrase (D18: `make deploy`
# runs this under ai-env as deployer, and A39's unseal); only the check itself, which reads stdin, keeps the
# environment. Exit: 0 ok, 1 the plan does not match, 2 usage.
set -euo pipefail

infra=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${PLAN_CHECK_OUT:-$(dirname "$infra")/target/infra-plan}

test -x "$infra/node_modules/.bin/tsc" || { echo "check-plan: $infra/node_modules missing: make infra-install" >&2; exit 2; }
rm -rf "${out:?}"
(cd "$infra" && env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u AI_ENV_BRIDGE_AS -u PULUMI_CONFIG_PASSPHRASE -u PULUMI_CONFIG_PASSPHRASE_FILE \
    node_modules/.bin/tsc --strict --target es2022 --module commonjs --moduleResolution node --types node \
    --rootDir . --outDir "$out" scripts/check-plan.ts) || { echo "check-plan: compiling scripts/check-plan.ts failed" >&2; exit 2; }
exec node "$out/scripts/check-plan.js" --egress-config "$infra/egress-config.json" --image-config "$infra/image-config.json" "$@"

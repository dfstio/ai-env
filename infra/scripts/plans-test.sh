#!/bin/bash
# The way from the old relay to the private one, tried without AWS (scripts/plans-test.ts says what is tried and how):
#
#   infra/scripts/plans-test.sh [words of a case's name ...]      (make infra-plans)
#
# Compiles today's program, the plan check, and the program of the commit that the live stack was last deployed from, taken
# out of git's history (it needs a clone with its history); then node runs both programs under the SDK's mocks. No key, no
# backend, no network. PLANS_OUT (default <repo>/target/infra-plans) is emptied first. Exit: 0 all as expected, 1 not, 2 it
# could not be tried.
set -euo pipefail

# The live stack: the commit of its last deploy.
LIVE=93cf931
infra=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=$(dirname "$infra")
out=${PLANS_OUT:-$root/target/infra-plans}
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AI_ENV_BRIDGE_AS PULUMI_CONFIG_PASSPHRASE PULUMI_CONFIG_PASSPHRASE_FILE NODE_USE_SYSTEM_CA

cannot() { echo "infra-plans: $*" >&2; exit 2; }
test -x "$infra/node_modules/.bin/tsc" || cannot "$infra/node_modules missing: make infra-install"
git --no-optional-locks -C "$root" show -s --format=%h "$LIVE" >/dev/null 2>&1 || cannot "commit $LIVE, which the live stack was deployed from, is not in this clone (a shallow one?)"
rm -rf "${out:?}"
mkdir -p "$out"

# from_git <directory of the repository> <where>: that directory as it was in $LIVE.
from_git() {
    local dir=$1 to=$2 entry
    mkdir -p "$to"
    # The first two lines name the tree.
    git --no-optional-locks -C "$root" show "$LIVE:$dir/" | tail -n +3 | while IFS= read -r entry; do
        case $entry in
            */) from_git "$dir/${entry%/}" "$to/${entry%/}" ;;
            *)  git --no-optional-locks -C "$root" show "$LIVE:$dir/$entry" > "$to/$entry" ;;
        esac
    done
}
# compile <directory with the sources> <where>: the program with the files that it reads beside itself.
compile() {
    (cd "$1" && node_modules/.bin/tsc --strict --target es2022 --module commonjs --moduleResolution node --types node --rootDir . --outDir "$2" "${@:3}") || cannot "compiling $1 failed"
    cp -R "$1/relay" "$1/proxy" "$1/egress-config.json" "$1/image-config.json" "$2/"
    mkdir -p "$2/config"
}
from_git infra "$out/live-source/infra"
from_git crates/ai-env-relay/deploy "$out/live-source/crates/ai-env-relay/deploy"
ln -s "$infra/node_modules" "$out/live-source/infra/node_modules"
compile "$out/live-source/infra" "$out/live" index.ts
compile "$infra" "$out/today" index.ts scripts/check-plan.ts scripts/print-policies.ts scripts/plans-test.ts

export NODE_PATH=$infra/node_modules
exec node "$out/today/scripts/plans-test.js" test "$out" "$root" "$@"

#!/bin/sh
# make check: the make targets of .github/workflows/ci.yml's jobs on this Mac, in CI's environment, one after the other.
# Every step runs, also after one that failed, but nothing is built or installed from a lock that did not pass its check
# (make check-tracked, make npm-check). A step whose tool is missing, or is not CI's version of cargo-deny or
# cargo-machete, is skipped, with the command that installs it, and is not a passed one. What runs in CI alone, or asks
# a Touch ID, is listed too, and does not count. When ci.yml or the setup action has changed since these steps were written, that counts as a
# failed one. THREADS=N lets N tests of a program run at a time; it is 2, fewer than CI's machines run (3 or 4).
#
# Exit: 0 every step passed, 1 one failed, 2 none failed but one could not run. make turns 1 and 2 into its own 2; the
# script's last line says which it was.
set -u

cannot() {
    echo "check: cannot run: $1" >&2
    exit 2
}

[ $# -eq 0 ] || cannot "it takes no arguments"
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P) || cannot "no repository around $0"
cd "$root" || cannot "cannot enter $root"

ci=.github/workflows/ci.yml
setup=.github/actions/setup-rust/action.yml

# The two files that the steps below were written for, as git blob ids (git hash-object FILE).
CI_BLOB=28513217655996a289ef0850d13a4cb79165bfde
SETUP_BLOB=318ffc1fa6107245cfce1d48effb9db7c3f8f15f

changed=
# written_for FILE BLOB NAME: says what to compare when FILE is no longer that blob.
written_for() {
    blob=$(git hash-object -- "$1" 2> /dev/null) || blob=unknown
    [ "$blob" != "$2" ] || return 0
    changed="$changed $1"
    cat << EOF
check: $1 is not the file these steps were written for (its blob is $blob, not $2).
  Compare: git cat-file blob $2 | diff -u - $1
  - each job's make targets with the steps at the end of scripts/ci/check-local.sh, its matrix with TEST_ROWS (Makefile);
  - the tools a job sets up, and their versions, with missing() there;
  - ci.yml's env: with the variables it exports.
  Then set $3=$blob there. The steps run as they are, and make check fails until then.
EOF
}
written_for "$ci" "$CI_BLOB" CI_BLOB
written_for "$setup" "$SETUP_BLOB" SETUP_BLOB

rows=$(sed -n 's/^TEST_ROWS *:= *//p' Makefile)
[ -n "$rows" ] || cannot "the Makefile names no TEST_ROWS"
for row in $rows; do
    grep -q "^ *- row: $row\$" "$ci" && continue
    echo "check: $row of make test has no job in $ci: add it to mac-test's matrix"
    changed="$changed TEST_ROWS($row)"
done

# pinned TOOL: the version of it that the setup action installs.
pinned() {
    awk -v tool="$1" '$1 == "-" && $2 == "name:" { on = $3 == tool } on && $1 == "VERSION:" { gsub(/[^0-9.]/, "", $2); print $2; exit }' "$setup"
}

# version TOOL: the one on PATH, if there is one.
version() {
    "$1" --version 2> /dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1
}

toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
msrv=$(sed -n 's/^MSRV_OLD *?= *//p' Makefile)
cli_msrv=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' crates/ai-env-cli/Cargo.toml)
target=aarch64-unknown-linux-gnu

# missing NEED: what is missing of it here, with the command that installs it; nothing when it is there.
missing() {
    case $1 in
        python)
            python3 -I -c 'import tomllib' 2> /dev/null || echo "no python3 of 3.11 or newer on PATH: brew install python3" ;;
        names)
            [ -n "${AI_ENV_PRIVATE_NAMES:-}" ] || [ -f data/ci/private-names.txt ] ||
                echo "no list of private names: write data/ci/private-names.txt (gitignored) or set AI_ENV_PRIVATE_NAMES" ;;
        rust:*)
            rustup run "${1#rust:}" rustc --version > /dev/null 2>&1 || echo "no Rust ${1#rust:}: rustup toolchain install ${1#rust:}" ;;
        node)
            { command -v node && command -v npm; } > /dev/null || echo "no node and npm on PATH: brew install node" ;;
        cargo-lock)
            [ "$cargo_lock" = ok ] || echo "make check-tracked did not pass, which checks the locks" ;;
        npm-lock)
            [ "$npm_lock" = ok ] || echo "the lock did not pass the first make npm-check" ;;
        cargo-deny | cargo-machete)
            [ "$(version "$1")" = "$(pinned "$1")" ] ||
                echo "$1 $(pinned "$1") is not on PATH: cargo install $1 --version $(pinned "$1") --locked" ;;
        protoc)
            command -v protoc > /dev/null || echo "no protoc on PATH: brew install protobuf" ;;
        openssl)
            # Where the tests look for it; macOS's own is LibreSSL.
            openssl=/opt/homebrew/bin/openssl
            [ -f "$openssl" ] || openssl=openssl
            "$openssl" version 2> /dev/null | grep -qE '^OpenSSL ([3-9]|[1-9][0-9])\.' ||
                echo "no OpenSSL 3 or newer: brew install openssl" ;;
        cross)
            rustup target list --installed --toolchain "$toolchain" 2> /dev/null | grep -qx "$target" ||
                { echo "no $target: rustup target add $target --toolchain $toolchain"; return; }
            command -v aarch64-linux-gnu-gcc > /dev/null ||
                echo "no aarch64-linux-gnu-gcc on PATH: brew install messense/macos-cross-toolchains/$target" ;;
        swift)
            sdk=$(xcrun --sdk macosx --show-sdk-version 2> /dev/null)
            [ "${sdk%%.*}" -ge 26 ] 2> /dev/null || echo "no macOS SDK of 26 or newer: install Xcode 26 and choose it with xcode-select -s" ;;
        *) echo "scripts/ci/check-local.sh does not know $1" ;;
    esac
}

summary=
failed=0
unable=0

# step JOB NEEDS COMMAND...: the command, unless something it needs is missing here.
step() {
    job=$1 needs=$2
    shift 2
    why=
    for need in $needs; do
        why=$(missing "$need")
        [ -z "$why" ] || break
    done
    if [ -n "$why" ]; then
        unable=$((unable + 1))
        result="skipped: $why"
    else
        printf '\n== %s: %s\n' "$job" "$*"
        # As in CI, no terminal to ask on.
        if "$@" < /dev/null; then
            result=ok
        else
            failed=$((failed + 1))
            result=FAILED
        fi
    fi
    summary="$summary  $job: $*: $result
"
}

# in_ci JOB COMMAND WHY: a step that has no place here, CI's alone or one that asks a touch.
in_ci() {
    summary="$summary  $1: $2: skipped: $3
"
}

locks() {
    git hash-object -- Cargo.lock tools/relay-protogen/Cargo.lock
}
locks_before=$(locks) || cannot "git hash-object failed"
# CI compares the locks with the commit; here they may have been changed before.
locks_unchanged() {
    [ "$(locks)" = "$locks_before" ] || { echo "a step changed a lock: git diff -- Cargo.lock tools/relay-protogen/Cargo.lock"; return 1; }
}

# CI's environment: ci.yml's env:, without what a shell or the make above (-i, -k, a jobserver) may add to it. make check
# itself takes the keys of AWS and Pulumi and the lab's switches out (DAILY_ENV). The Makefile would take the names of the
# third line from here, and build with another compiler, say. With a runner of cargo's, /usr/bin/true, say, every test
# would pass, a profile's setting can take the checks out of the code, and npm_config_dry_run would install nothing.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKELEVEL
threads=${THREADS:-2}
unset THREADS RUSTFLAGS CARGO_BUILD_RUSTFLAGS RUSTDOCFLAGS CARGO_BUILD_RUSTDOCFLAGS CLIPPY_CONF_DIR CARGO_BUILD_TARGET
unset RUST_TEST_THREADS CARGO_TERM_COLOR RUSTC CARGO_BUILD_RUSTC RUSTUP_TOOLCHAIN
unset TOOLCHAIN MSRV_OLD TARGET TLS_ALLOW CARGO_DENY
unset CC CXX CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
unset GH_TOKEN GITHUB_TOKEN NPM_TOKEN NODE_AUTH_TOKEN PULUMI_ACCESS_TOKEN CARGO_REGISTRY_TOKEN
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN
unset NODE_USE_SYSTEM_CA NODE_OPTIONS NODE_ENV
for name in $(env | LC_ALL=C sed -n -E 's/^((CARGO_(PROFILE|TARGET)|npm_config|NPM_CONFIG)_[A-Za-z0-9_]+)=.*/\1/p'); do
    unset "$name"
done
# Empty, they win over ~/.cargo/config.toml.
export CARGO_ENCODED_RUSTFLAGS='' CARGO_ENCODED_RUSTDOCFLAGS='' RUSTC_WRAPPER=''
export CI=true AWS_LC_SYS_USE_SYSTEM=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_TARGET_DIR=target/ci

trap 'exit 130' INT

rust=rust:$toolchain

step toolchain "$rust" make check-build-env
in_ci toolchain "check-build-env.sh outside the repository" "here, the default toolchain is your own"

step hygiene "$rust" make check-tracked
cargo_lock=$result
# For what takes the workspace's lock as it finds it.
build="$rust cargo-lock"
step hygiene "python names" make no-keys
step hygiene python make test-scripts

step deny "python $rust cargo-deny" make check-deny
if [ -n "$(git tag --points-at HEAD 'relay-v*' 'v*' 2> /dev/null)" ]; then
    step deny "python $rust cargo-deny" make check-crates
else
    in_ci deny "make check-crates" "CI runs it on a tag of a release (relay-v*, v*); run it before you make one"
fi

step npm "python node" make npm-check
npm_lock=$result
step npm "node npm-lock" make infra-install
step npm "node npm-lock" make infra-typecheck
step npm "python node npm-lock" make npm-signatures

step plans "node npm-lock" make infra-plans

step linux "$rust cargo-machete" make check-deps
step linux "$rust protoc" make relay-proto-check

in_ci linux-test "cargo test of the crates that run on Linux" "CI runs it, on Linux arm64"

step mac-build "$build" make build
step mac-build "$build" make check-bins

step mac-test "$build" cargo fetch --locked
for row in $rows; do
    case $row in
        test-workspace | test-bridge) step mac-test "$build node openssl" env RUST_TEST_THREADS="$threads" make "$row" ;;
        *) step mac-test "$build" env RUST_TEST_THREADS="$threads" make "$row" ;;
    esac
done
step mac-test "$build" env RUST_TEST_THREADS="$threads" make doc-test
step mac-test python make test-templates

step mac-lint "$build" make check-features
step mac-lint "$build cross" make lint
step mac-lint "$build rust:$msrv" make check-msrv
step mac-lint "$build rust:$cli_msrv" make check-msrv-cli
step mac-lint swift make agent-signer-check
in_ci "this Mac alone" "make agent-signer-smoke" "it asks a Touch ID; run it after a change of tools/agent-signer"

step "every job with cargo" "" locks_unchanged

printf '\n== make check\n%s' "$summary"
# Homebrew has the newest one alone of these two, so another version stops nothing here.
for tool in "protoc $(pinned protoc)" "node $(cat infra/.nvmrc)"; do
    here=$(version "${tool% *}")
    [ -z "$here" ] || [ "$here" = "${tool#* }" ] || echo "check: ${tool% *} here is $here, in CI ${tool#* }"
done
if [ -n "$changed" ]; then
    failed=$((failed + 1))
    echo "check: changed since these steps were written:$changed (see the first lines)"
fi
if [ "$failed" -gt 0 ]; then
    echo "check: $failed failed, $unable could not run"
    exit 1
elif [ "$unable" -gt 0 ]; then
    echo "check: none failed, but $unable could not run"
    exit 2
fi
echo "check: every step passed; the tests on Linux run in CI only"

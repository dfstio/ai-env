#!/bin/sh
# Refuses a build environment that could change what cargo builds:
#   - a variable that adds compiler flags, names another compiler, a program in front of it, another target or another
#     lock file, or lets a stable compiler take nightly features. Lints belong on clippy's command line (the Makefile's CLIPPY_LINTS);
#   - a rustc or a cargo other than the stable release that rust-toolchain.toml names, as run from here.
#
#   sh scripts/ci/check-build-env.sh RELEASE        such as 1.100.1
#
# Exit status: 0 as expected; 1 not; 2 usage.
set -u

if [ $# -ne 1 ] || [ -z "$1" ]; then
    echo "usage: check-build-env.sh RELEASE" >&2
    exit 2
fi
want=$1
status=0

refuse() {
    echo "check-build-env: $*"
    [ "${GITHUB_ACTIONS:-}" != true ] || printf '::error title=build environment::%s\n' "$*"
    status=1
}

# A variable that is set but empty adds nothing, and hides a flag of ~/.cargo/config.toml: make check sets two that way.
# LC_ALL=C: elsewhere macOS's sed stops at the first variable that is not UTF-8, and sees none behind it.
for name in $(env | LC_ALL=C sed -n -E 's/^((RUSTFLAGS|CARGO_(ENCODED|BUILD|HOST|TARGET_[A-Za-z0-9_]+)_RUSTFLAGS|(CARGO_BUILD_)?RUSTC(_(WORKSPACE_)?WRAPPER)?|CARGO_BUILD_TARGET|CARGO_RESOLVER_LOCKFILE_PATH|RUSTC_BOOTSTRAP|CARGO_UNSTABLE_[A-Za-z0-9_]+))=.+/\1/p'); do
    refuse "$name is set: no workflow, action or recipe may set it"
done
case ${RUSTUP_TOOLCHAIN:-} in
    */*) refuse "RUSTUP_TOOLCHAIN names a directory, not a release" ;;
esac

for tool in rustc cargo; do
    if ! said=$("$tool" -vV 2>&1); then
        refuse "$tool -vV failed: $said"
        continue
    fi
    release=$(printf '%s\n' "$said" | sed -n 's/^release: //p')
    echo "$tool $release"
    # A nightly, beta or dev build carries it in its release: 1.101.0-nightly.
    [ "$release" = "$want" ] || refuse "$tool is $release; expected $want"
done

[ "$status" -ne 0 ] || echo "check-build-env: ok"
exit "$status"

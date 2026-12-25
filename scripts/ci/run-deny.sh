#!/bin/sh
# Runs cargo-deny with an explicit policy file, and fails when cargo-deny falls
# back to its built-in default policy: it does that, with a warning and exit 0,
# when the file it is given (or the one it looks for) does not exist.
#
#   sh scripts/ci/run-deny.sh <deny.toml> <Cargo.toml> [<cargo-deny option>...] check <check arguments>...
#
# cargo-deny is $CARGO_DENY, else cargo-deny on PATH. It runs as
#   cargo-deny --log-level info --color never --config <deny.toml> --manifest-path <Cargo.toml> <the rest>
# and its whole output is printed.
#
# Before that, cargo asks the crates.io index again for every crate of the lock,
# even when it is set offline (a dry update, which writes no lock): cargo-deny
# reads from cargo's copy of the index which versions were withdrawn, and
# --locked never refreshes it.
#
# Exit status: 0 pass; 1 cargo-deny refused, or fell back to its default
# policy; 2 the check could not run (it printed no summary: it could not fetch
# the advisory database, or crashed, say), or not with a fresh index.

set -u

die() {
    echo "run-deny: $*" >&2
    exit 2
}

[ $# -ge 3 ] || die "usage: run-deny.sh <deny.toml> <Cargo.toml> [<option>...] check <check arguments>..."
CONFIG=$1
MANIFEST=$2
shift 2
[ -f "$CONFIG" ] || die "$CONFIG not found"
[ -f "$MANIFEST" ] || die "$MANIFEST not found"
DENY=${CARGO_DENY:-cargo-deny}
command -v "$DENY" > /dev/null 2>&1 || die "cannot run $DENY; set CARGO_DENY"

LOG=$(mktemp "${TMPDIR:-/tmp}/run-deny.XXXXXX") || die "cannot create a temporary file"
trap 'rm -f "$LOG"' EXIT
trap 'cat "$LOG"; exit 2' HUP INT TERM

# It also fails when a requirement names a withdrawn version alone; cargo-deny then says so below.
cargo update --config net.offline=false --dry-run --quiet --manifest-path "$MANIFEST"
asked=$?

"$DENY" --log-level info --color never --config "$CONFIG" --manifest-path "$MANIFEST" "$@" > "$LOG" 2>&1
code=$?
trap 'exit 2' HUP INT TERM
cat "$LOG"

if grep -q 'falling back to default config' "$LOG"; then
    echo "run-deny: cargo-deny used its default policy instead of $CONFIG"
    exit 1
fi
# A line for each check, `advisories ok: 0 errors, ...`, once it is made. An [ERROR] in the log says less: after a fetch
# that failed, cargo-deny may go on with the crates that are here.
if ! grep -Eq '^ *(advisories|bans|licenses|sources) (ok|FAILED)' "$LOG"; then
    die "cargo-deny could not check $MANIFEST (exit $code, see above)"
fi
if ! grep -q 'using config from ' "$LOG"; then
    echo "run-deny: cargo-deny did not say which policy it used (expected $CONFIG)"
    exit 1
fi
if [ "$code" -ne 0 ]; then
    echo "run-deny: cargo-deny refused $MANIFEST (exit $code)"
    exit 1
fi
# Then it passes without having looked at which versions were withdrawn.
if grep -Eq '^(warning|error)\[index-(failure|cache-load-failure)\]' "$LOG"; then
    die "cargo-deny could not read cargo's copy of the crates.io index (see above): a withdrawn version may be missed"
fi
[ "$asked" -eq 0 ] || die "cargo could not ask the crates.io index again (exit $asked, see above): a withdrawn version may be missed"
echo "run-deny: ok: $MANIFEST with $CONFIG"

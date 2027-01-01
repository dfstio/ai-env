#!/bin/sh
# Fake `pulumi` for the recipe tests (tests/infra/image.rs: deploy's plan gate,
# ops.sh post-deploy and connector-status, s3-preflight P6/P7): never touches a
# backend or AWS. Copied into a temp bin dir as `pulumi`. --show-secrets and
# --yes are refused everywhere (exit 3, logged as FORBIDDEN): the Makefile and
# ops.sh never pass them (D17). preview, up, destroy and refresh first build
# the stack's secrets manager, as Pulumi 3.268 does for a passphrase stack
# (A39): PULUMI_CONFIG_PASSPHRASE wins when it is set, even empty, and must be
# the fake stack's (FAKE_PULUMI_PASSPHRASE), else "error: getting stack
# configuration: get stack secrets manager: incorrect passphrase", exit 1;
# else a PULUMI_CONFIG_PASSPHRASE_FILE that is set and not empty is taken;
# else, without a terminal (the tests never have one), "… passphrase must be
# set with PULUMI_CONFIG_PASSPHRASE or PULUMI_CONFIG_PASSPHRASE_FILE
# environment variables", exit 1 (both Pulumi's generic error).
#   pulumi preview ...          prints the file FAKE_PULUMI_PREVIEW (a plan the
#                               test wrote) and exits FAKE_PULUMI_PREVIEW_RC
#                               (default 0); unset: refused
#   pulumi stack output ...     prints the file FAKE_PULUMI_OUTPUTS; unset: refused
#   pulumi stack output NAME [--stack S] [--cwd D] [--json]
#                               (S8; NAME the first word that is neither an
#                               option nor an option's value) that output's
#                               value and a newline: a string as is (JSON-quoted
#                               with --json), a number or boolean as written;
#                               read with sed, so compact and pretty files both
#                               work. No such key: pulumi's error, exit 255
#   pulumi stack export ...     prints the file FAKE_PULUMI_STATE (unset: a state without
#                               a resource); FAKE_PULUMI_EXPORT_RC: fails with it
#   pulumi stack ls --json      [{"name": FAKE_PULUMI_STACK (default dev)}]
#   pulumi whoami -v            a fake backend URL
#   pulumi plugin ls --json     the two pinned resource plugins (aws 7.10.0,
#                               aws-native 1.79.0)
#   pulumi up ...               refused unless FAKE_PULUMI_ALLOW lists "up"; then
#                               runs the script FAKE_PULUMI_ON_UP when set (the
#                               test's stand-in for what the update changes) and
#                               exits FAKE_PULUMI_UP_RC (default 0)
#   anything else               (destroy, refresh, state, config, login, ...)
#                               refused (exit 1) unless FAKE_PULUMI_ALLOW lists
#                               its first word; then exit 0
# Environment:
#   FAKE_PULUMI_PASSPHRASE   the fake stack's passphrase, made per test process
#                     (tests/common/aws_keys.rs' fake_env); a call that compares
#                     with it refuses without it
#   FAKE_PULUMI_LOG   when set, each call is appended here as "pulumi <argv>",
#                     then " [PASS]" when PULUMI_CONFIG_PASSPHRASE or
#                     PULUMI_CONFIG_PASSPHRASE_FILE is set, even empty (never
#                     a value)
set -u
pass=${PULUMI_CONFIG_PASSPHRASE+x}${PULUMI_CONFIG_PASSPHRASE_FILE+x}
if [ -n "${FAKE_PULUMI_LOG:-}" ]; then
  printf 'pulumi %s%s\n' "$*" "${pass:+ [PASS]}" >> "$FAKE_PULUMI_LOG"
fi
for a in "$@"; do
  case "$a" in
    --show-secrets|--yes|-y)
      if [ -n "${FAKE_PULUMI_LOG:-}" ]; then
        printf 'pulumi FORBIDDEN %s\n' "$a" >> "$FAKE_PULUMI_LOG"
      fi
      echo "fake pulumi: $a is never passed (D17)" >&2
      exit 3 ;;
  esac
done
allowed() {
  case " ${FAKE_PULUMI_ALLOW:-} " in
    *" $1 "*) return 0 ;;
  esac
  return 1
}
# need NAME: stops when the variable NAME, which fake_env of tests/common/aws_keys.rs sets, is unset or empty.
need() {
  eval "[ -n \"\${$1:-}\" ]" || { echo "fake pulumi: $1 is not set (fake_env of tests/common/aws_keys.rs sets it)" >&2; exit 1; }
}
# needs_passphrase: the stack's secrets manager, built before anything else (above); the value is compared, never shown.
needs_passphrase() {
  if [ -n "${PULUMI_CONFIG_PASSPHRASE+x}" ]; then
    need FAKE_PULUMI_PASSPHRASE
    if [ "$PULUMI_CONFIG_PASSPHRASE" != "$FAKE_PULUMI_PASSPHRASE" ]; then
      echo "error: getting stack configuration: get stack secrets manager: incorrect passphrase" >&2
      exit 1
    fi
  elif [ -z "${PULUMI_CONFIG_PASSPHRASE_FILE:-}" ]; then
    echo "error: getting stack configuration: get stack secrets manager: passphrase must be set with PULUMI_CONFIG_PASSPHRASE or PULUMI_CONFIG_PASSPHRASE_FILE environment variables" >&2
    exit 1
  fi
}
case "${1:-}" in
  preview|up|destroy|refresh) needs_passphrase ;;
esac
case "${1:-} ${2:-}" in
  "preview "*)
    test -n "${FAKE_PULUMI_PREVIEW:-}" || { echo "fake pulumi: preview refused (FAKE_PULUMI_PREVIEW is not set)" >&2; exit 1; }
    cat "$FAKE_PULUMI_PREVIEW"
    exit "${FAKE_PULUMI_PREVIEW_RC:-0}" ;;
  "stack output")
    test -n "${FAKE_PULUMI_OUTPUTS:-}" || { echo "fake pulumi: stack output refused (FAKE_PULUMI_OUTPUTS is not set)" >&2; exit 1; }
    shift 2
    name=
    json=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --stack|-s|--cwd|-C) shift ;;
        --json) json=1 ;;
        -*) ;;
        *) test -n "$name" || name=$1 ;;
      esac
      test $# -eq 0 || shift
    done
    if [ -z "$name" ]; then
      cat "$FAKE_PULUMI_OUTPUTS"
      exit
    fi
    case "$name" in
      *[!A-Za-z0-9_]*) echo "fake pulumi: unsupported output name $name" >&2; exit 2 ;;
    esac
    test -r "$FAKE_PULUMI_OUTPUTS" || { echo "fake pulumi: cannot read $FAKE_PULUMI_OUTPUTS" >&2; exit 1; }
    # "=s<value>" for a string, "=v<value>" for a number or a boolean; nothing: no such key.
    v=$(sed -n -E -e "s/.*\"$name\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/=s\\1/p" -e t \
      -e "s/.*\"$name\"[[:space:]]*:[[:space:]]*(-?[0-9][0-9.eE+-]*|true|false).*/=v\\1/p" "$FAKE_PULUMI_OUTPUTS" | head -1)
    case "$v" in
      =s*) if [ "$json" = 1 ]; then printf '"%s"\n' "${v#=s}"; else printf '%s\n' "${v#=s}"; fi ;;
      =v*) printf '%s\n' "${v#=v}" ;;
      *) echo "error: current stack does not have output property '$name'" >&2; exit 255 ;;
    esac ;;
  "stack export")
    test "${FAKE_PULUMI_EXPORT_RC:-0}" = 0 || { echo "error: no stack named dev" >&2; exit "$FAKE_PULUMI_EXPORT_RC"; }
    if [ -n "${FAKE_PULUMI_STATE:-}" ]; then cat "$FAKE_PULUMI_STATE"; else printf '{"version": 3, "deployment": {}}\n'; fi ;;
  "stack ls")
    printf '[\n    {\n        "name": "%s",\n        "current": false\n    }\n]\n' "${FAKE_PULUMI_STACK:-dev}" ;;
  "whoami -v")
    printf 'User: fake\nBackend URL: file://fake-backend\n' ;;
  "plugin ls")
    printf '[{"name": "aws", "kind": "resource", "version": "7.10.0"}, {"name": "aws-native", "kind": "resource", "version": "1.79.0"}]\n' ;;
  "up "*)
    allowed up || { echo "fake pulumi: up refused (FAKE_PULUMI_ALLOW does not list it)" >&2; exit 1; }
    echo "fake pulumi: up"
    if [ -n "${FAKE_PULUMI_ON_UP:-}" ]; then
      sh "$FAKE_PULUMI_ON_UP" || exit 1
    fi
    exit "${FAKE_PULUMI_UP_RC:-0}" ;;
  *)
    allowed "${1:-}" || { echo "fake pulumi: ${1:-} refused (FAKE_PULUMI_ALLOW does not list it)" >&2; exit 1; }
    echo "fake pulumi: $*" ;;
esac

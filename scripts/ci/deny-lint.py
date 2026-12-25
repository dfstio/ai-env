#!/usr/bin/env -S python3 -I
"""Checks the cargo-deny policies' advisory ignores and duplicate skips.

    python3 -I scripts/ci/deny-lint.py [--max-days 120] [--today YYYY-MM-DD] deny.toml tools/deny.toml

Every entry of [advisories].ignore, in each file, must be a table with:
  - `id`, a non-empty string, not repeated in the file;
  - `allow`, a non-empty list of crate names (the crates that may depend on the
    affected crate directly);
  - `reason`, a non-empty string;
  - `expiry`, a YYYY-MM-DD date from today (UTC) to at most --max-days ahead.
Every entry of [bans].skip must be a table with `crate` (name@version) and a
non-empty `reason`.
The first file is the root policy and the second the one for tools/: apart
from their ignore lists, [bans].skip and [sources].allow-git they must be
equal, so the two stay in step; the tools policy allows no git source.

Exit status: 0 the policies pass; 1 they do not; 2 a file cannot be read.
Standard library only (tomllib, Python 3.11 or newer).
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import os
import re
import sys

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 or older
    print("deny-lint: needs Python 3.11 or newer (tomllib)", file=sys.stderr)
    sys.exit(2)

CRATE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def load(path: str) -> dict:
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def ignores(policy: dict) -> list:
    advisories = policy.get("advisories")
    if not isinstance(advisories, dict):
        return []
    value = advisories.get("ignore", [])
    return value if isinstance(value, list) else [value]


def lint_ignores(path: str, policy: dict, today: dt.date, max_days: int) -> list:
    problems = []
    seen = set()
    latest = today + dt.timedelta(days=max_days)
    for number, entry in enumerate(ignores(policy), 1):
        where = f"{path}: [advisories].ignore entry {number}"
        if not isinstance(entry, dict):
            problems.append(f"{where} ({entry!r}) is not a table with id, allow, reason and expiry")
            continue
        ident = entry.get("id")
        if not isinstance(ident, str) or not ident.strip():
            problems.append(f"{where}: no id")
            ident = "?"
        else:
            where = f"{path}: ignore {ident}"
            if ident in seen:
                problems.append(f"{where}: listed twice")
            seen.add(ident)
        allow = entry.get("allow")
        if not isinstance(allow, list) or not allow:
            problems.append(f"{where}: `allow` must list the crates that may depend on the affected crate")
        elif not all(isinstance(name, str) and CRATE_RE.match(name) for name in allow):
            problems.append(f"{where}: `allow` holds something that is not a crate name: {allow!r}")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"{where}: no reason")
        expiry = entry.get("expiry")
        if isinstance(expiry, dt.date) and not isinstance(expiry, dt.datetime):
            date = expiry
        elif isinstance(expiry, str) and DATE_RE.match(expiry):
            try:
                date = dt.date.fromisoformat(expiry)
            except ValueError:
                date = None
        else:
            date = None
        if date is None:
            problems.append(f"{where}: `expiry` must be a YYYY-MM-DD date, got {expiry!r}")
        elif date < today:
            problems.append(f"{where}: expired on {date}; review it, then renew or remove it")
        elif date > latest:
            problems.append(f"{where}: expiry {date} is more than {max_days} days ahead (latest {latest})")
    return problems


def comparable(policy: dict) -> dict:
    """The policy without the lists that differ by workspace."""
    trimmed = copy.deepcopy(policy)
    for table, key in (("advisories", "ignore"), ("bans", "skip"), ("sources", "allow-git")):
        if isinstance(trimmed.get(table), dict):
            trimmed[table].pop(key, None)
    return trimmed


def lint_skips(path: str, policy: dict) -> list:
    bans = policy.get("bans")
    skips = bans.get("skip", []) if isinstance(bans, dict) else []
    if not isinstance(skips, list):
        return [f"{path}: [bans].skip is not a list"]
    problems = []
    for number, entry in enumerate(skips, 1):
        crate = entry.get("crate") if isinstance(entry, dict) else None
        reason = entry.get("reason") if isinstance(entry, dict) else None
        if not isinstance(crate, str) or "@" not in crate:
            problems.append(f"{path}: [bans].skip entry {number} ({entry!r}) needs crate = \"name@version\"")
        elif not isinstance(reason, str) or not reason.strip():
            problems.append(f"{path}: [bans].skip {crate}: no reason")
    return problems


def differences(a, b, prefix: str = "") -> list:
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            name = f"{prefix}.{key}" if prefix else key
            if key not in a or key not in b:
                out.append(name)
            else:
                out += differences(a[key], b[key], name)
        return out
    return [] if a == b else [prefix or "(top level)"]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="cargo-deny ignore lint")
    parser.add_argument("--max-days", type=int, default=120, help="latest expiry, in days from today (default 120)")
    parser.add_argument("--today", help="today's date, YYYY-MM-DD (default: today in UTC)")
    parser.add_argument("root", help="the root deny.toml")
    parser.add_argument("tools", help="tools/deny.toml, the same policy without the root's ignores, skips and git sources")
    args = parser.parse_args(argv)
    try:
        today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    except ValueError:
        print(f"deny-lint: --today {args.today!r} is not a YYYY-MM-DD date", file=sys.stderr)
        return 2
    policies = {}
    for path in (args.root, args.tools):
        try:
            policies[path] = load(path)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            print(f"deny-lint: cannot read {path}: {exc}", file=sys.stderr)
            return 2

    problems = []
    for path, policy in policies.items():
        problems += lint_ignores(path, policy, today, args.max_days)
        problems += lint_skips(path, policy)
    for key in differences(comparable(policies[args.root]), comparable(policies[args.tools])):
        problems.append(f"{args.root} and {args.tools} differ in {key}; apart from the ignores, "
                        "[bans].skip and [sources].allow-git they must be equal")
    tools_sources = policies[args.tools].get("sources")
    tools_git = tools_sources.get("allow-git", []) if isinstance(tools_sources, dict) else []
    if tools_git != []:
        problems.append(f"{args.tools}: [sources].allow-git must be empty: tools/relay-protogen takes no git source")

    counts = ", ".join(f"{path}: {len(ignores(policy))} ignores" for path, policy in policies.items())
    if problems:
        for problem in problems:
            print(f"deny-lint: {problem}")
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(f"::error title=cargo-deny policy::{problem}")
        print(f"deny-lint: {len(problems)} problems ({counts})")
        return 1
    print(f"deny-lint: ok ({counts}; every expiry between {today} and "
          f"{today + dt.timedelta(days=args.max_days)}; the two policies agree apart from the ignores, skips and git sources)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

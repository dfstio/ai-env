#!/usr/bin/env -S python3 -I
"""The daily audit of the committed locks, .github/workflows/security-audit.yml: a new advisory is noticed on a day when
nobody pushes.

    audit.py scan DIR                       run the checks; write what they print to DIR/audit-output.txt and how it went
                                            to DIR/audit-status
    audit.py report DIR --repo OWNER/NAME --run URL
                                            bring the repository's two issues in line with DIR, with gh and GH_TOKEN

scan runs in the repository's root and opens nothing: run it here to see what the audit sees. A withdrawn or vulnerable
crate, a source other than crates.io, an exception that has ended, and whatever stops make npm-check are findings. A
crate younger than 7 days is printed and is none: make check-crates stops on it before a release.

report keeps at most one open issue of each title, both labelled security-audit:

    [security-audit] findings       what is wrong now. Its text is written anew by every run that finds something; a
                                    comment, which notifies, follows only when the advisories in it change. A run that
                                    finds nothing closes it. Closed by hand, it comes back while the finding is there.
    [security-audit] audit-failed   a check could not run, or the scan did not come to its end: that is not "nothing
                                    found". The next complete run closes it.

Exit status of scan: 0 nothing found; 1 findings; 2 a check could not run. Of report: 0 done; 2 GitHub did not answer.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import sys

OUTPUT, STATUS = "audit-output.txt", "audit-status"
FINDINGS, FAILED, LABEL = "[security-audit] findings", "[security-audit] audit-failed", "security-audit"
POLICIES = [("deny.toml", "Cargo.toml"), ("tools/deny.toml", "tools/relay-protogen/Cargo.toml")]
CRATES = ["scripts/ci/allowed-crates.toml", *(":".join(pair) for pair in POLICIES)]
NPM = ["scripts/ci/allowed-npm.toml", "infra"]
PYTHON = [sys.executable, "-I", "-B"]
CHECK_LIMIT_S, END_LIMIT_S, GH_LIMIT_S = 240, 5, 60
ADVISORY = re.compile(r"\b(?:RUSTSEC-\d{4}-\d{4}|GHSA(?:-[a-z0-9]{4}){3}|CVE-\d{4}-\d{4,})\b")
# An exception that holds is printed too, or is no longer needed, with its advisories: they are no findings. Nor is what
# cargo-deny says below a word other than error.
LET_THROUGH = re.compile(r"^(?:crates: (?:ALLOWED|no longer needed)|npm: (?:allowed|no longer needed|deprecated))\b")
SEVERITY = re.compile(r"^(error|warning|note|help)\[[\w-]+\]")
# Python ends a script that broke with 1, the exit status of a finding, too. npm.py says beside a finding what it could
# not look at.
BROKEN = re.compile(r"^(?:Traceback \(most recent call last\):$|(?:Syntax|Indentation|Tab)Error: )", re.M)
UNFINISHED = re.compile(r"^npm: cannot ", re.M)
# An issue's text may have 65,536 characters.
LINES, WIDTH, ROOM = 150, 400, 50_000


class Cannot(Exception):
    pass


def checks() -> list[tuple[str, str, list[str]]]:
    """What is run, and what an exit other than 0 means: `check`, 1 is a finding and more a check that could not run;
    `source`, it could not run; `hint`, nothing."""
    deny = os.environ.get("CARGO_DENY") or "cargo-deny"
    refused = ["--all-features", "--locked", "check", "-D", "advisory-ignore-allowed-dependent-missing", "-D", "advisory-withdrawn"]
    return [
        # On its own: without the database cargo-deny refuses the lock, which looks like a finding.
        ("source", "the RustSec advisory database", [deny, "fetch", "db"]),
        ("check", "the exceptions in the cargo-deny policies",
         [*PYTHON, "scripts/ci/deny-lint.py", "--max-days", "30", *(policy for policy, _ in POLICIES)]),
        *(("check", f"cargo-deny: {manifest}", ["sh", "scripts/ci/run-deny.sh", policy, manifest, *refused, "advisories", "sources"])
          for policy, manifest in POLICIES),
        ("check", "the vulnerable crates and their exceptions", [*PYTHON, "scripts/ci/crates.py", "check", "--no-age", *CRATES]),
        ("hint", "what make check-crates would say", [*PYTHON, "scripts/ci/crates.py", "check", "--report", *CRATES]),
        ("check", "the npm packages of infra/", [*PYTHON, "scripts/ci/npm.py", "check", *NPM]),
    ]


def run(command: list[str]) -> tuple[int, str]:
    """The exit status and the output; 2, as from a check that could not run, for a command that did not end."""
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    except OSError as error:
        return 2, f"audit: {command[0]} cannot run: {error.strerror}\n"

    def end(how: signal.Signals) -> None:
        """The command and what it started: run-deny.sh's cargo-deny would go on beside the next check."""
        with contextlib.suppress(ProcessLookupError, PermissionError):  # macOS says the second of a group that has ended
            os.killpg(child.pid, how)

    try:
        try:
            said, _ = child.communicate(timeout=CHECK_LIMIT_S)
            return child.returncode, said.decode(errors="replace")
        except subprocess.TimeoutExpired:
            end(signal.SIGTERM)  # run-deny.sh then prints what cargo-deny has said so far
        try:
            said, _ = child.communicate(timeout=END_LIMIT_S)
        except subprocess.TimeoutExpired:
            end(signal.SIGKILL)
            said, _ = child.communicate()
        return 2, f"{said.decode(errors='replace')}\naudit: stopped after {CHECK_LIMIT_S} s\n"
    except BaseException:  # Ctrl-C reaches this program alone
        end(signal.SIGKILL)
        child.wait()
        raise


def advisories_in(text: str) -> set[str]:
    """The numbers in what a check says is wrong."""
    severity, out = "error", set()
    for line in text.splitlines():
        if said := SEVERITY.match(line):
            severity = said[1]
        if severity == "error" and not LET_THROUGH.match(line):
            out.update(ADVISORY.findall(line))
    return out


def scan(folder: str) -> int:
    os.makedirs(folder, exist_ok=True)
    status = os.path.join(folder, STATUS)
    if os.path.exists(status):
        os.remove(status)
    findings = failed = False
    advisories: set[str] = set()
    with open(os.path.join(folder, OUTPUT), "w", encoding="utf-8") as output:
        def tell(text: str) -> None:
            """At once in both: a scan that is stopped has said which check it was at."""
            for stream in (output, sys.stdout):
                print(text, file=stream, flush=True)

        for kind, title, command in checks():
            tell(f"=== {title}")
            code, text = run(command)
            found = kind == "check" and code == 1 and not BROKEN.search(text)
            broken = kind != "hint" and code != 0 and (not found or UNFINISHED.search(text) is not None)
            verdict = ("for information" if kind == "hint" else "findings, and a part that could not run" if found and broken
                       else "could not run" if broken else "findings" if found else "ok")
            tell(f"{text.rstrip()}\n--- {verdict}\n")
            findings, failed = findings or found, failed or broken
            if found:
                advisories |= advisories_in(text)
    # The last thing it does: a scan that was stopped leaves no such file.
    with open(status, "w", encoding="utf-8") as fh:
        fh.write(f"complete=1\nfindings={int(findings)}\nerror={int(failed)}\nadvisories={' '.join(sorted(advisories))}\n")
    if failed or findings:
        message = "a check could not run" if failed else "vulnerable or withdrawn packages, or an exception that has ended"
        print(f"{'::error::' if os.environ.get('GITHUB_ACTIONS') == 'true' else ''}audit: {message}")
        return 2 if failed else 1
    print("audit: nothing found")
    return 0


# ---- the issues


def gh(*arguments: str, text: str = "") -> str:
    try:
        done = subprocess.run(["gh", *arguments], input=text, capture_output=True, encoding="utf-8", errors="replace",
                              timeout=GH_LIMIT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Cannot(f"gh {' '.join(arguments[:2])}: {error}") from error
    if done.returncode:
        raise Cannot(f"gh {' '.join(arguments[:2])}: {done.stderr.strip()[:500]}")
    return done.stdout


class Issues:
    def __init__(self, repo: str):
        self.repo = ["--repo", repo]
        gh("label", "create", LABEL, *self.repo, "--force", "--color", "b60205", "--description", "Daily dependency security audit")
        listed = json.loads(gh("issue", "list", *self.repo, "--label", LABEL, "--state", "open", "--limit", "100",
                               "--json", "number,title,body"))
        self.open = {issue["title"]: issue for issue in reversed(listed)}  # of two with one title, the newest

    def create(self, title: str, body: str) -> None:
        print(gh("issue", "create", *self.repo, "--title", title, "--label", LABEL, "--body-file", "-", text=body).strip())

    def comment(self, title: str, body: str) -> None:
        gh("issue", "comment", str(self.open[title]["number"]), *self.repo, "--body-file", "-", text=body)

    def rewrite(self, title: str, body: str) -> None:
        gh("issue", "edit", str(self.open[title]["number"]), *self.repo, "--body-file", "-", text=body)

    def close(self, title: str, why: str) -> None:
        if title in self.open:
            gh("issue", "close", str(self.open[title]["number"]), *self.repo, "--comment", why)


def quoted(folder: str) -> str:
    """The end of the scan's output as one block of code, where a text from outside links and notifies nobody."""
    try:
        with open(os.path.join(folder, OUTPUT), encoding="utf-8", errors="replace") as fh:
            lines = ["".join(c for c in line[:WIDTH] if c.isprintable()) for line in fh.read().splitlines()[-LINES:]]
    except FileNotFoundError:
        lines = ["(the scan left no output)"]
    while len(lines) > 1 and sum(map(len, lines)) + len(lines) > ROOM:
        lines.pop(0)
    fence = "`" * max([3, *(len(ticks) + 1 for ticks in re.findall("`+", "\n".join(lines)))])
    return "\n".join([fence + "text", *lines, fence])


def state(folder: str) -> dict[str, str]:
    try:
        with open(os.path.join(folder, STATUS), encoding="utf-8") as fh:
            return dict(line.rstrip("\n").split("=", 1) for line in fh if "=" in line)
    except FileNotFoundError:
        return {}


MARK = re.compile(r"<!-- advisories: ([^>]*?) ?-->")


def findings_text(folder: str, run_url: str, advisories: list[str]) -> str:
    listed = [f"- {name}" for name in advisories] or [
        "- none with a RUSTSEC, GHSA or CVE number: a withdrawn version, an exception that has ended, or a package that is too young"]
    return "\n".join([
        f"<!-- advisories: {' '.join(advisories)} -->",
        f"The daily audit of the locks of `dev` found something: {run_url}", "",
        "### Advisories", *listed, "",
        "### What to do",
        "1. A crate with a compatible fix: `make update`, then `make check`.",
        "2. A crate that needs a new major version: read the changes between the two versions, edit `Cargo.toml`, then",
        "   `cargo update -p NAME@OLD --precise FIXED`; if that version is younger than 7 days, also",
        "   `make allow FRESH=NAME@FIXED REASON='fixes ...'`.",
        "3. An npm package: `make npm-update`, then `make infra-install npm-check`.",
        "4. No fix yet, and our code cannot reach the fault: `make allow` or `make npm-allow` with `VULNERABLE=NAME@VERSION`",
        "   and the proof as `REASON`. It holds for at most 30 days.", "",
        "This issue closes when a later run finds nothing.", "",
        "### Output", quoted(folder), ""])


def report(folder: str, repo: str, run_url: str) -> int:
    was, issues = state(folder), Issues(repo)
    finished = was.get("complete") == "1" and was.get("error") == "0" and was.get("findings") in ("0", "1")
    if not finished:
        body = (f"The daily audit did not finish, so it does not say that the locks are in order: {run_url}\n\nA check could not run (its source did "
                f"not answer, say), or the run was stopped. This issue closes after the next complete run.\n\n{quoted(folder)}\n")
        issues.comment(FAILED, body) if FAILED in issues.open else issues.create(FAILED, body)
        if was.get("findings") != "1":
            return 0
    else:
        issues.close(FAILED, f"The audit is complete again: {run_url}")
        if was["findings"] == "0":
            issues.close(FINDINGS, f"Nothing is found any more: {run_url}")
            return 0
    advisories = was.get("advisories", "").split()
    if FINDINGS not in issues.open:
        issues.create(FINDINGS, findings_text(folder, run_url, advisories))
        return 0
    before = MARK.search(issues.open[FINDINGS].get("body") or "")
    if not finished:
        # What the other checks found is told when it is new. The issue may know more: from the one that did not run.
        known = set(before[1].split()) if before else set()
        if known.issuperset(advisories):
            return 0
        advisories = sorted(known.union(advisories))
    body = findings_text(folder, run_url, advisories)
    # The comment first: if GitHub fails between the two, the next run comments again, and no change stays untold.
    if before is None or before[1].split() != advisories:
        issues.comment(FINDINGS, f"The findings changed: {run_url}\n\nAdvisories now: {', '.join(advisories) or 'none with a number'}\n")
    issues.rewrite(FINDINGS, body)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("scan", help="run the checks")
    two = sub.add_parser("report", help="bring the issues in line with a scan")
    for command in (one, two):
        command.add_argument("folder", metavar="DIR")
    two.add_argument("--repo", required=True, metavar="OWNER/NAME")
    two.add_argument("--run", required=True, metavar="URL")
    args = parser.parse_args(argv)
    if args.command == "scan":
        return scan(args.folder)
    return report(args.folder, args.repo, args.run)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Cannot, OSError, ValueError) as error:
        print(f"audit: cannot go on: {error}", file=sys.stderr)
        sys.exit(2)

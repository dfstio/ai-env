"""Tests of audit.py, of check-build-env.sh, and of what .github and check-local.sh must have in common. The checks and gh
are stood in for, so nothing here reaches the network.

    python3 -I -B -m unittest discover -s scripts/ci -p 'test_*.py'
"""

from __future__ import annotations

import contextlib
import datetime as dt
import glob
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import audit

SCRIPT = os.path.abspath(audit.__file__)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SCRIPT)))
REPO, RUN = "someone/something", "https://example.com/runs/1"
A, B, C = "RUSTSEC-2099-0001", "RUSTSEC-2099-0002", "GHSA-2222-3333-4444"


def committed(path: str) -> str:
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def jobs(path: str) -> dict[str, str]:
    """The text of each job of a workflow."""
    parts = re.split(r"(?m)^  ([\w-]+):\n", committed(path).partition("\njobs:\n")[2])
    return dict(zip(parts[1::2], parts[2::2]))


class Case(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = os.path.realpath(folder.name)

    def write(self, path: str, text: str) -> None:
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def read(self, path: str) -> str:
        with open(os.path.join(self.root, path), encoding="utf-8") as fh:
            return fh.read()


# ---- audit.py scan


class Scan(Case):
    def scan(self, *answers: tuple[str, int, str], **environment: str) -> tuple[int, dict[str, str]]:
        """Its exit status and what it left in audit-status. An answer is a word of the check's title, an exit status and a text."""
        def run(command: list[str]) -> tuple[int, str]:
            title = next(title for _, title, wanted in audit.checks() if wanted == command)
            return next(((code, text) for word, code, text in answers if word in title), (0, "ok\n"))

        with mock.patch.object(audit, "run", run), mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "", **environment}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = audit.scan(self.root)
        self.out = out.getvalue()
        return code, audit.state(self.root)

    def test_nothing_found(self):
        self.assertEqual(self.scan(), (0, {"complete": "1", "findings": "0", "error": "0", "advisories": ""}))
        self.assertEqual(self.read(audit.OUTPUT).count("--- ok\n"), len(audit.checks()) - 1)

    def test_findings_with_their_advisories(self):
        code, was = self.scan(("cargo-deny: Cargo.toml", 1, f"error[vulnerability]: Sticky\n  ID: {B}\n  see {A}, {B}\n"),
                              ("npm", 1, f"npm: STOP: jar 1.0.0 is vulnerable ({C}: Loose)\n"), GITHUB_ACTIONS="true")
        self.assertEqual((code, was), (1, {"complete": "1", "findings": "1", "error": "0", "advisories": f"{C} {A} {B}"}))
        self.assertIn("\n::error::audit: ", self.out)
        self.assertIn(f"  ID: {B}\n", self.read(audit.OUTPUT))

    def test_a_check_that_could_not_run_is_an_error_and_not_nothing_found(self):
        for word, code in (("advisory database", 1), ("vulnerable crates", 2), ("npm", 127)):
            with self.subTest(word):
                self.assertEqual(self.scan((word, code, "no answer\n")), (
                    2, {"complete": "1", "findings": "0", "error": "1", "advisories": ""}))

    def test_a_script_that_broke_is_an_error(self):
        """Python ends it with 1, the exit status of a finding."""
        for text in (f"npm: ok\nTraceback (most recent call last):\n  ...\nKeyError: '{A}'\n",
                     f'  File "npm.py", line 1\n    x = = "{A}"\n        ^\nSyntaxError: invalid syntax\n'):
            code, was = self.scan(("npm", 1, text))
            self.assertEqual((code, was["findings"], was["error"], was["advisories"]), (2, "0", "1", ""))
        code, was = self.scan(("npm", 1, f"npm: deprecated: jar 1.0.0: Traceback (most recent call last): on 2\nnpm: STOP: bee, {A}\n"))
        self.assertEqual((code, was["findings"], was["error"], was["advisories"]), (1, "1", "0", A), "a package's own words")

    def test_a_finding_of_a_check_that_could_not_finish_is_both(self):
        code, was = self.scan(("npm", 1, f"npm: STOP: jar 1.0.0 was withdrawn, {A}\nnpm: cannot run npm audit: no answer\n"))
        self.assertEqual((code, was["findings"], was["error"], was["advisories"]), (2, "1", "1", A))
        self.assertIn("--- findings, and a part that could not run\n", self.out)

    def test_a_finding_beside_an_error_is_kept(self):
        code, was = self.scan(("vulnerable crates", 1, f"crates: NOT ALLOWED, {A}\n"), ("npm", 2, "no answer\n"))
        self.assertEqual((code, was["findings"], was["error"], was["advisories"]), (2, "1", "1", A))

    def test_a_hint_stops_nothing(self):
        for code in (1, 2):
            self.assertEqual(self.scan(("make check-crates", code, f"crates: NOT ALLOWED, fresh, {A}\n"))[0], 0)
        self.assertIn(f"{A}\n--- for information\n", self.out)

    def test_a_scan_that_is_stopped_leaves_no_status(self):
        self.scan()
        first, second = (title for _, title, _ in audit.checks()[:2])

        def run(command: list[str]) -> tuple[int, str]:
            if command != audit.checks()[0][2]:
                # What the finished check said is in the file by now, and the name of the one that hangs.
                self.assertEqual(self.read(audit.OUTPUT), f"=== {first}\nfetched\n--- ok\n\n=== {second}\n")
                raise KeyboardInterrupt
            return 0, "fetched\n"

        with mock.patch.object(audit, "run", run), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            audit.scan(self.root)
        self.assertEqual(audit.state(self.root), {})

    def test_a_command_that_is_missing_or_does_not_end(self):
        code, text = audit.run(["/nowhere/cargo-deny"])
        self.assertEqual((code, text), (2, "audit: /nowhere/cargo-deny cannot run: No such file or directory\n"))
        with mock.patch.object(audit, "CHECK_LIMIT_S", 0.5):
            code, text = audit.run(["sh", "-c", "echo begun; exec sleep 30"])
        self.assertEqual((code, text), (2, "begun\n\naudit: stopped after 0.5 s\n"))
        # What it started ends with it, and gets the time to say what it has: run-deny.sh and its cargo-deny. The second
        # does not listen.
        for script, says in ((f"trap 'echo so far; exit 2' TERM; sleep 30 & echo $! > {self.root}/child; wait", "so far\n"),
                             (f"trap '' TERM; echo $$ > {self.root}/child; for n in $(seq 300); do sleep 0.1; done", "")):
            with mock.patch.object(audit, "CHECK_LIMIT_S", 1), mock.patch.object(audit, "END_LIMIT_S", 1):
                self.assertEqual(audit.run(["sh", "-c", script]), (2, f"{says}\naudit: stopped after 1 s\n"))
            with self.assertRaises(ProcessLookupError):
                for _ in range(100):  # until its new parent has taken note of its end
                    os.kill(int(self.read("child")), 0)
                    time.sleep(0.1)
        self.assertEqual(audit.run(["sh", "-c", "cat; echo out; echo err >&2; exit 1"]), (1, "out\nerr\n"))

    def test_an_exception_that_holds_is_no_finding(self):
        """The words are those that crates.py and npm.py print, beside a finding of the same run."""
        import crates
        import npm
        until = dt.date(2099, 1, 1)
        held = {crates: crates.Allowed("vulnerable", "jam", "1.0.0", until, f"not {A}", [A], ["bee"]),
                npm: npm.Allowed("vulnerable", "jar", "1.0.0", until, "why", [C])}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for script, entry in held.items():
                script.say(script.describe(entry))
            npm.say(f"no longer needed, make npm-update removes it: the allowance of {npm.named(held[npm])}")
            npm.say(f"deprecated: jar 1.0.0: see {C}")
            crates.say(f"no longer needed, make update removes it: the allowance of jam 1.0.0 ({A})")
            crates.say(f"NOT ALLOWED, jam 2.0.0: {B}")
        self.assertEqual(self.scan(("vulnerable crates", 1, out.getvalue()))[1]["advisories"], B)

    def test_what_cargo_deny_notes_is_no_finding(self):
        """An advisory that a policy ignores is a note, beside an error about something else."""
        text = (f"note[advisory-ignored]: advisory was ignored\n   | \"{A}\",\nnote[vulnerability]: Sticky\n   = ID: {A}\n"
                "error[source-not-allowed]: detected 'git' source\n   | git+https://example.com/bee\n")
        self.assertEqual(self.scan(("cargo-deny: Cargo.toml", 1, text))[1]["advisories"], "")
        text += f"error[vulnerability]: Loose\n   = ID: {B}\n   = Solution: Upgrade\nwarning[unmaintained]: Old\n   = ID: {C}\n"
        self.assertEqual(self.scan(("cargo-deny: Cargo.toml", 1, text))[1]["advisories"], B)

    def test_the_checks_are_those_of_make(self):
        """The scripts are there, and cargo-deny gets what make check-deny gives it, but for bans and licenses."""
        with mock.patch.dict(os.environ, {"CARGO_DENY": "/some/cargo-deny"}):
            commands = [command for _, _, command in audit.checks()]
        for command in commands:
            for word in command:
                if word.startswith(("scripts/", "tools/")) or word.endswith("deny.toml"):
                    self.assertTrue(os.path.exists(os.path.join(ROOT, word.partition(":")[0])), word)
        self.assertEqual(commands[0], ["/some/cargo-deny", "fetch", "db"])
        make = re.search(r"(?m)^DENY_CHECK\s*:= (.+)$", committed("Makefile"))[1].split()
        denied = [command[4:] for command in commands if "scripts/ci/run-deny.sh" in command]
        self.assertEqual(denied, [[word for word in make if word not in ("bans", "licenses")]] * len(audit.POLICIES))
        # With --report, or without the word check, a script exits 0 whatever it finds.
        policies = ["scripts/ci/allowed-crates.toml", "deny.toml:Cargo.toml", "tools/deny.toml:tools/relay-protogen/Cargo.toml"]
        self.assertEqual([(kind, *command[3:]) for kind, _, command in audit.checks() if command[0] == sys.executable], [
            ("check", "scripts/ci/deny-lint.py", "--max-days", "30", "deny.toml", "tools/deny.toml"),
            ("check", "scripts/ci/crates.py", "check", "--no-age", *policies), ("hint", "scripts/ci/crates.py", "check", "--report", *policies),
            ("check", "scripts/ci/npm.py", "check", "scripts/ci/allowed-npm.toml", "infra")])


# ---- audit.py report


class Report(Case):
    def report(self, status: str | None, *issues: tuple[str, str], output: str = "a line\n") -> list[tuple]:
        """What gh was asked to write: the command, the issue and the text."""
        self.write(audit.OUTPUT, output)
        if status is not None:
            self.write(audit.STATUS, status)
        calls = []

        def gh(*arguments: str, text: str = "") -> str:
            given = list(zip(arguments, arguments[1:]))
            self.assertIn(("--repo", REPO), given)
            if arguments[:2] in (("issue", "list"), ("issue", "create")):
                self.assertIn(("--label", audit.LABEL), given, "the next run finds an issue by it")
            if arguments[:2] == ("issue", "list"):
                self.assertLessEqual({("--state", "open"), ("--json", "number,title,body")}, set(given))
                return json.dumps([{"number": n, "title": title, "body": body} for n, (title, body) in enumerate(issues, 1)])
            if arguments[0] == "issue":
                about = arguments[arguments.index("--title") + 1] if arguments[1] == "create" else arguments[2]
                calls.append((arguments[1], about, text or arguments[-1]))
            return ""

        with mock.patch.object(audit, "gh", gh), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.report(self.root, REPO, RUN), 0)
        return calls

    @staticmethod
    def status(findings: int = 0, error: int = 0, advisories: str = "") -> str:
        return f"complete=1\nfindings={findings}\nerror={error}\nadvisories={advisories}\n"

    def test_findings_open_one_issue_and_a_comment_follows_only_a_change(self):
        (did, title, body), = self.report(self.status(1, advisories=f"{A} {B}"), output="error: Sticky\n")
        self.assertEqual((did, title), ("create", audit.FINDINGS))
        for part in (RUN, f"\n- {A}\n- {B}\n", "make update", "```text\nerror: Sticky\n```\n"):
            self.assertIn(part, body)

        again = self.report(self.status(1, advisories=f"{A} {B}"), (audit.FINDINGS, body), output="another text\n")
        self.assertEqual([call[:2] for call in again], [("edit", "1")])
        self.assertIn("another text", again[0][2])
        for advisories in (A, ""):
            changed = self.report(self.status(1, advisories=advisories), (audit.FINDINGS, body))
            self.assertEqual([call[:2] for call in changed], [("comment", "1"), ("edit", "1")], "told before it counts as told")
            self.assertIn(f"Advisories now: {advisories or 'none with a number'}\n", changed[0][2])
            self.assertEqual([call[:2] for call in self.report(
                self.status(1, advisories=advisories), (audit.FINDINGS, changed[1][2]))], [("edit", "1")])

    def test_a_clean_run_closes_both(self):
        open_ones = [(audit.FAILED, ""), ("something else", ""), (audit.FINDINGS, "")]
        self.assertEqual([call[:2] for call in self.report(self.status(), *open_ones)], [("close", "1"), ("close", "3")])
        self.assertEqual(self.report(self.status()), [])

    def test_a_scan_that_did_not_finish(self):
        unfinished = (None, "", "complete=1\nfindings=0\n", self.status(error=1), "complete=1\nfindings=\nerror=0\n")
        for status in unfinished:
            with self.subTest(status):
                (did, title, body), = self.report(status)
                self.assertEqual((did, title), ("create", audit.FAILED))
                self.assertIn(RUN, body)
                calls = self.report(status, (audit.FINDINGS, ""), (audit.FAILED, ""))
                self.assertEqual([call[:2] for call in calls], [("comment", "2")], "the findings stay open")
            if status is not None:
                os.remove(os.path.join(self.root, audit.STATUS))

    def test_a_finding_beside_an_error_is_reported_once(self):
        status = self.status(1, 1, A)
        self.assertEqual([call[:2] for call in self.report(status)], [("create", audit.FAILED), ("create", audit.FINDINGS)])
        calls = self.report(status, (audit.FINDINGS, f"<!-- advisories: {A} {B} -->"))
        self.assertEqual([call[:2] for call in calls], [("create", audit.FAILED)], "B may stand in the check that did not run")
        calls = self.report(status, (audit.FINDINGS, f"<!-- advisories: {B} -->"))
        self.assertEqual([call[:2] for call in calls], [("create", audit.FAILED), ("comment", "1"), ("edit", "1")], "A is new")
        self.assertIn(f"Advisories now: {A}, {B}\n", calls[1][2])
        self.assertIn(f"<!-- advisories: {A} {B} -->", calls[2][2])

    def test_of_two_issues_with_one_title_the_newest_counts(self):
        self.assertEqual([call[:2] for call in self.report(self.status(), (audit.FINDINGS, ""), (audit.FINDINGS, ""))], [("close", "1")])

    def test_text_from_outside_stays_in_its_block_and_the_issue_in_its_limit(self):
        bad = "a title\n```\n@someone <!-- x --> \x1b[31m\u202e#1\n`````\n"
        (_, _, body), = self.report(self.status(1), output=bad + "last\n")
        block = body.partition("### Output\n")[2]
        self.assertTrue(block.startswith("``````text\na title\n```\n@someone") and block.endswith("last\n``````\n"), block)
        self.assertNotRegex(block, "[\x1b\u202e]")
        (_, _, body), = self.report(self.status(1), output="é" * 9_000 + "\n" + "é`" * 300 + "\n" * 2 + ("x" * 399 + "\n") * 999)
        self.assertLess(len(body), 65_536)
        self.assertLess(len(audit.quoted(self.root)), audit.ROOM + 1_000)
        self.assertTrue(body.endswith("x\n```\n"))

    def test_without_an_answer_from_github_it_fails(self):
        self.write("bin/gh", "#!/bin/sh\necho 'HTTP 410: Issues are disabled' >&2\nexit 1\n")
        os.chmod(os.path.join(self.root, "bin/gh"), 0o755)
        done = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "report", self.root, "--repo", REPO, "--run", RUN], check=False,
                              env={"PATH": f"{self.root}/bin:/usr/bin:/bin"}, capture_output=True, encoding="utf-8")
        self.assertEqual((done.returncode, done.stderr), (2, "audit: cannot go on: gh label create: HTTP 410: Issues are disabled\n"))


# ---- run-deny.sh


class RunDeny(Case):
    def test_an_outage_is_no_refusal(self):
        """cargo-deny exits 1 for both. It prints its summary once it has looked, also after a fetch that failed."""
        self.write("deny.toml", "")
        self.write("Cargo.toml", "")
        self.write("bin/cargo", "#!/bin/sh\n")
        self.write("bin/cargo-deny", '#!/bin/sh\necho "2099-01-01 10:00:00 [INFO] using config from deny.toml"\necho "$SAYS"\nexit "$CODE"\n')
        for tool in ("cargo", "cargo-deny"):
            os.chmod(os.path.join(self.root, "bin", tool), 0o755)
        passed, refused = " advisories ok: 0 errors, 0 warnings, 0 notes", " advisories FAILED: 1 errors, 0 warnings, 0 notes"
        failed, unread = "2099-01-01 10:00:01 [ERROR] failed to fetch", "warning[index-failure]: unable to check for yanked crates"
        for says, code, want, last in (
                (passed, 0, 0, "run-deny: ok: Cargo.toml with deny.toml"),
                (f"{failed} crates\n{passed}", 0, 0, "run-deny: ok: Cargo.toml with deny.toml"),
                (f"error[vulnerability]: Sticky\n{refused}", 1, 1, "run-deny: cargo-deny refused Cargo.toml (exit 1)"),
                (f"{failed} crates\nerror[yanked]: Loose\n{refused}", 1, 1, "run-deny: cargo-deny refused Cargo.toml (exit 1)"),
                (f"{unread}\nerror[yanked]: Loose\n{refused}", 1, 1, "run-deny: cargo-deny refused Cargo.toml (exit 1)"),
                (f"{unread}\n{passed}", 0, 2, "run-deny: cargo-deny could not read cargo's copy of the crates.io index (see above): "
                                              "a withdrawn version may be missed"),
                *((says, code, 2, f"run-deny: cargo-deny could not check Cargo.toml (exit {code}, see above)")
                  for says, code in ((f"{failed} advisory database", 1), ("thread 'main' panicked", 101), ("", 137), ("", 0)))):
            with self.subTest(says):
                done = subprocess.run(
                    ["/bin/sh", os.path.join(ROOT, "scripts/ci/run-deny.sh"), "deny.toml", "Cargo.toml", "check"], cwd=self.root, check=False,
                    env={"PATH": f"{self.root}/bin:/usr/bin:/bin", "SAYS": says, "CODE": str(code)}, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, encoding="utf-8")
                self.assertEqual((done.returncode, done.stdout.splitlines()[-1]), (want, last))

    def test_what_it_said_until_it_is_stopped_is_printed(self):
        for name in ("deny.toml", "Cargo.toml", "tmp/x"):
            self.write(name, "")
        self.write("bin/cargo", "#!/bin/sh\n")
        self.write("bin/cargo-deny", "#!/bin/sh\necho fetching\nexec sleep 30\n")
        for tool in ("cargo", "cargo-deny"):
            os.chmod(os.path.join(self.root, "bin", tool), 0o755)
        command = ["sh", os.path.join(ROOT, "scripts/ci/run-deny.sh"), f"{self.root}/deny.toml", f"{self.root}/Cargo.toml", "check"]
        with mock.patch.dict(os.environ, {"PATH": f"{self.root}/bin:/usr/bin:/bin", "TMPDIR": f"{self.root}/tmp", "CARGO_DENY": "cargo-deny"}), \
                mock.patch.object(audit, "CHECK_LIMIT_S", 2):
            code, text = audit.run(command)
        self.assertEqual(code, 2)
        # The shell's own word for it comes first, or, from Linux's sh, last: it is written into the log.
        self.assertRegex(text, r"\A(?:Terminated.*\n)?fetching\n(?:Terminated.*\n)?\naudit: stopped after 2 s\n\Z")
        self.assertEqual(os.listdir(f"{self.root}/tmp"), ["x"])


# ---- check-build-env.sh


class BuildEnv(Case):
    def setUp(self):
        super().setUp()
        self.tools()

    def tools(self, rustc: str = "1.2.3", cargo: str = "1.2.3") -> None:
        for tool, release in {"rustc": rustc, "cargo": cargo}.items():
            self.write(f"bin/{tool}", f"#!/bin/sh\n[ \"$*\" = -vV ] && echo '{tool} {release} (0000 2099-01-01)' && echo 'release: {release}'\n")
            os.chmod(os.path.join(self.root, "bin", tool), 0o755)

    def check(self, *arguments: str, **environment: str) -> tuple[int, str]:
        done = subprocess.run(["/bin/sh", os.path.join(ROOT, "scripts/ci/check-build-env.sh"), *(arguments or ("1.2.3",))], check=False,
                              env={"PATH": f"{self.root}/bin:/usr/bin:/bin", **environment}, capture_output=True, encoding="utf-8")
        return done.returncode, done.stdout + done.stderr

    def test_the_pinned_release_passes(self):
        self.assertEqual(self.check(), (0, "rustc 1.2.3\ncargo 1.2.3\ncheck-build-env: ok\n"))
        harmless = {"RUSTFLAGS": "", "CARGO_ENCODED_RUSTFLAGS": "", "RUSTUP_TOOLCHAIN": "1.2.3-aarch64-apple-darwin", "MY_RUSTFLAGS": "-A x"}
        self.assertEqual(self.check(**harmless)[0], 0)

    def test_a_variable_that_changes_the_build_is_refused(self):
        for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS",
                     "RUSTC", "CARGO_BUILD_RUSTC", "CARGO_BUILD_TARGET", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_BOOTSTRAP", "CARGO_UNSTABLE_BUILD_STD",
                     "CARGO_RESOLVER_LOCKFILE_PATH"):
            with self.subTest(name):
                code, text = self.check(**{name: "1"})
                self.assertEqual(code, 1, text)
                self.assertIn(f"check-build-env: {name} is set: ", text)
        self.assertEqual(self.check(RUSTUP_TOOLCHAIN="/some/toolchain")[0], 1)
        # env prints them in an order of its own, so one stands before it.
        others = {f"{letter}_NAME": os.fsdecode(b"caf\xe9") for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
        self.assertEqual(self.check(RUSTFLAGS="-A x", LANG="en_US.UTF-8", **others)[0], 1)
        self.assertIn("\n::error title=build environment::RUSTFLAGS is set: ", self.check(RUSTFLAGS="-A x", GITHUB_ACTIONS="true")[1])

    def test_another_compiler_is_refused(self):
        for other in ({"rustc": "1.2.4"}, {"cargo": "1.2.4"}, {"rustc": "1.2.3-nightly"}, {"rustc": "1.2.3-beta.1"}):
            with self.subTest(other):
                self.tools(**other)
                (tool, release), = other.items()
                code, text = self.check()
                self.assertEqual(code, 1, text)
                self.assertIn(f"check-build-env: {tool} is {release}; expected 1.2.3\n", text)
        os.remove(os.path.join(self.root, "bin/cargo"))
        self.assertEqual(self.check()[0], 1)

    def test_a_wrong_call(self):
        for arguments in (("",), ("1.2.3", "1.2.4")):
            self.assertEqual(self.check(*arguments), (2, "usage: check-build-env.sh RELEASE\n"))


# ---- .github, and what make check copies from it


class Workflows(Case):
    def test_the_last_job_of_ci_needs_every_other(self):
        """The ruleset asks for this check alone, so a job that it does not need could fail unseen."""
        *others, last = jobs(".github/workflows/ci.yml")
        needs = re.search(r"(?m)^    needs: \[(.+)\]$", jobs(".github/workflows/ci.yml")[last])[1].split(", ")
        self.assertEqual((last, needs), ("ci", others))
        rules = json.loads(committed(".github/rulesets/default-branch.json"))["rules"]
        required = [check["context"] for rule in rules if rule["type"] == "required_status_checks"
                    for check in rule["parameters"]["required_status_checks"]]
        self.assertEqual(required, [last])

    def test_every_job_has_a_limit_and_the_checks_end_before_theirs(self):
        for path in (".github/workflows/ci.yml", ".github/workflows/security-audit.yml"):
            for name, job in jobs(path).items():
                self.assertRegex(job, r"(?m)^    timeout-minutes: (\d+|\$\{\{ matrix\.minutes \}\})$", f"{path}: {name}")
        rows, limits = (re.findall(rf"(?m)^ +(?:- )?{key}: (.+)$", jobs(".github/workflows/ci.yml")["mac-test"]) for key in ("row", "minutes"))
        self.assertEqual(len(rows), len(limits))
        self.assertEqual(rows, [*re.search(r"(?m)^TEST_ROWS\s*:= (.+)$", committed("Makefile"))[1].split(), "docs"], "make test's rows")
        job = jobs(".github/workflows/security-audit.yml")["audit"]
        whole, step = (int(re.search(rf"(?m)^{indent}timeout-minutes: (\d+)$", job)[1]) for indent in ("    ", "        "))
        self.assertLess(step, whole)

    def test_every_job_that_builds_checks_the_locks_first(self):
        """Otherwise cargo would resolve anew, and run the build scripts of crates that no check has seen."""
        # These build nothing of the workspace; deny gives cargo-deny --locked. Any other job is held to it, a new one too.
        building = {name: job for name, job in jobs(".github/workflows/ci.yml").items() if name not in ("toolchain", "hygiene", "deny", "npm", "plans", "ci")}
        self.assertLessEqual({"linux", "linux-test", "mac-build", "mac-test", "mac-lint"}, set(building))
        for name, job in building.items():
            step = next(step for step in re.split(r"(?m)^      - ", job)[1:] if re.search(r"(?m)^(?:        )?run: ", step))
            command, words = ("cargo fetch", " --locked") if name == "linux-test" else ("make check-tracked", "")
            self.assertEqual(step, f"name: {command}\n        run: {command}{words}\n", f"{name}: the first step that runs something, and no if:")
            self.assertIn("name: The locks are unchanged\n", job, name)

    def test_the_report_runs_after_an_audit_that_failed(self):
        """The audit fails when it finds something: without always() no issue would ever open."""
        both = jobs(".github/workflows/security-audit.yml")
        report = re.search(r"(?m)^    if: (.+)$", both["report"])[1]
        upload = re.search(r"(?m)^        if: (.+)\n        uses: actions/upload-artifact@", both["audit"])[1]
        for condition in (report, upload):
            self.assertRegex(condition, r"^(?:\$\{\{ )?always\(\) && github\.event_name != 'pull_request'")

    def test_dependabot_looks_at_every_action(self):
        """It finds the workflows by itself, and an action of ours only by its directory."""
        listed = re.findall(r"(?m)^      - (/.*)$", committed(".github/dependabot.yml"))
        ours = [os.path.dirname(path) for path in glob.glob(".github/actions/*/action.yml", root_dir=ROOT, include_hidden=True)]
        self.assertEqual(listed, ["/", *(f"/{path}" for path in sorted(ours))])


# ---- npm installs nothing from a lock that make npm-check did not pass


class NpmJob(Case):
    def setUp(self):
        super().setUp()
        for path in (".github/workflows/ci.yml", "scripts/ci/check-local.sh"):
            self.write(path, committed(path))
        for path, text in {
            "Makefile": "TEST_ROWS := test-workspace\nMSRV_OLD ?= 1.2.3\n", "rust-toolchain.toml": 'channel = "1.2.4"\n',
            "crates/ai-env-cli/Cargo.toml": 'rust-version = "1.2.3"\n', ".github/actions/setup-rust/action.yml": "",
            "Cargo.lock": "", "tools/relay-protogen/Cargo.lock": "", "infra/.nvmrc": "24.0.0\n"}.items():
            self.write(path, text)
        for tool in ("make", "cargo", "cargo-deny", "cargo-machete", "node", "npm", "protoc", "python3", "rustup"):
            self.write(f"bin/{tool}", f'#!/bin/sh\necho "{tool} $*" >> {self.root}/calls\nenv >> {self.root}/seen\n[ "{tool} $*" != "$FAILS" ]\n')
            os.chmod(os.path.join(self.root, "bin", tool), 0o755)

    def check(self, fails: str = "", **environment: str) -> list[str]:
        """The make targets that check-local.sh ran for the npm job while one command failed; what it printed is in self.log."""
        self.write("calls", "")
        done = subprocess.run(
            ["/bin/sh", "scripts/ci/check-local.sh"], cwd=self.root, check=False, timeout=120, capture_output=True, encoding="utf-8",
            env={"PATH": f"{self.root}/bin:/usr/bin:/bin", "FAILS": fails, **environment})
        self.log = done.stdout + done.stderr
        return re.findall(r"(?m)^make (npm-check|infra-install|infra-typecheck|npm-signatures)$", self.read("calls"))

    def test_ci_checks_the_lock_first_and_make_check_does_the_same(self):
        job = jobs(".github/workflows/ci.yml")["npm"]
        self.assertNotRegex(job, r"(?m)^      [ -] (?:if|continue-on-error):", "a step that fails ends the job")
        steps = re.findall(r"(?m)^        run: make (.+)$", job)
        self.assertEqual((steps[0], steps[-1].split()[-1]), ("npm-check", "npm-signatures"))
        self.assertEqual(self.check(), " ".join(steps).split(), self.log)

    def test_every_job_checks_the_lock_before_it_installs_from_it(self):
        made = {name: " ".join(re.findall(r"(?m)^        run: make (.+)$", job)).split() for name, job in jobs(".github/workflows/ci.yml").items()}
        installing = {name: targets for name, targets in made.items() if "infra-install" in targets}
        self.assertEqual(list(installing), ["npm", "plans", "mac-test"])
        for name, targets in installing.items():
            self.assertIn("npm-check", targets[:targets.index("infra-install")], name)

    def test_make_check_installs_nothing_from_a_lock_that_did_not_pass(self):
        for fails, ran in {"make npm-check": ["npm-check"], "python3 -I -c import tomllib": []}.items():
            with self.subTest(fails):
                self.assertEqual(self.check(fails), ran, self.log)
                for target in ("infra-install", "infra-typecheck"):
                    self.assertIn(f"  npm: make {target}: skipped: the lock did not pass the first make npm-check\n", self.log)

    def test_make_check_builds_nothing_from_a_lock_that_did_not_pass(self):
        self.check("make check-tracked")
        self.assertNotRegex(self.read("calls"), r"(?m)^make (build|check-bins|test-workspace|doc-test|check-features|lint|check-msrv)")
        self.assertIn("  mac-build: make build: skipped: make check-tracked did not pass, which checks the locks\n", self.log)

    def test_no_step_of_make_check_takes_a_setting_of_the_shell(self):
        ours = {"TOOLCHAIN": "nightly", "MSRV_OLD": "1.0.0", "TARGET": "a-target", "TLS_ALLOW": ".", "CARGO_DENY": "/a/program",
                "RUSTC": "/a/program", "CARGO_BUILD_RUSTC": "/a/program", "RUSTC_WRAPPER": "/a/program", "RUSTFLAGS": "-A x", "GH_TOKEN": "x",
                "GITHUB_TOKEN": "x", "NPM_TOKEN": "x", "NODE_AUTH_TOKEN": "x", "PULUMI_ACCESS_TOKEN": "x", "CARGO_REGISTRY_TOKEN": "x",
                "ANTHROPIC_API_KEY": "x", "ANTHROPIC_AUTH_TOKEN": "x", "CLAUDE_CODE_OAUTH_TOKEN": "x", "CC": "/a/program", "CFLAGS": "-w",
                "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER": "/usr/bin/true", "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER": "/a/program",
                "CARGO_PROFILE_DEV_OVERFLOW_CHECKS": "false", "CARGO_PROFILE_DEV_DEBUG": "0", "npm_config_dry_run": "true", "NPM_CONFIG_OMIT": "dev",
                "NODE_USE_SYSTEM_CA": "1", "NODE_OPTIONS": "--no-warnings", "NODE_ENV": "production"}
        self.check(**ours)
        seen = {line for line in self.read("seen").splitlines() if line.partition("=")[0] in ours}
        # Empty, the first wins over ~/.cargo/config.toml.
        self.assertEqual(seen, {"RUSTC_WRAPPER=", "CARGO_PROFILE_DEV_DEBUG=line-tables-only"})

    def test_make_takes_the_keys_from_the_gates(self):
        """Before they start: what the recipe says, for the variables that are set now."""
        runners = ["AWS_SECRET_ACCESS_KEY", "PULUMI_CONFIG_PASSPHRASE", "AI_ENV_BRIDGE_AS"]
        every = [*runners, "AWS_SOMETHING_NEW", "AI_ENV_BRIDGE_LAB_NOW"]
        for target, form, keys in (
                ("check", r" -u {}\b.* sh scripts/ci/check-local\.sh", every),
                ("check-contention", r" unset [^;]*\b{}\b[^;]*;", [*every, "PULUMI_ACCESS_TOKEN", "CARGO_REGISTRY_TOKEN"]),
                ("check-fast", r"(?m)^env .*-u {}\b.* check-build-env .*lint$", runners),
                ("check-fast", r" -u {}\b[^;]* \S*/tsc --noEmit;", runners)):
            done = subprocess.run(["make", "-n", target], cwd=ROOT, check=True, capture_output=True, encoding="utf-8",
                                  env={"PATH": os.environ["PATH"], **dict.fromkeys(keys, "x")})
            for key in keys:
                self.assertRegex(done.stdout, form.format(key), target)

    def test_no_recipe_lets_node_read_the_keychain(self):
        done = subprocess.run(["make", "-s", "-f", "Makefile", "-f", "-", "seen"], cwd=ROOT, check=True, capture_output=True, encoding="utf-8",
                              input="seen:\n\t@env\n", env={"PATH": os.environ["PATH"], "NODE_USE_SYSTEM_CA": "1", "SEEN": "1"})
        self.assertEqual(re.findall(r"(?m)^(NODE_\w+|SEEN)=", done.stdout), ["SEEN"])

    def test_a_row_without_a_job_fails(self):
        self.write("Makefile", "TEST_ROWS := test-workspace test-new\nMSRV_OLD ?= 1.2.3\n")
        self.check()
        self.assertRegex(self.log, r"\ncheck: changed since these steps were written:.* TEST_ROWS\(test-new\)")


if __name__ == "__main__":
    unittest.main()

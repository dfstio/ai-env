"""crates.py's unittests: python3 -I -B -m unittest discover -s scripts/ci -p 'test_*.py'. No network: the index is a folder,
and a cargo and a cargo-deny on PATH work on the locks here. Every crate is made up."""
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import unittest.mock
from pathlib import Path

import crates

TODAY, OLD, RECENT, WITHDRAWN = "2026-03-20", {"pubtime": "2026-01-05T00:00:00Z"}, {"pubtime": "2026-03-18T00:00:00Z"}, {"yanked": True}
A, B, REASON = "RUSTSEC-2099-0001", "RUSTSEC-2099-0002", 'a "quoted" $HOME `reason` \\ # too'
APP, FILES = ["app 0.1.0"], ["Cargo.lock", "allowed.toml", "deny.toml", "tools/deny.toml"]
POLICY = "[advisories]\nignore = [\n{}]\n".format
# Both programs. cargo makes the `moves` ("NAME OLD NEW ...", "" when it cannot) of the crates it is given. cargo-deny finds the advisories for the
# lock's crates, whatever the policy ignores, and a fix once cargo has asked the index for a crate; offline, or at call number `stops`, it breaks off.
PROGRAM = f"#!{sys.executable} -IS" + r"""
import json, os, re, sys, tomllib
tool, options, world, calls = os.path.basename(sys.argv[0]), " ".join(sys.argv[1:]), json.load(open("world")), open("calls").read()
print(tool, options, file=open("calls", "a"))
lock = os.path.join(os.path.dirname(re.search(r"--manifest-path (\S+)", options)[1]), "Cargo.lock")
text = open(lock).read()
if tool == "cargo":
    moves = world["moves"].get(" ".join(re.findall(r"(?:#|--precise )(\S+)", options)), "- - -") or sys.exit("error: failed to select a version")
    for name, old, new in re.findall(r"(\S+) (\S+) (\S+)", moves):
        text = text.replace(f'"{name}"\nversion = "{old}"', f'"{name}"\nversion = "{new}"').replace(f"{name} {old}", f"{name} {new}")
    open(os.devnull if "--dry-run" in options else lock, "w").write(text)
    sys.exit()
if os.environ.get("CARGO_NET_OFFLINE") == "true" or calls.count("cargo-deny ") + 1 == world["stops"]: sys.exit("broken off")
packages = tomllib.loads(text)["package"]
graph = lambda p: {"Krate": p, "parents": [graph(q) for q in packages if f"{p['name']} {p['version']}" in q["dependencies"]]}
record = lambda kind, **fields: print(json.dumps({"type": kind, "fields": fields}), file=sys.stderr)
for ident, (code, found, fix) in world["advisories"].items():
    for p in [p for p in packages if f"{p['name']}@{p['version']}" in found]:
        notes = [f"Solution: Upgrade to {fix} (try `cargo update`)"] if fix and re.search("cargo update .*#", calls) else []
        record("diagnostic", code=code, advisory={"id": ident, "title": "made up"}, graphs=[graph(p)], notes=notes)
for message in world["errors"]: record("log", level="ERROR", message=message)
record("summary", advisories={})
"""


def read(*paths):
    return [Path(path).read_text(encoding="utf-8") for path in paths]


def lock(used, path="Cargo.lock", source=crates.CRATES_IO):
    """A lock of the workspace's own crate `app` and of these, each with the crates that use it."""
    package = '[[package]]\nname = "{}"\nversion = "{}"\n{}dependencies = {}\n\n'.format
    Path(path).write_text("".join(package(*crate.split(), f'source = "{source}"\n' if crate in used else "", json.dumps(
        [other for other, users in used.items() if crate in users])) for crate in [*APP, *used]))


class CratesPy(unittest.TestCase):
    def setUp(self):  # every test starts from two locks that pass; a cargo update without a crate moves every one
        self.enterContext(contextlib.chdir(self.enterContext(tempfile.TemporaryDirectory(prefix="crates-py-test."))))
        env = {"PATH": f"{os.getcwd()}/bin:/usr/bin:/bin", "TMPDIR": os.getcwd(), "CARGO_HOME": os.getcwd()}
        for environment in (os.environ, crates.ENVIRONMENT):
            self.enterContext(unittest.mock.patch.dict(environment, env, clear=True))
        self.enterContext(unittest.mock.patch.object(crates.time, "sleep"))
        self.index = {name: {"1.0.0": OLD, "1.0.1": OLD, "1.0.2": RECENT} for name in ("birch", "cedar", "maple", "reed")}
        self.world = {"moves": {"": "maple 1.0.0 1.0.1 birch 1.0.2 1.0.1"}, "advisories": {}, "errors": [], "stops": 0}
        for path, text in (("bin/cargo", PROGRAM), ("bin/cargo-deny", PROGRAM), ("Cargo.toml", '[dependencies]\nmaple = "1"\n'),
                           ("tools/gen/Cargo.toml", ""), *((path, "[advisories]\nignore = []\n") for path in ("deny.toml", "tools/deny.toml"))):
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            Path(path).write_text(text)
            os.chmod(path, 0o755)
        lock({"maple 1.0.0": APP, "birch 1.0.0": APP})
        lock({"reed 1.0.0": APP}, "tools/gen/Cargo.lock")
        crates.save_allowed("allowed.toml", [])

    def advise(self, ident, *found, fix="", code="vulnerability"):
        self.world["advisories"][ident] = [code, found, fix]

    def run_it(self, expected, words, *says, today=TODAY):
        """A command ends with this status and says each of these once. One that does not end well leaves every file as it was."""
        command, *options = words.split() if isinstance(words, str) else words
        Path("world").write_text(json.dumps(self.world))
        Path("calls").write_text("")
        for name, versions in self.index.items():
            os.makedirs(f"index/{name[:2]}/{name[2:4]}", exist_ok=True)
            Path(f"index/{name[:2]}/{name[2:4]}/{name}").write_text("".join(json.dumps({"vers": v, **said}) + "\n" for v, said in versions.items()))
        before = read(*FILES)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = crates.main([command, f"--today={today}", f"--index=file:{os.getcwd()}/index", *options, *["--edit-policies"][command == "check":],
                                "--frozen-pair=tools/deny.toml:tools/gen/Cargo.toml", "allowed.toml", "deny.toml:Cargo.toml"])
        self.assertEqual((code, [text for text in says if out.getvalue().count(text) != 1]), (expected, []), out.getvalue())
        self.assertEqual(read(*FILES) if code else before, before)
        return out.getvalue()

    def checks(self, expected, *says, **today):
        for words in ("check", "check --no-age"):  # make check-crates, make check-deny
            self.run_it(expected, words, *says, **today)

    def allow(self, crate, *says, reason=REASON, kind="vulnerable", **today):
        typed = reason.replace(" ", "\x7f\udcff\n")  # what a paste can bring; TOML and UTF-8 have no place for it
        self.run_it(0, ["allow", f"--{kind}={crate}", f"--reason={typed}"], *says, **today)

    def test_a_fresh_crate_stops_until_that_version_is_allowed(self):
        self.world["moves"]["birch@1.0.0 maple@1.0.0"] = "birch 1.0.0 1.0.2"  # a cargo that knows no age filter
        self.run_it(1, "update", "refused: cargo took versions younger than 7 days (birch 1.0.2): ")
        lock({"birch 1.0.2": APP})
        stop = 'NOT ALLOWED, FRESH: birch 1.0.2, 2 days old: wait until 2026-03-25 00:00 UTC, or run: make allow FRESH=birch@1.0.2 REASON="why"\n'
        self.run_it(1, "check", stop)
        self.run_it(0, "check --no-age", "ok: 2 crates.io crates checked, but not their age, 0 allowed by name\n")
        self.run_it(0, "update", "  kept, already locked although fresh: birch 1.0.2 (until 2026-03-25 00:00 UTC)\n")
        self.allow("birch@1.0.2", kind="fresh")
        self.run_it(0, "check", f"ALLOWED, FRESH: birch 1.0.2, 2 days old, until 2026-03-25. Reason: {REASON}\n")
        self.run_it(0, "check --no-age", f"ALLOWED, FRESH: birch 1.0.2, until 2026-03-25. Reason: {REASON}\n")
        crates.save_allowed("allowed.toml", [crates.Allowed("fresh", "birch", "1.0.2", crates.dt.date(2026, 3, 19), "ended early")])
        self.run_it(1, "check", stop)

    def test_a_vulnerable_crate_stops_until_that_version_is_allowed(self):
        self.advise(A, "maple@1.0.0", "maple@1.0.1")
        self.checks(1, f"NOT ALLOWED, VULNERABLE: maple 1.0.0 ({A}: made up), no fixed version is known: run make update, or: make allow ")
        self.allow("maple@1.0.0", f"deny.toml: ignore added for {A}, used by app, until 2026-04-19\n")
        let = f"ALLOWED, VULNERABLE: maple 1.0.0 ({A}), until 2026-04-19. UPDATE AS SOON AS POSSIBLE: no fixed version is known. Reason: {REASON}\n"
        self.checks(0, let, today="2026-04-19")
        self.checks(1, ": the allowance ended on 2026-04-19: ", today="2026-04-20")
        self.run_it(0, "allow", f"ENDED on 2026-04-19, the checks stop on it while a lock holds it: maple 1.0.0 ({A}). ", today="2026-04-20")
        self.run_it(0, "update", "nothing compatible fixes it. To go on with it: make allow VULNERABLE=maple@1.0.0 ", today="2026-04-20")
        self.checks(1, ": the allowance until 2026-04-19 is more than 30 days ahead: ", today="2026-03-19")
        lock({"maple 1.0.0": APP, "maple 1.0.1": APP})  # the policy's ignore covers both
        self.checks(1, let, "NOT ALLOWED, VULNERABLE: maple 1.0.1 ")

    def test_an_allowance_covers_the_paths_and_the_advisories_it_names(self):
        self.advise(A, "maple@1.0.0")
        crates.save_allowed("allowed.toml", [crates.Allowed("vulnerable", "maple", "1.0.0", crates.dt.date(2026, 4, 1), "why", [A], ["ced*"])])
        lock({"cedar 1.0.0": APP, "maple 1.0.0": ["cedar 1.0.0"]})
        self.allow("maple@1.0.0")  # the file alone holds `via`: a new end does not take it away
        self.checks(0, f"ALLOWED, VULNERABLE: maple 1.0.0 ({A}, only through ced*), until 2026-04-19. ")
        lock({"cedar 1.0.0": APP, "maple 1.0.0": ["cedar 1.0.0", *APP]})
        self.checks(1, "allowed only through ced*, but it also comes through maple 1.0.0 <- app 0.1.0: update that path\n")
        self.advise(B, "maple@1.0.0")
        self.checks(1, f": {B} is not covered by what was allowed ({A}): ")
        self.run_it(0, "update", f"ignore rewritten for {A}, used by app, cedar, until 2026-04-19\n", " fixes it. To go on with it: ")
        self.assertNotIn(B, *read("deny.toml"))

    def test_update_drops_what_nobody_needs(self):
        advisory, crate = f'    {{ id = "{B}", reason = "why" }},\n', '    "birch@1.0.0",\n'  # cargo-deny's ignore of a withdrawn crate
        Path("deny.toml").write_text(POLICY(advisory + crate))
        self.advise(B, "birch@1.0.0", code="unmaintained")
        self.advise(A, "maple@1.0.0", "maple@1.0.1")
        self.allow("maple@1.0.0")
        self.world["moves"]["birch@1.0.0 maple@1.0.0"] = "maple 1.0.0 1.0.1"
        self.run_it(0, "update", f"allowance removed, no longer needed: maple 1.0.0 ({A})\n",
                    f"deny.toml: the ignore for {A} is gone: nothing that is allowed needs it\n",
                    f"still vulnerable: maple 1.0.1 ({A}), no fixed version is known; nothing compatible fixes it. "
                    'To go on with it: make allow VULNERABLE=maple@1.0.1 REASON="why"\n')
        self.assertEqual(read("allowed.toml", "deny.toml"), [crates.HEADER, POLICY(advisory + crate)])
        del self.world["advisories"][B]
        self.run_it(0, "update")
        self.assertEqual(read("deny.toml"), [POLICY(crate)])
        Path("deny.toml").write_text(POLICY(f'    "{B}",\n'))
        self.run_it(1, "update", f"By hand, remove its ignore for {B}, then run this again\n")

    def test_allow_and_update_change_every_file_or_none(self):
        self.advise(A, "maple@1.0.0")
        lock({"maple 1.0.0": APP}, "tools/gen/Cargo.lock")
        Path("tools/deny.toml").write_text(POLICY(f'    "{B}"\n'))  # no comma after it
        os.chmod("deny.toml", 0o444)
        out = self.run_it(1, "allow --vulnerable=maple@1.0.0 --reason=why",
                          f'By hand, write this line at the end of the ignore list of its [advisories], then run this again:\n    {{ id = "{A}", ')
        self.assertRegex(out, r"deny.toml: ignore added .*\n.*: everything is back as it was\n.*: refused: tools/deny.toml is not written as ")
        self.assertEqual(os.stat("deny.toml").st_mode & 0o777, 0o444)
        lock({"cedar 1.0.0": APP}, "tools/gen/Cargo.lock")
        self.allow("maple@1.0.0")
        self.world["moves"]["birch@1.0.0 maple@1.0.0"] = "maple 1.0.0 1.0.1"
        for self.world["stops"] in range(1, 6):
            self.run_it(2, "update", "everything is back as it was\ncrates: cannot check ")

    def test_a_signal_brings_the_files_back(self):
        signals, before, write, mine = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP), read(*FILES), crates.write_text, lambda *_: None
        again = lambda *change: os.kill(os.getpid(), signal.SIGTERM) or write(*change)  # a second one does not stop the way back
        answer, answers, both, index = threading.Event(), [], threading.Barrier(2), crates.Index("", None)
        index._fetch = lambda name: (both.wait(20), name == "birch" or answers.append(answer.wait(20)))  # which does not wait for an answer
        index.crates = unittest.mock.MagicMock(**{"__setitem__.side_effect": lambda *_: os.kill(os.getpid(), number)})
        for number in signals:
            self.addCleanup(signal.signal, number, signal.signal(number, mine))
        for number in signals:
            with unittest.mock.patch.multiple(crates, say=mine, write_text=again), self.assertRaises(SystemExit) as end, crates.together(FILES):
                late = subprocess.Popen(["/bin/sh", "-c", "/bin/sleep 0.3; echo late > Cargo.lock"])
                index.load(["birch", "cedar"])
            late.wait()
            self.assertEqual((end.exception.code, read(*FILES), answers), (128 + number, before, []))
        answer.set()
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # as under nohup
        with crates.together(FILES):
            os.kill(os.getpid(), signal.SIGHUP)
        self.assertEqual([signal.getsignal(number) for number in signals], [mine, mine, signal.SIG_IGN])

    def test_the_ignore_names_the_crates_that_use_what_was_allowed(self):
        wide, narrow = (f'    {{ id = "{A}", allow = {json.dumps(users)}, expiry = "2026-04-19", reason = {json.dumps(reason)} }},\n'
                        for users, reason in ((["app", "cedar"], REASON), (["cedar"], "still")))
        self.advise(A, "maple@1.0.0", "maple@1.0.1")
        self.allow("maple@1.0.0")
        lock({"cedar 1.0.0": APP, "maple 1.0.0": [*APP, "cedar 1.0.0"]})
        self.run_it(0, "update", f"deny.toml: ignore rewritten for {A}, used by app, cedar, until 2026-04-19\n",
                    f"still vulnerable: maple 1.0.0 ({A}), no fixed version is known; nothing compatible fixes it\n")
        self.assertEqual(read("deny.toml"), [POLICY(wide)])
        lock({"cedar 1.0.0": APP, "maple 1.0.0": ["cedar 1.0.0"]})
        self.allow("maple@1.0.0", reason="still")
        self.assertEqual(read("deny.toml"), [POLICY(narrow)])
        for hand in (f'    "{A}",\n', wide.replace("{ id", "{id"), wide.replace("\n", " # {why}\n"), wide.replace("\n", f' {{ id = "{B}" }},\n')):
            Path("deny.toml").write_text(POLICY(hand))
            self.run_it(1, "update", "crates: refused: deny.toml is not written as make allow writes it. By hand, write this line in the place "
                                     f"of its ignore for {A}, then run this again:\n{narrow}")
        Path("deny.toml").write_text(POLICY(narrow))
        self.run_it(0, "update")
        lock({"cedar 1.0.0": APP, "maple 1.0.0": APP, "maple 1.0.1": ["cedar 1.0.0"]})
        self.allow("maple@1.0.1", reason="ends last", today="2026-03-25")
        self.allow("maple@1.0.0")
        self.assertEqual(read("deny.toml"), [POLICY(wide.replace("04-19", "04-24").replace(json.dumps(REASON), '"ends last"'))])

    def test_a_lock_with_a_crate_from_elsewhere_is_refused(self):
        for source in ("sparse+https://index.crates.io/", "git+https://git.example/maple#0123abc", "registry+https://registry.example/index"):
            lock({"maple 1.0.0": APP}, source=source)
            for words in ("check", "check --no-age", "check --report", "update", "allow --fresh=reed@1.0.0 --reason=why"):
                self.run_it(1, words, f"refused: Cargo.lock holds crates that are not from {crates.CRATES_IO}: maple 1.0.0 from {source}\n")

    def test_a_withdrawn_crate_moves_or_is_named(self):
        lock({"maple 1.0.0": APP, "birch 1.0.2": APP, "cedar 1.0.1": APP})
        self.index["birch"]["1.0.2"], self.index["cedar"]["1.0.1"] = RECENT | WITHDRAWN, OLD | WITHDRAWN
        self.run_it(1, "check", *(f"so make check-deny stops on it: {crate}: run make update\n" for crate in ("birch 1.0.2", "cedar 1.0.1")))
        self.world["moves"] = {"birch@1.0.2 cedar@1.0.1 maple@1.0.0": "", "cedar@1.0.1": "cedar 1.0.1 1.0.0", "maple@1.0.0": "maple 1.0.0 1.0.1"}
        stays = "still withdrawn", " birch 1.0.2: no version that is at least 7 days old fits in its place: run cargo update birch@1.0.2, "
        self.run_it(0, "update", "  withdrawn from crates.io: birch 1.0.2, cedar 1.0.1\n",
                    "  used directly: maple 1.0.0 -> 1.0.1\ncrates:   and 1 others: ", *stays)
        self.advise(A, "maple@1.0.0")
        before, every = read(*FILES), "birch@1.0.2 cedar@1.0.0 maple@1.0.1"
        self.world["moves"][every] = "birch 1.0.2 1.0.1 maple 1.0.1 1.0.0"  # only beside a vulnerable version
        self.run_it(0, "update", *stays)
        self.assertEqual(read(*FILES), before)
        self.world["moves"][every] = "birch 1.0.2 1.0.1"
        self.assertNotIn("still withdrawn", self.run_it(0, "update", ": 1 crates updated, "))

    def test_a_fix_comes_early_without_another_fresh_crate(self):
        lock({"maple 1.0.0": APP, "cedar 1.0.0": ["maple 1.0.0"]})
        before, needs = read(*FILES), ' && make allow FRESH=cedar@1.0.2 REASON="needed by maple 1.0.'
        says = f"{A}, but needs other crates younger than 7 days: cedar 1.0.2. To take it anyway:\n  cargo update maple@1.0.0 --precise "
        self.world["moves"] = {f"{fix} maple@1.0.0": f"maple 1.0.0 {fix} cedar 1.0.0 1.0.2" for fix in ("1.0.1", "1.0.2")}
        self.advise(A, "maple@1.0.0", fix=">=1.0.1")
        self.run_it(0, "update", f'not taken: maple 1.0.1 fixes {says}1.0.1{needs}1"\n')
        self.advise(A, "maple@1.0.0", fix=">=1.0.2")
        self.run_it(0, "update", f'not taken: maple 1.0.2 fixes {says}1.0.2 && make allow FRESH=maple@1.0.2 REASON="fixes {A}"{needs}2"\n')
        self.assertEqual(read(*FILES), before)
        self.world["moves"]["cedar@1.0.2"] = "cedar 1.0.2 1.0.1"
        self.run_it(0, "update", f"security fix taken early: maple 1.0.2, 2 days old: fixes {A}\n")
        self.run_it(0, "check", f"ALLOWED, FRESH: maple 1.0.2, 2 days old, until 2026-03-25. Reason: fixes {A}\n")

    def test_an_offline_setting_of_cargo_does_not_count(self):
        crates.ENVIRONMENT["CARGO_NET_OFFLINE"] = "true"
        self.run_it(0, "update")
        subprocess.run(["sh", Path(crates.__file__).with_name("run-deny.sh"), "deny.toml", "Cargo.toml", "check"], check=False, capture_output=True)
        self.assertEqual(read("calls")[0].count("cargo update --config net.offline=false "), 2)

    def test_a_crate_of_the_frozen_lock_alone_is_moved_by_hand(self):
        self.advise(A, "reed@1.0.0", fix=">=1.0.1")
        reed, hand = "reed 1.0.0 (only in tools/gen/Cargo.lock)", "run cargo update --manifest-path tools/gen/Cargo.toml reed@1.0.0"
        fix = f"{hand} --precise 1.0.1, then make relay-proto-check"
        self.checks(1, f"NOT ALLOWED, VULNERABLE: {reed} ({A}: made up), fixed in >=1.0.1: {fix}\n")
        self.allow("reed@1.0.0", f"so make check-deny refuses this allowance: {fix}\n")
        self.checks(0, f" (a compatible fix exists: {fix}). ")
        self.index["reed"]["1.0.0"] = OLD | WITHDRAWN
        self.run_it(0, "check", f"withdrawn from crates.io, so make check-deny stops on it: {reed}: {hand}, then make relay-proto-check\n")
        self.run_it(0, "update", f"vulnerable: {reed} ({A}), fixed in >=1.0.1: {fix}\n", f"still withdrawn from crates.io: {reed}: {hand}, then ")
        crates.save_allowed("allowed.toml", [])
        self.advise(A, "reed@1.0.0")
        self.checks(1, ', no fixed version is known: run make allow VULNERABLE=reed@1.0.0 REASON="why"\n')
        lock({"reed 1.0.0": APP})
        self.checks(1, "VULNERABLE: reed 1.0.0 (", ", no fixed version is known: run make update, or: make allow VULNERABLE=reed@1.0.0 ")

    def test_a_check_that_could_not_look_exits_2(self):
        def cannot(says):
            self.run_it(2, "check", f"crates: cannot {says}")
            self.run_it(0, "check --report", f"crates: cannot {says}", "crates: not checked: this run goes on")
        os.unlink("Cargo.toml")
        self.run_it(2, "update", "crates: cannot [Errno 2] No such file or directory: ")
        del self.index["birch"]["1.0.0"]
        cannot("find the publication date of birch 1.0.0 in ")
        for fault in (OSError("no answer"), crates.http.client.IncompleteRead(b"")):
            with unittest.mock.patch.object(crates.urllib.request, "urlopen", side_effect=fault):
                cannot(f"read birch from file:{os.getcwd()}/index: {fault}\n")
        self.world["errors"] = ["no database"]
        cannot("check Cargo.toml: cargo-deny did not finish: no database")
        self.world["stops"] = 1
        cannot("check Cargo.toml: cargo-deny did not finish: no summary (exit 1)")
        os.unlink("bin/cargo-deny")
        cannot("run cargo-deny: install it with ")

    def test_an_allow_file_in_another_form_exits_2(self):
        entry = '[[vulnerable]]\nadvisories = ["a"]\nvia = ["b"]\ncrate = "maple"\nversion = "1.0.0"\nuntil = "2026-04-01"\nreason = "why"\n'
        Path("allowed.toml").write_text(entry)
        self.run_it(0, "check", "no longer needed, make update removes it: the allowance of maple 1.0.0 (a)\n")
        for old, new in (("vulnerable", "vulnerabel"), (entry, 'vulnerable = ["maple"]'), ('reason = "why"\n', ""), ("via", "vai"), ('"why"', '" "'), ('"1.0.0"', "1"),
                         ('vulnerable]]\nadvisories = ["a"]', "fresh]]"), ('"2026-04-01"', '"soon"'), ('["a"]', "[]"), ('["a"]', "[1]"), ('["b"]', '"b"'), ('["b"]', '["*"]'), (entry, 2 * entry)):
            Path("allowed.toml").write_text(entry.replace(old, new))
            self.run_it(2, "check", "crates: cannot read allowed.toml: ")

    def test_allow_refuses_what_needs_no_allowance(self):
        for words, says in (("--fresh=birch@1.0.0", "birch 1.0.0 is 74 days old: it needs no allowance\n"), ("--fresh=birch", "'birch' is not a crate with its exact version, "),
                            ("--fresh=birch@1.0.1", "birch 1.0.1 is not in Cargo.lock, tools/gen/Cargo.lock\n"), ("--fresh=birch@1.0.0 --vulnerable=birch@1.0.0", "allow a crate as FRESH or as "),
                            ("--vulnerable=birch@1.0.0", "no known vulnerability in birch 1.0.0: it needs no allowance\n"), ("--fresh=birch@1.0.0 --reason=", 'say why: REASON="..."\n')):
            self.run_it(1, f"allow --reason=why {words}", f"crates: refused: {says}")

    def test_the_committed_allow_file_is_as_crates_py_writes_it(self):
        committed = Path(crates.__file__).with_name("allowed-crates.toml")
        crates.save_allowed("allowed.toml", crates.load_allowed(committed))
        self.assertEqual(*read(committed, "allowed.toml"))

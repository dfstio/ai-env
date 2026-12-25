"""npm.py's unittests: python3 -I -B -m unittest discover -s scripts/ci -p 'test_*.py'. No network: a registry on
127.0.0.1 and an npm on PATH that prints the reports of npm 11 and 12, both with made-up packages."""
import http.server
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import threading
import unittest.mock

import npm

TODAY, A, D = "2026-03-20", "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"
OLD, RECENT, LATEST = "2026-01-05T10:00:00.000Z", "2026-03-18T10:00:00.000Z", "2026-03-19T10:00:00.000Z"
# How every npm call ends. The folder counts: npm gives a package without a name its folder's.
FLAGS = "--userconfig=/dev/null --offline=false --include=dev --include=optional --include=peer --legacy-peer-deps=false --ignore-scripts in project"
FAKE_NPM = """#!/bin/sh
[ -z "$npm_config_dry_run$NPM_CONFIG_SAVE_DEV" ] || exit 9  # with these npm does something else than it is told
echo "$* in ${PWD##*/}" >> "$FAKE/calls"
case "$1 $2" in "audit signatures") name=signatures ;; *) name=$1 ;; esac
eval "$(cat "$FAKE/$name.sh" 2>/dev/null)"
cat "$FAKE/$name.out" 2>/dev/null
exit "$(cat "$FAKE/$name.code" 2>/dev/null || echo 0)"
"""


def integrity(name, version):
    return f"sha512-made-up-of-{name}@{version}"


def audited(**found):
    """npm audit --json, with these advisories: package=[ids]. It lists what depends on such a package too."""
    report = {"parent": {"via": list(found), "nodes": ["node_modules/parent"]}} if found else {}
    for name, ids in found.items():
        via = [{"source": number, "title": f"{name}: made up", "url": f"https://made.example/{ghsa}"} for number, ghsa in enumerate(ids)]
        report[name] = {"via": via, "nodes": [f"node_modules/{name}"]}
    return {"auditReportVersion": 2, "vulnerabilities": report}


class Registry(http.server.BaseHTTPRequestHandler):
    log_message = unittest.mock.Mock()

    def do_GET(self):
        self.send_response(self.server.status)
        if self.server.cut:
            self.server.cut -= 1
            self.send_header("Content-Length", "5000")
        self.end_headers()
        self.wfile.write(json.dumps(self.server.docs.get(self.path[1:].replace("%2F", "/"), {})).encode())


class NpmPy(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory(prefix="npm-py-test."))
        self.project, self.allow = os.path.join(self.dir, "project"), os.path.join(self.dir, "allowed.toml")
        self.write("bin/npm", FAKE_NPM)
        os.chmod(os.path.join(self.dir, "bin/npm"), 0o755)
        self.write("calls", "")
        self.server = self.enterContext(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry))
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.server.status, self.server.cut = 200, 0
        self.server.docs, self.registry = {}, f"http://127.0.0.1:{self.server.server_address[1]}"
        env = {"PATH": f"{self.dir}/bin:/usr/bin:/bin", "FAKE": self.dir, "no_proxy": "*", "npm_config_dry_run": "true", "NPM_CONFIG_SAVE_DEV": "1"}
        self.enterContext(unittest.mock.patch.dict(os.environ, env, clear=True))
        self.enterContext(unittest.mock.patch.object(npm.time, "sleep"))
        # Every test starts from a project that passes.
        self.allowed()
        self.publish("@made/cloud", {"1.0.0": OLD, "1.2.0": OLD})
        self.publish("tool", {"1.0.0": OLD, "1.1.0": OLD, "1.2.0": RECENT, "2.0.0": OLD})
        self.lock({"@made/cloud": "1.0.0", "tool": "1.0.0"})
        self.npm_says("audit", audited())
        self.npm_says("signatures", {"invalid": [], "missing": []})

    def write(self, name, value):
        path = pathlib.Path(self.dir, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value) + "\r\n", encoding="utf-8")

    def allowed(self, *fresh, to="allowed.toml"):
        """The allow file holds these fresh packages alone: (package, version, until)."""
        npm.save_allowed(os.path.join(self.dir, to), [npm.Allowed("fresh", p, v, npm.dt.date.fromisoformat(until), "why") for p, v, until in fresh])

    def publish(self, name, versions):
        self.server.docs[name] = {"time": versions, "versions": {v: {"dist": {"integrity": integrity(name, v)}} for v in versions}}

    def lock(self, packages, installed=None, to="project", **tool):
        """package.json (`deep` is an indirect one), the lock, and npm's record of what it installed; `tool` changes that entry."""
        def entries(of):
            return {f"node_modules/{name}": {
                "version": version, "integrity": integrity(name, version),
                "resolved": f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz",
                **(tool if name == "tool" else {})} for name, version in of.items()}
        direct = {name: version for name, version in packages.items() if name != "deep"}
        self.write(f"{to}/package.json", {"dependencies": direct})
        self.write(f"{to}/package-lock.json", {"lockfileVersion": 3, "packages": {"": {"dependencies": direct}, **entries(packages)}})
        self.write(f"{to}/node_modules/.package-lock.json", {"lockfileVersion": 3, "packages": entries(installed or packages)})

    def npm_update_writes(self, packages, meanwhile=(), update="", ci="", audit="", **tool):
        """npm update locks these packages, also in node_modules as npm does, while another window adds a line to `meanwhile`'s files."""
        self.lock(packages, to="new", **tool)
        edits = "".join(f'echo >> "$FAKE/{name}"; ' for name in meanwhile)
        for name, script in (("update", f'cp -R "$FAKE/new/." .; {edits}{update}'), ("ci", ci), ("audit", audit)):
            self.write(f"{name}.sh", script)

    def npm_says(self, command, report, code=0):
        self.write(f"{command}.out", report)
        self.write(f"{command}.code", str(code))

    def calls(self):
        return pathlib.Path(self.dir, "calls").read_text(encoding="utf-8").splitlines()

    def files(self):
        """All that is in the project, npm's record in node_modules too, and the allow file with what lies next to it."""
        paths = [*pathlib.Path(self.dir).glob("*allowed.toml*"), *pathlib.Path(self.project).rglob("*")]
        return {str(path.relative_to(self.dir)): path.read_bytes() for path in paths if path.is_file()}

    def run_it(self, expected, command, *options, today=TODAY):
        with unittest.mock.patch("sys.stdout", io.StringIO()) as out:
            try:
                code = npm.main([command, f"--today={today}", f"--registry={self.registry}", *options, self.allow, self.project])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, out.getvalue())
        return out.getvalue()

    def test_a_project_in_order_passes_and_no_setting_or_script_counts(self):
        self.assertEqual(self.run_it(0, "check"), f"npm: {self.project}/package-lock.json: ok\n")
        self.assertEqual(self.calls(), [f"audit {what} --json --registry={self.registry}/ {FLAGS}" for what in ("--package-lock-only", "signatures")])

    def test_update_keeps_a_held_package_and_names_its_newer_version(self):
        self.assertIn("refused: --hold deep: not a direct dependency in ", self.run_it(1, "update", "--hold", "@made/cloud", "--hold", "deep"))
        self.assertEqual(self.calls(), [])
        before = self.files()
        self.assertIn("npm: updating tool@1.1.0\nnpm: a newer version is out, held: @made/cloud 1.2.0 (package.json keeps 1.0.0)\n"
                      "npm: a new major is out, not taken: tool 2.0.0\n", self.run_it(0, "update", "--hold", "@made/cloud"))
        locking = r"--package-lock-only --no-audit --no-fund --before=2026-03-13T\S+"
        for call, told in zip(self.calls(), (f"install --save-exact {locking} tool@1.1.0", f"update {locking}", "ci --dry-run --no-audit --no-fund")):
            self.assertRegex(call, f"^{told} --registry={self.registry}/ {FLAGS}$")
        self.assertEqual(self.files(), before)  # this npm changed nothing, not even the ends of the lines
        self.assertIn("updating @made/cloud@1.2.0, tool@1.1.0\n", self.run_it(0, "update"))

    def test_a_fresh_package_stops_until_it_is_allowed(self):
        self.lock({"tool": "1.2.0"})
        self.assertIn('STOP: tool 1.2.0 is fresh until 2026-03-25: make npm-allow FRESH=tool@1.2.0 REASON="why"\n', self.run_it(1, "check"))
        reason = 'a "quoted" $HOME `reason` \\ too'
        self.run_it(0, "allow", "--fresh=tool@1.2.0", f"--reason={reason}")
        self.assertIn(f"allowed: tool 1.2.0, fresh until 2026-03-25. Reason: {reason}\n", self.run_it(0, "check"))
        self.assertIn("allowed: tool 1.2.0, ", self.run_it(0, "update"))
        self.assertIn("older than 7 days", self.run_it(1, "allow", "--fresh=tool@1.1.0", "--reason=why"))
        self.assertIn("give a REASON", self.run_it(1, "allow", "--fresh=tool@1.2.0", "--reason= "))
        self.allowed(("tool", "1.2.0", "2026-03-19"))
        self.assertIn("STOP: tool 1.2.0 is fresh", self.run_it(1, "check"))

    def test_a_vulnerable_package_stops_until_it_is_allowed_and_no_allowance_outlives_its_need(self):
        self.npm_says("audit", audited(tool=[A]), code=1)
        stop = f'STOP: tool 1.0.0 is vulnerable ({A}: tool: made up): update it, or make npm-allow VULNERABLE=tool@1.0.0 REASON="why"\n'
        self.assertIn(stop, self.run_it(1, "check"))
        self.assertIn(f"{stop}npm: {self.project}/package-lock.json: 1 finding(s)\n", self.run_it(0, "check", "--report"))
        self.assertIn("reports nothing for tool 1.1.0", self.run_it(1, "allow", "--vulnerable=tool@1.1.0", "--reason=why"))
        self.allowed(("tool", "1.2.0", "2026-03-25"), to="other.toml")
        self.write("audit.sh", 'mv "$FAKE/other.toml" "$FAKE/allowed.toml"')  # another window allows it while npm audit runs
        self.run_it(0, "allow", "--vulnerable=tool@1.0.0", "--reason=not reached")
        self.assertNotIn("no longer needed", self.run_it(0, "check"))  # tool 1.2.0 waits for npm-update
        for today, code, says in (("2026-04-19", 0, f"allowed: tool 1.0.0, vulnerable ({A}) until 2026-04-19. Reason: not reached\n"),
                                  ("2026-04-20", 1, "; its allowance ended on 2026-04-19\n"),
                                  ("2026-03-19", 1, "; its allowance until 2026-04-19 is more than 30 days ahead\n")):
            self.assertIn(says, self.run_it(code, "check", today=today))
        self.assertIn(f"ENDED on 2026-04-19, a check stops while npm audit reports it: tool 1.0.0 ({A})", self.run_it(0, "allow", today="2026-04-20"))
        unneeded = "npm: no longer needed, make npm-update removes it: the allowance of "
        for ids, needed in (([A, D], True), ([D], False)):
            self.npm_says("audit", audited(tool=ids), code=1)
            out = self.run_it(1, "check")
            self.assertIn(f"; its allowance does not name {D}\n", out)
            self.assertEqual(f"{unneeded}tool 1.0.0 ({A})\n" in out, not needed)
        self.assertIn(f"{unneeded}tool 1.2.0 (fresh)\n", self.run_it(1, "check", today="2026-03-26"))
        self.npm_says("audit", audited())
        self.npm_update_writes({"tool": "1.2.0"})
        self.assertIn(f"npm: allowance removed, no longer needed: tool 1.0.0 ({A})\n", self.run_it(0, "update"))
        self.assertEqual([e.key for e in npm.load_allowed(self.allow)], [("fresh", "tool", "1.2.0")])

    def test_update_takes_the_allowed_version_of_a_package_and_none_younger(self):
        self.publish("@made/cloud", {"1.0.0": OLD, "1.2.0": OLD, "1.3.0": RECENT})
        self.allowed(("@made/cloud", "1.3.0", "2026-03-19"))  # it has ended
        for name in ("tool", "deep"):
            self.publish(name, {"1.0.0": OLD, "1.1.0": RECENT, "1.2.0": LATEST})
            self.run_it(0, "allow", f"--fresh={name}@1.1.0", "--reason=why")
        run_npm = npm.run_npm
        def resolving(project, call, registry):
            """npm takes the newest version that is dated before its cutoff; its own exemption is for all versions of a package."""
            if call[0] == "update":
                self.assertEqual(npm.urllib.request.urlopen(f"{registry}/tool").headers["Cache-Control"], "no-store")
                asked, cutoff = npm.Registry(registry, None), next(a[9:] for a in call if a.startswith("--before="))
                asked.load(["@made/cloud", "tool", "deep"])
                self.lock({name: max(v for v, when in doc["time"].items() if when < cutoff or f"--min-release-age-exclude={name}" in call)
                           for name, doc in asked.docs.items()}, to=project)
            return run_npm(project, call, registry)
        with unittest.mock.patch.object(npm, "run_npm", resolving):
            self.run_it(0, "update")
        self.assertEqual({i.package: i.version for i in npm.read_lock(self.project)}, {"@made/cloud": "1.2.0", "tool": "1.1.0", "deep": "1.1.0"})

    def test_an_update_that_does_not_end_well_changes_nothing(self):
        """Nor does it take back what another window changes meanwhile, a line more in these files."""
        moved, every = {"@made/cloud": "1.2.0", "tool": "1.1.0"}, ["project/package.json", "project/package-lock.json", "allowed.toml"]
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        for number in signals:
            self.addCleanup(signal.signal, number, signal.signal(number, lambda *_: None))
        self.publish("deep", {"1.0.0": OLD, "1.1.0": RECENT})
        self.allowed(("deep", "1.0.0", "2026-03-19"))  # no longer needed: the update has to change this file too
        for code, says, change in (
            (2, "npm: cannot npm update: made up\n", {"update": "echo made up >&2; exit 1"}),
            (2, "npm: cannot run npm audit --package-lock-only: made up\n", {"audit": "echo made up >&2; exit 1"}),
            (1, "npm: refused: npm took versions younger than 7 days that are not allowed: deep 1.1.0\n", {"packages": {**moved, "deep": "1.1.0"}}),
            (1, "npm: refused: npm update left out deep@1.1.0, ", {"ci": "echo npm error Missing: deep@1.1.0 from lock file >&2; exit 1"}),
            *((1, "npm: refused: ", change) for change in ({"resolved": "https://other.example/tool.tgz"}, {"name": "other"})),
            *((1, f"npm: refused: {self.dir}/{name} was changed meanwhile: run it again\n", {"meanwhile": [name]}) for name in every),
            *((128 + number, "", {"audit": f"kill -{number} $PPID; sleep 1"}) for number in signals),
        ):
            with self.subTest(change):
                before = self.files()
                self.npm_update_writes(**{"packages": moved, "meanwhile": every, **change})
                self.assertIn(f"npm: everything is back as it was\n{says}", self.run_it(code, "update"))
                self.assertEqual(self.files(), {name: text + b"\n" * (name in change.get("meanwhile", every)) for name, text in before.items()})

    def test_nothing_stops_the_way_back(self):
        self.npm_update_writes({"@made/cloud": "1.2.0", "tool": "1.1.0"})
        self.allowed(("deep", "1.0.0", "2026-03-19"))  # no longer needed: the update has to change this file too
        before = self.files()
        for room in range(8):  # the disk is full after so many new files: npm's two copies, then two for each that changes
            full = [unittest.mock.DEFAULT] * room + [OSError(28, "made up")] * 8
            with self.subTest(room), unittest.mock.patch.object(tempfile, "mkstemp", wraps=tempfile.mkstemp, side_effect=full):
                self.assertIn("npm: everything is back as it was\nnpm: cannot write ", self.run_it(2, "update"))
                self.assertEqual(self.files(), before)
        # A signal comes with each rename in the project, or, too late, with each removal at the end. Below nohup SIGHUP does not count.
        for act, number, handler, code in (("replace", signal.SIGTERM, lambda *_: None, 143), ("replace", signal.SIGHUP, signal.SIG_IGN, 0),
                                           ("unlink", signal.SIGTERM, lambda *_: None, 0)):
            self.addCleanup(signal.signal, number, signal.signal(number, handler))
            real = getattr(os, act)
            signalling = lambda *to, **fd: real(*to, **fd) or to[-1].startswith(self.project) and signal.raise_signal(number)
            with unittest.mock.patch.object(os, act, signalling):
                self.run_it(code, "update")
            self.assertEqual(self.files() == before, code > 0)

    def test_a_signal_does_not_wait_for_a_registry_that_hangs(self):
        asked, released = threading.Event(), threading.Event()
        self.addCleanup(released.set)
        self.server.docs = unittest.mock.Mock(get=lambda *_: asked.set() or released.wait(60) and sys.exit())
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.SIG_DFL))  # as from a terminal, below nohup too
        run = subprocess.Popen([sys.executable, "-I", npm.__file__, "check", f"--registry={self.registry}", self.allow, self.project])
        self.assertTrue(asked.wait(60))
        run.send_signal(signal.SIGINT)
        self.assertEqual(run.wait(30), 130)

    def test_what_was_wrong_before_an_update_does_not_give_it_back(self):
        self.lock({"@made/cloud": "1.0.0", "tool": "1.2.0"})
        self.npm_says("audit", audited(tool=[A]), code=1)
        self.npm_update_writes({"@made/cloud": "1.2.0", "tool": "1.2.0"})
        out = self.run_it(1, "update")
        for says in ("STOP: tool 1.2.0 is fresh until ", "STOP: tool 1.2.0 is vulnerable ", "signatures not checked: node_modules is missing or not"):
            self.assertIn(says, out)
        self.assertEqual([item.version for item in npm.read_lock(self.project)], ["1.2.0", "1.2.0"])
        # npm would refuse the fresh version that package.json names, so it asks another server, and no proxy for that.
        self.assertRegex(self.calls()[1], rf" --noproxy=127\.0\.0\.1,\* --registry=http://127\.0\.0\.1:(?!{self.registry.rsplit(':')[-1]}/)")
        self.write("project/package-lock.json", {})  # when it alone names it, the update would bring it in
        self.assertIn("refused: npm took versions younger than 7 days that are not allowed: tool 1.2.0\n", self.run_it(1, "update"))

    def test_a_package_from_elsewhere_is_refused_before_npm_runs(self):
        self.server.docs["tool"]["versions"]["1.0.0"]["bundleDependencies"] = ["deep"]
        self.assertIn("refused: npm audit does not see the packages that these bring in their own tarballs: tool 1.0.0\n", self.run_it(1, "check"))
        for change, says in (
            ({"resolved": "https://other.example/tool.tgz"}, "comes from https://other.example/tool.tgz, not https://"),
            ({"resolved": "git+https://git.example/tool.git"}, "comes from git+https://git.example/tool.git, not "),
            ({"inBundle": []}, "is marked as bundled in another package"), ({"link": []}, "is a link"),  # npm takes [] for true
            *(({mark: []}, "has an npm-shrinkwrap.json of its own") for mark in ("hasShrinkwrap", "_hasShrinkwrap")),
            ({"integrity": "sha1-made-up"}, "has no sha512 integrity"),
            ({"name": "@made/cloud", "resolved": "https://registry.npmjs.org/@made/cloud/-/cloud-1.0.0.tgz",
              "integrity": integrity("@made/cloud", "1.0.0")}, "holds another package: @made/cloud 1.0.0"),
        ):
            with self.subTest(change):
                self.lock({"tool": "1.0.0"}, **change)
                self.assertIn(f"node_modules/tool {says}", self.run_it(1, "check"))
        self.assertEqual(self.calls(), [])
        self.lock({"tool": "1.1.0"}, integrity=integrity("tool", "1.0.0"))
        self.assertIn("STOP: tool 1.1.0: the lock's integrity is not the registry's\n", self.run_it(1, "check"))
        # npm takes what a package needs, and the commands it brings, from the lock.
        for change in ({"dependencies": {"deep": "1.0.0"}}, {"optionalDependencies": {"deep": "1.0.0"}}, {"peerDependencies": {"deep": "1.0.0"}}, {"bin": {"tsc": "x"}}):
            with self.subTest(change):
                self.lock({"tool": "1.1.0"}, **change)
                self.assertIn("STOP: tool 1.1.0: the lock gives it other dependencies or commands than the registry does\n", self.run_it(1, "check"))
        # The registry has a command as its owner wrote it, the lock as npm tidied it.
        for wrote, tidied in (({"@made/tool": "/x//y"}, {"tool": "x/y"}), ("./x", {"tool": "x"}), ({"tool": ""}, None)):
            self.server.docs["tool"]["versions"]["1.1.0"]["bin"] = wrote
            self.lock({"tool": "1.1.0"}, bin=tidied)
            self.run_it(0, "check")
        self.write("project/npm-shrinkwrap.json", {})
        for command in ("check", "update"):
            self.assertIn("package-lock.json: npm 11 reads the npm-shrinkwrap.json beside it instead\n", self.run_it(1, command))

    def test_a_missing_or_invalid_signature_stops(self):
        self.npm_says("signatures", {"invalid": [{"code": "EINTEGRITYSIGNATURE", "name": "tool", "version": "1.0.0"}],
                                     "missing": [{"name": "@made/cloud", "version": "1.0.0"}]}, code=1)
        for says in ("tool 1.0.0: npm audit signatures: invalid (EINTEGRITYSIGNATURE)", "@made/cloud 1.0.0: npm audit signatures: missing"):
            self.assertIn(f"npm: STOP: {says}\n", self.run_it(1, "check"))
        # Installed from another lock, node_modules says nothing about this one; an optional package may be absent.
        both, cloud = {"@made/cloud": "1.0.0", "tool": "1.0.0"}, {"@made/cloud": "1.0.0"}
        for installed, optional, looked in (({**cloud, "tool": "1.1.0"}, False, False), (cloud, False, False), (cloud, True, True)):
            self.lock(both, installed, optional=optional)
            self.assertEqual("signatures not checked: " in self.run_it(int(looked), "check"), not looked)
        os.remove(f"{self.project}/node_modules/.package-lock.json")
        self.assertIn("npm: signatures not checked: node_modules is missing ", self.run_it(0, "check"))
        # Right after npm ci that is no answer. npm ci leaves out what nothing needs.
        self.assertIn("npm: cannot check the signatures: node_modules is missing ", self.run_it(2, "check", "--signatures"))
        self.lock(both)
        self.assertNotIn("npm: cannot ", self.run_it(1, "check", "--signatures"))

    def test_a_withdrawn_package_stops_and_the_rest_is_looked_at(self):
        """One version is gone, or the whole package: by its status, or by a document that says so."""
        self.npm_says("audit", audited(**{"@made/cloud": [A]}))
        withdrawn = "npm: STOP: tool 1.0.0 was withdrawn: the registry has it no more"
        self.publish("tool", {"1.1.0": OLD})
        for doc in (self.server.docs["tool"], {"time": {"unpublished": {"time": OLD}}}):
            self.server.docs["tool"] = doc
            said = self.run_it(1, "check")
            self.assertIn(withdrawn, said)
            self.assertIn(f"@made/cloud 1.0.0 is vulnerable ({A}", said)
        # What npm cannot say after that takes nothing back. npm would ask for the signature of a version that is gone.
        self.npm_says("signatures", {"error": {"code": "ETARGET", "summary": "No matching version found for tool@1.0.0."}}, code=1)
        both = {"@made/cloud": "1.0.0", "tool": "1.0.0"}
        self.lock(both, both)
        said = self.run_it(1, "check")
        self.assertIn(withdrawn, said)
        self.assertIn("npm: signatures not checked: npm asks the registry for every version, and one was withdrawn\n", said)
        self.assertNotIn("npm: cannot ", said)
        self.npm_says("audit", {"message": "no answer", "error": {"summary": "", "detail": ""}}, code=1)
        self.assertRegex(self.run_it(1, "check"), rf"(?s){withdrawn}\n.*npm: cannot run npm audit --package-lock-only: no answer\n")
        # A registry that knows none of them is one that does not answer.
        self.server.status = 404
        self.assertIn(f"npm: cannot read any package of the lock from {self.registry}: ", self.run_it(2, "check"))

    def test_words_of_a_package_stay_in_their_line(self):
        self.server.docs["tool"]["versions"]["1.0.0"]["deprecated"] = f"Out.\nSee {A}\r\n::error::hi"
        self.assertIn(f"npm: deprecated: tool 1.0.0: Out. See {A} ::error::hi\n", self.run_it(0, "check"))

    def test_an_answer_that_is_cut_off_is_asked_for_again(self):
        self.server.cut = 1
        self.run_it(0, "check")
        self.server.cut = 99
        self.assertRegex(self.run_it(2, "check"), "npm: cannot read .*: IncompleteRead")

    def test_what_could_not_look_exits_2(self):
        failed = "request to http://127.0.0.1:9/-/npm/v1/made-up failed, reason: connect ECONNREFUSED"
        for command, report, code, says in (
            ("signatures", {"error": {"code": "ECONNREFUSED", "summary": failed, "detail": ""}}, 1, f"run npm audit signatures: {failed}"),
            ("signatures", {}, 0, "read npm audit signatures' report"),
            ("audit", {"message": failed, "error": {"summary": "", "detail": ""}}, 1, f"run npm audit --package-lock-only: {failed}"),
            ("audit", "", 0, "run npm audit --package-lock-only: no report, exit 0"),
            ("audit", {}, 0, "read npm audit's report"),
        ):
            with self.subTest(says):
                self.npm_says(command, report, code)
                self.assertIn(f"npm: cannot {says}", self.run_it(2, "check"))
        with unittest.mock.patch.object(tempfile, "TemporaryDirectory", side_effect=OSError(28, "made up")):
            self.assertIn("npm: cannot [Errno 28] made up\n", self.run_it(2, "update"))
        os.environ["PATH"] = self.project
        self.assertIn("npm: cannot run npm audit ", self.run_it(2, "check"))
        self.allowed(("vanished", "1.1.0", TODAY))
        self.assertIn(f"cannot read vanished from {self.registry}: no publication times; {self.allow} allows a fresh ", self.run_it(2, "update"))
        self.registry = "http://127.0.0.1:9"
        self.assertIn("cannot read @made/cloud from http://127.0.0.1:9: ", self.run_it(2, "check"))
        for path in (self.allow, f"{self.project}/package-lock.json"):
            os.remove(path)
            self.assertIn(f"cannot read {path}: ", self.run_it(2, "update"))

    def test_the_committed_allow_file_is_as_npm_py_writes_it(self):
        committed = pathlib.Path(npm.__file__).with_name("allowed-npm.toml")
        npm.save_allowed(self.allow, npm.load_allowed(committed))
        self.assertEqual(committed.read_text(encoding="utf-8"), pathlib.Path(self.allow).read_text(encoding="utf-8"))

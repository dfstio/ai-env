"""Tests of after_deploy.py, with a stand-in for ai-env that answers in its words: no network, no AWS, no Touch ID."""
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import after_deploy  # noqa: E402

# A command answers with the next of its answers in answers.json ([exit code, stdout, stderr]; the last one stays), else with what
# is here. `msg` keeps boxes as the relay does.
AI_ENV = '''#!%s
import json, os, shutil, signal, sys, time
from pathlib import Path
at, args = Path(%r), sys.argv[1:]
with open(at / "calls", "a") as calls:
    print(*args, file=calls)
name = " ".join(a for a in args[:4] if not a.startswith("--")) if args[0] == "msg" else " ".join(args[:2])
answers = json.loads((at / "answers.json").read_text())
if name in answers:
    code, out, err = answers[name].pop(0) if len(answers[name]) > 1 else answers[name][0]
    (at / "answers.json").write_text(json.dumps(answers))
    if out == "slow":
        signal.signal(signal.SIGINT, lambda *_: (time.sleep(1), print("its MicroVM is gone", file=open(at / "calls", "a")), os._exit(3)))
        print("started", file=open(at / "slow", "w"))
        time.sleep(30)
    print(out)
    print(err, file=sys.stderr)
    sys.exit(code)
if args[0] != "msg":
    sys.exit()
box = at / "box.json"
all = json.loads(box.read_text()) if box.exists() else []
me, what, rest = args[2], args[3], args[4:]
def mine(): return [m for m in all if m["to"] == me and m["state"] != "confirmed"]
if what == "send":
    opts = {rest[i]: rest[i + 1] for i in range(0, len(rest) - 1, 2)}
    files = [opts["--file"]] if "--file" in opts else []
    for f in files:
        shutil.copy(f, at / f)
    all.append({"from": me, "to": opts["--to"], "text": rest[-1], "files": files, "state": "stored", "number": len(all) + 7})
    say = {"stored": True, "number": all[-1]["number"], "to": [opts["--to"]]}
elif what == "read":
    for m in all:
        if str(m["number"]) in rest:
            m["state"] = "confirmed"
    say = {"messages": [{"message_from_agent": m["from"], "number": m["number"], "text": m["text"]} for m in mine()[:1]]}
elif what == "get":
    m = next(m for m in mine() if str(m["number"]) == rest[0])
    to = Path(os.environ["HOME"]) / ".ai-env-messages" / me / rest[0]
    to.mkdir(parents=True)
    shutil.copy(at / m["files"][0], to / "1-sample.bin")
    say = {"number": m["number"], "files": [{"file": 1, "name": m["files"][0], "saved_as": str(to / "1-sample.bin")}]}
elif what == "status":
    m = next(m for m in all if str(m["number"]) == rest[0])
    say = {"number": m["number"], "receivers": [{"name": m["to"], "state": m["state"], "since": 1}]}
box.write_text(json.dumps(all))
print(json.dumps(say))
'''
PROXY = "ai-env: proxy i-stand-in: {}; waiting for running, SSM Online, then squid"
GOOD = {"verdict": "pass", "failures": [], "cases": [{"name": "relay-messenger", "verdict": "pass", "reason": ""}]}
NOT_SEEN = "ai-env: messenger tokens: the relay has not seen the token of `lead` (The bastion is there, the relay is not). It is kept here: run ai-env messenger tokens again, which within a day of the signature needs no new one"


def status(**changes: object) -> str:
    return json.dumps({"mac": {}, "switch": {"on": True, "at": 1}, "blocked": [], "relay": {}, "waiting": [], "pauses": [], "status": "ok"} | changes)


class AfterDeploy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.at = Path(folder.name).resolve()
        self.ai_env = self.at / "ai-env"
        self.ai_env.write_text(AI_ENV % (sys.executable, str(self.at)))
        self.ai_env.chmod(0o755)
        self.agents = self.at / "keys/messenger/agents.toml"
        self.env = {"HOME": str(self.at / "home"), "AI_ENV_DIR": str(self.at / "keys"), "TMPDIR": str(self.at / "tmp")}
        (self.at / "tmp").mkdir()

    def answers(self, **changes: list) -> None:
        """Of each command by its name, with _ for a blank."""
        good = {
            "egress reload": [[0, "proxy i-stand-in: unchanged since the last apply", ""]],
            "messenger status": [[0, status(), ""]],
            "proxy start": [[0, "", PROXY.format("pending")]],
            "egress check": [[0, json.dumps(GOOD), ""]],
        }
        (self.at / "answers.json").write_text(json.dumps(good | {name.replace("_", " "): answer for name, answer in changes.items()}))

    def go(self, **changes: list) -> tuple[int, str, list[str]]:
        """Its exit code, what it printed, and the commands that it ran."""
        self.answers(**changes)
        (self.at / "calls").write_text("")
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.env), mock.patch.object(after_deploy, "PAUSE", 0), mock.patch.object(after_deploy, "TOUCH_PAUSE", 0), mock.patch.object(after_deploy, "SAMPLE", 1000), contextlib.redirect_stdout(out):
            tempfile.tempdir = None
            code = after_deploy.main([str(self.ai_env), "dev"])
        tempfile.tempdir = None
        self.assertEqual(list((self.at / "tmp").iterdir()), [], "its folder is gone")
        return code, out.getvalue(), (self.at / "calls").read_text().splitlines()

    def test_all_of_it_and_all_of_it_again(self):
        for _ in range(2):
            code, out, calls = self.go(messenger_status=[[1, status(switch=None), ""]])
            self.assertEqual(code, 0, out)
            self.assertEqual(out.count("   done: "), 6, out)
            self.assertEqual([c for c in calls if not c.startswith("msg ")], [
                "infra status --stack dev --write", "egress reload --if-changed", "messenger status --json", "messenger on",
                "messenger tokens --yes", "proxy start", "egress check --json", "proxy stop",
            ])
            self.assertEqual(out.count("TOUCH ID"), 2, out)
            self.assertTrue(all(c.split()[2] in after_deploy.PAIR for c in calls if c.startswith("msg ")), calls)
            self.assertEqual([m["state"] for m in json.loads((self.at / "box.json").read_text())].count("stored"), 0, "nothing waits")
            self.assertEqual(list((self.at / "home/.ai-env-messages/test-2").iterdir()), [], "what it received is gone")
        self.assertEqual((oct(self.agents.stat().st_mode)[-3:], self.agents.read_text()), ("600", after_deploy.FIRST_AGENTS))
        names = tomllib.loads(after_deploy.FIRST_AGENTS)["agent"]
        self.assertTrue(all(to in names for agent in names.values() for to in agent["to"]))

    def test_what_an_earlier_run_left_in_the_boxes_ends(self):
        self.go()
        left = [{"from": "test-1", "to": "test-2", "text": "old", "files": [], "state": "handed", "number": n} for n in (3, 4)]
        (self.at / "box.json").write_text(json.dumps(left))
        code, out, _ = self.go()
        self.assertEqual(code, 0, out)
        self.assertEqual({m["state"] for m in json.loads((self.at / "box.json").read_text())}, {"confirmed"})

    def test_a_relay_that_needs_its_time_gets_it_without_another_touch(self):
        code, out, calls = self.go(messenger_tokens=[[3, "", "ai-env: cancelled"], [1, "", NOT_SEEN], [1, "", NOT_SEEN], [0, "", ""]])
        self.assertEqual((code, calls.count("messenger tokens --yes"), out.count("TOUCH ID: the agents")), (0, 4, 2), out)
        self.assertIn("The bastion is there, the relay is not", out)
        with mock.patch.object(after_deploy, "START", 0):
            code, out, calls = self.go(messenger_tokens=[[1, "", NOT_SEEN]])
        self.assertEqual((code, out.count("FAILED"), out.count("NOT TRIED")), (1, 1, 2), out)
        self.assertNotIn("proxy start", calls)

    def test_a_stack_without_a_messenger(self):
        refusal = "ai-env: messenger status: this stack has no messenger (state/infra.toml names no messenger_table; after it was deployed: make infra-status WRITE=1)"
        check = GOOD | {"cases": [{"name": "relay-messenger", "verdict": "recorded", "reason": ""}]}
        code, out, calls = self.go(messenger_status=[[1, "", refusal]], egress_check=[[0, json.dumps(check), ""]])
        self.assertEqual(code, 0, out)
        self.assertFalse([c for c in calls if c.startswith(("msg", "messenger tokens", "messenger on"))], calls)
        self.assertFalse(self.agents.exists())
        code, out, _ = self.go(egress_check=[[0, json.dumps(check), ""]])
        self.assertEqual(code, 1, out)
        self.assertIn("does not reach the messenger's port", out)

    def test_each_failure_is_said_and_stops_only_what_needs_it(self):
        refused = GOOD | {"verdict": "fail", "failures": ["imds: HTTP 200"]}
        for changes, failed, not_tried, text in (
            ({"infra_status": [[7, "", "ai-env: the stack outputs cannot be read"]]}, 1, 5, "the stack outputs cannot be read (exit 7)"),
            ({"egress_reload": [[7, "", "ai-env: egress reload: SSM says Failed"]]}, 1, 0, "egress reload: SSM says Failed (exit 7)"),
            ({"messenger_status": [[1, status(switch={"on": False, "at": 5}), ""]]}, 1, 3, "somebody switched it off"),
            ({"messenger_status": [[7, status(switch=None, blocked=None), ""]]}, 1, 3, "its table could not be read"),
            ({"messenger_status": [[5, "", "ai-env: credentials/ops.env stayed sealed"]]}, 1, 3, "credentials/ops.env stayed sealed (exit 5)"),
            ({"messenger_tokens": [[5, "", "ai-env: the screen is locked"]]}, 1, 2, "the screen is locked (exit 5)"),
            ({"messenger_tokens": [[1, "", "ai-env: messenger tokens: the relay refused the token of `lead`"]]}, 1, 2, "the relay refused the token of `lead` (exit 1)"),
            ({"msg_test-1_send": [[1, '{"error": "The messenger is off."}', ""]]}, 1, 0, "test-1, send: The messenger is off. (exit 1)"),
            ({"msg_test-2_read": [[0, '{"messages": []}', ""]]}, 1, 0, "the message to test-2 did not arrive"),
            ({"msg_test-1_status": [[0, '{"receivers": [{"state": "handed"}]}', ""]]}, 1, 0, "test-1 sees `handed`"),
            ({"msg_test-1_status": [[0, '{"receivers": []}', ""]]}, 1, 0, "an answer that this does not understand (IndexError"),
            ({"proxy_start": [[7, "", "ai-env: proxy start: AccessDenied"]]}, 1, 0, "the web proxy did not start: proxy start: AccessDenied (exit 7)"),
            ({"egress_check": [[9, json.dumps(refused), "ai-env: egress check FAILED on microvm-1"]]}, 1, 0, "imds: HTTP 200 (exit 9). If the test itself failed"),
            ({"egress_check": [[3, "", "ai-env: cancelled"]]}, 1, 0, "cancelled (exit 3)"),
        ):
            code, out, calls = self.go(**changes)
            self.assertEqual((code, out.count("FAILED:"), out.count("NOT TRIED")), (1, failed, not_tried), f"{changes}: {out}")
            self.assertIn(text, out)
            self.assertIn("NOT all is done", out)
            self.assertEqual(calls.count("proxy stop"), int("egress check --json" in calls), changes)
            (self.at / "box.json").unlink(missing_ok=True)

    def test_a_file_that_came_changed(self):
        self.answers()
        with mock.patch.object(Path, "read_bytes", lambda path: path.name.encode()):
            code, out, _ = self.go()
        self.assertEqual(code, 1)
        self.assertIn("the file that arrived is not the one that was sent", out)

    def test_the_owners_list_of_agents_is_never_changed(self):
        self.agents.parent.mkdir(parents=True)
        for own in ('[agent.lead]\nto = ["vm-1"]\n', '[agent.test-1]\nto = ["test-2"]\n\n[agent.test-2]\nto = ["lead"]\n'):
            self.agents.write_text(own)
            code, out, calls = self.go()
            self.assertEqual((code, self.agents.read_text()), (1, own), out)
            self.assertIn(after_deploy.PAIR_TABLES, out)
            self.assertIn("egress check --json", calls, "the MicroVM is tried all the same")

    def test_the_proxy_is_as_it_was(self):
        code, out, calls = self.go(proxy_start=[[0, "", PROXY.format("running")]])
        self.assertEqual((code, calls.count("proxy stop")), (0, 0), out)
        code, out, calls = self.go(proxy_start=[[7, "", PROXY.format("pending") + "\nai-env: proxy start: it is not Online"]])
        self.assertEqual((code, calls.count("proxy stop")), (1, 1), out)
        code, out, calls = self.go(proxy_stop=[[9, "", "ai-env: proxy stop: 1 row(s) of state/vms may still run a VM with VPC egress"]])
        self.assertEqual((code, calls.count("proxy stop")), (0, 1), out)
        self.assertIn("The web proxy was off and is now on: proxy stop: 1 row(s)", out)
        self.assertNotIn("--yes", calls[-1])

    def test_ctrl_c_waits_for_what_runs_and_stops_the_proxy(self):
        self.answers(egress_check=[[0, "slow", ""]])
        (self.at / "calls").write_text("")
        p = subprocess.Popen([sys.executable, "-I", str(HERE / "after_deploy.py"), str(self.ai_env), "dev"], env=os.environ | self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        for _ in range(200):
            if (self.at / "slow").exists():
                break
            time.sleep(0.1)
        os.killpg(p.pid, signal.SIGINT)
        _, err = p.communicate(timeout=20)
        self.assertEqual((p.returncode, err), (1, "Stopped. make infra-after does all of it again.\n"))
        self.assertEqual((self.at / "calls").read_text().splitlines()[-2:], ["its MicroVM is gone", "proxy stop"])
        self.assertEqual(list((self.at / "tmp").iterdir()), [])

    def test_ai_env_still_says_what_this_looks_for(self):
        sources = HERE.parent / "crates/ai-env-cli/src/bridge"
        for file, texts in (
            ("messenger/mod.rs", [f"{{what}}: {after_deploy.NO_MESSENGER}"]),
            ("messenger/tokens.rs", [after_deploy.KEPT]),
            ("messenger/status.rs", ['"switch"', '"blocked"', '"on": on']),
            ("egress/cli.rs", [f"proxy {{instance}}: {{now}}{after_deploy.PROXY_FROM}"]),
            ("egress/check.rs", ['"relay-messenger"', '"verdict"', '"failures"', '"cases"']),
        ):
            source = (sources / file).read_text(encoding="utf-8")
            for text in texts:
                self.assertIn(text, source, file)


if __name__ == "__main__":
    unittest.main()

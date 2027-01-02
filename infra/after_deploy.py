#!/usr/bin/env python3
"""What this Mac does after a deploy: its records of the stack, the messenger, and a try of both ways to the relay.

    after_deploy.py AI-ENV STACK      (make infra-after)

AI-ENV does the work; this runs its commands in order and judges their answers. It changes no infrastructure and keeps no
mark of what it did: every run does all of it again. A step that fails says what to do, and the steps that do not need it go
on. The exit code is 0 only when all of them are done. Ctrl-C reaches the running command too; this waits until that has
cleaned up.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGAIN = "make infra-after"
# Two names of their own for the test messages, so that no agent at work gets one.
PAIR = ("test-1", "test-2")
PAIR_TABLES = f"""[agent.{PAIR[0]}]
to = ["{PAIR[1]}"]

[agent.{PAIR[1]}]
to = ["{PAIR[0]}"]
"""
FIRST_AGENTS = f"""# Who may write to whom (README "The messenger: who may write to whom"). After a change: ai-env messenger tokens
[agent.lead]
to = ["vm-1", "vm-2", "vm-3"]
per_hour = 240

[agent.vm-1]
to = ["lead", "vm-2"]

[agent.vm-2]
to = ["lead", "vm-1"]

[agent.vm-3]
to = ["lead"]

# The two that make infra-after writes as.
{PAIR_TABLES}"""
# Seconds: how long a new relay may take to start, and the pauses before something is asked again.
START, PAUSE, TOUCH_PAUSE = 1500, 30, 60
SAMPLE = 20_000_000  # bytes, in the file of the test message
# What ai-env says (test_after_deploy.py looks for each in its source).
NO_MESSENGER = "this stack has no messenger"
KEPT = "It is kept here: run ai-env messenger tokens again"
PROXY_FROM = "; waiting for running"


class Failed(Exception):
    """What did not work, and what to do."""


def say(text: str) -> None:
    print(text, flush=True)


def why(err: str) -> str:
    """The last thing that ai-env said."""
    lines = [line for line in err.splitlines() if line.strip()]
    return lines[-1].strip().removeprefix("ai-env: ") if lines else "it said nothing"


def read_json(text: str) -> dict:
    """The one object that a command printed; empty when it printed none."""
    try:
        doc = json.loads(text)
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


class After:
    def __init__(self, ai_env: str, stack: str, work: Path):
        self.ai_env, self.stack, self.work = ai_env, stack, work
        self.messenger = True
        self.agents = Path(os.environ.get("AI_ENV_DIR") or Path.home() / ".config/ai-env") / "messenger/agents.toml"

    def run(self, *args: str, cwd: Path = ROOT) -> tuple[int, str, str]:
        """An ai-env command, to its end: on Ctrl-C it still has to end its MicroVM, or whatever it began."""
        pressed: list[int] = []
        before = signal.signal(signal.SIGINT, lambda *_: pressed.append(1))
        try:
            done = subprocess.run([self.ai_env, *args], cwd=cwd, capture_output=True, text=True, errors="replace")
        finally:
            signal.signal(signal.SIGINT, before)
        if pressed:
            raise KeyboardInterrupt
        return done.returncode, done.stdout, done.stderr

    def need(self, *args: str) -> str:
        code, out, err = self.run(*args)
        if code:
            raise Failed(f"{why(err)} (exit {code})")
        return out

    def touch(self, reason: str, *args: str) -> tuple[int, str, str]:
        """With a Touch ID. Nobody there (3, as a cancelled dialog) or a locked screen (5): twice more, a minute apart."""
        for more in (2, 1, 0):
            say(f"\a   TOUCH ID: {reason}")
            code, out, err = self.run(*args)
            if code not in (3, 5) or not more:
                break
            say(f"   No Touch ID ({why(err)}). Once more in a minute.")
            time.sleep(TOUCH_PAUSE)
        return code, out, err

    def records(self) -> str:
        self.need("infra", "status", "--stack", self.stack, "--write")
        return "bridge.toml and state/infra.toml are as the stack is"

    def proxy_lists(self) -> str:
        return why(self.need("egress", "reload", "--if-changed"))

    def switch(self) -> str:
        code, out, err = self.run("messenger", "status", "--json")
        if NO_MESSENGER in err:
            self.messenger = False
            return NO_MESSENGER
        doc = read_json(out)
        if not doc:
            raise Failed(f"{why(err)} (exit {code})")
        if doc["blocked"] is None:
            raise Failed("its table could not be read: ai-env messenger status says why")
        if not doc["switch"]:
            self.need("messenger", "on")
        elif not doc["switch"]["on"]:
            raise Failed(f"somebody switched it off, and this does not switch it on again. To do so: ai-env messenger on, then {AGAIN}")
        return "on"

    def tokens(self) -> str:
        if not self.messenger:
            return "none to sign"
        if not self.agents.exists():
            self.agents.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with open(os.open(self.agents, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
                file.write(FIRST_AGENTS)
            say(f"   Wrote a first list of agents, {self.agents}: change it as you like.")
        code, _, err = self.touch("the agents' tokens (no dialog if nothing is to be signed)", "messenger", "tokens", "--yes")
        until = time.monotonic() + START
        if code == 1 and KEPT in err:
            say(f"   Signed. The relay has not taken them yet; a new one needs about 10 minutes. This asks it for {START // 60}, without\n   another Touch ID. Now: {why(err)}")
        while code == 1 and KEPT in err and time.monotonic() < until:
            time.sleep(PAUSE)
            code, _, err = self.run("messenger", "tokens", "--yes")
        if code:
            raise Failed(f"{why(err)} (exit {code})")
        return "the relay answers through the bastion and has them"

    def msg(self, name: str, *args: str) -> dict:
        code, out, err = self.run("msg", "--as", name, *args, cwd=self.work)
        doc = read_json(out)
        if code or not doc or "error" in doc:
            raise Failed(f"{name}, {args[0]}: {doc.get('error') or why(err)} (exit {code})")
        return doc

    def take(self, name: str, text: str) -> str:
        """The number of the message `text` in the box of `name`. What an earlier run left there ends."""
        page = self.msg(name, "read")
        while messages := page["messages"]:
            for message in messages:
                if message.get("text") == text:
                    return str(message["number"])
            page = self.msg(name, "read", *(word for message in messages for word in ("--done", str(message["number"]))))
        raise Failed(f"the message to {name} did not arrive")

    def trip(self) -> str:
        if not self.messenger:
            return "no messenger, no messages"
        one, two = PAIR
        listed = tomllib.loads(self.agents.read_text(encoding="utf-8"))["agent"]
        if any(to not in listed.get(name, {}).get("to", []) for name, to in (PAIR, PAIR[::-1])):
            raise Failed(f"the test writes as two agents that {self.agents} does not have. Add them, then {AGAIN}:\n\n{PAIR_TABLES}")
        sample, text = self.work / "sample.bin", f"A test of {time.time_ns()}, with a file."
        sample.write_bytes(os.urandom(SAMPLE))
        sent = str(self.msg(one, "send", "--to", two, "--file", sample.name, text)["number"])
        number = self.take(two, text)
        saved = Path(self.msg(two, "get", number)["files"][0]["saved_as"])
        whole = saved.read_bytes() == sample.read_bytes()
        if (saved.parent.name, saved.parent.parent.name) == (number, two):
            shutil.rmtree(saved.parent)
        if not whole:
            raise Failed("the file that arrived is not the one that was sent")
        self.msg(two, "send", "--to", one, f"Answer. {text}")
        self.msg(two, "read", "--done", number)
        self.msg(one, "read", "--done", self.take(one, f"Answer. {text}"))
        state = self.msg(one, "status", sent)["receivers"][0]["state"]
        if state != "confirmed":
            raise Failed(f"{two} reported the end of its work, and {one} sees `{state}`")
        return f"a message with a file of {SAMPLE // 1_000_000} MB arrived whole, and the answer came back"

    def micro_vm(self) -> str:
        say("   The web proxy starts, which may take some minutes, then a MicroVM.")
        left, err = "", ""
        try:
            code, _, err = self.run("proxy", "start")
            if code:
                raise Failed(f"the web proxy did not start: {why(err)} (exit {code})")
            code, out, said = self.touch("a test MicroVM", "egress", "check", "--json")
        finally:
            # It names the state that it found. `running` is a proxy that somebody uses: it stays on.
            if any(PROXY_FROM in line and f": running{PROXY_FROM}" not in line for line in err.splitlines()):
                left = self.proxy_off()
        doc = read_json(out)
        if code or doc.get("verdict") != "pass":
            raise Failed(f"{'; '.join(doc.get('failures') or [why(said)])} (exit {code}). If the test itself failed (9), no new chat starts in a MicroVM until one passes.{left}")
        port = [case["verdict"] for case in doc["cases"] if case["name"] == "relay-messenger"]
        if self.messenger and port != ["pass"]:
            raise Failed(f"a MicroVM does not reach the messenger's port at the relay.{left}")
        return f"it reaches the relay{' and the messenger' if self.messenger else ''}, and nothing that it must not.{left}"

    def proxy_off(self) -> str:
        """As it was. Without --yes: a chat that began meanwhile keeps its proxy. Returns what there is to say about it."""
        try:
            self.need("proxy", "stop")
        except Failed as e:
            say(f"   The web proxy was off and is now on: {e}")
            return " The web proxy stays on (above)."
        return ""


# Each step: its name, what it does, and the steps without which it cannot work.
STEPS = (
    ("The records of this Mac", After.records, ()),
    ("The web proxy's lists", After.proxy_lists, (0,)),
    ("The messenger's switch", After.switch, (0,)),
    ("The agents' tokens", After.tokens, (2,)),
    ("A message and its answer", After.trip, (3,)),
    ("A MicroVM", After.micro_vm, (3,)),
)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: after_deploy.py AI-ENV STACK", file=sys.stderr)
        return 2
    done: set[int] = set()
    with tempfile.TemporaryDirectory(prefix="infra-after-") as folder:
        after = After(*argv, Path(folder).resolve())
        for i, (name, do, needs) in enumerate(STEPS):
            say(f"{i + 1}/{len(STEPS)} {name}")
            if not done.issuperset(needs):
                say("   NOT TRIED: a step before it has to work first")
                continue
            try:
                said = do(after)
            except Failed as e:
                say(f"   FAILED: {e}")
            except (OSError, LookupError, TypeError, ValueError) as e:
                say(f"   FAILED: an answer that this does not understand ({type(e).__name__}: {e})")
            else:
                done.add(i)
                say(f"   done: {said}")
    if len(done) < len(STEPS):
        say(f"NOT all is done: see above. After the repair, {AGAIN} does all of it again.")
        return 1
    say("All done.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(f"Stopped. {AGAIN} does all of it again.")

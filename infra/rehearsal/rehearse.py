"""The deploys of ai-env, rehearsed with the real Pulumi and its real providers against a simulated AWS (README.md).

  rehearse.py [way|stopped|new ...]     all three without a word"""

import collections
import contextlib
import hashlib
import json
import os
import pathlib
import pty
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
STACK = "dev"
BEGAN = time.time()


def say(*words):
    print(f"[{int(time.time() - BEGAN):4d} s]", *words, flush=True)


class Wrong(Exception):
    pass


WRONG = []


def check(ok, what, found=""):
    """Goes on after something wrong, so that one run shows all of it; the run ends with 1 then."""
    if ok:
        return say("  ok:", what)
    WRONG.append(what)
    say("  WRONG:", what, found)


def name_of(urn):
    return urn.split("$")[-1].split("::", 2)[-1]


class Stack:
    """One stack at one simulated AWS, with a state and a passphrase of its own."""

    def __init__(self):
        from simulator import Simulator

        self.aws = Simulator()
        self.folder = pathlib.Path(tempfile.mkdtemp(prefix="rehearsal-"))
        home = self.folder / "home"
        home.mkdir()
        (home / "plugins").symlink_to("/opt/pulumi-home/plugins")
        (self.folder / "state").mkdir()
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(self.folder), "TMPDIR": str(self.folder), "PULUMI_HOME": str(home), "PULUMI_SKIP_UPDATE_CHECK": "true", "PULUMI_HIDE_NOTIFICATIONS": "true",
            "PULUMI_BACKEND_URL": f"file://{self.folder}/state", "PULUMI_CONFIG_PASSPHRASE": secrets.token_hex(16),
            # tsc has looked at the types already.
            "PULUMI_NODEJS_TRANSPILE_ONLY": "true",
            "AWS_ACCESS_KEY_ID": secrets.token_hex(10), "AWS_SECRET_ACCESS_KEY": secrets.token_hex(20), "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_ENDPOINT_URL": self.aws.url, "AWS_MAX_ATTEMPTS": "3",
            "HTTP_PROXY": self.aws.url, "HTTPS_PROXY": self.aws.url, "NO_PROXY": "127.0.0.1",
        }
        self.salt = ""

    def program(self, name, settings):
        """A program with its settings: a structure for today's, lines for the older ones; and with the two files that it uploads."""
        root = self.folder / name
        if not root.exists():
            shutil.copytree(HERE / name, root, symlinks=True)
            self.artifacts(root, name)
        infra = root / "infra"
        if name == "today":
            config = json.dumps({"ai-env:settings": settings})
        else:
            (infra / "config").mkdir(exist_ok=True)
            (infra / "config" / f"{STACK}.env").write_text("".join(f"{k}={v}\n" for k, v in settings.items()))
            config = "{}"
        (infra / f"Pulumi.{STACK}.yaml").write_text(f"{self.salt}config: {config}\n")
        if not self.salt:
            self.pulumi(infra, "stack", "init", STACK, "--secrets-provider", "passphrase")
            self.salt = re.search(r"(?m)^encryptionsalt:.*\n", (infra / f"Pulumi.{STACK}.yaml").read_text())[0]
        return infra

    def artifacts(self, root, name):
        # The image of the last deploy is today's: only the binary of the relay is another one.
        build = "live" if name == "live" else "today"
        for folder, file, prefix, suffix, more in (("image", "image.zip", "ai-env/image-", ".zip", {"claudeVersion": "1.0.0", "shimVersion": "1.0.0"}), ("relay", "ai-env-relay", "relay/ai-env-relay-", "", {"version": "0.4.0"})):
            at = root / "target" / folder
            at.mkdir(parents=True)
            data = f"{folder} {build}".encode()
            (at / file).write_bytes(data)
            sha256 = hashlib.sha256(data).hexdigest()
            path = {"zip" if folder == "image" else "binary": f"target/{folder}/{file}"}
            (at / f"{folder}.json").write_text(json.dumps({"sha256": sha256, "key": f"{prefix}{sha256[:16]}{suffix}", **path, **more}))

    def pulumi(self, infra, *words, ok=(0,), **more):
        ran = subprocess.run(["pulumi", *words, "--non-interactive"], cwd=infra, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1500, **more)
        if ran.returncode not in ok:
            self.trouble()
            raise Wrong(f"pulumi {' '.join(words)} ended with {ran.returncode}:\n{errors(ran.stdout)}\n{ran.stderr[-3000:]}")
        return ran

    def trouble(self):
        for line in self.aws.refused[-25:]:
            say("  AWS refused:", line)

    def preview(self, infra):
        """The plan as {step: names}, and what the plan check says of it."""
        plan = self.pulumi(infra, "preview", "--json", "--show-sames", "--show-reads", "--stack", STACK).stdout
        steps = collections.defaultdict(list)
        for step in json.loads(plan)["steps"]:
            steps[step["op"]].append(name_of(step["urn"]) + (changed(step) if step["op"] in ("update", "replace") else ""))
        said = subprocess.run(
            ["node", "/opt/check/scripts/check-plan.js", "--mode", "none", "--account-id", "123456789012", "--egress-config", "egress-config.json", "--image-config", "image-config.json"],
            cwd=infra, env=self.env, input=plan, capture_output=True, text=True, timeout=120,
        )
        text = said.stdout + said.stderr
        return Plan(steps), "" if said.returncode == 0 else text[max(0, text.find("check-plan: the plan does not match")):]

    def up(self, infra):
        """As `make deploy` does it, once there is deploy.py."""
        if not (infra / "deploy.py").exists():
            self.pulumi(infra, "up", "--yes", "--stack", STACK)
            return
        code, shown = self.terminal(infra, "up", answers=[YES])
        if code != 0:
            self.trouble()
            raise Wrong(f"deploy.py up ended with {code}:\n{errors(shown)}\n{shown[-3000:]}")

    def terminal(self, infra, *words, answers=(), stop=None):
        """A command in a terminal, as a person has it: deploy.py for preview and up, else Pulumi. The answers go in when their
        question is there. `stop`: what is done as soon as the simulated AWS holds a call. Returns the exit code and the text."""
        line = ["python3", "-I", "deploy.py"] if words[0] in ("preview", "up") else ["pulumi"]
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(infra)
            os.execvpe(line[0], [*line, *words, "--stack", STACK], {**self.env, "TERM": "xterm"})
        shown, seen, left, until = "", 0, list(answers), time.time() + 600
        while True:
            if time.time() > until:
                os.kill(pid, signal.SIGKILL)
                raise Wrong(f"{' '.join(words)} does not end:\n{plain(shown)[-3000:]}")
            if stop and self.aws.held.is_set():
                self.aws.held.clear()
                stop(self, fd)
                stop = None
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    shown += os.read(fd, 65536).decode(errors="replace")
                except OSError:
                    break
            if left and left[0][0] in plain(shown[seen:]):
                time.sleep(1)
                os.write(fd, left.pop(0)[1].encode())
                seen = len(shown)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        os.close(fd)
        return code, plain(shown)

    def cut_off_at(self, call):
        self.aws.held.clear()
        self.aws.go_on.clear()
        self.aws.hold = call

    def did(self, infra):
        """What the last update did, as Pulumi's history has it: created, updated, replaced, deleted."""
        last = json.loads(self.pulumi(infra, "stack", "history", "--json", "--page-size", "1", "--stack", STACK).stdout)[0]
        check(last["result"] == "succeeded", "the update succeeded")
        return tuple(last["resourceChanges"].get(op, 0) for op in ("create", "update", "replace", "delete"))

    def outputs(self, infra):
        return json.loads(self.pulumi(infra, "stack", "output", "--json", "--stack", STACK).stdout)

    def resources(self, infra):
        """What the state holds, and which operations in it did not end."""
        state = json.loads(self.pulumi(infra, "stack", "export", "--stack", STACK).stdout)["deployment"]
        return {name_of(r["urn"]): r for r in state.get("resources", [])}, [name_of(o["resource"]["urn"]) for o in state.get("pending_operations", [])]

    def client(self, service):
        """AWS as somebody else than Pulumi sees it."""
        import boto3

        return boto3.client(service, region_name="eu-central-1", endpoint_url=self.aws.url, aws_access_key_id="x", aws_secret_access_key="x")

    def bastion(self, infra):
        """What the bastion's own deploy does before ours: its network asks ours for a connection, and a file names it."""
        ec2 = self.client("ec2")
        theirs = ec2.create_vpc(CidrBlock="10.90.0.0/16")["Vpc"]["VpcId"]
        asked = ec2.create_vpc_peering_connection(VpcId=theirs, PeerVpcId=self.outputs(infra)["egressVpcId"])["VpcPeeringConnection"]["VpcPeeringConnectionId"]
        file = self.folder / "bastion.json"
        file.write_text(json.dumps({"peeringConnectionIds": {"ai-env": asked}, "bastionIpv6": "2001:db8:1:2::10", "bastionIpv4": "203.0.113.10"}))
        return {"outputs": str(file), "peer": "ai-env", "user": "tunnel", "port": 8022}


def changed(step):
    """What of a resource changes, each with its old and its new value: as the program gave it, or as AWS did if the program gives the same."""
    old, new = step.get("oldState") or {}, (step.get("newState") or {}).get("inputs") or {}
    given, made = old.get("inputs") or {}, old.get("outputs") or {}
    old = {key: given.get(key) if given.get(key) != new.get(key) else made.get(key) for key in {*given, *made}}
    keys = sorted({re.split(r"[.\[]", key)[0] for key in step.get("detailedDiff") or step.get("diffReasons") or []})
    return "".join(f"\n          {key}: {difference(json.dumps(old.get(key)), json.dumps(new.get(key)))}" for key in keys)


def difference(old, new):
    """Both, from shortly before the first place where they are not the same."""
    at = max(0, len(os.path.commonprefix([old, new])) - 40)
    return " => ".join(("..." if at else "") + text[at : at + 160] + ("..." if text[at + 160 :] else "") for text in (old, new))


def plain(text):
    """As the terminal shows it at the end: without colours, and without what was written over."""
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07", "", text).replace("\r\n", "\n")
    return re.sub(r"(?m)^.*\r", "", re.sub(r".\x08", "", text))


def ctrl_c(stack, terminal):
    """And AWS answers after it."""
    os.write(terminal, b"\x03")
    time.sleep(3)
    stack.aws.go_on.set()


def kill(stack, _):
    """Everything at once, as when the computer stops: nothing is left that could clean up."""
    for process in pathlib.Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(OSError):
            if str(stack.folder).encode() in (process / "environ").read_bytes():
                os.kill(int(process.name), signal.SIGKILL)
    stack.aws.go_on.set()


def errors(text):
    """The errors of a preview as JSON, or the end of a text."""
    try:
        return "\n".join(d["message"].strip() for d in json.loads(text).get("diagnostics", []) if d.get("severity") == "error")[-6000:]
    except ValueError:
        return "\n".join(line[:600] for line in text.splitlines() if "error" in line)


class Plan(dict):
    """{step: names}; `same` and `read` are no changes."""

    def changes(self):
        return {op: sorted(names) for op, names in self.items() if op not in ("same", "read", "create-replacement", "delete-replaced")}

    def counts(self):
        return tuple(len(self.get(op, [])) for op in ("create", "update", "replace", "delete"))


PUBLIC = {"BUDGET_EMAIL": "you@example.com", "RELAY_ENTRANCES": "public"}
SETTINGS = {"budget": {"email": "you@example.com"}}


def deploy(stack, what, program, settings, wants):
    """A preview, the plan check, and the deploy. `wants`: how many are created, updated, replaced and deleted."""
    say(what)
    infra = stack.program(program, settings)
    plan, judged = stack.preview(infra)
    for op, names in plan.changes().items():
        for name in names:
            say(f"    {op} {name}")
    check(plan.counts() == wants, "the preview has {} created, {} updated, {} replaced, {} deleted".format(*wants), plan.counts())
    if program == "today":
        check(not judged, "the plan check takes the plan", judged)
    stack.up(infra)
    did = stack.did(infra)
    check(did == plan.counts(), "the deploy did what the preview said", did)
    check(not stack.resources(infra)[1], "the state holds no operation that did not end")
    return infra


NOTHING = (0, 0, 0, 0)


def today_as_it_is(stack):
    """The live stack: made by the older program, then the network of the private relay. The second has the numbers of the real deploy."""
    deploy(stack, "the stack as it was made", "live", {"BUDGET_EMAIL": "you@example.com"}, (95, 0, 0, 0))
    return deploy(stack, "its last deploy: the network", "network", PUBLIC, (13, 7, 1, 0))


def settled(entrances, bastion):
    """Today's settings with the bastion, and with the messenger, which the old relay cannot have; without entrances the change is finished."""
    return {**SETTINGS, "messenger": entrances != "public", "relay": {**({"entrances": entrances} if entrances else {}), "bastion": bastion}}


def way():
    """The live stack with today's program, forward, back, and to the end."""
    stack = Stack()
    infra = today_as_it_is(stack)
    infra = deploy(stack, "today's program, the same settings", "today", {**SETTINGS, "relay": {"entrances": "public"}}, NOTHING)
    bastion = stack.bastion(infra)
    full = lambda entrances: settled(entrances, bastion)
    forward = (22, 6, 0, 0)
    deploy(stack, "public -> moved", "today", full("moved"), forward)
    deploy(stack, "the same again", "today", full("moved"), NOTHING)
    deploy(stack, "the old relay used again: moved -> both", "today", full("both"), NOTHING)
    deploy(stack, "and the private one: both -> moved", "today", full("moved"), NOTHING)
    say("all of it back: moved -> public, which takes the messenger away")
    infra = stack.program("today", full("public"))
    code, shown = stack.terminal(infra, "up", answers=[YES])
    check(code != 0 and "protected" in shown, "Pulumi refuses to delete what is protected", shown[-1500:])
    for name, held in stack.resources(infra)[0].items():
        if held.get("protect") and name.endswith("::ai-env-messenger"):
            stack.pulumi(infra, "state", "unprotect", held["urn"], "--yes", "--stack", STACK)
    deploy(stack, "then it goes", "today", full("public"), (0, 5, 0, 20))
    deploy(stack, "forward again", "today", full("moved"), (20, 5, 0, 0))
    deploy(stack, "moved -> finished", "today", full(None), (0, 3, 0, 15))
    deploy(stack, "the same again", "today", full(None), NOTHING)
    return stack


# In a terminal, the arrow up goes from "no" to "yes".
YES = ("perform this", "\x1b[A\r")


def stopped():
    """The great step, which does not end by itself: somebody presses Ctrl-C, a right is missing, the computer stops."""
    stack = Stack()
    bastion = stack.bastion(today_as_it_is(stack))
    infra = stack.program("today", settled("moved", bastion))
    server = "aws:ec2/instance:Instance::ai-env-private-relay"

    def left(wants=None):
        counts = stack.preview(infra)[0].counts()
        check(counts == wants if wants else sum(counts) < 28, "a part of it is done: {} to create, {} to update, {} to replace, {} to delete are left".format(*counts))

    say("Ctrl-C while AWS makes the messenger's table")
    stack.cut_off_at("CreateTable")
    code, shown = stack.terminal(infra, "up", answers=[YES], stop=ctrl_c)
    check(code != 0 and "update canceled" in shown, "Pulumi ends what it has begun, and stops", shown[-3000:])
    check(not stack.resources(infra)[1], "the state holds no operation that did not end")
    left()

    say("the same deploy goes on, but a right is missing")
    stack.aws.forbid = "RunInstances"
    code, shown = stack.terminal(infra, "up", answers=[YES])
    check(code != 0 and "UnauthorizedOperation" in shown, "the deploy says what AWS refused", shown[-3000:])
    left((1, 1, 0, 0))

    say("it goes on, and the computer stops while AWS makes the server")
    stack.cut_off_at("RunInstances")
    stack.terminal(infra, "up", answers=[YES], stop=kill)
    check(stack.resources(infra)[1] == [server], "the state says that the server was not finished", stack.resources(infra)[1])
    code, shown = stack.terminal(infra, "up", answers=[YES])
    check(code != 0 and "pulumi cancel" in shown, "the next deploy finds the lock of the last one", shown[-3000:])
    code, shown = stack.terminal(infra, "cancel", "--yes")
    check(code == 0, "pulumi cancel takes it away", shown[-3000:])
    code, shown = stack.terminal(infra, "up", answers=[YES])
    check(code != 0 and "interrupted while creating" in shown and "InvalidIPAddress.InUse" in shown, "the next one warns, and cannot make a second server with the same address", shown[-6000:])
    ec2 = stack.client("ec2")
    made = [i["InstanceId"] for r in ec2.describe_instances(Filters=[{"Name": "private-ip-address", "Values": ["10.42.2.20"]}])["Reservations"] for i in r["Instances"]]
    check(len(made) == 1, "AWS has one such server", made)
    # Pulumi offers to take it into the state (`pulumi refresh`, "import"). Version 3.284.0 forgets it instead (its issue 26414).
    say("somebody ends that server at AWS")
    ec2.terminate_instances(InstanceIds=made)
    left((1, 1, 0, 0))
    code, shown = stack.terminal(infra, "up", answers=[YES])
    check(code == 0 and "interrupted while creating" in shown, "the same deploy ends it, and still warns", shown[-6000:])
    urn = next(r["urn"] for name, r in stack.resources(infra)[0].items() if name == server)
    # The first of the three ways that it offers: "clear".
    code, shown = stack.terminal(infra, "refresh", "--target", urn, answers=[("Options for pending CREATE", "\r"), YES])
    check(code == 0 and not stack.resources(infra)[1], "pulumi refresh of that server ends the warning", shown[-6000:])
    deploy(stack, "the same again", "today", settled("moved", bastion), NOTHING)
    return stack


def new():
    """A stack from nothing. Its network must be there before the bastion's can ask for a connection, and its server is made again then,
    since the first thing it does is to read the bastion's address."""
    stack = Stack()
    infra = deploy(stack, "a new stack", "today", {**SETTINGS, "messenger": True}, (112, 0, 0, 0))
    bastion = stack.bastion(infra)
    deploy(stack, "and its bastion", "today", settled(None, bastion), (3, 2, 2, 0))
    deploy(stack, "the same again", "today", settled(None, bastion), NOTHING)
    return stack


PARTS = {"way": way, "stopped": stopped, "new": new}


def main(words):
    for word in words or PARTS:
        say(f"--- {word}")
        try:
            strays = PARTS[word]().aws.strays
        except Wrong as e:
            check(False, word, e)
        else:
            check(not strays, "nobody asked for another host", strays[:5])
    say(f"{len(WRONG)} wrong: {'; '.join(WRONG)}" if WRONG else "all of it as expected")
    return 1 if WRONG else 0


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    sys.exit(main(sys.argv[1:]))

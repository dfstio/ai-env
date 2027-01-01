#!/usr/bin/python3 -I
# ai-env-relay-aws, root's, every 5 minutes, on a relay with the messenger: what the messenger needs of this server and of
# AWS, and the relay may not do itself. Each run, in this order:
#   1. swap under a key made at this start, and no other swap: the relay's memory holds messages;
#   2. the address ranges of S3 and DynamoDB, the only addresses the relay may connect to (the open guard, NFT below);
#   3. an address of each, since the relay asks no name server;
#   4. the keys of the messenger's role, for one hour.
# Then it writes aws.json, which the relay reads every 5 seconds: no file, no messenger. Without 1 the file goes, and the
# relay may connect nowhere again. A later step that fails leaves what the last run made, whose keys end within the hour.
# One line per run, never a value. Exit 0 ok, 1 a failure, 2 a bad environment. Test knob: AI_ENV_RELAY_ROOT, a prefix of
# every path. Nothing here stops the relay or restarts it.
import datetime
import grp
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

SELF = "ai-env-relay-aws"
# As large as the swapfile of the boot (infra/relay/user-data.sh): the relay's memory limit counts on that much.
SWAP_MIB = 512
SWAP_NAME = "ai-env-swap"
KEYS_S = 3600
RENEW_S = 45 * 60
# No range of AWS's is this wide: a list that says otherwise is not used.
WIDEST = 12
# guard.nft with one rule changed: a new connection goes to port 443 of these ranges, or nowhere. It replaces the guard's
# table whole and at once. A start of the guard loads guard.nft again, which allows no connection, until the next run here.
NFT = """table inet ai_env_relay_guard
delete table inet ai_env_relay_guard
table inet ai_env_relay_guard {
    set aws { type ipv4_addr; flags interval; elements = { %s } }
    chain output {
        type filter hook output priority filter; policy accept;
        meta skuid "ai-env-relay" ip daddr 169.254.0.0/16 counter reject
        meta skuid "ai-env-relay" ip6 daddr fd00:ec2::/32 counter reject
        meta skuid "ai-env-relay" meta nfproto ipv6 tcp flags & (syn | ack) == syn counter reject with tcp reset
        meta skuid "ai-env-relay" tcp dport != 443 tcp flags & (syn | ack) == syn counter reject with tcp reset
        meta skuid "ai-env-relay" tcp flags & (syn | ack) == syn ip daddr != @aws counter reject with tcp reset
        meta skuid "ai-env-relay" meta l4proto != tcp counter reject
    }
}
"""


class Failed(Exception):
    """A step that failed: its text is the run's reason."""


class Run:
    def __init__(self, env):
        root = env.get("AI_ENV_RELAY_ROOT", "")
        self.region, self.role = env.get("REGION", ""), env.get("MESSENGER_ROLE_ARN", "")
        self.etc, self.sys_block, self.proc_swaps = root + "/etc/ai-env-relay", root + "/sys/block", root + "/proc/swaps"
        self.swapfile = root + "/swapfile.crypt"
        self.dir = root + "/run/ai-env-relay-aws"
        self.file = self.dir + "/aws.json"
        self.log = root + "/var/log/ai-env-relay/aws.log"
        self.root = os.geteuid() == 0


def say(run, text):
    text = "%s: %s" % (SELF, text)
    print(text, file=sys.stderr, flush=True)
    try:
        with os.fdopen(os.open(run.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644), "a") as f:
            # 0644 whatever the umask, for the CloudWatch agent (cwagent).
            os.fchmod(f.fileno(), 0o644)
            f.write(text + "\n")
    except OSError:
        pass


def call(what, argv, timeout):
    """The program's stdout. Any failure is `what`'s, with the last line of stderr."""
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Failed("%s: timed out after %d s" % (what, timeout))
    except OSError as e:
        raise Failed("%s: cannot run %s: %s" % (what, argv[0], e.strerror))
    if r.returncode != 0:
        lines = [l.strip() for l in r.stderr.decode("utf-8", "replace").split("\n") if l.strip()]
        raise Failed("%s: %s" % (what, re.sub(r"[^ -~]", "?", (lines or ["exit %d" % r.returncode])[-1])[:200]))
    return r.stdout.decode("utf-8", "replace")


def aws(run, what, service, *args):
    """The JSON answer of one call to AWS. Under the services' names with IPv6: this server has no way to the others."""
    out = call(what, ["aws", service, *args, "--region", run.region, "--endpoint-url", "https://%s.%s.api.aws" % (service, run.region), "--output", "json"], 60)
    try:
        return json.loads(out)
    except ValueError:
        raise Failed("%s: the answer is not JSON" % what)


def stamp(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def drop(path):
    if os.path.lexists(path):
        os.unlink(path)


def write(run, path, text, mode):
    """`text` at `path` through a temporary beside it and one rename. For the relay's group when it may read it."""
    tmp = "%s/.%s.tmp" % (os.path.dirname(path), os.path.basename(path))
    drop(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
        if run.root:
            os.fchown(f.fileno(), 0, grp.getgrnam("ai-env-relay").gr_gid)
        os.fchmod(f.fileno(), mode)
        f.write(text)
    os.replace(tmp, path)


# ---- 1. the swap ----


def swaps(run):
    """The swaps in use, by the kernel's names: (those on dm-crypt, the others)."""
    names = [l.split()[0] for l in read(run.proc_swaps).decode("utf-8", "replace").split("\n")[1:] if l.strip()]
    crypt = [n for n in names if read("%s/%s/dm/uuid" % (run.sys_block, os.path.basename(n))).startswith(b"CRYPT-PLAIN-")]
    return crypt, [n for n in names if n not in crypt]


def attempt(argv):
    """The program's stdout, "" when it failed."""
    try:
        return call("swap", argv, 30)
    except Failed:
        return ""


def undo_swap(run):
    """What a run that was cut off left behind. Swap in use is busy and stays."""
    attempt(["cryptsetup", "close", SWAP_NAME])
    for dev in attempt(["losetup", "--noheadings", "--output", "NAME", "--associated", run.swapfile]).split():
        attempt(["losetup", "--detach", dev])


def make_swap(run):
    """Swap on a file of its own, under a key that the kernel alone holds and forgets when it stops."""
    if not os.path.isfile(run.swapfile) or os.path.getsize(run.swapfile) != SWAP_MIB << 20:
        new = run.swapfile + ".new"
        drop(new)
        call("swap", ["dd", "if=/dev/zero", "of=" + new, "bs=1M", "count=%d" % SWAP_MIB, "oflag=direct", "conv=fsync", "status=none"], 180)
        os.replace(new, run.swapfile)
    undo_swap(run)
    try:
        dev = call("swap", ["losetup", "--find", "--show", "--direct-io=on", run.swapfile], 30).strip()
        # Without direct I/O a page going out needs memory in the page cache first, when there is none.
        if read("%s/%s/loop/dio" % (run.sys_block, os.path.basename(dev))).strip() != b"1":
            raise Failed("swap: %s has no direct I/O" % dev)
        call("swap", ["cryptsetup", "open", "--type", "plain", "--cipher", "aes-xts-plain64", "--key-size", "512",
                      "--key-file", "/dev/urandom", "--keyfile-size", "64", dev, SWAP_NAME], 60)
        call("swap", ["mkswap", "/dev/mapper/" + SWAP_NAME], 60)
        call("swap", ["swapon", "/dev/mapper/" + SWAP_NAME], 60)
    except Failed:
        undo_swap(run)
        raise


def encrypt_swap(run):
    """All swap in use is on dm-crypt, or this fails. The swapfile of the boot goes off only when the other is on (LD-R57)."""
    if not swaps(run)[0]:
        make_swap(run)
    crypt, plain = swaps(run)
    if not crypt:
        raise Failed("swap: the encrypted swap is not in /proc/swaps")
    for name in plain:
        call("swap", ["swapoff", name], 180)
    if swaps(run)[1]:
        raise Failed("swap: %s is still on, without encryption" % swaps(run)[1][0])


# ---- 2. and 3. the addresses ----


def ranges(run):
    """AWS's own lists of the addresses of S3 and DynamoDB in the region."""
    names = {s: "com.amazonaws.%s.%s" % (run.region, s) for s in ("s3", "dynamodb")}
    answer = aws(run, "ranges", "ec2", "describe-prefix-lists", "--filters", "Name=prefix-list-name,Values=" + ",".join(names.values()))
    try:
        lists = {p["PrefixListName"]: [ipaddress.IPv4Network(c) for c in p["Cidrs"]] for p in answer["PrefixLists"]}
        found = {s: lists[n] for s, n in names.items()}
    except (KeyError, TypeError, ValueError):
        raise Failed("ranges: the answer is not two lists of IPv4 networks")
    for nets in found.values():
        if not nets or any(n.prefixlen < WIDEST or not n.is_global for n in nets):
            raise Failed("ranges: a list is empty, or holds a network that is not public or too wide")
    return found


def addresses(run, service, nets):
    """The service's addresses now, by the system's resolver; one outside AWS's ranges is left out."""
    host = "%s.%s.amazonaws.com" % (service, run.region)
    lines = [l.split() for l in call("addresses", ["getent", "ahostsv4", host], 30).split("\n") if l.strip()]
    found = list(dict.fromkeys(l[0] for l in lines))
    inside = [a for a in found if re.fullmatch(r"[0-9.]+", a) and any(ipaddress.IPv4Address(a) in n for n in nets)]
    if not inside:
        raise Failed("addresses: %s has none in AWS's ranges" % host)
    return inside


def open_guard(run, found):
    """The relay's user may connect to port 443 of the ranges. Loaded at every run: a start of the guard closes it."""
    nets = ipaddress.collapse_addresses(n for nets in found.values() for n in nets)
    path = run.etc + "/guard-aws.nft"
    write(run, path, NFT % ", ".join(map(str, nets)), 0o644)
    call("guard", ["nft", "-f", path], 60)


# ---- 4. the keys ----


def keys(run, before):
    """(the keys for aws.json, whether they are new): the last run's while they last longer than RENEW_S."""
    if isinstance(before.get("expires_at"), int) and before["expires_at"] - time.time() >= RENEW_S:
        return {k: before[k] for k in ("access_key_id", "secret_access_key", "session_token", "expires_at")}, False
    answer = aws(run, "keys", "sts", "assume-role", "--role-arn", run.role, "--role-session-name", "relay", "--duration-seconds", str(KEYS_S))
    try:
        c = answer["Credentials"]
        end = datetime.datetime.fromisoformat(c["Expiration"].replace("Z", "+00:00"))
        return {"access_key_id": c["AccessKeyId"], "secret_access_key": c["SecretAccessKey"], "session_token": c["SessionToken"], "expires_at": int(end.timestamp())}, True
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Failed("keys: the answer holds no keys")


def last(run):
    """What the last run wrote ({}: nothing, or nothing whole)."""
    try:
        v = json.loads(read(run.file))
    except ValueError:
        return {}
    return v if isinstance(v, dict) and sorted(v) == ["access_key_id", "dynamodb", "expires_at", "s3", "secret_access_key", "session_token", "v"] else {}


def close(run):
    """The relay loses the keys, then the way to AWS."""
    drop(run.file)
    try:
        call("guard", ["nft", "-f", run.etc + "/guard.nft"], 60)
    except Failed as e:
        return "; " + str(e)
    return ""


def main():
    run = Run(os.environ)
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]+", run.region) or not re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9-]+", run.role):
        print(SELF + ": REGION or MESSENGER_ROLE_ARN missing or malformed", file=sys.stderr, flush=True)
        return 2
    os.umask(0o077)
    try:
        encrypt_swap(run)
    except (Failed, OSError) as e:
        say(run, "FAILED, the messenger is off: %s%s" % (e, close(run)))
        return 1
    try:
        found = ranges(run)
        near = {s: addresses(run, s, nets) for s, nets in found.items()}
        open_guard(run, found)
        got, new = keys(run, last(run))
        if not os.path.isdir(run.dir):
            os.mkdir(run.dir, 0o750)
        if run.root:
            os.chown(run.dir, 0, grp.getgrnam("ai-env-relay").gr_gid)
        os.chmod(run.dir, 0o750)
        write(run, run.file, json.dumps({"v": 1, **got, **near}), 0o640)
    except (Failed, OSError) as e:
        end = last(run).get("expires_at", 0)
        left = "the messenger goes on with the last keys until %s" % stamp(end) if end > time.time() else "the messenger is off"
        say(run, "FAILED, %s: %s" % (left, e))
        return 1
    say(run, "ok swap=encrypted ranges=%d s3=%d dynamodb=%d keys=%s until=%s" % (
        sum(map(len, found.values())), len(near["s3"]), len(near["dynamodb"]), "new" if new else "kept", stamp(got["expires_at"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())

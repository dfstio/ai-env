"""fetch-worker-env's unittests (README.md): python3 -I -B -m unittest discover -s templates/worker/secrets -p
'test_*.py', which `make test-templates` runs. Stdlib only, no network and no AWS: World's clock, owner check, helper
run, HTTPS, journal, exec and streams are replaced here (two tests drive http.client against a server on 127.0.0.1, one
of them over TLS under a CA that openssl makes for it, and a few run a fake aws_signing_helper, a shell script of
builtins). Every planted value, credential and token is made at run time, and the SigV4 vectors' example key from parts,
so no literal here looks like a live secret."""
import base64
import contextlib
import email.utils
import hashlib
import http.client
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

# No __pycache__ beside the fetcher: the template's own test reads every file of it as text.
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
FETCHER = os.path.join(HERE, "fetch-worker-env")


def load():
    loader = importlib.machinery.SourceFileLoader("fetch_worker_env", FETCHER)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


fwe = load()

NOW = 1_800_000_000
DAY = 86400
WORKER = "worker-a"
REGION = "eu-central-1"
ACCOUNT = "123456789012"
ANCHOR = "arn:aws:rolesanywhere:%s:%s:trust-anchor/0199a1b2-0000-7000-8000-0000000012a3" % (REGION, ACCOUNT)
PROFILE = "arn:aws:rolesanywhere:%s:%s:profile/0199a1b2-0000-7000-8000-0000000012b4" % (REGION, ACCOUNT)
ROLE = "arn:aws:iam::%s:role/ai-env-worker-%s" % (ACCOUNT, WORKER)
PARAMETER = "/ai-env/workers/%s/env" % WORKER
OTHER = "/ai-env/workers/worker-b/env"
ALLOW = "EXAMPLE_API_TOKEN,EXAMPLE_DB_URL,EXAMPLE_MODE"
REQUIRE = "EXAMPLE_API_TOKEN,EXAMPLE_DB_URL"

# AWS's SigV4 test suite: each request at 20150830T123600Z in us-east-1 for the service "service", signed with the
# documentation's example key; (name, method, path, query, headers, body, signature).
SUITE_DATE = "20150830T123600Z"
SUITE_HOST = ("Host", "example.amazonaws.com")
SUITE_XDATE = ("X-Amz-Date", SUITE_DATE)
# The SigV4 documentation's example access key id and secret key, public and inert, built from parts so that no
# secret scanner takes them for live ones.
EXAMPLE_ID = "AKID" + "EXAMPLE"
EXAMPLE_SECRET = "/".join(["wJalrXUtnFEMI", "K7MDENG+bPxRfiCYEXAMPLEKEY"])
# The suite's example session token (post-sts-token), public and inert, from parts likewise.
SUITE_SESSION = "".join([
    "AQoD", "YXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8Y",
    "UuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8",
    "YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR",
    "/oLxBA==",
])
SUITE = [
    ("get-vanilla", "GET", "/", "", [SUITE_HOST, SUITE_XDATE], b"", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
    ("get-vanilla-query-order-key-case", "GET", "/", "Param2=value2&Param1=value1", [SUITE_HOST, SUITE_XDATE], b"", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),
    ("get-vanilla-empty-query-key", "GET", "/", "Param1=value1", [SUITE_HOST, SUITE_XDATE], b"", "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"),
    ("get-unreserved", "GET", "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "", [SUITE_HOST, SUITE_XDATE], b"", "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"),
    ("get-utf8", "GET", "/\u1234", "", [SUITE_HOST, SUITE_XDATE], b"", "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"),
    ("get-header-value-trim", "GET", "/", "", [SUITE_HOST, ("My-Header1", " value1"), ("My-Header2", ' "a   b   c"'), SUITE_XDATE], b"", "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"),
    ("post-vanilla", "POST", "/", "", [SUITE_HOST, SUITE_XDATE], b"", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
    ("post-vanilla-query", "POST", "/", "Param1=value1", [SUITE_HOST, SUITE_XDATE], b"", "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"),
    ("post-header-key-sort", "POST", "/", "", [SUITE_HOST, ("My-Header1", "value1"), SUITE_XDATE], b"", "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"),
    ("post-header-value-case", "POST", "/", "", [SUITE_HOST, ("My-Header1", "VALUE1"), SUITE_XDATE], b"", "cdbc9802e29d2942e5e10b5bccfdd67c5f22c7c4e8ae67b53629efa58b974b7d"),
    ("post-x-www-form-urlencoded", "POST", "/", "", [("Content-Type", "application/x-www-form-urlencoded"), SUITE_HOST, SUITE_XDATE], b"Param1=value1", "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
    ("post-x-www-form-urlencoded-parameters", "POST", "/", "", [("Content-Type", "application/x-www-form-urlencoded; charset=utf8"), SUITE_HOST, SUITE_XDATE], b"Param1=value1", "1a72ec8f64bd914b0e42e42607c7fbce7fb2c7465f63e3092b3b0d39fa77a6fe"),
    ("post-sts-header-before", "POST", "/", "", [SUITE_HOST, SUITE_XDATE, ("X-Amz-Security-Token", SUITE_SESSION)], b"", "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"),
]


# ---- fixtures -------------------------------------------------------------------------------------------------------

def der(tag, content):
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    count = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(count)]) + count + content


def cert_pem(cn, not_before, not_after, generalized=False):
    """A certificate's DER shape around `cn` and its dates, signed by nothing: the fetcher reads its dates and CN."""
    def when(unix):
        return der(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(unix)).encode()) if generalized else der(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(unix)).encode())
    name = der(0x30, der(0x31, der(0x30, der(0x06, b"\x55\x04\x03") + der(0x0C, cn.encode()))))
    algorithm = der(0x30, der(0x06, bytes.fromhex("2a8648ce3d040302")))
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")) + der(0x02, b"\x41\x02") + algorithm + name + der(0x30, when(not_before) + when(not_after)) + name + der(0x30, b""))
    d5 = "-" * 5
    return "%sBEGIN CERTIFICATE%s\n%s\n%sEND CERTIFICATE%s\n" % (d5, d5, base64.b64encode(der(0x30, tbs + algorithm + der(0x03, b"\x00\x01"))).decode(), d5, d5)


class Planted:
    """One test's secrets, made at run time: a session's three parts and the parameter's values."""

    def __init__(self):
        self.access_id = "ASIA" + secrets.token_hex(8).upper()
        self.signer = secrets.token_urlsafe(30)
        self.session = secrets.token_urlsafe(96)
        head = base64.urlsafe_b64encode(json.dumps({"alg": "ES256"}).encode()).decode().rstrip("=")
        self.jwt = ".".join([head, secrets.token_urlsafe(48), secrets.token_urlsafe(32)])
        self.db_pass = secrets.token_hex(12)
        self.db = ":".join(["mysql", "//reader", self.db_pass + "@db.example.com", "4000/app?ssl-mode=VERIFY_IDENTITY"])
        self.other = secrets.token_hex(16)

    def pairs(self):
        return [("EXAMPLE_API_TOKEN", self.jwt), ("EXAMPLE_DB_URL", self.db), ("EXAMPLE_MODE", "shared")]

    def value(self):
        return "".join("%s=%s\n" % pair for pair in self.pairs())

    def everything(self):
        """What no output, argv or line may ever hold."""
        return [self.access_id, self.signer, self.session, self.jwt, self.db_pass, self.db, self.other]

    def creds_json(self):
        p = self
        return json.dumps({"Version": 1, "AccessKeyId": p.access_id, "SecretAccessKey": p.signer, "SessionToken": p.session, "Expiration": "2027-01-15T08:15:00Z"}).encode()


def ssm_reply(value, version=7, kind="SecureString", name=PARAMETER):
    doc = {"Parameter": {"ARN": "arn:aws:ssm:%s:%s:parameter%s" % (REGION, ACCOUNT, name), "DataType": "text", "Name": name, "Type": kind, "Value": value, "Version": version}}
    return fwe.Reply(200, {"content-type": "application/x-amz-json-1.1"}, json.dumps(doc).encode())


def aws_error(code, status=400, date=None, message="an error"):
    headers = {"content-type": "application/x-amz-json-1.1"}
    if date is not None:
        headers["date"] = email.utils.formatdate(date, usegmt=True)
    return fwe.Reply(status, headers, json.dumps({"__type": code, "message": message}).encode())


def sts_reply(arn):
    body = "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>%s</Arn><UserId>AROAEXAMPLE:4102</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>" % (arn, ACCOUNT)
    return fwe.Reply(200, {"content-type": "text/xml"}, body.encode())


class FakeWorld(fwe.World):
    """One test's world: a clock that sleeps at once, the owner check passing (or not), a scripted helper and HTTPS,
    a journal of given lines, exec recorded, both streams kept."""

    def __init__(self, planted, replies=(), helper=None, journal=(), environ=None, root=True, euid=0):
        super().__init__()
        self.planted = planted
        self.environ = {"PATH": "/usr/bin:/bin", "INVOCATION_ID": "0199a1b2-0000-7000-8000-0000000012c5"} if environ is None else environ
        self.clock = float(NOW)
        self.slept, self.said, self.printed, self.sent, self.ran, self.execs, self.helper_timeouts = [], [], [], [], [], [], []
        self.said_at_exec = None
        self.helper = helper or (lambda argv: (0, planted.creds_json(), b""))
        self.replies = list(replies)
        self.lines = list(journal)
        self.root, self.uid = root, euid

    def now(self):
        return self.clock

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.clock += seconds

    def euid(self):
        return self.uid

    def root_owned(self, st):
        return self.root

    def run(self, argv, timeout):
        self.ran.append(list(argv))
        self.helper_timeouts.append(timeout)
        return self.helper(argv)

    def https(self, host, headers, body, timeout):
        self.sent.append((host, dict(headers), body, timeout))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if callable(reply):
            reply = reply(self)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def journal(self, unit, since):
        self.journaled = (unit, since)
        return iter(self.lines)

    def execve(self, path, argv, env):
        # The real exec never returns: what is said after it is never said.
        self.execs.append((path, list(argv), dict(env)))
        self.said_at_exec = list(self.said)

    def say(self, line):
        self.said.append(line)

    def out(self, line):
        self.printed.append(line)

    def text(self):
        return "\n".join(self.said + self.printed)


class Rig:
    """A server's files in a temp dir: the config (etc/), the helper (bin/), the certificate and key (opt/)."""

    def __init__(self, test, cert=None, helper_script=None, **conf):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        self.etc, self.bin, self.opt = (os.path.join(self.root, d) for d in ("etc", "bin", "opt"))
        for d in (self.etc, self.bin, self.opt):
            os.mkdir(d)
            os.chmod(d, 0o755)
        self.planted = Planted()
        self.cert = self.write(self.opt, "relay-client.pem", cert or cert_pem(WORKER, NOW - DAY, NOW + 300 * DAY))
        self.key = self.write(self.opt, "relay-client.key", "the fetcher never reads this file\n")
        self.helper = self.write(self.bin, "aws_signing_helper", helper_script or "#!/bin/sh\nexit 3\n", 0o755)
        self.conf = os.path.join(self.etc, WORKER + ".conf")
        self.write_conf(**conf)

    def write(self, folder, name, text, mode=0o644):
        path = os.path.join(folder, name)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def helper_sha256(self):
        with open(self.helper, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def write_conf(self, **over):
        keys = {"REGION": REGION, "TRUST_ANCHOR_ARN": ANCHOR, "PROFILE_ARN": PROFILE, "ROLE_ARN": ROLE, "PARAMETER": PARAMETER,
                "CERT": self.cert, "KEY": self.key, "HELPER": self.helper, "HELPER_SHA256": self.helper_sha256(), "ALLOW": ALLOW, "REQUIRE": REQUIRE}
        keys.update(over)
        lines = ["# a test's config"] + ["%s=%s" % (k, v) for k, v in keys.items() if v is not None]
        self.write(self.etc, WORKER + ".conf", "\n".join(lines) + "\n")

    def world(self, *replies, **kw):
        return FakeWorld(self.planted, replies=replies or (ssm_reply(self.planted.value()),), **kw)

    def main(self, world, *args):
        """main() with --config, both process streams captured as well: (exit, what reached sys.stdout and stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fwe.main(["--config", self.conf, WORKER] + list(args), world)
        return code, out.getvalue() + err.getvalue()


def throwaway_ca(test, folder):
    """A CA made for this test by openssl, and two server certificates under it, one for SSM's host name and one for
    another, all in `folder`: the paths of the CA's certificate ("ca"), the servers' ("ssm", "other") and their key
    ("pkey"). Skips the test without openssl. The extensions are those a strict verifier wants (python 3.13 and later
    verify X.509 strictly)."""
    tool = shutil.which("openssl")
    if not tool:
        test.skipTest("openssl is not on the PATH")
    config = "\n".join([
        "[req]", "distinguished_name = dn", "prompt = no", "[dn]", "CN = fetch-worker-env test",
        "[ca]", "basicConstraints = critical, CA:TRUE", "keyUsage = critical, keyCertSign, cRLSign", "subjectKeyIdentifier = hash",
        "[ssm]", "basicConstraints = critical, CA:FALSE", "keyUsage = critical, digitalSignature", "extendedKeyUsage = serverAuth",
        "subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid", "subjectAltName = DNS:ssm.%s.amazonaws.com" % REGION,
        "[other]", "basicConstraints = critical, CA:FALSE", "keyUsage = critical, digitalSignature", "extendedKeyUsage = serverAuth",
        "subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid", "subjectAltName = DNS:other.example.com", ""])
    paths = {name: os.path.join(folder, name + ".pem") for name in ("ca", "ssm", "other", "ca-pkey", "pkey")}
    paths["config"] = os.path.join(folder, "openssl.cnf")
    with open(paths["config"], "w") as f:
        f.write(config)

    def openssl(*args):
        done = subprocess.run([tool] + list(args), cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        test.assertEqual(done.returncode, 0, "openssl %s: %s" % (args[0], done.stderr))

    for name in ("ca-pkey", "pkey"):
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", paths[name])
    openssl("req", "-new", "-x509", "-sha256", "-days", "2", "-key", paths["ca-pkey"], "-subj", "/CN=fetch-worker-env test CA",
            "-config", paths["config"], "-extensions", "ca", "-out", paths["ca"])
    for serial, name in ((2, "ssm"), (3, "other")):
        request = os.path.join(folder, name + ".csr")
        openssl("req", "-new", "-sha256", "-key", paths["pkey"], "-subj", "/CN=" + name, "-config", paths["config"], "-out", request)
        openssl("x509", "-req", "-sha256", "-days", "2", "-in", request, "-CA", paths["ca"], "-CAkey", paths["ca-pkey"],
                "-set_serial", str(serial), "-extfile", paths["config"], "-extensions", name, "-out", paths[name])
    return paths


class LoopbackServer(http.server.HTTPServer):
    """HTTPServer without the reverse lookup its bind makes of its address (socket.getfqdn), which can take 35 s on a
    Mac."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def serve_ssm(test, planted, tls=None):
    """A server on 127.0.0.1 that answers each POST with `planted`'s parameter, over `tls` (an SSLContext) when given:
    its port and the requests it read, as (method, path, headers in lower case, body)."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            reply = ssm_reply(planted.value()).body
            self.send_response(200)
            self.send_header("Content-Type", "application/x-amz-json-1.1")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = LoopbackServer(("127.0.0.1", 0), Handler)
    if tls:
        # The handshake runs in accept(); one the client refuses ends there, and the server serves on.
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server.server_address[1], seen


def shell_helper(json_bytes=None, code=0, stderr=None, record=None):
    """A fake aws_signing_helper of shell builtins alone (the fetcher gives it an empty environment)."""
    lines = ["#!/bin/sh"]
    if record:
        lines.append("printf '%s\\n' \"$@\" > '" + record + "'")
    if json_bytes:
        lines.append("printf '%s\\n' '" + json_bytes.decode() + "'")
    if stderr:
        lines.append("printf '%s\\n' '" + stderr + "' >&2")
    lines.append("exit %d" % code)
    return "\n".join(lines) + "\n"


# ---- SigV4 ----------------------------------------------------------------------------------------------------------

class SigV4(unittest.TestCase):
    def test_aws_test_suite_requests_sign_to_their_published_signatures(self):
        creds = fwe.Creds(EXAMPLE_ID, EXAMPLE_SECRET, None)
        for name, method, path, query, headers, body, want in SUITE:
            with self.subTest(name):
                header = fwe.authorization(method, path, query, headers, body, "us-east-1", "service", creds, SUITE_DATE)
                self.assertEqual(header.rsplit("Signature=", 1)[1], want)
                self.assertTrue(header.startswith("AWS4-HMAC-SHA256 Credential=" + EXAMPLE_ID + "/20150830/us-east-1/service/aws4_request, SignedHeaders="))

    def test_the_guides_iam_example_matches_its_canonical_hash_signing_key_and_signature(self):
        headers = [("Content-Type", "application/x-www-form-urlencoded; charset=utf-8"), ("Host", "iam.amazonaws.com"), SUITE_XDATE]
        text, signed = fwe.canonical_request("GET", "/", "Action=ListUsers&Version=2010-05-08", headers, b"")
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59")
        self.assertEqual(signed, "content-type;host;x-amz-date")
        self.assertEqual(fwe.signing_key(EXAMPLE_SECRET, "20150830", "us-east-1", "iam").hex(), "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")
        header = fwe.authorization("GET", "/", "Action=ListUsers&Version=2010-05-08", headers, b"", "us-east-1", "iam", fwe.Creds(EXAMPLE_ID, EXAMPLE_SECRET, None), SUITE_DATE)
        self.assertTrue(header.endswith(", Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"))

    def test_the_signing_key_matches_the_guides_derivation_example(self):
        self.assertEqual(fwe.signing_key(EXAMPLE_SECRET, "20120215", "us-east-1", "iam").hex(), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d")


# ---- the config -----------------------------------------------------------------------------------------------------

class Config(unittest.TestCase):
    def refused(self, rig, world=None, *args):
        world = world or rig.world()
        code, streams = rig.main(world, *(args or ("--check",)))
        self.assertEqual(code, 1, world.said)
        self.assertEqual(world.sent, [], "no AWS call after a refused config")
        self.assertEqual(world.ran, [], "no helper after a refused config")
        self.assertEqual(streams, "")
        return world.said[0]

    def test_a_config_root_does_not_own_is_refused_by_the_owner_check(self):
        rig = Rig(self)
        line = self.refused(rig, rig.world(root=False))
        self.assertIn("is owned by uid %d, not root: chown root:root" % os.getuid(), line)

    def test_a_config_its_group_may_write_is_refused(self):
        rig = Rig(self)
        os.chmod(rig.conf, 0o664)
        self.assertIn("writable by its group or others (mode 0664): chmod go-w", self.refused(rig))

    def test_a_config_directory_others_may_write_is_refused(self):
        rig = Rig(self)
        os.chmod(rig.etc, 0o757)
        self.assertIn("the config's directory %s is writable by its group or others" % rig.etc, self.refused(rig))

    def test_a_symlinked_config_is_refused(self):
        rig = Rig(self)
        os.rename(rig.conf, rig.conf + ".real")
        os.symlink(rig.conf + ".real", rig.conf)
        self.assertIn("is a symlink: replace it with the file itself", self.refused(rig))

    def test_a_missing_config_names_where_it_comes_from(self):
        rig = Rig(self)
        os.remove(rig.conf)
        self.assertIn("does not exist: write it (root 0644) from `ai-env worker server-config worker-a`", self.refused(rig))

    def test_an_unknown_key_is_refused_by_its_name(self):
        rig = Rig(self, UNIT="worker-a.service")
        self.assertIn("UNIT is no key of this fetcher's: the config holds REGION, TRUST_ANCHOR_ARN", self.refused(rig))

    def test_a_line_that_is_not_key_value_is_refused_by_its_number(self):
        rig = Rig(self)
        with open(rig.conf, "a") as f:
            f.write("export REGION\n")
        self.assertIn("line 13 is not KEY=VALUE", self.refused(rig))

    def test_a_key_twice_or_one_missing_is_refused(self):
        rig = Rig(self)
        with open(rig.conf, "a") as f:
            f.write("REGION=%s\n" % REGION)
        self.assertIn("REGION again: one line per key", self.refused(rig))
        rig.write_conf(ROLE_ARN=None)
        self.assertIn("lacks ROLE_ARN: copy it from `ai-env worker server-config worker-a`", self.refused(rig))

    def test_bad_arns_are_refused_naming_their_key(self):
        for key, value in (("TRUST_ANCHOR_ARN", ANCHOR.replace("trust-anchor", "profile")),
                           ("TRUST_ANCHOR_ARN", ANCHOR.replace(REGION, "us-east-1")),
                           ("PROFILE_ARN", PROFILE + "0"),
                           ("ROLE_ARN", ROLE.replace(":role/", ":user/")),
                           ("ROLE_ARN", "arn:aws:iam::12345:role/x"),
                           ("PARAMETER", "ai-env/workers/worker-a/env"),
                           ("REGION", "Europe"),
                           ("CERT", "relay-client.pem"),
                           ("KEY", "/opt/../etc/shadow"),
                           ("HELPER_SHA256", "ABC")):
            with self.subTest(key=key, value=value):
                rig = Rig(self, **{key: value})
                line = self.refused(rig)
                self.assertIn(": %s is not " % key, line)
                self.assertNotIn(value, line, "the rule, never the value")

    def test_names_lists_are_checked_and_reserved_names_refused(self):
        for over, needle in (({"ALLOW": "EXAMPLE_DB_URL,EXAMPLE_DB_URL"}, "ALLOW is not a comma list of distinct names"),
                             ({"ALLOW": "example_db_url"}, "ALLOW is not a comma list"),
                             ({"ALLOW": "EXAMPLE_DB_URL,LD_PRELOAD"}, "ALLOW is not free of LD_PRELOAD"),
                             ({"ALLOW": "PATH,EXAMPLE_DB_URL", "REQUIRE": None}, "ALLOW is not free of PATH"),
                             ({"REQUIRE": "EXAMPLE_OTHER"}, "REQUIRE is not within ALLOW (EXAMPLE_OTHER is not in ALLOW)")):
            with self.subTest(over=over):
                self.assertIn(needle, self.refused(Rig(self, **over)))

    def test_require_may_be_absent(self):
        rig = Rig(self, REQUIRE=None)
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 0, world.said)

    def test_no_environment_variable_moves_the_config(self):
        rig = Rig(self)
        world = rig.world(environ={name: rig.conf for name in ("AI_ENV_WORKER_CONF", "FETCH_WORKER_ENV_CONFIG", "CONFIG", "CONF")})
        self.assertEqual(fwe.main(["test-absent-worker", "--check"], world), 1)
        self.assertIn("the config /etc/ai-env/workers/test-absent-worker.conf does not exist", world.said[0])


# ---- the certificate and the helper ---------------------------------------------------------------------------------

class Identity(unittest.TestCase):
    def test_an_expired_or_future_certificate_is_permanent(self):
        for cert, needle in ((cert_pem(WORKER, NOW - 400 * DAY, NOW - DAY), "expired on"),
                             (cert_pem(WORKER, NOW + 2 * DAY, NOW + 400 * DAY, generalized=True), "is not valid before")):
            with self.subTest(needle=needle):
                rig = Rig(self, cert=cert)
                world = rig.world()
                self.assertEqual(rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")[0], 1)
                self.assertIn(needle, world.said[0])
                self.assertIn("ai-env relay allow worker-a ... --tls-key", world.said[0])
                self.assertIn("(permanent: exit in 300 s, so the restarts stay slow)", world.said[0])
                self.assertEqual((world.slept, world.ran, world.execs), ([300], [], []))

    def test_a_certificate_of_another_worker_is_refused(self):
        rig = Rig(self, cert=cert_pem("worker-b", NOW - DAY, NOW + 300 * DAY))
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("is not worker worker-a's (its subject CN is worker-b): the role trusts only CN worker-a", world.said[0])

    def test_a_certificate_within_30_days_of_its_end_warns_and_fetches(self):
        rig = Rig(self, cert=cert_pem(WORKER, NOW - DAY, NOW + 12 * DAY + 60))
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 0)
        self.assertIn("warning: CERT %s ends in 12 day(s)" % rig.cert, world.said[0])
        self.assertTrue(world.printed[0].startswith("fetch-worker-env: fetched"))

    def test_a_file_that_is_no_certificate_is_permanent(self):
        rig = Rig(self, cert="not a certificate\n")
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("holds no certificate this fetcher reads", world.said[0])

    def test_a_helper_whose_hash_differs_never_runs(self):
        rig = Rig(self, HELPER_SHA256="0" * 64)
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("'s SHA-256 is not HELPER_SHA256: reinstall aws_signing_helper", world.said[0])
        self.assertEqual((world.ran, world.sent), ([], []))

    def test_the_helper_is_rehashed_before_each_use(self):
        rig = Rig(self)
        with open(rig.helper, "a") as f:
            f.write("# changed after the config named its hash\n")
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("SHA-256 is not HELPER_SHA256", world.said[0])

    def test_a_helper_root_does_not_own_is_refused(self):
        rig = Rig(self)
        world = rig.world()
        world.root_owned = lambda st: st.st_ino != os.stat(rig.helper).st_ino
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("HELPER %s is owned by uid" % rig.helper, world.said[0])

    def test_the_helper_gets_paths_and_arns_alone_in_its_argv(self):
        rig = Rig(self)
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 0, world.said)
        self.assertEqual(world.ran, [[rig.helper, "credential-process", "--certificate", rig.cert, "--private-key", rig.key,
                                      "--trust-anchor-arn", ANCHOR, "--profile-arn", PROFILE, "--role-arn", ROLE,
                                      "--region", REGION, "--session-duration", "900"]])

    def test_the_real_helper_runs_with_an_empty_environment_and_its_json_parses(self):
        rig = Rig(self)
        record = os.path.join(rig.root, "argv")
        # The helper exits 9 if this process's environment reached it.
        script = shell_helper(rig.planted.creds_json(), record=record).replace("exit 0", 'test -z "$FETCH_WORKER_ENV_MARKER" || exit 9\nexit 0')
        rig.write(rig.bin, "aws_signing_helper", script, 0o755)
        rig.write_conf()
        world = rig.world()
        world.run = fwe.World.run.__get__(world)
        with unittest.mock.patch.dict(os.environ, {"FETCH_WORKER_ENV_MARKER": "set"}):
            self.assertEqual(rig.main(world, "--check")[0], 0, world.said)
        with open(record) as f:
            self.assertEqual(f.read().split("\n")[:3], ["credential-process", "--certificate", rig.cert])
        host, headers, _, _ = world.sent[0]
        self.assertEqual((host, headers["X-Amz-Security-Token"]), ("ssm.eu-central-1.amazonaws.com", rig.planted.session))

    def test_credential_json_without_its_fields_is_permanent(self):
        for out in (b"", b"not json", b"[1]", json.dumps({"Version": 2}).encode(),
                    json.dumps({"Version": True, "AccessKeyId": "ASIA" + "X" * 16, "SecretAccessKey": "s", "SessionToken": "t"}).encode(),
                    json.dumps({"Version": 1, "AccessKeyId": "ASIA" + "X" * 16, "SecretAccessKey": "a b", "SessionToken": "t"}).encode(),
                    json.dumps({"Version": 1, "AccessKeyId": "lower", "SecretAccessKey": "s", "SessionToken": "t"}).encode()):
            with self.subTest(out=out[:20]):
                rig = Rig(self)
                world = rig.world(helper=lambda argv, out=out: (0, out, b""))
                self.assertEqual(rig.main(world, "--check")[0], 1)
                self.assertIn("printed no credential_process JSON", world.said[0])
                self.assertEqual(world.sent, [])

    def test_helper_failures_split_into_transient_and_permanent(self):
        for err, transient, needle in ((b"AccessDeniedException: Unable to assume role", True, "denied the session"),
                                       (b"RequestError: send request failed: dial tcp: lookup host: no such host", True, "cannot reach Roles Anywhere"),
                                       (b"ThrottlingException: Rate exceeded", True, "busy or failing"),
                                       (b"AccessDeniedException: Signature expired", True, "refused the request's time"),
                                       (b"something new", True, "a message this fetcher does not know"),
                                       (b"ValidationException: bad arn", False, "refused the request's ARNs"),
                                       (b"AccessDeniedException: Untrusted signing certificate", False, "does not trust CERT"),
                                       (b"RequestError: send request failed: tls: failed to verify certificate: x509: certificate signed by unknown authority",
                                        False, "cannot verify Roles Anywhere's TLS certificate (aws_signing_helper exit 1): check the server's CA store"),
                                       (b"open /opt/key: permission denied", False, "cannot read CERT or KEY")):
            with self.subTest(err=err):
                rig = Rig(self)
                world = rig.world(helper=lambda argv, err=err: (1, b"", err))
                code, _ = rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")
                self.assertEqual(code, 1)
                self.assertIn(needle, world.said[0])
                self.assertNotIn(err.decode(), world.said[0], "the helper's message is never shown")
                if transient:
                    self.assertGreater(len(world.ran), 1)
                    self.assertNotIn(300, world.slept)
                    self.assertLessEqual(sum(world.slept), 90)
                else:
                    self.assertEqual((len(world.ran), world.slept), (1, [300]))

    def test_a_helper_past_its_timeout_is_transient(self):
        rig = Rig(self)

        def slow(argv):
            raise subprocess.TimeoutExpired(argv, 30)

        world = rig.world(helper=slow)
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("did not answer in time", world.said[0])
        self.assertIn("(transient: ", world.said[0])


# ---- the value ------------------------------------------------------------------------------------------------------

class Value(unittest.TestCase):
    def check(self, value, kind="SecureString", **conf):
        rig = Rig(self, **conf)
        world = rig.world(ssm_reply(value, kind=kind))
        code, streams = rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")
        return code, world, rig

    def refused(self, value, needle, **conf):
        code, world, rig = self.check(value, **conf)
        self.assertEqual(code, 1)
        self.assertEqual(world.execs, [])
        self.assertIn(needle, world.said[0])
        self.assertIn("(permanent: exit in 300 s", world.said[0])
        self.assertEqual(world.slept, [300])
        return world

    def test_a_name_outside_allow_is_refused_by_its_name(self):
        world = self.refused("EXAMPLE_API_TOKEN=a\nEXAMPLE_DB_URL=b\nEXAMPLE_EXTRA=%s\n" % Planted().other, "EXAMPLE_EXTRA is not in ALLOW: add it to ALLOW")
        self.assertEqual(len(world.said), 1)

    def test_a_required_name_absent_is_refused(self):
        self.refused("EXAMPLE_API_TOKEN=a\nEXAMPLE_MODE=b\n", "EXAMPLE_DB_URL required (REQUIRE) and absent")

    def test_a_name_set_twice_is_refused(self):
        self.refused("EXAMPLE_API_TOKEN=a\nEXAMPLE_DB_URL=b\nEXAMPLE_API_TOKEN=c\n", "EXAMPLE_API_TOKEN is set twice")

    def test_each_character_outside_the_charset_is_refused_naming_the_variable_alone(self):
        hidden = Planted().other
        for bad in ("$", '"', "'", "\\", "`", "#", " ", "\t", "\r", "\x01", "\x7f"):
            with self.subTest(bad=repr(bad)):
                world = self.refused("EXAMPLE_API_TOKEN=%s%s\nEXAMPLE_DB_URL=b\n" % (hidden, bad), "EXAMPLE_API_TOKEN's value holds a character outside printable ASCII without")
                self.assertNotIn(hidden, world.text())
        self.refused("EXAMPLE_API_TOKEN=caf\u00e9\nEXAMPLE_DB_URL=b\n", "the value holds a character outside ASCII")

    def test_an_empty_value_a_blank_line_and_a_line_not_name_value_are_refused(self):
        hidden = Planted().other
        self.refused("EXAMPLE_API_TOKEN=\nEXAMPLE_DB_URL=b\n", "EXAMPLE_API_TOKEN's value is empty")
        self.refused("EXAMPLE_API_TOKEN=a\n\nEXAMPLE_DB_URL=b\n", "line 2 is blank")
        world = self.refused("EXAMPLE_API_TOKEN=a\n%s\nEXAMPLE_DB_URL=b\n" % hidden, "line 2 is not NAME=value")
        self.assertNotIn(hidden, world.text())
        world = self.refused("EXAMPLE_API_TOKEN=a\nlower_%s=x\nEXAMPLE_DB_URL=b\n" % hidden, "line 2 is not NAME=value")
        self.assertNotIn(hidden, world.text())
        self.refused("", "the value holds no NAME=value line")

    def test_a_value_over_4096_bytes_is_refused_and_4096_passes(self):
        frame = "EXAMPLE_API_TOKEN=%s\nEXAMPLE_DB_URL=b\n"
        fill = 4096 - len(frame % "")
        code, world, _ = self.check(frame % ("x" * fill))
        self.assertEqual(code, 0, world.said)
        self.refused(frame % ("x" * (fill + 1)), "the value is 4097 bytes, over 4096")

    def test_a_reply_naming_another_parameter_is_refused(self):
        rig = Rig(self)
        world = rig.world(ssm_reply(rig.planted.value(), name=OTHER))
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("the reply names another parameter or no version", world.said[0])

    def test_a_parameter_of_another_type_is_refused(self):
        for kind in ("String", "StringList"):
            with self.subTest(kind=kind):
                code, world, _ = self.check(Planted().value(), kind=kind)
                self.assertEqual(code, 1)
                self.assertIn("/ai-env/workers/worker-a/env is a %s, not a SecureString: delete it, then push it again" % kind, world.said[0])
                self.assertEqual(world.execs, [])

    def test_the_fp_is_the_canonical_texts_with_or_without_its_final_newline(self):
        planted = Planted()
        fp = hashlib.sha256(planted.value().encode()).hexdigest()[:16]
        for value in (planted.value(), planted.value().rstrip("\n")):
            with self.subTest(final_newline=value.endswith("\n")):
                code, world, _ = self.check(value)
                self.assertEqual(code, 0, world.said)
                self.assertEqual(world.said, ["fetch-worker-env: fetched /ai-env/workers/worker-a/env v7 fp %s (3 names)" % fp])


# ---- the modes ------------------------------------------------------------------------------------------------------

class Modes(unittest.TestCase):
    def test_exec_merges_the_names_and_prints_the_line_before_it_execs(self):
        rig = Rig(self)
        world = rig.world()
        code, streams = rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run", "--flag")
        self.assertEqual((code, streams, world.printed, world.slept), (0, "", [], []))
        self.assertEqual(len(world.said), 1)
        self.assertRegex(world.said[0], r"^fetch-worker-env: fetched /ai-env/workers/worker-a/env v7 fp [0-9a-f]{16} \(3 names\)$")
        self.assertEqual(world.said_at_exec, world.said, "the line is said before the exec, which never returns")
        path, argv, env = world.execs[0]
        self.assertEqual((path, argv), ("/opt/ai-env/worker-a/worker", ["/opt/ai-env/worker-a/worker", "run", "--flag"]))
        self.assertEqual(env, dict(world.environ, **dict(rig.planted.pairs())))

    def test_exec_starts_the_worker_as_systemd_would_sigpipe_ignored_sigxfsz_default(self):
        seen = []

        class Stream(io.StringIO):
            def flush(self):
                seen.append("flush")

        def execve(path, argv, env):
            seen.append((path, argv, env, signal.getsignal(signal.SIGPIPE), signal.getsignal(signal.SIGXFSZ)))

        # As python starts (and systemd's IgnoreSIGPIPE=yes before it): both ignored. Restored after the test.
        for number in (signal.SIGPIPE, signal.SIGXFSZ):
            self.addCleanup(signal.signal, number, signal.getsignal(number))
            signal.signal(number, signal.SIG_IGN)
        argv = ["/opt/ai-env/worker-a/worker", "run"]
        with unittest.mock.patch.object(fwe.os, "execve", execve), unittest.mock.patch.object(fwe.sys, "stdout", Stream()), unittest.mock.patch.object(fwe.sys, "stderr", Stream()):
            fwe.World().execve(argv[0], argv, {"EXAMPLE_MODE": "shared"})
        self.assertEqual(seen, ["flush", "flush", (argv[0], argv, {"EXAMPLE_MODE": "shared"}, signal.SIG_IGN, signal.SIG_DFL)],
                         "both streams flushed, then the exec: SIGPIPE ignored as under systemd alone, SIGXFSZ at its default")

    def test_exec_refuses_a_name_already_set_in_the_environment(self):
        rig = Rig(self)
        world = rig.world(environ={"PATH": "/usr/bin", "EXAMPLE_DB_URL": "from-the-unit"})
        self.assertEqual(rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")[0], 1)
        self.assertIn("EXAMPLE_DB_URL already set in the unit's environment, and a fetched name never replaces one", world.said[0])
        self.assertEqual((world.execs, world.slept), ([], [300]))

    def test_exec_reports_a_command_it_cannot_exec(self):
        rig = Rig(self)
        world = rig.world()

        def missing(path, argv, env):
            raise FileNotFoundError(2, "No such file or directory")

        world.execve = missing
        self.assertEqual(rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/none", "run")[0], 1)
        self.assertIn("cannot exec /opt/ai-env/worker-a/none (No such file or directory)", world.said[-1])
        self.assertEqual(world.slept, [300])

    def test_check_prints_the_line_on_stdout_and_execs_nothing(self):
        rig = Rig(self)
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 0)
        self.assertEqual((len(world.printed), world.said, world.execs), (1, [], []))
        self.assertTrue(world.printed[0].startswith("fetch-worker-env: fetched /ai-env/workers/worker-a/env v7 fp "))

    def test_whoami_prints_the_sessions_arn_alone(self):
        rig = Rig(self)
        arn = "arn:aws:sts::%s:assumed-role/ai-env-worker-worker-a/4102" % ACCOUNT
        world = rig.world(sts_reply(arn))
        self.assertEqual(rig.main(world, "--whoami")[0], 0, world.said)
        self.assertEqual(world.printed, [arn])
        host, headers, body, _ = world.sent[0]
        self.assertEqual((host, body), ("sts.eu-central-1.amazonaws.com", b"Action=GetCallerIdentity&Version=2011-06-15"))
        self.assertIn("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,", headers["Authorization"])

    def test_deny_check_passes_on_access_denied_alone(self):
        rig = Rig(self)
        other = Planted()
        for reply, code, needle in ((aws_error("AccessDeniedException"), 0, "denied /ai-env/workers/worker-b/env (AccessDeniedException), as it must be"),
                                    (ssm_reply(other.value(), name=OTHER), 1, "AWS answered it, so this identity can read another worker's parameter"),
                                    (aws_error("ParameterNotFound"), 1, "ParameterNotFound, which it tells only a caller allowed to read it"),
                                    (aws_error("ValidationException"), 1, "AWS answered ValidationException (HTTP 400)")):
            with self.subTest(needle=needle):
                world = rig.world(reply)
                self.assertEqual(rig.main(world, "--deny-check", OTHER)[0], code, world.said)
                self.assertIn(needle, world.text())
                self.assertEqual(json.loads(world.sent[0][2]), {"Name": OTHER, "WithDecryption": True})
                for value in other.everything():
                    self.assertNotIn(value, world.text())
        world = rig.world()
        self.assertEqual(rig.main(world, "--deny-check", PARAMETER)[0], 2)
        self.assertIn("--deny-check takes another worker's parameter, not this one's", world.said[0])

    def test_leak_check_prints_two_counts_alone_and_fails_on_either(self):
        rig = Rig(self)
        p = rig.planted
        clean = [b"fetch-worker-env: fetched", b"serving git_sha=abc sources=4", b"mode shared"]
        for extra, counts, code in (([], "eyJ 0, values 0", 0),
                                    ([b"token " + p.jwt.encode()], "eyJ 1, values 1", 1),
                                    ([b"url " + p.db.encode() + b" and " + p.db.encode()], "eyJ 0, values 1", 1),
                                    ([b"a header eyJ" + b"x" * 12], "eyJ 1, values 0", 1)):
            with self.subTest(counts=counts):
                world = rig.world(journal=clean + extra)
                exit_code, streams = rig.main(world, "--leak-check", "@1800000000", "--unit", "worker@worker-a.service")
                self.assertEqual((exit_code, streams), (code, ""))
                # 3 values: the token, the DB URL and its password (EXAMPLE_MODE's is under 8 characters).
                self.assertEqual(world.printed, ["fetch-worker-env: leak-check worker@worker-a.service since @1800000000: %s (%d lines, 3 values)" % (counts, len(clean + extra))])
                self.assertEqual(world.journaled, ("worker@worker-a.service", "@1800000000"))
                for value in p.everything():
                    self.assertNotIn(value, world.text())

    def test_leak_check_leaves_public_names_out_and_short_values_too(self):
        rig = Rig(self)
        world = rig.world(journal=[b"accepted " + rig.planted.db.encode(), b"mode shared"])
        self.assertEqual(rig.main(world, "--leak-check", "-1h", "--unit", "worker@worker-a", "--public", "EXAMPLE_DB_URL")[0], 0, world.said)
        self.assertIn("eyJ 0, values 0 (2 lines, 1 values)", world.printed[0])
        world = rig.world(journal=[b"x"])
        self.assertEqual(rig.main(world, "--leak-check", "-1h", "--unit", "worker@worker-a", "--public", "EXAMPLE_OTHER")[0], 2)
        self.assertIn("--public names names of ALLOW", world.said[0])
        self.assertEqual(world.sent, [])

    def test_leak_check_finds_a_urls_password_logged_apart_as_written_or_decoded(self):
        rig = Rig(self)
        p = rig.planted
        # A password that needs percent-encoding (%21 is !), and a short one: a parsed connection logs it decoded.
        head, tail = secrets.token_hex(6), secrets.token_hex(6)
        url = ":".join(["mysql", "//reader", head + "%21" + tail + "@db.example.com", "4000/app"])
        short = ":".join(["mysql", "//reader", "pw7@db.example.com", "4000/app"])
        value = "EXAMPLE_API_TOKEN=%s\nEXAMPLE_DB_URL=%s\nEXAMPLE_MODE=%s\n" % (p.jwt, url, short)
        unit = ("--leak-check", "today", "--unit", "worker@worker-a")
        for line, args, counts in ((b"options { user: reader, pass: Some(" + (head + "!" + tail).encode() + b") }", unit, "values 1 (1 lines, 5 values)"),
                                   (b"dsn reader:" + (head + "%21" + tail).encode() + b"@db", unit, "values 1 (1 lines, 5 values)"),
                                   (b"options { pass: Some(pw7) }", unit, "values 0 (1 lines, 5 values)"),
                                   (b"options { pass: Some(" + (head + "!" + tail).encode() + b") }", unit + ("--public", "EXAMPLE_DB_URL"), "values 0 (1 lines, 2 values)")):
            with self.subTest(line=line[:16], args=args[4:]):
                world = rig.world(ssm_reply(value), journal=[line])
                code, streams = rig.main(world, *args)
                self.assertEqual((code, streams), (1 if "values 1" in counts else 0, ""), world.said)
                self.assertEqual(world.printed, ["fetch-worker-env: leak-check worker@worker-a since today: eyJ 0, %s" % counts])
                for hidden in p.everything() + [head, tail, url]:
                    self.assertNotIn(hidden, world.text())

    def test_the_journal_is_read_through_journalctl_on_a_pipe(self):
        seen = {}

        class Proc:
            def __init__(self, argv, **kw):
                seen.update(argv=argv, env=kw["env"], stdout=kw["stdout"], stdin=kw["stdin"])
                self.stdout = io.BytesIO(b"one\ntwo\n")

            def wait(self):
                return seen.get("code", 0)

        with unittest.mock.patch.object(fwe.subprocess, "Popen", Proc):
            self.assertEqual(list(fwe.World().journal("worker@worker-a", "@1800000000")), [b"one\n", b"two\n"])
            self.assertEqual(seen["argv"], ["journalctl", "--unit=worker@worker-a", "--since=@1800000000", "--output=cat", "--no-pager", "--quiet"])
            self.assertEqual((seen["env"], seen["stdout"], seen["stdin"]), ({"PATH": "/usr/bin:/bin"}, subprocess.PIPE, subprocess.DEVNULL))
            seen["code"] = 1
            with self.assertRaises(fwe.Failure) as failed:
                list(fwe.World().journal("worker@worker-a", "today"))
            self.assertIn("journalctl failed (exit 1)", failed.exception.line)

        def missing(argv, **kw):
            raise FileNotFoundError(2, "No such file or directory")

        with unittest.mock.patch.object(fwe.subprocess, "Popen", missing):
            with self.assertRaises(fwe.Failure) as failed:
                list(fwe.World().journal("worker@worker-a", "today"))
        self.assertIn("cannot run journalctl (No such file or directory): --leak-check runs on the worker's server", failed.exception.line)

    def test_leak_check_refuses_an_empty_journal_and_a_user_other_than_root(self):
        rig = Rig(self)
        world = rig.world(journal=[])
        self.assertEqual(rig.main(world, "--leak-check", "today", "--unit", "worker@worker-a")[0], 1)
        self.assertIn("holds no line, which proves nothing", world.said[0])
        world = rig.world(journal=[b"x"], euid=1000)
        self.assertEqual(rig.main(world, "--leak-check", "today", "--unit", "worker@worker-a")[0], 1)
        self.assertIn("--leak-check runs as root", world.said[0])
        self.assertEqual(world.sent, [])


# ---- failures and timing --------------------------------------------------------------------------------------------

class Failures(unittest.TestCase):
    def run_exec(self, *replies):
        rig = Rig(self)
        world = rig.world(*replies)
        code, streams = rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")
        return code, world, streams

    def test_transient_failures_retry_with_backoff_for_at_most_90_s_then_exit_1_without_a_pause(self):
        for reply, needle in ((ConnectionRefusedError(111, "Connection refused"), "cannot reach ssm.eu-central-1.amazonaws.com (connection refused or reset)"),
                              (socket.gaierror(-3, "Temporary failure in name resolution"), "cannot reach ssm.eu-central-1.amazonaws.com (DNS)"),
                              (socket.timeout("timed out"), "cannot reach ssm.eu-central-1.amazonaws.com (timed out)"),
                              (http.client.BadStatusLine("x"), "(a broken reply)"),
                              (aws_error("InternalServerError", status=500), "AWS answered InternalServerError (HTTP 500): AWS is busy or failing"),
                              (aws_error("ThrottlingException"), "AWS answered ThrottlingException (HTTP 400): AWS is busy"),
                              (aws_error("AccessDeniedException"), "IAM may still be settling after a deploy"),
                              (lambda world: aws_error("InvalidSignatureException", date=world.clock + 600), "the server's clock is +600 s off AWS's")):
            with self.subTest(needle=needle):
                code, world, streams = self.run_exec(reply)
                self.assertEqual((code, streams, world.execs), (1, "", []))
                self.assertEqual(len(world.said), 1)
                self.assertIn(needle, world.said[0])
                self.assertRegex(world.said[0], r"\(transient: 9 attempt\(s\) in 79 s\)$")
                self.assertEqual(world.slept, [1, 2, 4, 8, 16, 16, 16, 16])
                self.assertEqual(len(world.sent), 9)
                self.assertTrue(all(timeout <= 10 for _, _, _, timeout in world.sent))
                self.assertEqual(len(world.ran), 1, "one session serves every retry")

    def test_timeouts_shrink_to_what_is_left_of_the_90_s(self):
        rig = Rig(self)
        world = rig.world()

        def slow(argv):
            # 70 s to a transient failure, then 15 s to a session: the call starts with 4 s left.
            world.clock += 70 if len(world.ran) == 1 else 15
            return (1, b"", b"dial tcp: i/o timeout") if len(world.ran) == 1 else (0, rig.planted.creds_json(), b"")

        world.helper = slow
        self.assertEqual(rig.main(world, "--check")[0], 0, world.said)
        self.assertEqual((world.helper_timeouts, world.slept), ([30.0, 19.0], [1]))
        self.assertEqual(world.sent[0][3], 4.0)

    def test_a_transient_failure_then_a_reply_fetches(self):
        code, world, _ = self.run_exec(OSError(110, "timed out"), aws_error("ThrottlingException"), ssm_reply(Planted().value()))
        self.assertEqual((code, world.slept, len(world.execs)), (0, [1, 2], 1))

    def test_a_session_aws_no_longer_takes_is_fetched_again(self):
        code, world, _ = self.run_exec(aws_error("ExpiredTokenException"), ssm_reply(Planted().value()))
        self.assertEqual((code, len(world.ran), len(world.execs)), (0, 2, 1))

    def test_permanent_failures_under_exec_pause_300_s_then_exit_1(self):
        for reply, needle in ((aws_error("ParameterNotFound"), "AWS answered ParameterNotFound (HTTP 400): push it from the Mac (ai-env worker push worker-a)"),
                              (aws_error("InvalidSignatureException", date=NOW + 30), "AWS answered InvalidSignatureException (HTTP 400): check the config"),
                              (ssl.SSLCertVerificationError(1, "certificate verify failed"), "TLS to ssm.eu-central-1.amazonaws.com failed verification, so nothing was sent"),
                              (fwe.Reply(200, {}, b"<html>"), "the reply is not SSM's")):
            with self.subTest(needle=needle):
                code, world, _ = self.run_exec(reply)
                self.assertEqual((code, world.slept, len(world.sent), world.execs), (1, [300], 1, []))
                self.assertIn(needle, world.said[0])
                self.assertTrue(world.said[0].endswith("(permanent: exit in 300 s, so the restarts stay slow)"))

    def test_other_modes_exit_at_once_on_a_permanent_failure_and_pause_0_does_too(self):
        rig = Rig(self)
        world = rig.world(aws_error("ParameterNotFound"))
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertEqual(world.slept, [])
        world = rig.world(aws_error("ParameterNotFound"))
        self.assertEqual(rig.main(world, "--pause", "0", "--exec", "--", "/opt/ai-env/worker-a/worker", "probe")[0], 1)
        self.assertEqual(world.slept, [0])
        self.assertIn("(permanent: exit in 0 s", world.said[0])

    def test_aws_messages_never_print_even_when_they_quote_the_signed_request(self):
        rig = Rig(self)
        p = rig.planted
        quoted = "The Canonical String for this request should have been 'x-amz-security-token:%s' with %s and %s" % (p.session, p.signer, p.access_id)
        world = rig.world(aws_error("InvalidSignatureException", message=quoted))
        self.assertEqual(rig.main(world, "--check")[0], 1)
        self.assertIn("AWS answered InvalidSignatureException (HTTP 400)", world.said[0])
        for value in p.everything():
            self.assertNotIn(value, world.text())

    def test_usage_errors_exit_2_and_an_exec_run_pauses_first(self):
        for args, needle in ((["--check", "--whoami"], "one mode only"),
                             (["--exec", "/bin/true"], "--exec takes -- and the command"),
                             (["--exec", "--", "worker", "run"], "--exec runs CMD by its absolute path"),
                             (["--pause", "5", "--check"], "--pause goes with --exec alone"),
                             (["--leak-check", "today"], "--leak-check takes SINCE"),
                             (["--leak-check", "today", "--unit", "-x"], "--leak-check takes SINCE"),
                             (["--check", "--unit", "x"], "--unit and --public go with --leak-check alone"),
                             (["--deny-check", "worker-b"], "--deny-check takes another worker's parameter name"),
                             (["--frobnicate"], "unknown option --frobnicate"),
                             (["--check", "extra"], "one WORKER_ID only")):
            with self.subTest(args=args):
                rig = Rig(self)
                world = rig.world()
                self.assertEqual(rig.main(world, *args)[0], 2)
                self.assertIn(needle, world.said[0])
                self.assertIn("usage: fetch-worker-env", world.said[0])
                self.assertEqual(world.slept, [300] if "--exec" in args else [])
        world = FakeWorld(Planted())
        self.assertEqual(fwe.main(["Worker_A", "--check"], world), 2)
        self.assertIn("WORKER_ID is 1 to 64 of [a-z0-9._-]", world.said[0])
        # A deploy's probe passes --pause 0: its own command line's fault fails at once too. A --pause it refuses is none.
        rig = Rig(self)
        for args, slept in ((["--pause", "0", "--exec", "--", "worker", "probe"], [0]),
                            (["--pause", "9999", "--exec", "--", "/opt/ai-env/worker-a/worker", "probe"], [300])):
            with self.subTest(args=args[:2]):
                world = rig.world()
                self.assertEqual(rig.main(world, *args)[0], 2)
                self.assertEqual((world.slept, world.ran), (slept, []))

    def test_an_internal_error_shows_its_type_and_line_alone(self):
        rig = Rig(self)
        world = rig.world()

        def broken(argv, timeout):
            raise RuntimeError(rig.planted.signer)

        world.run = broken
        self.assertEqual(rig.main(world, "--exec", "--", "/opt/ai-env/worker-a/worker", "run")[0], 1)
        self.assertRegex(world.said[0], r"internal error \(RuntimeError at line [0-9]+\), and nothing was exec'd")
        self.assertNotIn(rig.planted.signer, world.text())
        self.assertEqual(world.slept, [300])

    def test_each_other_refusal_names_its_reason_and_fix(self):
        real_fstat = os.fstat

        def swapped(fd):
            st = real_fstat(fd)
            return os.stat_result((st.st_mode, st.st_ino + 1) + tuple(st)[2:10])

        def append(path, text):
            with open(path, "a", encoding="utf-8") as f:
                f.write(text)

        def link_aside(path):
            os.rename(path, path + ".real")
            os.symlink(path + ".real", path)

        def unrunnable(argv):
            raise PermissionError(13, "Permission denied")

        # Each case: its setup of the rig, then (the world, the mode, a patch around the run, the line, the helper's
        # runs and the AWS calls before the refusal). Every one is permanent: --check tries once and never retries.
        def directory_linked(rig):
            link_aside(rig.etc)
            return rig.world(), "--check", None, "the config's directory %s is not a directory: make it one, root's, 0755" % rig.etc, 0, 0

        def config_swapped(rig):
            return rig.world(), "--check", unittest.mock.patch.object(fwe.os, "fstat", swapped), "the config %s changed while it was opened: run again" % rig.conf, 0, 0

        def config_long(rig):
            append(rig.conf, "#" + "x" * 16384 + "\n")
            return rig.world(), "--check", None, "the config %s is over 16384 bytes: it holds KEY=VALUE lines only" % rig.conf, 0, 0

        def config_not_ascii(rig):
            append(rig.conf, "# caf\u00e9\n")
            return rig.world(), "--check", None, "the config %s holds a byte outside ASCII: it holds KEY=VALUE lines only" % rig.conf, 0, 0

        def cert_missing(rig):
            os.remove(rig.cert)
            return rig.world(), "--check", None, "cannot read CERT %s (No such file or directory): it is the worker's relay client certificate, readable by the worker's user" % rig.cert, 0, 0

        def helper_linked(rig):
            link_aside(rig.helper)
            return rig.world(), "--check", None, "HELPER %s is a symlink or no regular file: install aws_signing_helper there as a file (README.md)" % rig.helper, 0, 0

        def helper_missing(rig):
            os.remove(rig.helper)
            return rig.world(), "--check", None, "HELPER %s does not exist: install aws_signing_helper there (README.md)" % rig.helper, 0, 0

        def helper_unrunnable(rig):
            return rig.world(helper=unrunnable), "--check", None, "cannot run HELPER %s (Permission denied): install aws_signing_helper there, root 0755 (README.md)" % rig.helper, 1, 0

        def version_zero(rig):
            return rig.world(ssm_reply(rig.planted.value(), version=0)), "--check", None, "GetParameter %s: the reply names another parameter or no version" % PARAMETER, 1, 1

        def version_text(rig):
            return rig.world(ssm_reply(rig.planted.value(), version="7")), "--check", None, "GetParameter %s: the reply names another parameter or no version" % PARAMETER, 1, 1

        def reply_long(rig):
            return rig.world(fwe.Reply(200, {}, b"x" * (fwe.REPLY_MAX + 1))), "--check", None, "ssm.eu-central-1.amazonaws.com answered over 1048576 bytes: no AWS reply to this call is that long", 1, 1

        def whoami_without_arn(rig):
            reply = fwe.Reply(200, {"content-type": "text/xml"}, b"<GetCallerIdentityResponse></GetCallerIdentityResponse>")
            return rig.world(reply), "--whoami", None, "GetCallerIdentity: the reply holds no ARN: run --whoami again, and report it if it stays", 1, 1

        for case in (directory_linked, config_swapped, config_long, config_not_ascii, cert_missing, helper_linked, helper_missing,
                     helper_unrunnable, version_zero, version_text, reply_long, whoami_without_arn):
            with self.subTest(case=case.__name__):
                rig = Rig(self)
                world, mode, patch, needle, ran, sent = case(rig)
                with patch or contextlib.nullcontext():
                    code, streams = rig.main(world, mode)
                self.assertEqual((code, streams), (1, ""), world.said)
                self.assertEqual(len(world.said), 1, world.said)
                self.assertTrue(world.said[0].startswith("fetch-worker-env: " + needle), world.said[0])
                self.assertNotIn("(transient: ", world.said[0])
                self.assertEqual((len(world.ran), len(world.sent), world.slept, world.printed), (ran, sent, [], []))
                for value in rig.planted.everything():
                    self.assertNotIn(value, world.text())


# ---- the request on the wire ----------------------------------------------------------------------------------------

class Wire(unittest.TestCase):
    def test_get_parameter_is_one_post_signed_over_its_session_token(self):
        rig = Rig(self)
        world = rig.world()
        self.assertEqual(rig.main(world, "--check")[0], 0, world.said)
        (host, headers, body, _), = world.sent
        self.assertEqual(host, "ssm.eu-central-1.amazonaws.com")
        self.assertEqual(json.loads(body), {"Name": PARAMETER, "WithDecryption": True})
        self.assertEqual(headers["Host"], host)
        self.assertEqual(headers["Content-Type"], "application/x-amz-json-1.1")
        self.assertEqual(headers["X-Amz-Target"], "AmazonSSM.GetParameter")
        self.assertEqual(headers["X-Amz-Security-Token"], rig.planted.session)
        self.assertEqual(headers["X-Amz-Date"], time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(NOW)))
        signed = [(k, v) for k, v in headers.items() if k != "Authorization"]
        creds = fwe.Creds(rig.planted.access_id, rig.planted.signer, rig.planted.session)
        self.assertEqual(headers["Authorization"], fwe.authorization("POST", "/", "", signed, body, REGION, "ssm", creds, headers["X-Amz-Date"]))
        self.assertIn("/%s/eu-central-1/ssm/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=" % time.strftime("%Y%m%d", time.gmtime(NOW)), headers["Authorization"])

    def test_tls_verifies_the_certificate_and_the_host_name(self):
        context = fwe.World().tls()
        self.assertEqual((context.verify_mode, context.check_hostname), (ssl.CERT_REQUIRED, True))
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        conn = fwe.World().connect("ssm.eu-central-1.amazonaws.com", 10)
        self.assertIsInstance(conn, http.client.HTTPSConnection)
        self.assertEqual((conn.host, conn.port, conn.timeout), ("ssm.eu-central-1.amazonaws.com", 443, 10))

    def test_https_refuses_an_untrusted_server_and_another_name_and_fetches_from_the_right_one(self):
        # World's own tls(), connect() and https(), through http.client's HTTPSConnection, to a TLS server on 127.0.0.1:
        # only the TCP dial is moved there. tls() alone decides the trust; the trusted runs add the test's CA to it.
        rig = Rig(self)
        certs = throwaway_ca(self, rig.root)
        dial = socket.create_connection

        def trusting(world):
            def tls():
                context = fwe.World.tls(world)
                context.load_verify_locations(certs["ca"])
                return context
            return tls

        refused = "fetch-worker-env: TLS to ssm.eu-central-1.amazonaws.com failed verification, so nothing was sent: check the server's CA store (ca-certificates) and any middlebox"
        for served, trusted in (("ssm", False), ("other", True), ("ssm", True)):
            with self.subTest(served=served, trusted=trusted):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(certs[served], certs["pkey"])
                port, seen = serve_ssm(self, rig.planted, context)
                dialed = []

                def redirect(address, *args, **kw):
                    dialed.append(address)
                    return dial(("127.0.0.1", port), *args, **kw)

                world = rig.world()
                world.https = fwe.World.https.__get__(world)
                if trusted:
                    world.tls = trusting(world)
                with unittest.mock.patch.object(socket, "create_connection", redirect):
                    code, streams = rig.main(world, "--check")
                self.assertEqual(dialed, [("ssm.eu-central-1.amazonaws.com", 443)], "one dial: a refused certificate is never retried")
                if served != "ssm" or not trusted:
                    self.assertEqual((code, streams, world.said, world.printed, seen), (1, "", [refused], [], []))
                    continue
                self.assertEqual((code, streams), (0, ""), world.said)
                (method, path, headers, body), = seen
                self.assertEqual((method, path, headers["host"]), ("POST", "/", "ssm.eu-central-1.amazonaws.com"))
                names = headers["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
                creds = fwe.Creds(rig.planted.access_id, rig.planted.signer, rig.planted.session)
                self.assertEqual(headers["authorization"], fwe.authorization("POST", "/", "", [(n, headers[n]) for n in names], body, REGION, "ssm", creds, headers["x-amz-date"]))
                self.assertTrue(world.printed[0].startswith("fetch-worker-env: fetched /ai-env/workers/worker-a/env v7 fp "))

    def test_http_client_sends_exactly_the_signed_request(self):
        rig = Rig(self)
        planted = rig.planted
        port, seen = serve_ssm(self, planted)
        world = rig.world()
        world.https = fwe.World.https.__get__(world)
        world.connect = lambda host, timeout: http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        self.assertEqual(rig.main(world, "--check")[0], 0, world.said)
        (method, path, headers, body), = seen
        self.assertEqual((method, path, headers["host"], body), ("POST", "/", "ssm.eu-central-1.amazonaws.com", b'{"Name": "/ai-env/workers/worker-a/env", "WithDecryption": true}'))
        names = headers["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
        self.assertEqual(names, ["content-type", "host", "x-amz-date", "x-amz-security-token", "x-amz-target"])
        signed = [(name, headers[name]) for name in names]
        creds = fwe.Creds(planted.access_id, planted.signer, planted.session)
        self.assertEqual(headers["authorization"], fwe.authorization("POST", "/", "", signed, body, REGION, "ssm", creds, headers["x-amz-date"]))
        self.assertTrue(world.printed[0].startswith("fetch-worker-env: fetched"))


# ---- what never leaves the fetcher ----------------------------------------------------------------------------------

class Leaks(unittest.TestCase):
    def test_a_planted_value_reaches_no_output_no_argv_and_no_line(self):
        runs = []
        rig = Rig(self)
        p = rig.planted
        exec_args = ("--exec", "--", "/opt/ai-env/worker-a/worker", "run")
        runs.append((rig.world(), exec_args))
        runs.append((rig.world(), ("--check",)))
        runs.append((rig.world(journal=[p.jwt.encode(), p.db.encode()]), ("--leak-check", "today", "--unit", "worker@worker-a")))
        runs.append((rig.world(ssm_reply(p.value(), name=OTHER)), ("--deny-check", OTHER)))
        runs.append((rig.world(ssm_reply(p.value() + "EXAMPLE_EXTRA=" + p.other + "\n")), exec_args))
        runs.append((rig.world(ssm_reply(p.value() + p.other + "\n")), exec_args))
        runs.append((rig.world(ssm_reply(p.value().replace("\n", "$\n", 1))), exec_args))
        runs.append((rig.world(ssm_reply(p.value() + p.value())), exec_args))
        runs.append((rig.world(ssm_reply(p.value() + "EXAMPLE_MODE" + "=" + p.other * 300 + "\n")), exec_args))
        runs.append((rig.world(ssm_reply(p.value()), environ={"EXAMPLE_DB_URL": "x"}), exec_args))
        runs.append((rig.world(aws_error("AccessDeniedException", message=p.session + p.signer)), exec_args))
        runs.append((rig.world(helper=lambda argv: (1, p.creds_json(), p.creds_json())), exec_args))
        runs.append((rig.world(ssm_reply(p.value(), kind="String")), exec_args))
        for world, args in runs:
            with self.subTest(args=args[0], said=world.said):
                code, streams = rig.main(world, *args)
                shown = "\n".join([world.text(), streams] + [" ".join(a) for a in world.ran] + [" ".join(argv) for _, argv, _ in world.execs])
                for value in p.everything():
                    self.assertNotIn(value, shown)
                self.assertTrue(world.said or world.printed, "every run says something")

    def test_no_file_is_written_in_the_working_directory_or_beside_the_config(self):
        rig = Rig(self)
        p = rig.planted
        rig.write(rig.bin, "aws_signing_helper", shell_helper(p.creds_json()), 0o755)
        rig.write_conf()
        cwd = tempfile.mkdtemp(dir=rig.root)
        before = sorted(os.listdir(rig.etc) + os.listdir(rig.bin) + os.listdir(rig.opt))
        here = os.getcwd()
        os.chdir(cwd)
        self.addCleanup(os.chdir, here)
        for args, journal in ((("--check",), ()), (("--exec", "--", "/opt/ai-env/worker-a/worker", "run"), ()),
                              (("--leak-check", "today", "--unit", "worker@worker-a"), (b"line",)), (("--whoami",), ())):
            world = rig.world(sts_reply("arn:aws:sts::%s:assumed-role/r/1" % ACCOUNT) if "--whoami" in args else ssm_reply(p.value()), journal=journal)
            world.run = fwe.World.run.__get__(world)
            with self.subTest(args=args[0]):
                self.assertEqual(rig.main(world, *args)[0], 0, world.said)
                self.assertEqual(os.listdir(cwd), [])
                self.assertEqual(sorted(os.listdir(rig.etc) + os.listdir(rig.bin) + os.listdir(rig.opt)), before)
        self.assertFalse(os.path.exists(os.path.join(HERE, "__pycache__")), "a __pycache__ beside the fetcher, which the template's own test refuses: delete it, and run python3 -I -B (make test-templates)")


# ---- the command line, as a process ---------------------------------------------------------------------------------

class CommandLine(unittest.TestCase):
    def run_fetcher(self, *args, cwd=None):
        return subprocess.run([sys.executable, "-I", "-B", FETCHER] + list(args), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, cwd=cwd)

    def test_a_bad_invocation_exits_2_with_the_usage(self):
        done = self.run_fetcher()
        self.assertEqual(done.returncode, 2)
        self.assertEqual(done.stdout, "")
        self.assertRegex(done.stderr, r"^fetch-worker-env: WORKER_ID is 1 to 64 of .*; usage: fetch-worker-env \[--config PATH\] WORKER_ID MODE")

    @unittest.skipIf(os.geteuid() == 0, "root owns what root writes")
    def test_the_real_owner_check_refuses_a_config_this_user_owns_and_writes_nothing(self):
        rig = Rig(self)
        cwd = tempfile.mkdtemp(dir=rig.root)
        done = self.run_fetcher("--config", rig.conf, WORKER, "--check", cwd=cwd)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stdout, "")
        self.assertIn("is owned by uid %d, not root: chown root:root" % os.getuid(), done.stderr)
        self.assertEqual(os.listdir(cwd), [])


if __name__ == "__main__":
    unittest.main()

"""Tests of guard.py, run as make guard runs it, in a git repository made up in a temporary folder. For every rule there
is something that it finds and something close to it that nothing finds. No value stands here: made() makes them, and one
test runs the guard over this file.

    python3 -I -B -m unittest discover -s scripts/ci -p 'test_*.py'
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import string
import subprocess
import sys
import tempfile
import unittest

import guard

SCRIPT = os.path.abspath(guard.__file__)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SCRIPT)))
UPPER, LOWER, DIGITS, HEX = string.ascii_uppercase, string.ascii_lowercase, string.digits, "0123456789abcdef"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
MADE = set()


def made(n: int, alphabet: str = UPPER + LOWER + DIGITS, label: str = "") -> str:
    """n characters that look random and are the same in every run, so that no run fails by chance. No output of the
    guard may hold them: Case.guard looks for each."""
    stream = b"".join(hashlib.sha256(f"{label} {i}".encode()).digest() for i in range(n // 32 + 1))
    value = "".join(alphabet[byte % len(alphabet)] for byte in stream[:n])
    MADE.add(value)
    return value


def joined(sign: str, *parts: str) -> str:
    return sign.join(parts)


def uuid(label: str) -> str:
    digits = made(32, HEX, label)
    return "-".join([digits[:8], digits[8:12], "4" + digits[13:16], "a" + digits[17:20], digits[20:]])


USER, PASSWORD, NAME = made(6, LOWER), made(16), made(11, LOWER, "name")
BASIC = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
MADE.add(BASIC)
KEY_ID, OTHER_ID = "AKIA%s" % made(16, UPPER), "AKIA%s" % made(16, UPPER, "other")
AWS_SECRET = made(40, UPPER + LOWER + DIGITS, "aws")
PUBLIC_HOST = "52.%d.%d.%d" % tuple(hashlib.sha256(b"a public host").digest()[:3])  # nobody's in particular
MADE.add(PUBLIC_HOST)
EQUALS, COLON, DASH, BLOCK, SHORT_BLOCK = "=", "://", "-", "Kq4_", "aB3"  # by name, so that no template below is whole in this file
LABELS = ["CERTIFICATE", "EC PRIVATE KEY", "PGP PUBLIC KEY BLOCK"]
# What may stand between a name and its value, and around them.
FORMS = ['body = "{\\"NAME\\":\\"VALUE\\",\\"n\\":1}";', 'NAME: Some("VALUE".into()),', 'let NAME = String::from("VALUE");',
         'NAME: Some(Zeroizing::new("VALUE".to_owned())),', 'const NAME: Option<&str> = "VALUE";', 'if NAME == "VALUE" {',
         "NAME := VALUE", "NAME ?= VALUE", "os.environ['NAME'] = 'VALUE'", "https://api.example.com/v1?NAME=VALUE&next=home",
         "tool --NAME VALUE", 'tool --NAME "VALUE"', 'process.env.NAME || "VALUE"', 'process.env.NAME ?? "VALUE"',
         'NAME => "VALUE",', 'NAME += "VALUE"', "'NAME': VALUE", "`NAME=VALUE`", "tool --NAME  VALUE",
         'tool --NAME\t"VALUE"', "NAME:\tVALUE",
         'env::var("NAME").unwrap_or_else(|_| "VALUE".to_string());', 'env::var("NAME").unwrap_or("VALUE".into());',
         'os.getenv("NAME") or "VALUE"', 'NAME = args.NAME or "VALUE"', 'config.get("NAME") || "VALUE"', '{ name: "NAME", value: "VALUE" }',
         '{"Key": "NAME", "Value": "VALUE"}', 'parser.add_argument("--NAME", default="VALUE")', 'NAME = """VALUE"""', "NAME = '''VALUE'''",
         'body = "NAME=" + "VALUE"', 'format!("NAME={}", "VALUE")', 'write!(f, "NAME={}", "VALUE")', 'body = "NAME=%s" % "VALUE"',
         'body = "NAME={}".format("VALUE")', '["NAME=", "VALUE"].concat()']


def forms(name: str, value: str) -> list[str]:
    return [form.replace("NAME", name).replace("VALUE", value) for form in FORMS]


# rule: (lines that it finds, lines that no rule finds). A template is cut where the guard would find it in this file.
LINES = {
    "vendor-token": (
        ["sk-ant-oat01-%s" % made(80), "AKIA%s" % made(16, UPPER), "ASIA%s" % made(16, UPPER), "ghp_%s" % made(36),
         "github_pat_%s" % made(22), "xoxb-%s" % made(24), "npm_%s" % made(36), "pul-%s" % made(40, HEX), "dckr_pat_%s" % made(27),
         "glpat-%s" % made(20), "GOCSPX-%s" % made(28), "AIza%s" % made(35), "whsec_%s" % made(32), "cio%s" % made(32),
         "https://hooks.slack.com/services/%s/%s" % (made(9), made(24)), "hf_%s" % made(34, UPPER + LOWER), "hvs.%s" % made(24),
         "SG.%s.%s" % (made(22), made(43)), "%s8Q~%s" % (made(3), made(34)), "%s:AA%s" % (made(10, DIGITS), made(33))],
        ["sk-ant-oat01-<token>", "AKIA and ASIA are what its ids start with", "sk-%s" % "a-list-of-things-to-do", "xoxb-...",
         "cio%s" % made(12), "whsec_<secret>", "hf_hub_download(name)"]),
    "pem-block": (
        ["-----BEGIN %s-----" % label for label in LABELS],
        ["-----BEGIN TEST KEY-----", "-----BEGIN <label>-----"]),
    "age-key": (
        ["age1%s" % made(58, BECH32), "AGE-SECRET-KEY-1%s" % made(58, BECH32).upper(),
         "AGE-SECRET-KEY-PQ-1%s" % made(58, BECH32).upper()],
        ["stage1%s" % made(30, LOWER), "age1 is how a recipient starts"]),
    "ssh-key": (
        ["ssh-ed25519 AAAA%s" % made(64)],
        ["ssh-ed25519 AAAA...", "ssh-rsa is refused"]),
    "jwt": (
        ["eyJ%s.eyJ%s.%s" % (made(33), made(40), made(43)), "eyJ%s" % made(20)],
        ["eyJ is how one starts", "eyJ%s" % made(6)]),
    "url-password": (
        [f"postgres://{USER}:{PASSWORD}@db.example.com/app", "db_url(scheme, user, %s, rest)" % json.dumps(PASSWORD),
         f"redis://:{PASSWORD}@db.example.com/0",
         *(f"postgres://{user}:{PASSWORD}@db.example.com/app" for user in ("<user>", "{user}", "{}", "${DB_USER}", "$DB_USER")),
         *(f"postgres://{user}:{made(8)}{sign}{made(7)}@db.example.com/app" for user in (USER, "<user>") for sign in "{<$#?/"),
         f"postgres://{USER}:$PASSWORD@db.example.com/app",  # the review before a push refuses it too
         f'u = ":".join(["postgres://{USER}", "{PASSWORD}@db.example.com/app"])',
         f'u = ["postgres://{USER}", "{PASSWORD}@db.example.com/app"].join(":")'],
        [f"postgres://{USER}@db.example.com/app", "postgres://<user>:<password>@db.example.com/app",
         "postgres://{user}:{password}@{host}/app", "http://127.0.0.1:8080/@scope/name", "http://[::1]:8080/@scope/name", "redis://:$REDIS_PASSWORD@db.example.com/0",
         "redis://:[redacted:dsn]@db.example.com/0"]),
    "password": (
        ['password = "%s"' % made(12), "MYSQL_PWD%s%s" % (EQUALS, made(8)), "db_password: %s" % made(12), "db_password: %s" % made(9),
         "DB_PASS=%s" % made(12), 'options.password("%s")' % made(12), "DB_PASSWORD=%s" % joined("-", made(6, LOWER), made(7, LOWER)),
         *(line % made(12) for line in ('{ user: "app", pass: "%s" }', 'const dbPass = "%s"', 'PGPASS = "%s"', 'passcode: "%s"',
                                       "PASS='%s'", 'pass_phrase = "%s"', 'DB_PASS2 = "%s"', 'db_pw = "%s"', 'pw = "%s"')),
         '.basic_auth("app", Some("%s"))' % made(12), 'auth=("app", "%s")' % made(12), "CREATE USER app IDENTIFIED BY '%s';" % made(12),
         'Password::parse("%s")' % made(12), "db_password: %s" % joined("!", made(6, LOWER), made(5, LOWER, "end")),
         "db_password: %s" % made(16, UPPER + LOWER), *('password = "%s"' % value for value in (
             "/" + made(12), f"${made(7, LOWER)}9", f"${made(6, LOWER)}${made(5, LOWER, 'end')}9",
             made(12, "абвгдежзиклмнопр"))),
         "//registry.example.com/:_password=%s" % BASIC, *('password = "%s"' % joined(sign, made(7), made(5)) for sign in "$<>{}"), *forms("db_password", made(6) + "!" + made(9))],
        ['password = "<password>"', 'password: "***"', 'password: "…"', 'password = "$db_password"', 'password: "[masked:24]"',
         'pass: "all checks"', 'pass = "second-pass"', "a chat is identified by its 'name'", 'auth=("app", password)',
         'pwd = "%s"' % "PASSWORD_FILE", "password = random_word()",
         "db_password: config.password()", 'password = "${DB_PASSWORD_2}"', 'DB_PASSWORD="$(cat "$FILE")"',
         "password: ${{ secrets.DB_2 }}", 'PASSPHRASE_FILE: &str = "/run/credentials/passphrase"',
         'password_file = "%s"' % "~/.config/tool/db-2.txt", "password=/run/secrets/db2;", "password: base64::Text,",
         "password = os.environ.get(DB_2)", "password: random_alnum(12),", "?password=<password>&page=12",
         'DB_PASSWORD="$(openssl rand -hex 16)"', "password::argon2id_hash(input)", "password_changed_at: %s" % made(10, DIGITS),
         "fn check(password: &'a str, other: &'a str)", 'prompt_password("Password: ")']),
    "credential": (
        ['"client_secret": "%s"' % made(24), 'let token = "test-%s-token";' % made(6, LOWER), 'token = "%s"' % made(32, HEX),
         'Secret::new("%s-1".into())' % made(10, LOWER), "export API_KEY=%s" % made(20), '("CLOUD_TOKEN", "%s")' % made(20),
         "Authorization: Bearer %s" % made(20), "key: %s" % made(32), "x-api-key: %s" % made(12),
         '.header("x-api-key", "%s")' % made(12), 'command.env("db_password", "%s")' % made(12),
         'command.env("db_password", "%s")' % made(16, HEX), '.bearer_auth("%s~%s")' % (made(12), made(8, label="end")),
         'let x = Zeroizing::new("%s".to_owned());' % made(20), '.args(["--api-token", "%s"])' % made(20),
         '.arg("--db-password").arg("%s")' % made(12),
         *('%s "%s"' % (name, value) for name in ("signing_key =", "encryption_key:", "let master_seed =", '"auth":', "session_cookie =")
           for value in (made(12) + "!&" + made(12, label="end"),
                         *(made(32, alphabet) for alphabet in (UPPER + "234567", LOWER + DIGITS, UPPER + DIGITS)))),
         "MASTER_SEED=%s" % made(32, UPPER + DIGITS), *("%s%s(%s]>%s" % (name, made(9), made(6), made(5)) for name in (
             "SECRET_KEY=", "export API_TOKEN=", "client_secret: ")),
         "Authorization: Basic %s" % BASIC, 'header("authorization", "Basic %s")' % BASIC,
         'let api_token = "%s\\n";' % made(20), 'api_token = "%s"' % "_".join(made(7, UPPER + DIGITS, part) for part in "abc"),
         'Token::parse("%s")' % made(24), "pulumi.secret('%s')" % made(24), 'api_token: HeaderValue::from_static("%s")' % made(20),
         *("//registry.example.com/:%s=%s" % (name, value) for name, value in (("_authToken", made(36)), ("_auth", BASIC))),
         *('token = "%s%s%s"' % (made(12), sign, made(8)) for sign in "~:%$"), *forms("api_token", made(12) + "~" + made(8))],
        ['"client_secret": "<secret>"', 'let token = "session_token";', 'token_id = "%s"' % made(16, HEX), "export API_KEY=$KEY",
         'const TOKEN_ENV: &str = "CLOUD_S3_TOKEN=";', '["CLOUD_TOKEN", "eu-central-1"]', "bearer /health/detail",
         "key: a-word-and-another-word", 'signing_key = "the-name-of-a-key"', '{"token": "[masked:24]"}',
         "Authorization: Basic <credentials>", "Basic information", "Basic %s" % base64.b64encode(b"no sign between them").decode(),
         'token_env = "CLOUD_S3_TOKEN_2"', "api_token = self.fetch(kind,12)",
         '"seed": "%s"' % ("a1b2c3d4e5" * 4), 'const TOKEN_FILE: &str = "setup-token.txt";', 'credential = "profile:my-ops"',
         'credential_at: "2026-12-23T10:00:00Z"', 'token_url = "https://example.com/token/12"', "token: crate::v2::Token,",
         'credential = "arn:aws:iam::123456789012:role/ops-1"', "Credential=AKID/%s/eu-central-1/s3/aws4_request" % made(8, DIGITS),
         'token_kind: "kind-{}"', "what a token prefix=sk-ant-oat01- means", 'token_help = "a token has 2 parts"',
         '.args(["--with-credential", "--detach-grace", "30"])']),
    "fixed-key": (
        ["SigningKey::from_seed(&[7; %d])" % 32, "from_bytes(&[1u8; %d])" % 32, 'Ca::new("test CA", [11; %d])' % 32,
         "bytes([5]) * %d" % 32, "bytes(range(%d))" % 32, 'b"a" * %d' % 32, "seed = %s" % list(range(32)),
         'const SEED: [u8; 32] = *b"%s";' % made(32), 'Key::from_slice(&hex!("%s"))' % made(64, HEX)],
        ["SigningKey::from_seed(&key_seed(7))", "PublicKey::from_bytes(&[7; %d])" % 32, "let mut key = [0u8; %d];" % 32,
         "seed: [u8; %d]," % 32]),
    "split-literal": (
        [*(line % head for head, line in {"AKIA": 'format!("{}{}", "%s", tail)', "sk-ant-": '"%s" + body', "ASIA": 'id += "%s"',
                                          "ghp_": '["%s", tail].concat()'}.items()),
         '"%s" * 5' % DASH, 'sep = "%s"' % COLON, 'let password = concat!("%s", "%s");' % (made(6), made(7)),
         'options.password(concat!("%s", "%s"))' % (made(6), made(7)),
         '.bearer_auth(concat!("%s", "%s"))' % (made(9), made(12, label="end")),
         *(cut % (KEY_ID[:9], KEY_ID[9:]) for cut in (
             'concat!("%s", "%s")', '"%s" + "%s"', '"%s".to_string() + "%s"', '["%s", "%s"].concat()', "''.join(['%s', '%s'])",
             'format!("{}{}", "%s", "%s")', '("%s" "%s")', '"%s\\\n    %s"', 'b"%s" + b"%s"', 'f"%s" f"%s"', 'concat!(r"%s", r"%s")',
             'concat!(r#"%s"#, r#"%s"#)', '"".join(("%s", "%s"))', '["%s", "%s"].join("")', '"{}{}".format("%s", "%s")',
             'concat!("%s", /* and */ "%s")')),
         *(cut % (AWS_SECRET[:17], AWS_SECRET[17:]) for cut in (
             'id = "/".join(["%s", "%s"])', "id = '/'.join(('%s', '%s'))", 'id = ["%s", "%s"].join("/")')),
         'password = "%s" %% ("%s", "%s")' % (2 * "%s", made(7), made(7))],
        ['id.starts_with("%s")' % "AKIA", 'format!("{name}: it starts with \\"%s")' % "AKIA",
         '["%s", "%s"].contains(&start)' % ("AKIA", "ASIA"), 'url.split_once("%s")' % "://",
         '["%s", "%s"]' % (KEY_ID[:9], KEY_ID[9:]), 'concat!("crates/", "ai-env-cli")',
         'let token = format!("probe-12-{}", "0".repeat(26));']),
    "padded-prefix": (
        ['format!("AKIA{}", "Q"%s(16))' % ".repeat", 'format!("sk-ant-oat01-{}", "%s")' % "filler"],
        ['format!("AKIA{}", random_alnum(16))', 'format!("sk-ant-oat01-{tail}")']),
    "repeated-block": (
        ['"%s".repeat(20)' % BLOCK, '"%s" * 8' % SHORT_BLOCK],
        ['"x".repeat(40)', '"%s".repeat(16)' % "wxyz", '"%s".repeat(16)' % "a1b2", '"%s".repeat(2)' % BLOCK]),
    "account-id": (
        ["arn:aws:iam::%s:role/ops" % made(12, DIGITS)],
        ["arn:aws:iam::123456789012:role/ops", "arn:aws:iam::111122223333:role/ops", "at 202612231200", made(13, DIGITS),
         "const LIMIT: u64 = 107374182400;", "137438953472 bytes"]),
    "public-address": (
        ["host = %s" % PUBLIC_HOST, "ssh ops@%s" % PUBLIC_HOST, "https://%s:8443/" % PUBLIC_HOST, "%s/32" % PUBLIC_HOST, "It is %s." % PUBLIC_HOST,
         '"127.0.0.1 localhost\\n%s relay"' % PUBLIC_HOST, '"\\t%s"' % PUBLIC_HOST, "to=https%%3A%%2F%%2F%s%%3A443" % PUBLIC_HOST],
        ["192.0.2.7, 198.51.100.7 and 203.0.113.7", "10.42.0.9 172.16.0.1 192.168.1.1", "127.0.0.1:8080", "0.0.0.0/0", "169.254.1.1",
         "dig @1.1.1.1", "198.0.0.0/8", "224.0.0.251", "release %s.1" % PUBLIC_HOST, "v%s" % PUBLIC_HOST, "300.%s" % PUBLIC_HOST,
         "tool_%s_arm64.deb" % PUBLIC_HOST]),
    "public-host": (
        [form % PUBLIC_HOST.replace(".", "-") for form in (
            "https://ec2-%s.eu-central-1.compute.amazonaws.com/", '"\\nec2-%s"', "to=https%%3A%%2F%%2Fec2-%s.compute-1.amazonaws.com",
            "relay_ec2-%s", "ec2-%s-relay", "EC2-%s.compute-1.amazonaws.com")],
        ["ec2-203-0-113-7.eu-central-1.compute.amazonaws.com", "an ec2-instance", "ec2-10-0-0-1"]),
    "public-octets": (
        [form % PUBLIC_HOST.replace(".", ", ") for form in (
            "Ipv4Addr::new(%s)", "std::net::Ipv4Addr::new( %s )", "IpAddr::from([%s])", "SocketAddr::from(([%s], 443))")],
        ["Ipv4Addr::new(203, 0, 113, 7)", "Ipv4Addr::new(127, 0, 0, 1)", "SocketAddr::from(([0, 0, 0, 0], 443))", "Ipv4Addr::new(a, b, c, d)",
         "Version::new(%s)" % PUBLIC_HOST.replace(".", ", ")]),
    "captured-id": (
        [uuid("run"), "i-0%s" % made(16, HEX)],
        ["00000000-0000-4000-8000-000000000001", "i-0123456789abcdef0"]),
    "hex": (
        ["rev %s" % made(40, HEX), '"line\\n%s"' % made(64, HEX), made(64, HEX, "upper").upper()],
        ["rev %s" % made(12, HEX), "a1" * 32, "image@sha256:%s" % made(64, HEX)]),
    "base64": (
        ["blob %s" % made(64), "blob %s==" % made(86), "v4.local.%s" % made(100)],
        ["src/Common/TemporaryValues/ForTests/Version2/WhichHoldsTheHelpers", "crates/ai-env-cli/tests/common/temp_values", "A" * 64]),
}

# The same for files: a name, and what is in it.
FILES = {
    "key-file": (
        ["server.pem", "deploy/id_ed25519", ".env", "prod.env", "db-password.txt", "known_hosts", "Pulumi.dev.yaml", ".netrc"],
        ["src/pem.rs", "identity.rs", ".env.example", ".npmrc", "tokens.md", "Pulumi.yaml"], "no value in it\n"),
    "binary": (["data.bin", "latin1.txt"], ["empty", "utf8.txt"], ""),
}
CONTENT = {"data.bin": b"text\0", "latin1.txt": "stra\u00dfe".encode("latin-1"), "utf8.txt": "stra\u00dfe\n".encode()}

COMMIT = made(40, HEX, "action")
WORKFLOW = f"""name: ci # pull_request_target is refused
on:
  pull_request:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{COMMIT} # v7.0.1
        with:
          ref: dev
          persist-credentials: false
      - uses: ./.github/actions/setup-rust # the tools
      - name: Check ${{{{ matrix.row }}}}
        env:
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: |
          echo "$TITLE" ${{{{ matrix.row }}}} ${{{{ github.sha }}}}
      - run: make check
        env:
          BRANCH: ${{{{ github.head_ref }}}}
"""
ISSUES = "    permissions:\n      issues: write\n    steps:"
# rule: (what is in WORKFLOW, what stands there instead, the lines where the rule finds it)
WORKFLOWS = {
    "action-pin": [(f"@{COMMIT} # v7.0.1", "@v7 # v7.0.1", [10]), (f"@{COMMIT} # v7.0.1", f"@{COMMIT}", [10]),
                   ("./.github/actions/setup-rust #", "docker://alpine:3 #", [14])],
    "checkout-credentials": [("persist-credentials: false", "persist-credentials: true", [10]),
                             ("          persist-credentials: false\n", "", [10])],
    "pull-request-target": [("  pull_request:", "  pull_request_target:", [3]),
                            ("on:\n  pull_request:", "on: [push, pull_request_target]", [2])],
    "permissions": [("permissions:\n  contents: read\n", "", [1]), ("  contents: read\n", "  contents: write\n", [1, 5]),
                    ("  contents: read\n", "  contents: read\n  packages: read\n", [1]),
                    ("    steps:", "    permissions: write-all\n    steps:", [9]), ("    steps:", ISSUES, [10])],
    "run-injection": [("github.sha", "github.event.issue.title", [19]), ("run: make check", "run: make ${{ inputs.target }}", [20]),
                      ('echo "$TITLE"', "echo ${{ env.TITLE }}", [19])],
}

VERSION = {"rust-toolchain.toml": '[toolchain]\nchannel = "1.2.3"\n', "Makefile": "MSRV ?= 1.1\nTOOLCHAIN ?= 1.2.3\n",
           "crates/ai-env-cli/src/bridge/doctor.rs": 'pub const EXPECTED_TOOLCHAIN: &str = "1.2.3";\n'}


def found(out: str) -> list[tuple[str, str]]:
    """Each finding's place and rule, in the order of the output."""
    lines = out.partition("guard: ")[0].splitlines()
    return [(place, rest.partition(": ")[0]) for place, _, rest in (line.partition(": ") for line in lines if not line.startswith("::"))]


class Case(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="guard-test.")
        self.addCleanup(shutil.rmtree, self.repo)
        # Nobody's git settings or ignored files, and no GITHUB_ACTIONS.
        self.env = {"PATH": os.environ["PATH"], "HOME": self.repo, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "AI_ENV_PRIVATE_NAMES": NAME}
        self.git("init", "-q")
        self.write({**VERSION, ".gitignore": "data/\n"})

    def git(self, *args: str) -> str:
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True).stdout

    def write(self, files: dict[str, str | bytes]) -> None:
        for path, text in files.items():
            path = os.path.join(self.repo, path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as file:
                file.write(text if isinstance(text, bytes) else text.encode())

    def guard(self, *args: str, status: int, timeout: float | None = None, **env: str) -> str:
        """What the guard prints. It ends with `status`, and it shows no value and no private name, nor 8 characters of one."""
        call = [sys.executable, "-I", "-B", SCRIPT, *args]
        done = subprocess.run(call, cwd=self.repo, env={**self.env, **env}, capture_output=True, text=True, timeout=timeout)
        out = done.stdout + done.stderr
        self.assertEqual(done.returncode, status, out)
        shown = [value for value in MADE if any(value[i : i + 8].lower() in out.lower() for i in range(len(value) - 7))]
        self.assertEqual(shown, [])
        self.assertEqual(done.stderr if status < 2 else done.stdout, "")
        return out


class Rules(Case):
    def test_every_rule_has_a_case(self):
        others = {"private-name", "toolchain", "stale-allowance"}
        self.assertEqual({*LINES, *FILES, *WORKFLOWS, *others}, set(guard.WHY))

    def test_lines(self):
        want = []
        for rule, (planted, near) in LINES.items():
            self.write({f"planted/{rule}/{i}.txt": f"the first line\n{line}\nthe last\n" for i, line in enumerate(planted)})
            self.write({f"near/{rule}/{i}.txt": f"{line}\n" for i, line in enumerate(near)})
            want += [(f"planted/{rule}/{i}.txt:2", rule) for i in range(len(planted))]
        out = self.guard(status=1)
        self.assertEqual(found(out), sorted(want))
        self.assertIn("planted/hex/0.txt:2: hex: 40 or more hex digits: a digest, a commit or a key (column 5)\n", out)
        counts = [f"  {rule} {len(planted)}" for rule, (planted, _) in sorted(LINES.items())]
        self.assertIn("\n".join([f" files, {len(want)} finding(s)", *counts, ""]), out)

    def test_a_value_in_the_line_below_its_name(self):
        self.write({"a.yaml": '- name: DB_PASSWORD\n  value: "%s"\n' % made(12), "a.py": 'API_TOKEN = (\n    "%s"\n)\n' % made(24),
                    **{f"{i}.py": "\n".join([f"DB_PASSWORD = {quotes}", made(12), quotes, ""]) for i, quotes in enumerate(['"""', "'''"])}})
        want = [("0.py:2", "password"), ("1.py:2", "password"), ("a.py:2", "credential"), ("a.yaml:2", "password")]
        self.assertEqual(found(self.guard(status=1)), want)

    def test_no_line_takes_long(self):
        """Each of these once took time that doubled with every part more."""
        folders, names = "".join(f"/{i}" for i in range(1, 100)), "_".join(f"A{i}" for i in range(1, 100))
        values = [folders + " x", folders + "-?", "{}" * 100 + " x", names + "!", "$(" * 100, 'a" + "' * 2000, "a', '" * 2000]
        for name in ("password", "client_secret", "auth_key"):
            self.write({f"{name}.txt": "".join(f'{name} = "{value}"\n' for value in values)})
        self.write({".github/workflows/long.yml": f"name: {'a' * 200_000}\n", ".npmrc": f"{'/' * 200_000}\n//{':' * 200_000}\n",
                    "urls.txt": "://a:" * 120_000 + "\n"})
        self.guard(status=1, timeout=20)

    def test_a_value_cut_over_lines(self):
        """It is found where its first piece stands, and what stands below in its own line."""
        self.write({"a.rs": 'let id = concat!(\n    "%s",\n    "%s",\n);\nlet id = "%s" + "%s";\n' % ((KEY_ID[:9], KEY_ID[9:]) * 2)})
        out = self.guard(status=1)
        self.assertEqual(found(out), [("a.rs:2", "split-literal"), ("a.rs:5", "split-literal")])
        self.assertEqual(re.findall(r"\(column (\d+)\)", out), ["6", "11"])
        self.write({"a.rs": 'let id = concat!(\n    "%s", // the "first" part\n    "%s",\n);\n' % (KEY_ID[:9], KEY_ID[9:]),
                    "a.py": 'id = ("%s"  # the "first" part\n      "%s")\n' % (KEY_ID[:9], KEY_ID[9:])})
        self.assertEqual(found(self.guard(status=1)), [("a.py:1", "split-literal"), ("a.rs:2", "split-literal")])

    def test_files(self):
        want = []
        for rule, (planted, near, text) in FILES.items():
            self.write({f"{rule}/{side}/{name}": CONTENT.get(name, text) for side, names in enumerate((planted, near)) for name in names})
            want += [(f"{rule}/0/{name}", rule) for name in planted]
        self.assertEqual(sorted(found(self.guard(status=1))), sorted(want))

    def test_a_login_in_npmrc(self):
        """Any value of these names is one there, also one without a digit, which elsewhere would be a word."""
        word = made(20, LOWER)
        lines = [f"//registry.example.com/:_authToken={word}", f"_auth={word}", f"  //registry.example.com/npm/:_password = {word}",
                 f"//registry.example.com/:username={word}", f"//registry.example.com/:keyfile=/etc/{word}",
                 f'"//registry.example.com/:_authToken" = "{word}"', f"'_auth'={word}", f"_auth[]={word}",
                 f"#//registry.example.com/:_authToken={word}", f"; _password={word}", f"_auth=${{NPM_AUTH}}{word}", f"_auth=${{NPM_AUTH:-{word}}}"]
        near = ["min-release-age=7", "//registry.example.com/:_authToken=${NPM_TOKEN}", '_auth = "${NPM_AUTH}"', "; _auth=", "save-exact=true",
                "_auth=${NPM_AUTH} ; from CI", "_auth=${NPM_AUTH} # from CI", "//registry.example.com/:_authToken=${NPM_TOKEN?}",
                "# username = who you are", "; cert=the file"]
        self.write({"mark/.npmrc": f"\ufeff//registry.example.com/:_authToken={word}\n"})
        self.assertEqual(found(self.guard(status=1)), [("mark/.npmrc:1", "credential")])
        self.write({"mark/.npmrc": "", "infra/.npmrc": "\n".join([*lines, *near, ""]), "near.npmrc.md": "\n".join([*near, ""])})
        self.assertEqual(sorted({place for place, _ in found(self.guard(status=1))}), sorted(f"infra/.npmrc:{n}" for n in range(1, len(lines) + 1)))

    def test_workflows(self):
        want = []
        for i, (rule, old, new, lines) in enumerate((rule, *change) for rule, changes in WORKFLOWS.items() for change in changes):
            self.assertEqual(WORKFLOW.count(old), 1, old)
            self.write({f".github/workflows/{i}.yml": WORKFLOW.replace(old, new)})
            want += [(f".github/workflows/{i}.yml:{line}", rule) for line in lines]
        action = "runs:\n  using: composite\n  steps:\n    - run: make $TARGET\n      env:\n        TARGET: ${{ inputs.target }}\n"
        self.write({".github/workflows/ci.yml": WORKFLOW, ".github/workflows/security-audit.yml": WORKFLOW.replace("    steps:", ISSUES),
                    ".github/actions/good/action.yml": action,
                    ".github/actions/bad/action.yaml": action.replace("$TARGET\n", "${{ inputs.target }}\n")})
        self.assertEqual(sorted(found(self.guard(status=1))), sorted([*want, (".github/actions/bad/action.yaml:4", "run-injection")]))

    def test_toolchain(self):
        self.guard(status=0)
        self.write({"Makefile": VERSION["Makefile"].replace("1.2.3", "1.2.4"), "crates/ai-env-cli/src/bridge/doctor.rs": "\n"})
        out = self.guard(status=1)
        self.assertEqual(found(out), [("Makefile:2", "toolchain"), ("crates/ai-env-cli/src/bridge/doctor.rs", "toolchain")])
        self.assertIn("(1.2.4 here, 1.2.3 there)", out)

    def test_the_push_reviews_tripwires(self):
        """`ai-env box review` refuses a push that holds one of these: the guard finds a sample of each before."""
        with open(os.path.join(ROOT, "crates/ai-env-cli/src/bridge/scan.rs"), encoding="utf-8") as file:
            table = file.read().partition("pub const DEFAULT_RULES")[2].partition("\n];")[0]
        tripwires = re.findall(r'^    \("([a-z-]+)", *"((?:[^"\\]|\\.)+)"\),$', table, re.M)
        self.assertEqual(f"[(&str, &str); {len(tripwires)}]", table.split(" = ")[0].lstrip(": "))
        planted = [line for lines, _ in LINES.values() for line in lines]
        for name, pattern in tripwires:
            self.assertTrue(any(re.search(pattern.replace("\\\\", "\\"), line) for line in planted), f"no line above holds a {name}")

    def test_the_guard_and_its_tests_are_clean(self):
        for name in ("guard.py", "test_guard.py"):
            with open(os.path.join(os.path.dirname(SCRIPT), name), "rb") as file:
                self.write({f"scripts/ci/{name}": file.read()})
        self.guard(status=0)


class Names(Case):
    def test_a_name_in_a_line_and_in_a_path(self):
        self.write({"notes.txt": f"nothing\nthe {NAME.upper()}-host\n", f"docs/{NAME}.md": f"{NAME}\n", "near.txt": NAME[:-1]})
        number = self.git(*guard.LISTING).splitlines().index(f"docs/{NAME}.md") + 1
        out = self.guard(status=1, AI_ENV_PRIVATE_NAMES=f"no-such-name\n{NAME}\n")
        self.assertEqual(sorted(found(out)), sorted([(f"file #{number}", "private name #2"), (f"file #{number}:1", "private name #2"),
                                                     ("notes.txt:2", "private name #2")]))
        self.assertIn("File #N is line N of: git ls-files ", out)

    def test_other_spellings_of_a_name(self):
        """Its parts joined by any sign or by none; a word that holds one part is another word."""
        one, two = made(5, LOWER, "one"), made(4, LOWER, "two")
        same = [f"{one}-{two}", f"{one}_{two}", f"{one}.{two}", f"{one} {two}", one + two,
                one.title() + two.title(), f"{one}_{two}_URL".upper()]
        self.write({f"{i}.txt": f"use {name};\n" for i, name in enumerate(same)} | {"near.txt": f"{one}--{two} {one} {two[:-1]}\n"})
        out = self.guard(status=1, AI_ENV_PRIVATE_NAMES=f"{one}-{two}")
        self.assertEqual(found(out), [(f"{i}.txt:1", "private name #1") for i in range(len(same))])

    def test_where_the_names_come_from(self):
        self.write({"notes.txt": f"{NAME}\n"})
        for given in ("", " \n", ",\n"):
            out = self.guard(status=2, AI_ENV_PRIVATE_NAMES=given)
            self.assertTrue("Set AI_ENV_PRIVATE_NAMES" in out and guard.NAMES in out, out)
        self.write({guard.NAMES: f"\ufeff{NAME}, no-such-name\r\n"})
        self.assertEqual(found(self.guard(status=1, AI_ENV_PRIVATE_NAMES="")), [("notes.txt:1", "private name #1")])
        self.assertEqual(found(self.guard(status=0, AI_ENV_PRIVATE_NAMES="no-such-name")), [])
        self.assertEqual(found(self.guard(status=1, AI_ENV_PRIVATE_NAMES=f"\ufeff{NAME}")), [("notes.txt:1", "private name #1")])


class Allowances(Case):
    def allow(self, text: str) -> None:
        self.write({guard.ALLOWED: text})

    def test_suggested_entries_allow_what_was_found(self):
        planted = f"token: {LINES['vendor-token'][0][0]}\n"
        self.write({"a.txt": f"{planted}  {planted}", "b.bin": b"\0"})
        entries = self.guard("--suggest-allow", status=0)
        self.assertEqual((entries.count("[[allow]]"), entries.count('reason = ""')), (2, 2))
        self.allow(entries)
        self.assertIn(f"{guard.ALLOWED}:2: the entry has no reason", self.guard(status=2))
        entries = entries.replace('reason = ""', 'reason = "a test"')
        self.allow(entries)
        self.guard(status=0)

        self.write({"a.txt": planted.replace("token", "the token"), "b.bin": b"\0\0"})
        stale = [(f"{guard.ALLOWED}:{line}", "stale-allowance") for line in (2, 9)]
        self.assertEqual(found(self.guard(status=1)), [("a.txt:1", "vendor-token"), ("b.bin", "binary"), *stale])

    def test_a_value_cut_over_lines_is_allowed_as_a_whole(self):
        cut = 'let id = concat!(\n    "%s",\n    "%s",\n);\n'
        self.write({"a.rs": cut % (KEY_ID[:9], KEY_ID[9:])})
        self.allow(self.guard("--suggest-allow", status=0).replace('""', '"a test"'))
        self.guard(status=0)
        self.write({"a.rs": cut % (KEY_ID[:9], OTHER_ID[9:])})  # only the second line changed
        self.assertEqual(found(self.guard(status=1)), [("a.rs:2", "split-literal"), (f"{guard.ALLOWED}:2", "stale-allowance")])

    def test_an_entry_twice(self):
        self.write({"b.bin": b"\0"})
        entry = self.guard("--suggest-allow", status=0).replace('""', '"a test"')
        self.allow(entry + entry)
        self.assertEqual(found(self.guard(status=1)), [(f"{guard.ALLOWED}:9", "stale-allowance")])

    def test_refused_entries(self):
        total = hashlib.sha256(b"").hexdigest()
        good = {"path": "a.txt", "rule": "hex", "line_sha256": total, "reason": "a test"}
        refused = [{"rule": "none"}, {"rule": "private-name"}, {"rule": "toolchain"}, {"path": None}, {"line_sha256": "short"},
                   {"file_sha256": total}, {"reason": " "}, {"until": "2099"}]
        for change in refused:
            with self.subTest(change):
                entry = {key: value for key, value in {**good, **change}.items() if value is not None}
                self.allow("[[allow]]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in entry.items()))
                self.assertIn(f"{guard.ALLOWED}:1: the entry ", self.guard(status=2))
        for text in ("[[allow]\n", 'allow = [{path = "a.txt"}]\n', "allow = 1\n"):
            self.allow(text)
            self.assertIn(f"cannot check: {guard.ALLOWED}: ", self.guard(status=2))


class Output(Case):
    def test_annotations_on_github(self):
        self.write({"a.txt": f"\n{LINES['jwt'][0][0]}\n", "b,c.bin": b"\0", f"{NAME}.md": ""})
        out = self.guard(status=1, GITHUB_ACTIONS="true")
        self.assertEqual([line for line in out.splitlines() if line.startswith("::")], [
            "::error file=a.txt,line=2::jwt: a JWT or JWE, or the start of one (column 1)",
            "::error file=b%2Cc.bin::binary: no text: a review cannot read it",
            "::error::private name #1"])

    def test_explain(self):
        out = self.guard("--explain", status=0, AI_ENV_PRIVATE_NAMES="")
        self.assertEqual(re.findall(r"^([a-z0-9-]+): .+\.\n  Instead: .+\.\n", out, re.M), list(guard.WHY))
        one = self.guard("--explain", "hex", status=0)
        self.assertTrue(one in out and one.startswith("hex: ") and one.count("\n") == 2, one)
        self.assertIn("no rule is called hexx", self.guard("--explain", "hexx", status=2))

    def test_which_files_it_reads(self):
        value = LINES["age-key"][0][0]
        self.write({"data/ignored.txt": value, "deleted.txt": value, "mended.txt": value, "sub/dir/new.txt": value})
        self.git("add", "deleted.txt", "mended.txt")
        self.write({"mended.txt": "no value\n"})
        os.remove(os.path.join(self.repo, "deleted.txt"))
        os.symlink(f"../{value}", os.path.join(self.repo, "link"))
        # The next commit takes what is staged, whatever stands here now.
        want = [(f"{name}:1", "age-key") for name in ("deleted.txt", "link", "mended.txt", "sub/dir/new.txt")]
        self.assertEqual(found(self.guard(status=1)), want)
        self.repo = os.path.join(self.repo, "sub")
        self.assertEqual(found(self.guard(status=1)), want, "from a subdirectory")
        self.git("add", "--all", "..")
        self.assertEqual(found(self.guard(status=1)), want[1:2] + want[3:], "staged again")

    def test_no_repository(self):
        with tempfile.TemporaryDirectory(prefix="guard-test.") as empty:
            self.addCleanup(setattr, self, "repo", self.repo)
            self.repo = empty
            self.assertIn("cannot check: git rev-parse: ", self.guard(status=2))


if __name__ == "__main__":
    unittest.main()

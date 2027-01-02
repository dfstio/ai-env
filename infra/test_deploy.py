"""Tests of deploy.py, with a stand-in for Pulumi: no network, no AWS, no stack."""
import os
import pty
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import deploy  # noqa: E402

PULUMI = r"""#!/bin/sh
test -t 0 && test -t 1 || { echo "no terminal"; exit 9; }
echo "pulumi $*, in $(basename "$PWD"), $(stty size)"
printf '\033[1m+ vpc\033[0m arn:aws:iam::123456789012:role/a 10.42.0.20 [2001:db8::20]:7443\n'
printf 'Do you want to perform this update? '
trap 'sleep 1; echo "the step ended, the state is written"; exit 1' INT
read -r answer
test "$answer" != slow || while :; do sleep 0.1; done
echo "answer: $answer"
test "$answer" = yes || exit 1
test -z "$KILLED" || kill -TERM $$
exit 3
"""


class Deploy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / "infra").mkdir()
        (self.root / "bin").mkdir()
        shutil.copy(HERE / "deploy.py", self.root / "infra")
        (self.root / "bin/pulumi").write_text(PULUMI)
        (self.root / "bin/pulumi").chmod(0o755)

    def start(self, answer: bytes, *args: str, stop=None, **env: str) -> tuple[int, str]:
        """Runs it in a terminal and types `answer` when it is asked. Its exit code, and what the terminal showed."""
        pid, terminal = pty.fork()
        if pid == 0:
            os.execve(sys.executable, [sys.executable, "-I", str(self.root / "infra/deploy.py"), *args], os.environ | env | {"PATH": f"{self.root}/bin:{os.environ['PATH']}"})
        shown = b""
        while True:
            try:
                data = os.read(terminal, 4096)
            except OSError:
                break
            if not data:
                break
            shown += data
            if answer and b"perform this update? " in shown:
                os.write(terminal, answer)
                answer = b""
            if stop and b"slow" in shown:
                time.sleep(0.3)
                stop(pid, terminal)
                stop = None
        os.close(terminal)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), shown.decode()

    def test_pulumi_asks_in_the_terminal_and_its_exit_code_and_a_masked_copy_stay(self):
        code, shown = self.start(b"yes\r", "up", "--stack", "dev")
        self.assertEqual(code, 3, shown)
        self.assertIn("pulumi up --diff --stack dev, in infra", shown)
        self.assertIn("\x1b[1m+ vpc\x1b[0m arn:aws:iam::123456789012:role/a 10.42.0.20 [2001:db8::20]:7443", shown)
        copy = (self.root / "target/infra/up.txt").read_text()
        self.assertIn("\n+ vpc arn:aws:iam::<account>:role/a <ipv4> [<ipv6>]:7443\n", copy)
        self.assertIn("answer: yes", copy)
        code, shown = self.start(b"no\r", "up")
        self.assertEqual(code, 1, shown)
        code, shown = self.start(b"yes\r", "preview", "--refresh", KILLED="1")
        self.assertEqual(code, 128 + 15, shown)
        self.assertIn("pulumi preview --diff --refresh", (self.root / "target/infra/preview.txt").read_text())

    def test_ctrl_c_lets_pulumi_end_by_itself(self):
        key = lambda _, terminal: os.write(terminal, b"\x03")  # noqa: E731
        for stop in (key, lambda pid, _: os.killpg(pid, signal.SIGINT)):
            code, shown = self.start(b"slow\r", "up", stop=stop)
            self.assertEqual(code, 1, shown)
            self.assertIn("the step ended, the state is written", shown)
            self.assertIn("the step ended, the state is written", (self.root / "target/infra/up.txt").read_text())

    def test_only_the_two_words(self):
        for args in ([], ["destroy"], ["--yes"]):
            r = subprocess.run([sys.executable, "-I", str(self.root / "infra/deploy.py"), *args], capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout), (2, ""), args)
            self.assertIn("usage: deploy.py preview|up", r.stderr)

    def test_what_is_masked_and_what_is_not(self):
        for text, want in (
            ("arn:aws:lambda:eu-central-1:123456789012:microvm-image:a", "arn:aws:lambda:eu-central-1:<account>:microvm-image:a"),
            ("bucket-123456789012", "bucket-<account>"),
            ("cidr 10.42.2.20/32, 0.0.0.0/0", "cidr <ipv4>/32, <ipv4>/0"),
            ("::/0 2001:db8:1234:5602::20/128 ::1 fe80::1", "<ipv6>/0 <ipv6>/128 <ipv6> <ipv6>"),
            ("[::ffff:192.0.2.1]:443", "[<ipv6>]:443"),
            ('"somebody.else+x@mail.example.com"', '"<email>"'),
            ("\x1b[38;5;2m~ \x1b[0mname\x1b]0;title\x07\r\n", "~ name\n"),
            ("\x1b7\x1b8up...a\b \bb\b \b" + "\b \b" * 5 + "    + vpc\r\n", "    + vpc\n"),
        ):
            self.assertEqual(deploy.masked(text), want)
        for same in ("urn:pulumi:dev::ai-env::aws:ec2/vpc:Vpc::ai-env-egress", "12:50:31", "version 7.10.0", "1234567890123", "sha256 0123456789abcdef", "dev::ai-env"):
            self.assertEqual(deploy.masked(same), same)


if __name__ == "__main__":
    unittest.main()

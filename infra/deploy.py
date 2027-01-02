#!/usr/bin/env python3
"""Start Pulumi on the stack, in this terminal, and keep a copy of what it says.

    deploy.py preview|up [Pulumi's own options ...]      (make preview, make deploy)

Pulumi decides, asks and deploys; this checks nothing and answers nothing. The keys and the stack's passphrase are in the
environment already (infra.mk). The copy is target/infra/preview.txt or up.txt, as the terminal showed it at the end, with every account
number, IP address and email address masked, so that it can be shown to somebody. It is there after a failure too. The exit
code is Pulumi's. Ctrl-C goes to Pulumi, which ends the step that it is in, writes its state and stops; this waits for it.
"""
import ipaddress
import os
import pty
import re
import shutil
import signal
import sys
from pathlib import Path

INFRA = Path(__file__).resolve().parent
OUT = INFRA.parent / "target" / "infra"
# What a terminal obeys and does not show: colours, cursor movements, titles.
ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[0-9@-Z\\^_=>])")
IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
MASKS = (
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "<email>"),
    (re.compile(r"(?<!\d)\d{12}(?!\d)"), "<account>"),
    (re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"), "<ipv4>"),
)


def ipv6(found: re.Match) -> str:
    """Only what is an address: a URN and a time have colons too."""
    try:
        ipaddress.IPv6Address(found[0])
    except ValueError:
        return found[0]
    return "<ipv6>"


def shown(line: str) -> str:
    """A line as it stands at the end: Pulumi goes back over what turns while it works."""
    cells: list[str] = []
    at = 0
    for c in line:
        if c in "\b\r":
            at = max(0, at - 1) if c == "\b" else 0
        else:
            cells[at : at + 1] = [c]
            at += 1
    return "".join(cells).rstrip()


def masked(text: str) -> str:
    text = IPV6.sub(ipv6, "\n".join(shown(line) for line in ESCAPES.sub("", text).split("\n")))
    for pattern, word in MASKS:
        text = pattern.sub(word, text)
    return text


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("preview", "up"):
        print("usage: deploy.py preview|up [Pulumi's own options ...]", file=sys.stderr)
        return 2
    copy, said, pulumi = OUT / f"{argv[0]}.txt", [], []
    copy.unlink(missing_ok=True)

    def read(terminal: int) -> bytes:
        pulumi[:] = [terminal]
        if data := os.read(terminal, 4096):
            said.append(data)
            return data
        raise OSError("closed")  # Pulumi has ended. The pty module of macOS's own Python would wait for more.

    def stop(*_: object) -> None:
        for terminal in pulumi:
            os.write(terminal, b"\x03")

    # The key itself comes through as a character. Who sends the signal instead would else end this program alone, and Pulumi
    # with it, in the middle of a step: its lock stays and what it made is not in its state.
    signal.signal(signal.SIGINT, stop)
    # Pulumi asks only in a terminal. So it gets one of its own, as large as this one, between this one and the copy.
    size = shutil.get_terminal_size()
    os.chdir(INFRA)
    try:
        status = pty.spawn(["/bin/sh", "-c", f'stty rows {size.lines} columns {size.columns}; exec pulumi "$@"', "sh", argv[0], "--diff", *argv[1:]], read)
    finally:
        pulumi.clear()
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(masked(b"".join(said).decode("utf-8", "replace")), encoding="utf-8")
    print(f"deploy.py: {copy.relative_to(INFRA.parent)} has a copy of this, with accounts and addresses masked")
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

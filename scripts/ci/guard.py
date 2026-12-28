#!/usr/bin/env -S python3 -I
"""Refuses secret-looking values, private names, unpinned actions and a second toolchain version: make guard.

    guard.py                    check every file that git tracks or would add, in the repository around this directory:
                                its text here and, where another one is staged, that too; it does not read commits
    guard.py --explain [RULE]   what a rule finds and what to do instead; without RULE, every rule
    guard.py --suggest-allow    entries for guard-allowed.toml for what is found, each waiting for its reason

It prints one line per finding, never the value and never the name, then a count per rule. The private names come from
AI_ENV_PRIVATE_NAMES or, without it, from data/ci/private-names.txt (gitignored): one per line or separated by commas.
What may stay is in guard-allowed.toml, by its path, its rule and the SHA-256 of its line, trimmed (of all its lines, for a
value cut over several), or of the whole file.
Exit status: 0 clean; 1 findings; 2 cannot check.
"""

from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
from typing import Callable, Iterator, NamedTuple

try:
    import tomllib
except ModuleNotFoundError:
    print("guard: needs Python 3.11 or newer (tomllib)", file=sys.stderr)
    sys.exit(2)

ALLOWED = "scripts/ci/guard-allowed.toml"
NAMES = "data/ci/private-names.txt"
LISTING = ("ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate")


class Cannot(Exception):
    pass


# ---- a value, or made up on purpose

def span(m: re.Match) -> tuple[int, int]:
    """Where the value is in a match: its first group that took part, or all of it."""
    return next((m.span(g) for g in range(1, m.re.groups + 1) if m[g]), m.span())


def random_hex(value: str) -> bool:
    """Not a block repeated, nor a run or a sequence, up or down (0123…, a1b2c3…): a placeholder is one of those."""
    h = value.lower().replace("-", "")
    if any(len(h) >= 2 * n and h == (h[:n] * len(h))[: len(h)] for n in (1, 2, 4, 8, 16)):
        return False
    steps = max(sum(any(a == d[i] or a + d[i] in "01234567890 9abcdefa f0" for a in d[max(i - 2, 0) : i]) for i in range(1, len(d)))
                for d in (h, h[::-1]))
    return len(set(h)) >= 8 and steps < 0.5 * (len(h) - 1)


def random_text(value: str) -> bool:
    """Of all three kinds, many different characters and few words: a path and a CamelCase name are made of words."""
    if not all(re.search(kind, value) for kind in ("[a-z]", "[A-Z]", "[0-9]")) or len(set(value)) < min(18, 0.6 * len(value)):
        return False
    words = [w for w in re.split(r"[^A-Za-z]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", value) if w]
    letters = sum(map(len, words))
    return letters >= 8 and sum(len(w) for w in words if len(w) >= 4) / letters < 0.6


def account(m: re.Match) -> bool:
    """Not the documentation's, not made of three digits (111122223333), not a time (YYYYMMDDhhmm), not a size in GiB."""
    time = re.fullmatch(r"(19|20)\d\d(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([01]\d|2[0-3])[0-5]\d", m[0])
    return m[0] != "123456789012" and not m[0].startswith("000000") and len(set(m[0])) > 3 and not time and int(m[0]) % 2**30 != 0


# The addresses that everybody knows, which the network tests ask or refuse: three public resolvers, one more with its
# second, example.com, the usual made-up one, and the first behind two private ranges.
KNOWN = {"1.1.1.1", "9.9.9.9", "208.67.222.222", "8.8.8.8", "8.8.4.4", "93.184.215.14", "1.2.3.4", "172.32.0.1", "100.128.0.1"}


def address(m: re.Match) -> bool:
    """Not private, reserved or the documentation's; nor a network's own (198.0.0.0), which no host has."""
    written = ".".join(re.findall(r"\d+", m[0])[-4:])  # behind Ipv4Addr, say
    try:
        found = ipaddress.IPv4Address(written)
    except ValueError:  # 01.2.3.4
        return False
    return found.is_global and not found.is_multicast and written not in KNOWN and not written.endswith(".0.0")


# What stands where a value comes when it runs, or where a redactor took one out: <word>, {}, ${NAME}, $(command), $NAME,
# %s. A quote inside ${ or $( cuts it off.
HOLE = r"""(?:<[^<>]*>|\$?\{[^{}]*\}|\$\([^()]*\)|\$[({][^(){}]*$|\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+)\b|%s|\[(?:redacted|masked)[^\[\]]*\])"""
HOLES = re.compile(rf"(?:{HOLE}|[^A-Za-z0-9\x80-\xff]|\xe2[\x80\x81][\x80-\xbf])*+")  # UTF-8 as Latin-1: … and • are signs
# A path, a file, a variable, the scope of an AWS signature: a name, not a value.
NAMED = re.compile(rf"""(?:{HOLE}|~|\.\.?)?(?:/(?:[a-z0-9_.@-]+|[A-Z][a-z]+|[A-Z0-9_]+)(?=/|$))++/?
    | (?i:[a-z0-9_./-]+\.(?:env|toml|json|rs|sh|md|txt)) | [A-Z]+[0-9]*(?:_(?:[A-Z]+[0-9]*|[0-9]+))+=? | .*aws4_request.*""", re.X)
# Code, up to the first space in it: `base64::Text,`, `config.password(`, `random_word(8),`.
CODE = re.compile(r"""[&*]*(?: (?:\w+::)+\w+\W* | \w+(?:(?:::|\.)\w+)+!?[(<\[{].*
    | (?:[a-z_]{3}|[A-Z][a-z]{2}|[A-Z][A-Z0-9]*_)\w*(?:::)?!?[(<\[{](?:["'].*|.*[,;(){}\[\]?>]) )""", re.X)


def written(value: str) -> bool:
    """More than placeholders, and no name."""
    return not HOLES.fullmatch(value) and not NAMED.fullmatch(value)


def no_word(value: str) -> bool:
    """It has a digit, a sign between letters, or a case that changes too often."""
    changes = len(re.findall("(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", value))
    return bool(re.search("[0-9]|[A-Za-z][!#%^&*?~]+[A-Za-z]", value)) or changes > 0.25 * len(re.findall("[A-Za-z]", value))


def unquoted(m: re.Match) -> bool:
    """Neither code nor a word. Behind NAME= a sign between words is enough."""
    value, whole = m.string[slice(*span(m))], m.string[m.start() : span(m)[1]]
    rest = re.sub(HOLE, "", value)
    odd = no_word(rest) and re.search("[A-Za-z]", rest) and not CODE.fullmatch(value)
    return bool(odd or re.fullmatch("[A-Z0-9_]+=(?=.{10}).*[-+/].*", whole)) and written(value.rstrip(",;:.)]}"))


def password(m: re.Match) -> bool:
    """MYSQL_PWD is refused with any value, as the review before a push refuses it. What a call is given may be a word."""
    value = m.string[slice(*span(m))]
    if m["bare"] or m["call"] is not None:
        return unquoted(m)
    if m["short"] is not None:
        return len(value) >= 8 and not re.search(r"\s", value) and no_word(value) and written(value)
    return value == m[0] or len(value) >= 3 and written(value)


def url(m: re.Match) -> bool:
    """Behind a plain user any password, as the review before a push has it; else more than a placeholder."""
    return not m["pw"] or written(m["pw"]) or bool(re.match(r"://[\w.~%!$&'()*+,;=-]+:[\w.~%!$&'()*+,;=:^{|}\[\]-]+@", m[0]))


def user_and_password(value: str) -> bool:
    """What HTTP Basic sends: base64, with a colon in it."""
    try:
        return b":" in base64.b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        return False


def of_two_kinds(value: str) -> bool:
    """Digits and letters of one case, as base32 and many generators write them."""
    return bool(re.fullmatch(r"(?=(?:.*[0-9]){3})(?=.*[A-Za-z])(?:[A-Z0-9]{16,}|[a-z0-9]{16,})=*", value))


def credential(m: re.Match) -> bool:
    """Not a word, a short id, a time, a URL or the name of a header, a flag, a profile, a file or a variable. Hex digits, and
    whatever stands under a name that often means something else (key, auth), only when it looks random."""
    value = re.sub(r"(?:\\[nrt])+$", "", m.string[slice(*span(m))])
    if m["basic"]:
        return user_and_password(value)
    if m["pair"] is not None and not re.search(r'(?:\("(?:[Xx]-[\w-]*|\w*)|"--[\w-]*)$', m.string[max(m.start() - 60, 0) : m.start()]):
        return False  # a list of names
    # As a password, or in Secret::new, 12 hex digits are enough. Elsewhere fewer than 20 are an id.
    digits = re.fullmatch("[0-9A-Fa-f]{%d,}" % (12 if re.match(rf"{PASS}|\w+::", m[0]) else 20), value)
    if digits or m["other"]:
        return random_hex(value) if digits else random_text(value) or of_two_kinds(value)
    if m["long"] is not None:
        return len(value) >= 16 and not re.search(r"\s", value) and (random_text(value) or of_two_kinds(value))
    if re.fullmatch(r"(?i:[0-9a-f-]+|[x-]-[a-z-]+|profile:[a-z-]+|\d{4}-\d\d-\d\dT[\d:.]+Z|(?:arn:|[a-z][a-z0-9+.-]*://).*)", value):
        return False
    if m["bare"] or m["line"]:
        return unquoted(m)
    if len(value) < (10 if m["pair"] is None else 8) or re.search(r"\s|\\[nrt]", value) or not written(value):
        return False
    rest = re.sub(HOLE, "", value)
    return no_word(rest) or rest == value and bool(re.search("[-+/=]", value))


def mixed_block(m: re.Match) -> bool:
    """Of two kinds, and repeated to a credential's length; a block of hex digits stands for a digest."""
    block, times = m["block"] or "", int(m["times"] or 0)
    mixed = re.search("[A-Z].*[a-z0-9+/_-]|[a-z0-9+/_-].*[A-Z]|[a-z].*[0-9]|[0-9].*[a-z]", block)
    return not block or bool(mixed and len(block) * times >= 16 and not re.fullmatch("[0-9a-f]+", block))


def fixed_key(m: re.Match) -> bool:
    """`[u8; 32]` is a type, and zeros under a key's name are a buffer to be filled."""
    fill = m["fill"] or "1"
    return not re.fullmatch("[iu](8|16|32|64|size)|bool|char", fill) and not (m["name"] and re.fullmatch("0(x0+)?(_?u8)?", fill))


# What may stand between the bracket of a call and one of its arguments: brackets that close again, two deep.
INSIDE = r"(?:[^()\[\]] | [(\[](?:[^()\[\]] | [(\[][^()\[\]]*[)\]])*[)\]])*"
CALLED = re.compile(rf"(?:format!|concat!|write!|writeln!|print!|println!|join)\s*\(\s*[\[(]?{INSIDE}$ | \+=?\s*&?$", re.X)
OWNED = r"(?:\.(?:to_string|to_owned|into)\(\)|\))*"
ADDED = re.compile(rf"{OWNED}\s*\+")
LIST, LIST_JOINED = re.compile(rf"\[{INSIDE}$", re.X), re.compile(rf"{INSIDE}\]\s*\.(?:concat|join)\(", re.X)


def joined(text: str, start: int, end: int) -> bool:
    """What stands there is added to something, an argument of format! or concat!, or in a list that is joined."""
    before = text[max(start - 1500, 0) : start]
    listed = LIST.search(before) and LIST_JOINED.match(text, end, end + 1500)
    return bool(CALLED.search(before) or ADDED.match(text, end) or listed)


# Literals side by side or added to one another, then literals with commas between them or behind a % or .format(, and the call around
# either. Between two pieces there may be a comment; before one the b, r or f of its kind.
LITERAL = r"""(?<!\\)(?:"(?:[^"\\\n]|\\[\s\S])*"|'(?:[^'\\\n]|\\[\s\S])*')"""
GAP = r"""(?:\s|//[^\n]*\n|\#(?!["'])[^\n]*\n|/\*[^*]*\*/)*+"""
KIND = r"[A-Za-z]{0,2}\#*"
ADDITION = re.compile(rf"{LITERAL}((?:\#*{OWNED}+{GAP}(?:\+{GAP})?&?(?:String::from\()?{KIND}{LITERAL})*)")
SERIES = re.compile(rf"{LITERAL}((?P<filled>(?:\s*%\s*\(?|\.format\()\s*{KIND}{LITERAL})?(?:\#*{GAP},{GAP}{KIND}{LITERAL}(?!\.repeat))*)")
PIECE = re.compile(rf"""{LITERAL}|//[^\n]*|(?<!["'\#])\#(?!["'\#])[^\n]*|/\*[^*]*\*/""")
OPEN = re.compile(rf"""(?:(?:(?:"(?P<by>[^"\\\n]{{0,3}})"|'(?P<By>[^'\\\n]{{0,3}})')\.join|concat!|format!)\s*\(\s*[\[(]?
    | (?<![\w!>])[(\[])\s*{KIND}$""", re.X)
JOINED_BY = re.compile(r"""\#*\s*,?\s*\]\s*\.join\(\s*["']([^"'\\\n]{0,3})["']""")


def glue(text: str, literals: re.Pattern, last: dict[int, int]) -> str:
    """The text with each value that is cut into literals as one, with blanks for the call around them. It stands where its
    first piece does, and every line keeps its number: `last` learns in which line a value ends that starts in an earlier one."""
    parts, done = [], 0
    for m in literals.finditer(text):
        if not (m[1] or "\\\n" in m[0]) or literals is SERIES and not (m["filled"] or joined(text, *m.span())):
            continue
        opened = OPEN.search(text, max(m.start() - 40, done), m.start())
        start = opened.start() if opened else m.start()
        after = JOINED_BY.match(text, m.end())
        by = (after[1] if after else opened and (opened["by"] or opened["By"])) or ""
        rest = iter([piece[1:-1] for piece in PIECE.findall(m[0]) if piece[0] in "\"'"])
        whole = by.join([re.sub(r"\{\w*\}|%s", lambda hole: next(rest, hole[0]), next(rest)), *rest])
        whole = m[0][0] + re.sub(r"\\\n\s*", "", whole) + m[0][0]
        parts += [text[done:start], re.sub(".", " ", text[start : m.start()]), whole, "\n" * m[0].count("\n")]
        done = m.end()
        if "\n" in m[0]:
            first = text.count("\n", 0, m.start()) + 1
            last[first] = max(last.get(first, 0), first + m[0].count("\n"))
    return "".join(parts) + text[done:]


# ---- the rules

class Rule(NamedTuple):
    name: str
    why: str  # the sentence that each finding shows
    instead: str
    pattern: str = ""
    real: Callable[[re.Match], bool] | None = None  # tells a value from what only has its shape
    at: str = ""  # the words a match starts with, in lower case; it ends within 2000 characters
    run: tuple = ()  # or the bytes it is made of and how many of them: to try a pattern everywhere takes too long


MADE = "Make it when the test runs, with the helpers of crates/ai-env-cli/tests/common/temp_values.rs: "
# What a vendor's value starts with. A literal is cut behind it, or a filler put there, to pass for no value.
HEAD = r"""(?:sk-ant-(?:[a-z0-9]+-)? | (?:AKIA|ASIA)(?:FAKE)? | gh[pousr]_ | github_pat_ | xox[a-z]- | eyJ
           | age1(?:[a-z0-9]+1)? | AGE-(?:SECRET-KEY|PLUGIN)-(?:[A-Z0-9]+-)*1?)"""
SECRET, OTHER = "(?i:token|secret|bearer|credential|api[_-]?key|access[_-]?key)", "(?i:key|seed|auth|cookie)"
PASS = r"(?i:passw(?:or)?d|passphrase|pwd|_pass\b|_pw\b)"
# From a name to its literal: `NAME: &str = "`, `"name": "`, `\"name\":\"`, `['NAME'] = '`, `NAME => r#"`, `NAME || "`,
# `--name "`, `name: Some(Type::from("`, `name = other or "`, `name", value: "`, `"--name", default="`, `"NAME").unwrap_or("`.
GETS = r"""(?:[\w-]*\\*["']?\]?\s*(?::[\w\ &'<>:\[\];|?]{1,60}(?==))?(?:=>|==|[:?+]?=|:|\|\||\?\?)\s*|\w*[ \t]+
              |\w*(?:\([^()]*\))?[ ]or[ ] |[\w-]*["']?\s*[,\n]\s*["']?[Vv]alue["']?\s*[:=]\s*
              |[\w-]*["'][^()\n]{0,80}[ ,(]default(?:_value)?\s*=\s*
              |["']\)\s*(?:(?:\.expect\([^()]*\))?\.unwrap_or(?:_else)?\(\s*(?:\|_?\|\s*)?|(?:or|\|\||\?\?)\s+))"""
CALL = r"""(?:(?:Some|Ok|(?:\w+::)*[A-Z]\w*::(?:new|from|from_static))?\(\s*)*&?[a-z]{0,2}\#*"""
# What stands in the literal: up to its own kind of quote, three of them or an escaped one if it began so.
TEXT = r"""(?: "{3}\\?\s*([^"\s]+)\s*"{3} | '{3}\\?\s*([^'\s]+)\s*'{3} | \\+"((?:[^"\\\n]|\\+[^"\\\n])+)\\+"
             | "((?:[^"\\\n]|\\.)+)" | (?<!&)'((?:[^'\\\n]|\\.)+)' )"""
# To a value without quotes: `name=`, `name: `, `--name `, `Bearer `; and that value. In a query `&name=` ends it.
BARE, END = r"""(?:[\w-]*["']?[ \t]*(?:[:?+]?=|:(?!:))[ \t]*|\w*[ \t]+(?![a-z_-]+=))""", r"""(?=[\s,;&"'`\\)\]}]|$)"""
WORD = r"""(?P<bare>(?!["'`])(?:[^\s"'`&]|&(?![a-z_.-]+=)|["'`](?![\s,;:)\]}]|$)){8,})"""
# A key's bytes in the source: one of them repeated, a literal, an array, hex digits.
SIZE = r"(?:24|32|48|64|66|[A-Z][A-Z0-9_]+)\b"
BYTES = rf"""(?: [&*]*(?:vec!)?\[\s*(?P<fill>[^\];\n]+?)\s*;\s*{SIZE}\s*\] | [&*]*b"[^"\n]{{24,}}"
               | [&*]*\[\s*(?:(?:0x[0-9a-fA-F]{{1,2}}|\d+)(?:_?u8)?\s*,\s*){{23,}} | &?(?:[\w:]+!?\(\s*)?"(?:0x)?[0-9a-fA-F]{{48,}}" )"""
HEX, DIGITS = b"0123456789abcdefABCDEF", b"0123456789"
BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_=-"

RULES = [
    Rule("vendor-token", "a whole token or key of a vendor's shape",
         MADE + "anthropic_token(kind, n), setup_token(tail), aws_key_id(), sts_key_id(), github_token(), slack_token().",
         r"""sk-ant-[a-z0-9]{2,10}-[\w-]{8,} | (?<![\w-])sk-[A-Za-z0-9]{20} | (?:AKIA|ASIA)[0-9A-Z]{16} | gh[pousr]_[A-Za-z0-9]{16,}
             | github_pat_\w{10,} | xox[a-z]-[A-Za-z0-9-]{10,} | npm_[A-Za-z0-9]{36} | pul-[0-9a-f]{40}
             | (?:dckr_pat_|glpat-|GOCSPX-)[\w-]{20} | AIza[\w-]{35} | whsec_[\w+/]{20} | hooks\.slack\.com/services/[\w/]{20}
             | (?<![A-Za-z0-9])(?:cio[A-Za-z0-9]{32}(?![A-Za-z0-9]) | hf_[A-Za-z]{30} | SG\.[\w-]{16,}\.[\w-]{16} | hvs\.[\w-]{20})
             | 8Q~[\w.~-]{30} | (?<=[0-9]{8}):AA[\w-]{33}(?![\w-])  # Azure and Telegram: the marker is not at the start""",
         at="sk- akia asia ghp_ gho_ ghu_ ghs_ ghr_ github_pat_ xox npm_ pul- "
            "dckr_pat_ glpat- gocspx- aiza whsec_ hooks.slack.com cio hf_ sg. hvs. 8q~ :aa"),
    Rule("pem-block", "the first line of a PEM or PGP block: a key or a certificate",
         MADE + "pem_block(label, &random_bytes(48)). A test of the reading itself may write a label of its own: BEGIN TEST KEY.",
         r"-{5}BEGIN[ ](?:[^\n]*PRIVATE[ ]KEY | (?!(?:PGP[ ])?TEST[ ])[A-Z0-9 ]+-{5})", at="-----begin"),
    Rule("age-key", "an age recipient or identity",
         "Make it when the test runs: x25519_recipient(), stand_in_identity(prefix) of crates/ai-env-cli/tests/common/age_material.rs.",
         r"(?<![A-Za-z0-9])age1[0-9a-z]{20,} | AGE-(?:SECRET-KEY|PLUGIN)-(?:[A-Z0-9]+-)*1[0-9A-Z]{10,}", at="age1 age-"),
    Rule("ssh-key", "an SSH public key", "Make one when the test runs, or read it from a file outside git.",
         r"(?:ssh-(?:ed25519|rsa|dss) | ecdsa-sha2-nistp\d+)(?:@openssh\.com)?[ ]AAAA[0-9A-Za-z+/]{20,}", at="ssh- ecdsa-"),
    Rule("jwt", "a JWT or JWE, or the start of one", MADE + "temp_jwt(), jwt(header, claims), jwe_of_len(n), relay_token().",
         r"(?:(?<![\w+/-])eyJ[\w-]{12,} | eyJ[\w-]{20,}\.[\w-]{20})[\w.-]*", at="eyj"),
    Rule("url-password", "a URL with a password, or a password written into the helper that builds one",
         MADE + "db_url(scheme, user, &password, rest), its password from random_word() or temp_secret(label).",
         r"""://(?!\[)[^/\s"'`@:\\]*:(?P<pw>(?!\d{1,5}/)[^\s"'`@\\]{1,256})@
             | (?:db_url|dsn)\(\s*[^,()]+,\s*[^,()]+,\s*&?["'][^"']+["']""", url, at=":// db_url( dsn("),
    Rule("password", "a value written under a password's name",
         MADE + "temp_secret(label), or random_words() around the characters under test.",
         rf"""{PASS}(?: (?:{GETS}|\w*(?:::\w+)?\((?P<call>)\s*){CALL}{TEXT} | {BARE}{WORD} ) | MYSQL_PWD\=
              | (?i:identified\s+(?:with\s+\S+\s+)?(?:by|as)\s+(?:password\s+)?){TEXT}
              | (?i:basic_?auth\(|\bauth\s*=\s*\()\s*[^,()]+,\s*{CALL}{TEXT}
              | (?:(?<![A-Za-z])(?i:pass|pw)|(?<=[a-z])P(?:ass|w)|PASS|pass[_-]?phrase|(?i:passcode))\d*\\*["']?\s*[=:]
                \s*{CALL}(?P<short>){TEXT}""",
         password, at="pass _pass pwd mysql_pwd _pw pw identified basic_auth( basicauth( auth"),
    Rule("credential", "a value written under the name of a token, a secret or a key",
         MADE + "temp_secret(label), or the vendor's helper. A placeholder is a word without a digit or a dash, or <token>.",
         rf"""(?:(?:Secret|Zeroizing)\w*(?:::<[^>\n]*>)?::(?:new|from)|register_secret)\(\s*{CALL}{TEXT}
              | (?:{SECRET}|{PASS})[\w-]*(?P<pair>)"(?:,|\)\s*\.arg\()\s*(?!["'][Vv]alue["']\s*:){CALL}{TEXT}
              | {SECRET} (?: {GETS}{CALL}{TEXT} | {BARE}(?P<bare>[\w+/=.~:%@!\#*?^-]{{10,}}){END}
                          | [\w-]*[ ]?(?:=|:(?!:))[ ]?(?P<line>(?!["'`])[^\s"'`\\]{{10,}})(?=\r?\n|$) )
              | [Bb]asic[ ](?P<basic>[A-Za-z0-9+/]{{12,}}={{0,2}}){END}
              | {OTHER} {GETS}{CALL}(?P<long>){TEXT}
              | (?: {OTHER} {BARE} | {SECRET}\w*(?:::\w+)?\(\s*{CALL}["'] )(?P<other>[\w+/=.~%@!\#*?^-]{{16,}}){END}""",
         credential, at="token secret zeroizing register_secret( bearer credential api access key seed auth cookie basic "
                        "passw passphrase pwd _pass _pw"),
    Rule("fixed-key", "a signing or sealing key made from bytes written in the source",
         MADE + "key_seed(n), or the crate's own test key n: the same for the same n in one run, another in the next.",
         rf"""(?: (?<!extend_)(?<!PublicKey::)from_(?:seed|private|scalar|secret|bytes|slice)\w*\(\s*
                | (?:Ca::new|leaf|sub_ca|RequestLog::new|params_digest)\([^;]{{0,200}}?  # the relay's test rigs
                | (?<!public_)(?P<name>(?i:key|seed|scalar|secret))\w*\s*(?::\s*&?\[u8;\s*\w+\]\s*)?[:=]\s* ){BYTES}
              | bytes\((?: \[[^\]\n]*\]\)?\s*\*\s*{SIZE} | range\({SIZE} ) | b["'][^"'\n]{{1,8}}["']\s*\*\s*{SIZE}""",
         fixed_key, at="from_ ca::new( leaf( sub_ca( requestlog::new( params_digest( key seed scalar secret bytes( b\" b'"),
    Rule("split-literal", "a value or its marker cut into pieces, which only hides it",
         MADE + "each is one plain template (format!(\"AKIA{}\", tail)) filled with random characters.",
         rf"""(?<!\\)["'](?: (?P<piece>{HEAD}|sk-?|ant-?|FAKE|MYSQL(?:_PWD)?|PASSWORD|PWD|-*BEGIN[ ]?|PRIV|PRIVATE(?:[ ]KEY)?)["']
                | (?:(?<==["'])|(?<==[ ]["']))://["'] | -["'](?: \.repeat\(5\) | \s*\*\s*5\b ) | (?<=printf[ ]')%s%s'[ ][A-Z0-9] )""",
         lambda m: not m["piece"] or joined(m.string, m.start(), m.end()), at="\" '"),
    Rule("padded-prefix", "a vendor's prefix with a written filler behind it",
         MADE + "anthropic_token(kind, n), aws_key_id(), sts_key_id(), jwe_of_len(n).",
         rf"""{HEAD}\{{(?:[^"'\\\n]|\\.)*["']{INSIDE}?(?:\.repeat\( | ["'][A-Za-z0-9+/_-]{{4,}}["'])""",
         at="sk-ant- akia asia gh xox eyj age1 age-"),
    Rule("repeated-block", "a mixed block repeated to the length of a credential",
         MADE + "temp_secret(label), random_alnum(n). One character repeated is a visible filler and may stay.",
         r"""["'](?: (?P<block>[A-Za-z0-9+/_-]{3,8})["'](?:\.repeat\(|\s*\*\s*)(?P<times>\d+)
                | (?<=printf[ ]')(?=[A-Z])[A-Za-z0-9+/_-]{3,8}%\.0s' )""", mixed_block, at="\" '"),
    Rule("account-id", "an AWS account id other than the documentation's 123456789012",
         "Write 123456789012; for a second account, one digit repeated.",
         r"(?<![0-9A-Za-z])(?<![0-9]\.)(?<![0-9a-f]{4}-[0-9a-f]{4}-)[0-9]{12}(?![0-9A-Za-z])", account, run=(DIGITS, 12)),
    Rule("public-address", "a public IPv4 address, which may be a real host's",
         "Write one that nobody has (RFC 5737): 192.0.2.7, 198.51.100.7 or 203.0.113.7.",
         r"(?:(?<![\w.])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\w|\.\d)", address, run=(DIGITS + b".", 7)),
    Rule("public-host", "the name that AWS gives a host, which holds its public IPv4 address",
         "Write relay.example.com, or ec2-203-0-113-7 in the name.",
         r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))(?i:ec2)-(?:\d{1,3}-){3}\d{1,3}(?![A-Za-z0-9])", address, at="ec2-"),
    Rule("public-octets", "a public IPv4 address as four numbers, which may be a real host's",
         "Write one that nobody has (RFC 5737): 192, 0, 2, 7 or 198, 51, 100, 7 or 203, 0, 113, 7.",
         r"(?:Ipv4Addr::new\(|(?:Ip|Ipv4|Socket)Addr::from\([(\[]*)\s*\d{1,3}(?:\s*,\s*\d{1,3}){3}\s*[)\]]", address,
         at="ipv4addr::new( ipaddr::from( ipv4addr::from( socketaddr::from("),
    Rule("captured-id", "an id that looks copied from a real run: a UUID or an AWS resource's",
         MADE + "random_uuid(). In a fixture, 00000000-0000-4000-8000-000000000001 and so on, a different one per field.",
         r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12} | (?<=[a-z]-)0[0-9a-f]{16})(?![0-9A-Za-z-])",
         lambda m: random_hex(m[0]), run=(HEX + b"-", 17)),
    Rule("hex", "40 or more hex digits: a digest, a commit or a key",
         "Pin a digest's first 8 digits, or compute it in the test; in a fixture, a block repeated (a1a1...).",
         r"(?:(?<![0-9A-Za-z])|(?<=0x|\\n))(?:[0-9a-f]{40,}|[0-9A-F]{40,})(?![0-9A-Za-z])", lambda m: random_hex(m[0]), run=(HEX, 40)),
    Rule("base64", "40 or more base64 characters that are no words",
         "Encode the bytes when the test runs, or pin the first 8 digits of their digest.",
         r"(?:(?<![\w+/-])[A-Za-z0-9+/]{40,}={0,2}|(?<![\w-])[\w-]{40,})(?![\w+/=-])", lambda m: random_text(m[0]), run=(BASE64, 40)),
    # The rest have no pattern here: the functions below find them.
    Rule("key-file", "a file whose name says that it holds a key, a certificate or a password",
         "Keep it outside git; a test makes its own when it runs."),
    Rule("binary", "no text: a review cannot read it",
         "Make it when the test runs. One that a command makes from sources in this repository gets an entry by file_sha256."),
    Rule("private-name", "a private name",
         "Write what it is, not which: a sibling repository, a private host. The number is its place in the list. No entry can allow it."),
    Rule("action-pin", "an action that is not named by its full commit SHA with its version in a comment",
         "uses: owner/name@<40 hex digits> # v1.2.3, the SHA from the release's page; or a path in this repository, ./..."),
    Rule("checkout-credentials", "a checkout that leaves the job's token in .git/config for every later step",
         "with: persist-credentials: false, right under the uses: line."),
    Rule("pull-request-target", "pull_request_target gives an outsider's pull request the repository's secrets",
         "pull_request, which gets none."),
    Rule("permissions", "a job's token that can do more than read the code",
         "permissions: contents: read at the top of every workflow, that alone; issues: write only in security-audit.yml."),
    Rule("run-injection", "an expression inside a script, where its text runs as code",
         "Hand it over in the step's env: and write \"$NAME\". Only matrix.*, runner.* and facts of the run (github.sha) may stay."),
    Rule("toolchain", "a Rust version other than rust-toolchain.toml's",
         "One version in rust-toolchain.toml, the Makefile's TOOLCHAIN and EXPECTED_TOOLCHAIN in crates/ai-env-cli/src/bridge/doctor.rs."),
    Rule("stale-allowance", "an entry that allows nothing any more, or the same as one above it", f"Delete it from {ALLOWED}."),
]
WHY = {r.name: r.why for r in RULES}
PATTERNS = {r.name: re.compile(r.pattern, re.VERBOSE | re.ASCII) for r in RULES}
ALLOWABLE = WHY.keys() - {"private-name", "toolchain", "stale-allowance"}

# What may stand in a file by rule: the path, the value with the words around it, and what it is.
PUBLIC = [(re.compile(path), re.compile(words, re.I)) for path, words, _ in [
    (r"(^|/)Cargo\.lock$", r'^checksum = "[0-9a-f]{64}"$|#[0-9a-f]{40}"$', "the checksums and the commits of crates"),
    (r"(^|/)package-lock\.json$", r'"integrity": "sha\d+-[\w+/=]+"', "the checksums of npm packages"),
    (r"^image/claude\.lock$", r"^CLAUDE_SHA256=[0-9a-f]{64}$", "the checksum of the pinned Claude Code"),
    (r"^\.github/.+\.ya?ml$", r"(?:@|sha256\W{1,4}|commit\W{1,4})[0-9a-f]{40,64}\b", "the commits of actions, the checksums of tools"),
    (r"^scripts/ci/check-local\.sh$", r"^\w+_BLOB=[0-9a-f]{40}$", "the git blobs that its steps were written for"),
    (rf"^{re.escape(ALLOWED)}$", r'^(line|file)_sha256 = "[0-9a-f]{64}"$', "the entries"),
    (r"^crates/(ai-env-cli/src/bridge/tls|ai-env-relay/src/messenger/aws/mod)\.rs$", r'"Amazon Root CA \d", "[0-9a-f]{64}"', "the fingerprints of public roots"),
    (r"^(README\.md|Makefile|crates/ai-env-cli/src/wire/pin\.rs)$", r"\b31DDDE24[0-9A-F]{32}\b", "Claude Code's release key"),
    (r"", r"@sha256:[0-9a-f]{64}\b", "a container image by its digest"),
    (r"", r"\b(?:e3b0c44298fc1c14|ba7816bf8f01cfea)[0-9a-f]{48}\b|\b47DEQpj8HBSa[\w+/-]{31}=?", "the SHA-256 of nothing and of abc"),
    (r"", r"\bdGhlIHNhbXBsZSBub25jZQ==", "the key of RFC 6455's example handshake"),
    (r"", r"\b04da6b54-80e4-46f7-96ec-b56ff0331ba9\b", "Pulumi's mark of a value that it does not know yet"),
]]
KEY_FILE = re.compile(r"""(?:^|/)(?: [^/]+\.(?:age|pem|key|der|p12|pfx|p8|gpg|asc|pgp|crt|cer|jks|keystore|kdbx|ppk|pub|tfstate)
    | id_[^/.]+ | [^/]*\.env(?:\.(?!example$|sample$|template$)[^/]+)? | \.(?:netrc|pypirc|pgpass|git-credentials|htpasswd)
    | known_hosts | authorized_keys | Pulumi\.[^/]+\.ya?ml | [^/]*(?:recipient|identit|secret|passw|token|credential|private)
      [^/.]*(?:\.(?:txt|json|ya?ml|toml|csv|ini|bak|old))? )$""", re.X | re.I)


# npm's names for a login, as npm reads them: in quotes, with [] behind, behind a byte order mark (UTF-8 as Latin-1). What
# stands there is one, also in a comment that begins with a registry or with _auth, but for the variable that holds it.
NPMRC = re.compile(r"^(?:\xef\xbb\xbf)?[ \t]*(?:[;#]+[ \t]*(?=[\"']?(?://|_)))?[\"']?(?://\S*:)?"
                   r"(?:_auth|_authToken|_password|username|certfile|keyfile|cert|key)[\"']?(?:\[\])?[ \t]*=[ \t]*"
                   r"(?![\"']?\$\{\w+\??\}[\"']?[ \t]*(?:[;#].*)?\r?$)(?P<value>\S.*)$", re.M)


# ---- one file

class Finding(NamedTuple):
    path: str
    line: int  # 0 for the file as a whole
    rule: str
    note: str = ""  # never the value
    sums: tuple = ()  # the SHA-256 of its line and of its file


def places(text: str, word: str) -> Iterator[int]:
    at = -1
    while (at := text.find(word, at + 1)) >= 0:
        yield at


def runs(data: bytes, alphabet: bytes, least: int) -> Iterator[tuple[int, int]]:
    """Where `least` or more bytes of the alphabet stand together."""
    marks, end = data.translate(bytes(46 if byte in alphabet else 32 for byte in range(256))) + b" ", 0
    while (start := marks.find(b"." * least, end)) >= 0:
        end = marks.find(b" ", start)
        yield start, end


def values(text: str, data: bytes) -> Iterator[tuple[int, int, str]]:
    """Each value, by the first rule in the table that knows it. A character of `text` is a byte of `data`."""
    lower, taken = text.lower(), []
    for r in RULES:
        pattern = PATTERNS[r.name]
        if r.run:
            matches = (m for start, end in runs(data, *r.run) for m in pattern.finditer(text, start, end + 1))
        else:
            matches = (m for word in r.at.split() for at in places(lower, word) if (m := pattern.match(text, at, at + 2000)))
        for m in matches:
            start, end = span(m)
            if (not r.real or r.real(m)) and not any(s < end and start < e for s, e in taken):
                taken.append((start, end))
                yield start, end, r.name


def spellings(name: str) -> re.Pattern:
    """a-b also as a_b, a.b, a b and ab."""
    return re.compile("[-_. ]?".join(map(re.escape, re.split(r"(?<=[^\W_])[-_. ](?=[^\W_])", name))))


def look(path: str, data: bytes, names: list[str]) -> Iterator[tuple]:
    """The line, the rule and a note of each finding in a file, one per line and rule; a value cut over lines has its last too."""
    text, plain = data.decode("latin-1"), data.decode(errors="ignore")
    if "\0" in plain or len(plain.encode()) < len(data):
        yield 0, "binary", ""
    if KEY_FILE.search(path):
        yield 0, "key-file", ""
    folded, said, last = plain.casefold(), set(), {}
    hits = [(text, start, end, name, "") for start, end, name in values(text, data)]
    if path.rpartition("/")[2] == ".npmrc":
        hits += [(text, *m.span("value"), "credential", "") for m in NPMRC.finditer(text)]
    named = {text[start:end] for _, start, end, *_ in hits}
    glued = glue(glue(text, ADDITION, last), SERIES, last)
    if glued != text:  # what is found only there: a value that is cut in the file, or whole but cut off from its name
        hits += [(glued, start, end, name if glued[start:end] in text else "split-literal", "")
                 for start, end, name in values(glued, glued.encode("latin-1")) if glued[start:end] not in named]
    hits += [(folded, *m.span(), "private-name", f"#{n}") for n, name in enumerate(names, 1) for m in spellings(name).finditer(folded)]
    for whole, start, end, name, note in hits:
        n, first = whole.count("\n", 0, start) + 1, whole.rfind("\n", 0, start) + 1
        public = (m.span() for where, words in PUBLIC if where.search(path) for m in words.finditer(whole[first:].partition("\n")[0]))
        if (n, name, note) not in said and not any(s + first <= start and end <= e + first for s, e in public):
            said.add((n, name, note))
            yield n, name, note or f"column {len(whole[first:start].encode('latin-1').decode(errors='replace')) + 1}", last.get(n, n)
    if path.startswith(".github/") and path.endswith((".yml", ".yaml")):
        yield from workflow(path, plain)


# ---- .github, line by line: the standard library reads no YAML, so what stands in an unusual form is refused

USES = re.compile(r"\s*(?:- +)?uses: +(?:\./[\w./-]+(?: +#.*)?|[\w.-]+/[\w./-]+@[0-9a-f]{40} +# v?\d.*)\s*")
SCRIPT = re.compile(r"""(?:^\s*(?:-\s+)*|[{,]\s*)["']?(run|script)["']?\s*:(?=\s|$)""")
FACTS = re.compile(r"""\s*(?: (?:matrix|runner)\.[\w.-]+ | hashFiles\([^()]*\)
    | github\.(?:sha|run_id|run_number|run_attempt|repository|server_url|workspace|action_path|job|workflow|event_name) )\s*""", re.X)
READ_ONLY = re.compile(r"^permissions:[ ]*(?:#.*)?\n[ ]+contents:[ ]*read[ ]*(?:#.*)?\n(?![ ]+[^\s#])", re.M)
CHECKOUT = re.compile(r".*\n +with:\n(?: +(?:[\w-]+: |#).*\n)*? +persist-credentials: false *(?:#.*)?\n")
GRANTS = re.compile(r"""(?<![\w-])([\w-]+)["']?\s*:\s*["']?(?:write|write-all|read-all)["']?\s*(?:[,}]|$)""")


def workflow(path: str, text: str) -> Iterator[tuple[int, str, str]]:
    lines, script = text.split("\n"), None  # script: the column of the `run:` whose text this is
    if path.startswith(".github/workflows/") and not READ_ONLY.search(text):
        yield 1, "permissions", "at the top"
    for n, raw in enumerate(lines, 1):
        line = re.sub(r"(^|\s)#.*", "", raw)
        if script is not None and raw.strip() and len(raw) - len(raw.lstrip()) <= script:
            script = None
        if script is None and (key := SCRIPT.search(line)):
            script = key.start(1)
        if script is not None:
            if any(not FACTS.fullmatch(inside) for inside in re.findall(r"\$\{\{(.*?)(?:\}\}|$)", raw)):
                yield n, "run-injection", ""
            continue
        if "pull_request_target" in line:
            yield n, "pull-request-target", ""
        if any((scope, path) != ("issues", ".github/workflows/security-audit.yml") for scope in GRANTS.findall(line)):
            yield n, "permissions", ""
        if re.search(r"""(?:^|[\s{,"'-])uses["']?\s*:""", line) and not USES.fullmatch(raw):
            yield n, "action-pin", ""
        if "actions/checkout@" in line.lower() and not CHECKOUT.match("\n".join(lines[n - 1 :])):
            yield n, "checkout-credentials", ""


# ---- the repository

def git(*args: str) -> str:
    done = subprocess.run(["git", *args], capture_output=True)
    if done.returncode:
        raise Cannot(f"git {args[0]}: {os.fsdecode(done.stderr).strip()}")
    return os.fsdecode(done.stdout)


def read(path: str) -> bytes | None:
    """A file's bytes, a link's target, nothing for a file that is deleted here but still in git's index."""
    if os.path.islink(path):
        return os.fsencode(os.readlink(path))
    try:
        with open(path, "rb") as file:
            return file.read()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except IsADirectoryError:
        return b"\0"  # another repository inside this one, whose files nobody lists


def staged() -> set[str]:
    """The files whose staged text is neither the one here nor the last commit's: the next commit takes it, seen by nobody."""
    here, last = (set(git("diff", *which, "--name-only", "--no-renames", "--no-relative", "-z").split("\0"))
                  for which in ((), ("--cached", "--diff-filter=du")))  # neither deleted nor in a merge's conflict
    return here & last - {""}


def blob(path: str) -> bytes:
    done = subprocess.run(["git", "cat-file", "blob", f":0:{path}"], capture_output=True)
    return done.stdout if done.returncode == 0 else b"\0"  # another repository inside this one, as in read()


def private_names() -> list[str]:
    given = os.environ.get("AI_ENV_PRIVATE_NAMES", "").removeprefix("\ufeff")
    if not given.strip(" \r\n,") and os.path.exists(NAMES):
        with open(NAMES, encoding="utf-8-sig") as file:
            given = file.read()
    names = [name.strip().casefold() for name in re.split("[\n,]", given) if name.strip()]
    if not names:
        raise Cannot(f"no private names to look for. Set AI_ENV_PRIVATE_NAMES, or write {NAMES} (gitignored): one per line or "
                     "separated by commas. A pull request from a fork gets neither; check it on a branch of this repository.")
    return names


def fault(entry: dict) -> str | None:
    total = str(entry.get("line_sha256", "")) + str(entry.get("file_sha256", ""))
    named = {"path"} <= entry.keys() <= {"path", "rule", "line_sha256", "file_sha256", "reason"}
    if not named or not re.fullmatch("[0-9a-f]{64}", total):
        return "takes a path, a rule, one SHA-256 (line_sha256 or file_sha256) and a reason, nothing else"
    if str(entry.get("rule")) not in ALLOWABLE:
        return "names no rule, or one that takes no exception"
    return None if str(entry.get("reason", "")).strip() else "has no reason"


def allowances() -> list[tuple[tuple[str, str, str], int]]:
    """The path, the rule and the SHA-256 of each entry, with the line it stands at."""
    text = (read(ALLOWED) or b"").decode()
    try:
        entries = list(tomllib.loads(text).get("allow", []))
    except (tomllib.TOMLDecodeError, TypeError) as error:
        raise Cannot(f"{ALLOWED}: {error}") from None
    at = [n for n, line in enumerate(text.split("\n"), 1) if line.strip() == "[[allow]]"]
    wrong = [f"{ALLOWED}:{n}: the entry {why}" for n, entry in zip(at, entries) if (why := fault(entry))]
    if wrong or len(at) != len(entries):
        raise Cannot("\n".join(wrong) or f"{ALLOWED}: write each entry under a line [[allow]]")
    return [((entry["path"], entry["rule"], entry.get("line_sha256") or entry["file_sha256"]), n) for n, entry in zip(at, entries)]


def toolchain() -> Iterator[Finding]:
    named = []
    for path, pattern in (("rust-toolchain.toml", r'^channel\s*=\s*"([^"]+)"'), ("Makefile", r"^TOOLCHAIN\s*[:?]?=\s*(\S+)"),
                          ("crates/ai-env-cli/src/bridge/doctor.rs", r'EXPECTED_TOOLCHAIN: &str = "([^"]+)"')):
        text = (read(path) or b"").decode("latin-1")
        m = re.search(pattern, text, re.M)
        named.append((path, text.count("\n", 0, m.start()) + 1 if m else 0, m[1] if m else "none"))
    for path, line, version in named[1:]:
        if version == "none" or version != named[0][2]:
            yield Finding(path, line, "toolchain", f"{version} here, {named[0][2]} there")


def check(names: list[str]) -> tuple[list[Finding], dict[str, int], int]:
    """What is not allowed, the numbers of the files whose path must not be printed, and how many files there are."""
    files = [path for path in git(*LISTING, "-z").split("\0") if path]
    found, hidden = list(toolchain()), {}
    for line, name, note, *_ in look("", "\n".join(map(printable, files)).encode(), names):
        hidden[files[line - 1]] = line
        found.append(Finding(files[line - 1], 0, name, note))
    unseen = staged()
    for number, path in enumerate(files, 1):
        try:
            texts = [(read(path), "")]
        except OSError as error:
            raise Cannot(f"file #{number} cannot be read ({error.strerror}); it is line {number} of: git {' '.join(LISTING)}") from None
        if path in unseen:
            texts.append((blob(path), "as staged: git add it again"))
        for data, where in texts:
            lines, total = (data or b"").split(b"\n"), hashlib.sha256(data or b"").hexdigest()
            for line, name, note, *last in look(path, data, names) if data is not None else ():
                cut = b"\n".join(part.strip() for part in lines[line - 1 : max(last, default=line)])
                sums = (hashlib.sha256(cut).hexdigest(), total) if line else (total,)
                found.append(Finding(path, line, name, ", ".join(filter(None, (note, where))), sums))
    entries = allowances()
    allowed = dict(reversed(entries))  # of two entries for one thing the first counts
    used = {key for f in found for total in f.sums if (key := (f.path, f.rule, total)) in allowed}
    left = [f for f in found if not any((f.path, f.rule, total) in used for total in f.sums)]
    stale = [Finding(ALLOWED, line, "stale-allowance") for key, line in entries if key not in used or allowed[key] != line]
    return sorted(left + stale), hidden, len(files)


# ---- what it prints

def printable(path: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in path)


def report(found: list[Finding], hidden: dict[str, int], files: int) -> int:
    for f in found:
        message = f"private name {f.note}" if f.rule == "private-name" else f"{f.rule}: {WHY[f.rule]}" + (f" ({f.note})" if f.note else "")
        place = f"file #{hidden[f.path]}" if f.path in hidden else printable(f.path)
        print(f"{place}:{f.line}: {message}" if f.line else f"{place}: {message}")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            name = place.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")
            print("::error" + ("" if f.path in hidden else f" file={name}" + (f",line={f.line}" if f.line else "")) + f"::{message}")
    counts = collections.Counter(f.rule for f in found)
    print(f"guard: {files} files, {len(found)} finding(s)" + "".join(f"\n  {name} {counts[name]}" for name in sorted(counts)))
    if hidden:
        print(f"File #N is line N of: git {' '.join(LISTING)}")
    if found:
        print("What to do instead: python3 -I scripts/ci/guard.py --explain RULE")
    return 1 if found else 0


def suggest(found: list[Finding], hidden: dict[str, int]) -> int:
    once = {(f.path, f.rule, f.sums[0]): f for f in reversed(found) if f.rule in ALLOWABLE and f.path not in hidden}
    for f in sorted(once.values()):
        where, kind = (f"line {f.line}", "line_sha256") if f.line else ("the file", "file_sha256")
        path = json.dumps(f.path, ensure_ascii=False)
        print(f'# {where}\n[[allow]]\npath = {path}\nrule = "{f.rule}"\n{kind} = "{f.sums[0]}"\nreason = ""\n')
    return 0


def explain(name: str) -> int:
    if name and name not in WHY:
        raise Cannot(f"no rule is called {name}; the rules: {', '.join(WHY)}")
    print("\n".join(f"{r.name}: {r.why}.\n  Instead: {r.instead}" for r in RULES if name in ("", r.name)))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--explain", metavar="RULE", nargs="?", const="")
    parser.add_argument("--suggest-allow", action="store_true")
    args = parser.parse_args()
    if args.explain is not None:
        return explain(args.explain)
    os.chdir(git("rev-parse", "--show-toplevel").rstrip("\n"))
    found, hidden, files = check(private_names())
    return suggest(found, hidden) if args.suggest_allow else report(found, hidden, files)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Cannot, OSError, ValueError) as error:
        print(f"guard: cannot check: {error}", file=sys.stderr)
        sys.exit(2)

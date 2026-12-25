#!/usr/bin/env -S python3 -I
"""Checks, allows and updates the crates.io crates of a Cargo.lock: make update, make allow, make check-crates, make check-deny.
Rules and usage: python3 -I scripts/ci/crates.py --help"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime as dt
import glob
import http.client
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

try:
    import tomllib
except ModuleNotFoundError:
    print("crates: needs Python 3.11 or newer (tomllib)", file=sys.stderr)
    sys.exit(2)

MIN_AGE_DAYS = 7
MAX_ALLOW_DAYS = 30
DENY_TIMEOUT_S = 900
CARGO_TIMEOUT_S = 900
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
AGE_FILTER = ["--config", f'registry.global-min-publish-age="{MIN_AGE_DAYS} days"', "--config", 'resolver.incompatible-publish-age="deny"']
ENVIRONMENT = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
HEADER = f"""# The exact crate versions that the checks let through: vulnerable ones (make check-deny and make check-crates stop on any
# other) and fresh ones, younger than {MIN_AGE_DAYS} days (make check-crates does, before a release: a relay-v tag).
# make allow and make update write this file.
"""
RULES = f"""rules:
  A crate version is fresh until {MIN_AGE_DAYS} days after its publication on crates.io, and vulnerable while
  cargo-deny reports an advisory of type vulnerability for it, ignored by the policy or not.
  check stops (exit 1) on every fresh or vulnerable version that the allow file does not list, and
  prints every version it lets through; with --no-age it stops on the vulnerable ones alone.
  An entry holds for its one version, until its day. A fresh entry never covers a vulnerability. A
  vulnerable entry covers the advisories it names, for at most {MAX_ALLOW_DAYS} days, and with `via` only while every
  path to the crate goes through one of those crates (a trailing * matches a name prefix).
  A crate from a path has no source in the lock and counts as the repository's own: nothing here
  looks at it. A lock with a crate from anywhere else but crates.io is refused: nothing could tell
  its age. A version that was withdrawn from crates.io is named; make check-deny stops on it.
  allow and update change the allow file and the policies, and update the lock, together or not at all.
exit status: 0 done; 1 stopped or refused; 2 cannot check."""


class Cannot(Exception):
    pass


class Refused(Exception):
    pass


def say(message: str) -> None:
    print(f"crates: {message}", flush=True)


# ---- the allow file


@dataclass
class Allowed:
    kind: str
    crate: str
    version: str
    until: dt.date
    reason: str
    advisories: list[str] = field(default_factory=list)
    via: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.kind, self.crate, self.version


def load_allowed(path: str) -> list[Allowed]:
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise Cannot(f"read {path}: {exc}") from exc
    if set(doc) - {"fresh", "vulnerable"}:
        raise Cannot(f"read {path}: only [[fresh]] and [[vulnerable]] tables are allowed")
    out, seen = [], set()
    for kind in ("vulnerable", "fresh"):
        needs = {"crate", "version", "until", "reason"} | ({"advisories"} if kind == "vulnerable" else set())
        for number, entry in enumerate(doc.get(kind, []), 1):
            where = f"read {path}: {kind} entry {number}"
            if not isinstance(entry, dict) or not needs <= set(entry) or set(entry) - needs - ({"via"} if kind == "vulnerable" else set()):
                raise Cannot(f"{where} must have {', '.join(sorted(needs))}" + (" and may have via" if kind == "vulnerable" else ""))
            try:
                until = dt.date.fromisoformat(str(entry["until"]))
            except ValueError as exc:
                raise Cannot(f"{where}: until must be a YYYY-MM-DD date") from exc
            lists = {k: entry.get(k, []) for k in ("advisories", "via")}
            texts = [entry["crate"], entry["version"], entry["reason"]]
            if not all(isinstance(t, str) and t.strip() for t in texts) or not all(
                isinstance(v, list) and all(isinstance(i, str) and i.strip("*-") for i in v) for v in lists.values()
            ):
                raise Cannot(f"{where}: crate, version and reason are texts; advisories and via are lists of texts")
            if kind == "vulnerable" and not lists["advisories"]:
                raise Cannot(f"{where} names no advisory")
            item = Allowed(kind, entry["crate"], entry["version"], until, entry["reason"].strip(), lists["advisories"], lists["via"])
            if item.key in seen:
                raise Cannot(f"{where}: {item.crate} {item.version} is listed twice")
            seen.add(item.key)
            out.append(item)
    return out


def read_text(path: str) -> str:
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def write_text(path: str, text: str) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    try:
        mode = os.stat(path).st_mode & 0o7777 if os.path.exists(path) else 0o644
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=f".{os.path.basename(path)}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            os.unlink(tmp)
            raise
    except OSError as exc:
        raise Cannot(f"write {path}: {exc}") from exc


@contextlib.contextmanager
def together(paths: list[str]):
    """Changes these files together or not at all: they come back when the block fails or a signal ends it."""
    ending = False

    def stop(number, _frame):
        if not ending:  # nothing stops the way back
            raise SystemExit(128 + number)

    texts = {path: read_text(path) for path in paths}
    handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        for number, handler in handlers.items():
            if handler != signal.SIG_IGN:  # nohup's
                signal.signal(number, stop)
        yield
        ending = True
    except BaseException:
        ending = True
        with contextlib.suppress(ChildProcessError):  # a cargo that still runs would write its lock after this
            while True:
                os.wait()
        for path, text in texts.items():
            if read_text(path) != text:
                write_text(path, text)
        say("everything is back as it was")
        raise
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)


def toml_text(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def save_allowed(path: str, entries: list[Allowed]) -> None:
    parts = [HEADER]
    for e in sorted(entries, key=lambda e: (e.kind != "vulnerable", e.crate, e.version)):
        lines = [f"[[{e.kind}]]", f"crate = {toml_text(e.crate)}", f"version = {toml_text(e.version)}"]
        if e.kind == "vulnerable":
            lines.append(f"advisories = [{', '.join(map(toml_text, e.advisories))}]")
        if e.via:
            lines.append(f"via = [{', '.join(map(toml_text, e.via))}]")
        lines += [f"until = {toml_text(e.until.isoformat())}", f"reason = {toml_text(e.reason)}"]
        parts.append("\n".join(lines) + "\n")
    write_text(path, "\n".join(parts))


# ---- Cargo.lock and the crates.io index


def lock_path(manifest: str) -> str:
    folder = os.path.dirname(os.path.abspath(manifest))
    while not os.path.isfile(os.path.join(folder, "Cargo.lock")):
        parent = os.path.dirname(folder)
        if parent == folder:
            raise Cannot(f"find the Cargo.lock of {manifest}")
        folder = parent
    return os.path.join(folder, "Cargo.lock")


def locked(path: str) -> set[tuple[str, str]]:
    """The crates of a lock. A package without a source is the repository's own, and one from elsewhere than crates.io is refused."""
    try:
        with open(path, "rb") as fh:
            packages = tomllib.load(fh).get("package", [])
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise Cannot(f"read {path}: {exc}") from exc
    foreign = [f"{p['name']} {p['version']} from {p['source']}" for p in packages if p.get("source", CRATES_IO) != CRATES_IO]
    if foreign:
        raise Refused(f"{os.path.relpath(path)} holds crates that are not from {CRATES_IO}: {', '.join(foreign)}")
    return {(p["name"], p["version"]) for p in packages if "source" in p}


def place(crate: tuple[str, str], locks: list[str]) -> str:
    """Nothing for a crate of the first lock, else the lock it comes from: another one may need another update."""
    for number, path in enumerate(locks):
        if crate in locked(path):
            near = os.path.relpath(path)
            return f" (only in {near if not near.startswith('..') else os.path.join('...', *path.split(os.sep)[-3:])})" if number else ""
    return ""


class Index:
    """The versions, publication times and yanked marks of crates, from the crates.io index."""

    def __init__(self, url: str, now: dt.datetime, pinned: bool = False):
        self.url, self.now, self.pinned, self.crates = url.rstrip("/"), now, pinned, {}

    def sync_clock(self) -> None:
        if not self.pinned:
            self.now = dt.datetime.now(dt.timezone.utc)

    def load(self, names) -> None:
        wanted = sorted(set(names) - set(self.crates))
        pool = concurrent.futures.ThreadPoolExecutor(16)
        try:
            for name, versions in zip(wanted, pool.map(self._fetch, wanted)):
                self.crates[name] = versions
        finally:
            pool.shutdown(wait=False, cancel_futures=True)  # what a signal stops does not wait for a slow index

    def _fetch(self, name: str) -> dict[str, tuple[dt.datetime | None, bool]]:
        low = name.lower()
        folder = {1: "1", 2: "2", 3: f"3/{low[0]}"}.get(len(low), f"{low[:2]}/{low[2:4]}")
        for attempt in range(4):
            try:
                with urllib.request.urlopen(f"{self.url}/{folder}/{low}", timeout=30) as reply:
                    body = reply.read()
                break
            except (OSError, http.client.HTTPException) as exc:
                if attempt == 3 or (isinstance(exc, urllib.error.HTTPError) and exc.code in (404, 410, 451)):
                    raise Cannot(f"read {name} from {self.url}: {exc}") from exc
                time.sleep(2**attempt)
        out = {}
        for line in body.splitlines():
            try:
                v = json.loads(line)
                when = v.get("pubtime")
                out[v["vers"]] = (dt.datetime.fromisoformat(when.replace("Z", "+00:00")) if when else None, bool(v.get("yanked")))
            except (ValueError, KeyError, AttributeError) as exc:
                raise Cannot(f"read {name} from {self.url}: {exc}") from exc
        return out

    def published(self, name: str, version: str) -> dt.datetime:
        when = self.crates.get(name, {}).get(version, (None, False))[0]
        if when is None:
            raise Cannot(f"find the publication date of {name} {version} in {self.url}")
        return when

    def age_days(self, name: str, version: str) -> float:
        return (self.now - self.published(name, version)).total_seconds() / 86400

    def fresh(self, name: str, version: str) -> bool:
        return self.age_days(name, version) < MIN_AGE_DAYS

    def old_at(self, name: str, version: str) -> dt.datetime:
        return self.published(name, version) + dt.timedelta(days=MIN_AGE_DAYS)

    def withdrawn(self, name: str, version: str) -> bool:
        return self.crates.get(name, {}).get(version, (None, False))[1]


def numbers(version: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\+.*)?", version.strip())
    return (int(m[1]), int(m[2] or 0), int(m[3] or 0)) if m else None


def series(v: tuple[int, int, int]) -> tuple:
    return (v[0],) if v[0] else ((0, v[1]) if v[1] else v)


def satisfies(v: tuple[int, int, int], requirement: str) -> bool:
    """Whether a release meets a requirement such as ">=1.2.3, <2" or "^0.3.24 OR >=0.4.16"."""
    for alternative in requirement.split(" OR "):
        ok = True
        for part in filter(None, (p.strip() for p in alternative.split(","))):
            m = re.fullmatch(r"(>=|<=|>|<|=|\^|~)?\s*([0-9][0-9A-Za-z.+-]*)", part)
            bound = numbers(re.sub(r"-.*", "", m[2])) if m else None
            if not m or bound is None:
                return False
            op = m[1] or "^"
            ok = ok and {
                ">=": v >= bound, ">": v > bound, "<": v < bound, "<=": v <= bound, "=": v == bound,
                "^": v >= bound and series(v) == series(bound), "~": v >= bound and v[:2] == bound[:2],
            }[op]
        if ok:
            return True
    return False


# ---- cargo-deny


@dataclass
class Hit:
    advisory: str
    title: str
    fix: str
    crate: str
    version: str
    policy: str
    manifest: str
    graph: dict


def deny_findings(policy: str, manifest: str) -> list[dict]:
    """Every advisory finding of cargo-deny, ignored ones included; stops when cargo-deny did not finish."""
    deny = os.environ.get("CARGO_DENY") or "cargo-deny"
    cmd = [deny, "--log-level", "info", "--color", "never", "--format", "json", "--config", policy,
           "--manifest-path", manifest, "--all-features", "--locked", "check", "advisories"]
    try:
        # Its own cargo takes no option from here, and offline it could not fetch what update brought.
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              env={**ENVIRONMENT, "CARGO_NET_OFFLINE": "false"}, timeout=DENY_TIMEOUT_S, check=False)
    except FileNotFoundError as exc:
        raise Cannot(f"run {deny}: install it with cargo install cargo-deny --version 0.22.3 --locked") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Cannot(f"run {deny}: {exc}") from exc
    findings, errors, reasons, summary = [], [], [], False
    for line in proc.stderr.decode("utf-8", "replace").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        fields = record.get("fields") or {}
        if record.get("type") == "log" and fields.get("level") == "ERROR":
            errors.append(str(fields.get("message", "")).strip())
        elif record.get("type") == "summary" and "advisories" in fields:
            summary = True
        elif record.get("type") == "diagnostic" and (fields.get("advisory") or {}).get("id"):
            findings.append(fields)
        elif record.get("type") == "diagnostic" and fields.get("severity") == "error":
            reasons.append(str(fields.get("message", "")).strip())
    if errors or not summary:
        why = "; ".join([*errors, *reasons]) or f"no summary (exit {proc.returncode})"
        raise Cannot(f"check {manifest}: cargo-deny did not finish: {why}")
    return findings


def run_deny(policy: str, manifest: str, asked: bool = False) -> list[Hit]:
    """The vulnerabilities in a lock, each with its fixed versions when a compatible one is out."""
    hits = []
    for fields in deny_findings(policy, manifest):
        if fields.get("code") != "vulnerability":
            continue
        advisory = fields["advisory"]
        fix = next((m[1] for n in fields.get("notes") or [] if (m := re.match(r"Solution: Upgrade to (.+?) \(try ", str(n)))), "")
        for graph in fields.get("graphs") or [{}]:
            name, version = node_key(graph)
            hits.append(Hit(advisory["id"], str(advisory.get("title", "")).strip(), fix, name, version, policy, manifest, graph))
    unfixed = next((h for h in hits if not h.fix), None)
    if asked or not unfixed:
        return hits
    # cargo-deny looks for a compatible fix in cargo's copy of the index and never refreshes that. A dry update does, for every
    # crate when it keeps one at its version: any other fails early where a manifest accepts a withdrawn version alone.
    cargo(manifest, ["--dry-run", "--quiet", "--precise", unfixed.version, package_id(unfixed.crate, unfixed.version)])
    return run_deny(policy, manifest, asked=True)


def patched(hit: Hit) -> str:
    """The fixed versions: from cargo-deny, else from its copy of the advisory database (for messages)."""
    if hit.fix:
        return hit.fix
    home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
    for path in glob.glob(os.path.join(glob.escape(home), "advisory-dbs", "*", "crates", hit.crate, f"{hit.advisory}.md")):
        try:
            with open(path, encoding="utf-8") as fh:
                m = re.search(r"(?m)^patched\s*=\s*\[(.*?)\]", fh.read(), re.S)
            return " OR ".join(re.findall(r'"([^"]+)"', m[1])) if m else ""
        except OSError:
            continue
    return ""


def node_key(node: dict) -> tuple[str, str]:
    krate = node.get("Krate") or {}
    return str(krate.get("name", "?")), str(krate.get("version", "?"))


def path_without_via(graph: dict, via: list[str]) -> list[tuple[str, str]] | None:
    """A path from the crate up to a workspace crate that meets none of `via`, or None."""
    parents: dict[tuple[str, str], set] = {}
    stack = [graph]
    while stack:
        node = stack.pop()
        known = parents.setdefault(node_key(node), set())
        for parent in node.get("parents") or []:
            known.add(node_key(parent))
            stack.append(parent)
    start = node_key(graph)
    todo, seen = [(start, [start])], {start}
    while todo:
        key, path = todo.pop()
        if key != start and any(key[0] == v or (v.endswith("*") and key[0].startswith(v[:-1])) for v in via):
            continue
        if not parents.get(key):
            return path
        for parent in sorted(parents[key] - seen):
            seen.add(parent)
            todo.append((parent, path + [parent]))
    return None


def group(hits: list[Hit]) -> dict[tuple[str, str], list[Hit]]:
    out: dict[tuple[str, str], list[Hit]] = {}
    for h in hits:
        out.setdefault((h.crate, h.version), []).append(h)
    return dict(sorted(out.items()))


def ids(hits: list[Hit]) -> list[str]:
    return sorted({h.advisory for h in hits})


def fixed_in(hits: list[Hit]) -> str:
    found = sorted({p for h in hits if (p := patched(h))})
    return f"fixed in {' and '.join(found)}" if found else "no fixed version is known"


def fixing(crate: tuple[str, str], hits: list[Hit], index: Index) -> list[str]:
    """The compatible releases that fix what was found in a crate, the lowest first."""
    name, current = crate[0], numbers(crate[1])
    index.load([name])
    found = sorted((n, v) for v, (_, yanked) in index.crates[name].items()
                   if not yanked and (n := numbers(v)) and current and n > current and series(n) == series(current)
                   and all(satisfies(n, h.fix) for h in hits if h.fix))
    return [v for _, v in found]


def by_hand(crate: tuple[str, str], hits: list[Hit], args, index: Index) -> str:
    """What moves a crate that only the lock of a --frozen-pair holds, which make update leaves alone; nothing for any other."""
    frozen = [m for _, m in pairs(args.frozen_pair) if crate in locked(lock_path(m))]
    if not frozen or any(crate in locked(lock_path(m)) for _, m in pairs(args.pairs)):
        return ""
    fix = next(iter(fixing(crate, hits, index)), "") if any(h.fix for h in hits) else ""
    return f"cargo update --manifest-path {frozen[0]} {'@'.join(crate)}{f' --precise {fix}' if fix else ''}, then make relay-proto-check"


# ---- the commands


def pairs(values: list[str]) -> list[tuple[str, str]]:
    out = []
    for value in values:
        policy, sep, manifest = value.partition(":")
        if not sep or not policy or not manifest:
            raise Cannot(f"read {value!r}: it is not POLICY:MANIFEST")
        out.append((policy, manifest))
    return out


def describe(entry: Allowed, extra: str = "") -> str:
    if entry.kind == "fresh":
        return f"ALLOWED, FRESH: {entry.crate} {entry.version}{extra}, until {entry.until}. Reason: {entry.reason}"
    through = f", only through {', '.join(entry.via)}" if entry.via else ""
    return (f"ALLOWED, VULNERABLE: {entry.crate} {entry.version} ({', '.join(entry.advisories)}{through}), until {entry.until}. "
            f"UPDATE AS SOON AS POSSIBLE{extra}. Reason: {entry.reason}")


def cmd_list(args, today: dt.date) -> int:
    entries = load_allowed(args.allow_file)
    current = [e for e in entries if e.until >= today]
    for e in current:
        say(describe(e))
    for e in entries:
        if e.until < today and e.kind == "vulnerable":
            say(f"ENDED on {e.until}, the checks stop on it while a lock holds it: {e.crate} {e.version} ({', '.join(e.advisories)}). Reason: {e.reason}")
    if not current:
        say(f"nothing is allowed ({args.allow_file})")
    return 0


def cmd_check(args, today: dt.date) -> int:
    entries = {e.key: e for e in load_allowed(args.allow_file)}
    index = Index(args.index, args.now, bool(args.today))
    crates, hits, locks = set(), [], []
    for policy, manifest in pairs(args.pairs) + pairs(args.frozen_pair):
        locks.append(lock_path(manifest))
        crates |= locked(locks[-1])
        hits += run_deny(policy, manifest)
    if not args.no_age:
        index.load(n for n, _ in crates)
    allowed, stopped = [], []
    for (name, version), found in group(hits).items():
        entry = entries.get(("vulnerable", name, version))
        what = f"{name} {version}{place((name, version), locks)} ({'; '.join(sorted({f'{h.advisory}: {h.title}' for h in found}))}), {fixed_in(found)}"
        hand, fixable = by_hand((name, version), found, args, index), any(h.fix for h in found)
        allow = f'make allow VULNERABLE={name}@{version} REASON="why"'
        redo = f"run {hand if fixable else allow}" if hand else f"run make update, or: {allow}"
        if entry is None:
            stopped.append(f"VULNERABLE: {what}: {redo}")
            continue
        new = sorted(set(ids(found)) - set(entry.advisories))
        if new:
            stopped.append(f"VULNERABLE: {what}: {', '.join(new)} is not covered by what was allowed ({', '.join(entry.advisories)}): {redo}")
        elif entry.until < today:
            stopped.append(f"VULNERABLE: {what}: the allowance ended on {entry.until}: {redo}")
        elif entry.until > today + dt.timedelta(days=MAX_ALLOW_DAYS):
            stopped.append(f"VULNERABLE: {what}: the allowance until {entry.until} is more than {MAX_ALLOW_DAYS} days ahead: {redo}")
        elif entry.via and (path := next((p for h in found if (p := path_without_via(h.graph, entry.via))), None)):
            chain = " <- ".join(f"{n} {v}" for n, v in path)
            stopped.append(f"VULNERABLE: {what}: allowed only through {', '.join(entry.via)}, but it also comes through {chain}: update that path")
        else:
            ready = f" (a compatible fix exists: run {hand or 'make update'})" if fixable else ""
            allowed.append(describe(entry, f": {fixed_in(found)}{ready}"))
    for name, version in [] if args.no_age else [c for c in sorted(crates) if index.fresh(*c)]:
        age, old_at = int(index.age_days(name, version)), index.old_at(name, version)
        entry = entries.get(("fresh", name, version))
        if entry is None or entry.until < today:
            stopped.append(f"FRESH: {name} {version}{place((name, version), locks)}, {age} days old: wait until {old_at:%Y-%m-%d %H:%M} UTC, or run: "
                           f'make allow FRESH={name}@{version} REASON="why"')
        else:
            allowed.append(describe(entry, f", {age} days old"))
    if args.no_age:
        allowed += [describe(e) for e in entries.values() if e.kind == "fresh" and e.until >= today]
    for line in allowed:
        say(line)
    for e in entries.values():
        if e.kind == "vulnerable" and (e.crate, e.version) not in group(hits):
            say(f"no longer needed, make update removes it: the allowance of {e.crate} {e.version} ({', '.join(e.advisories)})")
    for name, version in [] if args.no_age else sorted(c for c in crates if index.withdrawn(*c)):
        say(f"withdrawn from crates.io, so make check-deny stops on it: {name} {version}{place((name, version), locks)}: "
            f"run {by_hand((name, version), [], args, index) or 'make update'}")
    for line in stopped:
        say(f"NOT ALLOWED, {line}")
    count = f"{len(crates)} crates.io crates checked{', but not their age' if args.no_age else ''}, {len(allowed)} allowed by name"
    if not stopped:
        say(f"ok: {count}")
        return 0
    if args.report:
        say(f"{count}; {len(stopped)} not allowed: this run goes on, make check-crates would stop a release")
        return 0
    say(f"stopped: {count}, {len(stopped)} not allowed")
    return 1


def ignore_line(ident: str) -> re.Pattern:
    """An ignore that has its line for itself, without a comment."""
    return re.compile(rf'(?m)^[ \t]*\{{ id = "{re.escape(ident)}",(?:[^\n"#]|"(?:[^\n"\\]|\\.)*")*\}},?[ \t]*\n')


def ignores(text: str, ident: str) -> tuple[list, list, dict]:
    """A policy's ignores of one advisory, its other ignores, and the rest of it."""
    policy = tomllib.loads(text)
    every = policy.get("advisories", {}).pop("ignore", [])
    own = [i for i in every if ident == (i.get("id") if isinstance(i, dict) else i)]
    return own, [i for i in every if i not in own], policy


def set_ignore(policy: str, ident: str, line: str) -> None:
    """Makes `line` the policy's ignore of an advisory, or takes that out when it is empty. An ignore that somebody wrote in
    another form is not guessed at."""
    old = read_text(policy)
    there, *others = ignores(old, ident)
    wanted = tomllib.loads(f"ignore = [\n{line}]")["ignore"]
    if there == wanted:
        return
    if there:
        text = ignore_line(ident).sub(lambda _: line, old)
    else:
        text = re.sub(r"(?m)^ignore = \[\]$", "ignore = [\n]", old)
        text = re.sub(r"(?ms)^(ignore = \[\n.*?)^\]", lambda m: f"{m[1]}{line}]", text, count=1)
    try:
        right = ignores(text, ident) == (wanted, *others)
    except tomllib.TOMLDecodeError:
        right = False
    if not right:
        where = f"in the place of its ignore for {ident}" if there else "at the end of the ignore list of its [advisories]"
        change = f"write this line {where}, then run this again:\n{line.rstrip()}" if line else f"remove its ignore for {ident}, then run this again"
        raise Refused(f"{policy} is not written as make allow writes it. By hand, {change}")
    write_text(policy, text)
    if line:
        say(f"{policy}: ignore {'rewritten' if there else 'added'} for {ident}, used by {', '.join(wanted[0]['allow'])}, until {wanted[0]['expiry']}")
    else:
        say(f"{policy}: the ignore for {ident} is gone: nothing that is allowed needs it")


def add_ignores(policy: str, hits: list[Hit], entries: list[Allowed]) -> set[str]:
    """cargo-deny reads the policy alone, so an allowed advisory needs its ignore there, as long as it is allowed and for
    the crates that use what was found. Returns these advisories."""
    allowed, out = {(e.crate, e.version): e for e in entries if e.kind == "vulnerable"}, set()
    for advisory in ids(hits):
        covered = [(h, e) for h in hits if h.advisory == advisory and (e := allowed.get((h.crate, h.version))) and advisory in e.advisories]
        if covered:
            users = sorted({node_key(p)[0] for h, _ in covered for p in h.graph.get("parents") or []})
            last = max((e for _, e in covered), key=lambda e: (e.until, e.version))
            set_ignore(policy, advisory, f"    {{ id = {toml_text(advisory)}, allow = [{', '.join(map(toml_text, users))}], "
                                         f"expiry = {toml_text(last.until.isoformat())}, reason = {toml_text(last.reason)} }},\n")
            out.add(advisory)
    return out


def drop_ignores(policy: str, still: set[str]) -> None:
    with open(policy, "rb") as fh:
        every = tomllib.load(fh).get("advisories", {}).get("ignore", [])
    for ident in [i.get("id", "") if isinstance(i, dict) else str(i) for i in every]:
        if ident not in still and ident.startswith("RUSTSEC-"):
            set_ignore(policy, ident, "")


def cmd_allow(args, today: dt.date) -> int:
    if args.fresh and args.vulnerable:
        raise Refused("allow a crate as FRESH or as VULNERABLE, one at a time: neither covers the other")
    if not args.fresh and not args.vulnerable:
        return cmd_list(args, today)
    kind, spec = ("fresh", args.fresh) if args.fresh else ("vulnerable", args.vulnerable)
    m = re.fullmatch(r"([A-Za-z0-9_-]+)@([0-9][0-9A-Za-z.+-]*)", spec.strip())
    if not m:
        raise Refused(f"{spec!r} is not a crate with its exact version, such as ecdsa@0.17.1")
    # TOML has no place for a control character, nor UTF-8 for the bytes of another encoding.
    name, version, reason = m[1], m[2], " ".join("".join(c if c.isprintable() else " " for c in args.reason).split())
    if not reason:
        raise Refused('say why: REASON="..."')
    entries = [e for e in load_allowed(args.allow_file) if e.key != (kind, name, version)]
    old = next((e for e in load_allowed(args.allow_file) if e.key == (kind, name, version)), None)
    every = pairs(args.pairs) + pairs(args.frozen_pair)
    places = [(p, mf) for p, mf in every if (name, version) in locked(lock_path(mf))]
    if not places:
        raise Refused(f"{name} {version} is not in {', '.join(sorted({os.path.relpath(lock_path(mf)) for _, mf in every}))}")
    index = Index(args.index, args.now, bool(args.today))
    found: list[Hit] = []
    if kind == "fresh":
        index.load([name])
        if not index.fresh(name, version):
            raise Refused(f"{name} {version} is {int(index.age_days(name, version))} days old: it needs no allowance")
        entry = Allowed(kind, name, version, index.old_at(name, version).date(), reason)
    else:
        found = [h for p, mf in places for h in run_deny(p, mf)]
        hits = [h for h in found if (h.crate, h.version) == (name, version)]
        if not hits:
            raise Refused(f"no known vulnerability in {name} {version}: it needs no allowance")
        entry = Allowed(kind, name, version, today + dt.timedelta(days=MAX_ALLOW_DAYS), reason, ids(hits), old.via if old else [])
        if any(h.fix for h in hits):
            hand = by_hand((name, version), hits, args, index)
            say(f"note: {name} has a compatible fix ({fixed_in(hits)}), so make check-deny refuses this allowance: run {hand or 'make update'}")
    policies = sorted({h.policy for h in found if h.advisory in entry.advisories}) if args.edit_policies else []
    with together([args.allow_file, *policies]):
        for policy in policies:
            add_ignores(policy, [h for h in found if h.policy == policy and h.advisory in entry.advisories], entries + [entry])
        save_allowed(args.allow_file, entries + [entry])
    say(describe(entry))
    say(f"written to {args.allow_file}; commit it")
    return 0


def cargo(manifest: str, arguments: list[str]) -> subprocess.CompletedProcess:
    # An offline setting of this machine would keep every version, without a word.
    cmd = ["cargo", "update", "--config", "net.offline=false", "--manifest-path", manifest, "--color", "never", *arguments]
    try:
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              env=ENVIRONMENT, timeout=CARGO_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Cannot(f"run cargo update: {exc}") from exc


def cargo_error(proc: subprocess.CompletedProcess) -> str:
    lines = [l.rstrip() for l in proc.stderr.splitlines()]
    start = next((i for i, l in enumerate(lines) if l.startswith("error")), 0)
    return "\n".join(lines[start:start + 12])


def package_id(name: str, version: str) -> str:
    return f"{CRATES_IO.removeprefix('registry+')}#{name}@{version}"


def to_old_enough(manifest: str, crates) -> subprocess.CompletedProcess:
    """Moves these crates to their newest version that is old enough. Without a crate cargo update would move every one."""
    if not crates:
        return subprocess.CompletedProcess([], 0, "", "")
    return cargo(manifest, [*AGE_FILTER, *(package_id(*c) for c in sorted(crates))])


def security_fixes(manifest: str, policy: str, index: Index) -> list[str]:
    """Takes compatible fixes that the age filter held back, each without any other fresh crate. Returns notes for `fresh` entries."""
    notes: list[str] = []
    tried: set[tuple[str, str]] = set()
    path = lock_path(manifest)
    for _ in range(20):
        todo = [(k, h) for k, h in group(run_deny(policy, manifest)).items() if k not in tried and any(x.fix for x in h)]
        if not todo:
            break
        (name, version), hits = todo[0]
        tried.add((name, version))
        options = fixing((name, version), hits, index)
        if not options:
            continue
        fix, why = options[0], f"fixes {', '.join(ids(hits))}"
        old, before = read_text(path), locked(path)

        def others() -> list[tuple[str, str]]:
            index.sync_clock()
            new = locked(path) - before
            index.load(n for n, _ in new)
            return sorted(c for c in new if c != (name, fix) and index.fresh(*c))

        proc = cargo(manifest, ["--precise", fix, package_id(name, version)])
        if proc.returncode != 0:
            say(f"{name} {version}: cargo cannot move it to {fix}, which {why}: {cargo_error(proc).splitlines()[0]}")
            write_text(path, old)
            continue
        if extra := others():
            # Only the fix may be fresh: the crates that came with it go to versions that are old enough.
            to_old_enough(manifest, extra)
            if extra := others():
                write_text(path, old)
                allow = [f'make allow FRESH={name}@{fix} REASON="{why}"'] if index.fresh(name, fix) else []
                allow += [f'make allow FRESH={n}@{v} REASON="needed by {name} {fix}"' for n, v in extra]
                say(f"not taken: {name} {fix} {why}, but needs other crates younger than {MIN_AGE_DAYS} days: "
                    f"{', '.join(f'{n} {v}' for n, v in extra)}. To take it anyway:\n  "
                    + " && ".join([f"cargo update {name}@{version} --precise {fix}", *allow]))
                continue
        if index.fresh(name, fix):
            notes.append(f"{name}@{fix} {why}")
            say(f"security fix taken early: {name} {fix}, {int(index.age_days(name, fix))} days old: {why}")
    return notes


def direct_requirements(manifest: str) -> dict[str, set[str]]:
    root = os.path.dirname(os.path.abspath(manifest))
    with open(manifest, "rb") as fh:
        doc = tomllib.load(fh)
    files = [os.path.abspath(manifest)]
    for member in doc.get("workspace", {}).get("members", []):
        files += glob.glob(os.path.join(root, member, "Cargo.toml"))
    out: dict[str, set[str]] = {}
    for path in files:
        with open(path, "rb") as fh:
            m = tomllib.load(fh)
        tables = [m.get("workspace", {}).get("dependencies", {})]
        for holder in (m, *m.get("target", {}).values()):
            tables += [holder.get(k, {}) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
        for table in tables:
            for name, spec in table.items():
                spec = {"version": spec} if isinstance(spec, str) else spec
                if "version" in spec and not {"path", "git"} & set(spec):
                    out.setdefault(spec.get("package", name), set()).add(spec["version"])
    return out


def new_majors(manifest: str, index: Index) -> list[str]:
    wanted = direct_requirements(manifest)
    index.load(wanted)
    out = []
    for name, requirements in sorted(wanted.items()):
        old = [(n, v) for v, (when, yanked) in index.crates[name].items()
               if not yanked and when and (index.now - when).days >= MIN_AGE_DAYS and (n := numbers(v))]
        have = [numbers(re.sub(r"^[^0-9]*", "", r).split(",")[0]) for r in requirements]
        if old and all(have) and series(max(old)[0]) > max(series(h) for h in have):
            out.append(f"{name} {'/'.join(sorted(requirements))} -> {max(old)[1]}")
    return out


def cmd_update(args, today: dt.date) -> int:
    index = Index(args.index, args.now, bool(args.today))
    every = pairs(args.pairs) + pairs(args.frozen_pair)
    notes: list[str] = []
    with together([*(lock_path(m) for _, m in pairs(args.pairs)), args.allow_file, *sorted({p for p, _ in every})]):
        for policy, manifest in pairs(args.pairs):
            path = lock_path(manifest)
            old, before = read_text(path), locked(path)
            index.load(n for n, _ in before)
            withdrawn = {c for c in before if index.withdrawn(*c)}
            held = {c for c in before - withdrawn if index.fresh(*c)}
            say(f"{os.path.relpath(path)}: updating {len(before - held)} crates to their newest compatible version that is at least {MIN_AGE_DAYS} days old")
            if withdrawn:
                say(f"  withdrawn from crates.io: {', '.join(f'{n} {v}' for n, v in sorted(withdrawn))}")
            proc = to_old_enough(manifest, before - held)
            if withdrawn and (proc.returncode != 0 or set(group(run_deny(policy, manifest))) - before):
                # Nothing old enough takes the place of one of the withdrawn crates, or only when another goes back to a
                # vulnerable version: the others move without them, then each that can.
                write_text(path, old)
                proc = to_old_enough(manifest, before - held - withdrawn)
                for crate in sorted(withdrawn):
                    to_old_enough(manifest, {crate})
            index.sync_clock()
            if proc.returncode != 0:
                raise Refused(f"cargo update failed:\n{cargo_error(proc)}")
            new = locked(path) - before
            index.load(n for n, _ in new)
            if early := sorted(f"{n} {v}" for n, v in new if index.fresh(n, v)):
                raise Refused(f"cargo took versions younger than {MIN_AGE_DAYS} days ({', '.join(early)}): the age filter needs cargo 1.100 or newer")
            notes += security_fixes(manifest, policy, index)
            after = locked(path)
            came, gone = {}, {}
            for n, v in after - before:
                came.setdefault(n, []).append(v)
            for n, v in before - after:
                gone.setdefault(n, []).append(v)
            moved = [f"{n} {', '.join(sorted(gone[n]))} -> {', '.join(sorted(came[n]))}" for n in sorted(set(came) & set(gone))]
            say(f"{os.path.relpath(path)}: {len(moved)} crates updated, {len(set(came) - set(gone))} added, {len(set(gone) - set(came))} removed")
            wanted = direct_requirements(manifest)
            direct = [m for m in moved if m.split(" ")[0] in wanted]
            if direct:
                say(f"  used directly: {'; '.join(direct)}")
            if len(moved) > len(direct):
                say(f"  and {len(moved) - len(direct)} others: git diff {os.path.relpath(path)}")
            for n, v in sorted(held & after):
                say(f"  kept, already locked although fresh: {n} {v} (until {index.old_at(n, v):%Y-%m-%d %H:%M} UTC)")
            for line in new_majors(manifest, index):
                say(f"  new major version, not taken: {line}")
        hits = [h for p, m in every for h in run_deny(p, m)]
        locks = [lock_path(m) for _, m in every]
        crates = set().union(*map(locked, locks))
        index.load(n for n, _ in crates)
        entries = load_allowed(args.allow_file)
        found = group(hits)
        kept = []
        for e in entries:
            if e.kind == "fresh" and ((e.crate, e.version) not in crates or not index.fresh(e.crate, e.version)):
                say(f"allowance removed, no longer needed: {e.crate} {e.version} (fresh)")
            elif e.kind == "vulnerable" and not set(ids(found.get((e.crate, e.version), []))) & set(e.advisories):
                say(f"allowance removed, no longer needed: {e.crate} {e.version} ({', '.join(e.advisories)})")
            else:
                kept.append(e)
        for note in notes:
            crate, _, why = note.partition(" ")
            n, _, v = crate.partition("@")
            if (n, v) in crates and ("fresh", n, v) not in {e.key for e in kept}:
                kept.append(Allowed("fresh", n, v, index.old_at(n, v).date(), why))
        if [e.key for e in kept] != [e.key for e in entries]:
            save_allowed(args.allow_file, kept)
        if args.edit_policies:
            for policy in sorted({p for p, _ in every}):
                findings = [f for p, m in every if p == policy for f in deny_findings(p, m) if f.get("graphs")]
                others = {f["advisory"]["id"] for f in findings if f.get("code") != "vulnerability"}
                drop_ignores(policy, others | add_ignores(policy, [h for h in hits if h.policy == policy], kept))
        for (n, v), h in found.items():
            hand, fixable = by_hand((n, v), h, args, index), any(x.fix for x in h)
            holds = any(e.key == ("vulnerable", n, v) and e.until >= today and set(ids(h)) <= set(e.advisories) for e in kept)
            allow = "" if holds else f'. To go on with it: make allow VULNERABLE={n}@{v} REASON="why"'
            say(f"still vulnerable: {n} {v}{place((n, v), locks)} ({', '.join(ids(h))}), {fixed_in(h)}"
                + (f"; nothing compatible fixes it{allow}" if not fixable else f": run {hand}" if hand else ""))
        for n, v in sorted(c for c in crates if index.withdrawn(*c)):
            hand = by_hand((n, v), [], args, index)
            say(f"still withdrawn from crates.io: {n} {v}{place((n, v), locks)}: " + (f"run {hand}" if hand else
                f"no version that is at least {MIN_AGE_DAYS} days old fits in its place: run cargo update {n}@{v}, which takes a younger one "
                "or says which requirement is in the way, then make check-crates"))
    say("done. Run the tests, then review and commit the changes")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Checks, allows and updates the crates.io crates of a Cargo.lock.",
                                     epilog=RULES, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {
        "list": "print what is allowed (offline)",
        "check": "stop on a fresh or vulnerable crate that is not allowed",
        "allow": "allow one exact version as fresh or as vulnerable; without a version, print what is allowed",
        "update": f"move every crate to its newest compatible version that is at least {MIN_AGE_DAYS} days old",
    }
    for name, text in commands.items():
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("--today", help=argparse.SUPPRESS)
        p.add_argument("--index", default="https://index.crates.io", help=argparse.SUPPRESS)
        if name == "check":
            p.add_argument("--no-age", action="store_true", help="stop on the vulnerable crates alone, not on the fresh ones")
            p.add_argument("--report", action="store_true", help="print the findings, but do not stop")
        if name == "allow":
            p.add_argument("--fresh", default="", metavar="CRATE@VERSION", help=f"it is younger than {MIN_AGE_DAYS} days; ends when it is not")
            p.add_argument("--vulnerable", default="", metavar="CRATE@VERSION", help=f"it has a known vulnerability; ends after {MAX_ALLOW_DAYS} days")
            p.add_argument("--reason", default="", help="why; make check-deny and make check-crates print it")
        if name in ("allow", "update"):
            p.add_argument("--edit-policies", action="store_true", help="keep the advisory ignores of the policies in step")
        if name != "list":
            p.add_argument("--frozen-pair", action="append", default=[], metavar="POLICY:MANIFEST", help="check it too, but update never moves its lock")
        p.add_argument("allow_file", help="the TOML file of allowed crates")
        if name != "list":
            p.add_argument("pairs", nargs="+", metavar="POLICY:MANIFEST", help="a cargo-deny policy and a Cargo.toml, e.g. deny.toml:Cargo.toml")
    args = parser.parse_args(argv)
    args.now = dt.datetime.now(dt.timezone.utc)
    if args.today:
        args.now = dt.datetime.combine(dt.date.fromisoformat(args.today), args.now.timetz())
    try:
        return {"list": cmd_list, "check": cmd_check, "allow": cmd_allow, "update": cmd_update}[args.command](args, args.now.date())
    except Refused as exc:
        say(f"refused: {exc}")
        return 1
    except (Cannot, OSError) as exc:
        say(f"cannot {exc}")
        if getattr(args, "report", False):
            say("not checked: this run goes on, make check-crates would stop a release")
            return 0
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())

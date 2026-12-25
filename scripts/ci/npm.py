#!/usr/bin/env -S python3 -I
"""Checks, allows and updates the npm packages of a package-lock.json, as crates.py does for
crates: make npm-check, make npm-allow and make npm-update. Rules and usage: python3 -I scripts/ci/npm.py --help"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime as dt
import http.client
import http.server
import json
import os
import posixpath
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

try:
    import tomllib
except ModuleNotFoundError:
    print("npm: needs Python 3.11 or newer (tomllib)", file=sys.stderr)
    sys.exit(2)

MIN_AGE_DAYS = 7
MAX_ALLOW_DAYS = 30
NPM_TIMEOUT_S = 600
REGISTRY = "https://registry.npmjs.org"
# Given to every npm call. This machine's npm settings must not decide the answer: offline, npm audit reports nothing and
# exits 0; NODE_ENV=production or an omit setting leaves packages out of both audits; with legacy-peer-deps npm makes, and
# takes, a lock without the peers, which npm ci refuses elsewhere. And no package's script may run: without
# --ignore-scripts a git dependency's would, --package-lock-only or not.
NPM_FLAGS = [f"--userconfig={os.devnull}", "--offline=false", "--include=dev", "--include=optional", "--include=peer",
             "--legacy-peer-deps=false", "--ignore-scripts"]
# Kept from npm: with these npm-update would change nothing, or move packages between the tables of package.json. npm does
# not take the options against them together.
NPM_UNSET = re.compile("npm_config_(save|dry.run)", re.IGNORECASE)
HEADER = f"""# npm package versions that infra/ may use although they are fresh (younger than {MIN_AGE_DAYS} days) or vulnerable.
# make npm-allow and make npm-update write this file; make npm-check prints every entry that it uses.
"""
RULES = f"""rules:
  A package version is fresh until {MIN_AGE_DAYS} days after its publication on the npm registry, and
  vulnerable while npm audit reports an advisory for it. check stops (exit 1) on every fresh or
  vulnerable version the allow file does not list, on any package that was withdrawn or is not from the registry,
  holds another package's place, brings others with it (a bundle, a shrinkwrap), has other
  dependencies or commands in the lock than in the registry, or differs in integrity from the
  registry's, and on a missing or invalid registry signature; it prints every version it lets
  through. npm audit signatures reads installed packages only, and takes its keys
  from tuf-repo-cdn.sigstore.dev: while node_modules is not what the lock says, check prints that it
  did not look at the signatures.
  An entry holds for its one version, until its day. A fresh entry never covers a vulnerability. A
  vulnerable entry covers the advisories it names, for at most {MAX_ALLOW_DAYS} days.
  update takes a fresh version only when an entry names it. It changes package.json,
  package-lock.json and the allow file together or not at all, refuses to write over what somebody
  changed meanwhile, and removes the entries that the new lock does not need.
exit status: 0 done; 1 stopped or refused; 2 cannot check."""


class Cannot(Exception):
    pass


class Gone(Cannot):
    """The registry has the package no more."""


class Refused(Exception):
    pass


def say(message: str) -> None:
    print(f"npm: {message}", flush=True)


# ---- the allow file


@dataclass
class Allowed:
    kind: str
    package: str
    version: str
    until: dt.date
    reason: str
    advisories: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.kind, self.package, self.version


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
        needs = {"package", "version", "until", "reason"} | ({"advisories"} if kind == "vulnerable" else set())
        for number, entry in enumerate(doc.get(kind, []), 1):
            where = f"read {path}: {kind} entry {number}"
            if not isinstance(entry, dict) or set(entry) != needs:
                raise Cannot(f"{where} must have {', '.join(sorted(needs))}")
            try:
                until = dt.date.fromisoformat(str(entry["until"]))
            except ValueError as exc:
                raise Cannot(f"{where}: until must be a YYYY-MM-DD date") from exc
            advisories = entry.get("advisories", [])
            texts = [entry["package"], entry["version"], entry["reason"]]
            if not all(isinstance(t, str) and t.strip() for t in texts) or not (
                isinstance(advisories, list) and all(isinstance(a, str) and a.strip() for a in advisories)
            ):
                raise Cannot(f"{where}: package, version and reason are texts; advisories is a list of texts")
            if kind == "vulnerable" and not advisories:
                raise Cannot(f"{where} names no advisory")
            item = Allowed(kind, entry["package"], entry["version"], until, entry["reason"].strip(), advisories)
            if item.key in seen:
                raise Cannot(f"{where}: {item.package} {item.version} is listed twice")
            seen.add(item.key)
            out.append(item)
    return out


def read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            return fh.read()
    except (OSError, ValueError) as exc:
        raise Cannot(f"read {path}: {exc}") from exc


def beside(path: str, text: str) -> str:
    """A new file next to this one, with this text. A rename, which needs no room on the disk, puts it in this one's place."""
    folder = os.path.dirname(os.path.abspath(path))
    try:
        mode = os.stat(path).st_mode & 0o7777 if os.path.exists(path) else 0o644
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=f".{os.path.basename(path)}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(tmp, mode)
        except BaseException:
            os.unlink(tmp)
            raise
    except OSError as exc:
        raise Cannot(f"write {path}: {exc}") from exc
    return tmp


def write_text(path: str, text: str) -> None:
    tmp = beside(path, text)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):  # a signal that comes with the rename finds it done
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def together(texts: dict[str, str]):
    """Gives a function that changes one of these files, which were read as `texts`. They change together or not at all:
    what it has changed comes back when the block fails or a signal ends it."""
    ending, before = False, {}

    def stop(number, _frame):
        if not ending:  # a second signal must not stop the way back
            raise SystemExit(128 + number)

    def change(path: str, text: str) -> None:
        if read_text(path) != texts[path]:
            raise Refused(f"{path} was changed meanwhile: run it again")
        before[path] = beside(path, texts[path])  # now: later the disk may have no room for the way back
        write_text(path, text)

    handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        for number, handler in handlers.items():
            if handler != signal.SIG_IGN:  # nohup's
                signal.signal(number, stop)
        yield change
        ending = True
        for old in before.values():
            os.unlink(old)
    except BaseException:
        ending = True
        for path, old in before.items():
            os.replace(old, path)
        say("everything is back as it was")
        raise
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)


def toml_text(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def save_allowed(path: str, entries: list[Allowed], write=write_text) -> None:
    parts = [HEADER]
    for e in sorted(entries, key=lambda e: (e.kind != "vulnerable", e.package, e.version)):
        lines = [f"[[{e.kind}]]", f"package = {toml_text(e.package)}", f"version = {toml_text(e.version)}"]
        if e.kind == "vulnerable":
            lines.append(f"advisories = [{', '.join(map(toml_text, e.advisories))}]")
        lines += [f"until = {toml_text(e.until.isoformat())}", f"reason = {toml_text(e.reason)}"]
        parts.append("\n".join(lines) + "\n")
    write(path, "\n".join(parts))


def named(e: Allowed) -> str:
    return f"{e.package} {e.version} ({', '.join(e.advisories) or 'fresh'})"


def describe(e: Allowed) -> str:
    what = f"fresh until {e.until}" if e.kind == "fresh" else f"vulnerable ({', '.join(e.advisories)}) until {e.until}"
    return f"allowed: {e.package} {e.version}, {what}. Reason: {e.reason}"


# ---- the lock and the registry


@dataclass(frozen=True)
class Locked:
    package: str
    version: str
    path: str
    integrity: str
    optional: bool
    asks: str


def asks(name: str, entry: dict) -> str:
    """The packages that one needs and the commands that it brings: npm takes both from the lock, not from the package."""
    needs = {**(entry.get("dependencies") or {}), **(entry.get("optionalDependencies") or {})}
    brings = entry.get("bin") or {}
    brings = {name: brings} if isinstance(brings, str) else dict(zip(brings, brings)) if isinstance(brings, list) else brings
    # Tidied as npm does before it writes the lock; the registry has them as their owner wrote them.
    commands = {posixpath.basename(re.sub(r"[\\:]", "/", command)): posixpath.normpath("/./" + path.replace("\\", "/"))[1:]
                for command, path in brings.items() if isinstance(path, str)}
    return json.dumps([needs, entry.get("peerDependencies") or {}, {c: path for c, path in commands.items() if c and path}], sort_keys=True)


def lock_path(project: str) -> str:
    path = os.path.join(project, "package-lock.json")
    if os.path.exists(os.path.join(project, "npm-shrinkwrap.json")):
        raise Refused(f"{path}: npm 11 reads the npm-shrinkwrap.json beside it instead")
    return path


def read_lock(project: str) -> list[Locked]:
    """Every package of the lock, which must all come from the public registry."""
    path = lock_path(project)
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Cannot(f"read {path}: {exc}") from exc
    if doc.get("lockfileVersion") not in (2, 3) or not isinstance(doc.get("packages"), dict):
        raise Cannot(f"read {path}: not a lockfile of version 2 or 3")
    out, problems = [], []
    for where, entry in doc["packages"].items():
        if where == "":
            continue
        name = where.rsplit("node_modules/", 1)[-1]
        version, resolved, integrity = entry.get("version", ""), entry.get("resolved", ""), entry.get("integrity", "")
        if entry.get("name", name) != name:
            problems.append(f"{where} holds another package: {entry['name']} {version}")
            continue
        # A mark counts whatever its value: npm takes [] for true. npm fetches an entry marked inBundle from its `resolved`
        # like any other: the mark excuses nothing.
        if "link" in entry or "inBundle" in entry:
            problems.append(f"{where} is {'a link' if 'link' in entry else 'marked as bundled in another package'}")
            continue
        if "hasShrinkwrap" in entry or "_hasShrinkwrap" in entry:
            problems.append(f"{where} has an npm-shrinkwrap.json of its own, and npm 11 installs what that names")
        expected = f"{REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
        if resolved != expected:
            problems.append(f"{where} comes from {resolved or 'nowhere'}, not {expected}")
        if not integrity.startswith("sha512-"):
            problems.append(f"{where} has no sha512 integrity")
        out.append(Locked(name, version, where, integrity, bool(entry.get("optional")), asks(name, entry)))
    if problems:
        raise Refused(f"{path}:\n  " + "\n  ".join(problems))
    return out


def installed(project: str, locked: list[Locked]) -> bool:
    """Whether node_modules holds what the lock says, by npm's own record of what it installed."""
    try:
        with open(os.path.join(project, "node_modules", ".package-lock.json"), encoding="utf-8") as fh:
            there = {path: (entry.get("version"), entry.get("integrity")) for path, entry in json.load(fh)["packages"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False
    return all(there[i.path] == (i.version, i.integrity) if i.path in there else i.optional for i in locked)


class Registry:
    """Publication times, deprecations and integrities of npm packages, from the registry."""

    def __init__(self, url: str, now: dt.datetime):
        self.url, self.now, self.docs = url.rstrip("/"), now, {}

    def load(self, names, gone: set[str] | None = None) -> None:
        """Asks for each package once. One that the registry has no more goes into `gone`; without that, it stops."""
        answers = {name: concurrent.futures.Future() for name in sorted(set(names) - set(self.docs))}

        def fetch(some: list[str]) -> None:
            for name in some:
                try:
                    answers[name].set_result(self._fetch(name))
                except Exception as exc:
                    answers[name].set_exception(exc)

        for n in range(8):  # daemons, no ThreadPoolExecutor: Python would wait for its threads at the end, also at the one by a signal
            threading.Thread(target=fetch, args=(list(answers)[n::8],), daemon=True).start()
        for name, answer in answers.items():
            try:
                self.docs[name] = answer.result()
            except Gone:
                if gone is None:
                    raise
                gone.add(name)

    def _fetch(self, name: str) -> dict:
        quoted = urllib.parse.quote(name, safe="@")
        request = urllib.request.Request(f"{self.url}/{quoted}", headers={"Accept": "application/json"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(request, timeout=60) as reply:
                    doc = json.load(reply)
                break
            except (OSError, ValueError, http.client.HTTPException) as exc:
                if isinstance(exc, urllib.error.HTTPError) and exc.code in (404, 410, 451):
                    raise Gone(f"read {name} from {self.url}: {exc}") from exc
                if attempt == 3:
                    raise Cannot(f"read {name} from {self.url}: {exc}") from exc
                time.sleep(2**attempt)
        if isinstance(doc.get("time"), dict) and doc["time"].get("unpublished"):
            raise Gone(f"read {name} from {self.url}: it was unpublished")
        if not isinstance(doc.get("time"), dict) or not isinstance(doc.get("versions"), dict):
            raise Cannot(f"read {name} from {self.url}: no publication times")
        return doc

    def published(self, name: str, version: str) -> dt.datetime:
        when = self.docs.get(name, {}).get("time", {}).get(version)
        if not isinstance(when, str):
            raise Cannot(f"find the publication date of {name} {version} in {self.url}")
        return dt.datetime.fromisoformat(when.replace("Z", "+00:00"))

    def fresh(self, name: str, version: str) -> bool:
        return (self.now - self.published(name, version)).total_seconds() < MIN_AGE_DAYS * 86400

    def integrity(self, name: str, version: str) -> str:
        return self.docs.get(name, {}).get("versions", {}).get(version, {}).get("dist", {}).get("integrity", "")

    def deprecated(self, name: str, version: str) -> str:
        """In one line, whatever its owner wrote: audit.py reads what is printed line by line."""
        return " ".join(str(self.docs.get(name, {}).get("versions", {}).get(version, {}).get("deprecated") or "").split())

    def refuse_bundles(self, locked: list[Locked]) -> None:
        """npm installs what a package brings in its own tarball, and npm audit hears of that only while the lock names it."""
        found = {f"{i.package} {i.version}" for i in locked if self.docs[i.package]["versions"].get(i.version, {}).get("bundleDependencies")}
        if found:
            raise Refused(f"npm audit does not see the packages that these bring in their own tarballs: {', '.join(sorted(found))}")

    def versions(self, name: str) -> list[str]:
        return list(self.docs.get(name, {}).get("versions", {}))


class Documents(http.server.BaseHTTPRequestHandler):
    """Gives npm the packages' documents in `server.docs`, and sends it on to the registry for everything else."""

    def do_GET(self):
        doc = self.server.docs.get(urllib.parse.unquote(self.path[1:]))
        self.send_response(200 if doc else 302)
        self.send_header("Cache-Control", "no-store")
        if not doc:
            self.send_header("Location", self.server.registry + self.path)
        self.end_headers()
        if doc:
            self.wfile.write(json.dumps(doc).encode())

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def exempting(registry: Registry, versions: set[tuple[str, str]]):
    """The registry's address for an npm whose age limit spares these versions alone, and the options that go with it. npm itself
    can lift the limit for a package only with all its versions, so it gets such a package's document from here, with an old
    date for them."""
    if not versions:
        yield registry.url, []
        return
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Documents)
    server.registry, server.docs = registry.url, {}
    for package, version in versions:
        doc = server.docs.setdefault(package, {**registry.docs[package], "time": dict(registry.docs[package]["time"])})
        doc["time"][version] = "2000-01-01T00:00:00.000Z"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # No proxy reaches this address. The option replaces the variable, so it repeats it.
        direct = os.environ.get("no_proxy") or os.environ.get("NO_PROXY", "")
        yield f"http://127.0.0.1:{server.server_address[1]}", [f"--noproxy=127.0.0.1,{direct}"]
    finally:
        server.shutdown()
        server.server_close()


def numbers(version: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version.strip())
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def run_npm(project: str, arguments: list[str], registry: str) -> subprocess.CompletedProcess:
    command = ["npm", *arguments, f"--registry={registry}/", *NPM_FLAGS]
    env = {name: value for name, value in os.environ.items() if not NPM_UNSET.match(name)}
    try:
        return subprocess.run(command, cwd=project, env=env, capture_output=True, text=True, timeout=NPM_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Cannot(f"run {' '.join(command)}: {exc}") from exc


def npm_report(project: str, arguments: list[str], registry: str) -> dict:
    """What npm answers with --json. An npm that prints nothing, or an error, has checked nothing."""
    proc = run_npm(project, [*arguments, "--json"], registry)
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        report = None
    if isinstance(report, dict) and "error" not in report:
        return report
    said = report if isinstance(report, dict) else {}
    summary = said["error"].get("summary") if isinstance(said.get("error"), dict) else ""
    why = said.get("message") or summary or proc.stderr.strip() or f"no report, exit {proc.returncode}"
    raise Cannot(f"run npm {' '.join(arguments)}: {str(why)[:500]}")


@dataclass
class Advisory:
    package: str
    ids: list[str]
    versions: set[str]
    title: str


def audit(project: str, registry: str, locked: list[Locked]) -> list[Advisory]:
    report = npm_report(project, ["audit", "--package-lock-only"], registry)
    if report.get("auditReportVersion") != 2 or not isinstance(report.get("vulnerabilities"), dict):
        raise Cannot("read npm audit's report: it is not one of version 2")
    by_path = {item.path: item.version for item in locked}
    out = []
    for name, finding in report["vulnerabilities"].items():
        own = [via for via in finding.get("via", []) if isinstance(via, dict)]
        if not own:
            continue
        ids = sorted({str(via.get("url", "")).rsplit("/", 1)[-1] or str(via.get("source", "")) for via in own})
        versions = {by_path[node] for node in finding.get("nodes", []) if node in by_path}
        out.append(Advisory(name, ids, versions, "; ".join(sorted({" ".join(str(via.get("title", "")).split()) for via in own}))))
    return out


def unsigned(project: str, registry: str) -> list[str]:
    """The installed packages whose registry signature or attestation is missing or invalid."""
    report = npm_report(project, ["audit", "signatures"], registry)
    if not isinstance(report.get("invalid"), list) or not isinstance(report.get("missing"), list):
        raise Cannot("read npm audit signatures' report: it does not list the invalid and the missing ones")
    out = [f"{p.get('name')} {p.get('version')}: npm audit signatures: invalid ({p.get('code')})" for p in report["invalid"]]
    return out + [f"{p.get('name')} {p.get('version')}: npm audit signatures: missing" for p in report["missing"]]


# ---- commands


def cmd_list(args, today: dt.date) -> int:
    entries = load_allowed(args.allow_file)
    current = [e for e in entries if e.until >= today]
    for e in current:
        say(describe(e))
    for e in entries:
        if e.until < today and e.kind == "vulnerable":
            say(f"ENDED on {e.until}, a check stops while npm audit reports it: {named(e)}. Reason: {e.reason}")
    if not current and not getattr(args, "quiet", False):
        say(f"nothing is allowed ({args.allow_file})")
    return 0


def findings(args, folder: str, today: dt.date, registry: Registry) -> tuple[list[str], list[str], list[Allowed], list[str]]:
    """What stops the check of this folder's lock, what it lets through, the allowances that the lock does not need, and
    what npm could not say."""
    allowed = {e.key: e for e in load_allowed(args.allow_file)}
    locked = read_lock(folder)
    gone: set[str] = set()
    registry.load((item.package for item in locked), gone)
    if locked and gone.issuperset(i.package for i in locked):
        raise Cannot(f"read any package of the lock from {registry.url}: it answers that it has none of them")
    there = [i for i in locked if i.package not in gone and i.version in registry.versions(i.package)]
    registry.refuse_bundles(there)
    stops, through, failed, needed = [], [], [], set()
    for package, version in sorted({(i.package, i.version) for i in locked} - {(i.package, i.version) for i in there}):
        stops.append(f"{package} {version} was withdrawn: the registry has it no more")
    for package, version, said in sorted({(i.package, i.version, i.asks) for i in there}):
        if said != asks(package, registry.docs[package]["versions"][version]):
            stops.append(f"{package} {version}: the lock gives it other dependencies or commands than the registry does")
    for item in sorted(set((i.package, i.version, i.integrity) for i in there)):
        package, version, integrity = item
        if registry.integrity(package, version) != integrity:
            stops.append(f"{package} {version}: the lock's integrity is not the registry's")
        if registry.fresh(package, version):
            entry = allowed.get(("fresh", package, version))
            needed.add(("fresh", package, version))
            if entry is None or entry.until < today:
                ready = (registry.published(package, version) + dt.timedelta(days=MIN_AGE_DAYS)).date()
                stops.append(f"{package} {version} is fresh until {ready}: make npm-allow FRESH={package}@{version} REASON=\"why\"")
            else:
                through.append(describe(entry))
        note = registry.deprecated(package, version)
        if note:
            through.append(f"deprecated: {package} {version}: {note}")
    try:
        reported = audit(folder, args.registry, locked)
    except Cannot as exc:
        reported, needed = [], set(allowed)  # which allowance is needed is not known either
        failed.append(str(exc))
    for advisory in reported:
        for version in sorted(advisory.versions) or ["?"]:
            entry = allowed.get(("vulnerable", advisory.package, version))
            if entry is not None and set(entry.advisories) & set(advisory.ids):
                needed.add(entry.key)
            if entry is None:
                lapse = ""
            elif new := sorted(set(advisory.ids) - set(entry.advisories)):
                lapse = f"; its allowance does not name {', '.join(new)}"
            elif entry.until < today:
                lapse = f"; its allowance ended on {entry.until}"
            elif entry.until > today + dt.timedelta(days=MAX_ALLOW_DAYS):
                lapse = f"; its allowance until {entry.until} is more than {MAX_ALLOW_DAYS} days ahead"
            else:
                through.append(describe(entry))
                continue
            stops.append(
                f"{advisory.package} {version} is vulnerable ({', '.join(advisory.ids)}: {advisory.title}): "
                f"update it, or make npm-allow VULNERABLE={advisory.package}@{version} REASON=\"why\"{lapse}"
            )
    if not installed(args.project, locked):
        why = "node_modules is missing or not what the lock says"
        if getattr(args, "signatures", False):
            failed.append(f"check the signatures: {why}, though npm ci has just run: a package of the lock that nothing needs?")
        else:
            through.append(f"signatures not checked: {why} (make infra-install)")
    elif len(there) < len(locked):
        through.append("signatures not checked: npm asks the registry for every version, and one was withdrawn")
    else:
        try:
            stops += unsigned(args.project, args.registry)
        except Cannot as exc:
            failed.append(str(exc))
    return stops, through, [e for key, e in allowed.items() if key not in needed], failed


def cmd_check(args, today: dt.date) -> int:
    stops, through, unneeded, failed = findings(args, args.project, today, Registry(args.registry, args.now))
    for e in unneeded:
        if e.kind == "vulnerable" or e.until < today:  # a fresh one may wait for npm-update
            through.append(f"no longer needed, make npm-update removes it: the allowance of {named(e)}")
    return verdict(args, stops, through, failed)


def verdict(args, stops: list[str], through: list[str], failed: list[str]) -> int:
    for line in through:
        say(line)
    for line in stops:
        say(f"STOP: {line}")
    for line in failed:
        say(f"cannot {line}")
    if stops and not args.report:
        return 1
    if failed:
        return 2
    say(f"{args.project}/package-lock.json: {len(stops)} finding(s)" if stops else f"{args.project}/package-lock.json: ok")
    return 0


def cmd_allow(args, today: dt.date) -> int:
    if not args.fresh and not args.vulnerable:
        return cmd_list(args, today)
    if args.fresh and args.vulnerable:
        raise Refused("allow one version at a time: FRESH or VULNERABLE")
    spec = args.fresh or args.vulnerable
    match = re.fullmatch(r"(@?[^@\s]+)@([0-9][^@\s]*)", spec)
    if match is None:
        raise Refused(f"{spec}: name it as package@version")
    package, version = match[1], match[2]
    reason = args.reason.strip()
    if not reason:
        raise Refused("give a REASON; every check prints it")
    if args.fresh:
        registry = Registry(args.registry, args.now)
        registry.load([package])
        if not registry.fresh(package, version):
            raise Refused(f"{package} {version} is older than {MIN_AGE_DAYS} days: it needs no allowance")
        until = (registry.published(package, version) + dt.timedelta(days=MIN_AGE_DAYS)).date()
        entry = Allowed("fresh", package, version, until, reason)
    else:
        locked = read_lock(args.project)
        ids = sorted({i for a in audit(args.project, args.registry, locked) if a.package == package and version in a.versions for i in a.ids})
        if not ids:
            raise Refused(f"npm audit reports nothing for {package} {version} in {args.project}")
        entry = Allowed("vulnerable", package, version, today + dt.timedelta(days=MAX_ALLOW_DAYS), reason, ids)
    save_allowed(args.allow_file, [e for e in load_allowed(args.allow_file) if e.key != entry.key] + [entry])
    say(describe(entry))
    return 0


def cmd_update(args, today: dt.date) -> int:
    manifest, lock = os.path.join(args.project, "package.json"), lock_path(args.project)
    texts = {path: read_text(path) for path in (manifest, lock, args.allow_file)}
    try:
        doc = json.loads(texts[manifest])
    except ValueError as exc:
        raise Cannot(f"read {manifest}: {exc}") from exc
    direct = {**doc.get("dependencies", {}), **doc.get("devDependencies", {})}
    unknown = sorted(set(args.hold) - set(direct))
    if unknown:
        raise Refused(f"--hold {', '.join(unknown)}: not a direct dependency in {manifest}")
    loose = [f"{name} {spec}" for name, spec in direct.items() if numbers(spec) is None]
    if loose:
        raise Refused(f"{manifest} pins only exact versions: {', '.join(loose)}")
    entries = load_allowed(args.allow_file)
    fresh = {(e.package, e.version) for e in entries if e.kind == "fresh" and e.until >= today}
    registry = Registry(args.registry, args.now)
    registry.load(direct)
    try:
        registry.load(package for package, _ in fresh)
    except Cannot as exc:
        raise Cannot(f"{exc}; {args.allow_file} allows a fresh version of it") from exc
    moves, held, majors = [], [], []
    for name, spec in sorted(direct.items()):
        current = numbers(spec)
        candidates = []
        for version in registry.versions(name):
            v = numbers(version)
            if v is None or registry.deprecated(name, version):
                continue
            if registry.fresh(name, version) and (name, version) not in fresh:
                continue
            candidates.append((v, version))
        same_major = [c for c in candidates if current and c[0][0] == current[0] and c[0] > current]
        if same_major and name in args.hold:
            held.append(f"{name} {max(same_major)[1]} (package.json keeps {spec})")
        elif same_major:
            moves.append(f"{name}@{max(same_major)[1]}")
        newer_major = [c for c in candidates if current and c[0][0] > current[0]]
        if newer_major:
            majors.append(f"{name} {max(newer_major)[1]}")
    # Left alone, npm takes the newest version of an indirect package whatever its age.
    cutoff = (args.now - dt.timedelta(days=MIN_AGE_DAYS)).isoformat(timespec="milliseconds")
    quiet = ["--no-audit", "--no-fund"]
    lock_only = ["--package-lock-only", *quiet, f"--before={cutoff}"]
    calls = [["update", *lock_only], ["ci", "--dry-run", *quiet]]
    if moves:
        say(f"updating {', '.join(moves)}")
        calls.insert(0, ["install", "--save-exact", *lock_only, *moves])
    # npm does nothing at all while it may not see a version that package.json names, so it sees that one whatever its age.
    spared = fresh | {(name, spec) for name, spec in direct.items() if spec in registry.versions(name) and registry.fresh(name, spec)}
    with together(texts) as change, tempfile.TemporaryDirectory(prefix="npm-update.") as folder:
        # npm works on copies: in the project it would write into node_modules, as installed, the versions that it only locks.
        work = os.path.join(folder, os.path.basename(os.path.abspath(args.project)))  # npm names a nameless package after its folder
        os.mkdir(work)
        copies = {path: os.path.join(work, os.path.basename(path)) for path in (lock, manifest)}
        for path, copy in copies.items():
            write_text(copy, texts[path])
        with exempting(registry, spared) as (url, options):
            for call in calls:
                proc = run_npm(work, [*call, *options], url)
                # When it may take no version of an optional package, npm update leaves it out without a word; npm ci minds.
                if left_out := re.findall(r"Missing: (\S+) from lock file", proc.stderr):
                    raise Refused(f"npm update left out {', '.join(left_out)}, and npm ci refuses a lock without it; "
                                  f"if it is younger than {MIN_AGE_DAYS} days, it needs an allowance of its own")
                if proc.returncode != 0:
                    raise Cannot(f"{' '.join(['npm', *(a for a in call if a[0] != '-')])}: {proc.stderr.strip()[:2000]}")
        # A fresh version that the lock had already is for check to stop on.
        taken = {(i.package, i.version) for i in read_lock(work) if i.integrity not in texts[lock]} - fresh
        registry.load(package for package, _ in taken)
        if early := sorted(f"{package} {version}" for package, version in taken if registry.fresh(package, version)):
            raise Refused(f"npm took versions younger than {MIN_AGE_DAYS} days that are not allowed: {', '.join(early)}")
        stops, through, unneeded, failed = findings(args, work, today, registry)
        if failed:
            raise Cannot(failed[0])
        for path, copy in copies.items():
            change(path, read_text(copy))
        if unneeded:
            save_allowed(args.allow_file, [e for e in entries if e not in unneeded], change)
    for line in held:
        say(f"a newer version is out, held: {line}")
    for line in majors:
        say(f"a new major is out, not taken: {line}")
    for e in unneeded:
        say(f"allowance removed, no longer needed: {named(e)}")
    say("node_modules is as it was: make infra-install brings it in step with the lock")
    return verdict(args, stops, through, failed)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Checks, allows and updates the npm packages of a package-lock.json.",
                                     epilog=RULES, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {
        "list": "print what is allowed (offline)",
        "check": "stop on a fresh, vulnerable, unsigned or foreign package that is not allowed",
        "allow": "allow one exact version as fresh or as vulnerable; without a version, print what is allowed",
        "update": f"move every package to its newest version in its major that is at least {MIN_AGE_DAYS} days old, or allowed as fresh",
    }
    for name, text in commands.items():
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("--today", help=argparse.SUPPRESS)
        p.add_argument("--registry", default=REGISTRY, help=argparse.SUPPRESS)
        if name == "list":
            p.add_argument("--quiet", action="store_true", help="print nothing when nothing is allowed")
        if name in ("check", "update"):
            p.add_argument("--report", action="store_true", help="print the findings, but do not stop")
        if name == "check":
            p.add_argument("--signatures", action="store_true", help="for right after npm ci: exit 2 when it cannot look at the signatures")
        if name == "update":
            p.add_argument("--hold", action="append", default=[], metavar="PACKAGE",
                           help="keep its version in package.json, and print the newer one that is out; may be repeated")
        if name == "allow":
            p.add_argument("--fresh", default="", metavar="PACKAGE@VERSION", help=f"it is younger than {MIN_AGE_DAYS} days; ends when it is not")
            p.add_argument("--vulnerable", default="", metavar="PACKAGE@VERSION", help=f"it has a known vulnerability; ends after {MAX_ALLOW_DAYS} days")
            p.add_argument("--reason", default="", help="why; every check prints it")
        p.add_argument("allow_file", help="the TOML file of allowed packages")
        if name != "list":
            p.add_argument("project", help="the folder of package.json and package-lock.json")
    args = parser.parse_args(argv)
    args.registry = args.registry.rstrip("/")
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
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())

"""The files of a chat in its VM, for the messenger. ai-env on the owner's Mac (vm_place.rs) runs this text there as
`python3 -I -c TEXT PROJECT NAME COMMAND ...`, as the chat's agent and in the folder where its Claude runs:

    look PATH                      {"path", "size", "sha256"} of a file that may be sent, its path without any link; a
                                   relative PATH starts in the project
    read PATH SIZE SHA256          the bytes of that file, when it is the same still
    there NUMBER FILE SHA256       {"path"} of a received file, null when it is not there
    write NUMBER FILE SIZE SHA256  standard input becomes that file: {"path"}

A refusal is one line on standard error and exit 3. The rules are the same as for files on a Mac (here.rs).
"""
import hashlib
import json
import os
import signal
import stat
import sys

BYTES_MAX = 100_000_000
PIECE = 1 << 20
FOLDER = b".ai-env-messages"
SECRETS = "it is a .env file: such a file holds secrets and is never sent"
CHANGED = "it changed since it was looked at: send it again"
ELSEWHERE = "it is neither in the project nor among the received files: copy it into the project first, then send the copy"
NO_PROJECT = "this chat works in the home folder, which is no project: only a received file can be sent"


class Refused(Exception):
    pass


def is_env_file(name):
    name = name.lower()
    return name == b".env" or name.startswith(b".env.") and name[5:] not in (b"example", b"sample", b"template")


def descend(base, folders, make=False):
    """The folder `folders` below `base`, opened one by one, so that no link among them is followed."""
    at = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    for folder in folders:
        if make:
            try:
                os.mkdir(folder, 0o700, dir_fd=at)
            except FileExistsError:
                pass
        above, at = at, os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at)
        os.close(above)
        if make:
            os.fchmod(at, 0o700)
    return at


def ordinary(folder, name):
    """The ordinary file `name` of the open `folder`: opened once, and judged as it is open. And what it is."""
    file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    kind = os.fstat(file)
    if stat.S_ISDIR(kind.st_mode):
        raise Refused("it is a folder")
    if not stat.S_ISREG(kind.st_mode):
        raise Refused("it is no ordinary file")
    return os.fdopen(file, "rb", buffering=0), kind


def to_send(path):
    """The file with the real path `path`, opened, and its size, when it may be sent."""
    base = next((base for base in (project, received) if base and path.startswith(base + b"/")), None)
    if base is None:
        raise Refused(ELSEWHERE if project else NO_PROJECT)
    *folders, name = path[len(base) + 1:].split(b"/")
    if is_env_file(name):
        raise Refused(SECRETS)
    file, kind = ordinary(descend(base, folders), name)
    for folder in filter(None, (project, os.getcwdb())):
        try:
            env = os.stat(os.path.join(folder, b".env"))
        except OSError:
            continue
        if os.path.samestat(env, kind):
            raise Refused(SECRETS)
    if kind.st_size == 0:
        raise Refused("it is empty")
    if kind.st_size > BYTES_MAX:
        raise Refused("it is larger than 100 MB")
    return file, kind.st_size


def copied(source, to, most):
    """The size and the SHA-256 of what `source` holds, written into `to` when there is one. It ends beyond `most` bytes."""
    size, sha256 = 0, hashlib.sha256()
    while piece := source.read(PIECE):
        size += len(piece)
        if size > most:
            break
        sha256.update(piece)
        if to:
            to.write(piece)
    return size, sha256.hexdigest()


def look(given):
    path = os.path.realpath(os.path.join(project or home, given), strict=True)
    if is_env_file(os.path.basename(given)):
        raise Refused(SECRETS)
    file, _ = to_send(path)
    size, sha256 = copied(file, None, BYTES_MAX)
    if not 0 < size <= BYTES_MAX:
        raise Refused(CHANGED)
    try:
        return {"path": path.decode(), "size": size, "sha256": sha256}
    except UnicodeDecodeError:
        raise Refused("its path is not UTF-8: rename it first") from None


def read(path, size, sha256):
    if os.path.realpath(path) != path:
        raise Refused(CHANGED)
    file, now = to_send(path)
    if now != size or copied(file, sys.stdout.buffer, size) != (size, sha256):
        raise Refused(CHANGED)


def is_there(folder, file, sha256):
    try:
        there, _ = ordinary(folder, file)
    except FileNotFoundError:
        return False
    if copied(there, None, BYTES_MAX)[1] != sha256:
        raise Refused("another file is there under this name already: move that one away first")
    return True


def write(folder, file, size, sha256):
    beside = b".part-" + os.urandom(8).hex().encode()
    part = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        with os.fdopen(part, "wb") as to:
            got = copied(sys.stdin.buffer, to, size)
            to.flush()
            os.fsync(to.fileno())
        if got != (size, sha256):
            raise Refused("what came is not the file that was announced")
        try:
            # A link never takes the place of a file that is there, as a rename does.
            os.link(beside, file, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
        except FileExistsError:
            if not is_there(folder, file, sha256):
                raise
    finally:
        os.unlink(beside, dir_fd=folder)


def main():
    if command == "look":
        return look(os.fsencode(rest[0]))
    if command == "read":
        return read(os.fsencode(rest[0]), int(rest[1]), rest[2])
    number, file, *announced = rest
    path = {"path": os.path.join(received.decode(), number, file)}
    folders = [FOLDER, os.path.basename(received), number.encode()]
    if command == "write":
        size, sha256 = announced
        write(descend(home, folders, make=True), file.encode(), int(size), sha256)
        return path
    try:
        folder = descend(home, folders)
    except FileNotFoundError:
        return {"path": None}
    return path if is_there(folder, file.encode(), announced[0]) else {"path": None}


# The Mac ends this program with a signal: what was being written goes too.
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
os.umask(0o077)
command, *rest = sys.argv[3:]
try:
    home = os.path.realpath(os.environb[b"HOME"])
    received = os.path.join(home, FOLDER, os.fsencode(sys.argv[2]))
    project = os.path.realpath(os.fsencode(sys.argv[1]))
    if os.path.commonpath((home, project)) == project:
        project = None
    answer = main()
    if answer:
        print(json.dumps(answer))
except (Refused, OSError) as why:
    text = str(why) if isinstance(why, Refused) else "there is no such file (a relative path starts in the project)" if isinstance(why, FileNotFoundError) else os.strerror(why.errno or 0)
    print(text, file=sys.stderr)
    sys.exit(3)

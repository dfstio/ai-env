#!/usr/bin/env python3
"""prepare.py FOLDER: puts together what the rehearsal's image is built from (README.md): the program that the live stack was
made by, the one of its last deploy, and the one of this working tree, each with the relay's deploy files that it reads; and
job.sh, which builds the image and runs it. Only what git knows or would add goes in: no settings of a real stack, which git
ignores."""

import io
import pathlib
import shutil
import subprocess
import sys
import tarfile

# The commits that the live stack was deployed from: the one that made the relay that runs, and the last one.
COMMITS = {"live": "93cf931", "network": "3bbf609"}
PARTS = ["infra", "crates/ai-env-relay/deploy"]
# Without a network: whatever the providers want has to come from the simulated AWS.
JOB = """set -eu
docker build -t ai-env-rehearsal .
docker run --rm --network none --memory 4g ai-env-rehearsal "$@"
"""
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def git(*words):
    return subprocess.run(["git", "--no-optional-locks", "-C", str(ROOT), *words], check=True, capture_output=True).stdout


def main(folder):
    shutil.rmtree(folder, ignore_errors=True)
    for name, commit in COMMITS.items():
        with tarfile.open(fileobj=io.BytesIO(git("archive", commit, *PARTS))) as archive:
            archive.extractall(folder / name, filter="data")
    for name in git("ls-files", "-z", "-co", "--exclude-standard", "--", *PARTS).decode().split("\0"):
        if name and (ROOT / name).is_file():
            to = folder / "today" / name
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, to)
    for name in ("Dockerfile", "fetch.py", "simulator.py", "rehearse.py"):
        shutil.copy(HERE / name, folder / name)
    (folder / "job.sh").write_text(JOB)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(pathlib.Path(sys.argv[1]).resolve())

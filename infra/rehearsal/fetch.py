"""fetch.py URL SHA256 FOLDER: downloads an archive, compares its SHA-256, and unpacks it into the folder."""

import hashlib
import io
import sys
import tarfile
import urllib.request

url, sha256, folder = sys.argv[1:]
data = urllib.request.urlopen(url, timeout=600).read()
found = hashlib.sha256(data).hexdigest()
if found != sha256:
    sys.exit(f"{url} has the SHA-256 {found}, not {sha256}")
tarfile.open(fileobj=io.BytesIO(data)).extractall(folder, filter="tar")

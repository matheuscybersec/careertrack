"""Local QA npm bootstrap only when npm is missing; official fixed package + SRI."""

import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path
from urllib.request import urlopen

root = Path(__file__).resolve().parents[1] / "private/tooling/npm"
root.mkdir(parents=True, exist_ok=True)
metadata = json.load(urlopen("https://registry.npmjs.org/npm/12.2.3", timeout=30))
data = urlopen(metadata["dist"]["tarball"], timeout=60).read()
if (
    "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    != metadata["dist"]["integrity"]
):
    raise RuntimeError("npm integrity mismatch")
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    archive.extractall(root, filter="data")

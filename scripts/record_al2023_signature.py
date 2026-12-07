"""Refresh Amazon's real signed repository metadata in tests/fixtures/real (a release step, see CLAUDE.md).

Usage, from the repository root, with the dev install (it needs the cryptography package):
  python scripts/record_al2023_signature.py

Fetches the Amazon Linux 2023 core repository's repodata/repomd.xml and repomd.xml.asc the way oss-intake does
(mirror.list, then the repository it names on cdn.amazonlinux.com) and checks the signature with the key bundled in
src/oss_intake/pgpsig.py. Only a pair that verifies replaces tests/fixtures/real/al2023-repomd.xml and .asc; a
failure changes nothing and exits 1, which means AWS has changed its key or its signing, and the bundled key or the
check must be looked at before a release. Writes only Amazon's public files.
"""

import sys
from pathlib import Path

from oss_intake import pgpsig
from oss_intake.enrich import amazon
from oss_intake.http import RequestsHttp

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "real"


def main() -> int:
    http = RequestsHttp()
    base = amazon._repository(http, "2023")
    files = {}
    for name, limit in (("repomd.xml", amazon.MAX_REPOMD), ("repomd.xml.asc", pgpsig.MAX_ARMOR)):
        status, body = http.get_bytes(f"{base}/repodata/{name}", limit)
        if status != 200:
            print(f"{name}: HTTP {status}; nothing changed", file=sys.stderr)
            return 1
        files[name] = body
    try:
        result = pgpsig.verify(files["repomd.xml"], files["repomd.xml.asc"])
    except pgpsig.BadSignature as exc:
        print(f"the live signature does not verify with the bundled key: {exc}; nothing changed", file=sys.stderr)
        return 1
    if result != "verified":
        print("the cryptography package is not installed, so the signature was not checked; nothing changed",
              file=sys.stderr)
        return 1
    for name, body in files.items():
        (OUT / f"al2023-{name}").write_bytes(body)
    print(f"verified with {pgpsig.AL2023_KEY.fingerprint}; wrote al2023-repomd.xml and .asc from {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

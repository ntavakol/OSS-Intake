"""Compare oss-intake's .xpi signature check with Firefox's own verdicts, on Firefox's signed test files.

Usage, with a checkout of Firefox's source (only security/manager/ssl is needed):
  git clone --depth 1 --filter=blob:none --sparse https://github.com/mozilla-firefox/firefox ff
  git -C ff sparse-checkout set security/manager/ssl
  python scripts/compare_xpi_signatures.py ff

Firefox's test suite (security/manager/ssl/tests/unit/test_signed_apps.js) states what Firefox returns for each
file. Files signed by Mozilla's production signing service are checked against the root oss-intake bundles; the
others are signed by Firefox's xpcshell test root, which this script trusts for them only. Each verdict is compared
under Firefox's default policy (PKCS#7 required, COSE checked when present). Exit 1 when any differs. The files stay
in the Firefox checkout: none is copied into this repository.
"""

import re
import sys
from pathlib import Path

from cryptography import x509

from oss_intake import xpisign

# Under Firefox's default policy; from test_signed_apps.js. "unsigned" is NS_ERROR_SIGNED_JAR_NOT_SIGNED.
SPECIAL = {"empty_signerInfos": "fail", "unsigned_app": "unsigned", "unknown_issuer_app": "fail",
           "cose_signed_with_pkcs7": "ok", "cose_multiple_signed_with_pkcs7": "ok", "cose_int_signed_with_pkcs7": "ok",
           "only_cose_signed": "unsigned", "only_cose_multiple_signed": "unsigned", "big_manifest": "ok",
           "huge_manifest": "fail", "bug_1411458": "fail", "validity_expired": "ok", "validity_not_yet_valid": "ok",
           "cose_tampered_good_pkcs7": "fail"}


def verdict(path: Path) -> str:
    r = xpisign.check(path, "")
    return {"verified": "ok", "unsigned": "unsigned"}.get(r["status"], "fail")


def main(firefox: Path) -> int:
    base = firefox / "security" / "manager" / "ssl" / "tests" / "unit"
    apps = base / "test_signed_apps"
    js = (base / "test_signed_apps.js").read_text(encoding="utf-8")
    differ = 0
    total = 0

    def compare(name: str, want: str) -> None:
        nonlocal differ, total
        got = verdict(apps / f"{name}.zip")
        total += 1
        if got != want:
            differ += 1
            print(f"DIFFERS {name}: Firefox {want}, oss-intake {got}")

    # Mozilla's production signing service, against the bundled root.
    for name, result in re.findall(r'name: "(autograph-[^"]+prod[^"]+)",[^}]*?expectedResult: Cr\.(\w+)', js, re.S):
        compare(name, "ok" if result == "NS_OK" else "fail")
    test_root = x509.load_pem_x509_certificate((apps / "xpcshellTestRoot.pem").read_bytes())
    xpisign.load_root = lambda: test_root  # the test files only
    xpisign.bundled_intermediates = lambda: []
    for name, result in re.findall(r'name: "(app_mf-[^"]+)",\s*expectedResult: Cr\.(\w+)', js):
        compare(name, "ok" if result == "NS_OK" else "fail")
    for name, want in SPECIAL.items():
        compare(name, want)
    print(f"{total - differ}/{total} agree with Firefox")
    return 1 if differ or not total else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1])))

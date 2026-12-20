# Test fixtures

All fixtures in this folder are SYNTHETIC (the `real/` subfolder is the exception, see below). Vulnerability identifiers use the reserved-looking `CVE-2099-*` and
`GHSA-test-*` forms so they cannot be mistaken for real advisories, and the project is the
fictional `example/webapp`. The JSON shapes follow the real Trivy, Grype, OSV, deps.dev,
GitHub, OpenSSF Scorecard and CISA KEV formats so the parsers are exercised realistically.
No test makes a live network call.

`real/` holds trimmed scan output from public container images, produced with
`scripts/extract_regression_fixture.py`. Each file keeps only the rows needed to pin a bug found
on real data (see `tests/test_real_regressions.py`). Image names and install paths are replaced with neutral
ones (`example/spring-app`, `/opt/app/app.jar`); the package data is as the scanner reported it.

`real/chrome-verified_contents.json` is the unedited `_metadata/verified_contents.json` of Google Docs Offline
(`ghbmnnjooekpmoecnnnilnnbdlolhkhi`, version 1.113.1), as the Chrome Web Store delivered it. The extension is Google's
own and closed source: the file holds only its file names, their hashes and the store's signature, none of its code.
Editing or trimming it would break the signature. Its SHA-256 is
`f095a19830801fab03fcfdf99d65f078ee8d5c42ebc656001d456c00fe95bd71` (see `tests/test_extverify.py`).

`fuzz/` holds inputs that crashed a fuzz target, unedited and named after it. They are mutations of the synthetic
fixtures here, and `tests/fuzz/seeds.py` uses them as seeds, so every test run replays them.

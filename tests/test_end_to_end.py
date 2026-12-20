import csv
import json
import stat
import sys

import pytest

from oss_intake import cli
from oss_intake.health import releases, scorecard
from oss_intake.models import parse_datetime

from .conftest import FakeHttp

AS_OF = "2026-10-22"


def run(tmp_path, fixtures, http, *extra):
    out = tmp_path / "reports"
    argv = ["--image", "example/webapp:2.0.0", "--repo", "example/webapp", "--out", str(out),
            "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json", str(fixtures / "grype.json"),
            "--scanners", "trivy,grype,osv", "--as-of", AS_OF, *extra]
    return cli.main(argv, http=http), out


def test_full_assessment(tmp_path, fixtures, fake_http, capsys):
    code, out = run(tmp_path, fixtures, fake_http, "--likelihood")
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    lag = a["lag"]
    assert lag["total"] == 7
    assert lag["with_fix"] == 6
    assert lag["fix_date_known"] == 6 and lag["fix_date_unknown"] == 0  # libc6 dated from its USN advisory
    assert lag["fix_available_at_release"] == 4
    assert lag["fix_available_at_release_by_severity"]["CRITICAL"] == 1
    assert lag["fix_after_release"] == 2
    assert lag["oldest_available_fix"]["id"] == "CVE-2099-0001"
    assert lag["oldest_available_fix"]["days"] == 290
    assert lag["kev_with_fix"] == 1
    assert a["health"]["scanned_release"] == {"tag": "v2.0.0", "date": "2026-04-30T15:01:38+00:00", "matched": True}
    assert a["health"]["days_since_latest_release"] == 175
    assert a["health"]["releases_last_365d"] == 4
    assert a["scorecard"]["low_checks"] == ["Branch-Protection"]
    assert a["likelihood"]["level"] == 5 and a["likelihood"]["heuristic"] is True
    assert a["agreement"]["by_source"] == {"trivy": 5, "grype": 3, "osv": 2}

    rows = list(csv.DictReader((out / "findings.csv").open(encoding="utf-8", newline="")))
    by_id = {r["id"]: r for r in rows}
    assert by_id["CVE-2099-0001"]["sources"] == "grype;osv;trivy"
    assert by_id["CVE-2099-0001"]["fix_version_used"] == "6.1.12"
    assert by_id["CVE-2099-0001"]["fix_available_at_release"] == "yes"
    assert by_id["CVE-2099-0006"]["severity"] == "CRITICAL" and by_id["CVE-2099-0006"]["sources"] == "osv"
    assert by_id["CVE-2099-0003"]["kev"] == "yes"
    assert by_id["CVE-2099-0003"]["epss"] == "0.6123" and by_id["CVE-2099-0001"]["epss_percentile"] == "0.800"
    assert a["epss"]["scored"] == 2 and a["epss"]["model_date"] == "2026-10-21"
    assert a["lag"]["max_epss_with_fix"] == pytest.approx(0.6123)
    assert by_id["CVE-2099-1000"]["fix_published"] == "2026-02-10"
    assert by_id["CVE-2099-1000"]["fix_date_source"] == "advisory USN-9999-1"
    assert by_id["CVE-2099-0001"]["fix_date_source"] == "deps.dev"
    assert by_id["CVE-2099-0004"]["title"].startswith("'=")  # formula injection neutralised
    assert "triage_reachable" in rows[0]
    assert by_id["CVE-2099-0002"]["exploit_level"] == "weaponised"
    assert by_id["CVE-2099-0003"]["exploit_level"] == "kev"
    assert a["exploits"]["sources"] == {"metasploit": 1, "nuclei": 1, "exploit-db": 1}
    assert a["lag"]["exploits_checked"] is True
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "weaponised" in html
    assert by_id["CVE-2099-0003"]["suggested_group"] == "Act now"
    assert a["triage"]["groups"]["act"]["total"] == 3
    assert "## Suggested triage" in (out / "summary.md").read_text(encoding="utf-8")

    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "version matching, not proof of exploitability" in md
    assert "## Fix date coverage" in md
    cov = {c["ecosystem"]: c for c in a["coverage"]}
    assert cov["maven"]["percent"] == 100 and cov["ubuntu"]["dated"] == 1
    assert "heuristic" in md
    assert "\u2014" not in md  # house style: no em dashes
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<script" not in html and "&#x27;=HYPERLINK" not in html  # escaped, top table does not show titles
    assert "findings=7 critical=2 high=4" in capsys.readouterr().out


def test_offline_and_min_severity(tmp_path, fixtures):
    out = tmp_path / "r"
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                     "--min-severity", "high", "--formats", "json", "--release-date", "2026-04-30",
                     "--as-of", AS_OF])
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["lag"]["total"] == 4 and a["lag"]["fix_date_known"] == 0
    assert (out / "findings.csv").exists()  # always written: the reports point to it


def test_fail_on_likelihood(tmp_path, fixtures, fake_http):
    code, _ = run(tmp_path, fixtures, fake_http, "--fail-on-likelihood", "4")
    assert code == cli.EXIT_THRESHOLD


def test_enrichment_failures_are_warnings(tmp_path, fixtures):
    http = FakeHttp(fail_hosts=("api.osv.dev", "api.deps.dev", "cisa.gov"))
    code, out = run(tmp_path, fixtures, http)
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert any("OSV lookup failed" in w for w in a["warnings"])
    assert a["lag"]["fix_date_known"] == 0


@pytest.mark.parametrize("argv,msg", [
    (["--image=-rm/x:1", "--out", "o"], "not a valid image"),
    (["--image", "Example/Web App:1", "--out", "o"], "not a valid image"),
    (["--image", "example/webapp", "--out", "o"], "explicit tag"),
    (["--repo", "not a repo", "--out", "o"], "owner/name"),
    (["--repo", "a/b", "--out", "o", "--formats", "docx"], "unknown value"),
    (["--repo", "a/b", "--out", "o", "--as-of", "22/10/2026"], "YYYY-MM-DD"),
    (["--image", "a/b:1", "--out", "o", "--offline", "--scanners", "trivy,osv"], "--offline"),
    (["--image", "a/b:1", "--out", "o", "--scanners", "osv"], "needs the package list"),
    (["--out", "o"], "give --image"),
])
def test_validation_errors(argv, msg, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(argv) == cli.EXIT_USAGE
    assert msg in capsys.readouterr().err


def test_repo_url_normalised():
    assert cli.validate_repo("https://github.com/example/webapp.git") == "example/webapp"
    assert cli.image_tag("ghcr.io/o/n:1.2.3") == "1.2.3"
    assert cli.image_tag("localhost:5000/o/n@sha256:" + "a" * 64) is None


def test_scorecard_404_is_not_scored():
    sc = scorecard.fetch(FakeHttp(scorecard_status=404), "example/webapp")
    assert sc["status"] == "not_scored" and "not a negative signal" in sc["note"]


def test_release_tag_not_found_warns():
    h = releases.fetch(FakeHttp(), "example/webapp", parse_datetime(AS_OF), image_tag="3.0.0")
    assert h["scanned_release"] is None and h["scanned_is_latest"] is None  # no silent fallback
    assert any("No GitHub release matches" in w for w in h["warnings"])


@pytest.mark.parametrize("tag", ["2.0.0-alpine", "v2.0.0", "2.0.0-jdk21"])
def test_release_tag_variant_suffix(tag):
    h = releases.fetch(FakeHttp(), "example/webapp", parse_datetime(AS_OF), image_tag=tag)
    assert h["scanned_release"]["tag"] == "v2.0.0"


def test_release_candidates():
    c = releases._candidates("2.528-jdk21", "jenkins")
    assert "jenkins-2.528" in c and c[0] == "2.528-jdk21"
    assert "release-1.29.2" in releases._candidates("1.29.2-alpine", "nginx")


def test_github_token_only_sent_to_github(monkeypatch):
    from oss_intake.http import RequestsHttp

    h = RequestsHttp(github_token="secret-value")
    assert h._headers("https://api.github.com/repos/a/b")["Authorization"] == "Bearer secret-value"
    for url in ("https://api.osv.dev/v1/querybatch", "https://api.github.com.evil.example/x",
                "https://api.deps.dev/v3/systems"):
        assert "Authorization" not in h._headers(url)


class _TagHttp(FakeHttp):
    def get_json(self, url, params=None):
        if url == "https://api.github.com/repos/example/webapp/releases/tags/v1.0.0":
            return 200, {"tag_name": "v1.0.0", "published_at": "2024-01-01T00:00:00Z", "prerelease": False}
        return super().get_json(url, params)


def test_release_found_beyond_first_page():
    h = releases.fetch(_TagHttp(), "example/webapp", parse_datetime(AS_OF), image_tag="1.0.0")
    assert h["scanned_release"]["tag"] == "v1.0.0" and h["scanned_is_latest"] is False
    assert "v2.0.0" in h["newer_stable_releases"]


def test_outdated_release_note(tmp_path, fixtures):
    class OldTag(FakeHttp):
        pass

    out = tmp_path / "old"
    code = cli.main(["--image", "example/webapp:1.9.0", "--repo", "example/webapp", "--out", str(out),
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                     "--as-of", AS_OF, "--likelihood", "--formats", "md"], http=OldTag())
    assert code == 0
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "not the project's latest (newer: v2.0.0" in md


@pytest.mark.parametrize("extra,source", [([], "image build date"), (["--no-image-date"], None),
                                          (["--release-date", "2026-01-01"], "--release-date")])
def test_image_build_date_fallback(tmp_path, fixtures, extra, source):
    report = json.loads((fixtures / "trivy.json").read_text(encoding="utf-8"))
    report["Metadata"]["ImageConfig"] = {"created": "2026-04-20T08:00:00Z"}
    src = tmp_path / "trivy.json"
    src.write_text(json.dumps(report), encoding="utf-8")
    out = tmp_path / "r"
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--scanners", "trivy",
                     "--from-trivy-json", str(src), "--formats", "json,md", "--as-of", AS_OF, *extra])
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["lag"]["release_date_source"] == source
    if source == "image build date":
        assert a["lag"]["release_date"].startswith("2026-04-20")
        assert a["lag"]["unshipped"] is None  # needs a matched release
        assert any("image build date" in w for w in a["warnings"])
        assert "no matching release; image build date 2026-04-20 used" in (out / "summary.md").read_text(
            encoding="utf-8")
    elif source is None:
        assert a["lag"]["release_date"] is None


@pytest.mark.parametrize("tag,expected", [("4.5.1", "R4.5.1"), ("31.0.9", "server-31.0.9")])
def test_release_tag_prefix_by_version_core(tag, expected):
    class Prefixed(FakeHttp):
        def get_json(self, url, params=None):
            if url == "https://api.github.com/repos/example/webapp/releases":
                return 200, [{"tag_name": expected, "published_at": "2026-05-01T00:00:00Z", "prerelease": False},
                             {"tag_name": "R4.4.3", "published_at": "2025-03-01T00:00:00Z", "prerelease": False}]
            return super().get_json(url, params)

    h = releases.fetch(Prefixed(), "example/webapp", parse_datetime(AS_OF), image_tag=tag)
    assert h["scanned_release"]["tag"] == expected


def test_release_tag_core_ambiguous_is_not_guessed():
    class Ambiguous(FakeHttp):
        def get_json(self, url, params=None):
            if url == "https://api.github.com/repos/example/webapp/releases":
                return 200, [{"tag_name": "api-1.2.0", "published_at": "2026-05-01T00:00:00Z"},
                             {"tag_name": "ui-1.2.0", "published_at": "2026-05-02T00:00:00Z"}]
            return super().get_json(url, params)

    h = releases.fetch(Ambiguous(), "example/webapp", parse_datetime(AS_OF), image_tag="1.2.0")
    assert h["scanned_release"] is None


def test_path_input_labels_report(tmp_path, fixtures, capsys):
    jar = tmp_path / "webapp-2.0.0.jar"
    jar.write_bytes(b"PK")
    out = tmp_path / "reports"
    code = cli.main(["--path", str(jar), "--out", str(out), "--from-trivy-json", str(fixtures / "trivy.json"),
                     "--from-grype-json", str(fixtures / "grype.json"), "--scanners", "trivy,grype", "--offline",
                     "--as-of", AS_OF, "--release-date", "2026-04-30"])
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["inputs"]["path_kind"] == "artifact" and a["lag"]["total"] > 0
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert md.startswith("# OSS intake assessment: webapp-2.0.0.jar") and "| Artifact |" in md
    plan = [line for line in capsys.readouterr().err.splitlines() if "plan:" in line]
    assert plan and "platform=" not in plan[0] and "image-src=" not in plan[0]  # image-only settings


def test_path_input_validation(tmp_path):
    with _raises_usage():
        cli.cmd_scan(cli.build_parser().parse_args(["scan", "--path", str(tmp_path / "missing.jar"),
                                                    "--out", str(tmp_path / "o")]))
    lock = tmp_path / "renv.lock"
    lock.write_text('{"Packages": {}}', encoding="utf-8")
    with _raises_usage():
        cli.cmd_scan(cli.build_parser().parse_args(["scan", "--path", str(lock), "--offline",
                                                    "--out", str(tmp_path / "o")]))
    with _raises_usage():
        cli.cmd_scan(cli.build_parser().parse_args(["scan", "--path", str(lock), "--image", "a/b:1",
                                                    "--out", str(tmp_path / "o")]))


def _raises_usage():
    return pytest.raises(cli.UsageError)


def test_malicious_package_marks_every_finding_on_it(tmp_path):
    import json as _json

    trivy = {"SchemaVersion": 2, "ArtifactName": "x", "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs",
             "Type": "npm", "Vulnerabilities": [
                 {"VulnerabilityID": "MAL-2099-1", "PkgName": "evil", "InstalledVersion": "0.1.1",
                  "PkgIdentifier": {"PURL": "pkg:npm/evil@0.1.1"}},
                 {"VulnerabilityID": "GHSA-aaaa-bbbb-cccc", "PkgName": "evil", "InstalledVersion": "0.1.1",
                  "Severity": "LOW", "PkgIdentifier": {"PURL": "pkg:npm/evil@0.1.1"}}]}]}
    tj = tmp_path / "t.json"
    tj.write_text(_json.dumps(trivy), encoding="utf-8")
    lock = tmp_path / "package-lock.json"
    lock.write_text("{}", encoding="utf-8")
    out = tmp_path / "o"
    code = cli.main(["--path", str(lock), "--out", str(out), "--from-trivy-json", str(tj), "--scanners", "trivy",
                     "--offline", "--min-severity", "HIGH", "--likelihood"])
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    groups = {f["id"]: f["suggested_group"] for f in a["findings"]}
    assert groups == {"MAL-2099-1": "Act now", "GHSA-aaaa-bbbb-cccc": "Act now"}  # LOW kept despite the filter
    assert a["likelihood"]["level"] == 5 and a["warnings"][0].startswith("MALICIOUS PACKAGE")


def test_cwe_506_advisory_is_malicious(tmp_path):
    """A compromised release with a CWE-506 advisory but no MAL- entry goes to Act now, not Routine."""
    import json as _json

    trivy = {"SchemaVersion": 2, "ArtifactName": "x", "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs",
             "Type": "npm", "Vulnerabilities": [
                 {"VulnerabilityID": "CVE-2021-4229", "PkgName": "ua-parser-js", "InstalledVersion": "0.7.29",
                  "Severity": "HIGH", "CweIDs": ["CWE-506", "CWE-912"], "FixedVersion": "0.7.30",
                  "Title": "Embedded malware in ua-parser-js",
                  "PkgIdentifier": {"PURL": "pkg:npm/ua-parser-js@0.7.29"}}]}]}
    tj = tmp_path / "t.json"
    tj.write_text(_json.dumps(trivy), encoding="utf-8")
    lock = tmp_path / "package-lock.json"
    lock.write_text("{}", encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(lock), "--out", str(out), "--from-trivy-json", str(tj), "--scanners", "trivy",
                     "--offline"]) == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    (f,) = a["findings"]
    assert f["suggested_group"] == "Act now" and f["cwes"] == "CWE-506;CWE-912"
    assert "ua-parser-js@0.7.29" in a["warnings"][0]
    assert a["lag"]["malicious_packages"] == ["ua-parser-js@0.7.29"]
    html = (out / "report.html").read_text(encoding="utf-8")
    assert '<header class="c">' in html and "Malicious packages" in html
    assert html.index("MALICIOUS PACKAGE") < html.index("Findings by severity")  # warnings before the detail


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in govulncheck is a #! script, which Windows "
                                                   "cannot run by path; the parsing is covered by unit tests")
def test_reachability_on_path_dir(tmp_path, fixtures):
    import json as _json
    import stat

    app = tmp_path / "app"
    (app / "bin").mkdir(parents=True)
    (app / "bin" / "server").write_bytes(b"\x7fELF")
    vuln = {"PkgName": "stdlib", "InstalledVersion": "v1.21.0", "FixedVersion": "1.21.5", "Severity": "HIGH",
            "PkgIdentifier": {"PURL": "pkg:golang/stdlib@v1.21.0"}}
    trivy = {"SchemaVersion": 2, "Results": [{"Target": "bin/server", "Class": "lang-pkgs", "Type": "gobinary",
             "Vulnerabilities": [{**vuln, "VulnerabilityID": "CVE-2099-7777"},
                                 {**vuln, "VulnerabilityID": "CVE-2099-7778"}]}]}
    tj = tmp_path / "t.json"
    tj.write_text(_json.dumps(trivy), encoding="utf-8")
    fake = tmp_path / "govulncheck"
    fake.write_text(f"#!{sys.executable}\n" + (fixtures / "fake_govulncheck.py").read_text(encoding="utf-8"),
                    encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    from oss_intake import integrity

    def assess(name, *extra):
        out = tmp_path / name
        code = cli.main(["--path", str(app), "--out", str(out), "--from-trivy-json", str(tj), "--scanners",
                         "trivy", "--offline", "--reachability", "--govulncheck-path", str(fake), *extra])
        assert code == 0
        a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
        return a, {f["id"]: f for f in a["findings"]}

    # With govulncheck's hash checked, its "not reachable" sets the finding aside.
    a, by = assess("o", "--govulncheck-sha256", integrity.sha256_file(fake))
    assert by["CVE-2099-7777"]["reachability"] == "reachable"
    assert by["CVE-2099-7778"]["reachability"] == "not reachable"
    assert by["CVE-2099-7778"]["suggested_group"] == "Set aside"
    assert a["scanners"]["govulncheck"]["version"] == "1.1.4"
    # Without it (Ned, 7 Nov: option B), an unchecked executable could say "not reachable" of anything: the
    # verdict is shown, but the finding is not set aside.
    _, by = assess("o2")
    assert by["CVE-2099-7778"]["reachability"] == "not reachable"
    assert by["CVE-2099-7778"]["suggested_group"] != "Set aside"
    assert "not set aside: the govulncheck executable was not verified" in by["CVE-2099-7778"]["suggested_reason"]


def test_no_repo_no_release_date(tmp_path, fixtures, capsys):
    """Without --repo or a release date the report says so instead of showing empty or reassuring numbers."""
    out = tmp_path / "r"
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                     "--formats", "html,md", "--as-of", AS_OF])
    assert code == 0
    assert (out / "findings.csv").exists()
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "no release date: pass --repo or --release-date" in html
    assert "not shipped in the scanned release" not in html
    assert "No repository given" in html and "Days since last push" not in html
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "No repository given" in md and "Days since last push" not in md


def _osv_vuln(vid, purl, fixed=None, severity="HIGH", aliases=()):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": vid, "aliases": list(aliases), "summary": f"synthetic advisory {vid}",
            "database_specific": {"severity": severity},
            "affected": [{"package": {"purl": purl}, "ranges": [{"type": "SEMVER", "events": events}]}]}


def test_as_of_before_fix_never_gives_negative_days(tmp_path, fixtures, fake_http):
    code, out = run(tmp_path, fixtures, fake_http, "--as-of", "2026-05-01")
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    days = [f["days_fix_available"] for f in a["findings"] if f["days_fix_available"] not in ("", None)]
    assert days and min(int(d) for d in days) >= 0


def test_inventory_csv(tmp_path):
    """A package inventory is validated, checked against OSV only, and reported per package with its labels."""
    from .conftest import FakeHttp

    vulns = {
        "pkg:npm/acme-widget@1.0.0": [_osv_vuln("GHSA-test-inv1-aaaa", "pkg:npm/acme-widget", "1.2.0", "CRITICAL"),
                                      _osv_vuln("GHSA-test-inv2-bbbb", "pkg:npm/acme-widget", "1.1.0")],
        "pkg:npm/%40acme/scoped@2.0.0": [_osv_vuln("MAL-2099-0001", "pkg:npm/%40acme/scoped", severity="")],
        "pkg:pypi/acme-lib@3.0.0": [_osv_vuln("GHSA-test-inv3-cccc", "pkg:pypi/acme-lib", None, "MODERATE")],
    }
    by_id = {v["id"]: v for vs in vulns.values() for v in vs}

    class InventoryHttp(FakeHttp):
        def post_json(self, url, body):
            self._check(url)
            assert url == "https://api.osv.dev/v1/querybatch"
            return 200, {"results": [{"vulns": [{"id": v["id"]} for v in vulns.get(q["package"]["purl"], [])]}
                                     for q in body["queries"]]}

        def get_json(self, url, params=None):
            if url.startswith("https://api.osv.dev/v1/vulns/"):
                self._check(url)
                return 200, by_id[url.rsplit("/", 1)[1]]
            return super().get_json(url, params)

    inv = tmp_path / "packages.csv"
    inv.write_text("﻿Ecosystem,Name,Version,Owner,System\n"
                   "npm,acme-widget,1.0.0,Team A,Web\n"
                   "npm,@acme/scoped,2.0.0,Team B,Web\n"
                   "Python,Acme_Lib,3.0.0,Team C,Payroll\n"
                   "npm,clean-pkg,1.0.0,Team A,Web\n"
                   "npm,acme-widget,1.0.0,Team D,Web\n", encoding="utf-8")
    out = tmp_path / "o"
    http = InventoryHttp()
    assert cli.main(["--path", str(inv), "--out", str(out), "--no-scorecard", "--no-workflows", "--no-latest"],
                    http=http) == 0
    assert not any(c.endswith("/packages/acme-widget") for c in http.calls)  # --no-latest: no latest lookup
    assert not any("trivy" in c or "grype" in c for c in http.calls)
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    inv_a = a["inventory"]
    assert (inv_a["packages"], inv_a["with_findings"], inv_a["malicious"]) == (4, 3, 1)
    rows = {r["package"]: r for r in inv_a["rows"]}
    assert rows["@acme/scoped"]["group"] == "Act now" and rows["@acme/scoped"]["upgrade_to"].startswith("remove")
    assert rows["acme-widget"]["upgrade_to"] == "1.2.0" and rows["acme-widget"]["findings"] == 2
    assert rows["acme-widget"]["upgrade_left"] == {"total": 0, "critical": 0, "malicious": False}
    assert rows["acme-widget"]["latest"] == "" and inv_a["upgrade"]["latest"] is False
    assert inv_a["fix_clears_all"] == 1
    assert rows["acme-widget"]["labels"] == {"owner": "Team A; Team D", "system": "Web"}
    assert rows["acme-lib"]["no_fix"] == 1 and rows["clean-pkg"]["findings"] == 0
    assert inv_a["rows"][0]["package"] == "@acme/scoped"  # worst first
    pk = list(csv.DictReader((out / "packages.csv").open(encoding="utf-8", newline="")))
    assert [r["package"] for r in pk][-1] == "clean-pkg" and pk[0]["owner"] == "Team B" and pk[0]["malicious"] == "yes"
    findings = list(csv.DictReader((out / "findings.csv").open(encoding="utf-8", newline="")))
    assert all("owner=" in f["labels"] for f in findings)
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<h2>Packages</h2>" in html and "4 packages checked" in html and "Team B" in html
    assert "Packages checked" in html and "Fix existed before release</div>" not in html
    assert not any("release date" in w and "not checked for being new" not in w for w in a["warnings"])
    # the fake deps.dev knows none of these versions: said, not taken as "not new"
    assert any(w.startswith("4 package version(s) have no release date") for w in a["warnings"])
    assert "## Packages" in (out / "summary.md").read_text(encoding="utf-8")


def test_inventory_invalid_rows_stop_before_lookup(tmp_path, capsys):
    from .conftest import FakeHttp

    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\nnpm,acme-widget,^1.0.0\ncobol,thing,1\nmaven,no-group,2.0\n",
                   encoding="utf-8")
    http = FakeHttp()
    assert cli.main(["--path", str(inv), "--out", str(tmp_path / "o")], http=http) == 2
    err = capsys.readouterr().err
    assert "3 invalid row(s)" in err and "row 2:" in err and "row 3:" in err and "row 4:" in err
    assert http.calls == []


def test_decisions_carry_between_runs(tmp_path, fixtures):
    """Run, record decisions in findings.csv, run again with --decisions: they carry over and are exported."""
    from .conftest import FakeHttp

    code, out1 = run(tmp_path / "one", fixtures, FakeHttp())
    assert code == 0
    rows = list(csv.DictReader((out1 / "findings.csv").open(encoding="utf-8", newline="")))
    fields = list(rows[0])
    by_id = {r["id"]: r for r in rows}
    by_id["CVE-2099-0001"].update(triage_status="Not affected", triage_reachable="no",
                                  triage_notes="XsltView is not used")
    by_id["CVE-2099-0003"].update(triage_status="risk accepted", triage_notes="internal network only")
    gone = dict(by_id["CVE-2099-0004"], id="CVE-2099-9999", aliases="", triage_status="fixed",
                triage_notes="patched last year")
    decided = tmp_path / "decided.csv"
    with decided.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows([*rows, gone])

    code, out2 = run(tmp_path / "two", fixtures, FakeHttp(), "--decisions", str(decided))
    assert code == 0
    a = json.loads((out2 / "assessment.json").read_text(encoding="utf-8"))
    d = a["decisions"]
    assert (d["decisions"], d["applied"], d["by_status"]["not_affected"], d["by_status"]["affected"]) == (3, 2, 1, 1)
    assert d["resolved"][0]["ids"] == ["CVE-2099-9999"]
    f = {x["id"]: x for x in a["findings"]}
    assert f["CVE-2099-0001"]["suggested_group"] == "Set aside"
    assert "assessor: not affected: XsltView is not used" in f["CVE-2099-0001"]["suggested_reason"]
    assert f["CVE-2099-0003"]["suggested_group"] == "Act now"  # affected keeps its group
    assert "assessor: affected" in f["CVE-2099-0003"]["suggested_reason"]
    again = {r["id"]: r for r in csv.DictReader((out2 / "findings.csv").open(encoding="utf-8", newline=""))}
    assert again["CVE-2099-0001"]["triage_status"] == "not_affected"
    assert again["CVE-2099-0001"]["triage_decided_version"] == "6.1.10"
    assert again["CVE-2099-0006"]["triage_status"] == ""  # not assessed stays blank
    vex = json.loads((out2 / "openvex.json").read_text(encoding="utf-8"))
    st = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert st["CVE-2099-0001"]["status"] == "not_affected"
    assert st["CVE-2099-0001"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert st["CVE-2099-0001"]["products"][0]["@id"].startswith("pkg:maven/org.springframework/spring-web@")
    html = (out2 / "report.html").read_text(encoding="utf-8")
    assert "Assessor decisions" in html and "assessor: not affected" in html
    cdx = json.loads((out2 / "vex.cdx.json").read_text(encoding="utf-8"))
    assert (cdx["bomFormat"], cdx["specVersion"]) == ("CycloneDX", "1.6")
    cv = {v["id"]: v for v in cdx["vulnerabilities"]}
    assert cv["CVE-2099-0001"]["analysis"] == {"state": "not_affected", "justification": "code_not_reachable",
                                               "detail": "XsltView is not used"}
    assert cv["CVE-2099-0003"]["analysis"]["state"] == "exploitable"
    refs = {c["bom-ref"] for c in cdx["components"]}
    assert all(v["affects"][0]["ref"] in refs for v in cdx["vulnerabilities"])

    # The exported OpenVEX is accepted back as decisions, with the same effect.
    code, out3 = run(tmp_path / "three", fixtures, FakeHttp(), "--decisions", str(out2 / "openvex.json"))
    assert code == 0
    a3 = json.loads((out3 / "assessment.json").read_text(encoding="utf-8"))
    assert a3["decisions"]["applied"] == 2
    assert {x["id"]: x for x in a3["findings"]}["CVE-2099-0001"]["suggested_group"] == "Set aside"


def test_invalid_decisions_stop_before_scanning(tmp_path, fixtures, capsys):
    from .conftest import FakeHttp

    bad = tmp_path / "decided.csv"
    bad.write_text("id,package,installed,triage_status,triage_notes\n"
                   "CVE-2099-0001,spring-web,6.1.10,maybe,\n"
                   "CVE-2099-0002,jackson-databind,2.17.0,not affected,\n", encoding="utf-8")
    http = FakeHttp()
    code, _ = run(tmp_path, fixtures, http, "--decisions", str(bad))
    assert code == 2
    err = capsys.readouterr().err
    assert "2 invalid decision(s)" in err and "'maybe'" in err and "needs triage_notes" in err
    assert http.calls == []


def test_artifact_registry_mismatch_leads_the_report(tmp_path, fixtures):
    import zipfile

    from .conftest import FakeHttp

    jar = tmp_path / "webapp-2.0.0.jar"
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("META-INF/maven/org.example/webapp/pom.properties",
                   "groupId=org.example\nartifactId=webapp\nversion=2.0.0\n")

    class Http(FakeHttp):
        def get_text(self, url):
            if url.startswith("https://repo1.maven.org/"):
                self._check(url)
                return (200, "0" * 40) if url.endswith(".jar.sha1") else (404, "")
            return super().get_text(url)

    out = tmp_path / "o"
    code = cli.main(["--path", str(jar), "--out", str(out), "--from-trivy-json", str(fixtures / "trivy.json"),
                     "--from-grype-json", str(fixtures / "grype.json"), "--scanners", "trivy,grype",
                     "--as-of", AS_OF, "--release-date", "2026-04-30", "--no-scorecard", "--no-workflows",
                     "--no-exploits", "--no-epss", "--no-kev", "--no-fix-dates"], http=Http())
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["registry_check"]["status"] == "mismatch"
    assert a["warnings"][0].startswith("ARTIFACT DOES NOT MATCH THE REGISTRY")
    html = (out / "report.html").read_text(encoding="utf-8")
    assert '<header class="c">' in html and "MISMATCH" in html and "Registry checksum" in html

    code = cli.main(["--path", str(jar), "--out", str(tmp_path / "o2"), "--offline",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy", "--as-of", AS_OF])
    assert code == 0  # offline: no registry lookup at all
    assert json.loads((tmp_path / "o2" / "assessment.json").read_text(encoding="utf-8"))["registry_check"] is None


def test_executive_summary_with_previous_run(tmp_path):
    """Inventory runs write executive-summary.html; with --decisions from the previous run it shows what changed."""
    from .conftest import FakeHttp

    vulns = {
        "pkg:npm/acme-widget@1.0.0": [_osv_vuln("GHSA-test-ex01-aaaa", "pkg:npm/acme-widget", "1.2.0", "CRITICAL"),
                                      _osv_vuln("GHSA-test-ex02-bbbb", "pkg:npm/acme-widget", "1.1.0")],
        "pkg:npm/%40acme/bad@2.0.0": [_osv_vuln("MAL-2099-0003", "pkg:npm/%40acme/bad", severity="")],
        "pkg:maven/org.example/old-lib@1.0": [_osv_vuln("GHSA-test-ex03-cccc", "pkg:maven/org.example/old-lib",
                                                        "1.1", "HIGH")],
    }
    latest = {"npm/acme-widget": ("2.0.0", "2026-09-01T00:00:00Z"),
              "maven/org.example:old-lib": ("1.1", "2023-01-05T00:00:00Z")}

    class Http(FakeHttp):
        def __init__(self, hide=""):
            super().__init__()
            self.hide = hide

        def post_json(self, url, body):
            self._check(url)
            return 200, {"results": [{"vulns": [{"id": v["id"]} for v in vulns.get(q["package"]["purl"], [])
                                                if v["id"] != self.hide]} for q in body["queries"]]}

        def get_json(self, url, params=None):
            from urllib.parse import unquote

            if url.startswith("https://api.osv.dev/v1/vulns/"):
                self._check(url)
                vid = url.rsplit("/", 1)[1]
                return 200, next(v for vs in vulns.values() for v in vs if v["id"] == vid)
            if url.startswith("https://api.deps.dev/v3/systems/") and "/versions/" not in url:
                self._check(url)
                key = unquote(url.split("/systems/")[1].replace("/packages/", "/"))
                if key in latest:
                    v, p = latest[key]
                    return 200, {"versions": [{"versionKey": {"version": v}, "isDefault": True, "publishedAt": p}]}
                return 404, None
            return super().get_json(url, params)

    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version,owner\nnpm,acme-widget,1.0.0,Web team\nnpm,@acme/bad,2.0.0,Web team\n"
                   "maven,org.example:old-lib,1.0,Platform team\nnpm,clean-pkg,1.0.0,Data team\n", encoding="utf-8")
    base = ["--path", str(inv), "--no-scorecard", "--no-workflows", "--as-of", "2026-10-26"]
    assert cli.main([*base, "--out", str(tmp_path / "one")], http=Http(hide="GHSA-test-ex01-aaaa")) == 0
    assert cli.main([*base, "--out", str(tmp_path / "two"), "--decisions",
                     str(tmp_path / "one" / "findings.csv")], http=Http()) == 0
    a = json.loads((tmp_path / "two" / "assessment.json").read_text(encoding="utf-8"))
    ex = a["inventory"]["executive"]
    assert (ex["packages"], ex["act_now"], ex["malicious"], ex["with_critical"], ex["stale"]) == (4, 1, 1, 1, 1)
    assert ex["now"] == [4, 1] and ex["at_fix"] == [0, 0]  # the malicious release counts as removed
    assert ex["previous"]["new"] == 1 and ex["previous"]["new_list"][0].startswith("GHSA-test-ex01-aaaa")
    assert ex["owners"]["Web team"] == {"packages": 2, "act_now": 1, "with_findings": 2}
    html = (tmp_path / "two" / "executive-summary.html").read_text(encoding="utf-8")
    assert "4 open source packages checked. 1 needs action now (1 malicious)" in html
    assert "What changed" in html and "By owner" in html and "org.example:old-lib (latest 1.1, 2023-01-05)" in html
    one = json.loads((tmp_path / "one" / "assessment.json").read_text(encoding="utf-8"))
    assert one["inventory"]["executive"]["previous"] is None


def _offline_scan(tmp_path, fixtures, *extra):
    out = tmp_path / "r"
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                     "--release-date", "2026-04-30", "--as-of", AS_OF, *extra])
    return code, out


def test_skipped_sources_are_not_shown_as_clean(tmp_path, fixtures, capsys):
    # B1: with --offline nothing was looked up, so no zero may look like an all-clear.
    code, out = _offline_scan(tmp_path, fixtures)
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert {k: v["state"] for k, v in a["checks"].items()} == {
        "kev": "not checked", "exploits": "not checked", "epss": "not checked", "malicious": "partial"}
    assert a["checks"]["kev"]["reason"] == "--offline"
    assert a["warnings"][0].startswith("Not every source was checked: CISA KEV not checked (--offline)")
    reasons = [f["suggested_reason"] for f in a["findings"] if f["suggested_group"] == "Routine"]
    assert reasons and all("exploit indexes not checked" in r and "EPSS not checked" in r
                           and "CISA KEV not checked" in r for r in reasons)
    assert not any("no exploit indexed" in f["suggested_reason"] for f in a["findings"])
    html = (out / "report.html").read_text(encoding="utf-8")
    assert '<div class="tile n"><div class="k">CISA KEV</div><div class="v">not checked</div>' in html
    assert '<div class="k">CISA KEV</div><div class="v">0</div>' not in html
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "Known exploited (CISA KEV) with fix | not checked (--offline)" in md
    assert "Exploit indexes not checked (--offline)" in md
    assert "fix dates were not looked up" in md
    assert "not_checked=kev,exploits,epss,malicious" in capsys.readouterr().out


def test_disabled_source_names_its_flag(tmp_path, fixtures, fake_http):
    code, out = run(tmp_path, fixtures, fake_http, "--no-kev")
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["checks"]["kev"] == {"state": "not checked", "reason": "--no-kev"}
    assert a["checks"]["exploits"]["state"] == "checked" and a["checks"]["malicious"]["state"] == "checked"
    assert "CISA KEV not checked" in a["warnings"][0]


def test_all_sources_checked_has_no_gap_warning(tmp_path, fixtures, fake_http, capsys):
    code, out = run(tmp_path, fixtures, fake_http)
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert all(v["state"] == "checked" for v in a["checks"].values())
    assert not any(w.startswith("Not every source") for w in a["warnings"])
    assert "not_checked=" not in capsys.readouterr().out


@pytest.mark.parametrize("flag,content,msg", [
    ("--from-trivy-json", "grype.json", "it looks like a Grype report"),
    ("--from-grype-json", "trivy.json", "it looks like a Trivy report"),
    ("--from-trivy-json", "{}", "it has neither shape"),
    ("--from-grype-json", "[]", "it has neither shape"),
    ("--from-trivy-json", "not json", "not valid JSON"),
])
def test_wrong_or_empty_import_is_refused(tmp_path, fixtures, capsys, flag, content, msg):
    # B2: a wrong or empty file used to give findings=0 and exit 0.
    src = fixtures / content if content.endswith(".json") else tmp_path / "in.json"
    if not content.endswith(".json"):
        src.write_text(content, encoding="utf-8")
    scanners = "trivy" if flag == "--from-trivy-json" else "trivy,grype"
    argv = ["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", flag, str(src),
            "--scanners", scanners]
    if flag == "--from-grype-json":
        argv += ["--from-trivy-json", str(fixtures / "trivy.json")]
    assert cli.main(argv) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert msg in err and flag in err


def test_imported_report_for_another_image_warns(tmp_path, fixtures):
    # B15: the report is labelled with --image; say so when the imported file names another image.
    out = tmp_path / "o"
    assert cli.main(["--image", "acme/other:9.9.9", "--out", str(out), "--offline", "--formats", "json",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy"]) == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert any("is for example/webapp:2.0.0, but the report is labelled acme/other:9.9.9" in w
               for w in a["warnings"])


@pytest.mark.parametrize("a,b,same", [
    ("nginx:1.29", "docker.io/library/nginx:1.29", True),
    ("nginx", "nginx:latest", True),
    ("example/webapp:2.0.0", "example/webapp:2.0.0@sha256:" + "0" * 64, True),
    ("example/webapp:2.0.0", "example/webapp:2.0.1", False),
    ("ghcr.io/a/b:1", "a/b:1", False),
])
def test_same_image(a, b, same):
    assert cli._same_image(a, b) is same


def _stub_trivy(tmp_path, monkeypatch):
    """A file standing in for trivy, and a record of every time oss-intake executes it. Execution is intercepted
    at the scanner adapter, so the test runs the same on Windows, where a #! script is not executable."""
    from oss_intake.scanners import ScannerError

    fake = tmp_path / "trivy"
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    runs: list[list[str]] = []

    def run(cmd, timeout):
        runs.append(cmd)
        if "--version" in cmd:
            return b'{"Version": "0.76.1"}'
        raise ScannerError("stand-in trivy does not scan")

    monkeypatch.setattr(cli.trivy_mod, "run", run)
    return fake, runs


def test_wrong_scanner_hash_stops_before_the_binary_runs(tmp_path, capsys, monkeypatch):
    # S1: the pinned hash used to be checked after `trivy --version` had already executed the file.
    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline",
                     "--scanners", "trivy", "--trivy-path", str(fake), "--trivy-sha256", "0" * 64])
    assert code == cli.EXIT_ERROR
    assert runs == []  # never executed, not even for --version
    assert "SHA-256 mismatch for trivy" in capsys.readouterr().err


def test_right_scanner_hash_lets_it_run(tmp_path, monkeypatch):
    from oss_intake import integrity

    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners", "trivy",
              "--trivy-path", str(fake), "--trivy-sha256", integrity.sha256_file(fake)])
    assert runs and "--version" in runs[0]  # it ran; the stand-in then fails the scan itself, which is fine here


# Go build info as Trivy releases carry it (trivy 0.76.1 has "mod\tgithub.com/aquasecurity/trivy\tv0.76.1+dirty").
_TRIVY_0694 = (b"\x7fELF stand-in" + b"\0" * 64 + b"\xff Go buildinf:\x08\x02" + b"\0" * 16 +
               b"path\tgithub.com/aquasecurity/trivy/cmd/trivy\nmod\tgithub.com/aquasecurity/trivy\tv0.69.4+dirty\t\n"
               b"dep\tcel.dev/expr\tv0.25.2\th1:x\n")


def test_known_bad_scanner_is_refused_before_it_runs(tmp_path, capsys, monkeypatch):
    """A known-bad release is recognised from the version in its Go build info, so it is refused without running,
    even with no pinned hash (it used to run once, for --version, before being refused)."""
    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    fake.write_bytes(_TRIVY_0694)
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline",
                     "--scanners", "trivy", "--trivy-path", str(fake)])
    assert code == cli.EXIT_ERROR
    assert runs == []
    assert "trivy 0.69.4 is on the known-bad list" in capsys.readouterr().err


def test_doctor_does_not_run_a_known_bad_scanner(tmp_path, capsys, monkeypatch):
    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    fake.write_bytes(_TRIVY_0694)
    monkeypatch.setattr(cli.grype_mod, "version_info", lambda p: {"version": "0.121.1"})
    code = cli.main(["doctor", "--trivy-path", str(fake), "--grype-path", str(fake)])
    assert code == cli.EXIT_ERROR and runs == []
    row = json.loads(capsys.readouterr().out)["scanners"][0]
    assert row["version"] == "0.69.4" and row["known_bad"] is True


def test_embedded_version_reads_go_build_info(tmp_path):
    from oss_intake import integrity

    p = tmp_path / "b"
    p.write_bytes(_TRIVY_0694)
    assert integrity.embedded_version("trivy", str(p)) == "0.69.4"
    p.write_bytes(b"no build info here")
    assert integrity.embedded_version("trivy", str(p)) is None
    big = b"\0" * (3 << 20) + b"mod\tgithub.com/anchore/grype\tv0.121.1\t\n"  # across a read-chunk boundary
    p.write_bytes(big)
    assert integrity.embedded_version("grype", str(p)) == "0.121.1"


@pytest.mark.parametrize("value", ["2026-02-30", "2026-13-01", "2026-10-22T25:00:00Z"])
def test_impossible_date_is_a_usage_error(tmp_path, fixtures, capsys, value):
    # B9: used to crash with "ValueError: day is out of range".
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy", "--as-of", value])
    assert code == cli.EXIT_USAGE
    assert "--as-of must be a real date" in capsys.readouterr().err


def test_impossible_dates_in_data_are_ignored():
    assert parse_datetime("2026-02-30T00:00:00Z") is None
    assert parse_datetime("2026-10-22T10:00:00+11:00").hour == 23


def test_verify_checks_options_before_printing_ok(tmp_path, capsys):
    # B12: verify printed "OK sha256" and only then failed on the missing --cosign-identity.
    from oss_intake import integrity

    f = tmp_path / "trivy.tar.gz"
    f.write_bytes(b"x")
    bundle = tmp_path / "b.sigstore.json"
    bundle.write_text("{}", encoding="utf-8")
    code = cli.main(["verify", "--file", str(f), "--sha256", integrity.sha256_file(f),
                     "--cosign-bundle", str(bundle)])
    captured = capsys.readouterr()
    assert code == cli.EXIT_USAGE and "OK" not in captured.out
    assert "--cosign-identity is required" in captured.err
    assert cli.main(["verify", "--file", str(f), "--sha256", integrity.sha256_file(f),
                     "--cosign-identity", "x"]) == cli.EXIT_USAGE
    assert cli.main(["verify", "--file", str(f), "--sha256", integrity.sha256_file(f)]) == cli.EXIT_OK


def test_one_exploit_index_down_is_partial_not_unchecked(tmp_path, fixtures):
    # Review of 0.6.1: Exploit-DB failing alone must not hide Metasploit and Nuclei results.
    code, out = run(tmp_path, fixtures, FakeHttp(fail_hosts=("gitlab.com",)))
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["checks"]["exploits"] == {"state": "partial", "reason": "could not load exploit-db"}
    assert a["lag"]["exploits_checked"] is True
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "so 'Act now' can only come from" not in md
    assert "| Exploit indexes (Metasploit, Nuclei, Exploit-DB) | partial (could not load exploit-db) |" in md
    assert "ready-to-use exploit (Metasploit or Nuclei)" in md
    routine = [f["suggested_reason"] for f in a["findings"] if f["suggested_group"] == "Routine"]
    assert all("no exploit in the indexes that loaded" in r for r in routine)


def test_renv_without_osv_stops_instead_of_reporting_clean(tmp_path, capsys):
    lock = tmp_path / "renv.lock"
    lock.write_text('{"R": {"Version": "4.5.1"}, "Packages": {"jsonlite": {"Package": "jsonlite", '
                    '"Version": "1.8.0", "Source": "Repository", "Repository": "CRAN"}}}', encoding="utf-8")
    code = cli.main(["--path", str(lock), "--out", str(tmp_path / "o")], http=FakeHttp(fail_hosts=("api.osv.dev",)))
    assert code == cli.EXIT_ERROR
    assert "OSV lookup failed, so renv.lock could not be checked" in capsys.readouterr().err
    assert not (tmp_path / "o" / "report.html").exists()


def test_no_findings_does_not_print_checked_notes(tmp_path):
    clean = tmp_path / "clean.json"
    clean.write_text('{"SchemaVersion": 2, "ArtifactName": "example/webapp:2.0.0"}', encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--from-trivy-json", str(clean),
                     "--scanners", "trivy", "--release-date", "2026-04-30"], http=FakeHttp()) == 0
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "no findings to look up" not in md and "Exploit indexes" not in md


def test_imported_grype_report_for_another_image_warns(tmp_path, fixtures):
    g = json.loads((fixtures / "grype.json").read_text(encoding="utf-8"))
    g["source"] = {"type": "image", "target": {"userInput": "acme/other:1.0"}}
    gj = tmp_path / "g.json"
    gj.write_text(json.dumps(g), encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats", "json",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json", str(gj),
                     "--scanners", "trivy,grype"]) == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert any("imported Grype report is for acme/other:1.0" in w for w in a["warnings"])


@pytest.mark.parametrize("a,b,same", [
    ("nginx@sha256:" + "a" * 64, "nginx@sha256:" + "b" * 64, False),
    ("nginx:1.29@sha256:" + "a" * 64, "nginx@sha256:" + "a" * 64, True),
    ("nginx:1.29", "nginx@sha256:" + "a" * 64, True),
    ("localhost:5000/app:1", "localhost:5000/app:1", True),
    ("localhost:5000/app", "localhost:5000/app:latest", True),
])
def test_same_image_digests(a, b, same):
    assert cli._same_image(a, b) is same


def test_utf16_import_and_sbom_message(tmp_path, fixtures, capsys):
    u16 = tmp_path / "t16.json"
    u16.write_bytes((fixtures / "trivy.json").read_text(encoding="utf-8").encode("utf-16"))
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline",
                     "--from-trivy-json", str(u16), "--scanners", "trivy", "--formats", "json"]) == 0
    bom = tmp_path / "bom.json"
    bom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}', encoding="utf-8")
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o2"), "--offline",
                     "--from-trivy-json", str(bom), "--scanners", "trivy"]) == cli.EXIT_USAGE
    assert "it looks like an SBOM" in capsys.readouterr().err


def test_impossible_upstream_dates_are_skipped():
    from oss_intake.enrich import debian_tracker, golang_stdlib

    assert debian_tracker.parse("[31 Feb 2024] DSA-9999-1 x\n[01 Mar 2024] DSA-9999-2 y") == {
        "DSA-9999-2": parse_datetime("2024-03-01")}
    assert golang_stdlib.parse("") == {}


def test_cosign_runs_once_per_scanner(tmp_path, monkeypatch):
    from oss_intake import integrity

    calls = []
    monkeypatch.setattr(integrity, "cosign_verify_blob", lambda *a: calls.append(a))
    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    archive = _release_archive(tmp_path, fake)
    bundle = tmp_path / "b.json"
    bundle.write_text("{}", encoding="utf-8")
    cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners", "trivy",
              "--trivy-path", str(fake), "--trivy-archive", str(archive), "--trivy-cosign-bundle", str(bundle)])
    assert len(calls) == 1 and str(calls[0][0]) == str(archive) and runs  # the signature is checked on the archive


def _decisions_of(path):
    from oss_intake import decisions

    return sorted((sorted(d["ids"]), d["package"], d["status"], d["notes"], d["justification"])
                  for d in decisions.load(path))


def test_decisions_round_trip_through_csv_openvex_and_back(tmp_path, fixtures):
    """B4, B14, B18, B21: findings.csv -> openvex.json -> findings.csv keeps every decision exactly."""
    from .conftest import FakeHttp

    code, out1 = run(tmp_path / "one", fixtures, FakeHttp())
    assert code == 0
    rows = list(csv.DictReader((out1 / "findings.csv").open(encoding="utf-8", newline="")))
    by_id = {r["id"]: r for r in rows}
    by_id["CVE-2099-0001"].update(triage_status="not_affected", triage_notes="-1 day SLA\nsecond line, kept")
    by_id["CVE-2099-0002"].update(triage_status="Mitigated", triage_notes="=WAF rule 7 blocks the payload")
    by_id["CVE-2099-1000"].update(triage_status="not_affected", triage_notes="libc6 path not used",
                                  triage_justification="vulnerable_code_not_present")
    decided = tmp_path / "decided.csv"
    with decided.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    code, out2 = run(tmp_path / "two", fixtures, FakeHttp(), "--decisions", str(decided))
    assert code == 0
    a = json.loads((out2 / "assessment.json").read_text(encoding="utf-8"))
    assert a["decisions"]["applied"] == 3 and not a["decisions"]["resolved"]
    f = {x["id"]: x for x in a["findings"]}
    assert f["CVE-2099-0002"]["suggested_group"] == "Set aside"  # a mitigation sets it aside...
    vex = {s["vulnerability"]["name"]: s for s in
           json.loads((out2 / "openvex.json").read_text(encoding="utf-8"))["statements"]}
    assert vex["CVE-2099-0002"]["status"] == "not_affected"  # ...but is not reported as fixed (B14)
    assert vex["CVE-2099-0002"]["justification"] == "inline_mitigations_already_exist"
    assert vex["CVE-2099-0001"]["impact_statement"] == "-1 day SLA\nsecond line, kept"  # B18, B21
    cdx = {v["id"]: v for v in json.loads((out2 / "vex.cdx.json").read_text(encoding="utf-8"))["vulnerabilities"]}
    assert cdx["CVE-2099-0002"]["analysis"]["state"] == "not_affected"
    assert cdx["CVE-2099-0002"]["analysis"]["justification"] == "protected_by_mitigating_control"
    again = {r["id"]: r for r in csv.DictReader((out2 / "findings.csv").open(encoding="utf-8", newline=""))}
    assert again["CVE-2099-0002"]["triage_status"] == "mitigated"

    first = _decisions_of(decided)
    assert _decisions_of(out2 / "findings.csv") == first
    assert _decisions_of(out2 / "openvex.json") == first  # libc6 read back without its ubuntu/ namespace (B4)

    code, out3 = run(tmp_path / "three", fixtures, FakeHttp(), "--decisions", str(out2 / "openvex.json"))
    assert code == 0
    a3 = json.loads((out3 / "assessment.json").read_text(encoding="utf-8"))
    assert a3["decisions"]["applied"] == 3 and not a3["decisions"]["resolved"]
    assert _decisions_of(out3 / "findings.csv") == first


def _inventory_http(published: dict):
    class Http(FakeHttp):
        def post_json(self, url, body):
            self._check(url)
            return 200, {"results": [{"vulns": []} for _ in body["queries"]]}

    http = Http()
    http.depsdev.update(published)
    return http


def test_new_release_is_flagged_and_can_fail_ci(tmp_path, capsys):
    # F1: a version published days ago has had little scrutiny, advisory or not.
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version,owner\nnpm,fresh-pkg,5.6.1,Team A\nnpm,old-pkg,1.0.0,Team B\n"
                   "npm,unknown-pkg,2.0.0,Team B\n", encoding="utf-8")
    http = _inventory_http({"npm/fresh-pkg/5.6.1": "2026-10-20T13:16:00Z", "npm/old-pkg/1.0.0": "2024-01-01T00:00:00Z"})
    out = tmp_path / "o"
    code = cli.main(["--path", str(inv), "--out", str(out), "--no-latest", "--as-of", "2026-10-22T12:00:00Z",
                     "--fail-on", "recent,act", "--quiet"], http=http)
    assert code == cli.EXIT_THRESHOLD
    assert "--fail-on recent: found a package version published within --release-age-days" in capsys.readouterr().err
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    ra = a["release_age"]
    assert (ra["checked"], ra["unknown"]) == (2, 1)
    assert [(r["package"], r["age_days"]) for r in ra["recent"]] == [("fresh-pkg", 2)]
    assert any(w.startswith("1 package version(s) published in the last 7 days: fresh-pkg 5.6.1")
               for w in a["warnings"])
    pk = {r["package"]: r for r in csv.DictReader((out / "packages.csv").open(encoding="utf-8", newline=""))}
    assert pk["fresh-pkg"]["new_release"] == "yes, 2 days old" and pk["fresh-pkg"]["published"] == "2026-10-20"
    assert pk["old-pkg"]["new_release"] == "" and pk["old-pkg"]["published"] == "2024-01-01"
    assert "New releases" in (out / "report.html").read_text(encoding="utf-8")
    assert "fresh-pkg 5.6.1 (2 days old)" in (out / "executive-summary.html").read_text(encoding="utf-8")
    assert "## New releases (published in the last 7 days)" in (out / "summary.md").read_text(encoding="utf-8")

    # Older than the window, but two versions have no date on deps.dev, which covers npm: they may be hours old,
    # so the gate cannot pass (Ned, 7 Nov: option C; it passed until then).
    capsys.readouterr()
    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o2"), "--no-latest", "--as-of", "2026-10-22",
                     "--release-age-days", "1", "--fail-on", "recent"],
                    http=_inventory_http({"npm/fresh-pkg/5.6.1": "2026-10-20T13:16:00Z"}))
    assert code == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "2 package version(s) in registries deps.dev covers have no release date there yet" in err
    assert "pkg:npm/old-pkg@1.0.0" in err
    # Every version dated and older than the window: the gate passes.
    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o3"), "--no-latest", "--as-of", "2026-10-22",
                     "--release-age-days", "1", "--fail-on", "recent"],
                    http=_inventory_http({"npm/fresh-pkg/5.6.1": "2026-10-20T13:16:00Z",
                                          "npm/old-pkg/1.0.0": "2024-01-01T00:00:00Z",
                                          "npm/unknown-pkg/2.0.0": "2024-01-01T00:00:00Z"}))
    assert code == cli.EXIT_OK


def test_recent_gate_passes_for_a_registry_deps_dev_does_not_cover(tmp_path):
    """RubyGems has no dates on deps.dev at all: --fail-on recent leaves it to --fail-on unknown-age, or it
    would fail on every run of a Ruby project."""
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\ngem,rack,3.0.0\n", encoding="utf-8")
    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o"), "--no-latest", "--as-of", "2026-10-22",
                     "--fail-on", "recent"], http=_inventory_http({}))
    assert code == cli.EXIT_OK
    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o2"), "--no-latest", "--as-of", "2026-10-22",
                     "--fail-on", "unknown-age"], http=_inventory_http({}))
    assert code == cli.EXIT_THRESHOLD


def test_fail_on_gate(tmp_path, fixtures, fake_http, capsys):
    code, _ = run(tmp_path / "a", fixtures, fake_http, "--fail-on", "kev")
    assert code == cli.EXIT_THRESHOLD
    # The gate list was "malicious,mismatch" until 0.13.0; mismatch is now refused for an image (agreed by Ned).
    code, _ = run(tmp_path / "b", fixtures, FakeHttp(), "--fail-on", "malicious")
    assert code == cli.EXIT_OK
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "c"), "--fail-on", "crtical"]) == cli.EXIT_USAGE
    assert "crtical" in capsys.readouterr().err


def test_fail_on_ignores_findings_set_aside_by_a_decision(tmp_path, fixtures):
    code, out1 = run(tmp_path / "one", fixtures, FakeHttp())
    rows = list(csv.DictReader((out1 / "findings.csv").open(encoding="utf-8", newline="")))
    for r in rows:
        if r["severity"] == "CRITICAL":
            r.update(triage_status="not_affected", triage_notes="not deployed")
    decided = tmp_path / "d.csv"
    with decided.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    code, _ = run(tmp_path / "two", fixtures, FakeHttp(), "--decisions", str(decided), "--fail-on", "critical")
    assert code == cli.EXIT_OK


def test_release_age_lookup_limits_and_go():
    from datetime import datetime, timezone

    from oss_intake import release_age

    http = FakeHttp()
    http.depsdev.update({"go/golang.org/x/net/v0.60.0": "2026-10-21T00:00:00Z"})
    as_of = datetime(2026, 10, 22, tzinfo=timezone.utc)
    info = release_age.check(http, ["pkg:golang/golang.org/x/net@v0.60.0", "pkg:golang/stdlib@v1.25.0",
                                    "pkg:deb/ubuntu/libc6@2.39"], as_of, 7)
    assert [r["package"] for r in info["recent"]] == ["golang.org/x/net"] and info["unsupported"] == 2
    many = [f"pkg:npm/p{i}@1.0.0" for i in range(5)]
    capped = release_age.check(FakeHttp(), many, as_of, 7, limit=3)
    assert capped["skipped_limit"] == 2 and capped["status"] == "partial"
    future = release_age.check(http, ["pkg:golang/golang.org/x/net@v0.60.0"],
                               datetime(2026, 10, 1, tzinfo=timezone.utc), 7)
    assert future["recent"] == []  # did not exist yet on the --as-of date


@pytest.mark.parametrize("version", ["4.x", "4.1.X", "31.+", "1.*", "x"])
def test_inventory_rejects_placeholder_versions(tmp_path, capsys, version):
    # B17
    inv = tmp_path / "inv.csv"
    inv.write_text(f"ecosystem,name,version\nnpm,p,{version}\n", encoding="utf-8")
    assert cli.main(["--path", str(inv), "--out", str(tmp_path / "o")], http=FakeHttp()) == cli.EXIT_USAGE
    assert "range or placeholder" in capsys.readouterr().err


def test_inventory_accepts_build_metadata(tmp_path):
    from oss_intake import inputs

    inv = tmp_path / "inv.csv"
    inv.write_text("ecosystem,name,version\nnpm,p,1.0.0+build.5\nmaven,org.x:y,4.1.100.Final\n", encoding="utf-8")
    assert len(inputs.inventory(inv)) == 2


def test_malformed_pinned_hash_is_an_input_error(tmp_path, capsys):
    # B16: input errors exit 2, before any work.
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), "--trivy-sha256", "xyz"]) == cli.EXIT_USAGE
    assert "--trivy-sha256: expected a 64 character" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()
    f = tmp_path / "f"
    f.write_bytes(b"x")
    assert cli.main(["verify", "--file", str(f), "--sha256", "xyz"]) == cli.EXIT_USAGE
    assert cli.main(["verify", "--file", str(f), "--sha256", "0" * 64]) == cli.EXIT_ERROR  # mismatch: integrity


def test_sdist_ships_what_the_tests_need():
    # B11: the 0.6.0 sdist had test files but no conftest or fixtures.
    from pathlib import Path

    manifest = (Path(__file__).resolve().parent.parent / "MANIFEST.in").read_text(encoding="utf-8")
    assert "graft tests" in manifest and "scripts/readme_sync.py" in manifest


def test_release_age_server_errors_are_not_clean(tmp_path, capsys):
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\nnpm,a,1.0.0\nnpm,b,1.0.0\n", encoding="utf-8")

    class Down(type(_inventory_http({}))):
        def get_json(self, url, params=None):
            if url.startswith("https://api.deps.dev/"):
                return 503, None
            return super().get_json(url, params)

    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o"), "--no-latest", "--fail-on", "recent"],
                    http=Down())
    assert code == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "--fail-on recent: could not be evaluated" in err and "were not checked for being new" in err
    a = json.loads((tmp_path / "o" / "assessment.json").read_text(encoding="utf-8"))
    assert a["release_age"]["errors"] == 2 and a["release_age"]["status"] == "partial"


def test_fail_on_a_check_that_will_not_run_is_refused(tmp_path, capsys):
    base = ["--image", "a/b:1", "--out", str(tmp_path / "o")]
    assert cli.main([*base, "--offline", "--fail-on", "recent"]) == cli.EXIT_USAGE
    assert cli.main([*base, "--release-age-days", "0", "--fail-on", "recent"]) == cli.EXIT_USAGE
    assert cli.main([*base, "--no-registry-check", "--fail-on", "mismatch"]) == cli.EXIT_USAGE
    assert "turns off" in capsys.readouterr().err


def test_fail_on_recent_without_a_package_list_fails(tmp_path, fixtures, capsys):
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--scanners", "grype",
                     "--from-grype-json", str(fixtures / "grype.json"), "--fail-on", "recent"], http=FakeHttp())
    assert code == cli.EXIT_ERROR
    assert "no package list to check" in capsys.readouterr().err


def test_date_only_as_of_covers_the_whole_day(tmp_path):
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\nnpm,same-day,1.0.0\n", encoding="utf-8")
    http = _inventory_http({"npm/same-day/1.0.0": "2026-10-22T10:00:00Z"})
    code = cli.main(["--path", str(inv), "--out", str(tmp_path / "o"), "--no-latest", "--as-of", "2026-10-22",
                     "--fail-on", "recent"], http=http)
    assert code == cli.EXIT_THRESHOLD


def _release_archive(tmp_path, exe, name="trivy_0.76.1_Linux-64bit.tar.gz", content=None):
    import io
    import tarfile

    archive = tmp_path / name
    data = exe.read_bytes() if content is None else content
    with tarfile.open(archive, "w:gz") as t:
        for member, body in (("LICENSE", b"license"), ("trivy", data)):
            ti = tarfile.TarInfo(member)
            ti.size = len(body)
            t.addfile(ti, io.BytesIO(body))
    return archive


def test_executable_must_match_the_release_archive(tmp_path, monkeypatch, capsys):
    # B10: the executable is compared with the one inside the (signed) archive, before it runs.
    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    other = _release_archive(tmp_path, fake, content=b"the real trivy")
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline",
                     "--scanners", "trivy", "--trivy-path", str(fake), "--trivy-archive", str(other)])
    assert code == cli.EXIT_ERROR and runs == []
    assert "is not the trivy executable in trivy_0.76.1_Linux-64bit.tar.gz" in capsys.readouterr().err


def test_grype_style_chain_bundle_on_checksums(tmp_path, monkeypatch):
    from oss_intake import integrity

    calls = []
    monkeypatch.setattr(integrity, "cosign_verify_blob", lambda *a: calls.append(a))
    exe = tmp_path / "grype"
    exe.write_bytes(b"grype binary")
    archive = tmp_path / "grype_0.121.0_linux_amd64.tar.gz"
    import io
    import tarfile

    with tarfile.open(archive, "w:gz") as t:
        ti = tarfile.TarInfo("grype")
        ti.size = len(b"grype binary")
        t.addfile(ti, io.BytesIO(b"grype binary"))
    sums = tmp_path / "grype_0.121.0_checksums.txt"
    sums.write_text(f"{integrity.sha256_file(archive)}  {archive.name}\n", encoding="utf-8")
    done = integrity.verify_before_run("grype", str(exe), None, str(tmp_path / "b.json"), None, str(archive),
                                       str(sums))
    assert calls[0][0] == str(sums) and done["binary_matches_archive"] and done["signed"] == sums.name
    sums.write_text("0" * 64 + f"  {archive.name}\n", encoding="utf-8")
    with pytest.raises(integrity.IntegrityError, match="is not listed in grype_0.121.0_checksums.txt"):
        integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), str(sums))
    # Saved under another name (curl -o): matched by hash in the signed table.
    sums.write_text(f"{integrity.sha256_file(archive)}  {archive.name}\n", encoding="utf-8")
    renamed = tmp_path / "grype-linux.tgz"
    renamed.write_bytes(archive.read_bytes())
    assert integrity.verify_before_run("grype", str(exe), None, None, None, str(renamed), str(sums))[
        "binary_matches_archive"]
    only = integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), None)
    assert "nothing vouches for the archive" in only["note"]


def test_bundle_without_archive_is_refused(tmp_path, capsys):
    b = tmp_path / "b.json"
    b.write_text("{}", encoding="utf-8")
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), "--trivy-cosign-bundle", str(b)]) == \
        cli.EXIT_USAGE
    assert "signs its release archive or checksums file, not the extracted executable" in capsys.readouterr().err


def test_packages_csv_header_is_guarded(tmp_path):
    # S3: inventory column names become header cells in packages.csv.
    inv = tmp_path / "packages.csv"
    inv.write_text('ecosystem,name,version,"=HYPERLINK(""http://x"",""c"")"\nnpm,a,1.0.0,t\n', encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(inv), "--out", str(out), "--no-latest", "--release-age-days", "0"],
                    http=_inventory_http({})) == 0
    header = next(csv.reader((out / "packages.csv").open(encoding="utf-8", newline="")))
    assert header[-1].startswith("'=")


def test_govulncheck_hash_is_checked_before_it_runs(tmp_path, fixtures, monkeypatch, capsys):
    # S9
    from oss_intake.scanners import govulncheck as gv

    app = tmp_path / "app"
    (app / "bin").mkdir(parents=True)
    (app / "bin" / "server").write_bytes(b"\x7fELF")
    trivy = {"SchemaVersion": 2, "Results": [{"Target": "bin/server", "Class": "lang-pkgs", "Type": "gobinary",
             "Vulnerabilities": [{"PkgName": "stdlib", "InstalledVersion": "v1.21.0", "FixedVersion": "1.21.5",
                                  "Severity": "HIGH", "VulnerabilityID": "CVE-2099-7777",
                                  "PkgIdentifier": {"PURL": "pkg:golang/stdlib@v1.21.0"}}]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    fake = tmp_path / "govulncheck"
    fake.write_bytes(b"stand-in")
    ran = []
    monkeypatch.setattr(gv, "version_info", lambda b: ran.append(b) or {"version": "1.1.4", "db_updated": None})
    code = cli.main(["--path", str(app), "--out", str(tmp_path / "o"), "--from-trivy-json", str(tj),
                     "--scanners", "trivy", "--offline", "--reachability", "--govulncheck-path", str(fake),
                     "--govulncheck-sha256", "0" * 64])
    assert code == cli.EXIT_ERROR and ran == []
    assert "SHA-256 mismatch for govulncheck" in capsys.readouterr().err


def test_tarball_without_pkg_info_is_not_a_python_sdist(tmp_path):
    # B20: apache-tomcat-9.0.98.tar.gz was looked up on PyPI and reported "not published on PyPI".
    import io
    import tarfile

    from oss_intake import registry_check as rc

    def tarball(name, members):
        p = tmp_path / name
        with tarfile.open(p, "w:gz") as t:
            for m in members:
                ti = tarfile.TarInfo(m)
                ti.size = 1
                t.addfile(ti, io.BytesIO(b"x"))
        return p

    tomcat = tarball("apache-tomcat-9.0.98.tar.gz", ["apache-tomcat-9.0.98/bin/catalina.sh"])
    assert rc.check(FakeHttp(), tomcat)["status"] == "unsupported"
    sdist = tarball("acme-lib-1.0.0.tar.gz", ["acme-lib-1.0.0/PKG-INFO", "acme-lib-1.0.0/setup.py"])

    class Pypi:
        calls = []

        def get_json(self, url, params=None):
            self.calls.append(url)
            return 404, None

    http = Pypi()
    assert rc.check(http, sdist)["status"] == "not_published" and http.calls


def test_ineffective_options_are_named(tmp_path, fixtures):
    # B22
    out = tmp_path / "o"
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats", "json",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy", "--sbom",
                     "--trivy-arg=--skip-db-update", "--image-src", "remote", "--release-tag", "v2"]) == 0
    w = " ".join(json.loads((out / "assessment.json").read_text(encoding="utf-8"))["warnings"])
    for flag in ("--sbom", "--trivy-arg", "--image-src", "--release-tag"):
        assert f"{flag} has no effect" in w


@pytest.mark.parametrize("argv,msg", [
    (["--top", "-3"], "--top must be 1 or more"),
    (["--timeout", "0"], "--timeout must be at least 1 second"),
])
def test_number_options_are_range_checked(tmp_path, capsys, argv, msg):
    # B23
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), *argv]) == cli.EXIT_USAGE
    assert msg in capsys.readouterr().err


def test_option_abbreviations_are_refused(tmp_path):
    # B23: argparse used to read --offlin as --offline.
    with pytest.raises(SystemExit) as e:
        cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), "--offlin"])
    assert e.value.code == 2


def test_markdown_paragraphs_are_escaped_too(tmp_path, fixtures):
    # Review of 0.8.0: a decision for a package no longer found printed its name raw in a paragraph.
    rows = [{"id": "GHSA-zzzz-zzzz-zzzz", "package": "![x](https://evil.example/p.png)<img src=x>",
             "installed": "1", "triage_status": "fixed", "triage_notes": "gone"}]
    d = tmp_path / "d.csv"
    with d.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    code, out = run(tmp_path, fixtures, FakeHttp(), "--decisions", str(d))
    assert code == 0
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "evil.example" in md and "![x](" not in md and "<img" not in md


def test_scanner_pins_without_a_scanner_run_are_named(tmp_path, fixtures):
    out = tmp_path / "o"
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats", "json",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                     "--trivy-sha256", "0" * 64, "--govulncheck-sha256", "0" * 64]) == 0
    w = " ".join(json.loads((out / "assessment.json").read_text(encoding="utf-8"))["warnings"])
    assert "--trivy-sha256 has no effect: trivy does not run" in w
    assert "--govulncheck-sha256 has no effect without --reachability" in w


# --- 0.9.0: SBOM input ---

_UBUNTU_ADV = {"id": "UBUNTU-CVE-2099-1111", "upstream": ["CVE-2099-1111"], "summary": "openssl flaw",
               "severity": [{"type": "Ubuntu", "score": "high"}],
               "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                             "ranges": [{"type": "ECOSYSTEM",
                                         "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.17"}]}]}]}
_MAL = {"id": "MAL-2099-7", "summary": "malicious release",
        "affected": [{"package": {"ecosystem": "npm", "name": "@ctrl/tinycolor", "purl": "pkg:npm/%40ctrl/tinycolor"},
                      "versions": ["4.1.1"]}]}


class SbomHttp(FakeHttp):
    """OSV that knows one Ubuntu openssl advisory (fixed in ...17) and one malicious npm release."""

    def __init__(self):
        super().__init__()
        self.queries = []

    def post_json(self, url, body):
        self._check(url)
        out = []
        for q in body["queries"]:
            self.queries.append(q)
            p = q["package"]
            vulnerable = (p.get("ecosystem") == "Ubuntu:24.04:LTS" and p.get("name") == "openssl"
                          and q.get("version") == "3.0.13-0ubuntu3.16")
            if vulnerable:
                out.append({"vulns": [{"id": _UBUNTU_ADV["id"]}]})
            elif p.get("purl") == "pkg:npm/%40ctrl/tinycolor@4.1.1":
                out.append({"vulns": [{"id": _MAL["id"]}]})
            else:
                out.append({})
        return 200, {"results": out}

    def get_json(self, url, params=None):
        for adv in (_UBUNTU_ADV, _MAL):
            if url.endswith("/vulns/" + adv["id"]):
                return 200, adv
        return super().get_json(url, params)


def test_sbom_run_checks_os_and_language_packages(tmp_path, fixtures):
    import shutil

    sboms = tmp_path / "sboms"
    sboms.mkdir()
    shutil.copy(fixtures / "sbom" / "trivy-rootfs.cdx-fixture.json", sboms / "web-01.cdx.json")
    shutil.copy(fixtures / "sbom" / "syft-app.spdx-fixture.json", sboms / "portal.spdx.json")
    out = tmp_path / "o"
    http = SbomHttp()
    code = cli.main(["--path", str(sboms), "--out", str(out), "--no-latest", "--release-age-days", "0",
                     "--as-of", AS_OF, "--label", "owner=Platform team", "--fail-on", "malicious"], http=http)
    assert code == cli.EXIT_THRESHOLD  # the malicious npm release trips the gate
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["inputs"]["format"] == "CycloneDX 1.7 (1 file), SPDX-2.3 (1 file)"
    assert a["sbom"]["files"] == 2 and a["sbom"]["not_checked"] == []
    f = {(x["id"], x["package"]): x for x in a["findings"]}
    ssl = f[("CVE-2099-1111", "libssl3t64")]  # canonical CVE id from the record's upstream field
    assert ssl["fixed_versions"] == "3.0.13-0ubuntu3.17" and ssl["severity"] == "HIGH"
    assert f[("MAL-2099-7", "@ctrl/tinycolor")]["suggested_group"] == "Act now"
    os_q = [q for q in http.queries if "ecosystem" in q["package"]]
    assert {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"} in [q["package"] for q in os_q]
    rows = {r["package"]: r for r in csv.DictReader((out / "packages.csv").open(encoding="utf-8", newline=""))}
    assert rows["libssl3t64"]["upgrade_to"] == "openssl 3.0.13-0ubuntu3.17"  # a version of its source package
    assert rows["libssl3t64"]["ecosystem"] == "deb (ubuntu-24.04)"
    assert rows["libssl3t64"]["upgrade_left"] == "0 known"  # the minimum fix is asked about too, by source name
    assert rows["libssl3t64"]["owner"] == "Platform team" and rows["libssl3t64"]["system"] == "rootfs"
    assert rows["chalk"]["system"] == "app"
    assert "CycloneDX 1.7 (1 file), SPDX-2.3 (1 file)" in (out / "summary.md").read_text(encoding="utf-8")


def test_sbom_components_not_checked_are_reported(tmp_path):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "web-02"}},
           "components": [{"type": "library", "name": "mystery", "version": "1"},
                          {"type": "library", "name": "glibc",
                           "purl": "pkg:rpm/amzn/glibc@2.34-52.amzn2023?distro=amzn-2023"},
                          {"type": "library", "name": "lodash", "purl": "pkg:npm/lodash@4.17.20"}]}
    p = tmp_path / "b.cdx.json"
    p.write_text(json.dumps(bom), encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(p), "--out", str(out), "--no-latest", "--release-age-days", "0"],
                    http=SbomHttp()) == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert any(w.startswith("2 of 3 SBOM components were not checked") for w in a["warnings"])
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "## SBOM components not checked (2)" in md and "OSV has no Amazon Linux advisories" in md
    assert "SBOM components not checked" in (out / "report.html").read_text(encoding="utf-8")


def test_sbom_with_nothing_checkable_is_refused(tmp_path, capsys):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                             "components": [{"type": "library", "name": "x", "version": "1"}]}), encoding="utf-8")
    assert cli.main(["--path", str(p), "--out", str(tmp_path / "o")], http=SbomHttp()) == cli.EXIT_USAGE
    assert "none of the 1 components can be checked" in capsys.readouterr().err


@pytest.mark.parametrize("argv,msg", [
    (["--label", "owner"], "use key=value"),
    (["--label", "purl=x"], "is a column oss-intake fills in"),
    (["--label", "critical=0"], "is a column oss-intake fills in"),
])
def test_label_validation(tmp_path, fixtures, capsys, argv, msg):
    sbom = fixtures / "sbom" / "syft-app.cdx-fixture.json"
    code = cli.main(["--path", str(sbom), "--out", str(tmp_path / "o"), *argv], http=SbomHttp())
    assert code == cli.EXIT_USAGE and msg in capsys.readouterr().err


def test_label_needs_an_inventory(tmp_path, capsys):
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), "--label", "owner=x"]) == cli.EXIT_USAGE
    assert "--label applies to a package inventory or SBOM" in capsys.readouterr().err


def test_label_on_csv_inventory(tmp_path):
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\nnpm,lodash,4.17.20\n", encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(inv), "--out", str(out), "--no-latest", "--release-age-days", "0",
                     "--label", "Business Unit=Finance"], http=SbomHttp()) == 0
    (row,) = csv.DictReader((out / "packages.csv").open(encoding="utf-8", newline=""))
    assert row["business unit"] == "Finance"


def test_label_does_not_overwrite_what_a_package_has(tmp_path, fixtures):
    out = tmp_path / "o"
    assert cli.main(["--path", str(fixtures / "sbom" / "syft-app.cdx-fixture.json"), "--out", str(out), "--no-latest",
                     "--release-age-days", "0", "--label", "system=prod", "--label", "owner=Web"],
                    http=SbomHttp()) in (0, 3)
    rows = list(csv.DictReader((out / "packages.csv").open(encoding="utf-8", newline="")))
    assert {r["system"] for r in rows} == {"app"} and {r["owner"] for r in rows} == {"Web"}


def test_openvex_round_trip_for_sbom_os_packages_is_not_stale(tmp_path, fixtures):
    # Second review of 0.9.0: with the source version stored as 'installed', the exported OpenVEX read back
    # marked every decision on a package with a different source version as stale.
    out1 = tmp_path / "one"
    sbom = fixtures / "sbom" / "trivy-rootfs.cdx-fixture.json"
    assert cli.main(["--path", str(sbom), "--out", str(out1), "--no-latest", "--release-age-days", "0"],
                    http=SbomHttp()) == 0
    rows = list(csv.DictReader((out1 / "findings.csv").open(encoding="utf-8", newline="")))
    for r in rows:
        r.update(triage_status="not_affected", triage_notes="not exposed")
    d = tmp_path / "d.csv"
    with d.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    out2 = tmp_path / "two"
    assert cli.main(["--path", str(sbom), "--out", str(out2), "--no-latest", "--release-age-days", "0",
                     "--decisions", str(d)], http=SbomHttp()) == 0
    out3 = tmp_path / "three"
    assert cli.main(["--path", str(sbom), "--out", str(out3), "--no-latest", "--release-age-days", "0",
                     "--decisions", str(out2 / "openvex.json")], http=SbomHttp()) == 0
    a3 = json.loads((out3 / "assessment.json").read_text(encoding="utf-8"))
    assert a3["decisions"]["applied"] == len(rows) and a3["decisions"]["stale"] == 0


def test_label_that_every_package_has_says_so(tmp_path, fixtures):
    out = tmp_path / "o"
    cli.main(["--path", str(fixtures / "sbom" / "syft-app.cdx-fixture.json"), "--out", str(out), "--no-latest",
              "--release-age-days", "0", "--label", "system=prod"], http=SbomHttp())
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert "--label system has no effect: every package already has a system label (from the SBOM)" in a["warnings"]


def test_package_option_checks_single_packages(tmp_path, capsys):
    """--package: no scanner, no file. A malicious release says so in one line; the reports name the packages."""
    out = tmp_path / "o"
    code = cli.main(["--package", "npm:@ctrl/tinycolor@4.1.1", "--package", "pkg:npm/express@4.21.2",
                     "--package", "npm:@ctrl/tinycolor@4.1.1", "--out", str(out), "--no-latest",
                     "--release-age-days", "0", "--no-cache", "--as-of", AS_OF, "--fail-on", "malicious"],
                    http=SbomHttp())
    assert code == cli.EXIT_THRESHOLD
    printed = capsys.readouterr().out
    assert "@ctrl/tinycolor 4.1.1 (npm): MALICIOUS release. Remove it." in printed
    assert "express 4.21.2 (npm): no known vulnerabilities" in printed
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["inputs"]["packages"] == ["pkg:npm/%40ctrl/tinycolor@4.1.1", "pkg:npm/express@4.21.2"]  # deduplicated
    assert a["inputs"]["format"] == "2 packages (--package)"
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "@ctrl/tinycolor 4.1.1, express 4.21.2" in html
    assert "@ctrl/tinycolor 4.1.1" in (out / "executive-summary.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("args, message", [
    (["--package", "chalk@5.6.1"], "use ecosystem:name@version"),
    (["--package", "npm:chalk"], "use ecosystem:name@version"),
    (["--package", "npm:chalk@^5.0.0"], "range"),
    (["--package", "brew:wget@1.0"], "ecosystem"),
    (["--package", "npm:chalk@5.6.1", "--path", "x.csv"], "on its own"),
    (["--package", "npm:chalk@5.6.1", "--offline"], "needs the network"),
    # Review of 0.12.0: these were looked up and printed as clean.
    (["--package", "npm: chalk@5.6.1"], "space"),
    (["--package", "npm:chalk@1.0@2"], "'@'"),
    (["--package", "pkg:npm/@1.0.0"], "no package name"),
    (["--package", "npm:@scope//name@1.0.0"], "empty part"),
    (["--package", "pkg:npm/che lk@1.0.0"], "space"),
    (["--package", "pkg:npm/@scope/name"], "has no version"),
    # Second review of 0.12.0.
    (["--package", "pkg:npm/ab%20c@1.0.0"], "space"),
    (["--package", "npm:ab%20c@1.0.0"], "space"),
    (["--package", "pkg:npm/@scope@1.0.0"], "no package name")])
def test_package_option_validated_before_any_lookup(tmp_path, capsys, args, message):
    from .conftest import FakeHttp

    http = FakeHttp()
    assert cli.main([*args, "--out", str(tmp_path / "o")], http=http) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err and http.calls == []


# demo 1.0.0 has a known exploited critical fixed in 2.0.0 and a medium with no fix; evil 1.0.0 is malware.
_DEMO_KEV = {"id": "GHSA-demo-kev", "aliases": ["CVE-2099-0003"], "summary": "demo issue, exploited",
             "database_specific": {"severity": "CRITICAL"},
             "affected": [{"package": {"ecosystem": "npm", "name": "demo", "purl": "pkg:npm/demo"},
                           "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
_DEMO_NOFIX = {"id": "GHSA-demo-nofix", "summary": "demo issue, no fix", "database_specific": {"severity": "MODERATE"},
               "affected": [{"package": {"ecosystem": "npm", "name": "demo", "purl": "pkg:npm/demo"},
                             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
_EVIL = {"id": "MAL-2099-8", "summary": "malicious release",
         "affected": [{"package": {"ecosystem": "npm", "name": "evil", "purl": "pkg:npm/evil"}, "versions": ["1.0.0"]}]}


class PkgHttp(FakeHttp):
    """OSV and deps.dev for the demo and evil npm packages; any other package is unknown to both."""

    def __init__(self, fail_hosts: tuple[str, ...] = ()):
        super().__init__(fail_hosts=fail_hosts)
        self.depsdev = {**self.depsdev, "npm/demo/1.0.0": "2025-01-01T00:00:00Z",
                        "npm/demo/2.0.0": "2025-06-01T00:00:00Z", "npm/evil/1.0.0": "2025-01-01T00:00:00Z"}

    def post_json(self, url, body):
        self._check(url)
        hits = {"pkg:npm/demo@1.0.0": [_DEMO_KEV, _DEMO_NOFIX], "pkg:npm/demo@2.0.0": [_DEMO_NOFIX],
                "pkg:npm/evil@1.0.0": [_EVIL]}
        return 200, {"results": [{"vulns": [{"id": a["id"]} for a in hits[q["package"]["purl"]]]}
                                 if q.get("package", {}).get("purl") in hits else {} for q in body["queries"]]}

    def get_json(self, url, params=None):
        for adv in (_DEMO_KEV, _DEMO_NOFIX, _EVIL):
            if url.endswith("/vulns/" + adv["id"]):
                self._check(url)
                return 200, adv
        return super().get_json(url, params)


def _pkg_run(tmp_path, http, *extra, name="o"):
    out = tmp_path / name
    code = cli.main(["--out", str(out), "--no-latest", "--no-cache", "--as-of", AS_OF, *extra], http=http)
    return code, out


def test_package_verdict_says_what_the_upgrade_leaves(tmp_path, capsys):
    """Review of 0.12.0: 'upgrade to at least 2.0.0' hid a vulnerability that 2.0.0 does not fix."""
    code, _ = _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0")
    assert code == cli.EXIT_OK
    assert ("demo 1.0.0 (npm): 2 known vulnerabilities, 1 critical, 1 known exploited; "
            "upgrade to at least 2.0.0 (1 still known in 2.0.0)") in capsys.readouterr().out


def test_package_verdict_respects_decisions(tmp_path, capsys):
    """Review of 0.12.0: findings an assessor set aside were still printed as open, while --fail-on passed."""
    import csv

    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", name="one")
    capsys.readouterr()
    path = tmp_path / "one" / "findings.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    for r in rows:
        r["triage_status"], r["triage_notes"] = "not_affected", "the affected function is never called"
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    code, _ = _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", "--decisions", str(path),
                       "--fail-on", "critical,kev", name="two")
    assert code == cli.EXIT_OK
    assert "demo 1.0.0 (npm): 2 known vulnerabilities, all set aside (see findings.csv)" in capsys.readouterr().out


def test_package_not_found_is_not_reported_clean(tmp_path, capsys):
    """Review of 0.12.0: a misspelt name printed 'no known vulnerabilities'."""
    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demoo@1.0.0")
    printed = capsys.readouterr().out
    assert ("demoo 1.0.0 (npm): not on deps.dev (misspelt, or too new to be indexed); "
            "no advisories match it") in printed
    assert "no known vulnerabilities" not in printed


def test_malicious_packages_listed_first(tmp_path):
    """Review of 0.12.0: a known exploited critical sorted above a malicious release in the same group."""
    import csv

    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", "--package", "npm:evil@1.0.0")
    rows = list(csv.DictReader((tmp_path / "o" / "packages.csv").open(encoding="utf-8")))
    assert [r["package"] for r in rows] == ["evil", "demo"]


@pytest.mark.parametrize("gate", ["kev", "act"])
def test_kev_gates_fail_when_kev_could_not_load(tmp_path, capsys, gate):
    """Review of 0.12.0: with the CISA KEV download failing, --fail-on kev passed."""
    code, _ = _pkg_run(tmp_path, PkgHttp(fail_hosts=("known_exploited",)), "--package", "npm:demo@1.0.0",
                       "--no-exploits", "--fail-on", gate)
    assert code == cli.EXIT_ERROR
    assert f"--fail-on {gate}: could not be evaluated" in capsys.readouterr().err


def test_malicious_gate_fails_when_osv_failed(tmp_path, fixtures, capsys):
    """Review of 0.12.0: on an image run with OSV failing, --fail-on malicious passed."""
    code, _ = run(tmp_path, fixtures, FakeHttp(fail_hosts=("api.osv.dev",)), "--fail-on", "malicious")
    assert code == cli.EXIT_ERROR
    assert "--fail-on malicious: could not be evaluated" in capsys.readouterr().err


def test_package_accepts_upper_case_purl_prefix():
    """Review of 0.12.0: PKG:npm/... was rejected as an unknown ecosystem 'PKG'."""
    from oss_intake import inputs

    assert inputs.packages(["PKG:npm/chalk@5.6.1"]) == [{"purl": "pkg:npm/chalk@5.6.1", "labels": {}}]


def test_package_with_repo_names_the_repo_in_titles(tmp_path):
    """Review of 0.12.0: with --package and --repo the titles dropped the repository, unlike --path."""
    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", "--repo", "example/webapp")
    for name in ("report.html", "executive-summary.html", "summary.md"):
        assert "demo 1.0.0 (example/webapp)" in (tmp_path / "o" / name).read_text(encoding="utf-8"), name


def _decide(src, dst, ids):
    """Copy a findings.csv, marking the findings with these IDs not_affected."""
    import csv

    rows = list(csv.DictReader(src.open(encoding="utf-8")))
    for r in rows:
        if r["id"] in ids:
            r["triage_status"], r["triage_notes"] = "not_affected", "the affected function is never called"
    with dst.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return dst


@pytest.mark.parametrize("aside, expected", [
    ("CVE-2099-0003", "demo 1.0.0 (npm): 1 known vulnerability (1 more set aside); no fixed version yet"),
    ("GHSA-demo-nofix", "demo 1.0.0 (npm): 1 known vulnerability (1 more set aside), 1 critical, 1 known exploited; "
                        "upgrade to at least 2.0.0 (1 still known in 2.0.0, counting those set aside)")])
def test_package_verdict_upgrade_advice_follows_decisions(tmp_path, capsys, aside, expected):
    """Second review of 0.12.0: the upgrade advice still counted findings set aside by a decision."""
    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", name="one")
    decided = _decide(tmp_path / "one" / "findings.csv", tmp_path / "decided.csv", {aside})
    capsys.readouterr()
    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", "--decisions", str(decided), name="two")
    assert expected in capsys.readouterr().out


def test_act_gate_fails_when_exploit_indexes_could_not_load(tmp_path, capsys):
    """Second review of 0.12.0: 'Act now' also comes from Metasploit and Nuclei; with both failing, act passed."""
    code, _ = _pkg_run(tmp_path, PkgHttp(fail_hosts=("modules_metadata_base", "cves.json")),
                       "--package", "npm:demo@2.0.0", "--fail-on", "act")
    assert code == cli.EXIT_ERROR
    assert "--fail-on act: could not be evaluated (exploit indexes" in capsys.readouterr().err


@pytest.mark.parametrize("extra, message", [
    (["--scanners", "trivy,grype", "--fail-on", "malicious"], "--fail-on malicious needs OSV"),
    (["--scanners", "trivy,grype", "--offline", "--fail-on", "act"], "--fail-on act needs the CISA KEV check"),
    (["--scanners", "trivy,grype,osv", "--no-kev", "--fail-on", "kev"], "--fail-on kev needs the CISA KEV check")])
def test_gates_on_a_check_turned_off_are_refused(tmp_path, fixtures, capsys, extra, message):
    """Second review of 0.12.0: these ran a full scan and then exited 1; a gate whose check is turned off is
    refused up front (exit 2), as recent, unknown-age and mismatch are."""
    http = FakeHttp()
    argv = ["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"),
            "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json", str(fixtures / "grype.json"),
            "--as-of", AS_OF, *extra]
    assert cli.main(argv, http=http) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err and http.calls == []


def test_gates_need_something_to_scan(tmp_path, capsys):
    """Second review of 0.12.0: --repo alone with --fail-on malicious exited 1 with a reason about scanners."""
    http = FakeHttp()
    assert cli.main(["--repo", "example/webapp", "--out", str(tmp_path / "o"), "--fail-on", "malicious"],
                    http=http) == cli.EXIT_USAGE
    assert "--fail-on needs packages to check" in capsys.readouterr().err and http.calls == []


class DetailsFailHttp(PkgHttp):
    """OSV lists GHSA-demo-kev for demo 1.0.0, but fetching its details fails (HTTP 500)."""

    def get_json(self, url, params=None):
        if url.endswith("/vulns/GHSA-demo-kev"):
            self._check(url)
            return 500, None
        return super().get_json(url, params)


@pytest.mark.parametrize("gate", ["kev", "critical", "act", "malicious"])
def test_osv_details_that_fail_to_load_do_not_read_as_complete(tmp_path, capsys, gate):
    """Backlog (31 Oct): with an advisory's details missing, the finding had no severity, no fix and no CVE alias
    to match KEV, no warning was given, and --fail-on kev/critical passed."""
    import csv

    code, out = _pkg_run(tmp_path, DetailsFailHttp(), "--package", "npm:demo@1.0.0", "--fail-on", gate)
    captured = capsys.readouterr()
    assert code == cli.EXIT_ERROR
    assert "advisory details for 1 finding(s) could not be loaded from OSV" in captured.err
    assert f"--fail-on {gate}: could not be evaluated" in captured.err
    assert "fix data unavailable" in captured.out and "no fixed version yet" not in captured.out
    rows = {r["id"]: r for r in csv.DictReader((out / "findings.csv").open(encoding="utf-8"))}
    assert "could not be loaded" in rows["GHSA-demo-kev"]["title"]
    assert "could not be loaded" in rows["GHSA-demo-kev"]["note"]
    md = (out / "summary.md").read_text(encoding="utf-8")
    line = next(x for x in md.splitlines() if "GHSA-demo-kev" in x)
    assert "| unknown | unknown |" in line and "no fix" not in line
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["checks"]["kev"]["state"] == "partial"


@pytest.mark.parametrize("gate, expected", [("critical", cli.EXIT_OK), ("kev", cli.EXIT_OK),
                                            ("malicious", cli.EXIT_ERROR), ("act", cli.EXIT_ERROR)])
def test_missing_details_of_set_aside_findings_do_not_fail_gates(tmp_path, capsys, gate, expected):
    """Review of batch 2: findings an assessor set aside still failed critical and kev when their details were
    missing. Whether the advisory is malware is still unknown, and no decision sets a malicious package aside, so
    'malicious' (and 'act', which includes it) still fail closed."""
    _pkg_run(tmp_path, PkgHttp(), "--package", "npm:demo@1.0.0", name="one")
    decided = _decide(tmp_path / "one" / "findings.csv", tmp_path / "d.csv", {"CVE-2099-0003", "GHSA-demo-nofix"})
    code, _ = _pkg_run(tmp_path, DetailsFailHttp(), "--package", "npm:demo@1.0.0", "--decisions", str(decided),
                       "--fail-on", gate, name="two")
    assert code == expected, capsys.readouterr().err


class DetailsRaiseHttp(PkgHttp):
    """Fetching GHSA-demo-kev's details fails with a connection error, not an HTTP status."""

    def get_json(self, url, params=None):
        if url.endswith("/vulns/GHSA-demo-kev"):
            from oss_intake.http import HttpError

            raise HttpError("simulated connection reset")
        return super().get_json(url, params)


def test_osv_details_connection_error_marks_only_that_advisory(tmp_path, capsys):
    """Review of batch 2: a connection error on one advisory's details aborted the whole OSV lookup."""
    import csv

    code, out = _pkg_run(tmp_path, DetailsRaiseHttp(), "--package", "npm:demo@1.0.0", "--fail-on", "critical")
    assert code == cli.EXIT_ERROR
    rows = {r["id"]: r for r in csv.DictReader((out / "findings.csv").open(encoding="utf-8"))}
    assert "could not be loaded" in rows["GHSA-demo-kev"]["note"] and rows["GHSA-demo-nofix"]["severity"] == "MEDIUM"


def test_missing_details_are_not_counted_as_no_fix_or_routine(tmp_path):
    """Review of batch 2: packages.csv counted a finding with missing details as 'no fix', and triage called it
    Routine ('no exploit indexed'), though nothing about it is known."""
    import csv

    _pkg_run(tmp_path, DetailsFailHttp(), "--package", "npm:demo@1.0.0")
    pkg = next(csv.DictReader((tmp_path / "o" / "packages.csv").open(encoding="utf-8")))
    assert pkg["no_fix"] == "1"  # GHSA-demo-nofix only
    f = {r["id"]: r for r in csv.DictReader((tmp_path / "o" / "findings.csv").open(encoding="utf-8"))}
    assert f["GHSA-demo-kev"]["suggested_group"] == "Review"
    assert "details could not be loaded" in f["GHSA-demo-kev"]["suggested_reason"]


@pytest.mark.skipif(not hasattr(__import__("time"), "tzset"), reason="needs time.tzset to change the time zone")
def test_default_assessment_date_is_the_local_date(tmp_path, fixtures, monkeypatch):
    """Without --as-of the assessment date is today where the assessor is: early on 4 Nov in Sydney is still
    3 Nov in UTC, and the report must not say 3 Nov."""
    import time
    from datetime import datetime, timezone

    monkeypatch.setenv("TZ", "Australia/Sydney")
    time.tzset()
    try:
        out = tmp_path / "r"
        code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats", "json",
                         "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy"])
        assert code == 0
        a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
        local = datetime.now().astimezone()
        assert local.utcoffset() != datetime.now(timezone.utc).utcoffset()  # the test really is off UTC
        assert datetime.fromisoformat(a["as_of"]).utcoffset() == local.utcoffset()
        assert a["as_of"][:10] == local.date().isoformat()
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


@pytest.mark.parametrize("health,want", [
    ({"status": "no_releases"}, "example/webapp has no GitHub releases: pass --release-date"),
    ({"status": "ok", "scanned_release": None}, "no release of example/webapp matched: pass --release-tag or "
                                                "--release-date"),
    ({}, "the GitHub lookup for example/webapp was skipped or failed: pass --release-date"),
    (None, "no release date: pass --repo or --release-date"),
])
def test_release_tile_says_why_there_is_no_release_date(tmp_path, fixtures, health, want):
    """The tile told the assessor to pass --repo when --repo was given and the project has no releases."""
    from oss_intake import report_html

    out = tmp_path / "r"
    cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats", "json",
              "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy", "--no-image-date",
              "--as-of", AS_OF])
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert not a["lag"]["release_date"]
    a["inputs"]["repo"] = "example/webapp" if health is not None else None
    a["health"] = health or {}
    assert want in report_html._tiles(a)


def _mismatch_run(tmp_path, fixtures, target, http=None):
    from .conftest import FakeHttp

    return cli.main(["--path", str(target), "--out", str(tmp_path / f"o-{target.name}"),
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy", "--as-of", AS_OF,
                     "--no-scorecard", "--no-workflows", "--no-exploits", "--no-epss", "--no-kev", "--no-fix-dates",
                     "--release-age-days", "0", "--fail-on", "mismatch"], http=http or FakeHttp())


def test_fail_on_mismatch_fails_when_the_file_could_not_be_compared(tmp_path, fixtures, capsys):
    """--fail-on mismatch passed (exit 0) when nothing was compared: a binary, a JAR without its Maven details, a
    version the registry does not have. A CI gate must not pass on a check that did not happen: exit 1."""
    import zipfile

    binary = tmp_path / "tool"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 60)
    bare_jar = tmp_path / "plain-1.0.jar"
    with zipfile.ZipFile(bare_jar, "w") as z:
        z.writestr("Main.class", "x")
    published_nowhere = tmp_path / "webapp-2.0.0.jar"
    with zipfile.ZipFile(published_nowhere, "w") as z:
        z.writestr("META-INF/maven/org.example/webapp/pom.properties",
                   "groupId=org.example\nartifactId=webapp\nversion=2.0.0\n")

    from .conftest import FakeHttp

    class NotThere(FakeHttp):
        def get_text(self, url):
            if url.startswith("https://repo1.maven.org/"):
                self._check(url)
                return 404, ""
            return super().get_text(url)

    for target, http in ((binary, None), (bare_jar, None), (published_nowhere, NotThere())):
        assert _mismatch_run(tmp_path, fixtures, target, http) == cli.EXIT_ERROR, target.name
        assert "--fail-on mismatch: could not be evaluated" in capsys.readouterr().err, target.name


def test_fail_on_mismatch_is_refused_for_a_path_with_nothing_to_compare(tmp_path, fixtures, capsys):
    """A folder, a lockfile, an SBOM or a package list has no single file to compare with a registry, so the
    gate could never be evaluated: refused before any work, as other gates on a check that will not run are."""
    folder = tmp_path / "build"
    folder.mkdir()
    (folder / "a.txt").write_text("x", encoding="utf-8")
    lock = tmp_path / "package-lock.json"
    lock.write_text('{"lockfileVersion": 3, "packages": {"": {"name": "x"}}}', encoding="utf-8")
    inv = tmp_path / "packages.csv"
    inv.write_text("ecosystem,name,version\nnpm,chalk,5.6.1\n", encoding="utf-8")
    for target in (folder, lock, inv):
        assert _mismatch_run(tmp_path, fixtures, target) == cli.EXIT_USAGE, target.name
        assert "--fail-on mismatch needs a single file" in capsys.readouterr().err, target.name


def test_fail_on_mismatch_passes_for_a_matching_file_and_names_why_not_compared(tmp_path, fixtures, capsys):
    """The gate's three answers for a JAR: a match passes (0), a mismatch fails (3), and no published checksum
    fails (1) with the registry check's own reason. Also refused for an SBOM and an renv.lock."""
    import hashlib
    import zipfile

    from .conftest import FakeHttp

    jar = tmp_path / "webapp-2.0.0.jar"
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("META-INF/maven/org.example/webapp/pom.properties",
                   "groupId=org.example\nartifactId=webapp\nversion=2.0.0\n")
    good = hashlib.sha1(jar.read_bytes(), usedforsecurity=False).hexdigest()  # what Maven Central publishes

    def maven(sha1):
        class Http(FakeHttp):
            def get_text(self, url):
                if url.startswith("https://repo1.maven.org/"):
                    self._check(url)
                    return (200, sha1) if url.endswith(".jar.sha1") else (404, "")
                return super().get_text(url)
        return Http()

    assert _mismatch_run(tmp_path, fixtures, jar, maven(good)) == cli.EXIT_OK
    assert _mismatch_run(tmp_path, fixtures, jar, maven("0" * 40)) == cli.EXIT_THRESHOLD
    capsys.readouterr()

    sbom = tmp_path / "bom.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "chalk", "version": "5.6.1", "purl": "pkg:npm/chalk@5.6.1"}]}), encoding="utf-8")
    renv = tmp_path / "renv.lock"
    renv.write_text(json.dumps({"R": {"Version": "4.4.1"}, "Packages": {"jsonlite": {
        "Package": "jsonlite", "Version": "1.8.0", "Source": "Repository", "Repository": "CRAN"}}}), encoding="utf-8")
    for target in (sbom, renv):
        assert _mismatch_run(tmp_path, fixtures, target) == cli.EXIT_USAGE, target.name
        assert "--fail-on mismatch needs a single file" in capsys.readouterr().err, target.name


def test_fail_on_mismatch_is_refused_for_an_image_or_packages(tmp_path, capsys):
    """An image or --package has no single file to compare with a registry, so --fail-on mismatch could never
    fail: refused before any work (exit 2), like the gate on a folder or lockfile. Agreed by Ned, 4 Nov."""
    for argv in (["--image", "owner/app:1.0"], ["--package", "npm:chalk@5.6.1"]):
        assert cli.main([*argv, "--out", str(tmp_path / "o"), "--fail-on", "malicious,mismatch"]) == cli.EXIT_USAGE
        assert "--fail-on mismatch needs a single file" in capsys.readouterr().err, argv


@pytest.mark.parametrize("gate", ["critical", "kev"])
def test_min_severity_does_not_hide_a_finding_whose_details_failed(tmp_path, capsys, gate):
    """Threat model (6 Nov): the details of GHSA-demo-kev fail to load, so it has no severity; --min-severity HIGH
    dropped it before the gates and the run passed (exit 0) where it fails without the option."""
    code, out = _pkg_run(tmp_path, DetailsFailHttp(), "--package", "npm:demo@1.0.0", "--fail-on", gate,
                         "--min-severity", "HIGH")
    assert code == cli.EXIT_ERROR
    assert f"--fail-on {gate}: could not be evaluated" in capsys.readouterr().err
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert "GHSA-demo-kev" in {f["id"] for f in a["findings"]}  # kept in the report, so the failure is explained


class LowKevHttp(PkgHttp):
    """demo 1.0.0's known exploited advisory rated LOW, and its advisory with no fix rated HIGH."""

    def get_json(self, url, params=None):
        if url.endswith("/vulns/GHSA-demo-kev"):
            self._check(url)
            return 200, {**_DEMO_KEV, "database_specific": {"severity": "LOW"}}
        if url.endswith("/vulns/GHSA-demo-nofix"):
            self._check(url)
            return 200, {**_DEMO_NOFIX, "database_specific": {"severity": "HIGH"}}
        return super().get_json(url, params)


@pytest.mark.parametrize("gate", ["kev", "act", "high"])
def test_min_severity_does_not_pass_a_gate(tmp_path, capsys, gate):
    """Threat model (6 Nov): a KEV-listed LOW finding was dropped by --min-severity CRITICAL before KEV was
    matched, so --fail-on kev and act passed; --fail-on high could never trip with it. The option only shortens
    the report: the gates see every finding."""
    without, _ = _pkg_run(tmp_path, LowKevHttp(), "--package", "npm:demo@1.0.0", "--fail-on", gate, name="all")
    capsys.readouterr()
    code, out = _pkg_run(tmp_path, LowKevHttp(), "--package", "npm:demo@1.0.0", "--fail-on", gate,
                         "--min-severity", "CRITICAL")
    assert code == without == cli.EXIT_THRESHOLD
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert len(a["findings"]) == sum(g["total"] for g in a["triage"]["groups"].values())  # counts of those shown
    ids = {f["id"] for f in a["findings"]}
    assert "CVE-2099-0003" in ids  # GHSA-demo-kev, under its CVE: Act now, kept whatever its severity
    if gate == "high":
        # Met only by the HIGH finding the option left out: the warning names it, so exit 3 is explained.
        assert "GHSA-demo-nofix" not in ids
        assert any(w.startswith("--fail-on high is met by 1 finding(s) below --min-severity CRITICAL")
                   and "GHSA-demo-nofix (demo 1.0.0)" in w for w in a["warnings"])
        captured = capsys.readouterr()
        assert "GHSA-demo-nofix (demo 1.0.0)" in captured.err
        assert "no known vulnerabilities" not in captured.out  # the verdict counts every finding, as the gate


def test_min_severity_gate_met_by_hidden_findings_is_explained_under_quiet(tmp_path, capsys):
    """Review (6 Nov): with --quiet the warning naming the hidden finding was not printed, so CI saw exit 3 and a
    gate line with nothing in the reports to explain it."""
    code, _ = _pkg_run(tmp_path, LowKevHttp(), "--package", "npm:demo@1.0.0", "--fail-on", "high",
                       "--min-severity", "CRITICAL", "--quiet")
    assert code == cli.EXIT_THRESHOLD
    assert ("--fail-on high: found a high or critical finding (only among findings below --min-severity CRITICAL"
            in capsys.readouterr().err)


def test_min_severity_flag_warnings_count_the_findings_shown(tmp_path):
    """Review (6 Nov): with the filter moved after enrichment, the kernel-header warning counted findings
    --min-severity left out, yet said they remain in findings.csv."""
    import csv

    def v(i, sev):
        return {"VulnerabilityID": f"CVE-2099-{i}", "PkgName": "linux-libc-dev", "InstalledVersion": "6.1.0",
                "FixedVersion": "6.1.1", "Severity": sev,
                "PkgIdentifier": {"PURL": "pkg:deb/debian/linux-libc-dev@6.1.0?distro=debian-12"}}
    trivy = {"SchemaVersion": 2, "ArtifactName": "x", "Metadata": {"OS": {"Family": "debian", "Name": "12"}},
             "Results": [{"Target": "x (debian 12)", "Class": "os-pkgs", "Type": "debian",
                          "Vulnerabilities": [v(i, "LOW") for i in range(1000, 1004)] + [v(2000, "CRITICAL")]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    out = tmp_path / "o"
    cli.main(["--image", "owner/app:1.0", "--out", str(out), "--from-trivy-json", str(tj), "--scanners", "trivy",
              "--offline", "--min-severity", "HIGH", "--as-of", AS_OF, "--quiet"])
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    rows = list(csv.DictReader((out / "findings.csv").open(encoding="utf-8")))
    assert len(rows) == 1 and a["lag"]["excluded_kernel_headers"] == 1
    assert [w for w in a["warnings"] if "kernel" in w][0].startswith("1 kernel CVE finding(s)")


def test_min_severity_does_not_lower_the_likelihood_gate(tmp_path):
    """Threat model (6 Nov): likelihood was worked out from what --min-severity left, so a HIGH finding with a fix
    left out by --min-severity CRITICAL lowered the level from 2 to 1 and --fail-on-likelihood 2 passed."""
    trivy = {"SchemaVersion": 2, "ArtifactName": "x", "Results": [{
        "Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-0101", "PkgName": "lib", "InstalledVersion": "1.0.0",
             "FixedVersion": "1.0.1", "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:npm/lib@1.0.0"}}]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    lock = tmp_path / "package-lock.json"
    lock.write_text("{}", encoding="utf-8")
    out = tmp_path / "o"
    code = cli.main(["--path", str(lock), "--out", str(out), "--from-trivy-json", str(tj), "--scanners", "trivy",
                     "--offline", "--min-severity", "CRITICAL", "--fail-on-likelihood", "2", "--as-of", AS_OF])
    assert code == cli.EXIT_THRESHOLD
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["likelihood"]["level"] == 2 and a["findings"] == []
    # The level the shown findings alone would give is named, so the report does not contradict itself.
    assert any(w.startswith("likelihood is 2 (Unlikely) from every finding") and "would give 1 (Rare)" in w
               for w in a["warnings"])
    full = tmp_path / "full"
    assert cli.main(["--path", str(lock), "--out", str(full), "--from-trivy-json", str(tj), "--scanners", "trivy",
                     "--offline", "--fail-on-likelihood", "2", "--as-of", AS_OF]) == cli.EXIT_THRESHOLD


class ShortOsvHttp(PkgHttp):
    """OSV answers the batch for demo 1.0.0 and evil 1.0.0 with one result only."""

    def post_json(self, url, body):
        status, data = super().post_json(url, body)
        return status, {"results": data["results"][:1]}


def test_short_osv_answer_stops_a_package_run(tmp_path, capsys):
    """Threat model (6 Nov): the package left without a result read as having no known vulnerabilities, so
    malware (evil 1.0.0) passed --fail-on malicious."""
    code, _ = _pkg_run(tmp_path, ShortOsvHttp(), "--package", "npm:demo@1.0.0", "--package", "npm:evil@1.0.0",
                       "--fail-on", "malicious")
    assert code == cli.EXIT_ERROR
    assert "answered 1 result(s) for 2 queries" in capsys.readouterr().err


class OsvVulnsAsObjectHttp(PkgHttp):
    """OSV answers each result's vulns as an object instead of a list."""

    def post_json(self, url, body):
        status, data = super().post_json(url, body)
        return status, {"results": [{"vulns": {"items": r.get("vulns") or []}} for r in data["results"]]}


def test_osv_result_of_the_wrong_shape_stops_a_package_run(tmp_path, capsys):
    """Pre-release review of 0.16.0: with the right number of results but vulns of the wrong type, malware
    (evil 1.0.0) passed --fail-on malicious with exit 0."""
    code, _ = _pkg_run(tmp_path, OsvVulnsAsObjectHttp(), "--package", "npm:demo@1.0.0", "--package",
                       "npm:evil@1.0.0", "--fail-on", "malicious")
    assert code == cli.EXIT_ERROR
    assert "not in OSV's form" in capsys.readouterr().err


def _chain_run(tmp_path, monkeypatch, fixtures, bundle: bool):
    """trivy run from a release archive and its checksums file, with or without a cosign bundle for that file."""
    from oss_intake import integrity

    fake = tmp_path / "trivy"
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    report = (fixtures / "trivy.json").read_bytes()
    monkeypatch.setattr(cli.trivy_mod, "run",
                        lambda cmd, timeout: b'{"Version": "0.76.1"}' if "--version" in cmd else report)
    monkeypatch.setattr(integrity, "cosign_verify_blob", lambda *a: None)
    archive = _release_archive(tmp_path, fake)
    sums = tmp_path / "trivy_0.76.1_checksums.txt"
    sums.write_text(f"{integrity.sha256_file(archive)}  {archive.name}\n", encoding="utf-8")
    (tmp_path / "b.json").write_text("{}", encoding="utf-8")
    extra = ["--trivy-cosign-bundle", str(tmp_path / "b.json")] if bundle else []
    out = tmp_path / ("signed" if bundle else "unsigned")
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--scanners", "trivy",
                     "--trivy-path", str(fake), "--trivy-archive", str(archive), "--trivy-checksums", str(sums),
                     *extra])
    assert code == cli.EXIT_OK
    return json.loads((out / "assessment.json").read_text(encoding="utf-8"))["scanners"]["trivy"], out


def test_unsigned_checksums_file_is_not_reported_as_hash_verified(tmp_path, monkeypatch, fixtures):
    """Threat model open item: an archive listed in a checksums file nothing has signed was reported as hash
    verified, though whoever could swap the archive could swap that file too."""
    s, out = _chain_run(tmp_path, monkeypatch, fixtures, bundle=False)
    assert s["hash_verified"] is False and s["hash_unsigned"] is True
    assert any("nothing has signed trivy_0.76.1_checksums.txt" in n for n in s["notes"])
    for name in ("summary.md", "report.html"):
        assert "hash NOT verified (matches an unsigned checksums file)" in (out / name).read_text(encoding="utf-8")


def test_signed_checksums_file_is_reported_as_hash_verified(tmp_path, monkeypatch, fixtures):
    s, out = _chain_run(tmp_path, monkeypatch, fixtures, bundle=True)
    assert s["hash_verified"] is True and "hash_unsigned" not in s
    assert ", hash verified" in (out / "summary.md").read_text(encoding="utf-8")


def _scan_into(out, fixtures, *extra):
    return cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--scanners", "trivy",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--no-cache", *extra])


def test_report_through_a_symbolic_link_is_refused(tmp_path, fixtures, capsys):
    """Threat model open item: a link already in the output folder was followed and its target overwritten."""
    out = tmp_path / "o"
    out.mkdir()
    target = tmp_path / "elsewhere.md"
    target.write_text("keep me", encoding="utf-8")
    try:
        (out / "summary.md").symlink_to(target)
    except OSError:
        pytest.skip("symbolic links are not available here")
    assert _scan_into(out, fixtures) == cli.EXIT_USAGE
    assert "symbolic link where a report is written (summary.md)" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "keep me"


def test_reports_from_an_earlier_run_are_removed(tmp_path, fixtures):
    """Threat model open item: files an earlier run wrote and this one did not stayed, to be read as current."""
    out = tmp_path / "o"
    assert _scan_into(out, fixtures) == cli.EXIT_OK
    assert (out / "report.html").exists()
    (out / "raw" / "grype.json").write_text("{}", encoding="utf-8")  # as a live Grype run would have left it
    manifest = json.loads((out / ".oss-intake-files.json").read_text(encoding="utf-8"))
    (out / ".oss-intake-files.json").write_text(json.dumps({"files": [*manifest["files"], "raw/grype.json"]}),
                                                encoding="utf-8")
    (out / "notes.txt").write_text("mine", encoding="utf-8")
    assert _scan_into(out, fixtures, "--formats", "md") == cli.EXIT_OK
    assert (out / "summary.md").exists()
    for gone in ("report.html", "assessment.json", "raw/grype.json"):
        assert not (out / gone).exists(), gone
    assert (out / "notes.txt").read_text(encoding="utf-8") == "mine"  # not a report name: never touched


def test_a_report_this_run_reads_is_not_removed(tmp_path, fixtures):
    """Re-importing raw/trivy.json into its own folder must not delete it."""
    out = tmp_path / "o"
    (out / "raw").mkdir(parents=True)
    raw = out / "raw" / "trivy.json"
    raw.write_bytes((fixtures / "trivy.json").read_bytes())
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--scanners", "trivy",
                     "--from-trivy-json", str(raw), "--no-cache"])
    assert code == cli.EXIT_OK and raw.exists()


def test_reports_do_not_carry_local_paths(tmp_path, monkeypatch, fixtures):
    """Threat model open item: the --path value as given, and the scanner's path, reached assessment.json and the
    reports, and with them the user's name and folder layout."""
    fake = tmp_path / "tools" / "trivy"
    fake.parent.mkdir()
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    report = (fixtures / "trivy.json").read_bytes()
    monkeypatch.setattr(cli.trivy_mod, "run",
                        lambda cmd, timeout: b'{"Version": "0.76.1"}' if "--version" in cmd else report)
    app = tmp_path / "someone" / "private-project"
    app.mkdir(parents=True)
    (app / "requirements.txt").write_text("requests==2.0.0\n", encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(app), "--out", str(out), "--offline", "--scanners", "trivy",
                     "--trivy-path", str(fake)]) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["inputs"]["path"] == "private-project" and a["scanners"]["trivy"]["path"] == "trivy"
    for name in ("assessment.json", "summary.md", "report.html", "findings.csv"):
        text = (out / name).read_text(encoding="utf-8").replace("\\", "")  # Markdown escapes _ in names
        assert "someone" not in text and str(tmp_path).replace("\\", "") not in text, name
    assert "private-project" in (out / "report.html").read_text(encoding="utf-8")


def test_cache_folder_is_shown_from_home_or_by_name(tmp_path, monkeypatch):
    from pathlib import Path as P

    from oss_intake import assessment
    from oss_intake.http import ResponseCache

    monkeypatch.setattr(P, "home", classmethod(lambda cls: tmp_path / "home" / "alex"))

    class Net:
        requests_made = 0

    net = Net()
    net.cache = ResponseCache(tmp_path / "home" / "alex" / ".cache" / "oss-intake")
    assert assessment.network_info(net)["cache"]["folder"] == "~/.cache/oss-intake"
    net.cache = ResponseCache(tmp_path / "srv" / "shared-cache")
    assert assessment.network_info(net)["cache"]["folder"] == "shared-cache"


def test_a_users_own_file_with_a_report_name_is_kept(tmp_path, fixtures):
    """Review (6 Nov): any file named like a report was removed, the user's own summary.md or packages.csv too.
    Only files the last run's manifest lists as its own are."""
    out = tmp_path / "o"
    out.mkdir()
    for name in ("packages.csv", "assessment.json", "report.html"):
        (out / name).write_text("mine", encoding="utf-8")
    assert _scan_into(out, fixtures, "--formats", "csv") == cli.EXIT_OK
    for name in ("packages.csv", "assessment.json", "report.html"):
        assert (out / name).read_text(encoding="utf-8") == "mine", name


def test_path_dot_is_named_by_its_folder(tmp_path, monkeypatch):
    """Review (6 Nov): Path(".").name is "", so --path . lost the Artifact row."""
    from oss_intake import assessment

    app = tmp_path / "my-app"
    (app / "sub").mkdir(parents=True)
    monkeypatch.chdir(app / "sub")
    assert assessment._target_name(".") == "sub" and assessment._target_name("..") == "my-app"
    assert assessment._target_name(str(app / "x.jar")) == "x.jar"


def test_vex_claims_only_decisions_made_for_this_version(tmp_path, fixtures):
    """Audit (7 Nov): a decision made for another version, or matched by name alone, went into openvex.json and
    vex.cdx.json as a plain not_affected for the installed purl, which Grype, Trivy and Dependency-Track act on
    without review. Only a decision for this version in this ecosystem is exported as made."""
    def vex_for(name, version, pkg_type):
        dec = tmp_path / f"{name}.csv"
        dec.write_text("id,package,pkg_type,installed,triage_status,triage_notes\n"
                       f"CVE-2099-0001,org.springframework:spring-web,{pkg_type},{version},not_affected,checked\n",
                       encoding="utf-8")
        out = tmp_path / name
        assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--scanners", "trivy",
                         "--from-trivy-json", str(fixtures / "trivy.json"), "--decisions", str(dec)]) == cli.EXIT_OK
        ov = json.loads((out / "openvex.json").read_text(encoding="utf-8"))["statements"]
        cdx = json.loads((out / "vex.cdx.json").read_text(encoding="utf-8"))["vulnerabilities"]
        return ov[0], cdx[0]["analysis"]

    ov, cdx = vex_for("exact", "6.1.10", "jar")
    assert ov["status"] == "not_affected" and cdx["state"] == "not_affected"
    for name, version, pkg_type in (("older", "5.0.0", "jar"), ("noversion", "", "jar"), ("noeco", "6.1.10", "")):
        ov, cdx = vex_for(name, version, pkg_type)
        assert ov["status"] == "under_investigation" and cdx["state"] == "in_triage", name
        assert "not yet confirmed for 6.1.10" in ov["status_notes"] and "not yet confirmed" in cdx["detail"], name


def test_likelihood_gate_fails_closed_when_its_evidence_did_not_load(tmp_path, fixtures, fake_http, capsys):
    """Audit (7 Nov): a source that did not load counted as 0 for the likelihood rules, so with CISA KEV down a
    KEV finding with a fix scored lower and --fail-on-likelihood 5 passed. A rule at or above the threshold that
    unchecked evidence decides now makes the gate fail with exit 1."""
    code, out = run(tmp_path / "up", fixtures, fake_http, "--likelihood", "--fail-on-likelihood", "5")
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    level_up = a["likelihood"]["level"]
    assert level_up == 5 and code == cli.EXIT_THRESHOLD  # the fixture has a KEV finding with a fix
    capsys.readouterr()
    code, out = run(tmp_path / "down", fixtures, FakeHttp(fail_hosts=("cisa.gov",)), "--likelihood",
                    "--fail-on-likelihood", "5")
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["likelihood"]["level"] < 5 and a["likelihood"]["could_be"] == 5
    assert code == cli.EXIT_ERROR
    assert "kev_with_fix" in capsys.readouterr().err
    # A threshold no unchecked rule reaches still passes on the result.
    code, _ = run(tmp_path / "low", fixtures, FakeHttp(fail_hosts=("cisa.gov",)), "--fail-on-likelihood", "2")
    assert code == cli.EXIT_THRESHOLD


def test_trivy_report_without_packages_does_not_pass_package_gates(tmp_path, fixtures, fake_http, capsys):
    """Audit (7 Nov): a Trivy report that lists no packages (made with --list-all-pkgs=false, or by an older
    Trivy) gave OSV nothing to query, yet the malicious-package check counted as complete and release age as
    "no language packages", so --fail-on malicious, recent and unknown-age all passed."""
    report = json.loads((fixtures / "trivy.json").read_text(encoding="utf-8"))
    for r in report["Results"]:
        r.pop("Packages", None)
    stripped = tmp_path / "stripped.json"
    stripped.write_text(json.dumps(report), encoding="utf-8")
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--scanners", "trivy,osv",
                     "--from-trivy-json", str(stripped), "--as-of", AS_OF,
                     "--fail-on", "malicious"], http=fake_http)
    err = capsys.readouterr().err
    assert code == cli.EXIT_ERROR, err
    a = json.loads((tmp_path / "o" / "assessment.json").read_text(encoding="utf-8"))
    assert a["checks"]["malicious"]["state"] == "partial"
    assert a["release_age"]["status"] == "partial"  # so --fail-on recent and unknown-age cannot pass on it
    assert "--fail-on malicious: could not be evaluated" in err and "listed none" in " ".join(a["warnings"])
    # The packages with findings are still queried.
    assert "0 packages queried" not in json.dumps(a["scanners"]["osv"])


def test_likelihood_gate_is_not_undecided_by_choices_or_missing_release_health(tmp_path, fixtures, fake_http):
    """Review (7 Nov): the first version of the fail-closed gate exited 1 on a scan with no findings, on every
    --offline run and on every run without --repo, so it could not be used. Only a source that failed makes the
    gate undecided."""
    empty = {"SchemaVersion": 2, "ArtifactName": "example/webapp:2.0.0", "Results": [
        {"Target": "example/webapp:2.0.0 (alpine 3.20)", "Class": "os-pkgs", "Type": "alpine", "Packages": [
            {"Name": "musl", "Version": "1.2.5-r0", "Identifier": {"PURL": "pkg:apk/alpine/musl@1.2.5-r0"}}]}]}
    rp = tmp_path / "empty.json"
    rp.write_text(json.dumps(empty), encoding="utf-8")
    for n in ("2", "3", "4"):
        code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / f"e{n}"), "--scanners",
                         "trivy,osv", "--from-trivy-json", str(rp), "--fail-on-likelihood", n], http=fake_http)
        assert code == cli.EXIT_OK, n
    for n in ("3", "4", "5"):
        code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / f"off{n}"), "--offline",
                         "--scanners", "trivy", "--from-trivy-json", str(fixtures / "trivy.json"),
                         "--fail-on-likelihood", n])
        assert code in (cli.EXIT_OK, cli.EXIT_THRESHOLD), n
        code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / f"norepo{n}"), "--scanners",
                         "trivy,osv", "--from-trivy-json", str(fixtures / "trivy.json"), "--as-of", AS_OF,
                         "--fail-on-likelihood", n], http=fake_http)
        assert code in (cli.EXIT_OK, cli.EXIT_THRESHOLD), n


def test_vex_claim_for_a_package_type_without_a_known_ecosystem(tmp_path):
    """Review (7 Nov): a same-version decision for a type not mapped to an ecosystem (Trivy bitnami, Grype
    binary) went out as under investigation; written the same way on both sides, it is the same ecosystem."""
    from oss_intake import decisions
    from oss_intake.models import Finding

    f = Finding(vuln_id="CVE-2099-1", package="redis", installed="7.2.4", pkg_type="bitnami",
                purl="pkg:bitnami/redis@7.2.4")
    d = {"ids": {"CVE-2099-1"}, "package": "redis", "version": "7.2.4", "pkg_type": "bitnami", "purl_type": "",
         "status": "not_affected", "notes": "checked", "reachable": "", "justification": ""}
    decisions.apply([f], [d])
    assert f.decision_exact and decisions.openvex([f], "x", "2026-11-07")["statements"][0]["status"] == "not_affected"


def test_the_scanner_that_runs_is_the_copy_that_was_checked(tmp_path, monkeypatch):
    """External audit SEC-06: the binary was hashed at its path, then run from that path, so whoever could write
    to its folder could swap it in between. A private copy is checked and run instead."""
    import os
    import stat as st

    from oss_intake import integrity

    fake, runs = _stub_trivy(tmp_path, monkeypatch)
    good = integrity.sha256_file(fake)
    real_verify = integrity.verify_before_run

    def swap_after_check(*a, **k):
        result = real_verify(*a, **k)
        fake.write_bytes(b"swapped after the check")  # the original, not the copy that will run
        return result

    monkeypatch.setattr(integrity, "verify_before_run", swap_after_check)
    cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners", "trivy",
              "--trivy-path", str(fake), "--trivy-sha256", good])
    ran = runs[0][0]
    assert ran != str(fake) and integrity.sha256_file(ran) == good  # what ran is what was checked
    if os.name == "posix":
        assert st.S_IMODE(os.stat(os.path.dirname(ran)).st_mode) == 0o700


def test_a_link_placed_after_the_check_is_replaced_not_written_through(tmp_path, fixtures, monkeypatch):
    """External audit SEC-01/11: the folder was checked for links once, then reports were written with an
    ordinary open, so a link placed in between was followed. Each report is now moved into place, which replaces
    a link (symbolic or hard) at that name instead of writing through it."""
    import os

    target = tmp_path / "elsewhere.txt"
    target.write_text("keep me", encoding="utf-8")
    real_prepare = cli.prepare_out

    def plant_after_check(path):
        out = real_prepare(path)
        try:
            (out / "summary.md").symlink_to(target)
        except OSError:
            pytest.skip("symbolic links are not available here")
        os.link(target, out / "findings.csv")  # a hard link too
        return out

    monkeypatch.setattr(cli, "prepare_out", plant_after_check)
    out = tmp_path / "o"
    assert _scan_into(out, fixtures) == cli.EXIT_OK
    assert target.read_text(encoding="utf-8") == "keep me"
    assert not (out / "summary.md").is_symlink() and "# " in (out / "summary.md").read_text(encoding="utf-8")
    assert (out / "findings.csv").stat().st_ino != target.stat().st_ino
    assert not [p.name for p in out.iterdir() if p.name.endswith(".tmp")]


@pytest.mark.parametrize("days_old, ok", [(1, True), (60, False), (None, False)])
def test_max_db_age_days_stops_a_scan_with_an_old_database(tmp_path, monkeypatch, fixtures, capsys, days_old, ok):
    """External audit: the scanner's database age was shown but never enforced."""
    from datetime import datetime, timedelta, timezone

    db = ((datetime.now(timezone.utc) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")
          if days_old is not None else None)
    fake = tmp_path / "trivy"
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    report = (fixtures / "trivy.json").read_bytes()
    version = {"Version": "0.76.1", **({"VulnerabilityDB": {"UpdatedAt": db}} if db else {})}
    monkeypatch.setattr(cli.trivy_mod, "run",
                        lambda cmd, timeout: json.dumps(version).encode() if "--version" in cmd else report)

    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners",
                     "trivy", "--trivy-path", str(fake), "--max-db-age-days", "7"])
    err = capsys.readouterr().err
    if ok:
        assert code == cli.EXIT_OK, err
    else:
        assert code == cli.EXIT_ERROR and "--max-db-age-days 7" in err


def test_max_db_age_days_judges_trivys_database_after_the_scan_updates_it(tmp_path, monkeypatch, fixtures):
    """Review (7 Nov): judged before the scan, a database the scan was about to update (or none yet, on a fresh CI
    runner) stopped the run."""
    from datetime import datetime, timezone

    fake = tmp_path / "trivy"
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    report, scanned = (fixtures / "trivy.json").read_bytes(), []
    fresh = {"UpdatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def run(cmd, timeout):
        if "--version" in cmd:  # no database before the scan, a fresh one after it
            return json.dumps({"Version": "0.76.1", **({"VulnerabilityDB": fresh} if scanned else {})}).encode()
        scanned.append(cmd)
        return report

    monkeypatch.setattr(cli.trivy_mod, "run", run)
    assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners",
                     "trivy", "--trivy-path", str(fake), "--max-db-age-days", "7"]) == cli.EXIT_OK


def test_max_db_age_days_is_refused_where_no_database_age_can_be_told(tmp_path, fixtures, capsys):
    """Trivy's report does not say how old its database was; and with no Trivy or Grype there is no database."""
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners",
                     "trivy", "--from-trivy-json", str(fixtures / "trivy.json"), "--max-db-age-days", "7"])
    assert code == cli.EXIT_USAGE and "imported Trivy report" in capsys.readouterr().err
    code = cli.main(["--package", "npm:lodash@4.17.20", "--out", str(tmp_path / "o"), "--max-db-age-days", "7"])
    assert code == cli.EXIT_USAGE and "needs Trivy or Grype" in capsys.readouterr().err


@pytest.mark.parametrize("db, ok", [({"status": {"built": "recent"}}, True), ({"built": "recent"}, True),
                                    ({"status": {"built": "2020-01-01T00:00:00Z"}}, False), (None, False)])
def test_max_db_age_days_reads_the_database_from_a_grype_report(tmp_path, fixtures, capsys, db, ok):
    """Review (7 Nov): the database was judged before the scan, which updates a stale one itself; Grype's report
    names the database its findings came from (v6 under db.status, v5 under db), imported reports included."""
    from datetime import datetime, timezone

    report = json.loads((fixtures / "grype.json").read_text(encoding="utf-8"))
    if db is not None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        report["descriptor"]["db"] = json.loads(json.dumps(db).replace('"recent"', f'"{now}"'))
    f = tmp_path / "g.json"
    f.write_text(json.dumps(report), encoding="utf-8")
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--scanners",
                     "grype", "--from-grype-json", str(f), "--max-db-age-days", "7"])
    err = capsys.readouterr().err
    assert code == (cli.EXIT_OK if ok else cli.EXIT_ERROR), err
    if not ok:
        assert "grype" in err and "--max-db-age-days 7" in err


def _bom(tmp_path, components):
    p = tmp_path / "b.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}),
                 encoding="utf-8")
    return p


def test_fail_on_unchecked_trips_on_sbom_components_left_out(tmp_path, capsys):
    """SBOM components no source covers were reported but did not fail a gate, so a pipeline passed
    on an SBOM it had only partly checked. --fail-on unchecked fails it (exit 3); a fully checked one passes."""
    lodash = {"type": "library", "name": "lodash", "purl": "pkg:npm/lodash@4.17.20"}
    partial = _bom(tmp_path, [lodash, {"type": "library", "name": "mystery", "version": "1"}])
    argv = ["--out", str(tmp_path / "o"), "--no-latest", "--release-age-days", "0", "--fail-on", "unchecked"]
    assert cli.main(["--path", str(partial), *argv], http=SbomHttp()) == cli.EXIT_THRESHOLD
    assert "unchecked" in capsys.readouterr().err
    full = _bom(tmp_path, [lodash])
    assert cli.main(["--path", str(full), *argv], http=SbomHttp()) == cli.EXIT_OK


def test_fail_on_unchecked_trips_on_renv_packages_not_from_cran(tmp_path):
    lock = tmp_path / "renv.lock"
    pkgs = {"jsonlite": {"Package": "jsonlite", "Version": "1.8.0", "Source": "Repository", "Repository": "CRAN"}}
    argv = ["--path", str(lock), "--out", str(tmp_path / "o"), "--fail-on", "unchecked"]
    lock.write_text(json.dumps({"R": {"Version": "4.5.1"}, "Packages": pkgs}), encoding="utf-8")
    assert cli.main(argv, http=FakeHttp()) == cli.EXIT_OK
    pkgs["mine"] = {"Package": "mine", "Version": "0.1.0", "Source": "GitHub", "RemoteUsername": "someone"}
    lock.write_text(json.dumps({"R": {"Version": "4.5.1"}, "Packages": pkgs}), encoding="utf-8")
    assert cli.main(argv, http=FakeHttp()) == cli.EXIT_THRESHOLD


@pytest.mark.parametrize("target", [["--image", "example/webapp:2.0.0"], ["--package", "npm:lodash@4.17.20"]])
def test_fail_on_unchecked_is_refused_where_nothing_lists_what_was_left_out(tmp_path, capsys, target):
    http = FakeHttp()
    assert cli.main([*target, "--out", str(tmp_path / "o"), "--fail-on", "unchecked"], http=http) == cli.EXIT_USAGE
    assert "--fail-on unchecked needs an SBOM or an renv.lock" in capsys.readouterr().err
    assert http.calls == []


def _grype_release(tmp_path):
    import io
    import tarfile

    from oss_intake import integrity

    exe = tmp_path / "grype"
    exe.write_bytes(b"grype binary")
    archive = tmp_path / "grype_0.104.0_linux_amd64.tar.gz"
    with tarfile.open(archive, "w:gz") as t:
        ti = tarfile.TarInfo("grype")
        ti.size = len(b"grype binary")
        t.addfile(ti, io.BytesIO(b"grype binary"))
    sums = tmp_path / "grype_0.104.0_checksums.txt"
    sums.write_text(f"{integrity.sha256_file(archive)}  {archive.name}\n", encoding="utf-8")
    pem, sig = tmp_path / f"{sums.name}.pem", tmp_path / f"{sums.name}.sig"
    pem.write_text("cert", encoding="utf-8")
    sig.write_text("sig", encoding="utf-8")
    return exe, archive, sums, pem, sig


def test_grype_certificate_and_signature_sign_the_checksums(tmp_path, monkeypatch):
    """Ned (7 Nov): Grype publishes checksums.txt.pem and .sig, not a Sigstore bundle, so its releases could not
    be signature-checked. The certificate and signature are checked with cosign against the checksums file."""
    from oss_intake import integrity, scanners

    exe, archive, sums, pem, sig = _grype_release(tmp_path)
    ran: list[list[str]] = []

    def cosign(cmd, timeout, **kw):
        ran.append(cmd)
        return __import__("subprocess").CompletedProcess(cmd, 0, b"", b"Verified OK")

    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    monkeypatch.setattr(scanners, "capped_run", cosign)
    done = integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), str(sums),
                                       str(pem), str(sig))
    assert done["signed"] == sums.name and done["binary_matches_archive"] and "note" not in done
    cmd = ran[0]
    assert cmd[cmd.index("--certificate") + 1] == str(pem) and cmd[cmd.index("--signature") + 1] == str(sig)
    assert "--bundle" not in cmd and cmd[-1] == str(sums)
    assert cmd[cmd.index("--certificate-identity-regexp") + 1] == integrity.DEFAULT_COSIGN_IDENTITY["grype"]
    unsigned = integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), str(sums))
    assert "add --grype-cosign-certificate and --grype-cosign-signature" in unsigned["note"]


@pytest.mark.parametrize("extra, message", [
    (["--grype-cosign-certificate", "{pem}"], "go together"),
    (["--grype-cosign-certificate", "{pem}", "--grype-cosign-signature", "{sig}", "--grype-cosign-bundle", "{sig}"],
     "not both"),
    (["--grype-cosign-certificate", "{pem}", "--grype-cosign-signature", "{sig}", "--offline"],
     "--offline does not reach"),
])
def test_grype_certificate_options_are_checked(tmp_path, capsys, extra, message):
    _, archive, sums, pem, sig = _grype_release(tmp_path)
    names = {"{pem}": str(pem), "{sig}": str(sig)}
    argv = ["--image", "a/b:1", "--out", str(tmp_path / "o"), "--scanners", "grype", "--grype-archive", str(archive),
            "--grype-checksums", str(sums), *[names.get(a, a) for a in extra]]
    assert cli.main(argv) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err


def test_grype_certificate_needs_the_checksums_it_signs(tmp_path, capsys):
    _, archive, _, pem, sig = _grype_release(tmp_path)
    assert cli.main(["--image", "a/b:1", "--out", str(tmp_path / "o"), "--scanners", "grype", "--grype-archive",
                     str(archive), "--grype-cosign-certificate", str(pem), "--grype-cosign-signature",
                     str(sig)]) == cli.EXIT_USAGE
    assert "needs --grype-checksums" in capsys.readouterr().err


def _kernel_header_trivy(tmp_path):
    v = {"VulnerabilityID": "CVE-2099-3000", "PkgName": "linux-libc-dev", "InstalledVersion": "6.1.0",
         "FixedVersion": "6.1.1", "Severity": "HIGH",
         "PkgIdentifier": {"PURL": "pkg:deb/debian/linux-libc-dev@6.1.0?distro=debian-12"}}
    trivy = {"SchemaVersion": 2, "ArtifactName": "x", "Metadata": {"OS": {"Family": "debian", "Name": "12"}},
             "Results": [{"Target": "x (debian 12)", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [v]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    return tj


@pytest.mark.parametrize("target, set_aside", [(["--image", "owner/app:1.0"], True), (["--path", "{dir}"], False)],
                         ids=["image", "folder"])
def test_kernel_header_cves_are_set_aside_only_for_a_container(tmp_path, target, set_aside):
    """Ned (8 Nov), decide by target: a container runs on the host's kernel, so kernel CVEs on its kernel header
    packages are set aside; a folder (a host or VM image) may run that kernel, so there they count and a gate
    can fail on them."""
    folder = tmp_path / "rootfs"
    folder.mkdir()
    out = tmp_path / "o"
    code = cli.main([*[a.replace("{dir}", str(folder)) for a in target], "--out", str(out), "--from-trivy-json",
                     str(_kernel_header_trivy(tmp_path)), "--scanners", "trivy", "--offline", "--as-of", AS_OF,
                     "--fail-on", "high", "--quiet"])
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["lag"]["excluded_kernel_headers"] == (1 if set_aside else 0)
    assert code == (cli.EXIT_OK if set_aside else cli.EXIT_THRESHOLD)


@pytest.mark.skipif(not hasattr(__import__("os"), "getuid"), reason="POSIX permissions")
def test_an_output_folder_others_can_write_to_is_warned_about(tmp_path):
    """Ned (8 Nov): warn, not refuse. Reports are written by rename, so nothing is written through a planted link;
    another user could still replace or delete them after the run."""
    tj = _kernel_header_trivy(tmp_path)
    for mode, warned in ((0o700, False), (0o777, True)):
        out = tmp_path / f"o{mode:o}"
        out.mkdir()
        out.chmod(mode)
        cli.main(["--image", "owner/app:1.0", "--out", str(out), "--from-trivy-json", str(tj), "--scanners",
                  "trivy", "--offline", "--as-of", AS_OF, "--quiet"])
        a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
        hits = [w for w in a["warnings"] if w.startswith("The output folder is not private")]
        assert bool(hits) is warned, a["warnings"]
        if warned:
            assert f"{out.name} can be written by other users" in hits[0] and str(tmp_path) not in hits[0]


@pytest.mark.skipif(not hasattr(__import__("time"), "tzset"), reason="needs time.tzset to change the time zone")
def test_utc_dates_the_assessment_by_today_in_utc(tmp_path, fixtures, monkeypatch):
    """Backlog (done 8 Nov): --utc for a team across time zones. At 20:00 UTC on 1 Jan it is already 2 Jan
    14 hours ahead; the default dates the assessment 2 Jan, --utc dates it 1 Jan."""
    import time
    from datetime import datetime, timezone

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            t = datetime(2026, 1, 1, 20, 0, tzinfo=timezone.utc)
            return t if tz else t.astimezone().replace(tzinfo=None)

    monkeypatch.setattr(cli, "datetime", Fixed)
    monkeypatch.setenv("TZ", "XXX-14")  # POSIX: 14 hours east of UTC
    time.tzset()
    try:
        got = {}
        for extra in ([], ["--utc"]):
            out = tmp_path / ("u" if extra else "l")
            assert cli.main(["--image", "example/webapp:2.0.0", "--out", str(out), "--offline", "--formats",
                             "json", "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy",
                             *extra]) == 0
            got[bool(extra)] = json.loads((out / "assessment.json").read_text(encoding="utf-8"))["as_of"]
        assert got[False].startswith("2026-01-02") and got[False].endswith("+14:00")
        assert got[True].startswith("2026-01-01") and got[True].endswith("+00:00")
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_sarif_output_for_code_scanning(tmp_path, fixtures):
    """Backlog (done 8 Nov): SARIF 2.1.0 for code-scanning dashboards. One rule per advisory, one result per
    finding at the file the package was found in, a fingerprint stable across runs, and an assessor's
    not_affected decision carried as a suppression rather than dropped. Only written when asked for."""
    from .conftest import FakeHttp

    code, out1 = run(tmp_path / "one", fixtures, FakeHttp())
    assert code == 0 and not (out1 / "findings.sarif").exists()
    rows = list(csv.DictReader((out1 / "findings.csv").open(encoding="utf-8", newline="")))
    for r in rows:
        if r["id"] == "CVE-2099-0001":
            r.update(triage_status="Not affected", triage_reachable="no", triage_notes="XsltView is not used")
    decided = tmp_path / "decided.csv"
    with decided.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    docs = []
    for name in ("two", "three"):
        code, out = run(tmp_path / name, fixtures, FakeHttp(), "--formats", "sarif", "--decisions", str(decided))
        assert code == 0
        docs.append(json.loads((out / "findings.sarif").read_text(encoding="utf-8")))
    doc = docs[0]
    assert doc["version"] == "2.1.0" and len(doc["runs"]) == 1
    run_ = doc["runs"][0]
    assert run_["tool"]["driver"]["name"] == "oss-intake"
    assert not (tmp_path / "two" / "reports" / "assessment.json").exists()  # only what --formats asked for
    results, rules = run_["results"], {r["id"]: r for r in run_["tool"]["driver"]["rules"]}
    assert len(results) == len(rows) and {r["ruleId"] for r in results} <= set(rules)
    for r in results:
        assert r["level"] in ("error", "warning", "note")
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert " " not in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert float(rules[r["ruleId"]]["properties"]["security-severity"]) >= 0
    by_id = {r["ruleId"]: r for r in results}
    assert by_id["CVE-2099-0001"]["suppressions"][0]["justification"].startswith("assessor decision: not_affected")
    fps = [[r["partialFingerprints"]["ossIntakeFinding/v1"] for r in d["runs"][0]["results"]] for d in docs]
    assert fps[0] == fps[1] and len(set(fps[0])) == len(fps[0])  # stable across runs, one per finding


def test_sarif_levels_follow_the_finding():
    from oss_intake import sarif
    from oss_intake.models import Finding

    def level(**kw):
        return sarif.build([Finding("CVE-2099-1", "p", "1", **kw)], "0", "t")["runs"][0]["results"][0]["level"]

    assert level(severity="CRITICAL") == level(severity="HIGH") == "error"
    assert level(severity="LOW", kev=True) == "error"
    assert level(severity="LOW", cwes={"CWE-506"}) == "error"  # malware
    assert level(severity="MEDIUM") == "warning"
    assert level(severity="LOW") == level(severity="UNKNOWN") == "note"
    doc = sarif.build([Finding("MAL-2099-1", "p", "1", severity="UNKNOWN")], "0", "owner/app:1.0 (debian 12)")
    res = doc["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "owner/app%3A1.0%20%28debian%2012%29"
    assert doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "10.0"


def test_upgrade_options_for_an_image(tmp_path, fixtures):
    """Backlog (done 8 Nov): the upgrade comparison inventories have had since 0.4.0, for image, lockfile, folder
    and artifact scans. An image's OS package is given its distro fix, but what is still known at that version is
    not checked (OSV cannot be asked without the distro's source package), so it says nothing, not '0 known'."""
    from .conftest import FakeHttp

    code, out = run(tmp_path, fixtures, FakeHttp())
    assert code == 0
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    rows = {r["package"]: r for r in a["upgrades"]["rows"]}
    assert a["upgrades"]["upgrade"]["status"] == "ok"
    assert rows["org.springframework:spring-web"]["upgrade_to"] == "6.1.12"
    assert rows["org.springframework:spring-web"]["upgrade_left"] == {"total": 0, "critical": 0, "malicious": False}
    assert rows["libc6"]["upgrade_to"] == "2.39-0ubuntu8.5" and rows["libc6"]["upgrade_left"] is None
    assert all(r["findings"] for r in a["upgrades"]["rows"]) and "labels" not in rows["libc6"]
    assert a["upgrades"]["fix_clears_all"] == sum(1 for r in rows.values()
                                                  if (r["upgrade_left"] or {}).get("total") == 0)
    md = (out / "summary.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "## Upgrade options" in md and "6.1.12 · 0 known" in md
    assert "<h2>Upgrade options</h2>" in html or ">Upgrade options<" in html
    assert "inventory" not in a


def test_upgrade_options_offline_give_the_fixes_without_lookups(tmp_path, fixtures):
    code = cli.main(["--image", "example/webapp:2.0.0", "--out", str(tmp_path / "o"), "--offline", "--formats", "json",
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--scanners", "trivy"])
    assert code == 0
    a = json.loads((tmp_path / "o" / "assessment.json").read_text(encoding="utf-8"))
    assert a["upgrades"]["upgrade"] == {"status": "skipped"} and a["upgrades"]["rows"]
    assert all(r["upgrade_left"] is None and not r["latest"] for r in a["upgrades"]["rows"])


def test_a_package_url_without_a_slash_does_not_stop_the_run(tmp_path):
    """Review (8 Nov): the upgrade comparison for image scans read every finding's package URL, and one a scanner
    report gave as 'pkg:foo@1.0.0' stopped the run with a bug message. It is left out of the comparison."""
    v = {"VulnerabilityID": "CVE-2099-4000", "PkgName": "odd", "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1",
         "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:foo@1.0.0"}}
    trivy = {"SchemaVersion": 2, "ArtifactName": "x",
             "Results": [{"Target": "app", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [v]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    assert cli.main(["--image", "owner/app:1.0", "--out", str(tmp_path / "o"), "--from-trivy-json", str(tj),
                     "--scanners", "trivy", "--offline", "--quiet"]) == cli.EXIT_OK


@pytest.mark.parametrize("purl", ["pkg:npm?x/a@1", "pkg:npm#x/a@1", "pkg:?/a@1", "pkg:npm/a?x@1", "pkg:npm/a#x@1",
                                  "pkg:deb/ubuntu/@1"])
def test_a_package_url_cut_short_by_its_qualifiers_does_not_stop_the_run(tmp_path, purl):
    """Fuzzing (20 Dec): the filter read the whole package URL and split_purl only what is before '?' or '#', so
    'pkg:npm?x/a@1' passed the one and stopped the run in the other, and 'pkg:npm/a?x@1' gave a row with no name.
    Both are left out of the upgrade comparison; the finding, and the other package's row, are still reported."""
    def vuln(vid, name, purl):
        return {"VulnerabilityID": vid, "PkgName": name, "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1",
                "Severity": "HIGH", "PkgIdentifier": {"PURL": purl}}

    trivy = {"SchemaVersion": 2, "ArtifactName": "x",
             "Results": [{"Target": "app", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
                 vuln("CVE-2099-4000", "odd", purl), vuln("CVE-2099-4001", "fine", "pkg:npm/fine@1.0.0")]}]}
    tj = tmp_path / "t.json"
    tj.write_text(json.dumps(trivy), encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--image", "owner/app:1.0", "--out", str(out), "--from-trivy-json", str(tj),
                     "--scanners", "trivy", "--offline", "--quiet"]) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert [r["package"] for r in a["upgrades"]["rows"]] == ["fine"]
    with (out / "findings.csv").open(encoding="utf-8", newline="") as fh:
        assert {r["package"] for r in csv.DictReader(fh)} == {"odd", "fine"}
    assert (out / "report.html").is_file() and (out / "summary.md").is_file()


@pytest.mark.parametrize("purl", ["pkg:npm?x/a@1", "pkg:npm/a?x@1", "pkg:npm/a"])
def test_a_vex_component_keeps_its_name_when_the_package_url_has_none(purl):
    """The same gap in the CycloneDX VEX export: 'pkg:npm/a' was written as a component with no name, version 'a'."""
    from oss_intake import decisions
    from oss_intake.models import Finding

    f = Finding("CVE-2099-4000", "odd", "1.0.0", purl=purl, decision_status="not_affected")
    (c,) = decisions.cyclonedx_vex([f], "0", "2099-01-01")["components"]
    assert (c["name"], c["version"]) == ("odd", "1.0.0")


@pytest.mark.skipif(not hasattr(__import__("os"), "getuid"), reason="POSIX permissions")
def test_a_relative_out_folder_is_checked_with_the_folders_above_it(tmp_path, monkeypatch):
    """Review (8 Nov): a relative --out was checked as given, so only '.' and not the shared folder above it."""
    shared = tmp_path / "shared"
    (shared / "proj").mkdir(parents=True)
    shared.chmod(0o777)
    (shared / "proj").chmod(0o755)
    monkeypatch.chdir(shared / "proj")
    tj = _kernel_header_trivy(tmp_path)
    cli.main(["--image", "owner/app:1.0", "--out", "o", "--from-trivy-json", str(tj), "--scanners", "trivy",
              "--offline", "--quiet"])
    a = json.loads((shared / "proj" / "o" / "assessment.json").read_text(encoding="utf-8"))
    hits = [w for w in a["warnings"] if w.startswith("The output folder is not private")]
    assert hits and "shared can be written by other users" in hits[0] and str(tmp_path) not in hits[0]


def test_include_kernel_headers_says_when_it_has_no_effect(tmp_path, capsys):
    folder = tmp_path / "rootfs"
    folder.mkdir()
    cli.main(["--path", str(folder), "--out", str(tmp_path / "o"), "--from-trivy-json",
              str(_kernel_header_trivy(tmp_path)), "--scanners", "trivy", "--offline", "--include-kernel-headers"])
    assert "--include-kernel-headers has no effect" in capsys.readouterr().err


def test_a_folder_is_scanned_in_both_trivy_modes_and_merged(tmp_path, monkeypatch):
    """Backlog (done 8 Nov): a source checkout could not be passed as a folder, as Trivy's rootfs mode skips
    lockfiles. A folder is now scanned in rootfs mode (JARs, binaries) and fs mode (lockfiles) and the results are
    put together; a package both modes found is one finding."""
    folder = tmp_path / "repo"
    folder.mkdir()
    fake = tmp_path / "trivy"
    fake.write_bytes(b"stand-in trivy binary")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    def vuln(cve, pkg, ver, purl):
        return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": ver, "Severity": "HIGH",
                "PkgIdentifier": {"PURL": purl}}

    shared = vuln("CVE-2099-5002", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")
    reports = {
        "rootfs": {"SchemaVersion": 2, "ArtifactName": "repo", "Results": [
            {"Target": "lib/app.jar", "Class": "lang-pkgs", "Type": "jar", "Vulnerabilities": [
                vuln("CVE-2099-5001", "org.example:lib", "1.0", "pkg:maven/org.example/lib@1.0")]},
            {"Target": "node_modules/lodash/package.json", "Class": "lang-pkgs", "Type": "node-pkg",
             "Vulnerabilities": [shared]}]},
        "fs": {"SchemaVersion": 2, "ArtifactName": "repo", "Results": [
            {"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [shared]}]},
    }
    modes = []

    def run(cmd, timeout):
        if "--version" in cmd:
            return json.dumps({"Version": "0.76.1"}).encode()
        modes.append(cmd[1])
        return json.dumps(reports[cmd[1]]).encode()

    monkeypatch.setattr(cli.trivy_mod, "run", run)
    out = tmp_path / "o"
    assert cli.main(["--path", str(folder), "--out", str(out), "--offline", "--scanners", "trivy",
                     "--trivy-path", str(fake), "--formats", "json"]) == 0
    assert sorted(modes) == ["fs", "rootfs"]
    rows = list(csv.DictReader((out / "findings.csv").open(encoding="utf-8", newline="")))
    assert sorted(r["id"] for r in rows) == ["CVE-2099-5001", "CVE-2099-5002"]
    raw = json.loads((out / "raw" / "trivy.json").read_text(encoding="utf-8"))
    assert [r["Target"] for r in raw["Results"]] == ["lib/app.jar", "node_modules/lodash/package.json",
                                                     "package-lock.json"]


def test_an_old_scorecard_result_is_shown_as_old_not_as_a_rating(tmp_path, fixtures):
    """Backlog (done 8 Nov): the Scorecard service rescans on its own schedule, rarely for GitLab projects (a live
    run gave a result from 2023). A result over a year before the assessment date is named with its age, warned
    about, and not coloured as a current rating."""
    out = tmp_path / "out"
    code = cli.main(["--image", "owner/app:1.0", "--repo", "example/webapp", "--out", str(out),
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json",
                     str(fixtures / "grype.json"), "--as-of", "2028-01-01"], http=FakeHttp())
    assert code == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["scorecard"]["stale_days"] == 439
    assert any("Scorecard result for example/webapp is from 2026-10-19, 439 days" in w for w in a["warnings"])
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "439 days old" in html and '<div class="tile n"><div class="k">OpenSSF Scorecard' in html
    assert "439 days old: not current" in (out / "summary.md").read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes; Windows ignores them")
def test_reports_are_readable_by_their_owner_only(tmp_path, fixtures, monkeypatch):
    """CodeQL py/overly-permissive-file (Ned, 8 Nov): reports were created 0o644, so other users on the machine
    could read the hosts, packages and findings in them. Every report and raw file is now 0o600, whatever the
    umask allows."""
    import os

    old = os.umask(0)  # the most permissive umask: only the mode oss-intake asks for decides
    try:
        out = tmp_path / "out"
        code = cli.main(["--image", "owner/app:1.0", "--out", str(out), "--from-trivy-json",
                         str(fixtures / "trivy.json"), "--from-grype-json", str(fixtures / "grype.json"),
                         "--offline", "--as-of", "2026-11-08", "--formats", "csv,md,json,html,sarif"])
    finally:
        os.umask(old)
    assert code == cli.EXIT_OK
    files = [p for p in out.rglob("*") if p.is_file()]
    assert {p.name for p in files} >= {"findings.csv", "summary.md", "assessment.json", "report.html",
                                        "findings.sarif", ".oss-intake-files.json"}
    assert {p.relative_to(out).as_posix(): oct(p.stat().st_mode & 0o777) for p in files} == {
        p.relative_to(out).as_posix(): "0o600" for p in files}


def _scorecard_run(tmp_path, fixtures, http, as_of):
    out = tmp_path / "out"
    code = cli.main(["--image", "owner/app:1.0", "--repo", "example/webapp", "--out", str(out),
                     "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json",
                     str(fixtures / "grype.json"), "--as-of", as_of], http=http)
    assert code == cli.EXIT_OK
    return out, json.loads((out / "assessment.json").read_text(encoding="utf-8"))


def test_an_undated_scorecard_result_is_not_taken_as_current(tmp_path, fixtures):
    """Pre-release review (0.19.0): a result with no readable date was shown as a current rating, failing open."""
    class Undated(FakeHttp):
        def get_json(self, url, params=None):
            status, data = super().get_json(url, params)
            if url.startswith("https://api.securityscorecards.dev/") and isinstance(data, dict):
                data = {k: v for k, v in data.items() if k != "date"}
            return status, data

    out, a = _scorecard_run(tmp_path, fixtures, Undated(), "2026-11-08")
    assert a["scorecard"]["date_unknown"] is True
    assert any("has no readable date" in w for w in a["warnings"])
    assert '<div class="tile n"><div class="k">OpenSSF Scorecard' in (out / "report.html").read_text(encoding="utf-8")
    assert "no date: not current" in (out / "summary.md").read_text(encoding="utf-8")


def test_an_old_or_undated_scorecard_score_does_not_drive_the_likelihood():
    """Pre-release review (0.19.0): the report called an old score not current, and the likelihood still used it."""
    from oss_intake import likelihood

    def score(sc):
        return likelihood.metrics({}, {}, {"status": "ok", "score": 3.0, **sc})["scorecard_score"]

    assert score({}) == 3.0
    assert score({"stale_days": 400}) is None and score({"date_unknown": True}) is None


def test_grype_bundle_is_the_way_and_a_certificate_is_noted_as_deprecated(tmp_path, monkeypatch):
    """Backlog (done 9 Nov): Grype signs its checksums file with a Sigstore bundle from 0.120.0 (grype#3759), so
    --grype-cosign-bundle verifies it as for Trivy. A certificate and signature, cosign's deprecated flags, still
    verify an older release, with a note saying to move to a bundle."""
    from oss_intake import integrity, scanners

    exe, archive, sums, pem, sig = _grype_release(tmp_path)
    bundle = tmp_path / "grype_checksums.txt.sigstore.json"
    bundle.write_text("{}", encoding="utf-8")
    ran: list[list[str]] = []

    def cosign(cmd, timeout, **kw):
        ran.append(cmd)
        return __import__("subprocess").CompletedProcess(cmd, 0, b"", b"Verified OK")

    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    monkeypatch.setattr(scanners, "capped_run", cosign)
    done = integrity.verify_before_run("grype", str(exe), None, str(bundle), None, str(archive), str(sums))
    assert done["signed"] == sums.name and "deprecated" not in done
    assert ran[0][ran[0].index("--bundle") + 1] == str(bundle) and ran[0][-1] == str(sums)
    old = integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), str(sums), str(pem), str(sig))
    assert "cosign has deprecated" in old["deprecated"] and "--grype-cosign-bundle" in old["deprecated"]
    unsigned = integrity.verify_before_run("grype", str(exe), None, None, None, str(archive), str(sums))
    assert "add --grype-cosign-bundle (Grype 0.120.0 and later" in unsigned["note"]


# --- The signed known-bad list (9 Nov) --------------------------------------------------------------------------

def _published_list(http, extra_tool_entry=None, bundle=b"{}"):
    from datetime import date, timedelta

    from oss_intake import integrity

    data = integrity._bundled_known_bad()
    if extra_tool_entry:
        data["tools"]["grype"].append(extra_tool_entry)
        # Changed with Ned's OK (23 Nov): one day newer than the bundled list, not a fixed date, so the bundled
        # list's date can move when entries are added (it was "2026-11-09", older once the list said 2026-11-23).
        data["updated"] = (date.fromisoformat(data["updated"]) + timedelta(days=1)).isoformat()
    http.files[integrity.KNOWN_BAD_URL] = json.dumps(data).encode()
    http.files[integrity.KNOWN_BAD_URL + ".sigstore.json"] = bundle
    return data


@pytest.fixture
def fresh_known_bad(monkeypatch):
    from oss_intake import integrity

    monkeypatch.setattr(integrity, "_published", None)
    monkeypatch.setattr(integrity, "known_bad_status", {"source": "bundled", "detail": ""})
    return integrity


def test_the_published_known_bad_list_is_used_when_cosign_verifies_it(tmp_path, monkeypatch, fresh_known_bad):
    """Backlog (done 9 Nov): a compromise found after a release reaches users through the list published on the
    site, signed by OSS-Intake's own workflow; it adds to the bundled list, never replaces it."""
    from oss_intake import scanners

    integrity = fresh_known_bad
    http = FakeHttp()
    entry = {"versions": ["9.9.9"], "reference": "GHSA-test", "note": "found after the release"}
    published = _published_list(http, entry)
    ran: list[list[str]] = []

    def cosign(cmd, timeout, **kw):
        ran.append(cmd)
        return __import__("subprocess").CompletedProcess(cmd, 0, b"", b"Verified OK")

    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    monkeypatch.setattr(scanners, "capped_run", cosign)
    status = integrity.refresh_known_bad(http)
    assert status["source"] == "published" and status["updated"] == published["updated"]
    assert ran[0][ran[0].index("--certificate-identity-regexp") + 1] == integrity.KNOWN_BAD_IDENTITY
    assert integrity.known_bad_entry("grype", "v9.9.9")["reference"] == "GHSA-test"
    assert integrity.known_bad_entry("trivy", "0.69.4")  # the bundled entries stay
    integrity.bundled_known_bad_only("--offline")
    assert integrity.known_bad_entry("grype", "9.9.9") is None


@pytest.mark.parametrize("case", ["no_cosign", "bad_signature", "not_found", "bad_shape"])
def test_the_published_list_is_not_used_unless_it_is_verified(tmp_path, monkeypatch, fresh_known_bad, case):
    """Without cosign, when the list cannot be fetched, fails its signature or is not in the expected form, the
    bundled list is used; a failed signature is flagged (failed), as it is reported as a warning."""
    from oss_intake import scanners

    integrity = fresh_known_bad
    http = FakeHttp()
    if case != "not_found":
        _published_list(http, {"versions": ["9.9.9"], "reference": "x", "note": "x"})
    if case == "bad_shape":
        http.files[integrity.KNOWN_BAD_URL] = b'{"schema": 2}'
    monkeypatch.setattr(integrity.shutil, "which", lambda name: None if case == "no_cosign" else "/usr/bin/cosign")
    code = 1 if case == "bad_signature" else 0
    monkeypatch.setattr(scanners, "capped_run", lambda cmd, timeout, **kw: __import__("subprocess").CompletedProcess(
        cmd, code, b"", b"error: none of the expected identities matched"))
    status = integrity.refresh_known_bad(http)
    assert status["source"] == "bundled" and bool(status.get("failed")) is (case == "bad_signature")
    assert integrity.known_bad_entry("grype", "9.9.9") is None


def test_a_published_list_that_fails_its_signature_is_warned_about(tmp_path, fixtures, monkeypatch,
                                                                   fresh_known_bad):
    from oss_intake import scanners

    integrity = fresh_known_bad
    http = FakeHttp()
    _published_list(http)
    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    monkeypatch.setattr(scanners, "capped_run", lambda cmd, timeout, **kw: __import__("subprocess").CompletedProcess(
        cmd, 1, b"", b"error: signature mismatch"))
    out = tmp_path / "out"
    code = cli.main(["--image", "owner/app:1.0", "--out", str(out), "--from-trivy-json", str(fixtures / "trivy.json"),
                     "--from-grype-json", str(fixtures / "grype.json"), "--as-of", "2026-11-08"], http=http)
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert code == cli.EXIT_OK and a["known_bad_list"]["failed"]
    assert any("published known-bad scanner list was not used" in w for w in a["warnings"])


def test_the_known_bad_identity_is_exactly_oss_intake_s_own_workflows():
    """Review (9 Nov): the identity regexp did not compile, so every check failed. It must match the workflows
    that sign the list, on the refs they run on, and nothing else."""
    import re

    from oss_intake import integrity

    base = "https://github.com/ntavakol/OSS-Intake/.github/workflows/"
    for ok in ("known-bad.yml@refs/heads/main", "pages.yml@refs/heads/main", "pages.yml@refs/tags/v1.2.3"):
        assert re.match(integrity.KNOWN_BAD_IDENTITY, base + ok), ok
    for bad in ("known-bad.yml@refs/heads/dev", "known-bad.yml@refs/pull/7/merge", "pages.yml@refs/tags/v1.2.3-rc1",
                "release.yml@refs/heads/main", "known-bad.yml@refs/tags/v1.2.3"):
        assert not re.match(integrity.KNOWN_BAD_IDENTITY, base + bad), bad
    assert not re.match(integrity.KNOWN_BAD_IDENTITY,
                        "https://github.com/someone/OSS-Intake/.github/workflows/known-bad.yml@refs/heads/main")


@pytest.mark.parametrize("bad", [
    {"tools": {"trivy": [{"versions": None, "reference": "x", "note": "x"}]}},
    {"tools": {"trivy": [{"versions": "0.70.1", "reference": "x", "note": "x"}]}},
    {"actions": [{"action": "a/b", "reference": "x", "note": "x"}]},
    {"actions": [{"action": "a/b", "below": 1, "reference": "x", "note": "x"}]},
])
def test_a_signed_list_with_a_malformed_entry_is_not_used(bad, fresh_known_bad):
    """Review (9 Nov): entries were checked only for being objects, so one typo on main crashed every run."""
    integrity = fresh_known_bad
    data = integrity._bundled_known_bad()
    assert integrity._valid_known_bad(data)  # the shipped list is in the form the published one must have
    assert not integrity._valid_known_bad({**data, **bad})


def test_an_older_published_list_or_a_cosign_that_cannot_check_is_not_a_failure(monkeypatch, fresh_known_bad):
    """Review (9 Nov): a list older than the shipped one is not used; a cosign that cannot check (too old, no
    route to Sigstore's trust root) is "could not be checked", not a failed signature."""
    from oss_intake import scanners

    integrity = fresh_known_bad
    http = FakeHttp()
    data = _published_list(http)
    data["updated"] = "2000-01-01"
    http.files[integrity.KNOWN_BAD_URL] = json.dumps(data).encode()
    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    ok = __import__("subprocess").CompletedProcess([], 0, b"", b"Verified OK")
    monkeypatch.setattr(scanners, "capped_run", lambda cmd, timeout, **kw: ok)
    status = integrity.refresh_known_bad(http)
    assert status["source"] == "bundled" and "older" in status["detail"] and not status.get("failed")
    _published_list(http)
    tuf = __import__("subprocess").CompletedProcess([], 1, b"", b"Error: getting trusted root: dial tcp: timeout")
    monkeypatch.setattr(scanners, "capped_run", lambda cmd, timeout, **kw: tuf)
    status = integrity.refresh_known_bad(http)
    assert status["source"] == "bundled" and not status.get("failed") and "could not be checked" in status["detail"]


def test_the_deprecation_note_for_trivy_does_not_give_grype_s_history(tmp_path, monkeypatch):
    """Review (9 Nov): the note told a Trivy user that "trivy 0.120.0 and later" publish a bundle."""
    from oss_intake import integrity, scanners

    exe, archive, sums, pem, sig = _grype_release(tmp_path)
    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    monkeypatch.setattr(scanners, "capped_run", lambda cmd, timeout, **kw: __import__("subprocess").CompletedProcess(
        cmd, 0, b"", b"Verified OK"))
    monkeypatch.setattr(integrity, "archive_member_sha256", lambda a, names: ("trivy", integrity.sha256_file(exe)))
    done = integrity.verify_before_run("trivy", str(exe), None, None, None, str(archive), str(sums), str(pem),
                                       str(sig))
    assert "0.120.0" not in done["deprecated"] and "--trivy-cosign-bundle" in done["deprecated"]


def test_doctor_uses_the_published_known_bad_list_unless_offline(monkeypatch, capsys, fresh_known_bad):
    """Pre-release review (0.20.0): doctor checked only the shipped list, so a scanner listed after the release
    passed there while a scan refused it."""
    integrity = fresh_known_bad
    seen = []
    monkeypatch.setattr(integrity, "refresh_known_bad",
                        lambda http: seen.append(http) or {"source": "published", "detail": "test"})
    monkeypatch.setattr(cli.scanning, "find_executable", lambda tool, given: (_ for _ in ()).throw(
        cli.ScannerError(f"{tool} not found")))
    cli.main(["doctor"], http=FakeHttp())
    assert seen and json.loads(capsys.readouterr().out)["known_bad_list"]["source"] == "published"
    seen.clear()
    cli.main(["doctor", "--offline"], http=FakeHttp())
    assert not seen and json.loads(capsys.readouterr().out)["known_bad_list"]["source"] == "bundled"


def test_a_client_that_cannot_download_leaves_the_shipped_list(monkeypatch, fresh_known_bad):
    """Pre-release review (0.20.0): an HTTP client without downloads stopped the run (seen in a test client)."""
    from oss_intake.http import Http

    integrity = fresh_known_bad
    monkeypatch.setattr(integrity.shutil, "which", lambda name: "/usr/bin/cosign")
    assert integrity.refresh_known_bad(Http())["source"] == "bundled"


# ------------------------------------------------------------------------------- 13 Dec: EOL OS, Bioconductor

def test_an_end_of_life_base_os_leads_the_report(tmp_path, fixtures):
    """Trivy marks an OS release its data no longer supports with Metadata.OS.EOSL (pkg/fanal/types/artifact.go);
    oss-intake said nothing about it, so an image on a dead release read like any other."""
    report = json.loads((fixtures / "trivy.json").read_text(encoding="utf-8"))
    report["Metadata"]["OS"] = {"Family": "ubuntu", "Name": "18.04", "EOSL": True}
    saved = tmp_path / "trivy-eol.json"
    saved.write_text(json.dumps(report), encoding="utf-8")
    out = tmp_path / "o"
    argv = ["--image", "example/webapp:2.0.0", "--from-trivy-json", str(saved), "--from-grype-json",
            str(fixtures / "grype.json"), "--out", str(out), "--as-of", "2026-12-13"]
    assert cli.main(argv, http=FakeHttp()) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    eol = [w for w in a["warnings"] if w.startswith("BASE OS IS END OF LIFE")]
    assert eol == ["BASE OS IS END OF LIFE: ubuntu 18.04 no longer gets security fixes from its vendor (Trivy's "
                   "data), so its vulnerabilities stay open whatever the image's age. Move the image to a supported "
                   "release"]
    assert a["scan_info"]["os_eosl"] is True
    assert "BASE OS IS END OF LIFE" in (out / "summary.md").read_text(encoding="utf-8")


def test_a_supported_base_os_says_nothing(tmp_path, fixtures):
    out = tmp_path / "o"
    run(tmp_path, fixtures, FakeHttp(), "--out", str(out))
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert not any("END OF LIFE" in w for w in a["warnings"]) and a["scan_info"]["os_eosl"] is False


def test_bioconductor_packages_say_osv_publishes_no_advisories_for_them(tmp_path):
    """OSV lists a Bioconductor ecosystem but publishes no advisories for it yet (Dependency-Track #7345; the R
    Consortium feed covers "CRAN today, and Bioconductor once OSV publishes it"), so they stay not checked, with
    that reason rather than one that reads as if only CRAN were in scope."""
    lock = tmp_path / "renv.lock"
    pkgs = {"jsonlite": {"Package": "jsonlite", "Version": "1.8.0", "Source": "Repository", "Repository": "CRAN"},
            "Biobase": {"Package": "Biobase", "Version": "2.62.0", "Source": "Bioconductor",
                        "Repository": "Bioconductor 3.18"},
            "mine": {"Package": "mine", "Version": "0.1.0", "Source": "GitHub"}}
    lock.write_text(json.dumps({"R": {"Version": "4.5.1"}, "Bioconductor": {"Version": "3.18"}, "Packages": pkgs}),
                    encoding="utf-8")
    out = tmp_path / "o"
    assert cli.main(["--path", str(lock), "--out", str(out), "--as-of", "2026-12-13"], http=FakeHttp()) == cli.EXIT_OK
    w = json.loads((out / "assessment.json").read_text(encoding="utf-8"))["warnings"]
    assert "1 Bioconductor package(s) were not checked: OSV publishes no Bioconductor advisories yet: Biobase" in w
    assert any(x.startswith("1 renv package(s) from other sources were not checked") and "mine (GitHub)" in x
               for x in w)

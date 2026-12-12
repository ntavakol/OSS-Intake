"""examples/osquery/osquery_sbom.py: osquery results to CycloneDX, read back by oss-intake's SBOM reader."""

import importlib.util
import json
from pathlib import Path

import pytest

from oss_intake import sbom
from oss_intake.inputs import InputError

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "osquery"
_spec = importlib.util.spec_from_file_location("osquery_sbom", ROOT / "examples" / "osquery" / "osquery_sbom.py")
col = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(col)


def _run(tmp_path, *args):
    out = tmp_path / "sboms"
    assert col.main([*args, "--out", str(out)]) == 0
    return out


def test_macos_sample_as_received(tmp_path):
    """Ned's Mac (osquery 5.24.0, macOS 26.5.1): only the Python rows can be checked; Homebrew and the OS are
    listed with the reason, never dropped."""
    out = _run(tmp_path, "--json", str(FIX / "macos-sample.json"), "--host", "mac-test")
    entries, os_queries, info = sbom.read(out)
    assert sorted(e["purl"] for e in entries) == [
        "pkg:pypi/altgraph@0.17.2", "pkg:pypi/future@0.18.2", "pkg:pypi/macholib@1.15.2", "pkg:pypi/pip@21.2.4",
        "pkg:pypi/pip@26.2.2", "pkg:pypi/setuptools@58.0.4", "pkg:pypi/six@1.15.0", "pkg:pypi/wheel@0.37.0"]
    assert os_queries == {}
    reasons = [n["reason"] for n in info["not_checked"]]
    assert len(reasons) == 16
    assert sum("Homebrew" in r for r in reasons) == 15 and sum("operating system" in r for r in reasons) == 1
    assert {e["labels"]["system"] for e in entries} == {"mac-test"}


def test_ubuntu_sample_source_packages_and_epochs(tmp_path):
    out = _run(tmp_path, "--json", str(FIX / "ubuntu-sample.json"))
    doc = json.loads((out / "ubuntu-sample.cdx.json").read_text(encoding="utf-8"))
    purls = {c["name"]: c.get("purl") for c in doc["components"]}
    # 'util-linux (2.39.3-9ubuntu6.6)': source name and source version; the binary's epoch kept as a qualifier
    assert purls["bsdutils"] == ("pkg:deb/ubuntu/bsdutils@2.39.3-9ubuntu6.6?arch=amd64&epoch=1&distro=ubuntu-24.04"
                                 "&upstream=util-linux%402.39.3-9ubuntu6.6")
    entries, os_queries, info = sbom.read(out)
    q = os_queries["pkg:deb/ubuntu/bsdutils@2.39.3-9ubuntu6.6?distro=ubuntu-24.04"]
    assert (q["ecosystem"], q["name"], q["version"]) == ("Ubuntu:24.04:LTS", "util-linux", "2.39.3-9ubuntu6.6")
    q = os_queries["pkg:deb/ubuntu/automake@1.16.5-1.3ubuntu1?distro=ubuntu-24.04"]
    assert (q["name"], q["version"]) == ("automake-1.16", "1:1.16.5-1.3ubuntu1")
    # Python packages the distro installed are left to the deb packages; home folders are shortened
    locations = {e["labels"].get("location") for e in entries if e["purl"].startswith("pkg:pypi/")}
    assert not any(str(x).startswith("/usr/lib/python3/") for x in locations)
    assert all(not str(x).startswith(("/root", "/home/")) for x in locations)
    assert any("~/.local/lib/python3.13" in str(x).split("; ") for x in locations)


def test_fleet_snapshot_log_one_sbom_per_host_latest_snapshot(tmp_path):
    out = _run(tmp_path, "--results", str(FIX / "fleet-results.log"))
    assert sorted(p.name for p in out.iterdir()) == ["web-01.cdx.json", "web-02.cdx.json"]
    entries, _, _ = sbom.read(out)
    assert not any("django" in e["purl"] for e in entries)  # the older web-01 snapshot is superseded
    # both hosts ran the same snapshot: one package entry each, naming both hosts
    assert {e["labels"]["system"] for e in entries} == {"web-01; web-02"}


def test_differential_results_refused(tmp_path):
    log = tmp_path / "diff.log"
    log.write_text(json.dumps({"name": "pack/x/deb_packages", "hostIdentifier": "h", "action": "added",
                               "columns": {"name": "curl", "version": "1"}}) + "\n", encoding="utf-8")
    assert col.main(["--results", str(log), "--out", str(tmp_path / "o")]) == 2


@pytest.mark.parametrize("name, table", [
    ("deb_packages", "deb_packages"), ("pack/oss-intake/oss_intake_python_packages", "python_packages"),
    ("pack/Global/python_packages_app", "python_packages"), ("python", "python_packages"),
    ("pack/x/uptime", None), ("pack/x/python_packages2", None)])
def test_table_of(name, table):
    assert col.table_of(name) == table


def test_derivative_distro_not_guessed(tmp_path):
    raw = {"os_version": [{"name": "Linux Mint", "platform": "linuxmint", "major": "22", "minor": "1"}],
           "deb_packages": [{"name": "curl", "version": "8.5.0-2ubuntu10.6", "source": "", "arch": "amd64",
                             "status": "install ok installed"}]}
    f = tmp_path / "mint.json"
    f.write_text(json.dumps(raw), encoding="utf-8")
    out = _run(tmp_path, "--json", str(f), "--host", "mint")
    entries, _, info = sbom.read(out)
    assert entries == [] and any("derivative" in n["reason"] for n in info["not_checked"])


def test_dir_quoting_and_validation(tmp_path):
    assert col._sql_string("/x/it's") == "'/x/it''s'"
    assert col.main(["--dir", str(tmp_path / "missing"), "--out", str(tmp_path / "o")]) == 2


def test_sbom_label_property_must_not_shadow_columns(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"name": "x", "version": "1", "purl": "pkg:pypi/x@1",
         "properties": [{"name": "oss-intake:label:findings", "value": "low"}]}]}
    f = tmp_path / "s.cdx.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(InputError, match="not a usable label"):
        sbom.read(f)


# --- review fixes (29 Oct) -----------------------------------------------------------------------------------

def test_real_osqueryd_log_default_pack_delimiter(tmp_path):
    """Written by osqueryd 5.24.0 with oss-intake-pack.conf loaded as pack 'oss-intake' and the default
    --pack_delimiter '_': names are pack_oss-intake_oss_intake_deb_packages."""
    out = _run(tmp_path, "--results", str(FIX / "osqueryd.snapshots.log"))
    entries, os_queries, _ = sbom.read(out)
    assert {p.name for p in out.iterdir()} == {"srv-01.cdx.json"}
    assert sum(e["purl"].startswith("pkg:deb/") for e in entries) == 15 and os_queries
    assert any(e["purl"].startswith("pkg:npm/") for e in entries)


@pytest.mark.parametrize("name, table", [
    ("pack_oss-intake_oss_intake_deb_packages", "deb_packages"),
    ("pack_Global_python_packages_app", "python_packages"), ("pack_x_uptime", None)])
def test_table_of_underscore_delimiter(name, table):
    assert col.table_of(name) == table


def test_snapshot_event_format(tmp_path):
    """--logger_snapshot_event_type: one line per row, action 'snapshot', no 'snapshot' key."""
    rows = [{"name": "curl", "version": "8.5.0-2ubuntu10.6", "source": "", "arch": "amd64",
             "status": "install ok installed"}, {"name": "bash", "version": "5.2.21-2ubuntu4", "source": "",
                                                 "arch": "amd64", "status": "install ok installed"}]
    os_row = {"name": "Ubuntu", "major": "24", "minor": "4", "platform": "ubuntu"}
    lines = [{"name": "pack_p_os_version", "hostIdentifier": "h1", "unixTime": 10, "action": "snapshot",
              "columns": os_row}]
    lines += [{"name": "pack_p_deb_packages", "hostIdentifier": "h1", "unixTime": 5, "action": "snapshot",
               "columns": {"name": "old", "version": "1", "status": "install ok installed"}}]
    lines += [{"name": "pack_p_deb_packages", "hostIdentifier": "h1", "unixTime": 10, "action": "snapshot",
               "columns": r} for r in rows]
    log = tmp_path / "events.log"
    log.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    entries, _, _ = sbom.read(_run(tmp_path, "--results", str(log)))
    assert sorted(e["purl"].split("@")[0] for e in entries) == ["pkg:deb/ubuntu/bash", "pkg:deb/ubuntu/curl"]


def _host(tmp_path, raw, host="h"):
    f = tmp_path / f"{host}.json"
    f.write_text(json.dumps(raw), encoding="utf-8")
    out = tmp_path / f"out-{host}"
    assert col.main(["--json", str(f), "--host", host, "--out", str(out)]) == 0
    return sbom.read(out)


def test_distro_python_kept_where_os_packages_cannot_be_checked(tmp_path):
    py = [{"name": "requests", "version": "2.25.1", "directory": "/usr/lib/python3.9/site-packages/"}]
    rpm = [{"name": "python3-requests", "version": "2.25.1", "release": "6.el9", "arch": "noarch",
            "source": "python-requests-2.25.1-6.el9.src.rpm"}]
    rhel = {"os_version": [{"name": "Red Hat", "platform": "rhel", "major": "9", "minor": "4"}],
            "rpm_packages": rpm, "python_packages": py}
    entries, _, _ = _host(tmp_path, rhel, "rhel")
    assert "pkg:pypi/requests@2.25.1" in {e["purl"] for e in entries}
    rocky = dict(rhel, os_version=[{"name": "Rocky", "platform": "rocky", "major": "9", "minor": "4"}])
    entries, _, _ = _host(tmp_path, rocky, "rocky")
    assert "pkg:pypi/requests@2.25.1" not in {e["purl"] for e in entries}


def test_debian_testing_has_no_release(tmp_path):
    raw = {"os_version": [{"name": "Debian GNU/Linux", "platform": "debian", "major": "", "minor": ""}],
           "deb_packages": [{"name": "curl", "version": "8.11.1-1", "source": "", "arch": "amd64",
                             "status": "install ok installed"}]}
    entries, _, info = _host(tmp_path, raw, "sid")
    assert entries == [] and any("testing or unstable" in n["reason"] for n in info["not_checked"])


def test_half_configured_deb_kept_config_files_dropped(tmp_path):
    base = {"source": "", "arch": "amd64"}
    raw = {"os_version": [{"name": "Ubuntu", "platform": "ubuntu", "major": "24", "minor": "4"}],
           "deb_packages": [dict(base, name="libssl3t64", version="3.0.13-0ubuntu3.4",
                                 status="install ok half-configured"),
                            dict(base, name="gone", version="1.0-1", status="deinstall ok config-files")]}
    entries, _, _ = _host(tmp_path, raw, "half")
    assert [e["purl"].split("@")[0] for e in entries] == ["pkg:deb/ubuntu/libssl3t64"]


def test_host_file_names_never_collide(tmp_path):
    lines = [{"name": "python_packages", "hostIdentifier": h, "unixTime": 1,
              "snapshot": [{"name": f"pkg{i}", "version": "1.0", "directory": "/opt/x/"}]}
             for i, h in enumerate(["web 01", "web_01", "Web_01"])]
    log = tmp_path / "hosts.log"
    log.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    out = _run(tmp_path, "--results", str(log))
    assert len(list(out.iterdir())) == 3
    assert len({p.name.casefold() for p in out.iterdir()}) == 3


@pytest.mark.parametrize("path, masked", [
    ("/var/home/alex/app", "~/app"), ("/export/home/alex", "~"), ("c:\\users\\alex\\x", "~\\x"),
    ("C:/Users/alex/x", "~/x"), ("\\\\?\\C:\\Users\\alex\\x", "~\\x"), ("/root/.local", "~/.local"),
    ("/rootfs/x", "/rootfs/x"), ("/usr/lib/python3", "/usr/lib/python3")])
def test_mask_home(path, masked):
    assert col.mask_home(path) == masked


def test_dir_project_root_finds_its_venv(tmp_path):
    site = tmp_path / "app" / ".venv" / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    assert col._site_packages(tmp_path / "app") == str(site.resolve())


def _host_sbom(tmp_path, host, rows, extra=None):
    """One host's SBOM from a saved osquery result with these vscode_extensions rows."""
    saved = tmp_path / f"{host}.json"
    saved.write_text(json.dumps({"vscode_extensions": rows, **(extra or {})}), encoding="utf-8")
    out = tmp_path / "sboms"
    assert col.main(["--json", str(saved), "--host", host, "--out", str(out)]) == 0
    return out


def test_vscode_extensions_are_written_and_read_back(tmp_path):
    """Backlog (done 8 Nov): osquery's vscode_extensions rows become pkg:vscode-extension components, which
    oss-intake reads as extensions to check, not as packages for OSV and not as not checked."""
    out = _host_sbom(tmp_path, "dev-01", [{"name": "ms-python.python", "version": "2026.1.0"},
                                          {"name": "noid", "version": "1.0.0"}])
    doc = json.loads((out / "dev-01.cdx.json").read_text(encoding="utf-8"))
    assert [c["purl"] for c in doc["components"]] == ["pkg:vscode-extension/ms-python/python@2026.1.0"]
    entries, _, info = sbom.read(out)
    assert entries == [] and info["not_checked"] == []
    assert info["vscode_extensions"] == [{"id": "ms-python.python", "version": "2026.1.0", "systems": ["dev-01"]}]


def test_a_fleet_extension_removed_as_malware_fails_the_gate_and_names_the_systems(tmp_path, fixtures):
    """The removal list is checked for every machine's extensions; one removed as malware leads the report with
    the systems that have it and fails --fail-on malicious, as an extensions folder would."""
    from oss_intake import cli

    from .conftest import FakeHttp

    _host_sbom(tmp_path, "dev-01", [{"name": "badpub.evil-theme", "version": "0.0.1"},
                                    {"name": "example.ext", "version": "1.2.3"}],
               {"npm_packages": [{"name": "left-pad", "version": "1.3.0", "directory": "/usr/lib/node_modules"}]})
    out = _host_sbom(tmp_path, "dev-02", [{"name": "badpub.evil-theme", "version": "0.0.1"}])
    reports = tmp_path / "reports"
    code = cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-11-08", "--fail-on", "malicious"],
                    http=FakeHttp())
    assert code == cli.EXIT_THRESHOLD
    a = json.loads((reports / "assessment.json").read_text(encoding="utf-8"))
    assert a["warnings"][0].startswith("EXTENSION REMOVED FROM THE VS CODE MARKETPLACE AS MALWARE: badpub.evil-theme")
    assert "on 2 system(s): dev-01, dev-02" in a["warnings"][0]
    by = {e["id"]: e for e in a["extensions"]["extensions"]}
    assert by["badpub.evil-theme"]["malicious"] and not by["example.ext"]["removed"]
    assert by["example.ext"]["systems"] == ["dev-01"]
    md = (reports / "summary.md").read_text(encoding="utf-8")
    assert "VS Code extensions (2)" in md and "checked by ID and version" in md


def test_fleet_extensions_with_the_removal_list_unavailable_fail_the_gate(tmp_path):
    """Fail closed: the list could not be read, so --fail-on malicious cannot pass on these extensions."""
    from oss_intake import cli

    from .conftest import FakeHttp

    out = _host_sbom(tmp_path, "dev-01", [{"name": "example.ext", "version": "1.2.3"}])
    code = cli.main(["--path", str(out), "--out", str(tmp_path / "r"), "--fail-on", "malicious"],
                    http=FakeHttp(fail_hosts=("raw.githubusercontent.com",)))
    assert code == cli.EXIT_ERROR


def test_fleet_malware_extensions_reach_the_executive_summary(tmp_path):
    """Second review: the executive summary showed Act now 0 with an extension removed as malware on a machine."""
    from oss_intake import cli

    from .conftest import FakeHttp

    out = _host_sbom(tmp_path, "dev-01", [{"name": "badpub.evil-theme", "version": "0.0.1"}],
                     {"npm_packages": [{"name": "left-pad", "version": "1.3.0", "directory": "/usr/lib/node_modules"}]})
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-11-08"], http=FakeHttp())
    html = (reports / "executive-summary.html").read_text(encoding="utf-8")
    assert "VS Code extensions removed from the Marketplace" in html and "badpub.evil-theme" in html
    assert '<div class="k">Act now</div><div class="v">1</div>' in html
    assert "1 removed as malware" in html


def test_fleet_extensions_with_the_list_unavailable_say_so_in_the_executive_summary(tmp_path):
    from oss_intake import cli

    from .conftest import FakeHttp

    out = _host_sbom(tmp_path, "dev-01", [{"name": "example.ext", "version": "1.2.3"}],
                     {"npm_packages": [{"name": "left-pad", "version": "1.3.0", "directory": "/usr/lib/node_modules"}]})
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports)], http=FakeHttp(fail_hosts=("raw.githubusercontent.com",)))
    assert "NOT checked against the Marketplace removal list" in (
        reports / "executive-summary.html").read_text(encoding="utf-8")


def test_vscode_extension_purls_are_checked_after_decoding_and_merged_by_id(tmp_path):
    """Second review: decoded parts were not checked (a space, '..', a newline reached the reports and Open VSX
    URLs), and IDs differing only in case were two rows with their systems split."""
    bad = ["pkg:vscode-extension/%20/%20@%20", "pkg:vscode-extension/%2E%2E/%2E%2E@1",
           "pkg:vscode-extension/a/b@1%0Aevil", "pkg:vscode-extension/name@1", "pkg:vscode-extension/ns/name"]
    good = [("pkg:vscode-extension/MS-Python/Python@2026.1.0", "h1"), ("pkg:vscode-extension/ms-python/python@2026.1.0",
                                                                      "h2")]
    for i, (purl, host) in enumerate([*[(b, "h1") for b in bad], *good]):
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": host}},
               "components": [{"type": "application", "name": f"c{i}", "version": "1", "purl": purl}]}
        (tmp_path / f"{i}.cdx.json").write_text(json.dumps(doc), encoding="utf-8")
    entries, _, info = sbom.read(tmp_path)
    assert info["vscode_extensions"] == [{"id": "MS-Python.Python", "version": "2026.1.0", "systems": ["h1", "h2"]}]
    assert len(info["not_checked"]) == 5
    assert all("needs publisher/name@version" in n["reason"] for n in info["not_checked"])


# ------------------------------------------------------------------------------------------- browser extensions

CYBERHAVEN = "pajkjnmeojmbapicmbpliphjmcekeaac"  # on the bundled known-bad list at 24.10.4


def _browser_sbom(tmp_path, host, tables, platform="darwin"):
    """One host's SBOM from a saved osquery result holding these tables (and os_version for the platform)."""
    saved = tmp_path / f"{''.join(c if c.isalnum() or c in '-_' else '_' for c in host)}.json"  # Windows-safe
    os_rows = [{"name": "x", "version": "1", "platform": platform}] if platform else []
    saved.write_text(json.dumps({**tables, "os_version": os_rows}), encoding="utf-8")
    out = tmp_path / "sboms"
    assert col.main(["--json", str(saved), "--host", host, "--out", str(out)]) == 0
    return out


def _chrome_row(ident, version="1.0", browser="chrome", manifest=None, **kw):
    m = manifest if manifest is not None else {"manifest_version": "3", "name": "Example", "version": version}
    return {"browser_type": browser, "identifier": ident, "name": "Example", "version": version,
            "update_url": "https://clients2.google.com/service/update2/crx", "from_webstore": "", "state": "",
            "manifest_hash": "ab" * 32, "manifest_json": json.dumps(m) + "\n", **kw}


def test_real_osqueryi_chrome_rows_are_graded_from_the_manifest_osquery_read(tmp_path):
    """Ned's Mac, osqueryi 10 Dec (two public Chrome Web Store extensions; the manifests' key and most of Chrome
    Remote Desktop's externally_connectable sites trimmed). osquery writes every manifest value as text, so
    "all_frames": "true" must be read as true and "manifest_version": "3" as 3; its state and from_webstore
    are empty for current Chrome, so turned on is not recorded rather than guessed."""
    from oss_intake import browserext

    rows = json.loads((FIX / "chrome-extensions-osqueryi.json").read_text(encoding="utf-8"))
    out = _browser_sbom(tmp_path, "mac-test", {"chrome_extensions": rows})
    entries, _, info = sbom.read(out)
    assert entries == [] and [n["component"] for n in info["not_checked"]] == ["x 1"]  # the OS row
    listed = info["browser_extensions"]
    assert [(x["browser"], x["id"], x["version"]) for x in listed] == [
        ("chrome", "fcoeoabgfenejglbffodgkkbkcdhcgfn", "1.0.111"),
        ("chrome", "inomeogfingihgjfjlpeplalcfajhgai", "2.1")]
    assert all(x["on"] == [] and x["off"] == [] and x["systems"] == ["mac-test"] for x in listed)
    got = {e["name"]: e for e in browserext.assess_listed(listed)["extensions"]}
    claude = got["Claude"]
    assert claude["manifest"] == "graded" and claude["manifest_version"] == 3
    assert claude["tier"] == "high" and claude["update_source"] == "Chrome Web Store"
    perms = {p["name"] for p in claude["permissions"] if p["tier"] == "high"}
    assert {"debugger", "nativeMessaging", "<all_urls>"} <= perms
    assert "cs-all-frames" in {s["id"] for s in claude["signals"]}  # from "all_frames": "true"
    crd = got["Chrome Remote Desktop"]
    assert crd["manifest"] == "graded" and "nativeMessaging" in {p["name"] for p in crd["permissions"]}
    assert not crd["known_bad"]


@pytest.mark.parametrize("text, check", [
    ('{"manifest_version": "3", "name": "n", "version": "1"}', lambda d: d["manifest_version"] == 3),
    ('{"manifest_version": "2", "name": "n", "version": "1", "content_scripts": [{"all_frames": "true", '
     '"matches": ["<all_urls>"]}]}', lambda d: d["content_scripts"][0]["all_frames"] is True),
    ('{"manifest_version": "3", "name": "true", "version": "1"}', lambda d: d["name"] == "true"),
    ('{"manifest_version": "3", "name": "n", "version": "1", "permissions": "", "action": ""}',
     lambda d: d["permissions"] == ""),
])
def test_osquerys_manifest_text_is_read_back_as_a_manifest(text, check):
    from oss_intake import browserext

    data, _ = browserext.from_osquery(text)
    assert check(data)


@pytest.mark.parametrize("text", ["", "not json", "[]", '{"manifest_version": "3", "version": "1"}',
                                  '{"manifest_version": "three", "name": "n", "version": "1"}',
                                  '{"manifest_version": "99999", "name": "n", "version": "1"}'])
def test_osquery_text_that_is_not_a_manifest_is_refused(text):
    from oss_intake import browserext

    assert browserext.from_osquery(text) is None


def test_other_chromium_browsers_are_listed_as_not_checked(tmp_path):
    out = _browser_sbom(tmp_path, "dev-01", {"chrome_extensions": [_chrome_row("a" * 32, browser="opera"),
                                                                    _chrome_row("b" * 32, browser="edge")]})
    _, _, info = sbom.read(out)
    assert [x["browser"] for x in info["browser_extensions"]] == ["edge"]
    assert [n["reason"] for n in info["not_checked"] if "of opera:" in n["reason"]] == [
        "an extension of opera: oss-intake checks Chrome, Edge and Brave extensions"]


def test_a_known_bad_extension_on_two_machines_fails_the_gate_and_names_both(tmp_path):
    from oss_intake import cli

    from .conftest import FakeHttp

    _browser_sbom(tmp_path, "dev-01", {"chrome_extensions": [_chrome_row(CYBERHAVEN, "24.10.4"),
                                                              _chrome_row("b" * 32, state="1")]})
    out = _browser_sbom(tmp_path, "dev-02", {"chrome_extensions": [_chrome_row(CYBERHAVEN, "24.10.4")]},
                        platform="ubuntu")
    reports = tmp_path / "reports"
    code = cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-10", "--fail-on", "malicious"],
                    http=FakeHttp())
    assert code == cli.EXIT_THRESHOLD
    a = json.loads((reports / "assessment.json").read_text(encoding="utf-8"))
    assert a["warnings"][0].startswith(f"BROWSER EXTENSION ON THE KNOWN-BAD LIST: Example ({CYBERHAVEN}) 24.10.4 on "
                                       "2 system(s): dev-01, dev-02")
    by = {e["id"]: e for e in a["browser_extensions"]["extensions"]}
    assert by["b" * 32]["on"] == ["dev-01"] and by["b" * 32]["systems"] == ["dev-01"]
    md = (reports / "summary.md").read_text(encoding="utf-8")
    assert "Browser extensions (2)" in md and "| Machines |" in md and "2: dev-01, dev-02" in md
    html = (reports / "executive-summary.html").read_text(encoding="utf-8")
    assert "Browser extensions on the known-bad list" in html and CYBERHAVEN in html
    assert '<div class="k">Act now</div><div class="v">1</div>' in html


def test_firefox_and_safari_rows_are_checked_by_id_and_non_extensions_counted(tmp_path, monkeypatch):
    """osquery gives no manifest for Firefox or Safari: ID and version only. Themes, dictionaries and Firefox's
    own add-ons are counted, not listed, but still looked up in the known-bad list."""
    from oss_intake import browserext, integrity

    listed_bad = integrity.load_known_bad()
    listed_bad["firefox_extensions"] = [{"id": "theme@example.org", "name": "x", "versions": ["*"],
                                         "reference": "https://example.org/advisory", "note": "test entry"}]
    monkeypatch.setattr(integrity, "load_known_bad", lambda: listed_bad)
    ff = [{"identifier": "notes@example.org", "name": "Notes", "version": "1.0", "type": "extension", "active": "1",
           "disabled": "0", "location": "app-profile", "source_url": "https://addons.mozilla.org/firefox/x.xpi"},
          {"identifier": "dict@example.org", "name": "Dict", "version": "1", "type": "dictionary", "active": "1",
           "disabled": "0", "location": "app-profile", "source_url": ""},
          {"identifier": "formautofill@mozilla.org", "name": "Form", "version": "1", "type": "extension",
           "active": "1", "disabled": "0", "location": "app-builtin", "source_url": ""},
          {"identifier": "theme@example.org", "name": "Theme", "version": "2", "type": "theme", "active": "0",
           "disabled": "1", "location": "app-profile", "source_url": ""}]
    sf = [{"identifier": "com.example.app.extension", "name": "Web", "version": "1.2"}]
    out = _browser_sbom(tmp_path, "mac-01", {"firefox_addons": ff, "safari_extensions": sf})
    _, _, info = sbom.read(out)
    got = {e["id"]: e for e in browserext.assess_listed(info["browser_extensions"])["extensions"]}
    assert got["notes@example.org"]["update_source"] == "addons.mozilla.org"
    assert got["notes@example.org"]["on"] == ["mac-01"] and not got["notes@example.org"]["counted_only"]
    assert got["dict@example.org"]["counted_only"] and got["formautofill@mozilla.org"]["counted_only"]
    assert got["theme@example.org"]["known_bad"] and not got["theme@example.org"]["counted_only"]
    assert got["theme@example.org"]["off"] == ["mac-01"]
    assert got["com.example.app.extension"]["browser"] == "safari"
    assert got["com.example.app.extension"]["manifest"] == "not given"


def test_a_mac_listing_no_browser_extensions_is_named_not_counted_as_clean(tmp_path):
    """osquery returns no rows, not an error, for a profile it may not read (no Full Disk Access): a Mac with none
    is named, a Linux machine with none is not."""
    from oss_intake import cli

    from .conftest import FakeHttp

    _browser_sbom(tmp_path, "mac-01", {"chrome_extensions": [_chrome_row("b" * 32)]})
    _browser_sbom(tmp_path, "mac-02", {"npm_packages": [{"name": "left-pad", "version": "1.3.0",
                                                         "directory": "/usr/lib/node_modules"}]})
    out = _browser_sbom(tmp_path, "linux-01", {"npm_packages": [{"name": "left-pad", "version": "1.3.0",
                                                                 "directory": "/usr/lib/node_modules"}]},
                        platform="ubuntu")
    _, _, info = sbom.read(out)
    assert info["macs_without_browser_extensions"] == ["mac-02"]
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-10"], http=FakeHttp())
    a = json.loads((reports / "assessment.json").read_text(encoding="utf-8"))
    assert any(w.startswith("1 Mac(s) list no browser extensions (mac-02)") and "Full Disk Access" in w
               for w in a["warnings"])


@pytest.mark.parametrize("props, reason", [
    ({"oss-intake:browser": "opera", "oss-intake:browser-extension-id": "a" * 32}, "a browser extension of 'opera'"),
    ({"oss-intake:browser": "chrome", "oss-intake:browser-extension-id": "not-an-id"}, "needs its ID"),
    ({"oss-intake:browser": "firefox", "oss-intake:browser-extension-id": "no-at-sign"}, "needs its ID"),
    ({"oss-intake:browser": "chrome", "oss-intake:browser-extension-id": "a" * 32,
      "oss-intake:manifest": "x" * (1024 * 1024 + 1)}, "over 1024 KB"),
])
def test_browser_components_that_cannot_be_checked_say_why(tmp_path, props, reason):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "h"}},
           "components": [{"type": "library", "name": "X", "version": "1",
                           "properties": [{"name": k, "value": v} for k, v in props.items()]}]}
    (tmp_path / "h.cdx.json").write_text(json.dumps(doc), encoding="utf-8")
    _, _, info = sbom.read(tmp_path / "h.cdx.json")
    assert info["browser_extensions"] == [] and reason in info["not_checked"][0]["reason"]


def test_the_packs_browser_queries_are_the_collectors():
    """The pack (fleets) and the collector's local run ask osquery the same questions."""
    pack = json.loads((ROOT / "examples" / "osquery" / "oss-intake-pack.conf").read_text(encoding="utf-8"))
    for table in ("chrome_extensions", "firefox_addons", "safari_extensions"):
        assert pack["queries"][f"oss_intake_{table}"]["query"].rstrip(";") == col.QUERIES[table]
    assert pack["queries"]["oss_intake_safari_extensions"]["platform"] == "darwin"


def test_the_fleet_report_shows_permissions_signals_and_what_was_counted(tmp_path):
    from oss_intake import cli

    from .conftest import FakeHttp

    rows = json.loads((FIX / "chrome-extensions-osqueryi.json").read_text(encoding="utf-8"))
    rows.append(_chrome_row("c" * 32, manifest_json="not json"))
    ff = [{"identifier": "dict@example.org", "name": "Dict", "version": "1", "type": "dictionary", "active": "1",
           "disabled": "0", "location": "app-profile", "source_url": ""}]
    _browser_sbom(tmp_path, "mac-01", {"chrome_extensions": rows, "firefox_addons": ff})
    out = _browser_sbom(tmp_path, "mac-02", {"npm_packages": [{"name": "left-pad", "version": "1.3.0",
                                                               "directory": "/usr/lib/node_modules"}]})
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-10"], http=FakeHttp())
    md = (reports / "summary.md").read_text(encoding="utf-8")
    assert "Browser extensions (3)" in md
    assert "| Claude | debugger |" in md and "not graded: the manifest could not be read" in md
    assert "Signals in the manifests, as osquery read them." in md
    assert "counted and not listed" in md and "1 dictionary" in md
    assert "1 Mac lists no browser extensions (1: mac-02)" in md


def test_a_lone_mac_whose_browser_tables_came_back_empty_is_named(tmp_path):
    """Found on Ned's Mac (12 Dec): with Terminal's Full Disk Access off, osquery returned no browser rows and the
    report said nothing, as no other system listed any. A Mac whose browser tables were read and came back empty
    is named on its own; one whose collector never asked (an older pack) is not."""
    from oss_intake import cli

    from .conftest import FakeHttp

    npm = [{"name": "left-pad", "version": "1.3.0", "directory": "/usr/lib/node_modules"}]
    out = _browser_sbom(tmp_path, "mac-01", {"npm_packages": npm, "chrome_extensions": [], "safari_extensions": []})
    _browser_sbom(tmp_path, "mac-old-pack", {"npm_packages": npm})
    _, _, info = sbom.read(out)
    assert info["browser_extensions"] == [] and info["macs_without_browser_extensions"] == ["mac-01"]
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-12"], http=FakeHttp())
    a = json.loads((reports / "assessment.json").read_text(encoding="utf-8"))
    assert any(w.startswith("1 Mac(s) list no browser extensions (mac-01)") for w in a["warnings"])
    md = (reports / "summary.md").read_text(encoding="utf-8")
    assert "Browser extensions (0)" in md and "1 Mac lists no browser extensions (1: mac-01)" in md


def test_an_old_version_chrome_left_on_disk_is_a_leftover_copy_not_installed(tmp_path):
    """Found on Ned's Mac (12 Dec): Claude listed at four versions, three of them old version folders Chrome had
    not removed yet. osquery's referenced column is 0 for those; the report says so, and still checks them."""
    from oss_intake import cli

    from .conftest import FakeHttp

    rows = [_chrome_row("b" * 32, "1.0.112", state="1", referenced="1"),
            _chrome_row("b" * 32, "1.0.111", state="", referenced="0"),
            _chrome_row(CYBERHAVEN, "24.10.4", state="", referenced="0")]
    out = _browser_sbom(tmp_path, "mac-01", {"chrome_extensions": rows})
    _, _, info = sbom.read(out)
    by = {x["version"]: x for x in info["browser_extensions"]}
    assert by["1.0.112"]["leftover"] == [] and by["1.0.112"]["on"] == ["mac-01"]
    assert by["1.0.111"]["leftover"] == ["mac-01"]
    reports = tmp_path / "reports"
    code = cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-12", "--fail-on", "malicious"],
                    http=FakeHttp())
    assert code == cli.EXIT_THRESHOLD  # a leftover copy's files are on the disk: still checked
    md = (reports / "summary.md").read_text(encoding="utf-8")
    assert "| 1.0.112 | 1: mac-01 | on 1 |" in md
    assert "| 1.0.111 | 1: mac-01 | leftover copy on 1 (not installed) |" in md


# ------------------------------------------------------------------------------------------- the review (13 Dec)

@pytest.mark.parametrize("mv", ["³", "٣", "３"])
def test_review_a_manifest_version_of_non_ascii_digits_is_refused_not_a_crash(mv):
    """Review 1: str.isdigit() accepts superscripts and other scripts' digits, which int() refuses: the run crashed."""
    from oss_intake import browserext

    assert browserext.from_osquery(json.dumps({"manifest_version": mv, "name": "x", "version": "1"})) is None


@pytest.mark.parametrize("channel, browser", [("chrome_beta", "chrome"), ("chrome_dev", "chrome"),
                                              ("chrome_canary", "chrome"), ("edge_beta", "edge"),
                                              ("edge_dev", "edge"), ("edge_canary", "edge"),
                                              ("brave_beta", "brave"), ("brave_nightly", "brave")])
def test_review_beta_dev_and_canary_channels_are_checked_as_their_browser(tmp_path, channel, browser):
    """Review 2: osquery names each channel (its kChromeBrowserTypeToString); they share their browser's store and
    IDs, so a known-bad extension in Chrome Beta was never checked."""
    from oss_intake import cli

    from .conftest import FakeHttp

    rows = [_chrome_row(CYBERHAVEN, "24.10.4", browser=channel)]
    out = _browser_sbom(tmp_path, "mac-01", {"chrome_extensions": rows})
    _, _, info = sbom.read(out)
    assert [(x["browser"], x["channel"]) for x in info["browser_extensions"]] == [(browser, channel)]
    code = cli.main(["--path", str(out), "--out", str(tmp_path / "r"), "--as-of", "2026-12-13", "--fail-on",
                     "malicious"], http=FakeHttp())
    assert code == cli.EXIT_THRESHOLD


def test_review_a_mac_whose_extensions_were_all_not_checked_is_not_called_unreadable(tmp_path):
    """Review 3: a Mac with only Opera extensions (listed as not checked), or only components that were refused,
    was named as one osquery might not have read."""
    out = _browser_sbom(tmp_path, "mac-01", {"chrome_extensions": [_chrome_row("a" * 32, browser="opera")]})
    _browser_sbom(tmp_path, "mac-02", {"chrome_extensions": [_chrome_row("b" * 32)]})
    _, _, info = sbom.read(out)
    assert info["macs_without_browser_extensions"] == []


def test_review_one_extension_version_with_two_manifests_is_one_row_and_one_act_now(tmp_path):
    """Review 4: the grouping key held the manifest, so one known-bad version on two machines that reported it
    differently (a hash on one, none on the other) became two rows, two alerts and Act now 2."""
    from oss_intake import cli

    from .conftest import FakeHttp

    _browser_sbom(tmp_path, "m1", {"chrome_extensions": [_chrome_row(CYBERHAVEN, "24.10.4")]})
    out = _browser_sbom(tmp_path, "m2", {"chrome_extensions": [_chrome_row(CYBERHAVEN, "24.10.4", manifest_hash="")]})
    _, _, info = sbom.read(out)
    assert len(info["browser_extensions"]) == 1 and info["browser_extensions"][0]["systems"] == ["m1", "m2"]
    reports = tmp_path / "reports"
    cli.main(["--path", str(out), "--out", str(reports), "--as-of", "2026-12-13"], http=FakeHttp())
    a = json.loads((reports / "assessment.json").read_text(encoding="utf-8"))
    assert sum(1 for w in a["warnings"] if w.startswith("BROWSER EXTENSION ON THE KNOWN-BAD LIST")) == 1
    html = (reports / "executive-summary.html").read_text(encoding="utf-8")
    assert '<div class="k">Act now</div><div class="v">1</div>' in html


def test_review_control_characters_from_an_sbom_do_not_reach_the_terminal(tmp_path, capsys):
    """Review 6: an escape sequence in a host name or an update address was printed to stderr as it was."""
    from oss_intake import cli

    from .conftest import FakeHttp

    evil = "https://evil.example/\x1b]0;owned\x07u"
    manifest = {"manifest_version": "3", "name": "Example", "version": "1.0", "update_url": evil}
    out = _browser_sbom(tmp_path, "mac\x1b[31m-01", {"chrome_extensions": [
        _chrome_row("b" * 32, manifest=manifest, update_url=evil)]})
    cli.main(["--path", str(out), "--out", str(tmp_path / "r"), "--as-of", "2026-12-13"], http=FakeHttp())
    err = capsys.readouterr().err
    assert "evil.example" in err and "\x1b" not in err and "\x07" not in err


def test_review_a_safari_entry_keyed_with_its_team_is_matched_across_a_fleet(tmp_path, monkeypatch):
    """Review 7: safari.assess matches 'bundle (TEAM)' and the bare bundle ID; the fleet view had no team, so an
    entry keyed with one was missed. osquery's developer_id column gives it."""
    from oss_intake import browserext, integrity

    listed_bad = integrity.load_known_bad()
    listed_bad["safari_extensions"] = [{"id": "com.example.app.extension (ABCDE12345)", "name": "x", "versions": ["*"],
                                        "reference": "https://example.org/advisory", "note": "test entry"}]
    monkeypatch.setattr(integrity, "load_known_bad", lambda: listed_bad)
    sf = [{"identifier": "com.example.app.extension", "name": "Web", "version": "1.2", "developer_id": "ABCDE12345"}]
    out = _browser_sbom(tmp_path, "mac-01", {"safari_extensions": sf})
    _, _, info = sbom.read(out)
    got = browserext.assess_listed(info["browser_extensions"])["extensions"]
    assert got[0]["known_bad"]

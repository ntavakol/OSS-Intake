"""Safari extensions (safari.py): bundles built here as Xcode builds them (an .appex in an app's Contents/PlugIns,
its Info.plist naming the extension point), and Apple's codesign and spctl answered as they answer on a Mac
(recorded 7 Dec 2026 on macOS, names replaced: App Store, Developer ID notarised, Apple's own, ad hoc, unsigned)."""

from __future__ import annotations

import json
import plistlib
import subprocess
from pathlib import Path

import pytest

from oss_intake import cli, inputs, integrity, safari

from .conftest import FakeHttp

TEAM = "ABCDE12345"
WEB = "com.apple.Safari.web-extension"
APP = "com.apple.Safari.extension"
BLOCKER = "com.apple.Safari.content-blocker"


def plist(path: Path, data: dict, binary: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML))


def make_app(root: Path, name: str = "Example", extensions: tuple = (), version: str = "1.0") -> Path:
    """An app bundle holding each extension: (appex name, point, NSExtension extras, {resource: text})."""
    app = root / f"{name}.app"
    plist(app / "Contents" / "Info.plist", {"CFBundleIdentifier": f"com.example.{name.lower()}",
                                             "CFBundleExecutable": name, "CFBundleShortVersionString": version})
    for ext_name, point, extra, resources in extensions:
        appex = app / "Contents" / "PlugIns" / f"{ext_name}.appex"
        plist(appex / "Contents" / "Info.plist", {
            "CFBundleIdentifier": f"com.example.{name.lower()}.{ext_name.lower()}", "CFBundleDisplayName": ext_name,
            "CFBundleExecutable": ext_name, "CFBundleShortVersionString": version,
            "NSExtension": {"NSExtensionPointIdentifier": point, **extra}}, binary=True)
        for rel, text in resources.items():
            f = appex / "Contents" / "Resources" / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text, encoding="utf-8")
    return app


def web_ext(perms=("storage", "tabs"), hosts=("<all_urls>",), extra_js: str = "") -> tuple:
    manifest = {"manifest_version": 3, "name": "Example Web", "version": "1.0", "permissions": list(perms),
                "host_permissions": list(hosts), "background": {"service_worker": "bg.js"}}
    return ("Web", WEB, {}, {"manifest.json": json.dumps(manifest), "bg.js": "console.log(1);\n" + extra_js})


def app_ext(level="Some", domains=("*.example.com",), script="script.js", code="document.title;") -> tuple:
    access = {"Level": level} | ({"Allowed Domains": list(domains)} if level == "Some" else {})
    extra = {"SFSafariWebsiteAccess": access, "NSExtensionPrincipalClass": "SafariExtensionHandler"}
    if script:
        extra["SFSafariContentScript"] = [{"Script": script}]
    return ("Classic", APP, extra, {script or "none.js": code})


def blocker(rules=None) -> tuple:
    rules = rules if rules is not None else [
        {"trigger": {"url-filter": ".*", "resource-type": ["script"]}, "action": {"type": "block"}},
        {"trigger": {"url-filter": "ads"}, "action": {"type": "css-display-none", "selector": ".ad"}}]
    return ("Blocker", BLOCKER, {"NSExtensionPrincipalClass": "ContentBlockerRequestHandler"},
            {"blockerList.json": json.dumps(rules)})


# ------------------------------------------------------------------------------------------- Apple's tools

def answers(kind: str):
    """A stand-in for subprocess.run that answers codesign and spctl as a Mac does for kind."""
    shown = {
        "store": f"Identifier=com.example.x\nAuthority=Apple Mac OS Application Signing\nAuthority=Apple Worldwide "
                 f"Developer Relations Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier={TEAM}\n",
        "devid": f"Identifier=com.example.x\nAuthority=Developer ID Application: Example Corp ({TEAM})\n"
                 f"Authority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier={TEAM}\n",
        "apple": "Identifier=com.apple.x\nAuthority=macOS Software Signing\nAuthority=Apple Code Signing "
                 "Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n",
        "adhoc": "Identifier=example.unsigned\nSignature=adhoc\nTeamIdentifier=not set\n",
        "unsigned": "/Applications/X.app: code object is not signed at all\n",
        "changed": f"Identifier=com.example.x\nAuthority=Developer ID Application: Example Corp ({TEAM})\n"
                   f"TeamIdentifier={TEAM}\n",
    }[kind]
    verify = {"unsigned": (1, "/Applications/X.app: code object is not signed at all\nIn architecture: arm64e\n"),
              "changed": (1, "/Applications/X.app: a sealed resource is missing or invalid\n")}.get(kind, (0, ""))
    gate = {"store": (0, "/Applications/X.app: accepted\nsource=Mac App Store\n"
                         "origin=Apple Mac OS Application Signing\n"),
            "devid": (0, "/Applications/X.app: accepted\nsource=Notarized Developer ID\n"
                         f"origin=Developer ID Application: Example Corp ({TEAM})\n"),
            "apple": (0, "/Applications/X.app: accepted\nsource=Apple System\norigin=macOS Software Signing\n"),
            "adhoc": (3, "/Applications/X.app: rejected\n"),
            "unsigned": (3, "/Applications/X.app: code object is not signed at all\n/Applications/X.app: rejected\n"
                            "source=no usable signature\n"),
            "changed": (3, "/Applications/X.app: a sealed resource is missing or invalid\n")}[kind]
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        assert isinstance(cmd, list) and "shell" not in kw  # an argument list, never a shell
        if cmd[0] == safari.CODESIGN and "--verify" in cmd:
            rc, err = verify
        elif cmd[0] == safari.CODESIGN:
            rc, err = 0, shown
        else:
            rc, err = gate
        return subprocess.CompletedProcess(cmd, rc, "", err)
    run.calls = calls  # type: ignore[attr-defined]
    return run


@pytest.fixture
def on_a_mac(tmp_path, monkeypatch):
    """codesign and spctl at their places (stand-ins), so signature() runs as on macOS."""
    for name in ("codesign", "spctl"):
        (tmp_path / name).write_text("", encoding="utf-8")
    monkeypatch.setattr(safari, "CODESIGN", str(tmp_path / "codesign"))
    monkeypatch.setattr(safari, "SPCTL", str(tmp_path / "spctl"))


def assess(path: Path, tmp_path: Path, kind: str = "store", platform: str = "darwin") -> dict:
    staged = tmp_path / "staged"
    staged.mkdir(exist_ok=True)
    safari.stage(path, staged)
    return safari.assess(path, staged, run=answers(kind), platform=platform)


# ------------------------------------------------------------------------------------------- finding them

def test_an_app_a_single_appex_and_a_folder_of_apps_are_found(tmp_path):
    app = make_app(tmp_path, extensions=(web_ext(), blocker()))
    make_app(tmp_path, "Other", extensions=(app_ext(),))
    not_safari = make_app(tmp_path, "Plain")
    plist(not_safari / "Contents" / "PlugIns" / "Share.appex" / "Contents" / "Info.plist",
          {"NSExtension": {"NSExtensionPointIdentifier": "com.apple.share-services"}})
    assert [x.name for x in safari.find(app)] == ["Blocker.appex", "Web.appex"]
    assert [x.name for x in safari.find(app / "Contents" / "PlugIns" / "Web.appex")] == ["Web.appex"]
    assert [safari.relative(x) for x in safari.find(tmp_path)] == [
        "Example.app/Blocker.appex", "Example.app/Web.appex", "Other.app/Classic.appex"]
    assert safari.find(not_safari) == [] and not safari.is_input(not_safari)
    assert inputs.classify(app) == "browser" and inputs.classify(tmp_path) == "browser"


def test_a_symlinked_extension_is_not_followed(tmp_path):
    real = make_app(tmp_path / "real", extensions=(web_ext(),))
    app = make_app(tmp_path / "apps", "Linked")
    (app / "Contents" / "PlugIns").mkdir(parents=True)
    try:
        (app / "Contents" / "PlugIns" / "Web.appex").symlink_to(real / "Contents" / "PlugIns" / "Web.appex",
                                                                target_is_directory=True)
    except OSError:
        pytest.skip("this system cannot make links")
    assert safari.find(app) == []


def test_staging_copies_resources_only_and_follows_no_symlink(tmp_path):
    app = make_app(tmp_path / "apps", extensions=(web_ext(),))
    secret = tmp_path / "secret.txt"
    secret.write_text("not for the scanners", encoding="utf-8")
    res = app / "Contents" / "PlugIns" / "Web.appex" / "Contents" / "Resources"
    try:
        (res / "leak.txt").symlink_to(secret)
    except OSError:
        pytest.skip("this system cannot make links")
    out = tmp_path / "out"
    safari.stage(app, out)
    staged = out / "Example.app" / "Web.appex"
    assert sorted(p.name for p in staged.iterdir()) == ["bg.js", "manifest.json"]


def test_staging_has_limits(tmp_path, monkeypatch):
    app = make_app(tmp_path / "apps", extensions=(web_ext(),))
    monkeypatch.setattr(safari, "MAX_STAGE_BYTES", 10)
    with pytest.raises(inputs.InputError, match="more than"):
        safari.stage(app, tmp_path / "out")


@pytest.mark.parametrize("raw", [b"", b"not a plist", b"bplist00\xff\xff", b"<plist><array/></plist>",
                                 plistlib.dumps(["a list"]),
                                 b"<?xml \x00",  # found by the fuzzer: Python's XML parser raises ExpatError
                                 b"<plist><dict><key>a</key><string>\x01</string></dict></plist>"])
def test_an_unreadable_or_odd_info_plist_is_not_an_extension(raw):
    assert safari.parse_plist(raw) is None


# ------------------------------------------------------------------------------------------- the three kinds

def test_a_web_extension_gets_the_chromium_checks(tmp_path, on_a_mac):
    app = make_app(tmp_path / "apps", extensions=(web_ext(perms=("storage", "nativeMessaging")),))
    info = assess(app, tmp_path)
    e = info["extensions"][0]
    assert e["safari"]["kind"] == "web" and e["id"] == f"com.example.example.web ({TEAM})"
    assert e["tier"] == "high" and {p["name"] for p in e["permissions"]} >= {"<all_urls>", "nativeMessaging"}
    assert e["update_source"] == "Mac App Store" and info["family"] == "safari"
    _, other = safari.warnings(info)
    assert any("nativeMessaging" in w and "native code" in w for w in other)


@pytest.mark.parametrize("level, domains, tier, signal", [
    ("All", (), "high", True),
    ("Some", ("*.example.com", "news.example.org"), "medium", False),
    ("Some", ("*",), "high", False),
    ("None", (), "low", False),
])
def test_an_app_extensions_site_access_is_graded(tmp_path, on_a_mac, level, domains, tier, signal):
    app = make_app(tmp_path / "apps", extensions=(app_ext(level, domains),))
    e = assess(app, tmp_path)["extensions"][0]
    assert e["safari"]["kind"] == "app" and e["safari"]["site_access"] == level
    assert e["tier"] == tier
    assert any(s["id"] == "cs-all-sites" for s in e["signals"]) is signal


def test_an_app_extensions_injected_script_gets_the_code_checks(tmp_path, on_a_mac):
    app = make_app(tmp_path / "apps", extensions=(app_ext(code="setTimeout('alert(1)', 10);\n"),))
    e = assess(app, tmp_path)["extensions"][0]
    assert e["signals"] and e["code_facts"]["files_read"] >= 1


def test_a_content_blocker_is_low_with_its_rules_counted(tmp_path, on_a_mac):
    app = make_app(tmp_path / "apps", extensions=(blocker(),))
    e = assess(app, tmp_path)["extensions"][0]
    assert e["safari"]["kind"] == "content-blocker" and e["tier"] == "low" and e["permissions"] == []
    assert e["safari"]["rules"] == {"rules": 2, "actions": ["block", "css-display-none"],
                                    "files": ["blockerList.json"]}


# ------------------------------------------------------------------------------------------- the signature

@pytest.mark.parametrize("kind, status, source, team", [
    ("store", "verified", "Mac App Store", TEAM),
    ("devid", "verified", "Notarized Developer ID", TEAM),
    ("apple", "verified", "Apple System", ""),
    ("adhoc", "adhoc", "", ""),
    ("unsigned", "unsigned", "no usable signature", ""),
    ("changed", "failed", "", TEAM),
])
def test_apples_answers_are_read(tmp_path, on_a_mac, kind, status, source, team):
    run = answers(kind)
    sig = safari.signature(tmp_path, gatekeeper=True, run=run, platform="darwin")
    assert (sig["status"], sig["source"], sig["team"]) == (status, source, team)
    assert sig["gatekeeper"] == ("accepted" if kind in ("store", "devid", "apple") else "rejected")
    assert [c[:2] for c in run.calls] == [[safari.CODESIGN, "--verify"], [safari.CODESIGN, "-dv"],
                                          [safari.SPCTL, "--assess"]]


def test_a_lone_appex_is_not_put_to_gatekeeper(tmp_path, on_a_mac):
    app = make_app(tmp_path / "apps", extensions=(web_ext(),))
    appex = app / "Contents" / "PlugIns" / "Web.appex"
    run = answers("devid")
    sig = safari.signature(appex, gatekeeper=False, run=run, platform="darwin")
    assert sig["status"] == "verified" and sig["gatekeeper"] == "" and len(run.calls) == 2


def test_off_a_mac_the_signature_is_not_checked(tmp_path):
    sig = safari.signature(tmp_path, gatekeeper=True, run=answers("store"), platform="linux")
    assert sig["status"] == "not_checked" and "macOS only" in sig["detail"]


def test_without_apples_tools_the_signature_is_not_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(safari, "CODESIGN", str(tmp_path / "missing"))
    sig = safari.signature(tmp_path, gatekeeper=True, run=answers("store"), platform="darwin")
    assert sig["status"] == "not_checked" and "was not found" in sig["detail"]


def test_a_tool_that_hangs_is_not_a_pass(tmp_path, on_a_mac):
    def run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    sig = safari.signature(tmp_path, gatekeeper=True, run=run, platform="darwin")
    assert sig["status"] == "not_checked" and "did not finish" in sig["detail"]


@pytest.mark.parametrize("kind, alert, words", [
    ("changed", True, "CODE SIGNATURE DOES NOT VERIFY"),
    ("unsigned", False, "not signed at all"),
    ("adhoc", False, "signed ad hoc"),
])
def test_a_bad_signature_is_reported(tmp_path, on_a_mac, kind, alert, words):
    app = make_app(tmp_path / "apps", extensions=(web_ext(), blocker()))
    info = assess(app, tmp_path, kind)
    alerts, other = safari.warnings(info)
    assert any(words in w for w in (alerts if alert else other))
    assert sum(words in w for w in alerts + other) == 1  # once per app, not once per extension


def test_the_app_is_checked_once_for_all_its_extensions(tmp_path, on_a_mac):
    app = make_app(tmp_path / "apps", extensions=(web_ext(), blocker(), app_ext()))
    run = answers("store")
    staged = tmp_path / "staged"
    safari.stage(app, staged)
    safari.assess(app, staged, run=run, platform="darwin")
    assert len(run.calls) == 3


# ------------------------------------------------------------------------------------------- known-bad list

def test_a_listed_safari_extension_is_found(tmp_path, on_a_mac, monkeypatch):
    listed = integrity.load_known_bad()
    listed["safari_extensions"] = [{"id": f"com.example.example.web ({TEAM})", "name": "Example Web",
                                    "versions": ["*"], "reference": "https://example.org/advisory",
                                    "note": "test entry"}]
    monkeypatch.setattr(integrity, "load_known_bad", lambda: listed)
    app = make_app(tmp_path / "apps", extensions=(web_ext(), blocker()))
    info = assess(app, tmp_path)
    hits = [e["folder"] for e in info["extensions"] if e["known_bad"]]
    assert hits == ["Example.app/Web.appex"] and info["known_bad_list"]["entries"] == 1


@pytest.mark.parametrize("entry, ok", [
    ({"id": "com.example.ext (ABCDE12345)"}, True),
    ({"id": "com.example.ext"}, True),
    ({"id": "com.example.ext (abcde12345)"}, False),
    ({"id": "abcdefghijklmnopabcdefghijklmnop (ABCDE12345)"}, True),
    ({"id": "not an id"}, False),
])
def test_safari_entries_in_the_known_bad_list_are_checked(entry, ok):
    data = {"schema": 1, "updated": "2026-12-08", "tools": {}, "actions": [],
            "safari_extensions": [{"name": "x", "versions": ["*"], "reference": "r", "note": "n", **entry}]}
    assert integrity._valid_known_bad(data) is ok


# ------------------------------------------------------------------------------------------- the whole run

def run_scan(tmp_path, fixtures, path: Path, *more: str) -> tuple[int, dict, str]:
    out = tmp_path / "out"
    code = cli.main(["--path", str(path), "--out", str(out), "--from-trivy-json", str(fixtures / "trivy.json"),
                     "--from-grype-json", str(fixtures / "grype.json"), "--no-scorecard", "--as-of", "2026-12-08",
                     "--formats", "json,md", *more], http=FakeHttp())
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8")) if (out / "assessment.json").exists() \
        else {}
    md = (out / "summary.md").read_text(encoding="utf-8") if (out / "summary.md").exists() else ""
    return code, a, md


def test_a_whole_run_on_an_app(tmp_path, fixtures, monkeypatch):
    app = make_app(tmp_path / "apps", extensions=(web_ext(), app_ext("All"), blocker()))
    real = safari.signature  # off a Mac, as CI runs: the run says the signature was not checked
    monkeypatch.setattr(safari, "signature", lambda bundle, gatekeeper, run=None, platform=None:
                        real(bundle, gatekeeper, answers("devid"), "linux"))
    code, a, md = run_scan(tmp_path, fixtures, app)
    assert code == cli.EXIT_OK
    be = a["browser_extensions"]
    assert be["family"] == "safari" and len(be["extensions"]) == 3
    assert "3 Safari extensions" in md and "content blocker" in md and "Code signatures" in md
    assert any("code signature of Example.app was not checked" in w for w in a["warnings"])


def test_compare_with_an_older_app_finds_new_site_access(tmp_path, fixtures):
    old = make_app(tmp_path / "old", extensions=(app_ext("Some", ("*.example.com",)),), version="1.0")
    new = make_app(tmp_path / "new", extensions=(app_ext("Some", ("*.example.com", "*.bank.example")),),
                   version="1.1")
    code, a, _ = run_scan(tmp_path, fixtures, new, "--compare-with", str(old), "--fail-on", "permission-drift")
    assert code == cli.EXIT_THRESHOLD
    ch = a["browser_extensions"]["changes"]
    assert [p["name"] for p in ch["permissions_added"]] == ["*.bank.example"] and ch["drift"]


def test_browser_safari_is_for_macos_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli.main(["--browser", "safari", "--out", str(tmp_path / "out")], http=FakeHttp()) == cli.EXIT_USAGE
    assert "macOS only" in capsys.readouterr().err and not (tmp_path / "out").exists()


def test_browser_safari_reads_applications(tmp_path, fixtures, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    apps = tmp_path / "Applications"
    make_app(apps, extensions=(web_ext(),))
    monkeypatch.setattr(safari, "APPLICATIONS", apps)
    out = tmp_path / "out"
    base = ["--out", str(out), "--from-trivy-json", str(fixtures / "trivy.json"), "--from-grype-json",
            str(fixtures / "grype.json"), "--no-scorecard", "--as-of", "2026-12-08", "--formats", "json"]
    assert cli.main(["--browser", "safari", *base], http=FakeHttp()) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert a["browser_extensions"]["browser"] == "Safari"
    code = cli.main(["--browser", "safari", "--browser-extension", "com.example.example.web", *base],
                    http=FakeHttp())
    assert code == cli.EXIT_OK
    assert cli.main(["--browser", "safari", "--browser-extension", "com.example.missing", *base],
                    http=FakeHttp()) == cli.EXIT_USAGE
    assert cli.main(["--browser", "safari", "--browser-extension", "not valid!", *base],
                    http=FakeHttp()) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "no Safari extension with that bundle identifier" in err and "bundle identifier, such as" in err


def test_browser_safari_with_no_extensions_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    apps = tmp_path / "Applications"
    make_app(apps, "Plain")
    monkeypatch.setattr(safari, "APPLICATIONS", apps)
    assert cli.main(["--browser", "safari", "--out", str(tmp_path / "out")], http=FakeHttp()) == cli.EXIT_USAGE
    assert "no app in" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------- the review (8 Dec)

@pytest.mark.parametrize("linked", ["appex_contents", "app_contents", "plugins"])
def test_review_a_linked_folder_inside_a_bundle_is_not_followed(tmp_path, linked):
    """Review 2: only the last part of each path was checked for a link, so a linked Contents folder led the
    staging out of the bundle."""
    outside = make_app(tmp_path / "outside", "Other", extensions=(web_ext(),))
    (outside / "Contents" / "PlugIns" / "Web.appex" / "Contents" / "Resources" / "private.txt").write_text(
        "SECRET", encoding="utf-8")
    app = make_app(tmp_path / "apps", extensions=(web_ext(),))
    target = {"appex_contents": (app / "Contents" / "PlugIns" / "Web.appex" / "Contents",
                                 outside / "Contents" / "PlugIns" / "Web.appex" / "Contents"),
              "app_contents": (app / "Contents", outside / "Contents"),
              "plugins": (app / "Contents" / "PlugIns", outside / "Contents" / "PlugIns")}[linked]
    import shutil

    shutil.rmtree(target[0])
    try:
        target[0].symlink_to(target[1], target_is_directory=True)
    except OSError:
        pytest.skip("this system cannot make links")
    found = safari.find(app)
    out = tmp_path / "staged"
    if found:
        safari.stage(app, out)
    assert not list(out.rglob("private.txt")) and found == []


def test_review_a_changed_ad_hoc_bundle_is_failed_not_ad_hoc(tmp_path, on_a_mac):
    """Review 4: a bundle that is ad hoc signed and then changed was reported as ad hoc."""
    run = answers("adhoc")
    real = run

    def changed(cmd, **kw):
        done = real(cmd, **kw)
        if "--verify" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "X.app: a sealed resource is missing or invalid\n")
        return done
    sig = safari.signature(tmp_path, gatekeeper=True, run=changed, platform="darwin")
    assert sig["status"] == "failed"

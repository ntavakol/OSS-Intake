"""Firefox extensions (firefox.py): .xpi files, unpacked extensions and profiles built here as Firefox lays them out.
The profiles.ini cases follow a real one (8 Dec 2026): an [Install...] section naming the profile Firefox opens, and
an older, empty profile marked Default=1, which must not be chosen."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from oss_intake import cli, firefox, inputs, integrity

from .conftest import FakeHttp

GUID = "{ac1b5818-9b18-470f-91d8-c3a446e9cf87}"
NAMED = "notes@example.com"
JETPACK = "jid0-ExampleExampleExample@jetpack"


def manifest(ext_id: str | None = NAMED, mv: int = 2, perms=("storage", "tabs"), hosts=("<all_urls>",),
             update_url: str = "", version: str = "1.0") -> dict:
    m: dict = {"manifest_version": mv, "name": "Example Notes", "version": version,
               "background": {"scripts": ["bg.js"]} if mv == 2 else {"scripts": ["bg.js"]}}
    if mv == 2:
        m["permissions"] = [*perms, *hosts]
    else:
        m["permissions"], m["host_permissions"] = list(perms), list(hosts)
    gecko: dict = {}
    if ext_id:
        gecko["id"] = ext_id
    if update_url:
        gecko["update_url"] = update_url
    if gecko:
        m["browser_specific_settings"] = {"gecko": gecko}
    return m


def xpi_bytes(m: dict, extra: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("manifest.json", json.dumps(m))
        z.writestr("bg.js", "console.log(1);\n")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


def write_xpi(path: Path, m: dict, extra: dict | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(xpi_bytes(m, extra))
    return path


def make_profile(root: Path, name: str = "dqxw89zm.default-release", addons: dict | None = None,
                 state: list | None = None) -> Path:
    """A profile with each add-on installed as <ID>.xpi, and extensions.json listing them (and built-ins)."""
    prof = root / "Profiles" / name
    addons = addons if addons is not None else {GUID: manifest(GUID), NAMED: manifest(NAMED, mv=3)}
    for ext_id, m in addons.items():
        write_xpi(prof / "extensions" / f"{ext_id}.xpi", m)
    (prof / "extensions" / "staged").mkdir(parents=True, exist_ok=True)
    if state is None:
        state = [{"id": "formautofill@mozilla.org", "type": "extension", "active": True, "signedState": None,
                  "location": "app-builtin-addons"}]
        state += [{"id": i, "type": "extension", "active": True, "signedState": 2, "location": "app-profile",
                   "userDisabled": False} for i in addons]
    (prof / "extensions.json").write_text(json.dumps({"schemaVersion": 37, "addons": state}), encoding="utf-8")
    return prof


def real_profiles_ini(root: Path) -> None:
    """The layout of a real profiles.ini: the Install section names the profile Firefox opens; an empty, older
    profile is marked Default=1."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "profiles.ini").write_text(
        "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-release\nIsRelative=1\n"
        "Path=Profiles/dqxw89zm.default-release\n\n[Install2656FF1E876E9973]\n"
        "Default=Profiles/dqxw89zm.default-release\nLocked=1\n\n[Profile1]\nName=default\nIsRelative=1\n"
        "Path=Profiles/jshfjgcd.default\nDefault=1\n", encoding="utf-8")
    (root / "Profiles" / "jshfjgcd.default").mkdir(parents=True, exist_ok=True)


def run(tmp_path, *args, http=None) -> int:
    fix = Path(__file__).parent / "fixtures"
    return cli.main(["--out", str(tmp_path / "out"), "--from-trivy-json", str(fix / "trivy.json"),
                     "--from-grype-json", str(fix / "grype.json"), "--as-of", "2026-12-08", "--formats", "json,md",
                     "--quiet", *args], http=http or FakeHttp())


def assessment(tmp_path) -> dict:
    return json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------------------- finding them

def test_an_xpi_a_folder_and_a_profile_are_found(tmp_path):
    xpi = write_xpi(tmp_path / "one.xpi", manifest())
    folder = tmp_path / "unpacked"
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps(manifest()), encoding="utf-8")
    prof = make_profile(tmp_path / "ff")
    assert firefox.find(xpi) == [xpi] and firefox.find(folder) == [folder]
    assert sorted(p.name for p in firefox.find(prof)) == [f"{NAMED}.xpi", f"{GUID}.xpi"]
    assert sorted(p.name for p in firefox.find(prof / "extensions")) == [f"{NAMED}.xpi", f"{GUID}.xpi"]
    for p in (xpi, folder, prof):
        assert inputs.classify(p) == "browser"


def test_a_zip_named_xpi_that_is_not_one_and_odd_names_in_a_profile_are_skipped(tmp_path):
    fake = tmp_path / "fake.xpi"
    fake.write_bytes(b"not a zip")
    prof = make_profile(tmp_path / "ff", addons={NAMED: manifest()})
    write_xpi(prof / "extensions" / "not an id.xpi", manifest())
    assert firefox.find(fake) == []
    assert [p.name for p in firefox.find(prof)] == [f"{NAMED}.xpi"]


def test_a_chromium_folder_is_not_taken_for_firefox(tmp_path):
    folder = tmp_path / "chromium"
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps(manifest(ext_id=None, mv=3)), encoding="utf-8")
    assert not firefox.is_input(folder) and inputs.classify(folder) == "browser"


def test_an_xpi_that_escapes_its_folder_is_refused(tmp_path):
    xpi = write_xpi(tmp_path / "evil.xpi", manifest(), extra={"../escape.js": "x"})
    with pytest.raises(inputs.InputError):
        firefox.stage(xpi, tmp_path / "out")
    assert not (tmp_path / "escape.js").exists()


# ------------------------------------------------------------------------------------------- the default profile

def test_the_install_section_wins_over_an_older_default(tmp_path):
    root = tmp_path / "Firefox"
    real_profiles_ini(root)
    assert firefox.default_profile(root) == root / "Profiles" / "dqxw89zm.default-release"


def test_without_an_install_section_default_1_is_used(tmp_path):
    root = tmp_path / "Firefox"
    root.mkdir()
    (root / "profiles.ini").write_text("[Profile0]\nIsRelative=1\nPath=Profiles/a.default\nDefault=1\n",
                                       encoding="utf-8")
    assert firefox.default_profile(root) == root / "Profiles" / "a.default"


@pytest.mark.parametrize("text, words", [
    ("[InstallA]\nDefault=Profiles/a\n[InstallB]\nDefault=Profiles/b\n", "each Firefox installation"),
    ("[Profile0]\nPath=Profiles/a\n", "marks no profile"),
    ("[Profile0\nnot ini", "could not be read"),
])
def test_profiles_ini_that_names_no_one_profile_is_a_clear_error(tmp_path, text, words):
    (tmp_path / "profiles.ini").write_text(text, encoding="utf-8")
    with pytest.raises(inputs.InputError, match=words):
        firefox.default_profile(tmp_path)


def test_no_profiles_ini_says_firefox_has_no_profiles(tmp_path):
    with pytest.raises(inputs.InputError, match="has no profiles here"):
        firefox.default_profile(tmp_path)


@pytest.mark.parametrize("platform, env, tail", [
    ("darwin", {}, ("Library", "Application Support", "Firefox")),
    ("linux", {}, (".mozilla", "firefox")),
    ("win32", {"APPDATA": "C"}, ("C", "Mozilla", "Firefox")),
])
def test_where_firefox_keeps_its_profiles(tmp_path, platform, env, tail):
    root = firefox.profiles_root(platform, home=tmp_path, environ=env)
    assert root.parts[-len(tail):] == tail


# ------------------------------------------------------------------------------------------- the checks

def test_manifest_v2_is_not_flagged_for_firefox(tmp_path):
    xpi = write_xpi(tmp_path / "one.xpi", manifest(mv=2))
    staged = tmp_path / "staged"
    firefox.stage(xpi, staged)
    e = firefox.assess(xpi, staged)["extensions"][0]
    assert not any(s["id"] == "mv2" for s in e["signals"]) and e["manifest_version"] == 2
    assert e["id"] == NAMED and e["update_source"] == "addons.mozilla.org" and e["tier"] == "high"


def test_an_update_address_of_its_own_is_a_signal(tmp_path):
    xpi = write_xpi(tmp_path / "one.xpi", manifest(update_url="https://updates.example.com/notes.json"))
    staged = tmp_path / "staged"
    firefox.stage(xpi, staged)
    e = firefox.assess(xpi, staged)["extensions"][0]
    (signal,) = [s for s in e["signals"] if s["id"] == "update-url"]
    assert signal["detail"] == "gecko.update_url https://updates.example.com/notes.json"
    assert e["update_source"] == "its own server (gecko.update_url)"


def test_an_installed_file_whose_manifest_names_another_id_is_flagged(tmp_path):
    prof = make_profile(tmp_path / "ff", addons={NAMED: manifest(ext_id="other@example.com")})
    staged = tmp_path / "staged"
    firefox.stage(prof, staged)
    e = firefox.assess(prof, staged)["extensions"][0]
    assert e["signals"][0]["id"] == "identity" and "other@example.com" in e["signals"][0]["detail"]


def test_an_installed_extension_without_a_gecko_id_takes_its_files_name(tmp_path):
    prof = make_profile(tmp_path / "ff", addons={JETPACK: manifest(ext_id=None)})
    staged = tmp_path / "staged"
    firefox.stage(prof, staged)
    assert firefox.assess(prof, staged)["extensions"][0]["id"] == JETPACK


# ------------------------------------------------------------------------------------------- extensions.json

def test_turned_on_and_signed_state_come_from_extensions_json(tmp_path):
    state = [{"id": GUID, "active": True, "signedState": 2, "location": "app-profile"},
             {"id": NAMED, "active": False, "userDisabled": True, "signedState": 0, "location": "app-profile"},
             {"id": "formautofill@mozilla.org", "active": True, "signedState": None,
              "location": "app-builtin-addons"}]
    prof = make_profile(tmp_path / "ff", state=state)
    staged = tmp_path / "staged"
    firefox.stage(prof, staged)
    info = firefox.assess(prof, staged)
    by_id = {e["id"]: e["firefox"] for e in info["extensions"]}
    assert set(by_id) == {GUID, NAMED}  # the built-in add-on has no .xpi in the profile and is not listed
    assert by_id[GUID]["turned_on"] is True and by_id[GUID]["signed"] == "signed by Mozilla"
    assert by_id[NAMED]["turned_on"] is False and by_id[NAMED]["signed"] == "not signed"
    _, other = firefox.warnings(info)
    assert any("Firefox records it as not signed" in w for w in other)


def test_only_four_fields_are_kept_from_extensions_json():
    raw = json.dumps({"addons": [{"id": NAMED, "active": True, "signedState": 2, "location": "app-profile",
                                  "userDisabled": False, "path": "/Users/someone/secret", "sourceURI": "https://x",
                                  "defaultLocale": {"name": "x"}}]}).encode()
    assert firefox.parse_state(raw) == {NAMED: {"active": True, "user_disabled": False, "signed_state": 2,
                                                "location": "app-profile"}}


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b'{"addons": "x"}', b'{"addons": [{"id": 5}]}',
                                 b'{"addons": [{"id": "not an id"}]}', b"[" * 5000])
def test_an_odd_extensions_json_is_read_as_nothing(raw):
    assert firefox.parse_state(raw) == {}


def test_a_folder_of_xpis_without_extensions_json_says_state_was_not_read(tmp_path):
    folder = tmp_path / "extensions"
    write_xpi(folder / f"{NAMED}.xpi", manifest())
    write_xpi(folder / f"{GUID}.xpi", manifest(GUID))
    staged = tmp_path / "staged"
    firefox.stage(folder, staged)
    info = firefox.assess(folder, staged)
    assert not info["state_read"]
    assert any("turned on was not read" in w for w in firefox.warnings(info)[1])


# ------------------------------------------------------------------------------------------- known-bad list

def test_a_listed_firefox_extension_is_found(tmp_path, monkeypatch):
    listed = integrity.load_known_bad()
    listed["firefox_extensions"] = [{"id": NAMED, "name": "Example Notes", "versions": ["1.0"],
                                     "reference": "https://example.org/advisory", "note": "test entry"}]
    monkeypatch.setattr(integrity, "load_known_bad", lambda: listed)
    xpi = write_xpi(tmp_path / "one.xpi", manifest())
    assert run(tmp_path, "--path", str(xpi), "--fail-on", "malicious") == cli.EXIT_THRESHOLD
    assert assessment(tmp_path)["browser_extensions"]["extensions"][0]["known_bad"]["note"] == "test entry"


@pytest.mark.parametrize("ext_id, ok", [(NAMED, True), (GUID, True), (JETPACK, True), ("@short", True),
                                        ("no-at-sign", False), ("{not-a-guid}", False)])
def test_firefox_entries_in_the_known_bad_list_are_checked(ext_id, ok):
    data = {"schema": 1, "updated": "2026-12-08", "tools": {}, "actions": [],
            "firefox_extensions": [{"id": ext_id, "name": "x", "versions": ["*"], "reference": "r", "note": "n"}]}
    assert integrity._valid_known_bad(data) is ok


# ------------------------------------------------------------------------------------------- whole runs

def test_a_whole_run_on_a_profile(tmp_path):
    prof = make_profile(tmp_path / "ff")
    assert run(tmp_path, "--path", str(prof)) == cli.EXIT_OK
    a = assessment(tmp_path)
    be = a["browser_extensions"]
    assert be["family"] == "firefox" and be["state_read"] and len(be["extensions"]) == 2
    md = (tmp_path / "out" / "summary.md").read_text(encoding="utf-8")
    assert "Firefox still runs Manifest V2" in md and "Turned on" in md


def test_browser_firefox_reads_the_profile_firefox_opens(tmp_path, monkeypatch):
    root = tmp_path / "Firefox"
    real_profiles_ini(root)
    make_profile(root)
    monkeypatch.setattr(firefox, "profiles_root", lambda: root)
    assert run(tmp_path, "--browser", "firefox") == cli.EXIT_OK
    be = assessment(tmp_path)["browser_extensions"]
    assert be["browser"] == "Firefox" and len(be["extensions"]) == 2
    assert run(tmp_path, "--browser", "firefox", "--browser-extension", GUID) == cli.EXIT_OK
    (e,) = assessment(tmp_path)["browser_extensions"]["extensions"]
    assert e["id"] == GUID and e["firefox"]["turned_on"] is True


@pytest.mark.parametrize("args, words", [
    (["--browser", "firefox", "--browser-extension", "not-an-id"], "name@domain or a GUID"),
    (["--browser", "firefox", "--browser-extension", "missing@example.com"], "is not installed"),
])
def test_browser_firefox_misuse_is_a_usage_error(tmp_path, monkeypatch, capsys, args, words):
    root = tmp_path / "Firefox"
    real_profiles_ini(root)
    make_profile(root)
    monkeypatch.setattr(firefox, "profiles_root", lambda: root)
    assert run(tmp_path, *args) == cli.EXIT_USAGE
    assert words in capsys.readouterr().err and not (tmp_path / "out").exists()


def test_browser_firefox_without_firefox(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(firefox, "profiles_root", lambda: tmp_path / "nowhere")
    assert run(tmp_path, "--browser", "firefox") == cli.EXIT_USAGE
    assert "has no profiles here" in capsys.readouterr().err


def test_a_blocked_profiles_ini_is_not_taken_for_no_firefox(tmp_path, monkeypatch, capsys):
    root = tmp_path / "Firefox"
    real_profiles_ini(root)
    monkeypatch.setattr(firefox, "profiles_root", lambda: root)
    real = Path.read_text

    def read_text(self, *a, **kw):
        if self.name == "profiles.ini":
            raise PermissionError(1, "Operation not permitted", str(self))
        return real(self, *a, **kw)
    monkeypatch.setattr(Path, "read_text", read_text)
    assert run(tmp_path, "--browser", "firefox") == cli.EXIT_USAGE
    assert "could not be read: permission denied" in capsys.readouterr().err


def test_compare_with_an_older_xpi_finds_the_drift(tmp_path):
    old = write_xpi(tmp_path / "old.xpi", manifest(hosts=("https://*.example.com/*",), version="1.0"))
    new = write_xpi(tmp_path / "new.xpi", manifest(hosts=("https://*.example.com/*", "<all_urls>"), version="1.1"))
    code = run(tmp_path, "--path", str(new), "--compare-with", str(old), "--fail-on", "permission-drift")
    assert code == cli.EXIT_THRESHOLD
    ch = assessment(tmp_path)["browser_extensions"]["changes"]
    assert [p["name"] for p in ch["permissions_added"]] == ["<all_urls>"]


# ------------------------------------------------------------------------------------------- Mozilla's signature

def _signed_xpi(tmp_path, monkeypatch, ext_id=NAMED, cn=NAMED, **kw) -> Path:
    pytest.importorskip("cryptography")
    from .xpisigner import Pki, pinned, sign

    pki = Pki()
    pinned(monkeypatch, pki)
    files = {"manifest.json": json.dumps(manifest(ext_id)).encode(), "bg.js": b"console.log(1);\n"}
    p = tmp_path / "signed.xpi"
    p.write_bytes(sign(files, pki, cn, **kw))
    return p


def test_a_signed_xpi_reports_its_signature(tmp_path, monkeypatch):
    xpi = _signed_xpi(tmp_path, monkeypatch)
    assert run(tmp_path, "--path", str(xpi)) == cli.EXIT_OK
    a = assessment(tmp_path)
    sig = a["browser_extensions"]["extensions"][0]["firefox"]["signature"]
    assert sig["status"] == "verified" and sig["state"] == "signed"
    md = (tmp_path / "out" / "summary.md").read_text(encoding="utf-8")
    assert "Mozilla signature" in md and "verified: signed by Mozilla" in md
    assert not any("SIGNATURE" in w for w in a["warnings"])


def test_a_changed_xpi_leads_the_report(tmp_path, monkeypatch):
    xpi = _signed_xpi(tmp_path, monkeypatch, tamper={"bg.js": b"evil();\n"})
    assert run(tmp_path, "--path", str(xpi)) == cli.EXIT_OK
    w = assessment(tmp_path)["warnings"]
    assert w[0].startswith("MOZILLA SIGNATURE DOES NOT VERIFY") and "bg.js was changed after signing" in w[0]


def test_without_a_gecko_id_the_certificate_names_the_extension(tmp_path, monkeypatch):
    listed = integrity.load_known_bad()
    listed["firefox_extensions"] = [{"id": "signed-only@example.com", "name": "x", "versions": ["*"],
                                     "reference": "https://example.org", "note": "listed by its signed ID"}]
    monkeypatch.setattr(integrity, "load_known_bad", lambda: listed)
    xpi = _signed_xpi(tmp_path, monkeypatch, ext_id=None, cn="signed-only@example.com")
    assert run(tmp_path, "--path", str(xpi), "--fail-on", "malicious") == cli.EXIT_THRESHOLD
    e = assessment(tmp_path)["browser_extensions"]["extensions"][0]
    assert e["id"] == "signed-only@example.com" and e["known_bad"]


def test_an_unsigned_xpi_says_so(tmp_path):
    xpi = write_xpi(tmp_path / "one.xpi", manifest())
    assert run(tmp_path, "--path", str(xpi)) == cli.EXIT_OK
    assert any("it is not signed" in w for w in assessment(tmp_path)["warnings"])


# ------------------------------------------------------------------------------------------- the review (8 Dec)

def test_review_two_xpi_names_differing_only_in_case_are_refused(tmp_path):
    """Review 3: a@x.xpi and a@x.XPI were unpacked into one folder, mixing their files."""
    folder = tmp_path / "extensions"
    write_xpi(folder / "a@x.xpi", manifest("a@x"))
    write_xpi(folder / "a@x.XPI", manifest("a@x"))
    if len(list(folder.iterdir())) < 2:
        pytest.skip("this file system does not tell names apart by case")
    with pytest.raises(inputs.InputError, match="differ only in case"):
        firefox.stage(folder, tmp_path / "staged")


def test_review_a_folder_holding_firefox_and_safari_extensions_is_refused(tmp_path, capsys):
    """Review 3: staging took the Firefox extensions and the assessment the Safari ones, so one kind was lost."""
    from .test_safari import make_app, web_ext

    both = tmp_path / "both"
    write_xpi(both / "extensions" / f"{NAMED}.xpi", manifest())
    (both / "extensions.json").write_text('{"addons": []}', encoding="utf-8")
    make_app(both, extensions=(web_ext(),))
    assert run(tmp_path, "--path", str(both)) == cli.EXIT_USAGE
    assert "both Firefox and Safari extensions" in capsys.readouterr().err


def test_review_signed_state_minus_2_is_named_broken():
    """Review 4: AddonManager's SIGNEDSTATE_BROKEN is -2; it was shown as a bare number."""
    assert firefox.signed_words(-2) == "signed, but the signature is broken"

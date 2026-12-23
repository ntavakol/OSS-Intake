"""Installed extensions against the store-signed _metadata/verified_contents.json (extverify.py). Every extension here
is made up, and test keys stand in for the stores'."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from oss_intake import browserext, extverify, jsonsafe

from .crxsigner import rsa_key, spki
from .verifiedsigner import payload, root_hash, sign_folder, sign_payload, write_metadata

ID, OTHER_ID = "a" * 32, "b" * 32
MANIFEST = {"manifest_version": 3, "name": "Example helper", "version": "1.0.0",
            "background": {"service_worker": "bg.js"}, "icons": {"16": "/img/icon.png"},
            "action": {"default_icon": {"16": "img/action.png"}, "default_popup": "popup.html"}}
FILES = {"bg.js": b"console.log(1);\n", "popup.html": b"<p>hello</p>\n", "lib/util.js": b"let x;\n", "empty.txt": b"",
         "data.bin": bytes(range(256)) * 40, "img/icon.png": b"icon", "img/action.png": b"action",
         "img/photo.png": b"photo", "_locales/en/messages.json": b"{}"}


@pytest.fixture(scope="module")
def keys():
    return {"store": rsa_key(), "brave": rsa_key(), "other": rsa_key()}


@pytest.fixture(autouse=True)
def pinned(monkeypatch, keys):
    monkeypatch.setattr(extverify, "STORE_KEYS", (("the Chrome Web Store", spki(keys["store"])),
                                                  ("Brave", spki(keys["brave"]))))


@pytest.fixture
def ext(tmp_path, keys) -> Path:
    """A signed extension, as installed: Extensions/<id>/<version>_0."""
    folder = tmp_path / "Extensions" / ID / "1.0.0_0"
    for name, data in {**FILES, "manifest.json": json.dumps(MANIFEST).encode()}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
    sign_folder(folder, keys["store"], ID, "1.0.0")
    return folder


def check(folder: Path, ext_id: str = ID, version: str = "1.0.0", from_store: bool = True, **more) -> dict:
    data, _ = browserext.read_manifest(folder)
    return extverify.check(folder, data, ext_id, version, from_store, more.pop("budget", [10**9]), **more)


# ------------------------------------------------------------------------------------------- results

def test_an_untouched_extension_is_verified(ext):
    r = check(ext)
    assert r["status"] == "verified" and r["signed_by"] == "the Chrome Web Store"
    assert not r["changed"] and not r["missing"] and not r["added"]
    assert r["matched"] == 6  # bg.js, popup.html, util.js, empty.txt, data.bin, photo.png


def test_what_the_browser_rewrites_is_named_as_not_covered_and_never_as_changed(ext):
    for name in ("manifest.json", "img/icon.png", "img/action.png", "_locales/en/messages.json"):
        p = ext / name
        p.write_bytes(p.read_bytes() + b"\n")
    r = check(ext)
    assert r["status"] == "verified"
    assert r["not_covered"] == ["_locales/en/messages.json", "img/action.png", "img/icon.png", "manifest.json"]


def test_the_browsers_own_metadata_is_not_an_added_file(ext):
    (ext / "_metadata" / "computed_hashes.json").write_text("{}", encoding="utf-8")
    (ext / "_metadata" / "generated_indexed_rulesets").mkdir()
    (ext / "_metadata" / "generated_indexed_rulesets" / "_ruleset1").write_bytes(b"x")
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 0


def test_code_hidden_in_the_metadata_folder_is_an_added_file(ext):
    (ext / "_metadata" / "evil.js").write_text("x", encoding="utf-8")
    assert check(ext)["added"] == ["_metadata/evil.js"]


@pytest.mark.parametrize("name", ["bg.js", "data.bin", "empty.txt", "img/photo.png"])
def test_a_changed_file(ext, name):
    p = ext / name
    p.write_bytes(p.read_bytes() + b" ")
    r = check(ext)
    assert r["status"] == "modified" and r["changed"] == [name] and not r["missing"]


def test_a_missing_file(ext):
    (ext / "lib" / "util.js").unlink()
    r = check(ext)
    assert r["status"] == "modified" and r["missing"] == ["lib/util.js"] and not r["changed"]


@pytest.mark.parametrize("name", ["evil.js", "page.html", "lib/x.wasm", "lib/m.mjs"])
def test_an_added_script_or_page(ext, name):
    (ext / name).write_bytes(b"x")
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [name]


@pytest.mark.parametrize("extra", [
    {"background": {"service_worker": "./payload.dat"}},
    {"content_scripts": [{"matches": ["https://example.com/*"], "css": ["payload.dat"]}]},
    {"declarative_net_request": {"rule_resources": [{"id": "r", "enabled": True, "path": "/payload.dat"}]}},
])
def test_an_added_file_the_manifest_loads_counts_whatever_its_name(ext, extra):
    (ext / "payload.dat").write_bytes(b"x")
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["payload.dat"]
    (ext / "manifest.json").write_text(json.dumps({**MANIFEST, **extra}), encoding="utf-8")
    assert check(ext)["added"] == ["payload.dat"]


def test_a_harmless_extra_file_is_only_counted(ext):
    (ext / ".DS_Store").write_bytes(b"x")
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 1


def test_a_script_named_as_an_icon_is_still_checked(ext):
    """Chrome checks scripts and pages before it skips images, so naming one as an icon hides nothing."""
    (ext / "manifest.json").write_text(json.dumps({**MANIFEST, "icons": {"16": "lib/util.js"}}), encoding="utf-8")
    (ext / "lib" / "util.js").write_bytes(b"evil")
    assert check(ext)["changed"] == ["lib/util.js"]


# Every path the manifest loads must be a regular file the walk finds (not behind a link), listed, and matching.
# Review of 0.27.0: each of these was "verified".

def _loads(ext: Path, **extra) -> None:
    (ext / "manifest.json").write_text(json.dumps({**MANIFEST, **extra}), encoding="utf-8")


def _script(name: str) -> dict:
    return {"content_scripts": [{"matches": ["https://example.com/*"], "js": [name]}]}


def test_code_loaded_through_a_linked_folder_inside_the_extension_is_a_finding(ext):
    (ext / "img" / "evil.txt").write_bytes(b"alert(1)")
    _link(ext / "alias", Path("img"), folder=True)
    _loads(ext, **_script("alias/evil.txt"))
    r = check(ext)
    assert r["status"] == "modified" and r["changed"] == ["alias/evil.txt"]


@pytest.mark.parametrize("name", ["evil?x.txt", "evil#x.txt", "lib/a?b#c.js"])
@pytest.mark.parametrize("key", ["content_scripts", "background.scripts"])
def test_question_marks_and_hashes_are_part_of_a_loaded_file_name(ext, name, key):
    """Content scripts are file names in Chromium (Extension::GetResource), not URLs; background scripts are file names
    too, and also URLs through the generated background page."""
    try:
        (ext / name).write_bytes(b"alert(1)")
    except OSError:
        pytest.skip("this file system does not allow the name")
    _loads(ext, **(_script(name) if key == "content_scripts" else {"background": {"scripts": [name]}}))
    r = check(ext)
    url_file = [] if key == "content_scripts" else [name.split("?")[0].split("#")[0]]  # its <script src> path
    assert r["status"] == "modified" and r["added"] == [name, *url_file]


def test_the_generated_background_page_loads_each_script_by_its_url_path_too(ext, keys):
    """Chromium writes <script src="ENTRY"> for each background script (GenerateBackgroundPageContents), so an entry
    is also a URL: p%41.txt loads pA.txt. Both the name as written and the URL's path must pass."""
    (ext / "p%41.txt").write_bytes(b"listed")
    sign_folder(ext, keys["store"], ID, "1.0.0")
    (ext / "pA.txt").write_bytes(b"alert(1)")
    _loads(ext, background={"scripts": ["p%41.txt"]})
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["pA.txt"]


def test_an_unlisted_svg_the_extension_exposes_cannot_run_an_unlisted_text_file(ext):
    """Extension resources are served without X-Content-Type-Options: nosniff (BuildHttpHeaders), and Blink runs a
    classic script served as text/plain (AllowedByNosniff, kLaxForElement), so y.txt runs inside x.svg."""
    (ext / "x.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"><script href="y.txt"/></svg>', encoding="utf-8")
    (ext / "y.txt").write_text("alert(1)", encoding="utf-8")
    _loads(ext, web_accessible_resources=[{"resources": ["x.svg"], "matches": ["<all_urls>"]}])
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["x.svg", "y.txt"]


@pytest.mark.parametrize("name", ["notes.txt", "data.json", "lib/payload", "img/x.svg", ".DS_Store.txt",
                                  "Cached Theme.pak", "lib/Cached Theme.pak", "._util.js", "lib/._x.svg"])
def test_any_unlisted_file_is_a_finding(ext, name):
    """A script tag runs a file whatever its name, so an unlisted file is not harmless because of its extension."""
    (ext / name).parent.mkdir(parents=True, exist_ok=True)
    (ext / name).write_bytes(b"alert(1)")
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [name] and r["other_files"] == 0


@pytest.mark.parametrize("name", [".DS_Store", "lib/.DS_Store", "Thumbs.db", "lib/desktop.ini", "img/deep/Thumbs.db"])
def test_files_the_operating_system_leaves_are_only_counted(ext, name):
    (ext / name).parent.mkdir(parents=True, exist_ok=True)
    (ext / name).write_bytes(b"x")
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 1


def test_a_themes_cached_pack_is_only_counted(ext):
    (ext / "Cached Theme.pak").write_bytes(b"x")
    _loads(ext, theme={"colors": {"frame": [0, 0, 0]}})
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 1


def test_a_cached_pack_below_a_themes_root_is_a_finding(ext):
    (ext / "lib" / "Cached Theme.pak").write_bytes(b"x")
    _loads(ext, theme={"colors": {"frame": [0, 0, 0]}})
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["lib/Cached Theme.pak"]


@pytest.mark.parametrize("name", [".DS_Store", "lib/desktop.ini", "Thumbs.db"])
def test_a_system_file_name_the_manifest_loads_is_still_checked(ext, name):
    (ext / name).parent.mkdir(parents=True, exist_ok=True)
    (ext / name).write_bytes(b"alert(1)")
    _loads(ext, **_script(name))
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [name] and r["other_files"] == 0


def test_an_apple_double_name_listed_in_web_accessible_resources_is_a_finding(ext):
    svg = '<svg xmlns="http://www.w3.org/2000/svg"><script href="y.txt"/></svg>'
    (ext / "._x.svg").write_text(svg, encoding="utf-8")
    _loads(ext, web_accessible_resources=[{"resources": ["._x.svg"], "matches": ["<all_urls>"]}])
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["._x.svg"]


@pytest.mark.parametrize("war", [
    [{"resources": ["*"], "matches": ["<all_urls>"]}],
    [{"resources": ["/lib/*"], "matches": ["<all_urls>"]}],
    [{"resources": ["img/x.png", "l?b/.DS_*"], "extension_ids": ["*"]}],
    ["lib/.DS_Store"],  # manifest version 2: a list of strings
])
def test_a_system_file_name_matched_by_web_accessible_resources_is_a_finding(ext, war):
    (ext / "lib" / ".DS_Store").write_bytes(b"alert(1)")
    _loads(ext, web_accessible_resources=war)
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == ["lib/.DS_Store"] and r["other_files"] == 0


def test_web_accessible_resources_that_match_nothing_leave_system_files_counted(ext):
    (ext / "lib" / ".DS_Store").write_bytes(b"x")
    _loads(ext, web_accessible_resources=[{"resources": ["img/*", "lib/*.png", "*.DS_Storex", "lib"],
                                           "matches": ["<all_urls>"]}, "x", 5, {"resources": "lib/.DS_Store?"}])
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 1


@pytest.mark.parametrize(("pattern", "name", "hit"), [
    ("*", "a/b/c", True), ("a/*", "a/b/c", True), ("a*c", "abc", True), ("a*c", "abd", False),
    ("?b", "ab", True), ("?b", "b", False), ("a**b", "ab", True), ("*a*a*a*b", "a" * 3000, False),
    ("", "", True), ("", "a", False), ("abc", "ab", False), ("a*", "a", True), ("*", "", True),
    ("lib/*", "lib/", True), ("a*?", "a", False),
])
def test_glob(pattern, name, hit):
    assert extverify._glob(pattern, name) is hit


@pytest.mark.parametrize("name", ["_metadata/computed_hashes.json", "_metadata/generated_indexed_rulesets/_ruleset1"])
def test_a_file_the_manifest_loads_gets_no_exemption_as_the_browsers_own(ext, name):
    (ext / name).parent.mkdir(parents=True, exist_ok=True)
    (ext / name).write_bytes(b"alert(1)")
    _loads(ext, **_script(name))
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [name]


@pytest.mark.parametrize("extra", [_script("ghost.js"), {"background": {"service_worker": "ghost.js"}},
                                   {"options_page": "ghost.html?x=1"}])
def test_a_loaded_path_that_does_not_exist_is_a_finding(ext, extra):
    _loads(ext, **extra)
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [r["added"][0]] and r["added"][0].startswith("ghost.")


@pytest.mark.parametrize("name, result", [("img/icon.png", "changed"), ("_locales/en/messages.json", "changed"),
                                          ("manifest.json", "changed")])
def test_a_loaded_file_gets_no_exemption_as_one_the_browser_rewrites(ext, name, result):
    """Icons, _locales messages and manifest.json are not covered, unless the manifest loads them as code."""
    (ext / name).write_bytes((ext / name).read_bytes() + b"\nalert(1)")
    _loads(ext, **_script(name))
    r = check(ext)
    assert r["status"] == "modified" and r[result] == [name]


# The browser rewrites icons, theme images, _locales messages and manifest.json, so a listed one is not compared. An
# unlisted one was never the store's: it is a finding like any other unlisted file.

@pytest.mark.parametrize(("name", "extra"), [
    ("img/new.png", {"icons": {"16": "/img/icon.png", "48": "img/new.png"}}),
    ("img/act2.png", {"action": {"default_icon": {"32": "img/act2.png"}, "default_popup": "popup.html"}}),
    ("img/frame.png", {"theme": {"images": {"theme_frame": "img/frame.png"}}}),
    ("_locales/zz/messages.json", {}),
])
def test_an_unlisted_file_the_browser_would_rewrite_is_a_finding(ext, name, extra):
    (ext / name).parent.mkdir(parents=True, exist_ok=True)
    (ext / name).write_bytes(b"alert(1)")
    _loads(ext, **extra)
    r = check(ext)
    assert r["status"] == "modified" and r["added"] == [name] and name not in r["not_covered"]


def test_an_unlisted_manifest_is_a_finding(tmp_path, keys):
    folder = tmp_path / "Extensions" / ID / "1.0.0_0"
    for name, data in FILES.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
    sign_folder(folder, keys["store"], ID, "1.0.0")  # the list names no manifest.json
    (folder / "manifest.json").write_text(json.dumps(MANIFEST), encoding="utf-8")
    r = check(folder)
    assert r["status"] == "modified" and r["added"] == ["manifest.json"]


def test_a_system_file_name_the_manifest_declares_as_an_icon_is_only_counted(ext):
    (ext / "img" / ".DS_Store").write_bytes(b"x")
    _loads(ext, icons={"16": "/img/icon.png", "48": "img/.DS_Store"})
    r = check(ext)
    assert r["status"] == "verified" and r["other_files"] == 1 and "img/.DS_Store" not in r["not_covered"]


def test_a_loaded_folder_is_a_finding(ext):
    _loads(ext, **_script("lib"))
    assert check(ext)["status"] == "modified"


@pytest.mark.parametrize("extra", [
    {"action": {"default_popup": "popup.html?mode=small#top"}},
    {"background": {"service_worker": "/b%67.js?v=2"}},
    {"options_ui": {"page": "./popup.html#general"}},
    {"sandbox": {"pages": ["sandbox/*.html", "missing.html"]}},
])
def test_pages_are_urls_and_sandbox_pages_are_patterns_so_an_untouched_extension_is_verified(ext, extra):
    """Pages and the service worker are URLs in Chromium (Extension::GetResourceURL): the file is the URL's path,
    with %xx decoded and ?query and #fragment dropped. Sandbox pages are URL patterns, not files it loads."""
    _loads(ext, **extra)
    assert check(ext)["status"] == "verified"


def _listed_then_removed(tmp_path: Path, key, names: list[str], **manifest) -> Path:
    folder = tmp_path / "Extensions" / ID / "1.0.0_0"
    folder.mkdir(parents=True)
    for n in ["bg.js", "popup.html", *names]:  # the files MANIFEST loads
        (folder / n).parent.mkdir(parents=True, exist_ok=True)
        (folder / n).write_bytes(b"x")
    (folder / "manifest.json").write_text(json.dumps({**MANIFEST, **manifest}), encoding="utf-8")
    sign_folder(folder, key, ID, "1.0.0")
    for n in names:
        (folder / n).unlink()
    return folder


@pytest.mark.parametrize("name", ["tools/helper.exe", "SETUP.EXE", ".exe"])
def test_a_listed_exe_is_never_unpacked_so_it_is_not_missing(tmp_path, keys, name):
    """Chromium unpacks a CRX through ZipFileInstaller, whose ShouldExtractFile skips .exe files."""
    r = check(_listed_then_removed(tmp_path, keys["store"], [name]))
    assert r["status"] == "verified" and not r["missing"]


def test_a_theme_unpacks_only_images_json_and_names_without_an_extension(tmp_path, keys):
    folder = _listed_then_removed(tmp_path, keys["store"], ["notes.txt", "x.js", "img/sky.PNG"], theme={})
    r = check(folder)
    assert r["status"] == "modified" and r["missing"] == ["img/sky.PNG"] and not r["added"]


def test_a_listed_exe_the_manifest_loads_is_still_missing(tmp_path, keys):
    r = check(_listed_then_removed(tmp_path, keys["store"], ["helper.exe"], **_script("helper.exe")))
    assert r["status"] == "modified" and "helper.exe" in r["missing"] + r["added"]


def test_several_results_at_once_and_long_lists_are_cut(ext, monkeypatch):
    monkeypatch.setattr(extverify, "MAX_NAMES", 2)
    (ext / "bg.js").write_bytes(b"evil")
    (ext / "lib" / "util.js").unlink()
    for i in range(5):
        (ext / f"evil{i}.js").write_bytes(b"x")
    r = check(ext)
    assert r["changed"] == ["bg.js"] and r["missing"] == ["lib/util.js"]
    assert len(r["added"]) == 2 and r["added_total"] == 5


# ------------------------------------------------------------------------------------------- signature and identity

def test_a_signature_by_another_key_is_invalid_for_a_web_store_extension(ext, keys):
    sign_folder(ext, keys["other"], ID, "1.0.0")
    r = check(ext)
    assert r["status"] == "invalid" and "does not verify" in r["detail"]


def test_a_signature_by_another_key_is_not_checked_for_any_other_source(ext, keys):
    """Edge Add-ons files carry a "webstore" signature by a key no source names: never reported as invalid."""
    sign_folder(ext, keys["other"], ID, "1.0.0")
    (ext / "bg.js").write_bytes(b"changed")
    assert check(ext, from_store=False)["status"] == "not_checked"


def test_a_pinned_key_decides_whatever_the_source(ext, keys):
    assert check(ext, from_store=False)["status"] == "verified"
    sign_folder(ext, keys["brave"], ID, "1.0.0")
    assert check(ext)["signed_by"] == "Brave"


def test_a_payload_changed_after_signing_is_invalid(ext, keys):
    doc = sign_payload(json.dumps(payload({}, ID, "1.0.0")).encode(), keys["store"])
    doc[0]["signed_content"]["payload"] = sign_payload(b"{}", keys["store"])[0]["signed_content"]["payload"]
    write_metadata(ext, doc)
    assert check(ext)["status"] == "invalid"


def test_only_the_webstore_signature_counts(ext, keys):
    body = json.dumps(payload({}, ID, "1.0.0")).encode()
    write_metadata(ext, sign_payload(body, keys["store"], kid="somebody"))
    assert check(ext)["status"] == "invalid"
    assert check(ext, from_store=False)["status"] == "not_checked"


@pytest.mark.parametrize("item_id, version", [(OTHER_ID, "1.0.0"), (ID, "1.0.1"), ("short", "1.0.0"), (ID, "x")])
def test_a_file_for_another_extension_or_version_is_invalid(ext, keys, item_id, version):
    sign_folder(ext, keys["store"], item_id, version)
    assert check(ext)["status"] == "invalid"
    assert check(ext, from_store=False)["status"] == "invalid"  # a pinned key signed it, so its source is known


def test_versions_compare_as_chromium_compares_them(ext, keys):
    sign_folder(ext, keys["store"], ID, "1.0")
    assert check(ext)["status"] == "verified"


def test_a_folder_with_no_id_is_checked_and_says_which_id_was_signed(ext):
    r = check(ext, ext_id="")
    assert r["status"] == "verified" and ID in r["detail"]


@pytest.mark.parametrize("from_store", [True, False])
def test_no_metadata_is_not_checked_never_modified(ext, from_store):
    (ext / "_metadata" / "verified_contents.json").unlink()
    (ext / "bg.js").write_bytes(b"changed")
    r = check(ext, from_store=from_store)
    assert r["status"] == "not_checked" and r["no_file"] and r["from_store"] is from_store


def test_without_the_extra_it_is_not_checked(ext, monkeypatch):
    from oss_intake import crxsign

    monkeypatch.setattr(crxsign, "_crypto", lambda: None)
    r = check(ext)
    assert r["status"] == "not_checked" and "signatures extra" in r["detail"]


def test_the_real_keys_are_pinned(monkeypatch):
    """The SHA-256 of each key's bytes, from a machine comparison with Chromium's and Brave's source."""
    monkeypatch.undo()
    import hashlib

    assert {n: hashlib.sha256(k).hexdigest() for n, k in extverify.STORE_KEYS} == extverify.STORE_KEY_SHA256
    assert set(extverify.STORE_KEY_SHA256) == {"the Chrome Web Store", "Brave"}


REAL = Path(__file__).parent / "fixtures" / "real" / "chrome-verified_contents.json"
REAL_SHA256 = "f095a19830801fab03fcfdf99d65f078ee8d5c42ebc656001d456c00fe95bd71"
REAL_ID, REAL_VERSION = "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "1.113.1"


def test_a_real_file_is_signed_by_the_pinned_chrome_key(monkeypatch):
    """Google Docs Offline's own file, unedited: the pinned key, the signed text and the payload's shape are real."""
    import hashlib

    from oss_intake import crxsign

    monkeypatch.undo()
    raw = REAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == REAL_SHA256
    signed, signature, body = extverify.parse_file(raw)
    listing = extverify.parse_payload(body)
    assert (listing["item_id"], listing["item_version"]) == (REAL_ID, REAL_VERSION)
    assert listing["block_size"] == 4096 and "service_worker_bin_prod.js" in dict(listing["files"])
    assert extverify._signer(signed, signature, crxsign._crypto()) == "the Chrome Web Store"
    assert extverify._signer(signed + b"x", signature, crxsign._crypto()) is None


def test_a_real_file_is_refused_for_another_extension_or_version(tmp_path, monkeypatch):
    monkeypatch.undo()
    (tmp_path / "_metadata").mkdir()
    (tmp_path / "_metadata" / "verified_contents.json").write_bytes(REAL.read_bytes())
    (tmp_path / "manifest.json").write_text(json.dumps({**MANIFEST, "version": REAL_VERSION}), encoding="utf-8")
    other_id, other_version = check(tmp_path, ID, REAL_VERSION), check(tmp_path, REAL_ID, "1.113.2")
    assert other_id["status"] == "invalid" and "another extension" in other_id["detail"]
    assert other_version["status"] == "invalid" and "signed for version 1.113.1" in other_version["detail"]
    r = check(tmp_path, REAL_ID, REAL_VERSION)  # the right extension, with none of its files here
    assert r["status"] == "modified" and "service_worker_bin_prod.js" in r["missing"]


# ------------------------------------------------------------------------------------------- the tree hash

@pytest.mark.parametrize("size", [0, 1, 4095, 4096, 4097, 128 * 4096, 128 * 4096 + 1])
def test_tree_hash_sizes(tmp_path, size):
    data = (b"0123456789abcdef" * (size // 16 + 1))[:size]
    p = tmp_path / "f"
    p.write_bytes(data)
    assert extverify.tree_hash(p, 4096) == root_hash(data)


def test_tree_hash_is_chromiums_for_the_cases_worked_by_hand(tmp_path):
    import hashlib

    p = tmp_path / "f"
    p.write_bytes(b"")
    assert extverify.tree_hash(p, 4096) == hashlib.sha256(b"").digest()
    p.write_bytes(b"a" * 4096 + b"b")
    leaves = hashlib.sha256(b"a" * 4096).digest() + hashlib.sha256(b"b").digest()
    assert extverify.tree_hash(p, 4096) == hashlib.sha256(leaves).digest()


def test_the_block_size_comes_from_the_payload(ext, keys):
    sign_folder(ext, keys["store"], ID, "1.0.0", block=1024)
    assert check(ext)["status"] == "verified"


# ------------------------------------------------------------------------------------------- names

def _renamed_listing(ext, keys):
    listed = {**FILES, "manifest.json": json.dumps(MANIFEST).encode()}
    files = {("BG.js" if n == "bg.js" else n): d for n, d in listed.items()}
    write_metadata(ext, sign_payload(json.dumps(payload(files, ID, "1.0.0")).encode(), keys["store"]))


@pytest.mark.parametrize("platform, status", [("darwin", "verified"), ("win32", "verified"), ("linux", "modified")])
def test_case_is_ignored_only_where_chromium_ignores_it(ext, keys, platform, status):
    _renamed_listing(ext, keys)
    assert check(ext, platform=platform)["status"] == status


def test_a_path_listed_twice_matches_either_hash(ext, keys):
    body = payload({**FILES, "manifest.json": json.dumps(MANIFEST).encode()}, ID, "1.0.0")
    files = body["content_hashes"][0]["files"]
    files.insert(0, {"path": "bg.js", "root_hash": files[1]["root_hash"]})
    write_metadata(ext, sign_payload(json.dumps(body).encode(), keys["store"]))
    assert check(ext)["status"] == "verified"


@pytest.mark.parametrize("name", ["../outside.js", "/etc/hosts", "lib/../../outside.js", "a//b", "", "x\x00y"])
def test_listed_names_that_leave_the_folder_are_never_opened(ext, keys, name, monkeypatch):
    outside = ext.parent / "outside.js"
    outside.write_bytes(b"outside")
    opened = []
    real = extverify.tree_hash
    monkeypatch.setattr(extverify, "tree_hash", lambda p, b: opened.append(Path(p)) or real(p, b))
    write_metadata(ext, sign_payload(json.dumps(payload({**FILES, "manifest.json": json.dumps(MANIFEST).encode(),
                                                         name: b"outside"}, ID, "1.0.0")).encode(),
                                     keys["store"]))
    r = check(ext)
    assert r["status"] == "verified" and r["unusable_names"] == 1
    assert opened and all(ext in p.parents for p in opened)


# ------------------------------------------------------------------------------------------- hostile input

def _link(link: Path, target: Path, folder: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=folder)
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow symbolic links")


def test_a_link_in_place_of_a_file_is_changed_even_to_the_same_bytes(ext, tmp_path):
    (tmp_path / "copy.js").write_bytes(FILES["bg.js"])
    (ext / "bg.js").unlink()
    _link(ext / "bg.js", tmp_path / "copy.js")
    assert check(ext)["changed"] == ["bg.js"]


def test_a_linked_folder_is_not_followed(ext, tmp_path):
    (ext / "lib").rename(tmp_path / "lib")
    _link(ext / "lib", tmp_path / "lib", folder=True)
    r = check(ext)
    assert r["status"] == "modified" and r["changed"] == ["lib/util.js"]


def test_linked_metadata_is_not_read(ext, tmp_path):
    (ext / "_metadata").rename(tmp_path / "meta")
    _link(ext / "_metadata", tmp_path / "meta", folder=True)
    assert check(ext)["status"] == "not_checked"


@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe\x00", b"[]", b"{}", b"[1]",
                                 b'[{"description": "treehash per file"}]',
                                 b'[{"description": "treehash per file", "signed_content": {"payload": 1}}]',
                                 b"[" * 5000 + b"]" * 5000, b'"\\ud800"'])
def test_a_malformed_file_is_invalid_not_a_crash(ext, raw):
    (ext / "_metadata" / "verified_contents.json").write_bytes(raw)
    assert check(ext)["status"] == "invalid"
    assert check(ext, from_store=False)["status"] == "not_checked"


def _hashes(**changes) -> dict:
    body = payload(FILES, ID, "1.0.0")
    body["content_hashes"][0].update(changes)
    return body


@pytest.mark.parametrize("body, status", [
    ([], "invalid"), ({}, "invalid"), (_hashes(files="x"), "invalid"), (_hashes(files=[1]), "invalid"),
    (_hashes(files=[{"path": "a", "root_hash": "a+b/"}]), "invalid"), (_hashes(block_size=4096.0), "invalid"),
    (_hashes(block_size=True, hash_block_size=True), "invalid"), (_hashes(block_size=8192), "invalid"),
    (_hashes(block_size=0, hash_block_size=0), "invalid"), (_hashes(block_size=100, hash_block_size=100), "invalid"),
    (_hashes(block_size=2**40, hash_block_size=2**40), "not_checked"), (_hashes(format="other"), "not_checked"),
])
def test_a_signed_payload_of_the_wrong_shape(ext, keys, body, status):
    write_metadata(ext, sign_payload(json.dumps(body).encode(), keys["store"]))
    assert check(ext)["status"] == status


def test_a_payload_that_is_nested_too_deep(ext, keys):
    deep = b"[" * (jsonsafe.MAX_DEPTH + 1) + b"]" * (jsonsafe.MAX_DEPTH + 1)
    write_metadata(ext, sign_payload(deep, keys["store"]))
    assert check(ext)["status"] == "invalid"


def test_limits_give_not_checked_never_verified(ext, monkeypatch):
    assert check(ext, budget=[100])["status"] == "not_checked"
    with monkeypatch.context() as m:
        m.setattr(extverify, "MAX_FILE_BYTES", 10)
        assert check(ext)["status"] == "not_checked"
    with monkeypatch.context() as m:
        m.setattr(extverify, "MAX_FILES", 3)
        assert check(ext)["status"] == "not_checked"


def test_a_change_found_before_a_limit_is_still_reported(ext):
    (ext / "bg.js").write_bytes(b"evil")
    r = check(ext, budget=[50])
    assert r["status"] == "modified" and r["changed"] == ["bg.js"] and "not every file" in r["detail"]


def test_nothing_is_written(ext):
    before = {p: p.stat().st_mtime_ns for p in ext.rglob("*")}
    check(ext)
    assert {p: p.stat().st_mtime_ns for p in ext.rglob("*")} == before


# ------------------------------------------------------------------------------------------- in the reports

STORE_URL = "https://clients2.google.com/service/update2/crx"
EDGE_URL = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"


def install(tmp_path: Path, key, ext_id: str = ID, **manifest) -> Path:
    """An extension in a profile under tmp_path, signed as installed (update_url: the Chrome Web Store's)."""
    folder = tmp_path / "Default" / "Extensions" / ext_id / "1.0.0_0"
    data = {**MANIFEST, "update_url": STORE_URL, **manifest}
    for name, raw in {**FILES, "manifest.json": json.dumps(data).encode()}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(raw)
    sign_folder(folder, key, ext_id, "1.0.0")
    return folder


def scan(tmp_path: Path, *args, path: Path | None = None) -> tuple[dict, str, str]:
    """(assessment.json, summary.md, report.html) of a scan of the profile."""
    from .test_browserext import run

    assert run(tmp_path, "--path", str(path or tmp_path / "Default"), "--formats", "json,md,html", *args) == 0
    out = tmp_path / "out"
    a, md, html = ((out / n).read_text(encoding="utf-8") for n in ("assessment.json", "summary.md", "report.html"))
    return json.loads(a), md.replace("\\", ""), html


def file_checks(a: dict) -> dict[str, str]:
    return {e["id"]: e["file_check"]["status"] for e in a["browser_extensions"]["extensions"]}


def test_a_changed_extension_leads_the_report(tmp_path, keys):
    folder = install(tmp_path, keys["store"])
    (folder / "bg.js").write_bytes(b"changed")
    (folder / "lib" / "util.js").unlink()
    (folder / "evil.js").write_bytes(b"added")
    a, md, html = scan(tmp_path)
    assert a["warnings"][0].startswith("EXTENSION FILES CHANGED AFTER INSTALL: Example helper")
    assert all(x in a["warnings"][0] for x in ("changed: bg.js", "missing: lib/util.js", "added: evil.js", "damaged"))
    assert "malicious" not in a["warnings"][0].lower() and "malware" not in a["warnings"][0].lower()
    check = a["browser_extensions"]["extensions"][0]["file_check"]
    assert check["status"] == "modified" and check["added"] == ["evil.js"]
    assert "Store file check" in md and "CHANGED: 1 changed, 1 missing, 1 added" in md
    assert "evil.js" in md and "evil.js" in html and "Changed extensions" in html


def test_an_untouched_extension_is_reported_as_matching_with_what_is_not_covered(tmp_path, keys):
    install(tmp_path, keys["store"])
    a, md, html = scan(tmp_path)
    assert file_checks(a) == {ID: "verified"}
    assert not any("FILES" in w or "file list" in w for w in a["warnings"])
    assert "6 files match" in md and "manifest.json is not covered" in md and "Changed extensions" not in html


def test_the_report_names_system_files_left_out_of_the_list_as_such():
    from oss_intake import report
    words = report._file_check_words({"status": "verified", "matched": 6, "other_files": 2})
    assert words == "6 files match; 2 system file(s) not in the list"


def test_an_edited_manifest_is_not_detected_and_the_report_says_so(tmp_path, keys):
    folder = install(tmp_path, keys["store"])
    data = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    (folder / "manifest.json").write_text(json.dumps({**data, "permissions": ["debugger"]}), encoding="utf-8")
    a, md, _ = scan(tmp_path)
    assert file_checks(a) == {ID: "verified"}
    assert "an edited manifest is not detected" in md


def test_a_list_the_store_did_not_sign_leads_the_report(tmp_path, keys):
    install(tmp_path, keys["other"])
    a, md, html = scan(tmp_path)
    assert a["warnings"][0].startswith("EXTENSION FILE LIST NOT VALID: Example helper")
    assert "does not verify" in a["warnings"][0] and "NOT VALID" in md and "Changed extensions" in html


def test_a_store_extension_whose_list_is_gone_is_a_warning_not_an_alert(tmp_path, keys):
    for ext_id, url in ((ID, STORE_URL), (OTHER_ID, "")):
        folder = install(tmp_path, keys["store"], ext_id, update_url=url)
        (folder / "_metadata" / "verified_contents.json").unlink()
    a, md, _ = scan(tmp_path)
    assert file_checks(a) == {ID: "not_checked", OTHER_ID: "not_checked"}
    (w,) = [w for w in a["warnings"] if "file list" in w]
    assert ID in w and OTHER_ID not in w and "hide a change" in w and w[0:9] != "EXTENSION"
    assert "not checked: it has no store-signed file list" in md


def test_without_the_extra_one_warning_covers_every_extension(tmp_path, keys, monkeypatch):
    from oss_intake import crxsign

    install(tmp_path, keys["store"])
    install(tmp_path, keys["store"], OTHER_ID)
    monkeypatch.setattr(crxsign, "_crypto", lambda: None)
    a, _, _ = scan(tmp_path)
    (w,) = [w for w in a["warnings"] if "signatures extra" in w]
    assert "2 extension(s)" in w and ID in w and OTHER_ID in w
    assert set(file_checks(a).values()) == {"not_checked"}


def test_an_edge_store_extension_with_an_unknown_key_is_not_checked_without_an_alert(tmp_path, keys):
    folder = install(tmp_path, keys["other"], update_url=EDGE_URL)
    (folder / "bg.js").write_bytes(b"changed")
    a, md, html = scan(tmp_path)
    assert file_checks(a) == {ID: "not_checked"}
    assert not any(w.startswith("EXTENSION") for w in a["warnings"])
    assert "signed by a key oss-intake does not know" in md and "Changed extensions" not in html


def test_one_extensions_own_folder_is_checked(tmp_path, keys):
    folder = install(tmp_path, keys["store"])
    (folder / "bg.js").write_bytes(b"changed")
    copied = tmp_path / "copy"
    folder.rename(copied)  # its folder no longer says its ID
    a, _, _ = scan(tmp_path, path=copied)
    assert a["browser_extensions"]["extensions"][0]["file_check"]["status"] == "modified"


def test_an_unreadable_manifest_is_not_checked(tmp_path, keys):
    (install(tmp_path, keys["store"]) / "manifest.json").write_text("{", encoding="utf-8")
    a, _, _ = scan(tmp_path)
    assert file_checks(a) == {ID: "not_checked"}


def test_the_file_check_has_its_own_budget_shared_by_the_extensions(tmp_path, keys, monkeypatch):
    size = sum(len(FILES[n]) for n in ("bg.js", "popup.html", "lib/util.js", "empty.txt", "data.bin", "img/photo.png"))
    for ext_id in (ID, OTHER_ID):
        install(tmp_path, keys["store"], ext_id)
    monkeypatch.setattr(browserext, "READ_TOTAL_BYTES", size)
    a, _, _ = scan(tmp_path)
    assert file_checks(a) == {ID: "verified", OTHER_ID: "not_checked"}
    assert any("not every file could be read" in w and OTHER_ID in w for w in a["warnings"])


def test_a_crx_keeps_its_own_signature_check_only(tmp_path):
    from .test_browserext import crx

    f = tmp_path / "e.crx"
    f.write_bytes(crx({"manifest.json": json.dumps(MANIFEST)}))
    a, md, _ = scan(tmp_path, path=f)
    assert "file_check" not in a["browser_extensions"]["extensions"][0] and "Store file check" not in md


def test_the_fleet_view_says_files_are_not_checked():
    from oss_intake import report

    info = browserext.assess_listed([{"id": ID, "name": "n", "version": "1", "browser": "chrome", "systems": ["pc1"],
                                      "on": [], "off": []}])
    text = str(report.browser_section({"browser_extensions": info}))
    assert "whether they were changed after install is not checked" in text


def test_a_changed_older_version_is_not_reported_as_the_new_one(tmp_path, keys):
    old = install(tmp_path / "old", keys["store"])
    (old / "bg.js").write_bytes(b"changed")
    new = install(tmp_path, keys["store"])
    a, _, _ = scan(tmp_path, "--compare-with", str(old), path=new)
    assert a["browser_extensions"]["extensions"][0]["file_check"]["status"] == "verified"
    assert not any(w.startswith("EXTENSION FILES") for w in a["warnings"])


def test_scanning_a_signed_profile_writes_nothing_in_it(tmp_path, keys):
    install(tmp_path, keys["store"])
    before = {p: p.stat().st_mtime_ns for p in (tmp_path / "Default").rglob("*")}
    scan(tmp_path)
    assert {p: p.stat().st_mtime_ns for p in (tmp_path / "Default").rglob("*")} == before


@pytest.mark.parametrize("name", [b"evil\x1b[2J.js", b"evil\nline.js", b"evil\xff.js"])
def test_a_hostile_file_name_cannot_break_or_rewrite_the_report(tmp_path, keys, name):
    """A name that is not UTF-8 (Linux allows it) must not stop the report that would name it."""
    folder = install(tmp_path, keys["store"])
    try:
        (folder / os.fsdecode(name)).write_bytes(b"x")
    except (OSError, ValueError):
        pytest.skip("this file system does not allow the name")
    a, md, _ = scan(tmp_path)
    (added,) = a["browser_extensions"]["extensions"][0]["file_check"]["added"]
    assert added.startswith("evil\\") and added.isprintable() and "\x1b" not in md


def test_names_in_a_result_are_always_printable_text():
    r = extverify._result("modified", "", True, added=["a\udcff.js", "b\x1b.js", "ok \u00e9.js"])
    assert r["added"] == ["a\\udcff.js", "b\\x1b.js", "ok \u00e9.js"]


# ------------------------------------------------------------------------------------------- --fail-on modified

def gate(tmp_path: Path, *args, path: Path | None = None, wanted: str = "modified") -> int:
    from .test_browserext import run

    return run(tmp_path, "--path", str(path or tmp_path / "Default"), "--scanners", "trivy,osv", "--fail-on", wanted,
               *args)


def test_the_gate_passes_when_every_file_matches(tmp_path, keys):
    install(tmp_path, keys["store"])
    unpacked = install(tmp_path, keys["store"], OTHER_ID, update_url="")
    (unpacked / "_metadata" / "verified_contents.json").unlink()  # in development: nothing to check, nothing hidden
    assert gate(tmp_path) == 0


@pytest.mark.parametrize("change", ["changed", "missing", "added", "invalid"])
def test_the_gate_fails_on_changed_files_and_on_a_list_that_does_not_verify(tmp_path, keys, capsys, change):
    folder = install(tmp_path, keys["other" if change == "invalid" else "store"])
    if change == "changed":
        (folder / "bg.js").write_bytes(b"changed")
    elif change == "missing":
        (folder / "bg.js").unlink()
    elif change == "added":
        (folder / "evil.js").write_bytes(b"x")
    assert gate(tmp_path) == 3
    assert "--fail-on modified: found" in capsys.readouterr().err
    assert gate(tmp_path, wanted="malicious") == 0  # a changed file is not proof of malware


def _no_list(folder, monkeypatch):
    (folder / "_metadata" / "verified_contents.json").unlink()


def _no_extra(folder, monkeypatch):
    from oss_intake import crxsign

    monkeypatch.setattr(crxsign, "_crypto", lambda: None)


def _limit(folder, monkeypatch):
    monkeypatch.setattr(extverify, "MAX_FILES", 3)


def _unreadable(folder, monkeypatch):
    (folder / "manifest.json").write_text("{", encoding="utf-8")


@pytest.mark.parametrize("break_it", [_no_list, _no_extra, _limit, _unreadable])
def test_the_gate_does_not_pass_when_a_store_extension_could_not_be_checked(tmp_path, keys, monkeypatch, capsys,
                                                                            break_it):
    install(tmp_path, keys["store"], OTHER_ID)
    break_it(install(tmp_path, keys["store"]), monkeypatch)
    assert gate(tmp_path) == 1
    err = capsys.readouterr().err
    assert "--fail-on modified: could not be evaluated" in err and ID in err


def test_the_gate_does_not_pass_when_nothing_was_checked(tmp_path, keys, capsys):
    """Only an Edge Add-ons extension, whose list is signed by a key that is not pinned."""
    install(tmp_path, keys["other"], update_url=EDGE_URL)
    assert gate(tmp_path) == 1
    assert "no extension's files could be checked" in capsys.readouterr().err


def test_a_changed_extension_fails_the_gate_even_when_another_could_not_be_checked(tmp_path, keys, monkeypatch, capsys):
    (install(tmp_path, keys["store"]) / "bg.js").write_bytes(b"changed")
    _no_list(install(tmp_path, keys["store"], OTHER_ID), monkeypatch)
    assert gate(tmp_path) == 3
    assert "could not be evaluated" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["crx", "xpi", "firefox", "safari", "sbom", "lockfile", "image"])
def test_the_gate_is_refused_where_there_is_no_list_to_check(tmp_path, capsys, kind):
    from .test_browserext import crx, run
    from .test_firefox import make_profile, manifest, write_xpi
    from .test_safari import make_app, web_ext

    if kind == "crx":
        path = tmp_path / "e.crx"
        path.write_bytes(crx({"manifest.json": json.dumps(MANIFEST)}))
    elif kind == "xpi":
        path = write_xpi(tmp_path / "e.xpi", manifest("notes@example.com"))
    elif kind == "firefox":
        path = make_profile(tmp_path)
    elif kind == "safari":
        path = make_app(tmp_path / "apps", extensions=(web_ext(),))
    elif kind == "sbom":
        path = tmp_path / "sbom.cdx.json"
        path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            {"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]}),
            encoding="utf-8")
    else:
        path = tmp_path / "package-lock.json"
        path.write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    given = ["--image", "owner/app:1.0"] if kind == "image" else ["--path", str(path)]
    assert run(tmp_path, *given, "--fail-on", "modified") == 2
    assert "--fail-on modified needs" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()

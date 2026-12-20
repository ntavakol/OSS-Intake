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
    assert check(ext)["status"] == "verified"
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
    files = {("BG.js" if n == "bg.js" else n): d for n, d in FILES.items()}
    write_metadata(ext, sign_payload(json.dumps(payload(files, ID, "1.0.0")).encode(), keys["store"]))


@pytest.mark.parametrize("platform, status", [("darwin", "verified"), ("win32", "verified"), ("linux", "modified")])
def test_case_is_ignored_only_where_chromium_ignores_it(ext, keys, platform, status):
    _renamed_listing(ext, keys)
    assert check(ext, platform=platform)["status"] == status


def test_a_path_listed_twice_matches_either_hash(ext, keys):
    body = payload(FILES, ID, "1.0.0")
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
    write_metadata(ext, sign_payload(json.dumps(payload({**FILES, name: b"outside"}, ID, "1.0.0")).encode(),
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

"""An installed extension's files against _metadata/verified_contents.json, the list the store signed, checked as
Chromium's content verifier checks them (extensions/browser/verified_contents.cc, content_verifier/ and
content_hash_tree.cc).

The file is a list; the entry described as "treehash per file" holds a payload and signatures. The one whose
header.kid is "webstore" signs the text protected + "." + payload (RSA PKCS#1 v1.5 over SHA-256). The payload names
the extension's ID and version, and gives each file's tree hash: SHA-256 over blocks of a stated size, then over
blocks of those hashes, until one is left. _metadata/computed_hashes.json is the browser's own cache and is never
read here.

What this cannot see: the browser or the store rewrites manifest.json, the _locales messages and the images the
manifest names as icons or theme images, so Chromium does not check them and neither does this. They are listed as
not covered.

The result's status is one of:
- "verified": the signature verifies and every file it covers matches;
- "modified": the signature verifies, and files were changed, are missing, or code was added;
- "invalid": a Chrome Web Store extension's file that Chromium would refuse (malformed, or its signature does not
  verify), or a file a pinned key signed for another extension or version;
- "not_checked": no such file (unpacked, developer mode, by policy, or not from the store), a signature by a key
  that is not pinned on an extension from elsewhere (Edge Add-ons files carry one, and no source says whose key it
  is), no signatures extra, or a limit reached. Never reported as verified, nor as modified.

Names in the file are never opened: the folder is walked without following links, and listed names are looked up in
what was found.
"""

from __future__ import annotations

import base64
import hashlib
import os
import posixpath
import re
import stat
import sys
import unicodedata
from pathlib import Path

from . import browserext, crxsign, jsonsafe

# The keys whose "webstore" signature counts, as (name, DER public key), and the SHA-256 of each key's bytes.
# the Chrome Web Store: kWebstoreSignaturesPublicKeyData in extensions/common/constants.cc,
#   chromium/chromium at 5d853f71a694fa220fa2d4731effd6845e78ca38
# Brave: kBraveVerifiedContentsPublicKey in chromium_src/extensions/browser/verified_contents.cc,
#   brave/brave-core at 732a95308cecf0b24b55916aaf244a28a9e23069
STORE_KEYS: tuple[tuple[str, bytes], ...] = (
    ("the Chrome Web Store", base64.b64decode(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAj/u/XDdjlDyw7gHEtaaasZ9GdG8WOKAyJzXd8HFrDtz2Jcuy7er7"
        "MtWvHgNDA0bwpznbI5YdZeV4UfCEsA4SrA5b3MnWTHwA1bgbiDM+L9rrqvcadcKuOlTeN48Q0ijmhHlNFbTzvT9W0zw/GKv8"
        "LgXAHggxtmHQ/Z9PP2QNF5O8rUHHSL4AJ6hNcEKSBVSmbbjeVm4gSXDuED5r0nwxvRtupDxGYp8IZpP5KlExqNu1nbkPc+ig"
        "CTIB6XsqijagzxewUHCdovmkb2JNtskx/PMIEv+TvWIx2BzqGp71gSh/dV7SJ3rClvWd2xj8dtxG8FfAWDTIIi0qZXWn2Qhi"
        "zQIDAQAB")),
    ("Brave", base64.b64decode(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw4otaBCzUvHMrtdwt8nH4xyRTBpz9L25VAGy0AP6I0O5UvTIJ7/t"
        "bJu6JqbpQw9x9qIsHvmz/Oz7EuHqu3FtgCsmX/sgkSZabd0O2IjCEX73XfzWmVCbcOmnz39M8IAtjZef/FxWw/83+DpEOkQ8"
        "vpb5FESxjgjCVUnx5DqmYyMmAKSL3a9FsPi4JICFhZUuxdTx3PvrlbYTOkadSbEVcv2Fxgt+4pfxZqYLZ+hyufE7MBp3bfPE"
        "mcCGsk4d3jSGFUFoHpRIClQFUgEE0u9XiUfTrtnB9am/YJZLoBKc8wDmMkDHbimogf0vHpJKXu3vE5/tiHcshN0AhwNJCbdL"
        "xwIDAQAB")),
)
STORE_KEY_SHA256: dict[str, str] = {
    "the Chrome Web Store": "b5e4096227b83f82101fc2aa49f2a251accde3d98471464dd17d1819b43786b0",
    "Brave": "20ed551874eaf42e4e4aeb4f3d3ed0b36a33378de73b8c54f29b2f10c5986042",
}

MAX_FILE_BYTES = 16 * 1024 * 1024  # verified_contents.json: about 120 bytes a file
MAX_FILES = browserext.MAX_FILES
MAX_BLOCK = 1024 * 1024  # Chrome's blocks are 4096 bytes
MAX_NAMES = 20  # files named per result
_B64URL = re.compile(r"[A-Za-z0-9_-]*={0,2}")
_VERSION = re.compile(r"[0-9]{1,10}(?:\.[0-9]{1,10}){0,20}")
# Chromium checks scripts and pages whatever else they are named as.
_ALWAYS = (".js", ".mjs", ".html", ".htm", ".shtml", ".shtm")
_BROWSERS_OWN = re.compile(r"_metadata/(?:verified_contents\.json|computed_hashes\.json|"
                           r"generated_indexed_rulesets/_ruleset[0-9]+)")
# Unlisted files that are not the extension's: what the operating system leaves in any folder, by exact name. Every
# other unlisted file is a finding, since a script tag runs a file whatever its name (extension resources are served
# without nosniff, and Blink runs text/plain as a classic script).
_SYSTEM_FILES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})
# Chrome writes it at the root of a theme's folder (Chromium 5d853f71): WritePackToDiskCallback writes
# directory.Append(kThemePackFilename) (chrome/browser/themes/theme_service.cc:123), called with extension->path()
# (line 1292), and kThemePackFilename is "Cached Theme.pak" (chrome/common/chrome_constants.h:131).
_THEME_CACHE = "Cached Theme.pak"
# What Chromium unpacks from a theme's CRX (ZipFileInstaller's kAllowedThemeFiletypes), names without an extension too.
_THEME_FILES = (".bmp", ".gif", ".jpeg", ".jpg", ".json", ".png", ".webp")


class _Bad(Exception):
    """Something Chromium would refuse."""


class _Limit(Exception):
    """Something this check does not read."""


def _b64url(value: object, what: str) -> bytes:
    """base64url with or without its padding (Chromium's IGNORE_PADDING)."""
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise _Bad(f"{what} is not base64url")
    bare = value.rstrip("=")
    if len(bare) % 4 == 1:
        raise _Bad(f"{what} is not base64url")
    return base64.urlsafe_b64decode(bare + "=" * (-len(bare) % 4))


def parse_file(raw: bytes) -> tuple[bytes, bytes, bytes]:
    """(the signed bytes, the store's signature, the payload) of a verified_contents.json. Nothing in it can be
    trusted until the signature verifies."""
    try:
        top = jsonsafe.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _Bad("it is not readable JSON") from None
    entry = next((x for x in top if isinstance(x, dict) and x.get("description") == "treehash per file"), None) \
        if isinstance(top, list) else None
    content = entry.get("signed_content") if entry else None
    if not isinstance(content, dict):
        raise _Bad("it has no signed list of files")
    sigs = content.get("signatures")
    sig = next((s for s in (sigs if isinstance(sigs, list) else []) if isinstance(s, dict)
                and isinstance(s.get("header"), dict) and s["header"].get("kid") == "webstore"), None)
    if sig is None:
        raise _Bad("it has no store signature")
    protected, payload = sig.get("protected"), content.get("payload")
    if not isinstance(protected, str) or not isinstance(payload, str):
        raise _Bad("it has no signed list of files")
    try:
        signed = f"{protected}.{payload}".encode()
    except UnicodeEncodeError:
        raise _Bad("its signed text cannot be read") from None
    return signed, _b64url(sig.get("signature"), "its signature"), _b64url(payload, "its payload")


def parse_payload(raw: bytes) -> dict:
    """The signed payload: item_id, item_version, block_size and files, a list of (path, root hash)."""
    try:
        data = jsonsafe.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _Bad("its signed payload is not readable JSON") from None
    if not isinstance(data, dict):
        raise _Bad("its signed payload is not an object")
    item_id, version, groups = data.get("item_id"), data.get("item_version"), data.get("content_hashes")
    if not isinstance(item_id, str) or not browserext.ID_RE.fullmatch(item_id):
        raise _Bad("it names no extension ID")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise _Bad("it names no version")
    if not isinstance(groups, list) or not all(isinstance(g, dict) for g in groups):
        raise _Bad("it lists no file hashes")
    group = next((g for g in groups if g.get("format") == "treehash"), None)
    if group is None:
        raise _Limit("it lists no tree hashes")
    block, hash_block, listed = group.get("block_size"), group.get("hash_block_size"), group.get("files")
    if type(block) is not int or type(hash_block) is not int or block != hash_block or block <= 0 or block % 1024:
        raise _Bad("its block size is not one Chromium accepts")
    if block > MAX_BLOCK:
        raise _Limit(f"its block size is over {MAX_BLOCK} bytes")
    if not isinstance(listed, list):
        raise _Bad("it lists no files")
    if len(listed) > MAX_FILES:
        raise _Limit(f"it lists more than {MAX_FILES} files")
    files = []
    for f in listed:
        if not isinstance(f, dict) or not isinstance(f.get("path"), str):
            raise _Bad("a listed file has no path")
        files.append((f["path"], _b64url(f.get("root_hash"), "a file's hash")))
    return {"item_id": item_id, "item_version": version, "block_size": block, "files": files}


def _signer(signed: bytes, signature: bytes, c) -> str | None:
    """Which pinned key the signature verifies with, or None."""
    invalid_signature, unsupported, hashes, serialization, _, padding, _, _ = c
    for name, der in STORE_KEYS:
        try:
            serialization.load_der_public_key(der).verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
            return name
        except (invalid_signature, ValueError, unsupported):
            continue
    return None


def tree_hash(path: Path, block: int) -> bytes:
    """A file's root hash. An empty file has one block, the hash of nothing."""
    level = []
    with open(path, "rb") as fh:
        while chunk := fh.read(block):
            level.append(hashlib.sha256(chunk).digest())
    level = level or [hashlib.sha256(b"").digest()]
    branch = block // 32
    while len(level) > 1:
        level = [hashlib.sha256(b"".join(level[i:i + branch])).digest() for i in range(0, len(level), branch)]
    return level[0]


def _same_version(a: str, b: str) -> bool:
    """As Chromium compares versions: numbers, where a missing part is 0."""
    def parts(v: str) -> list[int]:
        out = [int(x) for x in v.split(".")]
        while out and out[-1] == 0:
            out.pop()
        return out
    return bool(_VERSION.fullmatch(a) and _VERSION.fullmatch(b)) and parts(a) == parts(b)


def _key(name: str, platform: str) -> str:
    """A path as Chromium compares it: case ignored on Windows and macOS only. Accented letters are also brought to
    one form, which macOS's older file system changes on disk."""
    name = unicodedata.normalize("NFC", name.replace("\\", "/") if platform == "win32" else name)
    return unicodedata.normalize("NFC", name.casefold()) if platform in ("win32", "darwin") else name


def _strings(value: object) -> list[str]:
    """Every string in a manifest value such as "a.png", {"16": "a.png"} or [{"16": "a.png"}]."""
    if isinstance(value, str):
        return [value]
    items = list(value.values()) if isinstance(value, dict) else value if isinstance(value, list) else []
    return [s for x in items for s in _strings(x)]


def _relative(name: str) -> str:
    """A manifest's path from the extension's folder: "/img/a.png" and "./img/a.png" are img/a.png."""
    return posixpath.normpath("/" + name.lstrip("/")).lstrip("/")


def _images(data: dict) -> set[str]:
    """The images the browser rewrites at install: icons, action icons and theme images."""
    names = _strings(data.get("icons")) + _strings(data.get("icon_variants"))
    for key in ("action", "browser_action", "page_action"):
        if isinstance(data.get(key), dict):
            names += _strings(data[key].get("default_icon"))
    if isinstance(data.get("theme"), dict):
        names += _strings(data["theme"].get("images"))
    return {_relative(n) for n in names}


def _loaded(data: dict) -> set[str]:
    """The files the manifest tells the browser to load, its content scripts' styles and request rules included. These
    are file names (Chromium's GetResource), so ? and # are part of them."""
    names = list(browserext.loads(data))
    scripts, rules = data.get("content_scripts"), data.get("declarative_net_request")
    for cs in scripts if isinstance(scripts, list) else []:
        names += _strings(cs.get("css")) if isinstance(cs, dict) else []
    resources = rules.get("rule_resources") if isinstance(rules, dict) else None
    for r in resources if isinstance(resources, list) else []:
        names += _strings(r.get("path")) if isinstance(r, dict) else []
    return {_relative(n) for n in names}


def _exposed(data: dict) -> list[str]:
    """The web_accessible_resources patterns: plain strings in manifest version 2, "resources" lists in version 3."""
    war = data.get("web_accessible_resources")
    out: list[str] = []
    for item in war if isinstance(war, list) else []:
        out += [item] if isinstance(item, str) else _strings(item.get("resources")) if isinstance(item, dict) else []
    return [_relative(p) for p in out if p.strip()]


def _glob(pattern: str, name: str) -> bool:
    """Whether name matches a resource pattern, read broadly: * is any run of characters, / included, and ? is any
    one character. Greedy with one backtrack point, so the time is at most the pattern's length times the name's,
    never exponential as a regular expression can be."""
    p = n = 0
    star, mark = -1, 0
    while n < len(name):
        if p < len(pattern) and pattern[p] in ("?", name[n]) and pattern[p] != "*":
            p, n = p + 1, n + 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark, p = p, n, p + 1
        elif star >= 0:
            mark += 1
            p, n = star + 1, mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])


def _unpacked(name: str, theme: bool) -> bool:
    """Whether Chromium unpacks this listed file from the CRX (ZipFileInstaller::ShouldExtractFile): never a .exe, and
    from a theme only images, JSON and names without an extension. One it does not unpack is never on disk."""
    base = name.rsplit("/", 1)[-1]
    ext = base[base.rfind("."):].lower() if "." in base and base not in (".", "..") else ""
    if theme:
        return not ext or ext in _THEME_FILES
    return ext != ".exe"


def _walk(folder: Path) -> tuple[dict[str, Path], set[str]]:
    """(every file under folder by its path there, the folders that are links). Links are not followed."""
    files: dict[str, Path] = {}
    linked: set[str] = set()

    def refuse(exc: OSError) -> None:
        raise _Limit(f"a folder in it could not be read ({type(exc).__name__})")

    for root, dirs, names in os.walk(folder, onerror=refuse):
        here = Path(root)
        linked.update((here / d).relative_to(folder).as_posix() for d in dirs if (here / d).is_symlink())
        for n in names:
            files[(here / n).relative_to(folder).as_posix()] = here / n
        if len(files) > MAX_FILES:
            raise _Limit(f"it has more than {MAX_FILES} files")
    return dict(sorted(files.items())), linked


def _compare(folder: Path, data: dict, listing: dict, budget: list[int], platform: str) -> dict:
    """The files on disk against a verified listing."""
    files, linked = _walk(folder)
    expected: dict[str, set[bytes]] = {}
    names: dict[str, str] = {}
    unusable = 0
    for path, root in listing["files"]:
        key = _key(path, platform)
        if "\x00" in path or any(part in ("", ".", "..") for part in key.split("/")):
            unusable += 1  # no file in the folder can have this name
            continue
        expected.setdefault(key, set()).add(root)  # a path listed twice matches either hash, as in Chromium
        names.setdefault(key, path)
    images = {_key(n, platform) for n in _images(data)}
    loaded = {_key(n, platform) for n in _loaded(data)}
    links = {_key(n, platform) for n in linked}

    def skipped(key: str) -> bool:
        if key in loaded:  # a file the manifest loads is checked whatever it is: listed, on disk and matching
            return False
        if key == "manifest.json":
            return True
        if key.lower().endswith(_ALWAYS):
            return False
        parts = key.split("/")
        return key in images or (len(parts) == 3 and parts[0] == "_locales" and parts[2] == "messages.json")

    theme = "theme" in data
    exposed = [_key(p, platform) for p in _exposed(data)]

    def not_its_own(rel: str, key: str) -> bool:
        """An unlisted file the operating system or the browser left, by exact name. Never one the manifest loads or
        shows to the web (web_accessible_resources), which is checked like any other file."""
        if not (rel.rsplit("/", 1)[-1] in _SYSTEM_FILES or (theme and rel == _THEME_CACHE)):
            return False  # checked first, so the patterns are only matched against these few names
        return key not in loaded and not any(_glob(p, key) for p in exposed)

    changed, added, not_covered, seen = [], [], [], set()
    matched = other = 0
    unread = False
    for rel, p in files.items():
        key = _key(rel, platform)
        seen.add(key)
        if _BROWSERS_OWN.fullmatch(key) and key not in loaded:
            continue
        if key in expected and skipped(key):  # the browser rewrites it, but only the store's own file
            not_covered.append(rel)
        elif key not in expected:
            if not_its_own(rel, key):
                other += 1
            else:
                added.append(rel)
        else:
            try:
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode):  # a link or a device where the store listed a file
                    changed.append(rel)
                elif st.st_size > budget[0]:
                    unread = True
                else:
                    budget[0] -= st.st_size
                    if tree_hash(p, listing["block_size"]) in expected[key]:
                        matched += 1
                    else:
                        changed.append(rel)
            except OSError:
                unread = True

    def behind_link(key: str) -> bool:
        parts = key.split("/")
        return any("/".join(parts[:i]) in links for i in range(1, len(parts) + 1))

    missing: list[str] = []
    for key, name in names.items():
        if key in seen or skipped(key) or (key not in loaded and not _unpacked(name, theme)):
            continue
        (changed if behind_link(key) else missing).append(name)
    # A loaded path the walk did not find as a file, and the list does not name: behind a link, a folder, or nothing.
    shown = {_key(n, platform): n for n in _loaded(data)}
    for key in sorted(loaded - seen - names.keys()):
        (changed if behind_link(key) else added).append(shown[key])
    return {"changed": sorted(changed), "missing": sorted(missing), "added": added, "not_covered": not_covered,
            "matched": matched, "other_files": other, "unusable_names": unusable, "unread": unread}


def _shown(name: str) -> str:
    """A file's name as printable text: control characters, and bytes that are not UTF-8, as escapes."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in name)


def _result(status: str, detail: str, from_store: bool, signed_by: str = "", **more) -> dict:
    out = {"status": status, "detail": detail, "from_store": from_store, "signed_by": signed_by, "no_file": False,
           "no_extra": False, "matched": 0, "other_files": 0, "unusable_names": 0}
    for name in ("changed", "missing", "added", "not_covered"):
        found = more.pop(name, [])
        out[name], out[f"{name}_total"] = [_shown(n) for n in found[:MAX_NAMES]], len(found)
    return {**out, **more}


def check(folder: Path, data: dict, ext_id: str, version: str, from_store: bool, budget: list[int],
          platform: str = sys.platform) -> dict:
    """folder's files against its verified_contents.json. data: its manifest. ext_id: its ID, or "" when the folder
    does not say. from_store: its manifest updates it from the Chrome Web Store. budget: the bytes this run may
    still read for this check, shared by its extensions. platform: whose rules on case apply (for tests)."""
    def result(status: str, detail: str, **more) -> dict:
        return _result(status, detail, from_store, **more)

    p = folder / "_metadata" / "verified_contents.json"
    try:
        if p.parent.is_symlink() or p.is_symlink():
            return result("not_checked", "its store-signed file list is a link, which is not followed")
        if not p.is_file():
            return result("not_checked", "it has no store-signed file list (_metadata/verified_contents.json)",
                          no_file=True)
        with open(p, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return result("not_checked", f"its store-signed file list could not be read ({type(exc).__name__})")
    if len(raw) > MAX_FILE_BYTES:
        return result("not_checked", f"its store-signed file list is over {MAX_FILE_BYTES} bytes")
    try:
        signed, signature, payload = parse_file(raw)
    except _Bad as exc:
        return result("invalid" if from_store else "not_checked", f"its store-signed file list cannot be used: {exc}")
    c = crxsign._crypto()
    if c is None:
        from .openvsx import INSTALL_SIGNATURES

        return result("not_checked", f"checking its files needs the signatures extra: {INSTALL_SIGNATURES}",
                      no_extra=True)
    signer = _signer(signed, signature, c)
    if signer is None:
        if from_store:
            return result("invalid", "the store's signature on its file list does not verify")
        return result("not_checked", "its file list is signed by a key oss-intake does not know, and it does not "
                                     "update from the Chrome Web Store")
    try:
        listing = parse_payload(payload)
        if ext_id and listing["item_id"] != ext_id:
            raise _Bad(f"it was signed for another extension ({listing['item_id']})")
        if not _same_version(listing["item_version"], version):
            raise _Bad(f"it was signed for version {listing['item_version']}")
        found = _compare(folder, data, listing, budget, platform)
    except _Bad as exc:
        return result("invalid", f"its store-signed file list cannot be used: {exc}", signed_by=signer)
    except _Limit as exc:
        return result("not_checked", f"its files were not compared: {exc}", signed_by=signer)
    unread = found.pop("unread")
    parts = [f"{len(found[name])} {words}" for name, words in
             (("changed", "changed"), ("missing", "missing"), ("added", "added")) if found[name]]
    if parts:
        detail = f"files differ from the list {signer} signed: {', '.join(parts)}"
        detail += "; not every file could be read" if unread else ""
        status = "modified"
    elif unread:
        status, detail = "not_checked", "not every file could be read within the limits; those read match"
    else:
        status, detail = "verified", f"{found['matched']} file(s) match the list {signer} signed"
    if not ext_id:
        detail += f" for {listing['item_id']} (the folder does not give its own ID)"
    return result(status, detail, signed_by=signer, **found)

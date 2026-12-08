"""Firefox extensions: a .xpi file, an unpacked extension's folder, a profile's extensions folder or a whole profile
(--browser firefox finds the default profile through profiles.ini).

A Firefox extension is a WebExtension: the same manifest and scripts as Chrome's, in a zip named .xpi. Firefox keeps
installed extensions packed, as <ID>.xpi in the profile's extensions folder, and records each one's state in the
profile's extensions.json, of which only four fields are read: the ID, whether it is active (turned on), its
signedState and its location. Nothing else in the profile is opened: it holds browsing history, cookies and the
extensions' own stored data. Firefox's own built-in add-ons are listed there too, but have no .xpi in the profile
and are left out.

The checks are the Chromium checks (browserext.analyse), with Firefox's differences: Firefox still runs Manifest V2,
so V2 is not flagged; the ID comes from browser_specific_settings.gecko.id (or the older applications.gecko.id), or
for an installed extension from its file name; and an update address (gecko.update_url) means the extension updates
itself from a server of its own rather than from addons.mozilla.org, which is a signal as it is for Chrome.

The default profile is the one profiles.ini names for this installation ([Install...] Default=), which is the one
Firefox opens; Default=1 under a [Profile...] section is used only when there is no Install section, as it can name
an older, empty profile. When several installations name different profiles, give --path.
"""

from __future__ import annotations

import configparser
import os
import re
import sys
import zipfile
from pathlib import Path

from . import browserext, jsonsafe
from .inputs import Blocked, InputError, blocked_message

# An add-on ID, as Firefox accepts one: a GUID in braces, or an email-like name (name@domain, or @name).
GECKO_ID_RE = re.compile(r"^(?:\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
                         r"|[A-Za-z0-9._+-]{0,200}@[A-Za-z0-9._-]{1,200})$")
# Where Firefox keeps its profiles: under the home folder (macOS, Linux) or %APPDATA% (Windows).
_ROOT = {"darwin": "Library/Application Support/Firefox", "linux": ".mozilla/firefox", "win32": "Mozilla/Firefox"}
MAX_INI_BYTES = 1_000_000
MAX_STATE_BYTES = 50_000_000  # extensions.json: a few hundred KB with many add-ons
MAX_XPI_BYTES = browserext.MAX_CRX_BYTES
MAX_EXTENSIONS = browserext.MAX_EXTENSIONS
AMO = "addons.mozilla.org"
# Firefox's signedState values (GeckoView's WebExtension.SignedStateFlags): what each means, and whether it is one
# Mozilla signed. Any other value is shown as its number.
SIGNED_STATES = {-2: ("signed, but the signature is broken", False),
                 -1: ("signed, but not by a certificate that chains to Mozilla's", False),
                 0: ("not signed", False), 1: ("preliminarily reviewed", True), 2: ("signed by Mozilla", True),
                 3: ("a system add-on", True), 4: ("signed with Mozilla's own extensions certificate", True)}


def _listdir(path: Path, what: str) -> list[Path]:
    """The entries of path; Blocked when it is there but cannot be read, so that is never reported as empty."""
    try:
        return sorted(path.iterdir())
    except PermissionError:
        raise Blocked(blocked_message(what, path)) from None
    except OSError:
        return []


# ------------------------------------------------------------------------------------------- recognising inputs

def is_xpi(path: Path) -> bool:
    """A .xpi file (a zip, by its first bytes)."""
    if path.suffix.lower() != ".xpi" or not path.is_file() or path.is_symlink():
        return False
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def gecko(data: dict) -> dict:
    """The manifest's Firefox settings: browser_specific_settings.gecko, or the older applications.gecko."""
    for key in ("browser_specific_settings", "applications"):
        block = data.get(key)
        if isinstance(block, dict) and isinstance(block.get("gecko"), dict):
            return block["gecko"]
    return {}


def is_firefox_folder(folder: Path) -> bool:
    """An unpacked extension that says it is for Firefox (it has gecko settings)."""
    got = browserext.read_manifest(folder)
    return got is not None and bool(gecko(got[0]))


def _extensions_folder(path: Path) -> Path | None:
    """A profile's extensions folder (path itself, or path/extensions), when it holds a .xpi or an ID folder."""
    for holder in (path / "extensions", path):
        if holder.is_dir() and not holder.is_symlink():
            if holder == path and not (path / "extensions.json").is_file() and path.name != "extensions":
                continue
            entries = _listdir(holder, "Firefox's extensions folder")
            if any(is_xpi(e) or (e.is_dir() and GECKO_ID_RE.match(e.name)) for e in entries):
                return holder
    return None


def find(path: Path) -> list[Path]:
    """The extensions path is or holds: one .xpi; an unpacked Firefox extension's folder; or a profile's (or its
    extensions folder's) installed extensions, packed (<ID>.xpi) or, rarely, unpacked (an <ID> folder). The staged
    folder (updates waiting to install) is not included. Empty when there are none."""
    if path.is_file():
        return [path] if is_xpi(path) else []
    if not path.is_dir() or path.is_symlink():
        return []
    if is_firefox_folder(path):
        return [path]
    holder = _extensions_folder(path)
    if holder is None:
        return []
    found = [e for e in _listdir(holder, "Firefox's extensions folder")
             if (is_xpi(e) and GECKO_ID_RE.match(e.stem))
             or (e.is_dir() and not e.is_symlink() and GECKO_ID_RE.match(e.name)
                 and browserext.read_manifest(e) is not None)]
    if len(found) > MAX_EXTENSIONS:
        raise InputError(f"{holder} holds more than {MAX_EXTENSIONS} extensions; assess fewer at a time")
    return found


def is_input(path: Path) -> bool:
    return bool(find(path))


def is_single(path: Path) -> bool:
    return is_xpi(path) or (path.is_dir() and is_firefox_folder(path))


def profile_of(path: Path) -> Path | None:
    """The profile folder an extension or extensions folder belongs to (it holds extensions.json), if any."""
    for p in (path, path.parent, path.parent.parent):
        if (p / "extensions.json").is_file():
            return p
    return None


# ------------------------------------------------------------------------------------------- the default profile

def profiles_root(platform: str | None = None, home: Path | None = None, environ: dict | None = None) -> Path:
    platform = platform or sys.platform
    key = "win32" if platform.startswith("win") else "darwin" if platform == "darwin" else "linux"
    env = os.environ if environ is None else environ
    if key == "win32":
        base = env.get("APPDATA")
        if not base:
            raise InputError("APPDATA is not set, so Firefox's profiles cannot be found; give --path to a profile "
                             "folder")
        return Path(base, *_ROOT[key].split("/"))
    return (home or Path.home()).joinpath(*_ROOT[key].split("/"))


def default_profile(root: Path) -> Path:
    """The profile Firefox opens, from root/profiles.ini: the Install section's Default (one installation), else the
    [Profile...] marked Default=1. InputError when there is none or the installations disagree."""
    ini = root / "profiles.ini"
    try:
        if ini.stat().st_size > MAX_INI_BYTES:
            raise InputError(f"{ini} is larger than a profiles.ini can be")
        text = ini.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        raise Blocked(blocked_message("Firefox's profiles.ini", ini)) from None
    except FileNotFoundError:
        raise InputError(f"Firefox has no profiles here ({ini} was not found); is it installed, and has it been "
                         "opened once?") from None
    except OSError as exc:
        raise InputError(f"{ini} could not be read ({exc})") from None
    return profile_from_ini(text, root, str(ini))


def profile_from_ini(text: str, root: Path, ini: str = "profiles.ini") -> Path:
    """The default profile profiles.ini's text names, under root. InputError when it names none, or several."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except (configparser.Error, ValueError, KeyError, UnicodeError) as exc:
        raise InputError(f"{ini} could not be read ({type(exc).__name__}); give --path to a profile folder") from None

    installs = sorted({s.get("Default", "").strip() for name, s in parser.items() if name.startswith("Install")
                       and s.get("Default", "").strip()})
    if len(installs) == 1:
        rel = installs[0]
        # An Install section's Default is relative when it is a profile's Path that is relative.
        relative = any(s.get("Path", "").strip() == rel and s.get("IsRelative", "1").strip() == "1"
                       for name, s in parser.items() if name.startswith("Profile")) or not Path(rel).is_absolute()
        return (root / rel) if relative else Path(rel)
    if len(installs) > 1:
        raise InputError(f"{ini} names a different default profile for each Firefox installation "
                         f"({', '.join(installs[:5])}); give --path to the profile folder you want")
    for name, s in parser.items():
        if name.startswith("Profile") and s.get("Default", "").strip() == "1" and s.get("Path", "").strip():
            value = s.get("Path", "").strip()
            return (root / value) if s.get("IsRelative", "1").strip() == "1" else Path(value)
    raise InputError(f"{ini} marks no profile as the default; give --path to a profile folder")


# ------------------------------------------------------------------------------------------- staging and state

def folder_name(xpi: Path) -> str:
    """Where a .xpi is unpacked: its file name without .xpi, which for an installed one is its ID."""
    return xpi.stem or "extension"


def stage(path: Path, dest: Path) -> list[Path]:
    """Unpack each .xpi path is or holds into dest/<its name>, with the .vsix limits; unpacked folders are read where
    they are. Returns the .xpi files unpacked."""
    from . import vscode

    xpis = [x for x in find(path) if x.is_file()]
    seen: dict[str, str] = {}
    for xpi in xpis:  # on a file system that ignores case, two of these would be unpacked into one folder
        key = folder_name(xpi).casefold()
        if key in seen:
            raise InputError(f"refused: {seen[key]} and {xpi.name} differ only in case, so they cannot be unpacked "
                             "side by side; assess each on its own")
        seen[key] = xpi.name
    for xpi in xpis:
        if xpi.stat().st_size > MAX_XPI_BYTES:
            raise InputError(f"refused: {xpi.name} is over {MAX_XPI_BYTES // (1024 * 1024)} MB")
        out = dest / (folder_name(xpi) if not is_xpi(path) else "extension")
        try:
            vscode.extract(xpi, out, label=xpi.name)
        except InputError:
            raise
        except (*vscode.ZIP_ERRORS, zipfile.BadZipFile) as exc:
            raise InputError(f"refused: {xpi.name} could not be unpacked ({type(exc).__name__}: {exc})") from None
        if browserext.read_manifest(out) is None:
            raise InputError(f"{xpi.name} has no manifest.json with a name, a version and a manifest_version: not "
                             "a Firefox extension")
    return xpis


def parse_state(raw: bytes) -> dict[str, dict]:
    """From extensions.json, each add-on's ID with the four fields read: active, signedState, location, and whether
    the user turned it off (userDisabled). Anything that is not that shape gives {}."""
    if len(raw) > MAX_STATE_BYTES:
        return {}
    try:
        data = jsonsafe.loads(raw)
    except (ValueError, RecursionError, UnicodeDecodeError):
        return {}
    addons = data.get("addons") if isinstance(data, dict) else None
    out: dict[str, dict] = {}
    for a in addons if isinstance(addons, list) else []:
        if not isinstance(a, dict) or not isinstance(a.get("id"), str) or not GECKO_ID_RE.match(a["id"]):
            continue
        signed = a.get("signedState")
        out[a["id"]] = {"active": a.get("active") if isinstance(a.get("active"), bool) else None,
                        "user_disabled": a.get("userDisabled") is True,
                        "signed_state": signed if isinstance(signed, int) and not isinstance(signed, bool) else None,
                        "location": a["location"][:100] if isinstance(a.get("location"), str) else ""}
    return out


def read_state(profile: Path | None) -> dict[str, dict] | None:
    """The profile's extensions.json, read for the four fields; None when there is none or it cannot be read."""
    if profile is None:
        return None
    f = profile / "extensions.json"
    try:
        if f.is_symlink() or f.stat().st_size > MAX_STATE_BYTES:
            return None
        return parse_state(f.read_bytes())
    except PermissionError:
        raise Blocked(blocked_message("Firefox's extensions.json", f)) from None
    except OSError:
        return None


# ------------------------------------------------------------------------------------------- the checks

def signed_words(state: int | None) -> str:
    if state is None:
        return "not recorded"
    return SIGNED_STATES.get(state, (f"signedState {state}", False))[0]


def analyse(folder: Path, rel: str, budget: list[int], file_id: str = "", state: dict | None = None) -> dict:
    """One Firefox extension (its unpacked folder): the Chromium checks with Firefox's differences."""
    e = browserext.analyse(folder, rel, budget)
    got = browserext.read_manifest(folder)
    g = gecko(got[0]) if got else {}
    raw_id, raw_update = g.get("id"), g.get("update_url")
    gid = raw_id.strip() if isinstance(raw_id, str) and GECKO_ID_RE.match(raw_id.strip()) else ""
    update = raw_update.strip() if isinstance(raw_update, str) else ""
    e["id"] = (gid.strip() if gid else "") or file_id
    e["gecko_id"] = gid.strip() if gid else ""
    e["id_from_key"] = ""
    if not e.get("unreadable"):
        signals = [s for s in e["signals"] if s["id"] != "mv2"]  # Firefox still runs Manifest V2
        if update.strip():
            signals.append({"id": "update-url", "title": browserext.SIGNALS["update-url"],
                            "tier": browserext.SIGNAL_TIER["update-url"], "file": "manifest.json",
                            "line": None, "detail": f"gecko.update_url {update.strip()[:300]}"})
        if file_id and gid and gid.strip() != file_id:
            signals.insert(0, {"id": "identity", "title": browserext.SIGNALS["identity"],
                               "tier": browserext.SIGNAL_TIER["identity"], "file": rel or folder.name, "line": None,
                               "detail": f"the file is {file_id}.xpi; its manifest's gecko.id is {gid.strip()}"})
        e["signals"] = signals
        e["update_url"] = update.strip()[:300]
        e["update_source"] = "its own server (gecko.update_url)" if update.strip() else AMO
        e["tier"] = browserext._highest([p["tier"] for p in e["permissions"] if not p["optional"]]
                                        + [s["tier"] for s in signals])
    e["firefox"] = analyse_state(state)
    return e


def assess(path: Path, staged: Path | None, browser: str | None = None) -> dict:
    """Every Firefox extension in path: .xpi files read from their unpacked copies under staged, unpacked folders
    where they are; each with its state from the profile's extensions.json when there is one."""
    from . import integrity, xpisign

    items = find(path)
    state = read_state(profile_of(path if path.is_dir() else path.parent))
    budget = [browserext.READ_TOTAL_BYTES]
    found = []
    for item in items:
        if item.is_file():
            name = "extension" if is_xpi(path) else folder_name(item)
            folder, rel = (staged or path) / name, ("" if is_xpi(path) else name)
            file_id = item.stem if GECKO_ID_RE.match(item.stem) else ""
        else:
            folder = item
            try:
                rel = item.relative_to(path).as_posix() if item != path else ""
            except ValueError:
                rel = item.name
            file_id = item.name if GECKO_ID_RE.match(item.name) and item != path else ""
        e = analyse(folder, rel, budget, file_id)
        sig = None
        if item.is_file():  # Mozilla's signature, as Firefox checks it before installing; unpacked folders have none
            sig = xpisign.check_or_error(item, e.get("gecko_id", ""))
            if not e["id"] and sig["id"]:  # no ID in the manifest: Firefox takes the one the certificate names
                e["id"] = sig["id"]
        if state is not None:
            e["firefox"] = analyse_state(state.get(e["id"]))
        e["firefox"]["signature"] = sig
        e["known_bad"] = integrity.known_bad_extension(e["id"], e["version"], "firefox_extensions") if e["id"] \
            else None
        found.append(e)
    listed = integrity.load_known_bad()
    return {"extensions": found, "single": is_single(path), "browser": "Firefox" if browser else None,
            "family": "firefox", "state_read": state is not None,
            "known_bad_list": {"updated": listed.get("updated"),
                               "entries": len(listed.get("firefox_extensions") or [])}}


def analyse_state(state: dict | None) -> dict:
    return {"state": state, "turned_on": None if state is None else state.get("active"),
            "signed": signed_words(state.get("signed_state") if state else None)}


def warnings(info: dict) -> tuple[list[str], list[str]]:
    """(alerts, ordinary warnings) from Firefox's own record of each extension, and the state not being read."""
    alerts: list[str] = []
    other: list[str] = []
    for e in info["extensions"]:
        sig = (e.get("firefox") or {}).get("signature")
        if sig and sig["status"] == "failed":
            alerts.append(f"MOZILLA SIGNATURE DOES NOT VERIFY: {browserext.label(e)}: {sig['detail']}. Firefox would "
                          "not install it; find out where this copy came from")
        elif sig and sig["status"] == "unsigned":
            other.append(f"{browserext.label(e)}: {sig['detail']}")
        elif sig and sig["status"] == "not_checked":
            other.append(f"The Mozilla signature of {browserext.label(e)} was not fully checked: {sig['detail']}")
        st = (e.get("firefox") or {}).get("state")
        if not st:
            continue
        signed = st.get("signed_state")
        if signed is not None and not SIGNED_STATES.get(signed, ("", False))[1]:
            other.append(f"{browserext.label(e)}: Firefox records it as {signed_words(signed)}; release Firefox "
                         "installs only extensions Mozilla signed, so find out how it got there")
    if info["extensions"] and not info.get("state_read") and not info.get("single"):
        other.append("Which Firefox extensions are turned on was not read (no extensions.json beside them), so "
                     "turned-off ones are assessed like the others")
    return alerts, other

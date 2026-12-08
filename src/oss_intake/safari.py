"""Safari extensions on macOS: an app that contains them, one extension's .appex bundle, or the apps in a folder
(--browser safari reads /Applications).

A Safari extension is an app extension (.appex) inside a Mac app's Contents/PlugIns, delivered with the app (the
Mac App Store, or a Developer ID app). Its Info.plist names its kind (NSExtension > NSExtensionPointIdentifier):
- a web extension (com.apple.Safari.web-extension): the same WebExtension manifest and scripts as Chrome's, in the
  .appex's Contents/Resources; checked with the Chromium checks (browserext.analyse);
- an app extension (com.apple.Safari.extension): its site access (SFSafariWebsiteAccess: Level All, Some with
  Allowed Domains, or None) and the scripts and style sheets it injects (SFSafariContentScript, SFSafariStyleSheet)
  are in its Info.plist; the scripts get the code checks;
- a content blocker (com.apple.Safari.content-blocker): JSON rules (trigger and action) that Safari applies itself;
  it cannot run code or read pages.
Every Safari extension also ships native code (the .appex's executable, and its app), which is not assessed: these
checks are static, of the files, and what any of it does once running is behaviour analysis.

The signature (on macOS only) is Apple's own check, run as commands with argument lists, never through a shell:
codesign --verify --strict --deep (the bundle is unchanged since it was signed), codesign -dv (who signed it: the
team, and whether Apple's App Store signing, a Developer ID, or ad hoc), and for an app spctl --assess (what
Gatekeeper decides, and why: Mac App Store, Notarized Developer ID, Apple System, or rejected). Elsewhere the
signature is not checked, and the report says so.

Bundles are untrusted input: Info.plist files are read with a size limit, nothing is followed through a symlink,
and the files a scan reads (each extension's Contents/Resources) are copied with limits into a temporary folder,
so the scanners see only the extensions, not the whole app or folder of apps. Which extensions are turned on in
Safari is not read: Safari keeps that in a file macOS protects (Full Disk Access).
"""

from __future__ import annotations

import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

from . import browserext, jsonsafe
from .inputs import InputError

POINTS = {"com.apple.Safari.web-extension": "web", "com.apple.Safari.extension": "app",
          "com.apple.Safari.content-blocker": "content-blocker"}
KINDS = {"web": "web extension", "app": "app extension", "content-blocker": "content blocker"}
APPLICATIONS = Path("/Applications")
MAX_PLIST_BYTES = 2_000_000
MAX_APPS = 5000  # in one folder
MAX_EXTENSIONS = 2000
MAX_RULES_FILES = 20  # JSON files in a content blocker
MAX_STAGE_FILES = browserext.MAX_FILES
MAX_STAGE_BYTES = browserext.READ_TOTAL_BYTES
CODESIGN = "/usr/bin/codesign"
SPCTL = "/usr/sbin/spctl"
TOOL_TIMEOUT = 120  # seconds, for each command
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$")
TEAM_RE = re.compile(r"^[A-Z0-9]{10}$")
# Safari's form of an extension's ID, as Apple's device management uses it: the bundle identifier and the team.
SAFARI_ID_RE = re.compile(r"^(?P<bundle>[A-Za-z0-9][A-Za-z0-9.-]{0,254})(?: \((?P<team>[A-Z0-9]{10})\))?$")
ALL_SITES_PATTERN = "all sites (SFSafariWebsiteAccess Level All)"
CONTENT_BLOCKER_ACTIONS = {"block", "block-cookies", "css-display-none", "ignore-previous-rules", "make-https"}
_PLIST_ERRORS = (plistlib.InvalidFileException, ValueError, TypeError, OverflowError, RecursionError, IndexError,
                 KeyError, AttributeError, struct.error, UnicodeError, MemoryError, ExpatError)


# ------------------------------------------------------------------------------------------- reading bundles

def parse_plist(raw: bytes) -> dict | None:
    """A property list (XML or binary) whose top level is a dictionary, or None for anything else."""
    if len(raw) > MAX_PLIST_BYTES:
        return None
    try:
        data = plistlib.loads(raw)
    except _PLIST_ERRORS:
        return None
    return data if isinstance(data, dict) else None


def read_plist(path: Path) -> dict | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_PLIST_BYTES:
            return None
        return parse_plist(path.read_bytes())
    except OSError:
        return None


def _text(info: dict, key: str, limit: int = 300) -> str:
    v = info.get(key)
    return v.strip()[:limit] if isinstance(v, str) else ""


def kind_of(appex: Path) -> str | None:
    """web, app or content-blocker for a Safari .appex, None for anything else."""
    info = read_plist(appex / "Contents" / "Info.plist")
    ns = info.get("NSExtension") if info else None
    point = ns.get("NSExtensionPointIdentifier") if isinstance(ns, dict) else None
    return POINTS.get(point) if isinstance(point, str) else None


def _bundle(path: Path) -> bool:
    """A bundle folder that is neither a link nor holds its Contents through one (which could lead outside it)."""
    return path.is_dir() and not path.is_symlink() and not (path / "Contents").is_symlink()


def is_app(path: Path) -> bool:
    return path.suffix == ".app" and _bundle(path) and (path / "Contents" / "Info.plist").is_file()


def _appexes(app: Path) -> list[Path]:
    plugins = app / "Contents" / "PlugIns"
    if not plugins.is_dir() or plugins.is_symlink():
        return []
    try:
        children = sorted(plugins.iterdir())
    except OSError:
        return []
    return [x for x in children if x.suffix == ".appex" and _bundle(x) and kind_of(x)]


def find(path: Path) -> list[Path]:
    """The Safari .appex bundles path is or holds: one .appex; an app's (Contents/PlugIns); or those of each app
    directly in a folder (such as /Applications). Empty when there are none."""
    if not _bundle(path):
        return []
    if path.suffix == ".appex":
        return [path] if kind_of(path) else []
    if is_app(path):
        return _appexes(path)
    found: list[Path] = []
    try:
        apps = sorted(p for p in path.iterdir() if p.suffix == ".app")
    except OSError:
        return []
    if len(apps) > MAX_APPS:
        raise InputError(f"{path.name} holds more than {MAX_APPS} apps; give --path to fewer")
    for app in apps:
        if is_app(app):
            found.extend(_appexes(app))
        if len(found) > MAX_EXTENSIONS:
            raise InputError(f"{path.name} holds more than {MAX_EXTENSIONS} Safari extensions")
    return found


def is_input(path: Path) -> bool:
    return bool(find(path))


def is_single(path: Path) -> bool:
    return len(find(path)) == 1


def app_of(appex: Path) -> Path | None:
    """The app an .appex is inside (…/X.app/Contents/PlugIns/Y.appex), or None."""
    app = appex.parent.parent.parent
    return app if appex.parent.name == "PlugIns" and appex.parent.parent.name == "Contents" and is_app(app) else None


def relative(appex: Path) -> str:
    """The folder an extension's files are staged under: App.app/Name.appex, or Name.appex on its own."""
    app = app_of(appex)
    return f"{app.name}/{appex.name}" if app else appex.name


def stage(path: Path, dest: Path) -> list[Path]:
    """Copy each extension's Contents/Resources into dest/<relative> for the scanners and the code checks: regular
    files only (no symlinks followed), with the limits on file count and bytes. Returns the .appex bundles."""
    appexes = find(path)
    files = total = 0
    for appex in appexes:
        out = dest / relative(appex)
        out.mkdir(parents=True, exist_ok=True)
        src = appex / "Contents" / "Resources"
        if not src.is_dir() or src.is_symlink():
            continue
        for root, dirs, names in os.walk(src, followlinks=False):
            r = Path(root)
            dirs[:] = [d for d in dirs if not (r / d).is_symlink()]
            target = out / r.relative_to(src)
            target.mkdir(parents=True, exist_ok=True)
            for n in names:
                f = r / n
                if f.is_symlink() or not f.is_file():
                    continue
                files += 1
                total += f.stat().st_size
                if files > MAX_STAGE_FILES or total > MAX_STAGE_BYTES:
                    raise InputError(f"the Safari extensions in {path.name} hold more than {MAX_STAGE_FILES:,} files "
                                     f"or {MAX_STAGE_BYTES // (1024 * 1024)} MB; give --path to fewer")
                shutil.copyfile(f, target / n)
    return appexes


# ------------------------------------------------------------------------------------------- the checks

def site_permissions(info: dict) -> tuple[list[dict], str]:
    """An app extension's site access, graded as Chrome's host permissions are: (permissions, level)."""
    ns: dict = info["NSExtension"] if isinstance(info.get("NSExtension"), dict) else {}
    access = ns.get("SFSafariWebsiteAccess")
    if not isinstance(access, dict):
        return [], "not declared"
    level = access.get("Level")
    level = level if isinstance(level, str) else ""
    if level == "All":
        tier, why = browserext.ALL_SITES
        return [{"name": ALL_SITES_PATTERN, "kind": "site", "optional": False, "tier": tier, "why": why}], "All"
    if level == "Some":
        domains = access.get("Allowed Domains")
        out = []
        for d in (domains if isinstance(domains, list) else [])[:browserext.MAX_ROWS]:
            if isinstance(d, str) and d.strip():
                tier, why = browserext.ALL_SITES if d.strip() in ("*", "*.*") else browserext.SOME_SITES
                out.append({"name": d.strip()[:300], "kind": "site", "optional": False, "tier": tier, "why": why})
        return out, "Some"
    return [], level or "not declared"


def _listed(ns: dict, key: str, field: str) -> list[str]:
    items = ns.get(key)
    return [i[field].strip()[:300] for i in (items if isinstance(items, list) else [])
            if isinstance(i, dict) and isinstance(i.get(field), str) and i[field].strip()]


def blocker_rules(folder: Path) -> dict:
    """A content blocker's rules, from the JSON files in its resources that hold a list of trigger and action rules:
    how many, and which actions."""
    rules, actions, files = 0, set(), []
    try:
        candidates = sorted(p for p in folder.iterdir() if p.suffix == ".json" and p.is_file())
    except OSError:
        candidates = []
    for p in candidates[:MAX_RULES_FILES]:
        if p.stat().st_size > browserext.MAX_MANIFEST_BYTES:
            continue
        try:
            data = jsonsafe.loads(p.read_bytes())
        except (ValueError, RecursionError, UnicodeDecodeError, OSError):
            continue
        if not isinstance(data, list) or not data or not all(isinstance(r, dict) and "action" in r for r in data):
            continue
        files.append(p.name)
        rules += len(data)
        for r in data:
            a = r["action"].get("type") if isinstance(r["action"], dict) else None
            if isinstance(a, str):
                actions.add(a if a in CONTENT_BLOCKER_ACTIONS else "other")
    return {"rules": rules, "actions": sorted(actions), "files": files}


def analyse(appex: Path, staged: Path, rel: str, budget: list[int]) -> dict:
    """One Safari extension: its bundle's Info.plist (from appex) and its resources (staged, a copy)."""
    info = read_plist(appex / "Contents" / "Info.plist") or {}
    ns: dict = info["NSExtension"] if isinstance(info.get("NSExtension"), dict) else {}
    point = ns.get("NSExtensionPointIdentifier")
    kind = POINTS.get(point, "web") if isinstance(point, str) else "web"
    bundle_id = _text(info, "CFBundleIdentifier")
    version = _text(info, "CFBundleShortVersionString", 100) or _text(info, "CFBundleVersion", 100)
    name = _text(info, "CFBundleDisplayName") or _text(info, "CFBundleName") or appex.stem
    app = app_of(appex)
    safari: dict = {"kind": kind, "kind_label": KINDS[kind], "bundle_id": bundle_id, "team": "",
              "app": app.name if app else "", "executable": _text(info, "CFBundleExecutable"),
              "site_access": "", "rules": None}
    if kind == "web":
        e = browserext.analyse(staged, rel, budget)
        if e.get("unreadable"):
            e.update({"name": name, "version": version})
        e["update_url"], e["update_source"] = "", ""  # Safari updates come with the app, not from an update_url
    else:
        if kind == "app":
            perms, level = site_permissions(info)
            scripts = _listed(ns, "SFSafariContentScript", "Script")
            sheets = _listed(ns, "SFSafariStyleSheet", "Style Sheet")
            code = browserext.code_checks(staged, budget, set(scripts) | set(sheets))
            signals: list[dict] = []
            if scripts and level == "All":
                signals.append({"id": "cs-all-sites", "title": browserext.SIGNALS["cs-all-sites"],
                                "tier": browserext.SIGNAL_TIER["cs-all-sites"], "file": "Info.plist", "line": None,
                                "detail": "SFSafariContentScript: " + ", ".join(scripts[:5])})
            order = {t: i for i, t in enumerate(browserext.TIERS)}
            signals += sorted(code["signals"], key=lambda x: (order[x["tier"]], x["id"]))
            safari["site_access"] = level
            matches = ["<all_urls>"] if scripts and level == "All" else \
                sorted(p["name"] for p in perms) if scripts else []
        else:  # a content blocker: rules Safari applies; it cannot run code or read pages
            perms, signals, matches = [], [], []
            code = {"hosts_by_file": {}, "hosts_all": [], "hosts_capped": False, "facts": {}, "node_modules": False}
            safari["rules"] = blocker_rules(staged)
        tiers = [p["tier"] for p in perms] + [s["tier"] for s in signals]
        e = {"id": "", "id_from_key": "", "name": name, "version": version, "manifest_version": None,
             "description": "", "author": "", "homepage": "", "update_url": "", "update_source": "",
             "folder": rel, "installed": True, "permissions": perms, "signals": signals, "content_matches": matches,
             "hosts_by_file": code["hosts_by_file"], "hosts_all": code["hosts_all"],
             "hosts_capped": code["hosts_capped"], "code_facts": code["facts"], "node_modules": code["node_modules"],
             "tier": browserext._highest(tiers) if tiers else "low", "known_bad": None}
    e["id"] = bundle_id
    e["safari"] = safari
    return e


# ------------------------------------------------------------------------------------------- the signature

def _run(cmd: list[str], run) -> tuple[int, str]:
    done = run(cmd, capture_output=True, text=True, timeout=TOOL_TIMEOUT, check=False)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def signature(bundle: Path, gatekeeper: bool, run=subprocess.run, platform: str | None = None) -> dict:
    """Apple's check of a bundle's code signature (macOS only): status verified, failed (changed after signing),
    unsigned, adhoc (signed by no one) or not_checked; team; signed_by (the first Authority); and for an app what
    Gatekeeper decides (gatekeeper: accepted or rejected, source)."""
    out = {"status": "not_checked", "detail": "", "team": "", "signed_by": "", "gatekeeper": "", "source": ""}
    if (platform or sys.platform) != "darwin":
        out["detail"] = "the code signature is checked on macOS only (Apple's codesign and spctl)"
        return out
    if not (Path(CODESIGN).is_file() and (not gatekeeper or Path(SPCTL).is_file())):
        out["detail"] = f"{CODESIGN} or {SPCTL} was not found"
        return out
    try:
        verify_rc, verify_text = _run([CODESIGN, "--verify", "--strict", "--deep", str(bundle)], run)
        _, shown = _run([CODESIGN, "-dv", "--verbose=2", str(bundle)], run)
        gk_rc, gk_text = _run([SPCTL, "--assess", "--type", "execute", "-vv", str(bundle)], run) if gatekeeper \
            else (None, "")
    except subprocess.TimeoutExpired:
        out["detail"] = f"codesign or spctl did not finish in {TOOL_TIMEOUT} seconds"
        return out
    except OSError as exc:
        out["detail"] = f"codesign or spctl could not be run ({exc})"
        return out
    lines = [line.strip() for line in shown.splitlines()]
    authorities = [line.split("=", 1)[1] for line in lines if line.startswith("Authority=")]
    team = next((line.split("=", 1)[1] for line in lines if line.startswith("TeamIdentifier=")), "")
    out["team"] = team if TEAM_RE.match(team) else ""
    out["signed_by"] = authorities[0][:200] if authorities else ""
    if gatekeeper:
        out["gatekeeper"] = "accepted" if gk_rc == 0 else "rejected"
        out["source"] = next((line.split("=", 1)[1].strip()[:100] for line in gk_text.splitlines()
                              if line.strip().startswith("source=")), "")
    if "not signed at all" in shown or "not signed at all" in verify_text:
        out["status"], out["detail"] = "unsigned", "it is not signed at all"
    elif verify_rc != 0:  # before ad hoc: a bundle signed ad hoc and then changed has failed, not just ad hoc
        why = next((line.strip() for line in verify_text.splitlines() if line.strip()), "")[:300]
        out["status"], out["detail"] = "failed", f"its signature does not verify ({why or 'codesign failed'}): " \
                                                  "it was changed after it was signed"
    elif any(line == "Signature=adhoc" for line in lines):
        out["status"], out["detail"] = "adhoc", "it is signed ad hoc: by no one, so the signature says nothing about " \
                                                "who made it"
    else:
        out["status"] = "verified"
        out["detail"] = f"signed by {out['signed_by'] or 'an unknown signer'}" + \
                        (f" (team {out['team']})" if out["team"] else "")
    return out


def distribution(sig: dict) -> str:
    """Where the extension came from, by its signature, for the report."""
    if sig["status"] == "not_checked":
        return "not checked"
    if sig["status"] != "verified":
        return {"unsigned": "unsigned", "adhoc": "signed ad hoc"}.get(sig["status"], "signature fails")
    if sig["source"]:
        return sig["source"] + ("" if sig["gatekeeper"] == "accepted" else " (Gatekeeper rejects it)")
    if sig["signed_by"].startswith("Apple Mac OS Application Signing"):
        return "Mac App Store"
    if sig["signed_by"].startswith("Developer ID Application"):
        return "Developer ID"
    return sig["signed_by"] or "signed"


# ------------------------------------------------------------------------------------------- the whole input

def safari_id(bundle_id: str, team: str) -> str:
    return f"{bundle_id} ({team})" if bundle_id and team else bundle_id


def assess(path: Path, staged: Path, browser: str | None = None, run=subprocess.run,
           platform: str | None = None) -> dict:
    """Every Safari extension in path (read there for its Info.plist and signature; its resources from staged, the
    copy stage() made), each checked against the known-bad list."""
    from . import integrity

    appexes = find(path)
    budget = [browserext.READ_TOTAL_BYTES]
    signatures: dict[Path, dict] = {}
    found = []
    for appex in appexes:
        rel = relative(appex)
        e = analyse(appex, staged / rel, rel, budget)
        app = app_of(appex)
        bundle = app or appex
        if bundle not in signatures:
            signatures[bundle] = signature(bundle, gatekeeper=app is not None, run=run, platform=platform)
        sig = signatures[bundle]
        e["safari"]["signature"] = sig
        e["safari"]["team"] = sig["team"]
        e["update_source"] = distribution(sig)
        e["id"] = safari_id(e["safari"]["bundle_id"], sig["team"])
        e["known_bad"] = integrity.known_bad_extension(e["id"], e["version"], "safari_extensions") \
            or integrity.known_bad_extension(e["safari"]["bundle_id"], e["version"], "safari_extensions")
        found.append(e)
    listed = integrity.load_known_bad()
    return {"extensions": found, "single": len(found) == 1 and (path.suffix in (".appex", ".app")),
            "browser": "Safari", "family": "safari",
            "known_bad_list": {"updated": listed.get("updated"),
                               "entries": len(listed.get("safari_extensions") or [])}}


def warnings(info: dict) -> tuple[list[str], list[str]]:
    """(alerts, ordinary warnings) for Safari: the signature, and the native code every Safari extension ships."""
    alerts, other = [], []
    seen: set[str] = set()
    for e in info["extensions"]:
        s = e["safari"]
        sig = s["signature"]
        who = browserext.label(e)
        holder = s["app"] or e["folder"]
        if holder not in seen:
            seen.add(holder)
            if sig["status"] == "failed":
                alerts.append(f"CODE SIGNATURE DOES NOT VERIFY: {holder}: {sig['detail']}. Do not run it; find out "
                              "where this copy came from")
            elif sig["status"] in ("unsigned", "adhoc"):
                other.append(f"{holder}: {sig['detail']}. macOS will not open it without the user overriding "
                             "Gatekeeper; find out where it came from")
            elif sig["gatekeeper"] == "rejected":
                other.append(f"{holder} is signed ({sig['detail']}) but Gatekeeper rejects it"
                             + (f" ({sig['source']})" if sig["source"] else ""))
            elif sig["status"] == "not_checked":
                other.append(f"The code signature of {holder} was not checked: {sig['detail']}")
        if e.get("unreadable"):
            continue
        if s["kind"] == "web" and any(p["name"] == "nativeMessaging" for p in e["permissions"]):
            other.append(f"{who} talks to native code in its app (nativeMessaging), which these checks do not "
                         "assess")
    return alerts, other

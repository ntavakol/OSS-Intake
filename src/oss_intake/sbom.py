"""SBOM input: a CycloneDX or SPDX JSON file, or a folder of them, read as a package inventory.

Recognised by content, not file name: CycloneDX has "bomFormat": "CycloneDX"; SPDX has "spdxVersion". GitHub's
dependency-graph export ({"sbom": {...SPDX...}}) is unwrapped. Each component is read by its package URL:

  CycloneDX  components, including nested ones; metadata.component is the SBOM's subject, not a package
  SPDX       packages, through their PACKAGE-MANAGER purl reference; the described package or the document name
             is the subject

A component with no purl, a purl of a type OSV does not cover, a version range, or an OS package whose distro or
release cannot be told is listed as not checked with the reason; nothing is dropped silently. The subject
becomes the `system` label and a component's supplier the `supplier` label, so packages.csv and the executive
summary group by them. Structural problems (not JSON, not an SBOM, too large) stop the run before any lookup.

A VS Code extension (purl pkg:vscode-extension/publisher/name@version, as the osquery collector writes for
osquery's vscode_extensions table) is not a package OSV covers: it is checked against the VS Code Marketplace
removal list and looked up on Open VSX instead (vscode.assess_listed), for each system that has it.

Two CycloneDX component properties are read, so a collector (examples/osquery) can say more than a purl does:
  oss-intake:not-checked     why a component without a purl cannot be checked (a Homebrew formula, the OS)
  oss-intake:label:<key>     a label for the package, e.g. oss-intake:label:location = ~/app/.venv

A browser extension (from the osquery collector's chrome_extensions, firefox_addons and safari_extensions) has
no purl oss-intake can check. It is a component with oss-intake:browser (chrome, edge, brave, firefox or safari)
and oss-intake:browser-extension-id, and may carry oss-intake:manifest (the manifest osquery read, Chromium
only), oss-intake:manifest-sha256, oss-intake:turned-on, oss-intake:from-store and oss-intake:in-profile (yes
or no; no for a leftover copy of an older version that Chrome has not removed),
oss-intake:update-url, and for Firefox oss-intake:addon-type, oss-intake:addon-location and
oss-intake:source-url. They are gathered by browser, ID, version and manifest, with the systems that have each
(browserext.assess_listed). The SBOM's metadata property oss-intake:platform (darwin) says a system is a Mac,
where osquery returns no browser extensions at all when it may not read the profiles, and
oss-intake:browser-tables names the browser tables the collector read (even with no rows).
"""

from __future__ import annotations

import hashlib
import re
from collections import deque
from pathlib import Path
from urllib.parse import unquote

from . import jsonsafe, os_packages
from .inputs import InputError, _row_purl
from .models import normalise_purl
from .vscode import _key

MAX_FILE_BYTES = 200 * 1024 * 1024
MAX_FILES = 5000
MAX_COMPONENTS = 500_000
NOT_CHECKED_PROP = "oss-intake:not-checked"
LABEL_PROP = "oss-intake:label:"
_LABEL_KEY = re.compile(r"^[a-z][a-z0-9_ -]{0,39}$")
MAX_EXTENSIONS = 50_000  # distinct extension versions across the SBOMs
_VSCODE = re.compile(r"^pkg:vscode-extension/(?P<ns>[^/@?#]{1,200})/(?P<name>[^/@?#]{1,200})"
                     r"@(?P<version>[^/@?#]{1,100})(?:[?#].*)?$", re.IGNORECASE)
# After percent-decoding, the parts must look like an extension ID and version as VS Code writes them.
_EXT_NS = re.compile(r"^[A-Za-z0-9][\w-]{0,99}$")
_EXT_NAME = re.compile(r"^[A-Za-z0-9][\w.-]{0,199}$")
_EXT_VERSION = re.compile(r"^\d[\w.+-]{0,99}$")
_CDX_SPECS = ("1.2", "1.3", "1.4", "1.5", "1.6", "1.7")
BROWSER_PROP = "oss-intake:browser"
BROWSERS = ("chrome", "edge", "brave", "firefox", "safari")
MAX_MANIFEST = 1024 * 1024  # characters of an oss-intake:manifest property
_CHROMIUM_ID = re.compile(r"^[a-p]{32}$")
_SAFARI_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$")
_PRINTABLE = re.compile(r"^[^\x00-\x1f\x7f]*$")


def kind_of(data: object) -> str | None:
    """'cyclonedx', 'spdx' or None."""
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("sbom"), dict) and "spdxVersion" in data["sbom"]:
        return "spdx"
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if str(data.get("spdxVersion", "")).startswith("SPDX-"):
        return "spdx"
    return None


def _peek(path: Path) -> str | None:
    """Cheap content check used to classify --path: is this file an SBOM?"""
    try:  # by its first bytes whatever its size, so an SBOM over MAX_FILE_BYTES is refused by _load, not scanned
        with open(path, "rb") as fh:
            head = fh.read(4096).decode("utf-8-sig", errors="replace")
    except OSError:
        return None
    if '"bomFormat"' in head and "CycloneDX" in head:
        return "cyclonedx"
    if '"spdxVersion"' in head or ('"sbom"' in head and "SPDX-" in head):
        return "spdx"
    return None


# The only other files an SBOM folder may hold: notes. Nothing that could list packages (a lockfile, a CSV
# inventory, a YAML environment) counts as a note, so a folder holding one is scanned as a folder instead.
_DOC_SUFFIXES = (".md", ".rst")
_DOC_NAMES = ("README", "LICENSE", "NOTICE", "CHANGELOG")


def _is_doc(p: Path) -> bool:
    from .inputs import LOCKFILES

    if LOCKFILES.match(p.name):
        return False
    stem = p.name.upper().split(".", 1)[0]
    return p.suffix.lower() in _DOC_SUFFIXES or (stem in _DOC_NAMES and p.suffix.lower() in ("", ".txt"))


def _iter_files(path: Path):
    """Regular files under a folder, subfolders included (an S3 sync keeps the bucket's folders), in no set order,
    skipping hidden files and folders. Lazy, so a caller can stop at the first file that settles a question."""
    import os

    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            if not name.startswith("."):
                yield Path(root) / name


def _walk(path: Path) -> list[Path]:
    out = []
    for p in _iter_files(path):
        out.append(p)
        if len(out) > MAX_FILES * 2:
            break
    return sorted(out)


def is_sbom(path: Path) -> bool:
    """An SBOM file, or a folder (subfolders included) whose files are all SBOMs, apart from notes such as a
    README. A folder holding anything else, say package.json or a JAR, is an application folder and is scanned.
    A folder that mixes SBOMs with other JSON files is refused by read() with the names, not guessed."""
    if path.is_file():
        return path.suffix.lower() == ".json" and _peek(path) is not None
    if path.is_dir():
        found = False
        for n, p in enumerate(_iter_files(path)):
            if _is_doc(p):
                continue
            # Stop at the first file an SBOM folder would not hold: an application folder is not walked in full.
            if p.suffix.lower() != ".json" or p.name in ("package.json", "composer.json", "tsconfig.json"):
                return False
            if not found and n < 200:
                found = _peek(p) is not None
        return found
    return False


def _load(path: Path) -> dict:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise InputError(f"{path.name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB; split it")
    try:
        data = jsonsafe.loads(path.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InputError(f"{path.name} is not valid JSON: {exc or 'nested too deeply'}") from None
    kind = kind_of(data)
    if kind is None:
        raise InputError(f"{path.name} is not a CycloneDX or SPDX JSON SBOM")
    if kind == "spdx" and isinstance(data.get("sbom"), dict):
        data = data["sbom"]  # GitHub dependency graph export
    data["_kind"] = kind
    return data


def _props(component: dict) -> dict:
    return {str(p.get("name")): str(p.get("value")) for p in _list(component.get("properties"), "properties")
            if isinstance(p, dict) and p.get("name")}


def _list(value: object, what: str) -> list:
    """value as a list ([] when absent). Any other type is an input error: read as absent, it would drop the
    packages under it without a word."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise InputError(f"SBOM field '{what}' must be a list, not {type(value).__name__}")
    return value


def _is_package_subject(purl: str, kind: object) -> bool:
    """An SBOM's subject that is a published package to check: one its producer calls a library or framework
    (CycloneDX type, SPDX primaryPackagePurpose), as a vendor SBOM for a library does. The project an SBOM tool
    was run on (cyclonedx-npm, cyclonedx-py, cdxgen: an application, often private) is not looked up: its name
    would go to OSV and deps.dev, and a public package of the same name could lend it advisories."""
    ptype = purl[4:].split("/", 1)[0].lower() if purl.startswith("pkg:") else ""
    return (bool(ptype) and ptype not in ("oci", "docker", "github", "generic")
            and str(kind or "").lower() in ("library", "framework"))


def _cyclonedx(data: dict) -> tuple[str, list[tuple[str, str, str, dict]]]:
    spec = str(data.get("specVersion", ""))
    if spec not in _CDX_SPECS:
        raise InputError(f"CycloneDX specVersion '{spec}' is not supported ({', '.join(_CDX_SPECS)})")
    metadata = data.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    meta: dict = component if isinstance(component, dict) else {}
    subject = " ".join(x for x in (str(meta.get("name") or ""), str(meta.get("version") or "")) if x)
    out = []
    # The subject is checked like any package when it is one (a vendor SBOM for a library names the library
    # there), and so are the components nested under it; an image or OS subject is not a package.
    queue = deque(_list(data.get("components"), "components"))
    queue.extend(_list(meta.get("components"), "metadata.component.components"))
    if meta.get("purl") and _is_package_subject(str(meta["purl"]), meta.get("type")):
        queue.appendleft({k: v for k, v in meta.items() if k != "components"})
    seen = 0
    while queue:
        c = queue.popleft()  # a deque: list.pop(0) made the walk quadratic, a hang for a large file
        seen += 1
        if seen > MAX_COMPONENTS:
            raise InputError(f"more than {MAX_COMPONENTS} components; split the SBOMs into smaller sets")
        if not isinstance(c, dict):
            continue
        queue.extend(_list(c.get("components"), "components"))
        if not c.get("purl") and (c.get("type") in ("operating-system", "file")
                                  or any(p.get("name") == "aquasecurity:trivy:Class"
                                         for p in _list(c.get("properties"), "properties") if isinstance(p, dict))):
            continue  # the OS itself, a file, or a scanned target such as a lockfile: not packages
        sup = c.get("supplier")
        supplier = (sup.get("name") if isinstance(sup, dict) else "") or c.get("publisher") or ""
        name = str(c.get("name") or "") + (f" {c.get('version')}" if c.get("version") else "")
        props = _props(c)
        if BROWSER_PROP in props:  # its name and version apart, as a browser extension's name may hold spaces
            props["\0name"], props["\0version"] = str(c.get("name") or ""), str(c.get("version") or "")
        out.append((str(c.get("purl") or ""), name, str(supplier), props))
    return subject, out


def _spdx(data: dict) -> tuple[str, list[tuple[str, str, str, dict]]]:
    if not str(data.get("spdxVersion", "")).startswith(("SPDX-2.2", "SPDX-2.3")):
        raise InputError(f"SPDX version '{data.get('spdxVersion')}' is not supported (2.2, 2.3)")
    described = {d for d in _list(data.get("documentDescribes"), "documentDescribes") if isinstance(d, str)}
    described |= {r["relatedSpdxElement"] for r in _list(data.get("relationships"), "relationships")
                  if isinstance(r, dict) and r.get("relationshipType") == "DESCRIBES"
                  and r.get("spdxElementId") == "SPDXRef-DOCUMENT" and isinstance(r.get("relatedSpdxElement"), str)}
    subject = str(data.get("name") or "")
    out: list[tuple[str, str, str, dict]] = []
    for p in _list(data.get("packages"), "packages"):
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "") + (f" {p.get('versionInfo')}" if p.get("versionInfo") else "")
        # The document describes one root (a repository, an image) or, as Amazon Inspector writes it, each package.
        # Only a single described element is the subject; several are packages like any other.
        purls = [r.get("referenceLocator") for r in _list(p.get("externalRefs"), "externalRefs") if isinstance(r, dict)
                 and str(r.get("referenceType", "")).lower() == "purl"
                 and str(r.get("referenceCategory", "")).upper().replace("_", "-") == "PACKAGE-MANAGER"]
        if len(described) == 1 and p.get("SPDXID") in described:
            subject = str(p.get("name") or subject)
            # A described package with a package URL and the purpose LIBRARY or FRAMEWORK (a vendor SBOM for one
            # library) is checked like the others.
            if not (purls and _is_package_subject(str(purls[0]), p.get("primaryPackagePurpose"))):
                continue
        supplier = str(p.get("supplier") or "").removeprefix("Organization: ").removeprefix("Person: ")
        if supplier.upper() == "NOASSERTION":
            supplier = ""
        out.append((str(purls[0]) if purls else "", name, supplier, {}))
    return subject, out


def is_container(data: dict) -> bool:
    """Whether an SBOM's subject is a container image: CycloneDX metadata.component of type container (as
    Trivy and Syft write for an image), or an SPDX document describing one package whose purpose is CONTAINER or
    whose package URL is an image (pkg:oci, pkg:docker)."""
    if data.get("_kind") == "cyclonedx":
        meta = data.get("metadata")
        comp = meta.get("component") if isinstance(meta, dict) else None
        if not isinstance(comp, dict):
            return False
        return (str(comp.get("type") or "").lower() == "container"
                or str(comp.get("purl") or "").startswith(("pkg:oci/", "pkg:docker/")))
    described = {d for d in (data.get("documentDescribes") or []) if isinstance(d, str)}
    described |= {r["relatedSpdxElement"] for r in (data.get("relationships") or [])
                  if isinstance(r, dict) and r.get("relationshipType") == "DESCRIBES"
                  and r.get("spdxElementId") == "SPDXRef-DOCUMENT" and isinstance(r.get("relatedSpdxElement"), str)}
    if len(described) != 1:
        return False
    for p in data.get("packages") or []:
        if isinstance(p, dict) and p.get("SPDXID") in described:
            purls = [str(r.get("referenceLocator") or "") for r in p.get("externalRefs") or [] if isinstance(r, dict)]
            return (str(p.get("primaryPackagePurpose") or "").upper() == "CONTAINER"
                    or any(u.startswith(("pkg:oci/", "pkg:docker/")) for u in purls))
    return False


def files_of(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files = [p for p in _walk(path) if not _is_doc(p)]
    if len(files) > MAX_FILES:
        raise InputError(f"{path.name} holds more than {MAX_FILES} SBOM files; split the folder")
    others = [str(p.relative_to(path)) for p in files if _peek(p) is None]
    if others:
        raise InputError(f"{path.name} mixes SBOMs with other files ({', '.join(others[:5])}"
                         f"{' ...' if len(others) > 5 else ''}); pass a folder that holds only SBOMs")
    return files


def read(path: Path) -> tuple[list[dict], dict, dict]:
    """Returns (entries [{"purl", "labels"}], OS package queries {purl: query}, info for the report).

    Every file is read and validated before anything is looked up."""
    found: dict[str, dict[str, set[str]]] = {}
    os_queries: dict[str, dict] = {}
    info: dict = {"files": 0, "formats": {}, "components": 0, "packages": 0, "not_checked": [], "containers": 0}
    extensions: dict[tuple[str, str], set[str]] = {}  # (_key(id), version): systems
    browser: dict[tuple[str, str, str, str], dict] = {}  # (browser, id, version, manifest): what was seen
    browser_systems: set[str] = set()
    macs: set[str] = set()
    looked: set[str] = set()  # systems whose collector read a browser table
    ext_shown: dict[tuple[str, str], str] = {}  # the ID as first written
    errors: list[str] = []
    for f in files_of(path):
        try:
            data = _load(f)
            subject, comps = (_cyclonedx if data["_kind"] == "cyclonedx" else _spdx)(data)
        except InputError as exc:
            errors.append(str(exc))
            continue
        info["files"] += 1
        info["containers"] += is_container(data)
        fmt = (f"CycloneDX {data.get('specVersion')}" if data["_kind"] == "cyclonedx"
               else str(data.get("spdxVersion")))
        info["formats"][fmt] = info["formats"].get(fmt, 0) + 1
        system = subject or f.stem
        if data["_kind"] == "cyclonedx":
            if _meta(data, "oss-intake:platform").lower() == "darwin":
                macs.add(system)
            if _meta(data, "oss-intake:browser-tables"):
                looked.add(system)
        for raw_purl, name, supplier, props in comps:
            info["components"] += 1
            if info["components"] > MAX_COMPONENTS:
                raise InputError(f"more than {MAX_COMPONENTS} components; split the SBOMs into smaller sets")
            if not raw_purl and (BROWSER_PROP in props or "oss-intake:browser-other" in props):
                # Any browser component, checked or not, shows osquery could read that system's profiles.
                browser_systems.add(system)
                if BROWSER_PROP not in props:
                    info["not_checked"].append({"component": (name or "")[:200], "system": system,
                                                "reason": props.get("oss-intake:not-checked", "")[:300]
                                                or "an extension of a browser oss-intake does not check"})
                    continue
                why = _browser_entry(browser, props, name, system)
                if why:
                    info["not_checked"].append({"component": (name or "")[:200], "system": system, "reason": why})
                continue
            if (raw_purl or "").lower().startswith("pkg:vscode-extension/"):
                ext = _VSCODE.match(raw_purl)
                ns, nm, ver = ((unquote(ext["ns"]), unquote(ext["name"]), unquote(ext["version"])) if ext
                               else ("", "", ""))
                if not (_EXT_NS.match(ns) and _EXT_NAME.match(nm) and _EXT_VERSION.match(ver)):
                    info["not_checked"].append({
                        "component": (name or raw_purl)[:200], "system": system,
                        "reason": "a VS Code extension purl needs publisher/name@version "
                                  "(pkg:vscode-extension/ms-python/python@2026.1.0)"})
                    continue
                ext_key = (_key(f"{ns}.{nm}"), ver)
                if ext_key not in extensions and len(extensions) >= MAX_EXTENSIONS:
                    raise InputError(f"more than {MAX_EXTENSIONS} VS Code extension versions; split the SBOMs")
                ext_shown.setdefault(ext_key, f"{ns}.{nm}")
                extensions.setdefault(ext_key, set()).add(system)
                continue
            purl, why = _purl(raw_purl, props, os_queries)
            if not raw_purl and props.get(NOT_CHECKED_PROP):
                why = props[NOT_CHECKED_PROP][:300]
            if not purl:
                info["not_checked"].append({"component": name or raw_purl, "system": system, "reason": why})
                continue
            labels = found.setdefault(purl, {})
            labels.setdefault("system", set()).add(system)
            if supplier:
                labels.setdefault("supplier", set()).add(supplier)
            for key, value in props.items():
                if key.startswith(LABEL_PROP) and value:
                    labels.setdefault(_label_key(key[len(LABEL_PROP):], f.name), set()).add(value[:300])
    if errors:
        shown = "\n  ".join(errors[:20])
        raise InputError(f"{len(errors)} file(s) could not be read as SBOMs; nothing was looked up:\n  {shown}")
    if not found and not info["not_checked"] and not extensions and not browser:
        raise InputError(f"{path.name} lists no components")
    info["packages"] = len(found)
    info["vscode_extensions"] = [{"id": ext_shown[(k, v)], "version": v, "systems": sorted(s)}
                                 for (k, v), s in sorted(extensions.items())]
    info["browser_extensions"] = [
        {**{k: v for k, v in e.items() if k not in ("channels", "manifest_keys")},
         "systems": sorted(e["systems"]), "on": sorted(e["on"]), "off": sorted(e["off"]),
         "from_store": sorted(e["from_store"]), "not_from_store": sorted(e["not_from_store"]),
         "leftover": sorted(e["leftover"]), "channel": ", ".join(sorted(e["channels"])),
         "manifests_seen": max(1, len(e["manifest_keys"]))}
        for _, e in sorted(browser.items())]
    # Macs that list no browser extensions: osquery returns none for a profile it may not read. Named when the
    # collector read the browser tables for that Mac, or when other systems list some (an older pack may not ask).
    info["macs_without_browser_extensions"] = sorted(m for m in macs - browser_systems if browser or m in looked)
    entries = [{"purl": p, "labels": {k: "; ".join(sorted(v)) for k, v in sorted(lb.items())}}
               for p, lb in sorted(found.items())]
    return entries, os_queries, info


def _meta(data: dict, name: str) -> str:
    """A CycloneDX metadata property's value, or ""."""
    meta = data.get("metadata")
    props = meta.get("properties") if isinstance(meta, dict) else None
    for p in props if isinstance(props, list) else []:
        if isinstance(p, dict) and p.get("name") == name:
            return str(p.get("value") or "").strip()[:200]
    return ""


def _browser_entry(found: dict, props: dict, name: str, system: str) -> str:
    """Add one browser extension component to found; returns why it cannot be checked, or "" when added."""
    from .firefox import GECKO_ID_RE

    kind = props.get(BROWSER_PROP, "").strip().lower()
    ext_id = props.get("oss-intake:browser-extension-id", "").strip()
    shown, version = props.get("\0name", name).strip(), props.get("\0version", "").strip()
    if kind not in BROWSERS:
        return f"a browser extension of '{kind[:40]}': oss-intake checks {', '.join(BROWSERS)}"
    ok = {"firefox": GECKO_ID_RE, "safari": _SAFARI_ID}.get(kind, _CHROMIUM_ID).match(ext_id)
    if not ok:
        return f"a {kind} extension needs its ID in oss-intake:browser-extension-id"
    manifest = props.get("oss-intake:manifest", "")
    if len(manifest) > MAX_MANIFEST:
        return f"its oss-intake:manifest is over {MAX_MANIFEST // 1024} KB"
    if not (_PRINTABLE.match(shown) and _PRINTABLE.match(version)) or len(version) > 100:
        return "its name or version holds control characters, or the version is over 100 characters"
    digest = props.get("oss-intake:manifest-sha256", "").strip().lower()
    # One row per extension version: machines that report its manifest differently (a hash or none, an older
    # osquery) are the same extension. The first manifest is graded; how many were seen is kept.
    key = (kind, ext_id.lower() if kind != "firefox" else ext_id, version)
    if key not in found and len(found) >= MAX_EXTENSIONS:
        raise InputError(f"more than {MAX_EXTENSIONS} browser extension versions; split the SBOMs")
    e = found.setdefault(key, {
        "browser": kind, "id": ext_id, "name": shown[:200], "version": version, "manifest": manifest,
        "update_url": props.get("oss-intake:update-url", "")[:300],
        "addon_type": props.get("oss-intake:addon-type", "")[:40],
        "addon_location": props.get("oss-intake:addon-location", "")[:60],
        "source_url": props.get("oss-intake:source-url", "")[:300],
        "systems": set(), "on": set(), "off": set(), "from_store": set(), "not_from_store": set(),
        "leftover": set(), "channels": set(), "manifest_keys": set(),
        "team": props.get("oss-intake:safari-team", "")[:20]})
    if manifest or digest:
        e["manifest_keys"].add(digest or hashlib.sha256(manifest.encode("utf-8", "replace")).hexdigest())
    if manifest and not e["manifest"]:
        e["manifest"] = manifest
    channel = props.get("oss-intake:browser-channel", "").strip().lower()[:40]
    if channel:
        e["channels"].add(channel)
    e["systems"].add(system)
    on = props.get("oss-intake:turned-on", "").strip().lower()
    if on in ("yes", "no"):
        e["on" if on == "yes" else "off"].add(system)
    if props.get("oss-intake:in-profile", "").strip().lower() == "no":
        e["leftover"].add(system)
    store = props.get("oss-intake:from-store", "").strip().lower()
    if store in ("yes", "no"):
        e["from_store" if store == "yes" else "not_from_store"].add(system)
    return ""


def _label_key(key: str, file: str) -> str:
    from .inputs import INVENTORY_KEYS
    from .inventory_report import BASE_FIELDS

    key = key.strip().lower()
    if not _LABEL_KEY.match(key) or key in INVENTORY_KEYS or key in BASE_FIELDS or key in (
            "labels", "system", "supplier", "compare_version", "upgrade_version"):
        raise InputError(f"{file}: property {LABEL_PROP}{key} is not a usable label name")
    return key


def _purl(raw: str, props: dict, os_queries: dict) -> tuple[str | None, str]:
    """(normalised purl, '') for a checkable component, or (None, why not)."""
    if not raw:
        return None, "no package URL (purl) in the SBOM"
    if not raw.startswith("pkg:") or "/" not in raw[4:]:
        return None, f"'{raw[:80]}' is not a package URL"
    if os_packages.is_os_purl(raw):
        query, why = os_packages.osv_query(raw, props)
        if not query:
            return None, why
        base = normalise_purl(raw.replace("pkg:dpkg/", "pkg:deb/", 1))
        if not base:
            return None, "unreadable package URL"
        # The distro stays in the package's identity: the same version in two releases is two packages.
        purl = f"{base}?distro={query['distro']}"
        os_queries[purl] = query
        return purl, ""
    try:
        return _row_purl({"purl": raw}), ""
    except ValueError as exc:
        return None, str(exc)

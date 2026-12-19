"""Upgrade comparison for an inventory: what is still known to be wrong at the minimum fix version and at the
latest release.

For each package row (see inventory_report.package_rows):
  upgrade_to       the lowest version that fixes every listed vulnerability with a fix (already on the row)
  upgrade_left     known vulnerabilities in that version, checked against OSV (one batched query)
  latest           the package's current default release on deps.dev (skipped with --no-latest)
  latest_left      known vulnerabilities in the latest release
  *_major          the upgrade crosses a major version (or a 0.x minor version), so expect breaking changes

A version with fewer known vulnerabilities is not proven safe: it may simply be less studied, or newer than
the advisories. The report says so.

A library with more than one npm name (jslibs: CKEditor 4) is asked of OSV under each, and its latest release is the
one under its current name.
"""

from __future__ import annotations

import copy
import re
from functools import cmp_to_key
from urllib.parse import quote, unquote

from . import jslibs
from . import versions as versions_mod
from .enrich.fixdates import API, _system_and_name
from .http import Http, HttpError, prefetch
from .merge import merge
from .models import Finding
from .os_packages import identity, is_os_purl
from .scanners import osv as osv_mod

_NUM = re.compile(r"v?(\d+)(?:\.(\d+))?")
# Pre-releases are never suggested as "latest": 3.0.0-beta3, 2.0b1, 1.0.0-rc.1, 5.0.0-M2, 1.2-SNAPSHOT, 1.0.dev3.
_PRERELEASE = re.compile(r"(?i)(alpha|beta|preview|snapshot|milestone|\brc\b|[-.]rc\.?\d|[-.]cr\d|[-.]m\d+$|"
                         r"\.dev\d*|-dev\b|-pre\b|-ea\b|\d(a|b|rc)\d+$)")


def is_prerelease(v: str) -> bool:
    return bool(_PRERELEASE.search(v or ""))


def breaking(current: str, target: str) -> bool:
    """True when moving from current to target crosses a semver compatibility line: a new major version, or a
    new minor version while the major is 0 (0.x releases may break on any minor bump)."""
    current, target = (re.sub(r"^\d+:", "", unquote(v or "")) for v in (current, target))  # drop an epoch
    a, b = _NUM.match(current), _NUM.match(target)
    if not a or not b:
        return False
    a_major, b_major = int(a.group(1)), int(b.group(1))
    if a_major != b_major:
        return b_major > a_major
    if a_major == 0:
        return int(b.group(2) or 0) > int(a.group(2) or 0)
    return False


def _target(r: dict) -> str:
    """The minimum fix version (upgrade_to may read 'gcc-defaults 1.214ubuntu2' for an OS package)."""
    return r.get("upgrade_version") or r["upgrade_to"]


def _with_version(purl: str, version: str) -> str:
    """The same package at another version, keeping qualifiers (an OS package's distro)."""
    head, _, query = purl.partition("?")
    return f"{head.rsplit('@', 1)[0]}@{version}" + (f"?{query}" if query else "")


def _current(purl: str) -> str:
    """The purl to ask deps.dev about for the latest release: an npm library's current name when it was renamed."""
    sn = _system_and_name(purl)
    if not sn or sn[0] != "npm" or jslibs.current_name(sn[1]) == sn[1]:
        return purl
    return f"pkg:npm/{quote(jslibs.current_name(sn[1]), safe='/')}@0"  # the version is not used


def latest_release(http: Http, purl: str) -> tuple[str, str] | None:
    """(version, publishedAt) of the latest stable version of the package on deps.dev, or None if unknown.
    deps.dev's default version is used when it is stable; otherwise (Maven's default can be a beta) the highest
    stable version is taken."""
    sn = _system_and_name(purl)
    if not sn:
        return None
    status, data = http.get_json(f"{API}/{sn[0]}/packages/{quote(sn[1], safe='')}")
    if status != 200 or not isinstance(data, dict):
        return None
    listed = [((v.get("versionKey") or {}).get("version") or "", bool(v.get("isDefault")),
               str(v.get("publishedAt") or "")) for v in data.get("versions") or []]
    stable = [(v, d, p) for v, d, p in listed if v and not is_prerelease(v)]
    default = next(((v, p) for v, d, p in stable if d), None)
    if default:
        return default
    if not stable:
        return None

    def by_version(x: tuple[str, bool, str], y: tuple[str, bool, str]) -> int:
        return versions_mod.compare(x[0], y[0])

    best = max(stable, key=cmp_to_key(by_version))
    return best[0], best[2]


def latest_version(http: Http, purl: str) -> str | None:
    found = latest_release(http, purl)
    return found[0] if found else None


def blank(rows: list[dict]) -> None:
    """The upgrade fields with nothing looked up (offline): the major-upgrade flag only, which needs no lookup."""
    for r in rows:
        r.update({"upgrade_left": None, "upgrade_major": False, "latest": "", "latest_published": "",
                  "latest_left": None, "latest_major": False})
        if r["upgrade_to"] and not r["malicious"]:
            r["upgrade_major"] = breaking(r.get("compare_version") or r["version"], _target(r))


def enrich(http: Http, rows: list[dict], latest: bool = True, os_queries: dict | None = None) -> dict:
    """Add upgrade fields to inventory rows in place: major-upgrade flags, the latest stable version from deps.dev
    (api.deps.dev, if latest) and the findings left at the fix and latest versions from an OSV scan (api.osv.dev).
    Returns info with status, latest_checked, latest_unknown, errors and latest (plus error if the scan failed)."""
    info: dict = {"status": "ok", "latest_checked": 0, "latest_unknown": 0, "errors": 0, "latest": latest}
    blank(rows)
    if latest:
        prefetch(http, [f"{API}/{sn[0]}/packages/{quote(sn[1], safe='')}"
                      for sn in (_system_and_name(_current(r["purl"])) for r in rows) if sn])
        for r in rows:
            try:
                found = latest_release(http, _current(r["purl"]))
            except HttpError:
                info["errors"] += 1
                continue
            if found:
                v, r["latest_published"] = found
                info["latest_checked"] += 1
                r["latest"] = v
                r["latest_major"] = breaking(r["version"], v)
            else:
                info["latest_unknown"] += 1
    targets: dict[str, set[str]] = {}
    for r in rows:
        if r["upgrade_to"] and not r["malicious"]:
            targets.setdefault(_with_version(r["purl"], _target(r)), set()).add("upgrade")
        if r["latest"] and r["latest"] != r["version"]:
            targets.setdefault(_with_version(r["purl"], r["latest"]), set()).add("latest")
    if not targets:
        return info
    names = {p: jslibs.every_name(p) for p in targets}
    try:
        osv_found = osv_mod.scan(http, sorted({n for ns in names.values() for n in ns}), os_queries)
    except HttpError as exc:
        info.update(status="failed", error=str(exc))
        return info
    # An OS package version OSV cannot be asked about (no distro query for it: an image's packages) was not
    # checked, so nothing is said about it rather than "0 known".
    index = osv_mod.os_query_index(os_queries)
    unasked = {p for p in targets if is_os_purl(p) and p not in (os_queries or {}) and identity(p) not in index}
    counts: dict[str, dict] = {}
    by_purl: dict[str, list[Finding]] = {}
    for f in osv_found:
        by_purl.setdefault(f.purl or "", []).append(f)
    for p, asked in names.items():
        left = by_purl.get(p, [])
        if len(asked) > 1:  # one advisory under two names counts once; copies, as two rows can share a version
            left = [copy.deepcopy(f) for n in asked for f in by_purl.get(n, [])]
            for f in left:
                f.purl = p
            left = merge(left)
        counts[p] = {"total": len(left), "critical": sum(1 for f in left if f.severity == "CRITICAL"),
                     "malicious": any(f.malicious for f in left)}
    empty = {"total": 0, "critical": 0, "malicious": False}
    for r in rows:
        fix_purl = _with_version(r["purl"], _target(r))
        if r["upgrade_to"] and not r["malicious"] and fix_purl not in unasked:
            r["upgrade_left"] = counts.get(fix_purl, empty)
        if r["latest"]:
            r["latest_left"] = (counts.get(_with_version(r["purl"], r["latest"]), empty)
                                if r["latest"] != r["version"] else
                                {"total": r["findings"], "critical": r["critical"], "malicious": r["malicious"]})
    return info


def describe(left: dict | None) -> str:
    """'0 known' / '2 known (1 critical)' / 'MALICIOUS'."""
    if left is None:
        return ""
    if left["malicious"]:
        return "malicious"
    return f"{left['total']} known" + (f" ({left['critical']} critical)" if left["critical"] else "")

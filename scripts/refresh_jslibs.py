"""Rebuild src/oss_intake/data/jslibs.json from a retire.js checkout (JavaScript libraries copied into extensions).

Usage, from the repository root, after cloning https://github.com/RetireJS/retire.js and checking out the commit
to use:
  python scripts/refresh_jslibs.py ../retire.js

retire.js (Apache-2.0, Copyright 2018 Erlend Oftedal; see NOTICE) recognises a library from its file name, the
SHA-1 of its content, or a regular expression over its content. This keeps, for each library:
- banner: the content patterns that read a leading comment (/*! jQuery v3.5.1 ...), run on the first 2 KB of
  every file;
- deep: the other content patterns (written for minified code), run only with --deep-js, in a worker process with
  a time limit, since some take time that grows with the square of a line's length;
- replace: retire.js's "filecontentreplace" patterns (also --deep-js only), as (pattern, replacement);
- filename, hashes: as retire.js has them;
- npm: the npm package OSV is asked about (retire.js's npmname, else its key when that is a valid npm name; or the
  first name in NPM_NAMES below), npm_also: other npm names it is published under, asked of OSV too, npm_from: the
  first version published under npm (NPM_FROM below), earlier ones being under the first of npm_also, and
  osv: whether it is asked. A library whose advisories in retire.js have no GitHub advisory ID is not in OSV's npm
  data, or not under that name; for those, vulnerabilities keeps retire.js's own version ranges. For a library that
  is asked, vulnerabilities keeps the advisories retire.js gives no GitHub advisory ID for, one entry per CVE, with
  the CVEs in CVES below added, so that each merges with OSV's advisory for the same CVE.
JavaScript patterns that Python's re cannot compile are left out and counted. The output records the commit.
"""

from __future__ import annotations

import json
import re
import subprocess  # noqa: S404  (git, with a list of arguments)
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "oss_intake" / "data" / "jslibs.json"
SOURCE_FILE = "repository/jsrepository-v4.json"
VERSION = r"[0-9][0-9.a-z_\-]+"  # what retire.js puts in place of §§version§§ (node/lib/retire.js)
# A pattern that starts by reading a comment: /* or /** or /*! or // or a " * " line inside one.
COMMENT_START = re.compile(r"^\^?(?:/\\\*|/\*|\\/\\\*|\s*\\\*|\s\*|//|\\/\\/|\(\?:\\\*\|)")
NPM_NAME = re.compile(r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")
LEAVE_OUT = {"retire-example", "dont check"}  # retire.js's own test entry; a list of page addresses only
IDENTIFIERS = ("summary", "CVE", "githubID", "retid", "bug", "issue")
# Libraries published under more than one npm name, for retire.js's key: the first name is the current one. OSV is
# asked about every name.
NPM_NAMES = {
    "ckeditor": ["ckeditor4", "ckeditor"],  # npm's ckeditor stops at 4.12.1; ckeditor4 starts at 4.13.0
}
# For a key in NPM_NAMES, the first version npm has under the first name. An earlier one is reported, and its release
# date looked up, under the second.
NPM_FROM = {"ckeditor": "4.13.0"}
# CVEs for retire.js entries that name none: (key, retid) -> CVE -> the page that confirms it. Only where a source
# names the CVE for the bug the entry describes: a wrong CVE would hide a real advisory. Left out on purpose:
# ckeditor 20, which says only "XSS", fixed in 4.14.0, a release that fixed two.
CVES: dict[tuple[str, str], dict[str, str]] = {
    # XSS by pasting into the Color Button dialog, the one security fix in 4.15.1.
    ("ckeditor", "19"): {"CVE-2020-27193": "https://osv.dev/vulnerability/GHSA-4m44-5j2g-xf64"},
    # ReDoS in the Autolink plugin (first) and in the Advanced Tab for Dialogs plugin (second), fixed in 4.16.0.
    ("ckeditor", "21"): {"CVE-2021-26272": "https://osv.dev/vulnerability/GHSA-wpvm-wqr4-p7cw",
                         "CVE-2021-26271": "https://osv.dev/vulnerability/GHSA-jv4c-7jqq-m34x"},
}


def _compile(pattern: str, skipped: list[str], where: str) -> str | None:
    py = pattern.replace("§§version§§", VERSION)
    try:
        rx = re.compile(py)
    except re.error as exc:
        skipped.append(f"{where}: {exc}")
        return None
    if rx.groups < 1:
        skipped.append(f"{where}: no group for the version")
        return None
    return py


def _replace(pattern: str, skipped: list[str], where: str) -> list[str] | None:
    m = re.fullmatch(r"/(.*[^\\])/([^/]+)/", pattern, re.S)  # retire.js's replacementMatch
    if not m:
        skipped.append(f"{where}: not /pattern/replacement/")
        return None
    py = _compile(m.group(1), skipped, where)
    if py is None:
        return None
    repl = re.sub(r"\$(\d)", r"\\\1", m.group(2))
    try:
        re.compile(py).sub(repl, "")  # a group the replacement names must exist
    except (re.error, IndexError) as exc:
        skipped.append(f"{where}: {exc}")
        return None
    return [py, repl]


def stale(repo: dict) -> list[str]:
    """Corrections above that no longer match retire.js's data, each to be looked at and changed or removed."""
    out = [f"NPM_NAMES: retire.js has no library {key}" for key in NPM_NAMES if key not in repo]
    for key, retid in CVES:
        ids = [v.get("identifiers") or {} for v in (repo.get(key) or {}).get("vulnerabilities") or []]
        entry = next((i for i in ids if i.get("retid") == retid), None)
        if entry is None:
            out.append(f"CVES: retire.js's {key} has no entry {retid}")
        elif entry.get("CVE") or entry.get("githubID"):
            out.append(f"CVES: retire.js's {key} entry {retid} now has identifiers of its own")
    return out


def _per_cve(key: str, vulns: list[dict]) -> list[dict]:
    """The entries with the CVEs in CVES added, and an entry for several CVEs split into one for each: OSV has an
    advisory for each, and two CVEs on one row would make each an alias of the other."""
    out = []
    for v in vulns:
        ids = v["identifiers"]
        cves = ids.get("CVE") or list(CVES.get((key, ids.get("retid") or ""), {}))
        out += [{**v, "identifiers": {**ids, "CVE": [c]}} for c in cves] or [v]
    return out


def build(repo: dict, commit: str, date: str) -> dict:
    skipped: list[str] = []
    libraries: dict[str, dict] = {}
    for key in sorted(repo):
        if key in LEAVE_OUT:
            continue
        entry = repo[key]
        ex = entry.get("extractors") or {}
        lib: dict = {"banner": [], "deep": [], "replace": [], "filename": [],
                     "hashes": dict(sorted((ex.get("hashes") or {}).items()))}
        for i, p in enumerate(ex.get("filecontent") or []):
            py = _compile(p, skipped, f"{key} filecontent {i}")
            if py is not None:
                lib["banner" if COMMENT_START.match(p) else "deep"].append(py)
        for i, p in enumerate(ex.get("filecontentreplace") or []):
            pair = _replace(p, skipped, f"{key} filecontentreplace {i}")
            if pair:
                lib["replace"].append(pair)
        for i, p in enumerate(ex.get("filename") or []):
            py = _compile(p, skipped, f"{key} filename {i}")
            if py is not None:
                lib["filename"].append(py)
        if not any(lib[k] for k in ("banner", "deep", "replace", "filename", "hashes")):
            continue
        vulns = entry.get("vulnerabilities") or []
        base = entry.get("basePurl") or ""
        name = entry.get("npmname") or (base[len("pkg:npm/"):] if base.startswith("pkg:npm/") else "") or key
        npm = name if NPM_NAME.match(name) and (not base or base.startswith("pkg:npm/")) else ""
        names = NPM_NAMES.get(key) or [npm]
        npm = names[0]
        ghsa = any((v.get("identifiers") or {}).get("githubID") for v in vulns)
        lib["npm"] = npm
        if names[1:]:
            lib["npm_also"] = names[1:]
            if key in NPM_FROM:
                lib["npm_from"] = NPM_FROM[key]
        lib["osv"] = bool(npm) and (ghsa or not vulns)
        # For a library asked of OSV, the advisories retire.js gives no GitHub advisory ID for.
        kept = [v for v in vulns if not lib["osv"] or not (v.get("identifiers") or {}).get("githubID")]
        if lib["osv"]:
            kept = _per_cve(key, kept)
        if kept:
            lib["vulnerabilities"] = [
                {k: v[k] for k in ("atOrAbove", "below", "excludes", "severity") if k in v}
                | {"identifiers": {k: v["identifiers"][k] for k in IDENTIFIERS if k in (v.get("identifiers") or {})},
                   "info": [u for u in (v.get("info") or []) if isinstance(u, str) and u.startswith("http")][:3]}
                for v in kept]
        libraries[key] = lib
    return {
        "source": {"project": "retire.js", "url": "https://github.com/RetireJS/retire.js", "commit": commit,
                   "date": date, "file": SOURCE_FILE, "license": "Apache-2.0",
                   "copyright": "Copyright 2018 Erlend Oftedal"},
        "version_pattern": VERSION,
        "skipped": skipped,
        "libraries": libraries,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    checkout = Path(argv[0])
    source = checkout / SOURCE_FILE
    if not source.is_file():
        print(f"{source} not found: give the folder of a retire.js clone", file=sys.stderr)
        return 2
    git = ["git", "-C", str(checkout), "log", "-1", "--format=%H %cs"]
    commit, date = subprocess.run(git, check=True, capture_output=True, text=True).stdout.split()  # noqa: S603
    with open(source, encoding="utf-8") as fh:
        repo = json.load(fh)
    problems = stale(repo)
    if problems:
        print("Corrections in this script that no longer match retire.js (jslibs.json not written):",
              *problems, sep="\n  ", file=sys.stderr)
        return 1
    out = build(repo, commit, date)
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    libs = out["libraries"]
    print(f"{len(libs)} libraries from retire.js {commit[:12]} ({date}): "
          f"{sum(len(x['banner']) for x in libs.values())} banner, {sum(len(x['deep']) for x in libs.values())} deep, "
          f"{sum(len(x['replace']) for x in libs.values())} replace, "
          f"{sum(len(x['filename']) for x in libs.values())} file name patterns, "
          f"{sum(len(x['hashes']) for x in libs.values())} hashes; {sum(x['osv'] for x in libs.values())} asked of "
          f"OSV; {len(out['skipped'])} pattern(s) skipped")
    for s in out["skipped"]:
        print("  skipped:", s)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

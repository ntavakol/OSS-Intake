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
- npm: the npm package OSV is asked about (retire.js's npmname, else its key when that is a valid npm name), and
  osv: whether it is asked. A library whose advisories in retire.js have no GitHub advisory ID is not in OSV's npm
  data, or not under that name; for those, vulnerabilities keeps retire.js's own version ranges. For a library that
  is asked, vulnerabilities keeps the advisories with no GitHub advisory ID, which OSV does not have.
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
        ghsa = any((v.get("identifiers") or {}).get("githubID") for v in vulns)
        lib["npm"] = npm
        lib["osv"] = bool(npm) and (ghsa or not vulns)
        # For a library asked of OSV, the advisories with no GitHub advisory ID, which OSV's npm data does not have.
        kept = [v for v in vulns if not lib["osv"] or not (v.get("identifiers") or {}).get("githubID")]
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

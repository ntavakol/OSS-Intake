"""JavaScript libraries copied into an extension as plain files (jquery.min.js), which no package.json describes,
recognised with retire.js's patterns (data/jslibs.json, built by scripts/refresh_jslibs.py; Apache-2.0, see
NOTICE).

Every run: a file's name, the first 2 KB of a .js file read for a library's banner comment, and the SHA-1 of the
file. A minified .js file that none of these recognises and that starts with no comment may be a library whose
banner was removed when it was minified, or bundled code; it is flagged, and --deep-js reads such files with
retire.js's patterns for minified code. Some of those take time that grows with the square of a line's length, and
Python cannot stop a regular expression once it runs, so each file is read in a worker process that is ended when
it passes the time limit (--deep-js-timeout).

A library found is looked up in OSV by its npm package name, or names (CKEditor 4 is ckeditor4, before 4.13.0 ckeditor);
retire.js's own version ranges add the advisories it gives no GitHub advisory ID for, and every advisory for the few
libraries OSV cannot be asked about.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import re
import sys
import time
from collections.abc import Callable, Iterable
from functools import lru_cache, partial
from importlib import resources
from typing import IO

from .models import Finding
from .versions import compare

BANNER_CHARS = 2048
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")
MAX_VERSION = 50
MAX_FOUND = 50  # libraries kept per extension
MAX_UNIDENTIFIED = 500  # flagged files kept per extension
SOURCE = "retire.js"
_HASH_LIKE = re.compile(r"[0-9a-f]{7,}")
# A comment at the start: what a library's banner is. Webpack's "/*! For license information please see ..." is
# the comment it leaves when it moves the banners out, so it does not count.
_LEADING_COMMENT = re.compile(r"\A(?:﻿)?\s*(?:/\*(?!! For license information please see)|//)")
_SEVERITY = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


@lru_cache(maxsize=1)
def data() -> dict:
    with resources.files("oss_intake").joinpath("data/jslibs.json").open("rb") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def _compiled() -> dict[str, dict]:
    out = {}
    for name, lib in data()["libraries"].items():
        out[name] = {"banner": [re.compile(p) for p in lib["banner"]],
                     "deep": [re.compile(p) for p in lib["deep"]],
                     "replace": [(re.compile(p), r) for p, r in lib["replace"]],
                     "filename": [re.compile(p) for p in lib["filename"]],
                     "hashes": lib["hashes"]}
    return out


@lru_cache(maxsize=1)
def _hashes() -> dict[str, tuple[str, str]]:
    return {h: (name, v) for name, lib in _compiled().items() for h, v in lib["hashes"].items()}


def _ok(version: str) -> bool:
    return 0 < len(version) <= MAX_VERSION


def _clean(version: str) -> str:
    """The version pattern also takes what follows it in a file name (jquery-1.8.2.min.js gives 1.8.2.min,
    jquery-3.4.1.slim.min.js 3.4.1.slim.min): a minified or slim build is the library's own version."""
    return re.sub(r"(?:[.-](?:slim|min))+$", "", version)


def _not_hash(version: str) -> bool:
    """retire.js's rule: bundlers put a content hash where a version would be (svelte-890f984e77ad.js), so a
    dotless run of 7 or more hex characters is not a version."""
    return not _HASH_LIKE.fullmatch(re.sub(r"[.-]min$", "", version))


def is_script(name: str) -> bool:
    return name.lower().endswith(SCRIPT_SUFFIXES)


def normalise(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha1(text: str) -> str:
    """SHA-1 of the content as retire.js hashes it: line ends made \\n, UTF-8."""
    return hashlib.sha1(normalise(text).encode("utf-8"), usedforsecurity=False).hexdigest()


def by_name(basename: str) -> list[tuple[str, str]]:
    found = []
    for name, lib in _compiled().items():
        for rx in lib["filename"]:
            m = rx.fullmatch(basename)
            if m and m.group(1) and _ok(m.group(1)) and _not_hash(m.group(1)):
                found.append((name, _clean(m.group(1))))
    return found


def _scan(text: str, kinds: tuple[str, ...]) -> list[tuple[str, str]]:
    found = []
    for name, lib in _compiled().items():
        for kind in kinds:
            for rx in lib[kind]:
                for m in rx.finditer(text):
                    if m.group(1) and _ok(m.group(1)):
                        found.append((name, _clean(m.group(1))))
    return found


def by_banner(text: str) -> list[tuple[str, str]]:
    return _scan(normalise(text[:BANNER_CHARS]), ("banner",))


def by_hash(text: str) -> list[tuple[str, str]]:
    hit = _hashes().get(sha1(text))
    return [hit] if hit else []


def deep_scan(text: str) -> list[tuple[str, str]]:
    """retire.js's order for a file's content: every content pattern; when none matches, the replacement patterns.
    The banner patterns run over the whole file here, not its first 2 KB. Each (library, version) once: a file can
    match a pattern a great many times, and every match would otherwise cross the pipe from the worker."""
    text = normalise(text)
    found = _scan(text, ("banner", "deep"))
    if not found:
        for name, lib in _compiled().items():
            for rx, repl in lib["replace"]:
                for m in rx.finditer(text):
                    version = rx.sub(repl, m.group(0))
                    if _ok(version):
                        found.append((name, _clean(version)))
    return list(dict.fromkeys(found))


def _unique(found: list[tuple[str, str]], how: str, file: str) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    out = []
    for name, version in found:
        if (name, version) not in seen:
            seen.add((name, version))
            out.append({"file": file, "library": name, "version": version, "how": how})
    return out


def recognise(rel: str, text: str | None) -> list[dict]:
    """The libraries one file is, by file name and (for a .js file read as text) banner and SHA-1. Each:
    {file, library, version, how}."""
    base = rel.rsplit("/", 1)[-1]
    found = _unique(by_name(base), "file name", rel)
    if text is not None and is_script(base):
        found += _unique(by_banner(text), "banner", rel) or _unique(by_hash(text), "hash", rel)
    return _dedupe(found)


def _dedupe(found: list[dict]) -> list[dict]:
    keep: dict[tuple[str, str, str], dict] = {}
    for f in found:
        key = (f["file"], f["library"], f["version"])
        if key in keep:
            if f["how"] not in keep[key]["how"].split(", "):
                keep[key]["how"] += ", " + f["how"]
        else:
            keep[key] = dict(f)
    return list(keep.values())


def unidentified(rel: str, text: str, minified: bool, found: list[dict]) -> bool:
    """A minified .js file that names no library and starts with no comment: its banner may have been removed
    when it was minified, so a copied library in it would not be seen without --deep-js."""
    return minified and is_script(rel) and not found and not _LEADING_COMMENT.match(text[:BANNER_CHARS])


# ------------------------------------------------------------------------------------------------ --deep-js

def _worker(conn) -> None:  # pragma: no cover (runs in the worker process; covered through deep())
    """Says ("ready", "") once the patterns are compiled, then reads each path sent and answers with ("ok",
    [(library, version)...]) or ("error", reason); None ends it."""
    _compiled()
    conn.send(("ready", ""))
    while True:
        path = conn.recv()
        if path is None:
            return
        try:
            with open(path, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
            conn.send(("ok", deep_scan(text)))
        except (OSError, re.error, ValueError) as exc:
            conn.send(("error", str(exc)[:200]))


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class Progress:
    """How far --deep-js has got, on stderr. On a terminal: one line redrawn in place, with a bar, the file and the
    time. Otherwise (a log, CI): a line when it starts, then one every `every` seconds, and one at the end, so a
    log shows it is still working without a line per file."""

    def __init__(self, total: int, stream: IO[str] | None = None, clock: Callable[[], float] = time.monotonic,
                 every: float = 10.0, quiet: bool = False) -> None:
        self.total, self.stream, self.clock, self.every, self.quiet = total, stream or sys.stderr, clock, every, quiet
        self.tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.start = self.last = clock()
        self.width = 0
        self.done = 0
        self.current = ""
        if not quiet and not self.tty:
            self._line(f"[oss-intake] --deep-js: reading {total} file(s); each is stopped after the time limit")

    def _line(self, text: str) -> None:
        self.stream.write(text + "\n")
        self.stream.flush()

    def _elapsed(self) -> str:
        s = int(self.clock() - self.start)
        return f"{s // 60}:{s % 60:02d}"

    def show(self, done: int, current: str, force: bool = False) -> None:
        self.done, self.current = done, _CONTROL.sub("?", current)[-60:]
        if self.quiet:
            return
        now = self.clock()
        if self.tty:
            filled = int(20 * done / self.total) if self.total else 20
            text = (f"[oss-intake] --deep-js [{'#' * filled}{'.' * (20 - filled)}] {done}/{self.total} files, "
                    f"{self._elapsed()} elapsed: {self.current}")
            self.stream.write("\r" + text + " " * max(0, self.width - len(text)))
            self.width = len(text)
            self.stream.flush()
        elif force or now - self.last >= self.every:
            self._line(f"[oss-intake] --deep-js: {done} of {self.total} file(s) read, {self._elapsed()} elapsed; "
                       f"reading {self.current}")
            self.last = now

    def finish(self, timed_out: int) -> None:
        if self.quiet:
            return
        if self.tty:
            self.stream.write("\n")
        self._line(f"[oss-intake] --deep-js: {self.total} file(s) read in {self._elapsed()}"
                   + (f"; {timed_out} stopped at the time limit" if timed_out else ""))


START_TIMEOUT = 120.0  # seconds for a worker to start and compile the patterns, apart from each file's limit


def _answer(conn, proc, limit: float, tick: float, waiting: Callable[[], None]) -> tuple[str, object] | None:
    """The worker's next message, ("error", why) when it ended or the pipe broke, or None after limit seconds."""
    started = time.monotonic()
    while True:
        try:
            if conn.poll(tick):
                return conn.recv()
        except (EOFError, OSError):
            return ("error", "the worker process ended")
        if not proc.is_alive():
            return ("error", "the worker process ended")
        if time.monotonic() - started >= limit:
            return None
        waiting()


def deep(files: list[tuple[str, str]], timeout: float, progress: Progress | None = None,
         tick: float = 0.5) -> dict[str, dict]:
    """--deep-js: each (label, path) read with every content pattern in a worker process, which is ended and
    replaced when a file passes `timeout` seconds. The clock starts once the worker is ready, so its start-up
    (a new Python, the patterns compiled) does not count against a file. Returns label -> {"status": "read" |
    "timed out" | "error", "found": [(library, version)...], "detail": str}."""
    ctx = multiprocessing.get_context("spawn")  # the same on every platform, and no copy of this process's state
    results: dict[str, dict] = {}
    proc = conn = None
    timed_out = 0
    progress = progress or Progress(len(files), quiet=True)
    try:
        for i, (label, path) in enumerate(files):
            progress.show(i, label, force=i == 0)
            answer: tuple[str, object] | None = None
            if proc is None:
                conn, child = ctx.Pipe()
                proc = ctx.Process(target=_worker, args=(child,), daemon=True)
                proc.start()
                child.close()
                ready = _answer(conn, proc, START_TIMEOUT, tick, partial(progress.show, i, label))
                if ready is None or ready[0] != "ready":
                    answer = ready or ("error", f"the worker process did not start in {START_TIMEOUT:g}s")
            assert conn is not None  # noqa: S101 (for mypy: set with proc)
            if answer is None:
                try:
                    conn.send(path)
                    answer = _answer(conn, proc, timeout, tick, partial(progress.show, i, label))
                except OSError:
                    answer = ("error", "the worker process ended")
            if answer is None:
                timed_out += 1
                results[label] = {"status": "timed out", "found": [], "detail": f"stopped after {timeout:g}s"}
            else:
                status, value = answer
                results[label] = ({"status": "read", "found": [tuple(x) for x in value],  # type: ignore[attr-defined]
                                   "detail": ""}
                                  if status == "ok" else {"status": "error", "found": [], "detail": str(value)})
            if answer is None or answer[0] == "error":
                proc.kill()
                proc.join()
                conn.close()
                proc = conn = None
        progress.show(len(files), "", force=True)
    finally:
        if proc is not None and conn is not None:
            try:
                conn.send(None)
            except OSError:
                pass
            proc.join(5)
            if proc.is_alive():
                proc.kill()
                proc.join()
            conn.close()
    progress.finish(timed_out)
    return results


# --------------------------------------------------------------------------------------- what is vulnerable

def _comparable(part: str | None) -> int | str:
    if part is None:
        return 0
    return int(part) if part.isascii() and part.isdigit() else part


def is_at_or_above(v1: str, v2: str) -> bool:
    """retire.js's isAtOrAbove: parts split at . - and +, numbers compared as numbers, and a number above text."""
    a, b = re.split(r"[.\-+]", v1), re.split(r"[.\-+]", v2)
    for i in range(max(len(a), len(b))):
        x, y = _comparable(a[i] if i < len(a) else None), _comparable(b[i] if i < len(b) else None)
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return x > y
        elif isinstance(x, str) and isinstance(y, str):
            if x != y:
                return x > y
        else:
            return isinstance(x, int)
    return True


def npm_name(library: str) -> str:
    lib = data()["libraries"].get(library) or {}
    return lib.get("npm", "") if lib.get("osv") else ""


def purl(library: str, version: str) -> str:
    """The npm package URL its findings are reported under, or "" when OSV is not asked about the library."""
    name = npm_name(library)
    return _npm_purl(name_at(name, version), version) if name else ""


def _npm_purl(name: str, version: str) -> str:
    return f"pkg:npm/{name.replace('@', '%40')}@{version}"


@lru_cache(maxsize=1)
def _renamed() -> dict[str, tuple[list[str], str]]:
    """For a library published under more than one npm name, each of its names -> (every name, the current one first;
    the first version published under the current one). Every other npm package is left out."""
    out = {}
    for lib in data()["libraries"].values():
        if lib.get("npm_also"):
            names = [lib["npm"], *lib["npm_also"]]
            out.update({n: (names, lib.get("npm_from", "")) for n in names})
    return out


def name_at(name: str, version: str) -> str:
    """The npm name that has this version of the package: ckeditor 4.14.0 is only there as ckeditor4, and ckeditor4
    4.11.0 only as ckeditor. Any package with one name keeps it."""
    if name not in _renamed():
        return name
    names, first = _renamed()[name]
    return names[1] if first and compare(version, first) < 0 else names[0]


def current_name(name: str) -> str:
    """The npm name new versions of the package are published under: its own, unless it was renamed."""
    return _renamed()[name][0][0] if name in _renamed() else name


def every_name(p: str) -> list[str]:
    """The package URL, then the same version under each other npm name of the library. Only a library with more
    than one npm name has others."""
    if not p.startswith("pkg:npm/"):
        return [p]
    name, _, version = p[len("pkg:npm/"):].rpartition("@")
    name = name.replace("%40", "@")
    names = _renamed()[name][0] if name in _renamed() else []
    return [p, *(_npm_purl(n, version) for n in names if n != name)]


def asked(purls: Iterable[str]) -> dict[str, str]:
    """Every npm purl to ask OSV about for the purls lookups() gave, each with the purl its findings are reported
    under: itself, or for another npm name of the same library, the purl given."""
    out = {p: p for p in purls}
    for p in list(out):
        for other in every_name(p):
            out.setdefault(other, p)
    return out


def _vuln_id(library: str, v: dict) -> tuple[str, set[str]]:
    """An entry's ID, its CVE when it has one, and its aliases. An entry with a CVE and a retire.js ID had none of
    its own (the refresh script's CVES adds it): the RETIREJS- ID it had before is kept as an alias, so decisions
    made on that still apply."""
    ids = v["identifiers"]
    cves = [c for c in ids.get("CVE") or [] if re.fullmatch(r"CVE-\d{4}-\d{4,}", c)]
    ghsa = ids.get("githubID") or ""
    aliases = set(cves[1:]) | ({ghsa} if ghsa and cves else set())
    if cves:
        return cves[0], aliases | ({_retire_id(library, str(ids["retid"]))} if ids.get("retid") else set())
    if ghsa:
        return ghsa, aliases
    tag = next((str(ids[k]) for k in ("retid", "bug", "issue") if ids.get(k)), "")
    tag = tag if re.search(r"[A-Za-z0-9]", tag) else hashlib.sha1(
        str(ids.get("summary", "")).encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
    return _retire_id(library, tag), aliases


def _retire_id(library: str, tag: str) -> str:
    """The ID of a retire.js entry that has no CVE or GitHub advisory ID: RETIREJS-CKEDITOR-20."""
    name, tag = (re.sub(r"[^A-Za-z0-9]+", "-", x).strip("-") for x in (library, tag))
    return f"RETIREJS-{name.upper()}-{tag[:40]}"


def lookups(found: list[tuple[str, dict]]) -> tuple[dict[str, list[str]], list[Finding]]:
    """For (target path, recognised library) pairs: npm purl -> the files it is in, to ask OSV, and the findings
    from retire.js's own ranges: all of them for a library OSV is not asked about, and for one it is, those
    retire.js gives no GitHub advisory ID for."""
    purls: dict[str, list[str]] = {}
    findings: list[Finding] = []
    for target, lib in found:
        p = purl(lib["library"], lib["version"])
        if p and target not in purls.setdefault(p, []):
            purls[p].append(target)
        findings += ranges_findings(lib["library"], lib["version"], target)
    return purls, findings


def ranges_findings(library: str, version: str, target: str) -> list[Finding]:
    """Findings from retire.js's own version ranges (data/jslibs.json keeps, for a library asked of OSV, those with
    no GitHub advisory ID in retire.js). For such a library they carry its npm package URL, so a row that shares a
    CVE with an OSV advisory merges."""
    lib = data()["libraries"].get(library) or {}
    p = purl(library, version)
    package = name_at(npm_name(library), version) or library
    note = ("from retire.js's version ranges, which give no GitHub advisory ID for it" if p
            else "from retire.js's version ranges: OSV is not asked about this library")
    out = []
    for v in lib.get("vulnerabilities") or []:
        if "below" in v and is_at_or_above(version, v["below"]):
            continue
        if "atOrAbove" in v and not is_at_or_above(version, v["atOrAbove"]):
            continue
        if version in (v.get("excludes") or []):
            continue
        vid, aliases = _vuln_id(library, v)
        sev = _SEVERITY.get(str(v.get("severity", "")).lower(), "UNKNOWN")
        info = v.get("info") or []
        f = Finding(vuln_id=vid, package=package, installed=version, severity=sev,
                    fixed_versions=[v["below"]] if v.get("below") and v["below"] != "999.0.0" else [],
                    purl=p or None, pkg_type="npm" if p else "javascript", target=target, aliases=aliases,
                    title=str(v["identifiers"].get("summary") or "")[:200],
                    url=info[0] if info else "", sources={SOURCE})
        f.source_severity[SOURCE] = sev
        f.note = note
        out.append(f)
    return out

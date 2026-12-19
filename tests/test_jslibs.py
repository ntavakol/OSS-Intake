"""JavaScript libraries copied into browser extensions as plain files (jslibs.py, retire.js's patterns): recognised
by file name, banner and SHA-1; minified files with no banner flagged; --deep-js in a worker process with a time
limit and progress; the libraries looked up in OSV, or in retire.js's ranges. The extensions are made up; the
libraries are real names, since the patterns are retire.js's, and the advisories are synthetic."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import pytest

from oss_intake import browserext, cli, jslibs, report

from .conftest import FakeHttp
from .test_browserext import AS_OF, ID_A, MV3, write_ext

BANNER = "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n"
MINIFIED = "!function(e,t){" + "var a=1;" * 1000 + "}(window);"  # one line of 8,000 characters


def facts(folder: Path) -> dict:
    info = browserext.assess(folder)
    return info["extensions"][0]["code_facts"]


def libs(f: dict) -> set[tuple[str, str, str, str]]:
    return {(x["file"], x["library"], x["version"], x["how"]) for x in f["js_libraries"]}


# ------------------------------------------------------------------------------------------ every run

def test_a_banner_names_the_library_and_version(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"js/vendor/lib.min.js": BANNER + MINIFIED})
    f = facts(ext)
    assert libs(f) == {("js/vendor/lib.min.js", "jquery", "3.4.1", "banner")}
    assert f["js_unidentified"] == []


def test_a_banner_after_the_first_2_kb_is_not_read_in_a_normal_run(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"app.js": "// app\n" + "x();\n" * 600 + BANNER})
    assert facts(ext)["js_libraries"] == []


def test_the_file_name_names_the_library_and_a_following_min_is_not_part_of_the_version(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"jquery-1.8.2.min.js": "var x;"})
    assert libs(facts(ext)) == {("jquery-1.8.2.min.js", "jquery", "1.8.2", "file name")}


def test_a_bundler_hash_in_a_file_name_is_not_a_version():
    assert jslibs.by_name("svelte-890f984e77ad.js") == []
    assert jslibs.by_name("jquery-3.5.1.js") == [("jquery", "3.5.1")]


def test_the_exact_content_names_the_library_by_its_sha1(tmp_path, monkeypatch):
    text = "minified library\r\nwith windows line ends"
    monkeypatch.setattr(jslibs, "_hashes", lambda: {jslibs.sha1(text.replace("\r\n", "\n")): ("jquery", "1.2.3")})
    ext = tmp_path / "ext"
    write_ext(ext, MV3)
    (ext / "lib.js").write_bytes(text.encode())
    assert libs(facts(ext)) == {("lib.js", "jquery", "1.2.3", "hash")}


def test_banner_and_file_name_together_are_one_row(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"jquery-3.4.1.min.js": BANNER + "x"})
    assert libs(facts(ext)) == {("jquery-3.4.1.min.js", "jquery", "3.4.1", "file name, banner")}


def test_a_minified_file_with_no_banner_is_flagged_and_the_warning_offers_deep_js(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"bundle.js": MINIFIED, "short.js": "var a = 1;\n",
                                              "own.js": "/* our own code */\n" + MINIFIED,
                                              "style.css": MINIFIED})
    f = facts(ext)
    assert f["js_unidentified"] == ["bundle.js"] and f["js_unidentified_total"] == 1
    info = browserext.assess(ext)
    browserext.libraries(info)  # no --deep-js: the paths are dropped, nothing is read again
    assert "_js_paths" not in info["extensions"][0]["code_facts"]
    _, other = browserext.warnings(info)
    assert any("1 minified script file(s) start with no banner comment" in w and "--deep-js" in w
               and "bundle.js" in w for w in other)
    _, blocks = report.browser_section({"browser_extensions": info})
    text = json.dumps(blocks)
    assert "not looked for: run again with --deep-js" in text


def test_webpacks_license_pointer_is_not_a_banner(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"main.js": "/*! For license information please see main.js.LICENSE.txt"
                                                         " */\n" + MINIFIED})
    assert facts(ext)["js_unidentified"] == ["main.js"]


def test_a_recognised_minified_file_is_not_flagged(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"jquery-3.4.1.min.js": MINIFIED})
    f = facts(ext)
    assert f["js_unidentified"] == [] and len(f["js_libraries"]) == 1


@pytest.mark.parametrize("text", [
    "/*! jQuery v" + "1" * 200 + " */",  # a version too long to be one
    "/*! jQuery v\x00\x1b[2J */",
    "﻿/*! jQuery v */",
    "",
])
def test_hostile_or_empty_content_finds_nothing_and_does_not_crash(text):
    assert jslibs.recognise("x.js", text) == []


def test_invalid_utf8_is_read_without_a_crash(tmp_path):
    ext = tmp_path / "ext"
    write_ext(ext, MV3)
    (ext / "lib.js").write_bytes(b"/*! jQuery v3.4.1 */" + b"a" * 9000 + b"\xff\xfe")  # past the 8 KB checked as text
    assert ("lib.js", "jquery", "3.4.1", "banner") in libs(facts(ext))


# ------------------------------------------------------------------------------------------ --deep-js

DEEP = "!function(){var f=\"3.4.1\"," + "a=1," * 2000 + "jquery:f,x=2}();"  # retire.js's minified jQuery pattern


def test_deep_js_finds_a_library_in_a_flagged_file(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"bundle.js": DEEP})
    info = browserext.assess(ext)
    assert info["extensions"][0]["code_facts"]["js_unidentified"] == ["bundle.js"]
    browserext.libraries(info, deep=True, timeout=60, quiet=True)
    f = info["extensions"][0]["code_facts"]
    assert libs(f) == {("bundle.js", "jquery", "3.4.1", "deep")}
    assert f["js_unidentified"] == [] and info["deep_js"]["timed_out"] == []


def test_deep_js_says_when_it_read_a_file_and_found_nothing(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"bundle.js": MINIFIED})
    info = browserext.assess(ext)
    browserext.libraries(info, deep=True, timeout=60, quiet=True)
    _, blocks = report.browser_section({"browser_extensions": info})
    assert "read with --deep-js: no known library found" in json.dumps(blocks)
    assert not browserext.library_warnings(info)


def test_a_file_that_runs_past_the_limit_is_stopped_and_reported(tmp_path):
    """retire.js's minified jQuery pattern takes time that grows with the square of a crafted line's length: a
    6 MB line would take hours, so it is still running at the one-second limit on any machine."""
    ext = write_ext(tmp_path / "ext", MV3)
    (ext / "slow.js").write_text('[^a-z]f="1.0",' + 'xf="1.0",' * 650_000, encoding="utf-8")
    (ext / "after.js").write_text(DEEP, encoding="utf-8")  # a new worker reads the next file
    info = browserext.assess(ext)
    assert sorted(info["extensions"][0]["code_facts"]["js_unidentified"]) == ["after.js", "slow.js"]
    browserext.libraries(info, deep=True, timeout=1, quiet=True)
    f = info["extensions"][0]["code_facts"]
    assert f["js_not_checked"] == [{"file": "slow.js", "why": "timed out", "detail": "stopped after 1s"}]
    assert ("after.js", "jquery", "3.4.1", "deep") in libs(f)
    assert info["deep_js"]["timed_out"] == ["slow.js"]
    assert any("--deep-js stopped 1 file(s) at the 1s time limit" in w for w in browserext.library_warnings(info))
    _, blocks = report.browser_section({"browser_extensions": info})
    assert "--deep-js: timed out (stopped after 1s)" in json.dumps(blocks)


def test_a_file_that_cannot_be_read_is_an_error_not_a_crash(tmp_path):
    results = jslibs.deep([("gone.js", str(tmp_path / "gone.js")), ("ok.js", str(tmp_path / "ok.js"))], 60)
    assert results["gone.js"]["status"] == "error"
    assert results["ok.js"]["status"] == "error"  # also missing; the worker was replaced and answered again


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_progress_on_a_terminal_is_one_line_redrawn_with_a_bar():
    out, clock = Tty(), Clock()
    p = jslibs.Progress(4, out, clock)
    p.show(0, "ext/a.js", force=True)
    clock.t = 75
    p.show(2, "ext/\x1b[31mb.js")
    p.show(4, "", force=True)
    p.finish(1)
    text = out.getvalue()
    assert text.count("\n") == 2 and text.count("\r") == 3
    assert "[##########..........] 2/4 files, 1:15 elapsed: ext/?[31mb.js" in text  # the escape is not passed on
    assert text.endswith("--deep-js: 4 file(s) read in 1:15; 1 stopped at the time limit\n")


def test_progress_in_a_log_is_a_line_every_ten_seconds_not_per_file():
    out, clock = io.StringIO(), Clock()
    p = jslibs.Progress(100, out, clock)
    for i in range(100):
        clock.t = i * 0.5  # 50 seconds in all
        p.show(i, f"f{i}.js", force=i == 0)
    p.finish(0)
    lines = out.getvalue().splitlines()
    assert "\r" not in out.getvalue()
    assert lines[0].startswith("[oss-intake] --deep-js: reading 100 file(s)")
    assert len(lines) == 1 + 1 + 4 + 1  # start, the first file, every 10 s, the end
    assert lines[2] == "[oss-intake] --deep-js: 20 of 100 file(s) read, 0:10 elapsed; reading f20.js"


def test_quiet_progress_writes_nothing():
    out = io.StringIO()
    p = jslibs.Progress(3, out, Clock(), quiet=True)
    p.show(1, "a.js", force=True)
    p.finish(0)
    assert out.getvalue() == ""


def test_deep_js_ends_its_worker(tmp_path):
    import multiprocessing

    (tmp_path / "a.js").write_text(DEEP, encoding="utf-8")
    jslibs.deep([("a.js", str(tmp_path / "a.js"))], 60)
    deadline = time.monotonic() + 30
    while multiprocessing.active_children() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert multiprocessing.active_children() == []


# ------------------------------------------------------------------------------------------ what is vulnerable

@pytest.mark.parametrize(("a", "b", "at_or_above"), [
    ("1.12.4", "1.9.0", True), ("1.9.0", "1.12.4", False), ("3.0.0", "3.0.0", True),
    ("3.0.0-rc1", "3.0.0", False), ("3.0.0", "3.0.0-rc1", True), ("1.0", "1.0.0", True), ("2", "10", False),
])
def test_versions_compare_as_retire_js_compares_them(a, b, at_or_above):
    assert jslibs.is_at_or_above(a, b) is at_or_above


def test_a_library_osv_is_not_asked_about_uses_retire_js_ranges():
    lib = jslibs.data()["libraries"]["ember"]
    assert lib["osv"] is False and lib["vulnerabilities"]
    old = jslibs.ranges_findings("ember", "1.0.0", "ext/ember.js")
    assert old and all(f.sources == {"retire.js"} and f.target == "ext/ember.js" and f.purl is None for f in old)
    assert jslibs.ranges_findings("ember", "999.0.0", "x") == []
    assert jslibs.purl("ember", "1.0.0") == ""
    assert jslibs.purl("jquery", "3.4.1") == "pkg:npm/jquery@3.4.1"
    assert jslibs.purl("@angular/core", "1.0.0") == "pkg:npm/%40angular/core@1.0.0"


def test_the_bundled_data_names_its_source():
    src = jslibs.data()["source"]
    assert src["project"] == "retire.js" and src["license"] == "Apache-2.0" and len(src["commit"]) == 40
    assert "retire-example" not in jslibs.data()["libraries"]


def _osv(vid: str, purl: str) -> dict:
    return {"id": vid, "aliases": [], "summary": f"synthetic advisory {vid}", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"purl": purl}, "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "0"}, {"fixed": "3.5.0"}]}]}]}


class OsvHttp(FakeHttp):
    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    def post_json(self, url, body):
        self._check(url)
        purls = [q["package"]["purl"] for q in body["queries"]]
        self.asked += purls
        return 200, {"results": [{"vulns": [{"id": "GHSA-test-jq01-aaaa"}]} if p == "pkg:npm/jquery@3.4.1" else {}
                                 for p in purls]}

    def get_json(self, url, params=None):
        if url == "https://api.osv.dev/v1/vulns/GHSA-test-jq01-aaaa":
            self._check(url)
            return 200, _osv("GHSA-test-jq01-aaaa", "pkg:npm/jquery")
        return super().get_json(url, params)


def run(tmp_path, *args, http):
    fix = Path(__file__).parent / "fixtures"
    return cli.main(["--out", str(tmp_path / "out"), "--from-trivy-json", str(fix / "trivy.json"),
                     "--from-grype-json", str(fix / "grype.json"), "--as-of", AS_OF, "--formats", "json,md",
                     "--quiet", *args], http=http)


def test_a_copied_library_is_looked_up_in_osv_and_counted_for_its_extension(tmp_path):
    prof = tmp_path / "Default"
    ext = write_ext(prof / "Extensions" / ID_A / "1.0.0_0", MV3, **{"js/a.js": BANNER + "x", "js/b.js": BANNER + "y",
                                                                     "ember-1.0.0.js": "var x;"})
    assert ext.is_dir()
    http = OsvHttp()
    assert run(tmp_path, "--path", str(prof), http=http) == cli.EXIT_OK
    assert http.asked.count("pkg:npm/jquery@3.4.1") == 1
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    jq = [f for f in a["findings"] if f["id"] == "GHSA-test-jq01-aaaa"]
    assert len(jq) == 1 and set(jq[0]["target"].split(";")) == {f"Extensions/{ID_A}/1.0.0_0/js/a.js",
                                                                 f"Extensions/{ID_A}/1.0.0_0/js/b.js"}
    assert any("retire.js" in f["sources"] and f["package"] == "ember" for f in a["findings"])
    e = a["browser_extensions"]["extensions"][0]
    assert e["findings"]["total"] >= 2
    assert "_js_paths" not in e["code_facts"]
    md = (tmp_path / "out" / "summary.md").read_text(encoding="utf-8")
    assert "jquery 3.4.1" in md and "Recognised by" in md


def test_offline_the_libraries_are_named_but_not_looked_up(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"lib.js": BANNER + "x", "ember-1.0.0.js": "var x;"})
    fix = Path(__file__).parent / "fixtures"
    http = FakeHttp()
    assert cli.main(["--path", str(ext), "--out", str(tmp_path / "out"), "--offline", "--scanners", "trivy",
                     "--from-trivy-json", str(fix / "trivy.json"), "--as-of", AS_OF, "--formats", "json",
                     "--quiet"], http=http) == cli.EXIT_OK
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert any("not looked up, as OSV was not queried (--offline): jquery@3.4.1" in w for w in a["warnings"])
    assert any(f["package"] == "ember" for f in a["findings"])  # retire.js's ranges need no network


@pytest.mark.parametrize(("args", "message"), [
    (["--deep-js-timeout", "30"], "--deep-js-timeout needs --deep-js"),
    (["--deep-js", "--deep-js-timeout", "0"], "--deep-js-timeout must be 1 to 3600 seconds"),
    (["--deep-js", "--deep-js-timeout", "3601"], "--deep-js-timeout must be 1 to 3600 seconds"),
])
def test_deep_js_options_are_checked_before_any_work(tmp_path, capsys, args, message):
    ext = write_ext(tmp_path / "ext", MV3)
    assert cli.main(["--path", str(ext), "--out", str(tmp_path / "out"), *args], http=FakeHttp()) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_deep_js_needs_browser_extensions(tmp_path, capsys):
    lock = tmp_path / "package-lock.json"
    lock.write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    assert cli.main(["--path", str(lock), "--out", str(tmp_path / "out"), "--deep-js"],
                    http=FakeHttp()) == cli.EXIT_USAGE
    assert "--deep-js reads browser extensions' files" in capsys.readouterr().err


def test_deep_js_end_to_end_shows_progress_in_a_log(tmp_path, capsys):
    ext = write_ext(tmp_path / "ext", MV3, **{"bundle.js": DEEP})
    fix = Path(__file__).parent / "fixtures"
    assert cli.main(["--path", str(ext), "--out", str(tmp_path / "out"), "--deep-js", "--deep-js-timeout", "30",
                     "--from-trivy-json", str(fix / "trivy.json"), "--from-grype-json", str(fix / "grype.json"),
                     "--as-of", AS_OF, "--formats", "json"], http=OsvHttp()) == cli.EXIT_OK
    err = capsys.readouterr().err
    assert "--deep-js: reading 1 file(s)" in err and "--deep-js: 1 file(s) read in" in err
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert any(f["id"] == "GHSA-test-jq01-aaaa" and f["target"] == "bundle.js" for f in a["findings"])
    assert a["browser_extensions"]["deep_js"]["files"] == 1


# ------------------------------------------------------------------------------------------ the refresh script

def test_the_refresh_script_sorts_patterns_and_decides_what_osv_is_asked_about():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "scripts" / "refresh_jslibs.py"
    spec = importlib.util.spec_from_file_location("refresh_jslibs", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    repo = {
        "example-lib": {"vulnerabilities": [{"below": "2.0.0", "severity": "high",
                                             "identifiers": {"githubID": "GHSA-test-aaaa-bbbb"}}],
                        "extractors": {"filecontent": ["/\\*! example-lib v(§§version§§)", "e=\"(§§version§§)\",ex:e",
                                                       "(?<=x)y(§§version§§)", "no group"],
                                       "filecontentreplace": ["/v=\"(§§version§§)\";(x)/$1/"],
                                       "filename": ["example-lib-(§§version§§)\\.js"], "hashes": {"ab": "1.0.0"}}},
        "Odd Name": {"vulnerabilities": [{"below": "1.0", "identifiers": {"CVE": ["CVE-2099-0001"]}}],
                     "extractors": {"filename": ["odd-(§§version§§)\\.js"]}},
        "no-ghsa": {"vulnerabilities": [{"below": "1.0", "identifiers": {"bug": "1"}}],
                    "extractors": {"filename": ["no-ghsa-(§§version§§)\\.js"]}},
        "retire-example": {"vulnerabilities": [], "extractors": {"filename": ["r-(§§version§§)\\.js"]}},
        "pages-only": {"vulnerabilities": [], "extractors": {"uri": ["x"]}},
    }
    out = mod.build(repo, "a" * 40, "2026-12-11")
    lib = out["libraries"]["example-lib"]
    assert lib["banner"] == ["/\\*! example-lib v([0-9][0-9.a-z_\\-]+)"]
    assert lib["deep"] == ["e=\"([0-9][0-9.a-z_\\-]+)\",ex:e", "(?<=x)y([0-9][0-9.a-z_\\-]+)"]
    assert lib["replace"] == [["v=\"([0-9][0-9.a-z_\\-]+)\";(x)", "\\1"]]
    assert lib["osv"] is True and lib["npm"] == "example-lib" and "vulnerabilities" not in lib
    assert out["libraries"]["Odd Name"]["osv"] is False and out["libraries"]["Odd Name"]["vulnerabilities"]
    assert out["libraries"]["no-ghsa"]["osv"] is False and out["libraries"]["no-ghsa"]["npm"] == "no-ghsa"
    assert "retire-example" not in out["libraries"] and "pages-only" not in out["libraries"]
    assert out["skipped"] == ["example-lib filecontent 3: no group for the version"]


# ------------------------------------------------------------------------------------------ VS Code extensions

def test_a_library_copied_into_a_vs_code_extension_is_looked_up_and_counted(tmp_path):
    from .test_vscode import make_folder, manifest

    root = tmp_path / "extensions"
    make_folder(root, files={"out/extension.js": "exports.activate = () => {};",
                             "media/lib.js": BANNER + "x", "node_modules/dep/jquery-3.4.1.js": "var x;"})
    make_folder(root, folder="example.other-1.0.0", pkg=manifest(name="other", version="1.0.0"))
    fix = Path(__file__).parent / "fixtures"
    http = OsvHttp()
    out = tmp_path / "out"
    assert cli.main(["--path", str(root), "--out", str(out), "--from-trivy-json", str(fix / "trivy.json"),
                     "--from-grype-json", str(fix / "grype.json"), "--as-of", AS_OF, "--formats", "json,md",
                     "--quiet"], http=http) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    exts = {e["id"]: e for e in a["extensions"]["extensions"]}
    # The dependencies in node_modules are the scanners' to see: only the extension's own files are read for these.
    assert exts["example.ext"]["js_libraries"] == [{"file": "media/lib.js", "library": "jquery", "version": "3.4.1",
                                                    "how": "banner"}]
    assert exts["example.ext"]["findings"]["total"] >= 1 and exts["example.other"]["js_libraries"] == []
    assert any(f["id"] == "GHSA-test-jq01-aaaa" and f["target"] == "example.ext-1.2.3/media/lib.js"
               for f in a["findings"])
    assert "Recognised by" in (out / "summary.md").read_text(encoding="utf-8")


def test_replacement_patterns_run_when_no_content_pattern_matches(monkeypatch):
    import re

    lib = {"banner": [], "deep": [re.compile(r"never(1)")], "filename": [], "hashes": {},
           "replace": [(re.compile(r"v=\"([0-9][0-9.a-z_\-]+)\";(x)"), r"\1")]}
    monkeypatch.setattr(jslibs, "_compiled", lambda: {"example": lib})
    assert jslibs.deep_scan('a;v="2.1.0.min";x;') == [("example", "2.1.0")]
    lib["deep"] = [re.compile(r"v=\"([0-9.]+)\"")]
    assert jslibs.deep_scan('a;v="2.1.0";x;') == [("example", "2.1.0")]  # a content pattern found it first


def test_deep_js_works_under_python_dash_m(tmp_path):
    """The worker process is started with spawn, which prepares the child from the parent's __main__ module: the
    command must run once, and the worker must still find its code, when oss-intake runs as python -m."""
    import subprocess
    import sys

    ext = write_ext(tmp_path / "ext", MV3, **{"bundle.js": DEEP})
    fix = Path(__file__).parent / "fixtures"
    done = subprocess.run([sys.executable, "-m", "oss_intake", "--path", str(ext), "--out", str(tmp_path / "out"),
                           "--deep-js", "--offline", "--scanners", "trivy", "--from-trivy-json",
                           str(fix / "trivy.json"), "--as-of", AS_OF, "--formats", "json"],
                          capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stderr.count("--deep-js: reading 1 file(s)") == 1
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert a["browser_extensions"]["extensions"][0]["code_facts"]["js_libraries"][0]["how"] == "deep"


# ------------------------------------------------------------------------------------------ from the 0.26.0 review

def _dies_at_once(conn) -> None:  # a worker that ends before it reads anything
    import os

    os._exit(1)


def _starts_slowly(conn) -> None:  # a worker whose start-up takes longer than the time limit
    time.sleep(2.5)
    jslibs._worker(conn)


def test_a_worker_that_dies_is_an_error_for_that_file_not_the_end_of_the_run(tmp_path, monkeypatch):
    (tmp_path / "a.js").write_text(DEEP, encoding="utf-8")
    monkeypatch.setattr(jslibs, "_worker", _dies_at_once)
    results = jslibs.deep([("a.js", str(tmp_path / "a.js")), ("b.js", str(tmp_path / "a.js"))], 30)
    assert {r["status"] for r in results.values()} == {"error"}


def test_worker_start_up_does_not_count_against_the_time_limit(tmp_path, monkeypatch):
    (tmp_path / "a.js").write_text(DEEP, encoding="utf-8")
    monkeypatch.setattr(jslibs, "_worker", _starts_slowly)
    results = jslibs.deep([("a.js", str(tmp_path / "a.js"))], 1)
    assert results["a.js"]["status"] == "read" and results["a.js"]["found"] == [("jquery", "3.4.1")]


def test_files_past_the_flagged_limit_are_named_as_not_read_by_deep_js(tmp_path, monkeypatch):
    monkeypatch.setattr(jslibs, "MAX_UNIDENTIFIED", 2)
    ext = write_ext(tmp_path / "ext", MV3, **{f"b{i}.js": MINIFIED for i in range(3)})
    info = browserext.assess(ext)
    browserext.libraries(info, deep=True, timeout=60, quiet=True)
    assert info["deep_js"]["files"] == 2 and info["deep_js"]["not_read"] == 1
    assert any("1 flagged file(s) were not read by --deep-js" in w for w in browserext.library_warnings(info))


def test_deep_scan_answers_each_library_version_once():
    assert jslibs.deep_scan("/*! jQuery v3.4.1 */\n" * 5000) == [("jquery", "3.4.1")]


def test_a_slim_build_is_the_librarys_own_version():
    assert jslibs.by_name("jquery-3.4.1.slim.min.js") == [("jquery", "3.4.1")]
    assert jslibs.by_name("jquery-3.4.1.slim.js") == [("jquery", "3.4.1")]


def test_no_false_warning_that_osv_was_not_queried_when_it_was_for_copied_libraries(tmp_path):
    ext = write_ext(tmp_path / "ext", MV3, **{"lib.js": BANNER + "x"})
    empty = tmp_path / "trivy.json"
    empty.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "ext", "ArtifactType": "filesystem",
                                 "Results": []}), encoding="utf-8")
    assert cli.main(["--path", str(ext), "--out", str(tmp_path / "out"), "--scanners", "trivy,osv",
                     "--from-trivy-json", str(empty), "--as-of", AS_OF, "--formats", "json", "--quiet"],
                    http=OsvHttp()) == cli.EXIT_OK
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    assert any(f["id"] == "GHSA-test-jq01-aaaa" for f in a["findings"])
    assert not any("so OSV was not queried" in w for w in a["warnings"]), a["warnings"]


def test_advisories_osv_cannot_have_still_come_from_retire_js_for_a_library_osv_is_asked_about():
    """ckeditor is asked of OSV, but retire.js gives no GitHub advisory ID for 14 of its 15 ckeditor advisories:
    they come from retire.js's ranges, under the package URL findings are reported under (ckeditor, the npm name
    that has 4.5.0), so rows that share a CVE with an OSV advisory merge with it."""
    purls, ranged = jslibs.lookups([("ext/ckeditor.js", {"library": "ckeditor", "version": "4.5.0"})])
    assert list(purls) == ["pkg:npm/ckeditor@4.5.0"]
    assert len(ranged) >= 5
    assert {f.purl for f in ranged} == {"pkg:npm/ckeditor@4.5.0"} and {f.package for f in ranged} == {"ckeditor"}
    assert not any(v.get("identifiers", {}).get("githubID")
                   for v in jslibs.data()["libraries"]["ckeditor"]["vulnerabilities"])


def test_the_refresh_script_keeps_the_advisories_osv_cannot_have_for_a_library_it_asks():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "scripts" / "refresh_jslibs.py"
    spec = importlib.util.spec_from_file_location("refresh_jslibs", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    repo = {"mixed": {"vulnerabilities": [{"below": "2.0.0", "identifiers": {"githubID": "GHSA-test-aaaa-bbbb"}},
                                          {"below": "1.5.0", "identifiers": {"CVE": ["CVE-2099-0002"]}}],
                      "extractors": {"filename": ["mixed-(§§version§§)\\.js"]}}}
    lib = mod.build(repo, "a" * 40, "2026-12-11")["libraries"]["mixed"]
    assert lib["osv"] is True
    assert [v["identifiers"] for v in lib["vulnerabilities"]] == [{"CVE": ["CVE-2099-0002"]}]


# ------------------------------------------------------------------------------- a library with two npm names

class NamesHttp(OsvHttp):
    """OSV with the given answers: npm package URL -> advisory IDs, and each advisory's record."""

    def __init__(self, hits: dict[str, list[str]], records: dict[str, dict]) -> None:
        super().__init__()
        self.hits, self.records = hits, records

    def post_json(self, url, body):
        self._check(url)
        purls = [q["package"]["purl"] for q in body["queries"]]
        self.asked += purls
        return 200, {"results": [{"vulns": [{"id": i} for i in self.hits.get(p, [])]} for p in purls]}

    def get_json(self, url, params=None):
        vid = url.rsplit("/", 1)[1]
        if url == f"https://api.osv.dev/v1/vulns/{vid}" and vid in self.records:
            self._check(url)
            return 200, self.records[vid]
        return super().get_json(url, params)


def _advisory(vid: str, fixes: dict[str, str], *aliases: str) -> dict:
    return {"id": vid, "aliases": list(aliases), "summary": f"synthetic advisory {vid}",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"purl": f"pkg:npm/{name}"}, "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "0"}, {"fixed": fix}]}]} for name, fix in fixes.items()]}


def ckeditor_rows(version: str, hits: dict[str, list[str]], *records: dict, files=("ext/ckeditor.js",)) -> list:
    """The merged rows for a copied CKEditor, with OSV answering hits (npm name -> advisory IDs)."""
    from types import SimpleNamespace

    from oss_intake import merge, scanning

    purls, ranged = jslibs.lookups([(t, {"library": "ckeditor", "version": version}) for t in files])
    http = NamesHttp({f"pkg:npm/{n}@{version}": ids for n, ids in hits.items()}, {r["id"]: r for r in records})
    warnings: list[str] = []
    groups = scanning.library_findings(SimpleNamespace(offline=False), {"osv"}, http, {"osv": {}}, warnings, purls,
                                       ranged)
    assert not warnings
    return merge.merge(*groups)


def test_ckeditor_is_asked_of_osv_under_both_its_npm_names(tmp_path):
    """npm's ckeditor stops at 4.12.1; later versions, and most advisories, are under ckeditor4."""
    prof = tmp_path / "Default"
    write_ext(prof / "Extensions" / ID_A / "1.0.0_0", MV3, **{"ckeditor-4.22.1.js": "var x;"})
    http = NamesHttp({"pkg:npm/ckeditor4@4.22.1": ["GHSA-test-ck01-aaaa"]},
                     {"GHSA-test-ck01-aaaa": _advisory("GHSA-test-ck01-aaaa", {"ckeditor4": "4.25.0"},
                                                       "CVE-2099-0101")})
    assert run(tmp_path, "--path", str(prof), http=http) == cli.EXIT_OK
    assert {"pkg:npm/ckeditor@4.22.1", "pkg:npm/ckeditor4@4.22.1"} <= set(http.asked)
    a = json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))
    rows = [f for f in a["findings"] if f["package"].startswith("ckeditor")]
    assert [(f["id"], f["package"]) for f in rows] == [("CVE-2099-0101", "ckeditor4")]
    assert a["browser_extensions"]["extensions"][0]["findings"]["total"] == 1


def test_an_advisory_osv_lists_under_both_npm_names_is_one_row():
    rec = _advisory("GHSA-test-ck02-aaaa", {"ckeditor": "4.30.0", "ckeditor4": "4.31.0"})
    rows = ckeditor_rows("4.22.1", {"ckeditor": [rec["id"]], "ckeditor4": [rec["id"]]}, rec,
                         files=("ext/a.js", "ext/b.js"))
    assert [(f.vuln_id, f.package, f.purl) for f in rows] == [
        ("GHSA-test-ck02-aaaa", "ckeditor4", "pkg:npm/ckeditor4@4.22.1")]
    assert set(rows[0].target.split(";")) == {"ext/a.js", "ext/b.js"}
    assert set(rows[0].fixed_versions) == {"4.30.0", "4.31.0"}  # each read under the name it was asked by


def test_two_advisories_for_one_cve_one_under_each_npm_name_are_one_row():
    old = _advisory("GHSA-test-ck03-aaaa", {"ckeditor": "4.30.0"}, "CVE-2099-0103")
    new = _advisory("GHSA-test-ck03-bbbb", {"ckeditor4": "4.30.0"}, "CVE-2099-0103")
    rows = ckeditor_rows("4.22.1", {"ckeditor": [old["id"]], "ckeditor4": [new["id"]]}, old, new)
    assert [f.vuln_id for f in rows] == ["CVE-2099-0103"]
    assert {old["id"], new["id"]} <= rows[0].aliases


def test_an_advisory_from_osv_and_from_retire_js_ranges_is_one_row_with_osv_text():
    """retire.js's entry 19 has no CVE; the refresh script adds the one its source names, so the two merge."""
    rec = _advisory("GHSA-test-ck04-aaaa", {"ckeditor4": "4.15.1"}, "CVE-2020-27193")
    rows = ckeditor_rows("4.15.0", {"ckeditor4": [rec["id"]]}, rec)
    row = [f for f in rows if f.vuln_id == "CVE-2020-27193"]
    assert len(row) == 1 and row[0].sources == {"osv", "retire.js"}
    assert row[0].title == rec["summary"] and row[0].note == ""
    assert not any(f.vuln_id == "RETIREJS-CKEDITOR-19" for f in rows)


def test_a_retire_js_entry_for_two_cves_is_a_row_for_each():
    """With both CVEs on one row, one would also be an alias of the other, and a decision on it would match both."""
    a = _advisory("GHSA-test-ck05-aaaa", {"ckeditor4": "4.17.0"}, "CVE-2021-41164")
    b = _advisory("GHSA-test-ck05-bbbb", {"ckeditor4": "4.17.0"}, "CVE-2021-41165")
    rows = {f.vuln_id: f for f in ckeditor_rows("4.16.2", {"ckeditor4": [a["id"], b["id"]]}, a, b)}
    for cve, other in (("CVE-2021-41164", "CVE-2021-41165"), ("CVE-2021-41165", "CVE-2021-41164")):
        assert rows[cve].sources == {"osv", "retire.js"} and other not in rows[cve].aliases


def test_a_retire_js_entry_no_source_gives_a_cve_for_stays_its_own_row():
    """Entry 20 says only "XSS", fixed in 4.14.0, which fixed two: giving it either CVE would hide the other."""
    rec = _advisory("GHSA-test-ck06-aaaa", {"ckeditor4": "4.14.0"}, "CVE-2020-9281")
    ids = {f.vuln_id for f in ckeditor_rows("4.13.0", {"ckeditor4": [rec["id"]]}, rec)}
    assert {"CVE-2020-9281", "RETIREJS-CKEDITOR-20"} <= ids


def test_the_note_on_a_retire_js_row_does_not_say_osv_lacks_the_advisory():
    """OSV can have it under another package's name (datatables for datatables.net)."""
    found = jslibs.ranges_findings("jquery.datatables", "1.10.8", "x.js")
    assert found and all("OSV does not have" not in f.note and "version ranges" in f.note for f in found)


def test_a_library_with_one_npm_name_is_asked_once():
    purls, _ = jslibs.lookups([("a.js", {"library": "jquery", "version": "3.4.1"}),
                               ("b.js", {"library": "jquery", "version": "3.4.1"})])
    assert jslibs.asked(purls) == {"pkg:npm/jquery@3.4.1": "pkg:npm/jquery@3.4.1"}


def _refresh_script():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "scripts" / "refresh_jslibs.py"
    spec = importlib.util.spec_from_file_location("refresh_jslibs", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_refresh_script_applies_its_npm_names_and_cve_corrections(monkeypatch):
    mod = _refresh_script()
    monkeypatch.setattr(mod, "NPM_NAMES", {"lib": ["lib-new", "lib"]})
    monkeypatch.setattr(mod, "CVES", {("lib", "7"): {"CVE-2099-0201": "https://example.com/1",
                                                     "CVE-2099-0202": "https://example.com/2"}})
    ex = {"filename": ["lib-(§§version§§)\\.js"]}
    two = {"CVE": ["CVE-2099-0203", "CVE-2099-0204"]}
    repo = {"lib": {"extractors": ex, "vulnerabilities": [
                {"below": "1.0", "identifiers": {"githubID": "GHSA-test-aaaa-bbbb"}},
                {"below": "2.0", "identifiers": {"retid": "7", "summary": "two bugs"}},
                {"below": "3.0", "identifiers": two}, {"below": "4.0", "identifiers": {"retid": "8"}}]},
            "unasked": {"extractors": ex, "vulnerabilities": [{"below": "3.0", "identifiers": two}]}}
    assert mod.stale(repo) == []
    libraries = mod.build(repo, "a" * 40, "2026-12-11")["libraries"]
    lib = libraries["lib"]
    assert lib["npm"] == "lib-new" and lib["npm_also"] == ["lib"] and lib["osv"] is True
    assert [(v["below"], v["identifiers"].get("CVE")) for v in lib["vulnerabilities"]] == [
        ("2.0", ["CVE-2099-0201"]), ("2.0", ["CVE-2099-0202"]), ("3.0", ["CVE-2099-0203"]),
        ("3.0", ["CVE-2099-0204"]), ("4.0", None)]
    assert "npm_also" not in libraries["unasked"]
    assert [v["identifiers"]["CVE"] for v in libraries["unasked"]["vulnerabilities"]] == [two["CVE"]]  # as before


@pytest.mark.parametrize(("identifiers", "problem"), [
    ({"retid": "8"}, "no entry 7"),
    ({"retid": "7", "CVE": ["CVE-2099-0209"]}, "now has identifiers of its own"),
    ({"retid": "7", "githubID": "GHSA-test-aaaa-cccc"}, "now has identifiers of its own"),
])
def test_the_refresh_script_stops_at_a_correction_retire_js_no_longer_needs(
        tmp_path, monkeypatch, capsys, identifiers, problem):
    from types import SimpleNamespace

    mod = _refresh_script()
    monkeypatch.setattr(mod, "NPM_NAMES", {})
    monkeypatch.setattr(mod, "CVES", {("lib", "7"): {"CVE-2099-0201": "https://example.com/1"}})
    monkeypatch.setattr(mod, "OUT", tmp_path / "jslibs.json")
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="a" * 40 + " 2026-12-11"))
    (tmp_path / "repository").mkdir()
    (tmp_path / mod.SOURCE_FILE).write_text(json.dumps({"lib": {
        "extractors": {}, "vulnerabilities": [{"below": "2.0", "identifiers": identifiers}]}}), encoding="utf-8")
    assert mod.main([str(tmp_path)]) == 1
    assert problem in capsys.readouterr().err and not (tmp_path / "jslibs.json").exists()


def test_every_cve_correction_names_the_page_that_confirms_it():
    mod = _refresh_script()
    assert mod.CVES and ("ckeditor", "20") not in mod.CVES
    for cves in mod.CVES.values():
        assert cves and all(c.startswith("CVE-") and u.startswith("https://") for c, u in cves.items())


# ----------------------------------------------- the npm name by version: ckeditor before 4.13.0, ckeditor4 from it

class NpmHttp(NamesHttp):
    """NamesHttp, and deps.dev with ckeditor's versions up to 4.12.1 and ckeditor4's from 4.13.0."""

    def __init__(self, hits: dict[str, list[str]], *records: dict) -> None:
        super().__init__(hits, {r["id"]: r for r in records})
        self.published = {"ckeditor": {"4.11.0": "2018-11-08T00:00:00Z", "4.12.1": "2019-06-26T00:00:00Z"},
                          "ckeditor4": {"4.14.0": "2020-03-10T00:00:00Z", "4.21.0": "2023-03-20T00:00:00Z",
                                        "4.22.0": "2023-05-11T00:00:00Z"}}

    def get_json(self, url, params=None):
        base = "https://api.deps.dev/v3/systems/npm/packages/"
        name, _, version = url.removeprefix(base).partition("/versions/")
        if not url.startswith(base) or name not in self.published:
            return super().get_json(url, params)
        self._check(url)
        dates = self.published[name]
        if version:
            return (200, {"publishedAt": dates[version]}) if version in dates else (404, None)
        return 200, {"versions": [{"versionKey": {"version": v}, "isDefault": v == list(dates)[-1], "publishedAt": d}
                                  for v, d in dates.items()]}


def scan_copied_ckeditor(tmp_path, version: str, http, trivy_results: list | None = None, *args: str) -> dict:
    """The assessment of an extension with a copied CKEditor; Trivy found only trivy_results, and Grype nothing."""
    prof, trivy, grype = tmp_path / "Default", tmp_path / "trivy.json", tmp_path / "grype.json"
    trivy.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "filesystem",
                                 "Results": trivy_results or []}), encoding="utf-8")
    grype.write_text(json.dumps({"matches": [], "source": {}, "descriptor": {"name": "grype"}}), encoding="utf-8")
    write_ext(prof / "Extensions" / ID_A / "1.0.0_0", MV3, **{f"ckeditor-{version}.js": "var x;"})
    assert run(tmp_path, "--path", str(prof), "--from-trivy-json", str(trivy), "--from-grype-json", str(grype),
               *args, http=http) == cli.EXIT_OK
    return json.loads((tmp_path / "out" / "assessment.json").read_text(encoding="utf-8"))


def test_the_upgrade_check_asks_osv_under_every_npm_name_the_library_has(tmp_path):
    """An advisory OSV has only under ckeditor, with no fix, is still there at the fix and at the latest version,
    which npm has only as ckeditor4: neither may read as "0 known"."""
    unfixed = _advisory("GHSA-test-ck07-aaaa", {}, "CVE-2099-0107")
    http = NpmHttp({f"pkg:npm/ckeditor@{v}": [unfixed["id"]] for v in ("4.10.0", "4.21.0", "4.22.0")}, unfixed)
    a = scan_copied_ckeditor(tmp_path, "4.10.0", http)
    row = next(r for r in a["upgrades"]["rows"] if r["package"].startswith("ckeditor"))
    assert (row["upgrade_to"], row["latest"]) == ("4.21.0", "4.22.0")
    assert row["upgrade_left"]["total"] == 1 and row["latest_left"]["total"] == 1
    assert a["upgrades"]["fix_clears_all"] == 0


def test_a_copied_ckeditor_and_an_installed_one_of_the_same_version_are_one_row(tmp_path):
    where = f"Extensions/{ID_A}/1.0.0_0/"
    ident = {"PURL": "pkg:npm/ckeditor@4.11.0"}
    installed = [{
        "Target": "Node.js", "Class": "lang-pkgs", "Type": "node-pkg",
        "Packages": [{"Name": "ckeditor", "Version": "4.11.0", "Identifier": ident}],
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-28439", "PkgName": "ckeditor", "InstalledVersion": "4.11.0",
                             "PkgPath": where + "node_modules/ckeditor/package.json", "PkgIdentifier": ident,
                             "Severity": "MEDIUM", "FixedVersion": "4.21.0"}]}]
    a = scan_copied_ckeditor(tmp_path, "4.11.0", NpmHttp({}), installed)
    rows = [f for f in a["findings"] if f["id"] == "CVE-2023-28439"]
    assert [(f["package"], f["sources"]) for f in rows] == [("ckeditor", "retire.js;trivy")]
    assert set(rows[0]["target"].split(";")) == {where + "node_modules/ckeditor/package.json",
                                                 where + "ckeditor-4.11.0.js"}
    assert [r["package"] for r in a["upgrades"]["rows"] if r["package"].startswith("ckeditor")] == ["ckeditor"]


def test_a_fix_date_is_looked_up_under_the_npm_name_that_has_the_fix_version(tmp_path):
    """Installed 4.10.0: a fix in 4.11.0 was published as ckeditor, one in 4.14.0 as ckeditor4."""
    rec = _advisory("GHSA-test-ck08-aaaa", {"ckeditor": "4.11.0"}, "CVE-2099-0108")
    a = scan_copied_ckeditor(tmp_path, "4.10.0", NpmHttp({"pkg:npm/ckeditor@4.10.0": [rec["id"]]}, rec))
    dates = {f["id"]: (f["fix_version_used"], f["fix_published"]) for f in a["findings"]}
    assert dates["RETIREJS-CKEDITOR-20"] == ("4.14.0", "2020-03-10")
    assert dates["CVE-2099-0108"] == ("4.11.0", "2018-11-08")


@pytest.mark.parametrize(("version", "name"), [
    ("4.5.0", "ckeditor"), ("4.12.1", "ckeditor"), ("4.13.0", "ckeditor4"), ("4.22.1", "ckeditor4")])
def test_ckeditor_is_reported_under_the_npm_name_that_has_the_version(version, name):
    purls, ranged = jslibs.lookups([("ext/ckeditor.js", {"library": "ckeditor", "version": version})])
    assert list(purls) == [f"pkg:npm/{name}@{version}"]
    assert {f.package for f in ranged} <= {name} and {f.purl for f in ranged} <= {f"pkg:npm/{name}@{version}"}
    assert set(jslibs.asked(purls)) == {f"pkg:npm/ckeditor@{version}", f"pkg:npm/ckeditor4@{version}"}


def test_only_a_library_with_more_than_one_npm_name_is_looked_up_under_another():
    renamed = {n for lib in jslibs.data()["libraries"].values() if lib.get("npm_also")
               for n in (lib["npm"], *lib["npm_also"])}
    assert renamed == {"ckeditor", "ckeditor4"}
    for name in ("jquery", "ckeditor5", "@angular/core", "not-in-the-data"):
        assert jslibs.name_at(name, "1.0.0") == jslibs.current_name(name) == name
    for p in ("pkg:npm/jquery@3.4.1", "pkg:npm/%40angular/core@1.0.0", "pkg:pypi/ckeditor@4.10.0", "pkg:npm/ckeditor"):
        assert jslibs.every_name(p) == [p]


def test_the_refresh_script_and_the_data_agree_on_npm_names():
    mod, libraries = _refresh_script(), jslibs.data()["libraries"]
    assert set(mod.NPM_FROM) <= set(mod.NPM_NAMES)
    assert {k: [lib["npm"], *lib["npm_also"]] for k, lib in libraries.items() if lib.get("npm_also")} == mod.NPM_NAMES
    assert {k: lib["npm_from"] for k, lib in libraries.items() if "npm_from" in lib} == mod.NPM_FROM
    repo = {"ckeditor": {"extractors": {"filename": ["ckeditor-(§§version§§)\\.js"]}, "vulnerabilities": []}}
    assert mod.build(repo, "a" * 40, "2026-12-11")["libraries"]["ckeditor"]["npm_from"] == mod.NPM_FROM["ckeditor"]


def test_two_rows_upgraded_to_one_version_each_count_every_advisory_once():
    """ckeditor 4.10.0 and ckeditor4 4.15.0 both go to 4.21.0: each row has what OSV has under both names, and one
    advisory listed under both, or two for one CVE, counts once."""
    from oss_intake import upgrade

    both = _advisory("GHSA-test-ck09-aaaa", {})
    old, new = _advisory("GHSA-test-ck09-bbbb", {}, "CVE-2099-0109"), _advisory("GHSA-test-ck09-cccc", {},
                                                                                "CVE-2099-0109")
    http = NpmHttp({"pkg:npm/ckeditor@4.21.0": [both["id"], old["id"]],
                    "pkg:npm/ckeditor4@4.21.0": [both["id"], new["id"]]}, both, old, new)
    rows = [{"purl": f"pkg:npm/{n}@{v}", "version": v, "upgrade_to": "4.21.0", "malicious": False, "findings": 3,
             "critical": 0} for n, v in (("ckeditor", "4.10.0"), ("ckeditor4", "4.15.0"))]
    upgrade.enrich(http, rows, latest=False)
    assert [r["upgrade_left"]["total"] for r in rows] == [2, 2]
    assert sorted(http.asked) == ["pkg:npm/ckeditor4@4.21.0", "pkg:npm/ckeditor@4.21.0"]


def test_an_installed_ckeditor_is_asked_of_osv_under_both_its_npm_names(tmp_path):
    """The scan asks what the upgrade check asks. With ckeditor4's advisories left out of the scan only, 4.12.1 read
    as clean, and 4.10.0 as going from one known vulnerability to more by upgrading. Each package keeps its name."""
    old = _advisory("GHSA-test-ck10-aaaa", {"ckeditor": "4.11.0"}, "CVE-2099-0110")
    new = _advisory("GHSA-test-ck10-bbbb", {"ckeditor4": "4.14.0"}, "CVE-2099-0111")
    also = _advisory("GHSA-test-ck10-cccc", {"ckeditor4": "4.14.0"}, "CVE-2099-0112")
    hits = {"pkg:npm/ckeditor@4.10.0": [old["id"]],
            **{f"pkg:npm/ckeditor4@{v}": [new["id"], also["id"]] for v in ("4.10.0", "4.11.0", "4.12.1")}}
    http = NpmHttp(hits, old, new, also)
    out = tmp_path / "listed"
    assert cli.main(["--package", "pkg:npm/ckeditor@4.10.0", "--package", "pkg:npm/ckeditor@4.12.1", "--out",
                     str(out), "--as-of", AS_OF, "--formats", "json", "--quiet"], http=http) == cli.EXIT_OK
    a = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    ids = {v: {(f["package"], f["id"]) for f in a["findings"] if f["installed"] == v} for v in ("4.10.0", "4.12.1")}
    later = {("ckeditor", "CVE-2099-0111"), ("ckeditor", "CVE-2099-0112")}
    assert ids == {"4.10.0": {("ckeditor", "CVE-2099-0110"), *later}, "4.12.1": later}
    rows = {r["version"]: r for r in a["inventory"]["rows"]}
    assert {v: (r["findings"], r["upgrade_to"], r["upgrade_left"]["total"]) for v, r in rows.items()} == {
        "4.10.0": (3, "4.14.0", 0), "4.12.1": (2, "4.14.0", 0)}

    installed = [{"Target": "Node.js", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": [
        {"Name": "ckeditor", "Version": "4.12.1", "Identifier": {"PURL": "pkg:npm/ckeditor@4.12.1"}}]}]
    a = scan_copied_ckeditor(tmp_path, "4.22.0", NpmHttp(hits, old, new, also), installed)
    assert {(f["package"], f["id"]) for f in a["findings"] if f["installed"] == "4.12.1"} == later


def test_a_decision_on_a_retire_js_id_still_applies_once_the_row_has_a_cve(tmp_path):
    """0.26.0 reported retire.js's entries 19 and 21 as RETIREJS-CKEDITOR-19 and -21. Their decisions were lost, and
    listed as resolved, when the refresh script gave the entries their CVEs."""
    decided = tmp_path / "findings.csv"
    decided.write_text("id,package,pkg_type,installed,triage_status,triage_notes\n" + "".join(
        f"RETIREJS-CKEDITOR-{n},ckeditor,npm,4.10.0,not_affected,plugin not used\n" for n in (19, 21)),
        encoding="utf-8")
    a = scan_copied_ckeditor(tmp_path, "4.10.0", NpmHttp({}), None, "--decisions", str(decided))
    status = {f["id"]: f["triage_status"] for f in a["findings"]}
    assert [status[c] for c in ("CVE-2020-27193", "CVE-2021-26271", "CVE-2021-26272")] == ["not_affected"] * 3
    assert a["decisions"]["resolved"] == []
    assert status["CVE-2021-32808"] == ""  # no decision was made on it

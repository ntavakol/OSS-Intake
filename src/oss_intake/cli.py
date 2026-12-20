"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import (
    __version__,
    assessment,
    browserext,
    decisions,
    firefox,
    inputs,
    integrity,
    jetbrains,
    likelihood,
    openvsx,
    registry_check,
    safari,
    sbom,
    scanning,
    vscode,
)
from .http import Http, HttpError, RequestsHttp, ResponseCache, default_cache_dir, folder_write_reason
from .options import (  # noqa: F401  (validate_*, image_tag and the _-prefixed names: kept importable from cli)
    DEEP_JS_TIMEOUT,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_THRESHOLD,
    EXIT_USAGE,
    FAIL_ON,
    FORMATS,
    OUTPUT_FILES,
    SCANNERS,
    SUBCOMMANDS,
    UsageError,
    build_parser,
    csv_set,
    image_tag,
    ineffective_options,
    labels,
    log,
    refuse_gates_without_their_check,
    resolve_scanners,
    validate_date,
    validate_image,
    validate_repo,
)
from .scanners import ScannerError, set_extra_env
from .scanners import grype as grype_mod
from .scanners import trivy as trivy_mod

# Names the tests and scripts use from cli, from before options.py.
_FORMATS, _SCANNERS, _labels = FORMATS, SCANNERS, labels
_same_image = scanning.same_image


def prepare_out(path: str) -> Path:
    out = Path(path).expanduser()
    # A symbolic link where a report goes would be followed and its target overwritten: refused before any work.
    links = [n for n in ("raw", ".oss-intake-files.json", *OUTPUT_FILES) if (out / n).is_symlink()]
    if links:
        raise UsageError(f"--out {out} has a symbolic link where a report is written ({', '.join(links)}); "
                         "remove it, or choose another folder")
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / "raw").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=out, prefix=".write-test-", delete=True):
            pass
    except OSError as exc:
        raise UsageError(f"--out {out} is not writable: {exc}") from None
    return out


# ---------------------------------------------------------------- commands

def cmd_doctor(args: argparse.Namespace, http: Http | None = None) -> int:
    # The published known-bad list too, as a scan uses it (the shipped one alone with --offline).
    known_bad_list = (integrity.bundled_known_bad_only("--offline: the bundled list is used") if args.offline
                      else integrity.refresh_known_bad(http or RequestsHttp()))
    rows = []
    for tool, mod in (("trivy", trivy_mod), ("grype", grype_mod)):
        try:
            path = scanning.find_executable(tool, getattr(args, f"{tool}_path"))
            digest = integrity.sha256_file(path)  # recorded before the binary is run
            embedded = integrity.embedded_version(tool, path)
            bad = integrity.known_bad_entry(tool, embedded) if embedded else None
            if bad:
                rows.append({"tool": tool, "path": path, "version": embedded, "sha256": digest, "known_bad": True,
                             "known_bad_reference": bad.get("reference"),
                             "note": "not run: the version was read from the binary's Go build information"})
                continue
            info = mod.version_info(path)
            bad = integrity.known_bad_entry(tool, info["version"])
            rows.append({"tool": tool, "path": path, "version": info["version"], "sha256": digest,
                         "known_bad": bool(bad), "known_bad_reference": (bad or {}).get("reference"),
                         "note": "doctor ran --version on this binary without a pinned hash; compare sha256 with "
                                 "the release checksums (oss-intake verify) before trusting it"})
        except ScannerError as exc:
            rows.append({"tool": tool, "error": str(exc)})
    report_ = {"oss_intake": __version__, "python": sys.version.split()[0], "scanners": rows,
               "cosign_on_path": bool(shutil.which("cosign")), "known_bad_list": known_bad_list,
               "github_token_set": bool(os.environ.get("GITHUB_TOKEN"))}
    print(json.dumps(report_, indent=2))
    return EXIT_ERROR if any(r.get("known_bad") for r in rows) else EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    # Every option is checked before anything is hashed, so OK is never printed for a run that then fails.
    if not Path(args.file).is_file():
        raise UsageError(f"--file {args.file} not found")
    for flag in ("checksums", "cosign_bundle"):
        val = getattr(args, flag)
        if val and not Path(val).is_file():
            raise UsageError(f"--{flag.replace('_', '-')} {val} not found")
    if args.cosign_bundle and not args.cosign_identity:
        raise UsageError("--cosign-identity is required with --cosign-bundle in verify mode (verify does not know "
                         "which project signed the file)")
    if args.cosign_identity and not args.cosign_bundle:
        raise UsageError("--cosign-identity needs --cosign-bundle")
    if args.sha256:
        try:
            integrity.normalise_hash(args.sha256)
        except integrity.IntegrityError as exc:
            raise UsageError(f"--sha256: {exc}") from None
    if args.checksums:
        digest = integrity.verify_against_checksums(args.file, args.checksums, args.name)
    else:
        digest = integrity.verify_sha256(args.file, args.sha256)
    print(f"OK sha256 {digest}  {Path(args.file).name}")
    if args.cosign_bundle:
        integrity.cosign_verify_blob(args.file, args.cosign_bundle, args.cosign_identity)
        print("OK cosign signature")
    return EXIT_OK


def validate_scanner_env(pat: str) -> None:
    """A --scanner-env value: a variable name or a pattern of letters, digits, _, * and ?, not wildcards alone."""
    if not re.fullmatch(r"[A-Za-z0-9_*?()]+", pat or "") or pat.strip("*?") == "":
        raise UsageError(f"--scanner-env {pat!r}: name an environment variable or a pattern such as 'AWS_*' "
                         "(letters, digits, _, * and ?; not * alone)")


def cmd_scan(args: argparse.Namespace, http: Http | None = None) -> int:
    """--extension and --jetbrains-plugin are downloaded, once every option has been checked, to a temporary folder
    and then assessed as --path on the file; the folder is removed whatever happens."""
    args.extension = getattr(args, "extension", None)
    args.jetbrains_plugin = getattr(args, "jetbrains_plugin", None)
    args.ext_tmp = None
    for flag, value, parse, where in (("--extension", args.extension, openvsx.parse_id, "Open VSX"),
                                      ("--jetbrains-plugin", args.jetbrains_plugin, jetbrains.parse_id,
                                       "the JetBrains Marketplace")):
        if not value:
            continue
        if args.image or args.path or args.package or (args.extension and args.jetbrains_plugin):
            raise UsageError(f"give {flag} on its own, not with --image, --path, --package or another download")
        if args.offline:
            raise UsageError(f"{flag} downloads from {where}, which needs the network; drop --offline")
        try:
            parse(value)
        except ValueError as exc:
            raise UsageError(f"{flag} {value}: {exc}") from None
    args.download_input = args.extension or args.jetbrains_plugin
    if args.download_input:
        args.ext_tmp = Path(tempfile.mkdtemp(prefix="oss-intake-ext-"))
    try:
        return _cmd_scan(args, http)
    finally:
        if args.ext_tmp:
            shutil.rmtree(args.ext_tmp, ignore_errors=True)


def _browser_path(args: argparse.Namespace) -> None:
    """--browser (and --browser-extension): the default profile's Extensions folder, or one extension's folder in
    it, as --path. Only read, never written."""
    args.browser = getattr(args, "browser", None)
    args.browser_extension = getattr(args, "browser_extension", None)
    if args.browser_extension and not args.browser:
        raise UsageError("--browser-extension needs --browser (or give --path to the extension's folder)")
    if not args.browser:
        return
    if args.image or args.path or args.package or args.download_input:
        raise UsageError("give --browser on its own, not with --image, --path, --package or a download")
    if args.browser == "safari":
        _safari_path(args)
        return
    if args.browser == "firefox":
        _firefox_path(args)
        return
    if args.browser_extension and not browserext.ID_RE.match(args.browser_extension):
        raise UsageError(f"--browser-extension {args.browser_extension}: an extension ID is 32 letters a to p, as "
                         "shown on the browser's extensions page")
    name = browserext.BROWSERS[args.browser]
    try:
        profile = browserext.profile_dir(args.browser)
    except inputs.InputError as exc:
        raise UsageError(f"--browser {args.browser}: {exc}") from None
    folder = profile / "Extensions"
    if not folder.is_dir():
        raise UsageError(f"--browser {args.browser}: no {name} extensions folder at "
                         f"{assessment.shown_path(folder)}. Is {name} installed for this user? For another profile, "
                         "give --path to its folder")
    if args.browser_extension:
        folder = folder / args.browser_extension
        if not folder.is_dir():
            raise UsageError(f"--browser-extension {args.browser_extension} is not installed in {name}'s default "
                             "profile")
    args.path = str(folder)


def _firefox_path(args: argparse.Namespace) -> None:
    """--browser firefox: the default profile (profiles.ini's Install section, else Default=1), or with
    --browser-extension that profile's <ID>.xpi."""
    if args.browser_extension and not firefox.GECKO_ID_RE.match(args.browser_extension):
        raise UsageError(f"--browser-extension {args.browser_extension}: a Firefox add-on ID is name@domain or a "
                         "GUID in braces, as about:support lists it")
    try:
        profile = firefox.default_profile(firefox.profiles_root())
    except inputs.InputError as exc:
        raise UsageError(f"--browser firefox: {exc}") from None
    if not profile.is_dir():
        raise UsageError(f"--browser firefox: the default profile {assessment.shown_path(profile)} is not there")
    if args.browser_extension:
        hits = [x for x in firefox.find(profile) if (x.stem if x.is_file() else x.name) == args.browser_extension]
        if not hits:
            raise UsageError(f"--browser-extension {args.browser_extension} is not installed in Firefox's default "
                             "profile")
        args.path = str(hits[0])
        return
    args.path = str(profile)


def _safari_path(args: argparse.Namespace) -> None:
    """--browser safari (macOS): the apps in /Applications, or with --browser-extension the one .appex with that
    bundle identifier. Which extensions are turned on is not read (macOS protects that file)."""
    if sys.platform != "darwin":
        raise UsageError("--browser safari works on macOS only; elsewhere, give --path to an app or .appex copied "
                         "from a Mac")
    if args.browser_extension:
        m = safari.SAFARI_ID_RE.match(args.browser_extension)
        if not m:
            raise UsageError(f"--browser-extension {args.browser_extension}: for Safari, give the extension's bundle "
                             "identifier, such as com.example.app.extension")
        try:
            hits = [x for x in safari.find(safari.APPLICATIONS) if (safari.read_plist(x / "Contents" / "Info.plist")
                                                                    or {}).get("CFBundleIdentifier") == m["bundle"]]
        except inputs.InputError as exc:
            raise UsageError(f"--browser safari: {exc}") from None
        if not hits:
            raise UsageError(f"--browser-extension {args.browser_extension}: no Safari extension with that bundle "
                             f"identifier in {safari.APPLICATIONS}")
        args.path = str(hits[0])
        return
    args.path = str(safari.APPLICATIONS)


def _cmd_scan(args: argparse.Namespace, http: Http | None = None) -> int:
    _browser_path(args)
    # 1. Validate everything before doing any work.
    if not args.image and not args.repo and not args.path and not args.package and not args.download_input:
        raise UsageError("give --image, --path, --package or --repo")
    if args.image and args.path:
        raise UsageError("give --image or --path, not both")
    if args.package and (args.image or args.path):
        raise UsageError("give --package on its own, not with --image or --path")
    if args.image:
        args.image = validate_image(args.image)
    args.path_kind, args.scan_target, tmp_dir, compare_tmp = None, None, None, None
    if args.download_input:  # downloaded after every other check (below, before staging)
        args.path_kind = "vscode" if args.extension else "jetbrains"
    if args.path:
        p = Path(args.path).expanduser()
        if not p.exists():
            raise UsageError(f"--path {args.path} not found")
        if not (p.is_file() or p.is_dir()):  # a device such as /dev/zero would be copied until the disk fills
            raise UsageError(f"--path {args.path} is not a file or folder")
        args.path = str(p)
        args.path_kind = inputs.classify(p)
        if args.browser and args.path_kind != "browser":
            if args.browser == "firefox":
                raise UsageError("--browser firefox: no extensions are installed in Firefox's default profile")
            if args.browser == "safari":
                raise UsageError(f"--browser safari: no app in {safari.APPLICATIONS} contains a Safari extension")
            raise UsageError(f"--browser {args.browser}: no extensions are installed in "
                             f"{browserext.BROWSERS[args.browser]}'s default profile"
                             + (" with that ID" if args.browser_extension else ""))
    if args.compare_with:
        old = Path(args.compare_with).expanduser()
        if args.path_kind == "browser":
            single = safari.is_single if safari.is_input(Path(args.path)) else \
                firefox.is_single if firefox.is_input(Path(args.path)) else browserext.is_single
            if not single(Path(args.path)):
                raise UsageError("--compare-with needs --path to one browser extension (a .crx or its folder), not "
                                 "a profile or a folder of extensions (for Safari: one .appex, or an app holding one)")
            if not old.exists() or not single(old):
                raise UsageError(f"--compare-with {args.compare_with}: not a browser extension (a .crx or its "
                                 "folder; for Safari, an .appex or an app holding one)")
        else:
            if args.path_kind != "vscode" or (args.path and not vscode.is_single(Path(args.path))):
                raise UsageError("--compare-with needs --path to one VS Code extension (a .vsix or its folder) or "
                                 "one browser extension (a .crx or its folder)")
            if not old.exists() or not vscode.is_single(old):
                raise UsageError(f"--compare-with {args.compare_with}: not a VS Code extension (a .vsix or its "
                                 "folder)")
        args.compare_with = str(old)
    if args.deep_js_timeout is not None and not args.deep_js:
        raise UsageError("--deep-js-timeout needs --deep-js")
    if args.deep_js_timeout is not None and not 1 <= args.deep_js_timeout <= 3600:
        raise UsageError("--deep-js-timeout must be 1 to 3600 seconds")
    if args.deep_js and args.path_kind != "browser":
        raise UsageError("--deep-js reads browser extensions' files: give --path to an extension, a folder or profile "
                         "of them, or --browser")
    if args.repo:
        args.repo = validate_repo(args.repo)
    # findings.csv is always written: the reports point to it and the assessor records decisions in it.
    formats = list(dict.fromkeys(["csv", *csv_set(args.formats, FORMATS, "--formats")]))
    if "pdf" in formats:
        from . import report_pdf

        if pdf_missing := report_pdf.missing():
            raise UsageError(pdf_missing)
    # Without --as-of, today is the assessor's local date (the report shows as_of's date), not UTC's, unless --utc
    # asks for UTC throughout (a team across time zones, or a pipeline comparing runs).
    now = datetime.now(timezone.utc)
    as_of = validate_date(args.as_of, "--as-of") or (now if args.utc else now.astimezone())
    release_override = validate_date(args.release_date, "--release-date")
    if args.likelihood_config or args.fail_on_likelihood:
        args.likelihood = True
    args.fail_on_set = csv_set(args.fail_on, set(FAIL_ON), "--fail-on") if args.fail_on else []
    for tool in ("trivy", "grype", "govulncheck"):  # a malformed pinned hash is an input error (exit 2)
        value = getattr(args, f"{tool}_sha256")
        if value:
            try:
                integrity.normalise_hash(value)
            except integrity.IntegrityError as exc:
                raise UsageError(f"--{tool}-sha256: {exc}") from None
    if args.release_age_max < 1:
        raise UsageError("--release-age-max must be 1 or more (use --release-age-days 0 to turn the check off)")
    if args.no_cache and args.cache_dir:
        raise UsageError("--cache-dir and --no-cache cannot be used together")
    for pat in args.scanner_env:
        validate_scanner_env(pat)
    set_extra_env(args.scanner_env)  # also when cmd_scan is called without main()
    if args.trust_cache_dir and not args.cache_dir:
        raise UsageError("--trust-cache-dir needs --cache-dir: the default cache folder is in your user profile")
    if args.release_age_days < 0:
        raise UsageError("--release-age-days must be zero or more (0 turns the check off)")
    # B23: numbers are range-checked before any work.
    if args.grace_days < 0 or args.unshipped_days < 0:
        raise UsageError("--grace-days and --unshipped-days must be zero or more")
    if args.top < 1:
        raise UsageError("--top must be 1 or more")
    if args.timeout < 1:
        raise UsageError("--timeout must be at least 1 second")
    # A gate on a check that will not run would always pass, so it is refused up front.
    for gate in ("recent", "unknown-age"):
        if gate in args.fail_on_set and (args.offline or not args.release_age_days):
            raise UsageError(f"--fail-on {gate} needs the release date check, which "
                             + ("--offline" if args.offline else "--release-age-days 0") + " turns off")
    if "mismatch" in args.fail_on_set and (args.offline or args.no_registry_check):
        raise UsageError("--fail-on mismatch needs the registry checksum check, which "
                         + ("--offline" if args.offline else "--no-registry-check") + " turns off")
    lk_cfg = likelihood.load_config(args.likelihood_config) if args.likelihood else None
    # Decisions are validated before anything is scanned, like every other input.
    args.decision_list = decisions.load(Path(args.decisions)) if args.decisions else None
    args.previous = decisions.previous_findings(Path(args.decisions)) if args.decisions else None
    for tool in ("trivy", "grype"):
        if getattr(args, f"{tool}_checksums") and not getattr(args, f"{tool}_archive"):
            raise UsageError(f"--{tool}-checksums needs --{tool}-archive (the archive it lists)")
        cert, sig = getattr(args, f"{tool}_cosign_certificate"), getattr(args, f"{tool}_cosign_signature")
        if bool(cert) != bool(sig):
            raise UsageError(f"--{tool}-cosign-certificate and --{tool}-cosign-signature go together")
        if cert and getattr(args, f"{tool}_cosign_bundle"):
            raise UsageError(f"--{tool}-cosign-bundle or --{tool}-cosign-certificate with a signature, not both")
        if cert and args.offline:
            raise UsageError(f"--{tool}-cosign-certificate is checked against the Sigstore transparency log, which "
                             "--offline does not reach; use a bundle, which holds its own log entry")
        if cert and not getattr(args, f"{tool}_checksums"):
            raise UsageError(f"--{tool}-cosign-certificate needs --{tool}-checksums and --{tool}-archive: the "
                             "certificate and signature are for the release checksums file")
        if getattr(args, f"{tool}_cosign_bundle") and not getattr(args, f"{tool}_archive"):
            raise UsageError(f"--{tool}-cosign-bundle needs --{tool}-archive: {tool} signs its release archive "
                             "or checksums file, not the extracted executable, so the signature is checked on the "
                             "archive and the executable compared with the one inside it")
    for flag in ("from_trivy_json", "from_grype_json", "trivy_cosign_bundle", "grype_cosign_bundle",
                 "trivy_archive", "grype_archive", "trivy_checksums", "grype_checksums", "trivy_cosign_certificate",
                 "grype_cosign_certificate", "trivy_cosign_signature", "grype_cosign_signature"):
        val = getattr(args, flag)
        if val and not Path(val).is_file():
            raise UsageError(f"--{flag.replace('_', '-')} {val} not found")
    args.os_queries, args.sbom_info, args.input_format = None, None, None
    args.label_list = labels(args.label)
    if args.package:
        try:
            args.inventory = inputs.packages(args.package)
        except inputs.InputError as exc:
            raise UsageError(str(exc)) from None
        args.path_kind = "inventory"
        args.input_format = f"{len(args.inventory)} package{'s' if len(args.inventory) != 1 else ''} (--package)"
    if args.path_kind == "sbom":
        # An SBOM is a package inventory in another format: read and validate it all, then treat it as one.
        args.inventory, args.os_queries, args.sbom_info = sbom.read(Path(args.path))
        args.sbom_extensions = args.sbom_info.pop("vscode_extensions", [])
        args.sbom_browser = (args.sbom_info.pop("browser_extensions", []),
                             args.sbom_info.pop("macs_without_browser_extensions", []))
        args.path_kind = "inventory"
        nc = args.sbom_info["not_checked"]
        if nc:
            why: dict[str, int] = {}
            for c in nc:
                why[c["reason"]] = why.get(c["reason"], 0) + 1
            top = "; ".join(f"{n} {r}" for r, n in sorted(why.items(), key=lambda kv: -kv[1])[:4])
            args.sbom_warning = (f"{len(nc)} of {args.sbom_info['components']} SBOM components were not checked "
                                 f"({top}); they are listed in the report, not counted as clean")
        if not args.inventory and not args.sbom_extensions and not any(args.sbom_browser):
            raise UsageError(f"{Path(args.path).name}: none of the {args.sbom_info['components']} components can "
                             "be checked; see the reasons with --quiet off")
        args.input_format = ", ".join(f"{k} ({v} file{'s' if v != 1 else ''})"
                                      for k, v in sorted(args.sbom_info["formats"].items()))
    if args.path_kind in ("renv", "inventory"):
        chosen, warnings = ([] if args.offline else ["osv"]), []
        if getattr(args, "sbom_warning", None):
            warnings.append(args.sbom_warning)
        if args.offline:
            raise UsageError(f"{Path(args.path).name if args.path else '--package'} is checked against OSV, "
                             "which needs the network; drop --offline")
        if args.path_kind == "inventory" and args.sbom_info is None and not args.package:
            args.inventory = inputs.inventory(Path(args.path))  # validates every row before any lookup
            args.input_format = "Excel inventory" if Path(args.path).suffix.lower() == ".xlsx" else "CSV inventory"
        unused = set(args.label_list)
        for e in args.inventory if args.path_kind == "inventory" else []:
            # A label the package already has (an inventory column, the SBOM's system) is kept: --label fills in.
            unused -= {k for k in args.label_list if not e["labels"].get(k)}
            e["labels"] = {**args.label_list, **{k: v for k, v in e["labels"].items() if v}}
        for k in sorted(unused):
            warnings.append(f"--label {k} has no effect: every package already has a {k} label"
                            + (" (from the SBOM)" if args.sbom_info else ""))
    else:
        chosen, warnings = resolve_scanners(args) if (args.image or args.path or args.download_input) else ([], [])
    if args.label_list and args.path_kind != "inventory":
        raise UsageError("--label applies to a package inventory or SBOM, or to --package")
    refuse_gates_without_their_check(args, chosen)
    if args.image is None and args.path is None and not args.download_input and (args.from_trivy_json
                                                                             or args.from_grype_json):
        raise UsageError("--from-*-json needs --image or --path to label the report")
    warnings += ineffective_options(args, chosen)
    # The scanners that will run must exist before anything is written (B24: no empty output folder left behind).
    for tool in ("trivy", "grype"):
        if tool in chosen and not getattr(args, f"from_{tool}_json"):
            scanning.find_executable(tool, getattr(args, f"{tool}_path"))
    scanned_offline = args.from_trivy_json and args.from_grype_json
    if args.path_kind == "jetbrains":
        if args.jetbrains_plugin:  # every option is valid: now it is worth downloading
            plugin, args.plugin_download = jetbrains.download(http or RequestsHttp(), args.jetbrains_plugin,
                                                              args.ext_tmp)
            args.path = str(plugin)
        # A plugin file is unpacked (or a .jar laid out as a plugin folder) before anything is written.
        args.scan_target, tmp_dir = inputs.stage(Path(args.path), "jetbrains")
    if args.path_kind == "vscode":
        if args.extension:  # every option is valid: now it is worth downloading
            vsix, args.extension_download = openvsx.download(http or RequestsHttp(), args.extension, args.ext_tmp)
            args.path = str(vsix)
        # A .vsix is unpacked here, before anything is written: one that breaks a limit is refused (exit 2). The
        # extension's own files are read even when the scanners' reports are imported.
        args.scan_target, tmp_dir = inputs.stage(Path(args.path), "vscode")
        if args.compare_with:
            try:
                args.compare_target, compare_tmp = inputs.stage(Path(args.compare_with), "vscode")
            except BaseException:
                if tmp_dir:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                raise
    if args.path_kind == "browser":
        # A .crx's header is read and its zip unpacked here, before anything is written: one that breaks a limit is
        # refused (exit 2). A folder is read where it is.
        args.scan_target, tmp_dir = inputs.stage(Path(args.path), "browser")
        if args.compare_with:
            try:
                args.compare_target, compare_tmp = inputs.stage(Path(args.compare_with), "browser")
            except BaseException:
                if tmp_dir:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                raise
    try:
        out = prepare_out(args.out)
        args.raw_written = []  # the raw scanner files this run writes; _remove_stale keeps only these
        if args.path and args.path_kind not in ("renv", "inventory", "vscode", "jetbrains", "browser") \
                and not scanned_offline:
            args.scan_target, tmp_dir = inputs.stage(Path(args.path), args.path_kind)
        return _plan_and_scan(args, chosen, out, http, warnings, formats, as_of, release_override, lk_cfg)
    finally:  # S8: the temporary copy of the artifact is removed whatever happens
        for t in (tmp_dir, compare_tmp):
            if t:
                shutil.rmtree(t, ignore_errors=True)


def _private_paths(reason: str, folder: Path) -> str:
    """A folder check's reason as the reports may show it: the folder (or the one above it) it starts with is given
    as the reports give every local path, under the home folder as ~/..., elsewhere by its name only
    (assessment.shown_path), not as an absolute path."""
    for p in [folder, *folder.parents]:
        if reason.startswith(f"{p} "):
            return f"{assessment.shown_path(p)} {reason[len(str(p)) + 1:]}"
    return reason


def _plan_and_scan(args, chosen, out, http, warnings, formats, as_of, release_override, lk_cfg) -> int:
    target = ("path=" + args.path + " (" + args.path_kind + ")" if args.path
              else f"packages={len(args.inventory)}" if args.package else "image=" + (args.image or "-"))
    log(f"plan: {target} "
        f"repo={args.repo or '-'} sources={','.join(chosen) or '-'} "
        + (f"image-src={args.image_src or 'scanner default'} platform={args.platform or 'scanner default'} "
           if args.image else "")
        + f"out={out} formats={','.join(formats)}", args.quiet)

    cache = None if args.no_cache or args.offline or http else ResponseCache(
        Path(args.cache_dir).expanduser() if args.cache_dir else default_cache_dir())
    if cache is not None and (why := cache.unsafe_reason(operator_trusted=args.trust_cache_dir)):
        warnings.append(f"The lookup cache was not used: {_private_paths(why, cache.folder)}, so its answers could "
                        "have been planted. "
                        "Use a folder only you can write to (--cache-dir), or --no-cache")
        cache = None
    elif cache is not None and args.trust_cache_dir and cache.unsafe_reason():
        log(f"using the cache in {cache.folder} on your word (--trust-cache-dir): it is outside your user profile",
            args.quiet)
        cache.operator_trusted = True
    if why := folder_write_reason(out.resolve()):
        # Warned, not refused (Ned, 8 Nov): reports are written by rename, so nothing is written through a planted
        # link; what is left is another user replacing or deleting the reports after the run.
        shown = _private_paths(why, out.resolve())
        warnings.append(f"The output folder is not private: {shown}, so another user could replace or delete these "
                        "reports after the run. Use --out with a folder only you can write to")
    net = None if args.offline else (http or RequestsHttp(cache=cache))
    # The published known-bad list, signed, before any scanner runs or workflow is audited (bundled when offline).
    args.known_bad_list = (integrity.refresh_known_bad(net) if net
                           else integrity.bundled_known_bad_only("--offline: the bundled list is used"))
    if args.known_bad_list.get("failed"):
        warnings.append(f"The published known-bad scanner list was not used: {args.known_bad_list['detail']}. The "
                        "list that came with this version was used")
    scanners_meta: dict = {s: {"enabled": False} for s in ("trivy", "grype", "osv")}

    # Is the artifact the file the project released? Checked against the registry before scanning.
    args.registry_result = None
    if args.path and args.path_kind == "artifact" and net and not args.no_registry_check:
        args.registry_result = registry_check.check(net, Path(args.path))
        if args.registry_result["status"] == "mismatch":
            warnings.insert(0, "ARTIFACT DOES NOT MATCH THE REGISTRY: "
                               + registry_check.summary(args.registry_result)
                               + ". Treat the file as untrusted until you know where it came from")
        elif args.registry_result["status"] == "error":
            warnings.append("Registry checksum lookup failed: " + registry_check.summary(args.registry_result))
    # VS Code extensions: the removal list and what their own files show; nothing in them is run.
    # JetBrains plugins: each plugin's identity and its Marketplace entry; nothing in them is run.
    args.plugin_info = None
    if args.path_kind == "jetbrains":
        source = Path(args.path) if Path(args.path).is_file() else None
        download = getattr(args, "plugin_download", None)
        args.plugin_info = jetbrains.assess(Path(args.scan_target), net, staged=source is not None, source=source,
                                            source_signature=download["signature"] if download else None)
        if download:
            args.plugin_info["download"] = download
        alerts, more = jetbrains.warnings(args.plugin_info)
        warnings[:0] = alerts
        warnings.extend(more)
    # Browser extensions: each manifest's permissions and set-up, and the known-bad list; nothing in them is run.
    args.browser_info = None
    args.js_lookups = None
    if args.path_kind == "browser":
        is_safari = safari.is_input(Path(args.path))
        is_firefox = not is_safari and firefox.is_input(Path(args.path))
        if is_safari:  # Info.plist and signature read where the extensions are; resources from the staged copy
            args.browser_info = safari.assess(Path(args.path), Path(args.scan_target), browser=args.browser)
        elif is_firefox:  # .xpi files read from their unpacked copies; state from the profile's extensions.json
            args.browser_info = firefox.assess(Path(args.path), Path(args.scan_target), browser=args.browser)
        else:
            args.browser_info = browserext.assess(Path(args.scan_target), staged=Path(args.path).is_file(),
                                                  browser=args.browser)
        if Path(args.path).is_file() and not is_firefox:  # a .crx: its CRX3 signature, and its signer's ID
            browserext.apply_signature(args.browser_info, Path(args.path))
        # JavaScript libraries copied in as plain files (jslibs): looked up in OSV with the scanners (scanning.run)
        browserext.libraries(args.browser_info, args.deep_js, args.deep_js_timeout or DEEP_JS_TIMEOUT, args.quiet)
        args.js_lookups = browserext.library_lookups(args.browser_info)
        if args.compare_with:
            new = args.browser_info["extensions"][0]
            if is_safari:
                old = safari.assess(Path(args.compare_with), Path(args.compare_target))
            elif is_firefox:
                old = firefox.assess(Path(args.compare_with), Path(args.compare_target))
            else:
                old = browserext.assess(Path(args.compare_target), staged=Path(args.compare_with).is_file(),
                                        files=False)
            if Path(args.compare_with).is_file() and not is_firefox:
                browserext.apply_signature(old, Path(args.compare_with))
            diff = browserext.compare(old["extensions"][0], new)
            args.browser_info["changes"] = diff
            warnings.extend(browserext.change_warnings(diff, browserext.name_and_id(new)))
        alerts, more = browserext.warnings(args.browser_info)
        if is_safari or is_firefox:
            s_alerts, s_more = (safari if is_safari else firefox).warnings(args.browser_info)
            alerts, more = s_alerts + alerts, s_more + more
        warnings[:0] = alerts
        warnings.extend(more)
    elif getattr(args, "sbom_browser", None) and any(args.sbom_browser):
        # Browser extensions an SBOM lists (the osquery collector's browser tables): the known-bad list by ID and
        # version, and each Chromium manifest as osquery read it, for each system; no files are seen.
        args.browser_info = browserext.assess_listed(*args.sbom_browser)
        alerts, more = browserext.warnings(args.browser_info)
        warnings[:0] = alerts
        warnings.extend(more)
    args.extension_info = None
    if args.path_kind == "vscode":
        args.extension_info = vscode.assess(Path(args.scan_target), net, staged=Path(args.path).is_file())
        info = args.extension_info
        args.js_lookups = vscode.library_lookups(info)  # copied JavaScript libraries, asked of OSV in scanning.run
        if getattr(args, "extension_download", None):
            info["download"] = args.extension_download
            info["signature"] = args.extension_download["signature"]
        elif Path(args.path).is_file() and len(info["extensions"]) == 1:
            # A .vsix file: Open VSX's signature, when the file is the one Open VSX serves for that version.
            e = info["extensions"][0]
            info["signature"] = (openvsx.check_file(net, e["id"], e["version"], Path(args.path)) if net
                                 else {"status": "not_checked", "detail": "--offline"})
        sig = info.get("signature") or {}
        if sig.get("status") == "failed":
            warnings.insert(0, f"OPEN VSX SIGNATURE DOES NOT MATCH: {Path(args.path).name} has the SHA-256 Open VSX "
                               "publishes for this version but not its signature. Do not install it; report it to "
                               "Open VSX")
        elif sig.get("status") == "not_checked" and "signatures extra" in sig.get("detail", ""):
            warnings.append(f"Open VSX's signature was not checked: {sig['detail']}")
        if args.compare_with:
            new = args.extension_info["extensions"][0]
            old = vscode.assess(Path(args.compare_target), None, staged=Path(args.compare_with).is_file())
            diff = vscode.compare(old["extensions"][0], new)
            args.extension_info["changes"] = diff
            warnings.extend(vscode.change_warnings(diff, new["id"]))
    elif getattr(args, "sbom_extensions", None):
        # VS Code extensions an SBOM lists (the osquery collector's vscode_extensions): the removal list and Open
        # VSX by ID and version, for each system that has them; their files are not seen.
        args.extension_info = vscode.assess_listed(args.sbom_extensions, net)
    if args.extension_info:
        alerts, more = vscode.warnings(args.extension_info)
        warnings[:0] = alerts
        warnings.extend(more)
        # 2. Scanners. Integrity failures abort; scanner failures abort (a partial scan is misleading).
    trivy_report, groups, scan_info = scanning.run(args, chosen, out, net, scanners_meta, warnings)
    return assessment.assess(args, chosen, out, net, scanners_meta, warnings, groups, trivy_report, scan_info, formats,
                   as_of, release_override, lk_cfg)


def main(argv: list[str] | None = None, http: Http | None = None) -> int:
    """Entry point: parse argv (scan is assumed when no subcommand is given) and run doctor, verify or scan.
    Returns the exit code: EXIT_USAGE (2) with no command or on a usage or input error, EXIT_ERROR (1) on a scanner,
    integrity, likelihood config, HTTP or OS error; each error is printed to stderr."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "scan")  # 'oss-intake --image ...' works without the subcommand
    parser = build_parser()
    args = parser.parse_args(argv)
    set_extra_env(getattr(args, "scanner_env", None))  # this run's only, also when main() is called again
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    try:
        if args.command == "doctor":
            return cmd_doctor(args, http)
        if args.command == "verify":
            return cmd_verify(args)
        return cmd_scan(args, http)
    except (UsageError, inputs.InputError) as exc:
        print(f"oss-intake: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (ScannerError, integrity.IntegrityError, likelihood.ConfigError, HttpError, OSError) as exc:
        print(f"oss-intake: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - the last resort: input nothing above expected, never a traceback
        # A run that fails this way assessed nothing, so it exits 1 like any check that could not run (never 0).
        # OSS_INTAKE_DEBUG=1 shows the traceback, for a bug report.
        if os.environ.get("OSS_INTAKE_DEBUG"):
            raise
        print(f"oss-intake: error: unexpected {type(exc).__name__}: {exc}. This is a bug in oss-intake: please "
              "report it at https://github.com/ntavakol/OSS-Intake/issues (OSS_INTAKE_DEBUG=1 shows the details)",
              file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())

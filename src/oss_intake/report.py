"""Report writers: CSV (findings), Markdown (summary), JSON (automation), HTML (self-contained)."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from . import checks as checks_mod
from . import safewrite
from .health.workflows import files_audited
from .models import SEVERITIES, Finding
from .triage import rank_key

CAVEAT = (
    "Scanner results are version matching, not proof of exploitability. A finding means a component "
    "version is listed as affected; it does not show that the vulnerable code is reachable or exposed "
    "in your deployment. Use the triage columns in findings.csv to record reachability decisions."
)
HEURISTIC_NOTE = (
    "The likelihood suggestion is a configurable heuristic built from observable signals. It is a "
    "starting point for an assessor, not a risk rating."
)
CSV_FIELDS = [
    "id", "aliases", "cwes", "labels", "severity", "cvss", "cvss_version", "cvss_source", "package", "pkg_type",
    "installed", "fixed_versions",
    "fix_version_used", "fix_published", "fix_date_source", "fix_available_at_release", "days_fix_available",
    "cve_published", "cve_published_before_release", "kev", "epss", "epss_percentile", "sources",
    "source_severity", "target",
    "suggested_group", "suggested_reason", "reachability", "exploit_level", "exploit_refs", "conditions",
    "title", "url", "note", "triage_reachable", "triage_status", "triage_notes", "triage_decided_version",
    "triage_justification",
]


def finding_row(f: Finding) -> dict:
    return {
        "id": f.vuln_id,
        "aliases": ";".join(sorted(f.aliases)),
        "cwes": ";".join(sorted(f.cwes)),
        "labels": "; ".join(f"{k}={v}" for k, v in f.labels.items()),
        "severity": f.severity,
        "cvss": "" if f.cvss is None else f"{f.cvss:.1f}",
        "cvss_version": f.cvss_version,
        "cvss_source": f.cvss_source,
        "package": f.package,
        "pkg_type": f.pkg_type,
        "installed": f.installed,
        "fixed_versions": ";".join(f.fixed_versions),
        "fix_version_used": f.fix_version_used or "",
        "fix_published": f.fix_published.date().isoformat() if f.fix_published else "",
        "fix_date_source": f.fix_date_source,
        "fix_available_at_release": _tri(f.fix_available_at_release),
        "days_fix_available": "" if f.days_fix_available is None else f.days_fix_available,
        "cve_published": f.published.date().isoformat() if f.published else "",
        "cve_published_before_release": _tri(f.published_before_release),
        "kev": "yes" if f.kev else "",
        "epss": "" if f.epss is None else f"{f.epss:.4f}",
        "epss_percentile": "" if f.epss_percentile is None else f"{f.epss_percentile:.3f}",
        "sources": ";".join(sorted(f.sources)),
        "source_severity": ";".join(f"{k}:{v}" for k, v in sorted(f.source_severity.items())),
        "target": f.target,
        "suggested_group": triage_label(f.triage_group),
        "suggested_reason": f.triage_reason,
        "reachability": f.reachability,
        "exploit_level": f.exploit_level,
        "exploit_refs": ";".join(f.exploit_refs),
        "conditions": f.conditions,
        "title": f.title,
        "url": f.url,
        "note": f.note,
        "triage_reachable": f.decision_reachable,
        "triage_status": ("mitigated" if f.decision_status == "not_affected"
                          and f.decision_justification == "inline_mitigations_already_exist" else f.decision_status),
        "triage_notes": f.decision_notes,
        "triage_decided_version": f.decision_version,
        "triage_justification": f.decision_justification if f.decision_status == "not_affected" else "",
    }


def _tri(v: bool | None) -> str:
    return "" if v is None else ("yes" if v else "no")


# A formula can start a cell at the start of a value, or after a ; , or tab, where a spreadsheet that splits on
# that character starts a new cell (S4). After a separator, a plain signed number (-1, +2.5) is left alone; any
# other + or - is guarded, -2+HYPERLINK(...) included. Quotes already in front are counted, so the guard can be
# undone exactly: one quote is added, and decisions.unguard removes one (S4, round trip).
# Leading spaces or line breaks, and the fullwidth forms of = + - @, are guarded too: no common spreadsheet runs
# them as a formula today, but one that trims a cell or folds wide characters on import would (external audit).
GUARD_START = re.compile(r"^([\s']*[=+\-@\t\r\uff1d\uff0b\uff0d\uff20])")
GUARD_JOINED = re.compile(r"([;,\t])(\s*)('*(?:[=@]|[+\-](?!\s|[\d.]*(?:[;,\t]|$))))")


def csv_safe(value: object) -> object:
    """Neutralise spreadsheet formula injection from untrusted advisory text."""
    if not isinstance(value, str):
        return value
    value = GUARD_JOINED.sub(r"\1\2'\3", value)
    return GUARD_START.sub(r"'\1", value)


def write_csv(path: Path, findings: list[Finding]) -> None:
    """Write one CSV row per finding with the CSV_FIELDS columns, each value passed through csv_safe."""
    with safewrite.text_file(path, newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        w.writeheader()
        for f in findings:
            w.writerow({k: csv_safe(v) for k, v in finding_row(f).items()})


def to_json(a: dict, findings: list[Finding]) -> dict:
    out = {k: v for k, v in a.items()}
    out["findings"] = [finding_row(f) for f in findings]
    out["caveats"] = [CAVEAT, HEURISTIC_NOTE]
    return out


def write_json(path: Path, a: dict, findings: list[Finding]) -> None:
    """Write the assessment and findings (to_json) to path as indented JSON."""
    safewrite.write_text(path, json.dumps(to_json(a, findings), indent=2, default=str))


# ---------- Shared summary model used by Markdown and HTML ----------

def release_used(lag: dict, health: dict) -> str:
    """The release the lag figures were measured against, e.g. "v1.2.3 (2024-05-01), from <source>", or a note
    that the image build date was used because no release matched."""
    date = (lag.get("release_date") or "")[:10]
    src = lag.get("release_date_source") or ""
    if src == "image build date":
        return f"no matching release; image build date {date} used"
    tag = (health.get("scanned_release") or {}).get("tag") or "n/a"
    return tag + (f" ({date})" if date else "") + (f", from {src}" if src else "")


def cvss_text(f: Finding) -> str:
    """'9.8 (3.1, nvd)'; v4 scores are marked so they are not read on the v3 scale."""
    if f.cvss is None:
        return "n/a"
    detail = ", ".join(x for x in (f.cvss_version, f.cvss_source) if x)
    return f"{f.cvss:.1f}" + (f" ({detail})" if detail else "")


CVSS_NOTE = ("CVSS: the highest v3.x base score any source reported, with its version and source database; a v4 "
             "score is shown only when no source has a v3 score. Sources can disagree, and a distro's severity "
             "rating can differ from an upstream CVSS score.")


EXPLOIT_LABEL = {"malicious": "MALICIOUS PACKAGE", "kev": "known exploited", "weaponised": "weaponised",
                 "public": "public exploit",
                 "poc": "proof of concept", "none": "none indexed", "nocve": "no CVE ID",
                 "": "not checked"}
EXPLOIT_NOTE = ("Exploit: the strongest public evidence found. Known exploited = CISA KEV; weaponised = a Metasploit "
                "module or Nuclei template; public exploit = Exploit-DB; proof of concept = GitHub repositories only "
                "(noisy, some fake or malicious, and some are not exploits at all: check the repositories listed in "
                "findings.csv). 'None indexed' means none was found in these sources, not that none exists.")


def triage_label(group: str) -> str:
    from .triage import LABEL

    return LABEL.get(group, group)


TRIAGE_NOTE = ("A suggested reading order, not a risk rating. No group, 'Set aside' included, says a finding "
               "carries no risk; 'Set aside' is used only where the tool has evidence. The assessor's decisions go "
               "in the triage columns of "
               "findings.csv.")


def triage_section(a: dict) -> tuple[str, list] | None:
    from .triage import LABEL, MEANING, ORDER

    t = a.get("triage") or {}
    if not t.get("groups"):
        return None
    rows = [[LABEL[g], t["groups"][g]["total"], t["groups"][g]["with_fix"], MEANING[g]] for g in ORDER]
    blocks: list = [("table", ["Group", "Findings", "With fix", "Meaning"], rows), ("p", TRIAGE_NOTE)]
    if checks_mod.state_of(a.get("checks"), "exploits") == checks_mod.NOT_CHECKED:
        blocks.append(("p", checks_mod.exploits_note(a["checks"])))
    return ("Suggested triage", blocks)


def not_checked_section(a: dict) -> tuple[str, list] | None:
    """Report section (heading, blocks) listing up to 100 SBOM components that could not be looked up, or None if
    there are none."""
    nc = (a.get("sbom") or {}).get("not_checked") or []
    if not nc:
        return None
    rows = [[c["component"], c["system"], c["reason"]] for c in nc[:100]]
    return (f"SBOM components not checked ({len(nc)})", [
        ("table", ["Component", "System", "Why not checked"], rows),
        ("p", "These components are in the SBOM but could not be looked up, so the report says nothing about them: "
              "not that they are clean." + (f" The first 100 of {len(nc)} are shown; all are in assessment.json."
                                             if len(nc) > 100 else ""))])


def release_age_section(a: dict) -> tuple[str, list] | None:
    """Report section (heading, blocks) listing package versions published within the new-release window, or None
    if there are none."""
    ra = a.get("release_age") or {}
    if not ra.get("recent"):
        return None
    rows = [[r["package"], r["version"], r["published"][:10], r["age_days"]] for r in ra["recent"]]
    return (f"New releases (published in the last {ra['days']} days)", [
        ("table", ["Package", "Version", "Published", "Days old"], rows),
        ("p", "Not a finding: most new releases are fine. But compromised releases are usually live for hours or "
              "days before they are pulled and before any advisory exists, so a version this new has had little "
              "scrutiny. Wait, or check the release (its changes, who published it, whether it matches the source "
              "repository) before relying on it.")])


def _open_vsx_blocks(info: dict, current: list[dict]) -> list:
    blocks: list = []
    ov = info.get("open_vsx") or {}
    orows = [[e["id"], e["version"], "yes" if e["open_vsx"]["verified"] else "NO",
              e["open_vsx"]["published"] or "not given", e["open_vsx"]["published_by"] or "not given",
              "not given" if e["open_vsx"]["downloads"] is None else f"{e['open_vsx']['downloads']:,}",
              "pre-release" if e["open_vsx"]["pre_release"] else "release"]
             for e in current if e.get("open_vsx", {}).get("found")]
    if ov.get("status") == "checked":
        missing = [e["id"] for e in current if e.get("open_vsx") and not e["open_vsx"]["found"]]
        blocks.append(("p", "Open VSX, the registry VSCodium, Cursor and other VS Code builds install from: whether "
                            "the publisher's namespace is verified, and who published this version when. "
                       + (f"Not on Open VSX at this version: {', '.join(missing[:20])}. " if missing else "")
                       + (f"{ov['errors']} lookup(s) failed. " if ov.get("errors") else "")
                       + (f"{ov['skipped_limit']} not looked up (over the limit). "
                          if ov.get("skipped_limit") else "")
                       + (f"{ov['skipped_no_id']} without a publisher.name ID and a version were not looked up. "
                          if ov.get("skipped_no_id") else "")))
        if orows:
            blocks.append(("table", ["Extension", "Version", "Verified publisher", "Published", "Published by",
                                     "Downloads (all versions)", "Kind"], orows))
    return blocks


def _removal_verdict(e: dict, rl: dict) -> str:
    hit = e.get("removed")
    return (f"REMOVED as {hit['type']} ({hit['date']})" if hit and e["malicious"]
            else f"removed for {hit['type']} ({hit['date']})" if hit
            else "not on the list" if rl["status"] == "checked" else "not checked")


def _listed_extensions(info: dict, exts: list[dict], rl: dict) -> tuple[str, list]:
    """Extensions an SBOM lists (the osquery collector): removed ones first, then the rest, with the systems that
    have each."""
    order = sorted(exts, key=lambda e: (not e["malicious"], not e.get("removed"), e["id"].casefold(), e["version"]))
    rows = [[e["id"], e["version"], _removal_verdict(e, rl), str(len(e["systems"])),
             ", ".join(e["systems"][:10]) + (f" and {len(e['systems']) - 10} more" if len(e["systems"]) > 10 else "")]
            for e in order[:500]]
    blocks: list = [("p", f"{len(exts)} VS Code extension version{'s' if len(exts) != 1 else ''} listed in the SBOMs, "
                          "checked by ID and version: their files were not read, so there are no behaviour indicators "
                          "(assess a .vsix or an extensions folder for those)."
                     + (" The first 500 are shown; assessment.json has them all." if len(exts) > 500 else ""))]
    blocks.append(("table", ["Extension", "Version", "Marketplace removal list", "Systems", "Which"], rows))
    blocks += _open_vsx_blocks(info, exts)
    return f"VS Code extensions ({len(exts)})", blocks


_SIGNATURE_WORDS = {"verified": "verified (JetBrains Marketplace)", "failed": "DOES NOT MATCH",
                    "not_jetbrains": "not the Marketplace's", "unsigned": "none", "unpacked": "unpacked (installed)",
                    "not_checked": "not checked"}


def jetbrains_section(a: dict) -> tuple[str, list] | None:
    """JetBrains plugins: each plugin's identity, its findings, and what the Marketplace says of it."""
    info = a.get("jetbrains")
    if not info:
        return None
    plugins = info["plugins"]
    rows = []
    for p in plugins[:500]:
        m = p.get("marketplace") or {}
        f = p.get("findings") or {}
        rows.append([p["id"], p.get("version") or "not given", p.get("vendor") or "not given",
                     (("BLOCKED" if m.get("blocked") else "listed") + (", hidden" if m.get("hidden") else "")
                      if m.get("found") else "not on the Marketplace" if m else "not looked up"),
                     ("yes" if m.get("vendor_verified") else "no") if m.get("found") else "",
                     (m.get("published") or m.get("version_lookup") or "version not found")
                     if m.get("found") else "",
                     _SIGNATURE_WORDS.get((p.get("signature") or {}).get("status", ""), "not checked"),
                     str(f.get("total", 0)) + (f" ({f['critical']} critical, {f['high']} high)"
                                               if f.get("critical") or f.get("high") else "")])
    blocks: list = [("p", f"{len(plugins)} JetBrains plugin{'s' if len(plugins) != 1 else ''}. The libraries "
                          "their jars bundle were scanned; each plugin's identity comes from its plugin.xml. "
                          "Nothing in them was run.")]
    dl = info.get("download")
    if dl:
        blocks.append(("p", f"Downloaded from the JetBrains Marketplace ({dl['source']}) by --jetbrains-plugin; "
                            f"SHA-256 {dl['sha256']}. {dl['integrity'][0].upper()}{dl['integrity'][1:]}."))
    signed = [p for p in plugins if (p.get("signature") or {}).get("status") not in (None, "unpacked")]
    blocks.append(("p", "Signature: the JetBrains Marketplace signs each plugin file it serves; the check is the IDE's "
                        "(the file matches its signed digest, and the signer's certificate chain ends at JetBrains' "
                        "certificate). "
                   + ("Installed plugins the IDE unpacked have lost their signature, so it cannot be checked for them."
                      if len(signed) < len(plugins) else "")))
    for p in signed:
        sig = p["signature"]
        if sig["status"] != "verified":
            blocks.append(("p", f"{p['id']}: {sig['detail']}"
                           + (f" (signed by {'; '.join(sig['signers'])})" if sig.get("signers") else "") + "."))
    market = info.get("marketplace") or {}
    if market.get("status") != "checked":
        blocks.append(("p", "The JetBrains Marketplace was not asked (--offline)."))
    blocks.append(("table", ["Plugin", "Version", "Vendor (plugin.xml)", "Marketplace", "Vendor verified",
                             "Version published", "Signature", "Findings"], rows))
    if info.get("unmatched"):
        blocks.append(("p", f"{info['unmatched']} finding(s) could not be tied to one plugin."))
    return f"JetBrains plugins ({len(plugins)})", blocks


def _file_check_words(fc: dict | None) -> str:
    """An installed extension's file check (extverify), for its row."""
    if not fc:
        return ""
    if fc["status"] == "modified":
        return "CHANGED: " + ", ".join(f"{fc[k + '_total']} {k}" for k in ("changed", "missing", "added")
                                       if fc[k + "_total"])
    if fc["status"] == "verified":
        return (f"{fc['matched']} file{'s' if fc['matched'] != 1 else ''} match{'es' if fc['matched'] == 1 else ''}"
                + (f"; {fc['other_files']} system file(s) not in the list" if fc["other_files"] else ""))
    return f"{'NOT VALID' if fc['status'] == 'invalid' else 'not checked'}: {fc['detail']}"


def _file_check_blocks(exts: list) -> list:
    """Installed Chromium extensions against the list of files their store signed: what was and was not checked."""
    rows = []
    for e in exts:
        fc = e.get("file_check") or {}
        for key, words in (("changed", "changed"), ("missing", "missing"),
                           ("added", "added: code that is not in the store's list"),
                           ("not_covered", "not covered by this check")):
            if fc.get(key):
                shown, total = fc[key][:5] if key == "not_covered" else fc[key], fc[f"{key}_total"]
                rows.append([e["name"] or e["folder"], words, ", ".join(shown)
                             + (f" and {total - len(shown)} more" if total > len(shown) else "")])
    blocks: list = [("p", "Store file check: an installed extension's files against the list of hashes the store "
                          "signed (_metadata/verified_contents.json), as Chromium checks them, with the Chrome Web "
                          "Store's key or Brave's. A difference means the files were changed after they were "
                          "signed, or are damaged; it does not say by whom. The browser itself rewrites some "
                          "files, which neither Chromium nor this check can compare: manifest.json is not covered, so "
                          "an edited manifest is not detected, and nor are the _locales messages and the icon "
                          "and theme images. \"Not checked\" is not a pass: an unpacked extension, "
                          "or one from another store, has no list signed by a key oss-intake knows.")]
    if rows:
        blocks.append(("table", ["Extension", "Files", "Which"], rows[:1000]))
    return blocks


def browser_section(a: dict) -> tuple[str, list] | None:
    """Browser extensions: each one's identity, the known-bad list's verdict, the permissions and site access it
    asks for (graded), and the signals in its manifest, with where each was seen."""
    info = a.get("browser_extensions")
    if not info:
        return None
    exts = info["extensions"]
    kb = info.get("known_bad_list") or {}
    if info.get("family") == "safari":
        return _safari_section(info, exts, kb)
    if info.get("listed_only"):
        return _fleet_section(info, exts, kb)
    where = f" in {info['browser']}'s default profile" if info.get("browser") else ""
    ff = info.get("family") == "firefox"
    family = ("Firefox. Firefox still runs Manifest V2, so V2 is not flagged. Which are turned on comes from the "
              "profile's extensions.json" + ("" if info.get("state_read") else ", which was not there to read") if ff
              else "Chromium: Chrome, Edge, Brave")
    blocks: list = [("p", f"{len(exts)} browser extension{'s' if len(exts) != 1 else ''}{where} ({family}). These "
                          "checks are static: what each manifest asks for and how the extension is set up. "
                          "Nothing in them was run, and what they do once running is not assessed. "
                          "Permissions are graded high, medium or low by what they let an extension do; a high "
                          "grade is a reason to look, not a verdict."),
                    ("p", f"Known-bad list: {kb.get('entries', 0)} browser extension entr"
                          f"{'y' if kb.get('entries') == 1 else 'ies'} (list of {kb.get('updated') or 'unknown date'})"
                          ". The packages the extensions ship were scanned: those a package.json or lockfile "
                          "describes, and JavaScript libraries copied in as plain files (such as jquery.min.js) that "
                          "retire.js's patterns recognise by file name, banner comment or exact content. A library it "
                          "does not know, or one changed or bundled with other code, is not recognised, so no "
                          "findings does not mean the code it ships has none.")]
    rows = []
    filed = any(e.get("file_check") for e in exts)  # installed or unpacked Chromium extensions, not a .crx
    for e in exts[:500]:
        f = e.get("findings") or {}
        if e.get("unreadable"):
            rows.append([e["folder"], e["id"] or "", "", "", "not checked: manifest.json could not be read", "", "",
                         ""] + (["", ""] if ff else []) + ([_file_check_words(e.get("file_check"))] if filed else []))
            continue
        hit = e.get("known_bad")
        counts = {t: sum(1 for x in e["permissions"] if x["tier"] == t and not x["optional"]) for t in
                  ("high", "medium")}
        on = (e.get("firefox") or {}).get("turned_on")
        sig = (e.get("firefox") or {}).get("signature")
        sig_words = ("not checked (an unpacked folder)" if sig is None else
                     {"verified": f"verified: {sig['detail']}", "failed": f"FAILS: {sig['detail']}",
                      "unsigned": "not signed", "not_checked": "files match; signature not checked"}[sig["status"]])
        rows.append([e["name"] or e["folder"], e["id"] or "none (unpacked)", e["version"],
                     f"V{e['manifest_version']}",
                     f"LISTED: {hit['note']}" if hit else "not listed",
                     (f"{counts['high']} high, {counts['medium']} medium"
                      if counts["high"] or counts["medium"] else "none high or medium"),
                     e["update_source"],
                     str(f.get("total", 0)) + (f" ({f['critical']} critical, {f['high']} high)"
                                               if f.get("critical") or f.get("high") else "")]
                    + (["yes" if on is True else "no" if on is False else "not recorded", sig_words[:300]] if ff
                       else []) + ([_file_check_words(e.get("file_check"))[:300]] if filed else []))
    blocks.append(("table", ["Extension", "ID", "Version", "Manifest", "Known-bad list", "Permissions asked for",
                             "Updates from", "Findings"] + (["Turned on", "Mozilla signature"] if ff else [])
                   + (["Store file check"] if filed else []), rows))
    if filed:
        blocks += _file_check_blocks(exts)
    shipped = [e["name"] or e["folder"] for e in exts
               if e.get("node_modules") and (e.get("findings") or {}).get("total")]
    if shipped:
        blocks.append(("p", f"{', '.join(shipped[:10])}{' and others' if len(shipped) > 10 else ''} "
                            f"ship{'s' if len(shipped) == 1 else ''} a node_modules folder. Their findings may include "
                            "packages the browser never loads, such as build and command-line tools: check whether a "
                            "package's files are used by the extension before acting on its findings."))
    sig = info.get("signature")
    if sig:
        words = {"verified": "verified", "failed": "DOES NOT MATCH", "not_checked": "not checked"}[sig["status"]]
        blocks.append(("p", f"CRX signature: {words}. {sig['detail'][0].upper()}{sig['detail'][1:]}."
                            + (f" Signed by {len(sig['other_keys'])} other key(s) as well." if sig.get("other_keys")
                               else "")
                            + " The check is Chromium's: every signature verifies, one is by the key the extension's "
                              "ID comes from, and a file from the Chrome Web Store also carries the store's."))
    perms = [[e["name"] or e["folder"], p["name"] + (" (optional)" if p["optional"] else ""),
              "site access" if p["kind"] == "site" else "permission", p["tier"], p["why"]]
             for e in exts for p in e["permissions"] if p["tier"] in ("high", "medium", "not graded")]
    if perms:
        blocks.append(("p", "High and medium permissions, and any oss-intake does not grade. An optional permission "
                            "is asked for only when the extension needs it, and the user is asked first."))
        blocks.append(("table", ["Extension", "Permission", "Kind", "Grade", "What it allows"], perms[:1000]))
    blocks += _signal_blocks(exts) + _change_blocks(info.get("changes") or {}) + _unmatched_blocks(info)
    return f"Browser extensions ({len(exts)})", blocks


BROWSER_NAMES = {"chrome": "Chrome", "edge": "Edge", "brave": "Brave", "firefox": "Firefox", "safari": "Safari"}


def _machines(names: list) -> str:
    return f"{len(names)}: " + ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _fleet_section(info: dict, exts: list, kb: dict) -> tuple[str, list]:
    """Browser extensions an SBOM lists (osquery's browser tables): one row per browser, ID and version, with the
    machines that have it."""
    shown = [e for e in exts if not e.get("counted_only")]
    other = [e for e in exts if e.get("counted_only")]
    blocks: list = [("p", f"{len(shown)} browser extension version{'s' if len(shown) != 1 else ''} across the "
                          "machines, as osquery listed them. For Chrome, Edge and Brave, each manifest osquery read "
                          "is graded as a file's would be; osquery gives no manifest for Firefox and Safari "
                          "extensions, so those are checked by ID and version only. The extensions' files are not "
                          "seen: no code signals, no signatures, no findings of their own, and whether they were "
                          "changed after install is not checked. Chrome can leave an updated extension's old version "
                          "on disk until it cleans up: osquery lists it too, and it is shown as a leftover copy, "
                          "not installed, but still checked against the known-bad list."),
                    ("p", f"Known-bad list: {kb.get('entries', 0)} browser extension entr"
                          f"{'y' if kb.get('entries') == 1 else 'ies'} (list of {kb.get('updated') or 'unknown date'})"
                          ", checked for every extension, whatever its kind.")]
    rows = []
    for e in shown[:500]:
        hit = e.get("known_bad")
        counts = {t: sum(1 for x in e["permissions"] if x["tier"] == t and not x["optional"]) for t in
                  ("high", "medium")}
        graded = ({"graded": (f"{counts['high']} high, {counts['medium']} medium"
                             if counts["high"] or counts["medium"] else "none high or medium"),
                  "unreadable": "not graded: the manifest could not be read",
                  "not given": "not graded: no manifest from osquery"}[e["manifest"]])
        on, off, left = e.get("on") or [], e.get("off") or [], e.get("leftover") or []
        parts = [f"on {len(on)}"] if on else []
        parts += [f"off {len(off)}"] if off else []
        parts += [f"leftover copy on {len(left)} (not installed)"] if left else []
        turned = ", ".join(parts) or "not recorded"
        if e.get("manifests_seen", 1) > 1 and e["manifest"] == "graded":
            graded += f" (from one of {e['manifests_seen']} manifests the machines reported)"
        browser = BROWSER_NAMES.get(e["browser"], e["browser"]) + (f" ({e['channel']})" if e.get("channel") else "")
        rows.append([e["name"] or e["id"], browser, e["id"], e["version"],
                     _machines(e["systems"]), turned, f"LISTED: {hit['note']}" if hit else "not listed", graded,
                     e.get("update_source", "")])
    if rows:
        blocks.append(("table", ["Extension", "Browser", "ID", "Version", "Machines", "Turned on", "Known-bad list",
                                 "Permissions asked for", "Updates from"], rows))
    if other:
        kinds: dict[str, int] = {}
        for e in other:
            k = "built into Firefox" if e.get("built_in") else e.get("addon_type") or "other"
            kinds[k] = kinds.get(k, 0) + 1
        blocks.append(("p", "Firefox add-ons that are not extensions, counted and not listed (none is on the "
                            "known-bad list; themes, dictionaries and language packs hold no code that runs): "
                            + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) + "."))
    perms = [[e["name"] or e["id"], p["name"] + (" (optional)" if p["optional"] else ""),
              "site access" if p["kind"] == "site" else "permission", p["tier"], p["why"]]
             for e in shown for p in e["permissions"] if p["tier"] in ("high", "medium", "not graded")]
    if perms:
        blocks.append(("p", "High and medium permissions, and any oss-intake does not grade. An optional permission "
                            "is asked for only when the extension needs it, and the user is asked first."))
        blocks.append(("table", ["Extension", "Permission", "Kind", "Grade", "What it allows"], perms[:1000]))
    sigs = [[e["name"] or e["id"], s["title"], s["tier"], s["detail"] or ""] for e in shown for s in e["signals"]]
    if sigs:
        blocks.append(("p", "Signals in the manifests, as osquery read them."))
        blocks.append(("table", ["Extension", "Signal", "Grade", "Detail"], sigs[:1000]))
    macs = info.get("macs_without") or []
    if macs:
        blocks.append(("p", f"{len(macs)} Mac{'s list' if len(macs) != 1 else ' lists'} no browser extensions "
                            f"({_machines(macs)}). osquery returns none, not an error, when osqueryd may not read "
                            "the browser profiles: on macOS it needs Full Disk Access. These are not known to have "
                            "none."))
    return f"Browser extensions ({len(shown)})", blocks


def _seen(s: dict) -> str:
    if "seen" not in s:
        return s["file"] + (f":{s['line']}" if s["line"] else "") + (f" ({s['detail']})" if s["detail"] else "")
    places = "; ".join(f"{x['file']}{':' + str(x['line']) if x['line'] else ''} ({x['detail']})"
                       for x in s["seen"][:3])
    more = len(s["seen"]) - 3
    return places + (f"; and {more}{' or more' if s.get('capped') else ''} more" if more > 0 else "")


def _safari_section(info: dict, exts: list, kb: dict) -> tuple[str, list]:
    """Safari extensions: kind, signature (who signed the app, and Gatekeeper's verdict), site access, and the
    same permission, signal and host tables as for Chromium."""
    blocks: list = [("p", f"{len(exts)} Safari extension{'s' if len(exts) != 1 else ''}. A Safari extension is part of "
                          "a Mac app: a web extension (the same manifest as Chrome's), an app extension (its site "
                          "access and injected scripts in its Info.plist), or a content blocker (rules Safari applies; "
                          "it cannot run code or read pages). These checks are static, of the files. Every Safari "
                          "extension also ships native code, its own and its app's, which was not assessed. Which "
                          "extensions are turned on in Safari was not read (macOS protects that file)."),
                    ("p", f"Known-bad list: {kb.get('entries', 0)} Safari extension entr"
                          f"{'y' if kb.get('entries') == 1 else 'ies'} (list of {kb.get('updated') or 'unknown date'})"
                          ".")]
    rows = []
    for e in exts[:500]:
        f = e.get("findings") or {}
        s = e["safari"]
        hit = e.get("known_bad")
        if e.get("unreadable"):
            access = "not checked: manifest.json could not be read"
        elif s["kind"] == "content-blocker":
            r = s["rules"] or {}
            access = f"none ({r.get('rules', 0):,} rules: {', '.join(r.get('actions') or []) or 'none'})"
        else:
            counts = {t: sum(1 for x in e["permissions"] if x["tier"] == t and not x["optional"]) for t in
                      ("high", "medium")}
            access = (f"{counts['high']} high, {counts['medium']} medium" if counts["high"] or counts["medium"]
                      else "none high or medium")
            if s["kind"] == "app":
                access += f" (site access: {s['site_access']})"
        rows.append([e["name"] or e["folder"], e["id"] or "none", e["version"], s["kind_label"],
                     f"LISTED: {hit['note']}" if hit else "not listed", access, e["update_source"],
                     str(f.get("total", 0)) + (f" ({f['critical']} critical, {f['high']} high)"
                                               if f.get("critical") or f.get("high") else "")])
    blocks.append(("table", ["Extension", "ID", "Version", "Kind", "Known-bad list", "Permissions asked for",
                             "Signed as", "Findings"], rows))
    sigs, seen_apps = [], set()
    for e in exts:
        s = e["safari"]
        holder = s["app"] or e["folder"]
        if holder in seen_apps:
            continue
        seen_apps.add(holder)
        sig = s["signature"]
        words = {"verified": "verified", "failed": "DOES NOT VERIFY", "unsigned": "UNSIGNED", "adhoc": "ad hoc",
                 "not_checked": "not checked"}[sig["status"]]
        sigs.append([holder, words, sig["signed_by"] or "", sig["team"] or "", (
            f"{sig['gatekeeper']}" + (f" ({sig['source']})" if sig["source"] else "")) if sig["gatekeeper"] else
            ("not assessed (an .appex on its own)" if sig["status"] != "not_checked" else ""), sig["detail"]])
    blocks.append(("p", "Code signatures, checked with Apple's codesign and spctl (macOS only): whether each app is "
                        "unchanged since it was signed, who signed it, and what Gatekeeper decides."))
    blocks.append(("table", ["App", "Signature", "Signed by", "Team", "Gatekeeper", "Detail"], sigs[:500]))
    perms = [[e["name"] or e["folder"], p["name"], "site access" if p["kind"] == "site" else "permission", p["tier"],
              p["why"]] for e in exts for p in e["permissions"] if p["tier"] in ("high", "medium", "not graded")]
    if perms:
        blocks.append(("table", ["Extension", "Permission", "Kind", "Grade", "What it allows"], perms[:1000]))
    blocks += _signal_blocks(exts) + _change_blocks(info.get("changes") or {}) + _unmatched_blocks(info)
    return f"Browser extensions ({len(exts)})", blocks


def _library_blocks(exts: list) -> list:
    """JavaScript libraries copied in as plain files (jslibs), and the minified files they were not looked for in."""
    blocks: list = []
    libs = [[e["name"] or e["folder"], f"{x['library']} {x['version']}", x["file"], x["how"]]
            for e in exts for x in (e.get("code_facts") or {}).get("js_libraries", [])]
    if libs:
        blocks.append(("p", "JavaScript libraries copied in as plain files, recognised with retire.js's patterns. "
                            "Their findings are in the findings table, under the file."))
        blocks.append(("table", ["Extension", "Library", "File", "Recognised by"], libs[:1000]))
    flagged = []
    for e in exts:
        facts = e.get("code_facts") or {}
        stopped = {x["file"]: x for x in facts.get("js_not_checked", [])}
        for f in facts.get("js_unidentified", []):
            x = stopped.get(f)
            flagged.append([e["name"] or e["folder"], f,
                            f"--deep-js: {x['why']}" + (f" ({x['detail']})" if x["detail"] else "") if x else
                            "read with --deep-js: no known library found" if facts.get("js_deep_read") else
                            "not looked for: run again with --deep-js"])
    if flagged:
        blocks.append(("p", "Minified script files that start with no banner comment and match no known library "
                            "(a banner removed when the file was minified, or several libraries bundled together): "
                            "libraries copied into them are seen only with --deep-js."))
        blocks.append(("table", ["Extension", "File", "Status"], flagged[:1000]))
    return blocks


def _signal_blocks(exts: list) -> list:
    blocks: list = []
    sigs = [[e["name"] or e["folder"], s["title"], s["tier"], _seen(s)] for e in exts for s in e["signals"]]
    if sigs:
        blocks.append(("p", "Signals in the manifest and in the code. The code signals are heuristics, patterns in "
                            "text: a reason to read the code, not a verdict, and a determined author can avoid "
                            "them."))
        blocks.append(("table", ["Extension", "Signal", "Grade", "Seen in (first 3)"], sigs[:1000]))
    facts = [e for e in exts if (e.get("code_facts") or {}).get("minified_total")
             or (e.get("code_facts") or {}).get("not_read_total")]
    if facts:
        blocks.append(("table", ["Extension", "Files read", "Minified files (a line over 5,000 characters)",
                                 "Not read"],
                       [[e["name"] or e["folder"], str(e["code_facts"]["files_read"]),
                         str(e["code_facts"]["minified_total"]) + (
                             f": {', '.join(e['code_facts']['minified_files'][:5])}"
                             if e["code_facts"]["minified_files"] else ""),
                         str(e["code_facts"]["not_read_total"])] for e in facts[:500]]))
    blocks += _library_blocks(exts)
    hosts = [[e["name"] or e["folder"], f, ", ".join(h[:15]) + (f" and {len(h) - 15} more" if len(h) > 15 else "")]
             for e in exts for f, h in sorted((e.get("hosts_by_file") or {}).items())]
    if hosts:
        blocks.append(("p", "Web hosts named in each file (standards namespaces such as www.w3.org left out). Naming "
                            "a host is not the same as contacting it."))
        blocks.append(("table", ["Extension", "File", "Hosts"], hosts[:1000]))
    return blocks


def _change_blocks(ch: dict) -> list:
    """What an update changed (--compare-with)."""
    blocks: list = []
    if ch:
        def listed(xs: list, n: int = 10) -> str:
            return (", ".join(str(x) for x in xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")) or "none"

        crows = [
            ["Permissions added", listed([p["name"] + (" (optional)" if p["optional"] else "")
                                          for p in ch["permissions_added"]])],
            ["Permissions removed", listed([p["name"] + (" (optional)" if p["optional"] else "")
                                            for p in ch["permissions_removed"]])],
            ["Content scripts on new sites", listed(ch["content_sites_added"])],
            ["New code signals", listed([f"{x['title']} ({x['where']})" for x in ch["signals_added"]], 5)],
            ["Code signals seen more often", listed([f"{x['title']}: {x['from']} to {x['to']}"
                                                     for x in ch["signals_grew"]], 5)],
            ["New web hosts", "not compared (too many in a version)" if ch["hosts_not_compared"]
             else listed(ch["hosts_added"], 15)],
        ] + [[k.replace("_", " ").capitalize(), f"CHANGED from {v['from'] or 'none'} to {v['to'] or 'none'}"]
             for k, v in ch["changed"].items()]
        blocks.append(("p", f"What the update from {ch['from_version']} to {ch['to_version']} changed (--compare-with)."
                            + (" It asks for more than the older version (permission drift)." if ch["drift"]
                               else "")))
        blocks.append(("table", ["Change", "Detail"], crows))
    return blocks


def _unmatched_blocks(info: dict) -> list:
    if info.get("unmatched"):
        return [("p", f"{info['unmatched']} finding(s) could not be tied to one extension; findings.csv has them "
                      "all.")]
    return []


def extensions_section(a: dict) -> tuple[str, list] | None:
    """VS Code extensions: the removal list's verdict, the behaviour indicators with where each was seen, whether
    the dependencies could be seen, and the repository each claims. None for any other input."""
    info = a.get("extensions")
    if not info:
        return None
    exts, rl = info["extensions"], info["removed_list"]
    current = [e for e in exts if e.get("in_use", True)]
    if info.get("listed_only"):
        return _listed_extensions(info, exts, rl)
    rows = []
    for e in exts:
        hit = e.get("removed")
        removed = (f"REMOVED as {hit['type']} ({hit['date']})" if hit and e["malicious"]
                   else f"removed for {hit['type']} ({hit['date']})" if hit
                   else "not on the list" if rl["status"] == "checked" else "not checked")
        n = e.get("findings")
        found = ("" if n is None else "none" if not n["total"] else
                 f"{n['total']}" + "".join(f", {n[k]} {k}" for k in ("malicious", "critical", "high") if n[k])
                 + (f" ({e['findings_listed']} listed in an SBOM or lockfile it ships)"
                    if e.get("findings_listed") else ""))
        if e.get("packages_seen"):
            found += f"; it ships {e['packages_seen']} npm package{'s' if e['packages_seen'] != 1 else ''}"
        if e["bundled"]:
            # The bundle hides the dependencies of the extension's own JavaScript; findings above come from
            # packages or SBOMs it ships besides that bundle.
            found = (found + "; " if found and found != "none" else "") + \
                "its own JavaScript is bundled: those dependencies are not visible"
        version = e["version"] if e.get("in_use", True) else f"{e['version']} (old version, not in use)"
        rows.append([e["id"], version, removed, ", ".join(i["id"] for i in e["indicators"]) or "none",
                     found or "visible to the scanners", e["repository"] or "none given"])
    seen = []
    for e in current:
        for i in e["indicators"]:
            where = "; ".join(f"{s['file']}{':' + str(s['line']) if s['line'] else ''}"
                              + (f" ({s['detail']})" if s["detail"] else "") for s in i["seen"][:3])
            more = len(i["seen"]) - 3
            seen.append([e["id"], i["title"], where + (f"; and {more} more" if more > 0 else "")])
    blocks: list = [("table", ["Extension", "Version", "Marketplace removal list", "Indicators",
                               "Findings in the packages it ships", "Repository (as the publisher states it)"], rows)]
    old = len(exts) - len(current)
    if old or info.get("unmatched") or info.get("listings_not_read"):
        blocks.append(("p", " ".join(x for x in (
            f"{old} old version{'s' if old != 1 else ''} VS Code has replaced but not yet deleted (listed in its "
            f".obsolete file) {'are' if old != 1 else 'is'} checked against the removal list but left out of the "
            "tables below." if old else "",
            f"{info['unmatched']} finding{'s' if info['unmatched'] != 1 else ''} could not be matched to an "
            "extension; findings.csv has them all." if info.get("unmatched") else "",
            f"{info['listings_not_read']} SBOM or lockfile(s) shipped in the extensions were over the reading limit, "
            "so findings they list may be unmatched." if info.get("listings_not_read") else "") if x)))
    if seen:
        blocks.append(("table", ["Extension", "Indicator", "Seen in (first 3)"], seen))
    libs = [[e["id"], f"{x['library']} {x['version']}", x["file"], x["how"]]
            for e in current for x in e.get("js_libraries", [])]
    if libs:
        blocks.append(("p", "JavaScript libraries copied into the extensions' own files, recognised with retire.js's "
                            "patterns (file name, banner comment or exact content; a bundled library is not seen). "
                            "Their findings are counted with the extension's."))
        blocks.append(("table", ["Extension", "Library", "File", "Recognised by"], libs[:1000]))
    ch = info.get("changes")
    if ch:
        def listed(xs: list, n: int = 10, total: int | None = None) -> str:
            total = len(xs) if total is None else total
            return (", ".join(str(x) for x in xs[:n]) + (f" and {total - n} more" if total > n else "")) or "none"

        crows = [
            ["New indicators", "; ".join(
                i["title"] + " (" + ", ".join(f"{s['file']}{':' + str(s['line']) if s['line'] else ''}"
                                             for s in i["seen"]) + ")" for i in ch["indicators_added"]) or "none"],
            ["Indicators seen more often", listed([f"{i['title']}: {i['from']} to {i['to']}"
                                                   + (" or more" if i.get("capped") else "")
                                                   for i in ch["indicators_grew"]])
             + ("; not compared, too many in each: " + ", ".join(ch["indicators_not_compared"])
                if ch.get("indicators_not_compared") else "")],
            ["New native files", listed(ch["native_added"], total=ch.get("native_added_total"))],
            ["New web addresses", "not compared (too many in a version, or files of the new version not read)"
             if ch["hosts_not_compared"] else listed(ch["hosts_added"], 15, total=ch.get("hosts_added_total"))],
            ["New npm packages", listed(ch["packages_added"])],
            ["Packages at a new version", listed(ch["packages_changed"])],
            ["Publisher", "CHANGED" if ch["publisher_changed"] else "same"],
            ["Repository", f"CHANGED from {ch['repository_from'] or 'none'} to {ch['repository_to'] or 'none'}"
             if ch["repository_changed"] else "same"],
            ["Indicators gone", listed(ch["indicators_dropped"])],
        ]
        if ch["bundled_to"] != ch["bundled_from"]:
            crows.append(["Bundled", "now bundled" if ch["bundled_to"] else "no longer bundled"])
        blocks.append(("p", f"What the update from {ch['from_version']} to {ch['to_version']} changed "
                            "(--compare-with): most extension compromises arrive as an update to a trusted one."))
        blocks.append(("table", ["Change", "Detail"], crows))
    sig = info.get("signature")
    if sig:
        blocks.append(("p", "Open VSX signature: " + {
            "verified": "verified.", "failed": "DOES NOT MATCH.", "unsigned": "none published for this version.",
            "other_build": "does not apply.", "not_on_open_vsx": "not on Open VSX.",
            "not_checked": "not checked."}.get(sig["status"], sig["status"]) + f" {sig['detail']}."))
    dl = info.get("download")
    if dl:
        plat = dl.get("target_platform")
        blocks.append(("p", f"Downloaded from Open VSX ({dl['source']}) by --extension"
                       + (f", the {plat} build" if plat and plat != "universal" else "")
                       + f"; its SHA-256 {dl['sha256']} matches the one Open VSX publishes for it."))
    blocks += _open_vsx_blocks(info, current)
    hosts = [[e["id"], ", ".join(e["hosts"][:15]) + (f" and {e['hosts_total'] - 15} more" if e["hosts_total"] > 15
                                                       else "")] for e in current if e["hosts"]]
    if hosts:
        blocks.append(("table", ["Extension", "Web addresses in its code"], hosts))
    unread = [f"{e['id']}: {e['not_read_total']} file(s)" for e in exts if e["not_read_total"]]
    blocks.append(("p", "An extension runs with your rights: VS Code has no permission model. The indicators are "
                        "what its own files show it can do (its dependencies are checked by the scanners instead), "
                        "so read each one against what the extension is for: a terminal tool starts programs, a "
                        "theme should not. The removal list is Microsoft's (" + rl["source"] + "); VS Code itself "
                        "disables extensions found to be malicious, but Cursor, VSCodium and a .vsix installed by "
                        "hand do not get that. The repository is what the publisher wrote in package.json, not proof: "
                        "to check that project's health, add --repo owner/name if you trust the link."
                        + (" Files too large to read, or over the reading limit: " + "; ".join(unread) + "."
                           if unread else "")))
    return (f"VS Code extensions ({len(exts)})", blocks)


def decisions_section(a: dict) -> tuple[str, list] | None:
    """Assessor decisions carried in with --decisions: what was applied, what needs another look."""
    d = a.get("decisions")
    if not d:
        return None
    by = d["by_status"]
    rows = [["Decisions read", d["decisions"]], ["Applied to findings in this run", d["applied"]],
            ["Not affected (set aside)", by["not_affected"]], ["Fixed (set aside)", by["fixed"]],
            ["Affected (kept in its group)", by["affected"]], ["Under investigation", by["under_investigation"]],
            ["Made for a different installed version (review)", d["stale"]],
            ["Ignored: would set aside a malicious package", d["ignored_malicious"]],
            ["Resolved: vulnerability no longer found", len(d["resolved"])]]
    blocks: list = [("table", ["Decisions", "Count"], rows)]
    if d["resolved"]:
        names = [f"{', '.join(r['ids'][:2])} in {r['package']}" for r in d["resolved"][:10]]
        blocks.append(("p", "No longer found, so these decisions are no longer needed: " + "; ".join(names)
                            + (" ..." if len(d["resolved"]) > 10 else "") + "."))
    blocks.append(("p", "Decisions come from --decisions (an earlier findings.csv with the triage columns filled in, "
                        "or OpenVEX). This run's findings.csv carries them forward, and openvex.json exports them. "
                        "New findings have empty triage columns."))
    return ("Assessor decisions", blocks)


def exploit_text(f: Finding) -> str:
    if not f.exploit_level and f.triage_group == "aside":
        return "set aside"
    return EXPLOIT_LABEL.get(f.exploit_level, f.exploit_level)


def packages_title(purls: list[str]) -> str:
    """'chalk 5.6.1, django 2.2.0 and 3 more' for a --package run."""
    from .inventory_report import split_purl

    names = [" ".join(split_purl(p)[1:]) for p in purls]
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def report_title(a: dict) -> str:
    """Report title: the package list or the input path's name, with the repository in brackets where given; else
    the image, the repository, or "assessment"."""
    inp = a["inputs"]
    if inp.get("packages"):
        return packages_title(inp["packages"]) + (f" ({inp['repo']})" if inp.get("repo") else "")
    if inp.get("path"):
        return Path(inp["path"]).name + (f" ({inp['repo']})" if inp.get("repo") else "")
    return inp.get("image") or inp.get("repo") or "assessment"


def lag_note(lag: dict) -> str:
    return (f"A fix counts as existing before the release only if the fixed dependency version was published at "
            f"least {lag['grace_days']} days before the project's release date. 'Unshipped' counts fixes public "
            f"for {lag['unshipped_days']} days or more while the scanned release is still the latest. Fix dates "
            "come from deps.dev and Packagist for language packages (GitHub release dates for Go modules deps.dev "
            "lacks), from Debian advisories (DSA, DLA) and point releases, Ubuntu Security Notices and "
            "Launchpad publishing history, Red Hat "
            "advisories (RHSA), Alpine aports commits, Amazon Linux advisories (ALAS, for AL2023 and AL2 core), "
            "and the Go release history for the Go standard library. A fix with no dated source is counted as "
            "unknown; see the fix date coverage table.")

def _v(x: object, suffix: str = "") -> str:
    return "n/a" if x is None or x == "" else f"{x}{suffix}"


def summary_sections(a: dict, findings: list[Finding], top: int) -> list[tuple[str, list]]:
    """Return [(heading, blocks)] where a block is ('p', text) or ('table', headers, rows)."""
    lag, health, sc = a["lag"], a["health"], a["scorecard"]
    inp = a["inputs"]
    secs: list[tuple[str, list]] = []

    target_row = (["Artifact", f"{inp['path']} ({inp.get('format') or inp.get('path_kind')})"] if inp.get("path")
                  else ["Image", _v(inp.get("image"))])
    scope_rows = [target_row, ["Repository", _v(inp.get("repo"))],
                  ["Release used for lag", release_used(lag, health)],
                  ["Assessment date", a["as_of"][:10]]]
    if a.get("registry_check"):
        from .registry_check import summary as reg_summary

        scope_rows.insert(1, ["Registry checksum", reg_summary(a["registry_check"])])
    for name, s in a["scanners"].items():
        if s.get("enabled"):
            detail = s.get("version") or s.get("detail") or ""
            if s.get("db_updated"):
                detail += f", DB {str(s['db_updated'])[:10]}"
            if "hash_verified" in s:
                detail += (", hash verified" if s["hash_verified"]
                           else ", hash NOT verified (matches an unsigned checksums file)" if s.get("hash_unsigned")
                           else ", hash NOT verified")
            scope_rows.append([f"Source: {name}", detail])
    secs.append(("Scope", [("table", ["Item", "Value"], scope_rows), ("p", CAVEAT)]))
    ext = extensions_section(a)
    if ext:
        secs.append(ext)
    jb = jetbrains_section(a)
    if jb:
        secs.append(jb)
    be = browser_section(a)
    if be:
        secs.append(be)
    inv = a.get("inventory")
    if inv:
        from .inventory_report import label_text

        flagged = [r for r in inv["rows"] if r["findings"]]
        from .upgrade import describe

        def target(v, left, major):
            return " · ".join(x for x in (v, describe(left), "major" if major else "") if x)

        rows = [[r["group"], r["package"], r["version"], r["ecosystem"], r["findings"], r["critical"],
                 "MALICIOUS" if r["malicious"] else (f"{r['kev']} KEV" if r["kev"] else ""),
                 "remove: malicious release" if r["malicious"]
                 else target(r["upgrade_to"], r.get("upgrade_left"), r.get("upgrade_major"))
                 if r["upgrade_to"] else ("no fix listed" if r["no_fix"] else ""),
                 "" if r.get("latest") == r["version"]
                 else target(r.get("latest", ""), r.get("latest_left"), r.get("latest_major")),
                 label_text(r["labels"])]
                for r in flagged[:top]]
        secs.append(("Packages", [
            ("p", f"{inv['packages']} packages checked: {len(flagged)} with known vulnerabilities or malware, "
                  f"{inv['packages'] - len(flagged)} with none known, {inv['malicious']} malicious."),
            ("table", ["Group", "Package", "Version", "Ecosystem", "Findings", "Critical", "Evidence",
                       "Upgrade to at least", "Latest release", "Labels"], rows),
            ("p", "Every package, including those with none known, is in packages.csv. 'Upgrade to at least' is "
                  "the lowest version that fixes every listed vulnerability with a fix; fewer known "
                  "vulnerabilities is not proof that a version is safe.")]))
    up = a.get("upgrades")
    if up:
        from .upgrade import describe as _describe_left

        def _to(v, left, major):
            return " · ".join(x for x in (v, _describe_left(left), "major" if major else "") if x)

        rows = [[r["group"], r["package"], r["version"], r["ecosystem"], r["findings"], r["critical"],
                 "MALICIOUS" if r["malicious"] else (f"{r['kev']} KEV" if r["kev"] else ""),
                 "remove: malicious release" if r["malicious"]
                 else _to(r["upgrade_to"], r.get("upgrade_left"), r.get("upgrade_major"))
                 if r["upgrade_to"] else ("no fix listed" if r["no_fix"] else ""),
                 "" if r.get("latest") == r["version"]
                 else _to(r.get("latest", ""), r.get("latest_left"), r.get("latest_major"))]
                for r in up["rows"][:top]]
        secs.append(("Upgrade options", [
            ("table", ["Group", "Package", "Version", "Ecosystem", "Findings", "Critical", "Evidence",
                       "Upgrade to at least", "Latest release"], rows),
            ("p", "'Upgrade to at least' is the lowest version that fixes every listed vulnerability with a fix, "
                  "followed by what is still known at it (not checked for an image's OS packages); fewer known "
                  "vulnerabilities is not proof that a version is safe. Every package is in assessment.json.")]))

    sev_rows = []
    for s in SEVERITIES:
        sev_rows.append([s, lag["by_severity"].get(s, 0), lag["with_fix_by_severity"].get(s, 0),
                         lag["fix_available_at_release_by_severity"].get(s, 0)])
    sev_rows.append(["Total", lag["total"], lag["with_fix"], lag["fix_available_at_release"]])
    secs.append(("Findings", [("table", ["Severity", "Findings", "Fix exists upstream",
                                         "Fix existed before release"], sev_rows)]))
    tri = triage_section(a)
    if tri:
        secs.append(tri)
    new = release_age_section(a)
    if new:
        secs.append(new)
    unchecked = not_checked_section(a)
    if unchecked:
        secs.append(unchecked)
    dec = decisions_section(a)
    if dec:
        secs.append(dec)

    lag_rows = [
        ["Findings with an upstream fix", lag["with_fix"]],
        ["Fix publication date found", f"{lag['fix_date_known']} (unknown: {lag['fix_date_unknown']})"],
        [f"Fix existed at least {lag['grace_days']} days before the release (not shipped)",
         lag["fix_available_at_release"]],
        [f"Fix published within {lag['grace_days']} days before the release (not counted)", lag["fix_within_grace"]],
        [f"Fix public {lag['unshipped_days']}+ days with no newer release (unshipped)",
         ("n/a (scanned release is not the latest)" if lag.get("scanned_is_latest") is False
          else _v(lag["unshipped"])) + ("" if lag["unshipped"] is None else
                                 f" (critical {lag['unshipped_by_severity']['CRITICAL']}, "
                                 f"high {lag['unshipped_by_severity']['HIGH']})")],
        ["Likely already fixed (build label mismatch)", lag["likely_fixed_label_match"]],
        ["Kernel CVEs on kernel header packages (excluded: containers use the host kernel)",
         lag.get("excluded_kernel_headers", 0)],
        ["Fix published after the release", lag["fix_after_release"]],
        *([[f"OS packages: fix existed at least {lag['grace_days']} days before the image was rebuilt on "
            f"{lag['os_at_build']['build_date'][:10]}", lag["os_at_build"]["fix_available_at_build"]]]
          if lag.get("os_at_build") else []),
        ["CVE published before the release (secondary)", lag["cve_published_before_release"]],
        ["Median days a fix has been available", _v(lag["median_days_fix_available"])],
        ["Longest days a fix has been available", _v(lag["max_days_fix_available"])],
    ]
    o = lag.get("oldest_available_fix")
    if o:
        lag_rows.append(["Oldest available fix", f"{o['id']} in {o['package']}: {o['fix_version']} "
                                                 f"published {o['fix_published']} ({o['days']} days)"])
    chk = a.get("checks") or {}
    n_mal = len(lag.get("malicious_packages") or [])
    lag_rows.append(["Known malicious packages (OpenSSF, or CWE-506 advisories)",
                     n_mal if n_mal or chk.get("malicious", {}).get("state", checks_mod.CHECKED) == checks_mod.CHECKED
                     else f"{n_mal}, {checks_mod.describe(chk, 'malicious')}"])
    lag_rows.append(["Known exploited (CISA KEV) with fix",
                     lag["kev_with_fix"] if checks_mod.is_checked(chk, "kev") else checks_mod.describe(chk, "kev")])
    if checks_mod.state_of(chk, "exploits") != checks_mod.CHECKED:
        lag_rows.append(["Exploit indexes (Metasploit, Nuclei, Exploit-DB)", checks_mod.describe(chk, "exploits")])
    if lag.get("exploits_checked"):
        by = lag["exploit_with_fix_by_level"]
        lag_rows.append(["Findings with a fix and a ready-to-use exploit (Metasploit or Nuclei)", by["weaponised"]])
        lag_rows.append(["Findings with a fix and a published exploit (Exploit-DB)", by["public"]])
        lag_rows.append(["Findings with a fix and only GitHub proofs of concept", by["poc"]])
    if lag.get("epss_scored"):
        lag_rows.append(["Highest EPSS among findings with a fix (30-day exploitation probability)",
                         f"{lag['max_epss_with_fix']:.3f}" if lag.get("max_epss_with_fix") is not None else "n/a"])
    elif not checks_mod.is_checked(chk, "epss"):
        lag_rows.append(["EPSS (30-day exploitation probability)", checks_mod.describe(chk, "epss")])
    cov = a.get("coverage") or []
    if cov:
        cov_rows = [[c["ecosystem"], c["with_fix"], c["dated"], f"{c['percent']}%",
                     ", ".join(f"{k} {v}" for k, v in c["sources"].items()) or "none", c["gap"]] for c in cov]
        secs.append(("Fix date coverage", [
            ("table", ["Ecosystem", "Findings with fix", "Dated", "Coverage", "Date sources", "Why not dated"],
             cov_rows),
            ("p", "Release-lag numbers only count dated findings. Where coverage is low, the lag metrics and "
                  "the likelihood suggestion understate what the scanners found for that ecosystem.")]))
    secs.append(("Release lag", [("table", ["Metric", "Value"], lag_rows), ("p", lag_note(lag))]))

    if not inp.get("repo"):
        secs.append(("Project health", [("p", "No repository given. Pass --repo owner/name for release cadence, "
                                              "archive status, OpenSSF Scorecard and release lag.")]))
    h_rows = [["Latest release", _v((health.get("latest_release") or {}).get("tag"))
               + (f" ({health['latest_release']['date'][:10]})" if health.get("latest_release") else "")],
              ["Days since latest release", _v(health.get("days_since_latest_release"))],
              ["Stable releases in last 365 days", _v(health.get("releases_last_365d"))],
              ["Median days between releases", _v(health.get("median_days_between_releases"))],
              ["Scanned release is latest", _v({True: "yes", False: "no"}.get(health.get("scanned_is_latest")))],
              ["Archived", _v({True: "yes", False: "no"}.get(health.get("archived")))],
              ["Days since last push", _v(health.get("days_since_push"))]]
    if sc.get("status") == "ok":
        old = (f", {sc['stale_days']} days old: not current" if sc.get("stale_days")
               else ", no date: not current" if sc.get("date_unknown") else "")
        h_rows.append(["OpenSSF Scorecard", f"{sc.get('score')} / 10 ({sc.get('date')}{old})"])
        if sc.get("low_checks"):
            h_rows.append(["Scorecard checks scoring 0 to 3", ", ".join(sc["low_checks"])])
    else:
        h_rows.append(["OpenSSF Scorecard", sc.get("note") or sc.get("status", "n/a")])
    if inp.get("repo"):
        secs.append(("Project health", [("table", ["Signal", "Value"], h_rows)]))

    wf = health.get("workflows") or {}
    if wf.get("status") in ("ok", "partial"):
        checked = files_audited(wf)
        w_rows = [["Workflow files checked", checked],
                  ["Action references", wf["uses_total"]],
                  ["Pinned to a full commit SHA", _v(wf["pinned_percent"], "%")],
                  ["Known-bad action versions", len(wf["known_bad"]) or "none"],
                  ["Files without a top-level permissions block",
                   ", ".join(wf["no_top_level_permissions"]) or "none"],
                  ["Files granting write-all", ", ".join(wf["write_all"]) or "none"],
                  ["Files using pull_request_target", ", ".join(wf["pull_request_target"]) or "none"],
                  ["pull_request_target that also checks out PR code",
                   ", ".join(wf.get("pull_request_target_pr_code", [])) or "none"]]
        blocks: list[tuple] = [("table", ["Check", "Result"], w_rows)]
        for kb in wf["known_bad"]:
            blocks.append(("p", f"{kb['file']}: {kb['uses']} ({kb['reference']}). {kb['note']}"))
        blocks.append(("p", "These checks describe how exposed the project's own releases are to tampering in CI. "
                            "They do not change the likelihood suggestion."))
        secs.append(("Project CI hygiene (GitHub Actions)", blocks))
    elif wf.get("status") in ("none", "error"):
        secs.append(("Project CI hygiene (GitHub Actions)", [("p", wf.get("note", ""))]))

    lk = a.get("likelihood")
    if lk:
        secs.append(("Likelihood suggestion (heuristic)", [
            ("p", f"Suggested likelihood: {lk['level']} ({lk['label']}). {lk['reason']}."
                  + (" Custom rules were used." if lk.get("custom_config") else " Default rules were used.")),
            ("p", "Driven by: " + _drivers(lag)),
            ("p", "Confidence: " + lk.get("confidence", "normal")
                  + ("" if not lk.get("confidence_reasons") else
                     ". Treat a low level as 'not enough evidence', not 'low risk': "
                     + "; ".join(lk["confidence_reasons"]) + ".")),
            ("p", HEURISTIC_NOTE)]
            + ([("p", "The scanned release is not the project's latest (newer: "
                      + ", ".join(health.get("newer_stable_releases", [])[:5])
                      + "). The unshipped metric only applies to a latest release, so the main question here is "
                        "whether to adopt a newer version; assess that version too.")]
               if health.get("scanned_is_latest") is False else [])))

    ag = a.get("agreement") or {}
    if len(ag.get("enabled", [])) > 1:
        rows = [[s, ag["by_source"].get(s, 0), ag["only"].get(s, 0)] for s in ag["enabled"]]
        rows.append(["All sources", ag.get("all_enabled", 0), ""])
        secs.append(("Source agreement", [("table", ["Source", "Findings seen", "Seen only by this source"],
                                           rows), (
            "p", "Trivy and Grype detect packages independently. OSV is queried with the package list "
                 "from Trivy, so it is an independent database check, not an independent detector. "
                 "Single-source findings deserve a closer look rather than automatic dismissal.")]))

    rows = []
    ranked = sorted(findings, key=rank_key)
    for f in ranked[:top]:
        before = ("likely fixed" if f.likely_fixed else "excluded" if f.excluded else "unknown"
                  if f.details_unavailable else "no fix" if not f.has_fix
                  else (_tri(f.fix_available_at_release) or "unknown"))
        fix = f.fix_version_used or ";".join(f.fixed_versions) or ("unknown" if f.details_unavailable else "none")
        rows.append([triage_label(f.triage_group), f.vuln_id, f.severity, cvss_text(f), exploit_text(f), f.package,
                     f.installed, fix, before, _v(f.days_fix_available)])
    if rows:
        secs.append((f"Top {len(rows)} findings", [("table", ["Group", "ID", "Severity", "CVSS", "Exploit", "Package",
                                                               "Installed", "Fix", "Fix before release",
                                                               "Days fix available"],
                                                     rows), ("p", CVSS_NOTE), ("p", EXPLOIT_NOTE),
                                                    ("p", "Full list, with each advisory's conditions: findings.csv")]))
    if a.get("warnings"):  # first, as in the HTML report: they change how the rest should be read
        secs.insert(0, ("Warnings", [("list", a["warnings"])]))
    return secs


def _describe(e: dict) -> str:
    where = "found only by Grype from a binary" if e["sources"] == ["grype"] and e["pkg_type"] in ("binary", "") \
        else ("found only by " + e["sources"][0] if len(e["sources"]) == 1 else "found by " + ", ".join(e["sources"]))
    epss = f", EPSS {e['epss']:.2f}" if e.get("epss") is not None else ""
    return f"{e['id']} in {e['package']} ({e['severity']}{epss}; {where})"


def _drivers(lag: dict) -> str:
    parts = []
    if lag.get("kev_findings"):
        parts.append("known exploited: " + "; ".join(_describe(e) for e in lag["kev_findings"]))
    if lag.get("top_epss_findings"):
        parts.append("highest EPSS: " + "; ".join(_describe(e) for e in lag["top_epss_findings"]))
    return (". ".join(parts) + ". Check these components first; they may not be the project's own code.") \
        if parts else "no KEV or EPSS signal; see the release lag table."


_MD_SPECIAL = re.compile(r"([\\`*_\[\]!|~#])")


def _md_cell(x: object) -> str:
    """Markdown table cell from untrusted text: Markdown and HTML characters are escaped, so a package name or
    advisory title cannot add links, images or raw HTML to summary.md (S5)."""
    text = _MD_SPECIAL.sub(r"\\\1", str(x)).replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("\r", " ").replace("\n", " ")


def write_markdown(path: Path, a: dict, findings: list[Finding], top: int = 25) -> None:
    """Write the summary report as Markdown: title and generation line, then each summary_sections section as
    paragraphs, lists and tables (top caps the findings listed). Every data-derived line is escaped."""
    title = report_title(a) or "assessment"
    # Every line built from data is escaped, not only table cells: titles, paragraphs and list items can carry
    # package names, tags or advisory text (S5).
    lines = [f"# OSS intake assessment: {_md_cell(title)}", "",
             f"Generated by oss-intake {a['tool']['version']} on {a['generated_at'][:19]}Z", ""]
    for heading, blocks in summary_sections(a, findings, top):
        lines += [f"## {_md_cell(heading)}", ""]
        for b in blocks:
            if b[0] == "p":
                lines += [_md_cell(b[1]), ""]
            elif b[0] == "list":
                lines += [f"- {_md_cell(i)}" for i in b[1]] + [""]
            else:
                _, headers, rows = b
                lines.append("| " + " | ".join(_md_cell(h) for h in headers) + " |")
                lines.append("|" + "|".join("---" for _ in headers) + "|")
                lines += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]
                lines.append("")
    safewrite.write_text(path, "\n".join(lines))


def write_html(path: Path, a: dict, findings: list[Finding], top: int = 50) -> None:
    """Write the HTML report through report_html.write, with the caveat, heuristic note and release-lag note."""
    from . import report_html

    lag = a["lag"]
    report_html.write(path, a, findings, top, CAVEAT, HEURISTIC_NOTE, lag_note(lag))


def render_html(a: dict, findings: list[Finding], top: int = 50) -> str:
    """The HTML report's page, as write_html writes it (the PDF is rendered from it)."""
    from . import report_html

    return report_html.render(a, findings, top, CAVEAT, HEURISTIC_NOTE, lag_note(a["lag"]))


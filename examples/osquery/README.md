# osquery collector

`osquery_sbom.py` turns [osquery](https://osquery.io)'s package tables into one CycloneDX SBOM per host, which
oss-intake checks like any other SBOM folder. It needs Python 3.10 or later and nothing else; osquery is used,
never bundled.

## One machine

```sh
python3 osquery_sbom.py --out sboms
oss-intake --path sboms --out report
```

osquery's `python_packages` and `npm_packages` tables only read default locations: the system and user
site-packages, and global `node_modules`. Packages in a virtualenv or a project's `node_modules` are not seen
unless you name the folder:

```sh
python3 osquery_sbom.py --out sboms --dir ~/projects/app/.venv --dir ~/projects/web
```

A venv folder, or a project folder holding `.venv` or `venv`, is read through its `site-packages`; any folder
through its `node_modules`. A `--dir` that yields no packages gets a note, so a wrong path is not silent.

## A fleet

Load `oss-intake-pack.conf` as an osquery pack (or add its queries to Fleet). Each query runs daily as a
snapshot, which lists everything installed, not just what changed. Then point the collector at the result
logs:

```sh
python3 osquery_sbom.py --out sboms --results /var/log/osquery/osqueryd.snapshots.log
oss-intake --path sboms --out report
```

osqueryd's filesystem logger writes snapshot queries to `osqueryd.snapshots.log`, not `osqueryd.results.log`.
Both snapshot forms are read: one line per snapshot (the default) and one line per row
(`--logger_snapshot_event_type`). It writes one SBOM per `hostIdentifier`, keeping the latest snapshot of each
query. The default `hostIdentifier` is the host name, so cloned machines that share one (`localhost`) are
merged; set `--host_identifier=uuid` in the fleet's osquery flags to keep them apart. Differential results
(`"snapshot": false`) are refused, because they hold changes, not a full list. Query names only need to contain
the table name (`pack/Global/python_packages_app` works), so you can add your own `WHERE directory = '...'`
queries for application folders.

To check what the collector made of a host, open its `.cdx.json`; every component without a `purl` has an
`oss-intake:not-checked` property with the reason.

## What is checked, and what is not

| osquery table | Checked as | Notes |
|---|---|---|
| `deb_packages` | Ubuntu and Debian advisories in OSV, by source package | Derivatives (Mint, Pop!_OS) use their own release numbers and are listed as not checked |
| `rpm_packages` | Rocky Linux and AlmaLinux advisories in OSV | RHEL, Amazon Linux, CentOS and Fedora are listed with the reason (no usable OSV data) |
| `python_packages` | PyPI | See below for the distro's own folders |
| `npm_packages` | npm | Global packages unless folders are given |
| `vscode_extensions` | VS Code Marketplace removal list and Open VSX, by ID and version | Every user's VS Code, Cursor, VSCodium, Windsurf and the other editors osquery reads; one removed as malware fails `--fail-on malicious`. The extensions' files are not read |
| `chrome_extensions` | Known-bad list by ID and version; each manifest's permissions, site access and set-up, graded | Chrome, Edge and Brave, with their beta, dev and canary channels, every user. The manifest comes from osquery (the hidden `manifest_json` column), so the extensions' code is not read, and whether their files were changed after install is not checked. Other Chromium browsers osquery reads (Opera, Vivaldi, Arc and others) are listed as not checked |
| `firefox_addons` | Known-bad list by ID and version | osquery gives no manifest, so no permissions. Themes, dictionaries, language packs and Firefox's own add-ons are counted, not listed |
| `safari_extensions` | Known-bad list by bundle identifier and version | macOS. No manifest and no signature from osquery |
| `homebrew_packages`, `chocolatey_packages`, `os_version` | Not checked | No advisory database covers them; listed in the report, never counted as clean |

osquery has no Alpine (`apk`) table; for Alpine images use [examples/sbom](../sbom) instead.

Home folders are shortened (`/Users/alex/app` becomes `~/app`, `/root/x` becomes `~/x`, Windows
`C:\Users\alex` becomes `~`), so user names in paths do not reach reports; the folder appears as each package's
`location` label in `packages.csv`. Host names are another matter: the host name comes from osquery
(`system_info.hostname`, or the log's `hostIdentifier`) and often carries a user name (`Alexs-MacBook-Pro`). Use
`--host` to set your own for one machine, or `--host_identifier=uuid` for a fleet.

## Browser extensions, and Full Disk Access on macOS

The pack's `chrome_extensions`, `firefox_addons` and `safari_extensions` queries read every user's browser
extensions, and the report lists each extension version once, with the machines that have it. An extension on
oss-intake's known-bad list leads the report and fails `--fail-on malicious`.

**On macOS, osqueryd needs Full Disk Access to read browser profiles.** Without it, osquery returns no rows, not an
error, so a Mac looks as if it had no extensions. Grant it to the osquery app (`/opt/osquery/lib/osquery.app`, where
the osquery package installs osqueryd), on managed Macs with an MDM privacy (PPPC) profile. The `safari_extensions`
table needs it too. For a local run with `osqueryi`, the terminal running it needs Full Disk Access instead (System
Settings > Privacy & Security > Full Disk Access), and it can be turned off again afterwards.

To check a Mac, run `osqueryi "SELECT count(*) FROM chrome_extensions;"` there as the account osqueryd uses: 0 on a
Mac that has extensions in Chrome means osquery cannot read the profiles. oss-intake also names every Mac that
lists no browser extensions, so a Mac osquery could not read is not counted as clean.

Chrome can leave an updated extension's old version folder on disk until it cleans up, and osquery lists those
too. Its `referenced` column is 0 for such a copy, and the report shows it as a leftover copy, not installed; it is
still checked against the known-bad list, as its files are on the disk.

Python packages are read for every user (`users CROSS JOIN python_packages`), which needs osquery to run as
root or Administrator to see other users' folders. Packages that the distro itself installed, in
`/usr/lib/python3/dist-packages` and similar, are left to the deb or rpm package only where that package is
checked (Ubuntu, Debian, Rocky Linux, AlmaLinux); elsewhere they are checked as PyPI packages, which may report
issues the distro has patched.

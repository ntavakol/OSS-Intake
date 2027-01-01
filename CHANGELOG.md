# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.27.0] - 2027-01-01

Installed Chrome, Edge and Brave extensions are checked for files changed after install, and a scanner report with an
unreadable package URL no longer stops the scan. Reviewed independently before release: the review's bypasses of the
file check are fixed, and any file not in the store's list now counts as added.

### Added

- Installed Chrome, Edge and Brave extensions: their files are checked against the list the Chrome Web Store (or Brave)
  signed, `_metadata/verified_contents.json`, as Chromium checks them. Files changed, missing or added after install,
  and a list that does not verify, lead the report; `assessment.json` has the result as `file_check`. Needs the
  `signatures` extra. An edited `manifest.json` is not detected, because the browser rewrites that file itself, and an
  extension with no list, or one signed by a key oss-intake does not know (Edge Add-ons), is reported as not checked.
- `--fail-on modified` fails (exit 3) when an installed extension's files are not those its store signed, and exits 1
  when an extension that should have been checked could not be, or none could. It is separate from `malicious`.

### Fixed

- A scanner report with a package URL that has no name before its `?` or `#` (`pkg:npm?x/a@1`) no longer stops the
  scan. Found by fuzzing. The finding is reported and the package is left out of "Upgrade options", where
  `pkg:npm/a?x@1` was a row with no name.
- Installed extensions: a file the manifest loads was "verified" when it sat behind a linked folder inside the
  extension, had `?` or `#` in its name, or used one of the browser's own `_metadata` names, and a loaded path that did
  not exist went unnoticed. Every path the manifest loads must now be a regular file, not behind a link, listed and
  matching, or the extension is CHANGED. Found by an independent review.
- Installed extensions: a listed `.exe`, which Chromium never unpacks, was reported missing, so an untouched extension
  could show as CHANGED. The same goes for a theme's files other than images and JSON.
- Installed extensions: a file not in the store's list was only counted unless it was named like code, so an added
  `y.txt` run by an added `.svg` left the extension "verified" (extension files are served without `nosniff`, and a
  `<script>` tag runs a text file). Any unlisted file is now added, apart from `.DS_Store`, `Thumbs.db`,
  `desktop.ini` and a theme's `Cached Theme.pak`, and never those when the manifest loads them or
  `web_accessible_resources` matches them. An unlisted icon, theme image, `_locales` messages file or `manifest.json`
  is added too: the browser rewrites these, so only the listed ones are skipped.
- The CycloneDX VEX export names a component by its finding when the package URL has no version (`pkg:npm/a`); it was
  written with an empty name and the package's name as its version.

## [0.26.1] - 2026-12-20

CKEditor 4 is looked up in OSV under both its npm names, whether it is copied into an extension, installed or listed:
most of its advisories were missed. Reviewed independently before release.

### Fixed

- CKEditor 4 copied into an extension is looked up in OSV as `ckeditor4` as well as `ckeditor`. npm's `ckeditor`
  stops at 4.12.1, so most of its advisories were missed: 4.22.1 was reported with none, and has five. Findings are
  reported under the name npm has the version under: `ckeditor` before 4.13.0, `ckeditor4` from it.
  Decisions made in 0.26.0 for a copied `ckeditor` below 4.13.0 still apply, also those on `RETIREJS-CKEDITOR-19` and
  `RETIREJS-CKEDITOR-21`, which are now reported by CVE: the old IDs are kept as aliases. From 4.13.0 the package's
  name changed, so they have to be made again.
- A `ckeditor` or `ckeditor4` package that is installed, or listed in an inventory, an SBOM or `--package`, is looked up
  in OSV under both names too, and keeps its own name: `ckeditor` 4.12.1 was reported with no known vulnerabilities.
  **Scans of an installed or listed `ckeditor` or `ckeditor4` may now report findings they missed before, which can
  make a run with `--fail-on` fail (exit code 3) where it passed.**
- For CKEditor 4, copied or installed from npm, fix dates and the latest release are looked up under the npm name
  that has them.
- For any copied library, when OSV and retire.js's version ranges both report an advisory, its row now shows OSV's
  title and link instead of retire.js's, and no longer says that OSV does not have it.
- A retire.js entry that names two CVEs, for a library asked of OSV, is now a row for each.

## [0.26.0] - 2026-12-14

JavaScript libraries copied into extensions as plain files are now recognised and checked, with `--deep-js` for
minified files whose banner was removed. Also: a warning when an image's base OS is end of life, and a clearer
reason why Bioconductor packages are not checked. Reviewed independently before release.

### Added

- An image whose OS release is end of life (Trivy's `EOSL`) gets a warning at the top of the report: its vendor
  publishes no more fixes.
- JavaScript libraries copied into browser and VS Code extensions as plain files (such as `jquery.min.js`) are
  recognised with retire.js's patterns (bundled; Apache-2.0): by file name, by the banner comment in a script's
  first 2 KB, or by exact content. Each is looked up in OSV by its npm name and counted against its extension;
  retire.js's own version ranges add the advisories OSV cannot give (those with no GitHub advisory ID, and every
  advisory for the few libraries OSV cannot be asked about). A minified browser
  extension script with no banner that matches no known library is flagged, with a warning.
- `--deep-js` (browser extensions): read the flagged files with retire.js's patterns for minified code, each in a
  worker process stopped after `--deep-js-timeout` seconds (default 60), with progress on stderr.
- A fuzz target for the library matcher (`js_library`).

### Changed

- Bioconductor packages in an `renv.lock` get their own warning: not checked, because OSV publishes no
  Bioconductor advisories yet.

## [0.25.0] - 2026-12-13

Browser extensions across many machines, from osquery: Chrome, Edge and Brave (with their beta, dev and canary
channels) graded from the manifest osquery read, Firefox and Safari by ID and version, all checked against the
known-bad list with the machines that have each. A Mac that lists no browser extensions is named, as osquery
returns none without Full Disk Access. Reviewed independently before release; the release tag is signed.

### Added

- Browser extensions across many machines, from osquery: the osquery collector and its query pack read
  `chrome_extensions` (Chrome, Edge and Brave and their beta, dev and canary channels, with each manifest), `firefox_addons` and `safari_extensions`
  for every user. oss-intake lists each extension version once with the machines that have it, checks it
  against the known-bad list (`--fail-on malicious`), and grades each Chromium manifest's permissions and
  set-up. On macOS, osquery returns no rows without Full Disk Access, so a Mac that lists no browser
  extensions is named, not counted as clean.

### Fixed

- The command builder no longer refuses `--fail-on`, `--from-trivy-json` or `--from-grype-json` with
  `--extension`, `--jetbrains-plugin` or `--browser`, which oss-intake accepts.

### Changed

- The admin guide covers JetBrains plugins and browser extensions (Chrome, Edge, Brave, Firefox and
  Safari), and no longer says Firefox extensions are not checked.

## [0.24.0] - 2026-12-08

Firefox and Safari extensions join Chrome, Edge and Brave. For Firefox, Mozilla's signature on each `.xpi` is
checked as Firefox checks it; on macOS, each Safari extension's app has its code signature checked with Apple's
tools. Reviewed independently before release. Also fixed: a browser profile that could not be read (on macOS,
without Full Disk Access) no longer passes as clean.

### Fixed

- A folder oss-intake cannot read (on macOS, a browser profile without Full Disk Access) was reported as holding
  no extensions (`--browser chrome`, exit 1) or scanned as empty (`--path`, exit 0, a clean result). It now stops
  with "could not be read: permission denied" and how to allow it.

### Added

- Firefox extensions. `--path` takes a `.xpi`, an unpacked Firefox extension, a profile or its `extensions` folder,
  and `--browser firefox` reads the profile Firefox opens (`profiles.ini`'s `[Install...]` section, not an older
  `Default=1`); `--browser-extension` takes an add-on ID. The Chrome checks apply, except that Manifest V2 is not
  flagged (Firefox still runs it) and an update address of the extension's own (`gecko.update_url`) is a signal.
  From the profile's `extensions.json`, four fields are read: the report shows whether each extension is turned on
  and warns when Firefox records one as not signed by Mozilla. The known-bad list gains an optional
  `firefox_extensions` section, keyed by add-on ID.
- Mozilla's signature on each `.xpi` is checked as Firefox checks it (`signatures` extra): every file's hash in the
  signed manifest, the PKCS#7 and COSE signatures, the chain to Mozilla's add-on root (bundled and pinned), and the
  add-on ID in the signer's certificate. A file that fails leads the report. Compared with Firefox on 45 of
  Firefox's own signed test files, including Mozilla production signatures: all agree. A `.xpi` whose zip could
  be read differently by Firefox (data before the first entry, a NUL in a name, a Unicode path field, a
  compression method Firefox lacks) is not reported as verified. A folder holding both Firefox and Safari
  extensions is refused; give `--path` to each.

- Safari extensions (macOS). `--path` takes a Mac app (its Safari extensions are checked), one extension's `.appex`
  or a folder of apps, and `--browser safari` checks the apps in `/Applications` (`--browser-extension` takes a
  bundle identifier). All three kinds are checked: web extensions get the Chrome checks; app extensions have their
  site access (`SFSafariWebsiteAccess`) graded and their injected scripts read; content blockers are reported as
  low with their rule count. On macOS, each app's code signature is checked with Apple's `codesign` and `spctl`:
  who signed it, its team, and what Gatekeeper decides; a signature that does not verify leads the report. The
  report says that the native code every Safari extension ships is not assessed, and that which extensions are
  turned on is not read (macOS protects that file). The known-bad list gains an optional `safari_extensions`
  section, keyed by bundle identifier and team; 0.23.0 and earlier ignore it.

## [0.23.0] - 2026-12-07

A security release: upgrade from 0.22.0. Amazon Linux 2023 fix dates now rest on the signature AWS publishes for
its repository metadata, not on HTTPS alone. One thing to know: without the `signatures` extra, a run that dates
Amazon Linux 2023 fixes now warns that the metadata was protected by HTTPS only.

### Security

- Amazon Linux 2023 fix dates: the signature AWS publishes for the repository metadata (`repodata/repomd.xml.asc`)
  is checked before the SHA-256 it gives for the advisories is trusted, as dnf does with `repo_gpgcheck` on. The
  Amazon Linux 2023 key is bundled and pinned by the fingerprint AWS publishes, and the check is done in Python, so
  `gpg` is not needed. A signature that is missing or does not verify leaves Amazon Linux 2023 fixes undated, with a
  warning. It needs the `signatures` extra; without it the run warns that the metadata was protected by HTTPS only.
  Amazon Linux 2 publishes no signature and is unchanged.

### Changed

- The command builder names Amazon Linux among the fix-date record sources it says a scan contacts; the hosts
  (cdn.amazonlinux.com, alas.aws.amazon.com) were already listed.

## [0.22.0] - 2026-11-24

A feature release: upgrade from 0.21.0. oss-intake now checks browser extensions for Chrome, Edge and Brave,
statically: a `.crx`, an extension's folder, or everything a browser has installed (`--browser`). Two things to
know: the known-bad list gains a `browser_extensions` section (0.21.0 and earlier ignore it), and runs on VS Code
extensions no longer warn that no release date is known.

### Added

- Browser extensions for Chrome, Edge and Brave, checked statically: `--path` takes a `.crx` file, an unpacked or
  installed extension, or a browser profile, and `--browser chrome`, `edge` or `brave` reads the default profile
  (only its Extensions folder, never written; `--browser-extension ID` for one extension). Each extension's
  permissions and site access are graded high, medium or low, and its manifest is checked for Manifest V2, content
  scripts on every site or before the page's own scripts, pages other sites or extensions can reach, a content
  security policy that allows `eval` or scripts from the internet, an update address that is not a store, replaced
  search or startup settings, and an installed folder whose ID or version does not match its manifest. An extension
  on oss-intake's known-bad list leads the report and counts for `--fail-on malicious`. A `.crx` is read with limits
  (CRX3 only) and unpacked with the `.vsix` limits.
- Browser extensions' code is checked for signals, each with the file and line: `eval` and `new Function`, text
  passed to timers, scripts loaded from the internet, `executeScript` with code, packed or obfuscated code, long
  near-random or encoded strings, and hidden characters. The web hosts each file names are listed, and minified
  files counted. These are heuristics, not verdicts.
- `--compare-with` takes an older version of a browser extension and reports what the update changed, and
  `--fail-on permission-drift` fails when the update asks for more (a permission or site pattern, new
  content-script sites, or a new update address).
- The known-bad list gains a `browser_extensions` section, from public reports with each source named: the
  Cyberhaven extension's malicious 24.10.4 update (December 2024) and the 18 Chrome and Edge extensions of the
  RedDirection campaign (July 2025). oss-intake versions before this one ignore the section. JavaScript libraries copied in as plain files are not recognised by the scanners, and the
  report says so. Nothing in an extension is run.

- A `.crx` file's CRX3 signature is checked as Chromium checks it, with the optional `signatures` extra: every
  signature verifies, one is by the developer's key the extension's ID comes from, and a file from the Chrome Web
  Store also carries the store's signature. A file that fails leads the report; one signed only by its developer is
  a warning. The ID is taken from the signed header, so a `.crx` is looked up in the known-bad list too.
- The report notes when an extension ships a `node_modules` folder, as its findings may include packages the
  browser never loads.

### Changed

- No "No release date known" warning for browser extensions and VS Code extensions: a profile or an extensions
  folder has no single release to measure against (as for a package inventory).
- The command builder no longer says oss-intake does not check browser extensions: for a `.crx` or a store link it
  gives the command to run. Firefox extensions are still not checked.

## [0.21.0] - 2026-11-12

A feature release: upgrade from 0.20.0. Amazon Linux findings get fix dates, and the JetBrains Marketplace's
signature on a plugin is checked. One thing to know: a `--jetbrains-plugin` download without the Marketplace's
signature, or with someone else's, now stops the run (exit 2), because the Marketplace signs every file it serves.
A missing signature is caught even without the `signatures` extra; who signed it needs the extra.

### Added

- Fix dates for Amazon Linux 2023 and Amazon Linux 2, from the ALAS advisories in the repository metadata dnf
  reads (cdn.amazonlinux.com, checked against the SHA-256 in repomd.xml): a finding is dated by the advisory that
  lists its CVE for its package at exactly the fixed version, on the release date shown on its
  alas.aws.amazon.com page. Amazon Linux findings were "fix date unknown" before,
  so their release lag and OS lag are now measured. AL2 Extras packages and the original Amazon Linux AMI are not
  covered yet.

- The JetBrains Marketplace's signature on a plugin file is checked, with the optional `signatures` extra, as the IDE
  checks it: the file matches its signed digest, and a signer's certificate chain ends at JetBrains' certificate
  (bundled). The Marketplace signs every file it serves, old versions too, so a `--jetbrains-plugin` download that
  does not match, has no signature, or is signed by someone else stops the run (exit 2); a verified one is no longer
  "HTTPS only". A plugin `.zip` or `.jar` given with `--path` that does not match leads the report; an unsigned one,
  or one signed by someone other than the Marketplace, is a warning. In a plugins folder, one-jar plugins are
  checked; plugins the IDE unpacked have lost their signature, which the report says.
- The README shows how oss-intake works: what it reads, its steps, the services it asks and what it produces.

## [0.20.0] - 2026-11-10

A feature release: upgrade from 0.19.0. JetBrains IDE plugins, Open VSX signatures, fix dates for R packages, and
a signed known-bad scanner list published between releases. Two things to know: with cosign on PATH, every online
scan now fetches and verifies the published known-bad list (two small downloads and a cosign check of up to 30
seconds each at most; `--offline` skips it), and a JetBrains plugin given as a `.jar` or `.zip`, or a folder
holding one, is now assessed as JetBrains plugins rather than as an artifact or a plain folder (a folder is still
scanned for lockfiles too; a plugin's version from its `plugin.xml` is the release `--repo` compares with).

### Added
- JetBrains IDE plugins: `--path` to a plugin file (`.zip` or `.jar`), one installed plugin, or an IDE's whole
  plugins folder. The libraries the plugins bundle are scanned and each finding is counted against its plugin;
  each plugin's ID, version and vendor come from its `plugin.xml`, and online the JetBrains Marketplace is asked
  whether its vendor is verified, whether it has blocked the plugin (which leads the report) and when this version
  was published. `--jetbrains-plugin ID@VERSION` downloads one exact version from the Marketplace (HTTPS only: the
  Marketplace publishes no checksum, and its signature is not checked yet).
- Open VSX's Ed25519 signature on a `.vsix` is checked, with the optional `signatures` extra
  (`pip install 'oss-intake[signatures]'`): for every `--extension` download (a mismatch stops the run) and for a
  `.vsix` given with `--path` that is the file Open VSX serves for its version. The VS Code Marketplace's own
  signatures are not checked (they need Microsoft's proprietary vsce-sign).
- The known-bad scanner list is also published on the project site, signed by the project's own workflow with
  Sigstore (keyless), so an entry added after a release reaches users without upgrading. With cosign on PATH,
  oss-intake verifies it and adds its entries to the shipped ones (never dropping one); otherwise the shipped list
  is used, as before. `assessment.json` records which (`known_bad_list`). `doctor` checks against it too, and
  takes `--offline` to use the shipped list alone.
- Fix dates for R packages in an `renv.lock`, from crandb (r-hub's database of CRAN releases), so their release
  lag is measured; before, every CRAN finding was undated.

### Changed
- Grype: `--grype-cosign-bundle` is the way to verify Grype 0.120.0 and later, which sign their checksums file
  with a Sigstore bundle (`grype_<version>_checksums.txt.sigstore.json`) instead of a certificate and signature.
  `--grype-cosign-certificate` and `--grype-cosign-signature` still verify an earlier release, with a note that
  cosign has deprecated those flags.
- A GitLab project's licence is given as its SPDX ID (`MIT`, `Apache-2.0`), as for GitHub, not GitLab's lower-case
  key; an unlisted key is kept as GitLab gives it. Codeberg does not report licences: `health.license_note` in
  `assessment.json` now says so, rather than leaving an unexplained empty licence.

## [0.19.0] - 2026-11-08

A feature release: upgrade from 0.18.0. New inputs (`.xlsx` inventories, GitLab and Codeberg repositories, a VS
Code extension downloaded from Open VSX by ID, a fleet's VS Code extensions from osquery), `--compare-with` for an
extension update, the OS lag of a rebuilt image, and a PDF report. One change affects pipelines: reports are now
readable by their owner only (mode 600), so a pipeline that serves or shares the output folder directly must copy
or `chmod` them.

### Added
- Package inventories as `.xlsx`, read directly (the first worksheet) with the optional `xlsx` extra
  (`pip install 'oss-intake[xlsx]'`, which adds openpyxl). Cells are read as stored values, never as formulas;
  what the workbook may unpack to is limited before it is opened.
- A folder (`--path`) is scanned by Trivy in both modes, `rootfs` for JARs and binaries and `fs` for lockfiles,
  and the two are put together, so a whole source checkout can be passed instead of its lockfile.
- `--repo` may name a project on GitLab (`gitlab.com/group/name`, subgroups too) or Codeberg
  (`codeberg.org/owner/name`) as well as GitHub, for release cadence, release lag and Scorecard (GitHub and GitLab
  only); both are asked without a token. The workflow audit stays GitHub-only.
- For an image built after the release it is matched to (official images are rebuilt with newer OS packages
  under the same tag), the OS packages are also measured against the build: how many of their fixes were public
  before the image was rebuilt, beside the lag against the release (`assessment.json` `lag.os_at_build`, and a
  row in the release lag table).
- `--compare-with OLD`: for a VS Code extension, what an update changed since an older version (a `.vsix` or its
  folder): new indicators, native files, web addresses and npm packages, and a publisher or repository change,
  with a warning when it adds any.
- `--extension publisher.name@version` downloads one exact version of a VS Code extension from Open VSX, checks it
  against the SHA-256 Open VSX publishes, and assesses it like a `.vsix`.
- VS Code extensions are looked up on Open VSX (their ID and version are sent; not with `--offline`): verified
  publisher, who published the version and when, downloads, pre-release. Shown in the extensions section; no
  gate uses it.
- The osquery collector includes each machine's VS Code extensions (osquery's `vscode_extensions` table, which
  also covers Cursor, VSCodium and other editors), and oss-intake checks extensions an SBOM lists
  (`pkg:vscode-extension/publisher/name@version`) against the Marketplace removal list and Open VSX, naming the
  systems that have each. One removed as malware fails `--fail-on malicious`; if the list cannot be read, that
  gate fails rather than passing.
- `--formats pdf` writes `report.pdf`, the HTML report laid out for A4, with the optional `pdf` extra
  (`pip install 'oss-intake[pdf]'`, which adds WeasyPrint; it also needs Pango from the system). Without the
  extra, the option is refused before any work, saying how to add it. The renderer fetches nothing.

### Changed
- **Reports are now readable by their owner only** (mode 600 on Linux and macOS; before, 644 under the usual
  umask), as they can name hosts, packages and findings. A pipeline that serves or shares the output folder
  directly must now copy the reports or `chmod` them (CodeQL py/overly-permissive-file).
- An OpenSSF Scorecard result more than a year older than the assessment date is shown with its age and a
  warning, and its tile is grey rather than coloured as a current rating; so is one with no readable date. Such a
  score no longer counts toward the likelihood level. The Scorecard service rescans on its own schedule, rarely
  for GitLab projects (a live check found a 2023 result).
- A missing scanner (Trivy, Grype, govulncheck) or cosign is named with where to install it, and the message says
  oss-intake does not download scanners. A scanner downloader is no longer planned (decided 8 Nov).

## [0.18.0] - 2026-11-08

A feature release: upgrade from 0.17.0. SARIF output for code-scanning dashboards (`--formats sarif`), the
upgrade comparison for image, lockfile, folder and artifact scans, `--utc`, a warning for an output folder others
can write to, and more lookups answered from the cache. One change alters results: kernel CVEs on kernel header
packages are now set aside only for a container image, so a `--path` scan of a host or VM image counts them, and
a gate such as `--fail-on high` can now fail on them.

### Added
- `--formats sarif` writes `findings.sarif` (SARIF 2.1.0) for code-scanning dashboards such as GitHub code
  scanning: one rule per advisory, one result per finding at the file the package was found in, a fingerprint
  that stays the same across runs, the CVSS score as GitHub's security severity, and an assessor's
  `not_affected` or `fixed` decision (or a finding the tool set aside) carried as a suppression. Not in the
  default formats.
- Upgrade options for image, lockfile, folder and artifact scans, as inventories have had since 0.4.0: per
  vulnerable package, the lowest version that fixes every listed vulnerability and the latest release, with what
  is still known at each and a warning when either crosses a major version (`assessment.json`, `summary.md`,
  `report.html`). For an image's OS packages, what is still known at the fix is not checked.
- `--utc`: date the assessment by today in UTC instead of the local date.
- A warning when the output folder can be written by other users, or replaced through a folder above it
  (external audit SEC-01/11): reports are written by rename, but another user could still replace or delete
  them after the run.

### Changed
- Kernel CVEs on kernel header packages (`linux-libc-dev`, `kernel-headers`) are set aside only for a container
  image: `--image`, or SBOMs that all describe an image (CycloneDX `container`, SPDX `CONTAINER`, or an `oci` or
  `docker` package URL). For a folder, an artifact or another SBOM, which may be a host or VM image running that
  kernel, they now count like any finding, including for gates and when in CISA KEV.
- Ubuntu publication dates from Launchpad (30 days, once published) and Alpine aports commit histories (a day)
  are now kept in the response cache; GET requests with query parameters went to the network every time.
  GitHub release lists and EPSS are still fetched fresh.
- Changes reach main only through a pull request whose CI checks have passed (repository ruleset); force-push
  and deletion were already blocked.

### Fixed
- The upgrade comparison said "0 known" at the fix version for an OS package OSV was not asked about (one with no
  distro query); it now says nothing.
- The warning about a lookup cache others can write to gave its absolute path; it now gives the folder as the
  reports give every local path (under the home folder as `~/...`, elsewhere by name).

## [0.17.0] - 2026-11-07

A hardening release, from an external security audit: upgrade from 0.16.0. Redirects no longer carry a request
body or the GitHub token elsewhere, programs oss-intake starts get a bounded output and only the environment they
need, scanners are checked and run from a private copy, reports are written by rename, and the default cosign
identity is the scanners' release workflow. Two opt-in gates are new: `--max-db-age-days` and
`--fail-on unchecked`. Two changes may need action: a scan of a private registry image whose credentials come
from environment variables now needs `--scanner-env` to pass them on (`--scanner-env 'AWS_*'` for ECR), and a
cosign bundle signed by any workflow other than the scanner's release workflow needs `--*-cosign-identity`.

### Added
- `--grype-cosign-certificate` and `--grype-cosign-signature` (and the `--trivy-` pair): check the release
  checksums file's certificate and signature with cosign, as Grype publishes them (`checksums.txt.pem` and
  `.sig`) instead of a Sigstore bundle. Until now an official Grype release could not be signature-checked, as
  `--grype-cosign-bundle` needs a bundle Grype does not publish. Checked against the Sigstore transparency log,
  so it needs the network and is refused with `--offline`.
- `--scanner-env NAME` (repeatable, patterns allowed): pass an environment variable on to the scanners and helpers
  oss-intake starts, for registry credentials that come from the environment (`--scanner-env 'AWS_*'` for ECR).
- `--trust-cache-dir`: on Windows, use a `--cache-dir` outside your user profile (a CI workspace on drive D:, say),
  confirming that only you can write to it. Recorded in `assessment.json`. What the folder's permissions show is
  not overridden.
- `--max-db-age-days N` (off by default): stop the run (exit 1) when Trivy's or Grype's vulnerability database
  the scan used (after the scanner's own update) is older than N days, or its build date cannot be read, so a
  pipeline with a stale database does not report clean. Read from Grype's report, imported ones included;
  refused with an imported Trivy report, which does not say, and on a run that uses neither scanner.
- `--fail-on unchecked`: exit 3 when an SBOM component or an renv.lock package could not be checked (a type no
  source covers, no usable package URL, a package not from CRAN). Refused for anything else, which lists no such
  components.

### Changed
- CI tests Python 3.14 and 3.15 on Linux, Windows and macOS, as well as 3.10 on all three and 3.11 to 3.13 on
  Linux; the package lists 3.14 and 3.15 as supported. Deeply nested JSON was read as data on 3.14 on macOS,
  and CI stopped at 3.13.

### Fixed
- The default cosign identity for Trivy and Grype accepted a certificate from any workflow or ref in the
  scanner's repository. It is now the release workflow named in the projects' signing certificates (Trivy's
  `reusable-release.yaml` for a version tag, Grype's `release.yaml` on main). The threat model now records the
  SLSA generator's reference by tag, not commit, as an accepted risk with a review date (external audit CI-01).
- On Windows the cache folder's permissions were not read: a folder in the user's profile was trusted whatever
  its permissions said. Each folder's security descriptor is now read, and a cache folder that another account
  can write to (or that gives another account write access to what is made in it), or that a folder above it
  lets another account move away, is not used, even with `--trust-cache-dir` (external audit SEC-04/13). A folder outside the profile still needs `--trust-cache-dir`.
- Reports were written with an ordinary open after a one-time check for links, so a link placed in the output
  folder during the run was followed. Each report is now written beside its target and moved into place, which
  replaces a symbolic or hard link instead of writing through it, and a report is never left half written
  (external audit SEC-01/11).
- The spreadsheet formula guard also covers a cell starting with spaces or a line break before `=`, `+`, `-` or
  `@`, and the fullwidth forms of those characters.
- A scanner was hashed at its installed path and then run from that path, so whoever could write to its folder
  could swap it in between. Trivy, Grype and govulncheck are now copied into a folder only the run can write to,
  and that copy is checked and run (external audit SEC-06). Where the temporary folder is mounted noexec, the run
  stops and says to set `TMPDIR` to one that allows programs.
- Programs oss-intake starts inherited the whole environment apart from the GitHub tokens: cloud credentials
  (`AWS_*`, `AZURE_CLIENT_SECRET`), publishing tokens (`NPM_TOKEN`) and the SSH agent reached every scanner. They
  now get only what they need and their own tool's settings; anything else must be named with `--scanner-env`. A
  scan of a private registry image that relied on credentials in the environment now needs that option, and the
  error says so (external audit SEC-14).
- What a scanner, govulncheck, crane, docker or cosign wrote was collected without limit, so a broken or hostile
  program could exhaust memory. Output is now collected up to a limit (1 GB of output and 1 MB of error output
  for the scanners, govulncheck and crane, 1 MB of output for docker and cosign); past it the program is stopped
  and the step fails (external audit SEC-02). A program that exits while something it started still holds its
  output open fails the step too, rather than passing on part of its output, and Ctrl-C stops the program.
- Redirects were followed by requests on its own: a 307 or 308 would resend the OSV batch query, with the package
  list (internal names included), to wherever it pointed, and a redirect could lead to plain http. A request with a
  body is now never redirected (a redirect is a failed request), and a GET follows at most 5 redirects, only to
  https. Found by the external audit (SEC-08).
- Each source's answers have their own size limit (32 MB for an API, 128 MB for a bulk index read from a
  repository) under the 256 MB ceiling (external audit SEC-09).
- Smaller fixes from the audit: without `--as-of`, a version published a few minutes "in the future" (clock skew
  with the registry) now counts as new rather than as not yet existing; workflow files beyond the first 20 make
  the project's workflow audit partial, with a warning, instead of being left out silently; inventory CSV rows
  are split by the csv module, so a value holding `\x85` or `\x1c` no longer breaks a valid file; two runs
  sharing a cache no longer write the same temporary file; `--path` must be a file or folder (a device such as
  `/dev/zero` was copied until the disk filled); reading an npm package or sdist for its registry check stops
  past 256 MB or 20,000 members, so a small archive that expands hugely cannot hold the run; the Windows device
  names `COM¹` to `COM³`, `LPT¹` to `LPT³`, `CONIN$`, `CONOUT$` and `CLOCK$` are refused in a .vsix, as the others
  were; `report.html` and `executive-summary.html` carry a Content-Security-Policy that lets nothing run or load;
  advisory links other than http and https are dropped.
- An renv.lock with no packages gave a clean report, and an entry with a wrong-typed name or a placeholder
  version (`latest`, `1.4.*`) became a package URL OSV knows nothing about, so it read as clean. renv.lock entries
  are now checked like a package list's rows, and an empty one is refused (exit 2).
- An SBOM's own subject was never checked: in a vendor SBOM for a library (the library as CycloneDX's
  `metadata.component`, or SPDX's single described package), the library and the components nested under it
  were dropped without a word, so the SBOM read as clean for it. A subject its producer calls a library or
  framework (CycloneDX `type`, SPDX `primaryPackagePurpose`) is now checked like any other component, and
  components nested under CycloneDX's subject are read. The project an SBOM tool was run on (an application,
  often private), an image and a repository are still not looked up.
- Reading a CycloneDX SBOM was quadratic in its components, so a small file listing a million empty ones hung
  the run before the 500,000-component limit applied. The walk is linear and stops at the limit.
- Every program oss-intake starts (Trivy, Grype, govulncheck, docker, crane, cosign) inherited `GITHUB_TOKEN`,
  including binaries that were not verified. They now start without the GitHub token variables.
- With `--reachability` on an image, `docker cp` copied a link in the image as a link, so an image could point a
  Go binary's path at a file on the machine running the scan; links are now followed inside the image and a copy
  that is still a link is not analysed. The `crane` path streams binaries instead of reading them whole.
  govulncheck runs at symbol level explicitly, and output that does not say it was a symbol-level scan gives no
  verdict.
- Untrusted input could still end a run with a traceback: a bad package URL in a scanner report, a Grype
  related ID that is not text, a JSON integer too long for Python to read, a Scorecard score sent as text, a
  GitHub license or release entry of the wrong type, a proof-of-concept star count such as "1.5k", a PyPI or npm
  answer of the wrong shape, and a VS Code `main` too long for the file system (which also stopped the other
  extensions' assessment). Each is now read as missing or reported as an error. Anything else unexpected exits 1
  with a message asking for a bug report, never 0 and never a traceback (`OSS_INTAKE_DEBUG=1` shows it).
- The exploit indexes (Metasploit, Nuclei, Exploit-DB) took any 200 answer as the index, so a proxy's block page
  parsed to no entries and the exploit check counted as done; an EPSS answer of the wrong shape (an error object)
  counted as a batch with no scores. Both now count as failed: each index must have its own shape (module
  objects, a JSON line with an ID, a CSV header with id and codes), and an EPSS answer a data list.
- A Trivy report that lists no packages (made with `--list-all-pkgs=false`, or by an older Trivy) gave OSV
  nothing to query, yet the malicious-package check counted as complete and release age as "no language
  packages", so `--fail-on malicious`, `recent` and `unknown-age` passed. The packages with findings are now
  queried, both checks are marked partial, and those gates fail with exit 1. Image scans also pass
  `--list-all-pkgs` to Trivy, as folder scans did.
- `--fail-on-likelihood` passed when the evidence a higher rule needed did not load: with CISA KEV down, a KEV
  finding with a fix scored 2 instead of 5 and `--fail-on-likelihood 5` passed. Evidence from a source that
  failed on the run (KEV, malicious package data, EPSS, the exploit indexes) now counts as unknown (what it did
  find still counts), and when a rule at or above the threshold depends on it the gate fails with exit 1, naming
  it. A source turned off by choice, and missing release health without `--repo`, read as before.
  `assessment.json` records `could_be` and `unchecked`.
- `openvex.json` and `vex.cdx.json` stated a decision made for another version, without a version, or matched
  by name alone as a plain `not_affected` (or fixed) for the installed version, and Grype, Trivy and
  Dependency-Track hide a finding on that without review. Such a decision now goes out as under investigation
  (`in_triage` in CycloneDX), saying what it was made for. OpenVEX `@id`s use `urn:oss-intake:openvex:` instead
  of a domain the project does not control.
- `--fail-on recent` passed for a version deps.dev had no release date for, which is what a release only hours
  old looks like, so the case the gate is for slipped through. For registries deps.dev covers (npm, PyPI,
  Maven, Go, Cargo, NuGet), such a version now fails the gate with exit 1, naming it. Registries it does not
  cover (RubyGems, CRAN) are still left to `--fail-on unknown-age`, or the gate would fail on every run.
- With `--reachability`, govulncheck's "not reachable" set a finding aside even when nothing had checked the
  govulncheck executable, so a swapped one could hide any Go finding. The verdict now sets a finding aside only
  with `--govulncheck-sha256`; without it, the verdict is shown in the finding's reason and the finding stays in
  its group.
- A Trivy or Grype report that names nothing it scanned and lists nothing (`{"SchemaVersion": 2}`,
  `{"matches": []}`) was accepted as a clean scan; it is now refused. Real reports always name their target.
- A finding listed in CISA KEV was set aside by the build-label rule or govulncheck's "not reachable", and a
  malicious package by the kernel-header or build-label rule, so it no longer counted for any gate. Malicious
  packages are never set aside and KEV findings are in Act now, with the evidence noted; an assessor's decision
  still applies, and a kernel header CVE still does not apply in a container.
- A decision covered a package of the same name in another ecosystem: a `fixed` decision for npm `lodash` also set
  aside PyPI `lodash`. A decision now applies only in its own ecosystem when it says which (findings.csv's
  `pkg_type`, OpenVEX's package URL); one that does not still matches by name.
- Versions such as `unknown`, `TBD`, `N/A`, `none`, `-` or `?` in a package list or `--package` are refused as
  placeholders, as `latest` was: OSV knows nothing about them, so the package read as clean.
- The audit of a project's GitHub Actions workflows skipped a file that failed to download and still read as
  complete. It is now reported as partial, in a warning and in both reports, naming the files not read.
- A scanner checked against its release archive and a checksums file, with no cosign bundle, was reported as
  "hash verified", though nothing had signed that file. It is now reported as "hash NOT verified (matches an
  unsigned checksums file)", with a note to add `--<tool>-cosign-bundle`. The checks themselves still run.
- A symbolic link already in the output folder where a report goes (`summary.md` pointing elsewhere) was followed
  and its target overwritten. The run now stops before any work (exit 2).
- Reports an earlier run left in the output folder that this run did not write (`report.html` when HTML is no
  longer asked for, `openvex.json`, a scanner's raw output now imported) stayed, to be read as current. They are
  removed at the end of the run. Only files the last run listed as its own in `.oss-intake-files.json` are
  touched (a file of the user's with a report's name is not), never a file the run read.
- A service answer had no size limit, and the timeout bounded each read but not the whole answer, so a slow or
  endless answer could stall or exhaust a run. Answers over 256 MB, or still arriving after 5 minutes, are now a
  failed request, and that source counts as failed.
- Inventories, decisions files and renv.lock files over 200 MB, and imported scanner reports over 1 GB, are
  refused (exit 2) before they are read whole into memory.
- An SBOM over 200 MB was taken for an ordinary file and given to the scanners, which found nothing in it, so it
  read as clean. It is now recognised by its content and refused (exit 2).
- The lookup cache checked only its folder (or the nearest existing parent): an entry, or the subfolder holding it,
  that another user owned, could write to or had replaced with a link was still used, and so was a folder below
  one others could write to. These are now ignored or refused, and entries are written for the user only
  whatever the umask. On Windows the folder was not checked at all; a `--cache-dir` outside the user's profile is
  now not used, with a warning.
- A `--path` folder whose name starts with `-` reached Trivy, and with `--reachability` govulncheck, as an
  option. It is now given as `./-name`.
- Every workflow in `.github/workflows` is now tested for pinned actions, top-level permissions, no write-all,
  no `pull_request_target` and checkouts that keep no token; `codeql.yml` and `scorecard.yml` had no such test.
- Reports carried local paths: the `--path` value as given in `assessment.json` and the scope tables, and in
  `assessment.json` the scanner's path and the cache folder, and with them the user's name. The target is now
  given by its name (`inputs.path` in `assessment.json` is the file or folder name), the scanner by its name with
  its version and SHA-256, and the cache folder from `~`.
- A VS Code extension's `main` was joined to its folder as given, so an absolute one (`/extension.js`) pointed
  outside it: the real main file was not found and the warning that its code is bundled was avoided. It is now
  read inside the folder, as VS Code does. A `main` that leads out with `../`, which VS Code follows, is now
  reported as an indicator, as that file is not part of what was assessed.
- On Python 3.15, deeply nested JSON (a scanner report, SBOM, decisions file or service answer 50,000 levels
  deep) was no longer refused: Python stopped raising RecursionError for it, which the parsers relied on. Every
  parser now checks the nesting itself (512 levels at most) before parsing, on every Python version.

## [0.16.0] - 2026-11-06

A fix release: upgrade from 0.15.0, especially where oss-intake gates a pipeline. Two bugs could make a gate pass
when it should fail: `--min-severity` could hide what a gate depends on, and a short answer from OSV read as clean,
so a malicious package could pass `--fail-on malicious`. Malformed input now gives a clear error instead of a
Python traceback, the parsers are fuzzed every week, and releases carry SLSA build provenance.

### Added
- Releases carry SLSA build provenance (`oss-intake-<version>.intoto.jsonl`, SLSA level 3) for the wheel, the
  source archive and the SBOM, made by the SLSA GitHub generator; the guide shows how to check it with
  slsa-verifier.
- Fuzzing: `tests/fuzz` has fuzz targets for the parsers of files a user gives (SBOMs, inventories, decisions,
  renv.lock, scanner reports, also imported into a whole offline run, .vsix files), checksums files, likelihood
  configurations, govulncheck output, OSV advisories and other service text. Each runs with Atheris for three
  minutes every week (`.github/workflows/fuzz.yml`, also on demand), with a failing input kept as an artifact,
  and every push runs each target on its seeds without Atheris. CONTRIBUTING.md says how to run and replay them.
  The crashes the fuzzing found are fixed (see Fixed).
- `docs/threat-model.md` covers every trust boundary: scanner binaries, public services, the cache folder, user
  inputs, reports and GitHub Actions, as well as VS Code extensions, with the mitigations in the code, what is
  left open, and the open items that could be fixed. SECURITY.md links to it.
- The GitHub Actions workflow audit accepts the SLSA generators referenced by an exact `vX.Y.Z` tag, as OpenSSF
  Scorecard does: they cannot be pinned by SHA.

### Changed
- The SBOM test fixtures are named `*.cdx-fixture.json` and `*.spdx-fixture.json`, so OSV-Scanner (which OpenSSF
  Scorecard runs over the repository) no longer reads their deliberately vulnerable packages as the project's own.
  A test fails if a fixture or example uses a name dependency scanners recognise.
- Dependabot updates GitHub Actions only. The pinned test and lint tools are updated with uv, as CONTRIBUTING.md
  describes, because Dependabot's regenerated `requirements/dev.txt` left out the Windows and Python 3.10 pins.
  Updated to ruff 0.17.3, mypy 2.4.1 and pytest 9.2.0.
- With `--min-severity`, fix dates, KEV, EPSS and exploits are looked up for every finding, not only those shown,
  so such runs make more requests. Findings are looked up most severe first, so lookups that are capped reach
  the severe ones.
- `cli.py` (1,415 lines) is split: `options.py` (the parser and option checks), `scanning.py` (running scanners
  and OSV), `assessment.py` (stages 3 to 5, as named steps) and `gates.py` (`--fail-on`); `cli.py` keeps the
  commands. No behaviour change: 17 fixture runs give identical output before and after, on Python 3.10 and 3.13.
- CI installs the unpacked source archive with `pip install -e .`, which OpenSSF Scorecard accepts as a local
  install, and a test checks that every `pip install` in the workflows is pinned by hash or local.

### Fixed
- Found by the new fuzz harnesses: a JSON answer from a public service nested too deeply stopped the run with a
  traceback (on Python 3.10 at fewer levels than 3.13); the lookup now sees no data, which counts as that source
  failing. A likelihood configuration whose condition `op` or `scale` has the wrong type is refused. An OSV
  advisory with fields of the wrong type (from OSV or a cache entry) is kept and marked as without its details,
  never dropped. More fields of imported Trivy and Grype reports are checked for type before use (a `PURL` or
  `Description` of the wrong type crashed later stages).
- `--min-severity` could turn a failing gate into a pass: it removed findings before KEV, exploits and triage were
  known, and the gates saw only what was left. A finding whose advisory details did not load (no severity), a
  KEV-listed or exploited finding of low severity, or a HIGH one under `--min-severity CRITICAL` with
  `--fail-on high`, no longer counted, and likelihood (`--fail-on-likelihood`) was worked out from what was left.
  The option now only shortens the reports: findings in Act now, malicious ones and those missing their details
  are kept, the gates and likelihood see every finding, and a gate met only by findings left out is named in a
  warning (also under `--quiet`). The per-package rows and verdicts and the VEX files count every finding.
- An OSV batch answer with fewer results than packages asked about read as no vulnerabilities for those left without
  one, so a malicious package could pass `--fail-on malicious`, and a page token that kept repeating made the run
  loop for ever. A short or malformed answer (a result whose vulnerabilities are not a list of objects each with an
  id included), a repeated page token or more than 200 pages for a package are now an OSV failure: a package-list
  run stops (exit 1), and for an image the malicious-package check is marked partial. The Ubuntu fix-date lookup,
  which had the same loop, uses the same checks (a failure leaves those fix dates unknown), and a package listed
  twice is asked about once.
- Malformed input found by fuzzing the parsers no longer stops the run with a Python traceback. Deeply nested
  JSON, fields of the wrong type and text that is not UTF-8 are now input errors (exit 2) in SBOMs (a list field
  of another type is refused, not read as empty), inventories (a purl such as `pkg:a?/b`), decisions files (CSV
  and OpenVEX), renv.lock and imported Trivy and Grype reports, and clear errors (exit 1) in live scanner output,
  govulncheck output, checksums files and likelihood configurations (which also refuse a condition value that is
  not a number). Trivy and Grype reports are checked for the types of the fields oss-intake reads before any of
  them is used. A KEV list with any entry that cannot be read, or an exploit-db index that cannot be read, is
  treated as that source failing; workflow listing entries that cannot be read are skipped; a cached answer
  nested too deeply is ignored.

## [0.15.0] - 2026-11-06

oss-intake checks VS Code extensions: a .vsix before you install it, or everything installed. Each extension is
checked against the VS Code Marketplace's removal list, the packages it ships are scanned, and its own files are
read for warning signs, with nothing in it ever run.

### Added
- VS Code extensions: `--path` takes a `.vsix`, an installed extension's folder, or a whole extensions folder
  (`~/.vscode/extensions`, and the same layout in Cursor, VSCodium and Windsurf). Each extension is checked against
  the VS Code Marketplace's removal list: removed as malware leads the report and counts for `--fail-on malicious`,
  other removals are warnings, and a list that could not be fetched fails the gate rather than passing. The npm
  packages it ships are scanned and checked against OSV as usual, and the report counts the findings for each
  extension; a bundled extension is flagged because its dependencies cannot be seen, and old versions VS Code has
  not deleted yet are marked as not in use. Its own files are read for behaviour indicators, each with the file and
  line: starting with VS Code, native code, starting programs, eval, hidden Unicode (GlassWorm), text-reordering
  characters, long encoded strings, extensions it installs, and an identity that does not match. Nothing in an
  extension is run; a `.vsix` is unpacked with limits and refused if it tries to write outside its folder. The
  command builder offers "A VS Code extension" as a first answer, and the paste box takes a `.vsix` or an
  extensions folder. The threat model (`docs/threat-model.md`) starts with this input.

### Changed
- A `--path` folder that is a VS Code extension, or holds extensions directly inside it (a `package.json` with
  `publisher` and `engines.vscode`), is now checked as extensions instead of as a folder of built files: the
  report has the extensions section, and `--fail-on mismatch` is refused for it as for any folder.

### Fixed
- A folder with no language packages was reported as "No language packages in the image"; the warning now names
  the folder.

## [0.14.0] - 2026-11-05

The command builder is easier for people who do not know the options: paste a link, an install command, a
package, an image or a file name, and it sets up the check, or says why it cannot. Review now says what to have
ready before the run and what to read after it. An admin guide walks through each common check.

### Added
- The command builder starts with "Paste what you were given": a GitHub, npm, PyPI, Maven or Docker Hub link, an
  `npm install`, `pip install` or `docker pull` command, a package, an image or a file name. It says what it
  recognised, fills in the details and a report folder name, and asks one question when it needs to (which kind of
  package, a GitHub project or an image). Several packages in one install command become one check. When it
  cannot set up a check, it says why and what to do instead: a version range or a tag such as `latest` or `next`,
  an image with no tag, a purl type or Maven name the CLI does not take, `package.json` (check the lockfile), a
  file the CLI does not read, a GitHub page that is not a project, or an extension store link. The page looks
  nothing up. Review starts with what the computer needs before the run (with commands to copy) and what to read
  after it. The shell starts on PowerShell on Windows.
- An admin guide (`docs/admin-guide.md`): step by step with the command builder for each common check (a
  container image, a lockfile, a downloaded file, an SBOM or package list, single packages, a project's health,
  a CI gate, re-running with earlier decisions), with a link that opens each example in the builder and what to
  read in the report. The tests check that every link gives the command shown and every label is the builder's.

### Changed
- `--fail-on mismatch` is refused (exit 2) for an image or `--package` run, as it already was for a folder,
  lockfile, SBOM or package list: there is no single file to compare with a registry, so the gate could never
  fail. Before, it passed silently.

### Fixed
- The command builder refused a `--package` value that starts with `.net:` (such as `.net:Newtonsoft.Json@13.0.1`),
  which the CLI accepts.

## [0.13.0] - 2026-11-04

The command builder: answer a few questions, copy the command, and read in plain words what it will check,
contact and send, and when it fails. The project site now follows the releases on PyPI.

### Added
- A command builder on the project site (`site/builder/`): pick the options and copy the command, for bash, zsh
  or PowerShell, with the checks oss-intake makes before it starts (conflicting options, values, required
  options), presets, and a link that carries the command. Its option list is generated from the CLI's parser
  (`scripts/export_options.py`), and its rules and golden commands are tested against the CLI. No third-party
  code, no network requests, and a strict Content Security Policy.
- The command builder opens on guided questions: what you are checking (a dependency list, an image, a file or
  folder, an SBOM or package list, single packages, or a GitHub project), the details for that, and whether you
  want a report or a pass or fail check for CI. "What this command will do" says in plain words what the
  command checks, which services it contacts and what it sends them, when it fails, and what it does not check;
  it describes commands built in "All options" (the full form) too.
- The command builder has a new look: navy and blue, an icon for each choice and each part of the summary,
  numbered steps, and a picture of what leaves your computer (each service, and what it is sent). Icons are
  drawn by the page itself; it still loads nothing from anywhere else.
- The README has a short video of the builder: the guided questions, copying the command, and the report for six
  compromised npm releases (`scripts/record_demo.js` records it again).

### Changed
- The README is a short introduction: what it finds, a 30-second try, the builder video, the inputs, how to
  install and what it does not do. The reference (every option, inputs in detail, release lag, triage,
  decisions, likelihood, limitations, verifying a release and pinning the scanners) moved, unchanged, to
  [docs/guide.md](https://github.com/ntavakol/OSS-Intake/blob/main/docs/guide.md).
- The project site is published when a release is published, from the release tag, so the command builder
  always matches the version on PyPI. The sample report is rebuilt in the release commit, before tagging.
- Without `--as-of`, the assessment date is the local date where oss-intake runs, not the UTC date: a run early
  in the morning in Sydney said the day before. `as_of` in assessment.json, and the timestamps in the VEX files,
  now carry the local UTC offset. Day counts (release age, days a fix has been available, days since a release)
  still count by UTC date, so they do not change with the time zone.
- `--fail-on mismatch` no longer passes when the file was not compared with its registry. A binary, a JAR without
  its Maven details, or a file the registry does not publish now fails with exit 1, as other gates do when their
  check could not run; before, it exited 0. For a folder, lockfile, SBOM, renv.lock or package list, which have
  no single file to compare, the gate is refused before the run (exit 2). A pipeline that used this gate on such
  inputs passed without any comparison: drop the gate there, or point `--path` at the file itself. Image and
  `--package` runs are unchanged.

### Fixed
- The HTML report's "Fix existed before release" tile said "pass --repo" when `--repo` was given. It now says
  why there is no release date: the repository has no GitHub releases, no release matched, or the GitHub
  lookup was skipped or failed.

## [0.12.1] - 2026-11-04

Quality release: each release now carries a signed SBOM of itself, known-bad scanners are refused before they
run, and missing OSV advisory details no longer read as a clean result.

### Added
- Each GitHub release carries a CycloneDX SBOM of itself (`oss-intake-<version>.cdx.json`): oss-intake with the
  wheel's SHA-256, and the runtime dependencies installed from the new hash-pinned `requirements/runtime.txt`,
  written by `scripts/release_sbom.py` (standard library only) and signed with Sigstore like the other files. CI
  builds it on every push and reads it back with oss-intake. The README shows how to verify a release.

### Fixed
- A known-bad scanner release ran once, for `--version`, before it was refused, unless its hash was pinned.
  oss-intake now reads the version from the binary's Go build information first (Trivy and Grype are Go
  programs), so a known-bad release is refused without being run. `oss-intake doctor` does the same.
- When OSV listed an advisory but its details failed to load, the finding was kept with its ID alone and read as
  complete: severity UNKNOWN, "no fix", no warning, and the KEV, EPSS and malicious checks still "checked"
  although the CVE aliases they match on were missing, so `--fail-on kev`, `act`, `critical`, `high` and
  `malicious` could pass. Such findings are now marked ("advisory details could not be loaded from OSV", fix
  "unknown", suggested group Review), the run warns, those checks are partial, and those gates fail with exit 1.
  Findings an assessor set aside do not hold up the KEV and severity gates. A connection error on one advisory's
  details now marks that advisory instead of abandoning the whole OSV lookup.
- A cosign that did not finish within 120 seconds ended `oss-intake verify --cosign-bundle` (and a scan with a
  cosign bundle) with a Python traceback; it is now a verification failure, exit 1.
- The sdist left out `examples/`, so the collector tests could not run from it as `MANIFEST.in` promises. CI now
  runs the test suite from the unpacked sdist.
- A likelihood config file that is not UTF-8, or whose JSON is not an object, gave a Python traceback instead of
  a clear error.

### Changed
- Development: CI also scans the full history for secrets (gitleaks, pinned by SHA-256), fails below 90% test
  coverage and runs mypy on every job. `docs/architecture.md` describes the pipeline, the modules and how to
  extend them, and the functions modules share have docstrings.

## [0.12.0] - 2026-10-31

`--package` checks single package versions with no file and no scanner, the README opens for managers as
well as engineers, and `--fail-on` gates no longer pass when their check did not run.

### Added
- `--package ECOSYSTEM:NAME@VERSION` (repeatable, or a package URL): check one or a few package versions with
  no file and no scanner, as an inventory of those packages, with a one-line verdict per package on the
  console (malicious, known vulnerabilities, known exploited, the version to upgrade to and what it leaves).
  Findings set aside by a decision are not counted as open, a version deps.dev does not know is reported as
  "not found" rather than clean, and a name with a space, an empty part or a second `@` is refused.
- Self-check: a weekly CI workflow (and on changes to the pins) runs oss-intake on its own installed
  dependencies, with `--fail-on malicious,kev,high`, and publishes the summary with the run.
  `scripts/self_inventory.py` turns `pip list --format=json` into the inventory.

### Changed
- README opening rewritten for both managers and engineers: a 30-second demo with `--package`, the
  executive summary, the gaps the tool closes, and a table of every input it accepts.
- Malicious releases are listed first among the packages to act on, ahead of known exploited ones: they are
  removed, not patched.

### Fixed
- `--fail-on kev`, `--fail-on malicious` and `--fail-on act` failed open: when the CISA KEV download failed, the
  OSV lookup failed, or (for `act`) the Metasploit and Nuclei indexes could not be loaded, the gate passed. It now
  fails with exit code 1 and says which check did not run, as `recent`, `unknown-age` and `mismatch` already did.
- A gate whose check is turned off is now refused before anything runs (exit 2), as for the other gates:
  `kev` or `act` with `--offline` or `--no-kev`, `malicious` or `act` without OSV (`--offline`, or `--scanners`
  without osv), and any `--fail-on` with nothing to scan (`--repo` alone). These used to pass.
- A package URL for a scoped npm package with no version (`pkg:npm/@scope/name`) was accepted as if it had one.

## [0.11.1] - 2026-10-31

### Changed
- Neutral example names in the test data, code comments, validation guide and changelog.
- A `NOTICE` file states the copyright holder; it is included in the wheel and sdist with the licence.

## [0.11.0] - 2026-10-30

A Nexus collector and gate, `--fail-on unknown-age`, and download instructions for the collectors.

### Added
- `--fail-on unknown-age`: exit 3 when a language package version has no release date on deps.dev, so it
  could not be checked for being new: a version not indexed yet (likely when it is only hours old, when a
  compromised release does most harm) or one from a registry deps.dev does not cover (RubyGems, CRAN). Distro
  packages and the Go standard library do not count. Opt-in; `recent` is unchanged. Versions that could not be
  looked up (a failed lookup, or over `--release-age-max`) are named in the gate's output even when it trips.
- README: how to download the collectors (not part of the PyPI package) for your version, with SHA-256 sums a
  test keeps in step with the files.
- Nexus collector, `examples/nexus/nexus_sbom.py` (standard library only): lists what Nexus Repository proxies
  have cached as one CycloneDX SBOM per repository (npm, PyPI, Maven, NuGet, RubyGems, Go, Cargo, CRAN), with
  each file's checksums and the date it was cached; with `--state`, what is new since the last run goes to a
  separate folder for a gate, and only `--accept`, run after the gate passes, takes it off that list.
  Credentials come from the environment, never follow a redirect and never go over plain http except to
  localhost; who pulled each package is not copied. `examples/nexus/README.md` has the gate recipe and
  `try-nexus.sh` a throwaway Nexus in Docker to try it on. Tested against a real Nexus Community Edition.
- A replay test of 53 known-vulnerable PyPI and npm versions (`tests/test_recorded_seeds.py`): real OSV answers
  recorded on 30 Oct 2026, run with no network, failing if any expected CVE stops being found.
  `scripts/record_seeds.py` refreshes the recording.

### Fixed
- The new-release check skipped any package named `stdlib` in every ecosystem, not only Go's standard library.
- A scan that found only distro packages reported the new-release check as not run, failing `--fail-on recent`
  with exit 1; there is nothing for it to check, so it passes.
- A deps.dev answer for a version without a release date yet is no longer cached for 30 days.
- The new-release check sent a version with `+` (Go's `+incompatible`) encoded twice, so deps.dev answered
  404 and the version was never checked for being new.

## [0.10.0] - 2026-10-29

Organisation scale: an osquery collector for laptops and servers, parallel lookups, a response cache, and how
many systems each package is on.

### Added
- Large inventories: lookups that can be planned (OSV advisory details, deps.dev fix and release dates, latest
  versions, Ubuntu notices, proof-of-concept lists) are fetched 8 at a time instead of one by one.
- A response cache (`--cache-dir`, default the user cache folder; `--no-cache`): OSV advisory details for a day,
  deps.dev release dates for 30 days, latest versions for a day, proof-of-concept lists for 7 days. Which
  advisories affect a version, KEV, EPSS and the exploit indexes are always fetched fresh. assessment.json
  records the requests made and cache hits under `network`. Only successful answers are kept, never "not
  found"; entries that are not for the URL or are dated in the future are ignored; a cache folder other users
  can write to is not used.
- packages.csv gains `systems`: how many systems (SBOM subjects, or a system or host column) list each package
  version; equally bad packages on more systems rank first. Long host lists are shortened in reports and
  packages.csv, and `package-systems.csv` lists every package and system pair ("which hosts run X").
- `--release-age-max N` (default 400) sets how many release dates are looked up, counted after duplicates
  across hosts are merged.

### Changed
- A package version with no release date on deps.dev (not indexed yet, or not public) is now named in a
  warning as not checked for being new, rather than passing silently.
- An inventory column named like a column oss-intake fills in (`systems`, `findings`, `group`...) is refused
  with the name, instead of overwriting it in packages.csv.
- When several advisory lookups in a row fail, the rest are not attempted, so an unreachable service fails the
  run in seconds rather than one timeout per advisory.
- Package inventories may hold 500,000 rows (was 50,000), as many as SBOM components; a test runs 100,000 rows
  (5,000 versions on 20 hosts) in seconds.
- Proof-of-concept lookups are capped at 1,000 per run (was 300), now that they run in parallel and are cached.
- osquery collector, `examples/osquery/osquery_sbom.py` (standard library only): turns osquery's package tables
  into one CycloneDX SBOM per host, from a local `osqueryi` run (with `--dir` for venvs and project folders),
  from osquery snapshot logs (`osqueryd.snapshots.log` with any pack delimiter, Fleet or any log pipeline; both
  snapshot forms; one SBOM per host, latest snapshot of each query) or from a saved JSON object. deb and rpm packages carry the distro, epoch and source package
  (including dpkg's `source (version)` form); half-installed debs are kept; Python packages the distro
  installed are left to its deb or rpm package where that package is checked; home folders are shortened to
  `~` (Linux, macOS, Windows forms). Homebrew, Chocolatey, the operating system and Debian
  derivatives are written without a purl and listed as not checked with the reason. `oss-intake-pack.conf`
  holds the queries as a daily snapshot pack.
- SBOM input reads two component properties: `oss-intake:not-checked` (the reason a component without a purl
  cannot be checked) and `oss-intake:label:<key>` (a label such as `location`; names of columns oss-intake
  fills in are refused).

## [0.9.0] - 2026-10-28

SBOM input: CycloneDX and SPDX, including OS packages, wherever an inventory CSV worked.

### Added
- `--path` takes a CycloneDX (1.2 to 1.7) or SPDX (2.2, 2.3) JSON SBOM, or a folder of them (subfolders
  included, as an S3 sync leaves them; notes such as a README are allowed, but a folder that also holds a
  lockfile, CSV or YAML file is scanned as an application folder), recognised by content; GitHub's
  dependency-graph export and Amazon Inspector's SPDX (which describes every package) are read as they are. A
  folder mixing SBOMs with other JSON files is refused with their names. It is checked like a package inventory:
  packages.csv, executive summary, upgrade comparison, new-release check, decisions, `--fail-on`.
- OS packages (deb, rpm, apk, and `dpkg` as some tools write it) are checked in OSV under the distro's ecosystem
  and release (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, Wolfi, Chainguard) and by source package
  (`libssl3t64` is looked up as `openssl`), from Syft's `upstream` qualifier or Trivy's source properties, and
  fixes are compared with the source package's version (`cpp` 4:13.2.0 is built from `gcc-defaults` 1.214);
  packages.csv shows the fix as a version of the source (`gcc-defaults 1.214ubuntu2`) and the distro release in
  the ecosystem column (`deb (ubuntu-24.04)`).
  The distro release is part of a package's identity, so the same version in two releases is checked twice. A
  package type that does not match its distro label (an Alpine file system inside an Ubuntu host) is not checked.
  Per-CVE distro records are counted once: a grouped notice (USN, DSA) is dropped only when every CVE it names is
  also returned on its own. Their CVE is used for KEV, EPSS and exploit lookups; multi-CVE notices (Rocky,
  AlmaLinux) keep their own ID and are not matched against KEV or EPSS.
- Components that cannot be checked (no package URL, a version range, an OS release the SBOM does not state, a
  distro OSV has no data for such as Amazon Linux, or Red Hat's per-stream ecosystems) are listed in a "not
  checked" section and warning with the reason, never counted as clean.
- Labels from the SBOM (`system` from its subject, `supplier` from each component) and `--label key=value` for
  inventories and SBOMs, which fills in a label a package does not already have (and says so when every package
  already has it); names of columns oss-intake fills in are refused.
- `examples/sbom`: recipes for Amazon Inspector, Syft, Trivy and the GitHub dependency graph of an organisation.
  The weekly re-scan workflow takes an SBOM file or folder through `INVENTORY`.
- The report's scope shows the input format, e.g. "CycloneDX 1.7 (3 files)".

### Fixed
- Debian and Ubuntu version ordering: a tilde sorts first (`2.4.62-1~deb12u2` is older than `2.4.62-1`) and a
  rebuild suffix is newer (`1.2-3+b1` is newer than `1.2-3`); percent-encoded versions from package URLs
  (`1%3A2.39`) are decoded, and an epoch no longer reads as a major upgrade.
- Percent-encoded version ranges in package URLs (`%5E4.17.0`) are recognised as ranges, not queried as versions.

## [0.8.0] - 2026-10-26

Scanner signatures that can actually pass, hardening against hostile input, and a weekly re-scan workflow.

### Added
- `--trivy-archive`/`--grype-archive` and `--trivy-checksums`/`--grype-checksums`: before the scanner runs,
  cosign checks the release's Sigstore bundle on the checksums file (or the archive), the checksums file must list
  the archive's SHA-256 (matched by name, or by hash when the archive was saved under another name), and the
  executable must be byte-for-byte the one inside the archive. An archive with neither a checksums file nor a
  bundle is compared but noted as unanchored.
- `--govulncheck-sha256` (checked before govulncheck runs) and `--govulncheck-version`. The Docker or crane
  executable used to copy binaries out of an image is recorded with its SHA-256 in assessment.json.
- `examples/scheduled-rescan`: a GitHub workflow that re-scans an inventory weekly, carries decisions forward,
  keeps the reports as an artifact (also when a run fails) and opens an issue listing the Act now findings no
  decision has set aside and releases under a week old. A fingerprint in the issue title means the same list is
  reported once while its issue is open. It needs only `contents: read` and `issues: write` and never commits.
- A warning when `--sbom`, `--trivy-arg`/`--grype-arg`, `--image-src`, `--release-tag`, a scanner pin for a
  scanner that does not run, or a govulncheck option without `--reachability` would have no effect.

### Changed
- `--trivy-cosign-bundle` and `--grype-cosign-bundle` need the matching `--*-archive` (B10). Trivy signs its
  release archives and checksums file and Grype only its checksums file; neither signs the extracted executable,
  so a bundle checked against the executable could never pass on a real release (confirmed on Trivy 0.76.1).
- Option abbreviations are refused (`--offlin` no longer means `--offline`), and `--top`, `--timeout`,
  `--grace-days` and `--unshipped-days` are range checked before any work.

### Fixed
- A `.tar.gz` or `.zip` without PKG-INFO (`apache-tomcat-9.0.98.tar.gz`) was looked up on PyPI and reported as
  not published; it is now unsupported (B20).
- A missing scanner left an empty output folder behind (B24).

### Security
- pom.properties and package.json larger than 1 MB are never read; a small archive could inflate to gigabytes in
  memory (S2).
- `packages.csv` header cells and values joined with `;`, `,` or a tab are guarded against spreadsheet formulas,
  not only a leading `=` (signed numbers such as `-1` are left alone), and reading findings.csv back undoes the
  guard exactly, even for notes that already contain a quote before `=` (S3, S4).
- summary.md escapes Markdown and HTML in every line built from data (title, headings, paragraphs, lists and
  tables), so a package name, tag or advisory title cannot add links, images or raw HTML (S5).
- Registry identities read from inside an artifact must be valid coordinates (no path segments or `..`) and are
  URL-quoted, so a tampered file cannot steer the checksum lookup to another package (S6).
- Advisory text and workflow files are length-capped before pattern matching, which could take seconds on crafted
  input (S7).
- Unreadable archives no longer crash the run, and the temporary copy of an artifact is always removed (S8).
- govulncheck is pinned like Trivy and Grype (S9).

## [0.7.0] - 2026-10-26

Decisions and versions you can trust, a check for brand-new releases, and a CI gate.

### Added
- New-release check: every language package version the run knows about (inventory entries, or the image's or
  lockfile's package list) is looked up on deps.dev, and versions published fewer than `--release-age-days` ago
  (default 7; `0` turns it off) are flagged in a warning, a "New releases" tile and section, the executive summary,
  and `packages.csv` (new `published` and `new_release` columns). Compromised releases are usually live for hours
  or days before they are pulled and before any advisory exists. Up to 400 lookups per run.
- `--fail-on` for CI: exit 3 when any of `malicious`, `kev`, `act`, `critical`, `high`, `recent` or `mismatch` is
  found, naming which. Findings set aside by evidence or an assessor decision do not count; malicious packages
  always do. A gate whose check is turned off (`--offline`, `--release-age-days 0`, `--no-registry-check`) is
  refused, and one whose check could not run fully (deps.dev errors, no package list) exits 1 rather than pass.
- findings.csv column `triage_justification` (optional OpenVEX justification), so decisions survive
  findings.csv to OpenVEX and back unchanged.
- Issue templates; security reports are pointed to private advisories.

### Changed
- **Breaking for existing findings.csv files:** `mitigated` in `triage_status` now means not affected with the
  justification `inline_mitigations_already_exist` (CycloneDX `protected_by_mitigating_control`), not fixed: a
  compensating control is not a fix. A `mitigated` row now needs `triage_notes`; one without stops the run
  (exit 2), where 0.6 read it as `fixed`. Rows already saved as `fixed` are unchanged.
- A decision for another version of a finding that is still present is no longer listed as resolved.
- An inventory's "upgrade to" is the lowest listed fix that is fixed for every finding on its release line.
- PyPI metadata: current summary, Python 3.10 to 3.13 classifiers, Documentation and Sample report links. CI also
  runs Python 3.11 and 3.12.

### Fixed
- Two decisions for one vulnerability in one package at two versions overwrote each other; the one for the
  installed version now wins (B3).
- The tool could not read back its own openvex.json for OS packages (`pkg:deb/ubuntu/libc6` loaded as package
  `ubuntu/libc6`); the distro namespace is dropped, the epoch qualifier read, and encoded versions decoded
  (`7.88.1-10%2Bdeb12u14`) (B4).
- Notes starting with `-`, `=`, `+` or `@` gained a quote, and multi-line notes were flattened, after a round trip
  (B18, B21).
- OSV commit hashes from GIT ranges could become the fix and "upgrade to" version (B5).
- Letter-patched versions sorted wrong (OpenSSL `1.1.1m` below `1.1.1l`), so their fixes were missed; OpenSSL's
  letters past z (`0.9.8za` to `0.9.8zh`) sort after `z`, and PEP 440 pre-releases such as `1.0a` stay before
  `1.0` (B6).
- "Upgrade to at least" could name a version that still had a vulnerability fixed on another release line (B7).
- PyPI names in an inventory `purl` column were not normalised, so OSV's fixes never matched (B8).
- The same Go fix appeared twice when sources disagreed on the `v` prefix (B19).
- The sdist now contains the test fixtures, so its tests run (B11).
- A malformed pinned hash (`--trivy-sha256`, `--grype-sha256`, `verify --sha256`) is an input error, exit 2 (B16).
- Placeholder versions such as `4.x`, `4.1.X` and `31.+` are refused in an inventory (B17).

## [0.6.1] - 2026-10-26

Fixes from the 0.6.0 review: no report may look cleaner than the checks behind it.

### Fixed
- Sources that did not run (CISA KEV, exploit indexes, EPSS, OSV malicious package data) were shown as green
  zeros, and Routine reasons said "no exploit indexed, EPSS below 0.1" even with `--offline`. They now show as
  "not checked" with the reason, Routine reasons name only the checks that ran, a warning says a zero means not
  checked, and the summary line adds `not_checked=`. Fix-date coverage no longer blames an ecosystem when dates
  were not looked up.
- A wrong or empty file given to `--from-trivy-json` or `--from-grype-json` (for example Grype JSON as Trivy, or
  `{}`) gave `findings=0` and exit 0. It is now refused with exit 2, saying what the file looks like (an SBOM is
  named as such). UTF-16 files, as Windows PowerShell 5.1 redirection writes them, are read. An imported Trivy or
  Grype report for a different image than `--image` (another repository, tag or digest) gives a warning.
- An `renv.lock` scan whose OSV lookup failed reported green zeros and exit 0; with OSV its only source, it now
  stops with exit 1, as does an inventory (previously exit 2 there).
- An impossible date (`--as-of 2026-02-30`, or one in scanner, API or Debian and Go release data) crashed the
  run; it is now a usage error, or skipped in data.
- `verify` printed `OK sha256` and then failed on a missing `--cosign-identity`; all options are checked first.

### Security
- With `--trivy-sha256` or `--grype-sha256`, the scanner's hash (and cosign signature, if given) is checked
  before the binary is executed at all; previously its `--version` ran first. Cosign now runs once per scanner,
  not twice. `doctor` records the hash before
  running `--version` and notes that the binary was not verified.

## [0.6.0] - 2026-10-26

Checks that a downloaded artifact is the published one, a one-page summary for an inventory, and VEX for
Dependency-Track.

### Added
- CycloneDX 1.6 VEX export (`vex.cdx.json`) beside openvex.json whenever decisions apply, for Dependency-Track:
  not_affected, affected, fixed and under_investigation map to not_affected, exploitable, resolved and in_triage,
  with justifications where CycloneDX has an equivalent. Validated against the CycloneDX 1.6 JSON schema.
- Executive summary for inventories (`executive-summary.html`): packages checked; how many need action now, have
  critical vulnerabilities, or have had no release for over a year (from the latest release's date on
  deps.dev); the top ten packages to act on, with the action; totals by owner; known vulnerabilities now, at the
  minimum fixes and at the latest releases; and, with `--decisions` from the previous run's findings.csv, new
  findings and findings no longer present.
- Artifact integrity for `--path`: a JAR, WAR or EAR, a Python wheel or sdist, or an npm `.tgz` is compared with
  the checksum its registry publishes for that version (Maven Central via the archive's pom.properties, PyPI,
  npm). A mismatch leads the report with a warning, a "Registry checksum" tile and a red header; the result is
  also in the scope table and assessment.json. `--no-registry-check` skips it.

## [0.5.0] - 2026-10-26

Assess once, not every run: assessor decisions carry over between runs and export as OpenVEX.

### Added
- `--decisions FILE` reads the assessor's decisions from an earlier findings.csv (`triage_status`,
  `triage_notes`, `triage_reachable`) or an OpenVEX document, and applies each to the same vulnerability in the
  same package. `not_affected` and `fixed` set the finding aside with the note as the reason; `affected` and
  `under_investigation` keep the group and add the note. Decisions made for another installed version are marked
  for review, decisions whose vulnerability is gone are listed as resolved, and a malicious package is never set
  aside. Decisions are validated before anything is scanned.
- findings.csv comes out with the decisions filled in, plus `triage_decided_version`, so it feeds the next run.
- `openvex.json` (OpenVEX v0.2.0) is written whenever decisions apply, for Grype or Trivy (`--vex`).
- "Assessor decisions" section in the HTML and Markdown reports, and an "assessor:" marker on decided findings.

### Fixed
- README: the example output, likelihood rules (the malicious-package rule was missing) and metric list are now
  generated from the code by `scripts/readme_sync.py`, and tests fail if they drift. Eight `scan` options and the
  `verify` options were undocumented.
- With `--as-of` before a fix was published, "days a fix has been available" was negative; it is now 0.

## [0.4.0] - 2026-10-26

Is upgrading worth it? Package inventories now compare the installed version with the minimum fix and the latest
release.

### Added
- Upgrade comparison for package inventories: for each package, what is still known to affect the minimum fix
  version (one batched OSV query) and the latest release on deps.dev, and whether either upgrade crosses a major
  version (or a minor version below 1.0). Shown in the Packages section and in packages.csv (`upgrade_left`,
  `upgrade_major`, `latest`, `latest_left`, `latest_major`), with a summary of how many packages the minimum fix
  clears completely.
- `--no-latest` skips the latest-release lookup (one request per package) for faster runs or a current-state
  view; the minimum fix is still checked.
- "Latest release" is the latest stable release: pre-releases (alpha, beta, rc, milestone, snapshot, dev) are
  never suggested, even where deps.dev marks one as the default (log4j-core 3.0.0-beta3). Malicious packages
  also show the latest release, as the clean version to move to.

### Fixed
- Go fix versions from OSV now carry the `v` prefix (`v0.60.0`), matching Go and the installed version.

## [0.3.0] - 2026-10-26

Check the open source an organisation already uses: pass a package inventory instead of an image.

### Added
- Package inventory input: `--path packages.csv` with `ecosystem,name,version` or `purl` columns, exported from a
  package repository (Artifactory, Nexus) or a spreadsheet. Any other column (owner, system, team) is carried
  through as a label. Every row is validated first; invalid rows stop the run with row numbers before anything
  is looked up. Packages are checked against OSV only, so no scanner is needed, and malicious releases are
  flagged as well as vulnerable ones.
- `packages.csv` output for inventories: every package, worst first, with findings, malicious and KEV flags, the
  lowest version that fixes every listed vulnerability with a fix, and its label columns. The HTML and Markdown
  reports gain a Packages section, and the HTML report a "Packages checked" tile.
- `labels` column in findings.csv.
- `examples/inventory/packages.sample.csv`.
- Project site on GitHub Pages with the compromised-npm sample report, README screenshots
  (`scripts/screenshots.py`) and a quickstart.

### Fixed
- An unreadable `renv.lock` or inventory now ends with a clear error instead of a traceback.
- README links are absolute, so they work on PyPI.

## [0.2.4] - 2026-10-26

Malicious packages are now the first thing a report shows.

### Changed
- HTML and Markdown reports show Warnings straight after the summary, not at the end: a malicious package or a
  missing input changes how everything below should be read.
- The HTML report has a "Malicious packages" tile and a red header stripe when any package is malware.
- "Known malicious packages" counts packages, not findings (one package can have several advisories).

### Fixed
- The malicious-package warning listed only five packages and ended in four dots; it now lists up to ten.

### Added
- `examples/compromised-npm/`: a lockfile with six well-known compromised npm releases (chalk, debug,
  @ctrl/tinycolor, ua-parser-js, event-stream, flatmap-stream) and a script that rebuilds the sample report.

## [0.2.3] - 2026-10-26

Compromised releases of trusted packages are now flagged reliably. Found by scanning a lockfile with the
well-known compromised versions of chalk, debug, @ctrl/tinycolor, ua-parser-js and event-stream.

### Fixed
- Malware advisories without an OpenSSF `MAL-` entry were treated as ordinary vulnerabilities: ua-parser-js 0.7.29
  (hijacked in 2021) landed in Routine and event-stream 3.3.6 in Review. Advisories classed as embedded malicious
  code (CWE-506) now mark the package version as malicious (Act now, likelihood 5, warning).
- npm scoped packages: OSV results named `%40ctrl/tinycolor` did not match `@ctrl/tinycolor` from Trivy and
  Grype, so the malicious flag did not reach every finding on the package. Names are now decoded.
- An OSV `MAL-` entry and the GitHub advisory it aliases (GHSA) appeared as two findings for the same release.
  Findings now merge on a shared GHSA ID when there is no CVE.

### Added
- `cwes` column in findings.csv (CWE IDs from Trivy and OSV).

## [0.2.2] - 2026-10-26

Report fixes found by scanning a plain requirements.txt with the PyPI release.

### Fixed
- findings.csv is now always written. The reports point to it for the full list and the triage columns, but
  `--formats html,md` used to leave it out.
- Without a release date, the "Fix existed before release" tile showed a green 0, which read as good news. It now
  shows n/a and says to pass --repo or --release-date.
- Without --repo, Project health was a table of n/a values. It is now one line saying what --repo adds.
- Advisory conditions: sentences that describe how a flaw works ("... is used to recompute ...") are no longer
  quoted as conditions, so those findings stay in Routine. A leading affected-version clause ("In Django 3.2
  before 3.2.19, ...") is dropped and Markdown links keep only their text.
- The plan line no longer prints image-only settings (image source, platform) for --path scans.

## [0.2.1] - 2026-10-25

First release published to PyPI (`pipx install oss-intake`), built and signed in GitHub Actions. The repository
now runs OpenSSF Scorecard and CodeQL on itself. No change to assessments.

### Added
- The repository runs OpenSSF Scorecard on itself (published results and a README badge) and CodeQL static
  analysis, both with every action pinned by commit SHA and least-privilege permissions.
- Release workflow: a published GitHub release builds the package with hash-pinned tools, publishes it to PyPI
  through trusted publishing (no stored token, with provenance attestations), and attaches Sigstore signatures
  to the release. `pipx install oss-intake` from the first release that runs it.

### Changed
- Package metadata: SPDX licence expression, project links, author. Builds no longer show setuptools
  deprecation warnings.

## [0.2.0] - 2026-10-25

From a vulnerability list to a triaged assessment. Findings are grouped into a suggested reading order (Act
now, Review, Check conditions, Routine, Set aside) with reasons; JARs, binaries and lockfiles can be assessed
without an image; known malicious packages are flagged; and Go binaries can be checked for reachability with
govulncheck. Validated on log4j-core 2.14.1 (Log4Shell in Act now), flatmap-stream 0.1.1 (malicious) and
redis 7.4.1 (121 of 124 Go standard library findings not reachable).

### Added
- `--path`: assess a JAR, WAR, EAR or binary (Trivy `rootfs`, Grype `dir:`), a folder of built artifacts, a
  dependency lockfile the scanners understand (Trivy `fs`), or an R `renv.lock`, read by oss-intake and checked
  against OSV's CRAN advisories. A version in an artifact's file name is tried as the release tag. Single files
  are copied into an empty temporary folder so the scanners see only that file.
- Known malicious packages: findings listed in the OpenSSF malicious packages database (OSV `MAL-` IDs) are
  marked MALICIOUS, placed in Act now, raise a warning naming the packages, trigger likelihood level 5, and are
  kept whatever `--min-severity` says (these entries often carry no severity).
  Every other finding on the same package version is marked too, since GitHub and other advisories for the same
  malware often do not list the `MAL-` ID (seen on flatmap-stream 0.1.1, the 2018 event-stream incident).
- Suggested triage: every finding gets a group and a one-line reason (`suggested_group`, `suggested_reason` in
  findings.csv), and the reports open with a triage table. Act now: CISA KEV or a ready-to-use exploit. Review:
  an Exploit-DB exploit, EPSS 0.1 or more, or a critical whose advisory states no conditions. Check conditions:
  the advisory says when it applies. Routine: none of these. Set aside: only with evidence (kernel header
  package, or already fixed apart from a build label). Top findings are ordered by group. A reading order, not a
  risk rating.

- `--reachability` (opt-in): Go binaries are checked with govulncheck in binary mode, an external executable
  the user installs. Findings whose vulnerable functions are not in any binary they were seen in are marked "not
  reachable" and set aside in triage, with the govulncheck ID; those whose function is present are marked
  "reachable" and reviewed. Image binaries are copied out with Docker or crane. Lag and likelihood do not change.
  On redis 7.4.1, 121 of 124 Go standard library findings (all in gosu) were shown not reachable.
- Proof-of-concept lookups, which are capped per scan, are no longer spent on findings already set aside on
  evidence; the bulk exploit sources still cover them.

### Changed
- The HTML findings table shows severity and CVSS in one column, to fit the new Group column.

## [0.1.9] - 2026-10-25

Public exploit availability and the advisory's own conditions for each finding. Checked against live
Metasploit, Nuclei and GitHub proof-of-concept data (Log4Shell, Spring4Shell, PAN-OS and ActiveMQ come back
weaponised) and on a Spring Boot application image.

### Added
- Public exploit availability per finding, as the strongest evidence found: known exploited (CISA KEV),
  weaponised (a Metasploit exploit or auxiliary module, or a Nuclei template), public (Exploit-DB), proof of
  concept (GitHub repositories indexed by nomi-sec/PoC-in-GitHub, forks not counted), or none indexed. When a
  source cannot be loaded the level is "not checked", never "none". `exploit_level` and `exploit_refs` columns
  in findings.csv, an Exploit column in the reports, and `--no-exploits` to skip it. About 25 MB is downloaded
  per scan; proof-of-concept files only for findings with no stronger evidence, capped at 300. Proof-of-concept
  hits list the repositories (name and stars), because some are not exploits at all: on one test image the
  only hit for a CVE was a rating-checker tool. Findings without a CVE ID are marked "no CVE ID".
- Two default likelihood rules: a ready-to-use exploit (Metasploit or Nuclei) on a finding with a fix gives
  level 4; an Exploit-DB entry gives level 3. Proofs of concept alone do not change the likelihood.
- Advisory conditions: the advisory's own "affected only if" sentences, quoted verbatim in a `conditions`
  column and shown on hover in the HTML report (an "if" marker beside the ID). For example CVE-2026-47884
  applies only with XsltView, a "/**" mapping and no explicit view name. The tool does not judge whether the
  conditions hold.

## [0.1.8] - 2026-10-25

CVSS version and source on every score, with v4 used only when no v3 score exists. On a Spring Boot
application image it showed the 9.8 scores on three Spring CVEs came from GHSA, while Spring itself rates
them Medium or Low.

### Added
- CVSS provenance: findings.csv has `cvss_version` and `cvss_source` (nvd, ghsa, redhat, debian...), the Markdown
  top findings show them next to the score, and the HTML report shows them on hover.
- CVSS v4 scores (from Trivy and Grype) are used when no source gives a v3 score, marked "v4" in the reports. A v3
  score always takes precedence; the two scales are not comparable. OSV publishes vectors only, and v4 needs the
  full lookup tables to score, so OSV contributes v3 only.

### Changed
- Trivy's CVSS is now the highest v3 score across the sources it lists, not the score from the source of its
  severity rating, so the report's "highest across sources" holds for every finding. Where a distro rates a CVE
  lower than NVD, the severity column keeps the distro rating and the CVSS source shows where the score came from.

### Fixed
- `target` listed both the outer archive (Grype: `/opt/app/app.jar`) and the JAR inside it
  (Trivy: `opt/app/app.jar/BOOT-INF/lib/...`); only the more specific path is kept now.

## [0.1.7] - 2026-10-25

Ubuntu fixes dated from Launchpad, and a more accurate CI hygiene check. mongo 7.0.14 (Ubuntu 22.04):
every fixable finding dated (Ubuntu 326/326, Go standard library 196/196, Go modules 28/28).

### Added
- Ubuntu fix dates from Launchpad's publishing history when no Ubuntu Security Notice matched: the earliest
  publication of the exact fixed version to the image's release in the Release, Security or Updates pocket.
  On mongo 7.0.14 (Ubuntu 22.04) the probe found every sampled undated fix, most in the Security pocket.

### Changed
- CI hygiene: `pull_request_target` is now reported separately from the risky case, a workflow that also checks
  out the pull request's code. The trigger alone (labelling, commenting) is common and safe, and was presented as
  a concern (seen on Jenkins, whose three such workflows check out no PR code).
- The `target` column in findings.csv lists every location a merged finding was seen in, `;`-separated, instead
  of only the first (for example one Go CVE in each of MongoDB's tool binaries).
- The OSV Ubuntu notice warning says how many lookups failed and whether Launchpad covered them.

## [0.1.6] - 2026-10-25

New HTML report layout with CVSS, and Go standard library fix dates. Validated on redis 7.4.1, traefik v3.1.6,
Keycloak 26.0.5 and mongo 7.0.14: Go standard library coverage 0% to 100% on all three Go images.

### Added
- Go standard library fix dates from the Go release history (go.dev/doc/devel/release), one fetch for all
  versions. Trivy (`v1.22.7`) and Grype (`go1.22.7`) version forms are both handled. In validation the standard
  library was the largest undated group on Go-based images (redis 64, traefik 61, mongo 130 HIGH+ findings).
- `scripts/validate_images.py` also writes report.html for each image.

### Changed
- New HTML report layout: summary tiles, a severity bar, severity pills, and colour-coded values with fixed
  thresholds (days a fix has been available, CVSS, EPSS, Scorecard, fix-date coverage, CI hygiene), light and
  dark mode, and a print style. Still one self-contained file with no scripts.
- The top findings table shows the CVSS v3 base score, in the HTML and Markdown reports.

### Fixed
- Go standard library findings from Trivy (`v1.18.2`) and Grype (`go1.18.2`) for the same binary were not merged,
  so they appeared twice and inflated the Grype-only count (seen on mongo:7.0.14).
- When the image build date stands in for a release, the scope line now says so plainly instead of
  "(image build date) (date), from image build date".

## [0.1.5] - 2026-10-25

Debian fixes without a security advisory are now dated. Nextcloud 31.0.9 (Debian 13): Debian fix date coverage
1,774 of 1,779 (100%), 673 of them from point releases.

### Added
- Debian fixes that shipped without a DSA or DLA are dated from the point release that included the exact fixed
  version, read from the suite's ChangeLog on deb.debian.org. Fixes still in proposed-updates stay undated, with a
  note. On Nextcloud 31.0.9 (Debian 13) most undated Debian fixes were of this kind.
- Debian findings are also matched to an advisory by exact fixed version when the scanner reports no advisory ID,
  or the advisory does not list that CVE.

### Fixed
- `scripts/validate_images.py` stops with a clear message when run with a Python that does not have oss-intake
  installed, instead of reporting every image as failed with no error.

## [0.1.4] - 2026-10-24

Alpine fix dates, and a version comparison fix that affected every distro image.
Node-RED 4.1.0 (Alpine 3.22): Alpine fix date coverage 0% to 86%.

### Added
- Alpine fix dates from the aports commit history (GitHub mirror): the earliest commit on the image's release
  branch that names the CVE, or the fixed version for a new upstream release. Rebuilds of the same version
  (`-r1` and up) need the CVE or exact version in the commit, otherwise they stay unknown.

### Fixed
- Package revisions were compared as part of the version, so Alpine `2.41-r9` sorted above `2.41.6-r0`
  (and Debian `2.41-9` above `2.41.6-1`, RPM likewise), and real fixes were flagged as "no newer fix".
  The upstream version is now compared first, then the revision.
- When the local container engine cannot export an image, the error suggests `--image-src remote`.
- Grype-only OS findings now keep the distro release and source package, so they can be dated.

## [0.1.3] - 2026-10-24

Validated on six more images (UBI 9.6, python:3.13-slim, Superset 5.0.0, rocker/r-ver 4.5.1, Node-RED 4.1.0,
Nextcloud 31.0.9). Most important change: kernel CVEs on kernel header packages no longer drive the likelihood.

### Added
- `scripts/validate_images.py` and `scripts/validate-images.txt`: scan a list of public images and write one
  summary table, for validating changes against real data.
- PHP Composer fix dates from Packagist release times.
- Release tags with a prefix (`R4.5.1`, `server-31.0.9`) match an image tag on the version number, when
  exactly one release carries it.
- The likelihood section names the findings behind it (KEV and highest EPSS), with the component and which
  scanner found them, so a reader can see when a bundled runtime (for example Chrome found by Grype in a
  binary) rather than the project's own code drives the rating.
- Distro advisory IDs from Grype matches are kept, so Grype-only OS findings can be dated.

### Fixed
- Kernel CVEs matched to kernel header packages (`linux-libc-dev`, `kernel-headers`, `linux-headers-*`) drove
  the likelihood to "almost certain" on images where they cannot apply: containers run on the host's kernel.
  They are now kept in findings.csv with a note but excluded from lag and likelihood
  (`--include-kernel-headers` restores the old behaviour).
- The unshipped metric showed 0 for releases that are not the project's latest; it is now n/a, and no longer
  lowers likelihood confidence, since it does not apply.

## [0.1.2] - 2026-10-24

Red Hat family fix dates and an image build date fallback for projects without matching GitHub releases.

### Added
- Red Hat family fix dates (RHEL, UBI) from the RHSA advisories Trivy reports, dated from Red Hat's CSAF
  documents. Amazon Linux gets its own coverage row; Trivy reports no ALAS IDs, so it stays unknown.
- When no GitHub release matches and `--release-date` is not given, the image's build date (OCI config
  `created`) is used as the release date for lag metrics, labelled as such. `--no-image-date` disables it.

## [0.1.1] - 2026-10-22

Fix date coverage for Ubuntu and Debian images, EPSS, and a CI hygiene audit of the assessed project.

### Added
- Fix date coverage table per ecosystem in every report (and `coverage` in assessment.json), with the reason
  when an ecosystem has no date source, so readers can see how far to trust the lag numbers.
- Regression tests on trimmed real scan output from public images, and `scripts/extract_regression_fixture.py`
  to produce them.
- Ubuntu fix dates from Ubuntu Security Notices in OSV, matched strictly on CVE, release, source package and
  fixed version. Trivy source package fields (`SrcName`, `SrcVersion`, `SrcRelease`) are now kept.
- EPSS exploit probability per CVE (FIRST API, `epss` and `epss_percentile` columns, `--no-epss`), with default
  likelihood rules at level 4 (EPSS 0.5 or more on a finding with a fix) and level 3 (0.1 or more).
- Audit of the target project's GitHub Actions workflows: unpinned actions, known-bad action versions
  (`trivy-action` below 0.35.0, `setup-trivy` below 0.2.6), missing or write-all permissions, and
  `pull_request_target` triggers. Reported only; it does not change the likelihood. `--no-workflows` to skip.

## [0.1.0] - 2026-10-22

First release. Validated against five public images on macOS (a Spring Boot application, Grafana, Jenkins,
nginx and an R image on Ubuntu), and on Windows.

### Added
- `scan` (default command): Trivy, optional Grype cross-check, and OSV queries for container images.
- Merged findings with per-source attribution and severities.
- Release-lag metrics based on fixed-version publication dates from deps.dev.
- Project health from GitHub releases and the OpenSSF Scorecard API; CISA KEV flagging.
- Optional, configurable 5x5 likelihood heuristic and `--fail-on-likelihood` for pipelines.
- CSV, Markdown, JSON and self-contained HTML reports; raw scanner output kept as evidence.
- Scanner integrity: version pinning, known-bad list (Trivy 0.69.4 to 0.69.6, CVE-2026-33634), SHA-256 and
  optional cosign verification.
- `doctor` and `verify` commands.
- Import of existing Trivy and Grype JSON reports.
- `python -m oss_intake` entry point for environments where the console script is not on PATH.
- `--grace-days` (default 14): fixes published just before a release are no longer counted as missed.
- Forward-looking "unshipped" metric (`--unshipped-days`, default 90) and matching likelihood rules at levels 3
  and 4, so fixes that accumulate after a release with no newer release raise the suggestion.
- `note` column in findings.csv.
- `--platform` (default `linux/amd64`) passed to both scanners so they scan the same image variant.
- Fix dates for Debian packages from the DSA and DLA advisories Trivy reports, dated from the Debian security
  tracker's advisory lists (OSV as fallback; it lacks recent DLAs). The `fix_date_source` column shows where
  each date came from. Ubuntu and Alpine stay unknown for now.
- GitHub release dates as a fallback fix date for Go modules hosted on GitHub that deps.dev does not index.
- The likelihood section says when the scanned release is not the project's latest.
- Likelihood confidence (normal or low) with reasons, shown in the summary and on the CLI.

### Fixed during pre-release testing
- Build labels such as `.jre11` made a version sort below its unlabelled form, so the nearest fix could be
  taken from the wrong major version.
- Findings where the installed version equals a listed fix apart from a build label are flagged as likely
  already fixed and excluded from lag.
- The "no release date" warning now gives the actual reason (for example `--offline`).
- Go fix versions were looked up on deps.dev without the required leading `v`, so no Go fix dates were found.
- An unmatched image tag no longer falls back to the latest release date, which overstated lag. Variant
  suffixes such as `-jdk21` and `-alpine` are now stripped when matching release tags.
- Grype ran with `-q`, which hid its error messages.
- Release tags older than the newest 100 releases were not found (seen with Grafana); each candidate tag is now
  looked up directly.
- Likelihood confidence is no longer reported as low when the top level (KEV) fired, since missing evidence
  could only have hidden a higher level.
- The OSV warning for OS-only images no longer suggests a misconfiguration.
- Go modules at v2+ without a `/vN` path (Grafana, Tempo) are retried on deps.dev as `+incompatible` versions.
- Version comparison treated unrecognised suffixes as pre-releases, so Debian security updates
  (`10.42-1+deb12u1`) sorted below the original version (`10.42-1`).
- When no listed fix is newer than the installed version, the finding is flagged for review instead of taking
  its date from an older version.

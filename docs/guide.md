# oss-intake guide

The reference for the engineers who run oss-intake: installing it and the scanners, every option, the inputs it
reads, and how its numbers are worked out. The [README](https://github.com/ntavakol/OSS-Intake#readme) is the
short introduction, the [command builder](https://ntavakol.github.io/OSS-Intake/builder/) writes a command for
you, and the [admin guide](admin-guide.md) walks through the common checks step by step.

- [What it answers](#what-it-answers)
- [What it does](#what-it-does)
- [Install](#install)
- [Usage](#usage)
- [How release lag is measured](#how-release-lag-is-measured)
- [Example output](#example-output)
- [Exploit availability and advisory conditions](#exploit-availability-and-advisory-conditions)
- [Go reachability (optional)](#go-reachability-optional)
- [Suggested triage](#suggested-triage)
- [Carrying decisions between runs](#carrying-decisions-between-runs)
- [Likelihood heuristic](#likelihood-heuristic)
- [Limitations](#limitations)

## What it answers

1. **Is any of it malicious?** Package versions known as malware, from the OpenSSF malicious packages
   database or advisories classed as embedded malicious code.
2. **Is it vulnerable, and what matters first?** Known vulnerabilities in a container image, an artifact or a
   lockfile, with exploit evidence and a suggested triage group for each.
3. **Does the project patch?** Whether fixes that exist upstream are being shipped, how long they have been
   available, and how active the project is.

The third question is what a scanner alone does not answer. `oss-intake` measures **release lag**: findings
where the fixed version of a dependency was already published before the project's release, so the project
could have shipped it and did not. It then adds project health signals (release cadence, OpenSSF Scorecard,
CISA KEV membership).

## What it does

- Runs [Trivy](https://github.com/aquasecurity/trivy) and, if installed, [Grype](https://github.com/anchore/grype)
  against an image, and queries [OSV.dev](https://osv.dev) for the language packages Trivy found.
- Merges the results into one row per vulnerability, package and version, recording which sources saw it.
- Looks up when each fixed dependency version was published ([deps.dev](https://deps.dev)) and compares that
  with the project's GitHub release date.
- Reports release cadence from the GitHub API and the OpenSSF Scorecard score where one exists.
- Audits the project's own GitHub Actions workflows: unpinned actions, known-bad action versions (such as the
  compromised `trivy-action` tags), missing or write-all token permissions, and `pull_request_target` triggers.
- Optionally suggests a likelihood value for a 5x5 risk matrix from configurable rules, clearly labelled
  as a heuristic.
- Checks the open source an organisation already runs: a package inventory (CSV or Excel) or a folder of SBOMs, one per
  host, image or repository (an [osquery](https://github.com/ntavakol/OSS-Intake/tree/main/examples/osquery)
  collector makes them for laptops and servers), with each package version looked up once and counted per
  system.
- Writes `findings.csv`, `summary.md`, `assessment.json` and a self-contained `report.html` (and, on request,
  `findings.sarif` for code-scanning dashboards and `report.pdf`), plus the raw
  scanner output under `raw/` as evidence. Reports the last run left in the folder that this run did not write
  are removed (only files listed in its `.oss-intake-files.json`; other files are left alone). Reports are
  readable by you only (mode 600 on Linux and macOS), as they can name hosts, packages and findings: to share
  them, copy them somewhere shared or `chmod` them. A symbolic
  link where a report goes stops the run.
- Applies integrity checks to the scanners it runs: version pinning, a known-bad version list, SHA-256
  verification and optional Sigstore (cosign) verification.
- Checks itself: a weekly [self-check](https://github.com/ntavakol/OSS-Intake/blob/main/.github/workflows/self-check.yml)
  job runs oss-intake on every package it installs (its runtime and its hash-pinned dev tools) and fails on a
  malicious, known exploited or high severity finding.

## Install

Python 3.10 or later on Windows, macOS or Linux. No administrator rights are needed.

```bash
pipx install oss-intake
```

Releases are published to PyPI from GitHub Actions through trusted publishing, so PyPI shows each file's
provenance (which workflow in this repository built it). Each GitHub release also carries a Sigstore signature
bundle (`.sigstore.json`) for every file, verifiable with
[sigstore-python](https://github.com/sigstore/sigstore-python). From 0.12.1 it also carries a CycloneDX SBOM of the
release (`oss-intake-<version>.cdx.json`), signed like the other files: oss-intake with the wheel's SHA-256, and
the runtime dependencies it was built and tested with. To check a download and the SBOM, then check the SBOM with
oss-intake itself:

```bash
pip install sigstore
for f in oss_intake-0.26.1-py3-none-any.whl oss-intake-0.26.1.cdx.json; do
  python -m sigstore verify identity --bundle "$f.sigstore.json" \
    --cert-oidc-issuer https://token.actions.githubusercontent.com \
    --cert-identity https://github.com/ntavakol/OSS-Intake/.github/workflows/release.yml@refs/tags/v0.26.1 "$f"
done
oss-intake --path oss-intake-0.26.1.cdx.json --out sbom-check
```

The SBOM lists the versions resolved when the release was built; installing later may resolve newer ones within
the declared ranges.

From 0.16.0 each release also carries SLSA build provenance (`oss-intake-<version>.intoto.jsonl`, SLSA level 3,
made by the [SLSA GitHub generator](https://github.com/slsa-framework/slsa-github-generator)) for the wheel, the
source archive and the SBOM: a signed record of which workflow, commit and tag built them. To check a download
with [slsa-verifier](https://github.com/slsa-framework/slsa-verifier) (`brew install slsa-verifier`), in the
folder holding the release files:

```bash
V=$(oss-intake --version | awk '{print $NF}')
for f in "oss_intake-$V-py3-none-any.whl" "oss_intake-$V.tar.gz" "oss-intake-$V.cdx.json"; do
  slsa-verifier verify-artifact "$f" --provenance-path "oss-intake-$V.intoto.jsonl" \
    --source-uri github.com/ntavakol/OSS-Intake --source-tag "v$V"
done
```

Windows PowerShell without pipx:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
# open a new terminal, then
pipx install oss-intake
```

If `oss-intake` is "not recognized" after `pip install --user`, the per-user Scripts folder is not on PATH.
Either add it, or run the tool through Python, which works everywhere:

```powershell
py -m oss_intake --help
```

### Install the scanners yourself, pinned and verified

Install a specific version of each scanner from its official GitHub release, never "latest", and verify the
download before you extract it. `oss-intake verify` does the hash comparison correctly on any platform
(checksum files are served as `application/octet-stream`; they are parsed as bytes, with BOM and CRLF handled):

```bash
oss-intake verify --file trivy_0.76.1_windows-64bit.zip --checksums trivy_0.76.1_checksums.txt
```

Then record the SHA-256 of the extracted executable and pass it on every run (`oss-intake doctor` prints it):

```bash
oss-intake doctor
```

Or keep the release files and let each run check the whole chain before the scanner executes: the cosign
signature on the checksums file, the archive's SHA-256 in it, and the executable byte-for-byte against the one in
the archive. Trivy and Grype both sign their checksums file (Trivy also each archive); neither signs the
extracted executable. Without the bundle, the checks still run, but the report says the hash is not verified:
whoever could swap the archive could swap a checksums file nothing has signed.

```bash
oss-intake --image owner/app:1.2.3 --out ./reports --trivy-version 0.76.1 \
  --trivy-archive trivy_0.76.1_Linux-64bit.tar.gz --trivy-checksums trivy_0.76.1_checksums.txt \
  --trivy-cosign-bundle trivy_0.76.1_checksums.txt.sigstore.json
```

Grype signs its checksums file with a bundle too, from 0.120.0 (cosign 2.5.0 or later reads it):

```bash
oss-intake --image owner/app:1.2.3 --out ./reports --scanners grype --grype-version 0.121.0 \
  --grype-archive grype_0.121.0_darwin_arm64.tar.gz --grype-checksums grype_0.121.0_checksums.txt \
  --grype-cosign-bundle grype_0.121.0_checksums.txt.sigstore.json
```

Grype releases before 0.120.0 published a certificate and signature instead
(`--grype-cosign-certificate grype_0.104.0_checksums.txt.pem --grype-cosign-signature grype_0.104.0_checksums.txt.sig`).
cosign checks them against the Sigstore transparency log, so this needs the network. cosign has deprecated those
flags, so the report notes it: move to a release with a bundle.

Trivy versions 0.69.4, 0.69.5 and 0.69.6 were malicious (CVE-2026-33634, March 2026). `oss-intake` refuses to
run any version on its [known-bad list](https://github.com/ntavakol/OSS-Intake/blob/main/src/oss_intake/data/known_bad.json).
The list ships with each release and is also published on the project site, signed by the project's own
workflow with Sigstore, so an entry added after a release reaches you without upgrading. When cosign (2.5.0 or
later) is on PATH and a scan runs online, oss-intake fetches it (two small downloads of up to 30 seconds each and
one cosign check of up to 30 seconds; `--offline` skips it), verifies the signature against that workflow's
identity, and adds its entries to the ones it ships; it never drops a shipped entry. Without cosign, offline, or
when the list cannot be fetched, the shipped list is used, and `assessment.json` (`known_bad_list`) says which. A
published list that fails its signature check is not used, and the report warns about it.
It reads the version from the binary's Go build information first, so a known-bad release is refused without
being run, even with no pinned hash. A build with no version recorded (some source builds) is still run once
with `--version` and checked then; pin the hash to avoid that.

## Usage

```bash
oss-intake --image owner/app:1.2.3 --repo owner/app --out ./reports \
  --image-src remote --trivy-version 0.76.1 --trivy-sha256 <sha256-of-trivy-executable> --likelihood
```

PowerShell (backtick continues a line):

```powershell
$env:GITHUB_TOKEN = "<optional token, raises the GitHub API rate limit>"
oss-intake --image owner/app:1.2.3 --repo owner/app --out .\reports `
  --image-src remote --trivy-version 0.76.1 --trivy-sha256 <sha256> --likelihood
```

Without a container image, assess a file or folder directly with `--path`:

```bash
oss-intake --path ./vendor-app-2.4.1.jar --repo owner/app --out ./reports   # JAR, WAR, EAR or binary
oss-intake --path ./requirements.txt --repo owner/app --release-tag v1.4.0 --out ./reports
oss-intake --path ./renv.lock --repo owner/app --release-tag v1.4.0 --out ./reports
```

A JAR, WAR, EAR or binary is scanned as built artifacts (Trivy `rootfs`, Grype `dir:`), and a version in its
file name is tried as the release tag. A JAR, WAR or EAR, a Python wheel or sdist, or an npm `.tgz` is also
compared with the checksum its registry publishes for that exact version: Maven Central (coordinates from the
archive's `pom.properties`; the strongest of SHA-512, SHA-256 and SHA-1 it publishes), PyPI (SHA-256) or npm
(SHA-512). A mismatch means the file is not the one the project released (rebuilt, repackaged or tampered with)
and leads the report; a match proves only that the file is the published one, not that it is safe. A fat JAR
that bundles several projects cannot be checked this way. `--no-registry-check` or `--offline` skips it. Lockfiles the scanners understand (Python, npm, Maven, Go, Rust, PHP,
Ruby, .NET) are scanned with Trivy `fs`. An R `renv.lock` is read by oss-intake and checked against OSV's CRAN
advisories, since neither scanner reads it; packages from GitHub or local sources are listed as not checked, and
so are Bioconductor packages, as OSV publishes no Bioconductor advisories yet. A folder, a source checkout or built artifacts, is scanned by Trivy in both modes (`rootfs` for JARs
and binaries, `fs` for lockfiles) and the results put together, so a whole repository can be passed; Grype
reads both kinds itself. Release lag needs
the project's release: `--repo` with `--release-tag`, or `--release-date`.

### VS Code extensions

```bash
oss-intake --path ./extension.vsix --out ./reports
oss-intake --path ~/.vscode/extensions --out ./reports --fail-on malicious   # everything installed
```

To check an extension before installing it, download its `.vsix` from VS Code (open its page in the Extensions
view, click the gear icon next to Install, Download VSIX); downloading runs nothing. Or let oss-intake download
one exact version from [Open VSX](https://open-vsx.org), the registry VSCodium, Cursor and other VS Code builds
install from:

```bash
oss-intake --extension redhat.java@1.36.0 --out ./reports --fail-on malicious
```

The download is checked against the SHA-256 Open VSX publishes for that file (a mismatch stops the run, exit 2),
assessed like any `.vsix`, and removed afterwards. With the optional `signatures` extra
(`pip install 'oss-intake[signatures]'`, which adds `cryptography`; with pipx, `pipx inject oss-intake cryptography`), Open VSX's Ed25519 signature on the file is
checked too: a mismatch stops the run. A `.vsix` given with `--path` gets the same check when its SHA-256 is the one
Open VSX publishes for that version. A different file, whether a VS Code Marketplace build or an altered copy, is
reported as one the signature does not apply to, not as a failure: for a file from elsewhere, the comparison that
matters is with the SHA-256, which the report states. The key is Open VSX's own, so the check shows the file is the one Open
VSX signed, not that Open VSX itself is sound. The VS Code Marketplace's signatures are not checked: that needs
Microsoft's proprietary `vsce-sign` and the Marketplace's unofficial API. The version must be exact: "latest" is not assessed. The VS
Code Marketplace's own download API is not used: it is unofficial, and its terms tie it to Microsoft's products.

A `.vsix` (recognised by its content: a zip with `extension/package.json`), an installed extension's folder, or a
folder of them (`~/.vscode/extensions`, and the same layout in Cursor, VSCodium and Windsurf) is checked as
extensions. There is no vulnerability database for extensions, so oss-intake reports what can be known:

- **The VS Code Marketplace removal list** ([RemovedPackages.md](https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md),
  fetched from raw.githubusercontent.com; nothing is sent). An extension removed as Malware or Potentially
  malicious leads the report and counts for `--fail-on malicious`; one removed for Impersonation, Typo-squatting,
  Untrustworthy or Spam is a warning. If the list cannot be fetched, or with `--offline`, the report says it was
  not checked, and `--fail-on malicious` exits 1 rather than passing.
- **Open VSX metadata** for each extension at its version (sends the extension's ID and version to
  open-vsx.org; not with `--offline`): whether the publisher's namespace is verified, who published this version
  and when, downloads, and whether it is a pre-release. An extension Open VSX does not have at that version (one
  only on the VS Code Marketplace, say) is named, not counted as a problem.
- **The npm packages it ships**, scanned with Trivy `rootfs` and checked against OSV like any other. Each finding
  is matched to the extensions that ship that package version (oss-intake reads every `node_modules` in them, since
  the scanners do not say where in the folder a package is), or to the extension whose shipped SBOM or lockfile
  lists it (Pylance, for one, ships SPDX SBOMs of its bundled tools), and the report counts them per extension. An
  extension whose code is bundled into one file (a large main file) hides its own dependencies; the report says
  so, even when it also ships packages the scanners see.
- **JavaScript libraries copied into its own files** (a webview's `jquery.min.js`, say), recognised by file name,
  banner comment or exact content and looked up as for [browser extensions](#browser-extensions). Minified files
  are not flagged and `--deep-js` does not apply: most VS Code extensions bundle their code, which the bundled note
  above already covers.
- **Old versions** that VS Code has replaced but not yet deleted (listed in the extensions folder's `.obsolete`
  file, which is read only there, never inside an extension) are marked as not in use: checked against the removal
  list, left out of the indicator tables and warnings.
- **Behaviour indicators** in its own files (not its dependencies, which the scanners cover), each with the file
  and line: `activationEvents` `*` or `onStartupFinished`; native programs or libraries, WebAssembly included
  (by name and by their first bytes); `child_process`; `eval` or `new Function`; runs of four or more Unicode
  variation selectors or zero-width characters, or tag characters other than an emoji flag (how GlassWorm hid its
  code); text-reordering characters (Trojan Source); base64 or hex strings of 2,000 characters or more (not an
  image or font `data:` URI); `extensionDependencies` and `extensionPack`; and a folder name or `.vsix`
  manifest that names a different extension from `package.json` (each name is looked up in the removal list);
  and a `main` that leads out of the extension's folder with `..`, as that file is not read.
  Every text file of the extension's own is read, whatever its name, except source maps; the top-level
  `node_modules` is left to the scanners. The web addresses in its code are listed too. These are signals for a
  person to read, not verdicts.
- **The repository it claims** in `package.json` is shown, not checked: a malicious extension can name a
  well-known project. Give `--repo` to check a project you trust.

Nothing in an extension is run. A `.vsix` is unpacked into a temporary folder, removed afterwards, with limits:
at most 50,000 files, 300 MB a file and 1 GB in all (counted as written), no member over 1 MB that expands more
than 200 times, no links, no names that could leave the folder on any system (a root, a drive or colon, `..`,
a part ending in a dot or space, a reserved Windows name) and no two names that are one file on macOS or Windows.
One that breaks a limit, or is damaged, is refused (exit 2) before anything is written. The Marketplace
signature is not checked. `--fail-on mismatch` is refused, as for a folder. The details are in the
[threat model](threat-model.md).

### JetBrains plugins

```bash
oss-intake --path ignore-4.5.7.zip --out ./reports                                   # a plugin file (.zip or .jar)
oss-intake --path "$HOME/Library/Application Support/JetBrains/IntelliJIdea2026.2/plugins" --out ./reports
oss-intake --jetbrains-plugin mobi.hsz.idea.gitignore@4.5.7 --out ./reports --fail-on high
```

A plugin is a folder with a `lib/` of jars, one of which holds `META-INF/plugin.xml`; a small plugin can be that
one jar. oss-intake takes a plugin file, one installed plugin's folder, or an IDE's whole plugins folder (on
Windows `%APPDATA%\JetBrains\<product><version>\plugins`, on Linux `~/.local/share/JetBrains/<product><version>`).
The scanners find the libraries the jars bundle, and each finding is counted against the plugin that ships it.
Each plugin's ID, version and vendor come from its `plugin.xml`, and online, the JetBrains Marketplace is asked
about it (its ID and version are sent): whether its vendor is verified, whether the Marketplace has blocked it
(which leads the report), and when this version was published. A plugin the Marketplace does not list (one from
a private repository, say) is named, not counted as a problem. No `--fail-on` gate covers a blocked plugin or a
failed lookup: they are warnings. A one-jar plugin the IDE keeps directly in its plugins folder counts too, and a
`.zip` or `.jar` that is not a plugin (a Maven or Tomcat distribution, an ordinary library) is assessed as before.
Nothing in a plugin is run.

`--jetbrains-plugin ID@VERSION` downloads one exact version from the Marketplace, free or paid (a paid plugin's
licence is checked by the IDE, not at download), and assesses it; the download is removed after the run.

The Marketplace publishes no checksum, but it signs each plugin file it serves. With the optional `signatures` extra
(`pip install 'oss-intake[signatures]'`; with pipx, `pipx inject oss-intake cryptography`), that signature is
checked as the IDE checks it: the file matches the digest in its signing block, each signature verifies, and one
signer's certificate chain ends at the "JetBrains CA 2200" certificate the IDE ships, which oss-intake bundles (like
the IDE, certificate dates and revocation are not checked). The check needs no network. A download that does not
match its signature stops the run (exit 2). A plugin `.zip` or `.jar` given with `--path` gets the same check, and
one that does not match leads the report; an unsigned file, or one signed only by its author, is a warning. An
installed plugin the IDE unpacked has lost its signature, so only one-jar plugins in a plugins folder can be checked;
the report says which. The Marketplace signs every file it serves, old versions too, so a download with no signature,
or signed by someone other than the Marketplace, also stops the run. Without the extra, only the file's digest and
that it has a signing block are checked, which shows damage but not deliberate tampering: the download is protected
by HTTPS only, and the report says so.

### Browser extensions

```bash
oss-intake --browser chrome --out ./reports --fail-on malicious        # every extension in Chrome's default profile
oss-intake --browser edge --browser-extension aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --out ./reports   # one, by its ID
oss-intake --path ./extension.crx --out ./reports                      # a .crx file
oss-intake --path ./my-extension --out ./reports                       # an unpacked extension's folder
```

Across many machines, the
[osquery collector](https://github.com/ntavakol/OSS-Intake/tree/main/examples/osquery) turns each machine's Chrome,
Edge, Brave, Firefox and Safari extensions into an SBOM, and `oss-intake --path ./sboms` lists each extension version
once with the machines that have it (see [SBOMs](#sboms)). From osquery
the files are not seen: Chromium manifests are graded, Firefox and Safari are checked by ID and version.

Extensions for Chromium browsers (Chrome, Edge and Brave) are checked statically: what each extension's manifest asks
for and how it is set up. Nothing in an extension is run, and what it does once running is not assessed. oss-intake
takes a `.crx` file (recognised by its `Cr24` header), an unpacked extension's folder (a `manifest.json` with a name,
a version and a `manifest_version`), one installed extension's folder, or a profile's whole `Extensions` folder.

`--browser chrome`, `edge` or `brave` reads the default profile of the user running oss-intake (on macOS under
`~/Library/Application Support`, on Linux under `~/.config`, on Windows under `%LOCALAPPDATA%`), and
`--browser-extension ID` narrows it to one extension, by the ID the browser's extensions page shows. For another
profile, give `--path` to its folder (`Profile 1`, say). Only the profile's `Extensions` folder is read, and nothing
is written to it: the profile's settings and the extensions' stored data hold personal data and are not opened.
Installed extensions are kept unpacked, so there is no `.crx` to read for them.

Each extension is reported with:

- **The permissions and site access it asks for**, each graded high, medium or low by what it lets the extension do
  (debugger, native messaging, proxy, management, cookies and access to every site are high; tabs, history,
  scripting and access to listed sites are medium). A permission oss-intake does not know is listed as not graded,
  never dropped. Optional permissions are listed apart: the browser asks the user before granting them.
- **Signals in its manifest**, each with the line: Manifest V2 (which Chrome no longer runs, and Edge is turning
  off); content scripts on every site, before the page's own scripts (`run_at` `document_start`), in every frame,
  or in the page's own JavaScript (`world` `MAIN`); `externally_connectable` (any extension, or web pages, can send
  it messages); `web_accessible_resources` open to every site; a content security policy that allows `eval` or
  scripts from the internet (for Manifest V3 extension pages, the report adds that Chrome does not load such an
  extension), or a sandbox policy that does; an `update_url` that is not the Chrome Web Store's or Edge Add-ons';
  and replacing the search engine, home page, startup pages or a browser page such as the new tab page. An
  installed extension whose folder, key and version do not agree is flagged too. These are signals for a person to
  read, not verdicts. `'wasm-unsafe-eval'` is not flagged (Manifest V3 allows it by default), and neither is an
  extension without an `update_url` (an unpacked copy has none).
- **Signals in its code**, each with the files and lines it was seen in (the first 20): `eval` or `new Function`;
  text passed to `setTimeout` or `setInterval`; `importScripts` or a script tag loading a script from the internet;
  `executeScript` with `code` (Manifest V2); the `eval(function(p,a,c,k,e,...))` packer; many `_0x` names, as
  javascript-obfuscator writes them; a long string of near-random characters (200 or more, high entropy) or a long
  encoded string (2,000 or more, not an image or font `data:` URI); and hidden or text-reordering characters. These
  are heuristics: a reason to read the code, not a verdict, and a determined author can avoid them. Every file the
  manifest tells the browser to load (its background, content scripts and pages) is read, whatever its name or
  bytes. Every other file of the extension's own is read as text too, except binary files (not UTF-8: a NUL byte
  alone does not make a file binary), source maps, `manifest.json` (checked as a manifest) and the store's
  `_metadata` folder, up to 20 MB a file and 400 MB in a run. Minified files (a line over 5,000
  characters, which is most bundled extensions) are counted, not flagged.
- **The web hosts each file names**, file by file (standards namespaces such as `www.w3.org` left out). Naming a host
  is not the same as contacting it.
- **oss-intake's known-bad list**: an extension listed there, by its ID and version, leads the report and counts
  for `--fail-on malicious`. Each entry names its public source. The list is the same signed list as the known-bad
  scanner versions (bundled, and updated between releases when cosign can verify the published copy). It starts with
  the Cyberhaven extension's malicious 24.10.4 update (December 2024) and the 18 Chrome and Edge extensions of the
  RedDirection campaign (July 2025), which are listed for every version, as they were removed from the stores.
- **The packages it ships**, scanned like any folder and counted against the extension. The scanners find only
  packages a `package.json` or lockfile describes; see the next item for libraries copied in as plain files.
- **JavaScript libraries copied in as plain files** (such as `jquery.min.js`), which is how most extensions ship
  them, recognised with [retire.js](https://github.com/RetireJS/retire.js)'s patterns (bundled, see
  [Data sources](#data-sources-and-their-terms)): by the file's name (`jquery-3.4.1.min.js`), by the banner
  comment in the first 2 KB of a `.js` file (`/*! jQuery v3.4.1 ...`), or by the file's exact content (SHA-1).
  Each library found is looked up in OSV by its npm package name and its findings are counted against the
  extension, under the file. CKEditor 4 is looked up under both its npm names, `ckeditor4` and the older `ckeditor`,
  and reported under the one npm has that version under: `ckeditor` before 4.13.0, `ckeditor4` from it. One
  installed from npm, or listed in an inventory, is looked up under both too and keeps its own name. Its fix
  dates, latest release and the upgrade check allow for both names. retire.js's own version ranges add to this:
  every advisory for the few libraries OSV cannot be asked about (no GitHub advisory for them in retire.js's data, or no npm name), and for
  the others, the advisories retire.js gives no GitHub advisory ID for. A row that shares a CVE with an OSV advisory is merged
  with it. The ranges need no network. Offline, the libraries are listed but not looked up in OSV. A minified `.js` file that names no known
  library and starts with no comment is flagged: its banner may have been removed when it was minified, or it
  bundles several libraries, so a library in it is not seen. The report lists those files, and a warning suggests
  `--deep-js`, which reads them with retire.js's patterns for minified code. Some of those patterns take time that
  grows with the square of a line's length, so each file is read in a separate process that is stopped after
  `--deep-js-timeout` seconds (60 by default); a file stopped there is reported as not checked. Progress is shown
  on stderr: one line redrawn in place on a terminal, or a line every 10 seconds in a log (none with `--quiet`).
  A library retire.js does not know, or one changed or bundled beyond its patterns, is not recognised.

A `.crx` file's signature is checked as Chromium checks it before installing one, with the optional `signatures`
extra (`pip install 'oss-intake[signatures]'`; with pipx, `pipx inject oss-intake cryptography`): every signature in
it verifies, one of them is by the key the extension's ID comes from (the developer's key), and a file from the
Chrome Web Store also carries the store's own signature, by the key Chromium pins. The browser installs a `.crx`
under the ID its signer's key gives, whatever key the manifest names, so the ID is taken from the signed header and
looked up in the known-bad list; a manifest key that gives another ID is flagged. Without the extra, the extension
is looked up under both IDs. A file that fails (changed after it was signed, an
ID no signer owns, a header Chromium would refuse) leads the report; one signed only by its developer, not by the
Chrome Web Store, is a warning, as it did not come from the store as is. Without the extra, what needs no
cryptography is still checked, and the report says the signatures were not. Installed extensions are kept unpacked,
so there is no `.crx` signature left to check; their files are checked instead, as described next.

**Were an installed extension's files changed?** The Chrome Web Store puts a signed list of the extension's files and
their hashes in each extension (`_metadata/verified_contents.json`). For an installed extension, a profile or an
extension's folder, oss-intake checks that list's signature with the Chrome Web Store's key (or Brave's, for the few
extensions Brave hosts), both pinned from the browsers' source, then compares the files on disk with it, as Chromium
does. This needs the `signatures` extra. The "Store file check" column says one of:

| Result | Meaning |
|---|---|
| N files match | The signature verifies, and every file the check covers is the one the store signed |
| CHANGED | Files were changed or are missing, or a file was added that is not in the list, whatever its name. Every file the manifest loads must be on disk as a regular file, not behind a link, and be in the list and match it. They were changed after the store signed them, or are damaged. Leads the report |
| NOT VALID | The extension updates from the Chrome Web Store, but its list does not verify or cannot be read, or the list was signed for another extension or version. Leads the report |
| not checked | There is no list (an unpacked extension, one in development, or one not from a store), the list is signed by a key oss-intake does not know, the `signatures` extra is missing, or a limit was reached. Never a pass, and never reported as changed |

What it cannot tell you:

- **An edited `manifest.json` is not detected**, so added permissions are not either. The browser rewrites
  `manifest.json`, the `_locales` messages and the icon, action and theme images when it installs an extension, so
  neither Chromium nor oss-intake can compare them. The report lists them as not covered. This applies only to the
  ones in the list: such a file that the store did not list is added, like any other.
- A difference is not proof of malware, and the check does not say who made it.
- Edge Add-ons extensions carry such a list too, but no public source says whose key signs it, so they show as not
  checked unless a pinned key verifies it. An extension whose manifest names another update address is also not
  checked rather than not valid, so someone who can edit the extension can turn one into the other.
- A Chrome Web Store extension with no list at all is a warning: deleting the list would hide a change. But someone
  who deletes the list and also removes `update_url` from the manifest makes it look like an extension that is not
  from a store: it is reported as not checked with no warning, and `--fail-on modified` does not count it.
- Whether an extension is a theme is read from its current manifest, so someone who adds `"theme"` to it hides deleted
  files other than images and JSON: for a theme, Chromium never unpacks those, so they are not reported missing.

`--fail-on modified` turns this into a gate, separate from `malicious`, because a changed file is not proof of malware:

```bash
oss-intake --browser chrome --out ./reports --fail-on modified,malicious
```

| Exit | When |
|---|---|
| 3 | An extension is CHANGED or NOT VALID |
| 1 | None is, but the files of one that should have been checked were not: it updates from the Chrome Web Store, its list is signed by a key oss-intake knows, its manifest could not be read, or the `signatures` extra is missing. Also when no extension at all could be checked |
| 0 | Every extension that should have been checked matches. One that is not from the Chrome Web Store, and has no list signed by a key oss-intake knows, does not count either way |
| 2 | The input has no such list: a `.crx`, Firefox, Safari, an SBOM, an image or a package |

A file that is not in the list is added whatever its name: the browser serves extension files without
`X-Content-Type-Options: nosniff`, so a `<script>` tag runs a `.txt` or `.json` file as readily as a `.js` one. The
only files counted rather than flagged are those the operating system leaves, by exact name (`.DS_Store`,
`Thumbs.db` and `desktop.ini`, in any folder), and `Cached Theme.pak` at the top of a theme, which Chrome writes
there. Even these are added if the manifest loads them or a `web_accessible_resources` pattern matches them.

As in Chromium, the paths content scripts and background scripts load are file names, so `?` and `#` are part of
them; pages and the service worker are addresses, so `popup.html?mode=small` loads `popup.html`. Background scripts
are both: the name as written, and the address the browser's generated background page loads it by, must each pass.
A listed file Chromium never unpacks from the store's package is not reported as missing: a `.exe`, and in a theme
anything but images, JSON and names without an extension. At most 400 MB is read in a run for this check, apart from
what the code signals read; an extension past the limit is not checked. Firefox, Safari and the osquery fleet view do
not have this check.

An extension that ships a `node_modules` folder often ships build and command-line tools with it; the report says
so beside its findings, as some of those packages may never be loaded in the browser.

Most compromises arrive as an update to an extension people already trust. `--compare-with` takes an older version
of the same extension (a `.crx` or its folder) and reports what the update changed: permissions and site patterns
added and removed, new content-script sites, new code signals or ones seen more often, new web hosts, and a changed
update address, author or homepage. `--fail-on permission-drift` fails (exit 3) when the update asks for more: a
permission or site pattern added, optional ones included, new content-script sites, or a new update address. A
store serves only the latest version, so keep the `.crx` or folder you approved to compare later ones with.

#### Firefox extensions

```bash
oss-intake --browser firefox --out ./reports                           # the profile Firefox opens
oss-intake --browser firefox --browser-extension notes@example.com --out ./reports   # one, by its add-on ID
oss-intake --path ./extension.xpi --out ./reports                      # a .xpi file
oss-intake --path ~/path/to/profile --out ./reports                    # another profile
```

A Firefox extension is a WebExtension: the same manifest and scripts as a Chrome extension, in a zip named `.xpi`, and
it gets the same checks (permissions and site access graded, manifest and code signals, web hosts, the packages it
ships, `--compare-with` and `--fail-on permission-drift`), with Firefox's differences:

- Firefox still runs Manifest V2, so V2 is not flagged.
- The ID is the add-on ID in `browser_specific_settings.gecko.id` (or the older `applications.gecko.id`), such as
  `notes@example.com` or a GUID in braces; for an installed extension without one, its file name. An installed file
  whose manifest names another ID is flagged. The known-bad list's `firefox_extensions` section is keyed by it
  (0.23.0 and earlier ignore that section).
- An update address of its own (`gecko.update_url`) is a signal, as for Chrome: the extension updates from a server
  its author runs, not from addons.mozilla.org.

`--browser firefox` reads the profile Firefox opens: the one `profiles.ini` names for this installation (the
`[Install...]` section's `Default=`), not the one marked `Default=1`, which can be an older, empty profile. When
several installations name different profiles, give `--path`. Firefox keeps installed extensions packed, as
`<ID>.xpi` in the profile's `extensions` folder; each is unpacked with the same limits as a `.crx`, and the `staged`
folder (updates waiting to install) is left out. From the profile's `extensions.json` only four fields are read for
each add-on: its ID, whether it is turned on, its signed state and where it was installed from. The report shows
whether each extension is turned on, and warns when Firefox records one as not signed by Mozilla (release Firefox
installs only extensions Mozilla signed). Nothing else in the profile is opened. Firefox's own built-in add-ons are
listed in `extensions.json` but have no `.xpi` in the profile and are left out.

Each `.xpi`'s signature is checked as Firefox checks it before installing one, with the `signatures` extra:
every file is listed in the signed manifest with the right hash (none added, changed or missing); the PKCS#7
signature (`META-INF/mozilla.rsa`) verifies; a COSE signature (`cose.sig`), when there is one, verifies too, every
signature in it (ES256, ES384 or ES512; Firefox refuses PS256); each signer's certificate chains to Mozilla's add-on
root, which is bundled and pinned (`root-ca-production-amo`, from Firefox's source; certificate expiry is ignored,
as Firefox ignores it); and the signer's name is the add-on's ID. The signer's unit says what kind of signing it
was, as Firefox reads it: signed by Mozilla, preliminarily reviewed, a system add-on, or signed with Mozilla's own
extensions certificate. A file that fails leads the report; an unsigned one is a warning (release Firefox does not
install it). An extension without an ID in its manifest takes the one its certificate names, as Firefox does.
Without the extra, everything but the signatures themselves is checked (the file hashes and the ID in the
certificate), and the report says the signatures were not. An unpacked folder has no signature to check. The
check was compared with Firefox on Firefox's own signed test files, including ones signed by Mozilla's production
service: `scripts/compare_xpi_signatures.py` repeats the comparison against a Firefox checkout.

A folder oss-intake cannot read is an error, never an empty result. On macOS, reading another app's data, such as a
browser's profile, needs permission: if the report says a folder "could not be read: permission denied", allow your
terminal in System Settings > Privacy & Security > Full Disk Access, and restart it.

#### Safari extensions

```bash
oss-intake --browser safari --out ./reports                            # the apps in /Applications (macOS)
oss-intake --browser safari --browser-extension com.example.app.extension --out ./reports   # one, by bundle ID
oss-intake --path "/Applications/Example.app" --out ./reports          # the Safari extensions in one app
oss-intake --path ./Example.appex --out ./reports                      # one extension's bundle
```

A Safari extension is not a file of its own: it is an app extension (`.appex`) inside a Mac app's
`Contents/PlugIns`, and arrives with the app, from the Mac App Store or as a Developer ID app. Its `Info.plist` says
which of three kinds it is, and oss-intake checks each:

- **A web extension** has the same WebExtension manifest and scripts as a Chrome extension, in the `.appex`'s
  `Contents/Resources`, and gets the same checks: permissions and site access graded, manifest and code signals,
  web hosts, and the packages it ships. `nativeMessaging` is common in Safari (it is how a web extension talks to
  its app) and is still graded high, with a warning that the native code is not assessed.
- **An app extension** (the older kind) declares its site access in `Info.plist` (`SFSafariWebsiteAccess`: `Level`
  `All`, `Some` with an `Allowed Domains` list, or `None`), graded as Chrome's site access is: `All`, and a domain of
  `*`, are high, listed domains medium. The scripts it injects (`SFSafariContentScript`) and its style sheets get
  the code checks, and scripts on every site are a signal.
- **A content blocker** gives Safari a list of rules (trigger and action: block a load, block cookies, hide
  elements, upgrade to HTTPS) and cannot run code or read pages. It is reported as low, with its rule count.

Every Safari extension also ships native code, its own and its app's, which oss-intake does not assess; the report
says so. On macOS, each app's code signature is checked with Apple's own tools, run with argument lists and never
through a shell: `codesign --verify --strict --deep` (the app is unchanged since it was signed), `codesign -dv`
(who signed it, and the team), and `spctl --assess` (what Gatekeeper decides, and why: Mac App Store, Notarized
Developer ID or Apple System). A signature that does not verify leads the report; an unsigned or ad hoc signed app,
and one Gatekeeper rejects, is a warning. On Linux and Windows the signature is not checked, and the report says
so. An extension's ID is its bundle identifier with its team, as Apple's device management writes it
(`com.example.app.extension (ABCDE12345)`), and that is what the known-bad list's `safari_extensions` section
names (0.23.0 and earlier ignore that section).

`--browser safari` reads the apps directly in `/Applications`; for `~/Applications` or another folder, give `--path`
to it. Which extensions are turned on in Safari is not read: Safari keeps that in a file macOS protects (Full Disk
Access), so the report lists every Safari extension the apps contain. The scanners and the code checks see only
each extension's `Contents/Resources`, copied with limits (no links followed), not the whole app. `--compare-with`
and `--fail-on permission-drift` work as for Chrome, with an older copy of the app or `.appex`.

```bash
oss-intake --path ./helper-1.4.0.crx --compare-with ./helper-1.3.2.crx --out ./reports --fail-on permission-drift
```

A `.crx` is untrusted input: its header is read with limits (CRX3 only; an old CRX2 file is refused), and the zip
after it is unpacked with the same limits as a `.vsix`. One that breaks a limit, or is damaged, is refused (exit 2)
before anything is written. Manifests are read as Chromium reads them (comments, line breaks inside strings,
`\xNN` escapes), so one the browser loads is not missed here.

### Package inventory

To check the open source an organisation already uses, pass a CSV list of packages, for example exported from
Artifactory or Nexus, or a spreadsheet: an `.xlsx` is read directly (its first worksheet) once the optional
extra is installed (`pipx install 'oss-intake[xlsx]'`, or `pipx inject oss-intake openpyxl`), or save it from Excel
as "CSV UTF-8". Cells are read as stored values, never as formulas; type versions as text, as Excel turns
`1.10` typed as a number into 1.1:

```bash
oss-intake --path ./packages.csv --out ./reports
oss-intake --path ./packages.xlsx --out ./reports
```

To re-scan it every week and get an issue when something new needs action, copy the ready-made GitHub workflow in
[examples/scheduled-rescan](https://github.com/ntavakol/OSS-Intake/tree/main/examples/scheduled-rescan).

```csv
ecosystem,name,version,owner,system
npm,@ctrl/tinycolor,4.1.1,Web team,Customer portal
pypi,django,3.2.0,Data team,Reporting
maven,org.apache.logging.log4j:log4j-core,2.14.1,Platform team,Payments
```

Use either `ecosystem`, `name` and `version` columns, or one `purl` column (`pkg:npm/chalk@5.6.1`). Ecosystems:
npm, pypi, maven (`group:artifact`), go, nuget, cargo, gem, composer, cran, hex and pub, plus common aliases
such as python or java. Versions must be exact: ranges such as `^1.2` or `latest` are rejected. Any other
column (owner, system, host, team...) is carried through to the reports as a label; a column named like one
oss-intake fills in (`systems`, `findings`, `group`...) is refused with its name. Every row is validated first:
if any row is invalid, the run stops and lists each problem with its row number, before anything is looked up.
A file may hold up to 500,000 rows, one per host and package if you like: each package version is looked up
once however many rows list it.

No scanner is needed: each package version is checked against OSV, so malicious releases are flagged as well as
vulnerable ones. Besides the usual reports, `packages.csv` lists every package, worst first, with its findings
and label columns, `systems` (how many hosts, images or repositories list it, from a `host`, `hostname` or
`system` column or the SBOM subjects; between equally bad packages, the one on more systems comes first), and an
upgrade comparison:

- **Upgrade to at least:** the lowest version that fixes every listed vulnerability with a fix, and what is
  still known to affect that version (`1.2.0 · 1 known` means the minimum fix is not enough on its own).
- **Latest release:** the package's current release on deps.dev and what is known to affect it. Skip this lookup
  (one request per package) with `--no-latest` to see the current state and the minimum fix only.
- **major:** the upgrade crosses a major version, or a minor version below 1.0, so expect breaking changes.

Image, lockfile, folder and artifact scans get the same comparison for each vulnerable package, in an
"Upgrade options" section of `summary.md` and `report.html` and under `upgrades` in `assessment.json`. For an
image's OS packages the distro's fix version is given, but what is still known at it is not checked: OSV is
asked about distro packages by source package and release, which an image scan does not have.

When a package is on more than one system, `package-systems.csv` lists every package and system pair, so "which
hosts run X" is a filter in a spreadsheet; long host lists are shortened elsewhere (Excel holds 32,767
characters in a cell).

Fewer known vulnerabilities is not proof that a version is safe: it may be less studied, or newer than the
advisories. The HTML report shows the packages that need attention.

Inventory runs also write `executive-summary.html`: one page for someone who will not read the findings. It
gives the packages checked, how many need action now (malicious or known exploited), have critical
vulnerabilities, or have had no release for over a year; the top packages to act on with the action for each;
totals by owner (from an `owner`, `team`, `system` or `application` column); and the known vulnerabilities now,
after upgrading to the minimum fixes, and after upgrading to the latest releases. When `--decisions` points at
the previous run's `findings.csv`, it also shows what changed since then: new findings and findings no longer
present. Run it on a schedule: a package that was clean when approved can turn
out vulnerable or compromised later. A sample is in
[examples/inventory](https://github.com/ntavakol/OSS-Intake/blob/main/examples/inventory/packages.sample.csv).

### SBOMs

An SBOM works wherever an inventory CSV does: a CycloneDX (1.2 to 1.7) or SPDX (2.2, 2.3) JSON file, or a folder
that holds only SBOMs (one per host, image or repository). It is recognised by its content, and GitHub's
dependency-graph export is read as is.

```bash
oss-intake --path ./sboms --out ./reports --label owner="Platform team"
```

Each component is read by its package URL. Language packages are checked as in an inventory. OS packages (deb,
rpm, apk) are checked in OSV under the distro's own ecosystem and release (Ubuntu, Debian, Alpine, Rocky Linux,
AlmaLinux, Wolfi, Chainguard) and by source package, as the distro files its advisories: `libssl3t64` is looked
up as `openssl`. Components that cannot be checked (no package URL, a version range, an OS package whose release
the SBOM does not state, or a distro OSV has no data for, such as Amazon Linux) are listed in the report with the
reason, never counted as clean. The SBOM's subject becomes the `system` label and a component's supplier the
`supplier` label; `--label key=value` adds your own to every package. Recipes for Amazon Inspector, Syft, Trivy
and the GitHub dependency graph are in
[examples/sbom](https://github.com/ntavakol/OSS-Intake/tree/main/examples/sbom).
For laptops and servers, [examples/osquery](https://github.com/ntavakol/OSS-Intake/tree/main/examples/osquery)
turns osquery's package tables, from one machine or a whole fleet's result logs, into one SBOM per host. It
includes each machine's VS Code extensions (and Cursor's, VSCodium's and the other editors' osquery reads), which
oss-intake checks against the Marketplace removal list and Open VSX by ID and version, naming the systems that have
each: one removed as malware fails `--fail-on malicious`. Their files are not read, so there are no behaviour
indicators; assess an extensions folder or a `.vsix` for those. It also includes each machine's browser
extensions: Chrome, Edge and Brave with the manifest osquery read, which is graded as a file's would be, and
Firefox and Safari by ID and version, all checked against the known-bad list with the systems that have each. On
macOS, osqueryd needs Full Disk Access to read browser profiles, and without it osquery returns no rows rather than
an error; oss-intake names every Mac that lists no browser extensions, so a Mac osquery could not
read is not counted as clean.
[examples/nexus](https://github.com/ntavakol/OSS-Intake/tree/main/examples/nexus) does the same for what a Nexus
Repository proxy has cached, with a gate recipe that checks only what is new since the last run.

### Collectors: in the repository, not the package

The collectors are small standalone scripts (Python standard library only), kept in the repository rather than
the PyPI package, so they can be copied to the machine that needs one (an osquery log server, a host that can
reach Nexus) without installing anything. Get the ones matching your oss-intake version, and check them:

```bash
V=$(oss-intake --version | awk '{print $NF}')    # e.g. 0.26.1
BASE=https://raw.githubusercontent.com/ntavakol/OSS-Intake/v$V/examples
curl -fsSLO "$BASE/nexus/nexus_sbom.py"
curl -fsSLO "$BASE/osquery/osquery_sbom.py"
curl -fsSLO "$BASE/osquery/oss-intake-pack.conf"
shasum -a 256 -c <<'SUMS'
79eff58018a09f1e1599ee9d1723af815794f5109b1b53be11629af4f513cd89  nexus_sbom.py
ef0a3b57db9993c25787ba429c027f637d673ac255a6576e5861e76edaf9c7bb  osquery_sbom.py
a8a03c00bbbf2414b73f27707dfe642d5f84eb6d8fca55db0e145b5e136f79f0  oss-intake-pack.conf
SUMS
```

The checksums above are for this release (on Linux without `shasum`, use `sha256sum -c`). Each script's
`--help`, and the README next to it on GitHub, says how to use it:
[examples/nexus](https://github.com/ntavakol/OSS-Intake/tree/main/examples/nexus) (with the gate recipe),
[examples/osquery](https://github.com/ntavakol/OSS-Intake/tree/main/examples/osquery),
[examples/sbom](https://github.com/ntavakol/OSS-Intake/tree/main/examples/sbom) (recipes, no script) and
[examples/scheduled-rescan](https://github.com/ntavakol/OSS-Intake/tree/main/examples/scheduled-rescan) (a
GitHub Actions workflow).

All inputs are validated before any scanner runs. The image must carry an explicit tag or digest.

| Option | Purpose |
|---|---|
| `--out` | Output directory (required) |
| `--image` | Image with explicit tag or digest |
| `--package ECOSYSTEM:NAME@VERSION` | Check one package version, no scanner needed (repeatable): `npm:chalk@5.6.1`, `pypi:django@2.2.0`, `maven:org.apache.logging.log4j:log4j-core@2.14.1`, or a package URL; prints a one-line verdict per package |
| `--path` | A JAR, WAR, binary, folder, lockfile, `renv.lock` or package inventory (`.csv`, or `.xlsx` with the `xlsx` extra) instead of an image |
| `--jetbrains-plugin PLUGIN_ID@VERSION` | Download one exact version of a JetBrains IDE plugin from the JetBrains Marketplace and assess it as `--path` would its file (e.g. `mobi.hsz.idea.gitignore@4.5.7`). On its own, not with `--image`, `--path`, `--package` or `--extension`; needs the network. With the `signatures` extra, the Marketplace's signature on the file is checked; a mismatch, or no Marketplace signature, stops the run (exit 2). Without it, HTTPS only. The download is removed after the run |
| `--extension PUBLISHER.NAME@VERSION` | Download one exact version of a VS Code extension from [Open VSX](https://open-vsx.org), check it against the SHA-256 Open VSX publishes for it, and assess it as `--path` would its `.vsix` (e.g. `redhat.java@1.36.0`). On its own, not with `--image`, `--path` or `--package`; needs the network. The download is removed after the run |
| `--compare-with` | With `--path` to one VS Code extension (a `.vsix` or its folder): an older version of the same extension, so the report shows what the update changed: new indicators, native files, web addresses and npm packages, and a publisher or repository change. Most extension compromises arrive as an update to a trusted extension |
| `--deep-js` | With browser extensions: also read the minified `.js` files that name no known library and start with no banner comment with retire.js's patterns for minified code, to find JavaScript libraries copied into them (see [Browser extensions](#browser-extensions)). Slower; progress is shown on stderr |
| `--deep-js-timeout SECONDS` | With `--deep-js`: stop reading a file after this many seconds (1 to 3600, default 60) and report it as not checked |
| `--reachability`, `--govulncheck-path` | Check Go binaries with govulncheck (see Go reachability) |
| `--govulncheck-sha256`, `--govulncheck-version` | Pin govulncheck like the scanners: hash checked before it runs, version after. The Docker or crane executable used to copy binaries out of an image is recorded with its SHA-256 in assessment.json |
| `--repo` | The project's repository, for release cadence, Scorecard and (GitHub only) the workflow audit: GitHub `owner/name` (a full GitHub URL is accepted), `gitlab.com/group/name` (subgroups too) or `codeberg.org/owner/name`. GitLab and Codeberg are asked without a token; Scorecard covers GitHub and GitLab. Codeberg does not report a repository's licence, so it is left empty for Codeberg (`health.license_note` says why). The Scorecard service rescans projects on its own schedule (GitLab ones rarely): a result over a year older than the assessment date is shown with its age and a warning, not coloured as a current rating |
| `--image-src remote` | Pull from the registry without Docker installed (Trivy `--image-src remote`, Grype `registry:`) |
| `--platform` | Image platform for both scanners (default `linux/amd64`, so Apple Silicon scans the same variant as a server); `''` uses scanner defaults |
| `--scanners` | `auto` (default: Trivy and OSV, plus Grype if found) or a list such as `trivy,grype,osv` |
| `--trivy-version`, `--grype-version` | Required scanner version; the run fails on mismatch |
| `--trivy-sha256`, `--grype-sha256` | Expected SHA-256 of the executable, checked before it is run at all |
| `--trivy-archive`, `--grype-archive` | The release archive the executable came from; the executable must be byte-for-byte the one inside it |
| `--trivy-checksums`, `--grype-checksums` | The release checksums file, which must list the archive's SHA-256 |
| `--trivy-cosign-bundle`, `--grype-cosign-bundle` | Verify the release's Sigstore bundle with cosign (on PATH): against the checksums file when given, otherwise the archive. Trivy signs its archives and checksums file with bundles; Grype signs only its checksums file, with a bundle from 0.120.0 (a certificate and signature before that, see `--grype-cosign-certificate`); neither signs the extracted executable, so a bundle needs the archive |
| `--trivy-arg`, `--grype-arg` | Pass extra arguments, e.g. `--trivy-arg=--db-repository=ghcr.io/aquasecurity/trivy-db:2` |
| `--scanner-env NAME` | Programs oss-intake starts (Trivy, Grype, govulncheck, docker, crane, cosign) get only the environment they need: the path, home and temporary folders, locale, proxy and CA settings, the Windows essentials, and each tool's own settings (`TRIVY_*` for Trivy, `GRYPE_*` and `SYFT_*` for Grype, `GO*` settings for govulncheck, `COSIGN_*` and `SIGSTORE_*` for cosign, and the Docker connection and registry login settings `DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY`, `DOCKER_CONTEXT`, `CONTAINER_HOST` and `REGISTRY_AUTH_FILE` for those that pull images; other `DOCKER_*` variables need `--scanner-env`). Anything else, cloud credentials included, is passed on only when named: `--scanner-env 'AWS_*'` (repeatable, patterns with `*` and `?`) for an ECR image whose credentials come from the environment, for example. The GitHub token is never passed on. This keeps secrets held in environment variables (as on CI) from a swapped scanner; it is not a sandbox, as the program still runs as you and can read your files |
| `--from-trivy-json`, `--from-grype-json` | Use an existing JSON report instead of running the scanner; a file that is not that scanner's report is refused (exit 2) |
| `--release-tag`, `--release-date` | Set the release the input corresponds to, when tags do not match (on GitLab, a tag that ends in alpha, beta, rc, pre, preview, dev or snapshot, perhaps with a number and build details after it, or in a PEP 440 or Maven marker such as `1.0b1` or `3.0.0-M1`, is taken as a pre-release, as GitLab releases carry no such flag) |
| `--grace-days` | A fix must predate the release by this many days to count as missed (default 14) |
| `--unshipped-days` | Days a fix must be public, with no newer release, to count as unshipped (default 90) |
| `--as-of` | Fix the assessment date for reproducible reports |
| `--utc` | Date the assessment by today in UTC rather than your local date, for a team across time zones or a pipeline comparing runs. The time a report was generated is always shown in UTC. No effect with `--as-of` |
| `--min-severity` | Leave findings below a severity out of the reports. Findings in Act now, malicious ones and those whose details could not be loaded are kept, and `--fail-on` and likelihood still see every finding: a gate met only by findings left out is named in a warning |
| `--formats` | Any of `csv,md,json,html,sarif,pdf` (default `csv,md,json,html`; `findings.csv` is always written). `pdf` writes `report.pdf`, the HTML report laid out for A4, with the optional `pdf` extra (`pip install 'oss-intake[pdf]'`, which adds WeasyPrint; WeasyPrint also needs the Pango library from the system, see [its install guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html)). Without it, `--formats pdf` is refused before any work. The renderer fetches nothing: only `data:` URIs are read. `sarif` writes `findings.sarif` (SARIF 2.1.0) for code-scanning dashboards such as GitHub code scanning: one result per finding at the file the package was found in, with decisions and set-aside findings carried as suppressions. A dashboard closes an alert that is missing from the next upload, so upload without `--min-severity`, and give each target its own category (`github/codeql-action/upload-sarif` with `category:`) so an image's results do not replace a lockfile's |
| `--offline` | No network enrichment (OSV, deps.dev, GitHub, Scorecard, KEV, EPSS, exploit sources) |
| `--no-epss`, `--no-kev`, `--no-scorecard`, `--no-fix-dates`, `--no-exploits` | Skip one enrichment source (`--release-age-days 0` skips the new-release check) |
| `--no-latest` | Skip the latest-release lookup for the upgrade comparison, one deps.dev request per vulnerable package (the minimum fix is still checked) |
| `--no-registry-check` | Skip comparing a JAR, wheel, sdist or npm `.tgz` with its registry's published checksum |
| `--label KEY=VALUE` | Inventories and SBOMs: label every package that has no such label yet (repeatable), e.g. `--label owner="Web team"`; labels group packages.csv and the executive summary |
| `--decisions FILE` | Carry assessor decisions into this run: an earlier `findings.csv` with the triage columns filled in, or OpenVEX |
| `--no-workflows` | Skip the audit of the project's GitHub Actions workflows |
| `--trivy-path`, `--grype-path` | Use a scanner executable that is not on PATH |
| `--grype-cosign-certificate`, `--grype-cosign-signature`, `--trivy-cosign-certificate`, `--trivy-cosign-signature` | Instead of a bundle: the signing certificate and signature for the checksums file, as Grype published them before 0.120.0 (`grype_<version>_checksums.txt.pem` and `.sig`). cosign has deprecated these flags, and the report says so; use `--grype-cosign-bundle` for Grype 0.120.0 and later. Needs `--grype-checksums` and `--grype-archive`, and cosign on PATH. Checked against the Sigstore transparency log, so it needs the network and is refused with `--offline`; a bundle (Trivy's) holds its own log entry |
| `--trivy-cosign-identity`, `--grype-cosign-identity` | Certificate identity (regexp) the cosign bundle must match. The default is the project's release workflow: `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v<version>` for Trivy, `https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main` for Grype |
| `--max-db-age-days N` | Stop the run with exit 1 when the vulnerability database Trivy or Grype used is older than N days, or its build date cannot be read: findings from an old database miss recent advisories, and a clean report from one would mislead. It is judged after the scan, which updates a stale database itself (Grype's from its report, Trivy's by asking Trivy again), so it fails when the update could not happen, for example offline or with `--skip-db-update`. Off by default. Works with `--from-grype-json`; refused (exit 2) with `--from-trivy-json`, whose report does not say, and on a run that uses neither scanner |
| `--timeout` | Seconds before a scanner run is abandoned (default 1800) |
| `--top` | Number of findings listed in the summary (default 25; all are in findings.csv) |
| `--quiet` | Print only the result line and errors |
| `--likelihood`, `--likelihood-config FILE` | Add the 5x5 likelihood heuristic, with optional custom rules |
| `--fail-on-likelihood N` | Exit code 3 when the suggestion is N or higher, for pipelines. When a rule at N or higher depends on evidence from a source that failed on this run (CISA KEV, malicious package data, EPSS or the exploit indexes did not load), the gate fails with exit 1 rather than passing on the lower result, and names what was missing. A source you turned off (`--offline`, `--no-kev`) is your choice, reported in the run, and does not do this |
| `--fail-on LIST` | Exit code 3 when any is found, for CI: `malicious`, `kev`, `act` (Act now: packages only; a known-bad VS Code or browser extension, which the executive summary also counts under Act now, fails `malicious`), `critical`, `high` (high or critical), `recent` (a release newer than `--release-age-days`; a version in a registry deps.dev covers that has no date there yet, as for a release only hours old, fails it with exit 1, while registries deps.dev does not cover are left to `unknown-age`), `unknown-age` (a language package version with no release date on deps.dev: not indexed yet, as for a release only hours old, or a registry deps.dev does not cover, such as RubyGems and CRAN; versions that could not be looked up are named, and components without a usable package URL are listed as not checked instead), `mismatch` (registry checksum: fails with exit 1 when the file could not be compared, and is refused for an image, `--package`, a folder, lockfile, SBOM, renv.lock or package list), `unchecked` (an SBOM component or renv.lock package that could not be checked: a type no source covers, no usable package URL, or an renv.lock package not from CRAN; refused for anything but an SBOM or renv.lock, as only they list what was left out), `permission-drift` (a browser extension update, with `--compare-with`, that asks for more than the older version: a new permission or site pattern, optional ones included, new content-script sites, or a new update address; refused without `--compare-with`), `modified` (an installed Chrome, Edge or Brave extension whose files are not those its store signed, or whose signed list is not valid; fails with exit 1 when an extension that should have a valid list could not be checked, or when none could; refused for a `.crx`, Firefox, Safari, an SBOM and anything that is not an installed or unpacked extension). Findings set aside by evidence or a decision do not count, apart from malicious packages. A gate whose check is turned off is refused (exit 2); one whose check could not run fully fails with exit 1 rather than passing |
| `--release-age-days N` | Flag language package versions published fewer than N days ago (default 7; `0` turns it off). Compromised releases are usually live only for hours or days, before any advisory exists. One deps.dev request per package version, up to `--release-age-max` |
| `--release-age-max N` | Release-date lookups for at most N package versions, counted after duplicates across hosts are merged (default 400); the rest are reported as not checked, never as old |
| `--cache-dir DIR`, `--no-cache` | Where slowly changing lookups are kept between runs: OSV advisory details for a day, deps.dev release dates for 30 days, latest versions for a day, proof-of-concept lists for 7 days (default: the user cache folder, e.g. `~/.cache/oss-intake` or `~/Library/Caches/oss-intake`). Which advisories affect a version, KEV, EPSS and the exploit indexes are always fetched fresh, and "not found" is never kept (a release only hours old may not be indexed yet). A folder other users can write to, or one below a folder they can write to, is not used; on Windows, where the folders' security descriptors are read the same way, a folder outside your user profile is also not used unless you add `--trust-cache-dir` to confirm only you can write to it (recorded in `assessment.json`; it never overrides what the permissions show). `--no-cache` keeps nothing |
| `--sbom` | Also write a CycloneDX SBOM to `raw/` |

Other commands: `oss-intake doctor` (scanner paths, versions, hashes and known-bad status; `--trivy-path` and
`--grype-path` as for `scan`) and `oss-intake verify`, which checks a downloaded file:

| `verify` option | Purpose |
|---|---|
| `--file` | The downloaded file to check (required) |
| `--checksums` | A `sha256sum`-style checksums file from the release, e.g. `trivy_0.76.1_checksums.txt` |
| `--sha256` | An expected SHA-256 instead of a checksums file |
| `--name` | The entry to look up in the checksums file (default: the file's name) |
| `--cosign-bundle`, `--cosign-identity` | Also verify a Sigstore bundle with cosign, against a certificate identity regexp |

Exit codes: `0` success, `1` error (including any integrity failure, a scanner failure, or an OSV outage when OSV
is the only source), `2` invalid input (found before any scanning), `3` a `--fail-on` or `--fail-on-likelihood`
threshold reached.

When a source was not consulted (`--offline`, `--no-kev`, `--no-exploits`, `--no-epss`, a failed download, or no
OSV query), the reports show it as "not checked" in grey rather than as a green zero, the Routine reasons say
which checks did not run, assessment.json records each source's state under `checks`, and the summary line ends
with `not_checked=` and the sources concerned.

`GITHUB_TOKEN` is optional. It is only sent to `api.github.com`, and it is never logged or written to reports.

## How release lag is measured

For each finding with a fix, `oss-intake` picks the nearest fixed version above the installed one (so a fix on
an older branch is not counted for a newer one) and looks up when that version was published.

| Metric | Meaning |
|---|---|
| Fix exists upstream | A fixed version of the dependency is known |
| **Fix existed before release** | The fixed version was published at least `--grace-days` (14) days before the project's release: the project could reasonably have shipped it |
| Fix within grace period | Published in the 14 days before release; shown but not counted as missed |
| **Unshipped** | Forward-looking: the fix has been public for `--unshipped-days` (90) or more and the scanned release is still the project's latest |
| Likely already fixed | Installed version equals a listed fix apart from a build label such as `.jre11`; flagged and excluded from lag |
| Fix published after release | The fix arrived later; this is normal lag for the next release |
| Days a fix has been available | Assessment date minus the fixed version's publish date |
| CVE published before release | Secondary signal. A CVE can be public before any fix exists, so this overstates lag on its own |

Fix dates come from deps.dev for language packages, from Packagist for PHP Composer packages, from crandb
(r-hub's database of CRAN releases) for R packages in an `renv.lock`, falling back to the GitHub release date for Go modules
hosted on GitHub that deps.dev does not index. For Debian packages they come from the Debian security advisory
that shipped the fix (DSA or DLA, by the scanner's advisory ID or the exact fixed version), dated from the Debian
security tracker's advisory lists, with OSV as a fallback. Fixes that shipped without an advisory are dated from the
Debian point release (13.6 and so on) that included the fixed version, from the suite's ChangeLog; fixes still in
proposed-updates stay unknown, with a note. For Ubuntu packages they come from the Ubuntu
Security Notice (USN) that fixed the CVE in that release and source package at that version, found through OSV;
failing that, from Launchpad's publishing history: when that exact version was first published to the release in
the Release, Security or Updates pocket.
For RHEL and UBI packages they come from the Red Hat advisory (RHSA) that Trivy reports, dated from Red Hat's
CSAF document. For Alpine packages they come from the aports commit history on the image's release branch: a commit naming the
CVE, or the fixed version for a new upstream release (set `GITHUB_TOKEN`, one request per package).
For Amazon Linux 2023 and Amazon Linux 2 they come from the ALAS advisory that lists the CVE for that package at
exactly the fixed version, found in the repository metadata dnf reads (cdn.amazonlinux.com: mirror.list, then
repomd.xml, then updateinfo.xml.gz, checked against the SHA-256 in repomd.xml; always the latest repository), and
dated by the "Advisory Released Date" on its alas.aws.amazon.com page (one request per advisory, up to 300). The
metadata's own issued date is usually a few days earlier than the release; it is used only when a page cannot be
read, and the date's source says so. For Amazon Linux 2023, repomd.xml's own signature (repomd.xml.asc, by the
Amazon Linux 2023 key, bundled and pinned by the fingerprint AWS publishes) is checked first, as dnf does with
`repo_gpgcheck` on; a signature that is missing or does not verify leaves Amazon Linux 2023 fixes undated, with a
warning. This check needs the `signatures` extra; without it the run says the metadata was protected by HTTPS only.
Amazon Linux 2 publishes no signature, so its metadata is protected by HTTPS only. AL2 Extras packages
(kernel-5.10, docker and others) and the original Amazon Linux AMI are not covered yet.
For the Go standard library they come from the Go release history (go.dev/doc/devel/release).
Packages with no dated source yet, such as runtimes detected only from a binary, are counted as
"fix date unknown" rather than guessed. The `fix_date_source` column in findings.csv shows where each date came from.

## Example output

Taken from the synthetic test fixtures (`tests/fixtures`, fictional project `example/webapp`) so it shows
the format, not a judgement of any real project. This section is regenerated from the code by
`scripts/readme_sync.py`, and the test suite fails if it falls out of date. A real report on six compromised npm
releases is in the [live sample](https://ntavakol.github.io/OSS-Intake/samples/compromised-npm/report.html).

<!-- generated:example-output -->
```text
findings=7 critical=2 high=4 with_fix=6 fix_before_release=4 fix_date_unknown=0 likelihood=5(Almost certain,confidence=normal)
```

| Group | ID | Severity | CVSS | Exploit | Package | Installed | Fix | Fix before release | Days fix available |
|---|---|---|---|---|---|---|---|---|---|
| Act now | CVE-2099-0003 | HIGH | 7.5 (3.1, ghsa) | known exploited | io.netty:netty-codec-http | 4.1.100.Final | 4.1.108.Final | yes | 244 |
| Act now | CVE-2099-0005 | HIGH | 7.5 (3.1, ghsa) | weaponised | com.fasterxml.jackson.core:jackson-databind | 2.17.0 | 2.17.1 | yes | 221 |
| Act now | CVE-2099-0002 | HIGH | 7.5 (3.1, ghsa) | weaponised | com.fasterxml.jackson.core:jackson-databind | 2.17.0 | 2.17.2 | no | 129 |
| Review | CVE-2099-0001 | CRITICAL | 9.8 (3.1, ghsa) | none indexed | org.springframework:spring-web | 6.1.10 | 6.1.12 | yes | 290 |
| Review | CVE-2099-0006 | CRITICAL | 9.8 (3.1, ghsa) | public exploit | com.fasterxml.jackson.core:jackson-databind | 2.17.0 | 2.17.3 | no | 113 |
| Routine | CVE-2099-0004 | HIGH | 7.1 (3.1, ghsa) | proof of concept | org.springframework:spring-web | 6.1.10 | none | no fix | n/a |
| Routine | CVE-2099-1000 | MEDIUM | 7.5 (3.1, ghsa) | none indexed | libc6 | 2.39-0ubuntu8.4 | 2.39-0ubuntu8.5 | yes | 254 |
<!-- /generated:example-output -->

The summary also covers scope (scanner versions, database dates, hash verification), project health,
agreement between sources and any warnings. See [docs/validation.md](https://github.com/ntavakol/OSS-Intake/blob/main/docs/validation.md) for checking the
tool against a real public image.

Six compromised npm releases, scanned for real: the
[live sample report](https://ntavakol.github.io/OSS-Intake/samples/compromised-npm/report.html), and
[why that is the case for scanning on a schedule](https://ntavakol.github.io/OSS-Intake/), not once at approval.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ntavakol/OSS-Intake/main/docs/images/report-dark.png">
  <img alt="oss-intake report on a lockfile with six compromised npm releases: six malicious packages flagged first" src="https://raw.githubusercontent.com/ntavakol/OSS-Intake/main/docs/images/report-light.png" width="900">
</picture>

## Exploit availability and advisory conditions

Each finding gets the strongest public exploit evidence found: known exploited (CISA KEV), weaponised (a
Metasploit module or Nuclei template), public (Exploit-DB), proof of concept (GitHub repositories only, which
are noisy and sometimes malicious), or none indexed. "None indexed" means none was found in those sources, not
that none exists; when a source cannot be reached the finding is "not checked" instead. The `conditions`
column quotes the advisory's own statement of when the finding applies (for example "only if the application
uses XsltView"), word for word, so the assessor can check it against the deployment.

## Go reachability (optional)

With `--reachability`, Go binaries in the scan are checked with Go's official
[govulncheck](https://go.dev/doc/security/vuln/) in binary mode, which reports whether a vulnerable function is
actually linked into the binary. Install it yourself (`go install golang.org/x/vuln/cmd/govulncheck@v1.1.4`);
oss-intake never downloads it. For an image, the binaries are copied out with Docker (`docker create` and
`docker cp`) or `crane export`. A finding whose vulnerable functions are absent from every binary it was seen
in is marked "not reachable" and, if you pinned govulncheck with `--govulncheck-sha256`, set aside in triage
with the govulncheck ID as the reason. Without the pin it stays in its group with the verdict in the reason: an
unchecked executable could say "not reachable" of anything. One whose function is present is marked
"reachable". Counts and likelihood do not change: the vulnerable version is still shipped.
This covers Go only; for other languages the advisory conditions are the assessor's guide.

## Suggested triage

Each finding is placed in one group, with its reason, as a reading order for the engineer: **Act now** (a known
malicious package, CISA KEV, or a Metasploit or Nuclei exploit), **Review** (an Exploit-DB exploit, EPSS 0.1 or more, or a critical whose
advisory states no conditions), **Check conditions** (the advisory says when it applies; confirm against the
deployment), **Routine** (none of these) and **Set aside** (only with evidence: a kernel header package in a container image, the
installed version already matches a fix, govulncheck shows the vulnerable function is not in the binary, or the
assessor recorded the finding as not affected or fixed). No group says a finding carries no risk.

## Carrying decisions between runs

Scanning on a schedule only works if a finding assessed once does not have to be assessed again. Each run's
`findings.csv` has three columns for the assessor:

| Column | Values |
|---|---|
| `triage_status` | `not_affected`, `affected`, `fixed` or `under_investigation` (OpenVEX statuses; "false positive", "risk accepted", "patched" and "investigating" are accepted too), or `mitigated` for a compensating control: not affected, with the justification `inline_mitigations_already_exist`, never reported as fixed |
| `triage_notes` | Why. Required for `not_affected` and `mitigated`. Line breaks and a leading `-`, `=`, `+` or `@` are kept exactly |
| `triage_reachable` | `no` records that the vulnerable code is not in the execution path |
| `triage_justification` | Optional OpenVEX justification for `not_affected`, e.g. `component_not_present` or `vulnerable_code_not_present`; filled in from an OpenVEX file |

Fill them in for the findings you have assessed, then pass the file to the next run:

```bash
oss-intake --image owner/app:1.5.0 --repo owner/app --out ./reports-2 --decisions ./reports-1/findings.csv
```

Each decision applies to the same vulnerability (by ID or alias) in the same package; when there are decisions for
several versions, the one for the installed version wins. For OS packages an OpenVEX product such as
`pkg:deb/ubuntu/libc6@...` matches package `libc6`. `not_affected` and
`fixed` set the finding aside, with the note as the reason; `affected` and `under_investigation` keep its group
and add the note. A decision made for another installed version still applies but is marked for review, a
decision whose vulnerability is no longer found is listed as resolved, and a decision never sets aside a
malicious package. Decisions are validated before anything is scanned.

The new `findings.csv` comes out with the decisions filled in (and `triage_decided_version`), so the next run
takes it as is and only new findings are blank. Every run with decisions also writes `openvex.json`
([OpenVEX](https://openvex.dev) v0.2.0), which Grype and Trivy can read (`--vex`), and `vex.cdx.json`
(CycloneDX 1.6 VEX) for Dependency-Track. In the CycloneDX file not_affected, affected, fixed and
under_investigation become `not_affected`, `exploitable`, `resolved` and `in_triage`, and components use the package
URL as their reference; an import matches only where the receiving project identifies components by the same
purl. An OpenVEX file is accepted as `--decisions` too. Those tools act on a VEX statement without review, so
a decision goes out as made only when it was made for the installed version in a named ecosystem; one made for
another version, without a version, or matched by name alone is exported as under investigation (`in_triage`),
saying why.

## Likelihood heuristic

Off by default. With `--likelihood`, the first matching rule wins:

<!-- generated:likelihood-rules -->
| Level | Default rule |
|---|---|
| 5 Almost certain | A package listed as malicious (OpenSSF malicious packages, or a CWE-506 advisory) is present |
| 5 Almost certain | A known-exploited (CISA KEV) vulnerability has a fix the project has not shipped |
| 4 Likely | A finding with an upstream fix has a ready-to-use public exploit (Metasploit module or Nuclei template) |
| 4 Likely | A finding with an upstream fix has a high predicted exploitation probability (EPSS 0.5 or more) |
| 4 Likely | Critical fixes were available before release and the project shows weak upkeep |
| 4 Likely | Critical fixes have been available for a long time and the project has not released since |
| 3 Possible | A finding with an upstream fix has a notable predicted exploitation probability (EPSS 0.1 or more) |
| 3 Possible | A finding with an upstream fix has a published exploit (Exploit-DB) |
| 3 Possible | Critical, or several high, fixes were available before release and not shipped |
| 3 Possible | Critical, or many high, fixes have been available upstream for a long time with no newer release |
| 2 Unlikely | High or critical findings exist with upstream fixes |
| 1 Rare | No high or critical findings with available fixes |
<!-- /generated:likelihood-rules -->

Unknown signals (no Scorecard score, say) never trigger a rule. With `--fail-on-likelihood`, though, a rule that
rests on evidence from a source that failed (CISA KEV, malicious package data, EPSS, the exploit indexes) is
undecided, and the gate fails with exit 1 if that rule is at or above its threshold. To use your own rules, copy
`DEFAULT_CONFIG` from [likelihood.py](https://github.com/ntavakol/OSS-Intake/blob/main/src/oss_intake/likelihood.py) into a JSON file and pass
`--likelihood-config`.
<!-- generated:likelihood-metrics -->
The available metrics are `archived`, `critical_fix_at_release`, `critical_fix_unshipped`, `critical_with_fix`, `days_since_latest_release`, `fix_date_unknown`, `high_fix_at_release`, `high_fix_unshipped`, `high_with_fix`, `kev_with_fix`, `malicious`, `max_days_fix_available`, `max_epss_with_fix`, `public_exploit_with_fix`, `release_date_known`, `scanned_is_latest`, `scorecard_score`, `weaponised_with_fix` and `with_fix`.
<!-- /generated:likelihood-metrics -->

## Data sources and their terms

oss-intake fetches public data at run time and repeats parts of it in the reports (advisory summaries,
identifiers, scores). It does not redistribute the sources; their terms apply to what you do with the reports.
The live feeds read from a repository's main branch (marked *) are trusted as published: a compromised upstream
repository could add or hide exploit evidence, though never a vulnerability.

| Source | Used for | Terms |
|---|---|---|
| [OSV.dev](https://osv.dev) | Which advisories affect a version, advisory details | Per source; GitHub advisories are CC-BY-4.0 ([OSV data sources](https://google.github.io/osv.dev/data/)) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploited in the wild | Public, from the US government |
| [FIRST EPSS](https://www.first.org/epss/) | Exploitation probability | FIRST's EPSS usage terms: free to use, credit FIRST |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) * | Public exploit index | The repository's licence (GPL-2.0) |
| [Metasploit](https://github.com/rapid7/metasploit-framework) * | Module metadata | BSD-3-Clause |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) * | Template index | MIT |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) * | Proof-of-concept listings | See the repository |
| [deps.dev](https://deps.dev) | Release dates, latest versions | See deps.dev |
| [OpenSSF Scorecard](https://scorecard.dev) | Project health (`--repo`) | See scorecard.dev |
| [GitHub](https://github.com) | Project health and releases (`--repo`) | GitHub's API terms |
| Package registries (npm, PyPI, Maven Central, Packagist), Debian, Ubuntu (Launchpad), Red Hat, Amazon Linux (ALAS) | Checksums, fix dates | Each registry's or distribution's terms |
| [crandb](https://github.com/r-hub/crandb) (r-hub) | R package fix dates | See the repository |
| [VS Code Marketplace removal list](https://github.com/microsoft/vsmarketplace) * | Removed extensions | See the repository |
| [JetBrains Marketplace](https://plugins.jetbrains.com) | JetBrains plugin metadata, `--jetbrains-plugin` downloads | The JetBrains Marketplace Agreement |
| [Open VSX](https://open-vsx.org) | Extension metadata, `--extension` downloads | The Eclipse Foundation's Open VSX terms |
| [retire.js](https://github.com/RetireJS/retire.js) (bundled, not fetched) | Recognising JavaScript libraries copied into extensions; version ranges for the advisories OSV cannot give | Apache-2.0; `src/oss_intake/data/jslibs.json` records the commit, and `scripts/refresh_jslibs.py` rebuilds it |

The test fixtures shipped in the source package include advisory records from the GitHub Advisory Database
(CC-BY-4.0) and real Trivy and Grype output with advisory text from NVD, GitHub, Red Hat, Debian and Ubuntu;
NOTICE credits them.

## Limitations

- Results depend on the scanners' vulnerability databases and drift as those databases update. The report
  records scanner and database versions so a result can be reproduced or explained.
- Trivy and Grype detect packages independently, so their disagreement is informative. OSV is queried with
  Trivy's package list, so it is an independent database check, not an independent detector.
- Severity is the highest any source reported, which is conservative. Per-source severities are in the CSV.
- For a container image (`--image`, or SBOMs that all describe an image), kernel CVEs reported against kernel
  header packages (`linux-libc-dev` and similar) are set aside and excluded from lag and likelihood, because a
  container uses the host's kernel. They stay in findings.csv with a note; assess the host kernel separately. Use
  `--include-kernel-headers` to count them. For a folder, an artifact or any other SBOM, which may be a host or
  VM image running that kernel, they count like any finding.
- A warning is added when the output folder can be written by other users (or replaced through a folder above
  it), as they could replace or delete the reports after the run. Use a folder only you can write to.
- Version comparison is ecosystem-agnostic and approximate. It only affects which fix date is used. Build
  labels (`.jre11`, `-jre`, `-android`) are ignored when comparing.
- Scanners can read a JAR's version without its build label and report an already-fixed build as vulnerable
  (seen with `mssql-jdbc 12.10.2.jre11`). These rows are kept, marked in the `note` column and excluded from lag.
  OSV inherits the same mistake because it is queried with the scanner's version.
- The OpenSSF Scorecard API only covers repositories in its scheduled dataset. "Not scored" is not a
  negative signal.
- Release matching expects GitHub, GitLab or Codeberg releases whose tags resemble the image tag (`1.2.3`, `v1.2.3`,
  `name-1.2.3`, `release-1.2.3`), and also tries the tag without a variant suffix (`2.528-jdk21` matches
  `jenkins-2.528`). If nothing matches, lag metrics are not computed rather than measured against the
  wrong release. Use `--release-tag` or `--release-date` in that case. Failing both, the image's build date is
  used and labelled "image build date": lag then means "fixes that existed when the image was built"
  (disable with `--no-image-date`). When the image was built after the release it is matched to (official images
  are rebuilt with newer OS packages under the same tag), the OS packages are also measured against the build:
  how many of their fixes were public before the image was rebuilt, beside the lag against the release.
- Fix dates are unavailable for Amazon Linux 2 Extras packages, the original Amazon Linux AMI and runtimes found only
  in binaries. When more than half of the fixes lack
  a date, the likelihood suggestion is marked low confidence: read it as "not enough evidence", not "low risk".
- Health signals come from GitHub, GitLab and Codeberg; Scorecard covers GitHub and GitLab, and the workflow
  audit GitHub Actions only.
- Trivy does not catalogue installed R (CRAN) packages, so R libraries inside an image are not assessed.
- Runtimes detected from binaries (`binary` in the coverage table) have no package registry to date fixes
  from, so they always show as "fix date unknown".

Planned work is in [BACKLOG.md](https://github.com/ntavakol/OSS-Intake/blob/main/BACKLOG.md). How the code is put
together, for anyone who wants to change it: [docs/architecture.md](https://github.com/ntavakol/OSS-Intake/blob/main/docs/architecture.md).

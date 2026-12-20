# oss-intake admin guide

Step by step: how to get each common result with the
[command builder](https://ntavakol.github.io/OSS-Intake/builder/). Each section says when to use it, what you
need, what to pick in the builder, the command it gives you, and what to read in the report. Every example has a
link that opens the builder with it already filled in, so you can change it to your own names and copy.

For every option and how the numbers are worked out, see the [guide](guide.md).

- [Before you start](#before-you-start)
- [The quickest way: paste what you were given](#the-quickest-way-paste-what-you-were-given)
- [Check a container image](#check-a-container-image)
- [Check a project's dependencies (a lockfile)](#check-a-projects-dependencies-a-lockfile)
- [Check a file you downloaded or built](#check-a-file-you-downloaded-or-built)
- [Check VS Code extensions](#check-vs-code-extensions)
- [Check JetBrains plugins](#check-jetbrains-plugins)
- [Check browser extensions](#check-browser-extensions)
- [Check an SBOM or a package list](#check-an-sbom-or-a-package-list)
- [Check a few packages by name](#check-a-few-packages-by-name)
- [Check a GitHub project's health](#check-a-github-projects-health)
- [Block a CI pipeline](#block-a-ci-pipeline)
- [Re-run and keep your earlier decisions](#re-run-and-keep-your-earlier-decisions)
- [Reading any report](#reading-any-report)

## Before you start

1. Install oss-intake: `pipx install oss-intake` (on Windows without pipx, see
   [Install](guide.md#install)). Check it with `oss-intake --version`.
2. For a container image, a lockfile or a file you downloaded, install
   [Trivy](https://github.com/aquasecurity/trivy), pinned and verified as the guide describes in
   [Install the scanners yourself](guide.md#install-the-scanners-yourself-pinned-and-verified). Grype is optional.
   Package names, package lists and SBOMs need no scanner.
3. Optional: set `GITHUB_TOKEN` to raise the GitHub rate limit when you use `--repo`. It is only sent to
   api.github.com.
4. Open the [command builder](https://ntavakol.github.io/OSS-Intake/builder/). It opens on **Guided**. In the
   **Command** panel, **bash / zsh** (macOS, Linux) or **PowerShell** (Windows) sets the quoting.

On Windows the builder starts on PowerShell, elsewhere on bash / zsh. The builder has four steps: **1. What are you checking?**, **2. Details**, **3. What do you want back?** and
**4. Review**. **Next** stays unavailable until the step is complete, and says why. **4. Review** starts with
**Before you run it** (what the computer needs, with commands to copy) and **After it runs** (which file to open
and what to read first). Beside every step,
**What this command will do** says what the command checks, what it sends where, when it fails and what it does
not check. Read it before you copy.

## The quickest way: paste what you were given

Most checks start from something someone sent you: a link, an install command, a package name or a file. Paste
it into **Paste what you were given** at the top of the first step, and press Enter or **Set it up**. The builder
says what it recognised (for example "an npm package: chalk 5.6.1"), fills in the details and a folder name for
the report, and moves on to **3. What do you want back?**. Check the details, then carry on as in the sections
below.

| You paste | It sets up |
|---|---|
| `https://www.npmjs.com/package/chalk/v/5.6.1` or `npm install chalk@5.6.1` | the npm package chalk 5.6.1 |
| `https://pypi.org/project/requests/2.34.2/` or `pip install requests==2.34.2` | the PyPI package requests 2.34.2 |
| `npm install chalk@5.6.1 debug@4.4.2` | both packages, in one check |
| A Maven Central or mvnrepository link to a version | that Maven package |
| `docker pull nginx:1.27`, `nginx:1.27`, or a Docker Hub link to that tag's layers | the container image nginx:1.27 |
| `https://github.com/owner/name` | the GitHub project's health |
| `package-lock.json`, `requirements.txt`, `app-2.4.1.jar`, `packages.csv`, `sbom.cdx.json` | the matching file check |

When it needs one more thing, it asks with buttons: "Which kind of package is chalk 5.6.1?" or "Is owner/app a
GitHub project or a container image?". When it cannot help, it says why and what to do instead, for example:

- a link or command with no version, a range such as `^5.0.0`, or a tag such as `latest` or `next`: oss-intake checks one exact
  version, and the page looks nothing up, so it cannot find one for you;
- an image with no tag;
- `package.json` or `build.gradle`: these list ranges, so it tells you which lockfile to check instead;
- a VS Code Marketplace link: the page downloads nothing, so it says how to get the `.vsix` without installing
  (Download VSIX in VS Code), or to paste `~/.vscode/extensions` for everything installed;
- a browser extension (a `.crx`, a `.xpi`, a Mac `.app` or `.appex`, or a store link): the guided steps do not
  set it up yet, so it gives the command to run instead, as in
  [Check browser extensions](#check-browser-extensions). A store link gets the same advice, as neither the page
  nor oss-intake downloads from a store.

## Check a container image

**When:** before you run a third-party image, or to see what a vendor's image ships.

**You need:** Trivy. The scanners read the image from Docker (or another local runtime) or pull it from the
registry.

1. In **1. What are you checking?**, pick **A container image**, then **Next**.
2. In **Which image?**, type the image with an explicit tag or digest, such as `owner/app:1.2.3`. An image
   without a tag is refused: "latest" changes under you.
3. Leave **Where should the scanners read it from?** on **Let the scanners choose**, or pick **remote** if you
   have no Docker.
4. In **Where is the source on GitHub?**, type the project, such as `owner/app`. This adds release cadence, the
   OpenSSF Scorecard, the workflow audit and release lag. Leave it empty if you do not know it.
5. **Next**. In **3. What do you want back?**, keep **A report to read**, and set **Folder for the report**.
6. **Next**, read **4. Review**, then **Copy** in the Command panel.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=image&cmd=scan&image=owner%2Fapp%3A1.2.3&repo=owner%2Fapp&out=report-app)

```bash
oss-intake --image owner/app:1.2.3 --repo owner/app --out report-app
```

**Read the result:** open `report-app/report.html`. Malicious packages come first, then the **Act now** group
(known exploited, or a ready-made exploit). **Fix existed before release** counts fixes the project could have
shipped and did not; it needs a GitHub release whose tag matches the image tag (otherwise the image's build
date is used, and the report says so).

**Make it stronger:** in **All options**, under **Scanners and image**, set `--trivy-version` and
`--trivy-sha256` so a swapped scanner is refused before it runs. **What this command will do** lists this under
**Doesn't check** until you do.

## Check a project's dependencies (a lockfile)

**When:** before you adopt a library or tool from its source: an npm project, a Python project, or a VS Code
extension's source code.

**You need:** Trivy, and the project's lockfile: `package-lock.json`, `requirements.txt`, `poetry.lock`,
`pom.xml`, `go.sum`, `Cargo.lock` and others. If an npm project has only `package.json`, make the lockfile
without running its code: `npm install --package-lock-only --ignore-scripts`. Only the file is read: nothing is
downloaded or installed.

1. Pick **A project's dependency list**, then **Next**.
2. In **Where is it?**, type the path to the lockfile, such as `~/projects/web-app/package-lock.json`.
3. In **Where is the source on GitHub?**, type the project, such as `owner/web-app`.
4. **Next**, keep **A report to read**, set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=lockfile&cmd=scan&path=%7E%2Fprojects%2Fweb-app%2Fpackage-lock.json&repo=owner%2Fweb-app&out=report-web-app)

```bash
oss-intake --path ~/projects/web-app/package-lock.json --repo owner/web-app --out report-web-app
```

**Read the result:** `report.html`, as for an image. A clean result covers the listed dependencies only: not the
project's own code, and not whether what you install (a VS Code `.vsix` from the Marketplace, say) was built from
this source. **Doesn't check** in the builder says so for this choice.

## Check a file you downloaded or built

**When:** you were sent a JAR, a wheel, an npm `.tgz` or a binary, and want to know what is in it and whether it
is the file the project published.

**You need:** Trivy. For a JAR, WAR, wheel, sdist or npm `.tgz`, oss-intake also compares the file with the
checksum its registry (Maven Central, PyPI or npm) publishes for that version.

1. Pick **A file or folder you downloaded or built**, then **Next**.
2. In **Where is it?**, type the path, such as `~/Downloads/app-2.4.1.jar`, and the project in **Where is the
   source on GitHub?** if you know it.
3. **Next**. To fail when the file is not the published one, pick **A pass or fail check, for CI** and tick
   **A package is known malware** and **The file doesn't match the checksum its registry publishes**.
4. Set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=artifact&cmd=scan&path=%7E%2FDownloads%2Fapp-2.4.1.jar&repo=owner%2Fapp&out=report-app-jar&fail_on=malicious%2Cmismatch)

```bash
oss-intake --path ~/Downloads/app-2.4.1.jar --repo owner/app --out report-app-jar --fail-on malicious,mismatch
```

**Read the result:** a checksum mismatch leads the report: the file is not the one the project released
(rebuilt, repackaged or tampered with). The exit code is 3 for a mismatch or malware, and 1 if the file could not
be compared (a binary, a JAR without its Maven details, or a version the registry does not have). A match proves
only that the file is the published one, not that it is safe.

## Check VS Code extensions

**When:** before you install an extension from a `.vsix` someone sent you, or to check every extension already
installed on a machine. This works for VS Code, and for Cursor, VSCodium and Windsurf, which keep extensions the
same way.

**You need:** Trivy, and the extensions themselves: a `.vsix` file, one installed extension's folder, or the
whole extensions folder (`~/.vscode/extensions`; Cursor uses `~/.cursor/extensions`, VSCodium
`~/.vscode-oss/extensions`). Nothing in an extension is installed or run. A `.vsix` is unpacked into a temporary
folder with limits, and one that tries to write outside it is refused.

To check an extension before you install it, get its `.vsix` without installing it: in VS Code, open the
Extensions view, search for the extension and click its name to open its page (not Install), then click the
gear icon next to Install and choose Download VSIX, and save it in your Downloads folder. A `.vsix` is a
zip: downloading it runs nothing. The Marketplace website itself no longer offers the download. Extensions on
[open-vsx.org](https://open-vsx.org) (the registry Cursor and VSCodium use) have a download link on their page;
that copy is published separately from the Marketplace one (by the author or by Open VSX's own publishing
project), so check the publisher is the one you expect.

1. Pick **A VS Code extension**, then **Next**.
2. In **Where is it?**, type the path: the `.vsix` you downloaded, or `~/.vscode/extensions` for everything
   installed.
3. **Next**. To fail when an extension was removed from the Marketplace as malware, pick **A pass or fail check,
   for CI** and tick **A package is known malware**.
4. Set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=vscode&cmd=scan&path=%7E%2F.vscode%2Fextensions&out=report-vscode-extensions&fail_on=malicious)

```bash
oss-intake --path ~/.vscode/extensions --out report-vscode-extensions --fail-on malicious
```

**Read the result:** the VS Code extensions section of `report.html` has one row per extension:

- Marketplace removal list: whether Microsoft removed it, and why. Removed as malware leads the report and
  fails the gate: uninstall it and treat machines that ran it as compromised. Removed for impersonation or as
  untrustworthy is a warning: it may be a copy of another extension, so check who publishes it.
- Indicators: what its own files show it can do, each with the file and line: starting with VS Code,
  starting programs, native code, code built from text, hidden characters, long encoded strings, and other
  extensions it installs. An extension runs with your rights, so read each one against what the extension is
  for: a terminal tool starts programs, a colour theme should not.
- Findings in the packages it ships: how many of the run's findings come from that extension, with the
  critical and high ones counted: from the npm packages it ships, the programs in it, and the SBOMs or lockfiles
  it carries (Pylance ships SBOMs of its bundled language server; findings from those are counted separately,
  and only Microsoft can fix them in a Pylance update). An extension that bundles its code into one file hides them, and the
  report says so: no findings then does not mean none.
- Old versions VS Code has replaced but not yet deleted are marked "old version, not in use". They are still
  checked against the removal list, since their files are still on the machine.
- Repository: what the publisher wrote in `package.json`. It is a claim, not proof, so it is not checked
  unless you add it in **Where is the source on GitHub?**.

VS Code itself disables extensions Microsoft has found to be malicious, but not those removed for other reasons,
and Cursor, VSCodium and a `.vsix` installed by hand do not get that, which is where this check matters most.

## Check JetBrains plugins

**When:** before you install a plugin in IntelliJ IDEA, PyCharm or another JetBrains IDE, or to check every plugin
an IDE already has.

**You need:** Trivy, and the plugin: its ID and version on the JetBrains Marketplace, a plugin file (`.zip` or
`.jar`), or an IDE's plugins folder (on macOS `~/Library/Application Support/JetBrains/<product><version>/plugins`,
on Windows `%APPDATA%\JetBrains\<product><version>\plugins`, on Linux `~/.local/share/JetBrains/<product><version>`).
The ID is on the plugin's Marketplace page. Nothing in a plugin is run. To check the Marketplace's signature on a
plugin file, install the `signatures` extra (with pipx, `pipx inject oss-intake cryptography`).

The guided steps do not set up JetBrains plugins yet. Use the commands below, or open one with its link: it opens
in the builder's **All options** view, where you can change the names and copy.

To check a plugin before you install it, by its Marketplace ID and version (oss-intake downloads that one file,
checks its signature, and removes it after the run):

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&jetbrains_plugin=mobi.hsz.idea.gitignore%404.5.7&out=report-jetbrains-plugin)

```bash
oss-intake --jetbrains-plugin mobi.hsz.idea.gitignore@4.5.7 --out report-jetbrains-plugin
```

To check every plugin an IDE has installed (here IntelliJ IDEA 2026.2 on macOS):

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&path=%7E%2FLibrary%2FApplication%20Support%2FJetBrains%2FIntelliJIdea2026.2%2Fplugins&out=report-jetbrains-plugins)

```bash
oss-intake --path ~/'Library/Application Support/JetBrains/IntelliJIdea2026.2/plugins' --out report-jetbrains-plugins
```

**Read the result:** the JetBrains plugins section of `report.html` has one row per plugin:

- Marketplace: whether the Marketplace lists it, and whether it has blocked it. A blocked plugin leads the report:
  remove it. A plugin the Marketplace does not list (one from a private repository, say) is named, not counted as a
  problem.
- Vendor verified and Version published: whether the Marketplace has verified the vendor, and when this version
  came out. A version published days ago deserves a closer look before it goes on every machine.
- Signature: the Marketplace's signature, checked as the IDE checks it. "DOES NOT MATCH" leads the report: the file
  was changed after the Marketplace signed it, so do not install it. An installed plugin the IDE unpacked has lost
  its signature, and shows as unpacked.
- Findings: the vulnerabilities in the libraries the plugin bundles, counted against it.

## Check browser extensions

**When:** before you install an extension someone recommends or sends you, to check what a browser on this machine
already has, or to check an extension's update before it reaches everyone. This works for Chrome, Edge, Brave,
Firefox and Safari.

**You need:** Trivy (for the packages an extension ships), and one of:

| To check | Give |
|---|---|
| What Chrome, Edge or Brave has installed | `--browser chrome` (or `edge`, `brave`); add `--browser-extension` and the ID from the browser's extensions page for one |
| What Firefox has installed | `--browser firefox`; add `--browser-extension` and the add-on ID for one |
| The Safari extensions in your apps (macOS) | `--browser safari` for the apps in `/Applications`, or `--path` to one `.app` |
| A file someone sent you | `--path` to the `.crx` (Chrome, Edge, Brave) or `.xpi` (Firefox) |
| An extension you are building | `--path` to its folder (the one with `manifest.json`) |

Nothing in an extension is installed or run, and only the profile's extensions folder is read (for Firefox, four
fields of `extensions.json` too: each add-on's ID, whether it is turned on, its signed state and where it was
installed from): settings, history and the
extensions' stored data are never opened. To check signatures (Chromium's on a `.crx`, Mozilla's on a `.xpi`),
and whether an installed Chrome, Edge or Brave extension's files were changed, install the `signatures` extra (with pipx, `pipx inject oss-intake cryptography`). Safari's signatures are checked
with Apple's own tools on a Mac, with nothing to install.

On macOS, a browser's profile is another app's data, and the terminal may need Full Disk Access to read it
(System Settings > Privacy & Security > Full Disk Access: add your terminal and restart it). Without it, oss-intake
stops with "could not be read: permission denied" rather than reporting an empty profile. You can turn the access off
again when you are done. `--browser safari` reads only `/Applications` and does not need it.

The guided steps do not set up browser extensions yet. Use the commands below, or open one with its link: it opens
in the builder's **All options** view, where you can change the names and copy.

Every extension Chrome has installed:

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&browser=chrome&out=report-chrome-extensions)

```bash
oss-intake --browser chrome --out report-chrome-extensions
```

Every extension Firefox has installed, from the profile Firefox opens:

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&browser=firefox&out=report-firefox-extensions)

```bash
oss-intake --browser firefox --out report-firefox-extensions
```

The Safari extensions in the apps in `/Applications`:

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&browser=safari&out=report-safari-extensions)

```bash
oss-intake --browser safari --out report-safari-extensions
```

To fail when an extension is on oss-intake's known-bad list (in CI, or a script that checks machines), add
`--fail-on malicious`:

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&browser=chrome&out=report-chrome-extensions&fail_on=malicious)

```bash
oss-intake --browser chrome --out report-chrome-extensions --fail-on malicious
```

**Read the result:** the browser extensions section of `report.html` has one row per extension, then tables of
the details:

- Known-bad list: an extension listed there, by its ID and version, leads the report and fails
  `--fail-on malicious`: remove it, and treat machines that ran it as compromised.
- Permissions asked for: how many are graded high (such as access to every site, cookies, debugger, native
  messaging) and medium (such as tabs, history, listed sites). The permissions table says what each one allows.
  Read them against what the extension is for: a colour picker that asks to read every site is a question to ask.
- Signals: what its manifest and code show, each with the file and line, such as code built from text (`eval`),
  scripts loaded from the internet, obfuscated code, or an update address that is not the store's. These are
  reasons to read the code, not verdicts.
- Signature: for a `.crx`, the "CRX signature" line under the table (whether Chromium's checks pass, and whether
  the Chrome Web Store signed it too); for Firefox, the Mozilla signature column ("verified: signed by Mozilla"
  is what release Firefox requires); for Safari, the Signed as column (Mac App Store, Developer ID, Apple, ad
  hoc or unsigned). A signature that does not verify leads the report: the files were changed after signing.
  Installed Chrome, Edge and Brave extensions are kept unpacked, so they have no signature to check.
- Turned on (Firefox): whether Firefox has the extension turned on. A turned-off extension is still on the machine.
- Findings: vulnerabilities in the packages the extension ships, including JavaScript libraries copied in as
  plain files (such as `jquery.min.js`), which the report lists with how each was recognised: file name, banner
  comment or exact content. A library it does not know, or one bundled with other code, is not recognised, so no
  findings does not mean none.
- Minified files with no banner: a minified script that starts with no comment and matches no known library may
  be one whose banner was removed. The report lists them and a warning suggests running again with `--deep-js`,
  which reads them more thoroughly. That can take minutes for a large extension, so it shows progress, and stops
  any one file after `--deep-js-timeout` seconds (60 by default), listing it as not checked.

Every Safari extension also ships native code with its app, which oss-intake does not assess; the report says so.

Most compromised extensions arrive as an update to one people already trust. To check an update before you let it
through, keep the version you approved (a store serves only the latest) and compare: `--fail-on permission-drift`
fails when the update asks for more permissions or sites, or changes where it updates from.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&path=%7E%2FDownloads%2Fextension-new.xpi&compare_with=%7E%2FDownloads%2Fextension-approved.xpi&out=report-extension-update&fail_on=permission-drift)

```bash
oss-intake --path ~/Downloads/extension-new.xpi --out report-extension-update --compare-with ~/Downloads/extension-approved.xpi --fail-on permission-drift
```

To find out whether an extension already installed in Chrome, Edge or Brave was changed on this machine, use
`--fail-on modified`. It compares each extension's files with the list the Chrome Web Store signed, and needs the
`signatures` extra. It cannot see an edited `manifest.json`, because the browser rewrites that file itself.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&browser=chrome&out=report-chrome-extensions&fail_on=modified)

```bash
oss-intake --browser chrome --out report-chrome-extensions --fail-on modified
```

### Across many machines

If your machines run [osquery](https://osquery.io), the osquery collector in the repository
([examples/osquery](https://github.com/ntavakol/OSS-Intake/tree/main/examples/osquery), with its query pack) turns
each machine's browser extensions into an SBOM, and oss-intake reports each extension version once, with the
machines that have it. For Chrome, Edge and Brave it grades the manifest osquery read; for Firefox and Safari it
checks the ID and version only, as osquery gives no manifest for them. The extensions' code is not read.

On macOS, osquery needs Full Disk Access to read browser profiles, and without it returns nothing rather than an
error, so a Mac looks as if it had no extensions. Grant it to osquery (on managed Macs, with an MDM privacy
profile; the collector's README has the details). The report names every Mac that lists no browser
extensions, so one osquery could not read is not counted as clean.

With the pack loaded and the snapshot log collected, make the SBOMs on the log server:

```sh
python3 osquery_sbom.py --out sboms --results /var/log/osquery/osqueryd.snapshots.log
```

Then check them, failing when any machine has an extension on the known-bad list:

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&path=sboms&out=report-fleet-extensions&fail_on=malicious)

```bash
oss-intake --path sboms --out report-fleet-extensions --fail-on malicious
```

## Check an SBOM or a package list

**When:** you want to know whether any of the software you already run is affected: from Artifactory or Nexus,
a spreadsheet, or SBOMs from your build or your hosts.

**You need:** no scanner. A CycloneDX or SPDX SBOM, a folder of them, or a `.csv` with `ecosystem,name,version`
(or `purl`) columns. Extra columns such as `owner` or `system` become labels in the reports.

1. Pick **An SBOM or a package list**, then **Next**.
2. In **Where is it?**, type the path, such as `packages.csv` or a folder of SBOMs.
3. Optional: in **Labels (optional)**, add `owner=Web team` to label every package that has no owner yet.
4. **Next**, keep **A report to read**, set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=inventory&cmd=scan&path=packages.csv&out=report-inventory&label=owner%3DWeb+team)

```bash
oss-intake --path packages.csv --out report-inventory --label 'owner=Web team'
```

**Read the result:** `executive-summary.html` is the page for a manager: how many packages need action now, the
top packages to act on, and totals by owner. `packages.csv` lists every package, worst first, with the minimum
upgrade that fixes what is known and what the latest release still has. Every row is validated before anything
is looked up, so a typo stops the run with its row number.

## Check a few packages by name

**When:** someone asks "are we affected by the compromised chalk release?", or you want to check a version
before you pin it.

**You need:** nothing but oss-intake. No file, no scanner.

1. Pick **Specific packages**, then **Next**.
2. In **Which packages?**, type one per row, such as `npm:chalk@5.6.1`, then **Add another --package** for
   `pypi:requests@2.34.2`. A purl such as `pkg:pypi/django@2.2.0` also works.
3. **Next**, keep **A report to read**, set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=package&cmd=scan&package=npm%3Achalk%405.6.1&package=pypi%3Arequests%402.34.2&out=report-packages)

```bash
oss-intake --package npm:chalk@5.6.1 --package pypi:requests@2.34.2 --out report-packages
```

**Read the result:** the terminal prints one verdict line per package, such as
`chalk 5.6.1 (npm): MALICIOUS release. Remove it.` The full report is in the folder, with
`executive-summary.html` for sharing.

## Check a GitHub project's health

**When:** before you depend on a project at all: does it release, is it maintained, are its own builds safe?

**You need:** the project's `owner/name` on GitHub.

1. Pick **Just a GitHub project's health**, then **Next**.
2. In **Where is the source on GitHub?**, type `owner/name`.
3. **Next**, set **Folder for the report**, **Next**, review and **Copy**. No packages are checked, so there is
   no pass or fail check on findings here.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=repo&cmd=scan&repo=owner%2Fname&out=report-health)

```bash
oss-intake --repo owner/name --out report-health
```

**Read the result:** the **Project health** section: days since the last release and the last push, releases in
the last year, whether it is archived, the OpenSSF Scorecard (if the project is in its dataset; "not scored" is
not a bad sign), and the audit of its GitHub Actions workflows (unpinned or known-bad actions).

## Block a CI pipeline

**When:** you want a build to stop if a dependency is malware, is known to be exploited, or has a high or
critical vulnerability.

**You need:** whatever the input needs (Trivy for a lockfile, as here). The CI job runs oss-intake and checks its
exit code.

1. Pick what the pipeline checks, here **A project's dependency list**, and give its path, here
   `package-lock.json` (relative to where the job runs).
2. In **3. What do you want back?**, pick **A pass or fail check, for CI**, and tick the gates. The three marked
   **recommended** are a good start: **A package is known malware**, **A vulnerability is known to be exploited
   (CISA KEV)** and **A high or critical vulnerability**.
3. Optional: **Also fail if the suggested likelihood is at least** adds a gate on the 1 to 5 likelihood heuristic.
4. Set **Folder for the report**, **Next**, review and **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#what=lockfile&cmd=scan&path=package-lock.json&out=report&fail_on=malicious%2Ckev%2Chigh)

```bash
oss-intake --path package-lock.json --out report --fail-on malicious,kev,high
```

**Exit codes:** 0 passed, 3 a gate was hit, 1 a check a gate needs could not run (the run fails rather than
pass on a check that did not happen), 2 the command was refused before any work. Keep the `report` folder as a
build artifact, so whoever looks at a failed build can see why. For a weekly re-scan that opens an issue when
something new needs action, copy the ready-made workflow in
[examples/scheduled-rescan](../examples/scheduled-rescan/).

## Re-run and keep your earlier decisions

**When:** you assessed the findings once (not affected, fixed, under investigation) and want the next run to
show only what is new.

1. Open the earlier run's `findings.csv` in a spreadsheet and fill in `triage_status` (`not_affected`,
   `affected`, `fixed` or `under_investigation`) and `triage_notes` for the findings you assessed. Save it as CSV.
2. In the builder, set up the same check as before, then open **All options**. Your choices carry over.
3. In the **Evidence sources** group, set `--decisions` to the earlier `findings.csv`, and give the new run its
   own folder.
4. **Copy**.

[Open this example in the builder](https://ntavakol.github.io/OSS-Intake/builder/#view=form&cmd=scan&path=packages.csv&out=report-2&decisions=report-1%2Ffindings.csv)

```bash
oss-intake --path packages.csv --out report-2 --decisions report-1/findings.csv
```

**Read the result:** findings you marked `not_affected` or `fixed` are set aside with your note as the reason;
the new `findings.csv` comes out with your decisions filled in, so only new findings are blank. A decision never
sets aside a malicious package. The run also writes `openvex.json` and `vex.cdx.json` for other tools.

## Reading any report

Every run writes `findings.csv` (always), and by default `summary.md`, `assessment.json` and `report.html` to the
folder you chose. Start with `report.html`:

1. **Warnings** at the top: anything that was not checked, and why. "Not checked" in grey is not a clean zero.
2. **Malicious packages:** remove them; do not patch.
3. **Suggested triage:** **Act now** (malware, known exploited, a ready-made exploit), then **Review**, then
   **Check conditions** (the advisory says when it applies; compare with how you run it), then **Routine**.
4. **Top findings:** each with its fix, how long the fix has been available, and its exploit evidence.

A finding means a component version is listed as affected. It does not prove the vulnerable code is reachable
where you run it: that is the assessor's call, recorded in `findings.csv` and carried to the next run.

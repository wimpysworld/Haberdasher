# Publisher operations

`just plan` is read-only. `just publish` writes to the R2 buckets in the `PUBLIC` table of `src/haberdasher/config.py`. A run takes a lock in each bucket that it writes. A full rerun is the only recovery.

## Configuration

`haberdasher.yaml` is a list of GitHub repositories. It has no per-project settings and there is no separate policy file:

```yaml
sources: [wimpysworld/tailor]
```

The file uses the strict loader in `src/haberdasher/config.py`. Any key other than `sources` stops the run with one line that names the key. The loader also rejects duplicate keys, merges, anchors, aliases, and invalid types. Limits are 1 MiB, depth 32, and 10,000 nodes. PyYAML must provide LibYAML `CSafeLoader`.

### Derived settings

Haberdasher derives every other setting:

| Setting | Source |
| --- | --- |
| Format | Asset suffix and release layout: `.deb` APT, `.rpm` RPM, `.pkg.tar.zst` and `.pkg.tar.xz` Arch, `.apk` Alpine, `.flatpak` Flatpak, macOS bare binaries, `.zip` apps, and `.homebrew.tar.gz` formula tarballs Homebrew, and Windows `.exe` and `.zip` apps Scoop. Native inspection confirms the type. Plain `.tar.gz` archives and other assets are ignored. Nix takes no assets. It builds the flake of each release tag. |
| Architecture | Package metadata or binary headers, never the file name |
| Bucket and public URL | The `PUBLIC` table in `src/haberdasher/config.py` (`haberdasher-nix` and `https://nix.wimpys.world` for `nix`) |
| APT suite and component | Constants in `src/haberdasher/formats/apt.py`: `stable` and `main`. `Release` has a `Date` and no `Valid-Until`. |
| Upstream signatures | Not checked. RPM inputs lose upstream signatures before Haberdasher signs them. APK inputs lose their `.SIGN.*` stream. Arch ignores release `.sig` assets. APT publishes `.deb` packages unchanged. Flatpak commits lose their detached upstream signatures. |

A `.flatpak` bundle supplies its own settings. The application ref gives the app ID, architecture, and branch. The application metadata gives the runtime. The bundle's `runtime-repo` gives the runtime repository, or Flathub (`https://dl.flathub.org/repo/flathub.flatpakrepo`) when the bundle has none. All applications go into one OSTree repository, with `wimpysworld.flatpakrepo` and one `<app-id>.flatpakref` per application at its root. The `.flatpakref` file takes its `Title` from the AppStream name and its `RuntimeRepo` from the bundle. A run fails when bundles name different runtime repositories, because `wimpysworld.flatpakrepo` holds one `RuntimeRepo`.

For Nix, `haberdasher-nix` (`https://nix.wimpys.world`) serves only a signed HTTP binary cache (`nix-cache-info` with `Priority: 41` and `WantMassQuery: 1`, `<hash>.narinfo`, and `nar/<hash>.nar.zst`). For the latest release tag of each source, the adapter evaluates the `packages.<system>` outputs of the project's own flake, `github:<owner>/<repo>/<tag>`, for the publisher's host system, and builds each package. When the GitHub compare API shows the `latest` tag ahead of the release tag, the adapter builds the commit that `latest` names, `github:<owner>/<repo>/<commit>`, instead. When `latest` later moves to another commit of the same release, the next run rebuilds the release and replaces its package records. The earlier cache objects stay in the bucket. A `default` package that duplicates a named package is ignored, and so is a package whose `meta.platforms` excludes the host. The package name comes from the derivation `pname`. The version comes from the release tag without a leading `v`, as for Homebrew and Scoop, because a flake cannot see its tag. The inventory also keeps the derivation `version`. The adapter signs the built store paths that `cache.nixos.org` does not sign with the deterministic `nix.wimpys.world-1` Ed25519 key, and exports them to the binary cache. A source without a flake or host packages is skipped with one line. A package whose build fails is skipped with a `skipped` line followed by its bounded `nix build` stderr diagnostics, for example `nix   skipped wimpysworld/sidra v1.3.1 sidra: the build failed`, and is named in the publish warning summary. The run continues. The Nix format joins a run when its bucket already holds `haberdasher.json`.

### Architectures

Each format accepts these architectures:

| Format | Architectures | Architecture-independent placement |
| --- | --- | --- |
| APT | `amd64`, `arm64`, `all` | `all` packages appear in every `binary-<arch>/Packages` index |
| RPM | `x86_64`, `aarch64`, `noarch` | One repository holds every architecture |
| Arch | `x86_64`, `aarch64`, `any` | `any` packages appear in every `<arch>/` directory and database |
| Alpine | `x86_64`, `aarch64`, `noarch` | `noarch/` holds the package, and every `<arch>/APKINDEX.tar.gz` lists it, because `apk` fetches from the directory of the package architecture |
| Homebrew | `arm`, `intel`, `universal` (casks), `any` (formulae) | Mach-O headers give cask architectures, and `.homebrew.tar.gz` formula tarballs carry architecture `any`. The Homebrew page labels them Apple Silicon and Intel |
| Scoop | `64bit`, `32bit`, `arm64` | PE headers give architectures, and the PE subsystem field picks a Start Menu shortcut for GUI apps or a `bin` entry for console tools. NSIS and Inno Setup installers, plus installers named in `latest.yml`, are skipped |
| Nix | The publisher's host system, `x86_64-linux` | The binary cache serves the store paths that the host builds. Other systems build locally from the project flake |

Flatpak accepts application bundles for `x86_64` and `aarch64`. A package with another architecture is skipped with one line that names the file and the architecture, for example `apt   skipped tool_1.0_armhf.deb: unsupported APT architecture 'armhf'`. An Android `.apk` is skipped the same way. `just plan` and `just publish` print the same line, and continue with the other assets and sources.

### Releases

Discovery reads only the GitHub "Latest" release of each source, from `repos/<owner>/<repo>/releases/latest`. GitHub never marks a draft or a pre-release as "Latest". When a source has no latest release (HTTP 404), the plan prints `<source>: no latest release` and continues. Any other failed request stops the run.

A run adds the packages of each latest release to the published repositories. Versions that are already published stay published, and their objects stay in the buckets. When a new release becomes "Latest", the next run adds its packages beside the earlier versions. When an asset is added to the latest release after publication, the next run adds that asset. Older releases that were never published are not read and are not backfilled.

### Checksums and cosign

Each release needs a checksum before import. Discovery reads combined checksum files (`SHA256SUMS`, `checksums.txt`, `*_checksums.txt`, `*.sha256sum`) and per-asset `<asset>.sha256` files. A per-asset file can hold a bare digest. When two checksum files list the same asset, their digests must agree.

GitHub reports a `sha256:` digest for each release asset. Discovery checks each checksum file and listed asset against it. When a release has no checksum file entry for a package, the GitHub digest is the checksum. A package without any checksum is skipped, and the plan line counts it.

When a checksum file has a sibling `<checksum file>.sigstore.json`, discovery runs `cosign verify-blob --bundle` before it reads the file. The issuer must be `https://token.actions.githubusercontent.com`. The certificate identity must match `^https://github\.com/<owner>/<repo>/\.github/workflows/[^@]+@refs/tags/<tag>$`, for any workflow file. A failed bundle stops the run. A release without a bundle shows `no cosign bundle` instead of `cosign OK`.

Cosign gets the Sigstore trust root through its normal online update in the private workspace.

### Publication scope

One publication covers every format that any source provides, plus every format that is already published. One discovery scan feeds it. A format without packages gets no writes, not even a lock.

## Commands

After `just setup`, use the three recipes. None takes arguments. Each reads `haberdasher.yaml` in the working directory:

```sh
just plan
just publish
just unlock
```

`just plan` uses runtime `GH_TOKEN` or `GITHUB_TOKEN`. When both are unset, Haberdasher reads the token of the stored `gh` login with `gh auth token`. That command receives only `PATH`, `HOME`, and the `gh` configuration and keyring variables, never the storage or signing variables. The plan uses no storage credentials or signing. Other GitHub subprocesses use an isolated configuration. Native subprocesses receive neither GitHub nor storage credentials.

`just publish` publishes each format in the publication scope to its R2 bucket. `just unlock` deletes stale locks, as described in [Locks](#locks).

Each command prints plain text lines to stdout as each step starts or ends, then a short summary. An error prints one `Error:` line to stderr and exits with status 1.

`just plan` checks the checksums and cosign bundle of the latest release of each source. Then it reads the public `haberdasher.json` of every format over HTTPS without credentials. HTTP 404 means that nothing is published. The table shows each format that the sources provide or that is already published. A repository that cannot be read shows `?` and the plan continues:

```text
Reading haberdasher.yaml: 2 sources
wimpysworld/tailor: latest release v0.6.0
  v0.6.0  checksums OK  cosign OK  8 packages
wimpysworld/sidra: latest release 1.3.0
  1.3.0  GitHub digests OK  no cosign bundle  6 packages
Reading published state from apt.wimpys.world, rpm.wimpys.world, pkg.wimpys.world, apk.wimpys.world, flatpak.wimpys.world

Format   Repository            Published  New
apt      apt.wimpys.world              0    4
rpm      rpm.wimpys.world              0    4
arch     pkg.wimpys.world              0    2
apk      apk.wimpys.world              0    2
flatpak  flatpak.wimpys.world          0    2

14 new packages. Nothing written. Run `just publish` to publish them.
```

The plan also reads each published `index.html`, `og.png`, `logo.svg`, and any project icon under `icons/`. When an object is missing or differs from what `just publish` would write, the plan prints one line before the table, for example `apt   would write index.html`, and the summary counts the pending pages, preview images, logos, and project icons.

The plan matches packages to the published state by the SHA256 checksum of each release asset, the same test that `just publish` uses to skip a download. It downloads and inspects each new asset, so it skips the same unsupported assets as `just publish`. It does not compare native identities with the published history.

`just publish` prints the same discovery lines and one line for each format step:

```text
apk   locked
apt   locked
...
apt   preparing 18 new packages
apt   signed metadata
...
apt   uploading 10 objects (214 MB)
apt     keys/wimpysworld.asc (3 KB)
apt     pool/main/s/sidra/sidra_1.3.0_amd64.deb (104 MB)
...
apt   138.106 MiB / 204.513 MiB, 68%, 156.941 KiB/s, ETA 7m13s
apt   upload stalled, waiting
apt   upload resumed
apt   182.400 MiB / 204.513 MiB, 89%, 9.871 MiB/s, ETA 2s
apt   uploaded 10 objects in 5m11s
apt     dists/stable/main/binary-amd64/Packages (2 KB)
...
apt     dists/stable/InRelease (4 KB)
apt   wrote haberdasher.json
apt   wrote index.html
...
flatpak uploading 530 objects (226 MB)
flatpak   keys/wimpysworld.asc (2 KB)
flatpak   objects/ 522 files (225 MB)
...
flatpak uploaded 530 objects in 1m02s
flatpak   refs/heads/app/world.wimpys.Sidra/x86_64/stable (65 B)
...
apt   unlocked
Published 72 packages to 4 repositories.
```

Each upload lists every object by key and size before `rclone` starts. Flatpak lists OSTree `objects/` as one line. Each metadata line names the key before its write. `rclone` reports progress every 10 seconds while an upload runs. An upload that ends within 10 seconds prints no progress lines, and no upload prints the final total. When the byte count does not change, one `upload stalled, waiting` line replaces the repeated progress lines until the upload continues.

When nothing is new, each format prints `unchanged` and the summary is `Nothing changed in 4 repositories.` A run that writes metadata but no new packages, for example the first public keys of a bucket, ends with `Refreshed apt metadata.` A run that writes only index pages ends with `Refreshed the apt and rpm index pages.`

### Local test root

Tests use a hidden `--local-root PATH` option on `python -m haberdasher publish` and `unlock`. It ignores the R2 buckets and writes to `<root>/public/<format>`. A local root must be disposable, outside the checkout, and distinct from the home root. Symlink paths reject. A local run uses the same publication scope, and treats a format as published when `<root>/public/<format>/haberdasher.json` exists.

A local run takes its signing fingerprint from the key in `HD_SIGNING_KEY_FILE` or `HD_SIGNING_KEY`. Use a disposable test key outside the checkout, in a private file with mode `0400` or `0600`. Without a key, a local run can publish only output that needs no signature. Do not copy or decrypt the canonical SOPS key for this fixture.

Production local signing reads the existing SOPS-managed path through `HD_SIGNING_KEY_FILE`. CI reads `HD_SIGNING_KEY`. Supply only one signing source. Keep the local SOPS convention. Do not copy, decrypt, or export the production key as a setup workaround. Signing requires the expected RSA4096 primary with signing and certification capabilities, without subkeys. Temporary keyrings, Alpine PKCS#8 conversion, and Nix Ed25519 derivation stay outside the checkout and Nix store. Cleanup stops owned agents and removes private exports.

### Remote publication

`just publish` checks the storage credentials before discovery. It always signs with the production fingerprint `PRODUCTION_FINGERPRINT` in `src/haberdasher/config.py`. The signing key must match that fingerprint.

Storage subprocesses receive only the three documented `HD_CLOUDFLARE_*` storage variables through an isolated AWS configuration. Conditional create requires absence. Conditional replace requires the exact observed ETag. An ETag identifies a revision, not a SHA256 digest.

Each format uploads its new packages, signatures, dependency metadata, keys, and Flatpak objects with one `rclone copy` run for each content type and cache policy, 16 transfers at a time, then confirms their sizes and MD5 checksums with one `rclone lsjson` run. While `rclone` runs, the format prints its transfer statistics every 10 seconds. Locks, entry metadata, `haberdasher.json`, and `index.html` use conditional single-object writes with `aws s3api`.

APT places each package at `pool/main/<prefix>/<source>/<package>_<version>_<arch>.deb`, without the epoch, for example `pool/main/s/sidra/sidra_1.3.0_amd64.deb`. RPM places each package at `packages/<name>-<version>-<release>.<arch>.rpm`, for example `packages/sidra-1.3.0-1.x86_64.rpm`. When two packages need one file name, the run stops with one line that names the file and both sources.

## Publication and state

`discovery.py` scans the latest release of each source and its assets, including assets added to that release later. Assets without a matching release checksum are skipped. Admission verifies source SHA256 before native import and rejects changed bytes under equivalent native identities.

Each bucket's public `haberdasher.json` is the publication state for its format. It holds the inventory allow-list (package identity, source, published digests, and referenced objects) and the accepted history and metadata keys that the native adapter needs. There is no private state bucket. A run reads each inventory first. An asset whose bytes are already in the inventory needs no download. When a format changes, the run downloads only the published metadata that the inventory references, not the package pool. Unchanged runs avoid package downloads, inspection, indexing, and signing, and write nothing except the locks. Flatpak restoration downloads only a working set: the repository entries, the current summaries, each head commit and its signature, the AppStream trees, and the `/metadata` and `/files/share/app-info` paths of each application head. `flatpak build-update-repo` needs those AppStream paths to keep unchanged applications in the AppStream catalogue. Payload files and earlier commits stay published and are not downloaded again. Nix restoration downloads nothing. The inventory records the tag, flake, and store path of each package, so a run evaluates only a new release tag or a moved `latest` tag. Published `nar/*.nar.zst` archives and `*.narinfo` files stay referenced in the inventory without re-downloading.

Both OpenPGP exports appear in every published signed bucket. The native APK public key appears only with the first APK index, and `keys/wimpysworld-nix.pub` appears with the first Nix publication. An empty APK or Nix bucket does not claim native cache or index trust. Changed public export bytes reject even when the fingerprint stays unchanged. Key rotation is not supported.

Earlier runs published some objects under the tool's name: `keys/haberdasher.*`, `keys/haberdasher-nix.pub`, the Arch `haberdasher.db` and `haberdasher.files` databases, and the Scoop repository at `wimpysworld/haberdasher.git`. `state.current_key` maps each of these keys to its `wimpysworld` key. When an inventory names a former key, a run copies the object to its current key before any other write. The run then rebuilds the APT, APK, Homebrew, and Scoop entry metadata, because that metadata names the repository, and writes an inventory with current keys only. The objects at former keys stay in the bucket. `just plan` reports the objects to copy.

For each format, a run writes the bootstrap keys and packages, then dependency metadata, then entry metadata, then `haberdasher.json`. A run replaces published entries only on the exact ETag that it read. Objects that the published inventory references never change. A run can overwrite an object that the published inventory does not reference, because an interrupted run can leave one with other signature bytes. RPM and Arch package signatures are not deterministic.

After `haberdasher.json`, a run writes the format's `og.png`, `logo.svg`, project icons under `icons/`, and `index.html`. See [Repository pages](#repository-pages).

There is no multi-object atomicity. Split entry/signature pairs can temporarily fail client verification. The publisher retains older referenced objects and performs no deletion or retention change.

## Repository pages

Each bucket serves one `index.html` with `Cache-Control: public, max-age=300`. `src/haberdasher/site.py` builds it from the bucket's `haberdasher.json`, with no per-project settings. The page shows, in order:

1. The repository masthead: repository name, links to the eight repository sites, a "Works with" row of distribution logos, an unofficial-repository notice, and a stats card with the verification method pill, a 2x2 summary grid (Projects, Architectures, Files, Size), and the date of the last page write.
2. A vertical project rail on desktop (and a select menu on mobile) listing every source repository published in that bucket.
3. For each source repository, a project panel showing its icon (when available), display name, GitHub description, product homepage link (when distinct from GitHub) and GitHub link, the packages and architectures of its newest published release, and the setup and install steps. For signed formats, the trust step shows the full signing key fingerprint and one command that prints it. The Homebrew and Scoop pages have no signing-key step, because those repositories are not signed. Their trust comes from HTTPS, the `sha256` in each formula or cask (plus `brew trust wimpysworld/tap` for Homebrew 6), and the `hash` in each Scoop manifest. The RPM page switches between DNF and zypper steps.
4. The commands that remove the repository, aligned beneath the active project panel.
5. The published files as nested disclosures, each linked with its size. Flatpak `objects/`, Homebrew `tap.git/`, and Scoop `wimpysworld/` each fold onto one summary line with a file count and a total size. The Nix page omits the file tree, because hash-named cache objects are not browsed by hand.

Display names split hyphenated repository names into capitalised words, such as `Jive Vocals` for `jive-vocals`, unless any segment has two characters or fewer, so `ia-get` keeps its written form. Homebrew labels `arm`, `intel`, `universal`, and formula `any` packages as Apple Silicon and Intel.

Project descriptions and product homepages come from each GitHub repository's metadata and are stored in `haberdasher.json`. Project icons come from each source repository's `pages/icon.svg`, falling back to a square `pages/icon.png` and skipping Tailor's starter placeholder. Validated icons are published under `icons/<slug>.svg` or `icons/<slug>.png` and recorded in `haberdasher.json`.

Each page loads one µCSS theme and its fonts from pinned jsDelivr URLs with SRI hashes, and distribution logos from pinned `simple-icons` URLs. Browsers do not check SRI for images or for font files that a stylesheet loads. A few lines of inline JavaScript drive the project selector, package-manager switch, and copy buttons. Without JavaScript, all sections and commands remain visible and selectable.

Each bucket also serves one `og.png` preview image (shipped in `src/haberdasher/og/`) and one `logo.svg` with `Content-Type: image/svg+xml` and `Cache-Control: public, max-age=86400`. `site.logo` builds `logo.svg` from the theme's mark, with one fill for light and one for dark backgrounds, and a run writes each image when it is missing or differs. Show the logo with, for example, `[![APT](https://apt.wimpys.world/logo.svg)](https://apt.wimpys.world)`.

The page embeds a content hash of everything except the date, in `<meta name="haberdasher-content">`. A run writes the page only when it is missing or that hash differs, so an unchanged rerun writes no page. The setup commands share their repository definitions with the native client tests through `apt_sources`, `rpm_repo`, and `pacman_repo` in `src/haberdasher/site.py`.

## Locks

Before it writes, `just publish` creates `haberdasher.lock` in each bucket of the publication scope, in sorted format order, with a conditional create. The lock holds a random run identifier, the host name or GitHub runner and run URL, and the UTC start time. It never appears in `haberdasher.json`. A local test root holds the same file in each format directory.

When a lock already exists, the run deletes the locks that it created and fails. The error names the bucket and shows the existing lock. At the end of a run, and after a handled error, the run deletes only its own locks, conditionally on the ETags that it created.

A run that stops without cleanup, for example after a killed process, leaves its locks. When you know that the run has stopped, delete them explicitly:

```sh
just unlock
```

`just unlock` deletes the existing locks in all eight buckets and exits without publishing. It prints one line for each bucket:

```text
apk   no lock
apt   removed lock from builder started 2026-11-09T10:00:00+00:00
```

## Recovery

Recover from an interrupted run with a full rerun of `just publish`. The rerun reads the last complete `haberdasher.json`, prepares and signs again, overwrites leftover unreferenced objects, and publishes new metadata. There is no write journal or crash-recovery state.

An interrupted run can stop after it replaced some entry metadata and before it wrote `haberdasher.json`. Under the bucket lock, only that run can have changed those entries. The rerun accepts each entry whose bytes differ from the inventory, rebuilds it from the accepted history and the new packages, and replaces it on its current ETag. Changed bytes for a published package identity still stop the run. The rerun finds the changed entries only when it prepares that format, so the assets of the interrupted run must still be in the latest releases.

An unknown write outcome stops the run. Delete a stale lock with `just unlock` first when the run could not release it.

See `src/haberdasher/{cli,state,publish,storage}.py` and `tests/unit/test_publish.py` for the exact behaviour.

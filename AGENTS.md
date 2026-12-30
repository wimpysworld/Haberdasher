# Haberdasher

Haberdasher publishes prebuilt packages from the GitHub releases of the owner's projects into signed Linux package repositories. It is not a package builder or a general-purpose product.

## Purpose and principles

- Haberdasher is by Martin, for Martin, and publishes his own packages.
  The source is public so that others can learn from it. It is not a product for other users.
- Every source is a GitHub project under the owner's control, in `wimpysworld` or another organisation.
  Treat release assets as trusted inputs. Checksum and signature checks catch corruption and mistakes. They do not judge trust.
- Choose the simplest solution that does the job. This project is allergic to complexity.
- Expose the fewest options and parameters possible. Resolve values in code and do the right thing.
  Before you add a setting, flag, file, or check, find a way to derive the value or remove the need.
- When linked research or an earlier design conflicts with these principles, this file wins.

## Architecture notes

- Use Python for orchestration and native tools for package formats, cryptography, and client verification.
- Do not introduce an automatic Go migration or a plugin framework.
- Consume upstream `.deb`, `.rpm`, `.apk`, `.pkg.tar.zst`, `.pkg.tar.xz`, and `.flatpak` assets from tools such as GoReleaser and electron-builder.
- Reuse native indexing and signing tools, not handwritten package-format encoders.
- WW-370 and WW-377 and their linked research are historical background only. This file overrides them.
- Verify implementation in repository files before documenting commands or claiming capabilities.

## Setup

- Preserve the Tailor-managed Nix flake, lock file, and Just structure.
- Use the justfile as the common command path for local work and continuous integration (CI).
- Use Determinate Nix for GitHub Actions.
- Run `just setup` before checks to prepare the locked Python environment.
- Require Python 3.14 or later and PyYAML `CSafeLoader` with LibYAML.
- Inspect existing recipes and tests before naming commands or claiming test coverage.

## Publishing invariants

- Use `just plan` for a read-only plan, without storage changes or signing.
- Use `just publish` to publish `haberdasher.yaml` to R2, and `just unlock` to delete stale locks.
  Keep these recipes free of arguments.
- Keep `haberdasher.yaml` to a list of GitHub repositories, for example `sources: [wimpysworld/tailor]`.
  Do not add per-project settings. Haberdasher must handle dozens of projects with different release layouts.
- Derive formats from asset types, and architectures from package metadata.
  Verify the cosign bundle of a checksum file when the release has one. Keep bucket names and public URLs in code.
- Do not add a separate policy file, or approval gates in code or configuration.
- Publish every format that the sources provide, plus formats already published, in one run.
- Verify each package against a release checksum file or its GitHub asset digest before import.
- Derive package identity from package metadata under each ecosystem's rules, not filenames or release tags alone.
- Name and place published packages by each ecosystem's standard layout, built from package metadata.
  For example, APT uses `pool/main/<prefix>/<source>/<name>_<version>_<arch>.deb`. Never name packages by digest.
- Reject changed upstream bytes for an existing package identity.
  Require a new package version or release identity under that ecosystem's rules.
  When Haberdasher changes package bytes, record the upstream digest separately from the published digest.
- Keep publication state in each bucket's public `haberdasher.json` inventory and published metadata.
  Do not add a private state bucket.
- Publish only the GitHub "Latest" release of each source, including assets added to it later.
  Keep every version already published. Do not backfill older releases.
- Reuse published metadata instead of downloading the entire historical package pool on each run.
- Serialise publishers with a `haberdasher.lock` object in each bucket that a run writes.
  Create each lock with a conditional write, in a fixed bucket order, and delete the locks when the run ends.
  Release a stale lock only with `just unlock`.
- Publish immutable packages and dependency metadata before each format's entry metadata.
- Upload packages and other content-addressed objects in parallel with one `rclone` run per content type and cache policy.
  Keep conditional single-object writes for locks, entry metadata, and `haberdasher.json`.
- Publish each format's allow-listed inventory after its entry metadata.
- Recover from an interrupted run with a full rerun.
  Do not add replay, write journals, or crash-recovery state.
- Do not claim atomicity across multiple objects.
- Keep older objects that published metadata still references.
  Ask the owner before you change deletion or retention behaviour.
- Name everything that users see `wimpysworld`, or "Wimpy's World" in display text, never Haberdasher.
  This covers key files, client configuration, repository and tap names, index descriptions, and Git authors.
  Haberdasher is the tool name. It stays in bucket names, `haberdasher.json`, `haberdasher.lock`, the HKDF salt, the User-Agent, temporary names, and the page footer.
- When an inventory names an object by a former key, a run copies the object to its current key and rebuilds the entry metadata that names the repository.
  The objects at former keys stay in the bucket. Ask the owner before you delete them.
- Distinguish repository metadata signing from package signing.
- Never reject a package because the upstream signed it.
  Remove or ignore upstream package signatures, and sign with the Haberdasher key where the format needs it.
- Keep native client signature checks enabled.
- Use SHA256 OpenPGP signatures across APT, RPM, Arch, and Flatpak.
- For APT (WW-371), sign `Release` as `InRelease` and `Release.gpg`, not `.deb` packages.
  Set `Origin` and `Label` to `Wimpy's World`.
- For RPM (WW-372), sign packages with `rpmsign` before `createrepo_c`, then create detached armoured `repomd.xml.asc`.
- For Arch (WW-373), sign packages first. Sign database/files metadata with `repo-add --include-sigs --sign`.
  The repository name is `wimpysworld`.
- For Alpine v2 (WW-374), use explicit `abuild-sign -t RSA256`, not the SHA1 default.
  Match the `wimpysworld.rsa.pub` filename to signature members and client trust files.
  Preserve the bytes of unsigned upstream APKs.
- For Flatpak (WW-375), sign and verify both commits and summaries with GPG.
- For Homebrew, publish macOS bare binaries and `.zip` files that hold one `.app` as casks, and `.homebrew.tar.gz` tarballs that hold one `Formula/<name>.rb` as formulae, mirrored into the bucket.
  Write one formula or cask per tool into a tap that the bucket serves as a Git repository over dumb HTTP at `tap.git`.
  The tap name is `wimpysworld/tap`. Homebrew verifies the `sha256`, not an OpenPGP signature, and Homebrew 6 requires `brew trust wimpysworld/tap` before loading third-party formulae or casks.
  For formulae, take the formula name from `Formula/<name>.rb` inside the tarball, the version from the release tag, and rewrite the top-level `url`, `sha256`, and `version` to point at the mirrored tarball without touching nested `resource` blocks.
  Plain `.tar.gz` assets stay ignored so GoReleaser archives remain skipped.
  Bare binaries carry no package metadata, so the cask name comes from the asset name and the version from the release tag.
  Take each cask architecture from the Mach-O header, never from the file name.
  When a release holds an app and a bare binary of one tool, publish the app only, and link the executable inside it as the command.
  Remove the quarantine attribute in each cask's `postflight_steps` until the projects sign and notarise with a Developer ID.
  Verify native Homebrew formula and cask installation on macOS with `tests/native/test_brew_macos.py`.
- For Scoop, publish Windows bare `.exe` files and `.zip` files that hold one `.exe`, mirrored into the bucket.
  Write one JSON manifest per tool into a bucket repository served over dumb HTTP at `wimpysworld/bucket.git`, with the bucket name `wimpysworld`.
  Scoop requires a `<host>/<user>/<repo>` URL. Scoop verifies the manifest `hash`, not an OpenPGP signature.
  Name and version each tool the same way as Homebrew. Take each architecture from the PE header, never from the file name.
  Publish an app's portable zip, never its self-updating installer. Skip the installer that a release's `latest.yml` names, without downloading it.
  Give a GUI executable a Start Menu shortcut and a console executable a `bin` entry, from the PE subsystem field.
- For Nix, publish only a signed HTTP binary cache (`nix-cache-info` with `Priority: 41` and `WantMassQuery: 1`, `<hash>.narinfo`, and `nar/<hash>.nar.zst`).
  Build the `packages.<system>` outputs of each project's own flake at its latest release tag, `github:<owner>/<repo>/<tag>`, for the publisher's host system only.
  When the GitHub compare API shows the `latest` tag ahead of the release tag, build at the commit that `latest` names, `github:<owner>/<repo>/<commit>`, instead.
  When `latest` moves ahead again within the same release, rebuild and replace the package record of that identity. Keep the earlier cache objects.
  Ignore a `default` package that duplicates a named package. Take the identity from the derivation `pname`, the release tag without a leading `v`, and the system.
  A flake cannot see its tag, so keep the derivation `version` in the inventory as well.
  Skip a project without a flake or host packages and a package whose `meta.platforms` excludes the host with one line each. Skip a package whose build fails with its bounded stderr diagnostics and report it in the publish summary. Do not fail the run.
  Upload only the store paths that `cache.nixos.org` does not sign. Record the tag and flake of each package in the inventory, so unchanged reruns build nothing.
  Show `github:<owner>/<repo>/latest` on the page when the packages of the release are built from the commit that `latest` names, and `github:<owner>/<repo>` otherwise. Resolve `latest` on each run and record the reference in the inventory.
  Do not generate flakes or recipes, and do not serve a flake repository. Nix fetches locked Git revisions with shallow fetches, which dumb HTTP cannot serve.

## Testing

- Use loopback `miniserve` for native HTTP tests with normal conditional and range request semantics.
  Do not bypass client caching or signature checks to make tests pass.
- Prove incremental handling, including unchanged runs and assets added to the latest release.
- Test checksum failures, identity conflicts, an interrupted run followed by a full rerun, and competing publishers.
- Verify native client installation and signature checks before claiming repository support.
  Treat signature compatibility tests as separate from end-to-end publication and installation tests.
- For Alpine, verify indexes and packages with native `apk verify`, then check actual resolver and fetched-package outputs.
  Neither `apk update` nor `apk fetch --recursive` exit `0` proves trust or successful resolution.
  Tampered metadata can remain searchable without an installable candidate.
  Do not infer unsigned-package acceptance from tests with signed packages.
- Verify domain activation separately from bucket provisioning.
- Do not infer write or CI permissions from a successful local read-only credential check.

## Security and secrets

Treat the eight package buckets as public:

| Domain | Bucket |
| --- | --- |
| `apt.wimpys.world` | `haberdasher-apt` |
| `rpm.wimpys.world` | `haberdasher-rpm` |
| `apk.wimpys.world` | `haberdasher-apk` |
| `pkg.wimpys.world` | `haberdasher-pkg` |
| `flatpak.wimpys.world` | `haberdasher-flatpak` |
| `brew.wimpys.world` | `haberdasher-brew` |
| `scoop.wimpys.world` | `haberdasher-scoop` |
| `nix.wimpys.world` | `haberdasher-nix` |

- Use one dedicated Haberdasher RSA4096 private primary with signing and certification capabilities, without subkeys or separate per-format keypairs.
  Sign directly with that primary for APT, RPM, Arch, and Flatpak. Convert the same RSA private numbers to PKCS#8 PEM for Alpine, and derive the `nix.wimpys.world-1` Ed25519 key deterministically from the same RSA private numbers with HKDF-SHA256 for Nix.
- Keep one canonical private OpenPGP export in local SOPS and GitHub Secrets. An offline backup copies the same key.
  Never generate another key, and do not require a certificate authority or certificate service.
- Derive the Alpine PEM and Nix Ed25519 key only in temporary private directories outside the checkout and Nix store, with directories at `0700` and files at `0600`.
  Clean up keyrings, agents, and exports even on failure. `src/haberdasher/signing.py` holds the conversion steps.
- Never put plaintext private keys in the repository, R2, or public manifests.
- Configure scoped public-key trust for each native client. Do not require personal keys, keyservers, or the public web of trust.
- Permit one public, non-secret `haberdasher.json` package inventory per bucket for package identity, source, published digests, referenced objects, and the publication state that the adapters need.
  Enforce the explicit public inventory allow-list. Never include secrets or local paths.
- Permit a temporary `haberdasher.lock` per bucket that holds only a run identifier, the publisher host or CI run URL, and the start time.
- Reject any object that holds a private key header, an OpenPGP secret-key packet, or a Nix Ed25519 secret key before it is uploaded.
- Permit one public `index.html` per bucket, generated from the published inventory and package metadata.
  It holds the setup steps, one install section per project, and a fold-down tree of the published files.
  The Nix page has no file tree, because nobody browses hash-named cache objects.
  The Homebrew page names the architectures Apple Silicon and Intel.
  Theme it with µCSS and each distribution's colours, fonts, and logos, loaded from pinned jsDelivr URLs with SRI hashes.
  Do not add per-project settings for the page.
- Permit one public `og.png` preview image per bucket, which the page names in its OpenGraph and Twitter tags.
  Generate it from the hero design of the page with the sources in `og/`, and ship it in the Python package.
- Permit one public `logo.svg` per bucket, which READMEs and project websites show as an image that links to the repository.
  Generate it in code from the theme's mark and colours, with a fill for light and for dark backgrounds.
- Permit public `icons/<slug>.svg` and `icons/<slug>.png` project icon objects per bucket, copied from each project's `pages/icon.svg`, or `pages/icon.png` as fallback, skipping Tailor's starter placeholder.
- Keep secrets and credentials out of these buckets.
- Read publisher credentials only from the runtime environment:
  `HD_CLOUDFLARE_S3_API_ENDPOINT`, `HD_CLOUDFLARE_ACCESS_KEY_ID`, and `HD_CLOUDFLARE_SECRET_ACCESS_KEY`.
  Local credentials use SOPS in `~/Zero/nix-config`. GitHub Secrets use the same variable names.
- Do not read or decrypt credential files into agent context.
- Never print, trace, globally export, or commit plaintext credentials, or put credentials in the Nix store.
- Do not use `HD_CLOUDFLARE_TOKEN_VALUE`.
- Test publisher permissions with publisher credentials, not the separate managed administration token.

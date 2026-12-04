<!-- tailor:social-header:start -->
<p align="center">
  <a href="https://apt.wimpys.world"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/hero-dark.svg"><img src="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/hero-light.svg" alt="Haberdasher"></picture></a>
</p>
<!-- tailor:social-header:end -->

I built Haberdasher to publish my own software. It takes prebuilt packages from the GitHub "Latest" release of each repository I list and publishes them into signed APT, RPM, Arch, Alpine, and Flatpak repositories, plus a Homebrew tap and a Scoop bucket, on Cloudflare R2. It also builds each project's own Nix flake at the release tag into a signed Nix binary cache. Apart from that cache, it is not a package builder.

This is a personal tool written for my own setup, not a general-purpose product. I will not cut releases for it, and I do not plan to support other setups or add options for outside use. Bucket names, domains, and workflows are wired directly to `wimpys.world`. The source is public under the [Blue Oak Model License 1.0.0](LICENSE), so if anything here is useful to you, feel free to read it, borrow from it, or fork and adapt it for yourself.

## Use

`haberdasher.yaml` is a list of GitHub repositories and nothing else. To publish a new project, add its line:

```yaml
sources: [wimpysworld/tailor, wimpysworld/sidra]
```

Three recipes run Haberdasher. None takes arguments, and each reads `haberdasher.yaml` in the working directory:

| Recipe | Action |
| --- | --- |
| `just plan` | Reads the release and the published state, then prints a table of published and new packages. It writes nothing and signs nothing. |
| `just publish` | Publishes every format that the sources provide or that is already published. |
| `just unlock` | Deletes stale locks after a stopped run. |

Read the [publisher guide](docs/publisher.md) before you run `just publish` or `just unlock`.

> [!WARNING]
> All configured formats form one publication. A partial update of shared state is not supported.

## How it works

Haberdasher derives everything else from the release assets:

- The asset suffix selects the format.
- The package metadata gives the architecture and the package identity.
- A checksum file or the GitHub asset digest verifies each package before import. A cosign bundle is verified when the release has one.
- One Haberdasher key signs the repository metadata.

Each run publishes the latest release of each source, including assets that are added to it later. It keeps every version that is already published and does not backfill older releases. It rejects changed bytes for an existing package identity. Stored metadata avoids a download of the whole package pool.

Each bucket holds a public `haberdasher.json` inventory of the packages in it. A run takes a lock in each bucket that it writes. It publishes packages and dependency metadata before the entry metadata of each format. Publication is not atomic across objects. A full rerun recovers an interrupted run. See the [publisher guide](docs/publisher.md#publication-and-state) for detail.

## Repositories

| Format | Domain | Bucket |
| --- | --- | --- |
| APT `.deb` | [apt.wimpys.world](https://apt.wimpys.world) | `haberdasher-apt` |
| RPM `.rpm` | [rpm.wimpys.world](https://rpm.wimpys.world) | `haberdasher-rpm` |
| Arch `.pkg.tar.zst` | [pkg.wimpys.world](https://pkg.wimpys.world) | `haberdasher-pkg` |
| Alpine `.apk` | [apk.wimpys.world](https://apk.wimpys.world) | `haberdasher-apk` |
| Flatpak `.flatpak` | [flatpak.wimpys.world](https://flatpak.wimpys.world) | `haberdasher-flatpak` |
| Homebrew | [brew.wimpys.world](https://brew.wimpys.world) | `haberdasher-brew` |
| Scoop | [scoop.wimpys.world](https://scoop.wimpys.world) | `haberdasher-scoop` |
| Nix | [nix.wimpys.world](https://nix.wimpys.world) | `haberdasher-nix` |

The Homebrew tap and the Scoop bucket are not signed. They rely on HTTPS and on the `sha256` in each formula or cask, or the `hash` in each manifest. Nix signs binary cache `.narinfo` metadata with a deterministic `nix.wimpys.world-1` Ed25519 key derived from the Haberdasher RSA4096 primary key.

[Client setup](docs/clients.md) shows how to trust the key and add each repository.

<!-- tailor:social-sponsors:start -->
<p align="center">
  <a href="https://github.com/sponsors/flexiondotorg"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/sponsors-dark.svg"><img src="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/sponsors-light.svg" alt="Haberdasher sponsors"></picture></a>
</p>
<!-- tailor:social-sponsors:end -->

## Credentials and signing keys

Haberdasher reads credentials only from the runtime environment:

- `HD_CLOUDFLARE_S3_API_ENDPOINT`
- `HD_CLOUDFLARE_ACCESS_KEY_ID`
- `HD_CLOUDFLARE_SECRET_ACCESS_KEY`
- `HD_SIGNING_KEY_FILE` for the signing key on a local run
- `HD_SIGNING_KEY` for the signing key in CI

Local runs take the Cloudflare values from SOPS. GitHub Secrets use the same names. When `GH_TOKEN` and `GITHUB_TOKEN` are unset, Haberdasher reads the token of the stored `gh` login with `gh auth token`.

The RSA4096 key signs every signed format except Nix, which uses the Ed25519 key derived from it. Never commit a credential or a private key.

The [publish workflow](.github/workflows/publish.yml) runs on a six-hour schedule and on manual dispatch when the repository variable `HD_PUBLISH_ENABLED` is `true`, the ref is the default branch, and the `publisher` environment allows it. One concurrency group serialises its runs.

## Development

Enter the Nix shell, set up the locked Python environment, and run the checks:

```sh
nix develop --no-write-lock-file
just setup
just check-tools
just build
just test
just lint
```

Haberdasher needs Python 3.14 or later and PyYAML with the LibYAML `CSafeLoader`.

`just proof` runs the native test suite against disposable keys and loopback servers. `just proof apt` runs the native tests for one format. The `just proof` suite needs an `x86_64-linux` Nix shell. On macOS, `tests/native/test_brew_macos.py` runs native Homebrew acceptance against host `brew`.

- [Validation](docs/validation.md): checks and evidence
- [Proof guides](docs/proofs/README.md): evidence for each format

## Licence

Haberdasher is licensed under the [Blue Oak Model License 1.0.0](LICENSE). Because this is a personal tool, GitHub issues are disabled and I am not taking general-purpose feature requests. Use the Just recipes above for local changes, and see [CONTRIBUTING.md](CONTRIBUTING.md) for repository conventions.

<!-- tailor:social-footer:start -->
<p align="center">
  <a href="https://tailor.wimpys.world"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/footer-dark.svg"><img src="https://raw.githubusercontent.com/wimpysworld/Haberdasher/social-assets/footer-light.svg" alt="Fitted by Tailor"></picture></a>
</p>
<!-- tailor:social-footer:end -->

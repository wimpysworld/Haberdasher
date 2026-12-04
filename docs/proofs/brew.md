# Homebrew proof

The native Homebrew tests check that Haberdasher mirrors macOS assets, writes valid Ruby formulae and casks into a dumb-HTTP Git tap, and installs and runs them with real Homebrew on macOS.

## Reproduce

In the Linux Nix development shell, run:

```sh
just proof brew
```

This command runs `tests/native/test_brew.py`. On macOS (`macos-15`) with Homebrew installed on `PATH`, run:

```sh
nix develop --no-write-lock-file --command \
  .venv/bin/python -m pytest -p no:cacheprovider tests/native/test_brew_macos.py
```

## Publisher adapter

`src/haberdasher/formats/brew.py` publishes three macOS asset kinds into a bare Git repository served over dumb HTTP at `tap.git` (tap name `wimpysworld/tap`):

- Bare Mach-O executables and `.zip` archives holding one `.app` bundle become casks in `Casks/<name>.rb`. Architectures (`arm`, `intel`, `universal`) come from the Mach-O header, never the file name. Each cask removes `com.apple.quarantine` in `postflight_steps`.
- `.homebrew.tar.gz` tarballs holding one `Formula/<name>.rb` become formulae in `Formula/<name>.rb` with architecture `any`. The adapter validates the archive and formula class, then rewrites the top-level `url`, `sha256`, and `version` to point at the mirrored tarball without touching nested `resource` blocks. Plain `.tar.gz` archives stay ignored.

Versions come from the release tag without a leading `v`. The tap is unsigned and contains no `keys/` directory. Homebrew verifies the `sha256` in each formula or cask.

## Native client evidence

`tests/native/test_brew.py` runs on `x86_64-linux` against loopback `miniserve`:

- Publishes Mach-O binaries, a `.zip` app bundle, and a `.homebrew.tar.gz` formula while ignoring Linux ELF binaries and plain `.tar.gz` archives.
- Confirms unchanged reruns write nothing, `git clone` fetches `tap.git` over dumb HTTP, every generated `.rb` file passes `ruby -c`, and a second release updates `tap.git` while keeping earlier mirrored assets.

`tests/native/test_brew_macos.py` runs on `macos-15` in CI against loopback `miniserve` and host `brew`:

- Publishes a formula tarball and a universal Mach-O binary, runs `brew tap` and `brew trust`, inspects both with `brew info`, installs and executes the formula (including `brew test`), installs and executes the cask binary, then uninstalls, untrusts, and untaps in cleanup.

## Limits

Linux proof tests validate Git cloning and Ruby syntax without running Homebrew. Native Homebrew installation runs on macOS in CI (`.github/workflows/check.yml`, `brew-macos` job) against loopback HTTP rather than public HTTPS. See [Homebrew setup](../clients.md#homebrew).

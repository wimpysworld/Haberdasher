# Scoop proof

The native Scoop tests check that Haberdasher mirrors portable Windows executables and zip apps, filters out installers, and serves a dumb-HTTP Git bucket of valid Scoop manifests.

## Reproduce

In the Linux Nix development shell, run:

```sh
just proof scoop
```

This command runs `tests/native/test_scoop.py`.

## Publisher adapter

`src/haberdasher/formats/scoop.py` publishes bare Windows `.exe` files and `.zip` archives holding one app `.exe` into a bare Git repository served over dumb HTTP at `wimpysworld/bucket.git` (bucket name `wimpysworld`).

Architectures (`64bit`, `32bit`, `arm64`) come from the PE header, never the file name. The PE subsystem field selects a Start Menu `shortcuts` entry for GUI executables and a `bin` entry for console executables. NSIS and Inno Setup installers are rejected during inspection, and installers named in a release's `latest.yml` are skipped without downloading.

Versions come from the release tag without a leading `v`. The bucket is unsigned and contains no `keys/` directory. Scoop verifies the `hash` in each JSON manifest.

## Native client evidence

`tests/native/test_scoop.py` runs on `x86_64-linux` against loopback `miniserve`:

- Publishes `64bit` and `arm64` bare executables plus a zipped portable executable while rejecting an NSIS installer executable.
- Confirms unchanged reruns write nothing, `git ls-remote` and `git clone` fetch `wimpysworld/bucket.git` over dumb HTTP, and each `bucket/<name>.json` manifest holds the expected `version`, `description`, `homepage`, `license`, `architecture`, `url`, `hash`, and `bin` fields.
- Publishes a second release tag and confirms `git pull --ff-only` advances the bucket history and updates the manifest to `1.1.0`.

## Limits

The native test suite validates Git cloning over dumb HTTP and manifest structure on Linux. It does not run Scoop on Windows or execute installed Windows binaries. See [Scoop setup](../clients.md#scoop).

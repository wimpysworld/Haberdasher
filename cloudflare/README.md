# Cloudflare

This directory is the durable record of the Cloudflare resources that Haberdasher uses. Change them here, not in the dashboard.

| Resource | Tool | Where |
| --- | --- | --- |
| The eight `haberdasher-*` R2 buckets | OpenTofu | [`tofu/r2.tf`](tofu/r2.tf) |
| The `wimpys.world` transform ruleset ("Haberdasher repository index") | OpenTofu | [`tofu/rulesets.tf`](tofu/rulesets.tf) |
| The `wimpys.world` cache ruleset ("Haberdasher Nix binary cache") | OpenTofu | [`tofu/rulesets.tf`](tofu/rulesets.tf) |
| The eight R2 custom domains | Wrangler | [What OpenTofu does not manage](#what-opentofu-does-not-manage) |
| Objects in the buckets | `just publish` | [`docs/validation.md`](../docs/validation.md) |

DNS, zone settings, and Email Routing live in `wimpysworld/nix-config` under `cloudflare/`.

## Everyday use

Run the recipes from the repository root, inside the development shell:

```sh
just cloudflare-plan
just cloudflare-apply
```

`cloudflare-apply` shows the plan and asks for confirmation before it changes anything.

The recipes read `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` from `~/.config/sops-nix/secrets/`. They derive the S3 credentials for the `wimpysworld-tofu-state` bucket from the token: the access key is the token ID, and the secret is the SHA-256 of the token value. The state is at `Haberdasher/terraform.tfstate` in that bucket.

## What OpenTofu does not manage

The provider cannot import R2 custom domains, so these domains stay outside OpenTofu. Each domain is on zone `wimpys.world` (`0d4eb01a999804fb05ea15daf74d3387`), uses the default minimum TLS (1.0), and has `r2.dev` access off.

| Domain | Bucket | Recreate with |
| --- | --- | --- |
| `apk.wimpys.world` | `haberdasher-apk` | `wrangler r2 bucket domain add haberdasher-apk --domain apk.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `apt.wimpys.world` | `haberdasher-apt` | `wrangler r2 bucket domain add haberdasher-apt --domain apt.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `brew.wimpys.world` | `haberdasher-brew` | `wrangler r2 bucket domain add haberdasher-brew --domain brew.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `flatpak.wimpys.world` | `haberdasher-flatpak` | `wrangler r2 bucket domain add haberdasher-flatpak --domain flatpak.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `nix.wimpys.world` | `haberdasher-nix` | `wrangler r2 bucket domain add haberdasher-nix --domain nix.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `pkg.wimpys.world` | `haberdasher-pkg` | `wrangler r2 bucket domain add haberdasher-pkg --domain pkg.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `rpm.wimpys.world` | `haberdasher-rpm` | `wrangler r2 bucket domain add haberdasher-rpm --domain rpm.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |
| `scoop.wimpys.world` | `haberdasher-scoop` | `wrangler r2 bucket domain add haberdasher-scoop --domain scoop.wimpys.world --zone-id 0d4eb01a999804fb05ea15daf74d3387 --min-tls 1.0` |

The publish workflow writes to the buckets with the S3 credentials in `HD_CLOUDFLARE_ACCESS_KEY_ID` and `HD_CLOUDFLARE_SECRET_ACCESS_KEY`. Those R2 API tokens are outside OpenTofu.

## History

The configuration was generated from the live account and adopted with import blocks on 4 December 2026. The import plan showed 10 imports with no changes.

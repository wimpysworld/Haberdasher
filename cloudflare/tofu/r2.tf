# The package repository buckets that Haberdasher publishes to. Their lifecycle
# rules are the bucket defaults and they have no CORS rules. The provider cannot
# import R2 custom domains, so cloudflare/README.md records them instead.
locals {
  r2_buckets = toset([
    "haberdasher-apk",
    "haberdasher-apt",
    "haberdasher-brew",
    "haberdasher-flatpak",
    "haberdasher-nix",
    "haberdasher-pkg",
    "haberdasher-rpm",
    "haberdasher-scoop",
  ])
}

resource "cloudflare_r2_bucket" "bucket" {
  for_each   = local.r2_buckets
  account_id = var.account_id
  name       = each.key
}

# Rules on wimpys.world for the package repository domains. Each ruleset holds
# only Haberdasher rules, so this configuration owns the whole ruleset.
locals {
  wimpys_world_zone_id = "0d4eb01a999804fb05ea15daf74d3387"
}

resource "cloudflare_ruleset" "repository_index" {
  zone_id = local.wimpys_world_zone_id
  name    = "default"
  kind    = "zone"
  phase   = "http_request_transform"

  rules = [
    {
      ref         = "cca8ebd76e884407812de7ac191d6923"
      description = "Haberdasher repository index"
      expression  = "(http.host in {\"apt.wimpys.world\" \"rpm.wimpys.world\" \"apk.wimpys.world\" \"pkg.wimpys.world\" \"flatpak.wimpys.world\" \"brew.wimpys.world\" \"scoop.wimpys.world\" \"nix.wimpys.world\"} and http.request.uri.path eq \"/\")"
      action      = "rewrite"
      enabled     = true
      action_parameters = {
        uri = { path = { value = "/index.html" } }
      }
    },
  ]
}

resource "cloudflare_ruleset" "nix_cache" {
  zone_id = local.wimpys_world_zone_id
  name    = "default"
  kind    = "zone"
  phase   = "http_request_cache_settings"

  rules = [
    {
      ref         = "07aab611bdfa46b69733a01d3fbb5af4"
      description = "Haberdasher Nix binary cache"
      expression  = "(http.host eq \"nix.wimpys.world\")"
      action      = "set_cache_settings"
      enabled     = true
      action_parameters = {
        cache       = true
        browser_ttl = { mode = "respect_origin" }
        edge_ttl    = { mode = "bypass_by_default" }
      }
    },
  ]
}

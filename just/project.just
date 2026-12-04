# Check pinned executable paths without network requests or configuration changes
check-tools:
    @bash just/project/tools.sh

# Run isolated local repository proofs on Linux
proof format="all":
    @bash just/project/proof.sh {{quote(format)}}

# Show a read-only plan for haberdasher.yaml without storage changes or signing
plan:
    @.venv/bin/python -m haberdasher plan

# Publish every format in haberdasher.yaml to its R2 bucket
publish:
    @.venv/bin/python -m haberdasher publish

# Delete stale haberdasher.lock objects from the R2 buckets after a stopped run
unlock:
    @.venv/bin/python -m haberdasher unlock

# Show the Cloudflare changes that OpenTofu would make
cloudflare-plan: (_cloudflare-tofu "plan")

# Apply the Cloudflare configuration with OpenTofu, after confirmation
cloudflare-apply: (_cloudflare-tofu "apply")

_cloudflare-tofu action:
    #!/usr/bin/env bash
    set -euo pipefail
    secrets="${XDG_CONFIG_HOME:-$HOME/.config}/sops-nix/secrets"
    read_secret() { tr -d '\n' < "${secrets}/$1"; }
    export CLOUDFLARE_API_TOKEN TF_VAR_account_id
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    CLOUDFLARE_API_TOKEN=$(read_secret CLOUDFLARE_API_TOKEN)
    TF_VAR_account_id=$(read_secret CLOUDFLARE_ACCOUNT_ID)
    # R2 accepts an API token as S3 credentials: the access key is the token ID
    # and the secret is the SHA-256 of the token value.
    # curl reads the header from stdin, so the token never appears in a process listing.
    AWS_ACCESS_KEY_ID=$(printf 'header = "Authorization: Bearer %s"\n' "${CLOUDFLARE_API_TOKEN}" |
        curl -fsS -K - "https://api.cloudflare.com/client/v4/accounts/${TF_VAR_account_id}/tokens/verify" |
        jq -r .result.id)
    AWS_SECRET_ACCESS_KEY=$(printf '%s' "${CLOUDFLARE_API_TOKEN}" | sha256sum | cut -d' ' -f1)
    cd cloudflare/tofu
    tofu init -input=false >/dev/null
    tofu {{ action }}

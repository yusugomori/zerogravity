#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in terraform gcloud openssl; do
  command -v "$tool" >/dev/null || { echo "bootstrap requires $tool" >&2; exit 1; }
done
if [[ -z "${TF_VAR_project_id:-}" ]]; then
  read -rp 'GCP project ID: ' TF_VAR_project_id
fi
: "${TF_VAR_project_id:?GCP project ID required}"
export TF_VAR_project_id
export TF_VAR_region="${TF_VAR_region:-asia-northeast1}"
if [[ -z "${TF_VAR_owner_email:-}" ]]; then
  read -rp 'Owner Google account email: ' TF_VAR_owner_email
fi
: "${TF_VAR_owner_email:?Owner Google account email required}"
export TF_VAR_owner_email
export TF_VAR_gemini_redirect_uri="${TF_VAR_gemini_redirect_uri:-}"
project=$TF_VAR_project_id
bucket="$project-zgy-tfstate"
if [[ -z "${GOOGLE_BACKEND_CREDENTIALS:-}" && -z "${GOOGLE_CREDENTIALS:-}" && -z "${GOOGLE_OAUTH_ACCESS_TOKEN:-}" ]]; then
  if ! gcloud auth application-default print-access-token >/dev/null; then
    echo "Application Default Credentials not found. Run 'gcloud auth application-default login' and rerun bootstrap." >&2
    exit 1
  fi
fi
number=$(gcloud projects describe "$project" --format='value(projectNumber)')
[[ "$number" =~ ^[0-9]+$ ]]
printf 'Google OAuth web client authorized redirect URI\nhttps://zgy-relay-%s.%s.run.app/google/callback\n' "$number" "$TF_VAR_region"
if [[ -z "${TF_VAR_google_client_id:-}" ]]; then
  read -rp 'Google OAuth web client ID: ' TF_VAR_google_client_id
fi
: "${TF_VAR_google_client_id:?Google client ID required}"
export TF_VAR_google_client_id
if [[ -z "${GOOGLE_CLIENT_SECRET:-}" ]]; then
  read -rsp 'Google OAuth web client secret (initial creation): ' GOOGLE_CLIENT_SECRET
  echo
fi
: "${GOOGLE_CLIENT_SECRET:?Google OAuth web client secret required}"
export GOOGLE_CLIENT_SECRET
bucket_project() {
  gcloud storage buckets describe "gs://$bucket" --raw --format='value(projectNumber)'
}
bucket_error=$(mktemp)
trap 'rm -f "$bucket_error"' EXIT
if ! owner_number=$(bucket_project 2>"$bucket_error"); then
  if ! grep -Eq 'HTTPError 404([: .]|$)|not found: 404([. ]|$)|The specified bucket does not exist' "$bucket_error"; then
    cat "$bucket_error" >&2
    exit 1
  fi
  if ! gcloud storage buckets create "gs://$bucket" --project="$project" --location="$TF_VAR_region" --uniform-bucket-level-access --public-access-prevention 2>"$bucket_error"; then
    cat "$bucket_error" >&2
    grep -Eq 'HTTPError 409([: .]|$)' "$bucket_error" || exit 1
  fi
  owner_number=$(bucket_project)
fi
if [[ "$owner_number" != "$number" ]]; then
  echo "Could not verify that state bucket gs://$bucket belongs to $project ($number). Aborting." >&2
  exit 1
fi
gcloud storage buckets update "gs://$bucket" --uniform-bucket-level-access --public-access-prevention --versioning
hcl_str() {
  local s=$1
  [[ "$s" != *$'\n'* && "$s" != *$'\r'* ]] || { echo "Invalid control character in configuration value" >&2; exit 1; }
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//'${'/'$${'}
  s=${s//'%{'/'%%{'}
  printf '"%s"' "$s"
}
(
  umask 077
  rm -f infra/terraform.tfvars
  printf 'project_id          = %s\nregion              = %s\nowner_email         = %s\ngoogle_client_id    = %s\ngemini_redirect_uri = %s\n' \
    "$(hcl_str "$project")" \
    "$(hcl_str "$TF_VAR_region")" \
    "$(hcl_str "$TF_VAR_owner_email")" \
    "$(hcl_str "$TF_VAR_google_client_id")" \
    "$(hcl_str "$TF_VAR_gemini_redirect_uri")" > infra/terraform.tfvars
)
terraform -chdir=infra init -lockfile=readonly -backend-config="bucket=$bucket" -backend-config=prefix=relay
terraform -chdir=infra apply -lock-timeout=10m
unset GOOGLE_CLIENT_SECRET

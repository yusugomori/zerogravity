#!/usr/bin/env bash
set -euo pipefail
for name in google-client-secret mcp-client-secret secret-key; do
  secret="zgy-$name"
  versions=$(gcloud secrets versions list "$secret" --project="$PROJECT" --filter='state=ENABLED' --limit=1 --format='value(name)')
  if [[ -n "$versions" ]]; then continue; fi
  if [[ "$name" == google-client-secret ]]; then
    printf '%s' "${GOOGLE_CLIENT_SECRET:?Initial Google OAuth web client secret required}" |
      gcloud secrets versions add "$secret" --project="$PROJECT" --data-file=- >/dev/null
  else
    openssl rand -hex 32 | tr -d '\n' |
      gcloud secrets versions add "$secret" --project="$PROJECT" --data-file=- >/dev/null
  fi
done

#!/usr/bin/env bash
set -euo pipefail
if gcloud artifacts docker images describe "$IMAGE" --project="$PROJECT" >/dev/null 2>&1; then exit 0; fi
gcloud builds submit . --config=cloudbuild.yaml --project="$PROJECT" --region="$REGION" \
  --service-account="projects/$PROJECT/serviceAccounts/$BUILDER" \
  --gcs-source-staging-dir="gs://$BUCKET/source" --substitutions="_IMAGE=$IMAGE" --suppress-logs --quiet

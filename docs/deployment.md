# Deployment & Operations

[README](../README.md) · [Architecture](architecture.md) · **Deployment** · [Design Guidelines](design-guidelines.md)

This document covers initial GCP bootstrap, local Day-2 Terraform delivery, and local and hardware verification suites for **Zerogravity** and its Cloud Run Relay. The deployment architecture follows two foundational operational postures:

- **Scale-to-Zero Cloud Run**: The Cloud Run Relay runs purely on demand (`min_instance_count = 0`), scaling down to zero active instances whenever Gemini Web and `zgy` are idle while delegating short-lived state and TTL cleanup to Cloud Firestore.
- **Local Operator-Driven Terraform**: Every self-hoster runs `./scripts/bootstrap.sh`, `terraform -chdir=infra plan`, and `terraform -chdir=infra apply` directly from an authenticated local terminal (`gcloud auth application-default login`) against a private GCS state bucket—requiring zero service-account JSON keys, zero cloud credentials in GitHub Actions, and zero source-code constant edits.

For daily `zgy` CLI usage, see [README](../README.md); for protocol and security internals, see [Architecture & Security Model](architecture.md).

## 1. Prerequisites

- **GCP Project**: A dedicated, billing-enabled GCP project (`<YOUR_GCP_PROJECT_ID>`) with administrative permissions to enable APIs and manage IAM, Cloud Run, Cloud Firestore, Artifact Registry, Cloud Build, Cloud Storage, and Secret Manager.
- **Google Account**: A verified owner Google account (`<OWNER_EMAIL>`). The Relay binds exclusively to `<OWNER_EMAIL>` (`OWNER_EMAIL` runtime environment variable) and permanently pins its Google OIDC `sub` upon first sign-in.
- **CLI Toolchain**: `gcloud`, Terraform `>= 1.12.2` (`1.x`), `openssl`, `just`, and [`prek`](https://github.com/j178/prek) (optional, for local Git hooks) installed on your Mac or operator workstation.

## 2. Initial Bootstrap

The only GCP resource created outside Terraform is the private GCS Terraform state bucket (`<YOUR_GCP_PROJECT_ID>-zgy-tfstate`), hardened with object versioning, uniform bucket-level access, and enforced public access prevention. `./scripts/bootstrap.sh` verifies bucket ownership against your numeric GCP project number, writes non-secret Terraform inputs (`project_id`, `region`, `owner_email`, `google_client_id`, and `gemini_redirect_uri`) to gitignored `infra/terraform.tfvars` with `0600` permissions, seeds Secret Manager secret versions once, builds the Relay container image via Cloud Build, and deploys the complete Cloud Run stack in a single flow.

1. Clone the repository, authenticate Google Cloud CLI and Application Default Credentials, and launch `./scripts/bootstrap.sh`:

   ```sh
   git clone https://github.com/yusugomori/zerogravity.git
   cd zerogravity
   gcloud auth login
   gcloud auth application-default login
   ./scripts/bootstrap.sh
   ```

2. Enter `<YOUR_GCP_PROJECT_ID>` and `<OWNER_EMAIL>` when prompted (or pass `TF_VAR_project_id`, `TF_VAR_region`, and `TF_VAR_owner_email` via environment variables). The script resolves your numeric GCP project number and prints the exact Google OAuth redirect URI:

   ```text
   https://zgy-relay-<PROJECT_NUMBER>.<REGION>.run.app/google/callback
   ```

3. Open [Google Auth Platform](https://console.cloud.google.com/auth/clients) in `<YOUR_GCP_PROJECT_ID>`, configure the OAuth consent screen (adding `<OWNER_EMAIL>` as a test user if in testing mode), create a **Web application** OAuth client, and register the printed `https://zgy-relay-<PROJECT_NUMBER>.<REGION>.run.app/google/callback` URL as an **Authorized redirect URI**.
4. Return to your terminal, enter the Google OAuth client ID and client secret (or pass `TF_VAR_google_client_id` and `GOOGLE_CLIENT_SECRET`), review the Terraform execution plan, and confirm `yes`.
   - `GOOGLE_CLIENT_SECRET` is written directly to Secret Manager (`zgy-google-client-secret`) alongside freshly generated 256-bit secrets (`zgy-mcp-client-secret` and `zgy-secret-key`) and is never written to `infra/terraform.tfvars` or Terraform state.
   - Upon completion, Terraform prints `relay_origin` (`<YOUR_RELAY_ORIGIN>`), `mcp_url` (`<YOUR_RELAY_ORIGIN>/mcp`), and `owner_console` (`<YOUR_RELAY_ORIGIN>/account`).
5. Retrieve your generated MCP OAuth client secret for Gemini Web registration (`client_id = "zerogravity"`, `scope = "workspace"`), then pair your Mac once with `--origin`:

   ```sh
   gcloud secrets versions access latest --secret=zgy-mcp-client-secret --project=<YOUR_GCP_PROJECT_ID>
   just install
   zgy --origin <YOUR_RELAY_ORIGIN> .
   ```

### Day-2 Infrastructure Updates

After initial bootstrap, `infra/terraform.tfvars` and the GCS backend configuration in `infra/.terraform` remain configured locally. Whenever you pull or author updates to `crates/protocol`, `crates/relay`, `Dockerfile`, or `infra/`, preview and apply changes directly from your terminal:

```sh
terraform -chdir=infra plan
terraform -chdir=infra apply
```

Content-addressed Docker image tags (`sha256` over `Dockerfile`, Cargo manifests/lockfile, and Relay sources) automatically trigger a Cloud Build image rebuild and a new Cloud Run revision whenever Relay code changes, while skipping redundant image builds when only infrastructure settings change.

### Bootstrap Troubleshooting

- **Missing Application Default Credentials (`Application Default Credentials not found`)**: Run `gcloud auth application-default login` with an administrator account for `<YOUR_GCP_PROJECT_ID>`, then rerun `./scripts/bootstrap.sh` (existing state buckets and enabled Secret Manager versions are reused idempotently).
- **GCS Bucket Ownership Check Fails**: GCS bucket names are globally unique; ensure `TF_VAR_project_id` matches your dedicated GCP project ID so `<YOUR_GCP_PROJECT_ID>-zgy-tfstate` resolves to your project's numeric `projectNumber`.
- **Custom Domain Mapping**: If you front Cloud Run with a custom HTTPS domain, update `PUBLIC_ORIGIN` in `infra/main.tf` (and register `<YOUR_CUSTOM_ORIGIN>/google/callback` in Google Auth Platform), re-apply Terraform, and pair `zgy` with `zgy --pair --origin <YOUR_CUSTOM_ORIGIN> .`.

## 3. GitHub Actions CI Pipeline

`.github/workflows/ci.yml` runs automatically on `push` to `main`, `pull_request`, and `merge_group` with `permissions: contents: read` and zero cloud secrets, variables, or external credentials:

| Job | Runner | Verification Scope |
|---|---|---|
| `fmt` | `ubuntu-latest` | Enforces `cargo fmt --all -- --check`. |
| `rust` | `ubuntu-latest`, `macos-latest` | Compiles all workspace targets under `cargo clippy --workspace --all-targets --locked -- -D warnings` and runs `cargo test --workspace --locked` across Linux and native macOS. |
| `terraform` | `ubuntu-latest` | Runs offline `terraform fmt -check -recursive`, `init -backend=false -lockfile=readonly`, `validate`, and mocked `terraform test`. |
| `container` | `ubuntu-latest` | Builds the production `Dockerfile` (`zgy-relay`) and verifies isolated startup self-checks (`--check`) with `--network=none`. |

### Updating Terraform Provider Locks

Whenever upgrading the Google Terraform provider, refresh `infra/.terraform.lock.hcl` for macOS (Apple Silicon and Intel) and Linux CI platforms together and commit the lockfile:

```sh
terraform -chdir=infra providers lock -platform=darwin_arm64 -platform=darwin_amd64 -platform=linux_amd64
```

## 4. Verification & Acceptance Testing

Run the pure-Rust workspace verification suites via `just` (requiring zero Terraform, local container runtime, or Python installation):

```sh
just check
just test
```

Install [`prek`](https://github.com/j178/prek) (`brew install prek` or `cargo install --locked prek`) to run the same static checks and Rust gates automatically across `pre-commit` and `pre-push` Git hooks (`prek.toml`), or execute both stages manually:

```sh
just setup
just hooks
```

When modifying Terraform configuration under `infra/`, run the separated Terraform checks as well:

```sh
just tf-check
just tf-test
```

### Hardware Acceptance Scenarios

| Scenario | Scope / Mode | Acceptance Criteria |
|---|---|---|
| Owner authentication & pairing | OAuth / initial launch | Only `<OWNER_EMAIL>` with pinned `sub` can sign in, and initial `zgy --origin <YOUR_RELAY_ORIGIN> .` pairing launches `project` mode directly. |
| Delayed approval & denial | `zgy --probe` | Immediate, 30s, and 3m approvals or denials resume the same **Gemini Task** automatically without manual prompts. |
| Edit, command & Swarm execution | `project` / `worker` lanes | Untracked reads, atomic `base_sha256` edits, host commands, and up to 16 isolated `git worktree` lanes complete and prune cleanly. |
| Boundary & crash recovery | Multi-device / SQLite journal | Cross-device polls, expired leases, and stale digests fail closed, and reconnects never re-execute completed mutations. |

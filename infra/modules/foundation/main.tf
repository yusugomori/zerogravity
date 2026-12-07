variable "project_id" { type = string }
locals {
  secrets = toset(["GOOGLE_CLIENT_SECRET", "MCP_CLIENT_SECRET", "SECRET_KEY"])
}
resource "google_project_service" "api" {
  for_each           = toset(["run.googleapis.com", "cloudbuild.googleapis.com", "logging.googleapis.com", "firestore.googleapis.com", "artifactregistry.googleapis.com", "iam.googleapis.com", "secretmanager.googleapis.com", "cloudresourcemanager.googleapis.com", "storage.googleapis.com"])
  service            = each.key
  disable_on_destroy = false
}
resource "google_service_account" "sa" {
  for_each   = toset(["runtime", "builder"])
  account_id = "zgy-${each.key}"
  depends_on = [google_project_service.api]
}
resource "google_secret_manager_secret" "config" {
  for_each  = local.secrets
  secret_id = "zgy-${lower(replace(each.key, "_", "-"))}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}
resource "terraform_data" "initial_secrets" {
  triggers_replace = [for k in sort(tolist(local.secrets)) : google_secret_manager_secret.config[k].id]
  provisioner "local-exec" {
    command     = "bash scripts/init-secrets.sh"
    working_dir = abspath("${path.root}/..")
    environment = { PROJECT = var.project_id }
  }
  lifecycle {
    replace_triggered_by = [google_secret_manager_secret.config]
  }
}

output "accounts" {
  value = { for k, v in google_service_account.sa : k => { name = v.name, email = v.email } }
}
output "secrets" {
  value = { for k, v in google_secret_manager_secret.config : k => { secret_id = v.secret_id } }
}

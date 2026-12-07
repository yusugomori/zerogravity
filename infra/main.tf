terraform {
  required_version = ">= 1.12.2, < 2.0"
  backend "gcs" {}
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}
variable "project_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "Specify a valid GCP project ID (6-30 lowercase letters, digits, or hyphens)."
  }
}
variable "region" {
  type    = string
  default = "asia-northeast1"
}
variable "owner_email" {
  type = string
  validation {
    condition     = can(regex("^[^[:space:]@]+@[^[:space:]@]+\\.[^[:space:]@]+$", var.owner_email))
    error_message = "Specify a valid owner Google account email address."
  }
}
variable "google_client_id" {
  type = string
  validation {
    condition     = length(trimspace(var.google_client_id)) > 0
    error_message = "Specify a non-empty Google OAuth web client ID."
  }
}
variable "gemini_redirect_uri" {
  type    = string
  default = ""
  validation {
    condition     = var.gemini_redirect_uri == "" || can(regex("^https://[^/#?]+/", var.gemini_redirect_uri))
    error_message = "Use the exact HTTPS callback shown by Gemini."
  }
}
provider "google" {
  project = var.project_id
  region  = var.region
}
data "google_project" "current" { project_id = var.project_id }
locals {
  service = "zgy-relay"
  number  = data.google_project.current.number
  origin  = "https://${local.service}-${local.number}.${var.region}.run.app"
  secrets = toset(["GOOGLE_CLIENT_SECRET", "MCP_CLIENT_SECRET", "SECRET_KEY"])
  root    = abspath("${path.module}/..")
  sources = sort(concat(
    [
      "Dockerfile",
      "Cargo.toml",
      "Cargo.lock",
      "crates/protocol/Cargo.toml",
      "crates/relay/Cargo.toml",
      "crates/mac/Cargo.toml",
      "cloudbuild.yaml",
      ".gcloudignore",
      ".dockerignore",
    ],
    tolist(fileset(local.root, "crates/protocol/src/**")),
    tolist(fileset(local.root, "crates/relay/src/**")),
  ))
  revision = sha256(join("", [for f in local.sources : "${f}:${filesha256("${local.root}/${f}")}\n"]))
  image    = "${var.region}-docker.pkg.dev/${var.project_id}/${local.service}/relay:${local.revision}"
}
module "foundation" {
  source     = "./modules/foundation"
  project_id = var.project_id
}
resource "google_firestore_database" "db" {
  name                    = "zgy-relay"
  location_id             = var.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_ENABLED"
  depends_on              = [module.foundation]
}
resource "google_firestore_field" "ttl" {
  database   = google_firestore_database.db.name
  collection = "relay_records"
  field      = "delete_at"
  ttl_config {}
}
resource "google_artifact_registry_repository" "images" {
  location      = var.region
  repository_id = local.service
  format        = "DOCKER"
  docker_config { immutable_tags = true }
  depends_on = [module.foundation]
}
resource "google_storage_bucket" "build" {
  name                        = "${var.project_id}-zgy-build"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  lifecycle_rule {
    action { type = "Delete" }
    condition { age = 7 }
  }
}
resource "google_secret_manager_secret_iam_member" "runtime" {
  for_each  = local.secrets
  secret_id = module.foundation.secrets[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${module.foundation.accounts["runtime"].email}"
}
resource "terraform_data" "image" {
  triggers_replace = [local.image]
  provisioner "local-exec" {
    working_dir = local.root
    command     = "bash scripts/build.sh"
    environment = {
      IMAGE   = local.image
      PROJECT = var.project_id
      REGION  = var.region
      BUILDER = module.foundation.accounts["builder"].email
      BUCKET  = google_storage_bucket.build.name
    }
  }
  depends_on = [google_artifact_registry_repository.images, google_artifact_registry_repository_iam_member.builder, google_storage_bucket_iam_member.builder, google_project_iam_member.builder]
}
resource "google_cloud_run_v2_service" "relay" {
  location             = var.region
  name                 = local.service
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  deletion_protection  = true
  template {
    service_account = module.foundation.accounts["runtime"].email
    scaling { max_instance_count = 2 }
    containers {
      image = local.image
      dynamic "env" {
        for_each = { PUBLIC_ORIGIN = local.origin, OWNER_EMAIL = var.owner_email, GOOGLE_CLIENT_ID = var.google_client_id, GEMINI_REDIRECT_URI = var.gemini_redirect_uri, FIRESTORE_DATABASE = google_firestore_database.db.name }
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        for_each = local.secrets
        content {
          name = env.value
          value_source {
            secret_key_ref {
              secret  = module.foundation.secrets[env.value].secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }
  depends_on = [google_logging_project_exclusion.request_urls, terraform_data.image, module.foundation, google_secret_manager_secret_iam_member.runtime, google_project_iam_member.runtime]
}
output "relay_origin" { value = local.origin }
output "mcp_url" { value = "${local.origin}/mcp" }
output "owner_console" { value = "${local.origin}/account" }
resource "google_logging_project_exclusion" "request_urls" {
  name       = "zgy-request-urls"
  filter     = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${local.service}\" AND log_id(\"run.googleapis.com/requests\")"
  depends_on = [module.foundation]
}
resource "google_firestore_field" "payload" {
  for_each   = toset(["arguments", "result", "user_message"])
  database   = google_firestore_database.db.name
  collection = "relay_records"
  field      = each.key
  index_config {}
}

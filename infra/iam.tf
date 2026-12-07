resource "google_project_iam_member" "runtime" {
  project = var.project_id
  role    = "roles/datastore.user"
  condition {
    title      = "ZerogravityRelayDatabase"
    expression = "resource.name == 'projects/${var.project_id}/databases/${google_firestore_database.db.name}'"
  }
  member = "serviceAccount:${module.foundation.accounts["runtime"].email}"
}
resource "google_project_iam_member" "builder" {
  for_each = toset(["roles/logging.logWriter", "roles/serviceusage.serviceUsageConsumer"])
  project  = var.project_id
  role     = each.key
  member   = "serviceAccount:${module.foundation.accounts["builder"].email}"
}
resource "google_artifact_registry_repository_iam_member" "builder" {
  location   = var.region
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${module.foundation.accounts["builder"].email}"
}
resource "google_storage_bucket_iam_member" "builder" {
  bucket = google_storage_bucket.build.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${module.foundation.accounts["builder"].email}"
}

terraform {
  required_version = ">= 1.5.0"
}

variable "project_id" {
  type = string
}

resource "google_service_account" "cloudsentinel" {
  project      = var.project_id
  account_id   = "cloudsentinel-readonly"
  display_name = "CloudSentinel Read-Only Security Scanner"
}

resource "google_project_iam_member" "security_reviewer" {
  project = var.project_id
  role    = "roles/iam.securityReviewer"
  member  = "serviceAccount:${google_service_account.cloudsentinel.email}"
}

resource "google_project_iam_member" "viewer" {
  project = var.project_id
  role    = "roles/viewer"
  member  = "serviceAccount:${google_service_account.cloudsentinel.email}"
}

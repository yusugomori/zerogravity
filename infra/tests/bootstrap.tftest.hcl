mock_provider "google" {}
override_data {
  target = data.google_project.current
  values = { number = "123456789012" }
}
variables {
  project_id          = "example-zgy-project"
  owner_email         = "owner@example.com"
  google_client_id    = "example.apps.googleusercontent.com"
  gemini_redirect_uri = "https://example.invalid/callback"
}
run "single_root_plan" {
  command = plan
  assert {
    condition     = output.relay_origin == "https://zgy-relay-123456789012.asia-northeast1.run.app"
    error_message = "Relay origin output must match Cloud Run deterministic URL."
  }
  assert {
    condition     = output.mcp_url == "https://zgy-relay-123456789012.asia-northeast1.run.app/mcp"
    error_message = "The origin and OAuth redirect configuration must agree."
  }
  assert {
    condition     = output.owner_console == "https://zgy-relay-123456789012.asia-northeast1.run.app/account"
    error_message = "Owner console output must point to /account."
  }
}

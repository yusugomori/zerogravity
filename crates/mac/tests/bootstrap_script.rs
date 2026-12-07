use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const GCLOUD_MOCK: &str = r#"#!/usr/bin/env bash
set -eu
case "$1 $2" in
  "auth application-default") exit 0 ;;
  "projects describe") echo 12345; exit 0 ;;
  "storage buckets") ;;
  *) exit 2 ;;
esac
echo "$3" >> "$TRACE"
case "$3" in
  describe)
    [[ "$*" == *"--raw --format=value(projectNumber)"* ]] || exit 2
    if [[ -f "$OWNER" ]]; then cat "$OWNER"; exit 0; fi
    if [[ "$LOOKUP" == 404 ]]; then
      echo "ERROR: (gcloud.storage.buckets.describe) $4 not found: 404." >&2
    else
      echo "ERROR: (gcloud.storage.buckets.describe) does not have permission (or it may not exist): Forbidden" >&2
    fi
    exit 1 ;;
  create)
    if [[ -n "$CREATED_OWNER" ]]; then echo "$CREATED_OWNER" > "$OWNER"; fi
    if [[ "$CREATE" != 200 ]]; then
      echo "HTTPError $CREATE: create failed" >&2
      exit 1
    fi ;;
  update) ;;
  *) exit 2 ;;
esac
"#;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let raw = base.join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&raw).unwrap();
        let canonical = fs::canonicalize(&raw).unwrap_or(raw);
        unsafe {
            let c = CString::new(canonical.as_os_str().as_encoded_bytes()).unwrap();
            libc::chmod(c.as_ptr(), 0o700);
        }
        Self { path: canonical }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Case<'a> {
    name: &'a str,
    existing: Option<&'a str>,
    lookup: u16,
    create: u16,
    created_owner: &'a str,
    expected_ok: bool,
    expected_calls: &'a [&'a str],
}

#[test]
fn bootstrap_state_bucket_lifecycle_and_conflict_recovery() {
    let bootstrap = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/bootstrap.sh");
    if !bootstrap.exists() {
        return;
    }
    let cases = [
        Case {
            name: "already exists",
            existing: Some("12345"),
            lookup: 404,
            create: 200,
            created_owner: "",
            expected_ok: true,
            expected_calls: &["describe", "update"],
        },
        Case {
            name: "new",
            existing: None,
            lookup: 404,
            create: 200,
            created_owner: "12345",
            expected_ok: true,
            expected_calls: &["describe", "create", "describe", "update"],
        },
        Case {
            name: "concurrent create",
            existing: None,
            lookup: 404,
            create: 409,
            created_owner: "12345",
            expected_ok: true,
            expected_calls: &["describe", "create", "describe", "update"],
        },
        Case {
            name: "other project",
            existing: Some("999"),
            lookup: 404,
            create: 200,
            created_owner: "",
            expected_ok: false,
            expected_calls: &["describe"],
        },
        Case {
            name: "conflict in other project",
            existing: None,
            lookup: 404,
            create: 409,
            created_owner: "999",
            expected_ok: false,
            expected_calls: &["describe", "create", "describe"],
        },
        Case {
            name: "conflict still missing",
            existing: None,
            lookup: 404,
            create: 409,
            created_owner: "",
            expected_ok: false,
            expected_calls: &["describe", "create", "describe"],
        },
        Case {
            name: "permission denied",
            existing: None,
            lookup: 403,
            create: 200,
            created_owner: "",
            expected_ok: false,
            expected_calls: &["describe"],
        },
        Case {
            name: "creation failed",
            existing: None,
            lookup: 404,
            create: 500,
            created_owner: "",
            expected_ok: false,
            expected_calls: &["describe", "create"],
        },
        Case {
            name: "missing project number",
            existing: Some(""),
            lookup: 404,
            create: 200,
            created_owner: "",
            expected_ok: false,
            expected_calls: &["describe"],
        },
    ];

    let orig_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());

    for case in cases {
        let tmp = TempDir::new("zgy-bootstrap");
        for tool in ["gcloud", "gh", "terraform", "jq", "openssl"] {
            let bin = tmp.path.join(tool);
            let script = if tool == "gcloud" {
                GCLOUD_MOCK
            } else {
                "#!/bin/sh\nexit 0\n"
            };
            fs::write(&bin, script).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let scripts_dir = tmp.path.join("scripts");
        fs::create_dir_all(&scripts_dir).unwrap();
        fs::create_dir_all(tmp.path.join("infra")).unwrap();
        let temp_bootstrap = scripts_dir.join("bootstrap.sh");
        fs::copy(&bootstrap, &temp_bootstrap).unwrap();

        let owner = tmp.path.join("owner");
        if let Some(val) = case.existing {
            fs::write(&owner, val).unwrap();
        }
        let trace = tmp.path.join("trace");

        let mut cmd = Command::new("bash");
        cmd.arg(&temp_bootstrap);
        for (k, _) in std::env::vars_os() {
            let ks = k.to_string_lossy();
            if ks.starts_with("LC_") || ks == "LANG" {
                cmd.env_remove(&k);
            }
        }
        cmd.env("LC_ALL", "C")
            .env("LANG", "C")
            .env("PATH", format!("{}:{orig_path}", tmp.path.display()))
            .env("OWNER", &owner)
            .env("TRACE", &trace)
            .env("LOOKUP", case.lookup.to_string())
            .env("CREATE", case.create.to_string())
            .env("CREATED_OWNER", case.created_owner)
            .env("TF_VAR_project_id", "example-zgy-project")
            .env("TF_VAR_owner_email", "owner@example.com")
            .env("TF_VAR_google_client_id", "test")
            .env("GOOGLE_CLIENT_SECRET", "test");

        let output = cmd.output().unwrap();
        assert_eq!(
            output.status.success(),
            case.expected_ok,
            "case={} stderr={}",
            case.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let calls: Vec<String> = fs::read_to_string(&trace)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        let expected_vec: Vec<String> = case
            .expected_calls
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(calls, expected_vec, "case={}", case.name);
        let tfvars = tmp.path.join("infra/terraform.tfvars");
        if case.expected_ok && tfvars.exists() {
            let mode = fs::metadata(&tfvars).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "case={}", case.name);
            let body = fs::read_to_string(&tfvars).unwrap();
            assert!(!body.contains("GOOGLE_CLIENT_SECRET"), "case={}", case.name);
            assert!(body.contains("owner@example.com"), "case={}", case.name);
        }
    }
}

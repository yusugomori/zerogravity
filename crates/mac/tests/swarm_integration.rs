use serde_json::{json, Value};
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use zgy_mac::bridge::describe_operation;
use zgy_mac::files;
use zgy_mac::tui::format_event;
use zgy_mac::workspace;
use zgy_mac::worktree;
use zgy_protocol::{digest_str, ENV_WORKTREES};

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

fn init_git_repo(repo: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let st = Command::new("/usr/bin/git")
            .args(args)
            .current_dir(repo)
            .env("GIT_TERMINAL_PROMPT", "0")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }
}

#[test]
fn batch_read_files_deduplicates_verifies_toctou_and_formats_tui() {
    let tmp = TempDir::new("gm-batch-read");
    let app = tmp.path.join("app");
    let proj = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("lib.rs"), "pub fn zero() -> i32 {\n    0\n}\n").unwrap();
    fs::write(proj.join("util.rs"), "pub const NAME: &str = \"mac\";\n").unwrap();
    fs::write(proj.join("secret_key.json"), "{\"kid\":\"public\"}\n").unwrap();
    fs::write(proj.join(".env"), "API_TOKEN=secret\n").unwrap();
    workspace::choose(&app, &proj).unwrap();

    let (summary, plan) = files::review_job(
        &app,
        "read_files",
        &json!({
            "paths": ["lib.rs", "util.rs", "lib.rs", "secret_key.json"],
        }),
        None,
    )
    .unwrap();
    assert!(!plan.sensitive);
    assert!(summary.contains("3 files"));
    assert!(summary.contains("lib.rs"));
    assert!(summary.contains("util.rs"));
    assert!(summary.contains("secret_key.json"));

    let out = files::apply_review(&app, &plan).unwrap();
    let parsed: Value = serde_json::from_str(&out).unwrap();
    let arr = parsed["files"].as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["path"], "lib.rs");
    assert_eq!(
        arr[0]["sha256"],
        digest_str("pub fn zero() -> i32 {\n    0\n}\n")
    );
    assert_eq!(arr[0]["total_lines"], 3);
    assert_eq!(arr[1]["path"], "util.rs");
    assert_eq!(arr[2]["path"], "secret_key.json");

    let (_, env_plan) = files::review_job(
        &app,
        "read_files",
        &json!({"paths": ["lib.rs", ".env"]}),
        None,
    )
    .unwrap();
    assert!(env_plan.sensitive);

    let ev = describe_operation(
        &json!({
            "name": "read_files",
            "arguments": {"paths": ["lib.rs", "util.rs", "secret_key.json"], "worker": "w1"}
        }),
        Some(&plan),
        "succeeded",
        &out,
    );
    assert_eq!(
        format_event(&ev, false),
        "● [w1] Explored 3 files (lib.rs, util.rs, secret_key.json)"
    );

    assert!(files::review_job(
        &app,
        "read_files",
        &json!({"paths": ["lib.rs", ".git/config"]}),
        None,
    )
    .is_err());

    fs::write(
        proj.join("util.rs"),
        "pub const NAME: &str = \"changed\";\n",
    )
    .unwrap();
    assert!(files::apply_review(&app, &plan).is_err());
}

#[test]
fn isolated_git_worktrees_allow_parallel_edits_on_same_file_and_clean_up() {
    let tmp = TempDir::new("gm-swarm-wt");
    let app = tmp.path.join("app");
    let proj = tmp.path.join("repo");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let orig = "pub fn val() -> i32 { 0 }\n";
    fs::write(proj.join("lib.rs"), orig).unwrap();
    init_git_repo(&proj);
    workspace::choose(&app, &proj).unwrap();

    let base_sha = digest_str(orig);

    let (_, plan_w1) = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "lib.rs",
            "base_sha256": base_sha,
            "text": "pub fn val() -> i32 { 101 }\n",
            "worker": "w1",
        }),
        None,
    )
    .unwrap();
    files::apply_review(&app, &plan_w1).unwrap();

    let (_, plan_w2) = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "lib.rs",
            "base_sha256": base_sha,
            "text": "pub fn val() -> i32 { 202 }\n",
            "worker": "w2",
        }),
        None,
    )
    .unwrap();
    files::apply_review(&app, &plan_w2).unwrap();

    assert_eq!(fs::read_to_string(proj.join("lib.rs")).unwrap(), orig);

    let (_, read_w1) = files::review_job(
        &app,
        "read_file",
        &json!({"path": "lib.rs", "worker": "w1"}),
        None,
    )
    .unwrap();
    let parsed_w1: Value =
        serde_json::from_str(&files::apply_review(&app, &read_w1).unwrap()).unwrap();
    assert_eq!(parsed_w1["text"], "pub fn val() -> i32 { 101 }\n");
    assert_eq!(
        parsed_w1["sha256"],
        digest_str("pub fn val() -> i32 { 101 }\n")
    );

    let (_, read_w2) = files::review_job(
        &app,
        "read_file",
        &json!({"path": "lib.rs", "worker": "w2"}),
        None,
    )
    .unwrap();
    let parsed_w2: Value =
        serde_json::from_str(&files::apply_review(&app, &read_w2).unwrap()).unwrap();
    assert_eq!(parsed_w2["text"], "pub fn val() -> i32 { 202 }\n");
    assert_eq!(
        parsed_w2["sha256"],
        digest_str("pub fn val() -> i32 { 202 }\n")
    );

    let (_, cmd_main) = files::review_job(
        &app,
        "propose_command",
        &json!({
            "command": format!("cat \"${ENV_WORKTREES}/w1/lib.rs\" \"${ENV_WORKTREES}/w2/lib.rs\""),
        }),
        None,
    )
    .unwrap();
    let cmd_out = files::apply_review(&app, &cmd_main).unwrap();
    assert!(
        cmd_out.contains("101") && cmd_out.contains("202"),
        "out={cmd_out}"
    );

    worktree::cleanup_worktrees(&app, Some(&proj.to_string_lossy()));
    let wt_list = Command::new("/usr/bin/git")
        .args(["worktree", "list"])
        .current_dir(&proj)
        .output()
        .unwrap();
    let wt_stdout = String::from_utf8_lossy(&wt_list.stdout);
    assert_eq!(wt_stdout.lines().count(), 1, "wt_stdout={wt_stdout}");
}

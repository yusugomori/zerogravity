use serde_json::{json, Value};
use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::fs;
use std::io::Cursor;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zgy_mac::bridge::{
    describe_operation, is_valid_https_origin, public_fs_error, resolve_origin, DeviceError, Host,
    HttpTransport, PendingPrompt, Transport, TuiNotice,
};
use zgy_mac::files::{self, is_sensitive_path, name_ok, ApplyOutcome, ReviewAction, ReviewPlan};
use zgy_mac::tui::{
    format_event, format_notice, format_pending_box, git_branch, parse_decision_input,
    poll_with_retry, serve_line_mode, DecisionInput, GREEN, RED, RESET, YELLOW,
};
use zgy_mac::workspace::{
    self, acquire_exclusive_lock, is_allowed_workspace_dir, FsError, DIR_FLAGS,
};
use zgy_protocol::{digest_str, APP_BIN, COMMAND_TIMEOUT_DEFAULT, ENV_ORIGIN, TEXT_LIMIT};

const TEST_ORIGIN: &str = "https://relay.example";
static ENV_LOCK: Mutex<()> = Mutex::new(());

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

struct EnvVarGuard {
    key: &'static str,
    prev: Option<OsString>,
}

impl EnvVarGuard {
    fn new(key: &'static str) -> Self {
        Self {
            key,
            prev: std::env::var_os(key),
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(val) => std::env::set_var(self.key, val),
            None => std::env::remove_var(self.key),
        }
    }
}

type HandlerFn = dyn FnMut(&str, &str, &Value, Option<&str>) -> Result<Value, DeviceError> + Send;

struct MockTransport {
    token: Mutex<String>,
    handler: Arc<Mutex<Box<HandlerFn>>>,
}

impl MockTransport {
    fn new<F>(initial_token: &str, f: F) -> Self
    where
        F: FnMut(&str, &str, &Value, Option<&str>) -> Result<Value, DeviceError> + Send + 'static,
    {
        Self {
            token: Mutex::new(initial_token.to_owned()),
            handler: Arc::new(Mutex::new(Box::new(f))),
        }
    }
}

impl Transport for MockTransport {
    fn post(
        &self,
        origin: &str,
        endpoint: &str,
        data: &Value,
        token: Option<&str>,
    ) -> Result<Value, DeviceError> {
        let mut guard = self.handler.lock().unwrap();
        (guard)(origin, endpoint, data, token)
    }

    fn keychain(&self, _origin: &str, new_token: Option<&str>) -> Result<String, String> {
        let mut g = self.token.lock().unwrap();
        if let Some(t) = new_token {
            *g = t.to_owned();
        }
        Ok(g.clone())
    }
}

#[test]
fn file_boundaries_symlinks_and_hardlink_safe_edits() {
    for invalid in [
        "",
        "/abs.rs",
        "dir/",
        "a//b.rs",
        ".",
        "./a.rs",
        "../out.py",
        "a/../b.rs",
        ".git",
        ".git/config",
        "d/.git/HEAD",
        "d/.GIT/HEAD",
        "bad\0.rs",
    ] {
        assert!(!name_ok(invalid), "expected invalid: {invalid}");
    }
    for valid in [
        "crates/relay/src/main.rs",
        "Cargo.toml",
        "Cargo.lock",
        "justfile",
        "Dockerfile",
        "LICENSE",
        ".gitignore",
        ".github/workflows/ci.yml",
        ".cargo/config.toml",
        "pkg/__init__.py",
        "app/(group)/[id]/+page.svelte",
        "scripts/build/release.sh",
        "scripts/init-secrets.sh",
        "service_account.tf",
        "credentials.rs",
        ".env",
        ".env.example",
        "bin/zgy",
    ] {
        assert!(name_ok(valid), "expected valid: {valid}");
    }
    let long_ok = format!(
        "{}/{}.rs",
        vec!["a".repeat(40); 18].join("/"),
        "b".repeat(40)
    );
    assert!(long_ok.len() > 512 && long_ok.len() <= 1024 && name_ok(&long_ok));
    let over_1024 = format!(
        "{}/{}.rs",
        vec!["c".repeat(80); 13].join("/"),
        "d".repeat(40)
    );
    assert!(over_1024.len() > 1024 && !name_ok(&over_1024));

    let tmp = TempDir::new("gm-bounds");
    let app = tmp.path.join("app");
    let work = tmp.path.join("work");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();
    let real = work.join("real.py");
    fs::write(&real, "data\n").unwrap();
    symlink(&real, work.join("link.py")).unwrap();
    let hard = work.join("hard.py");
    fs::hard_link(&real, &hard).unwrap();
    fs::write(work.join("bin.png"), [0x89, b'P', 0x00, 0xff]).unwrap();

    let c_root = CString::new(work.as_os_str().as_encoded_bytes()).unwrap();
    let owned_fd = unsafe { OwnedFd::from_raw_fd(libc::open(c_root.as_ptr(), DIR_FLAGS)) };
    let sym_err = files::read_file(owned_fd.as_fd(), "link.py").unwrap_err();
    assert!(public_fs_error(&sym_err).contains("Symbolic links"));
    assert_eq!(
        files::read_file(owned_fd.as_fd(), "hard.py").unwrap(),
        "data\n"
    );
    assert!(files::read_file(owned_fd.as_fd(), "bin.png").is_err());

    let (_, plan) = files::review_job(
        &app,
        "propose_edit",
        &json!({"path": "hard.py", "base_sha256": digest_str("data\n"), "text": "edited\n"}),
        None,
    )
    .unwrap();
    files::apply_review(&app, &plan).unwrap();
    assert_eq!(fs::read_to_string(&hard).unwrap(), "edited\n");
    assert_eq!(fs::read_to_string(&real).unwrap(), "data\n");
}

#[test]
fn list_approves_exact_page_and_detects_concurrent_unlink() {
    let tmp = TempDir::new("gm-list");
    let app = tmp.path.join("app");
    let work = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();
    for num in 0..203 {
        fs::write(work.join(format!("{num:03}.py")), "").unwrap();
    }

    let (summary, plan) =
        files::review_job(&app, "list_files", &json!({"offset": 200}), None).unwrap();
    assert!(summary.contains("202.py"));
    assert!(!summary.contains("199.py"));

    fs::remove_file(work.join("200.py")).unwrap();
    assert!(files::apply_review(&app, &plan).is_err());
}

#[test]
fn large_file_edits_batch_reads_and_chunked_read_file_slicing() {
    let tmp = TempDir::new("gm-large-limits");
    let app = tmp.path.join("app");
    let work = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();

    let (_, lic_plan) = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "LICENSE",
            "base_sha256": "new",
            "text": "Apache License 2.0\n",
        }),
        None,
    )
    .unwrap();
    files::apply_review(&app, &lic_plan).unwrap();

    let text_100k: String = (0..2500)
        .map(|i| format!("pub const ENTRY_{i:04}: usize = {i:010};\n"))
        .collect();
    assert!(text_100k.len() > 100_000);

    let (_, create_100k) = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "big_mod.rs",
            "base_sha256": "new",
            "text": text_100k,
        }),
        None,
    )
    .unwrap();
    files::apply_review(&app, &create_100k).unwrap();

    let updated_105k = format!("{text_100k}pub const EXTRA_TAIL: usize = 999;\n");
    let (_, edit_105k) = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "big_mod.rs",
            "base_sha256": digest_str(&text_100k),
            "text": updated_105k,
        }),
        None,
    )
    .unwrap();
    files::apply_review(&app, &edit_105k).unwrap();
    assert_eq!(
        fs::read_to_string(work.join("big_mod.rs")).unwrap(),
        updated_105k
    );

    let mut batch_paths = vec!["LICENSE".to_owned(), "big_mod.rs".to_owned()];
    for idx in 0..18 {
        let fname = format!("mod_{idx:02}.rs");
        fs::write(
            work.join(&fname),
            format!("pub const M_{idx}: u32 = {idx};\n"),
        )
        .unwrap();
        batch_paths.push(fname);
    }
    let (_, batch_plan) =
        files::review_job(&app, "read_files", &json!({ "paths": batch_paths }), None).unwrap();
    let batch_out = files::apply_review(&app, &batch_plan).unwrap();
    let batch_json: Value = serde_json::from_str(&batch_out).unwrap();
    let batch_arr = batch_json["files"].as_array().unwrap();
    assert_eq!(batch_arr.len(), 20);
    assert_eq!(batch_arr[0]["path"], "LICENSE");
    assert_eq!(batch_arr[1]["path"], "big_mod.rs");
    assert_eq!(batch_arr[1]["sha256"], digest_str(&updated_105k));

    let over_text = "x".repeat(TEXT_LIMIT + 1);
    let over_edit_err = files::review_job(
        &app,
        "propose_edit",
        &json!({
            "path": "too_big.rs",
            "base_sha256": "new",
            "text": over_text,
        }),
        None,
    )
    .unwrap_err();
    assert!(public_fs_error(&over_edit_err).contains("768 KiB"));

    let huge_content: String = (1..=30_000)
        .map(|i| format!("pub const HUGE_LINE_{i:05}: u64 = {i:020};\n"))
        .collect();
    assert!(huge_content.len() > 1_500_000);
    fs::write(work.join("huge.rs"), &huge_content).unwrap();

    let (_, list_plan) = files::review_job(&app, "list_files", &json!({}), None).unwrap();
    let list_out = files::apply_review(&app, &list_plan).unwrap();
    let list_json: Value = serde_json::from_str(&list_out).unwrap();
    let listed_files = list_json["files"].as_array().unwrap();
    assert!(listed_files.contains(&json!("LICENSE")));
    assert!(listed_files.contains(&json!("huge.rs")));

    let full_read_err =
        files::review_job(&app, "read_file", &json!({"path": "huge.rs"}), None).unwrap_err();
    let full_err_msg = public_fs_error(&full_read_err);
    assert!(
        full_err_msg.contains("768 KiB") && full_err_msg.contains("start_line"),
        "err={full_err_msg}"
    );

    let batch_huge_err =
        files::review_job(&app, "read_files", &json!({"paths": ["huge.rs"]}), None).unwrap_err();
    assert!(public_fs_error(&batch_huge_err).contains("768 KiB"));

    let (slice_summary, slice_plan) = files::review_job(
        &app,
        "read_file",
        &json!({
            "path": "huge.rs",
            "start_line": 1001,
            "line_count": 500,
        }),
        None,
    )
    .unwrap();
    assert!(slice_summary.contains("lines 1001-1500 of 30000"));
    assert!(slice_summary.contains("HUGE_LINE_01001"));
    assert!(slice_summary.contains("HUGE_LINE_01500"));
    assert!(!slice_summary.contains("HUGE_LINE_01000"));
    assert!(!slice_summary.contains("HUGE_LINE_01501"));

    let slice_out = files::apply_review(&app, &slice_plan).unwrap();
    let slice_json: Value = serde_json::from_str(&slice_out).unwrap();
    assert_eq!(slice_json["sha256"], digest_str(&huge_content));
    assert_eq!(slice_json["start_line"], 1001);
    assert_eq!(slice_json["total_lines"], 30_000);
    let slice_text = slice_json["text"].as_str().unwrap();
    assert_eq!(slice_text.lines().count(), 500);
    assert!(slice_text.starts_with("pub const HUGE_LINE_01001:"));
    assert!(slice_text.contains("pub const HUGE_LINE_01500:"));

    let slice_ev = describe_operation(
        &json!({
            "name": "read_file",
            "arguments": {"path": "huge.rs", "start_line": 1001, "line_count": 500}
        }),
        Some(&slice_plan),
        "succeeded",
        &slice_out,
    );
    assert_eq!(
        format_event(&slice_ev, false),
        "● Explored 1 file (huge.rs:1001-1500)"
    );

    let mutated_huge = format!("{huge_content}pub const MUTATED: u64 = 1;\n");
    fs::write(work.join("huge.rs"), mutated_huge).unwrap();
    let toctou_err = files::apply_review(&app, &slice_plan).unwrap_err();
    assert!(public_fs_error(&toctou_err).contains("changed after review"));
}

#[test]
fn create_nested_file_permissions_and_clean_diff() {
    let tmp = TempDir::new("gm-create");
    let app = tmp.path.join("app");
    let work = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();

    let prev_umask = unsafe { libc::umask(0o077) };
    let result = std::panic::catch_unwind(|| {
        let content = "greeting = \"hello\"\r\nlast_line";
        let (summary, plan) = files::review_job(
            &app,
            "propose_edit",
            &json!({
                "path": "pkg/sub/module.py",
                "base_sha256": "new",
                "text": content,
            }),
            None,
        )
        .unwrap();
        assert!(!work.join("pkg").exists());
        assert!(summary.contains("+greeting = \"hello\"\\r"));
        assert!(summary.contains("+\\ No newline at end of file"));
        assert!(!summary.contains("\\\"hello\\\""));

        let msg = files::apply_review(&app, &plan).unwrap();
        assert!(msg.contains("pkg/sub/module.py"));
        let created = work.join("pkg/sub/module.py");
        assert_eq!(fs::read(&created).unwrap(), content.as_bytes());
        let file_mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o644);
        let pkg_mode = fs::metadata(work.join("pkg")).unwrap().permissions().mode() & 0o755;
        assert_eq!(pkg_mode, 0o755);
        let sub_mode = fs::metadata(work.join("pkg/sub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o755;
        assert_eq!(sub_mode, 0o755);

        assert!(files::review_job(
            &app,
            "propose_edit",
            &json!({
                "path": "pkg/sub/module.py",
                "base_sha256": "new",
                "text": "x\n",
            }),
            None,
        )
        .is_err());
    });
    unsafe {
        libc::umask(prev_umask);
    }
    result.unwrap();
}

#[test]
fn host_command_env_whitelist_exit_codes_and_timeout_cleanup() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("gm-cmd");
    let app = tmp.path.join("app");
    let work = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();

    let out = {
        let _gh_guard = EnvVarGuard::new("GITHUB_TOKEN");
        std::env::set_var("GITHUB_TOKEN", "top-secret-value-for-test");
        let (summary, plan) = files::review_job(
            &app,
            "propose_command",
            &json!({
                "command": "printf '%s\\n%s\\n%s\\n' \"${GITHUB_TOKEN:-ABSENT}\" \"$GIT_TERMINAL_PROMPT\" \"$(pwd -P)\"",
                "timeout_seconds": 10,
            }),
            None,
        )
        .unwrap();
        assert!(summary.contains("Host command (unisolated, runs with your user permissions)"));
        files::apply_review(&app, &plan).unwrap()
    };

    assert!(out.starts_with("Exit code 0\n"), "out={out}");
    assert!(
        out.contains(&format!("ABSENT\n0\n{}", work.display())),
        "out={out}"
    );
    assert!(!out.contains("top-secret-value-for-test"));

    let (_, fail_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": "printf 'oops\\n'; exit 5"}),
        None,
    )
    .unwrap();
    let outcome = files::apply_review_outcome(&app, &fail_plan).unwrap();
    assert_eq!(
        outcome,
        ApplyOutcome::Execution {
            exit_code: 5,
            output: "Exit code 5\noops\n".into(),
        }
    );

    let slow_cmd = "sleep 60 & printf '%s\n' \"$!\" > child.pid; sleep 60";
    let (_, slow_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": slow_cmd, "timeout_seconds": 1}),
        None,
    )
    .unwrap();
    let err = files::apply_review(&app, &slow_plan).unwrap_err();
    assert!(public_fs_error(&err).contains("Execution timed out after 1s."));
    let pid_raw = fs::read_to_string(work.join("child.pid")).unwrap();
    let child_pid: libc::pid_t = pid_raw.trim().parse().unwrap();
    let mut gone = false;
    for _ in 0..25 {
        if unsafe { libc::kill(child_pid, 0) } != 0 {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(gone, "background child process still alive");
}

#[test]
fn granular_os_errors_hide_secret_paths_and_locks_work() {
    for (errno, expected) in [
        (libc::ENOENT, "not found"),
        (libc::EEXIST, "already exists"),
        (libc::EISDIR, "directory"),
        (libc::EACCES, "Permission denied"),
        (libc::ELOOP, "Symbolic links"),
    ] {
        let err = FsError::Os(std::io::Error::from_raw_os_error(errno));
        let msg = public_fs_error(&err);
        assert!(msg.contains(expected), "msg={msg}");
        assert!(!msg.contains("/Users/secret"));
    }

    let tmp = TempDir::new("gm-lock");
    let app = tmp.path.join("settings");
    let _first = acquire_exclusive_lock(&app).unwrap();
    assert!(acquire_exclusive_lock(&app).is_err());
    assert!(workspace::root(&app).is_err());

    let proj = tmp.path.join("repo");
    fs::create_dir_all(proj.join(".git")).unwrap();
    fs::write(
        proj.join(".git/HEAD"),
        "ref: refs/heads/feat/rust-rewrite\n",
    )
    .unwrap();
    assert_eq!(git_branch(&proj).as_deref(), Some("feat/rust-rewrite"));
}

#[test]
fn poll_with_retry_and_colored_tui_formatting() {
    let seq = Mutex::new(VecDeque::from([
        Err(DeviceError::new(503, "Service Unavailable")),
        Err(DeviceError::new(0, "temporary reset")),
        Ok(json!({"job": null})),
    ]));
    let tmp = TempDir::new("gm-retry");
    let mut host = Host::new(
        tmp.path.clone(),
        Box::new(MockTransport::new(
            &format!("device_{}", "a".repeat(40)),
            move |_, _, _, _| seq.lock().unwrap().pop_front().unwrap(),
        )),
    )
    .unwrap();
    host.state.origin = Some(TEST_ORIGIN.into());
    host.state.workspace = Some("ws1".into());
    host.live = true;
    assert!(poll_with_retry(&mut host).is_ok());

    for code in [401u16, 403, 409] {
        let tmp2 = TempDir::new("gm-noretry");
        let mut h2 = Host::new(
            tmp2.path.clone(),
            Box::new(MockTransport::new(
                &format!("device_{}", "b".repeat(40)),
                move |_, _, _, _| Err(DeviceError::new(code, "fatal")),
            )),
        )
        .unwrap();
        h2.state.origin = Some(TEST_ORIGIN.into());
        h2.state.workspace = Some("ws2".into());
        h2.live = true;
        assert_eq!(poll_with_retry(&mut h2).unwrap_err().status, code);
    }

    let read_ev = describe_operation(
        &json!({"name": "read_file", "arguments": {"path": "carbon-design.md"}}),
        None,
        "succeeded",
        r#"{"sha256":"a","start_line":1,"total_lines":20,"text":"hello\n"}"#,
    );
    let edit_plan = ReviewPlan {
        action: ReviewAction::EditText {
            name: "design-review-brief.md".into(),
            text: "a\nb_new\nc_new\n".into(),
            evidence: "a\nb_old\n".into(),
        },
        root_token: "tok".into(),
        sensitive: false,
    };
    let edit_ev = describe_operation(
        &json!({
            "name": "propose_edit",
            "arguments": {
                "path": "design-review-brief.md",
                "base_sha256": "0".repeat(64),
                "text": "a\nb_new\nc_new\n",
            }
        }),
        Some(&edit_plan),
        "succeeded",
        "ok",
    );
    let cmd_empty = describe_operation(
        &json!({"name": "propose_command", "arguments": {"command": "true\n\x1b[2J\u{202e}"}}),
        None,
        "succeeded",
        "Exit code 0\n",
    );
    let cmd_sgr = describe_operation(
        &json!({"name": "propose_command", "arguments": {"command": "terraform test"}}),
        None,
        "succeeded",
        "Exit code 0\n\x1b[32mSuccess!\x1b[0m 1 passed, 0 failed.\n",
    );
    let cmd_fail = describe_operation(
        &json!({"name": "propose_command", "arguments": {"command": "cargo test"}}),
        None,
        "failed",
        "Exit code 1\nAssertionError: boom\x1b[2J\u{202e}\n",
    );

    assert_eq!(
        format_event(&read_ev, false),
        "● Explored 1 file (carbon-design.md)"
    );
    assert_eq!(
        format_event(&edit_ev, false),
        "● Edited 1 file (design-review-brief.md) +2 -1"
    );
    let plain_cmd = format_event(&cmd_empty, false);
    assert!(plain_cmd.contains("● Ran (true \\x1b[2J\\u{202e})"));
    assert!(plain_cmd.contains("  ⎿  (No output)"));
    assert!(format_event(&cmd_sgr, false).contains("  ⎿  Success! 1 passed, 0 failed."));

    let colored_edit = format_event(&edit_ev, true);
    let colored_fail = format_event(&cmd_fail, true);
    assert!(colored_edit.contains(&format!("{GREEN}●{RESET}")));
    assert!(colored_edit.contains(&format!("{YELLOW}Edited{RESET}")));
    assert!(colored_edit.contains(&format!("{GREEN}+2{RESET}")));
    assert!(colored_edit.contains(&format!("{RED}-1{RESET}")));
    assert!(colored_fail.contains(&format!("{RED}●{RESET}")));
    assert!(colored_fail.contains("exit 1"));
    assert!(colored_fail.contains("\\x1b[2J\\u{202e}"));

    let pending_box = format_pending_box(
        &PendingPrompt {
            id: "op-w".into(),
            job_name: "propose_command".into(),
            summary: "Workspace  /tmp/wt\n\nHost command\ncargo test".into(),
            ask_message: None,
            worker: Some("w1".into()),
        },
        false,
    );
    assert!(pending_box.contains("[w1] Approval required (Host command)"));
    assert!(pending_box.contains("Approve this operation?"));

    assert_eq!(
        format_notice(&TuiNotice::Thought("Checking Cargo.toml".into()), false),
        "○ Checking Cargo.toml"
    );
}

#[test]
fn bridge_journal_recovery_lease_expiry_and_line_mode_tui_conversation() {
    assert_eq!(
        parse_decision_input("y テストも追加して", false),
        DecisionInput::Approve(Some("テストも追加して".into()))
    );
    assert_eq!(
        parse_decision_input("n 別ファイルにして", false),
        DecisionInput::Deny(Some("別ファイルにして".into()))
    );
    assert_eq!(
        parse_decision_input("型定義を先に直してほしい", false),
        DecisionInput::Deny(Some("型定義を先に直してほしい".into()))
    );
    assert_eq!(
        parse_decision_input("了解、Rust で進めよう", true),
        DecisionInput::Approve(Some("了解、Rust で進めよう".into()))
    );

    let tmp = TempDir::new("gm-bridge");
    let app = tmp.path.join("app");
    let project = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("sample.rs"), "fn main() {}\n").unwrap();
    workspace::choose(&app, &project).unwrap();

    let finished_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let finished_clone = Arc::clone(&finished_payloads);
    let drop_next_finish = Arc::new(Mutex::new(false));
    let drop_clone = Arc::clone(&drop_next_finish);
    let jobs_queue: Arc<Mutex<VecDeque<Value>>> = Arc::new(Mutex::new(VecDeque::new()));
    let jobs_clone = Arc::clone(&jobs_queue);
    let expire_begin = Arc::new(Mutex::new(false));
    let expire_clone = Arc::clone(&expire_begin);

    let transport = MockTransport::new(
        &format!("device_{}", "d".repeat(40)),
        move |_origin, endpoint, data, _tok| match endpoint {
            "start" => Ok(json!({"workspace": data["workspace"]})),
            "status" => Ok(json!({"workspace": "ws-fixed"})),
            "stop" => Ok(json!({"stopped": true})),
            "poll" => {
                let next_job = jobs_clone
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Value::Null);
                Ok(json!({"job": next_job}))
            }
            "begin" => {
                if *expire_clone.lock().unwrap() {
                    return Err(DeviceError::new(409, "Stale operation"));
                }
                Ok(json!({"accepted": true}))
            }
            "finish" => {
                let mut drop_flag = drop_clone.lock().unwrap();
                if *drop_flag {
                    *drop_flag = false;
                    return Err(DeviceError::new(0, "network dropped"));
                }
                finished_clone.lock().unwrap().push(data.clone());
                Ok(json!({"accepted": true}))
            }
            other => panic!("unexpected endpoint {other}"),
        },
    );

    let mut host = Host::new(app.clone(), Box::new(transport)).unwrap();
    host.state.origin = Some(TEST_ORIGIN.into());
    let ws = host.start_session("project", true, true, true).unwrap();
    host.state.workspace = Some("ws-fixed".into());
    host.save_state().unwrap();
    let _ = ws;

    let base_sha = digest_str("fn main() {}\n");
    jobs_queue.lock().unwrap().push_back(json!({
        "operation_id": "op-crash",
        "name": "propose_edit",
        "arguments": {
            "path": "sample.rs",
            "base_sha256": base_sha,
            "text": "fn main() { println!(\"ok\"); }\n",
            "require_approval": true,
        },
        "status": "awaiting_approval",
        "lease": "lease-crash",
        "deadline": 9999999999.0,
    }));
    let v1 = host.poll().unwrap();
    assert_eq!(v1.pending.as_ref().unwrap().id, "op-crash");
    *drop_next_finish.lock().unwrap() = true;
    assert!(host.respond_pending("op-crash", true, None).is_err());
    assert_eq!(
        fs::read_to_string(project.join("sample.rs")).unwrap(),
        "fn main() { println!(\"ok\"); }\n"
    );
    assert!(finished_payloads.lock().unwrap().is_empty());

    jobs_queue.lock().unwrap().push_back(json!({
        "operation_id": "op-crash",
        "name": "propose_edit",
        "arguments": {
            "path": "sample.rs",
            "base_sha256": base_sha,
            "text": "fn main() { println!(\"ok\"); }\n",
            "require_approval": true,
        },
        "status": "running",
        "lease": "lease-crash",
        "deadline": 9999999999.0,
    }));
    let _ = host.poll().unwrap();
    assert_eq!(finished_payloads.lock().unwrap().len(), 1);
    assert_eq!(finished_payloads.lock().unwrap()[0]["status"], "succeeded");

    let cur_sha = digest_str("fn main() { println!(\"ok\"); }\n");
    *expire_begin.lock().unwrap() = true;
    jobs_queue.lock().unwrap().push_back(json!({
        "operation_id": "op-exp",
        "name": "propose_edit",
        "arguments": {
            "path": "sample.rs",
            "base_sha256": cur_sha,
            "text": "never\n",
            "require_approval": true,
        },
        "status": "awaiting_approval",
        "lease": "lease-exp",
        "deadline": 1.0,
    }));
    let _ = host.poll().unwrap();
    let exp_rep = host.respond_pending("op-exp", true, None).unwrap();
    assert!(exp_rep.expired);
    assert_eq!(exp_rep.event.status, "expired");
    assert!(host.live);
    *expire_begin.lock().unwrap() = false;

    host.queue_user_message("エラー処理も確認して".into());
    jobs_queue.lock().unwrap().extend([
        json!({
            "operation_id": "op-auto-read",
            "name": "read_file",
            "arguments": {
                "path": "sample.rs",
                "note": "sample.rs の中身を確認します",
                "require_approval": false,
            },
            "status": "awaiting_approval",
            "lease": "lease-r",
            "deadline": 9999999999.0,
        }),
        json!({
            "operation_id": "op-ask",
            "name": "ask_mac",
            "arguments": {
                "message": "コミットメッセージはどうしますか？",
                "note": "TUI で質問します",
            },
            "status": "awaiting_approval",
            "lease": "lease-ask",
            "deadline": 9999999999.0,
        }),
        json!({
            "operation_id": "op-quit",
            "name": "propose_command",
            "arguments": {
                "command": "rm -rf /tmp/nonexistent",
                "require_approval": true,
            },
            "status": "awaiting_approval",
            "lease": "lease-q",
            "deadline": 9999999999.0,
        }),
    ]);

    let mut input = Cursor::new("feat: rust rewrite でお願いします\nq\n".as_bytes().to_vec());
    let mut output = Vec::new();
    serve_line_mode(&mut host, &mut input, &mut output, false).unwrap();
    let rendered = String::from_utf8(output).unwrap();
    assert!(
        rendered.contains("○ sample.rs の中身を確認します"),
        "rendered={rendered}"
    );
    assert!(
        rendered.contains("● Explored 1 file (sample.rs)"),
        "rendered={rendered}"
    );
    assert!(
        rendered.contains("  ⎿  Delivered 1 queued note"),
        "rendered={rendered}"
    );
    assert!(
        rendered.contains("コミットメッセージはどうしますか？"),
        "rendered={rendered}"
    );
    assert!(
        rendered.contains("Denied on Mac. Ending session."),
        "rendered={rendered}"
    );

    let payloads = finished_payloads.lock().unwrap().clone();
    let auto_fin = payloads
        .iter()
        .find(|p| p["operation_id"] == "op-auto-read")
        .unwrap();
    assert_eq!(auto_fin["user_message"], "エラー処理も確認して");
    let auto_read_res: Value = serde_json::from_str(auto_fin["result"].as_str().unwrap()).unwrap();
    assert_eq!(auto_read_res["text"], "fn main() { println!(\"ok\"); }\n");

    let ask_fin = payloads
        .iter()
        .find(|p| p["operation_id"] == "op-ask")
        .unwrap();
    assert_eq!(ask_fin["status"], "succeeded");
    assert_eq!(ask_fin["result"], "feat: rust rewrite でお願いします");

    let quit_fin = payloads
        .iter()
        .find(|p| p["operation_id"] == "op-quit")
        .unwrap();
    assert_eq!(quit_fin["status"], "denied");
}

#[test]
fn workspace_choose_dotfiles_sensitive_patterns_and_custom_https_origins() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("gm-choose-origin");
    let app = tmp.path.join("app");
    let nvim = tmp.path.join(".config/nvim");
    let dotfiles = tmp.path.join(".dotfiles");
    let git_hooks = tmp.path.join("repo/.git/hooks");
    fs::create_dir_all(&nvim).unwrap();
    fs::create_dir_all(&dotfiles).unwrap();
    fs::create_dir_all(&git_hooks).unwrap();

    workspace::choose(&app, &nvim).unwrap();
    workspace::choose(&app, &dotfiles).unwrap();
    assert!(workspace::choose(&app, Path::new("/")).is_err());
    assert!(workspace::choose(&app, &app).is_err());
    assert!(workspace::choose(&app, &tmp.path.join("repo/.git")).is_err());
    assert!(workspace::choose(&app, &git_hooks).is_err());

    let ssh_out = {
        let _ssh_sock_guard = EnvVarGuard::new("SSH_AUTH_SOCK");
        std::env::set_var("SSH_AUTH_SOCK", "/tmp/zgy-ssh.sock");
        let (_, ssh_plan) = files::review_job(
            &app,
            "propose_command",
            &json!({"command": "printf \'%s\' \"$SSH_AUTH_SOCK\""}),
            None,
        )
        .unwrap();
        files::apply_review(&app, &ssh_plan).unwrap()
    };
    assert!(ssh_out.contains("/tmp/zgy-ssh.sock"), "ssh_out={ssh_out}");

    let fh = Path::new("/Users/t");
    let fa_str = format!("/Users/t/Library/Application Support/{APP_BIN}");
    let fa = Path::new(&fa_str);
    for b in [
        "/Users/t",
        "/Users",
        "/Users/t/Library",
        "/Users/t/.ssh",
        "/Users/t/.gnupg",
        "/Users/t/.aws",
    ] {
        assert!(!is_allowed_workspace_dir(Path::new(b), fh, fa), "{b}");
    }
    for a in [
        "/Users/t/.config/nvim",
        "/Users/t/.dotfiles",
        "/Users/t/code/app",
    ] {
        assert!(is_allowed_workspace_dir(Path::new(a), fh, fa), "{a}");
    }

    for sp in [
        ".env",
        ".env.local",
        "d/.ENV",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "id_rsa",
        "k/id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "certs/server.key",
        "ca.pem",
        "c.p12",
        "c.pfx",
        "a.keystore",
        "t.jks",
    ] {
        assert!(is_sensitive_path(sp), "{sp}");
    }
    for nsp in [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.defaults",
        "id_ed25519.pub",
        "scripts/init-secrets.sh",
        "service_account.tf",
        "credentials.rs",
    ] {
        assert!(!is_sensitive_path(nsp), "{nsp}");
    }

    assert!(is_valid_https_origin("https://zgy.example.com") && is_valid_https_origin(TEST_ORIGIN));
    assert_eq!(
        resolve_origin(
            Some("https://cli.example.com/"),
            Some("https://env.example.com"),
            Some("https://saved.example.com"),
        )
        .unwrap(),
        "https://cli.example.com"
    );
    assert_eq!(
        resolve_origin(
            None,
            Some(" https://env.example.com/ "),
            Some("https://saved.example.com"),
        )
        .unwrap(),
        "https://env.example.com"
    );
    assert_eq!(
        resolve_origin(None, Some("  "), Some("https://saved.example.com")).unwrap(),
        "https://saved.example.com"
    );
    assert!(resolve_origin(None, None, None)
        .unwrap_err()
        .contains(ENV_ORIGIN));
    assert!(resolve_origin(
        Some("http://insecure.example.com"),
        Some("https://env.example.com"),
        Some("https://saved.example.com"),
    )
    .is_err());
    assert!(resolve_origin(
        None,
        Some("http://insecure.example.com"),
        Some("https://saved.example.com"),
    )
    .is_err());
    let htx = HttpTransport::new().unwrap();
    for bad in [
        "http://zgy.example.com",
        "https://zgy.example.com/",
        "https://zgy.example.com/mcp",
        "https://zgy.example.com?a=1",
        "https://zgy.example.com#f",
        "https://u:p@zgy.example.com",
    ] {
        assert!(!is_valid_https_origin(bad));
        assert_eq!(
            htx.post(bad, "pair", &json!({}), None).unwrap_err().status,
            400
        );
    }
}

#[test]
fn auto_mode_unrestricted_paths_listing_and_agy_sensitive_escalation() {
    let tmp = TempDir::new("gm-agy-auto");
    let app = tmp.path.join("app");
    let proj = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&proj).unwrap();
    workspace::choose(&app, &proj).unwrap();

    let jobs: Arc<Mutex<VecDeque<Value>>> = Arc::new(Mutex::new(VecDeque::new()));
    let jobs_c = Arc::clone(&jobs);
    let finishes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let fin_c = Arc::clone(&finishes);

    let tx = MockTransport::new("", move |_origin, ep, data, _tok| match ep {
        "pair" => Ok(json!({"pair": "pair_custom123", "code": "123456"})),
        "exchange" => Ok(json!({"device": "dev_custom123"})),
        "start" => Ok(json!({"workspace": data["workspace"]})),
        "status" => Ok(json!({"workspace": null})),
        "stop" => Ok(json!({"stopped": true})),
        "poll" => Ok(json!({"job": jobs_c.lock().unwrap().pop_front().unwrap_or(Value::Null)})),
        "begin" => Ok(json!({"accepted": true})),
        "finish" => {
            fin_c.lock().unwrap().push(data.clone());
            Ok(json!({"accepted": true}))
        }
        other => panic!("unexpected {other}"),
    });

    let mut host = Host::new(app, Box::new(tx)).unwrap();
    assert!(host.start_pair("http://zgy.example.com", "Mac").is_err());
    assert!(host
        .start_pair("https://zgy.example.com/sub", "Mac")
        .is_err());
    let (purl, _) = host.start_pair("https://zgy.example.com", "Mac").unwrap();
    assert_eq!(purl, "https://zgy.example.com/pair/pair_custom123");
    host.finish_pair().unwrap();
    host.start_session("project", true, true, true).unwrap();

    for (idx, rel) in [
        ".github/workflows/ci.yml",
        "pkg/__init__.py",
        "app/(group)/[id]/+page.svelte",
        "Cargo.lock",
        "scripts/init-secrets.sh",
        ".env.example",
        "scripts/build/run.sh",
    ]
    .iter()
    .enumerate()
    {
        let body = format!("content-{idx}\n");
        jobs.lock().unwrap().push_back(json!({
            "operation_id": format!("op-w-{idx}"),
            "name": "propose_edit",
            "arguments": {"path": rel, "base_sha256": "new", "text": body, "require_approval": false},
            "status": "awaiting_approval",
            "lease": "l",
            "deadline": 9999999999.0,
        }));
        assert!(host.poll().unwrap().pending.is_none());
        assert_eq!(
            finishes.lock().unwrap().last().unwrap()["status"],
            "succeeded"
        );

        jobs.lock().unwrap().push_back(json!({
            "operation_id": format!("op-r-{idx}"),
            "name": "read_file",
            "arguments": {"path": rel, "require_approval": false},
            "status": "awaiting_approval",
            "lease": "l",
            "deadline": 9999999999.0,
        }));
        assert!(host.poll().unwrap().pending.is_none());
        let rj: Value = serde_json::from_str(
            finishes.lock().unwrap().last().unwrap()["result"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rj["text"], body);
    }

    for skipped in [
        ".git/config",
        "node_modules/pkg/index.js",
        "target/debug/out.txt",
        ".venv/pyvenv.cfg",
        ".DS_Store",
    ] {
        let p = proj.join(skipped);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(&p, "skip\n").unwrap();
    }
    fs::create_dir_all(proj.join("certs")).unwrap();
    fs::write(proj.join(".env"), "SECRET=1\n").unwrap();
    fs::write(proj.join(".env.local"), "LOCAL=2\n").unwrap();
    fs::write(proj.join("certs/server.key"), "KEY=old\n").unwrap();

    jobs.lock().unwrap().push_back(json!({
        "operation_id": "op-list",
        "name": "list_files",
        "arguments": {"require_approval": false},
        "status": "awaiting_approval",
        "lease": "l",
        "deadline": 9999999999.0,
    }));
    assert!(host.poll().unwrap().pending.is_none());
    let lj: Value = serde_json::from_str(
        finishes.lock().unwrap().last().unwrap()["result"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let listed = lj["files"].as_array().unwrap();
    for expected in [
        ".github/workflows/ci.yml",
        "pkg/__init__.py",
        "app/(group)/[id]/+page.svelte",
        "Cargo.lock",
        "scripts/init-secrets.sh",
        ".env.example",
    ] {
        assert!(
            listed.contains(&json!(expected)),
            "missing {expected} in {listed:?}"
        );
    }
    for hidden in [
        ".git/config",
        "scripts/build/run.sh",
        "node_modules/pkg/index.js",
        "target/debug/out.txt",
        ".venv/pyvenv.cfg",
        ".DS_Store",
        ".env",
        ".env.local",
        "certs/server.key",
    ] {
        assert!(
            !listed.contains(&json!(hidden)),
            "unexpected {hidden} in {listed:?}"
        );
    }

    jobs.lock().unwrap().extend([
        json!({"operation_id": "op-s-read", "name": "read_file", "arguments": {"path": ".env", "require_approval": false}, "status": "awaiting_approval", "lease": "l1", "deadline": 9999999999.0}),
        json!({"operation_id": "op-s-batch", "name": "read_files", "arguments": {"paths": [".env.example", ".env.local"], "require_approval": false}, "status": "awaiting_approval", "lease": "l2", "deadline": 9999999999.0}),
        json!({"operation_id": "op-s-key", "name": "propose_edit", "arguments": {"path": "certs/server.key", "base_sha256": digest_str("KEY=old\n"), "text": "KEY=new\n", "require_approval": false}, "status": "awaiting_approval", "lease": "l3", "deadline": 9999999999.0}),
        json!({"operation_id": "op-s-npm", "name": "propose_edit", "arguments": {"path": ".npmrc", "base_sha256": "new", "text": "_authToken=npm-secret-token\n", "require_approval": false}, "status": "awaiting_approval", "lease": "l4", "deadline": 9999999999.0}),
    ]);

    for op_id in ["op-s-read", "op-s-batch", "op-s-key", "op-s-npm"] {
        let v = host.poll().unwrap();
        assert_eq!(v.pending.as_ref().unwrap().id, op_id);
        let rep = host.respond_pending(op_id, true, None).unwrap();
        assert_eq!(rep.event.status, "succeeded");
    }
    assert_eq!(
        fs::read_to_string(proj.join("certs/server.key")).unwrap(),
        "KEY=new\n"
    );
    assert_eq!(
        fs::read_to_string(proj.join(".npmrc")).unwrap(),
        "_authToken=npm-secret-token\n"
    );
}

#[test]
fn runner_background_pipe_drain_tty_detachment_and_noninteractive_env() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new("gm-runner-detach");
    let app = tmp.path.join("app");
    let work = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&work).unwrap();
    workspace::choose(&app, &work).unwrap();

    let bg_cmd = "sleep 60 & printf '%s\\n' \"$!\" > bg.pid; printf 'done\\n'";
    let (_, bg_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": bg_cmd, "timeout_seconds": 10}),
        None,
    )
    .unwrap();
    let t_bg = Instant::now();
    let bg_outcome = files::apply_review_outcome(&app, &bg_plan).unwrap();
    let bg_elapsed = t_bg.elapsed();
    assert!(
        bg_elapsed < Duration::from_secs(2),
        "bg command took {bg_elapsed:?}"
    );
    assert_eq!(
        bg_outcome,
        ApplyOutcome::Execution {
            exit_code: 0,
            output: "Exit code 0\ndone\n".into(),
        }
    );
    let bg_pid_raw = fs::read_to_string(work.join("bg.pid")).unwrap();
    let bg_pid: libc::pid_t = bg_pid_raw.trim().parse().unwrap();
    let mut bg_gone = false;
    for _ in 0..25 {
        if unsafe { libc::kill(bg_pid, 0) } != 0 {
            bg_gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(bg_gone, "background grandchild {bg_pid} still alive");

    let (_, tty_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": "sh -c 'cat < /dev/tty'", "timeout_seconds": 5}),
        None,
    )
    .unwrap();
    let t_tty = Instant::now();
    let tty_outcome = files::apply_review_outcome(&app, &tty_plan).unwrap();
    let tty_elapsed = t_tty.elapsed();
    assert!(
        tty_elapsed < Duration::from_secs(2),
        "tty command froze for {tty_elapsed:?}"
    );
    match tty_outcome {
        ApplyOutcome::Execution { exit_code, output } => {
            assert_ne!(exit_code, 0, "expected non-zero exit code, out={output}");
            assert!(output.starts_with(&format!("Exit code {exit_code}\n")));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    let _ssh_guard = EnvVarGuard::new("GIT_SSH_COMMAND");
    let _gpg_guard = EnvVarGuard::new("GNUPGHOME");
    std::env::remove_var("GIT_SSH_COMMAND");
    std::env::set_var("GNUPGHOME", "/tmp/zgy-test-gnupg");

    let (def_summary, def_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({
            "command": "printf 'GE=%s\\nGSE=%s\\nED=%s\\nVIS=%s\\nGP=%s\\nPG=%s\\nGCM=%s\\nASK=%s\\nASKR=%s\\nSSH=%s\\nGPG=%s\\n' \"$GIT_EDITOR\" \"$GIT_SEQUENCE_EDITOR\" \"$EDITOR\" \"$VISUAL\" \"$GIT_PAGER\" \"$PAGER\" \"$GCM_INTERACTIVE\" \"$SSH_ASKPASS\" \"$SSH_ASKPASS_REQUIRE\" \"$GIT_SSH_COMMAND\" \"$GNUPGHOME\""
        }),
        None,
    )
    .unwrap();
    assert!(def_summary.contains(&format!("Timeout {COMMAND_TIMEOUT_DEFAULT}s")));
    assert!(def_summary.contains(" -c "));
    assert!(!def_summary.contains(" -lc "));
    let def_out = files::apply_review(&app, &def_plan).unwrap();
    for expected_line in [
        "GE=false",
        "GSE=false",
        "ED=false",
        "VIS=false",
        "GP=cat",
        "PG=cat",
        "GCM=never",
        "ASK=/usr/bin/false",
        "ASKR=never",
        "SSH=ssh -oBatchMode=yes",
        "GPG=/tmp/zgy-test-gnupg",
    ] {
        assert!(
            def_out.lines().any(|l| l == expected_line),
            "missing {expected_line} in {def_out}"
        );
    }

    std::env::set_var("GIT_SSH_COMMAND", "   ");
    let (_, blank_ssh_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": "printf '%s\\n' \"$GIT_SSH_COMMAND\"", "timeout_seconds": 5}),
        None,
    )
    .unwrap();
    let blank_ssh_out = files::apply_review(&app, &blank_ssh_plan).unwrap();
    assert_eq!(blank_ssh_out, "Exit code 0\nssh -oBatchMode=yes\n");

    std::env::set_var(
        "GIT_SSH_COMMAND",
        "ssh -i /tmp/custom_zgy_id -oIdentitiesOnly=yes",
    );
    let (_, custom_ssh_plan) = files::review_job(
        &app,
        "propose_command",
        &json!({"command": "printf '%s\\n' \"$GIT_SSH_COMMAND\"", "timeout_seconds": 5}),
        None,
    )
    .unwrap();
    let custom_ssh_out = files::apply_review(&app, &custom_ssh_plan).unwrap();
    assert_eq!(
        custom_ssh_out,
        "Exit code 0\nssh -i /tmp/custom_zgy_id -oIdentitiesOnly=yes\n"
    );
}

#[test]
fn host_poll_sends_wait_false_while_pending_and_handles_job_replacement() {
    let tmp = TempDir::new("gm-pending-poll");
    let app = tmp.path.join("app");
    let proj = tmp.path.join("project");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("main.rs"), "fn main() {}\n").unwrap();
    workspace::choose(&app, &proj).unwrap();

    let poll_waits: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let waits_c = Arc::clone(&poll_waits);
    let begin_leases: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let leases_c = Arc::clone(&begin_leases);
    let jobs: Arc<Mutex<VecDeque<Value>>> = Arc::new(Mutex::new(VecDeque::new()));
    let jobs_c = Arc::clone(&jobs);

    let tx = MockTransport::new(
        &format!("device_{}", "e".repeat(40)),
        move |_origin, ep, data, _tok| match ep {
            "start" => Ok(json!({"workspace": data["workspace"]})),
            "status" => Ok(json!({"workspace": null})),
            "stop" => Ok(json!({"stopped": true})),
            "poll" => {
                let w = data["wait"].as_bool().expect("poll wait bool");
                waits_c.lock().unwrap().push(w);
                let next = jobs_c.lock().unwrap().pop_front().unwrap_or(Value::Null);
                Ok(json!({"job": next}))
            }
            "begin" => {
                let l = data["lease"].as_str().expect("begin lease").to_owned();
                leases_c.lock().unwrap().push(l);
                Ok(json!({"accepted": true}))
            }
            "finish" => Ok(json!({"accepted": true})),
            other => panic!("unexpected {other}"),
        },
    );

    let mut host = Host::new(app, Box::new(tx)).unwrap();
    host.state.origin = Some(TEST_ORIGIN.into());
    host.start_session("project", false, false, true).unwrap();
    assert!(!host.has_pending());

    let job1 = json!({
        "operation_id": "op-pend-1",
        "name": "propose_command",
        "arguments": {"command": "echo one", "require_approval": true},
        "status": "awaiting_approval",
        "lease": "lease-1",
        "deadline": 9999999999.0,
    });
    jobs.lock().unwrap().push_back(job1);
    let v1 = host.poll().unwrap();
    assert_eq!(v1.pending.as_ref().unwrap().id, "op-pend-1");
    assert!(host.has_pending());
    assert_eq!(*poll_waits.lock().unwrap(), vec![true]);

    let job1_refreshed = json!({
        "operation_id": "op-pend-1",
        "name": "propose_command",
        "arguments": {"command": "echo one", "require_approval": true},
        "status": "awaiting_approval",
        "lease": "lease-1-refreshed",
        "deadline": 9999999999.0,
    });
    jobs.lock().unwrap().push_back(job1_refreshed);
    let v2 = host.poll().unwrap();
    assert_eq!(v2.pending.as_ref().unwrap().id, "op-pend-1");
    assert!(host.has_pending());
    assert_eq!(*poll_waits.lock().unwrap(), vec![true, false]);

    let rep1 = host.respond_pending("op-pend-1", true, None).unwrap();
    assert_eq!(rep1.event.status, "succeeded");
    assert!(!host.has_pending());
    assert_eq!(
        *begin_leases.lock().unwrap(),
        vec!["lease-1-refreshed".to_owned()]
    );

    let job2 = json!({
        "operation_id": "op-pend-2",
        "name": "propose_command",
        "arguments": {"command": "echo two", "require_approval": true},
        "status": "awaiting_approval",
        "lease": "lease-2",
        "deadline": 9999999999.0,
    });
    jobs.lock().unwrap().push_back(job2);
    let v3 = host.poll().unwrap();
    assert_eq!(v3.pending.as_ref().unwrap().id, "op-pend-2");
    assert!(host.has_pending());
    assert_eq!(*poll_waits.lock().unwrap(), vec![true, false, true]);

    let job3 = json!({
        "operation_id": "op-pend-3",
        "name": "propose_command",
        "arguments": {"command": "echo three", "require_approval": true},
        "status": "awaiting_approval",
        "lease": "lease-3",
        "deadline": 9999999999.0,
    });
    jobs.lock().unwrap().push_back(job3);
    let v4 = host.poll().unwrap();
    assert_eq!(v4.pending.as_ref().unwrap().id, "op-pend-3");
    assert!(host.has_pending());
    assert_eq!(*poll_waits.lock().unwrap(), vec![true, false, true, false]);

    host.respond_pending("op-pend-3", false, None).unwrap();
    assert!(!host.has_pending());

    let v5 = host.poll().unwrap();
    assert!(v5.pending.is_none());
    assert!(!host.has_pending());
    assert_eq!(
        *poll_waits.lock().unwrap(),
        vec![true, false, true, false, true]
    );
}

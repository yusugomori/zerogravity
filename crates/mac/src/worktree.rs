use crate::workspace::{self, FsError};
use serde_json::json;
use std::ffi::CString;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use zgy_protocol::{canonical_json, digest_str, is_valid_worker, normalize_worker};

pub struct TargetRoot {
    pub fd: OwnedFd,
    pub path: String,
    pub main_path: String,
    pub target_token: String,
    pub main_token: String,
    pub worker: Option<String>,
    pub worktrees_dir: PathBuf,
}

fn git_binary() -> &'static str {
    if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else if Path::new("/opt/homebrew/bin/git").is_file() {
        "/opt/homebrew/bin/git"
    } else {
        "git"
    }
}

fn kill_process_group(pgid: libc::pid_t) {
    if pgid > 1 {
        unsafe {
            let _ = libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

fn run_git_worktree(repo_path: &str, args: &[&str]) -> Result<bool, FsError> {
    let mut cmd = Command::new(git_binary());
    cmd.args(["-c", "core.fsmonitor=false", "-C", repo_path])
        .args(args)
        .env_clear()
        .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TERM", "dumb")
        .env("NO_COLOR", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_EDITOR", "false")
        .env("GIT_SEQUENCE_EDITOR", "false")
        .env("EDITOR", "false")
        .env("VISUAL", "false")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .env("GCM_INTERACTIVE", "never")
        .env("SSH_ASKPASS", "/usr/bin/false")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(FsError::Os)?;
    let pgid = child.id() as libc::pid_t;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                kill_process_group(pgid);
                break Ok(status.success());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_group(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break Ok(false);
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                kill_process_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                break Err(FsError::Os(e));
            }
        }
    }
}

fn reset_stale_worktree(main_path: &str, wt_path: &Path) {
    let wt_str = wt_path.to_string_lossy().into_owned();
    let _ = run_git_worktree(main_path, &["worktree", "unlock", &wt_str]);
    let _ = run_git_worktree(main_path, &["worktree", "remove", "--force", &wt_str]);
    if wt_path.exists() {
        let _ = fs::remove_dir_all(wt_path);
    }
    let _ = run_git_worktree(main_path, &["worktree", "prune", "--expire", "now"]);
}

fn ensure_private_dir(path: &Path, mode: libc::mode_t) -> Result<(), FsError> {
    fs::create_dir_all(path)?;
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| FsError::Validation("Invalid path name.".into()))?;
    if unsafe { libc::chmod(c_path.as_ptr(), mode) } != 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub fn resolve_target_root(
    app: &Path,
    expected_main_token: Option<&str>,
    raw_worker: Option<&str>,
) -> Result<TargetRoot, FsError> {
    let (main_fd, main_path, main_token) = workspace::root(app)?;
    if let Some(exp) = expected_main_token {
        if exp != main_token {
            return Err(FsError::Validation(
                "Workspace directory changed. Start a new session.".into(),
            ));
        }
    }

    if let Some(w) = raw_worker {
        if !w.is_empty() && !is_valid_worker(w) {
            return Err(FsError::Validation("Invalid worker identifier.".into()));
        }
    }

    let app_canon = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let wt_parent = app_canon.join("worktrees");
    let worktrees_dir = wt_parent.join(&main_token[..16]);

    let Some(worker) = normalize_worker(raw_worker) else {
        return Ok(TargetRoot {
            fd: main_fd,
            path: main_path.clone(),
            main_path,
            target_token: main_token.clone(),
            main_token,
            worker: None,
            worktrees_dir,
        });
    };

    if !Path::new(&main_path).join(".git").exists() {
        return Err(FsError::Validation(
            "Worker isolation requires a Git repository.".into(),
        ));
    }

    ensure_private_dir(&wt_parent, 0o700)?;
    ensure_private_dir(&worktrees_dir, 0o700)?;

    let wt_path = worktrees_dir.join(worker);
    if !wt_path.join(".git").exists() {
        reset_stale_worktree(&main_path, &wt_path);
        let wt_str = wt_path.to_string_lossy().into_owned();
        let added = match run_git_worktree(
            &main_path,
            &["worktree", "add", "--detach", &wt_str, "HEAD"],
        ) {
            Ok(ok) => ok,
            Err(err) => {
                reset_stale_worktree(&main_path, &wt_path);
                return Err(err);
            }
        };
        if !added {
            reset_stale_worktree(&main_path, &wt_path);
            return Err(FsError::Validation(
                "Failed to create worker git worktree (a committed HEAD is required).".into(),
            ));
        }
        ensure_private_dir(&wt_path, 0o700)?;
    }

    let (wt_fd, wt_st) = workspace::open_absolute(&wt_path)?;
    let wt_rec = workspace::identify(&wt_path, &wt_st);
    let target_token = digest_str(&canonical_json(&json!({
        "inode": wt_rec.inode,
        "path": wt_rec.path,
        "volume": wt_rec.volume,
    })));

    Ok(TargetRoot {
        fd: wt_fd,
        path: wt_rec.path,
        main_path,
        target_token,
        main_token,
        worker: Some(worker.to_owned()),
        worktrees_dir,
    })
}

pub fn cleanup_worktrees(app: &Path, main_path: Option<&str>) {
    let app_canon = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let wt_parent = app_canon.join("worktrees");
    if !wt_parent.is_dir() {
        return;
    }
    let has_git = main_path.is_some_and(|mp| Path::new(mp).join(".git").exists());

    if let Ok(ws_entries) = fs::read_dir(&wt_parent) {
        for ws_ent in ws_entries.flatten() {
            let ws_dir = ws_ent.path();
            let Ok(meta) = fs::symlink_metadata(&ws_dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if let Ok(worker_entries) = fs::read_dir(&ws_dir) {
                for w_ent in worker_entries.flatten() {
                    let w_dir = w_ent.path();
                    let Ok(w_meta) = fs::symlink_metadata(&w_dir) else {
                        continue;
                    };
                    if w_meta.file_type().is_symlink() {
                        continue;
                    }
                    if has_git {
                        if let Some(mp) = main_path {
                            let w_str = w_dir.to_string_lossy().into_owned();
                            let _ = run_git_worktree(mp, &["worktree", "unlock", &w_str]);
                            let _ =
                                run_git_worktree(mp, &["worktree", "remove", "--force", &w_str]);
                        }
                    }
                    if w_dir.exists() {
                        let _ = fs::remove_dir_all(&w_dir);
                    }
                }
            }
            let _ = fs::remove_dir_all(&ws_dir);
        }
    }

    if has_git {
        if let Some(mp) = main_path {
            let _ = run_git_worktree(mp, &["worktree", "prune", "--expire", "now"]);
        }
    }
}

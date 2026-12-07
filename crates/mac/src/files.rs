use crate::runners::{self, CommandPlan};
use crate::workspace::{
    self, cstring_part, fstat_fd, open_parent, openat_dir, rel_path_ok, safe_dir, FsError,
};
use crate::worktree;
use serde_json::json;
use similar::{ChangeTag, TextDiff};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use zgy_protocol::{
    digest_str, random_token, ENV_WORKER, ENV_WORKTREES, FILE_LIST_LIMIT, MAX_READABLE_FILE_BYTES,
    MAX_VISITED_ENTRIES, READ_FILES_LIMIT, READ_FILES_TOTAL_BYTES, SERIALIZED_RESULT_LIMIT,
    TEXT_LIMIT,
};

pub const PREVIEW_WORKSPACE_PREFIX: &str = "Workspace  ";
pub const ASK_MAC_DONE_REPLY: &str = "(done)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Text(String),
    Execution { exit_code: i32, output: String },
}

impl ApplyOutcome {
    pub fn into_output(self) -> String {
        match self {
            Self::Text(s) => s,
            Self::Execution { output, .. } => output,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ReviewAction {
    ListFiles {
        offset: usize,
        evidence: String,
    },
    ReadText {
        name: String,
        sha256: String,
        payload: String,
    },
    ReadMany {
        items: Vec<(String, String)>,
        payload: String,
    },
    CreateText {
        name: String,
        text: String,
    },
    EditText {
        name: String,
        text: String,
        evidence: String,
    },
    RunCommand {
        plan: CommandPlan,
    },
    AskMac {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct ReviewPlan {
    pub action: ReviewAction,
    pub root_token: String,
    pub sensitive: bool,
}

pub fn name_ok(name: &str) -> bool {
    rel_path_ok(name)
}

pub fn is_sensitive_path(rel: &str) -> bool {
    let raw_leaf = rel.rsplit('/').next().unwrap_or(rel);
    let leaf = raw_leaf.to_ascii_lowercase();
    if leaf == ".env" {
        return true;
    }
    if leaf.starts_with(".env.")
        && !leaf.ends_with(".example")
        && !leaf.ends_with(".sample")
        && !leaf.ends_with(".template")
        && !leaf.ends_with(".defaults")
    {
        return true;
    }
    if matches!(
        leaf.as_str(),
        ".npmrc"
            | ".pypirc"
            | ".netrc"
            | ".git-credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
    ) {
        return true;
    }
    if let Some((_, ext)) = leaf.rsplit_once('.') {
        if matches!(ext, "pem" | "key" | "p12" | "pfx" | "keystore" | "jks") {
            return true;
        }
    }
    false
}

pub fn eligible_with_limit(st: &libc::stat, max_bytes: usize) -> bool {
    let is_reg = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
    let uid = unsafe { libc::geteuid() };
    is_reg && st.st_uid == uid && st.st_size >= 0 && (st.st_size as usize) <= max_bytes
}

pub fn eligible(st: &libc::stat) -> bool {
    eligible_with_limit(st, TEXT_LIMIT)
}

pub fn read_leaf_with_limit(
    dir_fd: RawFd,
    name: &str,
    max_bytes: usize,
    limit_label: &str,
) -> Result<String, FsError> {
    let c_name = cstring_part(OsStr::new(name))?;
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let st = fstat_fd(owned.as_raw_fd())?;
    if !eligible_with_limit(&st, max_bytes) {
        return Err(FsError::Validation(format!(
            "Select a regular file owned by you (up to {limit_label}, no symlinks)."
        )));
    }
    let mut file = File::from(owned);
    let mut raw = Vec::with_capacity((st.st_size as usize).saturating_add(1));
    std::io::Read::by_ref(&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes || raw.contains(&0) {
        return Err(FsError::Validation(format!(
            "UTF-8 text up to {limit_label} is required."
        )));
    }
    String::from_utf8(raw)
        .map_err(|_| FsError::Validation(format!("UTF-8 text up to {limit_label} is required.")))
}

pub fn read_leaf(dir_fd: RawFd, name: &str) -> Result<String, FsError> {
    read_leaf_with_limit(dir_fd, name, TEXT_LIMIT, "768 KiB")
}

pub fn read_file_with_limit(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    max_bytes: usize,
    limit_label: &str,
) -> Result<String, FsError> {
    let (parent, leaf) = open_parent(root_fd, rel)?;
    read_leaf_with_limit(parent.as_raw_fd(), &leaf, max_bytes, limit_label)
}

pub fn read_file(root_fd: BorrowedFd<'_>, rel: &str) -> Result<String, FsError> {
    read_file_with_limit(root_fd, rel, TEXT_LIMIT, "768 KiB")
}

fn check_create_target(root_fd: BorrowedFd<'_>, rel: &str) -> Result<(), FsError> {
    if !rel_path_ok(rel) {
        return Err(FsError::Validation("Invalid file path.".into()));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let dup_raw = unsafe { libc::dup(root_fd.as_raw_fd()) };
    if dup_raw < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let mut fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    for part in &parts[..parts.len() - 1] {
        match openat_dir(fd.as_raw_fd(), OsStr::new(part)) {
            Ok(child) => {
                safe_dir(child.as_fd())?;
                fd = child;
            }
            Err(FsError::Os(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    let c_leaf = cstring_part(OsStr::new(parts[parts.len() - 1]))?;
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    let rc = unsafe {
        libc::fstatat(
            fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Err(FsError::Validation(
            "Path already exists. Propose an edit instead of creating a new file.".into(),
        ));
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(FsError::Os(err))
    }
}

fn ensure_parent(root_fd: BorrowedFd<'_>, rel: &str) -> Result<(OwnedFd, String), FsError> {
    if !rel_path_ok(rel) {
        return Err(FsError::Validation("Invalid file path.".into()));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let dup_raw = unsafe { libc::dup(root_fd.as_raw_fd()) };
    if dup_raw < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let mut fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    for part in &parts[..parts.len() - 1] {
        let c_part = cstring_part(OsStr::new(part))?;
        let mk_rc = unsafe { libc::mkdirat(fd.as_raw_fd(), c_part.as_ptr(), 0o755) };
        let created = if mk_rc == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(FsError::Os(err));
            }
            false
        };
        let child = openat_dir(fd.as_raw_fd(), OsStr::new(part))?;
        if created {
            let ch_rc = unsafe { libc::fchmod(child.as_raw_fd(), 0o755) };
            if ch_rc != 0 {
                return Err(FsError::Os(std::io::Error::last_os_error()));
            }
        }
        safe_dir(child.as_fd())?;
        fd = child;
    }
    Ok((fd, (*parts.last().unwrap_or(&"")).to_owned()))
}

fn create_file_in(dir_fd: RawFd, leaf: &str, text: &str) -> Result<(), FsError> {
    let data = text.as_bytes();
    if data.len() > TEXT_LIMIT || data.contains(&0) {
        return Err(FsError::Validation(
            "UTF-8 text up to 768 KiB is required.".into(),
        ));
    }
    let tmp_name = format!(".pending-{}", &digest_str(&random_token(16))[..32]);
    let c_tmp = cstring_part(OsStr::new(&tmp_name))?;
    let c_leaf = cstring_part(OsStr::new(leaf))?;
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::openat(dir_fd, c_tmp.as_ptr(), flags, 0o600 as libc::c_uint) };
    if raw_fd < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let write_res = (|| -> Result<(), FsError> {
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        if unsafe { libc::fchmod(owned.as_raw_fd(), 0o644) } != 0 {
            return Err(FsError::Os(std::io::Error::last_os_error()));
        }
        let mut f = File::from(owned);
        f.write_all(data)?;
        f.sync_all()?;
        if unsafe { libc::linkat(dir_fd, c_tmp.as_ptr(), dir_fd, c_leaf.as_ptr(), 0) } != 0 {
            return Err(FsError::Os(std::io::Error::last_os_error()));
        }
        Ok(())
    })();
    unsafe {
        let _ = libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
    }
    write_res
}

pub fn diff_lines(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = value.split('\n').collect();
    if parts.last() == Some(&"") {
        parts[..parts.len() - 1]
            .iter()
            .map(|p| p.replace('\r', "\\r"))
            .collect()
    } else {
        let mut out: Vec<String> = parts.iter().map(|p| p.replace('\r', "\\r")).collect();
        out.push("\\ No newline at end of file".into());
        out
    }
}

pub fn unified_diff_and_counts(
    old: &str,
    new_text: &str,
    before_label: &str,
    after_label: &str,
) -> (String, usize, usize) {
    let old_lines = diff_lines(old);
    let new_lines = diff_lines(new_text);
    let old_joined = if old_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", old_lines.join("\n"))
    };
    let new_joined = if new_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", new_lines.join("\n"))
    };

    let diff = TextDiff::from_lines(&old_joined, &new_joined);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in diff.iter_all_changes() {
        let val = change.value().trim_end_matches('\n');
        if val == "\\ No newline at end of file" {
            continue;
        }
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    let rendered = diff
        .unified_diff()
        .context_radius(3)
        .header(before_label, after_label)
        .to_string();
    (rendered.trim_end_matches('\n').to_owned(), added, removed)
}

pub fn listing(root_fd: BorrowedFd<'_>, offset: usize) -> Result<String, FsError> {
    if offset > MAX_VISITED_ENTRIES {
        return Err(FsError::Validation("Invalid page offset".into()));
    }
    let names = workspace::walk_eligible_files(root_fd, name_ok, |st| {
        eligible_with_limit(st, MAX_READABLE_FILE_BYTES)
    })?;
    let end = (offset + FILE_LIST_LIMIT).min(names.len());
    let page = if offset < names.len() {
        &names[offset..end]
    } else {
        &[]
    };
    let next_offset = if offset + page.len() < names.len() {
        Some(offset + page.len())
    } else {
        None
    };
    let payload = serde_json::to_string(&json!({
        "files": page,
        "next_offset": next_offset,
    }))
    .map_err(|e| FsError::Validation(e.to_string()))?;
    if payload.len() > SERIALIZED_RESULT_LIMIT {
        return Err(FsError::Validation(
            "Serialized response exceeds 900 KB; request a smaller page.".into(),
        ));
    }
    Ok(payload)
}

fn encode_plan_token(main_token: &str, target_token: &str, worker: Option<&str>) -> String {
    match worker {
        Some(w) => format!("worker:{w}:{main_token}:{target_token}"),
        None => main_token.to_owned(),
    }
}

fn resolve_plan_target(app: &Path, plan_token: &str) -> Result<worktree::TargetRoot, FsError> {
    if let Some(rest) = plan_token.strip_prefix("worker:") {
        let mut it = rest.splitn(3, ':');
        let w = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
            FsError::Validation("Workspace directory changed before execution.".into())
        })?;
        let exp_main = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
            FsError::Validation("Workspace directory changed before execution.".into())
        })?;
        let exp_target = it.next().filter(|s| !s.is_empty()).ok_or_else(|| {
            FsError::Validation("Workspace directory changed before execution.".into())
        })?;
        let target = worktree::resolve_target_root(app, Some(exp_main), Some(w))?;
        if target.target_token != exp_target {
            return Err(FsError::Validation(
                "Workspace directory changed before execution.".into(),
            ));
        }
        Ok(target)
    } else {
        let target = worktree::resolve_target_root(app, Some(plan_token), None)?;
        if target.target_token != plan_token {
            return Err(FsError::Validation(
                "Workspace directory changed before execution.".into(),
            ));
        }
        Ok(target)
    }
}

pub fn review_job(
    app: &Path,
    job_name: &str,
    args: &serde_json::Value,
    expected_token: Option<&str>,
) -> Result<(String, ReviewPlan), FsError> {
    let raw_worker = if job_name == "ask_mac" {
        None
    } else {
        args.get("worker").and_then(|v| v.as_str())
    };
    let target = worktree::resolve_target_root(app, expected_token, raw_worker)?;
    let root_fd = &target.fd;
    let path_str = &target.path;

    let (summary_body, action, sensitive) = match job_name {
        "list_files" => {
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let ev = listing(root_fd.as_fd(), offset)?;
            (
                format!("File list shared with Gemini\n{ev}"),
                ReviewAction::ListFiles {
                    offset,
                    evidence: ev,
                },
                false,
            )
        }
        "read_file" => {
            let name = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FsError::Validation("Invalid file path.".into()))?;
            if !name_ok(name) {
                return Err(FsError::Validation("Invalid file path.".into()));
            }
            let full =
                read_file_with_limit(root_fd.as_fd(), name, MAX_READABLE_FILE_BYTES, "16 MiB")?;
            let sha256 = digest_str(&full);
            let lines: Vec<&str> = full.split_inclusive('\n').collect();
            let total = lines.len();
            let start = match args.get("start_line") {
                None => 1usize,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .filter(|&n| n >= 1 && n <= (MAX_READABLE_FILE_BYTES + 1) as u64)
                        .ok_or_else(|| FsError::Validation("Invalid start_line.".into()))?;
                    n as usize
                }
            };
            let count = match args.get("line_count") {
                None => total,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .filter(|&n| n >= 1 && n <= TEXT_LIMIT as u64)
                        .ok_or_else(|| FsError::Validation("Invalid line_count.".into()))?;
                    n as usize
                }
            };
            let s_idx = start.saturating_sub(1).min(total);
            let e_idx = s_idx.saturating_add(count).min(total);
            let slice_txt: String = lines[s_idx..e_idx].concat();
            if slice_txt.len() > TEXT_LIMIT {
                return Err(FsError::Validation(
                    "Requested file slice exceeds 768 KiB; specify start_line and line_count to read in chunks.".into(),
                ));
            }
            let payload = serde_json::to_string(&json!({
                "sha256": sha256,
                "start_line": start,
                "total_lines": total,
                "text": slice_txt,
            }))
            .map_err(|e| FsError::Validation(e.to_string()))?;
            if payload.len() > SERIALIZED_RESULT_LIMIT {
                return Err(FsError::Validation(
                    "Serialized response exceeds 900 KB; specify a smaller line_count.".into(),
                ));
            }
            let header = if (s_idx > 0 || e_idx < total) && total > 0 {
                let shown_start = s_idx.saturating_add(1).min(total);
                let shown_end = e_idx.max(shown_start).min(total);
                format!(
                    "File shared with Gemini  {name} (lines {shown_start}-{shown_end} of {total})"
                )
            } else {
                format!("File shared with Gemini  {name}")
            };
            (
                format!("{header}\n\n{slice_txt}"),
                ReviewAction::ReadText {
                    name: name.to_owned(),
                    sha256,
                    payload,
                },
                is_sensitive_path(name),
            )
        }
        "read_files" => {
            let limit_msg = format!("Provide 1 to {READ_FILES_LIMIT} valid file paths.");
            let arr = args
                .get("paths")
                .and_then(|v| v.as_array())
                .ok_or_else(|| FsError::Validation(limit_msg.clone()))?;
            if !(1..=READ_FILES_LIMIT).contains(&arr.len()) {
                return Err(FsError::Validation(limit_msg));
            }
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            let mut total_bytes = 0usize;
            for entry in arr {
                let name = entry.as_str().unwrap_or_default();
                if !name_ok(name) {
                    return Err(FsError::Validation("Invalid file path.".into()));
                }
                if !seen.insert(name.to_owned()) {
                    continue;
                }
                let content = read_file(root_fd.as_fd(), name)?;
                total_bytes += content.len();
                if total_bytes > READ_FILES_TOTAL_BYTES {
                    return Err(FsError::Validation(
                        "Combined file size exceeds the 768 KiB limit.".into(),
                    ));
                }
                items.push((name.to_owned(), content));
            }
            let json_items: Vec<serde_json::Value> = items
                .iter()
                .map(|(p, text)| {
                    json!({
                        "path": p,
                        "sha256": digest_str(text),
                        "total_lines": text.split_inclusive('\n').count(),
                        "text": text,
                    })
                })
                .collect();
            let payload = serde_json::to_string(&json!({ "files": json_items }))
                .map_err(|e| FsError::Validation(e.to_string()))?;
            if payload.len() > SERIALIZED_RESULT_LIMIT {
                return Err(FsError::Validation(
                    "Serialized response exceeds 900 KB; request fewer files.".into(),
                ));
            }
            let manifest = items
                .iter()
                .map(|(p, t)| format!("{p}  {} bytes  SHA-256 {}", t.len(), digest_str(t)))
                .collect::<Vec<_>>()
                .join("\n");
            let count = items.len();
            let noun = if count == 1 { "file" } else { "files" };
            let any_sensitive = items.iter().any(|(p, _)| is_sensitive_path(p));
            (
                format!(
                    "Batch files shared with Gemini ({count} {noun}, {total_bytes} bytes)\n{manifest}"
                ),
                ReviewAction::ReadMany { items, payload },
                any_sensitive,
            )
        }
        "propose_edit" => {
            let name = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FsError::Validation("Invalid file path.".into()))?;
            if !name_ok(name) {
                return Err(FsError::Validation("Invalid file path.".into()));
            }
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FsError::Validation("Provide UTF-8 text up to 768 KiB.".into()))?;
            if text.contains('\0') || text.len() > TEXT_LIMIT {
                return Err(FsError::Validation(
                    "Provide UTF-8 text up to 768 KiB.".into(),
                ));
            }
            let base_sha = args
                .get("base_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let sens = is_sensitive_path(name);
            if base_sha == "new" {
                check_create_target(root_fd.as_fd(), name)?;
                let (diff_str, _, _) = unified_diff_and_counts("", text, "/dev/null", name);
                (
                    format!("Create  {name}\n{diff_str}"),
                    ReviewAction::CreateText {
                        name: name.to_owned(),
                        text: text.to_owned(),
                    },
                    sens,
                )
            } else {
                let old = read_file(root_fd.as_fd(), name)?;
                if digest_str(&old) != base_sha {
                    return Err(FsError::Validation(
                        "Base SHA-256 mismatch. Re-read the file before editing.".into(),
                    ));
                }
                if old == text {
                    return Err(FsError::Validation("File content is unchanged.".into()));
                }
                let (diff_str, _, _) = unified_diff_and_counts(&old, text, name, name);
                (
                    format!("Edit  {name}\n{diff_str}"),
                    ReviewAction::EditText {
                        name: name.to_owned(),
                        text: text.to_owned(),
                        evidence: old,
                    },
                    sens,
                )
            }
        }
        "propose_command" => {
            let cmd = args
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let timeout = args.get("timeout_seconds").and_then(|v| v.as_u64());
            let mut extra_env = Vec::new();
            if let Some(ref w) = target.worker {
                extra_env.push((ENV_WORKER.into(), w.clone()));
                let main_cargo = Path::new(&target.main_path).join("Cargo.toml");
                if main_cargo.is_file() {
                    let shared_target = Path::new(&target.main_path)
                        .join("target")
                        .to_string_lossy()
                        .into_owned();
                    extra_env.push(("CARGO_TARGET_DIR".into(), shared_target));
                }
            } else {
                extra_env.push((
                    ENV_WORKTREES.into(),
                    target.worktrees_dir.to_string_lossy().into_owned(),
                ));
            }
            let (summary, plan) = runners::prepare_command_with_env(
                cmd,
                timeout,
                &PathBuf::from(path_str),
                extra_env,
            )
            .map_err(FsError::Validation)?;
            (summary, ReviewAction::RunCommand { plan }, false)
        }
        "ask_mac" => {
            let msg = args
                .get("message")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| FsError::Validation("Message must not be empty.".into()))?;
            (
                format!("Message from Gemini\n{msg}"),
                ReviewAction::AskMac {
                    message: msg.to_owned(),
                },
                false,
            )
        }
        _ => return Err(FsError::Validation("Unsupported tool or arguments.".into())),
    };

    let header_path = match target.worker.as_deref() {
        Some(w) => format!("{path_str} (worker: {w})"),
        None => path_str.clone(),
    };
    let encoded_token = encode_plan_token(
        &target.main_token,
        &target.target_token,
        target.worker.as_deref(),
    );

    Ok((
        format!("{PREVIEW_WORKSPACE_PREFIX}{header_path}\n\n{summary_body}"),
        ReviewPlan {
            action,
            root_token: encoded_token,
            sensitive,
        },
    ))
}

pub fn apply_review_outcome(app: &Path, plan: &ReviewPlan) -> Result<ApplyOutcome, FsError> {
    let target = resolve_plan_target(app, &plan.root_token)?;
    let root_fd = &target.fd;
    let path_str = &target.path;

    match &plan.action {
        ReviewAction::ListFiles { offset, evidence } => {
            if &listing(root_fd.as_fd(), *offset)? != evidence {
                return Err(FsError::Validation(
                    "File list changed after review. Re-fetch the list.".into(),
                ));
            }
            Ok(ApplyOutcome::Text(evidence.clone()))
        }
        ReviewAction::ReadText {
            name,
            sha256,
            payload,
        } => {
            let current =
                read_file_with_limit(root_fd.as_fd(), name, MAX_READABLE_FILE_BYTES, "16 MiB")?;
            if &digest_str(&current) != sha256 {
                return Err(FsError::Validation(
                    "Target file changed after review. Re-read the file.".into(),
                ));
            }
            Ok(ApplyOutcome::Text(payload.clone()))
        }
        ReviewAction::ReadMany { items, payload } => {
            for (name, expected) in items {
                if &read_file(root_fd.as_fd(), name)? != expected {
                    return Err(FsError::Validation(
                        "Target file changed after review. Re-read the file.".into(),
                    ));
                }
            }
            Ok(ApplyOutcome::Text(payload.clone()))
        }
        ReviewAction::CreateText { name, text } => {
            let (parent, leaf) = ensure_parent(root_fd.as_fd(), name)?;
            create_file_in(parent.as_raw_fd(), &leaf, text)?;
            Ok(ApplyOutcome::Text(format!(
                "Created {name} ({} bytes).",
                text.len()
            )))
        }
        ReviewAction::EditText {
            name,
            text,
            evidence,
        } => {
            let (parent, leaf) = open_parent(root_fd.as_fd(), name)?;
            let parent_raw = parent.as_raw_fd();
            if unsafe { libc::flock(parent_raw, libc::LOCK_EX) } != 0 {
                return Err(FsError::Os(std::io::Error::last_os_error()));
            }
            let c_leaf = cstring_part(OsStr::new(&leaf))?;
            let mut orig_st = unsafe { std::mem::zeroed::<libc::stat>() };
            if unsafe {
                libc::fstatat(
                    parent_raw,
                    c_leaf.as_ptr(),
                    &mut orig_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(FsError::Os(std::io::Error::last_os_error()));
            }
            let mode: libc::mode_t = orig_st.st_mode & 0o777;
            let tmp_name = format!(".edit-{}", &digest_str(&random_token(16))[..32]);
            let c_tmp = cstring_part(OsStr::new(&tmp_name))?;
            let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
            let raw_tmp =
                unsafe { libc::openat(parent_raw, c_tmp.as_ptr(), flags, 0o600 as libc::c_uint) };
            if raw_tmp < 0 {
                return Err(FsError::Os(std::io::Error::last_os_error()));
            }
            let edit_res = (|| -> Result<(), FsError> {
                let owned_tmp = unsafe { OwnedFd::from_raw_fd(raw_tmp) };
                if unsafe { libc::fchmod(owned_tmp.as_raw_fd(), mode) } != 0 {
                    return Err(FsError::Os(std::io::Error::last_os_error()));
                }
                let mut out_file = File::from(owned_tmp);
                out_file.write_all(text.as_bytes())?;
                out_file.sync_all()?;
                if &read_leaf(parent_raw, &leaf)? != evidence {
                    return Err(FsError::Validation(
                        "File changed after review. Recompute the diff.".into(),
                    ));
                }
                if unsafe {
                    libc::renameat(parent_raw, c_tmp.as_ptr(), parent_raw, c_leaf.as_ptr())
                } != 0
                {
                    return Err(FsError::Os(std::io::Error::last_os_error()));
                }
                Ok(())
            })();
            if edit_res.is_err() {
                unsafe {
                    let _ = libc::unlinkat(parent_raw, c_tmp.as_ptr(), 0);
                }
            }
            edit_res?;
            Ok(ApplyOutcome::Text(format!(
                "Saved approved changes to {name}."
            )))
        }
        ReviewAction::RunCommand { plan: cmd_plan } => {
            let refreshed = CommandPlan {
                cmd: cmd_plan.cmd.clone(),
                cwd: PathBuf::from(path_str),
                timeout: cmd_plan.timeout,
                extra_env: cmd_plan.extra_env.clone(),
            };
            let (exit_code, output) =
                runners::run_command_with_code(&refreshed).map_err(FsError::Validation)?;
            Ok(ApplyOutcome::Execution { exit_code, output })
        }
        ReviewAction::AskMac { .. } => Ok(ApplyOutcome::Text(ASK_MAC_DONE_REPLY.into())),
    }
}

pub fn apply_review(app: &Path, plan: &ReviewPlan) -> Result<String, FsError> {
    apply_review_outcome(app, plan).map(ApplyOutcome::into_output)
}

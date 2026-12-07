use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use zgy_protocol::{
    canonical_json, digest_str, random_token, APP_BIN, MAX_DEPTH, MAX_READABLE_FILE_BYTES,
    MAX_VISITED_ENTRIES, PATH_MAX_CHARS,
};

pub const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "coverage",
    "target",
    ".next",
    ".turbo",
    ".cache",
];

#[derive(Debug)]
pub enum FsError {
    Validation(String),
    Os(std::io::Error),
}

impl From<std::io::Error> for FsError {
    fn from(e: std::io::Error) -> Self {
        Self::Os(e)
    }
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(msg) => f.write_str(msg),
            Self::Os(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for FsError {}

pub fn default_app_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join("Library/Application Support").join(APP_BIN)
}

pub fn path_segment_ok(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && !part.contains('\0')
        && !part.eq_ignore_ascii_case(".git")
}

pub fn rel_path_ok(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= PATH_MAX_CHARS
        && rel.chars().count() <= PATH_MAX_CHARS
        && !rel.contains('\0')
        && !rel.starts_with('/')
        && !rel.ends_with('/')
        && rel.split('/').all(path_segment_ok)
}

pub fn cstring_part(part: &OsStr) -> Result<CString, FsError> {
    CString::new(part.as_bytes()).map_err(|_| FsError::Validation("Invalid path name.".into()))
}

pub fn fstat_fd(fd: RawFd) -> Result<libc::stat, FsError> {
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    Ok(st)
}

pub fn safe_dir(fd: BorrowedFd<'_>) -> Result<libc::stat, FsError> {
    let st = fstat_fd(fd.as_raw_fd())?;
    let uid = unsafe { libc::geteuid() };
    if st.st_uid != uid || (st.st_mode & 0o022) != 0 {
        return Err(FsError::Validation(
            "Select a directory owned by you without group or world write permissions.".into(),
        ));
    }
    Ok(st)
}

pub fn openat_dir(parent: RawFd, name: &OsStr) -> Result<OwnedFd, FsError> {
    let c_name = cstring_part(name)?;
    let raw = unsafe { libc::openat(parent, c_name.as_ptr(), DIR_FLAGS) };
    if raw < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub fn open_absolute(path: &Path) -> Result<(OwnedFd, libc::stat), FsError> {
    let root_c = CString::new("/").expect("slash");
    let raw_root = unsafe { libc::open(root_c.as_ptr(), DIR_FLAGS) };
    if raw_root < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let mut fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
    for comp in path.components() {
        match comp {
            Component::RootDir => continue,
            Component::Normal(part) => {
                fd = openat_dir(fd.as_raw_fd(), part)?;
            }
            _ => {
                return Err(FsError::Validation(
                    "Reselect the workspace directory.".into(),
                ))
            }
        }
    }
    let st = safe_dir(fd.as_fd())?;
    Ok((fd, st))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceIdentity {
    pub path: String,
    pub volume: u64,
    pub inode: u64,
}

#[cfg(target_os = "macos")]
fn stat_volume(st: &libc::stat) -> u64 {
    st.st_dev as u64
}

#[cfg(not(target_os = "macos"))]
fn stat_volume(st: &libc::stat) -> u64 {
    st.st_dev
}

pub fn identify(path: &Path, st: &libc::stat) -> WorkspaceIdentity {
    WorkspaceIdentity {
        path: path.to_string_lossy().into_owned(),
        volume: stat_volume(st),
        inode: st.st_ino,
    }
}

pub fn root(app: &Path) -> Result<(OwnedFd, String, String), FsError> {
    let settings = app.join("workspace.json");
    let raw = match fs::read_to_string(&settings) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(FsError::Validation(
                "Specify a target project directory.".into(),
            ))
        }
        Err(e) => return Err(FsError::Os(e)),
    };
    let expected: WorkspaceIdentity = serde_json::from_str(&raw)
        .map_err(|_| FsError::Validation("Reselect the workspace directory.".into()))?;
    let target_path = PathBuf::from(&expected.path);

    if !target_path.is_absolute()
        || target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(FsError::Validation(
            "Reselect the workspace directory.".into(),
        ));
    }

    let (fd, st) = open_absolute(&target_path)?;
    let record = identify(&target_path, &st);
    if expected != record {
        return Err(FsError::Validation(
            "Workspace directory was moved or replaced. Reselect the directory.".into(),
        ));
    }
    let token = digest_str(&canonical_json(&json!({
        "inode": record.inode,
        "path": record.path,
        "volume": record.volume,
    })));
    Ok((fd, record.path, token))
}

pub fn is_allowed_workspace_dir(path: &Path, home: &Path, app_canon: &Path) -> bool {
    let in_git_dir = path.components().any(|c| match c {
        Component::Normal(s) => s.to_string_lossy().eq_ignore_ascii_case(".git"),
        _ => false,
    });
    let under_blocked_home_dir = path.strip_prefix(home).ok().is_some_and(|rel| {
        rel.components().next().is_some_and(|c| match c {
            Component::Normal(s) => {
                let lower = s.to_string_lossy().to_ascii_lowercase();
                matches!(lower.as_str(), "library" | ".ssh" | ".gnupg" | ".aws")
            }
            _ => false,
        })
    });
    path.parent().is_some()
        && path != home
        && !home.starts_with(path)
        && !in_git_dir
        && path != app_canon
        && !app_canon.starts_with(path)
        && !path.starts_with(app_canon)
        && !under_blocked_home_dir
}

pub fn choose(app: &Path, selected: &Path) -> Result<(), FsError> {
    fs::create_dir_all(app)?;
    let path = fs::canonicalize(selected)?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|h| fs::canonicalize(&h).ok())
        .unwrap_or_else(|| PathBuf::from("/"));
    let app_canon = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());

    if !is_allowed_workspace_dir(&path, &home, &app_canon) {
        return Err(FsError::Validation(
            "Select a project-level directory.".into(),
        ));
    }

    let (_fd, st) = open_absolute(&path)?;
    let record = identify(&path, &st);
    let tmp_name = app.join(format!(".workspace-{}.tmp", random_token(12)));
    {
        let mut f = fs::File::create(&tmp_name)?;
        let payload =
            serde_json::to_vec(&record).map_err(|e| FsError::Validation(e.to_string()))?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    let res = fs::rename(&tmp_name, app.join("workspace.json"));
    if res.is_err() {
        let _ = fs::remove_file(&tmp_name);
    }
    res?;
    Ok(())
}

pub fn open_parent(root_fd: BorrowedFd<'_>, rel: &str) -> Result<(OwnedFd, String), FsError> {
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
        let child = openat_dir(fd.as_raw_fd(), OsStr::new(part))?;
        safe_dir(child.as_fd())?;
        fd = child;
    }
    Ok((fd, (*parts.last().unwrap_or(&"")).to_owned()))
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

fn read_dir_entries(fd: RawFd) -> Result<Vec<String>, FsError> {
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(FsError::Os(std::io::Error::last_os_error()));
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(FsError::Os(err));
    }
    let _guard = DirStream(dir_ptr);
    let mut names = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(dir_ptr) };
        if entry.is_null() {
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if let Ok(name) = c_name.to_str() {
            if name != "." && name != ".." {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    Ok(names)
}

fn is_utf8_no_nul_file(dir_fd: RawFd, c_name: &CStr, st: &libc::stat, max_bytes: usize) -> bool {
    if st.st_size == 0 {
        return true;
    }
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
    if raw_fd < 0 {
        return false;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut file = File::from(owned);
    let mut buf = [0u8; 16384];
    let mut carry_len = 0usize;
    let mut total = 0usize;
    loop {
        let n = match std::io::Read::read(&mut file, &mut buf[carry_len..]) {
            Ok(0) => return carry_len == 0,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        total += n;
        if total > max_bytes {
            return false;
        }
        let end = carry_len + n;
        let slice = &buf[..end];
        if slice.contains(&0) {
            return false;
        }
        match std::str::from_utf8(slice) {
            Ok(_) => carry_len = 0,
            Err(err) => {
                if err.error_len().is_some() {
                    return false;
                }
                let valid = err.valid_up_to();
                let rem = end - valid;
                buf.copy_within(valid..end, 0);
                carry_len = rem;
            }
        }
    }
}

pub fn walk_eligible_files(
    root_fd: BorrowedFd<'_>,
    name_ok: impl Fn(&str) -> bool + Copy,
    eligible: impl Fn(&libc::stat) -> bool + Copy,
) -> Result<Vec<String>, FsError> {
    let mut items = Vec::new();
    let mut seen: usize = 0;

    fn visit(
        fd: RawFd,
        prefix: &str,
        depth: usize,
        seen: &mut usize,
        items: &mut Vec<String>,
        name_ok: impl Fn(&str) -> bool + Copy,
        eligible: impl Fn(&libc::stat) -> bool + Copy,
    ) -> Result<(), FsError> {
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let entries = read_dir_entries(fd)?;
        for name in entries {
            *seen += 1;
            if *seen > MAX_VISITED_ENTRIES {
                return Err(FsError::Validation(
                    "Workspace scan exceeded 100,000 entries.".into(),
                ));
            }
            if name.eq_ignore_ascii_case(".ds_store") || !path_segment_ok(&name) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(c_name) = CString::new(name.as_bytes()) else {
                continue;
            };
            let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
            let rc =
                unsafe { libc::fstatat(fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
            if rc != 0 {
                continue;
            }
            let kind = st.st_mode & libc::S_IFMT;
            if kind == libc::S_IFDIR {
                if SKIP_DIRS.contains(&name.to_ascii_lowercase().as_str()) {
                    continue;
                }
                let Ok(child) = openat_dir(fd, OsStr::new(&name)) else {
                    continue;
                };
                if safe_dir(child.as_fd()).is_ok() {
                    visit(
                        child.as_raw_fd(),
                        &rel,
                        depth + 1,
                        seen,
                        items,
                        name_ok,
                        eligible,
                    )?;
                }
            } else if kind == libc::S_IFREG
                && name_ok(&rel)
                && !crate::files::is_sensitive_path(&rel)
                && eligible(&st)
                && is_utf8_no_nul_file(fd, &c_name, &st, MAX_READABLE_FILE_BYTES)
            {
                items.push(rel);
            }
        }
        Ok(())
    }

    visit(
        root_fd.as_raw_fd(),
        "",
        1,
        &mut seen,
        &mut items,
        name_ok,
        eligible,
    )?;
    Ok(items)
}

pub fn acquire_exclusive_lock(app: &Path) -> Result<File, String> {
    fs::create_dir_all(app).map_err(|e| e.to_string())?;
    let c_app = CString::new(app.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    let _ = unsafe { libc::chmod(c_app.as_ptr(), 0o700) };
    let dir_raw = unsafe { libc::open(c_app.as_ptr(), DIR_FLAGS) };
    if dir_raw < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
    let st = fstat_fd(dir_fd.as_raw_fd()).map_err(|e| e.to_string())?;
    let uid = unsafe { libc::geteuid() };
    if st.st_uid != uid || (st.st_mode & 0o077) != 0 {
        return Err("Application support directory must be owned by you with mode 0700.".into());
    }
    let c_lock = CString::new("relay.lock").expect("lock name");
    let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let lock_raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_lock.as_ptr(),
            flags,
            0o600 as libc::c_uint,
        )
    };
    if lock_raw < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let lock_fd = unsafe { OwnedFd::from_raw_fd(lock_raw) };
    if unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "Close the running {APP_BIN} process before starting a new session."
        ));
    }
    Ok(File::from(lock_fd))
}

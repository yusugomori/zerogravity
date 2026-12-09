use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};
use zgy_protocol::{
    COMMAND_MAX_CHARS, COMMAND_OUTPUT_LIMIT, COMMAND_TIMEOUT_DEFAULT, COMMAND_TIMEOUT_MAX,
};

pub const EXIT_CODE_PREFIX: &str = "Exit code ";
pub const PREVIEW_HOST_PREFIX: &str = "Host command";

const HOST_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SSH_AUTH_SOCK",
    "GNUPGHOME",
    "GIT_SSH_COMMAND",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "NVM_BIN",
    "PYENV_ROOT",
    "GOPATH",
    "CARGO_HOME",
    "RUSTUP_HOME",
];

#[derive(Debug, Clone)]
pub struct CommandPlan {
    pub cmd: Vec<String>,
    pub cwd: PathBuf,
    pub timeout: u64,
    pub extra_env: Vec<(String, String)>,
}

fn kill_process_group(pgid: libc::pid_t) {
    if pgid > 1 {
        unsafe {
            let _ = libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '='))
    {
        return arg.to_owned();
    }
    format!("'{}'", arg.replace('\'', "'\"'\"'"))
}

pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ")
}

enum ReaderMsg {
    Chunk(Vec<u8>),
    Eof,
    Err(String),
}

fn spawn_pipe_reader<P>(
    mut pipe: P,
    tx: mpsc::Sender<ReaderMsg>,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()>
where
    P: Read + AsRawFd + Send + 'static,
{
    thread::spawn(move || {
        let raw_fd = pipe.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(raw_fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let mut buf = [0u8; 8192];
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let mut pfd = libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc == 0 {
                continue;
            }
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = tx.send(ReaderMsg::Err(err.to_string()));
                break;
            }
            if (pfd.revents & libc::POLLNVAL) != 0 {
                let _ = tx.send(ReaderMsg::Eof);
                break;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) == 0 {
                continue;
            }
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(ReaderMsg::Eof);
                        return;
                    }
                    Ok(n) => {
                        if tx.send(ReaderMsg::Chunk(buf[..n].to_vec())).is_err() {
                            return;
                        }
                        if stop.load(Ordering::Acquire) {
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        let _ = tx.send(ReaderMsg::Err(e.to_string()));
                        return;
                    }
                }
            }
        }
    })
}

fn collect_child_output(
    mut child: Child,
    pgid: libc::pid_t,
    timeout_secs: u64,
) -> Result<(i32, String), String> {
    let stdout = child
        .stdout
        .take()
        .ok_or("Failed to capture child stdout.")?;
    let stderr = child.stderr.take();
    let (tx, rx) = mpsc::channel::<ReaderMsg>();
    let stop = Arc::new(AtomicBool::new(false));

    let out_handle = spawn_pipe_reader(stdout, tx.clone(), Arc::clone(&stop));
    let err_handle = match stderr {
        Some(err_pipe) => Some(spawn_pipe_reader(err_pipe, tx, Arc::clone(&stop))),
        None => {
            drop(tx);
            None
        }
    };

    let expected_eofs = if err_handle.is_some() { 2 } else { 1 };
    let mut eofs = 0usize;
    let mut captured = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut exited_status: Option<std::process::ExitStatus> = None;
    let mut drain_deadline: Option<Instant> = None;
    let mut loop_err: Option<String> = None;
    let poll_tick = Duration::from_millis(50);
    let drain_grace = Duration::from_millis(150);

    loop {
        if exited_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exited_status = Some(status);
                    drain_deadline = Some((Instant::now() + drain_grace).min(deadline));
                }
                Ok(None) => {}
                Err(e) => {
                    loop_err = Some(format!("Process wait error: {e}"));
                    break;
                }
            }
        }

        if exited_status.is_some() && eofs >= expected_eofs {
            break;
        }

        if eofs >= expected_eofs {
            let now = Instant::now();
            let Some(rem) = deadline.checked_duration_since(now) else {
                loop_err = Some(format!("Execution timed out after {timeout_secs}s."));
                break;
            };
            thread::sleep(rem.min(Duration::from_millis(10)));
            continue;
        }

        let now = Instant::now();
        let active_limit = drain_deadline.unwrap_or(deadline);
        let Some(rem) = active_limit.checked_duration_since(now) else {
            while let Ok(msg) = rx.try_recv() {
                if let ReaderMsg::Chunk(bytes) = msg {
                    captured.extend_from_slice(&bytes);
                    if captured.len() > COMMAND_OUTPUT_LIMIT {
                        loop_err = Some("Output exceeded the 768 KiB limit.".into());
                        break;
                    }
                }
            }
            if loop_err.is_none() && exited_status.is_none() {
                match child.try_wait() {
                    Ok(Some(status)) => exited_status = Some(status),
                    Ok(None) => {
                        loop_err = Some(format!("Execution timed out after {timeout_secs}s."));
                    }
                    Err(e) => loop_err = Some(format!("Process wait error: {e}")),
                }
            }
            break;
        };

        match rx.recv_timeout(rem.min(poll_tick)) {
            Ok(ReaderMsg::Chunk(bytes)) => {
                captured.extend_from_slice(&bytes);
                if captured.len() > COMMAND_OUTPUT_LIMIT {
                    loop_err = Some("Output exceeded the 768 KiB limit.".into());
                    break;
                }
                if exited_status.is_some() {
                    drain_deadline = Some((Instant::now() + drain_grace).min(deadline));
                }
            }
            Ok(ReaderMsg::Eof) => eofs += 1,
            Ok(ReaderMsg::Err(e)) => {
                loop_err = Some(format!("Output read error: {e}"));
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                eofs = expected_eofs;
            }
        }
    }

    kill_process_group(pgid);
    stop.store(true, Ordering::Release);
    if exited_status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(rx);
    let _ = out_handle.join();
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    if let Some(err) = loop_err {
        return Err(err);
    }
    let status =
        exited_status.ok_or_else(|| format!("Execution timed out after {timeout_secs}s."))?;
    let code = status.code().unwrap_or(1);
    let text = String::from_utf8_lossy(&captured);
    if text.len() > COMMAND_OUTPUT_LIMIT {
        return Err("Output exceeded the 768 KiB limit.".into());
    }
    Ok((code, format!("{EXIT_CODE_PREFIX}{code}\n{text}")))
}

pub fn host_env() -> Vec<(String, String)> {
    let mut map = BTreeMap::new();
    for &key in HOST_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            map.insert(key.to_owned(), val);
        }
    }
    map.entry("PATH".into())
        .or_insert_with(|| "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin".into());
    map.insert("TERM".into(), "dumb".into());
    map.insert("NO_COLOR".into(), "1".into());
    map.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    map.insert("GIT_EDITOR".into(), "false".into());
    map.insert("GIT_SEQUENCE_EDITOR".into(), "false".into());
    map.insert("EDITOR".into(), "false".into());
    map.insert("VISUAL".into(), "false".into());
    map.insert("GIT_PAGER".into(), "cat".into());
    map.insert("PAGER".into(), "cat".into());
    map.insert("GCM_INTERACTIVE".into(), "never".into());
    map.insert("SSH_ASKPASS".into(), "/usr/bin/false".into());
    map.insert("SSH_ASKPASS_REQUIRE".into(), "never".into());
    if map
        .get("GIT_SSH_COMMAND")
        .is_none_or(|v| v.trim().is_empty())
    {
        map.insert("GIT_SSH_COMMAND".into(), "ssh -oBatchMode=yes".into());
    }
    map.into_iter().collect()
}

pub fn prepare_command_with_env(
    command: &str,
    timeout_seconds: Option<u64>,
    cwd: &Path,
    extra_env: Vec<(String, String)>,
) -> Result<(String, CommandPlan), String> {
    let timeout = timeout_seconds.unwrap_or(COMMAND_TIMEOUT_DEFAULT);
    let char_len = command.chars().count();
    if !(1..=COMMAND_MAX_CHARS).contains(&char_len)
        || command.contains('\0')
        || !(1..=COMMAND_TIMEOUT_MAX).contains(&timeout)
    {
        return Err(format!(
            "Check the command length and timeout (1-{COMMAND_TIMEOUT_MAX}s)."
        ));
    }
    let shell = if Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let cmd = vec![shell.to_owned(), "-c".to_owned(), command.to_owned()];
    let summary = format!(
        "{PREVIEW_HOST_PREFIX} (unisolated, runs with your user permissions)\nTimeout {timeout}s / max output 768 KiB / stdin closed\n\nCommand\n{}",
        shell_join(&cmd)
    );
    Ok((
        summary,
        CommandPlan {
            cmd,
            cwd: cwd.to_path_buf(),
            timeout,
            extra_env,
        },
    ))
}

pub fn run_command_with_code(plan: &CommandPlan) -> Result<(i32, String), String> {
    let mut command = Command::new(&plan.cmd[0]);
    command
        .args(&plan.cmd[1..])
        .current_dir(&plan.cwd)
        .env_clear()
        .envs(host_env())
        .envs(plan.extra_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command
        .spawn()
        .map_err(|e| format!("Failed to spawn command: {e}"))?;
    let pgid = child.id() as libc::pid_t;
    collect_child_output(child, pgid, plan.timeout)
}

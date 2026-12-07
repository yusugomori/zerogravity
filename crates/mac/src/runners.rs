use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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

fn collect_child_output(mut child: Child, timeout_secs: u64) -> Result<(i32, String), String> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or("Failed to capture child stdout.")?;
    let mut stderr = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel::<ReaderMsg>();

    let tx_out = tx.clone();
    let out_handle = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => {
                    let _ = tx_out.send(ReaderMsg::Eof);
                    break;
                }
                Ok(n) => {
                    if tx_out.send(ReaderMsg::Chunk(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx_out.send(ReaderMsg::Err(e.to_string()));
                    break;
                }
            }
        }
    });

    let err_handle = stderr.take().map(|mut err_pipe| {
        let tx_err = tx;
        thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match err_pipe.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx_err.send(ReaderMsg::Eof);
                        break;
                    }
                    Ok(n) => {
                        if tx_err.send(ReaderMsg::Chunk(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx_err.send(ReaderMsg::Err(e.to_string()));
                        break;
                    }
                }
            }
        })
    });

    let expected_eofs = if err_handle.is_some() { 2 } else { 1 };
    let mut eofs = 0;
    let mut captured = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    while eofs < expected_eofs {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Execution timed out after {timeout_secs}s."));
        };
        match rx.recv_timeout(rem) {
            Ok(ReaderMsg::Chunk(bytes)) => {
                captured.extend_from_slice(&bytes);
                if captured.len() > COMMAND_OUTPUT_LIMIT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Output exceeded the 768 KiB limit.".into());
                }
            }
            Ok(ReaderMsg::Eof) => eofs += 1,
            Ok(ReaderMsg::Err(e)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Output read error: {e}"));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Execution timed out after {timeout_secs}s."));
            }
        }
    }

    let _ = out_handle.join();
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(1);
                let text = String::from_utf8_lossy(&captured);
                if text.len() > COMMAND_OUTPUT_LIMIT {
                    return Err("Output exceeded the 768 KiB limit.".into());
                }
                return Ok((code, format!("{EXIT_CODE_PREFIX}{code}\n{text}")));
            }
            Ok(None) => {
                if Instant::now() >= wait_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Execution timed out after {timeout_secs}s."));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("Process wait error: {e}")),
        }
    }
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
    let cmd = vec![shell.to_owned(), "-lc".to_owned(), command.to_owned()];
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
        .stderr(Stdio::piped())
        .process_group(0);

    let child = command
        .spawn()
        .map_err(|e| format!("Failed to spawn command: {e}"))?;
    let pgid = child.id() as libc::pid_t;
    let res = collect_child_output(child, plan.timeout);
    unsafe {
        let _ = libc::killpg(pgid, libc::SIGKILL);
    }
    res
}

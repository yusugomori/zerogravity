use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use zgy_mac::bridge::{public_fs_error, resolve_origin, Host, HttpTransport};
use zgy_mac::tui::{
    git_branch, literal, paint, serve_interactive, serve_line_mode, use_color_stdout, BOLD, CYAN,
    DIM, GREEN, RED, YELLOW,
};
use zgy_mac::workspace::{self, acquire_exclusive_lock, default_app_dir};
use zgy_protocol::{APP_BIN, APP_TITLE, ENV_ORIGIN};

#[derive(Debug, Default)]
struct CliArgs {
    path: Option<PathBuf>,
    probe: bool,
    pair: bool,
    origin: Option<String>,
    manual: bool,
    no_auto_read: bool,
    allow_command: bool,
    no_command: bool,
}

fn version_string() -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let rev = option_env!("ZGY_GIT_REV").unwrap_or("");
    if rev.is_empty() {
        format!("{APP_BIN} {ver}")
    } else {
        format!("{APP_BIN} {ver} ({rev})")
    }
}

fn parse_args() -> Result<CliArgs, String> {
    let mut cli = CliArgs::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: {APP_BIN} [--probe] [--pair] [--origin URL] [--manual] [--no-auto-read] [--allow-command] [--no-command] [--version] [PATH]"
                );
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("{}", version_string());
                std::process::exit(0);
            }
            "--probe" => cli.probe = true,
            "--pair" => cli.pair = true,
            "--manual" => cli.manual = true,
            "--no-auto-read" => cli.no_auto_read = true,
            "--allow-command" => cli.allow_command = true,
            "--no-command" => cli.no_command = true,
            "--origin" => {
                let val = it
                    .next()
                    .ok_or_else(|| "Specify a URL after --origin.".to_owned())?;
                cli.origin = Some(val);
            }
            s if s.starts_with("--origin=") => {
                cli.origin = Some(s["--origin=".len()..].to_owned());
            }
            s if s.starts_with('-') => {
                return Err(format!("Unknown option: {s}"));
            }
            pos => {
                if cli.path.is_some() {
                    return Err("Specify at most one workspace directory.".into());
                }
                cli.path = Some(PathBuf::from(pos));
            }
        }
    }
    Ok(cli)
}

fn expand_user_path(p: &Path) -> PathBuf {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if raw == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    }
    p.to_path_buf()
}

fn confirm_prompt(question: &str) -> Result<bool, String> {
    print!("{question} [y/N] ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().eq_ignore_ascii_case("y"))
}

fn hostname_label() -> String {
    let mut buf = [0u8; 128];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..len]).trim().to_owned();
        if !s.is_empty() {
            return s.chars().take(80).collect();
        }
    }
    "Mac".into()
}

fn format_pair_code(code: &str) -> String {
    if code.chars().count() == 6 {
        let mid = code.char_indices().nth(3).map(|(i, _)| i).unwrap_or(3);
        format!("{} {}", &code[..mid], &code[mid..])
    } else {
        code.to_owned()
    }
}

fn print_unsent_notes(host: &Host, color: bool) {
    let unsent = host.drain_queued_user_messages();
    if unsent.is_empty() {
        return;
    }
    println!(
        "\n{} {}",
        paint("●", YELLOW, color),
        paint(
            "Note: unsent queued note(s) (start a turn in Gemini Web to send):",
            YELLOW,
            color
        )
    );
    for msg in &unsent {
        println!("  {}", literal(msg));
    }
}

fn close_session_quiet(host: &mut Host) {
    if host.state.workspace.is_some() {
        host.live = false;
        let _ = host.recover_state();
        let _ = host.stop_session();
    }
}

fn run_cli(args: CliArgs) -> Result<(), String> {
    let color = use_color_stdout();
    let app_dir = default_app_dir();
    let _lock = acquire_exclusive_lock(&app_dir)?;
    let transport = HttpTransport::new()?;
    let mut host = Host::new(app_dir.clone(), Box::new(transport))?;

    if host.state.workspace.is_some() {
        host.live = false;
        match host.recover_state().and_then(|_| host.stop_session()) {
            Ok(()) => {}
            Err(err) if args.pair && matches!(err.status, 401 | 403) => {
                host.state.workspace = None;
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    let selected = expand_user_path(args.path.as_deref().unwrap_or_else(|| Path::new(".")));
    workspace::choose(&app_dir, &selected).map_err(|e| public_fs_error(&e))?;
    let (_fd, path_str, _) = workspace::root(&app_dir).map_err(|e| public_fs_error(&e))?;

    let branch = git_branch(Path::new(&path_str));
    let branch_tag = match branch.as_deref() {
        Some(b) => {
            let b_color = if b == "main" { YELLOW } else { CYAN };
            format!(" {}", paint(&format!("({})", literal(b)), b_color, color))
        }
        None => String::new(),
    };
    println!(
        "{} {} {}{}",
        paint("●", CYAN, color),
        paint("Workspace", BOLD, color),
        paint(&literal(&path_str), DIM, color),
        branch_tag
    );

    if host.state.origin.is_none() || args.pair {
        let env_origin = std::env::var(ENV_ORIGIN).ok();
        let origin = resolve_origin(
            args.origin.as_deref(),
            env_origin.as_deref(),
            host.state.origin.as_deref(),
        )?;
        let (url, code) = host.start_pair(&origin, &hostname_label())?;
        let display_code = format_pair_code(&code);
        println!(
            "{} {} {}",
            paint("●", CYAN, color),
            paint("Pair code", BOLD, color),
            paint(&literal(&display_code), YELLOW, color)
        );
        println!(
            "  Sign in with your owner Google account, verify the matching code, and approve:"
        );
        println!("  {}", literal(&url));
        let _ = Command::new("/usr/bin/open").arg(&url).status();
        print!("Press Enter after approving in your browser ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut dummy = String::new();
        io::stdin()
            .read_line(&mut dummy)
            .map_err(|e| e.to_string())?;
        host.finish_pair()?;
    } else if let Some(ref given_origin) = args.origin {
        let clean_given = given_origin.trim().trim_end_matches('/');
        if host.state.origin.as_deref() != Some(clean_given) {
            return Err("Pass --pair --origin URL to switch relay origins.".into());
        }
    }

    let probe = args.probe;
    let manual = probe || args.manual;
    let auto_approve = !manual;
    let mut auto_read = !probe && !args.no_auto_read;
    if manual && !probe && !args.no_auto_read {
        auto_read =
            confirm_prompt("Allow automatic file listing and file reads during this session?")?;
    }
    let mut host_command = !probe && !args.no_command;
    if manual && !probe && host_command && !args.allow_command {
        host_command = confirm_prompt("Allow approved host commands (Bash) during this session?")?;
    }

    let mode = if probe { "probe" } else { "project" };
    host.start_session(mode, auto_approve, auto_read, host_command)?;

    if probe {
        println!(
            "{} {} Probe session active. Select {APP_TITLE} in a Gemini Task and ask to run a Mac probe.",
            paint("●", YELLOW, color),
            paint("Probe", YELLOW, color)
        );
        println!(
            "  Test immediate, 30s, and 3m approvals and denials. Press Ctrl-C when done, then rerun without --probe for project mode."
        );
    } else if auto_approve {
        println!(
            "{} {} Auto mode · Notes typed below attach to the next tool call{}",
            paint("●", GREEN, color),
            paint("Ready", YELLOW, color),
            paint(" (--manual / Ctrl-C to exit)", DIM, color)
        );
    } else {
        println!(
            "{} {} Manual mode · Approve operations or queue notes for the next tool call{}",
            paint("●", GREEN, color),
            paint("Ready", YELLOW, color),
            paint(" (Ctrl-C to exit)", DIM, color)
        );
    }

    let run_result = if io::stdin().is_terminal() && io::stdout().is_terminal() {
        let (mut h, res) = serve_interactive(host, color);
        print_unsent_notes(&h, color);
        close_session_quiet(&mut h);
        res
    } else {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut stdout = io::stdout();
        let res = serve_line_mode(&mut host, &mut reader, &mut stdout, color);
        print_unsent_notes(&host, color);
        close_session_quiet(&mut host);
        res
    };

    if run_result.is_ok() {
        println!("\nSession ended.");
    }
    run_result
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    if unsafe { libc::geteuid() } == 0 || !io::stdin().is_terminal() || !io::stdout().is_terminal()
    {
        eprintln!(
            "Run {APP_BIN} directly in your interactive user terminal without sudo or pipes."
        );
        std::process::exit(1);
    }
    unsafe {
        libc::umask(0o077);
    }
    if let Err(err) = run_cli(args) {
        let color = std::env::var_os("NO_COLOR").is_none() && io::stderr().is_terminal();
        eprintln!("{} {}", paint("●", RED, color), literal(&err));
        std::process::exit(1);
    }
}

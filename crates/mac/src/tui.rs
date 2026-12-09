use crate::bridge::{summary_headline, ActivityEvent, DeviceError, Host, PendingPrompt, TuiNotice};
use crate::composer::ComposerRenderer;
pub use crate::composer::{render_composer_frame, ComposerFrame, ComposerView, PromptMode};
use crate::files::PREVIEW_WORKSPACE_PREFIX;
use crate::runners::PREVIEW_HOST_PREFIX;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const BLUE: &str = "\x1b[34m";
pub const CYAN: &str = "\x1b[36m";
pub const RULE_COLOR: &str = "\x1b[38;2;64;72;104m";
pub const RULE_COLOR_256: &str = "\x1b[38;5;238m";

pub fn rule_color() -> &'static str {
    let truecolor = matches!(
        std::env::var("COLORTERM").ok().as_deref(),
        Some("truecolor" | "24bit")
    );
    if !truecolor && std::env::var("TERM_PROGRAM").ok().as_deref() == Some("Apple_Terminal") {
        RULE_COLOR_256
    } else {
        RULE_COLOR
    }
}

pub fn literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        let bidi = matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            let code = c as u32;
            use std::fmt::Write;
            if code <= 0xff {
                let _ = write!(&mut out, "\\x{code:02x}");
            } else {
                let _ = write!(&mut out, "\\u{{{code:04x}}}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn use_color_stdout() -> bool {
    if std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").ok().as_deref() == Some("dumb")
    {
        return false;
    }
    if matches!(
        std::env::var("FORCE_COLOR").ok().as_deref(),
        Some("1" | "true" | "yes")
    ) {
        return true;
    }
    io::stdout().is_terminal()
}

pub fn paint(text: &str, code: &str, enabled: bool) -> String {
    if enabled && !text.is_empty() {
        format!("{code}{text}{RESET}")
    } else {
        text.to_owned()
    }
}

pub fn git_branch(path: &Path) -> Option<String> {
    let dot_git = path.join(".git");
    let git_dir = if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let first = raw.lines().next()?.trim();
        let rel = first.strip_prefix("gitdir:")?.trim();
        let p = Path::new(rel);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            path.join(p)
        }
    } else {
        dot_git
    };
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    head.trim()
        .strip_prefix("ref: refs/heads/")
        .map(str::to_owned)
}

pub fn format_event(item: &ActivityEvent, color: bool) -> String {
    let status = item.status.as_str();
    let dot_color = match status {
        "succeeded" => GREEN,
        "failed" => RED,
        "denied" | "expired" => YELLOW,
        _ => CYAN,
    };
    let verb_raw = literal(&item.verb);
    let verb = match status {
        "denied" => format!(
            "{} {}",
            paint("Denied", YELLOW, color),
            paint(&verb_raw, DIM, color)
        ),
        "expired" => format!(
            "{} {}",
            paint("Expired", YELLOW, color),
            paint(&verb_raw, DIM, color)
        ),
        "failed" => paint(&verb_raw, RED, color),
        _ => paint(&verb_raw, YELLOW, color),
    };

    let subj_raw = literal(&item.subject);
    let subject = if subj_raw.is_empty() {
        String::new()
    } else {
        format!(" {}", paint(&subj_raw, BOLD, color))
    };

    let detail_raw = literal(&item.detail);
    let detail = if detail_raw.is_empty() {
        String::new()
    } else {
        format!(" {}", paint(&format!("({detail_raw})"), DIM, color))
    };

    let mut stats = Vec::new();
    if let Some(a) = item.added {
        if a > 0 || item.removed == Some(0) {
            stats.push(paint(&format!("+{a}"), GREEN, color));
        }
    }
    if let Some(r) = item.removed {
        if r > 0 {
            stats.push(paint(&format!("-{r}"), RED, color));
        }
    }
    let stats_str = if stats.is_empty() {
        String::new()
    } else {
        format!(" {}", stats.join(" "))
    };

    let worker_badge = match item.worker.as_deref() {
        Some(w) if !w.is_empty() => {
            format!("{} ", paint(&format!("[{}]", literal(w)), CYAN, color))
        }
        _ => String::new(),
    };
    let mut lines = vec![format!(
        "{} {worker_badge}{verb}{subject}{detail}{stats_str}",
        paint("●", dot_color, color)
    )];
    for (idx, sub) in item.sublines.iter().enumerate() {
        let prefix = paint(if idx == 0 { "  ⎿  " } else { "     " }, DIM, color);
        let safe = literal(sub);
        let body = if status == "failed" && idx == 0 && !safe.starts_with("Delivered ") {
            paint(&safe, RED, color)
        } else if safe == "(No output)" || safe.starts_with("… ") || safe.starts_with("Delivered ")
        {
            paint(&safe, DIM, color)
        } else {
            safe
        };
        lines.push(format!("{prefix}{body}"));
    }
    lines.join("\n")
}

pub fn format_notice(notice: &TuiNotice, color: bool) -> String {
    match notice {
        TuiNotice::Thought(note) => {
            format!(
                "{} {}",
                paint("○", DIM, color),
                paint(&literal(note), DIM, color)
            )
        }
        TuiNotice::GeminiMessage(msg) => {
            let mut lines = vec![format!(
                "{} {}",
                paint("●", CYAN, color),
                paint("Gemini", BOLD, color)
            )];
            for ln in msg.lines() {
                lines.push(format!("  {}", literal(ln)));
            }
            lines.join("\n")
        }
        TuiNotice::UserMessage(msg) => {
            format!(
                "{} {}",
                paint("❯", GREEN, color),
                paint(&literal(msg), BOLD, color)
            )
        }
        TuiNotice::Activity(ev) => format_event(ev, color),
    }
}

pub fn format_preview_line(line: &str, color: bool) -> String {
    let safe = literal(line);
    let gutter = paint("  │ ", DIM, color);
    if !color {
        return format!("{gutter}{safe}");
    }
    if safe.starts_with("+++ ") || safe.starts_with("--- ") {
        return format!("{gutter}{}", paint(&safe, BOLD, true));
    }
    if safe.starts_with("@@ ") {
        return format!("{gutter}{}", paint(&safe, CYAN, true));
    }
    if safe.starts_with('+') {
        return format!("{gutter}{}", paint(&safe, GREEN, true));
    }
    if safe.starts_with('-') {
        return format!("{gutter}{}", paint(&safe, RED, true));
    }
    if safe.starts_with(PREVIEW_WORKSPACE_PREFIX) || safe.starts_with(PREVIEW_HOST_PREFIX) {
        return format!("{gutter}{}", paint(&safe, DIM, true));
    }
    format!("{gutter}{safe}")
}

pub fn format_pending_box(pending: &PendingPrompt, color: bool) -> String {
    if pending.job_name == "ask_mac" {
        return format!(
            "{} {}",
            paint("?", CYAN, color),
            paint(
                "Gemini is waiting for your reply (type message and press Enter / empty Enter or /done to finish / /quit to exit)",
                DIM,
                color
            )
        );
    }
    let headline = literal(&summary_headline(&pending.summary));
    let lines: Vec<&str> = pending.summary.split('\n').collect();
    let worker_tag = pending
        .worker
        .as_deref()
        .filter(|w| !w.is_empty())
        .map(|w| format!("{} ", paint(&format!("[{}]", literal(w)), CYAN, color)))
        .unwrap_or_default();
    let mut out = vec![format!(
        "\n{} {worker_tag}{} {}",
        paint("●", CYAN, color),
        paint("Approval required", YELLOW, color),
        paint(&format!("({headline})"), DIM, color)
    )];
    for ln in &lines {
        out.push(format_preview_line(ln, color));
    }
    if lines.len() > 25 {
        out.push(format!(
            "{}{}",
            paint("  ├─ Target: ", DIM, color),
            paint(&headline, BOLD, color)
        ));
    }
    out.push(format!(
        "{}Approve this operation? {}",
        paint("  ⎿  ", DIM, color),
        paint(
            "[y=approve / y <note> / n <feedback> / q=deny & exit]",
            BOLD,
            color
        )
    ));
    out.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionInput {
    Approve(Option<String>),
    Deny(Option<String>),
    Quit,
}

pub fn parse_decision_input(raw: &str, is_ask_mac: bool) -> DecisionInput {
    let trimmed = raw.trim();
    if is_ask_mac {
        if matches!(trimmed, "/quit" | ":q") {
            return DecisionInput::Quit;
        }
        return DecisionInput::Approve(Some(trimmed.to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty() || lower == "n" || lower == "no" {
        return DecisionInput::Deny(None);
    }
    if matches!(lower.as_str(), "q" | "quit" | "/quit") {
        return DecisionInput::Quit;
    }
    if matches!(lower.as_str(), "y" | "yes") {
        return DecisionInput::Approve(None);
    }
    if let Some(rest) = trimmed
        .strip_prefix("y ")
        .or_else(|| trimmed.strip_prefix("Y "))
        .or_else(|| trimmed.strip_prefix("yes "))
    {
        return DecisionInput::Approve(Some(rest.trim().to_owned()));
    }
    if let Some(rest) = trimmed
        .strip_prefix("n ")
        .or_else(|| trimmed.strip_prefix("N "))
        .or_else(|| trimmed.strip_prefix("no "))
    {
        return DecisionInput::Deny(Some(rest.trim().to_owned()));
    }
    DecisionInput::Deny(Some(trimmed.to_owned()))
}

pub fn poll_with_retry(host: &mut Host) -> Result<crate::bridge::HostView, DeviceError> {
    for attempt in 0..4 {
        match host.poll() {
            Ok(view) => return Ok(view),
            Err(err) if err.is_transient() && attempt < 3 => {
                thread::sleep(Duration::from_secs(2));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

pub fn serve_line_mode<R: BufRead, W: Write>(
    host: &mut Host,
    reader: &mut R,
    writer: &mut W,
    color: bool,
) -> Result<(), String> {
    loop {
        let state = poll_with_retry(host).map_err(|e| e.to_string())?;
        for note in &state.notices {
            writeln!(writer, "{}", format_notice(note, color)).map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
        let Some(pending) = state.pending else {
            continue;
        };

        writeln!(writer, "{}", format_pending_box(&pending, color)).map_err(|e| e.to_string())?;
        write!(writer, "{} ", paint("❯", GREEN, color)).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;

        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        let is_ask = pending.job_name == "ask_mac";
        match parse_decision_input(&line, is_ask) {
            DecisionInput::Quit => {
                let mut reply = host
                    .respond_pending(&pending.id, false, None)
                    .map_err(|e| e.to_string())?;
                reply.event.sublines = vec!["Denied on Mac. Ending session.".into()];
                writeln!(writer, "{}", format_event(&reply.event, color))
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            DecisionInput::Approve(comment) => {
                let reply = host
                    .respond_pending(&pending.id, true, comment.as_deref())
                    .map_err(|e| e.to_string())?;
                for n_ev in &reply.view.notices {
                    if !matches!(n_ev, TuiNotice::UserMessage(_)) {
                        writeln!(writer, "{}", format_notice(n_ev, color))
                            .map_err(|e| e.to_string())?;
                    }
                }
                writeln!(writer, "{}", format_event(&reply.event, color))
                    .map_err(|e| e.to_string())?;
            }
            DecisionInput::Deny(reason) => {
                let reply = host
                    .respond_pending(&pending.id, false, reason.as_deref())
                    .map_err(|e| e.to_string())?;
                writeln!(writer, "{}", format_event(&reply.event, color))
                    .map_err(|e| e.to_string())?;
            }
        }
    }
}

enum UiCommand {
    Decide { id: String, input: DecisionInput },
    Shutdown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UiLoopControl {
    Continue,
    Exit,
}

enum WorkerMsg {
    Notices(Vec<TuiNotice>),
    Pending(Option<PendingPrompt>),
    FinishedEvent(ActivityEvent),
    DecideStale(String),
    QuitSession(Option<ActivityEvent>),
    Fatal(String),
}

fn handle_ui_command(host: &mut Host, cmd: UiCommand, msg_tx: &Sender<WorkerMsg>) -> UiLoopControl {
    match cmd {
        UiCommand::Decide { id, input } => match input {
            DecisionInput::Quit => {
                match host.respond_pending(&id, false, None) {
                    Ok(mut rep) => {
                        rep.event.sublines = vec!["Denied on Mac. Ending session.".into()];
                        let _ = msg_tx.send(WorkerMsg::QuitSession(Some(rep.event)));
                    }
                    Err(e) if e.status == 400 => {
                        let _ = msg_tx.send(WorkerMsg::QuitSession(None));
                    }
                    Err(e) => {
                        let _ = msg_tx.send(WorkerMsg::Fatal(e.to_string()));
                    }
                }
                UiLoopControl::Exit
            }
            DecisionInput::Approve(text) => {
                match host.respond_pending(&id, true, text.as_deref()) {
                    Ok(rep) => {
                        if !rep.view.notices.is_empty() {
                            let _ = msg_tx.send(WorkerMsg::Notices(rep.view.notices));
                        }
                        let _ = msg_tx.send(WorkerMsg::FinishedEvent(rep.event));
                        UiLoopControl::Continue
                    }
                    Err(e) if e.status == 400 => {
                        let _ = msg_tx.send(WorkerMsg::DecideStale(e.message));
                        UiLoopControl::Continue
                    }
                    Err(e) => {
                        let _ = msg_tx.send(WorkerMsg::Fatal(e.to_string()));
                        UiLoopControl::Exit
                    }
                }
            }
            DecisionInput::Deny(text) => match host.respond_pending(&id, false, text.as_deref()) {
                Ok(rep) => {
                    if !rep.view.notices.is_empty() {
                        let _ = msg_tx.send(WorkerMsg::Notices(rep.view.notices));
                    }
                    let _ = msg_tx.send(WorkerMsg::FinishedEvent(rep.event));
                    UiLoopControl::Continue
                }
                Err(e) if e.status == 400 => {
                    let _ = msg_tx.send(WorkerMsg::DecideStale(e.message));
                    UiLoopControl::Continue
                }
                Err(e) => {
                    let _ = msg_tx.send(WorkerMsg::Fatal(e.to_string()));
                    UiLoopControl::Exit
                }
            },
        },
        UiCommand::Shutdown => UiLoopControl::Exit,
    }
}

struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

fn write_scrollback_block(
    stdout: &mut io::Stdout,
    composer: &mut ComposerRenderer,
    block: &str,
) -> io::Result<()> {
    let (cols, _) = terminal::size().unwrap_or((100, 24));
    composer.clear(stdout, cols)?;
    for line in block.split('\n') {
        write!(stdout, "{line}\r\n")?;
    }
    stdout.flush()
}

struct UiSession {
    buf: Vec<char>,
    cursor_idx: usize,
    saved_idle: Option<(Vec<char>, usize)>,
    show_shortcuts: bool,
    displayed_id: Option<String>,
    deciding_id: Option<String>,
    active_pending: Option<PendingPrompt>,
    enter_debounce_at: Option<Instant>,
    mode: PromptMode,
    color: bool,
}

impl UiSession {
    fn new(mode: PromptMode, color: bool) -> Self {
        Self {
            buf: Vec::new(),
            cursor_idx: 0,
            saved_idle: None,
            show_shortcuts: false,
            displayed_id: None,
            deciding_id: None,
            active_pending: None,
            enter_debounce_at: None,
            mode,
            color,
        }
    }

    fn restore_idle(&mut self) {
        if let Some((prev_buf, prev_cur)) = self.saved_idle.take() {
            self.buf = prev_buf;
            self.cursor_idx = prev_cur.min(self.buf.len());
        } else {
            self.buf.clear();
            self.cursor_idx = 0;
        }
    }

    fn redraw(
        &self,
        stdout: &mut io::Stdout,
        composer: &mut ComposerRenderer,
        queued_count: usize,
    ) -> io::Result<()> {
        let (cols, rows) = terminal::size().unwrap_or((100, 24));
        let frame = render_composer_frame(&ComposerView {
            cols: cols as usize,
            rows: rows as usize,
            buf: &self.buf,
            cursor_idx: self.cursor_idx,
            active_pending: self.active_pending.as_ref(),
            mode: self.mode,
            queued_count,
            show_shortcuts: self.show_shortcuts,
            color: self.color,
        });
        composer.redraw(stdout, &frame, cols)
    }
}

pub fn serve_interactive(mut host: Host, color: bool) -> (Host, Result<(), String>) {
    let mode = if host.state.mode.as_deref() == Some("probe") {
        PromptMode::Probe
    } else if host.auto_approve {
        PromptMode::Auto
    } else {
        PromptMode::Manual
    };
    let shared_queue = host.shared_queue();

    let raw_guard = match RawModeGuard::enter() {
        Ok(g) => g,
        Err(e) => return (host, Err(e.to_string())),
    };

    let (cmd_tx, cmd_rx): (Sender<UiCommand>, Receiver<UiCommand>) = mpsc::channel();
    let (msg_tx, msg_rx): (Sender<WorkerMsg>, Receiver<WorkerMsg>) = mpsc::channel();

    let worker = thread::spawn(move || -> Host {
        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                if handle_ui_command(&mut host, cmd, &msg_tx) == UiLoopControl::Exit {
                    return host;
                }
            }

            if host.has_pending() {
                match cmd_rx.recv_timeout(Duration::from_secs(3)) {
                    Ok(cmd) => {
                        if handle_ui_command(&mut host, cmd, &msg_tx) == UiLoopControl::Exit {
                            return host;
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return host,
                }
            }

            match poll_with_retry(&mut host) {
                Ok(view) => {
                    if !view.notices.is_empty() {
                        let _ = msg_tx.send(WorkerMsg::Notices(view.notices));
                    }
                    let _ = msg_tx.send(WorkerMsg::Pending(view.pending));
                }
                Err(err) => {
                    let _ = msg_tx.send(WorkerMsg::Fatal(err.to_string()));
                    return host;
                }
            }
        }
    });

    let mut stdout = io::stdout();
    let mut composer = ComposerRenderer::default();
    let mut ui = UiSession::new(mode, color);
    let mut fatal_err: Option<String> = None;

    let current_queued = || shared_queue.lock().expect("queue lock").len();
    let _ = ui.redraw(&mut stdout, &mut composer, current_queued());

    'ui: loop {
        let mut dirty = false;
        while let Ok(wmsg) = msg_rx.try_recv() {
            match wmsg {
                WorkerMsg::Notices(list) => {
                    for item in &list {
                        let rendered = format_notice(item, color);
                        let _ = write_scrollback_block(&mut stdout, &mut composer, &rendered);
                    }
                    dirty = true;
                }
                WorkerMsg::Pending(next_p) => match next_p {
                    Some(p) => {
                        if ui.deciding_id.as_deref() == Some(p.id.as_str()) {
                            continue;
                        }
                        ui.deciding_id = None;
                        if ui.displayed_id.as_deref() != Some(p.id.as_str()) {
                            let had_nonempty_input = !ui.buf.is_empty();
                            if ui.active_pending.is_none() && ui.saved_idle.is_none() {
                                ui.saved_idle = Some((std::mem::take(&mut ui.buf), ui.cursor_idx));
                            } else {
                                ui.buf.clear();
                            }
                            ui.enter_debounce_at = if had_nonempty_input {
                                Some(Instant::now())
                            } else {
                                None
                            };
                            ui.cursor_idx = 0;
                            ui.show_shortcuts = false;
                            ui.displayed_id = Some(p.id.clone());
                            let box_txt = format_pending_box(&p, color);
                            let _ = write_scrollback_block(&mut stdout, &mut composer, &box_txt);
                            let _ = write!(stdout, "\x07");
                            let _ = stdout.flush();
                            dirty = true;
                        }
                        ui.active_pending = Some(p);
                    }
                    None => {
                        ui.deciding_id = None;
                        ui.enter_debounce_at = None;
                        if ui.displayed_id.take().is_some() && ui.active_pending.take().is_some() {
                            ui.restore_idle();
                            let expired_line =
                                format!("{} Pending operation ended.", paint("●", YELLOW, color));
                            let _ =
                                write_scrollback_block(&mut stdout, &mut composer, &expired_line);
                            dirty = true;
                        }
                    }
                },
                WorkerMsg::FinishedEvent(ev) => {
                    ui.displayed_id = None;
                    ui.deciding_id = None;
                    ui.active_pending = None;
                    ui.enter_debounce_at = None;
                    ui.restore_idle();
                    let rendered = format_event(&ev, color);
                    let _ = write_scrollback_block(&mut stdout, &mut composer, &rendered);
                    dirty = true;
                }
                WorkerMsg::DecideStale(msg) => {
                    ui.displayed_id = None;
                    ui.deciding_id = None;
                    ui.active_pending = None;
                    ui.enter_debounce_at = None;
                    ui.restore_idle();
                    let line = format!(
                        "{} {}",
                        paint("○", DIM, color),
                        paint(&literal(&msg), DIM, color)
                    );
                    let _ = write_scrollback_block(&mut stdout, &mut composer, &line);
                    dirty = true;
                }
                WorkerMsg::QuitSession(ev_opt) => {
                    if let Some(ev) = ev_opt {
                        let rendered = format_event(&ev, color);
                        let _ = write_scrollback_block(&mut stdout, &mut composer, &rendered);
                    }
                    break 'ui;
                }
                WorkerMsg::Fatal(err) => {
                    fatal_err = Some(err);
                    break 'ui;
                }
            }
        }

        if dirty {
            let _ = ui.redraw(&mut stdout, &mut composer, current_queued());
        }

        if event::poll(Duration::from_millis(60)).unwrap_or(false) {
            if let Ok(ev) = event::read() {
                match ev {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        match key.code {
                            KeyCode::Char('c') if ctrl => {
                                let _ = cmd_tx.send(UiCommand::Shutdown);
                                break 'ui;
                            }
                            KeyCode::Char('d') if ctrl && ui.buf.is_empty() => {
                                let _ = cmd_tx.send(UiCommand::Shutdown);
                                break 'ui;
                            }
                            KeyCode::Esc => ui.show_shortcuts = false,
                            KeyCode::Char('u') if ctrl => {
                                ui.buf.drain(..ui.cursor_idx);
                                ui.cursor_idx = 0;
                            }
                            KeyCode::Char('a') if ctrl => ui.cursor_idx = 0,
                            KeyCode::Char('e') if ctrl => ui.cursor_idx = ui.buf.len(),
                            KeyCode::Char('w') if ctrl => {
                                while ui.cursor_idx > 0 && ui.buf[ui.cursor_idx - 1].is_whitespace()
                                {
                                    ui.cursor_idx -= 1;
                                    ui.buf.remove(ui.cursor_idx);
                                }
                                while ui.cursor_idx > 0
                                    && !ui.buf[ui.cursor_idx - 1].is_whitespace()
                                {
                                    ui.cursor_idx -= 1;
                                    ui.buf.remove(ui.cursor_idx);
                                }
                            }
                            KeyCode::Backspace => {
                                if ui.cursor_idx > 0 {
                                    ui.cursor_idx -= 1;
                                    ui.buf.remove(ui.cursor_idx);
                                }
                            }
                            KeyCode::Delete => {
                                if ui.cursor_idx < ui.buf.len() {
                                    ui.buf.remove(ui.cursor_idx);
                                }
                            }
                            KeyCode::Left => ui.cursor_idx = ui.cursor_idx.saturating_sub(1),
                            KeyCode::Right => {
                                if ui.cursor_idx < ui.buf.len() {
                                    ui.cursor_idx += 1;
                                }
                            }
                            KeyCode::Home => ui.cursor_idx = 0,
                            KeyCode::End => ui.cursor_idx = ui.buf.len(),
                            KeyCode::Enter => {
                                if ui
                                    .enter_debounce_at
                                    .is_none_or(|t| t.elapsed() >= Duration::from_millis(300))
                                {
                                    ui.enter_debounce_at = None;
                                    let submitted: String = ui.buf.drain(..).collect();
                                    ui.cursor_idx = 0;
                                    ui.show_shortcuts = false;
                                    if let Some(pend) = ui.active_pending.take() {
                                        let is_ask = pend.job_name == "ask_mac";
                                        if !is_ask && submitted.trim().is_empty() {
                                            ui.active_pending = Some(pend);
                                        } else {
                                            let parsed = parse_decision_input(&submitted, is_ask);
                                            ui.deciding_id = Some(pend.id.clone());
                                            let _ = cmd_tx.send(UiCommand::Decide {
                                                id: pend.id,
                                                input: parsed,
                                            });
                                        }
                                    } else {
                                        let trimmed = submitted.trim();
                                        if matches!(trimmed, "/drop" | "/clear") {
                                            let cleared = {
                                                let mut q =
                                                    shared_queue.lock().expect("queue lock");
                                                let n = q.len();
                                                q.clear();
                                                n
                                            };
                                            let noun = if cleared == 1 { "note" } else { "notes" };
                                            let msg = format!(
                                                "{} {}",
                                                paint("○", DIM, color),
                                                paint(
                                                    &format!("Cleared {cleared} queued {noun}"),
                                                    DIM,
                                                    color
                                                )
                                            );
                                            let _ = write_scrollback_block(
                                                &mut stdout,
                                                &mut composer,
                                                &msg,
                                            );
                                        } else if !trimmed.is_empty() {
                                            shared_queue
                                                .lock()
                                                .expect("queue lock")
                                                .push(trimmed.to_owned());
                                            let echoed = format!(
                                                "{} {} {}",
                                                paint("❯", GREEN, color),
                                                paint(&literal(trimmed), BOLD, color),
                                                paint("(queued for next tool call)", DIM, color)
                                            );
                                            let _ = write_scrollback_block(
                                                &mut stdout,
                                                &mut composer,
                                                &echoed,
                                            );
                                        }
                                    }
                                }
                            }
                            KeyCode::Char('?')
                                if !ctrl && ui.buf.is_empty() && ui.active_pending.is_none() =>
                            {
                                ui.show_shortcuts = !ui.show_shortcuts;
                            }
                            KeyCode::Char(ch) if !ctrl => {
                                ui.show_shortcuts = false;
                                ui.buf.insert(ui.cursor_idx, ch);
                                ui.cursor_idx += 1;
                            }
                            _ => {}
                        }
                        let _ = ui.redraw(&mut stdout, &mut composer, current_queued());
                    }
                    Event::Resize(_, _) => {
                        let _ = ui.redraw(&mut stdout, &mut composer, current_queued());
                    }
                    _ => {}
                }
            }
        }
    }

    let (cols, _) = terminal::size().unwrap_or((100, 24));
    let _ = composer.clear(&mut stdout, cols);
    drop(raw_guard);
    let _ = cmd_tx.send(UiCommand::Shutdown);
    match worker.join() {
        Ok(recovered_host) => match fatal_err {
            Some(err) => (recovered_host, Err(err)),
            None => (recovered_host, Ok(())),
        },
        Err(_) => std::process::exit(1),
    }
}

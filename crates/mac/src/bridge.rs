pub use crate::events::{
    compact_inline, describe_operation, format_delivered_notes, summarize_exec, summary_headline,
    ActivityEvent,
};
use crate::files::{self, ApplyOutcome, ReviewPlan, ASK_MAC_DONE_REPLY};
use crate::journal::Journal;
pub use crate::transport::{
    is_valid_https_origin, public_fs_error, resolve_origin, DeviceError, HttpTransport, Transport,
};
use crate::workspace;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zgy_protocol::{check_id, digest_str, normalize_worker, random_token, USER_MESSAGE_MAX_CHARS};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Debug, Clone)]
pub enum TuiNotice {
    Thought(String),
    GeminiMessage(String),
    UserMessage(String),
    Activity(ActivityEvent),
}

#[derive(Debug, Clone)]
pub struct PendingPrompt {
    pub id: String,
    pub job_name: String,
    pub summary: String,
    pub ask_message: Option<String>,
    pub worker: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HostView {
    pub workspace: Option<String>,
    pub live: bool,
    pub auto_approve: bool,
    pub host_command: bool,
    pub notices: Vec<TuiNotice>,
    pub pending: Option<PendingPrompt>,
    pub queued_count: usize,
}

pub struct DecideReply {
    pub view: HostView,
    pub expired: bool,
    pub event: ActivityEvent,
}

pub struct Host {
    pub app_dir: PathBuf,
    pub state: PersistedState,
    pub journal: Journal,
    pub transport: Box<dyn Transport>,
    pair_pending: Option<(String, String, String)>,
    token: Option<String>,
    pending: Option<(Value, String, Option<ReviewPlan>)>,
    last_noted_op: Option<String>,
    pub live: bool,
    pub auto_read: bool,
    pub auto_approve: bool,
    pub host_command: bool,
    pub notices: Vec<TuiNotice>,
    queued_messages: Arc<Mutex<Vec<String>>>,
}

impl Host {
    pub fn new(app_dir: PathBuf, transport: Box<dyn Transport>) -> Result<Self, String> {
        fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
        let state = fs::read_to_string(app_dir.join("relay.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let journal = Journal::open(&app_dir.join("operations.sqlite3"))?;
        Ok(Self {
            app_dir,
            state,
            journal,
            transport,
            pair_pending: None,
            token: None,
            pending: None,
            last_noted_op: None,
            live: false,
            auto_read: false,
            auto_approve: false,
            host_command: false,
            notices: Vec::new(),
            queued_messages: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn save_state(&self) -> Result<(), String> {
        let tmp = self
            .app_dir
            .join(format!(".relay-{}.tmp", random_token(12)));
        let data = serde_json::to_vec(&self.state).map_err(|e| e.to_string())?;
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&data).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, self.app_dir.join("relay.json")).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
    }

    pub fn shared_queue(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.queued_messages)
    }

    pub fn queue_user_message(&mut self, message: String) {
        let trimmed = message.trim();
        if !trimmed.is_empty() {
            self.notices
                .push(TuiNotice::UserMessage(trimmed.to_owned()));
            self.queued_messages
                .lock()
                .expect("queue lock")
                .push(trimmed.to_owned());
        }
    }

    pub fn drain_queued_user_messages(&self) -> Vec<String> {
        std::mem::take(&mut *self.queued_messages.lock().expect("queue lock"))
    }

    fn peek_combined_user_message(&self, inline_comment: Option<&str>) -> (Option<String>, usize) {
        let mut parts = self.queued_messages.lock().expect("queue lock").clone();
        let pre_queued = parts.len();
        if let Some(c) = inline_comment {
            let t = c.trim();
            if !t.is_empty() {
                parts.push(t.to_owned());
            }
        }
        if parts.is_empty() {
            (None, 0)
        } else {
            let combined = parts.join("\n");
            (
                Some(combined.chars().take(USER_MESSAGE_MAX_CHARS).collect()),
                pre_queued,
            )
        }
    }

    fn drop_queued_prefix(&self, count: usize) {
        if count > 0 {
            let mut q = self.queued_messages.lock().expect("queue lock");
            let end = count.min(q.len());
            q.drain(..end);
        }
    }

    fn api(&mut self, endpoint: &str, data: Value) -> Result<Value, DeviceError> {
        let origin = self
            .state
            .origin
            .clone()
            .ok_or_else(|| DeviceError::new(400, "Relay origin is not configured."))?;
        if self.token.is_none() {
            let tok = self
                .transport
                .keychain(&origin, None)
                .map_err(|e| DeviceError::new(401, e))?;
            self.token = Some(tok);
        }
        self.transport
            .post(&origin, endpoint, &data, self.token.as_deref())
    }

    pub fn view(&mut self) -> HostView {
        let notices = std::mem::take(&mut self.notices);
        let pending = self.pending.as_ref().map(|(job, summary, _)| {
            let job_name = job
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let ask_message = if job_name == "ask_mac" {
                job.pointer("/arguments/message")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            };
            let worker = if job_name == "ask_mac" {
                None
            } else {
                normalize_worker(job.pointer("/arguments/worker").and_then(Value::as_str))
                    .map(str::to_owned)
            };
            PendingPrompt {
                id: job["operation_id"].as_str().unwrap_or_default().to_owned(),
                job_name,
                summary: summary.clone(),
                ask_message,
                worker,
            }
        });
        let queued_count = self.queued_messages.lock().expect("queue lock").len();
        HostView {
            workspace: self.state.workspace.clone(),
            live: self.live,
            auto_approve: self.auto_approve,
            host_command: self.host_command,
            notices,
            pending,
            queued_count,
        }
    }

    pub fn recover_state(&mut self) -> Result<HostView, DeviceError> {
        if let Some(ws) = self.state.workspace.clone() {
            if !self.live {
                let status = self.api("status", json!({}))?;
                if status.get("workspace").and_then(Value::as_str) == Some(ws.as_str()) {
                    self.poll_once(true)?;
                }
            }
        }
        Ok(self.view())
    }

    pub fn start_pair(&mut self, origin: &str, label: &str) -> Result<(String, String), String> {
        if self.state.workspace.is_some() {
            return Err("End the active session first.".into());
        }
        let clean_origin = origin.trim().trim_end_matches('/').to_owned();
        if !is_valid_https_origin(&clean_origin) {
            return Err("Specify a bare HTTPS relay origin URL.".into());
        }
        let secret = random_token(40);
        let reply = self
            .transport
            .post(
                &clean_origin,
                "pair",
                &json!({
                    "label": label,
                    "challenge": digest_str(&secret),
                }),
                None,
            )
            .map_err(|e| e.to_string())?;
        let ident = check_id(reply.get("pair").and_then(Value::as_str))
            .map_err(|_| "Invalid pairing ID.".to_owned())?;
        let code = reply
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let url = format!("{clean_origin}/pair/{ident}");
        self.pair_pending = Some((clean_origin, ident, secret));
        Ok((url, code))
    }

    pub fn finish_pair(&mut self) -> Result<(), String> {
        let Some((origin, ident, secret)) = self.pair_pending.take() else {
            return Err("Start pairing first.".into());
        };
        self.transport
            .post(
                &origin,
                "exchange",
                &json!({"pair": ident, "secret": secret}),
                None,
            )
            .map_err(|e| e.to_string())?;
        let tok = self
            .transport
            .keychain(&origin, Some(&format!("device_{secret}")))?;
        self.token = Some(tok);
        self.state = PersistedState {
            origin: Some(origin),
            ..Default::default()
        };
        self.save_state()
    }

    pub fn start_session(
        &mut self,
        mode: &str,
        auto_approve: bool,
        auto_read: bool,
        host_command: bool,
    ) -> Result<String, String> {
        if self.state.workspace.is_some() {
            return Err("End the active session first.".into());
        }
        if !matches!(mode, "probe" | "project") {
            return Err("Invalid session mode.".into());
        }
        let (_fd, path_str, root_tok) =
            workspace::root(&self.app_dir).map_err(|e| public_fs_error(&e))?;
        let enable_cmd = mode == "project" && host_command;
        let enable_auto = mode == "project" && auto_approve;
        let ws = random_token(24);
        self.state.workspace = Some(ws.clone());
        self.state.root = Some(root_tok);
        self.state.mode = Some(mode.to_owned());
        self.save_state()?;

        let label = if mode == "project" {
            Path::new(&path_str)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "project".into())
        } else {
            "probe".into()
        };

        self.api(
            "start",
            json!({
                "workspace": ws,
                "label": label,
                "mode": mode,
                "host_command": enable_cmd,
                "auto_approve": enable_auto,
            }),
        )
        .map_err(|e| e.to_string())?;

        self.live = true;
        self.auto_approve = enable_auto;
        self.auto_read = mode == "project" && (enable_auto || auto_read);
        self.host_command = enable_cmd;
        crate::worktree::cleanup_worktrees(&self.app_dir, Some(&path_str));
        self.notices.clear();
        Ok(ws)
    }

    pub fn stop_session(&mut self) -> Result<(), DeviceError> {
        if let Some(ws) = self.state.workspace.clone() {
            let status = self.api("status", json!({}))?;
            if status.get("workspace").and_then(Value::as_str) == Some(ws.as_str()) {
                self.api("stop", json!({"workspace": ws}))?;
            }
        }
        self.state.workspace = None;
        self.state.root = None;
        self.state.mode = None;
        let _ = self.save_state();
        self.live = false;
        self.auto_read = false;
        self.auto_approve = false;
        self.host_command = false;
        let main_path = workspace::root(&self.app_dir).ok().map(|(_, p, _)| p);
        crate::worktree::cleanup_worktrees(&self.app_dir, main_path.as_deref());
        self.pending = None;
        self.notices.clear();
        Ok(())
    }

    pub fn poll(&mut self) -> Result<HostView, DeviceError> {
        if self.live {
            self.poll_once(false)?;
        }
        Ok(self.view())
    }

    fn finish_remote(&mut self, outcome: &Value) -> Result<(), DeviceError> {
        self.api("finish", outcome.clone())?;
        if let Some(op_id) = outcome.get("operation_id").and_then(Value::as_str) {
            let _ = self.journal.acknowledge(op_id);
        }
        Ok(())
    }

    fn poll_once(&mut self, recover_only: bool) -> Result<(), DeviceError> {
        let Some(ws) = self.state.workspace.clone() else {
            return Ok(());
        };
        let polled = self.api(
            "poll",
            json!({"workspace": ws, "wait": !recover_only && self.pending.is_none()}),
        )?;
        let Some(job) = polled.get("job").filter(|v| !v.is_null()).cloned() else {
            self.pending = None;
            return Ok(());
        };

        let ident = job["operation_id"].as_str().unwrap_or_default().to_owned();
        if self.pending.as_ref().is_some_and(|(j, _, _)| {
            j.get("operation_id").and_then(Value::as_str) != Some(ident.as_str())
        }) {
            self.pending = None;
        }
        let lease = job["lease"].as_str().unwrap_or_default().to_owned();
        let info = json!({
            "workspace": ws,
            "operation_id": ident,
            "lease": lease,
        });

        let (stage, previous) = self
            .journal
            .previous(&ident)
            .map_err(|e| DeviceError::new(500, e))?;
        if let Some(prev_outcome) = previous {
            self.pending = None;
            self.finish_remote(&prev_outcome)?;
            return Ok(());
        }
        if job.get("status").and_then(Value::as_str) == Some("running") {
            self.pending = None;
            let mut out = info;
            out["status"] = json!("unknown");
            out["result"] =
                json!("Could not verify execution outcome; inspect local state before continuing.");
            self.finish_remote(&out)?;
            return Ok(());
        }
        if let Some(st) = stage {
            self.pending = None;
            let mut out = info;
            out["status"] = json!(if st == "denied" { "denied" } else { "failed" });
            out["result"] = json!("Closed interrupted operation.");
            self.finish_remote(&out)?;
            return Ok(());
        }
        if recover_only {
            return Ok(());
        }
        if let Some((pending_job, _, _)) = self.pending.as_mut() {
            if pending_job.get("operation_id").and_then(Value::as_str) == Some(ident.as_str()) {
                *pending_job = job;
                return Ok(());
            }
        }

        if self.last_noted_op.as_deref() != Some(&ident) {
            self.last_noted_op = Some(ident.clone());
            if let Some(note) = job
                .pointer("/arguments/note")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let w_opt =
                    normalize_worker(job.pointer("/arguments/worker").and_then(Value::as_str));
                let tagged = match w_opt {
                    Some(w) => format!("[{w}] {note}"),
                    None => note.to_owned(),
                };
                self.notices.push(TuiNotice::Thought(tagged));
            }
        }

        let job_name = job.get("name").and_then(Value::as_str).unwrap_or_default();
        let prep_result: Result<(String, Option<ReviewPlan>), String> = (|| {
            if self.state.mode.as_deref() == Some("probe") && job_name != "probe" {
                return Err("Session is in probe-only mode.".into());
            }
            if job_name == "propose_command" && !self.host_command {
                return Err("Host command execution is disabled for this session.".into());
            }
            if job_name == "probe" {
                return Ok((
                    "Generate a verification token on this Mac and return it to Gemini.".into(),
                    None,
                ));
            }
            let args = job.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (summary, plan) =
                files::review_job(&self.app_dir, job_name, &args, self.state.root.as_deref())
                    .map_err(|e| public_fs_error(&e))?;
            Ok((summary, Some(plan)))
        })();

        let (summary, plan_opt) = match prep_result {
            Ok(pair) => pair,
            Err(err_msg) => {
                let mut out = info;
                out["status"] = json!("failed");
                out["result"] = json!(err_msg);
                let (um_opt, delivered) = self.peek_combined_user_message(None);
                if let Some(um) = um_opt {
                    out["user_message"] = json!(um);
                }
                match self.finish_remote(&out) {
                    Ok(()) => self.drop_queued_prefix(delivered),
                    Err(e) if e.status == 409 => return Ok(()),
                    Err(e) => return Err(e),
                }
                let mut ev = describe_operation(&job, None, "failed", &err_msg);
                if let Some(line) = format_delivered_notes(delivered, ev.worker.as_deref()) {
                    ev.sublines.push(line);
                }
                self.notices.push(TuiNotice::Activity(ev));
                return Ok(());
            }
        };

        if job_name == "ask_mac" {
            if let Some(msg) = job.pointer("/arguments/message").and_then(Value::as_str) {
                self.notices.push(TuiNotice::GeminiMessage(msg.to_owned()));
            }
        }

        let req_approval = job
            .pointer("/arguments/require_approval")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let needs_approval = matches!(job_name, "probe" | "ask_mac")
            || req_approval
            || plan_opt.as_ref().is_some_and(|p| p.sensitive)
            || !(self.auto_approve
                || self.auto_read && matches!(job_name, "list_files" | "read_file" | "read_files"));

        self.pending = Some((job.clone(), summary, plan_opt));

        if !needs_approval {
            let (accepted, ev) = self.execute_decision(true, None)?;
            if accepted {
                self.notices.push(TuiNotice::Activity(ev));
            }
        }
        Ok(())
    }

    pub fn respond_pending(
        &mut self,
        id: &str,
        allowed: bool,
        comment: Option<&str>,
    ) -> Result<DecideReply, DeviceError> {
        let matches_pending = self
            .pending
            .as_ref()
            .is_some_and(|(j, _, _)| j.get("operation_id").and_then(Value::as_str) == Some(id));
        if !self.live || !matches_pending {
            return Err(DeviceError::new(
                400,
                "Pending operation changed or expired.",
            ));
        }
        if let Some(c) = comment.map(str::trim).filter(|s| !s.is_empty()) {
            self.notices.push(TuiNotice::UserMessage(c.to_owned()));
        }
        let (accepted, event) = self.execute_decision(allowed, comment)?;
        Ok(DecideReply {
            view: self.view(),
            expired: !accepted,
            event,
        })
    }

    fn execute_decision(
        &mut self,
        allowed: bool,
        comment: Option<&str>,
    ) -> Result<(bool, ActivityEvent), DeviceError> {
        let (job, _, plan_opt) = self
            .pending
            .take()
            .ok_or_else(|| DeviceError::new(400, "No pending operation."))?;
        let ws = self.state.workspace.clone().unwrap_or_default();
        let op_id = job["operation_id"].as_str().unwrap_or_default().to_owned();
        let lease = job["lease"].as_str().unwrap_or_default().to_owned();
        let job_name = job
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        let info = json!({
            "workspace": ws,
            "operation_id": op_id,
            "lease": lease,
        });

        self.journal
            .decision(&job, &info, allowed)
            .map_err(|e| DeviceError::new(500, e))?;

        if !allowed {
            let clean_reason = comment.map(str::trim).filter(|s| !s.is_empty());
            let denial_msg = match clean_reason {
                Some(r) => format!("Denied on Mac: {r}"),
                None => "Denied on Mac.".into(),
            };
            let mut outcome = info;
            outcome["status"] = json!("denied");
            outcome["result"] = json!(denial_msg);
            let (um_opt, delivered) = self.peek_combined_user_message(clean_reason);
            if let Some(um) = um_opt {
                outcome["user_message"] = json!(um);
            }
            self.journal
                .complete(&outcome)
                .map_err(|e| DeviceError::new(500, e))?;
            match self.finish_remote(&outcome) {
                Ok(()) => self.drop_queued_prefix(delivered),
                Err(err) if err.status == 409 => {
                    let _ = self.journal.acknowledge(&op_id);
                    return Ok((
                        false,
                        describe_operation(&job, plan_opt.as_ref(), "expired", ""),
                    ));
                }
                Err(err) => {
                    self.drop_queued_prefix(delivered);
                    return Err(err);
                }
            }
            let mut ev = describe_operation(&job, plan_opt.as_ref(), "denied", &denial_msg);
            if let Some(line) = format_delivered_notes(delivered, ev.worker.as_deref()) {
                ev.sublines.push(line);
            }
            return Ok((true, ev));
        }

        match self.api("begin", info.clone()) {
            Ok(_) => {}
            Err(err) if err.status == 409 => {
                let _ = self.journal.acknowledge(&op_id);
                return Ok((
                    false,
                    describe_operation(&job, plan_opt.as_ref(), "expired", ""),
                ));
            }
            Err(err) => return Err(err),
        }

        self.journal
            .started(&op_id)
            .map_err(|e| DeviceError::new(500, e))?;

        let (status, result_str) = if job_name == "probe" {
            let val = format!("mac-probe-{}", &digest_str(&random_token(16))[..24]);
            ("succeeded".to_owned(), val)
        } else if job_name == "ask_mac" {
            let reply_txt = comment
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "/done")
                .map(str::to_owned)
                .unwrap_or_else(|| ASK_MAC_DONE_REPLY.into());
            ("succeeded".to_owned(), reply_txt)
        } else if let Some(ref plan) = plan_opt {
            match files::apply_review_outcome(&self.app_dir, plan) {
                Ok(ApplyOutcome::Execution { exit_code, output }) => {
                    let st = if exit_code == 0 {
                        "succeeded"
                    } else {
                        "failed"
                    };
                    (st.to_owned(), output)
                }
                Ok(ApplyOutcome::Text(raw_res)) => ("succeeded".to_owned(), raw_res),
                Err(fs_err) => ("failed".to_owned(), public_fs_error(&fs_err)),
            }
        } else {
            ("failed".to_owned(), "Missing execution plan.".into())
        };

        let inline_msg = if job_name == "ask_mac" { None } else { comment };
        let mut outcome = info;
        outcome["status"] = json!(status);
        outcome["result"] = json!(result_str);
        let (um_opt, delivered) = self.peek_combined_user_message(inline_msg);
        if let Some(um) = um_opt {
            outcome["user_message"] = json!(um);
        }

        self.journal
            .complete(&outcome)
            .map_err(|e| DeviceError::new(500, e))?;
        self.drop_queued_prefix(delivered);
        match self.finish_remote(&outcome) {
            Ok(()) => {}
            Err(err) if err.status == 409 => {
                let _ = self.journal.acknowledge(&op_id);
                return Ok((
                    false,
                    describe_operation(&job, plan_opt.as_ref(), "expired", ""),
                ));
            }
            Err(err) => return Err(err),
        }
        let mut ev = describe_operation(&job, plan_opt.as_ref(), &status, &result_str);
        if let Some(line) = format_delivered_notes(delivered, ev.worker.as_deref()) {
            ev.sublines.push(line);
        }
        Ok((true, ev))
    }
}

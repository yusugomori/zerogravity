use crate::store::Transaction;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zgy_protocol::{
    canonical_json, check_id, digest_str, normalize_worker, uid, workspace_limits, JobStatus,
    Problem, APP_BIN, COMMAND_TIMEOUT_MAX, FINISH_RESULT_LIMIT, MAX_WORKERS, SESSION_TTL_SECONDS,
    USER_MESSAGE_MAX_CHARS,
};

pub const ACTIVE_KEY: &str = "active";

fn parse_status(job: &Value) -> JobStatus {
    job.get("status")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or(JobStatus::Unknown)
}

pub fn view(job: &Value) -> Value {
    let mut out = json!({
        "operation_id": job.get("operation_id").cloned().unwrap_or(Value::Null),
        "workspace": job.get("workspace").cloned().unwrap_or(Value::Null),
        "status": job.get("status").cloned().unwrap_or(Value::Null),
    });
    if parse_status(job) == JobStatus::AwaitingApproval {
        let message = match job.get("name").and_then(Value::as_str) {
            Some("ask_mac" | "probe") => "Waiting for operator input in the Mac TUI.",
            _ => "Waiting for [y/n/q] approval in the Mac TUI.",
        };
        out["message"] = json!(message);
    }
    if let Some(res) = job.get("result") {
        out["result"] = res.clone();
    }
    if let Some(msg) = job.get("user_message") {
        if msg.as_str().is_some_and(|s| !s.is_empty()) {
            out["user_message"] = msg.clone();
        }
    }
    out
}

pub fn reconcile(tx: &mut Transaction<'_>, mut job: Value) -> Value {
    let status = parse_status(&job);
    let deadline = job.get("deadline").and_then(Value::as_f64).unwrap_or(0.0);
    if !status.is_terminal() && tx.now() >= deadline {
        let next = if status == JobStatus::Running {
            JobStatus::Unknown
        } else {
            JobStatus::Expired
        };
        if let Some(obj) = job.as_object_mut() {
            obj.insert("status".into(), json!(next.as_str()));
            if next == JobStatus::Expired
                && obj
                    .get("result")
                    .is_none_or(|v| v.is_null() || v.as_str().is_some_and(str::is_empty))
            {
                let reason = if status == JobStatus::AwaitingApproval {
                    "Approval timed out after 300s in the Mac TUI."
                } else {
                    "Expired after 30m in queue before Mac execution."
                };
                obj.insert("result".into(), json!(reason));
            }
            obj.remove("arguments");
        }
        if let Some(op) = job.get("operation_id").and_then(Value::as_str) {
            tx.put(format!("job-{op}"), job.clone());
        }
    }
    job
}

fn active_queue(active: &Value) -> Vec<String> {
    if let Some(arr) = active.get("queue").and_then(Value::as_array) {
        return arr
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    active
        .get("job")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_owned()])
        .unwrap_or_default()
}

fn active_lanes(active: &Value) -> Map<String, Value> {
    if let Some(map) = active.get("lanes").and_then(Value::as_object) {
        return map.clone();
    }
    let mut map = Map::new();
    if let Some(op) = active
        .get("job")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        map.insert("main".into(), json!(op));
    }
    map
}

fn sync_active_queue(active: &mut Value, queue: &[String]) {
    if let Some(obj) = active.as_object_mut() {
        let head = queue
            .first()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null);
        obj.insert("job".into(), head);
        obj.insert("queue".into(), json!(queue));
    }
}

fn has_live_leased_job(tx: &mut Transaction<'_>, queue: &[String]) -> Result<bool, Problem> {
    let now = tx.now();
    for op_id in queue {
        if let Some(job) = tx.get(&format!("job-{op_id}"))? {
            let status = parse_status(&job);
            let deadline = job.get("deadline").and_then(Value::as_f64).unwrap_or(0.0);
            if matches!(status, JobStatus::Running | JobStatus::AwaitingApproval) && now < deadline
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn inspect_op(tx: &mut Transaction<'_>, op_id: &str) -> Result<Option<Value>, Problem> {
    if let Some(raw) = tx.get(&format!("job-{op_id}"))? {
        return Ok(Some(reconcile(tx, raw)));
    }
    if let Some(mut audit) = tx.get(&format!("audit-{op_id}"))? {
        if audit.get("status").and_then(Value::as_str) == Some("running") {
            if let Some(obj) = audit.as_object_mut() {
                obj.insert("status".into(), json!("unknown"));
                obj.insert("updated".into(), json!(tx.now()));
            }
            tx.put(format!("audit-{op_id}"), audit);
        }
    }
    Ok(None)
}

fn prune_active_queue(
    tx: &mut Transaction<'_>,
    queue: &[String],
) -> Result<(Vec<String>, Option<Value>), Problem> {
    let mut next_queue = Vec::new();
    let mut head_job = None;
    for op_id in queue {
        if let Some(job) = inspect_op(tx, op_id)? {
            if !parse_status(&job).is_terminal() {
                if head_job.is_none() {
                    head_job = Some(job);
                }
                next_queue.push(op_id.clone());
            }
        }
    }
    Ok((next_queue, head_job))
}

pub fn owned_workspace(
    tx: &mut Transaction<'_>,
    owner: &str,
    workspace: &str,
) -> Result<Value, Problem> {
    let current = tx
        .get(ACTIVE_KEY)?
        .ok_or_else(|| Problem::new("Workspace inactive or changed", 409))?;
    if current.get("owner").and_then(Value::as_str) != Some(owner)
        || current.get("workspace").and_then(Value::as_str) != Some(workspace)
    {
        return Err(Problem::new("Workspace inactive or changed", 409));
    }
    Ok(current)
}

pub fn device_identity(tx: &mut Transaction<'_>, secret: &str) -> Result<Value, Problem> {
    let token_doc = tx
        .get(&format!("device-token-{}", digest_str(secret)))?
        .ok_or_else(|| Problem::new("Device authentication required", 401))?;
    let dev_id = token_doc
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::new("Device authentication required", 401))?;
    let record = tx
        .get(&format!("device-{dev_id}"))?
        .ok_or_else(|| Problem::new("Device disabled", 403))?;
    let account = tx
        .get("owner")?
        .ok_or_else(|| Problem::new("Device disabled", 403))?;
    if record.get("revoked").and_then(Value::as_bool) == Some(true)
        || account.get("disabled").and_then(Value::as_bool) == Some(true)
        || account.get("sub") != record.get("owner")
    {
        return Err(Problem::new("Device disabled", 403));
    }
    Ok(record)
}

pub fn activate(
    tx: &mut Transaction<'_>,
    device: &Value,
    workspace: &str,
    label: Option<&str>,
    mode: Option<&str>,
    host_command: Option<&Value>,
    auto_approve: Option<&Value>,
) -> Result<Value, Problem> {
    let mode = match mode {
        Some(m @ ("probe" | "project")) => m,
        _ => return Err(Problem::bad_request("Invalid workspace")),
    };
    let label = match label {
        Some(l) if (1..=100).contains(&l.chars().count()) => l,
        _ => return Err(Problem::bad_request("Invalid workspace")),
    };
    let host_cmd = match host_command {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| Problem::bad_request("Invalid workspace"))?,
    };
    let auto_app = match auto_approve {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| Problem::bad_request("Invalid workspace"))?,
    };
    let ws = check_id(Some(workspace))?;
    if let Some(active) = tx.get(ACTIVE_KEY)? {
        if let Some(existing_ws) = active
            .get("workspace")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if active.get("device") == device.get("id") && existing_ws == ws {
                return Ok(json!({"workspace": ws}));
            }
            return Err(Problem::new(
                "Close the active workspace first (or end it in owner settings)",
                409,
            ));
        }
    }
    let now = tx.now();
    tx.put(
        ACTIVE_KEY,
        json!({
            "workspace": ws,
            "device": device["id"],
            "owner": device["owner"],
            "label": label,
            "mode": mode,
            "host_command": mode == "project" && host_cmd,
            "auto_approve": mode == "project" && auto_app,
            "device_label": device["label"],
            "job": null,
            "queue": [],
            "lanes": {},
            "count": 0,
            "last_seen": now,
            "expires": now + SESSION_TTL_SECONDS,
        }),
    );
    Ok(json!({"workspace": ws}))
}

pub fn stop(tx: &mut Transaction<'_>, active: &Value) -> Result<(), Problem> {
    for op_id in active_queue(active) {
        let Some(raw) = tx.get(&format!("job-{op_id}"))? else {
            continue;
        };
        let mut job = reconcile(tx, raw);
        let st = parse_status(&job);
        if st == JobStatus::Running {
            return Err(Problem::new(
                "Operation running; wait for completion or unknown status",
                409,
            ));
        }
        if !st.is_terminal() {
            if let Some(obj) = job.as_object_mut() {
                obj.insert("status".into(), json!("expired"));
                obj.remove("arguments");
            }
            tx.put(format!("job-{op_id}"), job);
        }
    }
    tx.put(ACTIVE_KEY, json!({}));
    Ok(())
}

pub fn revoke_active(tx: &mut Transaction<'_>, active: &Value) -> Result<(), Problem> {
    for op_id in active_queue(active) {
        let Some(raw) = tx.get(&format!("job-{op_id}"))? else {
            continue;
        };
        let mut job = reconcile(tx, raw);
        let st = parse_status(&job);
        if st == JobStatus::Running {
            if let Some(obj) = job.as_object_mut() {
                obj.insert("status".into(), json!("unknown"));
                obj.remove("arguments");
            }
            tx.put(format!("job-{op_id}"), job);
        } else if !st.is_terminal() {
            if let Some(obj) = job.as_object_mut() {
                obj.insert("status".into(), json!("expired"));
                obj.remove("arguments");
            }
            tx.put(format!("job-{op_id}"), job);
        }
    }
    tx.put(ACTIVE_KEY, json!({}));
    Ok(())
}

pub fn call(
    tx: &mut Transaction<'_>,
    owner: &str,
    name: &str,
    args: &Value,
) -> Result<Value, Problem> {
    if name == "current_workspace" {
        let Some(active) = tx.get(ACTIVE_KEY)? else {
            return Ok(json!({
                "online": false,
                "message": format!("Run {APP_BIN} . in the desired directory on the Mac.")
            }));
        };
        if active.get("owner").and_then(Value::as_str) != Some(owner)
            || active
                .get("workspace")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        {
            return Ok(json!({
                "online": false,
                "message": format!("Run {APP_BIN} . in the desired directory on the Mac.")
            }));
        };
        let last_seen = active
            .get("last_seen")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let online =
            tx.now() - last_seen < 45.0 || has_live_leased_job(tx, &active_queue(&active))?;
        return Ok(json!({
            "workspace": active["workspace"],
            "label": active["label"],
            "mode": active["mode"],
            "device_label": active["device_label"],
            "auto_approve": active.get("auto_approve").and_then(Value::as_bool).unwrap_or(false),
            "host_command": active.get("host_command").and_then(Value::as_bool).unwrap_or(false),
            "online": online,
            "limits": workspace_limits(),
        }));
    }

    let ws_arg = args
        .get("workspace")
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::bad_request("Missing workspace"))?;
    let active = owned_workspace(tx, owner, ws_arg)?;
    let ws = active["workspace"].as_str().unwrap_or_default().to_owned();

    if name == "get_operation" {
        let op_id = args
            .get("operation_id")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::bad_request("Missing operation_id"))?;
        let job = tx
            .get(&format!("job-{op_id}"))?
            .ok_or_else(|| Problem::new("Operation not found", 404))?;
        if job.get("workspace").and_then(Value::as_str) != Some(&ws)
            || job.get("owner").and_then(Value::as_str) != Some(owner)
        {
            return Err(Problem::new("Operation not found", 404));
        }
        let reconciled = reconcile(tx, job);
        return Ok(view(&reconciled));
    }

    if active.get("mode").and_then(Value::as_str) == Some("probe") && name != "probe" {
        return Err(Problem::new("Probe mode only", 403));
    }
    if name == "propose_command"
        && active.get("host_command").and_then(Value::as_bool) != Some(true)
    {
        return Err(Problem::new(
            "Host command execution is not enabled for this session",
            403,
        ));
    }

    let op_key = args
        .get("operation_key")
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::bad_request("Missing operation_key"))?;

    let worker_norm = normalize_worker(args.get("worker").and_then(Value::as_str));
    let lane = worker_norm.unwrap_or("main").to_owned();

    let mut fields = Map::new();
    if let Some(map) = args.as_object() {
        for (k, v) in map {
            if k != "workspace" && k != "operation_key" {
                fields.insert(k.clone(), v.clone());
            }
        }
    }
    if worker_norm.is_none() {
        fields.remove("worker");
    }
    let fields_val = Value::Object(fields);
    let fingerprint = digest_str(&canonical_json(&json!([name, fields_val])));
    let key = if let Some(w) = worker_norm {
        format!(
            "key-{}",
            digest_str(&canonical_json(&json!([owner, ws, w, op_key])))
        )
    } else {
        format!(
            "key-{}",
            digest_str(&canonical_json(&json!([owner, ws, op_key])))
        )
    };

    if let Some(existing) = tx.get(&key)? {
        if existing.get("fingerprint").and_then(Value::as_str) != Some(&fingerprint) {
            return Err(Problem::new(
                "Operation key reused for different input",
                409,
            ));
        }
        let prev_id = existing
            .get("operation_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let previous = tx
            .get(&format!("job-{prev_id}"))?
            .ok_or_else(|| Problem::new("Prior result expired; operation not repeated", 410))?;
        let reconciled = reconcile(tx, previous);
        return Ok(view(&reconciled));
    }

    let now = tx.now();
    let active_expires = active.get("expires").and_then(Value::as_f64).unwrap_or(0.0);
    let key_expires = active_expires.max(now + 3600.0);
    let mut lanes = active_lanes(&active);
    let queue_in = active_queue(&active);

    let mut checked = HashSet::new();
    for op_val in lanes.values() {
        if let Some(op_id) = op_val.as_str().filter(|s| !s.is_empty()) {
            checked.insert(op_id.to_owned());
            let _ = inspect_op(tx, op_id)?;
        }
    }
    for op_id in &queue_in {
        if checked.insert(op_id.clone()) {
            let _ = inspect_op(tx, op_id)?;
        }
    }

    if let Some(lane_op_id) = lanes
        .get(&lane)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Some(lane_job) = inspect_op(tx, lane_op_id)? {
            if !parse_status(&lane_job).is_terminal() {
                if lane_job.get("fingerprint").and_then(Value::as_str) == Some(&fingerprint) {
                    tx.put(
                        key,
                        json!({
                            "fingerprint": fingerprint,
                            "operation_id": lane_op_id,
                            "expires": key_expires,
                        }),
                    );
                    return Ok(view(&lane_job));
                }
                return Err(Problem::new(
                    format!("Another operation is pending; call get_operation for {lane_op_id}"),
                    409,
                ));
            }
        }
    }

    let (mut next_queue, _) = prune_active_queue(tx, &queue_in)?;
    if next_queue.len() > MAX_WORKERS {
        return Err(Problem::new("Too many concurrent worker operations", 429));
    }

    let last_seen = active
        .get("last_seen")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if now - last_seen > 45.0 && !has_live_leased_job(tx, &next_queue)? {
        return Err(Problem::new("Mac offline", 409));
    }
    let count = active.get("count").and_then(Value::as_u64).unwrap_or(0);

    let op = uid();
    let job = json!({
        "operation_id": op,
        "owner": owner,
        "workspace": ws,
        "device": active["device"],
        "name": name,
        "arguments": fields_val,
        "fingerprint": fingerprint,
        "status": "pending",
        "deadline": now + 1800.0,
        "expires": now + 3600.0,
    });
    tx.put(
        key,
        json!({
            "fingerprint": fingerprint,
            "operation_id": op,
            "expires": key_expires,
        }),
    );
    tx.put(format!("job-{op}"), job.clone());

    lanes.retain(|_, v| {
        v.as_str()
            .is_some_and(|id| next_queue.iter().any(|q| q == id))
    });
    next_queue.push(op.clone());
    lanes.insert(lane, json!(op));

    let mut updated_active = active;
    sync_active_queue(&mut updated_active, &next_queue);
    if let Some(obj) = updated_active.as_object_mut() {
        obj.insert("count".into(), json!(count.saturating_add(1)));
        obj.insert("lanes".into(), Value::Object(lanes));
    }
    tx.put(ACTIVE_KEY, updated_active);
    Ok(view(&job))
}

pub fn device_call(
    tx: &mut Transaction<'_>,
    device: &Value,
    action: &str,
    data: &Value,
) -> Result<Value, Problem> {
    if action == "status" {
        let active = tx.get(ACTIVE_KEY)?.unwrap_or_else(|| json!({}));
        let ws = if active.get("device") == device.get("id") {
            active.get("workspace").cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        return Ok(json!({"workspace": ws}));
    }

    let ws = check_id(data.get("workspace").and_then(Value::as_str))?;
    if action == "start" {
        return activate(
            tx,
            device,
            &ws,
            data.get("label").and_then(Value::as_str),
            data.get("mode").and_then(Value::as_str),
            data.get("host_command"),
            data.get("auto_approve"),
        );
    }

    let owner = device
        .get("owner")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let active = owned_workspace(tx, owner, &ws)?;
    if active.get("device") != device.get("id") {
        return Err(Problem::new("Wrong device", 403));
    }

    if action == "stop" {
        stop(tx, &active)?;
        return Ok(json!({"stopped": true}));
    }

    let queue_in = active_queue(&active);

    if action == "poll" {
        let now = tx.now();
        let last_seen = active
            .get("last_seen")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let mut next_queue = Vec::new();
        let mut head_job: Option<Value> = None;
        for op_id in &queue_in {
            let Some(raw) = tx.get(&format!("job-{op_id}"))? else {
                continue;
            };
            let reconciled = reconcile(tx, raw);
            if !parse_status(&reconciled).is_terminal() {
                if head_job.is_none() {
                    head_job = Some(reconciled);
                }
                next_queue.push(op_id.clone());
            }
        }

        if now - last_seen > 10.0 || next_queue != queue_in {
            let mut next_active = active.clone();
            sync_active_queue(&mut next_active, &next_queue);
            if let Some(obj) = next_active.as_object_mut() {
                if now - last_seen > 10.0 {
                    obj.insert("last_seen".into(), json!(now));
                    obj.insert("expires".into(), json!(now + SESSION_TTL_SECONDS));
                }
            }
            tx.put(ACTIVE_KEY, next_active);
        }

        let Some(mut job) = head_job else {
            return Ok(json!({"job": null}));
        };
        let st = parse_status(&job);
        if st == JobStatus::Pending {
            let lease = uid();
            if let Some(obj) = job.as_object_mut() {
                obj.insert("status".into(), json!("awaiting_approval"));
                obj.insert("lease".into(), json!(lease));
                obj.insert("deadline".into(), json!(now + 300.0));
            }
            if let Some(op_id) = job.get("operation_id").and_then(Value::as_str) {
                tx.put(format!("job-{op_id}"), job.clone());
            }
        }
        return Ok(json!({
            "job": {
                "operation_id": job["operation_id"],
                "name": job["name"],
                "arguments": job.get("arguments").cloned().unwrap_or_else(|| json!({})),
                "status": job["status"],
                "lease": job["lease"],
                "deadline": job["deadline"],
            }
        }));
    }

    let op = check_id(data.get("operation_id").and_then(Value::as_str))?;
    let Some(raw_job) = tx.get(&format!("job-{op}"))? else {
        return Err(Problem::new("Stale operation", 409));
    };
    let expected_lease = raw_job.get("lease").and_then(Value::as_str).unwrap_or("-");
    let given_lease = data.get("lease").and_then(Value::as_str).unwrap_or("");
    let lease_matches: bool = expected_lease
        .as_bytes()
        .ct_eq(given_lease.as_bytes())
        .into();

    let mut non_term_queue = Vec::new();
    for q_id in &queue_in {
        if q_id == &op {
            non_term_queue.push(q_id.clone());
            continue;
        }
        if let Some(rj) = tx.get(&format!("job-{q_id}"))? {
            let rec = reconcile(tx, rj);
            if !parse_status(&rec).is_terminal() {
                non_term_queue.push(q_id.clone());
            }
        }
    }
    let is_head = non_term_queue.first().map(String::as_str) == Some(op.as_str())
        || active.get("job").and_then(Value::as_str) == Some(op.as_str());

    if !is_head || raw_job.get("workspace").and_then(Value::as_str) != Some(&ws) || !lease_matches {
        return Err(Problem::new("Stale operation", 409));
    }

    let mut job = reconcile(tx, raw_job);
    let current_status = parse_status(&job);
    let now = tx.now();

    if action == "begin" && current_status == JobStatus::AwaitingApproval {
        if let Some(obj) = job.as_object_mut() {
            obj.insert("status".into(), json!("running"));
            obj.insert(
                "deadline".into(),
                json!(now + (COMMAND_TIMEOUT_MAX as f64) + 60.0),
            );
        }
        let mut next_active = active;
        if let Some(obj) = next_active.as_object_mut() {
            obj.insert("last_seen".into(), json!(now));
            obj.insert("expires".into(), json!(now + SESSION_TTL_SECONDS));
        }
        tx.put(ACTIVE_KEY, next_active);
    } else if action == "finish" {
        let status_str = data
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::bad_request("Invalid outcome"))?;
        if !matches!(status_str, "failed" | "denied" | "succeeded" | "unknown") {
            return Err(Problem::bad_request("Invalid outcome"));
        }
        let result_str = data
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::bad_request("Invalid outcome"))?;
        if result_str.len() > FINISH_RESULT_LIMIT {
            return Err(Problem::bad_request("Invalid outcome"));
        }
        let user_msg = match data.get("user_message") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| Problem::bad_request("Invalid user_message"))?;
                if s.chars().count() > USER_MESSAGE_MAX_CHARS {
                    return Err(Problem::bad_request("Invalid user_message"));
                }
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            }
        };

        if current_status.is_terminal() {
            let same_msg = job
                .get("user_message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                == user_msg.as_deref();
            if job.get("status").and_then(Value::as_str) == Some(status_str)
                && job.get("result").and_then(Value::as_str) == Some(result_str)
                && same_msg
            {
                let mut next_active = active;
                if let Some(obj) = next_active.as_object_mut() {
                    obj.insert("last_seen".into(), json!(now));
                    obj.insert("expires".into(), json!(now + SESSION_TTL_SECONDS));
                }
                tx.put(ACTIVE_KEY, next_active);
                return Ok(json!({"accepted": true}));
            }
            return Err(Problem::new("Operation already closed", 409));
        }

        if current_status != JobStatus::Running && !matches!(status_str, "denied" | "failed") {
            return Err(Problem::new("Execution not started", 409));
        }

        if let Some(obj) = job.as_object_mut() {
            obj.insert("status".into(), json!(status_str));
            obj.insert("result".into(), json!(result_str));
            obj.insert("expires".into(), json!(now + 3600.0));
            obj.remove("arguments");
            if let Some(msg) = user_msg {
                obj.insert("user_message".into(), json!(msg));
            }
        }

        let remaining: Vec<String> = non_term_queue.into_iter().filter(|id| id != &op).collect();
        let mut next_active = active;
        sync_active_queue(&mut next_active, &remaining);
        if let Some(obj) = next_active.as_object_mut() {
            obj.insert("last_seen".into(), json!(now));
            obj.insert("expires".into(), json!(now + SESSION_TTL_SECONDS));
        }
        tx.put(ACTIVE_KEY, next_active);
    } else {
        return Err(Problem::new("Operation cannot transition", 409));
    }

    tx.put(format!("job-{op}"), job);
    Ok(json!({"accepted": true}))
}

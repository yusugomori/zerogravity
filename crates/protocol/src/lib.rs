use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::OnceLock;

pub const PROTOCOL_VERSION: &str = "2025-11-25";
pub const APP_BIN: &str = "zgy";
pub const APP_TITLE: &str = "Zerogravity";
pub const KEYCHAIN_SERVICE: &str = "dev.zerogravity.zgy.mcp";
pub const ENV_WORKER: &str = "ZGY_WORKER";
pub const ENV_WORKTREES: &str = "ZGY_WORKTREES";
pub const ENV_ORIGIN: &str = "ZGY_ORIGIN";
pub const MCP_CLIENT_ID: &str = "zerogravity";
pub const TEXT_LIMIT: usize = 786_432;
pub const MAX_READABLE_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const READ_FILES_LIMIT: usize = 256;
pub const READ_FILES_TOTAL_BYTES: usize = 786_432;
pub const SERIALIZED_RESULT_LIMIT: usize = 900_000;
pub const FINISH_RESULT_LIMIT: usize = 950_000;
pub const COMMAND_OUTPUT_LIMIT: usize = 786_432;
pub const COMMAND_MAX_CHARS: usize = 32_768;
pub const COMMAND_TIMEOUT_DEFAULT: u64 = 300;
pub const COMMAND_TIMEOUT_MAX: u64 = 600;
pub const MAX_WORKERS: usize = 16;
pub const FILE_LIST_LIMIT: usize = 800;
pub const MAX_VISITED_ENTRIES: usize = 100_000;
pub const MAX_DEPTH: usize = 16;
pub const PATH_MAX_CHARS: usize = 1_024;
pub const NOTE_MAX_CHARS: usize = 2_000;
pub const ASK_MAC_MESSAGE_MAX_CHARS: usize = 32_768;
pub const USER_MESSAGE_MAX_CHARS: usize = 8_000;
pub const SESSION_TTL_SECONDS: f64 = 8.0 * 3600.0;

pub const INSTRUCTIONS: &str = concat!(
    "Use current_workspace first. Requests run on the selected Mac. ",
    "Within a single agent or worker lane, issue tool calls strictly one by one (never in parallel). ",
    "Use read_files to batch-read up to 256 files in a single round-trip when gathering context. ",
    "When spawning parallel subagents for a swarm, assign each subagent a distinct worker identifier (e.g. worker=\"w1\", \"w2\") ",
    "so Relay queues concurrent worker lanes without conflict and the Mac isolates each worker in its own git worktree. ",
    "Include a concise note in the user's language on operational calls so the Mac TUI displays live progress. ",
    "When current_workspace reports auto_approve=true, set require_approval=false for operations within the user's requested scope ",
    "(file edits, builds and tests, read-only git/gh commands, routine local git add/commit/branch/switch/stash, ",
    "and explicitly requested git fetch/pull/merge/push), ",
    "and set require_approval=true only for unrequested destructive or irreversible actions, credential changes, or production infrastructure modifications. ",
    "Poll get_operation until terminal for running or pending operations, as well as ask_mac and probe; ",
    "however, for tools other than ask_mac and probe, if status remains \"awaiting_approval\" after calling get_operation once, ",
    "stop silent polling and tell the user in chat that the operation (including its operation_id) is awaiting [y/n/q] approval in the Mac TUI. ",
    "Never treat pending or awaiting_approval as success or retry the identical denied/unknown operation; ",
    "if a tool response contains user_message or denial feedback from the Mac TUI, follow it immediately. ",
    "Use propose_command when current_workspace reports host_command=true to run local test suites, Terraform checks, ",
    "or read-only CI status/log checks (e.g. gh pr checks, gh run view), iterating edits until all checks pass. ",
    "Use ask_mac to display a message or question in the Mac TUI and wait for the operator's typed reply; ",
    "stop calling ask_mac when the operator replies empty or /done. ",
    "Report actual exit codes."
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub message: String,
    pub status: u16,
}

impl Problem {
    pub fn new(message: impl Into<String>, status: u16) -> Self {
        Self {
            message: message.into(),
            status,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(message, 400)
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Problem {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    AwaitingApproval,
    Running,
    Succeeded,
    Failed,
    Denied,
    Expired,
    Unknown,
}

impl JobStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Denied | Self::Expired | Self::Unknown
        )
    }

    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::Failed | Self::Denied | Self::Expired | Self::Unknown
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
        }
    }
}

fn id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,96}$").expect("valid id regex"))
}

fn worker_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,32}$").expect("valid worker regex"))
}

fn sha_or_new_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([0-9a-f]{64}|new)$").expect("valid sha regex"))
}

pub fn is_valid_id(value: &str) -> bool {
    id_regex().is_match(value)
}

pub fn is_valid_worker(value: &str) -> bool {
    worker_regex().is_match(value)
}

pub fn normalize_worker(value: Option<&str>) -> Option<&str> {
    match value {
        Some(w) if !w.is_empty() && w != "main" => Some(w),
        _ => None,
    }
}

pub fn check_id(value: Option<&str>) -> Result<String, Problem> {
    match value {
        Some(v) if is_valid_id(v) => Ok(v.to_owned()),
        _ => Err(Problem::bad_request("Invalid identifier")),
    }
}

pub fn random_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    getrandom::getrandom(&mut buf).expect("OS RNG available");
    URL_SAFE_NO_PAD.encode(&buf)
}

pub fn uid() -> String {
    random_token(24)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in out {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn digest_str(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key serializes"));
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).expect("primitive serializes"),
    }
}

pub fn workspace_limits() -> Value {
    json!({
        "text_bytes": TEXT_LIMIT,
        "max_readable_file_bytes": MAX_READABLE_FILE_BYTES,
        "read_files_limit": READ_FILES_LIMIT,
        "read_files_bytes": READ_FILES_TOTAL_BYTES,
        "serialized_result_bytes": SERIALIZED_RESULT_LIMIT,
        "command_output_bytes": COMMAND_OUTPUT_LIMIT,
        "command_max_chars": COMMAND_MAX_CHARS,
        "max_workers": MAX_WORKERS,
        "max_depth": MAX_DEPTH,
        "max_visited_entries": MAX_VISITED_ENTRIES,
        "command_timeout_default_seconds": COMMAND_TIMEOUT_DEFAULT,
        "command_timeout_seconds": COMMAND_TIMEOUT_MAX,
        "file_list": FILE_LIST_LIMIT,
    })
}

pub fn tools_schema() -> Value {
    let id_schema = json!({"type": "string", "pattern": "^[A-Za-z0-9_-]{1,96}$"});
    let path_schema = json!({"type": "string", "minLength": 1, "maxLength": PATH_MAX_CHARS});
    let worker_schema = json!({
        "type": "string",
        "pattern": "^[A-Za-z0-9_-]{1,32}$",
        "description": "Optional swarm worker identifier. Non-main workers execute in an isolated git worktree and independent queue lane."
    });
    let approval_schema = json!({
        "type": "boolean",
        "default": false,
        "description": "Set true to require explicit human approval in the Mac terminal; set false to allow automatic execution in auto mode."
    });
    let note_schema = json!({
        "type": "string",
        "minLength": 1,
        "maxLength": NOTE_MAX_CHARS,
        "description": "Short progress or thought message displayed in the Mac TUI."
    });
    let annotations = |read_only: bool, idempotent: bool| -> Value {
        json!({
            "readOnlyHint": read_only,
            "destructiveHint": false,
            "idempotentHint": idempotent,
            "openWorldHint": false,
        })
    };

    let op_tool = |name: &str, desc: &str, extra: Value, req: &[&str], ann: Value| -> Value {
        let mut props = Map::new();
        props.insert("workspace".into(), id_schema.clone());
        props.insert("operation_key".into(), id_schema.clone());
        props.insert("note".into(), note_schema.clone());
        if let Value::Object(map) = extra {
            for (k, v) in map {
                props.insert(k, v);
            }
        }
        let mut required = vec!["workspace", "operation_key"];
        required.extend_from_slice(req);
        json!({
            "name": name,
            "description": desc,
            "annotations": ann,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": props,
                "required": required,
            }
        })
    };

    let read_files_desc = format!(
        "Read 1 to {READ_FILES_LIMIT} UTF-8 files with their SHA-256 digests in one batch call."
    );
    let timeout_desc = format!(
        "Command timeout in seconds (default {COMMAND_TIMEOUT_DEFAULT}, max {COMMAND_TIMEOUT_MAX})."
    );

    json!([
        {
            "name": "current_workspace",
            "description": "Return the active Mac, workspace, capabilities and online status.",
            "annotations": annotations(true, true),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        op_tool(
            "list_files",
            "List eligible files including untracked files. Use next_offset for further pages.",
            json!({
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_VISITED_ENTRIES},
                "worker": worker_schema,
            }),
            &[],
            annotations(true, true)
        ),
        op_tool(
            "read_file",
            "Read one UTF-8 file with its SHA-256, subject to local sharing consent.",
            json!({
                "path": path_schema,
                "start_line": {"type": "integer", "minimum": 1, "maximum": MAX_READABLE_FILE_BYTES + 1},
                "line_count": {"type": "integer", "minimum": 1, "maximum": TEXT_LIMIT},
                "worker": worker_schema,
            }),
            &["path"],
            annotations(true, true)
        ),
        op_tool(
            "read_files",
            &read_files_desc,
            json!({
                "paths": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": READ_FILES_LIMIT,
                    "items": path_schema
                },
                "worker": worker_schema,
            }),
            &["paths"],
            annotations(true, true)
        ),
        op_tool(
            "propose_edit",
            "Propose the complete new text of one file. Use base_sha256=new for creation.",
            json!({
                "path": path_schema,
                "base_sha256": {
                    "anyOf": [
                        {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        {"const": "new"}
                    ]
                },
                "text": {"type": "string", "maxLength": TEXT_LIMIT},
                "require_approval": approval_schema,
                "worker": worker_schema,
            }),
            &["path", "base_sha256", "text"],
            annotations(false, true)
        ),
        op_tool(
            "propose_command",
            "Propose a shell command to run in the Mac workspace root.",
            json!({
                "command": {"type": "string", "minLength": 1, "maxLength": COMMAND_MAX_CHARS},
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": COMMAND_TIMEOUT_MAX,
                    "default": COMMAND_TIMEOUT_DEFAULT,
                    "description": timeout_desc,
                },
                "require_approval": approval_schema,
                "worker": worker_schema,
            }),
            &["command"],
            annotations(false, false)
        ),
        {
            "name": "ask_mac",
            "description": "Display a message or question in the Mac TUI and wait for the operator's typed reply.",
            "annotations": annotations(false, false),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "workspace": id_schema.clone(),
                    "operation_key": id_schema.clone(),
                    "note": note_schema.clone(),
                    "message": {"type": "string", "minLength": 1, "maxLength": ASK_MAC_MESSAGE_MAX_CHARS}
                },
                "required": ["workspace", "operation_key", "message"]
            }
        },
        op_tool(
            "probe",
            "Ask the Mac user for approval and return a value generated on the Mac.",
            json!({}),
            &[],
            annotations(false, false)
        ),
        {
            "name": "get_operation",
            "description": "Wait for the result of this exact operation. On pending states call again without resubmitting.",
            "annotations": annotations(true, true),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "workspace": id_schema,
                    "operation_id": id_schema
                },
                "required": ["workspace", "operation_id"]
            }
        }
    ])
}

fn valid_str_len(v: &Value, min: usize, max: usize) -> bool {
    v.as_str()
        .map(|s| {
            let n = s.chars().count();
            n >= min && n <= max
        })
        .unwrap_or(false)
}

fn valid_path_val(v: &Value) -> bool {
    valid_str_len(v, 1, PATH_MAX_CHARS) && v.as_str().is_some_and(|s| s.len() <= PATH_MAX_CHARS)
}

fn valid_int_range(v: &Value, min: i64, max: i64) -> bool {
    v.as_i64().map(|n| n >= min && n <= max).unwrap_or(false)
}

fn valid_id_val(v: &Value) -> bool {
    v.as_str().map(is_valid_id).unwrap_or(false)
}

fn valid_worker_val(v: &Value) -> bool {
    v.as_str().map(is_valid_worker).unwrap_or(false)
}

fn check_optional_common(
    map: &Map<String, Value>,
    allow_approval: bool,
    allow_worker: bool,
) -> bool {
    if let Some(note) = map.get("note") {
        if !valid_str_len(note, 1, NOTE_MAX_CHARS) {
            return false;
        }
    }
    if allow_approval {
        if let Some(req) = map.get("require_approval") {
            if !req.is_boolean() {
                return false;
            }
        }
    }
    if allow_worker {
        if let Some(w) = map.get("worker") {
            if !valid_worker_val(w) {
                return false;
            }
        }
    }
    true
}

fn only_keys(map: &Map<String, Value>, allowed: &[&str]) -> bool {
    map.keys().all(|k| allowed.contains(&k.as_str()))
}

pub fn validate_tool_call(name: &str, args: &Value) -> bool {
    let Some(map) = args.as_object() else {
        return false;
    };
    match name {
        "current_workspace" => map.is_empty(),
        "get_operation" => {
            only_keys(map, &["workspace", "operation_id"])
                && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_id").is_some_and(valid_id_val)
        }
        "probe" => {
            only_keys(map, &["workspace", "operation_key", "note"])
                && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && check_optional_common(map, false, false)
        }
        "ask_mac" => {
            only_keys(map, &["workspace", "operation_key", "message", "note"])
                && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && map
                    .get("message")
                    .is_some_and(|v| valid_str_len(v, 1, ASK_MAC_MESSAGE_MAX_CHARS))
                && check_optional_common(map, false, false)
        }
        "list_files" => {
            only_keys(
                map,
                &[
                    "workspace",
                    "operation_key",
                    "offset",
                    "require_approval",
                    "worker",
                    "note",
                ],
            ) && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && check_optional_common(map, true, true)
                && map
                    .get("offset")
                    .is_none_or(|v| valid_int_range(v, 0, MAX_VISITED_ENTRIES as i64))
        }
        "read_file" => {
            only_keys(
                map,
                &[
                    "workspace",
                    "operation_key",
                    "path",
                    "start_line",
                    "line_count",
                    "require_approval",
                    "worker",
                    "note",
                ],
            ) && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && map.get("path").is_some_and(valid_path_val)
                && check_optional_common(map, true, true)
                && map
                    .get("start_line")
                    .is_none_or(|v| valid_int_range(v, 1, (MAX_READABLE_FILE_BYTES + 1) as i64))
                && map
                    .get("line_count")
                    .is_none_or(|v| valid_int_range(v, 1, TEXT_LIMIT as i64))
        }
        "read_files" => {
            only_keys(
                map,
                &[
                    "workspace",
                    "operation_key",
                    "paths",
                    "require_approval",
                    "worker",
                    "note",
                ],
            ) && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && map
                    .get("paths")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        (1..=READ_FILES_LIMIT).contains(&arr.len())
                            && arr.iter().all(valid_path_val)
                    })
                && check_optional_common(map, true, true)
        }
        "propose_edit" => {
            only_keys(
                map,
                &[
                    "workspace",
                    "operation_key",
                    "path",
                    "base_sha256",
                    "text",
                    "require_approval",
                    "worker",
                    "note",
                ],
            ) && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && map.get("path").is_some_and(valid_path_val)
                && map
                    .get("base_sha256")
                    .and_then(Value::as_str)
                    .is_some_and(|s| sha_or_new_regex().is_match(s))
                && map.get("text").is_some_and(|v| {
                    valid_str_len(v, 0, TEXT_LIMIT)
                        && v.as_str().is_some_and(|s| s.len() <= TEXT_LIMIT)
                })
                && check_optional_common(map, true, true)
        }
        "propose_command" => {
            only_keys(
                map,
                &[
                    "workspace",
                    "operation_key",
                    "command",
                    "timeout_seconds",
                    "require_approval",
                    "worker",
                    "note",
                ],
            ) && map.get("workspace").is_some_and(valid_id_val)
                && map.get("operation_key").is_some_and(valid_id_val)
                && map
                    .get("command")
                    .is_some_and(|v| valid_str_len(v, 1, COMMAND_MAX_CHARS))
                && map
                    .get("timeout_seconds")
                    .is_none_or(|v| valid_int_range(v, 1, COMMAND_TIMEOUT_MAX as i64))
                && check_optional_common(map, true, true)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys_and_preserves_utf8() {
        let val = json!({"b": "cafe\u{0301} Ü", "a": {"z": "日本語 한글 🚀🦀", "m": true}});
        assert_eq!(
            canonical_json(&val),
            "{\"a\":{\"m\":true,\"z\":\"日本語 한글 🚀🦀\"},\"b\":\"cafe\u{0301} Ü\"}"
        );
    }

    #[test]
    fn validates_all_nine_tools_and_worker_lanes_strictly() {
        assert_eq!(APP_BIN, "zgy");
        assert_eq!(APP_TITLE, "Zerogravity");
        assert_eq!(ENV_ORIGIN, "ZGY_ORIGIN");
        assert_eq!(ENV_WORKER, "ZGY_WORKER");
        assert_eq!(ENV_WORKTREES, "ZGY_WORKTREES");
        assert_eq!(COMMAND_TIMEOUT_DEFAULT, 300);
        let tools = tools_schema();
        let arr = tools.as_array().expect("array");
        assert_eq!(arr.len(), 9);
        assert!(INSTRUCTIONS.contains("strictly one by one"));
        assert!(INSTRUCTIONS.contains("up to 256 files"));
        assert!(INSTRUCTIONS.contains("require_approval"));
        assert!(INSTRUCTIONS.contains("ask_mac"));
        assert!(INSTRUCTIONS.contains("awaiting_approval"));
        assert!(INSTRUCTIONS.contains("[y/n/q]"));

        let limits = workspace_limits();
        assert_eq!(limits["text_bytes"], TEXT_LIMIT);
        assert_eq!(limits["max_readable_file_bytes"], MAX_READABLE_FILE_BYTES);
        assert_eq!(limits["read_files_limit"], READ_FILES_LIMIT);
        assert_eq!(limits["read_files_bytes"], READ_FILES_TOTAL_BYTES);
        assert_eq!(limits["serialized_result_bytes"], SERIALIZED_RESULT_LIMIT);
        assert_eq!(limits["command_output_bytes"], COMMAND_OUTPUT_LIMIT);
        assert_eq!(limits["command_max_chars"], COMMAND_MAX_CHARS);
        assert_eq!(limits["max_workers"], MAX_WORKERS);
        assert_eq!(limits["file_list"], FILE_LIST_LIMIT);
        assert_eq!(limits["max_visited_entries"], MAX_VISITED_ENTRIES);
        assert_eq!(limits["max_depth"], MAX_DEPTH);
        assert_eq!(
            limits["command_timeout_default_seconds"],
            COMMAND_TIMEOUT_DEFAULT
        );
        assert_eq!(limits["command_timeout_seconds"], COMMAND_TIMEOUT_MAX);
        assert!(limits.get("extensions").is_none());

        for tool in arr {
            let name = tool["name"].as_str().unwrap();
            let ann = &tool["annotations"];
            assert_eq!(ann["destructiveHint"], false, "tool={name}");
            assert_eq!(ann["openWorldHint"], false, "tool={name}");
            match name {
                "current_workspace" | "list_files" | "read_file" | "read_files"
                | "get_operation" => {
                    assert_eq!(ann["readOnlyHint"], true, "tool={name}");
                    assert_eq!(ann["idempotentHint"], true, "tool={name}");
                }
                "propose_edit" => {
                    assert_eq!(ann["readOnlyHint"], false, "tool={name}");
                    assert_eq!(ann["idempotentHint"], true, "tool={name}");
                }
                "propose_command" | "ask_mac" | "probe" => {
                    assert_eq!(ann["readOnlyHint"], false, "tool={name}");
                    assert_eq!(ann["idempotentHint"], false, "tool={name}");
                }
                other => panic!("unexpected tool {other}"),
            }
        }

        for ro_tool in ["list_files", "read_file", "read_files"] {
            let schema = arr.iter().find(|t| t["name"] == ro_tool).unwrap();
            assert!(
                schema["inputSchema"]["properties"]
                    .get("require_approval")
                    .is_none(),
                "tool={ro_tool}"
            );
        }

        for mut_tool in ["propose_edit", "propose_command"] {
            let schema = arr.iter().find(|t| t["name"] == mut_tool).unwrap();
            assert_eq!(
                schema["inputSchema"]["properties"]["require_approval"]["default"], false,
                "tool={mut_tool}"
            );
        }

        let cmd_tool = arr.iter().find(|t| t["name"] == "propose_command").unwrap();
        let timeout_prop = &cmd_tool["inputSchema"]["properties"]["timeout_seconds"];
        assert_eq!(timeout_prop["default"], COMMAND_TIMEOUT_DEFAULT);
        let timeout_desc = timeout_prop["description"].as_str().unwrap();
        assert!(timeout_desc.contains("300"));
        assert!(timeout_desc.contains("600"));

        let read_files_tool = arr.iter().find(|t| t["name"] == "read_files").unwrap();
        assert!(read_files_tool["description"]
            .as_str()
            .unwrap()
            .contains("1 to 256"));

        let ask_mac_tool = arr.iter().find(|t| t["name"] == "ask_mac").unwrap();
        assert!(ask_mac_tool["inputSchema"]["properties"]
            .get("note")
            .is_some());

        assert!(validate_tool_call("current_workspace", &json!({})));
        assert!(!validate_tool_call("current_workspace", &json!({"x": 1})));
        assert!(!validate_tool_call(
            "unknown_tool",
            &json!({
                "workspace": "ws_1",
                "operation_key": "t_1"
            })
        ));
        assert!(validate_tool_call(
            "list_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "lf_compat",
                "require_approval": false,
            })
        ));
        assert!(validate_tool_call(
            "read_file",
            &json!({
                "workspace": "ws_1",
                "operation_key": "rf_compat",
                "path": "Cargo.toml",
                "require_approval": true,
            })
        ));
        assert!(!validate_tool_call(
            "list_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "lf_bad_approval",
                "require_approval": "no",
            })
        ));
        assert!(validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "batch_1",
                "paths": ["Cargo.toml", "crates/mac/src/lib.rs"],
                "worker": "worker_a",
                "require_approval": false,
                "note": "主要ファイルを一括取得"
            })
        ));
        let max_paths: Vec<String> = (0..READ_FILES_LIMIT)
            .map(|i| format!("file_{i}.rs"))
            .collect();
        assert!(validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "batch_256",
                "paths": max_paths,
            })
        ));
        let over_paths: Vec<String> = (0..=READ_FILES_LIMIT)
            .map(|i| format!("file_{i}.rs"))
            .collect();
        assert!(!validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "batch_257",
                "paths": over_paths,
            })
        ));
        assert!(!validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "batch_empty",
                "paths": []
            })
        ));
        assert!(!validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "bad_worker",
                "paths": ["Cargo.toml"],
                "worker": "../escape"
            })
        ));
        assert!(validate_tool_call(
            "propose_command",
            &json!({
                "workspace": "ws_1",
                "operation_key": "op_1",
                "command": "cargo test",
                "timeout_seconds": 600,
                "require_approval": false,
                "worker": "test-lane-1",
                "note": "テストを実行中"
            })
        ));
        assert!(!validate_tool_call(
            "propose_command",
            &json!({
                "workspace": "ws_1",
                "operation_key": "op_timeout_over",
                "command": "cargo test",
                "timeout_seconds": 601,
            })
        ));
        assert!(!validate_tool_call(
            "propose_command",
            &json!({
                "workspace": "ws_1",
                "operation_key": "op_1",
                "command": "cargo test",
                "timeout_seconds": true
            })
        ));
        assert!(validate_tool_call(
            "ask_mac",
            &json!({
                "workspace": "ws_1",
                "operation_key": "ask_1",
                "message": "次の方針を確認してください",
                "note": "確認メッセージを表示"
            })
        ));
        assert!(validate_tool_call(
            "read_file",
            &json!({
                "workspace": "ws_1",
                "operation_key": "rf_1",
                "path": "crates/mac/src/files.rs",
                "start_line": MAX_READABLE_FILE_BYTES + 1,
                "line_count": TEXT_LIMIT,
            })
        ));
        assert!(!validate_tool_call(
            "read_file",
            &json!({
                "workspace": "ws_1",
                "operation_key": "rf_over",
                "path": "crates/mac/src/files.rs",
                "start_line": MAX_READABLE_FILE_BYTES + 2,
            })
        ));
        assert_eq!(normalize_worker(None), None);
        assert_eq!(normalize_worker(Some("main")), None);
        assert_eq!(normalize_worker(Some("w1")), Some("w1"));
    }

    #[test]
    fn propose_edit_enforces_utf8_byte_limit_for_multibyte_text() {
        let exact_multibyte = "あ".repeat(TEXT_LIMIT / 3);
        assert_eq!(exact_multibyte.len(), TEXT_LIMIT);
        assert!(validate_tool_call(
            "propose_edit",
            &json!({
                "workspace": "ws_1",
                "operation_key": "mb_ok",
                "path": "notes.md",
                "base_sha256": "new",
                "text": exact_multibyte,
            })
        ));

        let over_multibyte = "あ".repeat(TEXT_LIMIT / 3 + 1);
        assert!(over_multibyte.chars().count() < TEXT_LIMIT);
        assert!(over_multibyte.len() > TEXT_LIMIT);
        assert!(!validate_tool_call(
            "propose_edit",
            &json!({
                "workspace": "ws_1",
                "operation_key": "mb_over",
                "path": "notes.md",
                "base_sha256": "new",
                "text": over_multibyte,
            })
        ));

        for sample_ch in ['é', '한', '🦀'] {
            let b_len = sample_ch.len_utf8();
            let exact = sample_ch.to_string().repeat(TEXT_LIMIT / b_len);
            assert_eq!(exact.len(), TEXT_LIMIT);
            assert!(validate_tool_call(
                "propose_edit",
                &json!({"workspace": "ws_1", "operation_key": "u_ok", "path": "notes.md", "base_sha256": "new", "text": exact})
            ));
            let over = format!("{exact}{sample_ch}");
            assert!(over.len() > TEXT_LIMIT && over.chars().count() < TEXT_LIMIT);
            assert!(!validate_tool_call(
                "propose_edit",
                &json!({"workspace": "ws_1", "operation_key": "u_ng", "path": "notes.md", "base_sha256": "new", "text": over})
            ));
        }
    }

    #[test]
    fn paths_enforce_utf8_byte_limit_for_multibyte_names() {
        let exact_emoji_path = "🦀".repeat(PATH_MAX_CHARS / 4);
        assert_eq!(exact_emoji_path.len(), PATH_MAX_CHARS);
        assert!(validate_tool_call(
            "read_file",
            &json!({
                "workspace": "ws_1",
                "operation_key": "p_ok_1",
                "path": exact_emoji_path,
            })
        ));
        assert!(validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "p_ok_2",
                "paths": [exact_emoji_path],
            })
        ));

        let over_emoji_path = "🦀".repeat(PATH_MAX_CHARS / 4 + 1);
        assert!(over_emoji_path.chars().count() <= PATH_MAX_CHARS);
        assert!(over_emoji_path.len() > PATH_MAX_CHARS);
        assert!(!validate_tool_call(
            "read_file",
            &json!({
                "workspace": "ws_1",
                "operation_key": "p_ng_1",
                "path": over_emoji_path,
            })
        ));
        assert!(!validate_tool_call(
            "read_files",
            &json!({
                "workspace": "ws_1",
                "operation_key": "p_ng_2",
                "paths": [over_emoji_path],
            })
        ));
        assert!(!validate_tool_call(
            "propose_edit",
            &json!({
                "workspace": "ws_1",
                "operation_key": "p_ng_3",
                "path": over_emoji_path,
                "base_sha256": "new",
                "text": "ok",
            })
        ));
    }
}

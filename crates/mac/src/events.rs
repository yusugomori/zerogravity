use crate::files::{unified_diff_and_counts, ReviewAction, ReviewPlan, PREVIEW_WORKSPACE_PREFIX};
use crate::runners::EXIT_CODE_PREFIX;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;
use zgy_protocol::normalize_worker;

fn ansi_sgr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;]*m").expect("valid sgr regex"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub status: String,
    pub verb: String,
    pub subject: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    pub added: Option<usize>,
    pub removed: Option<usize>,
    pub sublines: Vec<String>,
}

pub fn format_delivered_notes(count: usize, worker: Option<&str>) -> Option<String> {
    if count == 0 {
        return None;
    }
    let noun = if count == 1 { "note" } else { "notes" };
    match worker.filter(|w| !w.is_empty()) {
        Some(w) => Some(format!("Delivered {count} queued {noun} to [{w}]")),
        None => Some(format!("Delivered {count} queued {noun}")),
    }
}

pub fn compact_inline(value: &str, limit: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= limit {
        return collapsed;
    }
    let prefix: String = collapsed.chars().take(limit.saturating_sub(1)).collect();
    format!("{}…", prefix.trim_end())
}

pub fn summarize_exec(result: &str) -> Vec<String> {
    if result.is_empty() {
        return vec!["(No output)".into()];
    }
    let cleaned = ansi_sgr_regex().replace_all(result, "");
    let Some(rest) = cleaned.strip_prefix(EXIT_CODE_PREFIX) else {
        let lines: Vec<String> = cleaned
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .map(|l| compact_inline(l, 110))
            .collect();
        return if lines.is_empty() {
            vec!["(No output)".into()]
        } else {
            lines
        };
    };
    let (code_str, body) = match rest.split_once('\n') {
        Some((c, b)) => (c.trim(), b.trim_end()),
        None => (rest.trim(), ""),
    };
    let code: i32 = code_str.parse().unwrap_or(1);
    let raw_lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if raw_lines.is_empty() {
        return if code == 0 {
            vec!["(No output)".into()]
        } else {
            vec![format!("exit {code} · (No output)")]
        };
    }
    if code == 0 {
        if let Some(ran) = raw_lines.iter().find(|l| l.starts_with("test result: ok.")) {
            let tail = raw_lines.last().copied().unwrap_or_default();
            if tail != *ran {
                return vec![compact_inline(&format!("{ran} · {tail}"), 110)];
            }
            return vec![compact_inline(ran, 110)];
        }
        if raw_lines.len() <= 3 {
            return raw_lines.iter().map(|l| compact_inline(l, 110)).collect();
        }
        return vec![
            compact_inline(raw_lines[0], 110),
            format!("… +{} lines", raw_lines.len() - 2),
            compact_inline(raw_lines[raw_lines.len() - 1], 110),
        ];
    }
    let tail_start = raw_lines.len().saturating_sub(3);
    let mut out = vec![format!("exit {code}")];
    for ln in &raw_lines[tail_start..] {
        out.push(compact_inline(ln, 110));
    }
    out
}

pub fn describe_operation(
    job: &Value,
    plan: Option<&ReviewPlan>,
    status: &str,
    result: &str,
) -> ActivityEvent {
    let name = job.get("name").and_then(Value::as_str).unwrap_or_default();
    let args = job
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let worker = normalize_worker(args.get("worker").and_then(Value::as_str)).map(str::to_owned);
    let mut added = None;
    let mut removed = None;
    let mut subject = String::new();
    let mut detail = String::new();
    let mut sublines = Vec::new();

    let verb = match name {
        "list_files" => {
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            if status == "succeeded" {
                if let Ok(parsed) = serde_json::from_str::<Value>(result) {
                    if let Some(items) = parsed.get("files").and_then(Value::as_array) {
                        let count = items.len();
                        subject = format!("{count} file{}", if count == 1 { "" } else { "s" });
                        let sample: Vec<&str> =
                            items.iter().take(3).filter_map(Value::as_str).collect();
                        if !sample.is_empty() {
                            let joined = if count > 3 {
                                format!("{}, …", sample.join(", "))
                            } else {
                                sample.join(", ")
                            };
                            detail = if offset > 0 {
                                format!("offset {offset}: {joined}")
                            } else {
                                joined
                            };
                        } else if offset > 0 {
                            detail = format!("offset {offset}");
                        }
                    }
                }
            }
            if subject.is_empty() {
                subject = "files".into();
                if offset > 0 {
                    detail = format!("offset {offset}");
                }
            }
            "Listed".to_owned()
        }
        "read_file" => {
            subject = "1 file".into();
            let path = args.get("path").and_then(Value::as_str).unwrap_or_default();
            detail = path.to_owned();
            if status == "succeeded"
                && (args.contains_key("start_line") || args.contains_key("line_count"))
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(result) {
                    let start = parsed
                        .get("start_line")
                        .and_then(Value::as_u64)
                        .unwrap_or(1);
                    let total = parsed
                        .get("total_lines")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let shown = parsed
                        .get("text")
                        .and_then(Value::as_str)
                        .map(|t| t.lines().count() as u64)
                        .unwrap_or(0);
                    if start > 1 || shown < total {
                        let end = total.min(start + shown.max(1) - 1);
                        detail = format!("{path}:{start}-{end}");
                    }
                }
            }
            "Explored".to_owned()
        }
        "read_files" => {
            let mut paths: Vec<String> = Vec::new();
            if status == "succeeded" {
                if let Ok(parsed) = serde_json::from_str::<Value>(result) {
                    if let Some(items) = parsed.get("files").and_then(Value::as_array) {
                        for it in items {
                            if let Some(p) = it.get("path").and_then(Value::as_str) {
                                paths.push(p.to_owned());
                            }
                        }
                    }
                }
            }
            if paths.is_empty() {
                let mut seen = HashSet::new();
                if let Some(arr) = args.get("paths").and_then(Value::as_array) {
                    for it in arr {
                        if let Some(p) = it.as_str() {
                            if seen.insert(p.to_owned()) {
                                paths.push(p.to_owned());
                            }
                        }
                    }
                }
            }
            let count = paths.len();
            subject = if count > 0 {
                format!("{count} file{}", if count == 1 { "" } else { "s" })
            } else {
                "files".into()
            };
            if !paths.is_empty() {
                let sample: Vec<&str> = paths.iter().take(3).map(String::as_str).collect();
                detail = if count > 3 {
                    format!("{} +{} more", sample.join(", "), count - 3)
                } else {
                    sample.join(", ")
                };
            }
            "Explored".to_owned()
        }
        "propose_edit" => {
            let creating = args.get("base_sha256").and_then(Value::as_str) == Some("new");
            subject = "1 file".into();
            detail = args
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if status == "succeeded" {
                if let Some(new_text) = args.get("text").and_then(Value::as_str) {
                    let old_opt = if creating {
                        Some("")
                    } else if let Some(ReviewPlan {
                        action: ReviewAction::EditText { evidence, .. },
                        ..
                    }) = plan
                    {
                        Some(evidence.as_str())
                    } else {
                        None
                    };
                    if let Some(old_str) = old_opt {
                        let (_, a, r) = unified_diff_and_counts(old_str, new_text, "a", "b");
                        added = Some(a);
                        removed = Some(r);
                    }
                }
            }
            if creating {
                "Created".to_owned()
            } else {
                "Edited".to_owned()
            }
        }
        "propose_command" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            detail = compact_inline(cmd, 96);
            if matches!(status, "succeeded" | "failed") {
                sublines = summarize_exec(result);
            }
            "Ran".to_owned()
        }
        "ask_mac" => {
            subject = "TUI".into();
            if status == "succeeded" && !result.is_empty() {
                detail = compact_inline(result, 72);
            }
            "Replied".to_owned()
        }
        "probe" => {
            subject = "Mac".into();
            if status == "succeeded" && !result.is_empty() {
                detail = compact_inline(result, 48);
            }
            "Probed".to_owned()
        }
        other => {
            if other.is_empty() {
                "Operation".to_owned()
            } else {
                other.to_owned()
            }
        }
    };

    if status == "denied" {
        sublines = vec![if result.is_empty() {
            "Denied on Mac. Waiting for next request (Ctrl-C to exit).".into()
        } else {
            compact_inline(result, 110)
        }];
    } else if status == "expired" {
        sublines = vec!["Approval timed out before execution.".into()];
    } else if status == "failed" && sublines.is_empty() && !result.is_empty() {
        sublines = result
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .map(|l| compact_inline(l, 110))
            .collect();
    }

    ActivityEvent {
        status: status.to_owned(),
        verb,
        subject,
        detail,
        worker,
        added,
        removed,
        sublines,
    }
}

pub fn summary_headline(summary: &str) -> String {
    let lines: Vec<&str> = summary.split('\n').collect();
    if lines.len() >= 3 && lines[0].starts_with(PREVIEW_WORKSPACE_PREFIX) && lines[1].is_empty() {
        return lines[2].split_whitespace().collect::<Vec<_>>().join(" ");
    }
    lines
        .first()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
}

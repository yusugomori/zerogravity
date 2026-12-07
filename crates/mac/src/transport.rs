use crate::workspace::FsError;
use regex::Regex;
use reqwest::blocking::Client;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;
pub use zgy_protocol::KEYCHAIN_SERVICE;
use zgy_protocol::{digest_str, ENV_ORIGIN};

pub fn resolve_origin(
    cli_origin: Option<&str>,
    env_origin: Option<&str>,
    saved_origin: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = cli_origin {
        let clean = raw.trim().trim_end_matches('/').to_owned();
        if !is_valid_https_origin(&clean) {
            return Err("Specify a bare HTTPS relay origin URL.".into());
        }
        return Ok(clean);
    }
    if let Some(raw) = env_origin.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = raw.trim_end_matches('/').to_owned();
        if !is_valid_https_origin(&clean) {
            return Err(format!(
                "Invalid {ENV_ORIGIN}; specify a bare HTTPS relay origin URL."
            ));
        }
        return Ok(clean);
    }
    if let Some(raw) = saved_origin.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = raw.trim_end_matches('/').to_owned();
        if !is_valid_https_origin(&clean) {
            return Err(
                "Saved relay origin is invalid; rerun with --pair --origin https://<YOUR_RELAY_ORIGIN>."
                    .into(),
            );
        }
        return Ok(clean);
    }
    Err(format!(
        "Pass --origin https://<YOUR_RELAY_ORIGIN> (or set {ENV_ORIGIN}) on initial pairing."
    ))
}

pub fn is_valid_https_origin(raw: &str) -> bool {
    if raw.is_empty() || raw != raw.trim() || raw.ends_with('/') {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

fn device_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^device_[A-Za-z0-9_-]{32,96}$").expect("valid token regex"))
}

#[derive(Debug, Clone)]
pub struct DeviceError {
    pub status: u16,
    pub message: String,
}

impl DeviceError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn is_transient(&self) -> bool {
        matches!(self.status, 429 | 500 | 502 | 503 | 504) || self.status == 0
    }
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            write!(f, "Network error  {}", self.message)
        } else {
            write!(f, "HTTP {}  {}", self.status, self.message)
        }
    }
}

impl std::error::Error for DeviceError {}

pub trait Transport: Send + Sync {
    fn post(
        &self,
        origin: &str,
        endpoint: &str,
        data: &Value,
        token: Option<&str>,
    ) -> Result<Value, DeviceError>;

    fn keychain(&self, origin: &str, new_token: Option<&str>) -> Result<String, String>;
}

pub struct HttpTransport {
    client: Client,
}

impl HttpTransport {
    pub fn new() -> Result<Self, String> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client })
    }
}

impl Transport for HttpTransport {
    fn post(
        &self,
        origin: &str,
        endpoint: &str,
        data: &Value,
        token: Option<&str>,
    ) -> Result<Value, DeviceError> {
        if !is_valid_https_origin(origin) {
            return Err(DeviceError::new(
                400,
                "Specify a bare HTTPS relay origin URL.",
            ));
        }
        let url = format!("{origin}/devices/{endpoint}");
        let mut req = self.client.post(&url).json(data);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().map_err(|e| DeviceError::new(0, e.to_string()))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .map_err(|e| DeviceError::new(0, e.to_string()))?;
        if (200..300).contains(&status) {
            serde_json::from_slice(&bytes)
                .map_err(|e| DeviceError::new(status, format!("Invalid JSON response: {e}")))
        } else {
            let msg = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| format!("HTTP {status}"));
            Err(DeviceError::new(status, msg))
        }
    }

    fn keychain(&self, origin: &str, new_token: Option<&str>) -> Result<String, String> {
        let account = digest_str(origin);
        if let Some(tok) = new_token {
            if !device_token_regex().is_match(tok) {
                return Err("Invalid device credential format.".into());
            }
            let line =
                format!("add-generic-password -U -a {account} -s {KEYCHAIN_SERVICE} -w {tok}\n");
            let mut child = Command::new("/usr/bin/security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("Failed to launch security tool: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(line.as_bytes())
                    .map_err(|e| format!("Failed to write to Keychain: {e}"))?;
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("Failed waiting for Keychain: {e}"))?;
            if !out.status.success() {
                return Err("Failed to save credential to macOS Keychain.".into());
            }
        }
        let out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-a",
                &account,
                "-s",
                KEYCHAIN_SERVICE,
                "-w",
            ])
            .output()
            .map_err(|e| format!("Failed to read Keychain: {e}"))?;
        if !out.status.success() {
            return Err("Check your macOS Keychain entry.".into());
        }
        let found = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !device_token_regex().is_match(&found) || new_token.is_some_and(|t| t != found) {
            return Err("Check your macOS Keychain entry.".into());
        }
        Ok(found)
    }
}

pub fn public_fs_error(err: &FsError) -> String {
    match err {
        FsError::Validation(msg) => msg.chars().take(3000).collect(),
        FsError::Os(io_err) => {
            if io_err.raw_os_error() == Some(libc::ELOOP) {
                return "Symbolic links are not allowed.".into();
            }
            match io_err.kind() {
                std::io::ErrorKind::NotFound => "File or directory not found.".into(),
                std::io::ErrorKind::AlreadyExists => "File or directory already exists.".into(),
                std::io::ErrorKind::IsADirectory => "Target path is a directory.".into(),
                std::io::ErrorKind::NotADirectory => {
                    "A parent component is not a directory.".into()
                }
                std::io::ErrorKind::PermissionDenied => {
                    "Permission denied for file or directory.".into()
                }
                _ => format!(
                    "Local filesystem error (errno={:?}).",
                    io_err.raw_os_error()
                ),
            }
        }
    }
}

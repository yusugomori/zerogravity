use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use html_escape::{encode_double_quoted_attribute, encode_safe};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use zgy_protocol::{APP_BIN, MCP_CLIENT_ID};

pub const API_CSP_HEADER: &str = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";

pub const APP_CSS: &str = r#":root {
  color-scheme: light;
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, monospace;
  --bg-canvas: #f6f8fa;
  --bg-card: #ffffff;
  --bg-subtle: #f8fafc;
  --border: #e2e8f0;
  --border-subtle: #eef2f6;
  --text-heading: #0f172a;
  --text-section: #1e293b;
  --text-body: #475569;
  --text-muted: #64748b;
  --accent: #2563eb;
  --accent-hover: #1d4ed8;
  --warning-bg: #fffbeb;
  --warning-border: #fde68a;
  --warning-text: #92400e;
  --danger: #dc2626;
  --danger-hover: #b91c1c;
  --danger-bg: #fef2f2;
  --danger-border: #fecaca;
}
*, *::before, *::after {
  box-sizing: border-box;
}
body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--text-body);
  font-family: var(--font-sans);
  font-size: 14px;
  font-weight: 400;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
h1 {
  margin: 0 0 8px;
  font-size: 20px;
  font-weight: 600;
  line-height: 1.35;
  color: var(--text-heading);
}
h2 {
  margin: 0 0 8px;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.4;
  color: var(--text-heading);
}
p {
  margin: 0 0 16px;
  font-size: 14px;
  font-weight: 400;
  line-height: 1.55;
  color: var(--text-body);
}
p:last-child {
  margin-bottom: 0;
}
.mono {
  font-family: var(--font-mono);
}
.shell {
  margin: 0 auto;
  padding: 48px 16px 64px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.shell-single {
  max-width: 460px;
}
.shell-account {
  max-width: 620px;
}
.page-title {
  margin: 0 0 4px;
}
.card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 24px;
}
.card-danger {
  border-color: var(--danger-border);
}
.section-list {
  margin: 16px 0;
  border-top: 1px solid var(--border-subtle);
}
.section-list-flush {
  margin-bottom: 0;
}
.section-item {
  padding: 12px 0;
  border-bottom: 1px solid var(--border-subtle);
}
.section-title, dt {
  margin: 0 0 4px;
  font-size: 15px;
  font-weight: 600;
  line-height: 1.4;
  color: var(--text-section);
}
dd {
  margin: 0;
  font-size: 14px;
  font-weight: 400;
  line-height: 1.55;
  color: var(--text-body);
}
.field-value {
  font-size: 14px;
  font-weight: 400;
  line-height: 1.55;
  color: var(--text-body);
}
.field-mono {
  font-family: var(--font-mono);
  font-size: 13.5px;
  font-weight: 400;
  line-height: 1.55;
  color: var(--text-body);
}
.uri-text {
  word-break: break-all;
  color: var(--text-body);
}
.meta-sub {
  font-size: 13px;
  font-weight: 400;
  line-height: 1.45;
  color: var(--text-muted);
}
.code-box {
  margin-top: 6px;
  padding: 16px;
  border-radius: 8px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  text-align: center;
}
.code-digits {
  font-family: var(--font-mono);
  font-size: 28px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.16em;
  line-height: 1.2;
  color: var(--text-heading);
}
.callout-warning {
  margin: 16px 0;
  padding: 12px 14px;
  border-radius: 8px;
  background: var(--warning-bg);
  border: 1px solid var(--warning-border);
  color: var(--warning-text);
  font-size: 14px;
  line-height: 1.5;
}
.callout-warning p {
  margin: 0;
  color: var(--warning-text);
}
.stack-form, .card-form, .inline-form {
  margin: 0;
}
.field-label {
  display: block;
  margin-bottom: 8px;
}
.input-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}
.text-input {
  flex: 1 1 260px;
  min-width: 0;
  padding: 9px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  color: var(--text-body);
}
.text-input:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
.device-list {
  margin-top: 12px;
  border-top: 1px solid var(--border-subtle);
}
.device-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-subtle);
}
.device-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.device-heading {
  display: flex;
  align-items: baseline;
  gap: 6px;
  flex-wrap: wrap;
}
.section-desc {
  margin: 4px 0 14px;
}
.card-actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 16px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-family: var(--font-sans);
  font-size: 14px;
  font-weight: 600;
  line-height: 1.25;
  padding: 10px 16px;
  border-radius: 8px;
  border: 1px solid transparent;
  cursor: pointer;
  text-decoration: none;
}
.btn-full {
  width: 100%;
  padding: 11px 18px;
}
.btn-primary {
  background: var(--accent);
  color: #ffffff;
}
.btn-primary:hover {
  background: var(--accent-hover);
}
.btn-secondary {
  background: var(--bg-card);
  border-color: var(--border);
  color: var(--text-section);
}
.btn-secondary:hover {
  background: var(--bg-subtle);
}
.btn-danger {
  background: var(--danger);
  color: #ffffff;
}
.btn-danger:hover {
  background: var(--danger-hover);
}
.btn-danger-outline {
  background: var(--bg-card);
  border-color: var(--danger-border);
  color: var(--danger);
}
.btn-danger-outline:hover {
  background: var(--danger-bg);
}
details.danger-confirm {
  display: inline-block;
}
details.danger-confirm > summary {
  list-style: none;
  user-select: none;
}
details.danger-confirm > summary::-webkit-details-marker {
  display: none;
}
details.danger-confirm[open] > summary {
  margin-bottom: 8px;
}
.danger-confirm-panel {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--danger-bg);
  border: 1px solid var(--danger-border);
}
.danger-confirm-text {
  font-size: 14px;
  color: var(--text-section);
}
"#;

pub fn html_csp_header() -> &'static HeaderValue {
    static CSP: OnceLock<HeaderValue> = OnceLock::new();
    CSP.get_or_init(|| {
        let digest = Sha256::digest(APP_CSS.as_bytes());
        let hash = STANDARD.encode(digest);
        let policy = format!(
            "default-src 'none'; style-src 'sha256-{hash}'; form-action 'self'; frame-ancestors 'none'"
        );
        HeaderValue::from_str(&policy).expect("valid html csp header")
    })
}

fn render_shell(title: &str, main_class: &str, extra_head: &str, body_inner: &str) -> String {
    let t = encode_safe(title);
    let mc = encode_double_quoted_attribute(main_class);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{extra_head}<title>{t}</title><style>{APP_CSS}</style></head><body><main class=\"{mc}\">{body_inner}</main></body></html>"
    )
}

pub fn html_response(status: StatusCode, body: String, cookie: Option<HeaderValue>) -> Response {
    let mut resp = (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response();
    if let Some(c) = cookie {
        resp.headers_mut().insert(header::SET_COOKIE, c);
    }
    resp
}

pub fn redirect_response(location: &str, cookie: Option<HeaderValue>) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(loc) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    if let Some(c) = cookie {
        resp.headers_mut().insert(header::SET_COOKIE, c);
    }
    resp
}

pub fn post_redirect(
    headers: &HeaderMap,
    destination: &str,
    title: &str,
    prefix: &str,
    label: &str,
    cookie: Option<HeaderValue>,
) -> Response {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if accept.contains("text/html") {
        let d = encode_double_quoted_attribute(destination);
        let t = encode_safe(title);
        let p = encode_safe(prefix);
        let l = encode_safe(label);
        let meta = format!("<meta http-equiv=\"refresh\" content=\"0;url={d}\">");
        let card = format!(
            "<section class=\"card\"><h1>{t}</h1><p>{p}</p><div class=\"card-actions\"><a class=\"btn btn-primary btn-full\" href=\"{d}\">{l}</a></div></section>"
        );
        let html = render_shell(title, "shell shell-single", &meta, &card);
        return html_response(StatusCode::OK, html, cookie);
    }
    redirect_response(destination, cookie)
}

pub fn render_authorize_page(
    redirect_uri: &str,
    scope: &str,
    register_first: bool,
    csrf: &str,
) -> String {
    let effective_scope = if scope.is_empty() { "workspace" } else { scope };
    let sc = encode_safe(effective_scope);
    let uri = encode_safe(redirect_uri);
    let warning = if register_first {
        "<div class=\"callout-warning\"><p>First-time setup: Approving this request permanently pins this callback URI for your relay.</p></div>"
    } else {
        ""
    };
    let button = if register_first {
        "Register Callback & Authorize"
    } else {
        "Authorize Connection"
    };
    let client_e = encode_safe(MCP_CLIENT_ID);
    let b = encode_safe(button);
    let c = encode_double_quoted_attribute(csrf);
    let inner = format!(
        "<section class=\"card\"><h1>Authorize Gemini Connection</h1><p>Review the connection details below before granting Gemini access to your Mac relay.</p><dl class=\"section-list\"><div class=\"section-item\"><dt class=\"section-title\">Client</dt><dd class=\"field-mono\">{client_e}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Scope</dt><dd class=\"field-mono\">{sc}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Callback URI</dt><dd class=\"field-mono uri-text\">{uri}</dd></div></dl>{warning}<form method=\"post\" class=\"card-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><button type=\"submit\" class=\"btn btn-primary btn-full\">{b}</button></form></section>"
    );
    render_shell(
        "Authorize Gemini Connection",
        "shell shell-single",
        "",
        &inner,
    )
}

pub fn render_pair_page(device_label: &str, code: &str, csrf: &str) -> String {
    let lbl = encode_safe(device_label);
    let formatted_code = if code.chars().count() == 6 {
        let mid = code.char_indices().nth(3).map(|(i, _)| i).unwrap_or(3);
        format!("{} {}", &code[..mid], &code[mid..])
    } else {
        code.to_owned()
    };
    let code_e = encode_safe(&formatted_code);
    let c = encode_double_quoted_attribute(csrf);
    let inner = format!(
        "<section class=\"card\"><h1>Pair Mac Device</h1><p>Confirm that the 6-digit verification code matches your Mac terminal before approving.</p><dl class=\"section-list\"><div class=\"section-item\"><dt class=\"section-title\">Device</dt><dd class=\"field-mono\">{lbl}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Verification Code</dt><dd><div class=\"code-box\"><span class=\"code-digits\">{code_e}</span></div></dd></div></dl><form method=\"post\" class=\"card-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><button type=\"submit\" class=\"btn btn-primary btn-full\">Approve &amp; Pair Device</button></form></section>"
    );
    render_shell("Pair Mac Device", "shell shell-single", "", &inner)
}

pub fn render_pair_approved_page(device_label: &str) -> String {
    let dev_section = if device_label.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"section-item\"><dt class=\"section-title\">Device</dt><dd class=\"field-mono\">{}</dd></div>",
            encode_safe(device_label)
        )
    };
    let inner = format!(
        "<section class=\"card\"><h1>Device Approved</h1><dl class=\"section-list\">{dev_section}<div class=\"section-item\"><dt class=\"section-title\">Status</dt><dd class=\"field-value\">Approved</dd></div></dl><p>Return to your Mac terminal and press Enter to save the device credential to Keychain and finish setup.</p><div class=\"card-actions\"><a href=\"/account\" class=\"btn btn-secondary\">Relay Account &amp; Devices</a></div></section>"
    );
    render_shell("Device Approved", "shell shell-single", "", &inner)
}

pub struct ActiveWorkspaceView {
    pub label: String,
    pub device_label: String,
    pub mode: String,
    pub auto_approve: bool,
    pub host_command: bool,
    pub ops_count: u64,
    pub online: bool,
}

pub struct PairedDeviceView {
    pub id: String,
    pub label: String,
    pub active: bool,
}

pub struct AccountPageView {
    pub active_workspace: Option<ActiveWorkspaceView>,
    pub pinned_callback: Option<String>,
    pub devices: Vec<PairedDeviceView>,
}

pub fn render_account_page(view: &AccountPageView, csrf: &str) -> String {
    let c = encode_double_quoted_attribute(csrf);

    let ws_card = match &view.active_workspace {
        Some(ws) => {
            let status_text = if ws.online {
                "Online"
            } else {
                "Offline (idle)"
            };
            let lbl = encode_safe(&ws.label);
            let dev_lbl = encode_safe(&ws.device_label);
            let mode = encode_safe(&ws.mode);
            let approval = if ws.auto_approve { "auto" } else { "manual" };
            let host_cmd = if ws.host_command { "on" } else { "off" };
            let ops = ws.ops_count;
            format!(
                "<section class=\"card\"><h2>Active Workspace</h2><dl class=\"section-list\"><div class=\"section-item\"><dt class=\"section-title\">Status</dt><dd class=\"field-value\">{status_text}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Workspace</dt><dd class=\"field-mono\">{lbl}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Device</dt><dd class=\"field-mono\">{dev_lbl}</dd></div><div class=\"section-item\"><dt class=\"section-title\">Capabilities</dt><dd class=\"field-mono\">mode: {mode} · approval: {approval} · host-cmd: {host_cmd} · ops: {ops}</dd></div></dl><form method=\"post\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><button type=\"submit\" name=\"target\" value=\"stop\" class=\"btn btn-secondary\">End Workspace Session</button></form></section>"
            )
        }
        None => format!(
            "<section class=\"card\"><h2>Active Workspace</h2><p>No active workspace session. Run <span class=\"field-mono\">{} .</span> on a paired Mac to connect.</p></section>",
            encode_safe(APP_BIN)
        ),
    };

    let cb_card = match &view.pinned_callback {
        Some(uri) => {
            let uri_e = encode_safe(uri);
            format!(
                "<section class=\"card\"><h2>OAuth Callback URI</h2><dl class=\"section-list section-list-flush\"><div class=\"section-item\"><dt class=\"section-title\">Status</dt><dd class=\"field-value\">Pinned</dd></div><div class=\"section-item\"><dt class=\"section-title\">Callback URI</dt><dd class=\"field-mono uri-text\">{uri_e}</dd></div></dl></section>"
            )
        }
        None => format!(
            "<section class=\"card\"><h2>OAuth Callback URI</h2><p>Pin the Google-issued redirect URI for your Gemini integration.</p><form method=\"post\" class=\"stack-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><label class=\"section-title field-label\" for=\"callback-input\">Callback URI</label><div class=\"input-row\"><input id=\"callback-input\" class=\"text-input field-mono\" name=\"callback\" type=\"url\" placeholder=\"https://oauth-redirect.googleusercontent.com/r/...\" required><button type=\"submit\" name=\"target\" value=\"callback\" class=\"btn btn-primary\">Pin Callback URI</button></div></form></section>"
        ),
    };

    let devices_body = if view.devices.is_empty() {
        String::from("<p>No Mac devices are currently paired with this relay.</p>")
    } else {
        let mut items = String::from("<div class=\"device-list\">");
        for dev in &view.devices {
            let lbl = encode_safe(&dev.label);
            let id_text = encode_safe(&dev.id);
            let id_attr = encode_double_quoted_attribute(&dev.id);
            let active_note = if dev.active {
                "<span class=\"field-value\">· Active</span>"
            } else {
                ""
            };
            items.push_str(&format!(
                "<div class=\"device-row\"><div class=\"device-info\"><div class=\"device-heading\"><span class=\"section-title\">{lbl}</span>{active_note}</div><span class=\"meta-sub mono\">{id_text}</span></div><form method=\"post\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><details class=\"danger-confirm\"><summary class=\"btn btn-danger-outline\">Remove…</summary><div class=\"danger-confirm-panel\"><span class=\"danger-confirm-text\">Revoke this device credential?</span><button type=\"submit\" name=\"target\" value=\"{id_attr}\" class=\"btn btn-danger\">Confirm Remove</button></div></details></form></div>"
            ));
        }
        items.push_str("</div>");
        items
    };
    let devices_card =
        format!("<section class=\"card\"><h2>Paired Mac Devices</h2>{devices_body}</section>");

    let danger_card = format!(
        "<section class=\"card card-danger\"><h2>Danger Zone</h2><div class=\"section-list section-list-flush\"><div class=\"section-item\"><div class=\"section-title\">Revoke All Gemini Access</div><p class=\"section-desc\">Invalidate every active Gemini OAuth access and refresh token and terminate any active workspace session.</p><form method=\"post\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf\" value=\"{c}\"><details class=\"danger-confirm\"><summary class=\"btn btn-danger-outline\">Revoke All Gemini Access…</summary><div class=\"danger-confirm-panel\"><span class=\"danger-confirm-text\">Disconnect all Gemini sessions?</span><button type=\"submit\" name=\"target\" value=\"grants\" class=\"btn btn-danger\">Confirm Revoke All</button></div></details></form></div></div></section>"
    );

    let inner = format!(
        "<h1 class=\"page-title\">Relay Account &amp; Devices</h1>{ws_card}{cb_card}{devices_card}{danger_card}"
    );
    render_shell("Relay Account & Devices", "shell shell-account", "", &inner)
}

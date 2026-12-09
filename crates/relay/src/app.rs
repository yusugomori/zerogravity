use crate::auth::{
    bearer, mcp_owner, read_session_cookie, AuthContext, GoogleOidcProvider, OidcProvider,
};
use crate::jobs;
use crate::store::{atomic, system_clock, FirestoreStore, RecordStore};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Form, Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;
use zgy_protocol::{
    tools_schema, validate_tool_call, JobStatus, Problem, APP_BIN, APP_TITLE, INSTRUCTIONS,
    PROTOCOL_VERSION,
};

pub const MAX_BODY_BYTES: usize = 6 * 1024 * 1024;
pub const MCP_POLL_SAFETY_MARGIN: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct RelayConfig {
    pub public_origin: String,
    pub owner_email: String,
    pub secret_key: String,
    pub google_client_id: String,
    pub google_client_secret: String,
    pub mcp_client_secret: String,
    pub gemini_redirect_uri: String,
    pub wait_seconds: u64,
    pub poll_wait_seconds: u64,
}

impl RelayConfig {
    pub fn from_env() -> Result<Self, String> {
        let req_var = |k: &str| -> Result<String, String> {
            std::env::var(k).map_err(|_| format!("Missing required env var {k}"))
        };
        let cfg = Self {
            public_origin: req_var("PUBLIC_ORIGIN")?,
            owner_email: req_var("OWNER_EMAIL")?.trim().to_owned(),
            secret_key: req_var("SECRET_KEY")?,
            google_client_id: req_var("GOOGLE_CLIENT_ID")?,
            google_client_secret: req_var("GOOGLE_CLIENT_SECRET")?,
            mcp_client_secret: req_var("MCP_CLIENT_SECRET")?,
            gemini_redirect_uri: std::env::var("GEMINI_REDIRECT_URI").unwrap_or_default(),
            wait_seconds: 6,
            poll_wait_seconds: 18,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_https_url(&self.public_origin, true)?;
        if !is_valid_email(&self.owner_email) {
            return Err("OWNER_EMAIL must be a valid email address".into());
        }
        if !self.gemini_redirect_uri.is_empty() {
            validate_https_url(&self.gemini_redirect_uri, false)?;
        }
        if self.secret_key.is_empty()
            || self.google_client_id.is_empty()
            || self.google_client_secret.is_empty()
            || self.mcp_client_secret.is_empty()
        {
            return Err("Secrets and client identifiers must be non-empty".into());
        }
        Ok(())
    }
}

pub fn is_valid_email(raw: &str) -> bool {
    if raw.is_empty() || raw != raw.trim() || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.contains('.')
}

fn validate_https_url(raw: &str, bare_origin: bool) -> Result<(), String> {
    let parsed = Url::parse(raw).map_err(|_| format!("Invalid HTTPS URL: {raw}"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!("Must be a clean HTTPS URL: {raw}"));
    }
    if bare_origin && (raw.ends_with('/') || parsed.path() != "/" || parsed.query().is_some()) {
        return Err("PUBLIC_ORIGIN must be a bare HTTPS origin".into());
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub config: RelayConfig,
    pub store: Arc<dyn RecordStore>,
    pub oidc: Arc<dyn OidcProvider>,
}

impl AppState {
    fn auth_ctx(&self) -> AuthContext<'_> {
        AuthContext {
            store: self.store.as_ref(),
            oidc: &self.oidc,
            public_origin: &self.config.public_origin,
            owner_email: &self.config.owner_email,
            secret_key: &self.config.secret_key,
            google_client_id: &self.config.google_client_id,
            google_client_secret: &self.config.google_client_secret,
            mcp_client_secret: &self.config.mcp_client_secret,
            gemini_redirect_uri: &self.config.gemini_redirect_uri,
        }
    }
}

pub fn build_production_state() -> Result<AppState, String> {
    let config = RelayConfig::from_env()?;
    let clock = system_clock();
    let store = Arc::new(FirestoreStore::from_env(clock)?);
    let oidc = Arc::new(GoogleOidcProvider::new()?);
    Ok(AppState {
        config,
        store,
        oidc,
    })
}

pub fn create_router(state: AppState) -> Result<Router, String> {
    state.config.validate()?;
    let router = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_authorization_server),
        )
        .route("/google/callback", get(google_callback))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token_post))
        .route("/revoke", post(revoke_post))
        .route("/devices/pair", any(devices_pair_route))
        .route("/devices/exchange", any(devices_exchange_route))
        .route("/devices/:action", any(devices_action_route))
        .route("/pair/:pair_id", get(pair_get).post(pair_post))
        .route("/account", get(account_get).post(account_post))
        .route("/mcp", any(mcp_route))
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(state);
    Ok(router)
}

fn problem_response(err: Problem, path: &str, public_origin: &str) -> Response {
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST);
    let mut resp = (status, Json(json!({"error": err.message}))).into_response();
    if err.status == 401 && path == "/mcp" {
        let www = format!(
            "Bearer resource_metadata=\"{public_origin}/.well-known/oauth-protected-resource/mcp\""
        );
        if let Ok(hv) = HeaderValue::from_str(&www) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
    }
    resp
}

async fn security_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if let Some(origin_hdr) = req.headers().get(header::ORIGIN) {
        if origin_hdr.to_str().ok() != Some(state.config.public_origin.as_str()) {
            let mut denied = problem_response(
                Problem::new("Origin not allowed", 403),
                &path,
                &state.config.public_origin,
            );
            apply_security_headers(&method, &mut denied);
            return denied;
        }
    }
    if let Some(len_hdr) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if len_hdr > MAX_BODY_BYTES {
            let mut too_large = (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "Payload too large"})),
            )
                .into_response();
            apply_security_headers(&method, &mut too_large);
            return too_large;
        }
    }

    let mut resp = next.run(req).await;
    if resp.status() == StatusCode::PAYLOAD_TOO_LARGE {
        resp = (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "Payload too large"})),
        )
            .into_response();
    }
    apply_security_headers(&method, &mut resp);
    resp
}

fn apply_security_headers(method: &Method, resp: &mut Response) {
    let is_html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    let is_html_get_ok = method == Method::GET && resp.status() == StatusCode::OK && is_html;
    let referrer = if is_html_get_ok {
        "same-origin"
    } else {
        "no-referrer"
    };
    let csp = if is_html {
        crate::ui::html_csp_header().clone()
    } else {
        HeaderValue::from_static(crate::ui::API_CSP_HEADER)
    };
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static(referrer));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CONTENT_SECURITY_POLICY, csp);
}

async fn fallback_handler(uri: Uri) -> Response {
    let p = uri.path();
    if p == "/mcp" || p == "/devices" || p.starts_with("/mcp/") || p.starts_with("/devices/") {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "Not found"}))).into_response();
    }
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

async fn oauth_protected_resource(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "resource": format!("{}/mcp", state.config.public_origin),
        "authorization_servers": [state.config.public_origin],
        "scopes_supported": ["workspace"],
        "bearer_methods_supported": ["header"],
    }))
}

async fn oauth_authorization_server(State(state): State<AppState>) -> Json<Value> {
    let origin = &state.config.public_origin;
    Json(json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "revocation_endpoint": format!("{origin}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "scopes_supported": ["workspace"],
    }))
}

async fn google_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res =
        tokio::task::spawn_blocking(move || state.auth_ctx().handle_google_callback(&query, sess))
            .await
            .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/google/callback", ""),
    }
}

fn path_and_query(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned())
}

async fn authorize_get(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state.auth_ctx().handle_authorize(
            &Method::GET,
            &headers,
            &pq,
            &query,
            &HashMap::new(),
            sess,
        )
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/authorize", &origin),
    }
}

async fn authorize_post(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state
            .auth_ctx()
            .handle_authorize(&Method::POST, &headers, &pq, &query, &form, sess)
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/authorize", &origin),
    }
}

async fn token_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let origin = state.config.public_origin.clone();
    let res = tokio::task::spawn_blocking(move || state.auth_ctx().handle_token(&headers, &form))
        .await
        .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok((code, body)) => (code, Json(body)).into_response(),
        Err(err) => problem_response(err, "/token", &origin),
    }
}

async fn revoke_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let origin = state.config.public_origin.clone();
    let res = tokio::task::spawn_blocking(move || state.auth_ctx().handle_revoke(&headers, &form))
        .await
        .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(code) => (code, "").into_response(),
        Err(err) => problem_response(err, "/revoke", &origin),
    }
}

fn parse_json_object(headers: &HeaderMap, body: &Bytes) -> Result<Value, Problem> {
    if body.len() > MAX_BODY_BYTES {
        return Err(Problem::new("Payload too large", 413));
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ct.starts_with("application/json") {
        return Err(Problem::bad_request("JSON object required"));
    }
    let val: Value =
        serde_json::from_slice(body).map_err(|_| Problem::bad_request("JSON object required"))?;
    if !val.is_object() {
        return Err(Problem::bad_request("JSON object required"));
    }
    Ok(val)
}

async fn devices_pair_route(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"error": "Method not allowed"})),
        )
            .into_response();
    }
    let origin = state.config.public_origin.clone();
    let data = match parse_json_object(&headers, &body) {
        Ok(d) => d,
        Err(err) => return problem_response(err, "/devices/pair", &origin),
    };
    let res = tokio::task::spawn_blocking(move || state.auth_ctx().handle_new_pair(&data))
        .await
        .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => problem_response(err, "/devices/pair", &origin),
    }
}

async fn devices_exchange_route(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"error": "Method not allowed"})),
        )
            .into_response();
    }
    let origin = state.config.public_origin.clone();
    let data = match parse_json_object(&headers, &body) {
        Ok(d) => d,
        Err(err) => return problem_response(err, "/devices/exchange", &origin),
    };
    let res = tokio::task::spawn_blocking(move || state.auth_ctx().handle_pair_exchange(&data))
        .await
        .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => problem_response(err, "/devices/exchange", &origin),
    }
}

async fn devices_action_route(
    State(state): State<AppState>,
    Path(action): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req_path = format!("/devices/{action}");
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"error": "Method not allowed"})),
        )
            .into_response();
    }
    let origin = state.config.public_origin.clone();
    let data = match parse_json_object(&headers, &body) {
        Ok(d) => d,
        Err(err) => return problem_response(err, &req_path, &origin),
    };
    if !matches!(
        action.as_str(),
        "start" | "stop" | "status" | "poll" | "begin" | "finish"
    ) {
        return problem_response(
            Problem::new("Unknown device action", 404),
            &req_path,
            &origin,
        );
    }
    let token = match bearer(&headers) {
        Ok(t) => t,
        Err(err) => return problem_response(err, &req_path, &origin),
    };

    let wait_enabled = action == "poll" && data.get("wait").and_then(Value::as_bool) == Some(true);
    let max_wait = Duration::from_secs(state.config.wait_seconds.min(3));
    let deadline = Instant::now() + max_wait;

    loop {
        let st = state.clone();
        let act = action.clone();
        let tok = token.clone();
        let payload = data.clone();
        let res = tokio::task::spawn_blocking(move || {
            atomic(st.store.as_ref(), |tx| {
                let dev = jobs::device_identity(tx, &tok)?;
                jobs::device_call(tx, &dev, &act, &payload)
            })
        })
        .await
        .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));

        match res {
            Ok(val) => {
                if wait_enabled
                    && val.get("job").is_none_or(Value::is_null)
                    && Instant::now() < deadline
                {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    tokio::time::sleep(rem.min(Duration::from_millis(500))).await;
                    continue;
                }
                return (StatusCode::OK, Json(val)).into_response();
            }
            Err(err) => return problem_response(err, &req_path, &origin),
        }
    }
}

async fn pair_get(
    State(state): State<AppState>,
    Path(pair_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state.auth_ctx().handle_approve_pair(
            &pair_id,
            &Method::GET,
            &headers,
            &pq,
            &HashMap::new(),
            sess,
        )
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/pair", &origin),
    }
}

async fn pair_post(
    State(state): State<AppState>,
    Path(pair_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state
            .auth_ctx()
            .handle_approve_pair(&pair_id, &Method::POST, &headers, &pq, &form, sess)
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/pair", &origin),
    }
}

async fn account_get(State(state): State<AppState>, uri: Uri, headers: HeaderMap) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state
            .auth_ctx()
            .handle_account(&Method::GET, &headers, &pq, &HashMap::new(), sess)
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/account", &origin),
    }
}

async fn account_post(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let pq = path_and_query(&uri);
    let origin = state.config.public_origin.clone();
    let sess = read_session_cookie(&headers, &state.config.secret_key);
    let res = tokio::task::spawn_blocking(move || {
        state
            .auth_ctx()
            .handle_account(&Method::POST, &headers, &pq, &form, sess)
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    match res {
        Ok(resp) => resp,
        Err(err) => problem_response(err, "/account", &origin),
    }
}

async fn mcp_route(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"error": "Method not allowed"})),
        )
            .into_response();
    }
    let origin = state.config.public_origin.clone();
    if body.len() > MAX_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "Payload too large"})),
        )
            .into_response();
    }
    let token = match bearer(&headers) {
        Ok(t) => t,
        Err(err) => return problem_response(err, "/mcp", &origin),
    };

    let resource = format!("{origin}/mcp");
    let st_auth = state.clone();
    let tok_auth = token.clone();
    let res_auth = resource.clone();
    let auth_check = tokio::task::spawn_blocking(move || {
        atomic(st_auth.store.as_ref(), |tx| {
            mcp_owner(tx, &tok_auth, &res_auth)
        })
    })
    .await
    .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)));
    if let Err(err) = auth_check {
        return problem_response(err, "/mcp", &origin);
    }

    if let Some(ver) = headers
        .get("MCP-Protocol-Version")
        .and_then(|v| v.to_str().ok())
    {
        if ver != PROTOCOL_VERSION {
            return problem_response(
                Problem::bad_request("Unsupported MCP version"),
                "/mcp",
                &origin,
            );
        }
    }

    let q: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return problem_response(
                Problem::bad_request("Invalid JSON-RPC message"),
                "/mcp",
                &origin,
            )
        }
    };
    if q.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return problem_response(
            Problem::bad_request("Invalid JSON-RPC message"),
            "/mcp",
            &origin,
        );
    }

    let rpc_method = q.get("method").and_then(Value::as_str);
    if q.get("id").is_none() && rpc_method.is_some_and(|m| m.starts_with("notifications/")) {
        return (StatusCode::ACCEPTED, "").into_response();
    }

    let Some(rid) = q
        .get("id")
        .filter(|v| v.is_string() || v.is_i64() || v.is_u64())
    else {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32600, "message": "Invalid request id"}
            })),
        )
            .into_response();
    };
    let rid = rid.clone();

    match rpc_method {
        Some("initialize") => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": APP_BIN,
                            "title": APP_TITLE,
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": INSTRUCTIONS,
                    }
                })),
            )
                .into_response();
        }
        Some("ping") => {
            return (
                StatusCode::OK,
                Json(json!({"jsonrpc": "2.0", "id": rid, "result": {}})),
            )
                .into_response();
        }
        Some("tools/list") => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"tools": tools_schema()}
                })),
            )
                .into_response();
        }
        Some("tools/call") => {}
        _ => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32601, "message": "Method not found"}
                })),
            )
                .into_response();
        }
    }

    let params = q.get("params").and_then(Value::as_object);
    let tool_name = params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let tool_args = params
        .and_then(|p| p.get("arguments"))
        .cloned()
        .unwrap_or(Value::Null);

    if tool_name.is_empty() || !validate_tool_call(&tool_name, &tool_args) {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32602, "message": "Unknown tool or invalid arguments"}
            })),
        )
            .into_response();
    }

    let run_once = |t_name: String, t_args: Value| {
        let st = state.clone();
        let tok = token.clone();
        let res_url = resource.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                atomic(st.store.as_ref(), |tx| {
                    let owner = mcp_owner(tx, &tok, &res_url)?;
                    jobs::call(tx, &owner, &t_name, &t_args)
                })
            })
            .await
            .unwrap_or_else(|e| Err(Problem::new(e.to_string(), 500)))
        }
    };

    let wait_secs = if tool_name == "get_operation" {
        state.config.poll_wait_seconds
    } else {
        state.config.wait_seconds
    };
    let end = Instant::now() + Duration::from_secs(wait_secs);

    let (result_json, is_error) = match run_once(tool_name.clone(), tool_args.clone()).await {
        Ok(mut res) => {
            while matches!(
                res.get("status").and_then(Value::as_str),
                Some("pending" | "awaiting_approval" | "running")
            ) && end.saturating_duration_since(Instant::now()) >= MCP_POLL_SAFETY_MARGIN
            {
                let slack = end
                    .saturating_duration_since(Instant::now())
                    .saturating_sub(MCP_POLL_SAFETY_MARGIN);
                let sleep_for = slack
                    .saturating_sub(Duration::from_millis(50))
                    .min(Duration::from_secs(1));
                if sleep_for.is_zero() {
                    break;
                }
                tokio::time::sleep(sleep_for).await;
                if end.saturating_duration_since(Instant::now()) < MCP_POLL_SAFETY_MARGIN {
                    break;
                }
                let poll_args = json!({
                    "workspace": tool_args["workspace"],
                    "operation_id": res["operation_id"],
                });
                match run_once("get_operation".into(), poll_args).await {
                    Ok(next) => res = next,
                    Err(e) => {
                        if matches!(e.status, 401 | 403) && e.message == "Invalid MCP credentials" {
                            return problem_response(e, "/mcp", &origin);
                        }
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": rid,
                                "result": {
                                    "content": [{"type": "text", "text": json!({"error": e.message}).to_string()}],
                                    "isError": true
                                }
                            })),
                        )
                            .into_response();
                    }
                }
            }
            let failed = res
                .get("status")
                .and_then(|v| serde_json::from_value::<JobStatus>(v.clone()).ok())
                .is_some_and(JobStatus::is_failure);
            (res, failed)
        }
        Err(e) => {
            if matches!(e.status, 401 | 403) && e.message == "Invalid MCP credentials" {
                return problem_response(e, "/mcp", &origin);
            }
            (json!({"error": e.message}), true)
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string(&result_json).unwrap_or_default()
                }],
                "isError": is_error,
            }
        })),
    )
        .into_response()
}

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use url::Url;
use zgy_protocol::{
    digest_str, Problem, APP_BIN, APP_TITLE, COMMAND_TIMEOUT_DEFAULT, MCP_CLIENT_ID,
};
use zgy_relay::app::{
    create_router, is_valid_email, AppState, RelayConfig, MCP_POLL_SAFETY_MARGIN,
};
use zgy_relay::auth::{
    bind_owner, encode_session, pkce_s256, OidcClaims, OidcProvider, SessionData,
};
use zgy_relay::jobs;
use zgy_relay::store::{
    atomic, decode_firestore_document, encode_firestore_doc_fields, MemoryStore, RecordStore,
};

const TEST_OWNER_EMAIL: &str = "owner@example.com";

struct FakeOidc {
    claims: Mutex<OidcClaims>,
}

impl FakeOidc {
    fn new(claims: OidcClaims) -> Self {
        Self {
            claims: Mutex::new(claims),
        }
    }
}

impl OidcProvider for FakeOidc {
    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> Result<String, Problem> {
        let mut url = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid email")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("prompt", "select_account");
        Ok(url.into())
    }

    fn exchange_code(
        &self,
        _client_id: &str,
        _client_secret: &str,
        _redirect_uri: &str,
        _code: &str,
        _expected_nonce: Option<&str>,
    ) -> Result<OidcClaims, Problem> {
        Ok(self.claims.lock().unwrap().clone())
    }
}

struct TestHarness {
    now_ms: Arc<AtomicU64>,
    store: Arc<MemoryStore>,
    origin: String,
    callback: String,
    mcp_secret: String,
    router: Router,
    owner_cookie: String,
    access: String,
    refresh: String,
    device: String,
    verifier: String,
}

struct HttpReply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl HttpReply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "expected json (status={}): {} / body={}",
                self.status,
                e,
                self.text()
            )
        })
    }

    fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    fn cookie_pair(&self) -> Option<String> {
        let raw = self.headers.get(header::SET_COOKIE)?.to_str().ok()?;
        raw.split(';').next().map(str::to_owned)
    }
}

impl TestHarness {
    async fn new(gemini_redirect_uri: &str) -> Self {
        let now_ms = Arc::new(AtomicU64::new(1_800_000_000_000));
        let clock_ms = Arc::clone(&now_ms);
        let store = Arc::new(MemoryStore::with_clock(Arc::new(move || {
            clock_ms.load(Ordering::SeqCst) as f64 / 1000.0
        })));
        let claims = OidcClaims {
            sub: "owner-id".into(),
            iss: "https://accounts.google.com".into(),
            email: TEST_OWNER_EMAIL.into(),
            email_verified: true,
        };
        atomic(store.as_ref(), |tx| {
            bind_owner(tx, &claims, TEST_OWNER_EMAIL)
        })
        .unwrap();

        let oidc = Arc::new(FakeOidc::new(claims));
        let origin = "https://relay.example".to_owned();
        let callback = "https://oauth-redirect.googleusercontent.com/r/default-cb".to_owned();
        let secret_key = "test-secret".to_owned();
        let mcp_secret = "client-password".to_owned();

        let config = RelayConfig {
            public_origin: origin.clone(),
            owner_email: TEST_OWNER_EMAIL.into(),
            secret_key: secret_key.clone(),
            google_client_id: "test-google-client".into(),
            google_client_secret: "test-google-secret".into(),
            mcp_client_secret: mcp_secret.clone(),
            gemini_redirect_uri: gemini_redirect_uri.to_owned(),
            wait_seconds: 0,
            poll_wait_seconds: 0,
        };
        let router = create_router(AppState {
            config,
            store: store.clone(),
            oidc: oidc.clone(),
        })
        .unwrap();

        let sess = SessionData {
            sub: Some("owner-id".into()),
            csrf: Some("csrf".into()),
            login_time: Some(store.now()),
            ..Default::default()
        };
        let owner_cookie = format!("relay_session={}", encode_session(&secret_key, &sess));
        let verifier = "V".repeat(64);

        let mut h = Self {
            now_ms,
            store,
            origin,
            callback: if gemini_redirect_uri.is_empty() {
                callback
            } else {
                gemini_redirect_uri.to_owned()
            },
            mcp_secret,
            router,
            owner_cookie,
            access: String::new(),
            refresh: String::new(),
            device: String::new(),
            verifier,
        };

        if !gemini_redirect_uri.is_empty() {
            let (acc, refr) = h.mint_tokens(&h.callback.clone()).await;
            h.access = acc;
            h.refresh = refr;
            h.device = h.pair("A").await;
        }
        h
    }

    fn advance_secs(&self, secs: u64) {
        self.now_ms.fetch_add(secs * 1000, Ordering::SeqCst);
    }

    async fn send(&self, req: Request<Body>) -> HttpReply {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        HttpReply {
            status,
            headers,
            body: bytes,
        }
    }

    async fn get_with_cookie(&self, path_and_query: &str, cookie: Option<&str>) -> HttpReply {
        let mut b = Request::builder().method(Method::GET).uri(path_and_query);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    async fn post_form(
        &self,
        path_and_query: &str,
        pairs: &[(&str, &str)],
        cookie: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> HttpReply {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(path_and_query)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        for (k, v) in extra_headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::from(encoded)).unwrap()).await
    }

    async fn post_json(
        &self,
        path: &str,
        payload: Value,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> HttpReply {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tok) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        for (k, v) in extra_headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::from(payload.to_string())).unwrap())
            .await
    }

    fn auth_query(&self, redirect_uri: &str, state: &str) -> String {
        let challenge = pkce_s256(&self.verifier);
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", MCP_CLIENT_ID)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge)
            .append_pair("state", state)
            .finish();
        format!("/authorize?{qs}")
    }

    async fn extract_csrf(&self, path_and_query: &str, cookie: &str) -> (String, String) {
        let page = self.get_with_cookie(path_and_query, Some(cookie)).await;
        assert_eq!(page.status, StatusCode::OK, "body={}", page.text());
        let next_cookie = page.cookie_pair().unwrap_or_else(|| cookie.to_owned());
        let re = Regex::new(r#"name="csrf" value="([^"]+)""#).unwrap();
        let csrf = re
            .captures(&page.text())
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
            .expect("csrf input in form");
        (csrf, next_cookie)
    }

    async fn mint_tokens(&mut self, redirect_uri: &str) -> (String, String) {
        let pq = self.auth_query(redirect_uri, "state");
        let (csrf, updated_cookie) = self.extract_csrf(&pq, &self.owner_cookie).await;
        self.owner_cookie = updated_cookie;
        let consent = self
            .post_form(&pq, &[("csrf", &csrf)], Some(&self.owner_cookie), &[])
            .await;
        assert_eq!(consent.status, StatusCode::FOUND);
        let loc = Url::parse(&consent.location()).unwrap();
        let params: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        assert_eq!(params.get("state").map(String::as_str), Some("state"));
        let code = params.get("code").unwrap().clone();

        let tok_res = self
            .post_form(
                "/token",
                &[
                    ("client_id", MCP_CLIENT_ID),
                    ("client_secret", &self.mcp_secret),
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", redirect_uri),
                    ("code_verifier", &self.verifier),
                ],
                None,
                &[],
            )
            .await;
        assert_eq!(tok_res.status, StatusCode::OK);
        let j = tok_res.json();
        assert_eq!(j["expires_in"], 3600);
        (
            j["access_token"].as_str().unwrap().to_owned(),
            j["refresh_token"].as_str().unwrap().to_owned(),
        )
    }

    async fn pair(&self, letter: &str) -> String {
        let proof = letter.repeat(40);
        let challenge = digest_str(&proof);
        let reply = self
            .post_json(
                "/devices/pair",
                json!({"challenge": challenge, "label": format!("Mac {letter}")}),
                None,
                &[],
            )
            .await
            .json();
        let pair_id = reply["pair"].as_str().unwrap();
        let ex_data = json!({"pair": pair_id, "secret": proof});
        assert_eq!(
            self.post_json("/devices/exchange", ex_data.clone(), None, &[])
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let pair_code = reply["code"].as_str().unwrap();
        let formatted_code = format!("{} {}", &pair_code[..3], &pair_code[3..]);
        let pair_path = format!("/pair/{pair_id}");
        let pair_get = self
            .get_with_cookie(&pair_path, Some(&self.owner_cookie))
            .await;
        assert_eq!(pair_get.status, StatusCode::OK);
        assert_eq!(
            pair_get.headers.get(header::CONTENT_SECURITY_POLICY),
            Some(zgy_relay::ui::html_csp_header())
        );
        assert!(pair_get.text().contains("Pair Mac Device"));
        assert!(pair_get.text().contains(&formatted_code));
        let approve = self
            .post_form(
                &pair_path,
                &[("csrf", "csrf")],
                Some(&self.owner_cookie),
                &[],
            )
            .await;
        assert_eq!(approve.status, StatusCode::OK);
        assert_eq!(
            approve.headers.get(header::CONTENT_SECURITY_POLICY),
            Some(zgy_relay::ui::html_csp_header())
        );
        assert!(approve.text().contains("<!doctype html>"));
        assert!(approve.text().contains("Device Approved"));
        assert_eq!(
            self.post_json("/devices/exchange", ex_data, None, &[])
                .await
                .status,
            StatusCode::OK
        );
        format!("device_{proof}")
    }

    async fn rpc(&self, method: &str, params: Value, token: Option<&str>) -> HttpReply {
        let tok = token.unwrap_or(&self.access);
        self.post_json(
            "/mcp",
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
            Some(tok),
            &[],
        )
        .await
    }

    async fn call_tool(&self, name: &str, args: Value) -> Value {
        let res = self
            .rpc("tools/call", json!({"name": name, "arguments": args}), None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "body={}", res.text());
        let outer = res.json();
        let txt = outer["result"]["content"][0]["text"]
            .as_str()
            .expect("mcp text content");
        serde_json::from_str(txt).unwrap()
    }

    async fn device_call(&self, action: &str, args: Value, token: Option<&str>) -> HttpReply {
        let tok = token.unwrap_or(&self.device);
        self.post_json(&format!("/devices/{action}"), args, Some(tok), &[])
            .await
    }

    async fn start_workspace(&self, host_command: bool, auto_approve: bool) {
        let res = self
            .device_call(
                "start",
                json!({
                    "workspace": "work",
                    "mode": "project",
                    "label": "project",
                    "host_command": host_command,
                    "auto_approve": auto_approve,
                }),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn protocol_and_separate_credentials() {
    let h = TestHarness::new("https://client.example/callback").await;

    let unauth = h.post_json("/mcp", json!({}), None, &[]).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    let www = unauth
        .headers
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("resource_metadata"));

    let meta = h
        .get_with_cookie("/.well-known/oauth-authorization-server", None)
        .await
        .json();
    assert_eq!(meta["issuer"], h.origin);

    let init = h.rpc("initialize", json!({}), None).await.json()["result"].clone();
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["serverInfo"]["name"], APP_BIN);
    assert_eq!(init["serverInfo"]["title"], APP_TITLE);
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    let instr = init["instructions"].as_str().unwrap();
    assert!(instr.contains("strictly one by one"));
    assert!(instr.contains("up to 256 files"));
    assert!(instr.contains("require_approval"));
    assert!(instr.contains("ask_mac"));
    assert!(instr.contains("awaiting_approval"));

    let tools = h.rpc("tools/list", json!({}), None).await.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 9);
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"propose_command"));
    assert!(names.contains(&"ask_mac"));

    for t in &tools {
        let name = t["name"].as_str().unwrap();
        let ann = &t["annotations"];
        assert_eq!(ann["destructiveHint"], false, "tool={name}");
        assert_eq!(ann["openWorldHint"], false, "tool={name}");
        match name {
            "current_workspace" | "list_files" | "read_file" | "read_files" | "get_operation" => {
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

    let offline_ws = h.call_tool("current_workspace", json!({})).await;
    assert_eq!(offline_ws["online"], false);
    assert_eq!(
        offline_ws["message"],
        format!("Run {APP_BIN} . in the desired directory on the Mac.")
    );
    assert_eq!(
        h.rpc("initialize", json!({}), Some(&h.device)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.device_call("status", json!({}), Some(&h.access))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.post_json(
            "/mcp",
            json!({}),
            Some(&h.access),
            &[("Origin", "https://untrusted.example")],
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let get_mcp = h.get_with_cookie("/mcp", None).await;
    assert_eq!(get_mcp.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(get_mcp.json().get("error").is_some());

    let get_poll = h.get_with_cookie("/devices/poll", None).await;
    assert_eq!(get_poll.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(get_poll.json().get("error").is_some());

    let big_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {}", h.access))
        .body(Body::from(vec![b'x'; 6 * 1024 * 1024 + 1024]))
        .unwrap();
    let big_res = h.send(big_req).await;
    assert_eq!(big_res.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(big_res.json()["error"], "Payload too large");
}

#[tokio::test]
async fn anonymous_google_redirect_keeps_owner_email_private() {
    let h = TestHarness::new("https://client.example/callback").await;
    let res = h.get_with_cookie("/account", None).await;
    assert_eq!(res.status, StatusCode::FOUND);
    let loc = res.location();
    let parsed = Url::parse(&loc).unwrap();
    assert_eq!(parsed.host_str(), Some("accounts.google.com"));
    let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert!(!q.contains_key("login_hint"));
    assert!(!loc.contains(TEST_OWNER_EMAIL));
    assert!(!res.text().contains(TEST_OWNER_EMAIL));
}

#[tokio::test]
async fn first_consent_registers_callback_and_finishes_original_request() {
    let h = TestHarness::new("").await;
    let cb = "https://oauth-redirect.googleusercontent.com/a/gemini-connection";
    let pq = h.auth_query(cb, "opaque +/?&");

    let login = h.get_with_cookie(&pq, None).await;
    assert_eq!(login.status, StatusCode::FOUND);
    let visitor_cookie = login.cookie_pair().unwrap();
    let google_url = Url::parse(&login.location()).unwrap();
    assert_eq!(google_url.host_str(), Some("accounts.google.com"));
    let g_params: std::collections::HashMap<_, _> = google_url.query_pairs().into_owned().collect();
    let oauth_state = g_params.get("state").unwrap();

    let cb_path = format!(
        "/google/callback?state={}&code=ok",
        url::form_urlencoded::byte_serialize(oauth_state.as_bytes()).collect::<String>()
    );
    let resume = h.get_with_cookie(&cb_path, Some(&visitor_cookie)).await;
    assert_eq!(resume.status, StatusCode::FOUND);
    let visitor_cookie = resume.cookie_pair().unwrap();
    assert_eq!(resume.location(), pq);

    let (visitor_csrf, visitor_cookie) = h.extract_csrf(&pq, &visitor_cookie).await;
    let rival_cb = format!("{cb}-other");
    let rival_pq = h.auth_query(&rival_cb, "opaque +/?&");
    let (rival_csrf, owner_cookie) = h.extract_csrf(&rival_pq, &h.owner_cookie).await;

    assert!(atomic(h.store.as_ref(), |tx| tx.get("client-callback"))
        .unwrap()
        .is_none());

    assert_eq!(
        h.post_form(
            &rival_pq,
            &[("csrf", &visitor_csrf)],
            Some(&visitor_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.post_form(&pq, &[], Some(&visitor_cookie), &[])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert!(atomic(h.store.as_ref(), |tx| tx.get("client-callback"))
        .unwrap()
        .is_none());

    let consent = h
        .post_form(
            &pq,
            &[("csrf", &visitor_csrf)],
            Some(&visitor_cookie),
            &[("Origin", &h.origin), ("Accept", "text/html,*/*;q=0.8")],
        )
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    assert_eq!(
        consent
            .headers
            .get(header::REFERRER_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-referrer"
    );
    let refresh_re = Regex::new(r#"http-equiv="refresh" content="0;url=([^"]+)""#).unwrap();
    let raw_target = refresh_re
        .captures(&consent.text())
        .unwrap()
        .get(1)
        .unwrap()
        .as_str()
        .replace("&amp;", "&");
    let ret_url = Url::parse(&raw_target).unwrap();
    assert_eq!(
        format!(
            "{}://{}{}",
            ret_url.scheme(),
            ret_url.host_str().unwrap(),
            ret_url.path()
        ),
        cb
    );
    let ret_q: std::collections::HashMap<_, _> = ret_url.query_pairs().into_owned().collect();
    assert_eq!(ret_q.get("state").map(String::as_str), Some("opaque +/?&"));
    let code = ret_q.get("code").unwrap();

    let tok_res = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", cb),
                ("code_verifier", &h.verifier),
            ],
            None,
            &[],
        )
        .await;
    assert_eq!(tok_res.status, StatusCode::OK);
    assert_eq!(tok_res.json()["expires_in"], 3600);

    assert_eq!(
        h.post_form(
            &rival_pq,
            &[("csrf", &rival_csrf)],
            Some(&owner_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        atomic(h.store.as_ref(), |tx| tx.get("client-callback"))
            .unwrap()
            .unwrap()["uri"],
        cb
    );
}

#[tokio::test]
async fn invalid_first_callback_and_callback_registration_owner_only() {
    let h = TestHarness::new("").await;
    for bad in [
        "",
        "https://different.example/r/example",
        "https://oauth-redirect.googleusercontent.com/r/example?next=other",
    ] {
        let pq = h.auth_query(bad, "st");
        assert_eq!(
            h.get_with_cookie(&pq, None).await.status,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(atomic(h.store.as_ref(), |tx| tx.get("client-callback"))
        .unwrap()
        .is_none());

    let cb = "https://oauth-redirect.googleusercontent.com/r/my-gemini-app";
    assert_eq!(
        h.post_form(
            "/account",
            &[("target", "callback"), ("callback", cb)],
            Some(&h.owner_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.post_form(
            "/account",
            &[
                ("csrf", "csrf"),
                ("target", "callback"),
                ("callback", "https://other.example"),
            ],
            Some(&h.owner_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        h.post_form(
            "/account",
            &[("csrf", "csrf"), ("target", "callback"), ("callback", cb)],
            Some(&h.owner_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::FOUND
    );
    let cb2 = format!("{cb}2");
    assert_eq!(
        h.post_form(
            "/account",
            &[("csrf", "csrf"), ("target", "callback"), ("callback", &cb2)],
            Some(&h.owner_cookie),
            &[],
        )
        .await
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.get_with_cookie(&h.auth_query(cb, "s"), Some(&h.owner_cookie))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        h.get_with_cookie(&h.auth_query(&cb2, "s"), Some(&h.owner_cookie))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn account_form_and_expired_post_csp_safe_relogin() {
    let h = TestHarness::new("").await;
    let page = h.get_with_cookie("/account", Some(&h.owner_cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(
        page.headers
            .get(header::REFERRER_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        "same-origin"
    );
    assert_eq!(
        page.headers.get(header::CONTENT_SECURITY_POLICY),
        Some(zgy_relay::ui::html_csp_header())
    );
    let account_html = page.text();
    assert!(account_html.contains("Relay Account &amp; Devices"));
    assert!(account_html.contains("Active Workspace"));
    assert!(account_html.contains("OAuth Callback URI"));
    assert!(account_html.contains("Paired Mac Devices"));
    assert!(account_html.contains("Danger Zone"));
    assert!(!account_html.contains("style=\""));
    let api_res = h
        .get_with_cookie("/.well-known/oauth-protected-resource", None)
        .await;
    assert_eq!(
        api_res
            .headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        zgy_relay::ui::API_CSP_HEADER
    );

    let cb = "https://oauth-redirect.googleusercontent.com/r/example";
    for bad_origin in ["null", "https://different.example"] {
        assert_eq!(
            h.post_form(
                "/account",
                &[("csrf", "csrf"), ("target", "callback"), ("callback", cb)],
                Some(&h.owner_cookie),
                &[("Origin", bad_origin)],
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        h.post_form(
            "/account",
            &[("csrf", "csrf"), ("target", "callback"), ("callback", cb)],
            Some(&h.owner_cookie),
            &[("Origin", &h.origin)],
        )
        .await
        .status,
        StatusCode::FOUND
    );

    h.advance_secs(905);
    let post_res = h
        .post_form(
            "/account",
            &[("csrf", "csrf"), ("target", "stop")],
            Some(&h.owner_cookie),
            &[("Origin", &h.origin), ("Accept", "text/html")],
        )
        .await;
    assert_eq!(post_res.status, StatusCode::OK);
    let refresh_re = Regex::new(r#"http-equiv="refresh" content="0;url=([^"]+)""#).unwrap();
    let target = refresh_re
        .captures(&post_res.text())
        .unwrap()
        .get(1)
        .unwrap()
        .as_str()
        .replace("&amp;", "&");
    assert_eq!(
        Url::parse(&target).unwrap().host_str(),
        Some("accounts.google.com")
    );
    assert_eq!(
        h.get_with_cookie("/account", Some(&h.owner_cookie))
            .await
            .status,
        StatusCode::FOUND
    );
}

#[tokio::test]
async fn owner_pinning_and_revoke() {
    let h = TestHarness::new("https://client.example/callback").await;
    let bad_cases = [
        OidcClaims {
            sub: "another".into(),
            iss: "https://accounts.google.com".into(),
            email: TEST_OWNER_EMAIL.into(),
            email_verified: true,
        },
        OidcClaims {
            sub: "owner-id".into(),
            iss: "https://accounts.google.com".into(),
            email: TEST_OWNER_EMAIL.into(),
            email_verified: false,
        },
        OidcClaims {
            sub: "owner-id".into(),
            iss: "https://accounts.google.com".into(),
            email: "different@gmail.com".into(),
            email_verified: true,
        },
        OidcClaims {
            sub: "owner-id".into(),
            iss: "https://other.example".into(),
            email: TEST_OWNER_EMAIL.into(),
            email_verified: true,
        },
    ];
    for c in bad_cases {
        assert!(atomic(h.store.as_ref(), |tx| bind_owner(tx, &c, TEST_OWNER_EMAIL)).is_err());
    }

    assert!(is_valid_email("owner@example.com"));
    assert!(is_valid_email("user.name+tag@sub.domain.dev"));
    for bad_email in [
        "",
        "owner",
        "@example.com",
        "owner@",
        "owner@localhost",
        "owner@.example.com",
        "owner@example.com.",
        "owner@ex@mple.com",
        "owner @example.com",
        " owner@example.com",
    ] {
        assert!(!is_valid_email(bad_email), "bad_email={bad_email}");
        let bad_cfg = RelayConfig {
            public_origin: "https://relay.example".into(),
            owner_email: bad_email.into(),
            secret_key: "s".into(),
            google_client_id: "c".into(),
            google_client_secret: "cs".into(),
            mcp_client_secret: "ms".into(),
            gemini_redirect_uri: String::new(),
            wait_seconds: 0,
            poll_wait_seconds: 0,
        };
        assert!(bad_cfg.validate().is_err(), "bad_email={bad_email}");
    }
    let mixed_case_claims = OidcClaims {
        sub: "owner-id".into(),
        iss: "https://accounts.google.com".into(),
        email: "Owner@Example.COM".into(),
        email_verified: true,
    };
    assert!(atomic(h.store.as_ref(), |tx| {
        bind_owner(tx, &mixed_case_claims, TEST_OWNER_EMAIL)
    })
    .is_ok());

    let refr_ok = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", &h.refresh),
            ],
            None,
            &[],
        )
        .await;
    assert_eq!(refr_ok.status, StatusCode::OK);
    let refr_json = refr_ok.json();
    assert_eq!(refr_json["refresh_token"], h.refresh);
    assert_eq!(refr_json["expires_in"], 3600);

    let refr_bad = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", &h.refresh),
                ("resource", "https://wrong.example"),
            ],
            None,
            &[],
        )
        .await;
    assert_eq!(refr_bad.status, StatusCode::BAD_REQUEST);

    let _ = h
        .post_form(
            "/account",
            &[("csrf", "csrf"), ("target", "grants")],
            Some(&h.owner_cookie),
            &[],
        )
        .await;
    assert_eq!(
        h.rpc("initialize", json!({}), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let after_revoke = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", &h.refresh),
            ],
            None,
            &[],
        )
        .await;
    assert_eq!(after_revoke.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn retries_devices_denial_and_timeout() {
    let mut h = TestHarness::new("https://client.example/callback").await;
    h.start_workspace(false, false).await;
    let other = h.pair("B").await;
    assert_eq!(
        h.device_call("poll", json!({"workspace": "work"}), Some(&other))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let args = json!({"workspace": "work", "operation_key": "one"});
    let job = h.call_tool("probe", args.clone()).await;
    assert_eq!(h.call_tool("probe", args.clone()).await, job);
    assert_eq!(
        h.call_tool(
            "probe",
            json!({"workspace": "work", "operation_key": "retry"})
        )
        .await,
        job
    );
    assert!(h
        .call_tool("list_files", args.clone())
        .await
        .get("error")
        .is_some());

    let leased = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    let info = json!({
        "workspace": "work",
        "operation_id": job["operation_id"],
        "lease": leased["lease"],
    });
    assert_eq!(
        h.device_call("begin", info.clone(), None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        h.device_call("begin", info, None).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.device_call("stop", json!({"workspace": "work"}), None)
            .await
            .status,
        StatusCode::CONFLICT
    );

    h.advance_secs(121);
    assert_eq!(
        h.call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": job["operation_id"]}),
        )
        .await["status"],
        "running"
    );
    h.advance_secs(540);
    assert_eq!(
        h.call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": job["operation_id"]}),
        )
        .await["status"],
        "unknown"
    );
    let refreshed = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", &h.refresh),
            ],
            None,
            &[],
        )
        .await
        .json();
    assert_eq!(refreshed["expires_in"], 3600);
    h.access = refreshed["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        h.call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": job["operation_id"]}),
        )
        .await["status"],
        "unknown"
    );
    assert_eq!(
        h.call_tool(
            "probe",
            json!({"workspace": "work", "operation_key": "two_offline"})
        )
        .await["error"],
        "Mac offline"
    );
    let poll_res = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await;
    assert_eq!(poll_res.status, StatusCode::OK);
    assert!(poll_res.json()["job"].is_null());

    let ws_info = h.call_tool("current_workspace", json!({})).await;
    assert_eq!(ws_info["online"], true);
    assert_eq!(ws_info["limits"]["read_files_limit"], 256);
    assert_eq!(
        ws_info["limits"]["command_timeout_default_seconds"],
        COMMAND_TIMEOUT_DEFAULT
    );
    assert!(ws_info["limits"].get("extensions").is_none());

    let next_job = h
        .call_tool(
            "probe",
            json!({"workspace": "work", "operation_key": "two"}),
        )
        .await;
    assert_eq!(next_job["status"], "pending");
}

#[tokio::test]
async fn probe_wait_and_lease_expiry() {
    let h = TestHarness::new("https://client.example/callback").await;
    assert_eq!(
        h.device_call(
            "start",
            json!({"workspace": "work", "mode": "probe", "label": "test"}),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );
    let args = json!({"workspace": "work", "operation_key": "one"});
    assert!(h
        .call_tool("list_files", args.clone())
        .await
        .get("error")
        .is_some());

    let op = h.call_tool("probe", args).await;
    let job = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();

    h.advance_secs(30);
    let waiting = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": op["operation_id"]}),
        )
        .await;
    assert_eq!(waiting["status"], "awaiting_approval");
    let waiting_msg = waiting["message"].as_str().unwrap();
    assert!(waiting_msg.contains("operator"));
    assert!(!waiting_msg.contains("[y/n/q]"));

    h.advance_secs(150);
    assert_eq!(
        h.call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": op["operation_id"]}),
        )
        .await["status"],
        "awaiting_approval"
    );

    h.advance_secs(125);
    let info = json!({
        "workspace": "work",
        "operation_id": op["operation_id"],
        "lease": job["lease"],
    });
    assert_eq!(
        h.device_call("begin", info, None).await.status,
        StatusCode::CONFLICT
    );
    let expired = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": op["operation_id"]}),
        )
        .await;
    assert_eq!(expired["status"], "expired");
    assert!(expired["result"].as_str().unwrap().contains("300"));
}

#[tokio::test]
async fn approval_messages_queue_expiry_and_token_ttl() {
    assert_eq!(MCP_POLL_SAFETY_MARGIN.as_secs(), 2);
    let h = TestHarness::new("https://client.example/callback").await;
    h.start_workspace(true, false).await;

    let cmd_op = h
        .call_tool(
            "propose_command",
            json!({
                "workspace": "work",
                "operation_key": "cmd-approval-msg",
                "command": "cargo test",
                "require_approval": true,
            }),
        )
        .await;
    let _ = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await;
    let cmd_waiting = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": cmd_op["operation_id"]}),
        )
        .await;
    assert_eq!(cmd_waiting["status"], "awaiting_approval");
    assert!(cmd_waiting["message"].as_str().unwrap().contains("[y/n/q]"));

    h.advance_secs(305);
    let cmd_expired = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": cmd_op["operation_id"]}),
        )
        .await;
    assert_eq!(cmd_expired["status"], "expired");
    assert!(cmd_expired["result"].as_str().unwrap().contains("300"));

    assert_eq!(
        h.device_call("poll", json!({"workspace": "work"}), None)
            .await
            .status,
        StatusCode::OK
    );

    let ask_op = h
        .call_tool(
            "ask_mac",
            json!({
                "workspace": "work",
                "operation_key": "ask-approval-msg",
                "message": "承認方針を入力してください",
            }),
        )
        .await;
    let ask_polled = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    let ask_waiting = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": ask_op["operation_id"]}),
        )
        .await;
    assert_eq!(ask_waiting["status"], "awaiting_approval");
    let ask_msg = ask_waiting["message"].as_str().unwrap();
    assert!(ask_msg.contains("operator"));
    assert!(!ask_msg.contains("[y/n/q]"));

    assert_eq!(
        h.device_call(
            "finish",
            json!({
                "workspace": "work",
                "operation_id": ask_op["operation_id"],
                "lease": ask_polled["lease"],
                "status": "denied",
                "result": "cancelled",
            }),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );

    let queued_op = h
        .call_tool(
            "list_files",
            json!({
                "workspace": "work",
                "operation_key": "queued-unpolled",
            }),
        )
        .await;
    assert_eq!(queued_op["status"], "pending");
    assert!(queued_op.get("message").is_none());

    h.advance_secs(1805);
    let queue_expired = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": queued_op["operation_id"]}),
        )
        .await;
    assert_eq!(queue_expired["status"], "expired");
    assert!(queue_expired["result"].as_str().unwrap().contains("30m"));

    h.advance_secs(1600);
    assert_eq!(
        h.rpc("ping", json!({}), None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn session_survives_job_ttl_and_unknown_outcome_with_sliding_ttl() {
    let mut h = TestHarness::new("https://client.example/callback").await;
    h.start_workspace(true, true).await;

    let first = h
        .call_tool(
            "probe",
            json!({"workspace": "work", "operation_key": "op1"}),
        )
        .await;
    let leased = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    let info = json!({
        "workspace": "work",
        "operation_id": first["operation_id"],
        "lease": leased["lease"],
    });
    assert_eq!(
        h.device_call("begin", info.clone(), None).await.status,
        StatusCode::OK
    );
    let mut fin = info;
    fin["status"] = json!("succeeded");
    fin["result"] = json!("ok");
    assert_eq!(
        h.device_call("finish", fin, None).await.status,
        StatusCode::OK
    );

    h.advance_secs(3605);
    let refreshed = h
        .post_form(
            "/token",
            &[
                ("client_id", MCP_CLIENT_ID),
                ("client_secret", &h.mcp_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", &h.refresh),
            ],
            None,
            &[],
        )
        .await
        .json();
    h.access = refreshed["access_token"].as_str().unwrap().to_owned();

    assert_eq!(
        h.device_call("poll", json!({"workspace": "work"}), None)
            .await
            .status,
        StatusCode::OK
    );
    let op1_id = first["operation_id"].as_str().unwrap();
    assert!(
        atomic(h.store.as_ref(), |tx| tx.get(&format!("job-{op1_id}")))
            .unwrap()
            .is_none()
    );

    let second = h
        .call_tool(
            "probe",
            json!({"workspace": "work", "operation_key": "op2"}),
        )
        .await;
    assert_eq!(second["status"], "pending");
    let leased2 = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    let info2 = json!({
        "workspace": "work",
        "operation_id": second["operation_id"],
        "lease": leased2["lease"],
    });
    assert_eq!(
        h.device_call("begin", info2, None).await.status,
        StatusCode::OK
    );

    h.advance_secs(3605);
    assert_eq!(
        h.device_call("poll", json!({"workspace": "work"}), None)
            .await
            .status,
        StatusCode::OK
    );
    let op2_id = second["operation_id"].as_str().unwrap();
    assert!(
        atomic(h.store.as_ref(), |tx| tx.get(&format!("job-{op2_id}")))
            .unwrap()
            .is_none()
    );

    let recovered = atomic(h.store.as_ref(), |tx| {
        jobs::call(
            tx,
            "owner-id",
            "probe",
            &json!({"workspace": "work", "operation_key": "op3"}),
        )
    })
    .unwrap();
    assert_eq!(recovered["status"], "pending");

    for _ in 0..2 {
        h.advance_secs(5 * 3600);
        assert_eq!(
            h.device_call("poll", json!({"workspace": "work"}), None)
                .await
                .status,
            StatusCode::OK
        );
    }

    h.advance_secs(8 * 3600 + 10);
    assert_eq!(
        h.device_call("poll", json!({"workspace": "work"}), None)
            .await
            .status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn tui_notes_user_messages_and_ask_mac_round_trip() {
    let h = TestHarness::new("https://client.example/callback").await;
    h.start_workspace(true, true).await;

    let edit_op = h
        .call_tool(
            "list_files",
            json!({
                "workspace": "work",
                "operation_key": "list-with-note",
                "note": "リポジトリ構成を確認しています",
            }),
        )
        .await;
    let polled = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    assert_eq!(
        polled["arguments"]["note"],
        "リポジトリ構成を確認しています"
    );

    let lease = polled["lease"].as_str().unwrap();
    assert_eq!(
        h.device_call(
            "begin",
            json!({"workspace": "work", "operation_id": edit_op["operation_id"], "lease": lease}),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        h.device_call(
            "finish",
            json!({
                "workspace": "work",
                "operation_id": edit_op["operation_id"],
                "lease": lease,
                "status": "succeeded",
                "result": "{\"files\":[\"Cargo.toml\"]}",
                "user_message": "ついでに README も確認して",
            }),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );

    let completed = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": edit_op["operation_id"]}),
        )
        .await;
    assert_eq!(completed["status"], "succeeded");
    assert_eq!(completed["user_message"], "ついでに README も確認して");

    let ask_op = h
        .call_tool(
            "ask_mac",
            json!({
                "workspace": "work",
                "operation_key": "ask-1",
                "message": "どのブランチで作業しますか？",
                "note": "ユーザーに作業方針を確認します",
            }),
        )
        .await;
    let ask_polled = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    assert_eq!(ask_polled["name"], "ask_mac");
    assert_eq!(
        ask_polled["arguments"]["message"],
        "どのブランチで作業しますか？"
    );
    let ask_lease = ask_polled["lease"].as_str().unwrap();
    assert_eq!(
        h.device_call(
            "begin",
            json!({"workspace": "work", "operation_id": ask_op["operation_id"], "lease": ask_lease}),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        h.device_call(
            "finish",
            json!({
                "workspace": "work",
                "operation_id": ask_op["operation_id"],
                "lease": ask_lease,
                "status": "succeeded",
                "result": "feat/rust-rewrite で進めてください",
            }),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );
    let ask_done = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": ask_op["operation_id"]}),
        )
        .await;
    assert_eq!(ask_done["status"], "succeeded");
    assert_eq!(ask_done["result"], "feat/rust-rewrite で進めてください");
}

#[test]
fn firestore_encoding_preserves_types_and_sets_ttl_timestamp() {
    let mut map = Map::new();
    map.insert("sub".into(), json!("owner-id"));
    map.insert("epoch".into(), json!(3));
    map.insert("active".into(), json!(true));
    map.insert("tags".into(), json!(["a", "b"]));
    map.insert("nested".into(), json!({"k": "v"}));
    map.insert("expires".into(), json!(1_800_000_000.0));

    let fields = encode_firestore_doc_fields(&map);
    assert_eq!(fields["sub"]["stringValue"], "owner-id");
    assert_eq!(fields["epoch"]["integerValue"], "3");
    assert_eq!(fields["active"]["booleanValue"], true);
    let ts = fields["delete_at"]["timestampValue"].as_str().unwrap();
    assert!(ts.ends_with('Z'));

    let decoded = decode_firestore_document(&json!({"fields": fields}));
    assert_eq!(decoded["sub"], "owner-id");
    assert_eq!(decoded["epoch"], 3);
    assert_eq!(decoded["active"], true);
    assert_eq!(decoded["tags"], json!(["a", "b"]));
    assert_eq!(decoded["nested"]["k"], "v");
    assert!(decoded.get("delete_at").is_none());
}

#[tokio::test]
async fn web_ui_follows_design_guidelines_across_screens() {
    let h = TestHarness::new("").await;
    let cb = "https://oauth-redirect.googleusercontent.com/r/guideline-test";
    let auth_page = h
        .get_with_cookie(&h.auth_query(cb, "st"), Some(&h.owner_cookie))
        .await;
    assert_eq!(auth_page.status, StatusCode::OK);
    assert_eq!(
        auth_page.headers.get(header::CONTENT_SECURITY_POLICY),
        Some(zgy_relay::ui::html_csp_header())
    );
    let auth_html = auth_page.text();
    assert!(auth_html.contains("<h1>Authorize Gemini Connection</h1>"));
    assert!(auth_html.contains("<dt class=\"section-title\">Client</dt>"));
    assert!(auth_html.contains(&format!("<dd class=\"field-mono\">{MCP_CLIENT_ID}</dd>")));
    assert!(auth_html.contains("<dt class=\"section-title\">Scope</dt>"));
    assert!(auth_html.contains("<dt class=\"section-title\">Callback URI</dt>"));
    assert!(auth_html.contains(
        "First-time setup: Approving this request permanently pins this callback URI for your relay."
    ));
    assert!(auth_html.contains("Register Callback &amp; Authorize"));
    assert!(!auth_html.contains("prefers-color-scheme"));
    assert!(!auth_html.contains("text-transform: uppercase"));
    assert!(!auth_html.contains("999px"));
    assert!(!auth_html.contains("style=\""));

    let h_active = TestHarness::new("https://client.example/callback").await;
    h_active.start_workspace(true, true).await;
    let acc_page = h_active
        .get_with_cookie("/account", Some(&h_active.owner_cookie))
        .await;
    assert_eq!(acc_page.status, StatusCode::OK);
    let acc_html = acc_page.text();
    assert!(acc_html.contains("Relay Account &amp; Devices"));
    assert!(acc_html.contains("Online"));
    assert!(acc_html.contains("End Workspace Session"));
    assert!(acc_html.contains("Pinned"));
    assert!(acc_html.contains("Active"));
    assert!(acc_html.contains("Confirm Remove"));
    assert!(acc_html.contains("Confirm Revoke All"));
}

#[tokio::test]
async fn large_mcp_edit_and_large_finish_payload_round_trip() {
    let h = TestHarness::new("https://client.example/callback").await;
    h.start_workspace(true, true).await;

    let large_src = "fn demo() {}\n".repeat(10_000);
    let edit_op = h
        .call_tool(
            "propose_edit",
            json!({
                "workspace": "work",
                "operation_key": "edit-large-http",
                "path": "crates/mac/src/demo.rs",
                "base_sha256": "new",
                "text": large_src,
            }),
        )
        .await;
    assert_eq!(edit_op["status"], "pending");

    let polled = h
        .device_call("poll", json!({"workspace": "work"}), None)
        .await
        .json()["job"]
        .clone();
    let lease = polled["lease"].as_str().unwrap();
    assert_eq!(
        h.device_call(
            "begin",
            json!({"workspace": "work", "operation_id": edit_op["operation_id"], "lease": lease}),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );

    let large_res = "r".repeat(800_000);
    let long_um = "注".repeat(6_000);
    assert_eq!(
        h.device_call(
            "finish",
            json!({
                "workspace": "work",
                "operation_id": edit_op["operation_id"],
                "lease": lease,
                "status": "succeeded",
                "result": large_res,
                "user_message": long_um,
            }),
            None,
        )
        .await
        .status,
        StatusCode::OK
    );

    let done = h
        .call_tool(
            "get_operation",
            json!({"workspace": "work", "operation_id": edit_op["operation_id"]}),
        )
        .await;
    assert_eq!(done["status"], "succeeded");
    assert_eq!(done["result"].as_str().unwrap().len(), 800_000);
    assert_eq!(
        done["user_message"].as_str().unwrap().chars().count(),
        6_000
    );
}

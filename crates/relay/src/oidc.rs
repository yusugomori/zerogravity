use crate::store::Transaction;
use axum::http::{header, HeaderMap, HeaderValue};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use percent_encoding::percent_decode_str;
use regex::Regex;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use url::Url;
use zgy_protocol::{digest_str, uid, Problem, MCP_CLIENT_ID};

type HmacSha256 = Hmac<Sha256>;

const SESSION_COOKIE: &str = "relay_session";

fn google_callback_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^https://oauth-redirect(?:-sandbox|-test)?\.googleusercontent\.com/(?:r|a)/[A-Za-z0-9_-]{1,256}$",
        )
        .expect("valid callback regex")
    })
}

pub(crate) fn sha64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid sha64 regex"))
}

pub(crate) fn verifier_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._~-]{43,128}$").expect("valid verifier regex"))
}

pub(crate) fn challenge_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{43}$").expect("valid challenge regex"))
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Bearer [A-Za-z0-9_-]{20,128}$").expect("valid bearer regex"))
}

pub fn pkce_s256(verifier: &str) -> String {
    let hash = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}

pub fn constant_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionData {
    pub sub: Option<String>,
    pub csrf: Option<String>,
    pub login_time: Option<f64>,
    pub oauth_state: Option<String>,
    pub oauth_nonce: Option<String>,
    pub next_url: Option<String>,
}

pub fn encode_session(secret_key: &str, session: &SessionData) -> String {
    let payload = serde_json::to_vec(session).expect("session serializes");
    let b64 = URL_SAFE_NO_PAD.encode(payload);
    let mut mac = HmacSha256::new_from_slice(secret_key.as_bytes()).expect("hmac key");
    mac.update(b64.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{b64}.{sig}")
}

pub fn decode_session(secret_key: &str, cookie_val: &str) -> Option<SessionData> {
    let (b64, sig) = cookie_val.split_once('.')?;
    let given_sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret_key.as_bytes()).ok()?;
    mac.update(b64.as_bytes());
    mac.verify_slice(&given_sig).ok()?;
    let bytes = URL_SAFE_NO_PAD.decode(b64).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn read_session_cookie(headers: &HeaderMap, secret_key: &str) -> SessionData {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k == SESSION_COOKIE {
                        if let Some(sess) = decode_session(secret_key, v) {
                            return sess;
                        }
                    }
                }
            }
        }
    }
    SessionData::default()
}

pub fn session_set_cookie_header(secret_key: &str, session: &SessionData) -> HeaderValue {
    let encoded = encode_session(secret_key, session);
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={encoded}; Path=/; HttpOnly; Secure; SameSite=Lax"
    ))
    .expect("valid cookie header")
}

pub fn form_token(csrf_key: &str, context: Option<&str>) -> String {
    match context {
        Some(ctx) => {
            let mut mac = HmacSha256::new_from_slice(csrf_key.as_bytes()).expect("hmac key");
            mac.update(ctx.as_bytes());
            let bytes = mac.finalize().into_bytes();
            let mut hex = String::with_capacity(64);
            for b in bytes {
                let _ = write!(&mut hex, "{b:02x}");
            }
            hex
        }
        None => csrf_key.to_owned(),
    }
}

pub fn verify_csrf(
    headers: &HeaderMap,
    session: &SessionData,
    form: &HashMap<String, String>,
    public_origin: &str,
    context: Option<&str>,
) -> Result<(), Problem> {
    if let Some(origin_hdr) = headers.get(header::ORIGIN) {
        if origin_hdr.to_str().ok() != Some(public_origin) {
            return Err(Problem::new("Origin not allowed", 403));
        }
    }
    let base_key = session.csrf.as_deref().unwrap_or_default();
    if base_key.is_empty() {
        return Err(Problem::new("Invalid consent form", 403));
    }
    let expected = form_token(base_key, context);
    let given = form.get("csrf").map(String::as_str).unwrap_or_default();
    if !constant_eq(&expected, given) {
        return Err(Problem::new("Invalid consent form", 403));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub sub: String,
    pub iss: String,
    pub email: String,
    pub email_verified: bool,
}

pub trait OidcProvider: Send + Sync {
    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> Result<String, Problem>;

    fn exchange_code(
        &self,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        code: &str,
        expected_nonce: Option<&str>,
    ) -> Result<OidcClaims, Problem>;
}

#[derive(Clone, Deserialize)]
struct DiscoveryDoc {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Clone, Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(Clone, Deserialize)]
struct JwkEntry {
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct IdTokenPayload {
    sub: String,
    iss: String,
    aud: Value,
    exp: u64,
    email: Option<String>,
    email_verified: Option<bool>,
    nonce: Option<String>,
}

pub struct GoogleOidcProvider {
    client: Client,
    discovery: Mutex<Option<DiscoveryDoc>>,
    jwks: Mutex<Option<JwksDoc>>,
}

impl GoogleOidcProvider {
    pub fn new() -> Result<Self, String> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            discovery: Mutex::new(None),
            jwks: Mutex::new(None),
        })
    }

    fn load_discovery(&self) -> Result<DiscoveryDoc, Problem> {
        {
            let guard = self.discovery.lock().expect("discovery lock");
            if let Some(doc) = guard.as_ref() {
                return Ok(doc.clone());
            }
        }
        let resp = self
            .client
            .get("https://accounts.google.com/.well-known/openid-configuration")
            .send()
            .map_err(|e| Problem::new(format!("OIDC discovery failed: {e}"), 502))?;
        let doc: DiscoveryDoc = resp
            .json()
            .map_err(|e| Problem::new(format!("OIDC discovery invalid: {e}"), 502))?;
        *self.discovery.lock().expect("discovery lock") = Some(doc.clone());
        Ok(doc)
    }

    fn load_jwks(&self, jwks_uri: &str, refresh: bool) -> Result<JwksDoc, Problem> {
        if !refresh {
            let guard = self.jwks.lock().expect("jwks lock");
            if let Some(doc) = guard.as_ref() {
                return Ok(doc.clone());
            }
        }
        let resp = self
            .client
            .get(jwks_uri)
            .send()
            .map_err(|e| Problem::new(format!("JWKS fetch failed: {e}"), 502))?;
        let doc: JwksDoc = resp
            .json()
            .map_err(|e| Problem::new(format!("JWKS invalid: {e}"), 502))?;
        *self.jwks.lock().expect("jwks lock") = Some(doc.clone());
        Ok(doc)
    }
}

impl OidcProvider for GoogleOidcProvider {
    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> Result<String, Problem> {
        let doc = self.load_discovery()?;
        let mut url = Url::parse(&doc.authorization_endpoint)
            .map_err(|_| Problem::new("Invalid OIDC endpoint", 502))?;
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
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        code: &str,
        expected_nonce: Option<&str>,
    ) -> Result<OidcClaims, Problem> {
        let doc = self.load_discovery()?;
        let resp = self
            .client
            .post(&doc.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("redirect_uri", redirect_uri),
            ])
            .send()
            .map_err(|e| Problem::new(format!("OIDC token exchange failed: {e}"), 401))?;
        if !resp.status().is_success() {
            return Err(Problem::new("Google authentication failed", 401));
        }
        let body: Value = resp
            .json()
            .map_err(|_| Problem::new("Invalid OIDC token payload", 401))?;
        let id_token = body
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::new("Missing id_token", 401))?;
        let header = decode_header(id_token).map_err(|_| Problem::new("Bad JWT header", 401))?;
        let kid = header.kid.unwrap_or_default();
        let mut jwks = self.load_jwks(&doc.jwks_uri, false)?;
        let mut key_entry = jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(&kid))
            .cloned();
        if key_entry.is_none() {
            jwks = self.load_jwks(&doc.jwks_uri, true)?;
            key_entry = jwks
                .keys
                .iter()
                .find(|k| k.kid.as_deref() == Some(&kid))
                .cloned();
        }
        let jwk = key_entry.ok_or_else(|| Problem::new("Unknown signing key", 401))?;
        let dec_key = DecodingKey::from_rsa_components(
            jwk.n.as_deref().unwrap_or_default(),
            jwk.e.as_deref().unwrap_or_default(),
        )
        .map_err(|_| Problem::new("Invalid JWK components", 401))?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[client_id]);
        validation.set_issuer(&["https://accounts.google.com", "accounts.google.com"]);
        let token_data = decode::<IdTokenPayload>(id_token, &dec_key, &validation)
            .map_err(|_| Problem::new("ID token verification failed", 401))?;
        let claims = token_data.claims;
        let _ = (claims.aud, claims.exp);
        if let Some(exp_nonce) = expected_nonce {
            if claims.nonce.as_deref() != Some(exp_nonce) {
                return Err(Problem::new("Invalid OIDC nonce", 401));
            }
        }
        Ok(OidcClaims {
            sub: claims.sub,
            iss: claims.iss,
            email: claims.email.unwrap_or_default(),
            email_verified: claims.email_verified.unwrap_or(false),
        })
    }
}

pub fn bind_owner(
    tx: &mut Transaction<'_>,
    claims: &OidcClaims,
    owner_email: &str,
) -> Result<Value, Problem> {
    let expected_email = owner_email.trim();
    let valid_iss = matches!(
        claims.iss.as_str(),
        "https://accounts.google.com" | "accounts.google.com"
    );
    if expected_email.is_empty()
        || !valid_iss
        || !claims.email.trim().eq_ignore_ascii_case(expected_email)
        || !claims.email_verified
        || claims.sub.is_empty()
        || claims.sub.len() > 128
    {
        return Err(Problem::new("This server is reserved for its owner", 403));
    }
    if let Some(existing) = tx.get("owner")? {
        if existing.get("disabled").and_then(Value::as_bool) == Some(true)
            || existing.get("sub").and_then(Value::as_str) != Some(&claims.sub)
        {
            return Err(Problem::new("This server is reserved for its owner", 403));
        }
        return Ok(existing);
    }
    let record = json!({
        "sub": claims.sub,
        "email": expected_email.to_ascii_lowercase(),
        "epoch": 0,
    });
    tx.put("owner", record.clone());
    Ok(record)
}

pub fn bearer(headers: &HeaderMap) -> Result<String, Problem> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !bearer_regex().is_match(value) {
        return Err(Problem::new("Authentication required", 401));
    }
    Ok(value[7..].to_owned())
}

pub fn mcp_owner(
    tx: &mut Transaction<'_>,
    token: &str,
    expected_resource: &str,
) -> Result<String, Problem> {
    let rec = tx
        .get(&format!("access-{}", digest_str(token)))?
        .ok_or_else(|| Problem::new("Invalid MCP credentials", 401))?;
    let owner = tx
        .get("owner")?
        .ok_or_else(|| Problem::new("Invalid MCP credentials", 401))?;
    let family = rec
        .get("family")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let grant = tx
        .get(&format!("grant-{family}"))?
        .unwrap_or_else(|| json!({}));
    if owner.get("disabled").and_then(Value::as_bool) == Some(true)
        || owner.get("sub") != rec.get("sub")
        || rec.get("aud").and_then(Value::as_str) != Some(expected_resource)
        || grant.get("active").and_then(Value::as_bool) != Some(true)
        || grant.get("epoch").and_then(Value::as_i64).unwrap_or(0)
            != owner.get("epoch").and_then(Value::as_i64).unwrap_or(0)
    {
        return Err(Problem::new("Invalid MCP credentials", 401));
    }
    Ok(owner["sub"].as_str().unwrap_or_default().to_owned())
}

pub fn verify_client_auth(
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    expected_secret: &str,
) -> Result<(), Problem> {
    if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(b64) = auth_hdr.strip_prefix("Basic ") {
            let decoded = STANDARD
                .decode(b64.trim())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| Problem::new("invalid_client", 401))?;
            let (raw_id, raw_sec) = decoded
                .split_once(':')
                .ok_or_else(|| Problem::new("invalid_client", 401))?;
            let client_id = percent_decode_str(raw_id).decode_utf8_lossy();
            let client_secret = percent_decode_str(raw_sec).decode_utf8_lossy();
            if client_id == MCP_CLIENT_ID && constant_eq(&client_secret, expected_secret) {
                return Ok(());
            }
            return Err(Problem::new("invalid_client", 401));
        }
    }
    let id = form
        .get("client_id")
        .map(String::as_str)
        .unwrap_or_default();
    let sec = form
        .get("client_secret")
        .map(String::as_str)
        .unwrap_or_default();
    if id == MCP_CLIENT_ID && constant_eq(sec, expected_secret) {
        Ok(())
    } else {
        Err(Problem::new("invalid_client", 401))
    }
}

pub fn valid_google_callback(uri: &str) -> bool {
    google_callback_regex().is_match(uri)
}

pub fn allowed_redirect(
    tx: &mut Transaction<'_>,
    configured: &str,
    requested: &str,
) -> Result<(String, bool), Problem> {
    if !configured.is_empty() {
        if requested != configured {
            return Err(Problem::bad_request("Invalid redirect_uri"));
        }
        return Ok((configured.to_owned(), false));
    }
    if let Some(saved) = tx.get("client-callback")? {
        let uri = saved
            .get("uri")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if requested != uri {
            return Err(Problem::bad_request("Invalid redirect_uri"));
        }
        return Ok((uri, false));
    }
    if !valid_google_callback(requested) {
        return Err(Problem::bad_request(
            "Use Gemini's https://oauth-redirect.googleusercontent.com/... callback URI",
        ));
    }
    Ok((requested.to_owned(), true))
}

pub(crate) fn exchange_oauth_grant(
    tx: &mut Transaction<'_>,
    grant_type: &str,
    form: &HashMap<String, String>,
    expected_res: &str,
) -> Result<Option<Value>, Problem> {
    let Some(account) = tx.get("owner")? else {
        return Ok(None);
    };
    if account.get("disabled").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let account_sub = account["sub"].as_str().unwrap_or_default().to_owned();
    let account_epoch = account.get("epoch").and_then(Value::as_i64).unwrap_or(0);
    let now = tx.now();

    if grant_type == "authorization_code" {
        let raw_code = form.get("code").map(String::as_str).unwrap_or_default();
        let key = format!("code-{}", digest_str(raw_code));
        let Some(record) = tx.get(&key)? else {
            return Ok(None);
        };
        let verifier = form
            .get("code_verifier")
            .map(String::as_str)
            .unwrap_or_default();
        let rec_challenge = record
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if record.get("used").and_then(Value::as_bool) == Some(true)
            || record.get("sub").and_then(Value::as_str) != Some(&account_sub)
            || record.get("epoch").and_then(Value::as_i64).unwrap_or(0) != account_epoch
            || record.get("redirect").and_then(Value::as_str)
                != form.get("redirect_uri").map(String::as_str)
            || !verifier_regex().is_match(verifier)
            || !constant_eq(&pkce_s256(verifier), rec_challenge)
        {
            return Ok(None);
        }
        let mut used_rec = record;
        if let Some(obj) = used_rec.as_object_mut() {
            obj.insert("used".into(), json!(true));
        }
        tx.put(key, used_rec);

        let access = uid();
        let refresh = uid();
        let family = uid();
        tx.put(
            format!("access-{}", digest_str(&access)),
            json!({
                "sub": account_sub,
                "family": family,
                "aud": expected_res,
                "expires": now + 3600.0,
            }),
        );
        tx.put(
            format!("refresh-{}", digest_str(&refresh)),
            json!({
                "sub": account_sub,
                "family": family,
                "expires": now + 30.0 * 86400.0,
            }),
        );
        tx.put(
            format!("grant-{family}"),
            json!({
                "active": true,
                "epoch": account_epoch,
                "expires": now + 30.0 * 86400.0,
            }),
        );
        return Ok(Some(json!({
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "scope": "workspace",
            "expires_in": 3600,
        })));
    }

    if grant_type == "refresh_token"
        && form.get("scope").map(String::as_str).unwrap_or("workspace") == "workspace"
    {
        let raw_refresh = form
            .get("refresh_token")
            .map(String::as_str)
            .unwrap_or_default();
        let key = format!("refresh-{}", digest_str(raw_refresh));
        let Some(record) = tx.get(&key)? else {
            return Ok(None);
        };
        if record.get("sub").and_then(Value::as_str) != Some(&account_sub) {
            return Ok(None);
        }
        let family = record
            .get("family")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let family_key = format!("grant-{family}");
        let Some(grant) = tx.get(&family_key)? else {
            return Ok(None);
        };
        if grant.get("active").and_then(Value::as_bool) != Some(true)
            || grant.get("epoch").and_then(Value::as_i64).unwrap_or(0) != account_epoch
        {
            return Ok(None);
        }
        let access = uid();
        let long_exp = now + 30.0 * 86400.0;
        let mut next_grant = grant;
        if let Some(obj) = next_grant.as_object_mut() {
            obj.insert("expires".into(), json!(long_exp));
        }
        let mut next_rec = record;
        if let Some(obj) = next_rec.as_object_mut() {
            obj.insert("expires".into(), json!(long_exp));
        }
        tx.put(family_key, next_grant);
        tx.put(key, next_rec);
        tx.put(
            format!("access-{}", digest_str(&access)),
            json!({
                "sub": account_sub,
                "family": family,
                "aud": expected_res,
                "expires": now + 3600.0,
            }),
        );
        return Ok(Some(json!({
            "access_token": access,
            "refresh_token": raw_refresh,
            "expires_in": 3600,
            "scope": "workspace",
            "token_type": "Bearer",
        })));
    }

    Ok(None)
}

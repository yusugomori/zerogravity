pub use crate::oidc::*;
pub use crate::ui::{html_response, post_redirect, redirect_response};

use crate::jobs::{revoke_active, stop, ACTIVE_KEY};
use crate::store::{atomic, RecordStore};
use crate::ui::{
    render_account_page, render_authorize_page, render_pair_approved_page, render_pair_page,
    AccountPageView, ActiveWorkspaceView, PairedDeviceView,
};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use url::Url;
use zgy_protocol::{check_id, digest_str, uid, Problem, MCP_CLIENT_ID};

pub struct AuthContext<'a> {
    pub store: &'a dyn RecordStore,
    pub oidc: &'a Arc<dyn OidcProvider>,
    pub public_origin: &'a str,
    pub owner_email: &'a str,
    pub secret_key: &'a str,
    pub google_client_id: &'a str,
    pub google_client_secret: &'a str,
    pub mcp_client_secret: &'a str,
    pub gemini_redirect_uri: &'a str,
}

impl<'a> AuthContext<'a> {
    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_origin)
    }

    pub fn owner_login(
        &self,
        method: &Method,
        headers: &HeaderMap,
        path_and_query: &str,
        session: &mut SessionData,
    ) -> Result<Option<Response>, Problem> {
        let now = self.store.now();
        if let (Some(sub), Some(login_time)) = (session.sub.clone(), session.login_time) {
            if now - login_time <= 900.0 {
                let valid_owner = atomic(self.store, |tx| {
                    let Some(owner) = tx.get("owner")? else {
                        return Ok(false);
                    };
                    Ok(owner.get("disabled").and_then(Value::as_bool) != Some(true)
                        && owner.get("sub").and_then(Value::as_str) == Some(sub.as_str()))
                })?;
                if !valid_owner {
                    return Err(Problem::new("Account disabled", 403));
                }
                if session.csrf.is_none() {
                    session.csrf = Some(uid());
                }
                return Ok(None);
            }
        }
        let state = uid();
        let nonce = uid();
        session.sub = None;
        session.login_time = None;
        session.oauth_state = Some(state.clone());
        session.oauth_nonce = Some(nonce.clone());
        session.next_url = Some(path_and_query.to_owned());
        let callback = format!("{}/google/callback", self.public_origin);
        let auth_url =
            self.oidc
                .authorization_url(self.google_client_id, &callback, &state, &nonce)?;
        let cookie = session_set_cookie_header(self.secret_key, session);
        if method == Method::POST {
            return Ok(Some(post_redirect(
                headers,
                &auth_url,
                "Session Expired",
                "Your session has expired. Sign in again to continue.",
                "Continue to Google Sign-In",
                Some(cookie),
            )));
        }
        Ok(Some(redirect_response(&auth_url, Some(cookie))))
    }

    pub fn handle_google_callback(
        &self,
        query: &HashMap<String, String>,
        mut session: SessionData,
    ) -> Result<Response, Problem> {
        let expected_state = session
            .oauth_state
            .take()
            .ok_or_else(|| Problem::new("Invalid OAuth state", 400))?;
        let given_state = query.get("state").map(String::as_str).unwrap_or_default();
        if !constant_eq(&expected_state, given_state) {
            return Err(Problem::new("Invalid OAuth state", 400));
        }
        let code = query
            .get("code")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Problem::new("Missing authorization code", 400))?;
        let nonce = session.oauth_nonce.take();
        let callback = format!("{}/google/callback", self.public_origin);
        let claims = self.oidc.exchange_code(
            self.google_client_id,
            self.google_client_secret,
            &callback,
            code,
            nonce.as_deref(),
        )?;
        let owner = atomic(self.store, |tx| bind_owner(tx, &claims, self.owner_email))?;
        session.sub = Some(owner["sub"].as_str().unwrap_or_default().to_owned());
        session.csrf = Some(uid());
        session.login_time = Some(self.store.now());
        let next = session
            .next_url
            .take()
            .filter(|u| u.starts_with('/') && !u.starts_with("//"))
            .unwrap_or_else(|| "/account".to_owned());
        let cookie = session_set_cookie_header(self.secret_key, &session);
        Ok(redirect_response(&next, Some(cookie)))
    }

    pub fn handle_authorize(
        &self,
        method: &Method,
        headers: &HeaderMap,
        raw_path_and_query: &str,
        query: &HashMap<String, String>,
        form: &HashMap<String, String>,
        mut session: SessionData,
    ) -> Result<Response, Problem> {
        let client_id = query
            .get("client_id")
            .map(String::as_str)
            .unwrap_or_default();
        let response_type = query
            .get("response_type")
            .map(String::as_str)
            .unwrap_or_default();
        let challenge_method = query
            .get("code_challenge_method")
            .map(String::as_str)
            .unwrap_or_default();
        let challenge = query
            .get("code_challenge")
            .map(String::as_str)
            .unwrap_or_default();
        let redirect_uri = query
            .get("redirect_uri")
            .map(String::as_str)
            .unwrap_or_default();
        let resource_param = query
            .get("resource")
            .map(String::as_str)
            .unwrap_or_default();
        let scope = query
            .get("scope")
            .map(String::as_str)
            .unwrap_or("workspace");

        let raw_query = raw_path_and_query
            .split_once('?')
            .map(|(_, q)| q)
            .unwrap_or_default();
        let mut seen_keys = HashSet::new();
        for (k, _) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if !seen_keys.insert(k.into_owned()) {
                return Err(Problem::bad_request("Invalid OAuth request"));
            }
        }
        if client_id != MCP_CLIENT_ID
            || response_type != "code"
            || challenge_method != "S256"
            || !challenge_regex().is_match(challenge)
            || (!resource_param.is_empty() && resource_param != self.resource_url())
            || (scope != "workspace" && !scope.is_empty())
        {
            return Err(Problem::bad_request("Invalid OAuth request"));
        }

        let configured = self.gemini_redirect_uri.to_owned();
        let (_, register_first) = atomic(self.store, |tx| {
            allowed_redirect(tx, &configured, redirect_uri)
        })?;

        if let Some(login_resp) =
            self.owner_login(method, headers, raw_path_and_query, &mut session)?
        {
            return Ok(login_resp);
        }

        let csrf = session.csrf.clone().unwrap_or_else(uid);
        session.csrf = Some(csrf.clone());
        let cookie = session_set_cookie_header(self.secret_key, &session);

        if method == Method::GET {
            let bound_csrf = form_token(&csrf, Some(raw_query));
            return Ok(html_response(
                StatusCode::OK,
                render_authorize_page(redirect_uri, scope, register_first, &bound_csrf),
                Some(cookie),
            ));
        }

        verify_csrf(headers, &session, form, self.public_origin, Some(raw_query))?;
        let owner_sub = session.sub.clone().unwrap_or_default();
        let redirect_owned = redirect_uri.to_owned();
        let challenge_owned = challenge.to_owned();

        let code = atomic(self.store, |tx| {
            let (verified_uri, needs_save) = allowed_redirect(tx, &configured, &redirect_owned)?;
            if needs_save {
                tx.put("client-callback", json!({"uri": verified_uri}));
            }
            let owner = tx
                .get("owner")?
                .ok_or_else(|| Problem::new("Owner not initialized", 403))?;
            let auth_code = uid();
            let now = tx.now();
            tx.put(
                format!("code-{}", digest_str(&auth_code)),
                json!({
                    "sub": owner_sub,
                    "epoch": owner.get("epoch").and_then(Value::as_i64).unwrap_or(0),
                    "redirect": verified_uri,
                    "challenge": challenge_owned,
                    "used": false,
                    "expires": now + 300.0,
                }),
            );
            Ok(auth_code)
        })?;

        let mut target =
            Url::parse(redirect_uri).map_err(|_| Problem::bad_request("Invalid redirect_uri"))?;
        target.query_pairs_mut().append_pair("code", &code);
        if let Some(st) = query.get("state") {
            target.query_pairs_mut().append_pair("state", st);
        }
        Ok(post_redirect(
            headers,
            target.as_str(),
            "Authorization Complete",
            "Returning to Gemini to complete the connection.",
            "Continue to Gemini",
            Some(cookie),
        ))
    }

    pub fn handle_token(
        &self,
        headers: &HeaderMap,
        form: &HashMap<String, String>,
    ) -> Result<(StatusCode, Value), Problem> {
        verify_client_auth(headers, form, self.mcp_client_secret)?;
        let expected_res = self.resource_url();
        let given_res = form
            .get("resource")
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or(&expected_res);
        if given_res != expected_res {
            return Ok((StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"})));
        }

        let grant_type = form
            .get("grant_type")
            .map(String::as_str)
            .unwrap_or_default();

        let reply = atomic(self.store, |tx| {
            exchange_oauth_grant(tx, grant_type, form, &expected_res)
        })?;

        match reply {
            Some(val) => Ok((StatusCode::OK, val)),
            None => Ok((StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))),
        }
    }

    pub fn handle_revoke(
        &self,
        headers: &HeaderMap,
        form: &HashMap<String, String>,
    ) -> Result<StatusCode, Problem> {
        verify_client_auth(headers, form, self.mcp_client_secret)?;
        let token = form.get("token").map(String::as_str).unwrap_or_default();
        let key = digest_str(token);
        atomic(self.store, |tx| {
            let rec = match tx.get(&format!("refresh-{key}"))? {
                Some(r) => Some(r),
                None => tx.get(&format!("access-{key}"))?,
            };
            if let Some(r) = rec {
                if let Some(family) = r.get("family").and_then(Value::as_str) {
                    let exp = tx.now() + 30.0 * 86400.0;
                    tx.put(
                        format!("grant-{family}"),
                        json!({"active": false, "expires": exp}),
                    );
                }
            }
            Ok(())
        })?;
        Ok(StatusCode::OK)
    }

    pub fn handle_new_pair(&self, data: &Value) -> Result<Value, Problem> {
        let label = data
            .get("label")
            .and_then(Value::as_str)
            .filter(|s| {
                let n = s.chars().count();
                (1..=80).contains(&n)
            })
            .ok_or_else(|| Problem::bad_request("Invalid pairing"))?;
        let challenge = data
            .get("challenge")
            .and_then(Value::as_str)
            .filter(|s| sha64_regex().is_match(s))
            .ok_or_else(|| Problem::bad_request("Invalid pairing"))?;

        let pair = uid();
        let num = loop {
            let mut rnd = [0u8; 4];
            getrandom::getrandom(&mut rnd).expect("rng");
            let v = u32::from_be_bytes(rnd);
            if v < 4_000_000_000 {
                break v % 1_000_000;
            }
        };
        let code = format!("{num:06}");

        atomic(self.store, |tx| {
            let now = tx.now();
            let rate = tx
                .get("pair-rate")?
                .unwrap_or_else(|| json!({"count": 0, "expires": now + 60.0}));
            let count = rate.get("count").and_then(Value::as_u64).unwrap_or(0);
            if count >= 10 {
                return Err(Problem::new("Pairing rate limit", 429));
            }
            let exp = rate
                .get("expires")
                .and_then(Value::as_f64)
                .unwrap_or(now + 60.0);
            tx.put("pair-rate", json!({"count": count + 1, "expires": exp}));
            tx.put(
                format!("pair-{pair}"),
                json!({
                    "label": label,
                    "challenge": challenge,
                    "code": code,
                    "expires": now + 300.0,
                }),
            );
            Ok(())
        })?;

        Ok(json!({
            "pair": pair,
            "code": code,
            "url": format!("{}/pair/{pair}", self.public_origin),
        }))
    }

    pub fn handle_approve_pair(
        &self,
        pair_id: &str,
        method: &Method,
        headers: &HeaderMap,
        raw_path_and_query: &str,
        form: &HashMap<String, String>,
        mut session: SessionData,
    ) -> Result<Response, Problem> {
        let pair = check_id(Some(pair_id))?;
        if let Some(login_resp) =
            self.owner_login(method, headers, raw_path_and_query, &mut session)?
        {
            return Ok(login_resp);
        }
        let csrf = session.csrf.clone().unwrap_or_else(uid);
        session.csrf = Some(csrf.clone());
        let cookie = session_set_cookie_header(self.secret_key, &session);

        if method == Method::POST {
            verify_csrf(headers, &session, form, self.public_origin, None)?;
        }
        let owner_sub = session.sub.clone().unwrap_or_default();
        let is_post = method == Method::POST;
        let rec: Value = atomic(self.store, |tx| {
            let key = format!("pair-{pair}");
            let r = tx
                .get(&key)?
                .ok_or_else(|| Problem::new("Pairing expired", 410))?;
            if r.get("used").and_then(Value::as_bool) == Some(true) {
                return Err(Problem::new("Pairing expired", 410));
            }
            if is_post {
                let mut updated = r.clone();
                if let Some(obj) = updated.as_object_mut() {
                    obj.insert("owner".into(), json!(owner_sub));
                }
                tx.put(key, updated);
            }
            Ok(r)
        })?;

        let label = rec.get("label").and_then(Value::as_str).unwrap_or_default();
        if is_post {
            return Ok(html_response(
                StatusCode::OK,
                render_pair_approved_page(label),
                Some(cookie),
            ));
        }
        let code = rec.get("code").and_then(Value::as_str).unwrap_or_default();
        Ok(html_response(
            StatusCode::OK,
            render_pair_page(label, code, &csrf),
            Some(cookie),
        ))
    }

    pub fn handle_pair_exchange(&self, data: &Value) -> Result<Value, Problem> {
        let pair = check_id(data.get("pair").and_then(Value::as_str))?;
        let secret = data
            .get("secret")
            .and_then(Value::as_str)
            .filter(|s| s.len() >= 32)
            .ok_or_else(|| Problem::new("Invalid proof", 403))?;

        atomic(self.store, |tx| {
            let pair_key = format!("pair-{pair}");
            let rec = tx
                .get(&pair_key)?
                .ok_or_else(|| Problem::new("Pairing not authorized", 403))?;
            let owner = tx
                .get("owner")?
                .ok_or_else(|| Problem::new("Pairing not authorized", 403))?;
            let rec_owner = rec.get("owner").and_then(Value::as_str).unwrap_or_default();
            let rec_challenge = rec
                .get("challenge")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if rec_owner.is_empty()
                || owner.get("disabled").and_then(Value::as_bool) == Some(true)
                || owner.get("sub").and_then(Value::as_str) != Some(rec_owner)
                || !constant_eq(rec_challenge, &digest_str(secret))
            {
                return Err(Problem::new("Pairing not authorized", 403));
            }
            let device_id = rec
                .get("device")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(uid);
            if rec.get("used").and_then(Value::as_bool) != Some(true) {
                let mut devices = tx
                    .get("devices")?
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                if devices.len() >= 32 {
                    return Err(Problem::new(
                        "Remove unused devices before adding another",
                        409,
                    ));
                }
                let label = rec
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Mac")
                    .to_owned();
                tx.put(
                    format!("device-{device_id}"),
                    json!({"id": device_id, "owner": rec_owner, "label": label}),
                );
                tx.put(
                    format!("device-token-{}", digest_str(&format!("device_{secret}"))),
                    json!({"id": device_id}),
                );
                let mut used_pair = rec;
                if let Some(obj) = used_pair.as_object_mut() {
                    obj.insert("used".into(), json!(true));
                    obj.insert("device".into(), json!(device_id));
                }
                tx.put(pair_key, used_pair);
                devices.insert(device_id.clone(), json!(label));
                tx.put("devices", Value::Object(devices));
            }
            Ok(json!({"device": device_id}))
        })
    }

    pub fn handle_account(
        &self,
        method: &Method,
        headers: &HeaderMap,
        raw_path_and_query: &str,
        form: &HashMap<String, String>,
        mut session: SessionData,
    ) -> Result<Response, Problem> {
        if let Some(login_resp) =
            self.owner_login(method, headers, raw_path_and_query, &mut session)?
        {
            return Ok(login_resp);
        }
        let csrf = session.csrf.clone().unwrap_or_else(uid);
        session.csrf = Some(csrf.clone());
        let cookie = session_set_cookie_header(self.secret_key, &session);

        if method == Method::POST {
            verify_csrf(headers, &session, form, self.public_origin, None)?;
            let target = form.get("target").map(String::as_str).unwrap_or_default();
            let callback_val = form.get("callback").map(String::as_str).unwrap_or_default();
            let configured = self.gemini_redirect_uri.to_owned();
            let sub = session.sub.clone().unwrap_or_default();

            atomic(self.store, |tx| {
                let active = tx.get(ACTIVE_KEY)?;
                if target == "callback" {
                    if !configured.is_empty() || tx.get("client-callback")?.is_some() {
                        return Err(Problem::new("Callback already configured", 409));
                    }
                    if !valid_google_callback(callback_val) {
                        return Err(Problem::bad_request(
                            "Enter the exact Google-issued redirect URI",
                        ));
                    }
                    tx.put("client-callback", json!({"uri": callback_val}));
                    return Ok(());
                }
                if target == "grants" {
                    if let Some(mut owner) = tx.get("owner")? {
                        let epoch = owner.get("epoch").and_then(Value::as_i64).unwrap_or(0);
                        if let Some(obj) = owner.as_object_mut() {
                            obj.insert("epoch".into(), json!(epoch + 1));
                        }
                        tx.put("owner", owner);
                    }
                    if let Some(ref act) = active {
                        if act.get("workspace").is_some() {
                            revoke_active(tx, act)?;
                        }
                    }
                    return Ok(());
                }
                if target == "stop" {
                    if let Some(ref act) = active {
                        if act.get("workspace").is_some() {
                            stop(tx, act)?;
                        }
                    }
                    return Ok(());
                }
                let dev_id = check_id(Some(target))?;
                let dev_key = format!("device-{dev_id}");
                let mut dev = tx
                    .get(&dev_key)?
                    .ok_or_else(|| Problem::new("Unknown device", 404))?;
                if dev.get("owner").and_then(Value::as_str) != Some(&sub) {
                    return Err(Problem::new("Unknown device", 404));
                }
                if let Some(obj) = dev.as_object_mut() {
                    obj.insert("revoked".into(), json!(true));
                }
                tx.put(dev_key, dev);
                if let Some(ref act) = active {
                    if act.get("device").and_then(Value::as_str) == Some(&dev_id) {
                        revoke_active(tx, act)?;
                    }
                }
                let mut devices = tx
                    .get("devices")?
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                devices.remove(&dev_id);
                tx.put("devices", Value::Object(devices));
                Ok(())
            })?;

            return Ok(redirect_response("/account", Some(cookie)));
        }

        let configured = self.gemini_redirect_uri.to_owned();
        let (active_raw, now, pinned_callback, devices_map) = atomic(self.store, |tx| {
            let act = tx.get(ACTIVE_KEY)?;
            let now_ts = tx.now();
            let cb = if !configured.is_empty() {
                Some(configured.clone())
            } else {
                tx.get("client-callback")?.map(|doc| {
                    doc.get("uri")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                })
            };
            let devs = tx
                .get("devices")?
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            Ok((act, now_ts, cb, devs))
        })?;

        let mut active_device_id: Option<String> = None;
        let active_workspace = active_raw.and_then(|act| {
            let ws = act.get("workspace").and_then(Value::as_str)?;
            if ws.is_empty() {
                return None;
            }
            active_device_id = act.get("device").and_then(Value::as_str).map(str::to_owned);
            let last_seen = act.get("last_seen").and_then(Value::as_f64).unwrap_or(0.0);
            Some(ActiveWorkspaceView {
                label: act
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("Workspace")
                    .to_owned(),
                device_label: act
                    .get("device_label")
                    .and_then(Value::as_str)
                    .unwrap_or("Mac")
                    .to_owned(),
                mode: act
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("project")
                    .to_owned(),
                auto_approve: act
                    .get("auto_approve")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                host_command: act
                    .get("host_command")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ops_count: act.get("count").and_then(Value::as_u64).unwrap_or(0),
                online: now - last_seen < 45.0,
            })
        });

        let devices = devices_map
            .into_iter()
            .map(|(id, label_val)| {
                let active = active_device_id.as_deref() == Some(id.as_str());
                PairedDeviceView {
                    id,
                    label: label_val.as_str().unwrap_or("Mac").to_owned(),
                    active,
                }
            })
            .collect();

        let view = AccountPageView {
            active_workspace,
            pinned_callback,
            devices,
        };
        Ok(html_response(
            StatusCode::OK,
            render_account_page(&view, &csrf),
            Some(cookie),
        ))
    }
}

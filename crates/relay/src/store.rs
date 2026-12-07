use chrono::{SecondsFormat, TimeZone, Utc};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::blocking::Client;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zgy_protocol::Problem;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    })
}

type ReadFn<'a> = dyn FnMut(&str) -> Result<Option<Value>, Problem> + 'a;

pub struct Transaction<'a> {
    read: Box<ReadFn<'a>>,
    cache: HashMap<String, Option<Value>>,
    pub writes: HashMap<String, Value>,
    now: f64,
}

impl<'a> Transaction<'a> {
    pub fn new(now: f64, read: impl FnMut(&str) -> Result<Option<Value>, Problem> + 'a) -> Self {
        Self {
            read: Box::new(read),
            cache: HashMap::new(),
            writes: HashMap::new(),
            now,
        }
    }

    pub fn now(&self) -> f64 {
        self.now
    }

    pub fn get(&mut self, key: &str) -> Result<Option<Value>, Problem> {
        let value = if let Some(written) = self.writes.get(key) {
            Some(written.clone())
        } else if let Some(cached) = self.cache.get(key) {
            cached.clone()
        } else {
            let fetched = (self.read)(key)?;
            self.cache.insert(key.to_owned(), fetched.clone());
            fetched
        };
        if let Some(ref obj) = value {
            if let Some(exp) = obj.get("expires").and_then(Value::as_f64) {
                if exp <= self.now {
                    return Ok(None);
                }
            }
        }
        Ok(value)
    }

    pub fn put(&mut self, key: impl Into<String>, value: Value) {
        let key = key.into();
        if key.starts_with("job-") {
            if let Some(op_id) = value.get("operation_id").and_then(Value::as_str) {
                let audit = json!({
                    "operation_id": op_id,
                    "device": value.get("device").cloned().unwrap_or(Value::Null),
                    "workspace": value.get("workspace").cloned().unwrap_or(Value::Null),
                    "name": value.get("name").cloned().unwrap_or(Value::Null),
                    "status": value.get("status").cloned().unwrap_or(Value::Null),
                    "updated": self.now,
                    "expires": self.now + 7.0 * 86400.0,
                });
                self.writes.insert(format!("audit-{op_id}"), audit);
            }
        }
        self.writes.insert(key, value);
    }
}

pub trait RecordStore: Send + Sync {
    fn run_tx(
        &self,
        op: &mut dyn FnMut(&mut Transaction<'_>) -> Result<Value, Problem>,
    ) -> Result<Value, Problem>;

    fn now(&self) -> f64;
}

pub fn atomic<T, F>(store: &dyn RecordStore, mut f: F) -> Result<T, Problem>
where
    T: serde::de::DeserializeOwned + serde::Serialize,
    F: FnMut(&mut Transaction<'_>) -> Result<T, Problem>,
{
    let raw = store.run_tx(&mut |tx| {
        let out = f(tx)?;
        serde_json::to_value(out).map_err(|e| Problem::new(e.to_string(), 500))
    })?;
    serde_json::from_value(raw).map_err(|e| Problem::new(e.to_string(), 500))
}

#[derive(Clone)]
pub struct MemoryStore {
    rows: Arc<Mutex<HashMap<String, Value>>>,
    clock: Clock,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::with_clock(system_clock())
    }

    pub fn with_clock(clock: Clock) -> Self {
        Self {
            rows: Arc::new(Mutex::new(HashMap::new())),
            clock,
        }
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RecordStore for MemoryStore {
    fn now(&self) -> f64 {
        (self.clock)()
    }

    fn run_tx(
        &self,
        op: &mut dyn FnMut(&mut Transaction<'_>) -> Result<Value, Problem>,
    ) -> Result<Value, Problem> {
        let mut guard = self.rows.lock().expect("memory store lock");
        let now = (self.clock)();
        let snapshot = guard.clone();
        let mut tx = Transaction::new(now, |k| Ok(snapshot.get(k).cloned()));
        let res = op(&mut tx)?;
        for (k, v) in tx.writes {
            guard.insert(k, v);
        }
        Ok(res)
    }
}

struct CachedToken {
    token: String,
    expires_at: f64,
}

pub struct FirestoreStore {
    client: Client,
    base_url: String,
    doc_prefix: String,
    emulator: bool,
    token_cache: Mutex<Option<CachedToken>>,
    clock: Clock,
}

impl FirestoreStore {
    pub fn from_env(clock: Clock) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let database = std::env::var("FIRESTORE_DATABASE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "(default)".to_owned());
        let emulator_host = std::env::var("FIRESTORE_EMULATOR_HOST")
            .ok()
            .filter(|s| !s.is_empty());
        let project = match std::env::var("GOOGLE_CLOUD_PROJECT")
            .or_else(|_| std::env::var("GCLOUD_PROJECT"))
        {
            Ok(p) if !p.is_empty() => p,
            _ if emulator_host.is_some() => "demo-relay".to_owned(),
            _ => fetch_metadata_project(&client)?,
        };
        let doc_prefix = format!("projects/{project}/databases/{database}/documents");
        let (base_url, emulator) = match emulator_host {
            Some(host) => (format!("http://{host}/v1/{doc_prefix}"), true),
            None => (
                format!("https://firestore.googleapis.com/v1/{doc_prefix}"),
                false,
            ),
        };
        Ok(Self {
            client,
            base_url,
            doc_prefix,
            emulator,
            token_cache: Mutex::new(None),
            clock,
        })
    }

    fn bearer_token(&self) -> Result<Option<String>, Problem> {
        if self.emulator {
            return Ok(Some("owner".to_owned()));
        }
        let now = (self.clock)();
        {
            let guard = self.token_cache.lock().expect("token cache lock");
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at > now + 60.0 {
                    return Ok(Some(cached.token.clone()));
                }
            }
        }
        let resp = self
            .client
            .get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
            .header("Metadata-Flavor", "Google")
            .send()
            .map_err(|e| Problem::new(format!("Metadata token error: {e}"), 500))?;
        if !resp.status().is_success() {
            return Err(Problem::new("Metadata server token failure", 500));
        }
        let payload: Value = resp
            .json()
            .map_err(|e| Problem::new(format!("Metadata token JSON error: {e}"), 500))?;
        let access = payload
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::new("Missing access_token", 500))?
            .to_owned();
        let expires_in = payload
            .get("expires_in")
            .and_then(Value::as_f64)
            .unwrap_or(300.0);
        let mut guard = self.token_cache.lock().expect("token cache lock");
        *guard = Some(CachedToken {
            token: access.clone(),
            expires_at: now + expires_in,
        });
        Ok(Some(access))
    }

    fn auth_req(
        &self,
        builder: reqwest::blocking::RequestBuilder,
        token: &Option<String>,
    ) -> reqwest::blocking::RequestBuilder {
        match token {
            Some(t) => builder.bearer_auth(t),
            None => builder,
        }
    }

    fn rollback(&self, tx_id: &str, token: &Option<String>) {
        let url = format!("{}:rollback", self.base_url);
        let _ = self
            .auth_req(self.client.post(&url), token)
            .json(&json!({"transaction": tx_id}))
            .send();
    }
}

fn fetch_metadata_project(client: &Client) -> Result<String, String> {
    let resp = client
        .get("http://metadata.google.internal/computeMetadata/v1/project/project-id")
        .header("Metadata-Flavor", "Google")
        .send()
        .map_err(|e| format!("GOOGLE_CLOUD_PROJECT not set and metadata unreachable: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Metadata project-id HTTP {}", resp.status()));
    }
    resp.text()
        .map(|s| s.trim().to_owned())
        .map_err(|e| e.to_string())
}

fn encode_firestore_value(v: &Value) -> Value {
    match v {
        Value::Null => json!({"nullValue": null}),
        Value::Bool(b) => json!({"booleanValue": b}),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({"integerValue": i.to_string()})
            } else {
                json!({"doubleValue": n.as_f64().unwrap_or(0.0)})
            }
        }
        Value::String(s) => json!({"stringValue": s}),
        Value::Array(items) => {
            let values: Vec<Value> = items.iter().map(encode_firestore_value).collect();
            json!({"arrayValue": {"values": values}})
        }
        Value::Object(map) => {
            let mut fields = Map::new();
            for (k, val) in map {
                fields.insert(k.clone(), encode_firestore_value(val));
            }
            json!({"mapValue": {"fields": fields}})
        }
    }
}

pub fn encode_firestore_doc_fields(obj: &Map<String, Value>) -> Value {
    let mut fields = Map::new();
    for (k, val) in obj {
        fields.insert(k.clone(), encode_firestore_value(val));
    }
    if let Some(exp) = obj.get("expires").and_then(Value::as_f64) {
        let millis = (exp * 1000.0).round() as i64;
        if let Some(dt) = Utc.timestamp_millis_opt(millis).single() {
            fields.insert(
                "delete_at".into(),
                json!({"timestampValue": dt.to_rfc3339_opts(SecondsFormat::Millis, true)}),
            );
        }
    }
    Value::Object(fields)
}

fn decode_firestore_value(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return Value::Null;
    };
    if obj.contains_key("nullValue") {
        return Value::Null;
    }
    if let Some(b) = obj.get("booleanValue").and_then(Value::as_bool) {
        return Value::Bool(b);
    }
    if let Some(s) = obj.get("integerValue").and_then(Value::as_str) {
        if let Ok(i) = s.parse::<i64>() {
            return json!(i);
        }
    }
    if let Some(f) = obj.get("doubleValue").and_then(Value::as_f64) {
        return json!(f);
    }
    if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
        return Value::String(s.to_owned());
    }
    if let Some(arr) = obj.get("arrayValue").and_then(Value::as_object) {
        let items = arr
            .get("values")
            .and_then(Value::as_array)
            .map(|vals| vals.iter().map(decode_firestore_value).collect())
            .unwrap_or_default();
        return Value::Array(items);
    }
    if let Some(map_wrap) = obj.get("mapValue").and_then(Value::as_object) {
        let mut out = Map::new();
        if let Some(fields) = map_wrap.get("fields").and_then(Value::as_object) {
            for (k, val) in fields {
                out.insert(k.clone(), decode_firestore_value(val));
            }
        }
        return Value::Object(out);
    }
    if let Some(ts) = obj.get("timestampValue").and_then(Value::as_str) {
        return Value::String(ts.to_owned());
    }
    Value::Null
}

pub fn decode_firestore_document(doc: &Value) -> Value {
    let mut out = Map::new();
    if let Some(fields) = doc.get("fields").and_then(Value::as_object) {
        for (k, v) in fields {
            if k == "delete_at" {
                continue;
            }
            out.insert(k.clone(), decode_firestore_value(v));
        }
    }
    Value::Object(out)
}

impl RecordStore for FirestoreStore {
    fn now(&self) -> f64 {
        (self.clock)()
    }

    fn run_tx(
        &self,
        op: &mut dyn FnMut(&mut Transaction<'_>) -> Result<Value, Problem>,
    ) -> Result<Value, Problem> {
        let token = self.bearer_token()?;
        for attempt in 0..5 {
            let begin_url = format!("{}:beginTransaction", self.base_url);
            let begin_resp = self
                .auth_req(self.client.post(&begin_url), &token)
                .json(&json!({"options": {"readWrite": {}}}))
                .send()
                .map_err(|e| Problem::new(format!("Firestore begin error: {e}"), 500))?;
            if !begin_resp.status().is_success() {
                return Err(Problem::new(
                    format!("Firestore begin HTTP {}", begin_resp.status()),
                    500,
                ));
            }
            let begin_json: Value = begin_resp
                .json()
                .map_err(|e| Problem::new(format!("Firestore begin decode: {e}"), 500))?;
            let tx_id = begin_json
                .get("transaction")
                .and_then(Value::as_str)
                .ok_or_else(|| Problem::new("Missing transaction id", 500))?
                .to_owned();

            let now = (self.clock)();
            let encoded_tx = utf8_percent_encode(&tx_id, NON_ALPHANUMERIC).to_string();
            let mut tx = Transaction::new(now, |key| {
                let encoded_key = utf8_percent_encode(key, NON_ALPHANUMERIC).to_string();
                let get_url = format!(
                    "{}/relay_records/{}?transaction={}",
                    self.base_url, encoded_key, encoded_tx
                );
                let resp = self
                    .auth_req(self.client.get(&get_url), &token)
                    .send()
                    .map_err(|e| Problem::new(format!("Firestore get error: {e}"), 500))?;
                if resp.status().as_u16() == 404 {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    return Err(Problem::new(
                        format!("Firestore get HTTP {}", resp.status()),
                        500,
                    ));
                }
                let doc: Value = resp
                    .json()
                    .map_err(|e| Problem::new(format!("Firestore doc decode: {e}"), 500))?;
                Ok(Some(decode_firestore_document(&doc)))
            });

            let result = match op(&mut tx) {
                Ok(val) => val,
                Err(prob) => {
                    self.rollback(&tx_id, &token);
                    return Err(prob);
                }
            };

            let writes: Vec<Value> = tx
                .writes
                .iter()
                .filter_map(|(k, v)| {
                    let map = v.as_object()?;
                    Some(json!({
                        "update": {
                            "name": format!("{}/relay_records/{}", self.doc_prefix, k),
                            "fields": encode_firestore_doc_fields(map),
                        }
                    }))
                })
                .collect();

            let commit_url = format!("{}:commit", self.base_url);
            let commit_resp = self
                .auth_req(self.client.post(&commit_url), &token)
                .json(&json!({
                    "transaction": tx_id,
                    "writes": writes,
                }))
                .send()
                .map_err(|e| Problem::new(format!("Firestore commit error: {e}"), 500))?;
            if commit_resp.status().is_success() {
                return Ok(result);
            }
            if commit_resp.status().as_u16() == 409 && attempt < 4 {
                self.rollback(&tx_id, &token);
                thread::sleep(Duration::from_millis(25 * (1 << attempt)));
                continue;
            }
            return Err(Problem::new(
                format!("Firestore commit HTTP {}", commit_resp.status()),
                500,
            ));
        }
        Err(Problem::new("Firestore transaction contention", 500))
    }
}

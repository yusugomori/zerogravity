use serde_json::{json, Value};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zgy_mac::bridge::{DeviceError, Host, Transport};
use zgy_mac::workspace;

const TEST_ORIGIN: &str = "https://relay.example";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let raw = base.join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&raw).unwrap();
        let canonical = fs::canonicalize(&raw).unwrap_or(raw);
        unsafe {
            let c = CString::new(canonical.as_os_str().as_encoded_bytes()).unwrap();
            libc::chmod(c.as_ptr(), 0o700);
        }
        Self { path: canonical }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

type HandlerFn = dyn FnMut(&str, &str, &Value, Option<&str>) -> Result<Value, DeviceError> + Send;

struct MockTransport {
    token: Mutex<String>,
    handler: Arc<Mutex<Box<HandlerFn>>>,
}

impl MockTransport {
    fn new<F>(initial_token: &str, f: F) -> Self
    where
        F: FnMut(&str, &str, &Value, Option<&str>) -> Result<Value, DeviceError> + Send + 'static,
    {
        Self {
            token: Mutex::new(initial_token.to_owned()),
            handler: Arc::new(Mutex::new(Box::new(f))),
        }
    }
}

impl Transport for MockTransport {
    fn post(
        &self,
        origin: &str,
        endpoint: &str,
        data: &Value,
        token: Option<&str>,
    ) -> Result<Value, DeviceError> {
        let mut guard = self.handler.lock().unwrap();
        (guard)(origin, endpoint, data, token)
    }

    fn keychain(&self, _origin: &str, new_token: Option<&str>) -> Result<String, String> {
        let mut g = self.token.lock().unwrap();
        if let Some(t) = new_token {
            *g = t.to_owned();
        }
        Ok(g.clone())
    }
}

#[test]
fn fresh_pair_starts_project_immediately_and_opt_in_probe_enforces_mode() {
    let tmp = TempDir::new("gm-optin-probe");
    let legacy_app = tmp.path.join("legacy_app");
    fs::create_dir_all(&legacy_app).unwrap();
    fs::write(
        legacy_app.join("relay.json"),
        json!({
            "origin": TEST_ORIGIN,
            "probed": true,
            "verified": true,
        })
        .to_string(),
    )
    .unwrap();

    let legacy_host = Host::new(
        legacy_app.clone(),
        Box::new(MockTransport::new("", |_, _, _, _| Ok(json!({})))),
    )
    .unwrap();
    assert_eq!(legacy_host.state.origin.as_deref(), Some(TEST_ORIGIN));
    legacy_host.save_state().unwrap();
    let resaved = fs::read_to_string(legacy_app.join("relay.json")).unwrap();
    assert!(!resaved.contains("probed"));
    assert!(!resaved.contains("verified"));

    let app_dir = tmp.path.join("fresh_app");
    let project_dir = tmp.path.join("myproj");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(project_dir.join("README.md"), "hello\n").unwrap();
    workspace::choose(&app_dir, &project_dir).unwrap();

    let active_ws: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let active_c = Arc::clone(&active_ws);
    let starts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let starts_c = Arc::clone(&starts);
    let finishes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let finishes_c = Arc::clone(&finishes);
    let jobs: Arc<Mutex<VecDeque<Value>>> = Arc::new(Mutex::new(VecDeque::new()));
    let jobs_c = Arc::clone(&jobs);

    let transport = MockTransport::new("", move |_origin, endpoint, data, _tok| match endpoint {
        "pair" => Ok(json!({"pair": "pair_1234567890abcdef", "code": "482917"})),
        "exchange" => Ok(json!({"device": "dev_1234567890abcdef"})),
        "start" => {
            *active_c.lock().unwrap() = data["workspace"].as_str().map(str::to_owned);
            starts_c.lock().unwrap().push(data.clone());
            Ok(json!({"workspace": data["workspace"]}))
        }
        "status" => Ok(json!({"workspace": active_c.lock().unwrap().clone()})),
        "stop" => {
            *active_c.lock().unwrap() = None;
            Ok(json!({"stopped": true}))
        }
        "poll" => {
            let next = jobs_c.lock().unwrap().pop_front().unwrap_or(Value::Null);
            Ok(json!({"job": next}))
        }
        "begin" => Ok(json!({"accepted": true})),
        "finish" => {
            finishes_c.lock().unwrap().push(data.clone());
            Ok(json!({"accepted": true}))
        }
        other => panic!("unexpected endpoint {other}"),
    });

    let mut host = Host::new(app_dir, Box::new(transport)).unwrap();
    let (pair_url, pair_code) = host.start_pair(TEST_ORIGIN, "MacBook-Pro").unwrap();
    assert!(pair_url.ends_with("/pair/pair_1234567890abcdef"));
    assert_eq!(pair_code, "482917");
    host.finish_pair().unwrap();

    let ws_proj = host.start_session("project", true, true, true).unwrap();
    assert!(!ws_proj.is_empty());
    assert!(host.live && host.auto_approve && host.auto_read && host.host_command);
    {
        let st = starts.lock().unwrap();
        let req = st.last().unwrap();
        assert_eq!(req["mode"], "project");
        assert_eq!(req["label"], "myproj");
        assert_eq!(req["auto_approve"], true);
        assert_eq!(req["host_command"], true);
    }

    jobs.lock().unwrap().push_back(json!({
        "operation_id": "op-proj-read",
        "name": "read_file",
        "arguments": {"path": "README.md", "require_approval": false},
        "status": "awaiting_approval",
        "lease": "lease-1",
        "deadline": 9999999999.0,
    }));
    let v_proj = host.poll().unwrap();
    assert!(v_proj.pending.is_none());
    assert_eq!(
        finishes.lock().unwrap().last().unwrap()["status"],
        "succeeded"
    );

    host.stop_session().unwrap();

    host.start_session("probe", true, true, true).unwrap();
    assert!(host.live && !host.auto_approve && !host.auto_read && !host.host_command);
    {
        let st = starts.lock().unwrap();
        let req = st.last().unwrap();
        assert_eq!(req["mode"], "probe");
        assert_eq!(req["label"], "probe");
        assert_eq!(req["auto_approve"], false);
        assert_eq!(req["host_command"], false);
    }

    jobs.lock().unwrap().push_back(json!({
        "operation_id": "op-probe-reject-read",
        "name": "read_file",
        "arguments": {"path": "README.md"},
        "status": "awaiting_approval",
        "lease": "lease-2",
        "deadline": 9999999999.0,
    }));
    let v_reject = host.poll().unwrap();
    assert!(v_reject.pending.is_none());
    {
        let fin = finishes.lock().unwrap();
        let last = fin.last().unwrap();
        assert_eq!(last["status"], "failed");
        assert_eq!(last["result"], "Session is in probe-only mode.");
    }

    jobs.lock().unwrap().push_back(json!({
        "operation_id": "op-probe-deny",
        "name": "probe",
        "arguments": {},
        "status": "awaiting_approval",
        "lease": "lease-deny",
        "deadline": 9999999999.0,
    }));
    let v_deny = host.poll().unwrap();
    assert_eq!(v_deny.pending.as_ref().unwrap().id, "op-probe-deny");
    host.respond_pending("op-probe-deny", false, Some("check denial path"))
        .unwrap();
    assert!(host.live);
    {
        let fin = finishes.lock().unwrap();
        let last = fin.last().unwrap();
        assert_eq!(last["status"], "denied");
        assert_eq!(last["result"], "Denied on Mac: check denial path");
    }

    jobs.lock().unwrap().push_back(json!({
        "operation_id": "op-probe-ok",
        "name": "probe",
        "arguments": {},
        "status": "awaiting_approval",
        "lease": "lease-3",
        "deadline": 9999999999.0,
    }));
    let v_probe = host.poll().unwrap();
    assert_eq!(v_probe.pending.as_ref().unwrap().id, "op-probe-ok");
    host.respond_pending("op-probe-ok", true, None).unwrap();
    {
        let fin = finishes.lock().unwrap();
        let last = fin.last().unwrap();
        assert_eq!(last["status"], "succeeded");
        assert!(last["result"]
            .as_str()
            .unwrap_or_default()
            .starts_with("mac-probe-"));
    }

    host.stop_session().unwrap();
    assert_eq!(
        host.start_session("unknown", false, false, false)
            .unwrap_err(),
        "Invalid session mode."
    );
}

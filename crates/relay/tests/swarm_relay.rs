use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zgy_protocol::SESSION_TTL_SECONDS;
use zgy_relay::jobs;
use zgy_relay::store::{atomic, MemoryStore};

#[test]
fn parallel_worker_lanes_queue_fifo_and_recover_after_unknown_outcome() {
    let now_secs = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_ref = Arc::clone(&now_secs);
    let store = MemoryStore::with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst) as f64));
    let device = json!({
        "id": "dev-1",
        "owner": "owner-sub",
        "label": "MacBook-Pro.local",
    });

    atomic(&store, |tx| {
        jobs::activate(
            tx,
            &device,
            "ws_swarm",
            Some("repo"),
            Some("project"),
            Some(&json!(true)),
            Some(&json!(true)),
        )
    })
    .unwrap();

    let op_w1 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "read_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "step1",
                "paths": ["a.rs", "b.rs"],
                "worker": "w1",
            }),
        )
    })
    .unwrap();
    assert_eq!(op_w1["status"], "pending");

    let op_w2 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "read_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "step1",
                "paths": ["c.rs"],
                "worker": "w2",
            }),
        )
    })
    .unwrap();
    assert_eq!(op_w2["status"], "pending");
    assert_ne!(op_w1["operation_id"], op_w2["operation_id"]);

    let op_main = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "step1",
            }),
        )
    })
    .unwrap();
    assert_eq!(op_main["status"], "pending");

    let dup_w1 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "read_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "step1_retry",
                "paths": ["a.rs", "b.rs"],
                "worker": "w1",
            }),
        )
    })
    .unwrap();
    assert_eq!(dup_w1["operation_id"], op_w1["operation_id"]);

    let conflict_same_lane = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "step2",
                "worker": "w1",
            }),
        )
    })
    .unwrap_err();
    assert_eq!(conflict_same_lane.status, 409);

    for (expected_op, expected_name) in [
        (&op_w1, "read_files"),
        (&op_w2, "read_files"),
        (&op_main, "list_files"),
    ] {
        let polled: Value = atomic(&store, |tx| {
            jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_swarm"}))
        })
        .unwrap();
        let job = &polled["job"];
        assert_eq!(job["operation_id"], expected_op["operation_id"]);
        assert_eq!(job["name"], expected_name);
        let lease = job["lease"].as_str().unwrap().to_owned();

        atomic(&store, |tx| {
            jobs::device_call(
                tx,
                &device,
                "begin",
                &json!({
                    "workspace": "ws_swarm",
                    "operation_id": expected_op["operation_id"],
                    "lease": lease,
                }),
            )
        })
        .unwrap();

        atomic(&store, |tx| {
            jobs::device_call(
                tx,
                &device,
                "finish",
                &json!({
                    "workspace": "ws_swarm",
                    "operation_id": expected_op["operation_id"],
                    "lease": lease,
                    "status": "succeeded",
                    "result": "{\"files\":[]}",
                }),
            )
        })
        .unwrap();
    }

    let empty_poll: Value = atomic(&store, |tx| {
        jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_swarm"}))
    })
    .unwrap();
    assert!(empty_poll["job"].is_null());

    let stuck = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "propose_command",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "stuck_cmd",
                "command": "cargo test",
                "worker": "w2",
            }),
        )
    })
    .unwrap();
    let polled_stuck: Value = atomic(&store, |tx| {
        jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_swarm"}))
    })
    .unwrap();
    let stuck_lease = polled_stuck["job"]["lease"].as_str().unwrap().to_owned();
    atomic(&store, |tx| {
        jobs::device_call(
            tx,
            &device,
            "begin",
            &json!({
                "workspace": "ws_swarm",
                "operation_id": stuck["operation_id"],
                "lease": stuck_lease,
            }),
        )
    })
    .unwrap();

    now_secs.fetch_add(130, Ordering::SeqCst);

    let ws_info = atomic(&store, |tx| {
        jobs::call(tx, "owner-sub", "current_workspace", &json!({}))
    })
    .unwrap();
    assert_eq!(ws_info["online"], true);

    let concurrent_w3 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "while_w2_running",
                "worker": "w3",
            }),
        )
    })
    .unwrap();
    assert_eq!(concurrent_w3["status"], "pending");

    now_secs.fetch_add(535, Ordering::SeqCst);

    let polled_after_unknown: Value = atomic(&store, |tx| {
        jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_swarm"}))
    })
    .unwrap();
    assert_eq!(
        polled_after_unknown["job"]["operation_id"],
        concurrent_w3["operation_id"]
    );

    let stuck_state = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "get_operation",
            &json!({
                "workspace": "ws_swarm",
                "operation_id": stuck["operation_id"],
            }),
        )
    })
    .unwrap();
    assert_eq!(stuck_state["status"], "unknown");

    let after_unknown_w1 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "after_crash_w1",
                "worker": "w1",
            }),
        )
    })
    .unwrap();
    assert_eq!(after_unknown_w1["status"], "pending");

    let after_unknown_w2 = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_swarm",
                "operation_key": "after_crash_w2",
                "worker": "w2",
            }),
        )
    })
    .unwrap();
    assert_eq!(after_unknown_w2["status"], "pending");
}

#[test]
fn unlimited_session_operations_and_sliding_eight_hour_ttl() {
    let now_secs = Arc::new(AtomicU64::new(1_750_000_000));
    let clock_ref = Arc::clone(&now_secs);
    let store = MemoryStore::with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst) as f64));
    let device = json!({
        "id": "dev-1",
        "owner": "owner-sub",
        "label": "MacBook-Pro.local",
    });

    atomic(&store, |tx| {
        jobs::activate(
            tx,
            &device,
            "ws_unlim",
            Some("repo"),
            Some("project"),
            Some(&json!(true)),
            Some(&json!(true)),
        )
    })
    .unwrap();

    let big_result = "x".repeat(800_000);
    let long_user_msg = "あ".repeat(8_000);

    for idx in 0..300u64 {
        let op = atomic(&store, |tx| {
            jobs::call(
                tx,
                "owner-sub",
                "list_files",
                &json!({
                    "workspace": "ws_unlim",
                    "operation_key": format!("op_{idx}"),
                }),
            )
        })
        .unwrap();
        let polled: Value = atomic(&store, |tx| {
            jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_unlim"}))
        })
        .unwrap();
        let lease = polled["job"]["lease"].as_str().unwrap().to_owned();
        if idx == 0 {
            now_secs.fetch_add(40, Ordering::SeqCst);
        }
        atomic(&store, |tx| {
            jobs::device_call(
                tx,
                &device,
                "begin",
                &json!({
                    "workspace": "ws_unlim",
                    "operation_id": op["operation_id"],
                    "lease": lease,
                }),
            )
        })
        .unwrap();
        if idx == 0 {
            now_secs.fetch_add(40, Ordering::SeqCst);
        }
        let res_str = if idx == 0 {
            big_result.as_str()
        } else {
            "{\"files\":[]}"
        };
        let um_val = if idx == 0 {
            json!(long_user_msg)
        } else {
            Value::Null
        };
        atomic(&store, |tx| {
            jobs::device_call(
                tx,
                &device,
                "finish",
                &json!({
                    "workspace": "ws_unlim",
                    "operation_id": op["operation_id"],
                    "lease": lease,
                    "status": "succeeded",
                    "result": res_str,
                    "user_message": um_val,
                }),
            )
        })
        .unwrap();
        if idx == 0 {
            now_secs.fetch_add(40, Ordering::SeqCst);
        }
    }

    for _ in 0..3 {
        now_secs.fetch_add(6 * 3600, Ordering::SeqCst);
        atomic(&store, |tx| {
            jobs::device_call(tx, &device, "poll", &json!({"workspace": "ws_unlim"}))
        })
        .unwrap();
        let expected_exp = now_secs.load(Ordering::SeqCst) as f64 + SESSION_TTL_SECONDS;
        let active_doc = atomic(&store, |tx| tx.get(jobs::ACTIVE_KEY))
            .unwrap()
            .unwrap();
        assert_eq!(active_doc["expires"].as_f64().unwrap(), expected_exp);
    }

    let op_after_18h = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_unlim",
                "operation_key": "op_after_18h",
            }),
        )
    })
    .unwrap();
    assert_eq!(op_after_18h["status"], "pending");

    let active_doc = atomic(&store, |tx| tx.get(jobs::ACTIVE_KEY))
        .unwrap()
        .unwrap();
    assert_eq!(active_doc["count"], 301);

    now_secs.fetch_add((SESSION_TTL_SECONDS as u64) + 5, Ordering::SeqCst);
    assert!(atomic(&store, |tx| tx.get(jobs::ACTIVE_KEY))
        .unwrap()
        .is_none());
    let expired_err = atomic(&store, |tx| {
        jobs::call(
            tx,
            "owner-sub",
            "list_files",
            &json!({
                "workspace": "ws_unlim",
                "operation_key": "op_after_idle_8h",
            }),
        )
    })
    .unwrap_err();
    assert_eq!(expired_err.status, 409);
}

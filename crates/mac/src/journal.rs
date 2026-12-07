use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zgy_protocol::{canonical_json, digest_str};

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub struct Journal {
    db: Connection,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.execute_batch(
            "PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS operations(
                 id TEXT PRIMARY KEY,
                 workspace TEXT,
                 fingerprint TEXT,
                 stage TEXT,
                 outcome TEXT,
                 expires REAL
             );",
        )
        .map_err(|e| e.to_string())?;
        let journal = Self { db };
        journal.expire()?;
        Ok(journal)
    }

    pub fn expire(&self) -> Result<(), String> {
        self.db
            .execute(
                "DELETE FROM operations WHERE expires <= ?1",
                params![now_secs()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn decision(&self, job: &Value, info: &Value, allowed: bool) -> Result<(), String> {
        let fp = digest_str(&canonical_json(&json!([
            job.get("name").cloned().unwrap_or(Value::Null),
            job.get("arguments").cloned().unwrap_or(Value::Null),
            info,
        ])));
        let op_id = info
            .get("operation_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ws = info
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let stage = if allowed { "approved" } else { "denied" };
        self.db
            .execute(
                "INSERT INTO operations VALUES(?1, ?2, ?3, ?4, NULL, ?5)",
                params![op_id, ws, fp, stage, now_secs() + 3600.0],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn started(&self, ident: &str) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE operations SET stage='started' WHERE id=?1",
                params![ident],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn complete(&self, outcome: &Value) -> Result<(), String> {
        let ident = outcome
            .get("operation_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let serialized = serde_json::to_string(outcome).map_err(|e| e.to_string())?;
        self.db
            .execute(
                "UPDATE operations SET outcome=?1, stage='completed' WHERE id=?2",
                params![serialized, ident],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn previous(&self, ident: &str) -> Result<(Option<String>, Option<Value>), String> {
        self.expire()?;
        let row: Option<(String, Option<String>)> = self
            .db
            .query_row(
                "SELECT stage, outcome FROM operations WHERE id=?1",
                params![ident],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match row {
            None => Ok((None, None)),
            Some((stage, Some(raw))) => {
                let val = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                Ok((Some(stage), Some(val)))
            }
            Some((stage, None)) => Ok((Some(stage), None)),
        }
    }

    pub fn acknowledge(&self, ident: &str) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE operations SET stage='acknowledged', outcome=NULL WHERE id=?1",
                params![ident],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

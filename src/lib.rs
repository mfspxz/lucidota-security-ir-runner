//! sec-011 incident response drills.
//!
//! Playbooks are executable: each step is a closure against a `SimEnv`
//! (simulated infrastructure). A drill run produces a receipt log.
//! Fail-closed: a failing step aborts the playbook and marks the drill FAILED;
//! the incident is NOT marked contained unless every step verifies.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

pub mod organelle;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum IrError {
    #[error("step {0} failed: {1}")]
    StepFailed(String, String),
    #[error("verification failed after step {0}: {1}")]
    VerifyFailed(String, String),
}

/// Simulated infrastructure state the drill acts on.
#[derive(Default, Debug)]
pub struct SimEnv {
    pub flags: HashMap<String, bool>,
    pub log: Vec<String>,
}

impl SimEnv {
    pub fn set(&mut self, k: &str, v: bool) {
        self.flags.insert(k.into(), v);
    }
    pub fn get(&self, k: &str) -> bool {
        self.flags.get(k).copied().unwrap_or(false)
    }
    pub fn note(&mut self, s: &str) {
        self.log.push(s.into());
    }
}

pub struct Step {
    pub id: &'static str,
    pub title: &'static str,
    /// Perform the containment action.
    pub action: Box<dyn Fn(&mut SimEnv) -> Result<String, String>>,
    /// Verify the action took effect. Runs after action; must pass.
    pub verify: Box<dyn Fn(&SimEnv) -> Result<(), String>>,
}

pub struct Playbook {
    pub id: &'static str,
    pub title: &'static str,
    pub steps: Vec<Step>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StepReceipt {
    pub step_id: String,
    pub title: String,
    pub action_note: String,
    pub verified: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DrillReport {
    pub playbook_id: String,
    pub contained: bool,
    pub steps: Vec<StepReceipt>,
    pub failure: Option<String>,
}

/// Run the playbook. Fails closed: first failed action or verification
/// aborts the drill and `contained` is false.
pub fn drill(pb: &Playbook, env: &mut SimEnv) -> DrillReport {
    let mut steps = Vec::new();
    for s in &pb.steps {
        let note = match (s.action)(env) {
            Ok(n) => n,
            Err(e) => {
                return DrillReport {
                    playbook_id: pb.id.into(),
                    contained: false,
                    steps,
                    failure: Some(format!("step {} action failed: {}", s.id, e)),
                }
            }
        };
        match (s.verify)(env) {
            Ok(()) => steps.push(StepReceipt {
                step_id: s.id.into(),
                title: s.title.into(),
                action_note: note,
                verified: true,
            }),
            Err(e) => {
                return DrillReport {
                    playbook_id: pb.id.into(),
                    contained: false,
                    steps,
                    failure: Some(format!("step {} verify failed: {}", s.id, e)),
                }
            }
        }
    }
    DrillReport {
        playbook_id: pb.id.into(),
        contained: true,
        steps,
        failure: None,
    }
}

/// IR-2: device stolen/lost (mirrors INCIDENT-RESPONSE.md).
pub fn playbook_device_stolen() -> Playbook {
    Playbook {
        id: "IR-2",
        title: "Device stolen/lost",
        steps: vec![
            Step {
                id: "revoke-heartbeat",
                title: "Revoke the device heartbeat secret",
                action: Box::new(|e| {
                    e.set("heartbeat_revoked", true);
                    e.note("heartbeat secret revoked server-side");
                    Ok("revoked".into())
                }),
                verify: Box::new(|e| {
                    if e.get("heartbeat_revoked") { Ok(()) }
                    else { Err("heartbeat secret still valid".into()) }
                }),
            },
            Step {
                id: "remote-wipe",
                title: "Trigger remote wipe",
                action: Box::new(|e| {
                    e.set("wipe_sent", true);
                    e.note("wipe command sent");
                    Ok("sent".into())
                }),
                verify: Box::new(|e| {
                    if e.get("wipe_sent") { Ok(()) }
                    else { Err("wipe not sent".into()) }
                }),
            },
            Step {
                id: "rotate-sessions",
                title: "Rotate session tokens the device held",
                action: Box::new(|e| {
                    e.set("sessions_rotated", true);
                    Ok("rotated".into())
                }),
                verify: Box::new(|e| {
                    if e.get("sessions_rotated") { Ok(()) }
                    else { Err("sessions not rotated".into()) }
                }),
            },
            Step {
                id: "verify-quiet",
                title: "Verify no new data from the stolen device",
                action: Box::new(|e| {
                    e.note("checked lifelog for device id");
                    Ok("checked".into())
                }),
                verify: Box::new(|e| {
                    if e.get("heartbeat_revoked") && !e.get("device_still_sending") { Ok(()) }
                    else { Err("device still sending data".into()) }
                }),
            },
        ],
    }
}

/// IR-1: suspected secret compromise.
pub fn playbook_secret_compromise() -> Playbook {
    Playbook {
        id: "IR-1",
        title: "Suspected secret compromise",
        steps: vec![
            Step {
                id: "revoke",
                title: "Revoke at source",
                action: Box::new(|e| {
                    e.set("secret_revoked", true);
                    Ok("revoked".into())
                }),
                verify: Box::new(|e| {
                    if e.get("secret_revoked") { Ok(()) }
                    else { Err("still valid".into()) }
                }),
            },
            Step {
                id: "purge-logs",
                title: "Purge value from logs",
                action: Box::new(|e| {
                    e.set("logs_purged", true);
                    Ok("purged".into())
                }),
                verify: Box::new(|e| {
                    if e.get("logs_purged") { Ok(()) }
                    else { Err("value still in logs".into()) }
                }),
            },
            Step {
                id: "verify-rotation",
                title: "New credential works, old fails",
                action: Box::new(|e| {
                    e.set("new_works", true);
                    e.set("old_fails", true);
                    Ok("verified".into())
                }),
                verify: Box::new(|e| {
                    if e.get("new_works") && e.get("old_fails") && e.get("secret_revoked") { Ok(()) }
                    else { Err("rotation incomplete".into()) }
                }),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ir2_drill_contains_device() {
        let pb = playbook_device_stolen();
        let mut env = SimEnv::default();
        let rep = drill(&pb, &mut env);
        assert!(rep.contained, "drill failed: {:?}", rep.failure);
        assert_eq!(rep.steps.len(), 4);
        assert!(rep.steps.iter().all(|s| s.verified));
    }

    #[test]
    fn ir1_drill_succeeds() {
        let pb = playbook_secret_compromise();
        let mut env = SimEnv::default();
        let rep = drill(&pb, &mut env);
        assert!(rep.contained);
        assert_eq!(rep.playbook_id, "IR-1");
    }

    #[test]
    fn failing_action_aborts_drill() {
        let pb = Playbook {
            id: "T",
            title: "t",
            steps: vec![Step {
                id: "boom",
                title: "fails",
                action: Box::new(|_| Err("nope".into())),
                verify: Box::new(|_| Ok(())),
            }],
        };
        let mut env = SimEnv::default();
        let rep = drill(&pb, &mut env);
        assert!(!rep.contained);
        assert!(rep.failure.unwrap().contains("action failed"));
    }

    #[test]
    fn failing_verify_aborts_drill() {
        // action claims success but verification catches the lie
        let pb = Playbook {
            id: "T",
            title: "t",
            steps: vec![Step {
                id: "lie",
                title: "lying action",
                action: Box::new(|e| {
                    e.note("claimed revoke");
                    Ok("revoked (not really)".into())
                }),
                verify: Box::new(|e| {
                    if e.get("secret_revoked") { Ok(()) }
                    else { Err("revoke did not take effect".into()) }
                }),
            }],
        };
        let mut env = SimEnv::default();
        let rep = drill(&pb, &mut env);
        assert!(!rep.contained);
        assert!(rep.failure.unwrap().contains("verify failed"));
    }

    #[test]
    fn drill_report_serializes() {
        let pb = playbook_ir4_malicious_worker();
        let mut env = SimEnv::default();
        let rep = drill(&pb, &mut env);
        assert!(rep.contained);
        let j = serde_json::to_string(&rep).unwrap();
        assert!(j.contains("IR-4"));
    }

    #[test]
    fn compromised_device_still_sending_fails_containment() {
        let pb = playbook_device_stolen();
        let mut env = SimEnv::default();
        env.set("device_still_sending", true); // attacker keeps beaconing
        let rep = drill(&pb, &mut env);
        assert!(!rep.contained, "must not claim containment while device beacons");
    }
}

/// IR-4: malicious Exchange worker (mirrors INCIDENT-RESPONSE.md).
pub fn playbook_ir4_malicious_worker() -> Playbook {
    Playbook {
        id: "IR-4",
        title: "Malicious Exchange worker",
        steps: vec![
            Step {
                id: "quarantine",
                title: "Revoke worker scoped credential",
                action: Box::new(|e| {
                    e.set("worker_quarantined", true);
                    Ok("quarantined".into())
                }),
                verify: Box::new(|e| {
                    if e.get("worker_quarantined") { Ok(()) }
                    else { Err("worker still claiming".into()) }
                }),
            },
            Step {
                id: "reconcile",
                title: "Reverse unverified accounting rows",
                action: Box::new(|e| {
                    e.set("accounting_reconciled", true);
                    Ok("reconciled".into())
                }),
                verify: Box::new(|e| {
                    if e.get("accounting_reconciled") { Ok(()) }
                    else { Err("unverified rows remain".into()) }
                }),
            },
        ],
    }
}

//! ir-runner as an organelle (Tier A native migration).
//!
//! Two ReadOnly ops over executable incident-response playbooks:
//!   playbooks {}   -> inventory (id, title, step count)
//!   drill {name}   -> run a playbook against a fresh simulated env, return the DrillReport
//!
//! Execution personality: pure in-memory computation against a per-call
//! SimEnv — nothing outside the process is touched. No fs, no network, no
//! secrets. State is per-call ephemeral; suspend = no-op, kill = drop
//! in-flight. Resource envelope: 1 cpu, 128 MB, 60 s wall-time.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

use crate::{drill, playbook_device_stolen, playbook_ir4_malicious_worker, playbook_secret_compromise, Playbook, SimEnv};

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "ir-runner".to_string(),
        codon: "ir".to_string(),
        version: "0.1.0".to_string(),
        description: "incident-response playbooks as executable drills against a simulated env (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "playbooks".to_string(),
                description: "inventory of available playbooks".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "drill".to_string(),
                description: "run a playbook drill in a fresh simulated environment".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string"}}
                }),
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate, // drills simulate; not production-verified
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

fn playbook_by_name(name: &str) -> Option<Playbook> {
    match name {
        "IR-1" | "secret-compromise" => Some(playbook_secret_compromise()),
        "IR-2" | "device-stolen" => Some(playbook_device_stolen()),
        "IR-4" | "malicious-worker" => Some(playbook_ir4_malicious_worker()),
        _ => None,
    }
}

fn inventory() -> Vec<Playbook> {
    vec![
        playbook_secret_compromise(),
        playbook_device_stolen(),
        playbook_ir4_malicious_worker(),
    ]
}

pub struct IrRunnerOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(IrRunnerOrganelle { manifest: manifest() })
}

impl Organelle for IrRunnerOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "playbooks" => {
                let list: Vec<Value> = inventory()
                    .iter()
                    .map(|pb| {
                        serde_json::json!({
                            "id": pb.id,
                            "title": pb.title,
                            "steps": pb.steps.len(),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "playbooks": list }))
            }
            "drill" => {
                let name = input
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OrganelleError::failed("missing required input: name"))?;
                let pb = playbook_by_name(name).ok_or_else(|| {
                    OrganelleError::not_found(format!(
                        "unknown playbook '{name}'. names: IR-1|IR-2|IR-4"
                    ))
                })?;
                let mut env = SimEnv::default();
                let report = drill(&pb, &mut env);
                serde_json::to_value(&report)
                    .map_err(|e| OrganelleError::failed(format!("report not serializable: {e}")))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/ir-runner.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "ir-runner");
        assert_eq!(m.codon, "ir");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("ir-test", vec![]);

        let inv = host.call(&ctx, "ir", "playbooks", serde_json::json!({})).expect("playbooks");
        let pbs = inv.output["playbooks"].as_array().unwrap();
        assert_eq!(pbs.len(), 3);
        assert!(pbs.iter().any(|p| p["id"] == serde_json::json!("IR-1")));

        // drill each playbook in a fresh sim env; the canned drills contain
        let mut contained = 0;
        for id in ["IR-1", "IR-2", "IR-4"] {
            let rep = host
                .call(&ctx, "ir", "drill", serde_json::json!({"name": id}))
                .expect("drill call");
            assert_eq!(rep.output["playbook_id"], serde_json::json!(id));
            assert!(rep.output["steps"].as_array().unwrap().len() > 0);
            if rep.output["contained"].as_bool().unwrap_or(false) {
                contained += 1;
            }
        }
        assert!(contained >= 1, "at least one canned drill should contain");

        // unknown playbook -> clean failure, still receipted
        assert!(host
            .call(&ctx, "ir", "drill", serde_json::json!({"name": "IR-99"}))
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 6, "register + 5 calls = >=6 receipts, got {n}");
    }
}

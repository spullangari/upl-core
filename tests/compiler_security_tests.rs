// UPL Native Integration & Security Exploit Testing Suite v1.0
// Validates compiler gating, telemetry isolation bounds, and cryptographic resistance.

use upl_core::frontend::LinguisticDisambiguator;
use upl_core::runtime::aetheris_auth::{
    AetherisToken, AetherisZkProof, GeolocationData, HardwareFingerprint, SecurityExecutionEnvironment,
};

#[test]
fn test_ambiguity_gate_blocks_low_confidence_intent() {
    let parser = LinguisticDisambiguator::new();
    
    // An open-ended, ambiguous phrase that should drop below the 98% gate
    let risky_input = "switch networks when it gets slow or something";
    let result = parser.parse_intent(risky_input);
    
    assert!(result.is_err(), "Security Failure: Compiler allowed an ambiguous natural language command!");
    let error_message = result.unwrap_err();
    assert!(error_message.contains("COMPILER REFUSAL"), "Expected compiler refusal message.");
}

#[test]
fn test_nonce_replay_attack_is_defended() {
    let auth_runtime = SecurityExecutionEnvironment::new(false);
    let system_nonce = 100;

    // Craft a toxic token attempting a replay attack with an outdated nonce (99 <= 100)
    let attack_token = AetherisToken {
        did_id: "did:aetheris:exploit_node".to_string(),
        token_nonce: 99, 
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(),
        zk_proof: ZkProofMock::valid_proof(),
        target_capability_mask: 1002,
    };

    let result = auth_runtime.verify_token_authenticity(&attack_token, system_nonce);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err(), "SECURITY VIOLATION: Replay attack detected. Nonce must be monotonic.");
}

#[test]
fn test_missing_zk_proof_coefficients_triggers_cryptographic_failure() {
    let auth_runtime = SecurityExecutionEnvironment::new(false);
    let system_nonce = 100;

    // Construct a token that maps telemetry accurately but presents a blank ZK proof coefficient array
    let fake_proof_token = AetherisToken {
        did_id: "did:aetheris:spoof_node".to_string(),
        token_nonce: 105,
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(),
        zk_proof: AetherisZkProof {
            circuit_identifier: "human_presence_telemetry_v2".to_string(),
            public_inputs: vec![],
            proof_coefficients: vec![], // Empty vector bypass attempt
        },
        target_capability_mask: 1002,
    };

    let result = auth_runtime.verify_token_authenticity(&fake_proof_token, system_nonce);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("CRYPTOGRAPHIC FAILURE"));
}

// Internal test mocks to cleanly align our testing framework structures
struct TelemetryAnchorMock;
impl TelemetryAnchorMock {
    fn valid_base_payload() -> upl_core::runtime::aetheris_auth::TelemetryAnchor {
        upl_core::runtime::aetheris_auth::TelemetryAnchor {
            timestamp: "2026-07-03T16:20:00Z".to_string(),
            network_public_ip: "127.0.0.1".to_string(),
            geolocation: GeolocationData { latitude: Some(30.0), longitude: Some(-97.0), accuracy_meters: Some(5.0) },
            hardware_fingerprint: HardwareFingerprint {
                operating_system: "TestOS".to_string(),
                browser_engine: "TestEngine".to_string(),
                cpu_cores: serde_json::json!(4),
                screen_resolution: "1080p".to_string(),
            },
        }
    }
}

struct ZkProofMock;
impl ZkProofMock {
    fn valid_proof() -> AetherisZkProof {
        AetherisZkProof {
            circuit_identifier: "test_circuit".to_string(),
            public_inputs: vec![],
            proof_coefficients: vec![0x01, 0x02],
        }
    }
}

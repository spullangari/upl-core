// UPL Native Integration & Security Exploit Testing Suite v1.1
// Validates compiler gating, telemetry isolation bounds, and cryptographic
// resistance. Extended with tests covering previously-unenforced checks
// (weak ZK proof length, unrecognized circuits, IP allowlist, geofence,
// capability cross-check, and the intent-calculus gate).

use upl_core::core::universal_semantics::{IntentCalculusContext, IntentTerm, IntentVerb};
use upl_core::frontend::LinguisticDisambiguator;
use upl_core::runtime::aetheris_auth::{
    capability_authorized, AetherisToken, AetherisZkProof, GeolocationData, HardwareFingerprint,
    SecurityExecutionEnvironment,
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

#[test]
fn test_weak_zk_proof_below_minimum_length_is_rejected() {
    // Previously any non-empty vector passed, e.g. a single byte.
    let auth_runtime = SecurityExecutionEnvironment::new(false);
    let token = AetherisToken {
        did_id: "did:aetheris:short_proof_node".to_string(),
        token_nonce: 105,
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(),
        zk_proof: AetherisZkProof {
            circuit_identifier: "human_presence_telemetry_v2".to_string(),
            public_inputs: vec![],
            proof_coefficients: vec![0x01], // below MIN_PROOF_BYTES
        },
        target_capability_mask: 1002,
    };
    let result = auth_runtime.verify_token_authenticity(&token, 100);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("CRYPTOGRAPHIC FAILURE"));
}

#[test]
fn test_unrecognized_zk_circuit_is_rejected() {
    let auth_runtime = SecurityExecutionEnvironment::new(false);
    let token = AetherisToken {
        did_id: "did:aetheris:bad_circuit_node".to_string(),
        token_nonce: 105,
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(),
        zk_proof: AetherisZkProof {
            circuit_identifier: "totally_made_up_circuit".to_string(),
            public_inputs: vec![],
            proof_coefficients: vec![0x01, 0x02, 0x03, 0x04],
        },
        target_capability_mask: 1002,
    };
    let result = auth_runtime.verify_token_authenticity(&token, 100);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("Unrecognized ZK circuit"));
}

#[test]
fn test_network_ip_mask_mismatch_is_rejected() {
    // expected_network_mask was previously dead: set but never checked.
    let auth_runtime = SecurityExecutionEnvironment::with_constraints(false, Some("10.0.0.".to_string()), None, None);
    let token = AetherisToken {
        did_id: "did:aetheris:wrong_network_node".to_string(),
        token_nonce: 105,
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(), // IP is 127.0.0.1
        zk_proof: ZkProofMock::valid_proof(),
        target_capability_mask: 1002,
    };
    let result = auth_runtime.verify_token_authenticity(&token, 100);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("does not match required prefix"));
}

#[test]
fn test_geofence_violation_is_rejected() {
    // Previously "geofence enforcement" only checked lat/long were present,
    // not that they fell inside any actual boundary.
    let auth_runtime = SecurityExecutionEnvironment::with_constraints(
        true,
        None,
        Some((0.0, 0.0)), // arbitrary geofence center
        Some(1000.0),     // 1km radius
    );
    let mut anchor = TelemetryAnchorMock::valid_base_payload();
    anchor.geolocation = GeolocationData {
        latitude: Some(30.0), // Austin, TX -- nowhere near (0,0)
        longitude: Some(-97.0),
        accuracy_meters: Some(5.0),
    };
    let token = AetherisToken {
        did_id: "did:aetheris:far_away_node".to_string(),
        token_nonce: 105,
        telemetry_anchor: anchor,
        zk_proof: ZkProofMock::valid_proof(),
        target_capability_mask: 1002,
    };
    let result = auth_runtime.verify_token_authenticity(&token, 100);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("outside the"));
}

#[test]
fn test_malformed_did_is_rejected() {
    let auth_runtime = SecurityExecutionEnvironment::new(false);
    let token = AetherisToken {
        did_id: "not-a-did".to_string(),
        token_nonce: 105,
        telemetry_anchor: TelemetryAnchorMock::valid_base_payload(),
        zk_proof: ZkProofMock::valid_proof(),
        target_capability_mask: 1002,
    };
    let result = auth_runtime.verify_token_authenticity(&token, 100);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("Malformed or missing DID"));
}

#[test]
fn test_capability_mask_must_match_required_capability() {
    // Previously nothing in the codebase compared the token's granted
    // capability against what the compiled intent actually required.
    assert!(capability_authorized(1002, 1002));
    assert!(!capability_authorized(1002, 2001));
}

#[test]
fn test_intent_calculus_context_rejects_low_confidence() {
    // Previously dead code: IntentCalculusContext/IntentTerm/IntentVerb were
    // defined but never referenced anywhere in the crate.
    let ctx = IntentCalculusContext { minimum_confidence: 0.98 };
    let term = IntentTerm {
        verb: IntentVerb::VerifyPresence,
        target: "network_interface".to_string(),
        parameter_bounds: vec![],
        required_capability: 1002,
    };
    assert!(ctx.verify_intent_safety(&term, 0.75).is_err());
    assert!(ctx.verify_intent_safety(&term, 0.99).is_ok());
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
            circuit_identifier: "human_presence_telemetry_v2".to_string(),
            public_inputs: vec![],
            proof_coefficients: vec![0x01, 0x02, 0x03, 0x04],
        }
    }
}

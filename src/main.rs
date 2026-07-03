// UPL end-to-end demo: parse -> intent-calculus gate -> telemetry auth ->
// capability check -> codegen. Fixed to link against the `upl_core` library
// crate instead of redeclaring its own copy of every module, and to fail
// closed (no panics, no output on unverified paths).

use upl_core::backend::llvm_emitter::LlvmEmitter;
use upl_core::core::universal_semantics::{IntentCalculusContext, IntentTerm, IntentVerb};
use upl_core::frontend::LinguisticDisambiguator;
use upl_core::runtime::aetheris_auth::{
    capability_authorized, AetherisToken, AetherisZkProof, GeolocationData, HardwareFingerprint,
    SecurityExecutionEnvironment, TelemetryAnchor,
};

fn main() {
    println!("=======================================================");
    println!("   UPL END-TO-END COMPILER & TELEMETRY TRUST PIPELINE  ");
    println!("=======================================================");

    let parser = LinguisticDisambiguator::new();
    let emitter = LlvmEmitter::new();
    let auth_runtime = SecurityExecutionEnvironment::new(true);
    let intent_ctx = IntentCalculusContext {
        minimum_confidence: 0.98,
    };

    let input = "Please monitor network health if packet loss > 2.5%";

    // 1. Parse. No unwrap: an ambiguous/unsupported input must not panic the pipeline.
    let verified_cig = match parser.parse_intent(input) {
        Ok(cig) => cig,
        Err(violation) => {
            println!("❌ ALERT: {}", violation);
            return;
        }
    };

    // 2. Independent Intent Calculus safety re-check (defense in depth, separate
    //    from the parser's own confidence gate). NOTE: the action -> verb mapping
    //    below is a placeholder pending a full CIG-action-to-IntentVerb table.
    let term = IntentTerm {
        verb: IntentVerb::VerifyPresence,
        target: verified_cig.target.clone(),
        parameter_bounds: verified_cig.parameters.clone(),
        required_capability: verified_cig.required_capability,
    };
    if let Err(violation) = intent_ctx.verify_intent_safety(&term, verified_cig.confidence_score) {
        println!("❌ ALERT: {}", violation);
        return;
    }

    // Mapped via ipify channel lookup schema from the browser app
    let browser_token = AetherisToken {
        did_id: "did:aetheris:z6MkpTHR8V5X9v...".to_string(),
        token_nonce: 101,
        telemetry_anchor: TelemetryAnchor {
            timestamp: "2026-07-03T21:14:14Z".to_string(),
            network_public_ip: "192.168.1.45".to_string(),
            geolocation: GeolocationData {
                latitude: Some(30.5050),
                longitude: Some(-97.8200),
                accuracy_meters: Some(15.0),
            },
            hardware_fingerprint: HardwareFingerprint {
                operating_system: "Linux x86_64".to_string(),
                browser_engine: "Mozilla/5.0...".to_string(),
                cpu_cores: serde_json::json!(8),
                screen_resolution: "1920x1080".to_string(),
            },
        },
        zk_proof: AetherisZkProof {
            circuit_identifier: "human_presence_telemetry_v2".to_string(),
            public_inputs: vec!["anchor_hash_0x8f3c".to_string()],
            proof_coefficients: vec![0x1d, 0x4f, 0xff, 0x2a],
        },
        // In a real flow this comes from the browser's own grant, not from the
        // intent we just compiled. Left independent on purpose so the
        // capability cross-check below is actually meaningful.
        target_capability_mask: 1002,
    };

    println!("[Stage 4: Evaluating Incoming Client Browser Telemetry Anchor]");
    let current_system_nonce = 100;

    // 3. Telemetry/auth verification.
    if let Err(violation) = auth_runtime.verify_token_authenticity(&browser_token, current_system_nonce) {
        println!("❌ ALERT: {}", violation);
        return;
    }

    // 4. Capability cross-check: telemetry being valid does not imply the
    //    token actually authorizes the capability the compiled intent needs.
    //    These are two separate questions and must both be checked.
    if !capability_authorized(browser_token.target_capability_mask, verified_cig.required_capability) {
        println!(
            "❌ ALERT: Capability mismatch — token authorizes {} but intent requires {}.",
            browser_token.target_capability_mask, verified_cig.required_capability
        );
        return;
    }

    println!("✔ SUCCESS: Telemetry verified and capability authorized. Emitting IR.");

    // 5. Only now do we generate code — previously this ran unconditionally
    //    before any of the checks above, so a rejected/unauthorized intent
    //    would still print a full IR listing.
    let generated_ir = emitter.emit_verified_ir(&verified_cig);
    println!("\n[System Code Gen Output Preview]:\n{}", generated_ir);
}

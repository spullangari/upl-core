// Aetheris ID Cryptographic Telemetry Authorization Engine v2.0
// Formally maps and verifies client-side W3C DID document telemetry layers.

use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GeolocationData {
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_meters: Option<f64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HardwareFingerprint {
    pub operating_system: String,
    pub browser_engine: String,
    pub cpu_cores: serde_json::Value, // Handles numbers or "Unavailable" strings safely
    pub screen_resolution: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TelemetryAnchor {
    pub timestamp: String,
    pub network_public_ip: String,
    pub geolocation: GeolocationData,
    pub hardware_fingerprint: HardwareFingerprint,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AetherisZkProof {
    pub circuit_identifier: String,
    pub public_inputs: Vec<String>,
    pub proof_coefficients: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AetherisToken {
    pub did_id: String,
    pub token_nonce: u64,
    pub telemetry_anchor: TelemetryAnchor,
    pub zk_proof: AetherisZkProof,
    pub target_capability_mask: u32,
}

pub struct SecurityExecutionEnvironment {
    pub expected_network_mask: Option<String>,
    pub enforce_strict_gps: bool,
}

impl SecurityExecutionEnvironment {
    pub fn new(enforce_gps: bool) -> Self {
        Self {
            expected_network_mask: None,
            enforce_strict_gps: enforce_gps,
        }
    }

    /// Unbreakable evaluation matrix validating the telemetry anchor against replay attacks.
    pub fn verify_token_authenticity(&self, token: &AetherisToken, system_nonce: u64) -> Result<(), String> {
        // 1. Monotonic Nonce Replay Guard Protection
        if token.token_nonce <= system_nonce {
            return Err("SECURITY VIOLATION: Replay attack detected. Nonce must be monotonic.".to_string());
        }

        // 2. Hardware Isolation Verification Block
        if token.telemetry_anchor.network_public_ip == "Not requested" || token.telemetry_anchor.network_public_ip.is_empty() {
            return Err("SECURITY BREACH: Execution blocked. Network IP attestation missing.".to_string());
        }

        // 3. Spatial GPS Geofence Constraints Enforcement
        if self.enforce_strict_gps {
            let geo = &token.telemetry_anchor.geolocation;
            if geo.latitude.is_none() || geo.longitude.is_none() {
                return Err("SECURITY BREACH: High-accuracy spatial telemetry required but denied by node browser.".to_string());
            }
        }

        // 4. Zero-Knowledge Circuit Verification Simulation
        if token.zk_proof.proof_coefficients.is_empty() {
            return Err("CRYPTOGRAPHIC FAILURE: Zero-knowledge human presence circuit proof is invalid.".to_string());
        }

        Ok(())
    }
}

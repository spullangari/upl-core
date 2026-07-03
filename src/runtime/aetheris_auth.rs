// Aetheris ID Cryptographic Telemetry Authorization Engine v2.1
// Formally maps and verifies client-side W3C DID document telemetry layers.
//
// IMPORTANT: The zero-knowledge proof check below is a STRUCTURAL placeholder
// (length + known-circuit-id checks) only. It does NOT perform real
// zk-SNARK/zk-STARK verification. Before this gates any real execution path,
// `proof_coefficients` must be verified against `circuit_identifier`'s actual
// verifying key using a real proving system (e.g. arkworks, bellman, halo2).
// Treat every "CRYPTOGRAPHIC FAILURE" message here as "failed a structural
// sanity check", not "failed cryptographic verification".

use serde::{Deserialize, Serialize};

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

/// Circuits this build is willing to accept. In a real implementation this
/// would map to actual verifying keys, not bare identifier strings.
const ALLOWED_ZK_CIRCUITS: &[&str] = &["human_presence_telemetry_v2"];

/// Minimum byte length for a proof to be structurally plausible.
/// NOT a substitute for real proof verification — see module docs.
const MIN_PROOF_BYTES: usize = 4;

pub struct SecurityExecutionEnvironment {
    /// If set, `network_public_ip` must start with this prefix.
    /// Previously declared but never read — now enforced in
    /// `verify_token_authenticity`.
    pub expected_network_mask: Option<String>,
    pub enforce_strict_gps: bool,
    /// Optional geofence center (latitude, longitude) in degrees.
    pub geofence_center: Option<(f64, f64)>,
    /// Optional geofence radius in meters. Only enforced if `geofence_center` is set.
    pub geofence_radius_meters: Option<f64>,
}

impl SecurityExecutionEnvironment {
    pub fn new(enforce_gps: bool) -> Self {
        Self {
            expected_network_mask: None,
            enforce_strict_gps: enforce_gps,
            geofence_center: None,
            geofence_radius_meters: None,
        }
    }

    /// Convenience constructor for configuring the IP allowlist prefix and
    /// geofence at construction time instead of mutating fields afterward.
    pub fn with_constraints(
        enforce_gps: bool,
        expected_network_mask: Option<String>,
        geofence_center: Option<(f64, f64)>,
        geofence_radius_meters: Option<f64>,
    ) -> Self {
        Self {
            expected_network_mask,
            enforce_strict_gps: enforce_gps,
            geofence_center,
            geofence_radius_meters,
        }
    }

    /// Validates the telemetry anchor and proof structure attached to a token.
    /// Returns on the first failing check. See module-level note: the ZK
    /// check here is structural only, not cryptographic.
    pub fn verify_token_authenticity(&self, token: &AetherisToken, system_nonce: u64) -> Result<(), String> {
        // 0. DID format sanity check (previously `did_id` was stored but never validated).
        if !token.did_id.starts_with("did:") || token.did_id.len() < 8 {
            return Err("SECURITY VIOLATION: Malformed or missing DID identifier.".to_string());
        }

        // 1. Monotonic Nonce Replay Guard Protection
        if token.token_nonce <= system_nonce {
            return Err("SECURITY VIOLATION: Replay attack detected. Nonce must be monotonic.".to_string());
        }

        // 2. Hardware Isolation Verification Block
        if token.telemetry_anchor.network_public_ip == "Not requested" || token.telemetry_anchor.network_public_ip.is_empty() {
            return Err("SECURITY BREACH: Execution blocked. Network IP attestation missing.".to_string());
        }

        // 2b. IP allowlist enforcement (only if configured). Prefix match only —
        // not real CIDR parsing.
        if let Some(mask) = &self.expected_network_mask {
            if !token.telemetry_anchor.network_public_ip.starts_with(mask.as_str()) {
                return Err(format!(
                    "SECURITY BREACH: Network IP '{}' does not match required prefix '{}'.",
                    token.telemetry_anchor.network_public_ip, mask
                ));
            }
        }

        // 3. Spatial GPS Geofence Constraints Enforcement.
        // Previously this only checked that lat/long were present, not that
        // they fell within any actual boundary.
        if self.enforce_strict_gps {
            let geo = &token.telemetry_anchor.geolocation;
            match (geo.latitude, geo.longitude) {
                (Some(lat), Some(lon)) => {
                    if let (Some((center_lat, center_lon)), Some(radius)) =
                        (self.geofence_center, self.geofence_radius_meters)
                    {
                        let distance = haversine_meters(lat, lon, center_lat, center_lon);
                        if distance > radius {
                            return Err(format!(
                                "SECURITY BREACH: Location is {:.1}m outside the {:.1}m geofence.",
                                distance, radius
                            ));
                        }
                    }
                }
                _ => {
                    return Err(
                        "SECURITY BREACH: High-accuracy spatial telemetry required but denied by node browser."
                            .to_string(),
                    )
                }
            }
        }

        // 4. Zero-Knowledge Circuit Verification (structural placeholder — see module docs).
        // Previously this only checked non-empty, so a single-byte vector passed.
        if token.zk_proof.proof_coefficients.len() < MIN_PROOF_BYTES {
            return Err("CRYPTOGRAPHIC FAILURE: Zero-knowledge human presence circuit proof is invalid.".to_string());
        }
        if !ALLOWED_ZK_CIRCUITS.contains(&token.zk_proof.circuit_identifier.as_str()) {
            return Err(format!(
                "CRYPTOGRAPHIC FAILURE: Unrecognized ZK circuit '{}'.",
                token.zk_proof.circuit_identifier
            ));
        }

        Ok(())
    }
}

/// Returns true if a token's granted capability mask matches what the
/// compiled intent actually requires. Call this alongside
/// `verify_token_authenticity` — telemetry validity and capability
/// authorization are separate questions; the old `main.rs` never checked
/// the second one.
pub fn capability_authorized(token_capability_mask: u32, required_capability: u32) -> bool {
    token_capability_mask == required_capability
}

/// Great-circle distance between two lat/lon points, in meters.
fn haversine_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_M: f64 = 6_371_000.0;
    let (lat1_r, lat2_r) = (lat1.to_radians(), lat2.to_radians());
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2) + lat1_r.cos() * lat2_r.cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().asin();
    EARTH_RADIUS_M * c
}

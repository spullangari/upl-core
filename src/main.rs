// UPL end-to-end CLI: parse -> intent-calculus gate -> telemetry auth ->
// capability check -> codegen. Every field of the demo telemetry token and
// the auth policy (SecurityExecutionEnvironment) is now overridable from the
// terminal, so every rejection branch in `verify_token_authenticity` (and
// the capability cross-check) can be exercised without editing source.
//
// Still no new Cargo dependency: parsing uses only `std::env::args`.

use upl_core::backend::llvm_emitter::LlvmEmitter;
use upl_core::core::universal_semantics::{IntentCalculusContext, IntentTerm, IntentVerb};
use upl_core::frontend::LinguisticDisambiguator;
use upl_core::runtime::aetheris_auth::{
    capability_authorized, AetherisToken, AetherisZkProof, GeolocationData, HardwareFingerprint,
    SecurityExecutionEnvironment, TelemetryAnchor,
};

const DEFAULT_INTENT: &str = "Please monitor network health if packet loss > 2.5%";
const DEFAULT_DID: &str = "did:aetheris:z6MkpTHR8V5X9v...";
const DEFAULT_IP: &str = "192.168.1.45";
const DEFAULT_LAT: f64 = 30.5050;
const DEFAULT_LON: f64 = -97.8200;
const DEFAULT_NONCE: u64 = 101;
const DEFAULT_SYSTEM_NONCE: u64 = 100;
const DEFAULT_CAPABILITY: u32 = 1002;
const DEFAULT_PROOF_BYTES: usize = 4;
const MAX_PROOF_BYTES: usize = 1024;
const DEFAULT_CIRCUIT: &str = "human_presence_telemetry_v2";

struct CliOptions {
    intent: String,
    strict_gps: bool,
    did: String,
    nonce: u64,
    system_nonce: u64,
    ip: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
    capability: u32,
    proof_bytes: usize,
    circuit: String,
    network_mask: Option<String>,
    geofence_center: Option<(f64, f64)>,
    geofence_radius: Option<f64>,
}

enum ParseOutcome {
    Help,
    Run(CliOptions),
    Error(String),
}

fn print_help() {
    println!(
        r#"UPL Core -- Compiler & Telemetry Trust Pipeline

USAGE:
    upl-core [OPTIONS]

INTENT:
    -i, --intent <TEXT>       Natural language intent to compile.
                              (default: "{default_intent}")

AUTH POLICY (SecurityExecutionEnvironment):
    -g, --strict-gps          Require GPS geolocation telemetry before
                              authorizing execution. Off by default.
        --network-mask <PFX>  Require the token's IP to start with this
                              prefix (e.g. "10.0.0."). Unset = no IP check.
        --geofence-lat <F>    Geofence center latitude. Must be given together
        --geofence-lon <F>    with --geofence-lon and --geofence-radius.
        --geofence-radius <M> Geofence radius, in meters.

DEMO TELEMETRY TOKEN (overrides the simulated browser token):
        --did <TEXT>          Token DID. (default: "{default_did}")
        --nonce <N>           Token's own nonce. (default: {default_nonce})
        --system-nonce <N>    Server-side nonce to check against.
                              (default: {default_system_nonce})
        --ip <ADDR>           Token's network_public_ip. Pass "none" to
                              simulate a missing IP attestation.
                              (default: "{default_ip}")
        --lat <F>             Token geolocation latitude.
        --lon <F>             Token geolocation longitude.
                              (defaults: {default_lat}, {default_lon})
        --no-location         Force the token's lat/lon to be absent
                              (simulates the browser denying location).
        --capability <N>      Token's granted capability mask.
                              (default: {default_capability})
        --proof-bytes <N>     Length of the (simulated) ZK proof, in bytes.
                              Below 4 fails the structural check.
                              (default: {default_proof_bytes}, max {max_proof_bytes})
        --circuit <NAME>      ZK circuit identifier on the proof.
                              (default: "{default_circuit}")

    -h, --help                Print this help message and exit.

EXAMPLES:
    # Happy path
    cargo run -- --intent "Monitor network health if packet loss > 2.5%"

    # Replay attack: token nonce not ahead of the system nonce
    cargo run -- --nonce 50 --system-nonce 100

    # Weak/forged ZK proof (below the 4-byte structural minimum)
    cargo run -- --proof-bytes 1

    # Unrecognized ZK circuit
    cargo run -- --circuit "not_a_real_circuit"

    # IP allowlist mismatch
    cargo run -- --network-mask "10.0.0." --ip "192.168.1.45"

    # Geofence violation (token far outside the configured radius)
    cargo run -- --strict-gps --geofence-lat 0.0 --geofence-lon 0.0 --geofence-radius 1000 --lat 30.0 --lon -97.0

    # Missing GPS while strict mode is on
    cargo run -- --strict-gps --no-location

    # Malformed DID
    cargo run -- --did "not-a-did"

    # Capability mismatch (token authorizes a different capability than the intent needs)
    cargo run -- --capability 2001
"#,
        default_intent = DEFAULT_INTENT,
        default_did = DEFAULT_DID,
        default_ip = DEFAULT_IP,
        default_lat = DEFAULT_LAT,
        default_lon = DEFAULT_LON,
        default_nonce = DEFAULT_NONCE,
        default_system_nonce = DEFAULT_SYSTEM_NONCE,
        default_capability = DEFAULT_CAPABILITY,
        default_proof_bytes = DEFAULT_PROOF_BYTES,
        max_proof_bytes = MAX_PROOF_BYTES,
        default_circuit = DEFAULT_CIRCUIT,
    );
}

fn parse_u64(flag: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("'{}' expects a non-negative integer, got '{}'.", flag, value))
}

fn parse_u32(flag: &str, value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .map_err(|_| format!("'{}' expects a non-negative integer, got '{}'.", flag, value))
}

fn parse_usize(flag: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("'{}' expects a non-negative integer, got '{}'.", flag, value))
}

fn parse_f64(flag: &str, value: &str) -> Result<f64, String> {
    value
        .parse::<f64>()
        .map_err(|_| format!("'{}' expects a decimal number, got '{}'.", flag, value))
}

/// Consumes the value for a flag, whether given as `--flag=value` (inline_value
/// already extracted by the caller) or as the next separate token `--flag value`.
fn take_value(
    raw_args: &[String],
    i: &mut usize,
    flag: &str,
    inline_value: Option<String>,
) -> Result<String, String> {
    if let Some(v) = inline_value {
        return Ok(v);
    }
    *i += 1;
    match raw_args.get(*i) {
        Some(v) => Ok(v.clone()),
        None => Err(format!("'{}' requires a value.", flag)),
    }
}

fn parse_args(raw_args: &[String]) -> ParseOutcome {
    match parse_args_inner(raw_args) {
        Ok(Some(opts)) => ParseOutcome::Run(opts),
        Ok(None) => ParseOutcome::Help,
        Err(message) => ParseOutcome::Error(message),
    }
}

/// Returns `Ok(None)` to signal "print help and stop", `Ok(Some(_))` with
/// fully-resolved options on success, or `Err(_)` with a human-readable
/// message on any malformed input. No panics on missing/invalid values.
fn parse_args_inner(raw_args: &[String]) -> Result<Option<CliOptions>, String> {
    let mut intent: Option<String> = None;
    let mut strict_gps = false;
    let mut did: Option<String> = None;
    let mut nonce: Option<u64> = None;
    let mut system_nonce: Option<u64> = None;
    let mut ip: Option<String> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut no_location = false;
    let mut capability: Option<u32> = None;
    let mut proof_bytes: Option<usize> = None;
    let mut circuit: Option<String> = None;
    let mut network_mask: Option<String> = None;
    let mut geofence_lat: Option<f64> = None;
    let mut geofence_lon: Option<f64> = None;
    let mut geofence_radius: Option<f64> = None;

    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };

        match flag.as_str() {
            "--help" | "-h" => return Ok(None),

            "--strict-gps" | "-g" => {
                if inline_value.is_some() {
                    return Err(format!("'{}' is a switch and does not take a value.", flag));
                }
                strict_gps = true;
            }
            "--no-location" => {
                if inline_value.is_some() {
                    return Err(format!("'{}' is a switch and does not take a value.", flag));
                }
                no_location = true;
            }

            "--intent" | "-i" => {
                intent = Some(take_value(raw_args, &mut i, &flag, inline_value)?);
            }
            "--did" => {
                did = Some(take_value(raw_args, &mut i, &flag, inline_value)?);
            }
            "--ip" => {
                ip = Some(take_value(raw_args, &mut i, &flag, inline_value)?);
            }
            "--circuit" => {
                circuit = Some(take_value(raw_args, &mut i, &flag, inline_value)?);
            }
            "--network-mask" => {
                network_mask = Some(take_value(raw_args, &mut i, &flag, inline_value)?);
            }

            "--nonce" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                nonce = Some(parse_u64(&flag, &v)?);
            }
            "--system-nonce" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                system_nonce = Some(parse_u64(&flag, &v)?);
            }
            "--capability" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                capability = Some(parse_u32(&flag, &v)?);
            }
            "--proof-bytes" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                let parsed = parse_usize(&flag, &v)?;
                if parsed > MAX_PROOF_BYTES {
                    return Err(format!(
                        "'--proof-bytes' is capped at {} (got {}).",
                        MAX_PROOF_BYTES, parsed
                    ));
                }
                proof_bytes = Some(parsed);
            }
            "--lat" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                lat = Some(parse_f64(&flag, &v)?);
            }
            "--lon" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                lon = Some(parse_f64(&flag, &v)?);
            }
            "--geofence-lat" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                geofence_lat = Some(parse_f64(&flag, &v)?);
            }
            "--geofence-lon" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                geofence_lon = Some(parse_f64(&flag, &v)?);
            }
            "--geofence-radius" => {
                let v = take_value(raw_args, &mut i, &flag, inline_value)?;
                geofence_radius = Some(parse_f64(&flag, &v)?);
            }

            other => {
                return Err(format!("Unrecognized argument: '{}'", other));
            }
        }

        i += 1;
    }

    // Geofence center + radius must be configured together, or not at all.
    let geofence_center = match (geofence_lat, geofence_lon) {
        (Some(a), Some(b)) => Some((a, b)),
        (None, None) => None,
        _ => {
            return Err(
                "Geofence requires both --geofence-lat and --geofence-lon together.".to_string(),
            )
        }
    };
    if geofence_center.is_some() && geofence_radius.is_none() {
        return Err("Geofence center was given but --geofence-radius is missing.".to_string());
    }
    if geofence_center.is_none() && geofence_radius.is_some() {
        return Err(
            "--geofence-radius was given but --geofence-lat/--geofence-lon are missing."
                .to_string(),
        );
    }

    let resolved_ip = match ip {
        Some(v) if v.eq_ignore_ascii_case("none") => "Not requested".to_string(),
        Some(v) => v,
        None => DEFAULT_IP.to_string(),
    };

    let (latitude, longitude) = if no_location {
        (None, None)
    } else {
        (Some(lat.unwrap_or(DEFAULT_LAT)), Some(lon.unwrap_or(DEFAULT_LON)))
    };

    Ok(Some(CliOptions {
        intent: intent.unwrap_or_else(|| DEFAULT_INTENT.to_string()),
        strict_gps,
        did: did.unwrap_or_else(|| DEFAULT_DID.to_string()),
        nonce: nonce.unwrap_or(DEFAULT_NONCE),
        system_nonce: system_nonce.unwrap_or(DEFAULT_SYSTEM_NONCE),
        ip: resolved_ip,
        latitude,
        longitude,
        capability: capability.unwrap_or(DEFAULT_CAPABILITY),
        proof_bytes: proof_bytes.unwrap_or(DEFAULT_PROOF_BYTES),
        circuit: circuit.unwrap_or_else(|| DEFAULT_CIRCUIT.to_string()),
        network_mask,
        geofence_center,
        geofence_radius,
    }))
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    let opts = match parse_args(&raw_args) {
        ParseOutcome::Help => {
            print_help();
            return;
        }
        ParseOutcome::Run(opts) => opts,
        ParseOutcome::Error(message) => {
            eprintln!("Error: {}\n", message);
            print_help();
            std::process::exit(1);
        }
    };

    println!("=======================================================");
    println!("   UPL END-TO-END COMPILER & TELEMETRY TRUST PIPELINE  ");
    println!("=======================================================");
    println!("[Stage 0: CLI Input]");
    println!("  intent           = \"{}\"", opts.intent);
    println!("  strict_gps       = {}", opts.strict_gps);
    println!("  network_mask     = {:?}", opts.network_mask);
    println!("  geofence         = center {:?}, radius {:?}", opts.geofence_center, opts.geofence_radius);
    println!("  token.did        = \"{}\"", opts.did);
    println!("  token.nonce      = {} (system_nonce = {})", opts.nonce, opts.system_nonce);
    println!("  token.ip         = \"{}\"", opts.ip);
    println!("  token.lat/lon    = {:?} / {:?}", opts.latitude, opts.longitude);
    println!("  token.capability = {}", opts.capability);
    println!("  token.proof      = {} bytes, circuit \"{}\"", opts.proof_bytes, opts.circuit);

    let parser = LinguisticDisambiguator::new();
    let emitter = LlvmEmitter::new();
    let auth_runtime = SecurityExecutionEnvironment::with_constraints(
        opts.strict_gps,
        opts.network_mask.clone(),
        opts.geofence_center,
        opts.geofence_radius,
    );
    let intent_ctx = IntentCalculusContext {
        minimum_confidence: 0.98,
    };

    // 1. Frontend Parser: evaluate the CLI text against the 98% confidence gate.
    let verified_cig = match parser.parse_intent(&opts.intent) {
        Ok(cig) => cig,
        Err(violation) => {
            println!("❌ ALERT: {}", violation);
            std::process::exit(1);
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
        std::process::exit(1);
    }

    // 3. Runtime Anchor Module: build the demo telemetry token entirely from
    //    CLI-resolved values (defaults match the original hardcoded demo).
    let proof_coefficients: Vec<u8> = (0..opts.proof_bytes).map(|n| (n % 256) as u8).collect();

    let browser_token = AetherisToken {
        did_id: opts.did.clone(),
        token_nonce: opts.nonce,
        telemetry_anchor: TelemetryAnchor {
            timestamp: "2026-07-03T21:14:14Z".to_string(),
            network_public_ip: opts.ip.clone(),
            geolocation: GeolocationData {
                latitude: opts.latitude,
                longitude: opts.longitude,
                accuracy_meters: opts.latitude.map(|_| 15.0),
            },
            hardware_fingerprint: HardwareFingerprint {
                operating_system: "Linux x86_64".to_string(),
                browser_engine: "Mozilla/5.0...".to_string(),
                cpu_cores: serde_json::json!(8),
                screen_resolution: "1920x1080".to_string(),
            },
        },
        zk_proof: AetherisZkProof {
            circuit_identifier: opts.circuit.clone(),
            public_inputs: vec!["anchor_hash_0x8f3c".to_string()],
            proof_coefficients,
        },
        target_capability_mask: opts.capability,
    };

    println!("[Stage 4: Evaluating Incoming Client Browser Telemetry Anchor]");

    if let Err(violation) = auth_runtime.verify_token_authenticity(&browser_token, opts.system_nonce) {
        println!("❌ ALERT: {}", violation);
        std::process::exit(1);
    }

    // 4. Capability cross-check: telemetry being valid does not imply the
    //    token actually authorizes the capability the compiled intent needs.
    if !capability_authorized(browser_token.target_capability_mask, verified_cig.required_capability) {
        println!(
            "❌ ALERT: Capability mismatch -- token authorizes {} but intent requires {}.",
            browser_token.target_capability_mask, verified_cig.required_capability
        );
        std::process::exit(1);
    }

    println!("✔ SUCCESS: Telemetry verified and capability authorized. Emitting IR.");

    // 5. Backend Emitter: only now do we generate code, after every gate above
    //    has passed for this run's CLI-supplied intent and telemetry.
    let generated_ir = emitter.emit_verified_ir(&verified_cig);
    println!("\n[System Code Gen Output Preview]:\n{}", generated_ir);
}

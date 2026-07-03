use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct AetherisToken {
    pub zk_proof: Vec<u8>,
    pub intent_hash: u64,
    pub capabilities_mask: u32,
    pub nonce: u64,
}

pub fn verify_aetheris_token(token: &AetherisToken, current_nonce: u64) -> bool {
    if token.nonce <= current_nonce {
        return false;
    }
    if token.zk_proof.is_empty() {
        return false;
    }
    true
}

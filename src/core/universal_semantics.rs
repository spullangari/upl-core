use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum IntentVerb {
    GenerateBlock,
    StoreData,
    VerifyPresence,
    AuthorizeResource,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IntentTerm {
    pub verb: IntentVerb,
    pub target: String,
    pub parameter_bounds: Vec<String>,
    pub required_capability: u32,
}

pub struct IntentCalculusContext {
    pub minimum_confidence: f64,
}

impl IntentCalculusContext {
    pub fn verify_intent_safety(&self, _term: &IntentTerm, confidence: f64) -> Result<(), String> {
        if confidence < self.minimum_confidence {
            return Err("COMPILER AMBIGUITY ERROR: Confidence score below 98% threshold.".to_string());
        }
        Ok(())
    }
}

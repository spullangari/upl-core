// UPL Main Compiler Orchestrator Blueprint
pub mod core;
pub mod frontend;

use frontend::LinguisticDisambiguator;

fn main() {
    println!("--- UPL Compiler Pipeline: Active ---");
    let parser = LinguisticDisambiguator::new();

    // Test Case A: Valid Intent Passing the 98% Gate
    let valid_intent = "Please uh monitor network health if packet loss > 2.5%";
    println!("\nIngesting Intent: \"{}\"", valid_intent);
    match parser.parse_intent(valid_intent) {
        Ok(cig) => println!("CIG Generation Success! Action Mapped: {}", cig.action),
        Err(e) => println!("{}", e),
    }

    // Test Case B: Ambiguous Intent Blocked by Security Gate
    let risky_intent = "switch to satellite when the network gets bad";
    println!("\nIngesting Intent: \"{}\"", risky_intent);
    match parser.parse_intent(risky_intent) {
        Ok(cig) => println!("CIG Generation Success! Action Mapped: {}", cig.action),
        Err(e) => println!("{}", e),
    }
}

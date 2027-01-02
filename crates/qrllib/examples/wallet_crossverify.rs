//! Wallet-level ML-DSA-87 cross-check against go-qrllib.
//!
//! Usage: `wallet_crossverify sign <out.json>` or
//! `wallet_crossverify check <in.json>`
//!
//! The primitive cross-checks feed a 32-byte seed straight to ML-DSA-87, so
//! they say nothing about how a 48-byte wallet seed becomes that seed. This
//! one covers the wallet profile: both implementations derive a wallet from
//! the same fixed seed, and each side
//!
//! - re-derives the wallet from the seed in the other side's file and
//!   requires the same descriptor, signing context, public key and address;
//! - verifies the other side's hedged signature at the wallet level.
//!
//! `.github/cross-verify/wallet_crossverify.go` is the go-qrllib half and
//! uses the same file format.

use std::{env, fs, process::ExitCode};

use qrllib::{
    Descriptor, MlDsa87Wallet, Seed, mldsa::PublicKey, signing_context::signing_context,
    verify_mldsa87_wallet_signature,
};
use serde::{Deserialize, Serialize};

// Public test data (the specification's conformance seed). Never fund it.
const TEST_SEED_HEX: &str = "f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28";
const TEST_MESSAGE: &str = "Wallet cross-implementation verification test message";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WalletOutput {
    implementation: String,
    seed: String,
    public_key: String,
    descriptor: String,
    signing_context: String,
    address: String,
    message_hex: String,
    signature: String,
}

fn descriptor_bytes(descriptor: Descriptor) -> [u8; 3] {
    let metadata = descriptor.metadata();
    [descriptor.type_code(), metadata[0], metadata[1]]
}

fn describe(wallet: &MlDsa87Wallet) -> (String, String, String, String) {
    let descriptor = wallet.descriptor();
    (
        hex::encode(descriptor_bytes(descriptor)),
        hex::encode(signing_context(descriptor)),
        hex::encode(wallet.public_key_bytes()),
        wallet.address_string(),
    )
}

fn sign(path: &str) -> Result<(), String> {
    let seed = Seed::from_hex(TEST_SEED_HEX).map_err(|error| format!("seed: {error}"))?;
    let wallet = MlDsa87Wallet::from_seed(seed).map_err(|error| format!("wallet: {error}"))?;
    let message = TEST_MESSAGE.as_bytes();
    let signature = wallet.sign(message).map_err(|error| format!("sign: {error}"))?;
    if !verify_mldsa87_wallet_signature(
        message,
        &signature,
        &wallet.public_key(),
        wallet.descriptor(),
    ) {
        return Err("self-verification failed".into());
    }

    let (descriptor, context, public_key, address) = describe(&wallet);
    let output = WalletOutput {
        implementation: "rust-qrllib".into(),
        seed: TEST_SEED_HEX.into(),
        public_key,
        descriptor,
        signing_context: context,
        address,
        message_hex: hex::encode(message),
        signature: hex::encode(signature),
    };
    let json = serde_json::to_string_pretty(&output).map_err(|error| format!("json: {error}"))?;
    fs::write(path, json).map_err(|error| format!("write {path}: {error}"))?;

    println!("rust-qrllib wallet output written to {path}");
    println!("  Address: {}", output.address);
    println!("  PK (first 64 chars): {}...", &output.public_key[..64]);
    Ok(())
}

fn check(path: &str) -> Result<(), String> {
    let data = fs::read_to_string(path).map_err(|error| format!("read {path}: {error}"))?;
    let other: WalletOutput =
        serde_json::from_str(&data).map_err(|error| format!("parse {path}: {error}"))?;

    // Derivation: the same seed must give the same wallet here.
    let seed = Seed::from_hex(&other.seed).map_err(|error| format!("seed: {error}"))?;
    let wallet = MlDsa87Wallet::from_seed(seed).map_err(|error| format!("wallet: {error}"))?;
    let (descriptor, context, public_key, address) = describe(&wallet);

    println!("Checking {} wallet output with rust-qrllib...", other.implementation);
    println!("  Seed: {}", other.seed);
    println!("  {} address: {}", other.implementation, other.address);
    println!("  rust-qrllib address: {address}");

    let mut mismatches = Vec::new();
    for (field, theirs, ours) in [
        ("descriptor", &other.descriptor, &descriptor),
        ("signingContext", &other.signing_context, &context),
        ("publicKey", &other.public_key, &public_key),
        ("address", &other.address, &address),
    ] {
        // Hex and the address body are compared case-insensitively: the
        // address string form is not what is under test here.
        if !theirs.eq_ignore_ascii_case(ours) {
            mismatches.push(field);
        }
    }
    if !mismatches.is_empty() {
        return Err(format!(
            "the same wallet seed derived different values for: {}",
            mismatches.join(", ")
        ));
    }
    println!("  Derivation: same descriptor, signing context, public key and address");

    // Signature: the other side's signature must verify at the wallet level.
    let message = hex::decode(&other.message_hex).map_err(|error| format!("message: {error}"))?;
    let signature = hex::decode(&other.signature).map_err(|error| format!("signature: {error}"))?;
    let public_key_bytes =
        hex::decode(&other.public_key).map_err(|error| format!("public key: {error}"))?;
    let public_key =
        PublicKey::from_bytes(&public_key_bytes).map_err(|error| format!("public key: {error}"))?;
    let descriptor_bytes =
        hex::decode(&other.descriptor).map_err(|error| format!("descriptor: {error}"))?;
    let descriptor = Descriptor::from_bytes(&descriptor_bytes)
        .map_err(|error| format!("descriptor: {error}"))?;
    if !verify_mldsa87_wallet_signature(&message, &signature, &public_key, descriptor) {
        return Err("signature verification failed".into());
    }
    println!("  Signature: verified");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let result = match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("sign"), Some(path)) => sign(path),
        (Some("check"), Some(path)) => check(path),
        _ => Err("usage: wallet_crossverify sign <out.json> | check <in.json>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}

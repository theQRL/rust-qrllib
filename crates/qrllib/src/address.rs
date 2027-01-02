use crate::{
    ADDRESS_SIZE, descriptor::Descriptor, error::Result, mldsa::validate_mldsa_public_key,
};

// Compile-time invariant: a QRL address is the first ADDRESS_SIZE bytes of
// SHAKE256(descriptor || pk), and the checksum / format helpers below assume
// the address fits the project's 64-byte ceiling. Mirrors the runtime
// `AddressSize <= 64` guard in go-qrllib's `UnsafeGetAddress`, enforced here at
// compile time instead.
const _: () = assert!(ADDRESS_SIZE <= 64);

/// Hash a descriptor and public key that the caller has already validated.
///
/// This helper skips descriptor, key length and weak-key checks. Wallets use
/// it for keys they generated. Use [`get_address`] for caller-supplied bytes.
///
/// # Bypasses the wallet issuance gate (CIPH-RUSTQRL-6)
///
/// This function derives an address purely from bytes and does **not** consult
/// [`crate::wallet_type::WalletType::is_issuable`]. Combined with the raw
/// [`crate::sphincsplus::SphincsPlus256s`] primitive it can therefore mint
/// SPHINCS+/SLH-DSA addresses even though the wallet layer treats SPHINCS+ as
/// non-issuable by default. Callers that need the issuance gate enforced must go
/// through the wallet constructors (`SphincsPlus256sWallet::*`), which check the
/// gate before any address is produced.
pub fn unsafe_get_address(public_key: &[u8], descriptor: Descriptor) -> [u8; ADDRESS_SIZE] {
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    let mut hasher = shake::Shake256::default();
    hasher.update(descriptor.as_ref());
    hasher.update(public_key);

    let mut address = [0_u8; ADDRESS_SIZE];
    let mut reader = hasher.finalize_xof();
    reader.read(&mut address);
    address
}

/// Derive a QRL address from `public_key` and `descriptor`, validating both.
///
/// The common wallet profile accepts only [`Descriptor::mldsa87`]. Other
/// descriptors, including the reserved SPHINCS+ type, return
/// [`crate::QrllibError::InvalidDescriptor`] before any key checks. The same
/// [`validate_mldsa_public_key`] check used at key import rejects a wrong
/// length or a weak key before hashing.
pub fn get_address(public_key: &[u8], descriptor: Descriptor) -> Result<[u8; ADDRESS_SIZE]> {
    let descriptor = descriptor.validate()?;
    validate_mldsa_public_key(public_key)?;
    Ok(unsafe_get_address(public_key, descriptor))
}

pub fn format_address(address: &[u8; ADDRESS_SIZE]) -> String {
    format!("Q{}", hex::encode(address))
}

const HEX_LEN: usize = ADDRESS_SIZE * 2;

/// EIP-55-style mixed-case checksum (QRL variant).
///
/// Identical algorithm across `@theqrl/wallet.js`, `go-qrllib`, and
/// `rust-qrllib` so the same address bytes produce the same checksummed
/// string in every implementation:
///
/// - **Hash:** SHAKE-256 of the UTF-8 bytes of the 128-character lowercase
///   hex (no `Q` prefix), with `dkLen = ADDRESS_SIZE`, giving exactly one
///   nibble per hex character.
/// - **Rule:** for each hex character, if it is a letter (`a`-`f`) and the
///   corresponding nibble of the hash is `>= 8`, uppercase it; otherwise
///   leave it lowercase.
/// - **`Q`:** always uppercase on output; not part of the checksum input.
///
/// Internal helper; assumes `lower_hex` is exactly `HEX_LEN` lowercase hex
/// characters.
fn checksummed_hex(lower_hex: &str) -> String {
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    debug_assert_eq!(lower_hex.len(), HEX_LEN);
    debug_assert!(lower_hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

    let mut hasher = shake::Shake256::default();
    hasher.update(lower_hex.as_bytes());
    let mut hash = [0_u8; ADDRESS_SIZE];
    let mut reader = hasher.finalize_xof();
    reader.read(&mut hash);

    let mut out = String::with_capacity(lower_hex.len());
    for (i, ch) in lower_hex.bytes().enumerate() {
        if ch.is_ascii_lowercase() {
            // ch is 'a'..='f' (debug_assert above)
            let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
            if nibble >= 8 {
                out.push((ch - (b'a' - b'A')) as char);
                continue;
            }
        }
        out.push(ch as char);
    }
    out
}

/// Returns the EIP-55-style mixed-case checksummed string form of `address`.
/// The returned string always uses uppercase `Q`. Use this in user-facing
/// displays where transcription-error detection is desirable;
/// [`format_address`] remains the canonical lowercase form for backward
/// compatibility with code that string-compares addresses.
pub fn to_checksum_address(address: &[u8; ADDRESS_SIZE]) -> String {
    let mut s = String::with_capacity(1 + HEX_LEN);
    s.push('Q');
    s.push_str(&checksummed_hex(&hex::encode(address)));
    s
}

/// Permissive address validator.
///
/// Accepts an uppercase `"Q"` followed by 128 hex characters, where the hex
/// body is one of:
///
/// - all lowercase (case-uniform), or
/// - all uppercase (case-uniform), or
/// - mixed-case matching the EIP-55-style checksum generated by
///   [`to_checksum_address`].
///
/// Mixed-case strings that do not match the checksum are rejected, mirroring
/// how Ethereum tooling treats EIP-55 addresses. Use
/// [`is_valid_checksum_address`] for the strict check that requires a
/// properly checksummed string.
pub fn is_valid_address(address: &str) -> bool {
    if address.len() != 1 + HEX_LEN {
        return false;
    }

    let Some((prefix, body)) = address.split_at_checked(1) else {
        //coverage:ignore reason=defensively-unreachable
        return false;
    };
    // The `Q` prefix is uppercase-only, matching go-qrllib's
    // `IsValidAddress`. Only the hex body carries case information, and only
    // there does the EIP-55-style checksum apply.
    if prefix != "Q" {
        return false;
    }
    if !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }

    let lower = body.to_ascii_lowercase();
    if body == lower || body == body.to_ascii_uppercase() {
        return true;
    }
    // Mixed case — must satisfy the EIP-55-style checksum.
    body == checksummed_hex(&lower)
}

/// Strict address validator. Returns `true` only when `address` exactly
/// matches the canonical checksummed form produced by
/// [`to_checksum_address`]. The `Q` prefix must be uppercase and the hex
/// body must match character-for-character.
///
/// All-lowercase and all-uppercase forms that contain letters return
/// `false` even though they are otherwise valid (use [`is_valid_address`]
/// for the permissive check). Digit-only hex bodies have no checksum
/// information and return `true` when the rest of the format is valid.
pub fn is_valid_checksum_address(address: &str) -> bool {
    if address.len() != 1 + HEX_LEN {
        return false;
    }
    // Coverage: `split_at_checked(1)` only returns `None` for an empty string,
    // but the length check above already guarantees `address.len() == 1 + HEX_LEN`,
    // so the `else` arm is dead. Kept so a future length-guard change can't turn
    // the slice into a panic.
    let Some((prefix, body)) = address.split_at_checked(1) else {
        //coverage:ignore reason=defensively-unreachable
        return false;
    };
    if prefix != "Q" {
        return false;
    }
    if !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    body == checksummed_hex(&body.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{format_address, is_valid_address, is_valid_checksum_address, to_checksum_address};
    use crate::ADDRESS_SIZE;

    /// Cross-implementation parity vectors. Identical bytes must produce
    /// identical checksummed strings in `@theqrl/wallet.js`, `go-qrllib`,
    /// and `rust-qrllib`. If any of these strings diverge between the
    /// three implementations the EIP-55-style scheme is broken at the spec
    /// level; do not patch one side to fit the other without coordinating
    /// with the others.
    const PARITY_VECTORS: &[(&str, &str, &str)] = &[
        (
            "ML-DSA-87 wallet 1",
            "Qb08ac5336f828984808066e492749479e6bfe7492c045dc615c753576dc55343f9c07b3f390eb0903d537860a455b9d79f5508ead1d15d1e6d7bff1abe3952cb",
            "Qb08ac5336F828984808066E492749479e6bFe7492C045dC615c753576dC55343f9c07B3F390eB0903d537860a455B9d79f5508EaD1d15d1E6d7bFF1Abe3952cB",
        ),
        (
            "ML-DSA-87 wallet 2",
            "Q11a27e9a80339b5d7030772402edf07b7cccd8e9edde3e4df2bdc5ef6028138e1077e670466d0ed96b7d7a915db6302f944d496d6f0988202ecf69ff03c95fc3",
            "Q11a27E9A80339B5D7030772402Edf07b7cCcd8E9eddE3e4df2bdc5Ef6028138E1077E670466D0Ed96B7d7A915DB6302F944d496D6f0988202Ecf69FF03C95fC3",
        ),
        (
            "ML-DSA-87 wallet 3",
            "Q287ad1fa569170380a436031f47d05bdca10a870a23d69405ae831367df7d2fd6da1868507b74fbac9fc30da7fba17a6fd3c8906fee2122a4dd08aace1497712",
            "Q287ad1fA569170380a436031f47D05BDca10A870a23d69405AE831367Df7D2FD6da1868507b74FBAc9fc30da7FBa17a6fd3c8906fEE2122a4Dd08aAcE1497712",
        ),
        (
            "ML-DSA-87 wallet 4",
            "Q98ef915a137d45e0269e2a95eb68cf62fe467ed8710b4a45667bdebabe9a60770c0a2e1b91031065648cd65d33aaca3465c9e49091d2af5b9de4e01d4e06bd64",
            "Q98eF915A137d45e0269E2A95Eb68cF62fE467eD8710B4A45667Bdebabe9a60770c0A2e1b91031065648cd65d33aAcA3465c9E49091d2af5b9de4e01D4e06bD64",
        ),
        (
            "ML-DSA-87 wallet 5",
            "Q4663df6258c064fc20db7219bc20123f363bd99096f5ed8062e47918a48bd811993bdba47d2f0de8aae9a9a6d68521463de955fe6a320b7c8a148475897e10e2",
            "Q4663DF6258C064Fc20DB7219Bc20123f363bD99096F5eD8062E47918A48bD811993BDBa47D2F0DE8AAe9A9a6D68521463DE955fe6a320b7c8a148475897E10e2",
        ),
        (
            "all-ff",
            "Qffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "QFFFfFFFFffFfffFfffFfFFfFFFFfffFFffFFfFfFFfFfFFfffFfFFFfFfFffFfFffffFfFFffFFFfFFFfFfffffFFFfffFffFfFfFFFFFfFFFFFFfFfFffFFFfffFfFF",
        ),
    ];

    fn decode_addr(lower: &str) -> [u8; ADDRESS_SIZE] {
        let body = hex::decode(&lower[1..]).expect("parity vector must be valid hex");
        let mut addr = [0_u8; ADDRESS_SIZE];
        addr.copy_from_slice(&body);
        addr
    }

    #[test]
    fn is_valid_address_accepts_canonical_uppercase_prefix() {
        let canonical = format_address(&[0x5a; ADDRESS_SIZE]);
        assert!(canonical.starts_with('Q'));
        assert!(is_valid_address(&canonical));
    }

    #[test]
    fn is_valid_address_rejects_lowercase_q_prefix() {
        // Parity with go-qrllib's `IsValidAddress`, which requires an
        // uppercase `Q`. Both libraries must agree on exactly which strings
        // are valid addresses, so the prefix is not case-insensitive here
        // even though the hex body is.
        let canonical = format_address(&[0x5a; ADDRESS_SIZE]);
        let lowercased = format!("q{}", &canonical[1..]);
        assert!(
            !is_valid_address(&lowercased),
            "address with lowercase q prefix must not validate"
        );
    }

    #[test]
    fn is_valid_address_accepts_all_uppercase_hex_body() {
        // 0xab → "ababab...ab" → uppercase → "ABABAB...AB" (case-uniform).
        let canonical = format_address(&[0xab; ADDRESS_SIZE]);
        let upper = format!("Q{}", canonical[1..].to_ascii_uppercase());
        assert!(is_valid_address(&upper), "all-uppercase hex body must validate");
    }

    #[test]
    fn is_valid_address_rejects_mixed_case_without_valid_checksum() {
        // Build a deliberately-broken mixed-case body that will not match
        // the SHAKE-256-derived case nibbles.
        let lower = format_address(&[0xab; ADDRESS_SIZE]);
        let mut chars: Vec<char> = lower[1..].chars().collect();
        for i in (0..chars.len()).step_by(2) {
            chars[i] = chars[i].to_ascii_uppercase();
        }
        let mixed: String = chars.into_iter().collect();
        assert!(
            !is_valid_address(&format!("Q{mixed}")),
            "mixed-case hex body without valid checksum must be rejected",
        );
    }

    #[test]
    fn is_valid_address_rejects_wrong_prefix() {
        let canonical = format_address(&[0xab; ADDRESS_SIZE]);
        let wrong_prefix = format!("X{}", &canonical[1..]);
        assert!(!is_valid_address(&wrong_prefix));
    }

    #[test]
    fn is_valid_address_rejects_wrong_length() {
        let canonical = format_address(&[0xab; ADDRESS_SIZE]);
        assert!(!is_valid_address(&canonical[..canonical.len() - 1]));
        assert!(!is_valid_address(&format!("{canonical}0")));
    }

    #[test]
    fn is_valid_address_rejects_non_hex_body() {
        let body = "z".repeat(ADDRESS_SIZE * 2);
        assert!(!is_valid_address(&format!("Q{body}")));
    }

    #[test]
    fn is_valid_address_rejects_multibyte_leading_char() {
        let mut candidate = String::from("é");
        candidate.push_str(&"0".repeat(1 + ADDRESS_SIZE * 2 - candidate.len()));
        assert_eq!(candidate.len(), 1 + ADDRESS_SIZE * 2);
        assert!(
            !is_valid_address(&candidate),
            "a correctly-sized string whose first char spans multiple bytes must not validate"
        );
    }

    #[test]
    fn to_checksum_address_matches_parity_vectors() {
        for (name, lower, expected) in PARITY_VECTORS {
            let addr = decode_addr(lower);
            let got = to_checksum_address(&addr);
            assert_eq!(&got, expected, "checksum mismatch for {name}");
        }
    }

    #[test]
    fn to_checksum_address_handles_all_zero() {
        let zeros = [0_u8; ADDRESS_SIZE];
        let expected: String = format!("Q{}", "0".repeat(ADDRESS_SIZE * 2));
        assert_eq!(to_checksum_address(&zeros), expected);
    }

    #[test]
    fn is_valid_checksum_address_accepts_canonical_form() {
        for (name, _lower, checksummed) in PARITY_VECTORS {
            assert!(
                is_valid_checksum_address(checksummed),
                "checksummed form should validate strictly: {name}",
            );
        }
    }

    #[test]
    fn is_valid_checksum_address_rejects_uniform_case_with_letters() {
        let v = PARITY_VECTORS[0];
        let upper = format!("Q{}", v.1[1..].to_ascii_uppercase());
        assert!(
            !is_valid_checksum_address(v.1),
            "all-lowercase with letters must fail strict check"
        );
        assert!(
            !is_valid_checksum_address(&upper),
            "all-uppercase with letters must fail strict check"
        );
    }

    #[test]
    fn is_valid_checksum_address_rejects_lowercase_q_prefix() {
        let v = PARITY_VECTORS[0];
        let lowered = format!("q{}", &v.2[1..]);
        assert!(!is_valid_checksum_address(&lowered));
    }

    #[test]
    fn is_valid_checksum_address_accepts_digit_only_hex() {
        let digit_only: String = format!("Q{}{}", "0123456789".repeat(12), "01234567",);
        assert_eq!(digit_only.len(), 1 + ADDRESS_SIZE * 2);
        assert!(is_valid_checksum_address(&digit_only));
    }

    #[test]
    fn is_valid_checksum_address_rejects_wrong_length() {
        // One character short of the canonical 1 + HEX_LEN length.
        let short = format!("Q{}", "0".repeat(ADDRESS_SIZE * 2 - 1));
        assert_eq!(short.len(), ADDRESS_SIZE * 2);
        assert!(!is_valid_checksum_address(&short));
    }

    #[test]
    fn is_valid_checksum_address_rejects_non_hex_body() {
        // Correct length and `Q` prefix, but the body contains a non-hex
        // character ('z'), so the hexdigit guard must reject it.
        let non_hex = format!("Q{}", "z".repeat(ADDRESS_SIZE * 2));
        assert_eq!(non_hex.len(), 1 + ADDRESS_SIZE * 2);
        assert!(!is_valid_checksum_address(&non_hex));
    }

    #[test]
    fn is_valid_address_accepts_checksummed_and_uniform_forms() {
        for (name, lower, checksummed) in PARITY_VECTORS {
            assert!(is_valid_address(lower), "lowercase form rejected: {name}");
            assert!(is_valid_address(checksummed), "checksummed form rejected: {name}");
            let upper = format!("Q{}", lower[1..].to_ascii_uppercase());
            assert!(is_valid_address(&upper), "uppercase form rejected: {name}");
        }
    }

    #[test]
    fn checksum_rejects_both_specification_mutations() {
        let suffix = PARITY_VECTORS[0].2.strip_prefix("Qb08a").expect("full wallet vector");
        for prefix in ["QB08a", "Qb18a"] {
            let corrupted = format!("{prefix}{suffix}");
            assert!(!is_valid_address(&corrupted), "accepted {prefix} mutation");
            assert!(!is_valid_checksum_address(&corrupted), "accepted {prefix} mutation");
        }
    }

    #[test]
    fn is_valid_address_rejects_single_case_flip_in_checksum() {
        let v = PARITY_VECTORS[0];
        let mut bytes = v.2.as_bytes().to_vec();
        // Find the first hex letter and flip its case.
        let flip_idx = bytes
            .iter()
            .skip(1)
            .position(|b| b.is_ascii_alphabetic())
            .expect("parity vector must contain a hex letter")
            + 1;
        let c = bytes[flip_idx];
        bytes[flip_idx] =
            if c.is_ascii_lowercase() { c - (b'a' - b'A') } else { c + (b'a' - b'A') };
        let corrupted = String::from_utf8(bytes).unwrap();
        assert!(!is_valid_address(&corrupted), "case-flipped checksum must be rejected");
    }
}

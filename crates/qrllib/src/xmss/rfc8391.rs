//! RFC 8391 reference-implementation interop for the XMSS parameter
//! sets QRL supports.
//!
//! # What this module is for
//!
//! This module exists so that the cross-implementation verification CI
//! in `.github/workflows/cross-verify.yml` can check [crate::xmss]
//! against the reference implementation at
//! <https://github.com/XMSS/xmss-reference> in both directions. It is
//! not how QRL addresses are verified: those use the parent module and
//! the QRL descriptor format.
//!
//! QRL deployed its [crate::xmss] construction before RFC 8391 was
//! published in May 2018. For the overlapping XMSS-SHA2_h_256 and
//! XMSS-SHAKE_h_256 parameter families, the later RFC specified
//! a closely aligned signature construction and byte layout: signatures
//! produced here verify correctly under the reference implementation.
//!
//! Two QRL-specific conventions, however, prevent the *opposite*
//! direction (reference → rust-qrllib) from working out of the box:
//!
//!  1. **Seed derivation.** [`crate::xmss::Xmss::initialize_tree`]
//!     expands a 48-byte seed via SHAKE-256 into the 96 bytes
//!     (SK_SEED || SK_PRF || PUB_SEED) the construction needs. The
//!     RFC 8391 reference takes those 96 bytes directly with no
//!     expansion step. So a 48-byte seed handed to both
//!     implementations does NOT produce the same keypair; only a
//!     96-byte expanded-seed handed to both does.
//!  2. **Public-key prefix.** QRL's extended-PK format prefixes the
//!     32-byte root and 32-byte pub_seed with a 3-byte QRL descriptor.
//!     RFC 8391 prefixes them with a 4-byte parameter-set OID.
//!
//! This module addresses both:
//!
//!   - [`crate::xmss::rfc8391::new_keypair`] takes 96 bytes directly via
//!     [`crate::xmss::Xmss::initialize_tree_from_expanded_seed`],
//!     matching the reference implementation's keypair derivation.
//!   - [`crate::xmss::rfc8391::marshal_public_key`] /
//!     [`crate::xmss::rfc8391::unmarshal_public_key`] convert
//!     between QRL's internal representation and the RFC byte layout.
//!
//! Together they make cross-implementation interop bidirectional for
//! the supported parameter sets. Signature byte layouts already match
//! at the wire level — no conversion is needed for signatures.
//!
//! # Supported parameter sets
//!
//! RFC 8391 defines twelve parameter sets, identified by 32-bit OIDs.
//! QRL's implementation supports `n=32, w=16, k=2`, so the OIDs that
//! can round-trip through this module are:
//!
//!   - `XMSS-SHA2_10_256`  (OID 0x00000001)
//!   - `XMSS-SHA2_16_256`  (OID 0x00000002)
//!   - `XMSS-SHA2_20_256`  (OID 0x00000003)
//!   - `XMSS-SHAKE_10_256` (OID 0x00000007)
//!   - `XMSS-SHAKE_16_256` (OID 0x00000008)
//!   - `XMSS-SHAKE_20_256` (OID 0x00000009)
//!
//! The remaining six OIDs from RFC 8391 are `n=64` parameter sets
//! (XMSS-{SHA2,SHAKE}_h_512); they are out of scope for QRL and not
//! implemented. Calling [`crate::xmss::rfc8391::new_keypair`] /
//! [`crate::xmss::rfc8391::unmarshal_public_key`]
//! with one of those OIDs returns
//! [`crate::error::QrllibError::UnsupportedXmssParameterSet`].
//!
//! RFC 8391 §5.3 defines the XMSS-SHAKE_h_256 sets over SHAKE128 with
//! a 32-byte output — the "256" is the output length in bits — so OIDs
//! 7, 8 and 9 map to [`XmssHashFunction::Shake128`].
//! [`XmssHashFunction::Shake256`] at a 32-byte output has no RFC 8391
//! OID (the RFC uses SHAKE256 only for its 64-byte sets); this module
//! will not produce or consume SHAKE_256 keys. Use the parent
//! [`crate::xmss`] module directly for those.
//!
//! The OID also fixes the tree height. [`crate::xmss::rfc8391::verify`]
//! rejects a signature whose length is not the one that height gives.
//!
//! # Standards alignment
//!
//! See `SECURITY.md` "XMSS provenance and standards alignment" for the
//! full timeline. In brief, QRL's deployed WOTS private-string derivation
//! matches the pseudorandom-generation example in RFC 8391. NIST SP
//! 800-208 later selected a different `PRFkeygen` derivation for its
//! stricter profile. Changing the deployed derivation would change QRL v1
//! roots and addresses, so the cross-verify CI pins `xmss-reference` to
//! commit `7793c40`, the last revision using the compatible construction.
//!
//! (Rust-port parity with the Go-side `crypto/xmss/rfc8391` sub-package.)

use crate::error::{QrllibError, Result};
use crate::xmss::{
    XMSS_MAX_HEIGHT, XMSS_MAX_SIGNATURE_SIZE, XMSS_PUBLIC_KEY_SIZE, Xmss, XmssHashFunction,
    XmssHeight, verify_xmss,
};

/// Length in bytes of the RFC 8391 OID prefix on a public key.
const OID_LEN: usize = 4;

/// Length in bytes of the pre-expanded seed material accepted by
/// [`crate::xmss::rfc8391::new_keypair`]
/// (`SK_SEED || SK_PRF || PUB_SEED`, 3 × 32 bytes).
pub const EXPANDED_SEED_SIZE: usize = 96;

/// Length in bytes of the RFC 8391 public-key layout
/// (`OID || root || pub_seed`).
pub const RFC_PUBLIC_KEY_SIZE: usize = OID_LEN + XMSS_PUBLIC_KEY_SIZE;

/// RFC 8391 XMSS parameter-set (§5.3) identifier: its 32-bit OID (§8,
/// Table 7).
///
/// Only the six parameter sets that match QRL's supported
/// `(n=32, w=16, k=2)` family are enumerated here; the
/// twelve-OID-total spec list also includes six `n=64` parameter sets
/// (XMSS-{SHA2,SHAKE}_h_512) that QRL does not implement.
///
/// Variant naming follows the RFC 8391 spec literals (e.g.
/// `XMSS-SHA2_10_256`) with underscores preserved for readability; the
/// resulting Rust identifiers trip the clippy
/// `non_camel_case_types` lint but the spec-literal form is far more
/// recognisable to readers of the RFC than `XmssSha210256` would be.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ParameterSet {
    XmssSha2_10_256 = 0x00000001,
    XmssSha2_16_256 = 0x00000002,
    XmssSha2_20_256 = 0x00000003,
    XmssShake_10_256 = 0x00000007,
    XmssShake_16_256 = 0x00000008,
    XmssShake_20_256 = 0x00000009,
}

impl ParameterSet {
    /// Parse a 32-bit RFC 8391 OID into a [`ParameterSet`]. Returns
    /// [`QrllibError::UnsupportedXmssParameterSet`] for any OID
    /// outside the QRL-supported set listed in the module doc.
    pub fn from_oid(oid: u32) -> Result<Self> {
        match oid {
            0x00000001 => Ok(Self::XmssSha2_10_256),
            0x00000002 => Ok(Self::XmssSha2_16_256),
            0x00000003 => Ok(Self::XmssSha2_20_256),
            0x00000007 => Ok(Self::XmssShake_10_256),
            0x00000008 => Ok(Self::XmssShake_16_256),
            0x00000009 => Ok(Self::XmssShake_20_256),
            _ => Err(QrllibError::UnsupportedXmssParameterSet(oid)),
        }
    }

    /// The 32-bit RFC 8391 OID for this parameter set.
    pub const fn oid(self) -> u32 {
        self as u32
    }

    /// The tree height for this parameter set (10, 16, or 20).
    pub fn height(self) -> XmssHeight {
        let h = match self {
            Self::XmssSha2_10_256 | Self::XmssShake_10_256 => 10_u8,
            Self::XmssSha2_16_256 | Self::XmssShake_16_256 => 16_u8,
            Self::XmssSha2_20_256 | Self::XmssShake_20_256 => 20_u8,
        };
        // Invariant tripwire — h is one of {10, 16, 20}, all of which
        // are valid even heights in [2, XMSS_MAX_HEIGHT]; XmssHeight::new
        // cannot fail here. See `SECURITY.md` "Panic policy".
        XmssHeight::new(h).expect("ParameterSet heights {10, 16, 20} are all valid XmssHeights")
    }

    /// The hash function used by this parameter set.
    pub const fn hash_function(self) -> XmssHashFunction {
        match self {
            Self::XmssSha2_10_256 | Self::XmssSha2_16_256 | Self::XmssSha2_20_256 => {
                XmssHashFunction::Sha2_256
            }
            // RFC 8391 §5.3: the 32-byte SHAKE sets use SHAKE128.
            Self::XmssShake_10_256 | Self::XmssShake_16_256 | Self::XmssShake_20_256 => {
                XmssHashFunction::Shake128
            }
        }
    }

    /// The parameter set of a tree with this hash function and height, or
    /// `None` if RFC 8391 assigns that combination no OID:
    /// [`XmssHashFunction::Shake256`] trees (the RFC has no 32-byte
    /// SHAKE256 set) and heights other than 10, 16 and 20.
    pub const fn from_tree_params(
        hash_function: XmssHashFunction,
        height: XmssHeight,
    ) -> Option<Self> {
        match (hash_function, height.as_u8()) {
            (XmssHashFunction::Sha2_256, 10) => Some(Self::XmssSha2_10_256),
            (XmssHashFunction::Sha2_256, 16) => Some(Self::XmssSha2_16_256),
            (XmssHashFunction::Sha2_256, 20) => Some(Self::XmssSha2_20_256),
            (XmssHashFunction::Shake128, 10) => Some(Self::XmssShake_10_256),
            (XmssHashFunction::Shake128, 16) => Some(Self::XmssShake_16_256),
            (XmssHashFunction::Shake128, 20) => Some(Self::XmssShake_20_256),
            _ => None,
        }
    }

    /// The length in bytes of every signature under this parameter set:
    /// the tree height fixes it.
    pub fn signature_size(self) -> usize {
        XMSS_MAX_SIGNATURE_SIZE - usize::from(XMSS_MAX_HEIGHT - self.height().as_u8()) * 32
    }
}

/// Construct an XMSS tree from a 96-byte expanded seed, matching the
/// RFC 8391 reference implementation's keypair derivation.
///
/// To construct an XMSS that round-trips with the reference: take the
/// same 96-byte seed material both sides consume, pass it here, and
/// compare the resulting `root || pub_seed` against the reference's
/// output.
///
/// The QRL [`crate::xmss::Xmss::initialize_tree`] entry point is the
/// wrong choice for this use case — it expands a 48-byte seed via
/// SHAKE-256 first, which the RFC reference does not.
pub fn new_keypair(p: ParameterSet, expanded_seed: &[u8; EXPANDED_SEED_SIZE]) -> Result<Xmss> {
    Xmss::initialize_tree_from_expanded_seed(p.height(), p.hash_function(), expanded_seed)
}

/// Marshal an XMSS public key into the RFC 8391 layout
/// (`OID || root || pub_seed`, 68 bytes total).
///
/// The tree's hash function and height are mapped to the corresponding
/// RFC 8391 OID. A tree that fits none of the supported parameter sets
/// (a `Shake256` tree, which has no RFC 8391 OID at a 32-byte output, or
/// a height other than 10, 16 and 20) is rejected with
/// [`QrllibError::XmssTreeHasNoRfc8391ParameterSet`].
pub fn marshal_public_key(xmss: &Xmss) -> Result<[u8; RFC_PUBLIC_KEY_SIZE]> {
    let (hash_function, height) = (xmss.hash_function(), xmss.height());
    let p = ParameterSet::from_tree_params(hash_function, height)
        .ok_or(QrllibError::XmssTreeHasNoRfc8391ParameterSet(hash_function, height.as_u8()))?;
    let mut out = [0_u8; RFC_PUBLIC_KEY_SIZE];
    out[..OID_LEN].copy_from_slice(&p.oid().to_be_bytes());
    out[OID_LEN..].copy_from_slice(&xmss.public_key());
    Ok(out)
}

/// Unmarshal an RFC 8391-format public key into its parameter set,
/// 32-byte Merkle root, and 32-byte public seed.
///
/// Returns [`QrllibError::UnsupportedXmssParameterSet`] if the OID
/// prefix is not one of the QRL-supported set.
pub fn unmarshal_public_key(
    bytes: &[u8; RFC_PUBLIC_KEY_SIZE],
) -> Result<(ParameterSet, [u8; 32], [u8; 32])> {
    let mut oid_buf = [0_u8; 4];
    oid_buf.copy_from_slice(&bytes[..4]);
    let oid = u32::from_be_bytes(oid_buf);
    let p = ParameterSet::from_oid(oid)?;
    let mut root = [0_u8; 32];
    let mut pub_seed = [0_u8; 32];
    root.copy_from_slice(&bytes[4..36]);
    pub_seed.copy_from_slice(&bytes[36..68]);
    Ok((p, root, pub_seed))
}

/// Verify an XMSS signature using an RFC 8391-format public key.
///
/// The hash function and tree height are those of the parameter set.
///
/// Returns `false` for any of: an OID that doesn't match the supplied
/// parameter set `p`, a signature whose length is not the one the
/// parameter set's tree height fixes, or a failed signature verification.
pub fn verify(
    p: ParameterSet,
    message: &[u8],
    signature: &[u8],
    rfc_pk: &[u8; RFC_PUBLIC_KEY_SIZE],
) -> bool {
    let (decoded_p, _root, _pub_seed) = match unmarshal_public_key(rfc_pk) {
        Ok(t) => t,
        Err(_) => return false,
    };
    if decoded_p != p {
        return false;
    }
    // The OID fixes the tree height and so the signature length;
    // `verify_xmss` alone would take the height from whatever length it
    // is given.
    if signature.len() != p.signature_size() {
        return false;
    }
    // `verify_xmss` consumes the QRL-internal (root || pub_seed) pk
    // layout — the same 64 bytes that follow the 4-byte OID prefix.
    verify_xmss(p.hash_function(), message, signature, &rfc_pk[OID_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascending_expanded_seed() -> [u8; EXPANDED_SEED_SIZE] {
        let mut seed = [0_u8; EXPANDED_SEED_SIZE];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        seed
    }

    #[test]
    fn from_oid_round_trips() {
        for &(oid, expected) in &[
            (0x00000001_u32, ParameterSet::XmssSha2_10_256),
            (0x00000002, ParameterSet::XmssSha2_16_256),
            (0x00000003, ParameterSet::XmssSha2_20_256),
            (0x00000007, ParameterSet::XmssShake_10_256),
            (0x00000008, ParameterSet::XmssShake_16_256),
            (0x00000009, ParameterSet::XmssShake_20_256),
        ] {
            let p = ParameterSet::from_oid(oid).expect("supported oid");
            assert_eq!(p, expected);
            assert_eq!(p.oid(), oid);
        }
    }

    #[test]
    fn from_oid_rejects_unsupported() {
        // 0x00000004..0x00000006 are XMSS-SHA2_h_512 (n=64) — not in scope.
        for oid in [0x00000004_u32, 0x00000005, 0x00000006, 0x0000000a, 0xffffffff] {
            let err = ParameterSet::from_oid(oid).unwrap_err();
            assert!(matches!(err, QrllibError::UnsupportedXmssParameterSet(o) if o == oid));
        }
    }

    #[test]
    fn keypair_marshal_unmarshal_round_trip() {
        let seed = ascending_expanded_seed();
        let tree =
            new_keypair(ParameterSet::XmssSha2_10_256, &seed).expect("keypair from expanded seed");

        let rfc_pk = marshal_public_key(&tree).expect("marshal");
        // OID prefix is big-endian 0x00000001.
        assert_eq!(&rfc_pk[..4], &[0x00, 0x00, 0x00, 0x01]);
        // PUB_SEED in the marshalled layout equals seed[64..96] (the
        // expanded-seed `PUB_SEED` slot consumed unchanged).
        assert_eq!(&rfc_pk[36..68], &seed[64..96]);

        let (p, root, pub_seed) = unmarshal_public_key(&rfc_pk).expect("unmarshal");
        assert_eq!(p, ParameterSet::XmssSha2_10_256);
        assert_eq!(&pub_seed, &seed[64..96]);
        // The 32-byte root field of the unmarshalled pk equals what
        // `Xmss::public_key()` reports for the first 32 bytes (it
        // returns root || pub_seed).
        assert_eq!(&root, &tree.public_key()[..32]);
    }

    #[test]
    fn verify_accepts_in_house_signature_with_rfc_pk() {
        let seed = ascending_expanded_seed();
        let mut tree =
            new_keypair(ParameterSet::XmssSha2_10_256, &seed).expect("keypair from expanded seed");
        let message = b"rfc8391 module round-trip";
        let signature = tree.sign(message).expect("sign");
        let rfc_pk = marshal_public_key(&tree).expect("marshal");

        assert!(verify(ParameterSet::XmssSha2_10_256, message, &signature, &rfc_pk));

        // Parameter-set mismatch is rejected.
        assert!(!verify(ParameterSet::XmssSha2_16_256, message, &signature, &rfc_pk));

        // Tampered message → false.
        assert!(!verify(ParameterSet::XmssSha2_10_256, b"tampered", &signature, &rfc_pk));
    }

    #[test]
    fn height_and_hash_function_match_each_parameter_set() {
        use crate::xmss::{XmssHashFunction, XmssHeight};

        let h10 = XmssHeight::new(10).expect("height 10");
        let h16 = XmssHeight::new(16).expect("height 16");
        let h20 = XmssHeight::new(20).expect("height 20");

        // Heights: 10/16/20 across both hash families.
        assert_eq!(ParameterSet::XmssSha2_10_256.height(), h10);
        assert_eq!(ParameterSet::XmssSha2_16_256.height(), h16);
        assert_eq!(ParameterSet::XmssSha2_20_256.height(), h20);
        assert_eq!(ParameterSet::XmssShake_10_256.height(), h10);
        assert_eq!(ParameterSet::XmssShake_16_256.height(), h16);
        assert_eq!(ParameterSet::XmssShake_20_256.height(), h20);

        // Hash functions: SHA2 family vs SHAKE family.
        assert_eq!(ParameterSet::XmssSha2_10_256.hash_function(), XmssHashFunction::Sha2_256);
        assert_eq!(ParameterSet::XmssSha2_16_256.hash_function(), XmssHashFunction::Sha2_256);
        assert_eq!(ParameterSet::XmssSha2_20_256.hash_function(), XmssHashFunction::Sha2_256);
        assert_eq!(ParameterSet::XmssShake_10_256.hash_function(), XmssHashFunction::Shake128);
        assert_eq!(ParameterSet::XmssShake_16_256.hash_function(), XmssHashFunction::Shake128);
        assert_eq!(ParameterSet::XmssShake_20_256.hash_function(), XmssHashFunction::Shake128);
    }

    const ALL_PARAMETER_SETS: [ParameterSet; 6] = [
        ParameterSet::XmssSha2_10_256,
        ParameterSet::XmssSha2_16_256,
        ParameterSet::XmssSha2_20_256,
        ParameterSet::XmssShake_10_256,
        ParameterSet::XmssShake_16_256,
        ParameterSet::XmssShake_20_256,
    ];

    #[test]
    fn from_tree_params_inverts_height_and_hash_function() {
        for p in ALL_PARAMETER_SETS {
            assert_eq!(ParameterSet::from_tree_params(p.hash_function(), p.height()), Some(p));
        }
    }

    /// SHAKE256 with a 32-byte output has no RFC 8391 OID at any height, and
    /// the RFC assigns OIDs only at heights 10, 16 and 20.
    #[test]
    fn from_tree_params_rejects_combinations_without_an_oid() {
        for (hash_function, h) in [
            (XmssHashFunction::Shake256, 10_u8),
            (XmssHashFunction::Shake256, 16),
            (XmssHashFunction::Shake256, 20),
            (XmssHashFunction::Sha2_256, 12),
            (XmssHashFunction::Sha2_256, 8),
            (XmssHashFunction::Shake128, 14),
        ] {
            let height = XmssHeight::new(h).expect("height");
            assert_eq!(
                ParameterSet::from_tree_params(hash_function, height),
                None,
                "{hash_function} h={h}"
            );
        }
    }

    #[test]
    fn signature_size_follows_tree_height() {
        for p in ALL_PARAMETER_SETS {
            let want = 4 + 32 + 67 * 32 + usize::from(p.height().as_u8()) * 32;
            assert_eq!(p.signature_size(), want);
        }
    }

    /// Checks independent outputs so a matching mistake in key generation,
    /// export and verification cannot pass a round trip. Reproduce with
    /// `.github/cross-verify/xmss_sign_ref.c` using OID 7 and
    /// XMSS/xmss-reference at 7793c40. The digest pins the 2500-byte
    /// signature.
    #[test]
    fn shake_10_256_matches_reference_public_key_and_signature() {
        use sha2::{Digest, Sha256};

        const WANT_PK: &str = "00000007239707cbfbdf80606fbd1ae773a4b2068c5d2e5eb4c13dd8a0bb70413528d141\
                               404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
        const WANT_SIG_HASH: &str =
            "0f640d3845faa756dab31f7d92ef9b0390ef77627e5883c4b9f130b24e4c6d5e";

        let seed = ascending_expanded_seed();
        let mut tree = new_keypair(ParameterSet::XmssShake_10_256, &seed).expect("keypair");
        assert_eq!(tree.hash_function(), XmssHashFunction::Shake128);
        let rfc_pk = marshal_public_key(&tree).expect("marshal");
        assert_eq!(hex::encode(rfc_pk), WANT_PK);

        let message = b"XMSS reference -> go-qrllib bidirectional verification";
        let signature = tree.sign(message).expect("sign");
        assert_eq!(signature.len(), 2500);
        assert_eq!(hex::encode(Sha256::digest(&signature)), WANT_SIG_HASH);
        assert!(verify(ParameterSet::XmssShake_10_256, message, &signature, &rfc_pk));
    }

    /// A SHAKE256 tree, or a tree at a height RFC 8391 assigns no OID, has
    /// no RFC public-key encoding.
    #[test]
    fn marshal_public_key_rejects_tree_without_an_oid() {
        for (hash_function, h) in
            [(XmssHashFunction::Shake256, 10_u8), (XmssHashFunction::Shake128, 4)]
        {
            let height = XmssHeight::new(h).expect("height");
            let tree = Xmss::initialize_tree(height, hash_function, &[0x42_u8; 48]).expect("tree");
            assert!(matches!(
                marshal_public_key(&tree),
                Err(QrllibError::XmssTreeHasNoRfc8391ParameterSet(hf, got))
                    if hf == hash_function && got == h
            ));
        }
    }

    /// The height an OID declares is enforced: a signature from a tree of one
    /// height does not verify under a public key labelled with another.
    #[test]
    fn verify_requires_signature_length_of_the_oid_height() {
        let seed = ascending_expanded_seed();
        let mut tree = new_keypair(ParameterSet::XmssSha2_10_256, &seed).expect("keypair");
        let message = b"height binding";
        let signature = tree.sign(message).expect("sign");
        let rfc_pk = marshal_public_key(&tree).expect("marshal");
        assert!(verify(ParameterSet::XmssSha2_10_256, message, &signature, &rfc_pk));

        for other in [ParameterSet::XmssSha2_16_256, ParameterSet::XmssSha2_20_256] {
            let mut relabelled = rfc_pk;
            relabelled[..OID_LEN].copy_from_slice(&other.oid().to_be_bytes());
            assert!(!verify(other, message, &signature, &relabelled), "{other:?}");

            // A signature of the relabelled height's length is still not a
            // signature under this root.
            let mut padded = signature.clone();
            padded.resize(other.signature_size(), 0);
            assert!(!verify(other, message, &padded, &relabelled), "{other:?} padded");
        }
        for n in [0, 1, signature.len() - 32, signature.len() + 32, XMSS_MAX_SIGNATURE_SIZE + 1] {
            assert!(
                !verify(ParameterSet::XmssSha2_10_256, message, &vec![0_u8; n], &rfc_pk),
                "{n}-byte signature"
            );
        }
        // A valid signature followed by one more authentication-path node.
        let mut extended = signature.clone();
        extended.resize(signature.len() + 32, 0);
        assert!(!verify(ParameterSet::XmssSha2_10_256, message, &extended, &rfc_pk));
    }

    #[test]
    fn verify_rejects_public_key_with_unsupported_oid() {
        // A public key whose OID prefix is not one of the supported set makes
        // `unmarshal_public_key` fail, exercising the `Err(_) => false` arm in
        // `verify`. OID 0x00000004 is an XMSS-SHA2_h_512 (n=64) set, out of scope.
        let mut rfc_pk = [0_u8; RFC_PUBLIC_KEY_SIZE];
        rfc_pk[..OID_LEN].copy_from_slice(&0x00000004_u32.to_be_bytes());
        assert!(!verify(ParameterSet::XmssSha2_10_256, b"msg", b"sig", &rfc_pk));
    }

    #[test]
    fn distinct_seeds_produce_distinct_roots() {
        let mut seed_a = ascending_expanded_seed();
        seed_a[0] ^= 0x01;
        let mut seed_b = ascending_expanded_seed();
        seed_b[0] ^= 0x02;

        let tree_a = new_keypair(ParameterSet::XmssSha2_10_256, &seed_a).expect("a");
        let tree_b = new_keypair(ParameterSet::XmssSha2_10_256, &seed_b).expect("b");

        assert_ne!(tree_a.public_key(), tree_b.public_key());
    }
}

use crate::{
    DESCRIPTOR_SIZE, EXTENDED_SEED_SIZE, SEED_SIZE,
    descriptor::Descriptor,
    error::{QrllibError, Result},
    mldsa::ML_DSA_87_CRYPTO_SEED_SIZE,
    sphincsplus::SPHINCS_PLUS_256S_CRYPTO_SEED_SIZE,
};
use shake::Shake256;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct Seed([u8; SEED_SIZE]);

#[derive(Clone)]
pub struct ExtendedSeed([u8; EXTENDED_SEED_SIZE]);

/// Decodes hex that encodes secret seed material.
///
/// The bytes are decoded into a buffer that is wiped on drop, on the error
/// path too: the digits ahead of a malformed character are already decoded
/// by the time the error is found (go-qrllib registers its wipe before the
/// error check for the same reason). Every failure is the sanitized
/// [`QrllibError::InvalidHexSeed`], because `hex::FromHexError` echoes the
/// offending input character.
pub(crate) fn decode_hex_secret(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0_u8; value.len() / 2]);
    hex::decode_to_slice(value, bytes.as_mut_slice()).map_err(|_| QrllibError::InvalidHexSeed)?;
    Ok(bytes)
}

pub(crate) fn trim_hex_prefix(value: &str) -> &str {
    value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value)
}

/// Constant-time byte-slice equality (CIPH-RUSTQRL-9). Compares in time
/// independent of the position of the first differing byte, so equality checks
/// on secret seed material do not leak a prefix-match length via timing. The
/// slices always have equal (compile-time-fixed) length here.
///
/// The accumulated `diff` is passed through `core::hint::black_box` before the
/// comparison so the optimizer cannot prove a relationship between the inputs
/// and short-circuit the accumulation loop into an early-exit compare — the same
/// barrier used for the ML-KEM constant-time select (CIPH-RUSTQRL-7).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

// Redacting `Debug` (CIPH-RUSTQRL-1): the wrapped bytes are secret seed
// material and must never reach a log line via `{:?}`.
impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Seed").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for ExtendedSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtendedSeed").finish_non_exhaustive()
    }
}

// Constant-time equality on secret material (CIPH-RUSTQRL-9) in place of the
// short-circuiting derived `PartialEq`.
impl PartialEq for Seed {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
impl Eq for Seed {}

impl PartialEq for ExtendedSeed {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
impl Eq for ExtendedSeed {}

impl Seed {
    pub fn generate() -> Result<Self> {
        let mut seed = [0_u8; SEED_SIZE];
        getrandom::getrandom(&mut seed)?;
        Ok(Self(seed))
    }

    pub fn from_bytes(seed_bytes: &[u8]) -> Result<Self> {
        if seed_bytes.len() != SEED_SIZE {
            return Err(QrllibError::InvalidSeedSize(seed_bytes.len(), SEED_SIZE));
        }

        let mut seed = [0_u8; SEED_SIZE];
        seed.copy_from_slice(seed_bytes);
        Ok(Self(seed))
    }

    pub fn from_hex(value: &str) -> Result<Self> {
        // Map the decode failure to the sanitized sentinel rather than
        // propagating `hex::FromHexError`, whose Display echoes the offending
        // input character — the input is secret seed material (CIPH-RUSTQRL-3).
        // Wrap the decoded buffer in `Zeroizing` so the transient secret seed is
        // wiped on drop (CIPH-RUSTQRL-2 / go CIPH-QRLLIB-4).
        let bytes = decode_hex_secret(trim_hex_prefix(value))?;
        Self::from_bytes(&bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SEED_SIZE] {
        &self.0
    }

    pub fn to_hex_prefixed(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Derives the 32-byte ML-DSA-87 key seed with
    /// `SHAKE256(descriptor || seed, 32)`. The returned array clears on drop.
    ///
    /// Pass the same descriptor the wallet uses for its address and signing
    /// context. Wallet constructors validate it before derivation.
    pub fn shake256_32(
        &self,
        descriptor: Descriptor,
    ) -> Zeroizing<[u8; ML_DSA_87_CRYPTO_SEED_SIZE]> {
        self.derive_key_seed(descriptor)
    }

    /// Derives the 96-byte experimental SPHINCS+-256s key seed with
    /// `SHAKE256(descriptor || seed, 96)`. The returned array clears on drop.
    /// Deriving key material leaves the wallet issuance gate unchanged.
    pub fn shake256_96(
        &self,
        descriptor: Descriptor,
    ) -> Zeroizing<[u8; SPHINCS_PLUS_256S_CRYPTO_SEED_SIZE]> {
        self.derive_key_seed(descriptor)
    }

    // Absorb all three descriptor bytes followed by the 48 raw seed bytes.
    // Write directly into the zeroizing result (CIPH-RUSTQRL-2).
    fn derive_key_seed<const N: usize>(&self, descriptor: Descriptor) -> Zeroizing<[u8; N]> {
        use sha3::digest::{ExtendableOutput, Update, XofReader};

        let mut hasher = Shake256::default();
        hasher.update(descriptor.as_ref());
        hasher.update(self.0.as_slice());
        let mut output = Zeroizing::new([0_u8; N]);
        hasher.finalize_xof().read(output.as_mut_slice());
        output
    }

    pub fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ExtendedSeed {
    pub fn new(descriptor: Descriptor, seed: &Seed) -> Result<Self> {
        descriptor.validate()?;

        let mut bytes = [0_u8; EXTENDED_SEED_SIZE];
        bytes[..DESCRIPTOR_SIZE].copy_from_slice(descriptor.as_ref());
        bytes[DESCRIPTOR_SIZE..].copy_from_slice(seed.as_bytes());
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EXTENDED_SEED_SIZE {
            return Err(QrllibError::InvalidExtendedSeedSize(bytes.len(), EXTENDED_SEED_SIZE));
        }

        let descriptor = Descriptor::from_bytes(&bytes[..DESCRIPTOR_SIZE])?;
        descriptor.validate()?;

        let mut extended = [0_u8; EXTENDED_SEED_SIZE];
        extended.copy_from_slice(bytes);
        Ok(Self(extended))
    }

    pub fn from_hex(value: &str) -> Result<Self> {
        // Sanitized sentinel rather than the echoing `hex::FromHexError` — the
        // extended seed embeds secret seed material (CIPH-RUSTQRL-3). The decoded
        // buffer is wiped on drop (CIPH-RUSTQRL-2 / go CIPH-QRLLIB-4).
        let bytes = decode_hex_secret(trim_hex_prefix(value))?;
        Self::from_bytes(&bytes)
    }

    /// Assemble an extended seed **without** the production descriptor
    /// policy check applied by [`Self::new`].
    ///
    /// Parity with go-qrllib: `SPHINCSPLUS_256S` is intentionally not a
    /// valid common wallet descriptor while the wallet path is gated
    /// (TOB-QRLLIB-4), so `wallet/sphincsplus_256s` cannot use
    /// `common.NewExtendedSeed` and lays out the bytes by hand instead.
    /// This is the Rust equivalent, and is crate-internal for the same
    /// reason: it must not become a way for callers to route around
    /// [`Descriptor::is_valid`].
    pub(crate) fn from_parts_unchecked(descriptor: Descriptor, seed: &Seed) -> Self {
        let mut bytes = [0_u8; EXTENDED_SEED_SIZE];
        bytes[..DESCRIPTOR_SIZE].copy_from_slice(descriptor.as_ref());
        bytes[DESCRIPTOR_SIZE..].copy_from_slice(seed.as_bytes());
        Self(bytes)
    }

    /// Length-checked byte import that skips the descriptor policy check,
    /// mirroring the raw `copy(extendedSeed[:], bin)` that Go's
    /// `wallet/sphincsplus_256s` constructors perform before validating
    /// the descriptor against their own package-local rules.
    pub(crate) fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EXTENDED_SEED_SIZE {
            return Err(QrllibError::InvalidExtendedSeedSize(bytes.len(), EXTENDED_SEED_SIZE));
        }

        let mut extended = [0_u8; EXTENDED_SEED_SIZE];
        extended.copy_from_slice(bytes);
        Ok(Self(extended))
    }

    pub fn descriptor(&self) -> Descriptor {
        let mut descriptor = [0_u8; DESCRIPTOR_SIZE];
        descriptor.copy_from_slice(&self.0[..DESCRIPTOR_SIZE]);
        Descriptor::new(descriptor)
    }

    pub fn seed(&self) -> Seed {
        let mut seed = [0_u8; SEED_SIZE];
        seed.copy_from_slice(&self.0[DESCRIPTOR_SIZE..]);
        Seed(seed)
    }

    pub fn as_bytes(&self) -> &[u8; EXTENDED_SEED_SIZE] {
        &self.0
    }

    pub fn to_hex_prefixed(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ExtendedSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{Seed, decode_hex_secret, trim_hex_prefix};
    use crate::{descriptor::Descriptor, error::QrllibError};

    /// Both helpers compute `SHAKE256(descriptor || seed, n)`. The expected
    /// values were computed independently (Python `hashlib.shake_256` over
    /// the 51 input bytes) for the specification's conformance seed.
    #[test]
    fn shake256_binds_the_descriptor() {
        let seed = Seed::from_hex(
            "f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28",
        )
        .expect("seed");

        let mldsa = seed.shake256_32(Descriptor::mldsa87());
        let sphincs = seed.shake256_96(Descriptor::sphincsplus256s());
        assert_eq!(
            hex::encode(mldsa.as_slice()),
            "6c5e4ee9d432d2a7b8bc8340f483df360228201964baa46d964b8f30032a4a1d"
        );
        assert_eq!(
            hex::encode(sphincs.as_slice()),
            "5546e229d5b1c49550665ddaa20cf22b4c3785e31b51fc4d90014dcc26f29bdf1fb04082b4826a418b8e6d311a971401311394a5bb67543c8fba31ce91cd675bdd5e9e6fa3e7e4d382c0cb4cb3d15ea080fd5ac09b424860366d0f79481d5b0e"
        );

        // A change in output length alone would leave the prefix unchanged.
        assert!(!sphincs.starts_with(mldsa.as_slice()));

        // Every descriptor byte is absorbed, not only the wallet type.
        for i in 0..crate::DESCRIPTOR_SIZE {
            let mut ml_desc = Descriptor::mldsa87().to_bytes();
            let mut sp_desc = Descriptor::sphincsplus256s().to_bytes();
            ml_desc[i] ^= 1;
            sp_desc[i] ^= 1;
            assert_ne!(seed.shake256_32(Descriptor::new(ml_desc)).as_slice(), mldsa.as_slice());
            assert_ne!(seed.shake256_96(Descriptor::new(sp_desc)).as_slice(), sphincs.as_slice());
        }
    }

    #[test]
    fn decode_hex_secret_decodes_well_formed_hex() {
        assert_eq!(decode_hex_secret("").expect("empty").as_slice(), &[] as &[u8]);
        assert_eq!(
            decode_hex_secret("00ffAb10").expect("hex").as_slice(),
            &[0x00, 0xff, 0xab, 0x10]
        );
    }

    /// Malformed input is the sanitized sentinel whatever the cause, so the
    /// error never echoes a character of the secret.
    #[test]
    fn decode_hex_secret_reports_only_the_sanitized_error() {
        for bad in ["0", "abc", "zz", "00ffzz", "00 ff", "0x00ff", "00ff\n"] {
            assert!(matches!(decode_hex_secret(bad), Err(QrllibError::InvalidHexSeed)), "{bad:?}");
        }
    }

    #[test]
    fn trim_hex_prefix_removes_at_most_one_prefix() {
        assert_eq!(trim_hex_prefix("0xab"), "ab");
        assert_eq!(trim_hex_prefix("0Xab"), "ab");
        assert_eq!(trim_hex_prefix("ab"), "ab");
        assert_eq!(trim_hex_prefix("0x0Xab"), "0Xab");
    }
}

//! FIPS 204 ML-DSA-87: key generation, signing, and verification.
//!
//! Section numbers in this crate refer to the final standard (NIST FIPS 204,
//! published 2024-08-13): §3.4 "Hedged and Deterministic Signing", §3.6.1
//! "Randomness Generation", §3.6.2 "Public-Key and Signature Length Checks".
//! The 2023 initial public draft covered hedged and deterministic signing
//! under §3.5.1, which is where older "§3.5" citations came from.
//!
//! # Public-key validation
//!
//! [`verify_bytes`], [`open`] and [`crate::verify_mldsa87_wallet_signature`]
//! take a [`PublicKey`], which can only come from [`PublicKey::from_bytes`] or
//! [`MlDsa87::public_key`]. Both call [`validate_mldsa_public_key`], which
//! rejects weak keys, so every key that reaches a verifier has been
//! validated. The FIPS 204 primitive underneath does no key validation, as
//! the standard specifies; see [`validate_mldsa_public_key`] for the rule.

use crate::{
    error::{QrllibError, Result},
    lattice::{
        D, GAMMA2, N, Q, c_add_q, decompose, inv_ntt_to_mont, make_hint, montgomery_reduce, ntt,
        power2_round, reduce32, use_hint,
    },
};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use shake::{Shake128, Shake256};
use zeroize::{Zeroize, Zeroizing};

// The NIST ACVP and C2SP/wycheproof conformance harnesses and the shared
// weak-key vector tests live in-crate so they can drive the FIPS 204
// primitive with arbitrary keys through the `#[cfg(test)]`-only
// `PublicKey::from_bytes_unchecked` (the wycheproof `ZeroPublicKey` and
// `MissingReduction` vectors need weak keys to verify). The two conformance
// harnesses are vector-gated by environment variable and skip when it is
// unset; the weak-key vectors are vendored under `mldsa/testdata/`.
#[cfg(test)]
mod acvp;
#[cfg(test)]
mod secret_keys;
#[cfg(test)]
mod weak_keys;
#[cfg(test)]
mod wycheproof;

pub const ML_DSA_87_CRYPTO_SEED_SIZE: usize = 32;
pub const ML_DSA_87_PUBLIC_KEY_SIZE: usize = ML_DSA_87_CRYPTO_SEED_SIZE + K * POLY_T1_PACKED_BYTES;
pub const ML_DSA_87_SECRET_KEY_SIZE: usize = 2 * ML_DSA_87_CRYPTO_SEED_SIZE
    + TR_BYTES
    + L * POLY_ETA_PACKED_BYTES
    + K * POLY_ETA_PACKED_BYTES
    + K * POLY_T0_PACKED_BYTES;
pub const ML_DSA_87_SIGNATURE_SIZE: usize =
    C_TILDE_BYTES + L * POLY_Z_PACKED_BYTES + POLY_VEC_H_PACKED_BYTES;

const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const STREAM128_BLOCK_BYTES: usize = SHAKE128_RATE;
const STREAM256_BLOCK_BYTES: usize = SHAKE256_RATE;

const POLY_UNIFORM_N_BLOCKS: usize = 768_usize.div_ceil(STREAM128_BLOCK_BYTES);
const POLY_UNIFORM_ETA_N_BLOCKS: usize = 136_usize.div_ceil(STREAM256_BLOCK_BYTES);
const POLY_UNIFORM_GAMMA1_N_BLOCKS: usize = POLY_Z_PACKED_BYTES.div_ceil(STREAM256_BLOCK_BYTES);

const CRH_BYTES: usize = 64;
const TR_BYTES: usize = 64;
const RND_BYTES: usize = 32;
const C_TILDE_BYTES: usize = 64;
const K: usize = 8;
const L: usize = 7;
const ETA: i32 = 2;
const TAU: usize = 60;
const BETA: i32 = 120;
const GAMMA1: i32 = 1 << 19;
const OMEGA: usize = 75;

/// Upper bound on the rejection-sampling loop in `crypto_sign_signature`.
/// FIPS 204 §E.2 gives an expected iteration count of ≈4.25; a cap three
/// orders of magnitude above that is defensive against pathological inputs
/// while never rejecting a well-formed call in practice.
const REJECTION_BUDGET: u32 = 1024;

const POLY_T1_PACKED_BYTES: usize = 320;
const POLY_T0_PACKED_BYTES: usize = 416;
const POLY_ETA_PACKED_BYTES: usize = 96;
const POLY_Z_PACKED_BYTES: usize = 640;
const POLY_VEC_H_PACKED_BYTES: usize = OMEGA + K;
const POLY_W1_PACKED_BYTES: usize = 128;

#[derive(Clone, Copy, Debug)]
struct Poly {
    coeffs: [i32; N],
}

impl Default for Poly {
    fn default() -> Self {
        Self { coeffs: [0; N] }
    }
}

#[derive(Clone, Copy, Debug)]
struct PolyVecK {
    vec: [Poly; K],
}

impl Default for PolyVecK {
    fn default() -> Self {
        Self { vec: [Poly::default(); K] }
    }
}

#[derive(Clone, Copy, Debug)]
struct PolyVecL {
    vec: [Poly; L],
}

impl Default for PolyVecL {
    fn default() -> Self {
        Self { vec: [Poly::default(); L] }
    }
}

#[derive(Clone)]
pub struct MlDsa87 {
    public_key: [u8; ML_DSA_87_PUBLIC_KEY_SIZE],
    secret_key: [u8; ML_DSA_87_SECRET_KEY_SIZE],
    seed: [u8; ML_DSA_87_CRYPTO_SEED_SIZE],
}

// Redacting `Debug` (CIPH-RUSTQRL-1): this type owns the secret key and crypto
// seed. A derived `Debug` would print those bytes verbatim, so an accidental
// `{:?}` / log statement in a downstream consumer would dump the master secret.
// `finish_non_exhaustive` emits `MlDsa87 { .. }` with no field contents.
impl core::fmt::Debug for MlDsa87 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa87").finish_non_exhaustive()
    }
}

/// A validated ML-DSA-87 public key (`rho || t1`,
/// [`ML_DSA_87_PUBLIC_KEY_SIZE`] bytes).
///
/// Outside this crate a `PublicKey` can only come from
/// [`PublicKey::from_bytes`] or [`MlDsa87::public_key`], both of which call
/// [`validate_mldsa_public_key`] and so never hold a weak key. The field is
/// private, so the type cannot be built around unvalidated bytes, and
/// [`verify_bytes`] / [`open`] / [`crate::verify_mldsa87_wallet_signature`]
/// need no further check.
///
/// The FIPS 204 primitive underneath does no key validation. The in-crate
/// conformance harnesses build a `PublicKey` through a `#[cfg(test)]`-only
/// constructor so they can drive it on arbitrary keys, including the weak
/// keys the C2SP/wycheproof `ZeroPublicKey` and `MissingReduction` vectors
/// require it to accept. Downstream crates cannot reach that path.
///
/// Equality is a constant-time comparison of the packed bytes, like
/// go-qrllib's `PublicKey.Equal`.
#[derive(Clone, Debug)]
pub struct PublicKey {
    packed: [u8; ML_DSA_87_PUBLIC_KEY_SIZE],
}

impl PublicKey {
    /// Decodes and validates a packed public key (`rho || t1`).
    ///
    /// Returns [`QrllibError::InvalidPublicKeySize`] for a wrong-length input
    /// and [`QrllibError::WeakPublicKey`] for a weak key (see
    /// [`validate_mldsa_public_key`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        validate_mldsa_public_key(bytes)?;
        let mut packed = [0_u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        packed.copy_from_slice(bytes);
        Ok(Self { packed })
    }

    /// Wraps packed bytes without validation. Test-only: the Wycheproof and
    /// ACVP harnesses and the weak-key tests drive the FIPS 204 primitive
    /// with keys that [`PublicKey::from_bytes`] rejects. Exposing this outside
    /// `cfg(test)` would defeat the invariant.
    #[cfg(test)]
    pub(crate) fn from_bytes_unchecked(packed: [u8; ML_DSA_87_PUBLIC_KEY_SIZE]) -> Self {
        Self { packed }
    }

    /// Borrows the packed encoding (`rho || t1`), e.g. for address derivation
    /// or serialisation.
    pub fn as_bytes(&self) -> &[u8; ML_DSA_87_PUBLIC_KEY_SIZE] {
        &self.packed
    }

    /// Returns a copy of the packed encoding (`rho || t1`).
    pub fn to_bytes(&self) -> [u8; ML_DSA_87_PUBLIC_KEY_SIZE] {
        self.packed
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.packed, &other.packed)
    }
}

impl Eq for PublicKey {}

pub fn extract_message(signature_message: &[u8]) -> Option<&[u8]> {
    if signature_message.len() < ML_DSA_87_SIGNATURE_SIZE {
        None
    } else {
        Some(&signature_message[ML_DSA_87_SIGNATURE_SIZE..])
    }
}

pub fn extract_signature(signature_message: &[u8]) -> Option<&[u8]> {
    if signature_message.len() < ML_DSA_87_SIGNATURE_SIZE {
        None
    } else {
        Some(&signature_message[..ML_DSA_87_SIGNATURE_SIZE])
    }
}

// Weak-key rule constants, derived from the parameter set. A t1 coefficient
// v is large when T1_LARGE_LOW <= v <= T1_LARGE_HIGH_BELOW_HALF or
// T1_LARGE_LOW_ABOVE_HALF <= v <= T1_LARGE_HIGH; a key is weak unless at
// least T1_MIN_LARGE of its K * N coefficients are large. See
// `validate_mldsa_public_key`.
//
//   T1_LARGE_LOW             = floor(3 * GAMMA2 / 2^D) + 1          = 96
//   T1_LARGE_HIGH_BELOW_HALF = floor((Q - 6 * GAMMA2) / 2^(D + 1))  = 415
//   T1_LARGE_LOW_ABOVE_HALF  = ceil((Q + 6 * GAMMA2) / 2^(D + 1))   = 608
//   T1_LARGE_HIGH            = ceil((Q - 3 * GAMMA2) / 2^D) - 1     = 927
//   T1_MIN_LARGE             = OMEGA + 1                            = 76
//
// `i32::div_ceil` is not stable, so the two ceilings go through `u32`.
const T1_LARGE_LOW: i32 = 3 * GAMMA2 / (1 << D) + 1;
const T1_LARGE_HIGH_BELOW_HALF: i32 = (Q - 6 * GAMMA2) / (1 << (D + 1));
const T1_LARGE_LOW_ABOVE_HALF: i32 = ((Q + 6 * GAMMA2) as u32).div_ceil(1 << (D + 1)) as i32;
const T1_LARGE_HIGH: i32 = ((Q - 3 * GAMMA2) as u32).div_ceil(1 << D) as i32 - 1;
const T1_MIN_LARGE: usize = OMEGA + 1;

/// Reports whether `public_key` is safe to use as a verification key.
///
/// It rejects a wrong-length encoding ([`QrllibError::InvalidPublicKeySize`])
/// and a weak key ([`QrllibError::WeakPublicKey`]), defined below. Any other
/// well-formed key passes.
///
/// A weak key is one under which the verifier accepts a signature that
/// anyone can compute from the key alone. With `z = 0` and up to `OMEGA`
/// hints the verifier reconstructs `w1' = UseHint(h, -c·2^D·t1)`, so if
/// every coefficient of `c·2^D·t1` can be brought to `HighBits` 0 then
/// `(z = 0, h, c~ = H(mu || w1Encode(0)))` verifies for any message. That
/// happens when the coefficients of `t1` are small, either near 0 or near
/// 2^10 (`2^13·1023 = q - 1`), and also when they sit near 512: then
/// `2^13·v ≡ 2^-1·s (mod q)` for a small odd `s`, and `c·(1 + x + … + x^255)`
/// always has even coefficients (each is a sum of the 60 taps of `c`, every
/// one `±1`), so the `2^-1` cancels.
///
/// The rule: a coefficient `v` of `t1` is large when `96 <= v <= 415` or
/// `608 <= v <= 927`; a key is weak unless at least 76 of its 2048
/// coefficients are large. A large coefficient contributes more than
/// `3·GAMMA2` per challenge tap under either mechanism, which is two
/// `HighBits` bands from zero and beyond hint correction, and `76 = OMEGA + 1`
/// is more such contributions than the verifier can correct. The bounds
/// derive from the parameter set (`q = 8380417`, `D = 13`,
/// `GAMMA2 = (q - 1) / 32 = 261888`, `OMEGA = 75`):
///
/// ```text
/// low              = floor(3·GAMMA2 / 2^D) + 1         = 96
/// high below half  = floor((q - 6·GAMMA2) / 2^(D+1))   = 415
/// low above half   = ceil((q + 6·GAMMA2) / 2^(D+1))    = 608
/// high             = ceil((q - 3·GAMMA2) / 2^D) - 1    = 927
/// minimum large    = OMEGA + 1                         = 76
/// ```
///
/// Key generation never produces a weak key: an honest `t1` has about 1280
/// large coefficients (the observed minimum over 500 keys was 1230), and the
/// chance of fewer than 76 is below 2^-800.
///
/// The check is separate from [`verify_bytes`] and [`open`] on purpose.
/// FIPS 204 Algorithm 8 has no key-validity step, and the C2SP/wycheproof
/// vectors require a conformant verifier to accept the all-zero key (tcId 66
/// and 174) and the all-1023 key (tcId 240), both weak under this rule, so
/// the primitive stays as the standard specifies and validation runs once,
/// in [`PublicKey::from_bytes`] and in key generation, the only
/// ways to obtain a [`PublicKey`]. It is exported for callers holding raw
/// bytes. See `.github/wycheproof/README.md`.
///
/// go-qrllib, qrypto.js and wallet.js apply the same rule and are tested
/// against the same vector file (here
/// `crates/qrllib/src/mldsa/testdata/weak_public_key_vectors.json`), so a
/// key is accepted or rejected identically across QRL clients.
pub fn validate_mldsa_public_key(public_key: &[u8]) -> Result<()> {
    if public_key.len() != ML_DSA_87_PUBLIC_KEY_SIZE {
        return Err(QrllibError::InvalidPublicKeySize {
            wallet_type: crate::WalletType::MlDsa87,
            actual: public_key.len(),
            expected: ML_DSA_87_PUBLIC_KEY_SIZE,
        });
    }

    // ML_DSA_87_PUBLIC_KEY_SIZE = ML_DSA_87_CRYPTO_SEED_SIZE + K * POLY_T1_PACKED_BYTES,
    // so public_key[ML_DSA_87_CRYPTO_SEED_SIZE..] is exactly the packed t1.
    if count_large_t1(&public_key[ML_DSA_87_CRYPTO_SEED_SIZE..]) < T1_MIN_LARGE {
        return Err(QrllibError::WeakPublicKey);
    }

    Ok(())
}

/// Returns how many coefficients of the packed `t1` (`K` polynomials of
/// `POLY_T1_PACKED_BYTES` each) are large. Every coefficient is in
/// `[0, 2^10)` after `poly_t1_unpack`. The key is public data, but the
/// accumulation is branch-free like the rest of the module: each range test
/// folds to 0 (in range) or -1 (outside) through the sign bit of the two
/// differences, so the cost does not depend on which coefficients are large.
fn count_large_t1(packed_t1: &[u8]) -> usize {
    let mut poly = Poly::default();
    let mut count = 0_usize;
    for chunk in packed_t1.chunks_exact(POLY_T1_PACKED_BYTES) {
        poly_t1_unpack(&mut poly, chunk);
        for v in poly.coeffs {
            let in_low = ((v - T1_LARGE_LOW) | (T1_LARGE_HIGH_BELOW_HALF - v)) >> 31;
            let in_high = ((v - T1_LARGE_LOW_ABOVE_HALF) | (T1_LARGE_HIGH - v)) >> 31;
            count += ((1 + in_low) | (1 + in_high)) as usize;
        }
    }
    count
}

/// Checks a packed ML-DSA-87 secret key before it is used for signing: the
/// length, then that every coefficient of `s1` and `s2` lies in
/// `[-ETA, ETA]`, returning [`QrllibError::InvalidMlDsaSecretKeyEncoding`]
/// otherwise.
///
/// A packed secret key is `rho || K || tr || s1 || s2 || t0`. The `s1` and
/// `s2` coefficients are stored as 3-bit fields holding `ETA - v`, so
/// `0..=2 * ETA` are the only encodings key generation writes; 5, 6 and 7
/// decode to -3, -4 and -5. `t0` has no invalid encoding (every 13-bit field
/// decodes into the Power2Round range) and `rho`, `K` and `tr` are opaque
/// bytes, so this is the whole of what can be checked without recomputing
/// the public key. An out-of-range `s1` or `s2` breaks the
/// `‖z‖∞ < GAMMA1 − BETA` bound the rejection loop relies on, and with it
/// the zero-knowledge property of the signature.
///
/// Whether `t0` and `tr` are consistent with `rho`, `s1` and `s2` is not
/// checked: an inconsistent key passes and signs (more slowly at the extremes
/// of `t0`, where the per-attempt acceptance drops from about 0.25 to about
/// 0.09 because more attempts exceed `OMEGA` hints; the bounded attempt loop
/// turns any key that rejects every attempt into
/// [`QrllibError::RejectionBudgetExceeded`] rather than a spin). A wrong `tr`
/// changes the challenge, so no such signature verifies under the key's own
/// public half; a wrong `t0` only changes the hints, so a small change leaves
/// most signatures valid and a large one leaves none. A caller importing raw
/// secret-key bytes from an untrusted source should check a signature against
/// the expected public key (go-qrllib `ValidateSecretKey` docs).
///
/// Every signing path applies the same check after unpacking the key. Keys
/// from [`MlDsa87`] always pass; this is for callers holding raw secret-key
/// bytes, such as [`sign_with_secret_key`] (go-qrllib `ValidateSecretKey`,
/// qrypto.js `validateSecretKey`).
pub fn validate_mldsa_secret_key(secret_key: &[u8]) -> Result<()> {
    if secret_key.len() != ML_DSA_87_SECRET_KEY_SIZE {
        return Err(QrllibError::InvalidMlDsaSecretKeySize(
            secret_key.len(),
            ML_DSA_87_SECRET_KEY_SIZE,
        ));
    }

    let mut s1 = PolyVecL::default();
    let mut s2 = PolyVecK::default();
    let mut offset = 2 * ML_DSA_87_CRYPTO_SEED_SIZE + TR_BYTES;
    for poly in s1.vec.iter_mut().chain(s2.vec.iter_mut()) {
        poly_eta_unpack(poly, &secret_key[offset..offset + POLY_ETA_PACKED_BYTES]);
        offset += POLY_ETA_PACKED_BYTES;
    }
    let in_range = secret_key_vecs_in_range(&s1, &s2);
    zero_poly_vec_l(&mut s1);
    zero_poly_vec_k(&mut s2);
    if in_range { Ok(()) } else { Err(QrllibError::InvalidMlDsaSecretKeyEncoding) }
}

/// Reports whether every coefficient of `s1` and `s2` lies in `[-ETA, ETA]`.
/// Branch-free like the rest of the module: `(v + ETA) | (ETA - v)` is
/// negative exactly when `v` is out of range, and the sign bits are OR-ed so
/// the scan never stops early.
fn secret_key_vecs_in_range(s1: &PolyVecL, s2: &PolyVecK) -> bool {
    let mut bad = 0_i32;
    for poly in s1.vec.iter().chain(s2.vec.iter()) {
        for v in poly.coeffs {
            bad |= (v + ETA) | (ETA - v);
        }
    }
    bad >= 0
}

/// Verifies a detached ML-DSA-87 `signature` over `message` under `context`
/// (FIPS 204 Algorithm 8, with the `0x00 || len(ctx) || ctx` domain prefix).
///
/// `public_key` is a validated [`PublicKey`]. Key validation happens in
/// [`PublicKey::from_bytes`] / key generation, never here, so the primitive
/// stays a conformant FIPS 204 implementation. Raw key bytes are no longer
/// accepted; decode them with [`PublicKey::from_bytes`] first.
///
/// Returns `Ok(false)` for a signature that does not verify, and `Err` for a
/// wrong-length signature or an over-long context.
pub fn verify_bytes(
    context: &[u8],
    message: &[u8],
    signature: &[u8],
    public_key: &PublicKey,
) -> Result<bool> {
    if signature.len() != ML_DSA_87_SIGNATURE_SIZE {
        return Err(QrllibError::InvalidSignatureSize(signature.len(), ML_DSA_87_SIGNATURE_SIZE));
    }

    let mut signature_bytes = [0_u8; ML_DSA_87_SIGNATURE_SIZE];
    signature_bytes.copy_from_slice(signature);
    crypto_sign_verify_mldsa(&signature_bytes, context, message, &public_key.packed)
}

/// Verifies an attached `signature || message` byte string under `context`
/// and returns the message on success; `Ok(None)` if the input is shorter
/// than a signature or the signature does not verify.
///
/// `public_key` is a validated [`PublicKey`] (see [`verify_bytes`]); raw key
/// bytes are no longer accepted.
pub fn open(
    context: &[u8],
    signature_message: &[u8],
    public_key: &PublicKey,
) -> Result<Option<Vec<u8>>> {
    if signature_message.len() < ML_DSA_87_SIGNATURE_SIZE {
        return Ok(None);
    }
    crypto_sign_open_mldsa(signature_message, context, &public_key.packed)
}

/// Sign `message` under `context` using FIPS 204 §3.4 **hedged**
/// signing — a fresh 32-byte random value is drawn from the system RNG
/// on every call, so two signs with the same `(secret_key, context,
/// message)` produce distinct signatures (both verify under the same
/// public key). This is the FIPS-recommended mode (TOB-QRLLIB-6) and
/// the default for the [`MlDsa87::sign`] high-level method.
///
/// For protocols that require deterministic signatures (RANDAO-style
/// verifiable beacon contributions, test-vector reproduction) use
/// [`sign_with_secret_key_deterministic`].
pub fn sign_with_secret_key(
    context: &[u8],
    message: &[u8],
    secret_key: &[u8],
) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
    sign_with_secret_key_modal(context, message, secret_key, true)
}

/// FIPS 204 §3.4 **deterministic-mode** counterpart to
/// [`sign_with_secret_key`] — the per-signature random value is fixed
/// at 32 zero bytes, so two signs with the same `(secret_key, context,
/// message)` produce byte-identical signatures.
///
/// **Use this only when the deterministic property is itself a security
/// or protocol requirement** (RANDAO-style verifiable beacon
/// contributions, ACVP/KAT vector reproduction). For all other use
/// cases prefer [`sign_with_secret_key`], which is hedged by default
/// and provides additional resistance to side-channel and
/// fault-injection attacks (TOB-QRLLIB-6).
pub fn sign_with_secret_key_deterministic(
    context: &[u8],
    message: &[u8],
    secret_key: &[u8],
) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
    sign_with_secret_key_modal(context, message, secret_key, false)
}

fn sign_with_secret_key_modal(
    context: &[u8],
    message: &[u8],
    secret_key: &[u8],
    randomized: bool,
) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
    validate_mldsa_secret_key(secret_key)?;
    let mut any_nonzero = 0_u8;
    for byte in secret_key.iter() {
        any_nonzero |= byte;
    }
    if any_nonzero == 0 {
        return Err(QrllibError::MlDsaSecretKeyZeroized);
    }

    let mut secret_key_bytes = [0_u8; ML_DSA_87_SECRET_KEY_SIZE];
    secret_key_bytes.copy_from_slice(secret_key);
    let mut signature = [0_u8; ML_DSA_87_SIGNATURE_SIZE];
    crypto_sign_signature(&mut signature, context, message, &secret_key_bytes, randomized)?;
    Ok(signature)
}

impl MlDsa87 {
    /// Generates a fresh keypair from the system RNG. Upholds the
    /// [`PublicKey`] validation invariant exactly as [`MlDsa87::from_seed`].
    pub fn generate() -> Result<Self> {
        let mut seed = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
        getrandom::getrandom(&mut seed)?;
        Self::from_seed(seed)
    }

    /// Derives the keypair from a 32-byte crypto seed (FIPS 204 Algorithm 6).
    ///
    /// Upholds the [`PublicKey`] validation invariant at generation time: the
    /// derived public key is passed through [`validate_mldsa_public_key`], and
    /// a weak outcome (probability below 2^-800; an honest key has about 1280
    /// large `t1` coefficients against the 76 required) is returned as
    /// [`QrllibError::WeakPublicKey`] instead of a usable signer.
    pub fn from_seed(seed: [u8; ML_DSA_87_CRYPTO_SEED_SIZE]) -> Result<Self> {
        let mut public_key = [0_u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        let mut secret_key = [0_u8; ML_DSA_87_SECRET_KEY_SIZE];
        crypto_sign_keypair(&seed, &mut public_key, &mut secret_key);

        // Build the signer first so that, if the invariant check below rejects
        // the keypair, `Drop` zeroizes the secret key and seed on the way out.
        let signer = Self { public_key, secret_key, seed };
        // A correctly sized key can only fail validation by being weak.
        // Coverage: a weak key from key generation is a below-2^-800 event
        // with no deterministic trigger (no seed producing one is known, and
        // none can be searched for). The branch is retained so the
        // `PublicKey` invariant holds by construction rather than by
        // probability.
        if validate_mldsa_public_key(&signer.public_key).is_err() {
            //coverage:ignore reason=statistically-unreachable
            return Err(QrllibError::WeakPublicKey);
        }
        Ok(signer)
    }

    pub fn from_hex_seed(value: &str) -> Result<Self> {
        let value = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
        // Map the decode failure to the sanitized sentinel rather than
        // propagating `hex::FromHexError`, whose Display echoes the offending
        // input character — the input is secret seed material (06-2026 audit fix).
        // The decoded buffer is secret seed material and is wiped on drop,
        // on the error paths too.
        let seed = crate::seed::decode_hex_secret(value)?;
        if seed.len() != ML_DSA_87_CRYPTO_SEED_SIZE {
            return Err(QrllibError::InvalidMlDsaSeedSize(seed.len(), ML_DSA_87_CRYPTO_SEED_SIZE));
        }

        let mut seed_bytes = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
        seed_bytes.copy_from_slice(&seed);
        Self::from_seed(seed_bytes)
    }

    /// Returns the keypair's validated [`PublicKey`]. Key generation upholds
    /// the validation invariant, so this cannot fail.
    pub fn public_key(&self) -> PublicKey {
        PublicKey { packed: self.public_key }
    }

    /// Returns the packed public-key bytes (`rho || t1`). Use
    /// [`MlDsa87::public_key`] when the key is going to be verified against;
    /// this accessor is for serialisation and address derivation.
    pub fn public_key_bytes(&self) -> [u8; ML_DSA_87_PUBLIC_KEY_SIZE] {
        self.public_key
    }

    /// Returns a zeroizing copy of the packed secret key. The returned value
    /// drops-clear on scope exit without requiring the caller to call
    /// `.zeroize()` explicitly.
    pub fn secret_key_bytes(&self) -> Zeroizing<[u8; ML_DSA_87_SECRET_KEY_SIZE]> {
        Zeroizing::new(self.secret_key)
    }

    /// Returns a zeroizing copy of the 32-byte ML-DSA crypto seed.
    pub fn seed(&self) -> Zeroizing<[u8; ML_DSA_87_CRYPTO_SEED_SIZE]> {
        Zeroizing::new(self.seed)
    }

    pub fn hex_seed(&self) -> String {
        format!("0x{}", hex::encode(self.seed))
    }

    /// Produce a detached ML-DSA-87 signature using FIPS 204 §3.4
    /// **hedged** signing — fresh `crypto/rand` randomness mixes into
    /// the per-signature value on every call, so two signs over the
    /// same `(context, message)` under the same key produce distinct
    /// signatures, both of which verify under the same public key.
    /// Verification is unchanged (TOB-QRLLIB-6).
    ///
    /// For protocols that require deterministic signatures (RANDAO,
    /// vector reproduction) use [`MlDsa87::sign_deterministic`].
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
        sign_with_secret_key(context, message, &self.secret_key)
    }

    /// FIPS 204 §3.4 **deterministic-mode** counterpart to
    /// [`MlDsa87::sign`]. Two `sign_deterministic` calls with the same
    /// `(context, message)` under the same key produce byte-identical
    /// signatures (`rnd = 32 zero bytes`).
    ///
    /// **Use this only when the deterministic property is itself a
    /// security or protocol requirement.** For general-purpose signing
    /// prefer [`MlDsa87::sign`], which is hedged by default per
    /// FIPS 204 §3.4 and provides additional resistance to
    /// side-channel and fault-injection attacks (TOB-QRLLIB-6).
    pub fn sign_deterministic(
        &self,
        context: &[u8],
        message: &[u8],
    ) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
        sign_with_secret_key_deterministic(context, message, &self.secret_key)
    }

    /// Attached-signature form of [`MlDsa87::sign`]. Returns
    /// `signature || message` as a single byte string. Hedged by
    /// default (TOB-QRLLIB-6).
    pub fn sign_attached(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        crypto_sign_mldsa(message, context, &self.secret_key, true)
    }

    /// FIPS 204 §3.4 deterministic-mode counterpart to
    /// [`MlDsa87::sign_attached`]. Same caveats as
    /// [`MlDsa87::sign_deterministic`].
    pub fn sign_attached_deterministic(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        crypto_sign_mldsa(message, context, &self.secret_key, false)
    }

    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &[u8; ML_DSA_87_SIGNATURE_SIZE],
    ) -> Result<bool> {
        crypto_sign_verify_mldsa(signature, context, message, &self.public_key)
    }

    pub fn zeroize(&mut self) {
        self.secret_key.zeroize();
        self.seed.zeroize();
    }
}

impl Drop for MlDsa87 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn shake256(output: &mut [u8], input: &[u8]) {
    let mut state = Shake256::default();
    state.update(input);
    let mut reader = state.finalize_xof();
    reader.read(output);
}

fn shake256_many(output: &mut [u8], inputs: &[&[u8]]) {
    let mut state = Shake256::default();
    for input in inputs {
        state.update(input);
    }
    let mut reader = state.finalize_xof();
    reader.read(output);
}

// Defensive length guard never fires when called from ML-DSA internals
// (both operands are compile-time-sized arrays). Semantics verified via
// higher-level signature-verify tests that exercise equal / mismatched bytes.
//coverage:ignore start reason=defensively-unreachable
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut diff = 0_u8;
    for (lhs, rhs) in left.iter().zip(right) {
        diff |= lhs ^ rhs;
    }

    diff == 0
}
//coverage:ignore end

fn context_prefix(context: &[u8]) -> Result<Vec<u8>> {
    if context.len() > 255 {
        return Err(QrllibError::InvalidMlDsaContextSize(context.len(), 255));
    }

    let mut prefix = Vec::with_capacity(context.len() + 2);
    prefix.push(0);
    prefix.push(context.len() as u8);
    prefix.extend_from_slice(context);
    Ok(prefix)
}

fn zero_poly(poly: &mut Poly) {
    poly.coeffs.zeroize();
}

fn zero_poly_vec_l(vector: &mut PolyVecL) {
    for poly in &mut vector.vec {
        zero_poly(poly);
    }
}

fn zero_poly_vec_k(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        zero_poly(poly);
    }
}

fn poly_c_add_q(poly: &mut Poly) {
    for coefficient in &mut poly.coeffs {
        *coefficient = c_add_q(*coefficient);
    }
}

fn poly_reduce(poly: &mut Poly) {
    for coefficient in &mut poly.coeffs {
        *coefficient = reduce32(*coefficient);
    }
}

fn poly_add(out: &mut Poly, left: &Poly, right: &Poly) {
    for index in 0..N {
        out.coeffs[index] = left.coeffs[index].wrapping_add(right.coeffs[index]);
    }
}

fn poly_sub(out: &mut Poly, left: &Poly, right: &Poly) {
    for index in 0..N {
        out.coeffs[index] = left.coeffs[index].wrapping_sub(right.coeffs[index]);
    }
}

fn poly_shift_l(poly: &mut Poly) {
    for coefficient in &mut poly.coeffs {
        *coefficient = coefficient.wrapping_shl(D as u32);
    }
}

fn poly_ntt(poly: &mut Poly) {
    ntt(&mut poly.coeffs);
}

fn poly_inv_ntt_to_mont(poly: &mut Poly) {
    inv_ntt_to_mont(&mut poly.coeffs);
}

fn poly_point_wise_montgomery(out: &mut Poly, left: &Poly, right: &Poly) {
    for index in 0..N {
        out.coeffs[index] =
            montgomery_reduce(i64::from(left.coeffs[index]) * i64::from(right.coeffs[index]));
    }
}

fn poly_power2_round(high: &mut Poly, low: &mut Poly, input: &Poly) {
    for index in 0..N {
        high.coeffs[index] = power2_round(&mut low.coeffs[index], input.coeffs[index]);
    }
}

fn poly_decompose(high: &mut Poly, low: &mut Poly, input: &Poly) {
    for index in 0..N {
        high.coeffs[index] = decompose(&mut low.coeffs[index], input.coeffs[index]);
    }
}

fn poly_make_hint(hints: &mut Poly, low: &Poly, high: &Poly) -> usize {
    let mut sum = 0_usize;
    for index in 0..N {
        hints.coeffs[index] = make_hint(low.coeffs[index], high.coeffs[index]) as i32;
        sum += hints.coeffs[index] as usize;
    }
    sum
}

fn poly_use_hint(out: &mut Poly, input: &Poly, hints: &Poly) {
    for index in 0..N {
        out.coeffs[index] = use_hint(input.coeffs[index], hints.coeffs[index]);
    }
}

// Bound guard is dead with current callers (all pass compile-time bounds
// within the reference-implementation range) but kept for parity with the
// upstream C / Go implementations. Norm-check semantics are measured
// indirectly via sign/verify round-trip tests.
/// Reference `poly_chk_norm`: 1 if any coefficient of `poly` has absolute
/// value at least `bound` (or `bound` exceeds (q-1)/8), else 0, computed
/// without data-dependent branches.
//coverage:ignore start reason=defensively-unreachable
fn poly_chk_norm(poly: &Poly, bound: i32) -> i32 {
    if bound > (Q - 1) / 8 {
        return 1;
    }

    let mut violation = 0_i32;
    for coefficient in poly.coeffs {
        // |coef| via branchless sign extension (TOB-QRLLIB-9): the absolute
        // value is computed without a data-dependent branch so the norm
        // check carries no timing dependence on the coefficient's sign.
        let sign = coefficient >> 31;
        let absolute = coefficient.wrapping_sub((sign & 2).wrapping_mul(coefficient));
        violation |= bound.wrapping_sub(1).wrapping_sub(absolute) >> 31;
    }

    ((violation as u32) >> 31) as i32
}
//coverage:ignore end

/// Samples `poly` uniformly from the SHAKE128 stream of `seed || nonce`, as
/// the reference `poly_uniform` and FIPS 204 Algorithm 30 (RejNTTPoly) do.
fn poly_uniform(poly: &mut Poly, seed: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE], nonce: u16) {
    let mut state = Shake128::default();
    state.update(seed);
    state.update(&nonce.to_le_bytes());
    let mut reader = state.finalize_xof();
    poly_uniform_from_xof(poly, |buffer| reader.read(buffer));
}

/// Runs the rejection sampling of the reference `poly_uniform` over an
/// arbitrary byte stream (`squeeze` fills its argument with the next bytes),
/// so that tests can drive the refill path, which no real seed reaches in
/// practice: it needs at least 25 rejected candidates among the first 280,
/// where 0.27 are expected, a 2^-132 event per polynomial.
///
/// The first read takes exactly `POLY_UNIFORM_N_BLOCKS` blocks of the stream,
/// as the reference squeezes them. The two spare bytes of the buffer only hold
/// a leftover carry on refills; reading them on the first pass would shift
/// every later read of the stream by two bytes relative to the reference and
/// to FIPS 204, which takes three bytes at a time from one continuous stream
/// (go-qrllib `polyUniformFromXOF`).
fn poly_uniform_from_xof(poly: &mut Poly, mut squeeze: impl FnMut(&mut [u8])) {
    let mut buffer = [0_u8; POLY_UNIFORM_N_BLOCKS * STREAM128_BLOCK_BYTES + 2];
    let mut buffer_len = POLY_UNIFORM_N_BLOCKS * STREAM128_BLOCK_BYTES;
    squeeze(&mut buffer[..buffer_len]);

    let mut ctr = rej_uniform(&mut poly.coeffs, &buffer[..buffer_len]);
    while ctr < N {
        // Five blocks (840 bytes) and one block (168 bytes) are multiples of
        // 3, so `off` is always 0 for these parameters; the carry mirrors the
        // reference poly_uniform.
        let off = buffer_len % 3;
        buffer.copy_within(buffer_len - off..buffer_len, 0);
        squeeze(&mut buffer[off..off + STREAM128_BLOCK_BYTES]);
        buffer_len = STREAM128_BLOCK_BYTES + off;
        ctr += rej_uniform(&mut poly.coeffs[ctr..], &buffer[..buffer_len]);
    }
}

fn rej_uniform(coefficients: &mut [i32], buffer: &[u8]) -> usize {
    let mut ctr = 0_usize;
    let mut pos = 0_usize;

    while ctr < coefficients.len() && pos + 3 <= buffer.len() {
        let mut t = u32::from(buffer[pos]);
        t |= u32::from(buffer[pos + 1]) << 8;
        t |= u32::from(buffer[pos + 2]) << 16;
        t &= 0x7f_ffff;
        pos += 3;

        if t < Q as u32 {
            coefficients[ctr] = t as i32;
            ctr += 1;
        }
    }

    ctr
}

fn rej_eta(coefficients: &mut [i32], buffer: &[u8]) -> usize {
    let mut ctr = 0_usize;
    let mut pos = 0_usize;

    while ctr < coefficients.len() && pos < buffer.len() {
        let mut t0 = u32::from(buffer[pos] & 0x0f);
        let mut t1 = u32::from(buffer[pos] >> 4);
        pos += 1;

        if t0 < 15 {
            t0 -= ((205 * t0) >> 10) * 5;
            coefficients[ctr] = ETA - t0 as i32;
            ctr += 1;
        }

        if t1 < 15 && ctr < coefficients.len() {
            t1 -= ((205 * t1) >> 10) * 5;
            coefficients[ctr] = ETA - t1 as i32;
            ctr += 1;
        }
    }

    ctr
}

fn poly_uniform_eta(poly: &mut Poly, seed: &[u8; CRH_BYTES], nonce: u16) {
    let mut buffer = [0_u8; POLY_UNIFORM_ETA_N_BLOCKS * STREAM256_BLOCK_BYTES];
    let mut state = Shake256::default();
    state.update(seed);
    state.update(&nonce.to_le_bytes());
    let mut reader = state.finalize_xof();
    reader.read(&mut buffer);

    let mut ctr = rej_eta(&mut poly.coeffs, &buffer);
    while ctr < N {
        reader.read(&mut buffer[..STREAM256_BLOCK_BYTES]);
        ctr += rej_eta(&mut poly.coeffs[ctr..], &buffer[..STREAM256_BLOCK_BYTES]);
    }
}

fn poly_uniform_gamma1(poly: &mut Poly, seed: &[u8; CRH_BYTES], nonce: u16) {
    let mut buffer = [0_u8; POLY_UNIFORM_GAMMA1_N_BLOCKS * STREAM256_BLOCK_BYTES];
    let mut state = Shake256::default();
    state.update(seed);
    state.update(&nonce.to_le_bytes());
    let mut reader = state.finalize_xof();
    reader.read(&mut buffer);
    poly_z_unpack(poly, &buffer);
}

fn poly_challenge(challenge: &mut Poly, seed: &[u8; C_TILDE_BYTES]) {
    let mut buffer = [0_u8; SHAKE256_RATE];
    let mut state = Shake256::default();
    state.update(seed);
    let mut reader = state.finalize_xof();
    reader.read(&mut buffer);

    let mut signs = 0_u64;
    for (index, byte) in buffer.iter().take(8).enumerate() {
        signs |= u64::from(*byte) << (8 * index);
    }

    challenge.coeffs.fill(0);
    let mut pos = 8_usize;
    // Coverage: the `pos >= SHAKE256_RATE` refill arm is probabilistic — it
    // only fires when the Shake256 rate boundary is crossed during rejection
    // sampling for TAU challenge coefficients. Test seeds do not trigger it.
    for index in (N - TAU)..N {
        let selected = loop {
            //coverage:ignore start reason=statistically-unreachable
            if pos >= SHAKE256_RATE {
                reader.read(&mut buffer);
                pos = 0;
            }
            //coverage:ignore end

            let byte = usize::from(buffer[pos]);
            pos += 1;
            if byte <= index {
                break byte;
            }
        };

        challenge.coeffs[index] = challenge.coeffs[selected];
        challenge.coeffs[selected] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

fn poly_eta_pack(output: &mut [u8], poly: &Poly) {
    let mut t = [0_u8; 8];

    for index in 0..(N / 8) {
        for (inner, value) in t.iter_mut().enumerate() {
            *value = (ETA - poly.coeffs[8 * index + inner]) as u8;
        }

        output[3 * index] = t[0] | (t[1] << 3) | (t[2] << 6);
        output[3 * index + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
        output[3 * index + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
    }
}

fn poly_eta_unpack(output: &mut Poly, input: &[u8]) {
    for index in 0..(N / 8) {
        output.coeffs[8 * index] = ETA - i32::from((input[3 * index]) & 7);
        output.coeffs[8 * index + 1] = ETA - i32::from((input[3 * index] >> 3) & 7);
        output.coeffs[8 * index + 2] =
            ETA - i32::from(((input[3 * index] >> 6) | (input[3 * index + 1] << 2)) & 7);
        output.coeffs[8 * index + 3] = ETA - i32::from((input[3 * index + 1] >> 1) & 7);
        output.coeffs[8 * index + 4] = ETA - i32::from((input[3 * index + 1] >> 4) & 7);
        output.coeffs[8 * index + 5] =
            ETA - i32::from(((input[3 * index + 1] >> 7) | (input[3 * index + 2] << 1)) & 7);
        output.coeffs[8 * index + 6] = ETA - i32::from((input[3 * index + 2] >> 2) & 7);
        output.coeffs[8 * index + 7] = ETA - i32::from((input[3 * index + 2] >> 5) & 7);
    }
}

fn poly_t1_pack(output: &mut [u8], poly: &Poly) {
    for index in 0..(N / 4) {
        let c0 = poly.coeffs[4 * index] as u32;
        let c1 = poly.coeffs[4 * index + 1] as u32;
        let c2 = poly.coeffs[4 * index + 2] as u32;
        let c3 = poly.coeffs[4 * index + 3] as u32;

        output[5 * index] = c0 as u8;
        output[5 * index + 1] = ((c0 >> 8) | (c1 << 2)) as u8;
        output[5 * index + 2] = ((c1 >> 6) | (c2 << 4)) as u8;
        output[5 * index + 3] = ((c2 >> 4) | (c3 << 6)) as u8;
        output[5 * index + 4] = (c3 >> 2) as u8;
    }
}

fn poly_t1_unpack(output: &mut Poly, input: &[u8]) {
    for index in 0..(N / 4) {
        output.coeffs[4 * index] =
            ((u32::from(input[5 * index]) | (u32::from(input[5 * index + 1]) << 8)) & 0x3ff) as i32;
        output.coeffs[4 * index + 1] = ((u32::from(input[5 * index + 1] >> 2)
            | (u32::from(input[5 * index + 2]) << 6))
            & 0x3ff) as i32;
        output.coeffs[4 * index + 2] = ((u32::from(input[5 * index + 2] >> 4)
            | (u32::from(input[5 * index + 3]) << 4))
            & 0x3ff) as i32;
        output.coeffs[4 * index + 3] = ((u32::from(input[5 * index + 3] >> 6)
            | (u32::from(input[5 * index + 4]) << 2))
            & 0x3ff) as i32;
    }
}

fn poly_t0_pack(output: &mut [u8], poly: &Poly) {
    let mut t = [0_u32; 8];

    for index in 0..(N / 8) {
        for (inner, value) in t.iter_mut().enumerate() {
            *value = ((1 << (D - 1)) - poly.coeffs[8 * index + inner]) as u32;
        }

        output[13 * index] = t[0] as u8;
        output[13 * index + 1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
        output[13 * index + 2] = (t[1] >> 3) as u8;
        output[13 * index + 3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
        output[13 * index + 4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
        output[13 * index + 5] = (t[3] >> 1) as u8;
        output[13 * index + 6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
        output[13 * index + 7] = (t[4] >> 4) as u8;
        output[13 * index + 8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
        output[13 * index + 9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
        output[13 * index + 10] = (t[6] >> 2) as u8;
        output[13 * index + 11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
        output[13 * index + 12] = (t[7] >> 5) as u8;
    }
}

fn poly_t0_unpack(output: &mut Poly, input: &[u8]) {
    for index in 0..(N / 8) {
        output.coeffs[8 * index] = (u32::from(input[13 * index])
            | (u32::from(input[13 * index + 1]) << 8)) as i32
            & 0x1fff;

        output.coeffs[8 * index + 1] = (u32::from(input[13 * index + 1] >> 5)
            | (u32::from(input[13 * index + 2]) << 3)
            | (u32::from(input[13 * index + 3]) << 11))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 2] = (u32::from(input[13 * index + 3] >> 2)
            | (u32::from(input[13 * index + 4]) << 6))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 3] = (u32::from(input[13 * index + 4] >> 7)
            | (u32::from(input[13 * index + 5]) << 1)
            | (u32::from(input[13 * index + 6]) << 9))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 4] = (u32::from(input[13 * index + 6] >> 4)
            | (u32::from(input[13 * index + 7]) << 4)
            | (u32::from(input[13 * index + 8]) << 12))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 5] = (u32::from(input[13 * index + 8] >> 1)
            | (u32::from(input[13 * index + 9]) << 7))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 6] = (u32::from(input[13 * index + 9] >> 6)
            | (u32::from(input[13 * index + 10]) << 2)
            | (u32::from(input[13 * index + 11]) << 10))
            as i32
            & 0x1fff;

        output.coeffs[8 * index + 7] = (u32::from(input[13 * index + 11] >> 3)
            | (u32::from(input[13 * index + 12]) << 5))
            as i32
            & 0x1fff;

        for inner in 0..8 {
            output.coeffs[8 * index + inner] = (1 << (D - 1)) - output.coeffs[8 * index + inner];
        }
    }
}

fn poly_z_pack(output: &mut [u8], poly: &Poly) {
    for index in 0..(N / 2) {
        let t0 = (GAMMA1 - poly.coeffs[2 * index]) as u32;
        let t1 = (GAMMA1 - poly.coeffs[2 * index + 1]) as u32;

        output[5 * index] = t0 as u8;
        output[5 * index + 1] = (t0 >> 8) as u8;
        output[5 * index + 2] = ((t0 >> 16) | (t1 << 4)) as u8;
        output[5 * index + 3] = (t1 >> 4) as u8;
        output[5 * index + 4] = (t1 >> 12) as u8;
    }
}

fn poly_z_unpack(output: &mut Poly, input: &[u8]) {
    for index in 0..(N / 2) {
        output.coeffs[2 * index] = (u32::from(input[5 * index])
            | (u32::from(input[5 * index + 1]) << 8)
            | (u32::from(input[5 * index + 2]) << 16)) as i32
            & 0x0f_ffff;

        output.coeffs[2 * index + 1] = (u32::from(input[5 * index + 2] >> 4)
            | (u32::from(input[5 * index + 3]) << 4)
            | (u32::from(input[5 * index + 4]) << 12))
            as i32;

        output.coeffs[2 * index] = GAMMA1 - output.coeffs[2 * index];
        output.coeffs[2 * index + 1] = GAMMA1 - output.coeffs[2 * index + 1];
    }
}

fn poly_w1_pack(output: &mut [u8], poly: &Poly) {
    for (index, byte) in output.iter_mut().enumerate().take(N / 2) {
        *byte = poly.coeffs[2 * index] as u8 | ((poly.coeffs[2 * index + 1] as u8) << 4);
    }
}

fn poly_vec_l_uniform_gamma1(vector: &mut PolyVecL, seed: &[u8; CRH_BYTES], nonce: u16) {
    for index in 0..L {
        poly_uniform_gamma1(
            &mut vector.vec[index],
            seed,
            (L as u16).wrapping_mul(nonce).wrapping_add(index as u16),
        );
    }
}

fn poly_vec_l_reduce(vector: &mut PolyVecL) {
    for poly in &mut vector.vec {
        poly_reduce(poly);
    }
}

fn poly_vec_l_add(out: &mut PolyVecL, left: &PolyVecL, right: &PolyVecL) {
    for index in 0..L {
        poly_add(&mut out.vec[index], &left.vec[index], &right.vec[index]);
    }
}

fn poly_vec_l_ntt(vector: &mut PolyVecL) {
    for poly in &mut vector.vec {
        poly_ntt(poly);
    }
}

fn poly_vec_l_inv_ntt_to_mont(vector: &mut PolyVecL) {
    for poly in &mut vector.vec {
        poly_inv_ntt_to_mont(poly);
    }
}

fn poly_vec_l_point_wise_poly_montgomery(out: &mut PolyVecL, poly: &Poly, vector: &PolyVecL) {
    for index in 0..L {
        poly_point_wise_montgomery(&mut out.vec[index], poly, &vector.vec[index]);
    }
}

fn poly_vec_matrix_expand(matrix: &mut [PolyVecL; K], rho: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE]) {
    for (row_index, row) in matrix.iter_mut().enumerate() {
        for column_index in 0..L {
            poly_uniform(
                &mut row.vec[column_index],
                rho,
                ((row_index as u16) << 8).wrapping_add(column_index as u16),
            );
        }
    }
}

fn poly_vec_l_chk_norm(vector: &PolyVecL, bound: i32) -> i32 {
    for poly in &vector.vec {
        if poly_chk_norm(poly, bound) != 0 {
            return 1;
        }
    }

    0
}

fn poly_vec_k_add(out: &mut PolyVecK, left: &PolyVecK, right: &PolyVecK) {
    for index in 0..K {
        poly_add(&mut out.vec[index], &left.vec[index], &right.vec[index]);
    }
}

fn poly_vec_k_sub(out: &mut PolyVecK, left: &PolyVecK, right: &PolyVecK) {
    for index in 0..K {
        poly_sub(&mut out.vec[index], &left.vec[index], &right.vec[index]);
    }
}

fn poly_vec_k_shift_l(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        poly_shift_l(poly);
    }
}

fn poly_vec_k_ntt(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        poly_ntt(poly);
    }
}

fn poly_vec_k_inv_ntt_to_mont(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        poly_inv_ntt_to_mont(poly);
    }
}

fn poly_vec_k_point_wise_poly_montgomery(out: &mut PolyVecK, poly: &Poly, vector: &PolyVecK) {
    for index in 0..K {
        poly_point_wise_montgomery(&mut out.vec[index], poly, &vector.vec[index]);
    }
}

fn poly_vec_k_chk_norm(vector: &PolyVecK, bound: i32) -> i32 {
    for poly in &vector.vec {
        if poly_chk_norm(poly, bound) != 0 {
            return 1;
        }
    }

    0
}

fn poly_vec_k_power2_round(high: &mut PolyVecK, low: &mut PolyVecK, input: &PolyVecK) {
    for index in 0..K {
        poly_power2_round(&mut high.vec[index], &mut low.vec[index], &input.vec[index]);
    }
}

fn poly_vec_k_decompose(high: &mut PolyVecK, low: &mut PolyVecK, input: &PolyVecK) {
    for index in 0..K {
        poly_decompose(&mut high.vec[index], &mut low.vec[index], &input.vec[index]);
    }
}

fn poly_vec_k_make_hint(hints: &mut PolyVecK, low: &PolyVecK, high: &PolyVecK) -> usize {
    let mut sum = 0_usize;
    for index in 0..K {
        sum += poly_make_hint(&mut hints.vec[index], &low.vec[index], &high.vec[index]);
    }
    sum
}

fn poly_vec_k_use_hint(out: &mut PolyVecK, input: &PolyVecK, hints: &PolyVecK) {
    for index in 0..K {
        poly_use_hint(&mut out.vec[index], &input.vec[index], &hints.vec[index]);
    }
}

fn poly_vec_l_point_wise_acc_montgomery(out: &mut Poly, left: &PolyVecL, right: &PolyVecL) {
    let mut temporary = Poly::default();
    poly_point_wise_montgomery(out, &left.vec[0], &right.vec[0]);
    for index in 1..L {
        poly_point_wise_montgomery(&mut temporary, &left.vec[index], &right.vec[index]);
        let current = *out;
        poly_add(out, &current, &temporary);
    }
}

fn poly_vec_matrix_point_wise_montgomery(
    out: &mut PolyVecK,
    matrix: &[PolyVecL; K],
    vector: &PolyVecL,
) {
    for (index, row) in matrix.iter().enumerate().take(K) {
        poly_vec_l_point_wise_acc_montgomery(&mut out.vec[index], row, vector);
    }
}

fn poly_vec_l_uniform_eta(vector: &mut PolyVecL, seed: &[u8; CRH_BYTES], mut nonce: u16) {
    for poly in &mut vector.vec {
        poly_uniform_eta(poly, seed, nonce);
        nonce = nonce.wrapping_add(1);
    }
}

fn poly_vec_k_uniform_eta(vector: &mut PolyVecK, seed: &[u8; CRH_BYTES], mut nonce: u16) {
    for poly in &mut vector.vec {
        poly_uniform_eta(poly, seed, nonce);
        nonce = nonce.wrapping_add(1);
    }
}

fn poly_vec_k_reduce(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        poly_reduce(poly);
    }
}

fn poly_vec_k_cadd_q(vector: &mut PolyVecK) {
    for poly in &mut vector.vec {
        poly_c_add_q(poly);
    }
}

fn poly_vec_k_pack_w1(output: &mut [u8; K * POLY_W1_PACKED_BYTES], input: &PolyVecK) {
    for index in 0..K {
        poly_w1_pack(
            &mut output[index * POLY_W1_PACKED_BYTES..(index + 1) * POLY_W1_PACKED_BYTES],
            &input.vec[index],
        );
    }
}

fn pack_pk(
    public_key: &mut [u8; ML_DSA_87_PUBLIC_KEY_SIZE],
    rho: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    t1: &PolyVecK,
) {
    public_key[..ML_DSA_87_CRYPTO_SEED_SIZE].copy_from_slice(rho);
    let mut offset = ML_DSA_87_CRYPTO_SEED_SIZE;
    for poly in &t1.vec {
        poly_t1_pack(&mut public_key[offset..offset + POLY_T1_PACKED_BYTES], poly);
        offset += POLY_T1_PACKED_BYTES;
    }
}

fn unpack_pk(
    rho: &mut [u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    t1: &mut PolyVecK,
    public_key: &[u8; ML_DSA_87_PUBLIC_KEY_SIZE],
) {
    rho.copy_from_slice(&public_key[..ML_DSA_87_CRYPTO_SEED_SIZE]);
    let mut offset = ML_DSA_87_CRYPTO_SEED_SIZE;
    for poly in &mut t1.vec {
        poly_t1_unpack(poly, &public_key[offset..offset + POLY_T1_PACKED_BYTES]);
        offset += POLY_T1_PACKED_BYTES;
    }
}

fn pack_sk(
    secret_key: &mut [u8; ML_DSA_87_SECRET_KEY_SIZE],
    rho: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    tr: &[u8; TR_BYTES],
    key: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    t0: &PolyVecK,
    s1: &PolyVecL,
    s2: &PolyVecK,
) {
    secret_key[..ML_DSA_87_CRYPTO_SEED_SIZE].copy_from_slice(rho);
    secret_key[ML_DSA_87_CRYPTO_SEED_SIZE..2 * ML_DSA_87_CRYPTO_SEED_SIZE].copy_from_slice(key);
    secret_key[2 * ML_DSA_87_CRYPTO_SEED_SIZE..2 * ML_DSA_87_CRYPTO_SEED_SIZE + TR_BYTES]
        .copy_from_slice(tr);

    let mut offset = 2 * ML_DSA_87_CRYPTO_SEED_SIZE + TR_BYTES;
    for poly in &s1.vec {
        poly_eta_pack(&mut secret_key[offset..offset + POLY_ETA_PACKED_BYTES], poly);
        offset += POLY_ETA_PACKED_BYTES;
    }
    for poly in &s2.vec {
        poly_eta_pack(&mut secret_key[offset..offset + POLY_ETA_PACKED_BYTES], poly);
        offset += POLY_ETA_PACKED_BYTES;
    }
    for poly in &t0.vec {
        poly_t0_pack(&mut secret_key[offset..offset + POLY_T0_PACKED_BYTES], poly);
        offset += POLY_T0_PACKED_BYTES;
    }
}

fn unpack_sk(
    rho: &mut [u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    key: &mut [u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    tr: &mut [u8; TR_BYTES],
    t0: &mut PolyVecK,
    s1: &mut PolyVecL,
    s2: &mut PolyVecK,
    secret_key: &[u8; ML_DSA_87_SECRET_KEY_SIZE],
) {
    rho.copy_from_slice(&secret_key[..ML_DSA_87_CRYPTO_SEED_SIZE]);
    key.copy_from_slice(&secret_key[ML_DSA_87_CRYPTO_SEED_SIZE..2 * ML_DSA_87_CRYPTO_SEED_SIZE]);
    tr.copy_from_slice(
        &secret_key[2 * ML_DSA_87_CRYPTO_SEED_SIZE..2 * ML_DSA_87_CRYPTO_SEED_SIZE + TR_BYTES],
    );

    let mut offset = 2 * ML_DSA_87_CRYPTO_SEED_SIZE + TR_BYTES;
    for poly in &mut s1.vec {
        poly_eta_unpack(poly, &secret_key[offset..offset + POLY_ETA_PACKED_BYTES]);
        offset += POLY_ETA_PACKED_BYTES;
    }
    for poly in &mut s2.vec {
        poly_eta_unpack(poly, &secret_key[offset..offset + POLY_ETA_PACKED_BYTES]);
        offset += POLY_ETA_PACKED_BYTES;
    }
    for poly in &mut t0.vec {
        poly_t0_unpack(poly, &secret_key[offset..offset + POLY_T0_PACKED_BYTES]);
        offset += POLY_T0_PACKED_BYTES;
    }
}

fn pack_sig(
    signature: &mut [u8; ML_DSA_87_SIGNATURE_SIZE],
    challenge: &[u8; C_TILDE_BYTES],
    z: &PolyVecL,
    hints: &PolyVecK,
) {
    signature[..C_TILDE_BYTES].copy_from_slice(challenge);
    let mut offset = C_TILDE_BYTES;
    for poly in &z.vec {
        poly_z_pack(&mut signature[offset..offset + POLY_Z_PACKED_BYTES], poly);
        offset += POLY_Z_PACKED_BYTES;
    }

    for byte in &mut signature[offset..] {
        *byte = 0;
    }

    let mut hint_count = 0_usize;
    for poly_index in 0..K {
        for coefficient_index in 0..N {
            if hints.vec[poly_index].coeffs[coefficient_index] != 0 {
                signature[offset + hint_count] = coefficient_index as u8;
                hint_count += 1;
            }
            signature[offset + OMEGA + poly_index] = hint_count as u8;
        }
    }
}

fn unpack_sig(
    challenge: &mut [u8; C_TILDE_BYTES],
    z: &mut PolyVecL,
    hints: &mut PolyVecK,
    signature: &[u8; ML_DSA_87_SIGNATURE_SIZE],
) -> bool {
    challenge.copy_from_slice(&signature[..C_TILDE_BYTES]);
    let mut offset = C_TILDE_BYTES;
    for poly in &mut z.vec {
        poly_z_unpack(poly, &signature[offset..offset + POLY_Z_PACKED_BYTES]);
        offset += POLY_Z_PACKED_BYTES;
    }

    let mut hint_count = 0_usize;
    for poly_index in 0..K {
        hints.vec[poly_index].coeffs.fill(0);
        let next_hint_count = usize::from(signature[offset + OMEGA + poly_index]);
        if next_hint_count < hint_count || next_hint_count > OMEGA {
            return true;
        }

        for position in hint_count..next_hint_count {
            if position > hint_count
                && signature[offset + position] <= signature[offset + position - 1]
            {
                return true;
            }
            hints.vec[poly_index].coeffs[usize::from(signature[offset + position])] = 1;
        }

        hint_count = next_hint_count;
    }

    for byte in &signature[offset + hint_count..offset + OMEGA] {
        if *byte != 0 {
            return true;
        }
    }

    false
}

fn crypto_sign_keypair(
    seed: &[u8; ML_DSA_87_CRYPTO_SEED_SIZE],
    public_key: &mut [u8; ML_DSA_87_PUBLIC_KEY_SIZE],
    secret_key: &mut [u8; ML_DSA_87_SECRET_KEY_SIZE],
) {
    let mut tr = [0_u8; TR_BYTES];
    let mut rho = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
    let mut key = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
    let mut rho_prime = [0_u8; CRH_BYTES];

    let mut matrix = [PolyVecL::default(); K];
    let mut s1 = PolyVecL::default();
    let mut s2 = PolyVecK::default();
    let mut t1 = PolyVecK::default();
    let mut t0 = PolyVecK::default();

    let mut state = Shake256::default();
    state.update(seed);
    state.update(&[K as u8, L as u8]);
    let mut reader = state.finalize_xof();
    reader.read(&mut rho);
    reader.read(&mut rho_prime);
    reader.read(&mut key);

    poly_vec_matrix_expand(&mut matrix, &rho);
    poly_vec_l_uniform_eta(&mut s1, &rho_prime, 0);
    poly_vec_k_uniform_eta(&mut s2, &rho_prime, L as u16);

    let mut s1hat = s1;
    poly_vec_l_ntt(&mut s1hat);
    poly_vec_matrix_point_wise_montgomery(&mut t1, &matrix, &s1hat);
    poly_vec_k_reduce(&mut t1);
    poly_vec_k_inv_ntt_to_mont(&mut t1);

    let current_t1 = t1;
    poly_vec_k_add(&mut t1, &current_t1, &s2);
    poly_vec_k_cadd_q(&mut t1);
    let rounded_t = t1;
    poly_vec_k_power2_round(&mut t1, &mut t0, &rounded_t);
    pack_pk(public_key, &rho, &t1);

    shake256(&mut tr, public_key);
    pack_sk(secret_key, &rho, &tr, &key, &t0, &s1, &s2);

    key.zeroize();
    rho_prime.zeroize();
    zero_poly_vec_l(&mut s1);
    zero_poly_vec_k(&mut s2);
    zero_poly_vec_k(&mut t0);
}

/// FIPS 204 Algorithm 2 (ML-DSA.Sign): signs `message` under `context` with
/// OS randomness, or with 32 zero bytes when `randomized_signing` is false.
fn crypto_sign_signature(
    signature: &mut [u8; ML_DSA_87_SIGNATURE_SIZE],
    context: &[u8],
    message: &[u8],
    secret_key: &[u8; ML_DSA_87_SECRET_KEY_SIZE],
    randomized_signing: bool,
) -> Result<()> {
    let prefix = context_prefix(context)?;
    let mut rnd = [0_u8; RND_BYTES];
    if randomized_signing {
        getrandom::getrandom(&mut rnd)?;
    }
    let result = crypto_sign_signature_internal(signature, &prefix, message, &rnd, secret_key);
    rnd.zeroize();
    result
}

/// FIPS 204 Algorithm 7 (ML-DSA.Sign_internal) over `prefix || message`:
/// the external interface passes the `0x00 || |ctx| || ctx` domain prefix,
/// the internal interface (used by the ACVP harness) an empty one. `rnd` is
/// the per-signature randomness (32 zero bytes for the deterministic
/// variant).
fn crypto_sign_signature_internal(
    signature: &mut [u8; ML_DSA_87_SIGNATURE_SIZE],
    prefix: &[u8],
    message: &[u8],
    rnd: &[u8; RND_BYTES],
    secret_key: &[u8; ML_DSA_87_SECRET_KEY_SIZE],
) -> Result<()> {
    let mut rho = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
    let mut key = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
    let mut tr = [0_u8; TR_BYTES];
    let mut mu = [0_u8; CRH_BYTES];
    let mut rho_prime = [0_u8; CRH_BYTES];
    let mut s1 = PolyVecL::default();
    let mut y = PolyVecL::default();
    let mut z = PolyVecL::default();
    let mut matrix = [PolyVecL::default(); K];
    let mut s2 = PolyVecK::default();
    let mut t0 = PolyVecK::default();
    let mut w1 = PolyVecK::default();
    let mut hints = PolyVecK::default();
    let mut w0 = PolyVecK::default();
    let mut challenge_poly = Poly::default();
    let mut nonce = 0_u16;

    unpack_sk(&mut rho, &mut key, &mut tr, &mut t0, &mut s1, &mut s2, secret_key);

    // Inside the closure so that the zeroize sequence below runs for a
    // rejected key as well.
    let result = (|| -> Result<()> {
        if !secret_key_vecs_in_range(&s1, &s2) {
            return Err(QrllibError::InvalidMlDsaSecretKeyEncoding);
        }

        shake256_many(&mut mu, &[&tr, prefix, message]);

        let mut data_to_be_hashed = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE + RND_BYTES + CRH_BYTES];
        data_to_be_hashed[..ML_DSA_87_CRYPTO_SEED_SIZE].copy_from_slice(&key);
        data_to_be_hashed[ML_DSA_87_CRYPTO_SEED_SIZE..ML_DSA_87_CRYPTO_SEED_SIZE + RND_BYTES]
            .copy_from_slice(rnd);
        data_to_be_hashed[ML_DSA_87_CRYPTO_SEED_SIZE + RND_BYTES..].copy_from_slice(&mu);
        shake256(&mut rho_prime, &data_to_be_hashed);
        data_to_be_hashed.zeroize();

        poly_vec_matrix_expand(&mut matrix, &rho);
        poly_vec_l_ntt(&mut s1);
        poly_vec_k_ntt(&mut s2);
        poly_vec_k_ntt(&mut t0);

        for _ in 0..REJECTION_BUDGET {
            poly_vec_l_uniform_gamma1(&mut y, &rho_prime, nonce);
            nonce = nonce.wrapping_add(1);

            z = y;
            poly_vec_l_ntt(&mut z);
            poly_vec_matrix_point_wise_montgomery(&mut w1, &matrix, &z);
            poly_vec_k_reduce(&mut w1);
            poly_vec_k_inv_ntt_to_mont(&mut w1);

            poly_vec_k_cadd_q(&mut w1);
            let decomposed_w = w1;
            poly_vec_k_decompose(&mut w1, &mut w0, &decomposed_w);

            let mut packed_w1 = [0_u8; K * POLY_W1_PACKED_BYTES];
            poly_vec_k_pack_w1(&mut packed_w1, &w1);
            shake256_many(&mut signature[..C_TILDE_BYTES], &[&mu, &packed_w1]);
            let mut challenge = [0_u8; C_TILDE_BYTES];
            challenge.copy_from_slice(&signature[..C_TILDE_BYTES]);
            poly_challenge(&mut challenge_poly, &challenge);
            poly_ntt(&mut challenge_poly);

            poly_vec_l_point_wise_poly_montgomery(&mut z, &challenge_poly, &s1);
            poly_vec_l_inv_ntt_to_mont(&mut z);
            let z_current = z;
            poly_vec_l_add(&mut z, &z_current, &y);
            poly_vec_l_reduce(&mut z);
            if poly_vec_l_chk_norm(&z, GAMMA1 - BETA) != 0 {
                continue;
            }

            poly_vec_k_point_wise_poly_montgomery(&mut hints, &challenge_poly, &s2);
            poly_vec_k_inv_ntt_to_mont(&mut hints);
            let w0_current = w0;
            poly_vec_k_sub(&mut w0, &w0_current, &hints);
            poly_vec_k_reduce(&mut w0);
            // Coverage: the w0-norm `continue` below is a probabilistic
            // rejection branch exercised by the ACVP fixtures. The hint-count
            // `continue` is driven by the full-magnitude `t0` key in
            // `secret_keys`, which is rejected on most attempts. The hint-norm
            // `continue` and the `RejectionBudgetExceeded` fallthrough are
            // unreachable in practice (see their comments).
            if poly_vec_k_chk_norm(&w0, GAMMA2 - BETA) != 0 {
                continue;
            }

            poly_vec_k_point_wise_poly_montgomery(&mut hints, &challenge_poly, &t0);
            poly_vec_k_inv_ntt_to_mont(&mut hints);
            poly_vec_k_reduce(&mut hints);
            if poly_vec_k_chk_norm(&hints, GAMMA2) != 0 {
                // Unreachable for any decodable t0: each coefficient of c·t0
                // is a sum of TAU terms of magnitude at most 2^(D-1), so its
                // norm is at most TAU·2^(D-1) = 245760 < GAMMA2 = 261888.
                //coverage:ignore reason=defensively-unreachable
                continue;
            }

            let w0_with_hints = w0;
            poly_vec_k_add(&mut w0, &w0_with_hints, &hints);
            let hint_count = poly_vec_k_make_hint(&mut hints, &w0, &w1);
            if hint_count > OMEGA {
                continue;
            }

            pack_sig(signature, &challenge, &z, &hints);
            return Ok(());
        }
        // A valid key is accepted with probability about 0.26 per attempt
        // whatever the key, so exceeding the budget is a sub-2^-440 event; it
        // exists so a crafted t0 cannot make signing spin.
        //coverage:ignore reason=statistically-unreachable
        Err(QrllibError::RejectionBudgetExceeded(REJECTION_BUDGET))
    })();

    key.zeroize();
    rho_prime.zeroize();
    zero_poly_vec_l(&mut s1);
    zero_poly_vec_k(&mut s2);
    zero_poly_vec_k(&mut t0);
    // CIPH-RUSTQRL-2: also wipe the secret-derived masking/response
    // intermediates. The mask `y` is key-equivalent — with the published
    // response `z = y + c·s1` and the public challenge `c`, knowledge of `y`
    // recovers `s1`. `z`/`w0`/`hints` likewise carry secret-derived material.
    zero_poly_vec_l(&mut y);
    zero_poly_vec_l(&mut z);
    zero_poly_vec_k(&mut w0);
    zero_poly_vec_k(&mut hints);

    result
}

fn crypto_sign_mldsa(
    message: &[u8],
    context: &[u8],
    secret_key: &[u8; ML_DSA_87_SECRET_KEY_SIZE],
    randomized_signing: bool,
) -> Result<Vec<u8>> {
    let mut any_nonzero = 0_u8;
    for byte in secret_key.iter() {
        any_nonzero |= byte;
    }
    if any_nonzero == 0 {
        return Err(QrllibError::MlDsaSecretKeyZeroized);
    }

    let mut signed_message = vec![0_u8; ML_DSA_87_SIGNATURE_SIZE + message.len()];
    signed_message[ML_DSA_87_SIGNATURE_SIZE..].copy_from_slice(message);
    let mut signature = [0_u8; ML_DSA_87_SIGNATURE_SIZE];
    crypto_sign_signature(&mut signature, context, message, secret_key, randomized_signing)?;
    signed_message[..ML_DSA_87_SIGNATURE_SIZE].copy_from_slice(&signature);
    Ok(signed_message)
}

/// FIPS 204 Algorithm 3 (ML-DSA.Verify): verifies `signature` of `message`
/// under `context`; a context over 255 bytes is an error.
fn crypto_sign_verify_mldsa(
    signature: &[u8; ML_DSA_87_SIGNATURE_SIZE],
    context: &[u8],
    message: &[u8],
    public_key: &[u8; ML_DSA_87_PUBLIC_KEY_SIZE],
) -> Result<bool> {
    let prefix = context_prefix(context)?;
    Ok(crypto_sign_verify_internal(signature, &prefix, message, public_key))
}

/// FIPS 204 Algorithm 8 (ML-DSA.Verify_internal) over `prefix || message`;
/// see [`crypto_sign_signature_internal`] for the two prefixes.
fn crypto_sign_verify_internal(
    signature: &[u8; ML_DSA_87_SIGNATURE_SIZE],
    prefix: &[u8],
    message: &[u8],
    public_key: &[u8; ML_DSA_87_PUBLIC_KEY_SIZE],
) -> bool {
    let mut buffer = [0_u8; K * POLY_W1_PACKED_BYTES];
    let mut rho = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
    let mut challenge = [0_u8; C_TILDE_BYTES];
    let mut challenge_recomputed = [0_u8; C_TILDE_BYTES];
    let mut mu = [0_u8; CRH_BYTES];
    let mut z = PolyVecL::default();
    let mut matrix = [PolyVecL::default(); K];
    let mut t1 = PolyVecK::default();
    let mut w1 = PolyVecK::default();
    let mut hints = PolyVecK::default();
    let mut challenge_poly = Poly::default();

    unpack_pk(&mut rho, &mut t1, public_key);
    if unpack_sig(&mut challenge, &mut z, &mut hints, signature) {
        return false;
    }
    if poly_vec_l_chk_norm(&z, GAMMA1 - BETA) != 0 {
        return false;
    }

    let mut pk_hash = [0_u8; TR_BYTES];
    shake256(&mut pk_hash, public_key);
    shake256_many(&mut mu, &[&pk_hash, prefix, message]);

    poly_challenge(&mut challenge_poly, &challenge);
    poly_vec_matrix_expand(&mut matrix, &rho);

    poly_vec_l_ntt(&mut z);
    poly_vec_matrix_point_wise_montgomery(&mut w1, &matrix, &z);

    poly_ntt(&mut challenge_poly);
    poly_vec_k_shift_l(&mut t1);
    poly_vec_k_ntt(&mut t1);
    let t1_current = t1;
    poly_vec_k_point_wise_poly_montgomery(&mut t1, &challenge_poly, &t1_current);

    let w1_current = w1;
    poly_vec_k_sub(&mut w1, &w1_current, &t1);
    poly_vec_k_reduce(&mut w1);
    poly_vec_k_inv_ntt_to_mont(&mut w1);

    poly_vec_k_cadd_q(&mut w1);
    let hinted_w1 = w1;
    poly_vec_k_use_hint(&mut w1, &hinted_w1, &hints);
    poly_vec_k_pack_w1(&mut buffer, &w1);
    shake256_many(&mut challenge_recomputed, &[&mu, &buffer]);

    constant_time_eq(&challenge, &challenge_recomputed)
}

// Thin shim over `crypto_sign_verify_mldsa`; its defensive length guard is
// duplicated from the public `open` wrapper and can never fire from there.
// Verification semantics are measured via `verify_bytes` / wallet tests.
//coverage:ignore start reason=defensively-unreachable
fn crypto_sign_open_mldsa(
    signed_message: &[u8],
    context: &[u8],
    public_key: &[u8; ML_DSA_87_PUBLIC_KEY_SIZE],
) -> Result<Option<Vec<u8>>> {
    if signed_message.len() < ML_DSA_87_SIGNATURE_SIZE {
        return Ok(None);
    }

    let mut signature = [0_u8; ML_DSA_87_SIGNATURE_SIZE];
    signature.copy_from_slice(&signed_message[..ML_DSA_87_SIGNATURE_SIZE]);
    let message = &signed_message[ML_DSA_87_SIGNATURE_SIZE..];

    if crypto_sign_verify_mldsa(&signature, context, message, public_key)? {
        Ok(Some(message.to_vec()))
    } else {
        Ok(None)
    }
}
//coverage:ignore end

#[cfg(test)]
mod tests {
    use super::{
        C_TILDE_BYTES, K, L, ML_DSA_87_CRYPTO_SEED_SIZE, ML_DSA_87_PUBLIC_KEY_SIZE,
        ML_DSA_87_SECRET_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE, MlDsa87, N, POLY_Z_PACKED_BYTES,
        PublicKey, T1_MIN_LARGE, crypto_sign_verify_mldsa, open,
        sign_with_secret_key_deterministic, validate_mldsa_public_key, verify_bytes,
        weak_keys::forge_zero_hint_signature,
    };
    use crate::{QrllibError, WalletType};
    use sha2::Digest;

    const HEX_SEED: &str = "f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb";

    fn known_seed() -> [u8; ML_DSA_87_CRYPTO_SEED_SIZE] {
        let mut seed = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
        seed.copy_from_slice(&hex::decode(HEX_SEED).expect("seed"));
        seed
    }

    /// Key sizes, seed and hex-seed import agree, and the derived keys hash to
    /// the values go-qrllib produces.
    #[test]
    fn mldsa87_sizes_seed_import_and_go_parity_match() {
        assert_eq!(ML_DSA_87_PUBLIC_KEY_SIZE, 2592);
        assert_eq!(ML_DSA_87_SECRET_KEY_SIZE, 4896);
        assert_eq!(ML_DSA_87_SIGNATURE_SIZE, 4627);

        let signer = MlDsa87::from_seed(known_seed()).expect("signer");
        let imported = MlDsa87::from_hex_seed(HEX_SEED).expect("from hex");
        assert_eq!(signer.public_key_bytes(), imported.public_key_bytes());
        assert_eq!(signer.secret_key_bytes(), imported.secret_key_bytes());
        assert_eq!(signer.hex_seed(), format!("0x{HEX_SEED}"));
        assert_eq!(
            hex::encode(sha2::Sha256::digest(signer.public_key_bytes())),
            "0d73e54dcd25876832d0484ad93230c11377843a109370ccf56cbb114565b789"
        );
        assert_eq!(
            hex::encode(sha2::Sha256::digest(signer.secret_key_bytes())),
            "f5719cf7e2d4c0c2add92e61381373a1d028a9ee81f8c75c26b8b3d56c76e3c3"
        );
    }

    /// Deterministic signing, verification, signed-message open and the context
    /// checks reproduce go-qrllib's outputs byte for byte.
    #[test]
    fn mldsa87_sign_verify_open_and_context_paths_match_go() {
        let signer = MlDsa87::from_seed(known_seed()).expect("signer");
        let context = b"ZOND";
        let message = b"browser wasm mldsa";
        // Byte-equality assertions below (instance ↔ free-fn parity and
        // the pinned SHA-256 hash) require FIPS 204 §3.4 deterministic
        // mode; default `sign` is hedged per TOB-QRLLIB-6.
        let signature = signer.sign_deterministic(context, message).expect("signature");
        assert!(signer.verify(context, message, &signature).expect("verify"));
        assert!(verify_bytes(context, message, &signature, &signer.public_key()).unwrap());
        assert!(
            !verify_bytes(b"other", message, &signature, &signer.public_key())
                .expect("wrong context")
        );
        assert_eq!(
            signature,
            sign_with_secret_key_deterministic(
                context,
                message,
                signer.secret_key_bytes().as_slice()
            )
            .expect("sign with secret key")
        );

        let sealed = signer.sign_attached_deterministic(context, message).expect("sealed");
        assert_eq!(
            open(context, &sealed, &signer.public_key()).expect("open").expect("message"),
            message
        );
        assert_eq!(
            hex::encode(sha2::Sha256::digest(signature)),
            "063de2c992ed87b3c54587b3e86fe9e51d1a6ac2e8a5a149c49d65aec0e4752b"
        );
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&sealed)),
            "9ad3a2095a450da7c6154c14b003deb9af3c7fcac24c14410e5fb5f7fc51c893"
        );
    }

    #[test]
    fn mldsa87_rejects_invalid_sizes_and_contexts() {
        let signer = MlDsa87::from_seed([5_u8; ML_DSA_87_CRYPTO_SEED_SIZE]).expect("signer");
        let oversized_context = vec![0_u8; 256];
        let signature = signer.sign(b"", b"").expect("signature");

        assert!(matches!(
            MlDsa87::from_hex_seed("0x00"),
            Err(QrllibError::InvalidMlDsaSeedSize(1, ML_DSA_87_CRYPTO_SEED_SIZE))
        ));
        assert!(matches!(
            signer.sign(&oversized_context, b""),
            Err(QrllibError::InvalidMlDsaContextSize(256, 255))
        ));
        assert!(matches!(
            verify_bytes(&oversized_context, b"", &signature, &signer.public_key()),
            Err(QrllibError::InvalidMlDsaContextSize(256, 255))
        ));
        assert!(matches!(
            verify_bytes(b"", b"", &[0_u8; 1], &signer.public_key()),
            Err(QrllibError::InvalidSignatureSize(1, ML_DSA_87_SIGNATURE_SIZE))
        ));
        // Wrong-length keys are stopped at construction, before any verifier.
        assert!(matches!(
            PublicKey::from_bytes(&[0_u8; ML_DSA_87_PUBLIC_KEY_SIZE - 1]),
            Err(QrllibError::InvalidPublicKeySize {
                wallet_type: WalletType::MlDsa87,
                actual: 2591,
                expected: ML_DSA_87_PUBLIC_KEY_SIZE,
            })
        ));
    }

    #[test]
    fn mldsa87_randomized_signing_produces_varying_but_valid_signatures() {
        let signer = MlDsa87::from_seed([11_u8; ML_DSA_87_CRYPTO_SEED_SIZE]).expect("signer");
        let context = b"ctx";
        let message = b"randomised signing smoke";

        let deterministic_a = signer.sign_deterministic(context, message).expect("deterministic a");
        let deterministic_b = signer.sign_deterministic(context, message).expect("deterministic b");
        assert_eq!(
            deterministic_a, deterministic_b,
            "deterministic mode must produce the same signature twice"
        );

        let hedged_a = signer.sign(context, message).expect("hedged a");
        let hedged_b = signer.sign(context, message).expect("hedged b");
        assert_ne!(hedged_a, hedged_b, "hedged mode must draw fresh randomness");
        assert_ne!(hedged_a, deterministic_a, "hedged output differs from deterministic");

        // Both hedged signatures verify under the same public key and context.
        assert!(signer.verify(context, message, &hedged_a).expect("verify hedged a"));
        assert!(signer.verify(context, message, &hedged_b).expect("verify hedged b"));

        // Sealed (message-attached) variants also randomise.
        let sealed_a = signer.sign_attached(context, message).expect("sign_attached a");
        let sealed_b = signer.sign_attached(context, message).expect("sign_attached b");
        assert_ne!(sealed_a, sealed_b);
    }

    #[test]
    fn mldsa87_seal_rejects_zeroized_secret_key() {
        let mut signer = MlDsa87::from_seed([13_u8; ML_DSA_87_CRYPTO_SEED_SIZE]).expect("signer");
        signer.zeroize();
        assert!(matches!(
            signer.sign_attached(b"ctx", b"after zeroize"),
            Err(QrllibError::MlDsaSecretKeyZeroized)
        ));
    }

    /// Mirrors go-qrllib `TestMLDSA87_SignAfterZeroize`: every signing path
    /// refuses a zeroized keypair, `zeroize` is idempotent, and the public
    /// key stays available and still verifies earlier signatures.
    #[test]
    fn mldsa87_every_sign_path_rejects_zeroized_secret_key() {
        let (context, message) = (b"ZOND".as_slice(), b"after zeroize".as_slice());
        let mut signer = MlDsa87::from_seed([14_u8; ML_DSA_87_CRYPTO_SEED_SIZE]).expect("signer");
        let public_key = signer.public_key_bytes();
        let genuine = signer.sign(context, message).expect("sign");

        let zeroized = |r: crate::Result<()>| matches!(r, Err(QrllibError::MlDsaSecretKeyZeroized));
        for _ in 0..2 {
            signer.zeroize();
            assert!(zeroized(signer.sign(context, message).map(drop)));
            assert!(zeroized(signer.sign_deterministic(context, message).map(drop)));
            assert!(zeroized(signer.sign_attached(context, message).map(drop)));
            assert!(zeroized(signer.sign_attached_deterministic(context, message).map(drop)));
        }

        assert_eq!(signer.public_key_bytes(), public_key);
        assert!(verify_bytes(context, message, &genuine, &signer.public_key()).expect("verify"));
    }

    #[test]
    fn public_key_from_bytes_rejects_wrong_lengths() {
        for length in [0, 1, ML_DSA_87_PUBLIC_KEY_SIZE - 1, ML_DSA_87_PUBLIC_KEY_SIZE + 1] {
            let bytes = vec![0x5a_u8; length];
            assert!(
                matches!(
                    PublicKey::from_bytes(&bytes),
                    Err(QrllibError::InvalidPublicKeySize {
                        wallet_type: WalletType::MlDsa87,
                        actual,
                        expected: ML_DSA_87_PUBLIC_KEY_SIZE,
                    }) if actual == length
                ),
                "length {length}"
            );
            assert!(matches!(
                validate_mldsa_public_key(&bytes),
                Err(QrllibError::InvalidPublicKeySize { .. })
            ));
        }
    }

    #[test]
    fn public_key_from_bytes_rejects_weak_keys() {
        // The all-zero key has no large coefficient at all.
        let all_zero = [0_u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        assert!(matches!(PublicKey::from_bytes(&all_zero), Err(QrllibError::WeakPublicKey)));
        assert!(matches!(validate_mldsa_public_key(&all_zero), Err(QrllibError::WeakPublicKey)));

        // rho plays no part in the rule, so a non-zero rho with zero t1 is
        // still rejected, for a constant rho and for a varying one.
        let mut rho_only = [0_u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        rho_only[..ML_DSA_87_CRYPTO_SEED_SIZE].fill(0xff);
        assert!(matches!(PublicKey::from_bytes(&rho_only), Err(QrllibError::WeakPublicKey)));
        for (index, byte) in rho_only[..ML_DSA_87_CRYPTO_SEED_SIZE].iter_mut().enumerate() {
            *byte = index as u8 + 1;
        }
        assert!(matches!(PublicKey::from_bytes(&rho_only), Err(QrllibError::WeakPublicKey)));
        assert_eq!(
            QrllibError::WeakPublicKey.to_string(),
            format!(
                "ML-DSA-87 public key is weak: fewer than {} of its {} t1 coefficients are large",
                T1_MIN_LARGE,
                K * N
            )
        );
    }

    #[test]
    fn public_key_accepts_generated_keys_and_round_trips_bytes() {
        let signer = MlDsa87::from_seed(known_seed()).expect("signer");
        let bytes = signer.public_key_bytes();
        let key = PublicKey::from_bytes(&bytes).expect("generated key validates");
        assert_eq!(key.as_bytes(), &bytes);
        assert_eq!(key.to_bytes(), bytes);
        assert_eq!(
            signer.public_key(),
            key,
            "public_key() must equal from_bytes(public_key_bytes())"
        );
        assert_eq!(
            PublicKey::from_bytes(signer.public_key().as_bytes()).expect("round trip"),
            signer.public_key()
        );

        let generated = MlDsa87::generate().expect("generate");
        assert_eq!(
            PublicKey::from_bytes(&generated.public_key_bytes()).expect("generated validates"),
            generated.public_key()
        );

        // Clone / Eq / Debug: a clone compares equal, a different key does not,
        // and Debug names the type (key bytes are public, nothing to redact).
        let other =
            MlDsa87::from_seed([7_u8; ML_DSA_87_CRYPTO_SEED_SIZE]).expect("other").public_key();
        assert_eq!(key.clone(), key);
        assert_ne!(key, other);
        assert!(format!("{key:?}").starts_with("PublicKey"));
    }

    /// Pins FIPS 204 conformance of the primitive against key validation.
    /// Under the all-zero-t1 key the signature `(z = 0, h = 0,
    /// c~ = H(mu || w1Encode(0)))` verifies for ANY message using only public
    /// data, and Algorithm 8 has no key-validity precondition, so the
    /// primitive must accept it; the C2SP/wycheproof `ZeroPublicKey` vectors
    /// (tcId 66 / 174) require exactly this. `PublicKey::from_bytes` is where
    /// the key is rejected instead, as weak. The rest of the weak-key family
    /// is covered by the shared vectors in `weak_keys`.
    #[test]
    fn zero_t1_forgery_is_accepted_by_the_primitive_and_rejected_at_key_construction() {
        let context = b"ZOND";
        let mut weak_pk = [0_u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        weak_pk[..ML_DSA_87_CRYPTO_SEED_SIZE].fill(0x2a); // rho is arbitrary; t1 = 0

        for message in [&b""[..], b"any message", b"a completely different message"] {
            let signature = forge_zero_hint_signature(context, message, &weak_pk);

            // Recipe sanity: 4627 bytes; z = 0 packs as the repeating 5-byte
            // group [00 00 08 00 80] (each coefficient encodes GAMMA1 - 0 =
            // 2^19, two per five bytes); h is OMEGA + K zero bytes.
            assert_eq!(signature.len(), 4627);
            let z_end = C_TILDE_BYTES + L * POLY_Z_PACKED_BYTES;
            assert!(
                signature[C_TILDE_BYTES..z_end]
                    .chunks_exact(5)
                    .all(|group| group == [0x00, 0x00, 0x08, 0x00, 0x80])
            );
            assert!(signature[z_end..].iter().all(|byte| *byte == 0));

            // The FIPS 204 primitive accepts it: Algorithm 8 validates no key.
            assert!(
                crypto_sign_verify_mldsa(&signature, context, message, &weak_pk)
                    .expect("primitive"),
                "primitive must accept the zero-t1 forgery (FIPS 204 conformance)"
            );
            // ...and so does the public verifier when handed the unchecked
            // key, which is the path the Wycheproof harness takes.
            assert!(
                verify_bytes(
                    context,
                    message,
                    &signature,
                    &PublicKey::from_bytes_unchecked(weak_pk)
                )
                .expect("verify")
            );
            // Key validation is where the key is stopped.
            assert!(matches!(PublicKey::from_bytes(&weak_pk), Err(QrllibError::WeakPublicKey)));
        }

        // The same recipe under an honestly generated key is NOT a valid
        // signature: honest keys are never weak.
        let honest_pk = MlDsa87::from_seed(known_seed()).expect("signer").public_key_bytes();
        let signature = forge_zero_hint_signature(context, b"any message", &honest_pk);
        assert!(
            !crypto_sign_verify_mldsa(&signature, context, b"any message", &honest_pk)
                .expect("primitive")
        );
    }

    /// go-qrllib `poly_uniform_refill_test.go`.
    mod poly_uniform_refill {
        use super::super::{
            ML_DSA_87_CRYPTO_SEED_SIZE, N, POLY_UNIFORM_N_BLOCKS, Poly, Q, STREAM128_BLOCK_BYTES,
            poly_uniform, poly_uniform_from_xof,
        };
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        use shake::{Shake128, Shake256};

        /// FIPS 204 Algorithm 30 (RejNTTPoly) over one continuous byte
        /// stream: three bytes at a time, kept when below q (Algorithm 14).
        fn ref_rej_ntt_poly(mut next: impl FnMut(&mut [u8])) -> [i32; N] {
            let mut a = [0_i32; N];
            let mut j = 0;
            while j < N {
                let mut b = [0_u8; 3];
                next(&mut b);
                let z = u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2] & 0x7f) << 16;
                if z < Q as u32 {
                    a[j] = z as i32;
                    j += 1;
                }
            }
            a
        }

        /// A reader that hands out consecutive slices of `stream`.
        fn stream_reader(stream: &[u8]) -> impl FnMut(&mut [u8]) + '_ {
            let mut pos = 0;
            move |buffer: &mut [u8]| {
                buffer.copy_from_slice(&stream[pos..pos + buffer.len()]);
                pos += buffer.len();
            }
        }

        /// Sampling that needs two refills of the SHAKE128 buffer still matches a
        /// direct transcription of RejNTTPoly.
        #[test]
        fn refill_matches_rej_ntt_poly() {
            // The first pass consumes POLY_UNIFORM_N_BLOCKS blocks, 280
            // candidate triples. 81 leading triples of 0xFF 0xFF 0x7F (the
            // largest 23-bit value, rejected) leave at most 199 + 56 = 255
            // accepted candidates after the first refill, so the second
            // refill is reached as well; sampling must continue from the right
            // offset of the stream.
            let mut xof = Shake256::default();
            xof.update(b"poly_uniform refill");
            let mut stream = vec![
                0_u8;
                POLY_UNIFORM_N_BLOCKS * STREAM128_BLOCK_BYTES
                    + 4 * STREAM128_BLOCK_BYTES
            ];
            xof.finalize_xof().read(&mut stream);
            for i in 0..81 {
                stream[3 * i..3 * i + 3].copy_from_slice(&[0xff, 0xff, 0x7f]);
            }

            let mut got = Poly::default();
            poly_uniform_from_xof(&mut got, stream_reader(&stream));
            assert_eq!(got.coeffs, ref_rej_ntt_poly(stream_reader(&stream)));

            let accepted_before = |limit: usize| {
                stream[..limit]
                    .chunks_exact(3)
                    .filter(|t| {
                        (u32::from(t[0]) | u32::from(t[1]) << 8 | u32::from(t[2] & 0x7f) << 16)
                            < Q as u32
                    })
                    .count()
            };
            let first_pass = POLY_UNIFORM_N_BLOCKS * STREAM128_BLOCK_BYTES;
            assert!(accepted_before(first_pass) < N, "first refill not exercised");
            assert!(
                accepted_before(first_pass + STREAM128_BLOCK_BYTES) < N,
                "second refill not exercised"
            );
        }

        /// `poly_uniform` matches RejNTTPoly over SHAKE128(seed || nonce) for a
        /// spread of seeds and nonces.
        #[test]
        fn common_path_matches_rej_ntt_poly() {
            let mut seeds = Shake256::default();
            seeds.update(b"poly_uniform seeds");
            let mut seeds = seeds.finalize_xof();
            for i in 0..16_u16 {
                let mut seed = [0_u8; ML_DSA_87_CRYPTO_SEED_SIZE];
                seeds.read(&mut seed);
                let nonce = (i << 8) | (i * 7 % 8);

                let mut got = Poly::default();
                poly_uniform(&mut got, &seed, nonce);

                let mut xof = Shake128::default();
                xof.update(&seed);
                xof.update(&nonce.to_le_bytes());
                let mut reader = xof.finalize_xof();
                assert_eq!(got.coeffs, ref_rej_ntt_poly(|b| reader.read(b)));
            }
        }
    }
}

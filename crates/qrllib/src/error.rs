use crate::{wallet_type::WalletType, xmss::XmssHashFunction};

#[derive(Debug, thiserror::Error)]
pub enum QrllibError {
    #[error("randomness failure: {0}")]
    Randomness(String),

    #[error("hex decode failed: {0}")]
    Hex(#[from] hex::FromHexError),

    /// Returned when a hex-encoded seed string fails to decode. Unlike
    /// [`QrllibError::Hex`], this sentinel deliberately does **not** echo the
    /// offending input characters — the input is secret seed material
    /// (go-qrllib `ErrInvalidHexSeed`, 06-2026 audit fix).
    #[error("invalid hex seed")]
    InvalidHexSeed,

    #[error("invalid descriptor")]
    InvalidDescriptor,

    #[error("invalid descriptor size {0}, expected {1}")]
    InvalidDescriptorSize(usize, usize),

    #[error("unknown wallet type: {0}")]
    UnknownWalletType(u8),

    #[error("{wallet_type} invalid public key size {actual}, expected {expected}")]
    InvalidPublicKeySize { wallet_type: WalletType, actual: usize, expected: usize },

    /// Returned by [`crate::mldsa::validate_mldsa_public_key`] (and so by
    /// [`crate::mldsa::PublicKey::from_bytes`] and ML-DSA-87 key generation)
    /// for a weak public key: one with fewer than 76 large coefficients in
    /// its `t1`, under which the verifier would accept a signature anyone can
    /// compute from the key alone. Key generation never produces one. The
    /// check runs at key construction rather than inside the FIPS 204 verify
    /// primitive, which the standard requires to accept such keys; the rule
    /// is documented on `validate_mldsa_public_key` (go-qrllib
    /// `ErrWeakPublicKey`).
    #[error("ML-DSA-87 public key is weak: fewer than 76 of its 2048 t1 coefficients are large")]
    WeakPublicKey,

    #[error("invalid ML-DSA seed size {0}, expected {1}")]
    InvalidMlDsaSeedSize(usize, usize),

    #[error("invalid ML-DSA secret key size {0}, expected {1}")]
    InvalidMlDsaSecretKeySize(usize, usize),

    /// Returned by [`crate::mldsa::validate_mldsa_secret_key`] and by every
    /// ML-DSA-87 signing path for a packed secret key whose `s1` or `s2`
    /// holds a coefficient outside `[-2, 2]`. Those coefficients are stored
    /// as 3-bit fields; 5, 6 and 7 decode to -3, -4 and -5 and never come
    /// from key generation (go-qrllib `ErrInvalidSecretKey`, qrypto.js
    /// `invalid-sk-encoding`).
    #[error("invalid ML-DSA-87 secret key encoding: an s1 or s2 coefficient is outside [-2, 2]")]
    InvalidMlDsaSecretKeyEncoding,

    #[error("invalid ML-DSA context size {0}, expected at most {1}")]
    InvalidMlDsaContextSize(usize, usize),

    #[error("ML-DSA secret key is zeroized")]
    MlDsaSecretKeyZeroized,

    #[error("invalid SPHINCS+ seed size {0}, expected {1}")]
    InvalidSphincsSeedSize(usize, usize),

    #[error("invalid seed size {0}, expected {1}")]
    InvalidSeedSize(usize, usize),

    #[error("invalid ML-KEM-1024 seed size {0}, expected {1}")]
    InvalidMlKemSeedSize(usize, usize),

    #[error("invalid ML-KEM-1024 ciphertext size {0}, expected {1}")]
    InvalidMlKemCiphertextSize(usize, usize),

    #[error("invalid ML-KEM-1024 encapsulation key size {0}, expected {1}")]
    InvalidMlKemEncapsulationKeySize(usize, usize),

    #[error("invalid ML-KEM-1024 encapsulation key encoding")]
    InvalidMlKemEncoding,

    #[error("invalid extended seed length {0}, expected {1}")]
    InvalidExtendedSeedSize(usize, usize),

    #[error("invalid ML-DSA signature size {0}, expected {1}")]
    InvalidSignatureSize(usize, usize),

    #[error("signing rejection budget exceeded after {0} iterations")]
    RejectionBudgetExceeded(u32),

    #[error("SPHINCS+ secret key is zeroized")]
    SphincsPlusSecretKeyZeroized,

    #[error("XMSS secret key is zeroized")]
    XmssSecretKeyZeroized,

    #[error("invalid word in mnemonic")]
    InvalidMnemonicWord,

    #[error("word count = {0} must be even")]
    InvalidMnemonicWordCount(usize),

    #[error("byte count needs to be a multiple of 3")]
    InvalidMnemonicByteCount,

    #[error("invalid XMSS hash function: {0}")]
    InvalidXmssHashFunction(u8),

    #[error(
        "XMSS hash function {0} is retained for legacy address recovery only and cannot be used to create a new wallet; use SHAKE_256 or SHA2_256 (go-qrllib CIPH-QRLLIB-3)"
    )]
    LegacyXmssHashNotIssuable(XmssHashFunction),

    #[error("invalid XMSS height: {0}")]
    InvalidXmssHeight(u8),

    #[error("invalid XMSS BDS parameters")]
    InvalidXmssBdsParams,

    #[error("invalid XMSS WOTS parameter: {0}")]
    InvalidXmssWotsParameter(u32),

    #[error("invalid XMSS key length: {0}")]
    InvalidXmssKeyLength(usize),

    /// A message longer than `XMSS_MAX_MESSAGE_SIZE` handed to XMSS signing
    /// (go-qrllib `ErrMessageTooLong`).
    #[error("XMSS message of {0} bytes is too long")]
    XmssMessageTooLong(usize),

    #[error("XMSS OTS index exceeds maximum")]
    XmssOtsIndexTooHigh,

    #[error("cannot rewind XMSS OTS index")]
    XmssOtsIndexRewind,

    #[error("internal XMSS error")]
    XmssInternal,

    #[error("invalid legacy wallet type: {0}")]
    InvalidLegacyWalletType(u8),

    #[error("unsupported legacy XMSS address format: {0}")]
    UnsupportedLegacyAddressFormat(u8),

    #[error(
        "{0} wallet creation is gated; enable the `experimental-sphincsplus-issuance` Cargo feature to opt in. See SECURITY.md and `WalletType::is_issuable`."
    )]
    WalletTypeNotIssuable(WalletType),

    /// Sentinel for wallet-type verification gating, exposed for parity
    /// with go-qrllib's `common.ErrWalletTypeNotVerifiable`. Wallet-level
    /// verify helpers return `bool`, so they surface a plain `false`; this
    /// variant is for callers that need to distinguish "signature invalid"
    /// from "wallet type not currently verifiable".
    #[error(
        "{0} signature verification is gated; enable the `experimental-sphincsplus-issuance` Cargo feature to opt in. See SECURITY.md and `WalletType::is_verifiable`."
    )]
    WalletTypeNotVerifiable(WalletType),

    #[error(
        "unsupported XMSS parameter set OID 0x{0:08x}; only XMSS-SHA2_{{10,16,20}}_256 (0x01..0x03) and XMSS-SHAKE_{{10,16,20}}_256 (0x07..0x09) are accepted by the rfc8391 interop module"
    )]
    UnsupportedXmssParameterSet(u32),

    /// An XMSS tree whose hash function and height match no RFC 8391
    /// parameter set, so it has no OID to marshal a public key under.
    #[error(
        "XMSS tree with hash function {0} and height {1} has no RFC 8391 parameter set; only SHA2_256 (XMSS-SHA2_h_256) and SHAKE_128 (XMSS-SHAKE_h_256) at heights 10, 16 and 20 have an OID"
    )]
    XmssTreeHasNoRfc8391ParameterSet(XmssHashFunction, u8),

    #[error("invalid Falcon-1024 seed size {0}, expected {1}")]
    InvalidFalconSeedSize(usize, usize),

    #[error("invalid Falcon-1024 public key size {0}, expected {1}")]
    InvalidFalconPublicKeySize(usize, usize),

    /// A public key with a wrong header byte or a coefficient not below q
    /// (go-qrllib `ErrInvalidPublicKey`).
    #[error("invalid Falcon-1024 public key encoding")]
    InvalidFalconPublicKeyEncoding,

    /// Returned by [`crate::falcon1024::validate_falcon_public_key`] (and so
    /// by every Falcon-1024 public-key and private-key constructor) for a
    /// weak key: some integer multiple `multiplier * h`, `multiplier` in
    /// `[1, 1024]`, is so short that anyone could sign under the key
    /// (go-qrllib `ErrWeakPublicKey`).
    #[error(
        "Falcon-1024 public key is weak: {multiplier}*h has squared norm {squared_norm}, at most {bound} allowed"
    )]
    FalconWeakPublicKey { multiplier: u32, squared_norm: u64, bound: u64 },

    #[error("invalid Falcon-1024 private key size {0}, expected {1}")]
    InvalidFalconPrivateKeySize(usize, usize),

    /// A private key that is malformed (header byte, a coefficient outside
    /// its field), whose G cannot be recomputed, which fails the NTRU
    /// equation f*G - g*F = q, or whose (f, g) is outside the key-generation
    /// bounds (go-qrllib `ErrInvalidSecretKey`).
    #[error("invalid Falcon-1024 private key")]
    InvalidFalconPrivateKey,

    /// A detached signature or signed message shorter than its fixed prefix
    /// (go-qrllib `ErrInvalidSignatureSize`).
    #[error("Falcon-1024 signature shorter than {0} bytes")]
    FalconSignatureTooShort(usize),

    /// A malformed signature, or one that does not verify (go-qrllib
    /// `ErrInvalidSignature`).
    #[error("invalid Falcon-1024 signature")]
    InvalidFalconSignature,

    /// The signing attempt or sampler budget ran out, or the signature did
    /// not fit its encoding (go-qrllib `ErrSigningFailed`).
    #[error("Falcon-1024 signing failed")]
    FalconSigningFailed,

    #[error("Falcon-1024 secret key is zeroized")]
    FalconSecretKeyZeroized,
}

pub type Result<T> = core::result::Result<T, QrllibError>;

impl From<getrandom::Error> for QrllibError {
    fn from(value: getrandom::Error) -> Self {
        Self::Randomness(value.to_string())
    }
}

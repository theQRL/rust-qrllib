use crate::{
    ADDRESS_SIZE,
    address::{format_address, to_checksum_address, unsafe_get_address},
    descriptor::Descriptor,
    error::{QrllibError, Result},
    mldsa::{
        ML_DSA_87_PUBLIC_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE, MlDsa87, PublicKey, verify_bytes,
    },
    mnemonic::{bin_to_mnemonic, mnemonic_to_bin},
    seed::{ExtendedSeed, Seed},
    signing_context::signing_context,
    wallet_type::WalletType,
};
use zeroize::Zeroizing;

/// QRL V2.0 ML-DSA-87 wallet.
///
/// Wraps the low-level [`MlDsa87`] signer with QRL-specific address
/// derivation and a domain-separated **signing context** that
/// cryptographically binds every signature to the wallet's descriptor
/// (and, by extension, to the address derived from it). The context is
/// constructed via [`signing_context`] as
/// `"ZOND" || SIGNING_CONTEXT_VERSION || descriptor` (fixed 8 bytes);
/// a signature produced under descriptor `D1` will not verify under any
/// other descriptor `D2`, so the wallet type / metadata cannot be
/// silently re-labelled after the fact. (TOB-QRLLIB-3 framing.)
///
/// Callers do not supply the context themselves —
/// [`MlDsa87Wallet::sign`] computes it from the wallet's own
/// descriptor, and [`verify_mldsa87_wallet_signature`] computes it
/// from the `descriptor` argument it receives. Direct use of the
/// low-level [`MlDsa87`] signer skips this binding; that is correct
/// behaviour for application-supplied contexts but means the caller
/// owns context discipline themselves.
#[derive(Clone)]
pub struct MlDsa87Wallet {
    descriptor: Descriptor,
    signer: MlDsa87,
    seed: Seed,
}

// Redacting `Debug` (CIPH-RUSTQRL-1): the wallet owns the seed and signer
// secret key. The descriptor is public and safe to surface.
impl core::fmt::Debug for MlDsa87Wallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa87Wallet")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

/// Verifies a wallet-level ML-DSA-87 `signature` over `message` under
/// `public_key` and the descriptor-bound signing context
/// ([`signing_context`]`(descriptor)`). Returns `false`, and never panics,
/// when the descriptor is invalid or not ML-DSA-87, the signature has the
/// wrong length, or the signature does not verify.
///
/// `public_key` is a validated [`PublicKey`]: decode wire bytes with
/// [`PublicKey::from_bytes`], which rejects a wrong-length encoding and a
/// weak key. That validation lives at key construction rather than in the
/// FIPS 204 primitive so the primitive stays conformant (see
/// [`crate::mldsa::validate_mldsa_public_key`] for the rule); every QRL
/// client applies the same rule so a signature is valid or invalid
/// consistently across implementations.
pub fn verify_mldsa87_wallet_signature(
    message: &[u8],
    signature: &[u8],
    public_key: &PublicKey,
    descriptor: Descriptor,
) -> bool {
    if !descriptor.is_valid() || !matches!(descriptor.wallet_type(), Ok(WalletType::MlDsa87)) {
        return false;
    }

    verify_bytes(&signing_context(descriptor), message, signature, public_key).unwrap_or(false)
}

impl MlDsa87Wallet {
    pub fn generate() -> Result<Self> {
        let seed = Seed::generate()?;
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: Seed) -> Result<Self> {
        Self::from_descriptor_and_seed(Descriptor::mldsa87(), seed)
    }

    /// Builds the wallet under `descriptor`, which the caller has already
    /// checked is an ML-DSA-87 descriptor. The same descriptor keys the seed
    /// derivation, the address and the signing context.
    fn from_descriptor_and_seed(descriptor: Descriptor, seed: Seed) -> Result<Self> {
        // The temporary key seed clears on drop, including on error.
        let signer = MlDsa87::from_seed(*seed.shake256_32(descriptor))?;
        Ok(Self { descriptor, signer, seed })
    }

    pub fn from_hex_seed(value: &str) -> Result<Self> {
        let seed = Seed::from_hex(value)?;
        Self::from_seed(seed)
    }

    pub fn from_extended_seed(extended_seed: ExtendedSeed) -> Result<Self> {
        let descriptor = extended_seed.descriptor();
        // Defence in depth: `wallet_type()` only ever yields `MlDsa87` today —
        // every other code, SPHINCS+ included, errors on the `?` above — so
        // this arm is dead until `WalletType` gains a second valid variant.
        if descriptor.wallet_type()? != WalletType::MlDsa87 {
            //coverage:ignore reason=defensively-unreachable
            return Err(QrllibError::InvalidDescriptor);
        }
        Self::from_descriptor_and_seed(descriptor, extended_seed.seed())
    }

    pub fn from_hex_extended_seed(value: &str) -> Result<Self> {
        let extended_seed = ExtendedSeed::from_hex(value)?;
        Self::from_extended_seed(extended_seed)
    }

    pub fn from_mnemonic(value: &str) -> Result<Self> {
        let bytes = mnemonic_to_bin(value)?;
        let extended_seed = ExtendedSeed::from_bytes(&bytes)?;
        Self::from_extended_seed(extended_seed)
    }

    pub fn seed(&self) -> Seed {
        self.seed.clone()
    }

    pub fn extended_seed(&self) -> Result<ExtendedSeed> {
        ExtendedSeed::new(self.descriptor, &self.seed)
    }

    pub fn hex_seed(&self) -> Result<String> {
        Ok(self.extended_seed()?.to_hex_prefixed())
    }

    pub fn mnemonic(&self) -> Result<String> {
        bin_to_mnemonic(self.extended_seed()?.as_bytes())
    }

    pub fn descriptor(&self) -> Descriptor {
        self.descriptor
    }

    /// Returns the wallet's validated ML-DSA-87 [`PublicKey`], ready to pass
    /// to [`verify_mldsa87_wallet_signature`].
    pub fn public_key(&self) -> PublicKey {
        self.signer.public_key()
    }

    /// Returns the packed public-key bytes (`rho || t1`) for serialisation
    /// and address derivation; equivalent to `self.public_key().to_bytes()`.
    pub fn public_key_bytes(&self) -> [u8; ML_DSA_87_PUBLIC_KEY_SIZE] {
        self.signer.public_key_bytes()
    }

    pub fn secret_key(&self) -> Zeroizing<[u8; crate::mldsa::ML_DSA_87_SECRET_KEY_SIZE]> {
        self.signer.secret_key_bytes()
    }

    pub fn address(&self) -> [u8; ADDRESS_SIZE] {
        unsafe_get_address(&self.public_key_bytes(), self.descriptor)
    }

    pub fn address_string(&self) -> String {
        format_address(&self.address())
    }

    /// Returns the EIP-55-style mixed-case checksummed string form of the
    /// wallet address (see [`crate::address::to_checksum_address`]). Use
    /// this in user-facing displays where transcription-error detection is
    /// desirable; [`Self::address_string`] remains the canonical lowercase
    /// form for backward compatibility with code that string-compares
    /// addresses.
    pub fn checksum_address_string(&self) -> String {
        to_checksum_address(&self.address())
    }

    /// Produce an ML-DSA-87 signature over `message` using the
    /// descriptor-bound signing context. Hedged by default per
    /// FIPS 204 §3.4 (TOB-QRLLIB-6): each call mixes fresh
    /// `crypto/rand` randomness into the per-signature value, so two
    /// signs over the same message produce distinct signatures, both
    /// of which verify under the same public key and descriptor.
    ///
    /// For protocols that require deterministic signatures (e.g.
    /// RANDAO-style verifiable beacon contributions) use
    /// [`MlDsa87Wallet::sign_deterministic`].
    pub fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
        self.signer.sign(&signing_context(self.descriptor), message)
    }

    /// FIPS 204 §3.4 deterministic-mode counterpart to
    /// [`MlDsa87Wallet::sign`]. Same `(wallet, message)` always yields
    /// the same signature bytes. **Use only when the deterministic
    /// property is itself a security or protocol requirement.**
    /// (TOB-QRLLIB-6.)
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<[u8; ML_DSA_87_SIGNATURE_SIZE]> {
        self.signer.sign_deterministic(&signing_context(self.descriptor), message)
    }

    pub fn zeroize(&mut self) {
        self.seed.zeroize();
        self.signer.zeroize();
    }
}

impl Drop for MlDsa87Wallet {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        address::is_valid_address,
        mldsa::{ML_DSA_87_SIGNATURE_SIZE, PublicKey},
        seed::{ExtendedSeed, Seed},
        signing_context::signing_context,
        wallet::{MlDsa87Wallet, verify_mldsa87_wallet_signature},
    };

    #[test]
    fn deterministic_wallet_generation_matches_seed() {
        let seed = Seed::from_bytes(&[3_u8; crate::SEED_SIZE]).expect("seed");
        let wallet_a = MlDsa87Wallet::from_seed(seed.clone()).expect("wallet");
        let wallet_b = MlDsa87Wallet::from_seed(seed).expect("wallet");

        assert_eq!(wallet_a.public_key(), wallet_b.public_key());
        assert_eq!(wallet_a.public_key_bytes(), wallet_b.public_key_bytes());
        assert_eq!(
            PublicKey::from_bytes(&wallet_a.public_key_bytes()).expect("wallet key validates"),
            wallet_a.public_key()
        );
        assert_eq!(wallet_a.address(), wallet_b.address());
        assert_eq!(wallet_a.descriptor(), wallet_b.descriptor());
    }

    #[test]
    fn extended_seed_and_mnemonic_round_trip() {
        let seed = Seed::from_bytes(&[1_u8; crate::SEED_SIZE]).expect("seed");
        let wallet = MlDsa87Wallet::from_seed(seed).expect("wallet");
        let extended_seed = wallet.extended_seed().expect("extended seed");
        let hex_seed = wallet.hex_seed().expect("hex seed");
        let mnemonic = wallet.mnemonic().expect("mnemonic");

        assert_eq!(
            MlDsa87Wallet::from_hex_extended_seed(&hex_seed).expect("wallet from hex").address(),
            wallet.address()
        );
        assert_eq!(
            MlDsa87Wallet::from_mnemonic(&mnemonic).expect("wallet from mnemonic").address(),
            wallet.address()
        );
        assert_eq!(
            ExtendedSeed::from_hex(&hex_seed).expect("extended seed from hex"),
            extended_seed
        );
    }

    #[test]
    fn wallet_signatures_verify() {
        let wallet =
            MlDsa87Wallet::from_seed(Seed::from_bytes(&[4_u8; crate::SEED_SIZE]).expect("seed"))
                .expect("wallet");
        let message = b"browser-ready signatures";
        let signature = wallet.sign(message).expect("sign");

        assert!(verify_mldsa87_wallet_signature(
            message,
            &signature,
            &wallet.public_key(),
            wallet.descriptor(),
        ));
        assert!(!verify_mldsa87_wallet_signature(
            b"tampered",
            &signature,
            &wallet.public_key(),
            wallet.descriptor(),
        ));
        assert!(!verify_mldsa87_wallet_signature(
            message,
            &[0_u8; ML_DSA_87_SIGNATURE_SIZE - 1],
            &wallet.public_key(),
            wallet.descriptor(),
        ));
    }

    #[test]
    fn wallet_exposes_valid_qrl_address_format() {
        let wallet =
            MlDsa87Wallet::from_seed(Seed::from_bytes(&[8_u8; crate::SEED_SIZE]).expect("seed"))
                .expect("wallet");
        assert!(is_valid_address(&wallet.address_string()));
    }

    #[test]
    fn wallet_checksum_address_string_is_q_prefixed() {
        let wallet =
            MlDsa87Wallet::from_seed(Seed::from_bytes(&[9_u8; crate::SEED_SIZE]).expect("seed"))
                .expect("wallet");
        let checksummed = wallet.checksum_address_string();
        assert!(
            checksummed.starts_with('Q'),
            "checksummed address must keep the uppercase Q prefix"
        );
        assert_eq!(checksummed.len(), wallet.address_string().len());
    }

    /// Specification conformance vector for the ML-DSA-87 wallet. The
    /// key-generation seed is `SHAKE256(descriptor || seed, 32)` over the
    /// 3-byte descriptor and the raw 48-byte wallet seed, and every value below must be byte-identical in go-qrllib and
    /// `@theqrl/wallet.js`; do not change one side without the others.
    #[test]
    fn wallet_derivation_matches_specification_vector() {
        use sha2::{Digest, Sha256};

        const EXTENDED_SEED: &str = "0x010000f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28";
        let message = b"ML-DSA-87 test message for signing";

        let wallet = MlDsa87Wallet::from_hex_extended_seed(EXTENDED_SEED).expect("wallet");
        assert_eq!(wallet.hex_seed().expect("hex seed"), EXTENDED_SEED);
        assert_eq!(
            hex::encode(wallet.seed().shake256_32(wallet.descriptor()).as_slice()),
            "6c5e4ee9d432d2a7b8bc8340f483df360228201964baa46d964b8f30032a4a1d"
        );
        assert_eq!(hex::encode(signing_context(wallet.descriptor())), "5a4f4e4401010000");
        assert_eq!(
            hex::encode(Sha256::digest(wallet.public_key_bytes())),
            "9d93105dd43b3b54abbb3898c09894a5642305464cf16f0ffe3a212838f44840"
        );
        assert_eq!(
            hex::encode(Sha256::digest(wallet.secret_key().as_slice())),
            "3e2e4f9756056d1a1633f8ee776c35a4a34a16386565d4cb268b34e134384978"
        );
        assert_eq!(
            wallet.address_string(),
            "Qb08ac5336f828984808066e492749479e6bfe7492c045dc615c753576dc55343f9c07b3f390eb0903d537860a455b9d79f5508ead1d15d1e6d7bff1abe3952cb"
        );
        assert_eq!(
            wallet.checksum_address_string(),
            "Qb08ac5336F828984808066E492749479e6bFe7492C045dC615c753576dC55343f9c07B3F390eB0903d537860a455B9d79f5508EaD1d15d1E6d7bFF1Abe3952cB"
        );

        let signature = wallet.sign_deterministic(message).expect("signature");
        assert_eq!(signature.len(), ML_DSA_87_SIGNATURE_SIZE);
        assert_eq!(
            hex::encode(Sha256::digest(signature)),
            "6e27e2549d249ec1d0489e4281651b78859946a657a3d608c8aaa80d12ab14e3"
        );
        assert!(verify_mldsa87_wallet_signature(
            message,
            &signature,
            &wallet.public_key(),
            wallet.descriptor(),
        ));
    }
}

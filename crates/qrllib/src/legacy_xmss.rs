use crate::{
    bin_to_mnemonic,
    error::{QrllibError, Result},
    xmss::{
        XMSS_MAX_HEIGHT, XMSS_MAX_SIGNATURE_SIZE, XMSS_PUBLIC_KEY_SIZE, XMSS_SEED_SIZE, Xmss,
        XmssHashFunction, XmssHeight, get_xmss_height_from_sig_size, verify_xmss,
    },
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const LEGACY_XMSS_DESCRIPTOR_SIZE: usize = 3;
pub const LEGACY_XMSS_SEED_SIZE: usize = XMSS_SEED_SIZE;
pub const LEGACY_XMSS_EXTENDED_SEED_SIZE: usize =
    LEGACY_XMSS_DESCRIPTOR_SIZE + LEGACY_XMSS_SEED_SIZE;
pub const LEGACY_XMSS_ADDRESS_SIZE: usize = 39;
pub const LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE: usize =
    LEGACY_XMSS_DESCRIPTOR_SIZE + XMSS_PUBLIC_KEY_SIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LegacyWalletType {
    Xmss = 0,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LegacyAddrFormatType {
    Sha2562x = 0,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QrlDescriptor {
    hash_function: XmssHashFunction,
    signature_type: LegacyWalletType,
    height: XmssHeight,
    addr_format_type: LegacyAddrFormatType,
}

/// Legacy QRL XMSS wallet wrapper.
///
/// Wraps an [`Xmss`] signer with the QRL descriptor, 48-byte QRL seed, and
/// address-format metadata required for legacy QRL addresses.
///
/// Inherits the XMSS statefulness contract from [`Xmss`]: this type does
/// **not** implement [`Clone`], and restoring from backup without reconciling
/// the OTS index causes one-time-key reuse. See the [`Xmss`] docs and
/// `SECURITY.md` for the full threat model and operational rules.
pub struct LegacyXmssWallet {
    seed: [u8; LEGACY_XMSS_SEED_SIZE],
    descriptor: QrlDescriptor,
    xmss: Xmss,
}

// Redacting `Debug` (CIPH-RUSTQRL-1): `seed` is secret material. The descriptor
// is public, and the inner `Xmss` has its own redacting `Debug` (which surfaces
// only the public height / hash function / OTS index).
impl core::fmt::Debug for LegacyXmssWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacyXmssWallet")
            .field("descriptor", &self.descriptor)
            .field("xmss", &self.xmss)
            .finish_non_exhaustive()
    }
}

impl TryFrom<u8> for LegacyWalletType {
    type Error = QrllibError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Xmss),
            _ => Err(QrllibError::InvalidLegacyWalletType(value)),
        }
    }
}

impl LegacyWalletType {
    pub fn is_valid(self) -> bool {
        matches!(self, Self::Xmss)
    }
}

impl TryFrom<u8> for LegacyAddrFormatType {
    type Error = QrllibError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Sha2562x),
            _ => Err(QrllibError::UnsupportedLegacyAddressFormat(value)),
        }
    }
}

impl QrlDescriptor {
    pub fn new(
        height: XmssHeight,
        hash_function: XmssHashFunction,
        signature_type: LegacyWalletType,
        addr_format_type: LegacyAddrFormatType,
    ) -> Self {
        Self { hash_function, signature_type, height, addr_format_type }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != LEGACY_XMSS_DESCRIPTOR_SIZE {
            return Err(QrllibError::InvalidDescriptorSize(
                bytes.len(),
                LEGACY_XMSS_DESCRIPTOR_SIZE,
            ));
        }

        Ok(Self {
            hash_function: XmssHashFunction::try_from(bytes[0] & 0x0f)?,
            signature_type: LegacyWalletType::try_from((bytes[0] >> 4) & 0x0f)?,
            height: XmssHeight::from_descriptor_byte(bytes[1])?,
            addr_format_type: LegacyAddrFormatType::try_from((bytes[1] & 0xf0) >> 4)?,
        })
    }

    pub fn from_extended_seed(bytes: &[u8; LEGACY_XMSS_EXTENDED_SEED_SIZE]) -> Result<Self> {
        Self::from_bytes(&bytes[..LEGACY_XMSS_DESCRIPTOR_SIZE])
    }

    pub fn from_extended_public_key(
        bytes: &[u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE],
    ) -> Result<Self> {
        Self::from_bytes(&bytes[..LEGACY_XMSS_DESCRIPTOR_SIZE])
    }

    pub fn hash_function(&self) -> XmssHashFunction {
        self.hash_function
    }

    pub fn signature_type(&self) -> LegacyWalletType {
        self.signature_type
    }

    pub fn height(&self) -> XmssHeight {
        self.height
    }

    pub fn addr_format_type(&self) -> LegacyAddrFormatType {
        self.addr_format_type
    }

    pub fn to_bytes(self) -> [u8; LEGACY_XMSS_DESCRIPTOR_SIZE] {
        let mut output = [0_u8; LEGACY_XMSS_DESCRIPTOR_SIZE];
        output[0] = ((self.signature_type as u8) << 4) | ((self.hash_function as u8) & 0x0f);
        output[1] = ((self.addr_format_type as u8) << 4)
            | self.height.descriptor_byte().unwrap_or_default();
        output
    }
}

pub fn get_xmss_address_from_pk(
    extended_public_key: [u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE],
) -> Result<[u8; LEGACY_XMSS_ADDRESS_SIZE]> {
    let descriptor = QrlDescriptor::from_extended_public_key(&extended_public_key)?;
    // Coverage: unreachable today because `LegacyAddrFormatType` has a single
    // variant (`Sha2562x`); `TryFrom<u8>` already rejects any other byte at
    // parse time. Kept as a forward-compatibility checkpoint so that adding a
    // new variant forces explicit handling here.
    if descriptor.addr_format_type() != LegacyAddrFormatType::Sha2562x {
        //coverage:ignore start reason=defensively-unreachable
        return Err(QrllibError::UnsupportedLegacyAddressFormat(
            descriptor.addr_format_type() as u8
        ));
        //coverage:ignore end
    }

    let mut address = [0_u8; LEGACY_XMSS_ADDRESS_SIZE];
    let descriptor_bytes = descriptor.to_bytes();
    address[..LEGACY_XMSS_DESCRIPTOR_SIZE].copy_from_slice(&descriptor_bytes);

    let hashed_key = Sha256::digest(extended_public_key);
    address[LEGACY_XMSS_DESCRIPTOR_SIZE..LEGACY_XMSS_DESCRIPTOR_SIZE + 32]
        .copy_from_slice(&hashed_key);

    let checksum = Sha256::digest(&address[..LEGACY_XMSS_DESCRIPTOR_SIZE + 32]);
    address[LEGACY_XMSS_DESCRIPTOR_SIZE + 32..].copy_from_slice(&checksum[28..32]);
    Ok(address)
}

pub fn is_valid_xmss_address(address: [u8; LEGACY_XMSS_ADDRESS_SIZE]) -> bool {
    let Ok(descriptor) = QrlDescriptor::from_bytes(&address[..LEGACY_XMSS_DESCRIPTOR_SIZE]) else {
        return false;
    };
    // Coverage: see `get_xmss_address_from_pk` — single-variant forward-compat guard.
    if descriptor.addr_format_type() != LegacyAddrFormatType::Sha2562x {
        //coverage:ignore reason=defensively-unreachable
        return false;
    }

    let checksum = Sha256::digest(&address[..LEGACY_XMSS_DESCRIPTOR_SIZE + 32]);
    address[LEGACY_XMSS_DESCRIPTOR_SIZE + 32..] == checksum[28..32]
}

impl LegacyXmssWallet {
    pub fn new_from_seed(
        seed: [u8; LEGACY_XMSS_SEED_SIZE],
        height: XmssHeight,
        hash_function: XmssHashFunction,
        addr_format_type: LegacyAddrFormatType,
    ) -> Result<Self> {
        // Coverage: unreachable today because every `XmssHeight` constructor
        // (`new`, `from_u32`, `from_descriptor_byte`) already enforces
        // `value <= XMSS_MAX_HEIGHT`. Kept as a defence-in-depth guard against
        // a future constructor that might skip the check.
        if height.as_u8() > XMSS_MAX_HEIGHT {
            //coverage:ignore reason=defensively-unreachable
            return Err(QrllibError::InvalidXmssHeight(height.as_u8()));
        }

        let descriptor =
            QrlDescriptor::new(height, hash_function, LegacyWalletType::Xmss, addr_format_type);
        let xmss = Xmss::initialize_tree(height, hash_function, &seed)?;

        Ok(Self { seed, descriptor, xmss })
    }

    pub fn new_from_extended_seed(
        extended_seed: [u8; LEGACY_XMSS_EXTENDED_SEED_SIZE],
    ) -> Result<Self> {
        let descriptor = QrlDescriptor::from_extended_seed(&extended_seed)?;
        let mut seed = [0_u8; LEGACY_XMSS_SEED_SIZE];
        seed.copy_from_slice(&extended_seed[LEGACY_XMSS_DESCRIPTOR_SIZE..]);
        let xmss = Xmss::initialize_tree(descriptor.height(), descriptor.hash_function(), &seed)?;

        Ok(Self { seed, descriptor, xmss })
    }

    /// Generate a brand-new legacy XMSS wallet from fresh OS randomness.
    ///
    /// go-qrllib CIPH-QRLLIB-3: `SHAKE_128` (SHAKE128 with a 32-byte output,
    /// the hash of the RFC 8391 XMSS-SHAKE_h_256 family) has a reduced
    /// quantum-security margin. It is not approved by NIST SP 800-208 and is
    /// retained solely for compatibility with existing v1 addresses. New
    /// issuance is therefore refused under it — use `SHAKE_256` or `SHA2_256`.
    /// Reconstructing an
    /// existing `SHAKE_128` wallet from a caller-supplied seed
    /// ([`Self::new_from_seed`]), an extended seed
    /// ([`Self::new_from_extended_seed`]), or the raw [`Xmss`] primitives, and
    /// verifying existing `SHAKE_128` signatures, all remain unaffected.
    pub fn new(height: XmssHeight, hash_function: XmssHashFunction) -> Result<Self> {
        if hash_function == XmssHashFunction::Shake128 {
            return Err(QrllibError::LegacyXmssHashNotIssuable(hash_function));
        }

        let mut seed = [0_u8; LEGACY_XMSS_SEED_SIZE];
        getrandom::getrandom(&mut seed)?;
        Self::new_from_seed(seed, height, hash_function, LegacyAddrFormatType::Sha2562x)
    }

    pub fn set_index(&mut self, new_index: u32) -> Result<()> {
        self.xmss.set_index(new_index)
    }

    pub fn height(&self) -> XmssHeight {
        self.xmss.height()
    }

    pub fn seed(&self) -> Zeroizing<[u8; LEGACY_XMSS_SEED_SIZE]> {
        Zeroizing::new(self.seed)
    }

    pub fn extended_seed(&self) -> [u8; LEGACY_XMSS_EXTENDED_SEED_SIZE] {
        let mut output = [0_u8; LEGACY_XMSS_EXTENDED_SEED_SIZE];
        let descriptor = self.descriptor.to_bytes();
        output[..LEGACY_XMSS_DESCRIPTOR_SIZE].copy_from_slice(&descriptor);
        output[LEGACY_XMSS_DESCRIPTOR_SIZE..].copy_from_slice(&self.seed);
        output
    }

    pub fn hex_seed(&self) -> String {
        format!("0x{}", hex::encode(self.extended_seed()))
    }

    pub fn mnemonic(&self) -> Result<String> {
        bin_to_mnemonic(&self.extended_seed())
    }

    pub fn root(&self) -> Vec<u8> {
        self.xmss.root()
    }

    pub fn public_key(&self) -> [u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE] {
        let mut output = [0_u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE];
        let descriptor = self.descriptor.to_bytes();
        let root = self.root();
        let public_seed = self.xmss.public_seed();

        output[..LEGACY_XMSS_DESCRIPTOR_SIZE].copy_from_slice(&descriptor);
        output[LEGACY_XMSS_DESCRIPTOR_SIZE..LEGACY_XMSS_DESCRIPTOR_SIZE + 32]
            .copy_from_slice(&root);
        output[LEGACY_XMSS_DESCRIPTOR_SIZE + 32..].copy_from_slice(&public_seed);
        output
    }

    pub fn secret_key(&self) -> Zeroizing<Vec<u8>> {
        self.xmss.secret_key()
    }

    pub fn address(&self) -> Result<[u8; LEGACY_XMSS_ADDRESS_SIZE]> {
        get_xmss_address_from_pk(self.public_key())
    }

    pub fn index(&self) -> u32 {
        self.xmss.index()
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        self.xmss.sign(message)
    }

    pub fn descriptor(&self) -> QrlDescriptor {
        self.descriptor
    }

    pub fn zeroize(&mut self) {
        self.seed.zeroize();
        self.xmss.zeroize();
    }
}

impl Drop for LegacyXmssWallet {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Verifies a legacy XMSS `signature` of `message` under an extended public
/// key (descriptor followed by the public key), returning `false` for any
/// malformed input. As in QRL v1 mainnet, the address-format nibble and the
/// reserved descriptor byte are ignored here.
pub fn verify_legacy_xmss(
    message: &[u8],
    signature: &[u8],
    extended_public_key: [u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE],
) -> bool {
    // Checked at full width before the length is narrowed to `u32`.
    if signature.len() > XMSS_MAX_SIGNATURE_SIZE {
        return false;
    }
    let Ok(height) = get_xmss_height_from_sig_size(signature.len() as u32, 16) else {
        return false;
    };
    // QRL v1 mainnet parity (qrllib <= v1.2.4, go-qrllib
    // `v1_mainnet_parity_test.go`): the address format is checked only at
    // address derivation, never on verify, and byte 2 is ignored on parse.
    // The address-format nibble is therefore masked out here; it still
    // reaches `get_xmss_address_from_pk` and `is_valid_xmss_address`, which
    // reject anything but SHA256_2X.
    let mut descriptor_bytes = [0_u8; LEGACY_XMSS_DESCRIPTOR_SIZE];
    descriptor_bytes.copy_from_slice(&extended_public_key[..LEGACY_XMSS_DESCRIPTOR_SIZE]);
    descriptor_bytes[1] &= 0x0f;
    let Ok(descriptor) = QrlDescriptor::from_bytes(&descriptor_bytes) else {
        return false;
    };
    // Coverage: unreachable today because `LegacyWalletType` has a single
    // variant (`Xmss`); `TryFrom<u8>` already rejects any other byte at parse
    // time. Kept as a forward-compatibility checkpoint.
    if descriptor.signature_type() != LegacyWalletType::Xmss {
        //coverage:ignore reason=defensively-unreachable
        return false;
    }
    if descriptor.height() != height {
        return false;
    }

    verify_xmss(
        descriptor.hash_function(),
        message,
        signature,
        &extended_public_key[LEGACY_XMSS_DESCRIPTOR_SIZE..],
    )
}

#[cfg(test)]
mod tests {
    use super::{
        LEGACY_XMSS_ADDRESS_SIZE, LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE,
        LEGACY_XMSS_EXTENDED_SEED_SIZE, LEGACY_XMSS_SEED_SIZE, LegacyAddrFormatType,
        LegacyWalletType, LegacyXmssWallet, QrlDescriptor, get_xmss_address_from_pk,
        is_valid_xmss_address, verify_legacy_xmss,
    };
    use crate::QrllibError;
    use crate::xmss::{XmssHashFunction, XmssHeight};

    fn zero_seed_wallet(height: u8) -> LegacyXmssWallet {
        LegacyXmssWallet::new_from_seed(
            [0_u8; LEGACY_XMSS_SEED_SIZE],
            XmssHeight::new(height).expect("height"),
            XmssHashFunction::Shake128,
            LegacyAddrFormatType::Sha2562x,
        )
        .expect("wallet")
    }

    #[test]
    fn legacy_descriptor_round_trip_matches_go_layout() {
        let descriptor = QrlDescriptor::new(
            XmssHeight::new(6).expect("height"),
            XmssHashFunction::Shake256,
            LegacyWalletType::Xmss,
            LegacyAddrFormatType::Sha2562x,
        );
        let bytes = descriptor.to_bytes();
        let recovered = QrlDescriptor::from_bytes(&bytes).expect("descriptor");
        assert_eq!(recovered.height().as_u8(), 6);
        assert_eq!(recovered.hash_function(), XmssHashFunction::Shake256);
        assert_eq!(recovered.signature_type(), LegacyWalletType::Xmss);
        assert_eq!(recovered.addr_format_type(), LegacyAddrFormatType::Sha2562x);
    }

    #[test]
    fn legacy_wallet_known_zero_seed_vectors_match_go() {
        let wallet = zero_seed_wallet(4);
        assert_eq!(
            hex::encode(wallet.public_key()),
            "010200c25188b585f731c128e2b457069eafd1e3fa3961605af8c58a1aec4d82ac316d3191da3442686282b3d5160f25cf162a517fd2131f83fbf2698a58f9c46afc5d"
        );
        assert_eq!(
            hex::encode(wallet.address().expect("address")),
            "01020095f03f084bcb29b96b0529c17ce92c54c1e8290193a93803812ead95e8e6902506b67897"
        );
        assert_eq!(
            hex::encode(wallet.extended_seed()),
            "010200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn legacy_wallet_height_six_vector_matches_go() {
        let wallet = zero_seed_wallet(6);
        assert_eq!(
            hex::encode(wallet.public_key()),
            "010300859060f15adc3825adeec85c7483d868e898bc5117d0cff04ab1343916d407af3191da3442686282b3d5160f25cf162a517fd2131f83fbf2698a58f9c46afc5d"
        );
        assert_eq!(
            hex::encode(wallet.address().expect("address")),
            "0103008b0e18dd0bac2c3fdc9a48e10fc466eef899ef074449d12ddf050317b2083527aee74bc3"
        );
    }

    #[test]
    fn legacy_wallet_mnemonic_matches_go_zero_seed_fixture() {
        let wallet = zero_seed_wallet(4);
        assert_eq!(
            wallet.mnemonic().expect("mnemonic"),
            "absorb bunny aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback aback"
        );
    }

    #[test]
    fn legacy_wallet_sign_and_verify_round_trip() {
        let mut wallet = zero_seed_wallet(4);
        let message = b"legacy xmss";
        let signature = wallet.sign(message).expect("signature");
        assert!(verify_legacy_xmss(message, &signature, wallet.public_key()));
        assert!(!verify_legacy_xmss(b"tampered", &signature, wallet.public_key()));
    }

    #[test]
    fn legacy_wallet_index_rules_match_go() {
        let mut wallet = zero_seed_wallet(4);
        assert!(wallet.set_index(15).is_ok());
        assert_eq!(wallet.index(), 15);
        assert!(wallet.set_index(16).is_err());
        assert!(wallet.set_index(20).is_err());
    }

    #[test]
    fn legacy_wallet_can_be_restored_from_extended_seed() {
        let wallet = zero_seed_wallet(4);
        let restored = LegacyXmssWallet::new_from_extended_seed(wallet.extended_seed())
            .expect("restored wallet");
        assert_eq!(wallet.public_key(), restored.public_key());
        assert_eq!(wallet.seed(), restored.seed());
    }

    #[test]
    fn legacy_address_validation_rejects_bad_formats() {
        let wallet = zero_seed_wallet(4);
        let address = wallet.address().expect("address");
        assert!(is_valid_xmss_address(address));

        let mut invalid = [0_u8; LEGACY_XMSS_ADDRESS_SIZE];
        invalid[0] = 0xff;
        assert!(!is_valid_xmss_address(invalid));
    }

    #[test]
    fn legacy_address_from_known_public_key_is_valid() {
        let mut public_key = [0_u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE];
        let pk = hex::decode(
            "01050043559486d0bb65088477848ad81224dca1545fa31ae33d0f49a6a0721e88f972dd9228b48b1ccf4f83adc265e00dc887b791641f7da0c577899d339b126f3d04",
        )
        .expect("hex");
        public_key.copy_from_slice(&pk);
        let address = get_xmss_address_from_pk(public_key).expect("address");
        assert!(is_valid_xmss_address(address));
    }

    #[test]
    fn legacy_descriptor_and_seed_lengths_are_stable() {
        assert_eq!(LEGACY_XMSS_EXTENDED_SEED_SIZE, 51);
        assert_eq!(LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE, 67);
    }

    #[test]
    fn legacy_public_api_and_error_paths_are_covered() {
        assert!(LegacyWalletType::Xmss.is_valid());
        assert!(matches!(
            LegacyWalletType::try_from(1),
            Err(QrllibError::InvalidLegacyWalletType(1))
        ));
        assert!(matches!(
            LegacyAddrFormatType::try_from(1),
            Err(QrllibError::UnsupportedLegacyAddressFormat(1))
        ));
        assert!(matches!(
            QrlDescriptor::from_bytes(&[0_u8; 2]),
            Err(QrllibError::InvalidDescriptorSize(_, 3))
        ));
        assert!(matches!(
            QrlDescriptor::from_bytes(&[0x0f, 0x02, 0x00]),
            Err(QrllibError::InvalidXmssHashFunction(15))
        ));
        assert!(matches!(
            QrlDescriptor::from_bytes(&[0x10, 0x02, 0x00]),
            Err(QrllibError::InvalidLegacyWalletType(1))
        ));
        assert!(matches!(
            QrlDescriptor::from_bytes(&[0x00, 0x00, 0x00]),
            Err(QrllibError::InvalidXmssHeight(0))
        ));
        assert!(matches!(
            QrlDescriptor::from_bytes(&[0x00, 0x12, 0x00]),
            Err(QrllibError::UnsupportedLegacyAddressFormat(1))
        ));

        let mut wallet =
            LegacyXmssWallet::new(XmssHeight::new(4).expect("height"), XmssHashFunction::Shake256)
                .expect("random wallet");
        assert_eq!(wallet.height().as_u8(), 4);
        assert_eq!(wallet.descriptor().signature_type(), LegacyWalletType::Xmss);
        assert_eq!(wallet.hex_seed().len(), 2 + LEGACY_XMSS_EXTENDED_SEED_SIZE * 2);
        assert_eq!(wallet.secret_key().len(), crate::xmss::XMSS_SECRET_KEY_SIZE);

        let mut unsupported_addr_pk = wallet.public_key();
        unsupported_addr_pk[1] |= 0x10;
        assert!(matches!(
            get_xmss_address_from_pk(unsupported_addr_pk),
            Err(QrllibError::UnsupportedLegacyAddressFormat(1))
        ));

        let mut invalid_address = wallet.address().expect("address");
        invalid_address[1] |= 0x10;
        assert!(!is_valid_xmss_address(invalid_address));

        let message = b"legacy error coverage";
        let signature = wallet.sign(message).expect("signature");
        assert!(!verify_legacy_xmss(message, &[0_u8; 4], wallet.public_key()));

        let mut invalid_hash_pk = wallet.public_key();
        invalid_hash_pk[0] = 0x0f;
        assert!(!verify_legacy_xmss(message, &signature, invalid_hash_pk));

        let mut invalid_type_pk = wallet.public_key();
        invalid_type_pk[0] |= 0x10;
        assert!(!verify_legacy_xmss(message, &signature, invalid_type_pk));

        let mut invalid_height_pk = wallet.public_key();
        invalid_height_pk[1] = (invalid_height_pk[1] & 0xf0) | 0x03;
        assert!(!verify_legacy_xmss(message, &signature, invalid_height_pk));

        wallet.zeroize();
        assert!(wallet.seed().iter().all(|byte| *byte == 0));
        assert!(wallet.secret_key().iter().all(|byte| *byte == 0));
    }

    /// SHAKE_128 is refused for new wallets but still accepted when an existing
    /// wallet is rebuilt from its seed.
    #[test]
    fn new_wallet_rejects_legacy_shake128_but_recovery_allows_it() {
        // go-qrllib CIPH-QRLLIB-3: refuse SHAKE_128 for freshly generated wallets
        // while keeping reconstruction of already-in-use SHAKE_128 wallets intact.
        let height = XmssHeight::new(4).expect("height");

        let rejected = LegacyXmssWallet::new(height, XmssHashFunction::Shake128)
            .expect_err("SHAKE_128 must not be issuable for new wallets");
        assert!(matches!(
            rejected,
            QrllibError::LegacyXmssHashNotIssuable(XmssHashFunction::Shake128)
        ));
        assert!(rejected.to_string().contains("SHAKE_128"));
        // The standardised hashes remain issuable for new wallets.
        assert!(LegacyXmssWallet::new(height, XmssHashFunction::Shake256).is_ok());
        assert!(LegacyXmssWallet::new(height, XmssHashFunction::Sha2_256).is_ok());

        // Reconstruct an existing SHAKE_128 wallet from a caller-supplied raw
        // seed, then from its descriptor-carrying extended seed; both work and
        // reproduce the same tree, and the recovered signer still signs/verifies.
        let seed = [7_u8; LEGACY_XMSS_SEED_SIZE];
        let from_seed = LegacyXmssWallet::new_from_seed(
            seed,
            height,
            XmssHashFunction::Shake128,
            LegacyAddrFormatType::Sha2562x,
        )
        .expect("reconstruct SHAKE_128 from raw seed");

        let mut recovered = LegacyXmssWallet::new_from_extended_seed(from_seed.extended_seed())
            .expect("reconstruct SHAKE_128 from extended seed");
        assert_eq!(recovered.descriptor().hash_function(), XmssHashFunction::Shake128);
        assert_eq!(recovered.public_key(), from_seed.public_key());

        let message = b"legacy shake128 recovery";
        let signature = recovered.sign(message).expect("sign");
        assert!(verify_legacy_xmss(message, &signature, recovered.public_key()));
    }

    /// QRL v1 mainnet descriptor rules (qrllib <= v1.2.4), ported from
    /// go-qrllib `legacywallet/xmss/v1_mainnet_parity_test.go`: byte 2 is
    /// ignored on parse and written as 0, and the address format is checked
    /// only at address derivation. Addresses funded under those rules must
    /// still migrate.
    mod v1_mainnet_parity {
        use super::{
            LEGACY_XMSS_ADDRESS_SIZE, LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE, LEGACY_XMSS_SEED_SIZE,
            LegacyAddrFormatType, LegacyWalletType, LegacyXmssWallet, QrlDescriptor, QrllibError,
            XmssHashFunction, XmssHeight, get_xmss_address_from_pk, is_valid_xmss_address,
            verify_legacy_xmss,
        };
        use sha2::{Digest, Sha256};

        /// Recomputes the trailing checksum so an address differs from a valid
        /// one only in the field under test.
        fn with_checksum(
            mut address: [u8; LEGACY_XMSS_ADDRESS_SIZE],
        ) -> [u8; LEGACY_XMSS_ADDRESS_SIZE] {
            let checksum = Sha256::digest(&address[..3 + 32]);
            address[3 + 32..].copy_from_slice(&checksum[28..]);
            address
        }

        /// A height-4 SHAKE256 wallet with a signed message, its extended public key
        /// and its address.
        fn fixture() -> (
            Vec<u8>,
            Vec<u8>,
            [u8; LEGACY_XMSS_EXTENDED_PUBLIC_KEY_SIZE],
            [u8; LEGACY_XMSS_ADDRESS_SIZE],
        ) {
            let mut seed = [0_u8; LEGACY_XMSS_SEED_SIZE];
            for (i, b) in seed.iter_mut().enumerate() {
                *b = i as u8;
            }
            let mut wallet = LegacyXmssWallet::new_from_seed(
                seed,
                XmssHeight::new(4).expect("height"),
                XmssHashFunction::Shake256,
                LegacyAddrFormatType::Sha2562x,
            )
            .expect("wallet");
            let message = b"v1 parity".to_vec();
            let signature = wallet.sign(&message).expect("sign");
            let epk = wallet.public_key();
            let address = get_xmss_address_from_pk(epk).expect("address");
            assert!(verify_legacy_xmss(&message, &signature, epk));
            assert!(is_valid_xmss_address(address));
            (message, signature, epk, address)
        }

        /// A signature longer than the tallest tree's does not verify, even with
        /// a valid signature at the front.
        #[test]
        fn verify_rejects_signature_longer_than_max_size() {
            let (message, signature, epk, _) = fixture();
            let mut over = signature;
            over.resize(crate::xmss::XMSS_MAX_SIGNATURE_SIZE + 1, 0);
            assert!(!verify_legacy_xmss(&message, &over, epk));
        }

        /// Byte 2 of the extended public key is ignored on verify and zeroed in the
        /// derived address, though the raw key bytes still feed the address hash.
        #[test]
        fn reserved_byte_ignored_on_parse() {
            let (message, signature, epk, address) = fixture();
            for b in [0x01_u8, 0x80, 0xff] {
                let mut bad = epk;
                bad[2] = b;
                assert!(verify_legacy_xmss(&message, &signature, bad), "byte 2 = {b:#04x}");
                let got = get_xmss_address_from_pk(bad).expect("address");
                assert_eq!(got[2], 0, "byte 2 = {b:#04x}: address byte 2");
                assert_ne!(got, address, "byte 2 = {b:#04x}: the raw PK is hashed");
                assert!(is_valid_xmss_address(got));
            }
        }

        /// An unsupported address format verifies but is refused when an address is
        /// derived or validated.
        #[test]
        fn addr_format_checked_only_at_address_derivation() {
            let (message, signature, epk, address) = fixture();
            let mut bad = epk;
            bad[1] = (bad[1] & 0x0f) | (0x01 << 4);
            assert!(verify_legacy_xmss(&message, &signature, bad));
            assert!(matches!(
                get_xmss_address_from_pk(bad),
                Err(QrllibError::UnsupportedLegacyAddressFormat(1))
            ));
            let mut bad_address = address;
            bad_address[1] = (bad_address[1] & 0x0f) | (0x01 << 4);
            assert!(!is_valid_xmss_address(with_checksum(bad_address)));
        }

        /// Multisig descriptors parse as neither an XMSS descriptor nor an XMSS
        /// address.
        #[test]
        fn multisig_descriptor_is_not_xmss() {
            for descriptor in [[0x11_u8, 0x00, 0x00], [0x11, 0x01, 0x00]] {
                assert!(QrlDescriptor::from_bytes(&descriptor).is_err());
                let mut address = [0_u8; LEGACY_XMSS_ADDRESS_SIZE];
                address[..3].copy_from_slice(&descriptor);
                assert!(!is_valid_xmss_address(with_checksum(address)));
            }
        }

        /// An encoded descriptor always carries a zero reserved byte.
        #[test]
        fn to_bytes_normalises_reserved_byte() {
            let descriptor = QrlDescriptor::new(
                XmssHeight::new(10).expect("height"),
                XmssHashFunction::Sha2_256,
                LegacyWalletType::Xmss,
                LegacyAddrFormatType::Sha2562x,
            );
            assert_eq!(descriptor.to_bytes()[2], 0);
        }
    }
}

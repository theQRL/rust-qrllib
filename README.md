# rust-qrllib

Rust implementation of the Quantum Resistant Ledger cryptographic library, with native Rust APIs and wasm-bindgen bindings for browser use.

[![codecov](https://codecov.io/gh/theQRL/rust-qrllib/branch/main/graph/badge.svg)](https://codecov.io/gh/theQRL/rust-qrllib)

## Overview

`rust-qrllib` provides post-quantum signature schemes — plus an ML-KEM-1024 key-encapsulation primitive and a Falcon-1024 signature primitive — and QRL wallet/address helpers for native Rust and WebAssembly consumers.

Supported algorithms:

| Algorithm | Type | Standard | Use case |
|-----------|------|----------|----------|
| ML-DSA-87 | Lattice-based | FIPS 204 | Primary stateless signature scheme |
| ML-KEM-1024 | Lattice-based (KEM) | FIPS 203 | Key-encapsulation primitive (not a signature); standalone, not wallet-integrated |
| Falcon-1024 | Lattice-based (NTRU) | Falcon round-3 submission (pre-FIPS 206) — see Falcon notes | Signature primitive, `falcon1024`; standalone, not wallet-integrated |
| SPHINCS+-256s robust | Hash-based | SPHINCS+ submission (pre-FIPS 205) — see SPHINCS+ notes | Stateless primitive; wallet path (issuance **and** verification) gated pending QRL's SLH-DSA parameter-set choice |
| XMSS | Hash-based | Pre-standardisation; see XMSS notes | QRL v1 → v2 migration |

> **Critical — XMSS is stateful.** Reusing an OTS index can completely break
> signature security. Persist the advanced index before using a signature,
> never sign concurrently with the same key, and reconcile restored backups
> against an append-only high-water mark. See [Safe XMSS Usage](#safe-xmss-usage)
> and [SECURITY.md](SECURITY.md#xmss-state-management).

## Workspace

| Path | Purpose |
|------|---------|
| `crates/qrllib` | Core Rust library |
| `crates/qrllib-wasm` | wasm-bindgen wrappers for browser use |
| `demo` | Vue + Tailwind demo app using the compiled wasm package |
| `.github/workflows` | Rust-native CI, ACVP, cross-verification, release, security, and demo deployment workflows |

## Installation

Use the published crate:

```toml
[dependencies]
qrllib = "0.1"
```

For development against a checkout, use the workspace path instead:

```toml
[dependencies]
qrllib = { path = "crates/qrllib" }
```

Generate the complete Rust API reference locally:

```bash
cargo doc -p qrllib --no-deps --open
```

The repository CI currently tests with Rust 1.95.0. The browser demo and npm
package build use Node.js 24.13.0 and wasm-pack 0.14.0; the exact versions are
recorded in `.github/workflows`.

## Native Rust API

### Wallet-Level API

Wallet APIs include QRL descriptors, address derivation, seeds, extended seeds, mnemonics, signing, and wallet-specific verification.

**Pre-release wallet changes.** V2 wallets now derive key seeds with
`SHAKE256(descriptor || wallet_seed, n)`. Restoring an earlier v2 seed or
mnemonic produces different keys and a different address. Regenerate
pre-release wallets. Legacy XMSS is unchanged.

- `Seed::shake256_32(descriptor)` for ML-DSA-87 and `Seed::shake256_96(descriptor)`
  for experimental SPHINCS+-256s replace `Seed::sha256` and the variable-length
  `Seed::shake256`. Both return fixed-size arrays that clear on drop.
- `get_address` checks the descriptor first, then applies the same public-key
  validation as `MlDsa87PublicKey::from_bytes`. It now returns
  `QrllibError::WeakPublicKey` for weak keys.

| API | Purpose |
|-----|---------|
| `MlDsa87Wallet` | ML-DSA-87 QRL wallet wrapper |
| `SphincsPlus256sWallet` | SPHINCS+-256s robust QRL wallet wrapper |
| `LegacyXmssWallet` | Legacy XMSS QRL wallet wrapper |
| `verify_mldsa87_wallet_signature` | Verify ML-DSA-87 wallet signatures with descriptor binding |
| `verify_sphincsplus_wallet_signature` | Verify SPHINCS+ wallet signatures with descriptor binding (gated — see SPHINCS+ notes) |
| `verify_legacy_xmss` | Verify legacy XMSS signatures |

Wallet-level `sign` / `verify_*` bind every signature to its descriptor via a fixed 8-byte domain-separated context: `"ZOND" || SIGNING_CONTEXT_VERSION || descriptor`. ML-DSA-87 passes it as the FIPS 204 ctx parameter; SPHINCS+-256s prepends it to the message. Callers do not need to construct the context themselves — wallet helpers do it internally — but `qrllib::signing_context(descriptor)` is exposed for parity with go-qrllib. Bumping `SIGNING_CONTEXT_VERSION` is a hard break of the signature wire format.

Common wallet construction/restoration methods:

| Type | Constructors |
|------|--------------|
| `MlDsa87Wallet` | `generate`, `from_seed`, `from_hex_seed`, `from_extended_seed`, `from_hex_extended_seed`, `from_mnemonic` |
| `SphincsPlus256sWallet` | `generate`, `from_seed`, `from_hex_seed`, `from_extended_seed`, `from_hex_extended_seed`, `from_mnemonic` |
| `LegacyXmssWallet` | `new`, `new_from_seed`, `new_from_extended_seed` |

Common wallet accessors:

| Type | Accessors |
|------|-----------|
| `MlDsa87Wallet` | `seed`, `extended_seed`, `hex_seed`, `mnemonic`, `descriptor`, `public_key` (validated `MlDsa87PublicKey`), `public_key_bytes`, `secret_key`, `address`, `address_string`, `checksum_address_string`, `sign` (hedged), `sign_deterministic`, `zeroize` |
| `SphincsPlus256sWallet` | `seed`, `extended_seed`, `hex_seed`, `mnemonic`, `descriptor`, `public_key`, `secret_key`, `address`, `address_string`, `sign`, `sign_attached`, `zeroize` |
| `LegacyXmssWallet` | `height`, `seed`, `extended_seed`, `hex_seed`, `mnemonic`, `root`, `public_key`, `secret_key`, `address`, `index`, `set_index`, `sign`, `descriptor`, `zeroize` |

Accessors that return secret material (`seed`, `secret_key`, `secret_key_bytes`) hand back `zeroize::Zeroizing<T>` values that clear on drop. They dereference transparently to the underlying byte array or `Vec<u8>`, so passing them to `hex::encode`, `Sha256::digest`, `.iter()`, or the verify helpers works unchanged. Explicit `.zeroize()` remains available, and every secret-bearing wallet and signer type now also implements `Drop` that zeroizes on scope exit — forgetting to call `.zeroize()` no longer leaves residual secrets in memory.

ML-DSA-87 wallet round trip:

```rust
use qrllib::{MlDsa87Wallet, Seed, verify_mldsa87_wallet_signature};

fn main() -> Result<(), qrllib::QrllibError> {
    let seed = Seed::generate()?;
    let wallet = MlDsa87Wallet::from_seed(seed)?;
    let message = b"The sleeper must awaken";
    let signature = wallet.sign(message)?;

    let ok = verify_mldsa87_wallet_signature(
        message,
        &signature,
        &wallet.public_key(),
        wallet.descriptor(),
    );

    assert!(ok);
    Ok(())
}
```

SPHINCS+-256s wallet round trip — **requires the `experimental-sphincsplus-issuance`
feature** (`cargo run --features experimental-sphincsplus-issuance`). In a default
build `from_seed` returns `QrllibError::WalletTypeNotIssuable` and
`verify_sphincsplus_wallet_signature` returns `false`, because the SPHINCS+ wallet
path is gated on both sides (see [SPHINCS+ notes](#sphincs-notes)). The raw
`SphincsPlus256s` primitive below the wallet layer needs no feature:

```rust
use qrllib::{Seed, SphincsPlus256sWallet, verify_sphincsplus_wallet_signature};

fn main() -> Result<(), qrllib::QrllibError> {
    let wallet = SphincsPlus256sWallet::from_seed(Seed::generate()?)?;
    let message = b"hash-based signatures";
    let signature = wallet.sign(message)?;

    assert!(verify_sphincsplus_wallet_signature(
        message,
        &signature,
        &wallet.public_key(),
        wallet.descriptor(),
    ));

    Ok(())
}
```

Legacy XMSS wallet round trip:

```rust
use qrllib::{LegacyXmssWallet, XmssHashFunction, XmssHeight, verify_legacy_xmss};

fn main() -> Result<(), qrllib::QrllibError> {
    let mut wallet = LegacyXmssWallet::new(
        XmssHeight::new(4)?,
        XmssHashFunction::Shake128,
    )?;
    let message = b"stateful signing";
    let signature = wallet.sign(message)?;

    assert!(verify_legacy_xmss(message, &signature, wallet.public_key()));

    // Persist wallet.index() before using or broadcasting the signature.
    Ok(())
}
```

### Low-Level Signer API

Low-level signers are available for callers that do not need wallet descriptors, addresses, mnemonics, or QRL seed formats.

| API | Purpose |
|-----|---------|
| `MlDsa87` | FIPS 204 ML-DSA-87 signer with context-aware signing |
| `SphincsPlus256s` | SPHINCS+-SHAKE-256s-robust signer |
| `Xmss` | Lower-level QRL-compatible XMSS tree signer |

Common low-level methods:

| Type | Constructors and accessors |
|------|---------------------------|
| `MlDsa87` | `generate`, `from_seed`, `from_hex_seed`, `public_key` (validated `MlDsa87PublicKey`), `public_key_bytes`, `secret_key_bytes`, `seed`, `hex_seed`, `sign` (hedged), `sign_deterministic`, `sign_attached`, `sign_attached_deterministic`, `verify`, `zeroize` |
| `SphincsPlus256s` | `generate`, `from_seed`, `from_hex_seed`, `public_key_bytes`, `secret_key_bytes`, `seed`, `hex_seed`, `sign`, `sign_attached`, `zeroize` |
| `Xmss` | `initialize_tree`, `seed`, `secret_key`, `public_seed`, `root`, `public_key`, `hash_function`, `height`, `index`, `set_index`, `sign`, `zeroize` |

Low-level verification and sealed-message helpers:

| API | Purpose |
|-----|---------|
| `mldsa::PublicKey` (`MlDsa87PublicKey` at the crate root) | Validated ML-DSA-87 public key, the only type the ML-DSA-87 verify and open helpers accept. `from_bytes` rejects a wrong-length encoding and a weak key (see below) |
| `validate_mldsa_public_key` | Checks length and key strength for `PublicKey::from_bytes`, key generation and `get_address` |
| `validate_mldsa_secret_key` | Length, then the s1/s2 encoding check every signing path applies (a 3-bit field of 5, 6 or 7 never comes from key generation and is rejected as `InvalidMlDsaSecretKeyEncoding`); for callers holding raw secret-key bytes |
| `mldsa::verify_bytes` | Verify ML-DSA-87 with explicit FIPS 204 context; takes a validated `mldsa::PublicKey`, never raw bytes |
| `sign_mldsa_with_secret_key` | Stateless ML-DSA-87 secret-key signing with explicit FIPS 204 context (hedged by default per FIPS 204 §3.4 — TOB-QRLLIB-6) |
| `sign_mldsa_with_secret_key_deterministic` | FIPS 204 §3.4 deterministic-mode opt-in (use for RANDAO-style protocols and KAT vector reproduction) |
| `open`, `extract_message`, `extract_signature` | ML-DSA-87 attached-signature helpers |
| `verify_sphincsplus_signature` | Verify detached SPHINCS+ signatures |
| `sphincsplus_open`, `sphincsplus_extract_message`, `sphincsplus_extract_signature` | SPHINCS+ attached-signature helpers |
| `verify_xmss`, `verify_xmss_with_custom_wots_param_w` | Verify lower-level XMSS signatures |

#### ML-DSA-87 public-key validation

`verify_bytes`, `open` and `verify_mldsa87_wallet_signature` take a
`mldsa::PublicKey` (`qrllib::MlDsa87PublicKey` at the root), never raw bytes.
The only ways to get one are `PublicKey::from_bytes` and a signer or wallet's
`public_key()`, and both reject a wrong-length encoding and a weak key: one
under which the verifier would accept a signature anyone can compute from the
key alone. Key generation never produces a weak key. FIPS 204 requires the
verifier itself to accept such keys (Wycheproof tcId 66, 174 and 240), so the check
runs at key construction and the primitive is unchanged. The rustdoc for
`mldsa::validate_mldsa_public_key` states the rule and its derivation;
go-qrllib, qrypto.js and wallet.js apply the same rule and share the same test
vectors.

```rust
use qrllib::{MlDsa87PublicKey, QrllibError, mldsa::verify_bytes};

fn verify_from_wire(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, QrllibError> {
    let public_key = MlDsa87PublicKey::from_bytes(pk)?; // rejects a bad length and a weak key
    verify_bytes(ctx, msg, sig, &public_key)
}
```

### Key Encapsulation (ML-KEM-1024)

ML-KEM-1024 (FIPS 203) is a standalone key-encapsulation primitive — **not** a signature scheme and not wired into the QRL wallet/address system. It is validated directly against the NIST ACVP vectors (keyGen, encapsulation, decapsulation, and key-check cases) and the C2SP/wycheproof + C2SP/CCTV corpora, and additionally cross-verified byte-for-byte against `go-qrllib`. See `.github/acvp/README.md` and `.github/wycheproof/README.md`.

| API | Purpose |
|-----|---------|
| `DecapsulationKey` | Private key: `generate` (fresh randomness), `from_seed` (64-byte `d \|\| z`), `decapsulate`, `encapsulation_key`, `bytes`, `zeroize` |
| `EncapsulationKey` | Public key: `from_bytes`, `encapsulate` (returns `(shared_key, ciphertext)`), `encapsulate_deterministic` (test-vector reproduction only), `bytes` |
| `MLKEM1024_SEED_SIZE`, `MLKEM1024_SHARED_KEY_SIZE`, `MLKEM1024_CIPHERTEXT_SIZE`, `MLKEM1024_ENCAPSULATION_KEY_SIZE` | Size constants (64 / 32 / 1568 / 1568) |

### Falcon-1024 (primitive; round-3, pre-FIPS 206)

`qrllib::falcon1024` is a signature primitive with no wallet layer, ported
from go-qrllib `crypto/falcon1024`. It implements the NIST round-3 submission
bit for bit with the reference implementation's NIST API (`nist.c`), so keys
and signatures are byte-identical to go-qrllib's and PQClean's; FIPS 206
(FN-DSA) is still a draft and will differ in details, so key, signature and
hashing formats may change when it is final. See [Falcon notes](#falcon-notes)
and [SECURITY.md](SECURITY.md#falcon-1024-round-3-submission-pre-fips-206).

```rust
use qrllib::falcon1024::{self, PrivateKey, PublicKey};

// A fresh key from OS randomness, or a deterministic one from a 48-byte seed
// with PrivateKey::from_seed(&seed).
let key = PrivateKey::generate()?;
let public_key = key.public_key();

// Signed message: the message travels inside the signature and `open`
// returns it, as crypto_sign / crypto_sign_open do in the reference API.
let message = b"The sleeper must awaken";
let signed = key.sign(message)?;
let opened = falcon1024::open(&public_key, &signed)?; // InvalidFalconSignature when tampered

// Detached signature (at most FALCON_1024_MAX_SIGNATURE_SIZE bytes), verified
// against a message you already hold. Exactly one encoding is accepted.
let signature = key.sign_detached(message)?;
let valid = falcon1024::verify(&public_key, message, &signature);

// Keys received as bytes. PublicKey::from_bytes checks the encoding and
// refuses weak keys; PrivateKey::from_bytes also checks the NTRU equation and
// the key-generation bounds, so a key it accepts can always sign.
let public_key = PublicKey::from_bytes(public_key.as_bytes())?; // FalconWeakPublicKey, InvalidFalconPublicKey*
let key = PrivateKey::from_bytes(&key.to_bytes()?[..])?;          // InvalidFalconPrivateKey, FalconWeakPublicKey
```

| API | Purpose |
|-----|---------|
| `falcon1024::PrivateKey` (`Falcon1024PrivateKey`) | `generate`, `generate_with_rng`, `from_seed` (48 bytes), `from_bytes` (2,305-byte `CRYPTO_SECRETKEYBYTES` encoding), `to_bytes`, `public_key`, `sign` / `sign_with_rng` (signed message), `sign_detached` / `sign_detached_with_rng`, `zeroize` |
| `falcon1024::PublicKey` (`Falcon1024PublicKey`) | `from_bytes` (1,793-byte `CRYPTO_PUBLICKEYBYTES` encoding, weak keys refused), `as_bytes`, `to_bytes` |
| `falcon1024::open` (`falcon1024_open`), `falcon1024::verify` (`falcon1024_verify`) | Open a signed message; verify a detached signature |
| `validate_falcon_public_key` | Encoding and weak-key check on raw bytes |
| `falcon1024::RandomSource`, `falcon1024::OsRandom` | Randomness for key generation and signing: one call per `randombytes` call of the reference (48-byte key seed; 40-byte nonce, then 48-byte sampler seed per signature) |

### Common Types And Utilities

| API | Purpose |
|-----|---------|
| `Seed` | 48-byte QRL seed with generation, hex parsing, descriptor-bound key-seed derivation (`SHAKE256(descriptor \|\| seed, n)`), and zeroization |
| `ExtendedSeed` | Descriptor plus seed bytes for deterministic wallet restoration |
| `Descriptor` | 3-byte descriptor used in modern QRL address/wallet formats |
| `WalletType` | Modern wallet algorithm identifier |
| `QrlDescriptor` | Legacy XMSS descriptor |
| `XmssHashFunction`, `XmssHeight` | XMSS parameter types |
| `format_address`, `get_address`, `is_valid_address`, `to_checksum_address`, `is_valid_checksum_address` | Modern QRL address helpers. `format_address` emits the canonical lowercase form; `to_checksum_address` emits the EIP-55-style mixed-case checksummed form. `is_valid_address` is permissive about the hex body (accepts uniform-case or checksummed) but still requires an uppercase `Q` prefix, matching `go-qrllib`; `is_valid_checksum_address` is strict (canonical checksummed form only). |
| `get_xmss_address_from_pk`, `is_valid_xmss_address` | Legacy XMSS address helpers |
| `bin_to_mnemonic`, `mnemonic_to_bin` | QRL wordlist conversion helpers |
| `signing_context`, `SIGNING_CONTEXT_VERSION`, `SIGNING_CONTEXT_PREFIX`, `SIGNING_CONTEXT_SIZE` | Domain-separated signing-context helpers used by wallet-level sign/verify |
| `QrllibError`, `Result` | Shared error and result types |

### Hedged vs Deterministic Signing

ML-DSA-87 is **hedged by default** per FIPS 204 §3.4 — the FIPS-recommended mode and the TOB-QRLLIB-6 default (TOB-6 audit recommendation applied here for parity with `go-qrllib`):

- **`sign` / `sign_attached`** (default) draw fresh `crypto/rand` randomness into the per-signature value on every call. Two signs of the same `(secret_key, [context,] message)` produce **distinct** signature bytes; both verify under the same public key. This frustrates fault-injection attacks against deterministic signing — an adversary who could differentiate two same-message signatures and recover `s1`/`s2` by lattice differential analysis no longer can. Verification is unchanged and existing verifiers are unaffected.
- **`sign_deterministic` / `sign_attached_deterministic`** (FIPS 204 §3.4 opt-in) use a fixed all-zero per-signature value, so two signs of the same input yield byte-identical signatures. **Use only when the deterministic property is itself a security or protocol requirement** — for example, RANDAO-style verifiable beacon contributions where each validator must produce the same signature for the same input, or ACVP / KAT / cross-verification test-vector reproduction.

SPHINCS+-256s robust is randomised-by-default per its parameter-set definition; no explicit deterministic counterpart is needed.

### Algorithm Selection Guide

| Requirement | Recommended |
|-------------|-------------|
| General-purpose stateless signing, best performance | `MlDsa87` (hedged by default) |
| QRL V2.0 wallet transactions | `MlDsa87Wallet` (descriptor-bound signing context) |
| Deterministic signatures (e.g. RANDAO-style beacon contributions) | `MlDsa87::sign_deterministic` (FIPS 204 §3.4 opt-in) |
| Maximum security, don't trust lattice assumptions | `SphincsPlus256s` raw primitive (wallet path gated, see SPHINCS+ notes) |
| Legacy QRL v1 address compatibility | `LegacyXmssWallet` (with extreme care; see XMSS notes) |

Key and output sizes are fixed by each supported parameter set:

| Primitive | Seed / secret input | Public / encapsulation key | Signature / ciphertext | Shared secret |
|-----------|---------------------|----------------------------|------------------------|---------------|
| ML-DSA-87 | 32-byte seed; 4,896-byte encoded secret key | 2,592 bytes | 4,627-byte signature | n/a |
| SPHINCS+-SHAKE-256s-robust | 96-byte seed; 128-byte encoded secret key | 64 bytes | 29,792-byte signature | n/a |
| ML-KEM-1024 | 64-byte `d \|\| z` seed | 1,568 bytes | 1,568-byte ciphertext | 32 bytes |
| Falcon-1024 | 48-byte seed; 2,305-byte encoded private key | 1,793 bytes | Detached ≤ 1,462 bytes (about 1,271 on average); a signed message adds ≤ 1,462 bytes | n/a |
| XMSS | 48-byte QRL seed; 132-byte core secret state | 64-byte core public key | Variable by tree height | n/a |

Use the exported `*_SIZE` constants rather than duplicating these values in
application code.

### Thread Safety

ML-DSA-87, SPHINCS+ and Falcon-1024 signing methods take `&self`; immutable signer instances
may be shared using normal Rust synchronization and ownership rules. ML-KEM
encapsulation and decapsulation are likewise non-mutating.

XMSS is deliberately different: `Xmss::sign` and `LegacyXmssWallet::sign` take
`&mut self`, and neither signer implements `Clone`. This prevents concurrent
mutation of one in-memory instance in safe Rust, but it cannot prevent two
processes or two independently restored instances from using the same OTS
index. Applications still need a single durable signing authority per XMSS key.

### Safe XMSS Usage

XMSS is a **stateful** scheme. Signing two different messages under the same OTS index causes irreversible compromise of the one-time WOTS chains at that position. The library takes a two-part approach:

1. The type system forbids cloning: `Xmss` and `LegacyXmssWallet` do not implement `Clone`. Accidental duplication (and the resulting immediate index reuse) is a compile error.
2. Everything else — index persistence, backup-and-restore reconciliation, single-writer discipline across processes or threads, and key rotation before tree exhaustion — is the **application's responsibility**. See [SECURITY.md](SECURITY.md) for the full threat model and operational checklist.

If you serialise the secret-key bytes via `wallet.secret_key()` and re-instantiate later, you must make absolutely sure the new instance starts at an OTS index greater than or equal to the highest used index. The library cannot enforce this across process or device boundaries.

### XMSS notes

QRL's XMSS construction was deployed before RFC 8391 was published in May
2018. The eventual RFC specified a construction that is closely aligned
with QRL for the overlapping XMSS-SHA2_h_256 (`Sha2_256`) and
XMSS-SHAKE_h_256 (`Shake128`: SHAKE128 with a 32-byte output) parameter
families, including the same signature byte layout. The bidirectional reference test in
`.github/workflows/cross-verify.yml` proves this interoperability for
`XMSS-SHA2_10_256` and `XMSS-SHAKE_10_256`; the
[`xmss::rfc8391`](crates/qrllib/src/xmss/rfc8391.rs) adapter maps the other supported
`n=32` RFC parameter-set OIDs and bridges QRL's seed and public-key encodings.

The deployed derivation is intentionally stable: changing it would produce
different roots and therefore different addresses for existing immutable QRL
v1 keys. RFC 8391 permits pseudorandom private-key generation and presents the
legacy `PRF(seed, toByte(i, 32))` derivation as an example. NIST SP 800-208,
published later in October 2020, defines a stricter profile with a different
`PRFkeygen` derivation and additional operational requirements. That later
profile is not the compatibility target of this library; this does not affect
RFC-format signature interoperability for the overlapping construction.
**`Shake128`** is the hash of the RFC 8391 XMSS-SHAKE_h_256 family but is not
an SP 800-208 approved parameter set; it is retained for existing v1 addresses
and not recommended for new keys. **`Shake256`** with a 32-byte output has no
RFC 8391 OID (the RFC uses SHAKE256 only for its 64-byte sets). For new wallets, use
**`MlDsa87Wallet`** (FIPS 204). See [SECURITY.md](SECURITY.md) for the full
timeline, scope, and compatibility guarantees.

### SPHINCS+ notes

The implementation here is the **SPHINCS+ submission** (pre-FIPS 205), specifically `SHAKE-256s-robust`. NIST published [SLH-DSA (FIPS 205)](https://csrc.nist.gov/pubs/fips/205/final) in August 2024 as the standardised successor; FIPS 205 differs from the SPHINCS+ submission in parameter-set details. The QRL wallet layer **does not currently issue new SPHINCS+/SLH-DSA wallets** — `WalletType::SphincsPlus256s.is_issuable()` returns `false` until QRL settles on a specific SLH-DSA parameter set and the implementation is updated to match it. The wallet type is also **not verifiable** through the wallet layer — `WalletType::SphincsPlus256s.is_verifiable()` returns `false`, and `verify_sphincsplus_wallet_signature` returns `false` in a default build. No SPHINCS+ signatures have ever been produced on QRL networks, so refusing verification matches the on-chain reality (and go-qrllib's `wallettype.IsVerifiable`). For the same reason `Descriptor::is_valid()` rejects the SPHINCS+ descriptor, so `get_address` and `ExtendedSeed` refuse it too. Direct use of the raw [`SphincsPlus256s`] primitive (outside the wallet layer) remains unrestricted with the caveat that the parameter set may change once SLH-DSA finalises for QRL. Developers who need the SPHINCS+ wallet path locally can opt in via the `experimental-sphincsplus-issuance` Cargo feature (`cargo build --features experimental-sphincsplus-issuance`), which re-enables both construction and verification. For new wallets, use **`MlDsa87Wallet`**.

### Falcon notes

The implementation is **Falcon as submitted to round 3** of the NIST
competition (specification v1.2), bit for bit with the reference
implementation: the full round-3 KAT transcript (`falcon1024-KAT.rsp`) is
rebuilt in the test suite and checked by its SHA-1, and CI compares keys,
signed messages and detached signatures byte for byte with PQClean's
`falcon-1024/clean` on amd64 and arm64. Signing uses native `f64`; Rust never
contracts `a * b + c` into a fused multiply-add, so it rounds as the
reference does on every target, wasm32 included. Detached signatures use the
reference library's compressed format (header `0x3A`), the one PQClean and
liboqs use; exactly one encoding is accepted, so the zero-padded
falcon-padded-1024 form those verifiers also accept is rejected here, as in
go-qrllib. Public keys under which anyone could forge (`h = a/c` for small
`a` and `c`, including every constant and monomial key) are refused, with
the rule and vectors shared with go-qrllib. There is no context string:
callers that sign several kinds of data with one key must prefix their own
domain separator. [FIPS 206](https://csrc.nist.gov/pubs/fips/206/ipd) (FN-DSA)
is still a draft and is announced to differ from the submission.

### Standards and interoperability

| Primitive | Alignment | Verification |
|-----------|-----------|--------------|
| ML-DSA-87 | FIPS 204 | NIST ACVP vectors plus cross-verification against pq-crystals and `go-qrllib` |
| ML-KEM-1024 | FIPS 203 | NIST ACVP, C2SP/Wycheproof, C2SP/CCTV, and byte-for-byte `go-qrllib` cross-vectors |
| Falcon-1024 | Falcon round-3 submission, before FIPS 206 | Round-3 KAT transcript digest, byte-for-byte bidirectional PQClean cross-verification, and the signature-encoding and weak-key vectors shared with `go-qrllib` |
| SPHINCS+-SHAKE-256s-robust | SPHINCS+ submission, before FIPS 205 | Upstream reference cross-verification; intentionally not described as SLH-DSA |
| XMSS | Pre-RFC QRL construction, closely aligned with RFC 8391 for overlapping `n=32` parameter sets | Bidirectional `XMSS-SHA2_10_256` reference cross-verification; OID/encoding adapters for the other supported RFC parameter sets |

The corresponding workflows and vector provenance live under `.github/acvp`,
`.github/wycheproof`, and `.github/cross-verify`.

### Keeping Secrets in Memory for the Minimum Time

Every secret-bearing type (`Seed`, `ExtendedSeed`, `MlDsa87`, `SphincsPlus256s`, `falcon1024::PrivateKey`, `Xmss`, `MlDsa87Wallet`, `SphincsPlus256sWallet`, `LegacyXmssWallet`) implements `Drop` that zeroizes the backing buffer. You do not need to call `.zeroize()` explicitly for the happy-path — the value clears when it goes out of scope. Explicit `.zeroize()` remains available for long-lived signers that want to wipe their state mid-lifetime.

Owned-secret accessors (`seed`, `secret_key`, `secret_key_bytes`) return `zeroize::Zeroizing<T>`, so caller-held copies also clear on drop.

If, after an explicit `.zeroize()`, you call `sign` or `seal` on a still-reachable signer, the library returns `QrllibError::MlDsaSecretKeyZeroized` / `SphincsPlusSecretKeyZeroized` / `FalconSecretKeyZeroized` / `XmssSecretKeyZeroized` rather than producing a bogus signature from the all-zero key.

## WebAssembly API

`crates/qrllib-wasm` wraps the Rust API with `wasm-bindgen` for browser use. It is currently marked `publish = false` as a Rust crate and is built into a JavaScript package with `wasm-pack`.

Build the package:

```bash
wasm-pack build crates/qrllib-wasm --target web --out-dir pkg
```

For npm publication, build with the QRL scope:

```bash
wasm-pack build crates/qrllib-wasm --target web --release --scope theqrl --out-dir pkg
```

`wasm-pack` emits JavaScript glue and TypeScript declarations in `crates/qrllib-wasm/pkg`.

### Wasm Return Shapes

Wallet functions return a wallet snapshot:

```ts
type WalletSnapshot = {
  scheme: 'ml-dsa-87' | 'sphincsplus-256s' | 'legacy-xmss'
  address: string
  descriptorHex: string
  extendedSeedHex: string
  mnemonic: string
  publicKeyHex: string
  rawSeedHex: string
  xmssHashFunction?: string | null
  xmssHeight?: number | null
  xmssIndex?: number | null
}
```

Signing functions return a signature snapshot:

```ts
type SignatureSnapshot = {
  scheme: 'ml-dsa-87' | 'sphincsplus-256s' | 'legacy-xmss'
  signatureHex: string
  verified: boolean
  xmssIndex?: number | null
  xmssNextIndex?: number | null
}
```

### Handle-Based Wasm API (preferred)

The handle-based API accepts the extended seed (or parameters) **once**, stores the wallet inside wasm linear memory, and returns a `u32` handle. Subsequent sign / snapshot calls pass the handle — the seed hex string does not have to live on the JavaScript heap between operations. On `close_wallet(handle)` the wallet's `Drop` runs and zeroizes the stored secret state.

| Function | Purpose |
|----------|---------|
| `create_mldsa_wallet()` | Generate a fresh ML-DSA-87 wallet, return a handle |
| `open_mldsa_wallet(extendedSeedHex)` | Restore an ML-DSA-87 wallet from its extended seed, return a handle |
| `create_sphincsplus_wallet()` | Generate a fresh SPHINCS+-256s wallet, return a handle |
| `open_sphincsplus_wallet(extendedSeedHex)` | Restore a SPHINCS+-256s wallet, return a handle |
| `create_legacy_xmss_wallet(height, hashFunction)` | Generate a fresh legacy XMSS wallet, return a handle |
| `open_legacy_xmss_wallet(extendedSeedHex, index)` | Restore a legacy XMSS wallet at an explicit OTS index, return a handle |
| `wallet_snapshot(handle)` | Return the wallet's snapshot JSON |
| `wallet_sign(handle, message)` | Sign `message` with the wallet. Advances the OTS index for legacy-XMSS entries |
| `close_wallet(handle)` | Remove the registry entry; `Drop` zeroizes the stored secret |
| `close_all_wallets()` | Remove every registry entry — intended for page teardown |

Browser callers should prefer this API: the seed crosses the wasm/JS boundary exactly once at `open_*_wallet` time. The handle is a plain `u32`; JavaScript numbers represent it without precision loss.

### Legacy String-Based Wasm API

These entry points are retained for backwards compatibility. They re-decode the seed on every signing call and are superseded by the handle-based API above for new consumers.

| Function | Purpose |
|----------|---------|
| `generate_wallet()` | Generate an ML-DSA-87 wallet snapshot |
| `wallet_from_extended_seed_hex(extendedSeedHex)` | Restore an ML-DSA-87 wallet snapshot |
| `sign_message(extendedSeedHex, message)` | Sign with ML-DSA-87 wallet material |
| `verify_message(publicKeyHex, descriptorHex, message, signatureHex)` | Verify an ML-DSA-87 wallet signature |
| `generate_sphincsplus_wallet()` | Generate a SPHINCS+-256s wallet snapshot |
| `sphincsplus_wallet_from_extended_seed_hex(extendedSeedHex)` | Restore a SPHINCS+-256s wallet snapshot |
| `sign_sphincsplus_message(extendedSeedHex, message)` | Sign with SPHINCS+ wallet material |
| `verify_sphincsplus_message(publicKeyHex, descriptorHex, message, signatureHex)` | Verify a SPHINCS+ wallet signature |
| `generate_xmss_wallet(height, hashFunction)` | Generate a legacy XMSS wallet snapshot |
| `xmss_wallet_from_extended_seed_hex(extendedSeedHex, index)` | Restore an XMSS wallet snapshot at an explicit OTS index |
| `sign_xmss_message(extendedSeedHex, index, message)` | Sign with legacy XMSS and return the next OTS index |
| `verify_xmss_message(publicKeyHex, message, signatureHex)` | Verify a legacy XMSS signature |

Supported XMSS `hashFunction` strings are `sha2_256`, `shake128`, and `shake256`.

### Browser Usage

Recommended — handle-based API (seed crosses the wasm/JS boundary only once):

```ts
import init, {
  create_mldsa_wallet,
  wallet_snapshot,
  wallet_sign,
  close_wallet,
  verify_message,
} from './pkg/qrllib_wasm'

await init()

const handle = create_mldsa_wallet()
try {
  const snapshot = wallet_snapshot(handle)
  const signed = wallet_sign(handle, 'The sleeper must awaken')
  const ok = verify_message(
    snapshot.publicKeyHex,
    snapshot.descriptorHex,
    'The sleeper must awaken',
    signed.signatureHex,
  )
  console.assert(ok)
} finally {
  close_wallet(handle) // zeroizes the in-wasm wallet state
}
```

Legacy string-per-call pattern (still works, retained for compatibility):

```ts
import init, {
  generate_wallet,
  sign_message,
  verify_message,
} from './pkg/qrllib_wasm'

await init()

const wallet = generate_wallet()
const signed = sign_message(wallet.extendedSeedHex, 'The sleeper must awaken')
const ok = verify_message(
  wallet.publicKeyHex,
  wallet.descriptorHex,
  'The sleeper must awaken',
  signed.signatureHex,
)

console.assert(ok)
```

The Vue demo keeps a typed wrapper in `demo/src/qrllib.ts` that mirrors the wasm exports; as of audit revision 1.2 it continues to target the legacy string-based path, and migrating to the handle API is tracked as a follow-on task.

## Browser Demo

The demo builds the wasm package locally before Vite compiles the Vue app.

```bash
cd demo
npm ci
npm run build
```

For local development:

```bash
cd demo
npm run dev
```

The GitHub Pages workflow builds the same app and publishes `demo/dist`.

## XMSS Statefulness Warning

XMSS is stateful. Reusing an XMSS OTS index can completely break signature security.

The library provides a narrow type-level guard: `Xmss` and `LegacyXmssWallet` do not implement `Clone`, so accidental duplication of a stateful signer is a compile error. Every other part of the contract is the application's responsibility:

- Never reuse an index.
- Persist the updated index before using or broadcasting a signature.
- Never sign concurrently from the same XMSS wallet.
- Never restore a wallet from backup without reconciling the highest used index.
- Rotate keys before the tree is exhausted.

For new applications, prefer ML-DSA-87 or SPHINCS+-256s robust. See [SECURITY.md](SECURITY.md) and the **Safe XMSS Usage** subsection in the Native Rust API for the full operational checklist.

## Verification

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo llvm-cov --locked --package qrllib --summary-only
cd demo && npm run build:wasm && npm run typecheck:app && npm run build:app
```

Run coverage on nightly (`cargo +nightly llvm-cov --locked --package qrllib --summary-only`) to honour `#[cfg_attr(coverage_nightly, coverage(off))]` exclusions on defensive helpers whose guards cannot fire from internal callers (e.g. `constant_time_eq` length-mismatch, the duplicate length guards inside `crypto_sign_open*`). On stable the attribute is a no-op and those branches count against the ceiling.

Additional CI coverage:

- ML-DSA-87 is an in-repo Rust port of the `go-qrllib` implementation, not a wrapper around a packaged ML-DSA crate.
- ML-DSA-87 ACVP vectors are pulled from NIST ACVP-Server at workflow runtime.
- ML-DSA-87, SPHINCS+, and XMSS are cross-verified against external reference implementations.
- Rust and npm direct dependencies are exact-pinned, CI uses lockfile-enforced installs, and GitHub Actions are pinned by commit SHA.
- `cargo audit` and `cargo deny` enforce supply-chain checks.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, algorithm notes, release verification, SBOMs, and attestation details.

## Contributing

Use Conventional Commit messages, keep direct dependencies exact-pinned, and
run the commands in [Verification](#verification) before opening a pull request.
Cryptographic changes must include regression or vector coverage and pass the
cross-implementation workflows. See [RELEASE.md](RELEASE.md) for the versioning
and release process.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

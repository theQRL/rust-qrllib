# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.7...qrllib-v0.2.0) - 2027-01-02

### Added

- *(wallet)* [**breaking**] derive key seeds with SHAKE256 over descriptor and seed.
  `key_seed = SHAKE256(descriptor || wallet_seed, n)`, with n = 32 for
  ML-DSA-87 and 96 for SPHINCS+-256s. Every wallet derived from a seed,
  extended seed or mnemonic has different keys and a different address.
  `Seed::shake256_32` and `Seed::shake256_96` replace `Seed::sha256` and
  `Seed::shake256`
- *(ci)* wallet-level cross-verification against go-qrllib v0.12.0

### Fixed

- *(address)* [**breaking**] `get_address` rejects weak ML-DSA-87 public keys
- *(xmss)* align the rfc8391 bridge with RFC 8391 and bound input sizes
- replace yanked sha2 crate

### Other

- dependency updates and parity review

## 0.1.8 - not published

Version 0.1.8 was prepared on 2026-10-20 but never published or tagged. Its
changes are part of 0.2.0.

## [0.1.7](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.6...qrllib-v0.1.7) - 2026-10-20

### Other

- update Cargo.toml dependencies

## [0.1.6](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.5...qrllib-v0.1.6) - 2026-10-12

### Added

- *(falcon1024)* add Falcon-1024 signature primitive and ACVP sigver
- secret key encoding checks
- *(mldsa)* [**breaking**] validated PublicKey type and weak-key rule

### Other

- add rustdoc comments and enable shake zeroize feature
- *(mldsa)* cover zeroized signing paths and document unreachable arms
- Merge pull request #46 from jplomas/main
- further coverage tweaks

## [0.1.5](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.4...qrllib-v0.1.5) - 2026-08-31

### Fixed

- coverage
- coderabbit nits
- parity with go-qrllib and ci enhancements

### Other

- align with go-qrllib

## [0.1.4](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.3...qrllib-v0.1.4) - 2026-07-06

### Security

- gate SPHINCS+ issuance bypass out of release + review nits
- apply CiphSure 2026-07 audit remediations

## [0.1.3](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.2...qrllib-v0.1.3) - 2026-06-17

### Fixed

- cases for npm trusted publishing

### Other

- Merge pull request #22 from jplomas/main

## [0.1.2](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.1...qrllib-v0.1.2) - 2026-06-17

### Fixed

- code coverage filtering

### Other

- lint fix

## [0.1.1](https://github.com/theQRL/rust-qrllib/compare/qrllib-v0.1.0...qrllib-v0.1.1) - 2026-06-16

### Other

- dependency updates

## [0.1.0](https://github.com/theQRL/rust-qrllib/releases/tag/qrllib-v0.1.0) - 2026-06-16

### Added

- ML-KEM, remove dilithium
- EIP-55 style checksums
- [**breaking**] increased address size

### Other

- Revert "chore: release v0.1.0"
- release v0.1.0
- Revert "chore: release v0.1.0"
- release v0.1.0
- linting
- linting fixes
- cross verify fixes
- post-ToB audit
- tidy coverage
- tighten Descriptor.IsValid()
- cargo fmt
- Hardening
- rust conversion of go-qrllib

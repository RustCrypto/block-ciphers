# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.6.1 (UNRELEASED)
### Changed
- Bumped MSRV to 1.88 ([#605])

[#605]: https://github.com/RustCrypto/block-ciphers/pull/605

## 0.6.0 (2026-04-10)
### Changed
- Bump `cipher` dependency to v0.5
- Edition changed to 2024 and MSRV bumped to 1.85 ([#472])
- Relax MSRV policy and allow MSRV bumps in patch releases ([#477])

[#472]: https://github.com/RustCrypto/block-ciphers/pull/472
[#477]: https://github.com/RustCrypto/block-ciphers/pull/477

## 0.5.2 (2023-06-09)
### Added
- `new_with_tweak_u64`, `encrypt_block_u64`, and `decrypt_block_u64` methods ([#364])

### Changed
- `cipher` is now an (enabled by default) optional dependency ([#364])

[#364]: https://github.com/RustCrypto/block-ciphers/pull/364

## 0.5.1 (2022-02-17)
### Fixed
- Minimal versions build ([#303])

[#303]: https://github.com/RustCrypto/block-ciphers/pull/303

## 0.5.0 (2022-02-10)
### Changed
- Bump `cipher` dependency to v0.4 ([#284])

[#284]: https://github.com/RustCrypto/block-ciphers/pull/284

## 0.4.0 (2021-04-29)
### Changed
- Bump `cipher` dependency to v0.3 ([#235])

[#235]: https://github.com/RustCrypto/block-ciphers/pull/235

## 0.3.0 (2020-10-16)
### Changed
- Replace `block-cipher`/`stream-cipher` with `cipher` crate ([#167])

[#167]: https://github.com/RustCrypto/block-ciphers/pull/167

## 0.2.0 (2020-08-07)
### Changed
- Bump `block-cipher` dependency to v0.8 ([#138])
- Bump `opaque-debug` dependency to v0.3 ([#140])

[#138]: https://github.com/RustCrypto/block-ciphers/pull/138
[#140]: https://github.com/RustCrypto/block-ciphers/pull/140

## 0.1.0 (2020-06-08)
### Changed
- Bump `block-cipher` dependency to v0.7 ([#99])
- Upgrade to Rust 2018 edition ([#99])

[#99]: https://github.com/RustCrypto/block-ciphers/pull/99

## 0.0.1 (2020-05-23)
- Initial release

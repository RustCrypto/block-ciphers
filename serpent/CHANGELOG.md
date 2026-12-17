# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.6.1 (UNRELEASED)
### Changed
- Bumped MSRV to 1.88 ([#605])

[#605]: https://github.com/RustCrypto/block-ciphers/pull/605

## 0.6.0 (2026-04-10)
### Added
- `serpent_no_unroll` configuration flag ([#476])

### Changed
- Bump `cipher` dependency to v0.5
- Edition changed to 2024 and MSRV bumped to 1.85 ([#472])
- Relax MSRV policy and allow MSRV bumps in patch releases ([#477])
- Improve bitslicing implementation ([#474])

[#472]: https://github.com/RustCrypto/block-ciphers/pull/472
[#474]: https://github.com/RustCrypto/block-ciphers/pull/474
[#476]: https://github.com/RustCrypto/block-ciphers/pull/476
[#477]: https://github.com/RustCrypto/block-ciphers/pull/477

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
### Added
- Benchmarks ([#105])

### Changed
- Bump `block-cipher` dependency to v0.7 ([#95])
- Upgrade to Rust 2018 edition ([#95])

[#105]: https://github.com/RustCrypto/block-ciphers/pull/105
[#95]: https://github.com/RustCrypto/block-ciphers/pull/95

## 0.0.1 (2020-05-23)
- Initial release

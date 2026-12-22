# Changelog

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking:** Data messages are encrypted, decrypted and committed in batches, which sets up the session and AEAD key once per batch instead of once per message. [#129](https://github.com/firezone/sanstun/pull/129)
- **Breaking:** A tunnel rejects handshake initiations received before it was created with the new `Error::InitiationPredatesTunnel`, because the replay check could not run for them. [#152](https://github.com/firezone/sanstun/pull/152)
- **Breaking:** Every `now` parameter is now a full UNIX timestamp in the form of `jiff::Timestamp`.
  This simplifies many internals and allows `Interface::new` to no longer require a separate `unix` timestamp. [#171](https://github.com/firezone/sanstun/pull/171)
- The minimum supported Rust version is now 1.91.
- Timer deadlines saturate at `Timestamp::MAX` instead of panicking.
  This allows the compiler to optimize away error formatting code and thus reduce binary size. [#177](https://github.com/firezone/sanstun/pull/177)
- **Breaking:** A session that never sent data now lapses when it expires instead of being renewed, unless persistent keepalives or `TunnelConfig::with_rekey_unused_sessions` are configured. [#198](https://github.com/firezone/sanstun/pull/198)

### Added

- `Tunnel::rekey_attempt_time` returns the configured `REKEY_ATTEMPT_TIME`. [#144](https://github.com/firezone/sanstun/pull/144)
- `Interface::with_rate_limit_sources` sets how many sources the handshake rate limiter tracks under load.
  The default stays at 65,536. [#167](https://github.com/firezone/sanstun/pull/167)
- The `rust-crypto` feature encrypts data with the pure-Rust `chacha20poly1305` crate instead of `ring`, so depending on sanstun doesn't need a C compiler.
  `ring` stays the default and is used if both are enabled. [#172](https://github.com/firezone/sanstun/pull/172)
- sanstun builds without the standard library when the new default `std` feature is disabled, and only needs `alloc`.
  Use `default-features = false, features = ["rust-crypto"]` for bare-metal targets. [#160](https://github.com/firezone/sanstun/pull/160)
- The default `precomputed-x25519-tables` feature speeds up X25519 key generation with about 30 KB of tables.
  Disabling default features leaves them out. [#180](https://github.com/firezone/sanstun/pull/180)
- `TunnelConfig::with_rekey_unused_sessions` rekeys sessions after `REKEY_AFTER_TIME` even if they never sent data, so that an idle tunnel always has a session to send on. [#198](https://github.com/firezone/sanstun/pull/198)

### Fixed

- Fixes repeated handshakes and tunnel expiry when the round-trip time exceeds `REKEY_TIMEOUT`. [#142](https://github.com/firezone/sanstun/pull/142)

## [0.1.0] - 2026-10-30

Initial release.

[Unreleased]: https://github.com/firezone/sanstun/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/firezone/sanstun/releases/tag/v0.1.0

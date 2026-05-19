# Changelog

All notable changes to `agent-toolprint` (Rust) are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses [Semantic Versioning](https://semver.org).

The **protocol version** (`v` field inside a receipt, currently `tp/0.1`) and the **crate version** are tracked independently. This port targets the v0.1 SPEC.

## [Unreleased]

## [0.1.0] — 2026-05-19

### Added

- Initial Rust port of [`@p-vbordei/agent-toolprint`](https://github.com/p-vbordei/agent-toolprint) v0.1.
- `sign_agent`, `countersign_tool`, `verify`, `chain` — double-sign + offline verification flow.
- DSSE envelope (`payloadType = application/vnd.agent-toolprint+json`) with Pre-Authentication Encoding helpers.
- Bundled `DidKeyResolver` impl of the `Resolver` async trait, plus `did_key_from_ed25519_pubkey` / `parse_did_key` round-trip.
- Strict `validate_receipt` / `validate_envelope` schema validators returning `Error`.
- `normalize_numbers` defensively coerces integers above 2^53 to `f64` before `serde_jcs` to stay byte-identical with the TS reference under future schema growth.
- All 15 TS conformance vectors pass (C1–C4 — see [docs/architecture.md](docs/architecture.md)).
- 3 `#[tokio::test]` functions cover the 15 vectors plus an end-to-end roundtrip with real keys.
- `examples/quickstart.rs` (`cargo run --example quickstart`) — runnable demo: receipt → double-sign → verify → tamper → re-verify fails.

[Unreleased]: https://github.com/p-vbordei/agent-toolprint-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/p-vbordei/agent-toolprint-rs/releases/tag/v0.1.0

# Changelog

All notable changes to `awshare` are documented in this file.

## [1.0.0] - 2026-12-08

### Added
- **Encrypted artifacts (`awshare.encrypted`)**: Zero-knowledge client-side AES-256-GCM (`AWENC1`) artifact encryption/decryption (`encrypt_artifact`, `decrypt_artifact`, `publish_governed_encrypted`, `record_awdit_receipt`, `snapshot_and_publish_encrypted`, `restore_from_encrypted`, `upload_encrypted`) with optional `awshare[encrypted]` extra (`cryptography>=41.0`).
- **Fail-closed optional dependency guard**: Lazy import of `cryptography` in `awshare.encrypted` so core `awshare` preserves its zero-dependency stdlib-only runtime contract and refuses cleanly with `ShareError` when encrypted operations are invoked without `cryptography`.
- **Standalone CI test coverage**: Added unit test verifying fail-closed behavior without `cryptography` and guarded optional multi-brick integration tests with `pytest.importorskip` for standalone environments.

### Changed
- Promoted package version to `1.0.0` (GA release).

## [0.2.3] - 2026-11-23

### Fixed
- **ci**: Brick sync lanes cut their GitHub release on every develop push.

## [0.1.0] - 2026-08-21

### Added
- Initial public release of `awshare` with content-addressed bundles, retrieval verification, atomic materialisation, path traversal containment, chunking, deduplicating snapshots, and remote object store support.

# Changelog

All notable changes to `awport` are documented in this file.

## [0.1.1] - 2026-12-29

### Changed
- Populated PyPI package metadata (`authors` and `[project.urls]` for Homepage, Repository, Documentation, and Issues).
- Added generated GitHub Pages documentation (`docs/index.html`, `docs/og.png`, `docs/aither-manifest.json`, `docs/aither-constellation.js`, `docs/.nojekyll`) and updated root `aither-manifest.json` to schemaVersion 1.
- Cleaned up lint warnings across `awport.cli`, `awport.forward`, and `tests/test_awport.py`.

## [0.1.0] - 2026-11-28

### Added
- Initial release: leased, firewall-gated, forward-secret encrypted TCP/UDP port forwarding (`awport`) with Ed25519-signed leases, `awwall`/`AitherFirewall` gating, `awdit` audit trails, and `awlert` alerts.

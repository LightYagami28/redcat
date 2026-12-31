# Changelog

All notable changes to this standalone copy are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the plugin
versioning follows [Semantic Versioning](https://semver.org/), as declared in
`.claude-plugin/plugin.json`.

## [Unreleased]

### Added

- `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`.
- GitHub issue and pull request templates.

### Changed

- README with real badges (plugin version, license), table of contents and
  sections for configuration, architecture, contributing and security.

## [1.3.2] - 2026-12-01

First standalone publication of this copy (plugin version from
`.claude-plugin/plugin.json`); upstream history lives in
[aels/redcat](https://github.com/aels/redcat).

### Added

- RedCat skill: authorization gate, hypothesis state machine, append-only case
  ledger and evidence chain.
- Deterministic router with 15 techniques and a library of 1687 curated skills.
- Verification scripts (`smoke.py`, `verify_index.py`, `golden_rank.py`) and the
  session hook.

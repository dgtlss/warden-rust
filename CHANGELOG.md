# Changelog

## 1.0.0

The policy, reporting, supply-chain, source and workflow features of PHP Warden 2.2, adapted to Rust and Laravel Rust.

### Added

- `warden.toml` configuration with validation before any scanner runs. Command-line options override it.
- Audits `supply-chain`, `platform`, `source` and `storage`, alongside `cargo`, `npm` and `laravel-config`; `--only` and `--skip` select them.
- `--scope production` (drops dev-only dependencies, keeps build scripts and procedural macros), and Cargo package, feature and target selection.
- Rule catalogue (`warden-rust rules`) and `enforced` / `advisory` / `off` overrides.
- Reviewed, expiring ignore rules, and `warden-rust baseline` / `warden:baseline`. Accepted findings appear in `ignored_findings`.
- Stable finding fingerprints, descriptions, file locations, per-audit status, timing and coverage.
- Report formats `github`, `gitlab`, `gitlab-dependency`, `sarif` and `junit`, plus `--output-file` and repeatable `--report=format:path`.
- Slack, Discord and Teams webhooks, and email through the application's mailer (`--notify`, `--notify-on-finding`).
- `warden-rust init` / `warden:init`, generating `warden.toml` and GitHub Actions or GitLab CI pipelines.
- Compiled-in custom audits (`CustomAudit`, `Runner::register`, `WardenServiceProvider::with_runner`).
- Production checks for credentialed wildcard CORS and wildcard CORS origins.
- A tracked environment file check that also runs in CI.
- `local` profile (currently the same audits as `ci`).

### Changed (breaking)

- More audits run by default. Use `--only=cargo,npm` for the 0.1 scan.
- JSON reports use `schema_version` `2.0.0`, with new fields: `profile`, `scope`, `scanned_at`, `ignored_findings`, `audits`, and per-finding `fingerprint`, `description`, `line`, `column`, `package_source` and `metadata`.
- npm findings are per advisory, identified by `GHSA-…` IDs, instead of one `npm.<package>` finding per package.
- `laravel.app.debug` is critical (was high), matching PHP Warden.
- `laravel.app.key` validates the key, and previous keys, against the configured cipher. A malformed key no longer passes.
- An audit with nothing to scan (for example npm without a lockfile) is listed under `skipped`, not `completed`.

## 0.1.0

First release: RustSec and npm dependency audits, the `warden:audit` Laravel command with six production checks, and console and JSON output.

# Warden Rust

A dependency security gate for [Laravel Rust](https://github.com/laravel/rust) applications and Cargo projects, inspired by [dgtlss/warden](https://github.com/dgtlss/warden).

**This is the first Rust implementation, version 0.1.0. The source is available on [GitHub](https://github.com/dgtlss/warden-rust); the crate has not yet been published to crates.io.** Git and local installations work now. Registry installation commands apply after publication.

Warden runs before deployment, reports dependency vulnerabilities, and exits with a predictable status so CI can stop an unsafe release. Its optional Laravel integration also checks loaded production configuration.

## What this version covers

- Audits every entry in `Cargo.lock` through `cargo-audit` and the RustSec advisory database, including transitive, development, build, and target-specific dependencies.
- Reports RustSec maintenance notices and blocks unsoundness advisories. Vulnerabilities without a CVSS score remain visible as `unknown` and block every threshold except `never`.
- Automatically runs `npm audit` for `package-lock.json` or `npm-shrinkwrap.json`; shrinkwrap takes precedence. Includes development, optional, and peer dependencies, even when `NODE_ENV=production`.
- Provides readable console output and a separate, versioned JSON report contract.
- Registers `warden:audit` through a Laravel Rust service provider when the `laravel` feature is enabled.
- Checks six production settings using the running Laravel application's effective configuration.
- Treats missing tools, missing lockfiles, filtered Cargo reports, malformed scanner output, timeouts, unsupported JavaScript lockfiles, and registry failures as incomplete scans.

This is **not feature parity with PHP Warden**. It does not include PHP/Blade or Rust source analysis, Composer/platform audits, lockfile synchronization checks, expiring suppressions, baselines, SARIF/JUnit exports, built-in webhook/email delivery, or CI-file generation. It does not assess build scripts, proc-macro behavior, arbitrary supply-chain compromises, or the safety of application code. A passing result means the selected checks completed without findings meeting the gate threshold.

## Requirements

- Rust 1.99 or newer and Cargo, matching the Laravel Rust application's minimum.
- `cargo-audit` 0.23.0 on `PATH` (the tested scanner version).
- npm 7 or newer when an npm lockfile exists (tested with npm 11.20.0).
- Network access to RustSec, Cargo registries, and the configured npm registry. Warden does not implement an offline mode.
- macOS or Linux. Windows scanner launching is not supported in this initial release.

Install the scanner once on each developer machine or CI runner:

```sh
cargo install cargo-audit --version 0.23.0 --locked
```

Warden does not install dependencies, update lockfiles, execute npm install scripts, or apply fixes. `cargo-audit` updates its advisory database and may update registry caches; `npm audit` contacts the configured registry. Scanner caches are outside the application. RustSec and npm determine advisory coverage; private crates may have no public advisories.

## Try it locally now

Clone the source, then run it from this package's directory:

```sh
git clone https://github.com/dgtlss/warden-rust.git
cd warden-rust
```

```sh
cargo run -- audit --root /absolute/path/to/your/laravel-rust-app
cargo run -- audit --root /absolute/path/to/your/laravel-rust-app --format=json
```

Or install the standalone executable from this directory:

```sh
cargo install --path . --locked
```

Then, from an application's Cargo workspace root:

```sh
warden-rust audit
warden-rust audit --fail-on=high
warden-rust audit --format=json > warden-report.json
```

You can also install directly from GitHub:

```sh
cargo install --git https://github.com/dgtlss/warden-rust --branch main --locked
```

The standalone executable does not need a Laravel dependency. It works with ordinary Cargo projects too. Commit `Cargo.lock` for applications and run from the **workspace root**, where Cargo puts the shared lockfile. Warden does not search upward for a different lockfile.

## Add the Laravel command to an application

Add an optional Git dependency in the application's `Cargo.toml` while the crate awaits publication:

```toml
[dependencies]
# Keep your existing dependencies here.
warden-rust = { git = "https://github.com/dgtlss/warden-rust", branch = "main", optional = true, features = ["laravel"] }

[features]
warden = ["dep:warden-rust"]
```

Keep existing feature definitions, and do not add `warden` to the default features. Commit the application's `Cargo.lock` to pin the selected Git revision. After publication, replace the `git` and `branch` fields with `version = "0.1"`. For local package development, replace them with `path = "/absolute/path/to/warden-rust"`.

Register the provider in the existing application builder in `src/app.rs`:

```rust,ignore
Application::configure()
    // Keep your routing, migrations and other application configuration.
    .with_providers(|_providers| {
        #[cfg(feature = "warden")]
        _providers.add(warden_rust::laravel::WardenServiceProvider);
    })
```

If you already have a `.with_providers(...)` callback, add that conditional registration to it. Rust does not perform Composer-style package discovery: compiling the dependency and registering its provider are explicit steps.

Run the command with the application's feature enabled:

```sh
cargo run --features warden -- warden:audit
cargo run --features warden -- warden:audit --fail-on=high --format=json
cargo run --features warden -- warden:audit --profile=production
```

The production command must run with the configuration and secrets intended for deployment. CI does not automatically have production configuration. Like all Laravel commands, it boots the application, so application/provider startup requirements still apply; a framework boot failure occurs before Warden can generate a report.

Build the deployment artifact without enabling the `warden` feature:

```sh
cargo build --release --locked
```

An optional normal dependency is used because Rust's `[dev-dependencies]` are unavailable to the application's regular binary. See [Rust explained for a Laravel developer](docs/rust-for-laravel-developers.md) for the package layout and vocabulary.

### Production checks

`--profile=production` adds these checks to the dependency scan:

| Rule | Required condition | Severity |
| --- | --- | --- |
| `laravel.app.debug` | Debug mode is disabled | High |
| `laravel.app.environment` | Environment is `production` | Medium |
| `laravel.app.https` | Application URL starts with `https://` | High |
| `laravel.app.key` | Application key is present and nonempty | Critical |
| `laravel.session.http-only` | Session cookie has HttpOnly enabled | High |
| `laravel.session.secure` | Session cookie is HTTPS-only | High |

When `SESSION_SECURE_COOKIE` is unset, the secure-cookie check follows Laravel's inference from `APP_URL`. The key check tests presence only, not key strength or validity. Session checks assume a session-enabled web application. Warden reports rule names and remediation, never the key or raw environment values.

The standalone executable accepts only the `ci` profile in practice: requesting `production` produces exit `2` because a separate executable cannot inspect an application's loaded configuration.

## Options and exit codes

Both commands accept:

| Option | Default | Purpose |
| --- | --- | --- |
| `--root PATH` | Current directory; Laravel command uses `app.base_path` | Directory containing `Cargo.lock` and any npm lockfile |
| `--fail-on low\|medium\|high\|critical\|never` | `low` | Gate threshold; all findings are still reported |
| `--profile ci\|production` | `ci` | Dependency scan, optionally with Laravel production checks |
| `--format console\|json` | `console` | Output written to stdout |
| `--timeout SECONDS` | `120` | Deadline per scanner, between 1 and 3600 seconds |
| `--no-npm` | Off | Explicitly skip JavaScript coverage |

| Exit | Meaning |
| --- | --- |
| `0` | All selected checks completed; no finding met the failure threshold |
| `1` | At least one security finding met the failure threshold |
| `2` | The scan was incomplete or configuration/arguments were invalid |

`never` disables failure for findings, **not errors**. Informational maintenance/yanked/notice warnings do not block. Security findings with no severity score block conservatively even at `critical`. npm's `moderate` maps to `medium`; its `info` findings remain below the minimum `low` threshold.

Warden bounds each scanner's output (16 MiB stdout, 1 MiB stderr). It kills and waits for the direct scanner process on timeout. Arbitrary descendant processes are not managed as a process group. npm installation scripts are disabled. Scanner stderr and registry response bodies are not copied into reports, since they may contain credentials. Run the named scanner directly for detailed diagnostics if Warden reports an operational error.

`cargo-audit` uses project/user `.cargo/audit.toml`. Warden rejects reports with ignored advisories, severity filters, or target filters rather than silently accepting reduced coverage. It requests all warning categories. Other scanner settings, including registry/database configuration, remain under your control. Review them in CI. Frontend auditing covers only the selected root npm lockfile; it does not recursively discover independent nested projects. Unsupported Yarn, pnpm, or Bun locks make the scan incomplete, including when they coexist with an npm lockfile. Run their native audits separately and deliberately use `--no-npm` if needed.

JSON stdout contains only the report. Cargo compiler messages from `cargo run` go to stderr; application code may produce its own logs. `schema_version` is `1.0.0` and belongs to Warden Rust, independently of PHP Warden's schema. Reports contain `fail_on`, `findings`, `errors`, `completed`, `skipped`, and `exit_code`. Operational errors take precedence over findings, while successfully completed scanners retain their findings.

## CI and scheduled monitoring

Once the crate is published, users can install the standalone command without adding it to their application:

```sh
cargo install warden-rust --version 0.1.0 --locked
warden-rust audit --fail-on=high
```

Copy [the example workflow](examples/warden.yml) to **the consuming application's** `.github/workflows/warden.yml` after publication. It runs on pull requests, pushes, and a daily schedule, and retains the JSON report even when the gate fails. The scheduled run matters: new advisories can affect unchanged code. GitHub handles workflow-failure notifications according to each user's repository notification settings. Built-in Slack/Discord/Teams/email delivery is not implemented in this version.

For the native production checks, add an application-specific CI step that boots your app with the intended deployment configuration and runs `cargo run --features warden -- warden:audit --profile=production`. The generic workflow intentionally uses the standalone dependency scan because it cannot supply an application's production secrets or startup services.

## Develop and publish

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features --all-targets
cargo test --locked --no-default-features
cargo doc --locked --all-features --no-deps
cargo package --locked
```

The native integration is tested against the published Laravel Rust 0.1.4 crate. The `laravel` feature is off by default, so the standalone tool does not compile the framework. Tests use fake scanner processes for reproducible vulnerable, failed, and timed-out scans; live scanner checks are separate from the unit suite.

See [the publishing guide](docs/publishing.md) for crates.io publication and the exact commands your users will run. The source repository is available; crates.io publication is still pending.

MIT licensed. Created by Nathan Langer, author of [dgtlss/warden](https://github.com/dgtlss/warden).

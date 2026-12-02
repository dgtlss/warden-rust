# Rust explained for a Laravel developer

This folder is a **package**, not a Laravel application. In Rust, a package is distributed through Cargo, and its compiled library is called a **crate**. This package contains a reusable library and a small executable.

## Familiar ideas, different names

| PHP/Laravel | Rust/Cargo |
| --- | --- |
| Composer | Cargo |
| Packagist | crates.io |
| `composer.json` | `Cargo.toml` |
| `composer.lock` | `Cargo.lock` |
| `composer require` | `cargo add` |
| A reusable package's PHP classes | A library crate, starting at `src/lib.rs` |
| Namespace imports | `use` statements and modules |
| `php artisan warden:audit` | Your application binary's `warden:audit` command |
| `composer audit` | `cargo audit`, installed by the `cargo-audit` package |
| PHPUnit/Pest | `cargo test` |

Composer packages use a vendor prefix (`dgtlss/warden`). crates.io package names are global: this package uses **`warden-rust`**, subject to registry availability when publishing. Inside Rust code, hyphens become underscores, so imports use `warden_rust`.

## What each file does

| File | Purpose |
| --- | --- |
| `Cargo.toml` | Package identity, version, dependencies, optional Laravel integration, and executable name |
| `Cargo.lock` | Exact dependency versions used for reproducible development and executable installation |
| `src/lib.rs` | Public API and orchestration: decide which scanners to run and collect their results |
| `src/main.rs` | Entry point for the standalone `warden-rust` executable |
| `src/model.rs` | Finding/report types and the rules deciding exit `0`, `1`, or `2` |
| `src/process.rs` | Launch scanners without a shell, enforce deadlines, and bound output |
| `src/scanners/cargo.rs` | Read and validate `cargo-audit` JSON, score CVSS, and convert RustSec reports |
| `src/scanners/npm.rs` | Read and validate npm audit JSON and convert npm reports |
| `src/cli.rs` | Parse command arguments and render console or JSON output |
| `src/laravel.rs` | Optional service provider, native command, and effective production-config checks |
| `tests/` | End-to-end CLI tests and scanner fixtures; some unit tests live alongside their Rust code |
| `examples/laravel.rs` | Minimal compilable Laravel application registering the provider |
| `examples/warden.yml` | Workflow for users to copy into their own application after publication |
| `.github/workflows/ci.yml` | Checks for this package's own source code |
| `target/` | Cargo-generated build output; do not commit or upload it |

Rust compiles source into machine code before execution. `cargo run -- audit` means “compile this package's executable, then pass `audit` to it.” The `--` separates Cargo's options from the executable's options.

The scanner flow is:

1. Find `Cargo.lock` at the selected workspace root.
2. Run the existing RustSec scanner rather than implementing an advisory database ourselves.
3. Run npm's scanner if the root has an npm lockfile.
4. Convert their outputs into the same Rust report type.
5. For the native production command, inspect loaded Laravel configuration too.
6. Render the report and return the security gate's exit code.

Rust's `Result<T, E>` represents either a successful value (`Ok`) or a failure (`Err`). Scanner adapters use it so a malformed response cannot become an empty successful report. `async` functions let scanner processes run while the application waits without blocking its executor. Tokio supplies that asynchronous runtime and process handling.

## Why there are two ways to use it

The **standalone executable** is useful in CI. Users install the tool once, run it against a repository, and never add it to the application's dependencies. It scans dependency lockfiles without booting the application.

The **library with the `laravel` feature** adds the familiar `warden:audit` command inside Laravel Rust. The service provider registers that command. Because it runs in the application's process, it can inspect the application's actual configuration instead of guessing from `.env` text.

A Cargo **feature** is a named compile-time switch. Warden's `laravel` feature enables its framework dependency. The consuming application's suggested `warden` feature enables the optional Warden dependency. They are separate switches in two different packages. Building the app without its `warden` feature excludes Warden's integration from that build.

Putting Warden only in `[dev-dependencies]` would not work for a normal application command: those dependencies are available to tests/examples, not the application's regular binary. An optional dependency provides the desired install-for-audit, exclude-from-release behavior.

## Where people get it

The source lives in [dgtlss/warden-rust](https://github.com/dgtlss/warden-rust), alongside the existing PHP repository. Publishing this folder's package to crates.io makes it available through the registry. GitHub hosts development and issues; crates.io distributes versioned packages; docs.rs builds API documentation from published source.

Users do not copy Warden's `src/` directory into their application. Cargo downloads it and compiles it as a dependency, or installs its executable into Cargo's binary directory. The [publishing guide](publishing.md) walks through this handoff.

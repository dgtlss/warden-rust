# Publishing Warden Rust

The source is hosted at [dgtlss/warden-rust](https://github.com/dgtlss/warden-rust). crates.io publication is still pending. `warden-rust` is the intended package name; availability must be checked when you publish. Creating a GitHub repository does not reserve a crates.io name.

## 1. Get the source

The Rust package has its own repository. The PHP `dgtlss/warden` repository and Packagist package remain separate. This folder is the Rust repository root, with `Cargo.toml` at its top level.

These fields are already configured under `[package]` in `Cargo.toml`:

```toml
repository = "https://github.com/dgtlss/warden-rust"
documentation = "https://docs.rs/warden-rust"
```

To work on the package from another machine:

```sh
git clone https://github.com/dgtlss/warden-rust.git
cd warden-rust
```

The ignore file excludes `target/`; keep `Cargo.lock` committed because this package distributes an executable as well as a library. Do not add environment files or credentials.

## 2. Verify the release

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features --all-targets
cargo test --locked --no-default-features
cargo doc --locked --all-features --no-deps
cargo package --locked
cargo publish --dry-run --locked
```

`cargo package` builds a `.crate` archive under `target/package/` and verifies it compiles. The publish dry run checks publication readiness without uploading it. If the name is taken, choose an available name and update `Cargo.toml`, Rust imports, documentation, examples, and CLI tests before release. The executable name can remain `warden-rust` even if the package name changes, but its installation command must use the actual package name.

## 3. Publish to crates.io

Sign in to [crates.io](https://crates.io) with GitHub, create a publishing token, and authenticate locally with Cargo. Keep the token out of Git and chat:

```sh
cargo login
cargo publish --locked
```

Only do this when ready to release. Published version contents are immutable: corrections need a new version. After publication, create a matching `v0.1.0` Git tag and GitHub release, and update the README's unpublished notice. Future versions require changing `version` in `Cargo.toml`, updating `Cargo.lock`, and repeating these checks.

You can distribute directly from GitHub before a crates.io release:

```sh
# Users run this after the repository and a reviewed tag exist.
cargo install --git https://github.com/dgtlss/warden-rust --tag v0.1.0 --locked
```

For library consumers before publication, use a Git dependency pinned to a reviewed tag instead of the local path:

```toml
warden-rust = { git = "https://github.com/dgtlss/warden-rust", tag = "v0.1.0", optional = true, features = ["laravel"] }
```

## 4. What users install after publication

For a dependency gate in CI:

```sh
cargo install cargo-audit --version 0.23.0 --locked
cargo install warden-rust --version 0.1.0 --locked
warden-rust audit --fail-on=high
```

For the Laravel Rust command, add this to their application's `Cargo.toml`:

```toml
[dependencies]
warden-rust = { version = "0.1", optional = true, features = ["laravel"] }

[features]
warden = ["dep:warden-rust"]
```

They then register the provider in `src/app.rs` as shown in the main README. `cargo add warden-rust --optional --features laravel` can add the dependency automatically, but creates an app feature named `warden-rust`; the README instead gives it the shorter explicit name `warden`.

There is no Composer package to publish and no application server to host. crates.io hosts the package download, and docs.rs normally generates its API documentation automatically. The Laravel integration follows the framework's early 0.1 APIs; run the native integration tests before widening compatibility or adopting framework upgrades.

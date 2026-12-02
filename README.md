# Warden Rust

A security gate for [Laravel Rust](https://github.com/laravel/rust) applications and Cargo projects, ported from [dgtlss/warden](https://github.com/dgtlss/warden).

Source: [GitHub](https://github.com/dgtlss/warden-rust). Package: [crates.io](https://crates.io/crates/warden-rust). API documentation: [docs.rs](https://docs.rs/warden-rust).

Warden runs before you deploy. It audits your dependencies, supply chain, source code and production configuration, then exits with a predictable status, so CI can stop an unsafe release. You can run it as a standalone command, or as `warden:audit` inside your Laravel Rust application.

New to Rust? Read [Rust explained for a Laravel developer](docs/rust-for-laravel-developers.md) first.

## Quick start

```sh
cargo install cargo-audit --version 0.23.0 --locked
cargo install warden-rust --version 1.0.0 --locked

cd /path/to/your/app          # the Cargo workspace root, where Cargo.lock lives
warden-rust init --ci github  # writes warden.toml and .github/workflows/warden.yml
warden-rust audit
```

## What it checks

Each audit can be selected with `--only` and `--skip`, or with `only`/`skip` in `warden.toml`.

| Audit | What it does |
| --- | --- |
| `cargo` | Every `Cargo.lock` entry against the RustSec database, via `cargo-audit`. Unsound crates block; unmaintained, yanked and notice warnings are advisory. |
| `npm` | `npm audit` for `package-lock.json` or `npm-shrinkwrap.json`, one finding per advisory (`GHSA-…`). Skipped when there is no npm lockfile. |
| `supply-chain` | A `Cargo.lock` that no longer matches `Cargo.toml`, npm manifest/lockfile drift, insecure registries or TLS settings in Cargo configuration, Git and path dependencies (policy), unpinned Git dependencies, crates that run code at build time, and, optionally, crates released within a review window. |
| `laravel-config` | A tracked `.env` file in every profile. With `--profile=production` in the Laravel command: the loaded application configuration (see below). |
| `platform` | The active compiler against your dependencies' minimum Rust versions and your configured minimums; a `rust-toolchain.toml` pin. |
| `source` | Provider credentials (AWS, GitHub, GitLab, Stripe, Slack, Google, OpenAI, Anthropic, npm, crates.io, private keys) and secret-named literals in source, config and CI files. Rust analysis of request data reaching a shell, unbound SQL, file paths, outbound URLs and redirects; disabled TLS checks; removed CSRF middleware; weak hashes, random generators and ciphers in security contexts. MiniJinja `|safe`, JSON in attributes and POST forms without `csrf_field()`. |
| `storage` | Production profile only: world-readable `.env`, world-writable or unwritable runtime directories. The Laravel command uses your configured storage, log and local disk paths. |

Run `warden-rust rules` to list every rule with its default disposition.

Source analysis reads files; it never builds your project, runs build scripts or expands macros. It is a pattern- and syntax-tree analysis, not a compiler: it does not follow data across functions, see macro-generated code or resolve every type. Laravel Rust's `db::raw!("… {value} …")` binds values, so it is not reported. `.env` files are never read; secrets are reported by location and a one-way fingerprint, never by value.

## Commands

| Command | Purpose |
| --- | --- |
| `warden-rust audit` | Run the audits and apply the gate. |
| `warden-rust baseline --reason TEXT --expires YYYY-MM-DD` | Accept today's findings as reviewed exceptions until a date. |
| `warden-rust init [--ci github\|gitlab] [--force]` | Write a starter `warden.toml` and a CI pipeline. |
| `warden-rust rules` | List the rule catalogue. |

The Laravel commands are `warden:audit`, `warden:baseline` and `warden:init`, with the same options.

### Audit options

| Option | Default | Purpose |
| --- | --- | --- |
| `--root PATH` | Workspace root containing the current directory; Laravel uses `app.base_path` | Application root |
| `--config PATH` | `warden.toml` in the root | Configuration file |
| `--fail-on low\|medium\|high\|critical\|never` | `low` | Gate threshold; all findings are still reported |
| `--profile ci\|production\|local` | `ci` | `production` adds deployment checks; `local` currently runs the same audits as `ci` |
| `--scope all\|production` | `all` | `production` drops dev-only Cargo and npm dependencies, but keeps build scripts and procedural macros |
| `--only` / `--skip AUDIT,…` | All | Select audits |
| `--no-npm` | Off | Same as `--skip=npm` |
| `--package`, `--features`, `--all-features`, `--no-default-features`, `--target` | | Cargo graph selection for scope and supply-chain checks |
| `--timeout SECONDS` | `120` | Deadline per scanner or audit (1–3600) |
| `--format FORMAT` | `console` | `console`, `json`, `github`, `gitlab`, `gitlab-dependency`, `sarif`, `junit` |
| `--output-file PATH` | | Write `--format` output to a file; stdout shows the console summary |
| `--report FORMAT:PATH` | | Write another report from the same scan; repeatable |
| `--notify` / `--notify-on-finding` | Off | Send configured notifications |

Command-line options override `warden.toml`, which overrides the defaults.

### Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | Every selected audit completed and no finding met the threshold |
| `1` | At least one enforced finding met the threshold |
| `2` | The scan was incomplete, or the configuration, policy or report destinations were invalid |

`never` stops findings from failing the build, **not errors**. A finding with no severity score (`unknown`) blocks at every threshold except `never`. Advisory findings never block. An audit that fails keeps the findings from audits that completed.

## Configuration

`warden-rust init` writes a commented `warden.toml`. Unknown keys, invalid values, unknown audits or rules, and contradictory selections stop the scan with exit `2` before any scanner runs.

```toml
profile = "ci"
scope = "all"
fail_on = "high"
skip = ["storage"]

[rule_overrides]
"source.rust.debug-call" = "off"          # enforced, advisory or off
"supply-chain.cargo.git.unpinned" = "enforced"

[supply_chain]
allow_git = false                          # Git dependencies become blocking findings
check_release_age = true                   # needs network access to crates.io
minimum_release_age_days = 3

[platform]
minimum_rust = "1.99"
```

All sections: top level (`profile`, `scope`, `fail_on`, `timeout`, `only`, `skip`, `baseline`, `environment_file`), `rule_overrides`, `ignore_findings`, `cargo`, `supply_chain`, `platform`, `source`, `notifications`.

## Accepting findings

**Ignore rules** in `warden.toml` accept one advisory, optionally one exact occurrence:

```toml
[[ignore_findings]]
id = "RUSTSEC-2020-0071"
reason = "Only used at build time; tracked in SEC-142."
expires_at = "2027-03-31"            # inclusive, UTC
# fingerprint = "…"                  # from a report; limits the rule to that occurrence
```

**Baselines** record every current finding by fingerprint:

```sh
warden-rust baseline --reason "Existing issues, reviewed in SEC-140" --expires 2027-03-31
git add warden-baseline.json
```

New findings, including a second advisory in the same package, still fail the gate. Each entry needs a reason and a real expiry date; expired or malformed entries stop the scan. Warden refuses to write a baseline from an incomplete scan, and ignores the existing baseline while generating a new one. Accepted findings stay visible in `ignored_findings`, and in SARIF as suppressed results.

Fingerprints are SHA-256 hashes of the rule, package, version, source, file and line. They don't change when titles, severities or wording change.

## Reports

```sh
warden-rust audit --format=github \
  --report=json:warden-report.json \
  --report=sarif:warden.sarif \
  --report=junit:warden-junit.xml
```

All reports come from one scan, with one timestamp and one result. Report paths are relative to the application root. Warden checks every destination before scanning, and refuses missing directories, symlinks, two reports to the same file (including via `..` or hard links), and scanned inputs such as `Cargo.lock` or `warden.toml`. Each file is written in full or not at all. A write failure exits `2`.

- `json`: the Warden Rust schema, `schema_version` `2.0.0`. It is not PHP Warden's schema.
- `sarif`: SARIF 2.1.0 for GitHub code scanning.
- `github`: workflow annotations; only blocking findings are `::error`.
- `gitlab`: Code Quality; `gitlab-dependency`: dependency scanning (dependency findings only).
- `junit`: one test suite per audit; only blocking findings fail.

## Notifications

Notifications are sent only with `--notify` or `--notify-on-finding`. Webhook URLs are secrets, so `warden.toml` names the environment variables that hold them:

```toml
[notifications]
slack_webhook_env = "WARDEN_SLACK_WEBHOOK"
discord_webhook_env = "WARDEN_DISCORD_WEBHOOK"
teams_webhook_env = "WARDEN_TEAMS_WEBHOOK"   # Teams Workflows webhook
email_recipients = ["security@example.com"]  # Laravel warden:audit only
only_on_findings = false
# on_errors = false                          # don't notify about incomplete scans alone
```

| Blocking findings | Scan incomplete | `only_on_findings` | `on_errors` | Sent |
| --- | --- | --- | --- | --- |
| yes | any | any | any | yes |
| no | yes | any | unset or `true` | yes |
| no | yes | any | `false` | no |
| no | no | `false` | any | yes ("all clear") |
| no | no | `true` | any | no |

`--notify-on-finding` sets `only_on_findings`. Suppressed, advisory and below-threshold findings don't count as blocking. Delivery failures are printed to stderr and never change the exit code. Webhook URLs only accept `https://` and are never printed. Email uses the application's mailer, so it works only in `warden:audit`. Laravel Rust's default `log` mailer writes messages to the log instead of sending them.

## Add the Laravel commands to an application

Add an optional dependency in the application's `Cargo.toml`:

```toml
[dependencies]
warden-rust = { version = "1", optional = true, features = ["laravel"] }

[features]
warden = ["dep:warden-rust"]
```

Register the provider in `src/app.rs`:

```rust,ignore
Application::configure()
    .with_providers(|_providers| {
        #[cfg(feature = "warden")]
        _providers.add(warden_rust::laravel::WardenServiceProvider);
    })
```

Run it:

```sh
cargo run --features warden -- warden:audit
cargo run --features warden -- warden:audit --profile=production --fail-on=high
```

Build the deployment without the feature (`cargo build --release --locked`), so Warden isn't part of your production binary. Rust has no Composer-style package discovery: adding the dependency and registering the provider are both explicit steps.

### Production checks

`--profile=production` in `warden:audit` checks the configuration the application actually loaded. It must run with the configuration and secrets intended for deployment.

| Rule | Required condition | Severity |
| --- | --- | --- |
| `laravel.app.debug` | Debug mode is disabled | Critical |
| `laravel.app.environment` | Environment is `production` | Medium |
| `laravel.app.https` | `APP_URL` uses `https://` | High |
| `laravel.app.key` | `APP_KEY` and previous keys are valid for the configured cipher | Critical |
| `laravel.session.http-only` | Session cookie is HttpOnly | High |
| `laravel.session.secure` | Session cookie is HTTPS-only | High |
| `laravel.cors.wildcard-credentials` | No credentialed CORS for any origin | High |
| `laravel.cors.wildcard-origin` | CORS origins are listed (advisory) | Low |

The standalone command can't load your application, so `warden-rust audit --profile=production` reports these checks as incomplete (exit `2`) unless you skip `laravel-config`.

## Custom audits

Custom audits are Rust code compiled into your binary; Warden never loads code named in configuration. Implement `CustomAudit`, register it on a `Runner`, and give it a unique ID. See [`examples/custom_audit.rs`](examples/custom_audit.rs) for a complete program. In a Laravel application:

```rust,ignore
// In src/app.rs, inside .with_providers(|providers| { … }):
let runner = warden_rust::Runner::new()
    .register(MyAudit)
    .expect("unique custom audit ID");
providers.add(
    warden_rust::laravel::WardenServiceProvider::with_runner(runner)
        .expect("Warden runner installed once"),
);
```

Results are validated: an audit that returns findings for another audit ID, panics or times out makes the scan incomplete.

## CI and scheduled monitoring

`warden-rust init --ci github` writes `.github/workflows/warden.yml` ([example](examples/warden.yml)); `--ci gitlab` writes `.gitlab/warden.gitlab-ci.yml` for you to `include`. Both run daily as well as on changes, because new advisories affect unchanged code. Both keep their reports when the gate fails. `init` never replaces `warden.toml` or a file you wrote; `--force` replaces only files it generated earlier.

## Requirements and limits

- Rust 1.99 or newer, `cargo-audit` 0.23.0, and npm 7+ when an npm lockfile exists.
- `git` for the tracked-`.env` check. Without Git or outside a repository, the check is not performed.
- Network access to RustSec, your Cargo registries and your npm registry. There is no offline mode.
- macOS or Linux.
- Yarn, pnpm and Bun lockfiles make the scan incomplete. Run their own audits and use `--no-npm`.
- `cargo-audit` filters in `.cargo/audit.toml` (ignore lists, severity or target filters) are rejected, so they can't silently reduce coverage. Use Warden's ignore rules instead.
- A passing result means the selected checks completed without findings at the threshold. It does not prove the application is secure.

Warden does not install packages, modify lockfiles, run npm install scripts or apply fixes. Scanner output is bounded, and scanner stderr (which can contain registry credentials) is never copied into reports.

## Upgrading from 0.1

See [CHANGELOG.md](CHANGELOG.md). In short:

- More audits run by default. `--only=cargo,npm` reproduces the 0.1 scan.
- JSON reports use schema `2.0.0`.
- npm findings are per advisory (`GHSA-…`) instead of per package (`npm.<package>`).
- `laravel.app.debug` is now critical, and `laravel.app.key` now rejects malformed keys.

## Develop and publish

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features --all-targets
cargo test --locked --no-default-features
cargo doc --locked --all-features --no-deps
cargo package --locked
```

The Laravel integration is tested against Laravel Rust 0.1.4. Tests use fake scanner programs for vulnerable, failed and timed-out scans. See [the publishing guide](docs/publishing.md) for releasing.

MIT licensed. Created by Nathan Langer, author of [dgtlss/warden](https://github.com/dgtlss/warden).

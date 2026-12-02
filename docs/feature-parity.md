# Feature parity with PHP Warden

Assessment: 2 December 2026. **Status: delivered in Warden Rust 1.0.0.** The original assessment and roadmap follow for reference; the gap table describes 0.1.0, not 1.0.0.

## Status in 1.0.0

The four proposed milestones (0.2–0.5) were combined into 1.0.0. Each roadmap item maps to the release as follows:

| Roadmap item | 1.0.0 |
| --- | --- |
| Validated `warden.toml`, CLI > config > defaults | Delivered. Environment-variable overrides of individual settings are not implemented; webhook URLs are read from named environment variables. |
| Shared context, results and findings; one runner for CLI and Laravel | Delivered (`Runner`, `AuditContext`, `AuditResult`) |
| Advisory-level npm identity; Cargo identity with source | Delivered (`GHSA-…` IDs; fingerprint includes package source) |
| Rule catalogue and dispositions | Delivered (`warden-rust rules`, `rule_overrides`) |
| Expiring suppressions and baselines | Delivered, UTC inclusive expiry, fail-closed validation |
| Audit selection, local profile, custom audits | Delivered. `local` currently runs the same audits as `ci`. |
| Key validation, debug severity, CORS, tracked `.env` | Delivered |
| SARIF, JUnit, GitHub, GitLab, versioned JSON | Delivered (JSON schema 2.0.0). No PHP-compatible JSON export. |
| Multiple validated report destinations | Delivered |
| Slack, Discord, Teams, email; preference truth table | Delivered. Email only in the Laravel command. |
| `init` with GitHub and GitLab | Delivered |
| Dependency scope, Cargo graph selection | Delivered |
| Lockfile synchronization, Cargo source policy, executable crates, release window | Delivered. Release-age checks are opt-in and crates.io only; other sources report "not assessed". |
| Deployment filesystem checks | Delivered (production profile; configured paths in the Laravel command) |
| Platform audit | Delivered (MSRV, configured minimums, toolchain pin) |
| Credential discovery | Delivered |
| Rust and MiniJinja analysis | Delivered as single-function, syntax-tree analysis with safe counterexamples. No cross-function flow, macro expansion or type resolution. |

Known limits that remain: no Yarn/pnpm/Bun auditing (also absent in PHP Warden), no Windows support, no offline mode, and source analysis that is deliberately narrower than a compiler-backed tool.

## Comparison baseline

- PHP Warden: [v2.2.0](https://github.com/dgtlss/warden/releases/tag/v2.2.0), checked against current main at [`5d701f1`](https://github.com/dgtlss/warden/tree/5d701f186872df5134c5560d757c61b1d44fb072). GitHub's comparison shows main has one additional sponsorship/documentation commit; package implementation is the same.
- Rust Warden: [v0.1.0](https://github.com/dgtlss/warden-rust/releases/tag/v0.1.0), commit [`2c6d314`](https://github.com/dgtlss/warden-rust/tree/2c6d3146aa74e66c60f3d4f174a61d4f00a0fd1d).
- Laravel Rust integration: published `laravel-rust` 0.1.4. Framework source/docs were inspected for configuration, encryption, templates, SQL, service providers, HTTP, and mail. Pin behavior tests to the supported version when implementing each integration.

Evidence comes from implementation and tests, not just README claims. PHP references: [commands](https://github.com/dgtlss/warden/tree/5d701f186872df5134c5560d757c61b1d44fb072/src/Commands), [audit services](https://github.com/dgtlss/warden/tree/5d701f186872df5134c5560d757c61b1d44fb072/src/Services/Audits), [rule catalogue](https://github.com/dgtlss/warden/blob/5d701f186872df5134c5560d757c61b1d44fb072/docs/rules.md), [tests](https://github.com/dgtlss/warden/tree/5d701f186872df5134c5560d757c61b1d44fb072/tests).

## Current gaps

“Partial” means useful behavior exists, but it does not satisfy the PHP capability's contract. These categories are not equally weighted; counting them would not produce a meaningful percentage of security coverage.

| Capability in PHP Warden | Rust 0.1.0 | Work needed |
| --- | --- | --- |
| Exit `0` / `1` / `2`, failure threshold, incomplete-scan handling | Core behavior present | Preserve error precedence and `never` semantics across all new features |
| Locked dependency security audit | Partial equivalent | RustSec exists; improve dependency identities and distinguish RustSec coverage from Composer's advisory/malware/abandoned-package coverage |
| npm security audit | Partial | Preserve each advisory and affected package occurrence, not just a package-level finding |
| Production/all dependency scope | Missing | Resolve the workspace dependency graph; add explicit scope and feature/target semantics |
| CI, production, local profiles; `--only`, `--skip` | Partial | Local profile and audit selection are missing; production is native-only |
| Persistent configuration | Missing | Validated `warden.toml`, documented defaults, CLI overrides, explicit environment settings |
| Finding fingerprints, descriptions, source locations and metadata | Partial | Add stable occurrence identity, description, optional line/column, reference and metadata |
| Rule dispositions: enforced/advisory/off | Partial | Fixed advisory boolean exists; rule catalogue and configurable policy do not |
| Reviewed, expiring suppressions | Missing | Exact ID/fingerprint matches, reasons, real dates, expiry validation, visible ignored findings |
| Expiring fingerprint baseline and generation command | Missing | Explicit generation; refuse incomplete scans; keep new issues gating |
| Rich audit results, timings, counts and coverage | Partial | Completed/skipped lists exist; structured per-audit results and coverage do not |
| Console, JSON, extended JSON, GitHub, GitLab, SARIF, JUnit | Partial | Only console and a smaller independent JSON schema exist |
| File output and several reports from one scan | Missing | Add output validation, collision protection, and write errors that exit `2` |
| `warden:init`, GitHub/GitLab CI setup | Partial | A manual GitHub example exists; safe initializer and GitLab integration do not |
| Slack, Discord, Teams, email; notification preferences | Missing | Port opt-in delivery and the full failure/finding preference semantics |
| Custom audits | Missing | Public Rust audit interface and explicit registration in the host application |
| Supply-chain configuration and lockfile synchronization | Partial | Missing-lock detection exists; synchronization, source policy and executable dependency assessment do not |
| Recent dependency release review window | Missing | Obtain release timestamps explicitly; Cargo.lock does not contain Composer-style release dates |
| Tracked environment file, production app/session/CORS/tooling | Partial | Six checks exist, with important rule/severity differences described below |
| Deployment filesystem checks | Missing | Adapt permissions and runtime directory checks to actual Laravel Rust paths |
| Provider credential and suspicious-literal discovery | Missing | Redacted discovery across Rust, templates, frontend, config, examples and CI files |
| Parser-backed application source and template analysis | Missing | Build Rust/framework-specific rules and MiniJinja checks with measurable coverage |
| Platform support enforcement | Missing equivalent | Define a genuine Rust/compiler/framework policy; do not copy PHP support calendars |
| PHP syntax command | Ecosystem-specific | Rust already has `cargo check`; document or explicitly expose it without running builds during normal security scans |

Yarn, pnpm and Bun scanning is not implemented in PHP Warden either. Adding it would extend both products rather than close this parity gap. Their unsupported-lock behavior currently differs: Rust produces an incomplete-scan error; PHP's supply-chain audit produces a finding. That difference needs an explicit compatibility decision.

## Gaps that affect findings today

1. **npm identity is too broad.** Rust emits `npm.<package>` using the package's aggregate severity and first available URL. PHP emits advisory-level findings. Two vulnerabilities in the same package need independent identities before a suppression or baseline can be safe.
2. **Encryption keys are only checked for presence.** A nonempty malformed or incorrectly sized key passes Rust's current key rule. PHP validates decoding and cipher compatibility. Laravel Rust exposes `Encrypter::new(key, cipher)`, so this can use the framework's validation without printing the key.
3. **Production debug severity differs.** PHP reports critical; Rust reports high. `--fail-on=critical` therefore treats the same setting differently. Align the rule and document the migration.
4. **Credentialed wildcard CORS is unexamined.** This production check has a direct typed-config equivalent in Laravel Rust. Wildcard without credentials should retain a separate advisory disposition.
5. **Tracked `.env` detection is absent in CI.** This does not require booting production. Check Git tracking for the selected environment path without copying secret contents into reports.
6. **Dependency scope always includes everything.** That is conservative, but users cannot reproduce PHP's production-only workflow. A Rust production scope must include dependencies that can execute while building the release.

Some differences are improvements to retain: bounded scanner output, redacted operational diagnostics, conservative handling of unknown RustSec severity, and explicit inclusion of npm dependency categories despite inherited production settings.

## Recommended implementation order

Version numbers below are proposed milestones. None of these releases is implemented or scheduled by this document. Each can be split into smaller reviewed changes; the acceptance criteria determine readiness.

### 0.2 — Policy and findings suitable for existing applications

Deliver a stable shared model before adding more consumers of the report:

- Validated `warden.toml`; default to workspace root discovery with explicit root/config overrides. Document CLI > config > defaults, and narrowly specified environment overrides. Unknown keys, invalid values, unknown rules/audits and conflicting selections are configuration errors.
- Structured `AuditContext`, `AuditResult` and `Finding`, retaining one orchestrator for the standalone and Laravel entry points. Include run profile/time, source, description, package identity, reference, location, disposition, error code and audit status/duration.
- Advisory-level npm identities; Cargo identity includes name, version and registry/Git source so duplicate package names cannot collapse. Use a stable rule ID plus a documented occurrence fingerprint; avoid fingerprint churn from wording, severity or presentation changes.
- Rule catalogue and `enforced` / `advisory` / `off` overrides. Validate overrides before scanning. Keep policy separate from severity.
- Exact suppressions with reason and expiry, and visible `ignored_findings`. A supplied null/empty/malformed fingerprint is invalid, not a rule-wide suppression. Baselines always require a fingerprint. Validate actual calendar dates; specify the expiry timezone and test its boundary.
- `warden-rust baseline` / native `warden:baseline`. Require review reason and expiry. Refuse to generate or overwrite a baseline from an incomplete scan. Exclude the existing baseline when generating a new one; preserve configured suppressions.
- Audit selection and local profile; retain `--no-npm` as a documented alias for skipping npm. Add a small public custom-audit trait with explicit host registration, unique IDs and validated results. Rust custom audits are compiled code, not class names dynamically loaded from TOML.
- Correct key validation, debug severity, CORS, and tracked-environment checks identified above.

Acceptance: one reviewed advisory can be accepted without hiding a second advisory in the same package; expired or malformed policy fails before scanners run; errors cannot be suppressed into a pass; unknown-severity findings retain conservative behavior; scanner failure preserves findings from completed audits; the Laravel and standalone paths share the policy implementation.

This is the next release to build. It closes the foundation gaps that otherwise force rework in reports, notification filters and source analysis.

### 0.3 — Operational workflows and CI integration

- Add GitHub annotations, SARIF 2.1.0, JUnit and GitLab dependency scanning, plus richer console summaries. Add an explicitly versioned rich Rust JSON schema. Preserve the published 1.0.0 JSON export or provide an explicit migration; do not silently claim PHP JSON compatibility. A PHP-compatible export needs its own contract tests if introduced.
- Add `--output-file` and repeatable `--report=format:path`. Resolve paths against the application/workspace root. Validate formats and all destinations before scanning; reject equivalent paths through dot segments, symlinks and hard links. Also protect scanned inputs from accidental report overwrite.
- Render all reports from one immutable, post-policy scan result with one timestamp and one gate. A below-threshold/advisory finding must not become a failing JUnit case or gating annotation. Incomplete scans remain explicit in every format.
- Add Slack, Discord, Teams and email. Reuse the application's configured Laravel mail transport; standalone email needs an explicitly supported transport or documented native-only limitation. Laravel Rust's default mailer logs messages and does not deliver them; distinguish that in setup documentation. Bound webhook payloads, prevent secret/URL leakage in diagnostics, and test 2xx/non-2xx/timeout responses with fakes.
- Port `--notify`, `--notify-on-finding`, configured finding-only behavior, and tri-state `on_errors` semantics. Never let delivery failures alter the security exit code or contaminate JSON stdout.
- Add `init` / `warden:init` with GitHub and GitLab generation. Preserve existing config/root pipelines; `--force` may replace only Warden-owned generated files. Include artifacts and summaries on gate failure. Keep code-scanning permissions/upload opt-in.

Acceptance: the PHP notification preference truth table passes as Rust table-driven tests; each configured channel is dispatched once; suppressed-only findings do not trigger finding-only messages; incomplete messages never claim an all-clear. Reports validate against their schemas. Path-alias tests show no partial overwrite. GitHub and GitLab workflow fixtures retain failing-run artifacts and preserve user-owned files.

### 0.4 — Supply-chain and deployment coverage

- Add `--scope production|all`. Preserve the conservative 0.1 default of `all` initially; make any future default change explicit in upgrade documentation. Resolve dependency edges with Cargo metadata using `--locked`; define selected workspace packages, features and target policy. Include normal and build dependency closures and procedural macros in production scope. A development-only package reused by the production graph stays included. Do not infer scope from a package name or a `[dev-dependencies]` list alone.
- Validate manifest/lockfile consistency without rewriting them. Cargo metadata can resolve/fetch packages but must not build them. Avoid treating `--no-deps` output as a complete transitive graph. npm synchronization should cover production/development/optional declarations, not just successful scanner execution.
- Inspect effective Cargo source/registry configuration, source replacement, Git revisions and path dependencies. Include project/workspace/ancestor/CARGO_HOME configuration and relevant environment overrides; a root `.cargo/config.toml` alone is incomplete. Define private-registry and path-dependency policy explicitly.
- Assess executable dependency exposure (`build.rs`, configured build scripts, procedural macros). Presence alone is not proof of malicious code. Add the recent-release policy once timestamp provenance/caching is implemented. Registry failures during a selected online check are errors; unavailable release times for private/local packages need an explicit “not assessed” result. Never substitute a lockfile modification time for a release date.
- Check deployment permissions and writable directories against real configured Laravel Rust paths. Do not assume PHP's compiled-view/bootstrap-cache layout exists. Preserve advisory operational findings; avoid filesystem writes just to probe permissions.
- Add a platform audit based on supported compiler/MSRV and framework policy. Inspect the declared toolchain and deployed/build toolchain separately. Rust's release train has no PHP-style support calendar; unverified EOL dates must not become security findings.

Acceptance: fixture workspaces cover duplicate crate names, renamed dependencies, shared dev/build dependencies, optional features, registry/Git/path sources and cross-target graphs. Lock/config files remain byte-identical. Private metadata gaps and failed network lookups are distinguishable from verified results. Runtime path tests include custom roots and unavailable directories.

### 0.5 — Source, secrets and template security

Implement in two layers, with separate coverage evidence:

1. **Credential discovery first.** Port provider-format credentials/private-key recognition and advisory suspicious literals. Include Rust strings/raw strings, TOML, JSON, JS/TS, YAML, dotfiles and `.env.example`; exclude actual secret environment-file contents, VCS data, dependencies and build outputs. Add Cargo/crates.io credentials where reliable formats exist. Emit provider/location/remediation and a one-way identity only. Two distinct credentials on one line must remain distinct without leaking either value.
2. **Framework-aware source analysis.** Parse Rust with a maintained parser such as `syn`; start with demonstrable flows and explicit security bypasses. Candidate rules include request-derived shell command strings, untrusted SQL embedded with `AssertSqlSafe`, outbound URLs without recognized validation, path/redirect flows, disabled TLS checks, sensitive logs, explicit CSRF removal, and MiniJinja escaping/CSRF review rules. Separate high-confidence enforcement from review guidance. Add aliases, bindings and sanitization semantics per sink; a familiar function name alone is not sufficient evidence.

Critical negative examples:

- `Command::new("program").arg(value)` does not imply shell injection. A shell interpretation boundary such as `sh -c` changes the analysis; option injection is a separate contextual problem.
- Laravel Rust's ordinary `db::raw!("... {value} ...")` binds values. Do not flag it as interpolated SQL injection merely because PHP raw SQL interpolation is dangerous. Analyze the untrusted `AssertSqlSafe` path separately.
- `serde` deserialization and use of Rust `unsafe` are not automatically vulnerabilities.
- MiniJinja's `|safe` is a review point; standard escaped `{{ value }}` output is a negative example. Account for `csrf_field()` and distinguish plain HTML forms from Inertia submissions.

Track selected/scanned/skipped/error counts. Parse/read/discovery/time-limit failures make the selected analysis incomplete. State limits for macros, conditional compilation, generated code and cross-function analysis. A syntax tree does not provide full compiler name/type resolution; do not promise that it does. Do not expand arbitrary project macros or invoke build scripts as part of a read-only source scan.

Acceptance: every enforced rule has an exploitable fixture and a safe counterexample using actual Laravel Rust APIs. Alias and macro-boundary fixtures document coverage. Reports, baselines, logs and notifications contain no fixture credential values. Unreadable directories, over-limit files and parse failures cannot produce a complete all-clear.

### Parity release gate

Call the port feature-equivalent only after the applicable workflow and security capabilities above are delivered, contract-tested and documented. Keep a disposition for every PHP rule: direct equivalent, Rust-specific replacement, or not applicable with an explanation. Do not claim source-analysis equivalence solely because a `source` audit exists.

PHP-only checks for Composer plugins/autoload files, PHP support windows, Blade, PHP deserialization gadgets and PHP-specific debug packages need explicit mappings or an applicability explanation. Use Rust build/proc-macro risks, Rust framework APIs and MiniJinja where appropriate. Windows support, additional JS package managers, container scanning and a runtime plugin system are separate extensions, not blockers for parity with the PHP capabilities assessed here.

## Implementation shape

Keep the current scanner adapters. Introduce only the modules needed by each milestone:

- `model`: context, findings, audit results, run report, identity and gate.
- `config` and `policy`: validated options, rule dispositions, suppressions, baseline handling.
- `audits`: registered built-in/custom checks; both CLI entry points use the same runner.
- `reporters`: schema-specific serializers and validated destinations.
- `notifications`: post-report filtering and delivery, with fake transports in tests.
- `source`: bounded discovery, credential recognition, Rust and template analyzers.

One workspace configuration file should serve CI and the Laravel command. The Laravel provider supplies effective application configuration and application services. Keep webhooks optional and keep the standalone scanner usable without compiling Laravel. Do not add a database, web dashboard, daemon or external scanning service to achieve this scope.

## Verification strategy

Use PHP Warden's edge-case tests as the behavior specification and translate them into Rust fixtures. Do not infer parity from test counts. Required suites include policy validation/expiry, fingerprint stability, dependency graph selection, report schemas/escaping, destination aliasing, notification preferences, safe initialization, redaction, incomplete coverage and native provider integration. Live network smoke checks supplement deterministic scanner fixtures; they do not replace them.

This assessment originally changed no code. The roadmap above was then implemented as Warden Rust 1.0.0; see the status table at the top of this document.

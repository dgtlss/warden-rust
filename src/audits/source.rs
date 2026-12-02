use crate::{AuditContext, AuditResult, Coverage, Finding, Severity, hash};
use quote::ToTokens;
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};
use syn::visit::Visit;
const PROVIDERS: &[(&str, &str)] = &[
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
    (
        "GitHub token",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{20,}",
    ),
    ("GitLab token", r"\bgl(?:pat|cbt|dt|rt)-[A-Za-z0-9_.-]{20,}"),
    ("Stripe secret key", r"\bsk_(?:live|test)_[A-Za-z0-9]{24,}"),
    ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36,}"),
    ("crates.io token", r"\bcio[A-Za-z0-9]{32}\b"),
    (
        "private key",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    ),
];
fn eligible(p: &Path) -> bool {
    matches!(
        p.extension().and_then(|s| s.to_str()),
        Some(
            "rs" | "toml"
                | "json"
                | "html"
                | "jinja"
                | "j2"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "vue"
                | "yaml"
                | "yml"
        )
    ) || p.file_name().is_some_and(|s| s == ".env.example")
}
pub fn run(c: &AuditContext) -> AuditResult {
    let mut r = AuditResult::complete("source", vec![]);
    let mut coverage = Coverage::default();
    let start = Instant::now();
    let patterns: Vec<_> = PROVIDERS
        .iter()
        .map(|(name, p)| (*name, Regex::new(p).expect("static pattern")))
        .collect();
    let suspicious=Regex::new(r#"(?i)(?:password|secret|api_?key|access_?token|private_?key)[\w]*["']?\s*(?:=|:)\s*["']([^"'\r\n]{8,})["']"#).unwrap();
    fn walk(
        c: &AuditContext,
        dir: &Path,
        start: Instant,
        patterns: &[(&str, Regex)],
        suspicious: &Regex,
        r: &mut AuditResult,
        coverage: &mut Coverage,
    ) {
        if start.elapsed() > c.timeout() {
            r.error(
                "timeout",
                "Source analysis exceeded its timeout; coverage is incomplete.",
            );
            coverage.errors += 1;
            return;
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => {
                r.error(
                    "unreadable_directory",
                    "A selected source directory could not be read; counts are lower bounds.",
                );
                coverage.errors += 1;
                return;
            }
        };
        let mut entries: Vec<_> = entries.collect();
        entries.sort_by_key(|e| e.as_ref().ok().map(|e| e.path()));
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    r.error(
                        "unreadable_directory",
                        "A directory entry could not be read.",
                    );
                    coverage.errors += 1;
                    continue;
                }
            };
            let p = entry.path();
            let rel = p.strip_prefix(&c.root).unwrap_or(&p);
            if c.config.source.exclude.iter().any(|ex| rel.starts_with(ex))
                || rel.components().any(|v| {
                    v.as_os_str() == ".git"
                        || v.as_os_str() == "target"
                        || v.as_os_str() == "node_modules"
                })
            {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".env") && name != ".env.example"
                || p == c.root.join(&c.config.environment_file)
            {
                continue;
            }
            let kind = match entry.file_type() {
                Ok(t) => t,
                Err(_) => {
                    r.error("metadata_failed", "Could not inspect source file type.");
                    coverage.errors += 1;
                    continue;
                }
            };
            if kind.is_symlink() {
                if eligible(&p) {
                    r.error(
                        "source_symlink",
                        "Source symlinks are not followed; exclude or replace them explicitly.",
                    );
                    coverage.skipped += 1;
                    coverage.errors += 1;
                }
                continue;
            }
            if kind.is_dir() {
                walk(c, &p, start, patterns, suspicious, r, coverage);
                continue;
            }
            if !eligible(&p) {
                continue;
            }
            if start.elapsed() > c.timeout() {
                r.error("timeout", "Source analysis exceeded its timeout.");
                coverage.skipped += 1;
                coverage.errors += 1;
                continue;
            }
            let limit = c.config.source.max_file_size_kb.saturating_mul(1024);
            let bytes = std::fs::File::open(&p).and_then(|f| {
                use std::io::Read;
                let mut b = vec![];
                f.take(limit as u64 + 1).read_to_end(&mut b)?;
                Ok(b)
            });
            let text = match bytes {
                Ok(b) if b.len() <= limit => match String::from_utf8(b) {
                    Ok(s) => s,
                    Err(_) => {
                        r.error("invalid_encoding", "A selected file is not UTF-8.");
                        coverage.errors += 1;
                        coverage.skipped += 1;
                        continue;
                    }
                },
                _ => {
                    r.error(
                        "file_unreadable_or_large",
                        "Selected file could not be read within the configured size limit.",
                    );
                    coverage.skipped += 1;
                    coverage.errors += 1;
                    continue;
                }
            };
            let path = rel.to_string_lossy().replace('\\', "/");
            for (index, line) in text.lines().enumerate() {
                for (provider, re) in patterns {
                    for m in re.find_iter(line) {
                        let mut f = Finding::new(
                            "source.secrets.provider-credential",
                            "source",
                            Severity::Critical,
                            &format!("{provider} found in source; value redacted"),
                            &path,
                            "Revoke and rotate the credential, remove it from history, and use a secret store.",
                        );
                        f.line = Some(index + 1);
                        f.column = Some(m.start() + 1);
                        f.identity = hash(m.as_str().as_bytes());
                        r.findings.push(f);
                    }
                }
                for captures in suspicious.captures_iter(line) {
                    let value = &captures[1];
                    if patterns.iter().any(|(_, re)| re.is_match(value)) {
                        continue;
                    }
                    let mut f = Finding::new(
                        "source.secrets.suspicious-literal",
                        "source",
                        Severity::Medium,
                        "Secret-named value contains a literal; value redacted",
                        &path,
                        "Review whether the value is a placeholder or move it to a secret store.",
                    );
                    f.line = Some(index + 1);
                    f.identity = hash(value.as_bytes());
                    f.advisory = true;
                    r.findings.push(f);
                }
            }
            let selected = c
                .config
                .source
                .paths
                .iter()
                .any(|base| rel.starts_with(base));
            if selected && p.extension().is_some_and(|e| e == "rs") {
                match syn::parse_file(&text) {
                    Ok(file) => {
                        let mut aliases = BTreeMap::new();
                        for item in &file.items {
                            if let syn::Item::Use(u) = item {
                                imports(&u.tree, String::new(), &mut aliases);
                            }
                        }
                        let mut visitor = Analyzer {
                            path: &path,
                            aliases,
                            tainted: BTreeSet::new(),
                            clients: BTreeSet::new(),
                            shells: BTreeMap::new(),
                            context: String::new(),
                            findings: &mut r.findings,
                        };
                        visitor.visit_file(&file);
                    }
                    Err(_) => {
                        r.error(
                            "parse_failed",
                            "Rust source could not be parsed; source contents omitted.",
                        );
                        coverage.errors += 1;
                    }
                }
            } else if selected
                && matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("html" | "jinja" | "j2")
                )
            {
                templates(&text, &path, &mut r.findings);
            }
            coverage.scanned += 1;
        }
    }
    walk(
        c,
        &c.root,
        start,
        &patterns,
        &suspicious,
        &mut r,
        &mut coverage,
    );
    r.coverage = Some(coverage);
    r
}
fn imports(tree: &syn::UseTree, prefix: String, out: &mut BTreeMap<String, String>) {
    match tree {
        syn::UseTree::Path(p) => imports(&p.tree, format!("{prefix}{}::", p.ident), out),
        syn::UseTree::Name(n) => {
            out.insert(n.ident.to_string(), format!("{prefix}{}", n.ident));
        }
        syn::UseTree::Rename(n) => {
            out.insert(n.rename.to_string(), format!("{prefix}{}", n.ident));
        }
        syn::UseTree::Group(g) => {
            for t in &g.items {
                imports(t, prefix.clone(), out)
            }
        }
        _ => {}
    }
}
struct Analyzer<'a> {
    path: &'a str,
    aliases: BTreeMap<String, String>,
    tainted: BTreeSet<String>,
    clients: BTreeSet<String>,
    shells: BTreeMap<String, bool>,
    context: String,
    findings: &'a mut Vec<Finding>,
}
fn text(t: &impl ToTokens) -> String {
    t.to_token_stream().to_string()
}
impl Analyzer<'_> {
    fn resolved(&self, p: &syn::Path) -> String {
        let mut names = p.segments.iter().map(|s| s.ident.to_string());
        let Some(first) = names.next() else {
            return String::new();
        };
        let mut full = self.aliases.get(&first).cloned().unwrap_or(first);
        for n in names {
            full.push_str("::");
            full.push_str(&n);
        }
        full
    }
    fn tainted(&self, expr: &syn::Expr) -> bool {
        struct Finder<'a> {
            names: &'a BTreeSet<String>,
            found: bool,
        }
        impl<'ast> Visit<'ast> for Finder<'_> {
            fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
                if p.path
                    .segments
                    .first()
                    .is_some_and(|s| self.names.contains(&s.ident.to_string()))
                {
                    self.found = true;
                }
            }
            fn visit_macro(&mut self, m: &'ast syn::Macro) {
                let s = text(&m.tokens);
                if self.names.iter().any(|n| {
                    s.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|w| w == n)
                }) {
                    self.found = true;
                }
            }
        }
        let mut f = Finder {
            names: &self.tainted,
            found: false,
        };
        f.visit_expr(expr);
        f.found
    }
    fn emit(
        &mut self,
        id: &str,
        severity: Severity,
        title: &str,
        span: proc_macro2::Span,
        advisory: bool,
    ) {
        let mut f = Finding::new(
            id,
            "source",
            severity,
            title,
            self.path,
            "Validate input for this specific sink and use the framework's safe API.",
        );
        f.line = Some(span.start().line.max(1));
        f.column = Some(span.start().column + 1);
        f.advisory = advisory;
        self.findings.push(f);
    }
    fn function(&mut self, sig: &syn::Signature, block: &syn::Block) {
        let old = (
            self.tainted.clone(),
            self.clients.clone(),
            self.shells.clone(),
            self.context.clone(),
        );
        self.tainted.clear();
        self.clients.clear();
        self.shells.clear();
        self.context = sig.ident.to_string();
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(arg) = arg {
                let ty = text(&arg.ty);
                let normalized = self
                    .aliases
                    .iter()
                    .fold(ty, |s, (alias, full)| s.replace(alias, full));
                if let syn::Pat::Ident(p) = arg.pat.as_ref() {
                    let name = p.ident.to_string();
                    if ["Request", "Json <", "Form <", "Query <", "Path <", "Params"]
                        .iter()
                        .any(|v| normalized.contains(v))
                    {
                        self.tainted.insert(name.clone());
                    }
                    if normalized.contains("Client") {
                        self.clients.insert(name);
                    }
                }
            }
        }
        self.visit_block(block);
        (self.tainted, self.clients, self.shells, self.context) = old;
    }
    fn shell_chain<'a>(&self, e: &'a syn::Expr, args: &mut Vec<&'a syn::Expr>) -> bool {
        match e {
            syn::Expr::MethodCall(m) => {
                let is = self.shell_chain(&m.receiver, args);
                if m.method == "arg" {
                    args.extend(m.args.iter());
                } else if m.method == "args"
                    && let Some(syn::Expr::Array(a)) = m.args.first()
                {
                    args.extend(a.elems.iter());
                }
                is
            }
            syn::Expr::Call(call) => {
                if let syn::Expr::Path(p) = call.func.as_ref() {
                    let name = self.resolved(&p.path);
                    let command = name == "std::process::Command::new"
                        || name == "tokio::process::Command::new";
                    return command && call.args.first().is_some_and(is_shell_program);
                }
                false
            }
            syn::Expr::Path(p) => p
                .path
                .get_ident()
                .is_some_and(|id| self.shells.contains_key(&id.to_string())),
            _ => false,
        }
    }
}
impl<'ast> Visit<'ast> for Analyzer<'_> {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.function(&f.sig, &f.block);
    }
    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.function(&f.sig, &f.block);
    }
    fn visit_local(&mut self, l: &'ast syn::Local) {
        if let Some(init) = &l.init
            && let syn::Pat::Ident(p) = &l.pat
        {
            let name = p.ident.to_string();
            if self.tainted(&init.expr) {
                self.tainted.insert(name.clone());
            }
            let t = text(&init.expr);
            if t.contains("Client :: new") || t.contains("Client :: builder") {
                self.clients.insert(name.clone());
            }
            if self.shell_chain(&init.expr, &mut vec![]) {
                self.shells.insert(name, false);
            }
            let old = self.context.clone();
            self.context = format!("{} {}", self.context, p.ident);
            syn::visit::visit_expr(self, &init.expr);
            self.context = old;
            return;
        }
        syn::visit::visit_local(self, l);
    }
    fn visit_expr_assign(&mut self, a: &'ast syn::ExprAssign) {
        if let syn::Expr::Path(p) = a.left.as_ref()
            && let Some(id) = p.path.get_ident()
        {
            if self.tainted(&a.right) {
                self.tainted.insert(id.to_string());
            } else {
                self.tainted.remove(&id.to_string());
            }
        }
        syn::visit::visit_expr_assign(self, a);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let name = self.resolved(&path.path);
            let first_tainted = call.args.first().is_some_and(|e| self.tainted(e));
            if first_tainted {
                let rule = if name.ends_with("::AssertSqlSafe")
                    || name == "sqlx::query"
                    || name == "sqlx::query_as"
                {
                    Some((
                        "source.rust.sql-tainted-input",
                        "Request-controlled input reaches unbound SQL",
                    ))
                } else if name.starts_with("std::fs::")
                    && [
                        "read",
                        "read_to_string",
                        "write",
                        "remove_file",
                        "File::open",
                        "File::create",
                    ]
                    .iter()
                    .any(|v| name.ends_with(v))
                {
                    Some((
                        "source.rust.path-traversal",
                        "Request-controlled path reaches a filesystem operation",
                    ))
                } else if (name.starts_with("reqwest::")
                    || name.starts_with("laravel::http::client::"))
                    && ["get", "post", "put", "delete", "request"]
                        .iter()
                        .any(|v| name.ends_with(v))
                {
                    Some((
                        "source.rust.ssrf-tainted-url",
                        "Request-controlled URL reaches an HTTP client",
                    ))
                } else if name.contains("redirect")
                    && (name.ends_with("::away") || name.ends_with("::to"))
                {
                    Some((
                        "source.rust.open-redirect",
                        "Request-controlled URL reaches an external redirect",
                    ))
                } else {
                    None
                };
                if let Some((id, title)) = rule {
                    self.emit(
                        id,
                        Severity::High,
                        title,
                        path.path.segments[0].ident.span(),
                        false,
                    );
                }
            }
            let security = ["password", "token", "secret", "signature", "credential"]
                .iter()
                .any(|s| self.context.to_lowercase().contains(s));
            if security && (name.starts_with("md5::") || name.starts_with("sha1::")) {
                self.emit(
                    "source.rust.weak-hash-context",
                    Severity::Medium,
                    "Weak hash used in a security-named context",
                    path.path.segments[0].ident.span(),
                    true,
                );
            }
            if security
                && (name.starts_with("fastrand::")
                    || name.starts_with("rand_pcg::")
                    || name.contains("SmallRng"))
            {
                self.emit(
                    "source.rust.insecure-rng-context",
                    Severity::Medium,
                    "Predictable random generator in a security-named context",
                    path.path.segments[0].ident.span(),
                    true,
                );
            }
            if name.starts_with("openssl::symm::Cipher::")
                && (name.contains("::des") || name.ends_with("::rc4"))
            {
                self.emit(
                    "source.rust.weak-cipher",
                    Severity::High,
                    "Deprecated cipher selected",
                    path.path.segments[0].ident.span(),
                    false,
                );
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
        if [
            "danger_accept_invalid_certs",
            "danger_accept_invalid_hostnames",
        ]
        .iter()
        .any(|n| m.method == n)
            && m.args.first().is_some_and(
                |e| matches!(e,syn::Expr::Lit(syn::ExprLit{lit:syn::Lit::Bool(b),..})if b.value),
            )
        {
            self.emit(
                "source.rust.tls-verification-disabled",
                Severity::High,
                "TLS verification is explicitly disabled",
                m.method.span(),
                false,
            );
        }
        if ["remove", "without"].iter().any(|n| m.method == n)
            && text(m).contains("PreventRequestForgery")
        {
            self.emit(
                "source.laravel.csrf-disabled",
                Severity::High,
                "Request-forgery middleware explicitly removed",
                m.method.span(),
                false,
            );
        }
        if ["get", "post", "put", "delete"]
            .iter()
            .any(|n| m.method == n)
            && m.args.first().is_some_and(|e| self.tainted(e))
            && matches!(m.receiver.as_ref(),syn::Expr::Path(p)if p.path.get_ident().is_some_and(|n|self.clients.contains(&n.to_string())))
        {
            self.emit(
                "source.rust.ssrf-tainted-url",
                Severity::High,
                "Request-controlled URL reaches an HTTP client",
                m.method.span(),
                false,
            );
        }
        if m.method == "arg" || m.method == "args" {
            let chain = syn::Expr::MethodCall(m.clone());
            let mut args = vec![];
            if self.shell_chain(&chain, &mut args) {
                let mut code = false;
                for arg in args {
                    if code && self.tainted(arg) {
                        self.emit(
                            "source.rust.command-tainted-input",
                            Severity::Critical,
                            "Request-controlled input is interpreted by a shell",
                            m.method.span(),
                            false,
                        );
                        break;
                    }
                    code = matches!(arg,syn::Expr::Lit(syn::ExprLit{lit:syn::Lit::Str(v),..})if ["-c","/C","-Command"].contains(&v.value().as_str()));
                }
                if let syn::Expr::Path(p) = m.receiver.as_ref()
                    && let Some(id) = p.path.get_ident()
                {
                    let key = id.to_string();
                    let pending = self.shells.get(&key).copied().unwrap_or(false);
                    if pending && m.args.first().is_some_and(|e| self.tainted(e)) {
                        self.emit(
                            "source.rust.command-tainted-input",
                            Severity::Critical,
                            "Request-controlled input is interpreted by a shell",
                            m.method.span(),
                            false,
                        );
                    }
                    let next=m.args.first().is_some_and(|e|matches!(e,syn::Expr::Lit(syn::ExprLit{lit:syn::Lit::Str(v),..})if ["-c","/C","-Command"].contains(&v.value().as_str())));
                    if self.shells.contains_key(&key) {
                        self.shells.insert(key, next);
                    }
                }
            }
        }
        syn::visit::visit_expr_method_call(self, m);
    }
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let name = self.resolved(&m.path);
        // println!/eprintln! are normal in console commands; dbg! is debugging output.
        if name == "dbg" {
            self.emit(
                "source.rust.debug-call",
                Severity::Low,
                "Debug output remains in application source",
                m.path.segments[0].ident.span(),
                true,
            );
        }
        if (name.starts_with("tracing::") || name.starts_with("log::"))
            && ["password", "secret", "token", "authorization"]
                .iter()
                .any(|s| text(&m.tokens).to_lowercase().contains(s))
        {
            self.emit(
                "source.rust.sensitive-log",
                Severity::Medium,
                "Logging references potentially sensitive data",
                m.path.segments[0].ident.span(),
                true,
            );
        }
        syn::visit::visit_macro(self, m);
    }
}
/// Programs that interpret their arguments as shell code.
const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "cmd",
    "powershell",
    "/bin/sh",
    "/bin/bash",
];

fn is_shell_program(expr: &syn::Expr) -> bool {
    matches!(
        expr,
        syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(v), .. }) if SHELLS.contains(&v.value().as_str())
    )
}

fn templates(text: &str, path: &str, findings: &mut Vec<Finding>) {
    let safe_filter = Regex::new(r"\|\s*safe\b").expect("static pattern");
    for (index, line) in text.lines().enumerate() {
        if safe_filter.is_match(line) {
            let mut f = Finding::new(
                "source.template.unescaped-output",
                "source",
                Severity::Medium,
                "Template explicitly bypasses HTML escaping",
                path,
                "Render escaped data or confirm the HTML has been sanitized.",
            );
            f.line = Some(index + 1);
            f.advisory = true;
            findings.push(f);
        }
        if line.contains("|tojson") && line.contains("=\"") {
            let mut f = Finding::new(
                "source.template.unsafe-json-attribute",
                "source",
                Severity::Medium,
                "JSON output may be inside a double-quoted attribute",
                path,
                "Use the js filter or a single-quoted attribute as documented by Laravel.",
            );
            f.line = Some(index + 1);
            f.advisory = true;
            findings.push(f);
        }
    }
    let form = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").unwrap();
    for cap in form.captures_iter(text) {
        let attributes = cap[1].to_lowercase();
        let body = &cap[2];
        if attributes.contains("post")
            && !body.contains("csrf_field(")
            && !body.contains("name=\"_token\"")
            && !body.contains("name='_token'")
        {
            let mut f = Finding::new(
                "source.template.form-missing-csrf",
                "source",
                Severity::Medium,
                "Mutable HTML form has no obvious CSRF token",
                path,
                "Add csrf_field() for session-enabled web forms; review included templates and client behavior.",
            );
            f.line = Some(
                text[..cap.get(0).unwrap().start()]
                    .bytes()
                    .filter(|b| *b == b'\n')
                    .count()
                    + 1,
            );
            f.advisory = true;
            findings.push(f);
        }
    }
}

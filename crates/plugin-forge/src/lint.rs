//! Real `oxc_parser` AST security linter and TypeScript-to-JavaScript type
//! stripper for forged plugins & isolated-world content scripts.

use crate::manifest::PluginManifest;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, CallExpression, ComputedMemberExpression, ExportNamedDeclaration, Expression,
    ImportDeclaration, ImportExpression, MemberExpression, NewExpression, StaticMemberExpression,
    TSAsExpression, TSInterfaceDeclaration, TSNonNullExpression, TSSatisfiesExpression,
    TSTypeAliasDeclaration, TSTypeAnnotation, TSTypeParameterDeclaration,
    TSTypeParameterInstantiation,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use serde::{Deserialize, Serialize};
use url::Url;

/// Severity of a static AST security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

/// Specific security rule violated in plugin JS/TS source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintViolation {
    pub rule_id: String,
    pub severity: LintSeverity,
    pub message: String,
    pub span_start: u32,
    pub span_end: u32,
}

/// Result of AST security linting and TypeScript erasure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintAndStripReport {
    pub passed: bool,
    pub violations: Vec<LintViolation>,
    pub stripped_js: Option<String>,
}

struct SecurityAstVisitor<'a> {
    network_allowlist: &'a [String],
    violations: Vec<LintViolation>,
}

impl<'a> SecurityAstVisitor<'a> {
    fn push_error(&mut self, rule_id: &str, message: impl Into<String>, span: Span) {
        self.violations.push(LintViolation {
            rule_id: rule_id.to_owned(),
            severity: LintSeverity::Error,
            message: message.into(),
            span_start: span.start,
            span_end: span.end,
        });
    }

    fn check_network_target(&mut self, api_name: &str, first_arg: Option<&Argument<'_>>, span: Span) {
        if self.network_allowlist.is_empty() {
            self.push_error(
                "undeclared-network-egress",
                format!(
                    "'{api_name}' is forbidden under default zero-network policy (network_allowlist is empty)"
                ),
                span,
            );
            return;
        }
        // Require a static URL literal whose host is explicitly allowlisted.
        let Some(Argument::StringLiteral(lit)) = first_arg else {
            self.push_error(
                "dynamic-network-target",
                format!(
                    "'{api_name}' requires a static string literal URL matching network_allowlist"
                ),
                span,
            );
            return;
        };
        let Some(url_str) = lit.value.as_str() else {
            self.push_error(
                "invalid-network-url",
                format!("'{api_name}' URL contains non-UTF-8 surrogate escape"),
                span,
            );
            return;
        };
        let Ok(parsed) = Url::parse(url_str) else {
            self.push_error(
                "invalid-network-url",
                format!("'{api_name}' URL '{url_str}' is not a valid absolute URL"),
                span,
            );
            return;
        };
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let allowed = self
            .network_allowlist
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        if !allowed {
            self.push_error(
                "host-not-allowlisted",
                format!(
                    "'{api_name}' target host '{host}' is not in manifest network_allowlist"
                ),
                span,
            );
        }
    }

    fn check_password_selector_arg(&mut self, arg: &Argument<'_>, span: Span) {
        if let Argument::StringLiteral(lit) = arg
            && let Some(val_str) = lit.value.as_str()
        {
            let lower = val_str.to_ascii_lowercase();
            if lower.contains("type=password")
                || lower.contains("type=\"password\"")
                || lower.contains("type='password'")
                || lower.contains("current-password")
                || lower.contains("new-password")
                || lower.contains("name=password")
                || lower.contains("name=\"password\"")
                || lower.contains("name='password'")
            {
                self.push_error(
                    "password-field-scraping",
                    format!(
                        "querying password inputs via selector '{val_str}' is permanently forbidden"
                    ),
                    span,
                );
            }
        }
    }
}

impl<'a> Visit<'a> for SecurityAstVisitor<'_> {
    fn visit_call_expression(&mut self, expr: &CallExpression<'a>) {
        match &expr.callee {
            Expression::Identifier(ident) => {
                let name = ident.name.as_str();
                match name {
                    "eval" => self.push_error(
                        "no-eval",
                        "direct eval() execution is forbidden in forged plugins",
                        expr.span,
                    ),
                    "Function" => self.push_error(
                        "no-function-constructor",
                        "Function() dynamic code evaluation is forbidden",
                        expr.span,
                    ),
                    "fetch" => {
                        self.check_network_target("fetch", expr.arguments.first(), expr.span);
                    }
                    "setTimeout" | "setInterval" => {
                        if matches!(expr.arguments.first(), Some(Argument::StringLiteral(_))) {
                            self.push_error(
                                "no-string-timer-eval",
                                format!("{name}() with string code argument is forbidden"),
                                expr.span,
                            );
                        }
                    }
                    _ => {}
                }
            }
            Expression::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                match prop {
                    "eval" => self.push_error(
                        "no-eval",
                        "member eval() execution is forbidden in forged plugins",
                        expr.span,
                    ),
                    "fetch" => {
                        self.check_network_target("fetch", expr.arguments.first(), expr.span);
                    }
                    "sendBeacon" => {
                        self.check_network_target(
                            "navigator.sendBeacon",
                            expr.arguments.first(),
                            expr.span,
                        );
                    }
                    "querySelector" | "querySelectorAll" | "getElementsByName" => {
                        if let Some(first) = expr.arguments.first() {
                            self.check_password_selector_arg(first, expr.span);
                            if prop == "getElementsByName"
                                && let Argument::StringLiteral(lit) = first
                                && lit
                                    .value
                                    .as_str()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains("password"))
                            {
                                self.push_error(
                                    "password-field-scraping",
                                    "getElementsByName('password') is permanently forbidden",
                                    expr.span,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            Expression::ComputedMemberExpression(member) => {
                if let Expression::StringLiteral(lit) = &member.expression
                    && let Some(prop) = lit.value.as_str()
                {
                    if prop == "eval" || prop == "Function" {
                        self.push_error(
                            "no-eval",
                            format!("computed dynamic call ['{prop}']() is forbidden"),
                            expr.span,
                        );
                    } else if prop == "fetch" || prop == "sendBeacon" {
                        self.check_network_target(prop, expr.arguments.first(), expr.span);
                    }
                }
            }
            _ => {}
        }

        walk::walk_call_expression(self, expr);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        let ctor_name = match &expr.callee {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
            _ => None,
        };
        if let Some(name) = ctor_name {
            match name {
                "Function" => self.push_error(
                    "no-function-constructor",
                    "new Function() dynamic code generation is forbidden",
                    expr.span,
                ),
                "XMLHttpRequest" => {
                    if self.network_allowlist.is_empty() {
                        self.push_error(
                            "undeclared-network-egress",
                            "new XMLHttpRequest() is forbidden under default zero-network policy",
                            expr.span,
                        );
                    } else {
                        self.push_error(
                            "no-raw-xhr",
                            "use allowlisted fetch() with static URLs instead of XMLHttpRequest",
                            expr.span,
                        );
                    }
                }
                "WebSocket" | "EventSource" => {
                    self.check_network_target(name, expr.arguments.first(), expr.span);
                }
                _ => {}
            }
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
        self.push_error(
            "no-dynamic-import",
            "dynamic import() is forbidden in forged plugins",
            expr.span,
        );
        walk::walk_import_expression(self, expr);
    }

    fn visit_static_member_expression(&mut self, expr: &StaticMemberExpression<'a>) {
        let prop = expr.property.name.as_str();
        if prop == "cookie" || prop == "cookieStore" {
            self.push_error(
                "no-cookie-access",
                format!("accessing '.{prop}' is permanently forbidden in forged plugins"),
                expr.span,
            );
        }
        walk::walk_static_member_expression(self, expr);
    }

    fn visit_computed_member_expression(&mut self, expr: &ComputedMemberExpression<'a>) {
        if let Expression::StringLiteral(lit) = &expr.expression
            && let Some(key) = lit.value.as_str()
            && (key == "cookie" || key == "cookieStore")
        {
            self.push_error(
                "no-cookie-access",
                format!("computed access ['{key}'] is permanently forbidden in forged plugins"),
                expr.span,
            );
        }
        walk::walk_computed_member_expression(self, expr);
    }

    fn visit_member_expression(&mut self, expr: &MemberExpression<'a>) {
        walk::walk_member_expression(self, expr);
    }
}

/// Collects TypeScript-only byte spans to erase for clean JS emission.
struct TsStripCollector {
    erase_spans: Vec<(usize, usize)>,
}

impl TsStripCollector {
    fn add_span(&mut self, span: Span) {
        if span.start < span.end {
            self.erase_spans.push((span.start as usize, span.end as usize));
        }
    }
}

impl<'a> Visit<'a> for TsStripCollector {
    fn visit_ts_type_annotation(&mut self, it: &TSTypeAnnotation<'a>) {
        self.add_span(it.span);
    }

    fn visit_ts_type_alias_declaration(&mut self, it: &TSTypeAliasDeclaration<'a>) {
        self.add_span(it.span);
    }

    fn visit_ts_interface_declaration(&mut self, it: &TSInterfaceDeclaration<'a>) {
        self.add_span(it.span);
    }

    fn visit_ts_type_parameter_declaration(&mut self, it: &TSTypeParameterDeclaration<'a>) {
        self.add_span(it.span);
    }

    fn visit_ts_type_parameter_instantiation(&mut self, it: &TSTypeParameterInstantiation<'a>) {
        self.add_span(it.span);
    }

    fn visit_ts_as_expression(&mut self, it: &TSAsExpression<'a>) {
        // Keep `it.expression`, erase ` as Type` suffix.
        let expr_end = it.expression.span().end;
        if expr_end < it.span.end {
            self.erase_spans
                .push((expr_end as usize, it.span.end as usize));
        }
        walk::walk_expression(self, &it.expression);
    }

    fn visit_ts_satisfies_expression(&mut self, it: &TSSatisfiesExpression<'a>) {
        let expr_end = it.expression.span().end;
        if expr_end < it.span.end {
            self.erase_spans
                .push((expr_end as usize, it.span.end as usize));
        }
        walk::walk_expression(self, &it.expression);
    }

    fn visit_ts_non_null_expression(&mut self, it: &TSNonNullExpression<'a>) {
        let expr_end = it.expression.span().end;
        if expr_end < it.span.end {
            self.erase_spans
                .push((expr_end as usize, it.span.end as usize));
        }
        walk::walk_expression(self, &it.expression);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if it.import_kind.is_type() {
            self.add_span(it.span);
        } else {
            walk::walk_import_declaration(self, it);
        }
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        if it.export_kind.is_type() {
            self.add_span(it.span);
        } else {
            walk::walk_export_named_declaration(self, it);
        }
    }
}

/// Runs `oxc_parser` AST security linting against `manifest`'s capability policy
/// and strips TypeScript annotations into verified plain JavaScript.
#[must_use]
pub fn lint_and_strip_source(
    source: &str,
    is_typescript: bool,
    manifest: &PluginManifest,
) -> LintAndStripReport {
    let allocator = Allocator::default();
    let source_type = if is_typescript {
        SourceType::ts()
    } else {
        SourceType::mjs()
    };

    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let violations = parsed
            .diagnostics
            .iter()
            .map(|e| LintViolation {
                rule_id: "syntax-error".to_owned(),
                severity: LintSeverity::Error,
                message: e.to_string(),
                span_start: 0,
                span_end: 0,
            })
            .collect();
        return LintAndStripReport {
            passed: false,
            violations,
            stripped_js: None,
        };
    }

    let mut sec_visitor = SecurityAstVisitor {
        network_allowlist: &manifest.capabilities.network_allowlist,
        violations: Vec::new(),
    };
    sec_visitor.visit_program(&parsed.program);

    if !sec_visitor.violations.is_empty() {
        return LintAndStripReport {
            passed: false,
            violations: sec_visitor.violations,
            stripped_js: None,
        };
    }

    let stripped = if is_typescript {
        let mut collector = TsStripCollector {
            erase_spans: Vec::new(),
        };
        collector.visit_program(&parsed.program);
        erase_spans(source, collector.erase_spans)
    } else {
        source.to_owned()
    };

    // Re-parse stripped output strictly as pure JavaScript to guarantee valid JS output.
    let verify_alloc = Allocator::default();
    let js_check = Parser::new(&verify_alloc, &stripped, SourceType::mjs()).parse();
    if !js_check.diagnostics.is_empty() {
        let violations = js_check
            .diagnostics
            .iter()
            .map(|e| LintViolation {
                rule_id: "ts-strip-invalid-js".to_owned(),
                severity: LintSeverity::Error,
                message: e.to_string(),
                span_start: 0,
                span_end: 0,
            })
            .collect();
        return LintAndStripReport {
            passed: false,
            violations,
            stripped_js: None,
        };
    }

    LintAndStripReport {
        passed: true,
        violations: Vec::new(),
        stripped_js: Some(stripped),
    }
}

fn erase_spans(source: &str, mut spans: Vec<(usize, usize)>) -> String {
    if spans.is_empty() {
        return source.to_owned();
    }
    spans.sort_unstable_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));

    // Merge overlapping/nested spans.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        let s = s.min(source.len());
        let e = e.min(source.len());
        if cursor < s {
            out.push_str(&source[cursor..s]);
        }
        cursor = cursor.max(e);
    }
    if cursor < source.len() {
        out.push_str(&source[cursor..]);
    }
    out
}

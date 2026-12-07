//! End-to-end tests for the CLI's public commands and shared SDK contract.
#![allow(clippy::unwrap_used)] // Test setup deliberately exercises fallible APIs.

use cryptopolicy::{
    DefaultEffect, EvaluationTime, Issuer, PolicyDocument, PolicyDocumentBuilder, PolicyId,
    PolicyRule, PolicyVersion, Requirement, RuleEffect, RuleId, RuleSelector, SchemaVersion,
};
use cryptopolicy_cli::run;
use std::io::Cursor;
use std::path::PathBuf;

fn run_cli(args: &[String], input: &str, input_is_terminal: bool) -> (i32, String, String) {
    let mut stdin = Cursor::new(input.as_bytes());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args = std::iter::once("cryptopolicy".to_owned()).chain(args.iter().cloned());
    let code = run(
        args,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        input_is_terminal,
    );
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn top_level_help_lists_the_policy_workflows_on_stdout() {
    let args = vec!["--help".to_owned()];
    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert!(stdout.contains("init"));
    assert!(stdout.contains("validate"));
    assert!(stdout.contains("show"));
    assert!(stdout.contains("assess"));
}

fn temp_policy_path() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cryptopolicy.json");
    (dir, path)
}

#[test]
fn init_authors_a_catalogued_allow_rule_using_the_sdk_policy_contract() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:example".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis".to_owned(),
        "1000".to_owned(),
        "--allow".to_owned(),
        "encrypt=AES-256-GCM".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("default-deny"));

    let bytes = std::fs::read(&path).unwrap();
    let policy = PolicyDocument::parse_json(&bytes).unwrap();
    assert_eq!(policy.schema_version, SchemaVersion::V1);
    assert_eq!(policy.default_effect, DefaultEffect::Deny);
    assert_eq!(policy.created_at.unix_millis, 1000);
    assert_eq!(policy.rules.len(), 1);
    assert_eq!(policy.rules[0].effect, RuleEffect::Allow);
    assert!(policy.static_validate().unwrap().is_valid());

    let show_args = vec!["show".to_owned(), path.display().to_string()];
    let (show_code, show_stdout, show_stderr) = run_cli(&show_args, "", false);
    assert_eq!(show_code, 0, "stderr: {show_stderr}");
    assert!(show_stdout.contains("algorithm: AES-256-GCM"));
    assert!(show_stdout.contains("profile: AES-256-GCM"));
    assert!(show_stdout.contains("algorithm is exactly AES-256-GCM"));

    let json_args = vec![
        "show".to_owned(),
        path.display().to_string(),
        "--json".to_owned(),
    ];
    let (json_code, json_stdout, json_stderr) = run_cli(&json_args, "", false);
    assert_eq!(json_code, 0, "stderr: {json_stderr}");
    let shown = PolicyDocument::parse_json(json_stdout.as_bytes()).unwrap();
    assert_eq!(shown, policy);
}

#[test]
fn init_with_fixed_inputs_writes_deterministic_policy_bytes() {
    let (_dir, first_path) = temp_policy_path();
    let second_path = first_path.with_file_name("second-policy.json");
    for output_path in [&first_path, &second_path] {
        let args = vec![
            "init".to_owned(),
            "--no-input".to_owned(),
            "--policy-id".to_owned(),
            "org:deterministic".to_owned(),
            "--issuer".to_owned(),
            "example-security-team".to_owned(),
            "--created-at-unix-millis".to_owned(),
            "1234".to_owned(),
            "--output".to_owned(),
            output_path.display().to_string(),
        ];
        let (code, _stdout, stderr) = run_cli(&args, "", false);
        assert_eq!(code, 0, "stderr: {stderr}");
    }

    assert_eq!(
        std::fs::read(&first_path).unwrap(),
        std::fs::read(&second_path).unwrap()
    );
}

#[test]
fn init_noninteractive_flags_author_time_and_data_key_constraints() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:constrained-cli".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis=-1000".to_owned(),
        "--effective-at".to_owned(),
        "1970-01-01t01:00:00+01:00".to_owned(),
        "--expires-at".to_owned(),
        "1970-01-01T00:00:02z".to_owned(),
        "--allow".to_owned(),
        "encapsulate=ML-KEM-768".to_owned(),
        "--sensitivity".to_owned(),
        "confidential".to_owned(),
        "--provider".to_owned(),
        "provider:payments".to_owned(),
        "--key-protection".to_owned(),
        "hardware-security-module".to_owned(),
        "--non-exportable".to_owned(),
        "--min-security-category".to_owned(),
        "3".to_owned(),
        "--min-key-bits".to_owned(),
        "256".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.effective_at.unwrap().unix_millis, 0);
    assert_eq!(policy.expires_at.unwrap().unix_millis, 2000);
    assert_eq!(
        policy.rules[0]
            .selector
            .advanced
            .as_ref()
            .unwrap()
            .provider_id
            .as_ref()
            .unwrap()
            .as_str(),
        "provider:payments"
    );
    assert!(
        policy.rules[0]
            .requirements
            .contains(&cryptopolicy::Requirement::MinimumKeyBits(256))
    );
}

#[test]
fn init_json_emits_only_a_machine_readable_result_on_stdout() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--json".to_owned(),
        "--policy-id".to_owned(),
        "org:json-output".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis".to_owned(),
        "42".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.is_empty());
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["schema_version"], "cryptopolicy-cli-init-v1");
    assert_eq!(result["written"], true);
    assert_eq!(result["policy_id"], "org:json-output");
    assert_eq!(result["rule_count"], 0);
    assert!(path.exists());
}

#[test]
fn init_rejects_malformed_policy_time_before_writing() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:bad-time".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--effective-at".to_owned(),
        "next Tuesday".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("RFC 3339"));
    assert!(!path.exists());
}

#[test]
fn init_rejects_leap_second_time_before_writing() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:leap-second".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis".to_owned(),
        "0".to_owned(),
        "--effective-at".to_owned(),
        "2016-12-31T23:59:60Z".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("--effective-at must"),
        "unexpected stderr: {stderr}"
    );
    assert!(!path.exists());
}

#[test]
fn init_rejects_offset_seconds_outside_rfc3339_before_writing() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:offset-seconds".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis".to_owned(),
        "0".to_owned(),
        "--effective-at".to_owned(),
        "1970-01-01T00:01:01+00:00:30".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("valid RFC 3339 timestamp"),
        "unexpected stderr: {stderr}"
    );
    assert!(!path.exists());
}

#[test]
fn init_rejects_unknown_or_nonstandard_profiles_before_writing() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:example".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--allow".to_owned(),
        "encrypt=Kyber-768".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("standardized canonical profile"));
    assert!(!path.exists());
}

#[test]
fn init_rejects_a_standardized_profile_for_an_unsupported_operation() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:example".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--allow".to_owned(),
        "encrypt=ECDSA-P256".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("standardized canonical profile"));
    assert!(!path.exists());
}

#[test]
fn init_rejects_security_category_requirements_incompatible_with_catalog_profile() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:category-mismatch".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--allow".to_owned(),
        "encrypt=AES-256-GCM".to_owned(),
        "--min-security-category".to_owned(),
        "3".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("no assigned NIST PQC category"));
    assert!(!path.exists());
}

#[test]
fn init_rejects_minimum_key_size_above_catalogued_exact_key_size() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:key-size-mismatch".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--allow".to_owned(),
        "encrypt=AES-256-GCM".to_owned(),
        "--min-key-bits".to_owned(),
        "512".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("catalogued key size of 256 bits"));
    assert!(!path.exists());
}

#[test]
fn init_prompts_only_when_input_is_a_terminal_and_creates_policy() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];
    let answers = "org:interactive\nexample-security-team\nn\ny\n\nn\nencrypt\n3\nn\ny\n";

    let (code, _stdout, stderr) = run_cli(&args, answers, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.contains("A policy defines conditions for matching requests"));
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.rules.len(), 1);
    assert_eq!(
        policy.rules[0]
            .selector
            .algorithm_id
            .as_ref()
            .unwrap()
            .as_str(),
        "AES-256-GCM"
    );
}

#[test]
fn interactive_init_asks_about_environment_scope_and_binds_rules_to_it() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];
    let answers = "org:interactive\nexample-security-team\nn\ny\nproduction\nn\nencrypt\n3\nn\ny\n";

    let (code, _stdout, stderr) = run_cli(&args, answers, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        policy.rules[0].selector.environment.as_deref(),
        Some("production")
    );
}

#[test]
fn interactive_init_can_add_data_and_key_requirements_to_allow_rules() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];
    let answers = "org:constrained\nexample-security-team\nn\ny\nproduction\ny\nconfidential\nprovider:payments\nhardware-security-module\ny\n3\n256\nencapsulate\n3\nn\ny\n";

    let (code, _stdout, stderr) = run_cli(&args, answers, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    let rule = &policy.rules[0];
    let selector = rule.selector.advanced.as_ref().unwrap();
    assert_eq!(
        selector.data_sensitivity,
        Some(cryptopolicy::DataSensitivity::Confidential)
    );
    assert_eq!(
        selector.provider_id.as_ref().unwrap().as_str(),
        "provider:payments"
    );
    assert_eq!(
        selector.key_protection,
        Some(cryptopolicy::KeyProtection::HardwareSecurityModule)
    );
    assert_eq!(selector.key_exportable, Some(false));
    assert!(
        rule.requirements
            .contains(&cryptopolicy::Requirement::NonExportable)
    );
    assert!(
        rule.requirements
            .contains(&cryptopolicy::Requirement::MinSecurityCategory(3))
    );
    assert!(
        rule.requirements
            .contains(&cryptopolicy::Requirement::MinimumKeyBits(256))
    );
}

#[test]
fn interactive_init_can_set_policy_activation_and_expiry_times() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--created-at-unix-millis=-1000".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];
    let answers = "org:time-bound\nexample-security-team\ny\n1970-01-01T01:00:00+01:00\n1970-01-01T00:00:02Z\nn\ny\n";

    let (code, _stdout, stderr) = run_cli(&args, answers, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.effective_at.unwrap().unix_millis, 0);
    assert_eq!(policy.expires_at.unwrap().unix_millis, 2000);
}

#[test]
fn interactive_init_can_add_multiple_rules_in_one_policy() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];
    let answers =
        "org:interactive\nexample-security-team\nn\ny\n\nn\nencrypt\n3\ny\nencrypt\n1\nn\ny\n";

    let (code, _stdout, stderr) = run_cli(&args, answers, true);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.rules.len(), 2);
    assert_ne!(policy.rules[0].rule_id, policy.rules[1].rule_id);
}

#[test]
fn init_is_noninteractive_without_tty_and_does_not_consume_piped_answers() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "org:piped\nissuer\n", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("--policy-id"));
    assert!(!path.exists());
}

#[test]
fn init_rejects_rule_scope_without_any_allow_rule() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:unused-scope".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--environment".to_owned(),
        "production".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("--environment requires at least one allow rule"));
    assert!(!path.exists());
}

#[test]
fn init_refuses_to_overwrite_existing_policy_without_force() {
    let (_dir, path) = temp_policy_path();
    std::fs::write(&path, b"preserve me").unwrap();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--policy-id".to_owned(),
        "org:example".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("already exists"));
    assert_eq!(std::fs::read(&path).unwrap(), b"preserve me");
}

#[test]
fn interactive_init_requires_confirmation_before_replacing_existing_file() {
    let (_dir, path) = temp_policy_path();
    std::fs::write(&path, b"old contents").unwrap();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(
        &args,
        "org:replacement\nexample-security-team\nn\nn\ny\ny\n",
        true,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.policy_id.as_str(), "org:replacement");
}

#[test]
fn interactive_init_preserves_existing_file_when_replacement_is_declined() {
    let (_dir, path) = temp_policy_path();
    std::fs::write(&path, b"preserve me").unwrap();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(
        &args,
        "org:replacement\nexample-security-team\nn\nn\ny\nn\n",
        true,
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("not replaced"));
    assert_eq!(std::fs::read(&path).unwrap(), b"preserve me");
}

#[test]
fn interactive_init_previews_policy_and_does_not_write_when_save_is_declined() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, stdout, stderr) = run_cli(
        &args,
        "org:cancelled\nexample-security-team\nn\nn\nn\n",
        true,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.contains("Default effect: Deny"));
    assert!(stdout.contains("Cancelled; no policy was written."));
    assert!(!path.exists());
}

#[test]
fn interactive_json_init_reports_cancellation_as_json() {
    let (_dir, path) = temp_policy_path();
    let args = vec![
        "init".to_owned(),
        "--json".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, stdout, stderr) = run_cli(
        &args,
        "org:cancelled-json\nexample-security-team\nn\nn\nn\n",
        true,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["written"], false);
    assert_eq!(result["policy_id"], "org:cancelled-json");
    assert!(!path.exists());
}

#[test]
fn init_force_replaces_an_existing_file_with_a_valid_policy() {
    let (_dir, path) = temp_policy_path();
    std::fs::write(&path, b"old contents").unwrap();
    let args = vec![
        "init".to_owned(),
        "--no-input".to_owned(),
        "--force".to_owned(),
        "--policy-id".to_owned(),
        "org:replacement".to_owned(),
        "--issuer".to_owned(),
        "example-security-team".to_owned(),
        "--created-at-unix-millis".to_owned(),
        "2000".to_owned(),
        "--output".to_owned(),
        path.display().to_string(),
    ];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    let policy = PolicyDocument::parse_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(policy.policy_id.as_str(), "org:replacement");
}

#[test]
fn validate_accepts_a_policy_built_by_the_application_sdk() {
    let (_dir, path) = temp_policy_path();
    let policy = PolicyDocumentBuilder::new(
        PolicyId::parse("org:sdk").unwrap(),
        PolicyVersion::parse("1.0.0").unwrap(),
        Issuer {
            subject: "application-security-team".to_owned(),
            assurance_ref: None,
        },
        EvaluationTime { unix_millis: 42 },
    )
    .build()
    .unwrap();
    std::fs::write(&path, policy.canonical_json().unwrap()).unwrap();

    let args = vec![
        "validate".to_owned(),
        path.display().to_string(),
        "--json".to_owned(),
    ];
    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("\"valid\": true"));
    assert!(stdout.contains("org:sdk"));
}

#[test]
fn validate_rejects_malformed_policy_with_nonzero_exit() {
    let (_dir, path) = temp_policy_path();
    std::fs::write(&path, br#"{"schema_version":"1","default_effect":"allow"}"#).unwrap();
    let args = vec!["validate".to_owned(), path.display().to_string()];

    let (code, _stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid"));
}

#[test]
fn validate_json_reports_all_static_errors_for_structurally_valid_policy() {
    let (_dir, path) = temp_policy_path();
    let mut policy = PolicyDocumentBuilder::new(
        PolicyId::parse("org:static-errors").unwrap(),
        PolicyVersion::parse("1.0.0").unwrap(),
        Issuer {
            subject: "application-security-team".to_owned(),
            assurance_ref: None,
        },
        EvaluationTime { unix_millis: 42 },
    )
    .build()
    .unwrap();
    policy.rules.push(PolicyRule {
        rule_id: RuleId::parse("warn-with-requirement").unwrap(),
        effect: RuleEffect::Warn,
        selector: RuleSelector {
            match_all: true,
            operation: None,
            algorithm_id: None,
            profile_id: None,
            environment: None,
            advanced: None,
        },
        requirements: vec![Requirement::NonExportable],
        temporal: None,
    });
    policy.rules.push(PolicyRule {
        rule_id: RuleId::parse("require-without-requirement").unwrap(),
        effect: RuleEffect::Require,
        selector: RuleSelector {
            match_all: true,
            operation: None,
            algorithm_id: None,
            profile_id: None,
            environment: None,
            advanced: None,
        },
        requirements: Vec::new(),
        temporal: None,
    });
    let bytes = serde_json::to_vec(&policy).unwrap();
    assert!(PolicyDocument::parse_json(&bytes).is_err());
    std::fs::write(&path, bytes).unwrap();

    let args = vec![
        "validate".to_owned(),
        path.display().to_string(),
        "--json".to_owned(),
    ];
    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_ne!(code, 0);
    assert!(stderr.contains("static validation"));

    let summary: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(summary["valid"], false);
    assert!(summary["policy_digest"].is_null());
    let diagnostics = summary["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(diagnostics[0]["code"], "empty_requirement_rule");
    assert_eq!(diagnostics[0]["rule_id"], "require-without-requirement");
    assert_eq!(diagnostics[1]["code"], "warn_requirements_unsupported");
    assert_eq!(diagnostics[1]["rule_id"], "warn-with-requirement");
}

#[test]
fn show_and_explain_render_policy_semantics_without_claiming_authenticity() {
    let (_dir, path) = temp_policy_path();
    let policy = PolicyDocumentBuilder::new(
        PolicyId::parse("org:review").unwrap(),
        PolicyVersion::parse("1.0.0").unwrap(),
        Issuer {
            subject: "policy-owner-claim".to_owned(),
            assurance_ref: None,
        },
        EvaluationTime { unix_millis: 100 },
    )
    .build()
    .unwrap();
    std::fs::write(&path, policy.canonical_json().unwrap()).unwrap();

    let args = vec!["explain".to_owned(), path.display().to_string()];
    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("org:review v1.0.0"));
    assert!(stdout.contains("Default effect: Deny"));
    assert!(stdout.contains("Issuer claim: policy-owner-claim (not authenticated)"));
    assert!(stdout.contains("Rules: none"));
}

#[test]
fn assess_consumes_neutral_context_and_never_authenticates_evidence() {
    let (_dir, policy_path) = temp_policy_path();
    let context_path = policy_path.with_file_name("assessment-context.json");
    std::fs::write(
        &policy_path,
        include_bytes!("../../cryptopolicy/tests/fixtures/evaluator-policy-v1.json"),
    )
    .unwrap();
    std::fs::write(
        &context_path,
        include_bytes!("../../cryptopolicy/tests/fixtures/assessment-observed-v1.json"),
    )
    .unwrap();

    let args = vec![
        "assess".to_owned(),
        policy_path.display().to_string(),
        context_path.display().to_string(),
        "--json".to_owned(),
    ];
    let (code, stdout, stderr) = run_cli(&args, "", false);
    assert_eq!(code, 0, "stderr: {stderr}");
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["schema_version"], "cryptopolicy-cli-assessment-v1");
    assert_eq!(result["assessment"]["outcome"], "indeterminate");
    assert_eq!(result["trust"]["policy_issuer_authenticated"], false);
    assert_eq!(result["trust"]["evidence_authenticated"], false);
    assert_eq!(result["trust"]["authorizes"], false);
}

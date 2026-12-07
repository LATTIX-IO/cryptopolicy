//! SDK-side policy construction and round-trip contract tests.
#![allow(clippy::unwrap_used)] // Test fixtures deliberately exercise fallible APIs.

use cryptopolicy::{
    AlgorithmId, CryptoOperation, DefaultEffect, EvaluationTime, Issuer, PolicyDocument,
    PolicyDocumentBuilder, PolicyId, PolicyRule, PolicyVersion, ProfileId, Requirement, RuleEffect,
    RuleId, RuleSelector, SchemaVersion,
};

fn identity() -> (PolicyId, PolicyVersion, Issuer, EvaluationTime) {
    (
        PolicyId::parse("org:example").unwrap(),
        PolicyVersion::parse("1.0.0").unwrap(),
        Issuer {
            subject: "example-security-team".to_owned(),
            assurance_ref: None,
        },
        EvaluationTime { unix_millis: 0 },
    )
}

fn allow_rule() -> PolicyRule {
    let algorithm = AlgorithmId::parse("AES-256-GCM").unwrap();
    let profile = ProfileId::parse("AES-256-GCM").unwrap();
    PolicyRule {
        rule_id: RuleId::parse("allow-encrypt-aes-256-gcm").unwrap(),
        effect: RuleEffect::Allow,
        selector: RuleSelector {
            match_all: false,
            operation: Some(CryptoOperation::Encrypt),
            algorithm_id: Some(algorithm.clone()),
            profile_id: Some(profile.clone()),
            environment: None,
            advanced: None,
        },
        requirements: vec![
            Requirement::Algorithm(algorithm),
            Requirement::Profile(profile),
        ],
        temporal: None,
    }
}

#[test]
fn sdk_builder_defaults_to_v1_and_explicit_deny_and_round_trips() {
    let (policy_id, version, issuer, created_at) = identity();
    let policy = PolicyDocumentBuilder::new(policy_id, version, issuer, created_at)
        .build()
        .unwrap();

    assert_eq!(policy.schema_version, SchemaVersion::V1);
    assert_eq!(policy.default_effect, DefaultEffect::Deny);
    assert!(policy.rules.is_empty());

    let bytes = policy.canonical_json().unwrap();
    assert_eq!(PolicyDocument::parse_json(&bytes).unwrap(), policy);
}

#[test]
fn sdk_builder_accepts_typed_rules_and_rejects_duplicate_rule_ids() {
    let (policy_id, version, issuer, created_at) = identity();
    let rule = allow_rule();
    let policy = PolicyDocumentBuilder::new(
        policy_id.clone(),
        version.clone(),
        issuer.clone(),
        created_at,
    )
    .add_rule(rule.clone())
    .build()
    .unwrap();

    assert_eq!(policy.rules, vec![rule.clone()]);
    assert!(policy.static_validate().unwrap().is_valid());

    let error = PolicyDocumentBuilder::new(policy_id, version, issuer, created_at)
        .add_rule(rule.clone())
        .add_rule(rule)
        .build()
        .unwrap_err();
    assert_eq!(error, cryptopolicy::ContractError::DuplicateIdentifier);
}

#[test]
fn sdk_builder_rejects_documents_whose_serialized_size_exceeds_limits() {
    let (policy_id, version, issuer, created_at) = identity();
    let limits = cryptopolicy::Limits {
        max_json_bytes: 128,
        ..cryptopolicy::Limits::default()
    };

    let error = PolicyDocumentBuilder::new(policy_id, version, issuer, created_at)
        .build_with_limits(&limits)
        .unwrap_err();

    assert_eq!(error, cryptopolicy::ContractError::PayloadTooLarge);
}

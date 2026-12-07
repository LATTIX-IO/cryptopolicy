//! Guided command-line authoring and validation over the cryptopolicy SDK.
//!
//! The CLI owns terminal and filesystem concerns. Policy semantics, bounded
//! validation, and canonical serialization remain in the `cryptopolicy` crate.

use clap::{Args, Parser, Subcommand};
use cryptopolicy::{
    AdvancedSelector, AlgorithmId, AssessmentContext, AssessmentReport, CryptoOperation,
    DataSensitivity, DefaultEffect, EvaluationTime, Issuer, KeyProtection, Limits, PolicyDocument,
    PolicyDocumentBuilder, PolicyId, PolicyRule, PolicyVersion, ProfileId, ProviderId, Requirement,
    RuleEffect, RuleId, RuleSelector, UnverifiedEvidence, assess_with_limits,
};
use jiff::Timestamp;
use pqc_kit::{Catalog, OperationClass, ParameterKind, ParameterValue, StandardizationStatus};
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

#[derive(Debug, Parser)]
#[command(
    name = "cryptopolicy",
    version,
    about = "Author and validate versioned cryptographic policies",
    long_about = "Create reviewable policy JSON using the cryptopolicy SDK's strict v1 model. This tool does not authenticate issuers, enforce decisions, or perform cryptographic operations."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a default-deny policy and optionally allow exact catalog profiles.
    Init(Box<InitArgs>),
    /// Strictly parse and statically validate a policy document.
    Validate(ValidateArgs),
    /// Show policy fields and explain their meaning (also available as `explain`).
    #[command(alias = "explain")]
    Show(ShowArgs),
    /// Assess a policy against a neutral versioned AssessmentContext JSON file.
    Assess(AssessArgs),
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Stable policy identifier, such as org:payments.
    #[arg(long)]
    policy_id: Option<String>,
    /// Claimed owner label. This is metadata, not authenticated provenance.
    #[arg(long)]
    issuer: Option<String>,
    /// Policy semantic version.
    #[arg(long, default_value = "1.0.0")]
    policy_version: String,
    /// Override the creation timestamp for reproducible automation.
    #[arg(long)]
    created_at_unix_millis: Option<i64>,
    /// Inclusive policy activation time, as an RFC 3339 timestamp.
    #[arg(long, value_name = "RFC3339")]
    effective_at: Option<String>,
    /// Exclusive policy expiry time, as an RFC 3339 timestamp.
    #[arg(long, value_name = "RFC3339")]
    expires_at: Option<String>,
    /// Optional environment selector applied to each initial allow rule.
    #[arg(long)]
    environment: Option<String>,
    /// Exact data sensitivity applied to every initial allow rule.
    #[arg(
        long,
        value_name = "CLASS",
        value_parser = ["public", "internal", "confidential", "restricted"]
    )]
    sensitivity: Option<String>,
    /// Exact provider identity required by every initial allow rule.
    #[arg(long)]
    provider: Option<String>,
    /// Exact key protection required by every initial allow rule.
    #[arg(
        long,
        value_name = "CLASS",
        value_parser = ["software", "hardware-backed", "hardware-security-module"]
    )]
    key_protection: Option<String>,
    /// Require keys matched by every initial allow rule to be non-exportable.
    #[arg(long)]
    non_exportable: bool,
    /// Minimum security category required by every initial allow rule (1-5).
    #[arg(long, value_name = "1-5")]
    min_security_category: Option<u8>,
    /// Minimum key size required by every initial allow rule, in bits.
    #[arg(long, value_name = "BITS")]
    min_key_bits: Option<u32>,
    /// Add an exact allow rule as OPERATION=CANONICAL_PROFILE. Repeatable.
    #[arg(long = "allow", value_name = "OPERATION=PROFILE")]
    allow_profiles: Vec<String>,
    /// Policy output path.
    #[arg(long, default_value = "cryptopolicy.json")]
    output: PathBuf,
    /// Do not prompt even when stdin is a terminal.
    #[arg(long)]
    no_input: bool,
    /// Emit a versioned creation summary as JSON on stdout.
    #[arg(long)]
    json: bool,
    /// Atomically replace an existing output file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct ValidateArgs {
    /// Policy JSON file to validate.
    policy: PathBuf,
    /// Emit the stable JSON validation summary to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ShowArgs {
    /// Policy JSON file to explain.
    policy: PathBuf,
    /// Emit the strict policy JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AssessArgs {
    /// Policy JSON file.
    policy: PathBuf,
    /// Neutral, versioned AssessmentContext JSON file.
    assessment_context: PathBuf,
    /// Emit the versioned assessment report and trust flags as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Debug, Default)]
struct RuleConstraintInput {
    sensitivity: Option<String>,
    provider: Option<String>,
    key_protection: Option<String>,
    non_exportable: bool,
    min_security_category: Option<u8>,
    min_key_bits: Option<u32>,
}

impl RuleConstraintInput {
    fn is_empty(&self) -> bool {
        self.sensitivity.is_none()
            && self.provider.is_none()
            && self.key_protection.is_none()
            && !self.non_exportable
            && self.min_security_category.is_none()
            && self.min_key_bits.is_none()
    }

    fn parse(self) -> Result<RuleConstraints, String> {
        let sensitivity = self
            .sensitivity
            .as_deref()
            .map(parse_sensitivity)
            .transpose()?;
        let provider = self
            .provider
            .as_deref()
            .map(ProviderId::parse)
            .transpose()
            .map_err(|_| "provider must be a stable ASCII provider identifier".to_owned())?;
        let key_protection = self
            .key_protection
            .as_deref()
            .map(parse_key_protection)
            .transpose()?;
        if self
            .min_security_category
            .is_some_and(|value| !(1..=5).contains(&value))
        {
            return Err("minimum security category must be between 1 and 5".to_owned());
        }
        if self
            .min_key_bits
            .is_some_and(|value| !(1..=cryptopolicy::MAX_DECLARED_KEY_BITS).contains(&value))
        {
            return Err(format!(
                "minimum key size must be between 1 and {} bits",
                cryptopolicy::MAX_DECLARED_KEY_BITS
            ));
        }
        Ok(RuleConstraints {
            sensitivity,
            provider,
            key_protection,
            non_exportable: self.non_exportable,
            min_security_category: self.min_security_category,
            min_key_bits: self.min_key_bits,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct RuleConstraints {
    sensitivity: Option<DataSensitivity>,
    provider: Option<ProviderId>,
    key_protection: Option<KeyProtection>,
    non_exportable: bool,
    min_security_category: Option<u8>,
    min_key_bits: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OperationArg {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Encapsulate,
    Decapsulate,
    Hash,
    KeyAgreement,
    DeriveKey,
}

impl OperationArg {
    fn as_cli_value(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encapsulate => "encapsulate",
            Self::Decapsulate => "decapsulate",
            Self::Hash => "hash",
            Self::KeyAgreement => "key-agreement",
            Self::DeriveKey => "derive-key",
        }
    }

    fn crypto_operation(self) -> CryptoOperation {
        match self {
            Self::Encrypt => CryptoOperation::Encrypt,
            Self::Decrypt => CryptoOperation::Decrypt,
            Self::Sign => CryptoOperation::Sign,
            Self::Verify => CryptoOperation::Verify,
            Self::Encapsulate => CryptoOperation::Encapsulate,
            Self::Decapsulate => CryptoOperation::Decapsulate,
            Self::Hash => CryptoOperation::Hash,
            Self::KeyAgreement => CryptoOperation::KeyAgreement,
            Self::DeriveKey => CryptoOperation::DeriveKey,
        }
    }

    fn catalog_operation(self) -> Option<OperationClass> {
        match self {
            Self::Encrypt => Some(OperationClass::Encrypt),
            Self::Decrypt => Some(OperationClass::Decrypt),
            Self::Sign => Some(OperationClass::Sign),
            Self::Verify => Some(OperationClass::Verify),
            Self::Encapsulate => Some(OperationClass::Encapsulate),
            Self::Decapsulate => Some(OperationClass::Decapsulate),
            Self::Hash => Some(OperationClass::Hash),
            Self::KeyAgreement | Self::DeriveKey => None,
        }
    }

    fn parse_prompt(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "encrypt" => Some(Self::Encrypt),
            "decrypt" => Some(Self::Decrypt),
            "sign" => Some(Self::Sign),
            "verify" => Some(Self::Verify),
            "encapsulate" => Some(Self::Encapsulate),
            "decapsulate" => Some(Self::Decapsulate),
            "hash" => Some(Self::Hash),
            "key-agreement" => Some(Self::KeyAgreement),
            "derive-key" => Some(Self::DeriveKey),
            _ => None,
        }
    }
}

/// Run the CLI with injectable streams and terminal detection.
///
/// This entry point keeps prompts testable and leaves process I/O setup to the
/// binary wrapper. Arguments include the executable name as their first item.
pub fn run<I, T, R, O, E>(
    arguments: I,
    input: &mut R,
    output: &mut O,
    error_output: &mut E,
    input_is_terminal: bool,
) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: BufRead,
    O: Write,
    E: Write,
{
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let (writer, code) = if error.use_stderr() {
                (error_output as &mut dyn Write, 2)
            } else {
                (output as &mut dyn Write, 0)
            };
            let _ = writeln!(writer, "{error}");
            return code;
        }
    };

    let result = match cli.command {
        Command::Init(args) => run_init(*args, input, output, error_output, input_is_terminal),
        Command::Validate(args) => run_validate(args, output, error_output),
        Command::Show(args) => run_show(args, output, error_output),
        Command::Assess(args) => run_assess(args, output, error_output),
    };

    match result {
        Ok(()) => 0,
        Err(message) => {
            let _ = writeln!(error_output, "error: {message}");
            1
        }
    }
}

fn run_init<R: BufRead, O: Write, E: Write>(
    args: InitArgs,
    input: &mut R,
    output: &mut O,
    error_output: &mut E,
    input_is_terminal: bool,
) -> Result<(), String> {
    let interactive = input_is_terminal && !args.no_input;
    if interactive {
        writeln!(
            error_output,
            "A policy defines conditions for matching requests. This policy defaults to Deny, so unmatched requests stay denied. Catalog profiles are standardized names, not approvals; the issuer label is not authenticated."
        )
        .map_err(io_message)?;
    }
    let policy_id = collect_required(
        args.policy_id,
        "Policy ID (for example, org:payments)",
        "--policy-id",
        input,
        error_output,
        interactive,
    )?;
    let issuer = collect_required(
        args.issuer,
        "Policy owner label (this does not authenticate the issuer)",
        "--issuer",
        input,
        error_output,
        interactive,
    )?;

    let mut effective_at_input = args.effective_at;
    let mut expires_at_input = args.expires_at;
    if interactive
        && effective_at_input.is_none()
        && expires_at_input.is_none()
        && prompt_yes_no(input, error_output, "Set a policy time window? [y/N]")?
    {
        effective_at_input = prompt_optional_text(
            input,
            error_output,
            "Effective from (RFC 3339; press Enter for no activation delay)",
        )?;
        expires_at_input = prompt_optional_text(
            input,
            error_output,
            "Expires at (RFC 3339; press Enter for no expiry)",
        )?;
    }

    let mut allow_specs = args.allow_profiles;
    let mut environment = args.environment;
    let mut constraint_input = RuleConstraintInput {
        sensitivity: args.sensitivity,
        provider: args.provider,
        key_protection: args.key_protection,
        non_exportable: args.non_exportable,
        min_security_category: args.min_security_category,
        min_key_bits: args.min_key_bits,
    };
    if allow_specs.is_empty()
        && interactive
        && prompt_yes_no(
            input,
            error_output,
            "Add an exact allow rule? Unmatched requests will remain denied [y/N]",
        )?
    {
        if environment.is_none() {
            environment = prompt_optional_text(
                input,
                error_output,
                "Environment scope (press Enter to match any environment)",
            )?;
        }
        if constraint_input.is_empty()
            && prompt_yes_no(
                input,
                error_output,
                "Add data and key requirements to every allow rule? [y/N]",
            )?
        {
            writeln!(
                error_output,
                "Each selected condition narrows every allow rule; a blank answer leaves that attribute unrestricted."
            )
            .map_err(io_message)?;
            constraint_input = prompt_rule_constraints(input, error_output)?;
        }
        loop {
            allow_specs.push(prompt_allow_spec(input, error_output)?);
            if !prompt_yes_no(input, error_output, "Add another allow rule? [y/N]")? {
                break;
            }
        }
    }
    if allow_specs.is_empty() && !constraint_input.is_empty() {
        return Err("data and key requirements need at least one allow rule".to_owned());
    }
    if allow_specs.is_empty() && environment.is_some() {
        return Err("--environment requires at least one allow rule".to_owned());
    }
    let constraints = constraint_input.parse()?;

    let policy_id = PolicyId::parse(&policy_id)
        .map_err(|_| "policy ID is invalid; use a stable ASCII identifier".to_owned())?;
    let version = PolicyVersion::parse(&args.policy_version)
        .map_err(|_| "policy version must be a canonical MAJOR.MINOR.PATCH value".to_owned())?;
    let created_at = match args.created_at_unix_millis {
        Some(value) => EvaluationTime { unix_millis: value },
        None => current_time()?,
    };
    let effective_at = effective_at_input
        .as_deref()
        .map(|value| parse_rfc3339_time(value, "--effective-at"))
        .transpose()?;
    let expires_at = expires_at_input
        .as_deref()
        .map(|value| parse_rfc3339_time(value, "--expires-at"))
        .transpose()?;
    let issuer = Issuer {
        subject: issuer,
        assurance_ref: None,
    };
    let catalog = if allow_specs.is_empty() {
        None
    } else {
        Some(embedded_catalog()?)
    };

    let mut builder = PolicyDocumentBuilder::new(policy_id, version, issuer, created_at)
        .default_effect(DefaultEffect::Deny)
        .effective_at(effective_at)
        .expires_at(expires_at);
    if let Some(environment) = &environment {
        // Environment is attached to each authored rule. A policy with no
        // rules has no selector to carry this optional scope.
        if environment.trim().is_empty() {
            return Err("environment cannot be empty".to_owned());
        }
    }
    for spec in allow_specs {
        let (operation, profile_id) = parse_allow_spec(&spec)?;
        let profile = catalog
            .as_ref()
            .and_then(|entries| entries.get(profile_id))
            .filter(|profile| {
                profile.status == StandardizationStatus::Standardized
                    && operation
                        .catalog_operation()
                        .is_some_and(|class| profile.operations.contains(&class))
            })
            .ok_or_else(|| {
                "allow rule requires a standardized canonical profile that supports its operation"
                    .to_owned()
            })?;
        validate_profile_constraints(profile, &constraints)?;

        let rule = make_allow_rule(operation, &profile.id, environment.as_deref(), &constraints)?;
        builder = builder.add_rule(rule);
    }

    let policy = builder
        .build()
        .map_err(|error| format!("authored policy did not pass SDK validation: {error}"))?;
    if interactive {
        writeln!(error_output, "\nReview the policy before saving:").map_err(io_message)?;
        write_policy_explanation(error_output, &policy)?;
        if !prompt_confirm_default_yes(
            input,
            error_output,
            &format!("Write this policy to {}? [Y/n]", args.output.display()),
        )? {
            if args.json {
                write_init_result(output, &policy, false)?;
            } else {
                writeln!(output, "Cancelled; no policy was written.").map_err(io_message)?;
            }
            return Ok(());
        }
    }
    let bytes = serde_json::to_vec_pretty(&policy)
        .map_err(|_| "could not serialize policy JSON".to_owned())?;
    let mut bytes = bytes;
    bytes.push(b'\n');
    let force = if args.force {
        true
    } else if interactive && args.output.exists() {
        if prompt_yes_no(
            input,
            error_output,
            &format!("Replace existing file {}? [y/N]", args.output.display()),
        )? {
            true
        } else {
            return Err("existing policy was not replaced".to_owned());
        }
    } else {
        false
    };
    write_atomic(&args.output, &bytes, force)?;

    if args.json {
        write_init_result(output, &policy, true)?;
        return Ok(());
    }

    if policy.rules.is_empty() {
        writeln!(
            output,
            "Created default-deny policy at {} with no allow rules; all requests remain denied until rules are added.",
            args.output.display()
        )
        .map_err(io_message)?;
    } else {
        writeln!(
            output,
            "Created default-deny policy at {} with {} exact allow rule(s).",
            args.output.display(),
            policy.rules.len()
        )
        .map_err(io_message)?;
    }
    Ok(())
}

fn prompt_allow_spec<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
) -> Result<String, String> {
    let operation = prompt_operation(input, error_output)?;
    let catalog = embedded_catalog()?;
    let choices = profiles_for_operation(&catalog, operation);
    if choices.is_empty() {
        return Err(format!(
            "the embedded catalog has no standardized profile for {}",
            operation.as_cli_value()
        ));
    }
    writeln!(
        error_output,
        "Choose a standardized identifier from the pinned catalog; listing is not an approval or recommendation."
    )
    .map_err(io_message)?;
    for (index, profile) in choices.iter().enumerate() {
        writeln!(
            error_output,
            "  {}. {} — {}",
            index + 1,
            profile.id,
            profile.source.document
        )
        .map_err(io_message)?;
    }
    let profile = prompt_profile_index(input, error_output, choices.len())?;
    Ok(format!(
        "{}={}",
        operation.as_cli_value(),
        choices[profile].id
    ))
}

fn prompt_rule_constraints<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
) -> Result<RuleConstraintInput, String> {
    Ok(RuleConstraintInput {
        sensitivity: prompt_optional_choice(
            input,
            error_output,
            "Data sensitivity (public, internal, confidential, restricted; Enter for any)",
            &["public", "internal", "confidential", "restricted"],
        )?,
        provider: prompt_optional_text(
            input,
            error_output,
            "Exact provider ID (for example, provider:payments; Enter for any)",
        )?,
        key_protection: prompt_optional_choice(
            input,
            error_output,
            "Key protection (software, hardware-backed, hardware-security-module; Enter for any)",
            &["software", "hardware-backed", "hardware-security-module"],
        )?,
        non_exportable: prompt_yes_no(
            input,
            error_output,
            "Require key material to be non-exportable? [y/N]",
        )?,
        min_security_category: prompt_optional_number(
            input,
            error_output,
            "Minimum security category (1-5; Enter for none)",
            1,
            5,
        )?,
        min_key_bits: prompt_optional_number(
            input,
            error_output,
            "Minimum key size in bits (Enter for none)",
            1,
            cryptopolicy::MAX_DECLARED_KEY_BITS,
        )?,
    })
}

fn prompt_optional_choice<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
    choices: &[&str],
) -> Result<Option<String>, String> {
    loop {
        let Some(answer) = prompt_optional_text(input, error_output, prompt)? else {
            return Ok(None);
        };
        if let Some(choice) = choices
            .iter()
            .find(|choice| choice.eq_ignore_ascii_case(&answer))
        {
            return Ok(Some((*choice).to_owned()));
        }
        writeln!(error_output, "Choose one of: {}.", choices.join(", ")).map_err(io_message)?;
    }
}

fn prompt_optional_number<R, E, N>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
    minimum: N,
    maximum: N,
) -> Result<Option<N>, String>
where
    R: BufRead,
    E: Write,
    N: std::str::FromStr + Ord + Copy + std::fmt::Display,
{
    loop {
        let Some(answer) = prompt_optional_text(input, error_output, prompt)? else {
            return Ok(None);
        };
        if let Ok(value) = answer.parse::<N>() {
            if (minimum..=maximum).contains(&value) {
                return Ok(Some(value));
            }
        }
        writeln!(
            error_output,
            "Enter a number from {minimum} to {maximum}, or leave it blank."
        )
        .map_err(io_message)?;
    }
}

fn parse_sensitivity(value: &str) -> Result<DataSensitivity, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "public" => Ok(DataSensitivity::Public),
        "internal" => Ok(DataSensitivity::Internal),
        "confidential" => Ok(DataSensitivity::Confidential),
        "restricted" => Ok(DataSensitivity::Restricted),
        _ => Err("sensitivity must be public, internal, confidential, or restricted".to_owned()),
    }
}

fn parse_key_protection(value: &str) -> Result<KeyProtection, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "software" => Ok(KeyProtection::Software),
        "hardware-backed" => Ok(KeyProtection::HardwareBacked),
        "hardware-security-module" => Ok(KeyProtection::HardwareSecurityModule),
        _ => Err(
            "key protection must be software, hardware-backed, or hardware-security-module"
                .to_owned(),
        ),
    }
}

fn make_allow_rule(
    operation: OperationArg,
    profile: &str,
    environment: Option<&str>,
    constraints: &RuleConstraints,
) -> Result<PolicyRule, String> {
    let algorithm_id = AlgorithmId::parse(profile)
        .map_err(|_| "catalog profile cannot be represented as an algorithm ID".to_owned())?;
    let profile_id = ProfileId::parse(profile)
        .map_err(|_| "catalog profile cannot be represented as a profile ID".to_owned())?;
    let rule_id = RuleId::parse(&format!(
        "allow-{}-{}",
        operation.as_cli_value(),
        profile.to_ascii_lowercase()
    ))
    .map_err(|_| "generated rule ID exceeds the policy identifier limits".to_owned())?;

    let mut requirements = vec![
        Requirement::Algorithm(algorithm_id.clone()),
        Requirement::Profile(profile_id.clone()),
    ];
    let mut advanced = AdvancedSelector::default();
    if let Some(sensitivity) = constraints.sensitivity {
        advanced.data_sensitivity = Some(sensitivity);
        requirements.push(Requirement::Sensitivity(sensitivity));
    }
    if let Some(provider) = &constraints.provider {
        advanced.provider_id = Some(provider.clone());
        requirements.push(Requirement::Provider(provider.clone()));
    }
    if let Some(protection) = constraints.key_protection {
        advanced.key_protection = Some(protection);
        requirements.push(Requirement::KeyProtection(protection));
    }
    if constraints.non_exportable {
        advanced.key_exportable = Some(false);
        requirements.push(Requirement::NonExportable);
    }
    if let Some(category) = constraints.min_security_category {
        requirements.push(Requirement::MinSecurityCategory(category));
    }
    if let Some(bits) = constraints.min_key_bits {
        requirements.push(Requirement::MinimumKeyBits(bits));
    }

    Ok(PolicyRule {
        rule_id,
        effect: RuleEffect::Allow,
        selector: RuleSelector {
            match_all: false,
            operation: Some(operation.crypto_operation()),
            algorithm_id: Some(algorithm_id.clone()),
            profile_id: Some(profile_id.clone()),
            environment: environment.map(str::to_owned),
            advanced: (!advanced.is_empty()).then_some(advanced),
        },
        requirements,
        temporal: None,
    })
}

fn validate_profile_constraints(
    profile: &pqc_kit::AlgorithmProfile,
    constraints: &RuleConstraints,
) -> Result<(), String> {
    if let Some(minimum) = constraints.min_security_category {
        match profile.security.pqc_category {
            None => {
                return Err(format!(
                    "selected profile {} has no assigned NIST PQC category, so --min-security-category cannot be used",
                    profile.id
                ));
            }
            Some(category) if category < minimum => {
                return Err(format!(
                    "selected profile {} has NIST PQC category {category}, below --min-security-category {minimum}",
                    profile.id
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(minimum) = constraints.min_key_bits {
        if let (ParameterKind::KeyBits, ParameterValue::Bits(catalogued)) =
            (profile.parameter.kind, &profile.parameter.value)
        {
            if minimum > *catalogued {
                return Err(format!(
                    "selected profile {} has a catalogued key size of {catalogued} bits, below --min-key-bits {minimum}",
                    profile.id
                ));
            }
        }
    }
    Ok(())
}

fn run_validate<O: Write, E: Write>(
    args: ValidateArgs,
    output: &mut O,
    error_output: &mut E,
) -> Result<(), String> {
    let limits = Limits::default();
    let bytes = read_bounded(&args.policy, limits.max_json_bytes)?;
    let (policy, report) = PolicyDocument::parse_json_for_validation_with_limits(&bytes, &limits)
        .map_err(|error| format!("policy is invalid or unsupported: {error}"))?;
    let valid = report.is_valid();
    let policy_digest = if valid {
        Some(
            policy
                .canonical_digest()
                .map_err(|error| format!("could not fingerprint policy: {error}"))?
                .as_str()
                .to_owned(),
        )
    } else {
        None
    };

    if args.json {
        let summary = serde_json::json!({
            "valid": valid,
            "policy_id": policy.policy_id.as_str(),
            "version": policy.version.as_str(),
            "schema_version": "1",
            "default_effect": policy.default_effect,
            "rule_count": policy.rules.len(),
            "policy_digest": policy_digest,
            "diagnostics": report.diagnostics,
        });
        serde_json::to_writer_pretty(&mut *output, &summary)
            .map_err(|_| "could not write JSON validation summary".to_owned())?;
        writeln!(output).map_err(io_message)?;
    } else {
        writeln!(
            output,
            "{} policy {} v{}: default {:?}, {} rule(s).",
            if valid { "Valid" } else { "Invalid" },
            policy.policy_id,
            policy.version,
            policy.default_effect,
            policy.rules.len()
        )
        .map_err(io_message)?;
        for diagnostic in report.diagnostics {
            let rule = diagnostic
                .rule_id
                .as_ref()
                .map(|id| format!(" for rule {id}"))
                .unwrap_or_default();
            writeln!(
                error_output,
                "{:?}: {:?}{rule}",
                diagnostic.severity, diagnostic.code
            )
            .map_err(io_message)?;
        }
        if let Some(digest) = policy_digest {
            writeln!(
                output,
                "Policy digest: {digest} (content fingerprint, not issuer authentication)."
            )
            .map_err(io_message)?;
        }
    }

    if valid {
        Ok(())
    } else {
        Err("policy has static validation errors".to_owned())
    }
}

fn run_show<O: Write, E: Write>(
    args: ShowArgs,
    output: &mut O,
    error_output: &mut E,
) -> Result<(), String> {
    let limits = Limits::default();
    let bytes = read_bounded(&args.policy, limits.max_json_bytes)?;
    let policy = PolicyDocument::parse_json_with_limits(&bytes, &limits)
        .map_err(|error| format!("policy is invalid or unsupported: {error}"))?;
    let report = policy
        .static_validate_with_limits(&limits)
        .map_err(|error| format!("policy validation failed: {error}"))?;
    write_diagnostics(&report.diagnostics, error_output)?;

    if args.json {
        serde_json::to_writer_pretty(&mut *output, &policy)
            .map_err(|_| "could not write policy JSON".to_owned())?;
        writeln!(output).map_err(io_message)?;
        return Ok(());
    }

    write_policy_explanation(output, &policy)
}

fn write_policy_explanation<O: Write>(
    output: &mut O,
    policy: &PolicyDocument,
) -> Result<(), String> {
    writeln!(output, "Policy {} v{}", policy.policy_id, policy.version).map_err(io_message)?;
    writeln!(output, "Schema version: {:?}", policy.schema_version).map_err(io_message)?;
    writeln!(
        output,
        "Issuer claim: {} (not authenticated)",
        policy.issuer.subject
    )
    .map_err(io_message)?;
    writeln!(
        output,
        "Created at: {}",
        format_policy_time(policy.created_at)
    )
    .map_err(io_message)?;
    write_optional_time(output, "Effective at", policy.effective_at)?;
    write_optional_time(output, "Expires at", policy.expires_at)?;
    writeln!(
        output,
        "Default effect: {:?} (unmatched requests are denied)",
        policy.default_effect
    )
    .map_err(io_message)?;

    if policy.rules.is_empty() {
        writeln!(
            output,
            "Rules: none; the default Deny applies to every request."
        )
        .map_err(io_message)?;
    } else {
        writeln!(output, "Rules:").map_err(io_message)?;
        for rule in &policy.rules {
            writeln!(output, "  {} ({:?})", rule.rule_id, rule.effect).map_err(io_message)?;
            write_rule_selector(output, &rule.selector)?;
            if rule.requirements.is_empty() {
                writeln!(output, "    Requirements: none").map_err(io_message)?;
            } else {
                writeln!(output, "    Requirements:").map_err(io_message)?;
                for requirement in &rule.requirements {
                    writeln!(output, "      - {}", explain_requirement(requirement))
                        .map_err(io_message)?;
                }
            }
            if let Some(temporal) = &rule.temporal {
                writeln!(output, "    Time constraints: {temporal:?}").map_err(io_message)?;
            }
        }
    }
    if !policy.metadata.is_empty() {
        writeln!(output, "Metadata:").map_err(io_message)?;
        for entry in &policy.metadata {
            writeln!(output, "  {}: {}", entry.key, entry.value).map_err(io_message)?;
        }
    }
    writeln!(
        output,
        "Policy digest: {} (content fingerprint, not a signature).",
        policy
            .canonical_digest()
            .map_err(|error| format!("could not fingerprint policy: {error}"))?
            .as_str()
    )
    .map_err(io_message)?;
    Ok(())
}

fn write_init_result<O: Write>(
    output: &mut O,
    policy: &PolicyDocument,
    written: bool,
) -> Result<(), String> {
    let digest = policy
        .canonical_digest()
        .map_err(|error| format!("could not fingerprint policy: {error}"))?;
    let result = serde_json::json!({
        "schema_version": "cryptopolicy-cli-init-v1",
        "written": written,
        "policy_id": policy.policy_id.as_str(),
        "version": policy.version.as_str(),
        "default_effect": policy.default_effect,
        "rule_count": policy.rules.len(),
        "policy_digest": digest.as_str(),
    });
    serde_json::to_writer_pretty(&mut *output, &result)
        .map_err(|_| "could not write JSON creation summary".to_owned())?;
    writeln!(output).map_err(io_message)
}

fn run_assess<O: Write, E: Write>(
    args: AssessArgs,
    output: &mut O,
    error_output: &mut E,
) -> Result<(), String> {
    let limits = Limits::default();
    let policy_bytes = read_bounded(&args.policy, limits.max_json_bytes)?;
    let policy = PolicyDocument::parse_json_with_limits(&policy_bytes, &limits)
        .map_err(|error| format!("policy is invalid or unsupported: {error}"))?;
    let policy_validation = policy
        .static_validate_with_limits(&limits)
        .map_err(|error| format!("policy validation failed: {error}"))?;
    write_diagnostics(&policy_validation.diagnostics, error_output)?;
    if !policy_validation.is_valid() {
        return Err("policy has static validation errors; run `validate` for details".to_owned());
    }

    let context_bytes = read_bounded(&args.assessment_context, limits.max_json_bytes)?;
    let context = AssessmentContext::parse_json_with_limits(&context_bytes, &limits)
        .map_err(|error| format!("assessment context is invalid or unsupported: {error}"))?;
    let report = assess_with_limits(
        &policy,
        &context,
        context.evaluation_time,
        &UnverifiedEvidence,
        &limits,
    )
    .map_err(|error| format!("assessment failed: {error}"))?;

    if args.json {
        let result = serde_json::json!({
            "schema_version": "cryptopolicy-cli-assessment-v1",
            "assessment": report,
            "trust": {
                "policy_issuer_authenticated": false,
                "evidence_authenticated": false,
                "authorizes": false
            }
        });
        serde_json::to_writer_pretty(&mut *output, &result)
            .map_err(|_| "could not write JSON assessment report".to_owned())?;
        writeln!(output).map_err(io_message)?;
    } else {
        write_assessment_summary(output, &report)?;
    }
    Ok(())
}

fn write_diagnostics<E: Write>(
    diagnostics: &[cryptopolicy::ValidationDiagnostic],
    error_output: &mut E,
) -> Result<(), String> {
    for diagnostic in diagnostics {
        writeln!(
            error_output,
            "{}: {:?} ({:?})",
            if diagnostic.severity == cryptopolicy::DiagnosticSeverity::Error {
                "error"
            } else {
                "warning"
            },
            diagnostic.code,
            diagnostic.severity,
        )
        .map_err(io_message)?;
    }
    Ok(())
}

fn write_optional_time<O: Write>(
    output: &mut O,
    label: &str,
    time: Option<EvaluationTime>,
) -> Result<(), String> {
    if let Some(time) = time {
        writeln!(output, "{label}: {}", format_policy_time(time)).map_err(io_message)?;
    }
    Ok(())
}

fn parse_rfc3339_time(value: &str, flag: &str) -> Result<EvaluationTime, String> {
    let bytes = value.as_bytes();
    let has_rfc3339_shape = bytes.len() >= 20
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && matches!(bytes.get(10), Some(b'T' | b't'))
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':')
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .into_iter()
            .all(|range| bytes[range].iter().all(u8::is_ascii_digit));
    if !has_rfc3339_shape {
        return Err(invalid_rfc3339_time(flag));
    }
    if &bytes[17..19] == b"60" {
        return Err(format!(
            "{flag} must not use leap seconds because the policy schema stores Unix milliseconds"
        ));
    }

    let mut offset_start = 19;
    if bytes.get(offset_start) == Some(&b'.') {
        offset_start += 1;
        let fraction_start = offset_start;
        while bytes.get(offset_start).is_some_and(u8::is_ascii_digit) {
            offset_start += 1;
        }
        if offset_start == fraction_start {
            return Err(invalid_rfc3339_time(flag));
        }
    }
    let offset = &bytes[offset_start..];
    let valid_offset = offset == b"Z"
        || offset == b"z"
        || (offset.len() == 6
            && matches!(offset[0], b'+' | b'-')
            && offset[1..3].iter().all(u8::is_ascii_digit)
            && offset[3] == b':'
            && offset[4..6].iter().all(u8::is_ascii_digit));
    if !valid_offset {
        return Err(invalid_rfc3339_time(flag));
    }

    let mut normalized = value.to_owned();
    if bytes[10] == b't' {
        normalized.replace_range(10..11, "T");
    }
    if normalized.ends_with('z') || normalized.ends_with('Z') {
        normalized.pop();
        normalized.push_str("+00:00");
    }
    let parsed = Timestamp::strptime("%Y-%m-%dT%H:%M:%S%.f%:z", normalized.as_str())
        .map_err(|_| invalid_rfc3339_time(flag))?;
    if parsed.subsec_nanosecond() % 1_000_000 != 0 {
        return Err(format!(
            "{flag} must use millisecond precision supported by the policy schema"
        ));
    }
    let millis = i64::try_from(parsed.as_nanosecond() / 1_000_000)
        .map_err(|_| format!("{flag} is outside the policy timestamp range"))?;
    Ok(EvaluationTime {
        unix_millis: millis,
    })
}

fn invalid_rfc3339_time(flag: &str) -> String {
    format!("{flag} must be a valid RFC 3339 timestamp, for example 2030-01-01T00:00:00Z")
}

fn format_policy_time(value: EvaluationTime) -> String {
    Timestamp::from_millisecond(value.unix_millis)
        .map(|parsed| format!("{parsed:.3}"))
        .unwrap_or_else(|_| {
            format!(
                "{} Unix milliseconds (outside RFC 3339 range)",
                value.unix_millis
            )
        })
}

fn write_rule_selector<O: Write>(output: &mut O, selector: &RuleSelector) -> Result<(), String> {
    if selector.match_all {
        writeln!(output, "    Selector: all requests").map_err(io_message)?;
    } else {
        writeln!(output, "    Selector:").map_err(io_message)?;
        if let Some(operation) = selector.operation {
            writeln!(output, "      operation: {operation:?}").map_err(io_message)?;
        }
        if let Some(algorithm) = &selector.algorithm_id {
            writeln!(output, "      algorithm: {algorithm}").map_err(io_message)?;
        }
        if let Some(profile) = &selector.profile_id {
            writeln!(output, "      profile: {profile}").map_err(io_message)?;
        }
        if let Some(environment) = &selector.environment {
            writeln!(output, "      environment: {environment}").map_err(io_message)?;
        }
        if let Some(advanced) = &selector.advanced {
            write_advanced_selector(output, advanced)?;
        }
    }
    Ok(())
}

fn write_advanced_selector<O: Write>(
    output: &mut O,
    selector: &cryptopolicy::AdvancedSelector,
) -> Result<(), String> {
    if let Some(value) = selector.security_category {
        writeln!(output, "      security category: {value}").map_err(io_message)?;
    }
    if let Some(value) = selector.data_sensitivity {
        writeln!(output, "      data sensitivity: {value:?}").map_err(io_message)?;
    }
    if let Some(value) = &selector.provider_id {
        writeln!(output, "      provider: {value}").map_err(io_message)?;
    }
    if let Some(value) = selector.key_protection {
        writeln!(output, "      key protection: {value:?}").map_err(io_message)?;
    }
    if let Some(value) = selector.key_exportable {
        writeln!(output, "      key exportable: {value}").map_err(io_message)?;
    }
    if let Some(value) = selector.key_size_bits {
        writeln!(output, "      key size: {value} bits").map_err(io_message)?;
    }
    if let Some(value) = selector.source_origin {
        writeln!(output, "      source origin: {value:?}").map_err(io_message)?;
    }
    if let Some(value) = selector.source_quality {
        writeln!(output, "      source quality: {value:?}").map_err(io_message)?;
    }
    Ok(())
}

fn explain_requirement(requirement: &Requirement) -> String {
    match requirement {
        Requirement::Algorithm(id) => format!("algorithm is exactly {id}"),
        Requirement::Profile(id) => format!("profile is exactly {id}"),
        Requirement::MinSecurityCategory(value) => {
            format!("security category is at least {value}")
        }
        Requirement::NonExportable => "key material is not exportable".to_owned(),
        Requirement::NamedHybrid(id) => format!("named hybrid profile is exactly {id}"),
        Requirement::Provider(id) => format!("provider is exactly {id}"),
        Requirement::Sensitivity(value) => format!("data sensitivity is {value:?}"),
        Requirement::KeyProtection(value) => format!("key protection is {value:?}"),
        Requirement::KeyExportable(value) => format!("key exportable is {value}"),
        Requirement::SourceOrigin(value) => format!("source origin is {value:?}"),
        Requirement::SourceQuality(value) => format!("source quality is {value:?}"),
        Requirement::KeySizeBits(value) => format!("key size is exactly {value} bits"),
        Requirement::MinimumKeyBits(value) => format!("key size is at least {value} bits"),
    }
}

fn write_assessment_summary<O: Write>(
    output: &mut O,
    report: &AssessmentReport,
) -> Result<(), String> {
    writeln!(
        output,
        "Assessment {:?} for policy {} v{}",
        report.assessment_id, report.policy_id, report.policy_version
    )
    .map_err(io_message)?;
    writeln!(
        output,
        "Outcome: {:?} (assessment result, not authorization)",
        report.outcome
    )
    .map_err(io_message)?;
    writeln!(output, "Coverage claim: {:?}", report.coverage).map_err(io_message)?;
    writeln!(output, "Evidence authenticated by this CLI: no").map_err(io_message)?;
    writeln!(output, "Policy issuer authenticated by this CLI: no").map_err(io_message)?;
    writeln!(output, "Reasons: {:?}", report.reasons).map_err(io_message)?;
    writeln!(
        output,
        "This report does not authorize or enforce cryptographic operations."
    )
    .map_err(io_message)?;
    Ok(())
}

fn collect_required<R: BufRead, E: Write>(
    value: Option<String>,
    prompt: &str,
    flag: &str,
    input: &mut R,
    error_output: &mut E,
    interactive: bool,
) -> Result<String, String> {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ if interactive => prompt_text(input, error_output, prompt),
        _ => Err(format!(
            "{flag} is required when stdin is not an interactive terminal; pass it explicitly or use a terminal-guided init"
        )),
    }
}

fn prompt_text<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
) -> Result<String, String> {
    write!(error_output, "{prompt}: ").map_err(io_message)?;
    error_output.flush().map_err(io_message)?;
    let mut value = String::new();
    if input.read_line(&mut value).map_err(io_message)? == 0 {
        return Err("input ended before policy authoring was complete".to_owned());
    }
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err("a required answer cannot be empty".to_owned());
    }
    Ok(value)
}

fn prompt_optional_text<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
) -> Result<Option<String>, String> {
    write!(error_output, "{prompt}: ").map_err(io_message)?;
    error_output.flush().map_err(io_message)?;
    let mut value = String::new();
    if input.read_line(&mut value).map_err(io_message)? == 0 {
        return Err("input ended before policy authoring was complete".to_owned());
    }
    let value = value.trim();
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

fn prompt_yes_no<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
) -> Result<bool, String> {
    write!(error_output, "{prompt}: ").map_err(io_message)?;
    error_output.flush().map_err(io_message)?;
    let mut value = String::new();
    if input.read_line(&mut value).map_err(io_message)? == 0 {
        return Err("input ended before policy authoring was complete".to_owned());
    }
    match value.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(true),
        "" | "n" | "no" => Ok(false),
        _ => Err("answer with y or n".to_owned()),
    }
}

fn prompt_confirm_default_yes<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    prompt: &str,
) -> Result<bool, String> {
    write!(error_output, "{prompt}: ").map_err(io_message)?;
    error_output.flush().map_err(io_message)?;
    let mut value = String::new();
    if input.read_line(&mut value).map_err(io_message)? == 0 {
        return Err("input ended before policy authoring was complete".to_owned());
    }
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Err("answer with y or n".to_owned()),
    }
}

fn prompt_operation<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
) -> Result<OperationArg, String> {
    loop {
        let answer = prompt_text(
            input,
            error_output,
            "Operation (encrypt, decrypt, sign, verify, encapsulate, decapsulate, hash)",
        )?;
        if let Some(operation) = OperationArg::parse_prompt(&answer) {
            return Ok(operation);
        }
        writeln!(error_output, "Choose one of the listed operation names.").map_err(io_message)?;
    }
}

fn prompt_profile_index<R: BufRead, E: Write>(
    input: &mut R,
    error_output: &mut E,
    count: usize,
) -> Result<usize, String> {
    loop {
        let answer = prompt_text(input, error_output, "Profile number")?;
        match answer.parse::<usize>() {
            Ok(index) if (1..=count).contains(&index) => return Ok(index - 1),
            _ => {
                writeln!(error_output, "Choose a number from 1 to {count}.").map_err(io_message)?
            }
        }
    }
}

fn parse_allow_spec(spec: &str) -> Result<(OperationArg, &str), String> {
    let (operation, profile) = spec
        .split_once('=')
        .ok_or_else(|| "--allow must use OPERATION=CANONICAL_PROFILE".to_owned())?;
    let operation = OperationArg::parse_prompt(operation)
        .ok_or_else(|| "--allow contains an unsupported operation name".to_owned())?;
    if profile.trim().is_empty() {
        return Err("--allow requires a canonical profile identifier".to_owned());
    }
    Ok((operation, profile))
}

fn embedded_catalog() -> Result<Catalog, String> {
    Catalog::embedded_v1().map_err(|_| {
        "pinned embedded profile catalog is unavailable; refusing to author an allow rule"
            .to_owned()
    })
}

fn profiles_for_operation(
    catalog: &Catalog,
    operation: OperationArg,
) -> Vec<&pqc_kit::AlgorithmProfile> {
    let Some(operation_class) = operation.catalog_operation() else {
        return Vec::new();
    };
    catalog
        .snapshot()
        .entries
        .iter()
        .filter(|profile| {
            profile.status == StandardizationStatus::Standardized
                && profile.operations.contains(&operation_class)
        })
        .collect()
}

fn current_time() -> Result<EvaluationTime, String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch".to_owned())?;
    let unix_millis = i64::try_from(elapsed.as_millis())
        .map_err(|_| "system clock timestamp is outside the policy time range".to_owned())?;
    Ok(EvaluationTime { unix_millis })
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|_| format!("could not open policy file {}", path.display()))?;
    let read_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("could not read policy file {}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err("policy file exceeds the SDK JSON size limit".to_owned());
    }
    Ok(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent).map_err(|_| {
        format!(
            "could not create a temporary file beside {}",
            path.display()
        )
    })?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| "could not write the complete policy file".to_owned())?;
    if force {
        temp.persist(path)
            .map_err(|_| format!("could not atomically replace {}", path.display()))?;
    } else if temp.persist_noclobber(path).is_err() {
        if path.exists() {
            return Err(format!(
                "output {} already exists; choose another path or pass --force to replace it",
                path.display()
            ));
        }
        return Err(format!("could not atomically create {}", path.display()));
    }
    Ok(())
}

fn io_message(error: io::Error) -> String {
    error.to_string()
}

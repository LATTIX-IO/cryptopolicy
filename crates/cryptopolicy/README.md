# cryptopolicy

`cryptopolicy` is the reusable Rust library crate for typed policy documents,
static validation, offline evaluation and provenance-preserving assessment.
Applications consume it through Cargo and import its public API with
`use cryptopolicy::...`. The standalone `cryptopolicy` executable is in the
separate `cryptopolicy-cli` package; the library has no terminal or filesystem
dependencies.

Repository: https://github.com/LATTIX-IO/cryptopolicy

## Cargo dependency

For another crate in this workspace, use the local path dependency:

```toml
[dependencies]
cryptopolicy = { path = "../cryptopolicy" }
```

The package currently has `publish = false`, so crates.io distribution is not
enabled. After the repository's release gates approve publication, applications
will use the normal versioned Cargo dependency instead.

```rust
use cryptopolicy::{
    EvaluationTime, Issuer, PolicyDocument, PolicyDocumentBuilder, PolicyId, PolicyVersion,
};

fn build_policy() -> Result<PolicyDocument, Box<dyn std::error::Error>> {
    Ok(PolicyDocumentBuilder::new(
        PolicyId::parse("org:payments")?,
        PolicyVersion::parse("1.0.0")?,
        Issuer {
            subject: "security-team".to_owned(),
            assurance_ref: None,
        },
        EvaluationTime { unix_millis: 1_000 },
    )
    .build()?)
}
```

The issuer string is an unauthenticated claim. Building or fingerprinting a
policy does not authenticate it, approve it, enforce it, or execute
cryptography.

## Status

Early development. APIs prior to 1.0 may change.

## License

Licensed under either Apache-2.0 or MIT, at your option.

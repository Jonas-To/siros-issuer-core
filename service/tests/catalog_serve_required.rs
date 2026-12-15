//! The supported-VCT requirement (the operator's directive): a live-mirror
//! deployment MUST be configured with the list of supported VCTs that
//! determines what to issue — a registry is not assumed duplicate-free.
//! Also a security control: an issuer never accidentally issues a
//! credential type it was not configured for.
//!
//! Sources of truth: the operator's directive (this issue thread), and
//! the catalog's fail-closed resolution contract (an unlisted type
//! cannot resolve, be advertised, or be issued).

use siros_issuer_service::config::Config;

const BASE: &str = r#"
[issuer]
url = "https://issuer.example.org"
[catalog]
mirrors = ["https://registry.siros.org/api/v1/schemas.json"]
"#;

/// An empty serve list on a live-mirror deployment is a startup
/// refusal — the supported-VCT list is REQUIRED (the operator's
/// directive), not an optional convenience.
#[test]
fn a_mirror_deployment_without_a_serve_list_refuses_at_startup() {
    let err = Config::from_toml_str(BASE).expect_err("an empty serve list on a mirror refuses");
    let text = err.to_string();
    assert!(
        text.contains("serve") && text.contains("supported VCT"),
        "the refusal names the requirement: {text}"
    );
}

/// A configured serve list passes validation — the requirement is the
/// list itself, and the mirror's other entries (including duplicates)
/// never reach this deployment.
#[test]
fn a_configured_serve_list_validates() {
    let config = Config::from_toml_str(&format!(
        "{BASE}serve = [\"urn:eu:europa:ec:eudi:sua:sca:card\"]\n"
    ))
    .expect("a configured serve list validates");
    assert_eq!(config.catalog.serve.len(), 1);
}

/// The fixture mode does not require the list — the static_dir IS the
/// list (a fixture's own contents are its supported types).
#[test]
fn the_fixture_mode_needs_no_serve_list() {
    let config = Config::from_toml_str(
        r#"
[issuer]
url = "https://issuer.example.org"
[catalog]
static_dir = "testdata/ts11"
"#,
    )
    .expect("the fixture mode validates without a serve list");
    assert!(config.catalog.serve.is_empty());
}

/// The security control, end to end: an UNLISTED credential type cannot
/// resolve (the accidental-issuance guard — a request for a type the
/// deployment was not configured for fails closed, never falls through
/// to issuance).
#[test]
fn an_unlisted_type_cannot_resolve() {
    let make_doc = |schema_id: &str, identifier: &str, label: &str| {
        siros_verifier_core::ts11::RegistryDocument {
            schema: siros_verifier_core::ts11::SchemaMeta {
                id: schema_id.to_owned(),
                version: "1.0".to_owned(),
                rulebook_uri: "https://registry.siros.org/rulebooks/x".to_owned(),
                attestation_los: "iso_18045_high".to_owned(),
                binding_type: "key".to_owned(),
                supported_formats: vec!["mso_mdoc".to_owned()],
                schema_uris: vec![siros_verifier_core::ts11::SchemaUri {
                    format_identifier: "mso_mdoc".to_owned(),
                    uri: "http://127.0.0.1:9/x.json".to_owned(),
                }],
            },
            format: "mso_mdoc".to_owned(),
            uri: "http://127.0.0.1:9/x.json".to_owned(),
            body: serde_json::to_vec(&serde_json::json!({
                "doctype": identifier,
                "display": [{"name": label, "locale": "en"}],
                "claims": {
                    identifier: {
                        "birth_date": {"mandatory": true,
                                        "display": [{"name": "Date of birth", "locale": "en"}]},
                    }
                }
            }))
            .unwrap(),
        }
    };
    // Two documents in the source: the SELECTED sca-card and the
    // UNLISTED other type — the selection loads only the selected
    // credential, so the unlisted type never enters the catalog and
    // cannot resolve (the accidental-issuance guard).
    let documents = vec![
        make_doc("other-schema", "urn:example:unlisted", "Unlisted"),
        make_doc("sca-card", "urn:eu:europa:ec:eudi:sua:sca:card", "SCA Card"),
    ];
    let catalog = siros_issuer_core::catalog::build_catalog_serving(
        documents,
        &["urn:eu:europa:ec:eudi:sua:sca:card".to_owned()],
    )
    .expect("the selection loads");
    assert_eq!(catalog.credentials.len(), 1, "only the selected type loads");
    let err = siros_issuer_core::catalog::resolve(&catalog, "urn:example:unlisted")
        .expect_err("an unlisted type must not resolve");
    assert!(
        err.to_string().contains("urn:example:unlisted") || err.to_string().contains("unknown"),
        "the refusal names the type or its unknownness: {err}"
    );
}

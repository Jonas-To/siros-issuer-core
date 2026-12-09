//! The D1 deployment artifact (the TS12 device test's Phase 1 gate):
//! the SCA attestation types as a deployment-ready catalog directory —
//! `testdata/ts12-sca-catalog/`, the static-dir shape the realeyes
//! deployment consumes. Sources of truth: the CS-12 §7.2 vectors
//! (copied verbatim — the same shapes `tests/ts12_sca_attestation.rs`
//! asserts member-for-member) and the TS12 catalog rules this repo
//! enforces (#65: the SCA category requires transaction_data_types;
//! #66: the malformed-entry refusals). The test loads the files
//! through the service's own static-dir source and build_catalog —
//! the exact path a deployment runs — so the artifact cannot rot
//! while the rules evolve.

use serde_json::Value;

/// The deployment files load through the service's static-dir source,
/// the hardened build_catalog accepts them, and the served metadata
/// carries the SCA surface the device test gates on (#64): the
/// category and the transaction data types on both configurations.
#[test]
fn the_sca_deployment_catalog_loads_and_serves_the_ts12_surface() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/ts12-sca-catalog")
        .display()
        .to_string();

    // The static-dir source (the realeyes deployment's [catalog]
    // shape): the page and the documents, exactly as the deployment
    // reads them.
    let config = siros_issuer_service::config::Config::from_toml_str(&format!(
        r#"
[issuer]
url = "https://sirosid-gdc-siros-issuer.fly.dev"

[catalog]
static_dir = "{dir}"
refresh_seconds = 0
"#
    ))
    .expect("the deployment config parses");
    let source = siros_issuer_service::fetch::CatalogSource::from_config(&config.catalog).unwrap();
    let catalog = futures_util::FutureExt::now_or_never(async {
        siros_issuer_service::fetch::load_catalog(&source).await
    })
    .expect("the static source resolves")
    .expect("the hardened build_catalog accepts the SCA documents (the #65/#66 rules)");

    // Both SCA configurations resolve and advertise on the metadata.
    let metadata = siros_issuer_core::oid4vci::metadata_from_catalog(
        &url::Url::parse("https://sirosid-gdc-siros-issuer.fly.dev").unwrap(),
        &catalog,
        Vec::new(),
        &siros_issuer_core::oid4vci::EndpointPaths::default(),
        &std::collections::BTreeMap::new(),
        false,
        &std::collections::BTreeMap::new(),
        // Issue #78: the deployment's advertisement (the gdc pins an
        // ES256 key; the accepted list is the default posture).
        &siros_issuer_core::oid4vci::AlgAdvertisement {
            signing_alg: "ES256".to_owned(),
            accepted: vec!["ES256".to_owned()],
        },
    )
    .unwrap();
    let configurations = &metadata.credential_configurations_supported;
    let iban: Value = serde_json::to_value(
        &configurations["https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/iban/1.0"],
    )
    .unwrap();
    let card: Value = serde_json::to_value(
        &configurations["https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/card/1.0"],
    )
    .unwrap();
    // #64's surface: the category and the transaction data types ride
    // the served configuration — the wallet's type gate keys on them.
    assert_eq!(
        iban["category"], "urn:eu:europa:ec:eudi:sua:sca",
        "the SCA category rides the served metadata (TS12 §3)"
    );
    assert_eq!(
        card["category"], "urn:eu:europa:ec:eudi:sua:sca",
        "the card attestation carries the category too"
    );
    let iban_types = iban["transaction_data_types"].as_object().expect("the map");
    assert_eq!(
        iban_types.len(),
        4,
        "the full-profile IBAN attestation declares all four standard types"
    );
    assert!(iban_types.contains_key("urn:eudi:sca:payment:1"));
    assert!(iban_types.contains_key("urn:eudi:sca:login_risk_transaction:1"));
    assert!(iban_types.contains_key("urn:eudi:sca:account_access:1"));
    assert!(iban_types.contains_key("urn:eudi:sca:emandate:1"));
    let card_types = card["transaction_data_types"].as_object().expect("the map");
    assert_eq!(
        card_types.len(),
        1,
        "the card DPC declares the payment type (CS-12 §7.2 item 5)"
    );
    let user: Value = serde_json::to_value(
        &configurations["https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/user/1.0"],
    )
    .unwrap();
    assert_eq!(
        user["category"], "urn:eu:europa:ec:eudi:sua:sca",
        "the user attestation carries the category too"
    );
    let user_types = user["transaction_data_types"].as_object().expect("the map");
    assert_eq!(
        user_types.len(),
        1,
        "the user attestation declares the login_risk_transaction type alone (the vector)"
    );
    assert!(user_types.contains_key("urn:eudi:sca:login_risk_transaction:1"));

    // The type metadata serves at the vct path (#64's SD-JWT VC §6.3.1
    // route): the document the wallet dereferences is the registry
    // document verbatim.
    for vct in [
        "https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/iban/1.0",
        "https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/card/1.0",
        // The SCA-User flavor: the wallet-core session's vector
        // (siros-transaction-data/tests/vectors/cs12/
        // sca-user-type-metadata.json, CS-12 v1.2 §7.2 verbatim) —
        // the login_risk_transaction type alone.
        "https://sirosid-gdc-siros-issuer.fly.dev/credentials/sca/user/1.0",
    ] {
        let resolved = siros_issuer_core::catalog::resolve(&catalog, vct).unwrap();
        assert_eq!(
            resolved.raw["vct"], vct,
            "the document served at the vct is its own type metadata"
        );
        assert_eq!(
            resolved.raw["category"], "urn:eu:europa:ec:eudi:sua:sca",
            "the category rides the vct-served document"
        );
    }
}

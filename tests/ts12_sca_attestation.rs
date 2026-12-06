//! EC TS12 (strong customer authentication for payments) — the issuer's
//! side: the SCA attestation and the VC Type Metadata the wallet identifies
//! it by.
//!
//! Sources of truth, none of them this crate's implementation:
//!
//! - **EC TS12 v1.0.1** (2025-12-05) — §2.2 (the attestation structure:
//!   an SD-JWT VC with `vct`, `cnf` and the attestation-specific claims),
//!   §2.3 (claim metadata paths rooted at `payload`), §3 (the `category`
//!   claim that marks an attestation as an SCA attestation), §3.3.1
//!   (visualisation levels 1-4), §3.3.3 (the UI elements catalogue),
//!   §4.1 (`transaction_data_types`: `schema`/`schema_uri`,
//!   `claims`/`claims_uri`, `ui_labels`/`ui_labels_uri`, exactly one of
//!   each pair), §4.1.1 with SD-JWT VC §6 (the Type Metadata the issuer
//!   publishes and the wallet retrieves), §4.3 (the four standard payload
//!   schemas), §5.1 (issuance into the wallet via OID4VCI).
//! - **WE BUILD CS-12 v1.2** §7.2 (the Attestation Provider requirements
//!   and the example `sca-iban` VC Type Metadata) — the interop-test-bed
//!   alignment contract: the wire shapes here are the shapes the wallet
//!   holds in `siros-wallet-core` `siros-transaction-data`
//!   `tests/vectors/cs12` (copied unchanged from that spec), and that
//!   wallet's TS12 reader (`sources/ts12.rs`) is the consumer of what this
//!   issuer publishes. The same three-repo flow: the issuer issues and
//!   publishes, the wallet reads and renders, the verifier (embedded here
//!   as `siros-verifier-core`) checks the presentation.
//! - **OpenID4VCI 1.0 ID1** §11.2.1 (the credential-issuer metadata this
//!   core generates) and **SD-JWT VC** §4 (disclosures), §6.3.1 (the type
//!   metadata located at the credential's `vct`).
//!
//! What the core implements today and what it does not:
//!
//! - The SD-JWT VC issuance path ([`siros_issuer_core::sdjwt_issue`]) and
//!   the TS11 catalog that gates the attestation claims are live: the
//!   positive issuance tests below run against the public API and verify
//!   the issued attestation under `siros-verifier-core` — the same
//!   verifier the verifiers run, so issuer output is consumable by
//!   construction.
//! - The TS12 publication surface is **not** implemented: nothing this
//!   core generates carries `category` or `transaction_data_types`, and no
//!   type-metadata document builder exists for the service to serve at the
//!   attestation's `vct` (SD-JWT VC §6.3.1). Those requirements are
//!   encoded as the `#[ignore]` tests at the end of this file, each naming
//!   its gap; they fail until the implementation lands, and the run
//!   `cargo test --test ts12_sca_attestation -- --ignored` is the gap
//!   report. The catalog-held document itself (what a deployment
//!   publishes, and what the service will serve verbatim) is exercised by
//!   the running tests.

use serde_json::{json, Value};
use siros_issuer_core::catalog::{build_catalog, concealed_claims, credential_claims, resolve};
use siros_issuer_core::oid4vci::{metadata_from_catalog, EndpointPaths};
use siros_issuer_core::sdjwt_issue::{b64u_decode, issue, IssueSpec, Seg};
use siros_issuer_core::signer::{JwkSigner, Signer};
use siros_verifier_core::sdjwt::{verify, HashAlg, HolderBinding, StaticKey, VerifyParams};
use siros_verifier_core::ts11::{
    parse_schema_page, Catalog, RegistryDocument, SchemaMeta, SchemaUri,
};
use url::Url;

/// The SCA category (TS12 §3): the member the wallet checks to identify an
/// attestation as an SCA attestation.
const SCA_CATEGORY: &str = "urn:eu:europa:ec:eudi:sua:sca";

/// The four standard transaction data types (TS12 §4.3): the payloads every
/// wallet must support, each identified by the URN that also names its
/// built-in JSON Schema.
const PAYMENT: &str = "urn:eudi:sca:payment:1";
const LOGIN_RISK: &str = "urn:eudi:sca:login_risk_transaction:1";
const ACCOUNT_ACCESS: &str = "urn:eudi:sca:account_access:1";
const EMANDATE: &str = "urn:eudi:sca:emandate:1";

/// The attestations of the fixtures, one per attestation flavor (CS-12 §7.1
/// item 2: the card and IBAN types, identified through the `extends` chain
/// to the base SCA VCTs). The `vct` is an https URL — SD-JWT VC §6.3.1: the
/// wallet retrieves the Type Metadata from it.
const CARD_VCT: &str = "https://issuer.bank.example/credentials/sca/card/1.0";
const IBAN_VCT: &str = "https://issuer.bank.example/credentials/sca/iban/1.0";
const SCA_VCTS: [&str; 2] = [CARD_VCT, IBAN_VCT];

const ISSUER: &str = "https://issuer.bank.example";
/// Deterministic issuance time (Unix seconds) — the verifier checks `iat`
/// and `exp` against its caller-supplied `now`.
const NOW: i64 = 1_800_000_000;
const IAT: i64 = NOW - 1_000;
const EXP: i64 = NOW + 3_600;

// ─── Fixtures: the WE BUILD CS-12 §7.2 wire shapes ────────────────────────

/// The `urn:eudi:sca:payment:1` entry of the CS-12 §7.2 example — copied
/// member for member from the spec (the same shape the wallet holds in
/// `siros-transaction-data/tests/vectors/cs12/sca-iban-type-metadata.json`).
fn payment_entry() -> Value {
    json!({
        "schema_uri": PAYMENT,
        "claims": [
            {
                "path": ["payload", "amount"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Amount", "description": "Amount of the payment"}
                ]
            },
            {
                "path": ["payload", "payee", "name"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Payee", "description": "Recipient of the payment"}
                ]
            }
        ],
        "ui_labels": {
            "affirmative_action_label": [{"lang": "en", "value": "Confirm Payment"}],
            "denial_action_label": [{"lang": "en", "value": "Cancel Payment"}]
        }
    })
}

/// The `urn:eudi:sca:login_risk_transaction:1` entry of the CS-12 §7.2
/// example, verbatim.
fn login_risk_entry() -> Value {
    json!({
        "schema_uri": LOGIN_RISK,
        "claims": [
            {
                "path": ["payload", "service"],
                "visualisation": 2,
                "display": [
                    {"lang": "en-GB", "label": "Service",
                     "description": "Service requesting confirmation"}
                ]
            },
            {
                "path": ["payload", "action"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Action",
                     "description": "Action to be confirmed"}
                ]
            }
        ],
        "ui_labels": {
            "affirmative_action_label": [{"lang": "en", "value": "Confirm"}],
            "denial_action_label": [{"lang": "en", "value": "Cancel"}]
        }
    })
}

/// The `urn:eudi:sca:account_access:1` entry — not in the CS-12 example (the
/// profile leaves it out of scope, CS-12 §7.2 item 5) but one of the four
/// standard types of TS12 §4.3, so a full-profile attestation declares it
/// in the same shape, with the fuller UI catalogue (TS12 §3.3.3: the
/// transaction title and the security hint beside the two action labels).
fn account_access_entry() -> Value {
    json!({
        "schema_uri": ACCOUNT_ACCESS,
        "claims": [
            {
                "path": ["payload", "aisp", "legal_name"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Account information service",
                     "description": "Provider requesting access"}
                ]
            },
            {
                "path": ["payload", "aisp", "domain_name"],
                "visualisation": 2,
                "display": [
                    {"lang": "en-GB", "label": "Domain",
                     "description": "Provider's domain"}
                ]
            },
            {
                "path": ["payload", "transaction_id"],
                "visualisation": 3,
                "display": [
                    {"lang": "en-GB", "label": "Transaction ID",
                     "description": "Identifier of the access request"}
                ]
            }
        ],
        "ui_labels": {
            "transaction_title": [{"lang": "en", "value": "Account access"}],
            "affirmative_action_label": [{"lang": "en", "value": "Grant access"}],
            "denial_action_label": [{"lang": "en", "value": "Deny access"}],
            "security_hint": [
                {"lang": "en", "value": "Check the provider before granting access."}
            ]
        }
    })
}

/// The `urn:eudi:sca:emandate:1` entry — the fourth standard type (TS12
/// §4.3): the mandate claims plus the payment payload it nests.
fn emandate_entry() -> Value {
    json!({
        "schema_uri": EMANDATE,
        "claims": [
            {
                "path": ["payload", "creditor_id"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Creditor",
                     "description": "Identifier of the creditor"}
                ]
            },
            {
                "path": ["payload", "payment_payload", "amount"],
                "visualisation": 1,
                "display": [
                    {"lang": "en-GB", "label": "Amount",
                     "description": "Amount of the first payment"}
                ]
            },
            {
                "path": ["payload", "purpose"],
                "visualisation": 2,
                "display": [
                    {"lang": "en-GB", "label": "Purpose",
                     "description": "Purpose of the mandate"}
                ]
            },
            {
                "path": ["payload", "reference_number"],
                "visualisation": 3,
                "display": [
                    {"lang": "en-GB", "label": "Reference",
                     "description": "Mandate reference number"}
                ]
            }
        ],
        "ui_labels": {
            "transaction_title": [{"lang": "en", "value": "E-mandate"}],
            "affirmative_action_label": [{"lang": "en", "value": "Confirm mandate"}],
            "denial_action_label": [{"lang": "en", "value": "Cancel mandate"}],
            "security_hint": [
                {"lang": "en", "value": "Check the mandate details before confirming."}
            ]
        }
    })
}

/// The VC Type Metadata of the `sca-iban` attestation — the CS-12 §7.2
/// example (`vct`, `name`, `extends`, `category`, `transaction_data_types`)
/// plus the credential's own attestation claims (TS 119 602 claim lists,
/// the TS11 document shape this catalog reads) and the two remaining
/// standard types. This is the document a deployment publishes and the
/// service serves at the `vct`.
fn sca_iban_body() -> Value {
    json!({
        "vct": IBAN_VCT,
        "name": "Example Bank SCA-IBAN Attestation",
        "extends": "https://webuildconsortium.eu/sca/sca-iban/1.0",
        "category": SCA_CATEGORY,
        "display": [{"name": "Example Bank SCA-IBAN Attestation", "locale": "en"}],
        "claims": [
            {"path": ["iban"], "mandatory": true,
             "display": [{"name": "IBAN", "locale": "en"}]},
            {"path": ["bic"], "mandatory": true,
             "display": [{"name": "BIC", "locale": "en"}]},
            {"path": ["currency"], "mandatory": true,
             "display": [{"name": "Currency", "locale": "en"}]}
        ],
        "transaction_data_types": {
            "urn:eudi:sca:payment:1": payment_entry(),
            "urn:eudi:sca:login_risk_transaction:1": login_risk_entry(),
            "urn:eudi:sca:account_access:1": account_access_entry(),
            "urn:eudi:sca:emandate:1": emandate_entry()
        }
    })
}

/// The VC Type Metadata of the `sca-card-dpc` attestation: the card
/// attestation claims (`pan_last_four`, `scheme` — TS12 §2.2) and, per
/// CS-12 §7.2 item 5, the payment transaction type.
fn sca_card_body() -> Value {
    json!({
        "vct": CARD_VCT,
        "name": "Example Bank SCA-Card Attestation",
        "extends": "https://webuildconsortium.eu/sca/sca-card-dpc/1.0",
        "category": SCA_CATEGORY,
        "display": [{"name": "Example Bank SCA-Card Attestation", "locale": "en"}],
        "claims": [
            {"path": ["pan_last_four"], "mandatory": true,
             "display": [{"name": "Card number (last four)", "locale": "en"}]},
            {"path": ["scheme"], "mandatory": true,
             "display": [{"name": "Card scheme", "locale": "en"}]},
            {"path": ["currency"], "mandatory": true,
             "display": [{"name": "Currency", "locale": "en"}]}
        ],
        "transaction_data_types": {
            "urn:eudi:sca:payment:1": payment_entry()
        }
    })
}

/// A TS11 schema entry declaring an SCA attestation document.
fn sca_schema(id: &str, uri: &str) -> SchemaMeta {
    SchemaMeta {
        id: id.to_owned(),
        version: "1.0".to_owned(),
        rulebook_uri: "https://registry.siros.org/rulebooks/sca".to_owned(),
        attestation_los: "iso_18045_high".to_owned(),
        binding_type: "key".to_owned(),
        supported_formats: vec!["dc+sd-jwt".to_owned()],
        schema_uris: vec![SchemaUri {
            format_identifier: "dc+sd-jwt".to_owned(),
            uri: uri.to_owned(),
        }],
    }
}

/// An SCA attestation document: the VCTM body under its schema, at the URI
/// the schema declares (loopback HTTP — the registry fetch shape of the
/// repo's own fixtures).
fn sca_document(id: &str, uri: &str, body: Value) -> RegistryDocument {
    RegistryDocument {
        schema: sca_schema(id, uri),
        format: "dc+sd-jwt".to_owned(),
        uri: uri.to_owned(),
        body: serde_json::to_vec(&body).expect("body serializes"),
    }
}

#[derive(serde::Deserialize)]
struct DocumentFile {
    format: String,
    uri: String,
    body: serde_json::Value,
}

/// The repo's own registry fixtures (the PID in both formats and the
/// nym_auth mdoc) — the non-SCA credentials the deployment issues beside
/// the SCA attestations.
fn base_documents() -> Vec<RegistryDocument> {
    let page = parse_schema_page(include_bytes!("../testdata/ts11/schema-page.json"))
        .expect("fixture schema page parses");
    let entries: Vec<DocumentFile> =
        serde_json::from_str(include_str!("../testdata/ts11/documents.json"))
            .expect("fixture documents parse");
    entries
        .into_iter()
        .map(|entry| RegistryDocument {
            schema: page
                .schemas
                .iter()
                .find(|schema| schema.schema_uris.iter().any(|uri| uri.uri == entry.uri))
                .expect("fixture document uri is declared by its schema")
                .clone(),
            format: entry.format,
            uri: entry.uri,
            body: serde_json::to_vec(&entry.body).expect("body serializes"),
        })
        .collect()
}

/// The working catalog: the repo fixtures plus the two SCA attestations.
fn sca_catalog() -> Catalog {
    let mut documents = base_documents();
    documents.push(sca_document(
        "urn:eudi:sca:attestation:card:1",
        "http://127.0.0.1:9/schemas/sca/card/vctm.json",
        sca_card_body(),
    ));
    documents.push(sca_document(
        "urn:eudi:sca:attestation:iban:1",
        "http://127.0.0.1:9/schemas/sca/iban/vctm.json",
        sca_iban_body(),
    ));
    build_catalog(documents).expect("the catalog loads the SCA attestations")
}

/// The OID4VCI credential-issuer metadata of a catalog, as wire JSON.
fn metadata_wire(catalog: &Catalog) -> Value {
    let metadata = metadata_from_catalog(
        &Url::parse(ISSUER).unwrap(),
        catalog,
        vec![],
        &EndpointPaths::default(),
        &std::collections::BTreeMap::new(),
        // The default posture (issue #21): required.
        true,
        // The ARF disclosure policies: none configured.
        &std::collections::BTreeMap::new(),
    )
    .expect("metadata generates");
    serde_json::to_value(&metadata).expect("metadata serializes")
}

/// Exactly one of a TS12 member and its `_uri` form (TS12 §4.1): the value
/// of whichever is present, or `None` when both or neither are.
fn exactly_one<'a>(parent: &'a Value, name: &str) -> Option<&'a Value> {
    match (parent.get(name), parent.get(format!("{name}_uri"))) {
        (Some(value), None) | (None, Some(value)) => Some(value),
        (Some(_), Some(_)) | (None, None) => None,
    }
}

/// One `transaction_data_types` entry against the TS12 §4.1/§2.3/§3.3
/// rules the wallet's reader enforces (siros-wallet-core
/// `siros-transaction-data/src/sources/ts12.rs` — the consumer contract):
/// the schema names the entry's own built-in type, every claim path is
/// rooted at `payload`, visualisation stays within 1-4, and the UI
/// catalogue carries the affirmative label.
fn check_transaction_entry(name: &str, entry: &Value) {
    // TS12 §4.1: exactly one of schema/schema_uri, claims/claims_uri,
    // ui_labels/ui_labels_uri.
    let schema = exactly_one(entry, "schema")
        .unwrap_or_else(|| panic!("{name}: schema and schema_uri are not exactly one"));
    let claims = exactly_one(entry, "claims")
        .unwrap_or_else(|| panic!("{name}: claims and claims_uri are not exactly one"));
    let labels = exactly_one(entry, "ui_labels")
        .unwrap_or_else(|| panic!("{name}: ui_labels and ui_labels_uri are not exactly one"));

    // TS12 §4.3: a standard type's schema is named by its own identifier —
    // the built-in schema the wallet resolves and does not fetch.
    assert_eq!(
        schema.as_str(),
        Some(name),
        "{name}: the schema names the type itself"
    );

    // TS12 §2.3/§3.3.1/§3.3.2: claim metadata with payload-rooted paths,
    // visualisation levels, localized display labels.
    let claims = claims
        .as_array()
        .unwrap_or_else(|| panic!("{name}: claims is not an array"));
    assert!(!claims.is_empty(), "{name}: no claim metadata");
    for claim in claims {
        let path = claim["path"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: a claim carries no path"));
        assert_eq!(
            path.first().and_then(Value::as_str),
            Some("payload"),
            "{name}: a claim path is not rooted at payload (TS12 §2.3): {path:?}"
        );
        assert!(
            path.len() > 1,
            "{name}: a claim path names no claim: {path:?}"
        );
        let level = claim["visualisation"]
            .as_i64()
            .unwrap_or_else(|| panic!("{name}: no visualisation level"));
        assert!(
            (1..=4).contains(&level),
            "{name}: visualisation {level} outside TS12 §3.3.1's levels 1-4"
        );
        let display = claim["display"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: a claim carries no display localisation"));
        assert!(!display.is_empty(), "{name}: a claim's display is empty");
        for localization in display {
            // TS12 §2.3 (with SD-JWT VC §9.2): the language tag rides
            // exactly one of `lang` and `locale`.
            let tagged = matches!(
                (localization.get("lang"), localization.get("locale")),
                (Some(_), None) | (None, Some(_))
            );
            assert!(tagged, "{name}: a display entry carries no language tag");
            assert!(
                localization.get("label").is_some_and(Value::is_string),
                "{name}: a display entry carries no label"
            );
        }
    }

    // TS12 §3.3.3: the UI elements catalogue — the affirmative label is
    // the member the wallet refuses to go without; each entry is a
    // `{lang, value}` localisation.
    let labels = labels
        .as_object()
        .unwrap_or_else(|| panic!("{name}: ui_labels is not an object"));
    assert!(
        labels.contains_key("affirmative_action_label"),
        "{name}: no affirmative_action_label (TS12 §3.3.3)"
    );
    for (key, catalogue) in labels {
        let entries = catalogue
            .as_array()
            .unwrap_or_else(|| panic!("{name}: ui label {key} is not an array"));
        assert!(!entries.is_empty(), "{name}: ui label {key} is empty");
        for entry in entries {
            assert!(
                entry.get("lang").and_then(Value::as_str).is_some()
                    && entry.get("value").and_then(Value::as_str).is_some(),
                "{name}: a ui label {key} entry is not {{lang, value}}"
            );
        }
    }
}

// ─── The catalog: what the deployment publishes, held verbatim ──────────

/// TS12 §4.1.1 with SD-JWT VC §6: the Type Metadata the issuer must
/// publish is the TS11 document body — the catalog holds it (fail-closed
/// parse, byte-preservation through the strict reader) so the service can
/// serve exactly the published document at the attestation's `vct`. The
/// SCA members ride unknown to today's catalog — the load is the guarantee
/// that a deployment can publish them and the members arrive unmangled.
#[test]
fn the_catalog_holds_the_sca_type_metadata_verbatim() {
    let catalog = sca_catalog();
    for (vct, body) in [(IBAN_VCT, sca_iban_body()), (CARD_VCT, sca_card_body())] {
        let credential = resolve(&catalog, vct)
            .unwrap_or_else(|error| panic!("the attestation {vct} does not resolve: {error}"));
        // SD-JWT VC §6.3: the document's vct is the credential's vct.
        assert_eq!(credential.raw["vct"], json!(vct));
        // TS12 §3: the category that identifies the attestation as SCA.
        assert_eq!(credential.raw["category"], json!(SCA_CATEGORY));
        // CS-12 §7.1 item 2: the attestation type through the extends
        // chain to the base SCA VCT.
        assert_eq!(credential.raw["extends"], body["extends"]);
        // TS12 §4.1: the transaction data types, member for member.
        assert_eq!(
            credential.raw["transaction_data_types"], body["transaction_data_types"],
            "{vct}: the catalog altered the published transaction_data_types"
        );
    }
}

/// OpenID4VCI 1.0 ID1 §11.2.1: the SCA attestations are ordinary
/// dc+sd-jwt configurations to the issuer's own metadata — keyed by the
/// vct, advertising the attestation claims the catalog declares, over the
/// jwt proof path. TS12 §5.1: the attestation is issued into the wallet
/// via OID4VCI like any other credential.
#[test]
fn the_oid4vci_metadata_advertises_the_sca_attestations() {
    let catalog = sca_catalog();
    let wire = metadata_wire(&catalog);
    let configurations = &wire["credential_configurations_supported"];

    let iban = &configurations[IBAN_VCT];
    assert_eq!(iban["format"], json!("dc+sd-jwt"));
    // OID4VCI 1.0 Final §12.2.4: the vct is a bare member.
    assert_eq!(iban["vct"], json!(IBAN_VCT));
    let claims = iban["claims"]
        .as_array()
        .expect("the claims ride the configuration");
    let paths: Vec<&str> = claims
        .iter()
        .map(|claim| claim["path"][0].as_str().expect("a path segment"))
        .collect();
    assert_eq!(paths, vec!["iban", "bic", "currency"]);
    assert!(claims.iter().all(|claim| claim["mandatory"] == json!(true)));

    let card = &configurations[CARD_VCT];
    assert_eq!(card["format"], json!("dc+sd-jwt"));
    assert_eq!(card["vct"], json!(CARD_VCT));
    let paths: Vec<&str> = card["claims"]
        .as_array()
        .expect("the claims ride the configuration")
        .iter()
        .map(|claim| claim["path"][0].as_str().expect("a path segment"))
        .collect();
    assert_eq!(paths, vec!["pan_last_four", "scheme", "currency"]);
}

/// TS12 §4.3 with §4.1: the four standard transaction types — the issuer's
/// published metadata names each type's built-in schema by its own
/// identifier, with payload-rooted claim paths, visualisation levels and
/// the UI catalogue. The payment and login entries are the CS-12 §7.2
/// vectors verbatim — the cross-repo wire alignment: the wallet holds the
/// same entries, so what the issuer publishes is what the wallet reads.
#[test]
fn the_standard_transaction_types_carry_their_schemas_labels_and_levels() {
    let catalog = sca_catalog();
    let iban = resolve(&catalog, IBAN_VCT).unwrap();
    let card = resolve(&catalog, CARD_VCT).unwrap();

    let types = iban.raw["transaction_data_types"]
        .as_object()
        .expect("the iban attestation declares transaction_data_types");
    let mut names: Vec<&str> = types.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![ACCOUNT_ACCESS, EMANDATE, LOGIN_RISK, PAYMENT],
        "the four standard types of TS12 §4.3"
    );
    for (name, entry) in types {
        check_transaction_entry(name, entry);
    }

    // The CS-12 §7.2 entries, member for member.
    assert_eq!(types[PAYMENT], payment_entry());
    assert_eq!(types[LOGIN_RISK], login_risk_entry());

    // TS12 §3.3.1 level 1: the amount and the payee are the members a
    // wallet displays prominently — the PSD2 dynamic-linking core (the
    // authentication must be linked to the amount and the payee).
    let level_one: Vec<Vec<&str>> = types[PAYMENT]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|claim| claim["visualisation"] == json!(1))
        .map(|claim| {
            claim["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|segment| segment.as_str().unwrap())
                .collect()
        })
        .collect();
    assert!(level_one.contains(&vec!["payload", "amount"]));
    assert!(level_one.contains(&vec!["payload", "payee", "name"]));

    // CS-12 §7.2 item 5: the card attestation declares the payment type.
    let card_types = card.raw["transaction_data_types"]
        .as_object()
        .expect("the card attestation declares transaction_data_types");
    assert_eq!(card_types.len(), 1);
    for (name, entry) in card_types {
        check_transaction_entry(name, entry);
    }
    assert_eq!(card_types[PAYMENT], payment_entry());
}

/// The negative case (TS12 §3): a credential without the category is no SCA
/// attestation. The issuer must never mark one — the category rides only
/// the attestations that declare it, and every other configuration the
/// deployment issues carries neither the category nor the transaction
/// types (the wallet reads a non-SCA credential's transaction types as
/// none at all).
#[test]
fn a_non_sca_credential_carries_no_sca_category() {
    let catalog = sca_catalog();
    let wire = metadata_wire(&catalog);
    let configurations = wire["credential_configurations_supported"]
        .as_object()
        .expect("the configurations are an object");
    for (id, configuration) in configurations {
        if SCA_VCTS.contains(&id.as_str()) {
            continue;
        }
        assert!(
            configuration.get("category").is_none(),
            "{id}: a non-SCA credential carries a category"
        );
        assert!(
            configuration.get("transaction_data_types").is_none(),
            "{id}: a non-SCA credential carries transaction_data_types"
        );
    }
    // The published documents agree: the repo's own credentials declare
    // no category.
    for identifier in ["urn:eudi:pid:1", "eu.europa.ec.eudi.pid.1"] {
        let credential = resolve(&catalog, identifier).unwrap();
        assert!(
            credential.raw.get("category").is_none(),
            "{identifier}: the fixture PID declares a category"
        );
    }
}

// ─── Issuance: the attestation structure (TS12 §2.2) ─────────────────────

fn sca_signer() -> JwkSigner {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("issuer keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some("sca-issuer-key".to_owned());
    JwkSigner::new(jwk).expect("the issuer signer")
}

/// The wallet's device key (the OID4VCI proof's jwk) — the key the
/// attestation binds.
fn wallet_key() -> jose_rs::jwk::Jwk {
    jose_rs::jwk::generate_ec("P-256").expect("wallet keygen")
}

fn iban_subject() -> Value {
    json!({
        "iban": "SE4550000000058398255733",
        "bic": "SWEDSESSXXX",
        "currency": "EUR",
        // A different attestation's claim and an undeclared field: neither
        // is in this credential's catalog, so neither issues.
        "pan_last_four": "6789",
        "note": "outside the catalog's business"
    })
}

fn card_subject() -> Value {
    json!({
        "pan_last_four": "6789",
        "scheme": "visa",
        "currency": "EUR",
        "iban": "SE4550000000058398255733"
    })
}

/// The subject data of `vct` gated by the catalog: only the declared
/// attestation claims, at their paths — and the concealment decisions for
/// them (SD-JWT VC claim metadata: every claim concealed whole, the `sd`
/// default).
#[test]
fn the_catalog_gates_the_sca_attestation_claims() {
    let catalog = sca_catalog();

    let iban = resolve(&catalog, IBAN_VCT).unwrap();
    let claims = credential_claims(iban, &iban_subject());
    assert_eq!(
        serde_json::Value::Object(claims.clone()),
        json!({"iban": "SE4550000000058398255733", "bic": "SWEDSESSXXX", "currency": "EUR"}),
        "an undeclared subject member never issues"
    );
    // The SET of concealed paths is the guarantee; the order follows the
    // claims map (the mongo feature build unifies serde_json with
    // preserve_order, the default build does not — see catalog_metadata.rs).
    let mut concealed = concealed_claims(iban, &claims).unwrap();
    concealed.sort();
    assert_eq!(json!(concealed), json!([["bic"], ["currency"], ["iban"]]));

    let card = resolve(&catalog, CARD_VCT).unwrap();
    let claims = credential_claims(card, &card_subject());
    assert_eq!(
        serde_json::Value::Object(claims.clone()),
        json!({"pan_last_four": "6789", "scheme": "visa", "currency": "EUR"}),
        "another attestation's claim never issues either"
    );
    let mut concealed = concealed_claims(card, &claims).unwrap();
    concealed.sort();
    assert_eq!(
        json!(concealed),
        json!([["currency"], ["pan_last_four"], ["scheme"]])
    );
}

/// One issued attestation, decoded: the issuer-signed payload, its decoded
/// disclosures, and the raw holder key.
struct Attestation {
    issued: siros_issuer_core::sdjwt_issue::Issued,
    payload: Value,
    disclosures: Vec<Value>,
}

/// Issue the attestation `vct` over `subject` the way the service does:
/// the catalog gates the claims, the concealment comes from the type
/// metadata, and the wallet's key binds (TS12 §2.2 — an SD-JWT VC with
/// `vct`, `cnf` and the attestation claims).
fn issue_attestation(
    signer: &JwkSigner,
    catalog: &Catalog,
    vct: &str,
    subject: &Value,
    holder: &jose_rs::jwk::Jwk,
) -> Attestation {
    let credential = resolve(catalog, vct).expect("the attestation resolves");
    let claims = credential_claims(credential, subject);
    let concealed = concealed_claims(credential, &claims).expect("the concealment paths");

    let mut payload = json!({
        "iss": ISSUER,
        "iat": IAT,
        "exp": EXP,
        "vct": vct,
    });
    for (name, value) in &claims {
        payload[name.as_str()] = value.clone();
    }
    let mut spec = IssueSpec::new(payload);
    spec.conceal = concealed
        .iter()
        .map(|path| {
            path.iter()
                .map(|segment| Seg::Key(segment.clone()))
                .collect()
        })
        .collect();
    spec.holder_pub = Some(holder.to_public_jwk());

    let issued = issue(signer, &spec).expect("the attestation issues");
    let payload_bytes = b64u_decode(issued.jwt.split('.').nth(1).expect("the JWT payload"))
        .expect("the payload decodes");
    let payload: Value =
        serde_json::from_slice(&payload_bytes).expect("the payload is a claims object");
    let disclosures = issued
        .disclosures
        .iter()
        .map(|raw| {
            let bytes = b64u_decode(raw).expect("a disclosure decodes");
            serde_json::from_slice(&bytes).expect("a disclosure is [salt, name, value]")
        })
        .collect();
    Attestation {
        issued,
        payload,
        disclosures,
    }
}

/// TS12 §2.2: the SCA attestation is an SD-JWT VC — the `vct`, the `cnf`
/// key binding to the wallet-held key, and the attestation-specific claims
/// (`pan_last_four`, `scheme` for the card; `iban`, `bic`, `currency` for
/// the IBAN attestation) riding disclosures, each covered by the issuer's
/// signature through its digest.
#[test]
fn sca_attestations_issue_as_sdjwt_vcs_with_key_binding() {
    let catalog = sca_catalog();
    let signer = sca_signer();
    let holder = wallet_key();
    let holder_public = holder.to_public_jwk();

    for (vct, subject) in [(IBAN_VCT, iban_subject()), (CARD_VCT, card_subject())] {
        let attestation = issue_attestation(&signer, &catalog, vct, &subject, &holder);

        // The disclosed names are exactly the catalog's attestation claims —
        // the undeclared subject members never reach the credential.
        let mut disclosed: Vec<&str> = attestation
            .disclosures
            .iter()
            .map(|disclosure| disclosure[1].as_str().expect("a claim name"))
            .collect();
        disclosed.sort_unstable();
        let mut declared: Vec<String> = resolve(&catalog, vct)
            .unwrap()
            .claims
            .iter()
            .filter_map(|claim| claim.path.first().and_then(|segment| segment.clone()))
            .collect();
        declared.sort();
        assert_eq!(
            disclosed, declared,
            "{vct}: exactly the attestation claims disclose"
        );
        for name in &declared {
            assert!(
                attestation.payload.get(name.as_str()).is_none(),
                "{vct}: {name} rides the clear payload"
            );
        }

        // SD-JWT VC §4: each disclosure is [salt, name, value] and its
        // digest is in the payload's _sd array — the claim is covered by
        // the issuer's signature.
        let digests = attestation.payload["_sd"]
            .as_array()
            .expect("the _sd array");
        for (raw, disclosure) in attestation
            .issued
            .disclosures
            .iter()
            .zip(&attestation.disclosures)
        {
            let name = disclosure[1].as_str().expect("the claim name");
            assert!(disclosure[0].is_string(), "the salt is a string");
            assert_eq!(
                disclosure[2], subject[name],
                "{vct}: the disclosure of {name} carries the subject's value"
            );
            let digest = HashAlg::Sha256.digest_b64u(raw.as_bytes());
            assert!(
                digests.iter().any(|value| value == &json!(digest)),
                "{vct}: the digest of {name} is not in _sd"
            );
        }

        // TS12 §2.2: the key binding — cnf.jwk is the wallet's key, the
        // public half only.
        let cnf = &attestation.payload["cnf"]["jwk"];
        assert_eq!(cnf["kty"], json!("EC"));
        assert_eq!(cnf["crv"], json!("P-256"));
        assert_eq!(cnf["x"].as_str(), holder_public.x.as_deref());
        assert_eq!(cnf["y"].as_str(), holder_public.y.as_deref());
        assert!(cnf.get("d").is_none(), "cnf carries private key material");

        // The SD-JWT VC serialization: jwt~disclosure~…~ with the trailing
        // ~ the KB-JWT would follow.
        let presentation = attestation.issued.presentation();
        let parts: Vec<&str> = presentation.split('~').collect();
        assert_eq!(parts.first(), Some(&attestation.issued.jwt.as_str()));
        assert_eq!(parts[1..].len(), attestation.issued.disclosures.len() + 1);
        assert_eq!(*parts.last().unwrap(), "");

        // The header the wallet checks: dc+sd-jwt, ES256, the issuer kid.
        let header_bytes = b64u_decode(attestation.issued.jwt.split('.').next().unwrap())
            .expect("the header decodes");
        let header: Value = serde_json::from_slice(&header_bytes).expect("the header is JSON");
        assert_eq!(header["typ"], json!("dc+sd-jwt"));
        assert_eq!(header["alg"], json!("ES256"));
        assert_eq!(header["kid"], json!("sca-issuer-key"));
    }
}

/// The issued attestation verifies under the verifier stack the verifiers
/// actually run (`siros-verifier-core` — verification embedded, never
/// re-implemented): the vct reads back, the disclosed attestation claims
/// fold in, and the key binding survives as the holder key. The negative
/// half: a disclosure the attestation never signed refuses the whole
/// presentation — the issuer's digests cover every disclosure it emits.
#[test]
fn the_issued_attestation_verifies_under_the_verifier_stack() {
    let catalog = sca_catalog();
    let signer = sca_signer();
    let holder = wallet_key();

    let attestation = issue_attestation(&signer, &catalog, IBAN_VCT, &iban_subject(), &holder);
    let presentation = attestation.issued.presentation();
    let verified = verify(
        &presentation,
        &StaticKey(signer.public_jwk().expect("the issuer key")),
        &VerifyParams::new(NOW, HolderBinding::NotRequired),
    )
    .expect("verifier-core verifies the issued attestation");

    assert_eq!(verified.vct, IBAN_VCT);
    assert_eq!(verified.claims["iban"], json!("SE4550000000058398255733"));
    assert_eq!(verified.claims["bic"], json!("SWEDSESSXXX"));
    assert_eq!(verified.claims["currency"], json!("EUR"));
    assert_eq!(verified.exp, Some(EXP));

    // The cnf is the holder key: the wallet that proves possession of this
    // key is the attestation's subject.
    let holder_key = verified.holder_key.expect("cnf.jwk verifies");
    assert_eq!(holder_key.x, holder.to_public_jwk().x);
    assert_eq!(holder_key.y, holder.to_public_jwk().y);

    // A foreign disclosure — well-formed, but digested by no signed claim —
    // refuses the presentation (the wallet cannot smuggle a claim in).
    let other = issue_attestation(&signer, &catalog, CARD_VCT, &card_subject(), &holder);
    let mut smuggled = presentation.clone();
    smuggled.push_str(other.issued.disclosures[0].as_str());
    smuggled.push('~');
    let error = verify(
        &smuggled,
        &StaticKey(signer.public_jwk().expect("the issuer key")),
        &VerifyParams::new(NOW, HolderBinding::NotRequired),
    )
    .expect_err("a disclosure the attestation never signed");
    assert_eq!(error.code(), "policy");
}

// ─── The TS12 publication surface — the gaps, as tests ───────────────────

/// TS12 §3 with §4.1.1 (and SD-JWT VC §6): the issuer's metadata for an
/// SCA attestation carries the `category` that identifies it and the
/// `transaction_data_types` the wallet validates transaction data against.
///
/// **Gap this test names:** the core publishes neither. The OID4VCI
/// configuration the core generates from the catalog (its only
/// issuer-generated wire surface) carries no `category` and no
/// `transaction_data_types` — the TS12 members of the published document
/// are dropped on the floor between `CredentialType.raw` and the wire —
/// and no type-metadata document builder exists for the service to serve
/// at the attestation's `vct` (SD-JWT VC §6.3.1), so the wallet cannot
/// identify the attestation as SCA and refuses its transaction data. The
/// implementation must surface the catalog-held members (asserted here to
/// be member-for-member what the deployment published) onto the served
/// metadata, whichever surface carries them.
#[test]
#[ignore = "TS12 §3/§4.1/§4.1.1 gap: no category, no transaction_data_types on any issuer-generated metadata, and no type-metadata document to serve at the vct"]
fn the_issuer_metadata_publishes_the_sca_category() {
    let catalog = sca_catalog();
    let wire = metadata_wire(&catalog);
    let configurations = &wire["credential_configurations_supported"];
    for (vct, body) in [(IBAN_VCT, sca_iban_body()), (CARD_VCT, sca_card_body())] {
        let configuration = &configurations[vct];
        assert_eq!(
            configuration["category"],
            json!(SCA_CATEGORY),
            "{vct}: the served metadata carries the SCA category"
        );
        assert_eq!(
            configuration["transaction_data_types"], body["transaction_data_types"],
            "{vct}: the served metadata carries the published transaction_data_types"
        );
    }
}

/// TS12 §3/§4.1: an attestation that declares the SCA category MUST also
/// declare its `transaction_data_types` — the category without the map is a
/// wallet refusal (siros-wallet-core's reader faults it
/// `type_metadata_malformed`), so a fail-closed catalog (AGENTS: the
/// catalog is authoritative and fail-closed — refused, never patched up)
/// must not load an SCA attestation no wallet can process.
///
/// **Gap this test names:** the catalog knows nothing of TS12 — the
/// document loads today, and the metadata would advertise an attestation
/// whose transaction data every wallet must refuse.
#[test]
#[ignore = "TS12 §3/§4.1 gap: the catalog accepts an SCA category without transaction_data_types; it must refuse it (catalog_invalid) instead"]
fn an_sca_category_without_transaction_data_types_is_refused() {
    let mut body = sca_iban_body();
    body.as_object_mut()
        .unwrap()
        .remove("transaction_data_types");
    let mut documents = base_documents();
    documents.push(sca_document(
        "urn:eudi:sca:attestation:iban:1",
        "http://127.0.0.1:9/schemas/sca/iban/vctm.json",
        body,
    ));
    let error = build_catalog(documents)
        .expect_err("the SCA category without transaction_data_types is a catalog refusal");
    assert_eq!(error.code, "catalog_invalid");
}

/// TS12 §4.1 (with §2.3, §3.3.1, §3.3.3): the `transaction_data_types`
/// entries follow their rules — exactly one of each member and its `_uri`
/// form, claim paths rooted at `payload`, visualisation within the four
/// levels, the affirmative label in the catalogue, and a standard type's
/// schema named by its own identifier. The wallet's reader refuses every
/// one of these shapes (siros-wallet-core
/// `siros-transaction-data/tests/transaction_data/refusals/ts12.rs` — the
/// consumer contract); the catalog must refuse them at load so the issuer
/// never publishes metadata no wallet accepts.
///
/// **Gap this test names:** the catalog performs none of these checks —
/// each malformed document loads today.
#[test]
#[ignore = "TS12 §4.1/§2.3/§3.3.1/§3.3.3 gap: the catalog accepts malformed transaction_data_types entries; it must refuse them (catalog_invalid) at load"]
fn malformed_transaction_data_types_entries_are_refused() {
    /// The iban document with `changes` applied to its payment entry
    /// (`null` removes a member).
    fn with_payment_change(changes: Value) -> Vec<RegistryDocument> {
        let mut body = sca_iban_body();
        let mut entry = body["transaction_data_types"]["urn:eudi:sca:payment:1"]
            .as_object()
            .expect("the payment entry is an object")
            .clone();
        for (name, change) in changes.as_object().expect("the changes are an object") {
            if change.is_null() {
                entry.remove(name);
            } else {
                entry.insert(name.clone(), change.clone());
            }
        }
        body["transaction_data_types"]["urn:eudi:sca:payment:1"] = Value::Object(entry);
        let mut documents = base_documents();
        documents.push(sca_document(
            "urn:eudi:sca:attestation:iban:1",
            "http://127.0.0.1:9/schemas/sca/iban/vctm.json",
            body,
        ));
        documents
    }

    let rows: Vec<(&str, Value)> = vec![
        (
            "schema and schema_uri both present (§4.1: exactly one)",
            json!({"schema": {"type": "object"}}),
        ),
        (
            "neither schema nor schema_uri (§4.1: exactly one)",
            json!({"schema_uri": null}),
        ),
        (
            "an embedded JSON Schema object where the wallet reads a built-in name",
            json!({"schema": {"type": "object"}, "schema_uri": null}),
        ),
        (
            "a claim path outside payload (§2.3)",
            json!({"claims": [
                {"path": ["payload", "amount"], "visualisation": 1,
                 "display": [{"lang": "en", "label": "Amount"}]},
                {"path": ["amount"], "visualisation": 1,
                 "display": [{"lang": "en", "label": "Amount"}]}
            ]}),
        ),
        (
            "a visualisation level outside 1-4 (§3.3.1)",
            json!({"claims": [
                {"path": ["payload", "amount"], "visualisation": 5,
                 "display": [{"lang": "en", "label": "Amount"}]}
            ]}),
        ),
        (
            "a ui_labels catalogue without the affirmative label (§3.3.3)",
            json!({"ui_labels": {"denial_action_label": [{"lang": "en", "value": "Cancel"}]}}),
        ),
        (
            "a schema that names another type's built-in schema",
            json!({"schema_uri": "urn:eudi:sca:emandate:1"}),
        ),
    ];
    for (name, changes) in rows {
        let error = build_catalog(with_payment_change(changes))
            .expect_err(&format!("{name}: the catalog must refuse it"));
        assert_eq!(error.code, "catalog_invalid", "{name}");
    }
}

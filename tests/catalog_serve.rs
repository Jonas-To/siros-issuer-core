//! The serve selection (issue #76): a deployment's allow-list against
//! a full-registry mirror — only the selected credential types load,
//! resolve, and advertise. The contract (the issue's proposal):
//! collisions within the selected set still fail closed; a selected
//! name the source does not carry is a startup error (never a
//! silently empty catalog); unset keeps today's behaviour (the whole
//! mirror). The live context: the gdc registry legitimately publishes
//! two PID mdoc schemas sharing the doctype `eu.europa.ec.eudi.pid.1`
//! — a non-PID deployment serves past that collision, a PID-serving
//! one still refuses it.

use serde_json::json;
use siros_issuer_core::catalog::{build_catalog, build_catalog_serving};
use siros_verifier_core::ts11::{RegistryDocument, SchemaMeta, SchemaUri};

fn schema(id: &str, uri: &str) -> SchemaMeta {
    SchemaMeta {
        id: id.to_owned(),
        version: "1.0".to_owned(),
        rulebook_uri: "https://registry.siros.org/rulebooks/x".to_owned(),
        attestation_los: "iso_18045_high".to_owned(),
        binding_type: "key".to_owned(),
        supported_formats: vec!["mso_mdoc".to_owned()],
        schema_uris: vec![SchemaUri {
            format_identifier: "mso_mdoc".to_owned(),
            uri: uri.to_owned(),
        }],
    }
}

/// A minimal mdoc document (the doctype is the identifier).
fn document(schema: SchemaMeta, uri: &str, doctype: &str) -> RegistryDocument {
    let body = serde_json::to_vec(&json!({
        "doctype": doctype,
        "display": [{"name": doctype, "locale": "en"}],
        "claims": {
            doctype: {
                "birth_date": {"mandatory": true,
                                "display": [{"name": "Date of birth", "locale": "en"}]},
            }
        }
    }))
    .unwrap();
    RegistryDocument {
        schema,
        format: "mso_mdoc".to_owned(),
        uri: uri.to_owned(),
        body,
    }
}

/// The gdc mirror's shape: two PID schemas sharing the doctype (the
/// live collision), an SCA attestation, and a PID the deployment
/// serves under a distinct id.
fn mirror() -> Vec<RegistryDocument> {
    vec![
        document(
            schema("webuild-pid-mdoc", "http://127.0.0.1:9/pid-webuild.json"),
            "http://127.0.0.1:9/pid-webuild.json",
            "eu.europa.ec.eudi.pid.1",
        ),
        document(
            schema("siros-pid-mdoc", "http://127.0.0.1:9/pid-siros.json"),
            "http://127.0.0.1:9/pid-siros.json",
            "eu.europa.ec.eudi.pid.1",
        ),
        document(
            schema("sca-card", "http://127.0.0.1:9/sca-card.json"),
            "http://127.0.0.1:9/sca-card.json",
            "urn:eu:europa:ec:eudi:sua:sca:card",
        ),
    ]
}

/// The empty selection keeps today's behaviour — and today's refusal:
/// the full mirror carries the PID doctype twice, so serving
/// everything fails closed (the live gdc startup error).
#[test]
fn unset_serves_the_whole_mirror_and_its_collisions() {
    let error = build_catalog(mirror()).expect_err("the full mirror collides");
    assert_eq!(error.code, "catalog_invalid");
    assert!(
        error.message.contains("eu.europa.ec.eudi.pid.1"),
        "the refusal names the collided identifier: {}",
        error.message
    );
    // The serving builder with an empty selection keeps the same
    // behaviour (the unset contract).
    let error = build_catalog_serving(mirror(), &[]).expect_err("the empty selection serves all");
    assert_eq!(error.code, "catalog_invalid");
}

/// The SCA-only deployment: the selection serves past the PID
/// collision — only the selected types load and resolve.
#[test]
fn the_selection_serves_past_the_unserved_collision() {
    let catalog =
        build_catalog_serving(mirror(), &["urn:eu:europa:ec:eudi:sua:sca:card".to_owned()])
            .expect("the SCA selection serves past the PID collision");
    assert_eq!(catalog.credentials.len(), 1);
    assert_eq!(
        catalog.credentials[0].identifier, "urn:eu:europa:ec:eudi:sua:sca:card",
        "only the selected credential loads"
    );
}

/// The selection by SCHEMA ID: the same mirror, selecting one schema.
#[test]
fn the_selection_by_schema_id() {
    let catalog = build_catalog_serving(
        mirror(),
        &[
            "urn:eu:europa:ec:eudi:sua:sca:card".to_owned(),
            "sca-card".to_owned(),
        ],
    )
    .expect("the identifier and the schema id both select");
    assert_eq!(
        catalog.credentials.len(),
        1,
        "two spellings of one selection do not double-load"
    );
    assert_eq!(catalog.credentials[0].schema_id, "sca-card");
}

/// A selected name the mirror does not carry is a startup error —
/// never a silently empty catalog.
#[test]
fn a_selected_name_the_mirror_lacks_refuses() {
    let error = build_catalog_serving(mirror(), &["no-such-type".to_owned()])
        .expect_err("a selected-but-absent name refuses");
    assert!(
        error.message.contains("no-such-type"),
        "the error names the missing selection: {}",
        error.message
    );
}

/// The collision WITHIN the selected set still fails closed: serving
/// the PID doctype selects both PID schemas — the collision the
/// deployment chose to serve refuses, exactly as unselected.
#[test]
fn a_collision_within_the_selected_set_still_refuses() {
    let error = build_catalog_serving(mirror(), &["eu.europa.ec.eudi.pid.1".to_owned()])
        .expect_err("the selected PID collision refuses");
    assert_eq!(error.code, "catalog_invalid");
    assert!(
        error.message.contains("eu.europa.ec.eudi.pid.1"),
        "the refusal names the collided identifier: {}",
        error.message
    );
}

/// The selection composes with the TS12 validation: a selected SCA
/// attestation without transaction_data_types (the #65 rule) still
/// refuses — the selection narrows the set, never the rules.
#[test]
fn the_selection_never_widens_the_rules() {
    let mut documents = mirror();
    documents.push(document(
        schema("sca-broken", "http://127.0.0.1:9/sca-broken.json"),
        "http://127.0.0.1:9/sca-broken.json",
        "urn:eu:europa:ec:eudi:sua:sca:iban",
    ));
    // The broken SCA document needs the category to trip #65: patch
    // the body's claims to carry it.
    let last = documents.last_mut().unwrap();
    let mut body: serde_json::Value = serde_json::from_slice(&last.body).unwrap();
    body["category"] = json!("urn:eu:europa:ec:eudi:sua:sca");
    last.body = serde_json::to_vec(&body).unwrap();

    let error = build_catalog_serving(
        documents,
        &["urn:eu:europa:ec:eudi:sua:sca:iban".to_owned()],
    )
    .expect_err("the selected type still carries the #65 rule");
    assert_eq!(error.code, "catalog_invalid");
    assert!(
        error.message.contains("transaction_data_types"),
        "the TS12 rule fires on the selected set: {}",
        error.message
    );
}

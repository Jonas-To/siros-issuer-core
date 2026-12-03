//! The catalog's identifier-collision hardening (the flow-core #11
//! lesson): a catalog that cannot resolve unambiguously refuses at
//! load (`catalog_invalid`), never patched up. The live registry
//! publishes `uri:eu.ebw.oid.1` under two schemas — without these
//! checks the advertisement keeps the first copy while `resolve()`
//! refuses the id at request time (an advertised-but-unresolvable
//! identifier), and a stale schema id on the wrong document resolves
//! single-match (the silent fall-through shape).

use serde_json::Value;
use siros_issuer_core::catalog::{build_catalog, resolve};
use siros_verifier_core::ts11::{parse_schema_page, Catalog, RegistryDocument};

#[derive(serde::Deserialize)]
struct DocumentFile {
    format: String,
    uri: String,
    body: Value,
}

/// The fixture documents with mutations applied: `set_body` may change
/// each entry's body, and `stale_schema` rewrites a document's SCHEMA
/// id when its (pre-mutation) body matches `is_target` — the schema id
/// comes from the schema page, not the body, so the collision shapes
/// need both surfaces mutable.
fn mutated_documents(
    set_body: impl Fn(&mut Value),
    is_target: impl Fn(&Value) -> bool,
    stale_schema: &str,
) -> Vec<RegistryDocument> {
    let mut page = parse_schema_page(include_bytes!("../testdata/ts11/schema-page.json"))
        .expect("fixture schema page parses");
    let entries: Vec<DocumentFile> =
        serde_json::from_str(include_str!("../testdata/ts11/documents.json"))
            .expect("fixture documents parse");
    entries
        .into_iter()
        .map(|mut entry| {
            let original_body = entry.body.clone();
            set_body(&mut entry.body);
            let schema = page
                .schemas
                .iter_mut()
                .find(|schema| schema.schema_uris.iter().any(|uri| uri.uri == entry.uri))
                .expect("fixture document uri is declared by its schema");
            if is_target(&original_body) {
                schema.id = stale_schema.to_owned();
            }
            let schema = schema.clone();
            RegistryDocument {
                schema,
                format: entry.format,
                uri: entry.uri,
                body: serde_json::to_vec(&entry.body).expect("body serializes"),
            }
        })
        .collect()
}

/// Two credentials sharing an identifier refuse at load: the deployment
/// cannot say what a request for that identifier means. (Without this
/// check the metadata advertisement silently keeps the first copy while
/// resolve() refuses the id — the advertised-but-unresolvable lie.)
#[test]
fn duplicate_identifiers_refuse_at_load() {
    // The mdoc PID's doctype becomes the sd-jwt PID's vct: two
    // credentials answering to "urn:eudi:pid:1".
    let documents = mutated_documents(
        |body| {
            if body.get("doctype").and_then(Value::as_str) == Some("eu.europa.ec.eudi.pid.1") {
                body["doctype"] = Value::String("urn:eudi:pid:1".to_owned());
            }
        },
        |_| false,
        "",
    );
    let err = build_catalog(documents).expect_err("the duplicate identifier refuses");
    assert_eq!(err.code, "catalog_invalid", "the refusal names the owner");
    assert!(
        err.message.contains("urn:eudi:pid:1"),
        "the message names the colliding identifier: {err}"
    );
}

/// A credential's schema id colliding with ANOTHER credential's
/// identifier refuses at load — the silent fall-through shape: a stale
/// id on the wrong document resolves single-match where a two-sided
/// collision would refuse at request time. Crafted by staling the mdoc
/// schema's id and pointing the sd-jwt PID's vct at it (the
/// identifiers do NOT duplicate — the schema id alone answers for
/// another credential's identifier).
#[test]
fn a_schema_id_colliding_with_another_identifier_refuses_at_load() {
    let documents = mutated_documents(
        |body| {
            if body.get("vct").and_then(Value::as_str) == Some("urn:eudi:pid:1") {
                body["vct"] = Value::String("urn:ewb:stale:1".to_owned());
            }
        },
        |body| body.get("doctype").and_then(Value::as_str) == Some("eu.europa.ec.eudi.pid.1"),
        "urn:ewb:stale:1",
    );
    let err = build_catalog(documents).expect_err("the cross collision refuses");
    assert_eq!(err.code, "catalog_invalid");
    assert!(
        err.message.contains("collides"),
        "the message names the collision class: {err}"
    );
}

/// Self-consistency is legal: a credential whose schema id equals its
/// OWN identifier is a catalog that says what it means (the fixtures
/// are exactly this shape — every schema id self-matches), and the
/// catalog builds.
#[test]
fn self_consistent_schema_ids_stay_legal() {
    let documents = mutated_documents(|_| {}, |_| false, "");
    let catalog = build_catalog(documents).expect("the self-consistent fixtures build");
    for credential in &catalog.credentials {
        if credential.identifier.contains("pid") {
            assert_eq!(
                credential.schema_id, credential.identifier,
                "the fixture shape: the schema id says what the credential is"
            );
        }
    }
}

/// The runtime backstop: resolve() on an ambiguous catalog names the
/// owner (`catalog_invalid`, not `unsupported_credential` — the
/// identifier is not unsupported, the CATALOG is ambiguous).
#[test]
fn the_multi_match_backstop_names_the_owner() {
    // Build the ambiguous catalog through verifier-core directly,
    // bypassing build_catalog's load-time check (the backstop path).
    let documents = mutated_documents(
        |body| {
            if body.get("doctype").and_then(Value::as_str) == Some("eu.europa.ec.eudi.pid.1") {
                body["doctype"] = Value::String("urn:eudi:pid:1".to_owned());
            }
        },
        |_| false,
        "",
    );
    let catalog = Catalog::from_documents(documents).expect("the core itself accepts duplicates");
    let err = resolve(&catalog, "urn:eudi:pid:1").expect_err("the ambiguity refuses");
    assert_eq!(
        err.code, "catalog_invalid",
        "the request-time refusal names the catalog's fault, not the request's: {err}"
    );
}

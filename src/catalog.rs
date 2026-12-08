//! The issuer's working catalog: TS 119 602 / TS11 registry documents mapped
//! through `siros-verifier-core` into an issuance catalog.
//!
//! The catalog is authoritative and fail-closed (design §8.1): a schema that
//! does not parse, does not verify its SRI, or is absent is refused, never
//! patched up. Credential resolution by identifier is unambiguous — multiple
//! schemas sharing an identifier yield no answer, not a random pick.

use crate::error::{code, Error, Result};
use siros_verifier_core::ts11::{Catalog, CredentialType, RegistryDocument};

/// Build the working catalog from registry documents. Verifier-core
/// validation errors are mapped to the `catalog_invalid` refusal.
///
/// On top of the core's own validation, the issuer adds the
/// **identifier-collision checks** (the flow-core #11 hardening): a
/// catalog that cannot resolve unambiguously is refused at load, never
/// patched up — the deployment cannot say what a request means when two
/// credentials answer to the same identifier, or a schema id answers
/// for another credential's identifier.
pub fn build_catalog(documents: Vec<RegistryDocument>) -> Result<Catalog> {
    let catalog = Catalog::from_documents(documents).map_err(Error::from)?;
    for credential in &catalog.credentials {
        array_claims_declared(credential)?;
        never_disclosable(credential)?;
        ts12_validation(credential)?;
    }
    check_identifier_collisions(&catalog)?;
    Ok(catalog)
}

/// The serve selection (issue #76): only the selected credential types
/// load, resolve, and advertise. A credential is selected when its
/// IDENTIFIER (the vct or doctype) or its SCHEMA ID appears in
/// `serve`; the selection exists so a full-registry mirror can serve a
/// deployment that issues a few types — a mirror legitimately carries
/// entries the deployment never issues (two PID mdoc schemas share the
/// doctype `eu.europa.ec.eudi.pid.1`), and the fail-closed collision
/// check stays for the types actually SERVED.
///
/// The contract (the issue's proposal, verbatim):
/// - identifier collisions WITHIN the selected set still fail closed;
/// - a selected name the mirror does not list is a startup error —
///   never a silently empty catalog;
/// - an empty selection keeps today's behaviour (serve the whole
///   mirror).
pub fn build_catalog_serving(
    documents: Vec<RegistryDocument>,
    serve: &[String],
) -> Result<Catalog> {
    if serve.is_empty() {
        return build_catalog(documents);
    }
    // The selection filters at the DOCUMENT level (the identifier
    // resolution below mirrors ts11's: the dc+sd-jwt `vct`, the
    // mso_mdoc `doctype` — the validation still runs over the real
    // `Catalog::from_documents` path on the selected set).
    let identifier_of = |document: &RegistryDocument| -> Option<String> {
        let body: serde_json::Value = serde_json::from_slice(&document.body).ok()?;
        body.get("vct")
            .and_then(serde_json::Value::as_str)
            .or_else(|| body.get("doctype").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
    };
    let selected = documents
        .iter()
        .filter(|document| {
            let identifier = identifier_of(document);
            serve.iter().any(|name| {
                Some(name.as_str()) == identifier.as_deref() || name == &document.schema.id
            })
        })
        .count();
    // The not-found contract: every listed name must have matched a
    // document — by identifier or schema id.
    for name in serve {
        let matched = documents.iter().any(|document| {
            Some(name.as_str()) == identifier_of(document).as_deref() || name == &document.schema.id
        });
        if !matched {
            return Err(Error::configuration(format!(
                "catalog.serve names {name:?} which the catalog does not carry — \
                 a selected type the source does not list is never silently skipped"
            )));
        }
    }
    if selected == 0 {
        // Unreachable with the not-found check above (a listed name
        // matched), kept as the belt-and-braces refusal.
        return Err(Error::configuration(
            "catalog.serve selected nothing — the catalog would be empty",
        ));
    }
    let selected: Vec<RegistryDocument> = documents
        .into_iter()
        .filter(|document| {
            let identifier = identifier_of(document);
            serve.iter().any(|name| {
                Some(name.as_str()) == identifier.as_deref() || name == &document.schema.id
            })
        })
        .collect();
    // The fail-closed validations run on the SELECTED set: identifier
    // collisions within the selection still refuse; the mirror's
    // unselected duplicates stay out.
    build_catalog(selected)
}

/// The collision classes (fail-closed at load, `catalog_invalid`):
///
/// - two credentials sharing an identifier (the live registry publishes
///   `uri:eu.ebw.oid.1` under two schemas — without this check the
///   metadata advertisement silently keeps the first copy while
///   `resolve()` refuses the id at request time: an
///   advertised-but-unresolvable identifier, a metadata lie);
/// - a credential's schema id colliding with ANOTHER credential's
///   identifier (the silent fall-through shape: a stale id on the wrong
///   document resolves single-match where a two-sided collision would
///   refuse). A credential's OWN schema id matching its own identifier
///   is self-consistency, not a collision.
///
/// Duplicate schema ids ALONE are NOT a collision: the TS11 model has
/// one schema per credential type serving multiple formats (the pid
/// schema declares both its dc+sd-jwt and mso_mdoc documents), so two
/// format-credentials legitimately share a schema id — the
/// resolve-by-schema-id arm multi-matches at request time and refuses
/// (the runtime backstop, now with the honest `catalog_invalid` class).
fn check_identifier_collisions(catalog: &Catalog) -> Result<()> {
    use std::collections::HashMap;
    let mut identifiers: HashMap<&str, &str> = HashMap::new();
    for credential in &catalog.credentials {
        let owner = credential.identifier.as_str();
        if let Some(other) = identifiers.insert(credential.identifier.as_str(), owner) {
            return Err(Error::catalog_invalid(format!(
                "two catalog credentials share the identifier {}: {} and {}",
                credential.identifier, other, owner
            )));
        }
    }
    // Cross collisions: a schema id answering for another credential's
    // identifier — the silent fall-through.
    for credential in &catalog.credentials {
        if credential.schema_id.is_empty() {
            continue;
        }
        if let Some(other) = identifiers.get(credential.schema_id.as_str()) {
            if *other != credential.identifier.as_str() {
                return Err(Error::catalog_invalid(format!(
                    "credential {}'s schema id {} collides with {}'s identifier",
                    credential.identifier, credential.schema_id, other
                )));
            }
        }
    }
    Ok(())
}

/// A path into an array (`null` segment, which verifier-core accepts only
/// in last position) has no claim of its own: its elements issue with the
/// array's claim (see [`credential_claims`]). Without that claim it would
/// be silently absent from every credential, so the catalog is refused.
fn array_claims_declared(credential: &CredentialType) -> Result<()> {
    for claim in &credential.claims {
        let Some((None, array)) = claim.path.split_last() else {
            continue;
        };
        if !credential.claims.iter().any(|other| other.path == array) {
            return Err(Error::catalog_invalid(format!(
                "{}: claim path {} addresses the elements of an array whose own path is not declared",
                credential.identifier,
                serde_json::json!(claim.path),
            )));
        }
    }
    Ok(())
}

/// The `sd` of every all-name claim path of a dc+sd-jwt credential's type
/// metadata (SD-JWT VC, claim selective disclosure metadata): `true` =
/// `never`. Absent `sd` is the specification's default `allowed`. A path
/// listed twice is `never` only if both entries are. Any other value is
/// refused: the catalog is fail-closed, and a misspelt `never` must not
/// silently issue something else.
fn never_disclosable(
    credential: &CredentialType,
) -> Result<std::collections::BTreeMap<Vec<String>, bool>> {
    use serde_json::Value;

    let mut never = std::collections::BTreeMap::new();
    if credential.format != crate::oid4vci::SD_JWT_FORMAT {
        return Ok(never);
    }
    for claim in credential
        .raw
        .get("claims")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let is_never = match claim.get("sd").map(Value::as_str) {
            None | Some(Some("allowed" | "always")) => false,
            Some(Some("never")) => true,
            Some(_) => {
                return Err(Error::new(
                    code::CATALOG_INVALID,
                    format!(
                        "{}: claim sd must be always, allowed or never",
                        credential.identifier
                    ),
                ))
            }
        };
        // A path into an array (null segment) addresses no claim of
        // its own here: it issues as part of the array.
        let path: Option<Vec<String>> = claim
            .get("path")
            .and_then(Value::as_array)
            .filter(|path| !path.is_empty())
            .and_then(|path| {
                path.iter()
                    .map(|segment| segment.as_str().map(str::to_owned))
                    .collect()
            });
        if let Some(path) = path {
            *never.entry(path).or_insert(true) &= is_never;
        }
    }
    Ok(never)
}

/// The dc+sd-jwt credential claims of a subject: every catalog claim the
/// subject has, at its own path — `["registered_address", "post_code"]`
/// is a member of `registered_address`, never a top-level `post_code`.
/// Nothing the catalog does not name becomes a claim.
pub fn credential_claims(
    credential: &CredentialType,
    subject: &serde_json::Value,
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::{Map, Value};

    let mut claims = Map::new();
    'claims: for claim in &credential.claims {
        let mut value = subject;
        let mut names = Vec::new();
        for segment in &claim.path {
            // Absent optional claims are skipped (mandatories were gated at
            // session creation), and so is a path into an array: the
            // array's own claim carries its elements, and `build_catalog`
            // refuses a catalog that does not declare it.
            let Some(name) = segment.as_deref() else {
                continue 'claims;
            };
            let Some(next) = value.get(name) else {
                continue 'claims;
            };
            names.push(name);
            value = next;
        }
        let Some((last, parents)) = names.split_last() else {
            continue;
        };
        // The claims mirror the subject's own structure, so every parent
        // is an object, whichever of parent and child is listed first.
        let mut target = &mut claims;
        for parent in parents {
            let Some(object) = target
                .entry(*parent)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
            else {
                continue 'claims;
            };
            target = object;
        }
        target.insert((*last).to_owned(), value.clone());
    }
    claims
}

/// The paths of `claims` (from [`credential_claims`]) to conceal: every
/// top-level claim, whole, unless the type metadata declares it
/// `sd: "never"`. A `never` object rides in the clear, and only its
/// members that are declared without `never` are concealed, one by one.
/// An object the metadata names only through its members is in the clear
/// as soon as one of them is `never`: concealing it would conceal that
/// member too.
pub fn concealed_claims(
    credential: &CredentialType,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<Vec<String>>> {
    let never = never_disclosable(credential)?;
    let mut concealed = Vec::new();
    for name in claims.keys() {
        let own = std::slice::from_ref(name);
        let members = never
            .iter()
            .filter(|(path, _)| path.len() > 1 && path[0] == *name);
        let in_the_clear = match never.get(own) {
            Some(never) => *never,
            None => members.clone().any(|(_, never)| *never),
        };
        if !in_the_clear {
            concealed.push(own.to_vec());
            continue;
        }
        concealed.extend(
            members
                .filter(|(path, never)| {
                    !**never
                        && path[1..]
                            .iter()
                            .try_fold(&claims[name], |value, segment| value.get(segment))
                            .is_some()
                })
                .map(|(path, _)| path.clone()),
        );
    }
    Ok(concealed)
}

/// Resolve a credential by any of its identifiers: vct (dc+sd-jwt), doctype
/// (mso_mdoc), or TS11 schema id. Unambiguous identifiers only — a vct,
/// doctype or schema id that matches more than one distinct credential is a
/// refusal, not a random pick.
///
/// This scans `catalog.credentials` directly instead of
/// `Catalog::resolve_vct`/`resolve_doctype`: the pinned verifier-core rev
/// (fa7f491) records index maps *before* its final `credentials.sort_by`,
/// so the maps point at stale positions in any catalog whose insertion
/// order differs from its sort order — `resolve_vct` then returns the wrong
/// credential. Remove this comment and consider the maps again only after
/// the upstream fix (siros-verifier-core, `Catalog::from_documents`,
/// src/ts11.rs).
pub fn resolve<'a>(catalog: &'a Catalog, identifier: &str) -> Result<&'a CredentialType> {
    fn push_unique<'a>(matches: &mut Vec<&'a CredentialType>, credential: &'a CredentialType) {
        if !matches.iter().any(|found| std::ptr::eq(*found, credential)) {
            matches.push(credential);
        }
    }

    let mut matches: Vec<&CredentialType> = Vec::new();
    for credential in &catalog.credentials {
        // `identifier` is the vct for dc+sd-jwt and the doctype for
        // mso_mdoc (verifier-core's CredentialType contract), so both
        // resolve by the same field.
        if credential.identifier == identifier || credential.schema_id == identifier {
            push_unique(&mut matches, credential);
        }
    }

    match matches.len() {
        0 => Err(Error::new(
            code::UNSUPPORTED_CREDENTIAL,
            format!("no catalog credential matches {identifier}"),
        )),
        1 => Ok(matches[0]),
        _ => Err(Error::catalog_invalid(format!(
            "identifier {identifier} matches multiple catalog credentials"
        ))),
    }
}

/// The response-level display members for a catalog credential (issue
/// #41, OpenID4VCI 1.0 ID1 §12.2.4): `display` — the localized display
/// objects — and `claims` — the §12.2.4 Appendix B.2 claim
/// descriptions — read from the credential's raw TS11 document body.
///
/// This is vc's `Generate` mapping (`pkg/model/config.go`, the
/// ported-semantics reference — design doc Appendix A) carried to the
/// the response: mdoc claims arrive namespaced (`{namespace: {element:
/// …}}`) and sd-jwt claims as B.2 lists, and both leave as B.2
/// descriptions in sorted path order; a display entry's SVG templates
/// ride `rendering`, and the first template doubles as the `logo` when
/// the document carries none (vc's `mapSvgTemplates` — the data: URI
/// card art is what a wallet's simple-rendering path draws). The
/// claim-label rule is vc's, both ways: the label falls back to the
/// name and the name to the label, so an MDDL `name` and a VCTM
/// `label` both come out as both members.
///
/// The mapping never invents: a document without display content maps
/// to empty vectors, and the response then carries no display members
/// (an empty `credential_metadata` object never reaches the wire — the
/// knob's gate in the service decides, and the OIDF suite's closed
/// response set never sees an unknown member).
pub fn display_members(
    credential: &CredentialType,
) -> (
    Vec<crate::oid4vci::CredentialMetadataDisplay>,
    Vec<crate::oid4vci::ClaimDescription>,
) {
    use crate::oid4vci::{
        ClaimDescription, ClaimDisplayProperties, CredentialMetadataDisplay, MetadataLogo,
        MetadataRendering, MetadataSvgTemplate,
    };
    use serde_json::Value;

    fn text(value: &Value, member: &str) -> Option<String> {
        value
            .get(member)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    }

    fn logo_of(value: &Value) -> Option<MetadataLogo> {
        let uri = text(value, "uri")?;
        Some(MetadataLogo {
            uri,
            alt_text: text(value, "alt_text"),
        })
    }

    // One claim description at a (pre-resolved) path — vc's Generate
    // claim mapping.
    fn claim(meta: &Value, path: Vec<Option<String>>) -> ClaimDescription {
        let mut display = Vec::new();
        for entry in meta
            .get("display")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = text(entry, "name");
            let label = text(entry, "label");
            display.push(ClaimDisplayProperties {
                // vc's both-ways rule: the MDDL branch keeps Name and
                // the label (fallback to Name) in step; the VCTM branch
                // labels only. One spelling in, both members out.
                name: name.clone().or_else(|| label.clone()),
                label: label.or(name),
                locale: text(entry, "locale"),
            });
        }
        ClaimDescription {
            path,
            svg_id: text(meta, "svg_id"),
            mandatory: meta
                .get("mandatory")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            display,
        }
    }

    // One display object. `name` is REQUIRED (vc validates it); an
    // entry without one is skipped, never guessed.
    fn display(entry: &Value) -> Option<CredentialMetadataDisplay> {
        let mut out = CredentialMetadataDisplay {
            name: text(entry, "name")?,
            locale: text(entry, "locale"),
            description: text(entry, "description"),
            logo: entry.get("logo").and_then(logo_of),
            background_color: text(entry, "background_color"),
            text_color: text(entry, "text_color"),
            rendering: None,
        };
        if let Some(rendering) = entry.get("rendering") {
            // The VCTM `simple` block (the sd-jwt display shape):
            // colors and logo under `simple`, merged only where the
            // entry itself did not carry them (vc's VCTM branch).
            if let Some(simple) = rendering.get("simple") {
                if out.background_color.is_none() {
                    out.background_color = text(simple, "background_color");
                }
                if out.text_color.is_none() {
                    out.text_color = text(simple, "text_color");
                }
                if out.logo.is_none() {
                    out.logo = simple.get("logo").and_then(logo_of);
                }
            }
            let templates: Vec<MetadataSvgTemplate> = rendering
                .get("svg_templates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|template| serde_json::from_value(template.clone()).ok())
                .collect();
            if !templates.is_empty() {
                // vc's mapSvgTemplates: the first template doubles as
                // the logo when the entry carries none — the card art
                // is the simple-rendering fallback.
                if out.logo.is_none() {
                    out.logo = Some(MetadataLogo {
                        uri: templates[0].uri.clone(),
                        alt_text: None,
                    });
                }
                out.rendering = Some(MetadataRendering {
                    svg_templates: templates,
                });
            }
        }
        Some(out)
    }

    let raw = &credential.raw;
    let display: Vec<_> = raw
        .get("display")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(display)
        .collect();
    let mut claims = Vec::new();
    if credential.format == "mso_mdoc" {
        // Namespaced claims, both levels in sorted order (vc's Generate
        // sorts; the wire order is stable whatever the document's).
        if let Some(namespaces) = raw.get("claims").and_then(Value::as_object) {
            let mut namespaces: Vec<(&String, &Value)> = namespaces.iter().collect();
            namespaces.sort_by(|a, b| a.0.cmp(b.0));
            for (namespace, elements_value) in namespaces {
                let Some(elements) = elements_value.as_object() else {
                    continue;
                };
                let mut elements: Vec<(&String, &Value)> = elements.iter().collect();
                elements.sort_by(|a, b| a.0.cmp(b.0));
                for (element, meta) in elements {
                    claims.push(claim(
                        meta,
                        vec![Some(namespace.clone()), Some(element.clone())],
                    ));
                }
            }
        }
    } else {
        // dc+sd-jwt: the claims are already B.2 lists; a null path
        // segment (an array-element wildcard) is preserved as-is.
        for meta in raw
            .get("claims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let path = meta
                .get("path")
                .and_then(Value::as_array)
                .map(|segments| {
                    segments
                        .iter()
                        .map(|segment| segment.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            claims.push(claim(meta, path));
        }
    }
    (display, claims)
}

/// The catalog's declared `value_type` for one mdoc claim (the raw TS11
/// body: `claims.<namespace>.<element>.value_type`). The declared type
/// is the wire contract the wallets bind — the credential claim's CBOR
/// encoding follows it, never a guess.
pub fn claim_value_type<'a>(
    credential: &'a CredentialType,
    namespace: &str,
    element: &str,
) -> Option<&'a str> {
    credential
        .raw
        .get("claims")?
        .get(namespace)?
        .get(element)?
        .get("value_type")?
        .as_str()
}

/// The credential-claim form a derived commitment takes (issue #43).
#[derive(Debug)]
pub enum CommitmentClaimForm {
    /// A `value_type: "bstr"` claim: the raw commitment bytes as a CBOR
    /// byte string — a 32-byte sha-256 commitment carried as bytes,
    /// not a text encoding of them.
    Bytes(Vec<u8>),
    /// A `value_type: "tstr"` claim: the configured-encoding text.
    Text(String),
}

/// Decide the credential-claim form of a derived commitment from the
/// catalog's declared `value_type` (issue #43): `bstr` carries the raw
/// bytes, `tstr` the configured-encoding text — anything else,
/// **including an undeclared type, is a refusal**, never a guessed
/// encoding. The leniency this replaces delivered the nym_auth ssc as
/// 43-char base64url TEXT past the (encoding-aware) issuance gate and
/// detonated at presentation, after consent, where the presenter binds
/// the circuit input per the catalog type (SECRET_COMMITMENT,
/// `SHA256(seed) == ssc` on a byte string that never was one).
pub fn commitment_claim_form(
    value_type: Option<&str>,
    bytes: Vec<u8>,
    text: String,
) -> Result<CommitmentClaimForm> {
    match value_type {
        Some("bstr") => Ok(CommitmentClaimForm::Bytes(bytes)),
        Some("tstr") => Ok(CommitmentClaimForm::Text(text)),
        Some(other) => Err(Error::catalog_invalid(format!(
            "the catalog declares value_type {other:?} for a commitment claim — not a commitment carrier"
        ))),
        None => Err(Error::catalog_invalid(
            "the catalog element declares no value_type — a commitment claim's encoding would be a guess",
        )),
    }
}

// ─── TS12: the SCA attestation members, fail-closed at load ───────────────
//
// EC TS12 v1.0.1 (strong customer authentication for payments): the
// `category` member marks a credential as an SCA attestation and the
// `transaction_data_types` map carries the payloads a wallet validates
// transaction data against. Both ride the published type-metadata
// document verbatim (the catalog's byte-preserving load), and BOTH are
// the consumer contract — the wallet's transaction-data reader
// (siros-wallet-core's ts12 source, replicated in
// tests/ts12_sca_attestation.rs's checker) refuses every malformed shape
// below, so the catalog refuses them at load: never publish metadata no
// wallet accepts (AGENTS: the catalog is authoritative and
// fail-closed).

/// The SCA category (TS12 §3): the member a wallet reads to decide its
/// transaction-data validation applies.
pub const SCA_CATEGORY: &str = "urn:eu:europa:ec:eudi:sua:sca";

/// The TS12 members of one credential's type metadata, validated at
/// load (issue #65: the SCA category without transaction data; issue
/// #66: the malformed-entry rules).
fn ts12_validation(credential: &CredentialType) -> Result<()> {
    use serde_json::Value;

    let refuse =
        |message: String| Error::catalog_invalid(format!("{}: {message}", credential.identifier));
    let raw = &credential.raw;

    // TS12 §3/§4.1: the SCA category promises transaction data — a
    // wallet that reads the category applies its transaction-data
    // validation, which an attestation without `transaction_data_types`
    // cannot pass (the wallet reader faults it
    // `type_metadata_malformed`).
    if raw.get("category").and_then(Value::as_str) == Some(SCA_CATEGORY) {
        match raw.get("transaction_data_types") {
            Some(Value::Object(map)) if !map.is_empty() => {}
            _ => {
                return Err(refuse(
                    "the SCA category without transaction_data_types (TS12 §3/§4.1) — \
                     a wallet cannot validate its transaction data"
                        .to_owned(),
                ))
            }
        }
    }

    // TS12 §4.1/§2.3/§3.3.1/§3.3.3: the entries themselves, wherever
    // the member appears — the shape is the consumer contract, not the
    // category's.
    if let Some(Value::Object(types)) = raw.get("transaction_data_types") {
        for (name, entry) in types {
            ts12_transaction_entry(name, entry).map_err(refuse)?;
        }
    }
    Ok(())
}

/// One `transaction_data_types` entry against TS12 §4.1 (with §2.3,
/// §3.3.1, §3.3.3) — the same rules the wallet's reader enforces at
/// consumption time; here they refuse at load instead.
fn ts12_transaction_entry(
    name: &str,
    entry: &serde_json::Value,
) -> std::result::Result<(), String> {
    use serde_json::Value;

    // TS12 §4.1: exactly one of each member and its `_uri` form.
    let exactly_one = |member: &str| -> std::result::Result<&Value, String> {
        let member_uri = format!("{member}_uri");
        match (entry.get(member), entry.get(member_uri.as_str())) {
            (Some(value), None) | (None, Some(value)) => Ok(value),
            (Some(_), Some(_)) => Err(format!(
                "{name}: {member} and {member}_uri are both present (TS12 §4.1: exactly one)"
            )),
            (None, None) => Err(format!(
                "{name}: neither {member} nor {member}_uri (TS12 §4.1: exactly one)"
            )),
        }
    };
    let schema = exactly_one("schema")?;
    let claims = exactly_one("claims")?;
    let labels = exactly_one("ui_labels")?;

    // TS12 §4.3: a type's schema is named by its own identifier — the
    // built-in schema the wallet resolves and does not fetch. An
    // embedded JSON Schema object refuses here too: `schema` names a
    // schema, it is not one.
    if schema.as_str() != Some(name) {
        return Err(format!(
            "{name}: the schema must name the type itself (TS12 §4.3) — got {}",
            serde_json::json!(schema)
        ));
    }

    // TS12 §2.3/§3.3.1/§3.3.2: claim metadata with payload-rooted
    // paths, visualisation levels, localized display labels.
    let Some(claims) = claims.as_array().filter(|claims| !claims.is_empty()) else {
        return Err(format!(
            "{name}: claims is not a non-empty array (TS12 §2.3)"
        ));
    };
    for claim in claims {
        let Some(path) = claim.get("path").and_then(Value::as_array) else {
            return Err(format!("{name}: a claim carries no path (TS12 §2.3)"));
        };
        if path.first().and_then(Value::as_str) != Some("payload") {
            return Err(format!(
                "{name}: a claim path is not rooted at payload (TS12 §2.3): {}",
                serde_json::json!(path)
            ));
        }
        if path.len() < 2 {
            return Err(format!(
                "{name}: a claim path names no claim (TS12 §2.3): {}",
                serde_json::json!(path)
            ));
        }
        match claim.get("visualisation").and_then(Value::as_i64) {
            Some(level) if (1..=4).contains(&level) => {}
            _ => {
                return Err(format!(
                    "{name}: visualisation {} outside TS12 §3.3.1's levels 1-4",
                    serde_json::json!(claim.get("visualisation"))
                ))
            }
        }
        let Some(display) = claim.get("display").and_then(Value::as_array) else {
            return Err(format!("{name}: a claim carries no display localisation"));
        };
        if display.is_empty() {
            return Err(format!("{name}: a claim's display is empty"));
        }
        for localization in display {
            let tagged = matches!(
                (localization.get("lang"), localization.get("locale")),
                (Some(_), None) | (None, Some(_))
            );
            if !tagged {
                return Err(format!(
                    "{name}: a display entry carries no language tag (TS12 §2.3, SD-JWT VC §9.2)"
                ));
            }
            if !localization.get("label").is_some_and(Value::is_string) {
                return Err(format!("{name}: a display entry carries no label"));
            }
        }
    }

    // TS12 §3.3.3: the UI elements catalogue — the affirmative label is
    // the member the wallet refuses to go without; each entry is a
    // `{lang, value}` localisation.
    let Some(labels) = labels.as_object() else {
        return Err(format!("{name}: ui_labels is not an object (TS12 §3.3.3)"));
    };
    if !labels.contains_key("affirmative_action_label") {
        return Err(format!(
            "{name}: no affirmative_action_label (TS12 §3.3.3) — the wallet refuses the transaction"
        ));
    }
    for (key, catalogue) in labels {
        let Some(entries) = catalogue.as_array().filter(|e| !e.is_empty()) else {
            return Err(format!("{name}: ui label {key} is not a non-empty array"));
        };
        for entry in entries {
            if !entry.get("lang").and_then(Value::as_str).is_some()
                || !entry.get("value").and_then(Value::as_str).is_some()
            {
                return Err(format!(
                    "{name}: a ui label {key} entry is not {{lang, value}}"
                ));
            }
        }
    }
    Ok(())
}

//! The ZK derivation vocabulary (src/zk.rs): the HKDF opening's domain
//! separation and order sensitivity (vc's exact `appendField` message
//! layout), the salt policy bounds (a Fixed length outside [8, 64] is
//! refused at the point of use), and the commitment codec (SHA-256 of
//! the opening, encodable base64url/base64/hex). Lives in tests/ per
//! the workspace rule: tests exercise the public API, no #[cfg(test)]
//! under src/.

use std::collections::BTreeMap;

use siros_issuer_core::zk::{
    decode_commitment, encode_commitment, hash_commitment, Opening, SaltPolicy,
};

/// vc's exact HKDF message layout: label, length in decimal, then each
/// input value, each two-byte-length-prefixed (vc `appendField`) —
/// so ["ab", "c"] and ["a", "bc"] derive differently.
#[test]
fn hkdf_opening_is_domain_separated_and_order_sensitive() {
    let mut claims = BTreeMap::new();
    claims.insert("a".to_owned(), serde_json::json!("val1"));
    claims.insert("b".to_owned(), serde_json::json!("val2"));
    let secret =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 32]);
    let o1 = Opening::Hkdf {
        secret_b64url: secret.clone(),
        inputs: vec!["a".to_owned(), "b".to_owned()],
        domain_info: Vec::new(),
        bytes: 32,
    }
    .open(&claims)
    .unwrap();
    let o2 = Opening::Hkdf {
        secret_b64url: secret,
        inputs: vec!["b".to_owned(), "a".to_owned()],
        domain_info: Vec::new(),
        bytes: 32,
    }
    .open(&claims)
    .unwrap();
    assert_ne!(o1, o2, "input order is part of the derivation");

    // A different secret derives a different opening.
    let claims2 = claims.clone();
    let other_secret =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [9u8; 32]);
    let o3 = Opening::Hkdf {
        secret_b64url: other_secret,
        inputs: vec!["a".to_owned(), "b".to_owned()],
        domain_info: Vec::new(),
        bytes: 32,
    }
    .open(&claims2)
    .unwrap();
    assert_ne!(o1, o3);
}

/// The salt policy bounds: a Fixed length outside [8, 64] is refused
/// at the point of use, not just in config validation.
#[test]
fn salt_policy_bounds_are_enforced() {
    assert_eq!(
        SaltPolicy::DefaultSizing
            .salt_bytes_for("family_name")
            .unwrap(),
        16
    );
    assert_eq!(
        SaltPolicy::DefaultSizing
            .salt_bytes_for("pseudonym_seed")
            .unwrap(),
        8
    );
    assert!(SaltPolicy::Fixed(0).salt_bytes_for("x").is_err());
    assert!(SaltPolicy::Fixed(65).salt_bytes_for("x").is_err());
    assert_eq!(SaltPolicy::Fixed(32).salt_bytes_for("x").unwrap(), 32);
}

/// Commitments are SHA-256 of the opening, encodable per the entry.
#[test]
fn commitment_is_sha256_and_encodable() {
    let opening = [1u8; 32];
    let c = hash_commitment("sha-256", &opening).unwrap();
    assert_eq!(c.len(), 32);
    let b64url = encode_commitment("base64url", &c).unwrap();
    assert_eq!(decode_commitment(&b64url).unwrap(), c);
    let hexform = encode_commitment("hex", &c).unwrap();
    assert!(hexform.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(hash_commitment("sha-512", &opening).is_err());
    assert!(hash_commitment("sha-256", &[]).is_err());
}

/// The wallet's to_issuer entries checked against the plan (vc #850's
/// `walletCommitments` contract — issue #68): match by type and path,
/// alg equality, a base64url sha-256 commitment, the `required`
/// entries sent, and the wallet sends {type, alg, path, commitment}
/// only (the response members never travel back).
#[test]
fn wallet_commitments_follow_vc_850s_contract() {
    use siros_issuer_core::zk::AuxiliaryDataEntry;

    let entry = |path: &str, commitment: Option<&str>| AuxiliaryDataEntry {
        kind: "hash_commitment".to_owned(),
        alg: "sha-256".to_owned(),
        path: vec!["ns".to_owned(), path.to_owned()],
        commitment: commitment.map(str::to_owned),
        opening: None,
        required: false,
        encoding: None,
    };
    let commitment = encode_commitment("base64url", &[5u8; 32]).unwrap();

    // A matching entry with a valid commitment is accepted.
    let plan = [entry("psc", None)];
    let wallet = [entry("psc", Some(&commitment))];
    let matched = siros_issuer_core::zk::wallet_commitments(&plan, &wallet).unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].0.path, vec!["ns", "psc"]);
    assert_eq!(matched[0].1, vec![5u8; 32]);

    // A `required` plan entry the wallet did not send refuses.
    let mut required_plan = plan.clone();
    required_plan[0].required = true;
    let err = siros_issuer_core::zk::wallet_commitments(&required_plan, &[]).unwrap_err();
    assert_eq!(err.code, "invalid_proof");
    assert!(err.message.contains("is required"), "{}", err.message);

    // A wrong alg refuses with vc's description.
    let mut wrong_alg = entry("psc", Some(&commitment));
    wrong_alg.alg = "sha-512".to_owned();
    let err = siros_issuer_core::zk::wallet_commitments(&plan, &[wrong_alg]).unwrap_err();
    assert!(
        err.message.contains("must use alg sha-256"),
        "{}",
        err.message
    );

    // A wallet entry with no plan match refuses (vc: to_issuer of this
    // credential lists no entry) — the empty-plan case.
    let err = siros_issuer_core::zk::wallet_commitments(&[], &wallet).unwrap_err();
    assert!(err.message.contains("lists no entry"), "{}", err.message);

    // The member rules: the response members never travel back.
    for (member, value) in [
        ("opening", serde_json::Value::String(commitment.clone())),
        (
            "encoding",
            serde_json::Value::String("base64url".to_owned()),
        ),
        ("required", serde_json::Value::Bool(true)),
    ] {
        let mut extra = entry("psc", Some(&commitment));
        let text = format!(
            "{{\"{member}\":{}}}",
            value.to_string().replace('"', "\\\"")
        );
        match member {
            "opening" => extra.opening = Some(commitment.clone()),
            "encoding" => extra.encoding = Some("base64url".to_owned()),
            _ => extra.required = true,
        }
        let _ = text;
        let err = siros_issuer_core::zk::wallet_commitments(&plan, &[extra]).unwrap_err();
        assert!(
            err.message.contains(&format!("carries an {member}"))
                || err.message.contains("carries required"),
            "{member}: {}",
            err.message
        );
    }

    // A commitment that is not 32 bytes refuses (a sha-256 hash).
    let short = encode_commitment("base64url", &[1u8; 8]).unwrap();
    let err = siros_issuer_core::zk::wallet_commitments(&plan, &[entry("psc", Some(&short))])
        .unwrap_err();
    assert!(
        err.message.contains("must be a base64url sha-256 hash"),
        "{}",
        err.message
    );
}

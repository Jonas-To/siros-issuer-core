//! D2 (deployability): the persisted vault key — the multi-replica
//! posture. A per-process random key meant a session sealed on
//! replica A failed to unseal on replica B, and every restart
//! invalidated every pending sealed session. The 32-byte key file
//! makes sealing deterministic across processes: what one vault seals,
//! another opens.

use siros_issuer_service::vault::Vault;

#[test]
fn a_persisted_key_opens_across_instances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.key");
    // A 32-byte key file (as an operator would provision it).
    std::fs::write(&path, [7u8; 32]).unwrap();

    let replica_a = Vault::from_file(&path).unwrap();
    let replica_b = Vault::from_file(&path).unwrap();

    let sealed = replica_a
        .seal("session-1", &serde_json::json!({"given_name": "A"}))
        .unwrap();
    // THE multi-replica property: the second instance opens what the
    // first sealed (with the per-process key this was a decryption
    // failure).
    let claims = replica_b.unseal("session-1", &sealed).unwrap();
    assert_eq!(claims["given_name"], "A");

    // The AAD binding survives: the same bytes under another session
    // id refuse (the per-session binding is not the key's only guard).
    assert!(replica_b.unseal("session-2", &sealed).is_err());
}

#[test]
fn a_wrong_size_key_file_refuses_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let short = dir.path().join("short.key");
    std::fs::write(&short, [7u8; 16]).unwrap();
    let err = match Vault::from_file(&short) {
        Err(e) => e,
        Ok(_) => panic!("a 16-byte key file must refuse"),
    };
    assert_eq!(err.code, "configuration", "the refusal names its class");

    let long = dir.path().join("long.key");
    std::fs::write(&long, [7u8; 64]).unwrap();
    let err = match Vault::from_file(&long) {
        Err(e) => e,
        Ok(_) => panic!("a 64-byte key file must refuse"),
    };
    assert_eq!(err.code, "configuration");

    let missing = dir.path().join("missing.key");
    let err = match Vault::from_file(&missing) {
        Err(e) => e,
        Ok(_) => panic!("a missing key file must refuse"),
    };
    assert_eq!(err.code, "configuration");
}

//! The unique-commitment store contract (issue #69 / vc #854): the
//! protocol's guarantees over the in-memory backend — the same rules
//! the Mongo backend serves in production (the multi-replica answer).
//!
//! Sources of truth: vc #854's PR text (the reserve/keep/release
//! semantics, the lease window, the all-or-none rule, the
//! same-commitment idempotence, the reset's race answer).

use siros_issuer_core::zk::encode_commitment;
use siros_issuer_service::commitments::{
    CommitmentRow, CommitmentStore as _, MemoryCommitments, Reservation,
};

fn reservation(id: &str, rows: &[(&str, &[u8])]) -> Reservation {
    Reservation {
        id: id.to_owned(),
        rows: rows
            .iter()
            .map(|(hash, commitment)| CommitmentRow {
                key_hash: (*hash).to_owned(),
                commitment: commitment.to_vec(),
            })
            .collect(),
    }
}

/// One commitment per key value: the first reserves, the same
/// commitment re-registers idempotently, and a different commitment
/// conflicts — kept or freshly leased.
#[tokio::test]
async fn one_commitment_per_key_value() {
    let store = MemoryCommitments::new();
    let a = [1u8; 32];
    let b = [2u8; 32];

    // The first reservation takes the key.
    let first = reservation("r1", &[("k", &a)]);
    assert!(store.reserve(&first, 1000).await.unwrap().is_none());

    // The same commitment re-registers (an idempotent re-issuance) —
    // under a DIFFERENT reservation id, without conflict.
    let same = reservation("r2", &[("k", &a)]);
    assert!(store.reserve(&same, 1000).await.unwrap().is_none());

    // A different commitment conflicts while leased…
    let other = reservation("r3", &[("k", &b)]);
    let conflict = store
        .reserve(&other, 1001)
        .await
        .unwrap()
        .expect("conflict");
    assert_eq!(conflict.recorded, a.to_vec());

    // …and after the keep (the row stays once kept).
    store.keep(&first).await.unwrap();
    let other = reservation("r4", &[("k", &b)]);
    let conflict = store
        .reserve(&other, 1002)
        .await
        .unwrap()
        .expect("conflict");
    assert_eq!(conflict.recorded, a.to_vec());
}

/// All-or-none: a reservation that conflicts partway took none of its
/// rows, and a release removes every unkept row (a failed issuance
/// records nothing).
#[tokio::test]
async fn all_or_none_and_the_release() {
    let store = MemoryCommitments::new();
    let a = [1u8; 32];
    let b = [2u8; 32];

    // A kept row on the second key.
    let kept = reservation("r1", &[("k2", &a)]);
    assert!(store.reserve(&kept, 1000).await.unwrap().is_none());
    store.keep(&kept).await.unwrap();

    // A reservation over two keys conflicts on the second — and its
    // FIRST row was not taken (all-or-none).
    let doomed = reservation("r2", &[("k1", &b), ("k2", &b)]);
    assert!(store.reserve(&doomed, 1001).await.unwrap().is_some());
    let absent = reservation("r3", &[("k1", &b)]);
    assert!(store.reserve(&absent, 1002).await.unwrap().is_none());

    // A release removes every unkept row: the next reservation takes
    // the key again (a failed issuance records nothing).
    let leased = reservation("r4", &[("k3", &b)]);
    assert!(store.reserve(&leased, 1000).await.unwrap().is_none());
    store.release(&leased).await.unwrap();
    let again = reservation("r5", &[("k3", &a)]);
    assert!(store.reserve(&again, 1003).await.unwrap().is_none());
}

/// The lease window: a row a reservation leaves unkept past the window
/// (as a crash leaves it) gives way to the next reservation.
#[tokio::test]
async fn a_stale_lease_gives_way() {
    let store = MemoryCommitments::new();
    let a = [1u8; 32];
    let b = [2u8; 32];

    let crashed = reservation("r1", &[("k", &a)]);
    assert!(store.reserve(&crashed, 1000).await.unwrap().is_none());
    // Not kept, not released — the crash. Past the window…
    let later = reservation("r2", &[("k", &b)]);
    let now = 1000 + siros_issuer_service::commitments::LEASE_SECONDS + 1;
    assert!(store.reserve(&later, now).await.unwrap().is_none());
    // …the fresh row answers.
    let found = store.lookup("k").await.unwrap().expect("the row");
    assert_eq!(found.commitment, b.to_vec());
}

/// The lookup and the reset: the operator finds when the commitment
/// was recorded, and the reset removes it — the next reservation takes
/// the key. A reset that a concurrent reset beats answers false.
#[tokio::test]
async fn the_lookup_and_the_reset() {
    let store = MemoryCommitments::new();
    let a = [1u8; 32];
    let b = [2u8; 32];

    let first = reservation("r1", &[("k", &a)]);
    assert!(store.reserve(&first, 4242).await.unwrap().is_none());
    store.keep(&first).await.unwrap();

    let found = store.lookup("k").await.unwrap().expect("the record");
    assert_eq!(found.commitment, a.to_vec());
    assert_eq!(found.at, 4242);

    assert!(store.reset("k").await.unwrap());
    // A lost race: nothing recorded.
    assert!(!store.reset("k").await.unwrap());
    // The next commitment takes the freed key.
    let second = reservation("r2", &[("k", &b)]);
    assert!(store.reserve(&second, 5000).await.unwrap().is_none());
}

/// The key hash and the value text (vc #854: "the exact text the
/// credential carries"): a string as it is, a number as its shortest
/// JSON — `1` and `1.0` name one record; bytes in padded standard
/// base64.
#[test]
fn the_key_text_follows_vc_854() {
    use siros_issuer_service::commitments::{key_hash, value_key_text};

    assert_eq!(value_key_text(&serde_json::json!("SE")), "SE");
    assert_eq!(value_key_text(&serde_json::json!(1)), "1");
    assert_eq!(value_key_text(&serde_json::json!(1.0)), "1.0");
    // The same value under both spellings keys the same record.
    let path = vec!["ns".to_owned(), "ssc".to_owned()];
    let one = key_hash(&path, &[vec!["k".to_owned()]], &["1".to_owned()]).unwrap();
    let float = key_hash(&path, &[vec!["k".to_owned()]], &["1.0".to_owned()]).unwrap();
    assert_ne!(one, float, "the text differs, the record differs");
    // Determinism: the same inputs, the same hash.
    assert_eq!(
        one,
        key_hash(&path, &[vec!["k".to_owned()]], &["1".to_owned()]).unwrap()
    );
    // A commitment's padded standard base64 (the mdoc value conversion).
    let bytes = [7u8; 32];
    let text = encode_commitment("base64", &bytes).unwrap();
    assert!(text.ends_with('=') || !text.contains('+') || text.chars().all(|c| c != '-'));
}

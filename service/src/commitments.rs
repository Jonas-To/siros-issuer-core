//! Unique hash commitments (vc #854 / siros-vc PR #19; issue #69): an
//! entry configured `unique` accepts one commitment per key value.
//!
//! The protocol (vc #854's, adapted to this service's issuance shape):
//! the issuer RESERVES the first commitment per key value once the
//! request has passed its checks — the last step before it signs — and
//! KEEPS the record once the credential is issued. Of a credential's
//! unique entries it records all or none: a failed issuance releases
//! every row it took. A row a reservation leaves unkept for ten
//! minutes, as a crash leaves it, gives way to the next reservation.
//! A different commitment for a recorded value refuses the request:
//! `auxiliary_data_conflict` on a to_issuer entry (the Credential
//! Auxiliary Data extension §6.4 steps 1 and 5), `credential_request_
//! denied` on a to_wallet entry (OpenID4VCI 1.0 §8.3.1.2).
//!
//! The record is keyed by the SHA-256 of the entry and its key values,
//! as the exact values the credential carries. The row names the
//! reservation that stored it, which removes it when released.
//!
//! The store is the multi-replica boundary (the D10 shared-replay-store
//! lesson): a uniqueness that held only per-process would let two
//! replicas record the same value, so the production backend is the
//! configured MongoDB, the same database as the session store; the
//! in-memory backend serves tests and single-process dev.

use siros_issuer_core::{Error, Result};
use std::collections::HashMap;
use std::sync::Mutex;

/// A lease row: unkept rows give way after the window.
pub const LEASE_SECONDS: i64 = 600;

/// One reservation's row: the key hash and the commitment it holds.
#[derive(Debug, Clone)]
pub struct CommitmentRow {
    /// The SHA-256 of the entry identity + its key values (see
    /// [`key_hash`]).
    pub key_hash: String,
    /// The commitment the first issuer of this key value sent (the
    /// recorded one; a different value conflicts).
    pub commitment: Vec<u8>,
}

/// A reservation: the rows one issuance takes, under one fresh id.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub id: String,
    pub rows: Vec<CommitmentRow>,
}

/// The lookup answer: a recorded commitment and when it was taken.
#[derive(Debug, Clone)]
pub struct RecordedCommitment {
    pub commitment: Vec<u8>,
    /// Unix seconds the row was reserved.
    pub at: i64,
}

/// The conflict a reserve refused: which row, and the recorded
/// commitment it holds (the caller's answer names the entry and picks
/// the code by the entry's direction).
#[derive(Debug, Clone)]
pub struct CommitmentConflict {
    pub key_hash: String,
    pub recorded: Vec<u8>,
}

/// The unique-commitment store: the multi-replica record.
#[async_trait::async_trait]
pub trait CommitmentStore: Send + Sync {
    /// Reserve (all-or-none): each row is accepted when no kept row
    /// holds a different commitment and no fresh lease holds one; a
    /// stale lease (unkept past the window) gives way. `Ok(None)` = the
    /// reservation holds; `Ok(Some)` = the conflict that refused it
    /// (nothing was taken).
    async fn reserve(
        &self,
        reservation: &Reservation,
        now: i64,
    ) -> Result<Option<CommitmentConflict>>;
    /// Keep: the reservation's rows become permanent (the credential
    /// issued). The rows stay once kept.
    async fn keep(&self, reservation: &Reservation) -> Result<()>;
    /// Release: remove the reservation's unkept rows (a failed issuance
    /// records nothing).
    async fn release(&self, reservation: &Reservation) -> Result<()>;
    /// The operator lookup: when the commitment of a key value was
    /// recorded.
    async fn lookup(&self, key_hash: &str) -> Result<Option<RecordedCommitment>>;
    /// The operator reset: remove the record. `Ok(true)` = removed;
    /// `Ok(false)` = nothing recorded (a reset a concurrent reset beat).
    async fn reset(&self, key_hash: &str) -> Result<bool>;
}

/// The SHA-256 key of one entry's one key value: the length-prefixed
/// entry identity, each key path, and each value's canonical text (vc
/// #854: "the exact text the credential carries" — a string as it is,
/// bytes in padded standard base64, a number as its shortest JSON).
pub fn key_hash(entry: &[String], key_paths: &[Vec<String>], values: &[String]) -> Result<String> {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    for part in entry {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    for (path, value) in key_paths.iter().zip(values) {
        for segment in path {
            hasher.update((segment.len() as u64).to_be_bytes());
            hasher.update(segment.as_bytes());
        }
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    Ok(siros_issuer_core::sdjwt_issue::b64u(&digest))
}

/// One key value's canonical text (vc #854's keying): strings as they
/// are, everything else its shortest JSON — the text the credential's
/// builder signs (a number `1` and `1.0` name one record; bytes in
/// padded standard base64 when a subject carries them encoded).
pub fn value_key_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// A fresh reservation id (unguessable — the rows name it and only the
/// holder releases or keeps them). Same idiom as the transaction ids.
pub fn fresh_reservation_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS randomness");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The in-memory store: tests and single-process dev. NOT the
/// multi-replica answer (see [`CommitmentStore`]).
#[derive(Default)]
pub struct MemoryCommitments {
    rows: Mutex<HashMap<String, MemoryRow>>,
}

#[derive(Debug, Clone)]
struct MemoryRow {
    commitment: Vec<u8>,
    /// None = kept (permanent); Some(reservation) = leased, waiting for
    /// the keep.
    reservation: Option<String>,
    at: i64,
}

impl MemoryCommitments {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl CommitmentStore for MemoryCommitments {
    async fn reserve(
        &self,
        reservation: &Reservation,
        now: i64,
    ) -> Result<Option<CommitmentConflict>> {
        let mut rows = self
            .rows
            .lock()
            .map_err(|poisoned| Error::transport(poisoned.to_string()))?;
        // All-or-none: check every row before taking any.
        for row in &reservation.rows {
            if let Some(existing) = rows.get(&row.key_hash) {
                let fresh = existing.reservation.is_some()
                    && now.saturating_sub(existing.at) < LEASE_SECONDS;
                if existing.commitment != row.commitment
                    && (existing.reservation.is_none() || fresh)
                {
                    return Ok(Some(CommitmentConflict {
                        key_hash: row.key_hash.clone(),
                        recorded: existing.commitment.clone(),
                    }));
                }
            }
        }
        for row in &reservation.rows {
            rows.insert(
                row.key_hash.clone(),
                MemoryRow {
                    commitment: row.commitment.clone(),
                    reservation: Some(reservation.id.clone()),
                    at: now,
                },
            );
        }
        Ok(None)
    }

    async fn keep(&self, reservation: &Reservation) -> Result<()> {
        let mut rows = self
            .rows
            .lock()
            .map_err(|poisoned| Error::transport(poisoned.to_string()))?;
        for row in rows.values_mut() {
            if row.reservation.as_deref() == Some(reservation.id.as_str()) {
                row.reservation = None;
            }
        }
        Ok(())
    }

    async fn release(&self, reservation: &Reservation) -> Result<()> {
        let mut rows = self
            .rows
            .lock()
            .map_err(|poisoned| Error::transport(poisoned.to_string()))?;
        rows.retain(|_, row| row.reservation.as_deref() != Some(reservation.id.as_str()));
        Ok(())
    }

    async fn lookup(&self, key_hash: &str) -> Result<Option<RecordedCommitment>> {
        let rows = self
            .rows
            .lock()
            .map_err(|poisoned| Error::transport(poisoned.to_string()))?;
        Ok(rows.get(key_hash).map(|row| RecordedCommitment {
            commitment: row.commitment.clone(),
            at: row.at,
        }))
    }

    async fn reset(&self, key_hash: &str) -> Result<bool> {
        let mut rows = self
            .rows
            .lock()
            .map_err(|poisoned| Error::transport(poisoned.to_string()))?;
        Ok(rows.remove(key_hash).is_some())
    }
}

/// The MongoDB backend: the multi-replica answer (the configured
/// database, the same client as the session store). The record's `_id`
/// IS the key hash — the unique index decides between replicas (vc
/// #854: "the unique key decides between replicas").
#[cfg(feature = "mongo")]
pub struct MongoCommitments {
    rows: mongodb::Collection<mongodb::bson::Document>,
}

#[cfg(feature = "mongo")]
impl MongoCommitments {
    pub async fn connect(client: &mongodb::Client, database: &str) -> Result<Self> {
        let rows = client
            .database(database)
            .collection::<mongodb::bson::Document>("unique_commitments");
        // The TTL sweep of stale leases is belt-and-braces: a fresh
        // reservation replaces a stale lease by filter (the lease
        // window), and this index clears abandoned rows the crash left
        // (a lease older than the window whose issuer never returned).
        let index = mongodb::IndexModel::builder()
            .keys(mongodb::bson::doc! { "leased_at": 1 })
            .options(
                mongodb::options::IndexOptions::builder()
                    .name("leased_at_ttl".to_owned())
                    .expire_after(std::time::Duration::from_secs(LEASE_SECONDS as u64))
                    .build(),
            )
            .build();
        rows.create_index(index)
            .await
            .map_err(|e| Error::transport(format!("unique_commitments index: {e}")))?;
        Ok(Self { rows })
    }
}

/// The Mongo server's duplicate-key signal (code 11000 — the unique
/// `_id` deciding between replicas).
#[cfg(feature = "mongo")]
fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    match e.kind.as_ref() {
        mongodb::error::ErrorKind::Command(cmd) => cmd.code == 11000,
        _ => e.to_string().contains("E11000"),
    }
}

#[cfg(feature = "mongo")]
impl MongoCommitments {
    fn row(
        key_hash: &str,
        commitment: &[u8],
        reservation: &str,
        now: i64,
    ) -> mongodb::bson::Document {
        let leased_at = mongodb::bson::DateTime::from_millis(now * 1000);
        mongodb::bson::doc! {
            "_id": key_hash,
            "commitment": siros_issuer_core::zk::encode_commitment("base64", commitment)
                .expect("a commitment encodes"),
            "reservation": reservation,
            "leased_at": leased_at,
        }
    }

    async fn fetch(&self, key_hash: &str) -> Result<Option<(Vec<u8>, Option<String>, i64)>> {
        let found = self
            .rows
            .find_one(mongodb::bson::doc! { "_id": key_hash })
            .await
            .map_err(|e| Error::transport(format!("unique_commitments lookup: {e}")))?;
        let Some(found) = found else { return Ok(None) };
        let commitment = found
            .get_str("commitment")
            .ok()
            .and_then(|text| siros_issuer_core::zk::decode_commitment(text).ok())
            .unwrap_or_default();
        let reservation = found.get_str("reservation").ok().map(str::to_owned);
        let at = found
            .get_datetime("leased_at")
            .ok()
            .map(|at| at.timestamp_millis() / 1000)
            .unwrap_or(0);
        Ok(Some((commitment, reservation, at)))
    }
}

#[cfg(feature = "mongo")]
#[async_trait::async_trait]
impl CommitmentStore for MongoCommitments {
    async fn reserve(
        &self,
        reservation: &Reservation,
        now: i64,
    ) -> Result<Option<CommitmentConflict>> {
        // All-or-none with compensation: a row that fails after others
        // were taken is released; the unique `_id` decides between
        // replicas (the insert of an existing key is the conflict
        // signal, checked against the recorded commitment).
        let mut taken: Vec<String> = Vec::new();
        for row in &reservation.rows {
            match self
                .rows
                .insert_one(Self::row(
                    &row.key_hash,
                    &row.commitment,
                    &reservation.id,
                    now,
                ))
                .await
            {
                Ok(_) => {
                    taken.push(row.key_hash.clone());
                }
                Err(e) if is_duplicate_key(&e) => {
                    let Some((recorded, holder, at)) = self.fetch(&row.key_hash).await? else {
                        // Lost between the insert's refusal and the
                        // fetch: treat as a conflict (never a silent
                        // overwrite).
                        let conflict = CommitmentConflict {
                            key_hash: row.key_hash.clone(),
                            recorded: Vec::new(),
                        };
                        for key in &taken {
                            let _ = self
                                .rows
                                .delete_one(mongodb::bson::doc! {
                                    "_id": key,
                                    "reservation": &reservation.id,
                                })
                                .await;
                        }
                        return Ok(Some(conflict));
                    };
                    let same = recorded == row.commitment;
                    let kept = holder.is_none();
                    let fresh_lease = holder.is_some() && now.saturating_sub(at) < LEASE_SECONDS;
                    if same {
                        // The same commitment re-registers (idempotent
                        // re-issuance); the row keeps its ORIGINAL
                        // reservation (the first issuer releases it).
                        continue;
                    }
                    if kept || fresh_lease {
                        for key in &taken {
                            let _ = self
                                .rows
                                .delete_one(mongodb::bson::doc! {
                                    "_id": key,
                                    "reservation": &reservation.id,
                                })
                                .await;
                        }
                        return Ok(Some(CommitmentConflict {
                            key_hash: row.key_hash.clone(),
                            recorded,
                        }));
                    }
                    // A stale lease gives way: the replace is a CAS on
                    // the same reservation the fetch read.
                    let updated = self
                        .rows
                        .update_one(
                            mongodb::bson::doc! {
                                "_id": &row.key_hash,
                                "reservation": holder,
                            },
                            mongodb::bson::doc! {
                                "$set": {
                                    "commitment": siros_issuer_core::zk::encode_commitment(
                                        "base64", &row.commitment)
                                        .expect("a commitment encodes"),
                                    "reservation": &reservation.id,
                                    "leased_at": mongodb::bson::DateTime::from_millis(now * 1000),
                                }
                            },
                        )
                        .await
                        .map_err(|e| {
                            Error::transport(format!("unique_commitments replace: {e}"))
                        })?;
                    if updated.modified_count == 1 {
                        taken.push(row.key_hash.clone());
                    } else {
                        // The lease refreshed under us (another
                        // reservation): a conflict, never a race won.
                        for key in &taken {
                            let _ = self
                                .rows
                                .delete_one(mongodb::bson::doc! {
                                    "_id": key,
                                    "reservation": &reservation.id,
                                })
                                .await;
                        }
                        return Ok(Some(CommitmentConflict {
                            key_hash: row.key_hash.clone(),
                            recorded,
                        }));
                    }
                }
                Err(e) => {
                    for key in &taken {
                        let _ = self
                            .rows
                            .delete_one(mongodb::bson::doc! {
                                "_id": key,
                                "reservation": &reservation.id,
                            })
                            .await;
                    }
                    return Err(Error::transport(format!("unique_commitments reserve: {e}")));
                }
            }
        }
        Ok(None)
    }

    async fn keep(&self, reservation: &Reservation) -> Result<()> {
        // One statement covers all the reservation's rows (vc: "a keep
        // covers all the rows of a reservation in one statement, which
        // a cancelled request cannot stop").
        self.rows
            .update_many(
                mongodb::bson::doc! { "reservation": &reservation.id },
                mongodb::bson::doc! { "$set": { "reservation": null } },
            )
            .await
            .map_err(|e| Error::transport(format!("unique_commitments keep: {e}")))?;
        Ok(())
    }

    async fn release(&self, reservation: &Reservation) -> Result<()> {
        self.rows
            .delete_many(mongodb::bson::doc! { "reservation": &reservation.id })
            .await
            .map_err(|e| Error::transport(format!("unique_commitments release: {e}")))?;
        Ok(())
    }

    async fn lookup(&self, key_hash: &str) -> Result<Option<RecordedCommitment>> {
        match self.fetch(key_hash).await? {
            Some((commitment, _, at)) => Ok(Some(RecordedCommitment { commitment, at })),
            None => Ok(None),
        }
    }

    async fn reset(&self, key_hash: &str) -> Result<bool> {
        let removed = self
            .rows
            .delete_one(mongodb::bson::doc! { "_id": key_hash })
            .await
            .map_err(|e| Error::transport(format!("unique_commitments reset: {e}")))?;
        Ok(removed.deleted_count == 1)
    }
}

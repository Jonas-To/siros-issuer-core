//! D10 (deployability): the shared DPoP replay store — the
//! multi-replica backend the step-back review's #2 called for. The
//! in-process cache let a captured proof replay against ANOTHER
//! replica succeed (the trait's own doc comment says so); with the
//! shared store, the atomicity point is the database's
//! insert-if-absent — a proof's (jkt, jti) is claimed exactly once
//! across every replica.

use crate::dpop::DpopReplayStore;
use mongodb::bson::doc;
use mongodb::IndexModel;
use siros_issuer_core::{Error, Result};

/// The shared backend: one `dpop_replay` collection.
pub struct MongoReplayStore {
    entries: mongodb::Collection<mongodb::bson::Document>,
}

impl MongoReplayStore {
    pub async fn connect(client: &mongodb::Client, database: &str) -> Result<Self> {
        let entries = client.database(database).collection("dpop_replay");
        // The TTL index: entries expire at their own `expire_at` (the
        // validator's lazy-prune horizon, 2× the proof window) — the
        // same bound the in-process store's retain() keeps.
        let index = mongodb::IndexModel::builder()
            .keys(doc! { "expire_at": 1 })
            .options(
                mongodb::options::IndexOptions::builder()
                    .expire_after(std::time::Duration::ZERO)
                    .build(),
            )
            .build();
        entries
            .create_index(index)
            .await
            .map_err(|e| Error::configuration(format!("dpop_replay index: {e}")))?;
        Ok(Self { entries })
    }
}

#[async_trait::async_trait]
impl DpopReplayStore for MongoReplayStore {
    async fn claim(&self, jkt: &str, jti: &str, iat: i64, window_secs: i64) -> Result<bool> {
        // Insert-if-absent over the LIVE window: a (jkt, jti) whose
        // last claim is inside 2× the window is a replay; one that
        // expired may be claimed again (the memory backend's retain()
        // semantics, exactly). find_one_and_update with upsert IS the
        // atomicity point: the BEFORE-document exists ⇔ a live entry
        // matched ⇔ the replay.
        let horizon = iat - 2 * window_secs;
        let matched = self
            .entries
            .find_one_and_update(
                doc! { "jkt": jkt, "jti": jti, "seen_iat": { "$gte": horizon } },
                doc! { "$setOnInsert": {
                    "jkt": jkt,
                    "jti": jti,
                    "seen_iat": iat,
                    "expire_at": mongodb::bson::DateTime::from_millis(
                        (iat + 2 * window_secs).saturating_mul(1000),
                    ),
                } },
            )
            .with_options(
                mongodb::options::FindOneAndUpdateOptions::builder()
                    .upsert(true)
                    .return_document(mongodb::options::ReturnDocument::Before)
                    .build(),
            )
            .await
            .map_err(|e| Error::transport(format!("dpop replay store: {e}")))?;
        // Ok(None) = nothing existed before ⇒ the upsert inserted ⇒
        // fresh. Ok(Some(_)) = a live entry matched ⇒ replay.
        Ok(matched.is_none())
    }
}

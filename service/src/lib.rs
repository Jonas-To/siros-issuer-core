//! siros-issuer-service library surface. The binary in `main.rs` and the
//! integration tests both build on this; deployment-only concerns live here,
//! never in the core.

pub mod api;
pub mod auth;
pub mod client_auth;
pub mod commitments;
pub mod concurrency;
pub mod config;
pub mod credentials;
pub mod dpop;
pub mod fetch;
pub mod healthcheck;
pub mod metrics;
#[cfg(feature = "mongo")]
pub mod mongo_dpop;
#[cfg(feature = "mongo")]
pub mod mongo_rate;
#[cfg(feature = "mongo")]
pub mod mongo_store;
pub mod pdp;
pub mod pkcs11;
pub mod rate_limit;
pub mod signers;
pub mod status;
pub mod store;
pub mod telemetry;
pub mod vault;
pub mod wallet_attestation;
pub mod zk_load;
pub mod zk_seeds;

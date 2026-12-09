//! siros-status-service client boundary (design §9). Allocation happens at
//! credential-signing time; revocation PATCHes the allocated index. The
//! core owns the wire types (`siros_issuer_core::status_client`); this is
//! the service's transport against the deployed AS + ingestion endpoints.
//! With no status service configured, issuance fails closed: no credential
//! is minted without a revocation handle.

use siros_issuer_core::status_client::{AllocateRequest, Status, StatusRef, UpdateRequest};
use siros_issuer_core::{Error, Result};
use url::Url;

#[async_trait::async_trait]
pub trait StatusAllocator: Send + Sync {
    /// Allocate a status-list index for one credential.
    async fn allocate(&self, exp: Option<String>) -> Result<StatusRef>;
    /// Update the status bit of an allocated index.
    async fn update(&self, list_url: &Url, index: u64, status: Status) -> Result<()>;
}

/// Fail-closed default when no status service is configured.
pub struct NoAllocator;

#[async_trait::async_trait]
impl StatusAllocator for NoAllocator {
    async fn allocate(&self, _exp: Option<String>) -> Result<StatusRef> {
        Err(Error::configuration(
            "no status service configured; a credential cannot be issued without a revocation handle",
        ))
    }

    async fn update(&self, _list_url: &Url, _index: u64, _status: Status) -> Result<()> {
        Err(Error::configuration(
            "no status service configured; revocation is unavailable",
        ))
    }
}

/// The deployed siros-status-service: a client-assertion token from the AS
/// (or a static bearer token, the configured posture), then `POST /allocate`
/// and `PATCH /status/{id}/{n}` through the ingestion base URL. Wire shapes
/// per the status service's README.
pub struct SirosStatusClient {
    client: reqwest::Client,
    as_url: Url,
    ingestion_base: Url,
    /// The signer for the RFC 7523 client assertion (HSM-capable, §11.1).
    signer: std::sync::Arc<dyn siros_issuer_core::signer::Signer>,
    issuer_id: String,
    /// The token source (the operator's configurable-token directive):
    /// the client assertion — a JWK of the right shape signed with the
    /// signing key — is the correct way and the default; a configured
    /// static token is the alternative posture for services that take
    /// one.
    token: TokenSource,
}

/// The token source (the operator's configurable-token directive):
/// the client assertion — a JWK of the right shape signed with the
/// signing key — is the correct way and the default; a configured
/// static token is the alternative posture for services that take
/// one.
pub enum TokenSource {
    /// The RFC 7523 client-assertion flow against the AS's token
    /// endpoint, with the configured lifetime and path.
    Assertion {
        ttl_seconds: i64,
        token_path: String,
    },
    /// A static bearer token read from the configured file at startup.
    Static(String),
}

#[derive(serde::Deserialize)]
struct TokenReply {
    access_token: String,
}

#[derive(serde::Deserialize)]
struct AllocateReplyWire {
    list_url: Url,
    index: u64,
    /// The allocation's expiry. Carried through to credential `exp`
    /// alignment with P2's deferred issuance (design §16.1 D8).
    #[serde(default)]
    #[allow(dead_code)]
    exp: Option<String>,
}

impl SirosStatusClient {
    pub fn new(
        as_url: Url,
        ingestion_base: Url,
        signer: std::sync::Arc<dyn siros_issuer_core::signer::Signer>,
        issuer_id: String,
        token: TokenSource,
    ) -> Self {
        Self {
            // D5 (deployability): the status service is on the issuance
            // hot path (an allocation per credential) — a hung service
            // hangs every issuance forever without a deadline.
            client: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .expect("status client build"),
            as_url,
            ingestion_base,
            signer,
            issuer_id,
            token,
        }
    }

    /// The client from the deployment's config (the operator's
    /// configurable-token directive): the static token read fail-closed
    /// at startup; absent = the assertion flow with the configured
    /// lifetime and path. The signer is the caller's (the credential
    /// signer's proxy by default; a dedicated key when the config
    /// names one).
    pub fn from_config(
        cfg: &crate::config::StatusServiceCfg,
        signer: std::sync::Arc<dyn siros_issuer_core::signer::Signer>,
        issuer_id: String,
    ) -> Result<Self> {
        let as_url = Url::parse(&cfg.as_url)
            .map_err(|e| Error::configuration(format!("status_service.as_url: {e}")))?;
        let ingestion_base = Url::parse(&cfg.ingestion_url)
            .map_err(|e| Error::configuration(format!("status_service.ingestion_url: {e}")))?;
        let token = match &cfg.static_token_path {
            Some(path) => {
                let token = std::fs::read_to_string(path)
                    .map_err(|e| Error::configuration(format!("reading {path:?}: {e}")))?
                    .trim()
                    .to_owned();
                if token.is_empty() {
                    return Err(Error::configuration(format!(
                        "the static status token {path:?} is empty"
                    )));
                }
                TokenSource::Static(token)
            }
            None => TokenSource::Assertion {
                ttl_seconds: cfg.assertion_ttl_seconds,
                token_path: cfg.token_path.clone(),
            },
        };
        Ok(Self::new(as_url, ingestion_base, signer, issuer_id, token))
    }

    fn list_id(&self, list_url: &Url) -> Result<String> {
        list_url
            .path_segments()
            .and_then(|mut s| s.next_back().map(str::to_owned))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::transport("list_url has no id segment"))
    }

    /// The RFC 7523 client assertion, as a verifiable JWS compact — the
    /// issuer's signing key and its JWK (the correct way; the AS's
    /// clientassertion.Verify accepts jwk or x5c). Factored for the
    /// configuration test: the claims' shape is the contract.
    fn client_assertion(&self, now: i64) -> Result<String> {
        let TokenSource::Assertion {
            ttl_seconds,
            token_path,
        } = &self.token
        else {
            return Err(Error::configuration(
                "the static-token posture builds no client assertion",
            ));
        };
        let kid = self.signer.public_jwk()?.kid.clone().unwrap_or_default();
        // Explicit path construction: `Url::join` on a base without a
        // trailing slash replaces the last segment (the AS under a path
        // prefix would lose it). The path is configured — the default
        // "/token" is siros-status-service's clientassertion.Verify.
        let mut token_url = self.as_url.clone();
        let base_path = token_url.path().trim_end_matches('/');
        let configured = token_path.trim_start_matches('/');
        token_url.set_path(&format!("{base_path}/{configured}"));
        let claims = serde_json::json!({
            "iss": self.issuer_id,
            "sub": self.issuer_id,
            "aud": token_url.as_str(),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": format!("{kid}{}", now),
        });
        // Issue #78: the assertion signs with the key's own algorithm
        // (a P-384 key signs ES384 — the AS's client-assertion
        // verification keys on the header's key material, which carries
        // the curve).
        let mut header = jose_rs::JoseHeader::new(self.signer.alg());
        header.kid = Some(kid);
        // Embed the public JWK (RFC 7523 §3 / the AS's clientassertion
        // verifies against the header's key material — jwk or x5c; a bare
        // kid gives it nothing to verify with).
        let public = self.signer.public_jwk()?;
        header.jwk =
            Some(serde_json::to_value(&public).map_err(|e| Error::invalid_input(e.to_string()))?);
        let payload =
            serde_json::to_vec(&claims).map_err(|e| Error::invalid_input(e.to_string()))?;
        self.signer.sign(&header, &payload)
    }

    async fn access_token(&self) -> Result<String> {
        match &self.token {
            TokenSource::Static(token) => Ok(token.clone()),
            TokenSource::Assertion { token_path, .. } => {
                let now = now_unix();
                let assertion = self.client_assertion(now)?;
                let mut token_url = self.as_url.clone();
                let base_path = token_url.path().trim_end_matches('/');
                let configured = token_path.trim_start_matches('/');
                token_url.set_path(&format!("{base_path}/{configured}"));
                let response = self
                    .client
                    .post(token_url)
                    .form(&[
                        ("grant_type", "client_credentials"),
                        (
                            "client_assertion_type",
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        ),
                        ("client_assertion", assertion.as_str()),
                    ])
                    .send()
                    .await
                    .map_err(|e| Error::transport(format!("status AS: {e}")))?;
                if !response.status().is_success() {
                    return Err(Error::transport(format!(
                        "status AS answered HTTP {}",
                        response.status()
                    )));
                }
                let reply: TokenReply = response
                    .json()
                    .await
                    .map_err(|e| Error::transport(format!("status AS reply: {e}")))?;
                Ok(reply.access_token)
            }
        }
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[async_trait::async_trait]
impl StatusAllocator for SirosStatusClient {
    async fn allocate(&self, exp: Option<String>) -> Result<StatusRef> {
        let token = self.access_token().await?;
        let path = self.ingestion_base.path().trim_end_matches('/').to_owned();
        let mut url = self.ingestion_base.clone();
        url.set_path(&format!("{path}/allocate"));
        let reply = self
            .client
            .post(url)
            .bearer_auth(&token)
            .json(&AllocateRequest { exp })
            .send()
            .await
            .map_err(|e| Error::transport(format!("status allocation: {e}")))?;
        if !reply.status().is_success() {
            return Err(Error::transport(format!(
                "status allocation answered HTTP {}",
                reply.status()
            )));
        }
        let wire: AllocateReplyWire = reply
            .json()
            .await
            .map_err(|e| Error::transport(format!("allocation reply: {e}")))?;
        Ok(StatusRef {
            list_url: wire.list_url,
            index: wire.index,
        })
    }

    async fn update(&self, list_url: &Url, index: u64, status: Status) -> Result<()> {
        let token = self.access_token().await?;
        let list_id = self.list_id(list_url)?;
        let url = self
            .ingestion_base
            .join(&format!("status/{list_id}/{index}"))
            .map_err(|e| Error::configuration(e.to_string()))?;
        let response = self
            .client
            .patch(url)
            .bearer_auth(&token)
            .json(&UpdateRequest { status })
            .send()
            .await
            .map_err(|e| Error::transport(format!("status update: {e}")))?;
        if !response.status().is_success() {
            return Err(Error::transport(format!(
                "status update answered HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }
}

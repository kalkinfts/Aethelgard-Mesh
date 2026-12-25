use anyhow::Context;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::BTreeMap, fs, net::SocketAddr, path::PathBuf, sync::Arc};
use sha2::Digest;
use tokio::{io::AsyncWriteExt, sync::{broadcast, Mutex}};

const MAX_WEBHOOK_BYTES: usize = 1_048_576;
const DOMAIN: &[u8] = b"01101983:github-ground-observation:v1:";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct GithubWebhookState {
    secret: Arc<Vec<u8>>,
    signer: Arc<SigningKey>,
    events: broadcast::Sender<String>,
    ledger_path: Arc<PathBuf>,
    seen_delivery_ids: Arc<Mutex<BTreeMap<String, String>>>,
}

#[derive(Debug, Deserialize)]
struct PushPayload {
    #[serde(rename = "ref")]
    git_ref: String,
    after: String,
    deleted: bool,
    repository: RepositoryPayload,
}

#[derive(Debug, Deserialize)]
struct RepositoryPayload {
    full_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroundObservationClaim {
    pub schema: String,
    pub domain: String,
    pub source: String,
    pub delivery_id: String,
    pub repository: String,
    pub git_ref: String,
    pub commit_sha: String,
    // A push event does not prove that CI passed. Build status is deliberately absent.
    pub observation: String,
    pub signer_public_key: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct UnsignedGroundObservation<'a> {
    schema: &'a str,
    domain: &'a str,
    source: &'a str,
    delivery_id: &'a str,
    repository: &'a str,
    git_ref: &'a str,
    commit_sha: &'a str,
    observation: &'a str,
    signer_public_key: &'a str,
}

impl GithubWebhookState {
    pub fn new(
        secret: impl Into<Vec<u8>>,
        signer: SigningKey,
        events: broadcast::Sender<String>,
        ledger_path: impl Into<PathBuf>,
    ) -> anyhow::Result<Self> {
        let secret = secret.into();
        anyhow::ensure!(secret.len() >= 32, "GitHub webhook secret must be at least 32 bytes");
        let ledger_path = ledger_path.into();
        let mut seen_delivery_ids = BTreeMap::new();
        if ledger_path.exists() {
            let mut bytes = fs::read(&ledger_path)?;
            // A partial final JSONL record is a torn append and may be discarded.
            // Any complete malformed record remains a hard integrity failure.
            let complete_len = bytes.iter().rposition(|byte| *byte == b'\n')
                .map(|index| index + 1).unwrap_or(0);
            if complete_len < bytes.len() {
                let file = fs::OpenOptions::new().write(true).open(&ledger_path)?;
                file.set_len(complete_len as u64)?;
                file.sync_all()?;
                bytes.truncate(complete_len);
            }
            let contents = String::from_utf8(bytes).context("webhook ledger is not valid UTF-8")?;
            for (line_number, line) in contents.split_terminator('\n').enumerate() {
                anyhow::ensure!(!line.is_empty(), "empty webhook ledger record at line {}", line_number + 1);
                anyhow::ensure!(line.len() <= MAX_WEBHOOK_BYTES, "oversized webhook ledger record at line {}", line_number + 1);
                let claim: GroundObservationClaim = serde_json::from_str(line)
                    .with_context(|| format!("invalid webhook ledger record at line {}", line_number + 1))?;
                anyhow::ensure!(claim.verify_with_trusted_key(&signer.verifying_key()),
                    "invalid signed webhook ledger record at line {}", line_number + 1);
                let encoded = serde_json::to_vec(&claim)?;
                let digest = hex::encode(Sha256::digest(&encoded));
                if let Some(previous) = seen_delivery_ids.insert(claim.delivery_id.clone(), digest.clone()) {
                    anyhow::ensure!(previous == digest, "conflicting duplicate delivery ID in webhook ledger");
                }
            }
        }
        Ok(Self {
            secret: Arc::new(secret),
            signer: Arc::new(signer),
            events,
            ledger_path: Arc::new(ledger_path),
            seen_delivery_ids: Arc::new(Mutex::new(seen_delivery_ids)),
        })
    }

    /// Append and fsync a signed claim before the webhook is acknowledged.
    /// Returns false for an identical delivery already committed; conflicting reuse fails closed.
    async fn persist_claim(&self, claim: &GroundObservationClaim) -> anyhow::Result<bool> {
        let encoded = serde_json::to_vec(claim)?;
        let digest = hex::encode(Sha256::digest(&encoded));
        let mut seen = self.seen_delivery_ids.lock().await;
        if let Some(previous) = seen.get(&claim.delivery_id) {
            anyhow::ensure!(previous == &digest, "delivery ID was reused with a different claim");
            return Ok(false);
        }

        if let Some(parent) = self.ledger_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let ledger_existed = self.ledger_path.exists();
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.ledger_path.as_ref())
            .await?;
        file.write_all(&encoded).await?;
        file.write_all(b"\n").await?;
        file.sync_all().await?;
        if !ledger_existed {
            if let Some(parent) = self.ledger_path.parent() {
                tokio::fs::File::open(parent).await?.sync_all().await?;
            }
        }
        seen.insert(claim.delivery_id.clone(), digest);
        Ok(true)
    }
}

pub fn github_webhook_router(state: GithubWebhookState) -> Router {
    Router::new()
        .route("/github", post(receive_github_webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BYTES))
        .with_state(state)
}

pub async fn serve_github_webhooks(
    address: SocketAddr,
    state: GithubWebhookState,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(address).await?;
    log::info!("GitHub webhook receiver listening at {address}; terminate TLS at a trusted reverse proxy");
    axum::serve(listener, github_webhook_router(state)).await?;
    Ok(())
}

async fn receive_github_webhook(
    State(state): State<GithubWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if body.is_empty() || body.len() > MAX_WEBHOOK_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({"error":"invalid webhook body size"})));
    }

    let Some(signature) = headers.get("x-hub-signature-256").and_then(|v| v.to_str().ok()) else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"missing GitHub signature"})));
    };
    if !verify_github_hmac(&state.secret, &body, signature) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"invalid GitHub signature"})));
    }

    let event = headers.get("x-github-event").and_then(|v| v.to_str().ok()).unwrap_or("");
    if event != "push" {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"error":"only push events are accepted"})));
    }
    let delivery_id = headers.get("x-github-delivery").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !valid_delivery_id(delivery_id) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid delivery identifier"})));
    }

    let payload: PushPayload = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid push payload"}))),
    };
    if payload.deleted
        || !valid_repository(&payload.repository.full_name)
        || !valid_git_ref(&payload.git_ref)
        || !valid_commit_sha(&payload.after)
    {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"error":"push payload failed domain validation"})));
    }

    let public_key = hex::encode(state.signer.verifying_key().to_bytes());
    let unsigned = UnsignedGroundObservation {
        schema: "01101983.ground-observation.v1",
        domain: "01101983",
        source: "github-webhook",
        delivery_id,
        repository: &payload.repository.full_name,
        git_ref: &payload.git_ref,
        commit_sha: &payload.after,
        observation: "repo_push",
        signer_public_key: &public_key,
    };
    let mut signing_bytes = DOMAIN.to_vec();
    let encoded = match serde_json::to_vec(&unsigned) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"claim encoding failed"}))),
    };
    signing_bytes.extend_from_slice(&encoded);
    let signature = state.signer.sign(&signing_bytes);

    let claim = GroundObservationClaim {
        schema: unsigned.schema.into(),
        domain: unsigned.domain.into(),
        source: unsigned.source.into(),
        delivery_id: delivery_id.into(),
        repository: payload.repository.full_name.clone(),
        git_ref: payload.git_ref.clone(),
        commit_sha: payload.after.clone(),
        observation: unsigned.observation.into(),
        signer_public_key: public_key,
        signature_hex: hex::encode(signature.to_bytes()),
    };

    let is_new = match state.persist_claim(&claim).await {
        Ok(is_new) => is_new,
        Err(error) => {
            log::error!("GitHub webhook claim was not durably recorded: {error}");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"claim persistence failed"})));
        }
    };
    if is_new {
        if let Ok(message) = serde_json::to_string(&serde_json::json!({
            "status": "ground_observation",
            "claim": claim
        })) {
            let _ = state.events.send(message);
        }
    }
    (StatusCode::ACCEPTED, Json(serde_json::json!({
        "accepted":true,
        "duplicate":!is_new,
        "observation":"repo_push",
        "delivery_id":delivery_id
    })))
}

pub fn verify_github_hmac(secret: &[u8], body: &[u8], signature_header: &str) -> bool {
    let Some(hex_digest) = signature_header.strip_prefix("sha256=") else { return false; };
    let Ok(expected) = hex::decode(hex_digest) else { return false; };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else { return false; };
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

impl GroundObservationClaim {
    pub fn verify(&self) -> bool {
        if self.schema != "01101983.ground-observation.v1"
            || self.domain != "01101983"
            || self.source != "github-webhook"
            || self.observation != "repo_push"
            || !valid_delivery_id(&self.delivery_id)
            || !valid_repository(&self.repository)
            || !valid_git_ref(&self.git_ref)
            || !valid_commit_sha(&self.commit_sha)
        {
            return false;
        }
        let Ok(key_bytes) = hex::decode(&self.signer_public_key) else { return false; };
        let Ok(key_array) = <[u8; 32]>::try_from(key_bytes.as_slice()) else { return false; };
        let Ok(key) = VerifyingKey::from_bytes(&key_array) else { return false; };
        self.verify_with_trusted_key(&key)
    }

    pub fn verify_with_trusted_key(&self, trusted_key: &VerifyingKey) -> bool {
        if self.schema != "01101983.ground-observation.v1"
            || self.domain != "01101983"
            || self.source != "github-webhook"
            || self.observation != "repo_push"
            || !valid_delivery_id(&self.delivery_id)
            || !valid_repository(&self.repository)
            || !valid_git_ref(&self.git_ref)
            || !valid_commit_sha(&self.commit_sha)
            || self.signer_public_key != hex::encode(trusted_key.to_bytes()) {
            return false;
        }
        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else { return false; };
        let Ok(signature) = ed25519_dalek::Signature::from_slice(&sig_bytes) else { return false; };
        let unsigned = UnsignedGroundObservation {
            schema: &self.schema,
            domain: &self.domain,
            source: &self.source,
            delivery_id: &self.delivery_id,
            repository: &self.repository,
            git_ref: &self.git_ref,
            commit_sha: &self.commit_sha,
            observation: &self.observation,
            signer_public_key: &self.signer_public_key,
        };
        let Ok(encoded) = serde_json::to_vec(&unsigned) else { return false; };
        let mut signing_bytes = DOMAIN.to_vec();
        signing_bytes.extend_from_slice(&encoded);
        trusted_key.verify(&signing_bytes, &signature).is_ok()
    }
}

fn valid_repository(value: &str) -> bool {
    let mut parts = value.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(repo), None) => [owner, repo].iter().all(|part| {
            !part.is_empty() && *part != "." && *part != ".." && part.len() <= 100
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        }),
        _ => false,
    }
}

fn valid_delivery_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_git_ref(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.bytes().any(|b| b.is_ascii_control())
}

fn valid_commit_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn github_hmac_accepts_exact_body_and_rejects_tampering() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let body = br#"{"ref":"refs/heads/main"}"#;
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        let header = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert!(verify_github_hmac(secret, body, &header));
        assert!(!verify_github_hmac(secret, br#"{"ref":"refs/heads/dev"}"#, &header));
        assert!(!verify_github_hmac(secret, body, "sha1=deadbeef"));
    }

    #[test]
    fn signed_ground_observation_is_verifiable_and_does_not_assert_ci_success() {
        let signer = SigningKey::generate(&mut OsRng);
        let public_key = hex::encode(signer.verifying_key().to_bytes());
        let unsigned = UnsignedGroundObservation {
            schema: "01101983.ground-observation.v1",
            domain: "01101983",
            source: "github-webhook",
            delivery_id: "delivery-1",
            repository: "kalkinfts/Aethelgard-Mesh",
            git_ref: "refs/heads/main",
            commit_sha: "0123456789012345678901234567890123456789",
            observation: "repo_push",
            signer_public_key: &public_key,
        };
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&serde_json::to_vec(&unsigned).unwrap());
        let signature = signer.sign(&bytes);
        let claim = GroundObservationClaim {
            schema: unsigned.schema.into(),
            domain: unsigned.domain.into(),
            source: unsigned.source.into(),
            delivery_id: unsigned.delivery_id.into(),
            repository: unsigned.repository.into(),
            git_ref: unsigned.git_ref.into(),
            commit_sha: unsigned.commit_sha.into(),
            observation: unsigned.observation.into(),
            signer_public_key: public_key,
            signature_hex: hex::encode(signature.to_bytes()),
        };
        assert!(claim.verify());
        assert!(claim.verify_with_trusted_key(&signer.verifying_key()));
        let other = SigningKey::generate(&mut OsRng);
        assert!(!claim.verify_with_trusted_key(&other.verifying_key()));
        assert!(!claim.commit_sha.is_empty());
    }

    #[tokio::test]
    async fn signed_webhook_delivery_is_fsynced_and_deduplicated_after_restart() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let directory = std::env::temp_dir().join(format!("01101983-webhook-{}-{nonce}", std::process::id()));
        let ledger_path = directory.join("claims.jsonl");
        let signer = SigningKey::generate(&mut OsRng);
        let public_key = hex::encode(signer.verifying_key().to_bytes());
        let unsigned = UnsignedGroundObservation {
            schema: "01101983.ground-observation.v1",
            domain: "01101983",
            source: "github-webhook",
            delivery_id: "delivery-durable-1",
            repository: "kalkinfts/Aethelgard-Mesh",
            git_ref: "refs/heads/main",
            commit_sha: "0123456789012345678901234567890123456789",
            observation: "repo_push",
            signer_public_key: &public_key,
        };
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&serde_json::to_vec(&unsigned).unwrap());
        let signature = signer.sign(&bytes);
        let claim = GroundObservationClaim {
            schema: unsigned.schema.into(),
            domain: unsigned.domain.into(),
            source: unsigned.source.into(),
            delivery_id: unsigned.delivery_id.into(),
            repository: unsigned.repository.into(),
            git_ref: unsigned.git_ref.into(),
            commit_sha: unsigned.commit_sha.into(),
            observation: unsigned.observation.into(),
            signer_public_key: public_key,
            signature_hex: hex::encode(signature.to_bytes()),
        };

        let (events, _receiver) = broadcast::channel(4);
        let state = GithubWebhookState::new(
            b"0123456789abcdef0123456789abcdef".to_vec(),
            signer.clone(),
            events.clone(),
            ledger_path.clone(),
        ).unwrap();
        assert!(state.persist_claim(&claim).await.unwrap());
        assert!(!state.persist_claim(&claim).await.unwrap());
        drop(state);

        let restored = GithubWebhookState::new(
            b"0123456789abcdef0123456789abcdef".to_vec(),
            signer,
            events,
            ledger_path.clone(),
        ).unwrap();
        assert!(!restored.persist_claim(&claim).await.unwrap());
        assert_eq!(fs::read_to_string(&ledger_path).unwrap().lines().count(), 1);
        use std::io::Write;
        let mut raw = fs::OpenOptions::new().append(true).open(&ledger_path).unwrap();
        raw.write_all(b"{\"torn\":").unwrap();
        raw.sync_all().unwrap();
        drop(raw);
        let recovered = GithubWebhookState::new(
            b"0123456789abcdef0123456789abcdef".to_vec(),
            restored.signer.as_ref().clone(),
            broadcast::channel(1).0,
            ledger_path.clone(),
        ).unwrap();
        assert!(!recovered.persist_claim(&claim).await.unwrap());
        assert_eq!(fs::read_to_string(&ledger_path).unwrap().lines().count(), 1);
        let mut conflicting = claim.clone();
        conflicting.commit_sha = "abcdef0123456789abcdef0123456789abcdef01".into();
        assert!(restored.persist_claim(&conflicting).await.is_err());
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn invalid_repository_and_commit_identifiers_are_rejected() {
        assert!(!valid_repository("kalkinfts/../../other"));
        assert!(!valid_repository("owner/.."));
        assert!(!valid_delivery_id("bad delivery id"));
        assert!(!valid_commit_sha("not-a-commit"));
        assert!(valid_repository("kalkinfts/Aethelgard-Mesh"));
    }
}

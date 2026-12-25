use crate::{
    node_registry::NodeRegistry,
    protocol::{unix_time_ms, TelemetryAck, TelemetryEnvelope, TelemetryEvent},
    tls::{load_certificates, load_private_key},
};
use anyhow::{Context, Result};
use quinn::{Endpoint, ServerConfig};
use rustls::{
    pki_types::CertificateDer,
    server::WebPkiClientVerifier,
    RootCertStore,
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, Semaphore};

const MAX_FRAME_BYTES: usize = 16 * 1024;
const MAX_STREAMS_PER_CONNECTION: u32 = 16;
const MAX_CONNECTIONS_PER_ENDPOINT: usize = 128;

pub async fn start_uqos_quic_receiver(
    bind_address: SocketAddr,
    server_cert_path: impl AsRef<Path>,
    server_key_path: impl AsRef<Path>,
    client_ca_path: impl AsRef<Path>,
    registry: Arc<NodeRegistry>,
    telemetry_tx: broadcast::Sender<String>,
) -> Result<()> {
    let cert_chain: Vec<CertificateDer<'static>> = load_certificates(server_cert_path)?;
    let private_key = load_private_key(server_key_path)?;
    let client_ca_certs = load_certificates(client_ca_path)?;

    let mut roots = RootCertStore::empty();
    for cert in client_ca_certs {
        roots.add(cert).context("failed to add client CA certificate")?;
    }
    let crypto_provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no rustls crypto provider is installed"))?;
    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&crypto_provider),
    )
    .build()
    .context("failed to configure mandatory client-certificate verification")?;

    let mut tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3 for QUIC")?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, private_key)
        .context("invalid server certificate or private key")?;
    tls_config.alpn_protocols = vec![b"01101983".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .context("failed to adapt rustls configuration for QUIC")?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let transport = Arc::get_mut(&mut server_config.transport)
        .expect("new QUIC server config has unique transport ownership");
    transport.max_concurrent_uni_streams(MAX_STREAMS_PER_CONNECTION.into());
    transport.max_concurrent_bidi_streams(MAX_STREAMS_PER_CONNECTION.into());
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60))
            .context("invalid QUIC idle timeout")?,
    ));

    let endpoint = Endpoint::server(server_config, bind_address)
        .with_context(|| format!("failed to bind QUIC endpoint at {bind_address}"))?;
    log::info!("CLIOM authenticated QUIC receiver listening on {bind_address} (UDP)");
    let connection_slots = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_ENDPOINT));

    while let Some(incoming) = endpoint.accept().await {
        let permit = match Arc::clone(&connection_slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                incoming.refuse();
                continue;
            }
        };
        let registry = Arc::clone(&registry);
        let telemetry_tx = telemetry_tx.clone();
        tokio::spawn(async move {
            let _connection_permit = permit;
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(error) => {
                    publish_event(
                        &telemetry_tx,
                        rejected_event("unknown".into(), format!("QUIC handshake rejected: {error}")),
                    );
                    return;
                }
            };

            let peer_certificate_fingerprint = match peer_certificate_fingerprint(&connection) {
                Ok(fingerprint) => fingerprint,
                Err(error) => {
                    publish_event(&telemetry_tx, rejected_event(
                        connection.remote_address().to_string(),
                        format!("mTLS peer identity unavailable: {error}"),
                    ));
                    connection.close(0_u32.into(), b"missing client certificate identity");
                    return;
                }
            };
            let remote_address = connection.remote_address().to_string();
            log::info!("Authenticated CLIOM node connected from {remote_address}");
            publish_event(
                &telemetry_tx,
                TelemetryEvent {
                    status: "connected".into(),
                    received_at_unix_ms: unix_time_ms().unwrap_or_default(),
                    node_id: None,
                    sequence: None,
                    remote_address: remote_address.clone(),
                    frequency_tag: None,
                    message: "Mutual TLS handshake accepted".into(),
                },
            );

            loop {
                tokio::select! {
                    result = connection.accept_uni() => {
                        match result {
                            Ok(stream) => {
                                let registry = Arc::clone(&registry);
                                let tx = telemetry_tx.clone();
                                let remote = remote_address.clone();
                                let fingerprint = peer_certificate_fingerprint.clone();
                                tokio::spawn(async move {
                                    let (event, _) = verify_stream(stream, registry, remote, fingerprint).await;
                                    publish_event(&tx, event);
                                });
                            }
                            Err(_) => break,
                        }
                    }
                    result = connection.accept_bi() => {
                        match result {
                            Ok((send, stream)) => {
                                let registry = Arc::clone(&registry);
                                let tx = telemetry_tx.clone();
                                let remote = remote_address.clone();
                                let fingerprint = peer_certificate_fingerprint.clone();
                                tokio::spawn(async move {
                                    process_bi_stream(send, stream, registry, tx, remote, fingerprint).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }

            log::info!("CLIOM QUIC connection closed: {remote_address}");
        });
    }

    Ok(())
}

async fn verify_stream(
    mut stream: quinn::RecvStream,
    registry: Arc<NodeRegistry>,
    remote_address: String,
    certificate_fingerprint: String,
) -> (TelemetryEvent, bool) {
    let bytes = match stream.read_to_end(MAX_FRAME_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                rejected_event(
                    remote_address,
                    format!("stream rejected or exceeded {MAX_FRAME_BYTES}-byte limit: {error}"),
                ),
                false,
            );
        }
    };

    let envelope: TelemetryEnvelope = match serde_json::from_slice(&bytes) {
        Ok(envelope) => envelope,
        Err(error) => {
            return (
                rejected_event(remote_address, format!("invalid telemetry envelope: {error}")),
                false,
            );
        }
    };

    match registry.verify_and_record_with_certificate(&envelope, &certificate_fingerprint).await {
        Ok(()) => (
            TelemetryEvent {
                status: "verified".into(),
                received_at_unix_ms: unix_time_ms().unwrap_or_default(),
                node_id: Some(envelope.node_id),
                sequence: Some(envelope.sequence),
                remote_address,
                frequency_tag: envelope.frequency_tag,
                message: envelope.message,
            },
            true,
        ),
        Err(error) => (
            rejected_event(remote_address, format!("ONTOPOLICE policy rejection: {error}")),
            false,
        ),
    }
}

async fn process_bi_stream(
    mut send: quinn::SendStream,
    receive: quinn::RecvStream,
    registry: Arc<NodeRegistry>,
    telemetry_tx: broadcast::Sender<String>,
    remote_address: String,
    certificate_fingerprint: String,
) {
    let (event, accepted) = verify_stream(receive, registry, remote_address, certificate_fingerprint).await;
    let acknowledgement = TelemetryAck {
        accepted,
        message: if accepted {
            "telemetry accepted and authenticated".into()
        } else {
            event.message.clone()
        },
    };
    publish_event(&telemetry_tx, event);

    if let Ok(bytes) = serde_json::to_vec(&acknowledgement) {
        let _ = send.write_all(&bytes).await;
        let _ = send.finish();
    }
}

fn rejected_event(remote_address: String, message: String) -> TelemetryEvent {
    TelemetryEvent {
        status: "rejected".into(),
        received_at_unix_ms: unix_time_ms().unwrap_or_default(),
        node_id: None,
        sequence: None,
        remote_address,
        frequency_tag: None,
        message,
    }
}

fn publish_event(tx: &broadcast::Sender<String>, event: TelemetryEvent) {
    if let Ok(json) = serde_json::to_string(&event) {
        let _ = tx.send(json);
    }
}

fn peer_certificate_fingerprint(connection: &quinn::Connection) -> Result<String> {
    let identity = connection.peer_identity()
        .ok_or_else(|| anyhow::anyhow!("QUIC connection has no peer certificate identity"))?;
    let certificates = identity.downcast_ref::<Vec<CertificateDer<'static>>>()
        .ok_or_else(|| anyhow::anyhow!("unexpected rustls peer identity representation"))?;
    let leaf = certificates.first()
        .ok_or_else(|| anyhow::anyhow!("peer certificate chain is empty"))?;
    Ok(hex::encode(Sha256::digest(leaf.as_ref())))
}

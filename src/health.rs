use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;
use smallvec::smallvec;
use std::borrow::Cow;
use std::sync::Arc;

use crate::api::LogTracker;
use crate::websocket::AppState;
use crate::models::{
    CertificateData, CertificateMessage, ChainCert, Extensions, LeafCert, Source, Subject,
};

pub struct HealthState {
    pub log_tracker: Arc<LogTracker>,
    pub streams: Arc<AppState>,
    pub started_at: std::time::Instant,
}

#[derive(Serialize)]
pub struct DeepHealthResponse {
    status: &'static str,
    logs_healthy: usize,
    logs_degraded: usize,
    logs_unhealthy: usize,
    logs_total: usize,
    active_connections: u64,
    uptime_secs: u64,
}

pub async fn health() -> &'static str {
    "OK"
}

pub async fn deep_health(
    State(state): State<Arc<HealthState>>,
) -> (StatusCode, Json<DeepHealthResponse>) {
    let (healthy, degraded, unhealthy) = state.log_tracker.count_by_status();
    let total = healthy + degraded + unhealthy;
    let connections = state.streams.open_streams();
    let uptime = state.started_at.elapsed().as_secs();

    let status = if unhealthy > total / 2 {
        "unhealthy"
    } else if degraded > 0 || unhealthy > 0 {
        "degraded"
    } else {
        "healthy"
    };

    let code = if status == "unhealthy" {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };

    (
        code,
        Json(DeepHealthResponse {
            status,
            logs_healthy: healthy,
            logs_degraded: degraded,
            logs_unhealthy: unhealthy,
            logs_total: total,
            active_connections: connections,
            uptime_secs: uptime,
        }),
    )
}

/// Returns an example certificate JSON for API documentation.
pub async fn example_json() -> Json<CertificateMessage> {
    let mut subject = Subject {
        cn: Some("example.com".to_string()),
        o: Some("Example Organization".to_string()),
        c: Some("US".to_string()),
        ..Default::default()
    };
    subject.build_aggregated();

    let mut issuer = Subject {
        cn: Some("Example CA".to_string()),
        o: Some("Example Certificate Authority".to_string()),
        c: Some("US".to_string()),
        ..Default::default()
    };
    issuer.build_aggregated();

    let mut chain_issuer = Subject {
        cn: Some("Root CA".to_string()),
        o: Some("Example Root Authority".to_string()),
        ..Default::default()
    };
    chain_issuer.build_aggregated();

    let extensions = Extensions {
        key_usage: Some("Digital Signature, Key Encipherment".to_string()),
        extended_key_usage: Some("serverAuth, clientAuth".to_string()),
        basic_constraints: Some("CA:FALSE".to_string()),
        subject_alt_name: Some(
            "DNS:example.com, DNS:www.example.com, DNS:*.example.com".to_string(),
        ),
        ..Default::default()
    };

    let chain_extensions = Extensions {
        key_usage: Some("Certificate Signing, CRL Signing".to_string()),
        basic_constraints: Some("CA:TRUE".to_string()),
        ..Default::default()
    };

    let example = CertificateMessage {
        message_type: Cow::Borrowed("certificate_update"),
        data: CertificateData {
            verification: Default::default(),
            update_type: Cow::Borrowed("X509LogEntry"),
            leaf_cert: Arc::new(LeafCert {
                subject: subject.clone(),
                issuer: issuer.clone(),
                serial_number: "0123456789ABCDEF".to_string(),
                not_before: 1704067200,
                not_after: 1735689600,
                fingerprint: Arc::from("AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01"),
                sha1: "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01".to_string(),
                sha256: "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89".to_string(),
                sha256_raw: [0u8; 32],
                signature_algorithm: Cow::Borrowed("sha256, rsa"),
                is_ca: false,
                all_domains: smallvec![
                    "example.com".to_string(),
                    "www.example.com".to_string(),
                    "*.example.com".to_string(),
                ],
                as_der: Some("BASE64_ENCODED_DER_DATA".to_string()),
                extensions,
            }),
            chain: Some(vec![Arc::new(ChainCert {
                subject: issuer,
                issuer: chain_issuer,
                serial_number: "00112233445566".to_string(),
                not_before: 1672531200,
                not_after: 1767225600,
                fingerprint: Arc::from("11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44"),
                sha1: "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44".to_string(),
                sha256: "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00".to_string(),
                signature_algorithm: Cow::Borrowed("sha256, rsa"),
                is_ca: true,
                as_der: None,
                extensions: chain_extensions,
            })]),
            cert_index: 123456789,
            cert_link: "https://ct.googleapis.com/logs/us1/argon2025h2/ct/v1/get-entries?start=123456789&end=123456789".to_string(),
            seen: 1704067200.123,
            submission_timestamp: 1704000000.0,
            source: Arc::new(Source {
                log_id: Some(Arc::from("example-log-id")),
                operator: Arc::from("Example Operator"),
                log_type: "static_ct",
                name: Arc::from("Google 'Argon2024' log"),
                url: Arc::from("https://ct.googleapis.com/logs/argon2024"),
            }),
        },
    };

    Json(example)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::watcher::LogHealth;

    fn streams() -> Arc<AppState> {
        let (tx, _) = tokio::sync::broadcast::channel(1);
        Arc::new(AppState {
            connections: Default::default(),
            limiter: crate::middleware::ConnectionLimiter::new(Default::default(), None),
            streams: Default::default(),
            stats: Default::default(),
            filters: crate::filter::FilterHub::new(tx.clone()),
            deflate: crate::deflate::DeflateHub::new(tx.clone(), 1),
            shutdown: Default::default(),
            resume: None,
            tx,
        })
    }

    /// `/health/deep` with `dead` of `total` logs unable to answer.
    async fn deep_health_with(dead: usize, total: usize) -> (StatusCode, &'static str) {
        let tracker = LogTracker::new();
        for i in 0..total {
            let url = format!("https://log{i}.example");
            tracker.register(format!("log {i}"), url.clone(), "op".to_string());
            let health = Arc::new(LogHealth::new());
            if i < dead {
                health.record_failure(1);
            }
            tracker.attach_health(&url, health, std::time::Duration::from_secs(1));
        }
        let state = Arc::new(HealthState {
            log_tracker: Arc::new(tracker),
            streams: streams(),
            started_at: std::time::Instant::now(),
        });
        let (code, body) = deep_health(State(state)).await;
        (code, body.status)
    }

    #[tokio::test]
    async fn deep_health_fails_only_when_most_logs_are_dead() {
        assert_eq!(deep_health_with(0, 5).await, (StatusCode::OK, "healthy"));
        assert_eq!(deep_health_with(1, 5).await, (StatusCode::OK, "degraded"));
        assert_eq!(deep_health_with(2, 5).await, (StatusCode::OK, "degraded"));
        let dead = (StatusCode::SERVICE_UNAVAILABLE, "unhealthy");
        assert_eq!(deep_health_with(3, 5).await, dead);
        assert_eq!(deep_health_with(1, 1).await, dead);
    }
}

//! Conformance harness consumer: service contoh menyusun pomace persis
//! seperti consumer sungguhan — `boot()` (telemetry + health) + registry
//! fail-closed + auth JWT (JWKS mock lokal, tanpa network) + `Envelope`.
//!
//! Kunci RSA di file ini KUNCI UJI sekali pakai (dibangkitkan khusus test),
//! bukan secret: pasangan publiknya dipasang sebagai JWKS mock, token uji
//! ditandatangani dengannya di memori. Tidak ada panggilan network —
//! `AuthState` dibangun langsung, bukan lewat `from_config`.

use std::sync::{Arc, RwLock};

use axum::{
    Extension, Router,
    body::Body,
    http::{Method, Request, StatusCode},
    routing::get,
};
use http_body_util::BodyExt;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pomace::auth::{AuthState, AuthenticatedUser};
use pomace::registry::{Registry, RouteDef};
use pomace::{Boot, Envelope};
use serde_json::json;
use tower::ServiceExt;

const TEST_KID: &str = "consumer-test-kid";

/// Private key RSA 2048-bit sekali pakai untuk test ini saja (PKCS#1 PEM — format yang diterima `EncodingKey::from_rsa_pem`).
const TEST_PRIVATE_KEY_PEM: &str = r"-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAzf5bkdAQbHgbjGT1gKpd63ZjJMSvQAkGG4vxw1rAKxMuRIpH
WFi+3ieR7zc80RKRYJrQXF/YHZRl3jh3ldetpMq5vTA9MCjf1XNDpVBzkI+Ka0o0
jZv0WshxPKbexc6pnN7Z1RUUu+HKs5aONTABfU5LkAuj7o2cMv3QQxqHG3509CO+
WTAt+Jk12Rh8hTLxLOo5XW9iWQyKLvd/43M7U3enn/ZVKE1fd0AvIMrsEEL7EZjE
4i0/7KP8vOqN8qr3hQMk2YFBDrmb4ZEkPR7/9UEzpN47gKT6A2W8zDOzY3cjjjO4
C/Qd1tY+isjyVTWg3xR4iNWT0XX1NxleH+1uNwIDAQABAoIBACeenYQdDZufOkU1
gdaebfQE0CrZPY/GbItNzlExmjZuuP5rzi8a2pMl7zagXC0mMhnvjNXHhWyjBzjH
iZCja/1/FFxj89DYe7y1L7STFbcfNJNQMW1vKn9vgAAXZE+NYSgP4LvQEy3TzsXd
1jo6on60WWo6IuyWBg30rWLKrmPGBQCeqGWJAWCT/e0w1q4V6HbbJSG1mHN4tnMg
KI5fwXhm//3o26qxWNKJA93Wr7j3YKKfmaHw9F/yv/WH8qdK1J7Ehgc6ACPOe7pm
Zfm/IHaqNtTRx9/WlxsVdMuJ3Po3v17pyu7Und1ScN1Hk0oMXZE2fWdWtUwdrn2C
mnnTH0ECgYEA/LnIQFrOz0AejcgZJMKwipTnZNF96Mhr02LfHhW2I+zWjTRa2CUS
EyuJd54CfdvbKdxQTT0pII869KuATqUGfWSrE9nQaIztbhQkAccwvkPRJyfCavCg
W5r3rM2ZiatVdH2CrD3FGT9yZQC6bDZtzefa9Tj5ZaqGicxlJhSmKZcCgYEA0KmU
HUv0P9amwh6hO07QqXo5oBHzQkLW5rCqSo8T6tGMey0ZHE7x3nw3RGZwqYPk/f2H
a9qpX6qakWowdpnVYkVdeQyGmECCsErvkwMuNOcFO0fn6PtyAaA/wm7b9HdkCwND
hUiY+nAa/wQL30QOKdE5gBtG2kcgRY5ivOZDNGECgYEAl0C9V77BXYp7ftGOMtEO
hbI+lrlGiOZCmj3nWQMXgoLBmbsGz6vIGI8K8/sudJL7pR8FNGTxU1pFp59o6Cie
LLfuJ7BJqfkGNMZ7ElFbm9PMvoluM0CWSJ0DtHlMdfeD6ncfmORTLRwq48Y+zHr6
1qv4AKG7qZwYbypUMylSlTsCgYBKBn8nTZTfOPV8FIW6lqFsHpJm+TdFoJTAzpf7
T3sPaTvfTwaDhnZEKekpePYrDUGl4dWzK6W+7LVdNUDwMm8DJ/ybPxhY1zoF9O+9
RfmUhwjSGRZrDxlI/mLgRZf+yIRTa9r+Y9zxq+fH5NWZZXlo2HL/wa2HLoiCZJse
zMm2wQKBgQCwFDOZ/ckYP2hAu9WDPC6Z6tIMLSO330OaNqhPD7xs2baXw0L04/Si
JFBGfiJM79ZFKhZr1mn3htBmx6NXzjtoSOfKDPafR0dtoMMr0eBoehfDGyEDDCs7
5w4nqp8dBWbS5V+0FrhVjtTd85pQzVMR8vb1ZZeudlxf8y1yDxJ/cQ==
-----END RSA PRIVATE KEY-----
";

/// Modulus publik pasangan kunci uji di atas (base64url tanpa padding).
const TEST_RSA_N: &str = "zf5bkdAQbHgbjGT1gKpd63ZjJMSvQAkGG4vxw1rAKxMuRIpHWFi-3ieR7zc80RKRYJrQXF_YHZRl3jh3ldetpMq5vTA9MCjf1XNDpVBzkI-Ka0o0jZv0WshxPKbexc6pnN7Z1RUUu-HKs5aONTABfU5LkAuj7o2cMv3QQxqHG3509CO-WTAt-Jk12Rh8hTLxLOo5XW9iWQyKLvd_43M7U3enn_ZVKE1fd0AvIMrsEEL7EZjE4i0_7KP8vOqN8qr3hQMk2YFBDrmb4ZEkPR7_9UEzpN47gKT6A2W8zDOzY3cjjjO4C_Qd1tY-isjyVTWg3xR4iNWT0XX1NxleH-1uNw";
const TEST_RSA_E: &str = "AQAB";

fn auth_state() -> Arc<AuthState> {
    let jwks_json = format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"{TEST_KID}","use":"sig","alg":"RS256","n":"{TEST_RSA_N}","e":"{TEST_RSA_E}"}}]}}"#
    );
    let jwks: JwkSet = serde_json::from_str(&jwks_json).expect("JWKS mock harus valid");
    Arc::new(AuthState {
        jwks: RwLock::new(jwks),
        // Sengaja kosong: test tidak boleh menyentuh network. Token tanpa
        // kid ditolak sebelum lookup; token dengan kid uji ketemu di cache.
        jwks_url: String::new(),
        issuer: None,
        // Audience di-set eksplisit: token uji membawa aud ini dan nilainya
        // dicek (jalur terkonfigurasi, kontrak AGENTS §2).
        audience: Some("consumer-test".to_string()),
        mutating_roles: vec!["admin".to_string()],
    })
}

/// Tandatangani token uji. `role` sengaja `Value` supaya test bisa mengirim
/// bentuk string maupun array apa adanya, seperti dua provider IAM.
fn sign_token(kid: Option<&str>, role: serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(str::to_string);
    let claims = json!({
        "sub": "u-consumer",
        "email": "uji@example.com",
        "role": role,
        "scope": ["ping:read"],
        "aud": "consumer-test",
        "exp": 4102444800u64,
    });
    let key = EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY_PEM.as_bytes())
        .expect("kunci uji harus bisa dipakai menandatangani");
    encode(&header, &claims, &key).expect("token uji harus bisa ditandatangani")
}

async fn ping(user: AuthenticatedUser) -> String {
    user.0.role.join(",")
}

/// App consumer persis pola `AGENTS.md` §4: health dari `boot()` di luar
/// registry/auth; registry + JWT membungkus route API. `/api/fulan` sengaja
/// ada di router tetapi TIDAK didaftarkan di registry (test a).
fn consumer_app() -> Router {
    let registry = Arc::new(Registry::new(vec![RouteDef::protected(
        Method::GET,
        "/api/ping",
        "ping:read",
    )]));
    pomace::boot(Boot::new("consumer-test")).merge(
        Router::new()
            .route("/api/ping", get(ping))
            .route("/api/fulan", get(|| async { "fulan" }))
            .route_layer(axum::middleware::from_fn(pomace::registry::enforce))
            .layer(axum::middleware::from_fn(pomace::auth::jwt_middleware))
            .layer(Extension(auth_state()))
            .layer(Extension(registry)),
    )
}

async fn hit(app: Router, path: &str, token: Option<&str>) -> (StatusCode, String) {
    let mut builder = Request::builder().method(Method::GET).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .oneshot(builder.body(Body::empty()).expect("request uji valid"))
        .await
        .expect("router harus menjawab");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body harus bisa dibaca")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// (a) Route yang ada di router tetapi tidak terdaftar di registry =
/// tertutup (500 fail-closed), walau token valid.
#[tokio::test]
async fn route_tak_terdaftar_di_registry_tertutup() {
    let token = sign_token(Some(TEST_KID), json!(["admin"]));
    let (status, _) = hit(consumer_app(), "/api/fulan", Some(&token)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// (b) Token tanpa `kid` di header ditolak 401 di middleware.
#[tokio::test]
async fn token_tanpa_kid_ditolak_401() {
    let token = sign_token(None, json!(["admin"]));
    let (status, _) = hit(consumer_app(), "/api/ping", Some(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Tanpa header Authorization sama sekali juga 401.
    let (status, _) = hit(consumer_app(), "/api/ping", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// (c) Claim `role` bentuk string (Mangosteen) dan array (sanca) sama-sama
/// diterima middleware dan ternormalisasi ke daftar role yang sama-sama
/// terlihat handler lewat `AuthenticatedUser`.
#[tokio::test]
async fn role_string_dan_array_dua_duanya_diterima() {
    let token_string = sign_token(Some(TEST_KID), json!("admin"));
    let (status, body) = hit(consumer_app(), "/api/ping", Some(&token_string)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin");

    let token_array = sign_token(Some(TEST_KID), json!(["admin", "editor"]));
    let (status, body) = hit(consumer_app(), "/api/ping", Some(&token_array)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin,editor");
}

/// (d) `/readyz` fail-closed (503) sampai `health::set_ready` dipanggil;
/// `/healthz` selalu 200. Test ini satu-satunya yang memanggil `set_ready`
/// di binary ini, jadi urutan di dalam test cukup tanpa urutan antar-test.
#[tokio::test]
async fn readyz_fail_closed_sampai_set_ready() {
    let (status, _) = hit(consumer_app(), "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = hit(consumer_app(), "/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    pomace::health::set_ready();

    let (status, body) = hit(consumer_app(), "/readyz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ready"));
}

/// `Envelope` dari crate root (re-export #6): bentuk wire kontrak v0 +
/// header dedupe, dibangun consumer tanpa menyentuh crate `uuid`/`time`.
#[test]
fn envelope_dari_consumer() {
    let event = Envelope::new("consumer-test", json!({ "sku": "apel-1" }));
    assert_eq!(event.producer, "consumer-test");
    assert_eq!(event.event_id.get_version_num(), 7);

    let (name, msg_id) = event.msg_id_header();
    assert_eq!(name, "Nats-Msg-Id");
    assert_eq!(msg_id, event.event_id.to_string());
    assert_eq!(pomace::msg_id_header(event.event_id), (name, msg_id));

    let value = serde_json::to_value(&event).expect("envelope harus ter-serialize");
    assert_eq!(value["data"]["sku"], json!("apel-1"));
    assert!(value["occurred_at"].is_string());
}

/// Default `Boot` #7: tanpa opt-in tidak ada header `x-request-id`;
/// dengan `.request_id(true)` header dibuat dan dipropagasi ke response.
#[tokio::test]
async fn request_id_default_mati_bisa_dinyalakan() {
    async fn request_id_header(app: Router) -> Option<String> {
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("request uji valid"),
            )
            .await
            .expect("router harus menjawab");
        response
            .headers()
            .get("x-request-id")
            .map(|v| v.to_str().expect("header ascii").to_string())
    }

    let app_mati = pomace::boot(Boot::new("consumer-test"));
    assert_eq!(request_id_header(app_mati).await, None);

    let app_nyala = pomace::boot(Boot::new("consumer-test").request_id(true));
    let generated = request_id_header(app_nyala)
        .await
        .expect("header harus dibuat");
    assert!(!generated.is_empty());
}

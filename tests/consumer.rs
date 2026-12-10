//! Conformance harness consumer: service contoh menyusun pomace persis
//! seperti consumer sungguhan — `boot()` (telemetry + health) + registry
//! fail-closed + auth JWT + `Envelope`.
//!
//! Kunci RSA di file ini KUNCI UJI sekali pakai (dibangkitkan khusus test),
//! bukan secret: pasangan publiknya dipasang sebagai JWKS mock, token uji
//! ditandatangani dengannya di memori. Satu test sengaja membangun
//! `AuthState` lewat `from_config` + stub JWKS HTTP di `127.0.0.1:0` (port
//! ephemeral, loopback saja) supaya `fetch_jwks` dan refresh `kid` ikut
//! teruji. Tidak ada network keluar dan tidak ada kredensial.

use std::sync::{Arc, RwLock};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode},
    routing::{get, post},
};
use http_body_util::BodyExt;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pomace::auth::{AuthConfig, AuthState, AuthenticatedUser};
use pomace::registry::{Registry, RouteDef};
use pomace::{Boot, Envelope};
use serde_json::{Value, json};
use tower::ServiceExt;

const TEST_KID: &str = "consumer-test-kid";
const TEST_AUD: &str = "consumer-test";
/// 2100 — token uji tidak kedaluwarsa selama test.
const EXP_JAUH: u64 = 4_102_444_800;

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

/// JWKS mock berisi satu kunci uji per `kid` yang disebutkan.
fn jwks_json(kids: &[&str]) -> String {
    let keys = kids
        .iter()
        .map(|kid| {
            format!(
                r#"{{"kty":"RSA","kid":"{kid}","use":"sig","alg":"RS256","n":"{TEST_RSA_N}","e":"{TEST_RSA_E}"}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"keys":[{keys}]}}"#)
}

/// `AuthState` dengan issuer/audience bebas — jalur cepat (cache JWKS diisi
/// langsung, `jwks_url` kosong supaya test yang tidak butuh HTTP tidak bisa
/// menyentuh network).
fn state_with(issuer: Option<&str>, audience: Option<&str>) -> Arc<AuthState> {
    let jwks: JwkSet =
        serde_json::from_str(&jwks_json(&[TEST_KID])).expect("JWKS mock harus valid");
    Arc::new(AuthState {
        jwks: RwLock::new(jwks),
        jwks_url: String::new(),
        issuer: issuer.map(str::to_string),
        // Audience ter-set = jalur terkonfigurasi (kontrak AGENTS §2);
        // test aud-bebas memakai state_with(None, None).
        audience: audience.map(str::to_string),
        mutating_roles: vec!["admin".to_string()],
    })
}

fn auth_state() -> Arc<AuthState> {
    state_with(None, Some(TEST_AUD))
}

/// Tandatangani token dengan klaim bebas — bentuk `role` sengaja `Value`
/// supaya test bisa mengirim string maupun array apa adanya, seperti dua
/// provider IAM.
fn sign_claims(kid: Option<&str>, claims: Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(str::to_string);
    let key = EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY_PEM.as_bytes())
        .expect("kunci uji harus bisa dipakai menandatangani");
    encode(&header, &claims, &key).expect("token uji harus bisa ditandatangani")
}

/// Klaim baku test: role + scope, `aud` = [TEST_AUD].
fn claims(role: Value, scope: Value) -> Value {
    json!({
        "sub": "u-consumer",
        "email": "uji@example.com",
        "role": role,
        "scope": scope,
        "aud": TEST_AUD,
        "exp": EXP_JAUH,
    })
}

/// Tandatangani token baku (scope `ping:read`, aud test).
fn sign_token(kid: Option<&str>, role: serde_json::Value) -> String {
    sign_claims(kid, claims(role, json!(["ping:read"])))
}

async fn ping(user: AuthenticatedUser) -> String {
    user.0.role.join(",")
}

async fn create_thing() -> StatusCode {
    StatusCode::CREATED
}

/// App consumer persis pola `AGENTS.md` §4, dengan `AuthState` dan `Boot`
/// yang bisa disuntik. Health dari `boot()` di luar registry/auth; registry
/// dan JWT membungkus route API. `/api/fulan` sengaja ada di router tetapi
/// tidak didaftarkan di registry (test a). `/api/things` route mutasi untuk
/// uji gate role (403) dan gate scope (403).
fn app_with_boot(state: Arc<AuthState>, boot: Boot) -> Router {
    let registry = Arc::new(Registry::new(vec![
        RouteDef::protected(Method::GET, "/api/ping", "ping:read"),
        RouteDef::protected(Method::POST, "/api/things", "thing:write"),
    ]));
    pomace::boot(boot).merge(
        Router::new()
            .route("/api/ping", get(ping))
            .route("/api/things", post(create_thing))
            .route("/api/fulan", get(|| async { "fulan" }))
            .route_layer(axum::middleware::from_fn(pomace::registry::enforce))
            .layer(axum::middleware::from_fn(pomace::auth::jwt_middleware))
            .layer(Extension(state))
            .layer(Extension(registry)),
    )
}

fn consumer_app_with(state: Arc<AuthState>) -> Router {
    app_with_boot(state, Boot::new("consumer-test"))
}

fn consumer_app() -> Router {
    consumer_app_with(auth_state())
}

/// Panggil app dengan request bebas + header mana pun; kembalikan status,
/// header, dan body teks.
async fn hit_full(
    app: Router,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .oneshot(builder.body(Body::empty()).expect("request uji valid"))
        .await
        .expect("router harus menjawab");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body harus bisa dibaca")
        .to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn hit(app: Router, path: &str, token: Option<&str>) -> (StatusCode, String) {
    let (status, _, body) = hit_full(app, Method::GET, path, token).await;
    (status, body)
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

// ---------------------------------------------------------------------------
// refs #12 — `aud`/`iss` `None` = nilai bebas, bukan tolak semua (kontrak §2)
// ---------------------------------------------------------------------------

/// (a) `jwt_audience: None` → token dengan nilai `aud` BEBAS lolos (200).
/// Sebelum fix #12, semua token kena `InvalidAudience` di konfigurasi ini.
#[tokio::test]
async fn audience_kosong_nilai_aud_bebas_lolos() {
    let app = consumer_app_with(state_with(None, None));

    let token = sign_claims(
        Some(TEST_KID),
        json!({
            "sub": "u-bebas",
            "role": ["admin"],
            "scope": ["ping:read"],
            "aud": "app-lain-sekali",
            "exp": EXP_JAUH,
        }),
    );
    let (status, body) = hit(app, "/api/ping", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin");
}

/// (b) `jwt_audience` diset A, token `aud` B → 401 (nilai tetap dicek).
#[tokio::test]
async fn audience_diset_nilai_beda_ditolak_401() {
    let app = consumer_app(); // audience = Some(TEST_AUD)

    let token = sign_claims(
        Some(TEST_KID),
        json!({
            "sub": "u-lintas",
            "role": ["admin"],
            "scope": ["ping:read"],
            "aud": "aud-lain",
            "exp": EXP_JAUH,
        }),
    );
    let (status, _) = hit(app.clone(), "/api/ping", Some(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Kontrol: aud yang sama dengan konfigurasi tetap lolos.
    let cocok = sign_token(Some(TEST_KID), json!(["admin"]));
    let (status, _) = hit(app, "/api/ping", Some(&cocok)).await;
    assert_eq!(status, StatusCode::OK);
}

/// (c) Token TANPA klaim `aud` → 401, baik saat audience bebas maupun ter-set:
/// nilai bebas tidak membuat klaim `aud` jadi opsional (fail-closed).
#[tokio::test]
async fn token_tanpa_aud_tetap_ditolak_401() {
    async fn tanpa_aud(aud: Option<&str>) {
        let mut claims = claims(json!(["admin"]), json!(["ping:read"]));
        claims.as_object_mut().expect("objek").remove("aud");
        let token = sign_claims(Some(TEST_KID), claims);
        let app = consumer_app_with(state_with(None, aud));
        let (status, _) = hit(app, "/api/ping", Some(&token)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "aud hilang harus 401 (audience {:?})",
            aud
        );
    }

    tanpa_aud(None).await;
    tanpa_aud(Some(TEST_AUD)).await;
}

/// (d1) `jwt_issuer: None` → token dengan `iss` apa pun lolos, dan token
/// tanpa `iss` juga lolos (issuer memang tidak diperiksa).
#[tokio::test]
async fn issuer_kosong_iss_bebas_lolos() {
    let app = consumer_app_with(state_with(None, None));

    let token_iss_asing = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c["iss"] = json!("iam-tetangga");
        sign_claims(Some(TEST_KID), c)
    };
    let (status, _) = hit(app.clone(), "/api/ping", Some(&token_iss_asing)).await;
    assert_eq!(status, StatusCode::OK);

    let token_tanpa_iss = sign_claims(
        Some(TEST_KID),
        claims(json!(["admin"]), json!(["ping:read"])),
    );
    let (status, _) = hit(app, "/api/ping", Some(&token_tanpa_iss)).await;
    assert_eq!(status, StatusCode::OK);
}

/// (d2) `jwt_issuer` diset → `iss` WAJIB ada dan harus cocok. Token tanpa
/// `iss` ditolak juga (fail-closed — perilaku default jsonwebtoken yang
/// membiarkan `iss` hilang sengaja ditambal di `validation_for`).
#[tokio::test]
async fn issuer_diset_iss_wajib_dan_harus_cocok() {
    let cocok = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c["iss"] = json!("iam-rumman");
        sign_claims(Some(TEST_KID), c)
    };
    let salah = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c["iss"] = json!("iam-palsu");
        sign_claims(Some(TEST_KID), c)
    };
    let absen = sign_claims(
        Some(TEST_KID),
        claims(json!(["admin"]), json!(["ping:read"])),
    );

    let state = state_with(Some("iam-rumman"), Some(TEST_AUD));
    let app = consumer_app_with(state.clone());
    let (status, body) = hit(app.clone(), "/api/ping", Some(&cocok)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin");

    let (status, _) = hit(app.clone(), "/api/ping", Some(&salah)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = hit(app, "/api/ping", Some(&absen)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "iss dikonfigurasi tapi token tanpa iss harus 401"
    );
}

/// `exp` dan `sub` tetap wajib bahkan saat audience+issuer bebas penuh:
/// token kedaluwarsa, tanpa `exp`, atau tanpa `sub` semuanya 401.
#[tokio::test]
async fn exp_dan_sub_tetap_wajib_saat_aud_iss_bebas() {
    let app = consumer_app_with(state_with(None, None));

    let kedaluwarsa = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c["exp"] = json!(1u64);
        sign_claims(Some(TEST_KID), c)
    };
    let (status, _) = hit(app.clone(), "/api/ping", Some(&kedaluwarsa)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let tanpa_exp = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c.as_object_mut().expect("objek").remove("exp");
        sign_claims(Some(TEST_KID), c)
    };
    let (status, _) = hit(app.clone(), "/api/ping", Some(&tanpa_exp)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let tanpa_sub = {
        let mut c = claims(json!(["admin"]), json!(["ping:read"]));
        c.as_object_mut().expect("objek").remove("sub");
        sign_claims(Some(TEST_KID), c)
    };
    let (status, _) = hit(app, "/api/ping", Some(&tanpa_sub)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// refs #11 — celah conformance dari `fase1-fallback`: 403 role/scope,
// request_id di app penuh, dan jalur from_config + JWKS HTTP sungguhan
// ---------------------------------------------------------------------------

/// Gate role (mutating + role bukan `MUTATING_ROLES`) → 403; gate scope
/// (permission route tidak ada di klaim `scope`) → 403; keduanya lolos hanya
/// kalau role dan scope benar.
#[tokio::test]
async fn role_salah_403_dan_scope_kurang_403() {
    let app = consumer_app(); // mutating_roles = ["admin"], aud ter-set

    // POST dengan role valid scope valid tapi role `staff` bukan role mutasi
    // → 403, meskipun scope-nya sudah `thing:write`.
    let role_salah = sign_claims(
        Some(TEST_KID),
        claims(json!("staff"), json!(["thing:write"])),
    );
    let (status, _, _) =
        hit_full(app.clone(), Method::POST, "/api/things", Some(&role_salah)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Role boleh mutasi, scope tidak memuat permission route → 403 dari
    // registry::enforce.
    let scope_kurang = sign_claims(
        Some(TEST_KID),
        claims(json!(["admin"]), json!(["ping:read"])),
    );
    let (status, _, _) = hit_full(
        app.clone(),
        Method::POST,
        "/api/things",
        Some(&scope_kurang),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Route BACA juga kena gate scope: role apa pun boleh, scope kurang → 403.
    let baca_scope_kurang = sign_claims(Some(TEST_KID), claims(json!("staff"), json!([])));
    let (status, _, _) = hit_full(
        app.clone(),
        Method::GET,
        "/api/ping",
        Some(&baca_scope_kurang),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Kontrol positif: role + scope benar → 201 (bukan 403).
    let ok = sign_claims(
        Some(TEST_KID),
        claims(json!(["admin"]), json!(["thing:write"])),
    );
    let (status, _, _) = hit_full(app, Method::POST, "/api/things", Some(&ok)).await;
    assert_eq!(status, StatusCode::CREATED);
}

/// `request_id` + `http_trace` AKTIF di app consumer penuh → `x-request-id`
/// muncul di response dan request ter-autentikasi tetap jalan normal.
/// Batas perilaku yang diuji: layer boot membungkus route health; route API
/// diklaim lewat wiring §4 (registry/auth), bukan layer boot — lihat
/// komentar issue.
#[tokio::test]
async fn request_id_dan_http_trace_aktif_header_muncul() {
    let app = app_with_boot(
        auth_state(),
        Boot::new("consumer-test").request_id(true).http_trace(true),
    );

    let (status, headers, _) = hit_full(app.clone(), Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    let id = headers
        .get("x-request-id")
        .expect("x-request-id harus ada saat request_id aktif")
        .to_str()
        .expect("header ascii")
        .to_owned();
    assert!(!id.is_empty());

    // Dua request → dua id berbeda (di-generate per request, bukan statis).
    let (status, headers2, _) = hit_full(app.clone(), Method::GET, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    let id2 = headers2
        .get("x-request-id")
        .expect("x-request-id kedua")
        .to_str()
        .expect("header ascii");
    assert_ne!(id, id2);

    // http_trace aktif tidak mengganggu jalur auth: token valid tetap 200.
    let token = sign_token(Some(TEST_KID), json!(["admin"]));
    let (status, body) = hit(app, "/api/ping", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin");
}

/// Stub JWKS di `127.0.0.1:0` dengan isi yang bisa diputar, meniru endpoint
/// IAM `/.well-known/jwks.json`.
async fn spawn_jwks(initial: Value) -> (Arc<RwLock<Value>>, String) {
    let store = Arc::new(RwLock::new(initial));
    let app = Router::new()
        .route(
            "/.well-known/jwks.json",
            get(|State(store): State<Arc<RwLock<Value>>>| async move {
                let body = store.read().expect("lock stub").clone();
                Json(body)
            }),
        )
        .with_state(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub JWKS");
    let addr = listener.local_addr().expect("addr stub");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("stub JWKS jalan");
    });
    (store, format!("http://{addr}"))
}

/// Jalur PENUH: `AuthState::from_config` fetch JWKS lewat HTTP lokal, cache
/// `kid` dipakai, dan rotasi key (kid asing yang kemudian muncul di JWKS)
/// terlayari lewat refresh — tanpa restart. `fetch_jwks` + `refresh_jwks`
/// ikut teruji, bukan hanya injeksi state.
#[tokio::test]
async fn from_config_fetch_jwks_http_dan_rotasi_kid() {
    // Stub hanya berisi kunci lama.
    let lama: Value = serde_json::from_str(&jwks_json(&[TEST_KID])).expect("jwks lama valid");
    let (store, base) = spawn_jwks(lama.clone()).await;

    let auth = Arc::new(
        AuthState::from_config(AuthConfig {
            iam_url: base.clone(),
            iam_jwks_url: format!("{base}/.well-known/jwks.json"),
            jwt_issuer: None,
            jwt_audience: Some(TEST_AUD.to_string()),
            mutating_roles: vec!["admin".to_string()],
        })
        .await
        .expect("from_config harus berhasil fetch JWKS stub"),
    );
    // Cache terisi dari HTTP, bukan injeksi manual.
    assert_eq!(auth.jwks.read().expect("lock").keys.len(), 1);

    let app = consumer_app_with(auth.clone());
    let token_lama = sign_token(Some(TEST_KID), json!(["admin"]));
    let (status, body) = hit(app.clone(), "/api/ping", Some(&token_lama)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "admin");

    // Token dengan kid BELUM ADA di JWKS → refresh → tetap tidak ada → 401.
    let token_baru = sign_claims(
        Some("kid-rotasi"),
        claims(json!(["admin"]), json!(["ping:read"])),
    );
    let (status, _) = hit(app.clone(), "/api/ping", Some(&token_baru)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // IAM merotasi key: kid-rotasi muncul di JWKS. Tanpa restart, middleware
    // refresh cache dan token yang tadinya 401 kini lolos.
    let baru: Value =
        serde_json::from_str(&jwks_json(&[TEST_KID, "kid-rotasi"])).expect("jwks baru valid");
    *store.write().expect("lock stub") = baru;

    let (status, body) = hit(app, "/api/ping", Some(&token_baru)).await;
    assert_eq!(status, StatusCode::OK, "kid hasil rotasi harus lolos");
    assert_eq!(body, "admin");
}

/// Fail-closed boot: JWKS tidak terjangkau → `from_config` error, bukan
/// state kosong yang melayani request pertama dengan 500.
#[tokio::test]
async fn from_config_gagal_fetch_jwks_harus_error() {
    // Port 0 mustahil accept koneksi → reqwest gagal segera, tanpa jaringan.
    let hasil = AuthState::from_config(AuthConfig {
        iam_url: "http://127.0.0.1:0".to_string(),
        iam_jwks_url: "http://127.0.0.1:0/.well-known/jwks.json".to_string(),
        jwt_issuer: None,
        jwt_audience: None,
        mutating_roles: vec!["admin".to_string()],
    })
    .await;
    assert!(hasil.is_err(), "fetch JWKS gagal harus bikin boot gagal");
}

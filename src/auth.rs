//! Autentikasi JWT (RS256 + JWKS dari IAM) — diekstrak dari
//! `granate/src/middleware/{mod,jwt}.rs` dengan konfigurasi IAM dirapikan jadi
//! `AuthConfig` yang bisa diisi dari env granate-style.
//!
//! Perilaku tidak berubah: token tanpa `kid` ditolak; `kid` yang tidak ada di
//! cache JWKS memicu refresh sekali lalu dicoba lagi (rotasi key IAM tidak
//! memaksa restart service); klaim `role` menerima string tunggal maupun array
//! (Mangosteen vs sanca) dan dinormalisasi ke `Vec<String>`.
//!
//! Kontrak lengkap: lihat `AGENTS.md` §2.

use anyhow::Context;
use serde::Deserialize;
use std::sync::RwLock;

use axum::{
    body::Body,
    extract::Extension,
    http::{Request, StatusCode},
    middleware::Next,
    response::Response,
};
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header, jwk::JwkSet};

use crate::config::{optional_env, required_env, split_list};

/// Konfigurasi IAM untuk verifikasi token, diisi dari env granate-style.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Base URL IAM (sanca atau penerus Mangosteen).
    pub iam_url: String,
    /// Endpoint JWKS untuk verifikasi RS256, biasanya `IAM_URL` +
    /// `/.well-known/jwks.json`.
    pub iam_jwks_url: String,
    /// Issuer yang diharapkan. `None` = issuer tidak diperiksa.
    pub jwt_issuer: Option<String>,
    /// Audience yang diharapkan — app slug dari sanca. `None` berarti aud
    /// tetap wajib ada, tapi nilainya bebas.
    pub jwt_audience: Option<String>,
    /// Role yang boleh menjalankan route mutasi. `["*"]` = semua role.
    pub mutating_roles: Vec<String>,
}

impl AuthConfig {
    /// Baca env: `IAM_URL`, `IAM_JWKS_URL` wajib; `IAM_JWT_ISSUER`,
    /// `IAM_JWT_AUDIENCE` opsional; `MUTATING_ROLES` default
    /// `admin,superadmin`.
    pub fn from_env() -> anyhow::Result<Self> {
        let mutating_roles = match optional_env("MUTATING_ROLES") {
            Some(raw) => {
                let roles = split_list(&raw);
                if roles.is_empty() {
                    vec!["*".to_string()]
                } else {
                    roles
                }
            }
            None => vec!["admin".to_string(), "superadmin".to_string()],
        };

        Ok(Self {
            iam_url: required_env("IAM_URL")?,
            iam_jwks_url: required_env("IAM_JWKS_URL")?,
            jwt_issuer: optional_env("IAM_JWT_ISSUER"),
            jwt_audience: optional_env("IAM_JWT_AUDIENCE"),
            mutating_roles,
        })
    }
}

/// Klaim token. Bentuk `role` berbeda antar provider, jadi dinormalisasi.
#[derive(Debug, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    #[serde(default)]
    pub email: String,
    /// Role dari IAM. Bentuk klaimnya berbeda antar provider: Mangosteen
    /// mengirim string tunggal, sanca mengirim array. Keduanya dinormalisasi
    /// ke `Vec<String>` lewat `deserialize_roles`; string kosong (klaim
    /// Mangosteen tanpa role) menghasilkan vec kosong.
    #[serde(default, deserialize_with = "deserialize_roles")]
    pub role: Vec<String>,
    /// Scope/permission dari IAM; boleh kosong.
    #[serde(default)]
    pub scope: Vec<String>,
    pub exp: usize,
}

/// State autentikasi: JWKS yang bisa di-refresh plus expectation token.
/// Dibuat sekali saat boot (`AuthState::from_config`) dan dipasang lewat
/// `Extension<Arc<AuthState>>`.
pub struct AuthState {
    pub jwks: RwLock<JwkSet>,
    pub jwks_url: String,
    /// Issuer yang diharapkan. `None` berarti issuer tidak diperiksa.
    pub issuer: Option<String>,
    /// Audience yang diharapkan. `None` berarti aud tetap wajib ada, tapi
    /// nilainya bebas.
    pub audience: Option<String>,
    /// Role yang boleh menjalankan route mutasi. `Some(["*"])` = semua role.
    pub mutating_roles: Vec<String>,
}

impl AuthState {
    /// Ambil JWKS dari IAM sekali di boot. Gagal di sini = gagal sekarang,
    /// bukan 500 di request pertama (fail-closed).
    pub async fn from_config(config: AuthConfig) -> anyhow::Result<Self> {
        let jwks = fetch_jwks(&config.iam_jwks_url).await?;
        Ok(Self {
            jwks: RwLock::new(jwks),
            jwks_url: config.iam_jwks_url,
            issuer: config.jwt_issuer,
            audience: config.jwt_audience,
            mutating_roles: config.mutating_roles,
        })
    }
}

/// Ambil JWKS dari IAM.
///
/// Helper internal: sengaja `#[doc(hidden)]` — bukan bagian kontrak publik
/// 1.0. Consumer cukup pakai [`AuthState::from_config`].
#[doc(hidden)]
pub async fn fetch_jwks(url: &str) -> anyhow::Result<JwkSet> {
    let response = reqwest::get(url).await.context("Failed to fetch JWKS")?;
    let jwks: JwkSet = response.json().await.context("Failed to parse JWKS")?;
    Ok(jwks)
}

/// Middleware autentikasi JWT (RS256) dengan JWKS dari IAM.
///
/// Pasang sebagai middleware biasa plus `Extension<Arc<AuthState>>` di
/// router, misalnya `.layer(axum::middleware::from_fn(pomace::auth::jwt_middleware))`
/// lalu `.layer(Extension(auth_state))` — signature middleware ini membaca
/// state dari extension request, bukan dari state `from_fn_with_state`.
///
/// Kalau `kid` tidak ditemukan di JWKS yang di-cache, JWKS di-refresh sekali
/// lalu dicoba lagi — jadi rotasi key di IAM tidak memaksa restart aplikasi.
pub async fn jwt_middleware(
    Extension(auth_state): Extension<std::sync::Arc<AuthState>>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth_header = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));

    let token = auth_header.ok_or(StatusCode::UNAUTHORIZED)?;

    let header = decode_header(token).map_err(|e| {
        tracing::warn!("Failed to decode token header: {}", e);
        StatusCode::UNAUTHORIZED
    })?;

    let kid = header.kid.ok_or_else(|| {
        tracing::warn!("No kid in token header");
        StatusCode::UNAUTHORIZED
    })?;

    let jwk = match auth_state
        .jwks
        .read()
        .ok()
        .and_then(|set| set.find(&kid).cloned())
    {
        Some(jwk) => jwk,
        None => {
            // Key mungkin baru dirotasi: refresh JWKS lalu cari lagi.
            tracing::info!("kid {kid} tidak ada di JWKS cache, mencoba refresh");
            match refresh_jwks(&auth_state).await {
                Ok(()) => auth_state
                    .jwks
                    .read()
                    .ok()
                    .and_then(|set| set.find(&kid).cloned())
                    .ok_or_else(|| {
                        tracing::warn!("kid {kid} tetap tidak ada setelah refresh JWKS");
                        StatusCode::UNAUTHORIZED
                    })?,
                Err(err) => {
                    tracing::warn!("Refresh JWKS gagal: {err}");
                    return Err(StatusCode::UNAUTHORIZED);
                }
            }
        }
    };

    let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|e| {
        tracing::warn!("Failed to convert JWK to DecodingKey: {}", e);
        StatusCode::UNAUTHORIZED
    })?;

    let validation = validation_for(&auth_state);

    let token_data = decode::<Claims>(token, &decoding_key, &validation).map_err(|e| {
        tracing::warn!("Token validation failed: {}", e);
        StatusCode::UNAUTHORIZED
    })?;

    // Route mutasi butuh role yang diizinkan; daftar role datang dari config
    // sehingga bisa disesuaikan tanpa recompile.
    if is_mutating(request.method()) && !role_allowed(&auth_state, &token_data.claims.role) {
        tracing::warn!(
            "Role {:?} tidak diizinkan untuk {} {}",
            token_data.claims.role,
            request.method(),
            request.uri().path()
        );
        return Err(StatusCode::FORBIDDEN);
    }

    request.extensions_mut().insert(token_data.claims);
    Ok(next.run(request).await)
}

/// Method yang mengubah data.
fn is_mutating(method: &axum::http::Method) -> bool {
    matches!(
        *method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    )
}

/// Apakah salah satu role user ada di daftar role yang diizinkan.
///
/// Token bisa membawa satu role (Mangosteen, string tunggal) atau banyak
/// (sanca, array) — keduanya sudah dinormalisasi ke `Vec<String>` di `Claims`.
pub fn role_allowed(auth_state: &AuthState, roles: &[String]) -> bool {
    if auth_state
        .mutating_roles
        .iter()
        .any(|allowed| allowed == "*")
    {
        return true;
    }

    auth_state.mutating_roles.iter().any(|allowed| {
        roles
            .iter()
            .any(|role| allowed.eq_ignore_ascii_case(role.trim()))
    })
}

/// Aturan validasi token mengikuti konfigurasi aplikasi.
///
/// `exp` dan `sub` selalu wajib; `aud` selalu wajib ADA (nilainya bebas kalau
/// `IAM_JWT_AUDIENCE` tidak diset — `validate_aud` dimatikan, tapi klaim `aud`
/// yang hilang tetap 401). Kalau `IAM_JWT_ISSUER` diset, `iss` wajib ada dan
/// harus cocok; kalau tidak diset, `iss` apa pun (atau tanpa `iss`) lolos.
/// Perilaku ini dibuktikan di `tests/consumer.rs` terhadap jsonwebtoken 9.
fn validation_for(auth_state: &AuthState) -> Validation {
    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS256);
    let mut required = vec!["exp", "sub", "aud"];

    match auth_state.audience.as_deref() {
        Some(audience) => validation.set_audience(&[audience]),
        // `None` = nilai bebas (AGENTS.md §2). Wajib mati: default
        // jsonwebtoken `validate_aud = true` dengan `aud` tidak terisi
        // menolak SEMUA token dengan InvalidAudience, padahal `aud` tetap
        // diminta lewat required_spec_claims di atas.
        None => validation.validate_aud = false,
    }

    if let Some(issuer) = auth_state.issuer.as_deref() {
        validation.set_issuer(&[issuer]);
        // Fail-closed: kalau issuer dikonfigurasi, token tanpa klaim `iss`
        // juga harus ditolak (secara default jsonwebtoken hanya mengecek
        // `iss` yang ada).
        required.push("iss");
    }

    validation.set_required_spec_claims(&required);
    validation
}

/// Refresh JWKS dari IAM dan simpan ke cache.
async fn refresh_jwks(auth_state: &AuthState) -> anyhow::Result<()> {
    let fresh = fetch_jwks(&auth_state.jwks_url).await?;

    if let Ok(mut cache) = auth_state.jwks.write() {
        *cache = fresh;
    }

    Ok(())
}

/// Extractor klaim user yang sudah terverifikasi (dari extension).
pub struct AuthenticatedUser(pub Claims);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for AuthenticatedUser {
    type Rejection = axum::http::StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let claims = parts.extensions.get::<Claims>().cloned();
        match claims {
            Some(claims) => Ok(AuthenticatedUser(claims)),
            None => Err(axum::http::StatusCode::UNAUTHORIZED),
        }
    }
}

/// Deserializer klaim `role` yang menerima string tunggal maupun array of
/// string, karena bentuk klaimnya berbeda antar IAM (Mangosteen vs sanca).
fn deserialize_roles<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct RolesVisitor;

    impl<'de> serde::de::Visitor<'de> for RolesVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("string atau array of string")
        }

        // String kosong berarti token tidak membawa role (semantik lama
        // Mangosteen); dinormalisasi ke vec kosong, bukan vec berisi "".
        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            if value.is_empty() {
                return Ok(Vec::new());
            }
            Ok(vec![value.to_string()])
        }

        fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
            if value.is_empty() {
                return Ok(Vec::new());
            }
            Ok(vec![value])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut roles = Vec::new();
            while let Some(role) = seq.next_element::<String>()? {
                roles.push(role);
            }
            Ok(roles)
        }

        // Klaim `role: null` dianggap sama dengan tidak membawa role.
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
    }

    deserializer.deserialize_any(RolesVisitor)
}

/// Apakah klaim user memuat permission/scope tertentu.
pub fn has_scope(claims: &Claims, wanted: &str) -> bool {
    claims
        .scope
        .iter()
        .any(|scope| scope == wanted || scope == "*")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bentuk klaim Mangosteen: `role` string tunggal.
    #[test]
    fn claims_dengan_role_string() {
        let claims: Claims = serde_json::from_value(serde_json::json!({
            "sub": "u-1",
            "email": "u@example.com",
            "role": "admin",
            "scope": ["products.read"],
            "exp": 4102444800u64,
        }))
        .expect("token dengan role string harus valid");

        assert_eq!(claims.role, vec!["admin".to_string()]);
    }

    /// Bentuk klaim sanca: `role` array of string.
    #[test]
    fn claims_dengan_role_array() {
        let claims: Claims = serde_json::from_value(serde_json::json!({
            "sub": "u-2",
            "role": ["admin", "editor"],
            "scope": [],
            "exp": 4102444800u64,
        }))
        .expect("token dengan role array harus valid");

        assert_eq!(claims.role, vec!["admin".to_string(), "editor".to_string()]);
    }

    /// Role kosong/null/absen tidak boleh membuat token ditolak.
    #[test]
    fn claims_tanpa_role_tetap_valid() {
        let kosong: Claims = serde_json::from_value(serde_json::json!({
            "sub": "u-3",
            "role": "",
            "exp": 4102444800u64,
        }))
        .expect("role string kosong harus valid");
        assert!(kosong.role.is_empty());

        let null: Claims = serde_json::from_value(serde_json::json!({
            "sub": "u-4",
            "role": null,
            "exp": 4102444800u64,
        }))
        .expect("role null harus valid");
        assert!(null.role.is_empty());

        let absen: Claims = serde_json::from_value(serde_json::json!({
            "sub": "u-5",
            "exp": 4102444800u64,
        }))
        .expect("klaim role absen harus valid");
        assert!(absen.role.is_empty());
    }

    /// `has_scope` menerima exact match dan wildcard.
    #[test]
    fn has_scope_cocok_dan_wildcard() {
        let claims = Claims {
            sub: "u-1".into(),
            email: String::new(),
            role: vec!["admin".into()],
            scope: vec!["product:read".into()],
            exp: 0,
        };

        assert!(has_scope(&claims, "product:read"));
        assert!(!has_scope(&claims, "product:write"));
        assert!(!has_scope(&claims, "apa-saja"));

        let semua = Claims {
            scope: vec!["*".into()],
            ..claims
        };
        assert!(has_scope(&semua, "product:write"));
    }

    /// Role "*" di daftar mutasi membuka semua; perbandingan tidak case-
    /// sensitive dan toleran spasi.
    #[test]
    fn role_allowed_fleksibel() {
        let state = AuthState {
            jwks: RwLock::new(serde_json::from_str(r#"{"keys": []}"#).unwrap()),
            jwks_url: String::new(),
            issuer: None,
            audience: None,
            mutating_roles: vec!["admin".into()],
        };

        assert!(role_allowed(&state, &["admin".into()]));
        assert!(role_allowed(&state, &["ADMIN".into()]));
        assert!(role_allowed(&state, &[" admin ".into(), "staff".into()]));
        assert!(!role_allowed(&state, &["staff".into()]));

        let bebas = AuthState {
            mutating_roles: vec!["*".into()],
            ..state
        };
        assert!(role_allowed(&bebas, &[]));
    }
}

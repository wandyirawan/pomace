//! Route kesehatan: `/healthz` (hidup) dan `/readyz` (siap dilayani).
//!
//! Dipisah seperti di sanca: liveness tetap 200 selama proses hidup, sedangkan
//! readiness menunggu tanda siap dari service — dipanggil `Health::set_ready`
//! setelah dependensi (DB, JWKS, dan semacamnya) siap. Sebelum itu `/readyz`
//! menjawab 503, jadi orchestrator tidak menyalakan traffic terlalu dini.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

/// Tanda kesiapan global, dishare antar instance `Health`.
static READY: AtomicBool = AtomicBool::new(false);

/// Tandai service siap menerima traffic (dipanggil setelah JWKS/DB dsb siap).
pub fn set_ready() {
    READY.store(true, Ordering::SeqCst);
}

/// Router kesehatan. Merge ke router utama service.
pub fn router() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
}

async fn healthz() -> impl axum::response::IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn readyz() -> impl axum::response::IntoResponse {
    if READY.load(Ordering::SeqCst) {
        (StatusCode::OK, Json(json!({ "status": "ready" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "starting" })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn status(path: &str) -> u16 {
        let response = router()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.status().as_u16()
    }

    #[tokio::test]
    async fn healthz_selalu_ok() {
        assert_eq!(status("/healthz").await, 200);
    }

    #[tokio::test]
    async fn readyz_fail_closed_sebelum_set_ready() {
        assert_eq!(status("/readyz").await, 503);
        set_ready();
        assert_eq!(status("/readyz").await, 200);
    }
}

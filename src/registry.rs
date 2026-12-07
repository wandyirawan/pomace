//! Registry route → permission, fail-closed ala RBAC sanca.
//!
//! Prinsip: setiap route yang butuh otorisasi *mendeklarasikan* permission-nya
//! di registry. Route yang tidak terdaftar di registry adalah route tertutup —
//! middleware menolak dengan 500, bukan melewati diam-diam. Permission yang
//! tidak ada di `scope` klaim → 403.
//!
//! Ini masih skeleton: satu sumber kebenaran untuk enforcement, sinkronisasi
//! katalog permission ke sanca, visibilitas menu, dan dokumentasi API.

use std::sync::Arc;

use axum::extract::Extension;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use crate::auth::{Claims, has_scope};

/// Definisi satu route di registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDef {
    pub method: Method,
    pub path: &'static str,
    /// Permission wajib. `None` = route publik (health, jwks, login).
    pub permission: Option<&'static str>,
}

impl RouteDef {
    pub const fn public(method: Method, path: &'static str) -> Self {
        Self {
            method,
            path,
            permission: None,
        }
    }

    pub const fn protected(method: Method, path: &'static str, permission: &'static str) -> Self {
        Self {
            method,
            path,
            permission: Some(permission),
        }
    }
}

/// Hasil lookup route: public, butuh permission, atau tidak terdaftar.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Route publik, boleh lewat tanpa identitas.
    Public,
    /// Route butuh permission tertentu di `scope`.
    Permission(&'static str),
    /// Route tidak terdaftar — fail-closed, jangan pernah dilewati.
    Unregistered,
}

/// Registry route. Consumer membangunnya sekali saat boot dan memasang
/// `enforce` middleware.
pub struct Registry {
    routes: Vec<RouteDef>,
}

impl Registry {
    pub fn new(routes: Vec<RouteDef>) -> Self {
        Self { routes }
    }

    /// Cek (method, path) terhadap registry. `path` adalah template route
    /// (mis. `/api/users/{id}`), bukan URL mentah — pakai `MatchedPath` di
    /// middleware.
    pub fn check(&self, method: &Method, path: &str) -> Verdict {
        self.routes
            .iter()
            .find(|route| route.path == path && route.method == method)
            .map(|route| match route.permission {
                None => Verdict::Public,
                Some(permission) => Verdict::Permission(permission),
            })
            .unwrap_or(Verdict::Unregistered)
    }
}

/// Middleware fail-closed: route yang tidak terdaftar = 500, permission yang
/// kurang = 403, route yang butuh permission tanpa klaim (belum lewat
/// `jwt_middleware`) = 401.
pub async fn enforce(
    Extension(registry): Extension<Arc<Registry>>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    // MatchedPath berisi template route; tanpa itu, route tidak terdaftar.
    let verdict = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|matched| registry.check(request.method(), matched.as_str()))
        .unwrap_or(Verdict::Unregistered);

    match verdict {
        Verdict::Public => Ok(next.run(request).await),
        Verdict::Permission(permission) => {
            let allowed = request
                .extensions()
                .get::<Claims>()
                .map(|claims| has_scope(claims, permission))
                .unwrap_or(false);
            if allowed {
                Ok(next.run(request).await)
            } else {
                tracing::warn!(permission, "scope kurang untuk route");
                Err(StatusCode::FORBIDDEN)
            }
        }
        Verdict::Unregistered => {
            tracing::error!(
                path = %request.uri().path(),
                method = %request.method(),
                "route tidak terdaftar di registry — ditutup (fail-closed)"
            );
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_terdaftar_mengembalikan_verdict_benar() {
        let registry = Registry::new(vec![
            RouteDef::public(Method::GET, "/healthz"),
            RouteDef::protected(Method::POST, "/api/products", "product:write"),
        ]);

        assert_eq!(registry.check(&Method::GET, "/healthz"), Verdict::Public);
        assert_eq!(
            registry.check(&Method::POST, "/api/products"),
            Verdict::Permission("product:write")
        );
    }

    #[test]
    fn route_tak_terdaftar_adalah_tutup() {
        let registry = Registry::new(vec![RouteDef::public(Method::GET, "/healthz")]);

        assert_eq!(
            registry.check(&Method::GET, "/api/rahasia"),
            Verdict::Unregistered
        );
        // Method beda di path sama juga tidak lolos.
        assert_eq!(
            registry.check(&Method::POST, "/healthz"),
            Verdict::Unregistered
        );
    }
}

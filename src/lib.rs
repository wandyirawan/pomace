//! Pomace — kit service Rumman.
//!
//! Bahan dasar yang diperas ulang di setiap service: config fail-fast,
//! telemetry, health, auth JWT dari sanca, registry route fail-closed, dan
//! envelope event kontrak v0. Kontrak ekosistem ada di `AGENTS.md`.

pub mod auth;
pub mod config;
pub mod events;
pub mod health;
pub mod redact;
pub mod registry;
pub mod telemetry;

use axum::Router;
use redact::RedactionLevel;

/// Opsi boot untuk satu service.
#[derive(Default)]
pub struct Boot {
    /// Nama service — masuk log dan laporan observability.
    pub service: String,
    /// Format log; biasanya `LogFormat::Pretty` di dev, `Json` di prod.
    pub log_format: telemetry::LogFormat,
    /// Level redaksi log. Default [`RedactionLevel::Strict`] — fail-closed.
    /// `None` hanya untuk dev; `None` di prod = log bocor.
    pub redaction: RedactionLevel,
}

impl Boot {
    pub fn new(service: &str) -> Self {
        Self {
            service: service.to_string(),
            ..Default::default()
        }
    }

    pub fn json(mut self) -> Self {
        self.log_format = telemetry::LogFormat::Json;
        self
    }

    pub fn redaction(mut self, level: RedactionLevel) -> Self {
        self.redaction = level;
        self
    }
}

/// Boot service: init telemetry (dengan redaksi otomatis), lalu kembalikan
/// router berisi route health.
///
/// Consumer meng-merge route sendiri ke hasilnya, memasang `auth::jwt_middleware`
/// bila butuh identitas, lalu memanggil [`serve`]. Urutan wiring lengkap
/// (config → telemetry → health → auth → registry) ada di `AGENTS.md` §4.
pub fn boot(options: Boot) -> Router {
    telemetry::init(&options.service, options.log_format, options.redaction);
    health::router()
}

/// Serve router di `bind` (mis. `0.0.0.0:4005`) dengan graceful shutdown
/// (Ctrl-C / SIGTERM), pola `startup.rs` sanca.
pub async fn serve(bind: &str, router: Router) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(addr = bind, "listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Tunggu Ctrl-C atau SIGTERM, lalu biarkan axum menghabiskan koneksi aktif.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("gagal memasang handler Ctrl-C");
    };

    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("gagal memasang handler SIGTERM");
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate.recv() => {},
        }
    }

    #[cfg(not(unix))]
    {
        ctrl_c.await;
    }
}

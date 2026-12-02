//! Inisialisasi tracing: `pretty` di dev, JSON satu baris di prod.
//!
//! Ringkas dari `sanca/src/telemetry.rs` — tanpa appender file (kit ini
//! tidak tahu ke mana log service ditulis; itu urusan consumer). Filter tetap
//! dari `RUST_LOG`, default `info`.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Format keluaran log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Terminal manusia, ANSI on.
    #[default]
    Pretty,
    /// Satu event per baris JSON — siap di-tail Loki/Alloy.
    Json,
}

impl LogFormat {
    /// Pilih format dari env `LOG_FORMAT` (`pretty|json`), default pretty.
    pub fn from_env() -> Self {
        match pomace_env("LOG_FORMAT") {
            value if value == "json" => Self::Json,
            _ => Self::Pretty,
        }
    }
}

fn pomace_env(key: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_default()
}

/// Pasang subscriber tracing global.
///
/// Aman dipanggil dua kali (misalnya di test): pemanggilan kedua no-op.
/// Filter diambil dari `RUST_LOG`, default `info`.
pub fn init(service: &str, format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    match format {
        LogFormat::Pretty => {
            let layer = tracing_subscriber::fmt::layer().with_ansi(true);
            tracing_subscriber::registry()
                .with(filter)
                .with(layer)
                .try_init()
                .ok();
        }
        LogFormat::Json => {
            let layer = tracing_subscriber::fmt::layer().json();
            tracing_subscriber::registry()
                .with(filter)
                .with(layer)
                .try_init()
                .ok();
        }
    }

    // Nama service ikut tercatat sekali di boot supaya log lintas service
    // bisa dipisah di Loki tanpa nebak dari target.
    tracing::info!(service, "telemetry siap");
}

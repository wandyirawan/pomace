//! Inisialisasi tracing: `pretty` di dev, JSON satu baris di prod — dengan
//! redaksi otomatis sebelum baris ditulis (lihat `pomace::redact`).
//!
//! Event di-render oleh layer sendiri (`RedactedLayer`): field event
//! dikumpulkan jadi map, discan rekursif oleh [`redact::Redactor`], baru
//! ditulis ke stdout. Appender file → Alloy → Loki ada di sisi consumer;
//! yang mereka terima selalu sudah ter-redact. Filter tetap dari `RUST_LOG`,
//! default `info`.

use crate::redact::{RedactionLevel, Redactor};
use serde_json::{Map, Number, Value};
use std::io::{IsTerminal as _, Write as _};
use tracing::field::{Field, Visit};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer as FmtWriter;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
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

/// Pasang subscriber tracing global dengan redaksi otomatis.
///
/// Aman dipanggil dua kali (misalnya di test): pemanggilan kedua no-op.
/// Filter diambil dari `RUST_LOG`, default `info`. Level `redaction` menang
/// atas env `REDACTION_LEVEL`; config rule bisa dari `REDACTION_CONFIG`.
/// Config tidak valid = mati di boot (fail-closed), bukan log bocor diam-diam.
pub fn init(service: &str, format: LogFormat, redaction: RedactionLevel) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let redactor = Redactor::from_env()
        .map(|redactor| redactor.with_level(redaction))
        .unwrap_or_else(|error| {
            eprintln!("config redaksi tidak valid — boot dihentikan: {error:#}");
            std::process::exit(1);
        });

    tracing_subscriber::registry()
        .with(filter)
        .with(RedactedLayer {
            service: service.to_owned(),
            format,
            redactor,
        })
        .try_init()
        .ok();

    // Nama service ikut tercatat sekali di boot supaya log lintas service
    // bisa dipisah di Loki tanpa nebak dari target.
    tracing::info!(service, "telemetry siap");
}

/// Layer yang me-render event ke baris log SETELAH semua field string-nya
/// ter-redact. Pengganti layer `fmt` bawaan supaya tidak ada jalur log yang
/// bisa menulis tanpa lewat redaksi.
struct RedactedLayer {
    service: String,
    format: LogFormat,
    redactor: Redactor,
}

impl<S> Layer<S> for RedactedLayer
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let mut map = Map::new();
        map.insert("timestamp".into(), Value::String(now_rfc3339()));
        map.insert(
            "level".into(),
            Value::String(metadata.level().as_str().to_ascii_lowercase()),
        );
        map.insert("target".into(), Value::String(metadata.target().to_owned()));
        map.insert("service".into(), Value::String(self.service.clone()));
        if let Some(span) = ctx.lookup_current() {
            map.insert("span".into(), Value::String(span.name().to_owned()));
        }

        let mut collector = FieldCollector { map: &mut map };
        event.record(&mut collector);

        let map = self.redactor.redact_map(&map);
        let line = match self.format {
            LogFormat::Json => Value::Object(map).to_string(),
            LogFormat::Pretty => render_pretty(&map, std::io::stdout().is_terminal()),
        };

        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
    }
}

/// Kumpulkan field event ke map; nilai non-string di-render jadi string.
struct FieldCollector<'a> {
    map: &'a mut Map<String, Value>,
}

impl FieldCollector<'_> {
    fn insert_number(&mut self, field: &Field, number: Number) {
        self.map
            .insert(field.name().to_owned(), Value::Number(number));
    }
}

impl Visit for FieldCollector<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.map.insert(field.name().to_owned(), value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert_number(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert_number(field, value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if let Some(number) = Number::from_f64(value) {
            self.insert_number(field, number);
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.map.insert(field.name().to_owned(), value.into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.map
            .insert(field.name().to_owned(), Value::String(format!("{value:?}")));
    }
}

/// Timestamp RFC3339 tanpa dependency ekstra — pakai formatter bawaan
/// `tracing-subscriber`.
fn now_rfc3339() -> String {
    let mut buffer = String::new();
    let _ = SystemTime.format_time(&mut FmtWriter::new(&mut buffer));
    buffer
}

/// Baris `pretty` manusiawi: `timestamp LEVEL target: message k=v`.
fn render_pretty(map: &Map<String, Value>, ansi: bool) -> String {
    let timestamp = string_of(map, "timestamp");
    let level = string_of(map, "level");
    let target = string_of(map, "target");
    let message = string_of(map, "message");

    let mut line = String::with_capacity(128);
    line.push_str(&timestamp);
    line.push(' ');
    line.push_str(&paint_level(&level, ansi));
    line.push(' ');
    line.push_str(&target);
    line.push_str(": ");
    line.push_str(&message);

    for (key, value) in map {
        if CORE_KEYS.contains(&key.as_str()) {
            continue;
        }
        line.push_str(&format!(" {key}={}", display_value(value)));
    }
    for key in ["service", "span"] {
        if let Some(value) = map.get(key) {
            line.push_str(&format!(" {key}={}", display_value(value)));
        }
    }
    line
}

/// Nilai scalar tanpa kutip di mode pretty; di JSON biar apa adanya.
fn display_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

const CORE_KEYS: [&str; 4] = ["timestamp", "level", "target", "message"];

fn string_of(map: &Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn paint_level(level: &str, ansi: bool) -> String {
    let padded = format!("{level:<5}");
    if !ansi {
        return padded;
    }
    let color = match level {
        "error" => "\x1b[31m",
        "warn" => "\x1b[33m",
        "info" => "\x1b[32m",
        "debug" => "\x1b[34m",
        "trace" => "\x1b[36m",
        _ => "",
    };
    if color.is_empty() {
        padded
    } else {
        format!("{color}{padded}\x1b[0m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn render_pretty_memasukkan_message_dan_field() {
        let map = json!({
            "timestamp": "2026-12-02T01:02:03.456Z",
            "level": "info",
            "target": "pome::routes",
            "service": "pome",
            "span": "handlers",
            "message": "order dibuat",
            "order_id": 7
        })
        .as_object()
        .unwrap()
        .clone();

        let line = render_pretty(&map, false);
        assert!(line.starts_with("2026-12-02T01:02:03.456Z info  pome::routes: order dibuat"));
        assert!(line.contains(" order_id=7"));
        assert!(line.contains(" service=pome"));
        assert!(line.contains(" span=handlers"));
        // field inti tidak diulang sebagai key=value
        assert!(!line.contains("message="));
    }

    #[test]
    fn level_warna_sesuai_severity() {
        assert_eq!(paint_level("warn", false), "warn ");
        assert!(paint_level("error", true).contains("\x1b[31m"));
        assert_eq!(paint_level("aneh", true), "aneh ");
    }

    #[test]
    fn log_format_dari_env() {
        assert_eq!(LogFormat::default(), LogFormat::Pretty);
        // env kosong/tak ada = pretty
        assert_eq!(LogFormat::from_env(), LogFormat::Pretty);
    }
}

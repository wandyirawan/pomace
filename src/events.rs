//! Envelope event kontrak v0 + mekanik dedupe `Nats-Msg-Id`.
//!
//! Kontrak lengkap di `AGENTS.md` §3: topik `rumman.<domain>.<event>`,
//! envelope `{event_id, occurred_at, producer, data}`. Modul ini hanya
//! membawa **bentuk** envelope dan mekanik header; topik dan isi `data`
//! tetap milik domain masing-masing service.
//!
//! Pomace sengaja tidak membawa NATS client. [`Envelope::msg_id_header`]
//! mengembalikan pasangan nama header + nilai; service yang menyambung ke
//! `async-nats` memasukkannya sendiri lewat `HeaderMap::insert`.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Nama header dedupe JetStream. Producer wajib mengisi nilainya dengan
/// `event_id`; server mendedupe `msg-id` yang sama selama 2 menit (lihat
/// `jambu/AGENTS.md` §2), cukup menutup retry at-least-once dari outbox
/// tanpa tabel dedupe di service.
pub const MSG_ID_HEADER: &str = "Nats-Msg-Id";

/// Pasangan nama header + nilai untuk dedupe `event_id`.
///
/// Bentuk `(&'static str, String)` supaya langsung bisa dipakai
/// `headers.insert(nama, nilai)` tanpa pomace membawa dependensi NATS.
pub fn msg_id_header(event_id: Uuid) -> (&'static str, String) {
    (MSG_ID_HEADER, event_id.to_string())
}

/// Envelope kontrak v0 — bentuk TIDAK pernah berubah; isi `data` bebas
/// milik domain.
///
/// `T` adalah payload domain (mis. `StockChanged` di salak). Tipe ini
/// wire-compatible dengan envelope yang sudah terbit dari salak: `event_id`
/// uuid v7, `occurred_at` RFC3339, `producer` string app slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope<T> {
    /// Identitas event (uuid v7) — sekaligus nilai header [`MSG_ID_HEADER`].
    pub event_id: Uuid,
    /// RFC3339. [`Envelope::new`] mengisi `now`; producer yang punya waktu
    /// kejadian lebih otentik (mis. baris movement) boleh mengisinya sendiri.
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    /// App slug dari sanca (mis. `salak`).
    pub producer: String,
    /// Payload domain.
    pub data: T,
}

impl<T> Envelope<T> {
    /// Envelope baru: `event_id` uuid v7 dan `occurred_at = now`.
    pub fn new(producer: impl Into<String>, data: T) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            occurred_at: OffsetDateTime::now_utc(),
            producer: producer.into(),
            data,
        }
    }

    /// Header dedupe untuk event ini — pasangan [`MSG_ID_HEADER`] + `event_id`.
    pub fn msg_id_header(&self) -> (&'static str, String) {
        msg_id_header(self.event_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        sku: String,
        qty: i64,
    }

    fn sample() -> Envelope<Sample> {
        Envelope::new(
            "pomace-test",
            Sample {
                sku: "apel-1".to_string(),
                qty: 3,
            },
        )
    }

    #[test]
    fn envelope_roundtrip_serde() {
        let env = sample();
        let value = serde_json::to_value(&env).unwrap();
        assert_eq!(value["producer"], json!("pomace-test"));
        assert!(value["event_id"].is_string());
        assert!(value["occurred_at"].is_string());
        assert_eq!(value["data"]["sku"], json!("apel-1"));

        let back: Envelope<Sample> = serde_json::from_value(value).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn occurred_at_rfc3339_lossless() {
        let env = sample();
        let value = serde_json::to_value(&env).unwrap();
        let raw = value["occurred_at"].as_str().unwrap();
        let parsed = OffsetDateTime::parse(raw, &Rfc3339).unwrap();
        assert_eq!(parsed, env.occurred_at);
    }

    #[test]
    fn msg_id_header_sama_dengan_event_id() {
        let env = sample();
        assert_eq!(MSG_ID_HEADER, "Nats-Msg-Id");
        assert_eq!(
            env.msg_id_header(),
            ("Nats-Msg-Id", env.event_id.to_string())
        );
        assert_eq!(msg_id_header(env.event_id), env.msg_id_header());
    }

    #[test]
    fn konstruktor_mengisi_uuid_v7_dan_waktu_now() {
        let before = OffsetDateTime::now_utc();
        let env = sample();
        let after = OffsetDateTime::now_utc();

        assert_eq!(env.event_id.get_version_num(), 7);
        assert!(env.occurred_at >= before, "occurred_at di masa lalu");
        assert!(env.occurred_at <= after, "occurred_at di masa depan");
    }

    #[test]
    fn dua_envelope_id_berbeda() {
        assert_ne!(sample().event_id, sample().event_id);
    }
}

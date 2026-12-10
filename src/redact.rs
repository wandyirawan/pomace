//! Engine redaksi log — port dari engine duku (`src/redact` + `redaction.yaml`).
//!
//! Semua nilai string di sebuah event log (message, field `context.*`, label)
//! discan rekursif sebelum ditulis ke appender. Level:
//!
//! - [`RedactionLevel::Strict`] — semua rule + field mask (default; posture
//!   fail-closed: yang tidak yakin tetap di-redact).
//! - [`RedactionLevel::Trusted`] — field mask saja (asumsi pengirim sudah
//!   menyaring PII dari message).
//! - [`RedactionLevel::None`] — tanpa redaksi, dev saja; jangan di prod.
//!
//! Konfigurasi lewat env (dibaca saat `telemetry::init`, gagal = mati di boot):
//!
//! - `REDACTION_LEVEL` — `strict|trusted|none`, default `strict`.
//! - `REDACTION_CONFIG` — path file JSON rule, atau JSON inline (mulai `{`).
//!   Kalau kosong, dipakai rule bawaan port `redaction.yaml` duku.
//!
//! Rule diberikan sebagai data (serde), bukan business logic: nama, regex,
//! replacement, dan exception prefix — sama bentuknya dengan YAML duku.

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::str::FromStr;

/// Seluruh nilai field yang terkena field mask diganti token ini.
pub const REDACTED: &str = "***REDACTED***";

/// Kekerasan redaksi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedactionLevel {
    /// Semua rule + field mask di semua string. Default, fail-closed.
    #[default]
    Strict,
    /// Field mask saja; message dianggap sudah disaring pengirim.
    Trusted,
    /// Tanpa redaksi — dev saja, jangan di prod.
    None,
}

impl FromStr for RedactionLevel {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "trusted" => Ok(Self::Trusted),
            "none" => Ok(Self::None),
            other => anyhow::bail!("level redaksi `{other}` tidak dikenal (strict|trusted|none)"),
        }
    }
}

/// Satu rule regex: pola → replacement, dengan exception prefix (nilai yang
/// diawali prefix dibiarkan lewat rule ini, mis. `ORD-`, `SKU-`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionRule {
    pub name: String,
    pub pattern: String,
    pub replace: String,
    /// Exception `field_starts_with` duku: nilai yang diawali salah satu
    /// prefix ini tidak diproses rule ini.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<String>,
}

/// Konfigurasi redaksi (serde — JSON, inline atau file) + field mask.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedactionConfig {
    #[serde(default)]
    pub rules: Vec<RedactionRule>,
    /// Nama field yang seluruh nilainya diganti [`REDACTED`] (bandingkan
    /// case-insensitive), mis. `password`, `token`.
    #[serde(default)]
    pub field_mask: Vec<String>,
}

impl RedactionConfig {
    /// Rule bawaan: port utuh `redaction.yaml` duku (strict posture).
    pub fn strict_default() -> Self {
        let rule = |name: &str, pattern: &str, replace: &str, exceptions: &[&str]| RedactionRule {
            name: name.to_owned(),
            pattern: pattern.to_owned(),
            replace: replace.to_owned(),
            exceptions: exceptions.iter().map(|s| (*s).to_owned()).collect(),
        };

        Self {
            rules: vec![
                rule(
                    "credit_card_visa",
                    r"\b4[0-9]{12}(?:[0-9]{3})?\b",
                    "CARD_***",
                    &[],
                ),
                rule(
                    "credit_card_mastercard",
                    r"\b5[1-5][0-9]{14}\b",
                    "CARD_***",
                    &[],
                ),
                rule(
                    "credit_card_generic",
                    r"\b(?:\d[ -]*?){13,16}\b",
                    "CARD_***",
                    &[],
                ),
                rule(
                    "nik",
                    r"\b\d{16}\b",
                    "NIK_***",
                    &["ORD-", "SKU-", "INV-", "TRX-"],
                ),
                rule(
                    "npwp",
                    r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b",
                    "NPWP_***",
                    &[],
                ),
                rule(
                    "email",
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
                    "***@***",
                    &[],
                ),
                rule(
                    "phone_id",
                    r"\b(\+62|62|0)8[1-9][0-9]{6,10}\b",
                    "PHONE_***",
                    &[],
                ),
                rule(
                    "jwt",
                    "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
                    "TOKEN_***",
                    &[],
                ),
                rule(
                    "api_key",
                    r"\b(sk-[A-Za-z0-9]{20,}|pk_[A-Za-z0-9]{20,}|key-[A-Za-z0-9]{20,})\b",
                    "KEY_***",
                    &[],
                ),
            ],
            field_mask: [
                "password", "passwd", "secret", "token", "api_key", "cvv", "cvc",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        }
    }
}

/// Rule yang sudah terkompilasi jadi regex.
#[derive(Clone)]
struct CompiledRule {
    regex: regex::Regex,
    replace: String,
    exceptions: Vec<String>,
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRule")
            .field("regex", &self.regex.as_str())
            .field("replace", &self.replace)
            .field("exceptions", &self.exceptions)
            .finish()
    }
}

/// Engine redaksi: config terkompilasi + level. Murah untuk dibagikan
/// (`Clone`); regex dikompilasi sekali saat dibuat.
#[derive(Debug, Clone)]
pub struct Redactor {
    level: RedactionLevel,
    rules: Vec<CompiledRule>,
    field_mask: Vec<String>,
}

impl Redactor {
    /// Kompilasi config → engine. Regex invalid = error di sini supaya mati
    /// di boot, bukan panic di tengah request.
    pub fn new(config: RedactionConfig, level: RedactionLevel) -> anyhow::Result<Self> {
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in config.rules {
            let regex = regex::Regex::new(&rule.pattern)
                .with_context(|| format!("rule redaksi `{}`: regex invalid", rule.name))?;
            rules.push(CompiledRule {
                regex,
                replace: rule.replace,
                exceptions: rule.exceptions,
            });
        }
        Ok(Self {
            level,
            rules,
            field_mask: config.field_mask,
        })
    }

    /// Engine bawaan (port `redaction.yaml` duku) pada level `level`.
    pub fn default_rumman(level: RedactionLevel) -> anyhow::Result<Self> {
        Self::new(RedactionConfig::strict_default(), level)
    }

    /// Baca env `REDACTION_LEVEL` + `REDACTION_CONFIG`; kosong = level
    /// `strict` + rule bawaan. Nilai yang tidak valid = error (fail-closed).
    pub fn from_env() -> anyhow::Result<Self> {
        let level = match non_empty_env("REDACTION_LEVEL") {
            Some(raw) => raw.parse::<RedactionLevel>()?,
            None => RedactionLevel::Strict,
        };

        let config = match non_empty_env("REDACTION_CONFIG") {
            None => RedactionConfig::strict_default(),
            Some(source) => {
                let text = load_config_text(&source)
                    .with_context(|| format!("REDACTION_CONFIG `{source}` tidak bisa dipakai"))?;
                serde_json::from_str(&text)
                    .with_context(|| format!("REDACTION_CONFIG `{source}` bukan JSON valid"))?
            }
        };

        Self::new(config, level)
    }

    pub fn level(&self) -> RedactionLevel {
        self.level
    }

    /// Set level pada engine hasil `from_env` — level eksplisit dari `Boot`
    /// menang atas env `REDACTION_LEVEL`.
    pub fn with_level(mut self, level: RedactionLevel) -> Self {
        self.level = level;
        self
    }

    /// Redact satu string di field `field` — titik inti engine, perilaku
    /// identik duku:
    ///
    /// 1. level `none` → tidak disentuh;
    /// 2. nama field kena field mask → seluruh nilai [`REDACTED`]
    ///    (berlaku di strict maupun trusted);
    /// 3. level `strict` → semua rule regex diurutan config, rule dengan
    ///    exception prefix dilewati bila nilai diawali prefix itu.
    pub fn redact_string(&self, field: &str, value: &str) -> String {
        if self.level == RedactionLevel::None {
            return value.to_owned();
        }

        let lower = field.to_ascii_lowercase();
        if !lower.is_empty()
            && self
                .field_mask
                .iter()
                .any(|mask| mask.as_str().eq_ignore_ascii_case(&lower))
        {
            return REDACTED.to_owned();
        }

        if self.level != RedactionLevel::Strict {
            return value.to_owned();
        }

        let mut out = value.to_owned();
        for rule in &self.rules {
            if rule.exceptions.iter().any(|prefix| out.starts_with(prefix)) {
                continue;
            }
            out = rule
                .regex
                .replace_all(&out, rule.replace.as_str())
                .into_owned();
        }
        out
    }

    /// Scan rekursif seluruh [`Value`] — setiap string di object, array
    /// (elemen mewarisi nama field induknya), dan nilai scalar lain yang
    /// berupa string di-redact. Return `true` bila ada yang berubah.
    pub fn redact_value(&self, value: &mut Value, field: &str) -> bool {
        match value {
            Value::String(s) => {
                let redacted = self.redact_string(field, s);
                let changed = redacted != **s;
                *s = redacted;
                changed
            }
            Value::Object(map) => {
                let mut changed = false;
                for (key, child) in map.iter_mut() {
                    changed |= self.redact_value(child, key);
                }
                changed
            }
            Value::Array(items) => {
                let mut changed = false;
                for item in items.iter_mut() {
                    changed |= self.redact_value(item, field);
                }
                changed
            }
            _ => false,
        }
    }

    /// Mapping event log (message + fields, bentuk bebas) → map ter-redact.
    /// Dipakai layer telemetry; dipublikasikan juga untuk consumer yang
    /// menulis payload non-tracing (mis. emit event) sebelum dikirim.
    pub fn redact_map(&self, map: &Map<String, Value>) -> Map<String, Value> {
        let mut value = Value::Object(map.clone());
        self.redact_value(&mut value, "");
        match value {
            Value::Object(map) => map,
            _ => unreachable!("input selalu Object"),
        }
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Baca sumber config: JSON inline (mulai `{`) atau path file.
fn load_config_text(source: &str) -> anyhow::Result<String> {
    if source.trim_start().starts_with('{') {
        Ok(source.to_owned())
    } else {
        std::fs::read_to_string(source)
            .with_context(|| format!("REDACTION_CONFIG `{source}` tidak bisa dibaca"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn strict() -> Redactor {
        Redactor::default_rumman(RedactionLevel::Strict).unwrap()
    }

    #[test]
    fn email_di_message_ter_redact() {
        let redactor = strict();
        assert_eq!(
            redactor.redact_string("message", "login sukses untuk budi@example.com ya"),
            "login sukses untuk ***@*** ya"
        );
    }

    #[test]
    fn token_bearer_dan_jwt_ter_redact() {
        let redactor = strict();
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            redactor.redact_string("message", &format!("Bearer {jwt}")),
            "Bearer TOKEN_***"
        );
        // field `token` kena field mask juga, token apa pun isinya
        assert_eq!(redactor.redact_string("token", "abc123"), REDACTED);
    }

    #[test]
    fn field_mask_password_case_insensitive() {
        let redactor = strict();
        assert_eq!(redactor.redact_string("password", "rahasia123"), REDACTED);
        assert_eq!(redactor.redact_string("PASSWORD", "rahasia123"), REDACTED);
        assert_eq!(redactor.redact_string("api_key", "anything-here"), REDACTED);
        // field yang tidak dimask tetap diproses rule
        assert_eq!(
            redactor.redact_string("note", "sk-RxK9mPt2VqLw8bNc4ZaJ6fYd"),
            "KEY_***"
        );
    }

    #[test]
    fn context_bersarang_discan_rekursif() {
        let redactor = strict();
        let mut event = json!({
            "message": "order dibuat oleh sari@example.com",
            "context": {
                "user": {
                    "email": "sari@example.com",
                    "password": "super-ampat",
                    "profile": { "phone": "081234567890" }
                },
                "labels": ["wilayah-jakarta", "prioritas"]
            }
        });
        assert!(redactor.redact_value(&mut event, ""));
        assert_eq!(event["message"], "order dibuat oleh ***@***");
        assert_eq!(event["context"]["user"]["email"], "***@***");
        assert_eq!(event["context"]["user"]["password"], REDACTED);
        assert_eq!(event["context"]["user"]["profile"]["phone"], "PHONE_***");
        // array tidak rusak, isinya tetap utuh
        assert_eq!(event["context"]["labels"][0], "wilayah-jakarta");
    }

    /// Jalur layer telemetry: `redact_map` atas bentuk event duku (message +
    /// `context.*` + label) — email di label array maupun di field bersarang
    /// harus kena rule strict, bukan hanya di message.
    #[test]
    fn email_di_context_dan_label_ter_redact() {
        let redactor = strict();
        let map = json!({
            "message": "pesan masuk",
            "context": {
                "labels": ["prioritas", "dari budi@example.com"],
                "contact": { "email": "sari@example.com" },
                "note": "balas ke sari@example.com secepatnya",
            },
        })
        .as_object()
        .unwrap()
        .clone();

        let out = redactor.redact_map(&map);
        assert_eq!(out["context"]["labels"][1], "dari ***@***");
        assert_eq!(out["context"]["contact"]["email"], "***@***");
        assert_eq!(out["context"]["note"], "balas ke ***@*** secepatnya");
        // Nilai bersih tidak berubah.
        assert_eq!(out["context"]["labels"][0], "prioritas");
        assert_eq!(out["message"], "pesan masuk");
    }

    /// Token pada field bersarang kena field mask tanpa peduli huruf besar
    /// kecil, termasuk elemen array di bawah field `token` (elemen array
    /// mewarisi nama field induknya).
    #[test]
    fn token_bersarang_case_insensitive_ter_mask() {
        let redactor = strict();
        let mut event = json!({
            "context": {
                "auth": { "Token": "abc123", "nested": { "API_KEY": "xyz-789" } },
                "token": ["t-1", "t-2"],
            },
            "message": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        });
        assert!(redactor.redact_value(&mut event, ""));
        assert_eq!(event["context"]["auth"]["Token"], REDACTED);
        assert_eq!(event["context"]["auth"]["nested"]["API_KEY"], REDACTED);
        assert_eq!(event["context"]["token"][0], REDACTED);
        assert_eq!(event["context"]["token"][1], REDACTED);
        // String bearer di message tetap kena rule JWT strict.
        assert_eq!(event["message"], "Bearer TOKEN_***");
    }

    /// Password bersarang — sebagai nilai field maupun elemen array di
    /// bawah field `password` — seluruhnya diganti token redaksi.
    #[test]
    fn password_bersarang_dan_array_ter_mask() {
        let redactor = strict();
        let mut event = json!({
            "context": {
                "credentials": { "password": "super-ampat" },
                "password": ["rahasia-1", "rahasia-2"],
            }
        });
        assert!(redactor.redact_value(&mut event, ""));
        assert_eq!(event["context"]["credentials"]["password"], REDACTED);
        assert_eq!(event["context"]["password"][0], REDACTED);
        assert_eq!(event["context"]["password"][1], REDACTED);
    }

    /// Level berlaku rekursif juga: `trusted` hanya mem-mask field di
    /// kedalaman berapa pun (rule teks dilewati), `none` tidak menyentuh
    /// apa pun — termasuk yang seharusnya ter-mask di strict/trusted.
    #[test]
    fn level_trusted_dan_none_berlaku_rekursif() {
        let event = || {
            json!({
                "message": "email: budi@example.com",
                "context": { "user": { "email": "budi@example.com", "password": "x" } },
            })
        };

        let trusted = Redactor::default_rumman(RedactionLevel::Trusted).unwrap();
        let mut trusted_event = event();
        assert!(trusted.redact_value(&mut trusted_event, ""));
        assert_eq!(trusted_event["message"], "email: budi@example.com");
        assert_eq!(
            trusted_event["context"]["user"]["email"],
            "budi@example.com"
        );
        assert_eq!(trusted_event["context"]["user"]["password"], REDACTED);

        let none = Redactor::default_rumman(RedactionLevel::None).unwrap();
        let mut none_event = event();
        assert!(!none.redact_value(&mut none_event, ""));
        assert_eq!(none_event, event());
    }

    #[test]
    fn level_trusted_hanya_field_mask() {
        let redactor = Redactor::default_rumman(RedactionLevel::Trusted).unwrap();
        assert_eq!(
            redactor.redact_string("message", "email: budi@example.com"),
            "email: budi@example.com"
        );
        assert_eq!(redactor.redact_string("password", "x"), REDACTED);
    }

    #[test]
    fn level_none_mengembalikan_utuh() {
        let redactor = Redactor::default_rumman(RedactionLevel::None).unwrap();
        assert_eq!(
            redactor.redact_string("password", "rahasia@example.com"),
            "rahasia@example.com"
        );
    }

    #[test]
    fn exception_prefix_meloloskan_rule_nik() {
        let redactor = strict();
        // NIK rule punya exception `ORD-` — tapi generic card rule tetap
        // menangkap digit 13-16 (posture fail-closed, urutan sama duku).
        let redacted = redactor.redact_string("message", "3210987654321098");
        assert_eq!(redacted, "CARD_***");

        // exception bekerja saat tidak ada rule lain yang menangkap.
        let mut config = RedactionConfig::strict_default();
        config.rules.retain(|r| r.name == "nik");
        let nik_only = Redactor::new(config, RedactionLevel::Strict).unwrap();
        assert_eq!(
            nik_only.redact_string("ref", "ORD-3210987654321098"),
            "ORD-3210987654321098"
        );
        assert_eq!(nik_only.redact_string("ref", "3210987654321098"), "NIK_***");
    }

    #[test]
    fn config_custom_dari_json() {
        let config: RedactionConfig = serde_json::from_str(
            r#"{
                "rules": [{"name": "nip", "pattern": "\\b1980\\d{4}\\b", "replace": "NIP_***"}],
                "field_mask": ["ssn"]
            }"#,
        )
        .unwrap();
        let redactor = Redactor::new(config, RedactionLevel::Strict).unwrap();
        assert_eq!(
            redactor.redact_string("note", "nip 19800101"),
            "nip NIP_***"
        );
        assert_eq!(redactor.redact_string("ssn", "123"), REDACTED);
    }

    #[test]
    fn level_dari_string() {
        assert_eq!(
            "strict".parse::<RedactionLevel>().unwrap(),
            RedactionLevel::Strict
        );
        assert_eq!(
            "TRUSTED ".parse::<RedactionLevel>().unwrap(),
            RedactionLevel::Trusted
        );
        assert_eq!(
            "none".parse::<RedactionLevel>().unwrap(),
            RedactionLevel::None
        );
        assert!("brutal".parse::<RedactionLevel>().is_err());
    }

    #[test]
    fn nilai_non_string_tak_disentuh() {
        let redactor = strict();
        let mut event = json!({"count": 42, "ok": true, "ratio": 0.5, "null": null});
        assert!(!redactor.redact_value(&mut event, ""));
        assert_eq!(
            event,
            json!({"count": 42, "ok": true, "ratio": 0.5, "null": null})
        );
    }
}

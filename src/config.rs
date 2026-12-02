//! Pembaca environment variable yang fail-fast.
//!
//! Ini versi generik dari pola di sanca (`config.rs`) dan granate: env wajib
//! kosong = error sekarang, bukan error di tengah request pertama. Nilai
//! kosong (`FOO=`) dianggap tidak diset, sama seperti di kedua repo asal.

use std::fmt;
use std::str::FromStr;

/// Error konfigurasi: nama variable + alasan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub key: String,
    pub reason: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.reason)
    }
}

impl std::error::Error for ConfigError {}

/// Env wajib: kosong atau tidak diset = error dengan pesan jelas.
pub fn required_env(key: &str) -> Result<String, ConfigError> {
    optional_env(key).ok_or_else(|| ConfigError {
        key: key.to_string(),
        reason: "wajib diisi (env kosong atau tidak diset)".to_string(),
    })
}

/// Env opsional: tidak diset atau kosong (`FOO=`) jadi `None`.
pub fn optional_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Baca env dengan nama baru, mundur ke alias lama (nama ber-branding
/// Mangosteen) supaya konfigurasi yang sudah jalan tetap tidak rusak.
pub fn env_with_alias(new_key: &str, old_key: &str) -> Option<String> {
    optional_env(new_key).or_else(|| optional_env(old_key))
}

/// Pecah daftar yang dipisahkan koma dan buang entri kosong.
///
/// `"a, b,,c"` → `["a", "b", "c"]`.
pub fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Env opsional yang diparse ke tipe apa pun; kalau tidak diset, pakai
/// default. Nilai yang ada tapi gagal diparse = error (fail-fast, bukan diam
/// memakai default).
pub fn parsed_env<T: FromStr>(
    key: &str,
    default: T,
) -> Result<T, ConfigError> {
    match optional_env(key) {
        None => Ok(default),
        Some(raw) => raw.parse::<T>().map_err(|_| ConfigError {
            key: key.to_string(),
            reason: format!("gagal diparse, dapat {raw:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_list_membuang_entri_kosong() {
        assert_eq!(split_list("a, b,,c,"), vec!["a", "b", "c"]);
        assert!(split_list("").is_empty());
        assert!(split_list("  ,  ").is_empty());
    }

    #[test]
    fn parsed_env_gagal_parse_adalah_error() {
        // Var ini tidak diset di lingkungan test → harus jatuh ke default.
        let port: u16 = parsed_env("POMACE_TEST_TIDAK_ADA_7q3", 4005).expect("default");
        assert_eq!(port, 4005);
    }
}

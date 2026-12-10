# AGENTS.md — Pomace (kit service Rumman · Rust, lib-only)

Dokumen ini sumber kebenaran pomace. Baca utuh sebelum menulis kode.

---

## 1. Tujuan kit + prinsip

Pomace = ampas perasan buah. Setiap service Rumman (duku, salak, orange, lime,
dst) memeras pomace yang sama sebagai bahan dasar: config, telemetry, health,
auth, registry — hal yang tadinya ditulis ulang di granate, salak, dan
sejenisnya.

Prinsip yang tidak bisa ditawar:

1. **Tidak ada business logic di pomace.** Pomace tidak tahu apa itu produk,
   order, pembayaran, atau marketplace. Kalau sebuah konstanta menyebut domain
   bisnis, itu salah tempat.
2. **Fail-closed.** Route yang tidak terdaftar di registry ditolak (bukan
   dilewati). Permission yang tidak deklarasikan = route tertutup. Env wajib
   yang kosong = proses mati di boot, bukan error di tengah request pertama.
3. **Satu tempat untuk auth.** Verifikasi JWT ada di sini saja. Service lain
   tidak menulis ulang parsing JWKS, refresh `kid`, atau deserializer role.
4. **DB-free.** Pomace tidak boleh punya dependency database. Service yang
   butuh pool menyambungnya sendiri; pomace hanya menyediakan wiring non-DB.
5. **Rust tanpa kejutan.** Lib crate (tanpa binari), API kecil, error yang
   bisa di-`?`-kan, dan dependency seminimal mungkin.

## 2. Kontrak JWT ekosistem

Diverifikasi JWT harus identik di semua service. Kontrak:

- **Algoritma RS256**, kunci publik didapat dari JWKS IAM (sanca / penerus
  Mangosteen) di `GET /.well-known/jwks.json`.
- **`kid` wajib** di header token. Token tanpa `kid` ditolak; `kid` yang tidak
  ada di cache JWKS memicu refresh sekali, lalu ditolak kalau tetap tidak ada —
  jadi rotasi key di IAM tidak memaksa restart service.
- **`aud` = app slug dari sanca.** Nilai aud wajib ada; kalau
  `IAM_JWT_AUDIENCE` diset, nilainya juga dicek. **`None` = nilai bebas** —
  pengecekan nilai dimatikan (`validate_aud = false`), tetapi token tanpa
  klaim `aud` tetap 401 (aud tidak jadi opsional). Token lintas app bukan milik
  route ini.
- **`iss` opsional** — dicek hanya kalau `IAM_JWT_ISSUER` diset; kalau diset,
  klaim `iss` wajib ada dan harus cocok (token tanpa `iss` ikut 401,
  fail-closed). Kalau tidak diset, `iss` apa pun lolos.
- **`exp` dan `sub` selalu wajib.**
  (Semua baris di atas teruji di `tests/consumer.rs`.)
- **`role` string-or-array.** Provider lama (Mangosteen) mengirim string
  tunggal, sanca mengirim array; string kosong/null/absen = tanpa role.
  Semua dinormalisasi ke `Vec<String>` lewat deserializer khusus — jangan
  ubah semantik ini. Konteks: granate issue #9 mempopulerkan normalisasi ini
  setelah token Mangosteen dan token sanca bertabrakan di granate.

Env yang mengisi `AuthConfig`: `IAM_URL`, `IAM_JWKS_URL` (wajib),
`IAM_JWT_ISSUER`, `IAM_JWT_AUDIENCE` (opsional), `MUTATING_ROLES`
(default `admin,superadmin`; `["*"]` = semua role boleh mutasi).

## 3. Kontrak event v0

Pesan lintas service (di masa depan, lewat queue) mengikuti kontrak ini:

- **Topik: `rumman.<domain>.<event>`** — contoh
  `rumman.catalog.product_created`, `rumman.inventory.stock_low`.
  Huruf kecil, snake_case untuk `<event>`, singular untuk `<domain>`.
- **Envelope:**

  ```json
  {
    "event_id": "<uuid v7>",
    "occurred_at": "<RFC3339>",
    "producer": "<app slug dari sanca>",
    "data": { "...": "..." }
  }
  ```

  Envelope tidak pernah berubah bentuk; isi `data` bebas milik domain.
- **SKU immutable lowercase slug sebagai join key.** Katalog dan inventory
  berhubungan lewat SKU — string lowercase, tanpa spasi, tidak pernah diubah
  setelah dibuat. Join pakai SKU, bukan id internal (id boleh beda antar
  service).

Kontrak ini masih v0: belum ada transport resmi (NATS/kafka/apa pun). Yang
sudah dikunci hanya bentuk topik dan envelope, supaya producer yang ditulis
sekarang tidak perlu dimigrasi nanti.

**Implementasi kit (`pomace::events`).** Bentuk envelope hidup di
`src/events.rs`; topik dan payload tetap milik service:

```rust
use pomace::events::Envelope;

let event = Envelope::new("salak", StockChanged { .. }); // event_id uuid v7, occurred_at = now
let (name, msg_id) = event.msg_id_header();              // ("Nats-Msg-Id", event_id)
```

Pomace tidak membawa NATS client: `msg_id_header()` hanya mengembalikan
nama header + nilai untuk dimasukkan ke `HeaderMap` service. Producer yang
punya waktu kejadian lebih otentik (baris movement, bukan `now()`) boleh
mengisi `occurred_at`/`event_id` langsung; selebihnya pakai `new()`.

## 4. Checklist `boot()`

Urutan wiring yang benar di setiap service (di pomace: config → telemetry →
health dulu; sisanya di consumer):

1. **config** — `required_env`/`optional_env` dari `pomace::config`; env wajib
   kosong = gagal sekarang.
2. **telemetry** — `pomace::telemetry::init` sebelum jalur kode lain, supaya
   error boot ikut tercatat. `pretty` di dev, JSON di prod. Redaksi otomatis
   menyala default `strict` (lihat §5) — tidak perlu wiring tambahan.
3. **health** — merge `pomace::health::router()` (`/healthz` + `/readyz`).
4. **auth** — `AuthState::from_config` (fetch JWKS sekali saat boot), lalu
   pasang `jwt_middleware` pada route yang butuh identitas.
5. **registry** — daftarkan route + permission di `pomace::registry` sebelum
   route bisa di-hit; route tak terdaftar = tertutup.

Consumer menyusun (identik dengan doctest di `boot()`):

```rust
use std::sync::Arc;
use axum::{Extension, Router, http::Method, routing::get};

let _iam_url = pomace::config::required_env("IAM_URL")?; // 1. config
let auth = Arc::new(AuthState::from_config(AuthConfig::from_env()?).await?); // 4. auth
let registry = Arc::new(Registry::new(vec![RouteDef::protected(
    Method::GET, "/api/ping", "ping:read",
)])); // 5. registry

let app = pomace::boot(pomace::Boot::new("pome").json()) // 2+3. telemetry + health
    .merge(
        Router::new()
            .route("/api/ping", get(|| async { "pong" }))
            .route_layer(axum::middleware::from_fn(pomace::registry::enforce))
            .layer(axum::middleware::from_fn(pomace::auth::jwt_middleware))
            .layer(Extension(auth))
            .layer(Extension(registry)),
    );
pomace::serve("0.0.0.0:4005", app).await?;
```

Opsional di `Boot` (default mati, response/log tak berubah saat mati):
`Boot::new("pome").request_id(true).http_trace(true)` — layer tower-http
`x-request-id` dan trace HTTP. Registry/auth di contoh di atas hanya
membungkus route API; health dari `boot()` tetap di luar keduanya supaya
`/healthz` + `/readyz` bisa dicek tanpa token.

## 5. Redaksi log (`pomace::redact`)

Aturan alur log ekosistem:

- **Log first-party = file → Alloy → Loki; duku hanya untuk sumber untrusted.**
  Service Rumman menulis lognya sendiri (sudah ter-redact) dan mengirimnya ke
  Loki lewat Alloy. Engine duku tetap dipakai untuk log dari sumber untrusted
  (chat pelanggan, payload marketplace), bukan untuk menggantikan jalur ini.
- **Redaksi menyala default lewat `boot()`.** Setiap event yang lewat
  `tracing` dirender oleh layer pomace: semua field string (message,
  `context.*`, label, field bersarang, elemen array) discan rekursif SEBELUM
  baris ditulis — service tidak bisa lupa mem-redact.
- **Level:**

  | Level | Isi | Pakai di |
  |---|---|---|
  | `strict` (default) | semua rule regex + field mask (`password`, `token`, `secret`, `cvv`, … → `***REDACTED***`) | dev & prod |
  | `trusted` | field mask saja — pengirim dianggap sudah menyaring message | opsional |
  | `none` | tanpa redaksi | dev saja, **jangan prod** |

- **Konfigurasi (env, dibaca saat boot; invalid = mati di boot):**
  - `REDACTION_LEVEL` = `strict|trusted|none`, default `strict`. Level di
    `Boot::redaction()` menang atas env ini.
  - `REDACTION_CONFIG` = path file JSON atau JSON inline (mulai `{`) berisi
    `{"rules": [{"name","pattern","replace","exceptions"}], "field_mask": []}`.
    Kosong = rule bawaan (port `redaction.yaml` duku: email, JWT/Bearer,
    api key, phone ID, NIK, NPWP, kartu kredit + field mask).
  - Untuk payload non-tracing (emit event, kirim ke luar) panggil sendiri:
    `Redactor::from_env()?` lalu `redactor.redact_value(&mut value, "")`.
- Rule adalah data (serde), bukan business logic: tidak ada konstanta domain
  di pomace — pattern diberikan oleh config/service.

## 6. Batas

- Jangan taruh business logic di pomace. Punya sendiri? Salak, duku, orange,
  lime — pomace bukan tempatnya.
- Jangan tambah dependency database, ORM, atau template engine ke pomace.
- Jangan duplikat kontrak JWT di service lain; import pomace.
- Perubahan kontrak di dokumen ini wajib lewat PR dan disepakati, karena
  semua saudara ikut menanggung.

---

## 7. Versioning (semver + MSRV)

Status sekarang pre-1.0 (`0.1.x`): API di bawah dibekukan sebagai kontrak
1.0, tetapi jaminan semver penuh baru berlaku sejak rilis 1.0 (tiket
rilis di luar scope fase ini). Sampai tag 1.0 terbit, perlakukan daftar ini
sebagai "tidak akan diubah diam-diam" — perubahan tetap lewat PR.

**Kontrak publik 1.0** (tidak boleh dihapus/diubah tanda tangannya tanpa
major bump):

- Crate root: `boot`, `serve`, `Boot`, `Envelope`, `msg_id_header`,
  `Uuid`, `OffsetDateTime`.
- Modul: `config`, `telemetry`, `health`, `auth`, `registry`, `redact`,
  `events` — termasuk `auth::{AuthConfig, AuthState, jwt_middleware, Claims,
  AuthenticatedUser, has_scope, role_allowed}`, `events::{Envelope,
  MSG_ID_HEADER, msg_id_header}`, `health::{router, set_ready}`,
  `registry::{Registry, RouteDef, Verdict, enforce}`,
  `redact::{Redactor, RedactionConfig, RedactionLevel, RedactionRule,
  REDACTED}`, `telemetry::{init, LogFormat}`,
  `config::{required_env, optional_env, env_with_alias, split_list,
  parsed_env, ConfigError}`.
- Bukan kontrak: item privat dan item `#[doc(hidden)]` (mis.
  `auth::fetch_jwks`). Boleh berubah kapan saja.

**Tipe `uuid`/`time`:** pomace me-re-export `pub use uuid::Uuid;` dan
`pub use time::OffsetDateTime;` di crate root, supaya consumer tidak terikat
versi crate asalnya. Upgrade `uuid`/`time` dalam major yang sama = minor
pomace; naik major crate itu = major pomace, kecuali consumer hanya memakai
tipe lewat re-export pomace (tetap diumumkan sebagai major agar aman).

**MSRV:** `rust-version = "1.89.0"` di `Cargo.toml`. Angka ini BUKAN lantai
edition 2024 (1.85) melainkan floor aktual dependency: `uuid` 1.29.x
(pin ekosistem sanca/salak) menuntut rustc 1.89; `time`/`icu_*` ikut di
bawahnya. Naik dari 1.85 → 1.89 diputuskan pra-1.0 saat CI matrix MSRV
ditambahkan (refs #12 / #6). MSRV tidak pernah diturunkan. Menaikkan MSRV
hanya boleh di rilis minor dengan catatan di release notes, atau major bila
digabung breaking change lain — tidak pernah diam-diam di patch.

**Semver setelah 1.0:**

- **PATCH** — fix bug/docs/internal; tanpa perubahan API publik, tanpa
  kenaikan MSRV, tanpa perubahan semantik fail-closed/JWT/envelope.
- **MINOR** — hanya penambahan: item publik baru, varian baru, field `Boot`
  baru dengan default (pola resmi `Boot { ..Default::default() }` membuat
  penambahan field tidak mematahkan consumer yang mengikutinya), upgrade
  dependency dalam major yang sama.
- **MAJOR** — menghapus/mengganti nama item publik, mengubah signature atau
  semantik kontrak (JWT §2, envelope §3, fail-closed registry, redaction
  §5, urutan `boot()` §4), mengubah bentuk wire envelope, atau menaikkan
  MSRV/major dependency yang menyentuh tipe publik.

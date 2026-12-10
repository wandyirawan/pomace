# Ampas yang jadi bahan dasar: kit service Rumman

[![CI](https://github.com/wandyirawan/pomace/actions/workflows/ci.yml/badge.svg)](https://github.com/wandyirawan/pomace/actions/workflows/ci.yml)
[![Powered by Rust](https://img.shields.io/badge/powered%20by-Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

**pomace** = ampas perasan buah. Ampasnya apel, apel yang jadi sidu; ampasnya
jeruk, jeruk yang jadi limau. Di ekosistem Rumman, pomace adalah ampasnya:
bahan dasar yang diperas ulang oleh setiap service.

Isinya hal-hal yang selalu ditulis ulang tiap bikin service baru:

- **config** — baca env, fail-fast kalau yang wajib kosong
- **telemetry** — init tracing, `pretty` di dev / JSON di prod
- **health** — `/healthz` + `/readyz`, jadi pemisah route publik
- **auth** — middleware JWT (RS256 + JWKS) yang diekstrak dari granate,
  pola auth sanca
- **registry** — skeleton registry route → permission, fail-closed ala RBAC sanca
- **redact** — redaksi log otomatis (port engine duku): semua nilai string
  di event tracing di-scan rekursif sebelum ditulis; level
  `strict|trusted|none`, default `strict` via `boot()`
- **events** — envelope kontrak v0 (`event_id` uuid v7, `occurred_at`
  RFC3339, `producer`, `data`) + helper header `Nats-Msg-Id` untuk dedupe
  JetStream. Tanpa NATS client: service yang menyambung sendiri.

## Sketsa pemakaian

```rust
use pomace::{boot, serve, auth::{AuthConfig, AuthState}};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let auth = AuthState::from_config(AuthConfig::from_env()?).await?;

    let app = boot(Boot { service: "pome", ..Default::default() })
        .merge(pome::routes())
        .layer(axum::middleware::from_fn_with_state(
            auth, pomace::auth::jwt_middleware,
        ));

    serve("0.0.0.0:4005", app).await
}
```

Emit event (bentuk envelope dari kit, isi `data` milik service):

```rust
use pomace::events::Envelope;

let event = Envelope::new("pome", ProductCreated { sku: "apel-1".into() });
let payload = serde_json::to_vec(&event)?;

let mut headers = async_nats::HeaderMap::new();
let (name, msg_id) = event.msg_id_header(); // "Nats-Msg-Id" + event_id
headers.insert(name, msg_id);

client
    .publish_with_headers("rumman.catalog.product_created", headers, payload.into())
    .await?;
```

## Status

Ekstraksi dini dari **sanca** (config, telemetry, health, filosofi registry
fail-closed) dan **granate** (middleware JWKS + Claims role fleksibel).

Statusnya pre-1.0 (`0.1.x`). Gerbang lama "tunggu konsumen pertama (duku)
menetap" sudah tidak relevan — duku ditunda dan tidak lagi menggerbang
pomace. Target 1.0 adalah fase pembekuan API + harness consumer ini,
disusul tiket rilis tersendiri (di luar scope fase ini). Sampai tag 1.0
terbit, API publik yang terdaftar di `AGENTS.md` §7 tidak diubah diam-diam,
tetapi jaminan semver penuh baru berlaku sejak 1.0. MSRV: Rust 1.85
(edition 2024).

## Saudara-saudaranya

| Service | Isi |
|---|---|
| **sanca** | IAM — sumber JWKS, role, permission |
| **granate** | media |
| **pome** | katalog |
| **salak** | inventory |
| **orange** | order |
| **lime** | pembayaran |
| **duku** | layanan konsumen |
| **jambu** | integrasi marketplace |

## Lisensi

Apache-2.0 — lihat [LICENSE](LICENSE).

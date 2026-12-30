# Changelog — acme-dns-rust

## [1.3.1] — 2026-12-30

This maintenance release upgrades the embedded ACME TLS stack (`rustls-acme` and `rcgen`) for dependency hygiene and forward compatibility with Let's Encrypt's December 2026 cryptographic algorithm recommendations.

### 🔐 Cryptography & ACME Stack Upgrade
- **Upgraded `rustls-acme` (`0.11.1 -> 0.16.0`) and `rcgen` (`0.13.2 -> 0.14.12`)**:
  - End-entity HTTPS certificates issued via `tls = "letsencrypt"` now default to **ECDSA P-384** (`KeyType::EcdsaP384`), aligning directly with Let's Encrypt's `2026-12-03` guidance.
  - Adds crate-level support for selectable `KeyType` / ACME profiles (`EcdsaP256`, `EcdsaP384`, `Rsa2048`, `Rsa3072`, `Rsa4096`, and `MlDsa44` for staging MTCs) and atomic `DirCache` writes via `tempfile`.
  - Note: ACME account keys and ephemeral `TLS-ALPN-01` challenge certificates inside `rustls-acme 0.16.0` remain ECDSA P-256.
  - Operational note: Because `DirCache` keys now include `CertType`, existing `0.11` caches will automatically trigger issuance of a fresh ECDSA P-384 certificate on first startup.
- **Explicit PQC `CryptoProvider` Wiring (`src/main.rs`)**: Switched `AcmeConfig::new(...)` to `AcmeConfig::new_with_provider(..., Arc::new(acme_dns_rust::tls::build_pqc_crypto_provider()))` so the `aws-lc-rs` provider prioritizing `X25519MLKEM768` and `SECP256R1MLKEM768` is passed explicitly into `rustls-acme`.
- **Dependency Hygiene (`Cargo.toml`)**: Enabled the `webpki-roots` feature directly on `rustls-acme` and removed the unused direct `webpki-roots 0.26` dependency (eliminating duplicate `webpki-roots` entries and the `cargo::unused_dependencies` warning).

### 🧪 Tests
- Added `test_acme_default_cert_type_is_ecdsa_p384` in `src/tls.rs` asserting that `rustls_acme::CertType::default().key_type` remains `KeyType::EcdsaP384`.

---

## [1.3.0] / acme-dns-client-rust [1.1.0] — 2026-12-16

This release introduces **Post-Quantum Cryptography (TLS 1.3 ML-KEM)** across both the server (`acme-dns-rust`) and CLI client (`acme-dns-client-rust`), removes legacy `ring`/`openssl` TLS backends, eliminates panics on startup/shutdown in `main.rs`, resolves all reported RustSec advisories, and modernizes codebase idioms under Rust 2024.

### 🔐 Post-Quantum Cryptography (NIST FIPS 203)
- **Unified PQC TLS 1.3 Provider (`src/tls.rs`, `aws-lc-rs` + `prefer-post-quantum`)**: Configured `rustls` (`0.23.49`), `tokio-rustls` (`0.26.6`), `rustls-acme` (`0.11` with `aws-lc-rs`), `rcgen`, and `sqlx-core` (`0.9.1`) to use `aws-lc-rs` instead of `ring`, prioritizing hybrid post-quantum key exchange groups:
  1. `X25519MLKEM768` (primary)
  2. `SECP256R1MLKEM768` (secondary PQC fallback)
  3. Classical groups (`X25519`, `SECP256R1`, `SECP384R1`) for backward compatibility.
- **PQC Client Transport (`acme-dns-client-rust`)**: Migrated `reqwest` from `native-tls`/OpenSSL to `rustls-tls-webpki-roots-no-provider` with the same `aws-lc-rs` PQC `CryptoProvider`, ensuring post-quantum key exchange for `/register` and `/update` API calls.
- **Boot Observability**: `acme-dns-rust` logs the active `kx_groups` list at startup (`TLS 1.3 Post-Quantum enabled — kx_groups: [...]`).

### 🔒 Security & Supply Chain Hardening
- **Zero Vulnerabilities (`cargo audit`)**: Upgraded `hickory-server` / `hickory-net` / `hickory-proto` / `hickory-resolver` (`0.26.1 -> 0.26.4`), `sqlx-*` / `libsqlite3-sys` (`0.30.1 -> 0.40.0`, resolving **RUSTSEC-2026-0459**), `serde_json` (`1.0.151 -> 1.0.157`), `url` (`2.5.8 -> 2.5.9`), `rustix` (`1.1.4 -> 1.1.6`), and `serde`/`pin-project-lite` (eliminating all yanked crates).
- **TLS Security Fixes (`rustls` upgraded to `0.23.49`)**:
  - Resolves **RUSTSEC-2026-0346**: Prevents `Debug` implementations on client session values from exposing TLS secrets.
  - Resolves **RUSTSEC-2026-0347**: Mitigates application data leaks to outer servers upon Encrypted Client Hello (ECH) rejection.
  - Resolves **RUSTSEC-2026-0348**: Fixes excessive Brotli certificate decompression allocations (up to 1 GiB) before authentication.
  - Resolves **RUSTSEC-2026-0349**: Fixes unauthenticated ServerHello connection downgrades to classical key exchange.
- **Certificate Verification & Root Store Hardening (`rustls-webpki >= 0.103.16`, `webpki-roots >= 1.0.11`)**:
  - Resolves **RUSTSEC-2026-0382**: Ensures untrusted intermediate certificates are not accepted during chain validation.
  - Resolves **RUSTSEC-2026-0381**: Removes trust for untrusted emSign intermediate certificates.
- **Async Runtime I/O Safety (`tokio >= 1.54.1`)**:
  - Resolves **RUSTSEC-2026-0386**: Eliminates I/O safety invariant violation in `AsyncFd::new` and related constructors.
- **Zero Panics in `main.rs` Startup & Signal Handling**: Replaced `.expect()` calls on Prometheus recorder installation and Unix `SIGTERM` registration with explicit error propagation and logging.

### 🏗️ Code Quality & Rust 2024 Modernization
- **Idiomatic Prefix Stripping (`dns.rs`, `main.rs`)**: Replaced manual index slicing on `auth.` prefix with `strip_prefix()`.
- **Tuple Pattern Matching & Let Chains (`dns.rs`, `api.rs`, `main.rs`)**: Eliminated nested `if let` blocks in favor of collapsed conditions and functional parsing via `.and_then()` and `.is_some_and()`.
- **Pre-Delivery Gate Compliance**: Verified cleanly with zero warnings under `cargo fmt --all`, `cargo check --workspace`, and `cargo clippy --workspace -- -D warnings`.

### 🧪 Tests
- Added unit tests in `src/tls.rs` and `acme-dns-client-rust/src/main.rs` verifying `X25519MLKEM768` prioritization and `SECP256R1MLKEM768` availability in both the custom provider and `aws_lc_rs::default_provider()` used by `rustls-acme`.

---

## [1.2.4] — 2026-08-27

This release introduces concurrency hardening and protection against race conditions under parallel loads.

### 🔒 Security & Concurrency
- **Atomic Self-Pruning in `update_txt` (`db.rs`)**: Replaced non-atomic `SELECT COUNT(*)` / check-then-delete logic with an atomic window self-pruning query (`DELETE ... NOT IN (SELECT ... ORDER BY LastUpdate DESC LIMIT 2)`). Eliminates TOCTOU race conditions (CWE-367) when multiple validation requests for the same subdomain execute concurrently.
- **SQLite Concurrency Hardening (`db.rs`)**: Configured SQLite connections with WAL journal mode (`SqliteJournalMode::Wal`) and a 10-second `busy_timeout` to ensure non-blocking concurrent reads and resilient serialized writes under burst workloads.
- **Atomic Register Rate Limiter (`api.rs`)**: Switched the `/register` IP rate limiter from a check-then-insert pattern to atomic mutation via `DashMap`'s Entry API (`Entry::Occupied` / `Entry::Vacant`), preventing rate limit bypasses from parallel bursts (CWE-362).

### 🧪 Tests
- **Concurrent Update Test (`db.rs`)**: Added `test_update_txt_concurrent_keeps_max_2` to verify that concurrent asynchronous TXT record updates strictly enforce the maximum limit of 2 records without deadlocks or state corruption.

---

## [1.2.3] / acme-dns-client-rust [1.0.3] — 2026-08-01

This release is a comprehensive code quality, security hardening, and test coverage improvement based on a full technical audit (SSDLC/OWASP/CWE review) of both projects. No breaking changes.

### 🔒 Security
- **CORS now respects `corsorigins` config** (`api.rs`): Previously the CORS layer always used `allow_origin(Any)` (wildcard), ignoring the operator's `corsorigins` setting. The CORS policy is now built from `config.toml` — only allows `*` when explicitly declared, otherwise restricts to the listed origins. (CWE-346)
- **Storage file permissions `0o600`** (`acme-dns-client-rust`): The credentials storage JSON (`/etc/acmedns/clientstorage.json`) is now created with mode `0o600`, preventing other system users from reading stored API usernames and passwords. (CWE-732)

### ⚡ Performance & Architecture
- **Rate limiter cleanup moved to background task** (`api.rs`): The `O(n)` `retain()` call that ran on every HTTP request to purge stale IP entries from the `DashMap` has been moved to a dedicated `tokio::spawn` background task that runs every 60 seconds. This eliminates CPU spikes during DDoS scenarios with a large number of unique IPs.
- **`REGISTER_LIMITER` moved from `static OnceLock` to `AppState`** (`api.rs`): The per-IP registration rate limiter was stored as a process-global `static OnceLock<DashMap>`, which is not testable in isolation and architecturally inconsistent with the rest of the state model. It is now a proper `Arc<DashMap>` field in `AppState`.
- **Background task consolidates both rate limiter cleanups**: A single periodic task in `create_router()` handles cleanup for both the general request rate limiter and the registration rate limiter.

### 🏗️ Code Quality
- **Eliminated 6-fold code duplication in `db.rs`** (`QUAL-WARN-1`): Introduced a `map_record_row!` macro that maps a database `Row` to a `Record`. This removes 6 identical blocks spread across `get_user_by_username`, `get_user_by_subdomain`, and `list_users` (each with SQLite and Postgres arms).
- **SQL migration errors are now logged** (`db.rs`): `execute_sql` no longer silently discards all errors with `let _ =`. Errors that are not idempotent (i.e., not "already exists" / "duplicate column") are now logged at `error!()` level, making unexpected migration failures visible in production logs.
- **`warn!()` for SOA serial overflow** (`dns.rs`): If the UTC timestamp-based SOA serial ever overflows `u32::MAX` (expected to occur after ~2042), the fallback to `1` now logs a `warn!()` message instead of silently resetting the serial (which would break DNS propagation).
- **`expect()` replaces `unwrap()` in client** (`acme-dns-client-rust`): The `build_resolver()` function no longer panics with an opaque message — it now produces a clear diagnostic via `expect("Failed to build DNS resolver: invalid configuration")`.
- **Duplicate `use` import removed** (`acme-dns-client-rust`): `use tokio::io::AsyncBufReadExt` was imported twice inside the same `match` arm. Moved to the top-level import list.
- **Redundant field name fixed** (`acme-dns-client-rust`): `server_url: server_url` corrected to `server_url` (clippy `redundant_field_names`).

### 🧪 Tests
- **9 new integration tests for `db.rs`** using SQLite `:memory:` — covering `register`, `allow_from`, `update_txt`, max 2 TXT records enforcement, `delete_user`, non-existent delete, `list_users`, `get_user_by_subdomain`, and admin password operations.
- Total test count: **20 tests** (up from 10).

---



This release fixes a critical bug in the orphan account cleanup routine and improves the test suite stability.

### 🔒 Bug Fixes
- **Accidental User Deletion**: Re-architected the orphan cleanup logic. We now use a persistent `HasUpdated` flag on the `records` table instead of querying the transient `txt` table (which is subject to rotation and clearing). This prevents users who have performed updates in the past from being accidentally deleted when their active TXT records expire.
- **Database Migration**: Added migration `20260715000000_add_has_updated_to_records` to automatically add the `HasUpdated` column to the `records` table and safely backfill existing users.
- **Integration Test Path**: Fixed `cleanup_test.rs` to write its database inside the `target` directory and pre-create the SQLite file to avoid path resolution and connection failures.

---

## [1.2.0] — 2026-07-11

This release adds security defenses against registration flooding and CLI auditing enhancements.

### 🔒 Security Fixes
- **Orphan Accounts Cleaner (Garbage Collection)**: Added a background cleaner thread that periodically purges accounts registered via `/register` that have not performed a TXT challenge update within a configured timeout (default: 30 minutes). Enabled by default (`cleanup_orphans = true`, `orphan_timeout_mins = 30`).
- **SQLite Schema Migration Fix**: Re-architected migrations (`20260711000000_add_created_at_to_records.sql`) to avoid adding dynamic non-constant defaults (`CURRENT_TIMESTAMP`) directly inside SQLite `ALTER TABLE ADD COLUMN` queries, preventing service crashes on existing legacy databases.

### 🏗️ Architecture & Code Quality
- **CLI CreatedAt Auditing**: Enhanced the CLI tool command `users list` to display user account creation timestamps, allowing easy detection of registration floods. Added `CAST(CreatedAt AS TEXT)` on SQL queries to prevent genenic driver parsing type mismatch errors on `sqlx::AnyPool`.
- **Integration Test Suite**: Created `cleanup_test.rs` to automatically verify the cleanup algorithm using `/tmp` temporary SQLite connections.

---

## [1.1.0] — 2026-07-10

This release introduces a complete technical audit and revision focusing on security, performance, architecture, and overall service stability.

### 🔒 Security Fixes
- **SEG-01 / SEG-02 — Rate Limiter & IP Spoofing**: The API rate limiter now correctly extracts the real client IP via proxy headers (like `X-Forwarded-For`), applying strict validation against the configured list of CIDRs for trusted proxies (`trusted_proxies` in `config.toml`) to prevent bypasses.
- **SEG-03 — Whitelist Fail-Closed**: Fixed a critical vulnerability where the IP access whitelist was bypassed if the client IP could not be determined. The logic is now *fail-closed* (access denied by default).
- **SEG-04 — Challenge TXT Validation**: Implemented strict validation of the `txt` value in the `/update` endpoint. Values that are not valid ACME DNS-01 tokens (Base64URL of exactly 43 characters) are immediately rejected with a `400 Bad Request`.
- **SEG-05 — API Payload Limitation**: Reduced the request body limit for API endpoints from 16 KB to 1 KB, mitigating potential DoS attacks from resource or bandwidth exhaustion.
- **SEG-06 — Elimination of Panics (`unwrap`)**: All silent panics (`unwrap` and `expect`) during service initialization and DNS/HTTP request handling have been removed or replaced with robust structured error propagation.
- **SEG-07 — Timing Equalization**: Introduced artificial delay during credentials verification (`dummy_verify`) for non-existent users, preventing timing attacks that allowed username enumeration.
- **SEG-08 — Admin Password Strength Policy**: Increased the minimum admin password length from 6 to 12 characters.
- **SEG-09 — Rate Limiter Memory Leak**: Added periodic cleanup (`limits.retain`) of stale IP entries in the rate limiter, preventing memory leaks under high volumes of scanner or crawler traffic.
- **SEG-11 / SEG-12 — CORS & HSTS Integration**: Fixed inactive code blocks. CORS configuration directives and HTTP Strict Transport Security (HSTS) headers are now actively applied and sent.
- **QUAL-08 — Deserialization Error Handling**: Failures to decode access control parameters (`AllowFrom` corruption in the database) now log `WARN` alerts instead of silently returning empty lists, avoiding hidden security bypasses.

### ⚡ Performance
- **PERF-01 — Lock-Free Rate Limiter**: Replaced the global `Mutex<HashMap>` with a concurrent `DashMap` for the rate limiter, removing throughput bottlenecks and global locking overhead.
- **PERF-02 — Arc Config Sharing**: The service configuration (`Config`) is now shared via `Arc<Config>` across API worker threads, avoiding deep clone operations on every incoming HTTP connection.
- **PERF-03 — DNS Server TXT Record Cache**: Added a concurrent in-memory cache with a 2-second TTL (powered by the `moka` crate) for TXT record resolution in the DNS handler, significantly reducing query overhead to the SQLite/Postgres database.
- **PERF-04 — SOA Serial Parse Optimization**: The SOA serial number (`serial_u32`) is now parsed and cached once during zone initialization, eliminating redundant string parsing inside loops.

### 🏗️ Architecture & Code Quality
- **QUAL-01 — Unified Database Layer (AnyPool)**: Re-engineered the database interface (`db.rs`) using `sqlx::AnyPool`. Massive code duplication between SQLite and Postgres database statement branches has been entirely eliminated.
- **QUAL-02 / QUAL-04 — Clap-Based CLI**: Replaced manual command-line argument parsing in `main.rs` with a declarative structure using the `clap` crate, and decoupled CLI logic into a new `cli.rs` module.
- **ARQ-01 — Automated Test Coverage**: Introduced robust unit testing in `auth.rs` (covering password checks, length limits, and token validations) and integration tests in `tests/config_test.rs`.
- **ARQ-02 — Graceful Shutdown**: Added proper signal handling for `SIGINT` (Ctrl-C) and `SIGTERM` (systemd stop standard), ensuring database pools are drained and connections are closed cleanly.
- **ARQ-03 — Versioned SQL Migrations**: Integrated automated migrations using sqlx (`migrations/`), allowing clean database schema setups and backward compatibility with existing legacy tables.
- **ARQ-05 — Prometheus Metrics**: Integrated native observability metrics using the `metrics` crate, exposing a `/metrics` API endpoint providing counters for endpoint requests and active connections.

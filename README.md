# acme-dns-rust & acme-dns-client-rust

A robust, modular infrastructure written in Rust to automate Let's Encrypt DNS-01 verification challenges.

---

### ☕ Support the Project

If **acme-dns-rust** is useful for your TLS automation and infrastructure, consider supporting the continuous development and maintenance of the tool:

#### 🌐 Donate via PayPal (International / Credit Card)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://www.paypal.com/donate/?business=7LD8SPXNF2KH2&no_recurring=0&item_name=Support+acme-dns-rust+development&currency_code=BRL)

#### ⚡ Donate via PIX (Brazil - Instant Payment)

<img src="pix_qr.png" width="220" alt="PIX QR Code — gondim@gmail.com" />

* **PIX Key (Email):** `gondim@gmail.com`
* **Beneficiary:** Marcelo Gondim

<details>
<summary>📋 <i>Click to reveal and copy the raw <b>PIX Copy and Paste code</b> (EMV payload)</i></summary>

```text
00020126380014br.gov.bcb.pix0116gondim@gmail.com5204000053039865802BR5914MARCELO GONDIM6014RIO DE JANEIRO62070503***6304AF6F
```
</details>

---

## Workspace Directory Structure

```text
acme-dns-rust/
├── Cargo.toml                  # Rust package manager configuration
├── config.toml                 # Default configuration file template for the server
├── acme-dns-rust.service       # Systemd service unit template file
├── migrate.sh                  # Database migration script from Go SQLite to Rust SQLite
├── AUTHOR.md                   # Author details
├── LICENSE                     # GNU General Public License v3
├── README.md                   # Project administration & structural documentation
├── INSTALL.md                  # Installation & compilation guide (Server and Client)
├── CHANGELOG.md                # Version history and release notes
├── acme-dns-client-rust/       # Sub-crate containing the Let's Encrypt Certbot client hook
│   ├── Cargo.toml
│   └── src/
│       └── main.rs             # Client source code
└── src/                        # Server source code
    ├── main.rs                 # Server CLI entrypoint & spawner
    ├── cli.rs                  # CLI command definitions (clap derive)
    ├── config.rs               # TOML Configuration file parser
    ├── auth.rs                 # Hashing (bcrypt) & authentication logic
    ├── db.rs                   # Database abstraction layer (SQLite & Postgres)
    ├── dns.rs                  # Hickory-based DNS Server implementation
    └── api.rs                  # Axum-based HTTP/HTTPS REST API
```

---

## Source Code Files Documentation

### 1. acme-dns-rust (The Server)

* **`src/main.rs`**: Entrypoint of the server binary. Handles CLI parsing (admin commands), initializes logging, configures the SQLite/PostgreSQL connection pool, and spawns the DNS UDP/TCP service and HTTP/HTTPS Axum web endpoints. Includes graceful SIGTERM/SIGINT shutdown.
* **`src/cli.rs`**: Declarative CLI command definitions using `clap` derive — `users list`, `users delete`, `users txt`, `users passwd`.
* **`src/config.rs`**: Parses TOML configurations into runtime memory structures.
* **`src/auth.rs`**: Security and hashing helper (generates random credentials, runs bcrypt checks, timing equalization against enumeration attacks).
* **`src/db.rs`**: Handles SQLite/PostgreSQL operations (registering users, managing dynamic TXT tokens, user deletion) via a unified `DbPool` enum. Uses `map_record_row!` macro to avoid code duplication across database backends.
* **`src/dns.rs`**: Extends Hickory DNS to serve dynamic challenge TXT records directly from the database, with a 2-second in-memory cache (`moka`), and static zone fallback.
* **`src/api.rs`**: Exposes Axum endpoints (`/register`, `/update`, `/health`, `/metrics`), validates source IPs against allowed CIDRs, drives Let's Encrypt TLS-ALPN-01 dynamic certificates. CORS policy respects `corsorigins` configuration. Rate limiter cleanup runs as a background task.

---

# SECTION 1: acme-dns-rust (The Server)

The `acme-dns-rust` server serves dynamic DNS challenge TXT records for DNS-01 verification and provides an API for registrations.

## 1. Authoritative DNS Configuration Setup
To delegate the ACME verification queries to your `acme-dns-rust` server, you must configure the following records in your parent domain's authoritative DNS zone (e.g. `example.org`):

```text
auth.example.org.         IN NS ns1.auth.example.org.
ns1.auth.example.org.     IN A 198.51.100.1
ns1.auth.example.org.     IN AAAA 2001:db8::198:51:100:1
```
*(Replace `example.org` with your actual domain, and the IPs with the public IPv4 and IPv6 addresses of your acme-dns server).*

## 2. CLI Administration Utilities

All administrative commands require authentication via the admin password configured during the first run.

### List Registered Users
```bash
acme-dns-rust --config /etc/acme-dns-rust/config.toml users list
```

### Delete a User
Safely deletes an API user and cleans up all dynamic validation TXT records linked to their subdomain:
```bash
acme-dns-rust --config /etc/acme-dns-rust/config.toml users delete <username_uuid>
```

### View Active TXT Records
View current dynamic challenge verification TXT tokens for any user or subdomain UUID:
```bash
acme-dns-rust --config /etc/acme-dns-rust/config.toml users txt <username_or_subdomain_uuid>
```

### Change Admin Password
```bash
acme-dns-rust --config /etc/acme-dns-rust/config.toml users passwd
```

## 2. Service Management

### Check Logs
```bash
journalctl -u acme-dns-rust.service -f
```

### Service Controls
```bash
# Restart the service
sudo systemctl restart acme-dns-rust

# Check status
sudo systemctl status acme-dns-rust
```

## 3. Database Migration
A helper script `migrate.sh` is provided in the repository to migrate existing SQLite databases from the original Go project to `acme-dns-rust`:
```bash
./migrate.sh /path/to/original/acme-dns.db /var/lib/acme-dns-rust/acme-dns.db
```

---

# SECTION 2: acme-dns-client-rust (The Certbot Client Hook)

The client CLI tool handles dynamic registration and token updates automatically when triggered by Certbot.

## 1. Source Code Files Documentation

* **`acme-dns-client-rust/src/main.rs`**: Entrypoint of the client binary. It implements commands to register accounts with an `acme-dns` server, manage credentials locally in JSON format (usually in `/etc/acme-dns-client/clientstorage.json`), query CNAME/CAA configurations dynamically using `hickory-resolver`, and handles the automated Certbot hooks for domain validation.

---

## 2. CLI Operations & Certbot Integration

### Manual Domain Registration (Initial Setup)
Before generating certificates, you can register a new domain in your server instance to set up CNAME records:
```bash
acme-dns-client-rust -s https://auth.domain.com register -d <FQDN>
```
*(This command will output the required DNS CNAME records to point your domain to the acme-dns server).*

### Registering and Issuing Certificates via Certbot
To issue certificates automatically, add the client hooks to your Certbot command:
```bash
certbot certonly \
  --manual \
  --preferred-challenges dns \
  --manual-auth-hook '/usr/local/bin/acme-dns-client-rust' \
  -d "*.example.com" -d "example.com"
```

### Authentication Flow (Automatic)
During the authentication hook step, the client will:

1. Check if the subdomain registration credentials JSON exists in `/etc/acme-dns-client/`.
2. If not found, it automatically requests new API credentials from the registration endpoint (`/register`) of the configured `acme-dns-rust` server.
3. Prints the required DNS CNAME record for your domain (e.g. `_acme-challenge.example.com CNAME <subdomain_uuid>.auth.example.com`).
4. Updates the TXT value in the server API (`/update`) and sleeps for 10 seconds to allow DNS propagation.

### Cleanup Flow (Automatic)
During the cleanup hook step, the client updates the TXT value in the server API to empty strings, cleaning up the validation state.

---

## 🚀 CI/CD & Release Automation (Codeberg)

This repository supports build and test automation via **Woodpecker CI** hosted on Codeberg:

* **Continuous Integration (CI):** On every `push` or `pull_request` sent to the `main` branch, the complete suite of integration and unit tests is executed automatically (with parallelism limited to `-j 1` to respect Codeberg's shared resource guidelines).
* **Continuous Delivery (CD):** When creating and pushing a version tag (e.g., `v1.2.1`), the pipeline compiles the server (`acme-dns-rust`) and client (`acme-dns-client-rust`) in production mode (Release) for Linux x86_64, compresses them into `.tar.gz` files, and attaches the binaries directly to the Releases page on Codeberg.


# KeyForge — JWT Key, Token & RBAC Workbench

Full-stack JWT & post-quantum security workbench built with **Java 21**, **Spring Boot 4.1**, **PostgreSQL**, **Spring Security**, **BouncyCastle**, and **Angular 18**. Supports symmetric HMAC secrets (`HS256`, `HS384`, `HS512`), asymmetric key pairs (`RS256`, `ES256`), NIST post-quantum cryptography (`ML-KEM`, `ML-DSA`, `SLH-DSA`), JWT decoding/verification/signing, secret strength auditing, and PostgreSQL-backed role-based access control (RBAC) with an Admin Panel.

## Features

### Key & Key Pair Generation
- **Symmetric HMAC secrets**: Generate `ALPHANUMERIC`, `SYMBOLS`, or `BASE64URL` keys from `32` to `512` bits (`HS256`, `HS384`, `HS512`).
- **RS256 & ES256 key pairs**: Generate RSA (`2048`/`3072`/`4096`-bit) and ECDSA P-256 (`ES256`) PKCS#8 private PEM, SPKI public PEM, SHA-256 fingerprint (`kid`), and public JWK.
- **Multi-environment batch generation**: Generate independent keys for `dev`, `staging`, and `production` (or custom labels, up to 20) at once.
- **Dummy preview & explicit generation**: Changing Quick presets or Key strength displays a non-cryptographic dummy preview; `/api/v1/keys` is called only when clicking **Generate new key** (or pressing `G`).
- **Exports & shortcuts**: Download `.env` or `.pem` files, use keyboard shortcuts (`G` generate, `C` copy, `R` reveal/hide), and remember key type/size in `localStorage` (never the generated keys).
- **Code snippets**: Copyable integration snippets for **Java**, **Spring Security**, **Node.js**, **Python**, and **Go**.

### JWT & Secret Tools
- **JWT Decoder**: Inspect decoded header, payload, and `iat` / `exp` / `nbf` expiry status.
- **Signature Verifier**: Verify tokens against UTF-8 or Base64URL secrets (`HS256`, `HS384`, `HS512`) or PEM public keys (`RS256`, `ES256`).
- **Test Token Builder**: Configure `sub`, `iss`, `aud`, custom JSON claims, `iat`, and expiry presets (`5m`–`7d` or no expiry) to sign test JWTs.
- **Secret Strength Checker**: Evaluate existing secrets for bit length, Shannon entropy, common default secrets, repeated chunks, and sequential/keyboard patterns.

### Post-Quantum Cryptography (Admin-Gated)
- **ML-KEM (FIPS 203)**: Generate `ML-KEM-512`, `ML-KEM-768`, and `ML-KEM-1024` PEM key pairs, encapsulate 256-bit shared secrets, and decapsulate ciphertexts.
- **ML-DSA (FIPS 204) & SLH-DSA (FIPS 205)**: Generate `ML-DSA-44`/`65`/`87` and `SLH-DSA-SHA2-128f`/`192f`/`256f` key pairs, sign messages, and verify signatures.
- **Admin-only by default**: Hidden from standard `USER` accounts and blocked with `403 Forbidden` until an administrator enables **Post-quantum cryptography** (`POST_QUANTUM_CRYPTO`) for a specific user in the Admin Panel.

### Role-Based Access Control (RBAC) & Admin Panel
- **PostgreSQL + Spring Security**: Users authenticate with BCrypt-hashed passwords and stateless Bearer JWT sessions.
- **Default `USER` permissions**: Restricted by default to **Symmetric key generator (Single key only)**. Advanced features (Multi-environment batch, `RS256`/`ES256` key pairs, JWT Decoder & Verifier, Test Token Builder, Strength Checker, Post-Quantum Cryptography) are hidden in the UI and return `403 Forbidden` on the API unless granted.
- **`ADMIN` role & Admin Panel**: Admins have full access across all tools, can search users by email, see how many features each user can access (`X / 7 features`), toggle per-feature permission checkboxes, and save updates immediately to PostgreSQL.

## Run Locally

Requires **JDK 21**, **Maven 3.6.3+**, **Node 20/22**, and **PostgreSQL 16+** (or run PostgreSQL via Docker).

```bash
# 1. Start PostgreSQL (example using Docker)
docker run -d --name keyforge-pg \
  -e POSTGRES_DB=keyforge -e POSTGRES_USER=keyforge -e POSTGRES_PASSWORD=keyforge \
  -p 5432:5432 postgres:16-alpine

# 2. Start Spring Boot API on http://localhost:8085
cd backend && mvn spring-boot:run

# 3. Start Angular UI on http://localhost:4200 (proxies /api -> http://localhost:8085)
cd frontend && npm ci && npm start
```

### Seeded Starter Accounts
| Role | Email | Default Password | Default Access |
|---|---|---|---|
| `ADMIN` | `admin@keyforge.local` | `Admin@12345` | All 7 features + Admin Panel |
| `USER` | `user@keyforge.local` | `User@12345` | Symmetric single-key generator only |

Override via `KEYFORGE_ADMIN_EMAIL`, `KEYFORGE_ADMIN_PASSWORD`, `KEYFORGE_USER_EMAIL`, `KEYFORGE_USER_PASSWORD`.

## Run with Docker Compose

Starts PostgreSQL, the Spring Boot API, and the Nginx-served Angular frontend:

```bash
docker compose up --build   # App available on http://localhost:8085
```

## API Reference

| Method | Path | Access | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register a `USER` account (default `SYMMETRIC_KEY` only) |
| `POST` | `/api/v1/auth/login` | Public | Sign in and receive session JWT + user permissions |
| `GET` | `/api/v1/auth/me` | Authenticated | Current user profile & active permissions |
| `GET` | `/api/v1/admin/users?email=` | `ADMIN` | Search users by email and inspect feature access counts |
| `PUT` | `/api/v1/admin/users/{id}/permissions` | `ADMIN` | Update a user's role and feature permission checkboxes |
| `GET` | `/api/v1/admin/permissions` | `ADMIN` | List available `FeaturePermission` catalog |
| `POST` | `/api/v1/keys` | `PERM_SYMMETRIC_KEY` | Generate a symmetric key (`bits`: `32..512`, step `8`) |
| `POST` | `/api/v1/keys/batch` | `PERM_BATCH_KEY_GENERATION` | Generate multiple labeled environment keys |
| `GET` | `/api/v1/algorithms` | `PERM_SYMMETRIC_KEY` | List supported symmetric HMAC algorithms |
| `POST` | `/api/v1/keypairs` | `PERM_ASYMMETRIC_KEYPAIR` | Generate an `RS256` or `ES256` PEM/JWK key pair |
| `POST` | `/api/v1/keys/analyze` | `PERM_STRENGTH_CHECKER` | Analyze secret length, entropy, and predictability |
| `POST` | `/api/v1/jwt/decode` | `PERM_JWT_DECODER_VERIFIER` | Decode JWT header, payload, and expiry flags |
| `POST` | `/api/v1/jwt/verify` | `PERM_JWT_DECODER_VERIFIER` | Verify JWT signature (`HS256/384/512`, `RS256`, `ES256`) |
| `POST` | `/api/v1/jwt/sign` | `PERM_TEST_TOKEN_BUILDER` | Sign a test JWT with claims and expiry |
| `GET` | `/api/v1/pqc/algorithms` | `PERM_POST_QUANTUM_CRYPTO` | List supported NIST PQC algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`) |
| `POST` | `/api/v1/pqc/keypairs` | `PERM_POST_QUANTUM_CRYPTO` | Generate an `ML-KEM`, `ML-DSA`, or `SLH-DSA` PEM key pair |
| `POST` | `/api/v1/pqc/kem/encapsulate` | `PERM_POST_QUANTUM_CRYPTO` | Encapsulate a shared secret using an `ML-KEM` public key |
| `POST` | `/api/v1/pqc/kem/decapsulate` | `PERM_POST_QUANTUM_CRYPTO` | Decapsulate a ciphertext using an `ML-KEM` private key |
| `POST` | `/api/v1/pqc/sign` | `PERM_POST_QUANTUM_CRYPTO` | Sign a message using `ML-DSA` or `SLH-DSA` |
| `POST` | `/api/v1/pqc/verify` | `PERM_POST_QUANTUM_CRYPTO` | Verify an `ML-DSA` or `SLH-DSA` signature |
| `GET` | `/actuator/health` | Public (`liveness`/`readiness`) | Health probes + `crypto` JCA/PQC health indicator |

Errors are returned as RFC 9457 Problem Details (`application/problem+json`).

## Project Layout

```text
backend/src/main/java/com/keyforge/
├── adminsetting/                 RBAC, auth, PostgreSQL entities, repositories & Admin Panel API
│   ├── model/                    Role, FeaturePermission, UserAccount
│   ├── repo/                     UserAccountRepository
│   ├── security/                 SecurityConfig, JwtAuthFilter, AuthTokenService, DataInitializer
│   ├── service/                  AuthService, AdminUserService
│   └── web/                      AuthController, AdminController
└── app/                          KeyForge application domain
    ├── config/                   KeyForgeProperties, WebConfig
    ├── core/                     Framework-free crypto, PQC engine, strength analyzer & JWT toolbox
    └── web/                      KeyController, JwtController, PqcController, rate-limit, headers, correlation ID & health

frontend/src/app/
├── auth.service.ts               Session state & permission helpers
├── auth.interceptor.ts           Attaches Bearer JWT to /api requests
├── pqc.service.ts                Post-quantum API client
├── workbench.service.ts          Shared cross-tab state, downloads & preferences
├── key.models.ts / snippets.ts   Shared models, dummy preview & 5-language snippet builders
├── shared/eye-toggle.component.ts Icon-only eye visibility toggle for password/secret fields
└── features/
    ├── auth/                     Sign-in / Sign-up gate
    ├── key-generator/            Symmetric, batch & RS256/ES256 key generator
    ├── code-snippets/            Java, Spring Security, Node.js, Python & Go snippets
    ├── jwt-tools/                JWT Decoder & Signature Verifier
    ├── token-builder/            Test Token Builder
    ├── strength-checker/         Secret Strength Checker
    ├── pqc-workbench/            Admin-gated NIST PQC (ML-KEM, ML-DSA, SLH-DSA) workbench
    └── admin-panel/              Email search & per-user permission management
```

## Security & Production Notes

- API responses under `/api/**` include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Request-Id` correlation headers; generated secrets and private keys are redacted from `toString()` and never logged.
- Per-IP token-bucket rate limiting (`keyforge.rate-limit.*`) protects `/api/**` and returns HTTP `429` Problem Details with `Retry-After`.
- `"This browser"` mode generates symmetric keys and `RS256`/`ES256` key pairs locally using Web Crypto without transmitting generated secrets over the network.
- Always set a strong `KEYFORGE_AUTH_JWT_SECRET`, change seeded passwords, and terminate TLS in front of the app in production.

## Test & Build

```bash
# Backend unit & integration tests + production JAR (runs against H2 in PostgreSQL mode)
cd backend && mvn clean package

# Frontend unit tests & production bundle
cd frontend && npm test -- --watch=false --browsers=ChromeHeadless && npm run build
```

Verified passing: **32** backend JUnit/MockMvc tests (`mvn clean package`) and **15** frontend Karma/Jasmine specs + `ng build`.

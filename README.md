# dudenest-backend

![Version](https://img.shields.io/badge/Version-v0.5.0-blue) ![Last Update](https://img.shields.io/badge/Update-2026--05--17-orange)

![Status](https://img.shields.io/badge/Status-Pre--Alpha-orange) ![Language](https://img.shields.io/badge/Language-Go-00ADD8) ![License](https://img.shields.io/badge/License-Apache%202.0-green) ![Infra](https://img.shields.io/badge/Infra-NETOL%20Docker%20Swarm-blue) ![Logging](https://img.shields.io/badge/Logging-Graylog%20GELF-9cf)

**The SaaS backend for Dudenest — metadata, auth, signaling. Zero file content.**

The Dudenest Backend is the central coordination layer. It handles user authentication, file metadata (filenames, dates, thumbnails references), Relay signaling via Headscale, and the optional Relay rental marketplace. **It never stores, processes, or sees any file content or encryption keys.**

## What Backend Does (and Does NOT)

### ✅ DOES
- User authentication (email/password, Google OAuth, Apple Sign-in)
- File metadata storage (name, date, GPS, tags, thumbnail ID, size)
- Relay registration and signaling (Headscale coordination)
- Storage account registry (which cloud accounts does user have, NOT tokens)
- Relay rental marketplace (users renting spare Relay capacity)
- Push notifications (new uploads, sync complete)
- Search index (metadata-only: date, location, tags, faces)

### ❌ NEVER DOES
- Store file content (blocks)
- Store encryption keys
- Store cloud provider tokens (those stay on Relay)
- See decrypted file data

## Architecture

```
Internet
    │
    ▼
NETOL HAProxy (ns2) — TLS + Coraza WAF
    │
    ▼
Traefik (Docker Swarm)
    │
    ▼
dudenest-backend (this service)
    ├── PostgreSQL (metadata DB)
    ├── Redis (sessions, cache, rate limiting)
    └── Headscale (WireGuard coordination)
```

**Deployment**: NETOL Docker Swarm (existing infrastructure)
**Domain**: api.dudenest.com (planned)
**Headscale**: headscale.netol.io (existing, shared with NETOL)

## API — Implemented

### Health
```
GET /health   → {"status":"ok","uptime":"...","service":"dudenest-backend"}
```

### Auth (OAuth2 redirect flow)
```
GET /auth/google                   → redirect to Google OAuth
GET /auth/github                   → redirect to GitHub OAuth
GET /auth/apple                    → redirect to Apple OAuth
GET /auth/callback/google          → exchange code → issue JWT → redirect to app
GET /auth/callback/github          → exchange code → issue JWT → redirect to app
POST /auth/native/exchange         → mobile app: {code, code_verifier} → {token, user}
```

Web: the callback redirects to `$APP_URL?token=JWT&user=base64(JSON)`.

Mobile app (Android/iOS): the app starts with `GET /auth/{provider}?return_url=com.dudenest.app://auth&code_challenge=<S256>`.
The callback redirects to `com.dudenest.app://auth?code=…` and the app trades that code (valid 60 s) plus its
PKCE verifier for the JWT at `POST /auth/native/exchange`. The JWT itself never travels through the custom URL scheme.

`return_url` is accepted only for `https://dudenest.com`, `https://app.dudenest.com`, the `APP_URL` host,
`com.dudenest.app://…` and loopback origins (local development); anything else gets 400.

Sign-in state is HMAC-signed, valid for 15 minutes and bound to the browser that started it (HttpOnly cookie `__Host-dn_login`).
When sign-in fails, the callback returns to the app with `?error=session_expired|access_denied|exchange_failed|no_identity` and no token.
A session is issued only for an identity confirmed by the provider. The shared demo session cannot connect or remove Drive accounts, nor send mail.

Connecting a Drive account: the app gets a 60 s ticket from `POST /api/v1/direct/connect-ticket` (Bearer JWT) and opens
`GET /auth/{provider}/connect?ticket=…&return_url=…`, so the JWT stays out of URLs, proxy logs and browser history.
The start page sets an HttpOnly cookie and the callback accepts the consent only in the same browser.
`?token=<JWT>` still works for the older web build; remove it once that build is replaced.

JWT: HS256, 30-day expiry, payload: `{sub, email, name, avatar, provider, iat, exp}`.

### Relays (hub-decoupled — s364)
```
GET /api/v1/relays        → per-user relay list, served DIRECTLY from CockroachDB
                            (read-only backend_ro user). Response byte-identical to
                            the hub; relay_token is HMAC(relay_secret, sub:expiry).
                            Falls back to hub proxy only if CRDB_DSN is unset.
GET /api/v1/relay/discover → claim/pair a newly provisioned relay; pass ?relay_id=<id>
                             for LAN discovery, or omit it for legacy public-IP matching.
                             Proxied to hub /user/relay/discover with query preserved.
GET /api/v1/relays/{id}/backup  → proxied to dudenest-hub (backup content)
GET /health/deep          → end-to-end probe: verifies backend → hub reachability
```
Reading the relay list from CRDB (not proxying to the hub) means a hub outage no
longer breaks the app's relay list or "resets" relay URLs (root cause of s337/s363).

### Not implemented yet
```
other /api/v1/*   → 501 Not Implemented
```

## Environment Variables

| Variable | Required | Example | Description |
|----------|----------|---------|-------------|
| `JWT_SECRET` | yes | `changeme-32chars` | HS256 signing key (shared with dudenest-hub) |
| `APP_URL` | yes | `https://dudenest.com` | Where to redirect after auth |
| `CRDB_DSN` | for relays | `postgresql://backend_ro@10.51.1.212:26257/dudenest_hub?sslmode=disable` | CockroachDB DSN (read-only `backend_ro`) — serves `/api/v1/relays` directly (s364). If unset, `/api/v1/relays` falls back to hub proxy |
| `HUB_URL` | yes | `http://dudenest-hub_hub:8087` | dudenest-hub base URL (legacy `BACKUP_URL` accepted as fallback) |
| `GOOGLE_CLIENT_ID` | OAuth | `123.apps.googleusercontent.com` | Google OAuth app |
| `GOOGLE_CLIENT_SECRET` | OAuth | `GOCSPX-...` | Google OAuth secret |
| `GITHUB_CLIENT_ID` | OAuth | `Ov23liXxx` | GitHub OAuth app |
| `GITHUB_CLIENT_SECRET` | OAuth | `...` | GitHub OAuth secret |
| `APPLE_CLIENT_ID` | OAuth | `com.dudenest.web` | Apple Service ID |
| `PORT` | no | `8080` | HTTP port (default: 8080) |

## OAuth App Setup

### Google
1. GCP Console → APIs & Services → Credentials → Create OAuth 2.0 Client
2. Application type: Web application
3. Authorized redirect URI: `https://api.dudenest.com/auth/callback/google`
4. Set `GOOGLE_CLIENT_ID` + `GOOGLE_CLIENT_SECRET` in GitHub Secrets

### GitHub
1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth App
2. Homepage URL: `https://dudenest.com`
3. Authorization callback URL: `https://api.dudenest.com/auth/callback/github`
4. Set `GITHUB_CLIENT_ID` + `GITHUB_CLIENT_SECRET` in GitHub Secrets

### Apple
Full implementation requires `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` + POST callback (Apple sends `form_post`). See `internal/auth/oauth.go`.

## Project Structure

```
cmd/server/         # Entry point
internal/
├── auth/           # JWT, OAuth2 flows
├── metadata/       # File metadata CRUD
├── signaling/      # Relay <> App signaling (Headscale)
├── accounts/       # Storage account registry
├── relay_rental/   # Relay marketplace
├── billing/        # Stripe payments
├── notifications/  # Push notifications
├── storage/        # Thumbnail storage (metadata only)
├── search/         # Full-text search
└── admin/          # Admin API
pkg/
├── middleware/     # Auth, rate limiting, logging
├── database/       # PostgreSQL wrapper
├── cache/          # Redis wrapper
└── types/          # Shared types
migrations/         # SQL migrations (golang-migrate)
docs/
├── architecture/   # System design documents
├── api/            # OpenAPI spec
└── database/       # Schema documentation
```

## Running Locally

```bash
git clone https://github.com/dudenest/dudenest-backend.git
cd dudenest-backend

# Dependencies
docker compose up -d postgres redis

# Run
cp .env.example .env
go run cmd/server/main.go
```

## Deployment

Deployed via NETOL Docker Swarm. See `dudenest-infra` (private) for Ansible playbooks.

```bash
# Via NETOL CI/CD (GitLab pipeline → Docker Swarm)
git push origin main
# Triggers: build → test → deploy to Swarm
```

## Database

PostgreSQL with migrations via `golang-migrate`:

```bash
migrate -path migrations/ -database $DATABASE_URL up
```

## License

Apache License 2.0

---

**Author**: Dariusz Porczyński
**Organization**: https://github.com/dudenest

## Changelog

### v0.4.1 — 2026-04-12 — Release Sync
- 📦 **Ecosystem Sync**: Unified versioning across all components.
- 🚀 **GitHub Release**: First official release for backend.

### v0.4.0 — 2026-04-11 — Security & Auth
- 🔐 **Shared JWT Secret**: Enabled JWT signature sharing for Relay validation.
- 🔑 **Backend-as-Auth-Server**: Centralized token issuing for federated Relay access.

# SUSPECTED

**On-Chain Risk Registry for Solana**

Suspected.dev is a forensic wallet risk intelligence platform that tracks suspicious on-chain patterns on the Solana network. Reports are manually verified by analysts and enriched with premium forensic data gated behind [x402](https://www.x402gateway.io) micropayments.

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Getting Started](#getting-started)
- [Environment Variables](#environment-variables)
- [API Reference](#api-reference)
- [Telegram Bot Commands](#telegram-bot-commands)
- [Testing](#testing)
- [Security](#security)
- [Deployment](#deployment)
- [License](#license)

---

## Features

- **Public Wallet Registry** - Browse verified scam wallet cases with risk scores
- **Report Submission** - Community-driven report intake with rate limiting
- **Forensic Risk Engine** - Automated risk scoring based on liquidity drain patterns
- **Premium Forensic Data** - Detailed analysis (funding sources, token creation, cross-project links) behind x402 paywall
- **Telegram Admin Bot** - Multi-step workflow for analysts to manage cases, add/edit/delete premium data
- **Audit Trail** - Append-only JSON log of all admin actions with hashed IPs
- **Dual Admin Auth** - Telegram token + JWT/JWKS wallet whitelist for admin operations

---

## Architecture

```
suspect/
  backend/
    server.js             Entry point, middleware, graceful shutdown
    routes/
      wallets.js          Public API (list, detail, submit, premium unlock)
      admin.js            Admin API (premium CRUD, audit log)
    bot/
      handlers.js         Telegram callback query handlers
      workflows.js        Message dispatcher + multi-step premium workflows
    middleware/
      requireAccess.js    Unified access control (public/premium/admin)
      requireAdminAuth.js Legacy admin auth (API + Telegram)
      verifyX402Payment.js x402 payment verification (basic + premium modes)
    models/
      Wallet.js           Mongoose schema, risk engine, case numbering
    utils/
      response.js         XSS-safe response formatting
      workflowState.js    In-memory workflow state + PendingStore
    botUtils.js           Validation, formatting, constants for bot
    auditLog.js           Append-only audit logging utility
    constants.js          Shared regex patterns and limits
  frontend/
    index.html            HTML structure
    styles.css            Extracted stylesheet
    app.js                Application logic
    theme-init.js         Theme persistence (prevents FOUC)
  scripts/
    check-frontend-security.js  Pre-deploy security checks
  docs/
    ADMIN_PREMIUM_CHEATSHEET.md
    PREMIUM_CONFLICT_ANALYSIS.md
  SECURITY.md             Security review checklist
```

---

## Getting Started

### Prerequisites

- Node.js 18+ (recommended: 22)
- MongoDB 6+ (local or Atlas)
- Telegram Bot Token ([BotFather](https://t.me/BotFather))

### Installation

```bash
# Clone the repository
git clone https://github.com/NgajiKripto/Suspect.git
cd Suspect

# Install all dependencies (workspaces)
npm install

# Copy and configure environment variables
cp backend/.env.example backend/.env
# Edit backend/.env with your values
```

### Running Locally

```bash
# Development mode (with hot reload)
npm run dev

# Production mode
npm start
```

The server starts on `http://localhost:3000` by default.

---

## Environment Variables

Create a `.env` file in the `backend/` directory:

| Variable | Required | Description |
|----------|----------|-------------|
| `MONGODB_URI` | Yes | MongoDB connection string |
| `TELEGRAM_BOT_TOKEN` | Yes | Telegram bot API token |
| `TELEGRAM_CHAT_ID` | Yes | Primary admin chat ID |
| `PORT` | No | Server port (default: 3000) |
| `ALLOWED_ORIGIN` | No | Comma-separated CORS origins (default: `https://suspected.dev`) |
| `X402_PAYMENT_SECRET` | Yes | Secret for basic x402 payment verification |
| `ADMIN_SECRET` | Yes | Admin token for POST premium-forensics endpoint |
| `ADMIN_WALLET_ADDRESSES` | Yes | Comma-separated Solana wallet addresses for JWT admin auth |
| `TELEGRAM_ADMIN_CHAT_ID` | No | Admin chat ID (overrides `TELEGRAM_CHAT_ID`) |
| `TELEGRAM_ADMIN_USER_IDS` | No | Comma-separated admin user IDs (whitelist) |
| `TELEGRAM_ADMIN_TOKEN` | No | Static token for HTTP admin routes via `x-telegram-admin-token` |

---

## API Reference

### Public Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check (DB + bot status) |
| `GET` | `/api/wallets` | List verified wallets (paginated) |
| `GET` | `/api/wallets/:address` | Wallet detail (add `?include=premium` with x402 payment) |
| `POST` | `/api/wallets` | Submit a new report |

### Premium Endpoints (x402 Payment Required)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/wallets/:address/premium` | Get forensic + premium data (basic mode) |
| `POST` | `/api/wallets/:address/premium/access` | Unlock premium data (JWT mode, $0.11 USD) |

### Admin Endpoints (Authentication Required)

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/admin/wallets/:address/premium-forensics` | `x-admin-token` | Set premium forensics |
| `PATCH` | `/api/admin/wallets/:address/premium` | Telegram token or JWT | Update premium fields |
| `GET` | `/api/admin/audit` | JWT (API) | Last 50 audit entries for a wallet |

### Rate Limits

| Scope | Limit |
|-------|-------|
| All `/api/*` | 100 requests / 15 min per IP |
| `POST /api/wallets` | 5 requests / 15 min per IP |
| Admin premium updates | 20 requests / hour per admin token |

---

## Telegram Bot Commands

| Command | Description |
|---------|-------------|
| `/add_premium [case\|address]` | Start multi-step premium data entry |
| `/edit_premium [case\|address]` | View and edit existing premium data |
| `/delete_premium [case\|address]` | Delete all premium data from a case |
| `/premium_help` | Show input format reference |
| `/cancel` | Abort active workflow |
| `/canceledit` | Cancel active field edit |

### Inline Keyboard Actions

- **Review** - View case details
- **Verify** - Mark case as verified (requires forensic data)
- **Reject** - Reject a case
- **Add Premium Data** - Start premium data workflow
- **Edit fields** - Inline per-field editing with diff preview
- **Delete** - Remove premium data with confirmation

---

## Testing

```bash
# Run all tests (backend + frontend)
npm test

# Backend tests only
npm run test:backend

# Frontend security tests only
npm run test:frontend

# Security-specific tests
npm run test:security

# Frontend security check script
npm run security:check
```

### Test Coverage

- **Backend**: 474 tests (security, validation, middleware, API)
- **Frontend**: 209 tests (XSS prevention, CSP, accessibility, input sanitization)

---

## Security

See [SECURITY.md](./SECURITY.md) for the complete security review checklist.

### Key Security Controls

- **Content Security Policy** - Strict CSP without `'unsafe-inline'`, external scripts/styles only from allowlisted CDNs
- **Subresource Integrity** - All CDN resources verified with SRI hashes
- **Input Validation** - Strict regex patterns for Solana addresses, transaction hashes, and all user inputs
- **XSS Prevention** - Server-side HTML escaping via `escapeHtml()` on all API responses
- **Timing-Safe Auth** - SHA-256 hash comparison prevents timing attacks
- **Rate Limiting** - Global + per-endpoint rate limits
- **Audit Logging** - All admin actions logged with before/after diffs and hashed IPs
- **Privacy** - PII never stored, IPs hashed in logs, raw tokens never logged
- **CORS** - Restricted to configured origins
- **Graceful Shutdown** - Clean resource cleanup on SIGTERM/SIGINT

### Reporting Vulnerabilities

If you discover a security vulnerability, contact the team privately before public disclosure. Do not open a GitHub issue for security bugs.

---

## Deployment

### Production Checklist

1. Set all required environment variables
2. Ensure MongoDB is accessible and authenticated
3. Configure `ALLOWED_ORIGIN` to your production domain
4. Deploy behind a reverse proxy (nginx/Cloudflare)
5. The app trusts 1 proxy hop (`trust proxy: 1`)
6. Run `npm run security:check` before each release
7. Review the pre-deploy checklist in [SECURITY.md](./SECURITY.md#10-pre-deploy-security-checklist)

### Infrastructure

```
Client -> Cloudflare -> nginx -> Node.js (port 3000)
                                    |-> MongoDB
                                    |-> Telegram Bot API
                                    |-> x402gateway.io (JWKS)
                                    |-> CoinGecko (SOL/USD oracle)
```

---

## License

MIT

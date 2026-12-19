# PQGate Billing & Offline Ed25519 License Server

Zero-dependency Node.js (`>=20`) backend ready to connect live Stripe Checkout, verify `Stripe-Signature` HMAC-SHA256 webhooks, and sign offline Ed25519 licenses for air-gapped Defense & Enterprise deployments.

> **Important:** This directory is a deployable scaffold. No live Stripe account or keys are configured in this local repository. Never commit `.env` or private keys.

## Quick Start

```bash
node -e "import('./license.mjs').then(m => console.log(JSON.stringify(m.generateLicenseKeyPair(), null, 2)))"
cp .env.example .env
# Fill in Stripe keys, Price IDs, and Ed25519 keypair
node --env-file=.env server.mjs
```

## Endpoints
- `GET /health` — Readiness check (`stripeConfigured`, `signingKeyConfigured`)
- `POST /api/checkout` — Creates real Stripe Checkout Session for `team_annual`, `airgap_annual`, or `enterprise_annual`
- `POST /api/webhook/stripe` — Verifies HMAC-SHA256 `Stripe-Signature` with replay window (300s) and issues signed license payload
- `POST /api/license/verify` — Verifies offline Ed25519 license envelope

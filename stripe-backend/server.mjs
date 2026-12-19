import http from 'node:http';
import crypto from 'node:crypto';
import { signLicense, verifyLicense, verifyStripeWebhookSignature } from './license.mjs';

/**
 * Deployable zero-dependency Stripe Checkout + Webhook + Ed25519 Offline License Server.
 * Status: Scaffold ready for live credentials (STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, LICENSE_ED25519_PRIVATE_KEY_PEM).
 */

const PORT = Number(process.env.PORT ?? 8787);
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY ?? '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET ?? '';
const APP_URL = process.env.APP_URL ?? 'http://127.0.0.1:4179';
const PRIVATE_KEY_PEM = process.env.LICENSE_ED25519_PRIVATE_KEY_PEM?.replace(/\\n/g, '\n') ?? '';
const PUBLIC_KEY_PEM = process.env.LICENSE_ED25519_PUBLIC_KEY_PEM?.replace(/\\n/g, '\n') ?? '';

const PRICE_MAP = {
  team_annual: { priceId: process.env.STRIPE_PRICE_TEAM_ANNUAL ?? '', label: 'Team Pre-Gate Annual ($4,990/yr)', seats: 10, airGapped: false },
  airgap_annual: { priceId: process.env.STRIPE_PRICE_AIRGAP_ANNUAL ?? '', label: 'Defense Air-Gap Annual ($14,500/yr)', seats: 9999, airGapped: true },
  enterprise_annual: { priceId: process.env.STRIPE_PRICE_ENTERPRISE_ANNUAL ?? '', label: 'Enterprise Fleet Annual ($48,000/yr)', seats: 99999, airGapped: true },
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function json(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': APP_URL,
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Stripe-Signature',
  });
  res.end(JSON.stringify(data, null, 2));
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': APP_URL,
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Stripe-Signature',
    });
    res.end();
    return;
  }

  if (req.url === '/health' && req.method === 'GET') {
    json(res, 200, {
      status: 'ok',
      stripeConfigured: Boolean(STRIPE_SECRET_KEY && STRIPE_WEBHOOK_SECRET),
      signingKeyConfigured: Boolean(PRIVATE_KEY_PEM),
    });
    return;
  }

  if (req.url === '/api/checkout' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const plan = PRICE_MAP[body.plan];
    if (!plan) {
      json(res, 400, { error: 'Unknown plan id. Expected team_annual | airgap_annual | enterprise_annual.' });
      return;
    }
    if (!STRIPE_SECRET_KEY || !plan.priceId) {
      json(res, 503, {
        error: 'Stripe is not configured on this instance.',
        mode: 'sandbox-scaffold',
        setupDocs: 'Set STRIPE_SECRET_KEY and STRIPE_PRICE_* env vars (see .env.example).',
      });
      return;
    }

    const params = new URLSearchParams({
      mode: 'subscription',
      success_url: `${APP_URL}/?checkout=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${APP_URL}/?checkout=cancelled`,
      'line_items[0][price]': plan.priceId,
      'line_items[0][quantity]': '1',
      'metadata[plan]': body.plan,
      'metadata[org]': String(body.organization ?? 'Unknown Org').slice(0, 120),
    });
    if (body.email) params.set('customer_email', String(body.email));

    const resp = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${STRIPE_SECRET_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
    const session = await resp.json();
    if (!resp.ok) {
      json(res, 502, { error: session.error?.message ?? 'Stripe Checkout creation failed' });
      return;
    }
    json(res, 200, { url: session.url, sessionId: session.id });
    return;
  }

  if (req.url === '/api/webhook/stripe' && req.method === 'POST') {
    const raw = await readBody(req);
    const sig = req.headers['stripe-signature'];
    if (!verifyStripeWebhookSignature(raw, String(sig ?? ''), STRIPE_WEBHOOK_SECRET)) {
      json(res, 400, { error: 'Invalid Stripe webhook signature.' });
      return;
    }
    const event = JSON.parse(raw);
    if (event.type === 'checkout.session.completed') {
      const session = event.data.object;
      const planKey = session.metadata?.plan ?? 'team_annual';
      const plan = PRICE_MAP[planKey] ?? PRICE_MAP.team_annual;
      if (PRIVATE_KEY_PEM) {
        const now = new Date();
        const expires = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
        const license = signLicense(
          {
            licenseId: `lic_${crypto.randomBytes(6).toString('hex')}`,
            customerOrg: session.metadata?.org ?? 'Verified Customer',
            customerEmail: session.customer_details?.email ?? session.customer_email ?? '',
            tier: planKey,
            seats: plan.seats,
            issuedAt: now.toISOString(),
            expiresAt: expires.toISOString(),
            airGapped: plan.airGapped,
          },
          PRIVATE_KEY_PEM,
        );
        // Operator wiring point: deliver `license` via transactional email (Postmark/Resend/SES) and persist in Postgres.
        console.log('Issued signed license:', license.payload.licenseId, 'tier:', planKey);
        json(res, 200, { received: true, licenseIssued: license.payload.licenseId });
        return;
      }
    }
    json(res, 200, { received: true });
    return;
  }

  if (req.url === '/api/license/verify' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req)) || '{}');
    if (!PUBLIC_KEY_PEM) {
      json(res, 503, { error: 'LICENSE_ED25519_PUBLIC_KEY_PEM not configured.' });
      return;
    }
    json(res, 200, verifyLicense(body.license, PUBLIC_KEY_PEM));
    return;
  }

  json(res, 404, { error: 'Not found' });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`PQGate Stripe & License Backend listening on http://127.0.0.1:${PORT}`);
});

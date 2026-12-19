import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import worker, {
  signEd25519LicenseWebCrypto,
  verifyEd25519LicenseWebCrypto,
  verifyStripeWebhookHeader,
} from '../src/worker.ts';

const mockAssets = {
  async fetch() {
    return new Response('<html>SPA</html>', { status: 200 });
  },
};

const mockCtx = {
  waitUntil() {
    /* noop */
  },
};

describe('Cloudflare Worker Full-Stack Billing & Web Crypto', () => {
  it('signs and verifies Ed25519 licenses using pure Web Crypto (Node 24 + Workers compatible)', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const license = await signEd25519LicenseWebCrypto(
      {
        licenseId: 'lic_cf_001',
        customerOrg: 'Cloudflare Test Defense',
        customerEmail: 'sec@example.com',
        tier: 'airgap_annual',
        seats: 9999,
        issuedAt: '2026-12-19T00:00:00Z',
        expiresAt: '2027-12-19T00:00:00Z',
        airGapped: true,
      },
      privateKey,
    );
    expect((await verifyEd25519LicenseWebCrypto(license, publicKey, '2027-02-01T00:00:00Z')).valid).toBe(true);
    expect((await verifyEd25519LicenseWebCrypto(license, publicKey, '2028-02-01T00:00:00Z')).valid).toBe(false);
    const bad = JSON.parse(JSON.stringify(license));
    bad.payload.tier = 'enterprise_annual';
    expect((await verifyEd25519LicenseWebCrypto(bad, publicKey, '2027-02-01T00:00:00Z')).valid).toBe(false);
  });

  it('verifies Stripe webhook HMAC-SHA256 using Web Crypto and enforces replay tolerance', async () => {
    const secret = 'whsec_cf_worker_test';
    const raw = JSON.stringify({ type: 'checkout.session.completed' });
    const ts = Math.floor(Date.now() / 1000);
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${raw}`, 'utf8').digest('hex');
    expect(await verifyStripeWebhookHeader(raw, `t=${ts},v1=${sig}`, secret, ts)).toBe(true);
    expect(await verifyStripeWebhookHeader(raw, `t=${ts},v1=${sig}`, 'whsec_wrong', ts)).toBe(false);
    expect(await verifyStripeWebhookHeader(raw, `t=${ts - 500},v1=${sig}`, secret, ts)).toBe(false);
  });

  it('serves /api/health, returns 503 sandbox when unconfigured, and routes Payment Link when configured', async () => {
    const healthRes = await worker.fetch(new Request('https://pqgate.example/api/health'), { ASSETS: mockAssets }, mockCtx);
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { livePaymentsReady: boolean; runtime: string };
    expect(health.runtime).toBe('cloudflare-workers');
    expect(health.livePaymentsReady).toBe(false);

    const sandboxCheckout = await worker.fetch(
      new Request('https://pqgate.example/api/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'airgap_annual' }),
      }),
      { ASSETS: mockAssets },
      mockCtx,
    );
    expect(sandboxCheckout.status).toBe(503);

    const linkCheckout = await worker.fetch(
      new Request('https://pqgate.example/api/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'team_annual', email: 'buyer@example.com' }),
      }),
      { ASSETS: mockAssets, STRIPE_LINK_TEAM_ANNUAL: 'https://buy.stripe.com/test_team' },
      mockCtx,
    );
    expect(linkCheckout.status).toBe(200);
    const data = (await linkCheckout.json()) as { url: string; mode: string };
    expect(data.mode).toBe('payment-link');
    expect(data.url).toContain('prefilled_email=buyer%40example.com');
  });
});

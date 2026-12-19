import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  generateLicenseKeyPair,
  signLicense,
  verifyLicense,
  verifyStripeWebhookSignature,
} from '../stripe-backend/license.mjs';

const CLI_PATH = path.resolve(process.cwd(), 'cli/pqgate.mjs');
const FIXTURE_DEFENSE = path.resolve(process.cwd(), 'tests/fixtures/defense-gateway');
const FIXTURE_CNSA2 = path.resolve(process.cwd(), 'tests/fixtures/cnsa2-reference');

describe('Offline Ed25519 License & Stripe Webhook HMAC Verification', () => {
  it('signs, verifies, detects tampering, and rejects expired offline licenses', () => {
    const { publicKeyPem, privateKeyPem } = generateLicenseKeyPair();
    const payload = {
      licenseId: 'lic_test_001',
      customerOrg: 'Acme Defense Systems',
      customerEmail: 'security@acme.example',
      tier: 'airgap_annual',
      seats: 9999,
      issuedAt: '2026-12-19T00:00:00Z',
      expiresAt: '2027-12-19T00:00:00Z',
      airGapped: true,
    };
    const license = signLicense(payload, privateKeyPem);
    expect(verifyLicense(license, publicKeyPem, '2027-01-10T00:00:00Z').valid).toBe(true);

    // Tamper tier
    const tampered = JSON.parse(JSON.stringify(license));
    tampered.payload.tier = 'enterprise_annual';
    expect(verifyLicense(tampered, publicKeyPem, '2027-01-10T00:00:00Z').valid).toBe(false);

    // Expired
    expect(verifyLicense(license, publicKeyPem, '2028-01-01T00:00:00Z').valid).toBe(false);
  });

  it('verifies valid Stripe webhook HMAC-SHA256 signatures and rejects wrong secret', () => {
    const secret = 'whsec_test_local_secret';
    const rawBody = JSON.stringify({ type: 'checkout.session.completed' });
    const ts = Math.floor(Date.now() / 1000);
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
    expect(verifyStripeWebhookSignature(rawBody, `t=${ts},v1=${sig}`, secret)).toBe(true);
    expect(verifyStripeWebhookSignature(rawBody, `t=${ts},v1=${sig}`, 'whsec_wrong')).toBe(false);
    expect(verifyStripeWebhookSignature(rawBody, `t=${ts - 900},v1=${sig}`, secret)).toBe(false);
  });
});

describe('PQGate Zero-Dep CLI End-to-End', () => {
  it('outputs valid CycloneDX 1.7 CBOM JSON for defense-gateway fixture', () => {
    const out = execFileSync(process.execPath, [CLI_PATH, 'scan', FIXTURE_DEFENSE, '--format', 'cyclonedx-1.7'], {
      encoding: 'utf8',
    });
    const cbom = JSON.parse(out);
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.7');
    expect(cbom.components.length).toBeGreaterThanOrEqual(8);
  });

  it('exits code 1 on --fail-on critical for defense-gateway and code 0 for cnsa2-reference', () => {
    let failedExit = 0;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'scan', FIXTURE_DEFENSE, '--policy', 'cnsa2', '--fail-on', 'critical'], {
        encoding: 'utf8',
      });
    } catch (err) {
      failedExit = (err as { status?: number }).status ?? 0;
    }
    expect(failedExit).toBe(1);

    const passOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'scan', FIXTURE_CNSA2, '--policy', 'nist8547', '--fail-on', 'critical'],
      { encoding: 'utf8' },
    );
    expect(passOut).toContain('NIST IR 8547 : 100/100  [PASS]');
  });
});

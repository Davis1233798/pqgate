import crypto from 'node:crypto';

/**
 * Real offline Ed25519 asymmetric license key generator & verifier.
 * Defense/air-gapped customers verify license files locally with zero phone-home requests.
 */
export function generateLicenseKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

function canonicalPayloadString(payload) {
  const ordered = {
    licenseId: payload.licenseId,
    customerOrg: payload.customerOrg,
    customerEmail: payload.customerEmail,
    tier: payload.tier,
    seats: payload.seats,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
    airGapped: Boolean(payload.airGapped),
  };
  return JSON.stringify(ordered);
}

export function signLicense(payload, privateKeyPem) {
  const canonical = canonicalPayloadString(payload);
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKeyPem).toString('base64url');
  return {
    format: 'pqgate.license/v1',
    algorithm: 'Ed25519',
    payload: JSON.parse(canonical),
    signature,
    note: 'Transitional classical Ed25519 offline signature. Roadmap: dual-sign with FIPS 204 ML-DSA-87 via OpenSSL 3.5+.',
  };
}

export function verifyLicense(licenseObj, publicKeyPem, nowIso = new Date().toISOString()) {
  if (!licenseObj || licenseObj.format !== 'pqgate.license/v1' || !licenseObj.payload || !licenseObj.signature) {
    return { valid: false, reason: 'Malformed license envelope.' };
  }
  const canonical = canonicalPayloadString(licenseObj.payload);
  let sigOk = false;
  try {
    sigOk = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      publicKeyPem,
      Buffer.from(licenseObj.signature, 'base64url'),
    );
  } catch {
    return { valid: false, reason: 'Invalid Ed25519 signature encoding or public key.' };
  }
  if (!sigOk) {
    return { valid: false, reason: 'Cryptographic signature verification failed.' };
  }
  const nowMs = Date.parse(nowIso);
  const expMs = Date.parse(licenseObj.payload.expiresAt);
  if (Number.isNaN(expMs) || nowMs > expMs) {
    return { valid: false, reason: `License expired on ${licenseObj.payload.expiresAt}.` };
  }
  return { valid: true, reason: 'Valid offline license.', payload: licenseObj.payload };
}

export function verifyStripeWebhookSignature(rawBody, signatureHeader, webhookSecret, toleranceSeconds = 300) {
  if (!signatureHeader || !webhookSecret) return false;
  const parts = Object.fromEntries(
    signatureHeader.split(',').map((kv) => {
      const idx = kv.indexOf('=');
      return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ['', ''];
    }),
  );
  const timestamp = parts.t;
  const v1 = parts.v1;
  if (!timestamp || !v1) return false;
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > toleranceSeconds) {
    return false;
  }
  const expected = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(v1, 'hex'), Buffer.from(expected, 'hex'));
  } catch {
    return false;
  }
}

/**
 * Cloudflare Worker hosting PQGate Static Assets (./dist) + zero-cost serverless billing endpoints.
 * Pure Web Crypto API — zero external runtime dependencies.
 *
 * Configure secrets in Cloudflare Dashboard or `npx wrangler secret put <NAME>`:
 *   - STRIPE_SECRET_KEY (sk_live_... or sk_test_...)
 *   - STRIPE_WEBHOOK_SECRET (whsec_...)
 *   - STRIPE_PRICE_TEAM_ANNUAL, STRIPE_PRICE_AIRGAP_ANNUAL, STRIPE_PRICE_ENTERPRISE_ANNUAL
 *   - Optional zero-backend alternative: STRIPE_LINK_TEAM_ANNUAL, STRIPE_LINK_AIRGAP_ANNUAL, STRIPE_LINK_ENTERPRISE_ANNUAL
 *   - LICENSE_ED25519_PRIVATE_KEY_PEM (PKCS#8 PEM) & LICENSE_ED25519_PUBLIC_KEY_PEM (SPKI PEM)
 *   - Optional transactional email: RESEND_API_KEY, FROM_EMAIL
 */

export interface WorkerEnv {
  ASSETS: { fetch(request: Request): Promise<Response> };
  APP_URL?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_TEAM_ANNUAL?: string;
  STRIPE_PRICE_AIRGAP_ANNUAL?: string;
  STRIPE_PRICE_ENTERPRISE_ANNUAL?: string;
  STRIPE_LINK_TEAM_ANNUAL?: string;
  STRIPE_LINK_AIRGAP_ANNUAL?: string;
  STRIPE_LINK_ENTERPRISE_ANNUAL?: string;
  LICENSE_ED25519_PRIVATE_KEY_PEM?: string;
  LICENSE_ED25519_PUBLIC_KEY_PEM?: string;
  RESEND_API_KEY?: string;
  FROM_EMAIL?: string;
}

interface WorkerExecCtx {
  waitUntil(promise: Promise<unknown>): void;
}

interface PlanDef {
  label: string;
  seats: number;
  airGapped: boolean;
  priceEnv: keyof WorkerEnv;
  linkEnv: keyof WorkerEnv;
}

const PLANS: Record<string, PlanDef> = {
  team_annual: {
    label: 'Team Pre-Gate Annual ($4,990/yr)',
    seats: 10,
    airGapped: false,
    priceEnv: 'STRIPE_PRICE_TEAM_ANNUAL',
    linkEnv: 'STRIPE_LINK_TEAM_ANNUAL',
  },
  airgap_annual: {
    label: 'Defense Air-Gap Annual ($14,500/yr)',
    seats: 9999,
    airGapped: true,
    priceEnv: 'STRIPE_PRICE_AIRGAP_ANNUAL',
    linkEnv: 'STRIPE_LINK_AIRGAP_ANNUAL',
  },
  enterprise_annual: {
    label: 'Enterprise Fleet Annual ($48,000/yr)',
    seats: 99999,
    airGapped: true,
    priceEnv: 'STRIPE_PRICE_ENTERPRISE_ANNUAL',
    linkEnv: 'STRIPE_LINK_ENTERPRISE_ANNUAL',
  },
};

const encoder = new TextEncoder();

function jsonResponse(data: unknown, status = 200, corsOrigin = '*'): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json;charset=utf-8',
      'Access-Control-Allow-Origin': corsOrigin,
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Stripe-Signature',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function bytesToHex(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
  return out;
}

function bytesToBase64Url(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(b64u: string): Uint8Array {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(b64u.length / 4) * 4, '=');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDerBytes(pem: string): Uint8Array {
  const normalized = pem.replace(/\\n/g, '\n');
  const clean = normalized.replace(/-----BEGIN [^-]+-----/, '').replace(/-----END [^-]+-----/, '').replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ]);
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (x: BufferSource, y: BufferSource) => boolean;
  };
  if (typeof subtle.timingSafeEqual === 'function') {
    return subtle.timingSafeEqual(hashA, hashB);
  }
  const va = new Uint8Array(hashA);
  const vb = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < va.length; i++) diff |= va[i] ^ vb[i];
  return diff === 0;
}

export async function verifyStripeWebhookHeader(
  rawBody: string,
  sigHeader: string,
  webhookSecret: string,
  nowEpochSeconds = Math.floor(Date.now() / 1000),
  toleranceSeconds = 300,
): Promise<boolean> {
  if (!sigHeader || !webhookSecret) return false;
  let timestamp = '';
  const v1Sigs: string[] = [];
  for (const part of sigHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === 't') timestamp = v;
    if (k === 'v1' && v) v1Sigs.push(v);
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || v1Sigs.length === 0 || Math.abs(nowEpochSeconds - tsNum) > toleranceSeconds) {
    return false;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(webhookSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(`${timestamp}.${rawBody}`));
  const expectedHex = bytesToHex(mac);
  let matched = false;
  for (const candidate of v1Sigs) {
    if (await constantTimeEqual(candidate.toLowerCase(), expectedHex)) matched = true;
  }
  return matched;
}

function canonicalLicensePayload(payload: Record<string, unknown>): string {
  return JSON.stringify({
    licenseId: payload.licenseId,
    customerOrg: payload.customerOrg,
    customerEmail: payload.customerEmail,
    tier: payload.tier,
    seats: payload.seats,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
    airGapped: Boolean(payload.airGapped),
  });
}

export async function signEd25519LicenseWebCrypto(payload: Record<string, unknown>, privateKeyPem: string) {
  const der = pemToDerBytes(privateKeyPem);
  const key = await crypto.subtle.importKey('pkcs8', toArrayBuffer(der), { name: 'Ed25519' }, false, ['sign']);
  const canonical = canonicalLicensePayload(payload);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, encoder.encode(canonical));
  return {
    format: 'pqgate.license/v1',
    algorithm: 'Ed25519',
    payload: JSON.parse(canonical),
    signature: bytesToBase64Url(sig),
    note: 'Transitional classical Ed25519 offline signature. Roadmap: dual-sign with FIPS 204 ML-DSA-87.',
  };
}

export async function verifyEd25519LicenseWebCrypto(
  licenseObj: unknown,
  publicKeyPem: string,
  nowIso = new Date().toISOString(),
): Promise<{ valid: boolean; reason: string; payload?: Record<string, unknown> }> {
  const env = licenseObj as { format?: string; payload?: Record<string, unknown>; signature?: string } | null;
  if (!env || env.format !== 'pqgate.license/v1' || !env.payload || !env.signature) {
    return { valid: false, reason: 'Malformed license envelope.' };
  }
  try {
    const der = pemToDerBytes(publicKeyPem);
    const key = await crypto.subtle.importKey('spki', toArrayBuffer(der), { name: 'Ed25519' }, false, ['verify']);
    const canonical = canonicalLicensePayload(env.payload);
    const ok = await crypto.subtle.verify(
      { name: 'Ed25519' },
      key,
      toArrayBuffer(base64UrlToBytes(env.signature)),
      encoder.encode(canonical),
    );
    if (!ok) return { valid: false, reason: 'Cryptographic signature verification failed.' };
  } catch {
    return { valid: false, reason: 'Invalid Ed25519 key or signature encoding.' };
  }
  const expMs = Date.parse(String(env.payload.expiresAt ?? ''));
  if (Number.isNaN(expMs) || Date.parse(nowIso) > expMs) {
    return { valid: false, reason: `License expired on ${String(env.payload.expiresAt)}.` };
  }
  return { valid: true, reason: 'Valid offline license.', payload: env.payload };
}

function readBoundedEnv(env: WorkerEnv, key: keyof WorkerEnv): string {
  const val = env[key];
  return typeof val === 'string' ? val.trim() : '';
}

async function sendLicenseEmail(env: WorkerEnv, to: string, license: unknown, licenseId: string): Promise<void> {
  const apiKey = readBoundedEnv(env, 'RESEND_API_KEY');
  const from = readBoundedEnv(env, 'FROM_EMAIL') || 'PQGate Licensing <onboarding@resend.dev>';
  if (!apiKey || !to) return;
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject: `Your PQGate Offline License (${licenseId})`,
      text: `Thank you for purchasing PQGate.\n\nSave the JSON below as pqgate-license.json for offline air-gapped verification:\n\n${JSON.stringify(license, null, 2)}`,
    }),
  });
}

async function handleApi(request: Request, env: WorkerEnv, ctx: WorkerExecCtx): Promise<Response> {
  const url = new URL(request.url);
  const appOrigin = readBoundedEnv(env, 'APP_URL') || url.origin;

  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': appOrigin,
        'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type,Stripe-Signature',
      },
    });
  }

  if (url.pathname === '/api/health' && request.method === 'GET') {
    const stripeKey = readBoundedEnv(env, 'STRIPE_SECRET_KEY');
    const webhookSecret = readBoundedEnv(env, 'STRIPE_WEBHOOK_SECRET');
    const linksReady = Boolean(
      readBoundedEnv(env, 'STRIPE_LINK_TEAM_ANNUAL') ||
        readBoundedEnv(env, 'STRIPE_LINK_AIRGAP_ANNUAL') ||
        readBoundedEnv(env, 'STRIPE_LINK_ENTERPRISE_ANNUAL'),
    );
    const pricesReady = Boolean(
      readBoundedEnv(env, 'STRIPE_PRICE_TEAM_ANNUAL') ||
        readBoundedEnv(env, 'STRIPE_PRICE_AIRGAP_ANNUAL') ||
        readBoundedEnv(env, 'STRIPE_PRICE_ENTERPRISE_ANNUAL'),
    );
    return jsonResponse(
      {
        status: 'ok',
        runtime: 'cloudflare-workers',
        stripeCheckoutConfigured: Boolean(stripeKey && pricesReady),
        stripeWebhookConfigured: Boolean(webhookSecret),
        paymentLinksConfigured: linksReady,
        signingKeyConfigured: Boolean(readBoundedEnv(env, 'LICENSE_ED25519_PRIVATE_KEY_PEM')),
        emailDeliveryConfigured: Boolean(readBoundedEnv(env, 'RESEND_API_KEY')),
        livePaymentsReady: Boolean((stripeKey && pricesReady) || linksReady),
      },
      200,
      appOrigin,
    );
  }

  if (url.pathname === '/api/checkout' && request.method === 'POST') {
    const contentLength = Number(request.headers.get('content-length') ?? '0');
    if (contentLength > 16384) {
      return jsonResponse({ error: 'Request body too large.' }, 413, appOrigin);
    }
    const body = (await request.json().catch(() => ({}))) as { plan?: string; email?: string; organization?: string };
    const planKey = String(body.plan ?? '');
    const plan = PLANS[planKey];
    if (!plan) {
      return jsonResponse({ error: 'Unknown plan id. Use team_annual | airgap_annual | enterprise_annual.' }, 400, appOrigin);
    }

    // Mode 1: Zero-backend Stripe Payment Link (instant, simplest)
    const paymentLink = readBoundedEnv(env, plan.linkEnv);
    if (paymentLink && paymentLink.startsWith('https://')) {
      const target = new URL(paymentLink);
      if (body.email) target.searchParams.set('prefilled_email', String(body.email));
      return jsonResponse({ url: target.toString(), mode: 'payment-link' }, 200, appOrigin);
    }

    // Mode 2: Full Stripe Checkout Session API
    const secretKey = readBoundedEnv(env, 'STRIPE_SECRET_KEY');
    const priceId = readBoundedEnv(env, plan.priceEnv);
    if (!secretKey || !priceId) {
      return jsonResponse(
        {
          error: 'Stripe payment credentials are not yet configured on this Worker.',
          mode: 'sandbox-scaffold',
          requiredSecrets: ['STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET', plan.priceEnv],
          alternativeSecret: plan.linkEnv,
        },
        503,
        appOrigin,
      );
    }

    const params = new URLSearchParams({
      mode: 'subscription',
      success_url: `${appOrigin}/?checkout=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${appOrigin}/?checkout=cancelled`,
      'line_items[0][price]': priceId,
      'line_items[0][quantity]': '1',
      'metadata[plan]': planKey,
      'metadata[org]': String(body.organization ?? 'Unknown Org').slice(0, 120),
    });
    if (body.email) params.set('customer_email', String(body.email).slice(0, 200));

    const stripeResp = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
    const session = (await stripeResp.json()) as { url?: string; id?: string; error?: { message?: string } };
    if (!stripeResp.ok || !session.url) {
      console.error(JSON.stringify({ event: 'stripe_checkout_error', status: stripeResp.status, planKey }));
      return jsonResponse({ error: session.error?.message ?? 'Stripe Checkout session failed.' }, 502, appOrigin);
    }
    return jsonResponse({ url: session.url, sessionId: session.id, mode: 'checkout-session' }, 200, appOrigin);
  }

  if (url.pathname === '/api/webhook/stripe' && request.method === 'POST') {
    const contentLength = Number(request.headers.get('content-length') ?? '0');
    if (contentLength > 262144) {
      return jsonResponse({ error: 'Webhook payload too large.' }, 413, appOrigin);
    }
    const webhookSecret = readBoundedEnv(env, 'STRIPE_WEBHOOK_SECRET');
    if (!webhookSecret) {
      return jsonResponse({ error: 'STRIPE_WEBHOOK_SECRET not configured.' }, 503, appOrigin);
    }
    const rawBody = await request.text();
    const sigHeader = request.headers.get('Stripe-Signature') ?? '';
    const sigValid = await verifyStripeWebhookHeader(rawBody, sigHeader, webhookSecret);
    if (!sigValid) {
      return jsonResponse({ error: 'Invalid Stripe webhook signature.' }, 400, appOrigin);
    }
    const event = JSON.parse(rawBody) as {
      type?: string;
      data?: { object?: { metadata?: Record<string, string>; customer_details?: { email?: string }; customer_email?: string } };
    };
    if (event.type === 'checkout.session.completed') {
      const session = event.data?.object ?? {};
      const planKey = session.metadata?.plan ?? 'team_annual';
      const plan = PLANS[planKey] ?? PLANS.team_annual;
      const privatePem = readBoundedEnv(env, 'LICENSE_ED25519_PRIVATE_KEY_PEM');
      const customerEmail = session.customer_details?.email ?? session.customer_email ?? '';
      if (privatePem) {
        const now = new Date();
        const expires = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
        const licenseId = `lic_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        const license = await signEd25519LicenseWebCrypto(
          {
            licenseId,
            customerOrg: session.metadata?.org ?? 'Verified Customer',
            customerEmail,
            tier: planKey,
            seats: plan.seats,
            issuedAt: now.toISOString(),
            expiresAt: expires.toISOString(),
            airGapped: plan.airGapped,
          },
          privatePem,
        );
        console.log(JSON.stringify({ event: 'license_issued', licenseId, tier: planKey, emailConfigured: Boolean(readBoundedEnv(env, 'RESEND_API_KEY')) }));
        if (customerEmail) {
          ctx.waitUntil(sendLicenseEmail(env, customerEmail, license, licenseId));
        }
        return jsonResponse({ received: true, licenseIssued: licenseId }, 200, appOrigin);
      }
      console.log(JSON.stringify({ event: 'checkout_completed_no_signing_key', tier: planKey }));
    }
    return jsonResponse({ received: true }, 200, appOrigin);
  }

  if (url.pathname === '/api/license/verify' && request.method === 'POST') {
    const publicPem = readBoundedEnv(env, 'LICENSE_ED25519_PUBLIC_KEY_PEM');
    if (!publicPem) {
      return jsonResponse({ error: 'LICENSE_ED25519_PUBLIC_KEY_PEM not configured.' }, 503, appOrigin);
    }
    const body = (await request.json().catch(() => ({}))) as { license?: unknown };
    const result = await verifyEd25519LicenseWebCrypto(body.license, publicPem);
    return jsonResponse(result, 200, appOrigin);
  }

  return jsonResponse({ error: 'API route not found.' }, 404, appOrigin);
}

export default {
  async fetch(request: Request, env: WorkerEnv, ctx: WorkerExecCtx): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env, ctx);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error';
        console.error(JSON.stringify({ event: 'worker_unhandled_error', path: url.pathname, error: message }));
        return jsonResponse({ error: 'Internal server error.' }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  },
};

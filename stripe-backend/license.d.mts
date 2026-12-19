export interface LicensePayload {
  licenseId: string;
  customerOrg: string;
  customerEmail: string;
  tier: string;
  seats: number;
  issuedAt: string;
  expiresAt: string;
  airGapped: boolean;
}
export interface SignedLicense {
  format: 'pqgate.license/v1';
  algorithm: 'Ed25519';
  payload: LicensePayload;
  signature: string;
  note: string;
}
export function generateLicenseKeyPair(): { publicKeyPem: string; privateKeyPem: string };
export function signLicense(payload: LicensePayload, privateKeyPem: string): SignedLicense;
export function verifyLicense(
  licenseObj: unknown,
  publicKeyPem: string,
  nowIso?: string,
): { valid: boolean; reason: string; payload?: LicensePayload };
export function verifyStripeWebhookSignature(
  rawBody: string,
  signatureHeader: string,
  webhookSecret: string,
  toleranceSeconds?: number,
): boolean;

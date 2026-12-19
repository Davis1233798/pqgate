import crypto from 'node:crypto';

export function signSessionJwt(payload: string, secretKey: string) {
  const alg = 'RS256';
  const digest = crypto.createHash('sha256').update(payload).digest('hex');
  return { alg, digest, keyRef: secretKey.slice(0, 4) };
}

export function encryptLegacyRecord(key16: Buffer, iv16: Buffer, data: Buffer) {
  const cipher = crypto.createCipheriv('aes-128-cbc', key16, iv16);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function generateApiKeyPair() {
  return crypto.generateKeyPairSync('ed25519');
}

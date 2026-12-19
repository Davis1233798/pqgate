import { ml_kem1024 } from '@noble/post-quantum/ml-kem';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import crypto from 'node:crypto';

export function sealCNSA2Payload(key32: Buffer, iv12: Buffer, plaintext: Buffer) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv12);
  const hash = crypto.createHash('sha384').update(plaintext).digest('hex');
  return { hash, encrypted: Buffer.concat([cipher.update(plaintext), cipher.final()]) };
}

export const firmwareAlg = 'id-alg-hss-lms-hashsig'; // 1.2.840.113549.1.9.16.3.17
export const kemSpec = { alg: ml_kem1024, sig: ml_dsa87 };

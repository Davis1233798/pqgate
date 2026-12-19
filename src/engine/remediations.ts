import type { RemediationSnippet } from './types.ts';

export const REMEDIATION_SNIPPETS: RemediationSnippet[] = [
  {
    id: 'rem-nginx-openssl35',
    title: 'TLS 1.3 Hybrid ML-KEM Key Exchange (Nginx + OpenSSL 3.5+)',
    ecosystem: 'OpenSSL / Nginx',
    targetAlgorithms: ['tls-12', 'legacy-tls', 'x25519', 'ecdh', 'dh', 'rsa-2048', 'rsa-4096'],
    before: `ssl_protocols TLSv1.1 TLSv1.2;
ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:HIGH;
ssl_ecdh_curve prime256v1:secp384r1;`,
    after: `# Requires OpenSSL 3.5+ (native ML-KEM / FIPS 203)
ssl_protocols TLSv1.3;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
# Commercial HNDL: X25519MLKEM768 (IANA 0x11EC)
# High-Assurance / Cat-5 transition: SecP384r1MLKEM1024
ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519;
ssl_prefer_server_ciphers off;`,
    notes: 'Protects TLS 1.3 sessions immediately against Harvest-Now-Decrypt-Later. Verify MTU/ClientHello fragmentation across middleboxes before full rollout.',
    standardRef: 'IANA TLS Group 0x11EC / OpenSSL 3.5 / NSA PP-26-4956',
  },
  {
    id: 'rem-openssh-10',
    title: 'OpenSSH Post-Quantum Hybrid Key Exchange',
    ecosystem: 'OpenSSH',
    targetAlgorithms: ['legacy-ssh-kex', 'x25519', 'dh', 'ecdh', 'ed25519'],
    before: `# /etc/ssh/sshd_config
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
Ciphers aes128-ctr,aes256-cbc
MACs hmac-sha2-256`,
    after: `# /etc/ssh/sshd_config (OpenSSH 9.9 / 10.0+)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
Ciphers aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com`,
    notes: 'Eliminates OpenSSH 10.0 store-now-decrypt-later warnings. Note: CNSA 2.0 NSS mandates Category 5 parameters as SSH host/kex specs finalize.',
    standardRef: 'OpenSSH 10.0 Release / FIPS 203',
  },
  {
    id: 'rem-go-124-mlkem',
    title: 'Go 1.24+ Native ML-KEM-1024 & TLS Hybrid',
    ecosystem: 'Go 1.24+',
    targetAlgorithms: ['rsa-2048', 'rsa-3072', 'rsa-4096', 'x25519', 'ecdh', 'tls-12', 'sha-256'],
    before: `tlsCfg := &tls.Config{
    MinVersion: tls.VersionTLS12,
    CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
}
sum := sha256.Sum256(payload)`,
    after: `import (
    "crypto/mlkem"
    "crypto/sha512"
    "crypto/tls"
)

// TLS 1.3 automatically prefers X25519MLKEM768 in Go 1.24+ when CurvePreferences is nil
tlsCfg := &tls.Config{
    MinVersion:       tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
}

// Standalone CNSA 2.0 Category 5 KEM (FIPS 203)
dk, err := mlkem.GenerateKey1024()
if err != nil { return err }
ekBytes := dk.EncapsulationKey().Bytes()

// CNSA 2.0 minimum hash (SHA-384)
sum := sha512.Sum384(payload)`,
    notes: 'Uses Go standard library crypto/mlkem (zero external dependencies) and avoids GODEBUG=tlsmlkem=0.',
    standardRef: 'Go 1.24 crypto/mlkem / FIPS 203 / CNSA 2.0',
  },
  {
    id: 'rem-node-aes-pqc',
    title: 'Node.js / TypeScript: AES-256-GCM, SHA-384 & ML-KEM-1024 / ML-DSA-87',
    ecosystem: 'Node.js / TS',
    targetAlgorithms: ['md5', 'sha-1', 'sha-256', 'aes-128', 'aes-ecb', 'aes-256-cbc', 'rsa-2048', 'ecdsa-p256', 'ed25519'],
    before: `import crypto from 'node:crypto';
const hash = crypto.createHash('sha1').update(data).digest('hex');
const cipher = crypto.createCipheriv('aes-128-cbc', key16, iv16);`,
    after: `import crypto from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';

// CNSA 2.0 symmetric & digest baseline
const hash = crypto.createHash('sha384').update(data).digest('hex');
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv);

// FIPS 203 / 204 Category 5 primitives (verify FIPS-validated module for NSS)
const { publicKey, secretKey } = ml_kem1024.keygen();
const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
const sigKeys = ml_dsa87.keygen();`,
    notes: 'Pure-JS libraries aid prototyping and interoperability; NSS production systems require FIPS 140-3 validated PQC cryptographic modules.',
    standardRef: 'FIPS 203 / FIPS 204 / CNSA 2.0',
  },
  {
    id: 'rem-python-pqc',
    title: 'Python: AES-256-GCM, SHA-384 & liboqs ML-KEM-1024',
    ecosystem: 'Python',
    targetAlgorithms: ['md5', 'sha-1', 'sha-256', 'des-3des', 'aes-128', 'aes-256-cbc', 'rsa-2048', 'ecdsa-p256'],
    before: `import hashlib
from Crypto.Cipher import AES
digest = hashlib.md5(blob).hexdigest()
cipher = AES.new(key16, AES.MODE_ECB)`,
    after: `import hashlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import oqs  # liboqs-python (Open Quantum Safe)

digest = hashlib.sha384(blob).hexdigest()
aesgcm = AESGCM(key32)
nonce = os.urandom(12)
ciphertext = aesgcm.encrypt(nonce, blob, aad)

with oqs.KeyEncapsulation("ML-KEM-1024") as kem:
    public_key = kem.generate_keypair()`,
    notes: 'Replaces broken hashes/ECB with CNSA 2.0 AES-256-GCM + SHA-384 and introduces FIPS 203 ML-KEM-1024.',
    standardRef: 'FIPS 197 / FIPS 180-4 / FIPS 203 / liboqs',
  },
  {
    id: 'rem-rust-pqc',
    title: 'Rust: ml-kem / ml-dsa / AES-256-GCM / SHA-384',
    ecosystem: 'Rust',
    targetAlgorithms: ['rsa-2048', 'rsa-generic', 'ed25519', 'x25519', 'sha-256', 'chacha20-poly1305'],
    before: `use ed25519_dalek::SigningKey;
use sha2::{Sha256, Digest};`,
    after: `// Cargo.toml: ml-kem = "0.2", ml-dsa = "0.1", aes-gcm = "0.10", sha2 = "0.10"
use ml_kem::{MlKem1024, KemCore};
use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Sha384, Digest};

let (dk, ek) = MlKem1024::generate(&mut rng);
let digest = Sha384::digest(payload);`,
    notes: 'Prefer RustCrypto audited crates for commercial readiness and wrap FIPS 140-3 validated C/Rust backends (e.g., AWS-LC-FIPS / OpenSSL 3.5) for regulated NSS deployments.',
    standardRef: 'FIPS 203 / FIPS 204 / CNSA 2.0',
  },
  {
    id: 'rem-java-bc',
    title: 'Java / BouncyCastle: ML-KEM-1024 & ML-DSA-87',
    ecosystem: 'Java / BouncyCastle',
    targetAlgorithms: ['rsa-2048', 'rsa-generic', 'ecdsa-p256', 'ecdsa-p384', 'dsa', 'md5', 'sha-1'],
    before: `KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(2048);
MessageDigest md = MessageDigest.getInstance("SHA-1");`,
    after: `// BouncyCastle 1.79+ / JDK 24+ JEP 496/497 (ML-KEM / ML-DSA)
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-1024");
KeyPair kp = kpg.generateKeyPair();

KeyPairGenerator sigKpg = KeyPairGenerator.getInstance("ML-DSA-87");
MessageDigest md = MessageDigest.getInstance("SHA-384");`,
    notes: 'Audit JCA provider precedence so legacy RSA/DSA providers cannot be negotiated via fallback.',
    standardRef: 'JEP 496/497 / FIPS 203 / FIPS 204',
  },
  {
    id: 'rem-firmware-lms',
    title: 'Firmware & Root-of-Trust Signing: Migrate to HSS/LMS or XMSS',
    ecosystem: 'Firmware (LMS/XMSS)',
    targetAlgorithms: ['firmware-signing-ref', 'rsa-2048', 'rsa-3072', 'rsa-4096', 'ecdsa-p256', 'ecdsa-p384', 'ed25519'],
    before: `# Legacy Secure Boot image signing
openssl dgst -sha256 -sign rsa2048_fw.pem -out fw.sig image.bin`,
    after: `# CNSA 2.0 Firmware Signing (NIST SP 800-208 / RFC 8708)
# Use HSM-backed HSS/LMS (OID 1.2.840.113549.1.9.16.3.17) or XMSS (RFC 8391)
# CRITICAL: enforce monotonic non-volatile leaf index counter — NEVER reuse one-time keys!
hsm-sign --alg HSS_LMS_SHA256_M32_H20 \\
         --state-guard monotonic-nv \\
         --in image.bin --out fw.lms.sig`,
    notes: 'NSA Advisory PP-26-4956 (Dec 2, 2026) explicitly instructs vendors to prioritize firmware roots of trust FIRST because hardware lifetimes often exceed 10–15 years.',
    standardRef: 'NSA PP-26-4956 / NIST SP 800-208 / RFC 8708 / RFC 8391',
  },
];

export function matchRemediationsForAlgorithm(algorithmId: string): RemediationSnippet[] {
  return REMEDIATION_SNIPPETS.filter((r) => r.targetAlgorithms.includes(algorithmId));
}

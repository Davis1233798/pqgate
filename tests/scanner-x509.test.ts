import { describe, expect, it } from 'vitest';
import { scanFiles } from '../src/engine/codeScanner.ts';
import { extractPemCertificates } from '../src/engine/x509Parser.ts';
import { SAMPLE_ECDSA_P256_PEM, SAMPLE_RSA2048_PEM } from '../src/data/demoPortfolios.ts';

describe('X.509 ASN.1 DER Parser (Real OpenSSL Certs)', () => {
  it('parses real OpenSSL-generated RSA-2048 X.509 cert expiring in 2035', () => {
    const certs = extractPemCertificates('certs/gateway-rsa2048.pem', SAMPLE_RSA2048_PEM);
    expect(certs).toHaveLength(1);
    const cert = certs[0];
    expect(cert.commonName).toBe('gw.sample-defense.example');
    expect(cert.publicKeyAlgorithmOid).toBe('1.2.840.113549.1.1.1');
    expect(cert.keySizeBits).toBe(2048);
    expect(cert.signatureAlgorithmName).toBe('sha256WithRSAEncryption');
    expect(cert.subjectAltNames).toContain('gw.sample-defense.example');
    expect(cert.subjectAltNames).toContain('telemetry.sample-defense.example');
    expect(cert.expiresAfter2030).toBe(true);
    expect(cert.expiresAfter2031).toBe(true);
    expect(cert.quantumStatus).toBe('quantum-vulnerable');
    expect(cert.nistQuantumSecurityLevel).toBe(0);
  });

  it('parses real OpenSSL-generated ECDSA P-256 X.509 cert expiring in 2032', () => {
    const certs = extractPemCertificates('certs/api-ecdsa-p256.pem', SAMPLE_ECDSA_P256_PEM);
    expect(certs).toHaveLength(1);
    const cert = certs[0];
    expect(cert.commonName).toBe('api.sample-fintech.example');
    expect(cert.publicKeyAlgorithmOid).toBe('1.2.840.10045.2.1');
    expect(cert.curveName).toBe('secp256r1');
    expect(cert.keySizeBits).toBe(256);
    expect(cert.signatureAlgorithmName).toBe('ecdsa-with-SHA256');
    expect(cert.subjectAltNames).toContain('api.sample-fintech.example');
    expect(cert.expiresAfter2030).toBe(true);
    expect(cert.algorithmId).toBe('ecdsa-p256');
  });
});

describe('Multi-Language Crypto Scanner', () => {
  it('avoids false positives on hybrid PQC names and Go sha512.Sum384', () => {
    const { findings } = scanFiles([
      {
        path: 'pqc.go',
        content: `
import "crypto/tls"
// rsa-2048 comment should be ignored
tlsCfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
sum := sha512.Sum384(data)
`,
      },
    ]);
    const algIds = findings.map((f) => f.algorithmId);
    expect(algIds).toContain('x25519mlkem768');
    expect(algIds).not.toContain('x25519');
    expect(algIds).not.toContain('ml-kem-768');
    expect(algIds).not.toContain('rsa-2048');
    expect(algIds).toContain('sha-384');
    expect(algIds).not.toContain('sha-512');
  });

  it('catches TLSv1.1 even when TLSv1.2 appears on the same Nginx directive line', () => {
    const { findings } = scanFiles([
      {
        path: 'nginx.conf',
        content: `ssl_protocols TLSv1.1 TLSv1.2;
ssl_certificate /etc/ssl/certs/gateway-rsa2048.pem;`,
      },
    ]);
    const rules = findings.map((f) => f.ruleId);
    expect(rules).toContain('PQG-BRK-006');
    expect(rules).toContain('PQG-CFG-001');
    // Filename path in ssl_certificate should not generate duplicate RSA-2048 line hit
    expect(findings.filter((f) => f.ruleId === 'PQG-ASY-002')).toHaveLength(0);
  });

  it('detects synthetic hardcoded private key header even inside comments', () => {
    const header = ['-----BEGIN', 'RSA', 'PRIVATE KEY-----'].join(' ');
    const { findings } = scanFiles([{ path: 'leak.ts', content: `// ${header}` }]);
    expect(findings.some((f) => f.ruleId === 'PQG-KEY-001' && f.severity === 'critical')).toBe(true);
  });

  it('distinguishes CNSA 2.0 safe vs classical-cnsa-gap primitives', () => {
    const { findings } = scanFiles([
      {
        path: 'crypto.ts',
        content: `
const a = 'ML-KEM-1024';
const b = 'ML-DSA-87';
const c = 'AES-256-GCM';
const d = 'SHA-384';
const e = 'SHA-256';
const f = 'AES-128-GCM';
const g = 'MD5';
`,
      },
    ]);
    const byAlg = new Map(findings.map((x) => [x.algorithmId, x.quantumStatus]));
    expect(byAlg.get('ml-kem-1024')).toBe('quantum-safe-cnsa2');
    expect(byAlg.get('ml-dsa-87')).toBe('quantum-safe-cnsa2');
    expect(byAlg.get('aes-256-gcm')).toBe('quantum-safe-cnsa2');
    expect(byAlg.get('sha-384')).toBe('quantum-safe-cnsa2');
    expect(byAlg.get('sha-256')).toBe('classical-cnsa-gap');
    expect(byAlg.get('aes-128')).toBe('classical-cnsa-gap');
    expect(byAlg.get('md5')).toBe('broken-classical');
  });
});

import type { ScanFileInput } from '../engine/types.ts';

export interface DemoPortfolio {
  id: 'defense-gateway' | 'fintech-api' | 'cnsa2-reference';
  name: string;
  badge: string;
  description: string;
  files: ScanFileInput[];
}

export const SAMPLE_RSA2048_PEM = `-----BEGIN CERTIFICATE-----
MIID3TCCAsWgAwIBAgIUEArVhdL/4AGl5CVWBWhuZ4RlQF0wDQYJKoZIhvcNAQEL
BQAwWTELMAkGA1UEBhMCVVMxJjAkBgNVBAoMHVNhbXBsZSBEZWZlbnNlIExhYnMg
KEZpeHR1cmUpMSIwIAYDVQQDDBlndy5zYW1wbGUtZGVmZW5zZS5leGFtcGxlMB4X
DTI2MTIxOTA5MDYzNloXDTM1MDMwNzA5MDYzNlowWTELMAkGA1UEBhMCVVMxJjAk
BgNVBAoMHVNhbXBsZSBEZWZlbnNlIExhYnMgKEZpeHR1cmUpMSIwIAYDVQQDDBln
dy5zYW1wbGUtZGVmZW5zZS5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAumW0TtTMk2K911V1tQ0TfsOjF8aXbk7IbXQKNNr/SwoUZliq6uKR
MGls/qZHy8nuM1Z0bCZk2rf46KMY0qpSekiTOwjeHtkOiWIEhUOfVwofIuwdldoC
JMr1+O74RJgt4vJahuEHh+09ud+LFWJBJ/3uHXg0iRmh54ZnA3nidXZHG0SJ0WQR
NYFrWyyzjVyMyGWm0wTOfp4BB0fY/FpI6jQui9JKYrQw2d/5bRqlJlXhTKim1pjJ
dkgwTvRRQ+4zMz2SSQ5DgJW1PEQ5Qk2Ll31y96/FQe3IdGZpC/wLGZfgtyAKNHPr
DOh5qF/ZixrcQVdXD30lw+KpyDJSHzOYYQIDAQABo4GcMIGZMB0GA1UdDgQWBBQv
cyiq+MIJhI7jxRiG0dUXtR06BTAfBgNVHSMEGDAWgBQvcyiq+MIJhI7jxRiG0dUX
tR06BTAPBgNVHRMBAf8EBTADAQH/MEYGA1UdEQQ/MD2CGWd3LnNhbXBsZS1kZWZl
bnNlLmV4YW1wbGWCIHRlbGVtZXRyeS5zYW1wbGUtZGVmZW5zZS5leGFtcGxlMA0G
CSqGSIb3DQEBCwUAA4IBAQBJqOB+V+sdi1xnHlQVk2Q0Fe4qu4DmtuJfvQKsX5xS
uY2k079BQliWtSjyvHvEUNW4TrEbP/NcLs0UwbTO/o9u7sMMkfnqGxL2BQT5mqZX
dZ5FS4eSwWifISPIR7C9TgmcItdRJCagjBOmiC/YlME2883njxkH3QhcFoJglibm
iIV8JCa0ASpNHKctUhIsWHaBnSu3wtF4zT0wQMMvUZmCsjEKa8rTaFtfYkS5yKU5
xfN/nlExtAHpVRN8QuGFeE2RB8L9KB4P8njzaFH5nNre91AMQLrC021zVZjcCuoY
2AzFpoQmeFVYTK4TSyj69Iy0qQsuR1v69pWTtwPDM5Mn
-----END CERTIFICATE-----`;

export const SAMPLE_ECDSA_P256_PEM = `-----BEGIN CERTIFICATE-----
MIICIjCCAcigAwIBAgIULs7fzlX6YXfptpeHs2F7/V9xI7UwCgYIKoZIzj0EAwIw
UzELMAkGA1UEBhMCRVUxHzAdBgNVBAoMFlNhbXBsZSBGaW5UZWNoIEZpeHR1cmUx
IzAhBgNVBAMMGmFwaS5zYW1wbGUtZmludGVjaC5leGFtcGxlMB4XDTI2MTIxOTA5
MDYzNloXDTMyMDYxMDA5MDYzNlowUzELMAkGA1UEBhMCRVUxHzAdBgNVBAoMFlNh
bXBsZSBGaW5UZWNoIEZpeHR1cmUxIzAhBgNVBAMMGmFwaS5zYW1wbGUtZmludGVj
aC5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE91EM4x5mx/eOsuAl
coiIQgRHr10jDz76QtGpQXytc3Yg0GejwgnBlDAA0OGrUS92hnh8WwebaDB8/9td
S8jpY6N6MHgwHQYDVR0OBBYEFKYhauxsGbjwlk5esPwse9RuvubLMB8GA1UdIwQY
MBaAFKYhauxsGbjwlk5esPwse9RuvubLMA8GA1UdEwEB/wQFMAMBAf8wJQYDVR0R
BB4wHIIaYXBpLnNhbXBsZS1maW50ZWNoLmV4YW1wbGUwCgYIKoZIzj0EAwIDSAAw
RQIgSzMcsA7kgQ2EKRXTq8QEguuO11P1TnjgeRDWzRtdJ6ECIQDdC6Q0u12rg4aK
NkueEtQ21b6zDHEpAmsNyFWKA2MiOw==
-----END CERTIFICATE-----`;

export const DEMO_PORTFOLIOS: DemoPortfolio[] = [
  {
    id: 'defense-gateway',
    name: 'Defense Gateway (Sample Fixture)',
    badge: 'Fails Jan 1, 2027 Gate',
    description:
      'Illustrative NSS edge gateway containing Go TLS 1.2, Nginx, OpenSSH, firmware signing script, and a real OpenSSL-generated RSA-2048 X.509 cert expiring in 2035.',
    files: [
      {
        path: 'services/gateway/server.go',
        content: `package gateway

import (
\t"crypto/md5"
\t"crypto/rand"
\t"crypto/rsa"
\t"crypto/sha256"
\t"crypto/tls"
\t"fmt"
)

func NewGatewayTLSConfig() *tls.Config {
\treturn &tls.Config{
\t\tMinVersion: tls.VersionTLS12,
\t\tCurvePreferences: []tls.CurveID{
\t\t\ttls.CurveP256,
\t\t\ttls.X25519,
\t\t},
\t}
}

func GenerateIdentityKey() (*rsa.PrivateKey, error) {
\treturn rsa.GenerateKey(rand.Reader, 2048)
}

func Fingerprint(blob []byte) string {
\tlegacy := md5.Sum(blob)
\tsum := sha256.Sum256(blob)
\treturn fmt.Sprintf("%x:%x", legacy, sum)
}`,
      },
      {
        path: 'deploy/nginx/gateway.conf',
        content: `server {
    listen 443 ssl;
    server_name gw.sample-defense.example;

    ssl_protocols TLSv1.1 TLSv1.2;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:HIGH;
    ssl_ecdh_curve prime256v1:secp384r1;
    ssl_certificate /etc/ssl/certs/gateway-rsa2048.pem;
}`,
      },
      {
        path: 'deploy/ssh/sshd_config',
        content: `Port 22
PermitRootLogin no
PasswordAuthentication no
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
Ciphers aes128-ctr,aes256-cbc
HostKeyAlgorithms ssh-ed25519,ssh-rsa`,
      },
      {
        path: 'scripts/firmware-sign.sh',
        content: `#!/bin/bash
set -euo pipefail
# Sample firmware signing pipeline (illustrative fixture)
echo "Signing bootloader image for secure boot verification"
firmware-sign --alg RSA-2048 --hash sha1 --in bootloader.bin --out bootloader.sig`,
      },
      {
        path: 'certs/gateway-rsa2048.pem',
        content: SAMPLE_RSA2048_PEM,
      },
      {
        path: 'services/telemetry/crypto.rs',
        content: `use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Sha384, Digest};
use ed25519_dalek::SigningKey;

pub fn hash_telemetry(input: &[u8]) -> Vec<u8> {
    Sha384::digest(input).to_vec()
}`,
      },
    ],
  },
  {
    id: 'fintech-api',
    name: 'Cloud FinTech API (Sample Fixture)',
    badge: 'HNDL Exposed',
    description:
      'Illustrative payments & settlement API using RS256 JWTs, AES-128-CBC, Python ECB/SHA-1 legacy code, Ed25519 keys, and an ECDSA P-256 cert expiring in 2032.',
    files: [
      {
        path: 'src/auth/jwt.ts',
        content: `import crypto from 'node:crypto';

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
}`,
      },
      {
        path: 'services/settlement/worker.py',
        content: `import hashlib
from Crypto.Cipher import AES

def checksum_archive(blob: bytes) -> str:
    return hashlib.sha1(blob).hexdigest()

def seal_settlement_ecb(key: bytes, payload: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(payload)`,
      },
      {
        path: 'config/envoy-tls.yaml',
        content: `transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    common_tls_context:
      tls_params:
        tls_minimum_protocol_version: TLSv1.2
        cipher_suites:
          - ECDHE-ECDSA-CHACHA20-POLY1305-SHA256`,
      },
      {
        path: 'certs/api-ecdsa-p256.pem',
        content: SAMPLE_ECDSA_P256_PEM,
      },
    ],
  },
  {
    id: 'cnsa2-reference',
    name: 'CNSA 2.0 Reference Target (Sample Fixture)',
    badge: '100% Target Ready',
    description:
      'Illustrative migrated service using FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, NIST SP 800-208 HSS/LMS firmware signing, AES-256-GCM, SHA-384, and OpenSSH 10.0 hybrid.',
    files: [
      {
        path: 'services/gateway/server.go',
        content: `package gateway

import (
\t"crypto/mlkem"
\t"crypto/sha512"
\t"crypto/tls"
)

func NewCNSA2TLSConfig() *tls.Config {
\treturn &tls.Config{
\t\tMinVersion: tls.VersionTLS13,
\t\t// Category 5 hybrid profile: SecP384r1MLKEM1024
\t\tCurvePreferences: []tls.CurveID{},
\t}
}

func EncapsulateKey() ([]byte, error) {
\tdk, err := mlkem.GenerateKey1024()
\tif err != nil {
\t\treturn nil, err
\t}
\treturn dk.EncapsulationKey().Bytes(), nil
}

func DigestEvidence(blob []byte) [48]byte {
\treturn sha512.Sum384(blob)
}`,
      },
      {
        path: 'src/crypto/envelope.ts',
        content: `import { ml_kem1024 } from '@noble/post-quantum/ml-kem';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import crypto from 'node:crypto';

export function sealCNSA2Payload(key32: Buffer, iv12: Buffer, plaintext: Buffer) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv12);
  const hash = crypto.createHash('sha384').update(plaintext).digest('hex');
  return { hash, encrypted: Buffer.concat([cipher.update(plaintext), cipher.final()]) };
}

export const firmwareAlg = 'id-alg-hss-lms-hashsig';
export const kemSpec = { alg: ml_kem1024, sig: ml_dsa87 };`,
      },
      {
        path: 'deploy/nginx/pqc.conf',
        content: `server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve SecP384r1MLKEM1024;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
}`,
      },
    ],
  },
];

export const HERO_QUICK_SNIPPETS: Array<{ label: string; filename: string; code: string }> = [
  {
    label: 'Legacy Go + Nginx',
    filename: 'gateway.go',
    code: `tlsCfg := &tls.Config{
  MinVersion: tls.VersionTLS12,
  CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
}
priv, _ := rsa.GenerateKey(rand.Reader, 2048)
legacyHash := md5.Sum(payload)
digest := sha256.Sum256(payload)`,
  },
  {
    label: 'Node.js JWT / AES',
    filename: 'auth.ts',
    code: `const jwtAlg = 'RS256';
const cipher = crypto.createCipheriv('aes-128-cbc', key16, iv16);
const sig = crypto.createHash('sha1').update(token).digest('hex');
const kp = crypto.generateKeyPairSync('ed25519');`,
  },
  {
    label: 'CNSA 2.0 Compliant',
    filename: 'pqc.ts',
    code: `import { ml_kem1024 } from '@noble/post-quantum/ml-kem';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';
const hash = crypto.createHash('sha384').update(data).digest('hex');
const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv12);
const firmwareAlg = 'id-alg-hss-lms-hashsig';`,
  },
];

import { getAlgorithm } from './oidCatalog.ts';
import { extractPemCertificates } from './x509Parser.ts';
import type {
  AssetContext,
  FindingSeverity,
  ScanFileInput,
  ScanFinding,
  X509CertificateInfo,
} from './types.ts';

interface ScannerRule {
  ruleId: string;
  algorithmId: string;
  regex: RegExp;
  severity: FindingSeverity;
  confidence: 'high' | 'medium' | 'low';
  context: AssetContext;
  title: string;
  rationale: string;
  /** Optional negative pattern on the line to avoid false positives (e.g., hybrid names) */
  excludeLineRegex?: RegExp;
  /** If true, match only inside config/manifest/source scopes */
  fileKinds?: Array<'source-code' | 'config' | 'manifest'>;
  /** If true, even commented lines are inspected (e.g. private key headers) */
  scanComments?: boolean;
}

const RULES: ScannerRule[] = [
  // ---- Hardcoded private key material ----
  {
    ruleId: 'PQG-KEY-001',
    algorithmId: 'hardcoded-private-key',
    regex: /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    severity: 'critical',
    confidence: 'high',
    context: 'private-key',
    title: 'Hardcoded private key material detected',
    rationale: 'Private key block embedded directly in repository source or configuration; extract to HSM/KMS and rotate immediately.',
    scanComments: true,
  },

  // ---- Classically broken algorithms ----
  {
    ruleId: 'PQG-BRK-001',
    algorithmId: 'md5',
    regex: /\b(md5|MD5|crypto\.createHash\(['"]md5['"]\)|hashlib\.md5|MessageDigest\.getInstance\(['"]MD5['"]\)|md5\.New|md5\.Sum)/i,
    excludeLineRegex: /(md5sum-note|replace\s+md5|not\s+md5|deprecated)/i,
    severity: 'critical',
    confidence: 'high',
    context: 'hashing',
    title: 'Broken hash algorithm (MD5)',
    rationale: 'MD5 is vulnerable to practical collision attacks (RFC 6151 / CWE-328) and fails EU CRA, BSI TR-02102, and CNSA 2.0.',
  },
  {
    ruleId: 'PQG-BRK-002',
    algorithmId: 'sha-1',
    regex: /\b(sha-?1|SHA-?1|createHash\(['"]sha1['"]\)|hashlib\.sha1|getInstance\(['"]SHA-?1['"]\)|sha1\.New|sha1\.Sum)\b/i,
    excludeLineRegex: /(sha-?1\s*->|x25519|ecdsa-sha2|rsa-sha2-512|hmac-sha2)/i,
    severity: 'critical',
    confidence: 'high',
    context: 'hashing',
    title: 'Broken hash algorithm (SHA-1)',
    rationale: 'SHA-1 suffers from chosen-prefix collision attacks (SHAttered) and is disallowed by NIST SP 800-131A and EU CRA.',
  },
  {
    ruleId: 'PQG-BRK-003',
    algorithmId: 'des-3des',
    regex: /\b(3DES|DES-CBC|DES-EDE3|TripleDES|DESede|des\.NewCipher|des\.NewTripleDESCipher)\b/i,
    severity: 'critical',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'Legacy block cipher (DES / 3DES)',
    rationale: '64-bit block ciphers are vulnerable to Sweet32 and disallowed under NIST SP 800-131A and CNSA 2.0.',
  },
  {
    ruleId: 'PQG-BRK-004',
    algorithmId: 'rc4',
    regex: /\b(RC4|arcfour|rc4\.NewCipher|ARCFOUR)\b/i,
    severity: 'critical',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'Broken stream cipher (RC4)',
    rationale: 'RC4 exhibits severe keystream biases (RFC 7465) and must be replaced with AES-256-GCM.',
  },
  {
    ruleId: 'PQG-BRK-005',
    algorithmId: 'aes-ecb',
    regex: /\b(AES[-_](128|192|256)[-_]ECB|AES\/ECB\/|MODE_ECB)\b/i,
    severity: 'critical',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'Insecure cipher mode (AES-ECB)',
    rationale: 'ECB leaks plaintext block equality and provides no integrity protection. Replace with AES-256-GCM.',
  },
  {
    ruleId: 'PQG-BRK-006',
    algorithmId: 'legacy-tls',
    regex: /\b(TLSv1(\.0|\.1)(?!\d)|TLS_VERSION_1_[01]|VersionTLS1[01]|min_version\s*=\s*["']?1\.[01]|ssl_protocols[^\n]*\bTLSv1(?:\s|;))/i,
    severity: 'critical',
    confidence: 'high',
    context: 'tls-config',
    title: 'Deprecated TLS 1.0 / 1.1 protocol enabled',
    rationale: 'RFC 8996 deprecates TLS 1.0 and 1.1; neither supports hybrid post-quantum key exchange.',
  },

  // ---- Post-Quantum & Hybrid algorithms (recognized positively!) ----
  {
    ruleId: 'PQG-PQC-001',
    algorithmId: 'ml-kem-1024',
    regex: /\b(ML[-_]?KEM[-_]?1024|GenerateKey1024|NewEncapsulationKey1024|NewDecapsulationKey1024|id-alg-ml-kem-1024|2\.16\.840\.1\.101\.3\.4\.4\.3)\b/i,
    excludeLineRegex: /SecP384r1MLKEM1024/i,
    severity: 'info',
    confidence: 'high',
    context: 'key-exchange',
    title: 'CNSA 2.0 target KEM detected (ML-KEM-1024)',
    rationale: 'FIPS 203 Category 5 key encapsulation mechanism satisfies CNSA 2.0 (CNSSP 15) and NIST IR 8547.',
  },
  {
    ruleId: 'PQG-PQC-002',
    algorithmId: 'ml-kem-768',
    regex: /\b(ML[-_]?KEM[-_]?768|GenerateKey768|NewEncapsulationKey768|id-alg-ml-kem-768|2\.16\.840\.1\.101\.3\.4\.4\.2)\b/i,
    excludeLineRegex: /(X25519MLKEM768|mlkem768x25519)/i,
    severity: 'low',
    confidence: 'high',
    context: 'key-exchange',
    title: 'Commercial PQC KEM detected (ML-KEM-768)',
    rationale: 'FIPS 203 Category 3 satisfies NIST IR 8547 commercial targets, but CNSA 2.0 NSS requires ML-KEM-1024.',
  },
  {
    ruleId: 'PQG-PQC-003',
    algorithmId: 'ml-kem-512',
    regex: /\b(ML[-_]?KEM[-_]?512|id-alg-ml-kem-512|2\.16\.840\.1\.101\.3\.4\.4\.1)\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'key-exchange',
    title: 'Category 1 PQC KEM detected (ML-KEM-512)',
    rationale: 'Quantum-resistant at Category 1, but below CNSA 2.0 Category 5 and BSI high-security recommendations.',
  },
  {
    ruleId: 'PQG-PQC-004',
    algorithmId: 'ml-dsa-87',
    regex: /\b(ML[-_]?DSA[-_]?87|id-ml-dsa-87|2\.16\.840\.1\.101\.3\.4\.3\.19)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'digital-signature',
    title: 'CNSA 2.0 target signature detected (ML-DSA-87)',
    rationale: 'FIPS 204 Category 5 signature satisfies CNSA 2.0 (CNSSP 15) and NIST IR 8547.',
  },
  {
    ruleId: 'PQG-PQC-005',
    algorithmId: 'ml-dsa-65',
    regex: /\b(ML[-_]?DSA[-_]?65|id-ml-dsa-65|2\.16\.840\.1\.101\.3\.4\.3\.18)\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Commercial PQC signature detected (ML-DSA-65)',
    rationale: 'Approved for NIST IR 8547 commercial use; upgrade to ML-DSA-87 for CNSA 2.0 NSS compliance.',
  },
  {
    ruleId: 'PQG-PQC-006',
    algorithmId: 'ml-dsa-44',
    regex: /\b(ML[-_]?DSA[-_]?44|id-ml-dsa-44|2\.16\.840\.1\.101\.3\.4\.3\.17)\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Category 2 PQC signature detected (ML-DSA-44)',
    rationale: 'Quantum-resistant Category 2 signature; below CNSA 2.0 Category 5 requirement.',
  },
  {
    ruleId: 'PQG-PQC-007',
    algorithmId: 'slh-dsa',
    regex: /\b(SLH[-_]?DSA([A-Z0-9_-]*)|SPHINCS\+|2\.16\.840\.1\.101\.3\.4\.3\.20)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Stateless hash-based signature detected (SLH-DSA)',
    rationale: 'FIPS 205 stateless post-quantum signature; confirm parameter set matches required NIST security level.',
  },
  {
    ruleId: 'PQG-PQC-008',
    algorithmId: 'hss-lms',
    regex: /\b(HSS\/LMS|LMS[-_](SHA256|SHAKE)|id-alg-hss-lms-hashsig|1\.2\.840\.113549\.1\.9\.16\.3\.17|\bhss_lms\b)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'firmware-signing',
    title: 'CNSA 2.0 firmware signature detected (HSS/LMS)',
    rationale: 'NIST SP 800-208 stateful hash-based signature. Verify monotonic state counter cannot roll back.',
  },
  {
    ruleId: 'PQG-PQC-009',
    algorithmId: 'xmss',
    regex: /\b(XMSS(MT)?[-_]?SHA|RFC\s?8391|\bxmss_sign\b|\bxmss[-_]sha256\b)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'firmware-signing',
    title: 'CNSA 2.0 firmware signature detected (XMSS)',
    rationale: 'NIST SP 800-208 stateful hash-based signature. Enforce HSM-backed monotonic state tracking.',
  },

  // ---- Hybrid key exchange protocols ----
  {
    ruleId: 'PQG-HYB-001',
    algorithmId: 'x25519mlkem768',
    regex: /\b(X25519MLKEM768|0x11ec|tls\.X25519MLKEM768)\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'tls-config',
    title: 'Hybrid TLS 1.3 key exchange detected (X25519MLKEM768)',
    rationale: 'Protects commercial TLS sessions from HNDL attacks via OpenSSL 3.5 / Go 1.24 (IANA 0x11EC). For CNSA 2.0 NSS, use Category 5.',
  },
  {
    ruleId: 'PQG-HYB-002',
    algorithmId: 'secp384r1mlkem1024',
    regex: /\b(SecP384r1MLKEM1024|P384MLKEM1024)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'tls-config',
    title: 'Category 5 hybrid key exchange detected (SecP384r1MLKEM1024)',
    rationale: 'High-assurance hybrid pairing P-384 with ML-KEM-1024.',
  },
  {
    ruleId: 'PQG-HYB-003',
    algorithmId: 'mlkem768x25519-sha256',
    regex: /\bmlkem768x25519-sha256\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'ssh-config',
    title: 'OpenSSH PQC hybrid Kex detected (mlkem768x25519-sha256)',
    rationale: 'Default OpenSSH 10.0 hybrid key exchange protecting SSH sessions against Harvest-Now-Decrypt-Later.',
  },
  {
    ruleId: 'PQG-HYB-004',
    algorithmId: 'sntrup761x25519-sha512',
    regex: /\bsntrup761x25519-sha512(@openssh\.com)?\b/i,
    severity: 'medium',
    confidence: 'high',
    context: 'ssh-config',
    title: 'Non-FIPS SSH PQC hybrid (sntrup761x25519-sha512)',
    rationale: 'Strong interim protection, but not FIPS 203 standardized; upgrade to mlkem768x25519-sha256.',
  },

  // ---- Quantum-vulnerable asymmetric algorithms ----
  {
    ruleId: 'PQG-ASY-001',
    algorithmId: 'rsa-1024',
    regex: /\b(RSA[-_]?1024|modulusLength\s*[:=]\s*1024|key_size\s*=\s*1024|rsa\.GenerateKey\([^,]+,\s*1024|bits\s*[:=]\s*1024)\b/i,
    severity: 'critical',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Broken & quantum-vulnerable RSA-1024',
    rationale: 'RSA-1024 is classically factored/deprecated since 2013 and broken by Shor’s algorithm.',
  },
  {
    ruleId: 'PQG-ASY-002',
    algorithmId: 'rsa-2048',
    regex: /\b(RSA[-_]?2048|RS256|modulusLength\s*[:=]\s*2048|key_size\s*=\s*2048|rsa\.GenerateKey\([^,]+,\s*2048|initialize\(2048\))\b/i,
    excludeLineRegex: /ssl_certificate\s+/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable RSA-2048 / RS256',
    rationale: 'Disallowed under CNSA 2.0 Jan 1, 2027 NSS gate; deprecated after 2030 and disallowed after 2035 under NIST IR 8547.',
  },
  {
    ruleId: 'PQG-ASY-003',
    algorithmId: 'rsa-3072',
    regex: /\b(RSA[-_]?3072|modulusLength\s*[:=]\s*3072|key_size\s*=\s*3072|rsa\.GenerateKey\([^,]+,\s*3072)\b/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable RSA-3072',
    rationale: 'Meets classical 128-bit transition strength only; still broken in polynomial time by Shor’s algorithm.',
  },
  {
    ruleId: 'PQG-ASY-004',
    algorithmId: 'rsa-4096',
    regex: /\b(RSA[-_]?4096|modulusLength\s*[:=]\s*4096|key_size\s*=\s*4096|rsa\.GenerateKey\([^,]+,\s*4096)\b/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable RSA-4096',
    rationale: 'Larger RSA keys do not resist Shor’s algorithm; migrate to ML-KEM-1024 or ML-DSA-87.',
  },
  {
    ruleId: 'PQG-ASY-005',
    algorithmId: 'rsa-generic',
    regex: /\b(KeyPairGenerator\.getInstance\(['"]RSA['"]\)|generateKeyPairSync\(['"]rsa['"]|crypto\/rsa|RSA-OAEP|PKCS1v15|rsa\.generate_private_key|RS384|RS512|PS256)\b/i,
    excludeLineRegex: /(1024|2048|3072|4096|RS256)/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable RSA usage',
    rationale: 'RSA key generation, encryption, or signing is vulnerable to Shor’s algorithm and blocked by CNSA 2.0.',
  },
  {
    ruleId: 'PQG-ASY-006',
    algorithmId: 'ecdsa-p256',
    regex: /\b(ES256|secp256r1|prime256v1|elliptic\.P256|SECP256R1|ecdsa-sha2-nistp256|ECDSA[-_]?P256)\b/i,
    excludeLineRegex: /(SecP256r1MLKEM768)/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable ECDSA (P-256 / ES256)',
    rationale: 'Elliptic-curve signatures are broken by Shor’s algorithm; migrate to ML-DSA-87.',
  },
  {
    ruleId: 'PQG-ASY-007',
    algorithmId: 'ecdsa-p384',
    regex: /\b(ES384|secp384r1|elliptic\.P384|SECP384R1|ecdsa-sha2-nistp384|ECDSA[-_]?P384|ES512|secp521r1)\b/i,
    excludeLineRegex: /(SecP384r1MLKEM1024|P384MLKEM1024)/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable ECDSA (P-384 / P-521)',
    rationale: 'Legacy CNSA 1.0 elliptic curve; fails CNSA 2.0 post-quantum requirements.',
  },
  {
    ruleId: 'PQG-ASY-008',
    algorithmId: 'ecdsa-secp256k1',
    regex: /\b(secp256k1|ES256K)\b/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable ECDSA (secp256k1)',
    rationale: 'Non-FIPS curve vulnerable to Shor’s algorithm; document or transition to FIPS 204 ML-DSA.',
  },
  {
    ruleId: 'PQG-ASY-009',
    algorithmId: 'ed25519',
    regex: /\b(Ed25519|ed25519\.GenerateKey|generateKeyPairSync\(['"]ed25519['"]|ssh-ed25519|Ed448)\b/i,
    severity: 'high',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Quantum-vulnerable EdDSA (Ed25519 / Ed448)',
    rationale: 'Edwards-curve signatures are classically strong but broken by Shor’s algorithm under NIST IR 8547.',
  },
  {
    ruleId: 'PQG-ASY-010',
    algorithmId: 'x25519',
    regex: /\b(X25519|curve25519-sha256|ecdh\.X25519)\b/i,
    excludeLineRegex: /(X25519MLKEM768|mlkem768x25519|sntrup761x25519)/i,
    severity: 'high',
    confidence: 'high',
    context: 'key-exchange',
    title: 'Classical-only X25519 key agreement (HNDL exposed)',
    rationale: 'Without pairing ML-KEM, X25519 session keys can be harvested today and decrypted later by a CRQC.',
  },
  {
    ruleId: 'PQG-ASY-011',
    algorithmId: 'ecdh',
    regex: /\b(ECDH|ECDHE|KeyAgreement\.getInstance\(['"]ECDH['"]\)|createECDH)\b/i,
    excludeLineRegex: /(X25519MLKEM768|SecP384r1MLKEM1024|ssl_ecdh_curve\s+X25519MLKEM768|ssl_ecdh_curve\s+SecP384r1MLKEM1024)/i,
    severity: 'high',
    confidence: 'high',
    context: 'key-exchange',
    title: 'Classical ECDH / ECDHE key agreement',
    rationale: 'Classical elliptic-curve key agreement exposes long-lived confidentiality data to HNDL attacks.',
  },
  {
    ruleId: 'PQG-ASY-012',
    algorithmId: 'dh',
    regex: /\b(diffie-hellman-group\d+|createDiffieHellman|DHParameters|ssl_dhparam|DHE-RSA)\b/i,
    severity: 'high',
    confidence: 'high',
    context: 'key-exchange',
    title: 'Quantum-vulnerable Diffie-Hellman (DH)',
    rationale: 'Finite-field DH is vulnerable to Shor’s algorithm and fails CNSA 2.0 & NIST IR 8547.',
  },
  {
    ruleId: 'PQG-ASY-013',
    algorithmId: 'dsa',
    regex: /\b(ssh-dss|DSA_generate|KeyPairGenerator\.getInstance\(['"]DSA['"]\)|crypto\/dsa)\b/i,
    severity: 'critical',
    confidence: 'high',
    context: 'digital-signature',
    title: 'Deprecated & quantum-vulnerable DSA',
    rationale: 'DSA is dropped from FIPS 186-5 and vulnerable to Shor’s algorithm.',
  },

  // ---- TLS & SSH configs ----
  {
    ruleId: 'PQG-CFG-001',
    algorithmId: 'tls-12',
    regex: /\b(TLSv1\.2|VersionTLS12|TLS_ECDHE_RSA|TLS_ECDHE_ECDSA|ssl_protocols\s+TLSv1\.2\s*;)\b/i,
    excludeLineRegex: /TLSv1\.3/,
    severity: 'medium',
    confidence: 'high',
    context: 'tls-config',
    title: 'Classical TLS 1.2 without TLS 1.3 PQC hybrid path',
    rationale: 'TLS 1.2 cannot negotiate X25519MLKEM768 or SecP384r1MLKEM1024. Enable TLS 1.3 with hybrid groups.',
  },
  {
    ruleId: 'PQG-CFG-002',
    algorithmId: 'legacy-ssh-kex',
    regex: /KexAlgorithms\s+(?!.*(mlkem768x25519|sntrup761x25519))[^\n]+/i,
    severity: 'high',
    confidence: 'high',
    context: 'ssh-config',
    title: 'SSH KexAlgorithms omits post-quantum hybrid',
    rationale: 'Modern OpenSSH 10.0 emits store-now-decrypt-later warnings when mlkem768x25519-sha256 is absent.',
  },

  // ---- Symmetric & Hashing CNSA 2.0 Compliance Checks ----
  {
    ruleId: 'PQG-SYM-001',
    algorithmId: 'aes-128',
    regex: /\b(aes-?128-?(gcm|cbc|ctr)|AES_128_GCM|AES128)\b/i,
    severity: 'medium',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'AES-128 below CNSA 2.0 256-bit requirement',
    rationale: 'Grover’s algorithm halves effective symmetric brute-force margin; CNSA 2.0 mandates AES-256.',
  },
  {
    ruleId: 'PQG-SYM-002',
    algorithmId: 'aes-256-cbc',
    regex: /\b(aes-?256-?cbc|AES\/CBC\/|MODE_CBC)\b/i,
    severity: 'medium',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'Unauthenticated cipher mode (AES-256-CBC)',
    rationale: 'Key size is Grover-resistant, but CBC lacks authenticated encryption; prefer AES-256-GCM (BSI TR-02102).',
  },
  {
    ruleId: 'PQG-SYM-003',
    algorithmId: 'chacha20-poly1305',
    regex: /\b(chacha20[-_]?poly1305|TLS_CHACHA20_POLY1305_SHA256)\b/i,
    severity: 'low',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'ChaCha20-Poly1305 (non-CNSA 2.0 cipher)',
    rationale: 'Strong commercial AEAD, but CNSA 2.0 strictly specifies AES-256.',
  },
  {
    ruleId: 'PQG-SYM-004',
    algorithmId: 'aes-256-gcm',
    regex: /\b(aes-?256-?gcm|AES_256_GCM|AESGCM|AES\/GCM\/NoPadding)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'symmetric-encryption',
    title: 'CNSA 2.0 compliant AEAD detected (AES-256-GCM)',
    rationale: '256-bit authenticated encryption meets CNSA 2.0, NIST IR 8547, and BSI TR-02102.',
  },
  {
    ruleId: 'PQG-HSH-001',
    algorithmId: 'sha-256',
    regex: /\b(sha-?256|SHA-?256|createHash\(['"]sha256['"]\)|hashlib\.sha256|sha256\.Sum256|sha256\.New)\b/i,
    excludeLineRegex: /(mlkem768x25519-sha256|LMS[-_]SHA256|xmss[-_]sha256|ecdsa-sha2-nistp256|sha384|sha512|SHA256_CTX_NOTE)/i,
    severity: 'low',
    confidence: 'medium',
    context: 'hashing',
    title: 'SHA-256 below CNSA 2.0 minimum (SHA-384)',
    rationale: 'Acceptable for commercial workloads, but CNSA 2.0 mandates SHA-384 or SHA-512.',
  },
  {
    ruleId: 'PQG-HSH-002',
    algorithmId: 'sha-384',
    regex: /\b(sha-?384|SHA-?384|createHash\(['"]sha384['"]\)|hashlib\.sha384|sha512\.Sum384|Sha384)\b/i,
    severity: 'info',
    confidence: 'high',
    context: 'hashing',
    title: 'CNSA 2.0 compliant hash detected (SHA-384)',
    rationale: 'Meets CNSA 2.0 baseline digest requirement.',
  },
  {
    ruleId: 'PQG-HSH-003',
    algorithmId: 'sha-512',
    regex: /\b(sha-?512|SHA-?512|createHash\(['"]sha512['"]\)|hashlib\.sha512|sha512\.Sum512|Sha512)\b/i,
    excludeLineRegex: /(sntrup761x25519-sha512|Sum384)/i,
    severity: 'info',
    confidence: 'high',
    context: 'hashing',
    title: 'CNSA 2.0 compliant hash detected (SHA-512)',
    rationale: 'Meets CNSA 2.0, NIST IR 8547, and BSI TR-02102 digest requirements.',
  },

  // ---- Firmware / Root of Trust indicators ----
  {
    ruleId: 'PQG-FMW-001',
    algorithmId: 'firmware-signing-ref',
    regex: /\b(secure[-_ ]?boot|uefi[-_ ]?sign|u-boot.*fit|firmware[-_ ]?sign|bootloader[-_ ]?sign|cosign\s+sign.*--key)\b/i,
    excludeLineRegex: /(HSS|LMS|XMSS|ML-DSA-87)/i,
    severity: 'high',
    confidence: 'medium',
    context: 'firmware-signing',
    title: 'Firmware / boot-signing workflow without SP 800-208 PQC signature',
    rationale: 'NSA PP-26-4956 (Dec 2, 2026) urges immediate prioritization of firmware roots of trust due to long hardware lifetimes.',
  },

  // ---- PQC libraries / runtimes ----
  {
    ruleId: 'PQG-DEP-001',
    algorithmId: 'pqc-library',
    regex: /(@noble\/post-quantum|crypto\/mlkem|liboqs|oqs-python|pqcrypto|ml-kem|ml-dsa|openssl["']?\s*[:>=]+\s*["']?3\.5)/i,
    severity: 'info',
    confidence: 'high',
    context: 'dependency',
    title: 'Post-quantum capable cryptographic runtime / dependency',
    rationale: 'Verify application explicitly negotiates Category 5 parameter sets (ML-KEM-1024 / ML-DSA-87) where CNSA 2.0 applies.',
  },
];

function classifyFile(path: string): { language: string; sourceKind: 'source-code' | 'config' | 'manifest' } {
  const lower = path.toLowerCase();
  const fileName = lower.split('/').pop() ?? lower;
  if (
    ['package.json', 'go.mod', 'cargo.toml', 'requirements.txt', 'pyproject.toml', 'pom.xml', 'build.gradle'].includes(
      fileName,
    )
  ) {
    return { language: fileName, sourceKind: 'manifest' };
  }
  if (/\.(conf|nginx|cfg|ini|yaml|yml|toml|tf|tfvars|env)$/.test(lower) || fileName.includes('sshd_config') || fileName === 'dockerfile') {
    return { language: fileName.includes('ssh') ? 'ssh-config' : fileName.endsWith('.conf') || fileName.endsWith('.nginx') ? 'nginx/conf' : 'config', sourceKind: 'config' };
  }
  if (/\.(go)$/.test(lower)) return { language: 'go', sourceKind: 'source-code' };
  if (/\.(rs)$/.test(lower)) return { language: 'rust', sourceKind: 'source-code' };
  if (/\.(py)$/.test(lower)) return { language: 'python', sourceKind: 'source-code' };
  if (/\.(ts|tsx|mts|cts)$/.test(lower)) return { language: 'typescript', sourceKind: 'source-code' };
  if (/\.(js|jsx|mjs|cjs)$/.test(lower)) return { language: 'javascript', sourceKind: 'source-code' };
  if (/\.(java|kt)$/.test(lower)) return { language: 'java', sourceKind: 'source-code' };
  if (/\.(c|h|cc|cpp|hpp)$/.test(lower)) return { language: 'c/c++', sourceKind: 'source-code' };
  if (/\.(cs)$/.test(lower)) return { language: 'csharp', sourceKind: 'source-code' };
  if (/\.(sh|bash|ps1)$/.test(lower)) return { language: 'shell', sourceKind: 'source-code' };
  if (/\.(json)$/.test(lower)) return { language: 'json', sourceKind: 'config' };
  return { language: 'text', sourceKind: 'config' };
}

function isCommentLine(line: string, language: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('* ')) return true;
  if (['python', 'shell', 'config', 'ssh-config', 'nginx/conf', 'requirements.txt', 'cargo.toml'].includes(language)) {
    if (trimmed.startsWith('#') && !trimmed.startsWith('#!')) return true;
  }
  return false;
}

function refineContext(defaultCtx: AssetContext, line: string, filePath: string): AssetContext {
  const lowerLine = line.toLowerCase();
  const lowerPath = filePath.toLowerCase();
  if (lowerLine.includes('jwt') || lowerLine.includes('rs256') || lowerLine.includes('es256') || lowerLine.includes('es384')) {
    return 'jwt-auth';
  }
  if (lowerPath.includes('ssh') || lowerLine.includes('kexalgorithms')) return 'ssh-config';
  if (lowerPath.includes('nginx') || lowerPath.includes('envoy') || lowerLine.includes('ssl_')) return 'tls-config';
  if (lowerLine.includes('firmware') || lowerLine.includes('bootloader') || lowerLine.includes('secure boot')) {
    return 'firmware-signing';
  }
  return defaultCtx;
}

export interface RawScanOutput {
  findings: ScanFinding[];
  certificates: X509CertificateInfo[];
}

export function scanFiles(files: ScanFileInput[]): RawScanOutput {
  const findings: ScanFinding[] = [];
  const certificates: X509CertificateInfo[] = [];
  const seenKey = new Set<string>();
  let findingSeq = 0;

  for (const file of files) {
    const content = file.content ?? '';
    if (!content.trim()) continue;

    // 1. Parse embedded or standalone X.509 PEM certificates
    if (content.includes('-----BEGIN CERTIFICATE-----')) {
      const certs = extractPemCertificates(file.path, content);
      for (const cert of certs) {
        certificates.push(cert);
        const algo = getAlgorithm(cert.algorithmId);
        findingSeq += 1;
        findings.push({
          id: `f-${findingSeq}`,
          ruleId: cert.quantumStatus === 'quantum-safe-cnsa2' ? 'PQG-CERT-PQC' : 'PQG-CERT-001',
          algorithmId: cert.algorithmId,
          algorithmName: cert.keySizeBits ? `${algo.canonicalName}` : algo.canonicalName,
          family: algo.family,
          primitive: 'certificate',
          oid: algo.oid ?? cert.publicKeyAlgorithmOid,
          parameterSet: cert.keySizeBits ? String(cert.keySizeBits) : algo.parameterSet,
          curve: cert.curveName ?? algo.curve,
          nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
          quantumStatus: cert.quantumStatus,
          severity:
            cert.quantumStatus === 'broken-classical'
              ? 'critical'
              : cert.quantumStatus === 'quantum-vulnerable'
                ? cert.expiresAfter2030
                  ? 'critical'
                  : 'high'
                : 'info',
          confidence: 'high',
          context: 'certificate',
          filePath: cert.filePath,
          line: 1,
          column: 1,
          snippet: `CN=${cert.commonName} · Sig=${cert.signatureAlgorithmName} · Valid until ${cert.notAfter.slice(0, 10) || 'unknown'}`,
          title:
            cert.quantumStatus === 'quantum-safe-cnsa2'
              ? `PQC X.509 certificate (${cert.commonName})`
              : `X.509 certificate uses ${algo.canonicalName}${cert.expiresAfter2030 ? ' (expires after 2030!)' : ''}`,
          rationale: cert.parseWarnings.length > 0 ? cert.parseWarnings.join(' · ') : algo.deprecationNote,
          language: 'x509-pem',
          sourceKind: 'x509-cert',
          certificateRef: cert.id,
        });
      }
      // If file is purely a PEM cert bundle (no code), skip regex text rules to avoid double-counting headers
      if (/\.(pem|crt|cer|pub)$/i.test(file.path) && !content.includes('PRIVATE KEY')) {
        continue;
      }
    }

    // 2. Skip markdown/docs prose unless explicitly small snippets without .md extension
    if (/\.(md|txt)$/i.test(file.path) && !file.path.toLowerCase().endsWith('requirements.txt')) {
      continue;
    }

    const { language, sourceKind } = classifyFile(file.path);
    const lines = content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (line.length > 4000) continue; // skip minified blobs
      const comment = isCommentLine(line, language);

      for (const rule of RULES) {
        if (comment && !rule.scanComments) continue;
        if (rule.fileKinds && !rule.fileKinds.includes(sourceKind)) continue;
        if (rule.excludeLineRegex && rule.excludeLineRegex.test(line)) continue;

        const match = rule.regex.exec(line);
        if (!match) continue;

        const dedupeKey = `${file.path}:${idx + 1}:${rule.algorithmId}`;
        if (seenKey.has(dedupeKey)) continue;
        seenKey.add(dedupeKey);

        const algo = getAlgorithm(rule.algorithmId);
        findingSeq += 1;
        findings.push({
          id: `f-${findingSeq}`,
          ruleId: rule.ruleId,
          algorithmId: algo.id,
          algorithmName: algo.canonicalName,
          family: algo.family,
          primitive: algo.primitive,
          oid: algo.oid,
          parameterSet: algo.parameterSet,
          curve: algo.curve,
          mode: algo.mode,
          nistQuantumSecurityLevel: algo.nistQuantumSecurityLevel,
          quantumStatus: algo.quantumStatus,
          severity: rule.severity,
          confidence: rule.confidence,
          context: refineContext(rule.context, line, file.path),
          filePath: file.path,
          line: idx + 1,
          column: (match.index ?? 0) + 1,
          snippet: line.trim().slice(0, 180),
          title: rule.title,
          rationale: rule.rationale,
          language,
          sourceKind,
        });
      }
    }
  }

  // Sort deterministically: severity first, then path + line
  const rank: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.filePath.localeCompare(b.filePath) || a.line - b.line);

  return { findings, certificates };
}

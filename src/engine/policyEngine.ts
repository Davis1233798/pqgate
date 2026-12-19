import { getAlgorithm } from './oidCatalog.ts';
import type {
  FrameworkAudit,
  PolicyCheckResult,
  PolicyFrameworkId,
  PolicyVerdict,
  ScanFinding,
} from './types.ts';

interface FrameworkMeta {
  id: PolicyFrameworkId;
  name: string;
  shortName: string;
  authority: string;
  keyDeadline: string;
  summaryNote: string;
}

const FRAMEWORKS: Record<PolicyFrameworkId, FrameworkMeta> = {
  cnsa2: {
    id: 'cnsa2',
    name: 'NSA CNSA 2.0 (CNSSP 15)',
    shortName: 'CNSA 2.0',
    authority: 'NSA / CSS + PP-26-4956 (Dec 2, 2026)',
    keyDeadline: 'Jan 1, 2027 (New NSS Acquisitions)',
    summaryNote:
      'Mandates Category 5 quantum-resistant algorithms (ML-KEM-1024, ML-DSA-87, HSS/LMS or XMSS for firmware, AES-256, SHA-384/512) for new NSS acquisitions starting Jan 1, 2027; full phase-out Dec 31, 2030/2031.',
  },
  nist8547: {
    id: 'nist8547',
    name: 'NIST IR 8547 Transition',
    shortName: 'NIST IR 8547',
    authority: 'NIST (FIPS 203 / 204 / 205)',
    keyDeadline: '2030 Deprecated / 2035 Disallowed',
    summaryNote:
      'Deprecates quantum-vulnerable asymmetric algorithms (RSA, ECDSA, EdDSA, DH, ECDH) after 2030 and disallows them after 2035 across all key lengths.',
  },
  cra: {
    id: 'cra',
    name: 'EU Cyber Resilience Act (CRA)',
    shortName: 'EU CRA',
    authority: 'European Commission / ENISA',
    keyDeadline: 'Art. 14 Active (Sep 11, 2026) · Full Dec 11, 2027',
    summaryNote:
      'Requires state-of-the-art cryptography, zero known exploitable legacy primitives (MD5/SHA-1/RC4/DES/TLS1.0-1.1), machine-readable BOMs, and 24h/72h active vulnerability reporting.',
  },
  bsi: {
    id: 'bsi',
    name: 'BSI TR-02102-1 Baseline',
    shortName: 'BSI TR-02102',
    authority: 'Germany BSI (EU Critical Infra)',
    keyDeadline: 'Continuous Annual Review',
    summaryNote:
      'Enforces AEAD encryption (rejects CBC/ECB), minimum 3000-bit classical RSA transition floor, rejects legacy SHA-1/MD5/DES, and recommends hybrid post-quantum key exchange.',
  },
};

function evaluateFinding(f: ScanFinding, fw: PolicyFrameworkId): PolicyCheckResult {
  const meta = getAlgorithm(f.algorithmId);
  let verdict: PolicyVerdict = 'pass';
  let controlRef = '';
  let deadline = FRAMEWORKS[fw].keyDeadline;
  let message = '';

  if (fw === 'cnsa2') {
    if (f.algorithmId === 'hardcoded-private-key') {
      verdict = 'critical';
      controlRef = 'CNSA 2.0 / Key Material Hygiene';
      deadline = 'Immediate';
      message = 'Embedded private key material violates hardware-protected key storage requirements.';
    } else if (meta.quantumStatus === 'broken-classical') {
      verdict = 'critical';
      controlRef = 'CNSA 2.0 / CNSSP 15 Baseline';
      deadline = 'Immediate';
      message = `${meta.canonicalName} is classically broken and disallowed in all CNSA 2.0 systems.`;
    } else if (meta.cnsa2Compliant) {
      verdict = 'pass';
      controlRef = meta.standardRef;
      message = `${meta.canonicalName} satisfies CNSA 2.0 Category 5 requirements.`;
    } else if (meta.quantumStatus === 'hybrid-transition' || meta.quantumStatus === 'quantum-safe-lower') {
      verdict = 'conditional';
      controlRef = 'CNSSP 15 / Cat-5 Threshold';
      deadline = 'Dec 31, 2030';
      message = `${meta.canonicalName} provides PQC protection below Category 5 (CNSA 2.0 requires ML-KEM-1024 / ML-DSA-87).`;
    } else if (meta.quantumStatus === 'classical-cnsa-gap') {
      verdict = 'fail';
      controlRef = 'CNSA 2.0 Symmetric/Hash Spec';
      deadline = 'Jan 1, 2027';
      message = `${meta.canonicalName} fails CNSA 2.0 parameter floor (AES-256 / SHA-384 or SHA-512 required).`;
    } else {
      verdict = f.context === 'firmware-signing' || f.context === 'certificate' ? 'critical' : 'fail';
      controlRef = 'CNSSP 15 / NSA PP-26-4956';
      deadline = 'Jan 1, 2027';
      message = `${meta.canonicalName} is quantum-vulnerable via Shor’s algorithm and blocked for new NSS procurement.`;
    }
  } else if (fw === 'nist8547') {
    if (f.algorithmId === 'hardcoded-private-key' || meta.quantumStatus === 'broken-classical') {
      verdict = 'critical';
      controlRef = 'NIST SP 800-131A / IR 8547';
      deadline = 'Immediate';
      message = `${meta.canonicalName} is disallowed under existing NIST classical guidance.`;
    } else if (meta.nist8547Compliant) {
      verdict = 'pass';
      controlRef = meta.standardRef;
      message = `${meta.canonicalName} aligns with NIST IR 8547 post-quantum transition rules.`;
    } else if (f.algorithmId === 'sntrup761x25519-sha512') {
      verdict = 'conditional';
      controlRef = 'FIPS 203 Alignment';
      deadline = '2030';
      message = 'Non-FIPS hybrid; transition to FIPS 203 ML-KEM hybrid.';
    } else {
      verdict = f.algorithmId === 'tls-12' ? 'conditional' : 'fail';
      controlRef = 'NIST IR 8547 §3–4';
      deadline = 'Deprecate 2030 / Disallow 2035';
      message = `${meta.canonicalName} is scheduled for deprecation after 2030 and disallowance after 2035.`;
    }
  } else if (fw === 'cra') {
    if (f.algorithmId === 'hardcoded-private-key') {
      verdict = 'critical';
      controlRef = 'EU CRA Annex I §1(2)(f)';
      deadline = 'Active Now';
      message = 'Embedded private key is an actively exploitable vulnerability subject to CRA Art. 14 remediation.';
    } else if (meta.quantumStatus === 'broken-classical') {
      verdict = 'critical';
      controlRef = 'EU CRA Annex I §1(2)(a)/(d)';
      deadline = 'Active Now (Art. 14)';
      message = `${meta.canonicalName} violates state-of-the-art cryptography expectations under the EU Cyber Resilience Act.`;
    } else if (f.algorithmId === 'aes-256-cbc') {
      verdict = 'conditional';
      controlRef = 'EU CRA Annex I §1(2)(d)';
      deadline = 'Dec 11, 2027';
      message = 'Unauthenticated CBC mode increases padding-oracle exposure; prefer AEAD (AES-256-GCM).';
    } else if (meta.quantumStatus === 'quantum-vulnerable') {
      verdict = 'conditional';
      controlRef = 'EU CRA Annex I (Crypto Agility / BOM)';
      deadline = 'Dec 11, 2027';
      message = `${meta.canonicalName} must be inventoried in CBOM/SBOM with documented PQC migration roadmap.`;
    } else {
      verdict = 'pass';
      controlRef = 'EU CRA Annex I';
      message = `${meta.canonicalName} meets current EU CRA technical baseline.`;
    }
  } else {
    // BSI TR-02102-1
    if (f.algorithmId === 'hardcoded-private-key' || meta.quantumStatus === 'broken-classical') {
      verdict = 'critical';
      controlRef = 'BSI TR-02102-1';
      deadline = 'Immediate';
      message = `${meta.canonicalName} fails BSI TR-02102-1 mandatory cryptographic baseline.`;
    } else if (f.algorithmId === 'rsa-2048' || f.algorithmId === 'aes-256-cbc') {
      verdict = 'fail';
      controlRef = f.algorithmId === 'rsa-2048' ? 'BSI TR-02102-1 §3.4 (3000-bit min)' : 'BSI TR-02102-1 §2.1 (AEAD)';
      deadline = 'Immediate';
      message =
        f.algorithmId === 'rsa-2048'
          ? 'RSA-2048 is below BSI 3000-bit minimum and quantum-vulnerable.'
          : 'AES-CBC lacks authenticated encryption mandated by BSI TR-02102-1.';
    } else if (meta.bsiCompliant) {
      verdict = 'pass';
      controlRef = 'BSI TR-02102-1';
      message = `${meta.canonicalName} aligns with BSI TR-02102-1 recommendations.`;
    } else {
      verdict = 'conditional';
      controlRef = 'BSI TR-02102-1 PQC Advisory';
      deadline = '2030';
      message = `${meta.canonicalName} requires transition to hybrid or NIST/BSI-approved PQC primitives.`;
    }
  }

  return {
    findingId: f.id,
    ruleId: f.ruleId,
    algorithmName: meta.canonicalName,
    filePath: f.filePath,
    line: f.line,
    framework: fw,
    verdict,
    controlRef,
    deadline,
    message,
    remediationSummary: meta.recommendedReplacement,
  };
}

function computeFrameworkScore(checks: PolicyCheckResult[]): number {
  if (checks.length === 0) return 100;
  let totalPoints = 0;
  for (const c of checks) {
    if (c.verdict === 'pass') totalPoints += 100;
    else if (c.verdict === 'conditional') totalPoints += 65;
    else if (c.verdict === 'fail') totalPoints += 20;
    else totalPoints += 0; // critical
  }
  const avg = totalPoints / checks.length;
  // Additional hard penalty when critical items exist so a repo with MD5/RSA-1024/embedded keys cannot look "green"
  const critCount = checks.filter((c) => c.verdict === 'critical').length;
  const penalty = Math.min(25, critCount * 4);
  return Math.max(0, Math.min(100, Math.round(avg - penalty)));
}

export function auditFrameworks(findings: ScanFinding[]): Record<PolicyFrameworkId, FrameworkAudit> {
  const ids: PolicyFrameworkId[] = ['cnsa2', 'nist8547', 'cra', 'bsi'];
  const out = {} as Record<PolicyFrameworkId, FrameworkAudit>;

  for (const fw of ids) {
    const meta = FRAMEWORKS[fw];
    // Exclude purely informational PQC library markers from penalizing/diluting scores unfairly
    const auditable = findings.filter((f) => f.algorithmId !== 'pqc-library');
    const checks = auditable.map((f) => evaluateFinding(f, fw));

    const passCount = checks.filter((c) => c.verdict === 'pass').length;
    const conditionalCount = checks.filter((c) => c.verdict === 'conditional').length;
    const failCount = checks.filter((c) => c.verdict === 'fail').length;
    const criticalCount = checks.filter((c) => c.verdict === 'critical').length;
    const blockingFindings = failCount + criticalCount;
    const score = computeFrameworkScore(checks);

    const overallVerdict: PolicyVerdict =
      criticalCount > 0 ? 'critical' : failCount > 0 ? 'fail' : conditionalCount > 0 ? 'conditional' : 'pass';

    out[fw] = {
      framework: fw,
      name: meta.name,
      shortName: meta.shortName,
      authority: meta.authority,
      keyDeadline: meta.keyDeadline,
      score,
      overallVerdict,
      passCount,
      conditionalCount,
      failCount,
      criticalCount,
      blockingFindings,
      checks,
      summaryNote: meta.summaryNote,
    };
  }

  return out;
}

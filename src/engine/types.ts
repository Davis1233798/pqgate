export type CryptoPrimitive =
  | 'pke'
  | 'kem'
  | 'key-agree'
  | 'signature'
  | 'hash'
  | 'ae'
  | 'block-cipher'
  | 'stream-cipher'
  | 'kdf'
  | 'mac'
  | 'drbg'
  | 'protocol'
  | 'certificate'
  | 'private-key'
  | 'library'
  | 'unknown';

export type QuantumSafetyStatus =
  | 'broken-classical'
  | 'quantum-vulnerable'
  | 'classical-cnsa-gap'
  | 'hybrid-transition'
  | 'quantum-safe-lower'
  | 'quantum-safe-cnsa2'
  | 'informational';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AssetContext =
  | 'key-exchange'
  | 'digital-signature'
  | 'symmetric-encryption'
  | 'hashing'
  | 'firmware-signing'
  | 'tls-config'
  | 'ssh-config'
  | 'certificate'
  | 'private-key'
  | 'jwt-auth'
  | 'dependency'
  | 'hardware-rot'
  | 'general';

export type PolicyFrameworkId = 'cnsa2' | 'nist8547' | 'cra' | 'bsi';

export type PolicyVerdict = 'pass' | 'conditional' | 'fail' | 'critical';

export interface AlgorithmMetadata {
  id: string;
  canonicalName: string;
  family: string;
  primitive: CryptoPrimitive;
  oid?: string;
  parameterSet?: string;
  curve?: string;
  mode?: string;
  classicalSecurityBits: number;
  nistQuantumSecurityLevel: 0 | 1 | 2 | 3 | 4 | 5;
  quantumStatus: QuantumSafetyStatus;
  standardRef: string;
  deprecationNote: string;
  cnsa2Compliant: boolean;
  nist8547Compliant: boolean;
  bsiCompliant: boolean;
  recommendedReplacement: string;
  ianaCodePoint?: string;
}

export interface ScanFileInput {
  path: string;
  content: string;
  sizeBytes?: number;
}

export interface ScanFinding {
  id: string;
  ruleId: string;
  algorithmId: string;
  algorithmName: string;
  family: string;
  primitive: CryptoPrimitive;
  oid?: string;
  parameterSet?: string;
  curve?: string;
  mode?: string;
  nistQuantumSecurityLevel: 0 | 1 | 2 | 3 | 4 | 5;
  quantumStatus: QuantumSafetyStatus;
  severity: FindingSeverity;
  confidence: 'high' | 'medium' | 'low';
  context: AssetContext;
  filePath: string;
  line: number;
  column: number;
  snippet: string;
  title: string;
  rationale: string;
  language: string;
  sourceKind: 'source-code' | 'config' | 'manifest' | 'x509-cert' | 'cbom-import';
  certificateRef?: string;
}

export interface X509CertificateInfo {
  id: string;
  filePath: string;
  serialNumber: string;
  version: number;
  subject: string;
  issuer: string;
  commonName: string;
  notBefore: string;
  notAfter: string;
  isExpired: boolean;
  expiresAfter2030: boolean;
  expiresAfter2031: boolean;
  signatureAlgorithmOid: string;
  signatureAlgorithmName: string;
  publicKeyAlgorithmOid: string;
  publicKeyAlgorithmName: string;
  keySizeBits?: number;
  curveName?: string;
  subjectAltNames: string[];
  sha256Fingerprint?: string;
  algorithmId: string;
  quantumStatus: QuantumSafetyStatus;
  nistQuantumSecurityLevel: 0 | 1 | 2 | 3 | 4 | 5;
  parseWarnings: string[];
}

export interface PolicyCheckResult {
  findingId: string;
  ruleId: string;
  algorithmName: string;
  filePath: string;
  line: number;
  framework: PolicyFrameworkId;
  verdict: PolicyVerdict;
  controlRef: string;
  deadline: string;
  message: string;
  remediationSummary: string;
}

export interface FrameworkAudit {
  framework: PolicyFrameworkId;
  name: string;
  shortName: string;
  authority: string;
  keyDeadline: string;
  score: number;
  overallVerdict: PolicyVerdict;
  passCount: number;
  conditionalCount: number;
  failCount: number;
  criticalCount: number;
  blockingFindings: number;
  checks: PolicyCheckResult[];
  summaryNote: string;
}

export interface MoscaParams {
  /** Z: Estimated years until Cryptographically Relevant Quantum Computer (CRQC) */
  threatHorizonYearsZ: number;
  /** Default confidentiality shelf-life override multipliers by context */
  shelfLifeOverrides: Partial<Record<AssetContext, number>>;
  /** Global migration effort multiplier (0.5 - 2.0) */
  migrationComplexityMultiplier: number;
}

export type MoscaExposure = 'EXPOSED_NOW' | 'AT_RISK' | 'TRANSITION' | 'QUANTUM_SAFE';

export interface MoscaAssetAssessment {
  groupKey: string;
  algorithmName: string;
  family: string;
  context: AssetContext;
  occurrences: number;
  filesAffected: number;
  shelfLifeX: number;
  migrationYearsY: number;
  threatHorizonZ: number;
  marginYears: number;
  hndlApplicable: boolean;
  exposure: MoscaExposure;
  priorityScore: number;
  wave: 'Wave 0 (Immediate)' | 'Wave 1 (Pre-2027)' | 'Wave 2 (2027-2029)' | 'Wave 3 (Monitor)';
  quantumStatus: QuantumSafetyStatus;
  rationale: string;
}

export interface CBOMEvidenceOccurrence {
  location: string;
  line?: number;
  offset?: number;
  symbol?: string;
  additionalContext?: string;
}

export interface CBOMAlgorithmProperties {
  primitive: string;
  parameterSetIdentifier?: string;
  curve?: string;
  mode?: string;
  padding?: string;
  executionEnvironment?: string;
  implementationPlatform?: string;
  cryptoFunctions?: string[];
  nistQuantumSecurityLevel: 0 | 1 | 2 | 3 | 4 | 5;
  algorithmFamily?: string;
}

export interface CBOMCertificateProperties {
  subjectName?: string;
  issuerName?: string;
  notValidBefore?: string;
  notValidAfter?: string;
  signatureAlgorithmRef?: string;
  subjectPublicKeyRef?: string;
  certificateFormat?: string;
  certificateExtension?: string;
}

export interface CBOMComponent {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  description?: string;
  cryptoProperties: {
    assetType: 'algorithm' | 'certificate' | 'protocol' | 'related-crypto-material';
    algorithmProperties?: CBOMAlgorithmProperties;
    certificateProperties?: CBOMCertificateProperties;
    relatedCryptoMaterialProperties?: {
      type?: string;
      state?: string;
      size?: number;
    };
    oid?: string;
  };
  evidence?: {
    occurrences?: CBOMEvidenceOccurrence[];
  };
  properties?: Array<{ name: string; value: string }>;
}

export interface CBOMDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.6' | '1.7';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: 'application';
        author: string;
        name: string;
        version: string;
      }>;
    };
    component?: {
      type: 'application';
      'bom-ref': string;
      name: string;
      version?: string;
    };
    properties?: Array<{ name: string; value: string }>;
  };
  components: CBOMComponent[];
  dependencies?: Array<{
    ref: string;
    dependsOn?: string[];
  }>;
}

export interface CBOMValidationIssue {
  severity: 'error' | 'warning';
  path: string;
  message: string;
}

export interface CBOMValidationReport {
  valid: boolean;
  specVersionDetected: string;
  componentCount: number;
  cryptoAssetCount: number;
  issues: CBOMValidationIssue[];
  completenessScore: number;
}

export interface RemediationSnippet {
  id: string;
  title: string;
  ecosystem: 'OpenSSL / Nginx' | 'OpenSSH' | 'Go 1.24+' | 'Node.js / TS' | 'Python' | 'Rust' | 'Java / BouncyCastle' | 'Firmware (LMS/XMSS)' | 'TLS / Envoy';
  targetAlgorithms: string[];
  before: string;
  after: string;
  notes: string;
  standardRef: string;
}

export interface DiffItem {
  key: string;
  algorithmName: string;
  location: string;
  changeType: 'added' | 'removed' | 'remediated' | 'regressed';
  previousStatus?: QuantumSafetyStatus;
  currentStatus?: QuantumSafetyStatus;
  detail: string;
}

export interface DiffReport {
  baselineName: string;
  currentName: string;
  addedCount: number;
  removedCount: number;
  remediatedCount: number;
  regressedCount: number;
  baselineCnsa2Score: number;
  currentCnsa2Score: number;
  scoreDelta: number;
  items: DiffItem[];
}

export interface PortfolioAnalysis {
  projectName: string;
  analyzedAt: string;
  inputDigestSha256: string;
  filesScanned: number;
  totalBytes: number;
  findings: ScanFinding[];
  certificates: X509CertificateInfo[];
  cbom16: CBOMDocument;
  cbom17: CBOMDocument;
  validation16: CBOMValidationReport;
  validation17: CBOMValidationReport;
  frameworks: Record<PolicyFrameworkId, FrameworkAudit>;
  moscaAssessments: MoscaAssetAssessment[];
  stats: {
    totalFindings: number;
    uniqueAlgorithms: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    pqcCount: number;
    hybridCount: number;
    vulnerableCount: number;
    brokenClassicalCount: number;
    cnsaGapCount: number;
    evidenceCompletenessPct: number;
    hndlExposedNowCount: number;
  };
  scanDurationMs: number;
}

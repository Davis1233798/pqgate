import { generateCBOM, validateCBOM } from './cbom.ts';
import { scanFiles } from './codeScanner.ts';
import { DEFAULT_MOSCA_PARAMS, evaluateMosca } from './mosca.ts';
import { auditFrameworks } from './policyEngine.ts';
import type { MoscaParams, PortfolioAnalysis, ScanFileInput } from './types.ts';

export async function computeSha256Hex(input: string): Promise<string> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const data = new TextEncoder().encode(input);
    const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Synchronous FNV-1a double fallback only if Web Crypto is unavailable
  let h1 = 0x811c9dc5;
  let h2 = 0x1000193;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + 17), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`.repeat(4);
}

export function buildCanonicalDigestInput(files: ScanFileInput[]): string {
  return [...files]
    .sort((a, b) => a.path.localeCompare(b.path))
    .map((f) => `${f.path}\0${f.content.length}\0${f.content}`)
    .join('\n---\n');
}

export async function analyzeFiles(
  projectName: string,
  files: ScanFileInput[],
  moscaParams: MoscaParams = DEFAULT_MOSCA_PARAMS,
  timestamp = new Date().toISOString(),
): Promise<PortfolioAnalysis> {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const totalBytes = files.reduce((acc, f) => acc + (f.sizeBytes ?? f.content.length), 0);
  const inputDigestSha256 = await computeSha256Hex(buildCanonicalDigestInput(files));

  const { findings, certificates } = scanFiles(files);
  const cbom16 = generateCBOM(projectName, findings, certificates, '1.6', timestamp, inputDigestSha256);
  const cbom17 = generateCBOM(projectName, findings, certificates, '1.7', timestamp, inputDigestSha256);
  const validation16 = validateCBOM(cbom16);
  const validation17 = validateCBOM(cbom17);
  const frameworks = auditFrameworks(findings);
  const moscaAssessments = evaluateMosca(findings, moscaParams);

  const uniqueAlgorithms = new Set(findings.map((f) => f.algorithmId)).size;
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low').length;
  const pqcCount = findings.filter((f) => f.quantumStatus === 'quantum-safe-cnsa2' || f.quantumStatus === 'quantum-safe-lower').length;
  const hybridCount = findings.filter((f) => f.quantumStatus === 'hybrid-transition').length;
  const vulnerableCount = findings.filter((f) => f.quantumStatus === 'quantum-vulnerable').length;
  const brokenClassicalCount = findings.filter((f) => f.quantumStatus === 'broken-classical').length;
  const cnsaGapCount = findings.filter((f) => f.quantumStatus === 'classical-cnsa-gap').length;
  const hndlExposedNowCount = moscaAssessments.filter((m) => m.exposure === 'EXPOSED_NOW').length;

  const ended = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    projectName,
    analyzedAt: timestamp,
    inputDigestSha256,
    filesScanned: files.length,
    totalBytes,
    findings,
    certificates,
    cbom16,
    cbom17,
    validation16,
    validation17,
    frameworks,
    moscaAssessments,
    stats: {
      totalFindings: findings.length,
      uniqueAlgorithms,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      pqcCount,
      hybridCount,
      vulnerableCount,
      brokenClassicalCount,
      cnsaGapCount,
      evidenceCompletenessPct: validation17.completenessScore,
      hndlExposedNowCount,
    },
    scanDurationMs: Number(Math.max(0.1, ended - started).toFixed(2)),
  };
}

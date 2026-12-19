import { getAlgorithm } from './oidCatalog.ts';
import type {
  AssetContext,
  MoscaAssetAssessment,
  MoscaExposure,
  MoscaParams,
  ScanFinding,
} from './types.ts';

export const DEFAULT_SHELF_LIFE_YEARS: Record<AssetContext, number> = {
  'firmware-signing': 15,
  'hardware-rot': 15,
  'certificate': 5,
  'key-exchange': 10,
  'tls-config': 7,
  'ssh-config': 10,
  'digital-signature': 8,
  'jwt-auth': 1,
  'symmetric-encryption': 10,
  'hashing': 8,
  'private-key': 15,
  'dependency': 3,
  'general': 7,
};

export const DEFAULT_MOSCA_PARAMS: MoscaParams = {
  threatHorizonYearsZ: 8, // Balanced 2034/2035 baseline vs 2026 Dec; user slider adjusts 3..15 yrs
  shelfLifeOverrides: {},
  migrationComplexityMultiplier: 1.0,
};

function baseMigrationYears(context: AssetContext, filesAffected: number): number {
  let base = 1.5;
  switch (context) {
    case 'firmware-signing':
    case 'hardware-rot':
      base = 4.0;
      break;
    case 'certificate':
      base = 2.0;
      break;
    case 'key-exchange':
    case 'tls-config':
    case 'ssh-config':
      base = 1.2;
      break;
    case 'private-key':
      base = 0.5;
      break;
    case 'jwt-auth':
      base = 0.8;
      break;
    case 'symmetric-encryption':
      base = 1.5;
      break;
    case 'digital-signature':
      base = 2.0;
      break;
    default:
      base = 1.2;
  }
  // Spread across many files increases migration effort logarithmically
  const spreadFactor = 1 + Math.min(1.5, Math.log2(Math.max(1, filesAffected)) * 0.25);
  return Number((base * spreadFactor).toFixed(1));
}

export function evaluateMosca(findings: ScanFinding[], params: MoscaParams = DEFAULT_MOSCA_PARAMS): MoscaAssetAssessment[] {
  const groups = new Map<
    string,
    {
      algorithmId: string;
      algorithmName: string;
      family: string;
      context: AssetContext;
      occurrences: number;
      files: Set<string>;
    }
  >();

  for (const f of findings) {
    if (f.algorithmId === 'pqc-library') continue;
    const key = `${f.algorithmId}::${f.context}`;
    if (!groups.has(key)) {
      groups.set(key, {
        algorithmId: f.algorithmId,
        algorithmName: f.algorithmName,
        family: f.family,
        context: f.context,
        occurrences: 0,
        files: new Set(),
      });
    }
    const g = groups.get(key)!;
    g.occurrences += 1;
    g.files.add(f.filePath);
  }

  const assessments: MoscaAssetAssessment[] = [];
  const Z = params.threatHorizonYearsZ;

  for (const [groupKey, g] of groups.entries()) {
    const meta = getAlgorithm(g.algorithmId);
    const filesAffected = g.files.size;
    const X = params.shelfLifeOverrides[g.context] ?? DEFAULT_SHELF_LIFE_YEARS[g.context] ?? 7;
    const Y = Number((baseMigrationYears(g.context, filesAffected) * params.migrationComplexityMultiplier).toFixed(1));
    const marginYears = Number((Z - (X + Y)).toFixed(1));

    const hndlApplicable =
      meta.quantumStatus === 'quantum-vulnerable' &&
      (meta.primitive === 'kem' ||
        meta.primitive === 'key-agree' ||
        meta.primitive === 'pke' ||
        meta.primitive === 'protocol' ||
        g.context === 'key-exchange' ||
        g.context === 'tls-config' ||
        g.context === 'ssh-config');

    let exposure: MoscaExposure;
    let wave: MoscaAssetAssessment['wave'];
    let priorityScore: number;
    let rationale: string;

    if (meta.quantumStatus === 'quantum-safe-cnsa2') {
      exposure = 'QUANTUM_SAFE';
      wave = 'Wave 3 (Monitor)';
      priorityScore = 5;
      rationale = `${meta.canonicalName} meets CNSA 2.0 quantum-safe targets; maintain crypto-agility monitoring.`;
    } else if (meta.quantumStatus === 'broken-classical') {
      exposure = 'EXPOSED_NOW';
      wave = 'Wave 0 (Immediate)';
      priorityScore = 100;
      rationale = `${meta.canonicalName} is broken classically today—no quantum computer required for exploitation.`;
    } else if (meta.quantumStatus === 'hybrid-transition' || meta.quantumStatus === 'quantum-safe-lower') {
      exposure = 'TRANSITION';
      wave = 'Wave 2 (2027-2029)';
      priorityScore = 30;
      rationale = `HNDL mitigated by PQC layer (${meta.canonicalName}); schedule Category 5 upgrade if CNSA 2.0 NSS applies.`;
    } else if (meta.quantumStatus === 'classical-cnsa-gap') {
      exposure = marginYears < 0 ? 'AT_RISK' : 'TRANSITION';
      wave = 'Wave 1 (Pre-2027)';
      priorityScore = 50 + Math.min(20, filesAffected * 2);
      rationale = `Resistant to Shor’s algorithm but below CNSA 2.0 symmetric/hash floor (AES-256 / SHA-384+).`;
    } else {
      // Quantum-vulnerable (RSA/ECC/DH/Ed25519/TLS 1.2/SSH classical/firmware RoT)
      if (marginYears < 0) {
        exposure = 'EXPOSED_NOW';
        wave = g.context === 'firmware-signing' || hndlApplicable ? 'Wave 0 (Immediate)' : 'Wave 1 (Pre-2027)';
        priorityScore = Math.min(99, Math.round(72 + Math.min(22, Math.abs(marginYears) * 2.5) + (hndlApplicable ? 5 : 0)));
        rationale = `Mosca violated: X (${X}y) + Y (${Y}y) = ${(X + Y).toFixed(1)}y > Z (${Z}y). ${hndlApplicable ? 'Retroactive HNDL exposure begins TODAY.' : 'Migration window exceeds threat horizon.'}`;
      } else if (marginYears <= 2) {
        exposure = 'AT_RISK';
        wave = 'Wave 1 (Pre-2027)';
        priorityScore = Math.round(62 + (2 - marginYears) * 6);
        rationale = `Thin Mosca margin (${marginYears}y left before X+Y crosses Z=${Z}y). Begin migration immediately.`;
      } else {
        exposure = 'TRANSITION';
        wave = 'Wave 2 (2027-2029)';
        priorityScore = Math.max(35, Math.round(52 - marginYears * 2));
        rationale = `Positive Mosca buffer (${marginYears}y) under Z=${Z}y, though CNSA 2.0 Jan 1, 2027 procurement gate still blocks new NSS use.`;
      }
    }

    assessments.push({
      groupKey,
      algorithmName: g.algorithmName,
      family: g.family,
      context: g.context,
      occurrences: g.occurrences,
      filesAffected,
      shelfLifeX: X,
      migrationYearsY: Y,
      threatHorizonZ: Z,
      marginYears,
      hndlApplicable,
      exposure,
      priorityScore,
      wave,
      quantumStatus: meta.quantumStatus,
      rationale,
    });
  }

  assessments.sort((a, b) => b.priorityScore - a.priorityScore || a.marginYears - b.marginYears);
  return assessments;
}

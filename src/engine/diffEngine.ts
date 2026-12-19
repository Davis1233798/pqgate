import { findingsFromImportedCBOM } from './cbom.ts';
import { auditFrameworks } from './policyEngine.ts';
import type { CBOMDocument, DiffItem, DiffReport, QuantumSafetyStatus } from './types.ts';

const STATUS_SEVERITY_RANK: Record<QuantumSafetyStatus, number> = {
  'broken-classical': 5,
  'quantum-vulnerable': 4,
  'classical-cnsa-gap': 3,
  'hybrid-transition': 2,
  'quantum-safe-lower': 1,
  'quantum-safe-cnsa2': 0,
  'informational': 0,
};

export function diffCBOMDocuments(
  baseline: CBOMDocument,
  current: CBOMDocument,
  baselineName = 'Baseline CBOM',
  currentName = 'Current Scan',
): DiffReport {
  const baseFindings = findingsFromImportedCBOM(baseline, baselineName);
  const currFindings = findingsFromImportedCBOM(current, currentName);

  const baseScore = auditFrameworks(baseFindings).cnsa2.score;
  const currScore = auditFrameworks(currFindings).cnsa2.score;

  const baseByLoc = new Map<string, { alg: string; status: QuantumSafetyStatus; loc: string }>();
  const currByLoc = new Map<string, { alg: string; status: QuantumSafetyStatus; loc: string }>();

  for (const f of baseFindings) {
    const loc = `${f.filePath}:${f.line}`;
    baseByLoc.set(`${loc}::${f.algorithmId}`, { alg: f.algorithmName, status: f.quantumStatus, loc });
  }
  for (const f of currFindings) {
    const loc = `${f.filePath}:${f.line}`;
    currByLoc.set(`${loc}::${f.algorithmId}`, { alg: f.algorithmName, status: f.quantumStatus, loc });
  }

  // Group by location to detect algorithm replacements (remediated vs regressed)
  const baseLocations = new Map<string, Array<{ alg: string; status: QuantumSafetyStatus }>>();
  const currLocations = new Map<string, Array<{ alg: string; status: QuantumSafetyStatus }>>();

  for (const v of baseByLoc.values()) {
    if (!baseLocations.has(v.loc)) baseLocations.set(v.loc, []);
    baseLocations.get(v.loc)!.push({ alg: v.alg, status: v.status });
  }
  for (const v of currByLoc.values()) {
    if (!currLocations.has(v.loc)) currLocations.set(v.loc, []);
    currLocations.get(v.loc)!.push({ alg: v.alg, status: v.status });
  }

  const items: DiffItem[] = [];
  let addedCount = 0;
  let removedCount = 0;
  let remediatedCount = 0;
  let regressedCount = 0;

  const allKeys = new Set([...baseByLoc.keys(), ...currByLoc.keys()]);
  const handledLocs = new Set<string>();

  for (const loc of new Set([...baseLocations.keys(), ...currLocations.keys()])) {
    const bList = baseLocations.get(loc) ?? [];
    const cList = currLocations.get(loc) ?? [];
    if (bList.length === 1 && cList.length === 1 && bList[0].alg !== cList[0].alg) {
      handledLocs.add(loc);
      const bRank = STATUS_SEVERITY_RANK[bList[0].status];
      const cRank = STATUS_SEVERITY_RANK[cList[0].status];
      if (cRank < bRank) {
        remediatedCount += 1;
        items.push({
          key: `rem-${loc}`,
          algorithmName: `${bList[0].alg} → ${cList[0].alg}`,
          location: loc,
          changeType: 'remediated',
          previousStatus: bList[0].status,
          currentStatus: cList[0].status,
          detail: `Upgraded from ${bList[0].status} to ${cList[0].status}.`,
        });
      } else if (cRank > bRank) {
        regressedCount += 1;
        items.push({
          key: `reg-${loc}`,
          algorithmName: `${bList[0].alg} → ${cList[0].alg}`,
          location: loc,
          changeType: 'regressed',
          previousStatus: bList[0].status,
          currentStatus: cList[0].status,
          detail: `Security posture regressed from ${bList[0].status} to ${cList[0].status}.`,
        });
      }
    }
  }

  for (const key of allKeys) {
    const b = baseByLoc.get(key);
    const c = currByLoc.get(key);
    const loc = (b ?? c)!.loc;
    if (handledLocs.has(loc)) continue;

    if (b && !c) {
      removedCount += 1;
      if (STATUS_SEVERITY_RANK[b.status] >= 3) {
        remediatedCount += 1;
        items.push({
          key: `rem-${key}`,
          algorithmName: b.alg,
          location: loc,
          changeType: 'remediated',
          previousStatus: b.status,
          detail: `Previously flagged ${b.status} asset removed from codebase.`,
        });
      } else {
        items.push({
          key: `rm-${key}`,
          algorithmName: b.alg,
          location: loc,
          changeType: 'removed',
          previousStatus: b.status,
          detail: `Asset removed since baseline.`,
        });
      }
    } else if (!b && c) {
      addedCount += 1;
      if (STATUS_SEVERITY_RANK[c.status] >= 3) {
        regressedCount += 1;
        items.push({
          key: `add-reg-${key}`,
          algorithmName: c.alg,
          location: loc,
          changeType: 'regressed',
          currentStatus: c.status,
          detail: `New ${c.status} asset introduced since baseline.`,
        });
      } else {
        items.push({
          key: `add-${key}`,
          algorithmName: c.alg,
          location: loc,
          changeType: 'added',
          currentStatus: c.status,
          detail: `New quantum-safe/transition asset added.`,
        });
      }
    }
  }

  return {
    baselineName,
    currentName,
    addedCount,
    removedCount,
    remediatedCount,
    regressedCount,
    baselineCnsa2Score: baseScore,
    currentCnsa2Score: currScore,
    scoreDelta: currScore - baseScore,
    items,
  };
}

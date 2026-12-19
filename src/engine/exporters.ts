import type { PolicyFrameworkId, PortfolioAnalysis } from './types.ts';

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvCell(value: string | number | boolean | undefined): string {
  const s = value === undefined ? '' : String(value);
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function exportSarif(analysis: PortfolioAnalysis, framework: PolicyFrameworkId = 'cnsa2'): string {
  const fw = analysis.frameworks[framework];
  const ruleMap = new Map<string, { id: string; name: string; text: string; help: string; level: 'error' | 'warning' | 'note' }>();

  const results = analysis.findings
    .filter((f) => f.quantumStatus !== 'quantum-safe-cnsa2' && f.quantumStatus !== 'informational')
    .map((f) => {
      const level: 'error' | 'warning' | 'note' =
        f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note';
      if (!ruleMap.has(f.ruleId)) {
        ruleMap.set(f.ruleId, {
          id: f.ruleId,
          name: f.algorithmName,
          text: f.title,
          help: `${f.rationale} (OID: ${f.oid ?? 'n/a'}, NIST Quantum Security Level: ${f.nistQuantumSecurityLevel})`,
          level,
        });
      }
      return {
        ruleId: f.ruleId,
        level,
        message: { text: `${f.title} — ${f.rationale}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: f.filePath.replace(/\\/g, '/') },
              region: {
                startLine: Math.max(1, f.line),
                startColumn: Math.max(1, f.column),
                snippet: { text: f.snippet },
              },
            },
          },
        ],
        properties: {
          algorithmId: f.algorithmId,
          oid: f.oid,
          quantumStatus: f.quantumStatus,
          nistQuantumSecurityLevel: f.nistQuantumSecurityLevel,
          framework,
        },
      };
    });

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PQGate',
            version: '1.0.0',
            informationUri: 'https://github.com/Davis1233798/pqgate',
            rules: Array.from(ruleMap.values()).map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.text },
              fullDescription: { text: r.help },
              defaultConfiguration: { level: r.level },
              properties: { tags: ['security', 'cryptography', 'post-quantum', framework] },
            })),
          },
        },
        properties: {
          projectName: analysis.projectName,
          inputDigestSha256: analysis.inputDigestSha256,
          policyScore: fw.score,
          overallVerdict: fw.overallVerdict,
        },
        results,
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function exportCsv(analysis: PortfolioAnalysis): string {
  const headers = [
    'RuleID',
    'Algorithm',
    'Family',
    'OID',
    'Primitive',
    'ParameterSet',
    'Curve',
    'NIST_QSL',
    'QuantumStatus',
    'Severity',
    'Context',
    'File',
    'Line',
    'Snippet',
    'CNSA2_Verdict',
    'NIST8547_Verdict',
  ];
  const cnsaMap = new Map(analysis.frameworks.cnsa2.checks.map((c) => [c.findingId, c.verdict]));
  const nistMap = new Map(analysis.frameworks.nist8547.checks.map((c) => [c.findingId, c.verdict]));

  const rows = analysis.findings.map((f) =>
    [
      f.ruleId,
      f.algorithmName,
      f.family,
      f.oid ?? '',
      f.primitive,
      f.parameterSet ?? '',
      f.curve ?? '',
      f.nistQuantumSecurityLevel,
      f.quantumStatus,
      f.severity,
      f.context,
      f.filePath,
      f.line,
      f.snippet,
      cnsaMap.get(f.id) ?? 'info',
      nistMap.get(f.id) ?? 'info',
    ]
      .map(csvCell)
      .join(','),
  );
  return [headers.join(','), ...rows].join('\n');
}

export function exportEvidenceManifest(analysis: PortfolioAnalysis): string {
  return JSON.stringify(
    {
      manifestVersion: 'pqgate.evidence/v1',
      generatedAt: analysis.analyzedAt,
      projectName: analysis.projectName,
      executionMode: 'local-first-zero-telemetry',
      inputDigestSha256: analysis.inputDigestSha256,
      filesScanned: analysis.filesScanned,
      totalBytes: analysis.totalBytes,
      cbomSerial16: analysis.cbom16.serialNumber,
      cbomSerial17: analysis.cbom17.serialNumber,
      scores: {
        cnsa2: analysis.frameworks.cnsa2.score,
        nist8547: analysis.frameworks.nist8547.score,
        cra: analysis.frameworks.cra.score,
        bsi: analysis.frameworks.bsi.score,
      },
      verdicts: {
        cnsa2: analysis.frameworks.cnsa2.overallVerdict,
        nist8547: analysis.frameworks.nist8547.overallVerdict,
        cra: analysis.frameworks.cra.overallVerdict,
        bsi: analysis.frameworks.bsi.overallVerdict,
      },
      stats: analysis.stats,
      references: [
        'NSA Advisory PP-26-4956 (2026-12-02) — Immediate Actions to Push Toward Post-Quantum',
        'CNSSP 15 / CNSA 2.0 Procurement Gate (2027-01-01)',
        'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS)',
        'NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (2030/2035)',
        'OWASP CycloneDX v1.6 / v1.7 CBOM Specification',
        'EU Cyber Resilience Act (Art. 14 active 2026-09-11; full 2027-12-11)',
        'BSI TR-02102-1 Technical Guideline',
      ],
    },
    null,
    2,
  );
}

export function exportGitHubWorkflowYaml(): string {
  return `name: PQGate Post-Quantum & CNSA 2.0 Policy Gate
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  pqc-cbom-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Run PQGate CBOM & CNSA 2.0 Gate
        run: |
          node ./cli/pqgate.mjs scan . --policy cnsa2 --format cyclonedx-1.7 --output pqgate-cbom-1.7.json
          node ./cli/pqgate.mjs scan . --policy cnsa2 --format sarif --output pqgate.sarif --fail-on critical
      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqgate.sarif
      - name: Upload CycloneDX 1.7 CBOM Artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cyclonedx-cbom-1.7
          path: pqgate-cbom-1.7.json
`;
}

export function exportPrintableDossierHtml(analysis: PortfolioAnalysis): string {
  const fwList = [
    analysis.frameworks.cnsa2,
    analysis.frameworks.nist8547,
    analysis.frameworks.cra,
    analysis.frameworks.bsi,
  ];
  const verdictColor = (v: string) =>
    v === 'pass' ? '#047857' : v === 'conditional' ? '#B45309' : v === 'fail' ? '#C2410C' : '#BE123C';

  const findingsRows = analysis.findings
    .slice(0, 120)
    .map(
      (f) => `<tr>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><strong>${escapeHtml(f.algorithmName)}</strong><br><small>${escapeHtml(f.oid ?? '—')}</small></td>
        <td>${f.nistQuantumSecurityLevel}</td>
        <td><span class="pill" style="color:${f.quantumStatus === 'quantum-safe-cnsa2' ? '#047857' : f.quantumStatus === 'broken-classical' || f.quantumStatus === 'quantum-vulnerable' ? '#BE123C' : '#B45309'}">${escapeHtml(f.quantumStatus)}</span></td>
        <td><code>${escapeHtml(f.filePath)}:${f.line}</code></td>
        <td>${escapeHtml(f.title)}</td>
      </tr>`,
    )
    .join('\n');

  const moscaRows = analysis.moscaAssessments
    .slice(0, 30)
    .map(
      (m) => `<tr>
        <td><strong>${escapeHtml(m.algorithmName)}</strong><br><small>${escapeHtml(m.context)}</small></td>
        <td>${m.shelfLifeX}y</td>
        <td>${m.migrationYearsY}y</td>
        <td>${m.threatHorizonZ}y</td>
        <td style="color:${m.marginYears < 0 ? '#BE123C' : '#047857'};font-weight:600">${m.marginYears > 0 ? '+' : ''}${m.marginYears}y</td>
        <td>${escapeHtml(m.wave)}</td>
      </tr>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>PQGate Procurement Readiness Dossier — ${escapeHtml(analysis.projectName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, sans-serif; color: #0B1220; margin: 0; padding: 36px; background: #fff; line-height: 1.45; }
  header { border-bottom: 2px solid #0B1220; padding-bottom: 18px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
  h2 { font-size: 16px; margin: 28px 0 10px; border-bottom: 1px solid #DCE2E9; padding-bottom: 6px; }
  .meta { font-size: 12px; color: #475569; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }
  .card { border: 1px solid #DCE2E9; border-radius: 6px; padding: 14px; background: #F8FAFC; }
  .score { font-size: 28px; font-weight: 700; margin: 4px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 8px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #E2E8F0; vertical-align: top; }
  th { background: #F1F5F9; font-weight: 600; color: #334155; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 10.5px; background: #F1F5F9; padding: 1px 4px; border-radius: 3px; }
  .pill { font-weight: 600; font-size: 10.5px; text-transform: uppercase; }
  .note { background: #EFF6FF; border-left: 3px solid #0B4F9E; padding: 10px 14px; font-size: 12px; color: #1E3A8A; margin: 16px 0; }
  @media print { body { padding: 18px; } .no-print { display: none; } }
</style>
</head>
<body>
  <header>
    <div>
      <div style="font-size:11px;font-weight:700;letter-spacing:0.08em;color:#0B4F9E;text-transform:uppercase;">PQGate Cryptographic Readiness Dossier</div>
      <h1>${escapeHtml(analysis.projectName)}</h1>
      <div class="meta">Generated: ${escapeHtml(analysis.analyzedAt)} · Files Scanned: ${analysis.filesScanned} · Zero-Telemetry Local Execution</div>
    </div>
    <div style="text-align:right">
      <div class="meta">SHA-256 Input Digest</div>
      <div class="meta" style="font-size:10px;max-width:290px;word-break:break-all">${escapeHtml(analysis.inputDigestSha256)}</div>
    </div>
  </header>

  <div class="note">
    <strong>Regulatory Context (Verified Dec 2026):</strong> NSA Advisory <strong>PP-26-4956</strong> (Dec 2, 2026) urges immediate acceleration to Post-Quantum Cryptography ahead of the <strong>CNSA 2.0 Jan 1, 2027</strong> NSS procurement gate. Note: This engineering dossier is an automated technical evidence package, not a legal opinion or accredited FIPS 140-3 laboratory certification.
  </div>

  <div class="grid">
    ${fwList
      .map(
        (fw) => `<div class="card">
          <div style="font-size:11px;font-weight:600;color:#475569">${escapeHtml(fw.shortName)}</div>
          <div class="score" style="color:${verdictColor(fw.overallVerdict)}">${fw.score}<span style="font-size:13px;color:#64748B">/100</span></div>
          <div class="pill" style="color:${verdictColor(fw.overallVerdict)}">${escapeHtml(fw.overallVerdict)} · ${fw.blockingFindings} blocking</div>
          <div style="font-size:10px;color:#64748B;margin-top:4px">${escapeHtml(fw.keyDeadline)}</div>
        </div>`,
      )
      .join('\n')}
  </div>

  <h2>Mosca’s Theorem (X + Y &gt; Z) HNDL Exposure Queue</h2>
  <table>
    <thead><tr><th>Asset / Context</th><th>Shelf-Life (X)</th><th>Migration (Y)</th><th>Horizon (Z)</th><th>Margin</th><th>Wave</th></tr></thead>
    <tbody>${moscaRows || '<tr><td colspan="6">No auditable cryptographic assets detected.</td></tr>'}</tbody>
  </table>

  <h2>Discovered Cryptographic Inventory (${analysis.findings.length} findings · showing up to 120)</h2>
  <table>
    <thead><tr><th>Rule</th><th>Algorithm / OID</th><th>QSL</th><th>Status</th><th>Location</th><th>Finding</th></tr></thead>
    <tbody>${findingsRows || '<tr><td colspan="6">No findings.</td></tr>'}</tbody>
  </table>

  <h2>NSA PP-26-4956 Readiness Checklist Alignment</h2>
  <ul>
    <li><strong>CBOM Inventory Generated:</strong> CycloneDX 1.6 (<code>${escapeHtml(analysis.cbom16.serialNumber)}</code>) &amp; 1.7 (<code>${escapeHtml(analysis.cbom17.serialNumber)}</code>) — Completeness ${analysis.validation17.completenessScore}%.</li>
    <li><strong>Certificates Parsed (ASN.1 X.509):</strong> ${analysis.certificates.length} certificate(s) inspected for key type, modulus/curve, signature hash, and post-2030 validity.</li>
    <li><strong>HNDL Assets Exposed Immediately:</strong> ${analysis.stats.hndlExposedNowCount} asset group(s) violate Mosca’s inequality under current horizon settings.</li>
    <li><strong>Broken Classical Primitives Requiring Immediate Removal:</strong> ${analysis.stats.brokenClassicalCount} finding(s).</li>
  </ul>
  <p class="meta" style="margin-top:32px;border-top:1px solid #E2E8F0;padding-top:10px">Generated locally by PQGate v1.0.0 — zero bytes transmitted to external servers.</p>
</body>
</html>`;
}

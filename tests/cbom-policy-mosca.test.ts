import { describe, expect, it } from 'vitest';
import { DEMO_PORTFOLIOS } from '../src/data/demoPortfolios.ts';
import { analyzeFiles } from '../src/engine/analyzer.ts';
import { convertCBOMVersion, validateCBOM } from '../src/engine/cbom.ts';
import { diffCBOMDocuments } from '../src/engine/diffEngine.ts';
import {
  exportCsv,
  exportEvidenceManifest,
  exportPrintableDossierHtml,
  exportSarif,
} from '../src/engine/exporters.ts';
import { DEFAULT_MOSCA_PARAMS, evaluateMosca } from '../src/engine/mosca.ts';

describe('CBOM 1.6 / 1.7, Policy Engine, Mosca & Exporters', () => {
  it('generates valid CycloneDX 1.6 & 1.7 CBOMs and converts algorithmFamily cleanly', async () => {
    const res = await analyzeFiles(DEMO_PORTFOLIOS[0].name, DEMO_PORTFOLIOS[0].files);
    expect(res.validation16.valid).toBe(true);
    expect(res.validation17.valid).toBe(true);
    expect(res.validation17.completenessScore).toBeGreaterThanOrEqual(80);

    const hasFamily17 = res.cbom17.components.some((c) => Boolean(c.cryptoProperties.algorithmProperties?.algorithmFamily));
    const hasFamily16 = res.cbom16.components.some((c) => Boolean(c.cryptoProperties.algorithmProperties?.algorithmFamily));
    expect(hasFamily17).toBe(true);
    expect(hasFamily16).toBe(false);

    const downgraded = convertCBOMVersion(res.cbom17, '1.6');
    expect(downgraded.specVersion).toBe('1.6');
    expect(downgraded.components.some((c) => Boolean(c.cryptoProperties.algorithmProperties?.algorithmFamily))).toBe(false);
  });

  it('rejects malformed CBOM documents and flags dangling references', () => {
    const bad = validateCBOM({ bomFormat: 'NotDX', specVersion: '1.3', components: [] });
    expect(bad.valid).toBe(false);
    expect(bad.issues.some((i) => i.severity === 'error')).toBe(true);

    const dangling = validateCBOM({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'alg-1',
          name: 'RSA-2048',
          cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke', nistQuantumSecurityLevel: 0 } },
        },
      ],
      dependencies: [{ ref: 'alg-1', dependsOn: ['missing-ref'] }],
    });
    expect(dangling.issues.some((i) => i.message.includes('Dangling'))).toBe(true);
  });

  it('scores Defense Gateway as CRITICAL and CNSA 2.0 Reference as PASS across frameworks', async () => {
    const defense = await analyzeFiles(DEMO_PORTFOLIOS[0].name, DEMO_PORTFOLIOS[0].files);
    const ref = await analyzeFiles(DEMO_PORTFOLIOS[2].name, DEMO_PORTFOLIOS[2].files);

    expect(defense.frameworks.cnsa2.overallVerdict).toBe('critical');
    expect(defense.frameworks.cnsa2.score).toBeLessThan(20);
    expect(defense.frameworks.cra.blockingFindings).toBeGreaterThan(0);

    expect(ref.frameworks.cnsa2.overallVerdict).toBe('pass');
    expect(ref.frameworks.cnsa2.score).toBe(100);
    expect(ref.frameworks.nist8547.score).toBe(100);
    expect(ref.frameworks.cra.score).toBe(100);
    expect(ref.frameworks.bsi.score).toBe(100);
  });

  it('computes Mosca theorem exposure reactively when CRQC horizon Z shifts', async () => {
    const defense = await analyzeFiles(DEMO_PORTFOLIOS[0].name, DEMO_PORTFOLIOS[0].files);
    const urgent = evaluateMosca(defense.findings, { ...DEFAULT_MOSCA_PARAMS, threatHorizonYearsZ: 4 });
    const relaxed = evaluateMosca(defense.findings, { ...DEFAULT_MOSCA_PARAMS, threatHorizonYearsZ: 20 });

    const urgentExposed = urgent.filter((m) => m.exposure === 'EXPOSED_NOW').length;
    const relaxedExposed = relaxed.filter((m) => m.exposure === 'EXPOSED_NOW').length;
    expect(urgentExposed).toBeGreaterThanOrEqual(relaxedExposed);
    expect(urgent.some((m) => m.hndlApplicable)).toBe(true);
  });

  it('computes positive CNSA 2.0 score delta when diffing Defense Gateway vs CNSA 2.0 Reference', async () => {
    const defense = await analyzeFiles(DEMO_PORTFOLIOS[0].name, DEMO_PORTFOLIOS[0].files);
    const ref = await analyzeFiles(DEMO_PORTFOLIOS[2].name, DEMO_PORTFOLIOS[2].files);
    const diff = diffCBOMDocuments(defense.cbom17, ref.cbom17, 'before', 'after');
    expect(diff.scoreDelta).toBeGreaterThan(70);
    expect(diff.remediatedCount).toBeGreaterThan(0);
  });

  it('exports valid SARIF v2.1.0, CSV, manifest JSON, and XSS-escaped HTML dossier', async () => {
    const xssRes = await analyzeFiles('<script>alert(1)</script>', [
      { path: 'vuln.go', content: 'priv, _ := rsa.GenerateKey(rand.Reader, 2048)' },
    ]);
    const sarif = JSON.parse(exportSarif(xssRes, 'cnsa2'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    const csv = exportCsv(xssRes);
    expect(csv.startsWith('RuleID,Algorithm,')).toBe(true);

    const manifest = JSON.parse(exportEvidenceManifest(xssRes));
    expect(manifest.manifestVersion).toBe('pqgate.evidence/v1');
    expect(manifest.inputDigestSha256).toHaveLength(64);

    const html = exportPrintableDossierHtml(xssRes);
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });
});

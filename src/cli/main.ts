import fs from 'node:fs';
import path from 'node:path';
import { analyzeFiles } from '../engine/analyzer.ts';
import { diffCBOMDocuments } from '../engine/diffEngine.ts';
import {
  exportCsv,
  exportEvidenceManifest,
  exportPrintableDossierHtml,
  exportSarif,
} from '../engine/exporters.ts';
import { DEFAULT_MOSCA_PARAMS } from '../engine/mosca.ts';
import type { CBOMDocument, PolicyFrameworkId, ScanFileInput } from '../engine/types.ts';

const IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'target',
  'vendor',
  '__pycache__',
  '.venv',
]);

const ALLOWED_EXT = new Set([
  '.go',
  '.rs',
  '.py',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.java',
  '.kt',
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.hpp',
  '.cs',
  '.sh',
  '.bash',
  '.ps1',
  '.conf',
  '.nginx',
  '.cfg',
  '.ini',
  '.yaml',
  '.yml',
  '.toml',
  '.tf',
  '.tfvars',
  '.json',
  '.pem',
  '.crt',
  '.cer',
  '.env',
  '.xml',
  '.gradle',
]);

const ALLOWED_NAMES = new Set([
  'sshd_config',
  'ssh_config',
  'dockerfile',
  'requirements.txt',
  'go.mod',
  'cargo.toml',
  'package.json',
  'pom.xml',
]);

function walkFiles(targetPath: string, rootDir: string, out: ScanFileInput[], maxBytes = 1024 * 512): void {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) {
    if (stat.size > maxBytes) return;
    const base = path.basename(targetPath).toLowerCase();
    const ext = path.extname(targetPath).toLowerCase();
    if (!ALLOWED_EXT.has(ext) && !ALLOWED_NAMES.has(base) && !base.includes('ssh')) return;
    // Skip lockfiles that add huge noise
    if (base === 'package-lock.json' || base === 'pnpm-lock.yaml' || base === 'yarn.lock') return;
    const rel = path.relative(rootDir, targetPath).replace(/\\/g, '/') || path.basename(targetPath);
    out.push({
      path: rel,
      content: fs.readFileSync(targetPath, 'utf8'),
      sizeBytes: stat.size,
    });
    return;
  }

  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, rootDir, out, maxBytes);
    } else if (entry.isFile()) {
      walkFiles(full, rootDir, out, maxBytes);
    }
  }
}

function printHelp(): void {
  console.log(`
PQGate v1.0.0 — Local-First Post-Quantum Cryptography & CNSA 2.0 Policy Gate

Usage:
  pqgate scan <path> [options]
  pqgate diff <baseline.cbom.json> <current.cbom.json>

Options:
  --policy <cnsa2|nist8547|cra|bsi>          Target policy framework (default: cnsa2)
  --format <summary|cyclonedx-1.6|cyclonedx-1.7|sarif|csv|html|manifest|json>
  --output <file>                            Write output to file instead of stdout
  --fail-on <none|critical|high|any>         Exit code 1 threshold (default: none)
  --horizon <years>                          Mosca CRQC threat horizon Z (default: 8)
  --diff <baseline.cbom.json>                Compare current scan against baseline CBOM
  --name <project-name>                      Override project name in metadata
  -h, --help                                 Show help
`);
}

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  const cmd = args[0];

  if (cmd === 'diff') {
    const baseFile = args[1];
    const currFile = args[2];
    if (!baseFile || !currFile) {
      console.error('Error: diff requires <baseline.cbom.json> <current.cbom.json>');
      process.exit(2);
    }
    const baseDoc = JSON.parse(fs.readFileSync(baseFile, 'utf8')) as CBOMDocument;
    const currDoc = JSON.parse(fs.readFileSync(currFile, 'utf8')) as CBOMDocument;
    const report = diffCBOMDocuments(baseDoc, currDoc, path.basename(baseFile), path.basename(currFile));
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.regressedCount > 0 ? 1 : 0);
  }

  if (cmd !== 'scan') {
    console.error(`Unknown command: ${cmd}`);
    printHelp();
    process.exit(2);
  }

  const target = args[1] ?? '.';
  if (!fs.existsSync(target)) {
    console.error(`Target path does not exist: ${target}`);
    process.exit(2);
  }

  const policy = (getArg(args, '--policy') ?? 'cnsa2') as PolicyFrameworkId;
  const format = getArg(args, '--format') ?? 'summary';
  const outputPath = getArg(args, '--output');
  const failOn = getArg(args, '--fail-on') ?? 'none';
  const horizonRaw = Number(getArg(args, '--horizon') ?? DEFAULT_MOSCA_PARAMS.threatHorizonYearsZ);
  const horizon = Number.isFinite(horizonRaw) && horizonRaw >= 2 && horizonRaw <= 25 ? horizonRaw : 8;
  const diffBaseline = getArg(args, '--diff');
  const projectName = getArg(args, '--name') ?? path.basename(path.resolve(target));

  const absTarget = path.resolve(target);
  const rootDir = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
  const files: ScanFileInput[] = [];
  walkFiles(absTarget, rootDir, files);

  const analysis = await analyzeFiles(projectName, files, {
    ...DEFAULT_MOSCA_PARAMS,
    threatHorizonYearsZ: horizon,
  });

  let rendered = '';
  switch (format) {
    case 'cyclonedx-1.6':
      rendered = JSON.stringify(analysis.cbom16, null, 2);
      break;
    case 'cyclonedx-1.7':
      rendered = JSON.stringify(analysis.cbom17, null, 2);
      break;
    case 'sarif':
      rendered = exportSarif(analysis, policy);
      break;
    case 'csv':
      rendered = exportCsv(analysis);
      break;
    case 'html':
      rendered = exportPrintableDossierHtml(analysis);
      break;
    case 'manifest':
      rendered = exportEvidenceManifest(analysis);
      break;
    case 'json':
      rendered = JSON.stringify(analysis, null, 2);
      break;
    case 'summary':
    default: {
      const lines: string[] = [];
      const fw = analysis.frameworks[policy];
      lines.push(`PQGate v1.0.0 — Local-First PQC & CNSA 2.0 Audit (${analysis.projectName})`);
      lines.push(`Files scanned: ${analysis.filesScanned} | Findings: ${analysis.stats.totalFindings} | X.509 Certs: ${analysis.certificates.length} | Time: ${analysis.scanDurationMs}ms`);
      lines.push(`SHA-256 Digest: ${analysis.inputDigestSha256}`);
      lines.push('');
      lines.push('Policy Scores:');
      lines.push(`  CNSA 2.0     : ${String(analysis.frameworks.cnsa2.score).padStart(3)}/100  [${analysis.frameworks.cnsa2.overallVerdict.toUpperCase()}]  (${analysis.frameworks.cnsa2.blockingFindings} blocking)`);
      lines.push(`  NIST IR 8547 : ${String(analysis.frameworks.nist8547.score).padStart(3)}/100  [${analysis.frameworks.nist8547.overallVerdict.toUpperCase()}]  (${analysis.frameworks.nist8547.blockingFindings} blocking)`);
      lines.push(`  EU CRA       : ${String(analysis.frameworks.cra.score).padStart(3)}/100  [${analysis.frameworks.cra.overallVerdict.toUpperCase()}]  (${analysis.frameworks.cra.blockingFindings} blocking)`);
      lines.push(`  BSI TR-02102 : ${String(analysis.frameworks.bsi.score).padStart(3)}/100  [${analysis.frameworks.bsi.overallVerdict.toUpperCase()}]  (${analysis.frameworks.bsi.blockingFindings} blocking)`);
      lines.push('');
      lines.push(`CycloneDX 1.7 CBOM valid=${analysis.validation17.valid} completeness=${analysis.validation17.completenessScore}% | HNDL exposed now: ${analysis.stats.hndlExposedNowCount}`);
      if (analysis.findings.length > 0) {
        lines.push('');
        lines.push(`Top Findings (policy=${fw.shortName}):`);
        for (const f of analysis.findings.slice(0, 20)) {
          lines.push(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId}  ${f.algorithmName.padEnd(20)}  ${f.filePath}:${f.line}`);
        }
        if (analysis.findings.length > 20) {
          lines.push(`  ... and ${analysis.findings.length - 20} more (use --format json|csv|cyclonedx-1.7 for full output)`);
        }
      }
      rendered = lines.join('\n');
      break;
    }
  }

  if (outputPath) {
    fs.writeFileSync(outputPath, rendered, 'utf8');
    console.log(`Wrote ${format} output to ${outputPath}`);
  } else {
    console.log(rendered);
  }

  let shouldFail = false;
  if (diffBaseline && fs.existsSync(diffBaseline)) {
    const baseDoc = JSON.parse(fs.readFileSync(diffBaseline, 'utf8')) as CBOMDocument;
    const d = diffCBOMDocuments(baseDoc, analysis.cbom17, path.basename(diffBaseline), analysis.projectName);
    console.error(`Diff vs ${diffBaseline}: +${d.addedCount} added, -${d.removedCount} removed, ${d.remediatedCount} remediated, ${d.regressedCount} regressed, CNSA2 Δ${d.scoreDelta >= 0 ? '+' : ''}${d.scoreDelta}`);
    if (d.regressedCount > 0) shouldFail = true;
  }

  const fwAudit = analysis.frameworks[policy];
  if (failOn === 'critical' && fwAudit.criticalCount > 0) shouldFail = true;
  if (failOn === 'high' && fwAudit.blockingFindings > 0) shouldFail = true;
  if (failOn === 'any' && (fwAudit.blockingFindings > 0 || fwAudit.conditionalCount > 0)) shouldFail = true;

  process.exit(shouldFail ? 1 : 0);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});

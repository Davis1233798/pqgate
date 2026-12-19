import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileCode2,
  FileJson,
  FileKey2,
  FolderOpen,
  GitCompare,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import { DEMO_PORTFOLIOS } from '../data/demoPortfolios.ts';
import { analyzeFiles } from '../engine/analyzer.ts';
import { convertCBOMVersion, findingsFromImportedCBOM, generateCBOM, validateCBOM } from '../engine/cbom.ts';
import { diffCBOMDocuments } from '../engine/diffEngine.ts';
import {
  exportCsv,
  exportEvidenceManifest,
  exportGitHubWorkflowYaml,
  exportPrintableDossierHtml,
  exportSarif,
} from '../engine/exporters.ts';
import { DEFAULT_MOSCA_PARAMS, evaluateMosca } from '../engine/mosca.ts';
import { auditFrameworks } from '../engine/policyEngine.ts';
import { REMEDIATION_SNIPPETS, matchRemediationsForAlgorithm } from '../engine/remediations.ts';
import type {
  CBOMDocument,
  CBOMValidationReport,
  DiffReport,
  MoscaParams,
  PolicyFrameworkId,
  PortfolioAnalysis,
  ScanFileInput,
  ScanFinding,
} from '../engine/types.ts';
import { CopyButton, SeverityBadge, ScoreRing, StatusBadge, VerdictBadge, downloadText } from './ui.tsx';

type WorkbenchTab = 'findings' | 'mosca' | 'certs' | 'cbom' | 'diff' | 'remediations' | 'export';

interface WorkbenchViewProps {
  initialFiles?: ScanFileInput[] | null;
  initialProjectName?: string | null;
  onConsumedInitial?: () => void;
}

export const WorkbenchView: React.FC<WorkbenchViewProps> = ({
  initialFiles,
  initialProjectName,
  onConsumedInitial,
}) => {
  const [selectedDemoId, setSelectedDemoId] = useState<string>('defense-gateway');
  const [projectName, setProjectName] = useState<string>(DEMO_PORTFOLIOS[0].name);
  const [files, setFiles] = useState<ScanFileInput[]>(DEMO_PORTFOLIOS[0].files);
  const [isSampleFixture, setIsSampleFixture] = useState<boolean>(true);
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('findings');
  const [moscaParams, setMoscaParams] = useState<MoscaParams>(DEFAULT_MOSCA_PARAMS);
  const [analysis, setAnalysis] = useState<PortfolioAnalysis | null>(null);
  const [scanning, setScanning] = useState<boolean>(false);

  // Findings filters + inspector
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedFinding, setSelectedFinding] = useState<ScanFinding | null>(null);

  // Upload/Paste modal
  const [showPasteModal, setShowPasteModal] = useState(false);
  const [pasteFileName, setPasteFileName] = useState('custom-snippet.go');
  const [pasteContent, setPasteContent] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  // Cert paste helper
  const [pemInput, setPemInput] = useState('');

  // CBOM view & import
  const [cbomVersion, setCbomVersion] = useState<'1.6' | '1.7'>('1.7');
  const [importCbomText, setImportCbomText] = useState('');
  const [importValidation, setImportValidation] = useState<CBOMValidationReport | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importedCbomOverride, setImportedCbomOverride] = useState<{ doc: CBOMDocument; name: string } | null>(null);

  // Diff view
  const [diffReport, setDiffReport] = useState<DiffReport | null>(null);
  const [baselineJson, setBaselineJson] = useState('');
  const [diffError, setDiffError] = useState<string | null>(null);

  // Remediation ecosystem filter
  const [ecoFilter, setEcoFilter] = useState<string>('All');

  // HTML Dossier Preview Modal
  const [dossierPreviewHtml, setDossierPreviewHtml] = useState<string | null>(null);

  useEffect(() => {
    if (initialFiles && initialFiles.length > 0) {
      setSelectedDemoId('custom');
      setProjectName(initialProjectName ?? 'Custom Snippet Scan');
      setFiles(initialFiles);
      setIsSampleFixture(false);
      onConsumedInitial?.();
    }
  }, [initialFiles, initialProjectName, onConsumedInitial]);

  useEffect(() => {
    let cancelled = false;
    setScanning(true);
    if (importedCbomOverride) {
      const { doc, name } = importedCbomOverride;
      const impFindings = findingsFromImportedCBOM(doc, name);
      const frameworks = auditFrameworks(impFindings);
      const moscaAssessments = evaluateMosca(impFindings, moscaParams);
      const cbom16 = doc.specVersion === '1.6' ? doc : convertCBOMVersion(doc, '1.6');
      const cbom17 = doc.specVersion === '1.7' ? doc : convertCBOMVersion(doc, '1.7');
      const v16 = validateCBOM(cbom16);
      const v17 = validateCBOM(cbom17);
      const res: PortfolioAnalysis = {
        projectName: name,
        analyzedAt: new Date().toISOString(),
        inputDigestSha256: `cbom-import:${doc.serialNumber ?? 'unsigned'}`,
        filesScanned: 1,
        totalBytes: JSON.stringify(doc).length,
        findings: impFindings,
        certificates: [],
        cbom16,
        cbom17,
        validation16: v16,
        validation17: v17,
        frameworks,
        moscaAssessments,
        stats: {
          totalFindings: impFindings.length,
          uniqueAlgorithms: new Set(impFindings.map((f) => f.algorithmId)).size,
          criticalCount: impFindings.filter((f) => f.severity === 'critical').length,
          highCount: impFindings.filter((f) => f.severity === 'high').length,
          mediumCount: impFindings.filter((f) => f.severity === 'medium').length,
          lowCount: impFindings.filter((f) => f.severity === 'low').length,
          pqcCount: impFindings.filter((f) => f.quantumStatus === 'quantum-safe-cnsa2' || f.quantumStatus === 'quantum-safe-lower').length,
          hybridCount: impFindings.filter((f) => f.quantumStatus === 'hybrid-transition').length,
          vulnerableCount: impFindings.filter((f) => f.quantumStatus === 'quantum-vulnerable').length,
          brokenClassicalCount: impFindings.filter((f) => f.quantumStatus === 'broken-classical').length,
          cnsaGapCount: impFindings.filter((f) => f.quantumStatus === 'classical-cnsa-gap').length,
          evidenceCompletenessPct: v17.completenessScore,
          hndlExposedNowCount: moscaAssessments.filter((m) => m.exposure === 'EXPOSED_NOW').length,
        },
        scanDurationMs: 0.4,
      };
      if (!cancelled) {
        setAnalysis(res);
        setScanning(false);
      }
      return () => {
        cancelled = true;
      };
    }
    analyzeFiles(projectName, files, moscaParams).then((res) => {
      if (!cancelled) {
        setAnalysis(res);
        setScanning(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [projectName, files, moscaParams, importedCbomOverride]);

  const loadDemo = (id: string) => {
    const demo = DEMO_PORTFOLIOS.find((p) => p.id === id);
    if (!demo) return;
    setImportedCbomOverride(null);
    setSelectedDemoId(id);
    setProjectName(demo.name);
    setFiles(demo.files);
    setIsSampleFixture(true);
    setSelectedFinding(null);
    setDiffReport(null);
  };

  const handleFileSelection = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const loaded: ScanFileInput[] = [];
    const maxFiles = 200;
    const maxSize = 512 * 1024;
    for (let i = 0; i < Math.min(fileList.length, maxFiles); i++) {
      const f = fileList[i];
      if (f.size > maxSize) continue;
      const relPath = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      if (relPath.includes('node_modules/') || relPath.includes('.git/') || relPath.includes('package-lock.json')) {
        continue;
      }
      try {
        const text = await f.text();
        loaded.push({ path: relPath, content: text, sizeBytes: f.size });
      } catch {
        // Skip binary/unreadable files
      }
    }
    if (loaded.length > 0) {
      setImportedCbomOverride(null);
      setSelectedDemoId('custom');
      setProjectName(
        loaded.length === 1 ? loaded[0].path : `Local Folder (${loaded.length} files)`,
      );
      setFiles(loaded);
      setIsSampleFixture(false);
      setSelectedFinding(null);
    }
  };

  const addCustomPaste = () => {
    if (!pasteContent.trim()) return;
    setImportedCbomOverride(null);
    const nextFile: ScanFileInput = { path: pasteFileName.trim() || 'snippet.txt', content: pasteContent };
    if (isSampleFixture) {
      setSelectedDemoId('custom');
      setProjectName(`Custom Scan (${nextFile.path})`);
      setFiles([nextFile]);
      setIsSampleFixture(false);
    } else {
      setFiles((prev) => [...prev, nextFile]);
    }
    setPasteContent('');
    setShowPasteModal(false);
  };

  const addPemCert = () => {
    if (!pemInput.includes('-----BEGIN CERTIFICATE-----')) return;
    setImportedCbomOverride(null);
    const certFile: ScanFileInput = { path: `uploaded-cert-${Date.now().toString().slice(-4)}.pem`, content: pemInput };
    if (isSampleFixture) {
      setSelectedDemoId('custom');
      setProjectName('Custom X.509 Inspection');
      setFiles([certFile]);
      setIsSampleFixture(false);
    } else {
      setFiles((prev) => [...prev, certFile]);
    }
    setPemInput('');
    setActiveTab('certs');
  };

  const handleValidateImportCbom = () => {
    setImportError(null);
    try {
      const parsed = JSON.parse(importCbomText) as CBOMDocument;
      const report = validateCBOM(parsed);
      setImportValidation(report);
    } catch (err) {
      setImportValidation(null);
      setImportError(err instanceof Error ? err.message : 'Invalid JSON syntax');
    }
  };

  const handleImportCbomIntoAudit = () => {
    try {
      const parsed = JSON.parse(importCbomText) as CBOMDocument;
      const rep = validateCBOM(parsed);
      setImportValidation(rep);
      const importedFindings = findingsFromImportedCBOM(parsed);
      if (importedFindings.length === 0) {
        setImportError('No cryptographic-asset components found in this CBOM.');
        return;
      }
      const importedName = parsed.metadata?.component?.name ?? 'Imported CBOM Audit';
      const normalized = parsed.specVersion === '1.6' || parsed.specVersion === '1.7'
        ? parsed
        : generateCBOM(importedName, importedFindings, [], '1.7');
      setImportedCbomOverride({ doc: normalized, name: importedName });
      setSelectedDemoId('custom');
      setProjectName(importedName);
      setIsSampleFixture(false);
      setImportError(null);
      setActiveTab('findings');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Invalid JSON syntax');
    }
  };

  const runDemoMigrationDiff = async () => {
    setDiffError(null);
    const base = await analyzeFiles(DEMO_PORTFOLIOS[0].name, DEMO_PORTFOLIOS[0].files);
    const target = await analyzeFiles(DEMO_PORTFOLIOS[2].name, DEMO_PORTFOLIOS[2].files);
    const rep = diffCBOMDocuments(base.cbom17, target.cbom17, 'Defense Gateway (Before)', 'CNSA 2.0 Reference (After)');
    setDiffReport(rep);
  };

  const runCustomBaselineDiff = () => {
    setDiffError(null);
    if (!analysis) return;
    try {
      const baseDoc = JSON.parse(baselineJson) as CBOMDocument;
      const rep = diffCBOMDocuments(baseDoc, analysis.cbom17, 'Uploaded Baseline CBOM', analysis.projectName);
      setDiffReport(rep);
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : 'Invalid baseline JSON');
    }
  };

  const filteredFindings = useMemo(() => {
    if (!analysis) return [];
    const q = searchQuery.trim().toLowerCase();
    return analysis.findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && f.quantumStatus !== statusFilter) return false;
      if (!q) return true;
      return (
        f.algorithmName.toLowerCase().includes(q) ||
        f.filePath.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        (f.oid ?? '').toLowerCase().includes(q)
      );
    });
  }, [analysis, searchQuery, severityFilter, statusFilter]);

  const activeCbom = useMemo(() => {
    if (!analysis) return null;
    return cbomVersion === '1.7' ? analysis.cbom17 : convertCBOMVersion(analysis.cbom16, '1.6');
  }, [analysis, cbomVersion]);

  const ecosystems = ['All', ...Array.from(new Set(REMEDIATION_SNIPPETS.map((r) => r.ecosystem)))];
  const filteredRemediations =
    ecoFilter === 'All' ? REMEDIATION_SNIPPETS : REMEDIATION_SNIPPETS.filter((r) => r.ecosystem === ecoFilter);

  const tabs: Array<{ id: WorkbenchTab; label: string; icon: React.ComponentType<{ className?: string }>; count?: number }> = [
    { id: 'findings', label: 'Findings', icon: Search, count: analysis?.stats.totalFindings },
    { id: 'mosca', label: 'Mosca HNDL Risk', icon: SlidersHorizontal, count: analysis?.stats.hndlExposedNowCount },
    { id: 'certs', label: 'X.509 Certs', icon: FileKey2, count: analysis?.certificates.length },
    { id: 'cbom', label: 'CBOM 1.6 / 1.7', icon: FileJson },
    { id: 'diff', label: 'Drift / Diff', icon: GitCompare },
    { id: 'remediations', label: 'Remediations', icon: Wrench },
    { id: 'export', label: 'Export & CI', icon: Download },
  ];

  const maxMoscaTotal = useMemo(() => {
    if (!analysis || analysis.moscaAssessments.length === 0) return 20;
    return Math.max(
      moscaParams.threatHorizonYearsZ + 3,
      ...analysis.moscaAssessments.map((m) => m.shelfLifeX + m.migrationYearsY + 2),
    );
  }, [analysis, moscaParams.threatHorizonYearsZ]);

  return (
    <div className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6 lg:px-8">
      {/* Portfolio selector & input toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-bold uppercase tracking-wider text-slate-500 mr-1">Target:</span>
          {DEMO_PORTFOLIOS.map((demo) => (
            <button
              key={demo.id}
              type="button"
              onClick={() => loadDemo(demo.id)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition cursor-pointer ${
                selectedDemoId === demo.id
                  ? 'border-[#0B4F9E] bg-[#0B4F9E] text-white'
                  : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {demo.id === 'defense-gateway'
                ? 'Defense Gateway'
                : demo.id === 'fintech-api'
                  ? 'FinTech API'
                  : 'CNSA 2.0 Reference'}
            </button>
          ))}
          {isSampleFixture && (
            <span className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-[10px] font-semibold text-amber-800">
              Sample Fixture
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => handleFileSelection(e.target.files)}
          />
          <input
            ref={folderInputRef}
            type="file"
            multiple
            {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
            className="hidden"
            onChange={(e) => handleFileSelection(e.target.files)}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" />
            Upload Files / PEM
          </button>
          <button
            type="button"
            onClick={() => folderInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            Scan Local Folder
          </button>
          <button
            type="button"
            onClick={() => setShowPasteModal(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 cursor-pointer"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            Paste Code
          </button>
        </div>
      </div>

      {/* Meta strip */}
      {analysis && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[11.5px] text-slate-500">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="font-semibold text-slate-900">{analysis.projectName}</span>
            <span className="tabular-nums">{analysis.filesScanned} file(s) scanned</span>
            <span className="tabular-nums">{analysis.stats.uniqueAlgorithms} unique algorithm(s)</span>
            <span className="tabular-nums">{analysis.scanDurationMs}ms</span>
            {scanning && <span className="text-[#0B4F9E] font-medium">Re-analyzing…</span>}
          </div>
          <div className="font-mono text-[10.5px] text-slate-400">
            SHA-256: {analysis.inputDigestSha256.slice(0, 16)}…
          </div>
        </div>
      )}

      {/* 4 Framework scorecards */}
      {analysis && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(['cnsa2', 'nist8547', 'cra', 'bsi'] as PolicyFrameworkId[]).map((fwId) => {
            const fw = analysis.frameworks[fwId];
            return (
              <div key={fwId} className="flex items-center gap-3.5 rounded-xl border border-slate-200 bg-white p-4">
                <ScoreRing score={fw.score} verdict={fw.overallVerdict} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-1">
                    <span className="truncate text-xs font-bold text-slate-900">{fw.shortName}</span>
                    <VerdictBadge verdict={fw.overallVerdict} />
                  </div>
                  <div className="mt-1 text-[11px] font-medium text-slate-600 tabular-nums">
                    {fw.blockingFindings} blocking · {fw.conditionalCount} warn · {fw.passCount} pass
                  </div>
                  <div className="mt-0.5 truncate text-[10px] text-slate-400">{fw.keyDeadline}</div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Sub-tab bar */}
      <div className="flex gap-1 overflow-x-auto rounded-xl border border-slate-200 bg-white p-1.5">
        {tabs.map(({ id, label, icon: Icon, count }) => (
          <button
            key={id}
            type="button"
            onClick={() => setActiveTab(id)}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              activeTab === id ? 'bg-[#0B4F9E] text-white' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
            {typeof count === 'number' && (
              <span
                className={`rounded-full px-1.5 py-0.5 text-[10px] tabular-nums ${
                  activeTab === id ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-600'
                }`}
              >
                {count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Active tab panels */}
      {analysis && activeTab === 'findings' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className={`rounded-xl border border-slate-200 bg-white ${selectedFinding ? 'lg:col-span-7' : 'lg:col-span-12'}`}>
            <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 p-3.5">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter algorithm, OID, file path, or rule ID…"
                  className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs focus:border-[#0B4F9E] focus:bg-white focus:outline-none"
                />
              </div>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                aria-label="Filter by severity"
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by quantum status"
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
              >
                <option value="all">All Statuses</option>
                <option value="broken-classical">Broken Classical</option>
                <option value="quantum-vulnerable">Quantum-Vulnerable</option>
                <option value="classical-cnsa-gap">CNSA Param Gap</option>
                <option value="hybrid-transition">Hybrid Transition</option>
                <option value="quantum-safe-cnsa2">CNSA 2.0 Safe</option>
              </select>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5 font-semibold">Severity</th>
                    <th className="px-4 py-2.5 font-semibold">Algorithm / OID</th>
                    <th className="px-4 py-2.5 font-semibold">QSL</th>
                    <th className="px-4 py-2.5 font-semibold">Posture</th>
                    <th className="px-4 py-2.5 font-semibold">Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                        No findings match current filters.
                      </td>
                    </tr>
                  ) : (
                    filteredFindings.map((f) => (
                      <tr
                        key={f.id}
                        onClick={() => setSelectedFinding(f)}
                        className={`cursor-pointer transition hover:bg-sky-50/50 ${
                          selectedFinding?.id === f.id ? 'bg-sky-50' : ''
                        }`}
                      >
                        <td className="px-4 py-2.5">
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-semibold text-slate-900">{f.algorithmName}</div>
                          <div className="font-mono text-[10px] text-slate-400">{f.oid ?? f.ruleId}</div>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs font-semibold tabular-nums text-slate-700">
                          {f.nistQuantumSecurityLevel}
                        </td>
                        <td className="px-4 py-2.5">
                          <StatusBadge status={f.quantumStatus} />
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">
                          {f.filePath}:{f.line}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {selectedFinding && (
            <div className="rounded-xl border border-slate-200 bg-white p-4 lg:col-span-5">
              <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={selectedFinding.severity} />
                    <span className="font-mono text-[11px] text-slate-500">{selectedFinding.ruleId}</span>
                  </div>
                  <h3 className="mt-1 text-base font-bold text-slate-950">{selectedFinding.algorithmName}</h3>
                  <p className="mt-0.5 text-xs text-slate-600">{selectedFinding.title}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedFinding(null)}
                  className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 cursor-pointer"
                  aria-label="Close finding inspector"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                <div className="rounded-lg bg-slate-50 p-2.5">
                  <div className="text-[10px] font-semibold uppercase text-slate-400">OID</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-900 break-all">
                    {selectedFinding.oid ?? '—'}
                  </div>
                </div>
                <div className="rounded-lg bg-slate-50 p-2.5">
                  <div className="text-[10px] font-semibold uppercase text-slate-400">NIST Quantum Level</div>
                  <div className="mt-0.5 font-semibold text-slate-900">
                    Level {selectedFinding.nistQuantumSecurityLevel} / 5
                  </div>
                </div>
              </div>

              <div className="mt-3">
                <div className="text-[11px] font-semibold text-slate-700">
                  Source Evidence ({selectedFinding.filePath}:{selectedFinding.line})
                </div>
                <pre className="mt-1 overflow-x-auto rounded-lg bg-[#0B1220] p-3 font-mono text-[11px] text-sky-200">
                  {selectedFinding.snippet}
                </pre>
              </div>

              <div className="mt-3 text-xs leading-relaxed text-slate-600">
                <strong className="text-slate-800">Audit Rationale:</strong> {selectedFinding.rationale}
              </div>

              <div className="mt-4">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Framework Verdicts
                </div>
                <div className="mt-1.5 space-y-1.5">
                  {(['cnsa2', 'nist8547', 'cra', 'bsi'] as PolicyFrameworkId[]).map((fwId) => {
                    const check = analysis.frameworks[fwId].checks.find((c) => c.findingId === selectedFinding.id);
                    if (!check) return null;
                    return (
                      <div key={fwId} className="rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-800">{analysis.frameworks[fwId].shortName}</span>
                          <VerdictBadge verdict={check.verdict} />
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-600">{check.message}</div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {matchRemediationsForAlgorithm(selectedFinding.algorithmId).slice(0, 1).map((rem) => (
                <div key={rem.id} className="mt-4 rounded-lg border border-emerald-200 bg-emerald-50/50 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-bold text-emerald-900">Recommended Fix ({rem.ecosystem})</span>
                    <CopyButton text={rem.after} label="Copy Fix" />
                  </div>
                  <pre className="mt-2 overflow-x-auto rounded bg-[#0B1220] p-2.5 font-mono text-[10.5px] text-emerald-200">
                    {rem.after}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Mosca HNDL Risk Tab */}
      {analysis && activeTab === 'mosca' && (
        <div className="space-y-4">
          <div className="grid gap-4 rounded-xl border border-slate-200 bg-white p-5 lg:grid-cols-12">
            <div className="lg:col-span-5 space-y-4">
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-[#0B4F9E]">
                  Mosca’s Theorem Inequality
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-slate-950">X + Y &gt; Z → Exposed Now</div>
                <p className="mt-1 text-xs text-slate-600">
                  Adjust the estimated CRQC threat horizon (<strong>Z</strong>) and organizational migration complexity
                  multiplier to prioritize Wave 0 Harvest-Now-Decrypt-Later (HNDL) remediations.
                </p>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
                  <label htmlFor="horizon-slider">CRQC Threat Horizon (Z)</label>
                  <span className="font-mono text-[#0B4F9E] tabular-nums">
                    {moscaParams.threatHorizonYearsZ} years (~{2026 + moscaParams.threatHorizonYearsZ})
                  </span>
                </div>
                <input
                  id="horizon-slider"
                  type="range"
                  min={3}
                  max={15}
                  step={1}
                  value={moscaParams.threatHorizonYearsZ}
                  onChange={(e) =>
                    setMoscaParams((prev) => ({ ...prev, threatHorizonYearsZ: Number(e.target.value) }))
                  }
                  className="mt-2 w-full accent-[#0B4F9E]"
                />
                <div className="mt-0.5 flex justify-between text-[10px] text-slate-400">
                  <span>3y (Aggressive AI/Q)</span>
                  <span>8y (NIST 2034–35)</span>
                  <span>15y (Conservative)</span>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
                  <label htmlFor="complexity-slider">Migration Complexity Multiplier (Y)</label>
                  <span className="font-mono text-[#0B4F9E] tabular-nums">
                    {moscaParams.migrationComplexityMultiplier.toFixed(1)}×
                  </span>
                </div>
                <input
                  id="complexity-slider"
                  type="range"
                  min={0.5}
                  max={2.0}
                  step={0.1}
                  value={moscaParams.migrationComplexityMultiplier}
                  onChange={(e) =>
                    setMoscaParams((prev) => ({ ...prev, migrationComplexityMultiplier: Number(e.target.value) }))
                  }
                  className="mt-2 w-full accent-[#0B4F9E]"
                />
              </div>
            </div>

            {/* SVG Timeline Chart */}
            <div className="lg:col-span-7">
              <div className="mb-2 flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800">Asset Exposure Timeline (Years from Dec 2026)</span>
                <div className="flex items-center gap-3 text-[10.5px] text-slate-500">
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2.5 w-2.5 rounded-sm bg-[#0B4F9E]" /> Shelf-Life (X)
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" /> Migration (Y)
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-0.5 w-3 bg-rose-600" /> Horizon Z={moscaParams.threatHorizonYearsZ}y
                  </span>
                </div>
              </div>

              <div className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-3">
                <svg
                  viewBox={`0 0 600 ${Math.max(140, analysis.moscaAssessments.slice(0, 8).length * 32 + 34)}`}
                  className="w-full min-w-[460px]"
                  role="img"
                  aria-label="Mosca Theorem HNDL exposure timeline chart"
                >
                  {(() => {
                    const leftPad = 155;
                    const chartW = 420;
                    const rows = analysis.moscaAssessments.slice(0, 8);
                    const totalH = Math.max(140, rows.length * 32 + 34);
                    const zX = leftPad + (moscaParams.threatHorizonYearsZ / maxMoscaTotal) * chartW;
                    return (
                      <>
                        {[0, 5, 10, 15, 20].filter((v) => v <= maxMoscaTotal).map((tick) => {
                          const x = leftPad + (tick / maxMoscaTotal) * chartW;
                          return (
                            <g key={tick}>
                              <line x1={x} y1={10} x2={x} y2={totalH - 22} stroke="#E2E8F0" strokeDasharray="2 3" />
                              <text x={x} y={totalH - 8} textAnchor="middle" fontSize="9.5" fill="#64748B">
                                {tick}y
                              </text>
                            </g>
                          );
                        })}

                        {rows.map((m, idx) => {
                          const y = 18 + idx * 32;
                          const xW = Math.max(2, (m.shelfLifeX / maxMoscaTotal) * chartW);
                          const yW = Math.max(2, (m.migrationYearsY / maxMoscaTotal) * chartW);
                          const violated = m.quantumStatus !== 'quantum-safe-cnsa2' && m.marginYears < 0;
                          return (
                            <g key={m.groupKey}>
                              <text x={leftPad - 8} y={y + 13} textAnchor="end" fontSize="10" fill="#1E293B" fontWeight="600">
                                {m.algorithmName.slice(0, 20)}
                              </text>
                              <rect
                                x={leftPad}
                                y={y + 2}
                                width={xW}
                                height={16}
                                rx={2}
                                fill={m.quantumStatus === 'quantum-safe-cnsa2' ? '#047857' : '#0B4F9E'}
                                opacity={m.quantumStatus === 'quantum-safe-cnsa2' ? 0.35 : 0.85}
                              />
                              <rect
                                x={leftPad + xW}
                                y={y + 2}
                                width={yW}
                                height={16}
                                rx={2}
                                fill={violated ? '#BE123C' : '#F59E0B'}
                                opacity={0.85}
                              />
                              <text
                                x={leftPad + xW + yW + 5}
                                y={y + 13}
                                fontSize="9.5"
                                fontWeight="600"
                                fill={violated ? '#BE123C' : '#047857'}
                              >
                                {(m.shelfLifeX + m.migrationYearsY).toFixed(1)}y
                              </text>
                            </g>
                          );
                        })}

                        <line x1={zX} y1={6} x2={zX} y2={totalH - 22} stroke="#BE123C" strokeWidth="2" strokeDasharray="4 3" />
                        <text x={zX} y={10} textAnchor="middle" fontSize="9" fontWeight="700" fill="#BE123C">
                          Z={moscaParams.threatHorizonYearsZ}y
                        </text>
                      </>
                    );
                  })()}
                </svg>
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
            <table className="w-full min-w-[700px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Asset Group</th>
                  <th className="px-4 py-2.5">X (Shelf)</th>
                  <th className="px-4 py-2.5">Y (Migrate)</th>
                  <th className="px-4 py-2.5">Margin</th>
                  <th className="px-4 py-2.5">HNDL</th>
                  <th className="px-4 py-2.5">Exposure</th>
                  <th className="px-4 py-2.5">Wave</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {analysis.moscaAssessments.map((m) => (
                  <tr key={m.groupKey}>
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-slate-900">{m.algorithmName}</div>
                      <div className="text-[11px] text-slate-500">
                        {m.context} · {m.occurrences} hit(s) in {m.filesAffected} file(s)
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">{m.shelfLifeX}y</td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">{m.migrationYearsY}y</td>
                    <td
                      className={`px-4 py-2.5 font-mono font-bold tabular-nums ${
                        m.marginYears < 0 ? 'text-rose-700' : 'text-emerald-700'
                      }`}
                    >
                      {m.marginYears > 0 ? '+' : ''}
                      {m.marginYears}y
                    </td>
                    <td className="px-4 py-2.5">
                      {m.hndlApplicable ? (
                        <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-bold text-rose-800">YES</span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10.5px] font-bold ${
                          m.exposure === 'EXPOSED_NOW'
                            ? 'bg-rose-100 text-rose-800'
                            : m.exposure === 'AT_RISK'
                              ? 'bg-amber-100 text-amber-800'
                              : m.exposure === 'QUANTUM_SAFE'
                                ? 'bg-emerald-100 text-emerald-800'
                                : 'bg-sky-100 text-sky-800'
                        }`}
                      >
                        {m.exposure.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 font-medium">{m.wave}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* X.509 Certs Tab */}
      {analysis && activeTab === 'certs' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 bg-white overflow-x-auto">
            <div className="border-b border-slate-200 px-4 py-3">
              <h3 className="text-sm font-bold text-slate-900">
                ASN.1 DER Decoded X.509 Certificates ({analysis.certificates.length})
              </h3>
              <p className="text-xs text-slate-500">
                Parsed natively in pure TypeScript — zero OpenSSL binary or network upload required.
              </p>
            </div>
            {analysis.certificates.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-slate-500">
                No PEM certificates detected in the active target. Paste a public certificate below or switch to Defense Gateway / FinTech API.
              </div>
            ) : (
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Common Name / SANs</th>
                    <th className="px-4 py-2.5">Public Key / Curve</th>
                    <th className="px-4 py-2.5">Signature Alg</th>
                    <th className="px-4 py-2.5">Validity Window</th>
                    <th className="px-4 py-2.5">Posture &amp; Warnings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {analysis.certificates.map((c) => (
                    <tr key={c.id}>
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-900">{c.commonName}</div>
                        <div className="font-mono text-[10px] text-slate-400">{c.filePath}</div>
                        {c.subjectAltNames.length > 0 && (
                          <div className="mt-1 text-[10.5px] text-slate-600">SAN: {c.subjectAltNames.join(', ')}</div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-900">
                          {c.publicKeyAlgorithmName} {c.keySizeBits ? `(${c.keySizeBits}-bit)` : ''}
                        </div>
                        <div className="font-mono text-[10px] text-slate-400">
                          {c.curveName ? `${c.curveName} · ` : ''}
                          {c.publicKeyAlgorithmOid}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700">{c.signatureAlgorithmName}</td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 tabular-nums">
                        <div>{c.notBefore.slice(0, 10)} →</div>
                        <div className={c.expiresAfter2030 ? 'font-bold text-rose-700' : ''}>
                          {c.notAfter.slice(0, 10)}
                        </div>
                      </td>
                      <td className="px-4 py-3 space-y-1">
                        <StatusBadge status={c.quantumStatus} />
                        {c.parseWarnings.map((w) => (
                          <div key={w} className="flex items-start gap-1 text-[11px] text-rose-700">
                            <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                            <span>{w}</span>
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <label className="text-xs font-bold text-slate-900">Inspect Additional Public X.509 PEM Certificate</label>
            <textarea
              value={pemInput}
              onChange={(e) => setPemInput(e.target.value)}
              rows={4}
              placeholder="-----BEGIN CERTIFICATE----- ..."
              className="mt-2 w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] focus:border-[#0B4F9E] focus:outline-none"
            />
            <div className="mt-2 flex justify-end">
              <button
                type="button"
                onClick={addPemCert}
                className="rounded-lg bg-[#0B4F9E] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
              >
                Decode &amp; Audit Certificate
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CBOM 1.6 / 1.7 Tab */}
      {analysis && activeCbom && activeTab === 'cbom' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="rounded-xl border border-slate-200 bg-white lg:col-span-7 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-slate-900">Generated CycloneDX CBOM</span>
                <div className="inline-flex rounded-md border border-slate-200 p-0.5">
                  {(['1.6', '1.7'] as const).map((ver) => (
                    <button
                      key={ver}
                      type="button"
                      onClick={() => setCbomVersion(ver)}
                      className={`rounded px-2 py-0.5 text-[11px] font-semibold cursor-pointer ${
                        cbomVersion === ver ? 'bg-slate-900 text-white' : 'text-slate-600'
                      }`}
                    >
                      v{ver}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <CopyButton text={JSON.stringify(activeCbom, null, 2)} label="Copy JSON" />
                <button
                  type="button"
                  onClick={() =>
                    downloadText(
                      `pqgate-cbom-${cbomVersion}.cdx.json`,
                      JSON.stringify(activeCbom, null, 2),
                      'application/json',
                    )
                  }
                  className="inline-flex items-center gap-1 rounded-md bg-[#0B4F9E] px-2.5 py-1 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download
                </button>
              </div>
            </div>
            <div className="flex items-center gap-4 border-b border-slate-100 bg-slate-50 px-4 py-2 text-[11px]">
              <span className="inline-flex items-center gap-1 font-semibold text-emerald-700">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Valid CycloneDX {cbomVersion}
              </span>
              <span className="text-slate-600 tabular-nums">
                {activeCbom.components.length} crypto components
              </span>
              <span className="text-slate-600 tabular-nums">
                Completeness: {(cbomVersion === '1.7' ? analysis.validation17 : analysis.validation16).completenessScore}%
              </span>
            </div>
            <pre className="max-h-[460px] overflow-auto bg-[#0B1220] p-4 font-mono text-[11px] leading-relaxed text-slate-200">
              {JSON.stringify(activeCbom, null, 2)}
            </pre>
          </div>

          <div className="space-y-4 lg:col-span-5">
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700">
                Validate &amp; Import External CBOM (CBOMkit / cdxgen)
              </h3>
              <p className="mt-1 text-xs text-slate-500">
                Paste any CycloneDX 1.6 or 1.7 CBOM JSON to check OIDs, quantum security levels, dangling bom-refs, and audit compliance.
              </p>
              <textarea
                value={importCbomText}
                onChange={(e) => setImportCbomText(e.target.value)}
                rows={9}
                placeholder='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[...]}'
                className="mt-2 w-full rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] focus:border-[#0B4F9E] focus:outline-none"
              />
              <div className="mt-2 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleValidateImportCbom}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 cursor-pointer"
                >
                  Validate Schema
                </button>
                <button
                  type="button"
                  onClick={handleImportCbomIntoAudit}
                  className="rounded-lg bg-[#0B4F9E] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
                >
                  Import &amp; Audit
                </button>
              </div>
              {importError && (
                <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
                  {importError}
                </div>
              )}
              {importValidation && (
                <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs space-y-1.5">
                  <div className="flex items-center justify-between font-semibold">
                    <span className={importValidation.valid ? 'text-emerald-700' : 'text-rose-700'}>
                      {importValidation.valid ? 'Schema Valid' : 'Validation Errors'} (v{importValidation.specVersionDetected})
                    </span>
                    <span className="tabular-nums text-slate-600">{importValidation.completenessScore}% complete</span>
                  </div>
                  <div className="text-[11px] text-slate-600">
                    {importValidation.cryptoAssetCount} crypto assets · {importValidation.issues.length} issue(s)
                  </div>
                  {importValidation.issues.slice(0, 6).map((iss, i) => (
                    <div key={i} className={`text-[11px] font-mono ${iss.severity === 'error' ? 'text-rose-700' : 'text-amber-700'}`}>
                      [{iss.severity}] {iss.path}: {iss.message}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Drift / Diff Tab */}
      {analysis && activeTab === 'diff' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 bg-white p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900">CBOM Migration &amp; Drift Comparator</h3>
                <p className="text-xs text-slate-500">
                  Prove before/after CNSA 2.0 score improvement to procurement reviewers or gate PR regressions in CI/CD.
                </p>
              </div>
              <button
                type="button"
                onClick={runDemoMigrationDiff}
                className="rounded-lg bg-[#0B4F9E] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
              >
                Compare Defense Gateway → CNSA 2.0 Target
              </button>
            </div>

            <div className="mt-4">
              <label className="text-[11px] font-semibold text-slate-600">
                Or paste a baseline CycloneDX CBOM JSON to diff against current target ({analysis.projectName}):
              </label>
              <textarea
                value={baselineJson}
                onChange={(e) => setBaselineJson(e.target.value)}
                rows={4}
                placeholder="Paste baseline pqgate-cbom-1.7.json content…"
                className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] focus:border-[#0B4F9E] focus:outline-none"
              />
              <button
                type="button"
                onClick={runCustomBaselineDiff}
                className="mt-2 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 cursor-pointer"
              >
                Run Diff vs Current Scan
              </button>
              {diffError && <p className="mt-2 text-xs text-rose-700">{diffError}</p>}
            </div>
          </div>

          {diffReport && (
            <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
              <div className="grid gap-3 border-b border-slate-200 bg-slate-50 p-4 sm:grid-cols-4">
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">CNSA 2.0 Delta</div>
                  <div className={`text-2xl font-bold tabular-nums ${diffReport.scoreDelta >= 0 ? 'text-emerald-700' : 'text-rose-700'}`}>
                    {diffReport.scoreDelta >= 0 ? '+' : ''}
                    {diffReport.scoreDelta} pts
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums">
                    {diffReport.baselineCnsa2Score} → {diffReport.currentCnsa2Score}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Remediated</div>
                  <div className="text-2xl font-bold tabular-nums text-emerald-700">{diffReport.remediatedCount}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Regressed</div>
                  <div className="text-2xl font-bold tabular-nums text-rose-700">{diffReport.regressedCount}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Net Asset Changes</div>
                  <div className="text-2xl font-bold tabular-nums text-slate-900">
                    +{diffReport.addedCount} / -{diffReport.removedCount}
                  </div>
                </div>
              </div>
              <div className="divide-y divide-slate-100 max-h-[380px] overflow-y-auto">
                {diffReport.items.map((item) => (
                  <div key={item.key} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs">
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          item.changeType === 'remediated'
                            ? 'bg-emerald-100 text-emerald-800'
                            : item.changeType === 'regressed'
                              ? 'bg-rose-100 text-rose-800'
                              : 'bg-sky-100 text-sky-800'
                        }`}
                      >
                        {item.changeType}
                      </span>
                      <span className="font-semibold text-slate-900">{item.algorithmName}</span>
                      <span className="font-mono text-[10.5px] text-slate-500">{item.location}</span>
                    </div>
                    <span className="text-[11px] text-slate-600">{item.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Remediations Tab */}
      {activeTab === 'remediations' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {ecosystems.map((eco) => (
              <button
                key={eco}
                type="button"
                onClick={() => setEcoFilter(eco)}
                className={`rounded-full border px-3 py-1 text-xs font-semibold transition cursor-pointer ${
                  ecoFilter === eco
                    ? 'border-[#0B4F9E] bg-[#0B4F9E] text-white'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {eco}
              </button>
            ))}
          </div>

          <div className="space-y-4">
            {filteredRemediations.map((rem) => (
              <div key={rem.id} className="overflow-hidden rounded-xl border border-slate-200 bg-white">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
                  <div>
                    <span className="text-[10px] font-bold uppercase tracking-wider text-[#0B4F9E]">{rem.ecosystem}</span>
                    <h3 className="text-sm font-bold text-slate-950">{rem.title}</h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="hidden text-[11px] font-mono text-slate-500 sm:inline">{rem.standardRef}</span>
                    <CopyButton text={rem.after} label="Copy Upgraded Config" />
                  </div>
                </div>
                <div className="grid divide-y divide-slate-200 md:grid-cols-2 md:divide-x md:divide-y-0">
                  <div className="p-4">
                    <div className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-rose-700">
                      Before (Vulnerable / Non-CNSA 2.0)
                    </div>
                    <pre className="overflow-x-auto rounded-lg bg-rose-950 p-3 font-mono text-[11px] leading-relaxed text-rose-100">
                      {rem.before}
                    </pre>
                  </div>
                  <div className="p-4">
                    <div className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-emerald-700">
                      After (Target Post-Quantum / Hybrid)
                    </div>
                    <pre className="overflow-x-auto rounded-lg bg-[#0B1220] p-3 font-mono text-[11px] leading-relaxed text-emerald-200">
                      {rem.after}
                    </pre>
                  </div>
                </div>
                <div className="border-t border-slate-100 bg-slate-50 px-4 py-2.5 text-xs text-slate-600">
                  {rem.notes}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Export & CI Tab */}
      {analysis && activeTab === 'export' && (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {[
            {
              title: 'Procurement Readiness Dossier (HTML/PDF)',
              desc: 'Executive printable report with 4-framework scores, NSA PP-26-4956 checklist, Mosca table, OID inventory, and SHA-256 input digest.',
              actionLabel: 'Download HTML',
              onDownload: () =>
                downloadText(
                  `pqgate-dossier-${analysis.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.html`,
                  exportPrintableDossierHtml(analysis),
                  'text/html;charset=utf-8',
                ),
              onPreview: () => setDossierPreviewHtml(exportPrintableDossierHtml(analysis)),
            },
            {
              title: 'CycloneDX 1.7 CBOM (JSON)',
              desc: 'Latest spec featuring algorithmFamily grouping, OIDs, nistQuantumSecurityLevel, and dependency graph.',
              actionLabel: 'Download .cdx.json',
              onDownload: () =>
                downloadText('pqgate-cbom-1.7.cdx.json', JSON.stringify(analysis.cbom17, null, 2), 'application/json'),
            },
            {
              title: 'CycloneDX 1.6 CBOM (JSON)',
              desc: 'Broad compatibility export for PQCA CBOMkit, Dependency-Track, and legacy SCA consumers.',
              actionLabel: 'Download .cdx.json',
              onDownload: () =>
                downloadText('pqgate-cbom-1.6.cdx.json', JSON.stringify(analysis.cbom16, null, 2), 'application/json'),
            },
            {
              title: 'SARIF v2.1.0 (GitHub Security Tab)',
              desc: 'Upload directly via github/codeql-action/upload-sarif for inline PR security annotations.',
              actionLabel: 'Download .sarif',
              onDownload: () => downloadText('pqgate.sarif', exportSarif(analysis, 'cnsa2'), 'application/json'),
            },
            {
              title: 'CSV Asset Register (GRC / Excel)',
              desc: 'Complete flat register with rule IDs, OIDs, QSL, file/line, and CNSA 2.0 + NIST IR 8547 verdicts.',
              actionLabel: 'Download .csv',
              onDownload: () => downloadText('pqgate-assets.csv', exportCsv(analysis), 'text/csv;charset=utf-8'),
            },
            {
              title: 'SHA-256 Evidence Manifest + GitHub Action',
              desc: 'Deterministic tamper-evident scan manifest JSON plus drop-in CI workflow YAML.',
              actionLabel: 'Download Manifest',
              onDownload: () =>
                downloadText('pqgate-evidence-manifest.json', exportEvidenceManifest(analysis), 'application/json'),
              secondaryLabel: 'Download Action YAML',
              onSecondary: () => downloadText('pqgate.yml', exportGitHubWorkflowYaml(), 'text/yaml;charset=utf-8'),
            },
          ].map((card) => (
            <div key={card.title} className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-5">
              <div>
                <div className="flex items-center gap-2 text-slate-900">
                  <ShieldCheck className="h-4 w-4 text-[#0B4F9E]" />
                  <h3 className="text-sm font-bold">{card.title}</h3>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-600">{card.desc}</p>
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={card.onDownload}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#0B4F9E] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  {card.actionLabel}
                </button>
                {card.onPreview && (
                  <button
                    type="button"
                    onClick={card.onPreview}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    <Eye className="h-3.5 w-3.5" />
                    Preview
                  </button>
                )}
                {card.onSecondary && card.secondaryLabel && (
                  <button
                    type="button"
                    onClick={card.onSecondary}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    {card.secondaryLabel}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Paste Code Modal */}
      {showPasteModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-2xl rounded-xl border border-slate-200 bg-white p-5 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-sm font-bold text-slate-950">Paste Source Code, Config, or PEM Certificate</h3>
              <button
                type="button"
                onClick={() => setShowPasteModal(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-3 space-y-3">
              <input
                value={pasteFileName}
                onChange={(e) => setPasteFileName(e.target.value)}
                placeholder="Filename (e.g., server.go, nginx.conf, sshd_config, cert.pem)"
                className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
              />
              <textarea
                value={pasteContent}
                onChange={(e) => setPasteContent(e.target.value)}
                rows={10}
                placeholder="Paste code or config here…"
                className="w-full rounded-lg border border-slate-200 bg-[#0B1220] p-3 font-mono text-xs text-slate-100 focus:outline-none"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowPasteModal(false)}
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={addCustomPaste}
                  className="rounded-lg bg-[#0B4F9E] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#093E7D] cursor-pointer"
                >
                  Scan Locally
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Printable HTML Dossier Preview Modal */}
      {dossierPreviewHtml && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
          <div className="flex h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
              <div className="text-sm font-bold text-slate-950">Procurement Readiness Dossier Preview</div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => downloadText('pqgate-dossier.html', dossierPreviewHtml, 'text/html;charset=utf-8')}
                  className="rounded-lg bg-[#0B4F9E] px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
                >
                  Download HTML
                </button>
                <button
                  type="button"
                  onClick={() => setDossierPreviewHtml(null)}
                  className="rounded p-1 text-slate-500 hover:bg-slate-100 cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <iframe
              title="PQGate Dossier Preview"
              srcDoc={dossierPreviewHtml}
              sandbox=""
              className="w-full flex-1 bg-white"
            />
          </div>
        </div>
      )}
    </div>
  );
};

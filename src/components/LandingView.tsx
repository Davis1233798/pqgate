import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  FileCode2,
  FileKey2,
  GitPullRequest,
  Lock,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Wrench,
} from 'lucide-react';
import { HERO_QUICK_SNIPPETS } from '../data/demoPortfolios.ts';
import { COMPETITOR_MATRIX, RESEARCH_CITATIONS } from '../data/researchData.ts';
import { analyzeFiles } from '../engine/analyzer.ts';
import type { PortfolioAnalysis, ScanFileInput } from '../engine/types.ts';
import { SeverityBadge, VerdictBadge } from './ui.tsx';

interface LandingViewProps {
  onOpenWorkbench: (customFiles?: ScanFileInput[], projectName?: string) => void;
  onOpenPricing: () => void;
  onOpenResearch: () => void;
}

function useCnsa2Countdown(): { days: number; hours: number; mins: number; isPast: boolean } {
  const target = Date.parse('2027-01-01T00:00:00Z');
  const calc = () => {
    const diff = target - Date.now();
    if (diff <= 0) return { days: 0, hours: 0, mins: 0, isPast: true };
    const days = Math.floor(diff / 86400000);
    const hours = Math.floor((diff % 86400000) / 3600000);
    const mins = Math.floor((diff % 3600000) / 60000);
    return { days, hours, mins, isPast: false };
  };
  const [state, setState] = useState(calc);
  useEffect(() => {
    const id = setInterval(() => setState(calc()), 30000);
    return () => clearInterval(id);
  }, []);
  return state;
}

export const LandingView: React.FC<LandingViewProps> = ({
  onOpenWorkbench,
  onOpenPricing,
  onOpenResearch,
}) => {
  const countdown = useCnsa2Countdown();
  const [activeIdx, setActiveIdx] = useState(0);
  const [snippetCode, setSnippetCode] = useState(HERO_QUICK_SNIPPETS[0].code);
  const [snippetFile, setSnippetFile] = useState(HERO_QUICK_SNIPPETS[0].filename);
  const [quickResult, setQuickResult] = useState<PortfolioAnalysis | null>(null);

  useEffect(() => {
    let active = true;
    analyzeFiles('Quick Snippet Check', [{ path: snippetFile, content: snippetCode }]).then((res) => {
      if (active) setQuickResult(res);
    });
    return () => {
      active = false;
    };
  }, [snippetCode, snippetFile]);

  const selectPreset = (idx: number) => {
    setActiveIdx(idx);
    setSnippetCode(HERO_QUICK_SNIPPETS[idx].code);
    setSnippetFile(HERO_QUICK_SNIPPETS[idx].filename);
  };

  const pillars = [
    {
      icon: FileCode2,
      title: '45+ Multi-Language Crypto Rules',
      desc: 'Scans Go, Rust, Python, JS/TS, Java, C/C++, Nginx, Envoy, OpenSSH, YAML, and manifests with comment & hybrid false-positive guards.',
    },
    {
      icon: FileKey2,
      title: 'Pure-TS ASN.1 X.509 Inspector',
      desc: 'Decodes PEM certificates locally—extracting RSA modulus bits, EC curves, signature OIDs, SANs, and post-2030 expiry risk.',
    },
    {
      icon: ShieldCheck,
      title: 'CycloneDX 1.6 & 1.7 CBOM',
      desc: 'Generates spec-accurate CBOMs, validates imported files from CBOMkit/cdxgen, and converts bidirectionally with algorithmFamily.',
    },
    {
      icon: SlidersHorizontal,
      title: 'Mosca Theorem (X+Y>Z) Engine',
      desc: 'Quantifies Harvest-Now-Decrypt-Later exposure with interactive shelf-life, migration complexity, and CRQC threat horizon controls.',
    },
    {
      icon: Wrench,
      title: 'Copy-Paste Remediation Patches',
      desc: 'Standards-accurate before/after snippets for OpenSSL 3.5, OpenSSH 10.0, Go 1.24 crypto/mlkem, Node, Python, Rust, Java, and LMS/XMSS.',
    },
    {
      icon: GitPullRequest,
      title: 'Zero-Dep CLI + SARIF Gate',
      desc: 'Runs in milliseconds in GitHub Actions or air-gapped CI. Exports SARIF v2.1.0, CSV, SHA-256 evidence manifests, and printable dossiers.',
    },
  ];

  return (
    <div className="space-y-16 pb-16">
      {/* Hero section */}
      <section className="relative overflow-hidden border-b border-slate-200 bg-white">
        <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:grid lg:grid-cols-12 lg:gap-10 lg:px-8 lg:py-16">
          <div className="flex flex-col justify-center lg:col-span-6">
            <div className="mb-5 inline-flex w-fit flex-wrap items-center gap-2 rounded-full border border-rose-200 bg-rose-50 px-3 py-1 text-xs font-semibold text-rose-800">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              {countdown.isPast ? (
                <span>CNSA 2.0 NSS Procurement Gate is ACTIVE</span>
              ) : (
                <span className="tabular-nums">
                  {countdown.days}d {countdown.hours}h {countdown.mins}m until CNSA 2.0 Gate (Jan 1, 2027)
                </span>
              )}
              <span className="hidden text-rose-400 sm:inline">·</span>
              <span className="text-rose-700">NSA PP-26-4956</span>
            </div>

            <h1 className="text-3xl font-extrabold tracking-tight text-slate-950 sm:text-5xl sm:leading-[1.08]">
              Prove Post-Quantum Readiness Before Procurement Blocks You.
            </h1>
            <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-600 sm:text-lg">
              <strong>PQGate</strong> is the local-first engineering workbench that scans your repos, TLS/SSH configs,
              and X.509 certificates into spec-accurate <strong>CycloneDX 1.6/1.7 CBOMs</strong>—auditing{' '}
              <strong>CNSA 2.0, NIST IR 8547, EU CRA, and BSI TR-02102</strong> with zero bytes leaving your machine.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onOpenWorkbench()}
                className="inline-flex items-center gap-2 rounded-lg bg-[#0B4F9E] px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-[#093E7D] cursor-pointer"
              >
                Open Full Workbench
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={onOpenPricing}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-5 py-3 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 cursor-pointer"
              >
                Pricing &amp; ROI Calculator
              </button>
            </div>

            <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-medium text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-emerald-700" />
                100% air-gapped &amp; zero telemetry
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Terminal className="h-3.5 w-3.5 text-[#0B4F9E]" />
                Zero-dep Node.js CLI + GitHub Action
              </span>
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
                No account required to scan
              </span>
            </div>
          </div>

          {/* Interactive live snippet scanner in hero */}
          <div className="mt-10 lg:col-span-6 lg:mt-0">
            <div className="overflow-hidden rounded-xl border border-slate-200 bg-slate-50 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-white px-4 py-2.5">
                <div className="text-xs font-semibold text-slate-800">Try Instant Local Snippet Scanner</div>
                <div className="flex flex-wrap gap-1.5">
                  {HERO_QUICK_SNIPPETS.map((preset, idx) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => selectPreset(idx)}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition cursor-pointer ${
                        activeIdx === idx
                          ? 'bg-slate-900 text-white'
                          : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="p-3">
                <textarea
                  value={snippetCode}
                  onChange={(e) => setSnippetCode(e.target.value)}
                  rows={6}
                  aria-label="Paste source code, nginx/ssh config, or PEM certificate to scan locally"
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-200 bg-[#0B1220] p-3 font-mono text-xs leading-relaxed text-slate-100 focus:border-[#0B4F9E] focus:outline-none"
                />
              </div>

              {quickResult && (
                <div className="border-t border-slate-200 bg-white px-4 py-3">
                  <div className="grid grid-cols-4 gap-2 text-center">
                    {(['cnsa2', 'nist8547', 'cra', 'bsi'] as const).map((fwId) => {
                      const fw = quickResult.frameworks[fwId];
                      return (
                        <div key={fwId} className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2">
                          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                            {fw.shortName}
                          </div>
                          <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-900">{fw.score}</div>
                          <div className="mt-0.5">
                            <VerdictBadge verdict={fw.overallVerdict} />
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="mt-3 space-y-1.5">
                    {quickResult.findings.slice(0, 4).map((f) => (
                      <div
                        key={f.id}
                        className="flex items-center justify-between gap-2 rounded-md border border-slate-100 bg-slate-50 px-2.5 py-1.5 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <span className="truncate font-semibold text-slate-900">{f.algorithmName}</span>
                          <span className="hidden truncate font-mono text-[10px] text-slate-500 sm:inline">
                            {f.oid ?? `L${f.line}`}
                          </span>
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-slate-500">QSL {f.nistQuantumSecurityLevel}</span>
                      </div>
                    ))}
                  </div>

                  <div className="mt-3 flex items-center justify-between gap-2 pt-1">
                    <span className="font-mono text-[10.5px] text-slate-500 tabular-nums">
                      {quickResult.stats.totalFindings} finding(s) · {quickResult.scanDurationMs}ms local
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        onOpenWorkbench([{ path: snippetFile, content: snippetCode }], `Snippet Audit (${snippetFile})`)
                      }
                      className="inline-flex items-center gap-1 text-xs font-semibold text-[#0B4F9E] hover:underline cursor-pointer"
                    >
                      Inspect full CBOM &amp; remediations
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Urgency Context Bar */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="grid gap-4 rounded-xl border border-slate-200 bg-white p-5 sm:grid-cols-2 lg:grid-cols-4">
          {[
            { label: 'Dec 2, 2026', title: 'NSA Advisory PP-26-4956', desc: 'Calls for immediate PQC inventory & firmware root-of-trust action.' },
            { label: 'Jan 1, 2027', title: 'CNSA 2.0 NSS Gate', desc: 'New National Security System acquisitions must support CNSA 2.0.' },
            { label: 'Active Now', title: 'EU CRA Art. 14 Reporting', desc: '24h/72h active vulnerability clock; up to €15M / 2.5% fines.' },
            { label: '2030 / 2035', title: 'NIST IR 8547 Cutoff', desc: 'RSA, ECDSA, EdDSA & DH deprecated 2030, disallowed after 2035.' },
          ].map((item) => (
            <div key={item.title} className="border-l-2 border-[#0B4F9E] pl-3.5">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#0B4F9E]">
                {item.label}
              </div>
              <div className="mt-0.5 text-sm font-bold text-slate-900">{item.title}</div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Engine Pillars */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="max-w-2xl">
          <div className="text-xs font-bold uppercase tracking-wider text-[#0B4F9E]">Built for Engineers &amp; Auditors</div>
          <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-950 sm:text-3xl">
            From raw repositories to procurement-ready CBOM evidence in seconds.
          </h2>
        </div>
        <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {pillars.map(({ icon: Icon, title, desc }) => (
            <div key={title} className="rounded-xl border border-slate-200 bg-white p-5 transition hover:border-slate-300">
              <div className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#0B4F9E]/10 text-[#0B4F9E]">
                <Icon className="h-5 w-5" />
              </div>
              <h3 className="mt-3.5 text-sm font-bold text-slate-950">{title}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Competitor Matrix */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-6 py-5">
            <div className="text-xs font-bold uppercase tracking-wider text-[#0B4F9E]">Market Positioning</div>
            <h2 className="mt-1 text-xl font-bold text-slate-950 sm:text-2xl">
              Closing the gap between raw OSS scanners and $100K+ enterprise platforms
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-5 py-3 font-semibold">Capability</th>
                  <th className="px-5 py-3 font-semibold">PQCA CBOMkit (OSS)</th>
                  <th className="px-5 py-3 font-semibold">Enterprise PQC Suites*</th>
                  <th className="bg-[#0B4F9E]/5 px-5 py-3 font-bold text-[#0B4F9E]">PQGate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {COMPETITOR_MATRIX.map((row) => (
                  <tr key={row.capability}>
                    <td className="px-5 py-3 font-medium text-slate-900">{row.capability}</td>
                    <td className="px-5 py-3 text-slate-600">{row.cbomkit}</td>
                    <td className="px-5 py-3 text-slate-600">{row.enterprisePlatforms}</td>
                    <td className="bg-[#0B4F9E]/5 px-5 py-3 font-semibold text-slate-950">{row.pqgate}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border-t border-slate-100 bg-slate-50 px-5 py-2.5 text-[11px] text-slate-500">
            *Representative commercial category comparison (e.g., SandboxAQ AQtive Guard / IBM Quantum Safe Explorer) based on publicly reported market positioning.
          </div>
        </div>
      </section>

      {/* Standards strip */}
      <section className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="rounded-xl border border-slate-200 bg-[#0B1220] p-7 text-white sm:flex sm:items-center sm:justify-between sm:gap-8">
          <div className="max-w-2xl">
            <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-sky-400">
              Standards &amp; Research Grounded
            </div>
            <h3 className="mt-1.5 text-xl font-bold tracking-tight">
              Backed by {RESEARCH_CITATIONS.length} verified primary specifications &amp; advisories
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              Every OID, security level, deprecation cutoff, and Mosca risk formula is mapped directly to NIST CSOR,
              CNSSP 15 / NSA PP-26-4956, OWASP CycloneDX 1.6/1.7, EU CRA, and BSI TR-02102-1.
            </p>
          </div>
          <div className="mt-5 flex shrink-0 flex-wrap gap-3 sm:mt-0">
            <button
              type="button"
              onClick={onOpenResearch}
              className="rounded-lg border border-slate-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-slate-800 cursor-pointer"
            >
              Read Citations &amp; CLI Docs
            </button>
            <button
              type="button"
              onClick={() => onOpenWorkbench()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-slate-100 cursor-pointer"
            >
              Launch Workbench
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
};

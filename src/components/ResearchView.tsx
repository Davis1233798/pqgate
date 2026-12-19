import React, { useState } from 'react';
import { BookOpen, ChevronDown, ExternalLink, Terminal } from 'lucide-react';
import { FAQ_ITEMS, REGULATORY_TIMELINE, RESEARCH_CITATIONS } from '../data/researchData.ts';
import { exportGitHubWorkflowYaml } from '../engine/exporters.ts';
import { CopyButton } from './ui.tsx';

export const ResearchView: React.FC = () => {
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const cliQuickstart = `# 1. Run instantly via GitHub (Node 20+, zero install)
npx github:Davis1233798/pqgate scan ./path/to/repo --format summary

# 2. Generate CycloneDX 1.7 CBOM JSON
node ./cli/pqgate.mjs scan ./path/to/repo --format cyclonedx-1.7 --output pqgate-cbom-1.7.json

# 3. CI/CD Gate (exits 1 on critical findings) + GitHub SARIF v2.1.0
node ./cli/pqgate.mjs scan ./path/to/repo --policy cnsa2 --format sarif --output pqgate.sarif --fail-on critical

# 4. Compare baseline vs current CBOM (drift gate)
node ./cli/pqgate.mjs diff baseline.cdx.json pqgate-cbom-1.7.json`;

  const actionYaml = exportGitHubWorkflowYaml();

  return (
    <div className="mx-auto max-w-7xl space-y-12 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="max-w-3xl">
        <div className="text-xs font-bold uppercase tracking-wider text-[#0B4F9E]">Standards, Research &amp; CLI Docs</div>
        <h1 className="mt-1.5 text-3xl font-extrabold tracking-tight text-slate-950 sm:text-4xl">
          Verified 2026–2035 Post-Quantum Deadlines &amp; Engineering Reference
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-slate-600">
          Every detection rule, OID mapping, Mosca risk weight, and remediation snippet inside PQGate traces back to
          published primary standards and official December 2026 advisories.
        </p>
      </div>

      {/* Regulatory Timeline */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-lg font-bold text-slate-950">Global PQC &amp; Supply-Chain Mandate Timeline</h2>
        <div className="mt-5 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {REGULATORY_TIMELINE.map((m) => (
            <div
              key={m.label}
              className={`rounded-lg border p-4 ${
                m.status === 'urgent'
                  ? 'border-rose-300 bg-rose-50/60'
                  : m.status === 'active'
                    ? 'border-[#0B4F9E]/30 bg-sky-50/40'
                    : 'border-slate-200 bg-slate-50/60'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-slate-900">{m.date}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                    m.status === 'urgent'
                      ? 'bg-rose-600 text-white'
                      : m.status === 'active'
                        ? 'bg-[#0B4F9E] text-white'
                        : 'bg-slate-200 text-slate-700'
                  }`}
                >
                  {m.status}
                </span>
              </div>
              <div className="mt-2 text-sm font-bold text-slate-950">{m.label}</div>
              <div className="text-[11px] font-medium text-slate-500">{m.authority}</div>
              <p className="mt-2 text-xs leading-relaxed text-slate-600">{m.detail}</p>
            </div>
          ))}
        </div>
      </section>

      {/* CLI Quickstart & GitHub Action */}
      <section className="grid gap-5 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-950">
              <Terminal className="h-4 w-4 text-[#0B4F9E]" />
              Zero-Dependency CLI Quickstart
            </div>
            <CopyButton text={cliQuickstart} />
          </div>
          <pre className="overflow-x-auto bg-[#0B1220] p-4 font-mono text-[11px] leading-relaxed text-sky-100">
            {cliQuickstart}
          </pre>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <div className="text-sm font-bold text-slate-950">GitHub Actions SARIF Workflow (.github/workflows/pqgate.yml)</div>
            <CopyButton text={actionYaml} />
          </div>
          <pre className="max-h-[260px] overflow-auto bg-[#0B1220] p-4 font-mono text-[11px] leading-relaxed text-emerald-100">
            {actionYaml}
          </pre>
        </div>
      </section>

      {/* Research Citations */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex items-center gap-2 text-[#0B4F9E]">
          <BookOpen className="h-4 w-4" />
          <span className="text-xs font-bold uppercase tracking-wider">Primary Citations</span>
        </div>
        <h2 className="mt-1 text-lg font-bold text-slate-950">Specifications &amp; Advisories Referenced</h2>
        <div className="mt-4 grid gap-3 md:grid-cols-2">
          {RESEARCH_CITATIONS.map((cit) => (
            <div key={cit.title} className="rounded-lg border border-slate-200 p-4">
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-xs font-bold text-slate-900">{cit.title}</h3>
                <a
                  href={cit.url}
                  target="_blank"
                  rel="noreferrer"
                  className="shrink-0 text-[#0B4F9E] hover:text-[#093E7D]"
                  aria-label={`Open ${cit.org}`}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
              <div className="mt-0.5 font-mono text-[10.5px] text-slate-500">
                {cit.org} · {cit.date}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-600">{cit.takeaway}</p>
            </div>
          ))}
        </div>
      </section>

      {/* FAQ */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-lg font-bold text-slate-950">Frequently Asked Questions</h2>
        <div className="mt-4 divide-y divide-slate-200">
          {FAQ_ITEMS.map((item, idx) => (
            <div key={item.q} className="py-3">
              <button
                type="button"
                onClick={() => setOpenFaq(openFaq === idx ? null : idx)}
                className="flex w-full items-center justify-between gap-3 text-left text-sm font-semibold text-slate-900 cursor-pointer"
              >
                <span>{item.q}</span>
                <ChevronDown
                  className={`h-4 w-4 shrink-0 text-slate-500 transition ${openFaq === idx ? 'rotate-180' : ''}`}
                />
              </button>
              {openFaq === idx && (
                <p className="mt-2 text-xs leading-relaxed text-slate-600">{item.a}</p>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};

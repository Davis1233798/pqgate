import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { LandingView } from './components/LandingView.tsx';
import { PricingView } from './components/PricingView.tsx';
import { ResearchView } from './components/ResearchView.tsx';
import { WorkbenchView } from './components/WorkbenchView.tsx';
import type { ScanFileInput } from './engine/types.ts';

type RouteId = 'landing' | 'workbench' | 'pricing' | 'research';

export const App: React.FC = () => {
  const [route, setRoute] = useState<RouteId>('landing');
  const [pendingFiles, setPendingFiles] = useState<ScanFileInput[] | null>(null);
  const [pendingName, setPendingName] = useState<string | null>(null);

  const openWorkbench = (customFiles?: ScanFileInput[], projectName?: string) => {
    if (customFiles && customFiles.length > 0) {
      setPendingFiles(customFiles);
      setPendingName(projectName ?? 'Quick Snippet Check');
    }
    setRoute('workbench');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navItems: Array<{ id: RouteId; label: string }> = [
    { id: 'landing', label: 'Overview' },
    { id: 'workbench', label: 'Workbench' },
    { id: 'pricing', label: 'Pricing & ROI' },
    { id: 'research', label: 'Standards & CLI' },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-[#F4F6F9] text-[#0B1220]">
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
          <button
            type="button"
            onClick={() => setRoute('landing')}
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#0B1220] text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-extrabold tracking-tight text-slate-950 leading-none">PQGate</div>
              <div className="text-[10px] font-medium text-slate-500">CNSA 2.0 &amp; CBOM Workbench</div>
            </div>
          </button>

          <nav className="flex items-center gap-1 overflow-x-auto">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setRoute(item.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap transition cursor-pointer ${
                  route === item.id
                    ? 'bg-[#0B4F9E] text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-950'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="hidden items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[10.5px] font-semibold text-emerald-800 md:inline-flex">
            <Lock className="h-3 w-3" />
            Local-Only · 0 Bytes Sent
          </div>
        </div>
      </header>

      <main className="flex-1">
        {route === 'landing' && (
          <LandingView
            onOpenWorkbench={openWorkbench}
            onOpenPricing={() => {
              setRoute('pricing');
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
            onOpenResearch={() => {
              setRoute('research');
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
          />
        )}
        {route === 'workbench' && (
          <WorkbenchView
            initialFiles={pendingFiles}
            initialProjectName={pendingName}
            onConsumedInitial={() => {
              setPendingFiles(null);
              setPendingName(null);
            }}
          />
        )}
        {route === 'pricing' && <PricingView onOpenWorkbench={() => openWorkbench()} />}
        {route === 'research' && <ResearchView />}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-5 text-[11px] text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <div>
            <strong>PQGate v1.0.0</strong> — Local-first Post-Quantum Cryptography &amp; CycloneDX CBOM engineering
            workbench. Zero analytics or outbound telemetry.
          </div>
          <div>
            Engineering evidence tool — not legal counsel or accredited FIPS 140-3 laboratory certification.
          </div>
        </div>
      </footer>
    </div>
  );
};

export default App;

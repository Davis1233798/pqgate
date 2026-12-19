import React, { useState } from 'react';
import { AlertCircle, Calculator, Check, Lock, X } from 'lucide-react';
import { PRICING_TIERS } from '../data/researchData.ts';

interface PricingViewProps {
  onOpenWorkbench: () => void;
}

export const PricingView: React.FC<PricingViewProps> = ({ onOpenWorkbench }) => {
  const [repos, setRepos] = useState(40);
  const [legacyPlatformCost, setLegacyPlatformCost] = useState(110000);
  const [engineerRate, setEngineerRate] = useState(165);
  const [hoursSavedPerRepo, setHoursSavedPerRepo] = useState(14);
  const [selectedTierModal, setSelectedTierModal] = useState<string | null>(null);
  const [checkoutBusy, setCheckoutBusy] = useState<string | null>(null);
  const [checkoutEmail, setCheckoutEmail] = useState('');
  const [checkoutOrg, setCheckoutOrg] = useState('');
  const [checkoutStatusMsg, setCheckoutStatusMsg] = useState<string | null>(null);

  const planIdMap: Record<string, string> = {
    team: 'team_annual',
    airgap: 'airgap_annual',
    enterprise: 'enterprise_annual',
  };

  const handleTierAction = async (tierId: string) => {
    if (tierId === 'oss') {
      onOpenWorkbench();
      return;
    }
    setCheckoutStatusMsg(null);
    setSelectedTierModal(tierId);
  };

  const startLiveCheckout = async (tierId: string) => {
    const plan = planIdMap[tierId];
    if (!plan) return;
    setCheckoutBusy(tierId);
    setCheckoutStatusMsg(null);
    try {
      const resp = await fetch('/api/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan, email: checkoutEmail.trim() || undefined, organization: checkoutOrg.trim() || undefined }),
      });
      const data = (await resp.json().catch(() => ({}))) as { url?: string; error?: string; mode?: string };
      if (resp.ok && data.url) {
        window.location.href = data.url;
        return;
      }
      setCheckoutStatusMsg(data.error ?? 'Stripe credentials are not yet configured on this deployment.');
    } catch {
      setCheckoutStatusMsg('Offline / static-only host detected — deploy on Cloudflare Workers with Stripe secrets to accept live payments.');
    } finally {
      setCheckoutBusy(null);
    }
  };

  const recommendedAnnual = repos <= 15 ? 4990 : repos <= 120 ? 14500 : 48000;
  const recommendedName =
    repos <= 15 ? 'Team Pre-Gate' : repos <= 120 ? 'Defense Air-Gap' : 'Enterprise Fleet';
  const laborSavings = repos * hoursSavedPerRepo * engineerRate;
  const licenseSavings = Math.max(0, legacyPlatformCost - recommendedAnnual);
  const totalBenefit = laborSavings + licenseSavings;
  const roiMultiple = (totalBenefit / recommendedAnnual).toFixed(1);

  const activeTier = PRICING_TIERS.find((t) => t.id === selectedTierModal);

  return (
    <div className="mx-auto max-w-7xl space-y-12 px-4 py-10 sm:px-6 lg:px-8">
      <div className="max-w-3xl">
        <div className="text-xs font-bold uppercase tracking-wider text-[#0B4F9E]">Transparent Licensing</div>
        <h1 className="mt-1.5 text-3xl font-extrabold tracking-tight text-slate-950 sm:text-4xl">
          Air-gapped PQC readiness without six-figure procurement drag.
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-slate-600 sm:text-base">
          Start free with the Apache 2.0 CLI and local browser workbench. Upgrade only when you need continuous CI drift
          gating, signed offline Ed25519 air-gapped licenses, or executive CNSA 2.0 procurement dossiers.
        </p>
      </div>

      {/* Pricing grid */}
      <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-4">
        {PRICING_TIERS.map((tier) => (
          <div
            key={tier.id}
            className={`flex flex-col justify-between rounded-xl border p-5 ${
              tier.highlighted
                ? 'border-[#0B4F9E] bg-white ring-2 ring-[#0B4F9E]/15 shadow-sm'
                : 'border-slate-200 bg-white'
            }`}
          >
            <div>
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-slate-950">{tier.name}</h2>
                {tier.highlighted && (
                  <span className="rounded-full bg-[#0B4F9E] px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide text-white">
                    Most Chosen
                  </span>
                )}
              </div>
              <div className="mt-3 flex items-baseline gap-1.5">
                <span className="text-3xl font-extrabold tabular-nums text-slate-950">{tier.priceLabel}</span>
              </div>
              <div className="text-[11px] font-medium text-slate-500">{tier.cadence}</div>
              <p className="mt-3 text-xs leading-relaxed text-slate-600">{tier.tagline}</p>

              <ul className="mt-5 space-y-2">
                {tier.features.map((feat) => (
                  <li key={feat} className="flex items-start gap-2 text-xs text-slate-700">
                    <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                    <span>{feat}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-6">
              <button
                type="button"
                onClick={() => handleTierAction(tier.id)}
                className={`w-full rounded-lg px-4 py-2.5 text-xs font-semibold transition cursor-pointer ${
                  tier.highlighted
                    ? 'bg-[#0B4F9E] text-white hover:bg-[#093E7D]'
                    : tier.id === 'oss'
                      ? 'bg-slate-900 text-white hover:bg-slate-800'
                      : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-50'
                }`}
              >
                {tier.cta}
              </button>
              <div className="mt-2 text-center text-[10.5px] text-slate-400">{tier.targetBuyer}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Buyer ROI Calculator */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex items-center gap-2 text-[#0B4F9E]">
          <Calculator className="h-5 w-5" />
          <span className="text-xs font-bold uppercase tracking-wider">Interactive Buyer ROI Calculator</span>
        </div>
        <h2 className="mt-1 text-xl font-bold text-slate-950">
          Estimate engineering audit savings vs manual spreadsheets &amp; legacy suites
        </h2>

        <div className="mt-6 grid gap-8 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-6">
            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-800">
                <label htmlFor="roi-repos">Repositories / Microservices Scanned</label>
                <span className="font-mono tabular-nums text-[#0B4F9E]">{repos}</span>
              </div>
              <input
                id="roi-repos"
                type="range"
                min={5}
                max={250}
                step={5}
                value={repos}
                onChange={(e) => setRepos(Number(e.target.value))}
                className="mt-1.5 w-full accent-[#0B4F9E]"
              />
            </div>

            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-800">
                <label htmlFor="roi-legacy">Comparable Legacy PQC Suite Annual Quote</label>
                <span className="font-mono tabular-nums text-[#0B4F9E]">${legacyPlatformCost.toLocaleString()}</span>
              </div>
              <input
                id="roi-legacy"
                type="range"
                min={30000}
                max={250000}
                step={5000}
                value={legacyPlatformCost}
                onChange={(e) => setLegacyPlatformCost(Number(e.target.value))}
                className="mt-1.5 w-full accent-[#0B4F9E]"
              />
            </div>

            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-800">
                <label htmlFor="roi-rate">Fully Loaded Security Engineer Rate ($/hr)</label>
                <span className="font-mono tabular-nums text-[#0B4F9E]">${engineerRate}/hr</span>
              </div>
              <input
                id="roi-rate"
                type="range"
                min={90}
                max={280}
                step={5}
                value={engineerRate}
                onChange={(e) => setEngineerRate(Number(e.target.value))}
                className="mt-1.5 w-full accent-[#0B4F9E]"
              />
            </div>

            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-800">
                <label htmlFor="roi-hours">Manual Audit Hours Saved per Repo</label>
                <span className="font-mono tabular-nums text-[#0B4F9E]">{hoursSavedPerRepo} hrs</span>
              </div>
              <input
                id="roi-hours"
                type="range"
                min={4}
                max={32}
                step={1}
                value={hoursSavedPerRepo}
                onChange={(e) => setHoursSavedPerRepo(Number(e.target.value))}
                className="mt-1.5 w-full accent-[#0B4F9E]"
              />
            </div>
          </div>

          <div className="grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-5 sm:grid-cols-2 lg:col-span-6">
            <div>
              <div className="text-[11px] font-semibold uppercase text-slate-500">Recommended Tier</div>
              <div className="mt-1 text-lg font-bold text-slate-950">{recommendedName}</div>
              <div className="font-mono text-sm font-semibold text-[#0B4F9E] tabular-nums">
                ${recommendedAnnual.toLocaleString()}/yr
              </div>
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase text-slate-500">Illustrative ROI Multiple</div>
              <div className="mt-1 text-3xl font-extrabold tabular-nums text-emerald-700">{roiMultiple}×</div>
              <div className="text-[11px] text-slate-500">Year-1 estimated return</div>
            </div>
            <div className="rounded-lg bg-white p-3 border border-slate-200">
              <div className="text-[10.5px] font-semibold text-slate-500">License Savings vs Legacy</div>
              <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-950">
                ${licenseSavings.toLocaleString()}
              </div>
            </div>
            <div className="rounded-lg bg-white p-3 border border-slate-200">
              <div className="text-[10.5px] font-semibold text-slate-500">Engineering Hours Reclaimed</div>
              <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-950">
                ${laborSavings.toLocaleString()}
              </div>
            </div>
            <div className="sm:col-span-2 text-[10.5px] text-slate-500">
              Note: Calculator outputs are user-editable illustrative estimates, not guaranteed savings.
            </div>
          </div>
        </div>
      </section>

      {/* Transparent $1M ARR Unit Economics Table */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="text-xs font-bold uppercase tracking-wider text-slate-500">Commercial Unit Economics (Planning Model)</div>
        <h2 className="mt-1 text-lg font-bold text-slate-950">
          Illustrative Annual Mix Scenarios to Reach $1,000,000 ARR
        </h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[600px] text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
              <tr>
                <th className="px-4 py-2.5">GTM Scenario</th>
                <th className="px-4 py-2.5">Team ($4,990/yr)</th>
                <th className="px-4 py-2.5">Defense Air-Gap ($14,500/yr)</th>
                <th className="px-4 py-2.5">Enterprise ($48,000/yr)</th>
                <th className="px-4 py-2.5">Total Customers</th>
                <th className="px-4 py-2.5">Modeled ARR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 tabular-nums">
              <tr>
                <td className="px-4 py-2.5 font-semibold text-slate-900">Enterprise-Led</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5">21</td>
                <td className="px-4 py-2.5 font-semibold">21</td>
                <td className="px-4 py-2.5 font-bold text-emerald-700">$1,008,000</td>
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-semibold text-slate-900">Mid-Market Defense</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5">69</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5 font-semibold">69</td>
                <td className="px-4 py-2.5 font-bold text-emerald-700">$1,000,500</td>
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-semibold text-slate-900">Balanced Blended Mix</td>
                <td className="px-4 py-2.5">45</td>
                <td className="px-4 py-2.5">28</td>
                <td className="px-4 py-2.5">8</td>
                <td className="px-4 py-2.5 font-semibold">81</td>
                <td className="px-4 py-2.5 font-bold text-emerald-700">$1,014,550</td>
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-semibold text-slate-900">PLG Self-Serve Volume</td>
                <td className="px-4 py-2.5">201</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5">0</td>
                <td className="px-4 py-2.5 font-semibold">201</td>
                <td className="px-4 py-2.5 font-bold text-emerald-700">$1,002,990</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p className="mt-2.5 text-[11px] text-slate-500">
          Planning math only — represents zero actual revenue. Live payment processing requires deploying <code>stripe-backend/</code> with real Stripe credentials.
        </p>
      </section>

      {/* Honest Checkout Preview Modal */}
      {activeTier && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 bg-white p-6 shadow-xl">
            <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-3">
              <div>
                <div className="text-[11px] font-bold uppercase tracking-wider text-amber-700">
                  Preview / Sandbox Mode
                </div>
                <h3 className="mt-0.5 text-base font-bold text-slate-950">
                  {activeTier.name} — {activeTier.priceLabel} {activeTier.cadence}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedTierModal(null)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <strong>Stripe secrets are not connected yet.</strong> No payment will be charged until you set{' '}
                <code>STRIPE_LINK_*</code> (zero-backend Payment Link) or <code>STRIPE_SECRET_KEY</code> +{' '}
                <code>STRIPE_WEBHOOK_SECRET</code> + <code>STRIPE_PRICE_*</code> on the Cloudflare Worker.
              </div>
            </div>

            <div className="mt-4 space-y-2.5">
              <input
                value={checkoutOrg}
                onChange={(e) => setCheckoutOrg(e.target.value)}
                placeholder="Organization name (optional)"
                className="w-full rounded-lg border border-slate-200 px-3 py-2 text-xs focus:border-[#0B4F9E] focus:outline-none"
              />
              <input
                type="email"
                value={checkoutEmail}
                onChange={(e) => setCheckoutEmail(e.target.value)}
                placeholder="Billing email (optional)"
                className="w-full rounded-lg border border-slate-200 px-3 py-2 text-xs focus:border-[#0B4F9E] focus:outline-none"
              />
              {checkoutStatusMsg && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11.5px] text-slate-700">
                  {checkoutStatusMsg}
                </div>
              )}
            </div>

            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Lock className="h-3.5 w-3.5 text-emerald-700" />
                Zero-cost Cloudflare Workers serverless billing:
              </div>
              <ul className="list-disc pl-5 space-y-1 text-[11.5px]">
                <li>Payment Link or Stripe Checkout Session (<code>POST /api/checkout</code>)</li>
                <li>Web Crypto HMAC-SHA256 webhook verification (<code>POST /api/webhook/stripe</code>)</li>
                <li>Web Crypto Ed25519 offline license signing (zero extra server!)</li>
              </ul>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => startLiveCheckout(activeTier.id)}
                disabled={checkoutBusy === activeTier.id}
                className="rounded-lg bg-[#0B4F9E] px-4 py-2 text-xs font-semibold text-white hover:bg-[#093E7D] disabled:opacity-60 cursor-pointer"
              >
                {checkoutBusy === activeTier.id ? 'Checking /api/checkout…' : 'Check Live Checkout'}
              </button>
              <button
                type="button"
                onClick={() => setSelectedTierModal(null)}
                className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                Close Preview
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { FindingSeverity, PolicyVerdict, QuantumSafetyStatus } from '../engine/types.ts';

export function downloadText(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const CopyButton: React.FC<{ text: string; label?: string; className?: string }> = ({
  text,
  label = 'Copy',
  className = '',
}) => {
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }
  };
  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:bg-slate-50 cursor-pointer ${className}`}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-500" />}
      {copied ? 'Copied' : label}
    </button>
  );
};

export const StatusBadge: React.FC<{ status: QuantumSafetyStatus }> = ({ status }) => {
  const map: Record<QuantumSafetyStatus, { label: string; cls: string }> = {
    'quantum-safe-cnsa2': { label: 'CNSA 2.0 Safe', cls: 'bg-emerald-50 text-emerald-800 border-emerald-200' },
    'quantum-safe-lower': { label: 'PQC (Below Cat-5)', cls: 'bg-teal-50 text-teal-800 border-teal-200' },
    'hybrid-transition': { label: 'Hybrid Transition', cls: 'bg-sky-50 text-sky-800 border-sky-200' },
    'classical-cnsa-gap': { label: 'CNSA Param Gap', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
    'quantum-vulnerable': { label: 'Quantum-Vulnerable', cls: 'bg-orange-50 text-orange-800 border-orange-200' },
    'broken-classical': { label: 'Broken Classical', cls: 'bg-rose-50 text-rose-800 border-rose-200' },
    informational: { label: 'Informational', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
  };
  const cfg = map[status];
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: FindingSeverity }> = ({ severity }) => {
  const cls: Record<FindingSeverity, string> = {
    critical: 'bg-rose-600 text-white',
    high: 'bg-orange-100 text-orange-800 border border-orange-200',
    medium: 'bg-amber-100 text-amber-800 border border-amber-200',
    low: 'bg-sky-100 text-sky-800 border border-sky-200',
    info: 'bg-slate-100 text-slate-600 border border-slate-200',
  };
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide ${cls[severity]}`}>
      {severity}
    </span>
  );
};

export const VerdictBadge: React.FC<{ verdict: PolicyVerdict }> = ({ verdict }) => {
  const map: Record<PolicyVerdict, { label: string; cls: string }> = {
    pass: { label: 'PASS', cls: 'bg-emerald-100 text-emerald-800' },
    conditional: { label: 'CONDITIONAL', cls: 'bg-amber-100 text-amber-800' },
    fail: { label: 'FAIL', cls: 'bg-orange-100 text-orange-800' },
    critical: { label: 'CRITICAL', cls: 'bg-rose-100 text-rose-800' },
  };
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-[10px] font-bold tracking-wider ${map[verdict].cls}`}>
      {map[verdict].label}
    </span>
  );
};

export const ScoreRing: React.FC<{ score: number; size?: number; verdict: PolicyVerdict }> = ({
  score,
  size = 56,
  verdict,
}) => {
  const stroke = 5;
  const radius = (size - stroke) / 2;
  const circ = 2 * Math.PI * radius;
  const offset = circ - (Math.max(0, Math.min(100, score)) / 100) * circ;
  const color =
    verdict === 'pass' ? '#047857' : verdict === 'conditional' ? '#B45309' : verdict === 'fail' ? '#C2410C' : '#BE123C';

  return (
    <div className="relative inline-flex items-center justify-center shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} stroke="#E2E8F0" strokeWidth={stroke} fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={color}
          strokeWidth={stroke}
          strokeDasharray={circ}
          strokeDashoffset={offset}
          strokeLinecap="round"
          fill="none"
        />
      </svg>
      <span className="absolute text-sm font-bold tabular-nums text-slate-900">{score}</span>
    </div>
  );
};

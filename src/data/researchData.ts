export interface TimelineMilestone {
  date: string;
  label: string;
  authority: string;
  detail: string;
  status: 'active' | 'urgent' | 'upcoming';
}

export const REGULATORY_TIMELINE: TimelineMilestone[] = [
  {
    date: 'Sep 11, 2026',
    label: 'EU CRA Art. 14 Reporting Live',
    authority: 'European Commission / ENISA',
    detail: '24h early warning, 72h vulnerability notice, and 14-day final report obligations apply to actively exploited flaws (fines up to €15M or 2.5% global turnover).',
    status: 'active',
  },
  {
    date: 'Dec 2, 2026',
    label: 'NSA Advisory PP-26-4956 Released',
    authority: 'NSA / CISA / ONCD',
    detail: '"Immediate Actions to Push Toward Post-Quantum" urges immediate cryptographic inventory and prioritizing firmware roots of trust ahead of hardware lifecycles.',
    status: 'active',
  },
  {
    date: 'Jan 1, 2027',
    label: 'CNSA 2.0 Procurement Gate',
    authority: 'NSA / CNSSP 15',
    detail: 'All new acquisitions for U.S. National Security Systems (NSS) must natively support ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware signing, AES-256, and SHA-384/512.',
    status: 'urgent',
  },
  {
    date: 'Late 2027',
    label: 'NIAP Cert Archiving Begins',
    authority: 'NIAP / Common Criteria',
    detail: 'Evaluated products that are only partially quantum-resistant or classically vulnerable begin certificate archiving.',
    status: 'upcoming',
  },
  {
    date: 'Dec 11, 2027',
    label: 'EU CRA Full Enforcement',
    authority: 'European Union',
    detail: 'Full secure-by-design obligations, CE marking, and mandatory machine-readable SBOM/BOM technical documentation take effect.',
    status: 'upcoming',
  },
  {
    date: '2030 / 2031',
    label: 'NIST Deprecation & CNSA Full Mandate',
    authority: 'NIST IR 8547 / CNSSP 15',
    detail: 'NIST IR 8547 deprecates RSA/ECDSA/EdDSA/DH/ECDH after 2030; legacy NSS equipment phased out Dec 31, 2030; full CNSA 2.0 required Dec 31, 2031.',
    status: 'upcoming',
  },
  {
    date: 'After 2035',
    label: 'NIST IR 8547 Disallowance',
    authority: 'NIST',
    detail: 'Quantum-vulnerable public-key algorithms disallowed across federal standards regardless of classical key size.',
    status: 'upcoming',
  },
];

export interface ComparisonRow {
  capability: string;
  cbomkit: string;
  enterprisePlatforms: string;
  pqgate: string;
}

export const COMPETITOR_MATRIX: ComparisonRow[] = [
  {
    capability: '100% Local-First / Air-Gapped Browser + CLI',
    cbomkit: 'CLI / SonarQube',
    enterprisePlatforms: 'Often cloud agent / SaaS',
    pqgate: 'Zero bytes transmitted',
  },
  {
    capability: 'CycloneDX 1.6 & 1.7 CBOM Validator + Converter',
    cbomkit: '1.6 generator only',
    enterprisePlatforms: 'Partial / proprietary',
    pqgate: 'Generate, validate & convert',
  },
  {
    capability: 'Built-in X.509 ASN.1 DER Inspector (Post-2030 Flags)',
    cbomkit: 'Separate tool needed',
    enterprisePlatforms: 'Yes (agent-based)',
    pqgate: 'Instant in-browser + CLI',
  },
  {
    capability: 'CNSA 2.0 + NIST IR 8547 + EU CRA + BSI Scoring',
    cbomkit: 'Raw JSON output',
    enterprisePlatforms: 'Add-on modules',
    pqgate: '4 frameworks out of the box',
  },
  {
    capability: 'Interactive Mosca Theorem (X+Y>Z) HNDL Queue',
    cbomkit: 'No',
    enterprisePlatforms: 'Opaque risk score',
    pqgate: 'Live sliders & transparent math',
  },
  {
    capability: 'Copy-Paste Remediation Patches (8 Ecosystems)',
    cbomkit: 'No',
    enterprisePlatforms: 'High-level guidance',
    pqgate: 'Before/after code & configs',
  },
  {
    capability: 'SARIF v2.1.0 + Printable Procurement Dossier',
    cbomkit: 'No dossier',
    enterprisePlatforms: 'Enterprise tier',
    pqgate: '1-click HTML + SHA-256 manifest',
  },
  {
    capability: 'Typical Annual Cost',
    cbomkit: 'Free OSS (+eng time)',
    enterprisePlatforms: '$100,000+ / yr (custom)',
    pqgate: '$0 OSS CLI · $4,990–$48,000/yr',
  },
];

export interface PricingTier {
  id: string;
  name: string;
  priceLabel: string;
  cadence: string;
  tagline: string;
  highlighted?: boolean;
  cta: string;
  features: string[];
  targetBuyer: string;
}

export const PRICING_TIERS: PricingTier[] = [
  {
    id: 'oss',
    name: 'Solo / OSS CLI',
    priceLabel: '$0',
    cadence: 'forever · Apache 2.0 CLI',
    tagline: 'For engineers auditing a single repo ahead of the Jan 1, 2027 deadline.',
    cta: 'Start Scanning Locally',
    targetBuyer: 'Individual security & DevOps engineers',
    features: [
      'Unlimited local browser & CLI scans',
      '45+ multi-language & config crypto rules',
      'Pure-TS X.509 PEM certificate parser',
      'CycloneDX 1.6 & 1.7 CBOM JSON export',
      'SARIF v2.1.0 GitHub Code Scanning output',
      'Zero telemetry, zero signup required',
    ],
  },
  {
    id: 'team',
    name: 'Team Pre-Gate',
    priceLabel: '$4,990',
    cadence: '/year ($499/mo)',
    tagline: 'Continuous CI/CD policy gates for SaaS & product security teams.',
    cta: 'Preview License Checkout',
    targetBuyer: 'VP Eng / AppSec teams (up to 10 seats)',
    features: [
      'Everything in Solo / OSS CLI',
      'Baseline vs PR drift gating (--diff)',
      '10 team seats & policy preset packs',
      'Automated GitHub Action & GitLab CI templates',
      'CSV Asset Register & GRC import packs',
      'Email onboarding & quarterly rule updates',
    ],
  },
  {
    id: 'airgap',
    name: 'Defense Air-Gap',
    priceLabel: '$14,500',
    cadence: '/year · unlimited offline seats',
    tagline: 'Built for defense contractors, NSS suppliers & critical infrastructure.',
    highlighted: true,
    cta: 'Generate Procurement Quote',
    targetBuyer: 'CISO / Defense Subcontractors / Embedded OEMs',
    features: [
      'Signed Ed25519 offline air-gapped license key',
      'Unlimited repos, binaries & offline workstations',
      'Procurement-ready CNSA 2.0 HTML/PDF Dossier',
      'SHA-256 tamper-evident evidence manifests',
      'Custom CNSA 2.0 + BSI TR-02102 + EU CRA rules',
      'Priority remediation engineering support',
    ],
  },
  {
    id: 'enterprise',
    name: 'Enterprise Fleet',
    priceLabel: '$48,000',
    cadence: '/year · multi-division',
    tagline: '50–70% below typical six-figure legacy PQC discovery platforms.',
    cta: 'Contact / Request Pilot',
    targetBuyer: 'Fortune 1000 Security, Banks, Tier-1 Aerospace',
    features: [
      'Multi-division air-gapped & CI fleet licensing',
      'Custom policy rule authoring & OID extensions',
      'Quarterly executive Mosca HNDL board briefings',
      'Dedicated PQC migration architect hours',
      'Reseller / MSSP white-label option available',
      'MSA, security questionnaire & W-9 / invoicing',
    ],
  },
];

export const RESEARCH_CITATIONS = [
  {
    title: 'NSA Advisory PP-26-4956: "Immediate Actions to Push Toward Post-Quantum"',
    org: 'NSA / CISA / ONCD',
    date: 'December 2, 2026',
    url: 'https://www.nsa.gov',
    takeaway: 'Accelerates CNSA 2.0 inventory urgency and flags firmware signing / roots of trust as highest replacement friction.',
  },
  {
    title: 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards',
    org: 'NIST',
    date: 'Finalized / Transition Baseline',
    url: 'https://csrc.nist.gov',
    takeaway: 'Deprecates RSA, ECDSA, EdDSA, DH, and ECDH after 2030; disallows them after 2035 regardless of classical key size.',
  },
  {
    title: 'FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS)',
    org: 'NIST CSOR',
    date: '2024–2026 Standards',
    url: 'https://csrc.nist.gov',
    takeaway: 'Defines standardized OIDs under 2.16.840.1.101.3.4.* and RFC 8708 stateful hash-based firmware signatures.',
  },
  {
    title: 'OWASP CycloneDX v1.6 & v1.7 CBOM Specification',
    org: 'OWASP CycloneDX',
    date: '2024–2026',
    url: 'https://cyclonedx.org/capabilities/cbom/',
    takeaway: 'Standardizes cryptographic-asset components, cryptoProperties, algorithmFamily (v1.7), OIDs, and nistQuantumSecurityLevel.',
  },
  {
    title: 'Mosca’s Theorem & Harvest-Now-Decrypt-Later (X + Y > Z)',
    org: 'Dr. Michele Mosca / ETSI / Academic Literature',
    date: 'Foundational Risk Framework',
    url: 'https://globalriskinstitute.org',
    takeaway: 'Quantifies immediate retroactive exposure whenever data shelf-life (X) plus migration duration (Y) exceeds CRQC horizon (Z).',
  },
  {
    title: 'EU Cyber Resilience Act (CRA) — Regulation (EU) 2024/2847',
    org: 'European Union / ENISA',
    date: 'Art. 14 Active Sep 11, 2026 · Full Dec 11, 2027',
    url: 'https://digital-strategy.ec.europa.eu',
    takeaway: 'Mandates state-of-the-art crypto, machine-readable BOMs, and 24h/72h reporting with penalties up to €15M or 2.5% global turnover.',
  },
];

export const FAQ_ITEMS = [
  {
    q: 'Does PQGate upload my source code, certificates, or keys anywhere?',
    a: 'No. Both the browser workbench and the Node.js CLI execute 100% locally. Zero analytics scripts, zero telemetry beacons, and zero outbound network calls are made during scanning or export.',
  },
  {
    q: 'Why does CNSA 2.0 fail SHA-256, AES-128, and ML-KEM-768?',
    a: 'Under CNSSP 15 / CNSA 2.0, U.S. National Security Systems require Category 5 parameters: ML-KEM-1024, ML-DSA-87, HSS/LMS or XMSS for firmware signing, AES-256, and SHA-384/SHA-512. Commercial NIST IR 8547 workloads may still permit SHA-256, AES-128, and ML-KEM-768 — which is why PQGate scores all four frameworks side by side.',
  },
  {
    q: 'Is PQGate a substitute for FIPS 140-3 lab certification or legal counsel?',
    a: 'No. PQGate produces deterministic engineering evidence, CycloneDX CBOMs, and gap assessments to accelerate remediation and procurement preparation. Formal compliance sign-off requires qualified assessors and FIPS 140-3 validated cryptographic modules.',
  },
  {
    q: 'How do offline Air-Gapped licenses work?',
    a: 'Paid licenses use Ed25519 asymmetric signatures generated by our deployable Stripe webhook backend. Verification happens offline with the embedded public key — no license phone-home server is required.',
  },
  {
    q: 'Can PQGate import CBOM files generated by PQCA CBOMkit or cdxgen?',
    a: 'Yes. Drop any CycloneDX 1.6 or 1.7 JSON document into the Import / Diff tab to validate schema completeness, convert between 1.6 and 1.7, and run CNSA 2.0 / NIST IR 8547 / EU CRA / BSI scoring.',
  },
];

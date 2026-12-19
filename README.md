# PQGate — Local-First Post-Quantum Cryptography & CNSA 2.0 Workbench

**Live Web Workbench (100% client-side, 0 external requests):** https://davis1233798.github.io/pqgate/

> **Air-gapped · Zero telemetry · Zero uploads**  
> Scan source repositories, TLS/SSH configurations, firmware scripts, and X.509 PEM certificates into validated **CycloneDX 1.6 & 1.7 CBOMs**, score **NSA CNSA 2.0**, **NIST IR 8547**, **EU CRA**, and **BSI TR-02102-1** simultaneously, prioritize Harvest-Now-Decrypt-Later exposure via **Mosca's Theorem (`X + Y > Z`)**, and export SARIF v2.1.0 + printable HTML procurement dossiers.

## Try Instantly

- **Browser Workbench:** [https://davis1233798.github.io/pqgate/](https://davis1233798.github.io/pqgate/) — paste code or drop a local folder / `.pem` certificate; **zero bytes leave your browser**.
- **CLI (Zero Runtime Dependencies, Node 20+):**

```bash
# Run directly via GitHub (no global install needed)
npx github:Davis1233798/pqgate scan ./path/to/repo --format summary

# Or download standalone pqgate.mjs from GitHub Releases
node ./cli/pqgate.mjs scan ./tests/fixtures/defense-gateway --format summary
node ./cli/pqgate.mjs scan ./path/to/repo --format cyclonedx-1.7 --output cbom.cdx.json
node ./cli/pqgate.mjs scan ./path/to/repo --policy cnsa2 --format sarif --output pqgate.sarif --fail-on critical
node ./cli/pqgate.mjs diff baseline.cdx.json cbom.cdx.json
```

## GitHub Actions Policy Gate

```yaml
- uses: Davis1233798/pqgate/action@v1.0.0
  with:
    path: '.'
    policy: 'cnsa2'
    fail-on: 'critical'
```

## Measured Fixture Benchmarks

| Fixture | Files | Findings | X.509 Certs | Time | CNSA 2.0 | NIST IR 8547 | EU CRA | BSI TR-02102 | CBOM 1.7 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `tests/fixtures/defense-gateway` | 6 | 30 | 1 (RSA-2048, exp. 2035) | 15.3 ms | `0/100` CRITICAL | `31/100` CRITICAL | `51/100` CRITICAL | `45/100` CRITICAL | Valid (89%) |
| `tests/fixtures/fintech-api` | 3 | 7 | 1 (ECDSA P-256, exp. 2032) | 17.0 ms | `0/100` CRITICAL | `29/100` CRITICAL | `48/100` CRITICAL | `42/100` CRITICAL | Valid (90%) |
| `tests/fixtures/cnsa2-reference` | 2 | 13 | 0 | 18.9 ms | `100/100` PASS | `100/100` PASS | `100/100` PASS | `100/100` PASS | Valid (93%) |

See generated sample outputs in [`examples/`](./examples/) and the latest [GitHub Release](https://github.com/Davis1233798/pqgate/releases).

## Local Development

```bash
npm install
npm run dev      # http://127.0.0.1:4179/
npm run build    # TypeScript check + Vite app + standalone cli/pqgate.mjs
npm test         # 16/16 Vitest unit, X.509, license & CLI integration tests
```

## Repository Layout

- `src/engine/` — Pure-TypeScript scanner (45+ rules), verified OID catalog, ASN.1 DER X.509 parser, CycloneDX 1.6/1.7 CBOM engine, 4-framework policy engine, Mosca scorer, remediation library, diff engine, and exporters.
- `src/components/` — Overview landing page (live Jan 1, 2027 countdown & instant snippet scanner), full engineering Workbench, Pricing & ROI Calculator, and Standards/CLI Docs.
- `src/cli/main.ts` → `cli/pqgate.mjs` — Bundled zero-dependency Node.js CLI sharing the exact same engine rules.
- `action/action.yml` — Reusable GitHub Actions composite action.
- `stripe-backend/` — Deployable zero-dependency Node.js Stripe Checkout + HMAC-SHA256 webhook + Ed25519 offline license server scaffold.
- `examples/` — Sample generated dossier, CycloneDX 1.7 CBOM, SARIF v2.1.0, CSV, SHA-256 manifest, and executive 1-pager.
- `tests/` — Vitest suite + public OpenSSL 3.2.4 generated self-signed X.509 fixture certificates.

## Disclaimer

PQGate produces deterministic engineering evidence and gap assessments. It is **not** legal advice or accredited FIPS 140-3 laboratory certification. Commercial checkout in the static web build runs in preview/sandbox mode until live Stripe keys are deployed in `stripe-backend/`.

## License

[Apache-2.0](./LICENSE)

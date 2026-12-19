import { getAlgorithm } from './oidCatalog.ts';
import type {
  CBOMComponent,
  CBOMDocument,
  CBOMValidationIssue,
  CBOMValidationReport,
  QuantumSafetyStatus,
  ScanFinding,
  X509CertificateInfo,
} from './types.ts';

function deterministicUuid(seed: string): string {
  // Pure JS FNV-1a expanded deterministic UUID v4-shaped string for reproducible CBOM builds
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  let h3 = 0x85ebca6b;
  let h4 = 0xc2b2ae35;
  for (let i = 0; i < seed.length; i++) {
    const c = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
    h3 = Math.imul(h3 ^ (c * 31), 0xc2b2ae35) >>> 0;
    h4 = Math.imul(h4 ^ (c ^ 0x5a), 0x27d4eb2f) >>> 0;
  }
  const hex =
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    h3.toString(16).padStart(8, '0') +
    h4.toString(16).padStart(8, '0');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

function defaultCryptoFunctions(primitive: string): string[] {
  switch (primitive) {
    case 'kem':
      return ['encapsulate', 'decapsulate', 'keygen'];
    case 'key-agree':
      return ['keyderive', 'keygen'];
    case 'signature':
      return ['sign', 'verify', 'keygen'];
    case 'hash':
      return ['digest'];
    case 'ae':
      return ['encrypt', 'decrypt', 'tag'];
    case 'block-cipher':
    case 'stream-cipher':
      return ['encrypt', 'decrypt'];
    case 'pke':
      return ['encrypt', 'decrypt', 'sign', 'verify'];
    default:
      return ['other'];
  }
}

export function generateCBOM(
  projectName: string,
  findings: ScanFinding[],
  certificates: X509CertificateInfo[],
  specVersion: '1.6' | '1.7',
  timestamp = new Date().toISOString(),
  inputDigest = '',
): CBOMDocument {
  const algoMap = new Map<string, { finding: ScanFinding; occurrences: Array<{ location: string; line: number; symbol: string; additionalContext: string }> }>();
  const components: CBOMComponent[] = [];
  const dependencies: Array<{ ref: string; dependsOn: string[] }> = [];
  const rootRef = `app:${slug(projectName) || 'target'}`;
  const rootDeps: string[] = [];

  for (const f of findings) {
    if (f.sourceKind === 'x509-cert') continue;
    const key = f.algorithmId;
    if (!algoMap.has(key)) {
      algoMap.set(key, { finding: f, occurrences: [] });
    }
    algoMap.get(key)!.occurrences.push({
      location: f.filePath,
      line: f.line,
      symbol: f.algorithmName,
      additionalContext: f.snippet.slice(0, 120),
    });
  }

  // Algorithm components
  for (const [algoId, entry] of algoMap.entries()) {
    const f = entry.finding;
    const meta = getAlgorithm(algoId);
    const bomRef = `crypto:alg:${slug(algoId)}`;
    rootDeps.push(bomRef);

    const isKeyMat = meta.primitive === 'private-key';
    const isProto = meta.primitive === 'protocol';

    const comp: CBOMComponent = {
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: meta.canonicalName,
      description: meta.deprecationNote,
      cryptoProperties: isKeyMat
        ? {
            assetType: 'related-crypto-material',
            relatedCryptoMaterialProperties: {
              type: 'private-key',
              state: 'active',
            },
          }
        : isProto
          ? {
              assetType: 'protocol',
              oid: meta.oid,
              algorithmProperties: {
                primitive: 'other',
                nistQuantumSecurityLevel: meta.nistQuantumSecurityLevel,
                ...(specVersion === '1.7' ? { algorithmFamily: meta.family } : {}),
              },
            }
          : {
              assetType: 'algorithm',
              oid: meta.oid,
              algorithmProperties: {
                primitive: meta.primitive === 'library' ? 'other' : meta.primitive,
                parameterSetIdentifier: meta.parameterSet,
                curve: meta.curve,
                mode: meta.mode,
                cryptoFunctions: defaultCryptoFunctions(meta.primitive),
                nistQuantumSecurityLevel: meta.nistQuantumSecurityLevel,
                ...(specVersion === '1.7' ? { algorithmFamily: meta.family } : {}),
              },
            },
      evidence: {
        occurrences: entry.occurrences,
      },
      properties: [
        { name: 'pqgate:algorithmId', value: meta.id },
        { name: 'pqgate:quantumStatus', value: meta.quantumStatus },
        { name: 'pqgate:cnsa2Compliant', value: String(meta.cnsa2Compliant) },
        { name: 'pqgate:nist8547Compliant', value: String(meta.nist8547Compliant) },
        { name: 'pqgate:standardRef', value: meta.standardRef },
        { name: 'pqgate:ruleId', value: f.ruleId },
      ],
    };
    components.push(comp);
  }

  // X.509 Certificate components + dependency edges
  for (const cert of certificates) {
    const certRef = `crypto:cert:${slug(cert.id)}`;
    const algRef = `crypto:alg:${slug(cert.algorithmId)}`;
    rootDeps.push(certRef);

    // Ensure backing algorithm component exists even if cert was sole occurrence
    if (!algoMap.has(cert.algorithmId)) {
      const meta = getAlgorithm(cert.algorithmId);
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': algRef,
        name: meta.canonicalName,
        description: meta.deprecationNote,
        cryptoProperties: {
          assetType: 'algorithm',
          oid: meta.oid ?? cert.publicKeyAlgorithmOid,
          algorithmProperties: {
            primitive: meta.primitive === 'library' ? 'other' : meta.primitive,
            parameterSetIdentifier: cert.keySizeBits ? String(cert.keySizeBits) : meta.parameterSet,
            curve: cert.curveName ?? meta.curve,
            cryptoFunctions: defaultCryptoFunctions(meta.primitive),
            nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
            ...(specVersion === '1.7' ? { algorithmFamily: meta.family } : {}),
          },
        },
        evidence: {
          occurrences: [{ location: cert.filePath, line: 1, symbol: cert.commonName }],
        },
        properties: [
          { name: 'pqgate:algorithmId', value: meta.id },
          { name: 'pqgate:quantumStatus', value: meta.quantumStatus },
          { name: 'pqgate:cnsa2Compliant', value: String(meta.cnsa2Compliant) },
          { name: 'pqgate:standardRef', value: meta.standardRef },
        ],
      });
      algoMap.set(cert.algorithmId, {
        finding: {
          id: `cert-alg-${cert.id}`,
          ruleId: 'PQG-CERT-ALG',
          algorithmId: cert.algorithmId,
          algorithmName: meta.canonicalName,
          family: meta.family,
          primitive: meta.primitive,
          oid: meta.oid,
          nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
          quantumStatus: cert.quantumStatus,
          severity: 'high',
          confidence: 'high',
          context: 'certificate',
          filePath: cert.filePath,
          line: 1,
          column: 1,
          snippet: cert.commonName,
          title: meta.canonicalName,
          rationale: meta.deprecationNote,
          language: 'x509-pem',
          sourceKind: 'x509-cert',
        },
        occurrences: [],
      });
    }

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': certRef,
      name: `X.509: ${cert.commonName}`,
      description: `Issued by ${cert.issuer} · Valid ${cert.notBefore} to ${cert.notAfter}`,
      cryptoProperties: {
        assetType: 'certificate',
        oid: cert.signatureAlgorithmOid,
        certificateProperties: {
          subjectName: cert.subject,
          issuerName: cert.issuer,
          notValidBefore: cert.notBefore,
          notValidAfter: cert.notAfter,
          signatureAlgorithmRef: algRef,
          subjectPublicKeyRef: algRef,
          certificateFormat: 'X.509',
          certificateExtension: 'pem',
        },
      },
      evidence: {
        occurrences: [{ location: cert.filePath, line: 1, symbol: cert.commonName }],
      },
      properties: [
        { name: 'pqgate:algorithmId', value: cert.algorithmId },
        { name: 'pqgate:quantumStatus', value: cert.quantumStatus },
        { name: 'pqgate:expiresAfter2030', value: String(cert.expiresAfter2030) },
        { name: 'pqgate:serialNumber', value: cert.serialNumber },
      ],
    });
    dependencies.push({ ref: certRef, dependsOn: [algRef] });
  }

  dependencies.unshift({ ref: rootRef, dependsOn: Array.from(new Set(rootDeps)) });

  return {
    bomFormat: 'CycloneDX',
    specVersion,
    serialNumber: deterministicUuid(`${projectName}:${specVersion}:${inputDigest}:${components.length}`),
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            author: 'PQGate (Local-First PQC Workbench)',
            name: 'pqgate-scanner',
            version: '1.0.0',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: projectName,
        version: '1.0.0',
      },
      properties: [
        { name: 'pqgate:specProfile', value: specVersion === '1.7' ? 'CycloneDX-1.7-CBOM' : 'CycloneDX-1.6-CBOM' },
        { name: 'pqgate:policyBaseline', value: 'CNSA-2.0 / NIST-IR-8547 / EU-CRA / BSI-TR-02102' },
        ...(inputDigest ? [{ name: 'pqgate:inputSha256', value: inputDigest }] : []),
      ],
    },
    components,
    dependencies,
  };
}

export function validateCBOM(doc: unknown): CBOMValidationReport {
  const issues: CBOMValidationIssue[] = [];
  if (!doc || typeof doc !== 'object') {
    return {
      valid: false,
      specVersionDetected: 'unknown',
      componentCount: 0,
      cryptoAssetCount: 0,
      issues: [{ severity: 'error', path: '$', message: 'Document must be a JSON object.' }],
      completenessScore: 0,
    };
  }

  const d = doc as Record<string, unknown>;
  if (d.bomFormat !== 'CycloneDX') {
    issues.push({ severity: 'error', path: '$.bomFormat', message: 'Expected bomFormat to equal "CycloneDX".' });
  }
  const specVersion = typeof d.specVersion === 'string' ? d.specVersion : 'unknown';
  if (specVersion !== '1.6' && specVersion !== '1.7') {
    issues.push({
      severity: specVersion === '1.5' || specVersion === '1.4' ? 'warning' : 'error',
      path: '$.specVersion',
      message: `CBOM requires CycloneDX 1.6 or 1.7 (detected "${specVersion}").`,
    });
  }

  const components = Array.isArray(d.components) ? (d.components as Array<Record<string, unknown>>) : [];
  const refs = new Set<string>();
  let cryptoAssetCount = 0;
  let enrichedFields = 0;
  let expectedFields = 0;

  components.forEach((comp, idx) => {
    const p = `$.components[${idx}]`;
    const ref = typeof comp['bom-ref'] === 'string' ? comp['bom-ref'] : '';
    if (ref) refs.add(ref);
    else issues.push({ severity: 'warning', path: `${p}.bom-ref`, message: 'Missing bom-ref identifier.' });

    if (comp.type !== 'cryptographic-asset') return;
    cryptoAssetCount += 1;

    const cp = comp.cryptoProperties as Record<string, unknown> | undefined;
    if (!cp || typeof cp !== 'object') {
      issues.push({ severity: 'error', path: `${p}.cryptoProperties`, message: 'Missing cryptoProperties on cryptographic-asset.' });
      return;
    }

    const assetType = cp.assetType;
    if (!['algorithm', 'certificate', 'protocol', 'related-crypto-material'].includes(String(assetType))) {
      issues.push({
        severity: 'error',
        path: `${p}.cryptoProperties.assetType`,
        message: `Invalid assetType "${String(assetType)}".`,
      });
    }

    if (assetType === 'algorithm') {
      expectedFields += 4;
      const ap = cp.algorithmProperties as Record<string, unknown> | undefined;
      if (!ap) {
        issues.push({ severity: 'error', path: `${p}.cryptoProperties.algorithmProperties`, message: 'Missing algorithmProperties.' });
      } else {
        if (typeof ap.primitive === 'string') enrichedFields += 1;
        if (typeof ap.nistQuantumSecurityLevel === 'number') enrichedFields += 1;
        else issues.push({ severity: 'warning', path: `${p}.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel`, message: 'Missing nistQuantumSecurityLevel (0-5).' });
        if (typeof cp.oid === 'string' && cp.oid.length > 0) enrichedFields += 1;
        else issues.push({ severity: 'warning', path: `${p}.cryptoProperties.oid`, message: 'Missing unambiguous OID for algorithm asset.' });
        if (typeof ap.parameterSetIdentifier === 'string' || typeof ap.curve === 'string') enrichedFields += 1;
      }
    } else if (assetType === 'certificate') {
      expectedFields += 2;
      const certP = cp.certificateProperties as Record<string, unknown> | undefined;
      if (certP?.subjectName) enrichedFields += 1;
      if (certP?.notValidAfter) enrichedFields += 1;
      else issues.push({ severity: 'warning', path: `${p}.cryptoProperties.certificateProperties.notValidAfter`, message: 'Missing certificate expiration timestamp.' });
    }
  });

  // Check metadata root ref + dependency refs
  const metaComp = (d.metadata as Record<string, unknown> | undefined)?.component as Record<string, unknown> | undefined;
  if (metaComp && typeof metaComp['bom-ref'] === 'string') {
    refs.add(metaComp['bom-ref']);
  }

  if (Array.isArray(d.dependencies)) {
    for (let i = 0; i < d.dependencies.length; i++) {
      const dep = d.dependencies[i] as Record<string, unknown>;
      if (Array.isArray(dep.dependsOn)) {
        for (const target of dep.dependsOn) {
          if (typeof target === 'string' && !refs.has(target)) {
            issues.push({
              severity: 'warning',
              path: `$.dependencies[${i}].dependsOn`,
              message: `Dangling dependency reference "${target}".`,
            });
          }
        }
      }
    }
  }

  const completenessScore = expectedFields === 0 ? (cryptoAssetCount > 0 ? 70 : 0) : Math.round((enrichedFields / expectedFields) * 100);
  const valid = !issues.some((i) => i.severity === 'error');

  return {
    valid,
    specVersionDetected: specVersion,
    componentCount: components.length,
    cryptoAssetCount,
    issues,
    completenessScore,
  };
}

export function convertCBOMVersion(doc: CBOMDocument, target: '1.6' | '1.7'): CBOMDocument {
  const cloned: CBOMDocument = JSON.parse(JSON.stringify(doc));
  cloned.specVersion = target;
  for (const comp of cloned.components) {
    if (comp.cryptoProperties.algorithmProperties) {
      if (target === '1.7') {
        if (!comp.cryptoProperties.algorithmProperties.algorithmFamily) {
          comp.cryptoProperties.algorithmProperties.algorithmFamily = inferFamilyFromName(comp.name);
        }
      } else {
        delete comp.cryptoProperties.algorithmProperties.algorithmFamily;
      }
    }
  }
  if (cloned.metadata.properties) {
    const idx = cloned.metadata.properties.findIndex((p) => p.name === 'pqgate:specProfile');
    const val = target === '1.7' ? 'CycloneDX-1.7-CBOM' : 'CycloneDX-1.6-CBOM';
    if (idx >= 0) cloned.metadata.properties[idx].value = val;
    else cloned.metadata.properties.push({ name: 'pqgate:specProfile', value: val });
  }
  return cloned;
}

function inferFamilyFromName(name: string): string {
  const u = name.toUpperCase();
  if (u.includes('ML-KEM')) return 'ML-KEM';
  if (u.includes('ML-DSA')) return 'ML-DSA';
  if (u.includes('SLH-DSA') || u.includes('SPHINCS')) return 'SLH-DSA';
  if (u.includes('LMS') || u.includes('HSS')) return 'LMS';
  if (u.includes('XMSS')) return 'XMSS';
  if (u.includes('RSA')) return 'RSA';
  if (u.includes('ECDSA')) return 'ECDSA';
  if (u.includes('ED25519') || u.includes('ED448')) return 'EdDSA';
  if (u.includes('ECDH') || u.includes('X25519')) return 'ECDH';
  if (u.includes('AES')) return 'AES';
  if (u.includes('SHA-384') || u.includes('SHA-512') || u.includes('SHA-256')) return 'SHA-2';
  return 'Other';
}

export function findingsFromImportedCBOM(doc: CBOMDocument, sourceName = 'imported-cbom.json'): ScanFinding[] {
  const findings: ScanFinding[] = [];
  let seq = 0;
  for (const comp of doc.components ?? []) {
    if (comp.type !== 'cryptographic-asset') continue;
    const lowerName = comp.name.toLowerCase();
    const qLevel = comp.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? 0;
    const explicitAlgId = comp.properties?.find((p) => p.name === 'pqgate:algorithmId')?.value;

    let algoId = explicitAlgId ?? 'rsa-generic';
    if (!explicitAlgId) {
      if (lowerName.includes('ml-kem-1024')) algoId = 'ml-kem-1024';
      else if (lowerName.includes('ml-kem-768')) algoId = 'ml-kem-768';
      else if (lowerName.includes('ml-kem-512')) algoId = 'ml-kem-512';
      else if (lowerName.includes('ml-dsa-87')) algoId = 'ml-dsa-87';
      else if (lowerName.includes('ml-dsa-65')) algoId = 'ml-dsa-65';
      else if (lowerName.includes('ml-dsa-44')) algoId = 'ml-dsa-44';
      else if (lowerName.includes('slh-dsa')) algoId = 'slh-dsa';
      else if (lowerName.includes('lms') || lowerName.includes('hss')) algoId = 'hss-lms';
      else if (lowerName.includes('xmss')) algoId = 'xmss';
      else if (lowerName.includes('x25519mlkem768')) algoId = 'x25519mlkem768';
      else if (lowerName.includes('aes-256-gcm')) algoId = 'aes-256-gcm';
      else if (lowerName.includes('aes-128')) algoId = 'aes-128';
      else if (lowerName.includes('sha-384')) algoId = 'sha-384';
      else if (lowerName.includes('sha-512')) algoId = 'sha-512';
      else if (lowerName.includes('sha-256')) algoId = 'sha-256';
      else if (lowerName.includes('sha-1') || lowerName.includes('sha1')) algoId = 'sha-1';
      else if (lowerName.includes('md5')) algoId = 'md5';
      else if (lowerName.includes('ed25519')) algoId = 'ed25519';
      else if (lowerName.includes('ecdsa') && lowerName.includes('384')) algoId = 'ecdsa-p384';
      else if (lowerName.includes('ecdsa')) algoId = 'ecdsa-p256';
      else if (lowerName.includes('rsa') && lowerName.includes('4096')) algoId = 'rsa-4096';
      else if (lowerName.includes('rsa') && lowerName.includes('3072')) algoId = 'rsa-3072';
      else if (lowerName.includes('rsa') && lowerName.includes('1024')) algoId = 'rsa-1024';
      else if (lowerName.includes('rsa')) algoId = 'rsa-2048';
      else if (lowerName.includes('x25519')) algoId = 'x25519';
      else if (lowerName.includes('ecdh')) algoId = 'ecdh';
      else if (lowerName.includes('dh')) algoId = 'dh';
    }

    const meta = getAlgorithm(algoId);
    const occurrences = comp.evidence?.occurrences ?? [{ location: sourceName, line: 1 }];
    for (const occ of occurrences) {
      seq += 1;
      const status: QuantumSafetyStatus = meta.quantumStatus;
      findings.push({
        id: `imp-${seq}`,
        ruleId: 'PQG-CBOM-IMP',
        algorithmId: meta.id,
        algorithmName: comp.name || meta.canonicalName,
        family: meta.family,
        primitive: meta.primitive,
        oid: comp.cryptoProperties?.oid ?? meta.oid,
        parameterSet: comp.cryptoProperties?.algorithmProperties?.parameterSetIdentifier ?? meta.parameterSet,
        curve: comp.cryptoProperties?.algorithmProperties?.curve ?? meta.curve,
        mode: comp.cryptoProperties?.algorithmProperties?.mode ?? meta.mode,
        nistQuantumSecurityLevel: (qLevel || meta.nistQuantumSecurityLevel) as 0 | 1 | 2 | 3 | 4 | 5,
        quantumStatus: status,
        severity:
          status === 'broken-classical'
            ? 'critical'
            : status === 'quantum-vulnerable'
              ? 'high'
              : status === 'classical-cnsa-gap'
                ? 'medium'
                : status === 'hybrid-transition' || status === 'quantum-safe-lower'
                  ? 'low'
                  : 'info',
        confidence: 'high',
        context:
          meta.primitive === 'kem' || meta.primitive === 'key-agree'
            ? 'key-exchange'
            : meta.primitive === 'signature'
              ? 'digital-signature'
              : meta.primitive === 'hash'
                ? 'hashing'
                : 'general',
        filePath: occ.location || sourceName,
        line: occ.line ?? 1,
        column: 1,
        snippet: `Imported CycloneDX ${doc.specVersion} asset (${comp['bom-ref']})`,
        title: `CBOM asset: ${comp.name}`,
        rationale: meta.deprecationNote,
        language: `cyclonedx-${doc.specVersion}`,
        sourceKind: 'cbom-import',
      });
    }
  }
  return findings;
}

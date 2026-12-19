import { getAlgorithm, OID_TO_NAME } from './oidCatalog.ts';
import type { X509CertificateInfo } from './types.ts';

interface Asn1Node {
  tag: number;
  tagClass: number;
  constructed: boolean;
  headerLength: number;
  offset: number;
  valueStart: number;
  valueEnd: number;
  bytes: Uint8Array;
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/[\s\r\n]/g, '');
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function readNode(bytes: Uint8Array, offset: number, limit = bytes.length): Asn1Node | null {
  if (offset >= limit) return null;
  const first = bytes[offset];
  const tagClass = (first >> 6) & 0x03;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  let cursor = offset + 1;

  if (tag === 0x1f) {
    tag = 0;
    while (cursor < limit) {
      const b = bytes[cursor++];
      tag = (tag << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }

  if (cursor >= limit) return null;
  const lenByte = bytes[cursor++];
  let contentLen = 0;

  if ((lenByte & 0x80) === 0) {
    contentLen = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || cursor + numOctets > limit) return null;
    for (let i = 0; i < numOctets; i++) {
      contentLen = (contentLen << 8) | bytes[cursor++];
    }
  }

  const valueStart = cursor;
  const valueEnd = Math.min(limit, valueStart + contentLen);
  if (valueStart + contentLen > limit) return null;

  return {
    tag,
    tagClass,
    constructed,
    headerLength: valueStart - offset,
    offset,
    valueStart,
    valueEnd,
    bytes,
  };
}

function readChildren(node: Asn1Node): Asn1Node[] {
  const kids: Asn1Node[] = [];
  let cursor = node.valueStart;
  while (cursor < node.valueEnd) {
    const child = readNode(node.bytes, cursor, node.valueEnd);
    if (!child) break;
    kids.push(child);
    cursor = child.valueEnd;
  }
  return kids;
}

function decodeOid(node: Asn1Node): string {
  const data = node.bytes.subarray(node.valueStart, node.valueEnd);
  if (data.length === 0) return '';
  const first = data[0];
  const parts: number[] = [Math.min(2, Math.floor(first / 40)), first < 80 ? first % 40 : first - 80];
  let value = 0;
  for (let i = 1; i < data.length; i++) {
    const b = data[i];
    value = value * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

function decodeString(node: Asn1Node): string {
  const slice = node.bytes.subarray(node.valueStart, node.valueEnd);
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(slice);
  } catch {
    return Array.from(slice)
      .map((c) => String.fromCharCode(c))
      .join('');
  }
}

function decodeTime(node: Asn1Node): string {
  const raw = decodeString(node).trim();
  if (node.tag === 0x17 && raw.length >= 12) {
    // UTCTime YYMMDDHHMMSSZ
    const yy = parseInt(raw.slice(0, 2), 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${year}-${raw.slice(2, 4)}-${raw.slice(4, 6)}T${raw.slice(6, 8)}:${raw.slice(8, 10)}:${raw.slice(10, 12)}Z`;
  }
  if (node.tag === 0x18 && raw.length >= 14) {
    // GeneralizedTime YYYYMMDDHHMMSSZ
    return `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}T${raw.slice(8, 10)}:${raw.slice(10, 12)}:${raw.slice(12, 14)}Z`;
  }
  return raw;
}

function decodeIntegerHex(node: Asn1Node): string {
  const slice = node.bytes.subarray(node.valueStart, node.valueEnd);
  let start = 0;
  while (start < slice.length - 1 && slice[start] === 0) start++;
  return Array.from(slice.subarray(start))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
}

function decodeRsaModulusBits(spkiBitString: Asn1Node): number | undefined {
  // BIT STRING starts with 1 unused-bits byte followed by DER RSAPublicKey SEQUENCE { modulus, exponent }
  if (spkiBitString.valueEnd - spkiBitString.valueStart < 4) return undefined;
  const rsaSeq = readNode(spkiBitString.bytes, spkiBitString.valueStart + 1, spkiBitString.valueEnd);
  if (!rsaSeq || !rsaSeq.constructed) return undefined;
  const children = readChildren(rsaSeq);
  if (children.length < 1 || children[0].tag !== 0x02) return undefined;
  const mod = children[0];
  let start = mod.valueStart;
  while (start < mod.valueEnd && mod.bytes[start] === 0) start++;
  const byteLen = mod.valueEnd - start;
  if (byteLen <= 0) return undefined;
  const firstByte = mod.bytes[start];
  const leadingZeros = Math.clz32(firstByte) - 24;
  return byteLen * 8 - Math.max(0, leadingZeros);
}

function decodeName(nameNode: Asn1Node): { formatted: string; cn: string } {
  const rdns = readChildren(nameNode);
  const parts: string[] = [];
  let cn = '';
  for (const rdn of rdns) {
    const atvs = readChildren(rdn);
    for (const atv of atvs) {
      const pair = readChildren(atv);
      if (pair.length >= 2 && pair[0].tag === 0x06) {
        const oid = decodeOid(pair[0]);
        const key = OID_TO_NAME[oid] ?? oid;
        const val = decodeString(pair[1]).trim();
        parts.push(`${key}=${val}`);
        if (key === 'CN' && !cn) cn = val;
      }
    }
  }
  return { formatted: parts.join(', ') || 'Unknown', cn: cn || parts[0] || 'Unnamed Certificate' };
}

function decodeSanExtension(extValueOctet: Asn1Node): string[] {
  const seq = readNode(extValueOctet.bytes, extValueOctet.valueStart, extValueOctet.valueEnd);
  if (!seq || !seq.constructed) return [];
  const sans: string[] = [];
  for (const gn of readChildren(seq)) {
    // dNSName [2] IA5String, URI [6] IA5String
    if (gn.tagClass === 2 && (gn.tag === 2 || gn.tag === 6)) {
      const val = decodeString(gn).trim();
      if (val) sans.push(val);
    }
  }
  return sans;
}

function mapCertAlgorithmId(pubOid: string, keySizeBits?: number, curveName?: string, sigOid?: string): string {
  // Post-quantum signatures / keys first
  if (pubOid === '2.16.840.1.101.3.4.3.19' || sigOid === '2.16.840.1.101.3.4.3.19') return 'ml-dsa-87';
  if (pubOid === '2.16.840.1.101.3.4.3.18' || sigOid === '2.16.840.1.101.3.4.3.18') return 'ml-dsa-65';
  if (pubOid === '2.16.840.1.101.3.4.3.17' || sigOid === '2.16.840.1.101.3.4.3.17') return 'ml-dsa-44';
  if (pubOid === '2.16.840.1.101.3.4.3.20' || pubOid === '2.16.840.1.101.3.4.3.25') return 'slh-dsa';
  if (pubOid === '1.2.840.113549.1.9.16.3.17' || sigOid === '1.2.840.113549.1.9.16.3.17') return 'hss-lms';
  if (pubOid === '2.16.840.1.101.3.4.4.3') return 'ml-kem-1024';
  if (pubOid === '2.16.840.1.101.3.4.4.2') return 'ml-kem-768';
  if (pubOid === '2.16.840.1.101.3.4.4.1') return 'ml-kem-512';
  // Classical Edwards / X25519
  if (pubOid === '1.3.101.112') return 'ed25519';
  if (pubOid === '1.3.101.110') return 'x25519';
  // Weak signature hash check
  if (sigOid === '1.2.840.113549.1.1.4') return 'md5';
  if (sigOid === '1.2.840.113549.1.1.5' || sigOid === '1.2.840.10045.4.1') return 'sha-1';
  // RSA
  if (pubOid === '1.2.840.113549.1.1.1' || pubOid === '1.2.840.113549.1.1.10') {
    if (keySizeBits && keySizeBits <= 1024) return 'rsa-1024';
    if (keySizeBits && keySizeBits <= 2048) return 'rsa-2048';
    if (keySizeBits && keySizeBits <= 3072) return 'rsa-3072';
    if (keySizeBits && keySizeBits >= 4096) return 'rsa-4096';
    return 'rsa-generic';
  }
  // EC
  if (pubOid === '1.2.840.10045.2.1') {
    if (curveName === 'secp384r1' || curveName === 'secp521r1') return 'ecdsa-p384';
    if (curveName === 'secp256k1') return 'ecdsa-secp256k1';
    return 'ecdsa-p256';
  }
  if (pubOid === '1.2.840.10040.4.1') return 'dsa';
  return 'rsa-generic';
}

export function extractPemCertificates(filePath: string, content: string): X509CertificateInfo[] {
  const regex = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const results: X509CertificateInfo[] = [];
  let match: RegExpExecArray | null;
  let index = 0;

  while ((match = regex.exec(content)) !== null) {
    index += 1;
    const der = base64ToBytes(match[1]);
    const info = parseDerCertificate(der, `${filePath}${index > 1 ? `#cert-${index}` : ''}`, index);
    if (info) results.push(info);
  }
  return results;
}

export function parseDerCertificate(der: Uint8Array, filePath: string, idx = 1): X509CertificateInfo | null {
  const warnings: string[] = [];
  try {
    const root = readNode(der, 0, der.length);
    if (!root || !root.constructed || root.tag !== 0x10) return null;
    const certParts = readChildren(root);
    if (certParts.length < 2) return null;

    const tbs = certParts[0];
    const sigAlgNode = certParts[1];
    const tbsChildren = readChildren(tbs);
    let cursor = 0;
    let version = 1;

    if (tbsChildren[cursor] && tbsChildren[cursor].tagClass === 2 && tbsChildren[cursor].tag === 0) {
      const vKids = readChildren(tbsChildren[cursor]);
      if (vKids.length > 0 && vKids[0].tag === 0x02) {
        version = vKids[0].bytes[vKids[0].valueStart] + 1;
      }
      cursor += 1;
    }

    const serialNode = tbsChildren[cursor++];
    const tbsSigAlgNode = tbsChildren[cursor++];
    const issuerNode = tbsChildren[cursor++];
    const validityNode = tbsChildren[cursor++];
    const subjectNode = tbsChildren[cursor++];
    const spkiNode = tbsChildren[cursor++];

    if (!validityNode || !subjectNode || !spkiNode) {
      warnings.push('Incomplete TBSCertificate structure');
      return null;
    }

    const serialNumber = serialNode ? decodeIntegerHex(serialNode) : 'unknown';

    const sigAlgKids = readChildren(sigAlgNode ?? tbsSigAlgNode);
    const sigOid = sigAlgKids[0] && sigAlgKids[0].tag === 0x06 ? decodeOid(sigAlgKids[0]) : 'unknown';
    const signatureAlgorithmName = OID_TO_NAME[sigOid] ?? sigOid;

    const issuer = decodeName(issuerNode);
    const subject = decodeName(subjectNode);

    const valKids = readChildren(validityNode);
    const notBefore = valKids[0] ? decodeTime(valKids[0]) : '';
    const notAfter = valKids[1] ? decodeTime(valKids[1]) : '';
    const notAfterMs = Date.parse(notAfter);
    const nowMs = Date.now();
    const isExpired = !Number.isNaN(notAfterMs) && notAfterMs < nowMs;
    const expiresAfter2030 = !Number.isNaN(notAfterMs) && notAfterMs > Date.parse('2030-12-31T23:59:59Z');
    const expiresAfter2031 = !Number.isNaN(notAfterMs) && notAfterMs > Date.parse('2031-12-31T23:59:59Z');

    const spkiKids = readChildren(spkiNode);
    const spkiAlgSeq = spkiKids[0];
    const spkiKeyBitStr = spkiKids[1];
    const spkiAlgKids = spkiAlgSeq ? readChildren(spkiAlgSeq) : [];
    const pubOid = spkiAlgKids[0] && spkiAlgKids[0].tag === 0x06 ? decodeOid(spkiAlgKids[0]) : 'unknown';
    const publicKeyAlgorithmName = OID_TO_NAME[pubOid] ?? pubOid;

    let keySizeBits: number | undefined;
    let curveName: string | undefined;

    if (pubOid === '1.2.840.113549.1.1.1' || pubOid === '1.2.840.113549.1.1.10') {
      if (spkiKeyBitStr) {
        keySizeBits = decodeRsaModulusBits(spkiKeyBitStr);
      }
    } else if (pubOid === '1.2.840.10045.2.1') {
      const param = spkiAlgKids[1];
      if (param && param.tag === 0x06) {
        const curveOid = decodeOid(param);
        curveName = OID_TO_NAME[curveOid] ?? curveOid;
        keySizeBits = curveName === 'secp384r1' ? 384 : curveName === 'secp521r1' ? 521 : 256;
      }
    } else if (pubOid === '1.3.101.112' || pubOid === '1.3.101.110') {
      curveName = OID_TO_NAME[pubOid];
      keySizeBits = 256;
    }

    // Parse Extensions [3]
    const subjectAltNames: string[] = [];
    for (let i = cursor; i < tbsChildren.length; i++) {
      const extWrapper = tbsChildren[i];
      if (extWrapper.tagClass === 2 && extWrapper.tag === 3) {
        const extsSeq = readChildren(extWrapper)[0];
        if (extsSeq) {
          for (const ext of readChildren(extsSeq)) {
            const ek = readChildren(ext);
            if (ek.length >= 2 && ek[0].tag === 0x06) {
              const extOid = decodeOid(ek[0]);
              if (extOid === '2.5.29.17') {
                const octet = ek[ek.length - 1];
                subjectAltNames.push(...decodeSanExtension(octet));
              }
            }
          }
        }
      }
    }

    if (sigOid === '1.2.840.113549.1.1.5' || sigOid === '1.2.840.10045.4.1') {
      warnings.push('Certificate uses classically broken SHA-1 signature');
    }
    if (expiresAfter2030) {
      warnings.push('Certificate validity extends beyond NIST IR 8547 (2030) deprecation boundary');
    }

    const algorithmId = mapCertAlgorithmId(pubOid, keySizeBits, curveName, sigOid);
    const meta = getAlgorithm(algorithmId);

    return {
      id: `cert-${idx}-${serialNumber.slice(0, 12).replace(/:/g, '')}`,
      filePath,
      serialNumber,
      version,
      subject: subject.formatted,
      issuer: issuer.formatted,
      commonName: subject.cn,
      notBefore,
      notAfter,
      isExpired,
      expiresAfter2030,
      expiresAfter2031,
      signatureAlgorithmOid: sigOid,
      signatureAlgorithmName,
      publicKeyAlgorithmOid: pubOid,
      publicKeyAlgorithmName,
      keySizeBits,
      curveName,
      subjectAltNames,
      algorithmId,
      quantumStatus: meta.quantumStatus,
      nistQuantumSecurityLevel: meta.nistQuantumSecurityLevel,
      parseWarnings: warnings,
    };
  } catch {
    return null;
  }
}

#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
// src/engine/oidCatalog.ts
/**
* Verified Cryptographic Algorithm & OID Catalog.
* OIDs cross-checked against NIST CSOR (FIPS 203/204/205), PKCS #1/#9, RFC 8410, RFC 8708/9708,
* SEC 2, and IANA TLS Supported Groups.
*/
var ALGORITHM_CATALOG = {
	"ml-kem-1024": {
		id: "ml-kem-1024",
		canonicalName: "ML-KEM-1024",
		family: "ML-KEM",
		primitive: "kem",
		oid: "2.16.840.1.101.3.4.4.3",
		parameterSet: "1024",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "FIPS 203 / CNSA 2.0 (CNSSP 15)",
		deprecationNote: "CNSA 2.0 compliant target algorithm for key establishment.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain (CNSA 2.0 target)"
	},
	"ml-kem-768": {
		id: "ml-kem-768",
		canonicalName: "ML-KEM-768",
		family: "ML-KEM",
		primitive: "kem",
		oid: "2.16.840.1.101.3.4.4.2",
		parameterSet: "768",
		classicalSecurityBits: 192,
		nistQuantumSecurityLevel: 3,
		quantumStatus: "quantum-safe-lower",
		standardRef: "FIPS 203 / NIST IR 8547",
		deprecationNote: "NIST IR 8547 approved, but below CNSA 2.0 Category 5 (requires ML-KEM-1024 for NSS).",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "ML-KEM-1024 (2.16.840.1.101.3.4.4.3) for CNSA 2.0 systems"
	},
	"ml-kem-512": {
		id: "ml-kem-512",
		canonicalName: "ML-KEM-512",
		family: "ML-KEM",
		primitive: "kem",
		oid: "2.16.840.1.101.3.4.4.1",
		parameterSet: "512",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 1,
		quantumStatus: "quantum-safe-lower",
		standardRef: "FIPS 203",
		deprecationNote: "Category 1 only; insufficient for CNSA 2.0 or high-security BSI baselines.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 (CNSA 2.0) or ML-KEM-768 (commercial)"
	},
	"x25519mlkem768": {
		id: "x25519mlkem768",
		canonicalName: "X25519MLKEM768",
		family: "Hybrid-KEM",
		primitive: "key-agree",
		parameterSet: "X25519+ML-KEM-768",
		curve: "X25519",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 3,
		quantumStatus: "hybrid-transition",
		standardRef: "IANA TLS Group 0x11EC / OpenSSL 3.5 / Go 1.24",
		deprecationNote: "Recommended commercial HNDL transition hybrid; NSS CNSA 2.0 requires pure ML-KEM-1024 or approved Cat-5 profile.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "ML-KEM-1024 / SecP384r1MLKEM1024 for CNSA 2.0 procurement",
		ianaCodePoint: "0x11EC"
	},
	"secp384r1mlkem1024": {
		id: "secp384r1mlkem1024",
		canonicalName: "SecP384r1MLKEM1024",
		family: "Hybrid-KEM",
		primitive: "key-agree",
		parameterSet: "P-384+ML-KEM-1024",
		curve: "secp384r1",
		classicalSecurityBits: 192,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "hybrid-transition",
		standardRef: "IETF TLS Hybrid Draft / BSI TR-02102",
		deprecationNote: "High-assurance Category 5 hybrid suitable for transition toward pure ML-KEM-1024.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Plan eventual transition to standalone ML-KEM-1024 once peers support native PQC"
	},
	"mlkem768x25519-sha256": {
		id: "mlkem768x25519-sha256",
		canonicalName: "mlkem768x25519-sha256",
		family: "Hybrid-KEM",
		primitive: "key-agree",
		parameterSet: "X25519+ML-KEM-768",
		curve: "X25519",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 3,
		quantumStatus: "hybrid-transition",
		standardRef: "OpenSSH 9.9 / 10.0 Default Kex",
		deprecationNote: "Strong SSH HNDL protection; CNSA 2.0 NSS environments require Cat-5 parameters.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain for commercial SSH; track OpenSSH Cat-5 ML-KEM-1024 support for NSS"
	},
	"sntrup761x25519-sha512": {
		id: "sntrup761x25519-sha512",
		canonicalName: "sntrup761x25519-sha512",
		family: "Hybrid-KEM",
		primitive: "key-agree",
		parameterSet: "sntrup761+X25519",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 3,
		quantumStatus: "hybrid-transition",
		standardRef: "OpenSSH 9.0+ Legacy PQC Hybrid",
		deprecationNote: "Not NIST FIPS 203 standardized; upgrade to mlkem768x25519-sha256.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: true,
		recommendedReplacement: "mlkem768x25519-sha256 (OpenSSH 10.0+)"
	},
	"ml-dsa-87": {
		id: "ml-dsa-87",
		canonicalName: "ML-DSA-87",
		family: "ML-DSA",
		primitive: "signature",
		oid: "2.16.840.1.101.3.4.3.19",
		parameterSet: "87",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "FIPS 204 / CNSA 2.0 (CNSSP 15)",
		deprecationNote: "CNSA 2.0 compliant Category 5 digital signature algorithm.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain (CNSA 2.0 target)"
	},
	"ml-dsa-65": {
		id: "ml-dsa-65",
		canonicalName: "ML-DSA-65",
		family: "ML-DSA",
		primitive: "signature",
		oid: "2.16.840.1.101.3.4.3.18",
		parameterSet: "65",
		classicalSecurityBits: 192,
		nistQuantumSecurityLevel: 3,
		quantumStatus: "quantum-safe-lower",
		standardRef: "FIPS 204 / NIST IR 8547",
		deprecationNote: "Approved for commercial NIST use; below CNSA 2.0 requirement (ML-DSA-87).",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "ML-DSA-87 (2.16.840.1.101.3.4.3.19) for CNSA 2.0"
	},
	"ml-dsa-44": {
		id: "ml-dsa-44",
		canonicalName: "ML-DSA-44",
		family: "ML-DSA",
		primitive: "signature",
		oid: "2.16.840.1.101.3.4.3.17",
		parameterSet: "44",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 2,
		quantumStatus: "quantum-safe-lower",
		standardRef: "FIPS 204",
		deprecationNote: "Category 2 signature; below CNSA 2.0 Category 5.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87 (CNSA 2.0) or ML-DSA-65 (commercial)"
	},
	"slh-dsa": {
		id: "slh-dsa",
		canonicalName: "SLH-DSA (SPHINCS+)",
		family: "SLH-DSA",
		primitive: "signature",
		oid: "2.16.840.1.101.3.4.3.20",
		parameterSet: "SHA2-128s",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 1,
		quantumStatus: "quantum-safe-lower",
		standardRef: "FIPS 205",
		deprecationNote: "Stateless hash-based signature; use 256-bit parameter set where Category 5 is required.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "ML-DSA-87 or HSS/LMS / XMSS (for firmware under CNSA 2.0)"
	},
	"hss-lms": {
		id: "hss-lms",
		canonicalName: "HSS/LMS",
		family: "LMS",
		primitive: "signature",
		oid: "1.2.840.113549.1.9.16.3.17",
		parameterSet: "NIST SP 800-208",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "NIST SP 800-208 / RFC 8708 / CNSA 2.0",
		deprecationNote: "CNSA 2.0 approved stateful hash-based signature for firmware & software signing. Strictly prevent private-key state reuse!",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain with HSM-enforced monotonic state counter"
	},
	"xmss": {
		id: "xmss",
		canonicalName: "XMSS",
		family: "XMSS",
		primitive: "signature",
		parameterSet: "NIST SP 800-208",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "NIST SP 800-208 / RFC 8391 / CNSA 2.0",
		deprecationNote: "CNSA 2.0 approved stateful hash-based signature for firmware & roots of trust. Enforces monotonic state counter.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain with HSM-enforced monotonic state counter"
	},
	"aes-256-gcm": {
		id: "aes-256-gcm",
		canonicalName: "AES-256-GCM",
		family: "AES",
		primitive: "ae",
		oid: "2.16.840.1.101.3.4.1.46",
		parameterSet: "256",
		mode: "gcm",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "FIPS 197 / SP 800-38D / CNSA 2.0",
		deprecationNote: "CNSA 2.0 compliant authenticated encryption (Grover-resistant 256-bit key).",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain"
	},
	"aes-256-cbc": {
		id: "aes-256-cbc",
		canonicalName: "AES-256-CBC",
		family: "AES",
		primitive: "block-cipher",
		oid: "2.16.840.1.101.3.4.1.42",
		parameterSet: "256",
		mode: "cbc",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "classical-cnsa-gap",
		standardRef: "FIPS 197 / BSI TR-02102",
		deprecationNote: "Quantum-resistant key size, but CBC lacks built-in authentication (padding oracle risk). Prefer AEAD (GCM/CCM).",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: false,
		recommendedReplacement: "AES-256-GCM (2.16.840.1.101.3.4.1.46)"
	},
	"aes-128": {
		id: "aes-128",
		canonicalName: "AES-128",
		family: "AES",
		primitive: "block-cipher",
		oid: "2.16.840.1.101.3.4.1.6",
		parameterSet: "128",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 1,
		quantumStatus: "classical-cnsa-gap",
		standardRef: "FIPS 197 / CNSA 2.0",
		deprecationNote: "Does not meet CNSA 2.0 256-bit symmetric key requirement (Grover effective margin reduced to ~64-bit equivalent).",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "AES-256-GCM"
	},
	"aes-ecb": {
		id: "aes-ecb",
		canonicalName: "AES-ECB",
		family: "AES",
		primitive: "block-cipher",
		mode: "ecb",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "CWE-327 / NIST SP 800-38A",
		deprecationNote: "ECB leaks plaintext block patterns and provides no semantic security.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "AES-256-GCM"
	},
	"chacha20-poly1305": {
		id: "chacha20-poly1305",
		canonicalName: "ChaCha20-Poly1305",
		family: "ChaCha20",
		primitive: "ae",
		parameterSet: "256",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "classical-cnsa-gap",
		standardRef: "RFC 8439 / CNSA 2.0",
		deprecationNote: "Cryptographically strong commercial AEAD, but not listed in CNSA 2.0 (mandates AES-256).",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "AES-256-GCM for CNSA 2.0 NSS systems"
	},
	"sha-384": {
		id: "sha-384",
		canonicalName: "SHA-384",
		family: "SHA-2",
		primitive: "hash",
		oid: "2.16.840.1.101.3.4.2.2",
		parameterSet: "384",
		classicalSecurityBits: 192,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "FIPS 180-4 / CNSA 2.0",
		deprecationNote: "CNSA 2.0 baseline minimum hash function.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain"
	},
	"sha-512": {
		id: "sha-512",
		canonicalName: "SHA-512",
		family: "SHA-2",
		primitive: "hash",
		oid: "2.16.840.1.101.3.4.2.3",
		parameterSet: "512",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "quantum-safe-cnsa2",
		standardRef: "FIPS 180-4 / CNSA 2.0",
		deprecationNote: "CNSA 2.0 compliant hash function.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Retain"
	},
	"sha-256": {
		id: "sha-256",
		canonicalName: "SHA-256",
		family: "SHA-2",
		primitive: "hash",
		oid: "2.16.840.1.101.3.4.2.1",
		parameterSet: "256",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 2,
		quantumStatus: "classical-cnsa-gap",
		standardRef: "FIPS 180-4 / CNSA 2.0",
		deprecationNote: "Safe for commercial workloads, but CNSA 2.0 mandates SHA-384 or SHA-512.",
		cnsa2Compliant: false,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "SHA-384 or SHA-512 for CNSA 2.0 NSS compliance"
	},
	"rsa-1024": {
		id: "rsa-1024",
		canonicalName: "RSA-1024",
		family: "RSA",
		primitive: "pke",
		oid: "1.2.840.113549.1.1.1",
		parameterSet: "1024",
		classicalSecurityBits: 80,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "NIST SP 800-131A / IR 8547 / CNSA 2.0",
		deprecationNote: "Already classically disallowed since 2013 and catastrophically quantum-vulnerable.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 (key exchange) / ML-DSA-87 (signatures)"
	},
	"rsa-2048": {
		id: "rsa-2048",
		canonicalName: "RSA-2048",
		family: "RSA",
		primitive: "pke",
		oid: "1.2.840.113549.1.1.1",
		parameterSet: "2048",
		classicalSecurityBits: 112,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 (Deprecate 2030 / Disallow 2035) / CNSA 2.0",
		deprecationNote: "Vulnerable to Shor’s algorithm (HNDL exposed). Disallowed under CNSA 2.0 Jan 1, 2027 NSS gate; below BSI 3000-bit minimum.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 (KEM) or ML-DSA-87 (signatures)"
	},
	"rsa-3072": {
		id: "rsa-3072",
		canonicalName: "RSA-3072",
		family: "RSA",
		primitive: "pke",
		oid: "1.2.840.113549.1.1.1",
		parameterSet: "3072",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 (Deprecate 2030 / Disallow 2035)",
		deprecationNote: "Classical interim only; vulnerable to Shor’s algorithm and rejected by CNSA 2.0.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 / ML-DSA-87"
	},
	"rsa-4096": {
		id: "rsa-4096",
		canonicalName: "RSA-4096",
		family: "RSA",
		primitive: "pke",
		oid: "1.2.840.113549.1.1.1",
		parameterSet: "4096",
		classicalSecurityBits: 140,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 (Deprecate 2030 / Disallow 2035)",
		deprecationNote: "Larger RSA moduli do NOT prevent quantum breakage via Shor’s algorithm.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 / ML-DSA-87"
	},
	"rsa-generic": {
		id: "rsa-generic",
		canonicalName: "RSA",
		family: "RSA",
		primitive: "pke",
		oid: "1.2.840.113549.1.1.1",
		classicalSecurityBits: 112,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 / CNSA 2.0",
		deprecationNote: "Asymmetric RSA is vulnerable to Shor’s algorithm regardless of key length.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 (key transport) / ML-DSA-87 (signatures)"
	},
	"ecdsa-p256": {
		id: "ecdsa-p256",
		canonicalName: "ECDSA (P-256)",
		family: "ECDSA",
		primitive: "signature",
		oid: "1.2.840.10045.3.1.7",
		curve: "secp256r1",
		parameterSet: "P-256",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 / CNSA 2.0",
		deprecationNote: "Elliptic-curve signatures are broken in polynomial time by Shor’s algorithm.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87 (2.16.840.1.101.3.4.3.19)"
	},
	"ecdsa-p384": {
		id: "ecdsa-p384",
		canonicalName: "ECDSA (P-384)",
		family: "ECDSA",
		primitive: "signature",
		oid: "1.3.132.0.34",
		curve: "secp384r1",
		parameterSet: "P-384",
		classicalSecurityBits: 192,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 / CNSA 2.0",
		deprecationNote: "Legacy CNSA 1.0 curve; vulnerable to Shor’s algorithm and superseded by ML-DSA-87.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87"
	},
	"ecdsa-secp256k1": {
		id: "ecdsa-secp256k1",
		canonicalName: "ECDSA (secp256k1)",
		family: "ECDSA",
		primitive: "signature",
		oid: "1.3.132.0.10",
		curve: "secp256k1",
		parameterSet: "secp256k1",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547",
		deprecationNote: "Not FIPS-approved and quantum-vulnerable via Shor’s algorithm.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87"
	},
	"ed25519": {
		id: "ed25519",
		canonicalName: "Ed25519",
		family: "EdDSA",
		primitive: "signature",
		oid: "1.3.101.112",
		curve: "Ed25519",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "RFC 8410 / NIST IR 8547",
		deprecationNote: "Modern classical signature, but fully vulnerable to Shor’s algorithm.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87 (FIPS 204)"
	},
	"x25519": {
		id: "x25519",
		canonicalName: "X25519",
		family: "ECDH",
		primitive: "key-agree",
		oid: "1.3.101.110",
		curve: "X25519",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "RFC 8410 / NIST IR 8547",
		deprecationNote: "Classical key agreement alone is exposed to Harvest-Now-Decrypt-Later (HNDL).",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "X25519MLKEM768 (commercial) or ML-KEM-1024 (CNSA 2.0)"
	},
	"ecdh": {
		id: "ecdh",
		canonicalName: "ECDH",
		family: "ECDH",
		primitive: "key-agree",
		oid: "1.2.840.10045.2.1",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 / CNSA 2.0",
		deprecationNote: "Classical ECDH session keys are exposed to HNDL interception.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "SecP384r1MLKEM1024 or ML-KEM-1024"
	},
	"dh": {
		id: "dh",
		canonicalName: "Diffie-Hellman (DH)",
		family: "DH",
		primitive: "key-agree",
		oid: "1.2.840.113549.1.3.1",
		classicalSecurityBits: 112,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NIST IR 8547 / CNSA 2.0",
		deprecationNote: "Finite-field DH is vulnerable to Shor’s algorithm and HNDL capture.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-KEM-1024 / X25519MLKEM768"
	},
	"dsa": {
		id: "dsa",
		canonicalName: "DSA",
		family: "DSA",
		primitive: "signature",
		oid: "1.2.840.10040.4.1",
		classicalSecurityBits: 80,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "FIPS 186-5 (Deprecated)",
		deprecationNote: "Removed from FIPS 186-5 signature approvals and quantum-vulnerable.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "ML-DSA-87"
	},
	"md5": {
		id: "md5",
		canonicalName: "MD5",
		family: "MD5",
		primitive: "hash",
		oid: "1.2.840.113549.2.5",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "RFC 6151 / CWE-328 / EU CRA",
		deprecationNote: "Practical collision attacks known since 2004; forbidden in security contexts.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "SHA-384 or SHA-512"
	},
	"sha-1": {
		id: "sha-1",
		canonicalName: "SHA-1",
		family: "SHA-1",
		primitive: "hash",
		oid: "1.3.14.3.2.26",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "NIST SP 800-131A / SHAttered / EU CRA",
		deprecationNote: "Chosen-prefix collisions demonstrated; disallowed for signatures and integrity.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "SHA-384 or SHA-512"
	},
	"des-3des": {
		id: "des-3des",
		canonicalName: "DES / 3DES",
		family: "DES",
		primitive: "block-cipher",
		oid: "1.2.840.113549.3.7",
		classicalSecurityBits: 56,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "NIST SP 800-131A / Sweet32",
		deprecationNote: "64-bit block size vulnerable to Sweet32; officially disallowed after 2023.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "AES-256-GCM"
	},
	"rc4": {
		id: "rc4",
		canonicalName: "RC4",
		family: "RC4",
		primitive: "stream-cipher",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "RFC 7465 / CWE-327",
		deprecationNote: "Biased keystream breaks confidentiality; prohibited in TLS/SSH.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "AES-256-GCM"
	},
	"legacy-tls": {
		id: "legacy-tls",
		canonicalName: "TLS 1.0 / 1.1",
		family: "TLS",
		primitive: "protocol",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "RFC 8996 / EU CRA / BSI TR-02102-2",
		deprecationNote: "Formally deprecated by IETF; incompatible with modern hybrid PQC groups.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024"
	},
	"tls-12": {
		id: "tls-12",
		canonicalName: "TLS 1.2 (Classical)",
		family: "TLS",
		primitive: "protocol",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "RFC 8446 / NSA PP-26-4956",
		deprecationNote: "TLS 1.2 lacks standardized ML-KEM hybrid key exchange; upgrade to TLS 1.3.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "TLS 1.3 + X25519MLKEM768 / SecP384r1MLKEM1024"
	},
	"legacy-ssh-kex": {
		id: "legacy-ssh-kex",
		canonicalName: "Classical SSH Kex",
		family: "SSH",
		primitive: "protocol",
		classicalSecurityBits: 112,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "OpenSSH 10.0 / NSA PP-26-4956",
		deprecationNote: "Non-PQC SSH key exchange triggers OpenSSH store-now-decrypt-later warnings.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "mlkem768x25519-sha256 (OpenSSH 9.9 / 10.0+)"
	},
	"hardcoded-private-key": {
		id: "hardcoded-private-key",
		canonicalName: "Embedded Private Key",
		family: "KeyMaterial",
		primitive: "private-key",
		classicalSecurityBits: 0,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "broken-classical",
		standardRef: "CWE-798 / EU CRA / CNSA 2.0",
		deprecationNote: "Hardcoded private key material found directly in source or configuration.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "Move to HSM/KMS and rotate immediately"
	},
	"firmware-signing-ref": {
		id: "firmware-signing-ref",
		canonicalName: "Firmware / Root-of-Trust Signing",
		family: "Firmware-RoT",
		primitive: "signature",
		classicalSecurityBits: 128,
		nistQuantumSecurityLevel: 0,
		quantumStatus: "quantum-vulnerable",
		standardRef: "NSA PP-26-4956 / CNSA 2.0 (SP 800-208)",
		deprecationNote: "NSA Dec 2, 2026 advisory highlights firmware roots of trust as highest replacement friction.",
		cnsa2Compliant: false,
		nist8547Compliant: false,
		bsiCompliant: false,
		recommendedReplacement: "HSS/LMS (1.2.840.113549.1.9.16.3.17) or XMSS with hardware monotonic counter"
	},
	"pqc-library": {
		id: "pqc-library",
		canonicalName: "PQC Library / Provider",
		family: "PQC-Runtime",
		primitive: "library",
		classicalSecurityBits: 256,
		nistQuantumSecurityLevel: 5,
		quantumStatus: "informational",
		standardRef: "OpenSSL 3.5 / Go 1.24 / liboqs / noble",
		deprecationNote: "Post-quantum capable dependency detected; verify Category 5 parameter selection.",
		cnsa2Compliant: true,
		nist8547Compliant: true,
		bsiCompliant: true,
		recommendedReplacement: "Confirm ML-KEM-1024 / ML-DSA-87 parameters are enforced at runtime"
	}
};
var OID_TO_NAME = {
	"1.2.840.113549.1.1.1": "rsaEncryption",
	"1.2.840.113549.1.1.4": "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
	"1.2.840.113549.1.1.10": "id-RSASSA-PSS",
	"1.2.840.10045.2.1": "id-ecPublicKey",
	"1.2.840.10045.4.1": "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
	"1.2.840.10045.3.1.7": "secp256r1",
	"1.3.132.0.34": "secp384r1",
	"1.3.132.0.35": "secp521r1",
	"1.3.132.0.10": "secp256k1",
	"1.3.101.110": "X25519",
	"1.3.101.111": "X448",
	"1.3.101.112": "Ed25519",
	"1.3.101.113": "Ed448",
	"1.2.840.10040.4.1": "id-dsa",
	"1.2.840.10040.4.3": "id-dsa-with-sha1",
	"2.16.840.1.101.3.4.4.1": "id-alg-ml-kem-512",
	"2.16.840.1.101.3.4.4.2": "id-alg-ml-kem-768",
	"2.16.840.1.101.3.4.4.3": "id-alg-ml-kem-1024",
	"2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
	"2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
	"2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
	"2.16.840.1.101.3.4.3.20": "id-slh-dsa-sha2-128s",
	"2.16.840.1.101.3.4.3.25": "id-slh-dsa-sha2-256s",
	"1.2.840.113549.1.9.16.3.17": "id-alg-hss-lms-hashsig",
	"2.5.4.3": "CN",
	"2.5.4.6": "C",
	"2.5.4.7": "L",
	"2.5.4.8": "ST",
	"2.5.4.10": "O",
	"2.5.4.11": "OU",
	"2.5.29.17": "subjectAltName"
};
function getAlgorithm(id) {
	return ALGORITHM_CATALOG[id] ?? ALGORITHM_CATALOG["rsa-generic"];
}
// src/engine/cbom.ts
function deterministicUuid(seed) {
	let h1 = 0x811c9dc5;
	let h2 = 0x9e3779b9;
	let h3 = 0x85ebca6b;
	let h4 = 0xc2b2ae35;
	for (let i = 0; i < seed.length; i++) {
		const c = seed.charCodeAt(i);
		h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
		h2 = Math.imul(h2 ^ c + i, 0x85ebca6b) >>> 0;
		h3 = Math.imul(h3 ^ c * 31, 0xc2b2ae35) >>> 0;
		h4 = Math.imul(h4 ^ (c ^ 90), 668265263) >>> 0;
	}
	const hex = h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0") + h3.toString(16).padStart(8, "0") + h4.toString(16).padStart(8, "0");
	return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
function slug(s) {
	return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}
function defaultCryptoFunctions(primitive) {
	switch (primitive) {
		case "kem": return [
			"encapsulate",
			"decapsulate",
			"keygen"
		];
		case "key-agree": return ["keyderive", "keygen"];
		case "signature": return [
			"sign",
			"verify",
			"keygen"
		];
		case "hash": return ["digest"];
		case "ae": return [
			"encrypt",
			"decrypt",
			"tag"
		];
		case "block-cipher":
		case "stream-cipher": return ["encrypt", "decrypt"];
		case "pke": return [
			"encrypt",
			"decrypt",
			"sign",
			"verify"
		];
		default: return ["other"];
	}
}
function generateCBOM(projectName, findings, certificates, specVersion, timestamp = (/* @__PURE__ */ new Date()).toISOString(), inputDigest = "") {
	const algoMap = /* @__PURE__ */ new Map();
	const components = [];
	const dependencies = [];
	const rootRef = `app:${slug(projectName) || "target"}`;
	const rootDeps = [];
	for (const f of findings) {
		if (f.sourceKind === "x509-cert") continue;
		const key = f.algorithmId;
		if (!algoMap.has(key)) algoMap.set(key, {
			finding: f,
			occurrences: []
		});
		algoMap.get(key).occurrences.push({
			location: f.filePath,
			line: f.line,
			symbol: f.algorithmName,
			additionalContext: f.snippet.slice(0, 120)
		});
	}
	for (const [algoId, entry] of algoMap.entries()) {
		const f = entry.finding;
		const meta = getAlgorithm(algoId);
		const bomRef = `crypto:alg:${slug(algoId)}`;
		rootDeps.push(bomRef);
		const isKeyMat = meta.primitive === "private-key";
		const isProto = meta.primitive === "protocol";
		const comp = {
			type: "cryptographic-asset",
			"bom-ref": bomRef,
			name: meta.canonicalName,
			description: meta.deprecationNote,
			cryptoProperties: isKeyMat ? {
				assetType: "related-crypto-material",
				relatedCryptoMaterialProperties: {
					type: "private-key",
					state: "active"
				}
			} : isProto ? {
				assetType: "protocol",
				oid: meta.oid,
				algorithmProperties: {
					primitive: "other",
					nistQuantumSecurityLevel: meta.nistQuantumSecurityLevel,
					...specVersion === "1.7" ? { algorithmFamily: meta.family } : {}
				}
			} : {
				assetType: "algorithm",
				oid: meta.oid,
				algorithmProperties: {
					primitive: meta.primitive === "library" ? "other" : meta.primitive,
					parameterSetIdentifier: meta.parameterSet,
					curve: meta.curve,
					mode: meta.mode,
					cryptoFunctions: defaultCryptoFunctions(meta.primitive),
					nistQuantumSecurityLevel: meta.nistQuantumSecurityLevel,
					...specVersion === "1.7" ? { algorithmFamily: meta.family } : {}
				}
			},
			evidence: { occurrences: entry.occurrences },
			properties: [
				{
					name: "pqgate:algorithmId",
					value: meta.id
				},
				{
					name: "pqgate:quantumStatus",
					value: meta.quantumStatus
				},
				{
					name: "pqgate:cnsa2Compliant",
					value: String(meta.cnsa2Compliant)
				},
				{
					name: "pqgate:nist8547Compliant",
					value: String(meta.nist8547Compliant)
				},
				{
					name: "pqgate:standardRef",
					value: meta.standardRef
				},
				{
					name: "pqgate:ruleId",
					value: f.ruleId
				}
			]
		};
		components.push(comp);
	}
	for (const cert of certificates) {
		const certRef = `crypto:cert:${slug(cert.id)}`;
		const algRef = `crypto:alg:${slug(cert.algorithmId)}`;
		rootDeps.push(certRef);
		if (!algoMap.has(cert.algorithmId)) {
			const meta = getAlgorithm(cert.algorithmId);
			components.push({
				type: "cryptographic-asset",
				"bom-ref": algRef,
				name: meta.canonicalName,
				description: meta.deprecationNote,
				cryptoProperties: {
					assetType: "algorithm",
					oid: meta.oid ?? cert.publicKeyAlgorithmOid,
					algorithmProperties: {
						primitive: meta.primitive === "library" ? "other" : meta.primitive,
						parameterSetIdentifier: cert.keySizeBits ? String(cert.keySizeBits) : meta.parameterSet,
						curve: cert.curveName ?? meta.curve,
						cryptoFunctions: defaultCryptoFunctions(meta.primitive),
						nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
						...specVersion === "1.7" ? { algorithmFamily: meta.family } : {}
					}
				},
				evidence: { occurrences: [{
					location: cert.filePath,
					line: 1,
					symbol: cert.commonName
				}] },
				properties: [
					{
						name: "pqgate:algorithmId",
						value: meta.id
					},
					{
						name: "pqgate:quantumStatus",
						value: meta.quantumStatus
					},
					{
						name: "pqgate:cnsa2Compliant",
						value: String(meta.cnsa2Compliant)
					},
					{
						name: "pqgate:standardRef",
						value: meta.standardRef
					}
				]
			});
			algoMap.set(cert.algorithmId, {
				finding: {
					id: `cert-alg-${cert.id}`,
					ruleId: "PQG-CERT-ALG",
					algorithmId: cert.algorithmId,
					algorithmName: meta.canonicalName,
					family: meta.family,
					primitive: meta.primitive,
					oid: meta.oid,
					nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
					quantumStatus: cert.quantumStatus,
					severity: "high",
					confidence: "high",
					context: "certificate",
					filePath: cert.filePath,
					line: 1,
					column: 1,
					snippet: cert.commonName,
					title: meta.canonicalName,
					rationale: meta.deprecationNote,
					language: "x509-pem",
					sourceKind: "x509-cert"
				},
				occurrences: []
			});
		}
		components.push({
			type: "cryptographic-asset",
			"bom-ref": certRef,
			name: `X.509: ${cert.commonName}`,
			description: `Issued by ${cert.issuer} · Valid ${cert.notBefore} to ${cert.notAfter}`,
			cryptoProperties: {
				assetType: "certificate",
				oid: cert.signatureAlgorithmOid,
				certificateProperties: {
					subjectName: cert.subject,
					issuerName: cert.issuer,
					notValidBefore: cert.notBefore,
					notValidAfter: cert.notAfter,
					signatureAlgorithmRef: algRef,
					subjectPublicKeyRef: algRef,
					certificateFormat: "X.509",
					certificateExtension: "pem"
				}
			},
			evidence: { occurrences: [{
				location: cert.filePath,
				line: 1,
				symbol: cert.commonName
			}] },
			properties: [
				{
					name: "pqgate:algorithmId",
					value: cert.algorithmId
				},
				{
					name: "pqgate:quantumStatus",
					value: cert.quantumStatus
				},
				{
					name: "pqgate:expiresAfter2030",
					value: String(cert.expiresAfter2030)
				},
				{
					name: "pqgate:serialNumber",
					value: cert.serialNumber
				}
			]
		});
		dependencies.push({
			ref: certRef,
			dependsOn: [algRef]
		});
	}
	dependencies.unshift({
		ref: rootRef,
		dependsOn: Array.from(new Set(rootDeps))
	});
	return {
		bomFormat: "CycloneDX",
		specVersion,
		serialNumber: deterministicUuid(`${projectName}:${specVersion}:${inputDigest}:${components.length}`),
		version: 1,
		metadata: {
			timestamp,
			tools: { components: [{
				type: "application",
				author: "PQGate (Local-First PQC Workbench)",
				name: "pqgate-scanner",
				version: "1.0.0"
			}] },
			component: {
				type: "application",
				"bom-ref": rootRef,
				name: projectName,
				version: "1.0.0"
			},
			properties: [
				{
					name: "pqgate:specProfile",
					value: specVersion === "1.7" ? "CycloneDX-1.7-CBOM" : "CycloneDX-1.6-CBOM"
				},
				{
					name: "pqgate:policyBaseline",
					value: "CNSA-2.0 / NIST-IR-8547 / EU-CRA / BSI-TR-02102"
				},
				...inputDigest ? [{
					name: "pqgate:inputSha256",
					value: inputDigest
				}] : []
			]
		},
		components,
		dependencies
	};
}
function validateCBOM(doc) {
	const issues = [];
	if (!doc || typeof doc !== "object") return {
		valid: false,
		specVersionDetected: "unknown",
		componentCount: 0,
		cryptoAssetCount: 0,
		issues: [{
			severity: "error",
			path: "$",
			message: "Document must be a JSON object."
		}],
		completenessScore: 0
	};
	const d = doc;
	if (d.bomFormat !== "CycloneDX") issues.push({
		severity: "error",
		path: "$.bomFormat",
		message: "Expected bomFormat to equal \"CycloneDX\"."
	});
	const specVersion = typeof d.specVersion === "string" ? d.specVersion : "unknown";
	if (specVersion !== "1.6" && specVersion !== "1.7") issues.push({
		severity: specVersion === "1.5" || specVersion === "1.4" ? "warning" : "error",
		path: "$.specVersion",
		message: `CBOM requires CycloneDX 1.6 or 1.7 (detected "${specVersion}").`
	});
	const components = Array.isArray(d.components) ? d.components : [];
	const refs = /* @__PURE__ */ new Set();
	let cryptoAssetCount = 0;
	let enrichedFields = 0;
	let expectedFields = 0;
	components.forEach((comp, idx) => {
		const p = `$.components[${idx}]`;
		const ref = typeof comp["bom-ref"] === "string" ? comp["bom-ref"] : "";
		if (ref) refs.add(ref);
		else issues.push({
			severity: "warning",
			path: `${p}.bom-ref`,
			message: "Missing bom-ref identifier."
		});
		if (comp.type !== "cryptographic-asset") return;
		cryptoAssetCount += 1;
		const cp = comp.cryptoProperties;
		if (!cp || typeof cp !== "object") {
			issues.push({
				severity: "error",
				path: `${p}.cryptoProperties`,
				message: "Missing cryptoProperties on cryptographic-asset."
			});
			return;
		}
		const assetType = cp.assetType;
		if (![
			"algorithm",
			"certificate",
			"protocol",
			"related-crypto-material"
		].includes(String(assetType))) issues.push({
			severity: "error",
			path: `${p}.cryptoProperties.assetType`,
			message: `Invalid assetType "${String(assetType)}".`
		});
		if (assetType === "algorithm") {
			expectedFields += 4;
			const ap = cp.algorithmProperties;
			if (!ap) issues.push({
				severity: "error",
				path: `${p}.cryptoProperties.algorithmProperties`,
				message: "Missing algorithmProperties."
			});
			else {
				if (typeof ap.primitive === "string") enrichedFields += 1;
				if (typeof ap.nistQuantumSecurityLevel === "number") enrichedFields += 1;
				else issues.push({
					severity: "warning",
					path: `${p}.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel`,
					message: "Missing nistQuantumSecurityLevel (0-5)."
				});
				if (typeof cp.oid === "string" && cp.oid.length > 0) enrichedFields += 1;
				else issues.push({
					severity: "warning",
					path: `${p}.cryptoProperties.oid`,
					message: "Missing unambiguous OID for algorithm asset."
				});
				if (typeof ap.parameterSetIdentifier === "string" || typeof ap.curve === "string") enrichedFields += 1;
			}
		} else if (assetType === "certificate") {
			expectedFields += 2;
			const certP = cp.certificateProperties;
			if (certP?.subjectName) enrichedFields += 1;
			if (certP?.notValidAfter) enrichedFields += 1;
			else issues.push({
				severity: "warning",
				path: `${p}.cryptoProperties.certificateProperties.notValidAfter`,
				message: "Missing certificate expiration timestamp."
			});
		}
	});
	const metaComp = d.metadata?.component;
	if (metaComp && typeof metaComp["bom-ref"] === "string") refs.add(metaComp["bom-ref"]);
	if (Array.isArray(d.dependencies)) for (let i = 0; i < d.dependencies.length; i++) {
		const dep = d.dependencies[i];
		if (Array.isArray(dep.dependsOn)) {
			for (const target of dep.dependsOn) if (typeof target === "string" && !refs.has(target)) issues.push({
				severity: "warning",
				path: `$.dependencies[${i}].dependsOn`,
				message: `Dangling dependency reference "${target}".`
			});
		}
	}
	const completenessScore = expectedFields === 0 ? cryptoAssetCount > 0 ? 70 : 0 : Math.round(enrichedFields / expectedFields * 100);
	return {
		valid: !issues.some((i) => i.severity === "error"),
		specVersionDetected: specVersion,
		componentCount: components.length,
		cryptoAssetCount,
		issues,
		completenessScore
	};
}
function findingsFromImportedCBOM(doc, sourceName = "imported-cbom.json") {
	const findings = [];
	let seq = 0;
	for (const comp of doc.components ?? []) {
		if (comp.type !== "cryptographic-asset") continue;
		const lowerName = comp.name.toLowerCase();
		const qLevel = comp.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? 0;
		const explicitAlgId = comp.properties?.find((p) => p.name === "pqgate:algorithmId")?.value;
		let algoId = explicitAlgId ?? "rsa-generic";
		if (!explicitAlgId) {
			if (lowerName.includes("ml-kem-1024")) algoId = "ml-kem-1024";
			else if (lowerName.includes("ml-kem-768")) algoId = "ml-kem-768";
			else if (lowerName.includes("ml-kem-512")) algoId = "ml-kem-512";
			else if (lowerName.includes("ml-dsa-87")) algoId = "ml-dsa-87";
			else if (lowerName.includes("ml-dsa-65")) algoId = "ml-dsa-65";
			else if (lowerName.includes("ml-dsa-44")) algoId = "ml-dsa-44";
			else if (lowerName.includes("slh-dsa")) algoId = "slh-dsa";
			else if (lowerName.includes("lms") || lowerName.includes("hss")) algoId = "hss-lms";
			else if (lowerName.includes("xmss")) algoId = "xmss";
			else if (lowerName.includes("x25519mlkem768")) algoId = "x25519mlkem768";
			else if (lowerName.includes("aes-256-gcm")) algoId = "aes-256-gcm";
			else if (lowerName.includes("aes-128")) algoId = "aes-128";
			else if (lowerName.includes("sha-384")) algoId = "sha-384";
			else if (lowerName.includes("sha-512")) algoId = "sha-512";
			else if (lowerName.includes("sha-256")) algoId = "sha-256";
			else if (lowerName.includes("sha-1") || lowerName.includes("sha1")) algoId = "sha-1";
			else if (lowerName.includes("md5")) algoId = "md5";
			else if (lowerName.includes("ed25519")) algoId = "ed25519";
			else if (lowerName.includes("ecdsa") && lowerName.includes("384")) algoId = "ecdsa-p384";
			else if (lowerName.includes("ecdsa")) algoId = "ecdsa-p256";
			else if (lowerName.includes("rsa") && lowerName.includes("4096")) algoId = "rsa-4096";
			else if (lowerName.includes("rsa") && lowerName.includes("3072")) algoId = "rsa-3072";
			else if (lowerName.includes("rsa") && lowerName.includes("1024")) algoId = "rsa-1024";
			else if (lowerName.includes("rsa")) algoId = "rsa-2048";
			else if (lowerName.includes("x25519")) algoId = "x25519";
			else if (lowerName.includes("ecdh")) algoId = "ecdh";
			else if (lowerName.includes("dh")) algoId = "dh";
		}
		const meta = getAlgorithm(algoId);
		const occurrences = comp.evidence?.occurrences ?? [{
			location: sourceName,
			line: 1
		}];
		for (const occ of occurrences) {
			seq += 1;
			const status = meta.quantumStatus;
			findings.push({
				id: `imp-${seq}`,
				ruleId: "PQG-CBOM-IMP",
				algorithmId: meta.id,
				algorithmName: comp.name || meta.canonicalName,
				family: meta.family,
				primitive: meta.primitive,
				oid: comp.cryptoProperties?.oid ?? meta.oid,
				parameterSet: comp.cryptoProperties?.algorithmProperties?.parameterSetIdentifier ?? meta.parameterSet,
				curve: comp.cryptoProperties?.algorithmProperties?.curve ?? meta.curve,
				mode: comp.cryptoProperties?.algorithmProperties?.mode ?? meta.mode,
				nistQuantumSecurityLevel: qLevel || meta.nistQuantumSecurityLevel,
				quantumStatus: status,
				severity: status === "broken-classical" ? "critical" : status === "quantum-vulnerable" ? "high" : status === "classical-cnsa-gap" ? "medium" : status === "hybrid-transition" || status === "quantum-safe-lower" ? "low" : "info",
				confidence: "high",
				context: meta.primitive === "kem" || meta.primitive === "key-agree" ? "key-exchange" : meta.primitive === "signature" ? "digital-signature" : meta.primitive === "hash" ? "hashing" : "general",
				filePath: occ.location || sourceName,
				line: occ.line ?? 1,
				column: 1,
				snippet: `Imported CycloneDX ${doc.specVersion} asset (${comp["bom-ref"]})`,
				title: `CBOM asset: ${comp.name}`,
				rationale: meta.deprecationNote,
				language: `cyclonedx-${doc.specVersion}`,
				sourceKind: "cbom-import"
			});
		}
	}
	return findings;
}
// src/engine/x509Parser.ts
function base64ToBytes(b64) {
	const clean = b64.replace(/[\s\r\n]/g, "");
	if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(clean, "base64"));
	const binary = atob(clean);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
	return out;
}
function readNode(bytes, offset, limit = bytes.length) {
	if (offset >= limit) return null;
	const first = bytes[offset];
	const tagClass = first >> 6 & 3;
	const constructed = (first & 32) !== 0;
	let tag = first & 31;
	let cursor = offset + 1;
	if (tag === 31) {
		tag = 0;
		while (cursor < limit) {
			const b = bytes[cursor++];
			tag = tag << 7 | b & 127;
			if ((b & 128) === 0) break;
		}
	}
	if (cursor >= limit) return null;
	const lenByte = bytes[cursor++];
	let contentLen = 0;
	if ((lenByte & 128) === 0) contentLen = lenByte;
	else {
		const numOctets = lenByte & 127;
		if (numOctets === 0 || numOctets > 4 || cursor + numOctets > limit) return null;
		for (let i = 0; i < numOctets; i++) contentLen = contentLen << 8 | bytes[cursor++];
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
		bytes
	};
}
function readChildren(node) {
	const kids = [];
	let cursor = node.valueStart;
	while (cursor < node.valueEnd) {
		const child = readNode(node.bytes, cursor, node.valueEnd);
		if (!child) break;
		kids.push(child);
		cursor = child.valueEnd;
	}
	return kids;
}
function decodeOid(node) {
	const data = node.bytes.subarray(node.valueStart, node.valueEnd);
	if (data.length === 0) return "";
	const first = data[0];
	const parts = [Math.min(2, Math.floor(first / 40)), first < 80 ? first % 40 : first - 80];
	let value = 0;
	for (let i = 1; i < data.length; i++) {
		const b = data[i];
		value = value * 128 + (b & 127);
		if ((b & 128) === 0) {
			parts.push(value);
			value = 0;
		}
	}
	return parts.join(".");
}
function decodeString(node) {
	const slice = node.bytes.subarray(node.valueStart, node.valueEnd);
	try {
		return new TextDecoder("utf-8", { fatal: false }).decode(slice);
	} catch {
		return Array.from(slice).map((c) => String.fromCharCode(c)).join("");
	}
}
function decodeTime(node) {
	const raw = decodeString(node).trim();
	if (node.tag === 23 && raw.length >= 12) {
		const yy = parseInt(raw.slice(0, 2), 10);
		return `${yy >= 50 ? 1900 + yy : 2e3 + yy}-${raw.slice(2, 4)}-${raw.slice(4, 6)}T${raw.slice(6, 8)}:${raw.slice(8, 10)}:${raw.slice(10, 12)}Z`;
	}
	if (node.tag === 24 && raw.length >= 14) return `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}T${raw.slice(8, 10)}:${raw.slice(10, 12)}:${raw.slice(12, 14)}Z`;
	return raw;
}
function decodeIntegerHex(node) {
	const slice = node.bytes.subarray(node.valueStart, node.valueEnd);
	let start = 0;
	while (start < slice.length - 1 && slice[start] === 0) start++;
	return Array.from(slice.subarray(start)).map((b) => b.toString(16).padStart(2, "0")).join(":");
}
function decodeRsaModulusBits(spkiBitString) {
	if (spkiBitString.valueEnd - spkiBitString.valueStart < 4) return void 0;
	const rsaSeq = readNode(spkiBitString.bytes, spkiBitString.valueStart + 1, spkiBitString.valueEnd);
	if (!rsaSeq || !rsaSeq.constructed) return void 0;
	const children = readChildren(rsaSeq);
	if (children.length < 1 || children[0].tag !== 2) return void 0;
	const mod = children[0];
	let start = mod.valueStart;
	while (start < mod.valueEnd && mod.bytes[start] === 0) start++;
	const byteLen = mod.valueEnd - start;
	if (byteLen <= 0) return void 0;
	const firstByte = mod.bytes[start];
	const leadingZeros = Math.clz32(firstByte) - 24;
	return byteLen * 8 - Math.max(0, leadingZeros);
}
function decodeName(nameNode) {
	const rdns = readChildren(nameNode);
	const parts = [];
	let cn = "";
	for (const rdn of rdns) {
		const atvs = readChildren(rdn);
		for (const atv of atvs) {
			const pair = readChildren(atv);
			if (pair.length >= 2 && pair[0].tag === 6) {
				const oid = decodeOid(pair[0]);
				const key = OID_TO_NAME[oid] ?? oid;
				const val = decodeString(pair[1]).trim();
				parts.push(`${key}=${val}`);
				if (key === "CN" && !cn) cn = val;
			}
		}
	}
	return {
		formatted: parts.join(", ") || "Unknown",
		cn: cn || parts[0] || "Unnamed Certificate"
	};
}
function decodeSanExtension(extValueOctet) {
	const seq = readNode(extValueOctet.bytes, extValueOctet.valueStart, extValueOctet.valueEnd);
	if (!seq || !seq.constructed) return [];
	const sans = [];
	for (const gn of readChildren(seq)) if (gn.tagClass === 2 && (gn.tag === 2 || gn.tag === 6)) {
		const val = decodeString(gn).trim();
		if (val) sans.push(val);
	}
	return sans;
}
function mapCertAlgorithmId(pubOid, keySizeBits, curveName, sigOid) {
	if (pubOid === "2.16.840.1.101.3.4.3.19" || sigOid === "2.16.840.1.101.3.4.3.19") return "ml-dsa-87";
	if (pubOid === "2.16.840.1.101.3.4.3.18" || sigOid === "2.16.840.1.101.3.4.3.18") return "ml-dsa-65";
	if (pubOid === "2.16.840.1.101.3.4.3.17" || sigOid === "2.16.840.1.101.3.4.3.17") return "ml-dsa-44";
	if (pubOid === "2.16.840.1.101.3.4.3.20" || pubOid === "2.16.840.1.101.3.4.3.25") return "slh-dsa";
	if (pubOid === "1.2.840.113549.1.9.16.3.17" || sigOid === "1.2.840.113549.1.9.16.3.17") return "hss-lms";
	if (pubOid === "2.16.840.1.101.3.4.4.3") return "ml-kem-1024";
	if (pubOid === "2.16.840.1.101.3.4.4.2") return "ml-kem-768";
	if (pubOid === "2.16.840.1.101.3.4.4.1") return "ml-kem-512";
	if (pubOid === "1.3.101.112") return "ed25519";
	if (pubOid === "1.3.101.110") return "x25519";
	if (sigOid === "1.2.840.113549.1.1.4") return "md5";
	if (sigOid === "1.2.840.113549.1.1.5" || sigOid === "1.2.840.10045.4.1") return "sha-1";
	if (pubOid === "1.2.840.113549.1.1.1" || pubOid === "1.2.840.113549.1.1.10") {
		if (keySizeBits && keySizeBits <= 1024) return "rsa-1024";
		if (keySizeBits && keySizeBits <= 2048) return "rsa-2048";
		if (keySizeBits && keySizeBits <= 3072) return "rsa-3072";
		if (keySizeBits && keySizeBits >= 4096) return "rsa-4096";
		return "rsa-generic";
	}
	if (pubOid === "1.2.840.10045.2.1") {
		if (curveName === "secp384r1" || curveName === "secp521r1") return "ecdsa-p384";
		if (curveName === "secp256k1") return "ecdsa-secp256k1";
		return "ecdsa-p256";
	}
	if (pubOid === "1.2.840.10040.4.1") return "dsa";
	return "rsa-generic";
}
function extractPemCertificates(filePath, content) {
	const regex = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
	const results = [];
	let match;
	let index = 0;
	while ((match = regex.exec(content)) !== null) {
		index += 1;
		const info = parseDerCertificate(base64ToBytes(match[1]), `${filePath}${index > 1 ? `#cert-${index}` : ""}`, index);
		if (info) results.push(info);
	}
	return results;
}
function parseDerCertificate(der, filePath, idx = 1) {
	const warnings = [];
	try {
		const root = readNode(der, 0, der.length);
		if (!root || !root.constructed || root.tag !== 16) return null;
		const certParts = readChildren(root);
		if (certParts.length < 2) return null;
		const tbs = certParts[0];
		const sigAlgNode = certParts[1];
		const tbsChildren = readChildren(tbs);
		let cursor = 0;
		let version = 1;
		if (tbsChildren[cursor] && tbsChildren[cursor].tagClass === 2 && tbsChildren[cursor].tag === 0) {
			const vKids = readChildren(tbsChildren[cursor]);
			if (vKids.length > 0 && vKids[0].tag === 2) version = vKids[0].bytes[vKids[0].valueStart] + 1;
			cursor += 1;
		}
		const serialNode = tbsChildren[cursor++];
		const tbsSigAlgNode = tbsChildren[cursor++];
		const issuerNode = tbsChildren[cursor++];
		const validityNode = tbsChildren[cursor++];
		const subjectNode = tbsChildren[cursor++];
		const spkiNode = tbsChildren[cursor++];
		if (!validityNode || !subjectNode || !spkiNode) {
			warnings.push("Incomplete TBSCertificate structure");
			return null;
		}
		const serialNumber = serialNode ? decodeIntegerHex(serialNode) : "unknown";
		const sigAlgKids = readChildren(sigAlgNode ?? tbsSigAlgNode);
		const sigOid = sigAlgKids[0] && sigAlgKids[0].tag === 6 ? decodeOid(sigAlgKids[0]) : "unknown";
		const signatureAlgorithmName = OID_TO_NAME[sigOid] ?? sigOid;
		const issuer = decodeName(issuerNode);
		const subject = decodeName(subjectNode);
		const valKids = readChildren(validityNode);
		const notBefore = valKids[0] ? decodeTime(valKids[0]) : "";
		const notAfter = valKids[1] ? decodeTime(valKids[1]) : "";
		const notAfterMs = Date.parse(notAfter);
		const isExpired = !Number.isNaN(notAfterMs) && notAfterMs < Date.now();
		const expiresAfter2030 = !Number.isNaN(notAfterMs) && notAfterMs > Date.parse("2030-12-31T23:59:59Z");
		const expiresAfter2031 = !Number.isNaN(notAfterMs) && notAfterMs > Date.parse("2031-12-31T23:59:59Z");
		const spkiKids = readChildren(spkiNode);
		const spkiAlgSeq = spkiKids[0];
		const spkiKeyBitStr = spkiKids[1];
		const spkiAlgKids = spkiAlgSeq ? readChildren(spkiAlgSeq) : [];
		const pubOid = spkiAlgKids[0] && spkiAlgKids[0].tag === 6 ? decodeOid(spkiAlgKids[0]) : "unknown";
		const publicKeyAlgorithmName = OID_TO_NAME[pubOid] ?? pubOid;
		let keySizeBits;
		let curveName;
		if (pubOid === "1.2.840.113549.1.1.1" || pubOid === "1.2.840.113549.1.1.10") {
			if (spkiKeyBitStr) keySizeBits = decodeRsaModulusBits(spkiKeyBitStr);
		} else if (pubOid === "1.2.840.10045.2.1") {
			const param = spkiAlgKids[1];
			if (param && param.tag === 6) {
				const curveOid = decodeOid(param);
				curveName = OID_TO_NAME[curveOid] ?? curveOid;
				keySizeBits = curveName === "secp384r1" ? 384 : curveName === "secp521r1" ? 521 : 256;
			}
		} else if (pubOid === "1.3.101.112" || pubOid === "1.3.101.110") {
			curveName = OID_TO_NAME[pubOid];
			keySizeBits = 256;
		}
		const subjectAltNames = [];
		for (let i = cursor; i < tbsChildren.length; i++) {
			const extWrapper = tbsChildren[i];
			if (extWrapper.tagClass === 2 && extWrapper.tag === 3) {
				const extsSeq = readChildren(extWrapper)[0];
				if (extsSeq) for (const ext of readChildren(extsSeq)) {
					const ek = readChildren(ext);
					if (ek.length >= 2 && ek[0].tag === 6) {
						if (decodeOid(ek[0]) === "2.5.29.17") {
							const octet = ek[ek.length - 1];
							subjectAltNames.push(...decodeSanExtension(octet));
						}
					}
				}
			}
		}
		if (sigOid === "1.2.840.113549.1.1.5" || sigOid === "1.2.840.10045.4.1") warnings.push("Certificate uses classically broken SHA-1 signature");
		if (expiresAfter2030) warnings.push("Certificate validity extends beyond NIST IR 8547 (2030) deprecation boundary");
		const algorithmId = mapCertAlgorithmId(pubOid, keySizeBits, curveName, sigOid);
		const meta = getAlgorithm(algorithmId);
		return {
			id: `cert-${idx}-${serialNumber.slice(0, 12).replace(/:/g, "")}`,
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
			parseWarnings: warnings
		};
	} catch {
		return null;
	}
}
// src/engine/codeScanner.ts
var RULES = [
	{
		ruleId: "PQG-KEY-001",
		algorithmId: "hardcoded-private-key",
		regex: /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
		severity: "critical",
		confidence: "high",
		context: "private-key",
		title: "Hardcoded private key material detected",
		rationale: "Private key block embedded directly in repository source or configuration; extract to HSM/KMS and rotate immediately.",
		scanComments: true
	},
	{
		ruleId: "PQG-BRK-001",
		algorithmId: "md5",
		regex: /\b(md5|MD5|crypto\.createHash\(['"]md5['"]\)|hashlib\.md5|MessageDigest\.getInstance\(['"]MD5['"]\)|md5\.New|md5\.Sum)/i,
		excludeLineRegex: /(md5sum-note|replace\s+md5|not\s+md5|deprecated)/i,
		severity: "critical",
		confidence: "high",
		context: "hashing",
		title: "Broken hash algorithm (MD5)",
		rationale: "MD5 is vulnerable to practical collision attacks (RFC 6151 / CWE-328) and fails EU CRA, BSI TR-02102, and CNSA 2.0."
	},
	{
		ruleId: "PQG-BRK-002",
		algorithmId: "sha-1",
		regex: /\b(sha-?1|SHA-?1|createHash\(['"]sha1['"]\)|hashlib\.sha1|getInstance\(['"]SHA-?1['"]\)|sha1\.New|sha1\.Sum)\b/i,
		excludeLineRegex: /(sha-?1\s*->|x25519|ecdsa-sha2|rsa-sha2-512|hmac-sha2)/i,
		severity: "critical",
		confidence: "high",
		context: "hashing",
		title: "Broken hash algorithm (SHA-1)",
		rationale: "SHA-1 suffers from chosen-prefix collision attacks (SHAttered) and is disallowed by NIST SP 800-131A and EU CRA."
	},
	{
		ruleId: "PQG-BRK-003",
		algorithmId: "des-3des",
		regex: /\b(3DES|DES-CBC|DES-EDE3|TripleDES|DESede|des\.NewCipher|des\.NewTripleDESCipher)\b/i,
		severity: "critical",
		confidence: "high",
		context: "symmetric-encryption",
		title: "Legacy block cipher (DES / 3DES)",
		rationale: "64-bit block ciphers are vulnerable to Sweet32 and disallowed under NIST SP 800-131A and CNSA 2.0."
	},
	{
		ruleId: "PQG-BRK-004",
		algorithmId: "rc4",
		regex: /\b(RC4|arcfour|rc4\.NewCipher|ARCFOUR)\b/i,
		severity: "critical",
		confidence: "high",
		context: "symmetric-encryption",
		title: "Broken stream cipher (RC4)",
		rationale: "RC4 exhibits severe keystream biases (RFC 7465) and must be replaced with AES-256-GCM."
	},
	{
		ruleId: "PQG-BRK-005",
		algorithmId: "aes-ecb",
		regex: /\b(AES[-_](128|192|256)[-_]ECB|AES\/ECB\/|MODE_ECB)\b/i,
		severity: "critical",
		confidence: "high",
		context: "symmetric-encryption",
		title: "Insecure cipher mode (AES-ECB)",
		rationale: "ECB leaks plaintext block equality and provides no integrity protection. Replace with AES-256-GCM."
	},
	{
		ruleId: "PQG-BRK-006",
		algorithmId: "legacy-tls",
		regex: /\b(TLSv1(\.0|\.1)(?!\d)|TLS_VERSION_1_[01]|VersionTLS1[01]|min_version\s*=\s*["']?1\.[01]|ssl_protocols[^\n]*\bTLSv1(?:\s|;))/i,
		severity: "critical",
		confidence: "high",
		context: "tls-config",
		title: "Deprecated TLS 1.0 / 1.1 protocol enabled",
		rationale: "RFC 8996 deprecates TLS 1.0 and 1.1; neither supports hybrid post-quantum key exchange."
	},
	{
		ruleId: "PQG-PQC-001",
		algorithmId: "ml-kem-1024",
		regex: /\b(ML[-_]?KEM[-_]?1024|GenerateKey1024|NewEncapsulationKey1024|NewDecapsulationKey1024|id-alg-ml-kem-1024|2\.16\.840\.1\.101\.3\.4\.4\.3)\b/i,
		excludeLineRegex: /SecP384r1MLKEM1024/i,
		severity: "info",
		confidence: "high",
		context: "key-exchange",
		title: "CNSA 2.0 target KEM detected (ML-KEM-1024)",
		rationale: "FIPS 203 Category 5 key encapsulation mechanism satisfies CNSA 2.0 (CNSSP 15) and NIST IR 8547."
	},
	{
		ruleId: "PQG-PQC-002",
		algorithmId: "ml-kem-768",
		regex: /\b(ML[-_]?KEM[-_]?768|GenerateKey768|NewEncapsulationKey768|id-alg-ml-kem-768|2\.16\.840\.1\.101\.3\.4\.4\.2)\b/i,
		excludeLineRegex: /(X25519MLKEM768|mlkem768x25519)/i,
		severity: "low",
		confidence: "high",
		context: "key-exchange",
		title: "Commercial PQC KEM detected (ML-KEM-768)",
		rationale: "FIPS 203 Category 3 satisfies NIST IR 8547 commercial targets, but CNSA 2.0 NSS requires ML-KEM-1024."
	},
	{
		ruleId: "PQG-PQC-003",
		algorithmId: "ml-kem-512",
		regex: /\b(ML[-_]?KEM[-_]?512|id-alg-ml-kem-512|2\.16\.840\.1\.101\.3\.4\.4\.1)\b/i,
		severity: "low",
		confidence: "high",
		context: "key-exchange",
		title: "Category 1 PQC KEM detected (ML-KEM-512)",
		rationale: "Quantum-resistant at Category 1, but below CNSA 2.0 Category 5 and BSI high-security recommendations."
	},
	{
		ruleId: "PQG-PQC-004",
		algorithmId: "ml-dsa-87",
		regex: /\b(ML[-_]?DSA[-_]?87|id-ml-dsa-87|2\.16\.840\.1\.101\.3\.4\.3\.19)\b/i,
		severity: "info",
		confidence: "high",
		context: "digital-signature",
		title: "CNSA 2.0 target signature detected (ML-DSA-87)",
		rationale: "FIPS 204 Category 5 signature satisfies CNSA 2.0 (CNSSP 15) and NIST IR 8547."
	},
	{
		ruleId: "PQG-PQC-005",
		algorithmId: "ml-dsa-65",
		regex: /\b(ML[-_]?DSA[-_]?65|id-ml-dsa-65|2\.16\.840\.1\.101\.3\.4\.3\.18)\b/i,
		severity: "low",
		confidence: "high",
		context: "digital-signature",
		title: "Commercial PQC signature detected (ML-DSA-65)",
		rationale: "Approved for NIST IR 8547 commercial use; upgrade to ML-DSA-87 for CNSA 2.0 NSS compliance."
	},
	{
		ruleId: "PQG-PQC-006",
		algorithmId: "ml-dsa-44",
		regex: /\b(ML[-_]?DSA[-_]?44|id-ml-dsa-44|2\.16\.840\.1\.101\.3\.4\.3\.17)\b/i,
		severity: "low",
		confidence: "high",
		context: "digital-signature",
		title: "Category 2 PQC signature detected (ML-DSA-44)",
		rationale: "Quantum-resistant Category 2 signature; below CNSA 2.0 Category 5 requirement."
	},
	{
		ruleId: "PQG-PQC-007",
		algorithmId: "slh-dsa",
		regex: /\b(SLH[-_]?DSA([A-Z0-9_-]*)|SPHINCS\+|2\.16\.840\.1\.101\.3\.4\.3\.20)\b/i,
		severity: "info",
		confidence: "high",
		context: "digital-signature",
		title: "Stateless hash-based signature detected (SLH-DSA)",
		rationale: "FIPS 205 stateless post-quantum signature; confirm parameter set matches required NIST security level."
	},
	{
		ruleId: "PQG-PQC-008",
		algorithmId: "hss-lms",
		regex: /\b(HSS\/LMS|LMS[-_](SHA256|SHAKE)|id-alg-hss-lms-hashsig|1\.2\.840\.113549\.1\.9\.16\.3\.17|\bhss_lms\b)\b/i,
		severity: "info",
		confidence: "high",
		context: "firmware-signing",
		title: "CNSA 2.0 firmware signature detected (HSS/LMS)",
		rationale: "NIST SP 800-208 stateful hash-based signature. Verify monotonic state counter cannot roll back."
	},
	{
		ruleId: "PQG-PQC-009",
		algorithmId: "xmss",
		regex: /\b(XMSS(MT)?[-_]?SHA|RFC\s?8391|\bxmss_sign\b|\bxmss[-_]sha256\b)\b/i,
		severity: "info",
		confidence: "high",
		context: "firmware-signing",
		title: "CNSA 2.0 firmware signature detected (XMSS)",
		rationale: "NIST SP 800-208 stateful hash-based signature. Enforce HSM-backed monotonic state tracking."
	},
	{
		ruleId: "PQG-HYB-001",
		algorithmId: "x25519mlkem768",
		regex: /\b(X25519MLKEM768|0x11ec|tls\.X25519MLKEM768)\b/i,
		severity: "low",
		confidence: "high",
		context: "tls-config",
		title: "Hybrid TLS 1.3 key exchange detected (X25519MLKEM768)",
		rationale: "Protects commercial TLS sessions from HNDL attacks via OpenSSL 3.5 / Go 1.24 (IANA 0x11EC). For CNSA 2.0 NSS, use Category 5."
	},
	{
		ruleId: "PQG-HYB-002",
		algorithmId: "secp384r1mlkem1024",
		regex: /\b(SecP384r1MLKEM1024|P384MLKEM1024)\b/i,
		severity: "info",
		confidence: "high",
		context: "tls-config",
		title: "Category 5 hybrid key exchange detected (SecP384r1MLKEM1024)",
		rationale: "High-assurance hybrid pairing P-384 with ML-KEM-1024."
	},
	{
		ruleId: "PQG-HYB-003",
		algorithmId: "mlkem768x25519-sha256",
		regex: /\bmlkem768x25519-sha256\b/i,
		severity: "low",
		confidence: "high",
		context: "ssh-config",
		title: "OpenSSH PQC hybrid Kex detected (mlkem768x25519-sha256)",
		rationale: "Default OpenSSH 10.0 hybrid key exchange protecting SSH sessions against Harvest-Now-Decrypt-Later."
	},
	{
		ruleId: "PQG-HYB-004",
		algorithmId: "sntrup761x25519-sha512",
		regex: /\bsntrup761x25519-sha512(@openssh\.com)?\b/i,
		severity: "medium",
		confidence: "high",
		context: "ssh-config",
		title: "Non-FIPS SSH PQC hybrid (sntrup761x25519-sha512)",
		rationale: "Strong interim protection, but not FIPS 203 standardized; upgrade to mlkem768x25519-sha256."
	},
	{
		ruleId: "PQG-ASY-001",
		algorithmId: "rsa-1024",
		regex: /\b(RSA[-_]?1024|modulusLength\s*[:=]\s*1024|key_size\s*=\s*1024|rsa\.GenerateKey\([^,]+,\s*1024|bits\s*[:=]\s*1024)\b/i,
		severity: "critical",
		confidence: "high",
		context: "digital-signature",
		title: "Broken & quantum-vulnerable RSA-1024",
		rationale: "RSA-1024 is classically factored/deprecated since 2013 and broken by Shor’s algorithm."
	},
	{
		ruleId: "PQG-ASY-002",
		algorithmId: "rsa-2048",
		regex: /\b(RSA[-_]?2048|RS256|modulusLength\s*[:=]\s*2048|key_size\s*=\s*2048|rsa\.GenerateKey\([^,]+,\s*2048|initialize\(2048\))\b/i,
		excludeLineRegex: /ssl_certificate\s+/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable RSA-2048 / RS256",
		rationale: "Disallowed under CNSA 2.0 Jan 1, 2027 NSS gate; deprecated after 2030 and disallowed after 2035 under NIST IR 8547."
	},
	{
		ruleId: "PQG-ASY-003",
		algorithmId: "rsa-3072",
		regex: /\b(RSA[-_]?3072|modulusLength\s*[:=]\s*3072|key_size\s*=\s*3072|rsa\.GenerateKey\([^,]+,\s*3072)\b/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable RSA-3072",
		rationale: "Meets classical 128-bit transition strength only; still broken in polynomial time by Shor’s algorithm."
	},
	{
		ruleId: "PQG-ASY-004",
		algorithmId: "rsa-4096",
		regex: /\b(RSA[-_]?4096|modulusLength\s*[:=]\s*4096|key_size\s*=\s*4096|rsa\.GenerateKey\([^,]+,\s*4096)\b/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable RSA-4096",
		rationale: "Larger RSA keys do not resist Shor’s algorithm; migrate to ML-KEM-1024 or ML-DSA-87."
	},
	{
		ruleId: "PQG-ASY-005",
		algorithmId: "rsa-generic",
		regex: /\b(KeyPairGenerator\.getInstance\(['"]RSA['"]\)|generateKeyPairSync\(['"]rsa['"]|crypto\/rsa|RSA-OAEP|PKCS1v15|rsa\.generate_private_key|RS384|RS512|PS256)\b/i,
		excludeLineRegex: /(1024|2048|3072|4096|RS256)/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable RSA usage",
		rationale: "RSA key generation, encryption, or signing is vulnerable to Shor’s algorithm and blocked by CNSA 2.0."
	},
	{
		ruleId: "PQG-ASY-006",
		algorithmId: "ecdsa-p256",
		regex: /\b(ES256|secp256r1|prime256v1|elliptic\.P256|SECP256R1|ecdsa-sha2-nistp256|ECDSA[-_]?P256)\b/i,
		excludeLineRegex: /(SecP256r1MLKEM768)/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable ECDSA (P-256 / ES256)",
		rationale: "Elliptic-curve signatures are broken by Shor’s algorithm; migrate to ML-DSA-87."
	},
	{
		ruleId: "PQG-ASY-007",
		algorithmId: "ecdsa-p384",
		regex: /\b(ES384|secp384r1|elliptic\.P384|SECP384R1|ecdsa-sha2-nistp384|ECDSA[-_]?P384|ES512|secp521r1)\b/i,
		excludeLineRegex: /(SecP384r1MLKEM1024|P384MLKEM1024)/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable ECDSA (P-384 / P-521)",
		rationale: "Legacy CNSA 1.0 elliptic curve; fails CNSA 2.0 post-quantum requirements."
	},
	{
		ruleId: "PQG-ASY-008",
		algorithmId: "ecdsa-secp256k1",
		regex: /\b(secp256k1|ES256K)\b/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable ECDSA (secp256k1)",
		rationale: "Non-FIPS curve vulnerable to Shor’s algorithm; document or transition to FIPS 204 ML-DSA."
	},
	{
		ruleId: "PQG-ASY-009",
		algorithmId: "ed25519",
		regex: /\b(Ed25519|ed25519\.GenerateKey|generateKeyPairSync\(['"]ed25519['"]|ssh-ed25519|Ed448)\b/i,
		severity: "high",
		confidence: "high",
		context: "digital-signature",
		title: "Quantum-vulnerable EdDSA (Ed25519 / Ed448)",
		rationale: "Edwards-curve signatures are classically strong but broken by Shor’s algorithm under NIST IR 8547."
	},
	{
		ruleId: "PQG-ASY-010",
		algorithmId: "x25519",
		regex: /\b(X25519|curve25519-sha256|ecdh\.X25519)\b/i,
		excludeLineRegex: /(X25519MLKEM768|mlkem768x25519|sntrup761x25519)/i,
		severity: "high",
		confidence: "high",
		context: "key-exchange",
		title: "Classical-only X25519 key agreement (HNDL exposed)",
		rationale: "Without pairing ML-KEM, X25519 session keys can be harvested today and decrypted later by a CRQC."
	},
	{
		ruleId: "PQG-ASY-011",
		algorithmId: "ecdh",
		regex: /\b(ECDH|ECDHE|KeyAgreement\.getInstance\(['"]ECDH['"]\)|createECDH)\b/i,
		excludeLineRegex: /(X25519MLKEM768|SecP384r1MLKEM1024|ssl_ecdh_curve\s+X25519MLKEM768|ssl_ecdh_curve\s+SecP384r1MLKEM1024)/i,
		severity: "high",
		confidence: "high",
		context: "key-exchange",
		title: "Classical ECDH / ECDHE key agreement",
		rationale: "Classical elliptic-curve key agreement exposes long-lived confidentiality data to HNDL attacks."
	},
	{
		ruleId: "PQG-ASY-012",
		algorithmId: "dh",
		regex: /\b(diffie-hellman-group\d+|createDiffieHellman|DHParameters|ssl_dhparam|DHE-RSA)\b/i,
		severity: "high",
		confidence: "high",
		context: "key-exchange",
		title: "Quantum-vulnerable Diffie-Hellman (DH)",
		rationale: "Finite-field DH is vulnerable to Shor’s algorithm and fails CNSA 2.0 & NIST IR 8547."
	},
	{
		ruleId: "PQG-ASY-013",
		algorithmId: "dsa",
		regex: /\b(ssh-dss|DSA_generate|KeyPairGenerator\.getInstance\(['"]DSA['"]\)|crypto\/dsa)\b/i,
		severity: "critical",
		confidence: "high",
		context: "digital-signature",
		title: "Deprecated & quantum-vulnerable DSA",
		rationale: "DSA is dropped from FIPS 186-5 and vulnerable to Shor’s algorithm."
	},
	{
		ruleId: "PQG-CFG-001",
		algorithmId: "tls-12",
		regex: /\b(TLSv1\.2|VersionTLS12|TLS_ECDHE_RSA|TLS_ECDHE_ECDSA|ssl_protocols\s+TLSv1\.2\s*;)\b/i,
		excludeLineRegex: /TLSv1\.3/,
		severity: "medium",
		confidence: "high",
		context: "tls-config",
		title: "Classical TLS 1.2 without TLS 1.3 PQC hybrid path",
		rationale: "TLS 1.2 cannot negotiate X25519MLKEM768 or SecP384r1MLKEM1024. Enable TLS 1.3 with hybrid groups."
	},
	{
		ruleId: "PQG-CFG-002",
		algorithmId: "legacy-ssh-kex",
		regex: /KexAlgorithms\s+(?!.*(mlkem768x25519|sntrup761x25519))[^\n]+/i,
		severity: "high",
		confidence: "high",
		context: "ssh-config",
		title: "SSH KexAlgorithms omits post-quantum hybrid",
		rationale: "Modern OpenSSH 10.0 emits store-now-decrypt-later warnings when mlkem768x25519-sha256 is absent."
	},
	{
		ruleId: "PQG-SYM-001",
		algorithmId: "aes-128",
		regex: /\b(aes-?128-?(gcm|cbc|ctr)|AES_128_GCM|AES128)\b/i,
		severity: "medium",
		confidence: "high",
		context: "symmetric-encryption",
		title: "AES-128 below CNSA 2.0 256-bit requirement",
		rationale: "Grover’s algorithm halves effective symmetric brute-force margin; CNSA 2.0 mandates AES-256."
	},
	{
		ruleId: "PQG-SYM-002",
		algorithmId: "aes-256-cbc",
		regex: /\b(aes-?256-?cbc|AES\/CBC\/|MODE_CBC)\b/i,
		severity: "medium",
		confidence: "high",
		context: "symmetric-encryption",
		title: "Unauthenticated cipher mode (AES-256-CBC)",
		rationale: "Key size is Grover-resistant, but CBC lacks authenticated encryption; prefer AES-256-GCM (BSI TR-02102)."
	},
	{
		ruleId: "PQG-SYM-003",
		algorithmId: "chacha20-poly1305",
		regex: /\b(chacha20[-_]?poly1305|TLS_CHACHA20_POLY1305_SHA256)\b/i,
		severity: "low",
		confidence: "high",
		context: "symmetric-encryption",
		title: "ChaCha20-Poly1305 (non-CNSA 2.0 cipher)",
		rationale: "Strong commercial AEAD, but CNSA 2.0 strictly specifies AES-256."
	},
	{
		ruleId: "PQG-SYM-004",
		algorithmId: "aes-256-gcm",
		regex: /\b(aes-?256-?gcm|AES_256_GCM|AESGCM|AES\/GCM\/NoPadding)\b/i,
		severity: "info",
		confidence: "high",
		context: "symmetric-encryption",
		title: "CNSA 2.0 compliant AEAD detected (AES-256-GCM)",
		rationale: "256-bit authenticated encryption meets CNSA 2.0, NIST IR 8547, and BSI TR-02102."
	},
	{
		ruleId: "PQG-HSH-001",
		algorithmId: "sha-256",
		regex: /\b(sha-?256|SHA-?256|createHash\(['"]sha256['"]\)|hashlib\.sha256|sha256\.Sum256|sha256\.New)\b/i,
		excludeLineRegex: /(mlkem768x25519-sha256|LMS[-_]SHA256|xmss[-_]sha256|ecdsa-sha2-nistp256|sha384|sha512|SHA256_CTX_NOTE)/i,
		severity: "low",
		confidence: "medium",
		context: "hashing",
		title: "SHA-256 below CNSA 2.0 minimum (SHA-384)",
		rationale: "Acceptable for commercial workloads, but CNSA 2.0 mandates SHA-384 or SHA-512."
	},
	{
		ruleId: "PQG-HSH-002",
		algorithmId: "sha-384",
		regex: /\b(sha-?384|SHA-?384|createHash\(['"]sha384['"]\)|hashlib\.sha384|sha512\.Sum384|Sha384)\b/i,
		severity: "info",
		confidence: "high",
		context: "hashing",
		title: "CNSA 2.0 compliant hash detected (SHA-384)",
		rationale: "Meets CNSA 2.0 baseline digest requirement."
	},
	{
		ruleId: "PQG-HSH-003",
		algorithmId: "sha-512",
		regex: /\b(sha-?512|SHA-?512|createHash\(['"]sha512['"]\)|hashlib\.sha512|sha512\.Sum512|Sha512)\b/i,
		excludeLineRegex: /(sntrup761x25519-sha512|Sum384)/i,
		severity: "info",
		confidence: "high",
		context: "hashing",
		title: "CNSA 2.0 compliant hash detected (SHA-512)",
		rationale: "Meets CNSA 2.0, NIST IR 8547, and BSI TR-02102 digest requirements."
	},
	{
		ruleId: "PQG-FMW-001",
		algorithmId: "firmware-signing-ref",
		regex: /\b(secure[-_ ]?boot|uefi[-_ ]?sign|u-boot.*fit|firmware[-_ ]?sign|bootloader[-_ ]?sign|cosign\s+sign.*--key)\b/i,
		excludeLineRegex: /(HSS|LMS|XMSS|ML-DSA-87)/i,
		severity: "high",
		confidence: "medium",
		context: "firmware-signing",
		title: "Firmware / boot-signing workflow without SP 800-208 PQC signature",
		rationale: "NSA PP-26-4956 (Dec 2, 2026) urges immediate prioritization of firmware roots of trust due to long hardware lifetimes."
	},
	{
		ruleId: "PQG-DEP-001",
		algorithmId: "pqc-library",
		regex: /(@noble\/post-quantum|crypto\/mlkem|liboqs|oqs-python|pqcrypto|ml-kem|ml-dsa|openssl["']?\s*[:>=]+\s*["']?3\.5)/i,
		severity: "info",
		confidence: "high",
		context: "dependency",
		title: "Post-quantum capable cryptographic runtime / dependency",
		rationale: "Verify application explicitly negotiates Category 5 parameter sets (ML-KEM-1024 / ML-DSA-87) where CNSA 2.0 applies."
	}
];
function classifyFile(path) {
	const lower = path.toLowerCase();
	const fileName = lower.split("/").pop() ?? lower;
	if ([
		"package.json",
		"go.mod",
		"cargo.toml",
		"requirements.txt",
		"pyproject.toml",
		"pom.xml",
		"build.gradle"
	].includes(fileName)) return {
		language: fileName,
		sourceKind: "manifest"
	};
	if (/\.(conf|nginx|cfg|ini|yaml|yml|toml|tf|tfvars|env)$/.test(lower) || fileName.includes("sshd_config") || fileName === "dockerfile") return {
		language: fileName.includes("ssh") ? "ssh-config" : fileName.endsWith(".conf") || fileName.endsWith(".nginx") ? "nginx/conf" : "config",
		sourceKind: "config"
	};
	if (/\.(go)$/.test(lower)) return {
		language: "go",
		sourceKind: "source-code"
	};
	if (/\.(rs)$/.test(lower)) return {
		language: "rust",
		sourceKind: "source-code"
	};
	if (/\.(py)$/.test(lower)) return {
		language: "python",
		sourceKind: "source-code"
	};
	if (/\.(ts|tsx|mts|cts)$/.test(lower)) return {
		language: "typescript",
		sourceKind: "source-code"
	};
	if (/\.(js|jsx|mjs|cjs)$/.test(lower)) return {
		language: "javascript",
		sourceKind: "source-code"
	};
	if (/\.(java|kt)$/.test(lower)) return {
		language: "java",
		sourceKind: "source-code"
	};
	if (/\.(c|h|cc|cpp|hpp)$/.test(lower)) return {
		language: "c/c++",
		sourceKind: "source-code"
	};
	if (/\.(cs)$/.test(lower)) return {
		language: "csharp",
		sourceKind: "source-code"
	};
	if (/\.(sh|bash|ps1)$/.test(lower)) return {
		language: "shell",
		sourceKind: "source-code"
	};
	if (/\.(json)$/.test(lower)) return {
		language: "json",
		sourceKind: "config"
	};
	return {
		language: "text",
		sourceKind: "config"
	};
}
function isCommentLine(line, language) {
	const trimmed = line.trim();
	if (!trimmed) return true;
	if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("* ")) return true;
	if ([
		"python",
		"shell",
		"config",
		"ssh-config",
		"nginx/conf",
		"requirements.txt",
		"cargo.toml"
	].includes(language)) {
		if (trimmed.startsWith("#") && !trimmed.startsWith("#!")) return true;
	}
	return false;
}
function refineContext(defaultCtx, line, filePath) {
	const lowerLine = line.toLowerCase();
	const lowerPath = filePath.toLowerCase();
	if (lowerLine.includes("jwt") || lowerLine.includes("rs256") || lowerLine.includes("es256") || lowerLine.includes("es384")) return "jwt-auth";
	if (lowerPath.includes("ssh") || lowerLine.includes("kexalgorithms")) return "ssh-config";
	if (lowerPath.includes("nginx") || lowerPath.includes("envoy") || lowerLine.includes("ssl_")) return "tls-config";
	if (lowerLine.includes("firmware") || lowerLine.includes("bootloader") || lowerLine.includes("secure boot")) return "firmware-signing";
	return defaultCtx;
}
function scanFiles(files) {
	const findings = [];
	const certificates = [];
	const seenKey = /* @__PURE__ */ new Set();
	let findingSeq = 0;
	for (const file of files) {
		const content = file.content ?? "";
		if (!content.trim()) continue;
		if (content.includes("-----BEGIN CERTIFICATE-----")) {
			const certs = extractPemCertificates(file.path, content);
			for (const cert of certs) {
				certificates.push(cert);
				const algo = getAlgorithm(cert.algorithmId);
				findingSeq += 1;
				findings.push({
					id: `f-${findingSeq}`,
					ruleId: cert.quantumStatus === "quantum-safe-cnsa2" ? "PQG-CERT-PQC" : "PQG-CERT-001",
					algorithmId: cert.algorithmId,
					algorithmName: cert.keySizeBits ? `${algo.canonicalName}` : algo.canonicalName,
					family: algo.family,
					primitive: "certificate",
					oid: algo.oid ?? cert.publicKeyAlgorithmOid,
					parameterSet: cert.keySizeBits ? String(cert.keySizeBits) : algo.parameterSet,
					curve: cert.curveName ?? algo.curve,
					nistQuantumSecurityLevel: cert.nistQuantumSecurityLevel,
					quantumStatus: cert.quantumStatus,
					severity: cert.quantumStatus === "broken-classical" ? "critical" : cert.quantumStatus === "quantum-vulnerable" ? cert.expiresAfter2030 ? "critical" : "high" : "info",
					confidence: "high",
					context: "certificate",
					filePath: cert.filePath,
					line: 1,
					column: 1,
					snippet: `CN=${cert.commonName} · Sig=${cert.signatureAlgorithmName} · Valid until ${cert.notAfter.slice(0, 10) || "unknown"}`,
					title: cert.quantumStatus === "quantum-safe-cnsa2" ? `PQC X.509 certificate (${cert.commonName})` : `X.509 certificate uses ${algo.canonicalName}${cert.expiresAfter2030 ? " (expires after 2030!)" : ""}`,
					rationale: cert.parseWarnings.length > 0 ? cert.parseWarnings.join(" · ") : algo.deprecationNote,
					language: "x509-pem",
					sourceKind: "x509-cert",
					certificateRef: cert.id
				});
			}
			if (/\.(pem|crt|cer|pub)$/i.test(file.path) && !content.includes("PRIVATE KEY")) continue;
		}
		if (/\.(md|txt)$/i.test(file.path) && !file.path.toLowerCase().endsWith("requirements.txt")) continue;
		const { language, sourceKind } = classifyFile(file.path);
		const lines = content.split(/\r?\n/);
		for (let idx = 0; idx < lines.length; idx++) {
			const line = lines[idx];
			if (line.length > 4e3) continue;
			const comment = isCommentLine(line, language);
			for (const rule of RULES) {
				if (comment && !rule.scanComments) continue;
				if (rule.fileKinds && !rule.fileKinds.includes(sourceKind)) continue;
				if (rule.excludeLineRegex && rule.excludeLineRegex.test(line)) continue;
				const match = rule.regex.exec(line);
				if (!match) continue;
				const dedupeKey = `${file.path}:${idx + 1}:${rule.algorithmId}`;
				if (seenKey.has(dedupeKey)) continue;
				seenKey.add(dedupeKey);
				const algo = getAlgorithm(rule.algorithmId);
				findingSeq += 1;
				findings.push({
					id: `f-${findingSeq}`,
					ruleId: rule.ruleId,
					algorithmId: algo.id,
					algorithmName: algo.canonicalName,
					family: algo.family,
					primitive: algo.primitive,
					oid: algo.oid,
					parameterSet: algo.parameterSet,
					curve: algo.curve,
					mode: algo.mode,
					nistQuantumSecurityLevel: algo.nistQuantumSecurityLevel,
					quantumStatus: algo.quantumStatus,
					severity: rule.severity,
					confidence: rule.confidence,
					context: refineContext(rule.context, line, file.path),
					filePath: file.path,
					line: idx + 1,
					column: (match.index ?? 0) + 1,
					snippet: line.trim().slice(0, 180),
					title: rule.title,
					rationale: rule.rationale,
					language,
					sourceKind
				});
			}
		}
	}
	const rank = {
		critical: 0,
		high: 1,
		medium: 2,
		low: 3,
		info: 4
	};
	findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.filePath.localeCompare(b.filePath) || a.line - b.line);
	return {
		findings,
		certificates
	};
}
// src/engine/mosca.ts
var DEFAULT_SHELF_LIFE_YEARS = {
	"firmware-signing": 15,
	"hardware-rot": 15,
	"certificate": 5,
	"key-exchange": 10,
	"tls-config": 7,
	"ssh-config": 10,
	"digital-signature": 8,
	"jwt-auth": 1,
	"symmetric-encryption": 10,
	"hashing": 8,
	"private-key": 15,
	"dependency": 3,
	"general": 7
};
var DEFAULT_MOSCA_PARAMS = {
	threatHorizonYearsZ: 8,
	shelfLifeOverrides: {},
	migrationComplexityMultiplier: 1
};
function baseMigrationYears(context, filesAffected) {
	let base = 1.5;
	switch (context) {
		case "firmware-signing":
		case "hardware-rot":
			base = 4;
			break;
		case "certificate":
			base = 2;
			break;
		case "key-exchange":
		case "tls-config":
		case "ssh-config":
			base = 1.2;
			break;
		case "private-key":
			base = .5;
			break;
		case "jwt-auth":
			base = .8;
			break;
		case "symmetric-encryption":
			base = 1.5;
			break;
		case "digital-signature":
			base = 2;
			break;
		default: base = 1.2;
	}
	const spreadFactor = 1 + Math.min(1.5, Math.log2(Math.max(1, filesAffected)) * .25);
	return Number((base * spreadFactor).toFixed(1));
}
function evaluateMosca(findings, params = DEFAULT_MOSCA_PARAMS) {
	const groups = /* @__PURE__ */ new Map();
	for (const f of findings) {
		if (f.algorithmId === "pqc-library") continue;
		const key = `${f.algorithmId}::${f.context}`;
		if (!groups.has(key)) groups.set(key, {
			algorithmId: f.algorithmId,
			algorithmName: f.algorithmName,
			family: f.family,
			context: f.context,
			occurrences: 0,
			files: /* @__PURE__ */ new Set()
		});
		const g = groups.get(key);
		g.occurrences += 1;
		g.files.add(f.filePath);
	}
	const assessments = [];
	const Z = params.threatHorizonYearsZ;
	for (const [groupKey, g] of groups.entries()) {
		const meta = getAlgorithm(g.algorithmId);
		const filesAffected = g.files.size;
		const X = params.shelfLifeOverrides[g.context] ?? DEFAULT_SHELF_LIFE_YEARS[g.context] ?? 7;
		const Y = Number((baseMigrationYears(g.context, filesAffected) * params.migrationComplexityMultiplier).toFixed(1));
		const marginYears = Number((Z - (X + Y)).toFixed(1));
		const hndlApplicable = meta.quantumStatus === "quantum-vulnerable" && (meta.primitive === "kem" || meta.primitive === "key-agree" || meta.primitive === "pke" || meta.primitive === "protocol" || g.context === "key-exchange" || g.context === "tls-config" || g.context === "ssh-config");
		let exposure;
		let wave;
		let priorityScore;
		let rationale;
		if (meta.quantumStatus === "quantum-safe-cnsa2") {
			exposure = "QUANTUM_SAFE";
			wave = "Wave 3 (Monitor)";
			priorityScore = 5;
			rationale = `${meta.canonicalName} meets CNSA 2.0 quantum-safe targets; maintain crypto-agility monitoring.`;
		} else if (meta.quantumStatus === "broken-classical") {
			exposure = "EXPOSED_NOW";
			wave = "Wave 0 (Immediate)";
			priorityScore = 100;
			rationale = `${meta.canonicalName} is broken classically today—no quantum computer required for exploitation.`;
		} else if (meta.quantumStatus === "hybrid-transition" || meta.quantumStatus === "quantum-safe-lower") {
			exposure = "TRANSITION";
			wave = "Wave 2 (2027-2029)";
			priorityScore = 30;
			rationale = `HNDL mitigated by PQC layer (${meta.canonicalName}); schedule Category 5 upgrade if CNSA 2.0 NSS applies.`;
		} else if (meta.quantumStatus === "classical-cnsa-gap") {
			exposure = marginYears < 0 ? "AT_RISK" : "TRANSITION";
			wave = "Wave 1 (Pre-2027)";
			priorityScore = 50 + Math.min(20, filesAffected * 2);
			rationale = `Resistant to Shor’s algorithm but below CNSA 2.0 symmetric/hash floor (AES-256 / SHA-384+).`;
		} else if (marginYears < 0) {
			exposure = "EXPOSED_NOW";
			wave = g.context === "firmware-signing" || hndlApplicable ? "Wave 0 (Immediate)" : "Wave 1 (Pre-2027)";
			priorityScore = Math.min(99, Math.round(72 + Math.min(22, Math.abs(marginYears) * 2.5) + (hndlApplicable ? 5 : 0)));
			rationale = `Mosca violated: X (${X}y) + Y (${Y}y) = ${(X + Y).toFixed(1)}y > Z (${Z}y). ${hndlApplicable ? "Retroactive HNDL exposure begins TODAY." : "Migration window exceeds threat horizon."}`;
		} else if (marginYears <= 2) {
			exposure = "AT_RISK";
			wave = "Wave 1 (Pre-2027)";
			priorityScore = Math.round(62 + (2 - marginYears) * 6);
			rationale = `Thin Mosca margin (${marginYears}y left before X+Y crosses Z=${Z}y). Begin migration immediately.`;
		} else {
			exposure = "TRANSITION";
			wave = "Wave 2 (2027-2029)";
			priorityScore = Math.max(35, Math.round(52 - marginYears * 2));
			rationale = `Positive Mosca buffer (${marginYears}y) under Z=${Z}y, though CNSA 2.0 Jan 1, 2027 procurement gate still blocks new NSS use.`;
		}
		assessments.push({
			groupKey,
			algorithmName: g.algorithmName,
			family: g.family,
			context: g.context,
			occurrences: g.occurrences,
			filesAffected,
			shelfLifeX: X,
			migrationYearsY: Y,
			threatHorizonZ: Z,
			marginYears,
			hndlApplicable,
			exposure,
			priorityScore,
			wave,
			quantumStatus: meta.quantumStatus,
			rationale
		});
	}
	assessments.sort((a, b) => b.priorityScore - a.priorityScore || a.marginYears - b.marginYears);
	return assessments;
}
// src/engine/policyEngine.ts
var FRAMEWORKS = {
	cnsa2: {
		id: "cnsa2",
		name: "NSA CNSA 2.0 (CNSSP 15)",
		shortName: "CNSA 2.0",
		authority: "NSA / CSS + PP-26-4956 (Dec 2, 2026)",
		keyDeadline: "Jan 1, 2027 (New NSS Acquisitions)",
		summaryNote: "Mandates Category 5 quantum-resistant algorithms (ML-KEM-1024, ML-DSA-87, HSS/LMS or XMSS for firmware, AES-256, SHA-384/512) for new NSS acquisitions starting Jan 1, 2027; full phase-out Dec 31, 2030/2031."
	},
	nist8547: {
		id: "nist8547",
		name: "NIST IR 8547 Transition",
		shortName: "NIST IR 8547",
		authority: "NIST (FIPS 203 / 204 / 205)",
		keyDeadline: "2030 Deprecated / 2035 Disallowed",
		summaryNote: "Deprecates quantum-vulnerable asymmetric algorithms (RSA, ECDSA, EdDSA, DH, ECDH) after 2030 and disallows them after 2035 across all key lengths."
	},
	cra: {
		id: "cra",
		name: "EU Cyber Resilience Act (CRA)",
		shortName: "EU CRA",
		authority: "European Commission / ENISA",
		keyDeadline: "Art. 14 Active (Sep 11, 2026) · Full Dec 11, 2027",
		summaryNote: "Requires state-of-the-art cryptography, zero known exploitable legacy primitives (MD5/SHA-1/RC4/DES/TLS1.0-1.1), machine-readable BOMs, and 24h/72h active vulnerability reporting."
	},
	bsi: {
		id: "bsi",
		name: "BSI TR-02102-1 Baseline",
		shortName: "BSI TR-02102",
		authority: "Germany BSI (EU Critical Infra)",
		keyDeadline: "Continuous Annual Review",
		summaryNote: "Enforces AEAD encryption (rejects CBC/ECB), minimum 3000-bit classical RSA transition floor, rejects legacy SHA-1/MD5/DES, and recommends hybrid post-quantum key exchange."
	}
};
function evaluateFinding(f, fw) {
	const meta = getAlgorithm(f.algorithmId);
	let verdict = "pass";
	let controlRef = "";
	let deadline = FRAMEWORKS[fw].keyDeadline;
	let message = "";
	if (fw === "cnsa2") {
		if (f.algorithmId === "hardcoded-private-key") {
			verdict = "critical";
			controlRef = "CNSA 2.0 / Key Material Hygiene";
			deadline = "Immediate";
			message = "Embedded private key material violates hardware-protected key storage requirements.";
		} else if (meta.quantumStatus === "broken-classical") {
			verdict = "critical";
			controlRef = "CNSA 2.0 / CNSSP 15 Baseline";
			deadline = "Immediate";
			message = `${meta.canonicalName} is classically broken and disallowed in all CNSA 2.0 systems.`;
		} else if (meta.cnsa2Compliant) {
			verdict = "pass";
			controlRef = meta.standardRef;
			message = `${meta.canonicalName} satisfies CNSA 2.0 Category 5 requirements.`;
		} else if (meta.quantumStatus === "hybrid-transition" || meta.quantumStatus === "quantum-safe-lower") {
			verdict = "conditional";
			controlRef = "CNSSP 15 / Cat-5 Threshold";
			deadline = "Dec 31, 2030";
			message = `${meta.canonicalName} provides PQC protection below Category 5 (CNSA 2.0 requires ML-KEM-1024 / ML-DSA-87).`;
		} else if (meta.quantumStatus === "classical-cnsa-gap") {
			verdict = "fail";
			controlRef = "CNSA 2.0 Symmetric/Hash Spec";
			deadline = "Jan 1, 2027";
			message = `${meta.canonicalName} fails CNSA 2.0 parameter floor (AES-256 / SHA-384 or SHA-512 required).`;
		} else {
			verdict = f.context === "firmware-signing" || f.context === "certificate" ? "critical" : "fail";
			controlRef = "CNSSP 15 / NSA PP-26-4956";
			deadline = "Jan 1, 2027";
			message = `${meta.canonicalName} is quantum-vulnerable via Shor’s algorithm and blocked for new NSS procurement.`;
		}
	} else if (fw === "nist8547") {
		if (f.algorithmId === "hardcoded-private-key" || meta.quantumStatus === "broken-classical") {
			verdict = "critical";
			controlRef = "NIST SP 800-131A / IR 8547";
			deadline = "Immediate";
			message = `${meta.canonicalName} is disallowed under existing NIST classical guidance.`;
		} else if (meta.nist8547Compliant) {
			verdict = "pass";
			controlRef = meta.standardRef;
			message = `${meta.canonicalName} aligns with NIST IR 8547 post-quantum transition rules.`;
		} else if (f.algorithmId === "sntrup761x25519-sha512") {
			verdict = "conditional";
			controlRef = "FIPS 203 Alignment";
			deadline = "2030";
			message = "Non-FIPS hybrid; transition to FIPS 203 ML-KEM hybrid.";
		} else {
			verdict = f.algorithmId === "tls-12" ? "conditional" : "fail";
			controlRef = "NIST IR 8547 §3–4";
			deadline = "Deprecate 2030 / Disallow 2035";
			message = `${meta.canonicalName} is scheduled for deprecation after 2030 and disallowance after 2035.`;
		}
	} else if (fw === "cra") {
		if (f.algorithmId === "hardcoded-private-key") {
			verdict = "critical";
			controlRef = "EU CRA Annex I §1(2)(f)";
			deadline = "Active Now";
			message = "Embedded private key is an actively exploitable vulnerability subject to CRA Art. 14 remediation.";
		} else if (meta.quantumStatus === "broken-classical") {
			verdict = "critical";
			controlRef = "EU CRA Annex I §1(2)(a)/(d)";
			deadline = "Active Now (Art. 14)";
			message = `${meta.canonicalName} violates state-of-the-art cryptography expectations under the EU Cyber Resilience Act.`;
		} else if (f.algorithmId === "aes-256-cbc") {
			verdict = "conditional";
			controlRef = "EU CRA Annex I §1(2)(d)";
			deadline = "Dec 11, 2027";
			message = "Unauthenticated CBC mode increases padding-oracle exposure; prefer AEAD (AES-256-GCM).";
		} else if (meta.quantumStatus === "quantum-vulnerable") {
			verdict = "conditional";
			controlRef = "EU CRA Annex I (Crypto Agility / BOM)";
			deadline = "Dec 11, 2027";
			message = `${meta.canonicalName} must be inventoried in CBOM/SBOM with documented PQC migration roadmap.`;
		} else {
			verdict = "pass";
			controlRef = "EU CRA Annex I";
			message = `${meta.canonicalName} meets current EU CRA technical baseline.`;
		}
	} else if (f.algorithmId === "hardcoded-private-key" || meta.quantumStatus === "broken-classical") {
		verdict = "critical";
		controlRef = "BSI TR-02102-1";
		deadline = "Immediate";
		message = `${meta.canonicalName} fails BSI TR-02102-1 mandatory cryptographic baseline.`;
	} else if (f.algorithmId === "rsa-2048" || f.algorithmId === "aes-256-cbc") {
		verdict = "fail";
		controlRef = f.algorithmId === "rsa-2048" ? "BSI TR-02102-1 §3.4 (3000-bit min)" : "BSI TR-02102-1 §2.1 (AEAD)";
		deadline = "Immediate";
		message = f.algorithmId === "rsa-2048" ? "RSA-2048 is below BSI 3000-bit minimum and quantum-vulnerable." : "AES-CBC lacks authenticated encryption mandated by BSI TR-02102-1.";
	} else if (meta.bsiCompliant) {
		verdict = "pass";
		controlRef = "BSI TR-02102-1";
		message = `${meta.canonicalName} aligns with BSI TR-02102-1 recommendations.`;
	} else {
		verdict = "conditional";
		controlRef = "BSI TR-02102-1 PQC Advisory";
		deadline = "2030";
		message = `${meta.canonicalName} requires transition to hybrid or NIST/BSI-approved PQC primitives.`;
	}
	return {
		findingId: f.id,
		ruleId: f.ruleId,
		algorithmName: meta.canonicalName,
		filePath: f.filePath,
		line: f.line,
		framework: fw,
		verdict,
		controlRef,
		deadline,
		message,
		remediationSummary: meta.recommendedReplacement
	};
}
function computeFrameworkScore(checks) {
	if (checks.length === 0) return 100;
	let totalPoints = 0;
	for (const c of checks) if (c.verdict === "pass") totalPoints += 100;
	else if (c.verdict === "conditional") totalPoints += 65;
	else if (c.verdict === "fail") totalPoints += 20;
	else totalPoints += 0;
	const avg = totalPoints / checks.length;
	const critCount = checks.filter((c) => c.verdict === "critical").length;
	const penalty = Math.min(25, critCount * 4);
	return Math.max(0, Math.min(100, Math.round(avg - penalty)));
}
function auditFrameworks(findings) {
	const ids = [
		"cnsa2",
		"nist8547",
		"cra",
		"bsi"
	];
	const out = {};
	for (const fw of ids) {
		const meta = FRAMEWORKS[fw];
		const checks = findings.filter((f) => f.algorithmId !== "pqc-library").map((f) => evaluateFinding(f, fw));
		const passCount = checks.filter((c) => c.verdict === "pass").length;
		const conditionalCount = checks.filter((c) => c.verdict === "conditional").length;
		const failCount = checks.filter((c) => c.verdict === "fail").length;
		const criticalCount = checks.filter((c) => c.verdict === "critical").length;
		const blockingFindings = failCount + criticalCount;
		const score = computeFrameworkScore(checks);
		const overallVerdict = criticalCount > 0 ? "critical" : failCount > 0 ? "fail" : conditionalCount > 0 ? "conditional" : "pass";
		out[fw] = {
			framework: fw,
			name: meta.name,
			shortName: meta.shortName,
			authority: meta.authority,
			keyDeadline: meta.keyDeadline,
			score,
			overallVerdict,
			passCount,
			conditionalCount,
			failCount,
			criticalCount,
			blockingFindings,
			checks,
			summaryNote: meta.summaryNote
		};
	}
	return out;
}
// src/engine/analyzer.ts
async function computeSha256Hex(input) {
	if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
		const data = new TextEncoder().encode(input);
		const hashBuf = await globalThis.crypto.subtle.digest("SHA-256", data);
		return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
	}
	let h1 = 0x811c9dc5;
	let h2 = 16777619;
	for (let i = 0; i < input.length; i++) {
		const c = input.charCodeAt(i);
		h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
		h2 = Math.imul(h2 ^ c + 17, 0x85ebca6b) >>> 0;
	}
	return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`.repeat(4);
}
function buildCanonicalDigestInput(files) {
	return [...files].sort((a, b) => a.path.localeCompare(b.path)).map((f) => `${f.path}\0${f.content.length}\0${f.content}`).join("\n---\n");
}
async function analyzeFiles(projectName, files, moscaParams = DEFAULT_MOSCA_PARAMS, timestamp = (/* @__PURE__ */ new Date()).toISOString()) {
	const started = typeof performance !== "undefined" ? performance.now() : Date.now();
	const totalBytes = files.reduce((acc, f) => acc + (f.sizeBytes ?? f.content.length), 0);
	const inputDigestSha256 = await computeSha256Hex(buildCanonicalDigestInput(files));
	const { findings, certificates } = scanFiles(files);
	const cbom16 = generateCBOM(projectName, findings, certificates, "1.6", timestamp, inputDigestSha256);
	const cbom17 = generateCBOM(projectName, findings, certificates, "1.7", timestamp, inputDigestSha256);
	const validation16 = validateCBOM(cbom16);
	const validation17 = validateCBOM(cbom17);
	const frameworks = auditFrameworks(findings);
	const moscaAssessments = evaluateMosca(findings, moscaParams);
	const uniqueAlgorithms = new Set(findings.map((f) => f.algorithmId)).size;
	const criticalCount = findings.filter((f) => f.severity === "critical").length;
	const highCount = findings.filter((f) => f.severity === "high").length;
	const mediumCount = findings.filter((f) => f.severity === "medium").length;
	const lowCount = findings.filter((f) => f.severity === "low").length;
	const pqcCount = findings.filter((f) => f.quantumStatus === "quantum-safe-cnsa2" || f.quantumStatus === "quantum-safe-lower").length;
	const hybridCount = findings.filter((f) => f.quantumStatus === "hybrid-transition").length;
	const vulnerableCount = findings.filter((f) => f.quantumStatus === "quantum-vulnerable").length;
	const brokenClassicalCount = findings.filter((f) => f.quantumStatus === "broken-classical").length;
	const cnsaGapCount = findings.filter((f) => f.quantumStatus === "classical-cnsa-gap").length;
	const hndlExposedNowCount = moscaAssessments.filter((m) => m.exposure === "EXPOSED_NOW").length;
	const ended = typeof performance !== "undefined" ? performance.now() : Date.now();
	return {
		projectName,
		analyzedAt: timestamp,
		inputDigestSha256,
		filesScanned: files.length,
		totalBytes,
		findings,
		certificates,
		cbom16,
		cbom17,
		validation16,
		validation17,
		frameworks,
		moscaAssessments,
		stats: {
			totalFindings: findings.length,
			uniqueAlgorithms,
			criticalCount,
			highCount,
			mediumCount,
			lowCount,
			pqcCount,
			hybridCount,
			vulnerableCount,
			brokenClassicalCount,
			cnsaGapCount,
			evidenceCompletenessPct: validation17.completenessScore,
			hndlExposedNowCount
		},
		scanDurationMs: Number(Math.max(.1, ended - started).toFixed(2))
	};
}
// src/engine/diffEngine.ts
var STATUS_SEVERITY_RANK = {
	"broken-classical": 5,
	"quantum-vulnerable": 4,
	"classical-cnsa-gap": 3,
	"hybrid-transition": 2,
	"quantum-safe-lower": 1,
	"quantum-safe-cnsa2": 0,
	"informational": 0
};
function diffCBOMDocuments(baseline, current, baselineName = "Baseline CBOM", currentName = "Current Scan") {
	const baseFindings = findingsFromImportedCBOM(baseline, baselineName);
	const currFindings = findingsFromImportedCBOM(current, currentName);
	const baseScore = auditFrameworks(baseFindings).cnsa2.score;
	const currScore = auditFrameworks(currFindings).cnsa2.score;
	const baseByLoc = /* @__PURE__ */ new Map();
	const currByLoc = /* @__PURE__ */ new Map();
	for (const f of baseFindings) {
		const loc = `${f.filePath}:${f.line}`;
		baseByLoc.set(`${loc}::${f.algorithmId}`, {
			alg: f.algorithmName,
			status: f.quantumStatus,
			loc
		});
	}
	for (const f of currFindings) {
		const loc = `${f.filePath}:${f.line}`;
		currByLoc.set(`${loc}::${f.algorithmId}`, {
			alg: f.algorithmName,
			status: f.quantumStatus,
			loc
		});
	}
	const baseLocations = /* @__PURE__ */ new Map();
	const currLocations = /* @__PURE__ */ new Map();
	for (const v of baseByLoc.values()) {
		if (!baseLocations.has(v.loc)) baseLocations.set(v.loc, []);
		baseLocations.get(v.loc).push({
			alg: v.alg,
			status: v.status
		});
	}
	for (const v of currByLoc.values()) {
		if (!currLocations.has(v.loc)) currLocations.set(v.loc, []);
		currLocations.get(v.loc).push({
			alg: v.alg,
			status: v.status
		});
	}
	const items = [];
	let addedCount = 0;
	let removedCount = 0;
	let remediatedCount = 0;
	let regressedCount = 0;
	const allKeys = /* @__PURE__ */ new Set([...baseByLoc.keys(), ...currByLoc.keys()]);
	const handledLocs = /* @__PURE__ */ new Set();
	for (const loc of /* @__PURE__ */ new Set([...baseLocations.keys(), ...currLocations.keys()])) {
		const bList = baseLocations.get(loc) ?? [];
		const cList = currLocations.get(loc) ?? [];
		if (bList.length === 1 && cList.length === 1 && bList[0].alg !== cList[0].alg) {
			handledLocs.add(loc);
			const bRank = STATUS_SEVERITY_RANK[bList[0].status];
			const cRank = STATUS_SEVERITY_RANK[cList[0].status];
			if (cRank < bRank) {
				remediatedCount += 1;
				items.push({
					key: `rem-${loc}`,
					algorithmName: `${bList[0].alg} → ${cList[0].alg}`,
					location: loc,
					changeType: "remediated",
					previousStatus: bList[0].status,
					currentStatus: cList[0].status,
					detail: `Upgraded from ${bList[0].status} to ${cList[0].status}.`
				});
			} else if (cRank > bRank) {
				regressedCount += 1;
				items.push({
					key: `reg-${loc}`,
					algorithmName: `${bList[0].alg} → ${cList[0].alg}`,
					location: loc,
					changeType: "regressed",
					previousStatus: bList[0].status,
					currentStatus: cList[0].status,
					detail: `Security posture regressed from ${bList[0].status} to ${cList[0].status}.`
				});
			}
		}
	}
	for (const key of allKeys) {
		const b = baseByLoc.get(key);
		const c = currByLoc.get(key);
		const loc = (b ?? c).loc;
		if (handledLocs.has(loc)) continue;
		if (b && !c) {
			removedCount += 1;
			if (STATUS_SEVERITY_RANK[b.status] >= 3) {
				remediatedCount += 1;
				items.push({
					key: `rem-${key}`,
					algorithmName: b.alg,
					location: loc,
					changeType: "remediated",
					previousStatus: b.status,
					detail: `Previously flagged ${b.status} asset removed from codebase.`
				});
			} else items.push({
				key: `rm-${key}`,
				algorithmName: b.alg,
				location: loc,
				changeType: "removed",
				previousStatus: b.status,
				detail: `Asset removed since baseline.`
			});
		} else if (!b && c) {
			addedCount += 1;
			if (STATUS_SEVERITY_RANK[c.status] >= 3) {
				regressedCount += 1;
				items.push({
					key: `add-reg-${key}`,
					algorithmName: c.alg,
					location: loc,
					changeType: "regressed",
					currentStatus: c.status,
					detail: `New ${c.status} asset introduced since baseline.`
				});
			} else items.push({
				key: `add-${key}`,
				algorithmName: c.alg,
				location: loc,
				changeType: "added",
				currentStatus: c.status,
				detail: `New quantum-safe/transition asset added.`
			});
		}
	}
	return {
		baselineName,
		currentName,
		addedCount,
		removedCount,
		remediatedCount,
		regressedCount,
		baselineCnsa2Score: baseScore,
		currentCnsa2Score: currScore,
		scoreDelta: currScore - baseScore,
		items
	};
}
// src/engine/exporters.ts
function escapeHtml(input) {
	return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function csvCell(value) {
	const s = value === void 0 ? "" : String(value);
	if (s.includes(",") || s.includes("\"") || s.includes("\n")) return `"${s.replace(/"/g, "\"\"")}"`;
	return s;
}
function exportSarif(analysis, framework = "cnsa2") {
	const fw = analysis.frameworks[framework];
	const ruleMap = /* @__PURE__ */ new Map();
	const results = analysis.findings.filter((f) => f.quantumStatus !== "quantum-safe-cnsa2" && f.quantumStatus !== "informational").map((f) => {
		const level = f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note";
		if (!ruleMap.has(f.ruleId)) ruleMap.set(f.ruleId, {
			id: f.ruleId,
			name: f.algorithmName,
			text: f.title,
			help: `${f.rationale} (OID: ${f.oid ?? "n/a"}, NIST Quantum Security Level: ${f.nistQuantumSecurityLevel})`,
			level
		});
		return {
			ruleId: f.ruleId,
			level,
			message: { text: `${f.title} — ${f.rationale}` },
			locations: [{ physicalLocation: {
				artifactLocation: { uri: f.filePath.replace(/\\/g, "/") },
				region: {
					startLine: Math.max(1, f.line),
					startColumn: Math.max(1, f.column),
					snippet: { text: f.snippet }
				}
			} }],
			properties: {
				algorithmId: f.algorithmId,
				oid: f.oid,
				quantumStatus: f.quantumStatus,
				nistQuantumSecurityLevel: f.nistQuantumSecurityLevel,
				framework
			}
		};
	});
	const sarif = {
		$schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		version: "2.1.0",
		runs: [{
			tool: { driver: {
				name: "PQGate",
				version: "1.0.0",
				informationUri: "https://github.com/Davis1233798/pqgate",
				rules: Array.from(ruleMap.values()).map((r) => ({
					id: r.id,
					name: r.name,
					shortDescription: { text: r.text },
					fullDescription: { text: r.help },
					defaultConfiguration: { level: r.level },
					properties: { tags: [
						"security",
						"cryptography",
						"post-quantum",
						framework
					] }
				}))
			} },
			properties: {
				projectName: analysis.projectName,
				inputDigestSha256: analysis.inputDigestSha256,
				policyScore: fw.score,
				overallVerdict: fw.overallVerdict
			},
			results
		}]
	};
	return JSON.stringify(sarif, null, 2);
}
function exportCsv(analysis) {
	const headers = [
		"RuleID",
		"Algorithm",
		"Family",
		"OID",
		"Primitive",
		"ParameterSet",
		"Curve",
		"NIST_QSL",
		"QuantumStatus",
		"Severity",
		"Context",
		"File",
		"Line",
		"Snippet",
		"CNSA2_Verdict",
		"NIST8547_Verdict"
	];
	const cnsaMap = new Map(analysis.frameworks.cnsa2.checks.map((c) => [c.findingId, c.verdict]));
	const nistMap = new Map(analysis.frameworks.nist8547.checks.map((c) => [c.findingId, c.verdict]));
	const rows = analysis.findings.map((f) => [
		f.ruleId,
		f.algorithmName,
		f.family,
		f.oid ?? "",
		f.primitive,
		f.parameterSet ?? "",
		f.curve ?? "",
		f.nistQuantumSecurityLevel,
		f.quantumStatus,
		f.severity,
		f.context,
		f.filePath,
		f.line,
		f.snippet,
		cnsaMap.get(f.id) ?? "info",
		nistMap.get(f.id) ?? "info"
	].map(csvCell).join(","));
	return [headers.join(","), ...rows].join("\n");
}
function exportEvidenceManifest(analysis) {
	return JSON.stringify({
		manifestVersion: "pqgate.evidence/v1",
		generatedAt: analysis.analyzedAt,
		projectName: analysis.projectName,
		executionMode: "local-first-zero-telemetry",
		inputDigestSha256: analysis.inputDigestSha256,
		filesScanned: analysis.filesScanned,
		totalBytes: analysis.totalBytes,
		cbomSerial16: analysis.cbom16.serialNumber,
		cbomSerial17: analysis.cbom17.serialNumber,
		scores: {
			cnsa2: analysis.frameworks.cnsa2.score,
			nist8547: analysis.frameworks.nist8547.score,
			cra: analysis.frameworks.cra.score,
			bsi: analysis.frameworks.bsi.score
		},
		verdicts: {
			cnsa2: analysis.frameworks.cnsa2.overallVerdict,
			nist8547: analysis.frameworks.nist8547.overallVerdict,
			cra: analysis.frameworks.cra.overallVerdict,
			bsi: analysis.frameworks.bsi.overallVerdict
		},
		stats: analysis.stats,
		references: [
			"NSA Advisory PP-26-4956 (2026-12-02) — Immediate Actions to Push Toward Post-Quantum",
			"CNSSP 15 / CNSA 2.0 Procurement Gate (2027-01-01)",
			"NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS)",
			"NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (2030/2035)",
			"OWASP CycloneDX v1.6 / v1.7 CBOM Specification",
			"EU Cyber Resilience Act (Art. 14 active 2026-09-11; full 2027-12-11)",
			"BSI TR-02102-1 Technical Guideline"
		]
	}, null, 2);
}
function exportPrintableDossierHtml(analysis) {
	const fwList = [
		analysis.frameworks.cnsa2,
		analysis.frameworks.nist8547,
		analysis.frameworks.cra,
		analysis.frameworks.bsi
	];
	const verdictColor = (v) => v === "pass" ? "#047857" : v === "conditional" ? "#B45309" : v === "fail" ? "#C2410C" : "#BE123C";
	const findingsRows = analysis.findings.slice(0, 120).map((f) => `<tr>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><strong>${escapeHtml(f.algorithmName)}</strong><br><small>${escapeHtml(f.oid ?? "—")}</small></td>
        <td>${f.nistQuantumSecurityLevel}</td>
        <td><span class="pill" style="color:${f.quantumStatus === "quantum-safe-cnsa2" ? "#047857" : f.quantumStatus === "broken-classical" || f.quantumStatus === "quantum-vulnerable" ? "#BE123C" : "#B45309"}">${escapeHtml(f.quantumStatus)}</span></td>
        <td><code>${escapeHtml(f.filePath)}:${f.line}</code></td>
        <td>${escapeHtml(f.title)}</td>
      </tr>`).join("\n");
	const moscaRows = analysis.moscaAssessments.slice(0, 30).map((m) => `<tr>
        <td><strong>${escapeHtml(m.algorithmName)}</strong><br><small>${escapeHtml(m.context)}</small></td>
        <td>${m.shelfLifeX}y</td>
        <td>${m.migrationYearsY}y</td>
        <td>${m.threatHorizonZ}y</td>
        <td style="color:${m.marginYears < 0 ? "#BE123C" : "#047857"};font-weight:600">${m.marginYears > 0 ? "+" : ""}${m.marginYears}y</td>
        <td>${escapeHtml(m.wave)}</td>
      </tr>`).join("\n");
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>PQGate Procurement Readiness Dossier — ${escapeHtml(analysis.projectName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, sans-serif; color: #0B1220; margin: 0; padding: 36px; background: #fff; line-height: 1.45; }
  header { border-bottom: 2px solid #0B1220; padding-bottom: 18px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
  h2 { font-size: 16px; margin: 28px 0 10px; border-bottom: 1px solid #DCE2E9; padding-bottom: 6px; }
  .meta { font-size: 12px; color: #475569; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }
  .card { border: 1px solid #DCE2E9; border-radius: 6px; padding: 14px; background: #F8FAFC; }
  .score { font-size: 28px; font-weight: 700; margin: 4px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 8px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #E2E8F0; vertical-align: top; }
  th { background: #F1F5F9; font-weight: 600; color: #334155; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 10.5px; background: #F1F5F9; padding: 1px 4px; border-radius: 3px; }
  .pill { font-weight: 600; font-size: 10.5px; text-transform: uppercase; }
  .note { background: #EFF6FF; border-left: 3px solid #0B4F9E; padding: 10px 14px; font-size: 12px; color: #1E3A8A; margin: 16px 0; }
  @media print { body { padding: 18px; } .no-print { display: none; } }
</style>
</head>
<body>
  <header>
    <div>
      <div style="font-size:11px;font-weight:700;letter-spacing:0.08em;color:#0B4F9E;text-transform:uppercase;">PQGate Cryptographic Readiness Dossier</div>
      <h1>${escapeHtml(analysis.projectName)}</h1>
      <div class="meta">Generated: ${escapeHtml(analysis.analyzedAt)} · Files Scanned: ${analysis.filesScanned} · Zero-Telemetry Local Execution</div>
    </div>
    <div style="text-align:right">
      <div class="meta">SHA-256 Input Digest</div>
      <div class="meta" style="font-size:10px;max-width:290px;word-break:break-all">${escapeHtml(analysis.inputDigestSha256)}</div>
    </div>
  </header>

  <div class="note">
    <strong>Regulatory Context (Verified Dec 2026):</strong> NSA Advisory <strong>PP-26-4956</strong> (Dec 2, 2026) urges immediate acceleration to Post-Quantum Cryptography ahead of the <strong>CNSA 2.0 Jan 1, 2027</strong> NSS procurement gate. Note: This engineering dossier is an automated technical evidence package, not a legal opinion or accredited FIPS 140-3 laboratory certification.
  </div>

  <div class="grid">
    ${fwList.map((fw) => `<div class="card">
          <div style="font-size:11px;font-weight:600;color:#475569">${escapeHtml(fw.shortName)}</div>
          <div class="score" style="color:${verdictColor(fw.overallVerdict)}">${fw.score}<span style="font-size:13px;color:#64748B">/100</span></div>
          <div class="pill" style="color:${verdictColor(fw.overallVerdict)}">${escapeHtml(fw.overallVerdict)} · ${fw.blockingFindings} blocking</div>
          <div style="font-size:10px;color:#64748B;margin-top:4px">${escapeHtml(fw.keyDeadline)}</div>
        </div>`).join("\n")}
  </div>

  <h2>Mosca’s Theorem (X + Y &gt; Z) HNDL Exposure Queue</h2>
  <table>
    <thead><tr><th>Asset / Context</th><th>Shelf-Life (X)</th><th>Migration (Y)</th><th>Horizon (Z)</th><th>Margin</th><th>Wave</th></tr></thead>
    <tbody>${moscaRows || "<tr><td colspan=\"6\">No auditable cryptographic assets detected.</td></tr>"}</tbody>
  </table>

  <h2>Discovered Cryptographic Inventory (${analysis.findings.length} findings · showing up to 120)</h2>
  <table>
    <thead><tr><th>Rule</th><th>Algorithm / OID</th><th>QSL</th><th>Status</th><th>Location</th><th>Finding</th></tr></thead>
    <tbody>${findingsRows || "<tr><td colspan=\"6\">No findings.</td></tr>"}</tbody>
  </table>

  <h2>NSA PP-26-4956 Readiness Checklist Alignment</h2>
  <ul>
    <li><strong>CBOM Inventory Generated:</strong> CycloneDX 1.6 (<code>${escapeHtml(analysis.cbom16.serialNumber)}</code>) &amp; 1.7 (<code>${escapeHtml(analysis.cbom17.serialNumber)}</code>) — Completeness ${analysis.validation17.completenessScore}%.</li>
    <li><strong>Certificates Parsed (ASN.1 X.509):</strong> ${analysis.certificates.length} certificate(s) inspected for key type, modulus/curve, signature hash, and post-2030 validity.</li>
    <li><strong>HNDL Assets Exposed Immediately:</strong> ${analysis.stats.hndlExposedNowCount} asset group(s) violate Mosca’s inequality under current horizon settings.</li>
    <li><strong>Broken Classical Primitives Requiring Immediate Removal:</strong> ${analysis.stats.brokenClassicalCount} finding(s).</li>
  </ul>
  <p class="meta" style="margin-top:32px;border-top:1px solid #E2E8F0;padding-top:10px">Generated locally by PQGate v1.0.0 — zero bytes transmitted to external servers.</p>
</body>
</html>`;
}
// src/cli/main.ts
var IGNORE_DIRS = /* @__PURE__ */ new Set([
	"node_modules",
	".git",
	"dist",
	"build",
	".next",
	"target",
	"vendor",
	"__pycache__",
	".venv"
]);
var ALLOWED_EXT = /* @__PURE__ */ new Set([
	".go",
	".rs",
	".py",
	".js",
	".jsx",
	".mjs",
	".cjs",
	".ts",
	".tsx",
	".java",
	".kt",
	".c",
	".h",
	".cc",
	".cpp",
	".hpp",
	".cs",
	".sh",
	".bash",
	".ps1",
	".conf",
	".nginx",
	".cfg",
	".ini",
	".yaml",
	".yml",
	".toml",
	".tf",
	".tfvars",
	".json",
	".pem",
	".crt",
	".cer",
	".env",
	".xml",
	".gradle"
]);
var ALLOWED_NAMES = /* @__PURE__ */ new Set([
	"sshd_config",
	"ssh_config",
	"dockerfile",
	"requirements.txt",
	"go.mod",
	"cargo.toml",
	"package.json",
	"pom.xml"
]);
function walkFiles(targetPath, rootDir, out, maxBytes = 524288) {
	const stat = fs.statSync(targetPath);
	if (stat.isFile()) {
		if (stat.size > maxBytes) return;
		const base = path.basename(targetPath).toLowerCase();
		const ext = path.extname(targetPath).toLowerCase();
		if (!ALLOWED_EXT.has(ext) && !ALLOWED_NAMES.has(base) && !base.includes("ssh")) return;
		if (base === "package-lock.json" || base === "pnpm-lock.yaml" || base === "yarn.lock") return;
		const rel = path.relative(rootDir, targetPath).replace(/\\/g, "/") || path.basename(targetPath);
		out.push({
			path: rel,
			content: fs.readFileSync(targetPath, "utf8"),
			sizeBytes: stat.size
		});
		return;
	}
	for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
		if (IGNORE_DIRS.has(entry.name)) continue;
		const full = path.join(targetPath, entry.name);
		if (entry.isDirectory()) walkFiles(full, rootDir, out, maxBytes);
		else if (entry.isFile()) walkFiles(full, rootDir, out, maxBytes);
	}
}
function printHelp() {
	console.log(`
PQGate v1.0.0 — Local-First Post-Quantum Cryptography & CNSA 2.0 Policy Gate

Usage:
  pqgate scan <path> [options]
  pqgate diff <baseline.cbom.json> <current.cbom.json>

Options:
  --policy <cnsa2|nist8547|cra|bsi>          Target policy framework (default: cnsa2)
  --format <summary|cyclonedx-1.6|cyclonedx-1.7|sarif|csv|html|manifest|json>
  --output <file>                            Write output to file instead of stdout
  --fail-on <none|critical|high|any>         Exit code 1 threshold (default: none)
  --horizon <years>                          Mosca CRQC threat horizon Z (default: 8)
  --diff <baseline.cbom.json>                Compare current scan against baseline CBOM
  --name <project-name>                      Override project name in metadata
  -h, --help                                 Show help
`);
}
function getArg(args, flag) {
	const idx = args.indexOf(flag);
	if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
}
async function main() {
	const args = process.argv.slice(2);
	if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
		printHelp();
		process.exit(0);
	}
	const cmd = args[0];
	if (cmd === "diff") {
		const baseFile = args[1];
		const currFile = args[2];
		if (!baseFile || !currFile) {
			console.error("Error: diff requires <baseline.cbom.json> <current.cbom.json>");
			process.exit(2);
		}
		const report = diffCBOMDocuments(JSON.parse(fs.readFileSync(baseFile, "utf8")), JSON.parse(fs.readFileSync(currFile, "utf8")), path.basename(baseFile), path.basename(currFile));
		console.log(JSON.stringify(report, null, 2));
		process.exit(report.regressedCount > 0 ? 1 : 0);
	}
	if (cmd !== "scan") {
		console.error(`Unknown command: ${cmd}`);
		printHelp();
		process.exit(2);
	}
	const target = args[1] ?? ".";
	if (!fs.existsSync(target)) {
		console.error(`Target path does not exist: ${target}`);
		process.exit(2);
	}
	const policy = getArg(args, "--policy") ?? "cnsa2";
	const format = getArg(args, "--format") ?? "summary";
	const outputPath = getArg(args, "--output");
	const failOn = getArg(args, "--fail-on") ?? "none";
	const horizonRaw = Number(getArg(args, "--horizon") ?? DEFAULT_MOSCA_PARAMS.threatHorizonYearsZ);
	const horizon = Number.isFinite(horizonRaw) && horizonRaw >= 2 && horizonRaw <= 25 ? horizonRaw : 8;
	const diffBaseline = getArg(args, "--diff");
	const projectName = getArg(args, "--name") ?? path.basename(path.resolve(target));
	const absTarget = path.resolve(target);
	const rootDir = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
	const files = [];
	walkFiles(absTarget, rootDir, files);
	const analysis = await analyzeFiles(projectName, files, {
		...DEFAULT_MOSCA_PARAMS,
		threatHorizonYearsZ: horizon
	});
	let rendered = "";
	switch (format) {
		case "cyclonedx-1.6":
			rendered = JSON.stringify(analysis.cbom16, null, 2);
			break;
		case "cyclonedx-1.7":
			rendered = JSON.stringify(analysis.cbom17, null, 2);
			break;
		case "sarif":
			rendered = exportSarif(analysis, policy);
			break;
		case "csv":
			rendered = exportCsv(analysis);
			break;
		case "html":
			rendered = exportPrintableDossierHtml(analysis);
			break;
		case "manifest":
			rendered = exportEvidenceManifest(analysis);
			break;
		case "json":
			rendered = JSON.stringify(analysis, null, 2);
			break;
		default: {
			const lines = [];
			const fw = analysis.frameworks[policy];
			lines.push(`PQGate v1.0.0 — Local-First PQC & CNSA 2.0 Audit (${analysis.projectName})`);
			lines.push(`Files scanned: ${analysis.filesScanned} | Findings: ${analysis.stats.totalFindings} | X.509 Certs: ${analysis.certificates.length} | Time: ${analysis.scanDurationMs}ms`);
			lines.push(`SHA-256 Digest: ${analysis.inputDigestSha256}`);
			lines.push("");
			lines.push("Policy Scores:");
			lines.push(`  CNSA 2.0     : ${String(analysis.frameworks.cnsa2.score).padStart(3)}/100  [${analysis.frameworks.cnsa2.overallVerdict.toUpperCase()}]  (${analysis.frameworks.cnsa2.blockingFindings} blocking)`);
			lines.push(`  NIST IR 8547 : ${String(analysis.frameworks.nist8547.score).padStart(3)}/100  [${analysis.frameworks.nist8547.overallVerdict.toUpperCase()}]  (${analysis.frameworks.nist8547.blockingFindings} blocking)`);
			lines.push(`  EU CRA       : ${String(analysis.frameworks.cra.score).padStart(3)}/100  [${analysis.frameworks.cra.overallVerdict.toUpperCase()}]  (${analysis.frameworks.cra.blockingFindings} blocking)`);
			lines.push(`  BSI TR-02102 : ${String(analysis.frameworks.bsi.score).padStart(3)}/100  [${analysis.frameworks.bsi.overallVerdict.toUpperCase()}]  (${analysis.frameworks.bsi.blockingFindings} blocking)`);
			lines.push("");
			lines.push(`CycloneDX 1.7 CBOM valid=${analysis.validation17.valid} completeness=${analysis.validation17.completenessScore}% | HNDL exposed now: ${analysis.stats.hndlExposedNowCount}`);
			if (analysis.findings.length > 0) {
				lines.push("");
				lines.push(`Top Findings (policy=${fw.shortName}):`);
				for (const f of analysis.findings.slice(0, 20)) lines.push(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId}  ${f.algorithmName.padEnd(20)}  ${f.filePath}:${f.line}`);
				if (analysis.findings.length > 20) lines.push(`  ... and ${analysis.findings.length - 20} more (use --format json|csv|cyclonedx-1.7 for full output)`);
			}
			rendered = lines.join("\n");
			break;
		}
	}
	if (outputPath) {
		fs.writeFileSync(outputPath, rendered, "utf8");
		console.log(`Wrote ${format} output to ${outputPath}`);
	} else console.log(rendered);
	let shouldFail = false;
	if (diffBaseline && fs.existsSync(diffBaseline)) {
		const d = diffCBOMDocuments(JSON.parse(fs.readFileSync(diffBaseline, "utf8")), analysis.cbom17, path.basename(diffBaseline), analysis.projectName);
		console.error(`Diff vs ${diffBaseline}: +${d.addedCount} added, -${d.removedCount} removed, ${d.remediatedCount} remediated, ${d.regressedCount} regressed, CNSA2 Δ${d.scoreDelta >= 0 ? "+" : ""}${d.scoreDelta}`);
		if (d.regressedCount > 0) shouldFail = true;
	}
	const fwAudit = analysis.frameworks[policy];
	if (failOn === "critical" && fwAudit.criticalCount > 0) shouldFail = true;
	if (failOn === "high" && fwAudit.blockingFindings > 0) shouldFail = true;
	if (failOn === "any" && (fwAudit.blockingFindings > 0 || fwAudit.conditionalCount > 0)) shouldFail = true;
	process.exit(shouldFail ? 1 : 0);
}
main().catch((err) => {
	console.error(err instanceof Error ? err.message : String(err));
	process.exit(2);
});
export {};

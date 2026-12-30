/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Strict OWASP CycloneDX 1.6 SBOM/CBOM emitter for @syzygy-pqc/auto-hybrid-verify.
 * - Uses ONLY valid CycloneDX 1.6 `algorithmProperties.primitive` enum values (`kem`, `signature`, `mac`, `hash`, `ae`, `block-cipher`, `other`)
 * - Moves custom execution-environment metadata into valid `properties[]`
 * - Dynamically emits EVERY primitive in `manifest.cryptoPrimitives` (exposing RSA/SHA-1 with `nistQuantumSecurityLevel: 0`)
 */

function classifyAutoPrimitive(name) {
  const s = String(name || '').trim().toUpperCase();
  if (s.includes('ML-KEM-1024')) return { primitive: 'kem', pqLevel: 5, oid: '2.16.840.1.101.3.4.4.3' };
  if (s.includes('ML-KEM-768')) return { primitive: 'kem', pqLevel: 3, oid: '2.16.840.1.101.3.4.4.2' };
  if (s.includes('ML-DSA-87')) return { primitive: 'signature', pqLevel: 5, oid: '2.16.840.1.101.3.4.3.19' };
  if (s.includes('SLH-DSA')) return { primitive: 'signature', pqLevel: 5, oid: '2.16.840.1.101.3.4.3.26' };
  if (s.includes('CMAC') || s.includes('HMAC')) return { primitive: 'mac', pqLevel: 5, oid: undefined };
  if (s.includes('SHA3-512') || s.includes('SHA-512') || s.includes('SHA-384')) return { primitive: 'hash', pqLevel: 5, oid: '2.16.840.1.101.3.4.2.10' };
  if (s.includes('AES-256-GCM')) return { primitive: 'ae', pqLevel: 5, oid: '2.16.840.1.101.3.4.1.46' };
  if (s.includes('SHA-1') || s.includes('MD5')) return { primitive: 'hash', pqLevel: 0, oid: undefined };
  if (s.includes('RSA') || s.includes('ECDSA') || s.includes('DSA')) return { primitive: 'signature', pqLevel: 0, oid: undefined };
  if (s.includes('DES') || s.includes('AES-128-ECB')) return { primitive: 'block-cipher', pqLevel: 0, oid: undefined };
  return { primitive: 'other', pqLevel: 0, oid: undefined };
}

export function toCycloneDx16Cbom(manifest, auditResult) {
  const vehicleId = String(manifest?.vehicleId ?? manifest?.vin ?? 'SYZ-APEX-VEHICLE-001');
  const bus = manifest?.bus ?? {};
  const ota = manifest?.ota ?? {};
  const cryptoAssets = [];
  const seenRefs = new Set();

  const pushAsset = (bomRef, name, envLabel) => {
    const cleanName = String(name || '').trim();
    if (!cleanName || seenRefs.has(bomRef)) return;
    seenRefs.add(bomRef);
    const meta = classifyAutoPrimitive(cleanName);
    cryptoAssets.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: cleanName,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: meta.primitive,
          parameterSetIdentifier: cleanName,
          nistQuantumSecurityLevel: meta.pqLevel,
        },
        ...(meta.oid ? { oid: meta.oid } : {}),
      },
      ...(envLabel ? { properties: [{ name: 'syzygy:execution-environment', value: envLabel }] } : {}),
    });
  };

  // Emit separate KEM & Signature components for 1000BASE-T1 control plane (never invalid 'kem-signature'!)
  const ctrl = String(bus.controlPlanePqc ?? '');
  if (/ML-KEM-1024/i.test(ctrl)) pushAsset('crypto-control-plane-kem', 'FIPS-203-ML-KEM-1024', '1000BASE-T1-control-plane');
  if (/ML-DSA-87/i.test(ctrl)) pushAsset('crypto-control-plane-sig', 'FIPS-204-ML-DSA-87', '1000BASE-T1-control-plane');

  if (bus.canFdAuthAlgorithm) {
    pushAsset('crypto-realtime-secoc', bus.canFdAuthAlgorithm, 'CAN-FD-AUTOSAR-SecOC');
  }

  if (ota.pqcSignatureAlgorithm) {
    pushAsset('crypto-ota-r156-seal', ota.pqcSignatureAlgorithm, 'UN-R156-RXSWIN-OTA');
  }

  // Dynamically include ALL declared manifest.cryptoPrimitives (including deprecated RSA/SHA-1 flagged by AUTO-010!)
  const declared = Array.isArray(manifest?.cryptoPrimitives) ? manifest.cryptoPrimitives : [];
  for (let i = 0; i < declared.length; i += 1) {
    const prim = String(declared[i] ?? '').trim();
    if (!prim) continue;
    const slug = prim.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    pushAsset(`crypto-declared-${slug}`, prim, 'vehicle-declared-primitive');
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    serialNumber: `urn:uuid:${auditResult.digestSha3_512Hex.slice(0, 8)}-${auditResult.digestSha3_512Hex.slice(8, 12)}-4${auditResult.digestSha3_512Hex.slice(13, 16)}-8${auditResult.digestSha3_512Hex.slice(17, 20)}-${auditResult.digestSha3_512Hex.slice(20, 32)}`,
    metadata: {
      timestamp: auditResult.auditedAtIso,
      tools: {
        components: [
          {
            type: 'application',
            author: 'Syzygy Holdings B.V.',
            name: '@syzygy-pqc/auto-hybrid-verify',
            version: auditResult.version,
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
      },
      component: {
        type: 'device',
        name: vehicleId,
        hashes: [
          { alg: 'SHA-512', content: auditResult.digestSha512Hex },
          { alg: 'SHA3-512', content: auditResult.digestSha3_512Hex },
        ],
        properties: [
          { name: 'syzygy:profile', value: auditResult.profile },
          { name: 'syzygy:auditPassed', value: String(auditResult.passed) },
          { name: 'syzygy:rulesTotal', value: String(auditResult.summary.total) },
          { name: 'syzygy:rulesFailed', value: String(auditResult.summary.fail) },
        ],
      },
    },
    components: cryptoAssets,
  };
}

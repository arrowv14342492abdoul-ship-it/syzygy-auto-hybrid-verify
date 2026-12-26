/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure zero-dependency CycloneDX 1.6 SBOM/CBOM emitter for @syzygy-pqc/auto-hybrid-verify.
 */

export function toCycloneDx16Cbom(manifest, auditResult) {
  const vehicleId = String(manifest.vehicleId ?? manifest.vin ?? 'SYZ-APEX-VEHICLE-001');
  const bus = manifest.bus ?? {};
  const ota = manifest.ota ?? {};

  const cryptoAssets = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-control-plane-pqc',
      name: String(bus.controlPlanePqc ?? 'ML-KEM-1024 + ML-DSA-87'),
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kem-signature',
          nistQuantumSecurityLevel: 5,
          executionEnvironment: '1000BASE-T1-control-plane',
        },
        oid: '2.16.840.1.101.3.4.4.3',
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-realtime-secoc',
      name: String(bus.canFdAuthAlgorithm ?? 'AES-256-CMAC'),
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'mac',
          parameterSetIdentifier: '256',
          executionEnvironment: 'CAN-FD-AUTOSAR-SecOC',
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-ota-r156-seal',
      name: String(ota.pqcSignatureAlgorithm ?? 'FIPS-204-ML-DSA-87'),
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          nistQuantumSecurityLevel: 5,
          executionEnvironment: 'UN-R156-RXSWIN-OTA',
        },
        oid: '2.16.840.1.101.3.4.3.19',
      },
    },
  ];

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

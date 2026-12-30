/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module B — UN R155 / UN R156 3-Hash OTA RXSWIN (REAL @noble/post-quantum ML-DSA-87 Verification)
 * & EU CRA C(2026) 5252 Rules (AUTO-006..AUTO-010). Strictly fail-closed on missing sections.
 */

import {
  ML_DSA_87_SIG_BYTES,
  buildCanonicalOtaSigningPayload,
  verifyMlDsa87Portable,
} from '../pqcCrypto.mjs';

const SHA512_HEX_RE = /^[0-9a-fA-F]{128}$/;
const CRA_IN_SCOPE_CLASSES = new Set([
  'AFTERMARKET_RETROFIT_ECU',
  'ANNEX_III_HSM',
  'OBD_DONGLE',
  'WORKSHOP_TESTER',
  'WALLBOX_CHARGER',
  'COMPETITION_MOTORSPORT_ECU',
]);

// Broad legacy / quantum-vulnerable / broken classical crypto detection (AUTO-010)
const DEPRECATED_CRYPTO_RE =
  /^(RSA-(?:1024|2048|3072)|SHA-?1|MD5|3DES|DES|RC4|AES-?128-?ECB|AES-?256-?ECB|ECDSA-?P256(?:-?ONLY)?|ECDSA-?P384-?ONLY|DSA|DH-(?:1024|2048)|STATIC-HARDCODED-KEY)$/i;

export const R156_CRA_RULE_META = [
  {
    id: 'AUTO-006',
    module: 'B_R156_CRA',
    severity: 'CRITICAL',
    title: 'UN R156 3-Hash OTA Provenance Chain (H1/H2/H3) & Real FIPS 204 ML-DSA-87 Signature',
    standard: 'UNECE Regulation No. 156 / FIPS 204 ML-DSA-87',
  },
  {
    id: 'AUTO-007',
    module: 'B_R156_CRA',
    severity: 'HIGH',
    title: 'OBD-II RXSWIN Readability, A/B Atomic Rollback & Zero-Speed Flash Interlock',
    standard: 'UNECE R156 para. 7.2.1 / ISO 24089',
  },
  {
    id: 'AUTO-008',
    module: 'B_R156_CRA',
    severity: 'HIGH',
    title: 'UN R155 CSMS Certificate, ISO/SAE 21434 TARA & 10-Year CoP Log Retention',
    standard: 'UNECE Regulation No. 155 / ISO/SAE 21434',
  },
  {
    id: 'AUTO-009',
    module: 'B_R156_CRA',
    severity: 'CRITICAL',
    title: 'EU CRA Scope Boundary (Commission Guidance C(2026) 5252) & Art. 14 24h ENISA Gate',
    standard: 'Regulation (EU) 2024/2847 (CRA) / C(2026) 5252',
  },
  {
    id: 'AUTO-010',
    module: 'B_R156_CRA',
    severity: 'MEDIUM',
    title: 'Classical-Only & Legacy Cryptography Deprecation (15-Year Vehicle HNDL Hygiene)',
    standard: 'NIST SP 800-208 / CNSA 2.0 / BSI TR-02102',
  },
];

function makeFinding(meta, status, message, evidence = {}) {
  return {
    ruleId: meta.id,
    module: meta.module,
    severity: meta.severity,
    title: meta.title,
    standard: meta.standard,
    status,
    message,
    evidence,
  };
}

export function evaluateR156CraRules(manifest) {
  const ota = manifest.ota ?? {};
  const hashes = ota.hashes ?? {};
  const csms = manifest.csms ?? {};
  const cra = manifest.cra;
  const findings = [];

  // AUTO-006: UN R156 3-Hash OTA Chain (H1/H2/H3) + REAL @noble/post-quantum ML-DSA-87 verification
  {
    const meta = R156_CRA_RULE_META[0];
    const h1Ok = SHA512_HEX_RE.test(String(hashes.h1ManifestSha512 ?? ''));
    const h2Ok = SHA512_HEX_RE.test(String(hashes.h2BinarySha512 ?? ''));
    const h3Ok = SHA512_HEX_RE.test(String(hashes.h3AttestationSha512 ?? ''));
    const alg = String(ota.pqcSignatureAlgorithm ?? '');
    const sigBytes = Number(ota.signatureBytes ?? 0);
    const signingPayload = buildCanonicalOtaSigningPayload(ota);
    const cryptoVerify = verifyMlDsa87Portable(
      signingPayload,
      ota.pqcSignatureB64 ?? ota.pqcSignatureHex,
      ota.pqcPublicKeyB64 ?? ota.pqcPublicKeyHex,
    );
    const ok =
      h1Ok &&
      h2Ok &&
      h3Ok &&
      /ML-DSA-87/i.test(alg) &&
      sigBytes >= ML_DSA_87_SIG_BYTES &&
      cryptoVerify.valid;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `UN R156 3-Hash chain (H1/H2/H3 SHA-512) cryptographically verified via @noble/post-quantum ${alg} (${sigBytes} B).`
          : `UN R156 3-Hash OTA cryptographic seal failed (${cryptoVerify.reason ?? 'INVALID_HASHES_OR_METADATA'}): require 128-hex SHA-512 H1/H2/H3 + genuine ML-DSA-87 (4,627 B sig & 2,592 B pubkey).`,
        {
          h1Ok,
          h2Ok,
          h3Ok,
          pqcSignatureAlgorithm: alg,
          signatureBytes: sigBytes,
          cryptoVerified: cryptoVerify.valid,
          cryptoReason: cryptoVerify.reason,
        },
      ),
    );
  }

  // AUTO-007: RXSWIN readability, A/B atomic rollback, SoC >= 30%, zero-speed interlock
  {
    const meta = R156_CRA_RULE_META[1];
    const rxswin = String(ota.rxswinId ?? '').trim();
    const minSoc = Number(ota.minSocPct ?? 0);
    const ok =
      rxswin.length >= 6 &&
      ota.obdReadable === true &&
      ota.abAtomicRollback === true &&
      minSoc >= 30 &&
      ota.requireZeroSpeedInterlock === true;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `RXSWIN '${rxswin}' OBD-II readable with A/B atomic rollback, >=${minSoc}% SoC & standstill interlock.`
          : 'UN R156 OTA safety preconditions unmet: require rxswinId, obdReadable, abAtomicRollback, minSocPct>=30, requireZeroSpeedInterlock.',
        { rxswinId: rxswin, obdReadable: ota.obdReadable, abAtomicRollback: ota.abAtomicRollback, minSocPct: minSoc },
      ),
    );
  }

  // AUTO-008: UN R155 CSMS + ISO/SAE 21434 TARA + 10-yr CoP retention
  {
    const meta = R156_CRA_RULE_META[2];
    const validYrs = Number(csms.certificateValidityYears ?? Infinity);
    const copYrs = Number(csms.copAuditRetentionYears ?? 0);
    const ok = csms.iso21434TaraPresent === true && validYrs > 0 && validYrs <= 3 && copYrs >= 10;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `UN R155 CSMS & ISO/SAE 21434 TARA verified (${validYrs}-yr cert, ${copYrs}-yr CoP retention).`
          : 'UN R155 CSMS incomplete: require iso21434TaraPresent=true, certificateValidityYears<=3, copAuditRetentionYears>=10.',
        { iso21434TaraPresent: csms.iso21434TaraPresent, validYrs, copYrs },
      ),
    );
  }

  // AUTO-009: EU CRA C(2026) 5252 scope boundary & Art. 14 24h ENISA gate (Fail-Closed on missing cra.productClass)
  {
    const meta = R156_CRA_RULE_META[3];
    if (!cra || typeof cra !== 'object' || typeof cra.productClass !== 'string' || !cra.productClass.trim()) {
      findings.push(
        makeFinding(meta, 'FAIL', 'Missing manifest.cra.productClass declaration (cannot silently assume Art. 2(2)(c) OEM exemption).'),
      );
    } else {
      const productClass = cra.productClass.trim();
      const mustBeInScope = CRA_IN_SCOPE_CLASSES.has(productClass);
      if (mustBeInScope) {
        const enisa = String(cra.enisa24hEndpoint ?? '').trim();
        const supportYrs = Number(cra.supportPeriodYears ?? 0);
        const sbomVer = String(cra.cyclonedxSbomVersion ?? '');
        const ok = cra.inScope === true && enisa.length >= 8 && supportYrs >= 5 && sbomVer === '1.6';
        findings.push(
          makeFinding(
            meta,
            ok ? 'PASS' : 'FAIL',
            ok
              ? `EU CRA in-scope '${productClass}' verified: Art. 14 24h ENISA reporting, ${supportYrs}-yr support, CycloneDX ${sbomVer}.`
              : `VETO (C(2026) 5252): '${productClass}' CANNOT claim Art. 2(2)(c) OEM exemption; require cra.inScope=true, enisa24hEndpoint, supportPeriodYears>=5, CycloneDX 1.6 SBOM.`,
            { productClass, inScope: cra.inScope, supportPeriodYears: supportYrs, cyclonedxSbomVersion: sbomVer },
          ),
        );
      } else {
        findings.push(
          makeFinding(
            meta,
            'PASS',
            `OEM-exclusive M/N/O ECU class '${productClass}' falls under UN R155/R156 per EU CRA Art. 2(2)(c).`,
            { productClass, art22cExempt: true },
          ),
        );
      }
    }
  }

  // AUTO-010: Broad Classical-Only & Legacy Crypto Deprecation (Fail-Closed on missing cryptoPrimitives inventory)
  {
    const meta = R156_CRA_RULE_META[4];
    if (!Array.isArray(manifest.cryptoPrimitives) || manifest.cryptoPrimitives.length === 0) {
      findings.push(
        makeFinding(meta, 'FAIL', 'Missing manifest.cryptoPrimitives inventory (fail-closed; cannot verify HNDL hygiene on empty list).'),
      );
    } else {
      const primitives = manifest.cryptoPrimitives.map((x) => String(x).trim());
      const forbidden = primitives.filter((p) => DEPRECATED_CRYPTO_RE.test(p));
      const ok = forbidden.length === 0;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'WARN',
          ok
            ? `No deprecated classical-only or weak cryptographic primitives detected across ${primitives.length} declared primitive(s).`
            : `Deprecated classical-only/weak primitives detected (15-yr vehicle HNDL exposure): ${forbidden.join(', ')}.`,
          { deprecatedPrimitives: forbidden, declaredCount: primitives.length },
        ),
      );
    }
  }

  return findings;
}

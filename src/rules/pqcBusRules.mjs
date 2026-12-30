/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module A — Two-Tier Post-Quantum Automotive Bus & Aegis HSM Rules (AUTO-001..AUTO-005)
 * Strictly fail-closed when `bus` or `aegisHsm` manifest sections are missing.
 */

const ML_DSA_87_SIG_BYTES = 4627;
const CAN_FD_MAX_PAYLOAD_BYTES = 64;
const CAN_FD_FRAME_WIRE_MS_AT_5MBPS = 0.13;

export const PQC_BUS_RULE_META = [
  {
    id: 'AUTO-001',
    module: 'A_PQC_BUS',
    severity: 'CRITICAL',
    title: 'CAN-FD / J1939 Per-Frame PQC Veto (Two-Tier Bus Law)',
    standard: 'NIST FIPS 204 / ISO 11898-1 CAN-FD / ISO 26262 FTTI',
  },
  {
    id: 'AUTO-002',
    module: 'A_PQC_BUS',
    severity: 'CRITICAL',
    title: 'Real-Time AUTOSAR SecOC Single-Frame MAC & Control-Plane PQC Binding',
    standard: 'AUTOSAR SecOC / IEEE 802.3bp 1000BASE-T1 / FIPS 203-204',
  },
  {
    id: 'AUTO-003',
    module: 'A_PQC_BUS',
    severity: 'HIGH',
    title: 'Proactive 60-Second Epoch Rekeying Over 1000BASE-T1 Control Plane',
    standard: 'FIPS 203 ML-KEM-1024 / MACsec IEEE 802.1AE',
  },
  {
    id: 'AUTO-004',
    module: 'A_PQC_BUS',
    severity: 'CRITICAL',
    title: 'Zero-NVM Volatile PUF Root, -55 C Cryo-Crowbar (<18.4 us) & TVLA Guardian',
    standard: 'FIPS 140-3 Level 4 / CNSA 2.0 / BCH(511,139,55)',
  },
  {
    id: 'AUTO-005',
    module: 'A_PQC_BUS',
    severity: 'CRITICAL',
    title: 'Retrofit Passive Receive-Only OEM CAN Isolation & Immutable ECM CVN/CALID',
    standard: 'UNECE R155 / EPA Clean Air Act §203(a)(3)',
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

export function evaluatePqcBusRules(manifest, profile) {
  const bus = manifest.bus;
  const hsm = manifest.aegisHsm;
  const findings = [];

  // AUTO-001: Reject missing bus declaration OR raw per-frame PQC on CAN-FD/J1939
  {
    const meta = PQC_BUS_RULE_META[0];
    if (!bus || typeof bus !== 'object' || typeof bus.canFdAuthAlgorithm !== 'string' || !bus.canFdAuthAlgorithm.trim()) {
      findings.push(
        makeFinding(meta, 'FAIL', 'Missing manifest.bus.canFdAuthAlgorithm declaration (fail-closed).'),
      );
    } else {
      const alg = bus.canFdAuthAlgorithm.trim();
      const perFramePqc =
        bus.canFdPerFramePqc === true || /ML-DSA|ML-KEM|SLH-DSA|DILITHIUM|KYBER/i.test(alg);
      const requiredFrames = Math.ceil((ML_DSA_87_SIG_BYTES + 128) / CAN_FD_MAX_PAYLOAD_BYTES);
      const wireTimeMs = Number((requiredFrames * CAN_FD_FRAME_WIRE_MS_AT_5MBPS).toFixed(2));
      if (perFramePqc) {
        findings.push(
          makeFinding(
            meta,
            'FAIL',
            `VETO: Raw PQC per-frame on CAN-FD/J1939 ('${alg}') fragments a 4,627 B ML-DSA-87 signature into ${requiredFrames} CAN-FD frames (${wireTimeMs} ms wire saturation), violating 100-1,000 Hz real-time torque loops. Use Two-Tier PQC.`,
            { canFdAuthAlgorithm: alg, requiredFrames, estimatedWireTimeMs: wireTimeMs },
          ),
        );
      } else {
        findings.push(
          makeFinding(
            meta,
            'PASS',
            'No raw PQC signature fragmentation on real-time CAN-FD/J1939 frames.',
            { canFdAuthAlgorithm: alg },
          ),
        );
      }
    }
  }

  // AUTO-002: Verify single-frame AES-256-CMAC / HMAC-SHA3-256 SecOC + 1000BASE-T1 ML-KEM-1024/ML-DSA-87
  {
    const meta = PQC_BUS_RULE_META[1];
    const b = bus ?? {};
    const alg = String(b.canFdAuthAlgorithm ?? '');
    const validSymAlg = /^(AES-256-CMAC|HMAC-SHA3-256)$/i.test(alg);
    const macBits = Number(b.secOcMacBits ?? 0);
    const freshnessBits = Number(b.freshnessCounterBits ?? 0);
    const wireMs = Number(b.canFdWireTimeMs ?? 99);
    const ethCtrl = String(b.controlPlanePqc ?? '');
    const validCtrl = /ML-KEM-1024/i.test(ethCtrl) && /ML-DSA-87/i.test(ethCtrl);
    const ok = validSymAlg && macBits >= 64 && freshnessBits >= 32 && wireMs > 0 && wireMs <= 0.5 && validCtrl;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `Two-Tier PQC verified: ${alg} (${macBits}-bit MAC, ${freshnessBits}-bit freshness, ${wireMs} ms wire) keyed via ${ethCtrl}.`
          : 'Two-Tier PQC incomplete: require AES-256-CMAC/HMAC-SHA3-256 (>=64b MAC, >=32b freshness, <=0.50 ms wire) + 1000BASE-T1 ML-KEM-1024 + ML-DSA-87.',
        { alg, macBits, freshnessBits, wireMs, controlPlanePqc: ethCtrl },
      ),
    );
  }

  // AUTO-003: Proactive <= 60s epoch rekeying over 1000BASE-T1 (<= 60 us wire budget)
  {
    const meta = PQC_BUS_RULE_META[2];
    const b = bus ?? {};
    const intervalS = Number(b.epochRekeyIntervalSec ?? Infinity);
    const rekeyWireUs = Number(b.controlPlaneWireUs ?? Infinity);
    const ok = intervalS > 0 && intervalS <= 60 && rekeyWireUs > 0 && rekeyWireUs <= 60;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `Proactive SecOC epoch rekey verified at ${intervalS} s (${rekeyWireUs} us control-plane wire time).`
          : `Epoch rekey budget violated: interval=${intervalS} s (must be <=60 s), wire=${rekeyWireUs} us (must be <=60 us).`,
        { epochRekeyIntervalSec: intervalS, controlPlaneWireUs: rekeyWireUs },
      ),
    );
  }

  // AUTO-004: Zero-NVM Volatile PUF, >=256-bit min-entropy, <18.4 us -55 C cryo-crowbar, TVLA |t| < 4.5
  {
    const meta = PQC_BUS_RULE_META[3];
    const h = hsm ?? {};
    const nvmZero = h.nvmSeedStored === false;
    const entropy = Number(h.pufMinEntropyBits ?? 0);
    const cryoUs = Number(h.cryoCrowbarDischargeUs ?? Infinity);
    const cryoTempC = Number(h.cryoTriggerTempC ?? 0);
    const tvla = Number(h.tvlaMaxAbsT ?? Infinity);
    const ok = nvmZero && entropy >= 256 && cryoUs > 0 && cryoUs < 18.4 && cryoTempC <= -55 && tvla < 4.5;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `Aegis silicon root verified: 0 NVM seeds, ${entropy}-bit PUF entropy, ${cryoUs} us crowbar @ ${cryoTempC} C, TVLA |t|=${tvla}.`
          : 'Aegis HSM invariant failed: require nvmSeedStored=false, pufMinEntropyBits>=256, cryoCrowbarDischargeUs<18.4 @ <=-55 C, tvlaMaxAbsT<4.5.',
        { nvmSeedStored: h.nvmSeedStored, entropy, cryoUs, cryoTempC, tvla },
      ),
    );
  }

  // AUTO-005: Passive Receive-Only OEM CAN Isolation for retrofit profiles (Fail-Closed on missing bus/isRetrofit)
  {
    const meta = PQC_BUS_RULE_META[4];
    if (!bus || typeof bus !== 'object' || typeof manifest.isRetrofit !== 'boolean') {
      findings.push(
        makeFinding(meta, 'FAIL', 'Missing manifest.bus or explicit boolean manifest.isRetrofit declaration (fail-closed).'),
      );
    } else {
      const isRetrofit =
        manifest.isRetrofit === true ||
        profile === 'eu-rdw-2026' ||
        profile === 'us-sema-sce';
      if (!isRetrofit) {
        findings.push(
          makeFinding(meta, 'PASS', `OEM/Factory profile '${profile}' owns native powertrain CAN authority.`, {
            profile,
            isRetrofit: false,
          }),
        );
      } else {
        const readOnly = bus.oemCanWriteIsolation === 'HARDWARE_RECEIVE_ONLY';
        const noReflash = bus.oemEcmReflashed === false;
        const ok = readOnly && noReflash;
        findings.push(
          makeFinding(
            meta,
            ok ? 'PASS' : 'FAIL',
            ok
              ? 'Retrofit galvanic receive-only OEM CAN isolation verified; OEM ECM CVN/CALID untouched.'
              : 'VETO: Retrofit must enforce HARDWARE_RECEIVE_ONLY OEM CAN isolation and oemEcmReflashed=false (zero OEM torque injection).',
            { oemCanWriteIsolation: bus.oemCanWriteIsolation, oemEcmReflashed: bus.oemEcmReflashed },
          ),
        );
      }
    }
  }

  return findings;
}

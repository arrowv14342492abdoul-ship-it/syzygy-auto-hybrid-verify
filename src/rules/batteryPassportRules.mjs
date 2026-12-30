/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module D — Feb 18, 2027 EU Battery Passport (Reg (EU) 2023/1542 Annex XIII) Rules (AUTO-016..AUTO-020)
 * - Fail-closed when `battery.energyKwh` is missing (never silently defaults to 0 <= 2 kWh!)
 * - Chemistry-aware Art. 8 recycled content (exempts Cobalt/Nickel-free LFP/LMFP/LTO/SIB from Co/Ni floors, adds 2036 tier!)
 * - Real @noble/post-quantum ML-DSA-87 verification + timestamp freshness bound on AUTO-019!
 */

import {
  buildCanonicalDynamicBmsPayload,
  verifyMlDsa87Portable,
} from '../pqcCrypto.mjs';

const COBALT_NICKEL_FREE_CHEMISTRIES = new Set(['LFP', 'LMFP', 'LTO', 'SIB', 'SODIUM_ION', 'LIC_HESS', 'XNO']);
const DEFAULT_MAX_BMS_ATTESTATION_AGE_DAYS = 90;

export const BATTERY_PASSPORT_RULE_META = [
  {
    id: 'AUTO-016',
    module: 'D_BATTERY_PASSPORT',
    severity: 'CRITICAL',
    title: 'Mandatory >2 kWh EU Battery Passport Scope, GS1/QR URI & EU Registry ID (Feb 18, 2027)',
    standard: 'Regulation (EU) 2023/1542 Art. 77 & Annex XIII',
  },
  {
    id: 'AUTO-017',
    module: 'D_BATTERY_PASSPORT',
    severity: 'CRITICAL',
    title: 'Catena-X AAS Static Schema & Lifecycle Carbon Footprint Completeness',
    standard: 'Reg (EU) 2023/1542 Annex XIII / Catena-X AAS v3',
  },
  {
    id: 'AUTO-018',
    module: 'D_BATTERY_PASSPORT',
    severity: 'HIGH',
    title: 'Chemistry-Aware Recycled Cobalt/Lead/Lithium/Nickel Content (2031 & 2036 Tiers)',
    standard: 'Reg (EU) 2023/1542 Art. 8(2)-(3) (2031 / 2036 Tiers)',
  },
  {
    id: 'AUTO-019',
    module: 'D_BATTERY_PASSPORT',
    severity: 'CRITICAL',
    title: 'Dynamic BMS SoH/SOCE Real FIPS 204 ML-DSA-87 Signature & Timestamp Freshness',
    standard: 'Reg (EU) 2023/1542 Annex XIII Pt. 2 / FIPS 204',
  },
  {
    id: 'AUTO-020',
    module: 'D_BATTERY_PASSPORT',
    severity: 'MEDIUM',
    title: 'Second-Life & Recycler Disassembly / <=60 V Safe-State Instructions',
    standard: 'Reg (EU) 2023/1542 Annex XIII Pt. 3',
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

export function evaluateBatteryPassportRules(manifest, profile, options = {}) {
  const batt = manifest.battery;
  const dpp = manifest.batteryPassport ?? {};
  const missingBattery = !batt || typeof batt !== 'object' || !Number.isFinite(batt.energyKwh) || batt.energyKwh < 0;
  const kwh = missingBattery ? NaN : Number(batt.energyKwh);
  const inEuDppScope = !missingBattery && kwh > 2.0 && profile !== 'us-sema-sce';
  const chemistry = String(batt?.chemistry ?? dpp.staticAas?.chemistry ?? '').trim().toUpperCase();
  const isCoNiFree = COBALT_NICKEL_FREE_CHEMISTRIES.has(chemistry);
  const isSodium = chemistry === 'SIB' || chemistry === 'SODIUM_ION';
  const findings = [];

  if (missingBattery) {
    for (const meta of BATTERY_PASSPORT_RULE_META) {
      findings.push(
        makeFinding(meta, 'FAIL', 'Missing manifest.battery.energyKwh declaration (fail-closed; cannot assume <=2 kWh exemption).'),
      );
    }
    return findings;
  }

  // AUTO-016: >2 kWh scope, GS1/QR URI & EU Registry ID
  {
    const meta = BATTERY_PASSPORT_RULE_META[0];
    if (!inEuDppScope) {
      findings.push(
        makeFinding(
          meta,
          'PASS',
          `Battery (${kwh} kWh, profile='${profile}') outside mandatory >2 kWh EU Annex XIII scope.`,
          { energyKwh: kwh, profile },
        ),
      );
    } else {
      const qr = String(dpp.qrUri ?? '');
      const regId = String(dpp.euRegistryId ?? '').trim();
      const ok = dpp.enabled === true && /^https:\/\/.+/.test(qr) && regId.length >= 8;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `EU Battery Passport (${kwh} kWh) registered: ${regId} (${qr}).`
            : `Feb 18, 2027 EU Battery Passport mandatory for ${kwh} kWh (>2 kWh): require enabled=true, https:// GS1/QR URI & euRegistryId.`,
          { energyKwh: kwh, enabled: dpp.enabled, qrUri: qr, euRegistryId: regId },
        ),
      );
    }
  }

  // AUTO-017: Catena-X AAS static fields
  {
    const meta = BATTERY_PASSPORT_RULE_META[1];
    if (!inEuDppScope) {
      findings.push(makeFinding(meta, 'PASS', 'Not applicable outside EU >2 kWh scope.', { inEuDppScope }));
    } else {
      const st = dpp.staticAas ?? {};
      const ok =
        String(st.manufacturerId ?? '').trim().length >= 3 &&
        String(st.chemistry ?? '').trim().length >= 2 &&
        Number(st.ratedCapacityAh ?? 0) > 0 &&
        Number(st.nominalVoltageV ?? 0) > 0 &&
        Number(st.carbonFootprintKgCo2ePerKwh ?? 0) > 0 &&
        /^[A-E]$/.test(String(st.performanceClass ?? ''));
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `Catena-X AAS static payload valid (${st.chemistry}, ${st.carbonFootprintKgCo2ePerKwh} kg CO2e/kWh, Class ${st.performanceClass}).`
            : 'Catena-X AAS static payload incomplete: require manufacturerId, chemistry, ratedCapacityAh>0, nominalVoltageV>0, carbonFootprintKgCo2ePerKwh>0, performanceClass A-E.',
          st,
        ),
      );
    }
  }

  // AUTO-018: Chemistry-aware Recycled Content Thresholds (Reg (EU) 2023/1542 Art. 8(2) 2031 & Art. 8(3) 2036 Tiers)
  // Cobalt/Nickel-free chemistries (LFP, LMFP, LTO, SIB, XNO) are exempt from Co/Ni floors when those active metals are absent.
  {
    const meta = BATTERY_PASSPORT_RULE_META[2];
    if (!inEuDppScope) {
      findings.push(makeFinding(meta, 'PASS', 'Not applicable outside EU >2 kWh scope.', { inEuDppScope }));
    } else {
      const rc = dpp.recycledContentPct ?? {};
      const year = Number(dpp.placedOnMarketYear ?? 2027);
      const co = Number(rc.cobalt ?? 0);
      const pb = Number(rc.lead ?? 0);
      const li = Number(rc.lithium ?? 0);
      const ni = Number(rc.nickel ?? 0);
      const nonNeg = co >= 0 && pb >= 0 && li >= 0 && ni >= 0;
      const usesLead = chemistry.includes('PB') || chemistry.includes('LEAD') || pb > 0;

      let ok = nonNeg && dpp.dueDiligenceVerified === true;
      let tierLabel = 'PRE_2031_DISCLOSURE';
      if (year >= 2036) {
        tierLabel = '2036_ART8_3';
        const coOk = isCoNiFree ? true : co >= 26;
        const niOk = isCoNiFree ? true : ni >= 15;
        const liOk = isSodium ? true : li >= 12;
        const pbOk = usesLead ? pb >= 85 : true;
        ok = nonNeg && coOk && niOk && liOk && pbOk;
      } else if (year >= 2031) {
        tierLabel = '2031_ART8_2';
        const coOk = isCoNiFree ? true : co >= 16;
        const niOk = isCoNiFree ? true : ni >= 6;
        const liOk = isSodium ? true : li >= 6;
        const pbOk = usesLead ? pb >= 85 : true;
        ok = nonNeg && coOk && niOk && liOk && pbOk;
      }

      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `Recycled content verified (${tierLabel}, chem=${chemistry || 'UNSPECIFIED'}${isCoNiFree ? ' [Co/Ni-free exempt]' : ''}: Co=${co}%, Pb=${pb}%, Li=${li}%, Ni=${ni}%).`
            : year >= 2036
              ? `2036+ Reg (EU) 2023/1542 Art. 8(3) floor violated (chem=${chemistry}): require ${isCoNiFree ? 'Li>=12%' : 'Co>=26%, Li>=12%, Ni>=15%'}${usesLead ? ', Pb>=85%' : ''}.`
              : year >= 2031
                ? `2031+ Reg (EU) 2023/1542 Art. 8(2) floor violated (chem=${chemistry}): require ${isCoNiFree ? 'Li>=6%' : 'Co>=16%, Li>=6%, Ni>=6%'}${usesLead ? ', Pb>=85%' : ''}.`
                : 'Recycled-content declaration requires non-negative values and dueDiligenceVerified=true.',
          { placedOnMarketYear: year, chemistry, isCoNiFree, tierLabel, cobalt: co, lead: pb, lithium: li, nickel: ni },
        ),
      );
    }
  }

  // AUTO-019: Dynamic BMS SoH/SOCE REAL @noble/post-quantum ML-DSA-87 Verification + Timestamp Freshness
  {
    const meta = BATTERY_PASSPORT_RULE_META[3];
    if (!inEuDppScope) {
      findings.push(makeFinding(meta, 'PASS', 'Not applicable outside EU >2 kWh scope.', { inEuDppScope }));
    } else {
      const dyn = dpp.dynamicBms ?? {};
      const soh = Number(dyn.sohPct ?? -1);
      const cycleCount = Number(dyn.cycleCount ?? -1);
      const ts = String(dyn.attestationTimestampIso ?? '').trim();
      const parsedTsMs = Date.parse(ts);
      const validTs = !Number.isNaN(parsedTsMs);
      const nowMs = options.referenceNowMs ?? Date.now();
      const maxAgeDays = Number(dyn.maxAttestationAgeDays ?? DEFAULT_MAX_BMS_ATTESTATION_AGE_DAYS);
      const ageMs = validTs ? nowMs - parsedTsMs : Infinity;
      const freshTs = validTs && ageMs >= -5 * 60 * 1000 && ageMs <= maxAgeDays * 24 * 60 * 60 * 1000;

      const canonicalMsg = buildCanonicalDynamicBmsPayload(dyn, dpp.euRegistryId);
      const cryptoRes = verifyMlDsa87Portable(
        canonicalMsg,
        dyn.aegisSignatureB64 ?? dyn.aegisSignatureHex,
        dyn.aegisPublicKeyB64 ?? dyn.aegisPublicKeyHex,
      );

      const ok =
        soh >= 0 &&
        soh <= 100 &&
        cycleCount >= 0 &&
        freshTs &&
        /ML-DSA-87/i.test(String(dyn.signatureAlgorithm ?? '')) &&
        cryptoRes.valid;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `Dynamic BMS SoH=${soh}% (${cycleCount} cycles) cryptographically verified via @noble/post-quantum ML-DSA-87 @ ${ts} (fresh <=${maxAgeDays}d).`
            : `Dynamic Battery Passport attestation invalid (${!freshTs ? 'STALE_OR_FUTURE_TIMESTAMP' : cryptoRes.reason ?? 'INVALID_FIELDS'}): require valid sohPct/cycleCount, fresh ISO timestamp (<=${maxAgeDays}d) & genuine ML-DSA-87 signature.`,
          {
            sohPct: soh,
            cycleCount,
            validTs,
            freshTs,
            cryptoVerified: cryptoRes.valid,
            cryptoReason: cryptoRes.reason,
          },
        ),
      );
    }
  }

  // AUTO-020: Second-life dismantling & <=60 V safe-state discharge
  {
    const meta = BATTERY_PASSPORT_RULE_META[4];
    if (!inEuDppScope) {
      findings.push(makeFinding(meta, 'PASS', 'Not applicable outside EU >2 kWh scope.', { inEuDppScope }));
    } else {
      const dis = dpp.disassembly ?? {};
      const safeV = Number(dis.safeStateVoltageDc ?? 999);
      const ok =
        /^https:\/\/.+/.test(String(dis.dismantlingManualUri ?? '')) &&
        dis.pyrofuseDiagramIncluded === true &&
        safeV > 0 &&
        safeV <= 60;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'WARN',
          ok
            ? `Annex XIII disassembly pack verified (safe discharge <=${safeV} V DC, pyrofuse map included).`
            : 'Annex XIII recycler pack incomplete: require https:// dismantlingManualUri, pyrofuseDiagramIncluded=true & safeStateVoltageDc<=60 V.',
          { safeStateVoltageDc: safeV, pyrofuseDiagramIncluded: dis.pyrofuseDiagramIncluded },
        ),
      );
    }
  }

  return findings;
}

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module D — Feb 18, 2027 EU Battery Passport (Reg (EU) 2023/1542 Annex XIII) Rules (AUTO-016..AUTO-020)
 */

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
    title: 'Recycled Cobalt/Lead/Lithium/Nickel Content Threshold Verification',
    standard: 'Reg (EU) 2023/1542 Art. 8 (2031 / 2036 Tiers)',
  },
  {
    id: 'AUTO-019',
    module: 'D_BATTERY_PASSPORT',
    severity: 'CRITICAL',
    title: 'Dynamic BMS SoH/SOCE Aegis ML-DSA-87 Cryptographic Freshness',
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

export function evaluateBatteryPassportRules(manifest, profile) {
  const batt = manifest.battery ?? {};
  const dpp = manifest.batteryPassport ?? {};
  const kwh = Number(batt.energyKwh ?? 0);
  const inEuDppScope = kwh > 2.0 && profile !== 'us-sema-sce';
  const findings = [];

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

  // AUTO-018: Recycled content thresholds (2031: Co>=16, Pb>=85, Li>=6, Ni>=6)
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
      const needs2031 = year >= 2031;
      const nonNeg = co >= 0 && pb >= 0 && li >= 0 && ni >= 0;
      const ok = needs2031
        ? co >= 16 && pb >= 85 && li >= 6 && ni >= 6
        : nonNeg && dpp.dueDiligenceVerified === true;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `Recycled content verified (year=${year}: Co=${co}%, Pb=${pb}%, Li=${li}%, Ni=${ni}%).`
            : needs2031
              ? `2031+ recycled-content floor violated: require Co>=16%, Pb>=85%, Li>=6%, Ni>=6%.`
              : 'Recycled-content declaration requires non-negative values and dueDiligenceVerified=true.',
          { placedOnMarketYear: year, cobalt: co, lead: pb, lithium: li, nickel: ni },
        ),
      );
    }
  }

  // AUTO-019: Dynamic BMS SoH/SOCE ML-DSA-87 cryptographic freshness
  {
    const meta = BATTERY_PASSPORT_RULE_META[3];
    if (!inEuDppScope) {
      findings.push(makeFinding(meta, 'PASS', 'Not applicable outside EU >2 kWh scope.', { inEuDppScope }));
    } else {
      const dyn = dpp.dynamicBms ?? {};
      const soh = Number(dyn.sohPct ?? -1);
      const ts = String(dyn.attestationTimestampIso ?? '');
      const validTs = !Number.isNaN(Date.parse(ts));
      const ok =
        soh >= 0 &&
        soh <= 100 &&
        Number(dyn.cycleCount ?? -1) >= 0 &&
        validTs &&
        /ML-DSA-87/i.test(String(dyn.signatureAlgorithm ?? '')) &&
        String(dyn.aegisSignatureHex ?? '').length >= 64;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `Dynamic BMS SoH=${soh}% (${dyn.cycleCount} cycles) signed via Aegis ML-DSA-87 @ ${ts}.`
            : 'Dynamic Battery Passport attestation invalid: require sohPct in [0,100], cycleCount>=0, valid ISO timestamp & ML-DSA-87 signature.',
          { sohPct: soh, cycleCount: dyn.cycleCount, validTs },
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

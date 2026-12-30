/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module C — Euro 7 (Reg (EU) 2024/1257), UN GTR 24 Brake PM10, WLTP UF & US SEMA SC-E Rules (AUTO-011..AUTO-015)
 * Strictly fail-closed when required `euro7`, `wltp`, or `usEmissions` sections are absent.
 */

export const UN_GTR_24_FRICTION_SHARE = {
  ICE: 1.0,
  MHEV_48V: 0.63,
  FULL_HEV: 0.45,
  PHEV_P4: 0.30,
  P4_COAST_GRADE_PREVIEW: 0.20,
  EREV_BEV: 0.15,
};

const WLTP_UF_COEFFS = [
  26.25, -38.94, -631.05, 5964.83, -25095.0,
  60380.2, -87517.0, 75513.8, -35748.8, 7154.94,
];

export function computeWltpUtilityFactor(electricRangeKm, referenceDistanceKm) {
  if (electricRangeKm <= 0) return 0;
  const x = Math.min(electricRangeKm / referenceDistanceKm, 1.0);
  let poly = 0;
  for (let i = 0; i < WLTP_UF_COEFFS.length; i += 1) {
    poly += WLTP_UF_COEFFS[i] * Math.pow(x, i + 1);
  }
  const uf = 1 - Math.exp(-Math.max(0, poly));
  return Number(Math.max(0, Math.min(1, uf)).toFixed(6));
}

export const EURO7_WLTP_RULE_META = [
  {
    id: 'AUTO-011',
    module: 'C_EURO7_WLTP',
    severity: 'CRITICAL',
    title: 'Euro 7 Brake PM10 Ceiling & UN GTR No. 24 Friction-Share Anti-Hype Audit',
    standard: 'Regulation (EU) 2024/1257 / UN GTR No. 24 / UN R179',
  },
  {
    id: 'AUTO-012',
    module: 'C_EURO7_WLTP',
    severity: 'HIGH',
    title: 'Euro 7 Traction Battery Durability (80%/72% M1 · 75%/67% N1) & OBM/EVP',
    standard: 'Regulation (EU) 2024/1257 Annex II',
  },
  {
    id: 'AUTO-013',
    module: 'C_EURO7_WLTP',
    severity: 'HIGH',
    title: 'WLTP Utility Factor (800/2,200/4,260 km), Nov 2026 >=80 km Cutoff & EU 2035 Law Honesty',
    standard: 'Regulation (EU) 2023/443 / Regulation (EU) 2023/851',
  },
  {
    id: 'AUTO-014',
    module: 'C_EURO7_WLTP',
    severity: 'CRITICAL',
    title: 'US CAA §203(a)(3) Cold-Start Catalyst Light-Off Inhibit (>350 C) & SEMA SC-E / CARB EO',
    standard: '42 U.S.C. §7522(a)(3) / EPA June 30, 2026 SEMA SC-E / CVC §27156',
  },
  {
    id: 'AUTO-015',
    module: 'C_EURO7_WLTP',
    severity: 'MEDIUM',
    title: 'Euro 7G Geofenced ZEZ Inducement (<=5 km) & Multi-Fuel Calibration Readiness',
    standard: 'Regulation (EU) 2024/1257 Art. 8 (Euro 7G)',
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

export function evaluateEuro7WltpRules(manifest, profile) {
  const e7 = manifest.euro7;
  const wltp = manifest.wltp;
  const us = manifest.usEmissions;
  const findings = [];

  // AUTO-011: Euro 7 Brake PM10 & UN GTR 24 friction share (Fail-Closed)
  {
    const meta = EURO7_WLTP_RULE_META[0];
    if (!e7 || typeof e7 !== 'object' || !e7.powertrainClass) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.euro7.powertrainClass for Euro 7 brake PM10 audit.'));
    } else {
      const powertrainClass = String(e7.powertrainClass);
      const cFriction = UN_GTR_24_FRICTION_SHARE[powertrainClass] ?? 1.0;
      const baselinePm10 = Number(e7.baselineCastIronPm10MgKm ?? 15.0);
      const modeledPm10 = Number((baselinePm10 * cFriction).toFixed(2));
      const claimedCutPct = Number(e7.claimedBrakeDustReductionPct ?? (1 - cFriction) * 100);
      const vehicleClass = String(e7.vehicleClass ?? 'M1');
      const limitMgKm =
        e7.post2035 === true || vehicleClass === 'BEV'
          ? 3.0
          : vehicleClass === 'N1_CLASS_III'
            ? 11.0
            : 7.0;

      const mhevHypeViolation = powertrainClass === 'MHEV_48V' && claimedCutPct >= 70;
      const limitViolation = modeledPm10 > limitMgKm && e7.coatedOrCeramicRotors !== true;
      const ok = !mhevHypeViolation && !limitViolation;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          mhevHypeViolation
            ? `VETO #5: 48V MHEV UN GTR 24 friction share is 0.63 (-37% cut, ${modeledPm10} mg/km); claiming ${claimedCutPct}% brake-dust reduction is physically false.`
            : limitViolation
              ? `Euro 7 PM10 limit exceeded: modeled ${modeledPm10} mg/km > ${limitMgKm} mg/km (${vehicleClass}) without coated/ceramic rotors.`
              : `Euro 7 PM10 verified: ${modeledPm10} mg/km <= ${limitMgKm} mg/km (c_friction=${cFriction}, class=${powertrainClass}).`,
          { powertrainClass, cFriction, baselinePm10, modeledPm10, limitMgKm, claimedCutPct },
        ),
      );
    }
  }

  // AUTO-012: Euro 7 Battery Durability (80/72 M1; 75/67 N1) + OBM
  {
    const meta = EURO7_WLTP_RULE_META[1];
    const e = e7 ?? {};
    const isN1 = String(e.vehicleClass ?? 'M1').startsWith('N1');
    const min5yr = isN1 ? 75 : 80;
    const min8yr = isN1 ? 67 : 72;
    const ube5 = Number(e.ube5Yr100kPct ?? 0);
    const ube8 = Number(e.ube8Yr160kPct ?? 0);
    const ok = ube5 >= min5yr && ube8 >= min8yr && e.obmEnabled === true;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `Euro 7 Annex II battery durability verified (${ube5}% >= ${min5yr}% @ 5yr, ${ube8}% >= ${min8yr}% @ 8yr, OBM active).`
          : `Euro 7 battery durability unmet: require >=${min5yr}% @ 5yr/100k km, >=${min8yr}% @ 8yr/160k km, obmEnabled=true.`,
        { ube5Yr100kPct: ube5, ube8Yr160kPct: ube8, min5yr, min8yr, obmEnabled: e.obmEnabled },
      ),
    );
  }

  // AUTO-013: WLTP UF (800/2200/4260 km) monotonicity + >=80 km Nov 2026 cutoff + EU 2035 law check (Fail-Closed)
  {
    const meta = EURO7_WLTP_RULE_META[2];
    if (!wltp || typeof wltp !== 'object' || !Number.isFinite(wltp.electricRangeKm)) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.wltp.electricRangeKm declaration (fail-closed).'));
    } else {
      const rangeKm = Number(wltp.electricRangeKm);
      const uf800 = computeWltpUtilityFactor(rangeKm, 800);
      const uf2200 = computeWltpUtilityFactor(rangeKm, 2200);
      const uf4260 = computeWltpUtilityFactor(rangeKm, 4260);
      const monotonic = rangeKm === 0 || (uf800 > uf2200 && uf2200 > uf4260);
      const false2035Repeal = wltp.claimsEu2035BanRepealed === true;
      const claimsFreezeUnder80 = wltp.claimsNov2026UfFreeze === true && rangeKm < 80;
      const ok = rangeKm >= 0 && monotonic && !false2035Repeal && !claimsFreezeUnder80;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          false2035Repeal
            ? 'VETO #8: Reg (EU) 2023/851 (100% reduction in 2035) remains binding EU law; COM(2025) 995 (90%) is an unadopted proposal.'
            : claimsFreezeUnder80
              ? `VETO: Nov 30, 2026 EC 2,200 km UF freeze applies exclusively to >=80 km PHEVs/EREVs (declared ${rangeKm} km).`
              : `WLTP UF verified for ${rangeKm} km: UF(800)=${uf800}, UF(2200)=${uf2200}, UF(4260)=${uf4260}.`,
          { electricRangeKm: rangeKm, uf800, uf2200, uf4260, monotonic },
        ),
      );
    }
  }

  // AUTO-014: US Cold-Start Catalyst Light-Off (>350 C) & SEMA SC-E / CARB EO (Fail-Closed on missing manifest.profile/usEmissions)
  {
    const meta = EURO7_WLTP_RULE_META[3];
    if (!manifest.profile && !us) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.profile and manifest.usEmissions declaration (fail-closed).'));
    } else if (profile !== 'us-sema-sce') {
      findings.push(
        makeFinding(meta, 'PASS', `Non-US profile '${profile}' — US CAA §203 / SEMA SC-E gate advisory-clean.`, {
          profile,
        }),
      );
    } else {
      const u = us ?? {};
      const pathway = String(u.pathway ?? '');
      const validPath = /^(SEMA_SC_E|CARB_EO|CA_PRE_1975_EXEMPT)$/.test(pathway);
      const isPre75 = pathway === 'CA_PRE_1975_EXEMPT';
      const catTemp = Number(u.coldStartCatalystInhibitTempC ?? 0);
      const noAutoExemptMyth = u.claimsPassiveCanAutoExemptsFtp75 !== true;
      const ok =
        validPath &&
        noAutoExemptMyth &&
        (isPre75 || (catTemp >= 350 && u.etwValidated === true));
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          ok
            ? `US aftermarket emissions verified: pathway=${pathway}, cold-start inhibit=${catTemp} C (>=350 C), ETW validated.`
            : 'VETO: US retrofit requires SEMA_SC_E/CARB_EO (or CA_PRE_1975_EXEMPT), coldStartCatalystInhibitTempC>=350 C, etwValidated=true, and zero auto-exempt myths.',
          { pathway, coldStartCatalystInhibitTempC: catTemp, etwValidated: u.etwValidated },
        ),
      );
    }
  }

  // AUTO-015: Euro 7G geofencing (<=5 km) & multi-fuel readiness (Fail-Closed)
  {
    const meta = EURO7_WLTP_RULE_META[4];
    if (!e7 || typeof e7 !== 'object' || !Array.isArray(e7.supportedFuels) || e7.supportedFuels.length === 0) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.euro7.supportedFuels declaration for Euro 7G audit.'));
    } else {
      const geofence = e7.euro7gGeofenceEnabled === true;
      const induceKm = Number(e7.geofenceDepletionInducementKm ?? 5);
      const fuels = e7.supportedFuels;
      const ok = (!geofence || (induceKm > 0 && induceKm <= 5)) && fuels.length >= 1;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'WARN',
          ok
            ? `Euro 7G geofencing & multi-fuel (${fuels.join('/')}) verified (inducement=${induceKm} km).`
            : `Euro 7G inducement ${induceKm} km exceeds 5 km statutory cap.`,
          { euro7gGeofenceEnabled: geofence, geofenceDepletionInducementKm: induceKm, supportedFuels: fuels },
        ),
      );
    }
  }

  return findings;
}

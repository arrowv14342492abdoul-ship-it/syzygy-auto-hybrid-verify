/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module F — Physics Anti-Hype, Busbar Ampacity / I^2R Sag, Quarter-Car Wheel-Hop,
 * Zero-REE Thermal & HD Bus Rules (AUTO-026..AUTO-030). Strictly fail-closed on missing sections.
 */

export const PHYSICS_ANTI_HYPE_RULE_META = [
  {
    id: 'AUTO-026',
    module: 'F_PHYSICS_ANTI_HYPE',
    severity: 'CRITICAL',
    title: 'Bus Voltage, Peak Ampacity & I^2R Voltage-Sag Guard (48 V <=25 kW; Universal Current/Drop Bounds)',
    standard: 'SYZYGY Step-1 VETO #2 / LV148 48 V & HV Busbar Ampacity Physics',
  },
  {
    id: 'AUTO-027',
    module: 'F_PHYSICS_ANTI_HYPE',
    severity: 'CRITICAL',
    title: 'Quarter-Car Unsprung Hub-Motor Limit (<=22 kg/corner on Passive <1.6 t; m_u > 0 Guard)',
    standard: 'SYZYGY Step-1 VETO #3 / ISO 8608 Road Roughness Dynamics',
  },
  {
    id: 'AUTO-028',
    module: 'F_PHYSICS_ANTI_HYPE',
    severity: 'CRITICAL',
    title: 'Zero-REE alpha"-Fe16N2 Thermal Ceiling (<=150 C / <=36 MGOe) & Material Anti-Hype',
    standard: 'SYZYGY Step-1 VETO #7 / EU CRMA (Reg 2024/1252)',
  },
  {
    id: 'AUTO-029',
    module: 'F_PHYSICS_ANTI_HYPE',
    severity: 'HIGH',
    title: 'Steady 120 km/h CS Highway (<=12%), Passenger WHR Veto & Post-PFAS Dielectric Guard',
    standard: 'SYZYGY Step-1 VETOS #1, #6, #7 / Post-3M Novec Dec 2025 Exit',
  },
  {
    id: 'AUTO-030',
    module: 'F_PHYSICS_ANTI_HYPE',
    severity: 'HIGH',
    title: 'Heavy-Duty 730k-Stop Transit Bus Chemistry (LTO/XNO/LIC), 1,200 V SiC & Dir 96/53/EC',
    standard: 'Directive 96/53/EC / SYZ-TITAN-OS #152 HD Physics',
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

export function evaluatePhysicsAntiHypeRules(manifest, profile) {
  const pt = manifest.powertrain;
  const sus = manifest.suspension;
  const mat = manifest.materials;
  const hd = manifest.heavyDuty ?? {};
  const findings = [];

  // AUTO-026: Bus Voltage, Ampacity & I^2R Voltage-Sag Guard (blocks 48V >25kW AND high-current low-voltage hacks like 55V/500kW!)
  {
    const meta = PHYSICS_ANTI_HYPE_RULE_META[0];
    if (!pt || typeof pt !== 'object' || !Number.isFinite(pt.busVoltageV) || !Number.isFinite(pt.tractionPowerKw)) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.powertrain.{busVoltageV, tractionPowerKw} (fail-closed).'));
    } else {
      const vBus = Number(pt.busVoltageV);
      const pKw = Number(pt.tractionPowerKw);
      const currentA = vBus > 0 ? Number(((pKw * 1000) / vBus).toFixed(1)) : Infinity;
      // Default conservative harness + pack internal resistance model when unspecified:
      // LV/mid-voltage (<300V) busbar + connector loop ~ 8 mOhm; HV (>=300V) ~ 25 mOhm pack+bus
      const rOhm = Number.isFinite(pt.busResistanceMOhm)
        ? Number(pt.busResistanceMOhm) / 1000
        : vBus < 300
          ? 0.008
          : 0.025;
      const vSagV = Number((currentA * rOhm).toFixed(2));
      const vSagPct = vBus > 0 ? Number(((vSagV / vBus) * 100).toFixed(2)) : Infinity;
      const i2rLossKw = Number(((currentA * currentA * rOhm) / 1000).toFixed(2));

      const lv48Cliff = vBus <= 54 && pKw > 25.0;
      const lowVoltAmpacityCliff = vBus < 300 && currentA > 600.0;
      const hvAmpacityCliff = currentA > 1500.0;
      const sagCliff = vSagPct > 15.0;
      const violated = vBus <= 0 || pKw < 0 || lv48Cliff || lowVoltAmpacityCliff || hvAmpacityCliff || sagCliff;

      findings.push(
        makeFinding(
          meta,
          violated ? 'FAIL' : 'PASS',
          violated
            ? `VETO #2: ${pKw} kW @ ${vBus} V draws ${currentA} A (dV=${vSagV} V / ${vSagPct}% sag, I^2R=${i2rLossKw} kW loss) — violates busbar ampacity & voltage-sag physics.`
            : `Bus voltage/ampacity & I^2R physics valid: ${pKw} kW @ ${vBus} V (${currentA} A, dV=${vSagV} V / ${vSagPct}% sag, I^2R=${i2rLossKw} kW).`,
          { busVoltageV: vBus, tractionPowerKw: pKw, peakCurrentA: currentA, vSagV, vSagPct, i2rLossKw },
        ),
      );
    }
  }

  // AUTO-027: Quarter-Car Unsprung Hub-Motor Limit (with strict mU0 + deltaMu > 0 & stiffness > 0 guard)
  {
    const meta = PHYSICS_ANTI_HYPE_RULE_META[1];
    if (!sus || typeof sus !== 'object' || !Number.isFinite(sus.vehicleCurbMassKg) || !Number.isFinite(sus.baseUnsprungPerCornerKg)) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.suspension.{vehicleCurbMassKg, baseUnsprungPerCornerKg} (fail-closed).'));
    } else {
      const curbKg = Number(sus.vehicleCurbMassKg);
      const mU0 = Number(sus.baseUnsprungPerCornerKg);
      const deltaMu = Number(sus.hubMotorAddedKgPerCorner ?? 0);
      const kt = Number(sus.tireStiffnessNPerM ?? 200000);
      const ks = Number(sus.springStiffnessNPerM ?? 28000);
      const totalMu = mU0 + deltaMu;

      if (curbKg <= 0 || totalMu <= 0 || deltaMu < 0 || kt <= 0 || ks <= 0) {
        findings.push(
          makeFinding(meta, 'FAIL', `Invalid physical suspension parameters (curbKg=${curbKg}, totalMu=${totalMu} kg, kt=${kt}, ks=${ks} must be strictly positive).`, {
            curbKg, mU0, deltaMu, kt, ks,
          }),
        );
      } else {
        const fHopHz = Number((Math.sqrt((kt + ks) / totalMu) / (2 * Math.PI)).toFixed(2));
        const passiveSmallCar = curbKg < 1600 && sus.activeDampers !== true;
        const violated = deltaMu > 22 && (passiveSmallCar || (sus.steeredAxle === true && sus.activeDampers !== true));
        findings.push(
          makeFinding(
            meta,
            violated ? 'FAIL' : 'PASS',
            violated
              ? `VETO #3: +${deltaMu} kg/corner hub motor on passive ${curbKg} kg / steered axle collapses wheel-hop to ${fHopHz} Hz (>55% pothole shock spike). Reserve IWMs for >=3.5 t LCVs or active dampers.`
              : `Quarter-car unsprung wheel-hop verified: delta=${deltaMu} kg/corner, f_hop=${fHopHz} Hz (curb=${curbKg} kg).`,
            { curbKg, deltaMu, totalUnsprungKg: totalMu, fHopHz, activeDampers: sus.activeDampers === true },
          ),
        );
      }
    }
  }

  // AUTO-028: Zero-REE alpha"-Fe16N2 thermal ceiling <=150 C, <=36 MGOe & material anti-hype (Fail-Closed)
  {
    const meta = PHYSICS_ANTI_HYPE_RULE_META[2];
    if (!mat || typeof mat !== 'object' || !mat.magnetType) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.materials.magnetType declaration (fail-closed).'));
    } else {
      const mag = String(mat.magnetType);
      const tempC = Number(mat.peakMagnetTempC ?? 120);
      const bhMax = Number(mat.claimedBhMaxMgoe ?? 20);
      const fe16TempFail = mag === 'FE16N2' && tempC > 150;
      const fe16MgoeFail = mag === 'FE16N2' && bhMax > 36;
      const bannedMat =
        /^(TETRATAENITE_P_CAST|GAN_1200V_TRACTION|ASSB_100_USD_2026)$/i.test(mag) ||
        mat.usesRetractedTetrataenite === true ||
        mat.uses1200vGanTraction === true ||
        mat.claims2026Assb100UsdKwh === true;
      const ok = !fe16TempFail && !fe16MgoeFail && !bannedMat;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          fe16TempFail
            ? `VETO #7: alpha"-Fe16N2 operating temp ${tempC} C exceeds strict 150 C cap (irreversible phase decomposition at 200-250 C).`
            : fe16MgoeFail
              ? `VETO #7: alpha"-Fe16N2 claimed ${bhMax} MGOe exceeds honest 2026-2029 10-36 MGOe bound.`
              : bannedMat
                ? `VETO #7: Forbidden/unverified material claim detected (${mag} / retracted P-cast tetrataenite / 1,200 V GaN TRL 5-6 / 2026 $100 ASSB).`
                : `Zero-REE / traction material envelope verified: ${mag} @ ${tempC} C (${bhMax} MGOe).`,
          { magnetType: mag, peakMagnetTempC: tempC, claimedBhMaxMgoe: bhMax },
        ),
      );
    }
  }

  // AUTO-029: Steady 120 km/h CS highway <=12%, passenger WHR veto & post-PFAS dielectric guard (Fail-Closed)
  {
    const meta = PHYSICS_ANTI_HYPE_RULE_META[3];
    if (!pt || !mat || typeof mat.dielectricCoolant !== 'string' || !mat.dielectricCoolant.trim()) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.powertrain or manifest.materials.dielectricCoolant (fail-closed).'));
    } else {
      const csHwy = Number(pt.claimedCsHighwayFuelCutPct ?? 0);
      const isMildOrBoltOn = pt.isMildOrBoltOnHybrid === true;
      const hwyFail = isMildOrBoltOn && csHwy > 12.0;
      const whr = String(pt.wasteHeatArchitecture ?? 'NONE');
      const isHdClass8 = profile === 'hd-titan' || Number(hd.gvwTonnes ?? 0) >= 7.5;
      const whrFail =
        /^(EXHAUST_TEG|PASSENGER_ORC|MICRO_TURBINE_EREV|WANKEL_EREV|PASSENGER_FPLG)$/i.test(whr) ||
        (whr === 'HD_CLASS8_ORC' && !isHdClass8);
      const coolant = String(mat.dielectricCoolant);
      const pfasFail = /3M_NOVEC|NOVEC_7100|NOVEC_7200/i.test(coolant);
      const crashRailFail = mat.crashRailStructuralBattery === true;
      const ok = !hwyFail && !whrFail && !pfasFail && !crashRailFail;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          hwyFail
            ? `VETO #1: Claimed ${csHwy}% steady 120 km/h CS highway fuel cut on mild/bolt-on hybrid exceeds physical 2-6% (hard 12% veto).`
            : whrFail
              ? `VETO #6: Disallowed waste-heat/range-extender architecture '${whr}' (ORC restricted strictly to Class-8 >7.5 t trucks).`
              : pfasFail
                ? `VETO #7: Discontinued PFAS fluid '${coolant}' (3M exited Dec 31, 2025); use post-PFAS single-phase dielectric oil.`
                : crashRailFail
                  ? 'VETO #7: Structural battery inside crash rails forbidden (Ashby efficiency <=0.47).'
                  : `Highway/WHR/coolant sanity verified (CS hwy=${csHwy}%, WHR=${whr}, coolant=${coolant}).`,
          { csHwy, whr, coolant, crashRailStructuralBattery: mat.crashRailStructuralBattery === true },
        ),
      );
    }
  }

  // AUTO-030: Heavy-Duty 730k-Stop Bus Chemistry, 1,200 V SiC & Directive 96/53/EC (Fail-Closed on missing heavyDuty)
  {
    const meta = PHYSICS_ANTI_HYPE_RULE_META[4];
    if (!manifest.heavyDuty || typeof manifest.heavyDuty !== 'object') {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.heavyDuty declaration (fail-closed).'));
    } else {
      const isHd = profile === 'hd-titan' || Number(hd.gvwTonnes ?? 0) >= 7.5;
      if (!isHd) {
        findings.push(
          makeFinding(meta, 'PASS', `Light-duty profile '${profile}' — HD bus/truck rules advisory-clean.`, {
            profile,
          }),
        );
      } else {
        const stops = Number(hd.targetLifetimeStops ?? 0);
        const chem = String(manifest.battery?.chemistry ?? 'LTO');
        const busNmcFail = stops >= 500000 && /^STANDARD_NMC$/i.test(chem);
        const claims44tEnacted = hd.claimsEu44tDirectiveAlreadyBindingLaw === true;
        const vBus = Number(pt?.busVoltageV ?? 1200);
        const i2rRatioVs800 = vBus > 0 ? Number(Math.pow(800 / vBus, 2).toFixed(4)) : Infinity;
        const ok = !busNmcFail && !claims44tEnacted && Number.isFinite(i2rRatioVs800);
        findings.push(
          makeFinding(
            meta,
            ok ? 'PASS' : 'FAIL',
            busNmcFail
              ? `VETO: Standard NMC exhausts cycle life well before ${stops} urban transit stops; require LTO, XNO, or LIC_HESS.`
              : claims44tEnacted
                ? 'Directive 96/53/EC binding international cap remains 40 t (+1 t alt-fuel / +2 t ZEV); Dec 2026 44 t trilogue deal awaits formal adoption/transposition.'
                : `HD powertrain verified (${stops} stops, ${chem}, ${vBus} V -> ${i2rRatioVs800}x I^2R vs 800 V).`,
            { targetLifetimeStops: stops, chemistry: chem, busVoltageV: vBus, i2rRatioVs800 },
          ),
        );
      }
    }
  }

  return findings;
}

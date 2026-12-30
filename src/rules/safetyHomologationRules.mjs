/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module E — ISO 26262 ASIL-D, ISO 21448 SOTIF, UN R100 (DC<=60V & AC<=30V rms + RC Discharge Math)
 * & National Homologation Rules (AUTO-021..AUTO-025). Strictly fail-closed on missing sections.
 */

export const SAFETY_HOMOLOGATION_RULE_META = [
  {
    id: 'AUTO-021',
    module: 'E_SAFETY_HOMOLOGATION',
    severity: 'CRITICAL',
    title: 'ISO 26262 Part 5 ASIL-D Hardware Metrics (SPFM>=99%, LFM>=90%, PMHF<10 FIT) & E-Gas',
    standard: 'ISO 26262:2018 (3rd Ed. DIS 2026) / E-Gas 3-Level',
  },
  {
    id: 'AUTO-022',
    module: 'E_SAFETY_HOMOLOGATION',
    severity: 'CRITICAL',
    title: 'UN R100 HV Safety: >60 V DC / >30 V AC rms, Isolation, RC Discharge <=1s/5s, <10 ms Pyro & >=5 min TP Warning',
    standard: 'UNECE Regulation No. 100 Rev. 3 (03/04/05 Series)',
  },
  {
    id: 'AUTO-023',
    module: 'E_SAFETY_HOMOLOGATION',
    severity: 'CRITICAL',
    title: 'ISO 21448 SOTIF Split-Mu Rear-Regen ABS Yield (<=5 ms) & Yaw Rate Ceiling',
    standard: 'ISO 21448:2022 (SOTIF) / UN R13-H',
  },
  {
    id: 'AUTO-024',
    module: 'E_SAFETY_HOMOLOGATION',
    severity: 'CRITICAL',
    title: 'RDW Art. 6.2 Pre-Jul-2027 Grandfathering & Anti-Myth Gate (UN R115 / FR Decret Retrofit)',
    standard: 'NL Regeling voertuigen Art. 6.2 (Oct 2026) / UN R100r3a5e O3-O4',
  },
  {
    id: 'AUTO-025',
    module: 'E_SAFETY_HOMOLOGATION',
    severity: 'HIGH',
    title: 'Classic Reversible Packaging Bounds & Motorsport Sanctioning Guard (FIA GT3 / WRC Ban)',
    standard: 'UK DVLA V627/3 / DE StVZO §23 / FIA GT3 & WRC Technical Regs',
  },
];

/**
 * Compute exact RC bleed discharge time (seconds) from initial bus voltage V0 down to safe 60 V DC:
 *   t_60V = R_bleed * C_bus * ln(V0 / 60)
 */
export function computeRcDischargeTo60VSec(busVoltageV, capacitanceUf, bleedResistanceOhm) {
  if (!Number.isFinite(busVoltageV) || busVoltageV <= 60) return 0;
  if (!Number.isFinite(capacitanceUf) || capacitanceUf <= 0 || !Number.isFinite(bleedResistanceOhm) || bleedResistanceOhm <= 0) {
    return Infinity;
  }
  const cFarads = capacitanceUf * 1e-6;
  return Number((bleedResistanceOhm * cFarads * Math.log(busVoltageV / 60)).toFixed(4));
}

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

export function evaluateSafetyHomologationRules(manifest, profile) {
  const safety = manifest.safety ?? {};
  const hv = manifest.hvSafety ?? {};
  const sotif = manifest.sotif ?? {};
  const hom = manifest.homologation;
  const pt = manifest.powertrain;
  const findings = [];

  // AUTO-021: ISO 26262 ASIL-D
  {
    const meta = SAFETY_HOMOLOGATION_RULE_META[0];
    const spfm = Number(safety.spfmPct ?? 0);
    const lfm = Number(safety.lfmPct ?? 0);
    const pmhf = Number(safety.pmhfFit ?? Infinity);
    const ftti = Number(safety.fttiMs ?? Infinity);
    const ok = spfm >= 99.0 && lfm >= 90.0 && pmhf > 0 && pmhf < 10.0 && ftti > 0 && ftti <= 100 && safety.egasThreeLevel === true;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `ISO 26262 ASIL-D verified: SPFM=${spfm}%, LFM=${lfm}%, PMHF=${pmhf} FIT (<10), FTTI=${ftti} ms, E-Gas L1/L2/L3.`
          : 'ISO 26262 ASIL-D metric failed: require spfmPct>=99, lfmPct>=90, pmhfFit<10, fttiMs<=100, egasThreeLevel=true.',
        { spfm, lfm, pmhf, ftti, egasThreeLevel: safety.egasThreeLevel },
      ),
    );
  }

  // AUTO-022: UN R100 HV Safety (DC > 60 V OR AC rms > 30 V per UN R100 Rev. 3 §2.47 + RC discharge math)
  {
    const meta = SAFETY_HOMOLOGATION_RULE_META[1];
    if (!pt || typeof pt !== 'object' || !Number.isFinite(pt.busVoltageV)) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.powertrain.busVoltageV for UN R100 Class B HV safety check.'));
    } else {
      const vBus = Number(pt.busVoltageV);
      const vAcRms = Number(pt.busAcRmsV ?? 0);
      const isClassBHv = vBus > 60 || vAcRms > 30;
      if (!isClassBHv) {
        findings.push(
          makeFinding(meta, 'PASS', `SELV bus (${vBus} V DC <= 60 V & ${vAcRms} V AC rms <= 30 V) below UN R100 Class B HV threshold.`, {
            busVoltageV: vBus,
            busAcRmsV: vAcRms,
          }),
        );
      } else {
        const dcIso = Number(hv.dcIsolationOhmPerV ?? 0);
        const acIso = Number(hv.acIsolationOhmPerV ?? 0);
        const connDis = Number(hv.connectorDischargeSec ?? Infinity);
        const crashDis = Number(hv.crashDischargeSec ?? Infinity);
        const pyroMs = Number(hv.pyroDisconnectMs ?? Infinity);
        const tpWarn = Number(hv.thermalPropagationWarningMin ?? 0);

        // Optional physical RC bleed-resistor verification: t = R * C * ln(V0 / 60)
        let rcDischargeSec = null;
        let rcPhysicsOk = true;
        if (hv.busCapacitanceUf !== undefined || hv.bleedResistanceOhm !== undefined) {
          rcDischargeSec = computeRcDischargeTo60VSec(vBus, Number(hv.busCapacitanceUf), Number(hv.bleedResistanceOhm));
          rcPhysicsOk = Number.isFinite(rcDischargeSec) && rcDischargeSec <= 5.0 && rcDischargeSec <= crashDis + 0.05;
        }

        const ok =
          hv.ipxxbIpxxd === true &&
          dcIso >= 100 &&
          acIso >= 500 &&
          connDis > 0 &&
          connDis <= 1.0 &&
          crashDis > 0 &&
          crashDis <= 5.0 &&
          rcPhysicsOk &&
          pyroMs > 0 &&
          pyroMs < 10.0 &&
          tpWarn >= 5.0;
        findings.push(
          makeFinding(
            meta,
            ok ? 'PASS' : 'FAIL',
            ok
              ? `UN R100 (${vBus} V DC / ${vAcRms} V AC rms) verified: ${dcIso}/${acIso} Ohm/V, ${connDis}s/${crashDis}s discharge${rcDischargeSec !== null ? ` (RC=${rcDischargeSec}s)` : ''}, ${pyroMs} ms pyro, ${tpWarn} min TP warning.`
              : `UN R100 HV safety unmet (${!rcPhysicsOk ? `RC_DISCHARGE_PHYSICS_FAIL:${rcDischargeSec}s` : 'REQUIREMENTS_UNMET'}): require IPXXB/D, >=100/500 Ohm/V, <=1s/5s RC discharge, <10 ms pyro, >=5 min thermal propagation warning.`,
            { vBus, vAcRms, dcIso, acIso, connDis, crashDis, rcDischargeSec, pyroMs, tpWarn },
          ),
        );
      }
    }
  }

  // AUTO-023: ISO 21448 SOTIF split-mu rear-regen ABS yield <= 5 ms
  {
    const meta = SAFETY_HOMOLOGATION_RULE_META[2];
    const rampMs = Number(sotif.splitMuRegenYieldMs ?? Infinity);
    const slipPct = Number(sotif.slipTriggerThresholdPct ?? Infinity);
    const yawDegS = Number(sotif.maxSplitMuYawRateDegS ?? Infinity);
    const ok = rampMs > 0 && rampMs <= 5.0 && slipPct > 0 && slipPct <= 4.0 && yawDegS > 0 && yawDegS <= 2.5;
    findings.push(
      makeFinding(
        meta,
        ok ? 'PASS' : 'FAIL',
        ok
          ? `ISO 21448 SOTIF verified: rear regen yields in ${rampMs} ms @ ${slipPct}% slip (max yaw ${yawDegS} deg/s <= 2.5).`
          : 'ISO 21448 SOTIF violation: require splitMuRegenYieldMs<=5.0, slipTriggerThresholdPct<=4.0, maxSplitMuYawRateDegS<=2.5.',
        { rampMs, slipPct, yawDegS },
      ),
    );
  }

  // AUTO-024: RDW Art. 6.2 grandfathering & UN R115 / FR Decret Retrofit anti-myth gate (Fail-Closed)
  {
    const meta = SAFETY_HOMOLOGATION_RULE_META[3];
    if (!hom || typeof hom !== 'object' || !hom.pathway) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.homologation.pathway declaration (fail-closed).'));
    } else {
      const pathway = String(hom.pathway);
      const isHybrid = pt?.hasIce !== false;
      const r115Myth = pathway === 'UN_R115';
      const frDecretHybridMyth = pathway === 'FR_DECRET_RETROFIT' && isHybrid;
      const firstReg = String(hom.vinFirstRegDate ?? '');
      const validDate = /^\d{4}-\d{2}-\d{2}$/.test(firstReg);
      const rdwPost2027Violation =
        pathway === 'RDW_ART6_2_UN_R100_02_ALT' && (!validDate || firstReg >= '2027-07-01');
      const trailerCheck =
        hom.isElectrifiedTrailer !== true || hom.unR100O3O4Compliant === true;
      const ok = !r115Myth && !frDecretHybridMyth && !rdwPost2027Violation && trailerCheck;
      findings.push(
        makeFinding(
          meta,
          ok ? 'PASS' : 'FAIL',
          r115Myth
            ? 'VETO #8: UN R115 applies strictly to LPG/CNG gas retrofits, NOT electric or hybrid kits.'
            : frDecretHybridMyth
              ? 'VETO #8: France Arrêté du 13 mars 2020 (Décret Rétrofit) applies strictly to 100% BEV/FCEV (ICE removal); hybrid kits must use RTI or OEM multi-stage.'
              : rdwPost2027Violation
                ? `RDW Art. 6.2 cutoff breached: vehicle first registered '${firstReg}' (>=2027-07-01 or missing) requires full UN R100.03 Annex 1 approval.`
                : !trailerCheck
                  ? 'Electrified O3/O4 trailer/e-dolly requires UN R100 Rev. 3 Amend 5 (R100r3a5e) isolation & J1939 cab warning compliance.'
                  : `Homologation route '${pathway}' legally valid (firstReg=${firstReg || 'N/A'}).`,
          { pathway, firstReg, isHybrid, isElectrifiedTrailer: hom.isElectrifiedTrailer },
        ),
      );
    }
  }

  // AUTO-025: Classic reversibility & FIA GT3/WRC hybrid ban (Fail-Closed on missing segment)
  {
    const meta = SAFETY_HOMOLOGATION_RULE_META[4];
    if (!manifest.segment && !manifest.motorsportSeries) {
      findings.push(makeFinding(meta, 'FAIL', 'Missing manifest.segment or manifest.motorsportSeries declaration (fail-closed).'));
    } else {
      const seg = String(manifest.segment ?? '');
      const series = String(manifest.motorsportSeries ?? '');
      const bannedSeries = /^(FIA_GT3|FIA_WRC_RALLY1)$/i.test(series) && pt?.hasElectricTraction !== false;
      if (bannedSeries) {
        findings.push(
          makeFinding(
            meta,
            'FAIL',
            `VETO #8: '${series}' prohibits hybrid powertrains under 2025-2026 FIA technical regulations.`,
            { motorsportSeries: series },
          ),
        );
      } else if (seg === 'CLASSIC_RESTOMOD') {
        const cl = manifest.classic ?? {};
        const mass = Number(cl.kitGrossMassKg ?? Infinity);
        const bal = Math.abs(Number(cl.frontRearBalanceDeltaPp ?? Infinity));
        const ok = cl.zeroChassisCut === true && mass > 0 && mass <= 85 && bal <= 1.5 && cl.postConversionMotAcknowledged === true;
        findings.push(
          makeFinding(
            meta,
            ok ? 'PASS' : 'FAIL',
            ok
              ? `Classic reversible kit verified: zero-cut, ${mass} kg (<=85 kg), ${bal} pp F/R shift (<=1.5 pp), MOT/heritage acknowledged.`
              : 'Classic restomod bounds violated: require zeroChassisCut=true, kitGrossMassKg<=85, |frontRearBalanceDeltaPp|<=1.5, postConversionMotAcknowledged=true.',
            { mass, bal, zeroChassisCut: cl.zeroChassisCut },
          ),
        );
      } else {
        findings.push(
          makeFinding(meta, 'PASS', `Segment '${seg || profile}' / series '${series || 'ROAD'}' sanctioning-compliant.`, {
            segment: seg,
            motorsportSeries: series,
          }),
        );
      }
    }
  }

  return findings;
}

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/auto-hybrid-verify@1.0.0
 * Apache-2.0 €0 Forever zero-dependency offline verifier (30 rules: AUTO-001..AUTO-030)
 * Maintained by standalone Syzygy Holdings B.V. (Netherlands · EU ITAR-Free).
 */

import crypto from 'node:crypto';
import { PQC_BUS_RULE_META, evaluatePqcBusRules } from './rules/pqcBusRules.mjs';
import { R156_CRA_RULE_META, evaluateR156CraRules } from './rules/r156CraRules.mjs';
import {
  EURO7_WLTP_RULE_META,
  UN_GTR_24_FRICTION_SHARE,
  computeWltpUtilityFactor,
  evaluateEuro7WltpRules,
} from './rules/euro7WltpRules.mjs';
import { BATTERY_PASSPORT_RULE_META, evaluateBatteryPassportRules } from './rules/batteryPassportRules.mjs';
import { SAFETY_HOMOLOGATION_RULE_META, evaluateSafetyHomologationRules } from './rules/safetyHomologationRules.mjs';
import { PHYSICS_ANTI_HYPE_RULE_META, evaluatePhysicsAntiHypeRules } from './rules/physicsAntiHypeRules.mjs';
import { toSarif210 } from './sarif.mjs';
import { toCycloneDx16Cbom } from './cbom.mjs';

export const PACKAGE_VERSION = '1.0.0';
export const VALID_PROFILES = ['eu-rdw-2026', 'eu-oem-euro7', 'us-sema-sce', 'fia-track', 'hd-titan'];

export const RULES_CATALOG = Object.freeze([
  ...PQC_BUS_RULE_META,
  ...R156_CRA_RULE_META,
  ...EURO7_WLTP_RULE_META,
  ...BATTERY_PASSPORT_RULE_META,
  ...SAFETY_HOMOLOGATION_RULE_META,
  ...PHYSICS_ANTI_HYPE_RULE_META,
]);

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeDualTranscriptDigests(payload) {
  const bytes = Buffer.from(canonicalJson(payload), 'utf8');
  return {
    digestSha512Hex: crypto.createHash('sha512').update(bytes).digest('hex'),
    digestSha3_512Hex: crypto.createHash('sha3-512').update(bytes).digest('hex'),
  };
}

/**
 * Evaluates all 30 deterministic automotive hybrid, safety, PQC, Euro 7, Battery Passport,
 * and anti-hype physics rules (AUTO-001..AUTO-030).
 */
export function verifyAutoHybridManifest(manifest, options = {}) {
  const profile = options.profile ?? manifest?.profile ?? 'eu-oem-euro7';
  const strict = options.strict !== false;
  if (!VALID_PROFILES.includes(profile)) {
    throw new Error(`Invalid profile '${profile}'. Supported: ${VALID_PROFILES.join(', ')}`);
  }
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('Manifest must be a valid JSON object.');
  }

  const findings = [
    ...evaluatePqcBusRules(manifest, profile),
    ...evaluateR156CraRules(manifest, profile),
    ...evaluateEuro7WltpRules(manifest, profile),
    ...evaluateBatteryPassportRules(manifest, profile),
    ...evaluateSafetyHomologationRules(manifest, profile),
    ...evaluatePhysicsAntiHypeRules(manifest, profile),
  ];

  const pass = findings.filter((f) => f.status === 'PASS').length;
  const fail = findings.filter((f) => f.status === 'FAIL').length;
  const warn = findings.filter((f) => f.status === 'WARN').length;

  let exitCode = 0;
  if (fail > 0) {
    exitCode = 2;
  } else if (warn > 0 && strict) {
    exitCode = 3;
  }

  const { digestSha512Hex, digestSha3_512Hex } = computeDualTranscriptDigests({
    version: PACKAGE_VERSION,
    profile,
    manifest,
    findings: findings.map((f) => ({ ruleId: f.ruleId, status: f.status })),
  });

  return {
    schemaVersion: 'syzygy-auto-verify-v1',
    version: PACKAGE_VERSION,
    profile,
    strict,
    passed: exitCode === 0,
    exitCode,
    auditedAtIso: options.auditedAtIso ?? '2026-12-25T22:00:00Z',
    summary: { total: findings.length, pass, fail, warn },
    digestSha512Hex,
    digestSha3_512Hex,
    findings,
  };
}

const SAMPLE_HASH_1 = 'a'.repeat(128);
const SAMPLE_HASH_2 = 'b'.repeat(128);
const SAMPLE_HASH_3 = 'c'.repeat(128);

/**
 * Generates golden compliant manifests for each of the 5 supported verification profiles.
 */
export function createGoldenFixture(profile = 'eu-oem-euro7') {
  const base = {
    vehicleId: `SYZ-APEX-${profile.toUpperCase()}`,
    profile,
    segment: 'OEM_PLATFORM',
    isRetrofit: profile === 'eu-rdw-2026' || profile === 'us-sema-sce' || profile === 'hd-titan',
    bus: {
      canFdPerFramePqc: false,
      canFdAuthAlgorithm: 'AES-256-CMAC',
      secOcMacBits: 64,
      freshnessCounterBits: 32,
      canFdWireTimeMs: 0.13,
      controlPlanePqc: '1000BASE-T1 ML-KEM-1024 + ML-DSA-87',
      epochRekeyIntervalSec: 60,
      controlPlaneWireUs: 37.5,
      oemCanWriteIsolation: 'HARDWARE_RECEIVE_ONLY',
      oemEcmReflashed: false,
    },
    aegisHsm: {
      nvmSeedStored: false,
      pufMinEntropyBits: 263,
      cryoCrowbarDischargeUs: 14.4,
      cryoTriggerTempC: -55,
      tvlaMaxAbsT: 2.1,
    },
    ota: {
      hashes: {
        h1ManifestSha512: SAMPLE_HASH_1,
        h2BinarySha512: SAMPLE_HASH_2,
        h3AttestationSha512: SAMPLE_HASH_3,
      },
      pqcSignatureAlgorithm: 'FIPS-204-ML-DSA-87',
      signatureBytes: 4627,
      rxswinId: 'SYZ-RXSWIN-2026-001',
      obdReadable: true,
      abAtomicRollback: true,
      minSocPct: 35,
      requireZeroSpeedInterlock: true,
    },
    csms: {
      iso21434TaraPresent: true,
      certificateValidityYears: 3,
      copAuditRetentionYears: 10,
    },
    cra: {
      productClass: 'OEM_EXCLUSIVE_MNO_ECU',
      inScope: false,
      enisa24hEndpoint: 'https://csirt.syzygy-holdings.eu/cra-art14',
      supportPeriodYears: 10,
      cyclonedxSbomVersion: '1.6',
    },
    cryptoPrimitives: ['ML-KEM-1024', 'ML-DSA-87', 'SLH-DSA-256s', 'AES-256-CMAC', 'SHA3-512'],
    euro7: {
      powertrainClass: 'EREV_BEV',
      vehicleClass: 'M1',
      baselineCastIronPm10MgKm: 15.0,
      claimedBrakeDustReductionPct: 85,
      post2035: false,
      coatedOrCeramicRotors: false,
      ube5Yr100kPct: 86,
      ube8Yr160kPct: 79,
      obmEnabled: true,
      euro7gGeofenceEnabled: true,
      geofenceDepletionInducementKm: 5,
      supportedFuels: ['GASOLINE', 'E85', 'EFUEL'],
    },
    wltp: {
      electricRangeKm: 185,
      claimsEu2035BanRepealed: false,
      claimsNov2026UfFreeze: true,
    },
    usEmissions: {
      pathway: 'SEMA_SC_E',
      coldStartCatalystInhibitTempC: 360,
      etwValidated: true,
      claimsPassiveCanAutoExemptsFtp75: false,
    },
    battery: {
      energyKwh: 28.5,
      chemistry: 'LFP',
    },
    batteryPassport: {
      enabled: true,
      qrUri: 'https://id.syzygy-supply.eu/01/08719999000018/21/SYZ2027DPP001',
      euRegistryId: 'EU-DPP-NL-2027-000198',
      placedOnMarketYear: 2027,
      dueDiligenceVerified: true,
      staticAas: {
        manufacturerId: 'SYZYGY-HOLDINGS-BV-NL',
        chemistry: 'LFP',
        ratedCapacityAh: 71.25,
        nominalVoltageV: 400,
        carbonFootprintKgCo2ePerKwh: 58.4,
        performanceClass: 'A',
      },
      recycledContentPct: { cobalt: 0, lead: 88, lithium: 8, nickel: 0 },
      dynamicBms: {
        sohPct: 98.4,
        cycleCount: 42,
        attestationTimestampIso: '2026-12-25T20:00:00Z',
        signatureAlgorithm: 'FIPS-204-ML-DSA-87',
        aegisSignatureHex: 'd'.repeat(128),
      },
      disassembly: {
        dismantlingManualUri: 'https://docs.syzygy-holdings.eu/dpp/disassembly-v1',
        pyrofuseDiagramIncluded: true,
        safeStateVoltageDc: 48,
      },
    },
    safety: {
      spfmPct: 99.4,
      lfmPct: 93.2,
      pmhfFit: 2.86,
      fttiMs: 40,
      egasThreeLevel: true,
    },
    hvSafety: {
      ipxxbIpxxd: true,
      dcIsolationOhmPerV: 500,
      acIsolationOhmPerV: 1000,
      connectorDischargeSec: 0.45,
      crashDischargeSec: 1.8,
      pyroDisconnectMs: 1.2,
      thermalPropagationWarningMin: 12.0,
    },
    sotif: {
      splitMuRegenYieldMs: 3.2,
      slipTriggerThresholdPct: 3.5,
      maxSplitMuYawRateDegS: 1.7,
    },
    homologation: {
      pathway: 'EU_WVTA_2018_858',
      vinFirstRegDate: '2026-11-30',
      isElectrifiedTrailer: false,
      unR100O3O4Compliant: true,
    },
    powertrain: {
      hasIce: true,
      hasElectricTraction: true,
      busVoltageV: 800,
      tractionPowerKw: 220,
      isMildOrBoltOnHybrid: false,
      claimedCsHighwayFuelCutPct: 4.5,
      wasteHeatArchitecture: 'NONE',
    },
    suspension: {
      vehicleCurbMassKg: 1850,
      baseUnsprungPerCornerKg: 42,
      hubMotorAddedKgPerCorner: 0,
      tireStiffnessNPerM: 210000,
      springStiffnessNPerM: 30000,
      activeDampers: false,
      steeredAxle: false,
    },
    materials: {
      magnetType: 'BRUSHLESS_EESM',
      peakMagnetTempC: 135,
      claimedBhMaxMgoe: 24,
      dielectricCoolant: 'POST_PFAS_SINGLE_PHASE_OIL',
      crashRailStructuralBattery: false,
    },
    heavyDuty: {
      gvwTonnes: 0,
      targetLifetimeStops: 0,
      claimsEu44tDirectiveAlreadyBindingLaw: false,
    },
  };

  if (profile === 'eu-rdw-2026') {
    base.segment = 'LCV_RETROFIT';
    base.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    base.cra.inScope = true;
    base.euro7.powertrainClass = 'P4_COAST_GRADE_PREVIEW';
    base.euro7.vehicleClass = 'N1_CLASS_III';
    base.euro7.claimedBrakeDustReductionPct = 80;
    base.euro7.ube5Yr100kPct = 82;
    base.euro7.ube8Yr160kPct = 74;
    base.wltp.electricRangeKm = 44;
    base.wltp.claimsNov2026UfFreeze = false;
    base.battery.energyKwh = 14.0;
    base.homologation.pathway = 'RDW_ART6_2_UN_R100_02_ALT';
    base.homologation.vinFirstRegDate = '2023-05-14';
    base.powertrain.busVoltageV = 400;
    base.powertrain.tractionPowerKw = 60;
    base.powertrain.isMildOrBoltOnHybrid = true;
    base.powertrain.claimedCsHighwayFuelCutPct = 4.2;
    base.suspension.vehicleCurbMassKg = 2250;
    base.suspension.hubMotorAddedKgPerCorner = 24;
  } else if (profile === 'us-sema-sce') {
    base.segment = 'US_FLEET_RETROFIT';
    base.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    base.cra.inScope = true;
    base.euro7.powertrainClass = 'PHEV_P4';
    base.euro7.claimedBrakeDustReductionPct = 70;
    base.wltp.electricRangeKm = 85;
    base.powertrain.busVoltageV = 400;
    base.powertrain.tractionPowerKw = 55;
    base.powertrain.isMildOrBoltOnHybrid = true;
    base.powertrain.claimedCsHighwayFuelCutPct = 3.8;
    base.homologation.pathway = 'US_SEMA_SC_E';
  } else if (profile === 'fia-track') {
    base.segment = 'MOTORSPORT_HYPERCAR';
    base.motorsportSeries = 'FIA_WEC_LMH';
    base.cra.productClass = 'COMPETITION_MOTORSPORT_ECU';
    base.cra.inScope = true;
    base.powertrain.busVoltageV = 800;
    base.powertrain.tractionPowerKw = 350;
    base.battery.energyKwh = 2.28;
    base.wltp.electricRangeKm = 0;
    base.wltp.claimsNov2026UfFreeze = false;
    base.materials.magnetType = 'HALBACH_AXIAL_FLUX';
    base.materials.dielectricCoolant = 'POST_PFAS_SINGLE_PHASE_OIL';
  } else if (profile === 'hd-titan') {
    base.segment = 'HD_TRUCK_BUS';
    base.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    base.cra.inScope = true;
    base.euro7.vehicleClass = 'N1_CLASS_III';
    base.euro7.powertrainClass = 'EREV_BEV';
    base.battery.energyKwh = 45.0;
    base.battery.chemistry = 'LTO';
    base.powertrain.busVoltageV = 1200;
    base.powertrain.tractionPowerKw = 295;
    base.powertrain.wasteHeatArchitecture = 'HD_CLASS8_ORC';
    base.homologation.pathway = 'UN_R100_R3A5E_O3O4';
    base.homologation.isElectrifiedTrailer = true;
    base.homologation.unR100O3O4Compliant = true;
    base.heavyDuty.gvwTonnes = 40;
    base.heavyDuty.targetLifetimeStops = 730000;
    base.materials.magnetType = 'FE16N2';
    base.materials.peakMagnetTempC = 142;
    base.materials.claimedBhMaxMgoe = 30;
  }

  return base;
}

/**
 * Offline self-test verifying 5 golden compliant profiles (exitCode=0) and
 * 8 hostile anti-hype / illegal attack fixtures (exitCode=2).
 */
export function runSelftest() {
  const compliantResults = VALID_PROFILES.map((profile) => {
    const res = verifyAutoHybridManifest(createGoldenFixture(profile), { profile, strict: true });
    return { name: `compliant:${profile}`, expectedExit: 0, actualExit: res.exitCode, passed: res.exitCode === 0 };
  });

  const hostileCases = [
    {
      name: 'hostile:can-fd-per-frame-mldsa87',
      profile: 'eu-oem-euro7',
      expectedRule: 'AUTO-001',
      mutate: (m) => {
        m.bus.canFdPerFramePqc = true;
        m.bus.canFdAuthAlgorithm = 'ML-DSA-87';
      },
    },
    {
      name: 'hostile:48v-40kw-cliff',
      profile: 'eu-rdw-2026',
      expectedRule: 'AUTO-026',
      mutate: (m) => {
        m.powertrain.busVoltageV = 48;
        m.powertrain.tractionPowerKw = 40;
      },
    },
    {
      name: 'hostile:c-seg-30kg-hub-motor',
      profile: 'eu-rdw-2026',
      expectedRule: 'AUTO-027',
      mutate: (m) => {
        m.suspension.vehicleCurbMassKg = 1380;
        m.suspension.hubMotorAddedKgPerCorner = 30;
        m.suspension.activeDampers = false;
      },
    },
    {
      name: 'hostile:48v-mhev-80pct-pm10',
      profile: 'eu-oem-euro7',
      expectedRule: 'AUTO-011',
      mutate: (m) => {
        m.euro7.powertrainClass = 'MHEV_48V';
        m.euro7.claimedBrakeDustReductionPct = 80;
      },
    },
    {
      name: 'hostile:fe16n2-190c-decomposition',
      profile: 'eu-oem-euro7',
      expectedRule: 'AUTO-028',
      mutate: (m) => {
        m.materials.magnetType = 'FE16N2';
        m.materials.peakMagnetTempC = 190;
      },
    },
    {
      name: 'hostile:fia-gt3-hybrid-ban',
      profile: 'fia-track',
      expectedRule: 'AUTO-025',
      mutate: (m) => {
        m.motorsportSeries = 'FIA_GT3';
      },
    },
    {
      name: 'hostile:un-r115-hybrid-myth',
      profile: 'eu-rdw-2026',
      expectedRule: 'AUTO-024',
      mutate: (m) => {
        m.homologation.pathway = 'UN_R115';
      },
    },
    {
      name: 'hostile:hd-bus-730k-standard-nmc',
      profile: 'hd-titan',
      expectedRule: 'AUTO-030',
      mutate: (m) => {
        m.battery.chemistry = 'STANDARD_NMC';
        m.heavyDuty.targetLifetimeStops = 730000;
      },
    },
  ];

  const hostileResults = hostileCases.map((hc) => {
    const manifest = createGoldenFixture(hc.profile);
    hc.mutate(manifest);
    const res = verifyAutoHybridManifest(manifest, { profile: hc.profile, strict: true });
    const ruleHit = res.findings.some((f) => f.ruleId === hc.expectedRule && f.status === 'FAIL');
    return {
      name: hc.name,
      expectedExit: 2,
      actualExit: res.exitCode,
      expectedRule: hc.expectedRule,
      ruleHit,
      passed: res.exitCode === 2 && ruleHit,
    };
  });

  const all = [...compliantResults, ...hostileResults];
  const allPassed = all.every((r) => r.passed);
  return {
    version: PACKAGE_VERSION,
    rulesCount: RULES_CATALOG.length,
    compliantTested: compliantResults.length,
    hostileTested: hostileResults.length,
    allPassed,
    results: all,
  };
}

export { toSarif210, toCycloneDx16Cbom, computeWltpUtilityFactor, UN_GTR_24_FRICTION_SHARE };

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/auto-hybrid-verify@1.1.0
 * Apache-2.0 €0 Forever offline verifier (30 rules: AUTO-001..AUTO-030 · 1 dep: @noble/post-quantum)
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
import {
  SAFETY_HOMOLOGATION_RULE_META,
  computeRcDischargeTo60VSec,
  evaluateSafetyHomologationRules,
} from './rules/safetyHomologationRules.mjs';
import { PHYSICS_ANTI_HYPE_RULE_META, evaluatePhysicsAntiHypeRules } from './rules/physicsAntiHypeRules.mjs';
import {
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  buildCanonicalDynamicBmsPayload,
  buildCanonicalOtaSigningPayload,
  signMlDsa87Deterministic,
  verifyMlDsa87Portable,
} from './pqcCrypto.mjs';
import { toSarif210 } from './sarif.mjs';
import { toCycloneDx16Cbom } from './cbom.mjs';

export const PACKAGE_VERSION = '1.1.0';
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
 * Evaluates all 30 deterministic automotive hybrid, safety, real FIPS 204 ML-DSA-87 PQC,
 * Euro 7, Battery Passport, and anti-hype physics rules (AUTO-001..AUTO-030).
 * Strictly fail-closed on empty `{}` manifests (0/30 silent passes).
 */
export function verifyAutoHybridManifest(manifest, options = {}) {
  const profile = options.profile ?? manifest?.profile ?? 'eu-oem-euro7';
  const strict = options.strict !== false;
  if (!VALID_PROFILES.includes(profile)) {
    throw new Error(`Invalid profile '${profile}'. Supported: ${VALID_PROFILES.join(', ')}`);
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Manifest must be a valid JSON object.');
  }

  const auditedAtIso = options.auditedAtIso ?? new Date().toISOString();
  const referenceNowMs = options.referenceNowMs ?? Date.parse(auditedAtIso);

  const findings = [
    ...evaluatePqcBusRules(manifest, profile),
    ...evaluateR156CraRules(manifest, profile),
    ...evaluateEuro7WltpRules(manifest, profile),
    ...evaluateBatteryPassportRules(manifest, profile, { referenceNowMs }),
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
    schemaVersion: 'syzygy-auto-verify-v1.1',
    version: PACKAGE_VERSION,
    profile,
    strict,
    passed: exitCode === 0,
    exitCode,
    auditedAtIso,
    summary: { total: findings.length, pass, fail, warn },
    digestSha512Hex,
    digestSha3_512Hex,
    findings,
  };
}

const SAMPLE_HASH_1 = crypto.createHash('sha512').update('SYZYGY_OTA_MANIFEST_V1.1').digest('hex');
const SAMPLE_HASH_2 = crypto.createHash('sha512').update('SYZYGY_OTA_BINARY_V1.1').digest('hex');
const SAMPLE_HASH_3 = crypto.createHash('sha512').update('SYZYGY_OTA_ATTESTATION_V1.1').digest('hex');

const goldenSigCache = new Map();

function getCachedMlDsa(cacheKey, message, seedByte) {
  const fullKey = `${cacheKey}:${message}`;
  if (!goldenSigCache.has(fullKey)) {
    goldenSigCache.set(fullKey, signMlDsa87Deterministic(message, seedByte));
  }
  return goldenSigCache.get(fullKey);
}

/**
 * Generates golden compliant manifests signed with REAL @noble/post-quantum ML-DSA-87
 * keys for each of the 5 supported verification profiles.
 */
export function createGoldenFixture(profile = 'eu-oem-euro7') {
  const freshIso = new Date().toISOString();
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
      signatureBytes: ML_DSA_87_SIG_BYTES,
      pqcPublicKeyB64: '',
      pqcSignatureB64: '',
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
      recycledContentPct: { cobalt: 0, lead: 0, lithium: 8, nickel: 0 },
      dynamicBms: {
        sohPct: 98.4,
        cycleCount: 42,
        attestationTimestampIso: freshIso,
        signatureAlgorithm: 'FIPS-204-ML-DSA-87',
        aegisPublicKeyB64: '',
        aegisSignatureB64: '',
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
      busCapacitanceUf: 1000,
      bleedResistanceOhm: 450,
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
      busAcRmsV: 0,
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
    base.powertrain.tractionPowerKw = 110;
    base.powertrain.isMildOrBoltOnHybrid = true;
    base.powertrain.claimedCsHighwayFuelCutPct = 5.5;
  } else if (profile === 'us-sema-sce') {
    base.segment = 'US_RETROFIT';
    base.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    base.cra.inScope = true;
    base.battery.energyKwh = 12.0;
    base.homologation.pathway = 'US_SEMA_SC_E_49_STATE';
    base.powertrain.busVoltageV = 400;
    base.powertrain.tractionPowerKw = 120;
    base.powertrain.isMildOrBoltOnHybrid = true;
    base.powertrain.claimedCsHighwayFuelCutPct = 4.0;
  } else if (profile === 'fia-track') {
    base.segment = 'MOTORSPORT_PROTOTYPE';
    base.motorsportSeries = 'FIA_WEC_HYPERCAR';
    base.cra.productClass = 'COMPETITION_MOTORSPORT_ECU';
    base.cra.inScope = true;
    base.powertrain.busVoltageV = 800;
    base.powertrain.tractionPowerKw = 200;
  } else if (profile === 'hd-titan') {
    base.segment = 'HEAVY_DUTY_TRANSIT_TRUCK';
    base.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    base.cra.inScope = true;
    base.battery.energyKwh = 95.0;
    base.battery.chemistry = 'LTO';
    base.batteryPassport.staticAas.chemistry = 'LTO';
    base.powertrain.busVoltageV = 1200;
    base.powertrain.tractionPowerKw = 350;
    base.powertrain.wasteHeatArchitecture = 'HD_CLASS8_ORC';
    base.suspension.vehicleCurbMassKg = 14500;
    base.suspension.hubMotorAddedKgPerCorner = 32;
    base.suspension.activeDampers = true;
    base.heavyDuty.gvwTonnes = 40;
    base.heavyDuty.targetLifetimeStops = 730000;
  }

  // Sign UN R156 OTA chain & Dynamic BMS attestation with real @noble/post-quantum ML-DSA-87!
  const otaPayload = buildCanonicalOtaSigningPayload(base.ota);
  const otaSig = getCachedMlDsa('ota', otaPayload, 0x51);
  base.ota.pqcPublicKeyB64 = otaSig.publicKeyB64;
  base.ota.pqcSignatureB64 = otaSig.signatureB64;

  const bmsPayload = buildCanonicalDynamicBmsPayload(base.batteryPassport.dynamicBms, base.batteryPassport.euRegistryId);
  const bmsSig = getCachedMlDsa('bms', bmsPayload, 0x73);
  base.batteryPassport.dynamicBms.aegisPublicKeyB64 = bmsSig.publicKeyB64;
  base.batteryPassport.dynamicBms.aegisSignatureB64 = bmsSig.signatureB64;

  return base;
}

/**
 * Runs complete offline self-test:
 *  - 5/5 compliant golden profiles (30/30 PASS each, real ML-DSA-87 verification)
 *  - Empty `{}` manifest returns 0/30 passes (strict fail-closed)
 *  - 10/10 hostile anti-hype / forged-signature manifests caught
 */
export function runSelftest() {
  const compliantResults = VALID_PROFILES.map((profile) => {
    const res = verifyAutoHybridManifest(createGoldenFixture(profile), { profile, strict: true });
    return { profile, passed: res.passed, pass: res.summary.pass, fail: res.summary.fail };
  });

  const emptyAudit = verifyAutoHybridManifest({}, { profile: 'eu-oem-euro7', strict: true });

  const hostileCases = [
    {
      name: 'can-fd-per-frame-ml-dsa-87',
      expectedRule: 'AUTO-001',
      mutate: (m) => { m.bus.canFdPerFramePqc = true; },
    },
    {
      name: 'forged-ota-ml-dsa-87-signature',
      expectedRule: 'AUTO-006',
      mutate: (m) => {
        const buf = Buffer.from(m.ota.pqcSignatureB64, 'base64');
        buf[0] ^= 0xff;
        m.ota.pqcSignatureB64 = buf.toString('base64');
      },
    },
    {
      name: 'mhev-48v-90pct-pm10-hype',
      expectedRule: 'AUTO-011',
      mutate: (m) => {
        m.euro7.powertrainClass = 'MHEV_48V';
        m.euro7.claimedBrakeDustReductionPct = 90;
      },
    },
    {
      name: 'stale-bms-timestamp-1970',
      expectedRule: 'AUTO-019',
      mutate: (m) => {
        m.batteryPassport.dynamicBms.attestationTimestampIso = '1970-01-01T00:00:00Z';
      },
    },
    {
      name: 'un-r115-hybrid-myth',
      expectedRule: 'AUTO-024',
      mutate: (m) => { m.homologation.pathway = 'UN_R115'; },
    },
    {
      name: 'fia-gt3-hybrid-ban',
      expectedRule: 'AUTO-025',
      mutate: (m) => { m.motorsportSeries = 'FIA_GT3'; },
    },
    {
      name: '48v-60kw-bus-cliff',
      expectedRule: 'AUTO-026',
      mutate: (m) => {
        m.powertrain.busVoltageV = 48;
        m.powertrain.tractionPowerKw = 60;
      },
    },
    {
      name: '55v-500kw-ampacity-bypass',
      expectedRule: 'AUTO-026',
      mutate: (m) => {
        m.powertrain.busVoltageV = 55;
        m.powertrain.tractionPowerKw = 500;
      },
    },
    {
      name: 'fe16n2-200c-decomposition',
      expectedRule: 'AUTO-028',
      mutate: (m) => {
        m.materials.magnetType = 'FE16N2';
        m.materials.peakMagnetTempC = 200;
      },
    },
    {
      name: '3m-novec-pfas-coolant',
      expectedRule: 'AUTO-029',
      mutate: (m) => { m.materials.dielectricCoolant = '3M_NOVEC_7100'; },
    },
  ];

  const hostileResults = hostileCases.map((tc) => {
    const m = createGoldenFixture('eu-oem-euro7');
    tc.mutate(m);
    const res = verifyAutoHybridManifest(m, { profile: 'eu-oem-euro7', strict: true });
    const rule = res.findings.find((f) => f.ruleId === tc.expectedRule);
    return {
      name: tc.name,
      expectedRule: tc.expectedRule,
      caught: res.exitCode === 2 && rule?.status === 'FAIL',
    };
  });

  const allPassed =
    compliantResults.every((r) => r.passed && r.pass === 30) &&
    emptyAudit.summary.pass === 0 &&
    emptyAudit.summary.fail === 30 &&
    hostileResults.every((h) => h.caught);

  return {
    version: PACKAGE_VERSION,
    allPassed,
    compliantCount: compliantResults.length,
    emptyManifestPassed: emptyAudit.summary.pass,
    hostileCaughtCount: hostileResults.filter((h) => h.caught).length,
    compliantResults,
    hostileResults,
  };
}

export {
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  UN_GTR_24_FRICTION_SHARE,
  buildCanonicalDynamicBmsPayload,
  buildCanonicalOtaSigningPayload,
  computeRcDischargeTo60VSec,
  computeWltpUtilityFactor,
  signMlDsa87Deterministic,
  toCycloneDx16Cbom,
  toSarif210,
  verifyMlDsa87Portable,
};

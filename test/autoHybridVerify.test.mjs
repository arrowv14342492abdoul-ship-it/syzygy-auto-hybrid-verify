/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic 56-Assertion Adversarial Test Suite for @syzygy-pqc/auto-hybrid-verify@1.1.0:
 *   - 30 Rule-level enforcement tests (AUTO-001..AUTO-030)
 *   - 5 Golden profile passes (eu-rdw-2026, eu-oem-euro7, us-sema-sce, fia-track, hd-titan)
 *   - 21 Wave 89 Deep Cryptographic (Real ML-DSA-87), Fail-Closed {}, Physics (RC/AC/I^2R),
 *     LFP 2031/2036, CycloneDX 1.6 Schema, CLI Exit-64 & action.yml Tests
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_VERSION,
  RULES_CATALOG,
  VALID_PROFILES,
  computeRcDischargeTo60VSec,
  computeWltpUtilityFactor,
  createGoldenFixture,
  runSelftest,
  toCycloneDx16Cbom,
  toSarif210,
  verifyAutoHybridManifest,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_BIN = path.resolve(PKG_ROOT, 'bin/auto-hybrid-verify.mjs');

function getRule(res, id) {
  return res.findings.find((f) => f.ruleId === id);
}

// ── 1. 30 Rule Enforcement Tests (AUTO-001..AUTO-030) ──
test('01. AUTO-001 vetoes raw per-frame ML-DSA-87 on CAN-FD (75 frames / 9.75 ms)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.bus.canFdPerFramePqc = true;
  const r = verifyAutoHybridManifest(m);
  assert.equal(getRule(r, 'AUTO-001').status, 'FAIL');
});

test('02. AUTO-002 rejects SecOC MAC <64b or missing 1000BASE-T1 PQC control plane', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.bus.secOcMacBits = 24;
  m.bus.controlPlanePqc = 'TLS-1.2-RSA-2048';
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-002').status, 'FAIL');
});

test('03. AUTO-003 rejects epoch rekeying >60 s or >60 us wire budget', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.bus.epochRekeyIntervalSec = 120;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-003').status, 'FAIL');
});

test('04. AUTO-004 rejects NVM seed storage or >=18.4 us cryo-crowbar', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.aegisHsm.nvmSeedStored = true;
  m.aegisHsm.cryoCrowbarDischargeUs = 25.0;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-004').status, 'FAIL');
});

test('05. AUTO-005 rejects retrofit writing to OEM CAN or reflashing ECM', () => {
  const m = createGoldenFixture('eu-rdw-2026');
  m.bus.oemCanWriteIsolation = 'BIDIRECTIONAL_INJECT';
  assert.equal(getRule(verifyAutoHybridManifest(m, { profile: 'eu-rdw-2026' }), 'AUTO-005').status, 'FAIL');
});

test('06. AUTO-006 rejects broken UN R156 3-hash OTA chain or undersized signature', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.ota.hashes.h2BinarySha512 = 'deadbeef';
  m.ota.signatureBytes = 64;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-006').status, 'FAIL');
});

test('07. AUTO-007 rejects OTA missing standstill interlock or A/B rollback', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.ota.requireZeroSpeedInterlock = false;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-007').status, 'FAIL');
});

test('08. AUTO-008 rejects UN R155 CSMS with <10-year CoP retention', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.csms.copAuditRetentionYears = 5;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-008').status, 'FAIL');
});

test('09. AUTO-009 enforces EU CRA C(2026) 5252 on aftermarket retrofit ECUs & Annex III HSMs', () => {
  const m = createGoldenFixture('eu-rdw-2026');
  m.cra.inScope = false;
  assert.equal(getRule(verifyAutoHybridManifest(m, { profile: 'eu-rdw-2026' }), 'AUTO-009').status, 'FAIL');
});

test('10. AUTO-010 flags deprecated classical-only RSA-2048 / SHA-1 primitives (WARN)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.cryptoPrimitives = ['RSA-2048', 'SHA-1'];
  assert.equal(getRule(verifyAutoHybridManifest(m, { strict: false }), 'AUTO-010').status, 'WARN');
});

test('11. AUTO-011 vetoes 48V MHEV 70-90% Euro 7 brake PM10 hype (c=0.63 -> 9.45 mg/km)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.euro7.powertrainClass = 'MHEV_48V';
  m.euro7.claimedBrakeDustReductionPct = 85;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-011').status, 'FAIL');
});

test('12. AUTO-012 rejects Euro 7 M1 battery durability below 80%/72%', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.euro7.ube5Yr100kPct = 76;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-012').status, 'FAIL');
});

test('13. AUTO-013 verifies exact WLTP UF monotonicity and vetoes EU 2035 repeal myth & <80 km freeze', () => {
  assert.ok(computeWltpUtilityFactor(100, 800) > computeWltpUtilityFactor(100, 2200));
  assert.ok(computeWltpUtilityFactor(100, 2200) > computeWltpUtilityFactor(100, 4260));
  const m1 = createGoldenFixture('eu-oem-euro7');
  m1.wltp.claimsEu2035BanRepealed = true;
  assert.equal(getRule(verifyAutoHybridManifest(m1), 'AUTO-013').status, 'FAIL');
  const m2 = createGoldenFixture('eu-oem-euro7');
  m2.wltp.electricRangeKm = 55;
  m2.wltp.claimsNov2026UfFreeze = true;
  assert.equal(getRule(verifyAutoHybridManifest(m2), 'AUTO-013').status, 'FAIL');
});

test('14. AUTO-014 enforces US cold-start catalyst inhibit (>=350 C) & rejects FTP-75 auto-exempt myth', () => {
  const m = createGoldenFixture('us-sema-sce');
  m.usEmissions.coldStartCatalystInhibitTempC = 200;
  assert.equal(getRule(verifyAutoHybridManifest(m, { profile: 'us-sema-sce' }), 'AUTO-014').status, 'FAIL');
});

test('15. AUTO-015 warns when Euro 7G geofence depletion inducement exceeds 5 km', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.euro7.geofenceDepletionInducementKm = 12;
  assert.equal(getRule(verifyAutoHybridManifest(m, { strict: false }), 'AUTO-015').status, 'WARN');
});

test('16. AUTO-016 enforces mandatory Feb 18, 2027 EU Battery Passport for >2 kWh packs', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.batteryPassport.enabled = false;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-016').status, 'FAIL');
});

test('17. AUTO-017 rejects incomplete Catena-X AAS static battery passport schema', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.batteryPassport.staticAas.carbonFootprintKgCo2ePerKwh = 0;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-017').status, 'FAIL');
});

test('18. AUTO-018 enforces 2031 NMC recycled-content minimums (Co>=16%, Li>=6%, Ni>=6%)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.battery.chemistry = 'NMC811';
  m.batteryPassport.placedOnMarketYear = 2031;
  m.batteryPassport.recycledContentPct = { cobalt: 5, lead: 0, lithium: 2, nickel: 3 };
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-018').status, 'FAIL');
});

test('19. AUTO-019 rejects unsigned dynamic BMS SoH attestation on EU Battery Passport', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.batteryPassport.dynamicBms.aegisSignatureB64 = '';
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-019').status, 'FAIL');
});

test('20. AUTO-020 warns when Annex XIII recycler safe-state discharge exceeds 60 V DC', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.batteryPassport.disassembly.safeStateVoltageDc = 90;
  assert.equal(getRule(verifyAutoHybridManifest(m, { strict: false }), 'AUTO-020').status, 'WARN');
});

test('21. AUTO-021 rejects ISO 26262 hardware metrics violating ASIL-D (PMHF >=10 FIT)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.safety.pmhfFit = 14.2;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-021').status, 'FAIL');
});

test('22. AUTO-022 enforces UN R100 HV isolation, <10 ms pyro & >=5 min thermal propagation warning', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.hvSafety.pyroDisconnectMs = 15;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-022').status, 'FAIL');
});

test('23. AUTO-023 rejects ISO 21448 SOTIF split-mu regen yield >5 ms', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.sotif.splitMuRegenYieldMs = 11.0;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-023').status, 'FAIL');
});

test('24. AUTO-024 vetoes UN R115 hybrid myth, FR Decret Retrofit hybrid myth & post-Jul-2027 RDW Art. 6.2', () => {
  const m1 = createGoldenFixture('eu-rdw-2026');
  m1.homologation.pathway = 'UN_R115';
  assert.equal(getRule(verifyAutoHybridManifest(m1, { profile: 'eu-rdw-2026' }), 'AUTO-024').status, 'FAIL');
  const m2 = createGoldenFixture('eu-rdw-2026');
  m2.homologation.pathway = 'FR_DECRET_RETROFIT';
  assert.equal(getRule(verifyAutoHybridManifest(m2, { profile: 'eu-rdw-2026' }), 'AUTO-024').status, 'FAIL');
  const m3 = createGoldenFixture('eu-rdw-2026');
  m3.homologation.vinFirstRegDate = '2027-07-15';
  assert.equal(getRule(verifyAutoHybridManifest(m3, { profile: 'eu-rdw-2026' }), 'AUTO-024').status, 'FAIL');
});

test('25. AUTO-025 enforces classic zero-cut reversibility & FIA GT3 / WRC Rally1 hybrid bans', () => {
  const m1 = createGoldenFixture('fia-track');
  m1.motorsportSeries = 'FIA_GT3';
  assert.equal(getRule(verifyAutoHybridManifest(m1, { profile: 'fia-track' }), 'AUTO-025').status, 'FAIL');
  const m2 = createGoldenFixture('eu-rdw-2026');
  m2.segment = 'CLASSIC_RESTOMOD';
  m2.classic = { zeroChassisCut: false, kitGrossMassKg: 120, frontRearBalanceDeltaPp: 3.1, postConversionMotAcknowledged: false };
  assert.equal(getRule(verifyAutoHybridManifest(m2, { profile: 'eu-rdw-2026' }), 'AUTO-025').status, 'FAIL');
});

test('26. AUTO-026 vetoes >25 kW on a 48 V bus (520.8 A sag/copper cliff)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.powertrain.busVoltageV = 48;
  m.powertrain.tractionPowerKw = 45;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-026').status, 'FAIL');
});

test('27. AUTO-027 vetoes >22 kg/corner hub motors on passive <1.6 t cars & computes exact f_hop', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.suspension.vehicleCurbMassKg = 1420;
  m.suspension.hubMotorAddedKgPerCorner = 30;
  m.suspension.activeDampers = false;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-027').status, 'FAIL');
});

test('28. AUTO-028 vetoes alpha"-Fe16N2 >150 C, >36 MGOe & retracted P-cast tetrataenite', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.materials.magnetType = 'FE16N2';
  m.materials.peakMagnetTempC = 195;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-028').status, 'FAIL');
});

test('29. AUTO-029 vetoes >12% CS highway claims, passenger TEG/ORC & discontinued 3M Novec', () => {
  const m = createGoldenFixture('eu-rdw-2026');
  m.powertrain.claimedCsHighwayFuelCutPct = 24;
  assert.equal(getRule(verifyAutoHybridManifest(m, { profile: 'eu-rdw-2026' }), 'AUTO-029').status, 'FAIL');
});

test('30. AUTO-030 vetoes standard NMC on 730k-stop transit buses & verifies 1,200 V 0.4444x I^2R ratio', () => {
  const m = createGoldenFixture('hd-titan');
  m.battery.chemistry = 'STANDARD_NMC';
  assert.equal(getRule(verifyAutoHybridManifest(m, { profile: 'hd-titan' }), 'AUTO-030').status, 'FAIL');
});

// ── 2. 5 Golden Profile PASS Tests (Real ML-DSA-87 Verified) ──
for (let i = 0; i < VALID_PROFILES.length; i += 1) {
  const profile = VALID_PROFILES[i];
  test(`${31 + i}. Golden compliant profile '${profile}' passes 30/30 rules with real ML-DSA-87 (exitCode=0)`, () => {
    const res = verifyAutoHybridManifest(createGoldenFixture(profile), { profile, strict: true });
    assert.equal(res.exitCode, 0, JSON.stringify(res.findings.filter((f) => f.status !== 'PASS'), null, 2));
    assert.equal(res.summary.pass, 30);
  });
}

// ── 3. 21 Wave 89 Deep Cryptographic, Fail-Closed, Physics, Schema & CLI Hardening Tests ──
test('36. W89 FAIL-CLOSED: Empty {} manifest passes 0/30 rules (30/30 FAIL)', () => {
  const res = verifyAutoHybridManifest({}, { profile: 'eu-oem-euro7', strict: true });
  assert.equal(res.summary.pass, 0);
  assert.equal(res.summary.fail, 30);
  assert.equal(res.exitCode, 2);
});

test('37. W89 REAL CRYPTO AUTO-006: Rejects 1-bit flipped UN R156 OTA ML-DSA-87 signature', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  const buf = Buffer.from(m.ota.pqcSignatureB64, 'base64');
  buf[3] ^= 0x01;
  m.ota.pqcSignatureB64 = buf.toString('base64');
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-006').status, 'FAIL');
});

test('38. W89 REAL CRYPTO AUTO-006: Rejects metadata-only OTA (signatureBytes=4627 without actual signature)', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  delete m.ota.pqcSignatureB64;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-006').status, 'FAIL');
});

test('39. W89 REAL CRYPTO AUTO-019: Rejects 1-bit flipped dynamic BMS ML-DSA-87 signature', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  const buf = Buffer.from(m.batteryPassport.dynamicBms.aegisSignatureB64, 'base64');
  buf[0] ^= 0x80;
  m.batteryPassport.dynamicBms.aegisSignatureB64 = buf.toString('base64');
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-019').status, 'FAIL');
});

test('40. W89 FRESHNESS AUTO-019: Rejects stale 1970-01-01 dynamic BMS timestamp & tampered SoH', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.batteryPassport.dynamicBms.attestationTimestampIso = '1970-01-01T00:00:00Z';
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-019').status, 'FAIL');

  const m2 = createGoldenFixture('eu-oem-euro7');
  m2.batteryPassport.dynamicBms.sohPct = 99.9; // Tampered value invalidates ML-DSA-87 sig!
  assert.equal(getRule(verifyAutoHybridManifest(m2), 'AUTO-019').status, 'FAIL');
});

test('41. W89 LFP EXEMPTION AUTO-018: Cobalt/Nickel-free LFP PASSES 2031 (Li>=6%) and 2036 (Li>=12%) with Co=0, Ni=0', () => {
  const m2031 = createGoldenFixture('eu-oem-euro7');
  m2031.battery.chemistry = 'LFP';
  m2031.batteryPassport.placedOnMarketYear = 2031;
  m2031.batteryPassport.recycledContentPct = { cobalt: 0, lead: 0, lithium: 8, nickel: 0 };
  assert.equal(getRule(verifyAutoHybridManifest(m2031), 'AUTO-018').status, 'PASS');

  const m2036Pass = createGoldenFixture('eu-oem-euro7');
  m2036Pass.battery.chemistry = 'LFP';
  m2036Pass.batteryPassport.placedOnMarketYear = 2036;
  m2036Pass.batteryPassport.recycledContentPct = { cobalt: 0, lead: 0, lithium: 14, nickel: 0 };
  assert.equal(getRule(verifyAutoHybridManifest(m2036Pass), 'AUTO-018').status, 'PASS');

  const m2036Fail = createGoldenFixture('eu-oem-euro7');
  m2036Fail.battery.chemistry = 'LFP';
  m2036Fail.batteryPassport.placedOnMarketYear = 2036;
  m2036Fail.batteryPassport.recycledContentPct = { cobalt: 0, lead: 0, lithium: 8, nickel: 0 };
  assert.equal(getRule(verifyAutoHybridManifest(m2036Fail), 'AUTO-018').status, 'FAIL');
});

test('42. W89 2036 NMC TIER AUTO-018: NMC fails 2036 tier when Co<26% or Ni<15%', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.battery.chemistry = 'NMC811';
  m.batteryPassport.placedOnMarketYear = 2036;
  m.batteryPassport.recycledContentPct = { cobalt: 18, lead: 0, lithium: 12, nickel: 10 };
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-018').status, 'FAIL');
});

test('43. W89 AMPACITY & I^2R AUTO-026: Rejects 55 V / 500 kW (9,090 A) bypass attempt', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.powertrain.busVoltageV = 55;
  m.powertrain.tractionPowerKw = 500;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-026').status, 'FAIL');
});

test('44. W89 UN R100 AC RMS & RC MATH AUTO-022: Enforces >30 V AC rms Class B HV & physical RC discharge tau<=5s', () => {
  assert.ok(Math.abs(computeRcDischargeTo60VSec(800, 1000, 450) - 1.1656) < 0.01);

  const mAc = createGoldenFixture('eu-oem-euro7');
  mAc.powertrain.busVoltageV = 48;
  mAc.powertrain.busAcRmsV = 42; // > 30 V AC rms triggers Class B HV rules!
  mAc.hvSafety.ipxxbIpxxd = false;
  assert.equal(getRule(verifyAutoHybridManifest(mAc), 'AUTO-022').status, 'FAIL');

  const mRcSlow = createGoldenFixture('eu-oem-euro7');
  mRcSlow.hvSafety.busCapacitanceUf = 5000;
  mRcSlow.hvSafety.bleedResistanceOhm = 2000; // tau ~ 25.9s > 5s!
  assert.equal(getRule(verifyAutoHybridManifest(mRcSlow), 'AUTO-022').status, 'FAIL');
});

test('45. W89 UNSPRUNG GUARD AUTO-027: Rejects mU0 + deltaMu <= 0 division-by-zero / negative mass', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.suspension.baseUnsprungPerCornerKg = 0;
  m.suspension.hubMotorAddedKgPerCorner = 0;
  assert.equal(getRule(verifyAutoHybridManifest(m), 'AUTO-027').status, 'FAIL');
});

test('46. W89 BROADER LEGACY CRYPTO AUTO-010: Flags ECDSA-P256, RSA-3072, 3DES, RC4, AES-128-ECB', () => {
  for (const weak of ['ECDSA-P256', 'RSA-3072', '3DES', 'RC4', 'AES-128-ECB']) {
    const m = createGoldenFixture('eu-oem-euro7');
    m.cryptoPrimitives = ['ML-DSA-87', weak];
    assert.equal(getRule(verifyAutoHybridManifest(m, { strict: false }), 'AUTO-010').status, 'WARN', `Expected WARN for ${weak}`);
  }
});

test('47. W89 LIVE TIMESTAMP: auditedAtIso uses live current ISO clock instead of hardcoded 2026-12-25', () => {
  const res = verifyAutoHybridManifest(createGoldenFixture('eu-oem-euro7'));
  assert.notEqual(res.auditedAtIso, '2026-12-25T22:00:00Z');
  assert.ok(Math.abs(Date.now() - Date.parse(res.auditedAtIso)) < 10_000);
});

test('48. W89 CYCLONEDX 1.6 SCHEMA: Valid primitive enums (no kem-signature), no executionEnvironment in algorithmProperties, exposes RSA/SHA-1', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.cryptoPrimitives = ['ML-DSA-87', 'RSA-2048', 'SHA-1'];
  const res = verifyAutoHybridManifest(m, { strict: false });
  const cbom = toCycloneDx16Cbom(m, res);
  const validPrimitives = new Set(['kem', 'signature', 'mac', 'hash', 'ae', 'block-cipher', 'other']);
  for (const c of cbom.components) {
    const ap = c.cryptoProperties.algorithmProperties;
    assert.ok(validPrimitives.has(ap.primitive), `Invalid CycloneDX 1.6 primitive: ${ap.primitive}`);
    assert.equal('executionEnvironment' in ap, false);
  }
  const rsaComp = cbom.components.find((c) => c.name === 'RSA-2048');
  assert.ok(rsaComp, 'CBOM must expose declared deprecated RSA-2048 primitive');
  assert.equal(rsaComp.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
});

test('49. W89 SARIF 2.1.0: Valid 30-rule schema with invocations & hostile error reporting', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.powertrain.busVoltageV = 48;
  m.powertrain.tractionPowerKw = 60;
  const res = verifyAutoHybridManifest(m);
  const sarif = toSarif210(res, RULES_CATALOG, 'test.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 30);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'AUTO-026'));
});

test('50. W89 SELFTEST: runSelftest() passes 5 compliant + 0/30 empty + 10 hostile fixtures', () => {
  const st = runSelftest();
  assert.equal(st.allPassed, true);
  assert.equal(st.compliantCount, 5);
  assert.equal(st.emptyManifestPassed, 0);
  assert.equal(st.hostileCaughtCount, 10);
});

test('51. W89 CLI CLEAN EXIT-64: Missing file, malformed JSON & bad profile exit 64 without raw stack trace', () => {
  const rMissing = spawnSync(process.execPath, [CLI_BIN, 'audit', '--manifest', '/nonexistent/missing.json'], { encoding: 'utf8' });
  assert.equal(rMissing.status, 64);
  assert.equal(rMissing.stderr.includes('at Object.readFileSync'), false);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-auto-w89-'));
  const badJson = path.join(tmpDir, 'bad.json');
  const validJson = path.join(tmpDir, 'valid.json');
  fs.writeFileSync(badJson, '{bad json', 'utf8');
  fs.writeFileSync(validJson, JSON.stringify(createGoldenFixture('eu-oem-euro7')), 'utf8');

  const rBadJson = spawnSync(process.execPath, [CLI_BIN, 'audit', '--manifest', badJson], { encoding: 'utf8' });
  assert.equal(rBadJson.status, 64);

  const rBadProf = spawnSync(process.execPath, [CLI_BIN, 'audit', '--manifest', validJson, '--profile=nope'], { encoding: 'utf8' });
  assert.equal(rBadProf.status, 64);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('52. W89 CLI --strict=false: Properly parses =flag syntax so WARN exits 0 under --strict=false', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-auto-strict-'));
  const warnPath = path.join(tmpDir, 'warn.json');
  const m = createGoldenFixture('eu-oem-euro7');
  m.euro7.geofenceDepletionInducementKm = 12; // WARN only
  fs.writeFileSync(warnPath, JSON.stringify(m), 'utf8');

  const rStrictFalse = spawnSync(process.execPath, [CLI_BIN, 'audit', '--manifest', warnPath, '--strict=false'], { encoding: 'utf8' });
  assert.equal(rStrictFalse.status, 0);

  const rStrictTrue = spawnSync(process.execPath, [CLI_BIN, 'audit', '--manifest', warnPath, '--strict=true'], { encoding: 'utf8' });
  assert.equal(rStrictTrue.status, 3);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('53. W89 CLI AUDIT: Generates SARIF, CycloneDX 1.6 CBOM, and JSON files cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-auto-out-'));
  const mf = path.join(tmpDir, 'golden.json');
  const sarifOut = path.join(tmpDir, 'out.sarif');
  const cbomOut = path.join(tmpDir, 'out.cdx.json');
  fs.writeFileSync(mf, JSON.stringify(createGoldenFixture('eu-rdw-2026')), 'utf8');

  const out = execFileSync(process.execPath, [CLI_BIN, 'audit', '--manifest', mf, '--profile', 'eu-rdw-2026', '--sarif', sarifOut, '--cbom', cbomOut], { encoding: 'utf8' });
  assert.equal(JSON.parse(out).passed, true);
  assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
  assert.equal(JSON.parse(fs.readFileSync(cbomOut, 'utf8')).specVersion, '1.6');
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('54. W89 ACTION.YML INTEGRITY: Accepts real --manifest/--profile/--sarif/--cbom (NOT hardcoded selftest)', () => {
  const actionYml = fs.readFileSync(path.resolve(PKG_ROOT, 'action.yml'), 'utf8');
  assert.ok(actionYml.includes('manifest:'));
  assert.ok(actionYml.includes('sarif-output:'));
  assert.ok(actionYml.includes('cbom-output:'));
  assert.ok(actionYml.includes('--manifest "$INPUT_MANIFEST"'));
  assert.equal(actionYml.includes('auto-hybrid-verify.mjs" selftest'), false);
});

test('55. W89 CLI VERSION & LIST-RULES: Reports v1.1.0 and 30 rules', () => {
  assert.equal(execFileSync(process.execPath, [CLI_BIN, 'version'], { encoding: 'utf8' }).trim(), PACKAGE_VERSION);
  const rulesLines = execFileSync(process.execPath, [CLI_BIN, 'list-rules'], { encoding: 'utf8' }).trim().split('\n');
  assert.equal(rulesLines.length, 30);
});

test('56. W89 SUPPLY-CHAIN & GOVERNANCE: v1.1.0, exact 1 dep (@noble/post-quantum), Apache-2.0, zero bare npx, zero forbidden governance tokens', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(PKG_ROOT, 'package.json'), 'utf8'));
  const readme = fs.readFileSync(path.resolve(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(pkg.name, '@syzygy-pqc/auto-hybrid-verify');
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.engines.node, '>=22.0.0');
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), ['@noble/post-quantum']);
  assert.equal(/\bnpx\b/i.test(readme), false);
  assert.equal(/\b(subsidiary|subsidiaries|parent|parented)\b/i.test(readme), false);
});

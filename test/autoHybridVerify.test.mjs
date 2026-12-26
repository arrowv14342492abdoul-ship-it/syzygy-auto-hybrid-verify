/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 40-Test Deterministic Node 22 Verification Suite for @syzygy-pqc/auto-hybrid-verify@1.0.0
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PACKAGE_VERSION,
  RULES_CATALOG,
  VALID_PROFILES,
  computeWltpUtilityFactor,
  createGoldenFixture,
  runSelftest,
  toCycloneDx16Cbom,
  toSarif210,
  verifyAutoHybridManifest,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');

function expectRuleStatus(profile, mutate, ruleId, expectedStatus = 'FAIL') {
  const manifest = createGoldenFixture(profile);
  mutate(manifest);
  const res = verifyAutoHybridManifest(manifest, { profile, strict: true });
  const found = res.findings.find((f) => f.ruleId === ruleId);
  assert.ok(found, `Expected rule ${ruleId} in findings`);
  assert.equal(found.status, expectedStatus, `Rule ${ruleId}: expected ${expectedStatus}, got ${found.status} (${found.message})`);
  return { res, found };
}

// ── Tests 1–30: Individual Adversarial Verification for Every Rule AUTO-001..AUTO-030 ──

test('01. AUTO-001 vetoes raw per-frame ML-DSA-87 on CAN-FD (75 frames / 9.75 ms)', () => {
  const { res, found } = expectRuleStatus('eu-oem-euro7', (m) => {
    m.bus.canFdPerFramePqc = true;
    m.bus.canFdAuthAlgorithm = 'ML-DSA-87';
  }, 'AUTO-001');
  assert.equal(res.exitCode, 2);
  assert.equal(found.evidence.requiredFrames, 75);
  assert.equal(found.evidence.estimatedWireTimeMs, 9.75);
});

test('02. AUTO-002 rejects weak SecOC MAC (<64-bit) or missing 1000BASE-T1 PQC control plane', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.bus.secOcMacBits = 24;
    m.bus.controlPlanePqc = 'TLS-1.2-RSA';
  }, 'AUTO-002');
});

test('03. AUTO-003 fails epoch rekey interval >60 s', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.bus.epochRekeyIntervalSec = 300;
  }, 'AUTO-003');
});

test('04. AUTO-004 rejects NVM root seed storage or cryo-crowbar >=18.4 us', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.aegisHsm.nvmSeedStored = true;
    m.aegisHsm.cryoCrowbarDischargeUs = 25.0;
  }, 'AUTO-004');
});

test('05. AUTO-005 rejects retrofit OEM CAN write injection or ECM reflashing', () => {
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.bus.oemCanWriteIsolation = 'READ_WRITE_SPOOF';
    m.bus.oemEcmReflashed = true;
  }, 'AUTO-005');
});

test('06. AUTO-006 rejects broken UN R156 3-hash OTA chain or undersized signature', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.ota.hashes.h3AttestationSha512 = 'deadbeef';
    m.ota.signatureBytes = 64;
  }, 'AUTO-006');
});

test('07. AUTO-007 rejects OTA missing standstill interlock or A/B rollback', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.ota.abAtomicRollback = false;
    m.ota.requireZeroSpeedInterlock = false;
  }, 'AUTO-007');
});

test('08. AUTO-008 rejects UN R155 CSMS with <10-year CoP retention', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.csms.copAuditRetentionYears = 3;
  }, 'AUTO-008');
});

test('09. AUTO-009 enforces EU CRA C(2026) 5252 on aftermarket retrofit ECUs & Annex III HSMs', () => {
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.cra.productClass = 'AFTERMARKET_RETROFIT_ECU';
    m.cra.inScope = false;
  }, 'AUTO-009');
});

test('10. AUTO-010 flags deprecated classical-only RSA-2048 / SHA-1 primitives (WARN)', () => {
  const { res } = expectRuleStatus('eu-oem-euro7', (m) => {
    m.cryptoPrimitives = ['RSA-2048', 'SHA-1'];
  }, 'AUTO-010', 'WARN');
  assert.equal(res.exitCode, 3);
});

test('11. AUTO-011 vetoes 48V MHEV 70-90% Euro 7 brake PM10 hype (c=0.63 -> 9.45 mg/km)', () => {
  const { found } = expectRuleStatus('eu-oem-euro7', (m) => {
    m.euro7.powertrainClass = 'MHEV_48V';
    m.euro7.claimedBrakeDustReductionPct = 80;
  }, 'AUTO-011');
  assert.equal(found.evidence.cFriction, 0.63);
  assert.equal(found.evidence.modeledPm10, 9.45);
});

test('12. AUTO-012 rejects Euro 7 M1 battery durability below 80%/72%', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.euro7.ube5Yr100kPct = 74;
    m.euro7.ube8Yr160kPct = 65;
  }, 'AUTO-012');
});

test('13. AUTO-013 verifies exact WLTP UF monotonicity and vetoes EU 2035 repeal myth & <80 km freeze', () => {
  const uf800 = computeWltpUtilityFactor(50, 800);
  const uf2200 = computeWltpUtilityFactor(50, 2200);
  const uf4260 = computeWltpUtilityFactor(50, 4260);
  assert.ok(uf800 > uf2200 && uf2200 > uf4260, `Expected strict monotonicity: ${uf800} > ${uf2200} > ${uf4260}`);
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.wltp.claimsEu2035BanRepealed = true;
  }, 'AUTO-013');
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.wltp.electricRangeKm = 55;
    m.wltp.claimsNov2026UfFreeze = true;
  }, 'AUTO-013');
});

test('14. AUTO-014 enforces US cold-start catalyst inhibit (>350 C) & rejects FTP-75 auto-exempt myth', () => {
  expectRuleStatus('us-sema-sce', (m) => {
    m.usEmissions.coldStartCatalystInhibitTempC = 120;
    m.usEmissions.claimsPassiveCanAutoExemptsFtp75 = true;
  }, 'AUTO-014');
});

test('15. AUTO-015 warns when Euro 7G geofence depletion inducement exceeds 5 km', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.euro7.euro7gGeofenceEnabled = true;
    m.euro7.geofenceDepletionInducementKm = 18;
  }, 'AUTO-015', 'WARN');
});

test('16. AUTO-016 enforces mandatory Feb 18, 2027 EU Battery Passport for >2 kWh packs', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.battery.energyKwh = 14.0;
    m.batteryPassport.enabled = false;
  }, 'AUTO-016');
});

test('17. AUTO-017 rejects incomplete Catena-X AAS static battery passport schema', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.batteryPassport.staticAas.carbonFootprintKgCo2ePerKwh = 0;
  }, 'AUTO-017');
});

test('18. AUTO-018 enforces 2031 recycled-content minimums (Co>=16%, Pb>=85%, Li>=6%, Ni>=6%)', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.batteryPassport.placedOnMarketYear = 2031;
    m.batteryPassport.recycledContentPct = { cobalt: 4, lead: 50, lithium: 1, nickel: 2 };
  }, 'AUTO-018');
});

test('19. AUTO-019 rejects unsigned dynamic BMS SoH attestation on EU Battery Passport', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.batteryPassport.dynamicBms.signatureAlgorithm = 'NONE';
    m.batteryPassport.dynamicBms.aegisSignatureHex = '';
  }, 'AUTO-019');
});

test('20. AUTO-020 warns when Annex XIII recycler safe-state discharge exceeds 60 V DC', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.batteryPassport.disassembly.safeStateVoltageDc = 120;
  }, 'AUTO-020', 'WARN');
});

test('21. AUTO-021 rejects ISO 26262 hardware metrics violating ASIL-D (PMHF >=10 FIT)', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.safety.pmhfFit = 22.5;
    m.safety.spfmPct = 95.0;
  }, 'AUTO-021');
});

test('22. AUTO-022 enforces UN R100 HV isolation, <10 ms pyro & >=5 min thermal propagation warning', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.hvSafety.pyroDisconnectMs = 25;
    m.hvSafety.thermalPropagationWarningMin = 2.0;
  }, 'AUTO-022');
});

test('23. AUTO-023 rejects ISO 21448 SOTIF split-mu regen yield >5 ms', () => {
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.sotif.splitMuRegenYieldMs = 18.0;
    m.sotif.maxSplitMuYawRateDegS = 5.4;
  }, 'AUTO-023');
});

test('24. AUTO-024 vetoes UN R115 hybrid myth, FR Decret Retrofit hybrid myth & post-Jul-2027 RDW Art. 6.2', () => {
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.homologation.pathway = 'UN_R115';
  }, 'AUTO-024');
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.homologation.pathway = 'FR_DECRET_RETROFIT';
  }, 'AUTO-024');
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.homologation.pathway = 'RDW_ART6_2_UN_R100_02_ALT';
    m.homologation.vinFirstRegDate = '2027-08-15';
  }, 'AUTO-024');
});

test('25. AUTO-025 enforces classic zero-cut reversibility & FIA GT3 / WRC Rally1 hybrid bans', () => {
  expectRuleStatus('fia-track', (m) => {
    m.motorsportSeries = 'FIA_GT3';
  }, 'AUTO-025');
  expectRuleStatus('fia-track', (m) => {
    m.motorsportSeries = 'FIA_WRC_RALLY1';
  }, 'AUTO-025');
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.segment = 'CLASSIC_RESTOMOD';
    m.classic = { zeroChassisCut: false, kitGrossMassKg: 110, frontRearBalanceDeltaPp: 3.1, postConversionMotAcknowledged: false };
  }, 'AUTO-025');
});

test('26. AUTO-026 vetoes >25 kW on a 48 V bus (520.8 A sag/copper cliff)', () => {
  const { found } = expectRuleStatus('eu-rdw-2026', (m) => {
    m.powertrain.busVoltageV = 48;
    m.powertrain.tractionPowerKw = 40;
  }, 'AUTO-026');
  assert.equal(found.evidence.peakCurrentA, 833.3);
});

test('27. AUTO-027 vetoes >22 kg/corner hub motors on passive <1.6 t cars & computes exact 2-DOF f_hop', () => {
  const { found } = expectRuleStatus('eu-rdw-2026', (m) => {
    m.suspension.vehicleCurbMassKg = 1400;
    m.suspension.baseUnsprungPerCornerKg = 40;
    m.suspension.hubMotorAddedKgPerCorner = 30;
    m.suspension.activeDampers = false;
  }, 'AUTO-027');
  assert.ok(found.evidence.fHopHz > 8.5 && found.evidence.fHopHz < 9.5, `Unexpected f_hop: ${found.evidence.fHopHz}`);
});

test('28. AUTO-028 vetoes alpha"-Fe16N2 >150 C, >36 MGOe & retracted P-cast tetrataenite', () => {
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.materials.magnetType = 'FE16N2';
    m.materials.peakMagnetTempC = 195;
  }, 'AUTO-028');
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.materials.magnetType = 'TETRATAENITE_P_CAST';
  }, 'AUTO-028');
});

test('29. AUTO-029 vetoes >12% CS highway claims, passenger TEG/ORC & discontinued 3M Novec', () => {
  expectRuleStatus('eu-rdw-2026', (m) => {
    m.powertrain.isMildOrBoltOnHybrid = true;
    m.powertrain.claimedCsHighwayFuelCutPct = 22.0;
  }, 'AUTO-029');
  expectRuleStatus('eu-oem-euro7', (m) => {
    m.powertrain.wasteHeatArchitecture = 'EXHAUST_TEG';
  }, 'AUTO-029');
  expectRuleStatus('fia-track', (m) => {
    m.materials.dielectricCoolant = '3M_NOVEC_TWO_PHASE';
  }, 'AUTO-029');
});

test('30. AUTO-030 vetoes standard NMC on 730k-stop transit buses & verifies 1,200 V 0.4444x I^2R ratio', () => {
  const { found } = expectRuleStatus('hd-titan', (m) => {
    m.battery.chemistry = 'STANDARD_NMC';
    m.heavyDuty.targetLifetimeStops = 730000;
  }, 'AUTO-030');
  assert.equal(found.evidence.i2rRatioVs800, 0.4444);
});

// ── Tests 31–35: All 5 Golden Compliant Profiles Pass 30/30 Rules ──

for (let i = 0; i < VALID_PROFILES.length; i += 1) {
  const profile = VALID_PROFILES[i];
  test(`${31 + i}. Golden compliant profile '${profile}' passes 30/30 rules (exitCode=0)`, () => {
    const res = verifyAutoHybridManifest(createGoldenFixture(profile), { profile, strict: true });
    assert.equal(res.exitCode, 0, JSON.stringify(res.findings.filter((f) => f.status !== 'PASS'), null, 2));
    assert.equal(res.summary.total, 30);
    assert.equal(res.summary.pass, 30);
    assert.equal(res.summary.fail, 0);
  });
}

// ── Tests 36–40: Selftest, SARIF 2.1.0, CycloneDX 1.6 CBOM, CLI & Supply-Chain Integrity ──

test('36. runSelftest() passes all 5 compliant + 8 hostile anti-hype fixtures', () => {
  const out = runSelftest();
  assert.equal(out.rulesCount, 30);
  assert.equal(out.compliantTested, 5);
  assert.equal(out.hostileTested, 8);
  assert.equal(out.allPassed, true);
});

test('37. SARIF 2.1.0 emitter produces valid 30-rule schema and records hostile errors', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  m.bus.canFdPerFramePqc = true;
  const res = verifyAutoHybridManifest(m, { profile: 'eu-oem-euro7', strict: true });
  const sarif = toSarif210(res, RULES_CATALOG, 'test.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 30);
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'AUTO-001' && r.level === 'error'));
});

test('38. CycloneDX 1.6 CBOM emitter and SHA-512 || SHA3-512 digests are deterministic', () => {
  const m = createGoldenFixture('eu-oem-euro7');
  const r1 = verifyAutoHybridManifest(m, { profile: 'eu-oem-euro7', auditedAtIso: '2026-12-25T22:00:00Z' });
  const r2 = verifyAutoHybridManifest(m, { profile: 'eu-oem-euro7', auditedAtIso: '2026-12-25T22:00:00Z' });
  assert.equal(r1.digestSha512Hex, r2.digestSha512Hex);
  assert.equal(r1.digestSha3_512Hex, r2.digestSha3_512Hex);
  const cbom = toCycloneDx16Cbom(m, r1);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.metadata.component.hashes.length, 2);
});

test('39. CLI executes version, list-rules, selftest, and audit (--sarif & --cbom) cleanly', () => {
  const binPath = path.join(PKG_ROOT, 'bin/auto-hybrid-verify.mjs');
  const ver = execFileSync(process.execPath, [binPath, 'version'], { encoding: 'utf8' }).trim();
  assert.equal(ver, PACKAGE_VERSION);

  const rulesOut = execFileSync(process.execPath, [binPath, 'list-rules'], { encoding: 'utf8' }).trim().split('\n');
  assert.equal(rulesOut.length, 30);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-auto-pkg22-'));
  const mPath = path.join(tmpDir, 'manifest.json');
  const sPath = path.join(tmpDir, 'out.sarif');
  const cPath = path.join(tmpDir, 'out.cbom.json');
  fs.writeFileSync(mPath, JSON.stringify(createGoldenFixture('eu-rdw-2026')));
  execFileSync(process.execPath, [binPath, 'audit', '--manifest', mPath, '--profile', 'eu-rdw-2026', '--sarif', sPath, '--cbom', cPath, '--strict']);
  assert.equal(JSON.parse(fs.readFileSync(sPath, 'utf8')).version, '2.1.0');
  assert.equal(JSON.parse(fs.readFileSync(cPath, 'utf8')).specVersion, '1.6');
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('40. Supply-chain & governance lock: 0 runtime deps, Apache-2.0, zero bare npx, zero forbidden governance tokens', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.license, 'Apache-2.0');
  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(/\bnpx\b/i.test(readme), false, 'README must use yarn/node only (zero bare npx)');
  assert.equal(/\b(subsidiary|subsidiaries|parent|parented)\b/i.test(readme), false);
});

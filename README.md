# `@syzygy-pqc/auto-hybrid-verify`

**Apache-2.0 · €0 Forever · Zero Runtime Dependencies · Node `>= 22.0.0`**

Deterministic offline CLI & ESM verifier (**30 rules: `AUTO-001` through `AUTO-030`**) for modern hybrid, EREV, retrofit, heavy-duty (`>7.5 t`), and motorsport powertrains. Maintained by standalone **Syzygy Holdings B.V.** (Netherlands · 100% EU ITAR-Free).

## Standards & Physics Envelopes Verified Offline

- **Module A (`AUTO-001..AUTO-005`) — Two-Tier PQC Automotive Bus & Aegis HSM:** Blocks raw per-frame `ML-DSA-87` (`4,627 B` → `75` frames / `9.75 ms` saturation) on `CAN-FD`/`J1939`, enforces single-frame `AES-256-CMAC` `AUTOSAR SecOC` + `1000BASE-T1` `ML-KEM-1024`/`ML-DSA-87` `<= 60 s` epoch rekey, volatile-PUF zero-NVM root + `< 18.4 µs` `-55 °C` cryo-crowbar + `|t| < 4.5` TVLA, and retrofit galvanic receive-only OEM CAN isolation.
- **Module B (`AUTO-006..AUTO-010`) — UN R155 / UN R156 3-Hash OTA & EU CRA (`C(2026) 5252`):** Verifies `H1/H2/H3` SHA-512 + `ML-DSA-87` OTA chains, OBD-II `RXSWIN`, A/B atomic rollback, ISO/SAE 21434 CSMS (`10-yr` CoP), EU CRA scope traps (`Art. 2(2)(c)` vs in-scope aftermarket ECUs / Annex III HSMs / OBD dongles / competition controllers), and classical crypto hygiene.
- **Module C (`AUTO-011..AUTO-015`) — Euro 7 (`Reg (EU) 2024/1257`), WLTP UF & US SEMA `SC-E`:** Recomputes exact `UN GTR No. 24` friction-share brake `PM10` (`7/11/3 mg/km`, blocking `48 V` MHEV `70–90%` hype claims), Euro 7 battery durability (`80%/72%` M1, `75%/67%` N1), exact 10-term `Reg (EU) 2023/443` WLTP Utility Factors (`800/2,200/4,260 km`), US `CAA §203(a)(3)` cold-start catalyst light-off assist inhibit (`>350 °C`) + `SEMA SC-E` / `CARB EO`, and `Euro 7G` geofencing.
- **Module D (`AUTO-016..AUTO-020`) — Feb 18, 2027 EU Battery Passport (`Reg (EU) 2023/1542` Annex XIII):** Audits `>2 kWh` GS1/QR registry IDs, Catena-X AAS static carbon footprints, 2031/2036 recycled content thresholds, `Aegis` `ML-DSA-87` signed dynamic BMS `SoH`, and `<= 60 V` recycler safe-state manuals.
- **Module E (`AUTO-021..AUTO-025`) — ISO 26262 ASIL-D, SOTIF, UN R100 & Homologation:** Verifies `SPFM >= 99%`, `LFM >= 90%`, `PMHF < 10 FIT`, `UN R100` isolation/`<10 ms` pyro/`>=5 min` thermal propagation, `<= 5 ms` split-μ regen ABS yield, **RDW Netherlands Art. 6.2** pre-July-1-2027 grandfathering (`UN R100.02 Sup 3`), `UN R100 O3/O4` e-trailers, classic zero-cut reversibility, and vetoes `UN R115` hybrid myths, France *Décret Rétrofit* hybrid myths, and **FIA GT3 / WRC Rally1** hybrid claims.
- **Module F (`AUTO-026..AUTO-030`) — Physics Anti-Hype & Zero-REE Thermal Envelopes:** Enforces `48 V <= 25 kW`, 2-DOF quarter-car unsprung hub-motor limits (`<= 22 kg/corner` on passive `<1.6 t` cars), `α''-Fe16N2 <= 150 °C / <= 36 MGOe`, `<= 12%` steady `120 km/h` CS highway bounds, passenger TEG/ORC/Wankel/micro-turbine vetoes (ORC strictly Class-8 `>7.5 t`), post-PFAS single-phase dielectric cooling, and `730k`-stop transit bus `LTO/XNO/LIC` chemistry.

## Installation & Usage (`yarn` / `node`)

```bash
yarn add @syzygy-pqc/auto-hybrid-verify
yarn auto-hybrid-verify selftest
yarn auto-hybrid-verify list-rules
yarn auto-hybrid-verify audit \
  --manifest ./vehicle_hybrid_bundle.json \
  --profile eu-rdw-2026 \
  --sarif ./reports/auto-audit.sarif \
  --cbom ./reports/auto-cyclonedx-1.6.json \
  --strict
```

## Programmatic ESM Usage

```js
import {
  verifyAutoHybridManifest,
  createGoldenFixture,
  toSarif210,
  toCycloneDx16Cbom,
  RULES_CATALOG,
} from '@syzygy-pqc/auto-hybrid-verify';

const manifest = createGoldenFixture('eu-oem-euro7');
const result = verifyAutoHybridManifest(manifest, { profile: 'eu-oem-euro7', strict: true });
const sarif = toSarif210(result, RULES_CATALOG);
const cbom = toCycloneDx16Cbom(manifest, result);
```

## License

Apache License 2.0 — €0 Free Forever (`LICENSE`).

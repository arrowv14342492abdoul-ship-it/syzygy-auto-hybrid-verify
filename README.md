# `@syzygy-pqc/auto-hybrid-verify` (`v1.1.0`)

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fauto-hybrid-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/auto-hybrid-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=auto-hybrid-verify&cliff=cbam-edip-battery-feb&sku=syz-ttr-fleet-pro-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 · €0 Forever · 1 Vetted Runtime Dependency (`@noble/post-quantum@^0.8.0`) · Node `>= 22.0.0`**

Deterministic offline CLI & ESM verifier (**30 rules: `AUTO-001` through `AUTO-030`**) for modern hybrid, EREV, retrofit, heavy-duty (`>7.5 t`), and motorsport powertrains. Maintained by standalone **Syzygy Holdings B.V.** (Netherlands · 100% EU ITAR-Free).

## Hardened Standards, Real PQC & Physics Envelopes (`v1.1.0`)
- **Real Portable FIPS 204 `ML-DSA-87` Verification (`deps=1: @noble/post-quantum@^0.8.0`):** `AUTO-006` (UN R156 3-Hash OTA) and `AUTO-019` (Dynamic EU Battery Passport BMS SoH + `<= 90 d` timestamp freshness) cryptographically verify genuine `4,627 B` `ML-DSA-87` signatures against `2,592 B` public keys — zero integer-only passes.
- **Strict Fail-Closed Engine (`0/30` passes on `{}`):** Rejects empty or incomplete manifests instead of defaulting missing sections to exempt/safe values.
- **Module A (`AUTO-001..AUTO-005`) — Two-Tier PQC Automotive Bus & Aegis HSM:** Blocks raw per-frame `ML-DSA-87` (`4,627 B` → `75` frames / `9.75 ms` saturation) on `CAN-FD`/`J1939`, enforces single-frame `AES-256-CMAC` `AUTOSAR SecOC` + `1000BASE-T1` `ML-KEM-1024`/`ML-DSA-87` `<= 60 s` epoch rekey, volatile-PUF zero-NVM root + `< 18.4 µs` `-55 °C` cryo-crowbar + `|t| < 4.5` TVLA, and retrofit galvanic receive-only OEM CAN isolation.
- **Module B (`AUTO-006..AUTO-010`) — UN R155 / UN R156 3-Hash OTA & EU CRA (`C(2026) 5252`):** Real `ML-DSA-87` signature verification over `H1/H2/H3` SHA-512 OTA chains, OBD-II `RXSWIN`, A/B atomic rollback, ISO/SAE 21434 CSMS (`10-yr` CoP), EU CRA scope traps, and broad legacy crypto deprecation (`RSA-1024/2048/3072`, `SHA-1`, `MD5`, `3DES`, `RC4`, `AES-ECB`, `ECDSA-P256-ONLY`).
- **Module C (`AUTO-011..AUTO-015`) — Euro 7 (`Reg (EU) 2024/1257`), WLTP UF & US SEMA `SC-E`:** Exact `UN GTR No. 24` friction-share brake `PM10`, Euro 7 battery durability, exact 10-term `Reg (EU) 2023/443` WLTP Utility Factors (`800/2,200/4,260 km`), US `CAA §203(a)(3)` cold-start catalyst inhibit (`>= 350 °C`) + `SEMA SC-E` / `CARB EO`, and `Euro 7G` geofencing.
- **Module D (`AUTO-016..AUTO-020`) — Feb 18, 2027 EU Battery Passport (`Reg (EU) 2023/1542` Annex XIII):** `>2 kWh` GS1/QR registry IDs, Catena-X AAS static carbon footprints, **chemistry-aware 2031 (`Art. 8(2)`) & 2036 (`Art. 8(3)`) recycled-content tiers** (properly exempting Cobalt/Nickel-free `LFP`/`LMFP`/`LTO`/`SIB` packs from `Co`/`Ni` floors!), real `ML-DSA-87` dynamic BMS verification + timestamp freshness, and `<= 60 V` recycler safe-state manuals.
- **Module E (`AUTO-021..AUTO-025`) — ISO 26262 ASIL-D, SOTIF, UN R100 & Homologation:** `SPFM >= 99%`, `LFM >= 90%`, `PMHF < 10 FIT`, **UN R100 Rev. 3 dual SELV boundary (`<= 60 V DC` AND `<= 30 V AC rms`)** + exact **$RC$ capacitor bleed-discharge math** ($\tau_{60\text{V}} = R C \ln(V_0 / 60)$), `<= 5 ms` split-μ regen ABS yield, RDW Art. 6.2 pre-July-1-2027 grandfathering, and FIA GT3/WRC & `UN R115` / FR *Décret Rétrofit* anti-myth vetoes.
- **Module F (`AUTO-026..AUTO-030`) — Physics Anti-Hype & Busbar Ampacity:** Enforces `48 V <= 25 kW` + universal busbar ampacity & $I^2 R$ voltage-sag bounds (blocking `55 V / 500 kW` hacks!), quarter-car wheel-hop limit (`m_u > 0` guarded), `α''-Fe16N2 <= 150 °C / <= 36 MGOe`, post-PFAS dielectric cooling, and `730k`-stop `LTO`/`XNO`/`LIC` heavy-duty bus rules.
- **Strict SARIF 2.1.0 & CycloneDX 1.6 CBOM:** Valid CycloneDX 1.6 `primitive` enums (`kem`, `signature`, `mac`, `hash`, `ae`) and dynamic reflection of all `manifest.cryptoPrimitives`.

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
  --strict=true
```

## License
Apache License 2.0 — €0 Free Forever (`LICENSE`, `NOTICE`).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF 2.1.0 / CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/auto-hybrid-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €1,850/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=auto-hybrid-verify&cliff=cbam-edip-battery-feb&sku=syz-ttr-fleet-pro-mo) |
| **Enterprise Suite (`SYZ-TTR-OS / SYZ-MMSPC-OS`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=auto-hybrid-verify&cliff=cbam-edip-battery-feb&sku=syz-ttr-fleet-pro-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/auto-ttr-euro7-homologate`) | **Micro-metered** | [`auto-ttr-euro7-homologate`](https://syzygy-pqc.eu/api/x402/invoke/auto-ttr-euro7-homologate) |

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

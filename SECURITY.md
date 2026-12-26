# Security Policy — `@syzygy-pqc/auto-hybrid-verify`

- **Maintainer:** Syzygy Holdings B.V. (Netherlands · Standalone EU Entity, ITAR-Free)
- **Cryptographic Floor:** `SHA-512 || SHA3-512` dual-family transcript hashing + Two-Tier Automotive PQC (`FIPS 203 ML-KEM-1024` / `FIPS 204 ML-DSA-87` over `1000BASE-T1` Ethernet + `AES-256-CMAC` `AUTOSAR SecOC` over real-time `CAN-FD` / `J1939`).
- **EU CRA Art. 14 Disclosure:** Report security vulnerabilities via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-auto-hybrid-verify`). Early-warning triage aligns with EU Cyber Resilience Act Art. 14 (`24 h` ENISA window for actively exploited vulnerabilities).
- **Zero-Telemetry Offline Guarantee:** This package executes `100%` offline with zero runtime npm dependencies and zero outbound network calls.

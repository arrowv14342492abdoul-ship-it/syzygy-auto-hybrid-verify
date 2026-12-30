# Security Policy — `@syzygy-pqc/auto-hybrid-verify`

## Supported Versions
| Version | Supported | Runtime Dependencies |
| :--- | :---: | :--- |
| `1.1.x` | Yes | `1` (`@noble/post-quantum@^0.8.0`) |
| `1.0.x` | Upgrade to `1.1.x` | Metadata-only OTA/BMS checks replaced by real FIPS 204 ML-DSA-87 verification in `1.1.0` |

## Cryptographic & Verification Guarantees (`v1.1.0`)
- **Real Portable FIPS 204 `ML-DSA-87` Verification:** `AUTO-006` (UN R156 3-Hash OTA) and `AUTO-019` (Dynamic EU Battery Passport BMS SoH) cryptographically verify `4,627 B` signatures against `2,592 B` public keys via `@noble/post-quantum` with strict `<= 90`-day timestamp freshness enforcement.
- **Fail-Closed Verification:** Empty or malformed vehicle manifests return `0/30` passes (`exitCode = 2`) and clean CLI exit code `64` on invalid JSON/files/profiles.
- **Offline Execution:** Zero outbound network calls during verification.

## Reporting a Vulnerability
Email `security@syzygy-pqc.eu` with reproduction steps and affected rule ID (`AUTO-001`..`AUTO-030`). Initial acknowledgement within 24 hours.

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Portable NIST FIPS 204 (ML-DSA-87) Cryptographic Verification for UN R156 OTA Chains (AUTO-006)
 * and Dynamic EU Battery Passport BMS SoH Attestations (AUTO-019) via @noble/post-quantum.
 */

import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const ML_DSA_87_PK_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;

export function decodeBytesStrict(encoded, expectedBytes) {
  if (encoded instanceof Uint8Array) {
    return encoded.length === expectedBytes ? encoded : null;
  }
  if (typeof encoded !== 'string') return null;
  const trimmed = encoded.trim();
  if (!trimmed) return null;
  const cleanHex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (cleanHex.length === expectedBytes * 2 && /^[0-9a-fA-F]+$/.test(cleanHex)) {
    return new Uint8Array(Buffer.from(cleanHex, 'hex'));
  }
  if (/^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, 'base64');
    if (buf.length === expectedBytes) return new Uint8Array(buf);
  }
  return null;
}

export function buildCanonicalOtaSigningPayload(ota) {
  const h = ota?.hashes ?? {};
  return [
    'SYZYGY_UN_R156_OTA_V1',
    String(ota?.rxswinId ?? '').trim(),
    String(h.h1ManifestSha512 ?? '').toLowerCase(),
    String(h.h2BinarySha512 ?? '').toLowerCase(),
    String(h.h3AttestationSha512 ?? '').toLowerCase(),
  ].join('|');
}

export function buildCanonicalDynamicBmsPayload(dyn, euRegistryId = '') {
  return [
    'SYZYGY_EU_DPP_BMS_V1',
    String(euRegistryId ?? '').trim(),
    String(dyn?.sohPct ?? ''),
    String(dyn?.cycleCount ?? ''),
    String(dyn?.attestationTimestampIso ?? '').trim(),
  ].join('|');
}

export function verifyMlDsa87Portable(message, sigEncoded, pkEncoded) {
  const sig = decodeBytesStrict(sigEncoded, ML_DSA_87_SIG_BYTES);
  const pk = decodeBytesStrict(pkEncoded, ML_DSA_87_PK_BYTES);
  if (!pk) return { valid: false, reason: 'INVALID_ML_DSA_87_PUBLIC_KEY_2592B' };
  if (!sig) return { valid: false, reason: 'INVALID_ML_DSA_87_SIGNATURE_4627B' };
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(String(message), 'utf8'));
  try {
    const ok = ml_dsa87.verify(sig, msgBytes, pk);
    return { valid: ok, reason: ok ? null : 'ML_DSA_87_VERIFICATION_FAILED' };
  } catch (err) {
    return { valid: false, reason: `ML_DSA_87_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

export function signMlDsa87Deterministic(message, seedByte = 0x51) {
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) seed[i] = (seedByte + i * 19) & 0xff;
  const kp = ml_dsa87.keygen(seed);
  const msgBytes = message instanceof Uint8Array ? message : new Uint8Array(Buffer.from(String(message), 'utf8'));
  const sig = ml_dsa87.sign(msgBytes, kp.secretKey);
  return {
    publicKeyB64: Buffer.from(kp.publicKey).toString('base64'),
    signatureB64: Buffer.from(sig).toString('base64'),
    signatureBytes: sig.length,
    publicKeyBytes: kp.publicKey.length,
  };
}

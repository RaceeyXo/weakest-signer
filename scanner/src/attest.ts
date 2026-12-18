/**
 * Signs verdicts with ML-DSA-65 in exactly the format the on-chain
 * registry verifies. Keep `buildMessage` in step with
 * `AttestationRegistry::message` in contracts/attestation-registry/src/lib.rs;
 * the shared test vector catches any drift.
 */
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from 'node:crypto';
import { sha256 } from './report.js';

export const DOMAIN_TAG = new TextEncoder().encode('WSv1');
export const CONTEXT = new TextEncoder().encode('weakest-signer');
export const MESSAGE_LEN = 108;
export const PUBLIC_KEY_LEN = 1952;
export const SIGNATURE_LEN = 3309;

export interface AttestationFields {
  subjectHash: Uint8Array; // 32
  reportHash: Uint8Array; // 32
  verdict: number; // 0 safe, 1 exposed, 2 unknown
  scannedLedger: number;
  networkId: Uint8Array; // 32
}

function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`not a u32: ${n}`);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

function need(name: string, b: Uint8Array, len: number): void {
  if (b.length !== len) throw new Error(`${name} must be ${len} bytes, got ${b.length}`);
}

export function buildMessage(f: AttestationFields): Uint8Array {
  need('subjectHash', f.subjectHash, 32);
  need('reportHash', f.reportHash, 32);
  need('networkId', f.networkId, 32);
  const m = new Uint8Array(MESSAGE_LEN);
  let o = 0;
  for (const part of [DOMAIN_TAG, f.subjectHash, f.reportHash, u32be(f.verdict), u32be(f.scannedLedger), f.networkId]) {
    m.set(part, o);
    o += part.length;
  }
  return m;
}

export interface ScannerKey {
  seed: Uint8Array; // 32-byte secret seed: keep it out of git
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function keyFromSeed(seed: Uint8Array): ScannerKey {
  need('seed', seed, 32);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { seed, publicKey, secretKey };
}

export function newScannerKey(): ScannerKey {
  return keyFromSeed(new Uint8Array(randomBytes(32)));
}

/** The id the registry gives this key: sha256(public key). */
export function scannerId(publicKey: Uint8Array): Uint8Array {
  need('publicKey', publicKey, PUBLIC_KEY_LEN);
  return sha256(publicKey);
}

export function signAttestation(key: ScannerKey, f: AttestationFields, deterministic = false): Uint8Array {
  const msg = buildMessage(f);
  return ml_dsa65.sign(msg, key.secretKey, {
    context: CONTEXT,
    ...(deterministic ? { extraEntropy: false } : {}),
  });
}

export function verifyAttestation(publicKey: Uint8Array, f: AttestationFields, signature: Uint8Array): boolean {
  return ml_dsa65.verify(signature, buildMessage(f), publicKey, { context: CONTEXT });
}

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  MESSAGE_LEN,
  PUBLIC_KEY_LEN,
  SIGNATURE_LEN,
  buildMessage,
  keyFromSeed,
  signAttestation,
  verifyAttestation,
} from '../src/attest.js';
import { canonicalJson, sha256, toHex } from '../src/report.js';

const fields = {
  subjectHash: sha256('USDC:GA5Z…'),
  reportHash: sha256('report'),
  verdict: 1,
  scannedLedger: 123456,
  networkId: sha256('Test SDF Network ; September 2015'),
};

describe('attestation signing', () => {
  const key = keyFromSeed(new Uint8Array(32).fill(1));

  it('builds the 108-byte v1 message', () => {
    const m = buildMessage(fields);
    expect(m.length).toBe(MESSAGE_LEN);
    expect(new TextDecoder().decode(m.slice(0, 4))).toBe('WSv1');
    expect(Array.from(m.slice(68, 72))).toEqual([0, 0, 0, 1]);
  });

  it('produces key and signature sizes the contract accepts', () => {
    expect(key.publicKey.length).toBe(PUBLIC_KEY_LEN);
    expect(signAttestation(key, fields).length).toBe(SIGNATURE_LEN);
  });

  it('verifies, and fails when any field changes', () => {
    const sig = signAttestation(key, fields);
    expect(verifyAttestation(key.publicKey, fields, sig)).toBe(true);
    expect(verifyAttestation(key.publicKey, { ...fields, verdict: 0 }, sig)).toBe(false);
    expect(verifyAttestation(key.publicKey, { ...fields, scannedLedger: 123457 }, sig)).toBe(false);
  });

  it('matches the vector the Rust tests use', () => {
    const vector = readFileSync(new URL('../../contracts/attestation-registry/test_vectors/attest_v1.txt', import.meta.url), 'utf8');
    const get = (k: string) => vector.match(new RegExp(`^${k}=(.*)$`, 'm'))?.[1];
    const vKey = keyFromSeed(new Uint8Array(32).fill(7));
    expect(get('public_key')).toBe(toHex(vKey.publicKey));
    const vFields = {
      subjectHash: Buffer.from(get('subject')!, 'hex'),
      reportHash: Buffer.from(get('report_hash')!, 'hex'),
      verdict: Number(get('verdict')),
      scannedLedger: Number(get('scanned_ledger')),
      networkId: Buffer.from(get('network_id')!, 'hex'),
    };
    expect(get('message')).toBe(toHex(buildMessage(vFields)));
    expect(verifyAttestation(vKey.publicKey, vFields, Buffer.from(get('signature')!, 'hex'))).toBe(true);
  });
});

describe('canonicalJson', () => {
  it('is independent of key order', () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe(canonicalJson({ a: { c: 3, d: 2 }, b: 1 }));
  });
});

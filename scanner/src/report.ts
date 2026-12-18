import { createHash } from 'node:crypto';
import type { Report } from './types.js';

export function sha256(data: Uint8Array | string): Uint8Array {
  return new Uint8Array(createHash('sha256').update(data).digest());
}

/** JSON with object keys sorted, so the same report always hashes the same. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      return Object.fromEntries(
        Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      );
    }
    return v;
  });
}

export function reportHash(report: Report): Uint8Array {
  return sha256(canonicalJson(report));
}

export function subjectHash(subject: string): Uint8Array {
  return sha256(subject);
}

export function networkId(passphrase: string): Uint8Array {
  return sha256(passphrase);
}

export function toHex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}

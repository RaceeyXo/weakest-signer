import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { fromHex, sha256Web, toHex } from '../src/hex.js';

describe('hex', () => {
  it('round-trips and rejects odd or non-hex input', () => {
    const b = Uint8Array.from([0, 1, 0xab, 0xff]);
    expect(toHex(b)).toBe('0001abff');
    expect(fromHex('0001ABff')).toEqual(b);
    expect(() => fromHex('abc')).toThrow();
    expect(() => fromHex('zz')).toThrow();
  });

  it('sha256Web matches node:crypto, so the page hashes subjects like the CLI', async () => {
    const s = 'USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';
    expect(toHex(await sha256Web(s))).toBe(createHash('sha256').update(s).digest('hex'));
  });
});

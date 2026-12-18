import { describe, expect, it } from 'vitest';
import { analyseAsset, analyseThreshold } from '../src/authority.js';
import { signerKind } from '../src/horizon.js';
import type { ClassicAccount } from '../src/types.js';

const ISSUER = 'GISSUERXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX';

function issuer(over: Partial<ClassicAccount> = {}): ClassicAccount {
  return {
    id: ISSUER,
    signers: [{ key: ISSUER, kind: 'ed25519', weight: 1 }],
    thresholds: { low: 0, med: 0, high: 0 },
    flags: { authRequired: false, authRevocable: false, authImmutable: false, authClawbackEnabled: false },
    ...over,
  };
}

const locked = (over: Partial<ClassicAccount> = {}) =>
  issuer({ signers: [{ key: ISSUER, kind: 'ed25519', weight: 0 }], ...over });

describe('analyseThreshold', () => {
  it('treats threshold 0 as needing weight 1', () => {
    expect(analyseThreshold(issuer(), 'med').needed).toBe(1);
  });

  it('a hash signer cannot be forged with Shor', () => {
    const acc = issuer({
      signers: [
        { key: ISSUER, kind: 'ed25519', weight: 1 },
        { key: 'XHASH', kind: 'sha256_hash', weight: 2 },
      ],
      thresholds: { low: 2, med: 2, high: 3 },
    });
    expect(analyseThreshold(acc, 'med').forgeable).toBe('no');
    expect(analyseThreshold(acc, 'high').forgeable).toBe('no');
  });

  it('ignores zero-weight signers when deciding if the account is locked', () => {
    expect(analyseThreshold(locked(), 'high').reachable).toBe(false);
  });
});

describe('analyseAsset', () => {
  it('an unlocked Ed25519 issuer is EXPOSED', () => {
    const r = analyseAsset(issuer(), { kind: 'none' });
    expect(r.verdict).toBe('EXPOSED');
    expect(r.findings.find((f) => f.capability === 'mint')?.forgeable).toBe('yes');
  });

  it('only lists freeze and clawback when the issuer flags allow them', () => {
    const plain = analyseAsset(issuer(), { kind: 'none' });
    expect(plain.findings.map((f) => f.capability)).not.toContain('clawback');
    const strict = analyseAsset(issuer({ flags: { authRequired: true, authRevocable: true, authImmutable: false, authClawbackEnabled: true } }), { kind: 'none' });
    expect(strict.findings.map((f) => f.capability)).toEqual(expect.arrayContaining(['freeze', 'clawback']));
  });

  it('a fully locked issuer with no SAC is SAFE (fixed supply, nothing to forge)', () => {
    expect(analyseAsset(locked(), { kind: 'none' }).verdict).toBe('SAFE');
  });

  it('a locked issuer whose SAC admin is still the issuer is SAFE', () => {
    expect(analyseAsset(locked(), { kind: 'account', id: ISSUER }).verdict).toBe('SAFE');
  });

  it('a locked issuer handing the SAC to a contract is UNKNOWN until contracts are traced', () => {
    const r = analyseAsset(locked(), { kind: 'contract', id: 'CADMINCONTRACT' });
    expect(r.verdict).toBe('UNKNOWN');
  });

  it('a locked issuer handing the SAC to another Ed25519 account is EXPOSED', () => {
    const admin: ClassicAccount = issuer({ id: 'GADMIN', signers: [{ key: 'GADMIN', kind: 'ed25519', weight: 1 }] });
    const r = analyseAsset(locked(), { kind: 'account', id: 'GADMIN', account: admin });
    expect(r.verdict).toBe('EXPOSED');
    expect(r.findings.find((f) => f.capability === 'change_sac_admin')?.forgeable).toBe('yes');
  });

  it('never says SAFE when the SAC admin is unreadable', () => {
    expect(analyseAsset(locked(), { kind: 'unreadable', reason: 'rpc down' }).verdict).toBe('UNKNOWN');
  });
});

describe('signerKind', () => {
  it('maps Horizon signer types', () => {
    expect(signerKind('ed25519_public_key')).toBe('ed25519');
    expect(signerKind('ed25519_signed_payload')).toBe('ed25519');
    expect(signerKind('sha256_hash')).toBe('sha256_hash');
    expect(signerKind('preauth_tx')).toBe('preauth_tx');
    expect(signerKind('something_new')).toBe('contract');
  });
});

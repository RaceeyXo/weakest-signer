import { describe, expect, it } from 'vitest';
import { buildTrees, combine } from '../src/tree.js';
import type { Finding } from '../src/types.js';

const f = (capability: Finding['capability'], path: string[], forgeable: Finding['forgeable']): Finding => ({
  capability,
  path,
  forgeable,
  reason: `${capability} ${forgeable}`,
});

describe('combine', () => {
  it('lets one forgeable path win, and never turns unknown into no', () => {
    expect(combine(['no', 'unknown', 'yes'])).toBe('yes');
    expect(combine(['no', 'unknown'])).toBe('unknown');
    expect(combine(['no', 'no'])).toBe('no');
  });
});

describe('buildTrees', () => {
  it('merges shared steps and keeps one outcome per finding', () => {
    const trees = buildTrees([
      f('mint', ['admin C1', 'minter GA'], 'yes'),
      f('mint', ['admin C1', 'minter GB'], 'no'),
      f('mint', ['issuer G0'], 'no'),
    ]);
    expect(trees).toHaveLength(1);
    const [mint] = trees;
    expect(mint!.forgeable).toBe('yes');
    expect(mint!.roots.map((r) => r.label)).toEqual(['admin C1', 'issuer G0']);
    const admin = mint!.roots[0]!;
    expect(admin.outcomes).toEqual([]);
    expect(admin.children.map((c) => [c.label, c.outcomes[0]?.forgeable])).toEqual([
      ['minter GA', 'yes'],
      ['minter GB', 'no'],
    ]);
  });

  it('orders capabilities and skips ones with no findings', () => {
    const trees = buildTrees([f('clawback', ['a'], 'unknown'), f('take_over_issuer', ['b'], 'no')]);
    expect(trees.map((t) => [t.capability, t.forgeable])).toEqual([
      ['take_over_issuer', 'no'],
      ['clawback', 'unknown'],
    ]);
  });

  it('puts identical paths on one node with both outcomes', () => {
    const [t] = buildTrees([f('freeze', ['x'], 'yes'), f('freeze', ['x'], 'unknown')]);
    expect(t!.roots[0]!.outcomes.map((o) => o.forgeable)).toEqual(['yes', 'unknown']);
  });
});

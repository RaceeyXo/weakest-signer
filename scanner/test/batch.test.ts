import { describe, expect, it } from 'vitest';
import { describeAdmin, parseAssetList, renderTable, reportFileName, summariseReport } from '../src/batch.js';
import type { Finding, Report } from '../src/types.js';

const ISSUER = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';
const f = (capability: Finding['capability'], forgeable: Finding['forgeable']): Finding => ({ capability, forgeable, path: [], reason: '' });
const report = (over: Partial<Report> = {}): Report => ({
  schema: 'weakest-signer/report/v2',
  subject: `USDC:${ISSUER}`,
  network: 'testnet',
  scannedLedger: 42,
  sacContractId: 'C',
  sacAdmin: { kind: 'none' },
  verdict: 'EXPOSED',
  findings: [],
  keyCounts: { mint: { min: 2, max: 2, keys: ['GA', 'GB'] } },
  ...over,
});

describe('parseAssetList', () => {
  it('reads CODE:ISSUER with optional labels and skips comments', () => {
    const list = parseAssetList(`# testnet assets\n\nUSDC:${ISSUER}   # Circle USDC\nEURC:${ISSUER}\n`);
    expect(list).toEqual([
      { subject: `USDC:${ISSUER}`, label: 'Circle USDC', line: 3 },
      { subject: `EURC:${ISSUER}`, label: '', line: 4 },
    ]);
  });

  it('rejects malformed and duplicate lines with the line number', () => {
    expect(() => parseAssetList('USDC-GABC')).toThrow(/line 1/);
    expect(() => parseAssetList(`USDC:${ISSUER}\nUSDC:${ISSUER}`)).toThrow(/line 2: .* twice/);
  });
});

describe('summariseReport', () => {
  it('lists forgeable capabilities, and unknown ones only where nothing is forgeable', () => {
    const s = summariseReport(
      report({ findings: [f('mint', 'unknown'), f('mint', 'yes'), f('freeze', 'unknown'), f('take_over_issuer', 'no'), f('change_sac_admin', 'unknown')] }),
    );
    expect(s).toEqual({ forgeable: ['mint'], unknown: ['freeze', 'change_sac_admin'] });
  });
});

describe('renderTable', () => {
  it('shows a failed scan as not scanned, never as a verdict', () => {
    const t = renderTable([
      { asset: { subject: `USDC:${ISSUER}`, label: 'Circle', line: 1 }, report: report({ findings: [f('mint', 'yes')] }) },
      { asset: { subject: `EURC:${ISSUER}`, label: 'a | b', line: 2 }, error: 'Horizon 404' },
    ]);
    expect(t).toContain('| `USDC:GBBD…FLA5` | Circle | 2 keys | **EXPOSED** | no SAC deployed | mint | — | 42 |');
    expect(t).toContain('| `EURC:GBBD…FLA5` | a \\| b | | not scanned |');
    expect(t).not.toMatch(/EURC.*(SAFE|EXPOSED|UNKNOWN)/);
  });

  it('describes the SAC admin', () => {
    expect(describeAdmin(report({ sacAdmin: { kind: 'account', id: ISSUER } }))).toBe('issuer');
    expect(describeAdmin(report({ sacAdmin: { kind: 'managed', id: ISSUER, detail: 'Circle FiatTokenAdmin' } }))).toBe('Circle FiatTokenAdmin GBBD…FLA5');
    expect(reportFileName(`USDC:${ISSUER}`)).toBe(`USDC-${ISSUER}.json`);
  });
});

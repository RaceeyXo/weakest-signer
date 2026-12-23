/**
 * Batch scanning helpers: parse an asset list, summarise reports and render
 * them as a Markdown table. Pure; the CLI does the network and file work.
 */
import { describeKeyCount } from './keycount.js';
import type { Capability, Report } from './types.js';

export interface ListedAsset {
  subject: string;
  /** Text after `#` on the same line, e.g. "Circle USDC (testnet)". */
  label: string;
  line: number;
}

const SUBJECT = /^[A-Za-z0-9]{1,12}:G[A-Z2-7]{55}$/;

/** One `CODE:ISSUER  # label` per line; blank lines and `#` lines are skipped. */
export function parseAssetList(text: string): ListedAsset[] {
  const out: ListedAsset[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = i + 1;
    const hash = raw.indexOf('#');
    const body = (hash >= 0 ? raw.slice(0, hash) : raw).trim();
    const label = hash >= 0 ? raw.slice(hash + 1).trim() : '';
    if (!body) return;
    if (!SUBJECT.test(body)) throw new Error(`line ${line}: expected CODE:ISSUER, got "${body}"`);
    if (seen.has(body)) throw new Error(`line ${line}: ${body} is listed twice`);
    seen.add(body);
    out.push({ subject: body, label, line });
  });
  return out;
}

const ORDER: Capability[] = ['take_over_issuer', 'mint', 'freeze', 'clawback', 'change_sac_admin'];

export interface ReportSummary {
  forgeable: Capability[];
  /** Capabilities with an unknown path and no forgeable one. */
  unknown: Capability[];
}

export function summariseReport(report: Report): ReportSummary {
  const yes = new Set<Capability>();
  const unk = new Set<Capability>();
  for (const f of report.findings) {
    if (f.forgeable === 'yes') yes.add(f.capability);
    else if (f.forgeable === 'unknown') unk.add(f.capability);
  }
  return {
    forgeable: ORDER.filter((c) => yes.has(c)),
    unknown: ORDER.filter((c) => unk.has(c) && !yes.has(c)),
  };
}

export function reportFileName(subject: string): string {
  return `${subject.replace(':', '-')}.json`;
}

const short = (k: string) => (k.length > 12 ? `${k.slice(0, 4)}…${k.slice(-4)}` : k);

export function describeAdmin(report: Report): string {
  const a = report.sacAdmin;
  switch (a.kind) {
    case 'none':
      return 'no SAC deployed';
    case 'account':
      return a.id === report.subject.split(':')[1] ? 'issuer' : `account ${short(a.id ?? '')}`;
    case 'managed':
      return `${a.detail} ${short(a.id ?? '')}`;
    case 'smart_account':
      return `smart account ${short(a.id ?? '')}`;
    case 'contract':
      return `untraced contract ${short(a.id ?? '')}`;
    case 'unreadable':
      return 'unreadable';
  }
}

export function keysToMint(report: Report): string {
  return report.keyCounts.mint ? describeKeyCount(report.keyCounts.mint) : 'not known';
}

export type BatchRow = { asset: ListedAsset; report: Report } | { asset: ListedAsset; error: string };

const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function renderTable(rows: BatchRow[]): string {
  const lines = [
    '| Asset | Label | Keys to mint | Quantum verdict | SAC admin | Forgeable | Unknown | Ledger |',
    '|---|---|---|---|---|---|---|---|',
  ];
  for (const row of rows) {
    const [code, issuer] = row.asset.subject.split(':');
    const asset = `\`${code}:${short(issuer ?? '')}\``;
    if ('error' in row) {
      lines.push(`| ${asset} | ${cell(row.asset.label)} | | not scanned | | | ${cell(row.error)} | |`);
      continue;
    }
    const s = summariseReport(row.report);
    lines.push(
      `| ${asset} | ${cell(row.asset.label)} | ${keysToMint(row.report)} | **${row.report.verdict}** | ${cell(describeAdmin(row.report))} | ` +
        `${s.forgeable.join(', ') || '—'} | ${s.unknown.join(', ') || '—'} | ${row.report.scannedLedger} |`,
    );
  }
  return lines.join('\n') + '\n';
}

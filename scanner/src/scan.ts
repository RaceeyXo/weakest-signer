import { analyseAsset } from './authority.js';
import { analyseKeyCounts } from './keycount.js';
import { latestLedger, loadAccount } from './horizon.js';
import type { NetworkConfig } from './network.js';
import { rpc } from '@stellar/stellar-sdk';
import { readSacAdmin, sacContractId } from './sac.js';
import { traceContractAdmin } from './trace.js';
import type { AssetSubject, ClassicAccount, Holder, Report, SacAdmin, SacAdminSummary } from './types.js';

export function parseSubject(input: string): AssetSubject {
  const [code, issuer] = input.split(':');
  if (!code || !issuer || !/^G[A-Z2-7]{55}$/.test(issuer)) {
    throw new Error(`Expected an asset as CODE:ISSUER, got "${input}"`);
  }
  return { code, issuer };
}

export async function scanAsset(subject: AssetSubject, net: NetworkConfig): Promise<Report> {
  const [issuer, ledger] = await Promise.all([
    loadAccount(net.horizonUrl, subject.issuer),
    latestLedger(net.horizonUrl),
  ]);
  const sacId = sacContractId(subject.code, subject.issuer, net.passphrase);
  const server = new rpc.Server(net.rpcUrl);
  let sacAdmin: SacAdmin = await readSacAdmin(net.rpcUrl, sacId, server);
  if (sacAdmin.kind === 'contract') sacAdmin = await traceContractAdmin(server, sacAdmin.id, sacId, { asOfLedger: ledger });
  await loadHolders(net.horizonUrl, issuer, sacAdmin);

  const { verdict, findings } = analyseAsset(issuer, sacAdmin, sacId);
  return {
    schema: 'weakest-signer/report/v2',
    subject: `${subject.code}:${subject.issuer}`,
    network: net.name,
    scannedLedger: ledger,
    sacContractId: sacId,
    sacAdmin: summariseAdmin(sacAdmin),
    verdict,
    findings,
    keyCounts: analyseKeyCounts(issuer, sacAdmin, sacId),
  };
}

/**
 * Loads every G-address the SAC admin depends on, at any depth (role holders,
 * delegated smart-account signers). One that fails to load is left without
 * an account, which the analysis reports as unknown.
 */
async function loadHolders(horizonUrl: string, issuer: ClassicAccount, admin: SacAdmin): Promise<void> {
  const cache = new Map<string, Promise<ClassicAccount | undefined>>([[issuer.id, Promise.resolve(issuer)]]);
  const load = (id: string) => {
    let p = cache.get(id);
    if (!p) {
      p = loadAccount(horizonUrl, id).catch(() => undefined);
      cache.set(id, p);
    }
    return p;
  };
  const visit = async (h: Holder): Promise<void> => {
    if (h.kind === 'account') h.account = await load(h.id);
    else if (h.kind === 'smart_account') {
      await Promise.all(h.smart.rules.flatMap((r) => r.signers.map((s) => (s.kind === 'delegated' ? visit(s.holder) : undefined))));
    } else if (h.kind === 'controlled') await Promise.all(h.ways.flatMap((w) => w.holders.map(visit)));
  };
  if (admin.kind === 'account') admin.account = await load(admin.id);
  else if (admin.kind === 'smart_account') await visit({ kind: 'smart_account', id: admin.id, smart: admin.smart });
  else if (admin.kind === 'managed') await Promise.all(admin.routes.flatMap((r) => r.holders.map(visit)));
}

export function summariseAdmin(a: SacAdmin): SacAdminSummary {
  switch (a.kind) {
    case 'none':
      return { kind: 'none' };
    case 'account':
      return { kind: 'account', id: a.id };
    case 'contract':
      return { kind: 'contract', id: a.id, ...(a.reason ? { detail: a.reason } : {}) };
    case 'managed':
      return { kind: 'managed', id: a.id, detail: a.profile };
    case 'smart_account':
      return { kind: 'smart_account', id: a.id, detail: `wasm ${a.smart.wasmHash}` };
    case 'unreadable':
      return { kind: 'unreadable', detail: a.reason };
  }
}

import { analyseAsset } from './authority.js';
import { latestLedger, loadAccount } from './horizon.js';
import type { NetworkConfig } from './network.js';
import { readSacAdmin, sacContractId } from './sac.js';
import type { AssetSubject, Report } from './types.js';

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
  const sacAdmin = await readSacAdmin(net.rpcUrl, sacId);
  if (sacAdmin.kind === 'account' && sacAdmin.id !== issuer.id) {
    try {
      sacAdmin.account = await loadAccount(net.horizonUrl, sacAdmin.id);
    } catch {
      // Left undefined: analyseSacAdmin reports it as unknown.
    }
  }

  const { verdict, findings } = analyseAsset(issuer, sacAdmin);
  return {
    schema: 'weakest-signer/report/v1',
    subject: `${subject.code}:${subject.issuer}`,
    network: net.name,
    scannedLedger: ledger,
    sacContractId: sacId,
    verdict,
    findings,
  };
}

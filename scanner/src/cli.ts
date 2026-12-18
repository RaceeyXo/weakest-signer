#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { keyFromSeed, newScannerKey, scannerId, signAttestation } from './attest.js';
import { network } from './network.js';
import { networkId, reportHash, subjectHash, toHex } from './report.js';
import { parseSubject, scanAsset } from './scan.js';
import { registerScanner, submitAttestation } from './submit.js';
import { VERDICT_CODE, type Report } from './types.js';

const KEY_PATH = process.env.WS_KEY_PATH ?? '.weakest-signer/scanner.key';

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Set ${name}`);
  return v;
}

function loadKey() {
  if (!existsSync(KEY_PATH)) throw new Error(`No scanner key at ${KEY_PATH}. Run: weakest-signer keygen`);
  return keyFromSeed(new Uint8Array(Buffer.from(readFileSync(KEY_PATH, 'utf8').trim(), 'hex')));
}

function print(report: Report): void {
  console.log(`\n${report.subject}  (${report.network}, ledger ${report.scannedLedger})`);
  console.log(`SAC ${report.sacContractId}`);
  console.log(`\nVerdict: ${report.verdict}\n`);
  for (const f of report.findings) {
    const mark = f.forgeable === 'yes' ? 'FORGEABLE' : f.forgeable === 'unknown' ? 'UNKNOWN  ' : 'ok       ';
    console.log(`  ${mark} ${f.capability.padEnd(17)} ${f.reason}`);
    for (const step of f.path) console.log(`            └ ${step}`);
  }
  console.log();
}

async function main(argv: string[]): Promise<void> {
  const [cmd, ...args] = argv;
  const net = network(flag(args, 'network'));

  switch (cmd) {
    case 'scan': {
      const target = args[0];
      if (!target) throw new Error('Usage: weakest-signer scan CODE:ISSUER [--network testnet|mainnet] [--json]');
      const report = await scanAsset(parseSubject(target), net);
      if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
      else print(report);
      return;
    }
    case 'keygen': {
      if (existsSync(KEY_PATH)) throw new Error(`${KEY_PATH} already exists; refusing to overwrite`);
      const key = newScannerKey();
      mkdirSync(dirname(KEY_PATH), { recursive: true });
      writeFileSync(KEY_PATH, toHex(key.seed) + '\n', { mode: 0o600 });
      console.log(`Wrote ${KEY_PATH} (secret: never commit it)`);
      console.log(`scanner id ${toHex(scannerId(key.publicKey))}`);
      return;
    }
    case 'register': {
      const key = loadKey();
      const hash = await registerScanner(net, env('RELAYER_SECRET'), env('REGISTRY_ID'), key.publicKey);
      console.log(`registered scanner ${toHex(scannerId(key.publicKey))} in tx ${hash}`);
      return;
    }
    case 'attest': {
      const target = args[0];
      if (!target) throw new Error('Usage: weakest-signer attest CODE:ISSUER [--network testnet]');
      const key = loadKey();
      const report = await scanAsset(parseSubject(target), net);
      print(report);
      const fields = {
        subjectHash: subjectHash(report.subject),
        reportHash: reportHash(report),
        verdict: VERDICT_CODE[report.verdict],
        scannedLedger: report.scannedLedger,
        networkId: networkId(net.passphrase),
      };
      const signature = signAttestation(key, fields);
      const hash = await submitAttestation(net, env('RELAYER_SECRET'), env('REGISTRY_ID'), {
        scannerId: scannerId(key.publicKey),
        ...fields,
        signature,
      });
      console.log(`attested ${report.verdict} for ${report.subject} in tx ${hash}`);
      console.log(`report hash ${toHex(fields.reportHash)}`);
      return;
    }
    default:
      console.log(`weakest-signer: find the keys a quantum computer could forge to control a Stellar asset

  scan     CODE:ISSUER [--network testnet|mainnet] [--json]
  keygen   create an ML-DSA-65 scanner key at ${KEY_PATH}
  register put the scanner public key in the registry   (needs RELAYER_SECRET, REGISTRY_ID)
  attest   CODE:ISSUER  scan, sign with ML-DSA, record on chain (needs RELAYER_SECRET, REGISTRY_ID)`);
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});

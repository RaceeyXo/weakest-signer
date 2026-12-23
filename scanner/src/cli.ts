#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { parseAssetList, renderTable, reportFileName, type BatchRow } from './batch.js';
import { keyFromSeed, newScannerKey, scannerId, signAttestation } from './attest.js';
import { migrationPlan, renderPlan } from './migrate.js';
import { describeKeyCount, explainKeyCount } from './keycount.js';
import { network } from './network.js';
import { networkId, reportHash, subjectHash, toHex } from './report.js';
import { parseSubject, scanAsset } from './scan.js';
import { registerScanner, submitAttestation } from './submit.js';
import { CAPABILITY_ORDER } from './tree.js';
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
  const mint = report.keyCounts.mint;
  if (mint) {
    console.log(`\nHow many stolen keys does it take to print this token?  ${describeKeyCount(mint)}`);
    console.log(explainKeyCount(mint));
    for (const k of mint.keys) console.log(`  └ ${k.length > 64 ? `${k.slice(0, 16)}… (${k.length / 2}-byte key)` : k}`);
  }
  console.log('\nKeys needed:');
  for (const c of CAPABILITY_ORDER) {
    const k = report.keyCounts[c];
    if (k) console.log(`  ${c.padEnd(17)} ${describeKeyCount(k)}`);
  }
  console.log(`\nQuantum verdict: ${report.verdict}\n`);
  for (const f of report.findings) {
    const mark = f.forgeable === 'yes' ? 'FORGEABLE' : f.forgeable === 'unknown' ? 'UNKNOWN  ' : 'ok       ';
    console.log(`  ${mark} ${f.capability.padEnd(17)} ${f.reason}`);
    for (const step of f.path) console.log(`            └ ${step}`);
  }
  console.log('\nMigration plan (review before signing anything; PQ_ACCOUNT = your post-quantum smart account):\n');
  console.log(renderPlan(migrationPlan(report)));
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
    case 'scan-many': {
      const file = args[0];
      if (!file) throw new Error('Usage: weakest-signer scan-many assets.txt [--network testnet|mainnet] [--out DIR]');
      const assets = parseAssetList(readFileSync(file, 'utf8'));
      const out = flag(args, 'out') ?? join('results', net.name);
      mkdirSync(out, { recursive: true });
      const rows: BatchRow[] = [];
      for (const asset of assets) {
        try {
          const report = await scanAsset(parseSubject(asset.subject), net);
          writeFileSync(join(out, reportFileName(asset.subject)), JSON.stringify(report, null, 2) + '\n');
          rows.push({ asset, report });
          console.error(`${report.verdict.padEnd(8)} ${asset.subject}`);
        } catch (err) {
          // A failed scan is reported as such, never as a verdict.
          const error = err instanceof Error ? err.message : String(err);
          rows.push({ asset, error });
          console.error(`ERROR    ${asset.subject}: ${error}`);
        }
      }
      const table = renderTable(rows);
      writeFileSync(
        join(out, 'README.md'),
        `# Weakest Signer scan: ${net.name}\n\nScanned ${new Date().toISOString().slice(0, 10)} from \`${relative(out, file)}\` (path relative to this folder). ` +
          `One JSON report per asset in this folder.\n\n${table}`,
      );
      console.log(table);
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
      console.log(`weakest-signer: how many stolen keys does it take to print a Stellar token, and could a quantum computer forge them?

  scan     CODE:ISSUER [--network testnet|mainnet] [--json]
  scan-many FILE       scan every CODE:ISSUER in FILE; JSON reports + README table in results/<network>/
  keygen   create an ML-DSA-65 scanner key at ${KEY_PATH}
  register put the scanner public key in the registry   (needs RELAYER_SECRET, REGISTRY_ID)
  attest   CODE:ISSUER  scan, sign with ML-DSA, record on chain (needs RELAYER_SECRET, REGISTRY_ID)`);
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});

import { Networks } from '@stellar/stellar-sdk';

// Browsers have no `process`; the web page passes URLs explicitly.
const ENV: Record<string, string | undefined> =
  (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {};

export interface NetworkConfig {
  name: 'testnet' | 'mainnet';
  passphrase: string;
  horizonUrl: string;
  rpcUrl: string;
}

export const NETWORKS: Record<NetworkConfig['name'], NetworkConfig> = {
  testnet: {
    name: 'testnet',
    passphrase: Networks.TESTNET,
    horizonUrl: 'https://horizon-testnet.stellar.org',
    rpcUrl: 'https://soroban-testnet.stellar.org',
  },
  mainnet: {
    name: 'mainnet',
    passphrase: Networks.PUBLIC,
    horizonUrl: 'https://horizon.stellar.org',
    // Pick an RPC provider for mainnet and set STELLAR_RPC_URL.
    rpcUrl: ENV.STELLAR_RPC_URL ?? 'https://mainnet.sorobanrpc.com',
  },
};

export function network(name: string | undefined): NetworkConfig {
  const n = (name ?? ENV.STELLAR_NETWORK ?? 'testnet') as NetworkConfig['name'];
  const cfg = NETWORKS[n];
  if (!cfg) throw new Error(`Unknown network "${name}". Use testnet or mainnet.`);
  return {
    ...cfg,
    horizonUrl: ENV.STELLAR_HORIZON_URL ?? cfg.horizonUrl,
    rpcUrl: ENV.STELLAR_RPC_URL ?? cfg.rpcUrl,
  };
}

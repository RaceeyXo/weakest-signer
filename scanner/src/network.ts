import { Networks } from '@stellar/stellar-sdk';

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
    rpcUrl: process.env.STELLAR_RPC_URL ?? 'https://mainnet.sorobanrpc.com',
  },
};

export function network(name: string | undefined): NetworkConfig {
  const n = (name ?? process.env.STELLAR_NETWORK ?? 'testnet') as NetworkConfig['name'];
  const cfg = NETWORKS[n];
  if (!cfg) throw new Error(`Unknown network "${name}". Use testnet or mainnet.`);
  return {
    ...cfg,
    horizonUrl: process.env.STELLAR_HORIZON_URL ?? cfg.horizonUrl,
    rpcUrl: process.env.STELLAR_RPC_URL ?? cfg.rpcUrl,
  };
}

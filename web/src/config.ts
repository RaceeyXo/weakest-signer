/** The testnet deployment the page reads attestations from (see README). */
export const REGISTRY_ID = 'CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2';
/** sha256 of the project scanner's ML-DSA-65 public key. */
export const SCANNER_ID = 'ef0d5a0618ac56140512a81979a10c4f4673bb2c1f9766ab20d72cbab53980c7';
/** About one day of ledgers, the max_age_ledgers used in the README example. */
export const MAX_AGE_LEDGERS = 17_280;
export const EXPLORER = 'https://stellar.expert/explorer/testnet';

export const EXAMPLES: { label: string; subject: string }[] = [
  { label: 'USDC (Circle)', subject: 'USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5' },
  { label: 'TMGUSD (M0 gateway)', subject: 'TMGUSD:GB7Z4UO5CKQ5I5C4VDJ5C5VUME32UINSRUGQ2MA3CQEXP7ZGTFFSCPGY' },
  { label: 'WSPQ (ML-DSA admin)', subject: 'WSPQ:GAYDXRPI66XIL3F4MZFBXN3QS62JDSL5NEDDYFGGLABD535XWXJ6WSM5' },
  { label: 'WSED (Ed25519 admin)', subject: 'WSED:GB7JCUO3KNGSHSN6S3IAIHU44XNPXXGYQWQ7SLD7HSE35IUXR4ZSZG4P' },
  { label: 'ARST (no SAC)', subject: 'ARST:GB7TAYRUZGE6TVT7NHP5SMIZRNQA6PLM423EYISAOAP3MKYIQMVYP2JO' },
];

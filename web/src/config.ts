/** The testnet deployment the page reads attestations from (see README). */
export const REGISTRY_ID = 'CAMI7BTCA3MPBFLMCSXMCTNOB33C7ZK65DXVWFYVTJMVD3UMSCZSDHG2';
/** sha256 of the project scanner's ML-DSA-65 public key. */
export const SCANNER_ID = 'ef0d5a0618ac56140512a81979a10c4f4673bb2c1f9766ab20d72cbab53980c7';
/** About 30 days of ledgers: the limit the demo pool and the README example use. */
export const MAX_AGE_LEDGERS = 518_400;
export const EXPLORER = { testnet: 'https://stellar.expert/explorer/testnet', mainnet: 'https://stellar.expert/explorer/public' };

type Example = { label: string; subject: string };
export const EXAMPLES: Record<'mainnet' | 'testnet', Example[]> = {
  mainnet: [
    { label: 'AQUA', subject: 'AQUA:GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA' },
    { label: 'USDC', subject: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' },
    { label: 'EURC', subject: 'EURC:GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2' },
    { label: 'BENJI', subject: 'BENJI:GBHNGLLIE3KWGKCHIKMHJ5HVZHYIK7WTBE4QF5PLAKL4CJGSEU7HZIW5' },
    { label: 'USDT0', subject: 'USDT0:GATISXX6BZ6NC7IKQBY37CJD4SOZL3CYZJWXEDG6JVIY4WBS6KXJHN6Q' },
  ],
  testnet: [
    { label: 'USDC (Circle)', subject: 'USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5' },
    { label: 'TMGUSD (M0 gateway)', subject: 'TMGUSD:GB7Z4UO5CKQ5I5C4VDJ5C5VUME32UINSRUGQ2MA3CQEXP7ZGTFFSCPGY' },
    { label: 'WSPQ (ML-DSA admin)', subject: 'WSPQ:GAYDXRPI66XIL3F4MZFBXN3QS62JDSL5NEDDYFGGLABD535XWXJ6WSM5' },
    { label: 'WSED (Ed25519 admin)', subject: 'WSED:GB7JCUO3KNGSHSN6S3IAIHU44XNPXXGYQWQ7SLD7HSE35IUXR4ZSZG4P' },
    { label: 'ARST (no SAC)', subject: 'ARST:GB7TAYRUZGE6TVT7NHP5SMIZRNQA6PLM423EYISAOAP3MKYIQMVYP2JO' },
  ],
};

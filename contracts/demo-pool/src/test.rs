//! These tests use the real registry contract and real ML-DSA-65 signatures,
//! so the whole chain is covered: signed verdict, registry, pool.
extern crate std;

use super::*;
use attestation_registry::{AttestationRegistry, AttestationRegistryClient, CONTEXT};
use ml_dsa::{MlDsa65, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
};

const EXPOSED: u32 = 1;
const UNKNOWN: u32 = 2;
const MAX_AGE: u32 = 100;

struct Setup {
    env: Env,
    pool: DemoPoolClient<'static>,
    registry: AttestationRegistryClient<'static>,
    key: SigningKey<MlDsa65>,
    scanner: BytesN<32>,
    user: Address,
    code: String,
    issuer: Address,
    collateral: TokenClient<'static>,
    loan: TokenClient<'static>,
}

fn setup() -> Setup {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| li.sequence_number = 1_000);

    let registry_id = env.register(AttestationRegistry, ());
    let registry = AttestationRegistryClient::new(&env, &registry_id);
    let key = SigningKey::<MlDsa65>::from_seed(&[7u8; 32].into());
    let public: [u8; 1952] = key.expanded_key().verifying_key().encode().into();
    let scanner = registry.register_scanner(&BytesN::from_array(&env, &public));

    let admin = Address::generate(&env);
    let user = Address::generate(&env);
    // The test environment always names its assets "aaa".
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let loan_sac = env.register_stellar_asset_contract_v2(admin);
    let pool_id = env.register(
        DemoPool,
        (&registry_id, &scanner, MAX_AGE, loan_sac.address()),
    );
    StellarAssetClient::new(&env, &sac.address()).mint(&user, &1_000);
    StellarAssetClient::new(&env, &loan_sac.address()).mint(&pool_id, &10_000);

    Setup {
        pool: DemoPoolClient::new(&env, &pool_id),
        registry,
        key,
        scanner,
        user,
        code: String::from_str(&env, "aaa"),
        issuer: sac.issuer().address(),
        collateral: TokenClient::new(&env, &sac.address()),
        loan: TokenClient::new(&env, &loan_sac.address()),
        env,
    }
}

impl Setup {
    /// Signs a verdict the way the scanner does and records it.
    fn attest(&self, verdict: u32) {
        let mut name = self.code.to_bytes();
        name.push_back(b':');
        name.append(&self.issuer.to_string().to_bytes());
        let subject: BytesN<32> = self.env.crypto().sha256(&name).into();
        let report = BytesN::from_array(&self.env, &[1u8; 32]);
        let ledger = self.env.ledger().sequence();
        let message: std::vec::Vec<u8> = self
            .registry
            .message(&subject, &report, &verdict, &ledger)
            .iter()
            .collect();
        let signature: [u8; 3309] = self
            .key
            .expanded_key()
            .sign_deterministic(&message, CONTEXT)
            .unwrap()
            .encode()
            .into();
        self.registry.attest(
            &self.scanner,
            &subject,
            &report,
            &verdict,
            &ledger,
            &BytesN::from_array(&self.env, &signature),
        );
    }

    fn pass(&self, ledgers: u32) {
        self.env
            .ledger()
            .with_mut(|li| li.sequence_number += ledgers);
    }

    fn deposit(&self, amount: i128) -> Result<(), Error> {
        flat(
            self.pool
                .try_deposit(&self.user, &self.code, &self.issuer, &amount),
        )
    }

    fn borrow(&self, amount: i128) -> Result<(), Error> {
        flat(
            self.pool
                .try_borrow(&self.user, &self.code, &self.issuer, &amount),
        )
    }

    fn position(&self) -> Position {
        self.pool.position(&self.user, &self.code, &self.issuer)
    }
}

type Tried =
    Result<Result<(), soroban_sdk::ConversionError>, Result<Error, soroban_sdk::InvokeError>>;

fn flat(r: Tried) -> Result<(), Error> {
    match r {
        Ok(ok) => {
            ok.unwrap();
            Ok(())
        }
        Err(e) => Err(e.expect("a pool error, not a trap")),
    }
}

#[test]
fn safe_collateral_can_be_deposited_and_borrowed_against() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    assert_eq!(s.deposit(1_000), Ok(()));
    assert_eq!(s.borrow(500), Ok(()));
    assert_eq!(
        s.position(),
        Position {
            collateral: 1_000,
            debt: 500
        }
    );
    assert_eq!(s.collateral.balance(&s.pool.address), 1_000);
    assert_eq!(s.loan.balance(&s.user), 500);
}

#[test]
fn exposed_collateral_is_refused_and_nothing_moves() {
    let s = setup();
    s.attest(EXPOSED);
    assert_eq!(s.deposit(1_000), Err(Error::CollateralExposed));
    assert_eq!(s.collateral.balance(&s.user), 1_000);
    assert_eq!(s.position(), Position::default());
}

#[test]
fn unknown_collateral_is_refused() {
    let s = setup();
    // Never scanned.
    assert_eq!(s.deposit(1), Err(Error::CollateralUnknown));
    // Scanned, but the scanner could not decide.
    s.attest(UNKNOWN);
    assert_eq!(s.deposit(1), Err(Error::CollateralUnknown));
}

#[test]
fn a_stale_safe_verdict_is_refused() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    s.pass(MAX_AGE);
    assert_eq!(s.deposit(1), Ok(()));
    s.pass(1);
    assert_eq!(s.deposit(1), Err(Error::CollateralUnknown));
}

#[test]
fn a_verdict_that_turns_stops_borrowing_but_never_traps_funds() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    s.deposit(1_000).unwrap();
    s.borrow(100).unwrap();

    s.pass(1);
    s.attest(EXPOSED);
    assert_eq!(s.borrow(1), Err(Error::CollateralExposed));
    s.pool.repay(&s.user, &s.code, &s.issuer, &100);
    s.pool.withdraw(&s.user, &s.code, &s.issuer, &1_000);
    assert_eq!(s.collateral.balance(&s.user), 1_000);
    assert_eq!(s.position(), Position::default());
}

#[test]
fn loans_stay_covered() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    s.deposit(1_000).unwrap();
    assert_eq!(s.borrow(501), Err(Error::Undercollateralized));
    s.borrow(400).unwrap();
    assert_eq!(s.borrow(101), Err(Error::Undercollateralized));

    let withdraw = |n: i128| flat(s.pool.try_withdraw(&s.user, &s.code, &s.issuer, &n));
    assert_eq!(withdraw(201), Err(Error::Undercollateralized));
    assert_eq!(withdraw(1_001), Err(Error::Undercollateralized));
    assert_eq!(withdraw(200), Ok(()));
    assert_eq!(
        flat(s.pool.try_repay(&s.user, &s.code, &s.issuer, &401)),
        Err(Error::RepayTooMuch)
    );
}

#[test]
fn a_verdict_for_one_issuer_does_not_cover_another() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    // Same code "aaa", different issuer.
    let copycat = s
        .env
        .register_stellar_asset_contract_v2(Address::generate(&s.env));
    let res = s
        .pool
        .try_deposit(&s.user, &s.code, &copycat.issuer().address(), &1);
    assert_eq!(flat(res), Err(Error::CollateralUnknown));
}

#[test]
fn bad_input_is_refused() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    assert_eq!(s.deposit(0), Err(Error::InvalidAmount));
    assert_eq!(s.deposit(-5), Err(Error::InvalidAmount));
    for code in ["", "abcdefghijklm", "a:b", "a b"] {
        let code = String::from_str(&s.env, code);
        assert_eq!(
            s.pool.try_verdict(&code, &s.issuer),
            Err(Ok(Error::InvalidAsset))
        );
    }
    // An issuer is always an account, never a contract.
    assert_eq!(
        s.pool.try_verdict(&s.code, &s.pool.address),
        Err(Ok(Error::InvalidAsset))
    );
}

#[test]
#[should_panic(expected = "Unauthorized")]
fn nobody_can_withdraw_for_someone_else() {
    let s = setup();
    s.attest(VERDICT_SAFE);
    s.deposit(1_000).unwrap();
    s.env.set_auths(&[]);
    s.pool.withdraw(&s.user, &s.code, &s.issuer, &1_000);
}

/// Real testnet assets, one per code length: the derived token must be the
/// address the network uses (from results/testnet).
#[test]
fn derives_the_same_token_address_as_the_network() {
    let s = setup();
    let id = s
        .env
        .crypto()
        .sha256(&Bytes::from_slice(
            &s.env,
            b"Test SDF Network ; September 2015",
        ))
        .to_array();
    s.env.ledger().with_mut(|li| li.network_id = id);
    for (code, issuer, token) in [
        (
            "USDC",
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
            "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
        ),
        (
            "TMGUSD",
            "GB7Z4UO5CKQ5I5C4VDJ5C5VUME32UINSRUGQ2MA3CQEXP7ZGTFFSCPGY",
            "CCWJCHDLXEIMXODO5JFZLRUM7AMA7EI2NBRBL44ROCL6WH44W22NM7HM",
        ),
    ] {
        assert_eq!(
            s.pool.token(
                &String::from_str(&s.env, code),
                &Address::from_str(&s.env, issuer)
            ),
            Address::from_str(&s.env, token)
        );
    }
}

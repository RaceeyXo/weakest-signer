//! Example consumer of the attestation registry: a small lending pool that
//! asks "could someone print this collateral?" before accepting it.
//!
//! It is a demonstration, not a product: one unit of any collateral is worth
//! one unit of the loan token, there is no interest, oracle or liquidation.
//! What it shows is where the check goes and what it must be bound to:
//!
//! - The caller names a classic asset (code and issuer). The pool derives both
//!   the token contract and the attested subject from those, so a verdict about
//!   one asset can never be used to bring in another token.
//! - `deposit` and `borrow` need a fresh SAFE verdict. UNKNOWN, including
//!   "never scanned" and "scanned too long ago", is refused.
//! - `repay` and `withdraw` never look at the verdict, so a verdict that
//!   changes or expires cannot trap anyone's funds.
#![no_std]

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    token::TokenClient, xdr::ToXdr, Address, Bytes, BytesN, Env, String,
};

pub const VERDICT_SAFE: u32 = 0;
pub const VERDICT_EXPOSED: u32 = 1;

/// A loan may be at most half of the collateral behind it.
const COLLATERAL_PER_DEBT: i128 = 2;

/// About 30 and 60 days at 5-second ledgers.
const TTL_THRESHOLD: u32 = 518_400;
const TTL_EXTEND_TO: u32 = 1_036_800;

/// The one registry function the pool needs.
#[contractclient(name = "RegistryClient")]
pub trait Registry {
    fn check(env: Env, scanner_id: BytesN<32>, subject: BytesN<32>, max_age_ledgers: u32) -> u32;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// The newest verdict says the asset's authority can be forged.
    CollateralExposed = 1,
    /// No verdict, a stale one, or one that could not be decided.
    CollateralUnknown = 2,
    InvalidAsset = 3,
    InvalidAmount = 4,
    Undercollateralized = 5,
    RepayTooMuch = 6,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub registry: Address,
    pub scanner_id: BytesN<32>,
    pub max_age_ledgers: u32,
    pub loan_token: Address,
}

#[contracttype]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Position {
    pub collateral: i128,
    pub debt: i128,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    /// (user, collateral token) -> position
    Position(Address, Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deposited {
    #[topic]
    pub user: Address,
    #[topic]
    pub token: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Borrowed {
    #[topic]
    pub user: Address,
    #[topic]
    pub token: Address,
    pub amount: i128,
}

#[contract]
pub struct DemoPool;

#[contractimpl]
impl DemoPool {
    /// The pool chooses whose verdicts it trusts and how old they may be.
    pub fn __constructor(
        env: Env,
        registry: Address,
        scanner_id: BytesN<32>,
        max_age_ledgers: u32,
        loan_token: Address,
    ) {
        env.storage().instance().set(
            &DataKey::Config,
            &Config {
                registry,
                scanner_id,
                max_age_ledgers,
                loan_token,
            },
        );
    }

    pub fn config(env: Env) -> Config {
        env.storage().instance().get(&DataKey::Config).unwrap()
    }

    /// The verdict the pool acts on: 0 safe, 1 exposed, 2 unknown.
    pub fn verdict(env: Env, code: String, issuer: Address) -> Result<u32, Error> {
        let asset = Asset::new(&env, &code, &issuer)?;
        Ok(Self::check(&env, &asset))
    }

    /// The Stellar Asset Contract address for a classic asset.
    pub fn token(env: Env, code: String, issuer: Address) -> Result<Address, Error> {
        Ok(Asset::new(&env, &code, &issuer)?.token)
    }

    pub fn position(
        env: Env,
        user: Address,
        code: String,
        issuer: Address,
    ) -> Result<Position, Error> {
        let asset = Asset::new(&env, &code, &issuer)?;
        Ok(load(&env, &user, &asset.token))
    }

    /// Takes collateral, only if nobody can forge their way to minting it.
    pub fn deposit(
        env: Env,
        user: Address,
        code: String,
        issuer: Address,
        amount: i128,
    ) -> Result<(), Error> {
        user.require_auth();
        positive(amount)?;
        let asset = Asset::new(&env, &code, &issuer)?;
        Self::require_safe(&env, &asset)?;

        let mut p = load(&env, &user, &asset.token);
        p.collateral += amount;
        store(&env, &user, &asset.token, &p);
        TokenClient::new(&env, &asset.token).transfer(
            &user,
            env.current_contract_address(),
            &amount,
        );
        Deposited {
            user,
            token: asset.token,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Lends against collateral. The verdict is checked again, because it may
    /// have changed since the deposit.
    pub fn borrow(
        env: Env,
        user: Address,
        code: String,
        issuer: Address,
        amount: i128,
    ) -> Result<(), Error> {
        user.require_auth();
        positive(amount)?;
        let asset = Asset::new(&env, &code, &issuer)?;
        Self::require_safe(&env, &asset)?;

        let mut p = load(&env, &user, &asset.token);
        p.debt += amount;
        healthy(&p)?;
        store(&env, &user, &asset.token, &p);
        TokenClient::new(&env, &Self::config(env.clone()).loan_token).transfer(
            &env.current_contract_address(),
            &user,
            &amount,
        );
        Borrowed {
            user,
            token: asset.token,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Not gated by the verdict.
    pub fn repay(
        env: Env,
        user: Address,
        code: String,
        issuer: Address,
        amount: i128,
    ) -> Result<(), Error> {
        user.require_auth();
        positive(amount)?;
        let asset = Asset::new(&env, &code, &issuer)?;
        let mut p = load(&env, &user, &asset.token);
        if amount > p.debt {
            return Err(Error::RepayTooMuch);
        }
        p.debt -= amount;
        store(&env, &user, &asset.token, &p);
        TokenClient::new(&env, &Self::config(env.clone()).loan_token).transfer(
            &user,
            env.current_contract_address(),
            &amount,
        );
        Ok(())
    }

    /// Not gated by the verdict.
    pub fn withdraw(
        env: Env,
        user: Address,
        code: String,
        issuer: Address,
        amount: i128,
    ) -> Result<(), Error> {
        user.require_auth();
        positive(amount)?;
        let asset = Asset::new(&env, &code, &issuer)?;
        let mut p = load(&env, &user, &asset.token);
        p.collateral -= amount;
        healthy(&p)?;
        store(&env, &user, &asset.token, &p);
        TokenClient::new(&env, &asset.token).transfer(
            &env.current_contract_address(),
            &user,
            &amount,
        );
        Ok(())
    }
}

impl DemoPool {
    fn check(env: &Env, asset: &Asset) -> u32 {
        let c = Self::config(env.clone());
        RegistryClient::new(env, &c.registry).check(
            &c.scanner_id,
            &asset.subject,
            &c.max_age_ledgers,
        )
    }

    fn require_safe(env: &Env, asset: &Asset) -> Result<(), Error> {
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        match Self::check(env, asset) {
            VERDICT_SAFE => Ok(()),
            VERDICT_EXPOSED => Err(Error::CollateralExposed),
            _ => Err(Error::CollateralUnknown),
        }
    }
}

/// A classic asset, with the two things derived from its code and issuer.
struct Asset {
    /// Its Stellar Asset Contract.
    token: Address,
    /// sha256("CODE:ISSUER"), the subject scanners sign.
    subject: BytesN<32>,
}

impl Asset {
    fn new(env: &Env, code: &String, issuer: &Address) -> Result<Asset, Error> {
        let len = code.len() as usize;
        if len == 0 || len > 12 {
            return Err(Error::InvalidAsset);
        }
        let mut buf = [0u8; 12];
        code.copy_into_slice(&mut buf[..len]);
        if !buf[..len].iter().all(u8::is_ascii_alphanumeric) {
            return Err(Error::InvalidAsset);
        }

        // An account address as an ScVal in XDR is SCV_ADDRESS (4 bytes),
        // SC_ADDRESS_TYPE_ACCOUNT (4) and an AccountId (36). A contract
        // address has no key type and is 4 bytes shorter.
        let address = issuer.to_xdr(env);
        if address.len() != 44 {
            return Err(Error::InvalidAsset);
        }

        // Asset XDR: ASSET_TYPE_CREDIT_ALPHANUM4 or 12, zero-padded code, AccountId.
        let (kind, width) = if len <= 4 { (1u32, 4) } else { (2u32, 12) };
        let mut xdr = Bytes::from_slice(env, &kind.to_be_bytes());
        xdr.extend_from_slice(&buf[..width]);
        xdr.append(&address.slice(8..));

        let mut name = code.to_bytes();
        name.push_back(b':');
        name.append(&issuer.to_string().to_bytes());

        Ok(Asset {
            token: env.deployer().with_stellar_asset(xdr).deployed_address(),
            subject: env.crypto().sha256(&name).into(),
        })
    }
}

fn positive(amount: i128) -> Result<(), Error> {
    if amount > 0 {
        Ok(())
    } else {
        Err(Error::InvalidAmount)
    }
}

fn healthy(p: &Position) -> Result<(), Error> {
    if p.collateral >= 0 && p.debt <= p.collateral / COLLATERAL_PER_DEBT {
        Ok(())
    } else {
        Err(Error::Undercollateralized)
    }
}

fn load(env: &Env, user: &Address, token: &Address) -> Position {
    env.storage()
        .persistent()
        .get(&DataKey::Position(user.clone(), token.clone()))
        .unwrap_or_default()
}

fn store(env: &Env, user: &Address, token: &Address, p: &Position) {
    let key = DataKey::Position(user.clone(), token.clone());
    env.storage().persistent().set(&key, p);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
}

#[cfg(test)]
mod test;

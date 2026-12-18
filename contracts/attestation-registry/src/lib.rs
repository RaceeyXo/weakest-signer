//! Weakest Signer attestation registry.
//!
//! A scanner signs a verdict about one Stellar asset or contract with an
//! ML-DSA-65 key. Anyone can relay that signed verdict here: the contract
//! checks the post-quantum signature with the Protocol 30 host function
//! (CAP-0087) and stores the newest verdict per (scanner, subject).
//!
//! The relayer's own key authorises nothing. Trust comes only from the
//! ML-DSA signature, so a consumer (a lending pool, a wallet) chooses which
//! scanner ids it trusts and calls `check`.
//!
//! Signed message layout, version 1 (108 bytes, all integers big-endian):
//!
//! | bytes | field                                   |
//! |-------|-----------------------------------------|
//! | 4     | domain tag `WSv1`                       |
//! | 32    | subject hash = sha256(subject string)   |
//! | 32    | report hash = sha256(canonical report)  |
//! | 4     | verdict (0 safe, 1 exposed, 2 unknown)  |
//! | 4     | ledger the scan was taken at            |
//! | 32    | network id = sha256(network passphrase) |
//!
//! The FIPS 204 context string is `weakest-signer`.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Bytes, BytesN, Env,
};

pub const DOMAIN_TAG: &[u8; 4] = b"WSv1";
pub const CONTEXT: &[u8] = b"weakest-signer";
pub const MESSAGE_LEN: u32 = 108;

pub const VERDICT_SAFE: u32 = 0;
pub const VERDICT_EXPOSED: u32 = 1;
pub const VERDICT_UNKNOWN: u32 = 2;

/// About 30 days at 5-second ledgers.
const TTL_THRESHOLD: u32 = 518_400;
const TTL_EXTEND_TO: u32 = 1_036_800;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    UnknownScanner = 1,
    InvalidVerdict = 2,
    ScanFromFuture = 3,
    NotNewer = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    pub verdict: u32,
    pub report_hash: BytesN<32>,
    pub scanned_ledger: u32,
    pub recorded_ledger: u32,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    /// scanner id -> ML-DSA-65 public key
    Scanner(BytesN<32>),
    /// (scanner id, subject hash) -> newest attestation
    Latest(BytesN<32>, BytesN<32>),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScannerRegistered {
    #[topic]
    pub scanner_id: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attested {
    #[topic]
    pub scanner_id: BytesN<32>,
    #[topic]
    pub subject: BytesN<32>,
    pub verdict: u32,
    pub report_hash: BytesN<32>,
    pub scanned_ledger: u32,
}

#[contract]
pub struct AttestationRegistry;

#[contractimpl]
impl AttestationRegistry {
    /// Registers an ML-DSA-65 public key and returns its id, sha256(public key).
    /// Anyone may register; registering the same key twice is a no-op.
    pub fn register_scanner(env: Env, public_key: BytesN<1952>) -> BytesN<32> {
        let id: BytesN<32> = env.crypto().sha256(&public_key.clone().into()).into();
        let key = DataKey::Scanner(id.clone());
        if !env.storage().persistent().has(&key) {
            env.storage().persistent().set(&key, &public_key);
            ScannerRegistered {
                scanner_id: id.clone(),
            }
            .publish(&env);
        }
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        id
    }

    pub fn scanner_key(env: Env, scanner_id: BytesN<32>) -> Option<BytesN<1952>> {
        env.storage()
            .persistent()
            .get(&DataKey::Scanner(scanner_id))
    }

    /// Records a signed verdict. Traps if the ML-DSA signature does not verify;
    /// the host function aborts the call rather than returning false.
    pub fn attest(
        env: Env,
        scanner_id: BytesN<32>,
        subject: BytesN<32>,
        report_hash: BytesN<32>,
        verdict: u32,
        scanned_ledger: u32,
        signature: BytesN<3309>,
    ) -> Result<(), Error> {
        if verdict > VERDICT_UNKNOWN {
            return Err(Error::InvalidVerdict);
        }
        if scanned_ledger > env.ledger().sequence() {
            return Err(Error::ScanFromFuture);
        }

        let public_key: BytesN<1952> = env
            .storage()
            .persistent()
            .get(&DataKey::Scanner(scanner_id.clone()))
            .ok_or(Error::UnknownScanner)?;

        // An old signed report must not overwrite a newer one.
        let latest_key = DataKey::Latest(scanner_id.clone(), subject.clone());
        if let Some(prev) = env
            .storage()
            .persistent()
            .get::<_, Attestation>(&latest_key)
        {
            if scanned_ledger <= prev.scanned_ledger {
                return Err(Error::NotNewer);
            }
        }

        let message = Self::message(
            env.clone(),
            subject.clone(),
            report_hash.clone(),
            verdict,
            scanned_ledger,
        );
        env.crypto().ml_dsa_65_verify(
            &public_key,
            &message,
            &signature,
            &Bytes::from_slice(&env, CONTEXT),
        );

        let att = Attestation {
            verdict,
            report_hash: report_hash.clone(),
            scanned_ledger,
            recorded_ledger: env.ledger().sequence(),
        };
        env.storage().persistent().set(&latest_key, &att);
        env.storage()
            .persistent()
            .extend_ttl(&latest_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().extend_ttl(
            &DataKey::Scanner(scanner_id.clone()),
            TTL_THRESHOLD,
            TTL_EXTEND_TO,
        );

        Attested {
            scanner_id,
            subject,
            verdict,
            report_hash,
            scanned_ledger,
        }
        .publish(&env);
        Ok(())
    }

    pub fn latest(env: Env, scanner_id: BytesN<32>, subject: BytesN<32>) -> Option<Attestation> {
        env.storage()
            .persistent()
            .get(&DataKey::Latest(scanner_id, subject))
    }

    /// What an integrating contract calls before accepting an asset.
    /// Returns UNKNOWN when there is no verdict or it is older than
    /// `max_age_ledgers`.
    pub fn check(
        env: Env,
        scanner_id: BytesN<32>,
        subject: BytesN<32>,
        max_age_ledgers: u32,
    ) -> u32 {
        match Self::latest(env.clone(), scanner_id, subject) {
            None => VERDICT_UNKNOWN,
            Some(att) => {
                let age = env.ledger().sequence().saturating_sub(att.scanned_ledger);
                if age > max_age_ledgers {
                    VERDICT_UNKNOWN
                } else {
                    att.verdict
                }
            }
        }
    }

    /// The exact bytes a scanner must sign. Exposed so off-chain code can
    /// check its encoding against the contract.
    pub fn message(
        env: Env,
        subject: BytesN<32>,
        report_hash: BytesN<32>,
        verdict: u32,
        scanned_ledger: u32,
    ) -> Bytes {
        let mut m = Bytes::from_slice(&env, DOMAIN_TAG);
        m.append(&subject.into());
        m.append(&report_hash.into());
        m.extend_from_array(&verdict.to_be_bytes());
        m.extend_from_array(&scanned_ledger.to_be_bytes());
        m.append(&env.ledger().network_id().into());
        m
    }
}

#[cfg(test)]
mod test;

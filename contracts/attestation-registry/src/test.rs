//! The signature used here was made by the TypeScript scanner
//! (`scanner/scripts/gen-vector.ts`), so these tests also prove that the
//! scanner and the contract agree on every byte of the signed message.
extern crate std;

use super::*;
use soroban_sdk::{testutils::Ledger, BytesN, Env};

const VECTOR: &str = include_str!("../test_vectors/attest_v1.txt");

struct Vector {
    public_key: std::vec::Vec<u8>,
    subject: std::vec::Vec<u8>,
    report_hash: std::vec::Vec<u8>,
    verdict: u32,
    scanned_ledger: u32,
    network_id: std::vec::Vec<u8>,
    message: std::vec::Vec<u8>,
    signature: std::vec::Vec<u8>,
}

fn hex(s: &str) -> std::vec::Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector() -> Vector {
    let field = |name: &str| -> &str {
        VECTOR
            .lines()
            .find_map(|l| l.strip_prefix(&std::format!("{name}=")))
            .unwrap_or_else(|| panic!("missing {name} in vector"))
            .trim()
    };
    Vector {
        public_key: hex(field("public_key")),
        subject: hex(field("subject")),
        report_hash: hex(field("report_hash")),
        verdict: field("verdict").parse().unwrap(),
        scanned_ledger: field("scanned_ledger").parse().unwrap(),
        network_id: hex(field("network_id")),
        message: hex(field("message")),
        signature: hex(field("signature")),
    }
}

fn n<const N: usize>(env: &Env, v: &[u8]) -> BytesN<N> {
    BytesN::from_array(env, &v.try_into().unwrap())
}

struct Setup {
    env: Env,
    client: AttestationRegistryClient<'static>,
    v: Vector,
}

fn setup() -> Setup {
    let v = vector();
    let env = Env::default();
    env.ledger().with_mut(|li| {
        li.network_id = v.network_id.clone().try_into().unwrap();
        li.sequence_number = v.scanned_ledger + 10;
    });
    let id = env.register(AttestationRegistry, ());
    let client = AttestationRegistryClient::new(&env, &id);
    Setup { env, client, v }
}

fn attest(s: &Setup, scanner: &BytesN<32>, signature: &[u8]) {
    s.client.attest(
        scanner,
        &n(&s.env, &s.v.subject),
        &n(&s.env, &s.v.report_hash),
        &s.v.verdict,
        &s.v.scanned_ledger,
        &n(&s.env, signature),
    );
}

#[test]
fn message_matches_scanner_encoding() {
    let s = setup();
    let m = s.client.message(
        &n(&s.env, &s.v.subject),
        &n(&s.env, &s.v.report_hash),
        &s.v.verdict,
        &s.v.scanned_ledger,
    );
    assert_eq!(m.len(), MESSAGE_LEN);
    assert_eq!(m, Bytes::from_slice(&s.env, &s.v.message));
}

#[test]
fn records_a_valid_attestation() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    attest(&s, &scanner, &s.v.signature);

    let got = s.client.latest(&scanner, &n(&s.env, &s.v.subject)).unwrap();
    assert_eq!(got.verdict, s.v.verdict);
    assert_eq!(got.scanned_ledger, s.v.scanned_ledger);
    assert_eq!(
        s.client.check(&scanner, &n(&s.env, &s.v.subject), &100),
        s.v.verdict
    );
}

#[test]
fn stale_verdict_reads_as_unknown() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    attest(&s, &scanner, &s.v.signature);
    assert_eq!(
        s.client.check(&scanner, &n(&s.env, &s.v.subject), &5),
        VERDICT_UNKNOWN
    );
}

#[test]
fn no_verdict_reads_as_unknown() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    assert_eq!(
        s.client.check(&scanner, &n(&s.env, &s.v.subject), &100),
        VERDICT_UNKNOWN
    );
}

#[test]
#[should_panic]
fn rejects_a_tampered_signature() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    let mut sig = s.v.signature.clone();
    sig[100] ^= 0x01;
    attest(&s, &scanner, &sig);
}

#[test]
#[should_panic]
fn rejects_a_different_verdict_under_the_same_signature() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    s.client.attest(
        &scanner,
        &n(&s.env, &s.v.subject),
        &n(&s.env, &s.v.report_hash),
        &((s.v.verdict + 1) % 3),
        &s.v.scanned_ledger,
        &n(&s.env, &s.v.signature),
    );
}

#[test]
#[should_panic]
fn rejects_a_signature_from_another_network() {
    let s = setup();
    s.env.ledger().with_mut(|li| li.network_id = [9u8; 32]);
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    attest(&s, &scanner, &s.v.signature);
}

#[test]
fn rejects_replay_of_the_same_report() {
    let s = setup();
    let scanner = s.client.register_scanner(&n(&s.env, &s.v.public_key));
    attest(&s, &scanner, &s.v.signature);
    let res = s.client.try_attest(
        &scanner,
        &n(&s.env, &s.v.subject),
        &n(&s.env, &s.v.report_hash),
        &s.v.verdict,
        &s.v.scanned_ledger,
        &n(&s.env, &s.v.signature),
    );
    assert_eq!(res, Err(Ok(Error::NotNewer)));
}

#[test]
fn rejects_unregistered_scanner() {
    let s = setup();
    let res = s.client.try_attest(
        &BytesN::from_array(&s.env, &[1u8; 32]),
        &n(&s.env, &s.v.subject),
        &n(&s.env, &s.v.report_hash),
        &s.v.verdict,
        &s.v.scanned_ledger,
        &n(&s.env, &s.v.signature),
    );
    assert_eq!(res, Err(Ok(Error::UnknownScanner)));
}

#[test]
fn register_is_idempotent_and_returns_key_hash() {
    let s = setup();
    let pk = n::<1952>(&s.env, &s.v.public_key);
    let a = s.client.register_scanner(&pk);
    let b = s.client.register_scanner(&pk);
    assert_eq!(a, b);
    assert_eq!(s.client.scanner_key(&a), Some(pk));
}

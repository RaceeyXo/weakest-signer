//! Runs the exact bytecode deployed on mainnet in a local Soroban
//! environment, to check the rules the scanner's profiles rely on
//! (scanner/src/layerzero.ts). All keys here are test keys.
#![cfg(test)]
extern crate std;

use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{Address as _, IssuerFlags, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec, xdr, Address, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};
use std::{format, string::String, vec::Vec as StdVec};

macro_rules! wasm {
    ($hash:literal) => {
        include_bytes!(concat!("../wasm/", $hash, ".wasm")).as_slice()
    };
}

const USDT0_MANAGER: &[u8] =
    wasm!("82aebc69ff8398deaf4ce031bb7624af949ade992c4cbe890655735cda0d2cda");
const USDY_MANAGER: &[u8] =
    wasm!("1e5c228ae575c63b17e6988094079d3d595a9abfa76668039c99a989a0e2384a");
const ETHERFUSE_MANAGER: &[u8] =
    wasm!("fb3b52caecc69149fa8e7b5b7f031bbdf1feae5df01987eb1643cc58e896d323");
const ETHERFUSE_BRIDGE: &[u8] =
    wasm!("7978a6dbc1e776ec8e3e6c0feae9925435528a887a9795024d0aa176060ccd93");
const PYUSD_BRIDGE: &[u8] =
    wasm!("1ee6d3eafaf2b10699e884685960b23ef0e3f0095d6588a9e54a933ecb2e9781");
const USDT0_BRIDGE: &[u8] =
    wasm!("c1e1fce3259166b6bc17ff0085319bb7a312cb4d4ab1dded98e60ae32a43a7ca");
const USDY_BRIDGE: &[u8] =
    wasm!("b4c2c0592b7874202fdb88d2b5baa3972b4ee5be298eea3e37582d09af77c72e");
const ONESIG: &[u8] = wasm!("7f59b1e8865ffd1bfb3437707ac5b12d87a3a828827e200e3ac9418809195945");

/// A contract that accepts everything: stands in for the LayerZero endpoint, and holds tokens.
#[contract]
struct Stub;

#[contractimpl]
impl Stub {
    pub fn set_delegate(_env: Env, _oapp: Address, _delegate: Option<Address>) {}
}

fn call(e: &Env, id: &Address, f: &str, args: Vec<Val>) -> Result<Val, String> {
    match e.try_invoke_contract::<Val, soroban_sdk::Error>(id, &Symbol::new(e, f), args) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(x)) => Err(format!("{x:?}")),
        Err(x) => Err(format!("{x:?}")),
    }
}

/// The contract's own "you do not have this role" error.
fn refused_by_role(r: Result<Val, String>) -> bool {
    r.is_err_and(|e| e.contains("1086"))
}

// ---- SACManager ---------------------------------------------------------------

const ROLES: [(&str, &str); 5] = [
    ("mint", "MINTER_ROLE"),
    ("set_authorized", "BLACKLISTER_ROLE"),
    ("clawback", "CLAWBACK_ROLE"),
    ("set_admin", "ADMIN_MANAGER_ROLE"),
    ("upgrade", "UPGRADER_ROLE"),
];

fn args_for(e: &Env, f: &str, caller: &Address, target: &Address, hash: &BytesN<32>) -> Vec<Val> {
    match f {
        "mint" | "clawback" => (target.clone(), 5i128, caller.clone()).into_val(e),
        "set_authorized" => (target.clone(), true, caller.clone()).into_val(e),
        "set_admin" => (target.clone(), caller.clone()).into_val(e),
        _ => (hash.clone(), caller.clone()).into_val(e),
    }
}

fn manager_rules(wasm: &'static [u8]) {
    let e = Env::default();
    e.mock_all_auths();
    let hash = e.deployer().upload_contract_wasm(wasm);
    for (f, role_name) in ROLES {
        let [owner, x, helper, stranger] = core::array::from_fn(|_| Address::generate(&e));
        let asset = e.register_stellar_asset_contract_v2(owner.clone());
        asset.issuer().set_flag(IssuerFlags::RevocableFlag);
        asset.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
        let sac = StellarAssetClient::new(&e, &asset.address());
        let m = e.register(wasm, (asset.address(), owner.clone()));
        let target = e.register(Stub, ());
        sac.mint(&target, &100);
        sac.set_admin(&m);

        let role = Symbol::new(&e, role_name);
        let run = |who: &Address| call(&e, &m, f, args_for(&e, f, who, &target, &hash));
        let grant = |to: &Address, role: &Symbol, by: &Address| {
            let args = (to.clone(), role.clone(), by.clone()).into_val(&e);
            call(&e, &m, "grant_role", args)
        };

        // Without the role, nobody can call it, not even the owner.
        assert!(refused_by_role(run(&stranger)), "{f}");
        assert!(refused_by_role(run(&owner)), "{f}");
        // Every other role together is not enough.
        for (_, other) in ROLES.iter().filter(|(_, r)| *r != role_name) {
            grant(&x, &Symbol::new(&e, other), &owner).unwrap();
        }
        assert!(refused_by_role(run(&x)), "{f}");

        // A role is granted by the owner, or by a member of its admin role.
        assert!(refused_by_role(grant(&x, &role, &stranger)));
        let helpers = Symbol::new(&e, "HELPERS");
        grant(&helper, &helpers, &owner).unwrap();
        assert!(refused_by_role(grant(&x, &role, &helper)));
        call(
            &e,
            &m,
            "set_role_admin",
            (role.clone(), helpers).into_val(&e),
        )
        .unwrap();
        grant(&x, &role, &helper).unwrap();

        // Every one of these needs a signature.
        e.set_auths(&[]);
        assert!(run(&x).is_err());
        assert!(grant(&stranger, &role, &owner).is_err());
        assert!(call(
            &e,
            &m,
            "transfer_ownership",
            (stranger.clone(),).into_val(&e)
        )
        .is_err());
        let args = (role.clone(), Symbol::new(&e, "OTHER")).into_val(&e);
        assert!(call(&e, &m, "set_role_admin", args).is_err());

        e.mock_all_auths();
        run(&x).unwrap();

        // A pending owner becomes the owner by accepting, with its signature.
        if f != "upgrade" {
            let args = (helper.clone(), 100u32).into_val(&e);
            call(&e, &m, "begin_ownership_transfer", args).unwrap();
            e.set_auths(&[]);
            assert!(call(&e, &m, "accept_ownership", vec![&e]).is_err());
            e.mock_all_auths();
            call(&e, &m, "accept_ownership", vec![&e]).unwrap();
            let owner = call(&e, &m, "owner", vec![&e]).unwrap();
            assert_eq!(
                Option::<Address>::try_from_val(&e, &owner).unwrap(),
                Some(helper)
            );
        }
    }
}

#[test]
fn usdt0_manager() {
    manager_rules(USDT0_MANAGER);
}

#[test]
fn usdy_manager() {
    manager_rules(USDY_MANAGER);
}

#[test]
fn ustry_and_cetes_manager() {
    manager_rules(ETHERFUSE_MANAGER);
}

// ---- bridges --------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
enum OftType {
    LockUnlock,
    MintBurn(Address),
}

fn bridge_rules(wasm: &'static [u8]) {
    let e = Env::default();
    e.mock_all_auths();
    let hash = e.deployer().upload_contract_wasm(wasm);
    let [owner, x] = core::array::from_fn(|_| Address::generate(&e));
    let endpoint = e.register(Stub, ());
    let sac = e
        .register_stellar_asset_contract_v2(owner.clone())
        .address();
    let manager = e.register(USDY_MANAGER, (sac.clone(), owner.clone()));
    let b = e.register(
        wasm,
        (
            sac,
            6u32,
            OftType::MintBurn(manager),
            endpoint,
            owner.clone(),
        ),
    );

    let role = Symbol::new(&e, "UPGRADER_ROLE");
    let upgrade = || call(&e, &b, "upgrade", (hash.clone(), x.clone()).into_val(&e));
    let grant = |by: &Address| {
        call(
            &e,
            &b,
            "grant_role",
            (x.clone(), role.clone(), by.clone()).into_val(&e),
        )
    };
    assert!(refused_by_role(upgrade()));
    assert!(refused_by_role(grant(&x)));
    grant(&owner).unwrap();
    e.set_auths(&[]);
    assert!(upgrade().is_err());
    e.mock_all_auths();
    upgrade().unwrap();
}

#[test]
fn usdt0_bridge() {
    bridge_rules(USDT0_BRIDGE);
}

#[test]
fn usdy_bridge() {
    bridge_rules(USDY_BRIDGE);
}

#[test]
fn ustry_and_cetes_bridge() {
    bridge_rules(ETHERFUSE_BRIDGE);
}

#[test]
fn pyusd_bridge() {
    bridge_rules(PYUSD_BRIDGE);
}

// ---- OneSig -----------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
struct Call {
    args: Vec<Val>,
    func: Symbol,
    sub_invocations: Vec<Val>,
    to: Address,
}

#[contracttype]
#[derive(Clone)]
struct SignerExecutionProof {
    delegate: BytesN<32>,
    delegate_proof: BytesN<64>,
    expiry: u64,
    signature: BytesN<65>,
}

#[contracttype]
#[derive(Clone)]
enum Sender {
    Signer(SignerExecutionProof),
    Executor(BytesN<32>, BytesN<64>),
    Permissionless,
}

#[contracttype]
#[derive(Clone)]
struct AuthData {
    expiry: u64,
    merkle_root: BytesN<32>,
    proof: Vec<BytesN<32>>,
    sender: Sender,
    signatures: Vec<BytesN<65>>,
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn eth_address(k: &SigningKey) -> [u8; 20] {
    let point = k.verifying_key().to_encoded_point(false);
    keccak(&point.as_bytes()[1..])[12..].try_into().unwrap()
}

/// A number as a 32-byte big-endian word.
fn word(n: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

const SEED: [u8; 32] = [9; 32];

/// The EIP-712 digest OneSig signers sign for a tree of calls with this root.
fn digest(root: [u8; 32], expiry: u64) -> [u8; 32] {
    let domain = keccak(
        &[
            keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak(b"OneSig"),
            keccak(b"0.0.1"),
            word(1),
            word(0xdead),
        ]
        .concat(),
    );
    let message = keccak(
        &[
            keccak(b"SignMerkleRoot(bytes32 seed,bytes32 merkleRoot,uint256 expiry)"),
            SEED,
            root,
            word(expiry),
        ]
        .concat(),
    );
    keccak(&[&[0x19, 1][..], &domain, &message].concat())
}

/// USDT0's shape: a 3-of-5 OneSig owns the manager. The thief holds the keys
/// `stolen` (index 5 is not a signer) and signs a call that gives them
/// MINTER_ROLE. Returns whether they can then mint.
fn steal_mint(stolen: &[usize], executor_required: bool) -> bool {
    let e = Env::default();
    e.ledger().with_mut(|l| {
        l.sequence_number = 10;
        l.timestamp = 1000;
    });
    let keys: StdVec<SigningKey> = (1u8..=6)
        .map(|i| SigningKey::from_slice(&[i; 32]).unwrap())
        .collect();
    let mut signers = vec![&e];
    for k in &keys[..5] {
        signers.push_back(BytesN::from_array(&e, &eth_address(k)));
    }
    let seed = BytesN::from_array(&e, &SEED);
    let no_executors = Vec::<BytesN<32>>::new(&e);
    let onesig = e.register(
        ONESIG,
        (7u64, seed, signers, 3u32, no_executors, executor_required),
    );
    let sac = e
        .register_stellar_asset_contract_v2(Address::generate(&e))
        .address();
    let manager = e.register(USDT0_MANAGER, (sac.clone(), onesig.clone()));
    let thief = e.register(Stub, ());
    e.mock_all_auths();
    StellarAssetClient::new(&e, &sac).set_admin(&manager);
    e.set_auths(&[]);

    let grant = Call {
        to: manager.clone(),
        func: Symbol::new(&e, "grant_role"),
        args: (
            thief.clone(),
            Symbol::new(&e, "MINTER_ROLE"),
            onesig.clone(),
        )
            .into_val(&e),
        sub_invocations: Vec::new(&e),
    };
    let args: Vec<Val> = (vec![&e, grant],).into_val(&e);
    let execute = Call {
        to: onesig.clone(),
        func: Symbol::new(&e, "execute_transaction"),
        args: args.clone(),
        sub_invocations: Vec::new(&e),
    };
    // One call, so its leaf is the root of the tree.
    let root: BytesN<32> = e.invoke_contract(
        &onesig,
        &Symbol::new(&e, "encode_leaf"),
        (0u64, execute).into_val(&e),
    );

    let expiry = 5000;
    let digest = digest(root.to_array(), expiry);
    let mut thief_keys: StdVec<&SigningKey> = stolen.iter().map(|i| &keys[*i]).collect();
    thief_keys.sort_by_key(|k| eth_address(k)); // the contract wants signers in address order
    let mut signatures = vec![&e];
    for k in thief_keys {
        let (sig, recovery) = k.sign_prehash_recoverable(&digest).unwrap();
        let mut b = [0u8; 65];
        b[..64].copy_from_slice(&sig.to_bytes());
        b[64] = 27 + recovery.to_byte();
        signatures.push_back(BytesN::from_array(&e, &b));
    }
    let auth: Val = AuthData {
        expiry,
        merkle_root: root,
        proof: Vec::new(&e),
        sender: Sender::Permissionless,
        signatures,
    }
    .into_val(&e);

    let sc = |v: &Val| xdr::ScVal::try_from_val(&e, v).unwrap();
    let invocation = xdr::InvokeContractArgs {
        contract_address: (&onesig).try_into().unwrap(),
        function_name: "execute_transaction".try_into().unwrap(),
        args: args
            .iter()
            .map(|a| sc(&a))
            .collect::<StdVec<_>>()
            .try_into()
            .unwrap(),
    };
    e.set_auths(&[xdr::SorobanAuthorizationEntry {
        credentials: xdr::SorobanCredentials::Address(xdr::SorobanAddressCredentials {
            address: (&onesig).try_into().unwrap(),
            nonce: 1,
            signature_expiration_ledger: 100,
            signature: sc(&auth),
        }),
        root_invocation: xdr::SorobanAuthorizedInvocation {
            function: xdr::SorobanAuthorizedFunction::ContractFn(invocation),
            sub_invocations: Default::default(),
        },
    }]);
    let granted = call(&e, &onesig, "execute_transaction", args).is_ok();

    e.mock_all_auths(); // the thief signs its own mint
    let mint = (thief.clone(), 1_000_000i128, thief.clone()).into_val(&e);
    let minted = call(&e, &manager, "mint", mint).is_ok();
    assert_eq!(granted, minted);
    assert_eq!(
        TokenClient::new(&e, &sac).balance(&thief),
        if minted { 1_000_000 } else { 0 }
    );
    minted
}

#[test]
fn onesig_needs_three_different_signers() {
    assert!(steal_mint(&[0, 1, 2], false));
    assert!(steal_mint(&[1, 3, 4], false));
    assert!(!steal_mint(&[], false));
    assert!(!steal_mint(&[0, 1], false));
    assert!(!steal_mint(&[0, 0, 1], false)); // the same key twice
    assert!(!steal_mint(&[0, 1, 5], false)); // one key that is not a signer
}

#[test]
fn onesig_with_an_executor_needs_more_than_the_signers() {
    assert!(!steal_mint(&[0, 1, 2], true));
}

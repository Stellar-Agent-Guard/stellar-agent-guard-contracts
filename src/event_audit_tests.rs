//! Comprehensive event payload audit tests for every event emitted by the contract.
//! Asserts exact topic counts, topic symbols, and data payload shapes per SPEC §9.

use crate::emit_window_merge;
use crate::types::{
    AssetCap, DataKey, Error, PolicyConfig, ProtocolRule, ValidationOutcome, WindowState,
    MAX_AUTH_CONTEXTS,
};
use crate::window::{Ledger, WindowMergeKind};
use crate::{PolicyEngine, PolicyEngineClient};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::auth::{
    Context, ContractContext, ContractExecutable, CreateContractHostFnContext,
    CustomAccountInterface,
};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::xdr::{
    self, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limited, Limits,
    ScBytes, ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
};
use soroban_sdk::{
    contract, contractimpl, vec, Address, Bytes, BytesN, Env, FromVal, IntoVal, InvokeError,
    Symbol, Val,
};

const SIG_EXPIRATION_LEDGER: u32 = 6_000_000;

/// Read the `u64` value of a named data-map entry from an event already
/// validated to be a `ScVal::Map` payload (SPEC §9 event data shape).
fn map_u64_field(event: &xdr::ContractEvent, field: &str) -> u64 {
    let xdr::ContractEventBody::V0(v0) = &event.body;
    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("event data must be a Map");
    };
    let entry = map
        .0
        .iter()
        .find(|entry| {
            entry.key == ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from(field)).unwrap())
        })
        .unwrap_or_else(|| panic!("event data must carry `{field}`"));
    match &entry.val {
        ScVal::U64(v) => *v,
        other => panic!("event field `{field}` must be U64, got {other:?}"),
    }
}

fn map_i128_field(event: &xdr::ContractEvent, field: &str) -> i128 {
    let xdr::ContractEventBody::V0(v0) = &event.body;
    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("event data must be a Map");
    };
    let entry = map
        .0
        .iter()
        .find(|entry| {
            entry.key == ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from(field)).unwrap())
        })
        .unwrap_or_else(|| panic!("event data must carry `{field}`"));
    match &entry.val {
        ScVal::I128(v) => (i128::from(v.hi) << 64) | i128::from(v.lo),
        other => panic!("event field `{field}` must be I128, got {other:?}"),
    }
}

/// A `ScVal::Symbol` for an event's first topic (the `event_*` name that
/// `#[contractevent]` prepends, SPEC §9).
fn event_name(name: &str) -> ScVal {
    ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from(name)).unwrap())
}

#[contract]
pub struct MockAdmin;

// The module is a lint-clean event-shape audit: the mock admin's trait params
// are deliberately unused, and the monolithic audit test exceeds
// `too_many_lines` by design (one narrative walk over every event).

#[contractimpl]
impl CustomAccountInterface for MockAdmin {
    type Signature = ();
    type Error = crate::types::Error;

    #[allow(clippy::used_underscore_binding)] // trait-required params, deliberately unused
    fn __check_auth(
        _env: Env,
        _signature_payload: soroban_sdk::crypto::Hash<32>,
        _signatures: Self::Signature,
        _auth_contexts: soroban_sdk::Vec<Context>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct EventAuditHarness {
    env: Env,
    guard: Address,
    admin: Address,
    agent: SigningKey,
    guard_nonce: i64,
    admin_nonce: i64,
}

impl EventAuditHarness {
    fn new() -> Self {
        let env = Env::default();
        let agent = SigningKey::from_bytes(&[5u8; 32]);
        let admin = env.register(MockAdmin, ());
        let guard = env.register(PolicyEngine, ());

        env.mock_all_auths();
        let client = PolicyEngineClient::new(&env, &guard);
        let pk = agent.verifying_key().to_bytes();
        client.initialize(&admin, &BytesN::from_array(&env, &pk));

        EventAuditHarness {
            env,
            guard,
            admin,
            agent,
            guard_nonce: 1,
            admin_nonce: 1,
        }
    }

    fn invocation(
        &self,
        contract: &Address,
        fn_name: &str,
        args: std::vec::Vec<Val>,
    ) -> SorobanAuthorizedInvocation {
        let sc_args: std::vec::Vec<ScVal> = args
            .into_iter()
            .map(|v| xdr::ScVal::from_val(&self.env, &v))
            .collect();
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: xdr::ScAddress::from(contract),
                function_name: ScSymbol::try_from(fn_name.as_bytes().to_vec()).unwrap(),
                args: xdr::VecM::try_from(sc_args).unwrap(),
            }),
            sub_invocations: xdr::VecM::default(),
        }
    }

    fn heartbeat_invocation(&self) -> SorobanAuthorizedInvocation {
        self.invocation(&self.guard, "heartbeat", std::vec![])
    }

    fn payload(&self, nonce: i64, invocation: &SorobanAuthorizedInvocation) -> [u8; 32] {
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: xdr::Hash(self.env.ledger().network_id().to_array()),
            nonce,
            signature_expiration_ledger: SIG_EXPIRATION_LEDGER,
            invocation: invocation.clone(),
        });
        let mut buf: std::vec::Vec<u8> = std::vec::Vec::new();
        preimage
            .write_xdr(&mut Limited::new(&mut buf, Limits::none()))
            .unwrap();
        Sha256::digest(&buf).into()
    }

    fn guard_entry(&mut self, root: &SorobanAuthorizedInvocation) -> SorobanAuthorizationEntry {
        let nonce = self.guard_nonce;
        self.guard_nonce += 1;
        let payload = self.payload(nonce, root);
        let sig = self.agent.sign(&payload).to_bytes();
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: xdr::ScAddress::from(&self.guard),
                nonce,
                signature_expiration_ledger: SIG_EXPIRATION_LEDGER,
                signature: ScVal::Bytes(ScBytes::try_from(sig.to_vec()).unwrap()),
            }),
            root_invocation: root.clone(),
        }
    }

    fn admin_entry(&mut self, root: &SorobanAuthorizedInvocation) -> SorobanAuthorizationEntry {
        let nonce = self.admin_nonce;
        self.admin_nonce += 1;
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: xdr::ScAddress::from(&self.admin),
                nonce,
                signature_expiration_ledger: SIG_EXPIRATION_LEDGER,
                signature: ScVal::Void,
            }),
            root_invocation: root.clone(),
        }
    }

    fn enforce(&mut self, entry: SorobanAuthorizationEntry) {
        self.env.set_auths(&[entry]);
    }

    fn heartbeat(&mut self) {
        let root = self.heartbeat_invocation();
        let entry = self.guard_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).heartbeat();
    }

    fn freeze(&mut self) {
        let root = self.invocation(&self.guard, "freeze", std::vec![]);
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).freeze();
    }

    fn unfreeze(&mut self) {
        let root = self.invocation(&self.guard, "unfreeze", std::vec![]);
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).unfreeze();
    }

    fn set_policy(&mut self, cfg: &PolicyConfig) {
        let root = self.invocation(
            &self.guard,
            "set_policy",
            std::vec![cfg.clone().into_val(&self.env)],
        );
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).set_policy(cfg);
    }

    fn revoke_policy(&mut self) {
        let root = self.invocation(&self.guard, "revoke_policy", std::vec![]);
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).revoke_policy();
    }

    fn increase_window_cap(&mut self, new_cap: i128) {
        let root = self.invocation(
            &self.guard,
            "increase_window_cap",
            std::vec![new_cap.into_val(&self.env)],
        );
        let entry = self.admin_entry(&root);
        self.enforce(entry);
        PolicyEngineClient::new(&self.env, &self.guard).increase_window_cap(&new_cap);
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one narrative walk over every event shape
fn audit_event_payloads_and_topics() {
    let mut h = EventAuditHarness::new();

    // 1. Initialized event (emitted during new() via initialize)
    let all = h.env.events().all();
    let events = all.events();
    let init_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_initialized")).unwrap(),
                    ))
            }
        })
        .expect("event_initialized not found");

    let xdr::ContractEventBody::V0(init_v0) = &init_event.body;
    assert_eq!(
        init_v0.topics.len(),
        1,
        "event_initialized must have 1 topic"
    );
    // Data carries the admin plus the 4-byte prefix of the registered agent
    // key (SPEC §9), so setup is verifiable from telemetry alone. Soroban
    // stores map entries in canonical key order, so find by key rather than
    // indexing into declaration order.
    let expected_pubkey = h.agent.verifying_key().to_bytes();
    match &init_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(
                map.0.len(),
                2,
                "event_initialized carries by + agent_fingerprint"
            );
            let by_entry = map
                .0
                .iter()
                .find(|entry| {
                    entry.key
                        == ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("by")).unwrap())
                })
                .expect("event_initialized data must carry `by`");
            assert_eq!(
                by_entry.val,
                ScVal::Address(xdr::ScAddress::from(&h.admin)),
                "initialized.by must be the admin that initialized"
            );
            let fingerprint_entry = map
                .0
                .iter()
                .find(|entry| {
                    entry.key
                        == ScVal::Symbol(
                            ScSymbol::try_from(std::vec::Vec::from("agent_fingerprint")).unwrap(),
                        )
                })
                .expect("event_initialized data must carry `agent_fingerprint`");
            assert_eq!(
                fingerprint_entry.val,
                ScVal::Bytes(ScBytes::try_from(expected_pubkey[..4].to_vec()).unwrap()),
                "initialized.agent_fingerprint must be the first 4 bytes of the registered key"
            );
        }
        _ => panic!("event_initialized data must be a Map"),
    }

    // 2. Heartbeat event. A guarded heartbeat routes through __check_auth,
    // so a policy must be installed first — otherwise the decision path
    // blocks with `no_policy` and no heartbeat event is emitted.
    let heartbeat_policy = PolicyConfig {
        per_tx_cap: 0,
        window_secs: 60,
        window_cap: 0,
        assets: vec![&h.env],
        protocols: vec![&h.env],
        recipients: vec![&h.env],
        recipient_window_caps: vec![&h.env],
        blocked_recipients: vec![&h.env],
        asset_caps: vec![&h.env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    };
    h.set_policy(&heartbeat_policy);
    h.env.ledger().set_timestamp(2_000);
    h.heartbeat();

    let all = h.env.events().all();
    let events = all.events();
    let hb_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_heartbeat")).unwrap(),
                    ))
            }
        })
        .expect("event_heartbeat not found");

    let xdr::ContractEventBody::V0(hb_v0) = &hb_event.body;
    assert_eq!(hb_v0.topics.len(), 1, "event_heartbeat must have 1 topic");
    match &hb_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(map.0.len(), 2, "event_heartbeat carries at + expires_at");
            assert_eq!(
                map.0[0].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("at")).unwrap())
            );
            assert_eq!(
                map.0[1].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("expires_at")).unwrap())
            );
        }
        _ => panic!("event_heartbeat data must be a Map"),
    }

    // 3. Frozen event
    h.freeze();
    let all = h.env.events().all();
    let events = all.events();
    let frozen_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_frozen")).unwrap(),
                    ))
            }
        })
        .expect("event_frozen not found");

    let xdr::ContractEventBody::V0(frozen_v0) = &frozen_event.body;
    assert_eq!(frozen_v0.topics.len(), 1, "event_frozen must have 1 topic");
    match &frozen_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(map.0.len(), 1);
            assert_eq!(
                map.0[0].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("by")).unwrap())
            );
        }
        _ => panic!("event_frozen data must be a Map"),
    }

    // 4. Unfrozen event
    h.unfreeze();
    let all = h.env.events().all();
    let events = all.events();
    let unfrozen_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_unfrozen")).unwrap(),
                    ))
            }
        })
        .expect("event_unfrozen not found");

    let xdr::ContractEventBody::V0(unfrozen_v0) = &unfrozen_event.body;
    assert_eq!(
        unfrozen_v0.topics.len(),
        1,
        "event_unfrozen must have 1 topic"
    );
    match &unfrozen_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(map.0.len(), 2);
            assert_eq!(
                map.0[0].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("by")).unwrap())
            );
            assert_eq!(
                map.0[1].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("rearmed_dms")).unwrap())
            );
            assert!(
                matches!(map.0[1].val, ScVal::Bool(_)),
                "event_unfrozen rearmed_dms must be a Bool"
            );
        }
        _ => panic!("event_unfrozen data must be a Map"),
    }

    // 5. PolicySet event
    let dummy_policy = PolicyConfig {
        per_tx_cap: 100,
        window_secs: 60,
        window_cap: 500,
        assets: vec![&h.env],
        protocols: vec![&h.env],
        recipients: vec![&h.env],
        recipient_window_caps: vec![&h.env],
        blocked_recipients: vec![&h.env],
        asset_caps: vec![&h.env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    };
    h.set_policy(&dummy_policy);
    let all = h.env.events().all();
    let events = all.events();
    let ps_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_policy_set")).unwrap(),
                    ))
            }
        })
        .expect("event_policy_set not found");

    let xdr::ContractEventBody::V0(ps_v0) = &ps_event.body;
    assert_eq!(ps_v0.topics.len(), 1, "event_policy_set must have 1 topic");
    match &ps_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(
                map.0.len(),
                2,
                "event_policy_set must carry by + revision (issue #38)"
            );
            assert_eq!(
                map.0[0].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("by")).unwrap())
            );
            assert_eq!(
                map.0[1].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("revision")).unwrap())
            );
        }
        _ => panic!("event_policy_set data must be a Map"),
    }
    assert_eq!(
        map_u64_field(ps_event, "revision"),
        2,
        "set_policy stamps the incremented revision (heartbeat policy was 1) (issue #38)"
    );

    // 6. PolicyRevoked event
    h.revoke_policy();
    let all = h.env.events().all();
    let events = all.events();
    let revoked_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first()
                    == Some(&ScVal::Symbol(
                        ScSymbol::try_from(std::vec::Vec::from("event_policy_revoked")).unwrap(),
                    ))
            }
        })
        .expect("event_policy_revoked not found");

    let xdr::ContractEventBody::V0(revoked_v0) = &revoked_event.body;
    assert_eq!(
        revoked_v0.topics.len(),
        1,
        "event_policy_revoked must have 1 topic"
    );
    match &revoked_v0.data {
        ScVal::Map(Some(map)) => {
            assert_eq!(
                map.0.len(),
                2,
                "event_policy_revoked must carry by + revision (issue #38)"
            );
            assert_eq!(
                map.0[0].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("by")).unwrap())
            );
            assert_eq!(
                map.0[1].key,
                ScVal::Symbol(ScSymbol::try_from(std::vec::Vec::from("revision")).unwrap())
            );
        }
        _ => panic!("event_policy_revoked data must be a Map"),
    }
    assert_eq!(
        map_u64_field(revoked_event, "revision"),
        3,
        "revoke_policy increments the counter (issue #38)"
    );
}

/// Issue #38 acceptance: the revision counter advances set → revoke → set,
/// and every `auth_checked` event stamps the revision in force at decision
/// time — including the default-deny path after a revoke, where no policy
/// exists but the rejection must still be attributable to a generation.
#[test]
#[allow(clippy::similar_names)] // ps_event/ps2_event, auth_event/auth2_event are the point
fn policy_revision_sequence_is_incremental_and_stamped_on_auth_events() {
    let mut h = EventAuditHarness::new();
    let cfg = PolicyConfig {
        per_tx_cap: 100,
        window_secs: 60,
        window_cap: 500,
        assets: vec![&h.env],
        protocols: vec![&h.env],
        recipients: vec![&h.env],
        recipient_window_caps: vec![&h.env],
        blocked_recipients: vec![&h.env],
        asset_caps: vec![&h.env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    };

    // set → heartbeat → revoke → set → heartbeat: the counter must march
    // 1, 2, 3 with no gaps or resets, so each generation is a unique,
    // monotone join key, and a guarded decision under each generation stamps
    // that generation's revision on its `auth_checked` event.
    // `env.events().all()` holds only the most recent top-level invocation's
    // events, so each step is asserted against the snapshot taken right
    // after it.
    h.set_policy(&cfg);
    let all = h.env.events().all();
    let events = all.events();
    let ps_event = events
        .iter()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&event_name("event_policy_set"))))
        .expect("event_policy_set not found");
    assert_eq!(
        map_u64_field(ps_event, "revision"),
        1,
        "first set_policy stamps revision 1"
    );

    h.heartbeat(); // authorized under generation 1
    let all = h.env.events().all();
    let events = all.events();
    let auth_event = events
        .iter()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&event_name("event_auth_checked"))))
        .expect("event_auth_checked not found");
    assert_eq!(
        map_u64_field(auth_event, "revision"),
        1,
        "auth_checked under the first policy stamps revision 1"
    );

    h.revoke_policy();
    let all = h.env.events().all();
    let events = all.events();
    let pr_event = events
        .iter()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&event_name("event_policy_revoked"))))
        .expect("event_policy_revoked not found");
    assert_eq!(
        map_u64_field(pr_event, "revision"),
        2,
        "revoke_policy increments to 2"
    );

    h.set_policy(&cfg);
    let all = h.env.events().all();
    let events = all.events();
    let ps2_event = events
        .iter()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&event_name("event_policy_set"))))
        .expect("event_policy_set not found");
    assert_eq!(
        map_u64_field(ps2_event, "revision"),
        3,
        "second set_policy increments to 3 (no reset after revoke)"
    );

    h.heartbeat(); // authorized under generation 3
    let all = h.env.events().all();
    let events = all.events();
    let auth2_event = events
        .iter()
        .find(|e| matches!(&e.body, xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&event_name("event_auth_checked"))))
        .expect("event_auth_checked not found");
    assert_eq!(
        map_u64_field(auth2_event, "revision"),
        3,
        "auth_checked after re-install stamps revision 3 — the join key distinguishes generations"
    );

    // status() must agree with the event stamp for the current generation.
    assert_eq!(
        PolicyEngineClient::new(&h.env, &h.guard)
            .status()
            .policy_revision,
        3
    );
}

#[test]
fn window_merge_event_emits_once_at_the_entry_bound() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let mut ledger = Ledger::empty(&env);
    for ts in 0..u64::from(crate::types::MAX_WINDOW_ENTRIES) {
        ledger.admit(ts, 1);
    }
    assert!(
        ledger.merges.is_empty(),
        "no merge or event below the bound"
    );
    assert_eq!(env.events().all().events(), []);

    ledger.admit(u64::from(crate::types::MAX_WINDOW_ENTRIES), 1);
    assert_eq!(ledger.merges.len(), 1);
    let merge = ledger.merges.pop().expect("one merge metadata record");
    assert_eq!(merge.kind, WindowMergeKind::GlobalSpend);
    assert_eq!(merge.merged_ts, 1);
    assert_eq!(merge.merged_value, 2);
    let contract = env.register(MockAdmin, ());
    env.as_contract(&contract, || emit_window_merge(&env, merge));

    let all_events = env.events().all();
    let events = all_events.events();
    assert_eq!(events.len(), 1);
    let event = events.first().unwrap();
    assert!(matches!(
        &event.body,
        xdr::ContractEventBody::V0(v0)
            if v0.topics.first() == Some(&event_name("event_window_merged"))
    ));
    assert_eq!(map_u64_field(event, "merged_ts"), 1);
    assert_eq!(map_i128_field(event, "merged_value"), 2);
}

/// Issue #349: `increase_window_cap` emits `event_window_cap_increased` with
/// 1 topic and a 4-field data map (`by`, `old_cap`, `new_cap`, `revision`).
#[test]
fn window_cap_increased_event_carries_caps_and_revision() {
    let mut h = EventAuditHarness::new();
    let cfg = PolicyConfig {
        per_tx_cap: 100,
        window_secs: 60,
        window_cap: 500,
        assets: vec![&h.env],
        protocols: vec![&h.env],
        recipients: vec![&h.env],
        recipient_window_caps: vec![&h.env],
        blocked_recipients: vec![&h.env],
        asset_caps: vec![&h.env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    };
    h.set_policy(&cfg);
    h.increase_window_cap(750);

    let all = h.env.events().all();
    let events = all.events();
    let cap_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first() == Some(&event_name("event_window_cap_increased"))
            }
        })
        .expect("event_window_cap_increased not found");

    let xdr::ContractEventBody::V0(cap_v0) = &cap_event.body;
    assert_eq!(
        cap_v0.topics.len(),
        1,
        "event_window_cap_increased must carry exactly 1 topic"
    );
    let ScVal::Map(Some(map)) = &cap_v0.data else {
        panic!("event_window_cap_increased data must be a Map");
    };
    assert_eq!(
        map.0.len(),
        4,
        "event_window_cap_increased must carry by, old_cap, new_cap, and revision"
    );
    assert_eq!(map.0[0].key, event_name("by"));
    assert_eq!(map.0[1].key, event_name("new_cap"));
    assert_eq!(map.0[2].key, event_name("old_cap"));
    assert_eq!(map.0[3].key, event_name("revision"));
    assert_eq!(map_i128_field(cap_event, "old_cap"), 500);
    assert_eq!(map_i128_field(cap_event, "new_cap"), 750);
    assert_eq!(map_u64_field(cap_event, "revision"), 2);
}

/// Every event named `name` in the current invocation's log (SPEC §9 topic 0).
fn events_named(env: &Env, name: &str) -> std::vec::Vec<xdr::ContractEvent> {
    let want = event_name(name);
    env.events()
        .all()
        .events()
        .iter()
        .filter(|e| {
            matches!(
                &e.body,
                xdr::ContractEventBody::V0(v0) if v0.topics.first() == Some(&want)
            )
        })
        .cloned()
        .collect()
}

/// Issue #351 decision: an empty `recipients` list with `allow_any_recipient`
/// false is **accepted** (the paused watch-only baseline is this exact shape),
/// and `set_policy` makes the inert state loud with one dedicated
/// `event_policy_no_recipient` carrying `by` + `revision`. The escape
/// hatch and the symmetric empty-`assets` case are not flagged.
#[test]
fn inert_recipient_policy_emits_one_warning_event() {
    let mut h = EventAuditHarness::new();
    let inert = PolicyConfig {
        per_tx_cap: 0,
        window_secs: 86_400,
        window_cap: 0,
        assets: vec![&h.env],
        protocols: vec![&h.env],
        recipients: vec![&h.env],
        recipient_window_caps: vec![&h.env],
        blocked_recipients: vec![&h.env],
        asset_caps: vec![&h.env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    };

    // 1. Empty allowlist, hatch off: accepted, and the warning is emitted.
    h.set_policy(&inert);
    let warnings = events_named(&h.env, "event_policy_no_recipient");
    assert_eq!(
        warnings.len(),
        1,
        "installing an inert-recipient policy must emit exactly one warning"
    );
    let event = &warnings[0];
    let xdr::ContractEventBody::V0(v0) = &event.body;
    assert_eq!(
        v0.topics.len(),
        1,
        "event_policy_no_recipient must carry exactly 1 topic"
    );
    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("event_policy_no_recipient data must be a Map");
    };
    assert_eq!(map.0.len(), 2, "the warning carries by + revision");
    assert_eq!(map.0[0].key, event_name("by"));
    assert_eq!(map.0[1].key, event_name("revision"));
    assert_eq!(
        map_u64_field(event, "revision"),
        1,
        "the warning joins to the generation set_policy produced"
    );

    // 2. Empty allowlist with the escape hatch on: recipients are not required,
    //    so the policy is not inert and nothing is warned about.
    let mut hatch = inert.clone();
    hatch.allow_any_recipient = true;
    h.set_policy(&hatch);
    assert!(
        events_named(&h.env, "event_policy_no_recipient").is_empty(),
        "allow_any_recipient admits any destination; no warning is warranted"
    );

    // 3. Symmetric scenario: empty `assets` is inert for SAC transfers too
    //    (every transfer classifies as UnknownContract), but it is a different
    //    documented shape (SPEC §8) and is deliberately not flagged here.
    let mut no_assets = inert.clone();
    no_assets.assets = vec![&h.env];
    no_assets.recipients = vec![&h.env, Address::generate(&h.env)];
    h.set_policy(&no_assets);
    assert!(
        events_named(&h.env, "event_policy_no_recipient").is_empty(),
        "empty assets is the symmetric inert case, not the no-recipient warning"
    );
}

fn empty_policy(env: &Env) -> PolicyConfig {
    PolicyConfig {
        per_tx_cap: 0,
        window_secs: 86_400,
        window_cap: 0,
        assets: vec![env],
        protocols: vec![env],
        recipients: vec![env],
        recipient_window_caps: vec![env],
        blocked_recipients: vec![env],
        asset_caps: vec![env],
        allow_any_recipient: false,
        active_from: 0,
        active_until: 0,
        paused: false,
        dms_grace_secs: 0,
        protocol_calls_per_window: 0,
    }
}

fn transfer_ctx(
    env: &Env,
    guard: &Address,
    asset: &Address,
    to: &Address,
    amount: i128,
) -> Context {
    let args: soroban_sdk::Vec<Val> = vec![
        env,
        guard.clone().into_val(env),
        to.clone().into_val(env),
        amount.into_val(env),
    ];
    Context::Contract(ContractContext {
        contract: asset.clone(),
        fn_name: Symbol::new(env, "transfer"),
        args,
    })
}

fn contract_ctx(env: &Env, contract: &Address, fn_name: &str) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, fn_name),
        args: soroban_sdk::Vec::new(env),
    })
}

fn invoke_direct_check_auth(
    env: &Env,
    guard: &Address,
    agent: &SigningKey,
    contexts: soroban_sdk::Vec<Context>,
    tag: &[u8],
) -> Result<(), Error> {
    let payload = env.crypto().sha256(&Bytes::from_slice(env, tag));
    let sig_bytes = agent.sign(&payload.to_array()).to_bytes();
    let signature = BytesN::from_array(env, &sig_bytes);
    env.as_contract(guard, || {
        <PolicyEngine as CustomAccountInterface>::__check_auth(
            env.clone(),
            payload,
            signature,
            contexts,
        )
    })
}

struct ExpectedAuthEvent<'a> {
    outcome: &'a str,
    reason: &'a str,
    contract: Option<&'a Address>,
    fn_name: Option<&'a str>,
    context_index: u32,
    revision: u64,
}

fn exp<'a>(
    outcome: &'a str,
    reason: &'a str,
    contract: Option<&'a Address>,
    fn_name: Option<&'a str>,
    context_index: u32,
    revision: u64,
) -> ExpectedAuthEvent<'a> {
    ExpectedAuthEvent {
        outcome,
        reason,
        contract,
        fn_name,
        context_index,
        revision,
    }
}

fn assert_auth_checked_shape(
    event: &xdr::ContractEvent,
    env: &Env,
    expected: &ExpectedAuthEvent<'_>,
) {
    let xdr::ContractEventBody::V0(v0) = &event.body;
    assert_eq!(
        v0.topics.len(),
        3,
        "event_auth_checked must have 3 topics: name, outcome, reason"
    );
    assert_eq!(v0.topics[0], event_name("event_auth_checked"));
    assert_eq!(v0.topics[1], event_name(expected.outcome));
    assert_eq!(v0.topics[2], event_name(expected.reason));

    let ScVal::Map(Some(map)) = &v0.data else {
        panic!("event_auth_checked data must be a Map");
    };
    assert_eq!(
        map.0.len(),
        4,
        "event_auth_checked data map must carry 4 fields in sorted key order"
    );
    assert_eq!(map.0[0].key, event_name("context_index"));
    assert_eq!(map.0[1].key, event_name("contract"));
    assert_eq!(map.0[2].key, event_name("fn_name"));
    assert_eq!(map.0[3].key, event_name("revision"));

    assert_eq!(map.0[0].val, ScVal::U32(expected.context_index));
    let want_contract = expected.contract.map_or(ScVal::Void, |addr| {
        let val: Val = addr.clone().into_val(env);
        ScVal::from_val(env, &val)
    });
    assert_eq!(map.0[1].val, want_contract);
    let want_fn = expected.fn_name.map_or(ScVal::Void, |name| {
        let val: Val = Symbol::new(env, name).into_val(env);
        ScVal::from_val(env, &val)
    });
    assert_eq!(map.0[2].val, want_fn);
    assert_eq!(map.0[3].val, ScVal::U64(expected.revision));
}

fn fixture_topics_for_symbol(
    fixture: &serde_json::Value,
    symbol: &str,
) -> [std::string::String; 3] {
    let outcomes = fixture["outcomes"].as_array().expect("outcomes array");
    let entry = outcomes
        .iter()
        .find(|item| item["symbol"] == symbol)
        .unwrap_or_else(|| panic!("vocabulary fixture missing `{symbol}`"));
    let topics = entry["topics"].as_array().expect("topics array");
    assert_eq!(topics.len(), 3);
    [
        topics[0].as_str().expect("topic 0").into(),
        topics[1].as_str().expect("topic 1").into(),
        topics[2].as_str().expect("topic 2").into(),
    ]
}

fn assert_single_auth_outcome(
    h: &EventAuditHarness,
    fixture: &serde_json::Value,
    context: Context,
    expected_err: Option<Error>,
    expected: &ExpectedAuthEvent<'_>,
    tag: &[u8],
) {
    let res = invoke_direct_check_auth(&h.env, &h.guard, &h.agent, vec![&h.env, context], tag);
    match expected_err {
        None => assert_eq!(res, Ok(())),
        Some(err) => assert_eq!(res, Err(err)),
    }
    let auth_events = events_named(&h.env, "event_auth_checked");
    assert_eq!(
        auth_events.len(),
        1,
        "expected one auth_checked event for `{}`",
        expected.reason
    );
    let lookup = if expected.outcome == "allowed" {
        "allowed"
    } else {
        expected.reason
    };
    let [topic0, topic1, topic2] = fixture_topics_for_symbol(fixture, lookup);
    assert_eq!(topic0, "event_auth_checked");
    assert_eq!(topic1, expected.outcome);
    assert_eq!(topic2, expected.reason);
    assert_auth_checked_shape(&auth_events[0], &h.env, expected);
}

/// Issue #577: mixed permitted and denied sub-invocations evaluate every
/// context independently in order, stamp `context_index` and `revision` on
/// each `event_auth_checked`, and never persist window state when any context fails.
#[test]
fn mixed_sub_invocation_batch_emits_independent_auth_events_without_persisting_window() {
    let mut h = EventAuditHarness::new();
    let asset = Address::generate(&h.env);
    let router = Address::generate(&h.env);
    let recv = Address::generate(&h.env);
    let denied_recv = Address::generate(&h.env);

    let mut cfg = empty_policy(&h.env);
    cfg.per_tx_cap = 50;
    cfg.window_cap = 100;
    cfg.assets = vec![&h.env, asset.clone()];
    cfg.recipients = vec![&h.env, recv.clone()];
    cfg.protocols = vec![
        &h.env,
        ProtocolRule {
            contract: router.clone(),
            fns: Some(vec![&h.env, Symbol::new(&h.env, "route_two")]),
            paused: false,
        },
    ];
    h.set_policy(&cfg);

    let contexts = vec![
        &h.env,
        contract_ctx(&h.env, &router, "route_two"),
        transfer_ctx(&h.env, &h.guard, &asset, &recv, 40),
        transfer_ctx(&h.env, &h.guard, &asset, &denied_recv, 10),
    ];
    let res = invoke_direct_check_auth(&h.env, &h.guard, &h.agent, contexts, b"sub-batch-1");
    assert_eq!(res, Err(Error::RecipientNotAllowed));

    let auth_events = events_named(&h.env, "event_auth_checked");
    assert_eq!(auth_events.len(), 3);
    assert_auth_checked_shape(
        &auth_events[0],
        &h.env,
        &exp("allowed", "ok", Some(&router), Some("route_two"), 0, 1),
    );
    assert_auth_checked_shape(
        &auth_events[1],
        &h.env,
        &exp("allowed", "ok", Some(&asset), Some("transfer"), 1, 1),
    );
    assert_auth_checked_shape(
        &auth_events[2],
        &h.env,
        &exp(
            "blocked",
            "recipient_not_allowed",
            Some(&asset),
            Some("transfer"),
            2,
            1,
        ),
    );

    let reverse_contexts = vec![
        &h.env,
        transfer_ctx(&h.env, &h.guard, &asset, &denied_recv, 10),
        transfer_ctx(&h.env, &h.guard, &asset, &recv, 40),
    ];
    let reverse_res =
        invoke_direct_check_auth(&h.env, &h.guard, &h.agent, reverse_contexts, b"sub-batch-2");
    assert_eq!(reverse_res, Err(Error::RecipientNotAllowed));
    let reverse_events = events_named(&h.env, "event_auth_checked");
    assert_eq!(reverse_events.len(), 2);
    assert_auth_checked_shape(
        &reverse_events[0],
        &h.env,
        &exp(
            "blocked",
            "recipient_not_allowed",
            Some(&asset),
            Some("transfer"),
            0,
            1,
        ),
    );
    assert_auth_checked_shape(
        &reverse_events[1],
        &h.env,
        &exp("allowed", "ok", Some(&asset), Some("transfer"), 1, 1),
    );

    let stored_window = h.env.as_contract(&h.guard, || {
        h.env
            .storage()
            .persistent()
            .get::<DataKey, WindowState>(&DataKey::Window)
    });
    assert_eq!(stored_window.map_or(0, |w| w.total), 0);
}

fn matrix_policy(
    env: &Env,
    asset: &Address,
    protocol: &Address,
    recv: &Address,
    blocked: &Address,
) -> PolicyConfig {
    let mut cfg = empty_policy(env);
    cfg.per_tx_cap = 50;
    cfg.window_cap = 60;
    cfg.assets = vec![env, asset.clone()];
    cfg.recipients = vec![env, recv.clone()];
    cfg.blocked_recipients = vec![env, blocked.clone()];
    cfg.protocols = vec![
        env,
        ProtocolRule {
            contract: protocol.clone(),
            fns: Some(vec![env, Symbol::new(env, "swap")]),
            paused: false,
        },
    ];
    cfg.protocol_calls_per_window = 1;
    cfg.dms_grace_secs = 60;
    cfg.active_from = 1_000;
    cfg.active_until = 2_000;
    cfg
}

fn assert_pre_init_and_no_policy(
    h: &EventAuditHarness,
    fixture: &serde_json::Value,
    asset: &Address,
    recv: &Address,
) {
    let uninit_env = Env::default();
    let uninit_guard = uninit_env.register(PolicyEngine, ());
    let uninit_key = SigningKey::from_bytes(&[9u8; 32]);
    let u_asset = Address::generate(&uninit_env);
    let u_recv = Address::generate(&uninit_env);
    let pre_init_ctx = transfer_ctx(&uninit_env, &uninit_guard, &u_asset, &u_recv, 10);
    assert_eq!(
        invoke_direct_check_auth(
            &uninit_env,
            &uninit_guard,
            &uninit_key,
            vec![&uninit_env, pre_init_ctx],
            b"pre-init",
        ),
        Err(Error::NotInitialized)
    );
    let pre_events = events_named(&uninit_env, "event_auth_checked");
    assert_eq!(pre_events.len(), 1);
    assert_auth_checked_shape(
        &pre_events[0],
        &uninit_env,
        &exp(
            "blocked",
            "not_initialized",
            Some(&u_asset),
            Some("transfer"),
            0,
            0,
        ),
    );

    assert_single_auth_outcome(
        h,
        fixture,
        transfer_ctx(&h.env, &h.guard, asset, recv, 10),
        Some(Error::NoPolicy),
        &exp("blocked", "no_policy", Some(asset), Some("transfer"), 0, 0),
        b"no-policy",
    );
}

fn assert_account_gates(
    h: &mut EventAuditHarness,
    fixture: &serde_json::Value,
    cfg: &PolicyConfig,
    asset: &Address,
    recv: &Address,
) {
    h.env.ledger().set_timestamp(1_000);
    h.set_policy(cfg); // revision 1

    h.freeze();
    assert_single_auth_outcome(
        h,
        fixture,
        transfer_ctx(&h.env, &h.guard, asset, recv, 10),
        Some(Error::AdminFrozen),
        &exp(
            "blocked",
            "admin_frozen",
            Some(asset),
            Some("transfer"),
            0,
            1,
        ),
        b"frozen",
    );
    h.unfreeze();

    h.env.ledger().set_timestamp(1_061);
    assert_single_auth_outcome(
        h,
        fixture,
        transfer_ctx(&h.env, &h.guard, asset, recv, 10),
        Some(Error::HeartbeatExpired),
        &exp(
            "blocked",
            "heartbeat_expired",
            Some(asset),
            Some("transfer"),
            0,
            1,
        ),
        b"dms",
    );
    h.env.ledger().set_timestamp(1_000);
    h.heartbeat();

    let mut paused_cfg = cfg.clone();
    paused_cfg.paused = true;
    h.set_policy(&paused_cfg);
    assert_single_auth_outcome(
        h,
        fixture,
        transfer_ctx(&h.env, &h.guard, asset, recv, 10),
        Some(Error::Paused),
        &exp("blocked", "paused", Some(asset), Some("transfer"), 0, 2),
        b"paused",
    );
    h.set_policy(cfg); // revision 3

    h.env.ledger().set_timestamp(999);
    assert_single_auth_outcome(
        h,
        fixture,
        transfer_ctx(&h.env, &h.guard, asset, recv, 10),
        Some(Error::OutsideActiveWindow),
        &exp(
            "blocked",
            "outside_active_window",
            Some(asset),
            Some("transfer"),
            0,
            3,
        ),
        b"outside-window",
    );
}

fn assert_self_and_transfer_events(
    h: &EventAuditHarness,
    fixture: &serde_json::Value,
    asset: &Address,
    recv: &Address,
    blocked: &Address,
    stranger: &Address,
) {
    let g = &h.guard;
    let t = Some("transfer");
    let cases = [
        (
            contract_ctx(&h.env, g, "heartbeat"),
            None,
            exp("allowed", "ok", Some(g), Some("heartbeat"), 0, 3),
            b"self-allow".as_slice(),
        ),
        (
            contract_ctx(&h.env, g, "set_policy"),
            Some(Error::SelfFunctionNotAllowed),
            exp(
                "blocked",
                "self_function_not_allowed",
                Some(g),
                Some("set_policy"),
                0,
                3,
            ),
            b"self-deny".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, recv, 40),
            None,
            exp("allowed", "ok", Some(asset), t, 0, 3),
            b"sac-allow".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, recv, 0),
            Some(Error::InvalidAmount),
            exp("blocked", "invalid_amount", Some(asset), t, 0, 3),
            b"invalid-amt".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, blocked, 10),
            Some(Error::RecipientBlocked),
            exp("blocked", "recipient_blocked", Some(asset), t, 0, 3),
            b"blocked-recv".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, stranger, 10),
            Some(Error::RecipientNotAllowed),
            exp("blocked", "recipient_not_allowed", Some(asset), t, 0, 3),
            b"unlisted-recv".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, recv, 51),
            Some(Error::PerTxCapExceeded),
            exp("blocked", "per_tx_cap_exceeded", Some(asset), t, 0, 3),
            b"per-tx".as_slice(),
        ),
        (
            transfer_ctx(&h.env, g, asset, recv, 25),
            Some(Error::WindowCapExceeded),
            exp("blocked", "window_cap_exceeded", Some(asset), t, 0, 3),
            b"window-cap".as_slice(),
        ),
    ];

    for (ctx, err, expected, tag) in cases {
        assert_single_auth_outcome(h, fixture, ctx, err, &expected, tag);
    }
}

fn assert_protocol_and_host_events(
    h: &EventAuditHarness,
    fixture: &serde_json::Value,
    asset: &Address,
    protocol: &Address,
    unknown: &Address,
) {
    let cases = [
        (
            contract_ctx(&h.env, protocol, "swap"),
            None,
            exp("allowed", "ok", Some(protocol), Some("swap"), 0, 3),
            b"proto-allow".as_slice(),
        ),
        (
            contract_ctx(&h.env, protocol, "swap"),
            Some(Error::ProtocolCallRateExceeded),
            exp(
                "blocked",
                "protocol_call_rate_exceeded",
                Some(protocol),
                Some("swap"),
                0,
                3,
            ),
            b"proto-rate".as_slice(),
        ),
        (
            contract_ctx(&h.env, protocol, "withdraw"),
            Some(Error::FunctionNotAllowed),
            exp(
                "blocked",
                "function_not_allowed",
                Some(protocol),
                Some("withdraw"),
                0,
                3,
            ),
            b"proto-fn".as_slice(),
        ),
        (
            contract_ctx(&h.env, asset, "approve"),
            Some(Error::AssetFnNotAllowed),
            exp(
                "blocked",
                "asset_fn_not_allowed",
                Some(asset),
                Some("approve"),
                0,
                3,
            ),
            b"asset-fn".as_slice(),
        ),
        (
            contract_ctx(&h.env, unknown, "ping"),
            Some(Error::UnknownContract),
            exp(
                "blocked",
                "unknown_contract",
                Some(unknown),
                Some("ping"),
                0,
                3,
            ),
            b"unknown-contract".as_slice(),
        ),
        (
            Context::CreateContractHostFn(CreateContractHostFnContext {
                executable: ContractExecutable::Wasm(BytesN::from_array(&h.env, &[0u8; 32])),
                salt: BytesN::from_array(&h.env, &[1u8; 32]),
            }),
            Some(Error::CreateContractNotAllowed),
            exp("blocked", "create_contract_not_allowed", None, None, 0, 3),
            b"create-contract".as_slice(),
        ),
    ];

    for (ctx, err, expected, tag) in cases {
        assert_single_auth_outcome(h, fixture, ctx, err, &expected, tag);
    }
}

/// Issue #578: event matrix pinning topic order and sorted `ScVal::Map`
/// diagnostic payload across allow paths and every reachable decision-table outcome.
#[test]
fn auth_checked_event_matrix_covers_every_decision_table_outcome() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/auth-checked-vocabulary.json"
    ))
    .expect("vocabulary fixture is valid JSON");

    let mut h = EventAuditHarness::new();
    let asset = Address::generate(&h.env);
    let protocol = Address::generate(&h.env);
    let unknown = Address::generate(&h.env);
    let recv = Address::generate(&h.env);
    let blocked = Address::generate(&h.env);
    let stranger = Address::generate(&h.env);
    let cfg = matrix_policy(&h.env, &asset, &protocol, &recv, &blocked);

    assert_pre_init_and_no_policy(&h, &fixture, &asset, &recv);
    assert_account_gates(&mut h, &fixture, &cfg, &asset, &recv);
    h.env.ledger().set_timestamp(1_050);
    assert_self_and_transfer_events(&h, &fixture, &asset, &recv, &blocked, &stranger);
    assert_protocol_and_host_events(&h, &fixture, &asset, &protocol, &unknown);

    // Paused AssetCap -> AssetNotAllowed (revision 4).
    let mut paused_asset_cfg = cfg;
    paused_asset_cfg.asset_caps = vec![
        &h.env,
        AssetCap {
            asset: asset.clone(),
            per_tx_cap: 0,
            paused: true,
        },
    ];
    h.set_policy(&paused_asset_cfg);
    assert_single_auth_outcome(
        &h,
        &fixture,
        transfer_ctx(&h.env, &h.guard, &asset, &recv, 10),
        Some(Error::AssetNotAllowed),
        &ExpectedAuthEvent {
            outcome: "blocked",
            reason: "asset_not_allowed",
            contract: Some(&asset),
            fn_name: Some("transfer"),
            context_index: 0,
            revision: 4,
        },
        b"asset-paused",
    );

    // Row 0: TooManyAuthContexts (> MAX_AUTH_CONTEXTS).
    let mut oversized = soroban_sdk::Vec::new(&h.env);
    for _ in 0..=MAX_AUTH_CONTEXTS {
        oversized.push_back(transfer_ctx(&h.env, &h.guard, &asset, &recv, 1));
    }
    assert_eq!(
        invoke_direct_check_auth(&h.env, &h.guard, &h.agent, oversized, b"too-many"),
        Err(Error::TooManyAuthContexts)
    );
    let batch_events = events_named(&h.env, "event_auth_checked");
    assert_eq!(batch_events.len(), 1);
    assert_auth_checked_shape(
        &batch_events[0],
        &h.env,
        &ExpectedAuthEvent {
            outcome: "blocked",
            reason: "too_many_auth_contexts",
            contract: Some(&asset),
            fn_name: Some("transfer"),
            context_index: 0,
            revision: 4,
        },
    );
}

/// Issue #579: malformed policy configuration (`set_policy`, `dry_run_set_policy`,
/// `validate_policy`, all-zero pubkey in `initialize` / `rotate_agent_key`)
/// never emits `event_auth_checked` or lifecycle events.
#[test]
fn malformed_policy_config_emits_no_auth_or_policy_events() {
    let mut h = EventAuditHarness::new();
    let client = PolicyEngineClient::new(&h.env, &h.guard);

    let mut bad_cfg = empty_policy(&h.env);
    bad_cfg.per_tx_cap = 200;
    bad_cfg.window_secs = 60;
    bad_cfg.window_cap = 100;

    assert!(matches!(
        client.dry_run_set_policy(&bad_cfg),
        ValidationOutcome::Invalid(_)
    ));
    assert!(h.env.events().all().events().is_empty());
    assert!(matches!(
        client.validate_policy(&bad_cfg),
        ValidationOutcome::Invalid(_)
    ));
    assert!(h.env.events().all().events().is_empty());

    let root = h.invocation(
        &h.guard,
        "set_policy",
        std::vec![bad_cfg.clone().into_val(&h.env)],
    );
    let entry = h.admin_entry(&root);
    h.enforce(entry);
    let set_err = client.try_set_policy(&bad_cfg);
    assert!(
        matches!(set_err, Err(Ok(err)) if Error::try_from(err) == Ok(Error::InvalidConfig)),
        "malformed policy must reject with InvalidConfig, got {set_err:?}"
    );
    assert!(
        h.env.events().all().events().is_empty(),
        "malformed policy rejection must emit zero events (neither auth_checked nor policy_set)"
    );

    let zero_key = BytesN::from_array(&h.env, &[0u8; 32]);
    let rot_root = h.invocation(
        &h.guard,
        "rotate_agent_key",
        std::vec![zero_key.clone().into_val(&h.env)],
    );
    let rot_entry = h.admin_entry(&rot_root);
    h.enforce(rot_entry);
    let rot_err = client.try_rotate_agent_key(&zero_key);
    assert!(
        matches!(rot_err, Err(Ok(err)) if Error::try_from(err) == Ok(Error::InvalidConfig)),
        "zero pubkey must reject with InvalidConfig, got {rot_err:?}"
    );
    assert!(h.env.events().all().events().is_empty());

    let fresh_guard = h.env.register(PolicyEngine, ());
    let fresh_client = PolicyEngineClient::new(&h.env, &fresh_guard);
    h.env.mock_all_auths();
    let init_err = fresh_client.try_initialize(&h.admin, &zero_key);
    assert!(
        matches!(init_err, Err(Ok(err)) if Error::try_from(err) == Ok(Error::InvalidConfig)),
        "zero pubkey at initialize must reject with InvalidConfig, got {init_err:?}"
    );
    assert!(h.env.events().all().events().is_empty());
}

fn assert_diagnostic_auth_block(
    h: &EventAuditHarness,
    context: Context,
    expected_err: Error,
    expected_reason: &str,
    asset: &Address,
    tag: &[u8],
) {
    assert_eq!(
        invoke_direct_check_auth(&h.env, &h.guard, &h.agent, vec![&h.env, context], tag),
        Err(expected_err)
    );
    let events = events_named(&h.env, "event_auth_checked");
    assert_eq!(events.len(), 1);
    assert_auth_checked_shape(
        &events[0],
        &h.env,
        &ExpectedAuthEvent {
            outcome: "blocked",
            reason: expected_reason,
            contract: Some(asset),
            fn_name: Some("transfer"),
            context_index: 0,
            revision: 1,
        },
    );
}

/// Issue #579: separates pre-decision host/crypto traps (zero `auth_checked`
/// events) from pre-classification `__check_auth` rejections (diagnostic
/// `event_auth_checked` emitted with exact failure reason).
#[test]
fn malformed_invocation_and_pre_decision_auth_event_contract() {
    let mut h = EventAuditHarness::new();
    let asset = Address::generate(&h.env);
    let recv = Address::generate(&h.env);
    let mut cfg = empty_policy(&h.env);
    cfg.assets = vec![&h.env, asset.clone()];
    cfg.recipients = vec![&h.env, recv.clone()];
    h.set_policy(&cfg);

    // 1. Bad signature traps inside `ed25519_verify` before policy snapshot/emit_auth.
    let wrong_key = SigningKey::from_bytes(&[42u8; 32]);
    let payload_bytes = [7u8; 32];
    let payload = BytesN::from_array(&h.env, &payload_bytes);
    let sig: Val =
        BytesN::from_array(&h.env, &wrong_key.sign(&payload_bytes).to_bytes()).into_val(&h.env);
    let valid_ctx = transfer_ctx(&h.env, &h.guard, &asset, &recv, 10);
    let bad_sig_res = h.env.try_invoke_contract_check_auth::<Error>(
        &h.guard,
        &payload,
        sig,
        &vec![&h.env, valid_ctx],
    );
    assert_eq!(bad_sig_res, Err(Err(InvokeError::Abort)));
    assert!(
        h.env.events().all().events().is_empty(),
        "crypto signature trap must emit zero auth_checked events"
    );

    // 2. Host-level invocation mismatch fails before entering `__check_auth`.
    let mismatched_root = h.invocation(&asset, "transfer", std::vec![]);
    let mismatched_entry = h.guard_entry(&mismatched_root);
    h.enforce(mismatched_entry);
    let host_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PolicyEngineClient::new(&h.env, &h.guard).heartbeat();
    }));
    assert!(host_err.is_err());
    assert!(
        h.env.events().all().events().is_empty(),
        "host-level invocation mismatch must emit zero auth_checked events"
    );

    // 3. Malformed SAC invocation shapes and non-positive amounts emit diagnostic `auth_checked`.
    let short_arity_ctx = Context::Contract(ContractContext {
        contract: asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: vec![
            &h.env,
            h.guard.clone().into_val(&h.env),
            recv.clone().into_val(&h.env),
        ],
    });
    assert_diagnostic_auth_block(
        &h,
        short_arity_ctx,
        Error::UnknownContract,
        "unknown_contract",
        &asset,
        b"short-arity",
    );

    let bad_type_ctx = Context::Contract(ContractContext {
        contract: asset.clone(),
        fn_name: Symbol::new(&h.env, "transfer"),
        args: vec![
            &h.env,
            h.guard.clone().into_val(&h.env),
            recv.clone().into_val(&h.env),
            Symbol::new(&h.env, "not_an_amount").into_val(&h.env),
        ],
    });
    assert_diagnostic_auth_block(
        &h,
        bad_type_ctx,
        Error::UnknownContract,
        "unknown_contract",
        &asset,
        b"bad-amount-type",
    );

    assert_diagnostic_auth_block(
        &h,
        transfer_ctx(&h.env, &h.guard, &asset, &recv, -5),
        Error::InvalidAmount,
        "invalid_amount",
        &asset,
        b"neg-amount",
    );
}

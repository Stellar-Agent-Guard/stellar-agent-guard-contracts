//! Comprehensive event payload audit tests for every event emitted by the contract.
//! Asserts exact topic counts, topic symbols, and data payload shapes per SPEC §9.

use crate::emit_window_merge;
use crate::types::PolicyConfig;
use crate::window::{Ledger, WindowMergeKind};
use crate::{PolicyEngine, PolicyEngineClient};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::auth::{Context, CustomAccountInterface};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::xdr::{
    self, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limited, Limits,
    ScBytes, ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
};
use soroban_sdk::{contract, contractimpl, vec, Address, BytesN, Env, FromVal, IntoVal, Val};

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

/// Issue #351: `set_policy` loudly accepts `allow_any_recipient == false` with
/// an empty `recipients` list by emitting `event_no_recipients_allowed` (`by`,
/// `revision`), and stays silent for `allow_any_recipient == true`, non-empty
/// `recipients`, and the symmetric empty-`assets` case.
#[test]
fn no_recipients_allowed_event_emitted_only_when_inert() {
    let mut h = EventAuditHarness::new();
    let asset_a = Address::generate(&h.env);
    let recipient_a = Address::generate(&h.env);

    // 1. Empty recipients + allow_any_recipient == false -> emits event_no_recipients_allowed
    let inert_cfg = PolicyConfig {
        per_tx_cap: 100,
        window_secs: 60,
        window_cap: 500,
        assets: vec![&h.env, asset_a],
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
    h.set_policy(&inert_cfg);

    let all = h.env.events().all();
    let events = all.events();
    let warn_event = events
        .iter()
        .find(|e| match &e.body {
            xdr::ContractEventBody::V0(v0) => {
                v0.topics.first() == Some(&event_name("event_no_recipients_allowed"))
            }
        })
        .expect("event_no_recipients_allowed must be emitted when recipients is empty and allow_any_recipient is false");

    let xdr::ContractEventBody::V0(warn_v0) = &warn_event.body;
    assert_eq!(warn_v0.topics.len(), 1);
    let ScVal::Map(Some(map)) = &warn_v0.data else {
        panic!("event_no_recipients_allowed data must be a Map");
    };
    assert_eq!(map.0.len(), 2);
    assert_eq!(map.0[0].key, event_name("by"));
    assert_eq!(map.0[1].key, event_name("revision"));
    assert_eq!(map_u64_field(warn_event, "revision"), 1);

    // 2. Empty recipients + allow_any_recipient == true -> silent
    let mut open_cfg = inert_cfg.clone();
    open_cfg.allow_any_recipient = true;
    h.set_policy(&open_cfg);
    assert!(!h.env.events().all().events().iter().any(|e| matches!(
        &e.body,
        xdr::ContractEventBody::V0(v0)
            if v0.topics.first() == Some(&event_name("event_no_recipients_allowed"))
    )));

    // 3. Non-empty recipients + allow_any_recipient == false -> silent
    let mut allowlisted_cfg = inert_cfg.clone();
    allowlisted_cfg.recipients = vec![&h.env, recipient_a];
    h.set_policy(&allowlisted_cfg);
    assert!(!h.env.events().all().events().iter().any(|e| matches!(
        &e.body,
        xdr::ContractEventBody::V0(v0)
            if v0.topics.first() == Some(&event_name("event_no_recipients_allowed"))
    )));

    // 4. Symmetric empty-assets scenario (assets.is_empty() with valid recipients) -> silent
    let mut empty_assets_cfg = allowlisted_cfg;
    empty_assets_cfg.assets = vec![&h.env];
    h.set_policy(&empty_assets_cfg);
    assert!(!h.env.events().all().events().iter().any(|e| matches!(
        &e.body,
        xdr::ContractEventBody::V0(v0)
            if v0.topics.first() == Some(&event_name("event_no_recipients_allowed"))
    )));
}

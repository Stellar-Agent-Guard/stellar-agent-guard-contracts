//! Rolling-window ledger (SPEC §3.1). Operates over `soroban_sdk::Vec` so it
//! is no_std/wasm-clean. Pure logic — no storage access — unit-testable with
//! a bare `Env`.
//!
//! Guarantee: a hard ceiling over any `window_secs` span. For an enabled
//! window, the live timestamp interval is `(now - window_secs, now]`: an entry
//! at `now` counts, while an entry exactly `window_secs` old has expired.
//! Expired entries are popped lazily on access; same-second spends coalesce;
//! at the entry bound the two oldest entries merge *forward* (newer ts), which
//! can only over-count — never under-count — so the ceiling is never exceeded.
//!
//! The ledger now holds a global rolling window plus per-recipient rolling
//! windows for recipients that carry a cap override in the active policy.
//!
//! Per-asset spend caps (SPEC §3.1/§6.2) are enforced by the engine against
//! the *effective* per-tx cap for the asset being spent. Window accounting
//! remains a single global rolling window: each asset's spend is admitted to
//! the same window and compared against that asset's effective cap. Full
//! per-asset windows are out of scope (see issue).
//!
//! Persistent `WindowState` TTL management belongs to the storage boundary in
//! `lib.rs` (`persist_get`/`save_ledger`); this module transforms only the
//! in-memory snapshot after storage has loaded it.

use crate::types::{
    ProtocolCallEntry, RecipientWindowState, SpendEntry, WindowState, MAX_WINDOW_ENTRIES,
};
use soroban_sdk::{contracttype, Address, Env};

/// Named sortedness invariant (SPEC §3.1): persisted window entries must be
/// ordered oldest-first by non-decreasing timestamp. Pruning and the bounded
/// merge backstop rely on this ordering. Compiled only in tests and debug
/// builds, so release hot paths pay no cost.
#[cfg(any(test, debug_assertions))]
pub fn assert_sorted_entries(entries: &soroban_sdk::Vec<SpendEntry>) {
    let mut prev: Option<u64> = None;
    for i in 0..entries.len() {
        if let Some(entry) = entries.get(i) {
            if let Some(p) = prev {
                assert!(
                    entry.ts >= p,
                    "window invariant violated: entries must be sorted by non-decreasing ts"
                );
            }
            prev = Some(entry.ts);
        }
    }
}

/// Debug/test-only ledger invariant: sorted entries, positive amounts, and a
/// cached `total` equal to the sum of entry amounts.
#[cfg(any(test, debug_assertions))]
fn assert_ledger_invariants(total: i128, entries: &soroban_sdk::Vec<SpendEntry>) {
    assert_sorted_entries(entries);
    let mut sum: i128 = 0;
    for i in 0..entries.len() {
        if let Some(entry) = entries.get(i) {
            assert!(
                entry.amount > 0,
                "window invariant violated: entry amounts must be positive"
            );
            sum = sum.saturating_add(entry.amount);
        }
    }
    assert!(
        sum == total,
        "window invariant violated: total must equal the sum of entry amounts"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowMergeKind {
    GlobalSpend,
    RecipientSpend,
    ProtocolCalls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowMerge {
    pub kind: WindowMergeKind,
    pub merged_ts: u64,
    /// Spend amount, or protocol call count when `kind` is `ProtocolCalls`.
    pub merged_value: i128,
}

/// Per-recipient rolling ledger used when a recipient carries a cap override.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientLedger {
    pub recipient: Address,
    pub total: i128,
    pub entries: soroban_sdk::Vec<SpendEntry>,
}

impl RecipientLedger {
    /// Create an empty ledger for `recipient`.
    #[allow(clippy::must_use_candidate)]
    fn empty(env: &Env, recipient: Address) -> Self {
        Self {
            recipient,
            total: 0,
            entries: soroban_sdk::Vec::new(env),
        }
    }
}

/// In-memory rolling spend window (SPEC §3.1): the global ledger plus
/// per-recipient and protocol-call counters, loaded from and saved to `Window`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    /// Cached rolling total (sum of non-expired global entries).
    pub total: i128,
    /// Chronological global spend entries (oldest first).
    pub entries: soroban_sdk::Vec<SpendEntry>,
    /// Per-recipient rolling windows, populated only for recipients that have a
    /// configured per-recipient cap override. Storage is bounded by the same
    /// cardinality limit applied to the recipient allowlist (SPEC §8).
    pub recipients: soroban_sdk::Vec<RecipientLedger>,
    /// Protocol call count entries (for rate limiting).
    pub protocol_call_entries: soroban_sdk::Vec<ProtocolCallEntry>,
    /// Cached rolling total of protocol calls (sum of non-expired entries).
    pub protocol_call_total: u32,
    /// Ephemeral telemetry accumulated during staged admissions; never persisted.
    pub merges: alloc::vec::Vec<WindowMerge>,
}

impl Ledger {
    /// An empty window with no entries.
    #[allow(clippy::must_use_candidate)]
    pub fn empty(env: &Env) -> Self {
        Self {
            total: 0,
            entries: soroban_sdk::Vec::new(env),
            recipients: soroban_sdk::Vec::new(env),
            protocol_call_entries: soroban_sdk::Vec::new(env),
            protocol_call_total: 0,
            merges: alloc::vec::Vec::new(),
        }
    }

    /// Build from persisted state. The stored `total` is never used for
    /// enforcement: it is recomputed from `entries` on every load, so a
    /// corrupted cache can never admit spend.
    #[allow(clippy::must_use_candidate)]
    pub fn from_state(env: &Env, state: WindowState) -> Self {
        let global = ledger_from_entries(env, state.entries);
        let mut recipients: soroban_sdk::Vec<RecipientLedger> = soroban_sdk::Vec::new(env);
        for i in 0..state.recipients.len() {
            if let Some(rws) = state.recipients.get(i) {
                let inner = ledger_from_entries(env, rws.entries);
                recipients.push_back(RecipientLedger {
                    recipient: rws.recipient,
                    total: inner.total,
                    entries: inner.entries,
                });
            }
        }
        let proto_call_info = protocol_call_entries_from_state(env, state.protocol_call_entries);
        Self {
            total: global.total,
            entries: global.entries,
            recipients,
            protocol_call_entries: proto_call_info.entries,
            protocol_call_total: proto_call_info.total,
            merges: alloc::vec::Vec::new(),
        }
    }

    /// Serialize back to persistent state. The stored `total` is never used
    /// for enforcement: it is recomputed from `entries` on every load, so what
    /// we write here is for observability/ABI stability rather than a trusted
    /// enforcement value.
    #[allow(clippy::must_use_candidate)]
    pub fn to_state(&self, env: &Env) -> WindowState {
        let mut recipient_states: soroban_sdk::Vec<RecipientWindowState> =
            soroban_sdk::Vec::new(env);
        for i in 0..self.recipients.len() {
            if let Some(r) = self.recipients.get(i) {
                recipient_states.push_back(RecipientWindowState {
                    recipient: r.recipient.clone(),
                    total: r.total,
                    entries: r.entries.clone(),
                });
            }
        }
        WindowState {
            total: self.total,
            entries: self.entries.clone(),
            recipients: recipient_states,
            protocol_call_entries: self.protocol_call_entries.clone(),
        }
    }

    /// Number of global spend entries.
    #[allow(clippy::must_use_candidate, clippy::len_without_is_empty)]
    pub fn len(&self) -> u32 {
        self.entries.len()
    }

    /// Drop fully-expired entries from every tracked window and update totals.
    ///
    /// Returns whether at least one entry was removed from any window. The
    /// authorization path uses this to persist a pruning-only decision even
    /// when it admits no spend (issue #345): dropping an expired entry in
    /// memory alone would leave it in storage to be re-summed on the next
    /// authorization.
    ///
    /// Expiry is tested as `entry.ts + window_secs <= now` (addition form)
    /// rather than `entry.ts <= now - window_secs` (subtraction form): the
    /// two are algebraically identical but the addition form never underflows
    /// at low timestamps, so an entry recorded at ledger ts 0 cannot be
    /// wrongly treated as expired just because `now - window_secs` would clip
    /// to 0 under saturating subtraction.
    pub fn prune(&mut self, now: u64, window_secs: u64) -> bool {
        let mut removed = prune_entries(&mut self.total, &mut self.entries, now, window_secs);
        for i in 0..self.recipients.len() {
            if let Some(mut r) = self.recipients.get(i) {
                removed |= prune_entries(&mut r.total, &mut r.entries, now, window_secs);
                self.recipients.set(i, r);
            }
        }
        removed |= prune_protocol_call_entries(
            &mut self.protocol_call_total,
            &mut self.protocol_call_entries,
            now,
            window_secs,
        );
        #[cfg(any(test, debug_assertions))]
        {
            assert_ledger_invariants(self.total, &self.entries);
            for i in 0..self.recipients.len() {
                if let Some(r) = self.recipients.get(i) {
                    assert_ledger_invariants(r.total, &r.entries);
                }
            }
        }
        removed
    }

    /// Record a spend against the global window at `now`.
    pub fn admit(&mut self, now: u64, amount: i128) {
        if amount <= 0 {
            return;
        }
        if let Some((merged_ts, merged_value)) =
            admit_to_ledger(&mut self.total, &mut self.entries, now, amount)
        {
            self.merges.push(WindowMerge {
                kind: WindowMergeKind::GlobalSpend,
                merged_ts,
                merged_value,
            });
        }
    }

    /// Current rolling total for a recipient, or zero if no per-recipient
    /// ledger is being tracked.
    #[allow(clippy::must_use_candidate)]
    pub fn recipient_total(&self, recipient: &Address) -> i128 {
        for i in 0..self.recipients.len() {
            if let Some(r) = self.recipients.get(i) {
                if &r.recipient == recipient {
                    return r.total;
                }
            }
        }
        0
    }

    /// Record a spend for `recipient` against that recipient's per-recipient
    /// window. If this is the first spend for the recipient, a fresh ledger is
    /// created. Callers must ensure the recipient is meant to be tracked (i.e.,
    /// has a configured per-recipient cap), otherwise this wastes storage.
    pub fn admit_for_recipient(&mut self, env: &Env, now: u64, recipient: Address, amount: i128) {
        for i in 0..self.recipients.len() {
            if let Some(r) = self.recipients.get(i) {
                if r.recipient == recipient {
                    let mut updated = r;
                    let merge =
                        admit_to_ledger(&mut updated.total, &mut updated.entries, now, amount);
                    self.recipients.set(i, updated);
                    if let Some((merged_ts, merged_value)) = merge {
                        self.merges.push(WindowMerge {
                            kind: WindowMergeKind::RecipientSpend,
                            merged_ts,
                            merged_value,
                        });
                    }
                    return;
                }
            }
        }
        let mut created = RecipientLedger::empty(env, recipient);
        let merge = admit_to_ledger(&mut created.total, &mut created.entries, now, amount);
        self.recipients.push_back(created);
        if let Some((merged_ts, merged_value)) = merge {
            self.merges.push(WindowMerge {
                kind: WindowMergeKind::RecipientSpend,
                merged_ts,
                merged_value,
            });
        }
    }

    /// Record a protocol call at `now`.
    pub fn admit_protocol_call(&mut self, now: u64) {
        if let Some((merged_ts, merged_count)) = admit_to_protocol_call_ledger(
            &mut self.protocol_call_total,
            &mut self.protocol_call_entries,
            now,
        ) {
            self.merges.push(WindowMerge {
                kind: WindowMergeKind::ProtocolCalls,
                merged_ts,
                merged_value: i128::from(merged_count),
            });
        }
    }
}

// ── Single rolling ledger helpers ────────────────────────────────────────────

/// Rebuild one window from persisted entries. The stored `total` is never used
/// for enforcement: it is recomputed from `entries` on every load, so a
/// corrupted cache can never admit spend (issue #346).
///
/// The `amount > 0` filter is a corruption-only backstop (issue #347): no
/// admission path can persist a non-positive entry — the engine rejects
/// `amount <= 0` before admission and merges only add positive amounts. A
/// discarded entry can make the counted total smaller than the real spend if
/// corruption changed a positive amount, so this branch is deliberately pinned
/// by `tests::from_entries_drops_non_positive_corrupted_entries` rather than
/// treated as an enforcement guarantee.
fn ledger_from_entries(env: &Env, mut entries: soroban_sdk::Vec<SpendEntry>) -> SingleLedger {
    let mut acc: i128 = 0;
    let mut clean: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(env);
    while let Some(e) = entries.pop_front() {
        // Non-positive entries cannot come from an admission; seeing one means
        // persisted state was corrupted or a future writer broke the invariant.
        if e.amount > 0 {
            acc = acc.saturating_add(e.amount);
            clean.push_back(e);
        }
    }
    #[cfg(any(test, debug_assertions))]
    assert_ledger_invariants(acc, &clean);
    SingleLedger {
        total: acc,
        entries: clean,
    }
}

/// Internal single-window accumulator used while rebuilding totals.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SingleLedger {
    total: i128,
    entries: soroban_sdk::Vec<SpendEntry>,
}

/// Drop fully-expired entries from a single window and update its total.
/// Returns whether any entry was removed. Expiry is lower-edge inclusive:
/// `entry.ts + window_secs == now` is removed, while an entry at `now` remains.
fn prune_entries(
    total: &mut i128,
    entries: &mut soroban_sdk::Vec<SpendEntry>,
    now: u64,
    window_secs: u64,
) -> bool {
    if window_secs == 0 {
        return false;
    }
    let Ok(n) = usize::try_from(entries.len()) else {
        return false;
    };
    if n == 0 {
        return false;
    }

    // Entries are ordered by timestamp, so find the expired prefix in
    // logarithmic time before removing it. This matters when a quiet period
    // lets many entries expire before the next policy evaluation.
    let mut low = 0usize;
    let mut high = n;
    while low < high {
        // Saturating arithmetic: the release profile keeps overflow checks, and a
        // checked add would embed a panic string in the contract WASM.
        let mid = low.saturating_add(high.saturating_sub(low) / 2);
        let Ok(index) = u32::try_from(mid) else {
            return false;
        };
        if let Some(entry) = entries.get(index) {
            if entry.ts.saturating_add(window_secs) <= now {
                low = mid.saturating_add(1);
            } else {
                high = mid;
            }
        }
    }

    if low == n {
        *total = 0;
        while !entries.is_empty() {
            entries.pop_front();
        }
        return true;
    }

    for _ in 0..low {
        if let Some(front) = entries.first() {
            *total = total.saturating_sub(front.amount);
            entries.pop_front();
        }
    }
    low != 0
}

/// Admit `amount` into a single window at `now`, coalescing same-second spends.
fn admit_to_ledger(
    total: &mut i128,
    entries: &mut soroban_sdk::Vec<SpendEntry>,
    now: u64,
    amount: i128,
) -> Option<(u64, i128)> {
    debug_assert!(amount > 0);
    let n = entries.len();
    if n > 0 {
        if let Some(last) = entries.get(n - 1) {
            if last.ts == now {
                entries.set(
                    n - 1,
                    SpendEntry {
                        ts: now,
                        amount: last.amount.saturating_add(amount),
                    },
                );
                *total = total.saturating_add(amount);
                return None;
            }
            // Cheap append-order check (full-ledger checks run on load and
            // prune so the bounded-backstop loop stays fast in tests).
            #[cfg(any(test, debug_assertions))]
            assert!(
                now >= last.ts,
                "window invariant violated: admitted entry must not precede the trailing entry"
            );
        }
    }
    entries.push_back(SpendEntry { ts: now, amount });
    *total = total.saturating_add(amount);
    if entries.len() > MAX_WINDOW_ENTRIES {
        // Conservative merge: the merged entry keeps the NEWER of the two
        // timestamps, so the older amount expires later than it truly
        // should — over-counting only.
        let older = entries.first().unwrap_or(SpendEntry { ts: 0, amount: 0 });
        entries.pop_front();
        let newer = entries.first().unwrap_or(SpendEntry { ts: 0, amount: 0 });
        entries.pop_front();
        let merged = SpendEntry {
            ts: newer.ts,
            amount: older.amount.saturating_add(newer.amount),
        };
        entries.push_front(merged.clone());
        return Some((merged.ts, merged.amount));
    }
    None
}

/// Returns whether any protocol-call entry was removed.
fn prune_protocol_call_entries(
    total: &mut u32,
    entries: &mut soroban_sdk::Vec<ProtocolCallEntry>,
    now: u64,
    window_secs: u64,
) -> bool {
    if window_secs == 0 {
        return false;
    }
    let mut removed = false;
    while let Some(front) = entries.first() {
        if front.ts.saturating_add(window_secs) <= now {
            *total = total.saturating_sub(front.count);
            entries.pop_front();
            removed = true;
        } else {
            break;
        }
    }
    removed
}

fn protocol_call_entries_from_state(
    env: &Env,
    mut entries: soroban_sdk::Vec<ProtocolCallEntry>,
) -> ProtocolCallLedger {
    let mut acc: u32 = 0;
    let mut clean: soroban_sdk::Vec<ProtocolCallEntry> = soroban_sdk::Vec::new(env);
    while let Some(e) = entries.pop_front() {
        if e.count > 0 {
            acc = acc.saturating_add(e.count);
            clean.push_back(e);
        }
    }
    ProtocolCallLedger {
        total: acc,
        entries: clean,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProtocolCallLedger {
    total: u32,
    entries: soroban_sdk::Vec<ProtocolCallEntry>,
}

fn admit_to_protocol_call_ledger(
    total: &mut u32,
    entries: &mut soroban_sdk::Vec<ProtocolCallEntry>,
    now: u64,
) -> Option<(u64, u32)> {
    let n = entries.len();
    if n > 0 {
        if let Some(last) = entries.get(n - 1) {
            if last.ts == now {
                entries.set(
                    n - 1,
                    ProtocolCallEntry {
                        ts: now,
                        count: last.count.saturating_add(1),
                    },
                );
                *total = total.saturating_add(1);
                return None;
            }
        }
    }
    entries.push_back(ProtocolCallEntry { ts: now, count: 1 });
    *total = total.saturating_add(1);
    if entries.len() > MAX_WINDOW_ENTRIES {
        // Conservative merge: keep the newer timestamp
        let older = entries
            .first()
            .unwrap_or(ProtocolCallEntry { ts: 0, count: 0 });
        entries.pop_front();
        let newer = entries
            .first()
            .unwrap_or(ProtocolCallEntry { ts: 0, count: 0 });
        entries.pop_front();
        let merged = ProtocolCallEntry {
            ts: newer.ts,
            count: older.count.saturating_add(newer.count),
        };
        entries.push_front(merged.clone());
        return Some((merged.ts, merged.count));
    }
    None
}

/// Unit tests for the rolling-window ledger.
#[cfg(test)]
mod tests {
    #![allow(unused_must_use)] // helper return values are asserted in backstop-specific tests
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::expect_used)]
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::panic)]
    #![allow(clippy::too_many_lines)]
    #![allow(clippy::float_cmp)]
    #![allow(clippy::cast_possible_truncation)]
    #![allow(clippy::cast_sign_loss)]
    #![allow(clippy::cast_possible_wrap)]
    #![allow(clippy::wildcard_imports)]
    #![allow(clippy::too_many_arguments)]
    #![allow(clippy::items_after_statements)]
    #![allow(clippy::similar_names)]
    #![allow(clippy::doc_markdown)]
    #![allow(clippy::manual_is_multiple_of)]
    use super::*;

    #[test]
    fn ledger_second_changes_window_membership_at_boundary() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit(100, 7);

        ledger.prune(100, 1);
        assert_eq!(ledger.total, 7);

        // With a one-second window, timestamp t expires when now reaches t+1.
        ledger.prune(101, 1);
        assert_eq!(ledger.total, 0);
        assert!(ledger.entries.is_empty());
    }
    use soroban_sdk::{vec, Address, Env};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ReferenceEntry {
        ts: u64,
        amount: i128,
    }

    #[derive(Default)]
    struct ReferenceWindow {
        total: i128,
        entries: std::vec::Vec<ReferenceEntry>,
        merges: usize,
        coalesces: usize,
    }

    impl ReferenceWindow {
        fn prune(&mut self, now: u64, window_secs: u64) {
            while self
                .entries
                .first()
                .is_some_and(|entry| entry.ts.saturating_add(window_secs) <= now)
            {
                let expired = self.entries.remove(0);
                self.total = self.total.saturating_sub(expired.amount);
            }
        }

        fn admit(&mut self, now: u64, amount: i128) {
            if let Some(last) = self.entries.last_mut() {
                if last.ts == now {
                    last.amount = last.amount.saturating_add(amount);
                    self.total = self.total.saturating_add(amount);
                    self.coalesces += 1;
                    return;
                }
            }

            self.entries.push(ReferenceEntry { ts: now, amount });
            self.total = self.total.saturating_add(amount);
            if self.entries.len() > usize::try_from(MAX_WINDOW_ENTRIES).expect("bound fits usize") {
                let older = self.entries.remove(0);
                let newer = self.entries.remove(0);
                self.entries.insert(
                    0,
                    ReferenceEntry {
                        ts: newer.ts,
                        amount: older.amount.saturating_add(newer.amount),
                    },
                );
                self.merges += 1;
            }
        }
    }

    /// Small fixed-seed generator keeps failures exactly reproducible without
    /// an external property-testing dependency or an unbounded test runner.
    struct DeterministicRng(u64);

    impl DeterministicRng {
        fn next(&mut self) -> u64 {
            let mut value = self.0;
            value ^= value << 13;
            value ^= value >> 7;
            value ^= value << 17;
            self.0 = value;
            value
        }
    }

    fn assert_matches_reference(
        ledger: &Ledger,
        reference: &ReferenceWindow,
        now: u64,
        window_secs: u64,
        seed: u64,
        operation: usize,
        compare_entries: bool,
    ) {
        assert_eq!(
            ledger.total, reference.total,
            "SPEC §3.1 total mismatch: seed={seed:#x}, operation={operation}, now={now}, window_secs={window_secs}"
        );
        assert_eq!(
            usize::try_from(ledger.entries.len()).unwrap(),
            reference.entries.len(),
            "SPEC §3.1 entry count mismatch: seed={seed:#x}, operation={operation}"
        );

        if compare_entries {
            let reference_sum = reference
                .entries
                .iter()
                .fold(0i128, |sum, entry| sum.saturating_add(entry.amount));
            assert_eq!(reference.total, reference_sum);

            for (index, expected) in reference.entries.iter().enumerate() {
                let actual = ledger.entries.get(u32::try_from(index).unwrap()).unwrap();
                assert_eq!(
                    (actual.ts, actual.amount),
                    (expected.ts, expected.amount),
                    "SPEC §3.1 entry mismatch: seed={seed:#x}, operation={operation}, index={index}"
                );
                assert!(
                    actual.ts.saturating_add(window_secs) > now,
                    "expired entry retained: seed={seed:#x}, operation={operation}, index={index}"
                );
            }
        }
    }

    fn run_reference_trace(
        env: &Env,
        seed: u64,
        operations: usize,
        window_secs: u64,
        merge_stress: bool,
    ) {
        let mut rng = DeterministicRng(seed);
        let mut ledger = Ledger::empty(env);
        let mut reference = ReferenceWindow::default();
        let mut now = 0u64;

        for operation in 0..operations {
            let delta = if !merge_stress && operation == 1 {
                0
            } else if merge_stress {
                rng.next() % 3 + 1
            } else {
                rng.next() % 4
            };
            now = now.saturating_add(delta);

            // A guard evaluation prunes before the transfer is admitted or
            // rejected. Rejections must not stage or commit a spend.
            ledger.prune(now, window_secs);
            reference.prune(now, window_secs);
            let merges_before = reference.merges;
            let rejected = if !merge_stress && operation == 2 {
                true
            } else if merge_stress {
                rng.next() % 128 == 0
            } else {
                rng.next() % 4 == 0
            };
            let before_rejection = rejected.then(|| ledger.clone());
            if !rejected {
                let amount = i128::from(rng.next() % 50 + 1);
                ledger.admit(now, amount);
                reference.admit(now, amount);
            }
            if let Some(before) = before_rejection {
                assert_eq!(ledger, before, "rejected op changed pruned ledger state");
            }

            let compare_entries = !merge_stress
                || operation < 16
                || operation % 256 == 0
                || reference.merges > merges_before;
            assert_matches_reference(
                &ledger,
                &reference,
                now,
                window_secs,
                seed,
                operation,
                compare_entries,
            );
        }

        if merge_stress {
            assert!(
                reference.merges > 0,
                "stress trace did not reach merge-forward: seed={seed:#x}"
            );
            assert_matches_reference(
                &ledger,
                &reference,
                now,
                window_secs,
                seed,
                operations,
                true,
            );
        } else {
            assert!(
                reference.coalesces > 0,
                "random trace did not exercise same-second coalescing: seed={seed:#x}"
            );
        }
    }

    /// Build a `SingleLedger` from a slice of `(ts, amount)` pairs.
    fn led(env: &Env, entries: &[(u64, i128)]) -> SingleLedger {
        let mut v: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(env);
        for (ts, amount) in entries {
            v.push_back(SpendEntry {
                ts: *ts,
                amount: *amount,
            });
        }
        ledger_from_entries(env, v)
    }

    /// Deterministic test address derived from a single byte.
    fn addr(env: &Env, n: u8) -> Address {
        use soroban_sdk::xdr::{ContractId, Hash, ScAddress};
        use soroban_sdk::TryFromVal;
        let sc = ScAddress::Contract(ContractId(Hash([n; 32])));
        Address::try_from_val(env, &sc).unwrap()
    }

    /// Pruning drops only entries whose window has fully elapsed.
    #[test]
    fn prune_drops_only_expired() {
        let env = Env::default();
        let mut l = led(&env, &[(0, 10), (100, 5), (200, 7)]);
        prune_entries(&mut l.total, &mut l.entries, 300, 200); // cutoff 100; ts==cutoff expired
        assert_eq!(l.total, 7);
        assert_eq!(l.entries.len(), 1);
        assert_eq!(l.entries.first().unwrap().ts, 200);
    }

    /// Same-second admissions coalesce into a single entry.
    #[test]
    fn admit_coalesces_three_same_second_spends() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit(100, 3);
        ledger.admit(100, 4);
        ledger.admit(100, 5);
        assert_eq!(ledger.entries.len(), 1);
        assert_eq!(ledger.entries.get(0).unwrap().ts, 100);
        assert_eq!(ledger.entries.get(0).unwrap().amount, 12);

        ledger.admit(101, 6);
        assert_eq!(ledger.entries.len(), 2);
        assert_eq!(ledger.entries.get(0).unwrap().ts, 100);
        assert_eq!(ledger.entries.get(0).unwrap().amount, 12);
        assert_eq!(ledger.entries.get(1).unwrap().ts, 101);
        assert_eq!(ledger.entries.get(1).unwrap().amount, 6);
    }

    #[test]
    fn admit_saturates_rather_than_trapping_near_i128_max() {
        // Issue #17 defense-in-depth: the ledger helper is a non-trapping
        // backstop. Even if a caller hands it an amount that pushes the cached
        // total past the i128 ceiling, it saturates instead of aborting under
        // `overflow-checks = true` / `panic = "abort"`. The decision engine is
        // the layer that turns this case into a deliberate stable error.
        let env = Env::default();
        let mut total = i128::MAX - 1;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);
        entries.push_back(SpendEntry {
            ts: 0,
            amount: total,
        });
        admit_to_ledger(&mut total, &mut entries, 1, 10);
        assert_eq!(total, i128::MAX);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn prune_then_admit_coalesces_with_trailing_same_second_entry() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit(0, 3);
        ledger.admit(100, 7);
        assert_eq!(ledger.entries.len(), 2);

        // At the exact expiry boundary, the oldest entry is pruned before
        // the new spend is admitted at the trailing entry's second.
        ledger.prune(100, 100);
        ledger.admit(100, 11);

        assert_eq!(ledger.entries.len(), 1);
        assert_eq!(ledger.entries.get(0).unwrap().ts, 100);
        assert_eq!(ledger.entries.get(0).unwrap().amount, 18);
        assert_eq!(ledger.total, 18);
    }

    /// The window is genuinely rolling, not bucket-aligned.
    #[test]
    fn window_is_genuinely_rolling() {
        let env = Env::default();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);
        admit_to_ledger(&mut total, &mut entries, 86_399, 50);
        admit_to_ledger(&mut total, &mut entries, 86_401, 50);
        prune_entries(&mut total, &mut entries, 86_461, 120);
        assert_eq!(total, 100);
        prune_entries(&mut total, &mut entries, 86_500, 100); // cutoff 86_400 -> ts=86_399 expired
        assert_eq!(total, 50);
    }

    /// The rolling interval is lower-exclusive and upper-inclusive: `(now - W, now]`.
    #[test]
    fn exact_boundary_semantics() {
        let env = Env::default();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);
        admit_to_ledger(&mut total, &mut entries, 200, 40); // exact lower edge
        admit_to_ledger(&mut total, &mut entries, 201, 30); // one second inside
        admit_to_ledger(&mut total, &mut entries, 300, 20); // exact upper edge

        prune_entries(&mut total, &mut entries, 300, 100);

        assert_eq!(total, 50);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries.get(0).unwrap().ts, 201);
        assert_eq!(entries.get(1).unwrap().ts, 300);
    }

    /// Regression: low-timestamp entries must not be wrongly expired.
    #[test]
    fn prune_keeps_recent_entries_at_low_timestamps() {
        // Regression: `now.saturating_sub(window_secs)` clips to 0 at low
        // timestamps and wrongly expired entries recorded at ledger ts 0 that
        // were still well inside the window.
        let env = Env::default();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);
        admit_to_ledger(&mut total, &mut entries, 0, 30);
        prune_entries(&mut total, &mut entries, 50, 100); // 50s later; entry is only 50s old -> must survive
        assert_eq!(total, 30);
        assert_eq!(entries.len(), 1);
    }

    /// Backstop merge is conservative (over-counts) and bounded in size.
    #[test]
    fn prune_boundary_is_addition_form_at_zero_timestamp() {
        // Issue #18: pin the exact expiry boundary. With `now = 0` the
        // subtraction form `now - window_secs` saturates to 0 and would wrongly
        // expire an entry recorded at ts 0; the addition form must retain it.
        let env = Env::default();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);

        admit_to_ledger(&mut total, &mut entries, 0, 7);
        // 0 + 1 <= 0 is false -> inside the window, retained.
        prune_entries(&mut total, &mut entries, 0, 1);
        assert_eq!(total, 7);
        assert_eq!(entries.len(), 1);

        // Exactly on the boundary: 0 + 1 <= 1 -> expired, per SPEC §3.1.
        prune_entries(&mut total, &mut entries, 1, 1);
        assert_eq!(total, 0);
        assert_eq!(entries.len(), 0);
    }

    #[test]
    fn backstop_merge_is_conservative_and_bounded() {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);
        for i in 0..(MAX_WINDOW_ENTRIES + 10) {
            admit_to_ledger(&mut total, &mut entries, u64::from(i), 1);
        }
        assert!(entries.len() <= MAX_WINDOW_ENTRIES);
        assert_eq!(total, i128::from(MAX_WINDOW_ENTRIES + 10));
    }

    /// Rebuilding from entries recomputes the total from scratch.
    #[test]
    fn max_window_entries_merges_forward_at_exact_bound() {
        // Issue #19: the merge backstop must trigger only once the write would
        // exceed the named bound, keep the newer timestamp, and stay bounded.
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let mut total = 0i128;
        let mut entries: soroban_sdk::Vec<SpendEntry> = soroban_sdk::Vec::new(&env);

        // Fill to exactly MAX_WINDOW_ENTRIES with distinct seconds: no merge.
        for i in 0..u64::from(MAX_WINDOW_ENTRIES) {
            admit_to_ledger(&mut total, &mut entries, i, 1);
        }
        assert_eq!(entries.len(), MAX_WINDOW_ENTRIES);
        assert_eq!(total, i128::from(MAX_WINDOW_ENTRIES));
        assert_eq!(entries.first().unwrap().ts, 0);
        assert_eq!(
            entries.get(entries.len() - 1).unwrap().ts,
            u64::from(MAX_WINDOW_ENTRIES - 1)
        );

        // The next distinct second crosses the bound and merges the two oldest
        // entries forward into one entry at the NEWER timestamp.
        admit_to_ledger(&mut total, &mut entries, u64::from(MAX_WINDOW_ENTRIES), 1);
        assert_eq!(entries.len(), MAX_WINDOW_ENTRIES);
        assert_eq!(total, i128::from(MAX_WINDOW_ENTRIES + 1));
        let head = entries.first().unwrap();
        assert_eq!(head.ts, 1, "merged ts is the newer of {{0, 1}}");
        assert_eq!(head.amount, 2, "merged amount is the sum");
        // The tail and the ascending order are untouched.
        assert_eq!(entries.get(1).unwrap().ts, 2);
        assert_eq!(
            entries.get(entries.len() - 1).unwrap().ts,
            u64::from(MAX_WINDOW_ENTRIES)
        );
    }

    #[test]
    fn from_entries_recomputes_total() {
        let env = Env::default();
        let v = vec![
            &env,
            SpendEntry { ts: 0, amount: 10 },
            SpendEntry { ts: 1, amount: 5 },
        ];
        assert_eq!(ledger_from_entries(&env, v).total, 15);
    }

    /// Issue #347: a non-positive entry cannot be produced by any admission
    /// path, so finding one means persisted state was corrupted. Pin the
    /// corruption-only discard instead of leaving it incidental: the filter
    /// drops the entry and recomputes the total from the surviving positives.
    #[test]
    fn from_entries_drops_non_positive_corrupted_entries() {
        let env = Env::default();
        let rebuilt = led(&env, &[(0, 10), (1, 0), (2, -5), (3, 7)]);
        assert_eq!(rebuilt.total, 17, "only positive entries count");
        assert_eq!(rebuilt.entries.len(), 2);
        assert_eq!(rebuilt.entries.get(0).unwrap().ts, 0);
        assert_eq!(rebuilt.entries.get(1).unwrap().ts, 3);
    }

    /// Issues #346/#347: a corrupted persisted `total` is never trusted, and
    /// a corrupted non-positive entry is discarded on load. Both are visible
    /// here so a future change to the load path cannot silently weaken the
    /// recompute fail-safe.
    #[test]
    fn from_state_ignores_corrupted_total_and_discards_corrupted_entry() {
        let env = Env::default();
        let entries = vec![
            &env,
            SpendEntry { ts: 0, amount: 10 },
            SpendEntry { ts: 1, amount: -5 },
        ];
        let state = WindowState {
            total: i128::MAX,
            entries,
            recipients: soroban_sdk::Vec::new(&env),
            protocol_call_entries: soroban_sdk::Vec::new(&env),
        };

        let ledger = Ledger::from_state(&env, state);
        assert_eq!(
            ledger.total, 10,
            "stored total is never used for enforcement"
        );
        assert_eq!(ledger.entries.len(), 1);
        assert_eq!(ledger.entries.first().unwrap().amount, 10);
    }

    /// Ledger round-trips through persisted `WindowState`.
    #[test]
    fn ledger_round_trips_through_state() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit(100, 10);
        ledger.admit_for_recipient(&env, 100, addr(&env, 1), 5);
        ledger.admit_for_recipient(&env, 101, addr(&env, 1), 3);
        ledger.admit_for_recipient(&env, 100, addr(&env, 2), 7);

        let state = ledger.to_state(&env);
        let restored = Ledger::from_state(&env, state);

        assert_eq!(restored.total, 10);
        assert_eq!(restored.recipient_total(&addr(&env, 1)), 8);
        assert_eq!(restored.recipient_total(&addr(&env, 2)), 7);
        assert_eq!(restored.recipients.len(), 2);
    }

    /// Per-recipient ledgers prune in lockstep with the global window.
    #[test]
    fn recipient_ledger_prunes_with_global() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        let r = addr(&env, 1);
        ledger.admit_for_recipient(&env, 0, r.clone(), 10);
        ledger.admit_for_recipient(&env, 50, r.clone(), 5);
        ledger.prune(150, 100); // ts 0 exactly expired, ts 50 exactly expired
        assert_eq!(ledger.recipient_total(&r), 0);

        ledger.admit_for_recipient(&env, 100, r.clone(), 5);
        ledger.prune(199, 100); // ts 100 now inside the window
        assert_eq!(ledger.recipient_total(&r), 5);
    }

    /// Per-recipient admissions coalesce same-second spends.
    #[test]
    fn recipient_admit_coalesces_same_second() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        let r = addr(&env, 1);
        ledger.admit_for_recipient(&env, 100, r.clone(), 3);
        ledger.admit_for_recipient(&env, 100, r.clone(), 4);
        ledger.admit_for_recipient(&env, 101, r.clone(), 5);
        assert_eq!(ledger.recipient_total(&r), 12);
        assert_eq!(ledger.recipients.len(), 1);
    }

    #[test]
    fn protocol_call_counter_admits_and_coalesces() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit_protocol_call(100);
        assert_eq!(ledger.protocol_call_total, 1);
        ledger.admit_protocol_call(100);
        assert_eq!(ledger.protocol_call_total, 2);
        assert_eq!(ledger.protocol_call_entries.len(), 1);
        ledger.admit_protocol_call(101);
        assert_eq!(ledger.protocol_call_total, 3);
        assert_eq!(ledger.protocol_call_entries.len(), 2);
    }

    #[test]
    fn protocol_call_counter_prunes_expired() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit_protocol_call(0);
        ledger.admit_protocol_call(100);
        ledger.admit_protocol_call(200);
        assert_eq!(ledger.protocol_call_total, 3);

        ledger.prune(300, 200); // ts 0 exactly expired, ts 100 exactly expired
        assert_eq!(ledger.protocol_call_total, 1);
        assert_eq!(ledger.protocol_call_entries.len(), 1);
        assert_eq!(ledger.protocol_call_entries.first().unwrap().ts, 200);
    }

    #[test]
    fn protocol_call_counter_round_trips_through_state() {
        let env = Env::default();
        let mut ledger = Ledger::empty(&env);
        ledger.admit_protocol_call(100);
        ledger.admit_protocol_call(100);
        ledger.admit_protocol_call(101);

        let state = ledger.to_state(&env);
        let restored = Ledger::from_state(&env, state);

        assert_eq!(restored.protocol_call_total, 3);
        assert_eq!(restored.protocol_call_entries.len(), 2);
    }

    /// Property-style regression for the rolling-window invariant in SPEC §3.1.
    /// The deterministic CI workload is bounded to 10,348 operations: four
    /// 512-operation random traces plus one 8,300-operation trace that crosses
    /// MAX_WINDOW_ENTRIES. Failures print the seed and operation for replay.
    #[test]
    fn spec_3_1_window_total_matches_independent_reference_model() {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        for (seed, window_secs) in [
            (0x5eed_0001, 1),
            (0x5eed_0002, 37),
            (0x5eed_0003, 86_400),
            (0x5eed_0004, 113),
        ] {
            run_reference_trace(&env, seed, 512, window_secs, false);
        }

        run_reference_trace(&env, 0x5eed_cafe, 8_300, 1_000_000, true);
    }

    #[test]
    #[should_panic(expected = "window invariant violated: entries must be sorted")]
    fn unsorted_fixture_violates_sorted_invariant() {
        // Issue #572: deliberately unsorted ledger entries must trip the
        // named sortedness invariant instead of silently corrupting pruning.
        let env = Env::default();
        let v = vec![
            &env,
            SpendEntry { ts: 200, amount: 5 },
            SpendEntry { ts: 100, amount: 5 },
        ];
        let _ = ledger_from_entries(&env, v);
    }

    #[test]
    fn sorted_invariant_accepts_ordered_entries() {
        let env = Env::default();
        let v = vec![
            &env,
            SpendEntry { ts: 1, amount: 5 },
            SpendEntry { ts: 1, amount: 7 },
            SpendEntry { ts: 2, amount: 3 },
        ];
        assert_sorted_entries(&v);
    }

    #[test]
    fn non_positive_admissions_are_noops_and_never_reduce_total() {
        // Issue #573: malformed signed amounts cannot lower a rolling total.
        let env = Env::default();
        let mut l = Ledger::empty(&env);
        l.admit(100, 40);
        l.admit(100, 0);
        l.admit(100, -25);
        l.admit(101, -1);
        assert_eq!(l.total, 40);
        assert_eq!(l.len(), 1);
        assert_eq!(l.entries.get(0).unwrap().amount, 40);
    }

    #[test]
    fn from_entries_drops_zero_and_negative_amounts() {
        // Issue #573: persisted malformed entries cannot reduce the total.
        let env = Env::default();
        let v = vec![
            &env,
            SpendEntry { ts: 0, amount: 20 },
            SpendEntry { ts: 1, amount: 0 },
            SpendEntry { ts: 2, amount: -50 },
            SpendEntry { ts: 3, amount: 10 },
        ];
        let l = ledger_from_entries(&env, v);
        assert_eq!(l.total, 30);
        assert_eq!(l.entries.len(), 2);
    }

    #[test]
    fn long_inactive_interval_replay_fixture() {
        // Issue #574 / tests/fixtures/window_long_gap_replay.json:
        // spend at t=1000; 30 days later the stale entry is pruned on the first
        // transfer and the new transfer is admitted with a cheap single-entry
        // ledger.
        let env = Env::default();
        let mut l = Ledger::empty(&env);
        l.admit(1_000, 60);
        assert_eq!(l.total, 60);
        l.prune(2_593_000, 86_400);
        assert_eq!(l.total, 0);
        assert_eq!(l.len(), 0);
        l.admit(2_593_000, 60);
        assert_eq!(l.total, 60);
        assert_eq!(l.len(), 1);
        assert_eq!(l.entries.get(0).unwrap().ts, 2_593_000);
    }
}

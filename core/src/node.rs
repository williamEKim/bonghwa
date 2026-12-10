//! The sans-I/O node: receive pipeline, relay decisions, own originations,
//! timers. See `docs/PHASE1_DESIGN.md` sections 2, 4, and 5.
//!
//! The platform pushes inputs (`link_up`, `link_down`, `handle_pdu`,
//! `handle_timeout`, application commands) with the current time as an
//! argument, and pulls outputs (`poll_transmit`, `poll_action`,
//! `poll_event`, `poll_timeout`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use crate::auth::{SignError, Signer, Verdict, Verifier};
use crate::config::{Config, ConfigError, Rate};
use crate::dedup::{DedupCache, DedupKey, Digest, Entry, InsertError, Partition, slot_bit};
use crate::error::EncodeError;
use crate::events::{DroppedEvents, EventQueue};
use crate::frag::Push;
use crate::ids::{IncidentId, KeyId, MessageId};
use crate::limits::MAX_FRAME_LEN;
use crate::peers::{LinkId, LinkRejected, LinkRole, MAX_LINKS_PER_KEY, PeerTable};
use crate::queue::{Decision, Flow, NUM_FLOWS, Priority, Queued, TxClass, may_displace, tx_class};
use crate::ratelimit::{KeyedLimiter, TokenBucket};
use crate::relay::{
    Freshness, MAX_RELAYS_PER_FRAME, digest, freshness, max_ttl, origin_class, partition, priority,
};
use crate::rng::{RandomSource, random_in, random_nonzero_id};
use crate::sos::{Offer, Peek, SosKey, SosStore, StoredBeacon};
use crate::time::{Instant, Now};
use crate::wire::{
    Ack, AckKind, CancelReason, FLAG_ACK_REQUESTED, Frame, Hello, Location, MessageType, Payload,
    Sos, SosCancel, SosKind, Status, StatusCode, TTL_OFFSET, Text, signed_region,
};

/// Something the platform must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Frames are waiting on this link; call `poll_transmit` for it.
    LinkReady(LinkId),
    /// Close this link (misbehaving, idle, or a third link with one key).
    Disconnect(LinkId),
}

/// Something the application should show or know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// This build or verifier does not authenticate messages. The
    /// application must show a persistent warning.
    InsecureBuild,
    /// A new incident or a newer beacon of a known incident.
    SosReceived {
        /// Sender key id (pinned for the incident).
        sender: KeyId,
        /// Incident id.
        incident_id: IncidentId,
        /// Beacon contents.
        sos: Sos,
        /// Sender timestamp.
        timestamp: u32,
        /// Seconds between the timestamp and the local wall clock (0 if ahead).
        age_s: u32,
        /// The sender's clock is ahead of ours by more than the threshold.
        clock_suspect: bool,
        /// Link it arrived on.
        link: LinkId,
        /// The sender is the directly connected peer.
        first_hop: bool,
        /// Older than `freshness_past_s` but within `sos_display_window_s`:
        /// shown as "signal from N minutes ago", never relayed or stored by
        /// this node (`docs/INTEGRATION.md`).
        late: bool,
    },
    /// A verified cancel removed an incident (authenticated builds only).
    SosCancelled {
        /// Sender key id.
        sender: KeyId,
        /// Incident id.
        incident_id: IncidentId,
        /// Reason.
        reason: CancelReason,
    },
    /// A cancel was received but not honored, because frames are not
    /// authenticated (design decision Q8). Show it as unverified.
    SosCancelClaimed {
        /// Sender key id.
        sender: KeyId,
        /// Incident id.
        incident_id: IncidentId,
        /// Reason.
        reason: CancelReason,
    },
    /// A STATUS message.
    StatusReceived {
        /// Sender key id.
        sender: KeyId,
        /// Contents (untrusted; never auto-link).
        status: Status,
        /// Sender timestamp.
        timestamp: u32,
        /// Seconds between the timestamp and the local wall clock.
        age_s: u32,
        /// Sender clock ahead of ours.
        clock_suspect: bool,
        /// Link it arrived on.
        link: LinkId,
    },
    /// An acknowledgment of this node's active SOS.
    AckReceived {
        /// HEARD (a neighbor received it) or RESPONDER (a person saw it).
        kind: AckKind,
        /// Key id of the acknowledging device.
        from: KeyId,
        /// The acknowledged incident.
        incident_id: IncidentId,
        /// Highest beacon sequence the acknowledger saw.
        sos_seq: u16,
        /// Link it arrived on.
        link: LinkId,
    },
    /// The number of links changed. Only the latest is kept while unpolled.
    PeersChanged {
        /// Links now up.
        count: usize,
    },
    /// The application did not poll in time and `count` events were
    /// dropped since the last such marker (STATUS and ACK first, SOS and
    /// SOS_CANCEL last). Resynchronize the SOS list from
    /// [`Node::stored_sos`] (`docs/INTEGRATION.md`). At most one marker is
    /// pending; it is not counted against `max_pending_events`.
    EventsDropped {
        /// Events dropped.
        count: u64,
    },
}

/// An SOS this node holds, for rebuilding the application's SOS list
/// (after `AppEvent::EventsDropped` or an app restart).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSos {
    /// Sender key id.
    pub sender: KeyId,
    /// Incident id.
    pub incident_id: IncidentId,
    /// Latest beacon contents.
    pub sos: Sos,
    /// Sender timestamp of that beacon.
    pub timestamp: u32,
    /// Seconds between the timestamp and the local wall clock.
    pub age_s: u32,
}

/// Contents of an SOS to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SosRequest {
    /// Kind of emergency.
    pub kind: SosKind,
    /// People count (0 unknown, 255 many).
    pub people: u8,
    /// Battery percent or 255.
    pub battery: u8,
    /// Location, only if the user chose to include it.
    pub location: Option<Location>,
}

/// Contents of a STATUS to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRequest {
    /// Code.
    pub code: StatusCode,
    /// Optional location.
    pub location: Option<Location>,
    /// Optional text.
    pub text: Option<Text>,
}

/// Reference to a received SOS, for a responder ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SosRef {
    /// Sender key id.
    pub sender: KeyId,
    /// Incident id.
    pub incident_id: IncidentId,
    /// Highest `sos_seq` seen.
    pub sos_seq: u16,
}

/// Why a send command failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// An incident is already active (or being cancelled).
    IncidentActive,
    /// No incident is active.
    NoActiveIncident,
    /// The frame could not be encoded.
    Encode(EncodeError),
    /// The signer failed.
    Sign(SignError),
}

/// Why a node could not be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeError {
    /// Invalid configuration.
    Config(ConfigError),
    /// The initial key rotation failed.
    Sign(SignError),
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// PDUs passed to `handle_pdu`.
    pub pdus_received: u64,
    /// PDUs for a link that is not up.
    pub unknown_link: u64,
    /// Complete frames reassembled.
    pub frames_received: u64,
    /// Malformed PDUs or frames.
    pub malformed: u64,
    /// Dropped by per-link byte or frame budgets or HELLO spacing.
    pub rate_limited: u64,
    /// Fragments discarded because an earlier fragment of the same frame was
    /// dropped by this node's byte budget (not counted as malformed).
    pub budget_dropped_fragments: u64,
    /// Byte-identical duplicates (signed region).
    pub duplicates: u64,
    /// Different frames reusing a seen `(sender_key_id, message_id)`.
    pub id_conflicts: u64,
    /// Signature verifications performed (valid or not).
    pub verifications: u64,
    /// Failed verification.
    pub invalid_signature: u64,
    /// Outside the freshness window.
    pub stale: u64,
    /// Dropped by per-key origination limits.
    pub origin_limited: u64,
    /// ACKs referencing an ACK.
    pub ack_of_ack: u64,
    /// SOS beacons older than the stored one, or of a cancelled incident.
    pub superseded: u64,
    /// SOS older than the relay window shown as late (never relayed).
    pub late_shown: u64,
    /// Frames that passed every check and entered the dedup cache.
    pub accepted: u64,
    /// Relays scheduled (first relays and TTL upgrades).
    pub relays_scheduled: u64,
    /// Relay transmissions performed (each may go to several links).
    pub relayed: u64,
    /// Relays cancelled by duplicate suppression.
    pub relay_suppressed: u64,
    /// Relays or store-and-forward sends dropped by the global budget
    /// (relays now wait for it; see `relay_share_dropped`).
    pub relay_budget_dropped: u64,
    /// Relays or store-and-forward sends waiting for the relay budget that
    /// were dropped because their ingress link's share of the scheduler was
    /// full.
    pub relay_share_dropped: u64,
    /// Queued frames not sent because the peer had already sent us the
    /// same frame.
    pub tx_skipped: u64,
    /// TTL-upgrade relays scheduled.
    pub upgrades: u64,
    /// Frames dropped from or refused by full queues.
    pub queue_dropped: u64,
    /// Events dropped because the application did not poll (all classes;
    /// see [`Node::dropped_events`]).
    pub events_dropped: u64,
    /// Calls whose monotonic time went backwards.
    pub clock_regressions: u64,
    /// Key rotations.
    pub key_rotations: u64,
    /// Stored SOS beacons sent to new links.
    pub stored_forwarded: u64,
    /// Links refused because `MAX_LINKS_PER_KEY` other links already
    /// announce the same key.
    pub duplicate_key_rejected: u64,
    /// HELLOs announcing a changed key, dropped by the per-link rekey limit.
    pub hello_rekey_limited: u64,
}

/// Counts of one clock anomaly, per message type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerType {
    /// SOS.
    pub sos: u64,
    /// SOS_CANCEL.
    pub sos_cancel: u64,
    /// ACK (HEARD and RESPONDER).
    pub ack: u64,
    /// STATUS.
    pub status: u64,
    /// HELLO.
    pub hello: u64,
}

impl PerType {
    fn bump(&mut self, t: MessageType) {
        let c = match t {
            MessageType::Sos => &mut self.sos,
            MessageType::SosCancel => &mut self.sos_cancel,
            MessageType::Ack => &mut self.ack,
            MessageType::Status => &mut self.status,
            MessageType::Hello => &mut self.hello,
        };
        bump(c);
    }

    /// Sum over all types.
    pub fn total(&self) -> u64 {
        self.sos
            .saturating_add(self.sos_cancel)
            .saturating_add(self.ack)
            .saturating_add(self.status)
            .saturating_add(self.hello)
    }
}

/// Frames with a valid signature whose timestamp fell outside the
/// freshness window (`freshness_past_s` before to `freshness_future_s`
/// after the local wall clock). Many of them, from several senders, suggest
/// that this device's clock is wrong (`docs/INTEGRATION.md`, Clock). They
/// are counted only; relay behavior does not depend on them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClockStats {
    /// Older than the window. Includes SOS and SOS_CANCEL shown or applied
    /// as late (`AppEvent::SosReceived { late: true }`).
    pub too_old: PerType,
    /// Newer than the window (sender clock ahead, or ours behind).
    pub too_new: PerType,
    /// Inside the window but ahead of the local clock by more than
    /// `clock_suspect_future_s` (delivered with `clock_suspect`).
    pub ahead_suspect: PerType,
}

/// Current sizes of bounded structures (for tests and fuzzing).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sizes {
    /// Links up.
    pub peers: usize,
    /// Dedup entries, critical partition.
    pub dedup_critical: usize,
    /// Dedup entries, normal partition.
    pub dedup_normal: usize,
    /// SOS store entries.
    pub sos_store: usize,
    /// Frames waiting in all link queues.
    pub queued_frames: usize,
    /// Relays waiting for their jitter timer.
    pub pending_relays: usize,
    /// Relays and store-and-forward sends waiting for the relay budget.
    pub relay_ready: usize,
    /// Keys tracked by origination limits.
    pub origin_keys: usize,
    /// Events not yet polled.
    pub events: usize,
    /// Actions not yet polled.
    pub actions: usize,
    /// Bytes buffered in reassemblers.
    pub reassembly_bytes: usize,
}

#[derive(Debug, Clone)]
struct PendingRelay {
    frame: Arc<[u8]>,
    priority: Priority,
    due: Instant,
    upgrade: bool,
    flow: Flow,
}

/// A relay (or store-and-forward send) waiting for the relay budget.
#[derive(Debug, Clone)]
struct ReadyRelay {
    /// Dedup key; `None` for store-and-forward copies.
    key: Option<DedupKey>,
    frame: Arc<[u8]>,
    priority: Priority,
    upgrade: bool,
    /// Store-and-forward: the one link to send on.
    target: Option<LinkId>,
}

#[derive(Debug, Clone)]
struct CancelState {
    reason: CancelReason,
    started: Instant,
    sent: usize,
    next: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Incident {
    id: IncidentId,
    seq: u16,
    started: Instant,
    beacons_sent: usize,
    last_beacon: Instant,
    next_beacon: Option<Instant>,
    request: SosRequest,
    last_frame: Arc<[u8]>,
    cancel: Option<CancelState>,
}

/// An own frame, encoded and signed.
#[derive(Debug, Clone)]
struct Own {
    key: DedupKey,
    frame: Arc<[u8]>,
    digest: Digest,
    msg_type: MessageType,
    ttl: u8,
    priority: Priority,
    partition: Option<Partition>,
}

fn with_ttl(bytes: &[u8], ttl: u8) -> Arc<[u8]> {
    let mut v = bytes.to_vec();
    if let Some(b) = v.get_mut(TTL_OFFSET) {
        *b = ttl;
    }
    Arc::from(v)
}

/// Time of the `index`-th scheduled send (`started + offsets[index]`), or
/// `None` when the offsets are used up. If that time has already passed
/// (the node was suspended or time jumped), the send is placed one gap
/// (`offsets[index] - offsets[index - 1]`) after `now` instead, so repeats
/// keep their spacing and never come out in a burst, and `poll_timeout`
/// never reports a deadline in the past.
fn next_offset(offsets: &[u64], index: usize, started: Instant, now: Instant) -> Option<Instant> {
    let off = *offsets.get(index)?;
    let at = started.saturating_add_millis(off);
    if at > now {
        return Some(at);
    }
    let prev = index
        .checked_sub(1)
        .and_then(|i| offsets.get(i))
        .copied()
        .unwrap_or(0);
    Some(now.saturating_add_millis(off.saturating_sub(prev).max(1)))
}

fn bump(c: &mut u64) {
    *c = c.saturating_add(1);
}

/// A Bonghwa node. Single-threaded; the platform calls it from one serial
/// queue.
pub struct Node<R, V, S> {
    config: Config,
    rng: R,
    verifier: V,
    signer: S,
    now: Now,
    peers: PeerTable,
    dedup: DedupCache,
    sos: SosStore,
    origin: KeyedLimiter<(KeyId, u8)>,
    relay_budget: TokenBucket,
    key_rotated_at: Instant,
    incident: Option<Incident>,
    pending: BTreeMap<DedupKey, PendingRelay>,
    timers: BTreeSet<(Instant, DedupKey)>,
    /// Relays waiting for the relay budget, per flow (ingress link).
    ready: [VecDeque<ReadyRelay>; NUM_FLOWS],
    /// Next flow in round-robin order.
    ready_rr: usize,
    actions: VecDeque<Action>,
    events: EventQueue,
    stats: NodeStats,
    clock: ClockStats,
}

impl<R: RandomSource, V: Verifier, S: Signer> Node<R, V, S> {
    /// Creates a node. Rotates the signer's key immediately, so no key is
    /// reused across restarts.
    pub fn new(
        config: Config,
        now: Now,
        rng: R,
        verifier: V,
        signer: S,
    ) -> Result<Self, NodeError> {
        config.validate().map_err(NodeError::Config)?;
        let mut node = Self {
            peers: PeerTable::new(config.max_links),
            dedup: DedupCache::new(
                config.dedup_critical_capacity,
                config.dedup_normal_capacity,
                config.dedup_ttl_ms,
                config.link_quota_percent,
            ),
            sos: SosStore::new(
                config.sos_store_capacity,
                config.effective_sos_store_ttl_ms(),
                config.link_quota_percent,
            ),
            origin: KeyedLimiter::new(config.origin_table_capacity),
            relay_budget: TokenBucket::new(config.relay_budget, now.mono),
            key_rotated_at: now.mono,
            incident: None,
            pending: BTreeMap::new(),
            timers: BTreeSet::new(),
            ready: core::array::from_fn(|_| VecDeque::new()),
            ready_rr: 0,
            actions: VecDeque::new(),
            events: EventQueue::new(config.max_pending_events),
            stats: NodeStats::default(),
            clock: ClockStats::default(),
            config,
            rng,
            verifier,
            signer,
            now,
        };
        node.signer.rotate(&mut node.rng).map_err(NodeError::Sign)?;
        if cfg!(feature = "unauthenticated") || !node.verifier.authenticates() {
            node.events.push(AppEvent::InsecureBuild);
        }
        Ok(node)
    }

    // ------------------------------------------------------------------
    // Accessors
    // ------------------------------------------------------------------

    /// The current sender key id.
    pub fn key_id(&self) -> KeyId {
        KeyId::from_public_key(&self.signer.public_key())
    }

    /// The active incident, if any.
    pub fn active_incident(&self) -> Option<IncidentId> {
        self.incident.as_ref().map(|i| i.id)
    }

    /// Counters.
    pub fn stats(&self) -> NodeStats {
        NodeStats {
            events_dropped: self.events.dropped().total(),
            ..self.stats
        }
    }

    /// Verified frames outside the freshness window, per type. The app may
    /// use it to suggest checking the device's time settings
    /// (`docs/INTEGRATION.md`, Clock).
    pub fn clock_stats(&self) -> ClockStats {
        self.clock
    }

    /// Events dropped because the application did not poll, per class.
    pub fn dropped_events(&self) -> DroppedEvents {
        self.events.dropped()
    }

    /// Dedup counters.
    pub fn dedup_stats(&self) -> crate::dedup::DedupStats {
        self.dedup.stats()
    }

    /// True if the SOS store holds an active beacon of this incident (it
    /// will be offered to new links).
    pub fn has_stored_sos(&self, sender: KeyId, incident: IncidentId) -> bool {
        self.sos.has_active(&SosKey { sender, incident })
    }

    /// Active SOS incidents held in memory (cancelled ones excluded), for
    /// rebuilding the application's SOS list. Only beacons this node stored
    /// are listed.
    pub fn stored_sos(&self, now: Now) -> Vec<StoredSos> {
        self.sos
            .active(now.unix.0, self.display_window_s())
            .into_iter()
            .filter_map(|(k, b)| {
                let frame = Frame::decode(&b.frame).ok()?;
                let Payload::Sos(sos) = frame.payload else {
                    return None;
                };
                Some(StoredSos {
                    sender: k.sender,
                    incident_id: k.incident,
                    sos,
                    timestamp: b.timestamp,
                    age_s: now.unix.0.saturating_sub(b.timestamp),
                })
            })
            .collect()
    }

    /// SOS store counters.
    pub fn sos_store_stats(&self) -> crate::sos::SosStoreStats {
        self.sos.stats()
    }

    /// Dedup occupancy per peer slot for a partition.
    pub fn dedup_occupancy(&self, partition: Partition) -> [usize; crate::dedup::MAX_SLOTS] {
        self.dedup.occupancy_by_slot(partition)
    }

    /// SOS store occupancy per peer slot.
    pub fn sos_occupancy(&self) -> [usize; crate::dedup::MAX_SLOTS] {
        self.sos.occupancy_by_slot()
    }

    /// Sizes of bounded structures.
    pub fn sizes(&self) -> Sizes {
        Sizes {
            peers: self.peers.len(),
            dedup_critical: self.dedup.len(Partition::Critical),
            dedup_normal: self.dedup.len(Partition::Normal),
            sos_store: self.sos.len(),
            queued_frames: self.queued_total(),
            pending_relays: self.pending.len(),
            relay_ready: self.ready.iter().map(VecDeque::len).sum(),
            origin_keys: self.origin.len(),
            events: self.events.len(),
            actions: self.actions.len(),
            reassembly_bytes: self
                .peers
                .iter()
                .map(|p| p.reassembler.buffered_len())
                .sum(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Key id announced in the last accepted HELLO on `link`. Not
    /// authenticated to the link until Phase 2: do not base security
    /// decisions on it.
    pub fn peer_key(&self, link: LinkId) -> Option<KeyId> {
        self.peers.get(link).and_then(|p| p.hello_key)
    }

    /// Counters of one link.
    pub fn peer_stats(&self, link: LinkId) -> Option<crate::peers::PeerStats> {
        self.peers.get(link).map(|p| p.stats)
    }

    // ------------------------------------------------------------------
    // Time and output queues
    // ------------------------------------------------------------------

    fn observe(&mut self, now: Now) -> Now {
        let mono = if now.mono < self.now.mono {
            bump(&mut self.stats.clock_regressions);
            self.now.mono
        } else {
            now.mono
        };
        self.now = Now {
            mono,
            unix: now.unix,
        };
        self.now
    }

    fn push_event(&mut self, e: AppEvent) {
        self.events.push(e);
    }

    fn push_action(&mut self, a: Action) {
        if self.actions.contains(&a) {
            return;
        }
        if self.actions.len() >= self.config.max_pending_events {
            self.actions.pop_front();
        }
        self.actions.push_back(a);
    }

    fn request_disconnect(&mut self, link: LinkId) {
        if let Some(p) = self.peers.get_mut(link)
            && !p.disconnect_requested
        {
            p.disconnect_requested = true;
            self.push_action(Action::Disconnect(link));
        }
    }

    /// Next action for the platform.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// Next application event.
    pub fn poll_event(&mut self) -> Option<AppEvent> {
        self.events.pop()
    }

    /// Writes the next PDU for `link` into `buf` and returns its length.
    /// Call while the link can accept writes, until it returns `None`.
    /// `buf` should hold at least the link's `max_write_len` bytes.
    ///
    /// Frames are paced to the peer's per-link frame budgets
    /// (`link_tx_critical_frames`, `link_tx_normal_frames`). When frames
    /// wait only for pacing, this returns `None` and the node later emits
    /// `Action::LinkReady` for the link (see `poll_timeout`).
    pub fn poll_transmit(&mut self, now: Now, link: LinkId, buf: &mut [u8]) -> Option<usize> {
        let mono = self.observe(now).mono;
        let dedup = &self.dedup;
        let peer = self.peers.get_mut(link)?;
        let bit = slot_bit(peer.slot);
        let crate::peers::Peer {
            queue,
            tx_critical,
            tx_normal,
            tx_wake,
            ..
        } = peer;
        let mut skipped = 0u64;
        let written = queue.write_next(buf, &mut |q: &Queued| {
            let known = q
                .key
                .is_some_and(|k| dedup.get(&k).is_some_and(|e| e.seen_links & bit != 0));
            if known {
                skipped += 1;
                return Decision::Skip;
            }
            let bucket = match tx_class(&q.frame) {
                TxClass::Critical => &mut *tx_critical,
                TxClass::Normal => &mut *tx_normal,
            };
            if bucket.try_take(mono, 1) {
                Decision::Send
            } else {
                Decision::Wait
            }
        });
        *tx_wake = None;
        if written.is_none() && !queue.is_empty() {
            let (crit, normal) = queue.waiting_tx_classes();
            let wait = [
                (crit, tx_critical.millis_until(mono, 1)),
                (normal, tx_normal.millis_until(mono, 1)),
            ]
            .into_iter()
            .filter(|(w, ms)| *w && *ms > 0)
            .map(|(_, ms)| ms)
            .min();
            *tx_wake = wait.map(|ms| mono.saturating_add_millis(ms));
        }
        self.stats.tx_skipped = self.stats.tx_skipped.saturating_add(skipped);
        written
    }

    /// When `handle_timeout` must be called next (monotonic).
    pub fn poll_timeout(&self) -> Option<Instant> {
        let mut t: Vec<Instant> = Vec::new();
        if let Some((due, _)) = self.timers.first() {
            t.push(*due);
        }
        match &self.incident {
            Some(inc) => {
                t.extend(inc.next_beacon);
                t.extend(inc.cancel.as_ref().and_then(|c| c.next));
            }
            None => t.push(
                self.key_rotated_at
                    .saturating_add_millis(self.config.key_rotation_ms),
            ),
        }
        if self.ready.iter().any(|q| !q.is_empty()) {
            let ms = self.relay_budget.millis_until(self.now.mono, 1).max(1);
            t.push(self.now.mono.saturating_add_millis(ms));
        }
        for p in self.peers.iter() {
            t.extend(p.tx_wake);
            t.push(p.next_hello);
            if !p.disconnect_requested {
                t.push(
                    p.last_rx
                        .saturating_add_millis(self.config.peer_idle_timeout_ms),
                );
            }
            t.extend(p.reassembler.deadline());
        }
        t.extend(self.dedup.next_expiry());
        t.extend(self.sos.next_expiry());
        t.into_iter().min()
    }

    // ------------------------------------------------------------------
    // Links
    // ------------------------------------------------------------------

    /// A link came up. `max_write_len` is the negotiated ATT MTU minus 3.
    pub fn link_up(
        &mut self,
        now: Now,
        link: LinkId,
        max_write_len: u16,
        role: LinkRole,
    ) -> Result<(), LinkRejected> {
        let now = self.observe(now);
        let interval = self.config.hello_interval_ms;
        let peer = self.peers.insert(
            now.mono,
            &self.config,
            link,
            usize::from(max_write_len),
            role,
        )?;
        peer.next_hello = now.mono.saturating_add_millis(interval);
        self.send_hello(now, link);
        let count = self.peers.len();
        self.push_event(AppEvent::PeersChanged { count });
        Ok(())
    }

    /// A link went down.
    pub fn link_down(&mut self, now: Now, link: LinkId) {
        self.observe(now);
        if let Some(p) = self.peers.remove(link) {
            self.dedup.forget_slot(p.slot);
            self.sos.forget_slot(p.slot);
            // The slot may be reused by a new link: frames that arrived on
            // this one are scheduled as `Other` from now on.
            let gone = Flow::Ingress(p.slot);
            for peer in self.peers.iter_mut() {
                peer.queue.retag(gone, Flow::Other);
            }
            for q in &mut self.ready {
                q.retain(|r| r.target != Some(link));
            }
            let moved = self
                .ready
                .get_mut(gone.index())
                .map(core::mem::take)
                .unwrap_or_default();
            for r in moved {
                self.push_ready(Flow::Other, r);
            }
            self.actions.retain(|a| match a {
                Action::LinkReady(l) | Action::Disconnect(l) => *l != link,
            });
            let count = self.peers.len();
            self.push_event(AppEvent::PeersChanged { count });
        }
    }

    // ------------------------------------------------------------------
    // Receive pipeline
    // ------------------------------------------------------------------

    /// A PDU arrived on `link`.
    pub fn handle_pdu(&mut self, now: Now, link: LinkId, pdu: &[u8]) {
        let now = self.observe(now);
        bump(&mut self.stats.pdus_received);
        let Some(peer) = self.peers.get_mut(link) else {
            bump(&mut self.stats.unknown_link);
            return;
        };
        peer.last_rx = now.mono;
        let cost = u32::try_from(pdu.len()).unwrap_or(u32::MAX);
        if !peer.bytes.try_take(now.mono, cost) {
            bump(&mut peer.stats.bytes_limited);
            bump(&mut self.stats.rate_limited);
            peer.reassembler.drop_for_budget(now.mono, pdu);
            return;
        }
        match peer.reassembler.push(now.mono, pdu) {
            Err(_) => self.note_malformed(now, link),
            Ok(Push::Incomplete) => {}
            Ok(Push::Skipped) => {
                bump(&mut peer.stats.budget_dropped_fragments);
                bump(&mut self.stats.budget_dropped_fragments);
            }
            Ok(Push::Complete(bytes)) => self.handle_frame(now, link, &bytes),
        }
    }

    fn note_malformed(&mut self, now: Now, link: LinkId) {
        bump(&mut self.stats.malformed);
        let window = self.config.malformed_window_ms;
        let limit = self.config.malformed_limit;
        let Some(peer) = self.peers.get_mut(link) else {
            return;
        };
        bump(&mut peer.stats.malformed);
        peer.malformed.push_back(now.mono);
        while peer
            .malformed
            .front()
            .is_some_and(|t| now.mono.saturating_millis_since(*t) >= window)
        {
            peer.malformed.pop_front();
        }
        while peer.malformed.len() > limit.saturating_add(1) {
            peer.malformed.pop_front();
        }
        if peer.malformed.len() > limit {
            self.request_disconnect(link);
        }
    }

    fn handle_frame(&mut self, now: Now, link: LinkId, bytes: &[u8]) {
        bump(&mut self.stats.frames_received);
        let Some(peer) = self.peers.get_mut(link) else {
            return;
        };
        let slot = peer.slot;
        // The frame budget is charged from the raw type byte, before the
        // frame is decoded or verified. Unknown or missing types are
        // charged to the normal budget (and then fail to decode).
        let allowed = match tx_class(bytes) {
            TxClass::Critical => peer.critical.try_take(now.mono, 1),
            TxClass::Normal => peer.normal.try_take(now.mono, 1),
        };
        if !allowed {
            bump(&mut peer.stats.frames_limited);
            bump(&mut self.stats.rate_limited);
            return;
        }
        let Ok(frame) = Frame::decode(bytes) else {
            self.note_malformed(now, link);
            return;
        };
        let Ok(region) = signed_region(bytes) else {
            self.note_malformed(now, link);
            return;
        };
        if frame.payload.is_link_local() {
            self.handle_link_local(now, link, &frame, &region);
            return;
        }

        let eff_ttl = frame.ttl.min(max_ttl(&frame.payload));
        let dg = digest(&region);
        let key = DedupKey {
            sender: frame.sender_key_id,
            message_id: frame.message_id,
        };
        let prio = priority(&frame.payload);

        // Duplicate path: lookup only, never insert.
        if let Some(e) = self.dedup.get(&key) {
            let identical = e.digest == dg;
            self.handle_duplicate(now, slot, key, dg, eff_ttl, bytes, prio);
            if identical && let Payload::Sos(sos) = &frame.payload {
                // Counts toward "confirmed by several links" for
                // store-and-forward selection.
                let skey = SosKey {
                    sender: frame.sender_key_id,
                    incident: sos.incident_id,
                };
                self.sos.note_link(&skey, slot);
            }
            return;
        }

        bump(&mut self.stats.verifications);
        if self.verifier.verify(&frame, &region) == Verdict::Invalid {
            if let Some(p) = self.peers.get_mut(link) {
                bump(&mut p.stats.invalid_signature);
            }
            bump(&mut self.stats.invalid_signature);
            return;
        }

        let fresh = freshness(
            frame.timestamp,
            now.unix.0,
            self.config.freshness_past_s,
            self.config.freshness_future_s,
            self.config.clock_suspect_future_s,
        );
        self.note_clock(fresh, frame.msg_type());
        let (clock_suspect, late) = match fresh {
            Freshness::Fresh { clock_suspect } => (clock_suspect, false),
            Freshness::TooOld if self.within_display_window(&frame, now) => (false, true),
            Freshness::TooOld | Freshness::TooNew => {
                bump(&mut self.stats.stale);
                return;
            }
        };

        if let Payload::Ack(a) = &frame.payload {
            let referenced = DedupKey {
                sender: a.ref_sender_key_id,
                message_id: a.ref_message_id,
            };
            if self
                .dedup
                .get(&referenced)
                .is_some_and(|e| e.msg_type == MessageType::Ack)
            {
                bump(&mut self.stats.ack_of_ack);
                return;
            }
        }

        let rate = self.origin_rate(&frame.payload);
        let class = origin_class(&frame.payload);
        if !self
            .origin
            .try_take(now.mono, (frame.sender_key_id, class), rate, 1)
        {
            bump(&mut self.stats.origin_limited);
            return;
        }

        let Some(part) = partition(&frame.payload) else {
            return;
        };
        let entry = Entry {
            digest: dg,
            msg_type: frame.msg_type(),
            inserted: now.mono,
            best_ttl: eff_ttl,
            relays: 0,
            upgraded: false,
            dup_sources: 0,
            seen_links: slot_bit(slot),
            source_slot: Some(slot),
        };
        let inserted = self.dedup.insert(now.mono, key, part, entry);
        self.drop_removed_relays();
        match inserted {
            Ok(()) => bump(&mut self.stats.accepted),
            Err(InsertError::Duplicate) => return,
        }

        if late {
            self.deliver_late(now, link, slot, &frame);
            return;
        }
        let relay = self.deliver(now, link, slot, &frame, bytes, dg, eff_ttl, clock_suspect);
        if relay && eff_ttl > 0 {
            let frame = with_ttl(bytes, eff_ttl - 1);
            self.schedule_relay(now, key, frame, prio, false, Flow::Ingress(slot));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_duplicate(
        &mut self,
        now: Now,
        slot: u8,
        key: DedupKey,
        dg: Digest,
        eff_ttl: u8,
        bytes: &[u8],
        prio: Priority,
    ) {
        let Some(seen) = self.dedup.get(&key).map(|e| e.seen_links) else {
            return;
        };
        let new_source = self.is_new_source(seen, slot);
        let Some(e) = self.dedup.get_mut(&key) else {
            return;
        };
        if e.digest != dg {
            bump(&mut self.stats.id_conflicts);
            return;
        }
        bump(&mut self.stats.duplicates);
        e.seen_links |= slot_bit(slot);
        if new_source {
            e.dup_sources = e.dup_sources.saturating_add(1);
        }
        if eff_ttl <= e.best_ttl {
            return;
        }
        e.best_ttl = eff_ttl;
        if let Some(p) = self.pending.get_mut(&key) {
            // The first relay has not fired yet: send it with the higher TTL.
            p.frame = with_ttl(bytes, eff_ttl - 1);
            return;
        }
        if e.upgraded || e.relays >= MAX_RELAYS_PER_FRAME || eff_ttl == 0 {
            return;
        }
        e.upgraded = true;
        bump(&mut self.stats.upgrades);
        let frame = with_ttl(bytes, eff_ttl - 1);
        self.schedule_relay(now, key, frame, prio, true, Flow::Ingress(slot));
    }

    /// True if a copy arriving on `slot` comes from a source not yet in
    /// `seen` (slots that already sent this frame): neither the same link
    /// nor another link announcing the same HELLO key. The HELLO key is not
    /// authenticated before Phase 2; a link that lies about it can only make
    /// its own copies count less, never more.
    fn is_new_source(&self, seen: u16, slot: u8) -> bool {
        if seen & slot_bit(slot) != 0 {
            return false;
        }
        let Some(key) = self
            .peers
            .iter()
            .find(|p| p.slot == slot)
            .and_then(|p| p.hello_key)
        else {
            return true;
        };
        !self
            .peers
            .iter()
            .any(|p| p.slot != slot && seen & slot_bit(p.slot) != 0 && p.hello_key == Some(key))
    }

    /// Counts a verified frame's timestamp check (`ClockStats`).
    fn note_clock(&mut self, f: Freshness, t: MessageType) {
        match f {
            Freshness::TooOld => self.clock.too_old.bump(t),
            Freshness::TooNew => self.clock.too_new.bump(t),
            Freshness::Fresh {
                clock_suspect: true,
            } => self.clock.ahead_suspect.bump(t),
            Freshness::Fresh {
                clock_suspect: false,
            } => {}
        }
    }

    fn origin_rate(&self, payload: &Payload) -> Rate {
        match payload {
            Payload::Sos(_) => self.config.origin_sos,
            Payload::SosCancel(_) => self.config.origin_cancel,
            Payload::Ack(_) => self.config.origin_ack,
            Payload::Status(_) | Payload::Hello(_) => self.config.origin_status,
        }
    }

    fn is_my_incident(&self, sender: KeyId, incident: IncidentId) -> bool {
        self.incident.as_ref().is_some_and(|i| i.id == incident) && sender == self.key_id()
    }

    /// Delivers a newly accepted frame. Returns whether to relay it.
    #[allow(clippy::too_many_arguments)]
    fn deliver(
        &mut self,
        now: Now,
        link: LinkId,
        slot: u8,
        frame: &Frame,
        bytes: &[u8],
        dg: Digest,
        eff_ttl: u8,
        clock_suspect: bool,
    ) -> bool {
        let age_s = now.unix.0.saturating_sub(frame.timestamp);
        let sender = frame.sender_key_id;
        match &frame.payload {
            Payload::Sos(sos) => {
                let skey = SosKey {
                    sender,
                    incident: sos.incident_id,
                };
                let beacon = StoredBeacon {
                    frame: with_ttl(bytes, eff_ttl),
                    seq: sos.sos_seq,
                    digest: dg,
                    timestamp: frame.timestamp,
                    ttl: eff_ttl,
                };
                match self.sos.offer(now.mono, skey, beacon, Some(slot)) {
                    Offer::New | Offer::Updated | Offer::Rejected => {
                        let first_hop = self
                            .peers
                            .get(link)
                            .is_some_and(|p| p.hello_key == Some(sender));
                        self.push_event(AppEvent::SosReceived {
                            sender,
                            incident_id: sos.incident_id,
                            sos: *sos,
                            timestamp: frame.timestamp,
                            age_s,
                            clock_suspect,
                            link,
                            first_hop,
                            late: false,
                        });
                        if first_hop {
                            self.send_heard(now, link, sender, sos.incident_id, sos.sos_seq);
                        }
                        true
                    }
                    Offer::Superseded | Offer::Cancelled => {
                        bump(&mut self.stats.superseded);
                        false
                    }
                }
            }
            Payload::SosCancel(c) => {
                let skey = SosKey {
                    sender,
                    incident: c.incident_id,
                };
                if self.verifier.authenticates() {
                    self.sos.cancel(now.mono, skey, Some(slot));
                    self.push_event(AppEvent::SosCancelled {
                        sender,
                        incident_id: c.incident_id,
                        reason: c.reason,
                    });
                } else {
                    self.push_event(AppEvent::SosCancelClaimed {
                        sender,
                        incident_id: c.incident_id,
                        reason: c.reason,
                    });
                }
                true
            }
            Payload::Status(s) => {
                self.push_event(AppEvent::StatusReceived {
                    sender,
                    status: s.clone(),
                    timestamp: frame.timestamp,
                    age_s,
                    clock_suspect,
                    link,
                });
                true
            }
            Payload::Ack(a) => {
                if self.is_my_incident(a.ref_sender_key_id, a.ref_message_id) {
                    self.push_event(AppEvent::AckReceived {
                        kind: a.kind,
                        from: sender,
                        incident_id: a.ref_message_id,
                        sos_seq: a.ref_sos_seq,
                        link,
                    });
                }
                true
            }
            Payload::Hello(_) => false,
        }
    }

    fn handle_link_local(&mut self, now: Now, link: LinkId, frame: &Frame, region: &[u8]) {
        bump(&mut self.stats.verifications);
        if self.verifier.verify(frame, region) == Verdict::Invalid {
            if let Some(p) = self.peers.get_mut(link) {
                bump(&mut p.stats.invalid_signature);
            }
            bump(&mut self.stats.invalid_signature);
            return;
        }
        // Link-local frames are not cached, so the freshness window is the
        // only bound on replaying them onto another link. Within the window
        // a replayed HELLO is still accepted (Noise in Phase 2
        // binds HELLO to the link).
        let fresh = freshness(
            frame.timestamp,
            now.unix.0,
            self.config.freshness_past_s,
            self.config.freshness_future_s,
            self.config.clock_suspect_future_s,
        );
        self.note_clock(fresh, frame.msg_type());
        if !matches!(fresh, Freshness::Fresh { .. }) {
            bump(&mut self.stats.stale);
            return;
        }
        match &frame.payload {
            Payload::Hello(_) => {
                let min_gap = self.config.hello_min_interval_ms;
                let Some(peer) = self.peers.get_mut(link) else {
                    return;
                };
                // The frame was already charged to the link frame budget.
                // A HELLO announcing a new key (after rotation) may arrive
                // inside the spacing interval; such HELLOs are bounded by the
                // per-link rekey bucket instead.
                let changes_key = peer.hello_key.is_some_and(|k| k != frame.sender_key_id);
                if changes_key {
                    if !peer.rekey.try_take(now.mono, 1) {
                        bump(&mut peer.stats.hello_rekey_limited);
                        bump(&mut self.stats.hello_rekey_limited);
                        bump(&mut self.stats.rate_limited);
                        return;
                    }
                } else if peer
                    .last_hello_rx
                    .is_some_and(|t| now.mono.saturating_millis_since(t) < min_gap)
                {
                    bump(&mut self.stats.rate_limited);
                    return;
                }
                if peer.hello_key != Some(frame.sender_key_id)
                    && self.key_links_full(link, frame.sender_key_id)
                {
                    bump(&mut self.stats.duplicate_key_rejected);
                    self.request_disconnect(link);
                    return;
                }
                let Some(peer) = self.peers.get_mut(link) else {
                    return;
                };
                let first = peer.hello_key.is_none();
                peer.hello_key = Some(frame.sender_key_id);
                peer.last_hello_rx = Some(now.mono);
                if first {
                    self.forward_to_new_link(now, link, frame.sender_key_id);
                }
            }
            Payload::Ack(a)
                if a.kind == AckKind::Heard
                    && self.is_my_incident(a.ref_sender_key_id, a.ref_message_id) =>
            {
                self.push_event(AppEvent::AckReceived {
                    kind: AckKind::Heard,
                    from: frame.sender_key_id,
                    incident_id: a.ref_message_id,
                    sos_seq: a.ref_sos_seq,
                    link,
                });
            }
            _ => {}
        }
    }

    /// True if `key` is already announced on `MAX_LINKS_PER_KEY` other
    /// links that are not being closed.
    ///
    /// Two links to one peer are normal (both GATT roles connected) and are
    /// both kept. Automatic closing of such duplicates is off until Phase 2:
    /// the key comes from a HELLO that is not bound to the link, so a
    /// replayed HELLO could make this node close a genuine link
    /// (`docs/THREAT_MODEL.md`, HELLO replay). A further link with the same
    /// key is refused instead; existing links are never closed.
    fn key_links_full(&self, link: LinkId, key: KeyId) -> bool {
        self.peers
            .iter()
            .filter(|p| p.link != link && p.hello_key == Some(key) && !p.disconnect_requested)
            .count()
            >= MAX_LINKS_PER_KEY
    }

    /// Store-and-forward: on the first HELLO of a link, send our own active
    /// beacon and stored beacons of others.
    fn forward_to_new_link(&mut self, now: Now, link: LinkId, peer_key: KeyId) {
        if let Some(inc) = &self.incident
            && inc.cancel.is_none()
        {
            let frame = inc.last_frame.clone();
            self.enqueue(link, frame, Priority::Critical, Flow::Own, None);
        }
        let past = self.display_window_s();
        let list = self.sos.forwardable(
            now.unix.0,
            past,
            Some(peer_key),
            self.config.sos_forward_per_link,
        );
        // Stored beacons share the relay budget with relays, as one more
        // flow of the relay scheduler.
        for b in list {
            let fresh = u64::from(b.timestamp) + u64::from(self.config.freshness_past_s)
                >= u64::from(now.unix.0);
            let ttl = if fresh { b.ttl.saturating_sub(1) } else { 0 };
            let r = ReadyRelay {
                key: None,
                frame: with_ttl(&b.frame, ttl),
                priority: Priority::Critical,
                upgrade: false,
                target: Some(link),
            };
            self.push_ready(Flow::Other, r);
        }
        self.drain_relays(now);
    }

    /// Oldest SOS age, in seconds, that is still shown or handed to a new
    /// link: the display window, but never less than the relay window.
    fn display_window_s(&self) -> u32 {
        self.config
            .sos_display_window_s
            .max(self.config.freshness_past_s)
    }

    /// An SOS or SOS_CANCEL older than the relay window but within the
    /// display window.
    fn within_display_window(&self, frame: &Frame, now: Now) -> bool {
        matches!(frame.payload, Payload::Sos(_) | Payload::SosCancel(_))
            && u64::from(frame.timestamp) + u64::from(self.display_window_s())
                >= u64::from(now.unix.0)
    }

    /// Q16 option (C), `docs/PHASE1_DESIGN.md`: a verified SOS older than
    /// the relay window is shown (flagged `late`) unless the store already
    /// holds the same or a newer beacon or a cancel for it. It is never
    /// stored, relayed, or answered with HEARD, so a recording played back
    /// elsewhere reaches one hop only. A late SOS_CANCEL is applied to the
    /// store and reported, and not relayed.
    fn deliver_late(&mut self, now: Now, link: LinkId, slot: u8, frame: &Frame) {
        let sender = frame.sender_key_id;
        match &frame.payload {
            Payload::Sos(sos) => {
                let skey = SosKey {
                    sender,
                    incident: sos.incident_id,
                };
                if self.sos.peek(&skey, sos.sos_seq) != Peek::Accept {
                    bump(&mut self.stats.superseded);
                    return;
                }
                bump(&mut self.stats.late_shown);
                let first_hop = self
                    .peers
                    .get(link)
                    .is_some_and(|p| p.hello_key == Some(sender));
                self.push_event(AppEvent::SosReceived {
                    sender,
                    incident_id: sos.incident_id,
                    sos: *sos,
                    timestamp: frame.timestamp,
                    age_s: now.unix.0.saturating_sub(frame.timestamp),
                    clock_suspect: false,
                    link,
                    first_hop,
                    late: true,
                });
            }
            Payload::SosCancel(c) => {
                let skey = SosKey {
                    sender,
                    incident: c.incident_id,
                };
                if self.verifier.authenticates() {
                    self.sos.cancel(now.mono, skey, Some(slot));
                    self.push_event(AppEvent::SosCancelled {
                        sender,
                        incident_id: c.incident_id,
                        reason: c.reason,
                    });
                } else {
                    self.push_event(AppEvent::SosCancelClaimed {
                        sender,
                        incident_id: c.incident_id,
                        reason: c.reason,
                    });
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------
    // Relay scheduling
    // ------------------------------------------------------------------

    fn schedule_relay(
        &mut self,
        now: Now,
        key: DedupKey,
        frame: Arc<[u8]>,
        prio: Priority,
        upgrade: bool,
        flow: Flow,
    ) {
        bump(&mut self.stats.relays_scheduled);
        let (lo, hi) = if prio == Priority::Critical {
            self.config.jitter_critical_ms
        } else {
            self.config.jitter_other_ms
        };
        let due = now
            .mono
            .saturating_add_millis(random_in(&mut self.rng, lo, hi));
        let p = PendingRelay {
            frame,
            priority: prio,
            due,
            upgrade,
            flow,
        };
        if let Some(old) = self.pending.insert(key, p) {
            self.timers.remove(&(old.due, key));
        }
        self.timers.insert((due, key));
    }

    /// Drops pending relays whose dedup entries were expired or evicted
    /// (they would be skipped when they fire).
    fn drop_removed_relays(&mut self) {
        for key in self.dedup.take_removed() {
            if let Some(p) = self.pending.remove(&key) {
                self.timers.remove(&(p.due, key));
            }
        }
    }

    fn suppress_threshold(&self, prio: Priority) -> u16 {
        match prio {
            Priority::Critical | Priority::Control => self.config.suppress_sos,
            Priority::Ack => self.config.suppress_ack,
            Priority::Normal => self.config.suppress_status,
        }
    }

    fn fire_relays(&mut self, now: Now) {
        while let Some(&(due, key)) = self.timers.first() {
            if due > now.mono {
                break;
            }
            self.timers.pop_first();
            if let Some(p) = self.pending.remove(&key) {
                self.fire_relay(key, p);
            }
        }
        self.drain_relays(now);
    }

    /// The jitter timer of a relay fired: unless suppressed, it waits for
    /// the relay budget in its flow's share of the scheduler.
    fn fire_relay(&mut self, key: DedupKey, p: PendingRelay) {
        let k = self.suppress_threshold(p.priority);
        let Some(e) = self.dedup.get(&key) else {
            return;
        };
        if !p.upgrade && e.dup_sources >= k {
            bump(&mut self.stats.relay_suppressed);
            return;
        }
        if e.relays >= MAX_RELAYS_PER_FRAME {
            return;
        }
        let r = ReadyRelay {
            key: Some(key),
            frame: p.frame,
            priority: p.priority,
            upgrade: p.upgrade,
            target: None,
        };
        self.push_ready(p.flow, r);
    }

    /// Frames (or relays) one ingress link may have waiting in a link queue
    /// or in the relay scheduler.
    fn flow_share(&self) -> usize {
        (self
            .config
            .link_queue_capacity
            .saturating_mul(self.config.link_quota_percent)
            / 100)
            .max(1)
    }

    /// Adds a relay to its flow's queue in the relay scheduler. A full
    /// share drops that flow's oldest relay of the least important class
    /// present, or the new one if it is less important.
    fn push_ready(&mut self, flow: Flow, r: ReadyRelay) {
        let share = self.flow_share();
        let Some(q) = self.ready.get_mut(flow.index()) else {
            return;
        };
        if q.len() >= share {
            bump(&mut self.stats.relay_share_dropped);
            let lowest = q.iter().map(|x| x.priority).max();
            match lowest {
                Some(low) if may_displace(low, r.priority) => {
                    if let Some(i) = q.iter().position(|x| x.priority == low) {
                        q.remove(i);
                    }
                }
                _ => return,
            }
        }
        q.push_back(r);
    }

    /// Sends waiting relays while the relay budget has tokens: the most
    /// important class first, and inside it round robin over flows, one
    /// relay per turn. Work-conserving: an idle flow takes no turns.
    fn drain_relays(&mut self, now: Now) {
        loop {
            let Some(best) = self
                .ready
                .iter()
                .flat_map(|q| q.iter().map(|r| r.priority))
                .min()
            else {
                return;
            };
            if self.relay_budget.millis_until(now.mono, 1) > 0 {
                return;
            }
            let start = self.ready_rr;
            let Some(f) = (0..NUM_FLOWS).map(|k| (start + k) % NUM_FLOWS).find(|f| {
                self.ready
                    .get(*f)
                    .is_some_and(|q| q.iter().any(|r| r.priority == best))
            }) else {
                return;
            };
            self.ready_rr = (f + 1) % NUM_FLOWS;
            let Some(q) = self.ready.get_mut(f) else {
                return;
            };
            let Some(r) = q
                .iter()
                .position(|r| r.priority == best)
                .and_then(|i| q.remove(i))
            else {
                return;
            };
            self.send_ready(now, Flow::from_index(f), r);
        }
    }

    fn send_ready(&mut self, now: Now, flow: Flow, r: ReadyRelay) {
        let Some(key) = r.key else {
            // Store-and-forward to one new link.
            let Some(link) = r.target else {
                return;
            };
            if self.peers.get(link).is_none() {
                return;
            }
            if !self.relay_budget.try_take(now.mono, 1) {
                bump(&mut self.stats.relay_budget_dropped);
                return;
            }
            if self.enqueue(link, r.frame, r.priority, flow, None) {
                bump(&mut self.stats.stored_forwarded);
            }
            return;
        };
        // Re-check: duplicates may have arrived while it waited.
        let k = self.suppress_threshold(r.priority);
        let Some(e) = self.dedup.get_mut(&key) else {
            return;
        };
        if !r.upgrade && e.dup_sources >= k {
            bump(&mut self.stats.relay_suppressed);
            return;
        }
        if e.relays >= MAX_RELAYS_PER_FRAME {
            return;
        }
        if !self.relay_budget.try_take(now.mono, 1) {
            bump(&mut self.stats.relay_budget_dropped);
            return;
        }
        e.relays += 1;
        let seen = e.seen_links;
        bump(&mut self.stats.relayed);
        let targets: Vec<LinkId> = self
            .peers
            .iter()
            .filter(|peer| seen & slot_bit(peer.slot) == 0)
            .map(|peer| peer.link)
            .collect();
        for link in targets {
            self.enqueue(link, r.frame.clone(), r.priority, flow, Some(key));
        }
    }

    fn queued_total(&self) -> usize {
        self.peers.iter().map(|p| p.queue.len()).sum()
    }

    /// Queues a frame on a link, applying the flow share, the link cap, and
    /// the global cap. Each cap drops the oldest frame of the longest flow
    /// in the least important class present, never a frame more important
    /// than the new one.
    fn enqueue(
        &mut self,
        link: LinkId,
        frame: Arc<[u8]>,
        prio: Priority,
        flow: Flow,
        key: Option<DedupKey>,
    ) -> bool {
        let link_cap = self.config.link_queue_capacity;
        let global_cap = self.config.global_queue_capacity;
        let share = self.flow_share();
        {
            let Some(peer) = self.peers.get_mut(link) else {
                return false;
            };
            if flow != Flow::Own && peer.queue.flow_len(flow) >= share {
                bump(&mut self.stats.queue_dropped);
                match peer.queue.flow_lowest_priority(flow) {
                    Some(low) if may_displace(low, prio) => {
                        peer.queue.drop_oldest(low, flow);
                    }
                    _ => return false,
                }
            }
            if peer.queue.len() >= link_cap {
                bump(&mut self.stats.queue_dropped);
                match peer.queue.victim() {
                    Some((low, vf, _)) if may_displace(low, prio) => {
                        peer.queue.drop_oldest(low, vf);
                    }
                    _ => return false,
                }
            }
        }
        if self.queued_total() >= global_cap {
            bump(&mut self.stats.queue_dropped);
            let victim = self
                .peers
                .iter()
                .filter_map(|p| p.queue.victim().map(|(c, f, n)| (c, n, p.link, f)))
                .max_by_key(|(c, n, l, _)| (*c, *n, core::cmp::Reverse(*l)));
            match victim {
                Some((low, _, vlink, vf)) if may_displace(low, prio) => {
                    if let Some(vp) = self.peers.get_mut(vlink) {
                        vp.queue.drop_oldest(low, vf);
                    }
                }
                _ => return false,
            }
        }
        let Some(peer) = self.peers.get_mut(link) else {
            return false;
        };
        let signal = peer.queue.is_idle() || peer.tx_wake.is_some();
        peer.queue.push(Queued { frame, key }, prio, flow);
        if signal {
            self.push_action(Action::LinkReady(link));
        }
        true
    }

    // ------------------------------------------------------------------
    // Own frames
    // ------------------------------------------------------------------

    fn originate(
        &mut self,
        now: Now,
        payload: Payload,
        ttl: u8,
        message_id: Option<MessageId>,
        ignorable_flags: u8,
    ) -> Result<Own, SendError> {
        let message_id = message_id.unwrap_or_else(|| MessageId(random_nonzero_id(&mut self.rng)));
        let pk = self.signer.public_key();
        let sig_len = self.signer.signature_len();
        let prio = priority(&payload);
        let part = partition(&payload);
        let frame = Frame {
            ignorable_flags,
            ttl,
            message_id,
            sender_key_id: KeyId::from_public_key(&pk),
            timestamp: now.unix.0,
            public_key: Some(pk),
            payload,
            signature: vec![0; sig_len],
        };
        let msg_type = frame.msg_type();
        let mut bytes = frame.encode().map_err(SendError::Encode)?;
        let region = signed_region(&bytes).map_err(|e| SendError::Encode(e.into()))?;
        if sig_len > 0 {
            let start = bytes.len().saturating_sub(sig_len);
            let out = bytes.get_mut(start..).ok_or(SendError::Sign(SignError))?;
            self.signer.sign(&region, out).map_err(SendError::Sign)?;
        }
        debug_assert!(bytes.len() <= MAX_FRAME_LEN);
        Ok(Own {
            key: DedupKey {
                sender: frame.sender_key_id,
                message_id,
            },
            frame: Arc::from(bytes),
            digest: digest(&region),
            msg_type,
            ttl,
            priority: prio,
            partition: part,
        })
    }

    /// Records an own relayable frame in dedup (so echoes are duplicates and
    /// are never relayed by us) and queues it on every link.
    fn broadcast_own(&mut self, now: Now, own: &Own) {
        if let Some(part) = own.partition {
            let entry = Entry {
                digest: own.digest,
                msg_type: own.msg_type,
                inserted: now.mono,
                best_ttl: own.ttl,
                relays: MAX_RELAYS_PER_FRAME,
                upgraded: true,
                dup_sources: 0,
                seen_links: 0,
                source_slot: None,
            };
            let _ = self.dedup.insert(now.mono, own.key, part, entry);
            self.drop_removed_relays();
        }
        let key = own.partition.map(|_| own.key);
        for link in self.peers.links() {
            self.enqueue(link, own.frame.clone(), own.priority, Flow::Own, key);
        }
    }

    fn send_hello(&mut self, now: Now, link: LinkId) {
        let active = u8::try_from(self.sos.active_count()).unwrap_or(u8::MAX);
        let payload = Payload::Hello(Hello {
            proto_min: 1,
            proto_max: 1,
            capabilities: 0,
            max_frame_len: u16::try_from(MAX_FRAME_LEN).unwrap_or(u16::MAX),
            active_sos: active,
        });
        if let Ok(own) = self.originate(now, payload, 0, None, 0) {
            self.enqueue(link, own.frame, Priority::Control, Flow::Own, None);
        }
    }

    fn send_heard(
        &mut self,
        now: Now,
        link: LinkId,
        sender: KeyId,
        incident: IncidentId,
        seq: u16,
    ) {
        let memory = self.config.heard_memory_per_link;
        let Some(peer) = self.peers.get_mut(link) else {
            return;
        };
        if peer.heard_sent.contains(&(sender, incident)) {
            return;
        }
        if peer.heard_sent.len() >= memory {
            peer.heard_sent.pop_front();
        }
        peer.heard_sent.push_back((sender, incident));
        let payload = Payload::Ack(Ack {
            kind: AckKind::Heard,
            ref_sender_key_id: sender,
            ref_message_id: incident,
            ref_sos_seq: seq,
        });
        if let Ok(own) = self.originate(now, payload, 0, None, 0) {
            self.enqueue(link, own.frame, Priority::Control, Flow::Own, None);
        }
    }

    fn sos_payload(inc_id: IncidentId, seq: u16, req: &SosRequest) -> Payload {
        Payload::Sos(Sos {
            incident_id: inc_id,
            sos_seq: seq,
            kind: req.kind,
            people: req.people,
            battery: req.battery,
            location: req.location,
        })
    }

    /// Starts an SOS incident: pins the current key until the incident is
    /// closed, sends the first beacon, and schedules the next ones.
    pub fn send_sos(&mut self, now: Now, req: SosRequest) -> Result<IncidentId, SendError> {
        let now = self.observe(now);
        if self.incident.is_some() {
            return Err(SendError::IncidentActive);
        }
        let id = MessageId(random_nonzero_id(&mut self.rng));
        let payload = Self::sos_payload(id, 0, &req);
        let ttl = self.config.sos_ttl;
        let own = self.originate(now, payload, ttl, Some(id), FLAG_ACK_REQUESTED)?;
        self.broadcast_own(now, &own);
        let next = self
            .config
            .beacon_offsets_ms
            .get(1)
            .map(|off| now.mono.saturating_add_millis(*off))
            .unwrap_or(
                now.mono
                    .saturating_add_millis(self.config.beacon_interval_ms),
            );
        self.incident = Some(Incident {
            id,
            seq: 0,
            started: now.mono,
            beacons_sent: 1,
            last_beacon: now.mono,
            next_beacon: Some(next),
            request: req,
            last_frame: own.frame,
            cancel: None,
        });
        Ok(id)
    }

    /// Changes the contents of future beacons (for example the battery level).
    pub fn update_sos(&mut self, req: SosRequest) -> Result<(), SendError> {
        match self.incident.as_mut() {
            Some(inc) if inc.cancel.is_none() => {
                inc.request = req;
                Ok(())
            }
            _ => Err(SendError::NoActiveIncident),
        }
    }

    fn send_beacon(&mut self, now: Now) -> Result<(), SendError> {
        let Some(inc) = self.incident.as_ref() else {
            return Ok(());
        };
        let seq = inc.seq.saturating_add(1);
        let payload = Self::sos_payload(inc.id, seq, &inc.request);
        let ttl = self.config.sos_ttl;
        let own = self.originate(now, payload, ttl, None, FLAG_ACK_REQUESTED)?;
        self.broadcast_own(now, &own);
        let offsets = self.config.beacon_offsets_ms.clone();
        let interval = self.config.beacon_interval_ms;
        if let Some(inc) = self.incident.as_mut() {
            inc.seq = seq;
            inc.beacons_sent += 1;
            inc.last_beacon = now.mono;
            inc.last_frame = own.frame;
            inc.next_beacon = Some(
                next_offset(&offsets, inc.beacons_sent, inc.started, now.mono)
                    .unwrap_or_else(|| now.mono.saturating_add_millis(interval)),
            );
        }
        Ok(())
    }

    /// Cancels the active incident: stops beacons and sends SOS_CANCEL at
    /// the configured offsets. After the last repeat the incident is closed
    /// and the key rotates.
    pub fn cancel_sos(&mut self, now: Now, reason: CancelReason) -> Result<(), SendError> {
        let now = self.observe(now);
        match self.incident.as_mut() {
            Some(inc) if inc.cancel.is_none() => {
                inc.next_beacon = None;
                inc.cancel = Some(CancelState {
                    reason,
                    started: now.mono,
                    sent: 0,
                    next: Some(now.mono),
                });
            }
            _ => return Err(SendError::NoActiveIncident),
        }
        self.send_cancel_step(now)
    }

    fn send_cancel_step(&mut self, now: Now) -> Result<(), SendError> {
        let Some(inc) = self.incident.as_ref() else {
            return Ok(());
        };
        let Some(cancel) = inc.cancel.as_ref() else {
            return Ok(());
        };
        let payload = Payload::SosCancel(SosCancel {
            incident_id: inc.id,
            reason: cancel.reason,
        });
        let ttl = self.config.sos_ttl;
        let own = self.originate(now, payload, ttl, None, 0)?;
        self.broadcast_own(now, &own);
        let offsets = self.config.cancel_offsets_ms.clone();
        let mut close = false;
        if let Some(c) = self.incident.as_mut().and_then(|i| i.cancel.as_mut()) {
            c.sent += 1;
            c.next = next_offset(&offsets, c.sent, c.started, now.mono);
            close = c.next.is_none();
        }
        if close {
            self.incident = None;
            self.rotate_key(now);
        }
        Ok(())
    }

    /// Sends a STATUS message.
    pub fn send_status(&mut self, now: Now, req: StatusRequest) -> Result<MessageId, SendError> {
        let now = self.observe(now);
        let payload = Payload::Status(Status {
            code: req.code,
            location: req.location,
            text: req.text,
        });
        let ttl = self.config.status_ttl;
        let own = self.originate(now, payload, ttl, None, 0)?;
        self.broadcast_own(now, &own);
        Ok(own.key.message_id)
    }

    /// Acknowledges a received SOS as a person ("I see you").
    pub fn send_responder_ack(&mut self, now: Now, to: SosRef) -> Result<MessageId, SendError> {
        let now = self.observe(now);
        let payload = Payload::Ack(Ack {
            kind: AckKind::Responder,
            ref_sender_key_id: to.sender,
            ref_message_id: to.incident_id,
            ref_sos_seq: to.sos_seq,
        });
        let ttl = self.config.ack_ttl;
        let own = self.originate(now, payload, ttl, None, 0)?;
        self.broadcast_own(now, &own);
        Ok(own.key.message_id)
    }

    fn rotate_key(&mut self, now: Now) {
        if self.signer.rotate(&mut self.rng).is_ok() {
            self.key_rotated_at = now.mono;
            bump(&mut self.stats.key_rotations);
            for link in self.peers.links() {
                self.send_hello(now, link);
            }
        }
    }

    // ------------------------------------------------------------------
    // Timers
    // ------------------------------------------------------------------

    /// Runs everything that is due at `now`.
    pub fn handle_timeout(&mut self, now: Now) {
        let now = self.observe(now);
        for p in self.peers.iter_mut() {
            p.reassembler.expire(now.mono);
        }
        self.dedup.expire(now.mono);
        self.drop_removed_relays();
        self.sos.expire(now.mono);
        self.fire_relays(now);

        // Own incident: beacons, then cancel repeats.
        let (beacon_due, cancel_due) = match &self.incident {
            Some(inc) => (
                inc.next_beacon.is_some_and(|t| t <= now.mono),
                inc.cancel
                    .as_ref()
                    .and_then(|c| c.next)
                    .is_some_and(|t| t <= now.mono),
            ),
            None => (false, false),
        };
        if beacon_due {
            let _ = self.send_beacon(now);
        }
        if cancel_due {
            let _ = self.send_cancel_step(now);
        }

        // Key rotation only while no incident pins the key.
        if self.incident.is_none()
            && now.mono.saturating_millis_since(self.key_rotated_at) >= self.config.key_rotation_ms
        {
            self.rotate_key(now);
        }

        let interval = self.config.hello_interval_ms;
        let idle = self.config.peer_idle_timeout_ms;
        let mut hello_due = Vec::new();
        let mut idle_links = Vec::new();
        let mut paced = Vec::new();
        for p in self.peers.iter_mut() {
            if p.tx_wake.is_some_and(|t| t <= now.mono) {
                p.tx_wake = None;
                paced.push(p.link);
            }
            if p.next_hello <= now.mono {
                p.next_hello = now.mono.saturating_add_millis(interval);
                hello_due.push(p.link);
            }
            if !p.disconnect_requested && now.mono.saturating_millis_since(p.last_rx) >= idle {
                idle_links.push(p.link);
            }
        }
        for link in hello_due {
            self.send_hello(now, link);
        }
        for link in idle_links {
            self.request_disconnect(link);
        }
        for link in paced {
            self.push_action(Action::LinkReady(link));
        }
    }
}

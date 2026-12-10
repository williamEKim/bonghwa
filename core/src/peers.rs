//! Per-link state. "Per peer" means per link until there is a stable peer
//! identity (`docs/PHASE1_DESIGN.md` section 5.7, risk R13).

use std::collections::{BTreeMap, VecDeque};

use crate::config::Config;
use crate::dedup::MAX_SLOTS;
use crate::frag::Reassembler;
use crate::ids::{IncidentId, KeyId};
use crate::queue::LinkQueue;
use crate::ratelimit::TokenBucket;
use crate::time::Instant;

/// At most this many links may announce the same HELLO key. Two covers a
/// peer connected in both GATT roles; a third link with that key is refused
/// (`docs/THREAT_MODEL.md`, HELLO replay).
pub const MAX_LINKS_PER_KEY: usize = 2;

/// Platform-assigned link identifier. Must not be reused while the link is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(pub u64);

/// This node's GATT role on a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRole {
    /// This node connected to the peer.
    Central,
    /// The peer connected to this node.
    Peripheral,
}

/// Why `link_up` refused a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkRejected {
    /// `max_links` links are already up.
    TableFull,
    /// The `LinkId` is already up.
    AlreadyUp,
    /// `max_write_len` is below 20.
    WriteLenTooSmall,
}

/// Per-link counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// PDUs dropped by the byte budget.
    pub bytes_limited: u64,
    /// Fragments discarded because an earlier fragment of the same frame was
    /// dropped by this node's byte budget (not counted as malformed).
    pub budget_dropped_fragments: u64,
    /// Frames dropped by the frame budget.
    pub frames_limited: u64,
    /// Malformed PDUs and frames.
    pub malformed: u64,
    /// Frames that failed verification.
    pub invalid_signature: u64,
    /// Key-change HELLOs dropped by the rekey limit.
    pub hello_rekey_limited: u64,
}

/// State of one link.
#[derive(Debug, Clone)]
pub struct Peer {
    /// Link id.
    pub link: LinkId,
    /// Slot index (bit position in dedup link masks).
    pub slot: u8,
    /// This node's role.
    pub role: LinkRole,
    /// Reassembly state.
    pub reassembler: Reassembler,
    /// Inbound byte budget.
    pub bytes: TokenBucket,
    /// Inbound frame budget for critical types.
    pub critical: TokenBucket,
    /// Inbound frame budget for other types.
    pub normal: TokenBucket,
    /// Limit on HELLOs that change the link's key.
    pub rekey: TokenBucket,
    /// Outbound pacing for SOS, SOS_CANCEL, ACK (the peer's critical budget).
    pub tx_critical: TokenBucket,
    /// Outbound pacing for STATUS, HELLO (the peer's normal budget).
    pub tx_normal: TokenBucket,
    /// Frames are waiting only for pacing tokens: signal `LinkReady` at
    /// this time.
    pub tx_wake: Option<Instant>,
    /// Times of recent malformed inputs.
    pub malformed: VecDeque<Instant>,
    /// Key id announced in the peer's last HELLO.
    pub hello_key: Option<KeyId>,
    /// When the last HELLO was accepted.
    pub last_hello_rx: Option<Instant>,
    /// Last inbound PDU.
    pub last_rx: Instant,
    /// When to send the next HELLO.
    pub next_hello: Instant,
    /// Outbound queue.
    pub queue: LinkQueue,
    /// Incidents already acknowledged with HEARD on this link.
    pub heard_sent: VecDeque<(KeyId, IncidentId)>,
    /// A disconnect was requested; no further requests are made.
    pub disconnect_requested: bool,
    /// Counters.
    pub stats: PeerStats,
}

/// All links.
#[derive(Debug, Clone)]
pub struct PeerTable {
    max: usize,
    peers: BTreeMap<LinkId, Peer>,
    slots: [Option<LinkId>; MAX_SLOTS],
}

impl PeerTable {
    /// Creates an empty table.
    pub fn new(max_links: usize) -> Self {
        Self {
            max: max_links.min(MAX_SLOTS),
            peers: BTreeMap::new(),
            slots: [None; MAX_SLOTS],
        }
    }

    /// Adds a link.
    pub fn insert(
        &mut self,
        now: Instant,
        config: &Config,
        link: LinkId,
        max_write_len: usize,
        role: LinkRole,
    ) -> Result<&mut Peer, LinkRejected> {
        if self.peers.contains_key(&link) {
            return Err(LinkRejected::AlreadyUp);
        }
        if self.peers.len() >= self.max {
            return Err(LinkRejected::TableFull);
        }
        let reassembler =
            Reassembler::new(max_write_len).map_err(|_| LinkRejected::WriteLenTooSmall)?;
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(LinkRejected::TableFull)?;
        let slot = u8::try_from(index).map_err(|_| LinkRejected::TableFull)?;
        if let Some(s) = self.slots.get_mut(index) {
            *s = Some(link);
        }
        let write_len = reassembler.max_write_len();
        let peer = Peer {
            link,
            slot,
            role,
            reassembler,
            bytes: TokenBucket::new(config.link_bytes, now),
            critical: TokenBucket::new(config.link_critical_frames, now),
            normal: TokenBucket::new(config.link_normal_frames, now),
            rekey: TokenBucket::new(config.hello_rekey, now),
            tx_critical: TokenBucket::new(config.link_tx_critical_frames, now),
            tx_normal: TokenBucket::new(config.link_tx_normal_frames, now),
            tx_wake: None,
            malformed: VecDeque::new(),
            hello_key: None,
            last_hello_rx: None,
            last_rx: now,
            next_hello: now,
            queue: LinkQueue::new(write_len),
            heard_sent: VecDeque::new(),
            disconnect_requested: false,
            stats: PeerStats::default(),
        };
        Ok(self.peers.entry(link).or_insert(peer))
    }

    /// Removes a link.
    pub fn remove(&mut self, link: LinkId) -> Option<Peer> {
        let peer = self.peers.remove(&link)?;
        if let Some(s) = self.slots.get_mut(usize::from(peer.slot)) {
            *s = None;
        }
        Some(peer)
    }

    /// Looks up a link.
    pub fn get(&self, link: LinkId) -> Option<&Peer> {
        self.peers.get(&link)
    }

    /// Looks up a link mutably.
    pub fn get_mut(&mut self, link: LinkId) -> Option<&mut Peer> {
        self.peers.get_mut(&link)
    }

    /// All links in `LinkId` order.
    pub fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.peers.values()
    }

    /// All links in `LinkId` order, mutably.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Peer> {
        self.peers.values_mut()
    }

    /// Link ids in order.
    pub fn links(&self) -> Vec<LinkId> {
        self.peers.keys().copied().collect()
    }

    /// Number of links.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// True if no link is up.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

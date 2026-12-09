//! Deterministic discrete-event mesh simulator (feature `sim`).
//!
//! Every honest node is a real [`Node`] with the insecure test verifier and
//! signer. Links, radio, and OS behavior are modeled; the assumptions and
//! how they differ from real BLE are listed in `docs/SIMULATOR.md`.
//!
//! Determinism: one `u64` seed; all randomness comes from SplitMix64
//! streams derived from it; all maps are ordered. The same seed and
//! scenario give the same [`Sim::trace_hash`].

pub mod adversary;
pub mod topology;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use sha2::{Digest as _, Sha256};

use crate::auth::{InsecureTestSigner, InsecureTestVerifier};
use crate::config::Config;
use crate::ids::{IncidentId, KeyId};
use crate::node::{Action, AppEvent, LateSos, Node, SosRequest};
use crate::peers::{LinkId, LinkRole};
use crate::rng::SplitMix64;
use crate::time::{Instant, Now, UnixSeconds};
use crate::wire::{CancelReason, MessageType};

pub use adversary::Adversary;

/// A simulated honest node.
pub type SimNode = Node<SplitMix64, InsecureTestVerifier, InsecureTestSigner>;

/// Wall clock at simulation start (2026-01-01T00:00:00Z).
pub const UNIX_BASE: u32 = 1_767_225_600;

/// Derives an independent stream from the seed.
pub fn stream(seed: u64, name: u64, index: u64) -> SplitMix64 {
    let mut s = SplitMix64::new(seed ^ name.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let a = s.next_u64();
    SplitMix64::new(a ^ index.wrapping_mul(0xD1B5_4A32_D192_ED03))
}

fn uniform(rng: &mut SplitMix64, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    lo + rng.next_u64() % (hi - lo + 1)
}

/// Link layer model. See `docs/SIMULATOR.md` for what it leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkModel {
    /// Connection interval range; each link draws one value at setup.
    pub interval_ms: (u64, u64),
    /// PDUs one side can send per connection event.
    pub pdus_per_event: u32,
    /// Per-PDU loss in permille (a lost fragment loses its frame).
    pub loss_permille: u32,
    /// Negotiated write length for every link.
    pub write_len: u16,
    /// If set, each link draws its write length from `{20, 182, 244, 512}`
    /// instead (mixed MTUs, scenario S12).
    pub mixed_write_len: bool,
    /// Delay between the two devices coming into range and the link being
    /// up (scan, connect, discovery, MTU exchange).
    pub setup_ms: (u64, u64),
    /// After a failed or dropped link, the pair retries after this long.
    pub retry_ms: u64,
}

impl Default for LinkModel {
    fn default() -> Self {
        Self {
            interval_ms: (30, 100),
            pdus_per_event: 4,
            loss_permille: 0,
            write_len: 244,
            mixed_write_len: false,
            setup_ms: (500, 3_000),
            retry_ms: 30_000,
        }
    }
}

/// Approximation of OS background throttling for one node: from `start_ms`
/// on, the app is suspended for `suspend_ms` out of every `period_ms`.
/// While suspended the node runs no timers and sends nothing; PDUs for it
/// are held and handed over when it resumes. `extra_delay_ms` is added to
/// every PDU it sends while not suspended (slower connection events).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttle {
    /// When throttling starts.
    pub start_ms: u64,
    /// Cycle length.
    pub period_ms: u64,
    /// Suspended part of each cycle (at the start of the cycle).
    pub suspend_ms: u64,
    /// Extra send delay while awake.
    pub extra_delay_ms: u64,
}

impl Throttle {
    /// If suspended at `t`, when it resumes.
    fn resume_at(&self, t: u64) -> Option<u64> {
        if t < self.start_ms || self.period_ms == 0 {
            return None;
        }
        let phase = (t - self.start_ms) % self.period_ms;
        (phase < self.suspend_ms).then(|| t - phase + self.suspend_ms)
    }
}

/// Simulation parameters.
#[derive(Debug, Clone)]
pub struct SimParams {
    /// Seed of everything.
    pub seed: u64,
    /// Configuration of every honest node.
    pub config: Config,
    /// Link model.
    pub link: LinkModel,
    /// Q16 experiment mode of every honest node.
    pub late_sos: LateSos,
}

impl SimParams {
    /// Defaults with the given seed; `max_links` 7 (platform assumption).
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: Config {
                max_links: 7,
                ..Config::default()
            },
            link: LinkModel::default(),
            late_sos: LateSos::Off,
        }
    }
}

/// A received SOS, as recorded by the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reception {
    /// Simulation time of the first reception at this node.
    pub first_ms: u64,
    /// Number of `SosReceived` events for the incident at this node.
    pub events: u32,
    /// Highest `sos_seq` seen.
    pub max_seq: u16,
}

/// Peak sizes over the whole run, maximum over nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Peaks {
    /// Dedup entries, critical partition.
    pub dedup_critical: usize,
    /// Dedup entries, normal partition.
    pub dedup_normal: usize,
    /// SOS store entries.
    pub sos_store: usize,
    /// Option (B) table entries.
    pub late_table: usize,
    /// Frames queued at one node.
    pub queued_frames: usize,
    /// Keys in the origination table.
    pub origin_keys: usize,
}

impl Peaks {
    /// Rough memory of these structures at their peaks, in bytes: dedup
    /// entry about 56 B (design 5.2), stored beacon about 315 + 64 B, option
    /// (B) table entry about 40 B.
    pub fn approx_bytes(&self) -> usize {
        (self.dedup_critical + self.dedup_normal) * 56 + self.sos_store * 379 + self.late_table * 40
    }
}

#[derive(Debug, Clone)]
enum Event {
    TryConnect(usize, usize),
    Disconnect(usize, usize),
    Pump(usize, usize),
    Deliver {
        from: usize,
        to: usize,
        pdu: Vec<u8>,
    },
    Wake(usize),
    AdvTick(usize),
    Script(Box<Script>),
}

/// Scheduled scenario actions.
#[derive(Debug, Clone)]
pub enum Script {
    /// The node starts an SOS.
    SendSos(usize, SosRequest),
    /// The node cancels its SOS.
    CancelSos(usize),
    /// The node stops for good (battery dead, app killed).
    Kill(usize),
    /// Two nodes come into range.
    InRange(usize, usize),
    /// Two nodes go out of range; any link between them drops.
    OutOfRange(usize, usize),
}

struct LinkState {
    interval: u64,
    /// Whether a pump is scheduled, per direction (index 0: low to high).
    pumping: [bool; 2],
}

enum Body {
    Honest(Box<SimNode>),
    Adversary(Box<dyn Adversary>),
}

struct SimEntity {
    body: Body,
    alive: bool,
    throttle: Option<Throttle>,
    /// Wall clock offset in seconds (skew).
    wall_offset_s: i64,
    wake_at: Option<u64>,
    links: BTreeSet<usize>,
}

/// The simulator.
pub struct Sim {
    params: SimParams,
    now_ms: u64,
    seq: u64,
    queue: BinaryHeap<Reverse<(u64, u64)>>,
    events: BTreeMap<u64, Event>,
    entities: Vec<SimEntity>,
    in_range: BTreeSet<(usize, usize)>,
    links: BTreeMap<(usize, usize), LinkState>,
    link_rng: SplitMix64,
    loss_rng: SplitMix64,
    trace: Sha256,
    /// `(node, sender, incident)` -> reception.
    pub receptions: BTreeMap<(usize, KeyId, IncidentId), Reception>,
    /// SOS incidents started: `incident` -> (origin node, sender key, time).
    pub incidents: BTreeMap<IncidentId, (usize, KeyId, u64)>,
    /// All application events per node, if `record_events` is set.
    pub app_events: Vec<Vec<(u64, AppEvent)>>,
    /// Keep every application event (memory heavy for big runs).
    pub record_events: bool,
    /// PDUs sent on air (all kinds).
    pub pdus_sent: u64,
    /// PDUs lost by the loss model.
    pub pdus_lost: u64,
    /// Frames sent on air by type (first fragments).
    pub frames_sent: BTreeMap<u8, u64>,
    /// Peak structure sizes.
    pub peaks: Peaks,
    /// Disconnect actions requested by nodes.
    pub disconnect_requests: u64,
    /// Count frame sends per `(from, to, sender_key_id ++ message_id)`
    /// (honest senders only). Off by default (memory).
    pub track_frames: bool,
    /// See `track_frames`.
    pub frame_sends: BTreeMap<(usize, usize, [u8; 16]), u32>,
    /// Highest TTL on any frame an honest node sent.
    pub max_honest_ttl: u8,
}

impl Sim {
    /// Creates `n` honest nodes, no links.
    pub fn new(params: SimParams, n: usize) -> Self {
        let mut sim = Self {
            now_ms: 0,
            seq: 0,
            queue: BinaryHeap::new(),
            events: BTreeMap::new(),
            entities: Vec::new(),
            in_range: BTreeSet::new(),
            links: BTreeMap::new(),
            link_rng: stream(params.seed, 1, 0),
            loss_rng: stream(params.seed, 2, 0),
            trace: Sha256::new(),
            receptions: BTreeMap::new(),
            incidents: BTreeMap::new(),
            app_events: Vec::new(),
            record_events: false,
            pdus_sent: 0,
            pdus_lost: 0,
            frames_sent: BTreeMap::new(),
            peaks: Peaks::default(),
            disconnect_requests: 0,
            track_frames: false,
            frame_sends: BTreeMap::new(),
            max_honest_ttl: 0,
            params,
        };
        for _ in 0..n {
            sim.add_honest();
        }
        sim
    }

    /// Adds an honest node and returns its index.
    pub fn add_honest(&mut self) -> usize {
        let i = self.entities.len();
        let mut rng = stream(self.params.seed, 3, i as u64);
        let signer = InsecureTestSigner::new(&mut rng);
        let now = self.node_now(0);
        #[allow(
            clippy::expect_used,
            reason = "simulator setup with a validated config"
        )]
        let mut node = Node::new(
            self.params.config.clone(),
            now,
            rng,
            InsecureTestVerifier,
            signer,
        )
        .expect("simulator config must be valid");
        node.set_late_sos(self.params.late_sos);
        self.entities.push(SimEntity {
            body: Body::Honest(Box::new(node)),
            alive: true,
            throttle: None,
            wall_offset_s: 0,
            wake_at: None,
            links: BTreeSet::new(),
        });
        self.app_events.push(Vec::new());
        self.after(i);
        i
    }

    /// Adds an adversary endpoint and returns its index.
    pub fn add_adversary(&mut self, adv: Box<dyn Adversary>) -> usize {
        let i = self.entities.len();
        let first = adv.first_tick_ms();
        self.entities.push(SimEntity {
            body: Body::Adversary(adv),
            alive: true,
            throttle: None,
            wall_offset_s: 0,
            wake_at: None,
            links: BTreeSet::new(),
        });
        self.app_events.push(Vec::new());
        if let Some(t) = first {
            self.schedule(t, Event::AdvTick(i));
        }
        i
    }

    /// Number of entities (honest and adversary).
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// True if there are no entities.
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Current simulation time.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// The honest node at `i`.
    pub fn node(&self, i: usize) -> Option<&SimNode> {
        match &self.entities.get(i)?.body {
            Body::Honest(n) => Some(n),
            Body::Adversary(_) => None,
        }
    }

    /// Indices of honest nodes.
    pub fn honest(&self) -> Vec<usize> {
        (0..self.entities.len())
            .filter(|i| matches!(self.entities[*i].body, Body::Honest(_)))
            .collect()
    }

    /// Sets a node's wall-clock skew.
    pub fn set_wall_offset(&mut self, i: usize, offset_s: i64) {
        if let Some(e) = self.entities.get_mut(i) {
            e.wall_offset_s = offset_s;
        }
    }

    /// Throttles a node.
    pub fn set_throttle(&mut self, i: usize, t: Throttle) {
        if let Some(e) = self.entities.get_mut(i) {
            e.throttle = Some(t);
        }
    }

    /// Puts two entities in range at `at_ms`.
    pub fn in_range_at(&mut self, a: usize, b: usize, at_ms: u64) {
        self.at(at_ms, Script::InRange(a, b));
    }

    /// Puts every pair of an adjacency list in range at time 0.
    pub fn apply_topology(&mut self, adj: &[(usize, usize)]) {
        for &(a, b) in adj {
            self.in_range_at(a, b, 0);
        }
    }

    /// Schedules a scenario action.
    pub fn at(&mut self, at_ms: u64, s: Script) {
        self.schedule(at_ms, Event::Script(Box::new(s)));
    }

    fn schedule(&mut self, at_ms: u64, e: Event) {
        let id = self.seq;
        self.seq += 1;
        self.events.insert(id, e);
        self.queue.push(Reverse((at_ms.max(self.now_ms), id)));
    }

    fn node_now(&self, i: usize) -> Now {
        let off = self.entities.get(i).map_or(0, |e| e.wall_offset_s);
        let unix = i64::from(UNIX_BASE) + i64::try_from(self.now_ms / 1000).unwrap_or(0) + off;
        Now {
            mono: Instant::from_millis(self.now_ms),
            unix: UnixSeconds(u32::try_from(unix.max(0)).unwrap_or(u32::MAX)),
        }
    }

    fn suspended_until(&self, i: usize) -> Option<u64> {
        self.entities
            .get(i)?
            .throttle
            .and_then(|t| t.resume_at(self.now_ms))
    }

    /// Runs until `until_ms` (inclusive) or until nothing is scheduled.
    pub fn run_until(&mut self, until_ms: u64) {
        while let Some(Reverse((t, id))) = self.queue.peek().copied() {
            if t > until_ms {
                break;
            }
            self.queue.pop();
            self.now_ms = t;
            if let Some(e) = self.events.remove(&id) {
                self.dispatch(e);
            }
        }
        self.now_ms = self.now_ms.max(until_ms);
    }

    fn dispatch(&mut self, e: Event) {
        match e {
            Event::Script(s) => self.script(*s),
            Event::TryConnect(a, b) => self.try_connect(a, b),
            Event::Disconnect(a, b) => self.drop_link(a, b, true),
            Event::Pump(a, b) => self.pump(a, b),
            Event::Deliver { from, to, pdu } => self.deliver(from, to, pdu),
            Event::Wake(i) => self.wake(i),
            Event::AdvTick(i) => self.adv_tick(i),
        }
    }

    fn script(&mut self, s: Script) {
        match s {
            Script::SendSos(i, req) => {
                let now = self.node_now(i);
                let t = self.now_ms;
                if let Some(Body::Honest(n)) = self.entities.get_mut(i).map(|e| &mut e.body)
                    && let Ok(id) = n.send_sos(now, req)
                {
                    let key = n.key_id();
                    self.incidents.insert(id, (i, key, t));
                }
                self.after(i);
            }
            Script::CancelSos(i) => {
                let now = self.node_now(i);
                if let Some(Body::Honest(n)) = self.entities.get_mut(i).map(|e| &mut e.body) {
                    let _ = n.cancel_sos(now, CancelReason::RESOLVED);
                }
                self.after(i);
            }
            Script::Kill(i) => {
                for b in self.entities[i].links.clone() {
                    self.drop_link(i, b, false);
                }
                self.entities[i].alive = false;
            }
            Script::InRange(a, b) => {
                let k = (a.min(b), a.max(b));
                if self.in_range.insert(k) {
                    let d = uniform(
                        &mut self.link_rng,
                        self.params.link.setup_ms.0,
                        self.params.link.setup_ms.1,
                    );
                    self.schedule(self.now_ms + d, Event::TryConnect(k.0, k.1));
                }
            }
            Script::OutOfRange(a, b) => {
                let k = (a.min(b), a.max(b));
                self.in_range.remove(&k);
                self.drop_link(k.0, k.1, false);
            }
        }
    }

    fn try_connect(&mut self, a: usize, b: usize) {
        let k = (a, b);
        if !self.in_range.contains(&k) || self.links.contains_key(&k) {
            return;
        }
        if !self.entities[a].alive || !self.entities[b].alive {
            return;
        }
        let now_a = self.node_now(a);
        let now_b = self.node_now(b);
        let wl = if self.params.link.mixed_write_len {
            [20u16, 182, 244, 512][(self.link_rng.next_u64() % 4) as usize]
        } else {
            self.params.link.write_len
        };
        // The lower index is central (deterministic role assignment).
        let ok_a = match &mut self.entities[a].body {
            Body::Honest(n) => n
                .link_up(now_a, LinkId(b as u64), wl, LinkRole::Central)
                .is_ok(),
            Body::Adversary(_) => true,
        };
        let ok_b = ok_a
            && match &mut self.entities[b].body {
                Body::Honest(n) => n
                    .link_up(now_b, LinkId(a as u64), wl, LinkRole::Peripheral)
                    .is_ok(),
                Body::Adversary(_) => true,
            };
        if !(ok_a && ok_b) {
            if ok_a && let Body::Honest(n) = &mut self.entities[a].body {
                n.link_down(now_a, LinkId(b as u64));
            }
            self.schedule(
                self.now_ms + self.params.link.retry_ms,
                Event::TryConnect(a, b),
            );
            return;
        }
        let interval = uniform(
            &mut self.link_rng,
            self.params.link.interval_ms.0,
            self.params.link.interval_ms.1,
        );
        self.links.insert(
            k,
            LinkState {
                interval,
                pumping: [false; 2],
            },
        );
        self.entities[a].links.insert(b);
        self.entities[b].links.insert(a);
        for (x, y) in [(a, b), (b, a)] {
            if let Body::Adversary(adv) = &mut self.entities[x].body {
                adv.on_link(y, true);
            }
        }
        self.after(a);
        self.after(b);
    }

    fn drop_link(&mut self, a: usize, b: usize, retry: bool) {
        let k = (a.min(b), a.max(b));
        if self.links.remove(&k).is_none() {
            return;
        }
        for (x, y) in [(k.0, k.1), (k.1, k.0)] {
            self.entities[x].links.remove(&y);
            let now = self.node_now(x);
            match &mut self.entities[x].body {
                Body::Honest(n) => n.link_down(now, LinkId(y as u64)),
                Body::Adversary(adv) => adv.on_link(y, false),
            }
        }
        if retry && self.in_range.contains(&k) {
            self.schedule(
                self.now_ms + self.params.link.retry_ms,
                Event::TryConnect(k.0, k.1),
            );
        }
        self.after(k.0);
        self.after(k.1);
    }

    fn dir(a: usize, b: usize) -> usize {
        usize::from(a > b)
    }

    fn ensure_pump(&mut self, a: usize, b: usize) {
        let k = (a.min(b), a.max(b));
        let Some(l) = self.links.get_mut(&k) else {
            return;
        };
        let d = Self::dir(a, b);
        if l.pumping[d] {
            return;
        }
        l.pumping[d] = true;
        let interval = l.interval;
        // Next connection event: uniform within one interval.
        let wait = uniform(&mut self.link_rng, 0, interval);
        self.schedule(self.now_ms + wait, Event::Pump(a, b));
    }

    fn pump(&mut self, a: usize, b: usize) {
        let k = (a.min(b), a.max(b));
        let d = Self::dir(a, b);
        let Some(interval) = self.links.get(&k).map(|l| l.interval) else {
            return;
        };
        if let Some(resume) = self.suspended_until(a) {
            self.schedule(resume, Event::Pump(a, b));
            return;
        }
        let extra = self.entities[a].throttle.map_or(0, |t| t.extra_delay_ms);
        let now = self.node_now(a);
        let mut buf = [0u8; 512];
        let mut sent = 0;
        let mut more = false;
        while sent < self.params.link.pdus_per_event {
            let Body::Honest(n) = &mut self.entities[a].body else {
                break;
            };
            let Some(len) = n.poll_transmit(now, LinkId(b as u64), &mut buf) else {
                break;
            };
            sent += 1;
            let pdu = buf[..len].to_vec();
            self.on_air(&pdu);
            self.on_honest_send(a, b, &pdu);
            if self.lost() {
                continue;
            }
            let at = self.now_ms + 1 + u64::from(sent) + extra;
            self.schedule(
                at,
                Event::Deliver {
                    from: a,
                    to: b,
                    pdu,
                },
            );
            if sent == self.params.link.pdus_per_event {
                more = true;
            }
        }
        if more {
            self.schedule(self.now_ms + interval, Event::Pump(a, b));
        } else if let Some(l) = self.links.get_mut(&k) {
            l.pumping[d] = false;
        }
        self.after(a);
    }

    fn lost(&mut self) -> bool {
        let p = self.params.link.loss_permille;
        p > 0 && (self.loss_rng.next_u64() % 1000) < u64::from(p)
    }

    fn on_air(&mut self, pdu: &[u8]) {
        self.pdus_sent += 1;
        // Link PDU header: kind, frag_id, frag_index, frag_count. The frame
        // type is byte 2 of the frame, so byte 6 of a first fragment.
        if pdu.get(2) == Some(&0)
            && let Some(t) = pdu.get(6)
        {
            *self.frames_sent.entry(*t).or_insert(0) += 1;
        }
    }

    fn on_honest_send(&mut self, from: usize, to: usize, pdu: &[u8]) {
        // First fragment: frame starts at PDU byte 4.
        if pdu.get(2) != Some(&0) {
            return;
        }
        if let Some(ttl) = pdu.get(4 + 3) {
            let is_hello = pdu.get(6) == Some(&(MessageType::Hello as u8));
            if !is_hello {
                self.max_honest_ttl = self.max_honest_ttl.max(*ttl);
            }
        }
        if self.track_frames
            && let Some(id) = pdu.get(8..24)
        {
            let mut k = [0u8; 16];
            k.copy_from_slice(id);
            *self.frame_sends.entry((from, to, k)).or_insert(0) += 1;
        }
    }

    fn deliver(&mut self, from: usize, to: usize, pdu: Vec<u8>) {
        let k = (from.min(to), from.max(to));
        if !self.links.contains_key(&k) || !self.entities[to].alive {
            return;
        }
        if let Some(resume) = self.suspended_until(to) {
            self.schedule(resume, Event::Deliver { from, to, pdu });
            return;
        }
        self.trace.update(self.now_ms.to_le_bytes());
        self.trace.update((from as u64).to_le_bytes());
        self.trace.update((to as u64).to_le_bytes());
        self.trace.update(&pdu);
        let now = self.node_now(to);
        match &mut self.entities[to].body {
            Body::Honest(n) => n.handle_pdu(now, LinkId(from as u64), &pdu),
            Body::Adversary(adv) => adv.observe(from, &pdu),
        }
        self.after(to);
    }

    fn wake(&mut self, i: usize) {
        if !self.entities[i].alive {
            return;
        }
        if self.entities[i].wake_at != Some(self.now_ms) {
            return; // superseded
        }
        self.entities[i].wake_at = None;
        if let Some(resume) = self.suspended_until(i) {
            self.entities[i].wake_at = Some(resume);
            self.schedule(resume, Event::Wake(i));
            return;
        }
        let now = self.node_now(i);
        if let Body::Honest(n) = &mut self.entities[i].body {
            n.handle_timeout(now);
        }
        self.after(i);
    }

    fn adv_tick(&mut self, i: usize) {
        if !self.entities[i].alive {
            return;
        }
        let now = self.node_now(i);
        let now_ms = self.now_ms;
        let wl = usize::from(self.params.link.write_len);
        let links: Vec<usize> = self.entities[i].links.iter().copied().collect();
        let (out, next) = match &mut self.entities[i].body {
            Body::Adversary(adv) => {
                let out = adv.tick(now_ms, now.unix.0, &links, wl);
                (out, adv.next_tick_ms(now_ms))
            }
            Body::Honest(_) => return,
        };
        for (to, pdu) in out {
            if !self.entities[i].links.contains(&to) {
                continue;
            }
            self.on_air(&pdu);
            if self.lost() {
                continue;
            }
            // Attacker hardware is not paced by connection events.
            self.schedule(now_ms + 2, Event::Deliver { from: i, to, pdu });
        }
        if let Some(t) = next {
            self.schedule(t.max(now_ms + 1), Event::AdvTick(i));
        }
    }

    /// Collects outputs of node `i` after any input.
    fn after(&mut self, i: usize) {
        let now_ms = self.now_ms;
        let Body::Honest(n) = &mut self.entities[i].body else {
            return;
        };
        let mut ready = Vec::new();
        let mut disc = Vec::new();
        while let Some(a) = n.poll_action() {
            match a {
                Action::LinkReady(l) => ready.push(l.0 as usize),
                Action::Disconnect(l) => disc.push(l.0 as usize),
            }
        }
        let mut evs = Vec::new();
        while let Some(e) = n.poll_event() {
            evs.push(e);
        }
        let s = n.sizes();
        let late = n.late_table_len();
        let wake = n.poll_timeout().map(Instant::as_millis);
        let p = &mut self.peaks;
        p.dedup_critical = p.dedup_critical.max(s.dedup_critical);
        p.dedup_normal = p.dedup_normal.max(s.dedup_normal);
        p.sos_store = p.sos_store.max(s.sos_store);
        p.late_table = p.late_table.max(late);
        p.queued_frames = p.queued_frames.max(s.queued_frames);
        p.origin_keys = p.origin_keys.max(s.origin_keys);

        for e in evs {
            if let AppEvent::SosReceived {
                sender,
                incident_id,
                sos,
                ..
            } = &e
            {
                let r = self
                    .receptions
                    .entry((i, *sender, *incident_id))
                    .or_insert(Reception {
                        first_ms: now_ms,
                        events: 0,
                        max_seq: 0,
                    });
                r.events += 1;
                r.max_seq = r.max_seq.max(sos.sos_seq);
            }
            if self.record_events {
                self.app_events[i].push((now_ms, e));
            }
        }
        for b in ready {
            self.ensure_pump(i, b);
        }
        for b in disc {
            self.disconnect_requests += 1;
            self.schedule(now_ms, Event::Disconnect(i, b));
        }
        if let Some(w) = wake {
            let w = w.max(now_ms);
            let e = &mut self.entities[i];
            if e.alive && e.wake_at.is_none_or(|cur| w < cur || cur < now_ms) {
                e.wake_at = Some(w);
                self.schedule(w, Event::Wake(i));
            }
        }
    }

    /// Hash of every delivered PDU with its time and endpoints.
    pub fn trace_hash(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.trace.clone().finalize());
        out
    }

    /// Links currently up.
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Whether node `i` received incident `id`.
    pub fn received(&self, i: usize, id: IncidentId) -> Option<Reception> {
        let (_, key, _) = self.incidents.get(&id)?;
        self.receptions.get(&(i, *key, id)).copied()
    }

    /// SOS frames sent on air (first fragments of type SOS).
    pub fn sos_frames_sent(&self) -> u64 {
        self.frames_sent
            .get(&(MessageType::Sos as u8))
            .copied()
            .unwrap_or(0)
    }
}

/// Percentile of sorted values (nearest rank).
pub fn percentile(sorted: &[u64], p: u32) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (sorted.len() * p as usize).div_ceil(100).max(1);
    sorted.get(rank - 1).copied()
}

/// A default SOS request.
pub fn sos_request() -> SosRequest {
    SosRequest {
        kind: crate::wire::SosKind::TRAPPED,
        people: 1,
        battery: 30,
        location: None,
    }
}

/// Deterministic random source for adversaries.
pub fn adversary_rng(seed: u64, index: u64) -> SplitMix64 {
    stream(seed, 4, index)
}

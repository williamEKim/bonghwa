//! Adversary endpoints. An adversary has links like a node but no `Node`:
//! it writes PDUs directly, unpaced by connection events and not limited by
//! any budget of its own. Honest nodes see it as an ordinary link.
//!
//! The insecure test signer uses a public secret, so adversaries that sign
//! with their *own* keys produce frames an honest node accepts: that models
//! "attacker with valid keys" (A3), which Phase 2 cannot prevent either.
//! Adversaries that tamper with or forge *other* senders' frames do not get
//! to re-sign them.

use std::collections::BTreeMap;

use crate::auth::InsecureTestSigner;
use crate::frag::{Push, Reassembler, fragment};
use crate::ids::{KeyId, MessageId, PublicKey};
use crate::rng::{RandomSource, SplitMix64};
use crate::time::Instant;
use crate::wire::{Frame, MessageType, Payload, Sos, SosKind, Status, StatusCode, TTL_OFFSET};

/// Behavior of an adversary endpoint.
pub trait Adversary {
    /// First tick, if the adversary acts on its own.
    fn first_tick_ms(&self) -> Option<u64>;
    /// Next tick after one at `now_ms`.
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64>;
    /// Produces `(peer, pdu)` pairs to send now. `links` are the peers it is
    /// connected to.
    fn tick(
        &mut self,
        now_ms: u64,
        unix: u32,
        links: &[usize],
        write_len: usize,
    ) -> Vec<(usize, Vec<u8>)>;
    /// A PDU from `from`.
    fn observe(&mut self, _from: usize, _pdu: &[u8]) {}
    /// A link to `peer` went up or down.
    fn on_link(&mut self, _peer: usize, _up: bool) {}
}

/// Splits a frame into PDUs at `write_len`.
pub fn pdus(frame: &[u8], frag_id: u8, write_len: usize) -> Vec<Vec<u8>> {
    fragment(frame, frag_id, write_len).unwrap_or_default()
}

fn fresh_key(rng: &mut SplitMix64) -> InsecureTestSigner {
    let mut k = [0u8; 32];
    rng.fill(&mut k);
    InsecureTestSigner::with_key(PublicKey(k))
}

fn new_id(rng: &mut SplitMix64) -> MessageId {
    let mut id = [0u8; 8];
    rng.fill(&mut id);
    id[0] |= 1;
    MessageId(id)
}

/// What a spammer sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamKind {
    /// SOS frames (critical partition, SOS store).
    Sos,
    /// STATUS frames (normal partition).
    Status,
}

/// Sends `per_tick` validly signed frames to every link each tick, with a
/// new key per frame (`churn`) or one fixed key.
#[derive(Debug, Clone)]
pub struct Spammer {
    /// Frame type.
    pub kind: SpamKind,
    /// New key per frame.
    pub churn: bool,
    /// Frames per tick per link.
    pub per_tick: u32,
    /// Tick interval.
    pub interval_ms: u64,
    /// Active from.
    pub start_ms: u64,
    /// Active until.
    pub stop_ms: u64,
    /// Timestamp offset from the adversary's clock, seconds.
    pub ts_offset_s: i64,
    /// TTL of spam frames.
    pub ttl: u8,
    rng: SplitMix64,
    key: InsecureTestSigner,
    frag_id: u8,
    /// Frames sent.
    pub sent: u64,
}

impl Spammer {
    /// Creates a spammer.
    pub fn new(
        kind: SpamKind,
        churn: bool,
        per_tick: u32,
        interval_ms: u64,
        mut rng: SplitMix64,
    ) -> Self {
        let key = fresh_key(&mut rng);
        Self {
            kind,
            churn,
            per_tick,
            interval_ms,
            start_ms: 0,
            stop_ms: u64::MAX,
            ts_offset_s: 0,
            ttl: 8,
            rng,
            key,
            frag_id: 0,
            sent: 0,
        }
    }
}

impl Adversary for Spammer {
    fn first_tick_ms(&self) -> Option<u64> {
        Some(self.start_ms)
    }
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        let t = now_ms + self.interval_ms;
        (t <= self.stop_ms).then_some(t)
    }
    fn tick(&mut self, _now: u64, unix: u32, links: &[usize], wl: usize) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        let ts = u32::try_from((i64::from(unix) + self.ts_offset_s).max(0)).unwrap_or(0);
        for _ in 0..self.per_tick {
            if self.churn {
                self.key = fresh_key(&mut self.rng);
            }
            let id = new_id(&mut self.rng);
            let payload = match self.kind {
                SpamKind::Sos => Payload::Sos(Sos {
                    incident_id: id,
                    sos_seq: 0,
                    kind: SosKind::FIRE,
                    people: 255,
                    battery: 255,
                    location: None,
                }),
                SpamKind::Status => Payload::Status(Status {
                    code: StatusCode::HAZARD,
                    location: None,
                    text: None,
                }),
            };
            let frame = Frame {
                ignorable_flags: 0,
                ttl: self.ttl,
                message_id: id,
                sender_key_id: KeyId([0; 8]),
                timestamp: ts,
                public_key: None,
                payload,
                signature: Vec::new(),
            };
            let Ok(bytes) = self.key.sign_frame(&frame) else {
                continue;
            };
            self.sent += 1;
            for &l in links {
                self.frag_id = self.frag_id.wrapping_add(1);
                for p in pdus(&bytes, self.frag_id, wl) {
                    out.push((l, p));
                }
            }
        }
        out
    }
}

/// Reassembles what it hears, per peer.
#[derive(Default)]
struct Listener {
    reasm: BTreeMap<usize, Reassembler>,
}

impl Listener {
    fn hear(&mut self, from: usize, pdu: &[u8], wl: usize) -> Option<Vec<u8>> {
        let r = self.reasm.entry(from).or_insert_with(|| {
            Reassembler::new(wl.max(20)).unwrap_or_else(|_| unreachable_reasm())
        });
        match r.push(Instant::from_millis(0), pdu) {
            Ok(Push::Complete(f)) => Some(f),
            _ => None,
        }
    }
}

#[allow(clippy::expect_used, reason = "20 is always a valid write length")]
fn unreachable_reasm() -> Reassembler {
    Reassembler::new(20).expect("valid")
}

/// How a relaying adversary changes the TTL of frames it forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlMode {
    /// Forward unchanged (a plain replayer).
    Keep,
    /// Set to this value (inflate or lower).
    Set(u8),
    /// Re-send each frame repeatedly with TTL +1, +2, ... up to 255.
    Raise,
}

/// Captures relayable frames (optionally only SOS) and sends them back out:
/// immediately with a TTL change, or at scheduled replay times.
pub struct Relayer {
    listener: Listener,
    /// TTL handling.
    pub mode: TtlMode,
    /// Only capture SOS frames.
    pub sos_only: bool,
    /// Send captured frames when they arrive.
    pub immediate: bool,
    /// Replay all captured frames at these times.
    pub replay_at_ms: Vec<u64>,
    captured: Vec<(Vec<u8>, u8)>,
    /// At most this many distinct frames are captured.
    pub capture_limit: usize,
    pending: Vec<Vec<u8>>,
    frag_id: u8,
    /// Frames re-sent.
    pub sent: u64,
    write_len: usize,
}

impl Relayer {
    /// Creates a relayer.
    pub fn new(mode: TtlMode, sos_only: bool, immediate: bool, replay_at_ms: Vec<u64>) -> Self {
        Self {
            listener: Listener::default(),
            mode,
            sos_only,
            immediate,
            replay_at_ms,
            captured: Vec::new(),
            capture_limit: 4_096,
            pending: Vec::new(),
            frag_id: 0,
            sent: 0,
            write_len: 244,
        }
    }
}

impl Adversary for Relayer {
    fn first_tick_ms(&self) -> Option<u64> {
        Some(0)
    }
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        // Poll often enough for immediate forwarding and TTL raising.
        Some(now_ms + 50)
    }
    fn tick(&mut self, now: u64, _unix: u32, links: &[usize], wl: usize) -> Vec<(usize, Vec<u8>)> {
        self.write_len = wl;
        let mut frames: Vec<Vec<u8>> = std::mem::take(&mut self.pending);
        if self.mode == TtlMode::Raise {
            for (f, ttl) in &mut self.captured {
                if *ttl < 255 {
                    *ttl = ttl.saturating_add(1);
                    let mut g = f.clone();
                    if let Some(b) = g.get_mut(TTL_OFFSET) {
                        *b = *ttl;
                    }
                    frames.push(g);
                }
            }
        }
        if self
            .replay_at_ms
            .iter()
            .any(|t| *t > now.saturating_sub(50) && *t <= now)
        {
            frames.extend(self.captured.iter().map(|(f, _)| f.clone()));
        }
        let mut out = Vec::new();
        for f in frames {
            self.sent += 1;
            for &l in links {
                self.frag_id = self.frag_id.wrapping_add(1);
                for p in pdus(&f, self.frag_id, wl) {
                    out.push((l, p));
                }
            }
        }
        out
    }
    fn observe(&mut self, from: usize, pdu: &[u8]) {
        let Some(f) = self.listener.hear(from, pdu, self.write_len) else {
            return;
        };
        let Ok(frame) = Frame::decode(&f) else {
            return;
        };
        if frame.payload.is_link_local() {
            return;
        }
        if self.sos_only && frame.msg_type() != MessageType::Sos {
            return;
        }
        if self.captured.iter().any(|(c, _)| {
            c.get(4..20) == f.get(4..20) // message_id and sender_key_id
        }) {
            return;
        }
        let mut g = f.clone();
        if let (TtlMode::Set(t), Some(b)) = (self.mode, g.get_mut(TTL_OFFSET)) {
            *b = t;
        }
        if self.captured.len() < self.capture_limit {
            self.captured.push((f, frame.ttl));
        }
        if self.immediate && self.mode != TtlMode::Raise {
            self.pending.push(g);
        }
    }
}

/// Sends SOS frames with invalid signatures (forged), and, when it sees a
/// frame, a different frame reusing its `(sender_key_id, message_id)`
/// without a valid signature (id squatting).
pub struct Forger {
    listener: Listener,
    rng: SplitMix64,
    /// Forged frames per tick.
    pub per_tick: u32,
    squat: Vec<Vec<u8>>,
    frag_id: u8,
    /// Frames sent.
    pub sent: u64,
}

impl Forger {
    /// Creates a forger.
    pub fn new(per_tick: u32, rng: SplitMix64) -> Self {
        Self {
            listener: Listener::default(),
            rng,
            per_tick,
            squat: Vec::new(),
            frag_id: 0,
            sent: 0,
        }
    }
}

impl Adversary for Forger {
    fn first_tick_ms(&self) -> Option<u64> {
        Some(0)
    }
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        Some(now_ms + 100)
    }
    fn tick(&mut self, _now: u64, unix: u32, links: &[usize], wl: usize) -> Vec<(usize, Vec<u8>)> {
        let mut frames = std::mem::take(&mut self.squat);
        for _ in 0..self.per_tick {
            let mut k = [0u8; 32];
            self.rng.fill(&mut k);
            let key = PublicKey(k);
            let id = new_id(&mut self.rng);
            let mut sig = vec![0u8; 64];
            self.rng.fill(&mut sig);
            let frame = Frame {
                ignorable_flags: 0,
                ttl: 8,
                message_id: id,
                sender_key_id: KeyId::from_public_key(&key),
                timestamp: unix,
                public_key: Some(key),
                payload: Payload::Sos(Sos {
                    incident_id: id,
                    sos_seq: 0,
                    kind: SosKind::FIRE,
                    people: 1,
                    battery: 1,
                    location: None,
                }),
                signature: sig,
            };
            if let Ok(b) = frame.encode() {
                frames.push(b);
            }
        }
        let mut out = Vec::new();
        for f in frames {
            self.sent += 1;
            for &l in links {
                self.frag_id = self.frag_id.wrapping_add(1);
                for p in pdus(&f, self.frag_id, wl) {
                    out.push((l, p));
                }
            }
        }
        out
    }
    fn observe(&mut self, from: usize, pdu: &[u8]) {
        let Some(f) = self.listener.hear(from, pdu, 244) else {
            return;
        };
        let Ok(mut frame) = Frame::decode(&f) else {
            return;
        };
        if frame.payload.is_link_local() || self.squat.len() > 64 {
            return;
        }
        // Same (sender, message_id), different content, signature garbage.
        if let Payload::Sos(s) = &mut frame.payload {
            s.kind = SosKind::OTHER;
            s.people = s.people.wrapping_add(1);
        }
        self.rng.fill(&mut frame.signature);
        if let Ok(b) = frame.encode() {
            self.squat.push(b);
        }
    }
}

/// Random bytes as PDUs.
pub struct Garbage {
    rng: SplitMix64,
    /// PDUs per tick per link.
    pub per_tick: u32,
    /// Tick interval.
    pub interval_ms: u64,
}

impl Garbage {
    /// Creates a garbage source.
    pub fn new(per_tick: u32, interval_ms: u64, rng: SplitMix64) -> Self {
        Self {
            rng,
            per_tick,
            interval_ms,
        }
    }
}

impl Adversary for Garbage {
    fn first_tick_ms(&self) -> Option<u64> {
        Some(0)
    }
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        Some(now_ms + self.interval_ms)
    }
    fn tick(&mut self, _now: u64, _unix: u32, links: &[usize], wl: usize) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        for &l in links {
            for _ in 0..self.per_tick {
                let len = 1 + (self.rng.next_u64() as usize) % wl.max(1);
                let mut p = vec![0u8; len];
                self.rng.fill(&mut p);
                if self.rng.next_u64().is_multiple_of(2) {
                    // Plausible header so it reaches deeper checks.
                    p[0] = 0x01;
                    if let Some(b) = p.get_mut(2) {
                        *b = 0;
                    }
                    if let Some(b) = p.get_mut(3) {
                        *b = 1;
                    }
                }
                out.push((l, p));
            }
        }
        out
    }
}

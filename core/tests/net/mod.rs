//! Minimal multi-node harness for integration tests. The full simulator
//! (topologies, loss, scenarios S1-S19) is step 3; this only wires nodes
//! together with perfect links and a shared clock.

#![allow(dead_code, reason = "each test binary uses a different subset")]

use bonghwa_core::rng::RandomSource;
use bonghwa_core::{
    Action, AppEvent, Instant, LinkId, LinkRole, Node, Now, Signer, UnixSeconds, Verifier,
};

/// Wall clock at simulation start (2026-01-01T00:00:00Z).
pub const UNIX_BASE: u32 = 1_767_225_600;
/// Negotiated write length used for every link (ATT MTU 247 - 3).
pub const WRITE_LEN: u16 = 244;

pub fn now_at(ms: u64) -> Now {
    Now {
        mono: Instant::from_millis(ms),
        unix: UnixSeconds(UNIX_BASE + u32::try_from(ms / 1000).unwrap()),
    }
}

/// A PDU in flight: `(from, to, bytes)`.
pub type Pdu = (usize, usize, Vec<u8>);

pub struct Net<R, V, S> {
    pub nodes: Vec<Node<R, V, S>>,
    pub events: Vec<Vec<AppEvent>>,
    pub disconnects: Vec<Vec<LinkId>>,
    /// Adjacency: `links[i]` holds the indices `i` is connected to.
    pub links: Vec<Vec<usize>>,
    pub now_ms: u64,
    /// Called on every PDU; returning false drops it.
    pub filter: Box<dyn FnMut(&Pdu) -> bool>,
    /// Every PDU that was delivered.
    pub trace: Vec<Pdu>,
    pub record: bool,
}

impl<R: RandomSource, V: Verifier, S: Signer> Net<R, V, S> {
    pub fn new(n: usize, mut make: impl FnMut(usize, Now) -> Node<R, V, S>) -> Self {
        let now = now_at(0);
        let nodes: Vec<_> = (0..n).map(|i| make(i, now)).collect();
        Self {
            nodes,
            events: vec![Vec::new(); n],
            disconnects: vec![Vec::new(); n],
            links: vec![Vec::new(); n],
            now_ms: 0,
            filter: Box::new(|_| true),
            trace: Vec::new(),
            record: false,
        }
    }

    pub fn now(&self) -> Now {
        now_at(self.now_ms)
    }

    /// Link `a` (central) to `b` (peripheral). The link id on each side is
    /// the other node's index.
    pub fn connect(&mut self, a: usize, b: usize) {
        let now = self.now();
        self.nodes[a]
            .link_up(now, LinkId(b as u64), WRITE_LEN, LinkRole::Central)
            .unwrap();
        self.nodes[b]
            .link_up(now, LinkId(a as u64), WRITE_LEN, LinkRole::Peripheral)
            .unwrap();
        self.links[a].push(b);
        self.links[b].push(a);
    }

    pub fn disconnect(&mut self, a: usize, b: usize) {
        let now = self.now();
        self.nodes[a].link_down(now, LinkId(b as u64));
        self.nodes[b].link_down(now, LinkId(a as u64));
        self.links[a].retain(|x| *x != b);
        self.links[b].retain(|x| *x != a);
    }

    pub fn line(n: usize, make: impl FnMut(usize, Now) -> Node<R, V, S>) -> Self {
        let mut net = Self::new(n, make);
        for i in 1..n {
            net.connect(i - 1, i);
        }
        net
    }

    /// Delivers every queued PDU (repeatedly, until quiet) and collects
    /// events and actions. Does not advance time.
    pub fn flush(&mut self) {
        let mut buf = [0u8; 512];
        loop {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                for j in self.links[i].clone() {
                    let now = self.now();
                    while let Some(n) = self.nodes[i].poll_transmit(now, LinkId(j as u64), &mut buf)
                    {
                        moved = true;
                        let pdu = (i, j, buf[..n].to_vec());
                        if !(self.filter)(&pdu) {
                            continue;
                        }
                        self.nodes[j].handle_pdu(now, LinkId(i as u64), &pdu.2);
                        if self.record {
                            self.trace.push(pdu);
                        }
                    }
                }
            }
            self.collect();
            if !moved {
                break;
            }
        }
    }

    fn collect(&mut self) {
        for i in 0..self.nodes.len() {
            while let Some(e) = self.nodes[i].poll_event() {
                self.events[i].push(e);
            }
            while let Some(a) = self.nodes[i].poll_action() {
                if let Action::Disconnect(l) = a {
                    self.disconnects[i].push(l);
                }
            }
        }
    }

    /// Advances time to `until_ms`, firing timers in order and flushing
    /// after each step.
    pub fn run_until(&mut self, until_ms: u64) {
        self.flush();
        loop {
            let next = self
                .nodes
                .iter()
                .filter_map(|n| n.poll_timeout())
                .map(Instant::as_millis)
                .min();
            match next {
                Some(t) if t <= until_ms => {
                    self.now_ms = self.now_ms.max(t);
                    let now = self.now();
                    for n in &mut self.nodes {
                        if n.poll_timeout()
                            .is_some_and(|d| d.as_millis() <= self.now_ms)
                        {
                            n.handle_timeout(now);
                        }
                    }
                    self.flush();
                }
                _ => break,
            }
        }
        self.now_ms = self.now_ms.max(until_ms);
        self.flush();
    }

    pub fn run_for(&mut self, ms: u64) {
        let until = self.now_ms + ms;
        self.run_until(until);
    }

    pub fn take_events(&mut self, i: usize) -> Vec<AppEvent> {
        std::mem::take(&mut self.events[i])
    }
}

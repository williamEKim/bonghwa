//! In-range graphs. A pair in range gets a link if both sides have a free
//! link slot (`max_links`); otherwise it retries later.

use crate::rng::SplitMix64;

/// Undirected edges `(a, b)` with `a < b`.
pub type Edges = Vec<(usize, usize)>;

/// Nodes `0..n` in a line; neighbors only.
pub fn line(n: usize) -> Edges {
    (1..n).map(|i| (i - 1, i)).collect()
}

/// Nodes `0..n` in a ring.
pub fn ring(n: usize) -> Edges {
    let mut e = line(n);
    if n > 2 {
        e.push((0, n - 1));
    }
    e
}

/// `w x h` grid, 4-neighborhood; node `y * w + x`.
pub fn grid(w: usize, h: usize) -> Edges {
    let mut e = Vec::new();
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x + 1 < w {
                e.push((i, i + 1));
            }
            if y + 1 < h {
                e.push((i, i + w));
            }
        }
    }
    e
}

/// Every pair in range.
pub fn complete(n: usize) -> Edges {
    let mut e = Vec::new();
    for a in 0..n {
        for b in a + 1..n {
            e.push((a, b));
        }
    }
    e
}

/// Offsets every node index by `by` (to place a topology after others).
pub fn shift(edges: &Edges, by: usize) -> Edges {
    edges.iter().map(|&(a, b)| (a + by, b + by)).collect()
}

/// Connected random graph with average degree about `degree`: a random
/// spanning tree (so it is connected) plus random extra edges until the
/// edge count reaches `n * degree / 2`.
pub fn random_degree(n: usize, degree: usize, rng: &mut SplitMix64) -> Edges {
    let mut set = std::collections::BTreeSet::new();
    for i in 1..n {
        let j = (rng.next_u64() % i as u64) as usize;
        set.insert((j, i));
    }
    let target = (n * degree / 2).min(n * (n - 1) / 2);
    let mut guard = 0;
    while set.len() < target && guard < 1_000_000 {
        guard += 1;
        let a = (rng.next_u64() % n as u64) as usize;
        let b = (rng.next_u64() % n as u64) as usize;
        if a != b {
            set.insert((a.min(b), a.max(b)));
        }
    }
    set.into_iter().collect()
}

/// Hop distances from `src` over `edges` (`usize::MAX` if unreachable).
pub fn hops(n: usize, edges: &Edges, src: usize) -> Vec<usize> {
    let mut adj = vec![Vec::new(); n];
    for &(a, b) in edges {
        if a < n && b < n {
            adj[a].push(b);
            adj[b].push(a);
        }
    }
    let mut dist = vec![usize::MAX; n];
    let mut q = std::collections::VecDeque::new();
    if src < n {
        dist[src] = 0;
        q.push_back(src);
    }
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if dist[v] == usize::MAX {
                dist[v] = dist[u] + 1;
                q.push_back(v);
            }
        }
    }
    dist
}
